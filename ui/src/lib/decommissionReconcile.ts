/**
 * Pure UI-side state machine for WebSocket `session.decommission` invalidation and
 * post-event reconciliation.
 *
 * Design invariants:
 * - WS `session.decommission` carries only `{ session_id, persona, mode, status }` (no
 *   `acp_session_id` or `transcript_epoch`), so it MUST be treated as an invalidation trigger
 *   rather than a permanent name-based tombstone.
 * - Transcript polling for the affected target is paused only while a strictly post-event
 *   `GET /api/v1/sessions` read is in flight, or while the target is confirmed absent from
 *   `/api/v1/sessions`.
 * - Cached state belonging to the captured prior incarnation is only cleared AFTER a strictly
 *   post-event authoritative HTTP 200 `/api/v1/sessions` response confirms the prior incarnation
 *   is gone or replaced (never on failed, unknown, or pre-event reads, and never erasing a newer
 *   replacement incarnation).
 * - External re-creation (same `session_id` and `persona` with a new `acp_session_id`,
 *   `acp_generation`, `acp_transcript_epoch`, `session_protocol`, or
 *   `hosted_launch.hydration_generation`, or any reappearance after confirmed absence)
 *   automatically un-retires the target with zero reload.
 *
 * UI-only disambiguation limits (inherent to Hub's current `DecommissionResponse`, without
 * backend incarnation fields on `session.decommission`):
 * 1. Unmanaged external same-ID Native->Native replacement without
 *    `hosted_launch.hydration_generation` (or a WS `session.spun_up` / `restarted` / `remodeled`
 *    event) cannot be distinguished from the prior Native incarnation by `/api/v1/sessions` alone.
 * 2. External teardown + same-ID replacement occurring before the UI ever observed `v1`'s
 *    incarnation metadata leaves no distinct prior identity to compare against `v2`.
 * 3. A delayed `v1` `session.decommission` arriving while `v2` is already live causes a bounded
 *    1-RTT transcript polling pause until the post-event `/api/v1/sessions` read confirms `v2`
 *    is `still_live`.
 */

import type { DiscoveredSessionSummary, SessionProtocolKind } from "../types/api";
import type { TranscriptReadOwner } from "./transcriptReadGuard";

const MAX_TRACKED_DECOMMISSIONS = 64;

function normalizeKey(value: string | null | undefined): string {
  return typeof value === "string" ? value.trim().toLowerCase() : "";
}

function trimOrNull(value: string | null | undefined): string | null {
  if (typeof value !== "string") return null;
  const trimmed = value.trim();
  return trimmed.length > 0 ? trimmed : null;
}

function finiteGenerationOrNull(value: number | null | undefined): number | null {
  return typeof value === "number" && Number.isFinite(value) ? value : null;
}

export interface AcpIdentityFields {
  sessionProtocol?: SessionProtocolKind | null;
  acpSessionId?: string | null;
  acpTranscriptEpoch?: string | null;
  acpGeneration?: number | null;
}

/**
 * Returns `true` when an owner or captured session carries any ACP identity signal
 * (`sessionProtocol === "acp_v1_stdio"`, non-empty `acpSessionId`, non-empty
 * `acpTranscriptEpoch`, or finite numeric `acpGeneration`).
 */
export function hasAcpIdentity(identity: AcpIdentityFields | null | undefined): boolean {
  if (!identity) return false;
  if (identity.sessionProtocol === "acp_v1_stdio") return true;
  if (trimOrNull(identity.acpSessionId) !== null) return true;
  if (trimOrNull(identity.acpTranscriptEpoch) !== null) return true;
  if (finiteGenerationOrNull(identity.acpGeneration) !== null) return true;
  return false;
}

/**
 * Returns `true` when a `/api/v1/sessions` summary carries any ACP identity signal.
 */
export function sessionHasAcpIdentity(
  session: DiscoveredSessionSummary | null | undefined,
): boolean {
  if (!session) return false;
  return hasAcpIdentity({
    sessionProtocol: session.session_protocol ?? null,
    acpSessionId: session.acp_session_id ?? null,
    acpTranscriptEpoch: session.acp_transcript_epoch ?? null,
    acpGeneration: session.acp_generation ?? null,
  });
}

export interface CapturedSessionIdentity {
  personaKey: string;
  sessionId: string | null;
  sessionProtocol: SessionProtocolKind | null;
  acpSessionId: string | null;
  acpTranscriptEpoch: string | null;
  acpGeneration?: number | null;
  hostedHydrationGeneration: string | null;
}

export interface PendingDecommissionEntry {
  authEpoch: number;
  personaKey: string;
  sessionId: string | null;
  /** Immutable `minSessionsSeq` recorded when this pending entry was first created. */
  initialSeq: number;
  /** Minimum `sessionsRefreshSeq` strictly greater than the latest invalidation sequence at WS arrival. */
  minSessionsSeq: number;
  /** Captured prior incarnation before post-event reconciliation ran. */
  captured: CapturedSessionIdentity;
  /** Owner snapshot matching the captured prior incarnation, for targeted cache discard. */
  capturedOwner: TranscriptReadOwner | null;
}

export interface RetiredDecommissionTarget {
  authEpoch: number;
  personaKey: string;
  sessionId: string | null;
  /** Minimum `sessionsRefreshSeq` allowed to auto-unretire this target. */
  minSessionsSeq: number;
}

export interface DecommissionReconcileStore {
  pending: Map<string, PendingDecommissionEntry>;
  retired: Map<string, RetiredDecommissionTarget>;
}

export function createDecommissionReconcileStore(): DecommissionReconcileStore {
  return {
    pending: new Map<string, PendingDecommissionEntry>(),
    retired: new Map<string, RetiredDecommissionTarget>(),
  };
}

export function resetDecommissionReconcileStore(store: DecommissionReconcileStore): void {
  store.pending.clear();
  store.retired.clear();
}

function entryKeyFor(personaKey: string, sessionId: string | null): string {
  const p = normalizeKey(personaKey);
  if (p) return `p:${p}`;
  const s = normalizeKey(sessionId);
  return s ? `s:${s}` : "";
}

function entriesShareIdentity(
  a: { personaKey: string; sessionId: string | null },
  b: { personaKey: string; sessionId: string | null },
): boolean {
  const aPersona = normalizeKey(a.personaKey);
  const bPersona = normalizeKey(b.personaKey);
  if (aPersona && bPersona && aPersona === bPersona) {
    return true;
  }
  const aSession = normalizeKey(a.sessionId);
  const bSession = normalizeKey(b.sessionId);
  if (aSession && bSession && aSession === bSession) {
    return true;
  }
  return false;
}

function normalizeCapturedIdentity(
  captured: CapturedSessionIdentity,
  fallbackPersonaKey: string,
  fallbackSessionId: string | null,
): CapturedSessionIdentity {
  const sessionProtocol = captured.sessionProtocol ?? null;
  const isNative = sessionProtocol === "native";
  return {
    personaKey: normalizeKey(captured.personaKey) || normalizeKey(fallbackPersonaKey),
    sessionId: trimOrNull(captured.sessionId) ?? trimOrNull(fallbackSessionId),
    sessionProtocol,
    acpSessionId: isNative ? null : trimOrNull(captured.acpSessionId),
    acpTranscriptEpoch: isNative ? null : trimOrNull(captured.acpTranscriptEpoch),
    acpGeneration: isNative ? null : finiteGenerationOrNull(captured.acpGeneration),
    hostedHydrationGeneration: trimOrNull(captured.hostedHydrationGeneration),
  };
}

function normalizeCapturedOwner(
  owner: TranscriptReadOwner | null,
  fallbackPersonaKey: string,
  fallbackSessionId: string | null,
): TranscriptReadOwner | null {
  if (!owner) return null;
  const sessionProtocol = owner.sessionProtocol ?? null;
  const isNative = sessionProtocol === "native";
  return {
    ...owner,
    agentKey: normalizeKey(owner.agentKey) || normalizeKey(fallbackPersonaKey),
    sessionId: trimOrNull(owner.sessionId) ?? trimOrNull(fallbackSessionId),
    sessionProtocol,
    acpSessionId: isNative ? null : trimOrNull(owner.acpSessionId),
    acpTranscriptEpoch: isNative ? null : trimOrNull(owner.acpTranscriptEpoch),
  };
}

function setBounded<K, V>(map: Map<K, V>, key: K, value: V): void {
  map.delete(key);
  map.set(key, value);
  if (map.size > MAX_TRACKED_DECOMMISSIONS) {
    const oldest = map.keys().next().value;
    if (oldest !== undefined) map.delete(oldest);
  }
}

export function sameOwnerIncarnation(
  a: TranscriptReadOwner,
  b: TranscriptReadOwner,
): boolean {
  if (
    a.authEpoch !== b.authEpoch ||
    normalizeKey(a.agentKey) !== normalizeKey(b.agentKey) ||
    normalizeKey(a.sessionId) !== normalizeKey(b.sessionId)
  ) {
    return false;
  }
  if (hasAcpIdentity(a) !== hasAcpIdentity(b)) {
    return false;
  }
  if (
    a.sessionProtocol != null &&
    b.sessionProtocol != null &&
    a.sessionProtocol !== b.sessionProtocol
  ) {
    return false;
  }
  const aAcpSessionId = trimOrNull(a.acpSessionId);
  const bAcpSessionId = trimOrNull(b.acpSessionId);
  if (aAcpSessionId !== null && bAcpSessionId !== null && aAcpSessionId !== bAcpSessionId) {
    return false;
  }
  const aEpoch = trimOrNull(a.acpTranscriptEpoch);
  const bEpoch = trimOrNull(b.acpTranscriptEpoch);
  if (aEpoch !== null && bEpoch !== null && aEpoch !== bEpoch) {
    return false;
  }
  return true;
}

export function isSameIncarnationAsCaptured(
  session: DiscoveredSessionSummary,
  captured: CapturedSessionIdentity,
): boolean {
  const capturedSessionId = normalizeKey(captured.sessionId);
  const sessionId = normalizeKey(session.id);
  if (capturedSessionId && sessionId && sessionId !== capturedSessionId) {
    return false;
  }
  if (hasAcpIdentity(captured) !== sessionHasAcpIdentity(session)) {
    return false;
  }
  const capturedProtocol = captured.sessionProtocol ?? null;
  const nextProtocol = session.session_protocol ?? null;
  if (capturedProtocol && nextProtocol && nextProtocol !== capturedProtocol) {
    return false;
  }
  const capturedAcpSessionId = trimOrNull(captured.acpSessionId);
  const nextAcpSessionId = trimOrNull(session.acp_session_id);
  if (capturedAcpSessionId && nextAcpSessionId && nextAcpSessionId !== capturedAcpSessionId) {
    return false;
  }
  const capturedGen = finiteGenerationOrNull(captured.acpGeneration);
  const nextGen = finiteGenerationOrNull(session.acp_generation);
  if (capturedGen !== null && nextGen !== null && capturedGen !== nextGen) {
    return false;
  }
  const capturedEpoch = trimOrNull(captured.acpTranscriptEpoch);
  const nextEpoch = trimOrNull(session.acp_transcript_epoch);
  if (capturedEpoch && nextEpoch && nextEpoch !== capturedEpoch) {
    return false;
  }
  const capturedHydrationGen = trimOrNull(captured.hostedHydrationGeneration);
  const nextHydrationGen = trimOrNull(session.hosted_launch?.hydration_generation);
  if (capturedHydrationGen && nextHydrationGen && nextHydrationGen !== capturedHydrationGen) {
    return false;
  }
  return true;
}

export function isReplacementForCaptured(
  session: DiscoveredSessionSummary,
  captured: CapturedSessionIdentity,
): boolean {
  const sessionId = normalizeKey(session.id);
  const sessionPersona = normalizeKey(session.persona);
  const capturedSessionId = normalizeKey(captured.sessionId);
  const capturedPersona = normalizeKey(captured.personaKey);
  const matchesSlot =
    Boolean(capturedSessionId && sessionId && sessionId === capturedSessionId) ||
    Boolean(capturedPersona && sessionPersona && sessionPersona === capturedPersona);
  if (!matchesSlot) return false;
  return !isSameIncarnationAsCaptured(session, captured);
}

export function findMatchingSessionForTarget(
  sessions: readonly DiscoveredSessionSummary[],
  personaKey: string,
  sessionId: string | null,
): DiscoveredSessionSummary | null {
  const normSessionId = normalizeKey(sessionId);
  if (normSessionId) {
    const byId = sessions.find((s) => normalizeKey(s.id) === normSessionId);
    if (byId) return byId;
  }
  const normPersona = normalizeKey(personaKey);
  if (normPersona) {
    const byPersona = sessions.find((s) => normalizeKey(s.persona) === normPersona);
    if (byPersona) return byPersona;
  }
  return null;
}

export interface TargetQuery {
  personaKey?: string | null;
  sessionId?: string | null;
  targetId?: string | null;
}

function entryMatchesQuery(
  entry: { personaKey: string; sessionId: string | null },
  query: TargetQuery,
  allowAlternateSessionId = false,
): boolean {
  const qPersona = normalizeKey(query.personaKey);
  const qSessionId = normalizeKey(query.sessionId);
  const qTarget = normalizeKey(query.targetId);
  const ePersona = normalizeKey(entry.personaKey);
  const eSessionId = normalizeKey(entry.sessionId);

  if (eSessionId && qTarget && qTarget === eSessionId) {
    return true;
  }
  if (!allowAlternateSessionId && eSessionId && qSessionId && eSessionId !== qSessionId) {
    return false;
  }
  if (ePersona && (qPersona === ePersona || qTarget === ePersona)) {
    return true;
  }
  if (eSessionId && qSessionId && qSessionId === eSessionId) {
    return true;
  }
  return false;
}

export interface RegisterPendingDecommissionInput {
  authEpoch: number;
  personaKey: string;
  sessionId: string | null;
  minSessionsSeq: number;
  captured: CapturedSessionIdentity;
  capturedOwner: TranscriptReadOwner | null;
}

/**
 * Registers or advances a pending WS `session.decommission` invalidation.
 * Duplicate teardown events (including split `s:<id>` -> `p:<persona>` frames) merge under the
 * canonical key, preserve the original captured prior identity and immutable `initialSeq`,
 * advance `minSessionsSeq`, and backfill any missing `personaKey`/`sessionId`.
 */
export function registerPendingDecommission(
  store: DecommissionReconcileStore,
  input: RegisterPendingDecommissionInput,
): boolean {
  const personaKey = normalizeKey(input.personaKey);
  const sessionId = trimOrNull(input.sessionId);
  const inputIdentity = { personaKey, sessionId };
  const initialKey = entryKeyFor(personaKey, sessionId);
  if (!initialKey) return false;

  const matches: Array<{ key: string; entry: PendingDecommissionEntry }> = [];
  for (const [k, entry] of Array.from(store.pending.entries())) {
    if (entry.authEpoch === input.authEpoch && entriesShareIdentity(entry, inputIdentity)) {
      matches.push({ key: k, entry });
    }
  }

  if (matches.length > 0) {
    const primary = matches[0];
    const prevPersona = normalizeKey(primary.entry.personaKey);
    const prevSessionNorm = normalizeKey(primary.entry.sessionId);

    const mergedPersona =
      prevPersona ||
      matches.map((m) => normalizeKey(m.entry.personaKey)).find(Boolean) ||
      personaKey;
    const mergedSessionId =
      trimOrNull(primary.entry.sessionId) ??
      matches.map((m) => trimOrNull(m.entry.sessionId)).find((id) => id !== null) ??
      sessionId;
    const canonicalKey = entryKeyFor(mergedPersona, mergedSessionId);
    if (!canonicalKey) return false;

    const mergedInitialSeq = Math.min(...matches.map((m) => m.entry.initialSeq));
    const mergedMinSessionsSeq = Math.max(
      input.minSessionsSeq,
      ...matches.map((m) => m.entry.minSessionsSeq),
    );

    const mergedCaptured = normalizeCapturedIdentity(
      primary.entry.captured,
      mergedPersona,
      mergedSessionId,
    );
    const baseOwner = primary.entry.capturedOwner ?? input.capturedOwner;
    const mergedOwner = normalizeCapturedOwner(baseOwner, mergedPersona, mergedSessionId);

    const rekeyedOrMerged = matches.length > 1 || primary.key !== canonicalKey;
    for (const m of matches) {
      store.pending.delete(m.key);
    }

    const updated: PendingDecommissionEntry = {
      authEpoch: input.authEpoch,
      personaKey: mergedPersona,
      sessionId: mergedSessionId,
      initialSeq: mergedInitialSeq,
      minSessionsSeq: mergedMinSessionsSeq,
      captured: mergedCaptured,
      capturedOwner: mergedOwner,
    };
    setBounded(store.pending, canonicalKey, updated);

    const identityExpanded =
      rekeyedOrMerged ||
      mergedPersona !== prevPersona ||
      normalizeKey(mergedSessionId) !== prevSessionNorm;
    return identityExpanded;
  }

  setBounded(store.pending, initialKey, {
    authEpoch: input.authEpoch,
    personaKey,
    sessionId,
    initialSeq: input.minSessionsSeq,
    minSessionsSeq: input.minSessionsSeq,
    captured: normalizeCapturedIdentity(input.captured, personaKey, sessionId),
    capturedOwner: normalizeCapturedOwner(input.capturedOwner, personaKey, sessionId),
  });
  return true;
}

/**
 * Records a target as retired after local authoritative teardown confirmation.
 * Non-permanent: any subsequent post-event `/api/v1/sessions` (with `refreshSeq >= minSessionsSeq`)
 * returning a live session for this target automatically un-retires it.
 */
export function markTargetRetiredDecommission(
  store: DecommissionReconcileStore,
  input: {
    authEpoch: number;
    personaKey: string;
    sessionId: string | null;
    minSessionsSeq: number;
  },
): boolean {
  const personaKey = normalizeKey(input.personaKey);
  const sessionId = trimOrNull(input.sessionId);
  const key = entryKeyFor(personaKey, sessionId);
  if (!key) return false;

  const identity = { personaKey, sessionId };
  let deletedPending = false;
  for (const [k, entry] of Array.from(store.pending.entries())) {
    if (entry.authEpoch === input.authEpoch && entriesShareIdentity(entry, identity)) {
      store.pending.delete(k);
      deletedPending = true;
    }
  }

  let hadExactRetired = false;
  let deletedOtherRetired = false;
  let effectiveMinSeq = input.minSessionsSeq;
  for (const [k, entry] of Array.from(store.retired.entries())) {
    if (entry.authEpoch === input.authEpoch && entriesShareIdentity(entry, identity)) {
      effectiveMinSeq = Math.max(effectiveMinSeq, entry.minSessionsSeq);
      if (
        k === key &&
        normalizeKey(entry.personaKey) === personaKey &&
        normalizeKey(entry.sessionId) === normalizeKey(sessionId)
      ) {
        hadExactRetired = true;
      } else {
        deletedOtherRetired = true;
      }
      store.retired.delete(k);
    }
  }

  setBounded(store.retired, key, {
    authEpoch: input.authEpoch,
    personaKey,
    sessionId,
    minSessionsSeq: effectiveMinSeq,
  });
  return !hadExactRetired || deletedPending || deletedOtherRetired;
}

/**
 * Clears ONLY retired markers for a target when an explicit live creation/restart WebSocket event
 * arrives (`session.spun_up`, `session.remodeled`, `session.restarted`). Preserves any in-flight
 * `pending` entry so the forced post-event `/api/v1/sessions` read still emits `confirmed_replaced`
 * and cleanly discards the captured prior incarnation's caches.
 */
export function clearRetiredDecommissionMarkersForTarget(
  store: DecommissionReconcileStore,
  authEpoch: number,
  query: TargetQuery,
): boolean {
  let changed = false;
  for (const [key, entry] of Array.from(store.retired.entries())) {
    if (entry.authEpoch !== authEpoch || entryMatchesQuery(entry, query, true)) {
      store.retired.delete(key);
      changed = true;
    }
  }
  return changed;
}

/**
 * Clears pending and retired markers for a target when a local `handleSpinUpSession` completes.
 */
export function clearDecommissionMarkersForTarget(
  store: DecommissionReconcileStore,
  authEpoch: number,
  query: TargetQuery,
): boolean {
  let changed = false;
  for (const [key, entry] of Array.from(store.pending.entries())) {
    if (entry.authEpoch !== authEpoch || entryMatchesQuery(entry, query, true)) {
      store.pending.delete(key);
      changed = true;
    }
  }
  for (const [key, entry] of Array.from(store.retired.entries())) {
    if (entry.authEpoch !== authEpoch || entryMatchesQuery(entry, query, true)) {
      store.retired.delete(key);
      changed = true;
    }
  }
  return changed;
}

export function isTargetPendingDecommission(
  store: DecommissionReconcileStore,
  authEpoch: number,
  query: TargetQuery,
): boolean {
  for (const entry of store.pending.values()) {
    if (entry.authEpoch === authEpoch && entryMatchesQuery(entry, query, false)) {
      return true;
    }
  }
  return false;
}

export function isTargetRetiredDecommission(
  store: DecommissionReconcileStore,
  authEpoch: number,
  query: TargetQuery,
): boolean {
  for (const entry of store.retired.values()) {
    if (entry.authEpoch === authEpoch && entryMatchesQuery(entry, query, false)) {
      return true;
    }
  }
  return false;
}

/**
 * Returns `true` when at least one pending decommission target exists in `authEpoch`.
 */
export function hasPendingDecommissionInEpoch(
  store: DecommissionReconcileStore,
  authEpoch: number,
): boolean {
  for (const entry of store.pending.values()) {
    if (entry.authEpoch === authEpoch) {
      return true;
    }
  }
  return false;
}

/**
 * Returns `true` when at least one retired decommission target exists in `authEpoch`.
 */
export function hasRetiredDecommissionInEpoch(
  store: DecommissionReconcileStore,
  authEpoch: number,
): boolean {
  for (const entry of store.retired.values()) {
    if (entry.authEpoch === authEpoch) {
      return true;
    }
  }
  return false;
}

export function isTargetPendingOrRetiredDecommission(
  store: DecommissionReconcileStore,
  authEpoch: number,
  query: TargetQuery,
): boolean {
  return (
    isTargetPendingDecommission(store, authEpoch, query) ||
    isTargetRetiredDecommission(store, authEpoch, query)
  );
}

export type ReconcileDecommissionAction =
  | { kind: "confirmed_gone"; entry: PendingDecommissionEntry }
  | {
      kind: "confirmed_replaced";
      entry: PendingDecommissionEntry;
      replacement: DiscoveredSessionSummary;
    }
  | {
      kind: "still_live";
      entry: PendingDecommissionEntry;
      session: DiscoveredSessionSummary;
    };

export interface ReconcileSessionsSnapshotResult {
  actions: ReconcileDecommissionAction[];
  /** Live sessions that reappeared after being previously marked retired (need roster sync). */
  unretiredSessions: DiscoveredSessionSummary[];
  changed: boolean;
}

/**
 * Reconciles pending and retired decommission entries against a strictly post-event,
 * authoritative HTTP 200 `/api/v1/sessions` snapshot.
 */
export function reconcileSessionsSnapshot(
  store: DecommissionReconcileStore,
  input: {
    authEpoch: number;
    refreshSeq: number;
    sessions: readonly DiscoveredSessionSummary[];
  },
): ReconcileSessionsSnapshotResult {
  const actions: ReconcileDecommissionAction[] = [];
  const unretiredSessions: DiscoveredSessionSummary[] = [];
  let changed = false;

  // 1. Auto-unretire any previously retired target that now has a live session in `/api/v1/sessions`,
  //    provided this snapshot is not pre-retirement and no newer pending teardown is in flight.
  for (const [key, entry] of Array.from(store.retired.entries())) {
    if (entry.authEpoch !== input.authEpoch) {
      store.retired.delete(key);
      changed = true;
      continue;
    }
    if (input.refreshSeq < entry.minSessionsSeq) {
      continue;
    }
    const hasMatchingPending = Array.from(store.pending.values()).some(
      (pending) =>
        pending.authEpoch === input.authEpoch && entriesShareIdentity(pending, entry),
    );
    if (hasMatchingPending) {
      continue;
    }
    const matched = findMatchingSessionForTarget(
      input.sessions,
      entry.personaKey,
      entry.sessionId,
    );
    if (matched) {
      store.retired.delete(key);
      unretiredSessions.push(matched);
      changed = true;
    }
  }

  // 2. Reconcile pending decommissions ONLY when this snapshot started strictly after the event.
  for (const [key, entry] of Array.from(store.pending.entries())) {
    if (entry.authEpoch !== input.authEpoch) {
      store.pending.delete(key);
      changed = true;
      continue;
    }
    if (input.refreshSeq < entry.minSessionsSeq) {
      continue;
    }
    const matched = findMatchingSessionForTarget(
      input.sessions,
      entry.personaKey,
      entry.sessionId,
    );
    store.pending.delete(key);
    changed = true;

    let deletedMatchingRetired = false;
    for (const [rKey, rEntry] of Array.from(store.retired.entries())) {
      if (rEntry.authEpoch === input.authEpoch && entriesShareIdentity(rEntry, entry)) {
        store.retired.delete(rKey);
        deletedMatchingRetired = true;
      }
    }

    if (!matched) {
      const canonicalKey = entryKeyFor(entry.personaKey, entry.sessionId) || key;
      setBounded(store.retired, canonicalKey, {
        authEpoch: entry.authEpoch,
        personaKey: entry.personaKey,
        sessionId: entry.sessionId,
        minSessionsSeq: input.refreshSeq,
      });
      actions.push({ kind: "confirmed_gone", entry });
    } else if (isReplacementForCaptured(matched, entry.captured)) {
      actions.push({ kind: "confirmed_replaced", entry, replacement: matched });
    } else {
      if (deletedMatchingRetired) {
        unretiredSessions.push(matched);
      }
      actions.push({ kind: "still_live", entry, session: matched });
    }
  }

  return { actions, unretiredSessions, changed };
}
