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
 *   `acp_transcript_epoch`, `session_protocol`, or `hosted_launch.hydration_generation`, or any
 *   reappearance after confirmed absence) automatically un-retires the target with zero reload.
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

export interface CapturedSessionIdentity {
  personaKey: string;
  sessionId: string | null;
  sessionProtocol: SessionProtocolKind | null;
  acpSessionId: string | null;
  acpTranscriptEpoch: string | null;
  hostedHydrationGeneration: string | null;
}

export interface PendingDecommissionEntry {
  authEpoch: number;
  personaKey: string;
  sessionId: string | null;
  /** Minimum `sessionsRefreshSeq` strictly greater than the invalidation sequence at WS arrival. */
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
  retiredIdentity: CapturedSessionIdentity;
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
  if (a.authEpoch !== b.authEpoch || a.agentKey !== b.agentKey || a.sessionId !== b.sessionId) {
    return false;
  }
  if (a.sessionProtocol != null && b.sessionProtocol != null && a.sessionProtocol !== b.sessionProtocol) {
    return false;
  }
  if (a.acpSessionId != null && b.acpSessionId != null && a.acpSessionId !== b.acpSessionId) {
    return false;
  }
  if (
    a.acpTranscriptEpoch != null &&
    b.acpTranscriptEpoch != null &&
    a.acpTranscriptEpoch !== b.acpTranscriptEpoch
  ) {
    return false;
  }
  return true;
}

export function isSameIncarnationAsCaptured(
  session: DiscoveredSessionSummary,
  captured: CapturedSessionIdentity,
): boolean {
  const sessionId = trimOrNull(session.id);
  if (captured.sessionId && sessionId && sessionId !== captured.sessionId) {
    return false;
  }
  const nextProtocol = session.session_protocol ?? null;
  if (captured.sessionProtocol && nextProtocol && nextProtocol !== captured.sessionProtocol) {
    return false;
  }
  const nextAcpSessionId = trimOrNull(session.acp_session_id);
  if (captured.acpSessionId && nextAcpSessionId && nextAcpSessionId !== captured.acpSessionId) {
    return false;
  }
  const nextEpoch = trimOrNull(session.acp_transcript_epoch);
  if (captured.acpTranscriptEpoch && nextEpoch && nextEpoch !== captured.acpTranscriptEpoch) {
    return false;
  }
  // An ACP session rolled back to a Native PTY row (omitted `session_protocol` and null ACP
  // metadata) is a new incarnation, not the prior ACP incarnation.
  if (
    captured.sessionProtocol === "acp_v1_stdio" &&
    nextProtocol === null &&
    nextAcpSessionId === null &&
    nextEpoch === null
  ) {
    return false;
  }
  const nextHydrationGen = trimOrNull(session.hosted_launch?.hydration_generation);
  if (
    captured.hostedHydrationGeneration &&
    nextHydrationGen &&
    nextHydrationGen !== captured.hostedHydrationGeneration
  ) {
    return false;
  }
  return true;
}

export function isReplacementForCaptured(
  session: DiscoveredSessionSummary,
  captured: CapturedSessionIdentity,
): boolean {
  const sessionId = trimOrNull(session.id);
  const sessionPersona = normalizeKey(session.persona);
  const matchesSlot =
    Boolean(captured.sessionId && sessionId && sessionId === captured.sessionId) ||
    Boolean(captured.personaKey && sessionPersona && sessionPersona === captured.personaKey);
  if (!matchesSlot) return false;
  return !isSameIncarnationAsCaptured(session, captured);
}

export function findMatchingSessionForTarget(
  sessions: readonly DiscoveredSessionSummary[],
  personaKey: string,
  sessionId: string | null,
): DiscoveredSessionSummary | null {
  const normSessionId = trimOrNull(sessionId);
  if (normSessionId) {
    const byId = sessions.find((s) => trimOrNull(s.id) === normSessionId);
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
): boolean {
  const qPersona = normalizeKey(query.personaKey);
  const qSessionId = normalizeKey(query.sessionId);
  const qTarget = normalizeKey(query.targetId);
  const ePersona = normalizeKey(entry.personaKey);
  const eSessionId = normalizeKey(entry.sessionId);

  if (ePersona && (qPersona === ePersona || qTarget === ePersona)) {
    return true;
  }
  if (eSessionId && (qSessionId === eSessionId || qTarget === eSessionId)) {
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
 * Duplicate teardown events preserve the original captured prior identity while advancing
 * `minSessionsSeq` so reconciliation still waits for a strictly post-event read.
 */
export function registerPendingDecommission(
  store: DecommissionReconcileStore,
  input: RegisterPendingDecommissionInput,
): boolean {
  const personaKey = normalizeKey(input.personaKey);
  const sessionId = trimOrNull(input.sessionId);
  const key = entryKeyFor(personaKey, sessionId);
  if (!key) return false;

  const existing = store.pending.get(key);
  if (existing && existing.authEpoch === input.authEpoch) {
    existing.minSessionsSeq = Math.max(existing.minSessionsSeq, input.minSessionsSeq);
    if (!existing.sessionId && sessionId) {
      existing.sessionId = sessionId;
    }
    return false;
  }

  setBounded(store.pending, key, {
    authEpoch: input.authEpoch,
    personaKey,
    sessionId,
    minSessionsSeq: input.minSessionsSeq,
    captured: {
      ...input.captured,
      personaKey: personaKey || input.captured.personaKey,
      sessionId: input.captured.sessionId ?? sessionId,
    },
    capturedOwner: input.capturedOwner ? { ...input.capturedOwner } : null,
  });
  return true;
}

/**
 * Records a target as retired after local authoritative teardown confirmation.
 * Non-permanent: any subsequent post-event `/api/v1/sessions` returning a live session for
 * this target automatically un-retires it.
 */
export function markTargetRetiredDecommission(
  store: DecommissionReconcileStore,
  input: {
    authEpoch: number;
    personaKey: string;
    sessionId: string | null;
    retiredIdentity: CapturedSessionIdentity;
  },
): boolean {
  const personaKey = normalizeKey(input.personaKey);
  const sessionId = trimOrNull(input.sessionId);
  const key = entryKeyFor(personaKey, sessionId);
  if (!key) return false;
  store.pending.delete(key);
  const had = store.retired.has(key);
  setBounded(store.retired, key, {
    authEpoch: input.authEpoch,
    personaKey,
    sessionId,
    retiredIdentity: input.retiredIdentity,
  });
  return !had;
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
    if (entry.authEpoch !== authEpoch || entryMatchesQuery(entry, query)) {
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
    if (entry.authEpoch !== authEpoch || entryMatchesQuery(entry, query)) {
      store.pending.delete(key);
      changed = true;
    }
  }
  for (const [key, entry] of Array.from(store.retired.entries())) {
    if (entry.authEpoch !== authEpoch || entryMatchesQuery(entry, query)) {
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
    if (entry.authEpoch === authEpoch && entryMatchesQuery(entry, query)) {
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
    if (entry.authEpoch === authEpoch && entryMatchesQuery(entry, query)) {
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

  // 1. Auto-unretire any previously retired target that now has a live session in `/api/v1/sessions`.
  for (const [key, entry] of Array.from(store.retired.entries())) {
    if (entry.authEpoch !== input.authEpoch) {
      store.retired.delete(key);
      changed = true;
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

    if (!matched) {
      setBounded(store.retired, key, {
        authEpoch: entry.authEpoch,
        personaKey: entry.personaKey,
        sessionId: entry.sessionId,
        retiredIdentity: entry.captured,
      });
      actions.push({ kind: "confirmed_gone", entry });
    } else if (isReplacementForCaptured(matched, entry.captured)) {
      store.retired.delete(key);
      actions.push({ kind: "confirmed_replaced", entry, replacement: matched });
    } else {
      store.retired.delete(key);
      actions.push({ kind: "still_live", entry, session: matched });
    }
  }

  return { actions, unretiredSessions, changed };
}
