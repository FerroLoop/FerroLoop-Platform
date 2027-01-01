/**
 * Pure, vendor-neutral ACP transcript state helpers:
 * - Stable React row keying across streaming and tail eviction (`entry_key`).
 * - Incarnation fencing across switching, reconnect, Resume/restart (same `acp_session_id`,
 *   new `transcript_epoch`, non-globally-monotonic `transcript_revision`), and replacement.
 * - Tail-eviction-resilient unread tracking for background ACP sessions.
 * - Structured parsing for S5 uncertain permission fences and 503 unavailable reasons.
 */

import type {
  AcpTranscriptAvailability,
  AcpUncertainPermissionFence,
  SessionProtocolKind,
  SessionTranscriptResponse,
  TranscriptTurn,
} from "../types/api";

const MAX_TRACKED_SESSIONS = 64;
const MAX_RETIRED_EPOCHS = 64;
const MAX_SEEN_ENTRY_KEYS = 512;

function trimOrNull(value: unknown): string | null {
  if (typeof value !== "string") return null;
  const trimmed = value.trim();
  return trimmed.length > 0 ? trimmed : null;
}

function finiteNonNegativeIntOrNull(value: unknown): number | null {
  if (typeof value !== "number" || !Number.isFinite(value) || value < 0) {
    return null;
  }
  return Math.floor(value);
}

/**
 * Stable display key for a rendered transcript turn row.
 * Uses the Hub-issued opaque `entry_key` on ACP turns so DOM nodes remain mounted across
 * streaming chunk updates and tail eviction (where `turn.index` shifts); falls back to the
 * legacy native `${index}-${created_at}` key when `entry_key` is absent.
 */
export function getTranscriptTurnKey(turn: TranscriptTurn): string {
  const entryKey = trimOrNull(turn.entry_key);
  if (entryKey) {
    return entryKey;
  }
  return `${turn.index}-${turn.created_at ?? ""}`;
}

/** Returns `true` when at least one turn carries an ACP opaque `entry_key`. */
export function hasAcpEntryKeys(turns: readonly TranscriptTurn[]): boolean {
  return turns.some((turn) => trimOrNull(turn.entry_key) !== null);
}

export interface AcpTranscriptExpectedTarget {
  sessionId: string | null;
  sessionProtocol?: SessionProtocolKind | null;
  acpSessionId?: string | null;
  /** `undefined` = unknown (not reported by `/sessions`); `null` = stopped/native; string = live epoch. */
  acpTranscriptEpoch?: string | null | undefined;
}

export interface AcpTranscriptWatermark {
  resolvedSessionId: string | null;
  acpSessionId: string | null;
  transcriptEpoch: string | null;
  transcriptRevision: number | null;
}

export interface AcpSessionIncarnationState {
  sessionId: string;
  sessionProtocol: SessionProtocolKind | null;
  acpSessionId: string | null;
  currentEpoch: string | null;
  watermark: AcpTranscriptWatermark | null;
  /** Epochs already superseded for this session; late responses carrying them are rejected. */
  retiredEpochs: Set<string>;
}

export interface AcpIncarnationTracker {
  /** Per-`sessionId` incarnation store shared across foreground and background reads. */
  sessions: Map<string, AcpSessionIncarnationState>;
}

export function createAcpIncarnationTracker(): AcpIncarnationTracker {
  return {
    sessions: new Map<string, AcpSessionIncarnationState>(),
  };
}

function touchSessionState(
  tracker: AcpIncarnationTracker,
  sessionId: string,
): AcpSessionIncarnationState | undefined {
  const existing = tracker.sessions.get(sessionId);
  if (!existing) return undefined;
  tracker.sessions.delete(sessionId);
  tracker.sessions.set(sessionId, existing);
  return existing;
}

function getOrCreateSessionState(
  tracker: AcpIncarnationTracker,
  sessionId: string,
): { state: AcpSessionIncarnationState; created: boolean } {
  const existing = touchSessionState(tracker, sessionId);
  if (existing) {
    return { state: existing, created: false };
  }
  const state: AcpSessionIncarnationState = {
    sessionId,
    sessionProtocol: null,
    acpSessionId: null,
    currentEpoch: null,
    watermark: null,
    retiredEpochs: new Set<string>(),
  };
  tracker.sessions.set(sessionId, state);
  if (tracker.sessions.size > MAX_TRACKED_SESSIONS) {
    const oldest = tracker.sessions.keys().next().value;
    if (oldest !== undefined) {
      tracker.sessions.delete(oldest);
    }
  }
  return { state, created: true };
}

function isSessionEpochRetired(
  state: AcpSessionIncarnationState | undefined,
  epoch: string | null | undefined,
): boolean {
  const normalized = trimOrNull(epoch);
  if (!state || !normalized) return false;
  return state.retiredEpochs.has(normalized);
}

function retireSessionEpoch(
  state: AcpSessionIncarnationState | undefined,
  epoch: string | null | undefined,
): void {
  const normalized = trimOrNull(epoch);
  if (!state || !normalized) return;
  if (state.retiredEpochs.has(normalized)) return;
  state.retiredEpochs.add(normalized);
  if (state.retiredEpochs.size > MAX_RETIRED_EPOCHS) {
    const oldest = state.retiredEpochs.values().next().value;
    if (oldest !== undefined) {
      state.retiredEpochs.delete(oldest);
    }
  }
}

export function resetAcpIncarnationTracker(tracker: AcpIncarnationTracker): void {
  tracker.sessions.clear();
}

export function clearSessionIncarnation(
  tracker: AcpIncarnationTracker,
  sessionId: string | null | undefined,
): void {
  const normalized = trimOrNull(sessionId);
  if (!normalized) return;
  tracker.sessions.delete(normalized);
}

export interface ObserveSessionIncarnationInput {
  sessionId: string | null;
  sessionProtocol?: SessionProtocolKind | null;
  acpSessionId?: string | null;
  /** `undefined` when omitted by older servers/fixtures; `null` when explicitly stopped or native. */
  acpTranscriptEpoch?: string | null | undefined;
}

export interface ObserveSessionIncarnationResult {
  changed: boolean;
  /** Resolved epoch to place on `TranscriptReadOwner` (never regresses to a retired epoch). */
  effectiveEpoch: string | null;
}

/**
 * Reconciles a `/api/v1/sessions` observation against the per-session tracker without ever
 * regressing to a retired epoch (e.g., if a fresher `/transcript` read already observed `epoch-2`
 * while a stale `/sessions` cache still reports `epoch-1`), and without disturbing other tracked
 * sessions when switching views.
 */
export function observeSessionIncarnation(
  tracker: AcpIncarnationTracker,
  input: ObserveSessionIncarnationInput,
): ObserveSessionIncarnationResult {
  const nextSessionId = trimOrNull(input.sessionId);
  const nextProtocol = input.sessionProtocol ?? null;
  const nextAcpSessionId = trimOrNull(input.acpSessionId);
  const hasExplicitEpoch = input.acpTranscriptEpoch !== undefined;
  const rawNextEpoch = trimOrNull(input.acpTranscriptEpoch);

  if (!nextSessionId) {
    return {
      changed: false,
      effectiveEpoch: nextProtocol === "acp_v1_stdio" ? rawNextEpoch : null,
    };
  }

  const { state, created } = getOrCreateSessionState(tracker, nextSessionId);

  if (created) {
    state.sessionProtocol = nextProtocol;
    state.acpSessionId = nextAcpSessionId;
    state.currentEpoch = nextProtocol === "acp_v1_stdio" ? rawNextEpoch : null;
    return { changed: true, effectiveEpoch: state.currentEpoch };
  }

  const protocolChanged =
    state.sessionProtocol !== null &&
    nextProtocol !== null &&
    state.sessionProtocol !== nextProtocol;
  const acpSessionChanged =
    state.acpSessionId !== null &&
    nextAcpSessionId !== null &&
    state.acpSessionId !== nextAcpSessionId;

  if (protocolChanged || acpSessionChanged) {
    // Same `sessionId`, but its protocol or underlying `acp_session_id` changed (in-place
    // replacement or rollback): retire the superseded incarnation's epoch.
    retireSessionEpoch(state, state.currentEpoch);
    retireSessionEpoch(state, state.watermark?.transcriptEpoch);
    state.sessionProtocol = nextProtocol;
    state.acpSessionId = nextAcpSessionId;
    state.watermark = null;
    if (nextProtocol === "acp_v1_stdio") {
      state.currentEpoch =
        rawNextEpoch && !isSessionEpochRetired(state, rawNextEpoch) ? rawNextEpoch : null;
    } else {
      state.currentEpoch = null;
    }
    return { changed: true, effectiveEpoch: state.currentEpoch };
  }

  // Same session/protocol/acpSessionId — check if metadata enriched or epoch advanced/stopped.
  if (state.sessionProtocol === null && nextProtocol !== null) {
    state.sessionProtocol = nextProtocol;
  }
  if (state.acpSessionId === null && nextAcpSessionId !== null) {
    state.acpSessionId = nextAcpSessionId;
  }

  if (nextProtocol !== "acp_v1_stdio" && state.sessionProtocol !== "acp_v1_stdio") {
    state.currentEpoch = null;
    return { changed: false, effectiveEpoch: null };
  }

  if (!hasExplicitEpoch) {
    return { changed: false, effectiveEpoch: state.currentEpoch };
  }

  if (rawNextEpoch === null) {
    // Session explicitly reports no live ACP driver (stopped).
    if (state.currentEpoch !== null || state.watermark !== null) {
      retireSessionEpoch(state, state.currentEpoch);
      retireSessionEpoch(state, state.watermark?.transcriptEpoch);
      state.currentEpoch = null;
      state.watermark = null;
      return { changed: true, effectiveEpoch: null };
    }
    return { changed: false, effectiveEpoch: null };
  }

  if (rawNextEpoch === state.currentEpoch) {
    return { changed: false, effectiveEpoch: state.currentEpoch };
  }

  if (isSessionEpochRetired(state, rawNextEpoch)) {
    // Stale `/sessions` observation carrying an already-superseded epoch — do not regress.
    return { changed: false, effectiveEpoch: state.currentEpoch };
  }

  // Fresh epoch (spin-up, cold-boot Load, or explicit Resume restart on same acp_session_id).
  retireSessionEpoch(state, state.currentEpoch);
  retireSessionEpoch(state, state.watermark?.transcriptEpoch);
  state.currentEpoch = rawNextEpoch;
  state.watermark = null;
  return { changed: true, effectiveEpoch: rawNextEpoch };
}

export type AcpTranscriptRejectReason =
  | "session_mismatch"
  | "protocol_mismatch"
  | "acp_session_mismatch"
  | "retired_epoch"
  | "stale_revision";

export interface AcpTranscriptAcceptResult {
  accepted: true;
  isAcpResponse: boolean;
  epochChanged: boolean;
  resolvedSessionId: string | null;
  acpSessionId: string | null;
  transcriptEpoch: string | null;
  transcriptRevision: number | null;
  availability: AcpTranscriptAvailability | null;
  truncated: boolean;
  totalTurns: number | null;
}

export interface AcpTranscriptRejectResult {
  accepted: false;
  reason: AcpTranscriptRejectReason;
}

export type AcpTranscriptEvaluation = AcpTranscriptAcceptResult | AcpTranscriptRejectResult;

/**
 * Validates and commits a `200 OK` transcript response against `(resolved_session_id,
 * acp_session_id, transcript_epoch, transcript_revision)`.
 *
 * Key invariants:
 * - Rejects stale lower `transcript_revision` within the SAME `(resolved_session_id,
 *   acp_session_id, transcript_epoch)`.
 * - ACCEPTS a lower `transcript_revision` when `transcript_epoch` advances to a fresh
 *   (non-retired) epoch (e.g., explicit `Resume` restart on the same `acp_session_id`).
 * - Rejects late responses carrying any retired `transcript_epoch`.
 * - Rejects protocol-mismatched payloads so old native archive text can never merge into an ACP
 *   replacement, and retired ACP payloads can never bleed into a native rollback.
 */
export function evaluateAcpTranscriptResponse(
  tracker: AcpIncarnationTracker,
  expected: AcpTranscriptExpectedTarget,
  response: SessionTranscriptResponse,
): AcpTranscriptEvaluation {
  const expectedSessionId = trimOrNull(expected.sessionId);
  const expectedProtocol = expected.sessionProtocol ?? null;
  const expectedAcpSessionId = trimOrNull(expected.acpSessionId);
  const expectedEpoch = trimOrNull(expected.acpTranscriptEpoch);
  const resolvedSessionId = trimOrNull(response.resolved_session_id);
  const responseAcpSessionId = trimOrNull(response.acp_session_id);
  const responseEpoch = trimOrNull(response.transcript_epoch);
  const responseRevision = finiteNonNegativeIntOrNull(response.transcript_revision);
  const availability: AcpTranscriptAvailability | null =
    response.transcript_availability === "available" ||
    response.transcript_availability === "partial"
      ? response.transcript_availability
      : null;
  const truncated = response.transcript_truncated === true;
  const totalTurns = finiteNonNegativeIntOrNull(response.total_turns);

  if (resolvedSessionId && expectedSessionId && resolvedSessionId !== expectedSessionId) {
    return { accepted: false, reason: "session_mismatch" };
  }

  const isAcpResponse = Boolean(
    responseAcpSessionId ||
      responseEpoch ||
      availability !== null ||
      response.transcript_truncated !== undefined ||
      responseRevision !== null,
  );

  // Never allow native archive JSON to populate an active ACP replacement, or retired ACP JSON
  // to populate a native session.
  if (expectedProtocol === "acp_v1_stdio" && !isAcpResponse) {
    return { accepted: false, reason: "protocol_mismatch" };
  }
  if (expectedProtocol === "native" && isAcpResponse) {
    return { accepted: false, reason: "protocol_mismatch" };
  }

  if (expectedAcpSessionId && responseAcpSessionId && responseAcpSessionId !== expectedAcpSessionId) {
    return { accepted: false, reason: "acp_session_mismatch" };
  }

  if (!isAcpResponse) {
    return {
      accepted: true,
      isAcpResponse: false,
      epochChanged: false,
      resolvedSessionId,
      acpSessionId: null,
      transcriptEpoch: null,
      transcriptRevision: null,
      availability: null,
      truncated: false,
      totalTurns,
    };
  }

  const effectiveSessionKey = resolvedSessionId ?? expectedSessionId;
  const existingState = effectiveSessionKey
    ? touchSessionState(tracker, effectiveSessionKey)
    : undefined;

  if (responseEpoch && isSessionEpochRetired(existingState, responseEpoch)) {
    return { accepted: false, reason: "retired_epoch" };
  }

  const prev = existingState?.watermark ?? null;
  const effectiveResolvedId = effectiveSessionKey ?? prev?.resolvedSessionId ?? null;
  const effectiveAcpId =
    responseAcpSessionId ?? expectedAcpSessionId ?? existingState?.acpSessionId ?? prev?.acpSessionId ?? null;
  const nonRetiredExpectedEpoch =
    expectedEpoch && !isSessionEpochRetired(existingState, expectedEpoch) ? expectedEpoch : null;
  const prevEpoch = prev?.transcriptEpoch ?? existingState?.currentEpoch ?? nonRetiredExpectedEpoch;

  const sameSession =
    !prev ||
    ((prev.resolvedSessionId === null ||
      effectiveResolvedId === null ||
      prev.resolvedSessionId === effectiveResolvedId) &&
      (prev.acpSessionId === null ||
        effectiveAcpId === null ||
        prev.acpSessionId === effectiveAcpId));

  const sameEpoch =
    responseEpoch !== null
      ? prevEpoch === null || prevEpoch === responseEpoch
      : prevEpoch === null;

  if (prev && sameSession && sameEpoch) {
    if (
      responseRevision !== null &&
      prev.transcriptRevision !== null &&
      responseRevision < prev.transcriptRevision
    ) {
      return { accepted: false, reason: "stale_revision" };
    }
  }

  const epochChanged = Boolean(
    !sameSession || (responseEpoch !== null && prevEpoch !== null && responseEpoch !== prevEpoch),
  );

  const state = effectiveSessionKey
    ? getOrCreateSessionState(tracker, effectiveSessionKey).state
    : undefined;

  if (state) {
    if (epochChanged) {
      retireSessionEpoch(state, prevEpoch);
      retireSessionEpoch(state, state.currentEpoch);
    }
    state.sessionProtocol = "acp_v1_stdio";
    if (effectiveAcpId) state.acpSessionId = effectiveAcpId;
    if (responseEpoch) {
      state.currentEpoch = responseEpoch;
    } else if (!state.currentEpoch && nonRetiredExpectedEpoch) {
      state.currentEpoch = nonRetiredExpectedEpoch;
    }
    state.watermark = {
      resolvedSessionId: effectiveResolvedId,
      acpSessionId: effectiveAcpId,
      transcriptEpoch: responseEpoch ?? state.currentEpoch,
      transcriptRevision:
        !epochChanged && prev && prev.transcriptRevision !== null && responseRevision !== null
          ? Math.max(prev.transcriptRevision, responseRevision)
          : responseRevision,
    };
  }

  const finalEpoch = state?.watermark?.transcriptEpoch ?? responseEpoch ?? nonRetiredExpectedEpoch;
  const finalRevision =
    state?.watermark?.transcriptRevision ??
    (!epochChanged && prev && prev.transcriptRevision !== null && responseRevision !== null
      ? Math.max(prev.transcriptRevision, responseRevision)
      : responseRevision);

  return {
    accepted: true,
    isAcpResponse: true,
    epochChanged,
    resolvedSessionId: effectiveResolvedId,
    acpSessionId: effectiveAcpId,
    transcriptEpoch: finalEpoch,
    transcriptRevision: finalRevision,
    availability,
    truncated,
    totalTurns,
  };
}

export interface AcpTranscriptErrorEvaluation {
  accepted: boolean;
  epochChanged: boolean;
  reason?: AcpTranscriptRejectReason;
  resolvedSessionId?: string | null;
  acpSessionId?: string | null;
  transcriptEpoch?: string | null;
}

/**
 * Validates an ACP `503 transcript_unavailable` payload carrying optional live incarnation
 * identity (`resolved_session_id`, `acp_session_id`, `transcript_epoch`) so stale pre-restart
 * 503s cannot clobber a newer epoch or replacement session.
 */
export function evaluateAcpTranscriptError(
  tracker: AcpIncarnationTracker,
  expected: AcpTranscriptExpectedTarget,
  details: Record<string, unknown> | undefined,
): AcpTranscriptErrorEvaluation {
  if (!details) {
    return { accepted: true, epochChanged: false };
  }
  const expectedSessionId = trimOrNull(expected.sessionId);
  const expectedProtocol = expected.sessionProtocol ?? null;
  const expectedAcpSessionId = trimOrNull(expected.acpSessionId);
  const expectedEpoch = trimOrNull(expected.acpTranscriptEpoch);
  const errorResolvedId = trimOrNull(details.resolved_session_id);
  const errorAcpId = trimOrNull(details.acp_session_id);
  const errorEpoch = trimOrNull(details.transcript_epoch);

  if (errorResolvedId && expectedSessionId && errorResolvedId !== expectedSessionId) {
    return { accepted: false, epochChanged: false, reason: "session_mismatch" };
  }
  if (expectedProtocol === "native" && (errorAcpId || errorEpoch)) {
    return { accepted: false, epochChanged: false, reason: "protocol_mismatch" };
  }
  if (errorAcpId && expectedAcpSessionId && errorAcpId !== expectedAcpSessionId) {
    return { accepted: false, epochChanged: false, reason: "acp_session_mismatch" };
  }
  const effectiveSessionKey = errorResolvedId ?? expectedSessionId;
  const existingState = effectiveSessionKey
    ? touchSessionState(tracker, effectiveSessionKey)
    : undefined;
  if (errorEpoch && isSessionEpochRetired(existingState, errorEpoch)) {
    return { accepted: false, epochChanged: false, reason: "retired_epoch" };
  }

  const nonRetiredExpectedEpoch =
    expectedEpoch && !isSessionEpochRetired(existingState, expectedEpoch) ? expectedEpoch : null;
  const prevEpoch =
    existingState?.watermark?.transcriptEpoch ??
    existingState?.currentEpoch ??
    nonRetiredExpectedEpoch;
  const epochChanged = Boolean(errorEpoch && prevEpoch && errorEpoch !== prevEpoch);

  if (effectiveSessionKey && (errorEpoch || errorAcpId)) {
    const { state } = getOrCreateSessionState(tracker, effectiveSessionKey);
    state.sessionProtocol = "acp_v1_stdio";
    if (errorAcpId) state.acpSessionId = errorAcpId;
    if (epochChanged) {
      retireSessionEpoch(state, prevEpoch);
      retireSessionEpoch(state, state.currentEpoch);
      state.currentEpoch = errorEpoch;
      state.watermark = null;
    } else if (errorEpoch && !state.currentEpoch) {
      state.currentEpoch = errorEpoch;
    }
  }

  return {
    accepted: true,
    epochChanged,
    ...(errorResolvedId ? { resolvedSessionId: errorResolvedId } : {}),
    ...(errorAcpId ? { acpSessionId: errorAcpId } : {}),
    ...(errorEpoch ? { transcriptEpoch: errorEpoch } : {}),
  };
}

export interface AcpSeenCursor {
  sessionId: string | null;
  acpSessionId: string | null;
  transcriptEpoch: string | null;
  /** `entry_key` of the newest user-directed assistant turn observed when last seen (null if 0). */
  lastSeenEntryKey: string | null;
  /** Bounded set of seen user-directed assistant `entry_key`s in this epoch. */
  seenEntryKeys: string[];
}

export interface AcpSeenIdentity {
  sessionId: string | null;
  acpSessionId: string | null;
  transcriptEpoch: string | null;
}

export function sameAcpSeenIdentity(a: AcpSeenIdentity | null | undefined, b: AcpSeenIdentity): boolean {
  return Boolean(
    a &&
      a.sessionId === b.sessionId &&
      a.acpSessionId === b.acpSessionId &&
      a.transcriptEpoch === b.transcriptEpoch,
  );
}

/**
 * Returns unseen user-directed assistant turns for an ACP transcript, resilient to tail eviction
 * where `turn.index` shifts down (and even when `lastSeenEntryKey` itself was evicted out of the
 * sliding window).
 *
 * Returns `[]` if no baseline cursor exists yet for this incarnation (first observation establishes
 * the baseline without badging historical turns).
 */
export function getUnseenAcpAssistantTurns(
  turns: readonly TranscriptTurn[],
  cursor: AcpSeenCursor | undefined,
  isUserDirectedAssistant: (turn: TranscriptTurn) => boolean,
): TranscriptTurn[] {
  if (!cursor) {
    return [];
  }
  const seenSet = new Set(cursor.seenEntryKeys);
  if (cursor.lastSeenEntryKey !== null) {
    const anchorIdx = turns.findIndex(
      (turn) => trimOrNull(turn.entry_key) === cursor.lastSeenEntryKey,
    );
    if (anchorIdx >= 0) {
      return turns.slice(anchorIdx + 1).filter((turn) => {
        if (!isUserDirectedAssistant(turn)) return false;
        const key = trimOrNull(turn.entry_key);
        return key ? !seenSet.has(key) : true;
      });
    }
  }
  // Either baseline was established at 0 assistant turns (`lastSeenEntryKey === null`),
  // or `lastSeenEntryKey` itself was tail-evicted from the window in this same epoch.
  return turns.filter((turn) => {
    if (!isUserDirectedAssistant(turn)) return false;
    const key = trimOrNull(turn.entry_key);
    return key ? !seenSet.has(key) : true;
  });
}

export function countUnseenAcpAssistantTurns(
  turns: readonly TranscriptTurn[],
  cursor: AcpSeenCursor | undefined,
  isUserDirectedAssistant: (turn: TranscriptTurn) => boolean,
): number {
  return getUnseenAcpAssistantTurns(turns, cursor, isUserDirectedAssistant).length;
}

/**
 * Builds an updated `AcpSeenCursor` marking all currently visible user-directed assistant turns
 * as seen for the given incarnation identity.
 */
export function markAcpTurnsSeen(
  identity: AcpSeenIdentity,
  turns: readonly TranscriptTurn[],
  prevCursor: AcpSeenCursor | undefined,
  isUserDirectedAssistant: (turn: TranscriptTurn) => boolean,
): AcpSeenCursor {
  const preservePriorKeys = sameAcpSeenIdentity(prevCursor, identity);
  const seenOrder: string[] = preservePriorKeys ? [...(prevCursor?.seenEntryKeys ?? [])] : [];
  const seenSet = new Set<string>(seenOrder);
  let lastSeenEntryKey: string | null = preservePriorKeys
    ? (prevCursor?.lastSeenEntryKey ?? null)
    : null;

  for (const turn of turns) {
    if (!isUserDirectedAssistant(turn)) continue;
    const key = trimOrNull(turn.entry_key);
    if (!key) continue;
    lastSeenEntryKey = key;
    if (!seenSet.has(key)) {
      seenSet.add(key);
      seenOrder.push(key);
    }
  }

  const trimmedKeys =
    seenOrder.length > MAX_SEEN_ENTRY_KEYS
      ? seenOrder.slice(seenOrder.length - MAX_SEEN_ENTRY_KEYS)
      : seenOrder;

  return {
    sessionId: identity.sessionId,
    acpSessionId: identity.acpSessionId,
    transcriptEpoch: identity.transcriptEpoch,
    lastSeenEntryKey,
    seenEntryKeys: trimmedKeys,
  };
}

export function parseUncertainPermissionFences(raw: unknown): AcpUncertainPermissionFence[] {
  if (!Array.isArray(raw)) return [];
  const out: AcpUncertainPermissionFence[] = [];
  for (const item of raw) {
    if (!item || typeof item !== "object") continue;
    const rec = item as Record<string, unknown>;
    const keyObj = rec.key && typeof rec.key === "object" ? (rec.key as Record<string, unknown>) : null;
    if (!keyObj) continue;
    const hostedSessionId = typeof keyObj.hosted_session_id === "string" ? keyObj.hosted_session_id : "";
    const vendorSessionId = typeof keyObj.vendor_session_id === "string" ? keyObj.vendor_session_id : "";
    const agentId = typeof keyObj.agent_id === "string" ? keyObj.agent_id : "";
    const generation = typeof keyObj.generation === "number" && Number.isFinite(keyObj.generation) ? keyObj.generation : 0;
    const turnId = typeof keyObj.turn_id === "string" ? keyObj.turn_id : "";
    const permissionId = typeof keyObj.permission_id === "string" ? keyObj.permission_id : "";
    const attemptId = typeof keyObj.attempt_id === "string" ? keyObj.attempt_id : "";
    if (!permissionId && !hostedSessionId) continue;
    out.push({
      key: {
        hosted_session_id: hostedSessionId,
        vendor_session_id: vendorSessionId,
        agent_id: agentId,
        generation,
        turn_id: turnId,
        permission_id: permissionId,
        attempt_id: attemptId,
      },
      decision: typeof rec.decision === "string" ? rec.decision : "",
      detail: typeof rec.detail === "string" ? rec.detail : "",
      latched_at_ms:
        typeof rec.latched_at_ms === "number" && Number.isFinite(rec.latched_at_ms)
          ? rec.latched_at_ms
          : 0,
    });
  }
  return out;
}

export function extractUncertainPermissionFencesCount(
  rawCount: unknown,
  fences: readonly AcpUncertainPermissionFence[],
): number {
  if (typeof rawCount === "number" && Number.isFinite(rawCount) && rawCount >= 0) {
    return Math.max(Math.floor(rawCount), fences.length);
  }
  return fences.length;
}

export function formatTranscriptUnavailableReason(reason: string | null | undefined): string {
  switch (trimOrNull(reason)) {
    case "protocol_integrity_fenced":
      return "History unavailable — session transcript is fenced after a protocol integrity error.";
    case "source_not_available":
      return "History unavailable — no live transcript source is attached.";
    case "unstable_or_unreadable":
      return "History unavailable — transcript snapshot is currently unreadable.";
    default:
      return "History unavailable";
  }
}
