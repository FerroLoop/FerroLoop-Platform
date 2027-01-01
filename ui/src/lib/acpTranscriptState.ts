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
const MAX_SEEN_KEYLESS_SIGNATURES = 512;

function keylessTurnSignature(turn: TranscriptTurn): string {
  return `${turn.created_at ?? ""}\0${turn.role}\0${turn.content}`;
}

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

function hashStringStable(input: string): string {
  let h1 = 0x811c9dc5;
  let h2 = 0x9e3779b9;
  for (let i = 0; i < input.length; i += 1) {
    const ch = input.charCodeAt(i);
    h1 ^= ch;
    h1 = Math.imul(h1, 0x01000193);
    h2 ^= ch + ((i & 0xff) << 1);
    h2 = Math.imul(h2, 0x85ebca6b);
  }
  return `${(h1 >>> 0).toString(16).padStart(8, "0")}${(h2 >>> 0).toString(16).padStart(8, "0")}`;
}

function settledKeylessAcpSignature(turn: TranscriptTurn): string {
  const toolCallsPayload = Array.isArray(turn.tool_calls)
    ? turn.tool_calls
        .map((call) => {
          const args =
            call.arguments !== undefined
              ? (() => {
                  try {
                    return JSON.stringify(call.arguments);
                  } catch {
                    return String(call.arguments);
                  }
                })()
              : "";
          return `${call.name}\x1f${args}`;
        })
        .join("\x1e")
    : "";
  return `${turn.created_at ?? ""}\0${turn.content}\0${turn.thinking ?? ""}\0${toolCallsPayload}`;
}

export interface TranscriptTurnKeyOptions {
  isAcp?: boolean;
  acpTranscriptEpoch?: string | null;
}

/**
 * Stable display key for a rendered transcript turn row.
 * - Keyed turns (ACP turns with Hub-issued `entry_key`) are namespaced as `entry:${entryKey}` so
 *   DOM nodes stay mounted across streaming and tail eviction and cannot collide with fallback
 *   or `work-run:` keys.
 * - Keyless ACP turns (`options?.isAcp === true` with omitted `entry_key`) are scoped by
 *   `(acpTranscriptEpoch, role)` and either a streaming marker (avoiding remounts as chunks grow)
 *   or a deterministic settled content digest (avoiding DOM rebinding across tail eviction).
 * - Native turns (`!options?.isAcp`) retain the backward-compatible `${index}-${created_at}` key.
 */
export function getTranscriptTurnKey(
  turn: TranscriptTurn,
  options?: TranscriptTurnKeyOptions,
): string {
  const entryKey = trimOrNull(turn.entry_key);
  if (entryKey) {
    return `entry:${entryKey}`;
  }
  if (options?.isAcp === true) {
    const epoch = trimOrNull(options.acpTranscriptEpoch) ?? "";
    const role = turn.role ?? "";
    if (turn.streaming === true) {
      return `acp-keyless:${epoch}:${role}:streaming:${turn.created_at ?? ""}`;
    }
    const digest = hashStringStable(settledKeylessAcpSignature(turn));
    return `acp-keyless:${epoch}:${role}:settled:${digest}`;
  }
  return `${turn.index}-${turn.created_at ?? ""}`;
}

/**
 * Assigns per-list deduplicated React keys for a rendered transcript snapshot, appending
 * `#2`, `#3`, ... on any duplicate base key (e.g., identical settled keyless ACP turns or
 * duplicate `entry_key`s) while avoiding collisions with keys that already end in `#N`.
 */
export function buildTranscriptTurnKeys(
  turns: readonly TranscriptTurn[],
  options?: TranscriptTurnKeyOptions,
): Map<TranscriptTurn, string> {
  const result = new Map<TranscriptTurn, string>();
  const seenCounts = new Map<string, number>();
  const assigned = new Set<string>();
  for (const turn of turns) {
    const base = getTranscriptTurnKey(turn, options);
    const prevCount = seenCounts.get(base) ?? 0;
    let nextCount = prevCount + 1;
    let candidate = nextCount === 1 ? base : `${base}#${nextCount}`;
    while (assigned.has(candidate)) {
      nextCount += 1;
      candidate = `${base}#${nextCount}`;
    }
    seenCounts.set(base, nextCount);
    assigned.add(candidate);
    result.set(turn, candidate);
  }
  return result;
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
  /** Last explicit `acp_transcript_epoch` observed from `/sessions` (or props); `undefined` until explicitly observed. */
  lastObservedSessionEpoch: string | null | undefined;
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
    lastObservedSessionEpoch: undefined,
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

/**
 * Returns `true` when `sessionId` is tracked and `acpTranscriptEpoch` is already in its
 * `retiredEpochs` set.
 */
export function isSessionSummaryRetired(
  tracker: AcpIncarnationTracker,
  sessionId: string | null | undefined,
  acpTranscriptEpoch: string | null | undefined,
): boolean {
  const normalizedSessionId = trimOrNull(sessionId);
  if (!normalizedSessionId) return false;
  return isSessionEpochRetired(tracker.sessions.get(normalizedSessionId), acpTranscriptEpoch);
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
  /** `true` only when an existing tracked non-null protocol or `acp_session_id` changed to a different non-null value (in-place replacement or rollback). */
  replaced: boolean;
  /** `true` only when a delayed observation carrying an already-retired epoch was rejected without mutating state. */
  rejected: boolean;
  /** Authoritative session protocol (never regresses on a rejected retired-epoch poll). */
  effectiveProtocol: SessionProtocolKind | null;
  /** Authoritative ACP session ID (never regresses on a rejected retired-epoch poll). */
  effectiveAcpSessionId: string | null;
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
      replaced: false,
      rejected: false,
      effectiveProtocol: nextProtocol,
      effectiveAcpSessionId: nextAcpSessionId,
      effectiveEpoch: nextProtocol === "acp_v1_stdio" ? rawNextEpoch : null,
    };
  }

  const { state, created } = getOrCreateSessionState(tracker, nextSessionId);

  if (created) {
    state.sessionProtocol = nextProtocol;
    state.acpSessionId = nextAcpSessionId;
    state.currentEpoch = nextProtocol === "acp_v1_stdio" ? rawNextEpoch : null;
    state.lastObservedSessionEpoch = hasExplicitEpoch ? rawNextEpoch : undefined;
    return {
      changed: true,
      replaced: false,
      rejected: false,
      effectiveProtocol: state.sessionProtocol,
      effectiveAcpSessionId: state.acpSessionId,
      effectiveEpoch: state.currentEpoch,
    };
  }

  if (rawNextEpoch && isSessionEpochRetired(state, rawNextEpoch)) {
    // Stale `/sessions` observation carrying an already-superseded epoch — reject without mutating state.
    return {
      changed: false,
      replaced: false,
      rejected: true,
      effectiveProtocol: state.sessionProtocol,
      effectiveAcpSessionId: state.acpSessionId,
      effectiveEpoch: state.currentEpoch,
    };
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
    state.sessionProtocol = nextProtocol ?? state.sessionProtocol;
    state.acpSessionId = nextAcpSessionId;
    state.watermark = null;
    if (state.sessionProtocol === "acp_v1_stdio") {
      state.currentEpoch =
        rawNextEpoch && !isSessionEpochRetired(state, rawNextEpoch) ? rawNextEpoch : null;
    } else {
      state.currentEpoch = null;
    }
    state.lastObservedSessionEpoch = hasExplicitEpoch
      ? rawNextEpoch && isSessionEpochRetired(state, rawNextEpoch)
        ? null
        : rawNextEpoch
      : undefined;
    return {
      changed: true,
      replaced: true,
      rejected: false,
      effectiveProtocol: state.sessionProtocol,
      effectiveAcpSessionId: state.acpSessionId,
      effectiveEpoch: state.currentEpoch,
    };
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
    if (hasExplicitEpoch) {
      state.lastObservedSessionEpoch = rawNextEpoch;
    }
    return {
      changed: false,
      replaced: false,
      rejected: false,
      effectiveProtocol: state.sessionProtocol,
      effectiveAcpSessionId: state.acpSessionId,
      effectiveEpoch: null,
    };
  }

  if (!hasExplicitEpoch) {
    return {
      changed: false,
      replaced: false,
      rejected: false,
      effectiveProtocol: state.sessionProtocol,
      effectiveAcpSessionId: state.acpSessionId,
      effectiveEpoch: state.currentEpoch,
    };
  }

  if (rawNextEpoch === null) {
    const hadObservedLiveSessionEpoch =
      state.currentEpoch !== null &&
      state.lastObservedSessionEpoch === state.currentEpoch;
    state.lastObservedSessionEpoch = null;
    if (hadObservedLiveSessionEpoch) {
      // `/sessions` previously observed a live epoch and now explicitly transitioned
      // `non-null -> null` (session stopped): retire the superseded epoch and clear watermark.
      retireSessionEpoch(state, state.currentEpoch);
      retireSessionEpoch(state, state.watermark?.transcriptEpoch);
      state.currentEpoch = null;
      state.watermark = null;
      return {
        changed: true,
        replaced: false,
        rejected: false,
        effectiveProtocol: state.sessionProtocol,
        effectiveAcpSessionId: state.acpSessionId,
        effectiveEpoch: null,
      };
    }
    // Unchanged stale `null` (or `undefined -> null`) while `/transcript` may have already
    // discovered a live epoch ahead of `/sessions` — preserve `state.currentEpoch`.
    return {
      changed: false,
      replaced: false,
      rejected: false,
      effectiveProtocol: state.sessionProtocol,
      effectiveAcpSessionId: state.acpSessionId,
      effectiveEpoch: state.currentEpoch,
    };
  }

  if (rawNextEpoch === state.currentEpoch) {
    state.lastObservedSessionEpoch = rawNextEpoch;
    return {
      changed: false,
      replaced: false,
      rejected: false,
      effectiveProtocol: state.sessionProtocol,
      effectiveAcpSessionId: state.acpSessionId,
      effectiveEpoch: state.currentEpoch,
    };
  }

  // Fresh epoch (spin-up, cold-boot Load, or explicit Resume restart on same acp_session_id).
  retireSessionEpoch(state, state.currentEpoch);
  retireSessionEpoch(state, state.watermark?.transcriptEpoch);
  state.currentEpoch = rawNextEpoch;
  state.lastObservedSessionEpoch = rawNextEpoch;
  state.watermark = null;
  return {
    changed: true,
    replaced: false,
    rejected: false,
    effectiveProtocol: state.sessionProtocol,
    effectiveAcpSessionId: state.acpSessionId,
    effectiveEpoch: rawNextEpoch,
  };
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
    const prevStateEpoch = state.currentEpoch;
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
    if (state.currentEpoch !== prevStateEpoch) {
      state.lastObservedSessionEpoch = null;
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
    const prevStateEpoch = state.currentEpoch;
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
    if (state.currentEpoch !== prevStateEpoch) {
      state.lastObservedSessionEpoch = null;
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
  /**
   * Count of keyless user-directed assistant turns observed strictly after `lastSeenEntryKey`
   * when `lastSeenEntryKey` is present in the snapshot (0 otherwise).
   */
  seenKeylessAfterAnchor: number;
  /**
   * Bounded multiset counts of seen keyless user-directed assistant turn signatures observed
   * strictly after `lastSeenEntryKey` (or across the snapshot when no anchor is present).
   */
  seenKeylessCounts: Record<string, number>;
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

export function sameAcpSeenCursor(
  a: AcpSeenCursor | null | undefined,
  b: AcpSeenCursor | null | undefined,
): boolean {
  if (!a || !b) return a === b;
  if (!sameAcpSeenIdentity(a, b)) return false;
  if (a.lastSeenEntryKey !== b.lastSeenEntryKey) return false;
  if (a.seenKeylessAfterAnchor !== b.seenKeylessAfterAnchor) return false;
  if (a.seenEntryKeys.length !== b.seenEntryKeys.length) return false;
  for (let i = 0; i < a.seenEntryKeys.length; i += 1) {
    if (a.seenEntryKeys[i] !== b.seenEntryKeys[i]) return false;
  }
  const aKeys = Object.keys(a.seenKeylessCounts);
  const bKeys = Object.keys(b.seenKeylessCounts);
  if (aKeys.length !== bKeys.length) return false;
  for (const key of aKeys) {
    if (a.seenKeylessCounts[key] !== b.seenKeylessCounts[key]) return false;
  }
  return true;
}

/**
 * Returns unseen user-directed assistant turns for an ACP transcript, resilient to tail eviction
 * where `turn.index` shifts down (even when `lastSeenEntryKey` itself was evicted out of the
 * sliding window) and to ACP turns whose `entry_key` was omitted (absent/empty or ambiguous
 * duplicate raw source key).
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
      let remainingKeylessAfterAnchor = cursor.seenKeylessAfterAnchor ?? 0;
      const unseen: TranscriptTurn[] = [];
      for (const turn of turns.slice(anchorIdx + 1)) {
        if (!isUserDirectedAssistant(turn)) continue;
        const key = trimOrNull(turn.entry_key);
        if (key) {
          if (!seenSet.has(key)) {
            unseen.push(turn);
          }
        } else if (remainingKeylessAfterAnchor > 0) {
          remainingKeylessAfterAnchor -= 1;
        } else {
          unseen.push(turn);
        }
      }
      return unseen;
    }
  }
  // Either baseline was established without keyed assistant turns (`lastSeenEntryKey === null`),
  // or `lastSeenEntryKey` itself was tail-evicted from the window in this same epoch.
  const remainingKeylessCounts: Record<string, number> = {
    ...(cursor.seenKeylessCounts ?? {}),
  };
  const unseen: TranscriptTurn[] = [];
  for (const turn of turns) {
    if (!isUserDirectedAssistant(turn)) continue;
    const key = trimOrNull(turn.entry_key);
    if (key) {
      if (!seenSet.has(key)) {
        unseen.push(turn);
      }
    } else {
      const sig = keylessTurnSignature(turn);
      const remaining = Object.prototype.hasOwnProperty.call(remainingKeylessCounts, sig)
        ? remainingKeylessCounts[sig]
        : 0;
      if (remaining > 0) {
        remainingKeylessCounts[sig] = remaining - 1;
      } else {
        unseen.push(turn);
      }
    }
  }
  return unseen;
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
 * (both keyed and keyless) as seen for the given incarnation identity.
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

  const anchorIdx =
    lastSeenEntryKey !== null
      ? turns.findIndex((turn) => trimOrNull(turn.entry_key) === lastSeenEntryKey)
      : -1;
  const keylessSlice = anchorIdx >= 0 ? turns.slice(anchorIdx + 1) : turns;

  let seenKeylessAfterAnchor = 0;
  const seenKeylessCounts: Record<string, number> = {};
  const keylessSigOrder: string[] = [];
  for (const turn of keylessSlice) {
    if (!isUserDirectedAssistant(turn)) continue;
    if (trimOrNull(turn.entry_key) !== null) continue;
    if (anchorIdx >= 0) {
      seenKeylessAfterAnchor += 1;
    }
    const sig = keylessTurnSignature(turn);
    if (!Object.prototype.hasOwnProperty.call(seenKeylessCounts, sig)) {
      keylessSigOrder.push(sig);
      seenKeylessCounts[sig] = 1;
    } else {
      seenKeylessCounts[sig] += 1;
    }
  }

  if (keylessSigOrder.length > MAX_SEEN_KEYLESS_SIGNATURES) {
    const evictCount = keylessSigOrder.length - MAX_SEEN_KEYLESS_SIGNATURES;
    for (let i = 0; i < evictCount; i += 1) {
      delete seenKeylessCounts[keylessSigOrder[i]];
    }
  }

  return {
    sessionId: identity.sessionId,
    acpSessionId: identity.acpSessionId,
    transcriptEpoch: identity.transcriptEpoch,
    lastSeenEntryKey,
    seenEntryKeys: trimmedKeys,
    seenKeylessAfterAnchor,
    seenKeylessCounts,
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
