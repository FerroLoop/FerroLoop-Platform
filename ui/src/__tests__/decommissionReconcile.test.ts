import { describe, it, expect } from "vitest";
import {
  clearDecommissionMarkersForTarget,
  clearRetiredDecommissionMarkersForTarget,
  createDecommissionReconcileStore,
  isReplacementForCaptured,
  isSameIncarnationAsCaptured,
  isTargetPendingDecommission,
  isTargetPendingOrRetiredDecommission,
  isTargetRetiredDecommission,
  markTargetRetiredDecommission,
  reconcileSessionsSnapshot,
  registerPendingDecommission,
  resetDecommissionReconcileStore,
  sameOwnerIncarnation,
  type CapturedSessionIdentity,
} from "../lib/decommissionReconcile";
import type { DiscoveredSessionSummary } from "../types/api";
import type { TranscriptReadOwner } from "../lib/transcriptReadGuard";

function makeSession(
  overrides: Partial<DiscoveredSessionSummary> = {},
): DiscoveredSessionSummary {
  return {
    id: "synthetic:qual-stop",
    source: "route",
    adapter: "synthetic",
    persona: "qual-stop",
    status: "active",
    session_protocol: "acp_v1_stdio",
    acp_session_id: "acp-v1",
    acp_generation: 1,
    acp_transcript_epoch: "epoch-1",
    ...overrides,
  };
}

function makeCaptured(
  overrides: Partial<CapturedSessionIdentity> = {},
): CapturedSessionIdentity {
  return {
    personaKey: "qual-stop",
    sessionId: "synthetic:qual-stop",
    sessionProtocol: "acp_v1_stdio",
    acpSessionId: "acp-v1",
    acpTranscriptEpoch: "epoch-1",
    hostedHydrationGeneration: null,
    ...overrides,
  };
}

function makeOwner(
  overrides: Partial<TranscriptReadOwner> = {},
): TranscriptReadOwner {
  return {
    authEpoch: 1,
    selectionEpoch: 1,
    agentKey: "qual-stop",
    sessionId: "synthetic:qual-stop",
    resetEpoch: 0,
    sessionProtocol: "acp_v1_stdio",
    acpSessionId: "acp-v1",
    acpTranscriptEpoch: "epoch-1",
    ...overrides,
  };
}

describe("decommissionReconcile pure state machine", () => {
  it("distinguishes same incarnation from replacement across acp_session_id, epoch, protocol, session_id, and hydration_generation", () => {
    const captured = makeCaptured({ hostedHydrationGeneration: "gen-1" });
    expect(isSameIncarnationAsCaptured(makeSession(), captured)).toBe(true);
    expect(isReplacementForCaptured(makeSession(), captured)).toBe(false);

    // Same session_id + persona, new acp_session_id -> replacement
    const newAcp = makeSession({ acp_session_id: "acp-v2" });
    expect(isSameIncarnationAsCaptured(newAcp, captured)).toBe(false);
    expect(isReplacementForCaptured(newAcp, captured)).toBe(true);

    // Same session_id + persona, new epoch -> replacement/restart
    const newEpoch = makeSession({ acp_transcript_epoch: "epoch-2" });
    expect(isReplacementForCaptured(newEpoch, captured)).toBe(true);

    // Same session_id + persona, protocol rollback to native -> replacement
    const nativeRollback = makeSession({
      session_protocol: "native",
      acp_session_id: null,
      acp_transcript_epoch: null,
    });
    expect(isReplacementForCaptured(nativeRollback, captured)).toBe(true);

    // Same session_id + persona, ACP-to-Native rollback with omitted session_protocol + null ACP fields -> replacement
    const omittedProtocolNativeRollback = makeSession({
      session_protocol: undefined,
      acp_session_id: null,
      acp_transcript_epoch: null,
    });
    expect(isSameIncarnationAsCaptured(omittedProtocolNativeRollback, captured)).toBe(false);
    expect(isReplacementForCaptured(omittedProtocolNativeRollback, captured)).toBe(true);

    // Partial ACP row (omitted session_protocol, but matching acp_session_id) -> still same incarnation
    const partialAcpRow = makeSession({
      session_protocol: undefined,
      acp_session_id: "acp-v1",
      acp_transcript_epoch: null,
    });
    expect(isSameIncarnationAsCaptured(partialAcpRow, captured)).toBe(true);
    expect(isReplacementForCaptured(partialAcpRow, captured)).toBe(false);

    // Different concrete session_id for same persona -> replacement
    const newConcreteId = makeSession({ id: "synthetic:qual-stop-2" });
    expect(isReplacementForCaptured(newConcreteId, captured)).toBe(true);

    // Native hosted launch with new hydration_generation -> replacement
    const nativeCaptured = makeCaptured({
      sessionProtocol: "native",
      acpSessionId: null,
      acpTranscriptEpoch: null,
      hostedHydrationGeneration: "gen-1",
    });
    const nativeNextGen = makeSession({
      session_protocol: "native",
      acp_session_id: null,
      acp_transcript_epoch: null,
      hosted_launch: { session_id: "synthetic:qual-stop", hydration_generation: "gen-2" },
    });
    expect(isReplacementForCaptured(nativeNextGen, nativeCaptured)).toBe(true);

    // Unrelated persona is NEVER a replacement
    const unrelated = makeSession({ id: "synthetic:other", persona: "other", acp_session_id: "acp-other" });
    expect(isReplacementForCaptured(unrelated, captured)).toBe(false);
  });

  it("ignores pre-event /sessions snapshots, retires on confirmed post-event absence, and auto-unretires when a live session reappears", () => {
    const store = createDecommissionReconcileStore();
    registerPendingDecommission(store, {
      authEpoch: 1,
      personaKey: "qual-stop",
      sessionId: "synthetic:qual-stop",
      minSessionsSeq: 5,
      captured: makeCaptured(),
      capturedOwner: makeOwner(),
    });

    expect(isTargetPendingDecommission(store, 1, { personaKey: "qual-stop" })).toBe(true);
    expect(isTargetPendingDecommission(store, 1, { targetId: "synthetic:qual-stop" })).toBe(true);
    expect(isTargetPendingDecommission(store, 1, { personaKey: "qual-alpha" })).toBe(false);

    // Pre-event snapshot (refreshSeq 4 < minSessionsSeq 5) MUST NOT resolve pending entry!
    const preEvent = reconcileSessionsSnapshot(store, {
      authEpoch: 1,
      refreshSeq: 4,
      sessions: [],
    });
    expect(preEvent.actions).toEqual([]);
    expect(isTargetPendingDecommission(store, 1, { personaKey: "qual-stop" })).toBe(true);
    expect(isTargetRetiredDecommission(store, 1, { personaKey: "qual-stop" })).toBe(false);

    // Post-event authoritative absence (refreshSeq 5 >= 5) confirms gone -> moves to retired.
    const gone = reconcileSessionsSnapshot(store, {
      authEpoch: 1,
      refreshSeq: 5,
      sessions: [],
    });
    expect(gone.actions).toHaveLength(1);
    expect(gone.actions[0].kind).toBe("confirmed_gone");
    expect(isTargetPendingDecommission(store, 1, { personaKey: "qual-stop" })).toBe(false);
    expect(isTargetRetiredDecommission(store, 1, { personaKey: "qual-stop" })).toBe(true);
    expect(isTargetPendingOrRetiredDecommission(store, 1, { targetId: "synthetic:qual-stop" })).toBe(true);

    // Subsequent re-creation with SAME session_id + persona automatically un-retires!
    const recreated = makeSession({ acp_session_id: "acp-v2", acp_transcript_epoch: "epoch-2" });
    const unretired = reconcileSessionsSnapshot(store, {
      authEpoch: 1,
      refreshSeq: 6,
      sessions: [recreated],
    });
    expect(unretired.unretiredSessions).toEqual([recreated]);
    expect(isTargetPendingOrRetiredDecommission(store, 1, { personaKey: "qual-stop" })).toBe(false);
  });

  it("reports confirmed_replaced for rapid same-ID replacement and still_live for delayed duplicate teardown", () => {
    const store = createDecommissionReconcileStore();
    registerPendingDecommission(store, {
      authEpoch: 1,
      personaKey: "qual-stop",
      sessionId: "synthetic:qual-stop",
      minSessionsSeq: 10,
      captured: makeCaptured({ acpSessionId: "acp-v1", acpTranscriptEpoch: "epoch-1" }),
      capturedOwner: makeOwner({ acpSessionId: "acp-v1", acpTranscriptEpoch: "epoch-1" }),
    });

    // Duplicate event advances minSessionsSeq while preserving captured v1 identity.
    registerPendingDecommission(store, {
      authEpoch: 1,
      personaKey: "qual-stop",
      sessionId: "synthetic:qual-stop",
      minSessionsSeq: 12,
      captured: makeCaptured({ acpSessionId: "acp-v2", acpTranscriptEpoch: "epoch-2" }),
      capturedOwner: makeOwner({ acpSessionId: "acp-v2", acpTranscriptEpoch: "epoch-2" }),
    });
    expect(
      reconcileSessionsSnapshot(store, { authEpoch: 1, refreshSeq: 11, sessions: [] }).actions,
    ).toEqual([]);

    // Rapid replacement (v2) at seq 12 -> confirmed_replaced with captured v1 preserved!
    const v2 = makeSession({ acp_session_id: "acp-v2", acp_transcript_epoch: "epoch-2" });
    const replaced = reconcileSessionsSnapshot(store, {
      authEpoch: 1,
      refreshSeq: 12,
      sessions: [v2],
    });
    expect(replaced.actions).toHaveLength(1);
    expect(replaced.actions[0].kind).toBe("confirmed_replaced");
    expect(replaced.actions[0].entry.captured.acpSessionId).toBe("acp-v1");
    expect(isTargetPendingOrRetiredDecommission(store, 1, { personaKey: "qual-stop" })).toBe(false);

    // Delayed duplicate teardown arriving after v2 is already live -> still_live (no discard!).
    registerPendingDecommission(store, {
      authEpoch: 1,
      personaKey: "qual-stop",
      sessionId: "synthetic:qual-stop",
      minSessionsSeq: 15,
      captured: makeCaptured({ acpSessionId: "acp-v2", acpTranscriptEpoch: "epoch-2" }),
      capturedOwner: makeOwner({ acpSessionId: "acp-v2", acpTranscriptEpoch: "epoch-2" }),
    });
    const stillLive = reconcileSessionsSnapshot(store, {
      authEpoch: 1,
      refreshSeq: 15,
      sessions: [v2],
    });
    expect(stillLive.actions).toHaveLength(1);
    expect(stillLive.actions[0].kind).toBe("still_live");
    expect(isTargetPendingOrRetiredDecommission(store, 1, { personaKey: "qual-stop" })).toBe(false);
  });

  it("checks sameOwnerIncarnation strictly across ACP session and epoch, and clears markers on live spin-up or reset", () => {
    const v1 = makeOwner({ acpSessionId: "acp-v1", acpTranscriptEpoch: "epoch-1" });
    const v2 = makeOwner({ acpSessionId: "acp-v2", acpTranscriptEpoch: "epoch-2" });
    expect(sameOwnerIncarnation(v1, { ...v1, selectionEpoch: 9 })).toBe(true);
    expect(sameOwnerIncarnation(v1, v2)).toBe(false);

    const store = createDecommissionReconcileStore();
    markTargetRetiredDecommission(store, {
      authEpoch: 1,
      personaKey: "qual-stop",
      sessionId: "synthetic:qual-stop",
      retiredIdentity: makeCaptured(),
    });
    expect(isTargetRetiredDecommission(store, 1, { personaKey: "qual-stop" })).toBe(true);
    expect(
      clearDecommissionMarkersForTarget(store, 1, { personaKey: "qual-stop" }),
    ).toBe(true);
    expect(isTargetRetiredDecommission(store, 1, { personaKey: "qual-stop" })).toBe(false);

    markTargetRetiredDecommission(store, {
      authEpoch: 1,
      personaKey: "qual-stop",
      sessionId: "synthetic:qual-stop",
      retiredIdentity: makeCaptured(),
    });
    resetDecommissionReconcileStore(store);
    expect(store.pending.size).toBe(0);
    expect(store.retired.size).toBe(0);
  });

  it("clearRetiredDecommissionMarkersForTarget clears retired markers while preserving pending reconciliation for confirmed_replaced", () => {
    const store = createDecommissionReconcileStore();
    registerPendingDecommission(store, {
      authEpoch: 1,
      personaKey: "qual-stop",
      sessionId: "synthetic:qual-stop",
      minSessionsSeq: 20,
      captured: makeCaptured({ acpSessionId: "acp-v1", acpTranscriptEpoch: "epoch-1" }),
      capturedOwner: makeOwner({ acpSessionId: "acp-v1", acpTranscriptEpoch: "epoch-1" }),
    });
    markTargetRetiredDecommission(store, {
      authEpoch: 1,
      personaKey: "qual-other",
      sessionId: "synthetic:qual-other",
      retiredIdentity: makeCaptured({ personaKey: "qual-other", sessionId: "synthetic:qual-other" }),
    });

    // Clearing retired markers on rapid WS session.spun_up must NOT drop pending qual-stop!
    expect(
      clearRetiredDecommissionMarkersForTarget(store, 1, {
        personaKey: "qual-stop",
        sessionId: "synthetic:qual-stop",
      }),
    ).toBe(false);
    expect(isTargetPendingDecommission(store, 1, { personaKey: "qual-stop" })).toBe(true);

    // It DOES clear retired markers for a retired target.
    expect(
      clearRetiredDecommissionMarkersForTarget(store, 1, { personaKey: "qual-other" }),
    ).toBe(true);
    expect(isTargetRetiredDecommission(store, 1, { personaKey: "qual-other" })).toBe(false);

    // Post-spun_up /api/v1/sessions still emits confirmed_replaced for pending qual-stop!
    const v2 = makeSession({ acp_session_id: "acp-v2", acp_transcript_epoch: "epoch-2" });
    const result = reconcileSessionsSnapshot(store, {
      authEpoch: 1,
      refreshSeq: 21,
      sessions: [v2],
    });
    expect(result.actions).toHaveLength(1);
    expect(result.actions[0].kind).toBe("confirmed_replaced");
    expect(result.actions[0].entry.captured.acpSessionId).toBe("acp-v1");
  });
});
