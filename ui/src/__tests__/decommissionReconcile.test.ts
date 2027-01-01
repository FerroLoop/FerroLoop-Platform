import { describe, it, expect } from "vitest";
import {
  clearDecommissionMarkersForTarget,
  clearRetiredDecommissionMarkersForTarget,
  createDecommissionReconcileStore,
  findMatchingSessionForTarget,
  hasAcpIdentity,
  hasPendingDecommissionInEpoch,
  hasRetiredDecommissionInEpoch,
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
  sessionHasAcpIdentity,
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
    acpGeneration: 1,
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
  it("distinguishes same incarnation from replacement across acp_session_id, acp_generation, epoch, protocol, session_id, and hydration_generation", () => {
    const captured = makeCaptured({ hostedHydrationGeneration: "gen-1" });
    expect(isSameIncarnationAsCaptured(makeSession(), captured)).toBe(true);
    expect(isReplacementForCaptured(makeSession(), captured)).toBe(false);

    // Same session_id + persona, new acp_session_id -> replacement
    const newAcp = makeSession({ acp_session_id: "acp-v2" });
    expect(isSameIncarnationAsCaptured(newAcp, captured)).toBe(false);
    expect(isReplacementForCaptured(newAcp, captured)).toBe(true);

    // Same session_id + persona + acp_session_id, bumped acp_generation -> replacement
    const newGeneration = makeSession({
      acp_generation: 2,
      acp_transcript_epoch: null,
    });
    expect(isSameIncarnationAsCaptured(newGeneration, captured)).toBe(false);
    expect(isReplacementForCaptured(newGeneration, captured)).toBe(true);

    // Same session_id + persona, new epoch -> replacement/restart
    const newEpoch = makeSession({ acp_transcript_epoch: "epoch-2" });
    expect(isReplacementForCaptured(newEpoch, captured)).toBe(true);

    // Same session_id + persona, protocol rollback to native -> replacement
    const nativeRollback = makeSession({
      session_protocol: "native",
      acp_session_id: null,
      acp_generation: null,
      acp_transcript_epoch: null,
    });
    expect(isReplacementForCaptured(nativeRollback, captured)).toBe(true);

    // Same session_id + persona, ACP-to-Native rollback with omitted session_protocol + null ACP fields -> replacement
    const omittedProtocolNativeRollback = makeSession({
      session_protocol: undefined,
      acp_session_id: null,
      acp_generation: null,
      acp_transcript_epoch: null,
    });
    expect(isSameIncarnationAsCaptured(omittedProtocolNativeRollback, captured)).toBe(false);
    expect(isReplacementForCaptured(omittedProtocolNativeRollback, captured)).toBe(true);

    // Partial ACP row (omitted session_protocol, but matching acp_session_id) -> still same incarnation
    const partialAcpRow = makeSession({
      session_protocol: undefined,
      acp_session_id: "acp-v1",
      acp_generation: 1,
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
      acpGeneration: null,
      hostedHydrationGeneration: "gen-1",
    });
    const nativeNextGen = makeSession({
      session_protocol: "native",
      acp_session_id: null,
      acp_generation: null,
      acp_transcript_epoch: null,
      hosted_launch: { session_id: "synthetic:qual-stop", hydration_generation: "gen-2" },
    });
    expect(isReplacementForCaptured(nativeNextGen, nativeCaptured)).toBe(true);

    // Unrelated persona is NEVER a replacement
    const unrelated = makeSession({ id: "synthetic:other", persona: "other", acp_session_id: "acp-other" });
    expect(isReplacementForCaptured(unrelated, captured)).toBe(false);
  });

  it("rejects asymmetric ACP <-> omitted-protocol Native matching in BOTH directions", () => {
    const omittedNativeOwner = makeOwner({
      sessionProtocol: null,
      acpSessionId: null,
      acpTranscriptEpoch: null,
    });
    const explicitNativeOwner = makeOwner({
      sessionProtocol: "native",
      acpSessionId: null,
      acpTranscriptEpoch: null,
    });
    const fullAcpOwner = makeOwner({
      sessionProtocol: "acp_v1_stdio",
      acpSessionId: "acp-v1",
      acpTranscriptEpoch: "epoch-1",
    });
    const partialAcpOwnerBySession = makeOwner({
      sessionProtocol: null,
      acpSessionId: "acp-v1",
      acpTranscriptEpoch: null,
    });
    const partialAcpOwnerByEpoch = makeOwner({
      sessionProtocol: null,
      acpSessionId: null,
      acpTranscriptEpoch: "epoch-1",
    });

    expect(hasAcpIdentity(omittedNativeOwner)).toBe(false);
    expect(hasAcpIdentity(explicitNativeOwner)).toBe(false);
    expect(hasAcpIdentity(fullAcpOwner)).toBe(true);
    expect(hasAcpIdentity(partialAcpOwnerBySession)).toBe(true);
    expect(hasAcpIdentity(partialAcpOwnerByEpoch)).toBe(true);
    expect(hasAcpIdentity({ sessionProtocol: null, acpGeneration: 2 })).toBe(true);

    // Both directions of sameOwnerIncarnation must return false across ACP <-> non-ACP
    expect(sameOwnerIncarnation(fullAcpOwner, omittedNativeOwner)).toBe(false);
    expect(sameOwnerIncarnation(omittedNativeOwner, fullAcpOwner)).toBe(false);
    expect(sameOwnerIncarnation(partialAcpOwnerBySession, omittedNativeOwner)).toBe(false);
    expect(sameOwnerIncarnation(omittedNativeOwner, partialAcpOwnerBySession)).toBe(false);
    expect(sameOwnerIncarnation(partialAcpOwnerByEpoch, omittedNativeOwner)).toBe(false);
    expect(sameOwnerIncarnation(omittedNativeOwner, partialAcpOwnerByEpoch)).toBe(false);
    expect(sameOwnerIncarnation(fullAcpOwner, explicitNativeOwner)).toBe(false);
    expect(sameOwnerIncarnation(explicitNativeOwner, fullAcpOwner)).toBe(false);

    // Explicit native and omitted-protocol native are both non-ACP and compatible
    expect(sameOwnerIncarnation(explicitNativeOwner, omittedNativeOwner)).toBe(true);
    expect(sameOwnerIncarnation(omittedNativeOwner, explicitNativeOwner)).toBe(true);

    // Omitted-protocol Native captured -> ACP session is a replacement
    const omittedNativeCaptured = makeCaptured({
      sessionProtocol: null,
      acpSessionId: null,
      acpTranscriptEpoch: null,
      acpGeneration: null,
    });
    const acpSession = makeSession();
    expect(sessionHasAcpIdentity(acpSession)).toBe(true);
    expect(isSameIncarnationAsCaptured(acpSession, omittedNativeCaptured)).toBe(false);
    expect(isReplacementForCaptured(acpSession, omittedNativeCaptured)).toBe(true);

    // Partial-ACP captured (sessionProtocol null, non-null acpSessionId or epoch or generation) -> omitted-protocol Native session is a replacement
    const omittedNativeSession = makeSession({
      session_protocol: undefined,
      acp_session_id: null,
      acp_generation: null,
      acp_transcript_epoch: null,
    });
    expect(sessionHasAcpIdentity(omittedNativeSession)).toBe(false);
    const partialAcpCapturedBySession = makeCaptured({
      sessionProtocol: null,
      acpSessionId: "acp-v1",
      acpTranscriptEpoch: null,
      acpGeneration: null,
    });
    const partialAcpCapturedByEpoch = makeCaptured({
      sessionProtocol: null,
      acpSessionId: null,
      acpTranscriptEpoch: "epoch-1",
      acpGeneration: null,
    });
    const partialAcpCapturedByGen = makeCaptured({
      sessionProtocol: null,
      acpSessionId: null,
      acpTranscriptEpoch: null,
      acpGeneration: 3,
    });
    expect(isSameIncarnationAsCaptured(omittedNativeSession, partialAcpCapturedBySession)).toBe(false);
    expect(isReplacementForCaptured(omittedNativeSession, partialAcpCapturedBySession)).toBe(true);
    expect(isSameIncarnationAsCaptured(omittedNativeSession, partialAcpCapturedByEpoch)).toBe(false);
    expect(isReplacementForCaptured(omittedNativeSession, partialAcpCapturedByEpoch)).toBe(true);
    expect(isSameIncarnationAsCaptured(omittedNativeSession, partialAcpCapturedByGen)).toBe(false);
    expect(isReplacementForCaptured(omittedNativeSession, partialAcpCapturedByGen)).toBe(true);
  });

  it("normalizes unnormalized and mixed-case captured/owner/session strings consistently", () => {
    const rawCaptured = makeCaptured({
      personaKey: "  Qual-Stop  ",
      sessionId: "  SYNTHETIC:Qual-Stop  ",
      acpSessionId: "  acp-v1  ",
      acpTranscriptEpoch: "  epoch-1  ",
      hostedHydrationGeneration: "  gen-1  ",
    });
    const session = makeSession({
      id: "synthetic:qual-stop",
      persona: "qual-stop",
      acp_session_id: "acp-v1",
      acp_transcript_epoch: "epoch-1",
      hosted_launch: { session_id: "synthetic:qual-stop", hydration_generation: "gen-1" },
    });
    expect(isSameIncarnationAsCaptured(session, rawCaptured)).toBe(true);
    expect(isReplacementForCaptured(session, rawCaptured)).toBe(false);

    const newGenSession = makeSession({
      id: "synthetic:qual-stop",
      persona: "QUAL-STOP",
      acp_session_id: "acp-v1",
      acp_generation: 2,
      acp_transcript_epoch: "epoch-1",
    });
    expect(isReplacementForCaptured(newGenSession, rawCaptured)).toBe(true);

    expect(findMatchingSessionForTarget([session], "  QUAL-STOP ", "  SYNTHETIC:QUAL-STOP ")).toBe(session);
    expect(
      sameOwnerIncarnation(
        makeOwner({ agentKey: "  Qual-Stop ", sessionId: "  SYNTHETIC:Qual-Stop ", acpSessionId: " acp-v1 ", acpTranscriptEpoch: " epoch-1 " }),
        makeOwner({ agentKey: "qual-stop", sessionId: "synthetic:qual-stop", acpSessionId: "acp-v1", acpTranscriptEpoch: "epoch-1" }),
      ),
    ).toBe(true);
  });

  it("merges split s:<id> and p:<persona> pending entries, backfills captured/capturedOwner, preserves initialSeq, and cleans all matching entries on retire", () => {
    const store = createDecommissionReconcileStore();

    // 1. Session-ID-only frame arrives first -> registered under s:<id>.
    const inserted = registerPendingDecommission(store, {
      authEpoch: 1,
      personaKey: "",
      sessionId: "synthetic:qual-stop",
      minSessionsSeq: 10,
      captured: makeCaptured({ personaKey: "", sessionId: "synthetic:qual-stop", acpSessionId: "acp-v1" }),
      capturedOwner: makeOwner({ agentKey: "", sessionId: "synthetic:qual-stop", acpSessionId: "acp-v1" }),
    });
    expect(inserted).toBe(true);
    expect(store.pending.size).toBe(1);
    expect(store.pending.has("s:synthetic:qual-stop")).toBe(true);

    // 2. Subsequent frame supplies persona + sessionId -> merges & re-keys to p:<persona>,
    //    deletes s:<id>, advances minSessionsSeq while keeping immutable initialSeq, and backfills.
    const merged = registerPendingDecommission(store, {
      authEpoch: 1,
      personaKey: "Qual-Stop",
      sessionId: "synthetic:qual-stop",
      minSessionsSeq: 14,
      captured: makeCaptured({ personaKey: "qual-stop", sessionId: "synthetic:qual-stop", acpSessionId: "acp-v2" }),
      capturedOwner: makeOwner({ agentKey: "qual-stop", sessionId: "synthetic:qual-stop", acpSessionId: "acp-v2" }),
    });
    expect(merged).toBe(true);
    expect(store.pending.size).toBe(1);
    expect(store.pending.has("s:synthetic:qual-stop")).toBe(false);
    const entry = store.pending.get("p:qual-stop");
    expect(entry).toBeDefined();
    expect(entry!.initialSeq).toBe(10);
    expect(entry!.minSessionsSeq).toBe(14);
    expect(entry!.personaKey).toBe("qual-stop");
    expect(entry!.sessionId).toBe("synthetic:qual-stop");
    expect(entry!.captured.personaKey).toBe("qual-stop");
    expect(entry!.captured.sessionId).toBe("synthetic:qual-stop");
    expect(entry!.captured.acpSessionId).toBe("acp-v1");
    expect(entry!.capturedOwner?.agentKey).toBe("qual-stop");
    expect(entry!.capturedOwner?.sessionId).toBe("synthetic:qual-stop");
    expect(entry!.capturedOwner?.acpSessionId).toBe("acp-v1");

    // Pure duplicate does not change identity (returns false), preserves initialSeq, advances minSessionsSeq.
    const dup = registerPendingDecommission(store, {
      authEpoch: 1,
      personaKey: "qual-stop",
      sessionId: "synthetic:qual-stop",
      minSessionsSeq: 18,
      captured: makeCaptured({ acpSessionId: "acp-v3" }),
      capturedOwner: makeOwner({ acpSessionId: "acp-v3" }),
    });
    expect(dup).toBe(false);
    expect(store.pending.get("p:qual-stop")!.initialSeq).toBe(10);
    expect(store.pending.get("p:qual-stop")!.minSessionsSeq).toBe(18);

    // 3. Reverse backfill: persona-only pending entry backfills sessionId on entry, captured, and capturedOwner.
    registerPendingDecommission(store, {
      authEpoch: 1,
      personaKey: "qual-alpha",
      sessionId: null,
      minSessionsSeq: 20,
      captured: makeCaptured({ personaKey: "qual-alpha", sessionId: null }),
      capturedOwner: makeOwner({ agentKey: "qual-alpha", sessionId: null }),
    });
    registerPendingDecommission(store, {
      authEpoch: 1,
      personaKey: "qual-alpha",
      sessionId: "synthetic:qual-alpha",
      minSessionsSeq: 22,
      captured: makeCaptured({ personaKey: "qual-alpha", sessionId: "synthetic:qual-alpha" }),
      capturedOwner: makeOwner({ agentKey: "qual-alpha", sessionId: "synthetic:qual-alpha" }),
    });
    const alphaEntry = store.pending.get("p:qual-alpha")!;
    expect(alphaEntry.initialSeq).toBe(20);
    expect(alphaEntry.minSessionsSeq).toBe(22);
    expect(alphaEntry.sessionId).toBe("synthetic:qual-alpha");
    expect(alphaEntry.captured.sessionId).toBe("synthetic:qual-alpha");
    expect(alphaEntry.capturedOwner?.sessionId).toBe("synthetic:qual-alpha");

    // 4. markTargetRetiredDecommission removes ALL matching s:<id> and p:<persona> entries across pending + retired.
    registerPendingDecommission(store, {
      authEpoch: 1,
      personaKey: "",
      sessionId: "synthetic:qual-beta",
      minSessionsSeq: 30,
      captured: makeCaptured({ personaKey: "", sessionId: "synthetic:qual-beta" }),
      capturedOwner: makeOwner({ agentKey: "", sessionId: "synthetic:qual-beta" }),
    });
    markTargetRetiredDecommission(store, {
      authEpoch: 1,
      personaKey: "",
      sessionId: "synthetic:qual-beta",
      minSessionsSeq: 31,
    });
    expect(store.pending.has("s:synthetic:qual-beta")).toBe(false);
    expect(store.retired.has("s:synthetic:qual-beta")).toBe(true);

    // Now mark retired with persona + sessionId -> deletes old s:synthetic:qual-beta from retired, zero orphans!
    markTargetRetiredDecommission(store, {
      authEpoch: 1,
      personaKey: "qual-beta",
      sessionId: "synthetic:qual-beta",
      minSessionsSeq: 32,
    });
    expect(store.pending.has("s:synthetic:qual-beta")).toBe(false);
    expect(store.retired.has("s:synthetic:qual-beta")).toBe(false);
    expect(store.retired.get("p:qual-beta")).toEqual({
      authEpoch: 1,
      personaKey: "qual-beta",
      sessionId: "synthetic:qual-beta",
      minSessionsSeq: 32,
    });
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

    // Post-event authoritative absence (refreshSeq 5 >= 5) confirms gone -> moves to retired with minSessionsSeq=5.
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

  it("fences store.retired with minSessionsSeq and gives store.pending precedence over Loop 1 un-retiring", () => {
    const store = createDecommissionReconcileStore();
    markTargetRetiredDecommission(store, {
      authEpoch: 1,
      personaKey: "qual-stop",
      sessionId: "synthetic:qual-stop",
      minSessionsSeq: 12,
    });

    const staleSession = makeSession();
    // Pre-retirement snapshot (refreshSeq 11 < 12) MUST NOT un-retire!
    const preRetire = reconcileSessionsSnapshot(store, {
      authEpoch: 1,
      refreshSeq: 11,
      sessions: [staleSession],
    });
    expect(preRetire.unretiredSessions).toEqual([]);
    expect(isTargetRetiredDecommission(store, 1, { personaKey: "qual-stop" })).toBe(true);

    // Now register a newer pending teardown (minSessionsSeq 16) while target is retired!
    registerPendingDecommission(store, {
      authEpoch: 1,
      personaKey: "qual-stop",
      sessionId: "synthetic:qual-stop",
      minSessionsSeq: 16,
      captured: makeCaptured({ acpSessionId: "acp-v1", acpTranscriptEpoch: "epoch-1" }),
      capturedOwner: makeOwner({ acpSessionId: "acp-v1", acpTranscriptEpoch: "epoch-1" }),
    });

    // Snapshot at refreshSeq 15 (>= retired 12, < pending 16) MUST skip Loop 1 AND Loop 2!
    const midSnapshot = reconcileSessionsSnapshot(store, {
      authEpoch: 1,
      refreshSeq: 15,
      sessions: [staleSession],
    });
    expect(midSnapshot.unretiredSessions).toEqual([]);
    expect(midSnapshot.actions).toEqual([]);
    expect(isTargetRetiredDecommission(store, 1, { personaKey: "qual-stop" })).toBe(true);
    expect(isTargetPendingDecommission(store, 1, { personaKey: "qual-stop" })).toBe(true);

    // Snapshot at refreshSeq 16 resolves via Loop 2 (confirmed_replaced) and clears retired too!
    const v2 = makeSession({ acp_session_id: "acp-v2", acp_transcript_epoch: "epoch-2", acp_generation: 2 });
    const postPending = reconcileSessionsSnapshot(store, {
      authEpoch: 1,
      refreshSeq: 16,
      sessions: [v2],
    });
    expect(postPending.actions).toHaveLength(1);
    expect(postPending.actions[0].kind).toBe("confirmed_replaced");
    expect(isTargetPendingOrRetiredDecommission(store, 1, { personaKey: "qual-stop" })).toBe(false);
  });

  it("enforces authEpoch isolation and reports hasPendingDecommissionInEpoch and hasRetiredDecommissionInEpoch accurately", () => {
    const store = createDecommissionReconcileStore();
    expect(hasPendingDecommissionInEpoch(store, 1)).toBe(false);
    expect(hasRetiredDecommissionInEpoch(store, 1)).toBe(false);

    registerPendingDecommission(store, {
      authEpoch: 1,
      personaKey: "qual-stop",
      sessionId: "synthetic:qual-stop",
      minSessionsSeq: 5,
      captured: makeCaptured(),
      capturedOwner: makeOwner(),
    });
    expect(hasPendingDecommissionInEpoch(store, 1)).toBe(true);
    expect(hasPendingDecommissionInEpoch(store, 2)).toBe(false);
    expect(isTargetPendingDecommission(store, 1, { personaKey: "qual-stop" })).toBe(true);
    expect(isTargetPendingDecommission(store, 2, { personaKey: "qual-stop" })).toBe(false);
    expect(hasRetiredDecommissionInEpoch(store, 1)).toBe(false);

    markTargetRetiredDecommission(store, {
      authEpoch: 1,
      personaKey: "qual-stop",
      sessionId: "synthetic:qual-stop",
      minSessionsSeq: 6,
    });
    expect(hasPendingDecommissionInEpoch(store, 1)).toBe(false);
    expect(hasRetiredDecommissionInEpoch(store, 1)).toBe(true);
    expect(hasRetiredDecommissionInEpoch(store, 2)).toBe(false);
    expect(isTargetRetiredDecommission(store, 1, { personaKey: "qual-stop" })).toBe(true);
    expect(isTargetRetiredDecommission(store, 2, { personaKey: "qual-stop" })).toBe(false);

    // Re-add a pending entry in authEpoch 1 so we verify pruning clears both pending and retired.
    registerPendingDecommission(store, {
      authEpoch: 1,
      personaKey: "qual-alpha",
      sessionId: "synthetic:qual-alpha",
      minSessionsSeq: 7,
      captured: makeCaptured({ personaKey: "qual-alpha", sessionId: "synthetic:qual-alpha" }),
      capturedOwner: makeOwner({ agentKey: "qual-alpha", sessionId: "synthetic:qual-alpha" }),
    });
    expect(hasPendingDecommissionInEpoch(store, 1)).toBe(true);
    expect(hasPendingDecommissionInEpoch(store, 2)).toBe(false);

    // Reconciling in authEpoch 2 prunes stale authEpoch 1 entries without emitting actions.
    const nextEpochReconcile = reconcileSessionsSnapshot(store, {
      authEpoch: 2,
      refreshSeq: 1,
      sessions: [makeSession()],
    });
    expect(nextEpochReconcile.changed).toBe(true);
    expect(nextEpochReconcile.actions).toEqual([]);
    expect(nextEpochReconcile.unretiredSessions).toEqual([]);
    expect(hasPendingDecommissionInEpoch(store, 1)).toBe(false);
    expect(hasRetiredDecommissionInEpoch(store, 1)).toBe(false);

    // Clearing markers or resetting store clears hasPendingDecommissionInEpoch.
    registerPendingDecommission(store, {
      authEpoch: 2,
      personaKey: "qual-stop",
      sessionId: "synthetic:qual-stop",
      minSessionsSeq: 2,
      captured: makeCaptured(),
      capturedOwner: makeOwner(),
    });
    expect(hasPendingDecommissionInEpoch(store, 2)).toBe(true);
    expect(hasPendingDecommissionInEpoch(store, 1)).toBe(false);
    expect(clearDecommissionMarkersForTarget(store, 2, { personaKey: "qual-stop" })).toBe(true);
    expect(hasPendingDecommissionInEpoch(store, 2)).toBe(false);

    registerPendingDecommission(store, {
      authEpoch: 2,
      personaKey: "qual-stop",
      sessionId: "synthetic:qual-stop",
      minSessionsSeq: 3,
      captured: makeCaptured(),
      capturedOwner: makeOwner(),
    });
    expect(hasPendingDecommissionInEpoch(store, 2)).toBe(true);
    resetDecommissionReconcileStore(store);
    expect(hasPendingDecommissionInEpoch(store, 2)).toBe(false);
  });

  it("does not suppress an alternate session_id query on pending/retired markers while still clearing persona markers on spin-up", () => {
    const store = createDecommissionReconcileStore();
    registerPendingDecommission(store, {
      authEpoch: 1,
      personaKey: "qual-stop",
      sessionId: "synthetic:qual-stop-v1",
      minSessionsSeq: 10,
      captured: makeCaptured({ sessionId: "synthetic:qual-stop-v1" }),
      capturedOwner: makeOwner({ sessionId: "synthetic:qual-stop-v1" }),
    });

    // Different concrete session_id for same persona is NOT suppressed!
    expect(
      isTargetPendingDecommission(store, 1, {
        personaKey: "qual-stop",
        sessionId: "synthetic:qual-stop-v2",
      }),
    ).toBe(false);
    // Explicitly targeting the old session_id via targetId IS suppressed.
    expect(
      isTargetPendingDecommission(store, 1, {
        personaKey: "qual-stop",
        sessionId: "synthetic:qual-stop-v2",
        targetId: "synthetic:qual-stop-v1",
      }),
    ).toBe(true);
    // Bare persona query (no concrete sessionId) IS suppressed.
    expect(
      isTargetPendingDecommission(store, 1, {
        personaKey: "qual-stop",
        sessionId: null,
        targetId: "qual-stop",
      }),
    ).toBe(true);

    // Same behavior for retired markers:
    markTargetRetiredDecommission(store, {
      authEpoch: 1,
      personaKey: "qual-stop",
      sessionId: "synthetic:qual-stop-v1",
      minSessionsSeq: 11,
    });
    expect(
      isTargetRetiredDecommission(store, 1, {
        personaKey: "qual-stop",
        sessionId: "synthetic:qual-stop-v2",
      }),
    ).toBe(false);
    expect(
      isTargetRetiredDecommission(store, 1, {
        personaKey: "qual-stop",
        sessionId: "synthetic:qual-stop-v1",
      }),
    ).toBe(true);

    // Clearing retired markers on spin-up under a DIFFERENT sessionId MUST still clear the persona's retired entry!
    expect(
      clearRetiredDecommissionMarkersForTarget(store, 1, {
        personaKey: "qual-stop",
        sessionId: "synthetic:qual-stop-v2",
      }),
    ).toBe(true);
    expect(isTargetRetiredDecommission(store, 1, { personaKey: "qual-stop" })).toBe(false);

    // And clearDecommissionMarkersForTarget clears both pending and retired under an alternate sessionId!
    registerPendingDecommission(store, {
      authEpoch: 1,
      personaKey: "qual-stop",
      sessionId: "synthetic:qual-stop-v1",
      minSessionsSeq: 12,
      captured: makeCaptured({ sessionId: "synthetic:qual-stop-v1" }),
      capturedOwner: makeOwner({ sessionId: "synthetic:qual-stop-v1" }),
    });
    expect(
      clearDecommissionMarkersForTarget(store, 1, {
        personaKey: "qual-stop",
        sessionId: "synthetic:qual-stop-v2",
      }),
    ).toBe(true);
    expect(isTargetPendingDecommission(store, 1, { personaKey: "qual-stop" })).toBe(false);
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

    // Duplicate event advances minSessionsSeq while preserving captured v1 identity and initialSeq.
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

    // Rapid replacement (v2) at seq 12 -> confirmed_replaced with captured v1 and initialSeq=10 preserved!
    const v2 = makeSession({ acp_session_id: "acp-v2", acp_transcript_epoch: "epoch-2" });
    const replaced = reconcileSessionsSnapshot(store, {
      authEpoch: 1,
      refreshSeq: 12,
      sessions: [v2],
    });
    expect(replaced.actions).toHaveLength(1);
    expect(replaced.actions[0].kind).toBe("confirmed_replaced");
    expect(replaced.actions[0].entry.captured.acpSessionId).toBe("acp-v1");
    expect(replaced.actions[0].entry.initialSeq).toBe(10);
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
      minSessionsSeq: 1,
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
      minSessionsSeq: 2,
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
      minSessionsSeq: 19,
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
