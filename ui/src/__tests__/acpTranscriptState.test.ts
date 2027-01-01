import { describe, expect, it } from "vitest";
import { HubApiError } from "../api/client";
import {
  buildTranscriptTurnKeys,
  clearSessionIncarnation,
  countUnseenAcpAssistantTurns,
  createAcpIncarnationTracker,
  evaluateAcpTranscriptError,
  evaluateAcpTranscriptResponse,
  extractUncertainPermissionFencesCount,
  formatTranscriptUnavailableReason,
  getTranscriptTurnKey,
  isSessionSummaryRetired,
  markAcpTurnsSeen,
  observeSessionIncarnation,
  parseUncertainPermissionFences,
  sameAcpSeenCursor,
} from "../lib/acpTranscriptState";
import {
  extractTranscriptUnavailableReason,
  isNonRetainableTranscriptUnavailableError,
  isObservedTranscriptTurns,
} from "../lib/transcriptReadGuard";
import type { SessionTranscriptResponse, TranscriptTurn } from "../types/api";

function makeTurn(
  index: number,
  role: "user" | "assistant",
  content: string,
  extra: Partial<TranscriptTurn> = {},
): TranscriptTurn {
  return {
    index,
    role,
    content,
    thinking: null,
    tool_calls: [],
    created_at: null,
    ...extra,
  };
}

const isUserDirected = (turn: TranscriptTurn) =>
  turn.role === "assistant" && turn.content.trim().length > 0;

describe("ACP transcript state helpers", () => {
  it("keys ACP turns by opaque entry_key regardless of index shifts and preserves native fallback", () => {
    const acpBeforeEviction = makeTurn(12, "assistant", "hello", {
      entry_key: "acp-turn-0123456789abcdef0123456789abcdef",
      streaming: true,
    });
    const acpAfterEviction = makeTurn(4, "assistant", "hello world", {
      entry_key: "acp-turn-0123456789abcdef0123456789abcdef",
      streaming: false,
    });
    expect(getTranscriptTurnKey(acpBeforeEviction)).toBe(
      "entry:acp-turn-0123456789abcdef0123456789abcdef",
    );
    expect(getTranscriptTurnKey(acpAfterEviction)).toBe(
      getTranscriptTurnKey(acpBeforeEviction),
    );

    const nativeTurn = makeTurn(7, "assistant", "native", {
      created_at: "2027-01-01T10:00:00Z",
    });
    expect(getTranscriptTurnKey(nativeTurn)).toBe("7-2027-01-01T10:00:00Z");
  });

  it("namespaces entry_key, keeps keyless ACP turns stable across tail eviction and streaming, and deduplicates per snapshot", () => {
    // Raw entry_key that resembles native fallback or work-run prefix cannot collide after namespacing.
    const adversarialKeyed = makeTurn(0, "assistant", "looks like fallback", {
      entry_key: "0-",
    });
    const nativeFallback = makeTurn(0, "assistant", "native");
    expect(getTranscriptTurnKey(adversarialKeyed, { isAcp: true, acpTranscriptEpoch: "ep-1" })).toBe(
      "entry:0-",
    );
    expect(getTranscriptTurnKey(nativeFallback)).toBe("0-");
    expect(getTranscriptTurnKey(adversarialKeyed)).not.toBe(getTranscriptTurnKey(nativeFallback));

    // Keyless settled ACP turns keep identical keys when tail eviction shifts their index down.
    const keylessBeforeEviction = makeTurn(5, "assistant", "Settled keyless reply", {
      thinking: "plan",
      tool_calls: [{ name: "run_test", arguments: { cmd: "cargo test" } }],
    });
    const keylessAfterEviction = makeTurn(1, "assistant", "Settled keyless reply", {
      thinking: "plan",
      tool_calls: [{ name: "run_test", arguments: { cmd: "cargo test" } }],
    });
    const opts = { isAcp: true, acpTranscriptEpoch: "epoch-evict" };
    expect(getTranscriptTurnKey(keylessAfterEviction, opts)).toBe(
      getTranscriptTurnKey(keylessBeforeEviction, opts),
    );
    expect(getTranscriptTurnKey(keylessBeforeEviction, opts)).toMatch(
      /^acp-keyless:epoch-evict:assistant:settled:[0-9a-f]{16}$/,
    );
    // Different epoch scopes keyless turns distinctly.
    expect(
      getTranscriptTurnKey(keylessBeforeEviction, { isAcp: true, acpTranscriptEpoch: "epoch-other" }),
    ).not.toBe(getTranscriptTurnKey(keylessBeforeEviction, opts));

    // Streaming keyless ACP turns do not remount as chunks grow.
    const streamingChunk1 = makeTurn(2, "assistant", "Hel", { streaming: true });
    const streamingChunk2 = makeTurn(2, "assistant", "Hello world", { streaming: true });
    expect(getTranscriptTurnKey(streamingChunk1, opts)).toBe(
      "acp-keyless:epoch-evict:assistant:streaming:",
    );
    expect(getTranscriptTurnKey(streamingChunk2, opts)).toBe(
      getTranscriptTurnKey(streamingChunk1, opts),
    );

    // Per-list deduplication handles identical settled keyless turns and adversarial #2 entry_key collisions.
    const dupA = makeTurn(0, "assistant", "ok");
    const dupB = makeTurn(1, "assistant", "ok");
    const dupC = makeTurn(2, "assistant", "ok");
    const k1 = makeTurn(3, "assistant", "a", { entry_key: "dup" });
    const kHash2 = makeTurn(4, "assistant", "b", { entry_key: "dup#2" });
    const k2 = makeTurn(5, "assistant", "c", { entry_key: "dup" });
    const keys = buildTranscriptTurnKeys([dupA, dupB, dupC, k1, kHash2, k2], opts);
    const values = [dupA, dupB, dupC, k1, kHash2, k2].map((t) => keys.get(t));
    expect(new Set(values).size).toBe(6);
    expect(keys.get(dupB)).toBe(`${keys.get(dupA)}#2`);
    expect(keys.get(dupC)).toBe(`${keys.get(dupA)}#3`);
    expect(keys.get(k1)).toBe("entry:dup");
    expect(keys.get(kHash2)).toBe("entry:dup#2");
    expect(keys.get(k2)).toBe("entry:dup#3");
  });

  it("validates optional entry_key and streaming fields in isObservedTranscriptTurns", () => {
    expect(
      isObservedTranscriptTurns([
        makeTurn(0, "assistant", "ok", {
          entry_key: "acp-turn-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
          streaming: true,
        }),
      ]),
    ).toBe(true);
    expect(
      isObservedTranscriptTurns([
        { ...makeTurn(0, "assistant", "bad"), entry_key: 123 as unknown as string },
      ]),
    ).toBe(false);
    expect(
      isObservedTranscriptTurns([
        { ...makeTurn(0, "assistant", "bad"), streaming: "yes" as unknown as boolean },
      ]),
    ).toBe(false);
  });

  it("rejects stale lower revision within the same epoch, yet accepts lower revision on a fresh Resume epoch with the same acp_session_id", () => {
    const tracker = createAcpIncarnationTracker();
    const expected = {
      sessionId: "hosted-alice",
      sessionProtocol: "acp_v1_stdio" as const,
      acpSessionId: "acp-conv-1",
      acpTranscriptEpoch: "epoch-1",
    };
    observeSessionIncarnation(tracker, expected);

    const rev10: SessionTranscriptResponse = {
      session_id: "hosted-alice",
      resolved_session_id: "hosted-alice",
      acp_session_id: "acp-conv-1",
      transcript_epoch: "epoch-1",
      transcript_availability: "available",
      transcript_truncated: false,
      transcript_revision: 10,
      turns: [makeTurn(0, "assistant", "rev 10", { entry_key: "acp-turn-1" })],
    };
    const r1 = evaluateAcpTranscriptResponse(tracker, expected, rev10);
    expect(r1.accepted).toBe(true);

    // Older revision inside the same epoch must be rejected.
    const rev8: SessionTranscriptResponse = {
      ...rev10,
      transcript_revision: 8,
      turns: [makeTurn(0, "assistant", "stale rev 8", { entry_key: "acp-turn-1" })],
    };
    const rStale = evaluateAcpTranscriptResponse(tracker, expected, rev8);
    expect(rStale).toEqual({ accepted: false, reason: "stale_revision" });

    // Resume restart on the SAME session_id and SAME acp_session_id mints epoch-2 with revision 1 < 10.
    const resumeExpected = { ...expected, acpTranscriptEpoch: "epoch-2" };
    const obs = observeSessionIncarnation(tracker, resumeExpected);
    expect(obs).toEqual({
      changed: true,
      replaced: false,
      rejected: false,
      effectiveProtocol: "acp_v1_stdio",
      effectiveAcpSessionId: "acp-conv-1",
      effectiveEpoch: "epoch-2",
    });

    const resumedRev1: SessionTranscriptResponse = {
      session_id: "hosted-alice",
      resolved_session_id: "hosted-alice",
      acp_session_id: "acp-conv-1",
      transcript_epoch: "epoch-2",
      transcript_availability: "partial",
      transcript_truncated: false,
      transcript_revision: 1,
      turns: [],
    };
    const rResume = evaluateAcpTranscriptResponse(tracker, resumeExpected, resumedRev1);
    expect(rResume.accepted).toBe(true);
    if (rResume.accepted) {
      expect(rResume.availability).toBe("partial");
      expect(rResume.transcriptRevision).toBe(1);
      expect(rResume.transcriptEpoch).toBe("epoch-2");
    }

    // Late response from retired epoch-1 (even with higher revision 99) must be rejected.
    const lateEpoch1: SessionTranscriptResponse = {
      ...rev10,
      transcript_revision: 99,
    };
    expect(evaluateAcpTranscriptResponse(tracker, resumeExpected, lateEpoch1)).toEqual({
      accepted: false,
      reason: "retired_epoch",
    });

    // Stale /sessions cache still advertising retired epoch-1 must not regress tracker.
    const staleSessionsObs = observeSessionIncarnation(tracker, expected);
    expect(staleSessionsObs).toEqual({
      changed: false,
      replaced: false,
      rejected: true,
      effectiveProtocol: "acp_v1_stdio",
      effectiveAcpSessionId: "acp-conv-1",
      effectiveEpoch: "epoch-2",
    });
  });

  it("rejects native archive payloads targeting an ACP replacement and vice versa", () => {
    const tracker = createAcpIncarnationTracker();
    const acpExpected = {
      sessionId: "hosted-alice-2",
      sessionProtocol: "acp_v1_stdio" as const,
      acpSessionId: "acp-conv-2",
      acpTranscriptEpoch: "epoch-new",
    };
    observeSessionIncarnation(tracker, acpExpected);

    const oldNativePayload: SessionTranscriptResponse = {
      session_id: "hosted-alice-2",
      resolved_session_id: "hosted-alice-2",
      turns: [makeTurn(0, "assistant", "old native archive text")],
    };
    expect(evaluateAcpTranscriptResponse(tracker, acpExpected, oldNativePayload)).toEqual({
      accepted: false,
      reason: "protocol_mismatch",
    });

    const nativeExpected = {
      sessionId: "native-alice-3",
      sessionProtocol: "native" as const,
      acpSessionId: null,
      acpTranscriptEpoch: null,
    };
    observeSessionIncarnation(tracker, nativeExpected);
    const retiredAcpPayload: SessionTranscriptResponse = {
      session_id: "native-alice-3",
      resolved_session_id: "native-alice-3",
      acp_session_id: "acp-conv-2",
      transcript_epoch: "epoch-other",
      transcript_availability: "available",
      transcript_revision: 4,
      turns: [makeTurn(0, "assistant", "retired acp text")],
    };
    expect(evaluateAcpTranscriptResponse(tracker, nativeExpected, retiredAcpPayload)).toEqual({
      accepted: false,
      reason: "protocol_mismatch",
    });
  });

  it("rejects stale pre-restart 503 transcript_unavailable payloads carrying retired epoch or mismatched identity", () => {
    const tracker = createAcpIncarnationTracker();
    observeSessionIncarnation(tracker, {
      sessionId: "hosted-alice",
      sessionProtocol: "acp_v1_stdio",
      acpSessionId: "acp-conv-1",
      acpTranscriptEpoch: "epoch-1",
    });
    observeSessionIncarnation(tracker, {
      sessionId: "hosted-alice",
      sessionProtocol: "acp_v1_stdio",
      acpSessionId: "acp-conv-1",
      acpTranscriptEpoch: "epoch-2",
    });

    const expected = {
      sessionId: "hosted-alice",
      sessionProtocol: "acp_v1_stdio" as const,
      acpSessionId: "acp-conv-1",
      acpTranscriptEpoch: "epoch-2",
    };

    expect(
      evaluateAcpTranscriptError(tracker, expected, {
        code: "transcript_unavailable",
        reason: "protocol_integrity_fenced",
        resolved_session_id: "hosted-alice",
        acp_session_id: "acp-conv-1",
        transcript_epoch: "epoch-1",
      }),
    ).toEqual({ accepted: false, epochChanged: false, reason: "retired_epoch" });

    expect(
      evaluateAcpTranscriptError(tracker, expected, {
        code: "transcript_unavailable",
        reason: "protocol_integrity_fenced",
        resolved_session_id: "hosted-alice",
        acp_session_id: "acp-conv-old",
        transcript_epoch: "epoch-2",
      }),
    ).toEqual({ accepted: false, epochChanged: false, reason: "acp_session_mismatch" });

    expect(
      evaluateAcpTranscriptError(tracker, expected, {
        code: "transcript_unavailable",
        reason: "protocol_integrity_fenced",
        resolved_session_id: "hosted-alice",
        acp_session_id: "acp-conv-1",
        transcript_epoch: "epoch-2",
      }),
    ).toEqual({
      accepted: true,
      epochChanged: false,
      resolvedSessionId: "hosted-alice",
      acpSessionId: "acp-conv-1",
      transcriptEpoch: "epoch-2",
    });
  });

  it("tracks incarnations per sessionId across switches so cross-switch restarts retire prior epochs and reject late 200/503", () => {
    const tracker = createAcpIncarnationTracker();

    // Observe A (epoch-1) and accept rev 5.
    const aEpoch1 = {
      sessionId: "hosted-alice",
      sessionProtocol: "acp_v1_stdio" as const,
      acpSessionId: "acp-alice-1",
      acpTranscriptEpoch: "epoch-a1",
    };
    observeSessionIncarnation(tracker, aEpoch1);
    expect(
      evaluateAcpTranscriptResponse(tracker, aEpoch1, {
        session_id: "hosted-alice",
        resolved_session_id: "hosted-alice",
        acp_session_id: "acp-alice-1",
        transcript_epoch: "epoch-a1",
        transcript_availability: "available",
        transcript_revision: 5,
        turns: [makeTurn(0, "assistant", "A epoch-1", { entry_key: "acp-a1" })],
      }).accepted,
    ).toBe(true);

    // Switch to B (epoch-b1): A's entry stays intact WITHOUT retiring epoch-a1.
    const bEpoch1 = {
      sessionId: "hosted-bob",
      sessionProtocol: "acp_v1_stdio" as const,
      acpSessionId: "acp-bob-1",
      acpTranscriptEpoch: "epoch-b1",
    };
    observeSessionIncarnation(tracker, bEpoch1);
    expect(tracker.sessions.get("hosted-alice")?.currentEpoch).toBe("epoch-a1");
    expect(tracker.sessions.get("hosted-alice")?.retiredEpochs.has("epoch-a1")).toBe(false);

    // While viewing B, A restarts to epoch-a2 (observed on background poll or upon switching back).
    const aEpoch2 = { ...aEpoch1, acpTranscriptEpoch: "epoch-a2" };
    expect(observeSessionIncarnation(tracker, aEpoch2)).toEqual({
      changed: true,
      replaced: false,
      rejected: false,
      effectiveProtocol: "acp_v1_stdio",
      effectiveAcpSessionId: "acp-alice-1",
      effectiveEpoch: "epoch-a2",
    });
    expect(tracker.sessions.get("hosted-alice")?.retiredEpochs.has("epoch-a1")).toBe(true);

    // Accept live epoch-a2 with lower revision 1.
    expect(
      evaluateAcpTranscriptResponse(tracker, aEpoch2, {
        session_id: "hosted-alice",
        resolved_session_id: "hosted-alice",
        acp_session_id: "acp-alice-1",
        transcript_epoch: "epoch-a2",
        transcript_availability: "partial",
        transcript_revision: 1,
        turns: [],
      }).accepted,
    ).toBe(true);

    // Late stale epoch-a1 200 and 503 MUST both be rejected as retired_epoch (never retiring epoch-a2!).
    expect(
      evaluateAcpTranscriptResponse(tracker, aEpoch2, {
        session_id: "hosted-alice",
        resolved_session_id: "hosted-alice",
        acp_session_id: "acp-alice-1",
        transcript_epoch: "epoch-a1",
        transcript_availability: "available",
        transcript_revision: 99,
        turns: [makeTurn(0, "assistant", "STALE A epoch-1", { entry_key: "acp-a1-old" })],
      }),
    ).toEqual({ accepted: false, reason: "retired_epoch" });

    expect(
      evaluateAcpTranscriptError(tracker, aEpoch2, {
        code: "transcript_unavailable",
        reason: "protocol_integrity_fenced",
        resolved_session_id: "hosted-alice",
        acp_session_id: "acp-alice-1",
        transcript_epoch: "epoch-a1",
      }),
    ).toEqual({ accepted: false, epochChanged: false, reason: "retired_epoch" });

    // B's entry was completely unaffected; clearSessionIncarnation clears only the targeted session.
    expect(tracker.sessions.get("hosted-bob")?.currentEpoch).toBe("epoch-b1");
    clearSessionIncarnation(tracker, "hosted-alice");
    expect(tracker.sessions.has("hosted-alice")).toBe(false);
    expect(tracker.sessions.get("hosted-bob")?.currentEpoch).toBe("epoch-b1");
  });

  it("uses expected.acpTranscriptEpoch as fallback baseline to retire prior epoch when /transcript advances ahead of /sessions", () => {
    const tracker = createAcpIncarnationTracker();
    const res = evaluateAcpTranscriptResponse(
      tracker,
      {
        sessionId: "hosted-carol",
        sessionProtocol: "acp_v1_stdio",
        acpSessionId: "acp-carol-1",
        acpTranscriptEpoch: "epoch-1",
      },
      {
        session_id: "hosted-carol",
        resolved_session_id: "hosted-carol",
        acp_session_id: "acp-carol-1",
        transcript_epoch: "epoch-2",
        transcript_availability: "available",
        transcript_revision: 1,
        turns: [makeTurn(0, "assistant", "Carol epoch-2", { entry_key: "acp-c2" })],
      },
    );
    expect(res.accepted).toBe(true);
    if (res.accepted) {
      expect(res.epochChanged).toBe(true);
      expect(res.transcriptEpoch).toBe("epoch-2");
    }
    expect(
      evaluateAcpTranscriptResponse(
        tracker,
        {
          sessionId: "hosted-carol",
          sessionProtocol: "acp_v1_stdio",
          acpSessionId: "acp-carol-1",
          acpTranscriptEpoch: "epoch-2",
        },
        {
          session_id: "hosted-carol",
          resolved_session_id: "hosted-carol",
          acp_session_id: "acp-carol-1",
          transcript_epoch: "epoch-1",
          transcript_availability: "available",
          transcript_revision: 10,
          turns: [],
        },
      ),
    ).toEqual({ accepted: false, reason: "retired_epoch" });
  });

  it("tracks ACP unread counts accurately across streaming, partial tail eviction, full anchor eviction, and 0-turn partial baselines", () => {
    const identity = {
      sessionId: "hosted-bob",
      acpSessionId: "acp-bob-1",
      transcriptEpoch: "epoch-1",
    };
    const initialTurns = [
      makeTurn(0, "user", "hi", { entry_key: "acp-turn-u0" }),
      makeTurn(1, "assistant", "hello", { entry_key: "acp-turn-a0", streaming: false }),
      makeTurn(2, "user", "next", { entry_key: "acp-turn-u1" }),
      makeTurn(3, "assistant", "done", { entry_key: "acp-turn-a1", streaming: false }),
    ];

    // Before baseline: 0 unread.
    expect(countUnseenAcpAssistantTurns(initialTurns, undefined, isUserDirected)).toBe(0);

    const cursor = markAcpTurnsSeen(identity, initialTurns, undefined, isUserDirected);
    expect(cursor.lastSeenEntryKey).toBe("acp-turn-a1");
    expect(countUnseenAcpAssistantTurns(initialTurns, cursor, isUserDirected)).toBe(0);

    // Partial tail eviction: u0/a0 evicted, a1 shifts from index 3 -> 1, new streaming a2 arrives at index 3.
    const afterPartialEviction = [
      makeTurn(0, "user", "next", { entry_key: "acp-turn-u1" }),
      makeTurn(1, "assistant", "done", { entry_key: "acp-turn-a1", streaming: false }),
      makeTurn(2, "user", "third", { entry_key: "acp-turn-u2" }),
      makeTurn(3, "assistant", "streaming part", { entry_key: "acp-turn-a2", streaming: true }),
    ];
    expect(countUnseenAcpAssistantTurns(afterPartialEviction, cursor, isUserDirected)).toBe(1);

    // Same streaming turn settles (same entry_key) -> still counted once.
    const afterSettle = [
      ...afterPartialEviction.slice(0, 3),
      makeTurn(3, "assistant", "streaming part finished", {
        entry_key: "acp-turn-a2",
        streaming: false,
      }),
    ];
    expect(countUnseenAcpAssistantTurns(afterSettle, cursor, isUserDirected)).toBe(1);

    // Full tail eviction: anchor a1 itself is evicted out of the window!
    const afterFullEviction = [
      makeTurn(0, "user", "third", { entry_key: "acp-turn-u2" }),
      makeTurn(1, "assistant", "streaming part finished", {
        entry_key: "acp-turn-a2",
        streaming: false,
      }),
      makeTurn(2, "user", "fourth", { entry_key: "acp-turn-u3" }),
      makeTurn(3, "assistant", "brand new reply", {
        entry_key: "acp-turn-a3",
        streaming: false,
      }),
    ];
    expect(countUnseenAcpAssistantTurns(afterFullEviction, cursor, isUserDirected)).toBe(2);

    // Partial Resume epoch starting at 0 turns -> baseline has lastSeenEntryKey = null -> first new reply counts as 1.
    const resumedIdentity = { ...identity, transcriptEpoch: "epoch-2" };
    const resumedEmptyCursor = markAcpTurnsSeen(resumedIdentity, [], cursor, isUserDirected);
    expect(resumedEmptyCursor.lastSeenEntryKey).toBeNull();
    expect(
      countUnseenAcpAssistantTurns(
        [makeTurn(0, "assistant", "first reply after resume", { entry_key: "acp-turn-r1" })],
        resumedEmptyCursor,
        isUserDirected,
      ),
    ).toBe(1);
  });

  it("classifies non-retainable ACP 503 unavailable reasons and parses S5 permission fences safely", () => {
    const fencedErr = new HubApiError(503, "fenced", undefined, undefined, {
      code: "transcript_unavailable",
      reason: "protocol_integrity_fenced",
    });
    expect(extractTranscriptUnavailableReason(fencedErr)).toBe("protocol_integrity_fenced");
    expect(isNonRetainableTranscriptUnavailableError(fencedErr, true)).toBe(true);
    expect(formatTranscriptUnavailableReason("protocol_integrity_fenced")).toContain(
      "History unavailable",
    );

    const detachedErr = new HubApiError(503, "detached", undefined, undefined, {
      code: "transcript_unavailable",
      reason: "source_not_available",
    });
    expect(isNonRetainableTranscriptUnavailableError(detachedErr, true)).toBe(true);
    expect(isNonRetainableTranscriptUnavailableError(detachedErr, false)).toBe(false);

    const fences = parseUncertainPermissionFences([
      {
        key: {
          hosted_session_id: "hosted-alice",
          vendor_session_id: "acp-conv-1",
          agent_id: "alice",
          generation: 1,
          turn_id: "turn-1",
          permission_id: "perm-99",
          attempt_id: "att-1",
        },
        decision: "allow_once",
        detail: "RPC timed out after write",
        latched_at_ms: 1700000000000,
      },
      { invalid: true },
    ]);
    expect(fences).toHaveLength(1);
    expect(fences[0].key.permission_id).toBe("perm-99");
    expect(extractUncertainPermissionFencesCount(2, fences)).toBe(2);
    expect(extractUncertainPermissionFencesCount(undefined, fences)).toBe(1);
  });

  it("preserves a live epoch discovered by /transcript ahead of stale /sessions acp_transcript_epoch: null, then retires it on genuine non-null -> null stop", () => {
    const tracker = createAcpIncarnationTracker();

    // 1. Stopped / cold-boot ACP session initially observed with acp_transcript_epoch: null.
    expect(
      observeSessionIncarnation(tracker, {
        sessionId: "hosted-cold",
        sessionProtocol: "acp_v1_stdio",
        acpSessionId: "acp-cold-1",
        acpTranscriptEpoch: null,
      }),
    ).toEqual({
      changed: true,
      replaced: false,
      rejected: false,
      effectiveProtocol: "acp_v1_stdio",
      effectiveAcpSessionId: "acp-cold-1",
      effectiveEpoch: null,
    });
    expect(tracker.sessions.get("hosted-cold")?.lastObservedSessionEpoch).toBeNull();

    // 2. /transcript 200 discovers live "epoch-live" ahead of /sessions.
    const discovered = evaluateAcpTranscriptResponse(
      tracker,
      {
        sessionId: "hosted-cold",
        sessionProtocol: "acp_v1_stdio",
        acpSessionId: "acp-cold-1",
        acpTranscriptEpoch: null,
      },
      {
        session_id: "hosted-cold",
        resolved_session_id: "hosted-cold",
        acp_session_id: "acp-cold-1",
        transcript_epoch: "epoch-live",
        transcript_availability: "available",
        transcript_revision: 1,
        turns: [makeTurn(0, "assistant", "Cold boot reply", { entry_key: "acp-turn-cold-1" })],
      },
    );
    expect(discovered.accepted).toBe(true);
    expect(tracker.sessions.get("hosted-cold")?.currentEpoch).toBe("epoch-live");
    expect(tracker.sessions.get("hosted-cold")?.lastObservedSessionEpoch).toBeNull();

    // 3. Immediate re-render still carrying stale acp_transcript_epoch: null MUST NOT wipe or retire "epoch-live".
    expect(
      observeSessionIncarnation(tracker, {
        sessionId: "hosted-cold",
        sessionProtocol: "acp_v1_stdio",
        acpSessionId: "acp-cold-1",
        acpTranscriptEpoch: null,
      }),
    ).toEqual({
      changed: false,
      replaced: false,
      rejected: false,
      effectiveProtocol: "acp_v1_stdio",
      effectiveAcpSessionId: "acp-cold-1",
      effectiveEpoch: "epoch-live",
    });
    expect(tracker.sessions.get("hosted-cold")?.retiredEpochs.has("epoch-live")).toBe(false);
    expect(tracker.sessions.get("hosted-cold")?.watermark?.transcriptEpoch).toBe("epoch-live");

    // 4. Subsequent /sessions catch-up reporting "epoch-live" keeps it live and records lastObservedSessionEpoch.
    expect(
      observeSessionIncarnation(tracker, {
        sessionId: "hosted-cold",
        sessionProtocol: "acp_v1_stdio",
        acpSessionId: "acp-cold-1",
        acpTranscriptEpoch: "epoch-live",
      }),
    ).toEqual({
      changed: false,
      replaced: false,
      rejected: false,
      effectiveProtocol: "acp_v1_stdio",
      effectiveAcpSessionId: "acp-cold-1",
      effectiveEpoch: "epoch-live",
    });
    expect(tracker.sessions.get("hosted-cold")?.lastObservedSessionEpoch).toBe("epoch-live");

    // 5. Later genuine stop ("epoch-live" -> null) MUST retire "epoch-live" and reject late reads.
    expect(
      observeSessionIncarnation(tracker, {
        sessionId: "hosted-cold",
        sessionProtocol: "acp_v1_stdio",
        acpSessionId: "acp-cold-1",
        acpTranscriptEpoch: null,
      }),
    ).toEqual({
      changed: true,
      replaced: false,
      rejected: false,
      effectiveProtocol: "acp_v1_stdio",
      effectiveAcpSessionId: "acp-cold-1",
      effectiveEpoch: null,
    });
    expect(tracker.sessions.get("hosted-cold")?.retiredEpochs.has("epoch-live")).toBe(true);
    expect(
      evaluateAcpTranscriptResponse(
        tracker,
        {
          sessionId: "hosted-cold",
          sessionProtocol: "acp_v1_stdio",
          acpSessionId: "acp-cold-1",
          acpTranscriptEpoch: null,
        },
        {
          session_id: "hosted-cold",
          resolved_session_id: "hosted-cold",
          acp_session_id: "acp-cold-1",
          transcript_epoch: "epoch-live",
          transcript_availability: "available",
          transcript_revision: 5,
          turns: [],
        },
      ),
    ).toEqual({ accepted: false, reason: "retired_epoch" });

    // 6. Also verify undefined -> null after a 503 discovers "epoch-503" ahead of /sessions does not retire it.
    const errRes = evaluateAcpTranscriptError(
      tracker,
      {
        sessionId: "hosted-503",
        sessionProtocol: "acp_v1_stdio",
        acpSessionId: "acp-503-1",
      },
      {
        code: "transcript_unavailable",
        reason: "unstable_or_unreadable",
        resolved_session_id: "hosted-503",
        acp_session_id: "acp-503-1",
        transcript_epoch: "epoch-503",
      },
    );
    expect(errRes.accepted).toBe(true);
    expect(
      observeSessionIncarnation(tracker, {
        sessionId: "hosted-503",
        sessionProtocol: "acp_v1_stdio",
        acpSessionId: "acp-503-1",
        acpTranscriptEpoch: null,
      }),
    ).toEqual({
      changed: false,
      replaced: false,
      rejected: false,
      effectiveProtocol: "acp_v1_stdio",
      effectiveAcpSessionId: "acp-503-1",
      effectiveEpoch: "epoch-503",
    });
    expect(tracker.sessions.get("hosted-503")?.retiredEpochs.has("epoch-503")).toBe(false);
  });

  it("handles mixed keyed + keyless and all-keyless ACP turns with unique display keys and accurate unread cursors", () => {
    const mixedTurns = [
      makeTurn(0, "user", "hi", { entry_key: "acp-turn-0001" }),
      makeTurn(1, "assistant", "keyed reply 1", { entry_key: "acp-turn-0002" }),
      // Ambiguous duplicate raw source keys omitted by Hub PR #785 (created_at: null).
      makeTurn(2, "assistant", "keyless dup 1"),
      makeTurn(3, "assistant", "keyless dup 2"),
    ];
    const displayKeys = mixedTurns.map((turn) => getTranscriptTurnKey(turn));
    expect(new Set(displayKeys).size).toBe(mixedTurns.length);
    expect(displayKeys).toEqual(["entry:acp-turn-0001", "entry:acp-turn-0002", "2-", "3-"]);

    const identity = {
      sessionId: "hosted-mixed",
      acpSessionId: "acp-mixed-1",
      transcriptEpoch: "epoch-1",
    };
    const cursor1 = markAcpTurnsSeen(identity, mixedTurns, undefined, isUserDirected);
    expect(cursor1.lastSeenEntryKey).toBe("acp-turn-0002");
    expect(cursor1.seenKeylessAfterAnchor).toBe(2);
    // Viewing clears unread to 0 (keyless turns are NOT stuck unread).
    expect(countUnseenAcpAssistantTurns(mixedTurns, cursor1, isUserDirected)).toBe(0);

    // Subsequent new keyless turn (even with identical text to a seen keyless turn!) increments unread to 1.
    const withNewKeyless = [
      ...mixedTurns,
      makeTurn(4, "assistant", "keyless dup 2"),
    ];
    expect(countUnseenAcpAssistantTurns(withNewKeyless, cursor1, isUserDirected)).toBe(1);

    // Subsequent new keyed turn increments unread to 2 without double-counting already-seen keyless turns.
    const withNewKeylessAndKeyed = [
      ...withNewKeyless,
      makeTurn(5, "assistant", "keyed reply 2", { entry_key: "acp-turn-0003" }),
    ];
    expect(countUnseenAcpAssistantTurns(withNewKeylessAndKeyed, cursor1, isUserDirected)).toBe(2);

    // Anchor tail eviction: acp-turn-0002 is evicted, leaving seen keyless turns + 1 new keyless + 1 new keyed.
    const afterAnchorEviction = [
      makeTurn(0, "assistant", "keyless dup 1"),
      makeTurn(1, "assistant", "keyless dup 2"),
      makeTurn(2, "assistant", "keyless dup 2"),
      makeTurn(3, "assistant", "keyed reply 2", { entry_key: "acp-turn-0003" }),
    ];
    expect(countUnseenAcpAssistantTurns(afterAnchorEviction, cursor1, isUserDirected)).toBe(2);

    // Viewing updates cursor and clears unread back to 0.
    const cursor2 = markAcpTurnsSeen(identity, withNewKeyless, cursor1, isUserDirected);
    expect(sameAcpSeenCursor(cursor1, cursor2)).toBe(false);
    expect(countUnseenAcpAssistantTurns(withNewKeyless, cursor2, isUserDirected)).toBe(0);

    // All-keyless ACP transcript: baseline clears unread to 0; new keyless turn increments to 1; viewing clears to 0.
    const allKeylessBaseline = [
      makeTurn(0, "user", "start"),
      makeTurn(1, "assistant", "keyless one"),
    ];
    const keylessIdentity = {
      sessionId: "hosted-keyless",
      acpSessionId: "acp-keyless-1",
      transcriptEpoch: "epoch-k1",
    };
    const keylessCursor = markAcpTurnsSeen(
      keylessIdentity,
      allKeylessBaseline,
      undefined,
      isUserDirected,
    );
    expect(keylessCursor.lastSeenEntryKey).toBeNull();
    expect(countUnseenAcpAssistantTurns(allKeylessBaseline, keylessCursor, isUserDirected)).toBe(0);

    const allKeylessNext = [
      ...allKeylessBaseline,
      makeTurn(2, "assistant", "keyless two"),
    ];
    expect(countUnseenAcpAssistantTurns(allKeylessNext, keylessCursor, isUserDirected)).toBe(1);

    const keylessCursor2 = markAcpTurnsSeen(
      keylessIdentity,
      allKeylessNext,
      keylessCursor,
      isUserDirected,
    );
    expect(sameAcpSeenCursor(keylessCursor, keylessCursor2)).toBe(false);
    expect(countUnseenAcpAssistantTurns(allKeylessNext, keylessCursor2, isUserDirected)).toBe(0);
  });

  it("ignores delayed retired-epoch /sessions polls after in-place ACP replacement or ACP->native rollback", () => {
    const tracker = createAcpIncarnationTracker();

    // Untracked/null inputs are never considered retired.
    expect(isSessionSummaryRetired(tracker, null, "epoch-1")).toBe(false);
    expect(isSessionSummaryRetired(tracker, "hosted-replace", "epoch-1")).toBe(false);
    expect(
      observeSessionIncarnation(tracker, {
        sessionId: null,
        sessionProtocol: "acp_v1_stdio",
        acpSessionId: "acp-unbound",
        acpTranscriptEpoch: "epoch-unbound",
      }),
    ).toEqual({
      changed: false,
      replaced: false,
      rejected: false,
      effectiveProtocol: "acp_v1_stdio",
      effectiveAcpSessionId: "acp-unbound",
      effectiveEpoch: "epoch-unbound",
    });

    // 1. In-place ACP replacement: v1/epoch-1 -> v2/epoch-2 on the same sessionId.
    expect(
      observeSessionIncarnation(tracker, {
        sessionId: "hosted-replace",
        sessionProtocol: "acp_v1_stdio",
        acpSessionId: "acp-v1",
        acpTranscriptEpoch: "epoch-1",
      }),
    ).toEqual({
      changed: true,
      replaced: false,
      rejected: false,
      effectiveProtocol: "acp_v1_stdio",
      effectiveAcpSessionId: "acp-v1",
      effectiveEpoch: "epoch-1",
    });
    expect(isSessionSummaryRetired(tracker, "hosted-replace", "epoch-1")).toBe(false);
    expect(
      observeSessionIncarnation(tracker, {
        sessionId: "hosted-replace",
        sessionProtocol: "acp_v1_stdio",
        acpSessionId: "acp-v2",
        acpTranscriptEpoch: "epoch-2",
      }),
    ).toEqual({
      changed: true,
      replaced: true,
      rejected: false,
      effectiveProtocol: "acp_v1_stdio",
      effectiveAcpSessionId: "acp-v2",
      effectiveEpoch: "epoch-2",
    });
    expect(isSessionSummaryRetired(tracker, "hosted-replace", "epoch-1")).toBe(true);
    expect(isSessionSummaryRetired(tracker, "hosted-replace", "epoch-2")).toBe(false);
    expect(isSessionSummaryRetired(tracker, "hosted-replace", null)).toBe(false);

    // Delayed /sessions snapshot carrying retired v1/epoch-1 MUST be rejected and return live v2/epoch-2 metadata.
    expect(
      observeSessionIncarnation(tracker, {
        sessionId: "hosted-replace",
        sessionProtocol: "acp_v1_stdio",
        acpSessionId: "acp-v1",
        acpTranscriptEpoch: "epoch-1",
      }),
    ).toEqual({
      changed: false,
      replaced: false,
      rejected: true,
      effectiveProtocol: "acp_v1_stdio",
      effectiveAcpSessionId: "acp-v2",
      effectiveEpoch: "epoch-2",
    });
    const replacedState = tracker.sessions.get("hosted-replace");
    expect(replacedState?.sessionProtocol).toBe("acp_v1_stdio");
    expect(replacedState?.acpSessionId).toBe("acp-v2");
    expect(replacedState?.currentEpoch).toBe("epoch-2");
    expect(replacedState?.retiredEpochs.has("epoch-2")).toBe(false);

    // 2. In-place ACP -> native rollback on the same sessionId.
    expect(
      observeSessionIncarnation(tracker, {
        sessionId: "hosted-replace",
        sessionProtocol: "native",
        acpSessionId: null,
        acpTranscriptEpoch: null,
      }),
    ).toEqual({
      changed: true,
      replaced: true,
      rejected: false,
      effectiveProtocol: "native",
      effectiveAcpSessionId: null,
      effectiveEpoch: null,
    });
    expect(tracker.sessions.get("hosted-replace")?.retiredEpochs.has("epoch-2")).toBe(true);
    expect(isSessionSummaryRetired(tracker, "hosted-replace", "epoch-2")).toBe(true);
    expect(isSessionSummaryRetired(tracker, "hosted-replace", "epoch-1")).toBe(true);

    // Delayed /sessions snapshot carrying retired ACP v2/epoch-2 MUST be rejected and preserve native effective metadata.
    expect(
      observeSessionIncarnation(tracker, {
        sessionId: "hosted-replace",
        sessionProtocol: "acp_v1_stdio",
        acpSessionId: "acp-v2",
        acpTranscriptEpoch: "epoch-2",
      }),
    ).toEqual({
      changed: false,
      replaced: false,
      rejected: true,
      effectiveProtocol: "native",
      effectiveAcpSessionId: null,
      effectiveEpoch: null,
    });
    const rolledBackState = tracker.sessions.get("hosted-replace");
    expect(rolledBackState?.sessionProtocol).toBe("native");
    expect(rolledBackState?.acpSessionId).toBeNull();
    expect(rolledBackState?.currentEpoch).toBeNull();
  });

  it("does not retire a /transcript-discovered Resume epoch when a delayed /sessions poll delivers null from the stopped gap", () => {
    const tracker = createAcpIncarnationTracker();

    // Case A: /transcript 200 discovers Resume epoch-2 ahead of /sessions after /sessions saw epoch-1.
    observeSessionIncarnation(tracker, {
      sessionId: "hosted-resume-200",
      sessionProtocol: "acp_v1_stdio",
      acpSessionId: "acp-res-1",
      acpTranscriptEpoch: "epoch-1",
    });
    expect(tracker.sessions.get("hosted-resume-200")?.lastObservedSessionEpoch).toBe("epoch-1");

    const res200 = evaluateAcpTranscriptResponse(
      tracker,
      {
        sessionId: "hosted-resume-200",
        sessionProtocol: "acp_v1_stdio",
        acpSessionId: "acp-res-1",
        acpTranscriptEpoch: "epoch-1",
      },
      {
        session_id: "hosted-resume-200",
        resolved_session_id: "hosted-resume-200",
        acp_session_id: "acp-res-1",
        transcript_epoch: "epoch-2",
        transcript_availability: "partial",
        transcript_revision: 1,
        turns: [],
      },
    );
    expect(res200.accepted).toBe(true);
    expect(tracker.sessions.get("hosted-resume-200")?.currentEpoch).toBe("epoch-2");
    expect(tracker.sessions.get("hosted-resume-200")?.lastObservedSessionEpoch).toBeNull();

    // Delayed /sessions poll from the stopped gap delivers null -> MUST NOT retire live epoch-2!
    expect(
      observeSessionIncarnation(tracker, {
        sessionId: "hosted-resume-200",
        sessionProtocol: "acp_v1_stdio",
        acpSessionId: "acp-res-1",
        acpTranscriptEpoch: null,
      }),
    ).toEqual({
      changed: false,
      replaced: false,
      rejected: false,
      effectiveProtocol: "acp_v1_stdio",
      effectiveAcpSessionId: "acp-res-1",
      effectiveEpoch: "epoch-2",
    });
    expect(tracker.sessions.get("hosted-resume-200")?.retiredEpochs.has("epoch-2")).toBe(false);

    // Once /sessions confirms epoch-2, a subsequent genuine stop (epoch-2 -> null) DOES retire epoch-2.
    expect(
      observeSessionIncarnation(tracker, {
        sessionId: "hosted-resume-200",
        sessionProtocol: "acp_v1_stdio",
        acpSessionId: "acp-res-1",
        acpTranscriptEpoch: "epoch-2",
      }),
    ).toEqual({
      changed: false,
      replaced: false,
      rejected: false,
      effectiveProtocol: "acp_v1_stdio",
      effectiveAcpSessionId: "acp-res-1",
      effectiveEpoch: "epoch-2",
    });
    expect(tracker.sessions.get("hosted-resume-200")?.lastObservedSessionEpoch).toBe("epoch-2");
    expect(
      observeSessionIncarnation(tracker, {
        sessionId: "hosted-resume-200",
        sessionProtocol: "acp_v1_stdio",
        acpSessionId: "acp-res-1",
        acpTranscriptEpoch: null,
      }),
    ).toEqual({
      changed: true,
      replaced: false,
      rejected: false,
      effectiveProtocol: "acp_v1_stdio",
      effectiveAcpSessionId: "acp-res-1",
      effectiveEpoch: null,
    });
    expect(tracker.sessions.get("hosted-resume-200")?.retiredEpochs.has("epoch-2")).toBe(true);

    // Case B: /transcript 503 discovers Resume epoch-2 ahead of /sessions after /sessions saw epoch-1.
    observeSessionIncarnation(tracker, {
      sessionId: "hosted-resume-503",
      sessionProtocol: "acp_v1_stdio",
      acpSessionId: "acp-res-2",
      acpTranscriptEpoch: "epoch-1",
    });
    const res503 = evaluateAcpTranscriptError(
      tracker,
      {
        sessionId: "hosted-resume-503",
        sessionProtocol: "acp_v1_stdio",
        acpSessionId: "acp-res-2",
        acpTranscriptEpoch: "epoch-1",
      },
      {
        code: "transcript_unavailable",
        reason: "unstable_or_unreadable",
        resolved_session_id: "hosted-resume-503",
        acp_session_id: "acp-res-2",
        transcript_epoch: "epoch-2",
      },
    );
    expect(res503.accepted).toBe(true);
    expect(res503.epochChanged).toBe(true);
    expect(tracker.sessions.get("hosted-resume-503")?.currentEpoch).toBe("epoch-2");
    expect(tracker.sessions.get("hosted-resume-503")?.lastObservedSessionEpoch).toBeNull();

    // Delayed /sessions poll delivering null MUST NOT retire live epoch-2.
    expect(
      observeSessionIncarnation(tracker, {
        sessionId: "hosted-resume-503",
        sessionProtocol: "acp_v1_stdio",
        acpSessionId: "acp-res-2",
        acpTranscriptEpoch: null,
      }),
    ).toEqual({
      changed: false,
      replaced: false,
      rejected: false,
      effectiveProtocol: "acp_v1_stdio",
      effectiveAcpSessionId: "acp-res-2",
      effectiveEpoch: "epoch-2",
    });
    expect(tracker.sessions.get("hosted-resume-503")?.retiredEpochs.has("epoch-2")).toBe(false);
  });

  it("sets replaced: true on observeSessionIncarnation ONLY for genuine non-null protocol or acpSessionId replacement/rollback", () => {
    const tracker = createAcpIncarnationTracker();

    // 1. Initial creation with cold-start null metadata -> replaced: false.
    expect(
      observeSessionIncarnation(tracker, {
        sessionId: "hosted-enrich",
        sessionProtocol: null,
        acpSessionId: null,
      }),
    ).toEqual({
      changed: true,
      replaced: false,
      rejected: false,
      effectiveProtocol: null,
      effectiveAcpSessionId: null,
      effectiveEpoch: null,
    });

    // 2. Cold-start null -> non-null metadata enrichment -> replaced: false!
    expect(
      observeSessionIncarnation(tracker, {
        sessionId: "hosted-enrich",
        sessionProtocol: "acp_v1_stdio",
        acpSessionId: "acp-1",
        acpTranscriptEpoch: "epoch-1",
      }),
    ).toEqual({
      changed: true,
      replaced: false,
      rejected: false,
      effectiveProtocol: "acp_v1_stdio",
      effectiveAcpSessionId: "acp-1",
      effectiveEpoch: "epoch-1",
    });

    // 3. Resume epoch change on the SAME acpSessionId -> replaced: false.
    expect(
      observeSessionIncarnation(tracker, {
        sessionId: "hosted-enrich",
        sessionProtocol: "acp_v1_stdio",
        acpSessionId: "acp-1",
        acpTranscriptEpoch: "epoch-2",
      }),
    ).toEqual({
      changed: true,
      replaced: false,
      rejected: false,
      effectiveProtocol: "acp_v1_stdio",
      effectiveAcpSessionId: "acp-1",
      effectiveEpoch: "epoch-2",
    });

    // 4. Rejected retired-epoch poll -> replaced: false.
    expect(
      observeSessionIncarnation(tracker, {
        sessionId: "hosted-enrich",
        sessionProtocol: "acp_v1_stdio",
        acpSessionId: "acp-1",
        acpTranscriptEpoch: "epoch-1",
      }),
    ).toEqual({
      changed: false,
      replaced: false,
      rejected: true,
      effectiveProtocol: "acp_v1_stdio",
      effectiveAcpSessionId: "acp-1",
      effectiveEpoch: "epoch-2",
    });

    // 5. Explicit stop (non-null -> null epoch) -> replaced: false.
    expect(
      observeSessionIncarnation(tracker, {
        sessionId: "hosted-enrich",
        sessionProtocol: "acp_v1_stdio",
        acpSessionId: "acp-1",
        acpTranscriptEpoch: null,
      }),
    ).toEqual({
      changed: true,
      replaced: false,
      rejected: false,
      effectiveProtocol: "acp_v1_stdio",
      effectiveAcpSessionId: "acp-1",
      effectiveEpoch: null,
    });

    // 6. Genuine in-place ACP replacement (acp-1 -> acp-2) -> replaced: true!
    expect(
      observeSessionIncarnation(tracker, {
        sessionId: "hosted-enrich",
        sessionProtocol: "acp_v1_stdio",
        acpSessionId: "acp-2",
        acpTranscriptEpoch: "epoch-3",
      }),
    ).toEqual({
      changed: true,
      replaced: true,
      rejected: false,
      effectiveProtocol: "acp_v1_stdio",
      effectiveAcpSessionId: "acp-2",
      effectiveEpoch: "epoch-3",
    });

    // 7. Genuine ACP -> native rollback -> replaced: true!
    expect(
      observeSessionIncarnation(tracker, {
        sessionId: "hosted-enrich",
        sessionProtocol: "native",
        acpSessionId: null,
        acpTranscriptEpoch: null,
      }),
    ).toEqual({
      changed: true,
      replaced: true,
      rejected: false,
      effectiveProtocol: "native",
      effectiveAcpSessionId: null,
      effectiveEpoch: null,
    });

    // 8. Genuine native -> ACP upgrade -> replaced: true!
    expect(
      observeSessionIncarnation(tracker, {
        sessionId: "hosted-enrich",
        sessionProtocol: "acp_v1_stdio",
        acpSessionId: "acp-3",
        acpTranscriptEpoch: "epoch-4",
      }),
    ).toEqual({
      changed: true,
      replaced: true,
      rejected: false,
      effectiveProtocol: "acp_v1_stdio",
      effectiveAcpSessionId: "acp-3",
      effectiveEpoch: "epoch-4",
    });
  });
});
