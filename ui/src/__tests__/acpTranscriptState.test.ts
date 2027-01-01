import { describe, expect, it } from "vitest";
import { HubApiError } from "../api/client";
import {
  clearSessionIncarnation,
  countUnseenAcpAssistantTurns,
  createAcpIncarnationTracker,
  evaluateAcpTranscriptError,
  evaluateAcpTranscriptResponse,
  extractUncertainPermissionFencesCount,
  formatTranscriptUnavailableReason,
  getTranscriptTurnKey,
  markAcpTurnsSeen,
  observeSessionIncarnation,
  parseUncertainPermissionFences,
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
      "acp-turn-0123456789abcdef0123456789abcdef",
    );
    expect(getTranscriptTurnKey(acpAfterEviction)).toBe(
      getTranscriptTurnKey(acpBeforeEviction),
    );

    const nativeTurn = makeTurn(7, "assistant", "native", {
      created_at: "2027-01-01T10:00:00Z",
    });
    expect(getTranscriptTurnKey(nativeTurn)).toBe("7-2027-01-01T10:00:00Z");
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
    expect(obs).toEqual({ changed: true, effectiveEpoch: "epoch-2" });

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
    expect(staleSessionsObs).toEqual({ changed: false, effectiveEpoch: "epoch-2" });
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
});
