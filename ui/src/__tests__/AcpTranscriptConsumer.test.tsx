import React from "react";
import { describe, expect, it, vi } from "vitest";
import { act, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { App, computeUnreadByAgent, computeUnreadSeverityByAgent } from "../App";
import { HubApiClient, HubApiError } from "../api/client";
import { HubWsClient } from "../api/ws";
import { ChatPane } from "../components/ChatPane";
import { markAcpTurnsSeen } from "../lib/acpTranscriptState";
import type {
  AcpUncertainPermissionFence,
  DiscoveredSessionSummary,
  QueuedOperatorPrompt,
  SessionTranscriptResponse,
  TranscriptTurn,
} from "../types/api";
import { GOLDEN_VENDORS } from "./fixtures/vendors";

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}

function acpTurn(
  index: number,
  role: "user" | "assistant",
  content: string,
  entryKey: string,
  streaming = false,
): TranscriptTurn {
  return {
    index,
    role,
    content,
    entry_key: entryKey,
    streaming,
    thinking: null,
    tool_calls: [],
    created_at: null,
  };
}

function createMockWsClient() {
  const statusListeners = new Set<(connected: boolean) => void>();
  const channelListeners = new Map<string, Set<(frame: unknown) => void>>();
  const ws = {
    setToken: vi.fn(),
    connect: vi.fn(() => {
      for (const listener of statusListeners) listener(true);
    }),
    disconnect: vi.fn(),
    onStatusChange: vi.fn((cb: (connected: boolean) => void) => {
      statusListeners.add(cb);
      return () => statusListeners.delete(cb);
    }),
    subscribe: vi.fn((channel: string, cb: (frame: unknown) => void) => {
      let set = channelListeners.get(channel);
      if (!set) {
        set = new Set();
        channelListeners.set(channel, set);
      }
      set.add(cb);
      return () => set?.delete(cb);
    }),
    emitStatus(connected: boolean) {
      for (const listener of statusListeners) listener(connected);
    },
  };
  return ws as unknown as HubWsClient & { emitStatus: (connected: boolean) => void };
}

const SAMPLE_FENCE: AcpUncertainPermissionFence = {
  key: {
    hosted_session_id: "hosted-alice",
    vendor_session_id: "acp-conv-alice-1",
    agent_id: "alice",
    generation: 1,
    turn_id: "turn-4",
    permission_id: "perm-s5-1",
    attempt_id: "attempt-1",
  },
  decision: "allow_once",
  detail: "transport dropped after response write",
  latched_at_ms: 1735689600000,
};

interface AppHarnessOptions {
  initialSessions: DiscoveredSessionSummary[];
  initialAgent?: string;
  onTranscript: (target: string, url: string) => Promise<Response> | Response;
  onInterrupt?: (target: string) => Promise<Response> | Response;
  onQueue?: (target: string) => Promise<Response> | Response;
}

function mountAppHarness(opts: AppHarnessOptions) {
  let sessions: DiscoveredSessionSummary[] = opts.initialSessions;
  let transcriptHandler = opts.onTranscript;
  let interruptHandler =
    opts.onInterrupt ??
    ((target: string) =>
      jsonResponse({
        ok: true,
        session_id: target,
        interrupted: true,
      }));
  let queueHandler =
    opts.onQueue ??
    ((target: string) =>
      jsonResponse({
        session_id: target,
        is_busy: false,
        is_working: false,
        in_flight_unconfirmed: false,
        queue: [],
        queue_epoch: "q-epoch-1",
      }));

  const agents = [
    { id: "urn:fl:agent:alice", name_key: "alice", display_name: "Alice", project: "ferroloop", role: "assistant", status: "active" },
    { id: "urn:fl:agent:bob", name_key: "bob", display_name: "Bob", project: "ferroloop", role: "assistant", status: "active" },
  ];

  const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit): Promise<Response> => {
    const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
    const method = (init?.method ?? "GET").toUpperCase();

    if (url.endsWith("/api/v1/auth/session")) {
      return jsonResponse({
        authenticated: true,
        authority: { tier: "owner", login: "owner" },
      });
    }
    if (url.endsWith("/api/v1/settings")) {
      return jsonResponse({
        settings: {
          theme_preference: "dark",
          timezone: "UTC",
          acp_opt_in: true,
        },
      });
    }
    if (url.endsWith("/api/v1/vendors") || url.includes("/api/v1/vendors?")) {
      return jsonResponse(JSON.parse(GOLDEN_VENDORS));
    }
    if (url.includes("/api/v1/projects")) {
      return jsonResponse({ projects: [] });
    }
    if (url.includes("/api/v1/roles")) {
      return jsonResponse({ roles: [] });
    }
    if (url.includes("/api/v1/agents/liveness")) {
      return jsonResponse({
        liveness: agents.map((a) => ({
          agent: a.name_key,
          project: a.project,
          role: a.role,
          has_route: true,
          adapter: "synthetic",
          verdict: { status: "live" },
        })),
      });
    }
    if (url.endsWith("/api/v1/agents") || url.includes("/api/v1/agents?")) {
      return jsonResponse({ agents, areas: [], routes: [] });
    }
    if (url.endsWith("/api/v1/sessions")) {
      return jsonResponse({ sessions });
    }
    if (url.endsWith("/api/v1/hosted-sessions")) {
      return jsonResponse({ sessions: [] });
    }
    if (url.includes("/api/v1/wire/messages")) {
      return jsonResponse({ messages: [] });
    }
    if (url.includes("/api/v1/wire/status")) {
      return jsonResponse({ connected: true, delivery_observations: [] });
    }
    if (url.includes("/api/v1/workflows") || url.includes("/api/v1/stats") || url.includes("/api/v1/slash-commands") || url.includes("/api/v1/prs") || url.includes("/api/v1/worktrees")) {
      return jsonResponse({ workflows: [], runs: [], commands: [], prs: [], worktrees: [] });
    }
    if (url.includes("/acp/config")) {
      return jsonResponse({
        session_id: "hosted-alice",
        config: {},
        operation_support: { reset: "unsupported", compact: "unsupported" },
        usage: null,
      });
    }
    if (url.includes("/permissions")) {
      return jsonResponse({ session_id: "hosted-alice", permissions: [] });
    }
    const transcriptMatch = url.match(/\/api\/v1\/sessions\/([^/?]+)\/transcript/);
    if (transcriptMatch) {
      return await transcriptHandler(decodeURIComponent(transcriptMatch[1]), url);
    }
    const queueMatch = url.match(/\/api\/v1\/sessions\/([^/?]+)\/queue$/);
    if (queueMatch) {
      return await queueHandler(decodeURIComponent(queueMatch[1]));
    }
    const interruptMatch = url.match(/\/api\/v1\/sessions\/([^/?]+)\/interrupt$/);
    if (interruptMatch && method === "POST") {
      return await interruptHandler(decodeURIComponent(interruptMatch[1]));
    }
    return jsonResponse({});
  });

  const apiClient = new HubApiClient({
    baseUrl: "http://localhost:8787",
    fetchImpl: fetchMock as unknown as typeof fetch,
  });
  apiClient.setToken("test-token");
  const wsClient = createMockWsClient();

  const view = render(
    <App
      apiClient={apiClient}
      wsClient={wsClient}
      initialSelectedAgentName={opts.initialAgent ?? "alice"}
    />,
  );

  return {
    ...view,
    apiClient,
    wsClient,
    fetchMock,
    setSessions(next: DiscoveredSessionSummary[]) {
      sessions = next;
    },
    setTranscriptHandler(fn: AppHarnessOptions["onTranscript"]) {
      transcriptHandler = fn;
    },
    setInterruptHandler(fn: NonNullable<AppHarnessOptions["onInterrupt"]>) {
      interruptHandler = fn;
    },
    setQueueHandler(fn: NonNullable<AppHarnessOptions["onQueue"]>) {
      queueHandler = fn;
    },
    refresh() {
      fireEvent.click(screen.getByTestId("chat-refresh-btn"));
    },
  };
}

describe("ACP Transcript UI Consumer (PR 2)", () => {
  it("preserves exact DOM row nodes across streaming growth and tail eviction using entry_key", async () => {
    const initialTurns = [
      acpTurn(0, "user", "First prompt", "acp-turn-0001", false),
      acpTurn(1, "assistant", "First reply", "acp-turn-0002", false),
      acpTurn(2, "assistant", "Streaming chunk 1", "acp-turn-0003", true),
    ];

    const { rerender, container } = render(
      <ChatPane
        agentName="alice"
        agentDisplayName="Alice"
        adapter="synthetic"
        sessionId="hosted-alice"
        sessionProtocol="acp_v1_stdio"
        acpSessionId="acp-conv-1"
        acpTranscriptEpoch="epoch-1"
        turns={initialTurns}
        transcriptRefreshState="ready"
        transcriptAvailability="available"
        transcriptTruncated={false}
        isBusy={true}
        isWorking={true}
      />,
    );

    const card1Before = container.querySelector('[data-entry-key="acp-turn-0002"]');
    const card2Before = container.querySelector('[data-entry-key="acp-turn-0003"]');
    expect(card1Before).not.toBeNull();
    expect(card2Before).not.toBeNull();
    expect(card2Before).toHaveAttribute("data-streaming", "true");
    expect(within(card2Before as HTMLElement).getByTestId("turn-streaming-indicator")).toHaveTextContent("Streaming");

    // Tail eviction drops acp-turn-0001; acp-turn-0002 shifts index 1 -> 0; acp-turn-0003 shifts 2 -> 1 and settles!
    const evictedSettledTurns = [
      acpTurn(0, "assistant", "First reply", "acp-turn-0002", false),
      acpTurn(1, "assistant", "Streaming chunk 1 — settled final text", "acp-turn-0003", false),
      acpTurn(2, "user", "Next prompt", "acp-turn-0004", false),
    ];

    rerender(
      <ChatPane
        agentName="alice"
        agentDisplayName="Alice"
        adapter="synthetic"
        sessionId="hosted-alice"
        sessionProtocol="acp_v1_stdio"
        acpSessionId="acp-conv-1"
        acpTranscriptEpoch="epoch-1"
        turns={evictedSettledTurns}
        transcriptRefreshState="ready"
        transcriptAvailability="available"
        transcriptTruncated={true}
        isBusy={false}
        isWorking={false}
      />,
    );

    const card1After = container.querySelector('[data-entry-key="acp-turn-0002"]');
    const card2After = container.querySelector('[data-entry-key="acp-turn-0003"]');
    expect(card1After).toBe(card1Before);
    expect(card2After).toBe(card2Before);
    expect(card2After).not.toHaveAttribute("data-streaming");
    expect(within(card2After as HTMLElement).queryByTestId("turn-streaming-indicator")).toBeNull();
    expect(card2After).toHaveTextContent("Streaming chunk 1 — settled final text");
    expect(screen.getByTestId("chat-truncated-history-banner")).toBeInTheDocument();
  });

  it("explicitly distinguishes partial (including 0 turns), truncated, unavailable (503), and genuinely empty history", () => {
    const baseProps = {
      agentName: "alice",
      agentDisplayName: "Alice",
      adapter: "synthetic",
      sessionId: "hosted-alice",
      sessionProtocol: "acp_v1_stdio" as const,
      acpSessionId: "acp-conv-1",
      acpTranscriptEpoch: "epoch-1",
    };

    // 1. Partial with 0 turns -> MUST show partial empty notice, NEVER generic "No transcript turns recorded".
    const { rerender } = render(
      <ChatPane
        {...baseProps}
        turns={[]}
        transcriptRefreshState="ready"
        transcriptAvailability="partial"
        transcriptTruncated={false}
      />,
    );
    expect(screen.getByTestId("chat-partial-history-empty")).toBeInTheDocument();
    expect(screen.queryByTestId("chat-empty-state")).toBeNull();
    expect(screen.queryByTestId("chat-truncated-history-banner")).toBeNull();
    expect(screen.queryByTestId("chat-history-unavailable")).toBeNull();

    // 2. Partial + Truncated with turns -> both distinct banners shown.
    rerender(
      <ChatPane
        {...baseProps}
        turns={[acpTurn(0, "assistant", "Resumed reply", "acp-turn-r1", false)]}
        transcriptRefreshState="ready"
        transcriptAvailability="partial"
        transcriptTruncated={true}
      />,
    );
    expect(screen.getByTestId("chat-partial-history-banner")).toBeInTheDocument();
    expect(screen.getByTestId("chat-truncated-history-banner")).toBeInTheDocument();
    expect(screen.queryByTestId("chat-partial-history-empty")).toBeNull();
    expect(screen.queryByTestId("chat-empty-state")).toBeNull();

    // 3. Unavailable (503) -> explicit unavailable banner with structured reason, NEVER empty state.
    rerender(
      <ChatPane
        {...baseProps}
        turns={[]}
        transcriptRefreshState="unavailable"
        transcriptUnavailableReason="protocol_integrity_fenced"
      />,
    );
    expect(screen.getByTestId("chat-history-unavailable")).toHaveTextContent(
      /History unavailable.*protocol integrity/i,
    );
    expect(screen.queryByTestId("chat-empty-state")).toBeNull();
    expect(screen.queryByTestId("chat-partial-history-empty")).toBeNull();

    // 4. Genuinely empty (`available` + 0 turns + not truncated) -> standard empty state only.
    rerender(
      <ChatPane
        {...baseProps}
        turns={[]}
        transcriptRefreshState="ready"
        transcriptAvailability="available"
        transcriptTruncated={false}
      />,
    );
    expect(screen.getByTestId("chat-empty-state")).toBeInTheDocument();
    expect(screen.queryByTestId("chat-partial-history-empty")).toBeNull();
    expect(screen.queryByTestId("chat-partial-history-banner")).toBeNull();
    expect(screen.queryByTestId("chat-truncated-history-banner")).toBeNull();
    expect(screen.queryByTestId("chat-history-unavailable")).toBeNull();
  });

  it("accepts lower transcript_revision across Resume restart on the same acp_session_id, rejects stale old-epoch 200/503, and never merges old native archive into an ACP replacement", async () => {
    const aliceEpoch1: DiscoveredSessionSummary = {
      id: "hosted-alice",
      source: "route",
      adapter: "synthetic",
      persona: "alice",
      status: "active",
      session_protocol: "acp_v1_stdio",
      acp_session_id: "acp-conv-alice",
      acp_generation: 1,
      acp_transcript_epoch: "epoch-1",
      is_busy: false,
      is_working: false,
      in_flight_unconfirmed: false,
    };

    let currentTranscript: () => Promise<Response> | Response = () =>
      jsonResponse({
        session_id: "hosted-alice",
        resolved_session_id: "hosted-alice",
        acp_session_id: "acp-conv-alice",
        transcript_epoch: "epoch-1",
        transcript_availability: "available",
        transcript_truncated: false,
        transcript_revision: 12,
        total_turns: 1,
        turns: [acpTurn(0, "assistant", "Epoch 1 revision 12 message", "acp-turn-e1-1", false)],
        is_busy: false,
        is_working: false,
        in_flight_unconfirmed: false,
        queue: [],
        queue_epoch: "q-1",
        uncertain_permission_fences: [],
        uncertain_permission_fences_count: 0,
      } satisfies SessionTranscriptResponse);

    const h = mountAppHarness({
      initialSessions: [aliceEpoch1],
      onTranscript: () => currentTranscript(),
    });

    try {
      await screen.findByText("Epoch 1 revision 12 message");

      // Same epoch with LOWER revision (9 < 12) must be rejected without clobbering rev 12.
      currentTranscript = () =>
        jsonResponse({
          session_id: "hosted-alice",
          resolved_session_id: "hosted-alice",
          acp_session_id: "acp-conv-alice",
          transcript_epoch: "epoch-1",
          transcript_availability: "available",
          transcript_truncated: false,
          transcript_revision: 9,
          total_turns: 1,
          turns: [acpTurn(0, "assistant", "STALE rev 9 text", "acp-turn-e1-old", false)],
          is_busy: false,
          is_working: false,
          queue: [],
          queue_epoch: "q-1",
        });
      h.refresh();
      await waitFor(() => expect(h.fetchMock).toHaveBeenCalled());
      expect(screen.getByText("Epoch 1 revision 12 message")).toBeInTheDocument();
      expect(screen.queryByText("STALE rev 9 text")).toBeNull();

      // Resume restart on the SAME session_id and SAME acp_session_id -> new epoch-2 with lower revision 1 and partial 0 turns!
      const aliceEpoch2: DiscoveredSessionSummary = {
        ...aliceEpoch1,
        acp_generation: 2,
        acp_transcript_epoch: "epoch-2",
      };
      h.setSessions([aliceEpoch2]);
      currentTranscript = () =>
        jsonResponse({
          session_id: "hosted-alice",
          resolved_session_id: "hosted-alice",
          acp_session_id: "acp-conv-alice",
          transcript_epoch: "epoch-2",
          transcript_availability: "partial",
          transcript_truncated: false,
          transcript_revision: 1,
          total_turns: 0,
          turns: [],
          is_busy: false,
          is_working: false,
          queue: [],
          queue_epoch: "q-1",
        });
      h.refresh();
      await screen.findByTestId("chat-partial-history-empty");
      expect(screen.queryByText("Epoch 1 revision 12 message")).toBeNull();

      // Late 503 from retired epoch-1 must be ignored (must not overwrite epoch-2 partial state).
      currentTranscript = () =>
        jsonResponse(
          {
            code: "transcript_unavailable",
            reason: "protocol_integrity_fenced",
            resolved_session_id: "hosted-alice",
            acp_session_id: "acp-conv-alice",
            transcript_epoch: "epoch-1",
          },
          503,
        );
      h.refresh();
      await new Promise((r) => setTimeout(r, 30));
      expect(screen.getByTestId("chat-partial-history-empty")).toBeInTheDocument();
      expect(screen.queryByTestId("chat-history-unavailable")).toBeNull();

      // Reconnect reconciles cleanly to a replacement ACP session and rejects native archive bleed.
      const aliceReplacement: DiscoveredSessionSummary = {
        id: "hosted-alice-replacement",
        source: "route",
        adapter: "synthetic",
        persona: "alice",
        status: "active",
        session_protocol: "acp_v1_stdio",
        acp_session_id: "acp-conv-alice-replacement",
        acp_generation: 1,
        acp_transcript_epoch: "epoch-3",
        is_busy: false,
        is_working: false,
      };
      h.setSessions([aliceReplacement]);
      let servedNativeBleed = false;
      currentTranscript = () => {
        if (!servedNativeBleed) {
          servedNativeBleed = true;
          // Simulate an unexpected old native archive body targeting replacement ID -> must be rejected!
          return jsonResponse({
            session_id: "hosted-alice-replacement",
            resolved_session_id: "hosted-alice-replacement",
            turns: [{ index: 0, role: "assistant", content: "OLD NATIVE ARCHIVE BLEED", tool_calls: [], thinking: null, created_at: null }],
          });
        }
        return jsonResponse({
          session_id: "hosted-alice-replacement",
          resolved_session_id: "hosted-alice-replacement",
          acp_session_id: "acp-conv-alice-replacement",
          transcript_epoch: "epoch-3",
          transcript_availability: "available",
          transcript_truncated: false,
          transcript_revision: 1,
          total_turns: 1,
          turns: [acpTurn(0, "assistant", "Fresh replacement turn", "acp-turn-rep-1", false)],
          is_busy: false,
          is_working: false,
          queue: [],
          queue_epoch: "q-1",
        });
      };

      await act(async () => {
        h.wsClient.emitStatus(false);
        h.wsClient.emitStatus(true);
      });
      await waitFor(() => expect(servedNativeBleed).toBe(true));
      expect(screen.queryByText("OLD NATIVE ARCHIVE BLEED")).toBeNull();

      h.refresh();
      await screen.findByText("Fresh replacement turn");
      expect(screen.queryByText("OLD NATIVE ARCHIVE BLEED")).toBeNull();
    } finally {
      h.unmount();
    }
  });

  it("refreshes background ACP sessions and updates unread badge resilient to tail eviction", async () => {
    const aliceSession: DiscoveredSessionSummary = {
      id: "hosted-alice",
      source: "route",
      adapter: "synthetic",
      persona: "alice",
      status: "active",
      session_protocol: "acp_v1_stdio",
      acp_session_id: "acp-alice-1",
      acp_generation: 1,
      acp_transcript_epoch: "epoch-a1",
      is_busy: false,
      is_working: false,
    };
    let bobSession: DiscoveredSessionSummary = {
      id: "hosted-bob",
      source: "route",
      adapter: "synthetic",
      persona: "bob",
      status: "active",
      session_protocol: "acp_v1_stdio",
      acp_session_id: "acp-bob-1",
      acp_generation: 1,
      acp_transcript_epoch: "epoch-b1",
      is_busy: true,
      is_working: true,
    };

    let bobTranscript: SessionTranscriptResponse = {
      session_id: "hosted-bob",
      resolved_session_id: "hosted-bob",
      acp_session_id: "acp-bob-1",
      transcript_epoch: "epoch-b1",
      transcript_availability: "available",
      transcript_truncated: false,
      transcript_revision: 2,
      total_turns: 2,
      turns: [
        acpTurn(0, "user", "Start task", "acp-turn-bob-u0", false),
        acpTurn(1, "assistant", "Initial baseline reply", "acp-turn-bob-a0", false),
      ],
      is_busy: true,
      is_working: true,
      queue: [],
      queue_epoch: "q-1",
    };

    const h = mountAppHarness({
      initialSessions: [aliceSession, bobSession],
      initialAgent: "alice",
      onTranscript: (target) => {
        if (target === "hosted-bob") {
          return jsonResponse(bobTranscript);
        }
        return jsonResponse({
          session_id: "hosted-alice",
          resolved_session_id: "hosted-alice",
          acp_session_id: "acp-alice-1",
          transcript_epoch: "epoch-a1",
          transcript_availability: "available",
          transcript_truncated: false,
          transcript_revision: 1,
          total_turns: 1,
          turns: [acpTurn(0, "assistant", "Alice active turn", "acp-turn-alice-a0", false)],
          is_busy: false,
          is_working: false,
          queue: [],
          queue_epoch: "q-1",
        });
      },
    });

    try {
      await screen.findByText("Alice active turn");
      // First observation establishes Bob's baseline -> no unread badge yet.
      await waitFor(() =>
        expect(
          h.fetchMock.mock.calls.some(([u]) => String(u).includes("/sessions/hosted-bob/transcript")),
        ).toBe(true),
      );
      expect(screen.queryByTestId("unread-badge-bob")).toBeNull();

      // Bob finishes working (is_working/is_busy flips true -> false) AND tail eviction shifts indices down,
      // evicting bob-u0 and bob-a0 completely while keeping turns.length === 2 (indices 0..1)!
      bobSession = { ...bobSession, is_busy: false, is_working: false };
      bobTranscript = {
        ...bobTranscript,
        transcript_truncated: true,
        transcript_revision: 6,
        total_turns: 2,
        is_busy: false,
        is_working: false,
        turns: [
          acpTurn(0, "assistant", "New reply 1 after eviction", "acp-turn-bob-a1", false),
          acpTurn(1, "assistant", "New reply 2 after eviction", "acp-turn-bob-a2", false),
        ],
      };
      h.setSessions([aliceSession, bobSession]);
      h.refresh();

      // Even though turn.index stayed in 0..1 (never > baseline index 1), entry_key tracking detects 2 unread replies!
      await waitFor(() => {
        expect(screen.getByTestId("unread-badge-bob")).toHaveTextContent("2");
      });

      // Switching to Bob displays Bob's turns and clears the unread badge.
      fireEvent.click(screen.getByTestId("agent-row-bob"));
      await screen.findByText("New reply 2 after eviction");
      await waitFor(() => {
        expect(screen.queryByTestId("unread-badge-bob")).toBeNull();
      });
    } finally {
      h.unmount();
    }
  });

  it("rejects stale in-flight responses across agent switching A -> B -> A without retiring A's still-live epoch", async () => {
    const aliceSession: DiscoveredSessionSummary = {
      id: "hosted-alice",
      source: "route",
      adapter: "synthetic",
      persona: "alice",
      status: "active",
      session_protocol: "acp_v1_stdio",
      acp_session_id: "acp-alice-1",
      acp_generation: 1,
      acp_transcript_epoch: "epoch-a1",
      is_busy: false,
      is_working: false,
    };
    const bobSession: DiscoveredSessionSummary = {
      id: "hosted-bob",
      source: "route",
      adapter: "synthetic",
      persona: "bob",
      status: "active",
      session_protocol: "acp_v1_stdio",
      acp_session_id: "acp-bob-1",
      acp_generation: 1,
      acp_transcript_epoch: "epoch-b1",
      is_busy: false,
      is_working: false,
    };

    let releaseDelayedBob: ((res: Response) => void) | null = null;
    let holdBobNext = false;
    let aliceRev = 2;

    const h = mountAppHarness({
      initialSessions: [aliceSession, bobSession],
      initialAgent: "alice",
      onTranscript: (target) => {
        if (target === "hosted-bob") {
          if (holdBobNext) {
            holdBobNext = false;
            return new Promise<Response>((resolve) => {
              releaseDelayedBob = resolve;
            });
          }
          return jsonResponse({
            session_id: "hosted-bob",
            resolved_session_id: "hosted-bob",
            acp_session_id: "acp-bob-1",
            transcript_epoch: "epoch-b1",
            transcript_availability: "available",
            transcript_truncated: false,
            transcript_revision: 1,
            total_turns: 1,
            turns: [acpTurn(0, "assistant", "Bob initial reply", "acp-turn-bob-0", false)],
            is_busy: false,
            is_working: false,
            queue: [],
          });
        }
        return jsonResponse({
          session_id: "hosted-alice",
          resolved_session_id: "hosted-alice",
          acp_session_id: "acp-alice-1",
          transcript_epoch: "epoch-a1",
          transcript_availability: "available",
          transcript_truncated: false,
          transcript_revision: aliceRev,
          total_turns: 1,
          turns: [acpTurn(0, "assistant", `Alice live rev ${aliceRev}`, "acp-turn-alice-0", false)],
          is_busy: false,
          is_working: false,
          queue: [],
        });
      },
    });

    try {
      await screen.findByText("Alice live rev 2");

      // Switch A -> B with B's read held in flight, then switch back B -> A on A's SAME live epoch-a1!
      holdBobNext = true;
      fireEvent.click(screen.getByTestId("agent-row-bob"));
      await waitFor(() => expect(releaseDelayedBob).not.toBeNull());

      aliceRev = 3;
      fireEvent.click(screen.getByTestId("agent-row-alice"));
      await screen.findByText("Alice live rev 3");

      // Now release Bob's stale in-flight response — it must NOT overwrite Alice's view!
      await act(async () => {
        releaseDelayedBob!(
          jsonResponse({
            session_id: "hosted-bob",
            resolved_session_id: "hosted-bob",
            acp_session_id: "acp-bob-1",
            transcript_epoch: "epoch-b1",
            transcript_availability: "available",
            transcript_truncated: false,
            transcript_revision: 9,
            total_turns: 1,
            turns: [acpTurn(0, "assistant", "STALE BOB RESPONSE", "acp-turn-bob-stale", false)],
            is_busy: false,
            is_working: false,
            queue: [],
          }),
        );
      });

      expect(screen.getByText("Alice live rev 3")).toBeInTheDocument();
      expect(screen.queryByText("STALE BOB RESPONSE")).toBeNull();
    } finally {
      h.unmount();
    }
  });

  it("preserves queue, queue_unavailable, is_busy vs is_working, in_flight_unconfirmed, and uncertain_permission_fences across 200 and 503", async () => {
    const aliceSession: DiscoveredSessionSummary = {
      id: "hosted-alice",
      source: "route",
      adapter: "synthetic",
      persona: "alice",
      status: "active",
      session_protocol: "acp_v1_stdio",
      acp_session_id: "acp-conv-alice-1",
      acp_generation: 1,
      acp_transcript_epoch: "epoch-1",
      is_busy: true,
      is_working: false,
      in_flight_unconfirmed: true,
      acp_permission_fenced: true,
      uncertain_permission_fences_count: 1,
      acp_uncertain_permission_fences: [SAMPLE_FENCE],
    };

    const queuedItem: QueuedOperatorPrompt = {
      id: "q-unconfirmed-1",
      session_id: "hosted-alice",
      persona: "alice",
      prompt: "Queued follow-up behind fence",
      by: "owner",
      source: "operator",
      delivery_state: "pending",
      created_at: "2027-01-01T11:00:00Z",
    };

    let mode: "fenced-200" | "queue-unavailable-200" | "unavailable-503" = "fenced-200";
    const h = mountAppHarness({
      initialSessions: [aliceSession],
      onTranscript: () => {
        if (mode === "fenced-200") {
          return jsonResponse({
            session_id: "hosted-alice",
            resolved_session_id: "hosted-alice",
            acp_session_id: "acp-conv-alice-1",
            transcript_epoch: "epoch-1",
            transcript_availability: "available",
            transcript_truncated: false,
            transcript_revision: 4,
            total_turns: 1,
            turns: [acpTurn(0, "user", "Prompt awaiting permission outcome", "acp-turn-u0", false)],
            is_busy: true,
            is_working: false,
            in_flight_unconfirmed: true,
            queue: [queuedItem],
            queue_epoch: "q-epoch-1",
            uncertain_permission_fences: [SAMPLE_FENCE],
            uncertain_permission_fences_count: 1,
          });
        }
        if (mode === "queue-unavailable-200") {
          return jsonResponse({
            session_id: "hosted-alice",
            resolved_session_id: "hosted-alice",
            acp_session_id: "acp-conv-alice-1",
            transcript_epoch: "epoch-1",
            transcript_availability: "available",
            transcript_truncated: false,
            transcript_revision: 5,
            total_turns: 2,
            turns: [
              acpTurn(0, "user", "Prompt awaiting permission outcome", "acp-turn-u0", false),
              acpTurn(1, "assistant", "Text arrived while store queue unavailable", "acp-turn-a1", false),
            ],
            queue_unavailable: true,
          });
        }
        return jsonResponse(
          {
            code: "transcript_unavailable",
            reason: "protocol_integrity_fenced",
            resolved_session_id: "hosted-alice",
            acp_session_id: "acp-conv-alice-1",
            transcript_epoch: "epoch-1",
            is_busy: true,
            is_working: false,
            in_flight_unconfirmed: true,
            queue: [queuedItem],
            queue_epoch: "q-epoch-1",
            uncertain_permission_fences: [SAMPLE_FENCE],
            uncertain_permission_fences_count: 1,
          },
          503,
        );
      },
    });

    try {
      await waitFor(() => {
        expect(h.container.querySelector('[data-entry-key="acp-turn-u0"]')).not.toBeNull();
      });
      // ReadyIdle + uncertain fence + unconfirmed: is_working=false -> Waiting for confirmation, NO working spinner!
      expect(screen.getByTestId("session-busy-badge")).toHaveTextContent("Busy · Waiting for confirmation");
      expect(screen.queryByTestId("live-thinking-indicator")).toBeNull();
      expect(screen.getByTestId("prompt-queue-bar")).toHaveTextContent("Queued follow-up behind fence");
      expect(screen.getByText(/Previous send could not be confirmed/i)).toBeInTheDocument();
      expect(screen.getByTestId("acp-uncertain-permission-fence-banner")).toHaveTextContent(
        "perm-s5-1",
      );

      // queue_unavailable: true must show queue-unavailable banner AND never wipe in_flight_unconfirmed or fences!
      mode = "queue-unavailable-200";
      h.refresh();
      await screen.findByText("Text arrived while store queue unavailable");
      expect(screen.getByTestId("queue-unavailable-banner")).toBeInTheDocument();
      expect(screen.getByText(/Previous send could not be confirmed/i)).toBeInTheDocument();
      expect(screen.getByTestId("acp-uncertain-permission-fence-banner")).toHaveTextContent(
        "perm-s5-1",
      );

      // 503 protocol_integrity_fenced shows explicit unavailable banner while preserving queue and fences!
      mode = "unavailable-503";
      h.refresh();
      await screen.findByTestId("chat-history-unavailable");
      expect(screen.getByTestId("chat-history-unavailable")).toHaveTextContent(/protocol integrity/i);
      expect(screen.getByTestId("prompt-queue-bar")).toHaveTextContent("Queued follow-up behind fence");
      expect(screen.getByTestId("acp-uncertain-permission-fence-banner")).toHaveTextContent("perm-s5-1");
    } finally {
      h.unmount();
    }
  });

  it("handles tool-first Stop with queued successor draining once into transcript", async () => {
    const aliceSession: DiscoveredSessionSummary = {
      id: "hosted-alice",
      source: "route",
      adapter: "synthetic",
      persona: "alice",
      status: "active",
      session_protocol: "acp_v1_stdio",
      acp_session_id: "acp-conv-stop",
      acp_generation: 1,
      acp_transcript_epoch: "epoch-stop-1",
      is_busy: true,
      is_working: true,
      in_flight_unconfirmed: false,
    };

    const successorQueueItem: QueuedOperatorPrompt = {
      id: "q-successor-1",
      session_id: "hosted-alice",
      persona: "alice",
      prompt: "Queued successor after stop",
      by: "owner",
      source: "operator",
      delivery_state: "pending",
      created_at: "2027-01-01T11:05:00Z",
    };

    let stage: "tool-first-running" | "successor-streaming" | "settled" = "tool-first-running";
    let interruptCalls = 0;

    const h = mountAppHarness({
      initialSessions: [aliceSession],
      onTranscript: () => {
        if (stage === "tool-first-running") {
          // Tool-first turn: settled prior assistant text or user prompt only, is_working=true while tool executes!
          return jsonResponse({
            session_id: "hosted-alice",
            resolved_session_id: "hosted-alice",
            acp_session_id: "acp-conv-stop",
            transcript_epoch: "epoch-stop-1",
            transcript_availability: "available",
            transcript_truncated: false,
            transcript_revision: 2,
            total_turns: 2,
            turns: [
              acpTurn(0, "user", "Run long tool task", "acp-turn-stop-u0", false),
              acpTurn(1, "assistant", "Starting tool call...", "acp-turn-stop-a0", false),
            ],
            is_busy: true,
            is_working: true,
            in_flight_unconfirmed: false,
            queue: [successorQueueItem],
            queue_epoch: "q-stop-1",
            uncertain_permission_fences: [],
            uncertain_permission_fences_count: 0,
          });
        }
        if (stage === "successor-streaming") {
          return jsonResponse({
            session_id: "hosted-alice",
            resolved_session_id: "hosted-alice",
            acp_session_id: "acp-conv-stop",
            transcript_epoch: "epoch-stop-1",
            transcript_availability: "available",
            transcript_truncated: false,
            transcript_revision: 4,
            total_turns: 4,
            turns: [
              acpTurn(0, "user", "Run long tool task", "acp-turn-stop-u0", false),
              acpTurn(1, "assistant", "Starting tool call...", "acp-turn-stop-a0", false),
              acpTurn(2, "user", "Queued successor after stop", "acp-turn-stop-u1", false),
              acpTurn(3, "assistant", "Handling successor...", "acp-turn-stop-a1", true),
            ],
            is_busy: true,
            is_working: true,
            in_flight_unconfirmed: false,
            queue: [],
            queue_epoch: "q-stop-1",
            uncertain_permission_fences: [],
            uncertain_permission_fences_count: 0,
          });
        }
        return jsonResponse({
          session_id: "hosted-alice",
          resolved_session_id: "hosted-alice",
          acp_session_id: "acp-conv-stop",
          transcript_epoch: "epoch-stop-1",
          transcript_availability: "available",
          transcript_truncated: false,
          transcript_revision: 5,
          total_turns: 4,
          turns: [
            acpTurn(0, "user", "Run long tool task", "acp-turn-stop-u0", false),
            acpTurn(1, "assistant", "Starting tool call...", "acp-turn-stop-a0", false),
            acpTurn(2, "user", "Queued successor after stop", "acp-turn-stop-u1", false),
            acpTurn(3, "assistant", "Handling successor... completed cleanly.", "acp-turn-stop-a1", false),
          ],
          is_busy: false,
          is_working: false,
          in_flight_unconfirmed: false,
          queue: [],
          queue_epoch: "q-stop-1",
          uncertain_permission_fences: [],
          uncertain_permission_fences_count: 0,
        });
      },
      onInterrupt: () => {
        interruptCalls += 1;
        stage = "successor-streaming";
        return jsonResponse({ ok: true, session_id: "hosted-alice", interrupted: true });
      },
    });

    try {
      await screen.findByText("Starting tool call...");
      // Despite settled prose turn, Hub is_working=true keeps "Busy · Working" active!
      expect(screen.getByTestId("session-busy-badge")).toHaveTextContent("Busy · Working");
      expect(screen.getByTestId("prompt-queue-bar")).toHaveTextContent("Queued successor after stop");

      // Arm and confirm Stop.
      fireEvent.click(screen.getByTestId("interrupt-session-btn"));
      fireEvent.click(screen.getByTestId("interrupt-confirm-btn"));

      await screen.findByText("Handling successor...");
      expect(interruptCalls).toBe(1);
      expect(screen.queryByTestId("prompt-queue-bar")).toBeNull();
      const successorCards = Array.from(
        h.container.querySelectorAll('article[data-testid^="turn-card-"]'),
      ).filter((el) => el.textContent?.includes("Queued successor after stop"));
      expect(successorCards).toHaveLength(1);
      expect(h.container.querySelectorAll('[data-entry-key="acp-turn-stop-u1"]')).toHaveLength(1);
      expect(screen.getByTestId("session-busy-badge")).toHaveTextContent("Busy · Working");

      const streamingCardBefore = h.container.querySelector('[data-entry-key="acp-turn-stop-a1"]');
      expect(streamingCardBefore).toHaveAttribute("data-streaming", "true");

      // Successor finishes and settles on the exact same DOM node.
      stage = "settled";
      h.setSessions([{ ...aliceSession, is_busy: false, is_working: false }]);
      h.refresh();
      await screen.findByText("Handling successor... completed cleanly.");

      const settledCardAfter = h.container.querySelector('[data-entry-key="acp-turn-stop-a1"]');
      expect(settledCardAfter).toBe(streamingCardBefore);
      expect(settledCardAfter).not.toHaveAttribute("data-streaming");
      const settledSuccessorCards = Array.from(
        h.container.querySelectorAll('article[data-testid^="turn-card-"]'),
      ).filter((el) => el.textContent?.includes("Queued successor after stop"));
      expect(settledSuccessorCards).toHaveLength(1);
      expect(screen.getByTestId("session-busy-badge")).toHaveTextContent("Idle");
    } finally {
      h.unmount();
    }
  });

  it("rejects stale lower revision and stale pre-restart 503 in standalone ChatPane mode", async () => {
    let fetchStep = 0;
    const mockApiClient = {
      getToken: () => "tok",
      getBaseUrl: () => "http://localhost:8787",
      getPrincipalKey: () => "owner",
      listSlashCommands: vi.fn(async () => ({ commands: [] })),
      getSessionTranscript: vi.fn(async () => {
        fetchStep += 1;
        if (fetchStep === 1) {
          return {
            session_id: "hosted-alice",
            resolved_session_id: "hosted-alice",
            acp_session_id: "acp-conv-1",
            transcript_epoch: "epoch-1",
            transcript_availability: "available",
            transcript_truncated: false,
            transcript_revision: 5,
            total_turns: 1,
            turns: [acpTurn(0, "assistant", "Standalone rev 5", "acp-turn-s5", false)],
            is_busy: false,
            is_working: false,
            queue: [],
          } satisfies SessionTranscriptResponse;
        }
        if (fetchStep === 2) {
          // Stale lower revision in same epoch -> rejected.
          return {
            session_id: "hosted-alice",
            resolved_session_id: "hosted-alice",
            acp_session_id: "acp-conv-1",
            transcript_epoch: "epoch-1",
            transcript_availability: "available",
            transcript_truncated: false,
            transcript_revision: 2,
            total_turns: 1,
            turns: [acpTurn(0, "assistant", "STALE standalone rev 2", "acp-turn-s2", false)],
            is_busy: false,
            is_working: false,
            queue: [],
          } satisfies SessionTranscriptResponse;
        }
        // Current-epoch 503 protocol_integrity_fenced -> renders explicit unavailable banner.
        throw new HubApiError(503, "fenced", undefined, undefined, {
          code: "transcript_unavailable",
          reason: "protocol_integrity_fenced",
          resolved_session_id: "hosted-alice",
          acp_session_id: "acp-conv-1",
          transcript_epoch: "epoch-1",
          queue_unavailable: true,
        });
      }),
    } as unknown as HubApiClient;

    render(
      <ChatPane
        agentName="alice"
        agentDisplayName="Alice"
        adapter="synthetic"
        sessionId="hosted-alice"
        sessionProtocol="acp_v1_stdio"
        acpSessionId="acp-conv-1"
        acpTranscriptEpoch="epoch-1"
        apiClient={mockApiClient}
      />,
    );

    await screen.findByText("Standalone rev 5");
    fireEvent.click(screen.getByTestId("chat-refresh-btn"));
    await waitFor(() => expect(mockApiClient.getSessionTranscript).toHaveBeenCalledTimes(2));
    expect(screen.getByText("Standalone rev 5")).toBeInTheDocument();
    expect(screen.queryByText("STALE standalone rev 2")).toBeNull();

    fireEvent.click(screen.getByTestId("chat-refresh-btn"));
    await screen.findByTestId("chat-history-unavailable");
    expect(screen.getByTestId("queue-unavailable-banner")).toBeInTheDocument();
  });

  it("scans background ACP agents even when default agent selection falls back to the first roster agent", async () => {
    const aliceSession: DiscoveredSessionSummary = {
      id: "hosted-alice",
      source: "route",
      adapter: "synthetic",
      persona: "alice",
      status: "active",
      session_protocol: "acp_v1_stdio",
      acp_session_id: "acp-alice-fb",
      acp_generation: 1,
      acp_transcript_epoch: "epoch-a1",
      is_busy: false,
      is_working: false,
    };
    let bobSession: DiscoveredSessionSummary = {
      id: "hosted-bob",
      source: "route",
      adapter: "synthetic",
      persona: "bob",
      status: "active",
      session_protocol: "acp_v1_stdio",
      acp_session_id: "acp-bob-fb",
      acp_generation: 1,
      acp_transcript_epoch: "epoch-b1",
      is_busy: true,
      is_working: true,
    };
    let bobTurns = [acpTurn(0, "assistant", "Bob baseline", "acp-turn-fb-b0", false)];
    let bobRev = 1;

    const agents = [
      { id: "urn:fl:agent:alice", name_key: "alice", display_name: "Alice", project: "ferroloop", role: "assistant", status: "active" },
      { id: "urn:fl:agent:bob", name_key: "bob", display_name: "Bob", project: "ferroloop", role: "assistant", status: "active" },
    ];
    let sessions = [aliceSession, bobSession];
    const fetchMock = vi.fn(async (input: RequestInfo | URL): Promise<Response> => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
      if (url.endsWith("/api/v1/auth/session")) {
        return jsonResponse({ authenticated: true, authority: { tier: "owner", login: "owner" } });
      }
      if (url.endsWith("/api/v1/settings")) {
        return jsonResponse({ settings: { theme_preference: "dark", timezone: "UTC", acp_opt_in: true } });
      }
      if (url.endsWith("/api/v1/vendors")) return jsonResponse(JSON.parse(GOLDEN_VENDORS));
      if (url.includes("/api/v1/agents/liveness")) return jsonResponse({ liveness: [] });
      if (url.endsWith("/api/v1/agents") || url.includes("/api/v1/agents?")) {
        return jsonResponse({ agents, areas: [], routes: [] });
      }
      if (url.endsWith("/api/v1/sessions")) return jsonResponse({ sessions });
      if (url.includes("/sessions/hosted-bob/transcript")) {
        return jsonResponse({
          session_id: "hosted-bob",
          resolved_session_id: "hosted-bob",
          acp_session_id: "acp-bob-fb",
          transcript_epoch: "epoch-b1",
          transcript_availability: "available",
          transcript_truncated: false,
          transcript_revision: bobRev,
          total_turns: bobTurns.length,
          turns: bobTurns,
          is_busy: bobSession.is_busy,
          is_working: bobSession.is_working,
          queue: [],
        });
      }
      if (url.includes("/transcript")) {
        return jsonResponse({
          session_id: "hosted-alice",
          resolved_session_id: "hosted-alice",
          acp_session_id: "acp-alice-fb",
          transcript_epoch: "epoch-a1",
          transcript_availability: "available",
          transcript_truncated: false,
          transcript_revision: 1,
          total_turns: 1,
          turns: [acpTurn(0, "assistant", "Alice fallback active", "acp-turn-fb-a0", false)],
          is_busy: false,
          is_working: false,
          queue: [],
        });
      }
      return jsonResponse({ messages: [], projects: [], roles: [], workflows: [], runs: [], commands: [], prs: [], worktrees: [], sessions: [] });
    });

    const apiClient = new HubApiClient({ baseUrl: "http://localhost:8787", fetchImpl: fetchMock as unknown as typeof fetch });
    apiClient.setToken("tok");
    const wsClient = createMockWsClient();
    const view = render(<App apiClient={apiClient} wsClient={wsClient} />);
    try {
      await screen.findByText("Alice fallback active");
      await waitFor(() =>
        expect(fetchMock.mock.calls.some(([u]) => String(u).includes("/sessions/hosted-bob/transcript"))).toBe(true),
      );
      bobSession = { ...bobSession, is_busy: false, is_working: false };
      sessions = [aliceSession, bobSession];
      bobRev = 2;
      bobTurns = [acpTurn(0, "assistant", "Bob new unseen reply", "acp-turn-fb-b1", false)];
      fireEvent.click(screen.getByTestId("chat-refresh-btn"));
      await waitFor(() => expect(screen.getByTestId("unread-badge-bob")).toHaveTextContent("1"));
    } finally {
      view.unmount();
    }
  });

  it("displays turns immediately without wiping to loading when /transcript discovers a newer transcript_epoch ahead of /api/v1/sessions, and rejects late old-epoch payloads", async () => {
    const aliceSession: DiscoveredSessionSummary = {
      id: "hosted-alice",
      source: "route",
      adapter: "synthetic",
      persona: "alice",
      status: "active",
      session_protocol: "acp_v1_stdio",
      acp_session_id: "acp-conv-ahead",
      acp_generation: 1,
      acp_transcript_epoch: "epoch-1",
      is_busy: false,
      is_working: false,
    };

    let stage: "epoch-1" | "epoch-2" | "late-epoch-1" = "epoch-1";
    const h = mountAppHarness({
      initialSessions: [aliceSession],
      onTranscript: () => {
        if (stage === "epoch-1") {
          return jsonResponse({
            session_id: "hosted-alice",
            resolved_session_id: "hosted-alice",
            acp_session_id: "acp-conv-ahead",
            transcript_epoch: "epoch-1",
            transcript_availability: "available",
            transcript_truncated: false,
            transcript_revision: 5,
            total_turns: 1,
            turns: [acpTurn(0, "assistant", "Initial epoch-1 turn", "acp-ahead-1", false)],
            is_busy: false,
            is_working: false,
            queue: [],
          });
        }
        if (stage === "epoch-2") {
          return jsonResponse({
            session_id: "hosted-alice",
            resolved_session_id: "hosted-alice",
            acp_session_id: "acp-conv-ahead",
            transcript_epoch: "epoch-2",
            transcript_availability: "available",
            transcript_truncated: false,
            transcript_revision: 1,
            total_turns: 1,
            turns: [acpTurn(0, "assistant", "Fresh epoch-2 ahead of sessions", "acp-ahead-2", false)],
            is_busy: false,
            is_working: false,
            queue: [],
          });
        }
        return jsonResponse({
          session_id: "hosted-alice",
          resolved_session_id: "hosted-alice",
          acp_session_id: "acp-conv-ahead",
          transcript_epoch: "epoch-1",
          transcript_availability: "available",
          transcript_truncated: false,
          transcript_revision: 99,
          total_turns: 1,
          turns: [acpTurn(0, "assistant", "STALE late epoch-1 turn", "acp-ahead-stale", false)],
          is_busy: false,
          is_working: false,
          queue: [],
        });
      },
    });

    try {
      await screen.findByText("Initial epoch-1 turn");

      // /api/v1/sessions STILL reports epoch-1, while /transcript returns newer epoch-2!
      stage = "epoch-2";
      h.refresh();
      await screen.findByText("Fresh epoch-2 ahead of sessions");
      expect(screen.queryByTestId("chat-loading-state")).toBeNull();
      expect(screen.queryByText("Initial epoch-1 turn")).toBeNull();

      // Late epoch-1 response must be rejected without clobbering epoch-2.
      stage = "late-epoch-1";
      h.refresh();
      await new Promise((r) => setTimeout(r, 30));
      expect(screen.getByText("Fresh epoch-2 ahead of sessions")).toBeInTheDocument();
      expect(screen.queryByText("STALE late epoch-1 turn")).toBeNull();
    } finally {
      h.unmount();
    }
  });

  it("invalidates stale turns on standalone ChatPane prop epoch stop, avoids flashing when /transcript advances epoch ahead of props, and resets metadata across 503 switch to retired HistoryOnly session", async () => {
    let aliceEpoch = "epoch-a1";
    let throwAliceEpoch3Unavailable = false;
    let resolveStopFetch: ((res: SessionTranscriptResponse) => void) | null = null;
    let holdAliceStopFetch = false;

    const mockApiClient = {
      getToken: () => "tok",
      getBaseUrl: () => "http://localhost:8787",
      getPrincipalKey: () => "owner",
      listSlashCommands: vi.fn(async () => ({ commands: [] })),
      getSessionTranscript: vi.fn(async (targetId: string) => {
        if (targetId === "hosted-alice") {
          if (holdAliceStopFetch) {
            return await new Promise<SessionTranscriptResponse>((resolve) => {
              resolveStopFetch = resolve;
            });
          }
          if (throwAliceEpoch3Unavailable) {
            throw new HubApiError(503, "unreadable on new epoch", undefined, undefined, {
              code: "transcript_unavailable",
              reason: "unstable_or_unreadable",
              resolved_session_id: "hosted-alice",
              acp_session_id: "acp-conv-a",
              transcript_epoch: "epoch-a3",
              is_busy: true,
              is_working: true,
            });
          }
          return {
            session_id: "hosted-alice",
            resolved_session_id: "hosted-alice",
            acp_session_id: "acp-conv-a",
            transcript_epoch: aliceEpoch,
            transcript_availability: "available",
            transcript_truncated: false,
            transcript_revision: 1,
            total_turns: 1,
            turns: [acpTurn(0, "assistant", `Alice ${aliceEpoch} turn`, `acp-turn-${aliceEpoch}`, false)],
            is_busy: true,
            is_working: true,
            in_flight_unconfirmed: true,
            queue: [],
            uncertain_permission_fences: [SAMPLE_FENCE],
            uncertain_permission_fences_count: 1,
          } satisfies SessionTranscriptResponse;
        }
        // Retired HistoryOnly Session B: 503 without queue array and without fences/unconfirmed/is_working.
        throw new HubApiError(503, "source not available", undefined, undefined, {
          code: "transcript_unavailable",
          reason: "source_not_available",
          resolved_session_id: "hosted-bob-retired",
          acp_session_id: "acp-conv-b",
          is_busy: false,
        });
      }),
    } as unknown as HubApiClient;

    const { rerender } = render(
      <ChatPane
        agentName="alice"
        agentDisplayName="Alice"
        adapter="synthetic"
        sessionId="hosted-alice"
        sessionProtocol="acp_v1_stdio"
        acpSessionId="acp-conv-a"
        acpTranscriptEpoch="epoch-a1"
        apiClient={mockApiClient}
      />,
    );

    await screen.findByText("Alice epoch-a1 turn");
    expect(screen.getByTestId("session-busy-badge")).toHaveTextContent("Busy · Working");
    expect(screen.getByTestId("acp-uncertain-permission-fence-banner")).toHaveTextContent("perm-s5-1");
    expect(screen.getByText(/Previous send could not be confirmed/i)).toBeInTheDocument();

    // /transcript observes newer epoch-a2 while props still say epoch-a1 -> no loading flash, no double fetch!
    const callsBeforeAhead = (mockApiClient.getSessionTranscript as ReturnType<typeof vi.fn>).mock.calls.length;
    aliceEpoch = "epoch-a2";
    fireEvent.click(screen.getByTestId("chat-refresh-btn"));
    await screen.findByText("Alice epoch-a2 turn");
    expect(screen.queryByTestId("chat-loading-state")).toBeNull();
    expect((mockApiClient.getSessionTranscript as ReturnType<typeof vi.fn>).mock.calls.length).toBe(
      callsBeforeAhead + 1,
    );

    // 503 unstable_or_unreadable carrying newer epoch-a3 must NOT retain epoch-a2 turns (errEval.epochChanged -> nonRetainable),
    // yet must still honor is_working: true independently without requiring a queue array!
    throwAliceEpoch3Unavailable = true;
    fireEvent.click(screen.getByTestId("chat-refresh-btn"));
    await screen.findByTestId("chat-history-unavailable");
    expect(screen.queryByText("Alice epoch-a2 turn")).toBeNull();
    expect(screen.getByTestId("session-busy-badge")).toHaveTextContent("Busy · Working");

    // Restore a live epoch-a3 turn before testing prop stop invalidation.
    throwAliceEpoch3Unavailable = false;
    aliceEpoch = "epoch-a3";
    fireEvent.click(screen.getByTestId("chat-refresh-btn"));
    await screen.findByText("Alice epoch-a3 turn");

    // Driver stops: prop acpTranscriptEpoch changes to null -> stale epoch-a3 turn MUST be invalidated immediately!
    holdAliceStopFetch = true;
    rerender(
      <ChatPane
        agentName="alice"
        agentDisplayName="Alice"
        adapter="synthetic"
        sessionId="hosted-alice"
        sessionProtocol="acp_v1_stdio"
        acpSessionId="acp-conv-a"
        acpTranscriptEpoch={null}
        apiClient={mockApiClient}
      />,
    );
    await waitFor(() => expect(resolveStopFetch).not.toBeNull());
    expect(screen.queryByText("Alice epoch-a3 turn")).toBeNull();

    // Switch to retired HistoryOnly Session B returning 503 with is_busy: false (no queue array):
    // Session A's busy, working, unconfirmed, and fence state must NOT leak onto Session B!
    rerender(
      <ChatPane
        agentName="bob"
        agentDisplayName="Bob"
        adapter="synthetic"
        sessionId="hosted-bob-retired"
        sessionProtocol="acp_v1_stdio"
        acpSessionId="acp-conv-b"
        acpTranscriptEpoch={null}
        apiClient={mockApiClient}
      />,
    );
    await screen.findByTestId("chat-history-unavailable");
    expect(screen.getByTestId("session-busy-badge")).toHaveTextContent("Idle");
    expect(screen.queryByTestId("acp-uncertain-permission-fence-banner")).toBeNull();
    expect(screen.queryByText(/Previous send could not be confirmed/i)).toBeNull();
  });

  it("honors is_working: true on ACP 503 transcript_unavailable and preserves activeSession.is_busy when first read returns queue_unavailable: true", async () => {
    const aliceSession: DiscoveredSessionSummary = {
      id: "hosted-alice",
      source: "route",
      adapter: "synthetic",
      persona: "alice",
      status: "active",
      session_protocol: "acp_v1_stdio",
      acp_session_id: "acp-conv-503w",
      acp_generation: 1,
      acp_transcript_epoch: "epoch-1",
      is_busy: true,
      is_working: false,
      in_flight_unconfirmed: true,
      acp_permission_fenced: true,
      uncertain_permission_fences_count: 1,
      acp_uncertain_permission_fences: [SAMPLE_FENCE],
    };

    let mode: "first-queue-unavailable" | "acp-503-working" = "first-queue-unavailable";
    const h = mountAppHarness({
      initialSessions: [aliceSession],
      onTranscript: () => {
        if (mode === "first-queue-unavailable") {
          // Very first read returns queue_unavailable: true with settled assistant turn and NO is_busy field.
          return jsonResponse({
            session_id: "hosted-alice",
            resolved_session_id: "hosted-alice",
            acp_session_id: "acp-conv-503w",
            transcript_epoch: "epoch-1",
            transcript_availability: "available",
            transcript_truncated: false,
            transcript_revision: 1,
            total_turns: 2,
            turns: [
              acpTurn(0, "user", "First prompt", "acp-qu-0", false),
              acpTurn(1, "assistant", "Settled reply while queue unavailable", "acp-qu-1", false),
            ],
            queue_unavailable: true,
          });
        }
        // ACP 503 protocol_integrity_fenced with is_working: true -> must render "Busy · Working"!
        return jsonResponse(
          {
            code: "transcript_unavailable",
            reason: "protocol_integrity_fenced",
            resolved_session_id: "hosted-alice",
            acp_session_id: "acp-conv-503w",
            transcript_epoch: "epoch-1",
            is_busy: true,
            is_working: true,
            in_flight_unconfirmed: false,
            queue: [],
            queue_epoch: "q-1",
            uncertain_permission_fences: [SAMPLE_FENCE],
            uncertain_permission_fences_count: 1,
          },
          503,
        );
      },
    });

    try {
      await screen.findByText("Settled reply while queue unavailable");
      expect(screen.getByTestId("queue-unavailable-banner")).toBeInTheDocument();
      expect(screen.getByTestId("acp-uncertain-permission-fence-banner")).toHaveTextContent("perm-s5-1");
      // Must NOT flash false "Idle" when queue_unavailable: true is returned on the first read!
      expect(screen.getByTestId("session-busy-badge")).toHaveTextContent("Busy · Waiting for confirmation");
      expect(screen.queryByTestId("live-thinking-indicator")).toBeNull();

      // Now receive ACP 503 with is_working: true -> renders "Busy · Working" and working roster activity!
      mode = "acp-503-working";
      h.refresh();
      await screen.findByTestId("chat-history-unavailable");
      expect(screen.getByTestId("session-busy-badge")).toHaveTextContent("Busy · Working");
      expect(screen.getByTestId("activity-tag-alice")).toHaveAttribute("data-activity", "working");
    } finally {
      h.unmount();
    }
  });

  it("clears acpSeenCursors on ACP to native rollback so native turns are not permanently badged unread", async () => {
    const aliceSession: DiscoveredSessionSummary = {
      id: "hosted-alice",
      source: "route",
      adapter: "synthetic",
      persona: "alice",
      status: "active",
      session_protocol: "acp_v1_stdio",
      acp_session_id: "acp-alice-rb",
      acp_generation: 1,
      acp_transcript_epoch: "epoch-a1",
      is_busy: false,
      is_working: false,
    };
    const bobAcpSession: DiscoveredSessionSummary = {
      id: "hosted-bob-acp",
      source: "route",
      adapter: "synthetic",
      persona: "bob",
      status: "active",
      session_protocol: "acp_v1_stdio",
      acp_session_id: "acp-bob-rb",
      acp_generation: 1,
      acp_transcript_epoch: "epoch-b1",
      is_busy: false,
      is_working: false,
    };
    const bobNativeSession: DiscoveredSessionSummary = {
      id: "native-bob-1",
      source: "route",
      adapter: "synthetic",
      persona: "bob",
      status: "active",
      session_protocol: "native",
      updated_at: "2027-01-01T12:10:00Z",
    };

    let bobRolledBack = false;
    const h = mountAppHarness({
      initialSessions: [aliceSession, bobAcpSession],
      initialAgent: "alice",
      onTranscript: (target) => {
        if (target === "hosted-bob-acp") {
          return jsonResponse({
            session_id: "hosted-bob-acp",
            resolved_session_id: "hosted-bob-acp",
            acp_session_id: "acp-bob-rb",
            transcript_epoch: "epoch-b1",
            transcript_availability: "available",
            transcript_truncated: false,
            transcript_revision: 1,
            total_turns: 1,
            turns: [acpTurn(0, "assistant", "Bob ACP baseline", "acp-rb-b0", false)],
            is_busy: false,
            is_working: false,
            queue: [],
          });
        }
        if (target === "native-bob-1") {
          return jsonResponse({
            session_id: "native-bob-1",
            resolved_session_id: "native-bob-1",
            turns: [
              { index: 0, role: "user", content: "Native question", thinking: null, tool_calls: [], created_at: "2027-01-01T12:10:00Z" },
              { index: 1, role: "assistant", content: "Native reply 1", thinking: null, tool_calls: [], created_at: "2027-01-01T12:10:01Z" },
            ],
            is_busy: false,
            queue: [],
          });
        }
        return jsonResponse({
          session_id: "hosted-alice",
          resolved_session_id: "hosted-alice",
          acp_session_id: "acp-alice-rb",
          transcript_epoch: "epoch-a1",
          transcript_availability: "available",
          transcript_truncated: false,
          transcript_revision: 1,
          total_turns: 1,
          turns: [acpTurn(0, "assistant", "Alice active", "acp-rb-a0", false)],
          is_busy: false,
          is_working: false,
          queue: [],
        });
      },
    });

    try {
      await screen.findByText("Alice active");
      await waitFor(() =>
        expect(
          h.fetchMock.mock.calls.some(([u]) => String(u).includes("/sessions/hosted-bob-acp/transcript")),
        ).toBe(true),
      );
      expect(screen.queryByTestId("unread-badge-bob")).toBeNull();

      // Roll Bob back from ACP to a native session (turns without entry_key).
      bobRolledBack = true;
      h.setSessions([aliceSession, bobNativeSession]);
      h.refresh();
      await waitFor(() =>
        expect(
          h.fetchMock.mock.calls.some(([u]) => String(u).includes("/sessions/native-bob-1/transcript")),
        ).toBe(true),
      );
      // Native turns establish index baseline cleanly and MUST NOT stay permanently badged unread!
      expect(bobRolledBack).toBe(true);
      expect(screen.queryByTestId("unread-badge-bob")).toBeNull();

      // Switching to Bob displays the native turns with zero unread badge.
      fireEvent.click(screen.getByTestId("agent-row-bob"));
      await screen.findByText("Native reply 1");
      expect(screen.queryByTestId("unread-badge-bob")).toBeNull();
    } finally {
      h.unmount();
    }
  });

  it("retires prior epoch across A -> B -> A restart -> A switch and rejects late epoch-1 200 and 503", async () => {
    const aliceEpoch1: DiscoveredSessionSummary = {
      id: "hosted-alice",
      source: "route",
      adapter: "synthetic",
      persona: "alice",
      status: "active",
      session_protocol: "acp_v1_stdio",
      acp_session_id: "acp-alice-xs",
      acp_generation: 1,
      acp_transcript_epoch: "epoch-a1",
      is_busy: false,
      is_working: false,
    };
    const aliceEpoch2: DiscoveredSessionSummary = {
      ...aliceEpoch1,
      acp_generation: 2,
      acp_transcript_epoch: "epoch-a2",
    };
    const bobSession: DiscoveredSessionSummary = {
      id: "hosted-bob",
      source: "route",
      adapter: "synthetic",
      persona: "bob",
      status: "active",
      session_protocol: "acp_v1_stdio",
      acp_session_id: "acp-bob-xs",
      acp_generation: 1,
      acp_transcript_epoch: "epoch-b1",
      is_busy: false,
      is_working: false,
    };

    let aliceMode: "epoch-1" | "epoch-2" | "late-200-e1" | "late-503-e1" = "epoch-1";
    const h = mountAppHarness({
      initialSessions: [aliceEpoch1, bobSession],
      initialAgent: "alice",
      onTranscript: (target) => {
        if (target === "hosted-bob") {
          return jsonResponse({
            session_id: "hosted-bob",
            resolved_session_id: "hosted-bob",
            acp_session_id: "acp-bob-xs",
            transcript_epoch: "epoch-b1",
            transcript_availability: "available",
            transcript_truncated: false,
            transcript_revision: 1,
            total_turns: 1,
            turns: [acpTurn(0, "assistant", "Bob view active", "acp-xs-b0", false)],
            is_busy: false,
            is_working: false,
            queue: [],
          });
        }
        if (aliceMode === "epoch-1") {
          return jsonResponse({
            session_id: "hosted-alice",
            resolved_session_id: "hosted-alice",
            acp_session_id: "acp-alice-xs",
            transcript_epoch: "epoch-a1",
            transcript_availability: "available",
            transcript_truncated: false,
            transcript_revision: 4,
            total_turns: 1,
            turns: [acpTurn(0, "assistant", "Alice epoch-a1 initial", "acp-xs-a1", false)],
            is_busy: false,
            is_working: false,
            queue: [],
          });
        }
        if (aliceMode === "epoch-2") {
          return jsonResponse({
            session_id: "hosted-alice",
            resolved_session_id: "hosted-alice",
            acp_session_id: "acp-alice-xs",
            transcript_epoch: "epoch-a2",
            transcript_availability: "available",
            transcript_truncated: false,
            transcript_revision: 1,
            total_turns: 1,
            turns: [acpTurn(0, "assistant", "Alice epoch-a2 restarted", "acp-xs-a2", false)],
            is_busy: false,
            is_working: false,
            queue: [],
          });
        }
        if (aliceMode === "late-200-e1") {
          return jsonResponse({
            session_id: "hosted-alice",
            resolved_session_id: "hosted-alice",
            acp_session_id: "acp-alice-xs",
            transcript_epoch: "epoch-a1",
            transcript_availability: "available",
            transcript_truncated: false,
            transcript_revision: 99,
            total_turns: 1,
            turns: [acpTurn(0, "assistant", "STALE late epoch-a1 200", "acp-xs-stale", false)],
            is_busy: false,
            is_working: false,
            queue: [],
          });
        }
        return jsonResponse(
          {
            code: "transcript_unavailable",
            reason: "protocol_integrity_fenced",
            resolved_session_id: "hosted-alice",
            acp_session_id: "acp-alice-xs",
            transcript_epoch: "epoch-a1",
          },
          503,
        );
      },
    });

    try {
      await screen.findByText("Alice epoch-a1 initial");

      // Switch A -> B.
      fireEvent.click(screen.getByTestId("agent-row-bob"));
      await screen.findByText("Bob view active");

      // While viewing B, Alice restarts epoch-a1 -> epoch-a2.
      aliceMode = "epoch-2";
      h.setSessions([aliceEpoch2, bobSession]);

      // Switch back B -> A: shared tracker still knows A's prior epoch-a1 and retires it immediately!
      fireEvent.click(screen.getByTestId("agent-row-alice"));
      await screen.findByText("Alice epoch-a2 restarted");

      // Late epoch-a1 200 must be rejected.
      aliceMode = "late-200-e1";
      h.refresh();
      await new Promise((r) => setTimeout(r, 30));
      expect(screen.getByText("Alice epoch-a2 restarted")).toBeInTheDocument();
      expect(screen.queryByText("STALE late epoch-a1 200")).toBeNull();

      // Late epoch-a1 503 must also be rejected (must not clobber live epoch-a2).
      aliceMode = "late-503-e1";
      h.refresh();
      await new Promise((r) => setTimeout(r, 30));
      expect(screen.getByText("Alice epoch-a2 restarted")).toBeInTheDocument();
      expect(screen.queryByTestId("chat-history-unavailable")).toBeNull();
    } finally {
      h.unmount();
    }
  });

  it("computes unread severity under ACP tail eviction and falls back to index tracking for native turns even if a stale acpSeenCursor exists", () => {
    const isUserDirected = (turn: TranscriptTurn) =>
      turn.role === "assistant" && turn.content.trim().length > 0;
    const baselineTurns = [
      acpTurn(0, "user", "Run build", "acp-sev-u0", false),
      acpTurn(1, "assistant", "Build started", "acp-sev-a0", false),
    ];
    const acpCursor = markAcpTurnsSeen(
      { sessionId: "hosted-bob", acpSessionId: "acp-bob-1", transcriptEpoch: "epoch-1" },
      baselineTurns,
      undefined,
      isUserDirected,
    );

    // Tail eviction drops u0/a0 completely; new important turn shifts down to index 0!
    const evictedWithImportant = [
      acpTurn(0, "assistant", "Action required: needs operator approval before continuing.", "acp-sev-a1", false),
    ];
    expect(
      computeUnreadSeverityByAgent(
        { bob: evictedWithImportant },
        {},
        undefined,
        { bob: acpCursor },
      ),
    ).toEqual({ bob: "important" });

    // Non-empty native turns (without entry_key) MUST use native index tracking even if a stale acpCursor is present!
    const nativeTurns: TranscriptTurn[] = [
      { index: 0, role: "user", content: "hi", thinking: null, tool_calls: [], created_at: null },
      { index: 1, role: "assistant", content: "Action required: already read native reply", thinking: null, tool_calls: [], created_at: null },
    ];
    expect(computeUnreadByAgent({ bob: nativeTurns }, { bob: 1 }, { bob: acpCursor })).toEqual({});
    expect(
      computeUnreadSeverityByAgent({ bob: nativeTurns }, { bob: 1 }, undefined, { bob: acpCursor }),
    ).toEqual({});
    expect(computeUnreadByAgent({ bob: nativeTurns }, { bob: 0 }, { bob: acpCursor })).toEqual({ bob: 1 });
    expect(
      computeUnreadSeverityByAgent({ bob: nativeTurns }, { bob: 0 }, undefined, { bob: acpCursor }),
    ).toEqual({ bob: "important" });

    // All-keyless ACP turns (when ACP identity is present) DO use the ACP cursor and detect unread + severity.
    const keylessIdentity = {
      sessionId: "hosted-bob",
      acpSessionId: "acp-bob-keyless",
      transcriptEpoch: "epoch-k1",
    };
    const keylessBaseline: TranscriptTurn[] = [
      { index: 0, role: "assistant", content: "Initial keyless reply", thinking: null, tool_calls: [], created_at: null },
    ];
    const keylessCursor = markAcpTurnsSeen(keylessIdentity, keylessBaseline, undefined, isUserDirected);
    const keylessNext: TranscriptTurn[] = [
      ...keylessBaseline,
      { index: 1, role: "assistant", content: "Action required: keyless approval needed.", thinking: null, tool_calls: [], created_at: null },
    ];
    expect(
      computeUnreadByAgent({ bob: keylessBaseline }, {}, { bob: keylessCursor }, { bob: keylessIdentity }),
    ).toEqual({});
    expect(
      computeUnreadByAgent({ bob: keylessNext }, {}, { bob: keylessCursor }, { bob: keylessIdentity }),
    ).toEqual({ bob: 1 });
    expect(
      computeUnreadSeverityByAgent(
        { bob: keylessNext },
        {},
        undefined,
        { bob: keylessCursor },
        { bob: keylessIdentity },
      ),
    ).toEqual({ bob: "important" });
  });

  it("does not wipe or retire a live epoch discovered by /transcript ahead of /sessions acp_transcript_epoch: null, and retires it on genuine stop", async () => {
    const aliceColdSession: DiscoveredSessionSummary = {
      id: "hosted-alice-cold",
      source: "route",
      adapter: "synthetic",
      persona: "alice",
      status: "active",
      session_protocol: "acp_v1_stdio",
      acp_session_id: "acp-alice-cold",
      acp_generation: 1,
      acp_transcript_epoch: null,
      is_busy: false,
      is_working: false,
    };

    let transcriptRev = 1;
    let transcriptText = "Cold boot live epoch turn 1";
    const h = mountAppHarness({
      initialSessions: [aliceColdSession],
      initialAgent: "alice",
      onTranscript: () =>
        jsonResponse({
          session_id: "hosted-alice-cold",
          resolved_session_id: "hosted-alice-cold",
          acp_session_id: "acp-alice-cold",
          transcript_epoch: "epoch-live",
          transcript_availability: "available",
          transcript_truncated: false,
          transcript_revision: transcriptRev,
          total_turns: 1,
          turns: [acpTurn(0, "assistant", transcriptText, `acp-cold-${transcriptRev}`, false)],
          is_busy: false,
          is_working: false,
          queue: [],
          queue_epoch: "q-1",
        }),
    });

    try {
      // /transcript discovers "epoch-live" while /sessions still reports acp_transcript_epoch: null.
      // Immediate re-render MUST keep "Cold boot live epoch turn 1" rendered (not wipe back to loading or retire "epoch-live").
      await screen.findByText("Cold boot live epoch turn 1");
      expect(screen.queryByTestId("chat-loading-state")).toBeNull();

      // /sessions catches up to "epoch-live" and /transcript advances to rev 2 on the same live epoch.
      transcriptRev = 2;
      transcriptText = "Live epoch turn 2 after catch-up";
      h.setSessions([{ ...aliceColdSession, acp_transcript_epoch: "epoch-live" }]);
      h.refresh();
      await screen.findByText("Live epoch turn 2 after catch-up");

      // Genuine stop ("epoch-live" -> null) retires "epoch-live" so late "epoch-live" 200 responses are rejected!
      transcriptRev = 3;
      transcriptText = "STALE retired epoch-live turn 3";
      h.setSessions([{ ...aliceColdSession, acp_transcript_epoch: null, status: "idle" }]);
      h.refresh();
      await new Promise((r) => setTimeout(r, 30));
      expect(screen.queryByText("STALE retired epoch-live turn 3")).toBeNull();
    } finally {
      h.unmount();
    }

    // Standalone ChatPane starting with acpTranscriptEpoch={null} also preserves a /transcript-discovered live epoch across re-renders.
    let standaloneTranscriptCalls = 0;
    const standaloneApiClient = {
      getToken: () => "test-token",
      getBaseUrl: () => "http://localhost:8787",
      getPrincipalKey: () => "owner",
      listSlashCommands: vi.fn(async () => ({ commands: [] })),
      getAcpSessionConfig: vi.fn(async () => ({
        session_id: "hosted-standalone-cold",
        config: {},
        operation_support: { reset: "unsupported", compact: "unsupported" },
        usage: null,
      })),
      getAcpSessionPermissions: vi.fn(async () => ({
        session_id: "hosted-standalone-cold",
        permissions: [],
      })),
      getSessionTranscript: vi.fn(async () => {
        standaloneTranscriptCalls += 1;
        return {
          session_id: "hosted-standalone-cold",
          resolved_session_id: "hosted-standalone-cold",
          acp_session_id: "acp-standalone-cold",
          transcript_epoch: "epoch-live",
          transcript_availability: "available",
          transcript_truncated: false,
          transcript_revision: standaloneTranscriptCalls,
          total_turns: 1,
          turns: [
            acpTurn(
              0,
              "assistant",
              `Standalone cold rev ${standaloneTranscriptCalls}`,
              `acp-sc-${standaloneTranscriptCalls}`,
              false,
            ),
          ],
          is_busy: false,
          is_working: false,
          queue: [],
          queue_epoch: "q-1",
        } satisfies SessionTranscriptResponse;
      }),
    } as unknown as HubApiClient;
    const standalone = render(
      <ChatPane
        agentName="alice"
        agentDisplayName="Alice"
        adapter="synthetic"
        sessionId="hosted-standalone-cold"
        sessionProtocol="acp_v1_stdio"
        acpSessionId="acp-standalone-cold"
        acpTranscriptEpoch={null}
        apiClient={standaloneApiClient}
      />,
    );
    try {
      await screen.findByText("Standalone cold rev 1");
      // Catch-up prop update to "epoch-live" keeps the snapshot live.
      standalone.rerender(
        <ChatPane
          agentName="alice"
          agentDisplayName="Alice"
          adapter="synthetic"
          sessionId="hosted-standalone-cold"
          sessionProtocol="acp_v1_stdio"
          acpSessionId="acp-standalone-cold"
          acpTranscriptEpoch="epoch-live"
          apiClient={standaloneApiClient}
        />,
      );
      expect(screen.getByText("Standalone cold rev 1")).toBeInTheDocument();
      // Genuine stop ("epoch-live" -> null) retires "epoch-live" so late "epoch-live" responses are rejected.
      standalone.rerender(
        <ChatPane
          agentName="alice"
          agentDisplayName="Alice"
          adapter="synthetic"
          sessionId="hosted-standalone-cold"
          sessionProtocol="acp_v1_stdio"
          acpSessionId="acp-standalone-cold"
          acpTranscriptEpoch={null}
          apiClient={standaloneApiClient}
        />,
      );
      await waitFor(() => expect(standaloneTranscriptCalls).toBeGreaterThanOrEqual(2));
      expect(screen.queryByText("Standalone cold rev 2")).toBeNull();
    } finally {
      standalone.unmount();
    }
  });

  it("renders mixed keyed + keyless ACP turns cleanly, clears unread to 0 on view, and counts subsequent keyed or keyless replies accurately", async () => {
    const aliceSession: DiscoveredSessionSummary = {
      id: "hosted-alice",
      source: "route",
      adapter: "synthetic",
      persona: "alice",
      status: "active",
      session_protocol: "acp_v1_stdio",
      acp_session_id: "acp-alice-mix",
      acp_generation: 1,
      acp_transcript_epoch: "epoch-a1",
      is_busy: false,
      is_working: false,
    };
    let bobSession: DiscoveredSessionSummary = {
      id: "hosted-bob",
      source: "route",
      adapter: "synthetic",
      persona: "bob",
      status: "active",
      session_protocol: "acp_v1_stdio",
      acp_session_id: "acp-bob-mix",
      acp_generation: 1,
      acp_transcript_epoch: "epoch-b1",
      is_busy: true,
      is_working: true,
    };

    const keylessTurn = (index: number, content: string): TranscriptTurn => ({
      index,
      role: "assistant",
      content,
      streaming: false,
      thinking: null,
      tool_calls: [],
      created_at: null,
    });

    let bobTranscript: SessionTranscriptResponse = {
      session_id: "hosted-bob",
      resolved_session_id: "hosted-bob",
      acp_session_id: "acp-bob-mix",
      transcript_epoch: "epoch-b1",
      transcript_availability: "available",
      transcript_truncated: false,
      transcript_revision: 1,
      total_turns: 3,
      turns: [
        acpTurn(0, "user", "Run check", "acp-turn-mix-u0", false),
        acpTurn(1, "assistant", "Keyed baseline reply", "acp-turn-mix-a0", false),
        // Omitted entry_key due to ambiguous duplicate raw source key (created_at: null).
        keylessTurn(2, "Keyless baseline reply"),
      ],
      is_busy: true,
      is_working: true,
      queue: [],
      queue_epoch: "q-1",
    };

    const h = mountAppHarness({
      initialSessions: [aliceSession, bobSession],
      initialAgent: "alice",
      onTranscript: (target) => {
        if (target === "hosted-bob") {
          return jsonResponse(bobTranscript);
        }
        return jsonResponse({
          session_id: "hosted-alice",
          resolved_session_id: "hosted-alice",
          acp_session_id: "acp-alice-mix",
          transcript_epoch: "epoch-a1",
          transcript_availability: "available",
          transcript_truncated: false,
          transcript_revision: 1,
          total_turns: 1,
          turns: [acpTurn(0, "assistant", "Alice active", "acp-mix-alice-0", false)],
          is_busy: false,
          is_working: false,
          queue: [],
          queue_epoch: "q-1",
        });
      },
    });

    try {
      await screen.findByText("Alice active");
      await waitFor(() =>
        expect(
          h.fetchMock.mock.calls.some(([u]) => String(u).includes("/sessions/hosted-bob/transcript")),
        ).toBe(true),
      );
      // Baseline includes a keyless turn -> must NOT be stuck unread!
      expect(screen.queryByTestId("unread-badge-bob")).toBeNull();

      // New keyless turn AND new keyed turn arrive for Bob.
      bobSession = { ...bobSession, is_busy: false, is_working: false };
      bobTranscript = {
        ...bobTranscript,
        transcript_revision: 2,
        total_turns: 5,
        is_busy: false,
        is_working: false,
        turns: [
          ...bobTranscript.turns,
          keylessTurn(3, "New keyless reply"),
          acpTurn(4, "assistant", "New keyed reply", "acp-turn-mix-a1", false),
        ],
      };
      h.setSessions([aliceSession, bobSession]);
      h.refresh();

      await waitFor(() => {
        expect(screen.getByTestId("unread-badge-bob")).toHaveTextContent("2");
      });

      // Viewing Bob renders both keyed and keyless turns cleanly and clears unread to 0!
      fireEvent.click(screen.getByTestId("agent-row-bob"));
      await screen.findByText("New keyed reply");
      expect(screen.getByText("Keyless baseline reply")).toBeInTheDocument();
      expect(screen.getByText("New keyless reply")).toBeInTheDocument();
      expect(h.container.querySelector('[data-entry-key="acp-turn-mix-a1"]')).not.toBeNull();
      await waitFor(() => {
        expect(screen.queryByTestId("unread-badge-bob")).toBeNull();
      });

      // Switch back to Alice, then Bob emits one more keyless turn -> unread increments by exactly 1.
      fireEvent.click(screen.getByTestId("agent-row-alice"));
      await screen.findByText("Alice active");

      bobSession = { ...bobSession, is_busy: true, is_working: true };
      bobTranscript = {
        ...bobTranscript,
        transcript_revision: 3,
        total_turns: 6,
        is_busy: true,
        is_working: true,
        turns: [...bobTranscript.turns, keylessTurn(5, "Follow-up keyless reply")],
      };
      h.setSessions([aliceSession, bobSession]);
      h.refresh();

      await waitFor(() => {
        expect(screen.getByTestId("unread-badge-bob")).toHaveTextContent("1");
      });

      // Viewing Bob again clears the follow-up keyless unread badge to 0.
      fireEvent.click(screen.getByTestId("agent-row-bob"));
      await screen.findByText("Follow-up keyless reply");
      await waitFor(() => {
        expect(screen.queryByTestId("unread-badge-bob")).toBeNull();
      });
    } finally {
      h.unmount();
    }
  });

  it("handles queue_unavailable: true on /api/v1/sessions ACP rows without wiping prior uncertainty or falsely flipping background agents idle", async () => {
    let releaseInitialAliceTranscript: ((res: Response) => void) | null = null;
    let aliceTranscriptMode: "hold-initial" | "healthy-unconfirmed" | "queue-unavailable" = "hold-initial";
    let bobTranscriptMode: "working" | "queue-unavailable" | "idle-done" = "working";

    const aliceQueueUnavailableRow: DiscoveredSessionSummary = {
      id: "hosted-alice",
      source: "route",
      adapter: "synthetic",
      persona: "alice",
      status: "active",
      session_protocol: "acp_v1_stdio",
      acp_session_id: "acp-alice-qu",
      acp_generation: 1,
      acp_transcript_epoch: "epoch-a1",
      queue_unavailable: true,
      // Hub PR #785 omits is_busy, is_working, and in_flight_unconfirmed when queue_unavailable: true.
    };
    const bobWorkingRow: DiscoveredSessionSummary = {
      id: "hosted-bob",
      source: "route",
      adapter: "synthetic",
      persona: "bob",
      status: "active",
      session_protocol: "acp_v1_stdio",
      acp_session_id: "acp-bob-qu",
      acp_generation: 1,
      acp_transcript_epoch: "epoch-b1",
      is_busy: true,
      is_working: true,
      in_flight_unconfirmed: false,
    };

    const h = mountAppHarness({
      initialSessions: [aliceQueueUnavailableRow, bobWorkingRow],
      initialAgent: "alice",
      onTranscript: (target) => {
        if (target === "hosted-bob") {
          if (bobTranscriptMode === "working") {
            return jsonResponse({
              session_id: "hosted-bob",
              resolved_session_id: "hosted-bob",
              acp_session_id: "acp-bob-qu",
              transcript_epoch: "epoch-b1",
              transcript_availability: "available",
              transcript_truncated: false,
              transcript_revision: 1,
              total_turns: 1,
              turns: [acpTurn(0, "assistant", "Bob working...", "acp-qu-bob-0", true)],
              is_busy: true,
              is_working: true,
              queue: [],
              queue_epoch: "q-1",
            });
          }
          if (bobTranscriptMode === "queue-unavailable") {
            return jsonResponse({
              session_id: "hosted-bob",
              resolved_session_id: "hosted-bob",
              acp_session_id: "acp-bob-qu",
              transcript_epoch: "epoch-b1",
              transcript_availability: "available",
              transcript_truncated: false,
              transcript_revision: 2,
              total_turns: 1,
              turns: [acpTurn(0, "assistant", "Bob settled snapshot while queue unavailable", "acp-qu-bob-0", false)],
              queue_unavailable: true,
            });
          }
          return jsonResponse({
            session_id: "hosted-bob",
            resolved_session_id: "hosted-bob",
            acp_session_id: "acp-bob-qu",
            transcript_epoch: "epoch-b1",
            transcript_availability: "available",
            transcript_truncated: false,
            transcript_revision: 3,
            total_turns: 2,
            turns: [
              acpTurn(0, "assistant", "Bob settled snapshot while queue unavailable", "acp-qu-bob-0", false),
              acpTurn(1, "assistant", "Bob finished reply", "acp-qu-bob-1", false),
            ],
            is_busy: false,
            is_working: false,
            queue: [],
            queue_epoch: "q-1",
          });
        }

        if (aliceTranscriptMode === "hold-initial") {
          return new Promise<Response>((resolve) => {
            releaseInitialAliceTranscript = resolve;
          });
        }
        if (aliceTranscriptMode === "healthy-unconfirmed") {
          return jsonResponse({
            session_id: "hosted-alice",
            resolved_session_id: "hosted-alice",
            acp_session_id: "acp-alice-qu",
            transcript_epoch: "epoch-a1",
            transcript_availability: "available",
            transcript_truncated: false,
            transcript_revision: 1,
            total_turns: 1,
            turns: [acpTurn(0, "assistant", "Alice healthy unconfirmed", "acp-qu-alice-0", false)],
            is_busy: true,
            is_working: false,
            in_flight_unconfirmed: true,
            queue: [],
            queue_epoch: "q-1",
          });
        }
        return jsonResponse({
          session_id: "hosted-alice",
          resolved_session_id: "hosted-alice",
          acp_session_id: "acp-alice-qu",
          transcript_epoch: "epoch-a1",
          transcript_availability: "available",
          transcript_truncated: false,
          transcript_revision: 2,
          total_turns: 1,
          turns: [acpTurn(0, "assistant", "Alice healthy unconfirmed", "acp-qu-alice-0", false)],
          queue_unavailable: true,
        });
      },
    });

    try {
      // 1. Before /transcript resolves (!metadataMatches), /sessions queue_unavailable: true immediately shows queue-unavailable-banner.
      await waitFor(() => expect(releaseInitialAliceTranscript).not.toBeNull());
      expect(screen.getByTestId("queue-unavailable-banner")).toBeInTheDocument();
      expect(screen.getByTestId("session-busy-badge")).not.toHaveTextContent("Busy · Working");
      // Meanwhile background Bob is live & working.
      await waitFor(() => {
        expect(screen.getByTestId("activity-tag-bob")).toHaveAttribute("data-activity", "working");
      });

      // 2. Authoritative non-queue_unavailable /transcript resolves with in_flight_unconfirmed: true -> banner clears & uncertainty displays.
      aliceTranscriptMode = "healthy-unconfirmed";
      await act(async () => {
        releaseInitialAliceTranscript!(
          jsonResponse({
            session_id: "hosted-alice",
            resolved_session_id: "hosted-alice",
            acp_session_id: "acp-alice-qu",
            transcript_epoch: "epoch-a1",
            transcript_availability: "available",
            transcript_truncated: false,
            transcript_revision: 1,
            total_turns: 1,
            turns: [acpTurn(0, "assistant", "Alice healthy unconfirmed", "acp-qu-alice-0", false)],
            is_busy: true,
            is_working: false,
            in_flight_unconfirmed: true,
            queue: [],
            queue_epoch: "q-1",
          }),
        );
      });
      await screen.findByText("Alice healthy unconfirmed");
      expect(screen.queryByTestId("queue-unavailable-banner")).toBeNull();
      expect(screen.getByTestId("session-busy-badge")).toHaveTextContent("Busy · Waiting for confirmation");
      expect(screen.getByText(/Previous send could not be confirmed/i)).toBeInTheDocument();

      // 3. Operator-queue journal becomes unavailable on BOTH /sessions (omitting is_busy/is_working/in_flight_unconfirmed) and /transcript.
      aliceTranscriptMode = "queue-unavailable";
      bobTranscriptMode = "queue-unavailable";
      const bobQueueUnavailableRow: DiscoveredSessionSummary = {
        id: "hosted-bob",
        source: "route",
        adapter: "synthetic",
        persona: "bob",
        status: "active",
        session_protocol: "acp_v1_stdio",
        acp_session_id: "acp-bob-qu",
        acp_generation: 1,
        acp_transcript_epoch: "epoch-b1",
        queue_unavailable: true,
      };
      h.setSessions([aliceQueueUnavailableRow, bobQueueUnavailableRow]);
      h.refresh();

      await screen.findByTestId("queue-unavailable-banner");
      // Existing uncertainty on Alice MUST NOT be wiped by omitted booleans!
      expect(screen.getByTestId("session-busy-badge")).toHaveTextContent("Busy · Waiting for confirmation");
      expect(screen.getByText(/Previous send could not be confirmed/i)).toBeInTheDocument();
      // Background Bob MUST NOT falsely flip from working -> idle when queue_unavailable: true omits is_busy/is_working!
      expect(screen.getByTestId("activity-tag-bob")).toHaveAttribute("data-activity", "working");

      // 4. Queue journal recovers and Bob actually transitions true -> false -> triggers background refresh & unread badge!
      bobTranscriptMode = "idle-done";
      h.setSessions([
        aliceQueueUnavailableRow,
        { ...bobWorkingRow, is_busy: false, is_working: false, queue_unavailable: false },
      ]);
      h.refresh();

      await waitFor(() => {
        expect(screen.getByTestId("activity-tag-bob")).toHaveAttribute("data-activity", "idle");
        expect(screen.getByTestId("unread-badge-bob")).toHaveTextContent("1");
      });
    } finally {
      h.unmount();
    }
  });
});
