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
  onSessions?: () => Promise<Response> | Response;
  onTranscript: (target: string, url: string) => Promise<Response> | Response;
  onInterrupt?: (target: string) => Promise<Response> | Response;
  onQueue?: (target: string) => Promise<Response> | Response;
  onSendPrompt?: (target: string, body: Record<string, unknown>) => Promise<Response> | Response;
  onCancelQueued?: (target: string, promptId: string) => Promise<Response> | Response;
}

function mountAppHarness(opts: AppHarnessOptions) {
  let sessions: DiscoveredSessionSummary[] = opts.initialSessions;
  let sessionsHandler: () => Promise<Response> | Response =
    opts.onSessions ?? (() => jsonResponse({ sessions }));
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
  let sendPromptHandler =
    opts.onSendPrompt ??
    ((target: string, body: Record<string, unknown>) =>
      jsonResponse({
        session_id: target,
        queued: false,
        delivered: true,
        effective_body: typeof body.prompt === "string" ? body.prompt : "",
        accepted_at: new Date().toISOString(),
        is_busy: true,
        queue: [],
        queue_epoch: "q-epoch-1",
      }));
  let cancelQueuedHandler =
    opts.onCancelQueued ??
    ((target: string, promptId: string) =>
      jsonResponse({
        session_id: target,
        status: "cancelled",
        prompt_id: promptId,
        is_busy: false,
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
      return await sessionsHandler();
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
    const queueCancelMatch = url.match(/\/api\/v1\/sessions\/([^/?]+)\/queue\/([^/?]+)$/);
    if (queueCancelMatch && method === "DELETE") {
      return await cancelQueuedHandler(
        decodeURIComponent(queueCancelMatch[1]),
        decodeURIComponent(queueCancelMatch[2]),
      );
    }
    const queueMatch = url.match(/\/api\/v1\/sessions\/([^/?]+)\/queue$/);
    if (queueMatch) {
      return await queueHandler(decodeURIComponent(queueMatch[1]));
    }
    const promptMatch = url.match(/\/api\/v1\/sessions\/([^/?]+)\/prompt$/);
    if (promptMatch && method === "POST") {
      const parsedBody =
        typeof init?.body === "string" && init.body.length > 0
          ? (JSON.parse(init.body) as Record<string, unknown>)
          : {};
      return await sendPromptHandler(decodeURIComponent(promptMatch[1]), parsedBody);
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
    setSessionsHandler(fn: () => Promise<Response> | Response) {
      sessionsHandler = fn;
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
    setSendPromptHandler(fn: NonNullable<AppHarnessOptions["onSendPrompt"]>) {
      sendPromptHandler = fn;
    },
    setCancelQueuedHandler(fn: NonNullable<AppHarnessOptions["onCancelQueued"]>) {
      cancelQueuedHandler = fn;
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
      let staleRev9Served = 0;
      currentTranscript = () => {
        staleRev9Served += 1;
        return jsonResponse({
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
      };
      const transcriptCallsBefore = h.fetchMock.mock.calls.filter(([u]) =>
        String(u).includes("/sessions/hosted-alice/transcript"),
      ).length;
      h.refresh();
      await waitFor(() => {
        expect(staleRev9Served).toBeGreaterThanOrEqual(1);
        expect(
          h.fetchMock.mock.calls.filter(([u]) =>
            String(u).includes("/sessions/hosted-alice/transcript"),
          ).length,
        ).toBeGreaterThanOrEqual(transcriptCallsBefore + 1);
      });
      await act(async () => {
        await Promise.resolve();
      });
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
      let retiredEpoch1ErrorServed = 0;
      currentTranscript = () => {
        retiredEpoch1ErrorServed += 1;
        return jsonResponse(
          {
            code: "transcript_unavailable",
            reason: "protocol_integrity_fenced",
            resolved_session_id: "hosted-alice",
            acp_session_id: "acp-conv-alice",
            transcript_epoch: "epoch-1",
          },
          503,
        );
      };
      h.refresh();
      await waitFor(() => expect(retiredEpoch1ErrorServed).toBeGreaterThanOrEqual(1));
      await act(async () => {
        await Promise.resolve();
      });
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
        if (fetchStep === 3) {
          // Advance to epoch-2 (Resume restart with lower revision 1).
          return {
            session_id: "hosted-alice",
            resolved_session_id: "hosted-alice",
            acp_session_id: "acp-conv-1",
            transcript_epoch: "epoch-2",
            transcript_availability: "available",
            transcript_truncated: false,
            transcript_revision: 1,
            total_turns: 1,
            turns: [acpTurn(0, "assistant", "Standalone epoch-2 rev 1", "acp-turn-e2-1", false)],
            is_busy: false,
            is_working: false,
            queue: [],
          } satisfies SessionTranscriptResponse;
        }
        if (fetchStep === 4) {
          // Stale pre-restart retired epoch-1 503 -> silently ignored without wiping epoch-2 turns!
          throw new HubApiError(503, "stale fenced", undefined, undefined, {
            code: "transcript_unavailable",
            reason: "protocol_integrity_fenced",
            resolved_session_id: "hosted-alice",
            acp_session_id: "acp-conv-1",
            transcript_epoch: "epoch-1",
            queue_unavailable: true,
          });
        }
        // Current-epoch (epoch-2) 503 protocol_integrity_fenced -> renders explicit unavailable banner & Queue status unavailable.
        throw new HubApiError(503, "fenced", undefined, undefined, {
          code: "transcript_unavailable",
          reason: "protocol_integrity_fenced",
          resolved_session_id: "hosted-alice",
          acp_session_id: "acp-conv-1",
          transcript_epoch: "epoch-2",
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

    // Advance to epoch-2.
    fireEvent.click(screen.getByTestId("chat-refresh-btn"));
    await screen.findByText("Standalone epoch-2 rev 1");

    // Retired epoch-1 503 must be silently ignored without wiping epoch-2 turns.
    fireEvent.click(screen.getByTestId("chat-refresh-btn"));
    await waitFor(() => expect(mockApiClient.getSessionTranscript).toHaveBeenCalledTimes(4));
    expect(screen.getByText("Standalone epoch-2 rev 1")).toBeInTheDocument();
    expect(screen.queryByTestId("chat-history-unavailable")).toBeNull();
    expect(screen.queryByTestId("queue-unavailable-banner")).toBeNull();

    // Current epoch-2 503 with queue_unavailable: true shows unavailable banner and "Queue status unavailable" (not "Idle").
    fireEvent.click(screen.getByTestId("chat-refresh-btn"));
    await screen.findByTestId("chat-history-unavailable");
    expect(screen.getByTestId("queue-unavailable-banner")).toBeInTheDocument();
    expect(screen.getByTestId("session-busy-badge")).toHaveTextContent("Queue status unavailable");
    expect(screen.getByTestId("session-busy-badge")).not.toHaveTextContent("Idle");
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

    // Delayed null from the stopped gap BEFORE props confirm epoch-a3 MUST NOT retire live epoch-a3!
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
    expect(screen.getByText("Alice epoch-a3 turn")).toBeInTheDocument();

    // Props catch up to confirm live epoch-a3, then driver genuinely stops (epoch-a3 -> null):
    // stale epoch-a3 turn MUST be invalidated immediately!
    rerender(
      <ChatPane
        agentName="alice"
        agentDisplayName="Alice"
        adapter="synthetic"
        sessionId="hosted-alice"
        sessionProtocol="acp_v1_stdio"
        acpSessionId="acp-conv-a"
        acpTranscriptEpoch="epoch-a3"
        apiClient={mockApiClient}
      />,
    );
    expect(screen.getByText("Alice epoch-a3 turn")).toBeInTheDocument();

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
      expect(screen.getByTestId("session-busy-badge")).toHaveTextContent("Queue status unavailable");
      expect(screen.getByTestId("session-busy-badge")).not.toHaveTextContent("Idle");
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

  it("does not report active work on ACP 200 OK with queue_unavailable: true and trailing user turn unless streaming is true (#4)", async () => {
    const aliceSession: DiscoveredSessionSummary = {
      id: "hosted-alice",
      source: "route",
      adapter: "synthetic",
      persona: "alice",
      status: "active",
      session_protocol: "acp_v1_stdio",
      acp_session_id: "acp-alice-qu-user",
      acp_generation: 1,
      acp_transcript_epoch: "epoch-1",
      queue_unavailable: true,
    };

    let stage: "trailing-user" | "streaming-turn" = "trailing-user";
    const h = mountAppHarness({
      initialSessions: [aliceSession],
      initialAgent: "alice",
      onTranscript: () => {
        if (stage === "trailing-user") {
          return jsonResponse({
            session_id: "hosted-alice",
            resolved_session_id: "hosted-alice",
            acp_session_id: "acp-alice-qu-user",
            transcript_epoch: "epoch-1",
            transcript_availability: "available",
            transcript_truncated: false,
            transcript_revision: 1,
            total_turns: 1,
            turns: [acpTurn(0, "user", "Prompt waiting behind unavailable queue", "acp-qu-u0", false)],
            queue_unavailable: true,
          });
        }
        return jsonResponse({
          session_id: "hosted-alice",
          resolved_session_id: "hosted-alice",
          acp_session_id: "acp-alice-qu-user",
          transcript_epoch: "epoch-1",
          transcript_availability: "available",
          transcript_truncated: false,
          transcript_revision: 2,
          total_turns: 2,
          turns: [
            acpTurn(0, "user", "Prompt waiting behind unavailable queue", "acp-qu-u0", false),
            acpTurn(1, "assistant", "Streaming reply...", "acp-qu-a1", true),
          ],
          queue_unavailable: true,
        });
      },
    });

    try {
      const userCard = await screen.findByTestId("turn-card-0");
      expect(within(userCard).getByText("Prompt waiting behind unavailable queue")).toBeInTheDocument();
      expect(screen.getByTestId("queue-unavailable-banner")).toBeInTheDocument();
      expect(screen.getByTestId("session-busy-badge")).toHaveTextContent("Queue status unavailable");
      expect(screen.getByTestId("session-busy-badge")).not.toHaveTextContent("Busy · Working");
      expect(screen.queryByTestId("live-thinking-indicator")).toBeNull();
      expect(screen.getByTestId("activity-tag-alice")).not.toHaveAttribute("data-activity", "working");

      // When a streaming turn IS present under queue_unavailable: true, active work IS reported.
      stage = "streaming-turn";
      h.refresh();
      await screen.findByText("Streaming reply...");
      expect(screen.getByTestId("session-busy-badge")).toHaveTextContent("Busy · Working");
      expect(screen.getByTestId("activity-tag-alice")).toHaveAttribute("data-activity", "working");
    } finally {
      h.unmount();
    }
  });

  it("keeps settled S5 permission fence in Waiting for confirmation on standalone ChatPane 503 with queue_unavailable or omitted is_working (#5)", async () => {
    let step = 0;
    const mockApiClient = {
      getToken: () => "tok",
      getBaseUrl: () => "http://localhost:8787",
      getPrincipalKey: () => "owner",
      listSlashCommands: vi.fn(async () => ({ commands: [] })),
      getSessionTranscript: vi.fn(async () => {
        step += 1;
        if (step === 1) {
          return {
            session_id: "hosted-alice",
            resolved_session_id: "hosted-alice",
            acp_session_id: "acp-conv-s5",
            transcript_epoch: "epoch-1",
            transcript_availability: "available",
            transcript_truncated: false,
            transcript_revision: 1,
            total_turns: 1,
            turns: [acpTurn(0, "assistant", "Settled S5 turn", "acp-s5-0", false)],
            is_busy: true,
            is_working: false,
            in_flight_unconfirmed: false,
            queue: [],
            uncertain_permission_fences: [SAMPLE_FENCE],
            uncertain_permission_fences_count: 1,
          } satisfies SessionTranscriptResponse;
        }
        if (step === 2) {
          throw new HubApiError(503, "queue unavailable", undefined, undefined, {
            code: "transcript_unavailable",
            reason: "unstable_or_unreadable",
            resolved_session_id: "hosted-alice",
            acp_session_id: "acp-conv-s5",
            transcript_epoch: "epoch-1",
            queue_unavailable: true,
          });
        }
        throw new HubApiError(503, "omitted is_working", undefined, undefined, {
          code: "transcript_unavailable",
          reason: "protocol_integrity_fenced",
          resolved_session_id: "hosted-alice",
          acp_session_id: "acp-conv-s5",
          transcript_epoch: "epoch-1",
          is_busy: true,
          in_flight_unconfirmed: false,
          uncertain_permission_fences: [SAMPLE_FENCE],
          uncertain_permission_fences_count: 1,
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
        acpSessionId="acp-conv-s5"
        acpTranscriptEpoch="epoch-1"
        apiClient={mockApiClient}
      />,
    );

    await screen.findByText("Settled S5 turn");
    expect(screen.getByTestId("session-busy-badge")).toHaveTextContent("Busy · Waiting for confirmation");
    expect(screen.queryByTestId("live-thinking-indicator")).toBeNull();

    // 503 with queue_unavailable: true must NOT flip settled S5 fence to "Busy · Working".
    fireEvent.click(screen.getByTestId("chat-refresh-btn"));
    await screen.findByTestId("queue-unavailable-banner");
    expect(screen.getByTestId("session-busy-badge")).toHaveTextContent("Busy · Waiting for confirmation");
    expect(screen.getByTestId("session-busy-badge")).not.toHaveTextContent("Busy · Working");
    expect(screen.queryByTestId("live-thinking-indicator")).toBeNull();

    // 503 with is_busy: true and omitted is_working must NOT flip settled S5 fence to "Busy · Working".
    fireEvent.click(screen.getByTestId("chat-refresh-btn"));
    await screen.findByTestId("chat-history-unavailable");
    expect(screen.getByTestId("session-busy-badge")).toHaveTextContent("Busy · Waiting for confirmation");
    expect(screen.getByTestId("session-busy-badge")).not.toHaveTextContent("Busy · Working");
    expect(screen.queryByTestId("live-thinking-indicator")).toBeNull();
  });

  it("preserves prior foreground working/busy state across 200 and 503 queue_unavailable: true reads (#6)", async () => {
    const aliceSession: DiscoveredSessionSummary = {
      id: "hosted-alice",
      source: "route",
      adapter: "synthetic",
      persona: "alice",
      status: "active",
      session_protocol: "acp_v1_stdio",
      acp_session_id: "acp-alice-fg-qu",
      acp_generation: 1,
      acp_transcript_epoch: "epoch-1",
      is_busy: true,
      is_working: true,
    };

    let stage: "working" | "qu-200" | "qu-503" = "working";
    const h = mountAppHarness({
      initialSessions: [aliceSession],
      initialAgent: "alice",
      onTranscript: () => {
        if (stage === "working") {
          return jsonResponse({
            session_id: "hosted-alice",
            resolved_session_id: "hosted-alice",
            acp_session_id: "acp-alice-fg-qu",
            transcript_epoch: "epoch-1",
            transcript_availability: "available",
            transcript_truncated: false,
            transcript_revision: 1,
            total_turns: 1,
            turns: [acpTurn(0, "assistant", "Actively working turn", "acp-fg-0", false)],
            is_busy: true,
            is_working: true,
            queue: [],
            queue_epoch: "q-1",
          });
        }
        if (stage === "qu-200") {
          return jsonResponse({
            session_id: "hosted-alice",
            resolved_session_id: "hosted-alice",
            acp_session_id: "acp-alice-fg-qu",
            transcript_epoch: "epoch-1",
            transcript_availability: "available",
            transcript_truncated: false,
            transcript_revision: 2,
            total_turns: 1,
            turns: [acpTurn(0, "assistant", "Snapshot while queue unavailable", "acp-fg-0", false)],
            queue_unavailable: true,
          });
        }
        return jsonResponse(
          {
            code: "transcript_unavailable",
            reason: "unstable_or_unreadable",
            resolved_session_id: "hosted-alice",
            acp_session_id: "acp-alice-fg-qu",
            transcript_epoch: "epoch-1",
            queue_unavailable: true,
          },
          503,
        );
      },
    });

    try {
      await screen.findByText("Actively working turn");
      expect(screen.getByTestId("session-busy-badge")).toHaveTextContent("Busy · Working");
      expect(screen.getByTestId("activity-tag-alice")).toHaveAttribute("data-activity", "working");

      // Foreground 200 OK with queue_unavailable: true preserves working snapshot and roster activity.
      stage = "qu-200";
      h.setSessions([{ ...aliceSession, is_busy: undefined, is_working: undefined, queue_unavailable: true }]);
      h.refresh();
      await screen.findByText("Snapshot while queue unavailable");
      expect(screen.getByTestId("queue-unavailable-banner")).toBeInTheDocument();
      expect(screen.getByTestId("session-busy-badge")).toHaveTextContent("Busy · Working");
      expect(screen.getByTestId("activity-tag-alice")).toHaveAttribute("data-activity", "working");

      // Foreground 503 with queue_unavailable: true preserves roster activity (does not erase busyByAgent to false).
      stage = "qu-503";
      h.refresh();
      await screen.findByTestId("chat-history-stale");
      expect(screen.getByTestId("activity-tag-alice")).toHaveAttribute("data-activity", "working");
    } finally {
      h.unmount();
    }
  });

  it("does not mask /sessions in_flight_unconfirmed: true with cached false and does not bleed unconfirmed across in-place replacement or rollback (#7)", async () => {
    const baseAcpSession: DiscoveredSessionSummary = {
      id: "hosted-alice",
      source: "route",
      adapter: "synthetic",
      persona: "alice",
      status: "active",
      session_protocol: "acp_v1_stdio",
      acp_session_id: "acp-v1",
      acp_generation: 1,
      acp_transcript_epoch: "epoch-1",
      is_busy: false,
      is_working: false,
      in_flight_unconfirmed: false,
    };

    let stage:
      | "healthy-false"
      | "qu-200"
      | "fresh-clears"
      | "confirmed-true"
      | "replacement-qu"
      | "native-rollback" = "healthy-false";

    const h = mountAppHarness({
      initialSessions: [baseAcpSession],
      initialAgent: "alice",
      onTranscript: () => {
        if (stage === "healthy-false") {
          return jsonResponse({
            session_id: "hosted-alice",
            resolved_session_id: "hosted-alice",
            acp_session_id: "acp-v1",
            transcript_epoch: "epoch-1",
            transcript_availability: "available",
            transcript_truncated: false,
            transcript_revision: 1,
            total_turns: 1,
            turns: [acpTurn(0, "assistant", "Healthy initial turn", "acp-u-0", false)],
            is_busy: false,
            is_working: false,
            in_flight_unconfirmed: false,
            queue: [],
            queue_epoch: "q-1",
          });
        }
        if (stage === "qu-200") {
          return jsonResponse({
            session_id: "hosted-alice",
            resolved_session_id: "hosted-alice",
            acp_session_id: "acp-v1",
            transcript_epoch: "epoch-1",
            transcript_availability: "available",
            transcript_truncated: false,
            transcript_revision: 2,
            total_turns: 1,
            turns: [acpTurn(0, "assistant", "Turn during queue_unavailable", "acp-u-0", false)],
            queue_unavailable: true,
          });
        }
        if (stage === "fresh-clears") {
          return jsonResponse({
            session_id: "hosted-alice",
            resolved_session_id: "hosted-alice",
            acp_session_id: "acp-v1",
            transcript_epoch: "epoch-1",
            transcript_availability: "available",
            transcript_truncated: false,
            transcript_revision: 3,
            total_turns: 1,
            turns: [acpTurn(0, "assistant", "Fresh authoritative cleared turn", "acp-u-1", false)],
            is_busy: false,
            is_working: false,
            in_flight_unconfirmed: false,
            queue: [],
            queue_epoch: "q-1",
          });
        }
        if (stage === "confirmed-true") {
          return jsonResponse({
            session_id: "hosted-alice",
            resolved_session_id: "hosted-alice",
            acp_session_id: "acp-v1",
            transcript_epoch: "epoch-1",
            transcript_availability: "available",
            transcript_truncated: false,
            transcript_revision: 4,
            total_turns: 1,
            turns: [acpTurn(0, "assistant", "V1 unconfirmed turn", "acp-u-2", false)],
            is_busy: true,
            is_working: false,
            in_flight_unconfirmed: true,
            queue: [],
            queue_epoch: "q-1",
          });
        }
        if (stage === "replacement-qu") {
          return jsonResponse({
            session_id: "hosted-alice",
            resolved_session_id: "hosted-alice",
            acp_session_id: "acp-v2",
            transcript_epoch: "epoch-2",
            transcript_availability: "available",
            transcript_truncated: false,
            transcript_revision: 1,
            total_turns: 1,
            turns: [acpTurn(0, "assistant", "V2 replaced turn", "acp-v2-0", false)],
            queue_unavailable: true,
          });
        }
        return jsonResponse({
          session_id: "hosted-alice",
          resolved_session_id: "hosted-alice",
          turns: [
            { index: 0, role: "assistant", content: "Native rolled back turn", thinking: null, tool_calls: [], created_at: "2027-01-01T12:00:00Z" },
          ],
          is_busy: false,
          queue: [],
        });
      },
    });

    try {
      // 1. Initial healthy read caches unconfirmedBySession["hosted-alice"] = false.
      await screen.findByText("Healthy initial turn");
      expect(screen.queryByText(/Previous send could not be confirmed/i)).toBeNull();

      // 2. /sessions reports in_flight_unconfirmed: true while /transcript returns queue_unavailable: true ->
      // cached false MUST NOT mask /sessions in_flight_unconfirmed: true!
      stage = "qu-200";
      h.setSessions([{ ...baseAcpSession, is_busy: true, in_flight_unconfirmed: true }]);
      h.refresh();
      await screen.findByText("Turn during queue_unavailable");
      expect(screen.getByText(/Previous send could not be confirmed/i)).toBeInTheDocument();
      expect(screen.getByTestId("session-busy-badge")).toHaveTextContent("Busy · Waiting for confirmation");

      // 3. Authoritative non-queue_unavailable 200 OK with in_flight_unconfirmed: false clears it even if /sessions still lags.
      stage = "fresh-clears";
      h.refresh();
      await screen.findByText("Fresh authoritative cleared turn");
      expect(screen.queryByText(/Previous send could not be confirmed/i)).toBeNull();
      expect(screen.getByTestId("session-busy-badge")).toHaveTextContent("Idle");

      // 4. Latch in_flight_unconfirmed: true on v1, then in-place replace to v2/epoch-2 (with queue_unavailable: true on v2) ->
      // v1's unconfirmed flag MUST NOT bleed onto v2!
      stage = "confirmed-true";
      h.setSessions([{ ...baseAcpSession, is_busy: true, in_flight_unconfirmed: true }]);
      h.refresh();
      await screen.findByText("V1 unconfirmed turn");
      expect(screen.getByText(/Previous send could not be confirmed/i)).toBeInTheDocument();

      stage = "replacement-qu";
      h.setSessions([
        {
          ...baseAcpSession,
          acp_session_id: "acp-v2",
          acp_generation: 2,
          acp_transcript_epoch: "epoch-2",
          is_busy: false,
          in_flight_unconfirmed: false,
        },
      ]);
      h.refresh();
      await screen.findByText("V2 replaced turn");
      expect(screen.queryByText(/Previous send could not be confirmed/i)).toBeNull();

      // 5. In-place ACP -> native rollback on the same sessionId also clears unconfirmed state.
      stage = "native-rollback";
      h.setSessions([
        {
          id: "hosted-alice",
          source: "route",
          adapter: "synthetic",
          persona: "alice",
          status: "active",
          session_protocol: "native",
          updated_at: "2027-01-01T12:05:00Z",
        },
      ]);
      h.refresh();
      await screen.findByText("Native rolled back turn");
      expect(screen.queryByText(/Previous send could not be confirmed/i)).toBeNull();
      expect(screen.getByTestId("session-busy-badge")).toHaveTextContent("Idle");
    } finally {
      h.unmount();
    }
  });

  it("prunes old-epoch optimistic prompts when a 503 promotes to a new epoch (#8)", async () => {
    const aliceSession: DiscoveredSessionSummary = {
      id: "hosted-alice",
      source: "route",
      adapter: "synthetic",
      persona: "alice",
      status: "active",
      session_protocol: "acp_v1_stdio",
      acp_session_id: "acp-alice-opt",
      acp_generation: 1,
      acp_transcript_epoch: "epoch-1",
      is_busy: false,
      is_working: false,
    };

    let stage: "initial" | "epoch-2-503" = "initial";
    const h = mountAppHarness({
      initialSessions: [aliceSession],
      initialAgent: "alice",
      onTranscript: () => {
        if (stage === "initial") {
          return jsonResponse({
            session_id: "hosted-alice",
            resolved_session_id: "hosted-alice",
            acp_session_id: "acp-alice-opt",
            transcript_epoch: "epoch-1",
            transcript_availability: "available",
            transcript_truncated: false,
            transcript_revision: 1,
            total_turns: 1,
            turns: [acpTurn(0, "assistant", "Epoch 1 ready", "acp-opt-0", false)],
            is_busy: false,
            is_working: false,
            queue: [],
            queue_epoch: "q-1",
          });
        }
        return jsonResponse(
          {
            code: "transcript_unavailable",
            reason: "unstable_or_unreadable",
            resolved_session_id: "hosted-alice",
            acp_session_id: "acp-alice-opt",
            transcript_epoch: "epoch-2",
            is_busy: false,
            is_working: false,
          },
          503,
        );
      },
      onSendPrompt: (_target, body) => {
        // Flip transcript read triggered right after send to return 503 promoting epoch-2!
        stage = "epoch-2-503";
        return jsonResponse({
          session_id: "hosted-alice",
          queued: false,
          delivered: true,
          effective_body: String(body.prompt ?? ""),
          accepted_at: new Date().toISOString(),
          is_busy: true,
          queue: [],
          queue_epoch: "q-1",
        });
      },
    });

    try {
      await screen.findByText("Epoch 1 ready");

      const composer = screen.getByLabelText("Message");
      fireEvent.change(composer, { target: { value: "Old epoch prompt that must be pruned" } });
      fireEvent.click(screen.getByRole("button", { name: /Send Message/i }));

      await screen.findByTestId("chat-history-unavailable");
      expect(screen.queryByText("Old epoch prompt that must be pruned")).toBeNull();
    } finally {
      h.unmount();
    }
  });

  it("resets standalone ChatPane uncertainty and working state on owner change in adoptPromptMetadata (#9)", async () => {
    let aliceReadCount = 0;
    const mockApiClient = {
      getToken: () => "tok",
      getBaseUrl: () => "http://localhost:8787",
      getPrincipalKey: () => "owner",
      listSlashCommands: vi.fn(async () => ({ commands: [] })),
      sendSessionPrompt: vi.fn(async () => ({
        session_id: "hosted-bob",
        queued: true,
        is_busy: false,
        queue: [
          {
            id: "q-bob-1",
            session_id: "hosted-bob",
            prompt: "Bob queued prompt",
            by: "owner",
            created_at: "2027-01-01T12:00:00Z",
          },
        ],
        queue_epoch: "q-b1",
      })),
      getSessionTranscript: vi.fn(async (targetId: string) => {
        if (targetId === "hosted-alice") {
          aliceReadCount += 1;
          if (aliceReadCount === 1) {
            return {
              session_id: "hosted-alice",
              resolved_session_id: "hosted-alice",
              acp_session_id: "acp-alice-9",
              transcript_epoch: "epoch-a1",
              transcript_availability: "available",
              transcript_truncated: false,
              transcript_revision: 1,
              total_turns: 1,
              turns: [acpTurn(0, "assistant", "Alice fenced working", "acp-9-a0", true)],
              is_busy: true,
              is_working: true,
              queue: [],
              uncertain_permission_fences: [SAMPLE_FENCE],
              uncertain_permission_fences_count: 1,
            } satisfies SessionTranscriptResponse;
          }
          return {
            session_id: "hosted-alice",
            resolved_session_id: "hosted-alice",
            acp_session_id: "acp-alice-9",
            transcript_epoch: "epoch-a1",
            transcript_availability: "available",
            transcript_truncated: false,
            transcript_revision: 2,
            total_turns: 1,
            turns: [acpTurn(0, "assistant", "Alice fenced working qu", "acp-9-a0", true)],
            queue_unavailable: true,
          } satisfies SessionTranscriptResponse;
        }
        return await new Promise<SessionTranscriptResponse>(() => {
          // Hold Session B transcript read while prompt send resolves via adoptPromptMetadata.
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
        acpSessionId="acp-alice-9"
        acpTranscriptEpoch="epoch-a1"
        apiClient={mockApiClient}
      />,
    );
    await screen.findByText("Alice fenced working");
    fireEvent.click(screen.getByTestId("chat-refresh-btn"));
    await screen.findByTestId("queue-unavailable-banner");
    expect(screen.getByTestId("acp-uncertain-permission-fence-banner")).toBeInTheDocument();
    expect(screen.getByTestId("session-busy-badge")).toHaveTextContent("Busy · Working");

    // Switch to Session B whose transcript is still loading, and send a prompt so adoptPromptMetadata adopts owner B.
    rerender(
      <ChatPane
        agentName="bob"
        agentDisplayName="Bob"
        adapter="synthetic"
        sessionId="hosted-bob"
        sessionProtocol="acp_v1_stdio"
        acpSessionId="acp-bob-9"
        acpTranscriptEpoch="epoch-b1"
        apiClient={mockApiClient}
      />,
    );
    fireEvent.change(screen.getByLabelText("Message"), { target: { value: "Bob queued prompt" } });
    fireEvent.click(screen.getByRole("button", { name: /Send Message/i }));

    await screen.findByText("Bob queued prompt");
    expect(screen.queryByTestId("queue-unavailable-banner")).toBeNull();
    expect(screen.queryByTestId("acp-uncertain-permission-fence-banner")).toBeNull();
    expect(screen.getByTestId("session-busy-badge")).toHaveTextContent("Idle");
    expect(screen.getByTestId("session-busy-badge")).not.toHaveTextContent("Busy · Working");
  });

  it("preserves keyless ACP turn DOM nodes across tail eviction and keeps expanded EncapsulatedWorkBlock mounted as new steps stream in (#10)", async () => {
    const keyless = (index: number, content: string): TranscriptTurn => ({
      index,
      role: "assistant",
      content,
      thinking: null,
      tool_calls: [],
      created_at: null,
    });
    const workStep = (index: number, entryKey: string, thinking: string): TranscriptTurn => ({
      index,
      role: "assistant",
      content: "",
      entry_key: entryKey,
      thinking,
      tool_calls: [{ name: "read_file", arguments: { path: `src/step_${index}.rs` } }],
      created_at: null,
    });

    const initialTurns: TranscriptTurn[] = [
      keyless(0, "Old keyless turn that gets evicted"),
      keyless(1, "Surviving keyless turn"),
      workStep(2, "acp-work-1", "Step 1 thinking"),
    ];

    const { container, rerender } = render(
      <ChatPane
        agentName="alice"
        agentDisplayName="Alice"
        adapter="synthetic"
        sessionId="hosted-alice"
        sessionProtocol="acp_v1_stdio"
        acpSessionId="acp-conv-10"
        acpTranscriptEpoch="epoch-10"
        turns={initialTurns}
        isBusy
        isWorking
      />,
    );

    // Capture exact DOM node of the surviving keyless turn before tail eviction.
    const survivingBefore = Array.from(
      container.querySelectorAll('article[data-testid^="turn-card-"]'),
    ).find((el) => el.textContent?.includes("Surviving keyless turn"));
    expect(survivingBefore).toBeDefined();

    // Expand the EncapsulatedWorkBlock.
    const toggleBefore = screen.getByTestId("encapsulated-work-toggle");
    fireEvent.click(toggleBefore);
    expect(screen.getByTestId("encapsulated-work-body")).toBeInTheDocument();
    expect(toggleBefore).toHaveAttribute("aria-expanded", "true");

    // Tail eviction drops index 0 (shifting Surviving keyless turn from index 1 -> 0)
    // AND a new work step streams into the same EncapsulatedWorkBlock!
    const nextTurns: TranscriptTurn[] = [
      keyless(0, "Surviving keyless turn"),
      workStep(1, "acp-work-1", "Step 1 thinking"),
      workStep(2, "acp-work-2", "Step 2 thinking"),
    ];
    rerender(
      <ChatPane
        agentName="alice"
        agentDisplayName="Alice"
        adapter="synthetic"
        sessionId="hosted-alice"
        sessionProtocol="acp_v1_stdio"
        acpSessionId="acp-conv-10"
        acpTranscriptEpoch="epoch-10"
        turns={nextTurns}
        isBusy
        isWorking
      />,
    );

    const survivingAfter = Array.from(
      container.querySelectorAll('article[data-testid^="turn-card-"]'),
    ).find((el) => el.textContent?.includes("Surviving keyless turn"));
    expect(survivingAfter).toBe(survivingBefore);

    // EncapsulatedWorkBlock MUST remain mounted & expanded (not collapsed/remounted)!
    const toggleAfter = screen.getByTestId("encapsulated-work-toggle");
    expect(toggleAfter).toBe(toggleBefore);
    expect(toggleAfter).toHaveAttribute("aria-expanded", "true");
    const workBody = screen.getByTestId("encapsulated-work-body");
    expect(workBody).toBeInTheDocument();
    expect(workBody.querySelector('[data-entry-key="acp-work-1"]')).not.toBeNull();
    expect(workBody.querySelector('[data-entry-key="acp-work-2"]')).not.toBeNull();
  });

  it("clears prior 503 rawIsSessionWorking when a /queue read returns is_working: false (Minor 1)", async () => {
    const queuedItem: QueuedOperatorPrompt = {
      id: "q-minor-1",
      session_id: "hosted-alice",
      prompt: "Queued item to cancel",
      by: "owner",
      created_at: "2027-01-01T12:00:00Z",
    };
    const aliceSession: DiscoveredSessionSummary = {
      id: "hosted-alice",
      source: "route",
      adapter: "synthetic",
      persona: "alice",
      status: "active",
      session_protocol: "acp_v1_stdio",
      acp_session_id: "acp-minor-1",
      acp_generation: 1,
      acp_transcript_epoch: "epoch-1",
      is_busy: true,
      is_working: true,
    };

    const h = mountAppHarness({
      initialSessions: [aliceSession],
      initialAgent: "alice",
      onTranscript: () =>
        jsonResponse(
          {
            code: "transcript_unavailable",
            reason: "protocol_integrity_fenced",
            resolved_session_id: "hosted-alice",
            acp_session_id: "acp-minor-1",
            transcript_epoch: "epoch-1",
            is_busy: true,
            is_working: true,
            queue: [queuedItem],
            queue_epoch: "q-1",
          },
          503,
        ),
      onCancelQueued: () =>
        jsonResponse({
          session_id: "hosted-alice",
          status: "cancelled",
          prompt_id: "q-minor-1",
          is_busy: false,
          queue: [],
          queue_epoch: "q-1",
        }),
      onQueue: () =>
        jsonResponse({
          session_id: "hosted-alice",
          is_busy: false,
          is_working: false,
          in_flight_unconfirmed: false,
          queue: [],
          queue_epoch: "q-1",
        }),
    });

    try {
      await screen.findByTestId("chat-history-unavailable");
      expect(screen.getByTestId("session-busy-badge")).toHaveTextContent("Busy · Working");
      expect(screen.getByTestId("queued-cancel-q-minor-1")).toBeInTheDocument();

      fireEvent.click(screen.getByTestId("queued-cancel-q-minor-1"));

      await waitFor(() => {
        expect(screen.getByTestId("session-busy-badge")).toHaveTextContent("Idle");
      });
    } finally {
      h.unmount();
    }
  });

  it("renders partial/truncated history banners during stale refresh and pendingPrompt, and shows ?limit= window truncation copy (Minor 2 & #11)", async () => {
    // 1. ?limit= window truncation (transcript_truncated: false, total_turns > turns.length) in both ready and stale states.
    const { rerender } = render(
      <ChatPane
        agentName="alice"
        agentDisplayName="Alice"
        adapter="synthetic"
        sessionId="hosted-alice"
        sessionProtocol="acp_v1_stdio"
        acpSessionId="acp-trunc"
        acpTranscriptEpoch="epoch-1"
        turns={[
          acpTurn(0, "user", "Recent prompt", "acp-lim-0", false),
          acpTurn(1, "assistant", "Recent reply", "acp-lim-1", false),
        ]}
        transcriptRefreshState="ready"
        transcriptAvailability="partial"
        transcriptTruncated={false}
        transcriptTotalTurns={25}
      />,
    );

    expect(screen.getByTestId("chat-partial-history-banner")).toBeInTheDocument();
    expect(screen.getByTestId("chat-truncated-history-banner")).toHaveTextContent(
      "Truncated history — showing the most recent 2 of 25 turns.",
    );

    // 2. Stale refresh state retains both partial and truncated banners.
    rerender(
      <ChatPane
        agentName="alice"
        agentDisplayName="Alice"
        adapter="synthetic"
        sessionId="hosted-alice"
        sessionProtocol="acp_v1_stdio"
        acpSessionId="acp-trunc"
        acpTranscriptEpoch="epoch-1"
        turns={[
          acpTurn(0, "user", "Recent prompt", "acp-lim-0", false),
          acpTurn(1, "assistant", "Recent reply", "acp-lim-1", false),
        ]}
        transcriptRefreshState="stale"
        transcriptAvailability="partial"
        transcriptTruncated={false}
        transcriptTotalTurns={25}
      />,
    );
    expect(screen.getByTestId("chat-history-stale")).toBeInTheDocument();
    expect(screen.getByTestId("chat-partial-history-banner")).toBeInTheDocument();
    expect(screen.getByTestId("chat-truncated-history-banner")).toHaveTextContent(
      "Truncated history — showing the most recent 2 of 25 turns.",
    );

    // 3. Stale refresh state retains 0-turn partial empty state, and submitting a pending prompt swaps to chat-partial-history-banner.
    const holdSend = new Promise<never>(() => {
      // Keep pendingPrompt active.
    });
    const onSendPrompt = vi.fn(() => holdSend);
    rerender(
      <ChatPane
        agentName="alice"
        agentDisplayName="Alice"
        adapter="synthetic"
        sessionId="hosted-alice"
        sessionProtocol="acp_v1_stdio"
        acpSessionId="acp-trunc"
        acpTranscriptEpoch="epoch-1"
        turns={[]}
        transcriptRefreshState="stale"
        transcriptAvailability="partial"
        transcriptTruncated={false}
        transcriptTotalTurns={0}
        onSendPrompt={onSendPrompt}
      />,
    );
    expect(screen.getByTestId("chat-partial-history-empty")).toBeInTheDocument();
    expect(screen.queryByTestId("chat-partial-history-banner")).toBeNull();

    fireEvent.change(screen.getByLabelText("Message"), { target: { value: "First message after resume" } });
    fireEvent.click(screen.getByRole("button", { name: /Send Message/i }));

    await screen.findByTestId("optimistic-user-turn");
    expect(screen.queryByTestId("chat-partial-history-empty")).toBeNull();
    expect(screen.getByTestId("chat-partial-history-banner")).toBeInTheDocument();
  });

  it("ignores delayed retired-epoch /sessions polls after in-place ACP replacement without resurrecting unconfirmed/fences or breaking live v2 reads", async () => {
    const v1Session: DiscoveredSessionSummary = {
      id: "hosted-alice",
      source: "route",
      adapter: "synthetic",
      persona: "alice",
      status: "active",
      session_protocol: "acp_v1_stdio",
      acp_session_id: "acp-v1",
      acp_generation: 1,
      acp_transcript_epoch: "epoch-1",
      is_busy: true,
      is_working: false,
      in_flight_unconfirmed: true,
      acp_uncertain_permission_fences: [SAMPLE_FENCE],
      uncertain_permission_fences_count: 1,
    };
    const v2Session: DiscoveredSessionSummary = {
      id: "hosted-alice",
      source: "route",
      adapter: "synthetic",
      persona: "alice",
      status: "active",
      session_protocol: "acp_v1_stdio",
      acp_session_id: "acp-v2",
      acp_generation: 2,
      acp_transcript_epoch: "epoch-2",
      is_busy: false,
      is_working: false,
      in_flight_unconfirmed: false,
      acp_uncertain_permission_fences: [],
      uncertain_permission_fences_count: 0,
    };

    let stage: "v1" | "v2-initial" | "v2-qu" | "v2-followup" = "v1";
    const h = mountAppHarness({
      initialSessions: [v1Session],
      initialAgent: "alice",
      onTranscript: () => {
        if (stage === "v1") {
          return jsonResponse({
            session_id: "hosted-alice",
            resolved_session_id: "hosted-alice",
            acp_session_id: "acp-v1",
            transcript_epoch: "epoch-1",
            transcript_availability: "available",
            transcript_truncated: false,
            transcript_revision: 1,
            total_turns: 1,
            turns: [acpTurn(0, "assistant", "V1 unconfirmed fenced turn", "acp-v1-0", false)],
            is_busy: true,
            is_working: false,
            in_flight_unconfirmed: true,
            uncertain_permission_fences: [SAMPLE_FENCE],
            uncertain_permission_fences_count: 1,
            queue: [],
            queue_epoch: "q-1",
          });
        }
        if (stage === "v2-initial") {
          return jsonResponse({
            session_id: "hosted-alice",
            resolved_session_id: "hosted-alice",
            acp_session_id: "acp-v2",
            transcript_epoch: "epoch-2",
            transcript_availability: "available",
            transcript_truncated: false,
            transcript_revision: 1,
            total_turns: 1,
            turns: [acpTurn(0, "assistant", "V2 live initial turn", "acp-v2-0", false)],
            is_busy: false,
            is_working: false,
            in_flight_unconfirmed: false,
            uncertain_permission_fences: [],
            uncertain_permission_fences_count: 0,
            queue: [],
            queue_epoch: "q-2",
          });
        }
        if (stage === "v2-qu") {
          return jsonResponse({
            session_id: "hosted-alice",
            resolved_session_id: "hosted-alice",
            acp_session_id: "acp-v2",
            transcript_epoch: "epoch-2",
            transcript_availability: "available",
            transcript_truncated: false,
            transcript_revision: 2,
            total_turns: 2,
            turns: [
              acpTurn(0, "assistant", "V2 live initial turn", "acp-v2-0", false),
              acpTurn(1, "assistant", "V2 live turn during delayed v1 poll", "acp-v2-1", false),
            ],
            queue_unavailable: true,
          });
        }
        return jsonResponse({
          session_id: "hosted-alice",
          resolved_session_id: "hosted-alice",
          acp_session_id: "acp-v2",
          transcript_epoch: "epoch-2",
          transcript_availability: "available",
          transcript_truncated: false,
          transcript_revision: 3,
          total_turns: 3,
          turns: [
            acpTurn(0, "assistant", "V2 live initial turn", "acp-v2-0", false),
            acpTurn(1, "assistant", "V2 live turn during delayed v1 poll", "acp-v2-1", false),
            acpTurn(2, "assistant", "V2 live subsequent read succeeded", "acp-v2-2", false),
          ],
          is_busy: false,
          is_working: false,
          in_flight_unconfirmed: false,
          uncertain_permission_fences: [],
          uncertain_permission_fences_count: 0,
          queue: [],
          queue_epoch: "q-3",
        });
      },
    });

    try {
      // 1. Start on v1/epoch-1 with unconfirmed + S5 fence latched.
      await screen.findByText("V1 unconfirmed fenced turn");
      expect(screen.getByText(/Previous send could not be confirmed/i)).toBeInTheDocument();
      expect(screen.getByTestId("acp-uncertain-permission-fence-banner")).toBeInTheDocument();

      // 2. In-place ACP replacement to idle v2/epoch-2.
      stage = "v2-initial";
      h.setSessions([v2Session]);
      h.refresh();
      await screen.findByText("V2 live initial turn");
      expect(screen.queryByText(/Previous send could not be confirmed/i)).toBeNull();
      expect(screen.queryByTestId("acp-uncertain-permission-fence-banner")).toBeNull();
      expect(screen.getByTestId("session-busy-badge")).toHaveTextContent("Idle");

      // 3. Delayed /sessions poll carrying retired v1/epoch-1 + unconfirmed + S5 fence arrives
      // while live v2/epoch-2 transcript returns queue_unavailable: true.
      stage = "v2-qu";
      h.setSessions([v1Session]);
      h.refresh();
      await screen.findByText("V2 live turn during delayed v1 poll");
      expect(screen.getByText("V2 live initial turn")).toBeInTheDocument();
      expect(screen.queryByText(/Previous send could not be confirmed/i)).toBeNull();
      expect(screen.queryByTestId("acp-uncertain-permission-fence-banner")).toBeNull();

      // 4. Subsequent live v2/epoch-2 /transcript read continues to succeed even if /sessions still lags.
      stage = "v2-followup";
      h.refresh();
      await screen.findByText("V2 live subsequent read succeeded");
      expect(screen.queryByText(/Previous send could not be confirmed/i)).toBeNull();
      expect(screen.queryByTestId("acp-uncertain-permission-fence-banner")).toBeNull();
      expect(screen.getByTestId("session-busy-badge")).toHaveTextContent("Idle");
    } finally {
      h.unmount();
    }
  });

  it("ignores delayed retired-epoch /sessions polls after ACP->native rollback without resurrecting ACP badge/unconfirmed or breaking native reads", async () => {
    const acpV1Session: DiscoveredSessionSummary = {
      id: "hosted-alice",
      source: "route",
      adapter: "synthetic",
      persona: "alice",
      status: "active",
      session_protocol: "acp_v1_stdio",
      acp_session_id: "acp-v1",
      acp_generation: 1,
      acp_transcript_epoch: "epoch-1",
      is_busy: true,
      is_working: false,
      in_flight_unconfirmed: true,
      acp_uncertain_permission_fences: [SAMPLE_FENCE],
      uncertain_permission_fences_count: 1,
    };
    const nativeSession: DiscoveredSessionSummary = {
      id: "hosted-alice",
      source: "route",
      adapter: "synthetic",
      persona: "alice",
      status: "active",
      session_protocol: "native",
      updated_at: "2027-01-01T12:10:00Z",
    };

    let stage: "acp-v1" | "native-1" | "native-2" = "acp-v1";
    const h = mountAppHarness({
      initialSessions: [acpV1Session],
      initialAgent: "alice",
      onTranscript: () => {
        if (stage === "acp-v1") {
          return jsonResponse({
            session_id: "hosted-alice",
            resolved_session_id: "hosted-alice",
            acp_session_id: "acp-v1",
            transcript_epoch: "epoch-1",
            transcript_availability: "available",
            transcript_truncated: false,
            transcript_revision: 1,
            total_turns: 1,
            turns: [acpTurn(0, "assistant", "ACP v1 before rollback", "acp-rb-0", false)],
            is_busy: true,
            is_working: false,
            in_flight_unconfirmed: true,
            uncertain_permission_fences: [SAMPLE_FENCE],
            uncertain_permission_fences_count: 1,
            queue: [],
            queue_epoch: "q-1",
          });
        }
        if (stage === "native-1") {
          return jsonResponse({
            session_id: "hosted-alice",
            resolved_session_id: "hosted-alice",
            turns: [
              {
                index: 0,
                role: "assistant",
                content: "Native rolled back turn 1",
                thinking: null,
                tool_calls: [],
                created_at: "2027-01-01T12:10:00Z",
              },
            ],
            is_busy: false,
            queue: [],
          });
        }
        return jsonResponse({
          session_id: "hosted-alice",
          resolved_session_id: "hosted-alice",
          turns: [
            {
              index: 0,
              role: "assistant",
              content: "Native rolled back turn 1",
              thinking: null,
              tool_calls: [],
              created_at: "2027-01-01T12:10:00Z",
            },
            {
              index: 1,
              role: "assistant",
              content: "Native live turn after delayed ACP poll",
              thinking: null,
              tool_calls: [],
              created_at: "2027-01-01T12:11:00Z",
            },
          ],
          is_busy: false,
          queue: [],
        });
      },
    });

    try {
      // 1. Start on ACP v1/epoch-1 with badge, unconfirmed, and S5 fence active.
      await screen.findByText("ACP v1 before rollback");
      expect(screen.getByTestId("session-acp-transport-badge")).toBeInTheDocument();
      expect(screen.getByTestId("roster-acp-badge-alice")).toBeInTheDocument();
      expect(screen.getByText(/Previous send could not be confirmed/i)).toBeInTheDocument();

      // 2. Roll back in-place to native on the same sessionId.
      stage = "native-1";
      h.setSessions([nativeSession]);
      h.refresh();
      await screen.findByText("Native rolled back turn 1");
      expect(screen.queryByTestId("session-acp-transport-badge")).toBeNull();
      expect(screen.queryByTestId("roster-acp-badge-alice")).toBeNull();
      expect(screen.queryByText(/Previous send could not be confirmed/i)).toBeNull();
      expect(screen.queryByTestId("acp-uncertain-permission-fence-banner")).toBeNull();
      expect(screen.getByTestId("session-busy-badge")).toHaveTextContent("Idle");

      // 3. Delayed /sessions poll carrying retired ACP v1/epoch-1 + in_flight_unconfirmed: true arrives.
      // Native turns must stay displayed, ACP badge/unconfirmed must NOT resurrect, and native reads keep succeeding.
      stage = "native-2";
      h.setSessions([acpV1Session]);
      h.refresh();
      await screen.findByText("Native live turn after delayed ACP poll");
      expect(screen.getByText("Native rolled back turn 1")).toBeInTheDocument();
      expect(screen.queryByTestId("session-acp-transport-badge")).toBeNull();
      expect(screen.queryByTestId("roster-acp-badge-alice")).toBeNull();
      expect(screen.queryByText(/Previous send could not be confirmed/i)).toBeNull();
      expect(screen.queryByTestId("acp-uncertain-permission-fence-banner")).toBeNull();
      expect(screen.getByTestId("session-busy-badge")).toHaveTextContent("Idle");
    } finally {
      h.unmount();
    }
  });

  it("ignores delayed retired-epoch /sessions polls for a replaced background ACP agent without regressing background activity-tag", async () => {
    const aliceSession: DiscoveredSessionSummary = {
      id: "hosted-alice",
      source: "route",
      adapter: "synthetic",
      persona: "alice",
      status: "active",
      session_protocol: "native",
      updated_at: "2027-01-01T12:00:00Z",
    };
    const bobV1Working: DiscoveredSessionSummary = {
      id: "hosted-bob",
      source: "route",
      adapter: "synthetic",
      persona: "bob",
      status: "active",
      session_protocol: "acp_v1_stdio",
      acp_session_id: "acp-bob-v1",
      acp_generation: 1,
      acp_transcript_epoch: "epoch-b1",
      is_busy: true,
      is_working: true,
      updated_at: "2027-01-01T12:00:00Z",
    };
    const bobV2Idle: DiscoveredSessionSummary = {
      id: "hosted-bob",
      source: "route",
      adapter: "synthetic",
      persona: "bob",
      status: "active",
      session_protocol: "acp_v1_stdio",
      acp_session_id: "acp-bob-v2",
      acp_generation: 2,
      acp_transcript_epoch: "epoch-b2",
      is_busy: false,
      is_working: false,
      updated_at: "2027-01-01T12:01:00Z",
    };

    let aliceSeq = 1;
    let bobStage: "v1-working" | "v2-idle" | "v2-working" = "v1-working";
    let bobTranscriptReads = 0;

    const h = mountAppHarness({
      initialSessions: [aliceSession, bobV1Working],
      initialAgent: "alice",
      onTranscript: (target) => {
        if (target === "hosted-bob") {
          bobTranscriptReads += 1;
          if (bobStage === "v1-working") {
            return jsonResponse({
              session_id: "hosted-bob",
              resolved_session_id: "hosted-bob",
              acp_session_id: "acp-bob-v1",
              transcript_epoch: "epoch-b1",
              transcript_availability: "available",
              transcript_truncated: false,
              transcript_revision: 1,
              total_turns: 1,
              turns: [acpTurn(0, "assistant", "Bob v1 working", "acp-b1-0", true)],
              is_busy: true,
              is_working: true,
              queue: [],
              queue_epoch: "q-b1",
            });
          }
          if (bobStage === "v2-idle") {
            return jsonResponse({
              session_id: "hosted-bob",
              resolved_session_id: "hosted-bob",
              acp_session_id: "acp-bob-v2",
              transcript_epoch: "epoch-b2",
              transcript_availability: "available",
              transcript_truncated: false,
              transcript_revision: 1,
              total_turns: 1,
              turns: [acpTurn(0, "assistant", "Bob v2 idle", "acp-b2-0", false)],
              is_busy: false,
              is_working: false,
              queue: [],
              queue_epoch: "q-b2",
            });
          }
          return jsonResponse({
            session_id: "hosted-bob",
            resolved_session_id: "hosted-bob",
            acp_session_id: "acp-bob-v2",
            transcript_epoch: "epoch-b2",
            transcript_availability: "available",
            transcript_truncated: false,
            transcript_revision: 2,
            total_turns: 2,
            turns: [
              acpTurn(0, "assistant", "Bob v2 idle", "acp-b2-0", false),
              acpTurn(1, "assistant", "Bob v2 working again", "acp-b2-1", true),
            ],
            is_busy: true,
            is_working: true,
            queue: [],
            queue_epoch: "q-b3",
          });
        }
        return jsonResponse({
          session_id: "hosted-alice",
          resolved_session_id: "hosted-alice",
          turns: [
            {
              index: 0,
              role: "assistant",
              content: `Alice turn seq ${aliceSeq}`,
              thinking: null,
              tool_calls: [],
              created_at: "2027-01-01T12:00:00Z",
            },
          ],
          is_busy: false,
          queue: [],
        });
      },
    });

    try {
      // 1. Background Bob starts working on v1/epoch-b1.
      await screen.findByText("Alice turn seq 1");
      await waitFor(() => {
        expect(screen.getByTestId("activity-tag-bob")).toHaveAttribute("data-activity", "working");
      });

      // 2. Background Bob is replaced in-place by idle v2/epoch-b2.
      bobStage = "v2-idle";
      aliceSeq = 2;
      h.setSessions([aliceSession, bobV2Idle]);
      h.refresh();
      await screen.findByText("Alice turn seq 2");
      await waitFor(() => {
        expect(screen.getByTestId("activity-tag-bob")).toHaveAttribute("data-activity", "idle");
      });
      const readsAfterV2Idle = bobTranscriptReads;

      // 3. Delayed /sessions poll delivers retired v1/epoch-b1 with is_working: true.
      // Background Bob must NOT regress to working and must NOT issue a hybrid background read.
      aliceSeq = 3;
      h.setSessions([aliceSession, bobV1Working]);
      h.refresh();
      await screen.findByText("Alice turn seq 3");
      expect(screen.getByTestId("activity-tag-bob")).toHaveAttribute("data-activity", "idle");
      expect(bobTranscriptReads).toBe(readsAfterV2Idle);

      // 4. Subsequent live v2/epoch-b2 update still updates background activity normally.
      bobStage = "v2-working";
      aliceSeq = 4;
      h.setSessions([
        aliceSession,
        { ...bobV2Idle, is_busy: true, is_working: true, updated_at: "2027-01-01T12:02:00Z" },
      ]);
      h.refresh();
      await screen.findByText("Alice turn seq 4");
      await waitFor(() => {
        expect(screen.getByTestId("activity-tag-bob")).toHaveAttribute("data-activity", "working");
      });
    } finally {
      h.unmount();
    }
  });

  it("preserves live in_flight_unconfirmed across cold-start null -> non-null metadata enrichment via /transcript 200 queue_unavailable, 503, and /sessions", async () => {
    const makeColdSession = (id: string): DiscoveredSessionSummary => ({
      id,
      source: "route",
      adapter: "synthetic",
      persona: "alice",
      status: "active",
      // session_protocol and acp_session_id initially unknown (null/omitted).
    });

    // Case A: /transcript 200 OK with queue_unavailable: true enriches null -> acp_v1_stdio / acp-1.
    {
      const sessionId = "hosted-alice-cold-200";
      const coldSession = makeColdSession(sessionId);
      let stage: "cold" | "enrich-200-qu" = "cold";
      const h = mountAppHarness({
        initialSessions: [coldSession],
        initialAgent: "alice",
        onTranscript: () => {
          if (stage === "cold") {
            return jsonResponse({
              session_id: sessionId,
              resolved_session_id: sessionId,
              turns: [
                {
                  index: 0,
                  role: "assistant",
                  content: "Cold start initial 200",
                  thinking: null,
                  tool_calls: [],
                  created_at: null,
                },
              ],
              is_busy: false,
              queue: [],
            });
          }
          return jsonResponse({
            session_id: sessionId,
            resolved_session_id: sessionId,
            acp_session_id: "acp-1",
            transcript_epoch: "epoch-1",
            transcript_availability: "available",
            transcript_truncated: false,
            transcript_revision: 1,
            total_turns: 1,
            turns: [acpTurn(0, "assistant", "Enriched via 200 queue_unavailable", "acp-enr-200", false)],
            queue_unavailable: true,
          });
        },
        onSendPrompt: () => {
          stage = "enrich-200-qu";
          return jsonResponse({
            session_id: sessionId,
            queued: false,
            delivered: false,
            delivery_stage: "unconfirmed",
            is_busy: true,
            in_flight_unconfirmed: true,
            queue: [],
            queue_epoch: "q-1",
          });
        },
      });

      try {
        await screen.findByText("Cold start initial 200");
        fireEvent.change(screen.getByLabelText("Message"), { target: { value: "Prompt timing out" } });
        fireEvent.click(screen.getByRole("button", { name: /Send Message/i }));

        await screen.findByText("Enriched via 200 queue_unavailable");
        expect(screen.getByTestId("queue-unavailable-banner")).toBeInTheDocument();
        expect(screen.getByText(/Previous send could not be confirmed/i)).toBeInTheDocument();
      } finally {
        h.unmount();
      }
    }

    // Case B: /transcript 503 omitting in_flight_unconfirmed enriches null -> acp_v1_stdio / acp-1.
    {
      const sessionId = "hosted-alice-cold-503";
      const coldSession = makeColdSession(sessionId);
      let stage: "cold" | "enrich-503" = "cold";
      const h = mountAppHarness({
        initialSessions: [coldSession],
        initialAgent: "alice",
        onTranscript: () => {
          if (stage === "cold") {
            return jsonResponse({
              session_id: sessionId,
              resolved_session_id: sessionId,
              turns: [
                {
                  index: 0,
                  role: "assistant",
                  content: "Cold start initial 503",
                  thinking: null,
                  tool_calls: [],
                  created_at: null,
                },
              ],
              is_busy: false,
              queue: [],
            });
          }
          return jsonResponse(
            {
              code: "transcript_unavailable",
              reason: "protocol_integrity_fenced",
              resolved_session_id: sessionId,
              acp_session_id: "acp-1",
              transcript_epoch: "epoch-1",
            },
            503,
          );
        },
        onSendPrompt: () => {
          stage = "enrich-503";
          return jsonResponse({
            session_id: sessionId,
            queued: false,
            delivered: false,
            delivery_stage: "unconfirmed",
            is_busy: true,
            in_flight_unconfirmed: true,
            queue: [],
            queue_epoch: "q-1",
          });
        },
      });

      try {
        await screen.findByText("Cold start initial 503");
        fireEvent.change(screen.getByLabelText("Message"), { target: { value: "Prompt before 503 enrich" } });
        fireEvent.click(screen.getByRole("button", { name: /Send Message/i }));

        await screen.findByTestId("chat-history-unavailable");
        expect(screen.getByText(/Previous send could not be confirmed/i)).toBeInTheDocument();
      } finally {
        h.unmount();
      }
    }

    // Case C: /sessions poll enriches null -> acp_v1_stdio / acp-1 via advanceTranscriptSelection.
    {
      const sessionId = "hosted-alice-cold-sessions";
      const coldSession = makeColdSession(sessionId);
      let stage: "cold" | "enrich-sessions" = "cold";
      const h = mountAppHarness({
        initialSessions: [coldSession],
        initialAgent: "alice",
        onTranscript: () => {
          if (stage === "cold") {
            return jsonResponse({
              session_id: sessionId,
              resolved_session_id: sessionId,
              turns: [
                {
                  index: 0,
                  role: "assistant",
                  content: "Cold start initial sessions",
                  thinking: null,
                  tool_calls: [],
                  created_at: null,
                },
              ],
              is_busy: false,
              queue: [],
            });
          }
          return jsonResponse({
            session_id: sessionId,
            resolved_session_id: sessionId,
            acp_session_id: "acp-1",
            transcript_epoch: "epoch-1",
            transcript_availability: "available",
            transcript_truncated: false,
            transcript_revision: 1,
            total_turns: 1,
            turns: [acpTurn(0, "assistant", "Enriched via sessions poll", "acp-enr-sess", false)],
            queue_unavailable: true,
          });
        },
        onSendPrompt: () => {
          stage = "enrich-sessions";
          h.setSessions([
            {
              ...coldSession,
              session_protocol: "acp_v1_stdio",
              acp_session_id: "acp-1",
              acp_generation: 1,
              acp_transcript_epoch: "epoch-1",
              queue_unavailable: true,
            },
          ]);
          return jsonResponse({
            session_id: sessionId,
            queued: false,
            delivered: false,
            delivery_stage: "unconfirmed",
            is_busy: true,
            in_flight_unconfirmed: true,
            queue: [],
            queue_epoch: "q-1",
          });
        },
      });

      try {
        await screen.findByText("Cold start initial sessions");
        fireEvent.change(screen.getByLabelText("Message"), { target: { value: "Prompt before sessions enrich" } });
        fireEvent.click(screen.getByRole("button", { name: /Send Message/i }));

        await screen.findByText("Enriched via sessions poll");
        expect(screen.getByTestId("queue-unavailable-banner")).toBeInTheDocument();
        expect(screen.getByText(/Previous send could not be confirmed/i)).toBeInTheDocument();
      } finally {
        h.unmount();
      }
    }
  });

  it("clears unconfirmedBySession when a background session is replaced in-place or rolled back while viewing another agent", async () => {
    const aliceV1Unconfirmed: DiscoveredSessionSummary = {
      id: "hosted-alice",
      source: "route",
      adapter: "synthetic",
      persona: "alice",
      status: "active",
      session_protocol: "acp_v1_stdio",
      acp_session_id: "acp-v1",
      acp_generation: 1,
      acp_transcript_epoch: "epoch-1",
      is_busy: true,
      is_working: false,
      in_flight_unconfirmed: true,
    };
    const aliceV2Replaced: DiscoveredSessionSummary = {
      id: "hosted-alice",
      source: "route",
      adapter: "synthetic",
      persona: "alice",
      status: "active",
      session_protocol: "acp_v1_stdio",
      acp_session_id: "acp-v2",
      acp_generation: 2,
      acp_transcript_epoch: "epoch-2",
      is_busy: false,
      is_working: false,
      in_flight_unconfirmed: false,
    };
    const aliceNativeRollback: DiscoveredSessionSummary = {
      id: "hosted-alice",
      source: "route",
      adapter: "synthetic",
      persona: "alice",
      status: "active",
      session_protocol: "native",
      updated_at: "2027-01-01T12:20:00Z",
    };
    const bobSession: DiscoveredSessionSummary = {
      id: "hosted-bob",
      source: "route",
      adapter: "synthetic",
      persona: "bob",
      status: "active",
      session_protocol: "native",
      updated_at: "2027-01-01T12:00:00Z",
    };

    let bobSeq = 1;
    let aliceStage: "v1-unconfirmed" | "v2-qu" | "v2-unconfirmed" | "native-503" = "v1-unconfirmed";

    const h = mountAppHarness({
      initialSessions: [aliceV1Unconfirmed, bobSession],
      initialAgent: "alice",
      onTranscript: (target) => {
        if (target === "hosted-bob") {
          return jsonResponse({
            session_id: "hosted-bob",
            resolved_session_id: "hosted-bob",
            turns: [
              {
                index: 0,
                role: "assistant",
                content: `Bob foreground seq ${bobSeq}`,
                thinking: null,
                tool_calls: [],
                created_at: "2027-01-01T12:00:00Z",
              },
            ],
            is_busy: false,
            queue: [],
          });
        }
        if (aliceStage === "v1-unconfirmed") {
          return jsonResponse({
            session_id: "hosted-alice",
            resolved_session_id: "hosted-alice",
            acp_session_id: "acp-v1",
            transcript_epoch: "epoch-1",
            transcript_availability: "available",
            transcript_truncated: false,
            transcript_revision: 1,
            total_turns: 1,
            turns: [acpTurn(0, "assistant", "Alice v1 unconfirmed turn", "acp-bg-a1", false)],
            is_busy: true,
            is_working: false,
            in_flight_unconfirmed: true,
            queue: [],
            queue_epoch: "q-1",
          });
        }
        if (aliceStage === "v2-qu") {
          return jsonResponse({
            session_id: "hosted-alice",
            resolved_session_id: "hosted-alice",
            acp_session_id: "acp-v2",
            transcript_epoch: "epoch-2",
            transcript_availability: "available",
            transcript_truncated: false,
            transcript_revision: 1,
            total_turns: 1,
            turns: [acpTurn(0, "assistant", "Alice v2 after background replace", "acp-bg-a2", false)],
            queue_unavailable: true,
          });
        }
        if (aliceStage === "v2-unconfirmed") {
          return jsonResponse({
            session_id: "hosted-alice",
            resolved_session_id: "hosted-alice",
            acp_session_id: "acp-v2",
            transcript_epoch: "epoch-2",
            transcript_availability: "available",
            transcript_truncated: false,
            transcript_revision: 2,
            total_turns: 1,
            turns: [acpTurn(0, "assistant", "Alice v2 latched unconfirmed", "acp-bg-a2u", false)],
            is_busy: true,
            is_working: false,
            in_flight_unconfirmed: true,
            queue: [],
            queue_epoch: "q-2",
          });
        }
        return jsonResponse(
          {
            code: "transcript_unavailable",
            reason: "unstable_or_unreadable",
          },
          503,
        );
      },
    });

    try {
      // 1. Alice starts on acp-v1/epoch-1 with live in_flight_unconfirmed: true.
      await screen.findByText("Alice v1 unconfirmed turn");
      expect(screen.getByText(/Previous send could not be confirmed/i)).toBeInTheDocument();

      // 2. Switch to Bob.
      fireEvent.click(screen.getByTestId("agent-row-bob"));
      await screen.findByText("Bob foreground seq 1");

      // 3. While viewing Bob, /sessions poll reports hosted-alice replaced in-place to acp-v2/epoch-2.
      // Alice's v2 transcript returns queue_unavailable: true so switch-back does not overwrite unconfirmedBySession.
      bobSeq = 2;
      aliceStage = "v2-qu";
      h.setSessions([aliceV2Replaced, bobSession]);
      h.refresh();
      await screen.findByText("Bob foreground seq 2");

      // 4. Switch back to Alice -> stale acp-v1 unconfirmed warning MUST be gone!
      fireEvent.click(screen.getByTestId("agent-row-alice"));
      await screen.findByText("Alice v2 after background replace");
      expect(screen.getByTestId("queue-unavailable-banner")).toBeInTheDocument();
      expect(screen.queryByText(/Previous send could not be confirmed/i)).toBeNull();

      // 5. Latch unconfirmed on v2, switch to Bob, roll Alice back to native in background -> switch back stays clear!
      aliceStage = "v2-unconfirmed";
      h.setSessions([{ ...aliceV2Replaced, is_busy: true, in_flight_unconfirmed: true }, bobSession]);
      h.refresh();
      await screen.findByText("Alice v2 latched unconfirmed");
      expect(screen.getByText(/Previous send could not be confirmed/i)).toBeInTheDocument();

      bobSeq = 3;
      fireEvent.click(screen.getByTestId("agent-row-bob"));
      await screen.findByText("Bob foreground seq 3");

      bobSeq = 4;
      aliceStage = "native-503";
      h.setSessions([aliceNativeRollback, bobSession]);
      h.refresh();
      await screen.findByText("Bob foreground seq 4");

      fireEvent.click(screen.getByTestId("agent-row-alice"));
      await screen.findByTestId("chat-history-unavailable");
      expect(screen.queryByText(/Previous send could not be confirmed/i)).toBeNull();
    } finally {
      h.unmount();
    }
  });

  it("does not let a stale in-flight /sessions poll with mayReadTranscript === false resurrect cleared in_flight_unconfirmed", async () => {
    const queuedItem: QueuedOperatorPrompt = {
      id: "q-stale-poll-1",
      session_id: "hosted-alice",
      prompt: "Queued item triggering fresher /queue refresh",
      by: "owner",
      created_at: "2027-01-01T12:00:00Z",
    };
    const aliceUnconfirmedSession: DiscoveredSessionSummary = {
      id: "hosted-alice",
      source: "route",
      adapter: "synthetic",
      persona: "alice",
      status: "active",
      session_protocol: "acp_v1_stdio",
      acp_session_id: "acp-v1",
      acp_generation: 1,
      acp_transcript_epoch: "epoch-1",
      is_busy: true,
      is_working: false,
      in_flight_unconfirmed: true,
    };

    let releaseStaleSessionsPoll: ((res: Response) => void) | null = null;
    let holdNextSessionsPoll = false;

    const h = mountAppHarness({
      initialSessions: [aliceUnconfirmedSession],
      initialAgent: "alice",
      onSessions: () => {
        if (holdNextSessionsPoll) {
          holdNextSessionsPoll = false;
          return new Promise<Response>((resolve) => {
            releaseStaleSessionsPoll = resolve;
          });
        }
        return jsonResponse({ sessions: [aliceUnconfirmedSession] });
      },
      onTranscript: () =>
        jsonResponse({
          session_id: "hosted-alice",
          resolved_session_id: "hosted-alice",
          acp_session_id: "acp-v1",
          transcript_epoch: "epoch-1",
          transcript_availability: "available",
          transcript_truncated: false,
          transcript_revision: 1,
          total_turns: 1,
          turns: [acpTurn(0, "assistant", "Alice initial unconfirmed", "acp-stale-0", false)],
          is_busy: true,
          is_working: false,
          in_flight_unconfirmed: true,
          queue: [queuedItem],
          queue_epoch: "q-1",
        }),
      onCancelQueued: () =>
        jsonResponse({
          session_id: "hosted-alice",
          status: "cancelled",
          prompt_id: "q-stale-poll-1",
          is_busy: false,
          queue: [],
          queue_epoch: "q-2",
        }),
      onQueue: () =>
        jsonResponse({
          session_id: "hosted-alice",
          is_busy: false,
          is_working: false,
          in_flight_unconfirmed: false,
          queue: [],
          queue_epoch: "q-2",
        }),
    });

    try {
      // 1. Alice starts with live in_flight_unconfirmed: true and a queued prompt.
      await screen.findByText("Alice initial unconfirmed");
      expect(screen.getByText(/Previous send could not be confirmed/i)).toBeInTheDocument();
      expect(screen.getByTestId("queued-cancel-q-stale-poll-1")).toBeInTheDocument();

      // 2. Start a refresh whose /api/v1/sessions request is held in-flight.
      holdNextSessionsPoll = true;
      h.refresh();
      await waitFor(() => expect(releaseStaleSessionsPoll).not.toBeNull());

      // 3. While /sessions is in-flight, complete a fresher /queue refresh returning in_flight_unconfirmed: false
      // (clearing the banner and invalidating the held poll's transcriptGuard ticket so mayReadTranscript === false).
      fireEvent.click(screen.getByTestId("queued-cancel-q-stale-poll-1"));
      await waitFor(() => {
        expect(screen.queryByText(/Previous send could not be confirmed/i)).toBeNull();
        expect(screen.getByTestId("session-busy-badge")).toHaveTextContent("Idle");
      });

      // 4. Release the stale in-flight /sessions poll returning stale in_flight_unconfirmed: true.
      // Because mayReadTranscript is false, unconfirmedBySession MUST NOT be overwritten back to true!
      await act(async () => {
        releaseStaleSessionsPoll!(jsonResponse({ sessions: [aliceUnconfirmedSession] }));
        await Promise.resolve();
        await Promise.resolve();
      });

      expect(screen.queryByText(/Previous send could not be confirmed/i)).toBeNull();
      expect(screen.getByTestId("session-busy-badge")).toHaveTextContent("Idle");
    } finally {
      h.unmount();
    }
  });
});
