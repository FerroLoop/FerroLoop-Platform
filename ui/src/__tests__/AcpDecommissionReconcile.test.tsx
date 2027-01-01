import React from "react";
import { describe, it, expect, vi, afterEach } from "vitest";
import { render, screen, fireEvent, waitFor, act } from "@testing-library/react";
import { App } from "../App";
import { HubApiClient } from "../api/client";
import type { HubWsClient } from "../api/ws";

type TestWsFrame = { event?: string; data?: unknown };
import type {
  AgentLivenessItem,
  AgentRecord,
  AcpUncertainPermissionFence,
  DiscoveredSessionSummary,
  HostedSessionSummary,
  QueuedOperatorPrompt,
  SessionTranscriptResponse,
  TranscriptTurn,
} from "../types/api";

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

const SAMPLE_FENCE: AcpUncertainPermissionFence = {
  key: {
    hosted_session_id: "antigravity:qual-alpha",
    vendor_session_id: "acp-alpha-1",
    agent_id: "qual-alpha",
    generation: 1,
    turn_id: "turn-1",
    permission_id: "perm-alpha-1",
    attempt_id: "attempt-1",
  },
  decision: "allow_once",
  detail: "transport dropped after permission write",
  latched_at_ms: 1735689600000,
};

const ALPHA_QUEUED_PROMPT: QueuedOperatorPrompt = {
  id: "q-alpha-1",
  session_id: "antigravity:qual-alpha",
  persona: "qual-alpha",
  prompt: "Queued alpha follow-up",
  by: "owner",
  source: "operator",
  delivery_state: "pending",
  created_at: "2027-01-01T15:00:00Z",
};

interface HarnessOptions {
  initialSelectedAgentName?: string;
  initialAgents: AgentRecord[];
  initialRoutes?: DiscoveredSessionSummary[];
  initialLiveness?: AgentLivenessItem[];
  initialSessions: DiscoveredSessionSummary[];
  initialHostedSessions?: HostedSessionSummary[];
  onSessions?: (callIndex: number) => Promise<Response> | Response;
  onAgents?: (callIndex: number) => Promise<Response> | Response;
  onLiveness?: (callIndex: number) => Promise<Response> | Response;
  onHostedSessions?: (callIndex: number) => Promise<Response> | Response;
  onTranscript: (target: string, url: string) => Promise<Response> | Response;
  onDecommission?: (target: string, body: unknown) => Promise<Response> | Response;
  onQueue?: (target: string, url: string) => Promise<Response> | Response;
  onCancelQueued?: (target: string, promptId: string) => Promise<Response> | Response;
  onSendPrompt?: (target: string, body: Record<string, unknown>) => Promise<Response> | Response;
}

function mountDecommissionHarness(opts: HarnessOptions) {
  let agentsState = opts.initialAgents;
  let routesState = opts.initialRoutes ?? [];
  let livenessState = opts.initialLiveness ?? [];
  let sessionsState = opts.initialSessions;
  let hostedSessionsState = opts.initialHostedSessions ?? [];
  let sessionsCallCount = 0;
  let agentsCallCount = 0;
  let livenessCallCount = 0;
  let hostedSessionsCallCount = 0;
  const transcriptCalls: string[] = [];

  const topicListeners = new Map<string, Set<(frame: TestWsFrame) => void>>();

  const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = String(input);
    const method = (init?.method ?? "GET").toUpperCase();

    if (url.includes("/api/v1/auth/session")) {
      return jsonResponse({
        authenticated: true,
        authority: { tier: "owner", login: "owner" },
      });
    }
    if (url.includes("/api/v1/settings")) {
      return jsonResponse({
        settings: { theme_preference: "dark", timezone: "UTC", acp_opt_in: true },
      });
    }
    if (url.includes("/api/v1/vendors")) {
      return jsonResponse({
        vendors: [
          {
            id: "antigravity",
            label: "Antigravity",
            colour: "violet",
            capabilities: ["catalog"],
            acp_supported: true,
            acp_production_admitted: false,
            acp_operation_support: { reset: "unsupported", compact: "unsupported" },
          },
        ],
      });
    }
    if (url.includes("/api/v1/agents/liveness")) {
      livenessCallCount += 1;
      if (opts.onLiveness) return await opts.onLiveness(livenessCallCount);
      return jsonResponse({ liveness: livenessState });
    }
    if (url.includes("/api/v1/agents")) {
      agentsCallCount += 1;
      if (opts.onAgents) return await opts.onAgents(agentsCallCount);
      return jsonResponse({
        agents: agentsState,
        areas: [],
        routes: routesState,
      });
    }
    if (url.includes("/api/v1/hosted-sessions")) {
      hostedSessionsCallCount += 1;
      if (opts.onHostedSessions) return await opts.onHostedSessions(hostedSessionsCallCount);
      return jsonResponse({ sessions: hostedSessionsState });
    }
    const txMatch = url.match(/\/api\/v1\/sessions\/([^/?#]+)\/transcript/);
    if (txMatch && method === "GET") {
      const target = decodeURIComponent(txMatch[1]);
      transcriptCalls.push(target);
      return await opts.onTranscript(target, url);
    }
    const decommMatch = url.match(/\/api\/v1\/sessions\/([^/?#]+)\/decommission/);
    if (decommMatch && method === "POST") {
      const target = decodeURIComponent(decommMatch[1]);
      const body = init?.body ? JSON.parse(String(init.body)) : {};
      if (opts.onDecommission) return await opts.onDecommission(target, body);
      return jsonResponse({
        session_id: target,
        persona: target.includes(":") ? target.split(":")[1] : target,
        mode: (body as { mode?: string }).mode ?? "teardown",
        status: "decommissioned",
        handshake_dispatched: false,
        unregistered: true,
        runtime_stopped: true,
      });
    }
    const cancelQueueMatch = url.match(/\/api\/v1\/sessions\/([^/?#]+)\/queue\/([^/?#]+)/);
    if (cancelQueueMatch && method === "DELETE") {
      const target = decodeURIComponent(cancelQueueMatch[1]);
      const promptId = decodeURIComponent(cancelQueueMatch[2]);
      if (opts.onCancelQueued) return await opts.onCancelQueued(target, promptId);
      return jsonResponse({
        session_id: target,
        status: "cancelled",
        prompt_id: promptId,
        is_busy: false,
        queue: [],
      });
    }
    const queueMatch = url.match(/\/api\/v1\/sessions\/([^/?#]+)\/queue(?:\?|$)/);
    if (queueMatch && method === "GET") {
      const target = decodeURIComponent(queueMatch[1]);
      if (opts.onQueue) return await opts.onQueue(target, url);
      return jsonResponse({
        session_id: target,
        is_busy: false,
        is_working: false,
        queue: [],
      });
    }
    const promptMatch = url.match(/\/api\/v1\/sessions\/([^/?#]+)\/prompt(?:\?|$)/);
    if (promptMatch && method === "POST") {
      const target = decodeURIComponent(promptMatch[1]);
      const body = init?.body ? (JSON.parse(String(init.body)) as Record<string, unknown>) : {};
      if (opts.onSendPrompt) return await opts.onSendPrompt(target, body);
      return jsonResponse({
        session_id: target,
        queued: false,
        delivered: true,
        effective_body: String(body.prompt ?? ""),
        accepted_at: new Date().toISOString(),
        is_busy: true,
        queue: [],
      });
    }
    if (url.match(/\/api\/v1\/sessions\/([^/?#]+)\/acp\/config/)) {
      return jsonResponse({
        session_id: "x",
        config: {},
        operation_support: { reset: "unsupported", compact: "unsupported" },
        usage: null,
      });
    }
    if (url.match(/\/api\/v1\/sessions\/([^/?#]+)\/permissions/)) {
      return jsonResponse({ session_id: "x", permissions: [] });
    }
    if (url.endsWith("/api/v1/sessions") && method === "GET") {
      sessionsCallCount += 1;
      if (opts.onSessions) return await opts.onSessions(sessionsCallCount);
      return jsonResponse({ sessions: sessionsState });
    }
    if (url.includes("/api/v1/wire/messages")) return jsonResponse({ messages: [] });
    if (url.includes("/api/v1/wire/status")) return jsonResponse({ connected: true, delivery_observations: [] });
    if (url.includes("/api/v1/projects")) return jsonResponse({ projects: [] });
    if (url.includes("/api/v1/roles")) return jsonResponse({ roles: [] });
    if (url.includes("/api/v1/workflows")) return jsonResponse({ workflows: [], runs: [] });
    if (url.includes("/api/v1/stats")) return jsonResponse({});
    if (url.includes("/api/v1/slash-commands")) return jsonResponse({ commands: [] });
    if (url.includes("/api/v1/prs")) return jsonResponse({ prs: [] });
    if (url.includes("/api/v1/worktrees")) return jsonResponse({ worktrees: [] });
    return jsonResponse({});
  });

  const apiClient = new HubApiClient({
    baseUrl: "http://localhost:8787",
    fetchImpl: fetchMock as unknown as typeof fetch,
  });
  apiClient.setToken("test-token");

  const wsStub = {
    setToken: vi.fn(),
    connect: vi.fn(),
    disconnect: vi.fn(),
    onStatusChange: vi.fn(() => () => {}),
    subscribe: vi.fn((topic: string, listener: (frame: TestWsFrame) => void) => {
      if (!topicListeners.has(topic)) topicListeners.set(topic, new Set());
      topicListeners.get(topic)!.add(listener);
      return () => {
        topicListeners.get(topic)?.delete(listener);
      };
    }),
  } as unknown as HubWsClient;

  const rendered = render(
    <App
      apiClient={apiClient}
      wsClient={wsStub}
      initialSelectedAgentName={
        "initialSelectedAgentName" in opts ? opts.initialSelectedAgentName : "qual-stop"
      }
    />,
  );

  return {
    ...rendered,
    apiClient,
    fetchMock,
    transcriptCalls,
    getSessionsCallCount: () => sessionsCallCount,
    getAgentsCallCount: () => agentsCallCount,
    getHostedSessionsCallCount: () => hostedSessionsCallCount,
    setAgents: (next: AgentRecord[]) => {
      agentsState = next;
    },
    setRoutes: (next: DiscoveredSessionSummary[]) => {
      routesState = next;
    },
    setLiveness: (next: AgentLivenessItem[]) => {
      livenessState = next;
    },
    setSessions: (next: DiscoveredSessionSummary[]) => {
      sessionsState = next;
    },
    setHostedSessions: (next: HostedSessionSummary[]) => {
      hostedSessionsState = next;
    },
    emitWs: (topic: string, event: string, data: Record<string, unknown>) => {
      act(() => {
        for (const listener of topicListeners.get(topic) ?? []) {
          listener({ event, data });
        }
      });
    },
    refresh: () => {
      fireEvent.click(screen.getByTestId("chat-refresh-btn"));
    },
  };
}

function makeAgent(nameKey: string, displayName: string): AgentRecord {
  return {
    id: `urn:fl:agent:${nameKey}`,
    name_key: nameKey,
    display_name: displayName,
    project: "ferroloop",
    role: "assistant",
    status: "active",
  };
}

function makeLiveness(nameKey: string, hasRoute = true): AgentLivenessItem {
  return {
    agent: nameKey,
    project: "ferroloop",
    role: "assistant",
    has_route: hasRoute,
    adapter: "antigravity",
    verdict: { status: "live" },
  };
}

function makeHubManagedRoute(nameKey: string): DiscoveredSessionSummary {
  // Mirrors GET /api/v1/agents `routes` built via discover_sessions_impl (no session_protocol).
  return {
    id: `antigravity:${nameKey}`,
    source: "hub_managed",
    adapter: "antigravity",
    persona: nameKey,
    status: "active",
  };
}

function makeAcpSession(
  nameKey: string,
  acpSessionId: string,
  epoch: string,
  extra: Partial<DiscoveredSessionSummary> = {},
): DiscoveredSessionSummary {
  return {
    id: `antigravity:${nameKey}`,
    source: "route",
    adapter: "antigravity",
    persona: nameKey,
    status: "active",
    session_protocol: "acp_v1_stdio",
    acp_session_id: acpSessionId,
    acp_generation: 1,
    acp_transcript_epoch: epoch,
    is_busy: false,
    is_working: false,
    in_flight_unconfirmed: false,
    ...extra,
  };
}

afterEach(() => {
  vi.useRealTimers();
  vi.restoreAllMocks();
});

describe("ACP decommission WS invalidation, reconciliation, and 503 elimination", () => {
  it("promptly removes Qual-stop sidebar row without waiting 12s and emits zero bare/qualified 503 transcript reads on external WS teardown", async () => {
    let stopDecommissioned = false;
    const qualStopAgent = makeAgent("qual-stop", "Qual-stop");
    const qualAlphaAgent = makeAgent("qual-alpha", "Qual-alpha");
    const qualStopSession = makeAcpSession("qual-stop", "acp-stop-1", "epoch-stop-1");
    const qualAlphaSession = makeAcpSession("qual-alpha", "acp-alpha-1", "epoch-alpha-1");

    const h = mountDecommissionHarness({
      initialSelectedAgentName: "qual-stop",
      initialAgents: [qualStopAgent, qualAlphaAgent],
      initialRoutes: [makeHubManagedRoute("qual-stop"), makeHubManagedRoute("qual-alpha")],
      initialLiveness: [makeLiveness("qual-stop"), makeLiveness("qual-alpha")],
      initialSessions: [qualStopSession, qualAlphaSession],
      onTranscript: (target) => {
        if (target === "antigravity:qual-stop" || target === "qual-stop") {
          if (stopDecommissioned) {
            return jsonResponse(
              { code: "transcript_unavailable", reason: "source_not_available" },
              503,
            );
          }
          return jsonResponse({
            session_id: "antigravity:qual-stop",
            resolved_session_id: "antigravity:qual-stop",
            acp_session_id: "acp-stop-1",
            transcript_epoch: "epoch-stop-1",
            transcript_availability: "available",
            transcript_truncated: false,
            transcript_revision: 2,
            total_turns: 1,
            turns: [acpTurn(0, "assistant", "Qual-stop settled reply", "acp-turn-stop-1")],
            is_busy: false,
            is_working: false,
            queue: [],
            context_usage: { used_tokens: 15_000, max_tokens: 1_000_000, source: "reported" },
          } satisfies SessionTranscriptResponse);
        }
        return jsonResponse({
          session_id: "antigravity:qual-alpha",
          resolved_session_id: "antigravity:qual-alpha",
          acp_session_id: "acp-alpha-1",
          transcript_epoch: "epoch-alpha-1",
          transcript_availability: "available",
          transcript_truncated: false,
          transcript_revision: 1,
          total_turns: 1,
          turns: [acpTurn(0, "assistant", "Qual-alpha live reply", "acp-turn-alpha-1")],
          is_busy: false,
          is_working: false,
          queue: [],
        } satisfies SessionTranscriptResponse);
      },
    });

    try {
      await screen.findByText("Qual-stop settled reply");
      expect(screen.getByTestId("agent-row-qual-stop")).toBeInTheDocument();
      expect(screen.getByTestId("roster-acp-badge-qual-stop")).toBeInTheDocument();
      expect(screen.getByTestId("context-ring-qual-stop")).toHaveAttribute("data-percent", "2");

      // External teardown commits on Hub BEFORE WS session.decommission arrives.
      stopDecommissioned = true;
      h.setAgents([qualAlphaAgent]);
      h.setRoutes([makeHubManagedRoute("qual-alpha")]);
      h.setLiveness([makeLiveness("qual-alpha")]);
      h.setSessions([qualAlphaSession]);

      const callsBeforeTeardown = h.transcriptCalls.length;
      const agentsCallsBefore = h.getAgentsCallCount();

      h.emitWs("sessions", "session.decommission", {
        session_id: "antigravity:qual-stop",
        persona: "qual-stop",
        mode: "teardown",
        status: "decommissioned",
        unregistered: true,
        runtime_stopped: true,
      });

      // Sidebar row MUST be removed promptly via post-event /api/v1/agents (no 12s wait).
      await waitFor(() => {
        expect(h.getAgentsCallCount()).toBeGreaterThan(agentsCallsBefore);
        expect(screen.queryByTestId("agent-row-qual-stop")).toBeNull();
      });

      // Zero bare `qual-stop` or qualified `antigravity:qual-stop` transcript reads after teardown!
      const callsAfterTeardown = h.transcriptCalls.slice(callsBeforeTeardown);
      const staleStopReads = callsAfterTeardown.filter(
        (t) => t === "qual-stop" || t === "antigravity:qual-stop",
      );
      expect(staleStopReads).toEqual([]);
      expect(screen.queryByText("Qual-stop settled reply")).toBeNull();
    } finally {
      h.unmount();
    }
  });

  it("stops bare and qualified transcript polling when the sole remaining agent is externally decommissioned", async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    let stopDecommissioned = false;
    const qualStopAgent = makeAgent("qual-stop", "Qual-stop");
    const qualStopSession = makeAcpSession("qual-stop", "acp-stop-sole", "epoch-stop-sole");

    const h = mountDecommissionHarness({
      initialSelectedAgentName: "qual-stop",
      initialAgents: [qualStopAgent],
      initialRoutes: [makeHubManagedRoute("qual-stop")],
      initialLiveness: [makeLiveness("qual-stop")],
      initialSessions: [qualStopSession],
      onTranscript: () => {
        if (stopDecommissioned) {
          return jsonResponse(
            { code: "transcript_unavailable", reason: "source_not_available" },
            503,
          );
        }
        return jsonResponse({
          session_id: "antigravity:qual-stop",
          resolved_session_id: "antigravity:qual-stop",
          acp_session_id: "acp-stop-sole",
          transcript_epoch: "epoch-stop-sole",
          transcript_availability: "available",
          transcript_truncated: false,
          transcript_revision: 1,
          total_turns: 1,
          turns: [acpTurn(0, "assistant", "Sole seat turn", "acp-turn-sole-1")],
          is_busy: false,
          is_working: false,
          queue: [],
        } satisfies SessionTranscriptResponse);
      },
    });

    try {
      await screen.findByText("Sole seat turn");

      stopDecommissioned = true;
      h.setAgents([]);
      h.setRoutes([]);
      h.setLiveness([]);
      h.setSessions([]);

      const callsBefore = h.transcriptCalls.length;
      h.emitWs("sessions", "session.decommission", {
        session_id: "antigravity:qual-stop",
        persona: "qual-stop",
        mode: "teardown",
        status: "decommissioned",
      });

      await waitFor(() => {
        expect(screen.queryByTestId("agent-row-qual-stop")).toBeNull();
        expect(screen.queryByText("Sole seat turn")).toBeNull();
      });

      // Advance across multiple poll intervals (3.5s x 3 = 10.5s): ZERO 503 reads for retired seat.
      await act(async () => {
        await vi.advanceTimersByTimeAsync(11_000);
      });
      const postReads = h.transcriptCalls.slice(callsBefore);
      expect(postReads.filter((t) => t === "qual-stop" || t === "antigravity:qual-stop")).toEqual([]);
    } finally {
      h.unmount();
    }
  });

  it("forces fresh post-event /sessions and /agents reads even while pre-event reads are in flight, ignoring stale pre-event responses", async () => {
    let stopDecommissioned = false;
    let holdPreEventSessions = false;
    let releasePreEventSessions: ((res: Response) => void) | null = null;
    let holdPreEventAgents = false;
    let releasePreEventAgents: ((res: Response) => void) | null = null;

    const qualStopAgent = makeAgent("qual-stop", "Qual-stop");
    const qualAlphaAgent = makeAgent("qual-alpha", "Qual-alpha");
    const qualStopSession = makeAcpSession("qual-stop", "acp-stop-1", "epoch-stop-1");
    const qualAlphaSession = makeAcpSession("qual-alpha", "acp-alpha-1", "epoch-alpha-1");

    const h = mountDecommissionHarness({
      initialSelectedAgentName: "qual-stop",
      initialAgents: [qualStopAgent, qualAlphaAgent],
      initialRoutes: [makeHubManagedRoute("qual-stop"), makeHubManagedRoute("qual-alpha")],
      initialLiveness: [makeLiveness("qual-stop"), makeLiveness("qual-alpha")],
      initialSessions: [qualStopSession, qualAlphaSession],
      onSessions: () => {
        if (holdPreEventSessions) {
          holdPreEventSessions = false;
          return new Promise<Response>((resolve) => {
            releasePreEventSessions = resolve;
          });
        }
        return jsonResponse({
          sessions: stopDecommissioned ? [qualAlphaSession] : [qualStopSession, qualAlphaSession],
        });
      },
      onAgents: () => {
        if (holdPreEventAgents) {
          holdPreEventAgents = false;
          return new Promise<Response>((resolve) => {
            releasePreEventAgents = resolve;
          });
        }
        return jsonResponse({
          agents: stopDecommissioned ? [qualAlphaAgent] : [qualStopAgent, qualAlphaAgent],
          areas: [],
          routes: stopDecommissioned
            ? [makeHubManagedRoute("qual-alpha")]
            : [makeHubManagedRoute("qual-stop"), makeHubManagedRoute("qual-alpha")],
        });
      },
      onTranscript: (target) => {
        if (target === "antigravity:qual-stop" || target === "qual-stop") {
          if (stopDecommissioned) {
            return jsonResponse(
              { code: "transcript_unavailable", reason: "source_not_available" },
              503,
            );
          }
          return jsonResponse({
            session_id: "antigravity:qual-stop",
            resolved_session_id: "antigravity:qual-stop",
            acp_session_id: "acp-stop-1",
            transcript_epoch: "epoch-stop-1",
            transcript_availability: "available",
            transcript_truncated: false,
            transcript_revision: 1,
            total_turns: 1,
            turns: [acpTurn(0, "assistant", "Pre-event live turn", "acp-turn-pre-1")],
            is_busy: false,
            is_working: false,
            queue: [],
          } satisfies SessionTranscriptResponse);
        }
        return jsonResponse({
          session_id: "antigravity:qual-alpha",
          resolved_session_id: "antigravity:qual-alpha",
          acp_session_id: "acp-alpha-1",
          transcript_epoch: "epoch-alpha-1",
          transcript_availability: "available",
          transcript_truncated: false,
          transcript_revision: 1,
          total_turns: 1,
          turns: [acpTurn(0, "assistant", "Alpha post-teardown turn", "acp-turn-a-1")],
          is_busy: false,
          is_working: false,
          queue: [],
        } satisfies SessionTranscriptResponse);
      },
    });

    try {
      await screen.findByText("Pre-event live turn");

      // Trigger pre-event /sessions AND /agents reads that remain in flight!
      holdPreEventSessions = true;
      holdPreEventAgents = true;
      h.refresh();
      fireEvent.focus(window);
      await waitFor(() => {
        expect(releasePreEventSessions).not.toBeNull();
        expect(releasePreEventAgents).not.toBeNull();
      });

      // Now teardown happens and WS session.decommission arrives WHILE pre-event reads are still pending!
      stopDecommissioned = true;
      h.setLiveness([makeLiveness("qual-alpha")]);
      const callsBefore = h.transcriptCalls.length;
      const sessionsBefore = h.getSessionsCallCount();
      const agentsBefore = h.getAgentsCallCount();

      h.emitWs("sessions", "session.decommission", {
        session_id: "antigravity:qual-stop",
        persona: "qual-stop",
        mode: "teardown",
        status: "decommissioned",
      });

      // Fresh post-event /sessions and /agents MUST fire immediately without waiting for held pre-event reads!
      await waitFor(() => {
        expect(h.getSessionsCallCount()).toBeGreaterThan(sessionsBefore);
        expect(h.getAgentsCallCount()).toBeGreaterThan(agentsBefore);
        expect(screen.queryByTestId("agent-row-qual-stop")).toBeNull();
      });

      // Now release stale pre-event responses carrying old qual-stop!
      await act(async () => {
        releasePreEventSessions!(jsonResponse({ sessions: [qualStopSession, qualAlphaSession] }));
        releasePreEventAgents!(
          jsonResponse({
            agents: [qualStopAgent, qualAlphaAgent],
            areas: [],
            routes: [makeHubManagedRoute("qual-stop"), makeHubManagedRoute("qual-alpha")],
          }),
        );
      });
      await act(async () => {
        await new Promise((r) => setTimeout(r, 30));
      });

      // Stale pre-event responses MUST NOT resurrect Qual-stop or trigger stale 503 reads.
      expect(screen.queryByTestId("agent-row-qual-stop")).toBeNull();
      const staleStopReads = h.transcriptCalls
        .slice(callsBefore)
        .filter((t) => t === "qual-stop" || t === "antigravity:qual-stop");
      expect(staleStopReads).toEqual([]);
    } finally {
      h.unmount();
    }
  });

  it("does NOT treat a failed post-event /sessions read as proof of removal, then retires cleanly once /sessions succeeds", async () => {
    let sessionsMode: "live" | "fail-500" | "gone" = "live";
    const qualStopAgent = makeAgent("qual-stop", "Qual-stop");
    const qualStopSession = makeAcpSession("qual-stop", "acp-stop-err", "epoch-stop-err");

    const h = mountDecommissionHarness({
      initialSelectedAgentName: "qual-stop",
      initialAgents: [qualStopAgent],
      initialRoutes: [makeHubManagedRoute("qual-stop")],
      initialLiveness: [makeLiveness("qual-stop")],
      initialSessions: [qualStopSession],
      onSessions: () => {
        if (sessionsMode === "fail-500") {
          return jsonResponse({ error: "temporary store failure" }, 500);
        }
        return jsonResponse({ sessions: sessionsMode === "live" ? [qualStopSession] : [] });
      },
      onTranscript: () => {
        if (sessionsMode !== "live") {
          return jsonResponse(
            { code: "transcript_unavailable", reason: "source_not_available" },
            503,
          );
        }
        return jsonResponse({
          session_id: "antigravity:qual-stop",
          resolved_session_id: "antigravity:qual-stop",
          acp_session_id: "acp-stop-err",
          transcript_epoch: "epoch-stop-err",
          transcript_availability: "available",
          transcript_truncated: false,
          transcript_revision: 1,
          total_turns: 1,
          turns: [acpTurn(0, "assistant", "Retained until confirmed", "acp-turn-err-1")],
          is_busy: false,
          is_working: false,
          queue: [],
        } satisfies SessionTranscriptResponse);
      },
    });

    try {
      await screen.findByText("Retained until confirmed");

      // Post-event /sessions fails with 500 -> NOT authoritative proof of removal!
      sessionsMode = "fail-500";
      const callsBefore = h.transcriptCalls.length;
      const sessionsBefore = h.getSessionsCallCount();
      h.emitWs("sessions", "session.decommission", {
        session_id: "antigravity:qual-stop",
        persona: "qual-stop",
        mode: "teardown",
        status: "decommissioned",
      });

      await waitFor(() => expect(h.getSessionsCallCount()).toBeGreaterThan(sessionsBefore));
      await act(async () => {
        await new Promise((r) => setTimeout(r, 30));
      });
      // Prior turns are NOT discarded on failed /sessions read, and polling stays paused (zero 503s).
      expect(screen.getByText("Retained until confirmed")).toBeInTheDocument();
      expect(h.transcriptCalls.slice(callsBefore)).toEqual([]);

      // Now authoritative post-event /sessions + /agents confirm removal.
      sessionsMode = "gone";
      h.setAgents([]);
      h.setRoutes([]);
      h.setLiveness([]);
      h.refresh();

      await waitFor(() => {
        expect(screen.queryByText("Retained until confirmed")).toBeNull();
      });
      expect(h.transcriptCalls.slice(callsBefore)).toEqual([]);
    } finally {
      h.unmount();
    }
  });

  it("displays a rapid external same-ID same-persona replacement cleanly without page reload and with zero old cached data", async () => {
    let incarnation: "v1" | "v2" | "gone" | "v3" = "v1";
    const qualStopAgent = makeAgent("qual-stop", "Qual-stop");
    const v1Session = makeAcpSession("qual-stop", "acp-v1", "epoch-v1");
    const v2Session = makeAcpSession("qual-stop", "acp-v2", "epoch-v2");
    const v3Session = makeAcpSession("qual-stop", "acp-v3", "epoch-v3");

    const h = mountDecommissionHarness({
      initialSelectedAgentName: "qual-stop",
      initialAgents: [qualStopAgent],
      initialRoutes: [makeHubManagedRoute("qual-stop")],
      initialLiveness: [makeLiveness("qual-stop")],
      initialSessions: [v1Session],
      onSessions: () => {
        if (incarnation === "v1") return jsonResponse({ sessions: [v1Session] });
        if (incarnation === "v2") return jsonResponse({ sessions: [v2Session] });
        if (incarnation === "v3") return jsonResponse({ sessions: [v3Session] });
        return jsonResponse({ sessions: [] });
      },
      onTranscript: () => {
        if (incarnation === "v1") {
          return jsonResponse({
            session_id: "antigravity:qual-stop",
            resolved_session_id: "antigravity:qual-stop",
            acp_session_id: "acp-v1",
            transcript_epoch: "epoch-v1",
            transcript_availability: "available",
            transcript_truncated: false,
            transcript_revision: 3,
            total_turns: 1,
            turns: [acpTurn(0, "assistant", "Old v1 cached reply", "acp-turn-v1-0")],
            is_busy: false,
            is_working: false,
            queue: [],
            context_usage: { used_tokens: 15_000, max_tokens: 1_000_000, source: "reported" },
          } satisfies SessionTranscriptResponse);
        }
        if (incarnation === "v2") {
          return jsonResponse({
            session_id: "antigravity:qual-stop",
            resolved_session_id: "antigravity:qual-stop",
            acp_session_id: "acp-v2",
            transcript_epoch: "epoch-v2",
            transcript_availability: "available",
            transcript_truncated: false,
            transcript_revision: 1,
            total_turns: 0,
            turns: [],
            is_busy: false,
            is_working: false,
            queue: [],
            context_usage: { used_tokens: 0, max_tokens: 1_000_000, source: "reported" },
          } satisfies SessionTranscriptResponse);
        }
        if (incarnation === "v3") {
          return jsonResponse({
            session_id: "antigravity:qual-stop",
            resolved_session_id: "antigravity:qual-stop",
            acp_session_id: "acp-v3",
            transcript_epoch: "epoch-v3",
            transcript_availability: "available",
            transcript_truncated: false,
            transcript_revision: 1,
            total_turns: 1,
            turns: [acpTurn(0, "assistant", "Fresh v3 after absence", "acp-turn-v3-0")],
            is_busy: false,
            is_working: false,
            queue: [],
            context_usage: { used_tokens: 0, max_tokens: 1_000_000, source: "reported" },
          } satisfies SessionTranscriptResponse);
        }
        return jsonResponse(
          { code: "transcript_unavailable", reason: "source_not_available" },
          503,
        );
      },
    });

    try {
      await screen.findByText("Old v1 cached reply");
      expect(screen.getByTestId("context-ring-qual-stop")).toHaveAttribute("data-percent", "2");

      // 1. Rapid external replacement (same id + persona, new acp_session_id + epoch) already live when WS teardown arrives!
      incarnation = "v2";
      h.emitWs("sessions", "session.decommission", {
        session_id: "antigravity:qual-stop",
        persona: "qual-stop",
        mode: "teardown",
        status: "decommissioned",
      });

      await screen.findByTestId("chat-empty-state");
      expect(screen.queryByText("Old v1 cached reply")).toBeNull();
      expect(screen.getByTestId("roster-acp-badge-qual-stop")).toBeInTheDocument();
      expect(screen.getByTestId("context-ring-qual-stop")).toHaveAttribute("data-percent", "0");

      // 2. Confirmed absence, followed later by external re-creation (v3) WITHOUT page reload or permanent block!
      incarnation = "gone";
      h.setAgents([]);
      h.setRoutes([]);
      h.setLiveness([]);
      h.emitWs("sessions", "session.decommission", {
        session_id: "antigravity:qual-stop",
        persona: "qual-stop",
        mode: "teardown",
        status: "decommissioned",
      });
      await waitFor(() => expect(screen.queryByTestId("agent-row-qual-stop")).toBeNull());

      // External spin-up recreates antigravity:qual-stop (v3) — must become visible without reload!
      incarnation = "v3";
      h.setAgents([qualStopAgent]);
      h.setRoutes([makeHubManagedRoute("qual-stop")]);
      h.setLiveness([makeLiveness("qual-stop")]);
      h.emitWs("sessions", "session.spun_up", {
        session_id: "antigravity:qual-stop",
        persona: "qual-stop",
        vendor: "antigravity",
        status: "running",
        hosted: true,
      });

      await screen.findByText("Fresh v3 after absence");
      expect(screen.getByTestId("agent-row-qual-stop")).toBeInTheDocument();
      expect(screen.getByTestId("roster-acp-badge-qual-stop")).toBeInTheDocument();
    } finally {
      h.unmount();
    }
  });

  it("ignores a delayed or duplicate WS session.decommission arriving after a replacement is already live", async () => {
    const qualStopAgent = makeAgent("qual-stop", "Qual-stop");
    const v2Session = makeAcpSession("qual-stop", "acp-v2-live", "epoch-v2-live", {
      is_busy: true,
      is_working: false,
      acp_permission_fenced: true,
      uncertain_permission_fences_count: 1,
      acp_uncertain_permission_fences: [
        {
          ...SAMPLE_FENCE,
          key: {
            ...SAMPLE_FENCE.key,
            hosted_session_id: "antigravity:qual-stop",
            vendor_session_id: "acp-v2-live",
            agent_id: "qual-stop",
          },
        },
      ],
    });
    const v2Hosted: HostedSessionSummary = {
      session_id: "antigravity:qual-stop",
      persona: "qual-stop",
      project: "ferroloop",
      role: "assistant",
      vendor: "antigravity",
      node_id: "local",
      status: "running",
      restart_count: 0,
      updated_at_ms: 5000,
      hosted: true,
      hydration_dispatched: true,
      hydration_status: "confirmed",
    };

    const h = mountDecommissionHarness({
      initialSelectedAgentName: "qual-stop",
      initialAgents: [qualStopAgent],
      initialRoutes: [makeHubManagedRoute("qual-stop")],
      initialLiveness: [makeLiveness("qual-stop")],
      initialSessions: [v2Session],
      initialHostedSessions: [v2Hosted],
      onTranscript: () =>
        jsonResponse({
          session_id: "antigravity:qual-stop",
          resolved_session_id: "antigravity:qual-stop",
          acp_session_id: "acp-v2-live",
          transcript_epoch: "epoch-v2-live",
          transcript_availability: "available",
          transcript_truncated: false,
          transcript_revision: 4,
          total_turns: 1,
          turns: [acpTurn(0, "assistant", "Live replacement v2 content", "acp-turn-v2-live")],
          is_busy: true,
          is_working: false,
          queue: [
            {
              ...ALPHA_QUEUED_PROMPT,
              id: "q-v2-1",
              session_id: "antigravity:qual-stop",
              persona: "qual-stop",
              prompt: "Queued v2 prompt",
            },
          ],
          queue_epoch: "q-v2",
          uncertain_permission_fences: v2Session.acp_uncertain_permission_fences,
          uncertain_permission_fences_count: 1,
          context_usage: { used_tokens: 50_000, max_tokens: 1_000_000, source: "reported" },
        } satisfies SessionTranscriptResponse),
    });

    try {
      await screen.findByText("Live replacement v2 content");
      expect(screen.getByTestId("prompt-queue-bar")).toHaveTextContent("Queued v2 prompt");
      expect(screen.getByTestId("acp-uncertain-permission-fence-banner")).toBeInTheDocument();
      expect(screen.getByTestId("session-hydration-status-badge")).toHaveAttribute(
        "data-hydration-status",
        "confirmed",
      );

      // Delayed duplicate WS session.decommission arrives while v2 is STILL live in /api/v1/sessions!
      const sessionsBefore = h.getSessionsCallCount();
      h.emitWs("sessions", "session.decommission", {
        session_id: "antigravity:qual-stop",
        persona: "qual-stop",
        mode: "teardown",
        status: "decommissioned",
      });

      // Even BEFORE post-event /sessions resolves, hydration badge and live turns must NOT flash away!
      expect(screen.getByTestId("session-hydration-status-badge")).toHaveAttribute(
        "data-hydration-status",
        "confirmed",
      );
      expect(screen.getByText("Live replacement v2 content")).toBeInTheDocument();

      await waitFor(() => expect(h.getSessionsCallCount()).toBeGreaterThan(sessionsBefore));
      await act(async () => {
        await new Promise((r) => setTimeout(r, 30));
      });

      // All v2 live state MUST remain completely intact!
      expect(screen.getByText("Live replacement v2 content")).toBeInTheDocument();
      expect(screen.getByTestId("prompt-queue-bar")).toHaveTextContent("Queued v2 prompt");
      expect(screen.getByTestId("acp-uncertain-permission-fence-banner")).toBeInTheDocument();
      expect(screen.getByTestId("session-hydration-status-badge")).toHaveAttribute(
        "data-hydration-status",
        "confirmed",
      );
      expect(screen.getByTestId("context-ring-qual-stop")).toHaveAttribute("data-percent", "5");
    } finally {
      h.unmount();
    }
  });

  it("handles local in-app handleDecommissionSession + WS echo in both orders and allows later external same-ID replacement", async () => {
    for (const order of ["ws-before-http", "http-before-ws"] as const) {
      let stage: "v1" | "gone" | "v2" = "v1";
      let resolveDecommission!: (res: Response) => void;
      const decommissionPromise = new Promise<Response>((resolve) => {
        resolveDecommission = resolve;
      });

      const qualStopAgent = makeAgent("qual-stop", "Qual-stop");
      const v1Session = makeAcpSession("qual-stop", `acp-${order}-v1`, `epoch-${order}-v1`);
      const v2Session = makeAcpSession("qual-stop", `acp-${order}-v2`, `epoch-${order}-v2`);

      const h = mountDecommissionHarness({
        initialSelectedAgentName: "qual-stop",
        initialAgents: [qualStopAgent],
        initialRoutes: [makeHubManagedRoute("qual-stop")],
        initialLiveness: [makeLiveness("qual-stop")],
        initialSessions: [v1Session],
        onSessions: () => {
          if (stage === "v1") return jsonResponse({ sessions: [v1Session] });
          if (stage === "v2") return jsonResponse({ sessions: [v2Session] });
          return jsonResponse({ sessions: [] });
        },
        onDecommission: () => decommissionPromise,
        onTranscript: () => {
          if (stage === "v1") {
            return jsonResponse({
              session_id: "antigravity:qual-stop",
              resolved_session_id: "antigravity:qual-stop",
              acp_session_id: `acp-${order}-v1`,
              transcript_epoch: `epoch-${order}-v1`,
              transcript_availability: "available",
              transcript_truncated: false,
              transcript_revision: 1,
              total_turns: 1,
              turns: [acpTurn(0, "assistant", `Local ${order} v1 turn`, `acp-${order}-t1`)],
              is_busy: false,
              is_working: false,
              queue: [],
            } satisfies SessionTranscriptResponse);
          }
          if (stage === "v2") {
            return jsonResponse({
              session_id: "antigravity:qual-stop",
              resolved_session_id: "antigravity:qual-stop",
              acp_session_id: `acp-${order}-v2`,
              transcript_epoch: `epoch-${order}-v2`,
              transcript_availability: "available",
              transcript_truncated: false,
              transcript_revision: 1,
              total_turns: 1,
              turns: [acpTurn(0, "assistant", `External ${order} v2 replacement`, `acp-${order}-t2`)],
              is_busy: false,
              is_working: false,
              queue: [],
            } satisfies SessionTranscriptResponse);
          }
          return jsonResponse(
            { code: "transcript_unavailable", reason: "source_not_available" },
            503,
          );
        },
      });

      try {
        await screen.findByText(`Local ${order} v1 turn`);

        // Start in-app teardown via modal.
        fireEvent.click(screen.getByTestId("agent-settings-btn-qual-stop"));
        fireEvent.click(screen.getByTestId("open-decommission-modal-btn"));
        fireEvent.click(screen.getByTestId("decommission-teardown-btn"));
        const callsBeforeSubmit = h.transcriptCalls.length;
        fireEvent.click(screen.getByTestId("decommission-confirm-submit-btn"));

        // Hub commits teardown.
        stage = "gone";
        h.setAgents([]);
        h.setRoutes([]);
        h.setLiveness([]);

        const decommBody = {
          session_id: "antigravity:qual-stop",
          persona: "qual-stop",
          mode: "teardown",
          status: "decommissioned",
          handshake_dispatched: false,
          unregistered: true,
          runtime_stopped: true,
        };

        if (order === "ws-before-http") {
          h.emitWs("sessions", "session.decommission", decommBody);
          await act(async () => {
            await new Promise((r) => setTimeout(r, 20));
          });
          await act(async () => {
            resolveDecommission(jsonResponse(decommBody));
            await decommissionPromise;
          });
        } else {
          await act(async () => {
            resolveDecommission(jsonResponse(decommBody));
            await decommissionPromise;
          });
          h.emitWs("sessions", "session.decommission", decommBody);
        }

        await waitFor(() => {
          expect(screen.queryByTestId("agent-row-qual-stop")).toBeNull();
          expect(screen.queryByText(`Local ${order} v1 turn`)).toBeNull();
        });
        expect(h.transcriptCalls.slice(callsBeforeSubmit)).toEqual([]);

        // External replacement with SAME id + persona MUST NOT be permanently blocked by tornDownTargetsRef!
        stage = "v2";
        h.setAgents([qualStopAgent]);
        h.setRoutes([makeHubManagedRoute("qual-stop")]);
        h.setLiveness([makeLiveness("qual-stop")]);
        h.refresh();

        await screen.findByText(`External ${order} v2 replacement`);
        expect(screen.getByTestId("roster-acp-badge-qual-stop")).toBeInTheDocument();
      } finally {
        h.unmount();
      }
    }
  });

  it("preserves unrelated owners, queues, fences, unread badges, and non-teardown prepare events when switching during teardown", async () => {
    let stopDecommissioned = false;
    let holdPostDecommSessions = false;
    let releasePostDecommSessions: ((res: Response) => void) | null = null;

    const qualStopAgent = makeAgent("qual-stop", "Qual-stop");
    const qualAlphaAgent = makeAgent("qual-alpha", "Qual-alpha");
    const qualBetaAgent = makeAgent("qual-beta", "Qual-beta");

    const qualStopSession = makeAcpSession("qual-stop", "acp-stop-1", "epoch-stop-1");
    const qualAlphaSession = makeAcpSession("qual-alpha", "acp-alpha-1", "epoch-alpha-1", {
      is_busy: true,
      is_working: false,
      acp_permission_fenced: true,
      uncertain_permission_fences_count: 1,
      acp_uncertain_permission_fences: [SAMPLE_FENCE],
    });
    let betaTurns = [acpTurn(0, "assistant", "Beta initial", "acp-beta-0")];
    let betaBusy = true;

    const h = mountDecommissionHarness({
      initialSelectedAgentName: "qual-stop",
      initialAgents: [qualStopAgent, qualAlphaAgent, qualBetaAgent],
      initialRoutes: [
        makeHubManagedRoute("qual-stop"),
        makeHubManagedRoute("qual-alpha"),
        makeHubManagedRoute("qual-beta"),
      ],
      initialLiveness: [
        makeLiveness("qual-stop"),
        makeLiveness("qual-alpha"),
        makeLiveness("qual-beta"),
      ],
      initialSessions: [
        qualStopSession,
        qualAlphaSession,
        makeAcpSession("qual-beta", "acp-beta-1", "epoch-beta-1", {
          is_busy: true,
          is_working: true,
        }),
      ],
      onSessions: () => {
        const betaSession = makeAcpSession("qual-beta", "acp-beta-1", "epoch-beta-1", {
          is_busy: betaBusy,
          is_working: betaBusy,
        });
        const payload = {
          sessions: stopDecommissioned
            ? [qualAlphaSession, betaSession]
            : [qualStopSession, qualAlphaSession, betaSession],
        };
        if (holdPostDecommSessions) {
          holdPostDecommSessions = false;
          return new Promise<Response>((resolve) => {
            releasePostDecommSessions = resolve;
          }).then(() => jsonResponse(payload));
        }
        return jsonResponse(payload);
      },
      onTranscript: (target) => {
        if (target === "antigravity:qual-stop" || target === "qual-stop") {
          if (stopDecommissioned) {
            return jsonResponse(
              { code: "transcript_unavailable", reason: "source_not_available" },
              503,
            );
          }
          return jsonResponse({
            session_id: "antigravity:qual-stop",
            resolved_session_id: "antigravity:qual-stop",
            acp_session_id: "acp-stop-1",
            transcript_epoch: "epoch-stop-1",
            transcript_availability: "available",
            transcript_truncated: false,
            transcript_revision: 1,
            total_turns: 1,
            turns: [acpTurn(0, "assistant", "Qual-stop live before prepare", "acp-stop-t1")],
            is_busy: false,
            is_working: false,
            queue: [],
          } satisfies SessionTranscriptResponse);
        }
        if (target === "antigravity:qual-alpha" || target === "qual-alpha") {
          return jsonResponse({
            session_id: "antigravity:qual-alpha",
            resolved_session_id: "antigravity:qual-alpha",
            acp_session_id: "acp-alpha-1",
            transcript_epoch: "epoch-alpha-1",
            transcript_availability: "available",
            transcript_truncated: false,
            transcript_revision: 2,
            total_turns: 1,
            turns: [acpTurn(0, "assistant", "Alpha protected reply", "acp-alpha-t1")],
            is_busy: true,
            is_working: false,
            queue: [ALPHA_QUEUED_PROMPT],
            queue_epoch: "q-alpha",
            uncertain_permission_fences: [SAMPLE_FENCE],
            uncertain_permission_fences_count: 1,
          } satisfies SessionTranscriptResponse);
        }
        return jsonResponse({
          session_id: "antigravity:qual-beta",
          resolved_session_id: "antigravity:qual-beta",
          acp_session_id: "acp-beta-1",
          transcript_epoch: "epoch-beta-1",
          transcript_availability: "available",
          transcript_truncated: false,
          transcript_revision: betaTurns.length,
          total_turns: betaTurns.length,
          turns: betaTurns,
          is_busy: betaBusy,
          is_working: betaBusy,
          queue: [],
        } satisfies SessionTranscriptResponse);
      },
    });

    try {
      await screen.findByText("Qual-stop live before prepare");

      // Establish unread badge = 1 on background qual-beta.
      betaTurns = [
        acpTurn(0, "assistant", "Beta initial", "acp-beta-0"),
        acpTurn(1, "assistant", "Beta unread reply", "acp-beta-1"),
      ];
      betaBusy = false;
      h.refresh();
      await waitFor(() => {
        expect(screen.getByTestId("unread-badge-qual-beta")).toHaveTextContent("1");
      });

      // 1. Non-teardown `mode: "prepare"` event MUST leave qual-stop live and untouched!
      h.emitWs("sessions", "session.decommission", {
        session_id: "antigravity:qual-stop",
        persona: "qual-stop",
        mode: "prepare",
        status: "decommissioning",
      });
      await act(async () => {
        await new Promise((r) => setTimeout(r, 30));
      });
      expect(screen.getByText("Qual-stop live before prepare")).toBeInTheDocument();
      expect(screen.getByTestId("agent-row-qual-stop")).toBeInTheDocument();

      // 2. Teardown begins while user switches selection to qual-alpha during reconciliation!
      stopDecommissioned = true;
      holdPostDecommSessions = true;
      h.setAgents([qualAlphaAgent, qualBetaAgent]);
      h.setRoutes([makeHubManagedRoute("qual-alpha"), makeHubManagedRoute("qual-beta")]);
      h.setLiveness([makeLiveness("qual-alpha"), makeLiveness("qual-beta")]);

      h.emitWs("sessions", "session.decommission", {
        session_id: "antigravity:qual-stop",
        persona: "qual-stop",
        mode: "teardown",
        status: "decommissioned",
      });
      await waitFor(() => expect(releasePostDecommSessions).not.toBeNull());

      // Switch to qual-alpha while post-teardown /sessions is still in flight!
      fireEvent.click(screen.getByTestId("agent-row-qual-alpha"));
      await act(async () => {
        releasePostDecommSessions!(jsonResponse({}));
      });

      await screen.findByText("Alpha protected reply");
      expect(screen.getByTestId("prompt-queue-bar")).toHaveTextContent("Queued alpha follow-up");
      expect(screen.getByTestId("acp-uncertain-permission-fence-banner")).toHaveTextContent(
        "perm-alpha-1",
      );
      expect(screen.getByTestId("unread-badge-qual-beta")).toHaveTextContent("1");
      expect(screen.queryByTestId("agent-row-qual-stop")).toBeNull();
    } finally {
      h.unmount();
    }
  });

  it("clears v1 caches cleanly when WS session.decommission is immediately followed by WS session.spun_up before /sessions resolves", async () => {
    let betaStage: "v1" | "v2" = "v1";
    let holdPostDecommSessions = false;
    let releaseHeldSessions: (() => void) | null = null;

    const qualAlphaAgent = makeAgent("qual-alpha", "Qual-alpha");
    const qualBetaAgent = makeAgent("qual-beta", "Qual-beta");
    const qualAlphaSession = makeAcpSession("qual-alpha", "acp-alpha-1", "epoch-alpha-1");
    let betaV1Turns = [acpTurn(0, "assistant", "Beta v1 initial", "acp-beta-v1-0")];
    const betaV1Session = () =>
      makeAcpSession("qual-beta", "acp-beta-v1", "epoch-beta-v1", {
        is_busy: false,
        is_working: false,
        updated_at: `t-${betaV1Turns.length}`,
      });
    const betaV2Session = makeAcpSession("qual-beta", "acp-beta-v2", "epoch-beta-v2", {
      is_busy: false,
      is_working: false,
      updated_at: "t-v2",
    });

    const h = mountDecommissionHarness({
      initialSelectedAgentName: "qual-alpha",
      initialAgents: [qualAlphaAgent, qualBetaAgent],
      initialRoutes: [makeHubManagedRoute("qual-alpha"), makeHubManagedRoute("qual-beta")],
      initialLiveness: [makeLiveness("qual-alpha"), makeLiveness("qual-beta")],
      initialSessions: [qualAlphaSession, betaV1Session()],
      onSessions: () => {
        const makePayload = () =>
          jsonResponse({
            sessions: [qualAlphaSession, betaStage === "v1" ? betaV1Session() : betaV2Session],
          });
        if (holdPostDecommSessions) {
          holdPostDecommSessions = false;
          return new Promise<Response>((resolve) => {
            releaseHeldSessions = () => resolve(makePayload());
          });
        }
        return makePayload();
      },
      onTranscript: (target) => {
        if (target === "antigravity:qual-alpha" || target === "qual-alpha") {
          return jsonResponse({
            session_id: "antigravity:qual-alpha",
            resolved_session_id: "antigravity:qual-alpha",
            acp_session_id: "acp-alpha-1",
            transcript_epoch: "epoch-alpha-1",
            transcript_availability: "available",
            transcript_truncated: false,
            transcript_revision: 1,
            total_turns: 1,
            turns: [acpTurn(0, "assistant", "Alpha selected", "acp-alpha-0")],
            is_busy: false,
            is_working: false,
            queue: [],
          } satisfies SessionTranscriptResponse);
        }
        if (betaStage === "v1") {
          return jsonResponse({
            session_id: "antigravity:qual-beta",
            resolved_session_id: "antigravity:qual-beta",
            acp_session_id: "acp-beta-v1",
            transcript_epoch: "epoch-beta-v1",
            transcript_availability: "available",
            transcript_truncated: false,
            transcript_revision: betaV1Turns.length,
            total_turns: betaV1Turns.length,
            turns: betaV1Turns,
            is_busy: false,
            is_working: false,
            queue: [],
            context_usage: { used_tokens: 50_000, max_tokens: 1_000_000, source: "reported" },
          } satisfies SessionTranscriptResponse);
        }
        return jsonResponse({
          session_id: "antigravity:qual-beta",
          resolved_session_id: "antigravity:qual-beta",
          acp_session_id: "acp-beta-v2",
          transcript_epoch: "epoch-beta-v2",
          transcript_availability: "available",
          transcript_truncated: false,
          transcript_revision: 1,
          total_turns: 0,
          turns: [],
          is_busy: false,
          is_working: false,
          queue: [],
        } satisfies SessionTranscriptResponse);
      },
    });

    try {
      await screen.findByText("Alpha selected");

      // Establish v1 background unread badge (1) and context ring (5%) on qual-beta.
      betaV1Turns = [
        acpTurn(0, "assistant", "Beta v1 initial", "acp-beta-v1-0"),
        acpTurn(1, "assistant", "Beta v1 unread", "acp-beta-v1-1"),
      ];
      h.refresh();
      await waitFor(() => {
        expect(screen.getByTestId("unread-badge-qual-beta")).toHaveTextContent("1");
        expect(screen.getByTestId("context-ring-qual-beta")).toHaveAttribute("data-percent", "5");
      });

      // WS session.decommission arrives and holds /sessions; IMMEDIATELY WS session.spun_up arrives
      // BEFORE the post-decommission /sessions resolves!
      betaStage = "v2";
      holdPostDecommSessions = true;
      h.emitWs("sessions", "session.decommission", {
        session_id: "antigravity:qual-beta",
        persona: "qual-beta",
        mode: "teardown",
        status: "decommissioned",
      });
      await waitFor(() => expect(releaseHeldSessions).not.toBeNull());

      h.emitWs("sessions", "session.spun_up", {
        session_id: "antigravity:qual-beta",
        persona: "qual-beta",
        vendor: "antigravity",
        status: "running",
        hosted: true,
        hydration_dispatched: true,
        hydration_status: "confirmed",
      });

      await act(async () => {
        releaseHeldSessions!();
      });

      // v1's leaked unread badge and context ring MUST be cleared via confirmed_replaced!
      await waitFor(() => {
        expect(screen.queryByTestId("unread-badge-qual-beta")).toBeNull();
        expect(screen.getByTestId("context-ring-qual-beta")).toHaveAttribute(
          "data-source",
          "unknown",
        );
      });

      // Switching to qual-beta shows fresh v2 empty state and preserves WS session.spun_up hydration badge.
      fireEvent.click(screen.getByTestId("agent-row-qual-beta"));
      await screen.findByTestId("chat-empty-state");
      expect(screen.queryByText("Beta v1 unread")).toBeNull();
      expect(screen.getByTestId("session-hydration-status-badge")).toHaveAttribute(
        "data-hydration-status",
        "confirmed",
      );
    } finally {
      h.unmount();
    }
  });

  it("blocks pre-event in-flight scanBackgroundTranscripts from resurrecting caches after WS teardown and skips retired routes on activityOnly poll", async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    let betaDecommissioned = false;
    let holdBgTranscript = false;
    let releaseBgTranscript: ((res: Response) => void) | null = null;

    const qualAlphaAgent = makeAgent("qual-alpha", "Qual-alpha");
    const qualBetaAgent = makeAgent("qual-beta", "Qual-beta");
    const qualAlphaSession = makeAcpSession("qual-alpha", "acp-alpha-1", "epoch-alpha-1");
    let betaUpdatedAt = "t1";
    const betaSession = () =>
      makeAcpSession("qual-beta", "acp-beta-1", "epoch-beta-1", { updated_at: betaUpdatedAt });

    const h = mountDecommissionHarness({
      initialSelectedAgentName: "qual-alpha",
      initialAgents: [qualAlphaAgent, qualBetaAgent],
      initialRoutes: [makeHubManagedRoute("qual-alpha"), makeHubManagedRoute("qual-beta")],
      initialLiveness: [makeLiveness("qual-alpha"), makeLiveness("qual-beta")],
      initialSessions: [qualAlphaSession, betaSession()],
      onSessions: () =>
        jsonResponse({
          sessions: betaDecommissioned ? [qualAlphaSession] : [qualAlphaSession, betaSession()],
        }),
      onTranscript: (target) => {
        if (target === "antigravity:qual-alpha" || target === "qual-alpha") {
          return jsonResponse({
            session_id: "antigravity:qual-alpha",
            resolved_session_id: "antigravity:qual-alpha",
            acp_session_id: "acp-alpha-1",
            transcript_epoch: "epoch-alpha-1",
            transcript_availability: "available",
            transcript_truncated: false,
            transcript_revision: 1,
            total_turns: 1,
            turns: [acpTurn(0, "assistant", "Alpha active", "acp-alpha-0")],
            is_busy: false,
            is_working: false,
            queue: [],
          } satisfies SessionTranscriptResponse);
        }
        if (holdBgTranscript) {
          holdBgTranscript = false;
          return new Promise<Response>((resolve) => {
            releaseBgTranscript = resolve;
          });
        }
        if (betaDecommissioned) {
          return jsonResponse(
            { code: "transcript_unavailable", reason: "source_not_available" },
            503,
          );
        }
        return jsonResponse({
          session_id: "antigravity:qual-beta",
          resolved_session_id: "antigravity:qual-beta",
          acp_session_id: "acp-beta-1",
          transcript_epoch: "epoch-beta-1",
          transcript_availability: "available",
          transcript_truncated: false,
          transcript_revision: 1,
          total_turns: 1,
          turns: [acpTurn(0, "assistant", "Beta initial", "acp-beta-0")],
          is_busy: false,
          is_working: false,
          queue: [],
        } satisfies SessionTranscriptResponse);
      },
    });

    try {
      await screen.findByText("Alpha active");

      // Kick off a pre-event background transcript scan for qual-beta that stays in flight.
      betaUpdatedAt = "t2";
      holdBgTranscript = true;
      h.refresh();
      await waitFor(() => expect(releaseBgTranscript).not.toBeNull());

      // Now qual-beta is decommissioned while /api/v1/agents STILL returns stale qual-beta route!
      betaDecommissioned = true;
      const callsBeforeTeardown = h.transcriptCalls.length;
      h.emitWs("sessions", "session.decommission", {
        session_id: "antigravity:qual-beta",
        persona: "qual-beta",
        mode: "teardown",
        status: "decommissioned",
      });

      await waitFor(() => {
        expect(screen.queryByTestId("roster-acp-badge-qual-beta")).toBeNull();
      });

      // Resolve the stale pre-event background transcript read with new unread turn + context + busy.
      await act(async () => {
        releaseBgTranscript!(
          jsonResponse({
            session_id: "antigravity:qual-beta",
            resolved_session_id: "antigravity:qual-beta",
            acp_session_id: "acp-beta-1",
            transcript_epoch: "epoch-beta-1",
            transcript_availability: "available",
            transcript_truncated: false,
            transcript_revision: 2,
            total_turns: 2,
            turns: [
              acpTurn(0, "assistant", "Beta initial", "acp-beta-0"),
              acpTurn(1, "assistant", "Beta ghost turn", "acp-beta-1"),
            ],
            is_busy: true,
            is_working: true,
            queue: [],
            context_usage: { used_tokens: 40_000, max_tokens: 1_000_000, source: "reported" },
          } satisfies SessionTranscriptResponse),
        );
      });

      // Stale pre-event read MUST NOT resurrect unread, context ring, or busy state.
      expect(screen.queryByTestId("unread-badge-qual-beta")).toBeNull();
      expect(screen.getByTestId("context-ring-qual-beta")).toHaveAttribute(
        "data-source",
        "unknown",
      );

      // Advance past ROSTER_POLL_INTERVAL_MS (12s) with stale qual-beta route still in /api/v1/agents:
      // activityOnly scanBackgroundTranscripts MUST NOT emit 503 reads for retired qual-beta!
      await act(async () => {
        await vi.advanceTimersByTimeAsync(13_000);
      });
      const postTeardownBetaCalls = h.transcriptCalls
        .slice(callsBeforeTeardown)
        .filter((t) => t === "qual-beta" || t === "antigravity:qual-beta");
      expect(postTeardownBetaCalls).toEqual([]);
    } finally {
      h.unmount();
    }
  });

  it("unblocks local Native PTY teardown after confirmed absence so external same-ID Native PTY re-creation without WS spun_up becomes visible", async () => {
    let stage: "v1" | "gone" | "v2" = "v1";
    const nativeAgent = makeAgent("qual-native", "Qual-native");
    const nativeSession: DiscoveredSessionSummary = {
      id: "antigravity:qual-native",
      source: "route",
      adapter: "antigravity",
      persona: "qual-native",
      status: "active",
      session_protocol: "native",
    };
    const nativeHosted: HostedSessionSummary = {
      session_id: "antigravity:qual-native",
      persona: "qual-native",
      project: "ferroloop",
      role: "assistant",
      vendor: "antigravity",
      node_id: "local",
      status: "running",
      restart_count: 0,
      updated_at_ms: 5000,
      hosted: true,
      hydration_dispatched: true,
      hydration_status: "confirmed",
    };

    const h = mountDecommissionHarness({
      initialSelectedAgentName: "qual-native",
      initialAgents: [nativeAgent],
      initialRoutes: [makeHubManagedRoute("qual-native")],
      initialLiveness: [makeLiveness("qual-native")],
      initialSessions: [nativeSession],
      initialHostedSessions: [nativeHosted],
      onSessions: () =>
        jsonResponse({ sessions: stage === "gone" ? [] : [nativeSession] }),
      onHostedSessions: () =>
        jsonResponse({ sessions: stage === "gone" ? [] : [nativeHosted] }),
      onTranscript: () => {
        if (stage === "gone") {
          return jsonResponse(
            { code: "transcript_unavailable", reason: "source_not_available" },
            503,
          );
        }
        return jsonResponse({
          session_id: "antigravity:qual-native",
          turns: [
            {
              index: 0,
              role: "assistant",
              content:
                stage === "v1" ? "Native v1 initial reply" : "External native same-ID recreated reply",
              thinking: null,
              tool_calls: [],
              created_at: null,
            },
          ],
          is_busy: false,
          queue: [],
        } satisfies SessionTranscriptResponse);
      },
    });

    try {
      await screen.findByText("Native v1 initial reply");

      // Local in-app teardown (NO WS session.spun_up later).
      stage = "gone";
      h.setAgents([]);
      h.setRoutes([]);
      h.setLiveness([]);
      fireEvent.click(screen.getByTestId("agent-settings-btn-qual-native"));
      fireEvent.click(screen.getByTestId("open-decommission-modal-btn"));
      fireEvent.click(screen.getByTestId("decommission-teardown-btn"));
      const callsBefore = h.transcriptCalls.length;
      fireEvent.click(screen.getByTestId("decommission-confirm-submit-btn"));

      await waitFor(() => {
        expect(screen.queryByTestId("agent-row-qual-native")).toBeNull();
        expect(screen.queryByText("Native v1 initial reply")).toBeNull();
      });
      expect(h.transcriptCalls.slice(callsBefore)).toEqual([]);

      // External Native PTY re-creation with the EXACT SAME session_id + persona (no WS spun_up!).
      stage = "v2";
      h.setAgents([nativeAgent]);
      h.setRoutes([makeHubManagedRoute("qual-native")]);
      h.setLiveness([makeLiveness("qual-native")]);
      h.refresh();

      await screen.findByText("External native same-ID recreated reply");
      expect(screen.getByTestId("agent-row-qual-native")).toBeInTheDocument();
      expect(screen.getByTestId("session-hydration-status-badge")).toHaveAttribute(
        "data-hydration-status",
        "confirmed",
      );
    } finally {
      h.unmount();
    }
  });

  it("clears persona from tornDownTargetsRef and recovers hosted metadata on alternate-ID same-persona replacement", async () => {
    let stage: "v1" | "v2-alt" = "v1";
    const nativeAgent = makeAgent("qual-alt", "Qual-alt");
    const v1Session: DiscoveredSessionSummary = {
      id: "antigravity:qual-alt-v1",
      source: "route",
      adapter: "antigravity",
      persona: "qual-alt",
      status: "active",
      session_protocol: "native",
    };
    const v2AltSession: DiscoveredSessionSummary = {
      id: "antigravity:qual-alt-v2",
      source: "route",
      adapter: "antigravity",
      persona: "qual-alt",
      status: "active",
      session_protocol: "native",
    };
    const v2AltHosted: HostedSessionSummary = {
      session_id: "antigravity:qual-alt-v2",
      persona: "qual-alt",
      project: "ferroloop",
      role: "assistant",
      vendor: "antigravity",
      node_id: "local",
      status: "running",
      restart_count: 0,
      updated_at_ms: 9500,
      hosted: true,
      hydration_dispatched: true,
      hydration_status: "confirmed",
      vendor_versions: {
        cli: "3.1.0",
        daemon_expected: false,
        daemon: null,
        changes: [],
      },
    };

    const h = mountDecommissionHarness({
      initialSelectedAgentName: "qual-alt",
      initialAgents: [nativeAgent],
      initialRoutes: [v1Session],
      initialLiveness: [makeLiveness("qual-alt")],
      initialSessions: [v1Session],
      onSessions: () =>
        jsonResponse({ sessions: [stage === "v1" ? v1Session : v2AltSession] }),
      onHostedSessions: () =>
        jsonResponse({ sessions: stage === "v2-alt" ? [v2AltHosted] : [] }),
      onTranscript: (target) => {
        if (target === "antigravity:qual-alt-v2") {
          return jsonResponse({
            session_id: "antigravity:qual-alt-v2",
            turns: [
              {
                index: 0,
                role: "assistant",
                content: "Alternate-ID v2 live reply",
                thinking: null,
                tool_calls: [],
                created_at: null,
              },
            ],
            is_busy: false,
            queue: [],
          } satisfies SessionTranscriptResponse);
        }
        return jsonResponse({
          session_id: "antigravity:qual-alt-v1",
          turns: [
            {
              index: 0,
              role: "assistant",
              content: "Original v1 reply",
              thinking: null,
              tool_calls: [],
              created_at: null,
            },
          ],
          is_busy: false,
          queue: [],
        } satisfies SessionTranscriptResponse);
      },
    });

    try {
      await screen.findByText("Original v1 reply");

      // Local teardown runs; before /sessions even sees absence, Hub already has alternate-ID v2!
      stage = "v2-alt";
      h.setRoutes([v2AltSession]);
      fireEvent.click(screen.getByTestId("agent-settings-btn-qual-alt"));
      fireEvent.click(screen.getByTestId("open-decommission-modal-btn"));
      fireEvent.click(screen.getByTestId("decommission-teardown-btn"));
      fireEvent.click(screen.getByTestId("decommission-confirm-submit-btn"));

      // Alternate-ID replacement MUST clear persona from tornDownTargetsRef and recover hosted metadata!
      await screen.findByText("Alternate-ID v2 live reply");
      await screen.findByText("CLI version 3.1.0");
      expect(screen.getByTestId("session-hydration-status-badge")).toHaveAttribute(
        "data-hydration-status",
        "confirmed",
      );
    } finally {
      h.unmount();
    }
  });

  it("preserves live v2 replacement during ws-before-http local teardown when rapid same-ID v2 is already live before POST /decommission returns", async () => {
    let stage: "v1" | "v2" = "v1";
    let resolveDecommission!: (res: Response) => void;
    const decommissionPromise = new Promise<Response>((resolve) => {
      resolveDecommission = resolve;
    });

    const qualStopAgent = makeAgent("qual-stop", "Qual-stop");
    const v1Session = makeAcpSession("qual-stop", "acp-rapid-v1", "epoch-rapid-v1");
    const v2Session = makeAcpSession("qual-stop", "acp-rapid-v2", "epoch-rapid-v2");
    const v2Hosted: HostedSessionSummary = {
      session_id: "antigravity:qual-stop",
      persona: "qual-stop",
      project: "ferroloop",
      role: "assistant",
      vendor: "antigravity",
      node_id: "local",
      status: "running",
      restart_count: 0,
      updated_at_ms: 9000,
      hosted: true,
      hydration_dispatched: true,
      hydration_status: "confirmed",
    };

    const h = mountDecommissionHarness({
      initialSelectedAgentName: "qual-stop",
      initialAgents: [qualStopAgent],
      initialRoutes: [makeHubManagedRoute("qual-stop")],
      initialLiveness: [makeLiveness("qual-stop")],
      initialSessions: [v1Session],
      onSessions: () =>
        jsonResponse({ sessions: [stage === "v1" ? v1Session : v2Session] }),
      onHostedSessions: () =>
        jsonResponse({ sessions: stage === "v2" ? [v2Hosted] : [] }),
      onDecommission: () => decommissionPromise,
      onTranscript: () =>
        jsonResponse({
          session_id: "antigravity:qual-stop",
          resolved_session_id: "antigravity:qual-stop",
          acp_session_id: stage === "v1" ? "acp-rapid-v1" : "acp-rapid-v2",
          transcript_epoch: stage === "v1" ? "epoch-rapid-v1" : "epoch-rapid-v2",
          transcript_availability: "available",
          transcript_truncated: false,
          transcript_revision: 1,
          total_turns: 1,
          turns: [
            acpTurn(
              0,
              "assistant",
              stage === "v1" ? "Old rapid v1 turn" : "Rapid v2 live before HTTP returns",
              stage === "v1" ? "acp-rapid-t1" : "acp-rapid-t2",
            ),
          ],
          is_busy: false,
          is_working: false,
          queue: [],
        } satisfies SessionTranscriptResponse),
    });

    try {
      await screen.findByText("Old rapid v1 turn");

      // Start local teardown while holding HTTP response.
      fireEvent.click(screen.getByTestId("agent-settings-btn-qual-stop"));
      fireEvent.click(screen.getByTestId("open-decommission-modal-btn"));
      fireEvent.click(screen.getByTestId("decommission-teardown-btn"));
      fireEvent.click(screen.getByTestId("decommission-confirm-submit-btn"));

      // Rapid same-ID v2 replacement becomes live via WS before HTTP returns!
      stage = "v2";
      h.emitWs("sessions", "session.decommission", {
        session_id: "antigravity:qual-stop",
        persona: "qual-stop",
        mode: "teardown",
        status: "decommissioned",
      });

      // v2 MUST NOT be blocked by in-flight v1 reset (`isTranscriptResetPending`)!
      await screen.findByText("Rapid v2 live before HTTP returns");
      expect(screen.getByTestId("session-hydration-status-badge")).toHaveAttribute(
        "data-hydration-status",
        "confirmed",
      );

      // Now HTTP POST /decommission resolves: MUST NOT wipe or block live v2!
      await act(async () => {
        resolveDecommission(
          jsonResponse({
            session_id: "antigravity:qual-stop",
            persona: "qual-stop",
            mode: "teardown",
            status: "decommissioned",
            handshake_dispatched: false,
            unregistered: true,
            runtime_stopped: true,
          }),
        );
        await decommissionPromise;
      });

      await act(async () => {
        await new Promise((r) => setTimeout(r, 30));
      });

      expect(screen.getByText("Rapid v2 live before HTTP returns")).toBeInTheDocument();
      expect(screen.getByTestId("agent-row-qual-stop")).toBeInTheDocument();
      expect(screen.getByTestId("roster-acp-badge-qual-stop")).toBeInTheDocument();
      expect(screen.getByTestId("session-hydration-status-badge")).toHaveAttribute(
        "data-hydration-status",
        "confirmed",
      );
    } finally {
      h.unmount();
    }
  });

  it("derives persona when WS session.decommission omits persona, suppresses bare/qualified reads, and clears persona caches on confirmed_gone", async () => {
    let stopDecommissioned = false;
    const qualStopAgent = makeAgent("qual-stop", "Qual-stop");
    const qualAlphaAgent = makeAgent("qual-alpha", "Qual-alpha");
    const qualStopSession = makeAcpSession("qual-stop", "acp-stop-nop", "epoch-stop-nop");
    const qualAlphaSession = makeAcpSession("qual-alpha", "acp-alpha-nop", "epoch-alpha-nop");

    const h = mountDecommissionHarness({
      initialSelectedAgentName: "qual-stop",
      initialAgents: [qualStopAgent, qualAlphaAgent],
      initialRoutes: [makeHubManagedRoute("qual-stop"), makeHubManagedRoute("qual-alpha")],
      initialLiveness: [makeLiveness("qual-stop"), makeLiveness("qual-alpha")],
      initialSessions: [qualStopSession, qualAlphaSession],
      onSessions: () =>
        jsonResponse({
          sessions: stopDecommissioned ? [qualAlphaSession] : [qualStopSession, qualAlphaSession],
        }),
      onTranscript: (target) => {
        if (target === "antigravity:qual-stop" || target === "qual-stop") {
          if (stopDecommissioned) {
            return jsonResponse(
              { code: "transcript_unavailable", reason: "source_not_available" },
              503,
            );
          }
          return jsonResponse({
            session_id: "antigravity:qual-stop",
            resolved_session_id: "antigravity:qual-stop",
            acp_session_id: "acp-stop-nop",
            transcript_epoch: "epoch-stop-nop",
            transcript_availability: "available",
            transcript_truncated: false,
            transcript_revision: 1,
            total_turns: 1,
            turns: [acpTurn(0, "assistant", "Stop persona-omitted reply", "acp-nop-0")],
            is_busy: false,
            is_working: false,
            queue: [],
            context_usage: { used_tokens: 30_000, max_tokens: 1_000_000, source: "reported" },
          } satisfies SessionTranscriptResponse);
        }
        return jsonResponse({
          session_id: "antigravity:qual-alpha",
          resolved_session_id: "antigravity:qual-alpha",
          acp_session_id: "acp-alpha-nop",
          transcript_epoch: "epoch-alpha-nop",
          transcript_availability: "available",
          transcript_truncated: false,
          transcript_revision: 1,
          total_turns: 1,
          turns: [acpTurn(0, "assistant", "Alpha fallback live", "acp-a-nop-0")],
          is_busy: false,
          is_working: false,
          queue: [],
        } satisfies SessionTranscriptResponse);
      },
    });

    try {
      await screen.findByText("Stop persona-omitted reply");
      expect(screen.getByTestId("context-ring-qual-stop")).toHaveAttribute("data-percent", "3");

      // Emit WS session.decommission with ONLY session_id (persona omitted!).
      stopDecommissioned = true;
      h.setAgents([qualAlphaAgent]);
      h.setRoutes([makeHubManagedRoute("qual-alpha")]);
      h.setLiveness([makeLiveness("qual-alpha")]);
      const callsBefore = h.transcriptCalls.length;

      h.emitWs("sessions", "session.decommission", {
        session_id: "antigravity:qual-stop",
        mode: "teardown",
        status: "decommissioned",
      });

      await waitFor(() => {
        expect(screen.queryByTestId("agent-row-qual-stop")).toBeNull();
        expect(screen.queryByTestId("context-ring-qual-stop")).toBeNull();
        expect(screen.queryByText("Stop persona-omitted reply")).toBeNull();
      });
      await screen.findByText("Alpha fallback live");

      // Zero bare `qual-stop` or qualified `antigravity:qual-stop` 503 reads!
      const staleCalls = h.transcriptCalls
        .slice(callsBefore)
        .filter((t) => t === "qual-stop" || t === "antigravity:qual-stop");
      expect(staleCalls).toEqual([]);
    } finally {
      h.unmount();
    }
  });

  it("does not capture or wipe a live replacement when a delayed WS teardown arrives for an older mismatched session_id", async () => {
    const qualStopAgent = makeAgent("qual-stop", "Qual-stop");
    const v2Session = makeAcpSession("qual-stop", "acp-new-id-v2", "epoch-new-id-v2", {
      id: "antigravity:qual-stop-v2",
    });

    const h = mountDecommissionHarness({
      initialSelectedAgentName: "qual-stop",
      initialAgents: [qualStopAgent],
      initialRoutes: [v2Session],
      initialLiveness: [makeLiveness("qual-stop")],
      initialSessions: [v2Session],
      onTranscript: () =>
        jsonResponse({
          session_id: "antigravity:qual-stop-v2",
          resolved_session_id: "antigravity:qual-stop-v2",
          acp_session_id: "acp-new-id-v2",
          transcript_epoch: "epoch-new-id-v2",
          transcript_availability: "available",
          transcript_truncated: false,
          transcript_revision: 1,
          total_turns: 1,
          turns: [acpTurn(0, "assistant", "Live v2 alternate session reply", "acp-alt-v2-0")],
          is_busy: false,
          is_working: false,
          queue: [],
          context_usage: { used_tokens: 60_000, max_tokens: 1_000_000, source: "reported" },
        } satisfies SessionTranscriptResponse),
    });

    try {
      await screen.findByText("Live v2 alternate session reply");
      expect(screen.getByTestId("context-ring-qual-stop")).toHaveAttribute("data-percent", "6");

      // Delayed WS teardown arrives for OLD session_id `antigravity:qual-stop-v1` while
      // `antigravity:qual-stop-v2` is already live and selected for `qual-stop`!
      const sessionsBefore = h.getSessionsCallCount();
      h.emitWs("sessions", "session.decommission", {
        session_id: "antigravity:qual-stop-v1",
        persona: "qual-stop",
        mode: "teardown",
        status: "decommissioned",
      });

      await waitFor(() => expect(h.getSessionsCallCount()).toBeGreaterThan(sessionsBefore));
      await act(async () => {
        await new Promise((r) => setTimeout(r, 30));
      });

      // Live v2 turns and context usage MUST remain completely intact!
      expect(screen.getByText("Live v2 alternate session reply")).toBeInTheDocument();
      expect(screen.getByTestId("context-ring-qual-stop")).toHaveAttribute("data-percent", "6");
    } finally {
      h.unmount();
    }
  });

  it("fences pre-event loadAllInitialState so it cannot overwrite sessions or trigger 503s after WS teardown", async () => {
    let stopDecommissioned = false;
    let releaseInitialSessions!: (res: Response) => void;
    let initialSessionsHeld = false;
    let releaseInitialAgents!: (res: Response) => void;
    let initialAgentsHeld = false;

    const qualStopAgent = makeAgent("qual-stop", "Qual-stop");
    const qualAlphaAgent = makeAgent("qual-alpha", "Qual-alpha");
    const qualStopSession = makeAcpSession("qual-stop", "acp-stop-init", "epoch-stop-init");
    const qualAlphaSession = makeAcpSession("qual-alpha", "acp-alpha-init", "epoch-alpha-init");

    const h = mountDecommissionHarness({
      initialSelectedAgentName: "qual-stop",
      initialAgents: [qualStopAgent, qualAlphaAgent],
      initialRoutes: [makeHubManagedRoute("qual-stop"), makeHubManagedRoute("qual-alpha")],
      initialLiveness: [makeLiveness("qual-stop"), makeLiveness("qual-alpha")],
      initialSessions: [qualStopSession, qualAlphaSession],
      onSessions: (callIndex) => {
        if (callIndex === 1) {
          initialSessionsHeld = true;
          return new Promise<Response>((resolve) => {
            releaseInitialSessions = resolve;
          });
        }
        return jsonResponse({
          sessions: stopDecommissioned ? [qualAlphaSession] : [qualStopSession, qualAlphaSession],
        });
      },
      onAgents: (callIndex) => {
        if (callIndex === 1) {
          initialAgentsHeld = true;
          return new Promise<Response>((resolve) => {
            releaseInitialAgents = resolve;
          });
        }
        return jsonResponse({
          agents: stopDecommissioned ? [qualAlphaAgent] : [qualStopAgent, qualAlphaAgent],
          areas: [],
          routes: stopDecommissioned
            ? [makeHubManagedRoute("qual-alpha")]
            : [makeHubManagedRoute("qual-stop"), makeHubManagedRoute("qual-alpha")],
        });
      },
      onTranscript: (target) => {
        if (target === "antigravity:qual-stop" || target === "qual-stop") {
          return jsonResponse(
            { code: "transcript_unavailable", reason: "source_not_available" },
            503,
          );
        }
        return jsonResponse({
          session_id: "antigravity:qual-alpha",
          resolved_session_id: "antigravity:qual-alpha",
          acp_session_id: "acp-alpha-init",
          transcript_epoch: "epoch-alpha-init",
          transcript_availability: "available",
          transcript_truncated: false,
          transcript_revision: 1,
          total_turns: 1,
          turns: [acpTurn(0, "assistant", "Alpha post-init live", "acp-alpha-init-0")],
          is_busy: false,
          is_working: false,
          queue: [],
        } satisfies SessionTranscriptResponse);
      },
    });

    try {
      await waitFor(() => {
        expect(initialSessionsHeld).toBe(true);
        expect(initialAgentsHeld).toBe(true);
      });

      // WS session.decommission arrives and reconciles BEFORE loadAllInitialState finishes!
      stopDecommissioned = true;
      h.setLiveness([makeLiveness("qual-alpha")]);
      const callsBefore = h.transcriptCalls.length;
      h.emitWs("sessions", "session.decommission", {
        session_id: "antigravity:qual-stop",
        persona: "qual-stop",
        mode: "teardown",
        status: "decommissioned",
      });

      await screen.findByText("Alpha post-init live");
      expect(screen.queryByTestId("agent-row-qual-stop")).toBeNull();

      // Now release the stale pre-event loadAllInitialState responses carrying qual-stop!
      await act(async () => {
        releaseInitialSessions(jsonResponse({ sessions: [qualStopSession, qualAlphaSession] }));
        releaseInitialAgents(
          jsonResponse({
            agents: [qualStopAgent, qualAlphaAgent],
            areas: [],
            routes: [makeHubManagedRoute("qual-stop"), makeHubManagedRoute("qual-alpha")],
          }),
        );
      });
      await act(async () => {
        await new Promise((r) => setTimeout(r, 30));
      });

      expect(screen.queryByTestId("agent-row-qual-stop")).toBeNull();
      const staleCalls = h.transcriptCalls
        .slice(callsBefore)
        .filter((t) => t === "qual-stop" || t === "antigravity:qual-stop");
      expect(staleCalls).toEqual([]);
    } finally {
      h.unmount();
    }
  });

  it("does not wipe live v2 hostedVersionRecords on a delayed duplicate WS session.decommission", async () => {
    let failHosted = false;
    const qualStopAgent = makeAgent("qual-stop", "Qual-stop");
    const v2Session = makeAcpSession("qual-stop", "acp-v2-ver", "epoch-v2-ver");
    const v2Hosted: HostedSessionSummary = {
      session_id: "antigravity:qual-stop",
      persona: "qual-stop",
      project: "ferroloop",
      role: "assistant",
      vendor: "antigravity",
      node_id: "local",
      status: "running",
      restart_count: 0,
      updated_at_ms: 8000,
      hosted: true,
      hydration_dispatched: true,
      hydration_status: "confirmed",
      vendor_versions: {
        cli: "2.4.0",
        daemon_expected: false,
        daemon: null,
        changes: [],
      },
    };

    const h = mountDecommissionHarness({
      initialSelectedAgentName: "qual-stop",
      initialAgents: [qualStopAgent],
      initialRoutes: [makeHubManagedRoute("qual-stop")],
      initialLiveness: [makeLiveness("qual-stop")],
      initialSessions: [v2Session],
      initialHostedSessions: [v2Hosted],
      onHostedSessions: () => {
        if (failHosted) {
          return jsonResponse({ error: "transient hosted error" }, 500);
        }
        return jsonResponse({ sessions: [v2Hosted] });
      },
      onTranscript: () =>
        jsonResponse({
          session_id: "antigravity:qual-stop",
          resolved_session_id: "antigravity:qual-stop",
          acp_session_id: "acp-v2-ver",
          transcript_epoch: "epoch-v2-ver",
          transcript_availability: "available",
          transcript_truncated: false,
          transcript_revision: 1,
          total_turns: 1,
          turns: [acpTurn(0, "assistant", "Live v2 versioned turn", "acp-v2-ver-0")],
          is_busy: false,
          is_working: false,
          queue: [],
        } satisfies SessionTranscriptResponse),
    });

    try {
      await screen.findByText("Live v2 versioned turn");
      await screen.findByText("CLI version 2.4.0");

      // Even when /hosted-sessions transiently fails after a delayed duplicate WS teardown,
      // live v2 hostedVersionRecords MUST NOT be eagerly wiped!
      failHosted = true;
      const sessionsBefore = h.getSessionsCallCount();
      h.emitWs("sessions", "session.decommission", {
        session_id: "antigravity:qual-stop",
        persona: "qual-stop",
        mode: "teardown",
        status: "decommissioned",
      });

      expect(screen.getByText("CLI version 2.4.0")).toBeInTheDocument();
      await waitFor(() => expect(h.getSessionsCallCount()).toBeGreaterThan(sessionsBefore));
      await act(async () => {
        await new Promise((r) => setTimeout(r, 20));
      });
      expect(screen.getByText("CLI version 2.4.0")).toBeInTheDocument();
      expect(screen.getByText("Live v2 versioned turn")).toBeInTheDocument();
    } finally {
      h.unmount();
    }
  });

  it("renders empty state without ghost retired agent header or stuck Loading history when sole remaining agent retires", async () => {
    let stage: "both" | "alice-only" | "none" = "both";
    const qualStopAgent = makeAgent("qual-stop", "Qual-stop");
    const aliceAgent = makeAgent("alice", "Alice");
    const qualStopSession = makeAcpSession("qual-stop", "acp-stop-e", "epoch-stop-e");
    const aliceSession = makeAcpSession("alice", "acp-alice-e", "epoch-alice-e");

    const h = mountDecommissionHarness({
      initialSelectedAgentName: "qual-stop",
      initialAgents: [qualStopAgent, aliceAgent],
      initialRoutes: [makeHubManagedRoute("qual-stop"), makeHubManagedRoute("alice")],
      initialLiveness: [makeLiveness("qual-stop"), makeLiveness("alice")],
      initialSessions: [qualStopSession, aliceSession],
      onSessions: () =>
        jsonResponse({
          sessions:
            stage === "both"
              ? [qualStopSession, aliceSession]
              : stage === "alice-only"
                ? [aliceSession]
                : [],
        }),
      onTranscript: (target) => {
        if ((target === "antigravity:qual-stop" || target === "qual-stop") && stage === "both") {
          return jsonResponse({
            session_id: "antigravity:qual-stop",
            resolved_session_id: "antigravity:qual-stop",
            acp_session_id: "acp-stop-e",
            transcript_epoch: "epoch-stop-e",
            transcript_availability: "available",
            transcript_truncated: false,
            transcript_revision: 1,
            total_turns: 1,
            turns: [acpTurn(0, "assistant", "Qual-stop live", "acp-stop-e-0")],
            is_busy: false,
            is_working: false,
            queue: [],
          } satisfies SessionTranscriptResponse);
        }
        if ((target === "antigravity:alice" || target === "alice") && stage !== "none") {
          return jsonResponse({
            session_id: "antigravity:alice",
            resolved_session_id: "antigravity:alice",
            acp_session_id: "acp-alice-e",
            transcript_epoch: "epoch-alice-e",
            transcript_availability: "available",
            transcript_truncated: false,
            transcript_revision: 1,
            total_turns: 1,
            turns: [acpTurn(0, "assistant", "Alice fallback turn", "acp-alice-e-0")],
            is_busy: false,
            is_working: false,
            queue: [],
          } satisfies SessionTranscriptResponse);
        }
        return jsonResponse(
          { code: "transcript_unavailable", reason: "source_not_available" },
          503,
        );
      },
    });

    try {
      await screen.findByText("Qual-stop live");

      // 1. Retire Qual-stop -> Alice becomes fallback while selectedAgentName stays "qual-stop".
      stage = "alice-only";
      h.setAgents([aliceAgent]);
      h.setRoutes([makeHubManagedRoute("alice")]);
      h.setLiveness([makeLiveness("alice")]);
      h.emitWs("sessions", "session.decommission", {
        session_id: "antigravity:qual-stop",
        persona: "qual-stop",
        mode: "teardown",
        status: "decommissioned",
      });

      await screen.findByText("Alice fallback turn");
      expect(screen.getByTitle("Active Agent Name")).toHaveTextContent("Alice");

      // 2. Now retire sole remaining Alice -> agents becomes []!
      stage = "none";
      h.setAgents([]);
      h.setRoutes([]);
      h.setLiveness([]);
      h.emitWs("sessions", "session.decommission", {
        session_id: "antigravity:alice",
        persona: "alice",
        mode: "teardown",
        status: "decommissioned",
      });

      await waitFor(() => {
        expect(screen.queryByTestId("agent-row-alice")).toBeNull();
        expect(screen.getByTestId("tier-agent-name")).toHaveTextContent("No Agent Selected");
        expect(screen.queryByTestId("chat-loading-state")).toBeNull();
        expect(screen.getByTestId("chat-empty-state")).toBeInTheDocument();
      });
      expect(screen.queryByText("Qual-stop")).toBeNull();
      expect(screen.queryByText("Loading history…")).toBeNull();
    } finally {
      h.unmount();
    }
  });

  it("does not wipe live ACP seen cursors or identities when discarding a prior Native PTY same-ID incarnation", async () => {
    let stage: "native" | "acp-1" | "acp-2" = "native";
    let resolveDecommission!: (res: Response) => void;
    const decommissionPromise = new Promise<Response>((resolve) => {
      resolveDecommission = resolve;
    });

    const qualStopAgent = makeAgent("qual-stop", "Qual-stop");
    const qualAlphaAgent = makeAgent("qual-alpha", "Qual-alpha");
    const nativeStopSession: DiscoveredSessionSummary = {
      id: "antigravity:qual-stop",
      source: "route",
      adapter: "antigravity",
      persona: "qual-stop",
      status: "active",
      session_protocol: "native",
    };
    const acpStopSession = (updatedAt: string) =>
      makeAcpSession("qual-stop", "acp-upgraded-v2", "epoch-upgraded-v2", {
        updated_at: updatedAt,
      });
    const qualAlphaSession = makeAcpSession("qual-alpha", "acp-alpha-n2a", "epoch-alpha-n2a");

    const h = mountDecommissionHarness({
      initialSelectedAgentName: "qual-stop",
      initialAgents: [qualStopAgent, qualAlphaAgent],
      initialRoutes: [makeHubManagedRoute("qual-stop"), makeHubManagedRoute("qual-alpha")],
      initialLiveness: [makeLiveness("qual-stop"), makeLiveness("qual-alpha")],
      initialSessions: [nativeStopSession, qualAlphaSession],
      onSessions: () =>
        jsonResponse({
          sessions: [
            stage === "native"
              ? nativeStopSession
              : acpStopSession(stage === "acp-1" ? "t-acp-1" : "t-acp-2"),
            qualAlphaSession,
          ],
        }),
      onDecommission: () => decommissionPromise,
      onTranscript: (target) => {
        if (target === "antigravity:qual-alpha" || target === "qual-alpha") {
          return jsonResponse({
            session_id: "antigravity:qual-alpha",
            resolved_session_id: "antigravity:qual-alpha",
            acp_session_id: "acp-alpha-n2a",
            transcript_epoch: "epoch-alpha-n2a",
            transcript_availability: "available",
            transcript_truncated: false,
            transcript_revision: 1,
            total_turns: 1,
            turns: [acpTurn(0, "assistant", "Alpha view", "acp-alpha-n2a-0")],
            is_busy: false,
            is_working: false,
            queue: [],
          } satisfies SessionTranscriptResponse);
        }
        if (stage === "native") {
          return jsonResponse({
            session_id: "antigravity:qual-stop",
            turns: [
              {
                index: 0,
                role: "assistant",
                content: "Native prior turn",
                thinking: null,
                tool_calls: [],
                created_at: null,
              },
            ],
            is_busy: false,
            queue: [],
          } satisfies SessionTranscriptResponse);
        }
        const turns =
          stage === "acp-1"
            ? [acpTurn(0, "assistant", "ACP v2 seen turn", "acp-upg-0")]
            : [
                acpTurn(0, "assistant", "ACP v2 seen turn", "acp-upg-0"),
                acpTurn(1, "assistant", "ACP v2 new unread turn", "acp-upg-1"),
              ];
        return jsonResponse({
          session_id: "antigravity:qual-stop",
          resolved_session_id: "antigravity:qual-stop",
          acp_session_id: "acp-upgraded-v2",
          transcript_epoch: "epoch-upgraded-v2",
          transcript_availability: "available",
          transcript_truncated: false,
          transcript_revision: turns.length,
          total_turns: turns.length,
          turns,
          is_busy: false,
          is_working: false,
          queue: [],
        } satisfies SessionTranscriptResponse);
      },
    });

    try {
      await screen.findByText("Native prior turn");

      // Start local teardown of Native PTY qual-stop (held in flight).
      fireEvent.click(screen.getByTestId("agent-settings-btn-qual-stop"));
      fireEvent.click(screen.getByTestId("open-decommission-modal-btn"));
      fireEvent.click(screen.getByTestId("decommission-teardown-btn"));
      fireEvent.click(screen.getByTestId("decommission-confirm-submit-btn"));

      // Same-ID ACP replacement becomes live and is viewed (recording ACP seen cursor for acp-upg-0).
      stage = "acp-1";
      h.refresh();
      await screen.findByText("ACP v2 seen turn");

      // Switch to qual-alpha so qual-stop is now in background with acp-upg-0 marked seen.
      fireEvent.click(screen.getByTestId("agent-row-qual-alpha"));
      await screen.findByText("Alpha view");
      expect(screen.queryByTestId("unread-badge-qual-stop")).toBeNull();

      // Now the delayed Native v1 POST /decommission resolves -> calls discardTranscriptTarget(nativeV1, true)!
      await act(async () => {
        resolveDecommission(
          jsonResponse({
            session_id: "antigravity:qual-stop",
            persona: "qual-stop",
            mode: "teardown",
            status: "decommissioned",
            handshake_dispatched: false,
            unregistered: true,
            runtime_stopped: true,
          }),
        );
        await decommissionPromise;
      });

      // Refresh with same acp-upg-0 turn -> MUST stay 0 unread (ACP seen cursor NOT wiped!).
      h.refresh();
      await act(async () => {
        await new Promise((r) => setTimeout(r, 30));
      });
      expect(screen.queryByTestId("unread-badge-qual-stop")).toBeNull();

      // Add a single new turn acp-upg-1 -> unread MUST be 1 (NOT 2!).
      stage = "acp-2";
      h.refresh();
      await waitFor(() => {
        expect(screen.getByTestId("unread-badge-qual-stop")).toHaveTextContent("1");
      });
    } finally {
      h.unmount();
    }
  });

  it("default-mount (initialSelectedAgentName=undefined) sole non-ferris agent retirement renders empty state with no ghost Ferris and zero 503/404 polling", async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    let stopDecommissioned = false;
    const qualStopAgent = makeAgent("qual-stop", "Qual-stop");
    const qualStopSession = makeAcpSession("qual-stop", "acp-default-1", "epoch-default-1");

    const h = mountDecommissionHarness({
      initialSelectedAgentName: undefined,
      initialAgents: [qualStopAgent],
      initialRoutes: [makeHubManagedRoute("qual-stop")],
      initialLiveness: [makeLiveness("qual-stop")],
      initialSessions: [qualStopSession],
      onTranscript: (target) => {
        if (target === "antigravity:qual-stop" && !stopDecommissioned) {
          return jsonResponse({
            session_id: "antigravity:qual-stop",
            resolved_session_id: "antigravity:qual-stop",
            acp_session_id: "acp-default-1",
            transcript_epoch: "epoch-default-1",
            transcript_availability: "available",
            transcript_truncated: false,
            transcript_revision: 1,
            total_turns: 1,
            turns: [acpTurn(0, "assistant", "Sole default-mount turn", "acp-def-0")],
            is_busy: false,
            is_working: false,
            queue: [],
          } satisfies SessionTranscriptResponse);
        }
        return jsonResponse(
          { code: "transcript_unavailable", reason: "source_not_available" },
          503,
        );
      },
    });

    try {
      await screen.findByText("Sole default-mount turn");
      expect(screen.getByTitle("Active Agent Name")).toHaveTextContent("Qual-stop");

      stopDecommissioned = true;
      h.setAgents([]);
      h.setRoutes([]);
      h.setLiveness([]);
      h.setSessions([]);
      const callsBefore = h.transcriptCalls.length;

      h.emitWs("sessions", "session.decommission", {
        session_id: "antigravity:qual-stop",
        persona: "qual-stop",
        mode: "teardown",
        status: "decommissioned",
      });

      await waitFor(() => {
        expect(screen.queryByTestId("agent-row-qual-stop")).toBeNull();
        expect(screen.getByTestId("tier-agent-name")).toHaveTextContent("No Agent Selected");
        expect(screen.queryByTestId("chat-loading-state")).toBeNull();
        expect(screen.getByTestId("chat-empty-state")).toBeInTheDocument();
      });
      expect(screen.queryByText("Ferris")).toBeNull();
      expect(screen.queryByText("Loading history…")).toBeNull();

      // Advance across multiple poll intervals (11s): ZERO /sessions/ferris/transcript or qual-stop 503 polling!
      await act(async () => {
        await vi.advanceTimersByTimeAsync(11_000);
      });
      const postCalls = h.transcriptCalls.slice(callsBefore);
      expect(postCalls).toEqual([]);
    } finally {
      h.unmount();
    }
  });

  it("default-mount (initialSelectedAgentName=undefined) sole non-ferris agent does not synthesize ghost Ferris or poll ferris/transcript when /agents returns [] while /sessions is pending or fails with 500", async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    let sessionsMode: "live" | "hold" | "fail-500" | "gone" = "live";
    let releaseHeldSessions: ((res: Response) => void) | null = null;
    const qualStopAgent = makeAgent("qual-stop", "Qual-stop");
    const qualStopSession = makeAcpSession("qual-stop", "acp-pending-1", "epoch-pending-1");

    const h = mountDecommissionHarness({
      initialSelectedAgentName: undefined,
      initialAgents: [qualStopAgent],
      initialRoutes: [makeHubManagedRoute("qual-stop")],
      initialLiveness: [makeLiveness("qual-stop")],
      initialSessions: [qualStopSession],
      onSessions: () => {
        if (sessionsMode === "hold") {
          sessionsMode = "fail-500";
          return new Promise<Response>((resolve) => {
            releaseHeldSessions = resolve;
          });
        }
        if (sessionsMode === "fail-500") {
          return jsonResponse({ error: "transient sessions 500" }, 500);
        }
        return jsonResponse({
          sessions: sessionsMode === "live" ? [qualStopSession] : [],
        });
      },
      onTranscript: (target) => {
        if (target === qualStopSession.id && sessionsMode === "live") {
          return jsonResponse({
            session_id: qualStopSession.id,
            resolved_session_id: qualStopSession.id,
            acp_session_id: "acp-pending-1",
            transcript_epoch: "epoch-pending-1",
            transcript_availability: "available",
            transcript_truncated: false,
            transcript_revision: 1,
            total_turns: 1,
            turns: [acpTurn(0, "assistant", "Sole pending-guard turn", "acp-pend-0")],
            is_busy: false,
            is_working: false,
            queue: [],
          } satisfies SessionTranscriptResponse);
        }
        return jsonResponse(
          { code: "transcript_unavailable", reason: "source_not_available" },
          503,
        );
      },
    });

    try {
      await screen.findByText("Sole pending-guard turn");
      expect(screen.getByTitle("Active Agent Name")).toHaveTextContent("Qual-stop");

      // Phase 1: WS session.decommission fires; /api/v1/agents immediately returns []
      // while post-event /api/v1/sessions is STILL held in flight (store.pending non-empty, store.retired empty).
      sessionsMode = "hold";
      h.setAgents([]);
      h.setRoutes([]);
      h.setLiveness([]);
      const callsBefore = h.transcriptCalls.length;
      const agentsCallsBefore = h.getAgentsCallCount();

      h.emitWs("sessions", "session.decommission", {
        session_id: qualStopSession.id,
        persona: "qual-stop",
        mode: "teardown",
        status: "decommissioned",
      });

      await waitFor(() => {
        expect(h.getAgentsCallCount()).toBeGreaterThan(agentsCallsBefore);
        expect(releaseHeldSessions).not.toBeNull();
        expect(screen.getByTestId("tier-agent-name")).toHaveTextContent("No Agent Selected");
      });
      await act(async () => {
        await vi.advanceTimersByTimeAsync(50);
      });

      // Must NOT synthesize ghost Ferris, must NOT call GET /api/v1/sessions/ferris/transcript,
      // and must NOT stick on Loading history…
      expect(screen.queryByText("Ferris")).toBeNull();
      expect(screen.getByTestId("tier-agent-name")).toHaveTextContent("No Agent Selected");
      expect(screen.queryByTestId("chat-loading-state")).toBeNull();
      expect(screen.queryByText("Loading history…")).toBeNull();
      expect(h.transcriptCalls.slice(callsBefore)).toEqual([]);

      // Phase 2: Held /api/v1/sessions rejects with HTTP 500 and subsequent polls also transiently 500.
      const sessionsCallsBefore500 = h.getSessionsCallCount();
      await act(async () => {
        releaseHeldSessions!(jsonResponse({ error: "transient sessions 500" }, 500));
      });
      await act(async () => {
        await vi.advanceTimersByTimeAsync(11_000);
      });
      expect(h.getSessionsCallCount()).toBeGreaterThan(sessionsCallsBefore500);
      expect(screen.queryByText("Ferris")).toBeNull();
      expect(screen.getByTestId("tier-agent-name")).toHaveTextContent("No Agent Selected");
      expect(screen.queryByTestId("chat-loading-state")).toBeNull();
      expect(screen.queryByText("Loading history…")).toBeNull();
      expect(h.transcriptCalls.slice(callsBefore)).toEqual([]);

      // Phase 3: Post-event /api/v1/sessions recovers and resolves [] -> settles cleanly on No Agent Selected.
      sessionsMode = "gone";
      const sessionsCallsBeforeRecovery = h.getSessionsCallCount();
      await act(async () => {
        await vi.advanceTimersByTimeAsync(8_000);
      });
      await waitFor(() => {
        expect(h.getSessionsCallCount()).toBeGreaterThan(sessionsCallsBeforeRecovery);
        expect(screen.queryByTestId("agent-row-qual-stop")).toBeNull();
        expect(screen.getByTestId("tier-agent-name")).toHaveTextContent("No Agent Selected");
        expect(screen.getByTestId("chat-empty-state")).toBeInTheDocument();
      });
      expect(screen.queryByText("Ferris")).toBeNull();
      expect(screen.queryByTestId("chat-loading-state")).toBeNull();
      expect(screen.queryByText("Loading history…")).toBeNull();
      expect(h.transcriptCalls.slice(callsBefore)).toEqual([]);
    } finally {
      h.unmount();
    }
  });

  it("does not wipe live ACP seen cursors or identities when discarding a protocol-less (null/null/null) Native PTY same-ID incarnation", async () => {
    let stage: "native" | "acp-1" | "acp-2" = "native";
    let resolveDecommission!: (res: Response) => void;
    const decommissionPromise = new Promise<Response>((resolve) => {
      resolveDecommission = resolve;
    });

    const qualStopAgent = makeAgent("qual-stop", "Qual-stop");
    const qualAlphaAgent = makeAgent("qual-alpha", "Qual-alpha");
    // Omitted session_protocol (null/null/null), matching hub_managed route / older native discovery rows.
    const omittedProtocolNativeSession: DiscoveredSessionSummary = {
      id: "antigravity:qual-stop",
      source: "route",
      adapter: "antigravity",
      persona: "qual-stop",
      status: "active",
    };
    const acpStopSession = (updatedAt: string) =>
      makeAcpSession("qual-stop", "acp-null-upg-v2", "epoch-null-upg-v2", {
        updated_at: updatedAt,
      });
    const qualAlphaSession = makeAcpSession("qual-alpha", "acp-alpha-null", "epoch-alpha-null");

    const h = mountDecommissionHarness({
      initialSelectedAgentName: "qual-stop",
      initialAgents: [qualStopAgent, qualAlphaAgent],
      initialRoutes: [makeHubManagedRoute("qual-stop"), makeHubManagedRoute("qual-alpha")],
      initialLiveness: [makeLiveness("qual-stop"), makeLiveness("qual-alpha")],
      initialSessions: [omittedProtocolNativeSession, qualAlphaSession],
      onSessions: () =>
        jsonResponse({
          sessions: [
            stage === "native"
              ? omittedProtocolNativeSession
              : acpStopSession(stage === "acp-1" ? "t-acp-1" : "t-acp-2"),
            qualAlphaSession,
          ],
        }),
      onDecommission: () => decommissionPromise,
      onTranscript: (target) => {
        if (target === "antigravity:qual-alpha" || target === "qual-alpha") {
          return jsonResponse({
            session_id: "antigravity:qual-alpha",
            resolved_session_id: "antigravity:qual-alpha",
            acp_session_id: "acp-alpha-null",
            transcript_epoch: "epoch-alpha-null",
            transcript_availability: "available",
            transcript_truncated: false,
            transcript_revision: 1,
            total_turns: 1,
            turns: [acpTurn(0, "assistant", "Alpha view null", "acp-alpha-null-0")],
            is_busy: false,
            is_working: false,
            queue: [],
          } satisfies SessionTranscriptResponse);
        }
        if (stage === "native") {
          return jsonResponse({
            session_id: "antigravity:qual-stop",
            turns: [
              {
                index: 0,
                role: "assistant",
                content: "Omitted-protocol native turn",
                thinking: null,
                tool_calls: [],
                created_at: null,
              },
            ],
            is_busy: false,
            queue: [],
          } satisfies SessionTranscriptResponse);
        }
        const turns =
          stage === "acp-1"
            ? [acpTurn(0, "assistant", "ACP v2 seen after null-proto", "acp-null-upg-0")]
            : [
                acpTurn(0, "assistant", "ACP v2 seen after null-proto", "acp-null-upg-0"),
                acpTurn(1, "assistant", "ACP v2 single new unread", "acp-null-upg-1"),
              ];
        return jsonResponse({
          session_id: "antigravity:qual-stop",
          resolved_session_id: "antigravity:qual-stop",
          acp_session_id: "acp-null-upg-v2",
          transcript_epoch: "epoch-null-upg-v2",
          transcript_availability: "available",
          transcript_truncated: false,
          transcript_revision: turns.length,
          total_turns: turns.length,
          turns,
          is_busy: false,
          is_working: false,
          queue: [],
        } satisfies SessionTranscriptResponse);
      },
    });

    try {
      await screen.findByText("Omitted-protocol native turn");

      // Start local teardown of protocol-less Native qual-stop (held in flight).
      fireEvent.click(screen.getByTestId("agent-settings-btn-qual-stop"));
      fireEvent.click(screen.getByTestId("open-decommission-modal-btn"));
      fireEvent.click(screen.getByTestId("decommission-teardown-btn"));
      fireEvent.click(screen.getByTestId("decommission-confirm-submit-btn"));

      // Same-ID ACP replacement becomes live and is viewed (recording ACP seen cursor).
      stage = "acp-1";
      h.refresh();
      await screen.findByText("ACP v2 seen after null-proto");

      // Switch to qual-alpha so qual-stop is in background with acp-null-upg-0 seen.
      fireEvent.click(screen.getByTestId("agent-row-qual-alpha"));
      await screen.findByText("Alpha view null");
      expect(screen.queryByTestId("unread-badge-qual-stop")).toBeNull();

      // Resolve delayed protocol-less POST /decommission -> MUST NOT wipe ACP v2 cursor!
      await act(async () => {
        resolveDecommission(
          jsonResponse({
            session_id: "antigravity:qual-stop",
            persona: "qual-stop",
            mode: "teardown",
            status: "decommissioned",
            handshake_dispatched: false,
            unregistered: true,
            runtime_stopped: true,
          }),
        );
        await decommissionPromise;
      });

      h.refresh();
      await act(async () => {
        await new Promise((r) => setTimeout(r, 30));
      });
      expect(screen.queryByTestId("unread-badge-qual-stop")).toBeNull();

      stage = "acp-2";
      h.refresh();
      await waitFor(() => {
        expect(screen.getByTestId("unread-badge-qual-stop")).toHaveTextContent("1");
      });
    } finally {
      h.unmount();
    }
  });

  it("refreshQueueAfterMutation failure during pending WS teardown does not trigger a 503 transcript read or overwrite retained turns", async () => {
    let holdSessions = false;
    let releaseSessions: ((res: Response) => void) | null = null;
    let releaseQueue: ((res: Response) => void) | null = null;
    let stopDecommissioned = false;

    const qualStopAgent = makeAgent("qual-stop", "Qual-stop");
    const qualStopSession = makeAcpSession("qual-stop", "acp-q-1", "epoch-q-1", {
      is_busy: true,
      is_working: true,
    });
    const stopQueuedPrompt: QueuedOperatorPrompt = {
      ...ALPHA_QUEUED_PROMPT,
      id: "q-stop-1",
      session_id: "antigravity:qual-stop",
      persona: "qual-stop",
      prompt: "Queued stop prompt",
    };

    const h = mountDecommissionHarness({
      initialSelectedAgentName: "qual-stop",
      initialAgents: [qualStopAgent],
      initialRoutes: [makeHubManagedRoute("qual-stop")],
      initialLiveness: [makeLiveness("qual-stop")],
      initialSessions: [qualStopSession],
      onSessions: () => {
        if (holdSessions) {
          return new Promise<Response>((resolve) => {
            releaseSessions = resolve;
          });
        }
        return jsonResponse({ sessions: stopDecommissioned ? [] : [qualStopSession] });
      },
      onQueue: () =>
        new Promise<Response>((resolve) => {
          releaseQueue = resolve;
        }),
      onTranscript: () => {
        if (stopDecommissioned) {
          return jsonResponse(
            { code: "transcript_unavailable", reason: "source_not_available" },
            503,
          );
        }
        return jsonResponse({
          session_id: "antigravity:qual-stop",
          resolved_session_id: "antigravity:qual-stop",
          acp_session_id: "acp-q-1",
          transcript_epoch: "epoch-q-1",
          transcript_availability: "available",
          transcript_truncated: false,
          transcript_revision: 1,
          total_turns: 1,
          turns: [acpTurn(0, "assistant", "Retained during queue failure", "acp-q-turn-0")],
          is_busy: true,
          is_working: true,
          queue: [stopQueuedPrompt],
        } satisfies SessionTranscriptResponse);
      },
    });

    try {
      await screen.findByText("Retained during queue failure");
      expect(screen.getByTestId("queued-cancel-q-stop-1")).toBeInTheDocument();

      // Cancel queued prompt -> launches getSessionQueue (held in flight).
      fireEvent.click(screen.getByTestId("queued-cancel-q-stop-1"));
      await waitFor(() => expect(releaseQueue).not.toBeNull());

      // WS session.decommission arrives while /sessions is held in flight -> target is pending.
      stopDecommissioned = true;
      holdSessions = true;
      const callsBefore = h.transcriptCalls.length;
      h.emitWs("sessions", "session.decommission", {
        session_id: "antigravity:qual-stop",
        persona: "qual-stop",
        mode: "teardown",
        status: "decommissioned",
      });
      await waitFor(() => expect(releaseSessions).not.toBeNull());

      // Now fail getSessionQueue (503) -> refreshQueueAfterMutation MUST NOT fire a 503 readSelectedTranscript!
      await act(async () => {
        releaseQueue!(jsonResponse({ error: "session gone" }, 503));
      });
      await act(async () => {
        await new Promise((r) => setTimeout(r, 30));
      });

      expect(h.transcriptCalls.slice(callsBefore)).toEqual([]);
      expect(screen.getByText("Retained during queue failure")).toBeInTheDocument();
      expect(screen.queryByTestId("chat-history-unavailable")).toBeNull();

      // Release held /sessions cleanly before unmount.
      await act(async () => {
        releaseSessions!(jsonResponse({ sessions: [] }));
      });
    } finally {
      h.unmount();
    }
  });

  it("preserves switched-to agent's in-flight /sessions refresh and still refreshes roster when local teardown resolves after switching away", async () => {
    let resolveDecommission!: (res: Response) => void;
    const decommissionPromise = new Promise<Response>((resolve) => {
      resolveDecommission = resolve;
    });
    let holdNextSessions = false;
    let releaseAlphaSessions: ((res: Response) => void) | null = null;
    let alphaUpdated = false;

    const qualStopAgent = makeAgent("qual-stop", "Qual-stop");
    const qualAlphaAgent = makeAgent("qual-alpha", "Qual-alpha");
    const qualStopSession = makeAcpSession("qual-stop", "acp-sw-stop-1", "epoch-sw-stop-1");
    const qualAlphaSessionV1 = makeAcpSession("qual-alpha", "acp-sw-alpha-1", "epoch-sw-alpha-1");
    const qualAlphaSessionV2 = makeAcpSession("qual-alpha", "acp-sw-alpha-1", "epoch-sw-alpha-2");

    const h = mountDecommissionHarness({
      initialSelectedAgentName: "qual-stop",
      initialAgents: [qualStopAgent, qualAlphaAgent],
      initialRoutes: [makeHubManagedRoute("qual-stop"), makeHubManagedRoute("qual-alpha")],
      initialLiveness: [makeLiveness("qual-stop"), makeLiveness("qual-alpha")],
      initialSessions: [qualStopSession, qualAlphaSessionV1],
      onSessions: () => {
        if (holdNextSessions) {
          holdNextSessions = false;
          return new Promise<Response>((resolve) => {
            releaseAlphaSessions = resolve;
          });
        }
        return jsonResponse({
          sessions: alphaUpdated
            ? [qualAlphaSessionV2]
            : [qualStopSession, qualAlphaSessionV1],
        });
      },
      onDecommission: () => decommissionPromise,
      onTranscript: (target) => {
        if (target === "antigravity:qual-stop" || target === "qual-stop") {
          return jsonResponse({
            session_id: "antigravity:qual-stop",
            resolved_session_id: "antigravity:qual-stop",
            acp_session_id: "acp-sw-stop-1",
            transcript_epoch: "epoch-sw-stop-1",
            transcript_availability: "available",
            transcript_truncated: false,
            transcript_revision: 1,
            total_turns: 1,
            turns: [acpTurn(0, "assistant", "Stop before switch", "acp-sw-s-0")],
            is_busy: false,
            is_working: false,
            queue: [],
          } satisfies SessionTranscriptResponse);
        }
        return jsonResponse({
          session_id: "antigravity:qual-alpha",
          resolved_session_id: "antigravity:qual-alpha",
          acp_session_id: "acp-sw-alpha-1",
          transcript_epoch: alphaUpdated ? "epoch-sw-alpha-2" : "epoch-sw-alpha-1",
          transcript_availability: "available",
          transcript_truncated: false,
          transcript_revision: alphaUpdated ? 2 : 1,
          total_turns: 1,
          turns: [
            acpTurn(
              0,
              "assistant",
              alphaUpdated ? "Alpha refreshed after switch" : "Alpha initial turn",
              alphaUpdated ? "acp-sw-a-2" : "acp-sw-a-1",
            ),
          ],
          is_busy: false,
          is_working: false,
          queue: [],
        } satisfies SessionTranscriptResponse);
      },
    });

    try {
      await screen.findByText("Stop before switch");

      // Start local teardown of qual-stop (held in flight).
      fireEvent.click(screen.getByTestId("agent-settings-btn-qual-stop"));
      fireEvent.click(screen.getByTestId("open-decommission-modal-btn"));
      fireEvent.click(screen.getByTestId("decommission-teardown-btn"));
      fireEvent.click(screen.getByTestId("decommission-confirm-submit-btn"));

      // Switch to qual-alpha, let the initial view settle, then start an in-flight /sessions refresh
      // for qual-alpha (held in flight while qual-stop's POST /decommission resolves).
      fireEvent.click(screen.getByTestId("agent-row-qual-alpha"));
      await screen.findByText("Alpha initial turn");
      await act(async () => {
        await new Promise((r) => setTimeout(r, 20));
      });
      holdNextSessions = true;
      h.refresh();
      await waitFor(() => expect(releaseAlphaSessions).not.toBeNull());
      const sessionsCountBeforeDecommResolve = h.getSessionsCallCount();

      // Now qual-stop's POST /decommission resolves BEFORE qual-alpha's /sessions refresh finishes!
      h.setAgents([qualAlphaAgent]);
      h.setRoutes([makeHubManagedRoute("qual-alpha")]);
      h.setLiveness([makeLiveness("qual-alpha")]);
      const agentsBefore = h.getAgentsCallCount();

      await act(async () => {
        resolveDecommission(
          jsonResponse({
            session_id: "antigravity:qual-stop",
            persona: "qual-stop",
            mode: "teardown",
            status: "decommissioned",
            handshake_dispatched: false,
            unregistered: true,
            runtime_stopped: true,
          }),
        );
        await decommissionPromise;
      });

      // Roster refresh MUST run on switched-away early return to remove qual-stop!
      await waitFor(() => {
        expect(h.getAgentsCallCount()).toBeGreaterThan(agentsBefore);
        expect(screen.queryByTestId("agent-row-qual-stop")).toBeNull();
      });

      // Now release qual-alpha's previously in-flight /sessions refresh -> MUST NOT be dropped!
      alphaUpdated = true;
      await act(async () => {
        releaseAlphaSessions!(jsonResponse({ sessions: [qualStopSession, qualAlphaSessionV2] }));
      });

      await screen.findByText("Alpha refreshed after switch");
      expect(h.getSessionsCallCount()).toBe(sessionsCountBeforeDecommResolve);
      expect(screen.queryByTestId("agent-row-qual-stop")).toBeNull();
    } finally {
      h.unmount();
    }
  });

  it("triggers roster recovery on confirmed_gone after a transient /api/v1/agents 500", async () => {
    let stopDecommissioned = false;
    let failFirstPostTeardownAgents = false;
    let holdPostTeardownSessions = false;
    let releasePostTeardownSessions: ((res: Response) => void) | null = null;

    const qualStopAgent = makeAgent("qual-stop", "Qual-stop");
    const qualAlphaAgent = makeAgent("qual-alpha", "Qual-alpha");
    const qualStopSession = makeAcpSession("qual-stop", "acp-r500-stop", "epoch-r500-stop");
    const qualAlphaSession = makeAcpSession("qual-alpha", "acp-r500-alpha", "epoch-r500-alpha");

    const h = mountDecommissionHarness({
      initialSelectedAgentName: "qual-stop",
      initialAgents: [qualStopAgent, qualAlphaAgent],
      initialRoutes: [makeHubManagedRoute("qual-stop"), makeHubManagedRoute("qual-alpha")],
      initialLiveness: [makeLiveness("qual-stop"), makeLiveness("qual-alpha")],
      initialSessions: [qualStopSession, qualAlphaSession],
      onAgents: () => {
        if (failFirstPostTeardownAgents) {
          failFirstPostTeardownAgents = false;
          return jsonResponse({ error: "transient agents 500" }, 500);
        }
        return jsonResponse({
          agents: stopDecommissioned ? [qualAlphaAgent] : [qualStopAgent, qualAlphaAgent],
          areas: [],
          routes: stopDecommissioned
            ? [makeHubManagedRoute("qual-alpha")]
            : [makeHubManagedRoute("qual-stop"), makeHubManagedRoute("qual-alpha")],
        });
      },
      onSessions: () => {
        if (holdPostTeardownSessions) {
          holdPostTeardownSessions = false;
          return new Promise<Response>((resolve) => {
            releasePostTeardownSessions = resolve;
          });
        }
        return jsonResponse({
          sessions: stopDecommissioned ? [qualAlphaSession] : [qualStopSession, qualAlphaSession],
        });
      },
      onTranscript: (target) => {
        if (target === "antigravity:qual-stop" || target === "qual-stop") {
          if (stopDecommissioned) {
            return jsonResponse(
              { code: "transcript_unavailable", reason: "source_not_available" },
              503,
            );
          }
          return jsonResponse({
            session_id: "antigravity:qual-stop",
            resolved_session_id: "antigravity:qual-stop",
            acp_session_id: "acp-r500-stop",
            transcript_epoch: "epoch-r500-stop",
            transcript_availability: "available",
            transcript_truncated: false,
            transcript_revision: 1,
            total_turns: 1,
            turns: [acpTurn(0, "assistant", "Stop before 500", "acp-r500-s-0")],
            is_busy: false,
            is_working: false,
            queue: [],
          } satisfies SessionTranscriptResponse);
        }
        return jsonResponse({
          session_id: "antigravity:qual-alpha",
          resolved_session_id: "antigravity:qual-alpha",
          acp_session_id: "acp-r500-alpha",
          transcript_epoch: "epoch-r500-alpha",
          transcript_availability: "available",
          transcript_truncated: false,
          transcript_revision: 1,
          total_turns: 1,
          turns: [acpTurn(0, "assistant", "Alpha after 500 recovery", "acp-r500-a-0")],
          is_busy: false,
          is_working: false,
          queue: [],
        } satisfies SessionTranscriptResponse);
      },
    });

    try {
      await screen.findByText("Stop before 500");

      // First post-teardown /agents fails with 500 while /sessions is held briefly.
      stopDecommissioned = true;
      failFirstPostTeardownAgents = true;
      holdPostTeardownSessions = true;
      h.setLiveness([makeLiveness("qual-alpha")]);

      h.emitWs("sessions", "session.decommission", {
        session_id: "antigravity:qual-stop",
        persona: "qual-stop",
        mode: "teardown",
        status: "decommissioned",
      });

      await waitFor(() => expect(releasePostTeardownSessions).not.toBeNull());
      // Initial /agents returned 500 so qual-stop is still in sidebar before confirmed_gone.
      expect(screen.getByTestId("agent-row-qual-stop")).toBeInTheDocument();

      // Release post-event /sessions -> confirmed_gone MUST trigger a fresh /agents call and remove qual-stop!
      await act(async () => {
        releasePostTeardownSessions!(jsonResponse({ sessions: [qualAlphaSession] }));
      });

      await waitFor(() => {
        expect(screen.queryByTestId("agent-row-qual-stop")).toBeNull();
      });
      await screen.findByText("Alpha after 500 recovery");
    } finally {
      h.unmount();
    }
  });

  it("does not supersede or abort the active selected agent's in-flight transcript read when an unrelated background agent is decommissioned", async () => {
    let holdNextAlphaTranscript = false;
    let releaseAlphaTranscript: ((res: Response) => void) | null = null;
    let holdNextSessions = false;
    let releaseSessions: ((res: Response) => void) | null = null;

    const qualAlphaAgent = makeAgent("qual-alpha", "Qual-alpha");
    const qualStopAgent = makeAgent("qual-stop", "Qual-stop");
    const qualAlphaSession = makeAcpSession("qual-alpha", "acp-iso-alpha", "epoch-iso-alpha");
    const qualStopSession = makeAcpSession("qual-stop", "acp-iso-stop", "epoch-iso-stop");

    const h = mountDecommissionHarness({
      initialSelectedAgentName: "qual-alpha",
      initialAgents: [qualAlphaAgent, qualStopAgent],
      initialRoutes: [makeHubManagedRoute("qual-alpha"), makeHubManagedRoute("qual-stop")],
      initialLiveness: [makeLiveness("qual-alpha"), makeLiveness("qual-stop")],
      initialSessions: [qualAlphaSession, qualStopSession],
      onSessions: () => {
        if (holdNextSessions) {
          holdNextSessions = false;
          return new Promise<Response>((resolve) => {
            releaseSessions = resolve;
          });
        }
        return jsonResponse({ sessions: [qualAlphaSession, qualStopSession] });
      },
      onTranscript: (target) => {
        if (target === "antigravity:qual-alpha" || target === "qual-alpha") {
          if (holdNextAlphaTranscript) {
            holdNextAlphaTranscript = false;
            return new Promise<Response>((resolve) => {
              releaseAlphaTranscript = resolve;
            });
          }
          return jsonResponse({
            session_id: "antigravity:qual-alpha",
            resolved_session_id: "antigravity:qual-alpha",
            acp_session_id: "acp-iso-alpha",
            transcript_epoch: "epoch-iso-alpha",
            transcript_availability: "available",
            transcript_truncated: false,
            transcript_revision: 1,
            total_turns: 1,
            turns: [acpTurn(0, "assistant", "Alpha baseline", "acp-iso-a-0")],
            is_busy: false,
            is_working: false,
            queue: [],
          } satisfies SessionTranscriptResponse);
        }
        return jsonResponse({
          session_id: "antigravity:qual-stop",
          resolved_session_id: "antigravity:qual-stop",
          acp_session_id: "acp-iso-stop",
          transcript_epoch: "epoch-iso-stop",
          transcript_availability: "available",
          transcript_truncated: false,
          transcript_revision: 1,
          total_turns: 1,
          turns: [acpTurn(0, "assistant", "Stop bg", "acp-iso-s-0")],
          is_busy: false,
          is_working: false,
          queue: [],
        } satisfies SessionTranscriptResponse);
      },
    });

    try {
      await screen.findByText("Alpha baseline");

      // Hold qual-alpha's active transcript read in flight.
      holdNextAlphaTranscript = true;
      h.refresh();
      await waitFor(() => expect(releaseAlphaTranscript).not.toBeNull());
      const alphaCallsBeforeBgTeardown = h.transcriptCalls.filter(
        (t) => t === "antigravity:qual-alpha",
      ).length;

      // Hold the WS-triggered /sessions refresh so we isolate the passive useEffect reaction
      // to decommissionReconcileVersion bumping when unrelated qual-stop enters pending!
      holdNextSessions = true;
      h.emitWs("sessions", "session.decommission", {
        session_id: "antigravity:qual-stop",
        persona: "qual-stop",
        mode: "teardown",
        status: "decommissioned",
      });
      await waitFor(() => expect(releaseSessions).not.toBeNull());
      await act(async () => {
        await new Promise((r) => setTimeout(r, 20));
      });

      // ZERO extra passive transcript reads for qual-alpha!
      const alphaCallsAfterBgTeardown = h.transcriptCalls.filter(
        (t) => t === "antigravity:qual-alpha",
      ).length;
      expect(alphaCallsAfterBgTeardown).toBe(alphaCallsBeforeBgTeardown);

      // Releasing qual-alpha's held active read MUST still be accepted (ticket NOT superseded)!
      await act(async () => {
        releaseAlphaTranscript!(
          jsonResponse({
            session_id: "antigravity:qual-alpha",
            resolved_session_id: "antigravity:qual-alpha",
            acp_session_id: "acp-iso-alpha",
            transcript_epoch: "epoch-iso-alpha",
            transcript_availability: "available",
            transcript_truncated: false,
            transcript_revision: 2,
            total_turns: 2,
            turns: [
              acpTurn(0, "assistant", "Alpha baseline", "acp-iso-a-0"),
              acpTurn(1, "assistant", "Alpha in-flight active reply accepted", "acp-iso-a-1"),
            ],
            is_busy: false,
            is_working: false,
            queue: [],
          } satisfies SessionTranscriptResponse),
        );
      });
      await screen.findByText("Alpha in-flight active reply accepted");

      // Release held /sessions cleanly before unmount.
      await act(async () => {
        releaseSessions!(jsonResponse({ sessions: [qualAlphaSession] }));
      });
    } finally {
      h.unmount();
    }
  });

  it("ws-before-http preserves optimistic prompt submitted to v2 and preserves v2 spunUpByAgent across duplicate WS teardowns", async () => {
    let stage: "v1" | "v2" = "v1";
    let resolveDecommission!: (res: Response) => void;
    const decommissionPromise = new Promise<Response>((resolve) => {
      resolveDecommission = resolve;
    });
    let holdSessions = false;
    const pendingSessionResolvers: Array<(res: Response) => void> = [];
    let resolveSendPrompt!: (res: Response) => void;
    const sendPromptPromise = new Promise<Response>((resolve) => {
      resolveSendPrompt = resolve;
    });

    const qualStopAgent = makeAgent("qual-stop", "Qual-stop");
    const v1Session = makeAcpSession("qual-stop", "acp-dup-v1", "epoch-dup-v1");
    const v2Session = makeAcpSession("qual-stop", "acp-dup-v2", "epoch-dup-v2", {
      acp_generation: 2,
    });

    const h = mountDecommissionHarness({
      initialSelectedAgentName: "qual-stop",
      initialAgents: [qualStopAgent],
      initialRoutes: [makeHubManagedRoute("qual-stop")],
      initialLiveness: [makeLiveness("qual-stop")],
      initialSessions: [v1Session],
      onSessions: () => {
        if (holdSessions) {
          return new Promise<Response>((resolve) => {
            pendingSessionResolvers.push(resolve);
          });
        }
        return jsonResponse({ sessions: [stage === "v1" ? v1Session : v2Session] });
      },
      onDecommission: () => decommissionPromise,
      onSendPrompt: () => sendPromptPromise,
      onTranscript: () =>
        jsonResponse({
          session_id: "antigravity:qual-stop",
          resolved_session_id: "antigravity:qual-stop",
          acp_session_id: stage === "v1" ? "acp-dup-v1" : "acp-dup-v2",
          transcript_epoch: stage === "v1" ? "epoch-dup-v1" : "epoch-dup-v2",
          transcript_availability: "available",
          transcript_truncated: false,
          transcript_revision: 1,
          total_turns: 1,
          turns: [
            acpTurn(
              0,
              "assistant",
              stage === "v1" ? "Old dup v1 turn" : "Live dup v2 turn",
              stage === "v1" ? "acp-dup-t1" : "acp-dup-t2",
            ),
          ],
          is_busy: false,
          is_working: false,
          queue: [],
          context_usage:
            stage === "v2"
              ? { used_tokens: 40_000, max_tokens: 1_000_000, source: "reported" }
              : { used_tokens: 10_000, max_tokens: 1_000_000, source: "reported" },
        } satisfies SessionTranscriptResponse),
    });

    try {
      await screen.findByText("Old dup v1 turn");

      // Start local teardown of v1 (held in flight).
      fireEvent.click(screen.getByTestId("agent-settings-btn-qual-stop"));
      fireEvent.click(screen.getByTestId("open-decommission-modal-btn"));
      fireEvent.click(screen.getByTestId("decommission-teardown-btn"));
      fireEvent.click(screen.getByTestId("decommission-confirm-submit-btn"));

      // WS sequence: teardown #1 -> spin_up for v2 (sets spunUpByAgent.updatedAtSeq) -> DUPLICATE teardown #2!
      stage = "v2";
      holdSessions = true;
      h.emitWs("sessions", "session.decommission", {
        session_id: "antigravity:qual-stop",
        persona: "qual-stop",
        mode: "teardown",
        status: "decommissioned",
      });
      h.emitWs("sessions", "session.spun_up", {
        session_id: "antigravity:qual-stop",
        persona: "qual-stop",
        vendor: "antigravity",
        hydration_dispatched: true,
        hydration_status: "confirmed",
        hosted: true,
      });
      // Duplicate WS teardown raises minSessionsSeq while initialSeq stays anchored at teardown #1!
      h.emitWs("sessions", "session.decommission", {
        session_id: "antigravity:qual-stop",
        persona: "qual-stop",
        mode: "teardown",
        status: "decommissioned",
      });

      // Now release post-event /sessions with v2 -> confirmed_replaced MUST preserve v2 spunUpByAgent!
      holdSessions = false;
      await act(async () => {
        for (const resolve of pendingSessionResolvers.splice(0)) {
          resolve(jsonResponse({ sessions: [v2Session] }));
        }
      });

      await screen.findByText("Live dup v2 turn");
      expect(screen.getByTestId("session-hydration-status-badge")).toHaveAttribute(
        "data-hydration-status",
        "confirmed",
      );
      expect(screen.getByTestId("context-ring-qual-stop")).toHaveAttribute("data-percent", "4");

      // Submit an optimistic prompt to live same-ID v2 BEFORE v1's POST /decommission resolves!
      const composer = screen.getByLabelText("Message");
      fireEvent.change(composer, { target: { value: "Optimistic prompt for v2" } });
      fireEvent.click(screen.getByRole("button", { name: /Send Message/i }));
      await screen.findByText("Optimistic prompt for v2");

      // Now delayed v1 POST /decommission resolves -> MUST NOT wipe v2's optimistic prompt, context, or hydration badge!
      await act(async () => {
        resolveDecommission(
          jsonResponse({
            session_id: "antigravity:qual-stop",
            persona: "qual-stop",
            mode: "teardown",
            status: "decommissioned",
            handshake_dispatched: false,
            unregistered: true,
            runtime_stopped: true,
          }),
        );
        await decommissionPromise;
      });
      await act(async () => {
        await new Promise((r) => setTimeout(r, 30));
      });

      expect(screen.getByText("Optimistic prompt for v2")).toBeInTheDocument();
      expect(screen.getByText("Live dup v2 turn")).toBeInTheDocument();
      expect(screen.getByTestId("session-hydration-status-badge")).toHaveAttribute(
        "data-hydration-status",
        "confirmed",
      );
      expect(screen.getByTestId("context-ring-qual-stop")).toHaveAttribute("data-percent", "4");

      // Cleanly settle the held sendPrompt so ChatPane module-level pendingPrompts does not leak to later tests.
      await act(async () => {
        resolveSendPrompt(
          jsonResponse({
            session_id: "antigravity:qual-stop",
            queued: false,
            delivered: true,
            effective_body: "Optimistic prompt for v2",
            accepted_at: new Date().toISOString(),
            is_busy: false,
            queue: [],
          }),
        );
        await sendPromptPromise;
      });
    } finally {
      h.unmount();
    }
  });

  it("handles ws-before-http Native-to-Native same-ID rapid re-creation without hydration_generation via slotRecreatedSeqRef", async () => {
    let stage: "v1" | "v2" = "v1";
    let resolveDecommission!: (res: Response) => void;
    const decommissionPromise = new Promise<Response>((resolve) => {
      resolveDecommission = resolve;
    });

    const qualStopAgent = makeAgent("qual-stop", "Qual-stop");
    // Identical Native PTY rows with NO hosted_launch.hydration_generation!
    const nativeSession: DiscoveredSessionSummary = {
      id: "antigravity:qual-stop",
      source: "route",
      adapter: "antigravity",
      persona: "qual-stop",
      status: "active",
      session_protocol: "native",
    };

    const h = mountDecommissionHarness({
      initialSelectedAgentName: "qual-stop",
      initialAgents: [qualStopAgent],
      initialRoutes: [makeHubManagedRoute("qual-stop")],
      initialLiveness: [makeLiveness("qual-stop")],
      initialSessions: [nativeSession],
      onSessions: () => jsonResponse({ sessions: [nativeSession] }),
      onDecommission: () => decommissionPromise,
      onTranscript: () =>
        jsonResponse({
          session_id: "antigravity:qual-stop",
          turns: [
            {
              index: 0,
              role: "assistant",
              content:
                stage === "v1" ? "Native v1 before teardown" : "Native v2 live without hydration_generation",
              thinking: null,
              tool_calls: [],
              created_at: null,
            },
          ],
          is_busy: false,
          queue: [],
        } satisfies SessionTranscriptResponse),
    });

    try {
      await screen.findByText("Native v1 before teardown");
      await waitFor(() => {
        expect(h.getSessionsCallCount()).toBeGreaterThan(0);
      });
      // Allow concrete session ownership (`antigravity:qual-stop`) to settle before opening modal.
      await act(async () => {
        await new Promise((r) => setTimeout(r, 10));
      });

      // Start local teardown of Native v1 (held in flight).
      fireEvent.click(screen.getByTestId("agent-settings-btn-qual-stop"));
      fireEvent.click(screen.getByTestId("open-decommission-modal-btn"));
      fireEvent.click(screen.getByTestId("decommission-teardown-btn"));
      fireEvent.click(screen.getByTestId("decommission-confirm-submit-btn"));

      // Rapid Native v2 spins up on the exact same session_id with NO hydration_generation!
      stage = "v2";
      h.emitWs("sessions", "session.spun_up", {
        session_id: "antigravity:qual-stop",
        persona: "qual-stop",
        vendor: "antigravity",
        hydration_dispatched: true,
        hydration_status: "confirmed",
        hosted: true,
      });

      // Resolve delayed v1 POST /decommission -> slotRecreatedSeqRef MUST recognize v2 and NOT mark qual-stop tornDown!
      await act(async () => {
        resolveDecommission(
          jsonResponse({
            session_id: "antigravity:qual-stop",
            persona: "qual-stop",
            mode: "teardown",
            status: "decommissioned",
            handshake_dispatched: false,
            unregistered: true,
            runtime_stopped: true,
          }),
        );
        await decommissionPromise;
      });

      await screen.findByText("Native v2 live without hydration_generation");
      expect(screen.getByTestId("agent-row-qual-stop")).toBeInTheDocument();
      expect(screen.getByTestId("session-hydration-status-badge")).toHaveAttribute(
        "data-hydration-status",
        "confirmed",
      );

      // Subsequent refresh MUST keep Native v2 visible (never hidden by tornDownTargetsRef)!
      h.refresh();
      await act(async () => {
        await new Promise((r) => setTimeout(r, 30));
      });
      expect(screen.getByText("Native v2 live without hydration_generation")).toBeInTheDocument();
    } finally {
      h.unmount();
    }
  });

  it("local persona-only teardown (sessionId === null) renders ready empty state without getting stuck on Loading history", async () => {
    const qualStopAgent = makeAgent("qual-stop", "Qual-stop");

    const h = mountDecommissionHarness({
      initialSelectedAgentName: "qual-stop",
      initialAgents: [qualStopAgent],
      initialRoutes: [],
      initialLiveness: [],
      initialSessions: [],
      onTranscript: () =>
        jsonResponse(
          { code: "transcript_unavailable", reason: "source_not_available" },
          503,
        ),
    });

    try {
      await waitFor(() => {
        expect(screen.getByTestId("agent-row-qual-stop")).toBeInTheDocument();
      });

      // Keep agent briefly in roster after local persona-only teardown (sessionId === null) to
      // verify activeTargetConfirmedRetired resolves transcriptRefreshState to "ready" (not "loading").
      fireEvent.click(screen.getByTestId("agent-settings-btn-qual-stop"));
      fireEvent.click(screen.getByTestId("open-decommission-modal-btn"));
      fireEvent.click(screen.getByTestId("decommission-teardown-btn"));
      fireEvent.click(screen.getByTestId("decommission-confirm-submit-btn"));

      await waitFor(() => {
        expect(screen.queryByTestId("chat-loading-state")).toBeNull();
        expect(screen.queryByText("Loading history…")).toBeNull();
        expect(screen.getByTestId("chat-empty-state")).toBeInTheDocument();
      });
    } finally {
      h.unmount();
    }
  });
});
