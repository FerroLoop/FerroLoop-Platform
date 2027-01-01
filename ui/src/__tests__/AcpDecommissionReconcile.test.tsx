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
  onTranscript: (target: string, url: string) => Promise<Response> | Response;
  onDecommission?: (target: string, body: unknown) => Promise<Response> | Response;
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
      initialSelectedAgentName={opts.initialSelectedAgentName ?? "qual-stop"}
    />,
  );

  return {
    ...rendered,
    apiClient,
    fetchMock,
    transcriptCalls,
    getSessionsCallCount: () => sessionsCallCount,
    getAgentsCallCount: () => agentsCallCount,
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
});
