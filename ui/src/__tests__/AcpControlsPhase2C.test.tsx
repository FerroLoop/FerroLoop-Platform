import React from "react";
import { act, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { HubApiClient, HubApiError } from "../api/client";
import { parseVendorsResponse } from "../api/vendors";
import { resolveActiveSessionAcpProps } from "../App";
import { AcpLiveControlsBar, AcpPermissionBanner } from "../components/AcpSessionControls";
import { ChatPane } from "../components/ChatPane";
import { ContextHeader } from "../components/ContextHeader";
import { PromptQueueObservatory } from "../components/PromptQueueObservatory";
import { RosterSidebar } from "../components/RosterSidebar";
import { SettingsModal } from "../components/SettingsModal";
import { SpinUpAgentModal } from "../components/SpinUpAgentModal";
import { TerminalPane } from "../components/TerminalPane";
import { clearVendorCaches } from "../hooks/useVendors";
import {
  DEFAULT_HUB_SETTINGS,
  type DiscoveredSessionSummary,
  type HostedSessionSummary,
  type HubAuthority,
  type HubWsFrame,
  type InteractiveOperationSupport,
  type InteractivePendingPermission,
  type InteractiveSessionConfig,
  type InteractiveUsageSnapshot,
  type QueuedOperatorPrompt,
} from "../types/api";
import { goldenCatalogJson, waitForSpinUpCatalog } from "./fixtures/vendors";

const OWNER: HubAuthority = { tier: "owner", login: "owner" };

const ACP_SUPPORT_EXPERIMENTAL: InteractiveOperationSupport = {
  approvals: "supported",
  interrupt: "supported",
  reset: "unsupported",
  compact: "unsupported",
  thread_identity: "supported",
  usage: "unproven",
};

const ACP_CONFIG: InteractiveSessionConfig = {
  model: {
    id: "model",
    name: "Model",
    current_value: "adv-model-1",
    options: [
      { value: "adv-model-1", name: "Advertised Model 1" },
      { value: "adv-model-2", name: "Advertised Model 2" },
    ],
  },
  thought_level: {
    id: "thought_level",
    name: "Thought Level",
    current_value: "medium",
    options: [
      { value: "low", name: "Low" },
      { value: "medium", name: "Medium" },
      { value: "high", name: "High" },
    ],
  },
  mode: {
    id: "mode",
    name: "Mode",
    current_value: "default",
    options: [
      { value: "plan", name: "Plan" },
      { value: "default", name: "Default" },
      { value: "accept-edits", name: "Accept Edits" },
      { value: "auto", name: "Auto" },
    ],
  },
  tier_name: "Standard",
};

const PENDING_PERM: InteractivePendingPermission = {
  request: {
    binding: {
      agent_id: "fiona",
      generation: 1,
      host_session: "acp-sess-1",
      pid_birth: null,
      vendor_session_id: "v-sess-1",
    },
    turn_id: "turn-1",
    request_id: "perm-101",
  },
  tool_call_id: "tc-run-tests",
  tool_name: "shell_exec",
  title: "Run unit test suite",
  allow_once_available: true,
  deny_available: true,
};

function makeMockWs() {
  const listeners = new Map<string, Set<(frame: HubWsFrame) => void>>();
  return {
    subscribe: vi.fn((channel: string, cb: (frame: HubWsFrame) => void) => {
      let set = listeners.get(channel);
      if (!set) {
        set = new Set();
        listeners.set(channel, set);
      }
      set.add(cb);
      return () => {
        set?.delete(cb);
      };
    }),
    emit(channel: string, event: string, data: unknown) {
      const frame: HubWsFrame = { channel, event, data };
      for (const cb of listeners.get(channel) ?? []) {
        cb(frame);
      }
    },
  };
}

describe("Phase 2C: Opt-in ACP controls, permissions, usage, and Native PTY preservation", () => {
  afterEach(() => {
    vi.restoreAllMocks();
    clearVendorCaches();
    window.localStorage.clear();
  });

  it("SettingsModal exposes Experimental ACP transport toggle (default off) and persists acp_opt_in only when toggled", async () => {
    const putPayloads: Record<string, unknown>[] = [];
    const fetchImpl = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      const method = init?.method ?? "GET";
      if (url.endsWith("/api/v1/settings") && method === "GET") {
        return Response.json(DEFAULT_HUB_SETTINGS);
      }
      if (url.endsWith("/api/v1/settings") && method === "PUT") {
        const parsed = JSON.parse(String(init?.body)) as Record<string, unknown>;
        putPayloads.push(parsed);
        return Response.json(parsed);
      }
      return Response.json({});
    });
    const apiClient = new HubApiClient({ fetchImpl: fetchImpl as unknown as typeof fetch });
    const onSettingsUpdated = vi.fn();

    render(
      <SettingsModal
        isOpen={true}
        onClose={vi.fn()}
        initialTab="system"
        apiClient={apiClient}
        onSettingsUpdated={onSettingsUpdated}
      />,
    );

    const toggle = (await screen.findByTestId("toggle-acp-opt-in")) as HTMLInputElement;
    expect(toggle.checked).toBe(false);
    expect(screen.getByTestId("acp-opt-in-note")).toHaveTextContent(
      /Native \(Direct PTY\) remains the default/i,
    );

    // Unrelated save does not inject acp_opt_in when untouched and absent from Hub response.
    fireEvent.click(screen.getByTestId("save-settings-btn"));
    await screen.findByTestId("settings-saved-banner");
    expect(putPayloads[0]).not.toHaveProperty("acp_opt_in");

    // Enabling the opt-in toggle sends acp_opt_in: true and updates callback.
    fireEvent.click(toggle);
    expect(toggle.checked).toBe(true);
    fireEvent.click(screen.getByTestId("save-settings-btn"));
    await waitFor(() => expect(putPayloads).toHaveLength(2));
    expect(putPayloads[1].acp_opt_in).toBe(true);
    expect(onSettingsUpdated).toHaveBeenLastCalledWith(
      expect.objectContaining({ acp_opt_in: true }),
    );
  });

  it("SpinUpAgentModal gates experimental ACP selector strictly on acpOptIn && vendor.acp_supported and defaults to Native PTY", async () => {
    const vendors = parseVendorsResponse({
      vendors: [
        {
          id: "alpha-acp",
          label: "Alpha ACP Vendor",
          colour: "cyan",
          capabilities: ["catalog", "launch"],
          acp_supported: true,
          acp_production_admitted: false,
          acp_operation_support: ACP_SUPPORT_EXPERIMENTAL,
        },
        {
          id: "beta-pty",
          label: "Beta PTY Only",
          colour: "amber",
          capabilities: ["catalog", "launch"],
          acp_supported: false,
          acp_production_admitted: false,
          acp_operation_support: null,
        },
      ],
    }).vendors;

    vi.spyOn(HubApiClient.prototype, "getVendors").mockResolvedValue(vendors);
    vi.spyOn(HubApiClient.prototype, "getVendorCatalog").mockImplementation(async (id) =>
      goldenCatalogJson(id) as never,
    );

    const onSpinUp = vi.fn(async (req) => ({
      session_id: "sess-new",
      persona: req.persona,
      project: req.project,
      role: req.role,
      vendor: req.vendor,
      node_id: "hub-1",
      hosted: true,
      status: "running",
      hydration_dispatched: true,
    }));

    const projects = [
      {
        id: "ferroloop",
        slug: "ferroloop",
        name: "FerroLoop",
        kind: "project" as const,
        path: "/repo",
        has_git: true,
        purpose: null,
        tracker: null,
        store_path: null,
        active_agent_count: 0,
      },
    ];

    const { rerender } = render(
      <SpinUpAgentModal
        isOpen={true}
        onClose={vi.fn()}
        projects={projects}
        acpOptIn={false}
        onSpinUp={onSpinUp}
      />,
    );
    await waitForSpinUpCatalog();

    // Hidden when acpOptIn is false even though selected vendor advertises acp_supported: true.
    expect(screen.queryByTestId("spin-up-transport-select")).toBeNull();

    // Visible when acpOptIn is true AND vendor supports ACP; defaults to Native PTY with experimental badge.
    rerender(
      <SpinUpAgentModal
        isOpen={true}
        onClose={vi.fn()}
        projects={projects}
        acpOptIn={true}
        onSpinUp={onSpinUp}
      />,
    );
    const transportSelect = (await screen.findByTestId(
      "spin-up-transport-select",
    )) as HTMLSelectElement;
    expect(transportSelect.value).toBe("native");
    expect(screen.getByTestId("spin-up-acp-experimental-badge")).toHaveTextContent(
      /Experimental · Not production-admitted/i,
    );

    // Switching to a non-ACP vendor hides the selector.
    fireEvent.change(screen.getByTestId("spin-up-vendor-select"), {
      target: { value: "beta-pty" },
    });
    expect(screen.queryByTestId("spin-up-transport-select")).toBeNull();

    // Switching back to ACP-capable vendor restores selector defaulting to Native PTY.
    fireEvent.change(screen.getByTestId("spin-up-vendor-select"), {
      target: { value: "alpha-acp" },
    });
    const restoredSelect = (await screen.findByTestId(
      "spin-up-transport-select",
    )) as HTMLSelectElement;
    expect(restoredSelect.value).toBe("native");

    // Selecting Experimental ACP shows Reset/Compact unsupported note and submits session_protocol.
    fireEvent.change(restoredSelect, { target: { value: "acp_v1_stdio" } });
    expect(screen.getByTestId("spin-up-acp-limitations-note")).toHaveTextContent(
      /Reset and Compact are unsupported/i,
    );

    fireEvent.change(screen.getByTestId("spin-up-persona-input"), {
      target: { value: "kacey" },
    });
    fireEvent.change(screen.getByTestId("spin-up-project-select"), {
      target: { value: "ferroloop" },
    });
    fireEvent.click(screen.getByTestId("spin-up-submit-btn"));
    await waitFor(() => expect(onSpinUp).toHaveBeenCalledTimes(1));
    expect(onSpinUp).toHaveBeenCalledWith(
      expect.objectContaining({
        vendor: "alpha-acp",
        session_protocol: "acp_v1_stdio",
      }),
    );
  });

  it("ChatPane renders Allow Once/Deny only (never Always Allow), surfaces outcome_unknown honestly, gates Reset/Compact, and requires escalation confirmation", async () => {
    const onRespond = vi
      .fn()
      .mockResolvedValueOnce({
        session_id: "acp-sess-1",
        permission_id: "perm-101",
        outcome: "outcome_unknown",
        detail: "pipe closed after write",
      });
    const onSetModel = vi.fn(async (body) => ({
      session_id: "acp-sess-1",
      config: {
        ...ACP_CONFIG,
        model: body.model
          ? { ...ACP_CONFIG.model!, current_value: body.model }
          : ACP_CONFIG.model,
      },
    }));
    const onSetMode = vi.fn(async (body) => ({
      session_id: "acp-sess-1",
      config: {
        ...ACP_CONFIG,
        mode: { ...ACP_CONFIG.mode!, current_value: body.mode },
      },
    }));

    const ws = makeMockWs();

    render(
      <ChatPane
        agentName="fiona"
        agentDisplayName="Fiona"
        adapter="synthetic"
        sessionId="acp-sess-1"
        sessionProtocol="acp_v1_stdio"
        acpConfig={ACP_CONFIG}
        acpOperationSupport={ACP_SUPPORT_EXPERIMENTAL}
        acpUsage={{
          used_tokens: null,
          context_window_tokens: null,
          input_tokens: 1500,
          output_tokens: 500,
          cached_read_tokens: 300,
          cached_write_tokens: 1200,
          total_tokens: 3500,
        }}
        acpPendingPermissions={[
          PENDING_PERM,
          {
            ...PENDING_PERM,
            request: { ...PENDING_PERM.request, request_id: "perm-102" },
            tool_call_id: "tc-readonly",
            tool_name: "read_file",
            title: "Read config",
            allow_once_available: false,
            deny_available: true,
          },
        ]}
        onRespondAcpPermission={onRespond}
        onSetAcpModel={onSetModel}
        onSetAcpMode={onSetMode}
        authority={OWNER}
        wsClient={ws}
        agentSettingsOpen={true}
      />,
    );

    // Transport badge visible
    expect(screen.getByTestId("session-acp-transport-badge")).toHaveTextContent(
      "ACP Experimental",
    );

    // Unmeasured context stays unmeasured (never fabricated from total_tokens) and shows cached_write_tokens
    const usageSummary = screen.getByTestId("acp-usage-summary");
    expect(usageSummary).toHaveAttribute("data-context-measured", "false");
    expect(screen.getByTestId("acp-usage-context")).toHaveTextContent("Context: unmeasured");
    expect(screen.getByTestId("acp-usage-turn-breakdown")).toHaveTextContent(
      /cached write 1\.2k/i,
    );

    // Pending permission banner has ONLY Approve Once & Deny — NEVER Always Allow
    const banner = screen.getByTestId("acp-permission-banner");
    expect(within(banner).queryByText(/Always Allow/i)).toBeNull();
    expect(within(banner).queryByText(/Approve for Session/i)).toBeNull();
    expect(screen.getByTestId("acp-perm-tool-perm-101")).toHaveTextContent("shell_exec");
    expect(screen.getByTestId("acp-perm-title-perm-101")).toHaveTextContent(
      "Run unit test suite",
    );
    expect(screen.getByTestId("acp-perm-call-id-perm-101")).toHaveTextContent("tc-run-tests");
    expect(screen.getByTestId("acp-perm-allow-once-perm-102")).toBeDisabled();
    expect(screen.getByTestId("acp-perm-deny-perm-102")).toBeEnabled();

    // outcome_unknown is surfaced honestly without claiming confirmed
    fireEvent.click(screen.getByTestId("acp-perm-allow-once-perm-101"));
    await waitFor(() => expect(onRespond).toHaveBeenCalledWith("perm-101", "allow_once"));
    const outcomeBanner = await screen.findByTestId("acp-permission-outcome-status");
    expect(outcomeBanner).toHaveAttribute("data-outcome", "outcome_unknown");
    expect(outcomeBanner).toHaveTextContent(/Outcome unknown/i);
    expect(outcomeBanner.textContent).not.toMatch(/\bconfirmed\b/i);

    // Model selector contains strictly advertised options (no hardcoded options)
    const modelSelect = screen.getByTestId("acp-model-select") as HTMLSelectElement;
    expect(Array.from(modelSelect.options).map((o) => o.value)).toEqual([
      "adv-model-1",
      "adv-model-2",
    ]);
    fireEvent.change(modelSelect, { target: { value: "adv-model-2" } });
    await waitFor(() => expect(onSetModel).toHaveBeenCalledWith({ model: "adv-model-2" }));

    // Downgrade mode sends confirm_escalation: false directly
    const modeSelect = screen.getByTestId("acp-mode-select") as HTMLSelectElement;
    fireEvent.change(modeSelect, { target: { value: "plan" } });
    await waitFor(() =>
      expect(onSetMode).toHaveBeenCalledWith({ mode: "plan", confirm_escalation: false }),
    );
    await waitFor(() => expect(modeSelect.value).toBe("plan"));
    await waitFor(() => expect(modeSelect).toBeEnabled());

    // Escalating mode requires explicit confirmation before sending confirm_escalation: true
    fireEvent.change(modeSelect, { target: { value: "auto" } });
    expect(await screen.findByTestId("acp-mode-escalation-confirm")).toBeVisible();
    expect(onSetMode).toHaveBeenCalledTimes(1);
    fireEvent.click(screen.getByTestId("acp-mode-escalation-confirm-btn"));
    await waitFor(() =>
      expect(onSetMode).toHaveBeenLastCalledWith({
        mode: "auto",
        confirm_escalation: true,
      }),
    );

    // Compact and Clear/Reforge are disabled with clear tooltips when unsupported on ACP
    const compactBtn = screen.getByTestId("compact-context-btn");
    const clearBtn = screen.getByTestId("open-clear-reforge-modal-btn");
    expect(compactBtn).toBeDisabled();
    expect(compactBtn.getAttribute("title")).toMatch(/unsupported/i);
    expect(clearBtn).toBeDisabled();
    expect(clearBtn.getAttribute("title")).toMatch(/unsupported/i);

    // Live WS usage_updated with measured 0 distinguishes measured zero from unmeasured
    act(() => {
      const zeroUsage: InteractiveUsageSnapshot = {
        used_tokens: 0,
        context_window_tokens: 200_000,
        input_tokens: 0,
        output_tokens: 0,
      };
      ws.emit("acp", "acp.usage_updated", {
        session_id: "acp-sess-1",
        usage: zeroUsage,
      });
    });
    expect(screen.getByTestId("acp-usage-summary")).toHaveAttribute(
      "data-context-measured",
      "true",
    );
    expect(screen.getByTestId("acp-usage-context")).toHaveTextContent("Context: 0 / 200k (0%)");
  });

  it("distinguishes Operator vs Wire queue sources and Unconfirmed items without auto-retry across ChatPane and PromptQueueObservatory, shows ACP badges in ContextHeader/RosterSidebar, and preserves Native PTY TerminalPane", async () => {
    const queue: QueuedOperatorPrompt[] = [
      {
        id: "q-op-1",
        session_id: "sess-1",
        prompt: "Operator queued prompt",
        by: "owner",
        source: "operator",
        delivery_state: "pending",
        created_at: "2026-12-31T05:00:00Z",
      },
      {
        id: "q-wire-2",
        session_id: "sess-1",
        prompt: "Wire relayed prompt",
        by: "ferris",
        source: "wire",
        delivery_state: "unconfirmed",
        created_at: "2026-12-31T05:01:00Z",
      },
    ];

    render(
      <ChatPane
        agentName="fiona"
        agentDisplayName="Fiona"
        adapter="synthetic"
        sessionId="sess-1"
        queue={queue}
        queueObservationCurrent={true}
        authority={OWNER}
      />,
    );

    expect(screen.getByTestId("queued-prompt-source-q-op-1")).toHaveTextContent("Operator");
    expect(screen.getByTestId("queued-prompt-source-q-wire-2")).toHaveTextContent("Wire");
    expect(screen.getByTestId("queued-prompt-unconfirmed-q-wire-2")).toHaveTextContent(
      /Unconfirmed · no auto-retry/i,
    );

    // PromptQueueObservatory distinguishes operator vs wire sources and notes unconfirmed no auto-retry
    const obsFetch = vi.fn(async () =>
      Response.json({
        queue_epoch: "epoch-1",
        refusal_history: "complete",
        queue: [
          {
            id: "q1",
            session_id: "s1",
            source: "operator",
            state: "pending",
            codex_thread_unavailable: null,
            unconfirmed_age_ms: null,
          },
          {
            id: "q2",
            session_id: "s1",
            source: "wire",
            state: "unconfirmed",
            codex_thread_unavailable: null,
            unconfirmed_age_ms: 10_000,
          },
        ],
        unconfirmed_dispatches: [],
        native_claim_refusals: [],
        legacy_registration_refusals: [],
      }),
    );
    render(
      <PromptQueueObservatory
        apiClient={new HubApiClient({ fetchImpl: obsFetch as unknown as typeof fetch })}
      />,
    );
    expect(await screen.findByTestId("queue-observatory-sources")).toHaveTextContent(
      "Sources: 1 operator · 1 wire",
    );
    expect(screen.getByTestId("queue-observatory-unconfirmed-note")).toHaveTextContent(
      /without automatic retry/i,
    );

    // ContextHeader and RosterSidebar show ACP Experimental badge for ACP sessions
    const acpSession: DiscoveredSessionSummary = {
      id: "acp-sess-1",
      source: "route",
      adapter: "synthetic",
      persona: "fiona",
      status: "active",
      session_protocol: "acp_v1_stdio",
    };
    const agent = {
      id: "agent-fiona",
      name_key: "fiona",
      display_name: "Fiona",
      project: "FerroLoop",
      role: "assistant",
      status: "active",
    };
    render(
      <>
        <ContextHeader
          selectedAgent={agent}
          sessions={[acpSession]}
          selectedSessionId="acp-sess-1"
          onSelectSession={vi.fn()}
          activeTab="chat"
          onSelectTab={vi.fn()}
          onOpenPairingModal={vi.fn()}
        />
        <RosterSidebar
          agents={[agent]}
          routes={[acpSession]}
          sessions={[acpSession]}
          liveness={[]}
          unreadByAgent={{}}
          selectedAgentName="fiona"
          onSelectAgent={vi.fn()}
        />
      </>,
    );
    expect(screen.getByTestId("header-acp-transport-badge")).toHaveTextContent("ACP Experimental");
    expect(screen.getByTestId("roster-acp-badge-fiona")).toHaveTextContent("ACP Experimental");

    // Native PTY TerminalPane remains completely intact for Native sessions
    const sendFrame = vi.fn();
    render(
      <TerminalPane
        authority={OWNER}
        sessionId="native-pty-1"
        cwd={null}
        onSendTerminalFrame={sendFrame}
      />,
    );
    expect(screen.getByTestId("terminal-pane")).toBeInTheDocument();
  });

  it("resets armed escalation dialog and stale localOutcome when switching from ACP session A to ACP session B", async () => {
    const onRespond = vi.fn().mockResolvedValueOnce({
      session_id: "acp-sess-a",
      permission_id: "perm-101",
      outcome: "outcome_unknown",
      detail: "pipe closed",
    });
    const onSetMode = vi.fn();

    const { rerender } = render(
      <ChatPane
        agentName="fiona"
        agentDisplayName="Fiona"
        adapter="synthetic"
        sessionId="acp-sess-a"
        sessionProtocol="acp_v1_stdio"
        acpConfig={ACP_CONFIG}
        acpOperationSupport={ACP_SUPPORT_EXPERIMENTAL}
        acpPendingPermissions={[PENDING_PERM]}
        onRespondAcpPermission={onRespond}
        onSetAcpMode={onSetMode}
        authority={OWNER}
        agentSettingsOpen={true}
      />,
    );

    // Arm escalation in both ChatPane and AgentSettingsModal, and record a localOutcome in session A.
    fireEvent.change(screen.getByTestId("acp-mode-select"), {
      target: { value: "auto" },
    });
    expect(await screen.findByTestId("acp-mode-escalation-confirm")).toBeVisible();

    fireEvent.change(screen.getByTestId("agent-settings-acp-mode-select"), {
      target: { value: "auto" },
    });
    expect(
      await screen.findByTestId("agent-settings-acp-mode-escalation-confirm"),
    ).toBeVisible();

    fireEvent.click(screen.getByTestId("acp-perm-allow-once-perm-101"));
    expect(await screen.findByTestId("acp-permission-outcome-status")).toHaveAttribute(
      "data-outcome",
      "outcome_unknown",
    );

    // Switch to ACP session B: armed escalation dialogs and stale localOutcome must clear.
    rerender(
      <ChatPane
        agentName="fiona"
        agentDisplayName="Fiona"
        adapter="synthetic"
        sessionId="acp-sess-b"
        sessionProtocol="acp_v1_stdio"
        acpConfig={ACP_CONFIG}
        acpOperationSupport={ACP_SUPPORT_EXPERIMENTAL}
        acpPendingPermissions={[]}
        onRespondAcpPermission={onRespond}
        onSetAcpMode={onSetMode}
        authority={OWNER}
        agentSettingsOpen={true}
      />,
    );

    expect(screen.queryByTestId("acp-mode-escalation-confirm")).toBeNull();
    expect(screen.queryByTestId("agent-settings-acp-mode-escalation-confirm")).toBeNull();
    expect(screen.queryByTestId("acp-permission-outcome-status")).toBeNull();
    expect((screen.getByTestId("acp-mode-select") as HTMLSelectElement).value).toBe(
      "default",
    );
  });

  it("SettingsModal omits acp_opt_in after toggle-on -> close without save -> reopen -> save and after toggle-on -> toggle-off -> save", async () => {
    const putPayloads: Record<string, unknown>[] = [];
    const ws = makeMockWs();
    const fetchImpl = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      const method = init?.method ?? "GET";
      if (url.endsWith("/api/v1/settings") && method === "GET") {
        return Response.json(DEFAULT_HUB_SETTINGS);
      }
      if (url.endsWith("/api/v1/settings") && method === "PUT") {
        const parsed = JSON.parse(String(init?.body)) as Record<string, unknown>;
        putPayloads.push(parsed);
        return Response.json(parsed);
      }
      return Response.json({});
    });
    const apiClient = new HubApiClient({ fetchImpl: fetchImpl as unknown as typeof fetch });

    const { rerender } = render(
      <SettingsModal
        isOpen={true}
        onClose={vi.fn()}
        initialTab="system"
        apiClient={apiClient}
        wsClient={ws}
      />,
    );

    const toggle = (await screen.findByTestId("toggle-acp-opt-in")) as HTMLInputElement;
    expect(toggle.checked).toBe(false);

    // Toggle on -> close without save -> reopen -> save omits acp_opt_in.
    fireEvent.click(toggle);
    expect(toggle.checked).toBe(true);
    rerender(
      <SettingsModal
        isOpen={false}
        onClose={vi.fn()}
        initialTab="system"
        apiClient={apiClient}
        wsClient={ws}
      />,
    );
    rerender(
      <SettingsModal
        isOpen={true}
        onClose={vi.fn()}
        initialTab="system"
        apiClient={apiClient}
        wsClient={ws}
      />,
    );
    const reopenedToggle = (await screen.findByTestId(
      "toggle-acp-opt-in",
    )) as HTMLInputElement;
    await waitFor(() => expect(reopenedToggle.checked).toBe(false));
    fireEvent.click(screen.getByTestId("save-settings-btn"));
    await waitFor(() => expect(putPayloads).toHaveLength(1));
    expect(putPayloads[0]).not.toHaveProperty("acp_opt_in");

    // Toggle on -> toggle back off -> save omits acp_opt_in.
    fireEvent.click(reopenedToggle);
    expect(reopenedToggle.checked).toBe(true);
    fireEvent.click(reopenedToggle);
    expect(reopenedToggle.checked).toBe(false);
    fireEvent.click(screen.getByTestId("save-settings-btn"));
    await waitFor(() => expect(putPayloads).toHaveLength(2));
    expect(putPayloads[1]).not.toHaveProperty("acp_opt_in");

    // Toggle on -> settings.updated WS frame without acp_opt_in resets dirty state -> save omits acp_opt_in.
    fireEvent.click(reopenedToggle);
    expect(reopenedToggle.checked).toBe(true);
    act(() => {
      ws.emit("settings", "settings.updated", DEFAULT_HUB_SETTINGS);
    });
    expect(reopenedToggle.checked).toBe(false);
    fireEvent.click(screen.getByTestId("save-settings-btn"));
    await waitFor(() => expect(putPayloads).toHaveLength(3));
    expect(putPayloads[2]).not.toHaveProperty("acp_opt_in");
  });

  it("AcpLiveControlsBar and AcpPermissionBanner fail closed when authority is undefined, null, or peer", () => {
    const authorities: Array<HubAuthority | null | undefined> = [
      undefined,
      null,
      { tier: "peer", agent: "peer-agent" },
    ];
    for (const auth of authorities) {
      const { unmount } = render(
        <>
          <AcpLiveControlsBar
            config={ACP_CONFIG}
            operationSupport={ACP_SUPPORT_EXPERIMENTAL}
            usage={null}
            authority={auth}
            onSetModel={vi.fn()}
            onSetMode={vi.fn()}
          />
          <AcpPermissionBanner
            permissions={[PENDING_PERM]}
            authority={auth}
            onRespond={vi.fn()}
          />
        </>,
      );
      expect(screen.getByTestId("acp-model-select")).toBeDisabled();
      expect(screen.getByTestId("acp-thought-select")).toBeDisabled();
      expect(screen.getByTestId("acp-mode-select")).toBeDisabled();
      expect(screen.getByTestId("acp-perm-allow-once-perm-101")).toBeDisabled();
      expect(screen.getByTestId("acp-perm-deny-perm-101")).toBeDisabled();
      unmount();
    }
  });

  it("AcpLiveControlsBar opens escalation dialog only for 409 escalation_confirmation_required and surfaces 409 session_identity_conflict as an error", async () => {
    const configWithCustomMode: InteractiveSessionConfig = {
      ...ACP_CONFIG,
      mode: {
        id: "mode",
        name: "Mode",
        current_value: "default",
        options: [
          { value: "default", name: "Default" },
          { value: "vendor-elevated", name: "Vendor Elevated" },
          { value: "plan", name: "Plan" },
        ],
      },
    };
    const onSetMode = vi
      .fn()
      .mockRejectedValueOnce(
        new HubApiError(409, "escalation confirmation required", undefined, undefined, {
          code: "escalation_confirmation_required",
          requires_escalation_confirmation: true,
        }),
      )
      .mockRejectedValueOnce(
        new HubApiError(409, "session generation mismatch", undefined, undefined, {
          code: "session_identity_conflict",
        }),
      );

    render(
      <AcpLiveControlsBar
        config={configWithCustomMode}
        operationSupport={ACP_SUPPORT_EXPERIMENTAL}
        usage={null}
        authority={OWNER}
        onSetMode={onSetMode}
      />,
    );

    const modeSelect = screen.getByTestId("acp-mode-select") as HTMLSelectElement;

    // 409 escalation_confirmation_required opens the confirmation dialog without showing an error alert.
    fireEvent.change(modeSelect, { target: { value: "vendor-elevated" } });
    expect(await screen.findByTestId("acp-mode-escalation-confirm")).toBeVisible();
    expect(screen.queryByTestId("acp-controls-error")).toBeNull();
    fireEvent.click(screen.getByTestId("acp-mode-escalation-cancel-btn"));
    expect(screen.queryByTestId("acp-mode-escalation-confirm")).toBeNull();

    // 409 session_identity_conflict surfaces in errorMsg and does NOT open escalation dialog.
    fireEvent.change(modeSelect, { target: { value: "plan" } });
    expect(await screen.findByTestId("acp-controls-error")).toHaveTextContent(
      "session generation mismatch",
    );
    expect(screen.queryByTestId("acp-mode-escalation-confirm")).toBeNull();
  });

  it("RosterSidebar renders ACP Experimental badge when route omits session_protocol and matchedSession sets acp_v1_stdio", () => {
    const agent = {
      id: "agent-fiona",
      name_key: "fiona",
      display_name: "Fiona",
      project: "FerroLoop",
      role: "assistant",
      status: "active",
    };
    const routeWithoutProtocol: DiscoveredSessionSummary = {
      id: "route-fiona-1",
      source: "route",
      adapter: "synthetic",
      persona: "fiona",
      status: "active",
    };
    const matchedAcpSession: DiscoveredSessionSummary = {
      id: "acp-sess-1",
      source: "route",
      adapter: "synthetic",
      persona: "fiona",
      status: "active",
      session_protocol: "acp_v1_stdio",
    };

    render(
      <RosterSidebar
        agents={[agent]}
        routes={[routeWithoutProtocol]}
        sessions={[matchedAcpSession]}
        liveness={[]}
        unreadByAgent={{}}
        selectedAgentName="fiona"
        onSelectAgent={vi.fn()}
      />,
    );

    expect(screen.getByTestId("roster-acp-badge-fiona")).toHaveTextContent(
      "ACP Experimental",
    );
  });

  it("resolveActiveSessionAcpProps prevents cross-session ACP leakage onto a Native activeSession and resolves matching route/hosted identities", () => {
    const acpUsage: InteractiveUsageSnapshot = {
      used_tokens: 12_000,
      context_window_tokens: 200_000,
      input_tokens: 8_000,
      output_tokens: 4_000,
    };
    const siblingAcpRoute: DiscoveredSessionSummary = {
      id: "acp-sess-1",
      source: "route",
      adapter: "synthetic",
      persona: "fiona",
      status: "active",
      session_protocol: "acp_v1_stdio",
      acp_config: ACP_CONFIG,
      acp_operation_support: ACP_SUPPORT_EXPERIMENTAL,
      acp_usage: acpUsage,
      acp_pending_permissions: [PENDING_PERM],
    };
    const siblingAcpHosted: HostedSessionSummary = {
      session_id: "acp-sess-1",
      vendor_session_id: "vendor-acp-sess-1",
      persona: "fiona",
      project: "FerroLoop",
      role: "assistant",
      vendor: "synthetic",
      node_id: "hub-1",
      hosted: true,
      status: "running",
      hydration_dispatched: true,
      session_protocol: "acp_v1_stdio",
    };

    // (a1) Native activeSession with omitted session_protocol alongside sibling ACP route/hosted: zero leakage.
    const nativeOmitted: DiscoveredSessionSummary = {
      id: "native-pty-1",
      source: "route",
      adapter: "synthetic",
      persona: "fiona",
      status: "active",
    };
    expect(
      resolveActiveSessionAcpProps(nativeOmitted, siblingAcpRoute, siblingAcpHosted),
    ).toEqual({
      sessionProtocol: null,
      acpSessionId: null,
      acpTranscriptEpoch: undefined,
      acpConfig: null,
      acpOperationSupport: null,
      acpUsage: null,
      acpPendingPermissions: undefined,
      acpUncertainPermissionFences: [],
      acpUncertainPermissionFencesCount: 0,
    });

    // (a2) Native activeSession with explicit session_protocol: "native" alongside sibling ACP route/hosted: zero leakage.
    const nativeExplicit: DiscoveredSessionSummary = {
      ...nativeOmitted,
      session_protocol: "native",
    };
    expect(
      resolveActiveSessionAcpProps(nativeExplicit, siblingAcpRoute, siblingAcpHosted),
    ).toEqual({
      sessionProtocol: "native",
      acpSessionId: null,
      acpTranscriptEpoch: undefined,
      acpConfig: null,
      acpOperationSupport: null,
      acpUsage: null,
      acpPendingPermissions: undefined,
      acpUncertainPermissionFences: [],
      acpUncertainPermissionFencesCount: 0,
    });

    // (b1) Matching activeRoute.id === activeSession.id resolves all ACP metadata properly.
    const matchingRouteActiveSession: DiscoveredSessionSummary = {
      id: "acp-sess-1",
      source: "route",
      adapter: "synthetic",
      persona: "fiona",
      status: "active",
    };
    expect(
      resolveActiveSessionAcpProps(matchingRouteActiveSession, siblingAcpRoute, null),
    ).toEqual({
      sessionProtocol: "acp_v1_stdio",
      acpSessionId: null,
      acpTranscriptEpoch: undefined,
      acpConfig: ACP_CONFIG,
      acpOperationSupport: ACP_SUPPORT_EXPERIMENTAL,
      acpUsage: acpUsage,
      acpPendingPermissions: [PENDING_PERM],
      acpUncertainPermissionFences: [],
      acpUncertainPermissionFencesCount: 0,
    });

    // (b2) Matching activeHostedSession.session_id === activeSession.id resolves session_protocol.
    expect(
      resolveActiveSessionAcpProps(matchingRouteActiveSession, null, siblingAcpHosted),
    ).toEqual({
      sessionProtocol: "acp_v1_stdio",
      acpSessionId: null,
      acpTranscriptEpoch: undefined,
      acpConfig: null,
      acpOperationSupport: null,
      acpUsage: null,
      acpPendingPermissions: undefined,
      acpUncertainPermissionFences: [],
      acpUncertainPermissionFencesCount: 0,
    });

    // (b3) Matching activeHostedSession.vendor_session_id === activeSession.id resolves session_protocol.
    const vendorMatchedActiveSession: DiscoveredSessionSummary = {
      id: "vendor-acp-sess-1",
      source: "route",
      adapter: "synthetic",
      persona: "fiona",
      status: "active",
    };
    expect(
      resolveActiveSessionAcpProps(vendorMatchedActiveSession, null, siblingAcpHosted),
    ).toEqual({
      sessionProtocol: "acp_v1_stdio",
      acpSessionId: null,
      acpTranscriptEpoch: undefined,
      acpConfig: null,
      acpOperationSupport: null,
      acpUsage: null,
      acpPendingPermissions: undefined,
      acpUncertainPermissionFences: [],
      acpUncertainPermissionFencesCount: 0,
    });
  });

  it("ChatPane with Native protocol never renders acp-permission-banner even if acpPendingPermissions is passed", () => {
    const { rerender } = render(
      <ChatPane
        agentName="fiona"
        agentDisplayName="Fiona"
        adapter="synthetic"
        sessionId="native-pty-1"
        sessionProtocol="native"
        acpPendingPermissions={[PENDING_PERM]}
        authority={OWNER}
      />,
    );
    expect(screen.queryByTestId("acp-permission-banner")).toBeNull();

    rerender(
      <ChatPane
        agentName="fiona"
        agentDisplayName="Fiona"
        adapter="synthetic"
        sessionId="native-pty-1"
        sessionProtocol={null}
        acpPendingPermissions={[PENDING_PERM]}
        authority={OWNER}
      />,
    );
    expect(screen.queryByTestId("acp-permission-banner")).toBeNull();
  });

  it("ChatPane preserves outcome_unknown diagnostic detail when a matching acp.permission_resolved WS frame arrives without detail", async () => {
    const onRespond = vi.fn().mockResolvedValueOnce({
      session_id: "acp-sess-1",
      permission_id: "perm-101",
      outcome: "outcome_unknown",
      detail: "pipe closed after write",
    });
    const ws = makeMockWs();

    render(
      <ChatPane
        agentName="fiona"
        agentDisplayName="Fiona"
        adapter="synthetic"
        sessionId="acp-sess-1"
        sessionProtocol="acp_v1_stdio"
        acpConfig={ACP_CONFIG}
        acpOperationSupport={ACP_SUPPORT_EXPERIMENTAL}
        acpPendingPermissions={[PENDING_PERM]}
        onRespondAcpPermission={onRespond}
        authority={OWNER}
        wsClient={ws}
      />,
    );

    fireEvent.click(screen.getByTestId("acp-perm-allow-once-perm-101"));
    await waitFor(() => expect(onRespond).toHaveBeenCalledWith("perm-101", "allow_once"));

    const outcomeBeforeWs = await screen.findByTestId("acp-permission-outcome-status");
    expect(outcomeBeforeWs).toHaveAttribute("data-outcome", "outcome_unknown");
    expect(outcomeBeforeWs).toHaveTextContent("pipe closed after write");

    // Subsequent matching WS acp.permission_resolved frame without detail must preserve the diagnostic detail.
    act(() => {
      ws.emit("acp", "acp.permission_resolved", {
        session_id: "acp-sess-1",
        permission_id: "perm-101",
        outcome: "outcome_unknown",
      });
    });

    const outcomeAfterWs = screen.getByTestId("acp-permission-outcome-status");
    expect(outcomeAfterWs).toHaveAttribute("data-outcome", "outcome_unknown");
    expect(outcomeAfterWs).toHaveTextContent("pipe closed after write");
  });
});
