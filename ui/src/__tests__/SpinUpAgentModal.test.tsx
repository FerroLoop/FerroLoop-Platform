import { act, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { App } from "../App";
import { HubApiClient } from "../lib/api";
import { formatModelOptionLabel, getVendorModelOptions } from "../components/ChatPane";
import { parseVendorCatalogResponse } from "../api/vendors";
import type { HubWsClient } from "../api/ws";
import {
  resolveSpinUpProject,
  SpinUpAgentModal,
} from "../components/SpinUpAgentModal";
import {
  canonicalizeDefaultRole,
  CREATE_CUSTOM_ROLE_VALUE,
  normalizeRecastRole,
  RECAST_ROLE_OPTIONS,
} from "../components/SettingsModal";
import type {
  EnrolledNode,
  SpinUpSessionRequest,
  SpinUpSessionResponse,
} from "../types/api";
import { TEST_PROJECTS } from "./fixtures/testAgents";
import { stubGoldenRuleSets } from "./fixtures/ruleSets";
import {
  FIRST_LAUNCH_VENDOR,
  chooseAdvanced,
  goldenCatalogJson,
  goldenModelCatalogJson,
  previewedLaunchVendors,
  stubGoldenVendors,
  waitForSpinUpCatalog,
} from "./fixtures/vendors";

describe("SpinUpAgentModal", () => {
  // The vendors, models and efforts come from the Hub's golden vendor catalog (#635).
  let vendorStubs: ReturnType<typeof stubGoldenVendors>;
  beforeEach(() => {
    vendorStubs = stubGoldenVendors();
  });
  afterEach(() => {
    vendorStubs.vendors.mockRestore();
    vendorStubs.catalog.mockRestore();
  });

  it("renders all required inputs with defaults and submits spinUpSession payload", async () => {
    const onSpinUp = vi.fn(
      async (req: SpinUpSessionRequest): Promise<SpinUpSessionResponse> => ({
        session_id: "sess-kacey-99",
        persona: req.persona,
        project: req.project,
        role: req.role,
        vendor: req.vendor,
        model: req.model ?? null,
        node_id: req.node_id ?? "ai-lab-0",
        hosted: Boolean(req.hosted),
        status: "running",
        tmux_target: "kacey:0.0",
        hydration_dispatched: true,
      }),
    );
    const onClose = vi.fn();

    render(
      <SpinUpAgentModal
        isOpen
        onClose={onClose}
        onSpinUp={onSpinUp}
        projects={TEST_PROJECTS}
        defaultNodeId="ai-lab-0"
      />,
    );

    expect(screen.getByTestId("spin-up-agent-modal")).toBeInTheDocument();
    await waitForSpinUpCatalog();

    const personaInput = screen.getByTestId("spin-up-persona-input") as HTMLInputElement;
    const projectSelect = screen.getByTestId("spin-up-project-select") as HTMLSelectElement;
    const roleSelect = screen.getByTestId("spin-up-role-select") as HTMLSelectElement;
    const vendorSelect = screen.getByTestId("spin-up-vendor-select") as HTMLSelectElement;
    const modelInput = screen.getByTestId("spin-up-model-input") as HTMLInputElement;
    const nodeSelect = screen.getByTestId("spin-up-node-select") as HTMLInputElement;
    const hostedCheckbox = screen.getByTestId("spin-up-hosted-checkbox") as HTMLInputElement;

    expect(projectSelect.value).toBe("");
    expect(projectSelect.selectedOptions[0]?.textContent).toBe("Select a project…");
    expect(Array.from(projectSelect.options).map((o) => o.value)).toEqual([
      "",
      ...TEST_PROJECTS.map((p) => p.slug),
    ]);
    expect(roleSelect.value).toBe("assistant");
    expect(
      Array.from(roleSelect.options).map((o) => o.value),
    ).toContain("strategist");
    // The first vendor the Hub's catalog says can launch.
    expect(vendorSelect.value).toBe(FIRST_LAUNCH_VENDOR);
    expect(nodeSelect.value).toBe("ai-lab-0");
    expect(hostedCheckbox.checked).toBe(true);

    // Submitting without persona shows validation error
    fireEvent.click(screen.getByTestId("spin-up-submit-btn"));
    expect(await screen.findByRole("alert")).toHaveTextContent(/persona name/i);
    expect(onSpinUp).not.toHaveBeenCalled();

    fireEvent.change(personaInput, { target: { value: "Kacey" } });

    // Submitting without selecting a project shows validation error
    fireEvent.click(screen.getByTestId("spin-up-submit-btn"));
    expect(await screen.findByRole("alert")).toHaveTextContent(/select a project/i);
    expect(onSpinUp).not.toHaveBeenCalled();

    fireEvent.change(projectSelect, { target: { value: "kaggle-gemma4" } });
    fireEvent.change(roleSelect, { target: { value: "assistant" } });
    fireEvent.change(vendorSelect, { target: { value: "zephyrine" } });
    await waitForSpinUpCatalog();
    fireEvent.change(modelInput, { target: { value: "lumen-large" } });
    fireEvent.change(nodeSelect, { target: { value: "ai-lab-0" } });

    fireEvent.click(screen.getByTestId("spin-up-submit-btn"));

    await waitFor(() => {
      expect(onSpinUp).toHaveBeenCalledWith({
        persona: "kacey",
        project: "kaggle-gemma4",
        role: "assistant",
        vendor: "zephyrine",
        model: "lumen-large",
        // The model's default effort, preselected from the catalog.
        thinking_level: "high",
        permission_preset: "ask",
        node_id: "ai-lab-0",
        hosted: true,
      });
    });
    expect(onClose).toHaveBeenCalled();
  });

  it("omits node_id when Target Node is blank and seeds Target Node from defaultNodeId or the hub node in nodes", async () => {
    const onSpinUp = vi.fn(
      async (req: SpinUpSessionRequest): Promise<SpinUpSessionResponse> => ({
        session_id: "sess-node-test",
        persona: req.persona,
        project: req.project,
        role: req.role,
        vendor: req.vendor,
        model: req.model ?? null,
        node_id: req.node_id ?? "hub-default-node",
        hosted: Boolean(req.hosted),
        status: "running",
        hydration_dispatched: true,
      }),
    );

    const { rerender, unmount } = render(
      <SpinUpAgentModal
        isOpen
        onClose={vi.fn()}
        initialProject="ai-lab-amd"
        projects={TEST_PROJECTS}
        onSpinUp={onSpinUp}
      />,
    );

    const nodeSelect = screen.getByTestId("spin-up-node-select") as HTMLInputElement;
    expect(nodeSelect.value).toBe("");
    expect(nodeSelect.tagName).toBe("SELECT");
    expect(screen.getByRole("option", { name: /hub default/i })).toHaveValue("");

    fireEvent.change(screen.getByTestId("spin-up-persona-input"), {
      target: { value: "kacey" },
    });
    await waitForSpinUpCatalog();
    fireEvent.click(screen.getByTestId("spin-up-submit-btn"));

    await waitFor(() => {
      expect(onSpinUp).toHaveBeenCalledTimes(1);
    });
    expect(onSpinUp.mock.calls[0][0]).toEqual({
      persona: "kacey",
      project: "ai-lab-amd",
      role: "assistant",
      vendor: FIRST_LAUNCH_VENDOR,
      // The default model's default effort, preselected from the catalog.
      thinking_level: "high",
      permission_preset: "ask",
      hosted: true,
    });
    expect("node_id" in onSpinUp.mock.calls[0][0]).toBe(false);

    // Reopen with enrolled nodes (including a hub node) and verify hub node is seeded and submitted
    const nodes: EnrolledNode[] = [
      {
        node_id: "worker-mac-1",
        display_name: "Mac Worker",
        role: "worker",
        hostname: "mac-1",
        os: "macos",
        arch: "aarch64",
        capabilities: [],
        labels: [],
        status: "online",
        enrolled_at_ms: 1000,
        last_seen_at_ms: 2000,
      },
      {
        node_id: "hub-local-0",
        display_name: "Local Hub",
        role: "hub",
        hostname: "hub-local-0",
        os: "linux",
        arch: "x86_64",
        capabilities: [],
        labels: [],
        status: "online",
        enrolled_at_ms: 1000,
        last_seen_at_ms: 2000,
      },
    ];

    rerender(
      <SpinUpAgentModal
        isOpen={false}
        onClose={vi.fn()}
        initialProject="ai-lab-amd"
        projects={TEST_PROJECTS}
        nodes={nodes}
        onSpinUp={onSpinUp}
      />,
    );
    rerender(
      <SpinUpAgentModal
        isOpen
        onClose={vi.fn()}
        initialProject="ai-lab-amd"
        projects={TEST_PROJECTS}
        nodes={nodes}
        onSpinUp={onSpinUp}
      />,
    );

    const seededNodeSelect = screen.getByTestId("spin-up-node-select") as HTMLInputElement;
    expect(seededNodeSelect.value).toBe("hub-local-0");
    const nodeChoices = Array.from((seededNodeSelect as unknown as HTMLSelectElement).options);
    expect(nodeChoices.map((o) => o.value)).toEqual(["", "worker-mac-1", "hub-local-0"]);
    expect(nodeChoices.find((o) => o.value === "worker-mac-1")).toHaveTextContent("Mac Worker");
    expect(nodeChoices.find((o) => o.value === "hub-local-0")).toHaveTextContent("Local Hub");

    fireEvent.change(screen.getByTestId("spin-up-persona-input"), {
      target: { value: "felix" },
    });
    fireEvent.change(seededNodeSelect, { target: { value: "worker-mac-1" } });
    await waitForSpinUpCatalog();
    fireEvent.click(screen.getByTestId("spin-up-submit-btn"));

    await waitFor(() => {
      expect(onSpinUp).toHaveBeenCalledTimes(2);
    });
    expect(onSpinUp.mock.calls[1][0]).toEqual({
      persona: "felix",
      project: "ai-lab-amd",
      role: "assistant",
      vendor: FIRST_LAUNCH_VENDOR,
      thinking_level: "high",
      permission_preset: "ask",
      node_id: "worker-mac-1",
      hosted: true,
    });

    // Explicit defaultNodeId overrides nodes fallback on reopen
    rerender(
      <SpinUpAgentModal
        isOpen={false}
        onClose={vi.fn()}
        projects={TEST_PROJECTS}
        defaultNodeId="custom-hub-host"
        nodes={nodes}
        onSpinUp={onSpinUp}
      />,
    );
    rerender(
      <SpinUpAgentModal
        isOpen
        onClose={vi.fn()}
        projects={TEST_PROJECTS}
        defaultNodeId="custom-hub-host"
        nodes={nodes}
        onSpinUp={onSpinUp}
      />,
    );
    expect(
      (screen.getByTestId("spin-up-node-select") as HTMLInputElement).value,
    ).toBe("custom-hub-host");

    unmount();
  });

  it("offers a native vendor model select and clears a previous vendor model", async () => {
    // Each vendor's models come from its own catalog.
    vendorStubs.catalog.mockImplementation(async (id: string) =>
      parseVendorCatalogResponse(
        id === "zephyrine"
          ? goldenModelCatalogJson(id, { id: "zephyr-mini", label: null, is_default: false })
          : goldenCatalogJson(id),
        id,
      ),
    );
    render(<SpinUpAgentModal isOpen onClose={() => {}} />);
    await waitForSpinUpCatalog();
    const vendor = screen.getByTestId("spin-up-vendor-select");
    const model = screen.getByTestId("spin-up-model-input") as HTMLSelectElement;
    expect(model.tagName).toBe("SELECT");
    expect(model.value).toBe("");
    expect(Array.from(model.options).map((option) => option.value)).toEqual(["", "lumen-large"]);
    fireEvent.change(model, { target: { value: "lumen-large" } });
    expect(model.value).toBe("lumen-large");
    fireEvent.change(vendor, { target: { value: "zephyrine" } });
    expect(model.value).toBe("");
    await waitForSpinUpCatalog();
    expect(Array.from(model.options).map((option) => option.value)).toEqual(["", "zephyr-mini"]);
    expect(Array.from(model.options).some((option) => option.value === "lumen-large")).toBe(false);
  });

  it("selects a node arriving late unless the operator chose the hub default", () => {
    const node: EnrolledNode = { node_id: "late-hub", display_name: "Late Hub", role: "hub", hostname: "late", os: "linux", arch: "x86_64", capabilities: [], labels: [], status: "online", enrolled_at_ms: 1, last_seen_at_ms: 2 };
    const { rerender } = render(<SpinUpAgentModal isOpen onClose={() => {}} />);
    const select = screen.getByTestId("spin-up-node-select") as HTMLSelectElement;
    expect(select.tagName).toBe("SELECT");
    rerender(<SpinUpAgentModal isOpen onClose={() => {}} nodes={[node]} />);
    expect(select.value).toBe("late-hub");
    expect(screen.getByRole("option", { name: "Late Hub" })).toHaveValue("late-hub");
    fireEvent.change(select, { target: { value: "" } });
    rerender(<SpinUpAgentModal isOpen onClose={() => {}} nodes={[node]} defaultNodeId="other" />);
    expect(select.value).toBe("");
  });

  it("clears a node removed from the registry and omits it from the submitted request", async () => {
    const node: EnrolledNode = { node_id: "removed-node", display_name: "Removed Node", role: "hub", hostname: "test", os: "linux", arch: "x86_64", capabilities: [], labels: [], status: "online", enrolled_at_ms: 1, last_seen_at_ms: 2 };
    const onSpinUp = vi.fn(async (req: SpinUpSessionRequest): Promise<SpinUpSessionResponse> => ({ session_id: "fixture", persona: req.persona, project: req.project, role: req.role, vendor: req.vendor, model: req.model ?? null, node_id: req.node_id ?? "", hosted: true, status: "running", hydration_dispatched: true }));
    const common = { isOpen: true, onClose: vi.fn(), initialProject: "ai-lab-amd", projects: TEST_PROJECTS, onSpinUp };
    const { rerender } = render(<SpinUpAgentModal {...common} nodes={[node]} />);
    const select = screen.getByTestId("spin-up-node-select") as HTMLSelectElement;
    expect(select.value).toBe("removed-node");
    rerender(<SpinUpAgentModal {...common} nodes={[]} />);
    expect(select.value).toBe("");
    expect(Array.from(select.options).map((option) => option.value)).toEqual([""]);
    fireEvent.change(screen.getByTestId("spin-up-persona-input"), { target: { value: "fixture-persona" } });
    await waitForSpinUpCatalog();
    fireEvent.change(screen.getByTestId("spin-up-vendor-select"), { target: { value: "zephyrine" } });
    await waitForSpinUpCatalog();
    fireEvent.change(screen.getByTestId("spin-up-model-input"), { target: { value: "lumen-large" } });
    fireEvent.click(screen.getByTestId("spin-up-submit-btn"));
    await waitFor(() => expect(onSpinUp).toHaveBeenCalledTimes(1));
    expect(onSpinUp.mock.calls[0][0]).toMatchObject({ vendor: "zephyrine", model: "lumen-large" });
    expect(onSpinUp.mock.calls[0][0]).not.toHaveProperty("node_id");
  });

  it("clears validation/API errors when closed and reopened", async () => {
    const onClose = vi.fn();
    const { rerender } = render(<SpinUpAgentModal isOpen onClose={onClose} />);

    await waitForSpinUpCatalog();
    fireEvent.click(screen.getByTestId("spin-up-submit-btn"));
    expect(await screen.findByRole("alert")).toHaveTextContent(/persona name/i);

    rerender(<SpinUpAgentModal isOpen={false} onClose={onClose} />);
    rerender(<SpinUpAgentModal isOpen onClose={onClose} />);

    expect(screen.queryByRole("alert")).toBeNull();
  });

  // The spin-up dialog reads its models from the Hub's catalog (#635); Agent Settings (P7) still
  // offers FerroDeck's own model list, which these two tests keep checking.
  const agentSettingsModelOptions = (vendor: string) =>
    getVendorModelOptions(vendor).map((value) => ({
      value,
      label: formatModelOptionLabel(value),
      text: formatModelOptionLabel(value),
    }));

  it("keeps the three real Muse 1.4.14 model IDs and labels in the Agent Settings model list", () => {
    const options = agentSettingsModelOptions("muse");

    expect(options).toEqual([
      {
        value: "muse-wonder-full-1.0",
        label: "Muse Wonder Full (muse-wonder-full-1.0)",
        text: "Muse Wonder Full (muse-wonder-full-1.0)",
      },
      {
        value: "muse-wonder-1.0",
        label: "Muse Wonder (muse-wonder-1.0)",
        text: "Muse Wonder (muse-wonder-1.0)",
      },
      {
        value: "muse-spark-1.3",
        label: "Muse Spark (muse-spark-1.3)",
        text: "Muse Spark (muse-spark-1.3)",
      },
    ]);
  });

  it("offers all 11 default SPIN_UP_ROLES, matching RECAST_ROLE_OPTIONS, and Codex 6.1 models at the top of Codex options", async () => {
    render(<SpinUpAgentModal isOpen onClose={() => {}} />);

    const roleSelect = screen.getByTestId("spin-up-role-select") as HTMLSelectElement;
    const options = Array.from(roleSelect.options);
    expect(options.map(o => o.value).sort()).toEqual(RECAST_ROLE_OPTIONS.map(o => o.value === "lab_manager" ? "lab-manager" : o.value).sort());
    expect(options.map(o => o.textContent)).toEqual(options.map(o => o.textContent).sort((a, b) => (a ?? "").localeCompare(b ?? "")));
    expect(options.find(o => o.value === "assistant")?.textContent).toBe("Software Engineer");

    expect(RECAST_ROLE_OPTIONS).toEqual([
      { value: "director", label: "director" },
      { value: "lead", label: "lead" },
      { value: "assistant", label: "assistant" },
      { value: "lab_manager", label: "lab_manager" },
      { value: "ui-developer", label: "ui-developer" },
      { value: "web-developer", label: "web-developer" },
      { value: "mobile-developer", label: "mobile-developer" },
      { value: "system-developer", label: "system-developer" },
      { value: "data-engineer", label: "data-engineer" },
      { value: "tester", label: "tester" },
      { value: "strategist", label: "strategist" },
      { value: "journalist", label: "journalist" },
    ]);

    expect(canonicalizeDefaultRole("custom:strategist")).toBe("strategist");
    expect(canonicalizeDefaultRole("custom:ui-developer")).toBe("ui-developer");
    expect(canonicalizeDefaultRole("scribe")).toBe("journalist");
    expect(canonicalizeDefaultRole("custom:scribe")).toBe("journalist");
    expect(canonicalizeDefaultRole("lab-manager")).toBe("lab_manager");
    expect(canonicalizeDefaultRole("custom:reviewer")).toBe("custom:reviewer");
    expect(normalizeRecastRole("custom:strategist", "")).toBe("strategist");
    expect(normalizeRecastRole("scribe", "")).toBe("journalist");
    expect(normalizeRecastRole(CREATE_CUSTOM_ROLE_VALUE, "reviewer")).toBe(
      "custom:reviewer",
    );
    expect(normalizeRecastRole(CREATE_CUSTOM_ROLE_VALUE, "scribe")).toBe(
      "journalist",
    );
    expect(normalizeRecastRole(CREATE_CUSTOM_ROLE_VALUE, "strategist")).toBe(
      "strategist",
    );

    const codexOptions = agentSettingsModelOptions("codex");

    expect(codexOptions.slice(0, 2)).toEqual([
      {
        value: "gpt-6.1-terra",
        label: "Codex Terra 6.1 (gpt-6.1-terra)",
        text: "Codex Terra 6.1 (gpt-6.1-terra)",
      },
      {
        value: "gpt-6.1-sol",
        label: "Codex Sol 6.1 (gpt-6.1-sol)",
        text: "Codex Sol 6.1 (gpt-6.1-sol)",
      },
    ]);
  });

  it.each([false, true])("clears transcript and avoids teardown refetches (stale response in flight: %s)", async (holdStaleResponse) => {
    type Phase = "initial" | "pre-submit" | "submitting" | "pending" | "after-success";
    const transcriptFetches: Array<{ phase: Phase; url: string }> = [];
    let phase: Phase = "initial";
    let deferNextTranscript = false;
    let resolveStaleTranscript!: (response: Response) => void;
    const staleTranscript = new Promise<Response>((resolve) => { resolveStaleTranscript = resolve; });
    let resolveDecommission!: (response: Response) => void;
    const decommission = new Promise<Response>((resolve) => { resolveDecommission = resolve; });
    const json = (body: unknown) => new Response(JSON.stringify(body), {
      status: 200,
      headers: { "Content-Type": "application/json" },
    });
    const oldTranscript = () => json({
      turns: [{ index: 0, role: "assistant", content: "Active session turn before teardown", thinking: null, tool_calls: [] }],
      is_busy: true,
    });
    const fetchImpl = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      const method = init?.method ?? "GET";
      if (url.includes("/api/v1/auth/session")) {
        return json({ authenticated: true, authority: { tier: "owner", login: "lmcfarlin" } });
      }
      if (url.endsWith("/api/v1/sessions")) {
        // Discovery remains stale even after the teardown has succeeded.
        return json({ sessions: [{ id: "sess-ferris-live", persona: "ferris", adapter: "claude", status: "running" }] });
      }
      if (url.includes("/api/v1/sessions/") && url.endsWith("/transcript")) {
        transcriptFetches.push({ phase, url });
        if (deferNextTranscript) {
          deferNextTranscript = false;
          return staleTranscript;
        }
        return oldTranscript();
      }
      if (url.endsWith("/api/v1/sessions/sess-ferris-live/decommission") && method === "POST") {
        phase = "pending";
        return decommission;
      }
      if (url.endsWith("/api/v1/projects")) return json({ projects: TEST_PROJECTS });
      return json({});
    });
    const apiClient = new HubApiClient({ fetchImpl: fetchImpl as unknown as typeof fetch });
    const wsStub = {
      setToken: vi.fn(), connect: vi.fn(), disconnect: vi.fn(),
      onStatusChange: () => () => {}, subscribe: () => () => {},
    } as unknown as HubWsClient;

    vi.useFakeTimers();
    let unmount: (() => void) | undefined;
    try {
      await act(async () => { ({ unmount } = render(<App apiClient={apiClient} wsClient={wsStub} />)); });
      expect(screen.getByText("Active session turn before teardown")).toBeInTheDocument();
      expect(transcriptFetches.some((call) => call.phase === "initial")).toBe(true);

      // Foreground refresh is legitimate before submission. In one case the poll
      // completes before submission, so it cannot mask a pending teardown fetch.
      // The other case retains a stale response across successful teardown.
      phase = "pre-submit";
      const beforeFocus = transcriptFetches.length;
      await act(async () => { fireEvent.focus(window); });
      expect(transcriptFetches.length).toBeGreaterThan(beforeFocus);
      deferNextTranscript = holdStaleResponse;
      const beforePoll = transcriptFetches.length;
      await act(async () => { await vi.advanceTimersByTimeAsync(3500); });
      expect(transcriptFetches.length).toBeGreaterThan(beforePoll);
      expect(deferNextTranscript).toBe(false);

      fireEvent.click(screen.getByTestId("agent-settings-btn-ferris"));
      fireEvent.click(screen.getByTestId("open-decommission-modal-btn"));
      fireEvent.click(screen.getByTestId("decommission-teardown-btn"));
      expect(screen.getByTestId("decommission-confirm-dialog")).toBeInTheDocument();
      expect(screen.getByText("Active session turn before teardown")).toBeInTheDocument();
      phase = "submitting";
      await act(async () => { fireEvent.click(screen.getByTestId("decommission-confirm-submit-btn")); });
      expect(phase).toBe("pending");
      await act(async () => {
        await vi.advanceTimersByTimeAsync(5000);
        fireEvent.focus(window);
      });
      await act(async () => {
        await vi.advanceTimersByTimeAsync(50);
        fireEvent(document, new Event("visibilitychange"));
      });
      expect(
        transcriptFetches.filter(
          (call) => call.phase === "submitting" || call.phase === "pending" || call.phase === "after-success",
        ),
      ).toEqual([]);
      expect(screen.getByText("Active session turn before teardown")).toBeInTheDocument();

      phase = "after-success";
      await act(async () => {
        resolveDecommission(json({ session_id: "sess-ferris-live", persona: "ferris", mode: "teardown", status: "decommissioned", unregistered: true, runtime_stopped: true }));
      });
      expect(screen.queryByText("Active session turn before teardown")).toBeNull();
      if (holdStaleResponse) {
        await act(async () => { resolveStaleTranscript(oldTranscript()); });
        expect(screen.queryByText("Active session turn before teardown")).toBeNull();
      }
      await act(async () => {
        await vi.advanceTimersByTimeAsync(5000);
        fireEvent.focus(window);
      });
      await act(async () => {
        await vi.advanceTimersByTimeAsync(50);
        fireEvent(document, new Event("visibilitychange"));
      });
      expect(screen.queryByText("Active session turn before teardown")).toBeNull();
      expect(
        transcriptFetches.filter(
          (call) => call.phase === "submitting" || call.phase === "pending" || call.phase === "after-success",
        ),
      ).toEqual([]);
    } finally {
      unmount?.();
      vi.useRealTimers();
    }
  });

  it("opens from the sidebar + Spin Up button in App and dispatches POST /api/v1/sessions/spin-up", async () => {
    const spinUpCalls: unknown[] = [];

    const fetchImpl = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      const method = init?.method ?? "GET";
      const json = (body: unknown) =>
        new Response(JSON.stringify(body), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        });

      if (url.includes("/api/v1/auth/session")) {
        return json({
          authenticated: true,
          authority: { tier: "owner", login: "lmcfarlin" },
        });
      }
      if (url.endsWith("/api/v1/sessions/spin-up") && method === "POST") {
        const body = JSON.parse(String(init?.body));
        spinUpCalls.push(body);
        return json({
          session_id: "sess-kacey-new",
          persona: body.persona,
          project: body.project,
          role: body.role,
          vendor: body.vendor,
          model: body.model ?? null,
          node_id: body.node_id ?? "ai-lab-0",
          hosted: Boolean(body.hosted),
          status: "running",
          hydration_dispatched: true,
        });
      }
      if (url.endsWith("/api/v1/projects")) {
        return json({ projects: TEST_PROJECTS });
      }
      return json({});
    });

    const apiClient = new HubApiClient({
      fetchImpl: fetchImpl as unknown as typeof fetch,
    });
    const wsStub = {
      setToken: vi.fn(),
      connect: vi.fn(),
      disconnect: vi.fn(),
      onStatusChange: () => () => {},
      subscribe: () => () => {},
    } as unknown as HubWsClient;

    const { unmount } = render(<App apiClient={apiClient} wsClient={wsStub} />);

    const spinUpBtn = await screen.findByTestId("spin-up-agent-btn");
    fireEvent.click(spinUpBtn);

    expect(await screen.findByTestId("spin-up-agent-modal")).toBeInTheDocument();

    fireEvent.change(screen.getByTestId("spin-up-persona-input"), {
      target: { value: "kacey" },
    });
    fireEvent.change(screen.getByTestId("spin-up-project-select"), {
      target: { value: "kaggle-gemma4" },
    });
    await waitForSpinUpCatalog();
    fireEvent.click(screen.getByTestId("spin-up-submit-btn"));

    await waitFor(() => {
      expect(spinUpCalls).toEqual([
        {
          persona: "kacey",
          project: "kaggle-gemma4",
          role: "assistant",
          vendor: FIRST_LAUNCH_VENDOR,
          thinking_level: "high",
          permission_preset: "ask",
          hosted: true,
        },
      ]);
    });
    await waitFor(() => {
      expect(screen.queryByTestId("spin-up-agent-modal")).toBeNull();
    });

    unmount();
  });

  it("re-fetches /api/v1/sessions on window focus, visibilitychange, and agent switch so vendor CLI model changes update RosterSidebar immediately", async () => {
    let currentModel = "claude-opus-5-5";
    let sessionsFetchCount = 0;

    const fetchImpl = vi.fn(async (input: RequestInfo | URL) => {
      const url = String(input);
      const json = (body: unknown) =>
        new Response(JSON.stringify(body), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        });

      if (url.includes("/api/v1/auth/session")) {
        return json({
          authenticated: true,
          authority: { tier: "owner", login: "lmcfarlin" },
        });
      }
      if (url.endsWith("/api/v1/agents")) {
        return json({
          agents: [
            {
              name_key: "ferris",
              display_name: "Ferris",
              project: "FerroLoop",
              role: "lead",
            },
            {
              name_key: "felix",
              display_name: "Felix",
              project: "FerroLoop",
              role: "ui-developer",
            },
          ],
          routes: [
            {
              id: "sess-ferris-live",
              persona: "ferris",
              adapter: "claude",
              model: "claude-opus-5-5",
              status: "running",
            },
          ],
        });
      }
      if (url.endsWith("/api/v1/sessions")) {
        sessionsFetchCount += 1;
        return json({
          sessions: [
            {
              id: "sess-ferris-live",
              persona: "ferris",
              adapter: "claude",
              model: currentModel,
              status: "running",
            },
          ],
        });
      }
      if (url.endsWith("/api/v1/projects")) {
        return json({ projects: TEST_PROJECTS });
      }
      return json({});
    });

    const apiClient = new HubApiClient({
      fetchImpl: fetchImpl as unknown as typeof fetch,
    });
    const wsStub = {
      setToken: vi.fn(),
      connect: vi.fn(),
      disconnect: vi.fn(),
      onStatusChange: () => () => {},
      subscribe: () => () => {},
    } as unknown as HubWsClient;

    const { unmount } = render(<App apiClient={apiClient} wsClient={wsStub} />);

    await waitFor(() => {
      expect(sessionsFetchCount).toBeGreaterThanOrEqual(1);
    });

    fireEvent.click(screen.getByTestId("agent-settings-btn-ferris"));
    expect(await screen.findByTestId("chat-active-model-badge")).toHaveTextContent(
      /claude · claude-opus-5-5/i,
    );

    // Simulate user changing model in Claude CLI to claude-sonnet-5-5 and focusing FerroDeck window
    currentModel = "claude-sonnet-5-5";
    fireEvent(window, new Event("focus"));

    await waitFor(() => {
      expect(screen.getByTestId("chat-active-model-badge")).toHaveTextContent(
        /claude · claude-sonnet-5-5/i,
      );
      expect(
        (screen.getByTestId("session-model-select") as HTMLSelectElement).value,
      ).toBe("claude-sonnet-5-5");
    });

    // Simulate switching agent in RosterSidebar after another model change
    currentModel = "claude-haiku-4-5";
    const beforeSwitchCount = sessionsFetchCount;
    fireEvent.click(screen.getByTestId("agent-row-felix"));

    await waitFor(() => {
      expect(sessionsFetchCount).toBeGreaterThan(beforeSwitchCount);
    });

    fireEvent.click(screen.getByTestId("agent-row-ferris"));
    await waitFor(() => {
      expect(screen.getByTestId("chat-active-model-badge")).toHaveTextContent(
        /claude · claude-haiku-4-5/i,
      );
    });

    unmount();
  });

  it("defaults permission posture to auto, requires explicit choice for bypass, resets on reopen, and surfaces posture rejection errors", async () => {
    const onSpinUp = vi.fn(
      async (req: SpinUpSessionRequest): Promise<SpinUpSessionResponse> => {
        if (req.vendor === "codex" && req.posture === "accept-edits") {
          throw new Error(
            "Unsupported permission posture 'accept-edits' for vendor 'codex'",
          );
        }
        return {
          session_id: "sess-felix-382",
          persona: req.persona,
          project: req.project,
          role: req.role,
          vendor: req.vendor,
          model: req.model ?? null,
          posture: req.posture,
          node_id: req.node_id ?? "ai-lab-0",
          hosted: Boolean(req.hosted),
          status: "running",
          hydration_dispatched: true,
        };
      },
    );
    const onClose = vi.fn();
    // Bypass is offered only with the Hub's rule sets. The vendor is one the permission preview
    // knows, so bypass is sent as a policy.
    const ruleSetsStub = stubGoldenRuleSets();
    vendorStubs.vendors.mockImplementation(async () => previewedLaunchVendors());

    const { rerender, unmount } = render(
      <SpinUpAgentModal
        isOpen
        onClose={onClose}
        initialProject="ferroloop"
        projects={TEST_PROJECTS}
        onSpinUp={onSpinUp}
      />,
    );

    // The posture is an Advanced control (#635 slice E): the catalog's presets come first.
    await waitForSpinUpCatalog();
    chooseAdvanced();
    const postureSelect = screen.getByTestId(
      "spin-up-posture-select",
    ) as HTMLSelectElement;
    expect(postureSelect.value).toBe("auto");
    expect(Array.from(postureSelect.options).map((o) => o.value)).toEqual([
      "ask",
      "accept-edits",
      "auto",
      "plan",
      "bypass",
    ]);

    // Explicitly choose bypass and verify reopening resets back to auto
    await screen.findByTestId("spin-up-compile-receipt");
    fireEvent.change(postureSelect, { target: { value: "bypass" } });
    expect(postureSelect.value).toBe("bypass");

    rerender(
      <SpinUpAgentModal
        isOpen={false}
        onClose={onClose}
        initialProject="ferroloop"
        projects={TEST_PROJECTS}
        onSpinUp={onSpinUp}
      />,
    );
    rerender(
      <SpinUpAgentModal
        isOpen
        onClose={onClose}
        initialProject="ferroloop"
        projects={TEST_PROJECTS}
        onSpinUp={onSpinUp}
      />,
    );

    // Reopening starts at the catalog's default preset again, and Advanced at posture auto.
    await waitForSpinUpCatalog();
    expect(screen.getByTestId("spin-up-preset-option-ask")).toBeChecked();
    expect(screen.queryByTestId("spin-up-posture-select")).toBeNull();
    chooseAdvanced();
    expect(
      (screen.getByTestId("spin-up-posture-select") as HTMLSelectElement).value,
    ).toBe("auto");

    // Surface server error when unsupported vendor+posture is rejected
    fireEvent.change(screen.getByTestId("spin-up-persona-input"), {
      target: { value: "felix" },
    });
    fireEvent.change(screen.getByTestId("spin-up-vendor-select"), {
      target: { value: "codex" },
    });
    // Another vendor starts at its own default preset: Advanced is chosen again.
    await waitForSpinUpCatalog();
    chooseAdvanced();
    const reopenedPostureSelect = screen.getByTestId(
      "spin-up-posture-select",
    ) as HTMLSelectElement;
    fireEvent.change(reopenedPostureSelect, {
      target: { value: "accept-edits" },
    });
    await waitForSpinUpCatalog();
    fireEvent.click(screen.getByTestId("spin-up-submit-btn"));

    expect(await screen.findByRole("alert")).toHaveTextContent(
      /Unsupported permission posture 'accept-edits' for vendor 'codex'/i,
    );
    expect(onClose).not.toHaveBeenCalled();

    // Explicit bypass selection submits posture: "bypass", as a policy the Hub gates
    await screen.findByTestId("spin-up-compile-receipt");
    fireEvent.change(reopenedPostureSelect, {
      target: { value: "bypass" },
    });
    fireEvent.click(screen.getByTestId("spin-up-submit-btn"));

    await waitFor(() => {
      expect(onSpinUp).toHaveBeenLastCalledWith(
        expect.objectContaining({
          persona: "felix",
          vendor: "codex",
          posture: "bypass",
          permission_policy: expect.objectContaining({ posture: "bypass" }),
        }),
      );
    });
    expect(onClose).toHaveBeenCalledTimes(1);

    ruleSetsStub.mockRestore();
    unmount();
  });

  it("normalizes hydration_status in SpinUpAgentModal and renders session-hydration-status-badge in App for unconfirmed, failed, and confirmed states (#383 D2b)", async () => {
    const onSpunUp = vi.fn();
    let nextStatus: "unconfirmed" | "failed" | "confirmed" | undefined =
      undefined;

    const onSpinUp = vi.fn(
      async (req: SpinUpSessionRequest): Promise<SpinUpSessionResponse> => ({
        session_id: `sess-${req.persona}`,
        persona: req.persona,
        project: req.project,
        role: req.role,
        vendor: req.vendor,
        model: req.model ?? null,
        posture: req.posture,
        node_id: req.node_id ?? "ai-lab-0",
        hosted: Boolean(req.hosted),
        status: "running",
        hydration_dispatched: nextStatus !== "failed",
        hydration_status: nextStatus,
      }),
    );

    const { unmount: unmountModal } = render(
      <SpinUpAgentModal
        isOpen
        onClose={vi.fn()}
        initialProject="ferroloop"
        projects={TEST_PROJECTS}
        onSpinUp={onSpinUp}
        onSpunUp={onSpunUp}
      />,
    );

    fireEvent.change(screen.getByTestId("spin-up-persona-input"), {
      target: { value: "fiona" },
    });
    await waitForSpinUpCatalog();
    fireEvent.click(screen.getByTestId("spin-up-submit-btn"));

    await waitFor(() => {
      expect(onSpunUp).toHaveBeenCalledWith(
        expect.objectContaining({
          persona: "fiona",
          hydration_dispatched: true,
          hydration_status: "unconfirmed",
        }),
      );
    });
    const modalHydrationBadge = await screen.findByTestId(
      "spin-up-hydration-status",
    );
    expect(modalHydrationBadge).toHaveAttribute(
      "data-hydration-status",
      "unconfirmed",
    );
    expect(modalHydrationBadge).toHaveAttribute(
      "data-hydration-dispatched",
      "true",
    );
    expect(modalHydrationBadge).toHaveTextContent(
      /Hydration: unconfirmed \(dispatched: true\)/i,
    );
    unmountModal();

    // Verify App session toolbar badge reflects unconfirmed (neutral) and failed (warning) hydration_status
    let spinUpHydrationStatus: "unconfirmed" | "failed" | "confirmed" =
      "unconfirmed";
    let hostedHydrationStatus: "unconfirmed" | "failed" | "confirmed" =
      "unconfirmed";

    const fetchImpl = vi.fn(
      async (input: RequestInfo | URL, init?: RequestInit) => {
        const url = String(input);
        const method = init?.method ?? "GET";
        const json = (body: unknown) =>
          new Response(JSON.stringify(body), {
            status: 200,
            headers: { "Content-Type": "application/json" },
          });

        if (url.includes("/api/v1/auth/session")) {
          return json({
            authenticated: true,
            authority: { tier: "owner", login: "lmcfarlin" },
          });
        }
        if (url.endsWith("/api/v1/agents")) {
          return json({
            agents: [
              {
                name_key: "felix",
                display_name: "Felix",
                project: "FerroLoop",
                role: "ui-developer",
              },
            ],
            routes: [],
          });
        }
        if (url.endsWith("/api/v1/hosted-sessions")) {
          return json({
            sessions: [
              {
                session_id: "claude:felix",
                persona: "felix",
                project: "ferroloop",
                role: "ui-developer",
                vendor: "claude",
                status: "running",
                restart_count: 0,
                hydration_dispatched: hostedHydrationStatus !== "failed",
                hydration_status: hostedHydrationStatus,
              },
            ],
          });
        }
        if (url.endsWith("/api/v1/sessions/spin-up") && method === "POST") {
          const body = JSON.parse(String(init?.body));
          hostedHydrationStatus = spinUpHydrationStatus;
          return json({
            session_id: "claude:felix",
            persona: body.persona,
            project: body.project,
            role: body.role,
            vendor: body.vendor,
            model: body.model ?? null,
            node_id: body.node_id ?? "ai-lab-0",
            hosted: Boolean(body.hosted),
            status: "running",
            hydration_dispatched: spinUpHydrationStatus !== "failed",
            hydration_status: spinUpHydrationStatus,
          });
        }
        if (url.endsWith("/api/v1/projects")) {
        return json({ projects: TEST_PROJECTS });
      }
      return json({});
      },
    );

    const apiClient = new HubApiClient({
      fetchImpl: fetchImpl as unknown as typeof fetch,
    });
    const wsStub = {
      setToken: vi.fn(),
      connect: vi.fn(),
      disconnect: vi.fn(),
      onStatusChange: () => () => {},
      subscribe: () => () => {},
    } as unknown as HubWsClient;

    const { unmount } = render(
      <App
        apiClient={apiClient}
        wsClient={wsStub}
        initialSelectedAgentName="felix"
      />,
    );

    const sessionBadge = await screen.findByTestId(
      "session-hydration-status-badge",
    );
    expect(sessionBadge).toHaveAttribute(
      "data-hydration-status",
      "unconfirmed",
    );
    expect(sessionBadge).toHaveAttribute("data-hydration-dispatched", "true");
    expect(sessionBadge).toHaveTextContent("Hydration: unconfirmed");
    expect(sessionBadge).not.toHaveAttribute("role", "status");

    // Spin up with hydration_status: "failed" and verify warning badge in session view
    spinUpHydrationStatus = "failed";
    fireEvent.click(screen.getByTestId("spin-up-agent-btn"));
    expect(
      await screen.findByTestId("spin-up-agent-modal"),
    ).toBeInTheDocument();
    fireEvent.change(screen.getByTestId("spin-up-persona-input"), {
      target: { value: "felix" },
    });
    fireEvent.change(screen.getByTestId("spin-up-project-select"), {
      target: { value: "ferroloop" },
    });
    fireEvent.click(screen.getByTestId("spin-up-submit-btn"));

    await waitFor(() => {
      const updatedBadge = screen.getByTestId("session-hydration-status-badge");
      expect(updatedBadge).toHaveAttribute("data-hydration-status", "failed");
      expect(updatedBadge).toHaveAttribute(
        "data-hydration-dispatched",
        "false",
      );
      expect(updatedBadge).toHaveAttribute("role", "status");
      expect(updatedBadge).toHaveTextContent("Hydration: failed");
    });

    unmount();
  });

  it("syncs hydration state and preserves or clears node_id/role without hardcoded fallbacks on WebSocket sessions lifecycle events", async () => {
    let hostedSessionsResponse: Array<Record<string, unknown>> = [
      {
        session_id: "claude:felix",
        persona: "felix",
        project: "ferroloop",
        role: "ui-developer",
        vendor: "claude",
        node_id: "worker-gpu-1",
        status: "running",
        restart_count: 0,
        updated_at_ms: 1000,
        hydration_dispatched: true,
        hydration_status: "unconfirmed",
      },
      {
        session_id: "claude:felix-old-decommissioned",
        persona: "felix",
        project: "ferroloop",
        role: "ui-developer",
        vendor: "claude",
        node_id: "worker-gpu-1",
        status: "decommissioned",
        restart_count: 0,
        updated_at_ms: 9999,
        hydration_dispatched: false,
        hydration_status: "failed",
      },
    ];

    const fetchImpl = vi.fn(async (input: RequestInfo | URL) => {
      const url = String(input);
      const json = (body: unknown) =>
        new Response(JSON.stringify(body), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        });

      if (url.includes("/api/v1/auth/session")) {
        return json({
          authenticated: true,
          authority: { tier: "owner", login: "lmcfarlin" },
        });
      }
      if (url.endsWith("/api/v1/agents")) {
        return json({
          agents: [
            {
              name_key: "felix",
              display_name: "Felix",
              project: "FerroLoop",
              role: "ui-developer",
            },
          ],
          routes: [],
        });
      }
      if (url.endsWith("/api/v1/hosted-sessions")) {
        return json({
          sessions: hostedSessionsResponse,
        });
      }
      if (url.endsWith("/api/v1/projects")) {
        return json({ projects: TEST_PROJECTS });
      }
      return json({});
    });

    const apiClient = new HubApiClient({
      fetchImpl: fetchImpl as unknown as typeof fetch,
    });
    const topicSubscribers = new Map<
      string,
      Set<(frame: { event?: string; data?: unknown }) => void>
    >();
    const wsStub = {
      setToken: vi.fn(),
      connect: vi.fn(),
      disconnect: vi.fn(),
      onStatusChange: () => () => {},
      subscribe: (
        topic: string,
        cb: (frame: { event?: string; data?: unknown }) => void,
      ) => {
        if (!topicSubscribers.has(topic)) {
          topicSubscribers.set(topic, new Set());
        }
        topicSubscribers.get(topic)!.add(cb);
        return () => {
          topicSubscribers.get(topic)?.delete(cb);
        };
      },
    } as unknown as HubWsClient;

    const emitSessionsEvent = (event: string, data: Record<string, unknown>) => {
      act(() => {
        for (const cb of topicSubscribers.get("sessions") ?? []) {
          cb({ event, data });
        }
      });
    };

    const { unmount } = render(
      <App
        apiClient={apiClient}
        wsClient={wsStub}
        initialSelectedAgentName="felix"
      />,
    );

    // Initial state: decommissioned record is ignored, running record (unconfirmed) is selected
    const initialBadge = await screen.findByTestId(
      "session-hydration-status-badge",
    );
    expect(initialBadge).toHaveAttribute(
      "data-hydration-status",
      "unconfirmed",
    );
    expect(initialBadge).toHaveAttribute("data-hydration-dispatched", "true");

    // 1. mode === "prepare" is ignored and does not overwrite hydration state
    emitSessionsEvent("session.remodeled", {
      persona: "felix",
      vendor: "codex",
      session_id: "codex:felix",
      mode: "prepare",
      hosted: true,
      hydration_dispatched: false,
      hydration_status: "failed",
    });
    expect(
      screen.getByTestId("session-hydration-status-badge"),
    ).toHaveAttribute("data-hydration-status", "unconfirmed");

    // 2. session.remodeled (mode !== "prepare") updates spunUpByAgent and hostedSessionsByAgent,
    // and activeHydrationStatus prioritizes activeSpunUp over any stale hosted poll
    emitSessionsEvent("session.remodeled", {
      persona: "felix",
      vendor: "codex",
      model: "gpt-5.4",
      session_id: "codex:felix",
      mode: "execute",
      hosted: true,
      hydration_dispatched: false,
      hydration_status: "failed",
    });

    await waitFor(() => {
      const badge = screen.getByTestId("session-hydration-status-badge");
      expect(badge).toHaveAttribute("data-hydration-status", "failed");
      expect(badge).toHaveAttribute("data-hydration-dispatched", "false");
      const workspace = screen.getByTestId("cockpit-workspace");
      expect(workspace).toHaveAttribute(
        "data-active-hosted-node-id",
        "worker-gpu-1",
      );
      expect(workspace).toHaveAttribute(
        "data-active-hosted-role",
        "ui-developer",
      );
    });

    // 3. session.restarted updates hydration status to confirmed
    hostedSessionsResponse = [
      {
        session_id: "codex:felix",
        persona: "felix",
        project: "ferroloop",
        role: "ui-developer",
        vendor: "codex",
        node_id: "worker-gpu-1",
        status: "running",
        restart_count: 1,
        updated_at_ms: 2000,
        hydration_dispatched: true,
        hydration_status: "confirmed",
      },
    ];
    emitSessionsEvent("session.restarted", {
      persona: "felix",
      vendor: "codex",
      session_id: "codex:felix",
      hosted: true,
      hydration_dispatched: true,
      hydration_status: "confirmed",
    });

    await waitFor(() => {
      const badge = screen.getByTestId("session-hydration-status-badge");
      expect(badge).toHaveAttribute("data-hydration-status", "confirmed");
      expect(badge).toHaveAttribute("data-hydration-dispatched", "true");
    });

    // 4. session.decommission clears both spunUpByAgent and hostedSessionsByAgent
    hostedSessionsResponse = [
      {
        session_id: "codex:felix",
        persona: "felix",
        project: "ferroloop",
        role: "ui-developer",
        vendor: "codex",
        node_id: "worker-gpu-1",
        status: "decommissioned",
        restart_count: 1,
        updated_at_ms: 3000,
        hydration_dispatched: true,
        hydration_status: "confirmed",
      },
    ];
    emitSessionsEvent("session.decommission", {
      persona: "felix",
      session_id: "codex:felix",
      status: "decommissioned",
      mode: "teardown",
    });

    await waitFor(() => {
      expect(
        screen.queryByTestId("session-hydration-status-badge"),
      ).not.toBeInTheDocument();
    });

    // 5. Fresh session.spun_up without node_id or role falls back to empty string (not "ai-lab-0" or "assistant")
    hostedSessionsResponse = [];
    emitSessionsEvent("session.spun_up", {
      persona: "felix",
      vendor: "claude",
      session_id: "claude:felix-fresh",
      hosted: true,
      hydration_dispatched: true,
      hydration_status: "unconfirmed",
    });

    await waitFor(() => {
      const workspace = screen.getByTestId("cockpit-workspace");
      expect(workspace).toHaveAttribute("data-active-hosted-node-id", "");
      expect(workspace).toHaveAttribute("data-active-hosted-role", "");
    });

    unmount();
  });

  it("renders plain-text hydration warnings when present and omits them when empty or absent in SpinUpAgentModal and App (#419)", async () => {
    let nextWarnings: string[] | undefined = undefined;
    const onSpunUp = vi.fn();

    const fetchImpl = vi.fn(
      async (input: RequestInfo | URL, init?: RequestInit) => {
        const url = String(input);
        const method = init?.method ?? "GET";
        const json = (body: unknown) =>
          new Response(JSON.stringify(body), {
            status: 200,
            headers: { "Content-Type": "application/json" },
          });

        if (url.endsWith("/api/v1/sessions/spin-up") && method === "POST") {
          const body = JSON.parse(String(init?.body));
          return json({
            ...(nextWarnings !== undefined ? { warnings: nextWarnings } : {}),
            session_id: `sess-${body.persona}`,
            persona: body.persona,
            project: body.project,
            role: body.role,
            vendor: body.vendor,
            model: body.model ?? null,
            posture: body.posture,
            node_id: body.node_id ?? "ai-lab-0",
            hosted: Boolean(body.hosted),
            status: "running",
            hydration_dispatched: true,
            hydration_status: "confirmed",
          });
        }
        if (url.endsWith("/api/v1/projects")) {
        return json({ projects: TEST_PROJECTS });
      }
      return json({});
      },
    );

    const apiClient = new HubApiClient({
      fetchImpl: fetchImpl as unknown as typeof fetch,
    });

    const { unmount: unmountModal } = render(
      <SpinUpAgentModal
        isOpen
        onClose={vi.fn()}
        initialProject="ferroloop"
        projects={TEST_PROJECTS}
        apiClient={apiClient}
        onSpunUp={onSpunUp}
      />,
    );

    // 1. Absent warnings (undefined) -> normalized to [] and no warning list rendered
    nextWarnings = undefined;
    fireEvent.change(screen.getByTestId("spin-up-persona-input"), {
      target: { value: "fiona" },
    });
    await waitForSpinUpCatalog();
    fireEvent.click(screen.getByTestId("spin-up-submit-btn"));

    await waitFor(() => {
      expect(onSpunUp).toHaveBeenCalledWith(
        expect.objectContaining({
          persona: "fiona",
          hydration_status: "confirmed",
          warnings: [],
        }),
      );
    });
    expect(screen.getByTestId("spin-up-hydration-status")).toHaveAttribute(
      "data-hydration-status",
      "confirmed",
    );
    expect(screen.queryByTestId("spin-up-warnings")).not.toBeInTheDocument();

    // 2. Empty warnings ([]) -> no warning list rendered
    nextWarnings = [];
    fireEvent.change(screen.getByTestId("spin-up-persona-input"), {
      target: { value: "feira" },
    });
    fireEvent.click(screen.getByTestId("spin-up-submit-btn"));

    await waitFor(() => {
      expect(onSpunUp).toHaveBeenLastCalledWith(
        expect.objectContaining({
          persona: "feira",
          hydration_status: "confirmed",
          warnings: [],
        }),
      );
    });
    expect(screen.queryByTestId("spin-up-warnings")).not.toBeInTheDocument();

    // 3. Present warnings -> rendered one line per item as plain text, while launch still reads as succeeded
    nextWarnings = [
      "role file not found: looked in /workspace/.agents/roles/FerroLoop/scribe.md",
      "<img src=x onerror=alert(1)> missing project WORKFLOW.md",
    ];
    fireEvent.change(screen.getByTestId("spin-up-persona-input"), {
      target: { value: "felix" },
    });
    fireEvent.click(screen.getByTestId("spin-up-submit-btn"));

    const warningsList = await screen.findByTestId("spin-up-warnings");
    expect(warningsList).toHaveAttribute("role", "status");
    const items = screen.getAllByTestId("spin-up-warning-item");
    expect(items).toHaveLength(2);
    expect(items[0]).toHaveTextContent(
      "role file not found: looked in /workspace/.agents/roles/FerroLoop/scribe.md",
    );
    expect(items[1].textContent).toBe(
      "<img src=x onerror=alert(1)> missing project WORKFLOW.md",
    );
    expect(items[1].querySelector("img")).toBeNull();
    expect(screen.getByTestId("spin-up-hydration-status")).toHaveAttribute(
      "data-hydration-status",
      "confirmed",
    );

    unmountModal();

    // 4. App surfaces spin-up warnings in session-hydration-warnings after modal closes
    let appSpinUpWarnings: string[] | undefined = [
      "cwd is outside project ferroloop",
      "<b>plain text warning</b>",
    ];
    const appFetchImpl = vi.fn(
      async (input: RequestInfo | URL, init?: RequestInit) => {
        const url = String(input);
        const method = init?.method ?? "GET";
        const json = (body: unknown) =>
          new Response(JSON.stringify(body), {
            status: 200,
            headers: { "Content-Type": "application/json" },
          });

        if (url.includes("/api/v1/auth/session")) {
          return json({
            authenticated: true,
            authority: { tier: "owner", login: "lmcfarlin" },
          });
        }
        if (url.endsWith("/api/v1/agents")) {
          return json({
            agents: [
              {
                name_key: "felix",
                display_name: "Felix",
                project: "FerroLoop",
                role: "ui-developer",
              },
            ],
            routes: [],
          });
        }
        if (url.endsWith("/api/v1/hosted-sessions")) {
          return json({ sessions: [] });
        }
        if (url.endsWith("/api/v1/sessions/spin-up") && method === "POST") {
          const body = JSON.parse(String(init?.body));
          return json({
            ...(appSpinUpWarnings !== undefined
              ? { warnings: appSpinUpWarnings }
              : {}),
            session_id: "claude:felix",
            persona: body.persona,
            project: body.project,
            role: body.role,
            vendor: body.vendor,
            model: body.model ?? null,
            node_id: body.node_id ?? "ai-lab-0",
            hosted: Boolean(body.hosted),
            status: "running",
            hydration_dispatched: true,
            hydration_status: "confirmed",
          });
        }
        if (url.endsWith("/api/v1/projects")) {
        return json({ projects: TEST_PROJECTS });
      }
      return json({});
      },
    );

    const appApiClient = new HubApiClient({
      fetchImpl: appFetchImpl as unknown as typeof fetch,
    });
    const wsStub = {
      setToken: vi.fn(),
      connect: vi.fn(),
      disconnect: vi.fn(),
      onStatusChange: () => () => {},
      subscribe: () => () => {},
    } as unknown as HubWsClient;

    const { unmount: unmountApp } = render(
      <App
        apiClient={appApiClient}
        wsClient={wsStub}
        initialSelectedAgentName="felix"
      />,
    );

    fireEvent.click(await screen.findByTestId("spin-up-agent-btn"));
    expect(
      await screen.findByTestId("spin-up-agent-modal"),
    ).toBeInTheDocument();
    fireEvent.change(screen.getByTestId("spin-up-persona-input"), {
      target: { value: "felix" },
    });
    fireEvent.change(screen.getByTestId("spin-up-project-select"), {
      target: { value: "ferroloop" },
    });
    fireEvent.click(screen.getByTestId("spin-up-submit-btn"));

    const sessionWarnings = await screen.findByTestId(
      "session-hydration-warnings",
    );
    expect(sessionWarnings).toHaveAttribute("role", "status");
    const sessionWarningItems = screen.getAllByTestId(
      "session-hydration-warning-item",
    );
    expect(sessionWarningItems).toHaveLength(2);
    expect(sessionWarningItems[0]).toHaveTextContent(
      "cwd is outside project ferroloop",
    );
    expect(sessionWarningItems[1].textContent).toBe("<b>plain text warning</b>");
    expect(sessionWarningItems[1].querySelector("b")).toBeNull();
    expect(
      screen.getByTestId("session-hydration-status-badge"),
    ).toHaveAttribute("data-hydration-status", "confirmed");

    // Spin up again with absent warnings -> banner clears
    appSpinUpWarnings = undefined;
    fireEvent.click(screen.getByTestId("spin-up-agent-btn"));
    fireEvent.change(await screen.findByTestId("spin-up-persona-input"), {
      target: { value: "felix" },
    });
    fireEvent.change(screen.getByTestId("spin-up-project-select"), {
      target: { value: "ferroloop" },
    });
    fireEvent.click(screen.getByTestId("spin-up-submit-btn"));

    await waitFor(() => {
      expect(
        screen.queryByTestId("session-hydration-warnings"),
      ).not.toBeInTheDocument();
    });

    unmountApp();
  });

  it("leaves project unselected unless initialProject matches a listed slug, keeps project unselected when projects arrives asynchronously without initialProject, and allows selecting options[0]", async () => {
    expect(resolveSpinUpProject(null, [])).toBe("");
    expect(resolveSpinUpProject(undefined, [])).toBe("");
    expect(resolveSpinUpProject("ferroloop", [])).toBe("");
    expect(resolveSpinUpProject(undefined, TEST_PROJECTS)).toBe("");
    expect(resolveSpinUpProject(null, TEST_PROJECTS)).toBe("");
    expect(resolveSpinUpProject("", TEST_PROJECTS)).toBe("");
    expect(resolveSpinUpProject("all", TEST_PROJECTS)).toBe("");
    expect(resolveSpinUpProject("Sonora", TEST_PROJECTS)).toBe("sonora");
    expect(resolveSpinUpProject("FerroLoop", TEST_PROJECTS)).toBe("ferroloop");
    expect(resolveSpinUpProject("nonexistent-project", TEST_PROJECTS)).toBe("");
    expect(resolveSpinUpProject("ai", TEST_PROJECTS)).toBe("");

    const onSpinUp = vi.fn(
      async (req: SpinUpSessionRequest): Promise<SpinUpSessionResponse> => ({
        session_id: "sess-felix-1",
        persona: req.persona,
        project: req.project,
        role: req.role,
        vendor: req.vendor,
        model: req.model ?? null,
        node_id: req.node_id ?? "ai-lab-0",
        hosted: Boolean(req.hosted),
        status: "running",
        hydration_dispatched: true,
      }),
    );

    // 1. Omitted initialProject + async arrival of projects: stays "" (does not jump to options[0]),
    //    renders "Select a project…" placeholder, blocks submit until chosen, and selecting options[0] works.
    const { rerender, unmount } = render(
      <SpinUpAgentModal
        isOpen
        onClose={vi.fn()}
        projects={[]}
        onSpinUp={onSpinUp}
      />,
    );

    const projectSelect = screen.getByTestId(
      "spin-up-project-select",
    ) as HTMLSelectElement;
    expect(projectSelect.value).toBe("");
    expect(Array.from(projectSelect.options).map((o) => o.value)).toEqual([""]);

    rerender(
      <SpinUpAgentModal
        isOpen
        onClose={vi.fn()}
        projects={TEST_PROJECTS}
        onSpinUp={onSpinUp}
      />,
    );

    expect(projectSelect.value).toBe("");
    expect(projectSelect.selectedOptions[0]?.textContent).toBe(
      "Select a project…",
    );
    expect(Array.from(projectSelect.options).map((o) => o.value)).toEqual([
      "",
      ...TEST_PROJECTS.map((p) => p.slug),
    ]);

    fireEvent.change(screen.getByTestId("spin-up-persona-input"), {
      target: { value: "felix" },
    });
    await waitForSpinUpCatalog();
    fireEvent.click(screen.getByTestId("spin-up-submit-btn"));

    expect(await screen.findByRole("alert")).toHaveTextContent(
      /select a project/i,
    );
    expect(onSpinUp).not.toHaveBeenCalled();

    // Selecting options[0] ("ai-lab-amd") explicitly works and submits
    fireEvent.change(projectSelect, {
      target: { value: TEST_PROJECTS[0].slug },
    });
    expect(projectSelect.value).toBe("ai-lab-amd");
    fireEvent.click(screen.getByTestId("spin-up-submit-btn"));

    await waitFor(() => {
      expect(onSpinUp).toHaveBeenCalledWith(
        expect.objectContaining({
          persona: "felix",
          project: "ai-lab-amd",
        }),
      );
    });

    // 2. Matching initialProject resolves immediately when projects is populated on open
    rerender(
      <SpinUpAgentModal
        isOpen={false}
        onClose={vi.fn()}
        initialProject="FerroLoop"
        projects={TEST_PROJECTS}
        onSpinUp={onSpinUp}
      />,
    );
    rerender(
      <SpinUpAgentModal
        isOpen
        onClose={vi.fn()}
        initialProject="FerroLoop"
        projects={TEST_PROJECTS}
        onSpinUp={onSpinUp}
      />,
    );
    expect(
      (screen.getByTestId("spin-up-project-select") as HTMLSelectElement).value,
    ).toBe("ferroloop");

    // 3. Matching initialProject with initially empty projects resolves when projects arrives asynchronously
    rerender(
      <SpinUpAgentModal
        isOpen={false}
        onClose={vi.fn()}
        initialProject="Sonora"
        projects={[]}
        onSpinUp={onSpinUp}
      />,
    );
    rerender(
      <SpinUpAgentModal
        isOpen
        onClose={vi.fn()}
        initialProject="Sonora"
        projects={[]}
        onSpinUp={onSpinUp}
      />,
    );

    const asyncProjectSelect = screen.getByTestId(
      "spin-up-project-select",
    ) as HTMLSelectElement;
    expect(asyncProjectSelect.value).toBe("");

    fireEvent.change(screen.getByTestId("spin-up-persona-input"), {
      target: { value: "sonya" },
    });
    await waitForSpinUpCatalog();
    fireEvent.click(screen.getByTestId("spin-up-submit-btn"));
    expect(await screen.findByRole("alert")).toHaveTextContent(
      /select a project/i,
    );
    expect(onSpinUp).toHaveBeenCalledTimes(1);

    rerender(
      <SpinUpAgentModal
        isOpen
        onClose={vi.fn()}
        initialProject="Sonora"
        projects={TEST_PROJECTS}
        onSpinUp={onSpinUp}
      />,
    );

    await waitFor(() => {
      expect(asyncProjectSelect.value).toBe("sonora");
    });

    fireEvent.click(screen.getByTestId("spin-up-submit-btn"));
    await waitFor(() => {
      expect(onSpinUp).toHaveBeenLastCalledWith(
        expect.objectContaining({
          persona: "sonya",
          project: "sonora",
        }),
      );
    });

    // 4. Unknown initialProject stays unselected even when projects is populated
    rerender(
      <SpinUpAgentModal
        isOpen={false}
        onClose={vi.fn()}
        initialProject="unknown-proj"
        projects={TEST_PROJECTS}
        onSpinUp={onSpinUp}
      />,
    );
    rerender(
      <SpinUpAgentModal
        isOpen
        onClose={vi.fn()}
        initialProject="unknown-proj"
        projects={TEST_PROJECTS}
        onSpinUp={onSpinUp}
      />,
    );

    expect(
      (screen.getByTestId("spin-up-project-select") as HTMLSelectElement).value,
    ).toBe("");

    unmount();
  });
});
