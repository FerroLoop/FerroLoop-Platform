// @vitest-environment jsdom
import { act, cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { HubApiClient, HubApiError } from "../api/client";
import { effectsRecord } from "../api/ruleSets";
import { parseVendorCatalogResponse, parseVendorsResponse } from "../api/vendors";
import {
  NO_PERMISSION_PREVIEW,
  SPIN_UP_LAST_VENDOR_STORAGE_KEY,
  SpinUpAgentModal,
  compileUniversalPermissions,
  ruleSetFor,
  spinUpVendorOptions,
} from "../components/SpinUpAgentModal";
import type { SpinUpSessionRequest, SpinUpSessionResponse } from "../types/api";
import { goldenRuleSets, stubGoldenRuleSets } from "./fixtures/ruleSets";
import { TEST_PROJECTS } from "./fixtures/testAgents";
import {
  FIRST_LAUNCH_VENDOR,
  GOLDEN_CATALOG,
  GOLDEN_LAUNCH_VENDORS,
  GOLDEN_STALE_CATALOG,
  LAUNCHABLE_VENDOR_IDS,
  goldenCatalogJson,
  goldenLaunchVendors,
  goldenModelCatalogJson,
  chooseAdvanced,
  launchVendors,
  stubGoldenVendors,
} from "./fixtures/vendors";

beforeEach(() => {
  stubGoldenRuleSets();
});

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

function renderDialog(fail = false, apiClient?: HubApiClient) {
  const onSpinUp = vi.fn(
    async (req: SpinUpSessionRequest): Promise<SpinUpSessionResponse> => {
      if (fail) throw new Error("spin-up refused");
      return {
      session_id: "fixture",
      persona: req.persona,
      project: req.project,
      role: req.role,
      vendor: req.vendor,
      model: req.model ?? null,
      node_id: "",
      hosted: true,
      status: "running",
      hydration_dispatched: true,
      };
    },
  );
  render(
    <SpinUpAgentModal
      isOpen
      onClose={vi.fn()}
      initialProject="ai-lab-amd"
      projects={TEST_PROJECTS}
      onSpinUp={onSpinUp}
      apiClient={apiClient}
    />,
  );
  fireEvent.change(screen.getByTestId("spin-up-persona-input"), {
    target: { value: "fixture-persona" },
  });
  return onSpinUp;
}

const vendorSelect = () => screen.getByTestId("spin-up-vendor-select") as HTMLSelectElement;
const modelSelect = () => screen.getByTestId("spin-up-model-input") as HTMLSelectElement;
const effortSelect = () => screen.getByTestId("spin-up-effort-select") as HTMLSelectElement;
const windowSelect = () => screen.getByTestId("spin-up-window-select") as HTMLSelectElement;
const submit = () => screen.getByTestId("spin-up-submit-btn") as HTMLButtonElement;
const options = (select: HTMLSelectElement) =>
  Array.from(select.options).map((o) => [o.value, o.textContent]);

/** Wait until the vendor list and the selected vendor's catalog are loaded. */
async function catalogLoaded() {
  await screen.findByTestId("spin-up-catalog-source");
  await waitFor(() => expect(submit()).toBeEnabled());
}

describe("spin-up dialog from the Hub's vendor catalog (#635)", () => {
  const remoteVendors = (googleRemoteControl?: boolean) =>
    parseVendorsResponse({
      vendors: [
        {
          id: "antigravity",
          label: "Antigravity",
          colour: "indigo",
          capabilities: ["launch"],
          google_remote_control: googleRemoteControl,
        },
      ],
    }).vendors;

  it.each([true, false, undefined])(
    "shows configured Antigravity Remote Control (%s)",
    async (enabled) => {
      const { vendors } = stubGoldenVendors();
      vendors.mockResolvedValue(remoteVendors(enabled));
      renderDialog();
      await catalogLoaded();
      if (enabled === undefined) {
        expect(screen.queryByTestId("spin-up-remote-control")).toBeNull();
      } else {
        expect(screen.getByTestId("spin-up-remote-control")).toHaveTextContent(
          enabled ? "Google Remote Control enabled" : "Google Remote Control disabled",
        );
      }
    },
  );

  it("reads Remote Control again when reopened and never discloses the earlier value", async () => {
    const { vendors } = stubGoldenVendors();
    vendors.mockResolvedValueOnce(remoteVendors(true));
    const dialog = (isOpen: boolean) => <SpinUpAgentModal isOpen={isOpen} onClose={vi.fn()} />;
    const { rerender } = render(dialog(true));
    expect(await screen.findByTestId("spin-up-remote-control")).toHaveTextContent(
      "Google Remote Control enabled",
    );

    rerender(dialog(false));
    let finish!: (vendors: ReturnType<typeof remoteVendors>) => void;
    vendors.mockImplementationOnce(() => new Promise((resolve) => { finish = resolve; }));
    rerender(dialog(true));
    await waitFor(() => expect(vendors).toHaveBeenCalledTimes(2));
    expect(screen.queryByTestId("spin-up-remote-control")).toBeNull();
    await act(async () => finish(remoteVendors(false)));
    expect(await screen.findByTestId("spin-up-remote-control")).toHaveTextContent(
      "Google Remote Control disabled",
    );

    rerender(dialog(false));
    vendors.mockRejectedValueOnce(new Error("Hub paused for restart"));
    rerender(dialog(true));
    await screen.findByText("Vendors unavailable: Hub paused for restart");
    expect(screen.queryByTestId("spin-up-remote-control")).toBeNull();
  });

  it("offers only the vendors whose catalog says they can launch, with the Hub's labels", async () => {
    // The fixture is the Hub's golden list, parsed as the client parses it.
    expect(goldenLaunchVendors()).toEqual(JSON.parse(GOLDEN_LAUNCH_VENDORS).vendors);
    expect(spinUpVendorOptions(goldenLaunchVendors())).toEqual([
      { value: "aurelith", label: "Aurelith Code" },
      { value: "zephyrine", label: "Zephyrine CLI" },
    ]);
    // A blank label shows the id.
    const blank = parseVendorsResponse({
      vendors: [{ id: "quillfast", label: " ", colour: "teal", capabilities: ["launch"] }],
    }).vendors;
    expect(spinUpVendorOptions(blank)).toEqual([{ value: "quillfast", label: "quillfast" }]);

    stubGoldenVendors();
    renderDialog();
    await catalogLoaded();
    expect(options(vendorSelect())).toEqual([
      ["aurelith", "Aurelith Code"],
      ["zephyrine", "Zephyrine CLI"],
    ]);
    expect(vendorSelect().value).toBe(FIRST_LAUNCH_VENDOR);
    // The #72 provider selector is gone; the catalog's permission presets are offered (slice E).
    expect(screen.queryByTestId("spin-up-local-provider-select")).toBeNull();
    expect(screen.getByTestId("spin-up-preset-option-ask")).toBeChecked();
  });

  it("offers the catalog's models with the default marked, and its efforts with labels and default", async () => {
    stubGoldenVendors();
    renderDialog();
    await catalogLoaded();
    expect(options(modelSelect())).toEqual([
      ["", "Vendor default"],
      ["lumen-large", "Lumen Large (default)"],
    ]);
    expect(modelSelect().value).toBe("");
    // No model chosen: the efforts of the default model; it requires one, so no vendor default.
    expect(options(effortSelect())).toEqual([
      ["low", "Low"],
      ["high", "High (default)"],
    ]);
    expect(effortSelect().value).toBe("high");
  });

  it("shows the id of an effort without a label, and offers the vendor default when none is set", async () => {
    stubGoldenVendors({
      [FIRST_LAUNCH_VENDOR]: goldenModelCatalogJson(FIRST_LAUNCH_VENDOR, {
        efforts: [{ id: "minimal", label: "Minimal" }, { id: "xhigh" }],
        default_effort: null,
        effort_required: false,
      }),
    });
    renderDialog();
    await catalogLoaded();
    expect(options(effortSelect())).toEqual([
      ["", "Vendor default"],
      ["minimal", "Minimal"],
      ["xhigh", "xhigh"],
    ]);
    expect(effortSelect().value).toBe("");
  });

  it("hides the effort control when the model lists no efforts, and the window control without windows", async () => {
    stubGoldenVendors({
      [FIRST_LAUNCH_VENDOR]: goldenModelCatalogJson(FIRST_LAUNCH_VENDOR, {
        efforts: [],
        default_effort: null,
        effort_required: false,
        selectable_windows: [],
      }),
    });
    const onSpinUp = renderDialog();
    await catalogLoaded();
    expect(screen.queryByTestId("spin-up-effort-select")).toBeNull();
    expect(screen.queryByTestId("spin-up-window-select")).toBeNull();
    fireEvent.click(submit());
    await waitFor(() => expect(onSpinUp).toHaveBeenCalledTimes(1));
    expect(onSpinUp.mock.calls[0][0]).toEqual({
      persona: "fixture-persona",
      project: "ai-lab-amd",
      role: "assistant",
      vendor: FIRST_LAUNCH_VENDOR,
      permission_preset: "ask",
      hosted: true,
    });
  });

  it("hides the effort control when no model is chosen and the catalog marks no default model", async () => {
    stubGoldenVendors({
      [FIRST_LAUNCH_VENDOR]: goldenModelCatalogJson(FIRST_LAUNCH_VENDOR, { is_default: false }),
    });
    renderDialog();
    await catalogLoaded();
    expect(options(modelSelect())).toEqual([
      ["", "Vendor default"],
      ["lumen-large", "Lumen Large"],
    ]);
    expect(screen.queryByTestId("spin-up-effort-select")).toBeNull();
    fireEvent.change(modelSelect(), { target: { value: "lumen-large" } });
    expect(effortSelect().value).toBe("high");
  });

  it("offers the model's selectable context windows, the Hub's default first", async () => {
    stubGoldenVendors();
    renderDialog();
    await catalogLoaded();
    expect(options(windowSelect())).toEqual([
      ["", "Default"],
      ["200000", "200K tokens (model default)"],
      ["1000000", "1M tokens"],
    ]);
    expect(windowSelect().value).toBe("");
  });

  it("notes where the model list came from, and a stale catalog's error", async () => {
    const stale = JSON.parse(GOLDEN_STALE_CATALOG);
    stubGoldenVendors({
      aurelith: goldenCatalogJson("aurelith"),
      zephyrine: { ...stale, vendor: "zephyrine" },
    });
    renderDialog();
    await catalogLoaded();
    expect(screen.getByTestId("spin-up-catalog-source")).toHaveTextContent(
      /^Models: read from the vendor's cache file$/,
    );
    fireEvent.change(vendorSelect(), { target: { value: "zephyrine" } });
    await waitFor(() =>
      expect(screen.getByTestId("spin-up-catalog-source")).toHaveTextContent(
        "Models: read from the vendor's cache file · may be out of date · last read failed: " +
          "the vendor catalog could not be read; the Owner can see why",
      ),
    );
  });

  it("names a built-in and a live model list", async () => {
    const source = (s: string) => ({ source: s, observed_at_ms: null, max_age_ms: null });
    stubGoldenVendors({
      aurelith: goldenCatalogJson("aurelith", { models_source: source("built_in") }),
      zephyrine: goldenCatalogJson("zephyrine", { models_source: source("live") }),
    });
    renderDialog();
    await catalogLoaded();
    expect(screen.getByTestId("spin-up-catalog-source")).toHaveTextContent(
      /^Models: built-in list$/,
    );
    fireEvent.change(vendorSelect(), { target: { value: "zephyrine" } });
    await waitFor(() =>
      expect(screen.getByTestId("spin-up-catalog-source")).toHaveTextContent(
        /^Models: read from the vendor$/,
      ),
    );
  });

  it("sends the chosen vendor, model, effort and window exactly", async () => {
    stubGoldenVendors();
    const onSpinUp = renderDialog();
    await catalogLoaded();
    fireEvent.change(vendorSelect(), { target: { value: "zephyrine" } });
    await catalogLoaded();
    fireEvent.change(modelSelect(), { target: { value: "lumen-large" } });
    fireEvent.change(effortSelect(), { target: { value: "low" } });
    fireEvent.change(windowSelect(), { target: { value: "1000000" } });
    fireEvent.click(submit());
    await waitFor(() => expect(onSpinUp).toHaveBeenCalledTimes(1));
    expect(onSpinUp.mock.calls[0][0]).toEqual({
      persona: "fixture-persona",
      project: "ai-lab-amd",
      role: "assistant",
      vendor: "zephyrine",
      model: "lumen-large",
      thinking_level: "low",
      context_window: 1000000,
      permission_preset: "ask",
      hosted: true,
    });
  });

  it("sends the default effort with no model, and drops a model choice on a vendor change", async () => {
    stubGoldenVendors();
    const onSpinUp = renderDialog();
    await catalogLoaded();
    fireEvent.change(modelSelect(), { target: { value: "lumen-large" } });
    fireEvent.change(effortSelect(), { target: { value: "low" } });
    fireEvent.change(vendorSelect(), { target: { value: "zephyrine" } });
    await catalogLoaded();
    expect(modelSelect().value).toBe("");
    expect(effortSelect().value).toBe("high");
    fireEvent.click(submit());
    await waitFor(() => expect(onSpinUp).toHaveBeenCalledTimes(1));
    expect(onSpinUp.mock.calls[0][0]).toEqual({
      persona: "fixture-persona",
      project: "ai-lab-amd",
      role: "assistant",
      vendor: "zephyrine",
      thinking_level: "high",
      permission_preset: "ask",
      hosted: true,
    });
  });

  it("cannot spin up while the vendor list loads, and guesses no vendor", async () => {
    stubGoldenVendors().vendors.mockImplementation(() => new Promise(() => {}));
    const onSpinUp = renderDialog();
    await waitFor(() =>
      expect(screen.getByTestId("spin-up-vendor-status")).toHaveTextContent(
        "Loading vendors from the Hub…",
      ),
    );
    expect(options(vendorSelect())).toEqual([["", "Loading vendors…"]]);
    expect(vendorSelect()).toBeDisabled();
    expect(submit()).toBeDisabled();
    fireEvent.submit(screen.getByTestId("spin-up-agent-modal").querySelector("form")!);
    expect(await screen.findByText("The vendor list is still loading.")).toBeInTheDocument();
    expect(onSpinUp).not.toHaveBeenCalled();
  });

  it("cannot spin up after the vendor list fails, and spins up after a retry", async () => {
    const { vendors } = stubGoldenVendors();
    vendors.mockRejectedValueOnce(new Error("Hub unreachable"));
    const onSpinUp = renderDialog();
    const status = await screen.findByText("Vendors unavailable: Hub unreachable");
    expect(status.closest("[role=alert]")).not.toBeNull();
    expect(options(vendorSelect())).toEqual([["", "Vendors unavailable"]]);
    expect(submit()).toBeDisabled();
    fireEvent.submit(screen.getByTestId("spin-up-agent-modal").querySelector("form")!);
    expect(
      await screen.findByText("The vendor list could not be loaded: Hub unreachable"),
    ).toBeInTheDocument();
    expect(onSpinUp).not.toHaveBeenCalled();

    fireEvent.click(screen.getByTestId("spin-up-vendor-retry-btn"));
    await catalogLoaded();
    fireEvent.click(submit());
    await waitFor(() => expect(onSpinUp).toHaveBeenCalledTimes(1));
    expect(onSpinUp.mock.calls[0][0]).toMatchObject({ vendor: FIRST_LAUNCH_VENDOR });
  });

  it.each([
    ["no vendor can launch", () => goldenLaunchVendors().filter((v) => !v.capabilities.includes("launch"))],
    ["the Hub lists no vendor", () => []],
  ])("cannot spin up when %s, and guesses no vendor", async (_, list) => {
    const stubs = stubGoldenVendors();
    stubs.vendors.mockResolvedValue(list());
    // Not even the remembered vendor is guessed.
    window.localStorage.setItem(SPIN_UP_LAST_VENDOR_STORAGE_KEY, "zephyrine");
    const onSpinUp = renderDialog();
    await waitFor(() =>
      expect(screen.getByTestId("spin-up-vendor-status")).toHaveTextContent(
        "The Hub offers no vendor that can launch.",
      ),
    );
    expect(options(vendorSelect())).toEqual([["", "No vendor can launch"]]);
    expect(submit()).toBeDisabled();
    fireEvent.submit(screen.getByTestId("spin-up-agent-modal").querySelector("form")!);
    expect(
      await within(screen.getByTestId("spin-up-agent-modal")).findByRole("alert"),
    ).toHaveTextContent("The Hub offers no vendor that can launch.");
    await new Promise((resolve) => setTimeout(resolve, 20));
    expect(stubs.catalog).not.toHaveBeenCalled();
    expect(onSpinUp).not.toHaveBeenCalled();
  });

  it("cannot spin up while the vendor's catalog loads or after it fails", async () => {
    const { catalog } = stubGoldenVendors();
    let fail!: (err: Error) => void;
    catalog.mockImplementation(
      () =>
        new Promise((_, reject) => {
          fail = reject;
        }),
    );
    const onSpinUp = renderDialog();
    await waitFor(() =>
      expect(screen.getByTestId("spin-up-vendor-status")).toHaveTextContent("Loading models…"),
    );
    expect(vendorSelect().value).toBe(FIRST_LAUNCH_VENDOR);
    expect(submit()).toBeDisabled();
    fail(new Error("catalog down"));
    const status = await screen.findByText("Models unavailable: catalog down");
    expect(status.closest("[role=alert]")).not.toBeNull();
    expect(submit()).toBeDisabled();
    fireEvent.submit(screen.getByTestId("spin-up-agent-modal").querySelector("form")!);
    expect(
      await within(screen.getByTestId("spin-up-agent-modal")).findByText(
        "The vendor's models could not be loaded: catalog down",
      ),
    ).toBeInTheDocument();
    expect(onSpinUp).not.toHaveBeenCalled();
  });

  it("reads the vendors only while the dialog is open", async () => {
    const { vendors } = stubGoldenVendors();
    const { rerender } = render(<SpinUpAgentModal isOpen={false} onClose={vi.fn()} />);
    await Promise.resolve();
    expect(vendors).not.toHaveBeenCalled();
    rerender(<SpinUpAgentModal isOpen onClose={vi.fn()} apiClient={new HubApiClient()} />);
    await waitFor(() => expect(vendors).toHaveBeenCalledTimes(1));
  });
});

describe("spin-up dialog remembers the last vendor used (#635)", () => {
  const saved = () => window.localStorage.getItem(SPIN_UP_LAST_VENDOR_STORAGE_KEY);

  it("selects the first launchable vendor when no vendor is saved", async () => {
    stubGoldenVendors();
    expect(saved()).toBeNull();
    renderDialog();
    await catalogLoaded();
    expect(vendorSelect().value).toBe(FIRST_LAUNCH_VENDOR);
  });

  it("selects the saved vendor while the Hub offers it for launch", async () => {
    stubGoldenVendors();
    window.localStorage.setItem(SPIN_UP_LAST_VENDOR_STORAGE_KEY, "zephyrine");
    const onSpinUp = renderDialog();
    await catalogLoaded();
    expect(vendorSelect().value).toBe("zephyrine");
    fireEvent.click(submit());
    await waitFor(() => expect(onSpinUp).toHaveBeenCalledTimes(1));
    expect(onSpinUp.mock.calls[0][0]).toMatchObject({ vendor: "zephyrine" });
  });

  it.each([
    ["a vendor that cannot launch", "lumenfall"],
    ["a vendor the Hub does not list", "retired-vendor"],
  ])("selects and sends the first launchable vendor when the saved one is %s", async (_, savedVendor) => {
    const { catalog } = stubGoldenVendors();
    window.localStorage.setItem(SPIN_UP_LAST_VENDOR_STORAGE_KEY, savedVendor);
    const onSpinUp = renderDialog();
    await catalogLoaded();
    expect(vendorSelect().value).toBe(FIRST_LAUNCH_VENDOR);
    fireEvent.click(submit());
    await waitFor(() => expect(onSpinUp).toHaveBeenCalledTimes(1));
    expect(onSpinUp.mock.calls[0][0].vendor).toBe(FIRST_LAUNCH_VENDOR);
    expect(catalog.mock.calls.map(([id]) => id)).toEqual([FIRST_LAUNCH_VENDOR]);
  });

  it("selects and sends a saved vendor stored with surrounding whitespace", async () => {
    stubGoldenVendors();
    window.localStorage.setItem(SPIN_UP_LAST_VENDOR_STORAGE_KEY, "  zephyrine \n");
    const onSpinUp = renderDialog();
    await catalogLoaded();
    expect(vendorSelect().value).toBe("zephyrine");
    fireEvent.click(submit());
    await waitFor(() => expect(onSpinUp).toHaveBeenCalledTimes(1));
    expect(onSpinUp.mock.calls[0][0].vendor).toBe("zephyrine");
  });

  it("works when browser storage throws: first launchable vendor, spin-up still succeeds", async () => {
    stubGoldenVendors();
    vi.spyOn(Storage.prototype, "getItem").mockImplementation(() => {
      throw new Error("storage disabled");
    });
    const setItem = vi.spyOn(Storage.prototype, "setItem").mockImplementation(() => {
      throw new Error("storage disabled");
    });
    const onClose = vi.fn();
    const onSpinUp = vi.fn(async (req: SpinUpSessionRequest) => ({
      session_id: "fixture",
      persona: req.persona,
      project: req.project,
      role: req.role,
      vendor: req.vendor,
      model: null,
      node_id: "",
      hosted: true,
      status: "running",
      hydration_dispatched: true,
    }));
    render(
      <SpinUpAgentModal
        isOpen
        onClose={onClose}
        initialProject="ai-lab-amd"
        projects={TEST_PROJECTS}
        onSpinUp={onSpinUp}
      />,
    );
    fireEvent.change(screen.getByTestId("spin-up-persona-input"), {
      target: { value: "fixture-persona" },
    });
    await catalogLoaded();
    expect(vendorSelect().value).toBe(FIRST_LAUNCH_VENDOR);
    fireEvent.click(submit());
    await waitFor(() => expect(onClose).toHaveBeenCalledTimes(1));
    expect(setItem).toHaveBeenCalledWith(SPIN_UP_LAST_VENDOR_STORAGE_KEY, FIRST_LAUNCH_VENDOR);
    expect(screen.queryByRole("alert")).toBeNull();
  });

  it("saves the vendor on a successful spin-up only, not on a select change or a failed spin-up", async () => {
    stubGoldenVendors();
    const failing = renderDialog(true);
    await catalogLoaded();
    fireEvent.change(vendorSelect(), { target: { value: "zephyrine" } });
    await catalogLoaded();
    expect(saved()).toBeNull();
    fireEvent.click(submit());
    expect(await screen.findByText("spin-up refused")).toBeInTheDocument();
    expect(failing).toHaveBeenCalledTimes(1);
    expect(saved()).toBeNull();
    cleanup();

    renderDialog();
    await catalogLoaded();
    fireEvent.change(vendorSelect(), { target: { value: "zephyrine" } });
    await catalogLoaded();
    fireEvent.click(submit());
    await waitFor(() => expect(saved()).toBe("zephyrine"));
  });
});

describe("spin-up error stays until the user acts (#635)", () => {
  /** Let React flush the effects that follow the failed spin-up's render. */
  const settle = () => new Promise((resolve) => setTimeout(resolve, 50));

  it("keeps a refused spin-up's error until the user changes the vendor", async () => {
    stubGoldenVendors();
    renderDialog(true);
    await catalogLoaded();
    fireEvent.click(submit());
    expect(await screen.findByRole("alert")).toHaveTextContent("spin-up refused");
    await settle();
    expect(screen.getByRole("alert")).toHaveTextContent("spin-up refused");
    expect(submit()).toBeEnabled();

    fireEvent.change(vendorSelect(), { target: { value: "zephyrine" } });
    expect(screen.queryByRole("alert")).toBeNull();
  });

  it("clears the error on a retry and on reopening the dialog", async () => {
    stubGoldenVendors();
    let finishRetry: (res: SpinUpSessionResponse) => void = () => {};
    const onSpinUp = vi
      .fn<(req: SpinUpSessionRequest) => Promise<SpinUpSessionResponse>>()
      .mockRejectedValueOnce(new Error("spin-up refused"))
      .mockImplementationOnce(
        () => new Promise<SpinUpSessionResponse>((resolve) => (finishRetry = resolve)),
      )
      .mockRejectedValueOnce(new Error("spin-up refused again"));
    const onClose = vi.fn();
    const dialog = (isOpen: boolean) => (
      <SpinUpAgentModal
        isOpen={isOpen}
        onClose={onClose}
        initialProject="ai-lab-amd"
        projects={TEST_PROJECTS}
        onSpinUp={onSpinUp}
      />
    );
    const { rerender } = render(dialog(true));
    const typePersona = () =>
      fireEvent.change(screen.getByTestId("spin-up-persona-input"), {
        target: { value: "fixture-persona" },
      });
    typePersona();
    await catalogLoaded();

    fireEvent.click(submit());
    expect(await screen.findByRole("alert")).toHaveTextContent("spin-up refused");
    await settle();
    expect(screen.getByRole("alert")).toHaveTextContent("spin-up refused");

    // Retry: the old error goes as the new spin-up starts.
    fireEvent.click(submit());
    await waitFor(() => expect(onSpinUp).toHaveBeenCalledTimes(2));
    expect(screen.queryByRole("alert")).toBeNull();
    finishRetry({
      session_id: "fixture",
      persona: "fixture-persona",
      project: "ai-lab-amd",
      role: "engineer",
      vendor: FIRST_LAUNCH_VENDOR,
      model: null,
      node_id: "",
      hosted: true,
      status: "running",
      hydration_dispatched: true,
    });
    await waitFor(() => expect(onClose).toHaveBeenCalledTimes(1));

    // A third, refused spin-up; closing and reopening the dialog clears its error.
    typePersona();
    await catalogLoaded();
    fireEvent.click(submit());
    expect(await screen.findByRole("alert")).toHaveTextContent("spin-up refused again");
    await settle();
    expect(screen.getByRole("alert")).toHaveTextContent("spin-up refused again");
    rerender(dialog(false));
    rerender(dialog(true));
    expect(screen.queryByRole("alert")).toBeNull();
  });
});

describe("spin-up effort sends nothing unless chosen or required (#635)", () => {
  // A model like Codex's: a catalog default effort, but the vendor does not require one.
  const optional = () =>
    stubGoldenVendors({
      [FIRST_LAUNCH_VENDOR]: goldenModelCatalogJson(FIRST_LAUNCH_VENDOR, {
        default_effort: "high",
        effort_required: false,
      }),
    });

  it("starts an optional effort at the vendor default, naming the catalog default, and sends none", async () => {
    optional();
    const onSpinUp = renderDialog();
    await catalogLoaded();
    expect(options(effortSelect())).toEqual([
      ["", "Vendor default (catalog: High)"],
      ["low", "Low"],
      ["high", "High"],
    ]);
    expect(effortSelect().value).toBe("");
    fireEvent.click(submit());
    await waitFor(() => expect(onSpinUp).toHaveBeenCalledTimes(1));
    expect(onSpinUp.mock.calls[0][0]).not.toHaveProperty("thinking_level");
  });

  it("sends an optional effort the user picks, even the catalog default", async () => {
    optional();
    const onSpinUp = renderDialog();
    await catalogLoaded();
    fireEvent.change(effortSelect(), { target: { value: "high" } });
    fireEvent.click(submit());
    await waitFor(() => expect(onSpinUp).toHaveBeenCalledTimes(1));
    expect(onSpinUp.mock.calls[0][0]).toMatchObject({ thinking_level: "high" });
  });

  it("sends a required effort's default unchanged, with no vendor-default option", async () => {
    stubGoldenVendors();
    const onSpinUp = renderDialog();
    await catalogLoaded();
    expect(options(effortSelect()).map(([value]) => value)).toEqual(["low", "high"]);
    fireEvent.click(submit());
    await waitFor(() => expect(onSpinUp).toHaveBeenCalledTimes(1));
    expect(onSpinUp.mock.calls[0][0]).toMatchObject({ thinking_level: "high" });
  });
});

describe("spin-up permission preview for a vendor it does not know (#635)", () => {
  it("shows a neutral note and sends the posture without a policy", async () => {
    // The golden vendors can launch, but the permission preview knows neither of them.
    stubGoldenVendors();
    const onSpinUp = renderDialog();
    await catalogLoaded();
    chooseAdvanced();
    expect(await screen.findByTestId("spin-up-no-permission-preview")).toHaveTextContent(
      `${NO_PERMISSION_PREVIEW} Spin-up sends the posture only.`,
    );
    expect(screen.queryByTestId("spin-up-compile-receipt")).toBeNull();
    expect(screen.queryByText(/Muse/)).toBeNull();
    expect(screen.getByTestId("spin-up-permission-vendor-preview")).toHaveTextContent(
      NO_PERMISSION_PREVIEW,
    );
    const posture = screen.getByTestId("spin-up-posture-select") as HTMLSelectElement;
    fireEvent.change(posture, { target: { value: "ask" } });
    fireEvent.click(submit());
    await waitFor(() => expect(onSpinUp).toHaveBeenCalledTimes(1));
    expect(onSpinUp.mock.calls[0][0]).toMatchObject({ posture: "ask" });
    expect(onSpinUp.mock.calls[0][0]).not.toHaveProperty("permission_policy");
  });

  it("offers bypass once the rule sets are ready and sends it as the plain posture", async () => {
    // The Hub gates a plain `posture: bypass` on Owner authority (#688).
    stubGoldenVendors();
    const onSpinUp = renderDialog();
    await catalogLoaded();
    chooseAdvanced();
    await screen.findByTestId("spin-up-no-permission-preview");
    const posture = screen.getByTestId("spin-up-posture-select") as HTMLSelectElement;
    expect(Array.from(posture.options).find((o) => o.value === "bypass")).toBeEnabled();
    fireEvent.change(posture, { target: { value: "bypass" } });
    expect(posture).toHaveValue("bypass");
    fireEvent.click(submit());
    await waitFor(() => expect(onSpinUp).toHaveBeenCalledTimes(1));
    expect(onSpinUp.mock.calls[0][0]).toMatchObject({ posture: "bypass" });
    expect(onSpinUp.mock.calls[0][0]).not.toHaveProperty("permission_policy");
  });
});

describe("spin-up context window note (#635)", () => {
  it("says the window is recorded but not applied at launch", async () => {
    stubGoldenVendors();
    renderDialog();
    await catalogLoaded();
    expect(screen.getByTestId("spin-up-window-note")).toHaveTextContent(
      "Recorded; not applied at launch yet.",
    );
  });
});

/** The golden catalog's one model with `patch`, as a catalog model JSON. */
function goldenModel(patch: Record<string, unknown> = {}): Record<string, unknown> {
  return { ...JSON.parse(GOLDEN_CATALOG).models[0], ...patch };
}

/** A golden catalog for `vendor` listing `lumen-large` (the default) and `lumen-small`. */
function twoModelCatalog(vendor: string, smallPatch: Record<string, unknown> = {}) {
  return goldenCatalogJson(vendor, {
    models: [
      goldenModel(),
      goldenModel({ id: "lumen-small", label: "Lumen Small", is_default: false, ...smallPatch }),
    ],
  });
}

/** Wait until the catalog has loaded and the selects are ready for input. */
async function readyToChoose() {
  await catalogLoaded();
  await waitFor(() => expect(modelSelect()).toBeEnabled());
}

describe("spin-up sends a permission policy for every launchable vendor (#635)", () => {
  // Posture `ask` with the `read-only` rule set: the policy is the same for every vendor; the
  // receipt shows how that vendor compiles it.
  const POLICY = {
    schema_version: 1,
    posture: "ask",
    sandbox: "vendor-default",
    require_fs_enforcement: false,
    unenforced_defaults: "refuse",
    rules: [
      { capability: "fs_read_workspace", effect: "allow" },
      { capability: "fs_write_workspace", effect: "deny" },
      { capability: "network_web", effect: "deny" },
    ],
  };
  const RECEIPTS: Record<string, [string, string]> = {
    antigravity: ["antigravity", "terminalAutoExecutionPolicy=off · ~/.gemini/antigravity/settings.json"],
    agy: ["antigravity", "terminalAutoExecutionPolicy=off · ~/.gemini/antigravity/settings.json"],
    claude: ["claude", "--permission-mode default · .claude/settings.local.json (sandbox.enabled=true)"],
    codex: ["codex", "--ask-for-approval untrusted --sandbox workspace-write · ~/.codex/rules/default.rules"],
    grok: ["grok", "mode=default · ~/.grok/user-settings.json"],
    muse: ["muse", "profile=default --sandbox · ~/.muse/settings.json"],
  };

  it("covers every launchable vendor", () => {
    for (const id of LAUNCHABLE_VENDOR_IDS) expect(RECEIPTS).toHaveProperty(id);
  });

  // `agy` is the Antigravity CLI's name; the preview treats it as Antigravity.
  it.each([...LAUNCHABLE_VENDOR_IDS, "agy"])(
    "%s: sends the policy the selection implies, with that vendor's receipt",
    async (vendorId) => {
      const [receiptVendor, flags] = RECEIPTS[vendorId];
      stubGoldenVendors().vendors.mockResolvedValue(
        launchVendors([...LAUNCHABLE_VENDOR_IDS, "agy"]),
      );
      const onSpinUp = renderDialog();
      await catalogLoaded();
      fireEvent.change(vendorSelect(), { target: { value: vendorId } });
      await catalogLoaded();
      expect(vendorSelect().value).toBe(vendorId);
      chooseAdvanced();
      await screen.findByTestId("spin-up-compile-receipt");
      expect(screen.queryByTestId("spin-up-no-permission-preview")).toBeNull();
      fireEvent.change(screen.getByTestId("spin-up-posture-select"), { target: { value: "ask" } });
      fireEvent.change(screen.getByTestId("spin-up-rule-preset-select"), {
        target: { value: "read-only" },
      });
      expect(screen.getByTestId("spin-up-compile-native-flags")).toHaveTextContent(
        `Compiled (${receiptVendor}): ${flags}`,
      );
      fireEvent.click(submit());
      await waitFor(() => expect(onSpinUp).toHaveBeenCalledTimes(1));
      const body = onSpinUp.mock.calls[0][0];
      expect(body.vendor).toBe(vendorId);
      expect(body.posture).toBe("ask");
      expect(body.permission_policy).toEqual(POLICY);
    },
  );

  it("compiles a vendor it does not know to the neutral receipt, never another vendor's", () => {
    const ruleSets = goldenRuleSets();
    for (const posture of ["ask", "auto", "bypass"] as const) {
      const receipt = compileUniversalPermissions("aurelith", {
        posture,
        sandbox: "vendor-default",
        capabilities: ruleSets.capabilities,
        matrix: effectsRecord(ruleSetFor(ruleSets, "workspace")!.effects),
      });
      expect(receipt).toMatchObject({
        vendor: "aurelith",
        nativeFlagsOrConfig: NO_PERMISSION_PREVIEW,
        receiptLines: [],
        downgrades: [],
        emulationNotices: [],
        unenforced: [],
        respawnOnLaterChange: [],
      });
    }
  });
});

describe("spin-up model and window choices are checked against the catalog (#635)", () => {
  it("sends no window after Default is chosen again", async () => {
    stubGoldenVendors();
    const onSpinUp = renderDialog();
    await readyToChoose();
    fireEvent.change(windowSelect(), { target: { value: "1000000" } });
    expect(windowSelect().value).toBe("1000000");
    fireEvent.change(windowSelect(), { target: { value: "" } });
    expect(windowSelect().value).toBe("");
    fireEvent.click(submit());
    await waitFor(() => expect(onSpinUp).toHaveBeenCalledTimes(1));
    expect(onSpinUp.mock.calls[0][0]).not.toHaveProperty("context_window");
  });

  it("drops a window choice when the model changes, even to one with the same window", async () => {
    stubGoldenVendors({ [FIRST_LAUNCH_VENDOR]: twoModelCatalog(FIRST_LAUNCH_VENDOR) });
    const onSpinUp = renderDialog();
    await readyToChoose();
    fireEvent.change(modelSelect(), { target: { value: "lumen-small" } });
    fireEvent.change(windowSelect(), { target: { value: "1000000" } });
    fireEvent.change(modelSelect(), { target: { value: "lumen-large" } });
    expect(windowSelect().value).toBe("");
    fireEvent.click(submit());
    await waitFor(() => expect(onSpinUp).toHaveBeenCalledTimes(1));
    expect(onSpinUp.mock.calls[0][0]).toMatchObject({ model: "lumen-large" });
    expect(onSpinUp.mock.calls[0][0]).not.toHaveProperty("context_window");
  });

  /**
   * Render with a client of its own, load `first` as the catalog, let `choose` pick, then change
   * the session token so the dialog loads `second` for the same vendor, run `inspect`, and spin up.
   */
  async function spinUpAcrossCatalogChange(
    first: Record<string, unknown>,
    second: Record<string, unknown>,
    choose: () => void,
    inspect: () => void,
  ): Promise<SpinUpSessionRequest> {
    const { catalog } = stubGoldenVendors();
    let served = first;
    catalog.mockImplementation(async (id: string) => parseVendorCatalogResponse(served, id));
    const client = new HubApiClient({ storageKey: "spin-up-catalog-change-test" });
    try {
      const onSpinUp = renderDialog(false, client);
      await readyToChoose();
      choose();
      served = second;
      act(() => client.setToken("another-principal"));
      await waitFor(() => expect(catalog).toHaveBeenCalledTimes(2));
      await readyToChoose();
      inspect();
      fireEvent.click(submit());
      await waitFor(() => expect(onSpinUp).toHaveBeenCalledTimes(1));
      return onSpinUp.mock.calls[0][0];
    } finally {
      act(() => client.setToken(null));
    }
  }

  it("drops a window the model no longer offers after the catalog changes", async () => {
    const body = await spinUpAcrossCatalogChange(
      goldenCatalogJson(FIRST_LAUNCH_VENDOR),
      goldenModelCatalogJson(FIRST_LAUNCH_VENDOR, { selectable_windows: [200000, 400000] }),
      () => fireEvent.change(windowSelect(), { target: { value: "1000000" } }),
      () =>
        expect(options(windowSelect())).toEqual([
          ["", "Default"],
          ["200000", "200K tokens (model default)"],
          ["400000", "400K tokens"],
        ]),
    );
    expect(body).not.toHaveProperty("context_window");
  });

  it("drops a model the catalog no longer lists after the catalog changes", async () => {
    const body = await spinUpAcrossCatalogChange(
      twoModelCatalog(FIRST_LAUNCH_VENDOR),
      goldenCatalogJson(FIRST_LAUNCH_VENDOR),
      () => fireEvent.change(modelSelect(), { target: { value: "lumen-small" } }),
      () => expect(options(modelSelect()).map(([value]) => value)).toEqual(["", "lumen-large"]),
    );
    expect(body).not.toHaveProperty("model");
  });
});

describe("spin-up retries a failed vendor catalog (#635)", () => {
  it("offers Retry after the catalog fails, and spins up once it loads", async () => {
    const { catalog } = stubGoldenVendors();
    catalog.mockRejectedValueOnce(new HubApiError(500, "catalog down"));
    const onSpinUp = renderDialog();
    expect(await screen.findByText("Models unavailable: catalog down")).toBeInTheDocument();
    expect(submit()).toBeDisabled();
    expect(screen.queryByTestId("spin-up-vendor-retry-btn")).toBeNull();

    fireEvent.click(screen.getByTestId("spin-up-catalog-retry-btn"));
    await catalogLoaded();
    expect(screen.queryByTestId("spin-up-catalog-retry-btn")).toBeNull();
    expect(catalog.mock.calls.map(([id, opts]) => [id, opts?.refresh ?? false])).toEqual([
      [FIRST_LAUNCH_VENDOR, false],
      [FIRST_LAUNCH_VENDOR, false],
    ]);
    fireEvent.click(submit());
    await waitFor(() => expect(onSpinUp).toHaveBeenCalledTimes(1));
    expect(onSpinUp.mock.calls[0][0].vendor).toBe(FIRST_LAUNCH_VENDOR);
  });
});

describe("spin-up starts every open from the defaults (#635)", () => {
  function dialog(isOpen: boolean, onSpinUp: (req: SpinUpSessionRequest) => Promise<SpinUpSessionResponse>) {
    return (
      <SpinUpAgentModal
        isOpen={isOpen}
        onClose={vi.fn()}
        initialProject="ai-lab-amd"
        projects={TEST_PROJECTS}
        onSpinUp={onSpinUp}
      />
    );
  }
  const spunUp = async (req: SpinUpSessionRequest): Promise<SpinUpSessionResponse> => ({
    session_id: "fixture",
    persona: req.persona,
    project: req.project,
    role: req.role,
    vendor: req.vendor,
    model: req.model ?? null,
    node_id: "",
    hosted: true,
    status: "running",
    hydration_dispatched: true,
  });

  async function reopenAfter(choose: () => void) {
    const onSpinUp = vi.fn(spunUp);
    const { rerender } = render(dialog(true, onSpinUp));
    await readyToChoose();
    choose();
    // Cancel: close without a spin-up, then open again.
    rerender(dialog(false, onSpinUp));
    rerender(dialog(true, onSpinUp));
    fireEvent.change(screen.getByTestId("spin-up-persona-input"), {
      target: { value: "fixture-persona" },
    });
    await readyToChoose();
    return onSpinUp;
  }

  it("drops the model of a cancelled open", async () => {
    stubGoldenVendors();
    const onSpinUp = await reopenAfter(() =>
      fireEvent.change(modelSelect(), { target: { value: "lumen-large" } }),
    );
    expect(modelSelect().value).toBe("");
    fireEvent.click(submit());
    await waitFor(() => expect(onSpinUp).toHaveBeenCalledTimes(1));
    expect(onSpinUp.mock.calls[0][0]).not.toHaveProperty("model");
  });

  it("drops the effort and window of a cancelled open", async () => {
    stubGoldenVendors();
    const onSpinUp = await reopenAfter(() => {
      fireEvent.change(effortSelect(), { target: { value: "low" } });
      fireEvent.change(windowSelect(), { target: { value: "1000000" } });
    });
    expect(effortSelect().value).toBe("high");
    expect(windowSelect().value).toBe("");
    fireEvent.click(submit());
    await waitFor(() => expect(onSpinUp).toHaveBeenCalledTimes(1));
    expect(onSpinUp.mock.calls[0][0]).toMatchObject({ thinking_level: "high" });
    expect(onSpinUp.mock.calls[0][0]).not.toHaveProperty("context_window");
  });
});

describe("spin-up after the vendor list fails with an earlier list on hand (#635)", () => {
  it("disables the vendor select and spin-up until a retry loads the list", async () => {
    const { vendors } = stubGoldenVendors();
    const onSpinUp = vi.fn(async (req: SpinUpSessionRequest) => ({
      session_id: "fixture",
      persona: req.persona,
      project: req.project,
      role: req.role,
      vendor: req.vendor,
      model: null,
      node_id: "",
      hosted: true,
      status: "running",
      hydration_dispatched: true,
    }));
    const dialog = (isOpen: boolean) => (
      <SpinUpAgentModal
        isOpen={isOpen}
        onClose={vi.fn()}
        initialProject="ai-lab-amd"
        projects={TEST_PROJECTS}
        onSpinUp={onSpinUp}
      />
    );
    const { rerender } = render(dialog(true));
    await catalogLoaded();
    rerender(dialog(false));
    vendors.mockRejectedValueOnce(new Error("Hub unreachable"));
    rerender(dialog(true));
    fireEvent.change(screen.getByTestId("spin-up-persona-input"), {
      target: { value: "fixture-persona" },
    });
    expect(await screen.findByText("Vendors unavailable: Hub unreachable")).toBeInTheDocument();
    // The earlier list is still on screen, but it can be neither chosen from nor launched.
    expect(options(vendorSelect())).toEqual([
      ["aurelith", "Aurelith Code"],
      ["zephyrine", "Zephyrine CLI"],
    ]);
    expect(vendorSelect()).toBeDisabled();
    expect(submit()).toBeDisabled();
    fireEvent.submit(screen.getByTestId("spin-up-agent-modal").querySelector("form")!);
    expect(
      await screen.findByText("The vendor list could not be loaded: Hub unreachable"),
    ).toBeInTheDocument();
    expect(onSpinUp).not.toHaveBeenCalled();

    fireEvent.click(screen.getByTestId("spin-up-vendor-retry-btn"));
    await catalogLoaded();
    expect(vendorSelect()).toBeEnabled();
    fireEvent.click(submit());
    await waitFor(() => expect(onSpinUp).toHaveBeenCalledTimes(1));
  });
});

describe("cold startup stale built-in catalog handling (antigravity-stale-picker-argon)", () => {
  const makeStaleBuiltIn = () =>
    parseVendorCatalogResponse(
      goldenCatalogJson(FIRST_LAUNCH_VENDOR, {
        models: [
          {
            id: "gemini-4-argon",
            label: "Gemini 4 Argon",
            is_default: false,
            efforts: [{ id: "medium", label: "Medium" }],
            default_effort: "medium",
            effort_required: false,
            context_window: null,
            selectable_windows: [],
          },
        ],
        models_source: { source: "built_in", observed_at_ms: null, max_age_ms: null },
        stale: true,
        error: null,
      }),
    );

  const makeLiveCatalog = () =>
    parseVendorCatalogResponse(
      goldenCatalogJson(FIRST_LAUNCH_VENDOR, {
        models: [
          {
            id: "gemini-4-carbon",
            label: "Gemini Carbon",
            is_default: false,
            efforts: [
              { id: "low", label: "Low" },
              { id: "medium", label: "Medium" },
              { id: "high", label: "High" },
            ],
            default_effort: "medium",
            effort_required: true,
            context_window: null,
            selectable_windows: [],
          },
        ],
        models_source: { source: "live", observed_at_ms: Date.now(), max_age_ms: 900_000 },
        stale: false,
        error: null,
      }),
    );

  it("withholds stale built-in models while live refresh is in flight and automatically loads live models", async () => {
    const staleBuiltIn = makeStaleBuiltIn();
    const liveCatalog = makeLiveCatalog();

    const { catalog } = stubGoldenVendors();
    catalog
      .mockResolvedValueOnce(staleBuiltIn)
      .mockResolvedValueOnce(liveCatalog);

    renderDialog();
    await catalogLoaded();

    // Cold stale built-in fallback must NEVER offer obsolete models as selectable choices.
    expect(options(modelSelect())).toEqual([["", "Vendor default"]]);

    // Once the Hub's background live refresh finishes, the open dialog automatically reloads it.
    await waitFor(
      () =>
        expect(options(modelSelect())).toEqual([
          ["", "Vendor default"],
          ["gemini-4-carbon", "Gemini Carbon"],
        ]),
      { timeout: 4_000 },
    );
    expect(screen.getByTestId("spin-up-catalog-source")).toHaveTextContent(
      /^Models: read from the vendor$/,
    );
  });

  it("stops auto-reloading when a cold reload hits an HTTP error instead of fighting Retry", async () => {
    vi.useFakeTimers();
    try {
      const staleBuiltIn = makeStaleBuiltIn();
      const liveCatalog = makeLiveCatalog();
      const { catalog } = stubGoldenVendors();
      catalog
        .mockResolvedValueOnce(staleBuiltIn)
        .mockRejectedValueOnce(new HubApiError(500, "catalog temporarily unavailable"))
        .mockResolvedValueOnce(liveCatalog);

      renderDialog();
      await act(async () => {
        await vi.advanceTimersByTimeAsync(0);
      });
      expect(catalog).toHaveBeenCalledTimes(1);
      expect(screen.getByTestId("spin-up-catalog-source")).toHaveTextContent(
        "Models: refreshing live list from the vendor…",
      );

      // First cold auto-reload fails with an HTTP error.
      await act(async () => {
        await vi.advanceTimersByTimeAsync(1_500);
      });
      expect(catalog).toHaveBeenCalledTimes(2);
      expect(screen.getByTestId("spin-up-vendor-status")).toHaveTextContent(
        "Models unavailable: catalog temporarily unavailable",
      );
      expect(screen.getByTestId("spin-up-catalog-retry-btn")).toBeInTheDocument();

      // Auto-reload must stay stopped instead of firing additional timers against the Retry UI.
      await act(async () => {
        await vi.advanceTimersByTimeAsync(10_000);
      });
      expect(catalog).toHaveBeenCalledTimes(2);

      // Clicking Retry manually loads the live catalog.
      await act(async () => {
        fireEvent.click(screen.getByTestId("spin-up-catalog-retry-btn"));
        await vi.advanceTimersByTimeAsync(0);
      });
      expect(catalog).toHaveBeenCalledTimes(3);
      expect(options(modelSelect())).toEqual([
        ["", "Vendor default"],
        ["gemini-4-carbon", "Gemini Carbon"],
      ]);
      expect(screen.getByTestId("spin-up-catalog-source")).toHaveTextContent(
        /^Models: read from the vendor$/,
      );
      expect(screen.queryByTestId("spin-up-catalog-retry-btn")).toBeNull();
    } finally {
      vi.useRealTimers();
    }
  });

  it("shows a non-spinning status and Retry button once the 4-attempt cap is exhausted, and Retry reloads the live catalog", async () => {
    vi.useFakeTimers();
    try {
      const staleBuiltIn = makeStaleBuiltIn();
      const liveCatalog = makeLiveCatalog();
      const { catalog } = stubGoldenVendors();
      catalog
        .mockResolvedValueOnce(staleBuiltIn)
        .mockResolvedValueOnce(staleBuiltIn)
        .mockResolvedValueOnce(staleBuiltIn)
        .mockResolvedValueOnce(staleBuiltIn)
        .mockResolvedValueOnce(staleBuiltIn)
        .mockResolvedValueOnce(liveCatalog);

      renderDialog();
      await act(async () => {
        await vi.advanceTimersByTimeAsync(0);
      });
      expect(catalog).toHaveBeenCalledTimes(1);
      expect(screen.getByTestId("spin-up-catalog-source")).toHaveTextContent(
        "Models: refreshing live list from the vendor…",
      );
      expect(screen.queryByTestId("spin-up-catalog-retry-btn")).toBeNull();

      for (let attempt = 1; attempt <= 3; attempt++) {
        await act(async () => {
          await vi.advanceTimersByTimeAsync(1_500);
        });
        expect(catalog).toHaveBeenCalledTimes(attempt + 1);
        expect(screen.queryByTestId("spin-up-catalog-retry-btn")).toBeNull();
      }

      // 4th auto-reload still returns pending built-in catalog -> cap exhausted.
      await act(async () => {
        await vi.advanceTimersByTimeAsync(1_500);
      });
      expect(catalog).toHaveBeenCalledTimes(5);
      expect(options(modelSelect())).toEqual([["", "Vendor default"]]);
      expect(screen.getByTestId("spin-up-catalog-source")).toHaveTextContent(
        "Models: live list still loading on the Hub · click Retry to check again",
      );
      expect(screen.getByTestId("spin-up-catalog-retry-btn")).toBeInTheDocument();

      // No 5th auto-reload runs once the cap is exhausted.
      await act(async () => {
        await vi.advanceTimersByTimeAsync(10_000);
      });
      expect(catalog).toHaveBeenCalledTimes(5);

      // Clicking Retry resets the cap and reloads the live catalog.
      await act(async () => {
        fireEvent.click(screen.getByTestId("spin-up-catalog-retry-btn"));
        await vi.advanceTimersByTimeAsync(0);
      });
      expect(catalog).toHaveBeenCalledTimes(6);
      expect(options(modelSelect())).toEqual([
        ["", "Vendor default"],
        ["gemini-4-carbon", "Gemini Carbon"],
      ]);
      expect(screen.getByTestId("spin-up-catalog-source")).toHaveTextContent(
        /^Models: read from the vendor$/,
      );
      expect(screen.queryByTestId("spin-up-catalog-retry-btn")).toBeNull();
    } finally {
      vi.useRealTimers();
    }
  });

  it("keeps permission presets, vendor-default spin-up, and catalog status steady while a background cold reload is in flight", async () => {
    vi.useFakeTimers();
    try {
      const staleBuiltIn = makeStaleBuiltIn();
      const liveCatalog = makeLiveCatalog();
      let resolveReload!: (catalog: ReturnType<typeof makeLiveCatalog>) => void;
      const deferredReload = new Promise<ReturnType<typeof makeLiveCatalog>>((resolve) => {
        resolveReload = resolve;
      });
      const { catalog } = stubGoldenVendors();
      catalog
        .mockResolvedValueOnce(staleBuiltIn)
        .mockImplementationOnce(() => deferredReload);

      renderDialog();
      await act(async () => {
        await vi.advanceTimersByTimeAsync(0);
      });
      expect(catalog).toHaveBeenCalledTimes(1);
      expect(screen.getByTestId("spin-up-preset-group")).toBeInTheDocument();
      expect(screen.getByTestId("spin-up-preset-option-ask")).toBeChecked();
      expect(screen.queryByText(/Loading permission presets/)).toBeNull();
      expect(submit()).toBeEnabled();
      expect(screen.getByTestId("spin-up-catalog-source")).toHaveTextContent(
        "Models: refreshing live list from the vendor…",
      );

      // Advance to the 1.5s background cold reload while leaving the second request unresolved.
      await act(async () => {
        await vi.advanceTimersByTimeAsync(1_500);
      });
      expect(catalog).toHaveBeenCalledTimes(2);
      expect(screen.getByTestId("spin-up-preset-group")).toBeInTheDocument();
      expect(screen.getByTestId("spin-up-preset-option-ask")).toBeChecked();
      expect(screen.queryByTestId("spin-up-presets-status")).toBeNull();
      expect(screen.queryByText(/Loading permission presets/)).toBeNull();
      expect(submit()).toBeEnabled();
      expect(screen.getByTestId("spin-up-catalog-source")).toHaveTextContent(
        "Models: refreshing live list from the vendor…",
      );
      expect(screen.queryByText("Loading models…")).toBeNull();

      // Resolving the deferred promise populates the live models cleanly.
      await act(async () => {
        resolveReload(liveCatalog);
        await deferredReload;
      });
      expect(options(modelSelect())).toEqual([
        ["", "Vendor default"],
        ["gemini-4-carbon", "Gemini Carbon"],
      ]);
      expect(screen.getByTestId("spin-up-catalog-source")).toHaveTextContent(
        /^Models: read from the vendor$/,
      );
      expect(submit()).toBeEnabled();
    } finally {
      vi.useRealTimers();
    }
  });
});
