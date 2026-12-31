import { fireEvent, screen, waitFor } from "@testing-library/react";
import { expect, vi } from "vitest";
import { HubApiClient } from "../../api/client";
import { parseVendorCatalogResponse, parseVendorsResponse } from "../../api/vendors";
import { SPIN_UP_LAST_VENDOR_STORAGE_KEY } from "../../components/SpinUpAgentModal";
import { clearVendorCaches } from "../../hooks/useVendors";
import type { VendorCatalogResponse, VendorSummary } from "../../types/api";

// Copied byte for byte from `golden_json_of_both_endpoints` in
// crates/hub/src/vendors_api_tests.rs. If the Hub's JSON changes, both tests must change.
export const GOLDEN_VENDORS =
  '{"vendors":[{"acp_operation_support":null,"acp_production_admitted":false,' +
  '"acp_supported":false,"capabilities":["catalog"],"colour":"violet",' +
  '"id":"lumenfall","label":"Lumenfall"}]}';
export const GOLDEN_MODELS =
  '"models":[{"context_window":200000,"default_effort":"high",' +
  '"effort_required":true,"efforts":[{"id":"low","label":"Low"},' +
  '{"id":"high","label":"High"}],"id":"lumen-large","is_default":true,' +
  '"label":"Lumen Large","selectable_windows":[200000,1000000]}],' +
  '"models_source":{"max_age_ms":3153600000000,"observed_at_ms":1700000000000,' +
  '"source":"cache"},' +
  '"permission_modes":[{"is_default":false,"posture":"ask"},' +
  '{"is_default":true,"posture":"auto"}],' +
  '"permission_presets":[{"description":"Asks before each change or command.",' +
  '"id":"ask","is_default":true,"label":"Ask before changes","posture":"ask",' +
  '"requires_confirmation":false,"rules":null,"sandbox":"vendor-default",' +
  '"unenforced_defaults":"refuse"},' +
  '{"description":null,"id":"open","is_default":false,"label":"Open",' +
  '"posture":"auto","requires_confirmation":true,"rules":"custom","sandbox":"off",' +
  '"unenforced_defaults":"acknowledge"}],' +
  '"permission_source":{"max_age_ms":3153600000000,' +
  '"observed_at_ms":1700000000000,"source":"live"},';
export const GOLDEN_CATALOG = `{"error":null,${GOLDEN_MODELS}"stale":false,"vendor":"lumenfall"}`;
export const GOLDEN_STALE_CATALOG =
  '{"error":{"kind":"transport","message":"the vendor catalog could ' +
  `not be read; the Owner can see why"},${GOLDEN_MODELS}"stale":true,` +
  '"vendor":"lumenfall"}';

// Copied byte for byte from `golden_json_of_a_list_with_launchable_and_catalog_only_vendors` in
// crates/hub/src/vendors_api_tests.rs: two vendors can launch, `lumenfall` cannot.
export const GOLDEN_LAUNCH_VENDORS =
  '{"vendors":[{"acp_operation_support":null,"acp_production_admitted":false,' +
  '"acp_supported":false,"capabilities":["catalog","launch"],"colour":"amber",' +
  '"id":"aurelith","label":"Aurelith Code"},' +
  '{"acp_operation_support":null,"acp_production_admitted":false,' +
  '"acp_supported":false,"capabilities":["catalog","doctor"],"colour":"violet",' +
  '"id":"lumenfall","label":"Lumenfall"},' +
  '{"acp_operation_support":null,"acp_production_admitted":false,' +
  '"acp_supported":false,"capabilities":["catalog","doctor","launch"],"colour":"blue",' +
  '"id":"zephyrine","label":"Zephyrine CLI"}]}';

/**
 * A launchable vendor list whose vendors the spin-up permission preview knows, so the dialog
 * sends a permission policy (it sends the posture alone for a vendor the preview does not know).
 */
export function previewedLaunchVendors(): VendorSummary[] {
  return parseVendorsResponse({
    vendors: [
      { id: "claude", label: "Claude", colour: "orange", capabilities: ["launch"] },
      { id: "codex", label: "Codex", colour: "green", capabilities: ["launch"] },
    ],
  }).vendors;
}

/**
 * The vendors that can launch today: `SUBSCRIPTION_CLI_VENDORS` in crates/hub/src/lifecycle.rs,
 * each with a CLI adapter. The spin-up permission preview knows every one of them.
 */
export const LAUNCHABLE_VENDOR_IDS = ["antigravity", "claude", "codex", "grok", "muse"] as const;

/** A launchable vendor list with these ids, as `HubApiClient.getVendors` returns it. */
export function launchVendors(ids: readonly string[]): VendorSummary[] {
  return parseVendorsResponse({
    vendors: ids.map((id) => ({ id, label: id, colour: "slate", capabilities: ["launch"] })),
  }).vendors;
}

/** The first vendor the spin-up dialog offers for `GOLDEN_LAUNCH_VENDORS`. */
export const FIRST_LAUNCH_VENDOR = "aurelith";

/** The golden vendor list with launchable vendors, as `HubApiClient.getVendors` returns it. */
export function goldenLaunchVendors(): VendorSummary[] {
  return parseVendorsResponse(JSON.parse(GOLDEN_LAUNCH_VENDORS)).vendors;
}

/** The golden catalog JSON for `vendor`, with top-level fields replaced by `patch`. */
export function goldenCatalogJson(
  vendor: string,
  patch: Record<string, unknown> = {},
): Record<string, unknown> {
  return { ...JSON.parse(GOLDEN_CATALOG), vendor, ...patch };
}

/** The golden catalog JSON for `vendor` with its one model's fields replaced by `patch`. */
export function goldenModelCatalogJson(
  vendor: string,
  patch: Record<string, unknown>,
): Record<string, unknown> {
  const golden = JSON.parse(GOLDEN_CATALOG);
  return goldenCatalogJson(vendor, { models: [{ ...golden.models[0], ...patch }] });
}

/**
 * Make every `HubApiClient` answer `getVendors` with `GOLDEN_LAUNCH_VENDORS` and
 * `getVendorCatalog(id)` with the golden catalog for `id` (or `catalogs[id]`, raw JSON parsed as
 * the client parses it). Clears the vendor caches and the spin-up dialog's remembered vendor
 * first, so no earlier answer or spin-up is served.
 */
export function stubGoldenVendors(catalogs: Record<string, Record<string, unknown>> = {}) {
  clearVendorCaches();
  window.localStorage.removeItem(SPIN_UP_LAST_VENDOR_STORAGE_KEY);
  const vendors = vi
    .spyOn(HubApiClient.prototype, "getVendors")
    .mockImplementation(async () => goldenLaunchVendors());
  const catalog = vi
    .spyOn(HubApiClient.prototype, "getVendorCatalog")
    .mockImplementation(
      async (id: string): Promise<VendorCatalogResponse> =>
        parseVendorCatalogResponse(catalogs[id] ?? goldenCatalogJson(id), id),
    );
  return { vendors, catalog };
}

/**
 * Wait until an open spin-up dialog has loaded the vendor list and the selected vendor's catalog
 * and can spin up.
 */
export async function waitForSpinUpCatalog(): Promise<void> {
  await screen.findByTestId("spin-up-catalog-source");
  await waitFor(() => expect(screen.getByTestId("spin-up-submit-btn")).toBeEnabled());
}

/**
 * Choose "Advanced…" in an open spin-up dialog whose vendor catalog offers presets, so the
 * dialog shows the posture, sandbox and rule controls and sends `posture` (and a policy) instead
 * of a `permission_preset` (#635 slice E).
 */
export function chooseAdvanced(): void {
  fireEvent.click(screen.getByTestId("spin-up-preset-advanced"));
}
