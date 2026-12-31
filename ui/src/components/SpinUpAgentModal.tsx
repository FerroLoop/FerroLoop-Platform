import React, { useEffect, useRef, useState } from "react";
import { HubApiClient } from "../api/client";
import { effectsRecord } from "../api/ruleSets";
import { roleOptions, selectedRoleOptions, useRoles } from "../hooks/useRoles";
import { useRuleSets } from "../hooks/useRuleSets";
import { useVendorCatalog, useVendors } from "../hooks/useVendors";
import { RECAST_ROLE_OPTIONS } from "./SettingsModal";
import { projectLabel } from "../hooks/useProjects";
import {
  normalizeHydrationStatus,
  normalizeHydrationWarnings,
  type CapabilityDefault,
  type CapabilityEffects,
  type EffortOption,
  type EnrolledNode,
  type ModelOption,
  type PermissionCapability,
  type PermissionEffect,
  type PermissionPosture,
  type PermissionPreset,
  type PermissionRule,
  type PermissionRulePattern,
  type ProjectSummary,
  type ProtectedPathClass as ApiProtectedPathClass,
  type RulePreset,
  type RuleSet,
  type RuleSetsResponse,
  type SessionProtocolKind,
  type SpinUpSessionRequest,
  type SpinUpSessionResponse,
  type VendorCatalogResponse,
  type VendorSummary,
} from "../types/api";

export interface SpinUpProjectOption {
  value: string;
  label: string;
}

/** Spin-Up dropdown options for a project list: the slug is what is sent. */
export function spinUpProjectOptions(
  projects: readonly ProjectSummary[],
): SpinUpProjectOption[] {
  return projects.map((p) => {
    const value = p.slug.trim().toLowerCase();
    return { value, label: projectLabel(p) };
  });
}

export interface SpinUpVendorOption {
  value: string;
  label: string;
}

/**
 * Spin-Up vendor options from the Hub's vendor list (#635): only the vendors whose catalog says
 * they can `launch`, in the Hub's order, with the Hub's label (the id when the label is blank).
 * FerroDeck keeps no vendor list of its own.
 */
export function spinUpVendorOptions(vendors: readonly VendorSummary[]): SpinUpVendorOption[] {
  return vendors
    .filter((v) => v.capabilities.includes("launch"))
    .map((v) => ({ value: v.id, label: v.label.trim() || v.id }));
}

/** The browser-storage key of the vendor of the last successful spin-up. */
export const SPIN_UP_LAST_VENDOR_STORAGE_KEY = "ferrodeck.spin_up.last_vendor";

/** The vendor of the last successful spin-up, or `""` when none is saved or storage fails. */
export function readLastSpinUpVendor(): string {
  try {
    if (typeof window !== "undefined" && window.localStorage) {
      return window.localStorage.getItem(SPIN_UP_LAST_VENDOR_STORAGE_KEY)?.trim() ?? "";
    }
  } catch {
    // Storage is unavailable: no remembered vendor.
  }
  return "";
}

/** Remember `vendor` as the vendor of the last successful spin-up; a storage failure is ignored. */
export function saveLastSpinUpVendor(vendor: string): void {
  try {
    if (typeof window !== "undefined" && window.localStorage) {
      window.localStorage.setItem(SPIN_UP_LAST_VENDOR_STORAGE_KEY, vendor);
    }
  } catch {
    // Storage is unavailable: the choice is not remembered.
  }
}

/**
 * The vendor the dialog selects: `preferred` (the user's choice, else the remembered vendor)
 * while the Hub offers it, otherwise the first vendor the Hub offers, otherwise `""`.
 */
export function resolveSpinUpVendor(
  options: readonly SpinUpVendorOption[],
  preferred: string,
): string {
  return options.some((o) => o.value === preferred) ? preferred : (options[0]?.value ?? "");
}

/** A catalog model's display text: its label or id, marked when the vendor uses it by default. */
export function spinUpModelLabel(model: ModelOption): string {
  const text = model.label ?? model.id;
  return model.is_default ? `${text} (default)` : text;
}

/** An effort's display text: its label, or its id when it has none; the default is marked. */
export function spinUpEffortLabel(effort: EffortOption, defaultEffort: string | null): string {
  const text = effort.label ?? effort.id;
  return effort.id === defaultEffort ? `${text} (default)` : text;
}

/**
 * The text of the effort select's "send nothing" option: `Vendor default`, with the catalog's
 * default effort named when the model lists it (`Vendor default (catalog: High)`). The user's
 * own vendor config can override that default, so the label says where it comes from.
 */
export function spinUpVendorDefaultEffortLabel(model: ModelOption | null): string {
  const effort = model?.efforts.find((e) => e.id === model.default_effort);
  return effort ? `Vendor default (catalog: ${effort.label ?? effort.id})` : "Vendor default";
}

/**
 * The model whose efforts and windows the dialog offers: the chosen model, or with no model
 * chosen the catalog's default model (the vendor uses it when none is chosen). `null` when the
 * catalog does not know which model runs.
 */
export function spinUpEffectiveModel(
  catalog: VendorCatalogResponse | null,
  model: string,
): ModelOption | null {
  if (!catalog) return null;
  return model
    ? (catalog.models.find((m) => m.id === model) ?? null)
    : (catalog.models.find((m) => m.is_default) ?? null);
}

/**
 * The effort the effort select starts at for `model`. A model that requires an effort starts at
 * its `default_effort` when it lists it, otherwise at its first effort; spin-up always sends it.
 * Any other model starts at none (`""`): spin-up sends no effort and the vendor uses its own
 * default, for example the user's own vendor config, until the user picks one.
 */
export function spinUpDefaultEffort(model: ModelOption | null): string {
  if (!model || model.efforts.length === 0 || !model.effort_required) return "";
  if (model.default_effort && model.efforts.some((e) => e.id === model.default_effort)) {
    return model.default_effort;
  }
  return model.efforts[0].id;
}

/** A context window in tokens as short text: `200K tokens`, `1M tokens`, `131,072 tokens`. */
export function formatContextWindow(tokens: number): string {
  if (tokens % 1_000_000 === 0) return `${tokens / 1_000_000}M tokens`;
  if (tokens % 1_000 === 0) return `${tokens / 1_000}K tokens`;
  return `${tokens.toLocaleString("en-US")} tokens`;
}

/**
 * True when the Hub returned a cold built-in fallback (`stale: true`, no `error`, `source: "built_in"`)
 * while live vendor model discovery is still running on the Hub's background thread.
 */
export function isPendingLiveCatalog(catalog: VendorCatalogResponse | null): boolean {
  return (
    catalog !== null &&
    catalog.stale &&
    !catalog.error &&
    catalog.models_source.source === "built_in"
  );
}

/**
 * Where the catalog's model list came from (`models_source`), for the small note under the model
 * select, with the catalog's stale and error state.
 */
export function catalogSourceNote(
  catalog: VendorCatalogResponse,
  options?: { coldReloadExhausted?: boolean },
): string {
  if (isPendingLiveCatalog(catalog)) {
    return options?.coldReloadExhausted
      ? "Models: live list still loading on the Hub · click Retry to check again"
      : "Models: refreshing live list from the vendor…";
  }
  const source = catalog.models_source.source;
  const parts = [
    source === "live"
      ? "Models: read from the vendor"
      : source === "cache"
        ? "Models: read from the vendor's cache file"
        : source === "built_in"
          ? "Models: built-in list"
          : `Models: source ${source}`,
  ];
  if (catalog.stale) parts.push("may be out of date");
  if (catalog.error) parts.push(`last read failed: ${catalog.error.message}`);
  return parts.join(" · ");
}

/**
 * The permission the dialog launches with: a preset of the vendor's catalog (sent as
 * `permission_preset`), or the Advanced controls (sent as `posture` and maybe
 * `permission_policy`).
 */
export type SpinUpPermissionChoice = { kind: "preset"; id: string } | { kind: "advanced" };

/**
 * Whether the dialog asks the user to confirm this preset before it spins up with it, and then
 * sends `confirm_permission_preset: true` (which only the Owner may send). That is a preset with
 * `requires_confirmation`, and also, whatever that flag says, a preset with posture `bypass` or
 * with the sandbox off: the dialog does not trust a catalog that leaves the flag off them.
 */
export function spinUpPresetNeedsConfirmation(preset: PermissionPreset): boolean {
  return preset.requires_confirmation || preset.posture === "bypass" || preset.sandbox === "off";
}

/**
 * Whether the dialog offers only the Advanced controls for these catalog presets: when there is
 * no preset, or every preset needs confirmation (owner decision "Advanced only"). For the second
 * case the Hub serves an empty list; the dialog applies the rule in case a list where every
 * preset needs confirmation reaches it.
 */
export function spinUpPresetsAdvancedOnly(presets: readonly PermissionPreset[]): boolean {
  return presets.every(spinUpPresetNeedsConfirmation);
}

/**
 * The preset the dialog starts at: the catalog's default, else the first preset. Never a preset
 * that needs confirmation (`spinUpPresetNeedsConfirmation`): when the default needs it, the
 * first preset that does not. `null` when every preset needs confirmation (or there is none).
 */
export function spinUpDefaultPreset(
  presets: readonly PermissionPreset[],
): PermissionPreset | null {
  const open = presets.filter((p) => !spinUpPresetNeedsConfirmation(p));
  return open.find((p) => p.is_default) ?? open[0] ?? null;
}

/**
 * The text of the confirm step of a preset that needs confirmation. Only a `bypass` preset with
 * the sandbox off is full access; another preset that needs confirmation is named only.
 */
export function spinUpPresetConfirmText(preset: PermissionPreset): string {
  return preset.posture === "bypass" && preset.sandbox === "off"
    ? `${preset.label}: no limits. The agent can change any file and run any command.`
    : `${preset.label} needs your confirmation.`;
}

/** The style of the dialog's small uppercase field labels. */
const FIELD_LABEL_STYLE: React.CSSProperties = {
  display: "block",
  fontSize: "11px",
  fontWeight: 600,
  color: "var(--text-muted)",
  marginBottom: "4px",
  textTransform: "uppercase",
};

type SpinUpProjectPreference = string | Pick<ProjectSummary, "slug">;

export interface SpinUpAgentModalProps {
  isOpen: boolean;
  onClose: () => void;
  initialProject?: SpinUpProjectPreference | null;
  /** The shared project list for the Project dropdown. Defaults to the built-in list. */
  projects?: readonly ProjectSummary[];
  nodes?: EnrolledNode[];
  defaultNodeId?: string | null;
  onSpinUp?: (req: SpinUpSessionRequest) => Promise<SpinUpSessionResponse>;
  onSpunUp?: (res: SpinUpSessionResponse) => void;
  apiClient?: HubApiClient;
  /** Whether the Experimental ACP transport toggle (`settings.acp_opt_in`) is enabled. */
  acpOptIn?: boolean;
}

export function resolveSpinUpNodeId(
  defaultNodeId?: string | null,
  nodes: readonly EnrolledNode[] = [],
): string {
  const explicit = (defaultNodeId ?? "").trim();
  if (explicit) {
    return explicit;
  }
  const hubNode = nodes.find((n) => n.role === "hub") ?? nodes[0];
  return (hubNode?.node_id || "").trim();
}

export function resolveSpinUpProject(
  rawProject?: SpinUpProjectPreference | null,
  projects: readonly ProjectSummary[] = [],
): string {
  const options = spinUpProjectOptions(projects);
  if (options.length === 0) {
    return "";
  }
  if (rawProject && typeof rawProject !== "string") {
    const slug = rawProject.slug.trim().toLowerCase();
    return options.find((option) => option.value === slug)?.value ?? "";
  }
  const trimmed = (rawProject ?? "").trim().toLowerCase();
  if (!trimmed || trimmed === "all") {
    return "";
  }
  const matched =
    options.find((p) => p.value === trimmed) ??
    projects
      .map((p) => ({
        value: p.slug.trim().toLowerCase(),
        name: p.name.trim().toLowerCase(),
        label: projectLabel(p).trim().toLowerCase(),
      }))
      .find(
        (p) =>
          p.value === trimmed ||
          p.name === trimmed ||
          p.label === trimmed,
      );
  return matched ? matched.value : "";
}

// Record #87: Worktree Policy, Bootstrap (.fl/worktree.toml) & Conflict-Free Port Allocation
export type WorktreePolicyMode = "create" | "reuse" | "shared";

export interface WorktreeBootstrapPreview {
  policy: WorktreePolicyMode;
  worktreePath: string;
  bootstrapConfigPath: string;
  bootstrapHooks: string[];
  allocatedPort: number;
  allocatedVitePort: number;
}

export function computeWorktreeBootstrapPreview(
  persona: string,
  project: string,
  policy: WorktreePolicyMode = "create",
): WorktreeBootstrapPreview {
  const cleanPersona = (persona || "agent").trim().toLowerCase() || "agent";
  const cleanProject = (project || "ferroloop").trim().toLowerCase() || "ferroloop";
  const key = `${cleanProject}:${cleanPersona}`;
  let hash = 0;
  for (let i = 0; i < key.length; i += 1) {
    hash = (hash * 31 + key.charCodeAt(i)) % 800;
  }
  const allocatedPort = 4100 + Math.abs(hash);
  const allocatedVitePort = allocatedPort + 1000;

  const worktreePath =
    policy === "create"
      ? `~/Projects/Artificial-Humanity/.worktrees/${cleanProject}/${cleanPersona}`
      : policy === "reuse"
        ? `~/Projects/Artificial-Humanity/.worktrees/${cleanProject}/reused-${cleanPersona}`
        : `~/Projects/Artificial-Humanity/${cleanProject}`;

  const bootstrapHooks =
    policy === "shared"
      ? ["fl state sync --shared-checkout"]
      : [
          "git submodule update --init",
          "fl state sync --worktree",
          `export PORT=${allocatedPort} VITE_PORT=${allocatedVitePort}`,
        ];

  return {
    policy,
    worktreePath,
    bootstrapConfigPath: ".fl/worktree.toml",
    bootstrapHooks,
    allocatedPort,
    allocatedVitePort,
  };
}

// Record #103: Universal Agent Permission & Auto-Accept Management
// Converged 5-Vendor 3-Layer Model: Posture + Sandbox + Rules
export type UniversalPermissionPosture = PermissionPosture;

export type UniversalSandboxMode = "vendor-default" | "off";

export type UniversalRulePreset = RulePreset;

export type PermissionChangeClass =
  | "hot"
  | "session"
  | "pending-next-start"
  | "respawn";

export type UniversalPermissionMode =
  | "auto-accept"
  | "workspace-write"
  | "granular";

export type PermissionRuleAction = PermissionEffect;

export type ProtectedPathClass = ApiProtectedPathClass;

export type UnenforcedDefaultsMode = "refuse" | "acknowledge";

export type ReceiptClass =
  | "exact"
  | "stricter_downgrade"
  | "tool_scoped_emulation"
  | "unsupported"
  | "native"
  | "downgraded"
  | "emulated"
  | "refused";

export type EvidenceClass =
  | "documented"
  | "schema_defined"
  | "runtime_proven"
  | "unsupported"
  | "live-verified"
  | "docs-verified"
  | "source-verified";

export type CanonicalRulePattern = PermissionRulePattern;

export type CanonicalPermissionRule = PermissionRule;

/**
 * Canonical `PermissionPolicy` v1 (`crates/core/src/permissions/policy.rs`, PR #271).
 * Uses `deny_unknown_fields`: contains no extra UI-only keys.
 */
export interface CanonicalPermissionPolicy {
  schema_version: 1;
  posture: UniversalPermissionPosture;
  sandbox: UniversalSandboxMode;
  require_fs_enforcement?: boolean;
  unenforced_defaults?: UnenforcedDefaultsMode;
  rules: CanonicalPermissionRule[];
}

export interface CanonicalUnenforcedItem {
  capability: UniversalPermissionCapability;
  vendor?: string;
  kind?: PermissionRuleAction;
  effect?: PermissionRuleAction;
  reason?: string;
}

export interface CanonicalReceiptLine {
  subject?: string;
  requested?: string;
  native?: string[];
  class: ReceiptClass;
  evidence: EvidenceClass;
  note?: string;
  summary?: string;
}

export type UniversalPermissionCapability = PermissionCapability;

const EFFECT_RANK: Record<PermissionRuleAction, number> = {
  deny: 0,
  ask: 1,
  allow: 2,
};

export interface BuildCanonicalPolicyInput {
  posture: UniversalPermissionPosture;
  sandbox: UniversalSandboxMode;
  /**
   * Every capability in wire order with its canonical default, as the Hub serves them
   * (`RuleSetsResponse.capabilities`). FerroDeck keeps no copy.
   */
  capabilities: readonly CapabilityDefault[];
  /** The effect of each capability: a served rule set's `effects`, maybe edited. */
  matrix: UniversalPermissionMatrix;
  requireFsEnforcement?: boolean;
  unenforcedDefaults?: UnenforcedDefaultsMode;
  /** Pattern rules: a served rule set's `pattern_rules`, or the user's. */
  patternRules?: CanonicalPermissionRule[];
}

/**
 * The canonical policy of a capability matrix: one whole-capability rule for each capability
 * whose effect differs from its canonical default, then the pattern rules, less the rules the
 * posture disables.
 */
export function buildCanonicalPermissionPolicy(
  input: BuildCanonicalPolicyInput,
): CanonicalPermissionPolicy {
  const {
    posture,
    sandbox,
    capabilities,
    matrix,
    requireFsEnforcement = false,
    unenforcedDefaults = "refuse",
    patternRules = [],
  } = input;
  const order = capabilities.map((c) => c.id);

  const isWriteCap = (cap: UniversalPermissionCapability): boolean =>
    cap === "fs_write_workspace" ||
    cap === "fs_write_external" ||
    cap === "fs_write_protected";

  const candidateRules: CanonicalPermissionRule[] = [];
  for (const { id: cap, default: canonicalDefault } of capabilities) {
    const effect = matrix[cap];
    if (effect === canonicalDefault) {
      continue;
    }
    if (posture === "bypass" && effect !== "allow") {
      continue;
    }
    if (posture === "auto" && effect === "ask") {
      continue;
    }
    if (posture === "accept-edits" && effect === "ask" && isWriteCap(cap)) {
      continue;
    }
    candidateRules.push({ capability: cap, effect });
  }

  for (const r of patternRules) {
    if (posture === "bypass" && r.effect !== "allow") {
      continue;
    }
    if (posture === "auto" && r.effect === "ask") {
      continue;
    }
    if (
      posture === "accept-edits" &&
      r.effect === "ask" &&
      isWriteCap(r.capability)
    ) {
      continue;
    }
    candidateRules.push(
      r.pattern
        ? { capability: r.capability, effect: r.effect, pattern: r.pattern }
        : { capability: r.capability, effect: r.effect },
    );
  }

  candidateRules.sort((a, b) => {
    const capDiff = order.indexOf(a.capability) - order.indexOf(b.capability);
    if (capDiff !== 0) return capDiff;
    return EFFECT_RANK[a.effect] - EFFECT_RANK[b.effect];
  });

  const effectiveRequireFs =
    posture === "bypass" || sandbox === "off" ? false : requireFsEnforcement;

  return {
    schema_version: 1,
    posture,
    sandbox,
    require_fs_enforcement: effectiveRequireFs,
    unenforced_defaults: unenforcedDefaults,
    rules: candidateRules,
  };
}

export type UniversalPermissionMatrix = CapabilityEffects;

/** The served rule set `id`, or `undefined` when the Hub does not offer it. */
export function ruleSetFor(
  ruleSets: RuleSetsResponse,
  id: UniversalRulePreset,
): RuleSet | undefined {
  return ruleSets.rule_sets.find((set) => set.id === id);
}

/**
 * The matrix and pattern rules a permission mode selects: `workspace-write` is the `workspace`
 * rule set, `granular` the `workspace-web` rule set, and `auto-accept` allows every capability
 * but protected paths, which keep their served default. Spin-up does not store the
 * `auto-accept` effects: under the `bypass` posture it shows and sends {@link bypassEffects}
 * (#667). `null` when the Hub does not offer the rule set.
 */
export function permissionModeRules(
  mode: UniversalPermissionMode,
  ruleSets: RuleSetsResponse,
): Pick<RuleSet, "effects" | "pattern_rules"> | null {
  if (mode === "auto-accept") {
    const effects = effectsRecord();
    for (const { id, default: canonicalDefault } of ruleSets.capabilities) {
      effects[id] = id === "fs_write_protected" ? canonicalDefault : "allow";
    }
    return { effects, pattern_rules: [] };
  }
  return ruleSetFor(ruleSets, mode === "workspace-write" ? "workspace" : "workspace-web") ?? null;
}

/** The note shown next to the grid whenever the posture is `bypass` (#667). */
export const BYPASS_GRID_NOTE =
  "Bypass enforces no rules. Every capability is allowed, including writes to protected paths.";

/**
 * The grid under the `bypass` posture: every capability `allow`. Bypass applies no rules and
 * no canonical defaults, so a deny or ask cell would not be enforced, and the Hub refuses a
 * non-allow rule under bypass (`BypassWithRestrictions`). The grid shows and the policy holds
 * exactly this (#667).
 */
export function bypassEffects(
  capabilities: readonly CapabilityDefault[],
): UniversalPermissionMatrix {
  const effects = effectsRecord();
  for (const { id } of capabilities) effects[id] = "allow";
  return effects;
}

export interface PermissionCompileReceipt {
  vendor: string;
  posture: UniversalPermissionPosture;
  sandbox: UniversalSandboxMode;
  policy: CanonicalPermissionPolicy;
  requiresRespawn: boolean;
  unenforced: CanonicalUnenforcedItem[];
  receiptLines: CanonicalReceiptLine[];
  nativeFlagsOrConfig: string;
  downgrades: string[];
  emulationNotices: string[];
  refused: string[];
  respawnOnLaterChange: string[];
}

/** The receipt text for a vendor {@link compileUniversalPermissions} has no preview for. */
export const NO_PERMISSION_PREVIEW = "No permission preview for this vendor.";

/** The vendor names {@link compileUniversalPermissions} has a preview for (matched as substrings). */
const PERMISSION_PREVIEW_VENDOR_KEYS = ["claude", "codex", "antigravity", "agy", "grok", "muse"];

/**
 * Whether {@link compileUniversalPermissions} knows how `vendor` compiles a permission policy.
 * Spin-up sends a policy only for such a vendor; for any other it sends the posture alone.
 */
export function hasPermissionPreview(vendor: string | null | undefined): boolean {
  const v = (vendor ?? "claude").trim().toLowerCase();
  return PERMISSION_PREVIEW_VENDOR_KEYS.some((key) => v.includes(key));
}

export function compileUniversalPermissions(
  vendor: string | null | undefined,
  input: BuildCanonicalPolicyInput,
): PermissionCompileReceipt {
  const { posture, sandbox, capabilities, matrix } = input;
  const v = (vendor ?? "claude").trim().toLowerCase();
  const policy = buildCanonicalPermissionPolicy(input);
  const downgrades: string[] = [];
  const emulationNotices: string[] = [];
  const refused: string[] = [];
  const unenforced: CanonicalUnenforcedItem[] = [];
  const receiptLines: CanonicalReceiptLine[] = [];

  // An explicit deny is a deny rule; a capability left at a default deny has none.
  const hasExplicitDeny = capabilities.some(
    ({ id, default: d }) => matrix[id] === "deny" && d !== "deny",
  );
  if (posture === "bypass" && hasExplicitDeny) {
    refused.push(
      "posture=bypass skips rule evaluation and cannot enforce explicit deny rules.",
    );
  }
  if (input.requireFsEnforcement && sandbox === "off") {
    refused.push(
      "require_fs_enforcement=true requires sandbox=vendor-default (cannot enforce without OS sandbox boundary).",
    );
  }

  if (v.includes("claude")) {
    const postureFlag =
      posture === "ask"
        ? "--permission-mode default"
        : posture === "accept-edits"
          ? "--permission-mode acceptEdits"
          : posture === "auto"
            ? "--permission-mode auto"
            : posture === "plan"
              ? "--permission-mode plan"
              : "--permission-mode bypassPermissions --allow-dangerously-skip-permissions";
    const sandboxFlag =
      sandbox === "off" ? "sandbox.enabled=false" : "sandbox.enabled=true";
    receiptLines.push(
      {
        class: "native",
        summary: `Claude CLI posture flag: ${postureFlag}`,
        evidence: "live-verified",
      },
      {
        class: "native",
        summary: `.claude/settings.local.json (${sandboxFlag})`,
        evidence: "docs-verified",
      },
    );
    // Bypass applies no defaults, so it compiles no protected-path denies.
    if (matrix.fs_write_protected === "deny" && posture !== "bypass") {
      const msg =
        "fs_write_protected compiled as tool-scoped deny rules: Edit(.claude/**), Edit(.git/**) (Edit rules cover every file-editing tool); Bash writes remain governed by shell_exec.";
      emulationNotices.push(msg);
      receiptLines.push({
        class: "emulated",
        summary: msg,
        evidence: "docs-verified",
      });
    }
    return {
      vendor: "claude",
      posture,
      sandbox,
      policy,
      requiresRespawn: false,
      unenforced,
      receiptLines,
      nativeFlagsOrConfig: `${postureFlag} · .claude/settings.local.json (${sandboxFlag})`,
      downgrades,
      emulationNotices,
      refused,
      respawnOnLaterChange: [
        "sandbox",
        ...(posture !== "bypass"
          ? ["posture -> bypass (when not offered at launch)"]
          : []),
      ],
    };
  }

  if (v.includes("codex")) {
    const postureFlag =
      posture === "bypass"
        ? "--ask-for-approval never"
        : posture === "accept-edits" || posture === "auto"
          ? "--ask-for-approval on-request"
          : "--ask-for-approval untrusted";
    const sandboxFlag =
      sandbox === "off"
        ? "--sandbox danger-full-access"
        : "--sandbox workspace-write";
    const combinedFlags =
      posture === "bypass" && sandbox === "off"
        ? "--dangerously-bypass-approvals-and-sandbox"
        : `${postureFlag} ${sandboxFlag}`;
    receiptLines.push({
      class: "native",
      summary: `Codex launch flags: ${combinedFlags}`,
      evidence: "live-verified",
    });
    if (
      matrix.fs_read_external === "deny" ||
      matrix.fs_write_external === "deny"
    ) {
      const msg =
        "codex has no path-glob deny file; external path isolation relies on OS Seatbelt/Landlock sandbox.";
      downgrades.push(msg);
      receiptLines.push({
        class: "downgraded",
        summary: msg,
        evidence: "source-verified",
      });
    }
    return {
      vendor: "codex",
      posture,
      sandbox,
      policy,
      requiresRespawn: false,
      unenforced,
      receiptLines,
      nativeFlagsOrConfig: `${combinedFlags} · ~/.codex/rules/default.rules`,
      downgrades,
      emulationNotices,
      refused,
      respawnOnLaterChange: ["sandbox", "config.toml non-shell rules"],
    };
  }

  if (v.includes("antigravity") || v.includes("agy")) {
    if (matrix.network_web === "deny" || matrix.mcp_tool_call === "deny") {
      const msg =
        "antigravity has no network_web or mcp_tool_call deny primitive; unsupported deny rule refused.";
      refused.push(msg);
    }
    const downgradeShell =
      "shell_exec patterns downgrade to exact-string command(...) entries in ~/.gemini/antigravity/settings.json (no glob/regex).";
    downgrades.push(downgradeShell);
    receiptLines.push({
      class: "downgraded",
      summary: downgradeShell,
      evidence: "docs-verified",
    });
    if (matrix.fs_read_external !== matrix.fs_write_external) {
      const downgradeFs =
        "fs_read_external and fs_write_external share a single allowNonWorkspaceAccess boolean in Antigravity.";
      downgrades.push(downgradeFs);
      receiptLines.push({
        class: "downgraded",
        summary: downgradeFs,
        evidence: "docs-verified",
      });
    }
    const postureFlag =
      posture === "bypass"
        ? "--yolo"
        : posture === "auto"
          ? "terminalAutoExecutionPolicy=auto"
          : posture === "plan"
            ? "planningMode=plan"
            : "terminalAutoExecutionPolicy=off";
    return {
      vendor: "antigravity",
      posture,
      sandbox,
      policy,
      requiresRespawn: false,
      unenforced,
      receiptLines,
      nativeFlagsOrConfig: `${postureFlag} · ~/.gemini/antigravity/settings.json`,
      downgrades,
      emulationNotices,
      refused,
      respawnOnLaterChange: [
        "posture",
        "sandbox",
        "settings.json rules (pending-next-start)",
      ],
    };
  }

  if (v.includes("grok")) {
    if (
      matrix.fs_write_external === "deny" ||
      matrix.network_web === "deny"
    ) {
      refused.push(
        "grok has no path-scoped or network deny primitive; unsupported deny rule refused.",
      );
    }
    const msg =
      "grok supports shell prefix strings in ~/.grok/user-settings.json only; no OS sandbox.";
    downgrades.push(msg);
    receiptLines.push({
      class: "downgraded",
      summary: msg,
      evidence: "source-verified",
    });
    unenforced.push({
      capability: "fs_write_protected",
      effect: matrix.fs_write_protected,
      reason: "Grok CLI has no OS sandbox or path-scoped write deny primitive.",
    });
    const postureFlag =
      posture === "bypass"
        ? "full-auto"
        : posture === "accept-edits" || posture === "auto"
          ? "auto-edit"
          : posture === "plan"
            ? "plan"
            : "default";
    return {
      vendor: "grok",
      posture,
      sandbox,
      policy,
      requiresRespawn: false,
      unenforced,
      receiptLines,
      nativeFlagsOrConfig: `mode=${postureFlag} · ~/.grok/user-settings.json`,
      downgrades,
      emulationNotices,
      refused,
      respawnOnLaterChange: [
        "sandbox",
        "user-settings.json rules (pending-next-start)",
      ],
    };
  }

  if (!v.includes("muse")) {
    // A vendor this preview does not know: no guessed flags, only the vendor-neutral refusals.
    return {
      vendor: v,
      posture,
      sandbox,
      policy,
      requiresRespawn: false,
      unenforced,
      receiptLines,
      nativeFlagsOrConfig: NO_PERMISSION_PREVIEW,
      downgrades,
      emulationNotices,
      refused,
      respawnOnLaterChange: [],
    };
  }

  // Muse
  if (matrix.network_web === "deny") {
    const msg =
      "network_web=deny downgrades to Muse proxy-only sandbox network mode (HTTPS_PROXY=http://localhost:8877).";
    downgrades.push(msg);
    receiptLines.push({
      class: "downgraded",
      summary: msg,
      evidence: "source-verified",
    });
  }
  const musePosture =
    posture === "bypass"
      ? "yolo"
      : posture === "accept-edits" || posture === "auto"
        ? "auto_edit"
        : posture === "plan"
          ? "plan"
          : "default";
  const museSandbox = sandbox === "off" ? "--no-sandbox" : "--sandbox";
  receiptLines.push({
    class: "native",
    summary: `Muse profile=${musePosture} ${museSandbox}`,
    evidence: "source-verified",
  });
  return {
    vendor: "muse",
    posture,
    sandbox,
    policy,
    requiresRespawn: false,
    unenforced,
    receiptLines,
    nativeFlagsOrConfig: `profile=${musePosture} ${museSandbox} · ~/.muse/settings.json`,
    downgrades,
    emulationNotices,
    refused,
    respawnOnLaterChange: [
      "posture",
      "sandbox",
      "settings.json rules (pending-next-start)",
    ],
  };
}

export function resolvePermissionChangeClass(
  vendor?: string | null,
  transport?: string | null,
  target: "posture" | "sandbox" | UniversalPermissionCapability = "posture",
  nextPosture?: UniversalPermissionPosture,
  bypassOfferedAtLaunch = false,
): PermissionChangeClass {
  if (target === "sandbox") {
    return "respawn";
  }
  const v = (vendor ?? "claude").trim().toLowerCase();
  const t = (transport ?? "").trim().toLowerCase();

  if (target === "posture") {
    if (v.includes("claude")) {
      if (nextPosture === "bypass" && !bypassOfferedAtLaunch) {
        return "respawn";
      }
      return "session";
    }
    if (v.includes("grok")) {
      return "session";
    }
    if (v.includes("codex")) {
      return t.includes("app-server") || t.includes("rpc") || t.includes("pipe")
        ? "session"
        : "respawn";
    }
    return "respawn";
  }

  // Capability rule change class
  if (v.includes("claude")) {
    return "hot";
  }
  if (v.includes("codex")) {
    return target === "shell_exec" ? "hot" : "pending-next-start";
  }
  if (v.includes("muse") && t.includes("msp")) {
    return "session";
  }
  return "pending-next-start";
}

export function resolveVendorPermissionPreview(
  vendor?: string | null,
  mode: UniversalPermissionMode = "auto-accept",
): string {
  const v = (vendor ?? "claude").trim().toLowerCase();
  if (mode === "auto-accept") {
    if (v.includes("claude")) return "--dangerously-skip-permissions";
    if (v.includes("codex")) {
      return "--dangerously-bypass-approvals-and-sandbox";
    }
    if (v.includes("antigravity") || v.includes("agy")) {
      return "--yolo (auto-accept)";
    }
    return "--auto-approve";
  }
  if (mode === "workspace-write") {
    if (v.includes("claude")) {
      return "--permission-mode acceptEdits (.claude/settings.local.json)";
    }
    if (v.includes("codex")) {
      return "--ask-for-approval on-request --sandbox workspace-write";
    }
    return "workspace-write (prompt on external/shell)";
  }
  if (v.includes("claude")) {
    return ".claude/settings.local.json (8-capability granular rules)";
  }
  if (v.includes("codex")) {
    return "~/.codex/config.toml (8-capability granular rules)";
  }
  return ".fl/permissions.toml (8-capability granular matrix)";
}

export const SpinUpAgentModal: React.FC<SpinUpAgentModalProps> = ({
  isOpen,
  onClose,
  initialProject = null,
  projects = [],
  nodes = [],
  defaultNodeId = null,
  onSpinUp,
  onSpunUp,
  apiClient,
  acpOptIn = false,
}) => {
  const catalog = useRoles(isOpen, apiClient);
  const roles = roleOptions(RECAST_ROLE_OPTIONS.map((r) => r.value === "lab_manager" ? { ...r, value: "lab-manager" } : r), catalog.roles);
  const [persona, setPersona] = useState("");
  const [project, setProject] = useState<string>(() =>
    resolveSpinUpProject(initialProject, projects),
  );
  const [projectTouched, setProjectTouched] = useState(false);
  // Latest list for the reset effect, which must not rerun when the list refreshes.
  const projectsRef = useRef(projects);
  projectsRef.current = projects;
  const defaultNodeRef = useRef({ defaultNodeId, nodes });
  defaultNodeRef.current = { defaultNodeId, nodes };
  const [role, setRole] = useState<string>("assistant");
  // The vendors, models, efforts and windows come from the Hub's vendor catalog (#635). The
  // vendor is the chosen one while the Hub offers it, otherwise the first vendor it offers. The
  // choice starts at the vendor of the last successful spin-up, remembered in browser storage.
  const [vendorChoice, setVendorChoice] = useState(readLastSpinUpVendor);
  const [model, setModel] = useState("");
  const [sessionProtocolChoice, setSessionProtocolChoice] =
    useState<SessionProtocolKind>("native");
  // An effort or window choice belongs to one vendor and model; another one drops it.
  const [effortChoice, setEffortChoice] = useState<{ key: string; value: string } | null>(null);
  const [windowChoice, setWindowChoice] = useState<{ key: string; value: number } | null>(null);
  const vendorList = useVendors(apiClient, isOpen, { refreshOnOpen: true });
  const vendorOptions = spinUpVendorOptions(vendorList.vendors);
  const vendor = resolveSpinUpVendor(vendorOptions, vendorChoice);
  const selectedVendorSummary = vendorList.vendors.find(
    (candidate) => candidate.id === vendor,
  );
  const googleRemoteControl = selectedVendorSummary?.google_remote_control;
  const showAcpTransportSelector = Boolean(
    acpOptIn && selectedVendorSummary?.acp_supported,
  );
  const effectiveSessionProtocol: SessionProtocolKind = showAcpTransportSelector
    ? sessionProtocolChoice
    : "native";
  // Without a preview of how the vendor compiles a policy, spin-up sends the posture alone.
  const permissionPreviewKnown = hasPermissionPreview(vendor);
  const vendorCatalog = useVendorCatalog(isOpen && vendor ? vendor : null, apiClient);
  const modelCatalog = vendorCatalog.catalog;
  const pendingLiveCatalog = isPendingLiveCatalog(modelCatalog);
  const COLD_CATALOG_MAX_RELOADS = 4;
  const [coldCatalogReload, setColdCatalogReload] = useState<{
    vendor: string;
    attempts: number;
  }>({ vendor: "", attempts: 0 });
  const coldReloadAttempts =
    isOpen && vendor && coldCatalogReload.vendor === vendor
      ? coldCatalogReload.attempts
      : 0;
  const coldReloadExhausted =
    isOpen &&
    Boolean(vendor) &&
    pendingLiveCatalog &&
    !vendorCatalog.loading &&
    !vendorCatalog.refreshing &&
    !vendorCatalog.error &&
    coldReloadAttempts >= COLD_CATALOG_MAX_RELOADS;
  useEffect(() => {
    if (!isOpen || !vendor || !pendingLiveCatalog) {
      if (coldCatalogReload.attempts !== 0) {
        setColdCatalogReload({ vendor: "", attempts: 0 });
      }
      return;
    }
    if (coldCatalogReload.vendor !== vendor && coldCatalogReload.attempts !== 0) {
      setColdCatalogReload({ vendor: "", attempts: 0 });
      return;
    }
    if (
      vendorCatalog.loading ||
      vendorCatalog.refreshing ||
      vendorCatalog.error ||
      coldReloadAttempts >= COLD_CATALOG_MAX_RELOADS
    ) {
      return;
    }
    const timer = window.setTimeout(() => {
      setColdCatalogReload((prev) => ({
        vendor,
        attempts: prev.vendor === vendor ? prev.attempts + 1 : 1,
      }));
      void vendorCatalog.reload();
    }, 1_500);
    return () => window.clearTimeout(timer);
  }, [
    isOpen,
    vendor,
    pendingLiveCatalog,
    coldCatalogReload.vendor,
    coldCatalogReload.attempts,
    coldReloadAttempts,
    vendorCatalog.loading,
    vendorCatalog.refreshing,
    vendorCatalog.error,
    vendorCatalog.reload,
  ]);
  const retryVendorCatalog = () => {
    setColdCatalogReload((prev) =>
      prev.attempts === 0 ? prev : { vendor: "", attempts: 0 },
    );
    void vendorCatalog.reload();
  };
  // Never surface stale cold-startup built-in placeholders as selectable live models while
  // the Hub's background live probe is still finishing.
  const selectableModels = pendingLiveCatalog ? [] : (modelCatalog?.models ?? []);
  const chosenModel = selectableModels.some((m) => m.id === model) ? model : "";
  const effectiveModel = pendingLiveCatalog
    ? null
    : spinUpEffectiveModel(modelCatalog, chosenModel);
  const choiceKey = JSON.stringify([vendor, chosenModel]);
  const efforts = effectiveModel?.efforts ?? [];
  const effortRequired = effectiveModel?.effort_required ?? false;
  // Unchanged, the effort is sent only when the model requires one; otherwise it starts at the
  // vendor's own default and is sent only once the user picks one.
  const defaultEffort = spinUpDefaultEffort(effectiveModel);
  const effort =
    effortChoice?.key === choiceKey &&
    (efforts.some((e) => e.id === effortChoice.value) ||
      (effortChoice.value === "" && !effortRequired))
      ? effortChoice.value
      : defaultEffort;
  const windows = effectiveModel?.selectable_windows ?? [];
  const contextWindow =
    windowChoice?.key === choiceKey && windows.includes(windowChoice.value)
      ? windowChoice.value
      : null;
  const vendorsReady =
    !vendorList.loading && !vendorList.error && vendorOptions.length > 0;
  const backgroundColdReloading =
    vendorCatalog.loading && modelCatalog !== null && pendingLiveCatalog && !vendorCatalog.error;
  const catalogReady =
    vendor !== "" &&
    modelCatalog !== null &&
    (!vendorCatalog.loading || backgroundColdReloading) &&
    !vendorCatalog.error;
  // The permission comes from the vendor catalog's presets (#635 slice E): the catalog's default
  // preset until the user picks another one or Advanced. A choice belongs to one vendor; another
  // vendor starts at its own default. A vendor with no preset the user can pick without
  // confirmation offers only Advanced. Until the catalog loads there is no choice and no preset.
  const [permissionChoice, setPermissionChoice] = useState<{
    vendor: string;
    choice: SpinUpPermissionChoice;
  } | null>(null);
  const [presetConfirmed, setPresetConfirmed] = useState<{
    catalog: VendorCatalogResponse;
    preset: PermissionPreset;
  } | null>(null);
  const presets = catalogReady && modelCatalog ? modelCatalog.permission_presets : [];
  const advancedOnly = catalogReady && spinUpPresetsAdvancedOnly(presets);
  const userChoice = permissionChoice?.vendor === vendor ? permissionChoice.choice : null;
  const userChoiceOffered =
    userChoice !== null &&
    (userChoice.kind === "advanced" || presets.some((p) => p.id === userChoice.id));
  const defaultPreset = spinUpDefaultPreset(presets);
  const chosenPermission: SpinUpPermissionChoice | null = !catalogReady
    ? null
    : advancedOnly
      ? { kind: "advanced" }
      : userChoiceOffered && userChoice
        ? userChoice
        : defaultPreset
          ? { kind: "preset", id: defaultPreset.id }
          : { kind: "advanced" };
  const advanced = chosenPermission?.kind === "advanced";
  const selectedPreset =
    chosenPermission?.kind === "preset"
      ? (presets.find((p) => p.id === chosenPermission.id) ?? null)
      : null;
  const selectedPresetAsksConfirmation =
    selectedPreset !== null && spinUpPresetNeedsConfirmation(selectedPreset);
  const presetIsConfirmed =
    presetConfirmed !== null &&
    presetConfirmed.catalog === modelCatalog &&
    presetConfirmed.preset === selectedPreset;
  // A refresh can reuse the ID with different permissions. Discard consent when its snapshot
  // stops being current so returning to a cached snapshot cannot restore it.
  if (presetConfirmed && !presetIsConfirmed) {
    setPresetConfirmed(null);
  }
  const presetNeedsConfirmation = selectedPresetAsksConfirmation && !presetIsConfirmed;
  const choosePermission = (choice: SpinUpPermissionChoice) => {
    setPermissionChoice({ vendor, choice });
    setPresetConfirmed(null);
  };
  // Never a spin-up with a guessed vendor: the vendor list and its catalog must be loaded.
  const launchBlockedReason = vendorList.loading
    ? "The vendor list is still loading."
    : vendorList.error
      ? `The vendor list could not be loaded: ${vendorList.error}`
      : vendorOptions.length === 0
        ? "The Hub offers no vendor that can launch."
        : vendorCatalog.loading && !backgroundColdReloading
          ? "The vendor's models are still loading."
          : vendorCatalog.error
            ? `The vendor's models could not be loaded: ${vendorCatalog.error}`
            : !catalogReady
              ? "The vendor's models are not loaded."
              : presetNeedsConfirmation && selectedPreset
                ? `Confirm the ${selectedPreset.label} preset to spin up with it.`
                : null;
  const [nodeId, setNodeId] = useState<string>(() =>
    resolveSpinUpNodeId(defaultNodeId, nodes),
  );
  const [nodeIdTouched, setNodeIdTouched] = useState(false);
  const [hosted, setHosted] = useState(true);
  const [worktreePolicy, setWorktreePolicy] =
    useState<WorktreePolicyMode>("create");
  const [worktreePolicyTouched, setWorktreePolicyTouched] = useState(false);
  const [posture, setPosture] = useState<UniversalPermissionPosture>("auto");
  const [sandbox, setSandbox] =
    useState<UniversalSandboxMode>("vendor-default");
  const [rulePreset, setRulePreset] =
    useState<UniversalRulePreset>("workspace");
  const [permissionMode, setPermissionMode] =
    useState<UniversalPermissionMode>("auto-accept");
  // The rule presets come from the Hub (#667). Until they load, there is no matrix: the rule
  // controls are disabled and the spin-up sends the posture alone.
  const { ruleSets, error: ruleSetsError } = useRuleSets(isOpen, apiClient);
  const [permissionMatrix, setPermissionMatrix] =
    useState<UniversalPermissionMatrix | null>(null);
  const [patternRules, setPatternRules] = useState<CanonicalPermissionRule[]>([]);
  const [requireFsEnforcement, setRequireFsEnforcement] = useState(false);
  const [unenforcedDefaults, setUnenforcedDefaults] =
    useState<UnenforcedDefaultsMode>("refuse");
  const [permissionsTouched, setPermissionsTouched] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [lastSpinUpResult, setLastSpinUpResult] =
    useState<SpinUpSessionResponse | null>(null);

  useEffect(() => {
    if (!ruleSets || permissionMatrix) return;
    const set = ruleSetFor(ruleSets, rulePreset);
    if (set) {
      setPermissionMatrix(effectsRecord(set.effects));
      setPatternRules(set.pattern_rules);
    }
  }, [ruleSets, permissionMatrix, rulePreset]);
  const rulesReady = ruleSets !== null && permissionMatrix !== null;
  // Under bypass the grid, the receipt, and the policy are all-allow with no pattern rules.
  // `permissionMatrix` keeps the user's non-bypass grid, so leaving bypass restores it (#667).
  const isBypass = posture === "bypass";
  const effectiveMatrix: UniversalPermissionMatrix | null =
    ruleSets && permissionMatrix
      ? isBypass
        ? bypassEffects(ruleSets.capabilities)
        : permissionMatrix
      : null;
  const effectivePatternRules = isBypass ? [] : patternRules;

  useEffect(() => {
    if (isOpen) {
      setProject(resolveSpinUpProject(initialProject, projectsRef.current));
      setProjectTouched(false);
      setNodeId(
        resolveSpinUpNodeId(
          defaultNodeRef.current.defaultNodeId,
          defaultNodeRef.current.nodes,
        ),
      );
      setNodeIdTouched(false);
      // Every open starts at the remembered vendor with its defaults: no model, effort or window
      // from an earlier open, cancelled or not.
      setVendorChoice(readLastSpinUpVendor());
      setModel("");
      setSessionProtocolChoice("native");
      setEffortChoice(null);
      setWindowChoice(null);
      // No remembered permission: the catalog's default preset, unconfirmed.
      setPermissionChoice(null);
      setPresetConfirmed(null);
      setPosture("auto");
      setWorktreePolicyTouched(false);
      setPermissionsTouched(false);
      setLastSpinUpResult(null);
    }
  }, [initialProject, isOpen]);

  const resolvedDefaultProject = resolveSpinUpProject(initialProject, projects);
  useEffect(() => {
    if (
      isOpen &&
      !projectTouched &&
      (!project.trim() ||
        !projects.some((p) => p.slug.trim().toLowerCase() === project)) &&
      resolvedDefaultProject !== project
    ) {
      setProject(resolvedDefaultProject);
    }
  }, [isOpen, projectTouched, project, projects, resolvedDefaultProject]);

  const resolvedDefaultNodeId = resolveSpinUpNodeId(defaultNodeId, nodes);
  const selectedNodeIsKnown = !nodeId.trim() || nodeId.trim() === defaultNodeId?.trim() ||
    nodes.some((node) => node.node_id.trim() === nodeId.trim());
  useEffect(() => {
    if (isOpen && !selectedNodeIsKnown) {
      // Do not keep a node selected after the registry no longer offers it.
      setNodeId("");
      setNodeIdTouched(true);
    } else if (isOpen && !nodeIdTouched && !nodeId.trim() && resolvedDefaultNodeId) {
      setNodeId(resolvedDefaultNodeId);
    }
  }, [isOpen, nodeIdTouched, nodeId, resolvedDefaultNodeId, selectedNodeIsKnown]);

  // A submit error lasts until the user changes an input (the form's onChange), retries
  // (handleSubmit), or the dialog closes or reopens. It must not depend on `submitting`: a
  // failed spin-up sets the error and ends `submitting` in one render.
  useEffect(() => {
    setError(null);
  }, [isOpen]);

  useEffect(() => {
    if (!isOpen) return;
    const handleKeyDownEscape = (event: KeyboardEvent) => {
      if (event.key === "Escape" && !submitting) {
        onClose();
      }
    };
    window.addEventListener("keydown", handleKeyDownEscape);
    return () => window.removeEventListener("keydown", handleKeyDownEscape);
  }, [isOpen, submitting, onClose]);

  if (!isOpen) {
    return null;
  }

  const projectDropdownOptions = spinUpProjectOptions(projects);
  if (project && !projectDropdownOptions.some((o) => o.value === project)) {
    // The selected project (a deleted one) stays selectable.
    projectDropdownOptions.unshift({ value: project, label: project });
  }

  const nodeOptions = new Map<string, string>();
  for (const node of nodes) {
    const id = node.node_id.trim();
    if (id) nodeOptions.set(id, node.display_name?.trim() || id);
  }
  const defaultId = defaultNodeId?.trim();
  if (defaultId && !nodeOptions.has(defaultId)) nodeOptions.set(defaultId, defaultId);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    const trimmedPersona = persona.trim().toLowerCase();
    if (!trimmedPersona) {
      setError("Please enter a persona name (e.g. kacey).");
      return;
    }
    const trimmedProject = project.trim().toLowerCase();
    if (!trimmedProject) {
      setError("Please select a project.");
      return;
    }

    if (launchBlockedReason) {
      setError(launchBlockedReason);
      return;
    }

    if (advanced && posture === "bypass" && !rulesReady) {
      setError("Posture bypass needs the Hub's rule sets; they are not available.");
      return;
    }

    setError(null);
    setSubmitting(true);

    const worktreePreview = computeWorktreeBootstrapPreview(
      trimmedPersona,
      trimmedProject,
      worktreePolicy,
    );

    const trimmedNodeId = selectedNodeIsKnown ? nodeId.trim() : "";
    const payload: SpinUpSessionRequest = {
      persona: trimmedPersona,
      project: trimmedProject,
      role,
      vendor,
      ...(chosenModel ? { model: chosenModel } : {}),
      ...(effort ? { thinking_level: effort } : {}),
      ...(contextWindow !== null ? { context_window: contextWindow } : {}),
      ...(effectiveSessionProtocol === "acp_v1_stdio"
        ? { session_protocol: "acp_v1_stdio" as const }
        : {}),
      // A preset carries its own posture: the posture is left out, so it cannot disagree.
      ...(selectedPreset ? {} : { posture }),
      ...(trimmedNodeId ? { node_id: trimmedNodeId } : {}),
      hosted,
      ...(worktreePolicyTouched
        ? {
            worktree_policy: worktreePolicy,
            allocated_port: worktreePreview.allocatedPort,
            allocated_vite_port: worktreePreview.allocatedVitePort,
          }
        : {}),
      // A preset is sent by id, never with a policy; the Hub resolves it from its catalog.
      ...(selectedPreset
        ? {
            permission_preset: selectedPreset.id,
            ...(selectedPresetAsksConfirmation ? { confirm_permission_preset: true } : {}),
          }
        : {}),
      // Advanced: never a policy built from missing rule sets: without them, the posture alone.
      ...(advanced && permissionsTouched && permissionPreviewKnown && ruleSets && effectiveMatrix
        ? {
            permission_policy: buildCanonicalPermissionPolicy({
              posture,
              sandbox,
              capabilities: ruleSets.capabilities,
              matrix: effectiveMatrix,
              requireFsEnforcement,
              unenforcedDefaults,
              patternRules: effectivePatternRules,
            }),
          }
        : {}),
    };

    try {
      let res: SpinUpSessionResponse;
      if (onSpinUp) {
        res = await onSpinUp(payload);
      } else if (apiClient) {
        res = await apiClient.spinUpSession(payload);
      } else {
        const client = new HubApiClient();
        res = await client.spinUpSession(payload);
      }
      const normalizedRes: SpinUpSessionResponse = {
        ...res,
        hydration_status: normalizeHydrationStatus(res.hydration_status),
        warnings: normalizeHydrationWarnings(res.warnings),
      };
      setLastSpinUpResult(normalizedRes);
      saveLastSpinUpVendor(vendor);
      onSpunUp?.(normalizedRes);
      setPersona("");
      setModel("");
      onClose();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to create new agent session");
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div
      className="fd-modal-backdrop"
      onClick={() => {
        if (!submitting) {
          onClose();
        }
      }}
    >
      <div
        role="dialog"
        aria-modal="true"
        aria-label="New Agent Session"
        data-testid="spin-up-agent-modal"
        className="fd-modal"
        onClick={(e) => e.stopPropagation()}
        style={{ maxWidth: "480px" }}
      >
        <div
          className="fd-modal-header"
          style={{
            display: "flex",
            alignItems: "center",
            justifyContent: "space-between",
            gap: "8px",
            marginBottom: "14px",
          }}
        >
          <h2 style={{ margin: 0, fontSize: "16px", fontWeight: 700, flex: 1, minWidth: 0 }}>
            New Agent Session
          </h2>
          <button
            type="button"
            className="fd-btn"
            style={{ flexShrink: 0 }}
            onClick={onClose}
            disabled={submitting}
            aria-label="Close New Agent Modal"
          >
            ✕
          </button>
        </div>

        <p style={{ margin: "0 0 14px 0", fontSize: "12px", color: "var(--text-secondary)" }}>
          Launch a zero-terminal agent runtime session, register its persona in the workspace
          roster, and dispatch its root startup hydration prompt automatically.
        </p>

        {error && (
          <div
            role="alert"
            style={{
              marginBottom: "12px",
              padding: "8px 10px",
              borderRadius: "var(--radius-md)",
              backgroundColor: "rgba(239, 68, 68, 0.14)",
              border: "1px solid rgba(239, 68, 68, 0.45)",
              color: "#FCA5A5",
              fontSize: "12px",
            }}
          >
            {error}
          </div>
        )}

        <form
          onSubmit={(e) => void handleSubmit(e)}
          onChange={() => setError(null)}
          style={{ display: "flex", flexDirection: "column", gap: "12px" }}
        >
          <div>
            <label
              htmlFor="fd-spin-up-persona"
              style={{
                display: "block",
                fontSize: "11px",
                fontWeight: 600,
                color: "var(--text-muted)",
                marginBottom: "4px",
                textTransform: "uppercase",
              }}
            >
              Persona Name
            </label>
            <input
              id="fd-spin-up-persona"
              type="text"
              name="fd-spin-up-persona"
              autoComplete="off"
              autoCorrect="off"
              autoCapitalize="off"
              spellCheck={false}
              data-1p-ignore="true"
              data-lpignore="true"
              data-form-type="other"
              data-testid="spin-up-persona-input"
              className="fd-input fd-mono"
              placeholder="e.g. kacey"
              value={persona}
              onChange={(e) => setPersona(e.target.value)}
              disabled={submitting}
              style={{ width: "100%" }}
            />
          </div>

          <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: "10px" }}>
            <div>
              <label
                htmlFor="fd-spin-up-project"
                style={{
                  display: "block",
                  fontSize: "11px",
                  fontWeight: 600,
                  color: "var(--text-muted)",
                  marginBottom: "4px",
                  textTransform: "uppercase",
                }}
              >
                Project
              </label>
              <select
                id="fd-spin-up-project"
                data-testid="spin-up-project-select"
                className="fd-select fd-mono"
                value={project}
                onChange={(e) => {
                  setProject(e.target.value);
                  setProjectTouched(true);
                }}
                disabled={submitting}
                style={{ width: "100%" }}
              >
                {(!project || projectDropdownOptions.length === 0) && (
                  <option value="">Select a project…</option>
                )}
                {projectDropdownOptions.map((proj) => (
                  <option key={proj.value} value={proj.value}>
                    {proj.label}
                  </option>
                ))}
              </select>
            </div>

            <div>
              <label
                htmlFor="fd-spin-up-role"
                style={{
                  display: "block",
                  fontSize: "11px",
                  fontWeight: 600,
                  color: "var(--text-muted)",
                  marginBottom: "4px",
                  textTransform: "uppercase",
                }}
              >
                Role
              </label>
              <select
                id="fd-spin-up-role"
                data-testid="spin-up-role-select"
                className="fd-select fd-mono"
                value={role}
                onChange={(e) => setRole(e.target.value)}
                disabled={submitting}
                style={{ width: "100%" }}
              >
                {selectedRoleOptions(roles, role, catalog.roles).map((r) => (
                  <option key={r.value} value={r.value}>
                    {r.label}
                  </option>
                ))}
              </select>
              {catalog.loading && <div role="status">Loading roles…</div>}
              {catalog.error && <div role="status">Role catalog: {catalog.error}. Existing roles remain available.</div>}
            </div>
          </div>

          <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: "10px" }}>
            <div>
              <label
                htmlFor="fd-spin-up-vendor"
                style={{
                  display: "block",
                  fontSize: "11px",
                  fontWeight: 600,
                  color: "var(--text-muted)",
                  marginBottom: "4px",
                  textTransform: "uppercase",
                }}
              >
                Vendor Runtime
              </label>
              <select
                id="fd-spin-up-vendor"
                data-testid="spin-up-vendor-select"
                className="fd-select fd-mono"
                value={vendor}
                onChange={(e) => {
                  setVendorChoice(e.target.value);
                  setModel("");
                  setSessionProtocolChoice("native");
                  setPermissionChoice(null);
                  setPresetConfirmed(null);
                }}
                disabled={submitting || !vendorsReady}
                style={{ width: "100%" }}
              >
                {vendorOptions.length === 0 && (
                  <option value="">
                    {vendorList.loading
                      ? "Loading vendors…"
                      : vendorList.error
                        ? "Vendors unavailable"
                        : "No vendor can launch"}
                  </option>
                )}
                {vendorOptions.map((v) => (
                  <option key={v.value} value={v.value}>
                    {v.label}
                  </option>
                ))}
              </select>
            </div>

            <div>
              <label
                htmlFor="fd-spin-up-model"
                style={{
                  display: "block",
                  fontSize: "11px",
                  fontWeight: 600,
                  color: "var(--text-muted)",
                  marginBottom: "4px",
                  textTransform: "uppercase",
                }}
              >
                Model (Optional)
              </label>
              <select
                id="fd-spin-up-model"
                name="fd-spin-up-model"
                data-testid="spin-up-model-input"
                className="fd-select fd-mono"
                value={chosenModel}
                onChange={(e) => setModel(e.target.value)}
                disabled={submitting || modelCatalog === null}
                style={{ width: "100%" }}
              >
                <option value="">Vendor default</option>
                {selectableModels.map((m) => (
                  <option key={m.id} value={m.id}>
                    {spinUpModelLabel(m)}
                  </option>
                ))}
              </select>
            </div>
          </div>

          {showAcpTransportSelector && (
            <div
              data-testid="spin-up-transport-section"
              style={{
                display: "flex",
                flexDirection: "column",
                gap: "6px",
                padding: "8px 10px",
                borderRadius: "6px",
                border: "1px solid var(--border-subtle)",
                backgroundColor: "var(--bg-elevated)",
              }}
            >
              <div
                style={{
                  display: "flex",
                  alignItems: "center",
                  justifyContent: "space-between",
                  gap: "8px",
                  flexWrap: "wrap",
                }}
              >
                <label
                  htmlFor="fd-spin-up-transport"
                  style={{ ...FIELD_LABEL_STYLE, marginBottom: 0 }}
                >
                  Session Transport
                </label>
                {!selectedVendorSummary?.acp_production_admitted && (
                  <span
                    data-testid="spin-up-acp-experimental-badge"
                    className="fd-badge fd-mono"
                    style={{
                      fontSize: "10px",
                      backgroundColor: "rgba(245, 158, 11, 0.16)",
                      borderColor: "rgba(245, 158, 11, 0.45)",
                      color: "#FBBF24",
                    }}
                  >
                    Experimental · Not production-admitted
                  </span>
                )}
              </div>
              <select
                id="fd-spin-up-transport"
                aria-label="Session Transport"
                data-testid="spin-up-transport-select"
                className="fd-select fd-mono"
                value={effectiveSessionProtocol}
                onChange={(e) =>
                  setSessionProtocolChoice(
                    e.target.value === "acp_v1_stdio" ? "acp_v1_stdio" : "native",
                  )
                }
                disabled={submitting}
                style={{ width: "100%" }}
              >
                <option value="native">Native (Direct PTY)</option>
                <option value="acp_v1_stdio">Experimental ACP (stdio)</option>
              </select>
              {effectiveSessionProtocol === "acp_v1_stdio" &&
                selectedVendorSummary?.acp_operation_support &&
                (selectedVendorSummary.acp_operation_support.reset !== "supported" ||
                  selectedVendorSummary.acp_operation_support.compact !== "supported") && (
                  <div
                    data-testid="spin-up-acp-limitations-note"
                    style={{
                      fontSize: "11px",
                      color: "var(--text-secondary)",
                    }}
                  >
                    Experimental ACP opt-in: Reset and Compact are unsupported on this
                    vendor profile; Direct PTY remains the default transport.
                  </div>
                )}
            </div>
          )}

          {(efforts.length > 0 || windows.length > 0) && (
            <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: "10px" }}>
              {efforts.length > 0 && effectiveModel && (
                <div>
                  <label htmlFor="fd-spin-up-effort" style={FIELD_LABEL_STYLE}>
                    Effort
                  </label>
                  <select
                    id="fd-spin-up-effort"
                    data-testid="spin-up-effort-select"
                    className="fd-select fd-mono"
                    value={effort}
                    onChange={(e) => setEffortChoice({ key: choiceKey, value: e.target.value })}
                    disabled={submitting}
                    style={{ width: "100%" }}
                  >
                    {!effortRequired && (
                      <option value="">{spinUpVendorDefaultEffortLabel(effectiveModel)}</option>
                    )}
                    {efforts.map((e) => (
                      <option key={e.id} value={e.id}>
                        {effortRequired
                          ? spinUpEffortLabel(e, effectiveModel.default_effort)
                          : (e.label ?? e.id)}
                      </option>
                    ))}
                  </select>
                </div>
              )}
              {windows.length > 0 && effectiveModel && (
                <div>
                  <label htmlFor="fd-spin-up-window" style={FIELD_LABEL_STYLE}>
                    Context Window
                  </label>
                  <select
                    id="fd-spin-up-window"
                    data-testid="spin-up-window-select"
                    className="fd-select fd-mono"
                    value={contextWindow === null ? "" : String(contextWindow)}
                    onChange={(e) =>
                      setWindowChoice(
                        e.target.value
                          ? { key: choiceKey, value: Number(e.target.value) }
                          : null,
                      )
                    }
                    disabled={submitting}
                    style={{ width: "100%" }}
                  >
                    <option value="">Default</option>
                    {windows.map((w) => (
                      <option key={w} value={String(w)}>
                        {w === effectiveModel.context_window
                          ? `${formatContextWindow(w)} (model default)`
                          : formatContextWindow(w)}
                      </option>
                    ))}
                  </select>
                  <div
                    data-testid="spin-up-window-note"
                    style={{ fontSize: "10.5px", color: "var(--text-muted)", marginTop: "2px" }}
                  >
                    Recorded; not applied at launch yet.
                  </div>
                </div>
              )}
            </div>
          )}

          <div
            data-testid="spin-up-vendor-status"
            role={vendorList.error || vendorCatalog.error ? "alert" : "status"}
            style={{ fontSize: "11px", color: "var(--text-muted)", marginTop: "-4px" }}
          >
            {vendorList.loading && vendorOptions.length === 0
              ? "Loading vendors from the Hub…"
              : vendorList.error
                ? `Vendors unavailable: ${vendorList.error}`
                : vendorOptions.length === 0
                  ? "The Hub offers no vendor that can launch."
                  : vendorCatalog.error
                    ? `Models unavailable: ${vendorCatalog.error}`
                    : modelCatalog === null || (vendorCatalog.loading && !backgroundColdReloading)
                      ? "Loading models…"
                      : (
                        <span data-testid="spin-up-catalog-source">
                          {catalogSourceNote(modelCatalog, { coldReloadExhausted })}
                        </span>
                      )}
            {vendorList.error && (
              <>
                {" "}
                <button
                  type="button"
                  className="fd-btn"
                  data-testid="spin-up-vendor-retry-btn"
                  onClick={() => void vendorList.reload()}
                  style={{ fontSize: "11px", padding: "0 6px" }}
                >
                  Retry
                </button>
              </>
            )}
            {!vendorList.error &&
              vendorOptions.length > 0 &&
              (vendorCatalog.error || coldReloadExhausted) && (
                <>
                  {" "}
                  <button
                    type="button"
                    className="fd-btn"
                    data-testid="spin-up-catalog-retry-btn"
                    onClick={retryVendorCatalog}
                    style={{ fontSize: "11px", padding: "0 6px" }}
                  >
                    Retry
                  </button>
                </>
              )}
          </div>
          {!vendorList.loading &&
            !vendorList.error &&
            googleRemoteControl !== undefined && (
              <div
                data-testid="spin-up-remote-control"
                style={{ fontSize: "11px", color: "var(--text-muted)" }}
              >
                Hub reports Google Remote Control {googleRemoteControl ? "enabled" : "disabled"}.
              </div>
            )}

          <div>
            <label
              htmlFor="fd-spin-up-node"
              style={{
                display: "block",
                fontSize: "11px",
                fontWeight: 600,
                color: "var(--text-muted)",
                marginBottom: "4px",
                textTransform: "uppercase",
              }}
            >
              Target Node
            </label>
            <select
              id="fd-spin-up-node"
              name="fd-spin-up-node"
              data-testid="spin-up-node-select"
              className="fd-select fd-mono"
              value={selectedNodeIsKnown ? nodeId : ""}
              onChange={(e) => {
                setNodeId(e.target.value);
                setNodeIdTouched(true);
              }}
              disabled={submitting}
              style={{ width: "100%" }}
            >
              <option value="">Hub default</option>
              {Array.from(nodeOptions, ([id, label]) => (
                <option key={id} value={id}>{label}</option>
              ))}
            </select>
          </div>

          {/* Record #87: Worktree Policy, Bootstrap (.fl/worktree.toml) & Port Allocation */}
          {(() => {
            const preview = computeWorktreeBootstrapPreview(
              persona,
              project,
              worktreePolicy,
            );
            return (
              <div
                data-testid="spin-up-worktree-preview"
                style={{
                  display: "flex",
                  flexDirection: "column",
                  gap: "6px",
                  padding: "8px 10px",
                  borderRadius: "6px",
                  backgroundColor: "var(--bg-elevated)",
                  border: "1px solid var(--border-subtle)",
                  fontSize: "11.5px",
                }}
              >
                <div
                  style={{
                    display: "flex",
                    alignItems: "center",
                    justifyContent: "space-between",
                    gap: "8px",
                    flexWrap: "wrap",
                  }}
                >
                  <label
                    htmlFor="fd-spin-up-worktree-policy"
                    style={{
                      fontSize: "11px",
                      fontWeight: 600,
                      color: "var(--text-muted)",
                      textTransform: "uppercase",
                    }}
                  >
                    Worktree Policy
                  </label>
                  <span
                    className="fd-badge fd-mono"
                    data-testid="spin-up-allocated-ports-badge"
                    style={{
                      backgroundColor: "rgba(56, 189, 248, 0.14)",
                      borderColor: "rgba(56, 189, 248, 0.4)",
                      color: "var(--accent-primary)",
                      fontSize: "10.5px",
                    }}
                  >
                    PORT={preview.allocatedPort} · VITE_PORT={preview.allocatedVitePort}
                  </span>
                </div>
                <select
                  id="fd-spin-up-worktree-policy"
                  aria-label="Worktree Policy"
                  data-testid="spin-up-worktree-policy-select"
                  className="fd-select fd-mono"
                  value={worktreePolicy}
                  disabled={submitting}
                  onChange={(e) => {
                    setWorktreePolicyTouched(true);
                    setWorktreePolicy(e.target.value as WorktreePolicyMode);
                  }}
                  style={{ width: "100%" }}
                >
                  <option value="create">
                    create (Isolated branch worktree)
                  </option>
                  <option value="reuse">
                    reuse (Existing worktree checkout)
                  </option>
                  <option value="shared">
                    shared (Primary project checkout)
                  </option>
                </select>
                <div
                  className="fd-mono"
                  data-testid="spin-up-worktree-path"
                  style={{ fontSize: "10.5px", color: "var(--text-secondary)" }}
                >
                  Path: {preview.worktreePath}
                </div>
                <div
                  className="fd-mono"
                  data-testid="spin-up-bootstrap-hooks"
                  style={{ fontSize: "10.5px", color: "var(--text-muted)" }}
                >
                  {preview.bootstrapConfigPath}: {preview.bootstrapHooks.join(" && ")}
                </div>
              </div>
            );
          })()}

          {/* #635 slice E: the vendor catalog's permission presets, or Advanced. */}
          <div
            data-testid="spin-up-presets-section"
            style={{
              display: "flex",
              flexDirection: "column",
              gap: "6px",
              padding: "8px 10px",
              borderRadius: "6px",
              backgroundColor: "var(--bg-elevated)",
              border: "1px solid var(--border-subtle)",
              fontSize: "11.5px",
            }}
          >
            <span
              id="fd-spin-up-permissions-label"
              style={{ ...FIELD_LABEL_STYLE, marginBottom: 0 }}
            >
              Permissions
            </span>
            {!catalogReady ? (
              <div
                data-testid="spin-up-presets-status"
                role="status"
                style={{ fontSize: "10.5px", color: "var(--text-muted)" }}
              >
                {vendorList.error || vendorCatalog.error
                  ? "Permission presets unavailable: the vendor's catalog could not be loaded."
                  : vendorList.loading || vendorCatalog.loading || (vendor !== "" && !modelCatalog)
                    ? "Loading permission presets…"
                    : "No vendor's permission presets to show."}
              </div>
            ) : advancedOnly ? (
              <div
                role="note"
                data-testid="spin-up-presets-advanced-only"
                style={{ fontSize: "10.5px", color: "var(--text-muted)" }}
              >
                {presets.length === 0
                  ? "This vendor's catalog offers no permission presets. " +
                    "Set the permission in Advanced."
                  : "Every permission preset of this vendor needs confirmation. " +
                    "Set the permission in Advanced."}
              </div>
            ) : (
              <div
                role="radiogroup"
                aria-labelledby="fd-spin-up-permissions-label"
                data-testid="spin-up-preset-group"
                style={{ display: "flex", flexDirection: "column", gap: "4px" }}
              >
                {[
                  ...presets.map((p) => ({
                    key: `preset:${p.id}`,
                    testId: `spin-up-preset-option-${p.id}`,
                    label: p.label,
                    description: p.description,
                    choice: { kind: "preset", id: p.id } as SpinUpPermissionChoice,
                    checked: selectedPreset?.id === p.id,
                  })),
                  {
                    key: "advanced",
                    testId: "spin-up-preset-advanced",
                    label: "Advanced…",
                    description: "Choose the posture, sandbox and rules yourself.",
                    choice: { kind: "advanced" } as SpinUpPermissionChoice,
                    checked: advanced,
                  },
                ].map((option) => (
                  <label
                    key={option.key}
                    style={{
                      display: "flex",
                      alignItems: "flex-start",
                      gap: "6px",
                      cursor: "pointer",
                    }}
                  >
                    <input
                      type="radio"
                      name="fd-spin-up-permission-preset"
                      data-testid={option.testId}
                      value={option.key}
                      checked={option.checked}
                      disabled={submitting}
                      onChange={() => choosePermission(option.choice)}
                      style={{ marginTop: "2px" }}
                    />
                    <span style={{ display: "flex", flexDirection: "column" }}>
                      <span style={{ fontWeight: 600, color: "var(--text-primary)" }}>
                        {option.label}
                      </span>
                      {option.description && (
                        <span style={{ fontSize: "10.5px", color: "var(--text-muted)" }}>
                          {option.description}
                        </span>
                      )}
                    </span>
                  </label>
                ))}
              </div>
            )}

            {selectedPreset && selectedPresetAsksConfirmation && (
              <label
                data-testid="spin-up-preset-confirm"
                style={{
                  display: "flex",
                  alignItems: "flex-start",
                  gap: "6px",
                  padding: "6px 8px",
                  borderRadius: "4px",
                  border: "1px solid rgba(239, 68, 68, 0.45)",
                  backgroundColor: "rgba(239, 68, 68, 0.14)",
                  color: "#FCA5A5",
                  fontSize: "11px",
                  cursor: "pointer",
                }}
              >
                <input
                  type="checkbox"
                  data-testid="spin-up-preset-confirm-checkbox"
                  checked={presetIsConfirmed}
                  disabled={submitting}
                  onChange={(e) =>
                    setPresetConfirmed(
                      e.target.checked && modelCatalog
                        ? { catalog: modelCatalog, preset: selectedPreset }
                        : null,
                    )
                  }
                  style={{ marginTop: "2px" }}
                />
                <span>
                  <strong>{spinUpPresetConfirmText(selectedPreset)}</strong> I confirm this
                  preset. Only the Owner can spin up with it.
                </span>
              </label>
            )}

            {/* The preset's receipt is its catalog description: the adapter's text for the
                preset, which it derives from the compiled plan for the `auto` preset and adds
                plan notes to for the others. FerroDeck compiles nothing for a preset. */}
            {selectedPreset && (
              <div
                data-testid="spin-up-preset-receipt"
                style={{
                  padding: "6px 8px",
                  borderRadius: "4px",
                  backgroundColor: "var(--bg-surface)",
                  border: "1px solid var(--border-subtle)",
                  display: "flex",
                  flexDirection: "column",
                  gap: "4px",
                  fontSize: "10.5px",
                }}
              >
                <div
                  data-testid="spin-up-preset-description"
                  style={{ color: "var(--text-secondary)" }}
                >
                  {selectedPreset.description ??
                    "The vendor catalog gives no description of this preset."}
                </div>
                <div
                  className="fd-mono"
                  data-testid="spin-up-preset-summary"
                  style={{ color: "var(--text-muted)", fontSize: "10px" }}
                >
                  posture={selectedPreset.posture} · sandbox={selectedPreset.sandbox} · rules=
                  {selectedPreset.rules ?? "vendor default"}
                  {selectedPreset.unenforced_defaults === "acknowledge" &&
                    " · unenforced defaults acknowledged"}
                </div>
              </div>
            )}
          </div>

          {/* Record #103: Universal Agent Permission & Auto-Accept Management (3-Layer Model).
              Advanced only: a preset sends no policy and shows no compiled preview. */}
          {advanced && (() => {
            const compileReceipt =
              ruleSets && effectiveMatrix
                ? compileUniversalPermissions(vendor, {
                    posture,
                    sandbox,
                    capabilities: ruleSets.capabilities,
                    matrix: effectiveMatrix,
                    requireFsEnforcement,
                    unenforcedDefaults,
                    patternRules: effectivePatternRules,
                  })
                : null;
            const rulesDisabled = submitting || !rulesReady;
            return (
              <div
                data-testid="spin-up-permissions-section"
                style={{
                  display: "flex",
                  flexDirection: "column",
                  gap: "6px",
                  padding: "8px 10px",
                  borderRadius: "6px",
                  backgroundColor: "var(--bg-elevated)",
                  border: "1px solid var(--border-subtle)",
                  fontSize: "11.5px",
                }}
              >
                <div
                  style={{
                    display: "flex",
                    alignItems: "center",
                    justifyContent: "space-between",
                    gap: "8px",
                    flexWrap: "wrap",
                  }}
                >
                  <label
                    htmlFor="fd-spin-up-permission-mode"
                    style={{
                      fontSize: "11px",
                      fontWeight: 600,
                      color: "var(--text-muted)",
                      textTransform: "uppercase",
                    }}
                  >
                    Permission Posture, Sandbox &amp; Rules
                  </label>
                  <code
                    className="fd-mono"
                    data-testid="spin-up-permission-vendor-preview"
                    style={{ fontSize: "10.5px", color: "var(--accent-primary)" }}
                  >
                    {permissionPreviewKnown
                      ? resolveVendorPermissionPreview(vendor, permissionMode)
                      : NO_PERMISSION_PREVIEW}
                  </code>
                </div>

                {/* 3-Layer Controls: Posture + Sandbox + Rule Preset */}
                <div
                  style={{
                    display: "grid",
                    gridTemplateColumns: "repeat(3, minmax(0, 1fr))",
                    gap: "6px",
                  }}
                >
                  <div>
                    <label
                      htmlFor="fd-spin-up-posture"
                      style={{
                        display: "block",
                        fontSize: "10px",
                        fontWeight: 600,
                        color: "var(--text-muted)",
                        marginBottom: "2px",
                        textTransform: "uppercase",
                      }}
                    >
                      1. Posture
                    </label>
                    <select
                      id="fd-spin-up-posture"
                      aria-label="Approval Posture"
                      data-testid="spin-up-posture-select"
                      className="fd-select fd-mono"
                      value={posture}
                      disabled={submitting}
                      onChange={(e) => {
                        const nextPosture = e.target
                          .value as UniversalPermissionPosture;
                        setPermissionsTouched(true);
                        setPosture(nextPosture);
                        if (nextPosture === "bypass") {
                          setPermissionMode("auto-accept");
                          setRequireFsEnforcement(false);
                        } else if (nextPosture === "accept-edits") {
                          setPermissionMode("workspace-write");
                        }
                      }}
                      style={{ width: "100%", fontSize: "10.5px" }}
                    >
                      <option value="ask">ask</option>
                      <option value="accept-edits">accept-edits</option>
                      <option value="auto">auto (default)</option>
                      <option value="plan">plan</option>
                      {/* Bypass waits for the Hub's rule sets. For a vendor without a
                          permission preview it is sent as the plain posture, which the Hub
                          gates on Owner authority too (#688). */}
                      <option value="bypass" disabled={!rulesReady}>
                        bypass (skip prompts)
                      </option>
                    </select>
                  </div>

                  <div>
                    <label
                      htmlFor="fd-spin-up-sandbox"
                      style={{
                        display: "block",
                        fontSize: "10px",
                        fontWeight: 600,
                        color: "var(--text-muted)",
                        marginBottom: "2px",
                        textTransform: "uppercase",
                      }}
                    >
                      2. Sandbox
                    </label>
                    <select
                      id="fd-spin-up-sandbox"
                      aria-label="OS Sandbox Mode"
                      data-testid="spin-up-sandbox-select"
                      className="fd-select fd-mono"
                      value={sandbox}
                      disabled={rulesDisabled}
                      onChange={(e) => {
                        const nextSandbox = e.target
                          .value as UniversalSandboxMode;
                        setPermissionsTouched(true);
                        setSandbox(nextSandbox);
                        if (nextSandbox === "off") {
                          setRequireFsEnforcement(false);
                        }
                      }}
                      style={{ width: "100%", fontSize: "10.5px" }}
                    >
                      <option value="vendor-default">vendor-default</option>
                      <option value="off">off (no OS sandbox)</option>
                    </select>
                  </div>

                  <div>
                    <label
                      htmlFor="fd-spin-up-rule-preset"
                      style={{
                        display: "block",
                        fontSize: "10px",
                        fontWeight: 600,
                        color: "var(--text-muted)",
                        marginBottom: "2px",
                        textTransform: "uppercase",
                      }}
                    >
                      3. Rule Preset
                    </label>
                    <select
                      id="fd-spin-up-rule-preset"
                      aria-label="Capability Rule Preset"
                      data-testid="spin-up-rule-preset-select"
                      className="fd-select fd-mono"
                      value={rulePreset}
                      disabled={rulesDisabled}
                      onChange={(e) => {
                        const nextPreset = e.target
                          .value as UniversalRulePreset;
                        const set = ruleSets && ruleSetFor(ruleSets, nextPreset);
                        if (!set) return;
                        setPermissionsTouched(true);
                        setRulePreset(nextPreset);
                        setPermissionMatrix(effectsRecord(set.effects));
                        setPatternRules(set.pattern_rules);
                      }}
                      style={{ width: "100%", fontSize: "10.5px" }}
                    >
                      {(ruleSets?.rule_sets ?? []).map((set) => (
                        <option key={set.id} value={set.id}>
                          {set.id}
                        </option>
                      ))}
                    </select>
                  </div>
                </div>

                {/* Canonical PermissionPolicy v1 enforcement & unenforced_defaults controls */}
                <div
                  style={{
                    display: "flex",
                    alignItems: "center",
                    justifyContent: "space-between",
                    gap: "8px",
                    flexWrap: "wrap",
                  }}
                >
                  <label
                    style={{
                      display: "inline-flex",
                      alignItems: "center",
                      gap: "6px",
                      fontSize: "10.5px",
                      color: "var(--text-secondary)",
                      cursor: "pointer",
                    }}
                  >
                    <input
                      type="checkbox"
                      data-testid="spin-up-require-fs-enforcement-checkbox"
                      checked={requireFsEnforcement}
                      disabled={
                        rulesDisabled || sandbox === "off" || posture === "bypass"
                      }
                      onChange={(e) => {
                        setPermissionsTouched(true);
                        setRequireFsEnforcement(e.target.checked);
                      }}
                    />
                    <span>
                      require_fs_enforcement (OS boundary for fs_write_protected)
                    </span>
                  </label>
                  <div
                    style={{
                      display: "flex",
                      alignItems: "center",
                      gap: "4px",
                    }}
                  >
                    <label
                      htmlFor="fd-spin-up-unenforced-defaults"
                      style={{
                        fontSize: "10px",
                        color: "var(--text-muted)",
                        fontWeight: 600,
                      }}
                    >
                      unenforced_defaults:
                    </label>
                    <select
                      id="fd-spin-up-unenforced-defaults"
                      aria-label="Unenforced Defaults Policy"
                      data-testid="spin-up-unenforced-defaults-select"
                      className="fd-select fd-mono"
                      value={unenforcedDefaults}
                      disabled={rulesDisabled}
                      onChange={(e) => {
                        setPermissionsTouched(true);
                        setUnenforcedDefaults(
                          e.target.value as UnenforcedDefaultsMode,
                        );
                      }}
                      style={{ fontSize: "10px", padding: "1px 4px" }}
                    >
                      <option value="refuse">refuse (default)</option>
                      <option value="acknowledge">acknowledge</option>
                    </select>
                  </div>
                </div>

                <select
                  id="fd-spin-up-permission-mode"
                  aria-label="Permission & Approval Mode"
                  data-testid="spin-up-permission-mode-select"
                  className="fd-select fd-mono"
                  value={permissionMode}
                  disabled={rulesDisabled}
                  onChange={(e) => {
                    const nextMode = e.target.value as UniversalPermissionMode;
                    const rules = ruleSets && permissionModeRules(nextMode, ruleSets);
                    if (!rules) return;
                    setPermissionsTouched(true);
                    setPermissionMode(nextMode);
                    // Auto-accept is the bypass posture, whose all-allow grid is derived: the
                    // user's grid is kept for when they leave bypass.
                    if (nextMode !== "auto-accept") {
                      setPermissionMatrix(effectsRecord(rules.effects));
                      setPatternRules(rules.pattern_rules);
                    }
                    if (nextMode === "auto-accept") {
                      setPosture("bypass");
                      setRequireFsEnforcement(false);
                    } else if (nextMode === "workspace-write") {
                      setPosture("accept-edits");
                      setRulePreset("workspace");
                    } else {
                      setRulePreset("custom");
                    }
                  }}
                  style={{ width: "100%", fontSize: "10.5px" }}
                >
                  <option value="auto-accept">
                    auto-accept (Full autonomous bypass)
                  </option>
                  <option value="workspace-write">
                    workspace-write (Auto-allow workspace, prompt external/shell)
                  </option>
                  <option value="granular">
                    granular (Per-capability allow / ask / deny matrix)
                  </option>
                </select>

                <div
                  data-testid="spin-up-permission-matrix"
                  style={{
                    display: "grid",
                    gridTemplateColumns: "repeat(auto-fit, minmax(180px, 1fr))",
                    gap: "4px",
                    marginTop: "2px",
                  }}
                >
                  {effectiveMatrix &&
                    (ruleSets?.capabilities ?? []).map(({ id: cap }) => (
                    <div
                      key={cap}
                      data-testid={`spin-up-perm-cap-${cap}`}
                      style={{
                        display: "flex",
                        alignItems: "center",
                        justifyContent: "space-between",
                        gap: "4px",
                        padding: "3px 6px",
                        borderRadius: "4px",
                        border: "1px solid var(--border-subtle)",
                        fontSize: "10.5px",
                      }}
                    >
                      <code className="fd-mono">{cap}</code>
                      <select
                        aria-label={`Permission for ${cap}`}
                        data-testid={`spin-up-perm-select-${cap}`}
                        className="fd-select fd-mono"
                        style={{ fontSize: "10px", padding: "1px 4px" }}
                        value={effectiveMatrix[cap]}
                        disabled={rulesDisabled || isBypass}
                        onChange={(e) => {
                          const nextAction = e.target
                            .value as PermissionRuleAction;
                          setPermissionsTouched(true);
                          setPermissionMode("granular");
                          setRulePreset("custom");
                          setPermissionMatrix(
                            (prev) => prev && effectsRecord(prev, { [cap]: nextAction }),
                          );
                        }}
                      >
                        <option value="allow">allow</option>
                        <option value="ask">ask</option>
                        <option value="deny">deny</option>
                      </select>
                    </div>
                  ))}
                </div>

                {effectiveMatrix && isBypass && (
                  <div
                    role="note"
                    data-testid="spin-up-bypass-note"
                    style={{ fontSize: "10.5px", color: "#FBBF24" }}
                  >
                    {BYPASS_GRID_NOTE}
                  </div>
                )}

                {!compileReceipt && (
                  <div
                    role="status"
                    data-testid="spin-up-rule-sets-status"
                    style={{ fontSize: "10.5px", color: "var(--text-muted)" }}
                  >
                    {ruleSetsError
                      ? `Rule sets unavailable (${ruleSetsError}). Spin-up sends the posture only.`
                      : ruleSets && !ruleSetFor(ruleSets, rulePreset)
                        ? `Rule sets unavailable (the Hub does not offer the ${rulePreset} rule set). Spin-up sends the posture only.`
                        : "Loading rule sets…"}
                  </div>
                )}

                {compileReceipt && !permissionPreviewKnown && (
                  <div
                    role="note"
                    data-testid="spin-up-no-permission-preview"
                    style={{ fontSize: "10.5px", color: "var(--text-muted)" }}
                  >
                    {NO_PERMISSION_PREVIEW} Spin-up sends the posture only.
                  </div>
                )}

                {/* Compile Receipt & Downgrade Preview */}
                {compileReceipt && permissionPreviewKnown && (
                  <div
                    data-testid="spin-up-compile-receipt"
                    style={{
                      padding: "6px 8px",
                      borderRadius: "4px",
                      backgroundColor: "var(--bg-surface)",
                      border: "1px solid var(--border-subtle)",
                      display: "flex",
                      flexDirection: "column",
                      gap: "4px",
                      fontSize: "10.5px",
                    }}
                  >
                    <div
                      className="fd-mono"
                      data-testid="spin-up-compile-native-flags"
                      style={{ color: "var(--accent-primary)" }}
                    >
                      Compiled ({compileReceipt.vendor}):{" "}
                      {compileReceipt.nativeFlagsOrConfig}
                    </div>
                    <div
                      className="fd-mono"
                      data-testid="spin-up-canonical-policy-preview"
                      style={{ color: "var(--text-secondary)", fontSize: "10px" }}
                    >
                      Policy v{compileReceipt.policy.schema_version}: posture=
                      {compileReceipt.policy.posture} · sandbox=
                      {compileReceipt.policy.sandbox} · rules=
                      {compileReceipt.policy.rules.length} · unenforced_defaults=
                      {compileReceipt.policy.unenforced_defaults ?? "refuse"}
                    </div>
                    {compileReceipt.downgrades.length > 0 && (
                      <div
                        data-testid="spin-up-compile-downgrades"
                        style={{ color: "#FBBF24" }}
                      >
                        Downgrade: {compileReceipt.downgrades.join(" ")}
                      </div>
                    )}
                    {compileReceipt.emulationNotices.length > 0 && (
                      <div
                        data-testid="spin-up-compile-emulation"
                        style={{ color: "var(--text-secondary)" }}
                      >
                        Emulated: {compileReceipt.emulationNotices.join(" ")}
                      </div>
                    )}
                    {compileReceipt.refused.length > 0 && (
                      <div
                        data-testid="spin-up-compile-refused"
                        style={{ color: "#F87171", fontWeight: 600 }}
                      >
                        Refused: {compileReceipt.refused.join(" ")}
                      </div>
                    )}
                    <div
                      className="fd-mono"
                      data-testid="spin-up-compile-respawn-notice"
                      style={{ color: "var(--text-muted)", fontSize: "10px" }}
                    >
                      Requires Respawn if Changed Later:{" "}
                      {compileReceipt.respawnOnLaterChange.join(", ")}
                    </div>
                  </div>
                )}
              </div>
            );
          })()}

          <label
            style={{
              display: "inline-flex",
              alignItems: "center",
              gap: "8px",
              fontSize: "12px",
              color: "var(--text-secondary)",
              cursor: "pointer",
            }}
          >
            <input
              type="checkbox"
              data-testid="spin-up-hosted-checkbox"
              checked={hosted}
              onChange={(e) => setHosted(e.target.checked)}
              disabled={submitting}
            />
            <span>Supervised (Subscription Hosting)</span>
          </label>

          {lastSpinUpResult && (() => {
            const hydrationStatus = normalizeHydrationStatus(
              lastSpinUpResult.hydration_status,
            );
            const warnings = normalizeHydrationWarnings(
              lastSpinUpResult.warnings,
            );
            const isFailed = hydrationStatus === "failed";
            const isConfirmed = hydrationStatus === "confirmed";
            return (
              <div
                style={{
                  display: "flex",
                  flexDirection: "column",
                  gap: "6px",
                }}
              >
                <div
                  role={isFailed ? "status" : undefined}
                  data-testid="spin-up-hydration-status"
                  data-hydration-status={hydrationStatus}
                  data-hydration-dispatched={String(
                    Boolean(lastSpinUpResult.hydration_dispatched),
                  )}
                  className="fd-mono"
                  style={{
                    padding: "6px 8px",
                    borderRadius: "4px",
                    fontSize: "11px",
                    border: isFailed
                      ? "1px solid rgba(245, 158, 11, 0.45)"
                      : isConfirmed
                        ? "1px solid rgba(16, 185, 129, 0.4)"
                        : "1px solid var(--border-subtle)",
                    backgroundColor: isFailed
                      ? "rgba(245, 158, 11, 0.14)"
                      : isConfirmed
                        ? "rgba(16, 185, 129, 0.12)"
                        : "var(--bg-elevated)",
                    color: isFailed
                      ? "#FBBF24"
                      : isConfirmed
                        ? "#34D399"
                        : "var(--text-secondary)",
                  }}
                >
                  Hydration: <strong>{hydrationStatus}</strong> (dispatched:{" "}
                  {lastSpinUpResult.hydration_dispatched ? "true" : "false"})
                </div>
                {warnings.length > 0 && (
                  <ul
                    role="status"
                    data-testid="spin-up-warnings"
                    className="fd-mono"
                    style={{
                      margin: 0,
                      padding: "6px 8px 6px 22px",
                      borderRadius: "4px",
                      fontSize: "11px",
                      border: "1px solid rgba(245, 158, 11, 0.45)",
                      backgroundColor: "rgba(245, 158, 11, 0.14)",
                      color: "#FBBF24",
                      display: "flex",
                      flexDirection: "column",
                      gap: "2px",
                    }}
                  >
                    {warnings.map((warning, idx) => (
                      <li key={idx} data-testid="spin-up-warning-item">
                        {warning}
                      </li>
                    ))}
                  </ul>
                )}
              </div>
            );
          })()}

          <div
            style={{
              display: "flex",
              alignItems: "center",
              justifyContent: "flex-end",
              gap: "8px",
              marginTop: "4px",
            }}
          >
            <button
              type="button"
              className="fd-btn"
              data-testid="spin-up-cancel-btn"
              disabled={submitting}
              onClick={onClose}
            >
              Cancel
            </button>
            <button
              type="submit"
              className="fd-btn fd-btn-primary"
              data-testid="spin-up-submit-btn"
              disabled={submitting || launchBlockedReason !== null}
              title={launchBlockedReason ?? undefined}
            >
              {submitting ? "Creating Agent..." : "New Agent"}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
};
