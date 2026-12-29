// @vitest-environment jsdom
import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import {
  AgentSettingsModal,
  buildCanonicalPermissionPolicy as ReExportedBuildPolicy,
  compileUniversalPermissions as ReExportedCompile,
  permissionModeRules as ReExportedModeRules,
  resolvePermissionChangeClass as ReExportedChangeClass,
  resolveVendorPermissionPreview as ReExportedVendorPreview,
} from "../components/AgentSettingsModal";
import {
  ChatPane,
  DEFAULT_PENDING_PERMISSION_PROMPTS as ReExportedChatPrompts,
} from "../components/ChatPane";
import {
  DEFAULT_RELEASE_SLOTS,
  SettingsModal,
  computeDryRunInstallPlan,
} from "../components/SettingsModal";
import {
  SpinUpAgentModal,
  buildCanonicalPermissionPolicy,
  compileUniversalPermissions,
  permissionModeRules,
  resolvePermissionChangeClass,
  resolveVendorPermissionPreview,
  ruleSetFor,
} from "../components/SpinUpAgentModal";
import type { RulePreset } from "../types/api";
import { goldenRuleSets, stubGoldenRuleSets } from "./fixtures/ruleSets";
import { chooseAdvanced, stubGoldenVendors, waitForSpinUpCatalog } from "./fixtures/vendors";
import { parseVendorsResponse } from "../api/vendors";

/** The compile input of a served rule set, as the dialogs build it. */
function served(preset: RulePreset) {
  const ruleSets = goldenRuleSets();
  return {
    capabilities: ruleSets.capabilities,
    matrix: ruleSetFor(ruleSets, preset)!.effects,
  };
}
import {
  DEFAULT_PENDING_PERMISSION_PROMPTS,
  TriageQueuePane,
} from "../components/TriageQueuePane";
import { DEFAULT_PENDING_PERMISSION_PROMPTS as ReExportedTurnPrompts } from "../components/TurnCard";

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

describe("Wave 8 Item 1 (Issue #205 Phase A2): Deterministic fl install --dry-run Plan Preview", () => {
  it("computes ready vs needs_decision dry-run plans and renders install-dry-run-plan-card in SettingsModal", () => {
    const readyPlan = computeDryRunInstallPlan(
      ["ferrodeck", "ferrowire"],
      ["ferrodeck.service"],
      "managed",
    );
    expect(readyPlan.status).toBe("ready");
    expect(readyPlan.conflicts).toHaveLength(0);

    const conflictPlan = computeDryRunInstallPlan(
      ["ferrodeck"],
      [],
      "unmanaged_adopt_required",
    );
    expect(conflictPlan.status).toBe("needs_decision");
    expect(conflictPlan.conflicts).toHaveLength(1);

    render(
      <SettingsModal
        isOpen={true}
        onClose={() => {}}
        initialTab="products"
      />,
    );

    expect(screen.getByTestId("install-dry-run-plan-card")).toBeTruthy();
    expect(
      screen.getByTestId("dry-run-plan-status-badge").textContent,
    ).toBe("status: ready");
    expect(screen.getByTestId("dry-run-planned-files").textContent).toContain(
      "releases/0.9.4+b0888c6bc1ed/bin/fl",
    );
    expect(
      screen.getByTestId("dry-run-planned-symlinks").textContent,
    ).toContain("~/.local/share/fl/current -> releases/0.9.4+b0888c6bc1ed");

    fireEvent.click(screen.getByTestId("receipt-simulate-unmanaged-btn"));
    expect(
      screen.getByTestId("dry-run-plan-status-badge").textContent,
    ).toBe("status: needs_decision");
    expect(screen.getByTestId("dry-run-conflicts").textContent).toContain(
      "--adopt required",
    );

    fireEvent.click(screen.getByTestId("dry-run-refresh-btn"));
    expect(screen.getByTestId("dry-run-plan-banner").textContent).toContain(
      "Computed deterministic dry-run install plan",
    );
  });
});

describe("Wave 8 Item 2 (Issue #205 Phase C): Versioned releases/<ver>+<sha12>/ Upgrade & Rollback Slot Manager", () => {
  it("renders current, previous, and staged release slots and executes dry-run upgrade and atomic rollback", () => {
    expect(DEFAULT_RELEASE_SLOTS).toHaveLength(3);

    render(
      <SettingsModal
        isOpen={true}
        onClose={() => {}}
        initialTab="products"
      />,
    );

    expect(screen.getByTestId("release-slots-rollback-card")).toBeTruthy();
    expect(
      screen.getByTestId("release-current-symlink-badge").textContent,
    ).toContain("current -> releases/0.9.4+b0888c6bc1ed");

    for (const slot of DEFAULT_RELEASE_SLOTS) {
      expect(
        screen.getByTestId(`release-slot-row-${slot.slot_id}`),
      ).toBeTruthy();
      expect(
        screen.getByTestId(`release-slot-role-${slot.slot_id}`).textContent,
      ).toBe(slot.role);
    }

    fireEvent.click(screen.getByTestId("release-dry-run-upgrade-btn"));
    expect(
      screen.getByTestId("release-slot-action-banner").textContent,
    ).toContain("Dry-run upgrade verified");

    fireEvent.click(screen.getByTestId("release-rollback-btn"));
    expect(
      screen.getByTestId("release-current-symlink-badge").textContent,
    ).toContain("current -> releases/0.9.3+7a41d09ef312");
    expect(
      screen.getByTestId("release-slot-role-0.9.3+7a41d09ef312").textContent,
    ).toBe("current");
  });
});

describe("Wave 8 & Wave 9 (Record #103): Universal Agent Permission 3-Layer Model, Compile Receipt & Channel-Honest Remote Resolution", () => {
  function stubClaudeVendors() {
    stubGoldenVendors().vendors.mockResolvedValue(
      parseVendorsResponse({
        vendors: [{ id: "claude", label: "Claude", colour: "orange", capabilities: ["launch"] }],
      }).vendors,
    );
  }

  it("renders separated Posture, Sandbox, and Rule Preset controls, Compile Receipt, and keyed Change Classes in SpinUpAgentModal and AgentSettingsModal", async () => {
    stubGoldenRuleSets();
    expect(ReExportedModeRules).toBe(permissionModeRules);
    expect(ReExportedVendorPreview).toBe(resolveVendorPermissionPreview);
    expect(ReExportedCompile).toBe(compileUniversalPermissions);
    expect(ReExportedChangeClass).toBe(resolvePermissionChangeClass);

    // 1. Verify 5-vendor compile receipts & separation of posture vs sandbox
    const codexBypassKeepSandbox = compileUniversalPermissions("codex", {
      posture: "bypass",
      sandbox: "vendor-default",
      ...served("workspace"),
    });
    expect(codexBypassKeepSandbox.nativeFlagsOrConfig).toContain(
      "--ask-for-approval never --sandbox workspace-write",
    );
    expect(codexBypassKeepSandbox.refused[0]).toContain(
      "posture=bypass skips rule evaluation",
    );

    const agyReceipt = compileUniversalPermissions("antigravity", {
      posture: "ask",
      sandbox: "vendor-default",
      ...served("workspace-web"),
      matrix: { ...served("workspace-web").matrix, fs_read_external: "allow" },
    });
    expect(agyReceipt.downgrades.join(" ")).toContain(
      "exact-string command(...)",
    );
    expect(agyReceipt.downgrades.join(" ")).toContain(
      "allowNonWorkspaceAccess",
    );

    const museReceipt = compileUniversalPermissions("muse", {
      posture: "ask",
      sandbox: "vendor-default",
      ...served("read-only"),
    });
    expect(museReceipt.downgrades.join(" ")).toContain(
      "Muse proxy-only sandbox network mode",
    );

    // 2. Verify keyed change classes: hot | session | pending-next-start | respawn
    expect(resolvePermissionChangeClass("claude", "pipe-rpc", "sandbox")).toBe(
      "respawn",
    );
    expect(
      resolvePermissionChangeClass(
        "claude",
        "pipe-rpc",
        "posture",
        "accept-edits",
      ),
    ).toBe("session");
    expect(
      resolvePermissionChangeClass(
        "claude",
        "pipe-rpc",
        "posture",
        "bypass",
        false,
      ),
    ).toBe("respawn");
    expect(
      resolvePermissionChangeClass("claude", "pipe-rpc", "shell_exec"),
    ).toBe("hot");
    expect(
      resolvePermissionChangeClass("codex", "pipe-rpc", "shell_exec"),
    ).toBe("hot");
    expect(
      resolvePermissionChangeClass("codex", "pipe-rpc", "fs_write_external"),
    ).toBe("pending-next-start");
    expect(
      resolvePermissionChangeClass("antigravity", "pipe-rpc", "posture"),
    ).toBe("respawn");

    // The compile receipt preview is FerroDeck's Claude text (vendor-specific until P7); the
    // vendor list comes from the Hub (#635).
    stubClaudeVendors();
    render(<SpinUpAgentModal isOpen={true} onClose={() => {}} />);
    await waitForSpinUpCatalog();
    // The controls and the compiled preview are Advanced only (#635 slice E).
    chooseAdvanced();

    expect(await screen.findByTestId("spin-up-compile-receipt")).toBeTruthy();
    expect(screen.getByTestId("spin-up-permissions-section")).toBeTruthy();
    expect(
      (screen.getByTestId("spin-up-posture-select") as HTMLSelectElement).value,
    ).toBe("auto");
    expect(
      (screen.getByTestId("spin-up-sandbox-select") as HTMLSelectElement).value,
    ).toBe("vendor-default");
    expect(
      (screen.getByTestId("spin-up-rule-preset-select") as HTMLSelectElement)
        .value,
    ).toBe("workspace");
    expect(screen.getByTestId("spin-up-compile-receipt")).toBeTruthy();
    // Claude matches file writes by Edit(path) rules only and ignores Write(path) rules (#691),
    // so the preview names the protected-path denies as Edit rules and never as Write rules.
    const emulation =
      screen.getByTestId("spin-up-compile-emulation").textContent ?? "";
    expect(emulation).toContain(
      "fs_write_protected compiled as tool-scoped deny rules: Edit(.claude/**), Edit(.git/**) (Edit rules cover every file-editing tool); Bash writes remain governed by shell_exec.",
    );
    expect(emulation).not.toContain("Write(");

    for (const { id: cap } of goldenRuleSets().capabilities) {
      expect(screen.getByTestId(`spin-up-perm-cap-${cap}`)).toBeTruthy();
      expect(screen.getByTestId(`spin-up-perm-select-${cap}`)).toBeTruthy();
    }

    fireEvent.change(screen.getByTestId("spin-up-permission-mode-select"), {
      target: { value: "workspace-write" },
    });
    expect(
      screen.getByTestId("spin-up-permission-vendor-preview").textContent,
    ).toContain("--permission-mode acceptEdits");

    cleanup();

    render(
      <AgentSettingsModal
        isOpen={true}
        onClose={() => {}}
        agentName="felix"
        agentDisplayName="Felix"
        agentRole="ui-developer"
        agentProject="FerroLoop"
        adapter="codex"
        sessionId="sess-felix"
        selectedModel="gpt-5-codex"
        selectedThinkingLevel="high"
        onChangeModelAndThinking={() => {}}
        contextEstimate={{
          usedTokens: 12000,
          maxTokens: 200000,
          percent: 6,
        }}
        executionMode="auto"
        canCompact={false}
        compacting={false}
        onCompactContext={() => {}}
        canClear={true}
        clearing={false}
        onOpenClearModal={() => {}}
        canDecommission={true}
        decommissioning={false}
        onOpenDecommissionModal={() => {}}
      />,
    );

    expect(await screen.findByTestId("agent-compile-receipt")).toBeTruthy();
    expect(screen.getByTestId("agent-permissions-section")).toBeTruthy();
    expect(
      screen.getByTestId("agent-change-class-posture").textContent,
    ).toBe("session");
    expect(
      screen.getByTestId("agent-change-class-sandbox").textContent,
    ).toBe("respawn");
    expect(
      screen.getByTestId("agent-perm-change-class-shell_exec").textContent,
    ).toBe("hot");
    expect(
      screen.getByTestId("agent-perm-change-class-fs_write_external")
        .textContent,
    ).toBe("pending-next-start");
    expect(screen.getByTestId("agent-compile-receipt")).toBeTruthy();
  });

  it("renders channel-honest remote resolution in TriageQueuePane (RPC verified buttons vs PTY snapshot Notification Only + Send keys — unverified)", () => {
    expect(ReExportedTurnPrompts).toEqual(DEFAULT_PENDING_PERMISSION_PROMPTS);
    expect(DEFAULT_PENDING_PERMISSION_PROMPTS).toHaveLength(3);

    render(<TriageQueuePane />);

    expect(screen.getByTestId("triage-permission-prompts-section")).toBeTruthy();

    // 1. Real RPC channel with Always Allow supported (Claude SDK MCP)
    expect(screen.getByTestId("perm-prompt-card-perm-req-01")).toBeTruthy();
    expect(
      (
        screen.getByTestId(
          "perm-prompt-always-allow-btn-perm-req-01",
        ) as HTMLButtonElement
      ).disabled,
    ).toBe(false);
    fireEvent.click(
      screen.getByTestId("perm-prompt-approve-session-btn-perm-req-01"),
    );
    expect(
      screen.getByTestId("perm-prompt-status-perm-req-01").textContent,
    ).toBe("approve_session");

    // 2. Real RPC channel where Always Allow is NOT supported (Codex item/fileChange/requestApproval)
    expect(
      (
        screen.getByTestId(
          "perm-prompt-always-allow-btn-perm-req-02",
        ) as HTMLButtonElement
      ).disabled,
    ).toBe(true);
    fireEvent.click(screen.getByTestId("perm-prompt-deny-btn-perm-req-02"));
    expect(
      screen.getByTestId("perm-prompt-status-perm-req-02").textContent,
    ).toBe("deny");

    // 3. PTY snapshot channel (pty-vt100): Notification Only + Send keys — unverified (no verified RPC buttons)
    expect(
      screen.getByTestId("perm-prompt-notification-only-badge-perm-req-03"),
    ).toBeTruthy();
    expect(
      screen.queryByTestId("perm-prompt-approve-once-btn-perm-req-03"),
    ).toBeNull();
    fireEvent.click(
      screen.getByTestId("perm-prompt-send-keys-unverified-btn-perm-req-03"),
    );
    expect(
      screen.getByTestId("perm-prompt-status-perm-req-03").textContent,
    ).toBe("send_keys_unverified");
    expect(
      screen.getByTestId("triage-permission-prompt-banner").textContent,
    ).toContain("no verified permission grant recorded");
  });

  it("builds canonical PermissionPolicy v1 wire objects matching crates/core/src/permissions/{policy,plan}.rs", () => {
    expect(ReExportedBuildPolicy).toBe(buildCanonicalPermissionPolicy);
    expect(ReExportedChatPrompts).toBe(DEFAULT_PENDING_PERMISSION_PROMPTS);

    const policy = buildCanonicalPermissionPolicy({
      posture: "ask",
      sandbox: "vendor-default",
      ...served("workspace"),
      requireFsEnforcement: true,
      unenforcedDefaults: "acknowledge",
      patternRules: [
        {
          capability: "shell_exec",
          effect: "allow",
          pattern: { kind: "argv_prefix", argv: ["git", "status"] },
        },
        {
          capability: "fs_write_protected",
          effect: "deny",
          pattern: { kind: "path_class", class: "git" },
        },
      ],
    });

    expect(Object.keys(policy).sort()).toEqual([
      "posture",
      "require_fs_enforcement",
      "rules",
      "sandbox",
      "schema_version",
      "unenforced_defaults",
    ]);
    expect(policy.schema_version).toBe(1);
    expect(policy.posture).toBe("ask");
    expect(policy.sandbox).toBe("vendor-default");
    expect(policy.require_fs_enforcement).toBe(true);
    expect(policy.unenforced_defaults).toBe("acknowledge");
    expect(policy.rules).toEqual([
      { capability: "fs_read_workspace", effect: "allow" },
      { capability: "fs_write_workspace", effect: "allow" },
      {
        capability: "fs_write_protected",
        effect: "deny",
        pattern: { kind: "path_class", class: "git" },
      },
      {
        capability: "shell_exec",
        effect: "allow",
        pattern: { kind: "argv_prefix", argv: ["git", "status"] },
      },
      { capability: "network_web", effect: "deny" },
    ]);

    // Under bypass, deny/ask rules and require_fs_enforcement are normalized out to satisfy policy.rs validation
    const bypassPolicy = buildCanonicalPermissionPolicy({
      posture: "bypass",
      sandbox: "vendor-default",
      ...served("read-only"),
      requireFsEnforcement: true,
    });
    expect(bypassPolicy.require_fs_enforcement).toBe(false);
    expect(bypassPolicy.rules.every((r) => r.effect === "allow")).toBe(true);

    // Under sandbox=off, require_fs_enforcement is false and compileReceipt reports refusal if requested
    const sandboxOffReceipt = compileUniversalPermissions("claude", {
      posture: "ask",
      sandbox: "off",
      ...served("workspace"),
      requireFsEnforcement: true,
    });
    expect(sandboxOffReceipt.policy.require_fs_enforcement).toBe(false);
    expect(sandboxOffReceipt.refused.join(" ")).toContain(
      "require_fs_enforcement=true requires sandbox=vendor-default",
    );
  });

  it("renders canonical policy controls in SpinUpAgentModal and AgentSettingsModal and live permission approval cards in ChatPane", async () => {
    stubGoldenRuleSets();
    stubClaudeVendors();
    render(<SpinUpAgentModal isOpen={true} onClose={() => {}} />);
    await waitForSpinUpCatalog();
    chooseAdvanced();
    await screen.findByTestId("spin-up-compile-receipt");

    const spinUpFsCheckbox = screen.getByTestId(
      "spin-up-require-fs-enforcement-checkbox",
    ) as HTMLInputElement;
    const spinUpUnenforcedSelect = screen.getByTestId(
      "spin-up-unenforced-defaults-select",
    ) as HTMLSelectElement;
    expect(spinUpFsCheckbox.checked).toBe(false);
    expect(spinUpUnenforcedSelect.value).toBe("refuse");

    fireEvent.click(spinUpFsCheckbox);
    fireEvent.change(spinUpUnenforcedSelect, {
      target: { value: "acknowledge" },
    });
    expect(
      screen.getByTestId("spin-up-canonical-policy-preview").textContent,
    ).toContain("unenforced_defaults=acknowledge");

    cleanup();

    render(
      <AgentSettingsModal
        isOpen={true}
        onClose={() => {}}
        agentName="felicia"
        agentDisplayName="Felicia"
        agentProject="FerroLoop"
        agentRole="assistant"
        adapter="claude"
        sessionId="sess-felicia-01"
        selectedModel="claude-opus-4-7"
        selectedThinkingLevel="high"
        onChangeModelAndThinking={() => {}}
        contextEstimate={{ usedTokens: 1000, maxTokens: 200000, percent: 1 }}
        executionMode="auto"
        canCompact={false}
        compacting={false}
        onCompactContext={() => {}}
        canClear={true}
        clearing={false}
        onOpenClearModal={() => {}}
        canDecommission={true}
        decommissioning={false}
        onOpenDecommissionModal={() => {}}
      />,
    );
    fireEvent.click(screen.getByTestId("agent-settings-tab-permissions"));
    await screen.findByTestId("agent-compile-receipt");

    const agentFsCheckbox = screen.getByTestId(
      "agent-require-fs-enforcement-checkbox",
    ) as HTMLInputElement;
    const agentUnenforcedSelect = screen.getByTestId(
      "agent-unenforced-defaults-select",
    ) as HTMLSelectElement;
    fireEvent.click(agentFsCheckbox);
    fireEvent.change(agentUnenforcedSelect, {
      target: { value: "acknowledge" },
    });
    expect(
      screen.getByTestId("agent-canonical-policy-preview").textContent,
    ).toContain("unenforced_defaults=acknowledge");

    fireEvent.click(screen.getByTestId("agent-save-permissions-btn"));
    expect(
      screen.getByTestId("agent-permissions-saved-banner").textContent,
    ).toContain("Saved PermissionPolicy v1");

    cleanup();

    const onRespond = vi.fn();
    render(
      <ChatPane
        agentName="felicia"
        adapter="claude"
        sessionId="sess-felicia-01"
        turns={[]}
        pendingPermissionPrompts={DEFAULT_PENDING_PERMISSION_PROMPTS}
        onRespondPermissionPrompt={onRespond}
      />,
    );

    expect(screen.getByTestId("chat-permission-prompt-banner")).toBeTruthy();
    expect(
      screen.getByTestId("chat-permission-pending-count").textContent,
    ).toContain("3 pending");

    // 1. Approve Once on RPC prompt perm-req-01
    fireEvent.click(
      screen.getByTestId("chat-perm-approve-once-btn-perm-req-01"),
    );
    expect(onRespond).toHaveBeenCalledWith(
      expect.objectContaining({ id: "perm-req-01" }),
      "approve_once",
    );
    expect(
      screen.getByTestId("chat-perm-status-badge-perm-req-01").textContent,
    ).toBe("approve_once");
    expect(
      screen.getByTestId("chat-permission-resolution-status").textContent,
    ).toContain("Approved Once for felix");

    // 2. Always Allow disabled on perm-req-02 (Codex fileChange RPC)
    expect(
      (
        screen.getByTestId(
          "chat-perm-always-allow-btn-perm-req-02",
        ) as HTMLButtonElement
      ).disabled,
    ).toBe(true);
    fireEvent.click(screen.getByTestId("chat-perm-deny-btn-perm-req-02"));
    expect(
      screen.getByTestId("chat-perm-status-badge-perm-req-02").textContent,
    ).toBe("deny");

    // 3. PTY snapshot prompt perm-req-03 shows Notification Only + Send keys — unverified
    expect(
      screen.getByTestId("chat-perm-notification-only-badge-perm-req-03"),
    ).toBeTruthy();
    expect(
      screen.queryByTestId("chat-perm-approve-once-btn-perm-req-03"),
    ).toBeNull();
    fireEvent.click(
      screen.getByTestId("chat-perm-send-keys-unverified-btn-perm-req-03"),
    );
    expect(
      screen.getByTestId("chat-perm-status-badge-perm-req-03").textContent,
    ).toBe("send_keys_unverified");


  });
});
