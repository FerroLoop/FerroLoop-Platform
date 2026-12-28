//! Helpers that the vendor `Catalog` implementations share (#635, FerroHost phase 2): the
//! permission postures and presets a vendor's compiler accepts, and logging what a cache
//! parser or the local live probe left out.

use std::collections::BTreeMap;
use std::sync::{Mutex, PoisonError};

use ferrohost_adapter_antigravity::AntigravityCatalogAdapter;
use ferrohost_adapter_codex::CodexCatalogAdapter;
use ferrohost_adapter_support::catalog::ParseReport;
use ferrohost_codex_permission_syntax::ENABLED_NETWORK_RECEIPT;
use ferrohost_contracts::{
    CatalogPermissionMetadata, PermissionAxis, TailoredPermissionPreset, TailoredPresetNote,
};
use ferrohost_muse_permission_syntax::NetworkMode;
use fl_core::permissions::{
    AutoApproval, CODEX_HOSTED_WRITABLE_ROOTS_NOTE, Capability, CompileRefusal, CompiledPlan,
    Effect, Origin, PermissionPolicy, Posture, Preset as RulePreset, PresetPolicy, ReceiptClass,
    ReceiptSubject, SandboxChoice, Transport, UnenforcedDefaults, Vendor, VendorFacts, compile,
    compile_axes, compile_posture,
};
use fl_core::vendor_adapter::{PermissionModeOption, PermissionPreset};

/// Postures in the order FerroDeck's spin-up dialog lists them today.
const POSTURES_IN_DISPLAY_ORDER: [Posture; 5] = [
    Posture::Ask,
    Posture::AcceptEdits,
    Posture::Auto,
    Posture::Plan,
    Posture::Bypass,
];

/// The postures that `vendor`'s permission compiler accepts at launch, in display order, with
/// [`Posture::default`] marked as the default when the compiler accepts it.
///
/// Each posture is compiled as a launch compiles it (`compile_posture` with a PTY transport, no
/// proven facts and the vendor's default automatic approval), so the list never offers a posture
/// that a launch then refuses. Pure: no I/O.
pub(crate) fn permission_modes_for(vendor: Vendor) -> Vec<PermissionModeOption> {
    let facts = catalog_facts(vendor);
    POSTURES_IN_DISPLAY_ORDER
        .into_iter()
        .filter(|&posture| {
            compile_posture(vendor, &facts, posture, vendor.default_auto_approval()).is_ok()
        })
        .map(|posture| PermissionModeOption {
            posture,
            is_default: posture == Posture::default(),
        })
        .collect()
}

/// Inputs declared by the native adapter. The other vendors use the shared presets and a
/// local reference PTY launch.
fn catalog_permission_metadata(vendor: Vendor) -> CatalogPermissionMetadata {
    match vendor {
        Vendor::Antigravity => AntigravityCatalogAdapter::PERMISSION_METADATA,
        Vendor::Codex => CodexCatalogAdapter::PERMISSION_METADATA,
        Vendor::Claude | Vendor::Grok | Vendor::Muse => CatalogPermissionMetadata::default(),
    }
}

/// Every catalog compile models a reference PTY launch with nothing proven. The native adapter
/// identifies a shared app-server for the reference launch when its catalog describes one
/// (#697). Actual launch facts come from the launcher.
fn catalog_facts(vendor: Vendor) -> VendorFacts {
    VendorFacts::new(Transport::Pty)
        .with_remote_app_server(catalog_permission_metadata(vendor).remote_app_server)
}

/// One of the owner's four permission presets (2026-11-29), before the vendor's posture list and
/// permission compiler filter it. A preset sets the posture, the sandbox and a rule set (owner
/// decision on #668): the three everyday presets keep the vendor's sandbox on; "Read only" and
/// "Work in the project" carry a [`RulePreset`]. "Ask before changes" has no rule set ("Really
/// ask", owner decision 2026-11-29), so it compiles no workspace allow that could skip the
/// prompt (documented for Claude's `permissions.allow`; inferred for Grok's `--allow`, see
/// docs/vendor-runtimes.md), and "Full access" turns the sandbox off and has none either; for
/// both the vendor's own default rules apply.
struct PresetSpec {
    id: &'static str,
    label: &'static str,
    /// The fixed description, or `None` when the text comes from the compiled plan
    /// ([`auto_description`], the `auto` preset).
    description: Option<&'static str>,
    posture: Posture,
    sandbox: SandboxChoice,
    rules: Option<RulePreset>,
    requires_confirmation: bool,
    is_default: bool,
}

/// The owner's presets in display order. "Work in the project" allows the web, as the default
/// spin-up does (owner decision, 2026-11-29); "Ask before changes" grants nothing, so edits,
/// commands and the web all ask first.
const PRESETS: [PresetSpec; 4] = [
    PresetSpec {
        id: "read-only",
        label: "Read only",
        description: Some("Reads and plans. Makes no changes."),
        posture: Posture::Plan,
        sandbox: SandboxChoice::VendorDefault,
        rules: Some(RulePreset::ReadOnly),
        requires_confirmation: false,
        is_default: false,
    },
    PresetSpec {
        id: "ask",
        label: "Ask before changes",
        description: Some("Asks before each change or command."),
        posture: Posture::Ask,
        sandbox: SandboxChoice::VendorDefault,
        rules: None,
        requires_confirmation: false,
        is_default: false,
    },
    PresetSpec {
        id: "workspace",
        label: "Work in the project",
        description: None,
        posture: Posture::Auto,
        sandbox: SandboxChoice::VendorDefault,
        rules: Some(RulePreset::WorkspaceWeb),
        requires_confirmation: false,
        is_default: true,
    },
    PresetSpec {
        id: "full-access",
        label: "Full access",
        description: Some("No limits. Can change any file and run any command."),
        posture: Posture::Bypass,
        sandbox: SandboxChoice::Off,
        rules: None,
        requires_confirmation: true,
        is_default: false,
    },
];

/// The description of a preset with the `auto` posture, from who approves each action there:
/// nobody ([`AutoApproval::Native`]), the vendor's automatic reviewer, or the user, and from
/// what the compiled plan grants exactly ([`Grants`]). It says that the preset makes changes in
/// the project only when the plan grants the workspace-write allow (else the vendor's own
/// settings decide which changes it can make), and that it can use the web only when the plan
/// grants the web allow.
fn auto_description(auto_approval: AutoApproval, grants: Grants) -> String {
    if grants.vendor_managed_auto {
        return "Requests Auto at startup when the account and sandbox support it. Auto may approve \
                reads and some writes outside the project."
            .to_owned();
    }
    let subject = if grants.writes {
        "Edits the project"
    } else {
        "Works in the project"
    };
    let web = if grants.web { " and uses the web" } else { "" };
    let approval = match auto_approval {
        AutoApproval::Native if grants.writes => " without asking.",
        AutoApproval::Native => ".",
        AutoApproval::VendorReviewer => "; an automatic reviewer approves each action.",
        AutoApproval::AskHuman => "; asks you when the vendor wants approval.",
    };
    // Fail-safe: an open sandbox network is disclosed even when the web allow is not granted
    // exactly (another of its lines is downgraded).
    let network = match (grants.open_network, grants.server_network) {
        (true, true) => SERVER_NETWORK_SENTENCE,
        (true, false) => OPEN_NETWORK_SENTENCE,
        (false, _) => "",
    };
    let settings = match (grants.writes, auto_approval) {
        (true, _) => "",
        (false, AutoApproval::Native) => {
            " The vendor's own settings decide which changes it can make without asking."
        }
        (false, _) => " The vendor's own settings decide which changes it can make.",
    };
    format!("{subject}{web}{approval}{network}{settings}")
}

/// What the `auto` description adds when any exact line of the plan's web allow opens the
/// sandbox network ([`opens_sandbox_network`]) rather than web tools only ("Open the network",
/// owner decision 2026-11-29), whether or not the whole web allow is granted exactly.
const OPEN_NETWORK_SENTENCE: &str = " Commands can reach any host on the network.";

/// [`OPEN_NETWORK_SENTENCE`] when the open network is Codex's `network_access=true`
/// ([`ENABLED_NETWORK_RECEIPT`]). A hosted Codex seat is a `--remote` client of the shared
/// app-server, which runs the sandbox, and it is not yet runtime-proven that the server applies
/// the key (#697). The sentence still says that commands can reach any host (the safe side) and
/// marks only the hosted case unproven; it never reads as a closed network. It is terse so that
/// the hosted Codex `workspace` text stays within the 256 bytes that deployed FerroDeck clients
/// accept (#699).
const SERVER_NETWORK_SENTENCE: &str = " Commands can reach any host (unproven if hosted).";

/// Whether any exact receipt line of a rule allow of `network_web` in `plan` opens the sandbox
/// network: its native form enables the Codex or Muse sandbox network. Other lines of the same allow
/// may be downgraded; the network is still open.
fn opens_sandbox_network(plan: &CompiledPlan) -> bool {
    web_allow_has_exact_form(plan, |form| {
        form == ENABLED_NETWORK_RECEIPT || NetworkMode::Enabled.matches_receipt(form)
    })
}

/// Whether any exact receipt line of a rule allow of `network_web` in `plan` has a native form
/// that `matches`.
fn web_allow_has_exact_form(plan: &CompiledPlan, matches: impl Fn(&str) -> bool) -> bool {
    plan.receipts.iter().any(|line| {
        line.subject == ReceiptSubject::Capability(Capability::NetworkWeb)
            && line.origin == Origin::Rule
            && line.effect == Some(Effect::Allow)
            && line.class == ReceiptClass::Exact
            && line.native.iter().any(|form| matches(form))
    })
}

/// What a compiled plan grants exactly ([`grants_exactly`]) of the allows that the preset
/// descriptions claim.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Grants {
    /// The Auto flag requests a vendor-managed mode with conditional availability.
    vendor_managed_auto: bool,
    /// The rule allow of `fs_write_workspace`.
    writes: bool,
    /// The rule allow of `network_web`.
    web: bool,
    /// An exact line of the web allow opens the sandbox network for commands
    /// ([`opens_sandbox_network`]), even when the whole allow is not granted exactly.
    open_network: bool,
    /// That open network is Codex's `network_access=true` ([`ENABLED_NETWORK_RECEIPT`]), which a
    /// hosted seat passes to the shared app-server, unproven to apply there.
    server_network: bool,
}

/// Whether a vendor can launch a preset's posture, sandbox and rule set, and what the preset's
/// description then gains.
#[derive(Clone, Debug, PartialEq, Eq)]
enum PresetFit {
    /// The vendor refuses the preset: it is left out.
    Refused,
    /// The vendor accepts the preset.
    Offered {
        /// The sentences the description gains, in order.
        notes: Vec<&'static str>,
        /// [`UnenforcedDefaults::Acknowledge`] when the preset compiles only by acknowledging
        /// canonical defaults that the vendor cannot enforce.
        unenforced_defaults: UnenforcedDefaults,
        /// Which of the rule set's workspace-write and web allows the compiled plan grants
        /// exactly; the `auto` description claims only those.
        grants: Grants,
    },
}

/// The owner's presets whose posture is in `modes` and that `fit` does not refuse, in display
/// order ([`finish_presets`]). `auto_approval` is who approves actions at the `auto` posture; it
/// sets that preset's description ([`auto_description`]). `fit` gives, from a preset's posture,
/// sandbox choice and rule set, whether the preset is kept, the sentences its description gains
/// and its unenforced-defaults choice. Tests use it to drive [`finish_presets`] with a fake fit.
#[cfg(test)]
fn presets_from(
    modes: &[PermissionModeOption],
    auto_approval: AutoApproval,
    fit: impl Fn(Posture, SandboxChoice, Option<RulePreset>) -> PresetFit,
) -> Vec<PermissionPreset> {
    finish_presets(shared_presets(modes, auto_approval, fit), modes)
}

/// The owner's presets ([`PRESETS`]) whose posture is in `modes` and that `fit` does not refuse,
/// in [`PRESETS`] order, before [`finish_presets`].
fn shared_presets(
    modes: &[PermissionModeOption],
    auto_approval: AutoApproval,
    fit: impl Fn(Posture, SandboxChoice, Option<RulePreset>) -> PresetFit,
) -> Vec<PermissionPreset> {
    PRESETS
        .iter()
        .filter(|spec| modes.iter().any(|mode| mode.posture == spec.posture))
        .filter_map(|spec| {
            let PresetFit::Offered {
                notes,
                unenforced_defaults,
                grants,
            } = fit(spec.posture, spec.sandbox, spec.rules)
            else {
                return None;
            };
            let (description, notes) = match spec.description {
                Some(text) => (text.to_owned(), notes),
                None => {
                    // When the plan does not grant workspace writes, the base text already says
                    // the vendor's settings decide the changes: the workspace-write note would
                    // repeat it.
                    let repeated = ungranted_allow_note(Capability::FsWriteWorkspace);
                    let notes = notes
                        .into_iter()
                        .filter(|note| grants.writes || *note != repeated)
                        .collect();
                    (auto_description(auto_approval, grants), notes)
                }
            };
            Some(PermissionPreset {
                id: spec.id.to_owned(),
                label: spec.label.to_owned(),
                description: Some(with_notes(&description, notes)),
                posture: spec.posture,
                sandbox: spec.sandbox,
                auto_approval: None,
                rules: spec.rules,
                unenforced_defaults,
                requires_confirmation: spec.requires_confirmation,
                is_default: spec.is_default,
            })
        })
        .collect()
}

/// `description` followed by `notes`, joined by spaces.
fn with_notes(description: &str, notes: Vec<&str>) -> String {
    std::iter::once(description)
        .chain(notes)
        .collect::<Vec<_>>()
        .join(" ")
}

/// The order presets are listed in, by posture: from the posture that changes least on its own
/// to the one that changes most. The owner's presets ([`PRESETS`]) are already in this order, so
/// an adapter's [`TailoredPermissionPreset`] follows any owner preset with the same posture.
const PRESET_POSTURE_ORDER: [Posture; 5] = [
    Posture::Plan,
    Posture::Ask,
    Posture::AcceptEdits,
    Posture::Auto,
    Posture::Bypass,
];

/// The kept presets in display order ([`PRESET_POSTURE_ORDER`]; a stable sort, so the order
/// within one posture is kept), with the default and the advanced-only rule applied.
///
/// The default is "Work in the project". When that preset is left out, the first owner preset
/// whose posture is the default of `modes` is the default; else there is none. A preset that
/// asks for confirmation (full access) and a tailored preset (an id not in
/// [`SHARED_PRESET_IDS`]) are never made the default.
///
/// Advanced only (owner decision on #668): when every kept preset asks for confirmation, that
/// is, full access would be the only preset, no preset is offered, so the client shows the
/// advanced permission controls directly.
fn finish_presets(
    mut presets: Vec<PermissionPreset>,
    modes: &[PermissionModeOption],
) -> Vec<PermissionPreset> {
    presets.sort_by_key(|preset| {
        PRESET_POSTURE_ORDER
            .iter()
            .position(|&posture| posture == preset.posture)
    });
    if presets.iter().all(|preset| preset.requires_confirmation) {
        return Vec::new();
    }
    if !presets.iter().any(|preset| preset.is_default) {
        let default_posture = modes.iter().find(|mode| mode.is_default).map(|m| m.posture);
        if let Some(preset) = presets.iter_mut().find(|preset| {
            Some(preset.posture) == default_posture
                && !preset.requires_confirmation
                && SHARED_PRESET_IDS.contains(&preset.id.as_str())
        }) {
            preset.is_default = true;
        }
    }
    presets
}

/// The ids of the owner's presets ([`PRESETS`]). They keep their meaning on every vendor, so a
/// tailored preset never uses one.
pub(crate) const SHARED_PRESET_IDS: [&str; 4] = ["read-only", "ask", "workspace", "full-access"];

/// Whether `plan` has an exact receipt line about `subject` whose native forms are `native`.
fn has_exact_line(plan: &CompiledPlan, subject: ReceiptSubject, native: &[&str]) -> bool {
    plan.receipts.iter().any(|line| {
        line.subject == subject
            && line.class == ReceiptClass::Exact
            && line
                .native
                .iter()
                .map(String::as_str)
                .eq(native.iter().copied())
    })
}

fn tailored_note_text(note: &TailoredPresetNote) -> &'static str {
    match *note {
        TailoredPresetNote::HostedWritableRoots => HOSTED_CODEX_ROOTS_SENTENCE,
        TailoredPresetNote::UngatedMcp => MCP_UNGATED_NOTE,
        TailoredPresetNote::VendorSettings => VENDOR_DECIDES_REST_NOTE,
        TailoredPresetNote::Text(note) => note,
    }
}

/// `spec` as `vendor` offers it, or `None` when it is not offered: its id is a shared one, its
/// posture is not in `modes`, it describes no receipt line (an empty `describes` would pass the
/// check vacuously), its axes do not compile ([`compile_preset`] with no rule set), or the plan
/// lacks an exact receipt line that the description describes.
fn tailored_preset(
    vendor: Vendor,
    modes: &[PermissionModeOption],
    spec: &TailoredPermissionPreset,
) -> Option<PermissionPreset> {
    if SHARED_PRESET_IDS.contains(&spec.id)
        || spec.describes.is_empty()
        || !modes.iter().any(|mode| mode.posture == spec.posture)
    {
        return None;
    }
    let compiled =
        compile_preset(vendor, spec.posture, spec.sandbox, None, spec.auto_approval).ok()?;
    if !spec.describes.iter().all(|(axis, native)| {
        let subject = match axis {
            PermissionAxis::Posture => ReceiptSubject::Posture,
            PermissionAxis::Sandbox => ReceiptSubject::Sandbox,
            PermissionAxis::ApprovalReviewer => ReceiptSubject::ApprovalReviewer,
        };
        has_exact_line(&compiled.0, subject, native)
    }) {
        return None;
    }
    let PresetFit::Offered {
        notes,
        unenforced_defaults,
        ..
    } = fit_from(Ok(compiled), spec.posture, spec.sandbox)
    else {
        return None;
    };
    let fixed_notes: Vec<_> = spec.notes.iter().map(tailored_note_text).collect();
    Some(PermissionPreset {
        id: spec.id.to_owned(),
        label: spec.label.to_owned(),
        description: Some(with_notes(
            spec.description,
            fixed_notes
                .iter()
                .copied()
                .chain(notes.into_iter().filter(|note| !fixed_notes.contains(note)))
                .collect(),
        )),
        posture: spec.posture,
        sandbox: spec.sandbox,
        auto_approval: spec.auto_approval,
        rules: None,
        unenforced_defaults,
        requires_confirmation: spec.posture == Posture::Bypass
            || spec.sandbox == SandboxChoice::Off,
        is_default: false,
    })
}

/// The plan a launch of `posture`, `sandbox` and `rules` would compile for `vendor`, with the
/// catalog facts ([`catalog_facts`]) and either the chosen reviewer or the vendor's default
/// automatic approval, plus the unenforced-defaults choice that the plan needs.
///
/// With a rule set the full permission compiler ([`compile`]) runs on the rule set's rules under
/// the preset's posture and sandbox, first with [`UnenforcedDefaults::Refuse`]. Only when that
/// is refused does it compile again with [`UnenforcedDefaults::Acknowledge`] ("accept the gap",
/// owner decision on #668), and the plan is kept only when each deny it leaves unenforced is a
/// canonical default (a capability that no rule of the rule set names); otherwise the first
/// refusal stands. With no rule set, only the posture and sandbox axes compile
/// ([`compile_axes`]) and the vendor's default rules stand.
fn compile_preset(
    vendor: Vendor,
    posture: Posture,
    sandbox: SandboxChoice,
    rules: Option<RulePreset>,
    auto_approval: Option<AutoApproval>,
) -> Result<(CompiledPlan, UnenforcedDefaults), CompileRefusal> {
    let facts = catalog_facts(vendor);
    let auto_approval = auto_approval.unwrap_or_else(|| vendor.default_auto_approval());
    let Some(rules) = rules else {
        return compile_axes(vendor, &facts, posture, sandbox, auto_approval)
            .map(|plan| (plan, UnenforcedDefaults::Refuse));
    };
    let mut policy = rules.policy().with_auto_approval(auto_approval);
    policy.posture = posture;
    policy.sandbox = sandbox;
    policy.unenforced_defaults = UnenforcedDefaults::Refuse;
    let refused = compile(vendor, &facts, &policy);
    settle_preset_compile(refused, &policy, |policy| {
        let mut policy = policy.clone();
        policy.unenforced_defaults = UnenforcedDefaults::Acknowledge;
        compile(vendor, &facts, &policy)
    })
}

/// The decision of [`compile_preset`] for a rule set, from the compile with
/// [`UnenforcedDefaults::Refuse`] (`refused`) and, only when that is refused, the compile with
/// [`UnenforcedDefaults::Acknowledge`] (`acknowledge`, given `policy`). A plan under `refuse` is
/// kept as is. An acknowledged plan is kept only when every deny it leaves unenforced is a
/// canonical default of `policy` ([`acknowledges_only_canonical_defaults`]); otherwise, or when
/// the second compile is refused too, the first refusal stands and the preset is hidden. The
/// compiler's acknowledge mode also accepts named denies, so this check is the only thing that
/// keeps a named deny from being acknowledged.
fn settle_preset_compile(
    refused: Result<CompiledPlan, CompileRefusal>,
    policy: &PermissionPolicy,
    acknowledge: impl FnOnce(&PermissionPolicy) -> Result<CompiledPlan, CompileRefusal>,
) -> Result<(CompiledPlan, UnenforcedDefaults), CompileRefusal> {
    let refusal = match refused {
        Ok(plan) => return Ok((plan, UnenforcedDefaults::Refuse)),
        Err(refusal) => refusal,
    };
    match acknowledge(policy) {
        Ok(plan) if acknowledges_only_canonical_defaults(&plan, policy) => {
            Ok((plan, UnenforcedDefaults::Acknowledge))
        }
        _ => Err(refusal),
    }
}

/// Whether every deny that `plan` leaves unenforced is a canonical default of `policy`: a
/// capability that no rule of `policy` names. A named deny the vendor cannot enforce is never
/// acknowledged for a preset.
fn acknowledges_only_canonical_defaults(plan: &CompiledPlan, policy: &PermissionPolicy) -> bool {
    acknowledged_denies(plan).all(|capability| policy.rules_for(capability).next().is_none())
}

/// The capabilities whose deny `plan` leaves unenforced, in order.
fn acknowledged_denies(plan: &CompiledPlan) -> impl Iterator<Item = Capability> + '_ {
    plan.unenforced
        .iter()
        .filter(|item| item.kind == Effect::Deny)
        .map(|item| item.capability)
}

/// The capabilities whose canonical ask `plan` leaves ungated: the vendor runs them without
/// asking. The compiler lists them whatever the unenforced-defaults choice.
fn ungated_asks(plan: &CompiledPlan) -> impl Iterator<Item = Capability> + '_ {
    plan.unenforced
        .iter()
        .filter(|item| item.kind == Effect::Ask)
        .map(|item| item.capability)
}

/// The note for MCP tool calls that the vendor does not gate ([`ungated_ask_note`]). A tailored
/// preset whose vendor never gates MCP tool calls carries it as a fixed note
/// ([`TailoredPermissionPreset::notes`]), as its axes-only plan records no ask to leave ungated.
const MCP_UNGATED_NOTE: &str = "Does not ask before MCP tool calls.";

/// The note of a tailored preset whose vendor settings that FerroLoop does not pin (such as
/// Codex's `~/.codex` sandbox and command rules) still decide what the text does not describe.
const VENDOR_DECIDES_REST_NOTE: &str = "The vendor's own settings decide the rest.";

/// The fixed sentence a preset's description gains for an ask on `capability` that the vendor
/// does not gate.
fn ungated_ask_note(capability: Capability) -> &'static str {
    match capability {
        Capability::FsReadWorkspace => "Does not ask before reading project files.",
        Capability::FsReadExternal => "Does not ask before reading files outside the project.",
        Capability::FsWriteWorkspace => "Does not ask before changing project files.",
        Capability::FsWriteExternal => "Does not ask before changing files outside the project.",
        Capability::FsWriteProtected => {
            "Does not ask before changing protected paths such as .git."
        }
        Capability::ShellExec => "Does not ask before shell commands.",
        Capability::NetworkWeb => "Does not ask before web access.",
        Capability::McpToolCall => MCP_UNGATED_NOTE,
    }
}

/// The sentence a preset's description gains, instead of [`ungated_ask_note`], for an
/// external-write ask that a hosted Codex plan leaves ungated because the shared app-server sets
/// the extra writable roots ([`CODEX_HOSTED_WRITABLE_ROOTS_NOTE`], #697). Codex still asks before
/// writes outside the workspace and those roots, so the generic sentence would overstate it.
/// Terse, as [`SERVER_NETWORK_SENTENCE`], for the 256-byte limit of deployed clients (#699).
const HOSTED_CODEX_ROOTS_SENTENCE: &str = "Hosted: server adds writable folders.";

/// The sentence for each ask that `plan` leaves ungated ([`ungated_asks`]): the
/// [`HOSTED_CODEX_ROOTS_SENTENCE`] for an external-write default whose receipt line carries
/// [`CODEX_HOSTED_WRITABLE_ROOTS_NOTE`], else [`ungated_ask_note`].
fn ungated_ask_notes(plan: &CompiledPlan) -> impl Iterator<Item = &'static str> + '_ {
    let hosted_roots = plan.receipts.iter().any(|line| {
        line.subject == ReceiptSubject::Capability(Capability::FsWriteExternal)
            && line.class == ReceiptClass::Unsupported
            && line.note == CODEX_HOSTED_WRITABLE_ROOTS_NOTE
    });
    ungated_asks(plan).map(move |capability| {
        if hosted_roots && capability == Capability::FsWriteExternal {
            HOSTED_CODEX_ROOTS_SENTENCE
        } else {
            ungated_ask_note(capability)
        }
    })
}

/// The capabilities whose rule allow `plan` does not grant (a receipt line for the allow is a
/// stricter downgrade or unsupported: the vendor has no native form for it, or withdrew it), in
/// order, each once.
fn ungranted_allows(plan: &CompiledPlan) -> Vec<Capability> {
    let mut capabilities = Vec::new();
    for line in &plan.receipts {
        let ReceiptSubject::Capability(capability) = line.subject else {
            continue;
        };
        if line.origin == Origin::Rule
            && line.effect == Some(Effect::Allow)
            && matches!(
                line.class,
                ReceiptClass::StricterDowngrade | ReceiptClass::Unsupported
            )
            && !capabilities.contains(&capability)
        {
            capabilities.push(capability);
        }
    }
    capabilities
}

/// Whether `plan` grants an allow of `capability` exactly: it has a rule allow on `capability`
/// and every receipt line of that allow is exact.
fn grants_exactly(plan: &CompiledPlan, capability: Capability) -> bool {
    let mut lines = plan
        .receipts
        .iter()
        .filter(|line| {
            line.subject == ReceiptSubject::Capability(capability)
                && line.origin == Origin::Rule
                && line.effect == Some(Effect::Allow)
        })
        .peekable();
    lines.peek().is_some() && lines.all(|line| line.class == ReceiptClass::Exact)
}

/// What `plan` grants exactly of the allows that the preset descriptions claim.
fn grants_of(plan: &CompiledPlan) -> Grants {
    Grants {
        vendor_managed_auto: plan.vendor == Vendor::Antigravity,
        writes: grants_exactly(plan, Capability::FsWriteWorkspace),
        web: grants_exactly(plan, Capability::NetworkWeb),
        open_network: opens_sandbox_network(plan),
        server_network: web_allow_has_exact_form(plan, |form| form == ENABLED_NETWORK_RECEIPT),
    }
}

/// The fixed sentence a preset's description gains for an allow on `capability` that the
/// vendor does not grant: its own setting or prompt decides instead.
fn ungranted_allow_note(capability: Capability) -> &'static str {
    match capability {
        Capability::FsReadWorkspace => {
            "This vendor cannot be told to allow reads in the project; its own setting or prompt \
             decides."
        }
        Capability::FsReadExternal => {
            "This vendor cannot be told to allow reads outside the project; its own setting or \
             prompt decides."
        }
        Capability::FsWriteWorkspace => {
            "This vendor cannot be told to allow changes in the project; its own setting or \
             prompt decides."
        }
        Capability::FsWriteExternal => {
            "This vendor cannot be told to allow changes outside the project; its own setting or \
             prompt decides."
        }
        Capability::FsWriteProtected => {
            "This vendor cannot be told to allow changes to protected paths, such as .git; its \
             own setting or prompt decides."
        }
        Capability::ShellExec => {
            "This vendor cannot be told to allow shell commands; its own setting or prompt \
             decides."
        }
        Capability::NetworkWeb => {
            "This vendor cannot be told to allow the web; its own setting or prompt decides."
        }
        Capability::McpToolCall => {
            "This vendor cannot be told to allow MCP tool calls; its own setting or prompt \
             decides."
        }
    }
}

/// The fixed sentence an acknowledged preset's description gains for a deny on `capability`
/// that the vendor cannot enforce.
fn unenforced_note(capability: Capability) -> &'static str {
    match capability {
        Capability::FsWriteProtected => "Cannot block writes to protected paths like .git.",
        Capability::FsReadWorkspace => "Cannot block reads in the project.",
        Capability::FsReadExternal => "Cannot block reads outside the project.",
        Capability::FsWriteWorkspace => "Cannot block writes in the project.",
        Capability::FsWriteExternal => "Cannot block writes outside the project.",
        Capability::ShellExec => "Cannot block shell commands.",
        Capability::NetworkWeb => "Cannot block web access.",
        Capability::McpToolCall => "Cannot block MCP tool calls.",
    }
}

/// The sentence an `ask` preset's description gains when the plan's posture receipts are not
/// all exact: the vendor does not pin what it asks before, so its own settings may let some
/// actions through.
const ASK_NOT_EXACT_NOTE: &str =
    "The vendor's own settings may let some actions run without asking.";

/// Whether every receipt line of the `subject` axis in `plan` is exact.
fn axis_exact(plan: &CompiledPlan, subject: ReceiptSubject) -> bool {
    plan.receipts
        .iter()
        .filter(|line| line.subject == subject)
        .all(|line| line.class == ReceiptClass::Exact)
}

/// Whether `vendor` can launch a preset's posture, sandbox and rule set ([`compile_preset`]),
/// and what its description gains ([`fit_from`]).
fn compiler_fit(
    vendor: Vendor,
    posture: Posture,
    sandbox: SandboxChoice,
    rules: Option<RulePreset>,
) -> PresetFit {
    fit_from(
        compile_preset(vendor, posture, sandbox, rules, None),
        posture,
        sandbox,
    )
}

/// The [`PresetFit`] of a preset compile: [`PresetFit::Refused`] when it was refused. Otherwise
/// the description gains, in order, a fixed sentence for each acknowledged deny
/// ([`unenforced_note`]), one for each rule allow the plan does not grant
/// ([`ungranted_allow_note`]), one for each ask the vendor does not gate ([`ungated_ask_notes`],
/// whatever the acknowledgement), for an `ask` preset whose posture receipts are not all exact,
/// that the vendor's own settings may let some actions run without asking, and, for a
/// sandbox-off preset whose sandbox receipt is not exact, that the vendor's own sandbox can stay
/// on. The fit also carries which of the
/// workspace-write and web allows the plan grants exactly ([`grants_of`]), which sets the
/// `auto` description.
fn fit_from(
    compiled: Result<(CompiledPlan, UnenforcedDefaults), CompileRefusal>,
    posture: Posture,
    sandbox: SandboxChoice,
) -> PresetFit {
    let Ok((plan, unenforced_defaults)) = compiled else {
        return PresetFit::Refused;
    };
    let mut notes = Vec::new();
    if unenforced_defaults == UnenforcedDefaults::Acknowledge {
        notes.extend(acknowledged_denies(&plan).map(unenforced_note));
    }
    let ungranted = ungranted_allows(&plan);
    if plan.vendor == Vendor::Antigravity {
        if !ungranted.is_empty() || ungated_asks(&plan).next().is_some() {
            notes.push("Native settings govern permissions, including MCP tool approvals.");
        }
    } else {
        notes.extend(ungranted.into_iter().map(ungranted_allow_note));
        notes.extend(ungated_ask_notes(&plan));
    }
    if posture == Posture::Ask && !axis_exact(&plan, ReceiptSubject::Posture) {
        notes.push(ASK_NOT_EXACT_NOTE);
    }
    if !axis_exact(&plan, ReceiptSubject::Sandbox) && sandbox == SandboxChoice::Off {
        notes.push("The vendor's own sandbox, if any, stays on.");
    }
    PresetFit::Offered {
        notes,
        unenforced_defaults,
        grants: grants_of(&plan),
    }
}

/// The shared permission presets alone, for adapters with no tailored presets.
pub(crate) fn default_presets(vendor: Vendor) -> Vec<PermissionPreset> {
    compile_presets(vendor, &[])
}

/// The shared and adapter-supplied permission presets that `vendor` can launch, in display order.
/// Each preset's posture must be listed by [`permission_modes_for`], and its axes and rules
/// must compile ([`compile_preset`], acknowledging canonical defaults the vendor cannot enforce
/// only when needed). A preset that does not compile is left out, never offered without its rule set, and
/// when only full access is left, no preset is offered ([`finish_presets`]). Pure: no I/O.
pub(crate) fn presets_for(vendor: Vendor) -> Vec<PermissionPreset> {
    compile_presets(vendor, catalog_permission_metadata(vendor).tailored_presets)
}

fn compile_presets(vendor: Vendor, tailored: &[TailoredPermissionPreset]) -> Vec<PermissionPreset> {
    let modes = permission_modes_for(vendor);
    let mut presets = shared_presets(
        &modes,
        vendor.default_auto_approval(),
        |posture, sandbox, rules| compiler_fit(vendor, posture, sandbox, rules),
    );
    presets.extend(
        tailored
            .iter()
            .filter_map(|spec| tailored_preset(vendor, &modes, spec)),
    );
    finish_presets(presets, &modes)
}

/// Where a [`ParseReport`] came from. It sets the subject of the log line and how the counts are
/// worded.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ReportSource {
    /// A parser of vendor cache files (Codex, Grok, Muse). The line says "the cache parser" and
    /// keeps its plural count nouns for every count ("1 skipped rows"), as it did before.
    CacheFile,
    /// The live probe of the local engines (`local`). The line says "the live probe" and uses
    /// the singular for a count of 1 ("1 engine", "2 engines").
    LiveProbe,
}

impl ReportSource {
    /// The subject of the line that counts what was left out or changed.
    fn subject(self) -> &'static str {
        match self {
            Self::CacheFile => "the cache parser",
            Self::LiveProbe => "the live probe",
        }
    }

    /// The line that says the source is clean again.
    fn clean_again(self) -> &'static str {
        match self {
            Self::CacheFile => "the cache parse is clean again",
            Self::LiveProbe => "the live probe is clean again",
        }
    }
}

/// [`report_summary_from`] for a cache parser ([`ReportSource::CacheFile`]).
#[cfg(test)]
pub(crate) fn report_summary(report: &ParseReport) -> Option<String> {
    report_summary_from(report, ReportSource::CacheFile)
}

/// One line for the Hub log that counts what a parser or probe left out or changed, or `None`
/// for a clean result. Only counts: never a model id, a file name or file content. Rows that the
/// vendor or an owner rule hides ([`ParseReport::hidden_rows`]) are intended and are not counted.
/// `source` sets the wording of the count nouns (see [`ReportSource`]).
pub(crate) fn report_summary_from(report: &ParseReport, source: ReportSource) -> Option<String> {
    let counts = [
        (
            report.skipped_files.len() + report.unread_files,
            "skipped file",
            "skipped files",
        ),
        (
            report.refused_files,
            "refused link or special file",
            "refused links or special files",
        ),
        (report.skipped_rows.len(), "skipped row", "skipped rows"),
        (report.skipped_efforts, "skipped effort", "skipped efforts"),
        (
            report.unlisted_default_efforts,
            "unlisted default effort",
            "unlisted default efforts",
        ),
        (
            report.invalid_context_windows,
            "invalid context window",
            "invalid context windows",
        ),
        (
            report.extra_default_models,
            "extra default model",
            "extra default models",
        ),
        (
            report.truncated_labels,
            "truncated label",
            "truncated labels",
        ),
        (
            report.control_character_labels,
            "label with control characters",
            "labels with control characters",
        ),
        (
            report.truncated_windows,
            "truncated context window",
            "truncated context windows",
        ),
        (
            report.truncated_models,
            "truncated model",
            "truncated models",
        ),
        (
            usize::from(report.invalid_fetched_at),
            "invalid fetch time",
            "invalid fetch times",
        ),
        (
            report.failed_engines,
            "engine without a usable answer",
            "engines without a usable answer",
        ),
    ];
    let parts: Vec<String> = counts
        .iter()
        .filter(|(count, _, _)| *count > 0)
        .map(|&(count, one, many)| {
            let what = if count == 1 && source == ReportSource::LiveProbe {
                one
            } else {
                many
            };
            format!("{count} {what}")
        })
        .collect();
    (!parts.is_empty()).then(|| parts.join(", "))
}

/// Write [`report_summary_from`] to standard error (the Hub log, as the Hub's own catalog
/// messages) when it differs from the last summary logged for `vendor`. The adapter calls this
/// once for each `catalog()` call, and the Hub calls `catalog()` again about every 30 s, so a
/// fault that stays in the cache (or in the engines' answers) is logged once, not on each read.
/// When a vendor's result is clean again after a logged fault, one line says so. A first clean
/// result logs nothing. `source` sets the subject of the line (see [`ReportSource`]).
pub(crate) fn log_parse_report(vendor: &str, report: &ParseReport, source: ReportSource) {
    /// The last summary logged for each vendor whose last parse was not clean. A vendor with a
    /// clean last parse has no entry.
    static LAST_LOGGED: Mutex<BTreeMap<String, String>> = Mutex::new(BTreeMap::new());
    let summary = report_summary_from(report, source);
    #[cfg(test)]
    REPORTS_LOGGED.with_borrow_mut(|calls| {
        calls.push((vendor.to_owned(), source, summary.clone()));
    });
    if let Some(line) = parse_report_log_line_from(&LAST_LOGGED, vendor, source, summary) {
        eprintln!("{line}");
    }
}

#[cfg(test)]
thread_local! {
    /// Each [`log_parse_report`] call on this thread: the vendor, the source and the summary.
    /// Tests read it with [`take_reports_logged`] to see that an adapter logs its report, without
    /// reading standard error. Each test runs on its own thread, so tests do not share it.
    static REPORTS_LOGGED: std::cell::RefCell<Vec<(String, ReportSource, Option<String>)>> =
        const { std::cell::RefCell::new(Vec::new()) };
}

/// The [`log_parse_report`] calls on this thread since the last call of this function.
#[cfg(test)]
pub(crate) fn take_reports_logged() -> Vec<(String, ReportSource, Option<String>)> {
    REPORTS_LOGGED.take()
}

/// [`parse_report_log_line_from`] for a cache parser ([`ReportSource::CacheFile`]).
#[cfg(test)]
pub(crate) fn parse_report_log_line(
    last: &Mutex<BTreeMap<String, String>>,
    vendor: &str,
    summary: Option<String>,
) -> Option<String> {
    parse_report_log_line_from(last, vendor, ReportSource::CacheFile, summary)
}

/// The log line for `summary` (see [`report_summary_from`]) of `vendor` from `source`, or `None`
/// when it repeats what `last` says was logged before. Updates `last`. A poisoned lock is used as
/// it is: the map holds only strings, so a panic while it was held cannot leave it half-written.
pub(crate) fn parse_report_log_line_from(
    last: &Mutex<BTreeMap<String, String>>,
    vendor: &str,
    source: ReportSource,
    summary: Option<String>,
) -> Option<String> {
    let mut last = last.lock().unwrap_or_else(PoisonError::into_inner);
    match summary {
        Some(summary) => {
            if last.get(vendor) == Some(&summary) {
                return None;
            }
            let line = format!(
                "fl-vendor-adapters: catalog of vendor `{vendor}`: {} left out or changed \
                 entries: {summary}",
                source.subject()
            );
            last.insert(vendor.to_owned(), summary);
            Some(line)
        }
        None => last.remove(vendor).map(|_| {
            format!(
                "fl-vendor-adapters: catalog of vendor `{vendor}`: {}",
                source.clean_again()
            )
        }),
    }
}

#[cfg(test)]
mod tests {
    use std::fs::File;
    #[cfg(unix)]
    use std::fs::OpenOptions;
    use std::path::Path;
    use std::time::{Duration, UNIX_EPOCH};

    use ferrohost_adapter_support::cache::{file_provenance, read_cache_file};
    use fl_core::vendor_adapter::{CatalogContext, CatalogSource, Provenance, VendorAdapterError};

    use super::*;
    use std::ffi::OsString;
    use std::time::Instant;

    fn modes(vendor: Vendor) -> Vec<(&'static str, bool)> {
        permission_modes_for(vendor)
            .into_iter()
            .map(|mode| (mode.posture.as_str(), mode.is_default))
            .collect()
    }

    #[test]
    fn catalog_reference_facts_use_the_native_shared_server_setting() {
        let local = VendorFacts::new(Transport::Pty);
        for vendor in [
            Vendor::Antigravity,
            Vendor::Claude,
            Vendor::Grok,
            Vendor::Muse,
        ] {
            assert_eq!(catalog_facts(vendor), local, "{vendor}");
        }
        assert_eq!(
            catalog_facts(Vendor::Codex),
            local.with_remote_app_server(true)
        );
    }

    /// FerroDeck offers ask, accept-edits, auto (default), plan and bypass to every vendor
    /// today; the catalog drops the postures each vendor's compiler refuses at launch.
    #[test]
    fn permission_modes_are_the_ui_postures_that_compile() {
        let all = vec![
            ("ask", false),
            ("accept-edits", false),
            ("auto", true),
            ("plan", false),
            ("bypass", false),
        ];
        assert_eq!(modes(Vendor::Claude), all);
        assert_eq!(modes(Vendor::Grok), all);
        assert_eq!(
            modes(Vendor::Antigravity),
            [
                ("accept-edits", false),
                ("auto", true),
                ("plan", false),
                ("bypass", false)
            ]
        );
        assert_eq!(
            modes(Vendor::Codex),
            [
                ("accept-edits", false),
                ("auto", true),
                ("plan", false),
                ("bypass", false)
            ]
        );
        assert_eq!(
            modes(Vendor::Muse),
            [
                ("ask", false),
                ("accept-edits", false),
                ("auto", true),
                ("bypass", false)
            ]
        );
    }

    fn mode(posture: Posture, is_default: bool) -> PermissionModeOption {
        PermissionModeOption {
            posture,
            is_default,
        }
    }

    /// A plan that grants the workspace writes and the web exactly.
    const GRANTED: Grants = Grants {
        vendor_managed_auto: false,
        writes: true,
        web: true,
        open_network: false,
        server_network: false,
    };

    /// A kept preset with at most one note, no acknowledgement and every claimed allow granted.
    fn offered(note: Option<&'static str>) -> PresetFit {
        PresetFit::Offered {
            notes: note.into_iter().collect(),
            unenforced_defaults: UnenforcedDefaults::Refuse,
            grants: GRANTED,
        }
    }

    fn ids_and_defaults(presets: &[PermissionPreset]) -> Vec<(&str, bool)> {
        presets
            .iter()
            .map(|p| (p.id.as_str(), p.is_default))
            .collect()
    }

    /// The tailored presets that `vendor`'s adapter adds ([`presets_for`]).
    fn tailored_of(vendor: Vendor) -> &'static [TailoredPermissionPreset] {
        catalog_permission_metadata(vendor).tailored_presets
    }

    /// The presets `vendor`'s adapter offers: the owner's and its tailored ones.
    fn offered_presets(vendor: Vendor) -> Vec<PermissionPreset> {
        presets_for(vendor)
    }

    #[test]
    fn presets_follow_the_listed_postures_and_move_the_default() {
        let all = [
            mode(Posture::Ask, false),
            mode(Posture::Auto, true),
            mode(Posture::Plan, false),
            mode(Posture::Bypass, false),
        ];
        let no_note = |_: Posture, _: SandboxChoice, _: Option<RulePreset>| offered(None);
        let presets = presets_from(&all, AutoApproval::Native, no_note);
        assert_eq!(
            ids_and_defaults(&presets),
            [
                ("read-only", false),
                ("ask", false),
                ("workspace", true),
                ("full-access", false)
            ]
        );
        // The owner's rule sets (#668): the everyday presets keep the vendor's sandbox and carry
        // a rule set, except `ask`, which keeps the vendor's default rules so that everything
        // asks; full access turns the sandbox off, keeps the vendor's default rules and asks for
        // confirmation.
        assert_eq!(
            presets
                .iter()
                .map(|p| (p.posture, p.sandbox, p.rules, p.requires_confirmation))
                .collect::<Vec<_>>(),
            [
                (
                    Posture::Plan,
                    SandboxChoice::VendorDefault,
                    Some(RulePreset::ReadOnly),
                    false
                ),
                (Posture::Ask, SandboxChoice::VendorDefault, None, false),
                (
                    Posture::Auto,
                    SandboxChoice::VendorDefault,
                    Some(RulePreset::WorkspaceWeb),
                    false
                ),
                (Posture::Bypass, SandboxChoice::Off, None, true),
            ]
        );
        // No `auto` posture: the first preset with the default posture becomes the default.
        let ask_default = [mode(Posture::Ask, true), mode(Posture::Bypass, false)];
        assert_eq!(
            ids_and_defaults(&presets_from(&ask_default, AutoApproval::Native, no_note)),
            [("ask", true), ("full-access", false)]
        );
        // No preset has the default posture: no default.
        let no_default = [mode(Posture::Plan, false), mode(Posture::AcceptEdits, true)];
        assert_eq!(
            ids_and_defaults(&presets_from(&no_default, AutoApproval::Native, no_note)),
            [("read-only", false)]
        );
        // A preset that asks for confirmation is never made the default, even when its posture
        // is the default posture.
        let bypass_default = [mode(Posture::Plan, false), mode(Posture::Bypass, true)];
        assert_eq!(
            ids_and_defaults(&presets_from(
                &bypass_default,
                AutoApproval::Native,
                no_note
            )),
            [("read-only", false), ("full-access", false)]
        );
        assert!(presets_from(&[], AutoApproval::Native, no_note).is_empty());
    }

    #[test]
    fn presets_leave_out_a_refused_preset() {
        let all = [
            mode(Posture::Ask, false),
            mode(Posture::Auto, true),
            mode(Posture::Plan, false),
            mode(Posture::Bypass, false),
        ];
        // The posture is listed, but the vendor refuses the sandbox choice of the preset.
        let refuse_off = |_: Posture, sandbox: SandboxChoice, _: Option<RulePreset>| match sandbox {
            SandboxChoice::Off => PresetFit::Refused,
            SandboxChoice::VendorDefault => offered(None),
        };
        assert_eq!(
            ids_and_defaults(&presets_from(&all, AutoApproval::Native, refuse_off)),
            [("read-only", false), ("ask", false), ("workspace", true)]
        );
        // The vendor refuses a rule set: every preset that carries it is left out.
        let refuse_rules = |refused: RulePreset| {
            move |_: Posture, _: SandboxChoice, rules: Option<RulePreset>| {
                if rules == Some(refused) {
                    PresetFit::Refused
                } else {
                    offered(None)
                }
            }
        };
        assert_eq!(
            ids_and_defaults(&presets_from(
                &all,
                AutoApproval::Native,
                refuse_rules(RulePreset::ReadOnly)
            )),
            [("ask", false), ("workspace", true), ("full-access", false)]
        );
        assert_eq!(
            ids_and_defaults(&presets_from(
                &all,
                AutoApproval::Native,
                refuse_rules(RulePreset::WorkspaceWeb)
            )),
            [("read-only", false), ("ask", false), ("full-access", false)]
        );
        // A refused default preset moves the default to the first kept preset with the default
        // posture of the modes.
        let ask_default = [
            mode(Posture::Ask, true),
            mode(Posture::Auto, false),
            mode(Posture::Bypass, false),
        ];
        let refuse_auto = |posture: Posture, _: SandboxChoice, _: Option<RulePreset>| {
            if posture == Posture::Auto {
                PresetFit::Refused
            } else {
                offered(None)
            }
        };
        assert_eq!(
            ids_and_defaults(&presets_from(
                &ask_default,
                AutoApproval::Native,
                refuse_auto
            )),
            [("ask", true), ("full-access", false)]
        );
    }

    #[test]
    fn preset_descriptions_note_what_the_vendor_cannot_give() {
        let modes = [mode(Posture::Auto, true), mode(Posture::Bypass, false)];
        let descriptions: Vec<_> = presets_from(&modes, AutoApproval::Native, |_, sandbox, _| {
            offered(Some(match sandbox {
                SandboxChoice::VendorDefault => "Note A.",
                SandboxChoice::Off => "Note B.",
            }))
        })
        .into_iter()
        .map(|p| p.description.unwrap())
        .collect();
        assert_eq!(
            descriptions,
            [
                "Edits the project and uses the web without asking. Note A.",
                "No limits. Can change any file and run any command. Note B."
            ]
        );
    }

    /// The `auto` preset says who approves each action, from the auto-approval value.
    #[test]
    fn the_auto_preset_description_follows_the_auto_approval() {
        let modes = [mode(Posture::Auto, true)];
        let describe = |auto_approval, writes, web| {
            let fit = |_: Posture, _: SandboxChoice, _: Option<RulePreset>| PresetFit::Offered {
                notes: vec![ungranted_allow_note(Capability::FsWriteWorkspace)],
                unenforced_defaults: UnenforcedDefaults::Refuse,
                grants: Grants {
                    vendor_managed_auto: false,
                    writes,
                    web,
                    open_network: false,
                    server_network: false,
                },
            };
            presets_from(&modes, auto_approval, fit)[0]
                .description
                .clone()
                .unwrap()
        };
        let write_note = ungranted_allow_note(Capability::FsWriteWorkspace);
        assert_eq!(
            describe(AutoApproval::Native, true, true),
            format!("Edits the project and uses the web without asking. {write_note}")
        );
        assert_eq!(
            describe(AutoApproval::VendorReviewer, true, true),
            format!(
                "Edits the project and uses the web; an automatic reviewer \
                 approves each action. {write_note}"
            )
        );
        assert_eq!(
            describe(AutoApproval::AskHuman, true, true),
            format!(
                "Edits the project and uses the web; asks you when the vendor \
                 wants approval. {write_note}"
            )
        );
        // A plan that does not grant the web: the description does not claim it.
        assert_eq!(
            describe(AutoApproval::Native, true, false),
            format!("Edits the project without asking. {write_note}")
        );
        assert_eq!(
            describe(AutoApproval::VendorReviewer, true, false),
            format!(
                "Edits the project; an automatic reviewer approves each action. \
                 {write_note}"
            )
        );
        assert_eq!(
            describe(AutoApproval::AskHuman, true, false),
            format!("Edits the project; asks you when the vendor wants approval. {write_note}")
        );
        // A plan that does not grant workspace writes: no claim of changes, the vendor's
        // settings decide, and the workspace-write note, which would repeat that, is left out.
        assert_eq!(
            describe(AutoApproval::Native, false, true),
            "Works in the project and uses the web. The vendor's own settings decide which \
             changes it can make without asking."
        );
        assert_eq!(
            describe(AutoApproval::VendorReviewer, false, true),
            "Works in the project and uses the web; an automatic reviewer approves each \
             action. The vendor's own settings decide which changes it can make."
        );
        assert_eq!(
            describe(AutoApproval::AskHuman, false, false),
            "Works in the project; asks you when the vendor wants approval. The vendor's own \
             settings decide which changes it can make."
        );
        // A web allow that opens the sandbox network: commands can reach any host. Without the
        // web grant the sentence is never added.
        let describe_network = |auto_approval, writes, web, server_network| {
            let fit = |_: Posture, _: SandboxChoice, _: Option<RulePreset>| PresetFit::Offered {
                notes: Vec::new(),
                unenforced_defaults: UnenforcedDefaults::Refuse,
                grants: Grants {
                    vendor_managed_auto: false,
                    writes,
                    web,
                    open_network: true,
                    server_network,
                },
            };
            presets_from(&modes, auto_approval, fit)[0]
                .description
                .clone()
                .unwrap()
        };
        let describe_open =
            |auto_approval, writes, web| describe_network(auto_approval, writes, web, false);
        assert_eq!(
            describe_open(AutoApproval::Native, true, true),
            "Edits the project and uses the web without asking. Commands can reach \
             any host on the network."
        );
        assert_eq!(
            describe_open(AutoApproval::VendorReviewer, false, true),
            "Works in the project and uses the web; an automatic reviewer approves each \
             action. Commands can reach any host on the network. The vendor's own settings \
             decide which changes it can make."
        );
        // Fail-safe: an open network is disclosed even without the web claim.
        assert_eq!(
            describe_open(AutoApproval::AskHuman, true, false),
            "Edits the project; asks you when the vendor wants approval. Commands can \
             reach any host on the network."
        );
        // Codex's `network_access=true` reaches the shared app-server on a hosted seat, unproven
        // to apply there (#697): the open network is still disclosed, marked unproven when hosted.
        assert_eq!(
            describe_network(AutoApproval::VendorReviewer, true, true, true),
            "Edits the project and uses the web; an automatic reviewer approves each action. \
             Commands can reach any host (unproven if hosted)."
        );
        // Both network sentences state the open network; the hosted one never reads as closed.
        for sentence in [OPEN_NETWORK_SENTENCE, SERVER_NETWORK_SENTENCE] {
            assert!(
                sentence.starts_with(" Commands can reach any host"),
                "{sentence}"
            );
        }
        // Each vendor's `auto` preset, when offered, starts with its default auto-approval's
        // text for what its plan grants (notes follow it).
        for vendor in Vendor::ALL {
            if let Some(preset) = default_presets(vendor)
                .into_iter()
                .find(|p| p.posture == Posture::Auto)
            {
                let (plan, _) = compile_preset(
                    vendor,
                    preset.posture,
                    preset.sandbox,
                    preset.rules,
                    preset.auto_approval,
                )
                .unwrap();
                let description = preset.description.unwrap();
                assert!(
                    description.starts_with(&auto_description(
                        vendor.default_auto_approval(),
                        grants_of(&plan)
                    )),
                    "{vendor:?}: {description}"
                );
            }
        }
    }

    /// "Work in the project" allows workspace writes and the web: every vendor that offers it
    /// either compiles each allow exactly and claims it, or does not grant it and makes no such
    /// claim. A web allow not granted has a note; a workspace-write allow not granted is said by
    /// the base text, with no repeated note. Derived from each vendor's plan, not a vendor list.
    #[test]
    fn the_workspace_preset_claims_only_what_the_plan_grants() {
        let web_claim = "uses the web";
        let web_note = ungranted_allow_note(Capability::NetworkWeb);
        let write_claim = "Edits the project";
        let write_note = ungranted_allow_note(Capability::FsWriteWorkspace);
        // Either network sentence: the open one, or Codex's server-side one on a hosted seat.
        let network_claims = [
            OPEN_NETWORK_SENTENCE.trim_start(),
            SERVER_NETWORK_SENTENCE.trim_start(),
        ];
        let network_claim = |description: &str| {
            network_claims
                .iter()
                .any(|claim| description.contains(claim))
        };
        let (mut web, mut writes, mut network) = ((0, 0), (0, 0), (0, 0));
        for vendor in Vendor::ALL {
            let Some(preset) = default_presets(vendor)
                .into_iter()
                .find(|p| p.id == "workspace")
            else {
                continue;
            };
            assert_eq!(preset.rules, Some(RulePreset::WorkspaceWeb), "{vendor:?}");
            let (plan, _) = compile_preset(
                vendor,
                preset.posture,
                preset.sandbox,
                preset.rules,
                preset.auto_approval,
            )
            .unwrap();
            let description = preset.description.unwrap();
            let ungranted = ungranted_allows(&plan);
            // A web grant that opens the sandbox network says that commands can reach any
            // host; one scoped to web tools (or no web grant) does not.
            if grants_exactly(&plan, Capability::NetworkWeb) {
                if opens_sandbox_network(&plan) {
                    network.0 += 1;
                    assert!(network_claim(&description), "{vendor:?}: {description}");
                } else {
                    network.1 += 1;
                    assert!(!network_claim(&description), "{vendor:?}: {description}");
                }
            } else {
                assert!(!network_claim(&description), "{vendor:?}: {description}");
            }
            if grants_exactly(&plan, Capability::NetworkWeb) {
                web.0 += 1;
                assert!(description.contains(web_claim), "{vendor:?}: {description}");
                assert!(!description.contains(web_note), "{vendor:?}: {description}");
                assert!(!ungranted.contains(&Capability::NetworkWeb), "{vendor:?}");
            } else {
                web.1 += 1;
                assert!(
                    !description.contains(web_claim),
                    "{vendor:?}: {description}"
                );
                if vendor == Vendor::Antigravity {
                    assert!(description.contains("Native settings govern permissions"));
                } else {
                    assert!(description.contains(web_note), "{vendor:?}: {description}");
                }
            }
            assert!(
                !description.contains(write_note),
                "{vendor:?}: {description}"
            );
            if grants_exactly(&plan, Capability::FsWriteWorkspace) {
                writes.0 += 1;
                assert!(
                    description.starts_with(write_claim),
                    "{vendor:?}: {description}"
                );
                assert!(
                    !ungranted.contains(&Capability::FsWriteWorkspace),
                    "{vendor:?}"
                );
            } else {
                writes.1 += 1;
                assert!(
                    !description.contains(write_claim),
                    "{vendor:?}: {description}"
                );
                if vendor == Vendor::Antigravity {
                    assert!(description.starts_with("Requests Auto at startup"));
                    assert!(description.contains("when the account and sandbox support it"));
                    assert!(description.contains("reads and some writes outside the project"));
                } else {
                    assert!(
                        description.starts_with("Works in the project"),
                        "{vendor:?}: {description}"
                    );
                    assert!(
                        description.contains("The vendor's own settings decide which changes"),
                        "{vendor:?}: {description}"
                    );
                }
            }
        }
        // Codex and Muse open the sandbox network. Claude and Grok scope it to web tools.
        // Muse and Antigravity leave the workspace writes to native configuration.
        assert_eq!(web, (4, 1));
        assert_eq!(writes, (3, 2));
        assert_eq!(network, (2, 2));
    }

    /// "Really ask" (owner decision, 2026-11-29): the `ask` preset carries no rule set, and its
    /// plan on every vendor that offers it grants no workspace-write allow (nor any other
    /// allow), so edits, commands and the web all ask first. When the plan does not pin the ask
    /// posture exactly, the description says the vendor's settings may let actions through.
    #[test]
    fn the_ask_preset_grants_no_workspace_write_allow() {
        let mut offered = Vec::new();
        for vendor in Vendor::ALL {
            let Some(preset) = default_presets(vendor).into_iter().find(|p| p.id == "ask") else {
                continue;
            };
            offered.push(vendor);
            assert_eq!(preset.rules, None, "{vendor:?}");
            assert_eq!(preset.posture, Posture::Ask, "{vendor:?}");
            assert_eq!(preset.sandbox, SandboxChoice::VendorDefault, "{vendor:?}");
            assert_eq!(
                preset.unenforced_defaults,
                UnenforcedDefaults::Refuse,
                "{vendor:?}"
            );
            let (plan, _) = compile_preset(
                vendor,
                preset.posture,
                preset.sandbox,
                preset.rules,
                preset.auto_approval,
            )
            .unwrap();
            assert!(
                !plan
                    .receipts
                    .iter()
                    .any(|line| line.effect == Some(Effect::Allow)),
                "{vendor:?}: {:?}",
                plan.receipts
            );
            assert!(
                !grants_exactly(&plan, Capability::FsWriteWorkspace),
                "{vendor:?}"
            );
            let description = preset.description.unwrap();
            assert!(
                description.starts_with("Asks before each change or command."),
                "{vendor:?}: {description}"
            );
            assert_eq!(
                description.contains(ASK_NOT_EXACT_NOTE),
                !axis_exact(&plan, ReceiptSubject::Posture),
                "{vendor:?}: {description}"
            );
        }
        assert_eq!(offered, [Vendor::Claude, Vendor::Muse, Vendor::Grok]);
    }

    /// Every vendor's presets validate in a catalog with its permission modes (each preset's
    /// posture is listed, ids are unique, at most one is the default, and a bypass or
    /// sandbox-off preset asks for confirmation and is not the default), and each preset's
    /// posture, sandbox and rule set compile with the full permission compiler: the rule set's
    /// rules under the preset's posture and sandbox, with the vendor's default auto-approval and
    /// the preset's unenforced-defaults choice.
    #[test]
    fn offered_presets_validate_for_every_vendor() {
        use fl_core::vendor_adapter::VendorCatalog;
        for vendor in Vendor::ALL {
            let catalog = VendorCatalog {
                models: Vec::new(),
                models_source: Provenance::built_in(),
                permission_modes: permission_modes_for(vendor),
                permission_presets: offered_presets(vendor),
                permission_source: Provenance::built_in(),
            };
            catalog
                .validate()
                .unwrap_or_else(|e| panic!("{vendor:?}: {e}"));
            // Both launch forms: the catalog's (hosted for Codex) and a local process.
            for facts in [catalog_facts(vendor), VendorFacts::new(Transport::Pty)] {
                for preset in &catalog.permission_presets {
                    let auto_approval = preset
                        .auto_approval
                        .unwrap_or_else(|| vendor.default_auto_approval());
                    let compiled = match preset.rules {
                        Some(rules) => {
                            let mut policy = rules.policy().with_auto_approval(auto_approval);
                            policy.posture = preset.posture;
                            policy.sandbox = preset.sandbox;
                            policy.unenforced_defaults = preset.unenforced_defaults;
                            compile(vendor, &facts, &policy)
                        }
                        None => compile_axes(
                            vendor,
                            &facts,
                            preset.posture,
                            preset.sandbox,
                            auto_approval,
                        ),
                    };
                    assert!(compiled.is_ok(), "{vendor:?} {}: {compiled:?}", preset.id);
                }
            }
        }
    }

    /// Every preset the catalog offers launches with per-session arguments only
    /// (`compile_launch` of `LaunchPermission::from_preset`): the launch compiles the same
    /// rules and receipts the catalog compiled ([`compile_preset`]), and no native file is left
    /// for anyone to write.
    #[test]
    fn offered_presets_launch_with_per_session_arguments() {
        use fl_core::permissions::{LaunchPermission, compile_launch};
        for vendor in Vendor::ALL {
            let facts = catalog_facts(vendor);
            for preset in offered_presets(vendor) {
                let (catalog, _) = compile_preset(
                    vendor,
                    preset.posture,
                    preset.sandbox,
                    preset.rules,
                    preset.auto_approval,
                )
                .unwrap_or_else(|e| panic!("{vendor:?} {}: {e}", preset.id));
                let permission =
                    LaunchPermission::from_preset(&preset, Some(vendor.default_auto_approval()));
                let launch = compile_launch(vendor, &facts, &permission)
                    .unwrap_or_else(|e| panic!("{vendor:?} {}: {e}", preset.id));
                assert!(
                    launch.plan.config_files.is_empty(),
                    "{vendor:?} {}",
                    preset.id
                );
                assert_eq!(
                    launch.plan.receipts, catalog.receipts,
                    "{vendor:?} {}",
                    preset.id
                );
                assert_eq!(launch.plan.unenforced, catalog.unenforced);
                // The axes arguments come first and are kept; only converted files are added.
                assert!(
                    launch.args().starts_with(&catalog.launch_args),
                    "{vendor:?} {}: {:?}",
                    preset.id,
                    launch.args()
                );
                assert_eq!(
                    launch.args().len() > catalog.launch_args.len(),
                    !catalog.config_files.is_empty(),
                    "{vendor:?} {}",
                    preset.id
                );
            }
        }
    }

    /// A preset whose rule set the compiler refuses is left out, not offered without its rules:
    /// every owner preset that `default_presets` drops fails [`compile_preset`] or falls to the
    /// advanced-only rule, and every one it keeps carries the spec's rule set and the
    /// unenforced-defaults choice that [`compile_preset`] needed.
    #[test]
    fn default_presets_hide_a_preset_that_does_not_compile() {
        for vendor in Vendor::ALL {
            let offered = default_presets(vendor);
            let modes = permission_modes_for(vendor);
            let compiling: Vec<_> = PRESETS
                .iter()
                .filter(|spec| modes.iter().any(|m| m.posture == spec.posture))
                .filter(|spec| {
                    compile_preset(vendor, spec.posture, spec.sandbox, spec.rules, None).is_ok()
                })
                .collect();
            let advanced_only = compiling.iter().all(|spec| spec.requires_confirmation);
            for spec in &PRESETS {
                let kept = offered.iter().find(|p| p.id == spec.id);
                let compiles = compiling.iter().any(|c| c.id == spec.id);
                assert_eq!(
                    kept.is_some(),
                    compiles && !advanced_only,
                    "{vendor:?} {}",
                    spec.id
                );
                if let Some(kept) = kept {
                    assert_eq!(kept.rules, spec.rules, "{vendor:?} {}", spec.id);
                    assert_eq!(kept.sandbox, spec.sandbox, "{vendor:?} {}", spec.id);
                    let (_, needed) =
                        compile_preset(vendor, spec.posture, spec.sandbox, spec.rules, None)
                            .unwrap();
                    assert_eq!(kept.unenforced_defaults, needed, "{vendor:?} {}", spec.id);
                }
            }
        }
    }

    /// Refuse first, acknowledge only when refused: a preset that compiles under
    /// `UnenforcedDefaults::Refuse` never carries an acknowledgement, and an acknowledged
    /// preset's only unenforced denies are canonical defaults, named in its description.
    #[test]
    fn compile_preset_acknowledges_only_when_refuse_is_refused() {
        for vendor in Vendor::ALL {
            let facts = catalog_facts(vendor);
            for spec in &PRESETS {
                let Ok((plan, choice)) =
                    compile_preset(vendor, spec.posture, spec.sandbox, spec.rules, None)
                else {
                    continue;
                };
                let compiles_under_refuse = match spec.rules {
                    Some(rules) => {
                        let mut policy = rules
                            .policy()
                            .with_auto_approval(vendor.default_auto_approval());
                        policy.posture = spec.posture;
                        policy.sandbox = spec.sandbox;
                        compile(vendor, &facts, &policy).is_ok()
                    }
                    None => true,
                };
                assert_eq!(
                    choice == UnenforcedDefaults::Acknowledge,
                    !compiles_under_refuse,
                    "{vendor:?} {}",
                    spec.id
                );
                if choice == UnenforcedDefaults::Acknowledge {
                    let policy = spec.rules.unwrap().policy();
                    let denies: Vec<_> = acknowledged_denies(&plan).collect();
                    assert!(!denies.is_empty(), "{vendor:?} {}", spec.id);
                    for capability in denies {
                        assert!(policy.rules_for(capability).next().is_none());
                    }
                }
            }
        }
        // The cases the owner named: Claude needs no acknowledgement for `workspace`; Codex,
        // Muse and Antigravity accept the protected-path gap (`workspace` allows the web, so
        // Antigravity's missing web deny does not matter there); Antigravity's missing native
        // denies (the web deny of the `Workspace` rule set, the write deny of `ReadOnly`) and
        // Muse's `plan` posture stay refused even with the acknowledgement.
        let compiled = |vendor, posture, rules| {
            compile_preset(
                vendor,
                posture,
                SandboxChoice::VendorDefault,
                Some(rules),
                None,
            )
            .map(|(plan, choice)| (acknowledged_denies(&plan).collect::<Vec<_>>(), choice))
        };
        let workspace = |vendor| compiled(vendor, Posture::Auto, RulePreset::WorkspaceWeb);
        assert_eq!(
            workspace(Vendor::Claude).unwrap(),
            (vec![], UnenforcedDefaults::Refuse)
        );
        for vendor in [Vendor::Codex, Vendor::Muse, Vendor::Antigravity] {
            assert_eq!(
                workspace(vendor).unwrap(),
                (
                    vec![Capability::FsWriteProtected],
                    UnenforcedDefaults::Acknowledge
                ),
                "{vendor:?}"
            );
        }
        assert!(compiled(Vendor::Antigravity, Posture::Auto, RulePreset::Workspace).is_err());
        assert!(compiled(Vendor::Antigravity, Posture::Plan, RulePreset::ReadOnly).is_err());
        assert!(
            compile_preset(
                Vendor::Muse,
                Posture::Plan,
                SandboxChoice::VendorDefault,
                Some(RulePreset::ReadOnly),
                None,
            )
            .is_err()
        );
        assert_eq!(
            unenforced_note(Capability::FsWriteProtected),
            "Cannot block writes to protected paths like .git."
        );
    }

    /// The guard behind "accept the gap": an unenforced deny on a capability the rule set names
    /// hides the preset; unenforced canonical defaults alone (and ask items) are accepted. No
    /// real vendor emits a named unenforced deny today, so the plan is edited here.
    #[test]
    fn only_canonical_default_denies_are_acknowledged() {
        let (plan, choice) = compile_preset(
            Vendor::Codex,
            Posture::Auto,
            SandboxChoice::VendorDefault,
            Some(RulePreset::Workspace),
            None,
        )
        .unwrap();
        assert_eq!(choice, UnenforcedDefaults::Acknowledge);
        let policy = RulePreset::Workspace.policy();
        // `fs_write_protected` is not named by the `workspace` rules: a canonical default.
        assert!(
            policy
                .rules_for(Capability::FsWriteProtected)
                .next()
                .is_none()
        );
        assert!(acknowledges_only_canonical_defaults(&plan, &policy));
        let with = |capability, kind| {
            let mut plan = plan.clone();
            plan.unenforced.push(fl_core::permissions::UnenforcedItem {
                capability,
                vendor: Vendor::Codex,
                kind,
            });
            plan
        };
        // `network_web` is named (denied) by the `workspace` rules: never acknowledged.
        assert!(policy.rules_for(Capability::NetworkWeb).next().is_some());
        assert!(!acknowledges_only_canonical_defaults(
            &with(Capability::NetworkWeb, Effect::Deny),
            &policy
        ));
        // An ungated ask on a named capability is not an acknowledged deny.
        assert!(acknowledges_only_canonical_defaults(
            &with(Capability::NetworkWeb, Effect::Ask),
            &policy
        ));
        // No unenforced deny at all: accepted.
        let mut clean = plan.clone();
        clean.unenforced.clear();
        assert!(acknowledges_only_canonical_defaults(&clean, &policy));
    }

    /// A Codex plan acknowledged for the `workspace` rule set, with an extra unenforced deny on
    /// `network_web`, which the `workspace` rules name. No real vendor emits such a plan today.
    fn plan_with_a_named_unenforced_deny() -> (CompiledPlan, PermissionPolicy, CompiledPlan) {
        let (plan, choice) = compile_preset(
            Vendor::Codex,
            Posture::Auto,
            SandboxChoice::VendorDefault,
            Some(RulePreset::Workspace),
            None,
        )
        .unwrap();
        assert_eq!(choice, UnenforcedDefaults::Acknowledge);
        let mut named = plan.clone();
        named.unenforced.push(fl_core::permissions::UnenforcedItem {
            capability: Capability::NetworkWeb,
            vendor: Vendor::Codex,
            kind: Effect::Deny,
        });
        (plan, RulePreset::Workspace.policy(), named)
    }

    /// The whole decision of `compile_preset`: a plan under `refuse` is kept with no
    /// acknowledgement and the acknowledge compile does not run; an acknowledged plan with only
    /// canonical-default denies is kept; one with a named deny, or a refused acknowledge compile,
    /// leaves the first refusal standing.
    #[test]
    fn settle_preset_compile_keeps_the_refusal_for_a_named_deny() {
        let (canonical, policy, named) = plan_with_a_named_unenforced_deny();
        let refusal = CompileRefusal::InvalidFacts("first refusal".into());
        assert_eq!(
            settle_preset_compile(Ok(canonical.clone()), &policy, |_| panic!("not called")),
            Ok((canonical.clone(), UnenforcedDefaults::Refuse))
        );
        assert_eq!(
            settle_preset_compile(Err(refusal.clone()), &policy, |_| Ok(canonical.clone())),
            Ok((canonical.clone(), UnenforcedDefaults::Acknowledge))
        );
        assert_eq!(
            settle_preset_compile(Err(refusal.clone()), &policy, |_| Ok(named.clone())),
            Err(refusal.clone())
        );
        assert_eq!(
            settle_preset_compile(Err(refusal.clone()), &policy, |_| Err(
                CompileRefusal::InvalidFacts("second refusal".into())
            )),
            Err(refusal.clone())
        );
        // Through the preset builder: the preset whose acknowledged plan has a named deny is
        // hidden; the one with only canonical-default denies is offered with the acknowledgement.
        let modes = [mode(Posture::Auto, true), mode(Posture::Ask, false)];
        let presets = presets_from(&modes, AutoApproval::Native, |posture, sandbox, _| {
            let plan = if posture == Posture::Auto {
                named.clone()
            } else {
                canonical.clone()
            };
            fit_from(
                settle_preset_compile(Err(refusal.clone()), &policy, |_| Ok(plan)),
                posture,
                sandbox,
            )
        });
        assert_eq!(ids_and_defaults(&presets), [("ask", false)]);
        assert_eq!(
            presets[0].unenforced_defaults,
            UnenforcedDefaults::Acknowledge
        );
    }

    /// Every ask the vendor does not gate adds a fixed note, with or without the
    /// acknowledgement, after the acknowledged-deny notes. The catalog compiles Codex as a
    /// hosted launch, so its external-write default is ungated and gets the hosted sentence
    /// ([`HOSTED_CODEX_ROOTS_SENTENCE`], #697), not the generic one.
    #[test]
    fn ungated_asks_add_a_note_whatever_the_acknowledgement() {
        let (canonical, _, _) = plan_with_a_named_unenforced_deny();
        let notes = |choice| match fit_from(
            Ok((canonical.clone(), choice)),
            Posture::Auto,
            SandboxChoice::VendorDefault,
        ) {
            PresetFit::Offered { notes, .. } => notes,
            PresetFit::Refused => panic!("refused"),
        };
        assert_eq!(
            notes(UnenforcedDefaults::Acknowledge),
            [
                "Cannot block writes to protected paths like .git.",
                HOSTED_CODEX_ROOTS_SENTENCE,
                "Does not ask before MCP tool calls."
            ]
        );
        assert_eq!(
            notes(UnenforcedDefaults::Refuse),
            [
                HOSTED_CODEX_ROOTS_SENTENCE,
                "Does not ask before MCP tool calls."
            ]
        );
        // A local Codex plan enforces the external-write default: no sentence for it.
        let mut local = canonical.clone();
        local
            .unenforced
            .retain(|item| item.capability != Capability::FsWriteExternal);
        for line in &mut local.receipts {
            if line.note == CODEX_HOSTED_WRITABLE_ROOTS_NOTE {
                line.class = ReceiptClass::Exact;
            }
        }
        assert_eq!(
            ungated_ask_notes(&local).collect::<Vec<_>>(),
            ["Does not ask before MCP tool calls."]
        );
        // The hosted sentence needs the hosted receipt line: an ungated external-write ask
        // without it keeps the generic sentence.
        let mut generic = canonical.clone();
        generic
            .receipts
            .retain(|line| line.note != CODEX_HOSTED_WRITABLE_ROOTS_NOTE);
        assert_eq!(
            ungated_ask_notes(&generic).collect::<Vec<_>>(),
            [
                ungated_ask_note(Capability::FsWriteExternal),
                "Does not ask before MCP tool calls."
            ]
        );
        assert_eq!(
            fit_from(
                Err(CompileRefusal::InvalidFacts(String::new())),
                Posture::Bypass,
                SandboxChoice::Off
            ),
            PresetFit::Refused
        );
    }

    /// Every rule allow the plan does not grant adds its note: a stricter downgrade (the vendor
    /// withdrew or dropped it) and an unsupported line (the vendor has no native form) alike. An
    /// allow with such a line is not granted exactly. No current vendor emits an unsupported
    /// rule-allow line for these rule sets, so the plan is edited here.
    #[test]
    fn an_unsupported_or_downgraded_allow_adds_the_not_granted_note() {
        let (plan, _) = compile_preset(
            Vendor::Claude,
            Posture::Auto,
            SandboxChoice::VendorDefault,
            Some(RulePreset::WorkspaceWeb),
            None,
        )
        .unwrap();
        assert!(grants_exactly(&plan, Capability::NetworkWeb));
        assert!(ungranted_allows(&plan).is_empty());
        let with = |capability, class| {
            let mut plan = plan.clone();
            plan.receipts.push(fl_core::permissions::ReceiptLine {
                subject: ReceiptSubject::Capability(capability),
                origin: Origin::Rule,
                effect: Some(Effect::Allow),
                requested: String::new(),
                native: Vec::new(),
                class,
                evidence: fl_core::permissions::EvidenceClass::Documented,
                note: String::new(),
            });
            plan
        };
        let notes = |plan: CompiledPlan| match fit_from(
            Ok((plan, UnenforcedDefaults::Refuse)),
            Posture::Auto,
            SandboxChoice::VendorDefault,
        ) {
            PresetFit::Offered { notes, grants, .. } => (notes, grants),
            PresetFit::Refused => panic!("refused"),
        };
        for class in [ReceiptClass::Unsupported, ReceiptClass::StricterDowngrade] {
            let edited = with(Capability::NetworkWeb, class);
            assert_eq!(
                ungranted_allows(&edited),
                [Capability::NetworkWeb],
                "{class:?}"
            );
            assert_eq!(
                notes(edited),
                (
                    vec![ungranted_allow_note(Capability::NetworkWeb)],
                    Grants {
                        vendor_managed_auto: false,
                        writes: true,
                        web: false,
                        open_network: false,
                        server_network: false,
                    }
                ),
                "{class:?}"
            );
        }
        // A tool-scoped allow is granted (within its tools), so it adds no note.
        assert!(
            ungranted_allows(&with(
                Capability::NetworkWeb,
                ReceiptClass::ToolScopedEmulation
            ))
            .is_empty()
        );
    }

    #[test]
    fn open_network_disclosures_match_exact_receipts_across_vendors() {
        let (mut plan, _) = compile_preset(
            Vendor::Codex,
            Posture::Auto,
            SandboxChoice::VendorDefault,
            Some(RulePreset::WorkspaceWeb),
            None,
        )
        .unwrap();
        plan.receipts
            .retain(|line| line.native.iter().any(|form| form == "network_access=true"));
        assert_eq!(plan.receipts.len(), 1);
        for (form, opens, server) in [
            ("network_access=true", true, true),
            ("--sandbox-network enabled", true, false),
            ("network_access=true ", false, false),
            ("network_access=True", false, false),
            ("--sandbox-network  enabled", false, false),
            ("--sandbox-network proxy-only", false, false),
        ] {
            plan.receipts[0].native = vec![form.to_owned()];
            let grants = grants_of(&plan);
            assert_eq!(
                (grants.open_network, grants.server_network),
                (opens, server),
                "{form:?}"
            );
        }
    }

    /// A web allow that is only partly granted (one receipt line downgraded) but whose exact
    /// sandbox-network line opens the network: the description makes no web claim, has the
    /// not-granted note, and still says that commands can reach any host. No vendor emits such
    /// a plan today, so Codex's plan is edited here.
    #[test]
    fn a_partly_granted_web_allow_with_an_open_network_still_discloses_it() {
        let (mut plan, choice) = compile_preset(
            Vendor::Codex,
            Posture::Auto,
            SandboxChoice::VendorDefault,
            Some(RulePreset::WorkspaceWeb),
            None,
        )
        .unwrap();
        assert!(grants_exactly(&plan, Capability::NetworkWeb));
        assert!(opens_sandbox_network(&plan));
        // Downgrade the web allow's search-tool line; its sandbox network line stays exact.
        let search = plan
            .receipts
            .iter_mut()
            .find(|line| {
                line.subject == ReceiptSubject::Capability(Capability::NetworkWeb)
                    && line.effect == Some(Effect::Allow)
                    && line.native.iter().any(|form| form == "--search")
            })
            .unwrap();
        search.class = ReceiptClass::StricterDowngrade;
        assert!(!grants_exactly(&plan, Capability::NetworkWeb));
        assert!(opens_sandbox_network(&plan));
        let modes = [mode(Posture::Auto, true)];
        let fit = |posture, sandbox, _: Option<RulePreset>| {
            fit_from(Ok((plan.clone(), choice)), posture, sandbox)
        };
        let description = presets_from(&modes, AutoApproval::VendorReviewer, fit)[0]
            .description
            .clone()
            .unwrap();
        assert!(!description.contains("uses the web"), "{description}");
        assert!(
            description.contains(SERVER_NETWORK_SENTENCE.trim_start()),
            "{description}"
        );
        assert!(
            description.contains(ungranted_allow_note(Capability::NetworkWeb)),
            "{description}"
        );
    }

    /// No dead preset text: a preset has a fixed description exactly when its text does not
    /// come from the compiled plan (the `auto` preset), and every fixed text reaches the preset.
    #[test]
    fn a_fixed_description_is_used_and_only_the_auto_preset_has_none() {
        let all = [
            mode(Posture::Ask, false),
            mode(Posture::Auto, true),
            mode(Posture::Plan, false),
            mode(Posture::Bypass, false),
        ];
        let no_note = |_: Posture, _: SandboxChoice, _: Option<RulePreset>| offered(None);
        let presets = presets_from(&all, AutoApproval::Native, no_note);
        for spec in &PRESETS {
            assert_eq!(
                spec.description.is_none(),
                spec.posture == Posture::Auto,
                "{}",
                spec.id
            );
            let preset = presets.iter().find(|p| p.id == spec.id).unwrap();
            let want = spec
                .description
                .map(str::to_owned)
                .unwrap_or_else(|| auto_description(AutoApproval::Native, GRANTED));
            assert_eq!(
                preset.description.as_deref(),
                Some(want.as_str()),
                "{}",
                spec.id
            );
        }
    }

    /// A tailored preset is listed by its posture between the owner's presets (after an owner
    /// preset with the same posture), is never the default and has no rule set: Antigravity
    /// lists Plan first, Accept edits, Work in the project (default), Full access; Codex lists
    /// Read only, Use Codex approval settings, Work in the project (default), the two native
    /// reviewer choices, and Full access.
    #[test]
    fn tailored_presets_are_listed_by_posture_and_never_the_default() {
        assert_eq!(
            ids_and_defaults(&offered_presets(Vendor::Antigravity)),
            [
                ("antigravity-plan-first", false),
                ("antigravity-accept-edits", false),
                ("workspace", true),
                ("full-access", false)
            ]
        );
        assert_eq!(
            ids_and_defaults(&offered_presets(Vendor::Codex)),
            [
                ("read-only", false),
                ("codex-accept-edits", false),
                ("workspace", true),
                ("codex-ask-for-approval", false),
                ("codex-approve-for-me", false),
                ("full-access", false)
            ]
        );
        // Every other vendor adds none: its list is the owner's presets, unchanged.
        for vendor in Vendor::ALL {
            if tailored_of(vendor).is_empty() {
                assert_eq!(
                    offered_presets(vendor),
                    default_presets(vendor),
                    "{vendor:?}"
                );
            }
        }
        for vendor in [Vendor::Antigravity, Vendor::Codex] {
            for spec in tailored_of(vendor) {
                assert!(!SHARED_PRESET_IDS.contains(&spec.id), "{}", spec.id);
                let preset = offered_presets(vendor)
                    .into_iter()
                    .find(|p| p.id == spec.id)
                    .unwrap_or_else(|| panic!("{vendor:?} {} is not offered", spec.id));
                assert_eq!(preset.rules, None);
                assert_eq!(preset.auto_approval, spec.auto_approval);
                assert!(!preset.is_default);
                // The fixed text and notes are the whole description: the axes plan adds no note.
                assert!(!spec.notes.is_empty(), "{}", spec.id);
                assert_eq!(
                    preset.description,
                    Some(with_notes(
                        spec.description,
                        spec.notes.iter().map(tailored_note_text).collect(),
                    )),
                    "{}",
                    spec.id,
                );
            }
        }
        // Stable within one posture: an owner preset stays before a tailored one, which
        // `presets_for` appends after the owner's presets.
        let modes = [mode(Posture::Plan, false), mode(Posture::Auto, true)];
        let tailored = |id: &str, posture| PermissionPreset {
            id: id.to_owned(),
            label: id.to_owned(),
            description: None,
            posture,
            sandbox: SandboxChoice::VendorDefault,
            auto_approval: None,
            rules: None,
            unenforced_defaults: UnenforcedDefaults::Refuse,
            requires_confirmation: false,
            is_default: false,
        };
        let mut presets = shared_presets(&modes, AutoApproval::Native, |_, _, _| offered(None));
        presets.push(tailored("x-auto", Posture::Auto));
        presets.push(tailored("x-plan", Posture::Plan));
        assert_eq!(
            ids_and_defaults(&finish_presets(presets, &modes)),
            [
                ("read-only", false),
                ("x-plan", false),
                ("workspace", true),
                ("x-auto", false)
            ]
        );
        // The fallback default never picks a tailored preset, even one with the vendor's default
        // posture: with "Work in the project" left out, only an owner preset can be the default.
        let fallback_only_tailored = vec![tailored("x-auto", Posture::Auto)];
        assert_eq!(
            ids_and_defaults(&finish_presets(fallback_only_tailored, &modes)),
            [("x-auto", false)]
        );
        let plan_default = [mode(Posture::Plan, true), mode(Posture::Auto, false)];
        let read_only =
            shared_presets(&plan_default, AutoApproval::Native, |_, _, _| offered(None))
                .into_iter()
                .filter(|preset| preset.id == "read-only")
                .map(|preset| PermissionPreset {
                    is_default: false,
                    ..preset
                });
        let tailored_first = std::iter::once(tailored("x-plan", Posture::Plan))
            .chain(read_only)
            .collect();
        assert_eq!(
            ids_and_defaults(&finish_presets(tailored_first, &plan_default)),
            [("x-plan", false), ("read-only", true)]
        );
    }

    /// Every tailored preset of every adapter describes at least one receipt line, so its
    /// receipt check is never vacuous ([`tailored_preset`] refuses an empty `describes`).
    #[test]
    fn every_tailored_preset_describes_a_receipt_line() {
        for vendor in Vendor::ALL {
            for spec in tailored_of(vendor) {
                assert!(!spec.describes.is_empty(), "{vendor:?} {}", spec.id);
            }
        }
        assert_eq!(
            Vendor::ALL
                .iter()
                .map(|&v| tailored_of(v).len())
                .sum::<usize>(),
            5
        );
    }

    /// A tailored preset is offered only when its id is not a shared one, its posture is listed,
    /// its axes compile and the plan has an exact receipt line for each native form its text
    /// describes; otherwise it is left out, so its fixed text never describes a launch that
    /// emits something else.
    #[test]
    fn a_tailored_preset_is_offered_only_when_the_plan_has_what_it_describes() {
        let spec = TailoredPermissionPreset {
            id: "antigravity-plan-first",
            label: "Plan first",
            description: "Starts in plan mode.",
            notes: &[],
            posture: Posture::Plan,
            sandbox: SandboxChoice::VendorDefault,
            auto_approval: None,
            describes: &[(PermissionAxis::Posture, &["--mode", "plan"])],
        };
        let modes = permission_modes_for(Vendor::Antigravity);
        assert!(tailored_preset(Vendor::Antigravity, &modes, &spec).is_some());
        // A shared id keeps its meaning: never reused by a tailored preset.
        let shared = TailoredPermissionPreset {
            id: "read-only",
            ..spec
        };
        assert!(tailored_preset(Vendor::Antigravity, &modes, &shared).is_none());
        // The text describes a native form the plan does not emit.
        let other_mode = TailoredPermissionPreset {
            describes: &[(PermissionAxis::Posture, &["--mode", "auto"])],
            ..spec
        };
        assert!(tailored_preset(Vendor::Antigravity, &modes, &other_mode).is_none());
        // The text describes a line the plan has but not exactly: Antigravity's sandbox-off line
        // is unsupported (no flag), so an empty native form under sandbox off is not exact.
        let inexact = TailoredPermissionPreset {
            posture: Posture::Bypass,
            sandbox: SandboxChoice::Off,
            describes: &[(PermissionAxis::Sandbox, &[])],
            ..spec
        };
        assert!(tailored_preset(Vendor::Antigravity, &modes, &inexact).is_none());
        // An empty `describes` would pass the receipt check vacuously: refused.
        let describes_nothing = TailoredPermissionPreset {
            describes: &[],
            ..spec
        };
        assert!(tailored_preset(Vendor::Antigravity, &modes, &describes_nothing).is_none());
        // A posture the vendor does not list: Codex has no `ask`.
        let ask = TailoredPermissionPreset {
            id: "codex-ask",
            posture: Posture::Ask,
            describes: &[(PermissionAxis::Posture, &["-a", "untrusted"])],
            ..spec
        };
        assert!(
            tailored_preset(Vendor::Codex, &permission_modes_for(Vendor::Codex), &ask).is_none()
        );
        // The Codex preset needs both of the lines its text describes.
        let codex = tailored_of(Vendor::Codex)[0];
        let codex_modes = permission_modes_for(Vendor::Codex);
        assert!(tailored_preset(Vendor::Codex, &codex_modes, &codex).is_some());
        let read_only_sandbox = TailoredPermissionPreset {
            describes: &[
                (PermissionAxis::Posture, &["-a", "on-request"]),
                (PermissionAxis::Sandbox, &["-s", "read-only"]),
            ],
            ..codex
        };
        assert!(tailored_preset(Vendor::Codex, &codex_modes, &read_only_sandbox).is_none());
    }

    /// Advanced only: when full access would be the only preset, none is offered.
    #[test]
    fn presets_are_left_out_when_only_full_access_survives() {
        let all = [
            mode(Posture::Ask, false),
            mode(Posture::Auto, true),
            mode(Posture::Plan, false),
            mode(Posture::Bypass, false),
        ];
        let only_off = |_: Posture, sandbox: SandboxChoice, _: Option<RulePreset>| match sandbox {
            SandboxChoice::Off => offered(None),
            SandboxChoice::VendorDefault => PresetFit::Refused,
        };
        assert!(presets_from(&all, AutoApproval::Native, only_off).is_empty());
        // Only the bypass posture is listed: the same.
        let bypass_only = [mode(Posture::Bypass, true)];
        let keep_all = |_: Posture, _: SandboxChoice, _: Option<RulePreset>| offered(None);
        assert!(presets_from(&bypass_only, AutoApproval::Native, keep_all).is_empty());
        // One preset without a confirm step keeps full access beside it.
        let plan_and_bypass = [mode(Posture::Plan, false), mode(Posture::Bypass, true)];
        assert_eq!(
            ids_and_defaults(&presets_from(
                &plan_and_bypass,
                AutoApproval::Native,
                keep_all
            )),
            [("read-only", false), ("full-access", false)]
        );
        // Antigravity keeps `workspace` (it allows the web) beside full access, so it offers both.
        assert_eq!(
            ids_and_defaults(&default_presets(Vendor::Antigravity)),
            [("workspace", true), ("full-access", false)]
        );
    }

    /// An acknowledged preset carries the choice and its description names the gap after the
    /// base text.
    #[test]
    fn an_acknowledged_preset_names_the_gap() {
        let modes = [mode(Posture::Auto, true)];
        let presets = presets_from(&modes, AutoApproval::VendorReviewer, |_, _, _| {
            PresetFit::Offered {
                notes: vec![unenforced_note(Capability::FsWriteProtected)],
                unenforced_defaults: UnenforcedDefaults::Acknowledge,
                grants: GRANTED,
            }
        });
        assert_eq!(presets.len(), 1);
        assert_eq!(
            presets[0].unenforced_defaults,
            UnenforcedDefaults::Acknowledge
        );
        assert_eq!(
            presets[0].description.as_deref(),
            Some(
                "Edits the project and uses the web; an automatic reviewer approves \
                 each action. Cannot block writes to protected paths like .git."
            )
        );
    }

    fn no_env(_: &str) -> Option<OsString> {
        None
    }

    #[test]
    fn read_cache_file_stays_under_home_and_reports_missing_files_as_none() {
        let home = tempfile::tempdir().unwrap();
        let far = Instant::now() + Duration::from_secs(60);
        let cx = CatalogContext::new(Some(home.path()), &no_env, far);
        assert!(
            read_cache_file(&cx, "x", ".x/cache.json")
                .unwrap()
                .is_none()
        );
        for escaping in ["../cache.json", "/etc/passwd", ".x/../../cache.json"] {
            assert!(matches!(
                read_cache_file(&cx, "x", escaping),
                Err(VendorAdapterError::InvalidConfig { .. })
            ));
        }
        let no_home = CatalogContext::new(None, &no_env, far);
        assert!(
            read_cache_file(&no_home, "x", ".x/cache.json")
                .unwrap()
                .is_none()
        );

        std::fs::create_dir_all(home.path().join(".x/cache.json")).unwrap();
        assert!(matches!(
            read_cache_file(&cx, "x", ".x/cache.json"),
            Err(VendorAdapterError::InvalidConfig { .. })
        ));
    }

    /// A parent that is a regular file (`~/.y` is a file, not a directory) reads as a missing
    /// cache, as the Hub's discovery treats it.
    #[test]
    fn read_cache_file_under_a_regular_file_is_none() {
        let home = tempfile::tempdir().unwrap();
        std::fs::write(home.path().join(".y"), b"not a directory").unwrap();
        let far = Instant::now() + Duration::from_secs(60);
        let cx = CatalogContext::new(Some(home.path()), &no_env, far);
        assert!(
            read_cache_file(&cx, "y", ".y/cache.json")
                .unwrap()
                .is_none()
        );
    }

    /// A home directory that does not exist reads as no cache (the built-in list), as it did
    /// before the home was canonicalized, not as a transport error.
    #[test]
    fn read_cache_file_with_a_missing_home_is_none() {
        let root = tempfile::tempdir().unwrap();
        let far = Instant::now() + Duration::from_secs(60);
        for home in [root.path().join("gone"), root.path().join("gone/deeper")] {
            let cx = CatalogContext::new(Some(&home), &no_env, far);
            assert!(
                read_cache_file(&cx, "x", ".x/cache.json")
                    .unwrap()
                    .is_none(),
                "{home:?}"
            );
        }
        // A home path whose parent is a regular file is missing too (ENOTDIR).
        let file = root.path().join("plain");
        std::fs::write(&file, b"").unwrap();
        let home = file.join("home");
        let cx = CatalogContext::new(Some(&home), &no_env, far);
        assert!(
            read_cache_file(&cx, "x", ".x/cache.json")
                .unwrap()
                .is_none()
        );
    }

    #[cfg(unix)]
    fn cx_in(home: &Path) -> CatalogContext<'_> {
        CatalogContext::new(
            Some(home),
            &no_env,
            Instant::now() + Duration::from_secs(60),
        )
    }

    #[cfg(unix)]
    fn reason(error: VendorAdapterError) -> String {
        match error {
            VendorAdapterError::InvalidConfig { reason, .. }
            | VendorAdapterError::Transport { reason, .. } => reason,
            other => panic!("unexpected error {other:?}"),
        }
    }

    #[cfg(unix)]
    fn make_fifo(path: &Path) {
        use std::os::unix::ffi::OsStrExt;
        let path = std::ffi::CString::new(path.as_os_str().as_bytes()).unwrap();
        // SAFETY: `path` is a valid NUL-terminated C string for the duration of the call.
        assert_eq!(unsafe { libc::mkfifo(path.as_ptr(), 0o600) }, 0);
    }

    /// Run `call` on a thread and fail (not hang) when it does not return in 5 seconds. On a
    /// timeout, `fifo` is opened for writing first, so a reader blocked on it can exit.
    #[cfg(unix)]
    fn returns_promptly<T: Send + 'static>(
        fifo: &Path,
        call: impl FnOnce() -> T + Send + 'static,
    ) -> T {
        use std::sync::mpsc;
        let (sender, receiver) = mpsc::channel();
        std::thread::spawn(move || {
            let _ = sender.send(call());
        });
        match receiver.recv_timeout(Duration::from_secs(5)) {
            Ok(result) => result,
            Err(_) => {
                let _ = OpenOptions::new().write(true).open(fifo);
                panic!("reading the cache path waited on a FIFO");
            }
        }
    }

    /// A FIFO at the cache path is refused at once, not waited on.
    #[cfg(unix)]
    #[test]
    fn read_cache_file_refuses_a_fifo_without_waiting() {
        let home = tempfile::tempdir().unwrap();
        std::fs::create_dir(home.path().join(".x")).unwrap();
        let fifo = home.path().join(".x/cache.json");
        make_fifo(&fifo);
        let root = home.path().to_owned();
        let result = returns_promptly(&fifo, move || {
            read_cache_file(&cx_in(&root), "x", ".x/cache.json").map_err(reason)
        });
        assert_eq!(
            result.unwrap_err(),
            "`~/.x/cache.json` is not a regular file"
        );
    }

    /// The final path component is never followed: a link to a regular file, a directory, a
    /// device or nothing is refused with fixed text.
    #[cfg(unix)]
    #[test]
    fn read_cache_file_refuses_a_final_symlink() {
        use std::os::unix::fs::symlink;
        let home = tempfile::tempdir().unwrap();
        let dir = home.path().join(".x");
        std::fs::create_dir(&dir).unwrap();
        let target = dir.join("real.json");
        std::fs::write(&target, b"{}").unwrap();
        let link = dir.join("cache.json");
        let refused = "`~/.x/cache.json` is a symbolic link; vendor cache links are not followed";
        for pointee in [
            target.clone(),
            dir.clone(),
            "/dev/null".into(),
            "/dev/zero".into(),
            dir.join("missing.json"),
        ] {
            let _ = std::fs::remove_file(&link);
            symlink(&pointee, &link).unwrap();
            let error = read_cache_file(&cx_in(home.path()), "x", ".x/cache.json").unwrap_err();
            assert!(
                matches!(error, VendorAdapterError::InvalidConfig { .. }),
                "{pointee:?}: {error:?}"
            );
            assert_eq!(reason(error), refused, "{pointee:?}");
        }
    }

    /// A linked directory on the path is read when it resolves inside the home directory and
    /// refused when it resolves outside it.
    #[cfg(unix)]
    #[test]
    fn read_cache_file_follows_directory_links_only_inside_home() {
        use std::os::unix::fs::symlink;
        let home = tempfile::tempdir().unwrap();
        let inside = home.path().join("vendor-data");
        std::fs::create_dir(&inside).unwrap();
        std::fs::write(inside.join("cache.json"), b"{\"inside\":1}").unwrap();
        symlink(&inside, home.path().join(".x")).unwrap();
        let (bytes, _) = read_cache_file(&cx_in(home.path()), "x", ".x/cache.json")
            .unwrap()
            .unwrap();
        assert_eq!(bytes, b"{\"inside\":1}");

        let outside = tempfile::tempdir().unwrap();
        std::fs::write(outside.path().join("cache.json"), b"{\"outside\":1}").unwrap();
        symlink(outside.path(), home.path().join(".y")).unwrap();
        let error = read_cache_file(&cx_in(home.path()), "y", ".y/cache.json").unwrap_err();
        assert!(
            matches!(error, VendorAdapterError::InvalidConfig { .. }),
            "{error:?}"
        );
        assert_eq!(
            reason(error),
            "the directory of `~/.y/cache.json` resolves outside the home directory"
        );

        // A directory link whose target is missing reads as no cache.
        symlink(home.path().join("gone"), home.path().join(".z")).unwrap();
        assert!(
            read_cache_file(&cx_in(home.path()), "z", ".z/cache.json")
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn file_provenance_uses_the_modification_time() {
        let home = tempfile::tempdir().unwrap();
        let path = home.path().join("f");
        let file = File::create(&path).unwrap();
        let at = UNIX_EPOCH + Duration::from_secs(1_800_000_000);
        file.set_modified(at).unwrap();
        let provenance = file_provenance(&file.metadata().unwrap(), None);
        assert_eq!(provenance.source, CatalogSource::Cache);
        assert_eq!(provenance.observed_at, Some(at));
        assert_eq!(provenance.max_age, None);
    }

    /// The log line counts what the parser left out, and never names an id or a file.
    #[test]
    fn report_summary_counts_only() {
        use ferrohost_adapter_support::catalog::{ParseError, SkipReason, SkippedFile, SkippedRow};
        assert_eq!(report_summary(&ParseReport::default()), None);
        let hidden_only = ParseReport {
            hidden_rows: 7,
            ..ParseReport::default()
        };
        assert_eq!(report_summary(&hidden_only), None);
        let report = ParseReport {
            hidden_rows: 3,
            skipped_rows: vec![SkippedRow {
                file: Some("TOPSECRET-file.json".into()),
                index: 4,
                reason: SkipReason::DuplicateId("TOPSECRET-model".into()),
            }],
            skipped_files: vec![SkippedFile {
                name: "TOPSECRET-other.json".into(),
                error: ParseError::WrongShape("x"),
            }],
            truncated_models: 2,
            invalid_fetched_at: true,
            ..ParseReport::default()
        };
        let line = report_summary(&report).unwrap();
        assert_eq!(
            line,
            "1 skipped files, 1 skipped rows, 2 truncated models, 1 invalid fetch times"
        );
        assert!(!line.contains("TOPSECRET"));
        // Entries the reader left out count as skipped files.
        let unread = ParseReport {
            unread_files: 2,
            ..report
        };
        assert_eq!(
            report_summary(&unread).unwrap(),
            "3 skipped files, 1 skipped rows, 2 truncated models, 1 invalid fetch times"
        );
        // Entries the reader refused have their own count.
        let refused = ParseReport {
            refused_files: 2,
            ..ParseReport::default()
        };
        assert_eq!(
            report_summary(&refused).unwrap(),
            "2 refused links or special files"
        );
    }

    /// A summary is logged once while it stays the same, again when it changes, and once more
    /// when the parse is clean again; a first clean parse logs nothing. Vendors are separate.
    #[test]
    fn parse_report_log_line_logs_only_changes() {
        let last = Mutex::new(BTreeMap::new());
        let two = || Some("2 skipped rows".to_owned());
        assert_eq!(parse_report_log_line(&last, "v", None), None);
        let first = parse_report_log_line(&last, "v", two()).unwrap();
        assert_eq!(
            first,
            "fl-vendor-adapters: catalog of vendor `v`: the cache parser left out or changed \
             entries: 2 skipped rows"
        );
        assert_eq!(parse_report_log_line(&last, "v", two()), None);
        // Another vendor with the same counts has its own line.
        assert!(parse_report_log_line(&last, "w", two()).is_some());
        let changed = parse_report_log_line(&last, "v", Some("3 skipped rows".to_owned()));
        assert!(changed.unwrap().ends_with("entries: 3 skipped rows"));
        assert_eq!(
            parse_report_log_line(&last, "v", None).unwrap(),
            "fl-vendor-adapters: catalog of vendor `v`: the cache parse is clean again"
        );
        assert_eq!(parse_report_log_line(&last, "v", None), None);
        // The same fault after a clean parse is logged again.
        assert!(parse_report_log_line(&last, "v", two()).is_some());
    }

    /// The live probe's line names the probe, not the cache parser, and its counts use the
    /// singular for 1. A cache parser keeps its plural nouns.
    #[test]
    fn live_probe_lines_name_the_probe_and_use_the_singular() {
        let one = ParseReport {
            failed_engines: 1,
            ..ParseReport::default()
        };
        let two = ParseReport {
            failed_engines: 2,
            ..ParseReport::default()
        };
        let live = |report: &ParseReport| report_summary_from(report, ReportSource::LiveProbe);
        assert_eq!(
            live(&one).as_deref(),
            Some("1 engine without a usable answer")
        );
        assert_eq!(
            live(&two).as_deref(),
            Some("2 engines without a usable answer")
        );
        assert_eq!(
            report_summary(&one).as_deref(),
            Some("1 engines without a usable answer")
        );
        // Every count noun has a singular for the live probe.
        let all_one = ParseReport {
            unread_files: 1,
            refused_files: 1,
            skipped_efforts: 1,
            unlisted_default_efforts: 1,
            invalid_context_windows: 1,
            extra_default_models: 1,
            truncated_labels: 1,
            control_character_labels: 1,
            truncated_windows: 1,
            truncated_models: 1,
            invalid_fetched_at: true,
            failed_engines: 1,
            ..ParseReport::default()
        };
        assert_eq!(
            live(&all_one).unwrap(),
            "1 skipped file, 1 refused link or special file, 1 skipped effort, \
             1 unlisted default effort, 1 invalid context window, 1 extra default model, \
             1 truncated label, 1 label with control characters, 1 truncated context window, \
             1 truncated model, 1 invalid fetch time, 1 engine without a usable answer"
        );
        let all_two = ParseReport {
            unread_files: 2,
            refused_files: 2,
            skipped_efforts: 2,
            unlisted_default_efforts: 2,
            invalid_context_windows: 2,
            extra_default_models: 2,
            truncated_labels: 2,
            control_character_labels: 2,
            truncated_windows: 2,
            truncated_models: 2,
            failed_engines: 2,
            ..ParseReport::default()
        };
        assert_eq!(live(&all_two), report_summary(&all_two));

        let last = Mutex::new(BTreeMap::new());
        let line =
            |summary| parse_report_log_line_from(&last, "local", ReportSource::LiveProbe, summary);
        assert_eq!(
            line(live(&one)).unwrap(),
            "fl-vendor-adapters: catalog of vendor `local`: the live probe left out or changed \
             entries: 1 engine without a usable answer"
        );
        assert_eq!(line(live(&one)), None);
        assert_eq!(
            line(None).unwrap(),
            "fl-vendor-adapters: catalog of vendor `local`: the live probe is clean again"
        );
        assert_eq!(line(None), None);
    }

    /// A lock poisoned by a panic elsewhere is still used.
    #[test]
    fn parse_report_log_line_tolerates_a_poisoned_lock() {
        let last = Mutex::new(BTreeMap::new());
        let _ = std::panic::catch_unwind(|| {
            let _guard = last.lock().unwrap();
            panic!("poison the lock");
        });
        assert!(last.is_poisoned());
        assert!(parse_report_log_line(&last, "v", Some("1 skipped rows".to_owned())).is_some());
        assert_eq!(
            parse_report_log_line(&last, "v", Some("1 skipped rows".to_owned())),
            None
        );
    }
}
