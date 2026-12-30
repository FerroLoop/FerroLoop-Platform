//! The catalog adapters in `default_catalog_registry` (#635, FerroHost phase 2): Claude,
//! Antigravity, Codex, Grok, Muse and the `local` engines (Ollama and Lemonade). Model ids are pinned to the lists FerroDeck (`ChatPane.tsx`
//! `getVendorModelOptions`) and the Hub (`discovery.rs` default model lists) offer today.

use std::ffi::OsString;
use std::fs;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant, UNIX_EPOCH};

use fl_core::permissions::{
    AutoApproval, Posture, Preset as RulePreset, SandboxChoice, UnenforcedDefaults,
};
use fl_core::vendor_adapter::{
    Catalog, CatalogContext, CatalogSource, ColourToken, ModelOption, Provenance,
    VendorAdapterError, VendorCatalog,
};
use fl_vendor_adapter_compat::default_catalog_registry;

const FIXTURE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/fixtures/grok/models_cache.json"
);
const MUSE_FIXTURES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/muse");

/// `MUSE_DEFAULT_MODEL` in `crates/wire/src/vendor_adapter.rs`.
const MUSE_DEFAULT_MODEL: &str = "muse-wonder-full-1.0";

fn adapter(vendor: &str) -> Arc<dyn Catalog> {
    default_catalog_registry()
        .lookup(vendor)
        .unwrap_or_else(|| panic!("no catalog adapter for {vendor}"))
}

fn no_env(_: &str) -> Option<OsString> {
    None
}

fn catalog_in(vendor: &str, home: &Path) -> Result<VendorCatalog, VendorAdapterError> {
    let deadline = Instant::now() + Duration::from_secs(10);
    adapter(vendor).catalog(&CatalogContext::new(Some(home), &no_env, deadline))
}

fn ids(catalog: &VendorCatalog) -> Vec<&str> {
    catalog.models.iter().map(|m| m.id.as_str()).collect()
}

fn effort_ids(model: &ModelOption) -> Vec<&str> {
    model.efforts.iter().map(|e| e.id.as_str()).collect()
}

fn postures(catalog: &VendorCatalog) -> Vec<(&'static str, bool)> {
    catalog
        .permission_modes
        .iter()
        .map(|m| (m.posture.as_str(), m.is_default))
        .collect()
}

#[test]
fn registry_holds_every_vendor_with_todays_labels_and_colours() {
    let registry = default_catalog_registry();
    let listed: Vec<_> = registry
        .iter()
        .map(|a| {
            let descriptor = a.descriptor();
            (a.vendor_id(), descriptor.label, descriptor.colour)
        })
        .collect();
    assert_eq!(
        listed,
        [
            (
                "antigravity",
                "Google Antigravity".into(),
                ColourToken::Violet
            ),
            ("claude", "Claude Code CLI".into(), ColourToken::Orange),
            ("codex", "OpenAI Codex".into(), ColourToken::Teal),
            ("grok", "xAI Grok".into(), ColourToken::Amber),
            ("local", "Local models".into(), ColourToken::Slate),
            ("muse", "Muse Code".into(), ColourToken::Cyan),
        ]
    );
}

#[test]
fn only_the_cache_reading_adapters_read_vendor_files() {
    // The Codex, Grok and Muse CLIs rewrite their model caches at any time, so the Hub reads
    // them again. The Claude and Antigravity catalogs are built in, and the local engines are
    // asked over HTTP; no file is read.
    for vendor in ["codex", "grok", "muse"] {
        assert!(adapter(vendor).reads_vendor_files(), "{vendor}");
    }
    for vendor in ["claude", "antigravity", "local"] {
        assert!(!adapter(vendor).reads_vendor_files(), "{vendor}");
    }
}

#[test]
fn every_built_in_catalog_is_valid_and_built_in() {
    for adapter in default_catalog_registry().iter() {
        let catalog = adapter.built_in();
        catalog
            .validate()
            .unwrap_or_else(|e| panic!("{}: {e}", adapter.vendor_id()));
        assert_eq!(catalog.models_source, Provenance::built_in());
        assert_eq!(catalog.permission_source, Provenance::built_in());
        // Without asking the engines, the local adapter cannot know any installed model.
        assert_eq!(
            catalog.models.is_empty(),
            adapter.vendor_id() == "local",
            "{}",
            adapter.vendor_id()
        );
        assert!(
            catalog.models.iter().all(|m| m.label.is_none()),
            "{}: today's lists show bare ids",
            adapter.vendor_id()
        );
        // Only Muse names a default: the model a Muse launch sends when none is chosen.
        let defaults: Vec<_> = catalog
            .models
            .iter()
            .filter(|m| m.is_default)
            .map(|m| m.id.as_str())
            .collect();
        let expected: &[&str] = if adapter.vendor_id() == "muse" {
            &[MUSE_DEFAULT_MODEL]
        } else {
            &[]
        };
        assert_eq!(defaults, expected, "{}", adapter.vendor_id());
        // Every built-in effort has a shared label, and no label names the default.
        for effort in catalog.models.iter().flat_map(|m| &m.efforts) {
            let label = effort.label.as_deref().unwrap_or_else(|| {
                panic!("{}: effort {} has no label", adapter.vendor_id(), effort.id)
            });
            assert!(!label.to_lowercase().contains("default"), "{label}");
        }
    }
}

/// Every field of a permission preset that a test pins.
#[derive(Debug, Clone, PartialEq, Eq)]
struct PresetRow {
    id: String,
    label: String,
    description: String,
    posture: Posture,
    sandbox: SandboxChoice,
    auto_approval: Option<AutoApproval>,
    rules: Option<RulePreset>,
    requires_confirmation: bool,
    unenforced_defaults: UnenforcedDefaults,
    is_default: bool,
}

/// Each permission preset of `vendor`'s built-in catalog.
fn presets(vendor: &str) -> Vec<PresetRow> {
    adapter(vendor)
        .built_in()
        .permission_presets
        .into_iter()
        .map(|p| PresetRow {
            id: p.id,
            label: p.label,
            description: p.description.unwrap_or_default(),
            posture: p.posture,
            sandbox: p.sandbox,
            auto_approval: p.auto_approval,
            rules: p.rules,
            requires_confirmation: p.requires_confirmation,
            unenforced_defaults: p.unenforced_defaults,
            is_default: p.is_default,
        })
        .collect()
}

const PROTECTED_GAP: &str = "Cannot block writes to protected paths like .git.";
const MCP_UNGATED: &str = "Does not ask before MCP tool calls.";
const VENDOR_DECIDES_REST: &str = "The vendor's own settings decide the rest.";
const ASK_NOT_EXACT: &str = "The vendor's own settings may let some actions run without asking.";

fn read_only() -> PresetRow {
    PresetRow {
        id: "read-only".into(),
        label: "Read only".into(),
        description: "Reads and plans. Makes no changes.".into(),
        posture: Posture::Plan,
        sandbox: SandboxChoice::VendorDefault,
        auto_approval: None,
        rules: Some(RulePreset::ReadOnly),
        requires_confirmation: false,
        unenforced_defaults: UnenforcedDefaults::Refuse,
        is_default: false,
    }
}

fn ask() -> PresetRow {
    PresetRow {
        id: "ask".into(),
        label: "Ask before changes".into(),
        description: "Asks before each change or command.".into(),
        posture: Posture::Ask,
        sandbox: SandboxChoice::VendorDefault,
        auto_approval: None,
        rules: None,
        requires_confirmation: false,
        unenforced_defaults: UnenforcedDefaults::Refuse,
        is_default: false,
    }
}

fn workspace() -> PresetRow {
    PresetRow {
        id: "workspace".into(),
        label: "Work in the project".into(),
        description: "Edits the project and uses the web without asking.".into(),
        posture: Posture::Auto,
        sandbox: SandboxChoice::VendorDefault,
        auto_approval: None,
        rules: Some(RulePreset::WorkspaceWeb),
        requires_confirmation: false,
        unenforced_defaults: UnenforcedDefaults::Refuse,
        is_default: true,
    }
}

/// The `workspace` preset of Codex: its automatic reviewer approves each action at `auto`, and
/// its web allow opens the sandbox network with `network_access=true`. A hosted Codex seat
/// passes that key to the shared app-server, which runs the sandbox and is not yet proven to
/// apply it (#697), so the text still says that commands can reach any host and marks only the
/// hosted case unproven.
fn codex_workspace() -> PresetRow {
    PresetRow {
        description: "Edits the project and uses the web; an automatic reviewer approves \
                      each action. Commands can reach any host (unproven if hosted)."
            .into(),
        ..workspace()
    }
}

/// `row` offered by acknowledging the protected-path default that the vendor cannot enforce.
fn with_protected_gap(row: PresetRow) -> PresetRow {
    PresetRow {
        description: format!("{} {PROTECTED_GAP}", row.description),
        unenforced_defaults: UnenforcedDefaults::Acknowledge,
        ..row
    }
}

fn antigravity_workspace() -> PresetRow {
    PresetRow {
        description: format!(
            "Requests Auto at startup when the account and sandbox support it. Auto may approve \
             reads and some writes outside the project. {PROTECTED_GAP} Native settings govern \
             permissions, including MCP tool approvals."
        ),
        unenforced_defaults: UnenforcedDefaults::Acknowledge,
        ..workspace()
    }
}

/// `row` on a vendor that runs MCP tool calls without asking.
fn with_mcp_ungated(row: PresetRow) -> PresetRow {
    PresetRow {
        description: format!("{} {MCP_UNGATED}", row.description),
        ..row
    }
}

fn full_access(sandbox_stays: bool) -> PresetRow {
    let description = if sandbox_stays {
        "No limits. Can change any file and run any command. The vendor's own sandbox, if any, \
         stays on."
    } else {
        "No limits. Can change any file and run any command."
    };
    PresetRow {
        id: "full-access".into(),
        label: "Full access".into(),
        description: description.into(),
        posture: Posture::Bypass,
        sandbox: SandboxChoice::Off,
        auto_approval: None,
        rules: None,
        requires_confirmation: true,
        unenforced_defaults: UnenforcedDefaults::Refuse,
        is_default: false,
    }
}

/// A tailored preset (owner decision 2026-11-30, P6 slice E): an adapter's working mode with
/// no rule set, so it launches the posture and sandbox axes only. It is never the default, needs
/// no confirm step and never acknowledges unenforced defaults.
fn tailored(id: &str, label: &str, description: &str, posture: Posture) -> PresetRow {
    PresetRow {
        id: id.into(),
        label: label.into(),
        description: description.into(),
        posture,
        sandbox: SandboxChoice::VendorDefault,
        auto_approval: None,
        rules: None,
        requires_confirmation: false,
        unenforced_defaults: UnenforcedDefaults::Refuse,
        is_default: false,
    }
}

/// Codex's reviewer choices disclose extra hosted writable folders and leave MCP approvals
/// to the vendor's settings.
fn codex_approval_presets() -> [PresetRow; 3] {
    let codex = |id, label, description, posture, auto_approval| PresetRow {
        auto_approval,
        ..tailored(
            id,
            label,
            &format!(
                "{description} Hosted: server adds writable folders. Codex settings govern MCP approvals. {VENDOR_DECIDES_REST}"
            ),
            posture,
        )
    };
    [
        codex(
            "codex-accept-edits",
            "Use Codex approval settings",
            "Edits files and runs commands in the workspace sandbox. The reviewer follows Codex settings.",
            Posture::AcceptEdits,
            None,
        ),
        codex(
            "codex-ask-for-approval",
            "Ask for approval",
            "Uses the workspace sandbox and asks you to review eligible approval requests.",
            Posture::Auto,
            Some(AutoApproval::AskHuman),
        ),
        codex(
            "codex-approve-for-me",
            "Approve for me",
            "Uses the workspace sandbox and sends eligible approval requests to Codex's automatic reviewer.",
            Posture::Auto,
            Some(AutoApproval::VendorReviewer),
        ),
    ]
}

fn antigravity_plan_first() -> PresetRow {
    tailored(
        "antigravity-plan-first",
        "Plan first",
        "Requests Plan as the starting mode. You or the agent can leave it in the chat, \
         and FerroLoop cannot stop writes. Native settings govern tool approvals, including MCP.",
        Posture::Plan,
    )
}

fn antigravity_accept_edits() -> PresetRow {
    tailored(
        "antigravity-accept-edits",
        "Accept edits",
        "Requests Accept Edits at startup, which generally approves workspace edits. You or the \
         agent can change modes in chat. Native settings govern tool approvals, including MCP.",
        Posture::AcceptEdits,
    )
}

/// Each vendor offers the owner's presets (every field pinned here) whose posture, sandbox and
/// rule set its permission compiler accepts at launch (owner decisions on #668). A rule set
/// that fails only on canonical defaults the vendor cannot enforce is offered with the
/// acknowledgement and says so; any other refusal hides the preset, never offered without its
/// rule set. When only full access would be left, no preset is offered. `workspace` allows the
/// web, and `ask` has no rule set, so everything asks (owner decisions, 2026-11-29).
#[test]
fn permission_presets_are_the_owner_presets_that_compile() {
    let all = vec![read_only(), ask(), workspace(), full_access(true)];
    assert_eq!(presets("claude"), all);
    assert_eq!(presets("grok"), all);
    // No `ask` posture. `workspace` leaves protected paths writable, which Codex cannot block.
    // Its web allow opens the sandbox network (`network_access=true`), so the text discloses
    // that commands can reach any host ("Open the network", owner decision 2026-11-29), unproven
    // on a hosted seat, where the shared app-server runs the sandbox (#697).
    // The catalog compiles Codex as a hosted launch: the shared app-server sets the extra
    // writable roots of the workspace-write sandbox, so `workspace` says so (#697); the
    // read-only sandbox writes nowhere and full access has no sandbox, so neither does. Codex
    // does not gate MCP tool calls, so every rule-set preset says so. The whole `workspace`
    // text is pinned verbatim below, with its size within the 256 bytes that deployed
    // FerroDeck clients accept (#699).
    let hosted_workspace = with_protected_gap(codex_workspace());
    let hosted_workspace = PresetRow {
        description: format!(
            "{} Hosted: server adds writable folders.",
            hosted_workspace.description
        ),
        ..hosted_workspace
    };
    let [inherits, ask_human, auto_review] = codex_approval_presets();
    assert_eq!(
        presets("codex"),
        [
            with_mcp_ungated(read_only()),
            inherits,
            with_mcp_ungated(hosted_workspace),
            ask_human,
            auto_review,
            full_access(false)
        ]
    );
    let codex = presets("codex");
    let codex_workspace = &codex
        .iter()
        .find(|p| p.id == "workspace")
        .unwrap()
        .description;
    assert_eq!(
        codex_workspace,
        "Edits the project and uses the web; an automatic reviewer approves each action. \
         Commands can reach any host (unproven if hosted). Cannot block writes to protected \
         paths like .git. Hosted: server adds writable folders. Does not ask before MCP tool calls."
    );
    // The longest built-in description: within the old 256-byte client limit
    // (`every_built_in_preset_description_fits_the_deployed_client_limit`).
    assert_eq!(codex_workspace.len(), 253);
    // No `plan` posture. The `workspace` rule set has the same gap as on Codex. Without a
    // verified workspace profile Muse does not grant the workspace-write allow, so `workspace`
    // does not claim changes; its base text says the vendor's settings decide. Its web allow
    // opens the sandbox network (`--sandbox-network enabled`), as on Codex. `ask` has no rule
    // set; the vendor default profile governs its ask posture (not exact), so it says so.
    assert_eq!(
        presets("muse"),
        [
            PresetRow {
                description: format!("{} {ASK_NOT_EXACT}", ask().description),
                ..ask()
            },
            with_protected_gap(PresetRow {
                description: "Works in the project and uses the web; an automatic reviewer \
                              approves each action. Commands can reach any host on the network. \
                              The vendor's own settings decide which changes it can make."
                    .into(),
                ..workspace()
            }),
            full_access(false)
        ]
    );
    // The workspace preset acknowledges the protected-path gap and discloses vendor-managed
    // permissions. Plan and Accept Edits are tailored startup modes.
    assert_eq!(
        presets("antigravity"),
        [
            antigravity_plan_first(),
            antigravity_accept_edits(),
            antigravity_workspace(),
            full_access(true)
        ]
    );
    // No permission compiler, so no rule set can apply: no presets.
    assert_eq!(presets("local"), []);
}

/// Words that claim a permission boundary. A tailored preset has no rule set, so its plan has no
/// rule deny, exact or not; its text must claim no block (working modes are not blocks, owner
/// rule 2026-11-30).
const BLOCK_CLAIMS: [&str; 8] = [
    "block",
    "cannot write",
    "can't write",
    "cannot change",
    "read only",
    "read-only",
    "no changes",
    "denied",
];

/// The owner's preset ids keep their meaning on every vendor; any other id is a tailored preset
/// of one adapter. Every tailored preset, on every vendor, launches the axes only (no rule set),
/// is not the default, carries its vendor's id as a prefix and claims no block. A tailored
/// `plan` preset says that it is a starting mode the chat can leave and that FerroLoop cannot
/// stop writes.
#[test]
fn tailored_presets_have_no_rule_set_and_claim_no_block() {
    const SHARED: [&str; 4] = ["read-only", "ask", "workspace", "full-access"];
    let mut seen = 0;
    for adapter in default_catalog_registry().iter() {
        let vendor = adapter.vendor_id();
        for preset in adapter.built_in().permission_presets {
            if SHARED.contains(&preset.id.as_str()) {
                continue;
            }
            seen += 1;
            assert!(
                preset.id.starts_with(&format!("{vendor}-")),
                "{vendor}: {}",
                preset.id
            );
            assert_eq!(preset.rules, None, "{vendor} {}", preset.id);
            assert!(!preset.is_default, "{vendor} {}", preset.id);
            assert_eq!(
                preset.unenforced_defaults,
                UnenforcedDefaults::Refuse,
                "{vendor} {}",
                preset.id
            );
            let description = preset.description.unwrap_or_default();
            let mcp_note = match vendor {
                "codex" => "Codex settings govern MCP approvals.",
                "antigravity" => "Native settings govern tool approvals, including MCP.",
                _ => MCP_UNGATED,
            };
            assert!(description.contains(mcp_note), "{vendor} {}", preset.id);
            // An accept-edits preset leaves the vendor's unpinned settings in charge, and says so.
            if preset.posture == Posture::AcceptEdits {
                let settings_note = if vendor == "antigravity" {
                    mcp_note
                } else {
                    VENDOR_DECIDES_REST
                };
                assert!(
                    description.ends_with(settings_note),
                    "{vendor} {}",
                    preset.id
                );
            }
            let text = description.to_lowercase();
            for claim in BLOCK_CLAIMS {
                assert!(!text.contains(claim), "{vendor} {}: {text}", preset.id);
            }
            if preset.posture == Posture::Plan {
                assert!(text.contains("starting mode"), "{vendor} {}", preset.id);
                assert!(
                    text.contains("leave it in the chat"),
                    "{vendor} {}",
                    preset.id
                );
                assert!(
                    text.contains("ferroloop cannot stop writes"),
                    "{vendor} {}",
                    preset.id
                );
            }
        }
    }
    assert_eq!(seen, 5, "the tailored presets of Antigravity and Codex");
}

/// Readers accept a preset description up to `MAX_DESCRIPTION_BYTES` (512), but FerroDeck
/// clients already deployed before #699 cap it at the old 256-byte limit (`MAX_LABEL_BYTES`)
/// and reject the whole catalog response when one description is longer, which blocks spin-up
/// for that vendor until the page reloads. So every built-in preset description, for every
/// vendor, stays at or under 256 bytes; the larger reader limit is headroom only.
#[test]
fn every_built_in_preset_description_fits_the_deployed_client_limit() {
    let old_client_limit = fl_core::vendor_adapter::MAX_LABEL_BYTES;
    assert_eq!(old_client_limit, 256);
    assert!(old_client_limit < fl_core::vendor_adapter::MAX_DESCRIPTION_BYTES);
    let mut described = 0;
    for adapter in default_catalog_registry().iter() {
        for preset in adapter.built_in().permission_presets {
            let Some(description) = preset.description else {
                continue;
            };
            described += 1;
            assert!(
                description.len() <= old_client_limit,
                "{} `{}`: {} bytes: {description}",
                adapter.vendor_id(),
                preset.id,
                description.len()
            );
        }
    }
    assert!(described > 0);
}

#[test]
fn claude_built_in_matches_todays_lists() {
    let claude = adapter("claude");
    let catalog = claude.built_in();
    assert_eq!(
        ids(&catalog),
        ["claude-opus-5-5", "claude-sonnet-5-5", "claude-haiku-4-5"]
    );
    let windows: Vec<_> = catalog.models.iter().map(|m| m.context_window).collect();
    assert_eq!(windows, [Some(1_000_000), Some(1_000_000), Some(200_000)]);
    let efforts: Vec<_> = catalog.models.iter().map(effort_ids).collect();
    assert_eq!(
        efforts,
        [
            vec!["low", "medium", "high", "xhigh", "max"],
            vec!["low", "medium", "high", "xhigh", "max"],
            // No per-model evidence that haiku takes `xhigh` or `max`.
            vec!["low", "medium", "high"],
        ]
    );
    for model in &catalog.models {
        // No effort is sent unless chosen, so the CLI's own default applies.
        assert_eq!(model.default_effort, None);
        assert!(!model.effort_required);
        assert!(model.selectable_windows.is_empty());
    }
    assert_eq!(
        postures(&catalog),
        [
            ("ask", false),
            ("accept-edits", false),
            ("auto", true),
            ("plan", false),
            ("bypass", false)
        ]
    );
    // Built in only: a home with any files still gives the built-in catalog.
    let home = tempfile::tempdir().unwrap();
    assert_eq!(catalog_in("claude", home.path()).unwrap(), catalog);
}

#[test]
fn antigravity_built_in_requires_an_effort_except_for_the_medium_only_model() {
    let catalog = adapter("antigravity").built_in();
    assert_eq!(
        ids(&catalog),
        [
            "gemini-4-argon",
            "gemini-3.8-flash",
            "claude-opus-5-5",
            "claude-sonnet-5-5",
            "gpt-oss-120b"
        ]
    );
    for model in &catalog.models {
        assert_eq!(
            model.default_effort.as_deref(),
            Some("medium"),
            "{}",
            model.id
        );
        assert_eq!(model.context_window, None, "{}", model.id);
        assert!(model.selectable_windows.is_empty(), "{}", model.id);
        if model.id == "gpt-oss-120b" {
            assert_eq!(effort_ids(model), ["medium"]);
            assert!(!model.effort_required);
        } else {
            assert_eq!(
                effort_ids(model),
                ["low", "medium", "high", "xhigh"],
                "{}",
                model.id
            );
            assert!(model.effort_required, "{}", model.id);
        }
    }
    assert_eq!(
        postures(&catalog),
        [
            ("accept-edits", false),
            ("auto", true),
            ("plan", false),
            ("bypass", false)
        ]
    );
    let home = tempfile::tempdir().unwrap();
    assert_eq!(catalog_in("antigravity", home.path()).unwrap(), catalog);

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;

        let bin = home.path().join(".local/bin/agy");
        fs::create_dir_all(bin.parent().unwrap()).unwrap();
        fs::write(
            &bin,
            "#!/bin/sh\n\
             test \"$1\" = --no-server -a \"$2\" = models || exit 2\n\
             printf 'gemini-helium-xhigh\\tGemini Helium (XHigh)\\n'\n\
             printf 'gemini-helium-medium\\tGemini Helium (Medium)\\n'\n\
             printf 'gemini-pro-orchestrator-neon\\tOrchestrator (Neon)\\n'\n",
        )
        .unwrap();
        fs::set_permissions(&bin, fs::Permissions::from_mode(0o700)).unwrap();

        let live = catalog_in("antigravity", home.path()).unwrap();
        assert_eq!(live.models_source.source, CatalogSource::Live);
        assert_eq!(
            ids(&live),
            ["gemini-helium", "gemini-pro-orchestrator-neon"]
        );
        assert_eq!(effort_ids(&live.models[0]), ["medium", "xhigh"]);
        assert!(live.models[1].efforts.is_empty());
        assert_eq!(postures(&live), postures(&catalog));
        assert_eq!(live.permission_presets, catalog.permission_presets);
    }
}

#[test]
fn grok_built_in_offers_no_efforts() {
    let catalog = adapter("grok").built_in();
    assert_eq!(
        ids(&catalog),
        ["grok-4.7", "grok-4.7-build-fast", "grok-4.6", "grok-4.5"]
    );
    for model in &catalog.models {
        assert!(model.efforts.is_empty(), "{}", model.id);
        assert_eq!(model.default_effort, None);
        assert!(!model.effort_required);
        assert_eq!(model.context_window, None);
        assert!(model.selectable_windows.is_empty());
    }
    assert_eq!(
        postures(&catalog),
        [
            ("ask", false),
            ("accept-edits", false),
            ("auto", true),
            ("plan", false),
            ("bypass", false)
        ]
    );
}

fn write_grok_cache(home: &Path, contents: &[u8]) -> std::path::PathBuf {
    let path = home.join(".grok/models_cache.json");
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(&path, contents).unwrap();
    path
}

#[test]
fn grok_cache_gives_visible_models_in_file_order_with_windows() {
    let home = tempfile::tempdir().unwrap();
    let path = write_grok_cache(home.path(), &fs::read(FIXTURE).unwrap());
    let mtime = UNIX_EPOCH + Duration::from_millis(1_795_000_000_123);
    fs::File::options()
        .write(true)
        .open(&path)
        .unwrap()
        .set_modified(mtime)
        .unwrap();

    let catalog = catalog_in("grok", home.path()).unwrap();
    catalog.validate().unwrap();
    assert_eq!(
        catalog.models_source,
        Provenance {
            source: CatalogSource::Cache,
            observed_at: Some(mtime),
            max_age: None,
        }
    );
    assert_eq!(catalog.permission_source, Provenance::built_in());
    // `grok-4.7-internal` is hidden; the rest keep file order, not key order.
    assert_eq!(
        ids(&catalog),
        ["grok-4.7", "grok-4.7-build-fast", "grok-4.6", "grok-4.5"]
    );
    let windows: Vec<_> = catalog
        .models
        .iter()
        .map(|m| (m.context_window, m.selectable_windows.clone()))
        .collect();
    assert_eq!(
        windows,
        [
            (Some(256_000), vec![256_000, 500_000]),
            (Some(256_000), vec![256_000, 500_000]),
            (Some(256_000), vec![256_000]),
            (None, vec![]),
        ]
    );
    assert!(catalog.models.iter().all(|m| m.efforts.is_empty()));
    assert_eq!(
        catalog.permission_modes,
        adapter("grok").built_in().permission_modes
    );
}

#[test]
fn grok_without_a_cache_or_visible_models_is_built_in() {
    let grok = adapter("grok");
    let home = tempfile::tempdir().unwrap();
    assert_eq!(catalog_in("grok", home.path()).unwrap(), grok.built_in());

    let deadline = Instant::now() + Duration::from_secs(10);
    let no_home = CatalogContext::new(None, &no_env, deadline);
    assert_eq!(grok.catalog(&no_home).unwrap(), grok.built_in());

    write_grok_cache(
        home.path(),
        br#"{"models": {"grok-x": {"info": {"hidden": true}}}}"#,
    );
    assert_eq!(catalog_in("grok", home.path()).unwrap(), grok.built_in());
}

/// A repeated model id is read as `serde_json` reads a map (and so as the Hub's discovery
/// does): the last entry's data, at the position where the id first appears.
#[test]
fn grok_cache_repeated_model_id_keeps_the_last_entry_at_the_first_position() {
    let home = tempfile::tempdir().unwrap();
    write_grok_cache(
        home.path(),
        br#"{"models": {
            "grok-b": {"info": {"context_window": 1000}},
            "grok-a": {},
            "grok-b": {"info": {"context_window": 2000, "context_windows": [4000]}},
            "grok-c": {"info": {"hidden": true}},
            "grok-c": {}
        }}"#,
    );
    let catalog = catalog_in("grok", home.path()).unwrap();
    catalog.validate().unwrap();
    assert_eq!(ids(&catalog), ["grok-b", "grok-a", "grok-c"]);
    assert_eq!(catalog.models[0].context_window, Some(2000));
    assert_eq!(catalog.models[0].selectable_windows, [2000, 4000]);

    // A later `hidden: true` hides the id, as the last entry decides.
    write_grok_cache(
        home.path(),
        br#"{"models": {"grok-a": {}, "grok-b": {}, "grok-a": {"info": {"hidden": true}}}}"#,
    );
    assert_eq!(ids(&catalog_in("grok", home.path()).unwrap()), ["grok-b"]);
}

/// `~/.grok` as a regular file reads as a missing cache: the built-in list, as discovery gives.
#[test]
fn grok_with_a_grok_file_instead_of_a_directory_is_built_in() {
    let home = tempfile::tempdir().unwrap();
    fs::write(home.path().join(".grok"), b"not a directory").unwrap();
    let grok = adapter("grok");
    assert_eq!(catalog_in("grok", home.path()).unwrap(), grok.built_in());
}

/// A file that is not a model list is a `Protocol` error with fixed text and a kind; the
/// message never repeats file content (the Hub shows it to the Owner and logs it).
#[test]
fn grok_cache_that_is_not_a_model_list_is_an_error_without_its_content() {
    let home = tempfile::tempdir().unwrap();
    let path = "grok model cache `~/.grok/models_cache.json`";
    for (contents, problem) in [
        (
            &br#"{ "models": {"TOPSECRET-token-abc"#[..],
            "is not valid JSON",
        ),
        (b"TOPSECRET-token-abc", "is not valid JSON"),
        (br#"{"version": 2}"#, "has the wrong shape"),
        (
            br#"{"models": ["TOPSECRET-token-abc"]}"#,
            "has the wrong shape",
        ),
        (
            br#"{"models": "TOPSECRET-token-abc"}"#,
            "has the wrong shape",
        ),
    ] {
        write_grok_cache(home.path(), contents);
        let error = catalog_in("grok", home.path()).unwrap_err();
        let VendorAdapterError::Protocol { reason, .. } = &error else {
            panic!("{error:?}");
        };
        assert_eq!(reason, &format!("{path} {problem}"));
        assert!(!error.to_string().contains("TOPSECRET"), "{error}");
    }
}

/// One bad entry does not discard the list: a padded id is trimmed, and a blank, over-long or
/// control-character id, or a window past the JSON integer limit, is left out while the other
/// models are served from the cache.
#[test]
fn grok_cache_bad_entries_are_skipped_and_the_rest_served() {
    let home = tempfile::tempdir().unwrap();
    let long = "g".repeat(129);
    write_grok_cache(
        home.path(),
        format!(
            r#"{{"models": {{
                " grok-4.7 ": {{}},
                "": {{}},
                "{long}": {{}},
                "grok-\u001b[31m": {{}},
                "grok-4.6": {{"info": {{"context_window": 9007199254740992}}}}
            }}}}"#
        )
        .as_bytes(),
    );
    let catalog = catalog_in("grok", home.path()).unwrap();
    catalog.validate().unwrap();
    assert_eq!(catalog.models_source.source, CatalogSource::Cache);
    assert_eq!(ids(&catalog), ["grok-4.7", "grok-4.6"]);
    assert_eq!(catalog.models[1].context_window, None);
}

/// The limit is 1 MiB, the Hub discovery's `MODEL_FILE_MAX_BYTES`, so the catalog never serves
/// a cache that discovery cannot read.
#[test]
fn grok_cache_larger_than_the_limit_is_an_error() {
    let home = tempfile::tempdir().unwrap();
    let mut contents = br#"{"models": {"grok-4.7": {}}}"#.to_vec();
    contents.resize(1024 * 1024 + 1, b' ');
    write_grok_cache(home.path(), &contents);
    let error = catalog_in("grok", home.path()).unwrap_err();
    assert!(
        matches!(error, VendorAdapterError::InvalidConfig { .. }),
        "{error:?}"
    );
    // Exactly at the limit is read.
    contents.truncate(1024 * 1024);
    write_grok_cache(home.path(), &contents);
    assert_eq!(ids(&catalog_in("grok", home.path()).unwrap()), ["grok-4.7"]);
}

#[test]
fn grok_catalog_reads_only_the_context_home_and_never_the_environment() {
    let elsewhere = tempfile::tempdir().unwrap();
    write_grok_cache(elsewhere.path(), &fs::read(FIXTURE).unwrap());
    let home = tempfile::tempdir().unwrap();
    static ENV_READS: AtomicUsize = AtomicUsize::new(0);
    let counting_env = |_: &str| -> Option<OsString> {
        ENV_READS.fetch_add(1, Ordering::SeqCst);
        Some(elsewhere.path().as_os_str().to_owned())
    };
    let deadline = Instant::now() + Duration::from_secs(10);
    let grok = adapter("grok");
    let catalog = grok
        .catalog(&CatalogContext::new(
            Some(home.path()),
            &counting_env,
            deadline,
        ))
        .unwrap();
    assert_eq!(catalog, grok.built_in());
    assert_eq!(ENV_READS.load(Ordering::SeqCst), 0);
}

#[test]
fn grok_catalog_past_its_deadline_is_a_transport_error() {
    let home = tempfile::tempdir().unwrap();
    write_grok_cache(home.path(), &fs::read(FIXTURE).unwrap());
    let past = Instant::now();
    let error = adapter("grok")
        .catalog(&CatalogContext::new(Some(home.path()), &no_env, past))
        .unwrap_err();
    assert!(
        matches!(error, VendorAdapterError::Transport { .. }),
        "{error:?}"
    );
}

/// The local catalog asks the engines that the context settings name, never the default ports
/// here: with both engines pointed at a closed loopback port, the answer is an empty live list
/// that expires, so the Hub asks again.
#[test]
fn local_with_no_engine_running_is_an_empty_live_list() {
    let closed = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let env = move |key: &str| -> Option<OsString> {
        match key {
            "OLLAMA_HOST" => Some(format!("127.0.0.1:{closed}").into()),
            "FL_LEMONADE_PORT" => Some(closed.to_string().into()),
            _ => None,
        }
    };
    let deadline = Instant::now() + Duration::from_secs(10);
    let local = adapter("local");
    let catalog = local
        .catalog(&CatalogContext::new(None, &env, deadline))
        .unwrap();
    catalog.validate().unwrap();
    assert!(catalog.models.is_empty());
    assert_eq!(catalog.models_source.source, CatalogSource::Live);
    assert_eq!(catalog.models_source.max_age, Some(Duration::from_secs(60)));
    assert_eq!(postures(&catalog), [("auto", true)]);
    assert!(catalog.permission_presets.is_empty());
    assert_eq!(catalog.permission_source, Provenance::built_in());

    let built_in = local.built_in();
    assert_eq!(built_in.permission_modes, catalog.permission_modes);
    assert_eq!(built_in.permission_presets, catalog.permission_presets);
    assert_eq!(built_in.permission_source, catalog.permission_source);
}

// --- Codex ------------------------------------------------------------------

fn write_codex_cache(home: &Path) {
    let path = home.join(".codex/models_cache.json");
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(
        path,
        br#"{"models": [{"slug": "fixture-model", "visibility": "list"}]}"#,
    )
    .unwrap();
}

fn set_mtime(path: &Path, at: std::time::SystemTime) {
    fs::File::options()
        .write(true)
        .open(path)
        .unwrap()
        .set_modified(at)
        .unwrap();
}

#[test]
fn codex_cache_keeps_ferroloop_permission_modes_and_presets() {
    let codex = adapter("codex");
    let built_in = codex.built_in();
    let expected_postures = [
        ("accept-edits", false),
        ("auto", true),
        ("plan", false),
        ("bypass", false),
    ];
    assert_eq!(postures(&built_in), expected_postures);
    assert_eq!(built_in.permission_source, Provenance::built_in());

    let home = tempfile::tempdir().unwrap();
    write_codex_cache(home.path());
    let catalog = catalog_in("codex", home.path()).unwrap();
    catalog.validate().unwrap();
    assert_eq!(ids(&catalog), ["fixture-model"]);
    assert_eq!(catalog.models_source.source, CatalogSource::Cache);
    assert_eq!(catalog.permission_modes, built_in.permission_modes);
    assert_eq!(catalog.permission_presets, built_in.permission_presets);
    assert_eq!(catalog.permission_source, built_in.permission_source);
}

// --- Muse -------------------------------------------------------------------

/// The default Muse catalog directory under `home`.
fn muse_dir(home: &Path) -> std::path::PathBuf {
    home.join(".local/share/muse/model-catalog")
}

fn copy_muse_fixtures(dir: &Path) {
    fs::create_dir_all(dir).unwrap();
    for name in ["10-meta.json", "20-extra.json"] {
        fs::copy(Path::new(MUSE_FIXTURES).join(name), dir.join(name)).unwrap();
    }
}

fn muse_with_env(
    home: &Path,
    env: &(dyn Fn(&str) -> Option<OsString> + Send + Sync),
) -> Result<VendorCatalog, VendorAdapterError> {
    let deadline = Instant::now() + Duration::from_secs(10);
    adapter("muse").catalog(&CatalogContext::new(Some(home), env, deadline))
}

fn defaults(catalog: &VendorCatalog) -> Vec<&str> {
    catalog
        .models
        .iter()
        .filter(|m| m.is_default)
        .map(|m| m.id.as_str())
        .collect()
}

#[test]
fn muse_built_in_matches_todays_lists_with_the_launch_default() {
    let catalog = adapter("muse").built_in();
    // `MUSE_CATALOG_MODELS` in `crates/wire` and `MUSE_MODEL_OPTIONS` in `ChatPane.tsx`.
    assert_eq!(
        ids(&catalog),
        [MUSE_DEFAULT_MODEL, "muse-wonder-1.0", "muse-spark-1.3"]
    );
    assert_eq!(defaults(&catalog), [MUSE_DEFAULT_MODEL]);
    for model in &catalog.models {
        assert_eq!(effort_ids(model), ["low", "medium", "high", "xhigh"]);
        assert_eq!(model.default_effort, None);
        assert!(!model.effort_required);
    }
    // Muse has no `plan` posture.
    assert_eq!(
        postures(&catalog),
        [
            ("ask", false),
            ("accept-edits", false),
            ("auto", true),
            ("bypass", false)
        ]
    );
}

/// The files merge in name order; the files' own default flags are cleared, and the fixtures
/// do not list `MUSE_DEFAULT_MODEL`, so no model is the default.
#[test]
fn muse_files_merge_and_name_no_default_without_the_launch_model() {
    let home = tempfile::tempdir().unwrap();
    let dir = muse_dir(home.path());
    copy_muse_fixtures(&dir);
    fs::write(dir.join("notes.txt"), b"TOPSECRET not JSON").unwrap();
    let older = UNIX_EPOCH + Duration::from_secs(1_790_000_000);
    let newer = UNIX_EPOCH + Duration::from_secs(1_795_000_000);
    set_mtime(&dir.join("10-meta.json"), newer);
    set_mtime(&dir.join("20-extra.json"), older);

    let catalog = catalog_in("muse", home.path()).unwrap();
    catalog.validate().unwrap();
    assert_eq!(
        ids(&catalog),
        [
            "muse-alpha-2",
            "muse-beta-1",
            "muse-gamma-1",
            "muse-delta-1"
        ]
    );
    assert!(defaults(&catalog).is_empty(), "{:?}", defaults(&catalog));
    assert_eq!(
        catalog.models_source,
        Provenance {
            source: CatalogSource::Cache,
            observed_at: Some(newer),
            max_age: None,
        }
    );
    assert_eq!(
        effort_ids(&catalog.models[0]),
        ["minimal", "low", "medium", "high", "xhigh", "max"]
    );
    assert_eq!(catalog.models[1].context_window, Some(128_000));
    assert_eq!(
        catalog.permission_modes,
        adapter("muse").built_in().permission_modes
    );
}

/// `MUSE_DEFAULT_MODEL` becomes the only default when a file lists it, whatever the files'
/// own flags say.
#[test]
fn muse_launch_default_is_the_only_default() {
    let home = tempfile::tempdir().unwrap();
    let dir = muse_dir(home.path());
    fs::create_dir_all(&dir).unwrap();
    fs::write(
        dir.join("a.json"),
        br#"{"rows": [
            {"model_id": "muse-spark-1.3", "visibility": "visible", "is_default": true},
            {"model_id": "muse-wonder-full-1.0", "visibility": "visible", "is_default": false},
            {"model_id": "muse-wonder-1.0", "visibility": "visible", "is_default": true}
        ]}"#,
    )
    .unwrap();
    let catalog = catalog_in("muse", home.path()).unwrap();
    catalog.validate().unwrap();
    assert_eq!(
        ids(&catalog),
        ["muse-spark-1.3", MUSE_DEFAULT_MODEL, "muse-wonder-1.0"]
    );
    assert_eq!(defaults(&catalog), [MUSE_DEFAULT_MODEL]);
}

#[test]
fn muse_without_files_or_visible_models_is_built_in() {
    let muse = adapter("muse");
    let home = tempfile::tempdir().unwrap();
    assert_eq!(catalog_in("muse", home.path()).unwrap(), muse.built_in());
    let deadline = Instant::now() + Duration::from_secs(10);
    let no_home = CatalogContext::new(None, &no_env, deadline);
    assert_eq!(muse.catalog(&no_home).unwrap(), muse.built_in());

    let dir = muse_dir(home.path());
    fs::create_dir_all(&dir).unwrap();
    assert_eq!(catalog_in("muse", home.path()).unwrap(), muse.built_in());
    fs::write(dir.join("readme.txt"), b"not a catalog").unwrap();
    assert_eq!(catalog_in("muse", home.path()).unwrap(), muse.built_in());
    fs::write(
        dir.join("a.json"),
        br#"{"rows": [{"model_id": "assetgen-x", "visibility": "visible"},
                      {"model_id": "muse-y", "visibility": "hidden"}]}"#,
    )
    .unwrap();
    assert_eq!(catalog_in("muse", home.path()).unwrap(), muse.built_in());
}

/// `$XDG_DATA_HOME` (absolute) replaces `~/.local/share`, also outside the home directory; a
/// relative or empty value is ignored.
#[test]
fn muse_reads_xdg_data_home_when_it_is_absolute() {
    let home = tempfile::tempdir().unwrap();
    let data = tempfile::tempdir().unwrap();
    fs::create_dir_all(muse_dir(home.path())).unwrap();
    fs::write(
        muse_dir(home.path()).join("a.json"),
        br#"{"rows": [{"model_id": "muse-home", "visibility": "visible"}]}"#,
    )
    .unwrap();
    let xdg_dir = data.path().join("muse/model-catalog");
    fs::create_dir_all(&xdg_dir).unwrap();
    fs::write(
        xdg_dir.join("a.json"),
        br#"{"rows": [{"model_id": "muse-xdg", "visibility": "visible"}]}"#,
    )
    .unwrap();

    let data_path = data.path().to_owned();
    let xdg = move |key: &str| (key == "XDG_DATA_HOME").then(|| data_path.as_os_str().to_owned());
    assert_eq!(
        ids(&muse_with_env(home.path(), &xdg).unwrap()),
        ["muse-xdg"]
    );
    assert_eq!(
        ids(&catalog_in("muse", home.path()).unwrap()),
        ["muse-home"]
    );
    for ignored in ["", "relative/data"] {
        let env = move |key: &str| (key == "XDG_DATA_HOME").then(|| OsString::from(ignored));
        assert_eq!(
            ids(&muse_with_env(home.path(), &env).unwrap()),
            ["muse-home"],
            "{ignored:?}"
        );
    }
    // With no home, nothing is read, even with `$XDG_DATA_HOME` set.
    let deadline = Instant::now() + Duration::from_secs(10);
    let muse = adapter("muse");
    assert_eq!(
        muse.catalog(&CatalogContext::new(None, &xdg, deadline))
            .unwrap(),
        muse.built_in()
    );
}

/// A `$XDG_DATA_HOME/muse` link that leaves `$XDG_DATA_HOME` is refused, and the message names
/// the variable, not its value.
#[cfg(unix)]
#[test]
fn muse_catalog_directory_must_stay_under_xdg_data_home() {
    let home = tempfile::tempdir().unwrap();
    let data = tempfile::tempdir().unwrap();
    let elsewhere = tempfile::tempdir().unwrap();
    copy_muse_fixtures(&elsewhere.path().join("model-catalog"));
    std::os::unix::fs::symlink(elsewhere.path(), data.path().join("muse")).unwrap();
    let data_path = data.path().to_owned();
    let xdg = move |key: &str| (key == "XDG_DATA_HOME").then(|| data_path.as_os_str().to_owned());
    let error = muse_with_env(home.path(), &xdg).unwrap_err();
    let VendorAdapterError::InvalidConfig { reason, .. } = &error else {
        panic!("{error:?}");
    };
    assert_eq!(
        reason,
        "`$XDG_DATA_HOME/muse/model-catalog` resolves outside `$XDG_DATA_HOME`"
    );
    assert!(!reason.contains(&*data.path().to_string_lossy()));
}

/// A linked JSON file and a FIFO named `*.json` are skipped (never read or waited on); the
/// other files are served. A single cache file (Codex, Grok) that is a link is still refused.
#[cfg(unix)]
#[test]
fn muse_catalog_skips_a_symbolic_link_and_a_fifo() {
    use std::os::unix::ffi::OsStrExt;
    let home = tempfile::tempdir().unwrap();
    let dir = muse_dir(home.path());
    copy_muse_fixtures(&dir);
    let expected = catalog_in("muse", home.path()).unwrap();
    let elsewhere = tempfile::tempdir().unwrap();
    fs::write(
        elsewhere.path().join("x.json"),
        br#"{"rows": [{"model_id": "muse-linked", "visibility": "visible"}]}"#,
    )
    .unwrap();
    std::os::unix::fs::symlink(elsewhere.path().join("x.json"), dir.join("00-link.json")).unwrap();
    std::os::unix::fs::symlink(dir.join("10-meta.json"), dir.join("30-link.json")).unwrap();
    let fifo = std::ffi::CString::new(dir.join("05-fifo.json").as_os_str().as_bytes()).unwrap();
    // SAFETY: `fifo` is a valid NUL-terminated C string for the duration of the call.
    assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);
    let catalog = catalog_in("muse", home.path()).unwrap();
    assert_eq!(catalog, expected);
    assert!(!ids(&catalog).contains(&"muse-linked"));
}

/// Past 64 JSON files, the first 64 names in byte order are read and the rest are skipped; past
/// the 4 MiB budget, a file that does not fit is skipped. The catalog is still served.
#[test]
fn muse_catalog_skips_files_past_the_file_count_and_total_bytes() {
    let home = tempfile::tempdir().unwrap();
    let dir = muse_dir(home.path());
    fs::create_dir_all(&dir).unwrap();
    let row =
        |id: &str| format!(r#"{{"rows": [{{"model_id": "{id}", "visibility": "visible"}}]}}"#);
    for n in 0..65 {
        fs::write(
            dir.join(format!("{n:02}.json")),
            row(&format!("muse-{n:02}")),
        )
        .unwrap();
    }
    let served = ids(&catalog_in("muse", home.path()).unwrap())
        .into_iter()
        .map(str::to_owned)
        .collect::<Vec<_>>();
    let first_64: Vec<String> = (0..64).map(|n| format!("muse-{n:02}")).collect();
    assert_eq!(served, first_64);

    // Five files of 1 MiB - 1 are over the 4 MiB budget together, though each is allowed: the
    // fifth (by name) is skipped.
    for entry in fs::read_dir(&dir).unwrap() {
        fs::remove_file(entry.unwrap().path()).unwrap();
    }
    for n in 0..5 {
        let mut big = row(&format!("muse-{n}")).into_bytes();
        big.resize(1024 * 1024 - 1, b' ');
        fs::write(dir.join(format!("{n}.json")), &big).unwrap();
    }
    assert_eq!(
        ids(&catalog_in("muse", home.path()).unwrap()),
        ["muse-0", "muse-1", "muse-2", "muse-3"]
    );
}

/// A directory named `*.json` and a file past the 1 MiB cap are skipped, as the Hub's discovery
/// skips them; the other files are served. With only skipped entries, the answer is built in.
#[test]
fn muse_catalog_skips_json_directories_and_oversized_files() {
    let muse = adapter("muse");
    let home = tempfile::tempdir().unwrap();
    let dir = muse_dir(home.path());
    fs::create_dir_all(dir.join("old.json")).unwrap();
    assert_eq!(catalog_in("muse", home.path()).unwrap(), muse.built_in());
    let mut big = br#"{"rows": [{"model_id": "muse-big", "visibility": "visible"}]}"#.to_vec();
    big.resize(1024 * 1024 + 1, b' ');
    fs::write(dir.join("b.json"), &big).unwrap();
    assert_eq!(catalog_in("muse", home.path()).unwrap(), muse.built_in());
    fs::write(
        dir.join("c.json"),
        br#"{"rows": [{"model_id": "muse-a", "visibility": "visible"}]}"#,
    )
    .unwrap();
    assert_eq!(ids(&catalog_in("muse", home.path()).unwrap()), ["muse-a"]);
}

/// When no file is usable the answer is a `Protocol` error with fixed text; one usable file is
/// enough. No message repeats file content.
#[test]
fn muse_catalog_with_no_usable_file_is_an_error_without_its_content() {
    let home = tempfile::tempdir().unwrap();
    let dir = muse_dir(home.path());
    fs::create_dir_all(&dir).unwrap();
    let shown = "muse model catalog `~/.local/share/muse/model-catalog`";
    for (contents, problem) in [
        (
            &br#"{"rows": [{"model_id": "TOPSECRET-token-abc"#[..],
            "has no usable file; the first file is not valid JSON",
        ),
        (
            br#"{"rows": "TOPSECRET-token-abc"}"#,
            "has no usable file; the first file has the wrong shape",
        ),
        (
            br#"["TOPSECRET-token-abc"]"#,
            "has no usable file; the first file has the wrong shape",
        ),
    ] {
        fs::write(dir.join("TOPSECRET-name.json"), contents).unwrap();
        let error = catalog_in("muse", home.path()).unwrap_err();
        let VendorAdapterError::Protocol { reason, .. } = &error else {
            panic!("{error:?}");
        };
        assert_eq!(reason, &format!("{shown} {problem}"));
        assert!(!error.to_string().contains("TOPSECRET"), "{error}");
    }
    fs::write(
        dir.join("a.json"),
        br#"{"rows": [{"model_id": "muse-a", "visibility": "visible"}]}"#,
    )
    .unwrap();
    assert_eq!(ids(&catalog_in("muse", home.path()).unwrap()), ["muse-a"]);
}

#[test]
fn every_cache_answer_validates() {
    let home = tempfile::tempdir().unwrap();
    write_grok_cache(home.path(), &fs::read(FIXTURE).unwrap());
    write_codex_cache(home.path());
    copy_muse_fixtures(&muse_dir(home.path()));
    for vendor in ["codex", "grok", "muse"] {
        let catalog = catalog_in(vendor, home.path()).unwrap();
        catalog
            .validate()
            .unwrap_or_else(|e| panic!("{vendor}: {e}"));
        assert_eq!(
            catalog.models_source.source,
            CatalogSource::Cache,
            "{vendor}"
        );
    }
}

#[test]
fn codex_and_muse_past_their_deadline_are_transport_errors() {
    let home = tempfile::tempdir().unwrap();
    write_codex_cache(home.path());
    copy_muse_fixtures(&muse_dir(home.path()));
    for vendor in ["codex", "muse"] {
        let error = adapter(vendor)
            .catalog(&CatalogContext::new(
                Some(home.path()),
                &no_env,
                Instant::now(),
            ))
            .unwrap_err();
        assert!(
            matches!(error, VendorAdapterError::Transport { .. }),
            "{vendor}: {error:?}"
        );
    }
}
