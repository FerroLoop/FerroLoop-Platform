//! Spin-up with a permission preset or a full permission policy (#667, FerroHost phase 2 P6
//! slice B): the Hub resolves a preset from the vendor's catalog, compiles the launch permission
//! once, stores it on the hosted record and launches every later run with it. The spawned argv is
//! read from the `FakeRuntime` spawn seam, never recomputed from the request.

use super::muse_launch_tests::{MuseBinEnv, install_home_muse};
use super::*;
use fl_core::MemStore;
use fl_core::permissions::{
    AutoApproval, Capability, Effect, LaunchPermission, Pattern, PermissionPolicy, Posture,
    SandboxChoice, UnenforcedDefaults, Vendor, compile_launch,
};
use fl_core::vendor_adapter::PermissionPreset;
use tempfile::TempDir;

/// Installs the real catalog adapters (and, for the host tier, the real Claude and Codex host
/// adapters) on this thread; drop removes them.
struct Registries;

impl Registries {
    fn install(host_tier: bool) -> Self {
        crate::vendors_api::TEST_CATALOG_REGISTRY.with(|slot| {
            *slot.borrow_mut() = Some(fl_vendor_adapter_compat::default_catalog_registry())
        });
        TEST_HOST_ADAPTER_REGISTRY.with(|slot| {
            *slot.borrow_mut() =
                host_tier.then(fl_vendor_adapter_compat::default_vendor_host_adapter_registry)
        });
        Self
    }
}

impl Drop for Registries {
    fn drop(&mut self) {
        crate::vendors_api::TEST_CATALOG_REGISTRY.with(|slot| *slot.borrow_mut() = None);
        TEST_HOST_ADAPTER_REGISTRY.with(|slot| *slot.borrow_mut() = None);
    }
}

/// A home where every built-in CLI vendor can launch under a `FakeRuntime`: a trusted Codex
/// project, a fake Muse binary, and the process-wide locks the launch tests share.
struct Fixture {
    _tmux: std::sync::MutexGuard<'static, ()>,
    _muse: MuseBinEnv,
    _trusted: IsolatedCodexHome,
    home: TempDir,
}

impl Fixture {
    fn new() -> Self {
        let tmux = crate::TMUX_ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let muse = MuseBinEnv::cleared();
        let home = TempDir::new().unwrap();
        let trusted = trusted_codex_home(home.path(), &std::env::current_dir().unwrap());
        install_home_muse(home.path());
        Self {
            _tmux: tmux,
            _muse: muse,
            _trusted: trusted,
            home,
        }
    }
}

fn req(persona: &str, vendor: &str) -> SpinUpRequest {
    SpinUpRequest {
        persona: persona.into(),
        project: "FerroLoop".into(),
        role: "assistant".into(),
        vendor: vendor.into(),
        ..SpinUpRequest::default()
    }
}

#[test]
fn implicit_native_spin_up_binds_occupied_and_unavailable_inventory() {
    use fl_wire::vendor_adapter::{
        Adapter, HostVendorAdapterRegistry, Launch, Screen, TerminalLaunch, VendorLaunchOptions,
    };
    use std::cell::Cell;
    use std::sync::Arc;

    #[derive(Debug)]
    struct ImplicitTerminal;

    impl Adapter for ImplicitTerminal {
        fn vendor_id(&self) -> &'static str {
            "antigravity"
        }
    }

    impl Launch for ImplicitTerminal {
        fn default_binary(&self) -> &str {
            "agy"
        }
    }

    impl Screen for ImplicitTerminal {}

    impl TerminalLaunch for ImplicitTerminal {
        fn binary_env_var(&self) -> Option<&str> {
            None
        }

        fn normalize_model(&self, requested: Option<&str>) -> Option<String> {
            requested.map(str::to_owned)
        }

        fn supports_remote_control(&self) -> bool {
            false
        }

        fn remote_control_args(&self) -> Vec<String> {
            Vec::new()
        }

        fn build_launch_spec(
            &self,
            binary: String,
            _model: Option<&str>,
            _thinking_level: Option<&str>,
            _prompt: &str,
            _permission_args: Vec<String>,
            _remote_control: bool,
        ) -> LaunchSpec {
            LaunchSpec {
                argv: vec![binary],
                env: Vec::new(),
            }
        }
    }

    struct ResetRegistry;
    impl Drop for ResetRegistry {
        fn drop(&mut self) {
            TEST_WIRE_ADAPTER_REGISTRY.with(|slot| *slot.borrow_mut() = None);
        }
    }

    #[derive(Debug)]
    struct InventoryChangingRuntime {
        fake: FakeRuntime,
        inventory: Cell<Result<NativeSpawnAdmission, &'static str>>,
        preflight_reads: Cell<u32>,
    }

    impl SessionRuntime for InventoryChangingRuntime {
        fn preflight_implicit_spawn(
            &self,
            target: &str,
        ) -> Result<NativeSpawnAdmission, LifecycleError> {
            assert_eq!(target, "Ada:antigravity");
            self.preflight_reads.set(self.preflight_reads.get() + 1);
            self.inventory
                .replace(Ok(NativeSpawnAdmission::NativeVacant))
                .map_err(|message| LifecycleError::Conflict(message.into()))
        }

        fn spawn(
            &self,
            session: &str,
            window: &str,
            cwd: Option<&str>,
            launch: Option<&LaunchSpec>,
            hosted_id: &str,
        ) -> bool {
            assert_eq!(self.inventory.get(), Ok(NativeSpawnAdmission::NativeVacant));
            self.fake.spawn(session, window, cwd, launch, hosted_id)
        }

        fn kill(&self, unit: &str, hosted_id: &str) -> bool {
            self.fake.kill(unit, hosted_id)
        }

        fn exists(&self, unit: &str) -> bool {
            self.fake.exists(unit)
        }

        fn owns(&self, unit: &str, hosted_id: &str) -> bool {
            self.fake.owns(unit, hosted_id)
        }
    }

    let _tmux = crate::TMUX_ENV_LOCK
        .lock()
        .unwrap_or_else(|err| err.into_inner());
    let home = TempDir::new().unwrap();
    let _registry = ResetRegistry;
    let terminal: Arc<dyn TerminalLaunch> = Arc::new(ImplicitTerminal);
    let embedded = HostVendorAdapterRegistry::with_terminal_adapters([Arc::clone(&terminal)]);
    let managed = HostVendorAdapterRegistry::with_path_admitted_terminal_adapters([terminal]);
    for (registry, expected_admission) in [(&embedded, false), (&managed, true)] {
        let (spec, admit_path) = registry
            .lookup("antigravity")
            .unwrap()
            .build_launch_spec_with_binary_origin(
                "ada",
                None,
                None,
                "",
                None,
                VendorLaunchOptions::default(),
            )
            .unwrap();
        assert_eq!(spec.argv, ["agy"]);
        assert_eq!(admit_path, expected_admission);
    }
    TEST_WIRE_ADAPTER_REGISTRY.with(|slot| *slot.borrow_mut() = Some(managed));
    for first_read in [
        Ok(NativeSpawnAdmission::NativeOccupied),
        Ok(NativeSpawnAdmission::LegacyTmux),
        Err("native Host inventory unavailable; retry Spin Up"),
    ] {
        let store = MemStore::default();
        let runtime = InventoryChangingRuntime {
            fake: FakeRuntime::default(),
            inventory: Cell::new(first_read),
            preflight_reads: Cell::new(0),
        };
        let env = LifecycleEnv {
            runtime: &runtime,
            ..runtime.fake.env(home.path())
        };
        let result = spin_up(
            &store,
            &env,
            &req("ada", "antigravity"),
            "owner",
            Caller::Owner,
        );
        let agent = store.agent_by_name("ada").unwrap();
        let record = find_hosted_session(&store, &["antigravity:ada"]).unwrap();
        match first_read {
            Ok(_) => {
                assert!(!result.unwrap().runtime_spawned);
                assert!(agent.is_some());
                assert!(!record.unwrap().runtime_spawned);
            }
            Err(message) => {
                let error = result.unwrap_err();
                assert_eq!(error.status(), 409);
                assert_eq!(error.to_string(), message);
                assert!(agent.is_none());
                assert!(record.is_none());
            }
        }
        assert_eq!(runtime.preflight_reads.get(), 1);
        assert_eq!(
            runtime.inventory.get(),
            Ok(NativeSpawnAdmission::NativeVacant)
        );
        assert!(runtime.fake.launches.borrow().is_empty());
    }
}

fn preset_req(persona: &str, vendor: &str, preset: &PermissionPreset) -> SpinUpRequest {
    SpinUpRequest {
        permission_preset: Some(preset.id.clone()),
        confirm_permission_preset: preset.requires_confirmation,
        ..req(persona, vendor)
    }
}

fn vendor_of(id: &str) -> Vendor {
    id.parse().unwrap()
}

/// The argv of the only launch `fake` spawned.
fn only_argv(fake: &FakeRuntime) -> Vec<String> {
    let launches = fake.launches.borrow();
    assert_eq!(launches.len(), 1, "{launches:?}");
    launches[0].1.clone().expect("a launch spec").argv
}

/// The argv of the last launch `fake` spawned.
fn last_argv(fake: &FakeRuntime) -> Vec<String> {
    fake.launches
        .borrow()
        .last()
        .expect("a launch")
        .1
        .clone()
        .expect("a launch spec")
        .argv
}

fn count(args: &[String], token: &str) -> usize {
    args.iter().filter(|a| *a == token).count()
}

#[test]
fn antigravity_remote_control_inherits_and_respects_the_global_switch() {
    for (global, antigravity, expected) in [
        (true, None, true),
        (true, Some(true), true),
        (true, Some(false), false),
        (false, None, false),
        (false, Some(true), false),
        (false, Some(false), false),
    ] {
        let _remote = TestRemoteControl::set(global);
        let _antigravity = TestAntigravityRemoteControl::set(antigravity);
        for id in ["antigravity", "AGY"] {
            assert_eq!(remote_control_for_vendor(id), expected);
        }
        for id in ["codex", "claude", "muse", "grok"] {
            assert_eq!(remote_control_for_vendor(id), global);
        }
    }
}

#[test]
fn antigravity_remote_control_off_reaches_launch_restart_and_remodel() {
    let fx = Fixture::new();
    let _remote = TestRemoteControl::set(true);
    let _antigravity = TestAntigravityRemoteControl::set(Some(false));
    let _registries = Registries::install(true);
    let store = MemStore::default();
    let fake = FakeRuntime::default();
    let env = fake.env(fx.home.path());
    let launch = |persona, vendor| {
        spin_up(&store, &env, &req(persona, vendor), "owner", Caller::Owner).unwrap()
    };

    let antigravity = {
        let _inherited = TestAntigravityRemoteControl::set(None);
        let outcome = launch("ada", "antigravity");
        assert_eq!(count(&last_argv(&fake), "--remote-control"), 1);
        outcome
    };
    launch("ada-lovelace", "antigravity");
    assert!(!last_argv(&fake).iter().any(|arg| arg == "--remote-control"));

    fake.live.borrow_mut().clear();
    #[cfg(target_os = "linux")]
    {
        let _adapter = interactive_resume::fixture::install(fx.home.path());
        interactive_resume::fixture::bind(&store, &antigravity.session_id);
        restart_hosted_session(&store, &env, &antigravity.session_id, "owner").unwrap();
        assert!(!last_argv(&fake).iter().any(|arg| arg == "--remote-control"));
    }

    let codex = launch("grace", "codex");
    assert!(
        last_argv(&fake)
            .windows(2)
            .any(|pair| pair == ["--remote", "unix://"])
    );

    let remodeled = remodel_to(
        &store,
        &env,
        &codex.session_id,
        "antigravity",
        Caller::Owner,
    )
    .unwrap();
    assert_eq!(remodeled.session_id, "antigravity:grace");
    assert!(!last_argv(&fake).iter().any(|arg| arg == "--remote-control"));
}

/// The launch arguments of `argv` that are not a permission: each vendor's fixed arguments,
/// whatever the permission. Flags that take a value, and flags that take none.
const FIXED_VALUED: [&str; 10] = [
    "--model",
    "--effort",
    "--reasoning-effort",
    "--session-id",
    "--name",
    "--resume",
    "--remote",
    "--system",
    "--host",
    "--port",
];
const FIXED_BARE: [&str; 3] = ["--remote-control", "--prompt-interactive", "--no-discovery"];
/// The `-c` overrides that are not a permission (Codex): the effort and the update policy.
const FIXED_OVERRIDES: [&str; 2] = ["model_reasoning_effort=", "check_for_update_on_startup="];

/// `argv` without the executable, the prompt (the last argument, when it is the multi-line
/// hydration prompt) and every fixed non-permission argument ([`FIXED_VALUED`],
/// [`FIXED_BARE`], [`FIXED_OVERRIDES`]): what is left is the permission the launch carries.
fn permission_remainder(argv: &[String]) -> Vec<String> {
    let mut rest = argv.get(1..).unwrap_or_default().to_vec();
    if rest.last().is_some_and(|prompt| prompt.contains('\n')) {
        rest.pop();
    }
    let mut out = Vec::new();
    let mut i = 0;
    while i < rest.len() {
        let arg = rest[i].as_str();
        let next = rest.get(i + 1).map(String::as_str);
        if FIXED_VALUED.contains(&arg)
            || (arg == "-c"
                && next.is_some_and(|v| FIXED_OVERRIDES.iter().any(|k| v.starts_with(k))))
        {
            i += 2;
        } else if FIXED_BARE.contains(&arg) {
            i += 1;
        } else {
            out.push(rest[i].clone());
            i += 1;
        }
    }
    out
}

/// Permission tokens that widen access: none may be in a launch unless its compile emitted it.
const WIDENING_TOKENS: [&str; 9] = [
    "--disable-sandbox",
    "--yolo",
    "--dangerously-skip-permissions",
    "--dangerously-bypass-approvals-and-sandbox",
    "bypassPermissions",
    "danger-full-access",
    "--approve-for-me",
    "--always-approve",
    "never",
];

/// The permission `argv` carries is EXACTLY `expected`: once, and with no other permission
/// flag beside it (a flag an adapter adds on its own, such as a sandbox-off, fails here). As a
/// second guard, no widening token is in `argv` unless `expected` has it.
fn assert_carries_once(argv: &[String], expected: &[String], what: &str) {
    assert_eq!(
        permission_remainder(argv),
        expected,
        "{what}: the permission arguments of {argv:?}"
    );
    for token in WIDENING_TOKENS {
        assert_eq!(
            count(argv, token),
            count(expected, token),
            "{what}: `{token}` in {argv:?}"
        );
    }
}

/// The catalog's presets for `vendor`, as the spin-up resolves them with no Hub cache: the
/// vendor's built-in catalog.
fn catalog_presets(vendor: &str) -> Vec<PermissionPreset> {
    crate::vendors_api::built_in_catalog(vendor)
        .map(|c| c.permission_presets)
        .unwrap_or_default()
}

/// The ids of the catalog vendors that can launch (a host or CLI adapter is registered).
fn launchable_catalog_vendors(env: &LifecycleEnv<'_>) -> Vec<String> {
    fl_vendor_adapter_compat::default_catalog_registry()
        .iter()
        .map(|adapter| adapter.vendor_id().to_string())
        .filter(|id| env.vendor_adapter(id).is_some() || env.host_vendor_adapter(id).is_some())
        .collect()
}

/// A policy every vendor's compile accepts on its own but whose shell deny compiles, for Codex,
/// to an execpolicy rules file that no launch argument carries.
fn shell_deny_policy() -> PermissionPolicy {
    let mut policy = PermissionPolicy::new(Posture::AcceptEdits, SandboxChoice::VendorDefault)
        .rule(
            Capability::ShellExec,
            Effect::Deny,
            Some(Pattern::ArgvPrefix {
                argv: vec!["git".into(), "push".into()],
            }),
        );
    policy.unenforced_defaults = UnenforcedDefaults::Acknowledge;
    policy
}

/// REQUIRED (#667): for every catalog vendor that can launch, and every preset its catalog
/// offers, the spin-up spawns exactly what the catalog's compile of that preset gives (posture,
/// sandbox, rules and unenforced-defaults choice, as per-session arguments), once, through both
/// launch tiers. The record stores the resolved preset and the receipts are the launch's.
#[test]
fn every_catalog_preset_spawns_its_catalog_compile() {
    let fx = Fixture::new();
    // Both launch forms (#697): a local Codex process and a hosted `--remote` client.
    for (hosted, host_tier) in [(false, false), (false, true), (true, false), (true, true)] {
        let _remote = super::TestRemoteControl::set(hosted);
        let _registries = Registries::install(host_tier);
        let probe = FakeRuntime::default();
        let vendors = launchable_catalog_vendors(&probe.env(fx.home.path()));
        for must in ["claude", "codex", "muse", "grok", "antigravity"] {
            assert!(vendors.iter().any(|v| v == must), "{must}: {vendors:?}");
        }
        let mut checked = 0;
        for vendor in &vendors {
            let presets = catalog_presets(vendor);
            assert!(!presets.is_empty(), "{vendor} offers no preset");
            for preset in presets {
                let what = format!(
                    "{vendor} {} (hosted {hosted}, host tier {host_tier})",
                    preset.id
                );
                let store = MemStore::default();
                let fake = FakeRuntime::default();
                let env = fake.env(fx.home.path());
                // The catalog compiles with the vendor's default auto-approval; the Hub with its
                // own setting, which is that default in a home with no settings file.
                let cv = vendor_of(vendor);
                assert_eq!(
                    env.auto_approval_for(vendor),
                    Some(cv.default_auto_approval()),
                    "{what}"
                );
                let out = spin_up(
                    &store,
                    &env,
                    &preset_req("ada", vendor, &preset),
                    "owner",
                    Caller::Owner,
                )
                .unwrap_or_else(|e| panic!("{what}: {e}"));
                let argv = only_argv(&fake);

                // The catalog's compile of the preset (the same posture, sandbox, rule set and
                // unenforced-defaults choice), as per-session launch arguments, with the launch
                // form's facts: a hosted Codex receipt says the key reaches the server (#697).
                let catalog = compile_launch(
                    cv,
                    &fl_wire::vendor_adapter::launch_facts(cv, super::remote_control_enabled()),
                    &LaunchPermission::from_preset(&preset, Some(cv.default_auto_approval())),
                )
                .unwrap_or_else(|e| panic!("{what}: {e}"));
                assert!(catalog.plan.config_files.is_empty(), "{what}");
                assert_carries_once(&argv, catalog.args(), &what);
                // #697: a hosted Codex launch is a `--remote` client of the shared app-server,
                // which refuses any `writable_roots` override, so no hosted preset carries one;
                // a local launch of a workspace-write preset passes the empty list, which clears
                // any root from the user's config file.
                if vendor == "codex" {
                    assert_eq!(
                        argv.windows(2).any(|w| w == ["--remote", "unix://"]),
                        hosted,
                        "{what}: {argv:?}"
                    );
                    let roots: Vec<&String> = argv
                        .iter()
                        .filter(|a| a.contains("writable_roots"))
                        .collect();
                    // Of the Codex presets only `workspace` selects the workspace-write sandbox
                    // and writes a `[sandbox_workspace_write]` table.
                    if hosted || preset.id != "workspace" {
                        assert!(roots.is_empty(), "{what}: {argv:?}");
                    } else {
                        assert_eq!(
                            roots,
                            ["sandbox_workspace_write.writable_roots=[]"],
                            "{what}: {argv:?}"
                        );
                    }
                }
                assert_eq!(out.posture, preset.posture, "{what}");
                let receipts: Vec<fl_wire::vendor_adapter::PermissionReceipt> = catalog
                    .plan
                    .receipts
                    .iter()
                    .cloned()
                    .map(Into::into)
                    .collect();
                assert_eq!(out.permission_receipts, receipts, "{what}");

                let record = find_hosted_session(&store, &[&out.session_id])
                    .unwrap()
                    .unwrap();
                let resolved = LaunchPermission::from_preset(&preset, None);
                assert_eq!(record.launch_permission(), resolved, "{what}");
                // A named preset is stored even when it is only a posture (`ask`), so a later
                // remodel that omits the posture keeps it.
                assert_eq!(record.launch_permission.as_ref(), Some(&resolved), "{what}");
                assert_eq!(record.posture, preset.posture, "{what}");
                checked += 1;
            }
        }
        assert!(
            checked >= 10,
            "hosted {hosted}, host tier {host_tier}: only {checked} presets"
        );
    }
}

#[test]
fn codex_native_presets_keep_their_reviewer_across_spin_up_and_restart() {
    let fx = Fixture::new();
    let _remote = super::TestRemoteControl::set(true);
    let _registries = Registries::install(true);
    let store = MemStore::default();
    let fake = FakeRuntime::default();
    let env = fake.env(fx.home.path());
    let ask_args = [
        "-a",
        "on-request",
        "-s",
        "workspace-write",
        "-c",
        r#"approvals_reviewer="user""#,
    ];
    let cases = [
        (
            "ada",
            "codex-ask-for-approval",
            AutoApproval::AskHuman,
            AutoApproval::VendorReviewer,
            ask_args.as_slice(),
        ),
        (
            "bea",
            "codex-approve-for-me",
            AutoApproval::VendorReviewer,
            AutoApproval::AskHuman,
            ["--approve-for-me"].as_slice(),
        ),
    ];
    let set_hub_reviewer = |reviewer: AutoApproval| {
        crate::settings::update(
            fx.home.path(),
            crate::settings::SettingsPatch {
                auto_approval: Some([("codex".into(), Some(reviewer.to_string()))].into()),
                ..crate::settings::SettingsPatch::default()
            },
        )
        .unwrap();
        assert_eq!(env.auto_approval_for("codex"), Some(reviewer));
    };
    for (persona, id, reviewer, opposite, expected) in cases {
        set_hub_reviewer(opposite);
        let preset = catalog_preset("codex", id);
        let out = spin_up(
            &store,
            &env,
            &preset_req(persona, "codex", &preset),
            "owner",
            Caller::Owner,
        )
        .unwrap();
        let record = find_hosted_session(&store, &[&out.session_id])
            .unwrap()
            .unwrap();
        assert_eq!(record.launch_permission().auto_approval(), Some(reviewer));
        assert_eq!(record.permission_preset.as_deref(), Some(id));
        let argv = last_argv(&fake);
        assert_eq!(&argv[1..1 + expected.len()], expected);
        assert_eq!(argv[1 + expected.len()], "--remote");
    }
    // Each launch reloads the persisted record while the Hub prefers the opposite reviewer.
    for (persona, id, reviewer, opposite, expected) in cases {
        set_hub_reviewer(opposite);
        fake.live.borrow_mut().clear();
        let restarted =
            restart_hosted_session(&store, &env, &format!("codex:{persona}"), "owner").unwrap();
        assert_eq!(
            restarted.record.launch_permission().auto_approval(),
            Some(reviewer)
        );
        assert_eq!(restarted.record.permission_preset.as_deref(), Some(id));
        let argv = last_argv(&fake);
        assert_eq!(&argv[1..1 + expected.len()], expected);
        assert_eq!(argv[1 + expected.len()], "--remote");
    }
}

#[test]
fn fresh_http_spin_up_uses_the_validated_reviewer_for_receipts_and_argv() {
    assert_http_spin_up_permission_snapshot(false);
}

#[test]
fn fresh_http_spin_up_takes_a_new_permission_snapshot_after_sign_in() {
    assert_http_spin_up_permission_snapshot(true);
}

fn save_reviewer(home: &Path, reviewer: AutoApproval) {
    crate::settings::update(
        home,
        crate::settings::SettingsPatch {
            auto_approval: Some([("codex".into(), Some(reviewer.to_string()))].into()),
            ..Default::default()
        },
    )
    .unwrap();
}

fn assert_http_spin_up_permission_snapshot(remote_control: bool) {
    #[derive(Debug)]
    struct ReviewerChangingRuntime<'a> {
        fake: FakeRuntime,
        home: &'a Path,
        remote_control: bool,
    }

    impl SessionRuntime for ReviewerChangingRuntime<'_> {
        fn preflight_spawn(&self, hosted_id: &str) -> Result<(), LifecycleError> {
            assert_eq!(hosted_id, "codex:ada");
            assert_eq!(
                self.fake.env(self.home).auto_approval_for("codex"),
                Some(AutoApproval::AskHuman)
            );
            // The lifecycle has already compiled the permission receipts.
            save_reviewer(self.home, AutoApproval::VendorReviewer);
            if self.remote_control {
                TEST_REMOTE_CONTROL.with(|slot| slot.set(Some(false)));
            }
            Ok(())
        }

        fn spawn(
            &self,
            session: &str,
            window: &str,
            cwd: Option<&str>,
            launch: Option<&LaunchSpec>,
            hosted_id: &str,
        ) -> bool {
            self.fake.spawn(session, window, cwd, launch, hosted_id)
        }

        fn kill(&self, unit: &str, hosted_id: &str) -> bool {
            self.fake.kill(unit, hosted_id)
        }

        fn exists(&self, unit: &str) -> bool {
            self.fake.exists(unit)
        }

        fn owns(&self, unit: &str, hosted_id: &str) -> bool {
            self.fake.owns(unit, hosted_id)
        }
    }

    let fx = Fixture::new();
    let _remote = TestRemoteControl::set(remote_control);
    let _registries = Registries::install(true);
    let store = MemStore::default();
    let runtime = ReviewerChangingRuntime {
        fake: FakeRuntime::default(),
        home: fx.home.path(),
        remote_control,
    };
    let env = LifecycleEnv {
        runtime: &runtime,
        ..runtime.fake.env(fx.home.path())
    };
    let probe_calls = std::rc::Rc::new(std::cell::Cell::new(0));
    let mut request = req("ada", "codex");
    let permission = if remote_control {
        save_reviewer(fx.home.path(), AutoApproval::VendorReviewer);
        let home = fx.home.path().to_path_buf();
        let calls = probe_calls.clone();
        TEST_LAUNCH_AUTH.with(|probe| {
            *probe.borrow_mut() = Some(Box::new(move |_| {
                calls.set(calls.get() + 1);
                save_reviewer(&home, AutoApproval::AskHuman);
                None
            }));
        });
        let mut policy = PermissionPolicy::new(Posture::Auto, SandboxChoice::VendorDefault);
        policy.unenforced_defaults = UnenforcedDefaults::Acknowledge;
        request.permission_policy = Some(policy.clone());
        LaunchPermission::Policy(policy)
    } else {
        save_reviewer(fx.home.path(), AutoApproval::AskHuman);
        LaunchPermission::axes(Posture::Auto)
    };
    let out = with_lifecycle_fence(&env, "ada", "spin-up", |env| {
        spin_up_http_fenced(&store, || Ok(&store), env, &request, "owner", Caller::Owner)
    })
    .unwrap();

    assert_eq!(probe_calls.get(), u32::from(remote_control));
    assert!(out.runtime_spawned);
    assert_eq!(
        env.auto_approval_for("codex"),
        Some(AutoApproval::VendorReviewer)
    );
    assert!(!remote_control_enabled());
    let expected = fl_wire::vendor_adapter::compile_launch_permission(
        "codex",
        &permission,
        Some(AutoApproval::AskHuman),
        remote_control,
    )
    .unwrap();
    assert_eq!(out.permission_receipts, expected.receipts);
    let argv = only_argv(&runtime.fake);
    assert_carries_once(&argv, &expected.args, "validated ask-human reviewer");
    assert_eq!(
        argv.windows(2).any(|pair| pair == ["--remote", "unix://"]),
        remote_control
    );
    let record = find_hosted_session(&store, &["codex:ada"])
        .unwrap()
        .unwrap();
    assert_eq!(record.launch_permission(), permission);
}

#[test]
fn fresh_http_spin_up_keeps_validated_reviewer_when_occupied_slot_becomes_vacant() {
    #[derive(Debug)]
    struct ExitingRuntime<'a> {
        fake: FakeRuntime,
        home: &'a Path,
    }

    impl SessionRuntime for ExitingRuntime<'_> {
        fn preflight_spawn(&self, hosted_id: &str) -> Result<(), LifecycleError> {
            assert_eq!(hosted_id, "codex:ada");
            assert_eq!(self.fake.exists_calls.get(), 1);
            assert!(self.fake.is_live("Ada"));
            assert_eq!(
                self.fake.env(self.home).auto_approval_for("codex"),
                Some(AutoApproval::AskHuman)
            );
            // The reuse check saw the old child. It exits before spawn admission.
            self.fake.clear();
            save_reviewer(self.home, AutoApproval::VendorReviewer);
            Ok(())
        }

        fn preflight_implicit_spawn(
            &self,
            _target: &str,
        ) -> Result<NativeSpawnAdmission, LifecycleError> {
            panic!("the Codex Host adapter uses default spawn admission")
        }

        fn spawn(
            &self,
            session: &str,
            window: &str,
            cwd: Option<&str>,
            launch: Option<&LaunchSpec>,
            hosted_id: &str,
        ) -> bool {
            self.fake.spawn(session, window, cwd, launch, hosted_id)
        }

        fn kill(&self, unit: &str, hosted_id: &str) -> bool {
            self.fake.kill(unit, hosted_id)
        }

        fn exists(&self, unit: &str) -> bool {
            assert_eq!(unit, "Ada");
            self.fake.exists(unit)
        }

        fn owns(&self, unit: &str, hosted_id: &str) -> bool {
            self.fake.owns(unit, hosted_id)
        }
    }

    let fx = Fixture::new();
    let _remote = TestRemoteControl::set(false);
    let _registries = Registries::install(true);
    let store = MemStore::default();
    let fake = FakeRuntime::default();
    let request = req("ada", "codex");
    save_reviewer(fx.home.path(), AutoApproval::AskHuman);
    let initial = spin_up(
        &store,
        &fake.env(fx.home.path()),
        &request,
        "owner",
        Caller::Owner,
    )
    .unwrap();
    assert!(initial.runtime_spawned);
    let record = find_hosted_session(&store, &[&initial.session_id])
        .unwrap()
        .unwrap();
    assert!(
        record
            .hydration_generation
            .as_deref()
            .is_some_and(is_valid_hydration_generation)
    );
    fake.launches.borrow_mut().clear();
    fake.exists_calls.set(0);

    let runtime = ExitingRuntime {
        fake,
        home: fx.home.path(),
    };
    let env = LifecycleEnv {
        runtime: &runtime,
        ..runtime.fake.env(fx.home.path())
    };
    let out = with_lifecycle_fence(&env, "ada", "spin-up", |env| {
        spin_up_http_fenced(&store, || Ok(&store), env, &request, "owner", Caller::Owner)
    })
    .unwrap();

    assert!(out.runtime_spawned);
    assert_eq!(out.permission_receipts, initial.permission_receipts);
    let expected = fl_wire::vendor_adapter::compile_launch_permission(
        "codex",
        &LaunchPermission::axes(Posture::Auto),
        Some(AutoApproval::AskHuman),
        false,
    )
    .unwrap();
    assert_carries_once(
        &only_argv(&runtime.fake),
        &expected.args,
        "validated ask-human reviewer after the old child exits",
    );
}

/// #697: a Codex policy whose external write allow compiles to an explicit writable root has no
/// per-session form on a hosted (`--remote`) launch: Codex refuses the `writable_roots` override
/// there. The spin-up is a 400 naming the server-side setting, through both launch tiers, and
/// nothing is spawned or stored.
#[test]
fn codex_remote_spin_up_refuses_explicit_writable_roots() {
    let fx = Fixture::new();
    // Remote control on, whatever the host's `FL_WIRE_REMOTE_CONTROL`.
    let _remote = super::TestRemoteControl::set(true);
    let mut policy = PermissionPolicy::new(Posture::Auto, SandboxChoice::VendorDefault).rule(
        Capability::FsWriteExternal,
        Effect::Allow,
        Some(Pattern::AbsPathGlob {
            glob: "/data/out/**".into(),
        }),
    );
    policy.unenforced_defaults = UnenforcedDefaults::Acknowledge;
    for host_tier in [false, true] {
        let _registries = Registries::install(host_tier);
        let store = MemStore::default();
        let fake = FakeRuntime::default();
        let env = fake.env(fx.home.path());
        let err = spin_up(
            &store,
            &env,
            &SpinUpRequest {
                permission_policy: Some(policy.clone()),
                ..req("ada", "codex")
            },
            "owner",
            Caller::Owner,
        )
        .unwrap_err();
        assert_eq!(err.status(), 400, "host tier {host_tier}: {err}");
        let msg = err.to_string();
        assert!(msg.contains("--remote"), "{msg}");
        assert!(
            msg.contains("Configure additional workspace roots on the server"),
            "{msg}"
        );
        assert!(fake.launches.borrow().is_empty(), "host tier {host_tier}");
        assert!(
            find_hosted_session(&store, &["codex:ada"])
                .unwrap()
                .is_none(),
            "host tier {host_tier}"
        );
    }
}

/// A restart (and so a respawn after a crash, which runs the same restart) launches with the
/// stored permission: the same per-session arguments as the spin-up, once.
#[test]
fn restart_keeps_the_stored_permission() {
    let fx = Fixture::new();
    for host_tier in [false, true] {
        let _registries = Registries::install(host_tier);
        for vendor in ["claude", "codex"] {
            let preset = catalog_presets(vendor)
                .into_iter()
                .find(|p| p.rules.is_some())
                .unwrap_or_else(|| panic!("{vendor} has no preset with rules"));
            let store = MemStore::default();
            let fake = FakeRuntime::default();
            let out = spin_up(
                &store,
                &fake.env(fx.home.path()),
                &preset_req("ada", vendor, &preset),
                "owner",
                Caller::Owner,
            )
            .unwrap();
            let spun = only_argv(&fake);
            let stored = find_hosted_session(&store, &[&out.session_id])
                .unwrap()
                .unwrap()
                .launch_permission
                .expect("a rules preset is stored");

            let second = FakeRuntime::default();
            let restarted = restart_hosted_session(
                &store,
                &second.env(fx.home.path()),
                &out.session_id,
                "owner",
            )
            .unwrap();
            assert_eq!(restarted.record.launch_permission.as_ref(), Some(&stored));
            let argv = only_argv(&second);
            let expected = fl_wire::vendor_adapter::compile_launch_permission(
                vendor,
                &stored,
                fake.env(fx.home.path()).auto_approval_for(vendor),
                super::remote_control_enabled(),
            )
            .unwrap()
            .args;
            assert_carries_once(&argv, &expected, vendor);
            assert_carries_once(&spun, &expected, vendor);
        }
    }
}

/// A remodel keeps the stored permission and compiles it for the new vendor; a vendor that
/// refuses it fails the remodel before the old session is touched (no silent downgrade).
#[test]
fn remodel_carries_the_stored_permission_or_refuses() {
    let fx = Fixture::new();
    let _registries = Registries::install(true);
    let store = MemStore::default();
    let fake = FakeRuntime::default();
    let env = fake.env(fx.home.path());
    let mut policy = PermissionPolicy::new(Posture::AcceptEdits, SandboxChoice::VendorDefault)
        .rule(Capability::NetworkWeb, Effect::Deny, None::<Pattern>);
    policy.unenforced_defaults = UnenforcedDefaults::Acknowledge;
    let spun = spin_up(
        &store,
        &env,
        &SpinUpRequest {
            permission_policy: Some(policy.clone()),
            ..req("ada", "claude")
        },
        "owner",
        Caller::Owner,
    )
    .unwrap();
    let stored = LaunchPermission::Policy(policy);
    let old = find_hosted_session(&store, &[&spun.session_id])
        .unwrap()
        .unwrap();
    assert_eq!(old.launch_permission.as_ref(), Some(&stored));

    // To Codex: the same permission, compiled for Codex, in the spawned argv.
    let target = SessionTarget::resolve(&store, "claude:ada", None).unwrap();
    let out = remodel_session(
        &store,
        &env,
        &target,
        &RemodelRequest {
            vendor: "codex".into(),
            ..RemodelRequest::default()
        },
        "owner",
        Caller::Owner,
        |_| {},
    )
    .unwrap();
    assert_eq!(out.posture, Posture::AcceptEdits);
    let record = find_hosted_session(&store, &["codex:ada"])
        .unwrap()
        .unwrap();
    assert_eq!(record.launch_permission.as_ref(), Some(&stored));
    let expected = fl_wire::vendor_adapter::compile_launch_permission(
        "codex",
        &stored,
        env.auto_approval_for("codex"),
        super::remote_control_enabled(),
    )
    .unwrap()
    .args;
    assert_carries_once(&last_argv(&fake), &expected, "remodel to codex");

    // A remodel request may not change the stored posture.
    let target = SessionTarget::resolve(&store, "codex:ada", None).unwrap();
    let err = remodel_session(
        &store,
        &env,
        &target,
        &RemodelRequest {
            vendor: "claude".into(),
            posture: Posture::Bypass,
            ..RemodelRequest::default()
        },
        "owner",
        Caller::Owner,
        |_| {},
    )
    .unwrap_err();
    assert_eq!(err.status(), 400, "{err}");
    assert!(err.to_string().contains("conflicts"), "{err}");

    // A stored permission Codex refuses (a shell rule has no per-session form there): the
    // remodel fails with the refusal, and the Claude session stays as it was.
    let store = MemStore::default();
    let fake = FakeRuntime::default();
    let env = fake.env(fx.home.path());
    spin_up(
        &store,
        &env,
        &SpinUpRequest {
            permission_policy: Some(shell_deny_policy()),
            ..req("bea", "claude")
        },
        "owner",
        Caller::Owner,
    )
    .unwrap();
    let launches = fake.launches.borrow().len();
    let target = SessionTarget::resolve(&store, "claude:bea", None).unwrap();
    let err = remodel_session(
        &store,
        &env,
        &target,
        &RemodelRequest {
            vendor: "codex".into(),
            ..RemodelRequest::default()
        },
        "owner",
        Caller::Owner,
        |_| {},
    )
    .unwrap_err();
    assert_eq!(err.status(), 400, "{err}");
    assert!(err.to_string().contains("per-session"), "{err}");
    assert_eq!(fake.launches.borrow().len(), launches);
    let kept = find_hosted_session(&store, &["claude:bea"])
        .unwrap()
        .unwrap();
    assert_eq!(kept.status, STATUS_RUNNING);
    assert_eq!(
        kept.launch_permission,
        Some(LaunchPermission::Policy(shell_deny_policy()))
    );
    assert!(
        find_hosted_session(&store, &["codex:bea"])
            .unwrap()
            .is_none()
    );
}

/// The `ask` preset resolves to the posture alone, yet it is stored: a remodel or a balance
/// switch (a remodel request with only the vendor, so `posture` is the absent `auto`) keeps
/// `ask`, or is refused where the vendor cannot launch `ask`; it never widens to `auto`. A
/// spin-up with only a posture still stores no permission.
#[test]
fn ask_preset_survives_a_remodel_that_omits_the_posture() {
    let fx = Fixture::new();
    let _registries = Registries::install(false);
    let store = MemStore::default();
    let fake = FakeRuntime::default();
    let env = fake.env(fx.home.path());
    let ask = catalog_presets("claude")
        .into_iter()
        .find(|p| p.id == "ask")
        .expect("claude offers the ask preset");
    let resolved = LaunchPermission::from_preset(&ask, None);
    assert!(resolved.is_posture_only());
    assert_eq!(resolved.posture(), Posture::Ask);
    let spun = spin_up(
        &store,
        &env,
        &preset_req("ada", "claude", &ask),
        "owner",
        Caller::Owner,
    )
    .unwrap();
    assert_eq!(spun.posture, Posture::Ask);
    let record = find_hosted_session(&store, &[&spun.session_id])
        .unwrap()
        .unwrap();
    assert_eq!(record.launch_permission.as_ref(), Some(&resolved));

    // A balance switch to a vendor that cannot launch `ask` (Codex) is refused, and the
    // session stays as it was.
    let launches = fake.launches.borrow().len();
    let target = SessionTarget::resolve(&store, "claude:ada", None).unwrap();
    let err = remodel_session(
        &store,
        &env,
        &target,
        &RemodelRequest {
            vendor: "codex".into(),
            ..RemodelRequest::default()
        },
        "owner",
        Caller::Owner,
        |_| {},
    )
    .unwrap_err();
    assert_eq!(err.status(), 400, "{err}");
    assert_eq!(fake.launches.borrow().len(), launches);
    assert!(
        find_hosted_session(&store, &["codex:ada"])
            .unwrap()
            .is_none()
    );

    // A remodel to a vendor that can launch `ask`, with no posture: still `ask`.
    let to = ["muse", "grok", "antigravity"]
        .into_iter()
        .find(|v| catalog_presets(v).iter().any(|p| p.posture == Posture::Ask))
        .expect("another vendor offers ask");
    let out = remodel_session(
        &store,
        &env,
        &target,
        &RemodelRequest {
            vendor: to.into(),
            ..RemodelRequest::default()
        },
        "owner",
        Caller::Owner,
        |_| {},
    )
    .unwrap_or_else(|e| panic!("remodel to {to}: {e}"));
    assert_eq!(out.posture, Posture::Ask, "{to}");
    let moved = find_hosted_session(&store, &[&format!("{to}:ada")])
        .unwrap()
        .unwrap();
    assert_eq!(moved.posture, Posture::Ask, "{to}");
    assert_eq!(moved.launch_permission.as_ref(), Some(&resolved), "{to}");
    let expected = fl_wire::vendor_adapter::compile_launch_permission(
        to,
        &resolved,
        env.auto_approval_for(to),
        super::remote_control_enabled(),
    )
    .unwrap()
    .args;
    assert_carries_once(&last_argv(&fake), &expected, to);

    // A posture-only spin-up stores nothing, as before.
    let plain = spin_up(
        &store,
        &env,
        &SpinUpRequest {
            posture: Posture::Ask,
            ..req("bea", "claude")
        },
        "owner",
        Caller::Owner,
    )
    .unwrap();
    let plain = find_hosted_session(&store, &[&plain.session_id])
        .unwrap()
        .unwrap();
    assert_eq!(plain.posture, Posture::Ask);
    assert_eq!(plain.launch_permission, None);
}

/// A record written before the field existed loads with no stored permission, and launches
/// with its posture alone; a posture-only spin-up writes no field, so its record is unchanged.
#[test]
fn record_without_launch_permission_loads_as_posture_axes() {
    let old = serde_json::json!({
        "session_id": "claude:ada", "persona": "ada", "project": "FerroLoop",
        "role": "assistant", "vendor": "claude", "model": null, "node_id": "local",
        "hosted": true, "status": "running", "restart_policy": "on-failure",
        "restart_count": 0, "tmux_target": "Ada:claude", "cwd": null, "posture": "plan",
        "hydration_dispatched": false, "created_at_ms": 1, "updated_at_ms": 1,
        "decommission_prepared_at_ms": null
    });
    let record: HostedSessionRecord = serde_json::from_value(old.clone()).unwrap();
    assert_eq!(record.launch_permission, None);
    assert_eq!(
        record.launch_permission(),
        LaunchPermission::Axes {
            posture: Posture::Plan,
            sandbox: SandboxChoice::VendorDefault,
            auto_approval: None,
        }
    );
    let written = serde_json::to_value(&record).unwrap();
    assert!(written.get("launch_permission").is_none(), "{written}");

    // A stored permission round-trips, and a posture change keeps the two postures together.
    let mut record = record;
    record.launch_permission = Some(LaunchPermission::Policy(shell_deny_policy()));
    let back: HostedSessionRecord =
        serde_json::from_value(serde_json::to_value(&record).unwrap()).unwrap();
    assert_eq!(back, record);
    record.set_posture(Posture::Auto);
    assert_eq!(record.launch_permission().posture(), Posture::Auto);
}

/// The request checks, each a 400 before any side effect: preset and policy together, an
/// unknown preset (the error names the id and the vendor), a preset that needs confirmation
/// without it, a confirmation without a preset, a posture that disagrees, and a compile
/// refusal. Nothing is registered, recorded or spawned.
#[test]
fn bad_permission_requests_are_refused_before_any_side_effect() {
    let fx = Fixture::new();
    let _registries = Registries::install(true);
    let confirm = catalog_presets("claude")
        .into_iter()
        .find(|p| p.requires_confirmation)
        .expect("claude offers a preset that needs confirmation");
    let plain = catalog_presets("claude")
        .into_iter()
        .find(|p| !p.requires_confirmation && p.posture != Posture::Bypass)
        .unwrap();
    let cases: Vec<(&str, SpinUpRequest, &str)> = vec![
        (
            "both",
            SpinUpRequest {
                permission_preset: Some(plain.id.clone()),
                permission_policy: Some(shell_deny_policy()),
                ..req("ada", "claude")
            },
            "not both",
        ),
        (
            "unknown preset",
            SpinUpRequest {
                permission_preset: Some("no-such-preset".into()),
                ..req("ada", "claude")
            },
            "`no-such-preset` is not a preset of vendor `claude`",
        ),
        (
            "unconfirmed",
            SpinUpRequest {
                permission_preset: Some(confirm.id.clone()),
                ..req("ada", "claude")
            },
            "needs confirmation",
        ),
        (
            "preset id not single-line",
            SpinUpRequest {
                permission_preset: Some("work\nspace".into()),
                ..req("ada", "claude")
            },
            "permission_preset must be single-line text",
        ),
        (
            "confirmation alone",
            SpinUpRequest {
                confirm_permission_preset: true,
                ..req("ada", "claude")
            },
            "applies only with permission_preset",
        ),
        (
            "posture conflict",
            SpinUpRequest {
                permission_preset: Some(plain.id.clone()),
                posture: if plain.posture == Posture::Plan {
                    Posture::Bypass
                } else {
                    Posture::Plan
                },
                ..req("ada", "claude")
            },
            "conflicts with the posture",
        ),
        (
            "compile refusal",
            SpinUpRequest {
                permission_policy: Some(shell_deny_policy()),
                ..req("ada", "codex")
            },
            "no per-session launch form",
        ),
        (
            "no permission compiler",
            SpinUpRequest {
                permission_policy: Some(shell_deny_policy()),
                ..req("ada", "lemonade")
            },
            "no permission compiler",
        ),
    ];
    for (what, request, needle) in cases {
        let store = MemStore::default();
        let fake = FakeRuntime::default();
        let err = spin_up(
            &store,
            &fake.env(fx.home.path()),
            &request,
            "owner",
            Caller::Owner,
        )
        .unwrap_err();
        assert_eq!(err.status(), 400, "{what}: {err}");
        assert!(err.to_string().contains(needle), "{what}: {err}");
        assert!(store.agent_by_name("ada").unwrap().is_none(), "{what}");
        assert!(list_hosted_sessions(&store).unwrap().is_empty(), "{what}");
        assert!(fake.launches.borrow().is_empty(), "{what}");
    }

    // The confirmed preset launches.
    let store = MemStore::default();
    let fake = FakeRuntime::default();
    spin_up(
        &store,
        &fake.env(fx.home.path()),
        &preset_req("ada", "claude", &confirm),
        "owner",
        Caller::Owner,
    )
    .unwrap();
    assert_eq!(fake.launches.borrow().len(), 1);
}

/// A full policy launches with its rules: Claude gets them in one `--settings` argument, and the
/// host tier adds no posture flag of its own beside the compiled ones.
#[test]
fn policy_spin_up_spawns_the_rules_once() {
    let fx = Fixture::new();
    for host_tier in [false, true] {
        let _registries = Registries::install(host_tier);
        let store = MemStore::default();
        let fake = FakeRuntime::default();
        let env = fake.env(fx.home.path());
        let mut policy = PermissionPolicy::new(Posture::AcceptEdits, SandboxChoice::VendorDefault)
            .rule(Capability::NetworkWeb, Effect::Deny, None::<Pattern>);
        policy.unenforced_defaults = UnenforcedDefaults::Acknowledge;
        let out = spin_up(
            &store,
            &env,
            &SpinUpRequest {
                // The UI sends the posture beside the policy; the same posture is accepted.
                posture: Posture::AcceptEdits,
                permission_policy: Some(policy.clone()),
                ..req("ada", "claude")
            },
            "owner",
            Caller::Owner,
        )
        .unwrap();
        assert_eq!(out.posture, Posture::AcceptEdits);
        let argv = only_argv(&fake);
        assert_eq!(count(&argv, "--settings"), 1, "{argv:?}");
        assert_eq!(count(&argv, "--permission-mode"), 1, "{argv:?}");
        let i = argv.iter().position(|a| a == "--settings").unwrap();
        let settings: serde_json::Value = serde_json::from_str(&argv[i + 1]).unwrap();
        let deny = settings["permissions"]["deny"].as_array().unwrap();
        assert!(
            deny.iter().any(|d| d.as_str() == Some("WebFetch")),
            "{settings}"
        );
    }
}

/// The JSON form: both fields deserialize, and the Hub-internal resolved permission cannot be
/// set from JSON: `launch_permission` is an unknown field there, so the request is refused.
#[test]
fn spin_up_request_json_carries_preset_and_policy() {
    let request: SpinUpRequest = serde_json::from_value(serde_json::json!({
        "persona": "ada", "vendor": "claude", "permission_preset": "workspace",
        "confirm_permission_preset": true
    }))
    .unwrap();
    assert_eq!(request.permission_preset.as_deref(), Some("workspace"));
    assert!(request.confirm_permission_preset);
    assert_eq!(request.launch_permission, None);
    let err = serde_json::from_value::<SpinUpRequest>(serde_json::json!({
        "persona": "ada", "vendor": "claude", "permission_preset": "workspace",
        "launch_permission": {"kind": "axes", "posture": "bypass"}
    }))
    .unwrap_err();
    assert!(
        err.to_string()
            .contains("unknown field `launch_permission`"),
        "{err}"
    );
    let request: SpinUpRequest = serde_json::from_value(serde_json::json!({
        "persona": "ada", "vendor": "claude",
        "permission_policy": {"schema_version": 1, "posture": "auto", "sandbox": "vendor-default"}
    }))
    .unwrap();
    assert_eq!(
        request.permission_policy,
        Some(PermissionPolicy::new(
            Posture::Auto,
            SandboxChoice::VendorDefault
        ))
    );
    // A malformed policy is a 400 from the JSON parse, not dropped.
    assert!(
        serde_json::from_value::<SpinUpRequest>(serde_json::json!({
            "persona": "ada", "permission_policy": {"posture": "auto", "unknown": 1}
        }))
        .is_err()
    );
}

/// A Claude policy every vendor's per-session compile accepts: web fetch denied, so Claude's
/// `--settings` carries `WebFetch` and a launch that loses the policy carries no `--settings`.
fn web_deny_policy() -> PermissionPolicy {
    let mut policy = PermissionPolicy::new(Posture::AcceptEdits, SandboxChoice::VendorDefault)
        .rule(Capability::NetworkWeb, Effect::Deny, None::<Pattern>);
    policy.unenforced_defaults = UnenforcedDefaults::Acknowledge;
    policy
}

fn policy_req(persona: &str, vendor: &str) -> SpinUpRequest {
    SpinUpRequest {
        permission_policy: Some(web_deny_policy()),
        ..req(persona, vendor)
    }
}

/// The per-session arguments of `vendor` for the web-deny policy, as the Hub compiles them.
fn web_deny_args(env: &LifecycleEnv<'_>, vendor: &str) -> Vec<String> {
    fl_wire::vendor_adapter::compile_launch_permission(
        vendor,
        &LaunchPermission::Policy(web_deny_policy()),
        env.auto_approval_for(vendor),
        super::remote_control_enabled(),
    )
    .unwrap()
    .args
}

fn launch_argvs(fake: &FakeRuntime) -> Vec<Vec<String>> {
    fake.launches
        .borrow()
        .iter()
        .map(|l| l.1.clone().expect("a launch spec").argv)
        .collect()
}

/// A Claude session with the web-deny policy whose hydration was accepted and whose transcript
/// exists, so its next restart or re-spin resumes it. Returns its vendor session id.
fn resumable_claude(store: &MemStore, env: &LifecycleEnv<'_>, home: &Path) -> String {
    let spun = spin_up(
        store,
        env,
        &policy_req("ada", "claude"),
        "owner",
        Caller::Owner,
    )
    .unwrap();
    let generation = spun.hydration_generation.unwrap();
    assert!(
        record_hydration_ack(store, "ada", true, Some(&generation), Some("claude:ada")).unwrap()
    );
    let sid = find_hosted_session(store, &["claude:ada"])
        .unwrap()
        .unwrap()
        .vendor_session_id
        .unwrap();
    super::tests::write_claude_transcript(home, false, &sid, "claude-opus-5-5", 10_000, false);
    sid
}

/// Claude `--resume` carries the stored permission through BOTH launch tiers: the host adapter's
/// `prepare_resume` (production Claude) and the CLI tier's resume spec.
#[test]
fn claude_resume_carries_the_stored_permission_on_both_tiers() {
    let fx = Fixture::new();
    for host_tier in [false, true] {
        let _registries = Registries::install(host_tier);
        let store = MemStore::default();
        let fake = FakeRuntime::default();
        let env = fake.env(fx.home.path());
        let sid = resumable_claude(&store, &env, fx.home.path());
        fake.clear();
        fake.launches.borrow_mut().clear();
        restart_hosted_session(&store, &env, "claude:ada", "owner").unwrap();
        let argv = only_argv(&fake);
        assert!(
            argv.windows(2).any(|w| w == ["--resume", &sid]),
            "host tier {host_tier}: expected a resume: {argv:?}"
        );
        assert_carries_once(
            &argv,
            &web_deny_args(&env, "claude"),
            &format!("resume (host tier {host_tier})"),
        );
    }
}

/// A `--resume` that does not survive startup falls back to a fresh launch, in a restart and in
/// a re-spin of a stopped session; both launches carry the stored permission.
#[test]
fn the_fresh_launch_after_a_failed_resume_carries_the_stored_permission() {
    let fx = Fixture::new();
    for host_tier in [false, true] {
        let _registries = Registries::install(host_tier);
        for use_spin_up in [false, true] {
            let what = format!("host tier {host_tier}, spin-up {use_spin_up}");
            let store = MemStore::default();
            let fake = FakeRuntime::default();
            let env = fake.env(fx.home.path());
            let sid = resumable_claude(&store, &env, fx.home.path());
            fake.clear();
            fake.launches.borrow_mut().clear();
            // Alive at the first check, gone at the second.
            fake.vanish_unit_after_owns_checks("Ada", 1);
            let warnings = if use_spin_up {
                let mut stopped = find_hosted_session(&store, &["claude:ada"])
                    .unwrap()
                    .unwrap();
                stopped.status = STATUS_STOPPED.to_string();
                persist_hosted_session(&store, &stopped, "owner").unwrap();
                spin_up(
                    &store,
                    &env,
                    &policy_req("ada", "claude"),
                    "owner",
                    Caller::Owner,
                )
                .unwrap()
                .warnings
            } else {
                restart_hosted_session(&store, &env, "claude:ada", "owner")
                    .unwrap()
                    .warnings
            };
            assert!(
                warnings
                    .iter()
                    .any(|w| w.contains("resume_launch_did_not_survive")),
                "{what}: {warnings:?}"
            );
            let argvs = launch_argvs(&fake);
            assert_eq!(argvs.len(), 2, "{what}: {argvs:?}");
            assert!(
                argvs[0].windows(2).any(|w| w == ["--resume", &sid]),
                "{what}"
            );
            assert!(!argvs[1].iter().any(|a| a == "--resume"), "{what}");
            let expected = web_deny_args(&env, "claude");
            assert_carries_once(&argvs[0], &expected, &format!("{what}: resume"));
            assert_carries_once(&argvs[1], &expected, &format!("{what}: fresh fallback"));
        }
    }
}

/// A re-spin of a stopped Claude session that may not resume (its hydration was never
/// accepted) launches fresh with the permission.
#[test]
fn the_fresh_launch_of_an_ineligible_resume_carries_the_permission() {
    let fx = Fixture::new();
    for host_tier in [false, true] {
        let _registries = Registries::install(host_tier);
        let store = MemStore::default();
        let fake = FakeRuntime::default();
        let env = fake.env(fx.home.path());
        spin_up(
            &store,
            &env,
            &policy_req("ada", "claude"),
            "owner",
            Caller::Owner,
        )
        .unwrap();
        let mut stopped = find_hosted_session(&store, &["claude:ada"])
            .unwrap()
            .unwrap();
        super::tests::write_claude_transcript(
            fx.home.path(),
            false,
            stopped.vendor_session_id.as_deref().unwrap(),
            "claude-opus-5-5",
            10_000,
            false,
        );
        stopped.status = STATUS_STOPPED.to_string();
        persist_hosted_session(&store, &stopped, "owner").unwrap();
        fake.clear();
        fake.launches.borrow_mut().clear();
        let out = spin_up(
            &store,
            &env,
            &policy_req("ada", "claude"),
            "owner",
            Caller::Owner,
        )
        .unwrap();
        assert!(
            out.warnings
                .iter()
                .any(|w| w.contains("unconfirmed_hydration")),
            "host tier {host_tier}: {:?}",
            out.warnings
        );
        assert_carries_once(
            &only_argv(&fake),
            &web_deny_args(&env, "claude"),
            &format!("ineligible resume (host tier {host_tier})"),
        );
    }
}

/// A remodel whose new runtime does not start restores the old session with ITS stored
/// permission, not with its posture alone.
#[test]
fn the_restore_after_a_failed_remodel_carries_the_old_permission() {
    let fx = Fixture::new();
    for host_tier in [false, true] {
        let _registries = Registries::install(host_tier);
        let store = MemStore::default();
        let fake = FakeRuntime::default();
        let env = fake.env(fx.home.path());
        spin_up(
            &store,
            &env,
            &policy_req("ada", "claude"),
            "owner",
            Caller::Owner,
        )
        .unwrap();
        fake.fail_windows.borrow_mut().push("codex".into());
        let target = SessionTarget::resolve(&store, "claude:ada", None).unwrap();
        let err = remodel_session(
            &store,
            &env,
            &target,
            &RemodelRequest {
                vendor: "codex".into(),
                ..RemodelRequest::default()
            },
            "owner",
            Caller::Owner,
            |_| {},
        )
        .unwrap_err();
        assert_eq!(err.status(), 502, "host tier {host_tier}: {err}");
        assert!(
            err.to_string().contains("restored on claude"),
            "host tier {host_tier}: {err}"
        );
        let restored = find_hosted_session(&store, &["claude:ada"])
            .unwrap()
            .unwrap();
        assert_eq!(restored.status, STATUS_RUNNING);
        assert_eq!(
            restored.launch_permission,
            Some(LaunchPermission::Policy(web_deny_policy()))
        );
        let argv = last_argv(&fake);
        assert_carries_once(
            &argv,
            &web_deny_args(&env, "claude"),
            &format!("restore (host tier {host_tier})"),
        );
    }
}

/// The preset of `id` in `vendor`'s built-in catalog.
fn catalog_preset(vendor: &str, id: &str) -> PermissionPreset {
    catalog_presets(vendor)
        .into_iter()
        .find(|p| p.id == id)
        .unwrap_or_else(|| panic!("{vendor} offers no `{id}` preset"))
}

/// The per-session arguments of `preset` for `vendor` in the current launch form.
fn preset_args(vendor: &str, preset: &PermissionPreset) -> Vec<String> {
    let cv = vendor_of(vendor);
    compile_launch(
        cv,
        &fl_wire::vendor_adapter::launch_facts(cv, super::remote_control_enabled()),
        &LaunchPermission::from_preset(preset, Some(cv.default_auto_approval())),
    )
    .unwrap_or_else(|e| panic!("{vendor} {}: {e}", preset.id))
    .args()
    .to_vec()
}

fn remodel_to(
    store: &MemStore,
    env: &LifecycleEnv<'_>,
    from: &str,
    vendor: &str,
    caller: Caller,
) -> Result<RemodelResponse, LifecycleError> {
    let target = SessionTarget::resolve(store, from, None).unwrap();
    remodel_session(
        store,
        env,
        &target,
        &RemodelRequest {
            vendor: vendor.into(),
            ..RemodelRequest::default()
        },
        "owner",
        caller,
        |_| {},
    )
}

/// REQUIRED (review of #695): a Claude or Grok agent spun up with the catalog default
/// `workspace` (whose policy Codex, Muse and Antigravity cannot compile as Claude's catalog
/// resolves it) is remodelled to each of them: the remodel resolves `workspace` from the
/// target's catalog, so the spawned argv is exactly the target catalog's `workspace` compile,
/// with its own acknowledgement of the protected-path deny it cannot enforce. The new record
/// keeps the preset id, so the agent can follow it again.
#[test]
fn the_workspace_preset_follows_the_agent_to_every_vendor_by_id() {
    let fx = Fixture::new();
    let _remote = super::TestRemoteControl::set(true);
    for host_tier in [false, true] {
        let _registries = Registries::install(host_tier);
        for from in ["claude", "grok"] {
            let source = catalog_preset(from, "workspace");
            for to in ["codex", "muse", "antigravity"] {
                let what = format!("{from} -> {to} (host tier {host_tier})");
                // Before the fix, the stored source policy is what the remodel compiled, and the
                // target refuses it.
                assert!(
                    fl_wire::vendor_adapter::compile_launch_permission(
                        to,
                        &LaunchPermission::from_preset(&source, None),
                        None,
                        super::remote_control_enabled(),
                    )
                    .is_err(),
                    "{what}: the source policy compiles on the target"
                );
                let store = MemStore::default();
                let fake = FakeRuntime::default();
                let env = fake.env(fx.home.path());
                spin_up(
                    &store,
                    &env,
                    &preset_req("ada", from, &source),
                    "owner",
                    Caller::Owner,
                )
                .unwrap_or_else(|e| panic!("{what}: {e}"));
                let old = find_hosted_session(&store, &[&format!("{from}:ada")])
                    .unwrap()
                    .unwrap();
                assert_eq!(
                    old.permission_preset.as_deref(),
                    Some("workspace"),
                    "{what}"
                );
                assert!(!old.permission_preset_confirmed, "{what}");

                let out = remodel_to(&store, &env, &format!("{from}:ada"), to, Caller::Owner)
                    .unwrap_or_else(|e| panic!("{what}: {e}"));
                let target = catalog_preset(to, "workspace");
                assert_eq!(out.posture, target.posture, "{what}");
                let argv = last_argv(&fake);
                assert_carries_once(&argv, &preset_args(to, &target), &what);
                if to == "codex" {
                    assert!(argv.windows(2).any(|w| w == ["--remote", "unix://"]));
                    assert!(
                        !argv.iter().any(|arg| arg.contains("writable_roots")),
                        "{what}: {argv:?}"
                    );
                }
                let moved = find_hosted_session(&store, &[&format!("{to}:ada")])
                    .unwrap()
                    .unwrap();
                assert_eq!(
                    moved.launch_permission,
                    Some(LaunchPermission::from_preset(&target, None)),
                    "{what}"
                );
                assert_eq!(
                    moved.permission_preset.as_deref(),
                    Some("workspace"),
                    "{what}"
                );
                assert!(!moved.permission_preset_confirmed, "{what}");

                // And back: the source catalog's own `workspace` again.
                remodel_to(&store, &env, &format!("{to}:ada"), from, Caller::Owner)
                    .unwrap_or_else(|e| panic!("{what}, back: {e}"));
                assert_carries_once(&last_argv(&fake), &preset_args(from, &source), &what);
                let back = find_hosted_session(&store, &[&format!("{from}:ada")])
                    .unwrap()
                    .unwrap();
                assert_eq!(
                    back.launch_permission,
                    Some(LaunchPermission::from_preset(&source, None)),
                    "{what}"
                );
            }
        }
    }
}

/// A target whose catalog has no preset with the agent's id refuses the remodel (400) with an
/// error that names the id and the vendor; it never picks another preset. Nothing is launched
/// and the old session keeps running with its preset.
#[test]
fn a_target_without_the_preset_id_refuses_the_remodel() {
    let fx = Fixture::new();
    let _registries = Registries::install(true);
    for (from, id, to) in [
        ("claude", "ask", "codex"),
        ("claude", "ask", "antigravity"),
        ("grok", "read-only", "muse"),
    ] {
        let what = format!("{from} {id} -> {to}");
        assert!(catalog_presets(to).iter().all(|p| p.id != id), "{what}");
        let store = MemStore::default();
        let fake = FakeRuntime::default();
        let env = fake.env(fx.home.path());
        let preset = catalog_preset(from, id);
        spin_up(
            &store,
            &env,
            &preset_req("ada", from, &preset),
            "owner",
            Caller::Owner,
        )
        .unwrap_or_else(|e| panic!("{what}: {e}"));
        let launches = fake.launches.borrow().len();
        let err = remodel_to(&store, &env, &format!("{from}:ada"), to, Caller::Owner).unwrap_err();
        assert_eq!(err.status(), 400, "{what}: {err}");
        let msg = err.to_string();
        assert!(
            msg.contains(&format!("preset `{id}` cannot follow it to vendor `{to}`")),
            "{what}: {msg}"
        );
        assert_eq!(fake.launches.borrow().len(), launches, "{what}");
        let kept = find_hosted_session(&store, &[&format!("{from}:ada")])
            .unwrap()
            .unwrap();
        assert_eq!(kept.status, STATUS_RUNNING, "{what}");
        assert_eq!(kept.permission_preset.as_deref(), Some(id), "{what}");
        assert_eq!(
            kept.launch_permission,
            Some(LaunchPermission::from_preset(&preset, None)),
            "{what}"
        );
        assert!(
            find_hosted_session(&store, &[&format!("{to}:ada")])
                .unwrap()
                .is_none(),
            "{what}"
        );
    }
}

/// Full access needs the Owner's confirmation at spin-up, which the record stores: a remodel
/// (and so a balance switch) follows it to the target's `full-access` with that confirmation.
/// A target preset that needs confirmation the Owner never gave (here the Hub's cached Codex
/// catalog marks `workspace` so) refuses the remodel, for the Owner too: following a preset
/// never confirms one.
#[test]
fn a_preset_that_needs_confirmation_follows_only_with_the_owners_confirmation() {
    let fx = Fixture::new();
    let _registries = Registries::install(true);
    let store = MemStore::default();
    let fake = FakeRuntime::default();
    let env = fake.env(fx.home.path());
    let full = catalog_preset("claude", "full-access");
    assert!(full.requires_confirmation);
    spin_up(
        &store,
        &env,
        &preset_req("ada", "claude", &full),
        "owner",
        Caller::Owner,
    )
    .unwrap();
    let old = find_hosted_session(&store, &["claude:ada"])
        .unwrap()
        .unwrap();
    assert_eq!(old.permission_preset.as_deref(), Some("full-access"));
    assert!(old.permission_preset_confirmed);
    remodel_to(&store, &env, "claude:ada", "codex", Caller::Peer).unwrap();
    let target = catalog_preset("codex", "full-access");
    assert_carries_once(&last_argv(&fake), &preset_args("codex", &target), "full");
    let moved = find_hosted_session(&store, &["codex:ada"])
        .unwrap()
        .unwrap();
    assert_eq!(
        moved.launch_permission,
        Some(LaunchPermission::from_preset(&target, None))
    );
    assert_eq!(moved.permission_preset.as_deref(), Some("full-access"));
    assert!(moved.permission_preset_confirmed);

    // `workspace` needs no confirmation on Claude, but the cached Codex catalog asks for it.
    let cache = crate::vendors_api::CatalogCache::default();
    let mut codex = crate::vendors_api::built_in_catalog("codex").unwrap();
    for preset in &mut codex.permission_presets {
        if preset.id == "workspace" {
            preset.requires_confirmation = true;
        }
    }
    cache.seed("codex", codex, crate::vendors_api::At::now());
    let mut env = fake.env(fx.home.path());
    env.vendor_catalogs = Some(&cache);
    spin_up(
        &store,
        &env,
        &preset_req("bea", "claude", &catalog_preset("claude", "workspace")),
        "owner",
        Caller::Owner,
    )
    .unwrap();
    let launches = fake.launches.borrow().len();
    for caller in [Caller::Owner, Caller::Peer] {
        let err = remodel_to(&store, &env, "claude:bea", "codex", caller).unwrap_err();
        assert_eq!(err.status(), 400, "{err}");
        assert!(err.to_string().contains("needs confirmation"), "{err}");
    }
    assert_eq!(fake.launches.borrow().len(), launches);
    assert_eq!(
        find_hosted_session(&store, &["claude:bea"])
            .unwrap()
            .unwrap()
            .status,
        STATUS_RUNNING
    );
}

/// A relaunch on the same vendor (restart, and so a respawn; a same-vendor remodel) launches
/// the stored resolved permission, never the catalog's current preset: a changed cached catalog
/// does not change a running agent.
#[test]
fn a_same_vendor_relaunch_keeps_the_stored_permission_when_the_catalog_changes() {
    let fx = Fixture::new();
    let _registries = Registries::install(true);
    let store = MemStore::default();
    let fake = FakeRuntime::default();
    let workspace = catalog_preset("claude", "workspace");
    spin_up(
        &store,
        &fake.env(fx.home.path()),
        &preset_req("ada", "claude", &workspace),
        "owner",
        Caller::Owner,
    )
    .unwrap();
    let stored = LaunchPermission::from_preset(&workspace, None);
    let spun = last_argv(&fake);

    // The cached Claude catalog now has a different `workspace` (read only, no rules).
    let cache = crate::vendors_api::CatalogCache::default();
    let mut claude = crate::vendors_api::built_in_catalog("claude").unwrap();
    for preset in &mut claude.permission_presets {
        if preset.id == "workspace" {
            preset.posture = Posture::Plan;
            preset.rules = None;
        }
    }
    cache.seed("claude", claude, crate::vendors_api::At::now());
    let mut env = fake.env(fx.home.path());
    env.vendor_catalogs = Some(&cache);
    let expected = fl_wire::vendor_adapter::compile_launch_permission(
        "claude",
        &stored,
        env.auto_approval_for("claude"),
        super::remote_control_enabled(),
    )
    .unwrap()
    .args;
    assert_carries_once(&spun, &expected, "spin-up");

    let restarted = restart_hosted_session(&store, &env, "claude:ada", "owner").unwrap();
    assert_eq!(restarted.record.launch_permission.as_ref(), Some(&stored));
    assert_eq!(
        restarted.record.permission_preset.as_deref(),
        Some("workspace")
    );
    assert_carries_once(&last_argv(&fake), &expected, "restart");

    // A same-vendor remodel (a model change) keeps it too.
    let target = SessionTarget::resolve(&store, "claude:ada", None).unwrap();
    remodel_session(
        &store,
        &env,
        &target,
        &RemodelRequest {
            vendor: "claude".into(),
            model: Some("sonnet".into()),
            ..RemodelRequest::default()
        },
        "owner",
        Caller::Owner,
        |_| {},
    )
    .unwrap();
    let record = find_hosted_session(&store, &["claude:ada"])
        .unwrap()
        .unwrap();
    assert_eq!(record.launch_permission.as_ref(), Some(&stored));
    assert_eq!(record.permission_preset.as_deref(), Some("workspace"));
    assert_carries_once(&last_argv(&fake), &expected, "same-vendor remodel");
}

/// A record with no preset id (written before the field existed, or a posture change after a
/// preset spin-up) remodels as before: the stored permission is compiled for the target, so
/// Codex refuses Claude's `workspace` policy and the session stays. The JSON of such a record
/// round-trips without the new fields.
#[test]
fn a_record_without_a_preset_id_remodels_as_before() {
    let fx = Fixture::new();
    let _registries = Registries::install(true);
    let store = MemStore::default();
    let fake = FakeRuntime::default();
    let env = fake.env(fx.home.path());
    let workspace = catalog_preset("claude", "workspace");
    spin_up(
        &store,
        &env,
        &preset_req("ada", "claude", &workspace),
        "owner",
        Caller::Owner,
    )
    .unwrap();
    // The record as a Hub before this field wrote it.
    let mut record = find_hosted_session(&store, &["claude:ada"])
        .unwrap()
        .unwrap();
    let mut json = serde_json::to_value(&record).unwrap();
    assert_eq!(json["permission_preset"], "workspace");
    assert!(json.get("permission_preset_confirmed").is_none(), "{json}");
    json.as_object_mut().unwrap().remove("permission_preset");
    let older: HostedSessionRecord = serde_json::from_value(json).unwrap();
    assert_eq!(older.permission_preset, None);
    assert!(!older.permission_preset_confirmed);
    assert_eq!(older.launch_permission, record.launch_permission);
    let written = serde_json::to_value(&older).unwrap();
    assert!(written.get("permission_preset").is_none(), "{written}");
    assert!(
        written.get("permission_preset_confirmed").is_none(),
        "{written}"
    );
    record.permission_preset = None;
    assert_eq!(older, record);
    persist_hosted_session(&store, &older, "owner").unwrap();

    let launches = fake.launches.borrow().len();
    let err = remodel_to(&store, &env, "claude:ada", "codex", Caller::Owner).unwrap_err();
    assert_eq!(err.status(), 400, "{err}");
    assert!(!err.to_string().contains("cannot follow"), "{err}");
    assert_eq!(fake.launches.borrow().len(), launches);
    assert_eq!(
        find_hosted_session(&store, &["claude:ada"])
            .unwrap()
            .unwrap()
            .status,
        STATUS_RUNNING
    );

    // A posture change makes the permission no longer the preset: the id is dropped.
    let mut changed = find_hosted_session(&store, &["claude:ada"])
        .unwrap()
        .unwrap();
    changed.permission_preset = Some("workspace".into());
    changed.set_posture(Posture::Auto);
    assert_eq!(
        changed.permission_preset.as_deref(),
        Some("workspace"),
        "same posture"
    );
    changed.set_posture(Posture::AcceptEdits);
    assert_eq!(changed.permission_preset, None);
}

/// A policy (Advanced) spin-up stores no preset id; its remodel compiles the policy for the
/// target as before (`remodel_carries_the_stored_permission_or_refuses`).
#[test]
fn a_policy_spin_up_stores_no_preset_id() {
    let fx = Fixture::new();
    let _registries = Registries::install(true);
    let store = MemStore::default();
    let fake = FakeRuntime::default();
    let env = fake.env(fx.home.path());
    spin_up(
        &store,
        &env,
        &policy_req("ada", "claude"),
        "owner",
        Caller::Owner,
    )
    .unwrap();
    let record = find_hosted_session(&store, &["claude:ada"])
        .unwrap()
        .unwrap();
    assert_eq!(record.permission_preset, None);
    assert!(!record.permission_preset_confirmed);
    remodel_to(&store, &env, "claude:ada", "codex", Caller::Owner).unwrap();
    let moved = find_hosted_session(&store, &["codex:ada"])
        .unwrap()
        .unwrap();
    assert_eq!(
        moved.launch_permission,
        Some(LaunchPermission::Policy(web_deny_policy()))
    );
    assert_eq!(moved.permission_preset, None);
    assert_carries_once(&last_argv(&fake), &web_deny_args(&env, "codex"), "policy");
}

/// A cross-vendor remodel of a preset agent whose new runtime does not start restores the old
/// session with its own stored permission and its preset id, so it can follow again later.
#[test]
fn the_restore_after_a_failed_preset_remodel_keeps_the_preset_id() {
    let fx = Fixture::new();
    let _registries = Registries::install(true);
    let store = MemStore::default();
    let fake = FakeRuntime::default();
    let env = fake.env(fx.home.path());
    let workspace = catalog_preset("claude", "workspace");
    spin_up(
        &store,
        &env,
        &preset_req("ada", "claude", &workspace),
        "owner",
        Caller::Owner,
    )
    .unwrap();
    fake.fail_windows.borrow_mut().push("codex".into());
    let err = remodel_to(&store, &env, "claude:ada", "codex", Caller::Owner).unwrap_err();
    assert_eq!(err.status(), 502, "{err}");
    assert!(err.to_string().contains("restored on claude"), "{err}");
    let restored = find_hosted_session(&store, &["claude:ada"])
        .unwrap()
        .unwrap();
    assert_eq!(restored.status, STATUS_RUNNING);
    assert_eq!(
        restored.launch_permission,
        Some(LaunchPermission::from_preset(&workspace, None))
    );
    assert_eq!(restored.permission_preset.as_deref(), Some("workspace"));
    assert_carries_once(
        &last_argv(&fake),
        &preset_args("claude", &workspace),
        "restore",
    );
}

/// A cache whose `vendor` catalog is the built-in one with `change` applied to its
/// `full-access` preset (which still needs confirmation).
fn cache_with_changed_full_access(
    vendor: &str,
    change: impl Fn(&mut PermissionPreset),
) -> crate::vendors_api::CatalogCache {
    let cache = crate::vendors_api::CatalogCache::default();
    let mut catalog = crate::vendors_api::built_in_catalog(vendor).unwrap();
    let preset = catalog
        .permission_presets
        .iter_mut()
        .find(|p| p.id == "full-access")
        .unwrap_or_else(|| panic!("{vendor} offers no `full-access`"));
    change(preset);
    assert!(preset.requires_confirmation, "{vendor}");
    cache.seed(vendor, catalog, crate::vendors_api::At::now());
    cache
}

/// A change to a catalog preset.
type PresetChange = fn(&mut PermissionPreset);

/// Two changes to a target's `full-access` under the same id: each defines a permission the
/// Owner did not confirm.
fn full_access_changes() -> [(&'static str, PresetChange); 2] {
    [
        ("sandbox vendor-default", |p| {
            p.sandbox = SandboxChoice::VendorDefault;
        }),
        ("unenforced defaults acknowledged", |p| {
            p.unenforced_defaults = UnenforcedDefaults::Acknowledge;
        }),
    ]
}

/// Asserts that `persona` still runs on `vendor` and nothing new was launched.
fn assert_source_kept(store: &MemStore, fake: &FakeRuntime, launches: usize, session: &str) {
    assert_eq!(fake.launches.borrow().len(), launches, "{session}");
    let kept = find_hosted_session(store, &[session]).unwrap().unwrap();
    assert_eq!(kept.status, STATUS_RUNNING, "{session}");
}

/// REQUIRED (review of #700): the Owner's confirmation at spin-up authorizes the definition of
/// the preset the Owner confirmed, not its id. The record stores that definition
/// (`confirmed_permission`); a target `full-access` whose definition differs (a cached catalog
/// that leaves the vendor's sandbox on, or acknowledges unenforced defaults) is refused before
/// teardown, for the Owner and a Peer, and the source keeps running. The unchanged built-in
/// `full-access` (bypass, sandbox off, no rules, refuse) follows.
#[test]
fn a_confirmed_preset_follows_only_with_the_definition_the_owner_confirmed() {
    let fx = Fixture::new();
    let _registries = Registries::install(true);
    let full = catalog_preset("claude", "full-access");
    let confirmed = ConfirmedPermission::of(&full);
    for (what, change) in full_access_changes() {
        let store = MemStore::default();
        let fake = FakeRuntime::default();
        spin_up(
            &store,
            &fake.env(fx.home.path()),
            &preset_req("ada", "claude", &full),
            "owner",
            Caller::Owner,
        )
        .unwrap();
        let old = find_hosted_session(&store, &["claude:ada"])
            .unwrap()
            .unwrap();
        assert!(old.permission_preset_confirmed, "{what}");
        assert_eq!(old.confirmed_permission, Some(confirmed), "{what}");

        let cache = cache_with_changed_full_access("codex", change);
        let mut env = fake.env(fx.home.path());
        env.vendor_catalogs = Some(&cache);
        let launches = fake.launches.borrow().len();
        for caller in [Caller::Owner, Caller::Peer] {
            let err = remodel_to(&store, &env, "claude:ada", "codex", caller).unwrap_err();
            assert_eq!(err.status(), 400, "{what}: {err}");
            let msg = err.to_string();
            assert!(
                msg.contains("preset `full-access` cannot follow it to vendor `codex`"),
                "{what}: {msg}"
            );
            assert!(
                msg.contains("its permissions differ from what the Owner confirmed"),
                "{what}: {msg}"
            );
        }
        assert_source_kept(&store, &fake, launches, "claude:ada");
        assert!(
            find_hosted_session(&store, &["codex:ada"])
                .unwrap()
                .is_none(),
            "{what}"
        );

        // The built-in Codex `full-access` has the confirmed definition: it follows.
        remodel_to(
            &store,
            &fake.env(fx.home.path()),
            "claude:ada",
            "codex",
            Caller::Peer,
        )
        .unwrap_or_else(|e| panic!("{what}: {e}"));
        let moved = find_hosted_session(&store, &["codex:ada"])
            .unwrap()
            .unwrap();
        assert_eq!(moved.confirmed_permission, Some(confirmed), "{what}");
    }
}

/// A chained move compares each target with what the Owner confirmed at spin-up: the
/// definition is carried from the original record, never taken from an intermediate target.
/// Claude -> Codex -> Muse follows the unchanged built-in `full-access`, and keeps the original
/// definition; a Muse `full-access` with another definition is refused after the first move.
/// A stored definition that no longer matches (here rewritten on the intermediate record)
/// refuses the next move even though the target matches the intermediate permission.
#[test]
fn a_chained_move_keeps_comparing_with_the_original_confirmation() {
    let fx = Fixture::new();
    let _registries = Registries::install(true);
    let full = catalog_preset("claude", "full-access");
    let confirmed = ConfirmedPermission::of(&full);
    let store = MemStore::default();
    let fake = FakeRuntime::default();
    let env = fake.env(fx.home.path());
    spin_up(
        &store,
        &env,
        &preset_req("ada", "claude", &full),
        "owner",
        Caller::Owner,
    )
    .unwrap();
    remodel_to(&store, &env, "claude:ada", "codex", Caller::Owner).unwrap();

    // Codex -> Muse with a changed Muse `full-access`: refused, Codex keeps running.
    for (what, change) in full_access_changes() {
        let cache = cache_with_changed_full_access("muse", change);
        let mut cached = fake.env(fx.home.path());
        cached.vendor_catalogs = Some(&cache);
        let launches = fake.launches.borrow().len();
        let err = remodel_to(&store, &cached, "codex:ada", "muse", Caller::Peer).unwrap_err();
        assert_eq!(err.status(), 400, "{what}: {err}");
        assert!(
            err.to_string()
                .contains("its permissions differ from what the Owner confirmed"),
            "{what}: {err}"
        );
        assert_source_kept(&store, &fake, launches, "codex:ada");
    }

    // Codex -> Muse -> Claude with the built-in presets: each follows, with the original
    // definition carried unchanged.
    remodel_to(&store, &env, "codex:ada", "muse", Caller::Peer).unwrap();
    let muse = find_hosted_session(&store, &["muse:ada"]).unwrap().unwrap();
    assert_eq!(muse.permission_preset.as_deref(), Some("full-access"));
    assert_eq!(muse.confirmed_permission, Some(confirmed));
    assert_eq!(
        muse.launch_permission,
        Some(LaunchPermission::from_preset(
            &catalog_preset("muse", "full-access"),
            None
        ))
    );
    remodel_to(&store, &env, "muse:ada", "claude", Caller::Peer).unwrap();
    let back = find_hosted_session(&store, &["claude:ada"])
        .unwrap()
        .unwrap();
    assert_eq!(back.confirmed_permission, Some(confirmed));

    // The stored definition decides, not the permission the agent runs with now.
    let mut record = back;
    record.confirmed_permission = Some(ConfirmedPermission {
        sandbox: SandboxChoice::VendorDefault,
        ..confirmed
    });
    persist_hosted_session(&store, &record, "owner").unwrap();
    let launches = fake.launches.borrow().len();
    let err = remodel_to(&store, &env, "claude:ada", "codex", Caller::Owner).unwrap_err();
    assert_eq!(err.status(), 400, "{err}");
    assert!(
        err.to_string()
            .contains("its permissions differ from what the Owner confirmed"),
        "{err}"
    );
    assert_source_kept(&store, &fake, launches, "claude:ada");
}

/// A record written by the Hub of #695 before this field stores the Owner's confirmation as a
/// flag without the confirmed definition. Such a confirmation cannot be compared, so it
/// authorizes no target preset that needs confirmation: the remodel is refused before teardown
/// and says why. A preset that needs no confirmation still follows. The definition serializes
/// as its four fields and is absent when nothing was confirmed.
#[test]
fn a_record_with_only_the_confirmation_flag_does_not_follow_to_full_access() {
    let fx = Fixture::new();
    let _registries = Registries::install(true);
    let store = MemStore::default();
    let fake = FakeRuntime::default();
    let env = fake.env(fx.home.path());
    let full = catalog_preset("claude", "full-access");
    spin_up(
        &store,
        &env,
        &preset_req("ada", "claude", &full),
        "owner",
        Caller::Owner,
    )
    .unwrap();
    let record = find_hosted_session(&store, &["claude:ada"])
        .unwrap()
        .unwrap();
    let mut json = serde_json::to_value(&record).unwrap();
    assert_eq!(
        json["confirmed_permission"],
        serde_json::json!({
            "posture": "bypass",
            "sandbox": "off",
            "rules": null,
            "unenforced_defaults": "refuse",
        }),
        "{json}"
    );
    assert_eq!(json["permission_preset_confirmed"], true, "{json}");
    json.as_object_mut().unwrap().remove("confirmed_permission");
    let older: HostedSessionRecord = serde_json::from_value(json).unwrap();
    assert!(older.permission_preset_confirmed);
    assert_eq!(older.confirmed_permission, None);
    persist_hosted_session(&store, &older, "owner").unwrap();

    let launches = fake.launches.borrow().len();
    for caller in [Caller::Owner, Caller::Peer] {
        let err = remodel_to(&store, &env, "claude:ada", "codex", caller).unwrap_err();
        assert_eq!(err.status(), 400, "{err}");
        let msg = err.to_string();
        assert!(msg.contains("needs confirmation"), "{msg}");
        assert!(
            msg.contains("keeps the Owner's confirmation but not the permission it confirmed"),
            "{msg}"
        );
    }
    assert_source_kept(&store, &fake, launches, "claude:ada");

    // A preset that needs no confirmation follows without a stored definition.
    spin_up(
        &store,
        &env,
        &preset_req("bea", "claude", &catalog_preset("claude", "workspace")),
        "owner",
        Caller::Owner,
    )
    .unwrap();
    let bea = find_hosted_session(&store, &["claude:bea"])
        .unwrap()
        .unwrap();
    assert!(!bea.permission_preset_confirmed);
    assert_eq!(bea.confirmed_permission, None);
    assert!(
        serde_json::to_value(&bea)
            .unwrap()
            .get("confirmed_permission")
            .is_none()
    );
    remodel_to(&store, &env, "claude:bea", "codex", Caller::Peer).unwrap();
}
