//! FerroLoop catalog, hosted launch, and Doctor composition that depends on Core policy.

mod antigravity;
mod antigravity_acp;
mod catalog_common;
pub mod claude;
pub mod codex;
mod codex_catalog;
#[cfg(test)]
mod doctor;
mod grok;
mod local;
mod muse_catalog;

pub use antigravity_acp::{AntigravityAcpSessionDriver, AntigravityInteractiveSessionFactory};
pub use claude::{ClaudeHostAdapter, ClaudePostCompactionContext};
pub use codex::CodexHostAdapter;
pub use ferrohost_adapter_muse::prune_muse_restore_roster;

/// The native Muse catalog's effort lists and the terminal's accepted order.
/// The composition test in `fl-cli` checks them against Wire's launch choices.
#[doc(hidden)]
pub mod muse_wire_copies {
    pub use ferrohost_adapter_muse::{MUSE_BUILT_IN_EFFORTS, TIER_ORDER, WITHHELD_TIERS};
}

/// Local catalog model validation and Lemonade settings shared with the terminal adapters.
/// The composition test in `fl-cli` checks that the catalog and Wire still agree.
/// The Ollama CLI owns its server setting and default port.
#[doc(hidden)]
pub mod local_wire_copies {
    /// Ollama catalog settings and model validation.
    pub mod ollama {
        pub use ferrohost_adapter_local::ollama::{DEFAULT_PORT, HOST_VAR, launchable};
    }
    /// Lemonade catalog settings and model validation.
    pub mod lemonade {
        pub use ferrohost_adapter_local::lemonade::{
            DEFAULT_HOST, DEFAULT_PORT, HOST_VARS, PORT_VARS, launchable,
        };
    }
}

use std::sync::Arc;

use ferrohost_adapter_antigravity::HostedAntigravityAdapter;
use ferrohost_adapter_claude::HostedClaudeAdapter;
use ferrohost_adapter_codex::HostedCodexAdapter;
use ferrohost_contracts::HostedPermissionFallback;
use fl_core::permissions::{Transport, Vendor, VendorFacts, compile_posture};
use fl_core::vendor_adapter::{
    CatalogRegistry, InteractiveSessionProtocol, InteractiveSessionRegistry,
};
use fl_core::{VendorAdapterError, VendorHostAdapterRegistry, VendorVersionRegistry};

const CLAUDE_PERMISSION_FALLBACK: HostedPermissionFallback =
    |posture, reviewer| compile_legacy_host_permissions(Vendor::Claude, posture, reviewer);
const CODEX_PERMISSION_FALLBACK: HostedPermissionFallback =
    |posture, reviewer| compile_legacy_host_permissions(Vendor::Codex, posture, reviewer);

fn compile_legacy_host_permissions(
    vendor: Vendor,
    posture: fl_core::permissions::Posture,
    auto_approval: Option<fl_core::permissions::AutoApproval>,
) -> Result<Vec<String>, VendorAdapterError> {
    let auto_approval = auto_approval.unwrap_or_else(|| vendor.default_auto_approval());
    compile_posture(
        vendor,
        &VendorFacts::new(Transport::Pty),
        posture,
        auto_approval,
    )
    .map(|plan| plan.launch_args)
    .map_err(|e| VendorAdapterError::PermissionRefused {
        vendor: vendor.as_str().to_owned(),
        reason: format!("posture: {e}"),
    })
}

/// Compose the native hosted adapters with FerroLoop's legacy permission compiler.
pub fn default_vendor_host_adapter_registry() -> VendorHostAdapterRegistry {
    let registry = VendorHostAdapterRegistry::new();
    registry.register(Arc::new(HostedAntigravityAdapter::new(
        |posture, reviewer| compile_legacy_host_permissions(Vendor::Antigravity, posture, reviewer),
    )));
    registry.register(Arc::new(HostedClaudeAdapter::new(
        CLAUDE_PERMISSION_FALLBACK,
    )));
    registry.register(Arc::new(HostedCodexAdapter::new(CODEX_PERMISSION_FALLBACK)));
    registry
}

/// Compose the version adapters separately from the hosted session operation adapters.
pub fn default_vendor_version_registry() -> VendorVersionRegistry {
    let mut registry = VendorVersionRegistry::default();
    registry.register(ferrohost_adapter_antigravity::AntigravityVersionAdapter);
    registry.register(claude::version_adapter());
    registry.register(ferrohost_adapter_codex::CodexVersionAdapter);
    registry.register(ferrohost_adapter_grok::GrokVersionAdapter);
    registry.register(ferrohost_adapter_muse::MuseVersionAdapter);
    registry
}

/// Compose the catalog adapters that the Hub serves at `GET /api/v1/vendors` (#635 phase 2).
pub fn default_catalog_registry() -> CatalogRegistry {
    let mut registry = CatalogRegistry::default();
    registry.register(Arc::new(antigravity::AntigravityCatalogAdapter));
    registry.register(Arc::new(claude::ClaudeHostAdapter::new()));
    registry.register(Arc::new(codex_catalog::CodexCatalogAdapter::default()));
    registry.register(Arc::new(grok::GrokCatalogAdapter::default()));
    registry.register(Arc::new(local::LocalCatalogAdapter::default()));
    registry.register(Arc::new(muse_catalog::MuseCatalogAdapter::default()));
    registry
}

/// Compose the interactive session factories (starting with opt-in Antigravity ACP) for
/// dependency-inverted installation into `fl-hub` at `fl-cli`.
pub fn default_interactive_session_registry() -> InteractiveSessionRegistry {
    let registry = InteractiveSessionRegistry::new();
    registry.register(
        InteractiveSessionProtocol::AcpV1Stdio,
        Arc::new(AntigravityInteractiveSessionFactory::new()),
    );
    registry
}

#[cfg(test)]
mod host_registry_tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::{
        ClaudeHostAdapter, CodexHostAdapter, HostedClaudeAdapter, HostedCodexAdapter,
        default_vendor_host_adapter_registry,
    };
    use fl_core::permissions::{AutoApproval, Posture};
    use fl_core::vendor_adapter::{
        AdapterIdentityBinding, AttachOrResumeRequest, Launch, TeardownTarget, VendorAdapterError,
        VendorHostAdapter, VendorLaunchRequest,
    };

    fn binding() -> AdapterIdentityBinding {
        AdapterIdentityBinding::new("test:ferris", 1, "Ferris.test", None)
    }

    fn launch_request(home: &std::path::Path) -> VendorLaunchRequest {
        VendorLaunchRequest {
            binding: binding(),
            persona: "ferris".into(),
            model: None,
            thinking_effort: None,
            initial_prompt: "hello".into(),
            cwd: Some(home.to_path_buf()),
            home_dir: Some(home.to_path_buf()),
            remote_control: false,
            posture: Posture::Auto,
            auto_approval: None,
            permission_args: None,
        }
    }

    #[test]
    fn native_antigravity_launch_and_exact_resume_are_composed() {
        let registry = default_vendor_host_adapter_registry();
        let adapter = registry.lookup("antigravity").expect("hosted adapter");
        let home = tempfile::tempdir().unwrap();
        let mut request = launch_request(home.path());
        request.model = Some("gemini-3-pro".into());
        request.thinking_effort = Some("high".into());
        request.permission_args = Some(vec!["--mode".into(), "plan".into()]);
        let plan = adapter.prepare_launch(&request).unwrap();
        assert_eq!(plan.permission_args, ["--mode", "plan"]);
        assert_eq!(
            &plan.argv[1..],
            [
                "--mode",
                "plan",
                "--model",
                "gemini-3-pro-high",
                "--prompt-interactive",
                "hello"
            ]
        );
        assert!(
            plan.env
                .contains(&("AGY_CLI_DISABLE_AUTO_UPDATE".into(), "true".into()))
        );

        let native = "998c31bd-a70a-4224-b380-38d19042a0bc";
        let mut resume =
            AttachOrResumeRequest::new(binding().with_vendor_session_id(native), native);
        resume.permission_args = Some(vec![]);
        resume.remote_control = false;
        let plan = adapter.prepare_resume(&resume).unwrap();
        assert_eq!(&plan.argv[1..], ["--conversation", native]);
        resume.vendor_session_id = "998c31bd-a70a-4224-b380-38d19042a0bd".into();
        assert!(adapter.prepare_resume(&resume).is_err());
    }

    #[test]
    fn default_host_registry_preserves_literal_permission_plans_and_refusal_order() {
        struct Case<'a> {
            vendor: &'static str,
            compatibility: &'a dyn VendorHostAdapter,
            legacy_args: &'static [&'static str],
            unsupported_reviewer: AutoApproval,
            refusal: &'static str,
        }

        let registry = default_vendor_host_adapter_registry();
        let tmp = tempfile::TempDir::new().unwrap();
        let claude = ClaudeHostAdapter;
        let codex = CodexHostAdapter::with_rpc_timeout(std::time::Duration::from_millis(25));
        let cases = [
            Case {
                vendor: "claude",
                compatibility: &claude,
                legacy_args: &["--permission-mode", "auto"],
                unsupported_reviewer: AutoApproval::AskHuman,
                refusal: "posture: Claude does not support auto_approval `ask-human` (supported: native)",
            },
            Case {
                vendor: "codex",
                compatibility: &codex,
                legacy_args: &["--approve-for-me"],
                unsupported_reviewer: AutoApproval::Native,
                refusal: "posture: Codex does not support auto_approval `native` (supported: vendor-reviewer, ask-human)",
            },
        ];
        for Case {
            vendor,
            compatibility,
            legacy_args,
            unsupported_reviewer,
            refusal,
        } in cases
        {
            let adapter = registry.lookup(vendor).unwrap();
            let mut request = launch_request(tmp.path());
            let plan = adapter.prepare_launch(&request).unwrap();
            assert_eq!(plan.permission_args, legacy_args);
            assert_eq!(plan, compatibility.prepare_launch(&request).unwrap());

            request.auto_approval = Some(unsupported_reviewer);
            request.permission_args = Some(vec!["--caller-flag".into(), "literal".into()]);
            let plan = adapter.prepare_launch(&request).unwrap();
            assert_eq!(plan.permission_args, ["--caller-flag", "literal"]);
            assert_eq!(&plan.argv[1..], ["--caller-flag", "literal", "hello"]);
            assert_eq!(plan, compatibility.prepare_launch(&request).unwrap());

            request.permission_args = Some(Vec::new());
            let plan = adapter.prepare_launch(&request).unwrap();
            assert!(plan.permission_args.is_empty());
            assert_eq!(&plan.argv[1..], ["hello"]);
            assert_eq!(plan, compatibility.prepare_launch(&request).unwrap());

            request.model = Some("invalid model".into());
            assert!(matches!(
                adapter.prepare_launch(&request),
                Err(VendorAdapterError::InvalidConfig { .. })
            ));
            request.permission_args = None;
            let expected = VendorAdapterError::PermissionRefused {
                vendor: vendor.into(),
                reason: refusal.into(),
            };
            assert_eq!(adapter.prepare_launch(&request), Err(expected.clone()));
            assert_eq!(compatibility.prepare_launch(&request), Err(expected));
        }

        let mut resume = AttachOrResumeRequest::new(binding(), " ");
        resume.auto_approval = Some(AutoApproval::AskHuman);
        let adapter = registry.lookup("claude").unwrap();
        assert_eq!(
            adapter.prepare_resume(&resume),
            Err(VendorAdapterError::PermissionRefused {
                vendor: "claude".into(),
                reason:
                    "posture: Claude does not support auto_approval `ask-human` (supported: native)"
                        .into(),
            }),
        );
        resume.permission_args = Some(Vec::new());
        assert_eq!(
            adapter.prepare_resume(&resume),
            Err(VendorAdapterError::MissingSessionIdentity {
                vendor: "claude".into(),
                reason: concat!(
                    "Claude `prepare_resume` requires an explicit vendor_session_id; ",
                    "--continue and newest-by-mtime fallback are forbidden",
                )
                .into(),
            }),
        );
    }

    #[test]
    fn native_hosts_invoke_the_injected_compiler_only_once_for_absent_args() {
        static CALLS: AtomicUsize = AtomicUsize::new(0);
        fn fallback(
            posture: Posture,
            reviewer: Option<AutoApproval>,
        ) -> Result<Vec<String>, VendorAdapterError> {
            assert_eq!(posture, Posture::Bypass);
            assert_eq!(reviewer, Some(AutoApproval::AskHuman));
            CALLS.fetch_add(1, Ordering::Relaxed);
            Ok(vec!["--injected".into()])
        }

        let claude = HostedClaudeAdapter::new(fallback);
        let codex = HostedCodexAdapter::new(fallback);
        let tmp = tempfile::TempDir::new().unwrap();
        let mut request = launch_request(tmp.path());
        request.posture = Posture::Bypass;
        request.auto_approval = Some(AutoApproval::AskHuman);
        for adapter in [&claude as &dyn VendorHostAdapter, &codex] {
            for args in [vec![], vec!["--explicit".into()]] {
                request.permission_args = Some(args.clone());
                assert_eq!(
                    adapter.prepare_launch(&request).unwrap().permission_args,
                    args
                );
            }
            assert_eq!(CALLS.swap(0, Ordering::Relaxed), 0);
            request.permission_args = None;
            assert_eq!(
                adapter.prepare_launch(&request).unwrap().permission_args,
                ["--injected"],
            );
            assert_eq!(CALLS.swap(0, Ordering::Relaxed), 1);
        }

        let id = "550e8400-e29b-41d4-a716-446655440000";
        let mut resume = AttachOrResumeRequest::new(binding().with_vendor_session_id(id), id);
        resume.posture = Posture::Bypass;
        resume.auto_approval = Some(AutoApproval::AskHuman);
        resume.permission_args = Some(Vec::new());
        assert!(
            claude
                .prepare_resume(&resume)
                .unwrap()
                .permission_args
                .is_empty()
        );
        assert_eq!(CALLS.swap(0, Ordering::Relaxed), 0);
        resume.permission_args = None;
        assert_eq!(
            claude.prepare_resume(&resume).unwrap().permission_args,
            ["--injected"]
        );
        assert_eq!(CALLS.swap(0, Ordering::Relaxed), 1);
        resume.binding = binding();
        assert!(matches!(
            codex.prepare_resume(&resume),
            Err(VendorAdapterError::MissingSessionIdentity { .. })
        ));
        assert_eq!(CALLS.swap(0, Ordering::Relaxed), 0);
        let thread = "019df4e5-99d9-727b-926d-5b4c819270b7";
        let mut resume =
            AttachOrResumeRequest::new(binding().with_vendor_session_id(thread), thread);
        resume.posture = Posture::Bypass;
        resume.auto_approval = Some(AutoApproval::AskHuman);
        assert_eq!(
            codex.prepare_resume(&resume).unwrap().permission_args,
            ["--injected"]
        );
        assert_eq!(CALLS.swap(0, Ordering::Relaxed), 1);
        resume.permission_args = Some(vec![]);
        assert_eq!(
            codex.prepare_resume(&resume).unwrap(),
            CodexHostAdapter::new().prepare_resume(&resume).unwrap()
        );
        assert_eq!(CALLS.swap(0, Ordering::Relaxed), 0);
    }

    fn assert_overridden<T: std::fmt::Debug>(
        vendor: &str,
        operation: &str,
        result: &Result<T, VendorAdapterError>,
    ) {
        if let Err(VendorAdapterError::Unsupported { operation: op, .. }) = result {
            assert_ne!(
                op, operation,
                "host adapter `{vendor}` must override `{operation}`: {result:?}"
            );
        }
    }

    /// `prepare_launch` and `archive` default to `Unsupported` in `ferrohost-contracts`. A host
    /// adapter that forgets them still compiles, and the Hub then silently falls back to the CLI
    /// tier. Any error other than that default is fine here; only the override is checked.
    #[test]
    fn every_registered_host_adapter_overrides_prepare_launch_and_archive() {
        let registry = default_vendor_host_adapter_registry();
        let adapters = registry.adapters();
        assert!(!adapters.is_empty(), "default host registry is empty");

        for adapter in adapters {
            let vendor = adapter.vendor_id().to_string();
            let tmp = tempfile::TempDir::new().unwrap();

            let launch = adapter.prepare_launch(&launch_request(tmp.path()));
            assert_overridden(&vendor, "prepare_launch", &launch);

            // No session ID: every real `archive` refuses before touching the file system or a
            // control socket, so this call has no side effects.
            let archive = adapter.archive(&TeardownTarget {
                binding: binding(),
                vendor_session_id: None,
                control_endpoint: None,
                home_dir: Some(tmp.path().to_path_buf()),
            });
            assert_overridden(&vendor, "archive", &archive);
        }
    }
}

#[cfg(test)]
mod version_evidence_tests {
    use super::default_vendor_version_registry;
    use std::fs;
    use std::path::{Path, PathBuf};

    fn executable(root: &Path, relative: &str) -> PathBuf {
        let path = root.join(relative);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, []).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
        }
        path
    }

    #[test]
    fn startup_update_policy_overrides_existing_values_and_is_idempotent() {
        let registry = default_vendor_version_registry();
        for (binary, key, value) in [
            ("agy", "AGY_CLI_DISABLE_AUTO_UPDATE", "true"),
            ("grok", "GROK_DISABLE_AUTOUPDATER", "1"),
            ("muse", "MUSE_NO_AUTO_UPDATE", "1"),
        ] {
            let adapter = registry.lookup_by_binary_name(binary).unwrap();
            let mut argv = vec![binary.into(), "--version".into()];
            let mut env = vec![
                (key.into(), "0".into()),
                ("TERM".into(), "xterm".into()),
                (key.into(), "false".into()),
            ];
            for _ in 0..2 {
                adapter.apply_cli_update_policy(&mut argv, &mut env);
            }
            assert_eq!(argv, [binary, "--version"]);
            assert_eq!(
                env,
                [("TERM".into(), "xterm".into()), (key.into(), value.into())]
            );
        }
        let adapter = registry.lookup("claude").unwrap();
        let mut argv = vec!["/some/install/claude".into(), "--version".into()];
        let mut env = vec![
            ("DISABLE_AUTOUPDATER".into(), "0".into()),
            ("TERM".into(), "xterm".into()),
        ];
        for _ in 0..2 {
            adapter.apply_cli_update_policy(&mut argv, &mut env);
        }
        assert_eq!(
            argv,
            [
                "/some/install/claude",
                "--settings",
                r#"{"env":{"DISABLE_AUTOUPDATER":"1"}}"#,
                "--version",
            ]
        );
        assert_eq!(
            env,
            [
                ("TERM".into(), "xterm".into()),
                ("DISABLE_AUTOUPDATER".into(), "1".into())
            ]
        );

        let adapter = registry.lookup("codex").unwrap();
        let mut argv = [
            "/some/install/codex",
            "--config",
            "check_for_update_on_startup=true",
            "-c",
            "model_reasoning_effort=high",
            "--config=check_for_update_on_startup=true",
            "-ccheck_for_update_on_startup = true",
            "--",
            "--config=check_for_update_on_startup=true",
        ]
        .map(str::to_owned)
        .to_vec();
        let mut env = Vec::new();
        for _ in 0..2 {
            adapter.apply_cli_update_policy(&mut argv, &mut env);
        }
        assert_eq!(
            argv,
            [
                "/some/install/codex",
                "-c",
                "check_for_update_on_startup=false",
                "-c",
                "model_reasoning_effort=high",
                "--",
                "--config=check_for_update_on_startup=true",
            ]
        );
        assert!(env.is_empty());
    }

    #[test]
    fn claude_update_policy_leaves_a_settings_file_alone() {
        let adapter = default_vendor_version_registry();
        let adapter = adapter.lookup("claude").unwrap();
        let apply = |argv: &[&str]| {
            let mut argv = argv.iter().map(|arg| arg.to_string()).collect::<Vec<_>>();
            let mut env = Vec::new();
            adapter.apply_cli_update_policy(&mut argv, &mut env);
            assert_eq!(env, [("DISABLE_AUTOUPDATER".into(), "1".into())]);
            argv
        };
        let ours = r#"{"env":{"DISABLE_AUTOUPDATER":"1"}}"#;
        for argv in [
            &[
                "claude",
                "--model",
                "opus",
                "--settings",
                "/team/settings.json",
            ][..],
            &["claude", "--settings=/team/settings.json", "auth", "status"],
        ] {
            assert_eq!(apply(argv), argv);
        }
        // An inline JSON `--settings` gets the hosted settings merged into it: still one.
        assert_eq!(
            apply(&["claude", "--settings={}", "auth", "status"]),
            ["claude", "--settings", ours, "auth", "status"]
        );
        // Arguments after `--` are not options and are never changed.
        assert_eq!(
            apply(&["claude", "--", "--settings", "x"]),
            ["claude", "--settings", ours, "--", "--settings", "x"]
        );
        assert_eq!(apply(&["claude"]), ["claude", "--settings", ours]);
        // Only `--settings` itself counts, not another flag that starts with it.
        assert_eq!(
            apply(&["claude", "--settings-file", "x"]),
            ["claude", "--settings", ours, "--settings-file", "x"]
        );
        assert!(apply(&[]).is_empty());
    }

    /// A Claude preset with rules launches with one `--settings` that carries both the
    /// permission rules and the hosted update settings (#667); the update policy merges them,
    /// idempotently, and a launch whose settings disagree with the hosted ones is refused.
    #[test]
    fn claude_update_policy_merges_into_a_preset_settings_argument() {
        use fl_core::permissions::{LaunchPermission, Transport, Vendor, VendorFacts};
        let registry = default_vendor_version_registry();
        let adapter = registry.lookup("claude").unwrap();
        let preset = crate::catalog_common::default_presets(Vendor::Claude)
            .into_iter()
            .find(|p| p.rules.is_some())
            .expect("a Claude preset with rules");
        let compiled = fl_core::permissions::compile_launch(
            Vendor::Claude,
            &VendorFacts::new(Transport::Pty),
            &LaunchPermission::from_preset(&preset, None),
        )
        .unwrap();
        let rules = compiled.args().to_vec();
        assert!(rules.iter().any(|a| a == "--settings"), "{rules:?}");
        let mut argv: Vec<String> = std::iter::once("claude".to_owned())
            .chain(rules.iter().cloned())
            .chain([
                "--model".to_owned(),
                "opus".to_owned(),
                "Hydrate".to_owned(),
            ])
            .collect();
        assert_eq!(adapter.check_cli_update_policy(&argv), Ok(()));
        let mut env = Vec::new();
        adapter.apply_cli_update_policy(&mut argv, &mut env);
        let once = argv.clone();
        adapter.apply_cli_update_policy(&mut argv, &mut env);
        assert_eq!(argv, once);
        assert_eq!(argv.iter().filter(|a| *a == "--settings").count(), 1);
        let at = argv.iter().position(|a| a == "--settings").unwrap();
        let settings: serde_json::Value = serde_json::from_str(&argv[at + 1]).unwrap();
        assert_eq!(settings["env"]["DISABLE_AUTOUPDATER"], "1", "{settings}");
        let rules_at = rules.iter().position(|a| a == "--settings").unwrap();
        let compiled_settings: serde_json::Value =
            serde_json::from_str(&rules[rules_at + 1]).unwrap();
        assert_eq!(settings["permissions"], compiled_settings["permissions"]);
        assert!(settings["permissions"].is_object(), "{settings}");
        // Everything else is where it was.
        assert_eq!(argv.len(), 1 + rules.len() + 3);
        assert_eq!(&argv[argv.len() - 3..], ["--model", "opus", "Hydrate"]);

        // A disagreeing value is refused, never overwritten; the policy leaves it alone.
        let conflicting = vec![
            "claude".to_owned(),
            "--settings".to_owned(),
            r#"{"env":{"DISABLE_AUTOUPDATER":"0"}}"#.to_owned(),
        ];
        let err = adapter.check_cli_update_policy(&conflicting).unwrap_err();
        assert!(err.contains("DISABLE_AUTOUPDATER"), "{err}");
        let mut argv = conflicting.clone();
        adapter.apply_cli_update_policy(&mut argv, &mut Vec::new());
        assert_eq!(argv, conflicting);
        // A settings file, or no settings, is no conflict.
        for argv in [
            &["claude", "--settings", "/team/settings.json"][..],
            &["claude", "--model", "opus"],
        ] {
            let argv: Vec<String> = argv.iter().map(|a| a.to_string()).collect();
            assert_eq!(adapter.check_cli_update_policy(&argv), Ok(()));
        }
    }

    #[test]
    fn claude_public_update_policy_matches_the_stock_registry() {
        use crate::claude::{CLAUDE_HOSTED_SETTINGS, ClaudeHostAdapter, merge_hosted_settings};
        use fl_core::VendorVersionAdapter;

        let registry = default_vendor_version_registry();
        let registered = registry.lookup("claude").unwrap();
        let host = ClaudeHostAdapter::new();
        let mut initial = ["claude", "--settings={}"].map(str::to_owned).to_vec();
        let mut options = initial[1..].to_vec();
        assert_eq!(merge_hosted_settings(&mut options), Ok(true));
        assert_eq!(options, ["--settings", CLAUDE_HOSTED_SETTINGS]);

        let mut registered_argv = initial.clone();
        let mut registered_env = Vec::new();
        registered.apply_cli_update_policy(&mut registered_argv, &mut registered_env);
        let mut host_env = Vec::new();
        host.apply_cli_update_policy(&mut initial, &mut host_env);
        assert_eq!(registered_argv[1..], options);
        assert_eq!((initial, host_env), (registered_argv, registered_env));

        let conflict = r#"--settings={"env":{"DISABLE_AUTOUPDATER":"0"}}"#;
        let conflicting = ["claude", conflict].map(str::to_owned).to_vec();
        let mut options = conflicting[1..].to_vec();
        let error = registered
            .check_cli_update_policy(&conflicting)
            .unwrap_err();
        assert!(error.starts_with("the launch settings disagree with the hosted settings: "));
        assert_eq!(
            host.check_cli_update_policy(&conflicting),
            Err(error.clone())
        );
        assert_eq!(merge_hosted_settings(&mut options), Err(error));
    }

    #[test]
    fn recognizes_versioned_native_executable_paths() {
        let root = tempfile::tempdir().unwrap();
        let registry = default_vendor_version_registry();
        for (vendor, path, version) in [
            ("claude", ".local/share/claude/versions/2.1.332", "2.1.332"),
            (
                "codex",
                "packages/standalone/releases/0.172.0-beta.2-x86_64-unknown-linux-musl/bin/codex",
                "0.172.0-beta.2",
            ),
            ("grok", ".grok/downloads/grok-1.0.92-linux-x86_64", "1.0.92"),
            (
                "muse",
                ".local/bin/muse-bin-1.4.25-R9361.1",
                "1.4.25-R9361.1",
            ),
        ] {
            let path = executable(root.path(), path);
            let adapter = registry.lookup(vendor).unwrap();
            assert_eq!(
                adapter.version_from_executable(&path).as_deref(),
                Some(version)
            );
        }
        let opaque = executable(root.path(), ".local/bin/agy");
        let adapter = registry.lookup("antigravity").unwrap();
        assert_eq!(adapter.version_from_executable(&opaque), None);
        assert!(registry.lookup("unknown").is_none());
    }

    #[test]
    fn muse_launcher_needs_current_metadata_and_its_matching_executable() {
        let root = tempfile::tempdir().unwrap();
        let registry = default_vendor_version_registry();
        let adapter = registry.lookup("muse").unwrap();
        let launcher = executable(root.path(), "muse");
        fs::write(
            &launcher,
            r#"#!/usr/bin/env bash
set -euo pipefail

channel="${MUSE_CHANNEL:-muse-stable}"
channel_url="https://api.meta.ai/muse-code/channels/$channel"

resolve_install_dir() {
  parent_directory "$(resolve_self)"
}

active_binary() {
  local dir="$1"
  local version
  version=""
  [[ ! -r "$dir/.muse-version" ]] || version="$(<"$dir/.muse-version")"
  [[ "$version" =~ $version_pattern ]] || return 1
  printf '%s/muse-bin-%s\n' "$dir" "$version"
}

main() {
  dir="$(resolve_install_dir)"
  binary="$(active_binary "$dir" 2>/dev/null || true)"
  exec "$binary" "$@"
}

main "$@"
"#,
        )
        .unwrap();
        let state = root.path().join(".muse-version");
        executable(root.path(), "muse-bin-1.4.26-R9999.1");
        fs::write(&state, "1.4.25-R9361.1\n").unwrap();
        assert_eq!(adapter.version_from_executable(&launcher), None);

        executable(root.path(), "muse-bin-1.4.25-R9361.1");
        assert_eq!(
            adapter.version_from_executable(&launcher).as_deref(),
            Some("1.4.25-R9361.1")
        );
        // The launcher marker is never read through a symbolic link.
        #[cfg(unix)]
        {
            let elsewhere = root.path().join("elsewhere-version");
            fs::rename(&state, &elsewhere).unwrap();
            std::os::unix::fs::symlink(&elsewhere, &state).unwrap();
            assert_eq!(adapter.version_from_executable(&launcher), None);
            fs::remove_file(&state).unwrap();
        }
        fs::write(&state, "1.4.25-R9361.1\n".repeat(128)).unwrap();
        assert_eq!(adapter.version_from_executable(&launcher), None);
    }

    #[test]
    fn muse_override_with_stale_launcher_metadata_has_no_version() {
        let root = tempfile::tempdir().unwrap();
        let registry = default_vendor_version_registry();
        let adapter = registry.lookup("muse").unwrap();
        let override_path = executable(root.path(), "muse");
        fs::write(
            &override_path,
            "#!/usr/bin/env bash\nexec /other/muse \"$@\"\n",
        )
        .unwrap();
        fs::write(root.path().join(".muse-version"), "1.4.25-R9361.1\n").unwrap();
        let runtime = executable(root.path(), "muse-bin-1.4.25-R9361.1");

        assert_eq!(adapter.version_from_executable(&override_path), None);
        assert_eq!(
            adapter.version_from_executable(&runtime).as_deref(),
            Some("1.4.25-R9361.1")
        );
    }

    #[test]
    fn codex_daemon_uses_the_observed_release_path() {
        let root = tempfile::tempdir().unwrap();
        let registry = default_vendor_version_registry();
        let adapter = registry.lookup("codex").unwrap();
        let observed = executable(
            root.path(),
            "packages/app-server-daemon/releases/0.167.0-aarch64-apple-darwin/bin/codex",
        );
        executable(
            root.path(),
            "packages/app-server-daemon/releases/0.172.0-aarch64-apple-darwin/bin/codex",
        );
        let current = executable(root.path(), "packages/app-server-daemon/current/bin/codex");
        assert_eq!(
            adapter.daemon_version_from_executable(&observed).as_deref(),
            Some("0.167.0")
        );
        assert_eq!(adapter.version_from_executable(&observed), None);
        assert_eq!(adapter.daemon_version_from_executable(&current), None);
    }
}
