//! Native terminal plans. ACP sessions have a separate identity and transport.

use ferrohost_antigravity_model_evidence::{
    DEFAULT_EFFORT, MEDIUM_ONLY_MODEL, has_double_thinking_suffix, is_unsuffixed_model,
    split_agy_thinking_suffix,
};
use ferrohost_antigravity_route_evidence::VENDOR_ID;
use ferrohost_contracts::{
    Adapter, AttachOrResumeRequest, ConfigEffectiveScope, Doctor, HostedPermissionFallback, Launch,
    LaunchSpec, Session, TeardownOutcome, TeardownTarget, TerminalLaunch, VendorAdapterError,
    VendorConfigSpec, VendorHostAdapter, VendorLaunchPlan, VendorLaunchRequest,
    argv::{is_plain_model_id, positional_prompt_argument},
    interactive::{
        InteractiveOperation, InteractiveResume, Qualification, exact_resume_id, require_operation,
    },
    resolve_hosted_permission_args,
};
use std::path::Path;

use crate::{AntigravityTerminalAdapter, AntigravityVersionAdapter, cli_models};

// A syntax-fixture refresh alone must not extend the resume allowlist. The
// native resume and registration tests cover this specific launch contract.
const RESUME_RELEASES: &[Qualification] = &[Qualification {
    version: "1.6.4",
    operations: &[InteractiveOperation::Resume],
}];

/// A native terminal registration, never an ACP endpoint or session handle.
struct NativeConversationId<'a>(&'a str);

impl<'a> NativeConversationId<'a> {
    fn from_request(request: &'a AttachOrResumeRequest) -> Result<Self, VendorAdapterError> {
        let missing = || VendorAdapterError::MissingSessionIdentity {
            vendor: VENDOR_ID.into(),
            reason: "resume requires the exact bound native conversation UUID".into(),
        };
        let id = exact_resume_id(request).map_err(|_| missing())?;
        // The interactive CLI takes a conversation UUID. Do not accept a persona,
        // a project name, a relative selector, or a request to resume the latest.
        if request.control_endpoint.is_some()
            || id.len() != 36
            || !id.bytes().enumerate().all(|(i, b)| match i {
                8 | 13 | 18 | 23 => b == b'-',
                _ => b.is_ascii_hexdigit() && !b.is_ascii_uppercase(),
            })
            || !id.bytes().any(|b| b != b'-' && b != b'0')
        {
            return Err(missing());
        }
        Ok(Self(id))
    }
}

#[derive(Debug, Clone, Copy)]
pub struct HostedAntigravityAdapter {
    fallback: HostedPermissionFallback,
}

impl HostedAntigravityAdapter {
    pub const fn new(fallback: HostedPermissionFallback) -> Self {
        Self { fallback }
    }

    fn binary(&self, home: Option<&Path>) -> String {
        self.binary_env_var()
            .and_then(std::env::var_os)
            .filter(|value| !value.is_empty())
            .map(|s| s.to_string_lossy().into_owned())
            .or_else(|| {
                home.map(|p| p.join(".local/bin").join(self.default_binary()))
                    .filter(|p| p.is_file())
                    .map(|p| p.to_string_lossy().into_owned())
            })
            .unwrap_or_else(|| self.default_binary().to_owned())
    }

    fn plan(
        &self,
        mut spec: LaunchSpec,
        cwd: Option<&Path>,
        remote_control: bool,
        permission_args: Vec<String>,
    ) -> VendorLaunchPlan {
        AntigravityVersionAdapter.apply_cli_update_policy(&mut spec.argv, &mut spec.env);
        VendorLaunchPlan {
            vendor_id: VENDOR_ID.into(),
            binary: spec.argv[0].clone(),
            argv: spec.argv,
            env: spec.env,
            cwd: cwd.map(Path::to_path_buf),
            remote_control,
            permission_args,
        }
    }

    fn resolve_launch_model(
        &self,
        binary: &str,
        home: Option<&Path>,
        model: Option<&str>,
        effort: Option<&str>,
    ) -> Result<Option<String>, VendorAdapterError> {
        let config = self.validate_config(model, effort)?;
        let Some(raw_model) = model.map(str::trim).filter(|s| !s.is_empty()) else {
            return Ok(None);
        };
        if let Some(discovered) = cli_models::discover_for_launch(binary, home) {
            return discovered
                .resolve_launch_model(raw_model, config.normalized_thinking_effort.as_deref())
                .map(Some)
                .map_err(|reason| VendorAdapterError::InvalidConfig {
                    vendor: VENDOR_ID.into(),
                    reason,
                });
        }
        Ok(config.normalized_model)
    }

    fn resume(
        &self,
        request: &AttachOrResumeRequest,
        binary: String,
    ) -> Result<VendorLaunchPlan, VendorAdapterError> {
        let NativeConversationId(id) = NativeConversationId::from_request(request)?;
        let permissions = resolve_hosted_permission_args(
            request.permission_args.as_deref(),
            request.posture,
            request.auto_approval,
            self.fallback,
        )?;
        let resolved_model = self.resolve_launch_model(
            &binary,
            request.home_dir.as_deref(),
            request.model.as_deref(),
            request.thinking_effort.as_deref(),
        )?;
        let mut spec = AntigravityTerminalAdapter.launch_options_with_resolved_model(
            binary,
            resolved_model.as_deref(),
            permissions.clone(),
            request.remote_control,
        );
        spec.argv.extend(["--conversation".into(), id.into()]);
        Ok(self.plan(
            spec,
            request.cwd.as_deref(),
            request.remote_control,
            permissions,
        ))
    }
}

impl Adapter for HostedAntigravityAdapter {
    fn vendor_id(&self) -> &'static str {
        VENDOR_ID
    }
}

impl Launch for HostedAntigravityAdapter {
    fn default_binary(&self) -> &str {
        AntigravityTerminalAdapter.default_binary()
    }

    fn check_thinking_level(&self, model: Option<&str>, level: &str) -> Result<(), String> {
        AntigravityTerminalAdapter.check_thinking_level(model, level)
    }

    fn prepare_launch(
        &self,
        request: &VendorLaunchRequest,
    ) -> Result<VendorLaunchPlan, VendorAdapterError> {
        if request.binding.vendor_session_id.is_some() {
            return Err(VendorAdapterError::MissingSessionIdentity {
                vendor: VENDOR_ID.into(),
                reason: "use explicit resume for a bound conversation".into(),
            });
        }
        let permissions = resolve_hosted_permission_args(
            request.permission_args.as_deref(),
            request.posture,
            request.auto_approval,
            self.fallback,
        )?;
        let binary = self.binary(request.home_dir.as_deref());
        let resolved_model = self.resolve_launch_model(
            &binary,
            request.home_dir.as_deref(),
            request.model.as_deref(),
            request.thinking_effort.as_deref(),
        )?;
        // Fresh hosted launches always pass `--prompt-interactive` via
        // `build_launch_spec_with_resolved_model` (even when `initial_prompt` is empty). In
        // `agy 1.6.5`, combining `--remote-control` with `--prompt-interactive` on a fresh launch
        // causes a concurrent conversation-creation race that drops the initial prompt and leaves
        // the CLI idle at the welcome screen with no Wire route, so never enable `--remote-control`
        // on fresh hosted launches.
        let remote_control = false;
        let spec = AntigravityTerminalAdapter.build_launch_spec_with_resolved_model(
            binary,
            resolved_model.as_deref(),
            &request.initial_prompt,
            permissions.clone(),
            remote_control,
        );
        Ok(self.plan(spec, request.cwd.as_deref(), remote_control, permissions))
    }

    fn prepare_resume(
        &self,
        request: &AttachOrResumeRequest,
    ) -> Result<VendorLaunchPlan, VendorAdapterError> {
        self.resume(request, self.binary(request.home_dir.as_deref()))
    }
}

impl InteractiveResume for HostedAntigravityAdapter {
    fn prepare_interactive_resume(
        &self,
        request: &AttachOrResumeRequest,
        initial_prompt: &str,
        binary: &str,
        observed_version: Option<&str>,
    ) -> Result<VendorLaunchPlan, VendorAdapterError> {
        // This gate covers the resume command. Registration must still confirm the
        // same conversation and the new generation before accepting delivery.
        require_operation(
            RESUME_RELEASES,
            InteractiveOperation::Resume,
            observed_version,
        )
        .map_err(|error| VendorAdapterError::InvalidConfig {
            vendor: VENDOR_ID.into(),
            reason: error.to_string(),
        })?;
        let mut plan = self.resume(request, binary.into())?;
        plan.argv.extend([
            "--prompt-interactive".into(),
            positional_prompt_argument(initial_prompt),
        ]);
        Ok(plan)
    }
}

impl Session for HostedAntigravityAdapter {
    fn archive(&self, _: &TeardownTarget) -> Result<TeardownOutcome, VendorAdapterError> {
        Ok(TeardownOutcome::Unsupported {
            reason: "no reversible native archive, retaining conversation".into(),
        })
    }
}

impl VendorHostAdapter for HostedAntigravityAdapter {
    fn native_menu_cli_version(&self) -> Option<&'static str> {
        Some(crate::CLI_SURFACE_VERSION)
    }

    fn interactive_resume(&self) -> Option<&dyn InteractiveResume> {
        Some(self)
    }

    fn binary_env_var(&self) -> Option<&str> {
        AntigravityTerminalAdapter.binary_env_var()
    }

    fn validate_config(
        &self,
        model: Option<&str>,
        effort: Option<&str>,
    ) -> Result<VendorConfigSpec, VendorAdapterError> {
        let invalid = |reason| VendorAdapterError::InvalidConfig {
            vendor: VENDOR_ID.into(),
            reason,
        };
        let model = model.map(str::trim).filter(|s| !s.is_empty());
        let effort = effort
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty());
        if let Some(raw) = model {
            if !is_plain_model_id(raw) || raw.ends_with('-') {
                return Err(invalid(format!("invalid Antigravity model ID `{raw}`")));
            }
            if has_double_thinking_suffix(raw) {
                return Err(invalid(format!(
                    "malformed Antigravity model ID `{raw}` has repeated thinking-level suffixes"
                )));
            }
            let lower = raw.to_ascii_lowercase();
            let (base, existing_effort) = split_agy_thinking_suffix(&lower);
            if is_unsuffixed_model(&base)
                && let Some(suffix) = existing_effort.as_deref()
            {
                return Err(invalid(format!(
                    "model `{base}` does not accept thinking_level suffix `-{suffix}`; use `{base}`"
                )));
            }
            if effort.is_none()
                && base == MEDIUM_ONLY_MODEL
                && existing_effort
                    .as_deref()
                    .is_some_and(|level| level != DEFAULT_EFFORT)
            {
                return Err(invalid(format!(
                    "model {MEDIUM_ONLY_MODEL} only runs at thinking_level {DEFAULT_EFFORT}, not `{}`",
                    existing_effort.as_deref().unwrap_or_default()
                )));
            }
        }
        if let Some(level) = &effort {
            self.check_thinking_level(model, level).map_err(invalid)?;
        }
        let normalized_model = model.map(|id| crate::agy_cli_model_id(id, effort.as_deref()));
        if normalized_model
            .as_deref()
            .is_some_and(|id| !is_plain_model_id(id))
        {
            return Err(invalid("invalid model ID".into()));
        }
        Ok(VendorConfigSpec {
            normalized_model,
            normalized_thinking_effort: effort,
            model_scope: ConfigEffectiveScope::NextLaunch,
            thinking_effort_scope: ConfigEffectiveScope::NextLaunch,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ferrohost_contracts::AdapterIdentityBinding;

    #[test]
    fn resume_requires_both_the_selected_release_and_exact_id() {
        let adapter = HostedAntigravityAdapter::new(|_, _| panic!("must use compiled permissions"));
        let native = "8b60ac7c-65b6-482e-9ceb-b739aba9d1cc";
        let request = |id: &str| {
            let binding =
                AdapterIdentityBinding::new("agent", 1, "host", None).with_vendor_session_id(id);
            let mut req = AttachOrResumeRequest::new(binding, id);
            req.remote_control = false;
            req.permission_args = Some(vec!["--mode".into(), "plan".into()]);
            req
        };
        for id in [
            "",
            "latest",
            "--continue",
            "ferris",
            "00000000-0000-0000-0000-000000000000",
        ] {
            assert!(adapter.prepare_resume(&request(id)).is_err());
        }
        let mut endpoint = request(native);
        endpoint.control_endpoint = Some("acp".into());
        assert!(adapter.prepare_resume(&endpoint).is_err());
        let req = request(native);
        for version in [None, Some("1.6.3"), Some("1.6.4-preview")] {
            assert!(
                adapter
                    .prepare_interactive_resume(&req, "register", "/opt/agy", version)
                    .is_err()
            );
        }
        let plan = adapter
            .prepare_interactive_resume(&req, "register", "/opt/agy", Some("1.6.4"))
            .unwrap();
        assert_eq!(
            plan.argv,
            [
                "/opt/agy",
                "--mode",
                "plan",
                "--conversation",
                native,
                "--prompt-interactive",
                "register"
            ]
        );
    }

    #[test]
    fn validate_config_preserves_xhigh_and_unsuffixed_ids_and_rejects_malformed() {
        let adapter = HostedAntigravityAdapter::new(|_, _| panic!("must use compiled permissions"));

        let xhigh = adapter
            .validate_config(Some("gemini-helium-xhigh"), None)
            .unwrap();
        assert_eq!(
            xhigh.normalized_model.as_deref(),
            Some("gemini-helium-xhigh")
        );

        let base_xhigh = adapter
            .validate_config(Some("gemini-helium"), Some(" XHIGH "))
            .unwrap();
        assert_eq!(
            base_xhigh.normalized_model.as_deref(),
            Some("gemini-helium-xhigh")
        );
        assert_eq!(
            base_xhigh.normalized_thinking_effort.as_deref(),
            Some("xhigh")
        );

        let orch = adapter
            .validate_config(Some("gemini-pro-orchestrator-neon"), None)
            .unwrap();
        assert_eq!(
            orch.normalized_model.as_deref(),
            Some("gemini-pro-orchestrator-neon")
        );

        for (model, effort) in [
            (Some("gemini-helium-xhigh-medium"), None),
            (Some("gemini-helium-high-low"), None),
            (Some("--evil"), None),
            (Some("bad id"), None),
            (Some("gemini-helium-"), None),
            (Some("gemini-pro-orchestrator-neon"), Some("high")),
            (Some("gemini-pro-orchestrator-neon-high"), None),
            (Some("gemini-pro-orchestrator-neon-high"), Some("high")),
            (Some("gemini-pro-orchestrator-xhigh"), None),
            (Some("gpt-oss-120b-high"), None),
            (Some("gemini-helium"), Some("ultra")),
            (None, Some("xhigh")),
        ] {
            assert!(
                adapter.validate_config(model, effort).is_err(),
                "expected refusal for ({model:?}, {effort:?})"
            );
        }

        let suffixed_orch = adapter
            .validate_config(Some("gemini-pro-orchestrator-neon-high"), None)
            .unwrap_err()
            .to_string();
        assert!(
            suffixed_orch.contains("gemini-pro-orchestrator-neon")
                && suffixed_orch.contains("-high"),
            "{suffixed_orch}"
        );
    }

    #[test]
    fn prepare_launch_omits_remote_control_even_with_empty_initial_prompt() {
        let adapter = HostedAntigravityAdapter::new(|_, _| panic!("must use compiled permissions"));
        for prompt in ["", "   "] {
            let req = VendorLaunchRequest {
                binding: AdapterIdentityBinding::new(
                    "antigravity:keira",
                    1,
                    "Keira:antigravity",
                    None,
                ),
                persona: "keira".into(),
                model: None,
                thinking_effort: None,
                initial_prompt: prompt.into(),
                cwd: None,
                home_dir: None,
                remote_control: true,
                posture: ferrohost_contracts::Posture::Auto,
                auto_approval: None,
                permission_args: Some(vec!["--mode".into(), "auto".into()]),
            };
            let plan = adapter.prepare_launch(&req).unwrap();
            assert!(!plan.remote_control, "prompt={prompt:?}");
            assert!(
                !plan.argv.iter().any(|arg| arg == "--remote-control"),
                "prompt={prompt:?}: {:?}",
                plan.argv
            );
            assert!(
                plan.argv.iter().any(|arg| arg == "--prompt-interactive"),
                "prompt={prompt:?}: {:?}",
                plan.argv
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn hosted_launch_and_resume_validate_against_live_cli_models_and_guard_fresh_remote_control() {
        use std::os::unix::fs::PermissionsExt;

        let dir = crate::cli_models::TestDir::new("hosted-launch");
        let bin = dir.path().join(".local/bin/agy");
        std::fs::create_dir_all(bin.parent().unwrap()).unwrap();
        std::fs::write(
            &bin,
            "#!/bin/sh\n\
             if [ \"$1\" = --no-server ] && [ \"$2\" = models ]; then\n\
               printf 'gemini-helium-xhigh\\tGemini Helium (XHigh)\\n'\n\
               printf 'gemini-4-carbon-high\\tGemini Carbon (High)\\n'\n\
               printf 'gemini-pro-orchestrator-neon\\tOrchestrator (Neon)\\n'\n\
               printf 'future-cli-unsuffixed\\tFuture CLI Model\\n'\n\
               exit 0\n\
             fi\n\
             exit 1\n",
        )
        .unwrap();
        std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o700)).unwrap();

        let adapter = HostedAntigravityAdapter::new(|_, _| panic!("must use compiled permissions"));
        let make_launch =
            |model: Option<&str>, effort: Option<&str>, remote_control: bool| VendorLaunchRequest {
                binding: AdapterIdentityBinding::new(
                    "antigravity:keira",
                    1,
                    "Keira:antigravity",
                    None,
                ),
                persona: "keira".into(),
                model: model.map(str::to_owned),
                thinking_effort: effort.map(str::to_owned),
                initial_prompt: "hydrate keira".into(),
                cwd: None,
                home_dir: Some(dir.path().to_path_buf()),
                remote_control,
                posture: ferrohost_contracts::Posture::Auto,
                auto_approval: None,
                permission_args: Some(vec!["--mode".into(), "auto".into()]),
            };

        // Exact xhigh model preserved intact; fresh interactive launch guards against
        // `--remote-control` + `--prompt-interactive` race even when `remote_control: true`.
        let xhigh_plan = adapter
            .prepare_launch(&make_launch(Some("gemini-helium-xhigh"), None, true))
            .unwrap();
        assert!(!xhigh_plan.remote_control);
        assert!(!xhigh_plan.argv.iter().any(|arg| arg == "--remote-control"));
        assert!(
            xhigh_plan
                .argv
                .windows(2)
                .any(|w| w == ["--model", "gemini-helium-xhigh"]),
            "{:?}",
            xhigh_plan.argv
        );

        // Brand-new CLI-discovered unsuffixed model stays intact (no `-medium` appended).
        let future_plan = adapter
            .prepare_launch(&make_launch(Some("future-cli-unsuffixed"), None, false))
            .unwrap();
        assert!(
            future_plan
                .argv
                .windows(2)
                .any(|w| w == ["--model", "future-cli-unsuffixed"]),
            "{:?}",
            future_plan.argv
        );

        // Unavailable model and unsupported model+effort combo are rejected visibly.
        let err_unavail = adapter
            .prepare_launch(&make_launch(Some("gemini-nonexistent-high"), None, false))
            .unwrap_err();
        assert!(
            err_unavail.to_string().contains("not available"),
            "{err_unavail}"
        );
        let err_effort = adapter
            .prepare_launch(&make_launch(Some("gemini-4-carbon"), Some("xhigh"), false))
            .unwrap_err();
        assert!(
            err_effort
                .to_string()
                .contains("does not support thinking_level `xhigh`"),
            "{err_effort}"
        );
        let err_mangled = adapter
            .prepare_launch(&make_launch(
                Some("gemini-helium-xhigh-medium"),
                None,
                false,
            ))
            .unwrap_err();
        assert!(
            err_mangled.to_string().contains("repeated thinking-level"),
            "{err_mangled}"
        );

        // Bound resume preserves xhigh intact AND honors explicit `remote_control: true`.
        let native = "8b60ac7c-65b6-482e-9ceb-b739aba9d1cc";
        let binding =
            AdapterIdentityBinding::new("antigravity:keira", 1, "Keira:antigravity", None)
                .with_vendor_session_id(native);
        let mut resume_req = AttachOrResumeRequest::new(binding, native);
        resume_req.home_dir = Some(dir.path().to_path_buf());
        resume_req.model = Some("gemini-helium-xhigh".into());
        resume_req.remote_control = true;
        resume_req.permission_args = Some(vec!["--mode".into(), "auto".into()]);
        let resume_plan = adapter.prepare_resume(&resume_req).unwrap();
        assert!(resume_plan.remote_control);
        assert!(resume_plan.argv.iter().any(|arg| arg == "--remote-control"));
        assert!(
            resume_plan
                .argv
                .windows(2)
                .any(|w| w == ["--model", "gemini-helium-xhigh"]),
            "{:?}",
            resume_plan.argv
        );

        // Interactive resume on qualified 1.6.4 preserves CLI-discovered unsuffixed models too.
        resume_req.model = Some("future-cli-unsuffixed".into());
        resume_req.remote_control = false;
        let interactive_plan = adapter
            .prepare_interactive_resume(
                &resume_req,
                "re-register",
                bin.to_str().unwrap(),
                Some("1.6.4"),
            )
            .unwrap();
        assert!(
            interactive_plan
                .argv
                .windows(2)
                .any(|w| w == ["--model", "future-cli-unsuffixed"]),
            "{:?}",
            interactive_plan.argv
        );
    }
}
