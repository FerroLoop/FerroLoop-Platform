//! Native terminal plans. ACP sessions have a separate identity and transport.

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

use crate::{AntigravityTerminalAdapter, AntigravityVersionAdapter};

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
        let config =
            self.validate_config(request.model.as_deref(), request.thinking_effort.as_deref())?;
        let mut spec = AntigravityTerminalAdapter.launch_options(
            binary,
            config.normalized_model.as_deref(),
            config.normalized_thinking_effort.as_deref(),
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
        let config =
            self.validate_config(request.model.as_deref(), request.thinking_effort.as_deref())?;
        let spec = AntigravityTerminalAdapter.build_launch_spec(
            self.binary(request.home_dir.as_deref()),
            config.normalized_model.as_deref(),
            config.normalized_thinking_effort.as_deref(),
            &request.initial_prompt,
            permissions.clone(),
            request.remote_control,
        );
        Ok(self.plan(
            spec,
            request.cwd.as_deref(),
            request.remote_control,
            permissions,
        ))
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
        let effort = effort.map(|s| s.trim().to_ascii_lowercase());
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
}
