use std::path::{Path, PathBuf};
use std::time::Duration;

use ferrohost_codex_terminal::extend_launch_options;
use ferrohost_contracts::argv::{is_plain_model_id, positional_prompt_argument};
use ferrohost_contracts::{
    Adapter, AttachOrResumeRequest, ConfigEffectiveScope, HostedPermissionFallback, Launch,
    LaunchPrerequisiteRefusal, LaunchSignInIssue, Session, TeardownOutcome, TeardownTarget,
    VendorAdapterError, VendorConfigSpec, VendorDaemonLaunchEvidence, VendorHostAdapter,
    VendorLaunchOptions, VendorLaunchPlan, VendorLaunchRequest, resolve_hosted_permission_args,
};

use crate::app_server::{
    CODEX_RPC_TIMEOUT, archive_codex_target, preflight_hosted_codex_daemon, probe_codex_launch_auth,
};
use crate::{CODEX_BINARY, CODEX_BINARY_ENV_VAR};

/// Hosted Codex launch, managed daemon checks, and session archival.
#[derive(Debug)]
pub struct HostedCodexAdapter {
    permission_fallback: HostedPermissionFallback,
    rpc_timeout: Duration,
}

impl HostedCodexAdapter {
    /// Compose with the caller's Codex-specific compiler for legacy posture-only requests.
    pub const fn new(permission_fallback: HostedPermissionFallback) -> Self {
        Self::with_rpc_timeout(permission_fallback, CODEX_RPC_TIMEOUT)
    }

    /// Compose with a specific session archive RPC timeout.
    pub const fn with_rpc_timeout(
        permission_fallback: HostedPermissionFallback,
        rpc_timeout: Duration,
    ) -> Self {
        Self {
            permission_fallback,
            rpc_timeout,
        }
    }
}

impl Adapter for HostedCodexAdapter {
    fn vendor_id(&self) -> &'static str {
        CODEX_BINARY
    }
}

impl Launch for HostedCodexAdapter {
    fn default_binary(&self) -> &str {
        CODEX_BINARY
    }

    fn preflight_launch(
        &self,
        config_home: Option<&Path>,
    ) -> Result<(), LaunchPrerequisiteRefusal> {
        self.preflight_launch_with_daemon(config_home).map(drop)
    }

    fn preflight_launch_with_daemon(
        &self,
        config_home: Option<&Path>,
    ) -> Result<Option<VendorDaemonLaunchEvidence>, LaunchPrerequisiteRefusal> {
        preflight_hosted_codex_daemon(config_home).map(Some)
    }

    fn probe_launch_auth(&self, config_home: &Path, cwd: &Path) -> Option<LaunchSignInIssue> {
        probe_codex_launch_auth(config_home, cwd)
    }

    fn prepare_launch(
        &self,
        request: &VendorLaunchRequest,
    ) -> Result<VendorLaunchPlan, VendorAdapterError> {
        let permission_args = resolve_hosted_permission_args(
            request.permission_args.as_deref(),
            request.posture,
            request.auto_approval,
            self.permission_fallback,
        )?;
        prepare_hosted_launch(request, permission_args)
    }

    fn prepare_resume(
        &self,
        request: &AttachOrResumeRequest,
    ) -> Result<VendorLaunchPlan, VendorAdapterError> {
        let thread =
            ferrohost_contracts::interactive::exact_resume_id(request).map_err(|reason| {
                VendorAdapterError::MissingSessionIdentity {
                    vendor: CODEX_BINARY.into(),
                    reason: reason.to_string(),
                }
            })?;
        if !crate::startup::valid_thread_id(thread)
            || !request.remote_control
            || !matches!(request.control_endpoint.as_deref(), None | Some("unix://"))
        {
            return Err(VendorAdapterError::InvalidConfig {
                vendor: CODEX_BINARY.into(),
                reason: "resume requires a thread UUID on the shared local app-server".into(),
            });
        }
        self.prepare_bound_launch(
            &VendorLaunchRequest {
                binding: request.binding.clone(),
                persona: request.persona.clone().unwrap_or_default(),
                model: request.model.clone(),
                thinking_effort: request.thinking_effort.clone(),
                initial_prompt: String::new(),
                cwd: request.cwd.clone(),
                home_dir: request.home_dir.clone(),
                remote_control: request.remote_control,
                posture: request.posture,
                auto_approval: request.auto_approval,
                permission_args: request.permission_args.clone(),
            },
            thread,
        )
    }
}

impl VendorHostAdapter for HostedCodexAdapter {
    fn native_menu_cli_version(&self) -> Option<&'static str> {
        Some(crate::CLI_SURFACE_VERSION)
    }

    fn validate_hosted_thread_options(
        &self,
        endpoint: &VendorDaemonLaunchEvidence,
        options: &VendorLaunchOptions,
    ) -> Result<(), VendorAdapterError> {
        let args = resolve_hosted_permission_args(
            options.permission_args.as_deref(),
            options.posture,
            options.auto_approval,
            self.permission_fallback,
        )?;
        crate::app_server::validate_hosted_thread_options(endpoint, &args, self.rpc_timeout)
    }

    fn prepare_bound_launch(
        &self,
        request: &VendorLaunchRequest,
        thread: &str,
    ) -> Result<VendorLaunchPlan, VendorAdapterError> {
        let args = resolve_hosted_permission_args(
            request.permission_args.as_deref(),
            request.posture,
            request.auto_approval,
            self.permission_fallback,
        )?;
        prepare_launch_with_thread(request, args, Some(thread))
    }

    fn provision_hosted_thread(
        &self,
        endpoint: &VendorDaemonLaunchEvidence,
        cwd: &Path,
        persona: &str,
        model: Option<&str>,
        effort: Option<&str>,
        options: &VendorLaunchOptions,
    ) -> Result<String, VendorAdapterError> {
        let (model, effort) = validate_hosted_config(model, effort)?;
        let permission_args = resolve_hosted_permission_args(
            options.permission_args.as_deref(),
            options.posture,
            options.auto_approval,
            self.permission_fallback,
        )?;
        crate::app_server::provision_hosted_thread(
            endpoint,
            cwd,
            persona,
            model.as_deref(),
            effort.as_deref(),
            &permission_args,
            self.rpc_timeout,
        )
    }

    fn archive_provisioned_thread(
        &self,
        endpoint: &VendorDaemonLaunchEvidence,
        thread: &str,
    ) -> Result<TeardownOutcome, VendorAdapterError> {
        crate::app_server::archive_provisioned_thread(endpoint, thread, self.rpc_timeout)
    }

    fn confirms_startup(&self, claim: &ferrohost_contracts::HostedStartupClaim<'_>) -> bool {
        crate::startup::confirms_startup(claim)
    }

    fn binary_env_var(&self) -> Option<&str> {
        Some(CODEX_BINARY_ENV_VAR)
    }

    fn validate_config(
        &self,
        model: Option<&str>,
        thinking_effort: Option<&str>,
    ) -> Result<VendorConfigSpec, VendorAdapterError> {
        validate_hosted_config_spec(model, thinking_effort)
    }
}

impl Session for HostedCodexAdapter {
    fn archive(&self, target: &TeardownTarget) -> Result<TeardownOutcome, VendorAdapterError> {
        archive_codex_target(target, self.rpc_timeout)
    }
}

/// Prepare a hosted Codex launch with the caller's compiled permission arguments.
/// The supplied vector is used verbatim, including when empty.
pub fn prepare_hosted_launch(
    request: &VendorLaunchRequest,
    permission_args: Vec<String>,
) -> Result<VendorLaunchPlan, VendorAdapterError> {
    prepare_launch_with_thread(request, permission_args, None)
}

fn prepare_launch_with_thread(
    request: &VendorLaunchRequest,
    permission_args: Vec<String>,
    thread_id: Option<&str>,
) -> Result<VendorLaunchPlan, VendorAdapterError> {
    if let Some(id) = thread_id
        && (!request.remote_control || !crate::startup::valid_thread_id(id))
    {
        return Err(VendorAdapterError::InvalidConfig {
            vendor: CODEX_BINARY.into(),
            reason: "a bound Codex launch requires a remote app-server thread ID".into(),
        });
    }
    let (model, effort) =
        validate_hosted_config(request.model.as_deref(), request.thinking_effort.as_deref())?;
    let home_dir = request.home_dir.as_deref();
    let binary = resolve_hosted_binary(home_dir);
    let argv = render_hosted_argv(
        &binary,
        &permission_args,
        request.remote_control,
        model.as_deref(),
        effort.as_deref(),
        thread_id,
        &request.initial_prompt,
    );
    Ok(VendorLaunchPlan {
        vendor_id: CODEX_BINARY.to_owned(),
        binary,
        argv,
        env: build_hosted_env(home_dir),
        cwd: request.cwd.clone(),
        remote_control: request.remote_control,
        permission_args,
    })
}

/// Resolve the hosted executable from the binary override or the selected home.
pub fn resolve_hosted_binary(home_dir: Option<&Path>) -> String {
    if let Ok(binary) = std::env::var(CODEX_BINARY_ENV_VAR) {
        let binary = binary.trim();
        if !binary.is_empty() {
            return binary.to_owned();
        }
    }
    let home = home_dir
        .map(Path::to_path_buf)
        .or_else(|| std::env::var_os("HOME").map(PathBuf::from));
    if let Some(home) = home {
        let candidate = home.join(".local").join("bin").join(CODEX_BINARY);
        if candidate.is_file() {
            return candidate.to_string_lossy().into_owned();
        }
    }
    CODEX_BINARY.to_owned()
}

fn build_hosted_env(home_dir: Option<&Path>) -> Vec<(String, String)> {
    // Injecting AGENT_PERSONA would give the shared app-server the first persona's
    // identity for every subsequent Codex session.
    let mut env = Vec::new();
    let home = home_dir
        .map(Path::to_path_buf)
        .or_else(|| std::env::var_os("HOME").map(PathBuf::from));
    if let Some(home) = home {
        let local_bin = home.join(".local").join("bin");
        let path = match std::env::var("PATH") {
            Ok(current) if !current.is_empty() => format!("{}:{current}", local_bin.display()),
            _ => format!("{}:/usr/local/bin:/usr/bin:/bin", local_bin.display()),
        };
        env.push(("PATH".to_owned(), path));
    }
    env
}

fn is_plain_hosted_effort(effort: &str) -> bool {
    effort.len() <= 32
        && effort
            .bytes()
            .next()
            .is_some_and(|b| b.is_ascii_alphanumeric())
        && effort
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
}

/// Validate and normalize hosted model and reasoning effort tokens.
pub fn validate_hosted_config(
    model: Option<&str>,
    effort: Option<&str>,
) -> Result<(Option<String>, Option<String>), VendorAdapterError> {
    let model = match model.map(str::trim).filter(|value| !value.is_empty()) {
        Some(model) if is_plain_model_id(model) => Some(model.to_owned()),
        Some(bad) => {
            return Err(VendorAdapterError::InvalidConfig {
                vendor: CODEX_BINARY.into(),
                reason: format!(
                    "invalid Codex model id `{bad}`; must be a plain model identifier without context-window tags"
                ),
            });
        }
        None => None,
    };
    let effort = match effort.map(str::trim).filter(|value| !value.is_empty()) {
        Some(effort) if is_plain_hosted_effort(effort) => Some(effort.to_owned()),
        Some(bad) => {
            return Err(VendorAdapterError::InvalidConfig {
                vendor: CODEX_BINARY.into(),
                reason: format!("invalid Codex reasoning effort `{bad}`"),
            });
        }
        None => None,
    };
    Ok((model, effort))
}

/// Validate hosted Codex settings and report when each setting takes effect.
pub fn validate_hosted_config_spec(
    model: Option<&str>,
    thinking_effort: Option<&str>,
) -> Result<VendorConfigSpec, VendorAdapterError> {
    let (normalized_model, normalized_thinking_effort) =
        validate_hosted_config(model, thinking_effort)?;
    Ok(VendorConfigSpec {
        normalized_model,
        normalized_thinking_effort,
        model_scope: ConfigEffectiveScope::NextTurn,
        thinking_effort_scope: ConfigEffectiveScope::NextTurn,
    })
}

/// Render hosted Codex argv with precompiled permissions and validated launch options.
pub fn build_hosted_argv(
    binary: &str,
    permission_args: &[String],
    remote_control: bool,
    model: Option<&str>,
    effort: Option<&str>,
    prompt: &str,
) -> Vec<String> {
    render_hosted_argv(
        binary,
        permission_args,
        remote_control,
        model,
        effort,
        None,
        prompt,
    )
}

fn render_hosted_argv(
    binary: &str,
    permission_args: &[String],
    remote_control: bool,
    model: Option<&str>,
    effort: Option<&str>,
    thread_id: Option<&str>,
    prompt: &str,
) -> Vec<String> {
    let mut argv = vec![binary.to_owned()];
    argv.extend(permission_args.iter().cloned());
    extend_launch_options(&mut argv, remote_control, model, effort);
    if let Some(id) = thread_id {
        argv.extend(["resume".into(), id.to_owned()]);
    }
    if !prompt.trim().is_empty() {
        argv.push(positional_prompt_argument(prompt));
    }
    argv
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hosted_argv_adds_the_shared_app_server_only_when_requested() {
        for (remote_control, remote_args) in
            [(false, &[][..]), (true, &["--remote", "unix://"][..])]
        {
            let argv = build_hosted_argv(
                "codex",
                &["-a".into(), "on-request".into()],
                remote_control,
                Some("test-model"),
                Some("medium"),
                "--hello",
            );
            let mut expected = vec!["codex", "-a", "on-request"];
            expected.extend_from_slice(remote_args);
            expected.extend([
                "--model",
                "test-model",
                "-c",
                "model_reasoning_effort=\"medium\"",
                "Prompt: --hello",
            ]);
            assert_eq!(argv, expected);
        }
    }
    use ferrohost_contracts::{AdapterIdentityBinding, Posture};

    #[test]
    fn native_resume_requires_the_exact_binding_and_never_submits_a_prompt() {
        use ferrohost_contracts::AttachOrResumeRequest;

        let thread = "019df4e5-99d9-727b-926d-5b4c819270b7";
        let binding = AdapterIdentityBinding::new("codex:ada", 2, "Ada.codex", None)
            .with_vendor_session_id(thread);
        let adapter = HostedCodexAdapter::new(|_, _| panic!("permission args already compiled"));
        let mut request = AttachOrResumeRequest::new(binding, thread);
        request.cwd = Some("/work".into());
        request.model = Some("model".into());
        request.thinking_effort = Some("high".into());
        request.permission_args = Some(vec!["-a".into(), "on-request".into()]);
        let plan = adapter.prepare_resume(&request).unwrap();
        assert_eq!(plan.cwd, request.cwd);
        assert_eq!(plan.permission_args, ["-a", "on-request"]);
        assert_eq!(
            &plan.argv[1..],
            [
                "-a",
                "on-request",
                "--remote",
                "unix://",
                "--model",
                "model",
                "-c",
                r#"model_reasoning_effort="high""#,
                "resume",
                thread
            ]
        );

        request.remote_control = false;
        assert!(adapter.prepare_resume(&request).is_err());
        request.remote_control = true;
        request.control_endpoint = Some("unix:///other.sock".into());
        assert!(adapter.prepare_resume(&request).is_err());
        request.control_endpoint = None;
        request.binding.vendor_session_id = None;
        assert!(adapter.prepare_resume(&request).is_err());
        for id in ["last", "019df4e5-99d9-727b-926d-5b4c819270b8", ""] {
            request.binding.vendor_session_id = Some(id.into());
            assert!(adapter.prepare_resume(&request).is_err());
        }
        request.vendor_session_id = "--last".into();
        request.binding.vendor_session_id = Some("--last".into());
        assert!(adapter.prepare_resume(&request).is_err());
    }

    #[test]
    fn bound_hosted_launch_uses_compiled_args_without_scoping_the_shared_daemon_to_a_persona() {
        let thread = "AAAAAAAA-BBBB-CCCC-DDDD-EEEEFFFF0000";
        let home = tempfile::tempdir().unwrap();
        let mut request = VendorLaunchRequest {
            binding: AdapterIdentityBinding::new("codex:ada", 1, "Ada.codex", None)
                .with_vendor_session_id(thread),
            persona: "ada".into(),
            model: Some(" gpt-5.4 ".into()),
            thinking_effort: Some(" high ".into()),
            initial_prompt: " ".into(),
            cwd: Some(home.path().join("checkout")),
            home_dir: Some(home.path().to_owned()),
            remote_control: true,
            posture: Posture::Bypass,
            auto_approval: None,
            permission_args: None,
        };
        let compiled = vec!["-a".to_owned(), "on-request".to_owned()];
        let plan = prepare_launch_with_thread(&request, compiled.clone(), Some(thread)).unwrap();
        let unbound = prepare_hosted_launch(&request, compiled.clone()).unwrap();
        assert!(!unbound.argv.iter().any(|arg| arg == "resume"));
        assert_eq!(
            &plan.argv[1..],
            [
                "-a",
                "on-request",
                "--remote",
                "unix://",
                "--model",
                "gpt-5.4",
                "-c",
                "model_reasoning_effort=\"high\"",
                "resume",
                thread,
            ]
        );
        assert_eq!(plan.permission_args, compiled);
        assert_eq!(plan.cwd, request.cwd);
        assert!(matches!(plan.env.as_slice(), [(key, _)] if key == "PATH"));

        request.remote_control = false;
        assert_eq!(
            prepare_launch_with_thread(&request, Vec::new(), Some(thread)).unwrap_err(),
            VendorAdapterError::InvalidConfig {
                vendor: "codex".into(),
                reason: "a bound Codex launch requires a remote app-server thread ID".into(),
            }
        );
    }
}
