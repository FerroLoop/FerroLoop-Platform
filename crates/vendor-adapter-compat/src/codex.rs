//! FerroLoop compatibility API for hosted Codex and Doctor.

use std::path::{Path, PathBuf};
use std::time::Duration;

use ferrohost_adapter_codex::{
    CODEX_BINARY, CODEX_BINARY_ENV_VAR, CodexVersionAdapter, HostedCodexAdapter,
    resolve_hosted_binary, resolve_hosted_control_socket,
};
pub use ferrohost_adapter_codex::{
    CODEX_CONTROL_SOCKET_REL, CODEX_RPC_TIMEOUT, archive_codex_thread, interrupt_codex_turn,
    probe_codex_thread_readiness, resolve_codex_control_socket, steer_codex_turn,
    submit_codex_turn,
};
use ferrohost_contracts::VendorLaunchOptions;
use fl_core::vendor_adapter::{
    Adapter, Launch, LaunchPrerequisiteRefusal, LaunchSignInIssue, Session, TeardownOutcome,
    TeardownTarget, VendorAdapterError, VendorConfigSpec, VendorDaemonLaunchEvidence,
    VendorDoctorContext, VendorHostAdapter, VendorLaunchPlan, VendorLaunchRequest,
    VendorRuntimeFacts, VendorUpdateStatus,
};

#[derive(Debug, Clone)]
pub struct CodexHostAdapter {
    rpc_timeout: Duration,
}

impl Default for CodexHostAdapter {
    fn default() -> Self {
        Self::new()
    }
}

impl CodexHostAdapter {
    pub fn new() -> Self {
        Self {
            rpc_timeout: CODEX_RPC_TIMEOUT,
        }
    }

    pub fn with_rpc_timeout(rpc_timeout: Duration) -> Self {
        Self { rpc_timeout }
    }

    fn native(&self) -> HostedCodexAdapter {
        HostedCodexAdapter::with_rpc_timeout(crate::CODEX_PERMISSION_FALLBACK, self.rpc_timeout)
    }

    /// Resolve the `codex` binary path using `FL_WIRE_CODEX_BIN`, `<home>/.local/bin/codex`,
    /// or `"codex"`.
    pub fn resolve_binary(&self, home_dir: Option<&Path>) -> String {
        resolve_hosted_binary(home_dir)
    }

    /// Resolve the Codex `app-server` Unix control socket path from an explicit endpoint,
    /// an explicit `home_dir` override, or ambient `FL_WIRE_CODEX_CONTROL_SOCK`, `CODEX_HOME`,
    /// or `HOME`.
    pub fn resolve_control_socket_path(
        &self,
        explicit_endpoint: Option<&str>,
        home_dir: Option<&Path>,
    ) -> Result<PathBuf, String> {
        resolve_hosted_control_socket(explicit_endpoint, home_dir)
    }
}

impl fl_core::VendorVersionAdapter for CodexHostAdapter {
    fn vendor_id(&self) -> &'static str {
        fl_core::VendorVersionAdapter::vendor_id(&CodexVersionAdapter)
    }

    fn apply_cli_update_policy(&self, argv: &mut Vec<String>, env: &mut Vec<(String, String)>) {
        fl_core::VendorVersionAdapter::apply_cli_update_policy(&CodexVersionAdapter, argv, env);
    }

    fn configured_cli_updates(&self, context: &VendorDoctorContext<'_>) -> VendorUpdateStatus {
        fl_core::VendorVersionAdapter::configured_cli_updates(&CodexVersionAdapter, context)
    }

    fn hosted_cli_updates(&self, context: &VendorDoctorContext<'_>) -> VendorUpdateStatus {
        fl_core::VendorVersionAdapter::hosted_cli_updates(&CodexVersionAdapter, context)
    }

    fn doctor_daemon_facts(&self, context: &VendorDoctorContext<'_>) -> Option<VendorRuntimeFacts> {
        fl_core::VendorVersionAdapter::doctor_daemon_facts(&CodexVersionAdapter, context)
    }

    fn version_from_executable(&self, executable: &Path) -> Option<String> {
        fl_core::VendorVersionAdapter::version_from_executable(&CodexVersionAdapter, executable)
    }

    fn daemon_version_from_executable(&self, executable: &Path) -> Option<String> {
        fl_core::VendorVersionAdapter::daemon_version_from_executable(
            &CodexVersionAdapter,
            executable,
        )
    }

    fn observe_daemon_version(&self, config_home: &Path) -> Option<String> {
        fl_core::VendorVersionAdapter::observe_daemon_version(&CodexVersionAdapter, config_home)
    }

    fn observe_launched_daemon_version(
        &self,
        config_home: &Path,
        expected_peer_pid: u32,
    ) -> Option<String> {
        fl_core::VendorVersionAdapter::observe_launched_daemon_version(
            &CodexVersionAdapter,
            config_home,
            expected_peer_pid,
        )
    }
}

impl Adapter for CodexHostAdapter {
    fn vendor_id(&self) -> &'static str {
        "codex"
    }
}

impl Launch for CodexHostAdapter {
    fn default_binary(&self) -> &str {
        CODEX_BINARY
    }

    fn preflight_launch(
        &self,
        config_home: Option<&Path>,
    ) -> Result<(), LaunchPrerequisiteRefusal> {
        self.native().preflight_launch(config_home)
    }

    fn preflight_launch_with_daemon(
        &self,
        config_home: Option<&Path>,
    ) -> Result<Option<VendorDaemonLaunchEvidence>, LaunchPrerequisiteRefusal> {
        self.native().preflight_launch_with_daemon(config_home)
    }

    fn probe_launch_auth(&self, config_home: &Path, cwd: &Path) -> Option<LaunchSignInIssue> {
        self.native().probe_launch_auth(config_home, cwd)
    }

    fn prepare_launch(
        &self,
        request: &VendorLaunchRequest,
    ) -> Result<VendorLaunchPlan, VendorAdapterError> {
        self.native().prepare_launch(request)
    }

    fn prepare_resume(
        &self,
        request: &ferrohost_contracts::AttachOrResumeRequest,
    ) -> Result<VendorLaunchPlan, VendorAdapterError> {
        self.native().prepare_resume(request)
    }
}

impl VendorHostAdapter for CodexHostAdapter {
    fn validate_hosted_thread_options(
        &self,
        endpoint: &VendorDaemonLaunchEvidence,
        options: &VendorLaunchOptions,
    ) -> Result<(), VendorAdapterError> {
        self.native()
            .validate_hosted_thread_options(endpoint, options)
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
        self.native()
            .provision_hosted_thread(endpoint, cwd, persona, model, effort, options)
    }

    fn prepare_bound_launch(
        &self,
        request: &VendorLaunchRequest,
        thread: &str,
    ) -> Result<VendorLaunchPlan, VendorAdapterError> {
        self.native().prepare_bound_launch(request, thread)
    }

    fn archive_provisioned_thread(
        &self,
        endpoint: &VendorDaemonLaunchEvidence,
        thread: &str,
    ) -> Result<TeardownOutcome, VendorAdapterError> {
        self.native().archive_provisioned_thread(endpoint, thread)
    }

    fn confirms_startup(&self, claim: &fl_core::vendor_adapter::HostedStartupClaim<'_>) -> bool {
        self.native().confirms_startup(claim)
    }

    fn binary_env_var(&self) -> Option<&str> {
        Some(CODEX_BINARY_ENV_VAR)
    }

    fn validate_config(
        &self,
        model: Option<&str>,
        thinking_effort: Option<&str>,
    ) -> Result<VendorConfigSpec, VendorAdapterError> {
        self.native().validate_config(model, thinking_effort)
    }
}

impl Session for CodexHostAdapter {
    fn archive(&self, target: &TeardownTarget) -> Result<TeardownOutcome, VendorAdapterError> {
        self.native().archive(target)
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use fl_core::vendor_adapter::{AdapterIdentityBinding, ConfigEffectiveScope};
    use std::os::unix::net::{UnixListener, UnixStream};
    use tempfile::TempDir;

    fn sample_binding() -> AdapterIdentityBinding {
        AdapterIdentityBinding::new("codex:feira", 3, "Feira.codex", Some((4242, 999)))
    }

    #[test]
    fn precompiled_permission_args_are_used_as_they_are() {
        let tmp = TempDir::new().unwrap();
        let adapter = CodexHostAdapter::new();
        let args: Vec<String> = [
            "-a",
            "on-request",
            "-s",
            "workspace-write",
            "-c",
            "sandbox_workspace_write.network_access=true",
        ]
        .map(String::from)
        .to_vec();
        let req = VendorLaunchRequest {
            binding: AdapterIdentityBinding::new("codex:ada", 1, "Ada:codex", None),
            persona: "ada".into(),
            model: None,
            thinking_effort: None,
            initial_prompt: "Hydrate".into(),
            cwd: None,
            home_dir: Some(tmp.path().to_path_buf()),
            remote_control: false,
            posture: fl_core::permissions::Posture::Bypass,
            auto_approval: None,
            permission_args: Some(args.clone()),
        };
        let plan = adapter.prepare_launch(&req).unwrap();
        let mut expected = args.clone();
        expected.push("Hydrate".into());
        assert_eq!(&plan.argv[1..], expected.as_slice());
        assert_eq!(plan.permission_args, args);

        let empty = VendorLaunchRequest {
            permission_args: Some(Vec::new()),
            ..req
        };
        let plan = adapter.prepare_launch(&empty).unwrap();
        assert_eq!(&plan.argv[1..], ["Hydrate"]);
        assert!(plan.permission_args.is_empty());
    }

    #[test]
    fn prepare_launch_builds_expected_argv_and_omits_agent_persona() {
        let adapter = CodexHostAdapter::new();
        let req = VendorLaunchRequest {
            binding: sample_binding(),
            persona: "feira".into(),
            model: Some("gpt-5.4".into()),
            thinking_effort: Some("xhigh".into()),
            initial_prompt: "Bootstrap prompt".into(),
            cwd: Some(PathBuf::from("/tmp/work")),
            home_dir: Some(PathBuf::from("/tmp/home")),
            remote_control: true,
            posture: fl_core::permissions::Posture::Auto,
            auto_approval: None,
            permission_args: None,
        };
        let plan = adapter.prepare_launch(&req).unwrap();
        assert_eq!(plan.vendor_id, "codex");
        assert_eq!(
            &plan.argv[1..],
            &[
                "--approve-for-me",
                "--remote",
                "unix://",
                "--model",
                "gpt-5.4",
                "-c",
                "model_reasoning_effort=\"xhigh\"",
                "Bootstrap prompt"
            ]
        );
        assert!(
            plan.argv
                .iter()
                .all(|a| !matches!(a.as_str(), "-a" | "--ask-for-approval" | "-s" | "--sandbox")),
            "Codex vendor-reviewer argv must never include -a or -s alongside --approve-for-me"
        );

        let ask_human_req = VendorLaunchRequest {
            auto_approval: Some(fl_core::permissions::AutoApproval::AskHuman),
            ..req.clone()
        };
        let ask_human_plan = adapter.prepare_launch(&ask_human_req).unwrap();
        assert_eq!(
            &ask_human_plan.argv[1..],
            &[
                "-a",
                "on-request",
                "-s",
                "workspace-write",
                "-c",
                r#"approvals_reviewer="user""#,
                "--remote",
                "unix://",
                "--model",
                "gpt-5.4",
                "-c",
                "model_reasoning_effort=\"xhigh\"",
                "Bootstrap prompt"
            ]
        );
        assert!(
            plan.env.iter().all(|(k, _)| k != "AGENT_PERSONA"),
            "shared codex app-server must never receive AGENT_PERSONA"
        );

        let dash_req = VendorLaunchRequest {
            initial_prompt: "-m injected".into(),
            ..req.clone()
        };
        let dash_plan = adapter.prepare_launch(&dash_req).unwrap();
        assert_eq!(dash_plan.argv.last().unwrap(), "Prompt: -m injected");

        let ask_req = VendorLaunchRequest {
            model: Some("--invalid-model".into()),
            posture: fl_core::permissions::Posture::Ask,
            ..req
        };
        assert!(matches!(
            adapter.prepare_launch(&ask_req),
            Err(VendorAdapterError::PermissionRefused { ref reason, .. }) if reason.contains("posture")
        ));
    }

    #[test]
    fn resolve_control_socket_path_prefers_hermetic_home_dir_over_ambient_env() {
        let adapter = CodexHostAdapter::new();
        let sock = adapter
            .resolve_control_socket_path(None, Some(Path::new("/tmp/hermetic-home")))
            .expect("hermetic home_dir resolves control socket path");
        assert_eq!(
            sock,
            PathBuf::from("/tmp/hermetic-home/.codex/app-server-control/app-server-control.sock")
        );
    }

    #[test]
    fn validate_config_rejects_window_tags_and_hostile_thinking_effort() {
        let adapter = CodexHostAdapter::new();
        assert!(adapter.validate_config(Some("gpt-5[1m]"), None).is_err());
        assert!(
            adapter
                .validate_config(Some("gpt-5"), Some("high; rm -rf /"))
                .is_err()
        );
        let ok = adapter
            .validate_config(Some("gpt-5"), Some("high"))
            .unwrap();
        assert_eq!(ok.normalized_model.as_deref(), Some("gpt-5"));
        assert_eq!(ok.normalized_thinking_effort.as_deref(), Some("high"));
        assert_eq!(ok.model_scope, ConfigEffectiveScope::NextTurn);
    }

    // CI only under #539: private socket and isolated test subprocess environment.
    #[test]
    fn launch_prerequisite_endpoint_is_pinned_not_delivery_override() {
        const CHILD_HOME: &str = "FL_TEST_CODEX_PINNED_PREREQUISITE_HOME";
        if let Some(pinned) = std::env::var_os(CHILD_HOME) {
            let delivery = std::env::var_os("FL_WIRE_CODEX_CONTROL_SOCK").unwrap();
            assert!(UnixStream::connect(Path::new(&delivery)).is_ok());
            let pinned = Path::new(&pinned);
            let refusal = CodexHostAdapter::default()
                .preflight_launch(Some(pinned))
                .unwrap_err();
            assert_eq!(refusal.code, "codex_app_server_unavailable");
            assert_eq!(
                refusal.detail,
                format!(
                    "{}: NotFound",
                    pinned.join(CODEX_CONTROL_SOCKET_REL).display()
                )
            );
            return;
        }
        let home = tempfile::tempdir().unwrap();
        let delivery = home.path().join("delivery.sock");
        let _listener = UnixListener::bind(&delivery).unwrap();
        let pinned = home.path().join("pinned");
        // Command-local environment prevents this regression from steering other tests.
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "codex::tests::launch_prerequisite_endpoint_is_pinned_not_delivery_override",
                "--nocapture",
            ])
            .env(CHILD_HOME, &pinned)
            .env("FL_WIRE_CODEX_CONTROL_SOCK", &delivery)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(String::from_utf8_lossy(&output.stdout).contains("1 passed; 0 failed"));
    }
}
