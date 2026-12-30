//! The `Launch` contract and its data: launch and resume requests, the prepared launch plan,
//! launch prerequisite refusals and sign-in issues, shared-daemon launch evidence, and the CLI
//! launch spec and options.
//!
//! The data types moved from `fl_core::vendor_adapter` and `fl_wire::vendor_adapter` (#635),
//! which re-export them under their old paths.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::adapter::Adapter;
use crate::error::VendorAdapterError;
use crate::identity::AdapterIdentityBinding;
use crate::permissions::{AutoApproval, Posture};
use crate::screen::Screen;
use crate::session::Session;

fn default_remote_control() -> bool {
    true
}

/// When a configuration change (such as model or thinking-effort level) takes effect.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConfigEffectiveScope {
    Immediate,
    NextTurn,
    NextLaunch,
    RestartRequired,
    Unsupported,
}

/// Validated configuration specification for a vendor adapter.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VendorConfigSpec {
    pub normalized_model: Option<String>,
    pub normalized_thinking_effort: Option<String>,
    pub model_scope: ConfigEffectiveScope,
    pub thinking_effort_scope: ConfigEffectiveScope,
}

/// Input parameters for preparing a vendor CLI launch plan.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VendorLaunchRequest {
    pub binding: AdapterIdentityBinding,
    pub persona: String,
    pub model: Option<String>,
    pub thinking_effort: Option<String>,
    pub initial_prompt: String,
    pub cwd: Option<PathBuf>,
    pub home_dir: Option<PathBuf>,
    pub remote_control: bool,
    #[serde(default)]
    pub posture: crate::permissions::Posture,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auto_approval: Option<crate::permissions::AutoApproval>,
    /// The per-session permission arguments the caller already compiled for this launch
    /// (FerroLoop: `fl_core::permissions::compile_launch` of the agent's stored launch
    /// permission). When present, the adapter puts exactly these where its permission flags go,
    /// compiles no permission flag of its own from `posture` and `auto_approval`, and reports
    /// them in [`VendorLaunchPlan::permission_args`]. Absent (an older caller): the adapter
    /// compiles `posture` with `auto_approval` itself. Left out of the JSON when absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub permission_args: Option<Vec<String>>,
}

/// Prepared command-line and environment plan for launching a vendor CLI in a runtime session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VendorLaunchPlan {
    pub vendor_id: String,
    pub binary: String,
    pub argv: Vec<String>,
    pub env: Vec<(String, String)>,
    pub cwd: Option<PathBuf>,
    pub remote_control: bool,
    /// The per-session permission arguments the adapter compiled for this launch
    /// (`fl_core::permissions::compile_launch`), in order. They are already in [`Self::argv`];
    /// this copy says which arguments carry the permission policy, so the caller can record
    /// them. Empty when the adapter does not report them. Absent in JSON from an older adapter,
    /// and left out of the JSON when empty.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub permission_args: Vec<String>,
}

/// Request to attach to or resume an existing vendor session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttachOrResumeRequest {
    pub binding: AdapterIdentityBinding,
    pub vendor_session_id: String,
    pub control_endpoint: Option<String>,
    pub cwd: Option<PathBuf>,
    pub home_dir: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub persona: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub thinking_effort: Option<String>,
    #[serde(default = "default_remote_control")]
    pub remote_control: bool,
    #[serde(default)]
    pub posture: crate::permissions::Posture,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auto_approval: Option<crate::permissions::AutoApproval>,
    /// See [`VendorLaunchRequest::permission_args`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub permission_args: Option<Vec<String>>,
}

impl AttachOrResumeRequest {
    pub fn new(binding: AdapterIdentityBinding, vendor_session_id: impl Into<String>) -> Self {
        Self {
            binding,
            vendor_session_id: vendor_session_id.into(),
            control_endpoint: None,
            cwd: None,
            home_dir: None,
            persona: None,
            model: None,
            thinking_effort: None,
            remote_control: true,
            posture: crate::permissions::Posture::default(),
            auto_approval: None,
            permission_args: None,
        }
    }
}

/// Immutable launch facts used to verify a native startup registration.
pub struct HostedStartupClaim<'a> {
    pub endpoint: &'a VendorDaemonLaunchEvidence,
    pub vendor_session_id: &'a str,
    pub cwd: &'a Path,
    pub persona: &'a str,
    pub project: &'a str,
    pub role: &'a str,
    pub generation: &'a str,
    pub prompt_digest: &'a str,
}

/// A launch prerequisite that is unavailable before a vendor process is started.
/// Separate from launch-plan validation and runtime failures, so schedulers do not spend
/// their crash budget waiting for an external prerequisite.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LaunchPrerequisiteRefusal {
    pub code: String,
    pub detail: String,
}

/// A managed vendor sign-in problem observed before a hosted seat is launched.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LaunchSignInIssue {
    /// The sign-in cached by the daemon was rejected.
    Rejected,
    /// The daemon reports no usable sign-in.
    NotSignedIn,
    /// The probe did not establish the daemon's sign-in status.
    Inconclusive,
}

impl LaunchSignInIssue {
    // The Codex wording moves to `ferrohost-codex` in FerroHost migration phase 4 (#635).
    pub const fn message(self) -> &'static str {
        match self {
            Self::Rejected => {
                "The managed Codex daemon rejected its sign-in. A hosted seat will wait at the sign-in screen until the daemon has a usable sign-in. Run `codex login`, then run `systemctl --user restart codex-app-server-daemon.service` to clear the rejected token from memory."
            }
            Self::NotSignedIn => {
                "The managed Codex daemon has no usable sign-in. A hosted seat will wait at the sign-in screen until the daemon has a usable sign-in. Run `codex login`, then run `systemctl --user restart codex-app-server-daemon.service` so the daemon loads the sign-in."
            }
            Self::Inconclusive => "Codex sign-in not verified.",
        }
    }

    pub const fn blocks_remodel(self) -> bool {
        matches!(self, Self::Rejected | Self::NotSignedIn)
    }
}

/// A shared daemon endpoint and peer returned by an existing launch prerequisite check.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VendorDaemonLaunchEvidence {
    pub config_home: PathBuf,
    pub socket: PathBuf,
    /// Filesystem socket identity: device, inode, ctime seconds, ctime nanoseconds.
    pub socket_identity: Option<(u64, u64, i64, i64)>,
    pub peer_pid: Option<u32>,
}

impl VendorDaemonLaunchEvidence {
    pub fn socket_identity(path: &Path) -> Option<(u64, u64, i64, i64)> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::{FileTypeExt, MetadataExt};

            let metadata = std::fs::metadata(path).ok()?;
            metadata.file_type().is_socket().then(|| {
                (
                    metadata.dev(),
                    metadata.ino(),
                    metadata.ctime(),
                    metadata.ctime_nsec(),
                )
            })
        }
        #[cfg(not(unix))]
        {
            let _ = path;
            None
        }
    }
}

/// The command a runtime session starts in place of a blank shell: run as an argument vector,
/// never through a shell, so no argument needs quoting.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LaunchSpec {
    /// Environment variables set for the command.
    pub env: Vec<(String, String)>,
    /// The program, then its arguments.
    pub argv: Vec<String>,
}

/// Per-session launch options interpreted by the vendor's CLI adapter (`VendorCliAdapter` in
/// `fl-wire` today).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VendorLaunchOptions {
    /// Whether the session should start with the vendor's remote-control / remote-interface
    /// bridge enabled when supported by the vendor CLI (`true` by default).
    pub remote_control: bool,
    /// Permission posture compiled into the vendor's launch flags (`Posture::Auto` by default).
    pub posture: Posture,
    /// Explicit [`AutoApproval`] choice used when `posture == Posture::Auto`. When `None`, the
    /// vendor's compiler default (`fl_core::permissions::Vendor::default_auto_approval`) is used.
    pub auto_approval: Option<AutoApproval>,
    /// The per-session permission arguments the caller already compiled, as
    /// [`VendorLaunchRequest::permission_args`]: when `Some`, the adapter uses exactly these in
    /// place of the flags it would compile from `posture` and `auto_approval`.
    pub permission_args: Option<Vec<String>>,
}

impl Default for VendorLaunchOptions {
    fn default() -> Self {
        Self {
            remote_control: true,
            posture: Posture::Auto,
            auto_approval: None,
            permission_args: None,
        }
    }
}

/// The `Launch` contract: launch prerequisites, sign-in and the launch and resume plans for one
/// vendor CLI.
///
/// FerroLoop has two launch tiers in phase 1 (#635), and both implement this contract. The Hub
/// asks the host tier ([`VendorHostAdapter`]) for a [`VendorLaunchPlan`] first and falls
/// back to the CLI tier (`fl_wire::vendor_adapter::VendorCliAdapter`). The CLI tier composes the
/// executable path, permission flags and environment in FerroLoop. Native arguments can come
/// from a separate [`TerminalLaunch`] implementation.
///
/// Every method except [`Self::default_binary`] has a default, so an adapter implements only
/// what its vendor supports.
pub trait Launch: Adapter {
    /// Default executable name for this vendor CLI.
    fn default_binary(&self) -> &str;

    /// Whether tool commands execute under the hosted CLI process tree.
    fn tool_processes_descend_from_cli(&self) -> bool {
        true
    }

    /// Whether a launch with `thinking_level` (already a plain token) can honour it. The default
    /// refuses: a vendor with no launch option for it must not report a level it never applied.
    /// An `Err` is an actionable message for the operator.
    fn check_thinking_level(&self, _model: Option<&str>, _level: &str) -> Result<(), String> {
        Err(format!(
            "vendor `{}` does not support thinking_level; omit it",
            self.vendor_id()
        ))
    }

    /// Reuse the launch prerequisite check to capture an optional daemon identity.
    /// Implementations must not perform an additional probe.
    fn preflight_launch_with_daemon(
        &self,
        config_home: Option<&Path>,
    ) -> Result<Option<VendorDaemonLaunchEvidence>, LaunchPrerequisiteRefusal> {
        self.preflight_launch(config_home).map(|()| None)
    }

    /// Read-only connectivity check immediately before a hosted launch. The configuration
    /// home is the effective directory pinned into the child.
    fn preflight_launch(
        &self,
        _config_home: Option<&Path>,
    ) -> Result<(), LaunchPrerequisiteRefusal> {
        Ok(())
    }

    /// Check sign-in on the managed daemon for an explicit hosted launch. The configuration
    /// home and working directory match the launch plan. `None` means verified or inapplicable.
    fn probe_launch_auth(&self, _config_home: &Path, _cwd: &Path) -> Option<LaunchSignInIssue> {
        None
    }

    /// Build a deterministic launch plan (`argv`, `env`, `cwd`, `remote_control`) for starting a
    /// new hosted session of this vendor. The default is `Unsupported`: the CLI tier builds its
    /// launch spec with its own FerroLoop method instead.
    fn prepare_launch(
        &self,
        _request: &VendorLaunchRequest,
    ) -> Result<VendorLaunchPlan, VendorAdapterError> {
        Err(VendorAdapterError::Unsupported {
            vendor: self.vendor_id().to_string(),
            operation: "prepare_launch".to_string(),
            reason: format!(
                "vendor `{}` does not support host launch plans",
                self.vendor_id()
            ),
        })
    }

    /// Build a deterministic resume launch plan (`argv`, `env`, `cwd`, `remote_control`) for
    /// resuming an existing session identified by `request.vendor_session_id`. The Hub falls
    /// back to the CLI tier on `Unsupported`.
    fn prepare_resume(
        &self,
        _request: &AttachOrResumeRequest,
    ) -> Result<VendorLaunchPlan, VendorAdapterError> {
        Err(VendorAdapterError::Unsupported {
            vendor: self.vendor_id().to_string(),
            operation: "prepare_resume".to_string(),
            reason: format!(
                "vendor `{}` does not support CLI resume launch plans",
                self.vendor_id()
            ),
        })
    }
}

/// The hosted launch and session capabilities composed by FerroLoop.
///
/// The Hub falls back to the CLI tier when no hosted adapter is registered or the
/// hosted operation supports fallback. Implementations must override
/// [`Launch::prepare_launch`] and [`Session::archive`].
pub trait VendorHostAdapter: Launch + Session {
    /// Exact CLI version qualified for direct, owner-operated terminal navigation.
    /// This never authorizes an automatic choice or infers a vendor decision.
    fn native_menu_cli_version(&self) -> Option<&'static str> {
        None
    }

    /// Opt in to a version-checked reattachment with new registration instructions.
    fn interactive_resume(&self) -> Option<&dyn crate::interactive::InteractiveResume> {
        None
    }

    /// Check a prospective native allocation without creating or retiring a thread.
    fn validate_hosted_thread_options(
        &self,
        _endpoint: &VendorDaemonLaunchEvidence,
        _options: &VendorLaunchOptions,
    ) -> Result<(), VendorAdapterError> {
        Ok(())
    }

    /// Allocate a fresh native thread on the same daemon that passed launch preflight,
    /// applying the same permissions as the subsequent bound launch.
    fn provision_hosted_thread(
        &self,
        _endpoint: &VendorDaemonLaunchEvidence,
        _cwd: &Path,
        _persona: &str,
        _model: Option<&str>,
        _effort: Option<&str>,
        _options: &VendorLaunchOptions,
    ) -> Result<String, VendorAdapterError> {
        Err(VendorAdapterError::Unsupported {
            vendor: self.vendor_id().into(),
            operation: "provision_hosted_thread".into(),
            reason: "native provisioning unavailable".into(),
        })
    }

    /// Archive only on the same peer that allocated this thread.
    fn archive_provisioned_thread(
        &self,
        _endpoint: &VendorDaemonLaunchEvidence,
        _thread: &str,
    ) -> Result<crate::TeardownOutcome, VendorAdapterError> {
        Err(VendorAdapterError::Unsupported {
            vendor: self.vendor_id().into(),
            operation: "archive_provisioned_thread".into(),
            reason: "bound archive unavailable".into(),
        })
    }

    /// Render a launch bound to the freshly allocated native thread. A discovered session ID alone never opts a launch into this operation.
    fn prepare_bound_launch(
        &self,
        _request: &VendorLaunchRequest,
        _thread: &str,
    ) -> Result<VendorLaunchPlan, VendorAdapterError> {
        Err(VendorAdapterError::Unsupported {
            vendor: self.vendor_id().into(),
            operation: "prepare_bound_launch".into(),
            reason: "native binding unavailable".into(),
        })
    }

    /// Inspect the native startup turn for a successful generation-bound registration.
    fn confirms_startup(&self, _claim: &HostedStartupClaim<'_>) -> bool {
        false
    }

    /// Optional environment variable overriding the binary path (for example `"FL_WIRE_CODEX_BIN"`).
    fn binary_env_var(&self) -> Option<&str> {
        None
    }

    /// Validate and normalize requested model and thinking-effort settings, returning their
    /// effective scopes (`Immediate`, `NextTurn`, `RestartRequired`, `Unsupported`).
    fn validate_config(
        &self,
        model: Option<&str>,
        thinking_effort: Option<&str>,
    ) -> Result<VendorConfigSpec, VendorAdapterError>;
}

/// Compiles posture-only permissions for older callers, bound to one vendor by the composer.
pub type HostedPermissionFallback =
    fn(Posture, Option<AutoApproval>) -> Result<Vec<String>, VendorAdapterError>;

/// Use the caller's exact permission arguments, or compile the legacy posture when absent.
/// An explicitly empty list carries the caller's permission decision.
pub fn resolve_hosted_permission_args(
    permission_args: Option<&[String]>,
    posture: Posture,
    auto_approval: Option<AutoApproval>,
    fallback: HostedPermissionFallback,
) -> Result<Vec<String>, VendorAdapterError> {
    match permission_args {
        Some(args) => Ok(args.to_vec()),
        None => fallback(posture, auto_approval),
    }
}

/// Native terminal CLI arguments and startup screen behavior for a caller-composed launch.
///
/// The caller resolves the executable, compiles permission policy and supplies the process
/// environment. This capability can be composed independently of hosted launch and resume plans.
pub trait TerminalLaunch: Launch + Screen {
    /// Environment variable the caller may use to override the default executable.
    fn binary_env_var(&self) -> Option<&str>;

    /// Normalize a requested model ID, returning `None` if a model argument should be omitted.
    fn normalize_model(&self, requested: Option<&str>) -> Option<String>;

    /// Whether the CLI can start with its remote-control mode enabled.
    fn supports_remote_control(&self) -> bool;

    /// Native arguments that enable remote control.
    fn remote_control_args(&self) -> Vec<String>;

    /// Extra native arguments to append to the compiled flags of a posture-only launch.
    /// Callers with explicit permission arguments use those arguments as supplied.
    fn posture_only_launch_args(&self, _posture: Posture) -> &'static [&'static str] {
        &[]
    }

    /// Build the launch spec with an empty environment. Use the resolved `binary` and compiled
    /// `permission_args` as supplied. Callers can use [`Launch::check_thinking_level`] to check
    /// whether a requested level will be honored before constructing the spec.
    fn build_launch_spec(
        &self,
        binary: String,
        model: Option<&str>,
        thinking_level: Option<&str>,
        prompt: &str,
        permission_args: Vec<String>,
        remote_control: bool,
    ) -> LaunchSpec;
}
