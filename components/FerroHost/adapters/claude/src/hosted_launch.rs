use std::path::{Path, PathBuf};

use ferrohost_claude_terminal::{build_hosted_args, validate_hosted_config, validate_session_id};
use ferrohost_contracts::{
    Adapter, AttachOrResumeRequest, ConfigEffectiveScope, HostedPermissionFallback, Launch,
    PostCompactionContext, Session, TeardownOutcome, TeardownTarget, VendorAdapterError,
    VendorConfigSpec, VendorHostAdapter, VendorLaunchPlan, VendorLaunchRequest,
    resolve_hosted_permission_args,
};

use crate::{CLAUDE_BINARY, CLAUDE_BINARY_ENV_VAR, ClaudeHostedLaunch, ClaudeSessionAdapter};

/// Hosted Claude launch and session operations.
#[derive(Debug)]
pub struct HostedClaudeAdapter {
    permission_fallback: HostedPermissionFallback,
}

impl HostedClaudeAdapter {
    /// Compose with the caller's Claude-specific compiler for legacy posture-only requests.
    pub const fn new(permission_fallback: HostedPermissionFallback) -> Self {
        Self {
            permission_fallback,
        }
    }
}

impl Adapter for HostedClaudeAdapter {
    fn vendor_id(&self) -> &'static str {
        CLAUDE_BINARY
    }
}

impl Launch for HostedClaudeAdapter {
    fn default_binary(&self) -> &str {
        CLAUDE_BINARY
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
        let permission_args = resolve_hosted_permission_args(
            request.permission_args.as_deref(),
            request.posture,
            request.auto_approval,
            self.permission_fallback,
        )?;
        prepare_hosted_resume(request, permission_args)
    }
}

impl VendorHostAdapter for HostedClaudeAdapter {
    fn binary_env_var(&self) -> Option<&str> {
        Some(CLAUDE_BINARY_ENV_VAR)
    }

    fn validate_config(
        &self,
        model: Option<&str>,
        thinking_effort: Option<&str>,
    ) -> Result<VendorConfigSpec, VendorAdapterError> {
        validate_hosted_config_spec(model, thinking_effort)
    }
}

impl Session for HostedClaudeAdapter {
    fn find_active_session_transcript_path(
        &self,
        home_dir: &Path,
        vendor_session_id: &str,
    ) -> Result<Option<PathBuf>, VendorAdapterError> {
        ClaudeSessionAdapter.find_active_session_transcript_path(home_dir, vendor_session_id)
    }

    fn repair_session_transcript_tail(
        &self,
        transcript_path: &Path,
    ) -> Result<usize, VendorAdapterError> {
        ClaudeSessionAdapter.repair_session_transcript_tail(transcript_path)
    }

    fn estimate_post_compaction_context(
        &self,
        transcript_path: &Path,
    ) -> Result<PostCompactionContext, VendorAdapterError> {
        ClaudeSessionAdapter.estimate_post_compaction_context(transcript_path)
    }

    fn archive(&self, target: &TeardownTarget) -> Result<TeardownOutcome, VendorAdapterError> {
        ClaudeSessionAdapter.archive(target)
    }
}

/// Validate hosted Claude settings and report when each setting takes effect.
pub fn validate_hosted_config_spec(
    model: Option<&str>,
    thinking_effort: Option<&str>,
) -> Result<VendorConfigSpec, VendorAdapterError> {
    let (normalized_model, normalized_thinking_effort) =
        validate_hosted_config(model, thinking_effort)?;
    Ok(VendorConfigSpec {
        normalized_model,
        normalized_thinking_effort,
        model_scope: ConfigEffectiveScope::NextLaunch,
        thinking_effort_scope: ConfigEffectiveScope::NextLaunch,
    })
}

/// Prepare a new hosted Claude session with the caller's compiled permission arguments.
/// The supplied vector is used verbatim, including when empty.
pub fn prepare_hosted_launch(
    request: &VendorLaunchRequest,
    permission_args: Vec<String>,
) -> Result<VendorLaunchPlan, VendorAdapterError> {
    let (model, effort) =
        validate_hosted_config(request.model.as_deref(), request.thinking_effort.as_deref())?;
    let home_dir = request.home_dir.as_deref();
    let binary = resolve_hosted_binary_from_env(home_dir);
    let session_id = request
        .binding
        .vendor_session_id
        .as_deref()
        .map(str::trim)
        .filter(|id| !id.is_empty())
        .map(|id| validate_session_id(id, "prepare_launch"))
        .transpose()?;
    let argv = build_hosted_argv(
        &binary,
        request.remote_control,
        &permission_args,
        model.as_deref(),
        effort.as_deref(),
        ClaudeHostedLaunch::New {
            session_id,
            persona: &request.persona,
            prompt: &request.initial_prompt,
        },
    );
    Ok(VendorLaunchPlan {
        vendor_id: CLAUDE_BINARY.to_owned(),
        binary,
        argv,
        env: build_hosted_env(&request.persona, home_dir),
        cwd: request.cwd.clone(),
        remote_control: request.remote_control,
        permission_args,
    })
}

/// Prepare an explicit hosted Claude resume with the caller's compiled permission arguments.
/// The supplied vector is used verbatim, including when empty.
pub fn prepare_hosted_resume(
    request: &AttachOrResumeRequest,
    permission_args: Vec<String>,
) -> Result<VendorLaunchPlan, VendorAdapterError> {
    ferrohost_claude_terminal::validate_resume_uuid(&request.vendor_session_id)?;
    let session_id =
        ferrohost_contracts::interactive::exact_resume_id(request).map_err(|hold| {
            VendorAdapterError::MissingSessionIdentity {
                vendor: CLAUDE_BINARY.into(),
                reason: hold.to_string(),
            }
        })?;
    let (model, effort) =
        validate_hosted_config(request.model.as_deref(), request.thinking_effort.as_deref())?;
    let home_dir = request.home_dir.as_deref();
    let binary = resolve_hosted_binary_from_env(home_dir);
    let persona = request.persona.as_deref().unwrap_or("");
    let argv = build_hosted_argv(
        &binary,
        request.remote_control,
        &permission_args,
        model.as_deref(),
        effort.as_deref(),
        ClaudeHostedLaunch::Resume {
            session_id,
            persona,
        },
    );
    Ok(VendorLaunchPlan {
        vendor_id: CLAUDE_BINARY.to_owned(),
        binary,
        argv,
        env: build_hosted_env(persona, home_dir),
        cwd: request.cwd.clone(),
        remote_control: request.remote_control,
        permission_args,
    })
}

/// Resolve a hosted executable using the ambient binary override and home fallback.
pub fn resolve_hosted_binary_from_env(home_dir: Option<&Path>) -> String {
    let binary_override = std::env::var(CLAUDE_BINARY_ENV_VAR).ok();
    let environment_home = std::env::var_os("HOME");
    resolve_hosted_binary(
        binary_override.as_deref(),
        home_dir,
        environment_home.as_deref().map(Path::new),
    )
}

/// Resolve a hosted executable from the supplied override or selected home.
pub fn resolve_hosted_binary(
    binary_override: Option<&str>,
    home_dir: Option<&Path>,
    environment_home: Option<&Path>,
) -> String {
    if let Some(binary) = binary_override
        .map(str::trim)
        .filter(|value| !value.is_empty())
    {
        return binary.to_owned();
    }
    if let Some(home) = home_dir
        .filter(|path| !path.as_os_str().is_empty())
        .or(environment_home)
    {
        let candidate = home.join(".local").join("bin").join(CLAUDE_BINARY);
        if candidate.is_file() {
            return candidate.to_string_lossy().into_owned();
        }
    }
    CLAUDE_BINARY.to_owned()
}

fn build_hosted_env(persona: &str, home_dir: Option<&Path>) -> Vec<(String, String)> {
    let mut env = Vec::new();
    let persona = persona.trim();
    if !persona.is_empty() {
        env.push(("AGENT_PERSONA".to_owned(), persona.to_owned()));
    }
    let home = home_dir
        .filter(|path| !path.as_os_str().is_empty())
        .map(Path::to_path_buf)
        .or_else(|| std::env::var_os("HOME").map(PathBuf::from));
    if let Some(home) = home {
        let local_bin = home.join(".local").join("bin");
        let current = std::env::var("PATH").unwrap_or_default();
        let path = if std::env::split_paths(&current).any(|entry| entry == local_bin) {
            current
        } else if current.is_empty() {
            format!("{}:/usr/local/bin:/usr/bin:/bin", local_bin.display())
        } else {
            format!("{}:{current}", local_bin.display())
        };
        env.push(("PATH".to_owned(), path));
    }
    env
}

/// Render hosted argv with the selected executable, validated config and precompiled permissions.
pub fn build_hosted_argv(
    binary: &str,
    remote_control: bool,
    permission_args: &[String],
    model: Option<&str>,
    effort: Option<&str>,
    launch: ClaudeHostedLaunch<'_>,
) -> Vec<String> {
    let mut argv = vec![binary.to_owned()];
    argv.extend(build_hosted_args(
        remote_control,
        permission_args,
        model,
        effort,
        launch,
    ));
    argv
}
