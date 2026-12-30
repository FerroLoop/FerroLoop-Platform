//! Claude Code catalog, hosted launch, session archive, and Doctor evidence for FerroHost.

mod catalog;
mod doctor;
mod hosted_launch;
mod mcp;
mod session;

pub use catalog::ClaudeCatalogAdapter;
pub use doctor::{CLAUDE_HOSTED_SETTINGS, CLAUDE_MANAGED_DIR, ClaudeVersionAdapter};
pub use ferrohost_claude_terminal::{
    CLAUDE_BINARY, CLAUDE_BINARY_ENV_VAR, CLAUDE_SUPPORTED_EFFORTS,
    ClaudeTerminalLaunch as ClaudeHostedLaunch, display_name_for_persona, normalize_plain_model,
    plain_thinking_level, split_window_tag, validate_hosted_config,
};
pub use ferrohost_contracts::argv::{
    is_plain_model_id, positional_prompt_argument as safe_positional_prompt,
};
pub use hosted_launch::{
    HostedClaudeAdapter, build_hosted_argv, prepare_hosted_launch, prepare_hosted_resume,
    resolve_hosted_binary, resolve_hosted_binary_from_env, validate_hosted_config_spec,
};
pub use mcp::ClaudeMcpAdapter;
pub use session::ClaudeSessionAdapter;

/// Linux CLI version represented by the registry's help fixtures. This is syntax evidence only.
pub const CLI_SURFACE_VERSION: &str = "2.1.358";
