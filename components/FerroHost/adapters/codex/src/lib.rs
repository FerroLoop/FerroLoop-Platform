//! Codex's implementation of FerroHost adapter contracts.

mod app_server;
mod catalog;
mod doctor;
mod hosted_launch;
#[cfg(target_os = "linux")]
mod interactive;
#[cfg(any(target_os = "linux", test))]
mod interactive_transcript;
mod mcp;
mod startup;
#[cfg(unix)]
mod thread_permissions;

pub use app_server::{
    CODEX_CONTROL_SOCKET_REL, CODEX_RPC_TIMEOUT, CodexThreadReadiness, archive_codex_target,
    archive_codex_thread, interrupt_codex_turn, preflight_hosted_codex_daemon,
    probe_codex_launch_auth, probe_codex_thread_readiness, probe_codex_thread_readiness_evidence,
    resolve_codex_control_socket, resolve_hosted_control_socket, steer_codex_turn,
    submit_codex_turn,
};
pub use catalog::CodexCatalogAdapter;
pub use doctor::CodexVersionAdapter;
pub use ferrohost_codex_terminal::{CODEX_BINARY, CODEX_BINARY_ENV_VAR};
pub use hosted_launch::{
    HostedCodexAdapter, build_hosted_argv, prepare_hosted_launch, resolve_hosted_binary,
    validate_hosted_config, validate_hosted_config_spec,
};
#[cfg(target_os = "linux")]
pub use interactive::{CodexInteractiveSession, CodexInteractiveSessionFactory};
pub use mcp::CodexMcpAdapter;

/// Linux CLI version represented by the registry's help fixtures. This is syntax evidence only.
pub const CLI_SURFACE_VERSION: &str = "0.180.0";
