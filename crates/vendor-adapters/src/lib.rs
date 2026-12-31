//! The `fl-cli` composition facade for native and FerroLoop-specific adapter defaults.

pub use ferrohost_adapter_registry::{
    default_antigravity_mcp_adapter, default_attempt_dialects, default_claude_mcp_adapter,
    default_codex_mcp_adapter, default_grok_mcp_adapter, default_muse_mcp_adapter,
    default_terminal_adapters,
};
pub use fl_vendor_adapter_compat::{
    AntigravityAcpSessionDriver, AntigravityInteractiveSessionFactory, ClaudeHostAdapter,
    ClaudePostCompactionContext, CodexHostAdapter, claude, codex, default_catalog_registry,
    default_interactive_session_registry, default_vendor_host_adapter_registry,
    default_vendor_version_registry, prune_muse_restore_roster,
};
#[doc(hidden)]
pub use fl_vendor_adapter_compat::{local_wire_copies, muse_wire_copies};
