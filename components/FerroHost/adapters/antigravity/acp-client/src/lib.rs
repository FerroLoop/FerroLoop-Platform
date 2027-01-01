//! Supervised 1:1 stdio ACP client and interactive session controller for Antigravity
//! (`agy acp`).
//!
//! Implements all five `ferrohost_contracts::interactive` session traits (`SessionObserver`,
//! `TurnDelivery`, `TurnReconciliation`, `TurnInterrupt`, and `PermissionResponder`) over a
//! zero-deadlock reader/writer architecture with strict identity, capability, non-escalation,
//! and causal-reconciliation invariants.

pub mod error;
pub mod interactive;
pub mod process;
pub mod session;
pub mod transcript;

#[cfg(test)]
mod fake_server;
#[cfg(test)]
mod tests;

pub use error::AcpClientError;
pub use ferrohost_antigravity_acp_protocol::{
    AcpAgentCapabilities, AcpAuthMethod, AcpConfigAxis, AcpConfigOptionValue, AcpLaunchPosture,
    AcpOperation, AcpOperationStatus, AcpOperationSupport, AcpPermissionOption,
    AcpPermissionOptionKind, AcpPermissionRequest, AcpSessionConfig, AcpSessionId, AcpSessionInfo,
    AcpSessionUpdate, AcpSessionUpdateKind, AcpStopReason, AcpTierInfo, AcpToolCall,
    AcpToolCallStatus, AcpToolCallUpdate, AcpTurnUsage, AcpUsageUpdate, InitializeResult,
    PendingAcpPermission, PromptResult, RpcId, SessionListResult,
};
pub use process::{
    ACP_AUTO_UPDATE_DISABLE_ENV, AcpLaunchConfig, AcpProcessControl, AcpReadWaiter, AcpTransport,
    AcpTransportReader, NonBlockingAcpReader, STDERR_RING_CAPACITY, SupervisedStdioChild,
    TryReadStatus, is_ferro_env_key, read_bounded_line,
};
pub use session::{
    ACP_CLIENT_NAME, ACP_CLIENT_VERSION, AcpResumeMode, AcpSession, ActiveTurnHandle,
    ReconcileReplayLoader, StdioReconcileReplayLoader, VENDOR_ID, load_replay_over_transport,
};
pub use transcript::{
    MAX_TRANSCRIPT_ENTRIES, MAX_TRANSCRIPT_ENTRY_BYTES, MAX_TRANSCRIPT_TOTAL_BYTES,
};
