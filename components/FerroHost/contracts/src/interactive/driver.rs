//! Vendor-neutral interactive session driver and factory contracts.
//!
//! These DTOs and object-safe traits invert control between `fl-core` / `fl-hub` and concrete
//! interactive protocol drivers (such as opt-in Antigravity ACP) without leaking any vendor wire
//! types into `ferrohost-contracts`, `fl-core`, or `fl-hub`.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::interactive::{
    ActiveInterruptTarget, PermissionRequest, PermissionResponder, SessionObserver, TurnDelivery,
    TurnInterrupt, TurnReconciliation,
};
use crate::{Adapter, AdapterIdentityBinding, AttachOrResumeRequest, Posture, VendorAdapterError};

/// Mode used when reattaching to an existing persisted interactive session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InteractiveResumeMode {
    /// Reattach without replaying historical turns.
    Resume,
    /// Reattach and replay historical turns to seed local tracking state.
    Load,
}

/// One selectable value advertised on an interactive configuration axis.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InteractiveConfigOption {
    pub value: String,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}

/// One server-advertised dynamic configuration axis (`model`, `thought_level`, or `mode`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InteractiveConfigAxis {
    pub id: String,
    pub name: String,
    pub current_value: String,
    pub options: Vec<InteractiveConfigOption>,
}

/// Snapshot of a live interactive session's advertised dynamic configuration.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct InteractiveSessionConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<InteractiveConfigAxis>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub thought_level: Option<InteractiveConfigAxis>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<InteractiveConfigAxis>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tier_name: Option<String>,
}

/// Vendor-neutral context and per-turn token usage snapshot reported by an interactive session.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct InteractiveUsageSnapshot {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub used_tokens: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context_window_tokens: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub input_tokens: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub output_tokens: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cached_read_tokens: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cached_write_tokens: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub thought_tokens: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub total_tokens: Option<u64>,
}

/// Capability classification for one high-level interactive session operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InteractiveOperationCapability {
    Supported,
    Unsupported,
    Unproven,
}

impl InteractiveOperationCapability {
    /// Returns `true` only when the operation is explicitly [`Self::Supported`].
    pub fn is_supported(self) -> bool {
        self == Self::Supported
    }
}

/// Explicit operation-support matrix exposed by an interactive session factory or live driver.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct InteractiveOperationSupport {
    pub approvals: InteractiveOperationCapability,
    pub interrupt: InteractiveOperationCapability,
    pub reset: InteractiveOperationCapability,
    pub compact: InteractiveOperationCapability,
    pub thread_identity: InteractiveOperationCapability,
    pub usage: InteractiveOperationCapability,
}

/// Pending server-initiated permission prompt paired with neutral tool and option metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InteractivePendingPermission {
    pub request: PermissionRequest,
    pub tool_call_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    pub allow_once_available: bool,
    pub deny_available: bool,
}

/// Request to launch a fresh supervised interactive session through an [`InteractiveSessionFactory`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InteractiveLaunchRequest {
    pub binding: AdapterIdentityBinding,
    pub cwd: PathBuf,
    #[serde(default)]
    pub posture: Posture,
    #[serde(default)]
    pub sandbox: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub binary_override: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub system_prompt_append: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub extra_env: Vec<(String, String)>,
}

/// Request to strictly reattach to an existing persisted interactive session through an
/// [`InteractiveSessionFactory`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InteractiveResumeRequest {
    pub request: AttachOrResumeRequest,
    pub cwd: PathBuf,
    #[serde(default)]
    pub posture: Posture,
    #[serde(default)]
    pub sandbox: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub binary_override: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub extra_env: Vec<(String, String)>,
    pub mode: InteractiveResumeMode,
}

/// Object-safe, thread-safe contract over one live bound interactive vendor session.
///
/// # Permission Identity Invariant
///
/// Across [`Self::pending_permissions`] and [`PermissionResponder::respond`],
/// `(binding, turn_id, request_id)` uniquely identifies one permission instance
/// within a session. A driver MUST NOT reuse `(binding, turn_id, request_id)` for
/// a different tool call within the same turn (and must fence/refuse any same-turn
/// key reuse), while reusing `request_id` on a later turn (distinct `turn_id`) is
/// valid.
pub trait InteractiveSessionDriver:
    SessionObserver
    + TurnDelivery
    + TurnReconciliation
    + TurnInterrupt
    + PermissionResponder
    + Send
    + Sync
{
    fn binding(&self) -> AdapterIdentityBinding;

    fn vendor_session_id(&self) -> String;

    fn active_turn_id(&self) -> Option<String>;

    /// Non-blocking snapshot of the exact active turn or confirmed in-flight prompt attempt
    /// currently eligible for cancellation, if any.
    fn active_interrupt_target(&self) -> Option<ActiveInterruptTarget> {
        self.active_turn_id()
            .map(|turn_id| ActiveInterruptTarget::VendorTurnId {
                turn_id,
                request_id: None,
            })
    }

    fn config(&self) -> InteractiveSessionConfig;

    fn set_model(
        &self,
        model: &str,
        timeout: Duration,
    ) -> Result<InteractiveSessionConfig, VendorAdapterError>;

    fn set_thought_level(
        &self,
        level: &str,
        timeout: Duration,
    ) -> Result<InteractiveSessionConfig, VendorAdapterError>;

    fn set_mode(
        &self,
        mode: &str,
        allow_escalation: bool,
        timeout: Duration,
    ) -> Result<InteractiveSessionConfig, VendorAdapterError>;

    fn pending_permissions(&self) -> Vec<InteractivePendingPermission>;

    fn usage_snapshot(&self) -> Option<InteractiveUsageSnapshot>;

    fn operation_support(&self) -> InteractiveOperationSupport;

    fn close_session(&self, timeout: Duration) -> Result<(), VendorAdapterError>;
}

/// Object-safe, thread-safe factory that launches or resumes [`InteractiveSessionDriver`] instances
/// for one vendor.
pub trait InteractiveSessionFactory: Adapter + Send + Sync {
    fn launch(
        &self,
        request: &InteractiveLaunchRequest,
        timeout: Duration,
    ) -> Result<Arc<dyn InteractiveSessionDriver>, VendorAdapterError>;

    fn resume(
        &self,
        request: &InteractiveResumeRequest,
        timeout: Duration,
    ) -> Result<Arc<dyn InteractiveSessionDriver>, VendorAdapterError>;

    fn operation_support(&self) -> InteractiveOperationSupport;
}
