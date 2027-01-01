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
use crate::{
    Adapter, AdapterIdentityBinding, AdapterReadiness, AttachOrResumeRequest, Posture,
    VendorAdapterError,
};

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

/// Strictly display-only, non-blocking activity snapshot paired with [`AdapterReadiness`].
///
/// `active_work` distinguishes confirmed active turn or tool execution (`Some(true)`) from
/// hold-only [`AdapterReadiness::Busy`] states such as settled permission uncertainty fences or
/// unresolved delivery evidence (`Some(false)`). When a driver does not distinguish them,
/// `active_work` is `None`.
///
/// This snapshot is for UI/display projection only and MUST NEVER govern prompt admission,
/// interrupt eligibility, or fence clearance.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct InteractiveActivitySnapshot {
    pub readiness: AdapterReadiness,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_work: Option<bool>,
}

/// Speaker role for one user-visible interactive transcript entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InteractiveTranscriptRole {
    User,
    Assistant,
}

/// Availability state of a vendor-neutral interactive session transcript projection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InteractiveTranscriptAvailability {
    /// Complete or verified-empty user-visible transcript is available.
    Available,
    /// Only a subset or suffix of user-visible conversation messages is available.
    Partial,
    /// No supported interactive transcript source is available for this session.
    Unavailable,
}

/// One user-visible conversation message projected from an interactive session.
///
/// This contract carries only user-visible conversation messages and intentionally omits any
/// private-reasoning or `thinking` field so internal model reasoning can never cross the
/// contract boundary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InteractiveTranscriptEntry {
    pub role: InteractiveTranscriptRole,
    pub content: String,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub streaming: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entry_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub turn_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_request_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_at: Option<String>,
}

/// Non-blocking snapshot of user-visible conversation messages projected from an interactive
/// session.
///
/// Transcript projections are display/inspection snapshots only and MUST NEVER be treated as
/// delivery or execution proof.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InteractiveTranscriptSnapshot {
    pub availability: InteractiveTranscriptAvailability,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub binding: Option<AdapterIdentityBinding>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unavailable_reason: Option<String>,
    #[serde(default)]
    pub entries: Vec<InteractiveTranscriptEntry>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub truncated: bool,
    #[serde(default)]
    pub revision: u64,
}

impl InteractiveTranscriptSnapshot {
    /// Construct an [`InteractiveTranscriptAvailability::Available`] transcript snapshot.
    ///
    /// An empty `entries` list with `Available` explicitly distinguishes a verified empty
    /// conversation from [`InteractiveTranscriptAvailability::Partial`] or
    /// [`InteractiveTranscriptAvailability::Unavailable`].
    pub fn available(
        entries: Vec<InteractiveTranscriptEntry>,
        truncated: bool,
        revision: u64,
    ) -> Self {
        Self {
            availability: InteractiveTranscriptAvailability::Available,
            binding: None,
            unavailable_reason: None,
            entries,
            truncated,
            revision,
        }
    }

    /// Construct an [`InteractiveTranscriptAvailability::Partial`] transcript snapshot
    /// (for example, when only a suffix or subset of turns is available after resume).
    pub fn partial(
        entries: Vec<InteractiveTranscriptEntry>,
        truncated: bool,
        revision: u64,
    ) -> Self {
        Self {
            availability: InteractiveTranscriptAvailability::Partial,
            binding: None,
            unavailable_reason: None,
            entries,
            truncated,
            revision,
        }
    }

    /// Construct an [`InteractiveTranscriptAvailability::Unavailable`] transcript snapshot
    /// with a machine-readable reason code.
    pub fn unavailable(reason: impl Into<String>) -> Self {
        Self {
            availability: InteractiveTranscriptAvailability::Unavailable,
            binding: None,
            unavailable_reason: Some(reason.into()),
            entries: Vec::new(),
            truncated: false,
            revision: 0,
        }
    }

    /// Attach the exact [`AdapterIdentityBinding`] pinning this snapshot to one bound
    /// interactive session generation.
    pub fn with_binding(mut self, binding: AdapterIdentityBinding) -> Self {
        self.binding = Some(binding);
        self
    }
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

    /// Non-blocking snapshot of user-visible conversation messages projected from this session.
    ///
    /// Implementations MUST project only supported user-visible conversation messages from the
    /// interactive protocol stream or official session replay (never private reasoning / thinking
    /// chunks and never vendor-internal database scraping).
    ///
    /// Transcript text and snapshot contents MUST NEVER be treated as delivery or execution
    /// proof; delivery, reconciliation, and interrupt authority remain exclusively with
    /// [`TurnDelivery`], [`TurnReconciliation`], and [`TurnInterrupt`].
    fn transcript_snapshot(&self) -> InteractiveTranscriptSnapshot {
        InteractiveTranscriptSnapshot::unavailable("source_not_available")
            .with_binding(self.binding())
    }

    fn operation_support(&self) -> InteractiveOperationSupport;

    /// Strictly display-only, non-blocking observation pairing [`AdapterReadiness`] with whether
    /// the session currently has confirmed active turn or tool execution (`active_work`).
    ///
    /// Drivers that can distinguish confirmed active work from hold-only `Busy` states (such as
    /// settled permission holds or unresolved delivery fences) should override this method
    /// atomically alongside [`SessionObserver::observe`].
    fn observe_activity(
        &self,
        binding: &AdapterIdentityBinding,
        timeout: Duration,
    ) -> Result<InteractiveActivitySnapshot, VendorAdapterError> {
        let readiness = self.observe(binding, timeout)?;
        Ok(InteractiveActivitySnapshot {
            readiness,
            active_work: None,
        })
    }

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
