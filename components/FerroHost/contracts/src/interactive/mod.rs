//! Independently composable operations on one hosted vendor conversation.
//!
//! Adapters own their qualification tables, native ID syntax and protocol. The host
//! records the selected binding and observed executable version. A hold preserves
//! that choice until the operation can be verified or the owner changes it.

use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::{
    Adapter, AdapterIdentityBinding, AdapterReadiness, AttachOrResumeRequest, TurnDeliveryOutcome,
    VendorAdapterError, valid_release_version,
};

#[cfg(any(test, feature = "conformance"))]
pub mod conformance;
pub mod driver;

pub use driver::{
    InteractiveActivitySnapshot, InteractiveConfigAxis, InteractiveConfigOption,
    InteractiveLaunchRequest, InteractiveOperationCapability, InteractiveOperationSupport,
    InteractivePendingPermission, InteractiveResumeMode, InteractiveResumeRequest,
    InteractiveSessionConfig, InteractiveSessionDriver, InteractiveSessionFactory,
    InteractiveTranscriptAvailability, InteractiveTranscriptEntry, InteractiveTranscriptRole,
    InteractiveTranscriptSnapshot, InteractiveUsageSnapshot,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InteractiveOperation {
    Launch,
    Resume,
    Observe,
    Deliver,
    Reconcile,
    Interrupt,
    DecidePermission,
}

/// One adapter's tested operations for an exact CLI release. A version or help
/// probe alone does not establish that an operation works.
pub struct Qualification {
    pub version: &'static str,
    pub operations: &'static [InteractiveOperation],
}

/// The caller must hold the requested operation. A hold never authorizes
/// another transport, a fresh conversation, or an automatic resend.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum InteractiveHold {
    #[error("adapter does not support {0:?}")]
    Unsupported(InteractiveOperation),
    #[error("CLI version is unknown or unqualified for {0:?}")]
    UnqualifiedVersion(InteractiveOperation),
    #[error("missing or invalid session or request identity")]
    MissingIdentity,
    #[error("requested session differs from the bound session")]
    IdentityMismatch,
    #[error("permission request does not match an outstanding decision")]
    StalePermission,
}

/// Check the requested operation independently. An adapter may qualify a
/// different subset of operations on each version.
pub fn require_operation(
    qualifications: &[Qualification],
    operation: InteractiveOperation,
    observed_version: Option<&str>,
) -> Result<(), InteractiveHold> {
    let observed = observed_version.and_then(valid_release_version);
    let mut hold = InteractiveHold::Unsupported(operation);
    for entry in qualifications {
        if entry.operations.contains(&operation) {
            if observed == Some(entry.version) {
                return Ok(());
            }
            hold = InteractiveHold::UnqualifiedVersion(operation);
        }
    }
    Err(hold)
}

fn valid_id(id: &str) -> bool {
    !id.is_empty() && id.trim() == id && !id.chars().any(char::is_control)
}

fn native_id(binding: &AdapterIdentityBinding) -> Result<&str, InteractiveHold> {
    if !valid_id(&binding.agent_id) || !valid_id(&binding.host_session) {
        return Err(InteractiveHold::MissingIdentity);
    }
    binding
        .vendor_session_id
        .as_deref()
        .filter(|id| valid_id(id))
        .ok_or(InteractiveHold::MissingIdentity)
}

/// Check identity before building a resume plan. The adapter must still validate
/// its native syntax and confirm the same conversation after attaching.
pub fn exact_resume_id(request: &AttachOrResumeRequest) -> Result<&str, InteractiveHold> {
    let id = native_id(&request.binding)?;
    if !valid_id(&request.vendor_session_id) {
        return Err(InteractiveHold::MissingIdentity);
    }
    if id != request.vendor_session_id {
        return Err(InteractiveHold::IdentityMismatch);
    }
    Ok(id)
}

/// Attach an interactive terminal to a saved native session and give it a new
/// generation's registration instructions. The host probes the exact selected
/// binary before invoking this capability. A refusal must not start a fresh chat.
pub trait InteractiveResume: Adapter {
    fn prepare_interactive_resume(
        &self,
        request: &AttachOrResumeRequest,
        initial_prompt: &str,
        binary: &str,
        observed_version: Option<&str>,
    ) -> Result<crate::VendorLaunchPlan, VendorAdapterError>;
}

/// A caller-assigned delivery ID survives a lost acknowledgement. It is distinct
/// from the native turn ID that the vendor may assign only after acceptance.
#[derive(Clone, Copy)]
pub struct TurnRequest<'a> {
    binding: &'a AdapterIdentityBinding,
    request_id: &'a str,
}

impl<'a> TurnRequest<'a> {
    pub fn new(
        binding: &'a AdapterIdentityBinding,
        request_id: &'a str,
    ) -> Result<Self, InteractiveHold> {
        native_id(binding)?;
        if !valid_id(request_id) {
            return Err(InteractiveHold::MissingIdentity);
        }
        Ok(Self {
            binding,
            request_id,
        })
    }

    pub fn binding(self) -> &'a AdapterIdentityBinding {
        self.binding
    }

    pub fn request_id(self) -> &'a str {
        self.request_id
    }
}

/// Read the bound conversation without starting or resuming it. Every port must
/// respect the supplied time budget and recheck the binding at the point of use.
pub trait SessionObserver: Adapter {
    fn observe(
        &self,
        binding: &AdapterIdentityBinding,
        timeout: Duration,
    ) -> Result<AdapterReadiness, VendorAdapterError>;
}

/// Submit once. A timeout after a possible write is `OutcomeUnknown`.
pub trait TurnDelivery: Adapter {
    fn deliver(
        &self,
        request: TurnRequest<'_>,
        text: &str,
        timeout: Duration,
    ) -> TurnDeliveryOutcome;
}

/// Inspect the original request without submitting input. Missing, stale or
/// inconclusive evidence leaves the outcome unknown. Only proof that no write
/// happened permits a rejection.
pub trait TurnReconciliation: Adapter {
    fn reconcile(&self, request: TurnRequest<'_>, timeout: Duration) -> TurnDeliveryOutcome;
}

/// Identifies the exact active turn or in-flight prompt attempt eligible for cancellation on
/// a bound session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ActiveInterruptTarget {
    /// Confirmed server-assigned native turn ID, optionally pinned to the unique prompt
    /// `request_id` of that exact attempt.
    VendorTurnId {
        turn_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        request_id: Option<String>,
    },
    /// Confirmed on-wire in-flight prompt attempt before any server-assigned turn ID has
    /// been observed on that exact attempt.
    InFlightRequestId(String),
}

impl ActiveInterruptTarget {
    pub fn vendor_turn_id(&self) -> Option<&str> {
        match self {
            Self::VendorTurnId { turn_id, .. } => Some(turn_id.as_str()),
            Self::InFlightRequestId(_) => None,
        }
    }

    pub fn request_id(&self) -> Option<&str> {
        match self {
            Self::VendorTurnId { request_id, .. } => request_id.as_deref(),
            Self::InFlightRequestId(request_id) => Some(request_id.as_str()),
        }
    }

    pub fn is_valid(&self) -> bool {
        match self {
            Self::VendorTurnId {
                turn_id,
                request_id,
            } => valid_id(turn_id) && request_id.as_deref().is_none_or(valid_id),
            Self::InFlightRequestId(request_id) => valid_id(request_id),
        }
    }
}

/// Interrupt only the specified active native turn. Reject a stale or missing
/// turn ID before sending any input.
pub trait TurnInterrupt: Adapter {
    fn interrupt(
        &self,
        binding: &AdapterIdentityBinding,
        turn_id: &str,
        timeout: Duration,
    ) -> TurnDeliveryOutcome;

    /// Interrupt an observed active turn or confirmed in-flight prompt attempt.
    ///
    /// Drivers that do not override this method only support unpinned
    /// [`ActiveInterruptTarget::VendorTurnId`] (`request_id: None`); request-pinned targets
    /// (`request_id: Some(_)`) and [`ActiveInterruptTarget::InFlightRequestId`] are rejected
    /// without sending any transport input.
    fn interrupt_target(
        &self,
        binding: &AdapterIdentityBinding,
        target: &ActiveInterruptTarget,
        timeout: Duration,
    ) -> TurnDeliveryOutcome {
        if !target.is_valid() {
            return TurnDeliveryOutcome::Rejected {
                reason: "invalid interrupt target identity".to_owned(),
            };
        }
        match target {
            ActiveInterruptTarget::VendorTurnId {
                turn_id,
                request_id: None,
            } => self.interrupt(binding, turn_id, timeout),
            ActiveInterruptTarget::VendorTurnId {
                request_id: Some(_),
                ..
            } => TurnDeliveryOutcome::Rejected {
                reason: "driver does not support request-pinned turn cancellation".to_owned(),
            },
            ActiveInterruptTarget::InFlightRequestId(_) => TurnDeliveryOutcome::Rejected {
                reason: "driver requires an observed active native turn_id to interrupt".to_owned(),
            },
        }
    }
}

/// A request observed on the bound session. Its vendor request ID is scoped to
/// the turn and the full host generation, including process birth evidence.
///
/// # Uniqueness Invariant
///
/// `(binding, turn_id, request_id)` uniquely identifies one permission instance
/// within a session. Drivers MUST NOT reuse `(binding, turn_id, request_id)` for
/// a different tool call within the same turn (and must fence or refuse any
/// same-turn key reuse). Reusing `request_id` on a later turn with a distinct
/// `turn_id` is valid.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PermissionRequest {
    pub binding: AdapterIdentityBinding,
    pub turn_id: String,
    pub request_id: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PermissionDecision {
    AllowOnce,
    Deny,
}

/// Keep one instance per open request. The controller owns persistence and
/// deduplication of vendor events across restarts and reconnects.
pub struct PendingPermission(Option<PermissionRequest>);

impl PendingPermission {
    pub fn new(request: PermissionRequest) -> Result<Self, InteractiveHold> {
        native_id(&request.binding)?;
        if !valid_id(&request.turn_id) || !valid_id(&request.request_id) {
            return Err(InteractiveHold::MissingIdentity);
        }
        Ok(Self(Some(request)))
    }

    /// Consume the pending request before transport I/O. A late, mismatched
    /// or duplicate decision cannot consume a different pending request.
    pub fn decide(
        &mut self,
        request: &PermissionRequest,
        decision: PermissionDecision,
    ) -> Result<PermissionResponse, InteractiveHold> {
        self.0
            .take_if(|pending| pending == request)
            .map(|request| PermissionResponse { request, decision })
            .ok_or(InteractiveHold::StalePermission)
    }
}

/// Only a matching pending request can produce this single-use response.
pub struct PermissionResponse {
    request: PermissionRequest,
    decision: PermissionDecision,
}

impl PermissionResponse {
    pub fn request(&self) -> &PermissionRequest {
        &self.request
    }

    pub fn decision(&self) -> PermissionDecision {
        self.decision
    }
}

/// Explicit per-attempt transport write evidence for a permission response.
///
/// Callers MUST NOT infer [`Self::ProvedZeroBytesWritten`] from observed readiness,
/// empty pending permission snapshots, or error message strings.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum PermissionWriteDisposition {
    /// The adapter proved zero bytes of the permission response were written to the
    /// transport (pre-flight rejection before any write attempt, or a proved zero-byte
    /// transport error before local publication).
    ProvedZeroBytesWritten,
    /// Bytes were written, may have been partially written, or zero-byte non-transmission
    /// could not be proved. This is the fail-closed default.
    #[default]
    WrittenOrUnknown,
}

/// Result of a single [`PermissionResponder::respond_with_disposition`] attempt, pairing
/// the delivery outcome with explicit per-attempt transport write evidence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PermissionRespondResult {
    pub outcome: TurnDeliveryOutcome,
    pub write_disposition: PermissionWriteDisposition,
}

/// Send one correlated response. Check the request is still pending on this
/// connection. A lost reply leaves its outcome unknown.
///
/// Implementations rely on `(binding, turn_id, request_id)` uniquely identifying
/// one permission instance within a session: a driver MUST NOT reuse
/// `(binding, turn_id, request_id)` for a different tool call within the same
/// turn (and must fence/refuse same-turn reuse), while reusing `request_id` on a
/// later turn (distinct `turn_id`) is valid.
pub trait PermissionResponder: Adapter {
    /// Respond to the exact pending permission instance identified by
    /// `(binding, turn_id, request_id)`.
    ///
    /// Drivers MUST guarantee `(binding, turn_id, request_id)` is never reused
    /// for a distinct tool call within the same turn and MUST reject stale or
    /// mismatched responses rather than applying them to a different tool call.
    fn respond(&self, response: PermissionResponse, timeout: Duration) -> TurnDeliveryOutcome;

    /// Respond to the exact pending permission instance identified by
    /// `(binding, turn_id, request_id)` and propagate explicit per-attempt
    /// transport write evidence alongside the [`TurnDeliveryOutcome`].
    ///
    /// The default implementation fails closed: [`TurnDeliveryOutcome::Rejected`] maps to
    /// [`PermissionWriteDisposition::ProvedZeroBytesWritten`], while both
    /// [`TurnDeliveryOutcome::Accepted`] and [`TurnDeliveryOutcome::OutcomeUnknown`] map to
    /// [`PermissionWriteDisposition::WrittenOrUnknown`]. Adapters that can prove a zero-byte
    /// transport failure on [`TurnDeliveryOutcome::OutcomeUnknown`] (and wrapper drivers
    /// forwarding to them) MUST override this method directly.
    fn respond_with_disposition(
        &self,
        response: PermissionResponse,
        timeout: Duration,
    ) -> PermissionRespondResult {
        let outcome = self.respond(response, timeout);
        let write_disposition = match outcome {
            TurnDeliveryOutcome::Rejected { .. } => {
                PermissionWriteDisposition::ProvedZeroBytesWritten
            }
            TurnDeliveryOutcome::Accepted { .. } | TurnDeliveryOutcome::OutcomeUnknown { .. } => {
                PermissionWriteDisposition::WrittenOrUnknown
            }
        };
        PermissionRespondResult {
            outcome,
            write_disposition,
        }
    }
}

#[cfg(test)]
mod tests;
