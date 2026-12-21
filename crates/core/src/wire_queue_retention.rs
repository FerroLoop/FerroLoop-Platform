//! Local FIFO head reservations preserve receipt evidence across Wire pruning.

use crate::ferrowire::{
    DeliveryReceipt, DeliveryStatus, WIRE_QUEUE_GUARD_BATCH_LIMIT, WireDeliveryClaim,
    WireDeliveryRuntime, WireMessage, WireQueueGuardEvidence, WireQueueGuardHeads,
    hosted_codex_runtime_slug, matches_hosted_codex_scheduler_runtime,
};
use crate::ids::{MessageId, RevisionId};
use crate::iri::Iri;
use crate::state::{StatePayload, validate_slug};
use crate::store::StoreError;
use crate::wire_delivery::{Digest, canonical_generation};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

/// Startup seeds the scheduler's retained-fence table before enabling workers.
pub const WIRE_QUEUE_STARTUP_HEAD_LIMIT: usize = 128;

/// One reservation per active (512) or retained (128) scheduler lane.
pub const WIRE_QUEUE_RETENTION_LIMIT: usize =
    WIRE_QUEUE_GUARD_BATCH_LIMIT + WIRE_QUEUE_STARTUP_HEAD_LIMIT;

/// Workspace Runtime key and assignment check for a canonical scheduler lane.
#[doc(hidden)]
pub struct SchedulerRuntime<'a> {
    lane: &'a str,
}

impl<'a> SchedulerRuntime<'a> {
    pub fn for_lane(lane: &'a str) -> Self {
        Self { lane }
    }

    pub fn slug(&self) -> String {
        hosted_codex_runtime_slug(self.lane)
    }

    /// Match the running assignment used for admission. Delivery readiness is checked separately.
    pub fn matches(&self, payload: &StatePayload) -> bool {
        matches_hosted_codex_scheduler_runtime(self.lane, payload)
    }
}

/// The original local message incarnation and receipts committed by a fresh
/// scheduler send. This is process-local admission evidence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WireSendEnrollment {
    pub message: WireMessage,
    pub message_seq: u64,
    pub receipts: Vec<DeliveryReceipt>,
}

impl WireSendEnrollment {
    pub fn into_send(self) -> (WireMessage, Vec<DeliveryReceipt>) {
        (self.message, self.receipts)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WireQueueReceiptPin {
    pub lane: String,
    pub recipient_id: Iri,
    pub message_id: MessageId,
    pub message_seq: u64,
}

impl WireQueueReceiptPin {
    pub fn from_evidence(lane: String, evidence: &WireQueueGuardEvidence) -> Self {
        Self {
            lane,
            recipient_id: evidence.receipt.recipient_id.clone(),
            message_id: evidence.receipt.message_id.clone(),
            message_seq: evidence.message_seq,
        }
    }

    fn valid(&self) -> bool {
        self.message_seq != 0 && validate_slug(&self.lane).is_ok_and(|lane| lane == self.lane)
    }

    pub fn matches(&self, evidence: &WireQueueGuardEvidence) -> bool {
        self.message_seq == evidence.message_seq
            && self.recipient_id == evidence.receipt.recipient_id
            && self.message_id == evidence.receipt.message_id
    }
}

/// Exact dependency carried by a previously admitted direct tail. Neither the
/// retained ACK nor the tail's sequence authorizes delivery by itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WireQueueTailAdmission {
    pub term: RevisionId,
    pub acknowledged: WireQueueReceiptPin,
    pub tail_message_seq: u64,
    tail_fingerprint: Digest,
}

impl WireQueueTailAdmission {
    /// Capture the original typed envelope at the scheduler's tail admission.
    pub fn new(
        term: RevisionId,
        acknowledged: WireQueueReceiptPin,
        tail_message_seq: u64,
        original: &WireMessage,
    ) -> Result<Self, StoreError> {
        Ok(Self {
            term,
            acknowledged,
            tail_message_seq,
            tail_fingerprint: canonical_generation(original)?,
        })
    }

    /// Check the actual dispatcher selection and the runtime key for this lane.
    /// The Store also compares the selection to its current envelope.
    pub fn matches_dispatch(
        &self,
        selected: &WireMessage,
        receipt: &DeliveryReceipt,
        runtime: &WireDeliveryRuntime,
    ) -> Result<bool, StoreError> {
        Ok(selected.id == receipt.message_id
            && selected.to.is_direct()
            && runtime.slug == SchedulerRuntime::for_lane(&self.acknowledged.lane).slug()
            && canonical_generation(selected)? == self.tail_fingerprint)
    }
}

/// An unsuccessful dependent claim leaves the FIFO held.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WireQueueTailClaim {
    Claimed,
    Held,
    RuntimeChanged,
}

/// Reply carried by the private scheduler connection.
#[doc(hidden)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WireQueueTailClaimReply {
    Claimed,
    Held,
    RuntimeChanged,
}

impl From<WireQueueTailClaim> for WireQueueTailClaimReply {
    fn from(claim: WireQueueTailClaim) -> Self {
        match claim {
            WireQueueTailClaim::Claimed => Self::Claimed,
            WireQueueTailClaim::Held => Self::Held,
            WireQueueTailClaim::RuntimeChanged => Self::RuntimeChanged,
        }
    }
}

impl From<WireQueueTailClaimReply> for WireQueueTailClaim {
    fn from(reply: WireQueueTailClaimReply) -> Self {
        match reply {
            WireQueueTailClaimReply::Claimed => Self::Claimed,
            WireQueueTailClaimReply::Held => Self::Held,
            WireQueueTailClaimReply::RuntimeChanged => Self::RuntimeChanged,
        }
    }
}

impl From<WireDeliveryClaim> for WireQueueTailClaim {
    fn from(claim: WireDeliveryClaim) -> Self {
        match claim {
            WireDeliveryClaim::Claimed => Self::Claimed,
            WireDeliveryClaim::Lost => Self::Held,
            WireDeliveryClaim::RuntimeChanged => Self::RuntimeChanged,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WireQueueRetentionOp {
    /// The caller owns scheduler admission and supplies a fresh term on takeover.
    Begin {
        previous: Option<RevisionId>,
        term: RevisionId,
    },
    /// Commit a fresh term and its complete guarded-head inventory together.
    BeginWithHeads {
        previous: Option<RevisionId>,
        term: RevisionId,
    },
    Pin {
        term: RevisionId,
        pin: WireQueueReceiptPin,
        expected: DeliveryReceipt,
    },
    Observe {
        term: RevisionId,
        pin: WireQueueReceiptPin,
    },
    /// Use the exact pinned ACK to select and reserve the current lane head.
    Advance {
        term: RevisionId,
        pin: WireQueueReceiptPin,
    },
    Forget {
        term: RevisionId,
        pin: WireQueueReceiptPin,
    },
    Retire {
        term: RevisionId,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WireQueueRetentionResult {
    Inactive,
    TermMismatch(Option<RevisionId>),
    Applied,
    StartupHeads(Vec<WireQueueStartupHead>),
    ExactReceipt(WireQueueGuardEvidence),
    /// The successor is reserved, with no proof that it has been acknowledged.
    Advanced {
        pin: WireQueueReceiptPin,
        evidence: WireQueueGuardEvidence,
    },
    /// The acknowledged receipt remains pinned for later dependency checks.
    AckHeld(WireQueueGuardEvidence),
    Missing,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WireQueueStartupHead {
    pub pin: WireQueueReceiptPin,
    pub evidence: WireQueueGuardEvidence,
}

fn is_false(value: &bool) -> bool {
    !*value
}

/// The inactive term is retained to reject delayed attempts to begin it again.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WireQueueRetentionState {
    term: RevisionId,
    active: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    startup: bool,
    pins: Vec<WireQueueReceiptPin>,
}

impl WireQueueRetentionState {
    /// Check this within the same local writer that will commit the send.
    pub fn require_active_term(state: Option<&Self>, term: &RevisionId) -> Result<(), StoreError> {
        let Some(state) = state.filter(|state| state.is_active()) else {
            return Err(StoreError::InvalidState(
                "Wire send enrollment requires active queue retention".into(),
            ));
        };
        state.validate_shape()?;
        if &state.term != term {
            return Err(StoreError::InvalidState(
                "Wire send enrollment scheduler term changed".into(),
            ));
        }
        Ok(())
    }

    pub fn is_active(&self) -> bool {
        self.active
    }

    pub fn pins(&self) -> &[WireQueueReceiptPin] {
        &self.pins
    }

    pub fn validate_shape(&self) -> Result<(), StoreError> {
        let mut lanes = BTreeSet::new();
        let mut keys = BTreeSet::new();
        if self.pins.len() > WIRE_QUEUE_RETENTION_LIMIT
            || (!self.active && !self.pins.is_empty())
            || self.pins.iter().any(|pin| {
                !pin.valid()
                    || !lanes.insert(&pin.lane)
                    || !keys.insert((&pin.recipient_id, &pin.message_id))
            })
        {
            return Err(StoreError::Decode(
                "invalid Wire queue receipt reservations".into(),
            ));
        }
        Ok(())
    }

    pub fn protected_messages(
        &self,
        mut lookup: impl FnMut(
            &WireQueueReceiptPin,
        ) -> Result<Option<WireQueueGuardEvidence>, StoreError>,
    ) -> Result<BTreeSet<MessageId>, StoreError> {
        self.validate_shape()?;
        self.pins
            .iter()
            .map(|pin| {
                Self::lookup_pin(pin, &mut lookup)?;
                Ok(pin.message_id.clone())
            })
            .collect()
    }

    /// Check a live lane in the same Store view that will claim its direct tail.
    /// The lookup must join the exact Inbox row and local message journal.
    /// A pre-arm head can be pinned without a queue marker. A later same-lane
    /// guard can hold the claim after an earlier Advance returned AckHeld.
    pub fn permits_tail_claim(
        &self,
        admission: &WireQueueTailAdmission,
        receipt: &DeliveryReceipt,
        mut lookup: impl FnMut(
            &WireQueueReceiptPin,
        ) -> Result<Option<WireQueueGuardEvidence>, StoreError>,
        guarded_heads: impl FnOnce(
            WireQueueGuardHeads,
        ) -> Result<Vec<WireQueueGuardEvidence>, StoreError>,
    ) -> Result<bool, StoreError> {
        self.validate_shape()?;
        let ack = &admission.acknowledged;
        if !self.active
            || self.term != admission.term
            || !self.pins.contains(ack)
            || !receipt.is_unattempted()
            || !receipt
                .recipient_name
                .trim()
                .eq_ignore_ascii_case(&ack.lane)
            || receipt.message_id == ack.message_id
            || admission.tail_message_seq == 0
            || admission.tail_message_seq == ack.message_seq
        {
            return Ok(false);
        }
        if Self::lookup_pin(ack, &mut lookup)?.receipt.status != DeliveryStatus::Acked {
            return Ok(false);
        }
        let tail = WireQueueReceiptPin {
            lane: ack.lane.clone(),
            recipient_id: receipt.recipient_id.clone(),
            message_id: receipt.message_id.clone(),
            message_seq: admission.tail_message_seq,
        };
        if !lookup(&tail)?.is_some_and(|row| tail.matches(&row) && &row.receipt == receipt) {
            return Ok(false);
        }
        Ok(guarded_heads(WireQueueGuardHeads::for_retained_lane(&ack.lane))?.is_empty())
    }

    pub fn apply(
        state: &mut Option<Self>,
        active_format: bool,
        op: &WireQueueRetentionOp,
        mut lookup: impl FnMut(
            &WireQueueReceiptPin,
        ) -> Result<Option<WireQueueGuardEvidence>, StoreError>,
        guarded_heads: impl FnOnce(
            WireQueueGuardHeads,
        ) -> Result<Vec<WireQueueGuardEvidence>, StoreError>,
    ) -> Result<WireQueueRetentionResult, StoreError> {
        use WireQueueRetentionOp as Op;
        use WireQueueRetentionResult as Result;

        if let Some(current) = state.as_ref() {
            if !active_format {
                return Err(StoreError::Decode(
                    "Wire queue receipt reservations require Store schema 11".into(),
                ));
            }
            current.validate_shape()?;
        } else if !active_format {
            return Ok(Result::Inactive);
        }

        let term = match op {
            Op::Begin { previous, term } | Op::BeginWithHeads { previous, term } => {
                let startup = matches!(op, Op::BeginWithHeads { .. });
                if let Some(current) = state.as_ref()
                    && &current.term == term
                {
                    if !current.active || current.startup != startup {
                        return Ok(Result::TermMismatch(Some(current.term.clone())));
                    }
                    if !startup {
                        return Ok(Result::Applied);
                    }
                    check_startup_head_count(current.pins.len())?;
                    let heads = current
                        .pins
                        .iter()
                        .map(|pin| {
                            Ok(WireQueueStartupHead {
                                pin: pin.clone(),
                                evidence: Self::lookup_pin(pin, &mut lookup)?,
                            })
                        })
                        .collect::<std::result::Result<_, StoreError>>()?;
                    return Ok(Result::StartupHeads(heads));
                }
                let current = state.as_ref().map(|current| &current.term);
                if current != previous.as_ref() {
                    return Ok(Result::TermMismatch(current.cloned()));
                }
                if let Some(current) = state.as_ref() {
                    current.protected_messages(&mut lookup)?;
                }
                let mut next = Self {
                    term: term.clone(),
                    active: true,
                    startup,
                    pins: Vec::new(),
                };
                let result = if startup {
                    let rows = guarded_heads(WireQueueGuardHeads::for_startup())?;
                    check_startup_head_count(rows.len())?;
                    let heads = rows
                        .into_iter()
                        .map(|evidence| {
                            let lane = evidence.receipt.recipient_name.trim().to_ascii_lowercase();
                            let pin = WireQueueReceiptPin::from_evidence(lane, &evidence);
                            if evidence.receipt.status != DeliveryStatus::Pending
                                || Self::lookup_pin(&pin, &mut lookup)? != evidence
                            {
                                return Err(StoreError::Decode(
                                    "Wire queue startup head does not match its exact pending receipt"
                                        .into(),
                                ));
                            }
                            next.pins.push(pin.clone());
                            Ok(WireQueueStartupHead { pin, evidence })
                        })
                        .collect::<std::result::Result<_, StoreError>>()?;
                    next.validate_shape()?;
                    Result::StartupHeads(heads)
                } else {
                    Result::Applied
                };
                *state = Some(next);
                return Ok(result);
            }
            Op::Pin { term, .. }
            | Op::Observe { term, .. }
            | Op::Advance { term, .. }
            | Op::Forget { term, .. }
            | Op::Retire { term } => term,
        };
        let current_term = state.as_ref().map(|current| current.term.clone());
        let Some(current) = state
            .as_mut()
            .filter(|current| current.active && &current.term == term)
        else {
            return Ok(Result::TermMismatch(current_term));
        };

        match op {
            Op::Begin { .. } | Op::BeginWithHeads { .. } => {
                unreachable!("begin handled before accessing the active term")
            }
            Op::Pin { pin, expected, .. } => {
                if !pin.valid()
                    || pin.lane != expected.recipient_name.trim().to_ascii_lowercase()
                    || pin.recipient_id != expected.recipient_id
                    || pin.message_id != expected.message_id
                    || expected.status != DeliveryStatus::Pending
                    || expected.acked_at.is_some()
                {
                    return Ok(Result::Missing);
                }
                if let Some(existing) = current.pins.iter().find(|old| {
                    old.lane == pin.lane
                        || (old.recipient_id == pin.recipient_id
                            && old.message_id == pin.message_id)
                }) {
                    return if existing == pin {
                        Self::lookup_pin(pin, &mut lookup).map(Result::ExactReceipt)
                    } else {
                        Ok(Result::Missing)
                    };
                }
                let Some(evidence) =
                    lookup(pin)?.filter(|row| pin.matches(row) && &row.receipt == expected)
                else {
                    return Ok(Result::Missing);
                };
                if current.pins.len() == WIRE_QUEUE_RETENTION_LIMIT {
                    return Err(StoreError::InvalidState(
                        "too many Wire queue receipt reservations".into(),
                    ));
                }
                current.pins.push(pin.clone());
                Ok(Result::ExactReceipt(evidence))
            }
            Op::Observe { pin, .. } => {
                if !current.pins.contains(pin) {
                    return Ok(Result::Missing);
                }
                Self::lookup_pin(pin, &mut lookup).map(Result::ExactReceipt)
            }
            Op::Advance { pin, .. } => {
                let Some(index) = current.pins.iter().position(|old| old == pin) else {
                    return Ok(Result::Missing);
                };
                let ack = Self::lookup_pin(pin, &mut lookup)?;
                if ack.receipt.status != DeliveryStatus::Acked {
                    return Ok(Result::Missing);
                }
                let mut heads =
                    guarded_heads(WireQueueGuardHeads::for_retained_lane(&pin.lane))?.into_iter();
                let Some(evidence) = heads.next() else {
                    return Ok(Result::AckHeld(ack));
                };
                let successor = WireQueueReceiptPin::from_evidence(pin.lane.clone(), &evidence);
                if heads.next().is_some()
                    || evidence.receipt.status != DeliveryStatus::Pending
                    || !evidence
                        .receipt
                        .recipient_name
                        .trim()
                        .eq_ignore_ascii_case(&pin.lane)
                    || Self::lookup_pin(&successor, &mut lookup)? != evidence
                {
                    return Err(StoreError::Decode(
                        "Wire queue successor does not match its exact pending receipt".into(),
                    ));
                }
                if current.pins.iter().any(|old| {
                    old.recipient_id == successor.recipient_id
                        && old.message_id == successor.message_id
                }) {
                    return Err(StoreError::InvalidState(
                        "Wire queue successor Inbox key is already reserved".into(),
                    ));
                }
                current.pins[index] = successor.clone();
                Ok(Result::Advanced {
                    pin: successor,
                    evidence,
                })
            }
            Op::Forget { pin, .. } => {
                let Some(index) = current.pins.iter().position(|old| old == pin) else {
                    return Ok(Result::Missing);
                };
                Self::lookup_pin(pin, &mut lookup)?;
                current.pins.remove(index);
                Ok(Result::Applied)
            }
            Op::Retire { .. } => {
                current.protected_messages(&mut lookup)?;
                current.active = false;
                current.pins.clear();
                Ok(Result::Applied)
            }
        }
    }

    fn lookup_pin(
        pin: &WireQueueReceiptPin,
        lookup: &mut impl FnMut(
            &WireQueueReceiptPin,
        ) -> Result<Option<WireQueueGuardEvidence>, StoreError>,
    ) -> Result<WireQueueGuardEvidence, StoreError> {
        lookup(pin)?
            .filter(|evidence| {
                pin.matches(evidence)
                    && (evidence.receipt.status == DeliveryStatus::Acked)
                        == evidence.receipt.acked_at.is_some()
            })
            .ok_or_else(|| {
                StoreError::Decode(
                    "Wire queue receipt reservation lost its exact Inbox join".into(),
                )
            })
    }
}

fn check_startup_head_count(count: usize) -> Result<(), StoreError> {
    if count > WIRE_QUEUE_STARTUP_HEAD_LIMIT {
        return Err(StoreError::InvalidState(format!(
            "too many retained Wire queue startup heads (limit {WIRE_QUEUE_STARTUP_HEAD_LIMIT})"
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::{MergeMode, RuntimeEntry};
    use crate::telemetry::AdapterKind;
    use serde_json::json;

    #[test]
    fn scheduler_runtime_requires_exact_running_hosted_assistant() {
        let lane = "recipient";
        let vendor = AdapterKind::Codex.vendor_id();
        let runtime = SchedulerRuntime::for_lane(lane);
        let value = json!({
            "hosted": true,
            "status": "running",
            "role": "assistant",
            "persona": lane,
            "vendor": vendor,
            "session_id": format!("{vendor}:{lane}"),
        });
        let payload = |value| {
            StatePayload::Runtime(RuntimeEntry {
                value,
                merge_mode: MergeMode::LastWriter,
            })
        };

        assert_eq!(runtime.slug(), hosted_codex_runtime_slug(lane));
        assert!(runtime.matches(&payload(value.clone())));
        assert!(!SchedulerRuntime::for_lane("other").matches(&payload(value.clone())));

        for (field, wrong) in [
            ("hosted", json!("true")),
            ("hosted", json!(false)),
            ("status", json!("stopped")),
            ("role", json!("lead")),
            ("persona", json!("Recipient")),
            ("vendor", json!(vendor.to_ascii_uppercase())),
            ("session_id", json!(format!("{vendor}:Recipient"))),
            ("session_id", json!(format!(" {vendor}:{lane}"))),
        ] {
            let mut wrong_value = value.clone();
            wrong_value[field] = wrong;
            assert!(!runtime.matches(&payload(wrong_value)), "{field}");
        }

        for field in value.as_object().unwrap().keys() {
            let mut missing = value.clone();
            missing.as_object_mut().unwrap().remove(field);
            assert!(!runtime.matches(&payload(missing)), "missing {field}");
        }
    }

    #[test]
    fn scheduler_runtime_rejects_other_vendor_at_the_expected_key() {
        let lane = "recipient";
        let runtime = SchedulerRuntime::for_lane(lane);
        let other_vendor = AdapterKind::Claude.vendor_id();
        let mut value = json!({
            "hosted": true,
            "status": "running",
            "role": "assistant",
            "persona": lane,
            "vendor": other_vendor,
            "session_id": format!("{}:{lane}", AdapterKind::Codex.vendor_id()),
        });
        let matches = |value| {
            runtime.matches(&StatePayload::Runtime(RuntimeEntry {
                value,
                merge_mode: MergeMode::LastWriter,
            }))
        };

        // Isolate the vendor check, then try a session for that same other vendor.
        assert!(!matches(value.clone()));
        value["session_id"] = json!(format!("{other_vendor}:{lane}"));
        assert!(!matches(value));
    }
}
