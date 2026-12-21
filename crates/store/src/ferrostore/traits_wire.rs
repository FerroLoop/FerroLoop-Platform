//! FerroWire message store.

use super::auth::{
    ARM_WIRE_QUEUE_GUARD, CLEAR_WIRE_QUEUE_GUARD, PRUNE_WIRE, UPDATE_WIRE_RECEIPT,
    WIRE_QUEUE_GUARD_EVIDENCE, WIRE_QUEUE_GUARDED_KEYS,
};
use super::doc::{
    self, AGENT_BY_NAME, AGENTS, AREAS, IDS, NEXT_WIRE_MSG_SEQ, NEXT_WIRE_RCPT_SEQ,
    WIRE_AWAITING_DAEMON, WIRE_AWAITING_HOSTED, WIRE_CLAIMED_HOSTED, WIRE_INBOX, WIRE_MESSAGES,
    WIRE_MSG_LOG, WIRE_MSG_SEQ, WIRE_PEER_INBOX_ONLY, WIRE_QUEUE_GUARD, WIRE_RCPT_LOG,
    WIRE_REPLIES, WIRE_THREADS,
};
use super::traits_state::{state_by_key, state_key};
use super::{FerroStore, Inner};
use crate::{FORMAT_WITH_WIRE, FORMAT_WITH_WIRE_QUEUE_GUARD, backend, check_format, decode, mint};
use fl_core::agent::{AgentRecord, AgentStatus, AreaRecord};
use fl_core::at::At;
use fl_core::ferrowire::{
    DeliveryReceipt, DeliveryStatus, HostedDeliveryAdmission, MessageKind, SendWireArgs, ThreadId,
    WireAddress, WireDeliveryAdmission, WireDeliveryClaim, WireDeliveryClaimGuard,
    WireDeliveryRuntime, WireFilter, WireImportBatch, WireImportRejectReason, WireImportReport,
    WireInboxItem, WireMessage, WireQueueGuardArm, WireQueueGuardEvidence, WireQueueGuardHeads,
    WireQueueGuardQuery, check_group_address, check_local_wire_address, resolve_recipients,
    validate_sender_name, validate_subject, validate_wire_body, wire_import_hosted_recipient,
};
use fl_core::ids::{Kind, MessageId, RevisionId};
use fl_core::iri::Iri;
use fl_core::state::{StateConcern, StateError, StateScope, validate_slug};
use fl_core::store::{MessageStore, StoreError, WireReceiptSnapshot, check_wire_queue_guard_batch};
#[cfg(target_os = "linux")]
use fl_core::wire_queue_retention::SchedulerRuntime;
use fl_core::wire_queue_retention::{
    WireQueueReceiptPin, WireQueueRetentionOp, WireQueueRetentionResult, WireQueueRetentionState,
    WireQueueTailAdmission, WireQueueTailClaim, WireSendEnrollment,
};
use serde::{Deserialize, Serialize};
use serde_json::json;

use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, BTreeSet};

fn read_wire_receipt_rows(
    txn: &super::Txn,
    after_seq: u64,
    mut is_retained: impl FnMut(&MessageId) -> Result<bool, StoreError>,
) -> Result<Vec<(u64, DeliveryReceipt)>, StoreError> {
    let mut rows = Vec::new();
    for (sequence, receipt) in doc::scan_u64::<DeliveryReceipt>(txn, WIRE_RCPT_LOG)? {
        if sequence > after_seq && is_retained(&receipt.message_id)? {
            rows.push((sequence, receipt));
        }
    }
    Ok(rows)
}

fn index_message_id(txn: &mut super::Txn, id: &Iri) -> Result<(), StoreError> {
    if let Some(wire) = doc::get_json::<String>(txn, IDS, id.as_str())? {
        if wire == "alias" {
            return Err(StoreError::WrongKind {
                id: id.clone(),
                expected: Kind::Message,
                found: Kind::Agent,
            });
        }
        let found = Kind::from_wire(&wire)
            .ok_or_else(|| decode(format!("unknown kind `{wire}` for {id}")))?;
        if found != Kind::Message {
            return Err(StoreError::WrongKind {
                id: id.clone(),
                expected: Kind::Message,
                found,
            });
        }
        return Ok(());
    }
    doc::put_json(txn, IDS, id.as_str(), &Kind::Message.as_wire())?;
    Ok(())
}

fn append_wire_message(
    txn: &mut super::Txn,
    msg: &WireMessage,
    enrolling: bool,
) -> Result<u64, StoreError> {
    let seq = if let Some(seq) = doc::get_json::<u64>(txn, WIRE_MSG_SEQ, msg.id.as_str())? {
        refuse_retained_wire_slot(txn, seq)?;
        seq
    } else {
        let seq = doc::bump_meta(txn, NEXT_WIRE_MSG_SEQ)?;
        let log_key = doc::key_u64(seq);
        if matches!(txn.base, super::Base::Local(_)) && txn.get(WIRE_MSG_LOG, &log_key).is_some() {
            if enrolling {
                return Err(decode("Wire message journal slot is already occupied"));
            }
            refuse_retained_wire_slot(txn, seq)?;
        }
        doc::put_json(txn, WIRE_MSG_LOG, &log_key, &msg.id.as_str())?;
        doc::put_json(txn, WIRE_MSG_SEQ, msg.id.as_str(), &seq)?;
        seq
    };
    doc::put_unit(
        txn,
        WIRE_THREADS,
        &doc::pair(msg.thread_id.as_str(), msg.id.as_str()),
    );
    if let Some(ref corr) = msg.correlation_id {
        doc::put_unit(
            txn,
            WIRE_REPLIES,
            &doc::pair(corr.as_str(), msg.id.as_str()),
        );
    }
    doc::put_json(txn, WIRE_MESSAGES, msg.id.as_str(), msg)?;
    Ok(seq)
}

fn append_wire_receipt(txn: &mut super::Txn, rcpt: &DeliveryReceipt) -> Result<(), StoreError> {
    append_wire_receipt_with_check(txn, rcpt, false)
}

fn append_wire_receipt_with_check(
    txn: &mut super::Txn,
    rcpt: &DeliveryReceipt,
    enrolling: bool,
) -> Result<(), StoreError> {
    let seq = doc::bump_meta(txn, NEXT_WIRE_RCPT_SEQ)?;
    let log_key = doc::key_u64(seq);
    if enrolling && txn.get(WIRE_RCPT_LOG, &log_key).is_some() {
        return Err(decode("Wire receipt journal slot is already occupied"));
    }
    doc::put_json(txn, WIRE_RCPT_LOG, &log_key, rcpt)
}

fn require_new_wire_message(txn: &super::Txn, id: &MessageId) -> Result<(), StoreError> {
    let exists = [
        IDS,
        WIRE_MESSAGES,
        WIRE_MSG_SEQ,
        WIRE_AWAITING_DAEMON,
        WIRE_AWAITING_HOSTED,
        WIRE_CLAIMED_HOSTED,
        WIRE_PEER_INBOX_ONLY,
    ]
    .into_iter()
    .any(|collection| txn.get(collection, id.as_str()).is_some());
    if exists {
        return Err(StoreError::AlreadyExists(id.iri().clone()));
    }
    // Enrollment has staged no Inbox or journal changes at this point.
    let docs = &txn.local_base()?.docs;
    docs.require_wire_journal_id_absent(id.iri())?;
    if docs.wire_inbox_contains_message(id.as_str()) {
        return Err(decode(
            "Wire send enrollment found a preexisting Inbox receipt",
        ));
    }
    Ok(())
}

fn put_wire_receipt(
    txn: &mut super::Txn,
    key: &str,
    receipt: &DeliveryReceipt,
) -> Result<(), StoreError> {
    doc::raise_format(txn, FORMAT_WITH_WIRE)?;
    doc::put_json(txn, WIRE_INBOX, key, receipt)?;
    append_wire_receipt(txn, receipt)
}

fn recipient_candidates(
    txn: &super::Txn,
    label: &str,
    query: &str,
) -> Result<(Option<Iri>, Option<String>), StoreError> {
    let trimmed = query.trim();
    let lookup_by_name = |txn: &super::Txn, key: &str| -> Result<Option<Iri>, StoreError> {
        let Some(raw) = doc::get_json::<String>(txn, AGENT_BY_NAME, key)? else {
            return Ok(None);
        };
        let iri = Iri::parse(&raw).map_err(decode)?;
        doc::resolve_iri(txn, label, &iri).map(Some)
    };
    if let Ok(iri) = Iri::parse(trimmed) {
        let resolved = doc::resolve_iri(txn, label, &iri)?;
        if let Some(rec) = doc::get_json::<AgentRecord>(txn, AGENTS, resolved.as_str())? {
            return Ok((Some(resolved), Some(rec.name_key)));
        }
        if let Some(rest) = trimmed.strip_prefix("urn:fl:agent:")
            && let Ok(key) = validate_slug(rest)
        {
            return Ok((lookup_by_name(txn, &key)?, Some(key)));
        }
        return Ok((Some(resolved), None));
    }
    if let Ok(key) = validate_slug(trimmed) {
        return Ok((lookup_by_name(txn, &key)?, Some(key)));
    }
    Ok((None, None))
}

fn receipt_matches(
    rcpt: &DeliveryReceipt,
    rcpt_resolved_id: &Iri,
    agent_id: Option<&Iri>,
    name_key: Option<&str>,
    raw_query: &str,
) -> bool {
    let trimmed = raw_query.trim();
    if let Some(agent_id) = agent_id
        && rcpt_resolved_id == agent_id
    {
        return true;
    }
    if let Some(name_key) = name_key
        && (rcpt.recipient_name == name_key
            || rcpt.recipient_id.as_str() == format!("urn:fl:agent:{name_key}"))
    {
        return true;
    }
    rcpt.recipient_id.as_str() == trimmed || rcpt.recipient_name.eq_ignore_ascii_case(trimmed)
}

/// [`receipt_matches`], looking up `rcpt`'s redirect only when its raw id
/// does not already match. Equivalent to resolving first: `agent_id` from
/// [`recipient_candidates`] is already resolved (terminal), so a raw id equal
/// to it resolves to itself, and no other clause reads the resolved id.
fn receipt_matches_resolving(
    txn: &super::Txn,
    label: &str,
    rcpt: &DeliveryReceipt,
    agent_id: Option<&Iri>,
    name_key: Option<&str>,
    raw_query: &str,
) -> Result<bool, StoreError> {
    if receipt_matches(rcpt, &rcpt.recipient_id, agent_id, name_key, raw_query) {
        return Ok(true);
    }
    let resolved = doc::resolve_iri(txn, label, &rcpt.recipient_id)?;
    Ok(receipt_matches(
        rcpt, &resolved, agent_id, name_key, raw_query,
    ))
}

fn inbox_rows(txn: &super::Txn) -> Result<Vec<(String, String, DeliveryReceipt)>, StoreError> {
    let mut out = Vec::new();
    for (id, raw) in txn.scan(WIRE_INBOX) {
        let receipt: DeliveryReceipt = serde_json::from_value(raw).map_err(decode)?;
        let recipient = receipt.recipient_id.as_str();
        let message = receipt.message_id.as_str();
        if id != doc::pair(recipient, message) {
            return Err(decode("Wire receipt does not match its Inbox key"));
        }
        out.push((recipient.to_owned(), message.to_owned(), receipt));
    }
    Ok(out)
}

struct PreparedWireSend<'a> {
    args: &'a SendWireArgs,
    sender_name: String,
    subject: String,
    body: String,
}

impl<'a> PreparedWireSend<'a> {
    fn new(args: &'a SendWireArgs, once: bool) -> Result<Self, StoreError> {
        check_local_wire_address(&args.to)?;
        if once && args.id.is_none() {
            return Err(StoreError::InvalidState(
                "Wire send-once requires a message id".into(),
            ));
        }
        let subject = validate_subject(&args.subject)
            .map_err(|err| StoreError::InvalidState(err.to_string()))?;
        let body = validate_wire_body(&args.body)
            .map_err(|err| StoreError::InvalidState(err.to_string()))?;
        let sender_name = validate_sender_name(&args.sender_name)
            .map_err(|err| StoreError::InvalidState(err.to_string()))?;
        Ok(Self {
            args,
            sender_name,
            subject,
            body,
        })
    }

    fn stage(
        &self,
        txn: &mut super::Txn,
        awaiting_daemon: bool,
        hosted_queued_at: Option<&At>,
        once: bool,
        enrollment: Option<&RevisionId>,
    ) -> Result<Option<WireSendEnrollment>, StoreError> {
        let Self {
            args,
            sender_name,
            subject,
            body,
        } = self;
        if let Some(term) = enrollment {
            let state = local_wire_retention(txn)?;
            WireQueueRetentionState::require_active_term(state.as_ref(), term)?;
            let base = txn.local_base()?;
            for (log, counter) in [
                (WIRE_MSG_LOG, NEXT_WIRE_MSG_SEQ),
                (WIRE_RCPT_LOG, NEXT_WIRE_RCPT_SEQ),
            ] {
                if doc::get_json::<u64>(txn, doc::META, counter)?.unwrap_or_default()
                    < base.docs.wire_journal_highest(log)?
                {
                    return Err(decode(
                        "Wire send enrollment found a regressed journal sequence",
                    ));
                }
            }
        }
        if once
            && doc::get_json::<WireMessage>(txn, WIRE_MESSAGES, args.id.as_ref().unwrap().as_str())?
                .is_some()
        {
            return Ok(None);
        }
        doc::raise_format(txn, FORMAT_WITH_WIRE)?;
        let (parent_thread, correlation_id) = match &args.reply_to {
            Some(parent_id) => {
                let Some(parent) =
                    doc::get_json::<WireMessage>(txn, WIRE_MESSAGES, parent_id.as_str())?
                else {
                    return Err(StoreError::MessageNotFound(parent_id.clone()));
                };
                let corr = if parent.kind == MessageKind::Ask {
                    Some(parent.id.clone())
                } else if parent.correlation_id.is_some() {
                    parent.correlation_id.clone()
                } else if args.kind == MessageKind::Reply {
                    Some(parent.id.clone())
                } else {
                    None
                };
                (Some(parent.thread_id), corr)
            }
            None => {
                if args.kind == MessageKind::Reply {
                    return Err(StoreError::InvalidState(
                        StateError::ReplyRequiresParent.to_string(),
                    ));
                }
                (None, None)
            }
        };
        let msg_id = match args.id.clone() {
            Some(id) => id,
            None => MessageId(mint()?),
        };
        if enrollment.is_some() {
            require_new_wire_message(txn, &msg_id)?;
        }
        index_message_id(txn, msg_id.iri())?;
        let thread_id = args
            .thread_id
            .clone()
            .or(parent_thread)
            .unwrap_or_else(|| msg_id.clone());
        let durable = args.durable
            || matches!(
                args.kind,
                MessageKind::Ask
                    | MessageKind::Handoff
                    | MessageKind::TaskOffer
                    | MessageKind::ApprovalRequest
            );
        let all_agents = doc::scan_json::<AgentRecord>(txn, AGENTS)?;
        let sender_id = args.sender_id.clone().or_else(|| {
            all_agents
                .iter()
                .find(|agent| agent.status == AgentStatus::Active && &agent.name_key == sender_name)
                .map(|agent| agent.id.clone())
        });
        let msg = WireMessage {
            id: msg_id.clone(),
            thread_id,
            reply_to: args.reply_to.clone(),
            correlation_id,
            sender_id,
            sender_name: sender_name.clone(),
            sender_host: args.sender_host.clone(),
            to: args.to.clone(),
            kind: args.kind,
            urgency: args.urgency,
            durable,
            subject: subject.clone(),
            body: body.clone(),
            created_at: args.at.clone(),
            deadline_at: args.deadline_at.clone(),
        };
        msg.validate()
            .map_err(|err| StoreError::InvalidState(err.to_string()))?;
        let areas = doc::scan_json::<AreaRecord>(txn, AREAS)?;
        check_group_address(&msg.to, &areas).map_err(StoreError::InvalidState)?;
        let recipients = resolve_recipients(
            &msg.to,
            msg.sender_id.as_ref(),
            &msg.sender_name,
            &all_agents,
            &areas,
        );
        let message_seq = append_wire_message(txn, &msg, enrollment.is_some())?;
        if enrollment.is_some() {
            let base = txn.local_base()?;
            if !doc::retained_wire_sequence_join(msg.id.as_str(), message_seq, |collection, id| {
                txn.overlay.doc(base, collection, id)
            }) || doc::get_json::<u64>(txn, WIRE_MSG_SEQ, msg.id.as_str())? != Some(message_seq)
            {
                return Err(decode("Wire send enrollment lost its sequence journal"));
            }
        }
        // Child-process crash injection exercises the real write transaction.
        #[cfg(test)]
        if once && std::env::var_os("FL_TEST_WIRE_ONCE_CRASH").is_some() {
            std::process::exit(75);
        }
        let mut receipts = Vec::with_capacity(recipients.len());
        for (recipient_id, recipient_name) in recipients {
            let rcpt = DeliveryReceipt {
                message_id: msg.id.clone(),
                recipient_id: recipient_id.clone(),
                recipient_name,
                status: DeliveryStatus::Pending,
                attempts: 0,
                updated_at: args.at.clone(),
                acked_at: None,
            };
            let key = doc::pair(recipient_id.as_str(), msg.id.as_str());
            if let Some(existing) = doc::get_json::<DeliveryReceipt>(txn, WIRE_INBOX, &key)? {
                if enrollment.is_some() {
                    return Err(decode(
                        "Wire send enrollment found a preexisting Inbox receipt",
                    ));
                }
                if existing.recipient_id != recipient_id || existing.message_id != msg.id {
                    return Err(decode("Wire receipt does not match its Inbox key"));
                }
            }
            doc::put_json(txn, WIRE_INBOX, &key, &rcpt)?;
            append_wire_receipt_with_check(txn, &rcpt, enrollment.is_some())?;
            receipts.push(rcpt);
        }
        let direct_queued_at = if awaiting_daemon {
            Some(&msg.created_at)
        } else {
            hosted_queued_at
        };
        if let Some(queued_at) = direct_queued_at
            && msg.to.is_direct()
            && let [receipt] = receipts.as_slice()
        {
            let proof = HostedDeliveryAdmission {
                recipient_id: receipt.recipient_id.clone(),
                recipient_name: receipt.recipient_name.clone(),
                queued_at: queued_at.clone(),
                allow_external: awaiting_daemon,
            };
            doc::put_json(txn, WIRE_AWAITING_HOSTED, msg.id.as_str(), &proof)?;
        } else if awaiting_daemon {
            doc::put_json(txn, WIRE_AWAITING_DAEMON, msg.id.as_str(), &msg.created_at)?;
        }
        Ok(Some(WireSendEnrollment {
            message: msg,
            message_seq,
            receipts,
        }))
    }
}

impl FerroStore {
    fn send_wire_inner(
        &self,
        args: SendWireArgs,
        awaiting_daemon: bool,
        hosted_queued_at: Option<At>,
        once: bool,
        enrollment: Option<&RevisionId>,
    ) -> Result<Option<WireSendEnrollment>, StoreError> {
        let prepared = PreparedWireSend::new(&args, once)?;
        self.with_write(|txn| {
            prepared.stage(
                txn,
                awaiting_daemon,
                hosted_queued_at.as_ref(),
                once,
                enrollment,
            )
        })
    }
}

/// The fixed effects and exact reply of one private scheduler send.
#[cfg(target_os = "linux")]
#[allow(
    dead_code,
    reason = "the private scheduler transport is not yet provisioned"
)]
pub(super) struct SchedulerEnrolledSend {
    pub(super) enrollment: WireSendEnrollment,
    receipt_seq: u64,
    proof: HostedDeliveryAdmission,
}

#[cfg(target_os = "linux")]
#[allow(
    dead_code,
    reason = "the private scheduler transport is not yet provisioned"
)]
impl SchedulerEnrolledSend {
    pub(super) fn prepare(
        txn: &mut super::Txn,
        label: &str,
        args: &SendWireArgs,
        queued_at: &At,
        term: &RevisionId,
        runtime_revision: &RevisionId,
    ) -> Result<Self, StoreError> {
        if !args.to.is_direct() || args.id.is_none() {
            return Err(backend(
                "scheduler send requires a direct recipient and a message ID",
            ));
        }
        let enrollment = PreparedWireSend::new(args, false)?
            .stage(txn, false, Some(queued_at), false, Some(term))?
            .ok_or_else(|| backend("scheduler send was not enrolled"))?;
        let [receipt] = enrollment.receipts.as_slice() else {
            return Err(backend("scheduler send requires one exact receipt"));
        };
        let recipient = validate_slug(&receipt.recipient_name).map_err(decode)?;
        if recipient != receipt.recipient_name {
            return Err(backend("scheduler send requires a canonical recipient"));
        }
        let runtime = SchedulerRuntime::for_lane(&recipient);
        let slug = runtime.slug();
        let Some(state) = wire_delivery_runtime_state(txn, label, &slug)? else {
            return Err(backend("scheduler send requires an exact hosted runtime"));
        };
        if state.scope != StateScope::Workspace
            || state.concern != StateConcern::Runtime
            || state.slug != slug
            || &state.head_revision != runtime_revision
        {
            return Err(backend("scheduler send runtime revision changed"));
        }
        if scheduler_runtime_conflicted(txn, &state)? {
            return Err(backend(
                "scheduler send runtime has an unresolved State conflict",
            ));
        }
        if !runtime.matches(&state.payload) {
            return Err(backend("scheduler send requires an exact hosted runtime"));
        }
        let receipt_seq = doc::get_json::<u64>(txn, doc::META, NEXT_WIRE_RCPT_SEQ)?
            .ok_or_else(|| decode("scheduler send lacks a receipt sequence"))?;
        let proof = HostedDeliveryAdmission {
            recipient_id: receipt.recipient_id.clone(),
            recipient_name: receipt.recipient_name.clone(),
            queued_at: queued_at.clone(),
            allow_external: false,
        };
        Ok(Self {
            enrollment,
            receipt_seq,
            proof,
        })
    }

    pub(super) fn validate_staged(&self, staged: &super::group::Staged) -> Result<(), StoreError> {
        use super::layout::Op;

        let WireSendEnrollment {
            message,
            message_seq,
            receipts,
        } = &self.enrollment;
        let [receipt] = receipts.as_slice() else {
            return Err(backend("scheduler send requires one exact receipt"));
        };
        let id = message.id.as_str();
        let message_seq = *message_seq;
        let receipt_seq = self.receipt_seq;
        let mut expected = BTreeMap::from([
            ((IDS, id.to_owned()), json!(Kind::Message.as_wire())),
            (
                (doc::META, NEXT_WIRE_MSG_SEQ.to_owned()),
                json!(message_seq),
            ),
            ((WIRE_MSG_LOG, doc::key_u64(message_seq)), json!(id)),
            ((WIRE_MSG_SEQ, id.to_owned()), json!(message_seq)),
            (
                (WIRE_THREADS, doc::pair(message.thread_id.as_str(), id)),
                serde_json::Value::Null,
            ),
            (
                (WIRE_MESSAGES, id.to_owned()),
                serde_json::to_value(message).map_err(decode)?,
            ),
            (
                (WIRE_INBOX, doc::pair(receipt.recipient_id.as_str(), id)),
                serde_json::to_value(receipt).map_err(decode)?,
            ),
            (
                (doc::META, NEXT_WIRE_RCPT_SEQ.to_owned()),
                json!(receipt_seq),
            ),
            (
                (WIRE_RCPT_LOG, doc::key_u64(receipt_seq)),
                serde_json::to_value(receipt).map_err(decode)?,
            ),
            (
                (WIRE_AWAITING_HOSTED, id.to_owned()),
                serde_json::to_value(&self.proof).map_err(decode)?,
            ),
        ]);
        if let Some(correlation) = &message.correlation_id {
            expected.insert(
                (WIRE_REPLIES, doc::pair(correlation.as_str(), id)),
                serde_json::Value::Null,
            );
        }
        for op in &staged.ops {
            if let Op::Put {
                collection,
                id,
                doc,
            } = op
                && expected.remove(&(collection.as_str(), id.clone())).as_ref() == Some(doc)
            {
                continue;
            }
            return Err(backend("unexpected staged scheduler send write"));
        }
        if !expected.is_empty() {
            return Err(backend("missing staged scheduler send write"));
        }
        Ok(())
    }
}

fn remove_wire_delivery_markers(txn: &mut super::Txn, id: &str) -> bool {
    let mut found = false;
    for table in [WIRE_AWAITING_DAEMON, WIRE_AWAITING_HOSTED] {
        if txn.get(table, id).is_some() {
            txn.delete(table, id);
            found = true;
        }
    }
    found
}

fn has_exact_pending_wire_receipt(
    txn: &super::Txn,
    key: &str,
    receipt: &DeliveryReceipt,
) -> Result<bool, StoreError> {
    Ok(receipt.status == DeliveryStatus::Pending
        && doc::get_json::<DeliveryReceipt>(txn, WIRE_INBOX, key)?.as_ref() == Some(receipt))
}

fn old_wire_method(error: &StoreError, method: &str) -> bool {
    matches!(error, StoreError::Backend(detail) if *detail == format!("no such method `{method}`"))
}

fn require_pre_wire_queue_guard_schema(txn: &super::Txn) -> Result<(), StoreError> {
    if doc::schema_version(txn)? >= Some(FORMAT_WITH_WIRE_QUEUE_GUARD) {
        return Err(backend(
            "schema 11 Wire queue guard operations require the local owner Store connection",
        ));
    }
    Ok(())
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum WireReceiptSelector {
    LegacyName(String),
    ExactIri(Iri),
}

/// One receipt observation. The frame bounds the two operands, including legacy strings and IRIs.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct WireReceiptUpdate {
    pub(super) message_id: MessageId,
    pub(super) recipient: WireReceiptSelector,
    pub(super) status: DeliveryStatus,
    pub(super) increment_attempts: bool,
    pub(super) at: At,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum WireReceiptUpdateResult<T = DeliveryReceipt> {
    Receipt(Option<T>),
    MessageNotFound,
}

enum WireReceiptUpdateRoute {
    Updated(Option<DeliveryReceipt>),
    OldOwner,
    AdaptedOwner,
    OwnerRpc,
    Direct,
}

impl WireReceiptUpdateRoute {
    fn check_fallback_schema(&self, txn: &super::Txn) -> Result<(), StoreError> {
        // This read must participate in the legacy remote commit's read set.
        let error = match self {
            Self::OldOwner => {
                "schema 11 Wire receipt updates require an Owner Store endpoint that supports the native update"
            }
            Self::AdaptedOwner => {
                "schema 11 Wire receipt updates are unavailable through an Owner connection with a client SyncAdapter"
            }
            _ => return Ok(()),
        };
        if doc::schema_version(txn)? >= Some(FORMAT_WITH_WIRE_QUEUE_GUARD) {
            return Err(backend(error));
        }
        Ok(())
    }

    fn check_reply_size(&self, receipt: &DeliveryReceipt) -> Result<(), StoreError> {
        if matches!(self, Self::OwnerRpc) {
            super::server::check_unix_reply_frame(WireReceiptUpdateResult::Receipt(Some(receipt)))?;
        }
        Ok(())
    }
}

impl FerroStore {
    fn route_wire_receipt_update(
        &self,
        build_update: impl FnOnce() -> WireReceiptUpdate,
    ) -> Result<WireReceiptUpdateRoute, StoreError> {
        let Inner::Remote(client) = &self.inner else {
            return Ok(WireReceiptUpdateRoute::Direct);
        };
        if !client.local_owner_unix {
            return Ok(WireReceiptUpdateRoute::Direct);
        }
        self.refuse_reentry()?;
        let Some(_attachment_fence) = self.begin_unadapted_remote_write() else {
            return Ok(WireReceiptUpdateRoute::AdaptedOwner);
        };
        let update = build_update();
        match client.call_req(UPDATE_WIRE_RECEIPT, json!({"update": &update})) {
            Ok(value) => match serde_json::from_value(value).map_err(decode)? {
                WireReceiptUpdateResult::Receipt(receipt) => {
                    Ok(WireReceiptUpdateRoute::Updated(receipt))
                }
                WireReceiptUpdateResult::MessageNotFound => {
                    Err(StoreError::MessageNotFound(update.message_id))
                }
            },
            Err(error) if old_wire_method(&error, UPDATE_WIRE_RECEIPT) => {
                Ok(WireReceiptUpdateRoute::OldOwner)
            }
            Err(error) => Err(error),
        }
    }

    pub(super) fn apply_owner_wire_receipt_update(
        &self,
        update: WireReceiptUpdate,
    ) -> Result<Option<DeliveryReceipt>, StoreError> {
        let WireReceiptUpdate {
            message_id,
            recipient,
            status,
            increment_attempts,
            at,
        } = update;
        let route = WireReceiptUpdateRoute::OwnerRpc;
        match recipient {
            WireReceiptSelector::LegacyName(recipient) => self.write_wire_receipt(
                &message_id,
                &recipient,
                status,
                increment_attempts,
                at,
                route,
            ),
            WireReceiptSelector::ExactIri(recipient) => self.write_wire_receipt_for_recipient_id(
                &message_id,
                &recipient,
                status,
                increment_attempts,
                at,
                route,
            ),
        }
    }

    fn write_wire_receipt(
        &self,
        message_id: &MessageId,
        recipient: &str,
        status: DeliveryStatus,
        increment_attempts: bool,
        at: At,
        route: WireReceiptUpdateRoute,
    ) -> Result<Option<DeliveryReceipt>, StoreError> {
        let message_id = message_id.clone();
        let recipient = recipient.to_string();
        self.with_write(|txn| {
            route.check_fallback_schema(txn)?;
            if doc::get_json::<WireMessage>(txn, WIRE_MESSAGES, message_id.as_str())?.is_none() {
                return Err(StoreError::MessageNotFound(message_id.clone()));
            }
            let (agent_id, name_key) = recipient_candidates(txn, &self.label, &recipient)?;
            let mut matched = None;
            for (rec_key, message, rcpt) in inbox_rows(txn)? {
                if message != message_id.as_str() {
                    continue;
                }
                if receipt_matches_resolving(
                    txn,
                    &self.label,
                    &rcpt,
                    agent_id.as_ref(),
                    name_key.as_deref(),
                    &recipient,
                )? {
                    matched = Some((rec_key, rcpt));
                    break;
                }
            }
            let Some((rec_key, existing)) = matched else {
                return Ok(None);
            };
            let merged = existing.with_status_update(status, increment_attempts, at.clone());
            route.check_reply_size(&merged)?;
            put_wire_receipt(txn, &doc::pair(&rec_key, message_id.as_str()), &merged)?;
            Ok(Some(merged))
        })
    }

    fn write_wire_receipt_for_recipient_id(
        &self,
        message_id: &MessageId,
        recipient_id: &Iri,
        status: DeliveryStatus,
        increment_attempts: bool,
        at: At,
        route: WireReceiptUpdateRoute,
    ) -> Result<Option<DeliveryReceipt>, StoreError> {
        let key = doc::pair(recipient_id.as_str(), message_id.as_str());
        self.with_write(|txn| {
            route.check_fallback_schema(txn)?;
            if txn.get(WIRE_MESSAGES, message_id.as_str()).is_none() {
                return Err(StoreError::MessageNotFound(message_id.clone()));
            }
            let Some(existing) = doc::get_json::<DeliveryReceipt>(txn, WIRE_INBOX, &key)? else {
                return Ok(None);
            };
            if &existing.recipient_id != recipient_id || &existing.message_id != message_id {
                return Err(decode("Wire receipt does not match its Inbox key"));
            }
            let merged = existing.with_status_update(status, increment_attempts, at.clone());
            route.check_reply_size(&merged)?;
            put_wire_receipt(txn, &key, &merged)?;
            Ok(Some(merged))
        })
    }

    pub(super) fn wire_queue_guarded_keys(
        &self,
        keys: &[(Iri, MessageId)],
    ) -> Result<BTreeSet<(Iri, MessageId)>, StoreError> {
        check_wire_queue_guard_batch(keys.len())?;
        if keys.is_empty() {
            return Ok(BTreeSet::new());
        }
        if let Inner::Remote(remote) = &self.inner {
            self.refuse_reentry()?;
            match remote.call(WIRE_QUEUE_GUARDED_KEYS, json!({"keys": keys})) {
                Ok(value) => return serde_json::from_value(value).map_err(decode),
                Err(error) if old_wire_method(&error, WIRE_QUEUE_GUARDED_KEYS) => {}
                Err(error) => return Err(error),
            }
            return self.with_read(|txn| {
                require_pre_wire_queue_guard_schema(txn)?;
                Ok(BTreeSet::new())
            });
        }
        self.with_read(|txn| {
            Ok(keys
                .iter()
                .filter(|(recipient, message)| {
                    let key = doc::pair(recipient.as_str(), message.as_str());
                    txn.get(WIRE_QUEUE_GUARD, &key).is_some()
                })
                .cloned()
                .collect())
        })
    }
}

fn local_wire_retention(txn: &super::Txn) -> Result<Option<WireQueueRetentionState>, StoreError> {
    match &txn.base {
        super::Base::Local(state) => doc::wire_retention_in(state),
        super::Base::Remote(_) => Ok(None),
    }
}

fn evaluate_wire_retention(
    txn: &super::Txn,
    state: &mut Option<WireQueueRetentionState>,
    op: &WireQueueRetentionOp,
) -> Result<WireQueueRetentionResult, StoreError> {
    let version = doc::schema_version(txn)?;
    WireQueueRetentionState::apply(
        state,
        version >= Some(FORMAT_WITH_WIRE_QUEUE_GUARD),
        op,
        |pin| retained_wire_receipt(txn, pin),
        |selection| guarded_wire_heads(txn, version, selection),
    )
}

pub(super) fn observe_wire_retention(
    txn: &super::Txn,
    term: &fl_core::ids::RevisionId,
    pin: &WireQueueReceiptPin,
) -> Result<WireQueueRetentionResult, StoreError> {
    let mut state = local_wire_retention(txn)?;
    evaluate_wire_retention(
        txn,
        &mut state,
        &WireQueueRetentionOp::Observe {
            term: term.clone(),
            pin: pin.clone(),
        },
    )
}

pub(super) struct WireRetentionPlan {
    pub(super) result: WireQueueRetentionResult,
    changed: Option<WireQueueRetentionState>,
}

impl WireRetentionPlan {
    #[cfg(target_os = "linux")]
    #[allow(
        dead_code,
        reason = "the private scheduler transport is not yet provisioned"
    )]
    pub(super) fn changes_state(&self) -> bool {
        self.changed.is_some()
    }

    pub(super) fn stage(
        self,
        txn: &mut super::Txn,
    ) -> Result<WireQueueRetentionResult, StoreError> {
        if let Some(state) = self.changed {
            doc::put_json(
                txn,
                doc::WIRE_QUEUE_RETENTION,
                doc::WIRE_QUEUE_RETENTION_STATE,
                &state,
            )?;
        }
        Ok(self.result)
    }
}

pub(super) fn plan_wire_retention(
    txn: &super::Txn,
    op: &WireQueueRetentionOp,
) -> Result<WireRetentionPlan, StoreError> {
    let original = local_wire_retention(txn)?;
    let mut state = original.clone();
    let result = evaluate_wire_retention(txn, &mut state, op)?;
    Ok(WireRetentionPlan {
        result,
        changed: state.filter(|next| original.as_ref() != Some(next)),
    })
}

fn refuse_retained_wire_slot(txn: &super::Txn, sequence: u64) -> Result<(), StoreError> {
    if local_wire_retention(txn)?.is_some_and(|retention| {
        retention
            .pins()
            .iter()
            .any(|pin| pin.message_seq == sequence)
    }) {
        return Err(backend(
            "Wire message sequence belongs to a retained Wire queue receipt",
        ));
    }
    Ok(())
}

fn retained_wire_receipt(
    txn: &super::Txn,
    pin: &WireQueueReceiptPin,
) -> Result<Option<WireQueueGuardEvidence>, StoreError> {
    let message = pin.message_id.as_str();
    let key = doc::pair(pin.recipient_id.as_str(), message);
    let Some(receipt) = doc::get_json::<DeliveryReceipt>(txn, WIRE_INBOX, &key)? else {
        return Ok(None);
    };
    let evidence = WireQueueGuardEvidence::from_exact_inbox(
        receipt,
        pin.recipient_id.as_str(),
        message,
        doc::get_json::<u64>(txn, WIRE_MSG_SEQ, message)?,
    )?;
    let state = txn.local_base()?;
    if txn.get(WIRE_MESSAGES, message).is_none()
        || !doc::retained_wire_sequence_join(message, evidence.message_seq, |collection, id| {
            txn.overlay.doc(state, collection, id)
        })
    {
        return Err(decode(
            "Wire reservation lost its message envelope or sequence journal",
        ));
    }
    Ok(Some(evidence))
}

fn read_guarded_wire_receipt(
    txn: &super::Txn,
    key: &str,
    marker: &serde_json::Value,
    version: Option<u64>,
) -> Result<DeliveryReceipt, StoreError> {
    if !marker.is_null() || version < Some(FORMAT_WITH_WIRE_QUEUE_GUARD) {
        return Err(decode("invalid Wire queue guard marker or Store format"));
    }
    doc::get_json::<DeliveryReceipt>(txn, WIRE_INBOX, key)?
        .ok_or_else(|| decode("Wire queue guard has no exact Inbox receipt"))
}

fn guarded_wire_heads(
    txn: &super::Txn,
    version: Option<u64>,
    mut pending: WireQueueGuardHeads,
) -> Result<Vec<WireQueueGuardEvidence>, StoreError> {
    for (key, marker) in txn.local_base()?.docs.in_collection(WIRE_QUEUE_GUARD) {
        let receipt = read_guarded_wire_receipt(txn, key, marker, version)?;
        let recipient = receipt.recipient_id.clone();
        let message = receipt.message_id.clone();
        if doc::pair(recipient.as_str(), message.as_str()) != *key {
            return Err(decode("invalid Wire queue guard key"));
        }
        pending.consider(receipt, recipient.as_str(), message.as_str(), || {
            doc::get_json::<u64>(txn, WIRE_MSG_SEQ, message.as_str())
        })?;
    }
    Ok(pending.into_inbox_order())
}

fn wire_delivery_runtime_state(
    txn: &super::Txn,
    label: &str,
    slug: &str,
) -> Result<Option<fl_core::state::StateEntry>, StoreError> {
    let key = state_key(&StateScope::Workspace, StateConcern::Runtime, slug)?;
    state_by_key(txn, label, &key)
}

#[cfg(target_os = "linux")]
fn scheduler_runtime_conflicted(
    txn: &super::Txn,
    state: &fl_core::state::StateEntry,
) -> Result<bool, StoreError> {
    Ok(txn
        .overlay
        .doc(txn.local_base()?, doc::STATE_CONFLICTS, state.id.as_str())
        .is_some())
}

/// A claim built from the original same-connection send and retained ACK.
#[cfg(target_os = "linux")]
#[allow(
    dead_code,
    reason = "the private scheduler transport is not yet provisioned"
)]
pub(super) struct SchedulerClaimAfterAck {
    message: WireMessage,
    receipt: DeliveryReceipt,
    admission: WireQueueTailAdmission,
    acknowledged: WireQueueGuardEvidence,
    runtime: WireDeliveryRuntime,
    queued_at: At,
    predecessors: Vec<WireSendEnrollment>,
}

#[cfg(target_os = "linux")]
#[allow(
    dead_code,
    reason = "the private scheduler transport is not yet provisioned"
)]
impl SchedulerClaimAfterAck {
    pub(super) fn new(
        enrolled: WireSendEnrollment,
        queued_at: At,
        runtime_revision: RevisionId,
        term: RevisionId,
        pin: WireQueueReceiptPin,
        acknowledged: WireQueueGuardEvidence,
        predecessors: Vec<WireSendEnrollment>,
    ) -> Result<Self, StoreError> {
        let [receipt] = <[DeliveryReceipt; 1]>::try_from(enrolled.receipts)
            .map_err(|_| backend("scheduler claim requires one enrolled receipt"))?;
        if !pin.matches(&acknowledged)
            || acknowledged.receipt.status != DeliveryStatus::Acked
            || acknowledged.receipt.recipient_name != pin.lane
            || receipt.recipient_name != pin.lane
            || receipt.recipient_id != pin.recipient_id
            || enrolled.message_seq <= pin.message_seq
        {
            return Err(backend(
                "scheduler claim requires an earlier exact ACK in the same lane",
            ));
        }
        let runtime = WireDeliveryRuntime {
            slug: SchedulerRuntime::for_lane(&pin.lane).slug(),
            head_revision: Some(runtime_revision),
        };
        let admission =
            WireQueueTailAdmission::new(term, pin, enrolled.message_seq, &enrolled.message)?;
        Ok(Self {
            message: enrolled.message,
            receipt,
            admission,
            acknowledged,
            runtime,
            queued_at,
            predecessors,
        })
    }

    pub(super) fn stage(
        &self,
        txn: &mut super::Txn,
        label: &str,
    ) -> Result<WireQueueTailClaim, StoreError> {
        WireQueueRetentionState::require_active_term(
            local_wire_retention(txn)?.as_ref(),
            &self.admission.term,
        )?;
        let id = self.message.id.as_str();
        if txn.get(WIRE_AWAITING_DAEMON, id).is_some()
            || !doc::get_json::<HostedDeliveryAdmission>(txn, WIRE_AWAITING_HOSTED, id)?
                .is_some_and(|proof| {
                    proof.matches(&self.receipt)
                        && proof.queued_at == self.queued_at
                        && !proof.allow_external
                })
            || retained_wire_receipt(txn, &self.admission.acknowledged)?.as_ref()
                != Some(&self.acknowledged)
        {
            return Ok(WireQueueTailClaim::Held);
        }
        let Some(state) = wire_delivery_runtime_state(txn, label, &self.runtime.slug)? else {
            return Ok(WireQueueTailClaim::RuntimeChanged);
        };
        if state.scope != StateScope::Workspace
            || state.concern != StateConcern::Runtime
            || state.slug != self.runtime.slug
            || Some(&state.head_revision) != self.runtime.head_revision.as_ref()
            || scheduler_runtime_conflicted(txn, &state)?
        {
            return Ok(WireQueueTailClaim::RuntimeChanged);
        }
        for previous in &self.predecessors {
            let [receipt] = previous.receipts.as_slice() else {
                return Ok(WireQueueTailClaim::Held);
            };
            let pin = WireQueueReceiptPin {
                lane: receipt.recipient_name.clone(),
                recipient_id: receipt.recipient_id.clone(),
                message_id: receipt.message_id.clone(),
                message_seq: previous.message_seq,
            };
            if !retained_wire_receipt(txn, &pin)?.is_some_and(|evidence| {
                pin.matches(&evidence)
                    && evidence.receipt.recipient_name == pin.lane
                    && scheduler_delivery_is_terminal(&evidence.receipt)
            }) || doc::get_json::<WireMessage>(txn, WIRE_MESSAGES, pin.message_id.as_str())?
                .as_ref()
                != Some(&previous.message)
            {
                return Ok(WireQueueTailClaim::Held);
            }
        }
        stage_wire_delivery_claim(
            txn,
            label,
            &self.receipt,
            Some(&self.runtime),
            WireDeliveryClaimGuard::AwaitingDaemon,
            Some((&self.message, &self.admission)),
        )
        .map(Into::into)
    }

    pub(super) fn validate_staged(&self, staged: &super::group::Staged) -> Result<(), StoreError> {
        use super::layout::Op;
        let id = self.message.id.as_str();
        if !matches!(
            staged.ops.as_slice(),
            [
                Op::Put { collection: claimed, id: claim_id, doc: serde_json::Value::Null },
                Op::Delete { collection: awaiting, id: awaiting_id },
            ] if claimed == WIRE_CLAIMED_HOSTED && claim_id == id
                && awaiting == WIRE_AWAITING_HOSTED && awaiting_id == id
        ) {
            return Err(backend("unexpected staged scheduler claim writes"));
        }
        Ok(())
    }
}

#[cfg(target_os = "linux")]
fn scheduler_delivery_is_terminal(receipt: &DeliveryReceipt) -> bool {
    match receipt.status {
        DeliveryStatus::Delivered => receipt.acked_at.is_none(),
        DeliveryStatus::Acked => receipt.acked_at.is_some(),
        DeliveryStatus::Pending | DeliveryStatus::Expired => false,
    }
}

fn stage_wire_delivery_claim(
    txn: &mut super::Txn,
    label: &str,
    receipt: &DeliveryReceipt,
    runtime: Option<&WireDeliveryRuntime>,
    guard: WireDeliveryClaimGuard,
    dependency: Option<(&WireMessage, &WireQueueTailAdmission)>,
) -> Result<WireDeliveryClaim, StoreError> {
    let legacy_claim = guard.legacy_external_claim();
    let key = doc::pair(receipt.recipient_id.as_str(), receipt.message_id.as_str());
    if !receipt.is_unattempted()
        || txn.get(WIRE_QUEUE_GUARD, &key).is_some()
        || !doc::get_json::<DeliveryReceipt>(txn, WIRE_INBOX, &key)?.is_some_and(|current| {
            current.recipient_id == receipt.recipient_id
                && current.recipient_name == receipt.recipient_name
                && current.is_unattempted()
                && (legacy_claim.is_none() || &current == receipt)
        })
    {
        return Ok(WireDeliveryClaim::Lost);
    }
    let id = receipt.message_id.as_str();
    if let Some((selected, admission)) = dependency {
        let Some(runtime) = runtime else {
            return Ok(WireDeliveryClaim::Lost);
        };
        if !admission.matches_dispatch(selected, receipt, runtime)? {
            return Ok(WireDeliveryClaim::Lost);
        }
        let Some(retention) = local_wire_retention(txn)? else {
            return Ok(WireDeliveryClaim::Lost);
        };
        let Some(message) = doc::get_json::<WireMessage>(txn, WIRE_MESSAGES, id)? else {
            return Ok(WireDeliveryClaim::Lost);
        };
        let version = doc::schema_version(txn)?;
        if &message != selected
            || !retention.permits_tail_claim(
                admission,
                receipt,
                |pin| {
                    let key = doc::pair(pin.recipient_id.as_str(), pin.message_id.as_str());
                    if txn
                        .get(WIRE_QUEUE_GUARD, &key)
                        .is_some_and(|marker| !marker.is_null())
                    {
                        return Err(decode("invalid Wire queue guard marker"));
                    }
                    retained_wire_receipt(txn, pin)
                },
                |selection| guarded_wire_heads(txn, version, selection),
            )?
        {
            return Ok(WireDeliveryClaim::Lost);
        }
    }
    let hosted = doc::get_json::<HostedDeliveryAdmission>(txn, WIRE_AWAITING_HOSTED, id)?;
    if legacy_claim.is_some()
        && (runtime.is_none() || hosted.is_some() || txn.get(WIRE_AWAITING_DAEMON, id).is_some())
    {
        return Ok(WireDeliveryClaim::Lost);
    }
    if hosted.as_ref().is_some_and(|proof| !proof.matches(receipt))
        || txn.get(WIRE_PEER_INBOX_ONLY, id).is_some()
        || txn.get(WIRE_CLAIMED_HOSTED, id).is_some() != legacy_claim.unwrap_or(false)
    {
        return Ok(WireDeliveryClaim::Lost);
    }
    if let Some(runtime) = runtime
        && wire_delivery_runtime_state(txn, label, &runtime.slug)?.map(|entry| entry.head_revision)
            != runtime.head_revision
    {
        return Ok(WireDeliveryClaim::RuntimeChanged);
    }
    if hosted.is_some() || legacy_claim == Some(false) {
        doc::put_unit(txn, WIRE_CLAIMED_HOSTED, id);
    }
    Ok(
        if legacy_claim.is_some() || remove_wire_delivery_markers(txn, id) {
            WireDeliveryClaim::Claimed
        } else {
            WireDeliveryClaim::Lost
        },
    )
}

impl FerroStore {
    fn claim_wire_delivery_with_dependency(
        &self,
        receipt: &DeliveryReceipt,
        runtime: Option<&WireDeliveryRuntime>,
        guard: WireDeliveryClaimGuard,
        dependency: Option<(&WireMessage, &WireQueueTailAdmission)>,
    ) -> Result<WireDeliveryClaim, StoreError> {
        self.with_write(|txn| {
            stage_wire_delivery_claim(txn, &self.label, receipt, runtime, guard, dependency)
        })
    }
}

impl MessageStore for FerroStore {
    fn send_wire(
        &self,
        args: SendWireArgs,
    ) -> Result<(WireMessage, Vec<DeliveryReceipt>), StoreError> {
        self.send_wire_inner(args, false, None, false, None)
            .map(|value| value.expect("ordinary send always inserts").into_send())
    }

    fn send_wire_enrolled(
        &self,
        args: SendWireArgs,
        term: &RevisionId,
        queued_at: At,
    ) -> Result<WireSendEnrollment, StoreError> {
        if matches!(&self.inner, Inner::Remote(_)) {
            return Err(StoreError::InvalidState(
                "Wire send enrollment requires a local Store".into(),
            ));
        }
        self.refuse_reentry()?;
        let Some(_attachment_fence) = self.begin_unadapted_remote_write() else {
            return Err(StoreError::InvalidState(
                "Wire send enrollment is unavailable with a SyncAdapter".into(),
            ));
        };
        self.send_wire_inner(args, false, Some(queued_at), false, Some(term))
            .map(|value| value.expect("enrolled send always inserts"))
    }

    fn send_wire_awaiting_daemon(
        &self,
        args: SendWireArgs,
    ) -> Result<(WireMessage, Vec<DeliveryReceipt>), StoreError> {
        self.send_wire_inner(args, true, None, false, None)
            .map(|value| value.expect("ordinary send always inserts").into_send())
    }

    fn send_wire_recover_hosted(
        &self,
        args: SendWireArgs,
        queued_at: At,
    ) -> Result<(WireMessage, Vec<DeliveryReceipt>), StoreError> {
        self.send_wire_inner(args, false, Some(queued_at), false, None)
            .map(|value| value.expect("ordinary send always inserts").into_send())
    }

    fn send_wire_once_awaiting_daemon(
        &self,
        args: SendWireArgs,
    ) -> Result<Option<(WireMessage, Vec<DeliveryReceipt>)>, StoreError> {
        self.send_wire_inner(args, true, None, true, None)
            .map(|value| value.map(WireSendEnrollment::into_send))
    }

    fn mark_wire_awaiting_daemon(
        &self,
        message_id: &MessageId,
        queued_at: At,
    ) -> Result<(), StoreError> {
        let id = message_id.as_str().to_owned();
        self.with_write(|txn| {
            if txn.get(WIRE_AWAITING_HOSTED, &id).is_none()
                && txn.get(WIRE_CLAIMED_HOSTED, &id).is_none()
                && txn.get(WIRE_PEER_INBOX_ONLY, &id).is_none()
                && doc::get_json::<At>(txn, WIRE_AWAITING_DAEMON, &id)?.is_none()
            {
                doc::put_json(txn, WIRE_AWAITING_DAEMON, &id, &queued_at)?;
            }
            Ok(())
        })
    }

    fn list_wire_awaiting_daemon(&self) -> Result<Vec<(MessageId, At)>, StoreError> {
        Ok(self
            .list_wire_delivery_admissions()?
            .into_iter()
            .map(|row| (row.message_id, row.queued_at))
            .collect())
    }

    fn list_wire_delivery_admissions(&self) -> Result<Vec<WireDeliveryAdmission>, StoreError> {
        self.with_read(|txn| {
            let mut out = Vec::new();
            for (table, hosted_only) in
                [(WIRE_AWAITING_DAEMON, false), (WIRE_AWAITING_HOSTED, true)]
            {
                for (id, value) in txn.scan(table) {
                    let iri = Iri::parse(&id).map_err(decode)?;
                    let (queued_at, hosted) = if hosted_only {
                        let proof: HostedDeliveryAdmission =
                            serde_json::from_value(value.clone()).map_err(decode)?;
                        (proof.queued_at.clone(), Some(proof))
                    } else {
                        (serde_json::from_value(value.clone()).map_err(decode)?, None)
                    };
                    out.push(WireDeliveryAdmission {
                        message_id: MessageId(iri),
                        queued_at,
                        hosted,
                    });
                }
            }
            out.sort_by(|a, b| a.message_id.cmp(&b.message_id));
            Ok(out)
        })
    }

    fn wire_unattempted_delivery_proofs(
        &self,
        messages: &[&MessageId],
    ) -> Result<Vec<DeliveryReceipt>, StoreError> {
        self.with_read(|txn| {
            let mut proved = Vec::new();
            for id in messages {
                if txn.get(WIRE_PEER_INBOX_ONLY, id.as_str()).is_some() {
                    continue;
                }
                let Some(proof) = doc::get_json::<HostedDeliveryAdmission>(
                    txn,
                    WIRE_AWAITING_HOSTED,
                    id.as_str(),
                )?
                else {
                    continue;
                };
                let key = doc::pair(proof.recipient_id.as_str(), id.as_str());
                if txn.get(WIRE_QUEUE_GUARD, &key).is_some() {
                    continue;
                }
                if let Some(receipt) = doc::get_json::<DeliveryReceipt>(txn, WIRE_INBOX, &key)?
                    && proof.matches(&receipt)
                    && receipt.is_unattempted()
                {
                    proved.push(receipt);
                }
            }
            Ok(proved)
        })
    }

    fn wire_guarded_delivery_messages(
        &self,
        messages: &[&MessageId],
    ) -> Result<BTreeSet<MessageId>, StoreError> {
        self.with_read(|txn| {
            Ok(messages
                .iter()
                .copied()
                .filter(|id| {
                    txn.get(WIRE_AWAITING_HOSTED, id.as_str()).is_some()
                        || txn.get(WIRE_CLAIMED_HOSTED, id.as_str()).is_some()
                })
                .cloned()
                .collect())
        })
    }

    fn wire_peer_inbox_only_messages(
        &self,
        messages: &[&MessageId],
    ) -> Result<BTreeSet<MessageId>, StoreError> {
        self.with_read(|txn| {
            Ok(messages
                .iter()
                .copied()
                .filter(|id| txn.get(WIRE_PEER_INBOX_ONLY, id.as_str()).is_some())
                .cloned()
                .collect())
        })
    }

    fn arm_wire_queue_guard(
        &self,
        receipt: &DeliveryReceipt,
        allow_format_raise: bool,
    ) -> Result<WireQueueGuardArm, StoreError> {
        let key = doc::pair(receipt.recipient_id.as_str(), receipt.message_id.as_str());
        if let Inner::Remote(remote) = &self.inner {
            self.refuse_reentry()?;
            if remote.local_owner_unix || allow_format_raise {
                match remote.call_req(
                    ARM_WIRE_QUEUE_GUARD,
                    json!({"receipt": receipt, "allow_format_raise": allow_format_raise}),
                ) {
                    Ok(value) => return serde_json::from_value(value).map_err(decode),
                    Err(error)
                        if !allow_format_raise && old_wire_method(&error, ARM_WIRE_QUEUE_GUARD) => {
                    }
                    Err(error) => return Err(error),
                }
            }
            // A pre-11 Store server or a non-owner connection can only
            // observe the legacy inactive path. Confirm that from one view.
            return self.with_read(|txn| {
                require_pre_wire_queue_guard_schema(txn)?;
                if has_exact_pending_wire_receipt(txn, &key, receipt)? {
                    Ok(WireQueueGuardArm::Inactive)
                } else {
                    Ok(WireQueueGuardArm::ReceiptChanged)
                }
            });
        }
        self.with_write(|txn| {
            if !has_exact_pending_wire_receipt(txn, &key, receipt)? {
                return Ok(WireQueueGuardArm::ReceiptChanged);
            }
            if txn.get(WIRE_QUEUE_GUARD, &key).is_some() {
                return Ok(WireQueueGuardArm::AlreadyGuarded);
            }
            let version = doc::schema_version(txn)?;
            if version.is_some() {
                check_format(version)?;
            }
            if !allow_format_raise && version < Some(FORMAT_WITH_WIRE_QUEUE_GUARD) {
                return Ok(WireQueueGuardArm::Inactive);
            }
            doc::raise_format(txn, FORMAT_WITH_WIRE_QUEUE_GUARD)?;
            doc::put_unit(txn, WIRE_QUEUE_GUARD, &key);
            Ok(WireQueueGuardArm::Armed)
        })
    }

    fn wire_queue_guarded(&self, receipt: &DeliveryReceipt) -> Result<bool, StoreError> {
        let key = doc::pair(receipt.recipient_id.as_str(), receipt.message_id.as_str());
        self.with_read(|txn| Ok(txn.get(WIRE_QUEUE_GUARD, &key).is_some()))
    }

    fn wire_queue_guarded_receipts(
        &self,
        receipts: &[DeliveryReceipt],
    ) -> Result<BTreeSet<(Iri, MessageId)>, StoreError> {
        check_wire_queue_guard_batch(receipts.len())?;
        let keys: Vec<_> = receipts
            .iter()
            .map(|receipt| (receipt.recipient_id.clone(), receipt.message_id.clone()))
            .collect();
        self.wire_queue_guarded_keys(&keys)
    }

    fn wire_queue_guard_evidence(
        &self,
        query: &WireQueueGuardQuery,
    ) -> Result<Vec<WireQueueGuardEvidence>, StoreError> {
        if let Inner::Remote(remote) = &self.inner {
            self.refuse_reentry()?;
            if remote.local_owner_unix {
                match remote.call(WIRE_QUEUE_GUARD_EVIDENCE, json!({"query": query})) {
                    Ok(value) => return serde_json::from_value(value).map_err(decode),
                    Err(error) if old_wire_method(&error, WIRE_QUEUE_GUARD_EVIDENCE) => {}
                    Err(error) => return Err(error),
                }
            }
            return self.with_read(|txn| {
                require_pre_wire_queue_guard_schema(txn)?;
                Ok(Vec::new())
            });
        }

        self.with_read(|txn| {
            let docs = &txn.local_base()?.docs;
            let version = doc::schema_version(txn)?;
            match query {
                WireQueueGuardQuery::Pending => {
                    guarded_wire_heads(txn, version, WireQueueGuardHeads::default())
                }
                WireQueueGuardQuery::Exact {
                    recipient_id,
                    message_id,
                } => {
                    let key = doc::pair(recipient_id.as_str(), message_id.as_str());
                    Ok(if let Some(marker) = docs.get(WIRE_QUEUE_GUARD, &key) {
                        vec![WireQueueGuardEvidence::from_exact_inbox(
                            read_guarded_wire_receipt(txn, &key, marker, version)?,
                            recipient_id.as_str(),
                            message_id.as_str(),
                            doc::get_json::<u64>(txn, WIRE_MSG_SEQ, message_id.as_str())?,
                        )?]
                    } else {
                        Vec::new()
                    })
                }
            }
        })
    }

    fn wire_queue_retention(
        &self,
        op: &WireQueueRetentionOp,
    ) -> Result<WireQueueRetentionResult, StoreError> {
        if matches!(&self.inner, Inner::Remote(_)) {
            return self.with_read(|txn| {
                require_pre_wire_queue_guard_schema(txn)?;
                Ok(WireQueueRetentionResult::Inactive)
            });
        }
        if let WireQueueRetentionOp::Observe { term, pin } = op {
            return self.with_read(|txn| observe_wire_retention(txn, term, pin));
        }
        self.with_write(|txn| plan_wire_retention(txn, op)?.stage(txn))
    }

    fn clear_wire_queue_guard_after_no_spawn(
        &self,
        receipt: &DeliveryReceipt,
    ) -> Result<bool, StoreError> {
        if let Inner::Remote(remote) = &self.inner {
            self.refuse_reentry()?;
            let value = remote.call_req(CLEAR_WIRE_QUEUE_GUARD, json!({"receipt": receipt}))?;
            return serde_json::from_value(value).map_err(decode);
        }
        let key = doc::pair(receipt.recipient_id.as_str(), receipt.message_id.as_str());
        self.with_write(|txn| {
            if !has_exact_pending_wire_receipt(txn, &key, receipt)?
                || txn.get(WIRE_QUEUE_GUARD, &key).is_none()
            {
                return Ok(false);
            }
            txn.delete(WIRE_QUEUE_GUARD, &key);
            Ok(true)
        })
    }

    fn claim_wire_delivery_with_guard(
        &self,
        receipt: &DeliveryReceipt,
        runtime: Option<&WireDeliveryRuntime>,
        guard: WireDeliveryClaimGuard,
    ) -> Result<WireDeliveryClaim, StoreError> {
        self.claim_wire_delivery_with_dependency(receipt, runtime, guard, None)
    }

    fn claim_wire_delivery_after_ack(
        &self,
        selected: &WireMessage,
        receipt: &DeliveryReceipt,
        runtime: &WireDeliveryRuntime,
        admission: &WireQueueTailAdmission,
    ) -> Result<WireQueueTailClaim, StoreError> {
        if matches!(&self.inner, Inner::Remote(_)) {
            return Err(backend(
                "ACK-dependent Wire delivery claims require a local Store",
            ));
        }
        let _unadapted = self.begin_unadapted_remote_write().ok_or_else(|| {
            backend("ACK-dependent Wire delivery claims require an unadapted Store")
        })?;
        self.claim_wire_delivery_with_dependency(
            receipt,
            Some(runtime),
            WireDeliveryClaimGuard::AwaitingDaemon,
            Some((selected, admission)),
        )
        .map(Into::into)
    }

    fn clear_wire_awaiting_daemon(&self, message_id: &MessageId) -> Result<(), StoreError> {
        self.with_write(|txn| {
            remove_wire_delivery_markers(txn, message_id.as_str());
            Ok(())
        })
    }

    fn get_wire_message(&self, id: &MessageId) -> Result<Option<WireMessage>, StoreError> {
        let id = id.clone();
        self.with_read(|txn| doc::get_json(txn, WIRE_MESSAGES, id.as_str()))
    }

    fn list_wire_inbox(&self, filter: &WireFilter) -> Result<Vec<WireInboxItem>, StoreError> {
        let filter = filter.clone();
        self.with_read(|txn| {
            let candidates = match &filter.recipient {
                Some(query) => Some(recipient_candidates(txn, &self.label, query)?),
                None => None,
            };
            let mut items = Vec::new();
            for (_recipient, _message, rcpt) in inbox_rows(txn)? {
                // Before any recipient match: the status needs no lookup.
                if filter.unread_only
                    && matches!(rcpt.status, DeliveryStatus::Acked | DeliveryStatus::Expired)
                {
                    continue;
                }
                if let (Some(query), Some((agent_id, name_key))) = (&filter.recipient, &candidates)
                    && !receipt_matches_resolving(
                        txn,
                        &self.label,
                        &rcpt,
                        agent_id.as_ref(),
                        name_key.as_deref(),
                        query,
                    )?
                {
                    continue;
                }
                let Some(msg) =
                    doc::get_json::<WireMessage>(txn, WIRE_MESSAGES, rcpt.message_id.as_str())?
                else {
                    continue;
                };
                if let Some(ref thread) = filter.thread_id
                    && &msg.thread_id != thread
                {
                    continue;
                }
                if let Some(ref correlation) = filter.correlation_id
                    && msg.correlation_id.as_ref() != Some(correlation)
                {
                    continue;
                }
                items.push(WireInboxItem {
                    message: msg,
                    receipt: rcpt,
                });
            }
            items.sort_by(|a, b| {
                (&a.message.id, &a.receipt.recipient_id)
                    .cmp(&(&b.message.id, &b.receipt.recipient_id))
            });
            if let Some(limit) = filter.limit
                && items.len() > limit
            {
                items.truncate(limit);
            }
            Ok(items)
        })
    }

    fn list_wire_thread(&self, thread_id: &ThreadId) -> Result<Vec<WireMessage>, StoreError> {
        let thread_id = thread_id.clone();
        self.with_read(|txn| messages_for_pair(txn, WIRE_THREADS, thread_id.as_str()))
    }

    fn list_wire_replies(
        &self,
        correlation_id: &MessageId,
    ) -> Result<Vec<WireMessage>, StoreError> {
        let correlation_id = correlation_id.clone();
        self.with_read(|txn| messages_for_pair(txn, WIRE_REPLIES, correlation_id.as_str()))
    }

    fn list_wire_receipts(
        &self,
        message_id: &MessageId,
    ) -> Result<Vec<DeliveryReceipt>, StoreError> {
        let message_id = message_id.clone();
        self.with_read(|txn| {
            if doc::get_json::<WireMessage>(txn, WIRE_MESSAGES, message_id.as_str())?.is_none() {
                return Err(StoreError::MessageNotFound(message_id));
            }
            let mut out = Vec::new();
            for (_recipient, message, rcpt) in inbox_rows(txn)? {
                if message == message_id.as_str() {
                    out.push(rcpt);
                }
            }
            out.sort_by(|a, b| a.recipient_id.cmp(&b.recipient_id));
            Ok(out)
        })
    }

    fn update_wire_receipt(
        &self,
        message_id: &MessageId,
        recipient: &str,
        status: DeliveryStatus,
        increment_attempts: bool,
        at: At,
    ) -> Result<Option<DeliveryReceipt>, StoreError> {
        let route = self.route_wire_receipt_update(|| WireReceiptUpdate {
            message_id: message_id.clone(),
            recipient: WireReceiptSelector::LegacyName(recipient.to_string()),
            status,
            increment_attempts,
            at: at.clone(),
        })?;
        if let WireReceiptUpdateRoute::Updated(receipt) = route {
            return Ok(receipt);
        }
        self.write_wire_receipt(message_id, recipient, status, increment_attempts, at, route)
    }

    fn update_wire_receipt_for_recipient_id(
        &self,
        message_id: &MessageId,
        recipient_id: &Iri,
        status: DeliveryStatus,
        increment_attempts: bool,
        at: At,
    ) -> Result<Option<DeliveryReceipt>, StoreError> {
        let route = self.route_wire_receipt_update(|| WireReceiptUpdate {
            message_id: message_id.clone(),
            recipient: WireReceiptSelector::ExactIri(recipient_id.clone()),
            status,
            increment_attempts,
            at: at.clone(),
        })?;
        if let WireReceiptUpdateRoute::Updated(receipt) = route {
            return Ok(receipt);
        }
        self.write_wire_receipt_for_recipient_id(
            message_id,
            recipient_id,
            status,
            increment_attempts,
            at,
            route,
        )
    }

    fn wire_messages_after(&self, after_seq: u64) -> Result<Vec<(u64, WireMessage)>, StoreError> {
        self.with_read(|txn| {
            let mut out = Vec::new();
            for (seq, id) in doc::scan_u64::<String>(txn, WIRE_MSG_LOG)? {
                if seq <= after_seq {
                    continue;
                }
                if let Some(msg) = doc::get_json::<WireMessage>(txn, WIRE_MESSAGES, &id)? {
                    out.push((seq, msg));
                }
            }
            Ok(out)
        })
    }

    fn wire_receipts_after(
        &self,
        after_seq: u64,
    ) -> Result<Vec<(u64, DeliveryReceipt)>, StoreError> {
        self.with_read(|txn| {
            read_wire_receipt_rows(txn, after_seq, |id| {
                Ok(doc::get_json::<WireMessage>(txn, WIRE_MESSAGES, id.as_str())?.is_some())
            })
        })
    }

    fn wire_receipt_snapshot_after(
        &self,
        after_seq: u64,
    ) -> Result<WireReceiptSnapshot, StoreError> {
        self.with_read(|txn| {
            // This backend decodes the document to check retention. Keep its
            // address here so a repeated key needs no second document read.
            let mut addresses = BTreeMap::new();
            let rows = read_wire_receipt_rows(txn, after_seq, |id| {
                let address = match addresses.entry(id.clone()) {
                    Entry::Occupied(entry) => entry.into_mut(),
                    Entry::Vacant(entry) => entry.insert(
                        doc::get_json::<WireMessage>(txn, WIRE_MESSAGES, id.as_str())?
                            .map(|message| message.to),
                    ),
                };
                Ok(address.is_some())
            })?;
            WireReceiptSnapshot::capture(rows, |id| {
                addresses
                    .get(id)
                    .and_then(Option::as_ref)
                    .map(WireAddress::is_tree)
                    .ok_or_else(|| StoreError::MessageNotFound(id.clone()))
            })
        })
    }

    fn import_wire_batch(
        &self,
        messages: &[WireMessage],
        receipts: &[DeliveryReceipt],
    ) -> Result<WireImportReport, StoreError> {
        self.import_wire_batch_with_delivery(messages, receipts, None, &BTreeSet::new())
    }

    fn import_wire_batch_with_delivery(
        &self,
        messages: &[WireMessage],
        receipts: &[DeliveryReceipt],
        queued_at: Option<At>,
        proved: &BTreeSet<MessageId>,
    ) -> Result<WireImportReport, StoreError> {
        if messages.is_empty() && receipts.is_empty() {
            return Ok(WireImportReport::default());
        }
        let messages = messages.to_vec();
        let receipts = receipts.to_vec();
        self.with_write(|txn| {
            let mut batch = WireImportBatch::default();
            let mut hosted_candidates = Vec::new();
            doc::raise_format(txn, FORMAT_WITH_WIRE)?;
            let all_agents = doc::scan_json::<AgentRecord>(txn, AGENTS)?;
            let areas = doc::scan_json::<AreaRecord>(txn, AREAS)?;
            for msg in &messages {
                // Each message stands or falls alone: a skip writes nothing for it.
                if let Err(err) = msg.validate() {
                    batch.reject_message(
                        msg,
                        WireImportRejectReason::InvalidMessage,
                        err.to_string(),
                    );
                    continue;
                }
                if let Some(existing) =
                    doc::get_json::<WireMessage>(txn, WIRE_MESSAGES, msg.id.as_str())?
                {
                    if &existing != msg {
                        batch.reject_message(
                            msg,
                            WireImportRejectReason::TamperedMessage,
                            "imported wire message differs from stored copy",
                        );
                    }
                    continue;
                }
                match index_message_id(txn, msg.id.iri()) {
                    Ok(()) => {}
                    Err(err @ StoreError::WrongKind { .. }) => {
                        batch.reject_message(
                            msg,
                            WireImportRejectReason::IdCollision,
                            err.to_string(),
                        );
                        continue;
                    }
                    Err(err) => return Err(err),
                }
                append_wire_message(txn, msg, false)?;
                batch.record_new_message(msg);
                let resolved = resolve_recipients(
                    &msg.to,
                    msg.sender_id.as_ref(),
                    &msg.sender_name,
                    &all_agents,
                    &areas,
                );
                for (rec_id, rec_name) in resolved {
                    let in_incoming = receipts.iter().any(|rcpt| {
                        rcpt.message_id == msg.id
                            && (rcpt.recipient_id == rec_id || rcpt.recipient_name == rec_name)
                    });
                    let key = doc::pair(rec_id.as_str(), msg.id.as_str());
                    let already_in_inbox = txn.get(WIRE_INBOX, &key).is_some();
                    if queued_at.is_some()
                        && proved.contains(&msg.id)
                        && !already_in_inbox
                        && let Some((recipient, recipient_name)) = wire_import_hosted_recipient(
                            msg,
                            &rec_id,
                            &rec_name,
                            &receipts,
                            &all_agents,
                        )
                        && (recipient == rec_id
                            || txn
                                .get(WIRE_INBOX, &doc::pair(recipient.as_str(), msg.id.as_str()))
                                .is_none())
                    {
                        hosted_candidates.push((msg.id.clone(), recipient, recipient_name));
                    }
                    if !in_incoming && !already_in_inbox {
                        let rcpt = DeliveryReceipt {
                            message_id: msg.id.clone(),
                            recipient_id: rec_id.clone(),
                            recipient_name: rec_name,
                            status: DeliveryStatus::Pending,
                            attempts: 0,
                            updated_at: msg.created_at.clone(),
                            acked_at: None,
                        };
                        doc::put_json(txn, WIRE_INBOX, &key, &rcpt)?;
                        append_wire_receipt(txn, &rcpt)?;
                    }
                }
            }
            for rcpt in &receipts {
                if !batch.accepts_receipt(rcpt, || {
                    doc::get_json::<WireMessage>(txn, WIRE_MESSAGES, rcpt.message_id.as_str())
                })? {
                    continue;
                }
                let key = doc::pair(rcpt.recipient_id.as_str(), rcpt.message_id.as_str());
                let previous = doc::get_json::<DeliveryReceipt>(txn, WIRE_INBOX, &key)?;
                if let Some(merged) = batch.merge_receipt(previous, rcpt) {
                    doc::put_json(txn, WIRE_INBOX, &key, &merged)?;
                    append_wire_receipt(txn, &merged)?;
                }
            }
            let mut report = batch.finish();
            if let Some(queued_at) = &queued_at {
                for (id, recipient, name) in hosted_candidates {
                    let key = doc::pair(recipient.as_str(), id.as_str());
                    let receipt = doc::get_json::<DeliveryReceipt>(txn, WIRE_INBOX, &key)?;
                    if report.admit_hosted_delivery(&id, &recipient, &name, receipt) {
                        let proof = HostedDeliveryAdmission {
                            recipient_id: recipient,
                            recipient_name: name,
                            queued_at: queued_at.clone(),
                            allow_external: false,
                        };
                        doc::put_json(txn, WIRE_AWAITING_HOSTED, id.as_str(), &proof)?;
                    }
                }
                for id in fl_core::ferrowire::unproved_peer_direct_imports(&messages, &report) {
                    doc::put_unit(txn, WIRE_PEER_INBOX_ONLY, id.as_str());
                }
            }
            Ok(report)
        })
    }

    fn prune_wire(&self, before: At) -> Result<usize, StoreError> {
        let remote = matches!(&self.inner, Inner::Remote(_));
        if let Inner::Remote(client) = &self.inner
            && client.local_owner_unix
        {
            self.refuse_reentry()?;
            match client.call_req(PRUNE_WIRE, json!({"before": &before})) {
                Ok(value) => return serde_json::from_value(value).map_err(decode),
                Err(error) if old_wire_method(&error, PRUNE_WIRE) => {}
                Err(error) => return Err(error),
            }
        }
        self.with_write(|txn| {
            if remote {
                // The legacy commit path must remain below format 11.
                // This schema read is part of the remote commit's read set.
                require_pre_wire_queue_guard_schema(txn)?;
            }
            let protected = match local_wire_retention(txn)? {
                Some(state) => state.protected_messages(|pin| retained_wire_receipt(txn, pin))?,
                None => BTreeSet::new(),
            };
            let all_messages: Vec<WireMessage> = doc::scan_json(txn, WIRE_MESSAGES)?;
            let all_receipts = inbox_rows(txn)?;
            let to_prune: Vec<WireMessage> = all_messages
                .into_iter()
                .filter(|msg| !protected.contains(&msg.id))
                .filter(|msg| fl_core::ferrowire::wire_message_prune_eligible(msg, &before))
                .filter(|msg| {
                    all_receipts
                        .iter()
                        .filter(|(_, _, rcpt)| rcpt.message_id == msg.id)
                        .all(|(_, _, rcpt)| {
                            matches!(rcpt.status, DeliveryStatus::Acked | DeliveryStatus::Expired)
                        })
                })
                .collect();
            let count = to_prune.len();
            if count == 0 {
                return Ok(0);
            }
            doc::raise_format(txn, FORMAT_WITH_WIRE)?;
            let pruned_ids: std::collections::BTreeSet<MessageId> =
                to_prune.iter().map(|msg| msg.id.clone()).collect();
            for msg in &to_prune {
                txn.delete(WIRE_MESSAGES, msg.id.as_str());
                txn.delete(IDS, msg.id.as_str());
                remove_wire_delivery_markers(txn, msg.id.as_str());
                txn.delete(WIRE_CLAIMED_HOSTED, msg.id.as_str());
                txn.delete(WIRE_PEER_INBOX_ONLY, msg.id.as_str());
                txn.delete(
                    WIRE_THREADS,
                    doc::pair(msg.thread_id.as_str(), msg.id.as_str()),
                );
                if let Some(ref corr) = msg.correlation_id {
                    txn.delete(WIRE_REPLIES, doc::pair(corr.as_str(), msg.id.as_str()));
                }
                if let Some(seq) = doc::take_json::<u64>(txn, WIRE_MSG_SEQ, msg.id.as_str())? {
                    let key = doc::key_u64(seq);
                    if protected.is_empty()
                        || txn
                            .get(WIRE_MSG_LOG, &key)
                            .as_ref()
                            .and_then(serde_json::Value::as_str)
                            == Some(msg.id.as_str())
                    {
                        txn.delete(WIRE_MSG_LOG, key);
                    }
                }
                let recipient_keys: Vec<String> = all_receipts
                    .iter()
                    .filter(|(_, _, rcpt)| rcpt.message_id == msg.id)
                    .map(|(recipient, _, _)| recipient.clone())
                    .collect();
                for recipient in recipient_keys {
                    let key = doc::pair(&recipient, msg.id.as_str());
                    txn.delete(WIRE_INBOX, &key);
                    if txn.get(WIRE_QUEUE_GUARD, &key).is_some() {
                        txn.delete(WIRE_QUEUE_GUARD, key);
                    }
                }
            }
            let stale: Vec<u64> = doc::scan_u64::<DeliveryReceipt>(txn, WIRE_RCPT_LOG)?
                .into_iter()
                .filter_map(|(seq, rcpt)| pruned_ids.contains(&rcpt.message_id).then_some(seq))
                .collect();
            for seq in stale {
                txn.delete(WIRE_RCPT_LOG, doc::key_u64(seq));
            }
            Ok(count)
        })
    }
}

fn messages_for_pair(
    txn: &super::Txn,
    collection: &str,
    first: &str,
) -> Result<Vec<WireMessage>, StoreError> {
    let mut out = Vec::new();
    for (id, _) in txn.scan(collection) {
        let Some((left, message_id)) = doc::split_pair(&id) else {
            continue;
        };
        if left != first {
            continue;
        }
        if let Some(msg) = doc::get_json::<WireMessage>(txn, WIRE_MESSAGES, message_id)? {
            out.push(msg);
        }
    }
    out.sort_by(|a, b| a.id.cmp(&b.id));
    Ok(out)
}
