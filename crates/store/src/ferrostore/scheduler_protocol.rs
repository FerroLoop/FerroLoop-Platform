//! One private scheduler connection handed in by a trusted initiator.
//!
//! This module neither binds a listener nor authenticates an ordinary Store peer.
//! The initiator supplies the predecessor and fresh term after any required
//! quiescence. Disconnect abandons this connection and its replay history.

use std::collections::BTreeMap;
use std::net::Shutdown;
use std::os::unix::net::UnixStream;
use std::sync::Arc;

use fl_core::StoreError;
use fl_core::at::At;
use fl_core::ferrowire::{DeliveryReceipt, SendWireArgs, WireMessage};
use fl_core::ids::RevisionId;
use fl_core::wire_queue_retention::{
    WireQueueReceiptPin, WireQueueRetentionOp as Op, WireQueueRetentionResult as Outcome,
    WireSendEnrollment,
};
use serde::{Deserialize, de::DeserializeOwned};

use super::super::traits_wire::SchedulerClaimAfterAck;
use super::super::{FerroStore, server};
use super::{SchedulerLease, SchedulerLeaseError};

const REQUEST_BYTES: usize = 1 << 20;
const REPLAY_ENTRIES: usize = 64;
const REPLAY_BYTES: usize = 2 << 20;

#[derive(Debug, thiserror::Error)]
enum ProtocolError {
    #[error("private scheduler input closed or invalid: {0}")]
    Input(#[source] StoreError),
    #[error("malformed private scheduler request: {0}")]
    Malformed(#[from] serde_json::Error),
    #[error("private scheduler request token must be nonzero")]
    InvalidToken,
    #[error("private scheduler term does not match the supplied connection term")]
    WrongTerm,
    #[error("private scheduler request token was reused with different bytes")]
    TokenReused,
    #[error("private scheduler operation is unavailable in this connection phase")]
    WrongPhase,
    #[error("private scheduler replay limit reached")]
    CacheLimit,
    #[error("private scheduler claim requires prior enrolled send and retained ACK evidence")]
    InvalidClaimEvidence,
    #[error("private scheduler delivery permit was already issued")]
    ClaimReplay,
    #[error(transparent)]
    Lease(#[from] SchedulerLeaseError),
    #[error("private scheduler operation may have committed before reply encoding failed")]
    ReplyEncoding(#[source] serde_json::Error),
    #[error("private scheduler operation may have committed before reply exceeded budget")]
    ReplyExceededBudget,
    #[error("private scheduler operation may have committed before the reply was lost: {0}")]
    ReplyLost(#[source] StoreError),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    id: u64,
    term: RevisionId,
    operation: Operation,
}

#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
enum Operation {
    BeginWithHeads {},
    Pin {
        pin: WireQueueReceiptPin,
        expected: DeliveryReceipt,
    },
    Advance {
        pin: WireQueueReceiptPin,
    },
    Forget {
        pin: WireQueueReceiptPin,
    },
    Retire {},
    Observe {
        pin: WireQueueReceiptPin,
    },
    EnrolledSend {
        args: Box<SendWireArgs>,
        queued_at: At,
        runtime_revision: RevisionId,
    },
    ClaimAfterAck {
        send_token: u64,
        ack_token: u64,
    },
}

#[derive(Deserialize)]
struct CachedReply<T> {
    id: u64,
    ok: bool,
    result: T,
}

#[derive(Deserialize)]
struct CachedEnrollment {
    message: WireMessage,
    message_seq: u64,
    receipts: Vec<DeliveryReceipt>,
}

impl From<CachedEnrollment> for WireSendEnrollment {
    fn from(enrollment: CachedEnrollment) -> Self {
        Self {
            message: enrollment.message,
            message_seq: enrollment.message_seq,
            receipts: enrollment.receipts,
        }
    }
}

#[derive(Clone, Copy)]
enum Phase {
    AwaitingStartup,
    Active,
    Retired { token: u64 },
}

struct Exchange {
    request: Box<[u8]>,
    reply: Box<[u8]>,
    claim_issued: bool,
    enrolled: bool,
}

#[derive(Clone, Copy)]
struct ReplayLimits {
    entries: usize,
    bytes: usize,
}

struct Connection {
    lease: SchedulerLease,
    previous: Option<RevisionId>,
    term: RevisionId,
    phase: Phase,
    replay: BTreeMap<u64, Exchange>,
    replay_bytes: usize,
    limits: ReplayLimits,
}

impl Connection {
    fn reply(&mut self, raw: Vec<u8>) -> Result<&[u8], ProtocolError> {
        let Request {
            id,
            term,
            operation,
        } = serde_json::from_slice(&raw)?;
        if id == 0 {
            return Err(ProtocolError::InvalidToken);
        }
        if term != self.term {
            return Err(ProtocolError::WrongTerm);
        }

        let retired = match self.phase {
            Phase::Retired { token } if token == id => true,
            Phase::Retired { .. } => return Err(ProtocolError::WrongPhase),
            Phase::AwaitingStartup | Phase::Active => false,
        };
        if self.replay.contains_key(&id) {
            let exchange = &self.replay[&id];
            if &*exchange.request != raw.as_slice() {
                return Err(ProtocolError::TokenReused);
            }
            self.lease.check_retention_epoch(&term, !retired)?;
            if exchange.claim_issued {
                return Err(ProtocolError::ClaimReplay);
            }
            return Ok(&exchange.reply);
        }
        let used = self.replay_bytes + raw.len();
        let reply_budget = self
            .limits
            .bytes
            .checked_sub(used)
            .filter(|_| self.replay.len() < self.limits.entries)
            .ok_or(ProtocolError::CacheLimit)?;
        let next_phase = match (self.phase, &operation) {
            (Phase::AwaitingStartup, Operation::BeginWithHeads {}) => Phase::Active,
            (Phase::Active, Operation::Retire {}) => Phase::Retired { token: id },
            (Phase::Active, Operation::BeginWithHeads {})
            | (Phase::AwaitingStartup | Phase::Retired { .. }, _) => {
                return Err(ProtocolError::WrongPhase);
            }
            (Phase::Active, _) => Phase::Active,
        };
        let enrolled = matches!(&operation, Operation::EnrolledSend { .. });
        let (reply, claim_issued) = match operation {
            Operation::ClaimAfterAck {
                send_token,
                ack_token,
            } => {
                let claim = self.claim_evidence(send_token, ack_token)?;
                self.lease
                    .claim_after_ack_for_protocol(&claim, id, reply_budget)?
            }
            Operation::EnrolledSend {
                args,
                queued_at,
                runtime_revision,
            } => (
                self.lease.enrolled_send_for_protocol(
                    &args,
                    &queued_at,
                    &term,
                    &runtime_revision,
                    id,
                    reply_budget,
                )?,
                false,
            ),
            operation => {
                let result = match operation {
                    Operation::Observe { pin } => {
                        self.lease
                            .observe_retention_for_protocol(&term, &pin, id, reply_budget)?
                    }
                    mutation => {
                        let op = match mutation {
                            Operation::BeginWithHeads {} => Op::BeginWithHeads {
                                previous: self.previous.clone(),
                                term,
                            },
                            Operation::Pin { pin, expected } => Op::Pin {
                                term,
                                pin,
                                expected,
                            },
                            Operation::Advance { pin } => Op::Advance { term, pin },
                            Operation::Forget { pin } => Op::Forget { term, pin },
                            Operation::Retire {} => Op::Retire { term },
                            Operation::Observe { .. }
                            | Operation::EnrolledSend { .. }
                            | Operation::ClaimAfterAck { .. } => {
                                unreachable!("separate protocol operation")
                            }
                        };
                        self.lease
                            .mutate_retention_for_protocol(&op, id, reply_budget)?
                    }
                };
                if matches!(&result, Outcome::TermMismatch(_) | Outcome::Inactive) {
                    return Err(SchedulerLeaseError::TermLost.into());
                }
                (
                    serde_json::to_vec(&server::unix_success_reply(id, result))
                        .map_err(ProtocolError::ReplyEncoding)?,
                    false,
                )
            }
        };
        if reply.len() > reply_budget {
            return Err(ProtocolError::ReplyExceededBudget);
        }
        self.phase = next_phase;
        self.replay_bytes = used + reply.len();
        let exchange = self.replay.entry(id).or_insert(Exchange {
            request: raw.into_boxed_slice(),
            reply: reply.into_boxed_slice(),
            claim_issued,
            enrolled,
        });
        Ok(&exchange.reply)
    }

    fn cached<T: DeserializeOwned>(&self, token: u64) -> Result<(Operation, T), ProtocolError> {
        let exchange = self
            .replay
            .get(&token)
            .ok_or(ProtocolError::InvalidClaimEvidence)?;
        let request: Request = serde_json::from_slice(&exchange.request)
            .map_err(|_| ProtocolError::InvalidClaimEvidence)?;
        let reply: CachedReply<T> = serde_json::from_slice(&exchange.reply)
            .map_err(|_| ProtocolError::InvalidClaimEvidence)?;
        if request.id != token || reply.id != token || !reply.ok || request.term != self.term {
            return Err(ProtocolError::InvalidClaimEvidence);
        }
        Ok((request.operation, reply.result))
    }

    fn claim_evidence(
        &self,
        send_token: u64,
        ack_token: u64,
    ) -> Result<SchedulerClaimAfterAck, ProtocolError> {
        let (
            Operation::EnrolledSend {
                queued_at,
                runtime_revision,
                ..
            },
            enrollment,
        ) = self.cached::<CachedEnrollment>(send_token)?
        else {
            return Err(ProtocolError::InvalidClaimEvidence);
        };
        let (Operation::Advance { pin }, Outcome::AckHeld(acknowledged)) =
            self.cached(ack_token)?
        else {
            return Err(ProtocolError::InvalidClaimEvidence);
        };
        // The replay cache proves accepted sends on this connection only.
        // Provisioning must establish a separate durable cross-term FIFO barrier.
        let mut predecessors = Vec::new();
        for (&token, exchange) in &self.replay {
            if !exchange.enrolled || token == send_token {
                continue;
            }
            let (_, previous) = self.cached::<CachedEnrollment>(token)?;
            let [receipt] = previous.receipts.as_slice() else {
                return Err(ProtocolError::InvalidClaimEvidence);
            };
            if previous.message_seq < enrollment.message_seq
                && (receipt.recipient_name == pin.lane || receipt.recipient_id == pin.recipient_id)
            {
                predecessors.push(previous.into());
            }
        }
        SchedulerClaimAfterAck::new(
            enrollment.into(),
            queued_at,
            runtime_revision,
            self.term.clone(),
            pin,
            acknowledged,
            predecessors,
        )
        .map_err(|_| ProtocolError::InvalidClaimEvidence)
    }
}

fn serve(
    stream: UnixStream,
    store: Arc<FerroStore>,
    previous: Option<RevisionId>,
    term: RevisionId,
) -> Result<(), ProtocolError> {
    serve_bounded(
        stream,
        store,
        previous,
        term,
        ReplayLimits {
            entries: REPLAY_ENTRIES,
            bytes: REPLAY_BYTES,
        },
    )
}

fn serve_bounded(
    mut stream: UnixStream,
    store: Arc<FerroStore>,
    previous: Option<RevisionId>,
    term: RevisionId,
    limits: ReplayLimits,
) -> Result<(), ProtocolError> {
    let result = (|| {
        if previous.as_ref() == Some(&term) {
            return Err(SchedulerLeaseError::TermAlreadyStarted.into());
        }
        let mut connection = Connection {
            lease: SchedulerLease::acquire(store)?,
            previous,
            term,
            phase: Phase::AwaitingStartup,
            replay: BTreeMap::new(),
            replay_bytes: 0,
            limits,
        };
        loop {
            let raw = server::read_frame_bytes(&mut stream, REQUEST_BYTES)
                .map_err(ProtocolError::Input)?;
            let reply = connection.reply(raw)?;
            server::write_frame_bytes(&mut stream, reply).map_err(ProtocolError::ReplyLost)?;
        }
    })();
    let _ = stream.shutdown(Shutdown::Both);
    result
}

#[cfg(test)]
#[path = "scheduler_protocol_process_test.rs"]
mod process_tests;

#[cfg(test)]
mod tests {
    use std::fs;
    use std::thread::{self, JoinHandle};
    use std::time::Duration;

    use fl_core::at::At;
    use fl_core::ferrowire::{DeliveryStatus, WireQueueGuardQuery};
    use fl_core::ids::seq_iri;
    use fl_core::store::MessageStore;
    use serde_json::{Value, json};

    use super::super::super::traits_wire::plan_wire_retention;
    use super::super::super::{FerroStoreServer, Inner};
    use super::super::tests::{fixture, guarded_receipt};
    use super::*;

    fn connected(
        store: &Arc<FerroStore>,
        term: &RevisionId,
        limits: Option<ReplayLimits>,
    ) -> (UnixStream, JoinHandle<Result<(), ProtocolError>>) {
        connected_with_previous(store, None, term, limits)
    }

    fn connected_with_previous(
        store: &Arc<FerroStore>,
        previous: Option<RevisionId>,
        term: &RevisionId,
        limits: Option<ReplayLimits>,
    ) -> (UnixStream, JoinHandle<Result<(), ProtocolError>>) {
        let (client, server) = UnixStream::pair().unwrap();
        let timeout = Some(Duration::from_secs(5));
        for stream in [&client, &server] {
            stream.set_read_timeout(timeout).unwrap();
            stream.set_write_timeout(timeout).unwrap();
        }
        let store = store.clone();
        let term = term.clone();
        let worker = thread::spawn(move || match limits {
            Some(limits) => serve_bounded(server, store, previous, term, limits),
            None => serve(server, store, previous, term),
        });
        (client, worker)
    }

    fn request(id: u64, term: &RevisionId, operation: Value) -> Vec<u8> {
        serde_json::to_vec(&json!({ "id": id, "term": term, "operation": operation })).unwrap()
    }

    fn exchange(client: &mut UnixStream, raw: &[u8]) -> Vec<u8> {
        server::write_frame_bytes(client, raw).unwrap();
        server::read_frame_bytes(client, REQUEST_BYTES).unwrap()
    }

    fn outcome(reply: &[u8], id: u64) -> Outcome {
        let mut reply: Value = serde_json::from_slice(reply).unwrap();
        assert_eq!(reply["id"], id);
        assert_eq!(reply["ok"], true);
        serde_json::from_value(reply["result"].take()).unwrap()
    }

    fn end(
        mut client: UnixStream,
        worker: JoinHandle<Result<(), ProtocolError>>,
        raw: &[u8],
    ) -> ProtocolError {
        server::write_frame_bytes(&mut client, raw).unwrap();
        assert!(server::read_frame_bytes(&mut client, REQUEST_BYTES).is_err());
        worker.join().unwrap().unwrap_err()
    }

    #[test]
    fn scheduler_private_protocol_replays_only_exact_tokens_inside_the_bound_term() {
        let (_dir, _path, store) = fixture();
        let first = guarded_receipt(&store, "recipient", 42);
        let second = guarded_receipt(&store, "recipient", 43);
        let term = RevisionId(seq_iri(41));
        let before_begin = store.last_seq().unwrap();
        let (mut client, worker) = connected(&store, &term, None);
        let begin = request(1, &term, json!({ "op": "begin_with_heads" }));
        let raw_begin = exchange(&mut client, &begin);
        let Outcome::StartupHeads(heads) = outcome(&raw_begin, 1) else {
            panic!("expected startup heads");
        };
        let [head] = heads.as_slice() else {
            panic!("expected one retained head");
        };
        assert_eq!(head.evidence.receipt, first);
        assert_eq!(exchange(&mut client, &begin), raw_begin);
        let observe = request(2, &term, json!({ "op": "observe", "pin": head.pin }));
        let raw_observe = exchange(&mut client, &observe);
        assert_eq!(
            outcome(&raw_observe, 2),
            Outcome::ExactReceipt(head.evidence.clone())
        );
        assert_eq!(exchange(&mut client, &observe), raw_observe);
        assert_eq!(store.last_seq().unwrap(), before_begin + 1);

        store
            .update_wire_receipt_for_recipient_id(
                &first.message_id,
                &first.recipient_id,
                DeliveryStatus::Acked,
                false,
                At::from_unix_millis(12),
            )
            .unwrap()
            .unwrap();
        let before_advance = store.last_seq().unwrap();
        let advance = request(3, &term, json!({ "op": "advance", "pin": head.pin }));
        let raw_advance = exchange(&mut client, &advance);
        let Outcome::Advanced { evidence, .. } = outcome(&raw_advance, 3) else {
            panic!("expected the reserved successor");
        };
        assert_eq!(evidence.receipt, second);
        assert_eq!(exchange(&mut client, &advance), raw_advance);
        let stale_observe = request(4, &term, json!({ "op": "observe", "pin": head.pin }));
        assert_eq!(
            outcome(&exchange(&mut client, &stale_observe), 4),
            Outcome::Missing
        );
        assert_eq!(store.last_seq().unwrap(), before_advance + 1);

        let other = guarded_receipt(&store, "other", 44);
        let other_evidence = store
            .wire_queue_guard_evidence(&WireQueueGuardQuery::Exact {
                recipient_id: other.recipient_id.clone(),
                message_id: other.message_id.clone(),
            })
            .unwrap()
            .remove(0);
        let other_pin = WireQueueReceiptPin::from_evidence("other".into(), &other_evidence);
        let before_pin = store.last_seq().unwrap();
        let pin = request(
            5,
            &term,
            json!({ "op": "pin", "pin": other_pin, "expected": other }),
        );
        assert_eq!(
            outcome(&exchange(&mut client, &pin), 5),
            Outcome::ExactReceipt(other_evidence)
        );
        let forget = request(6, &term, json!({ "op": "forget", "pin": other_pin }));
        assert_eq!(
            outcome(&exchange(&mut client, &forget), 6),
            Outcome::Applied
        );
        let retire = request(7, &term, json!({ "op": "retire" }));
        let raw_retire = exchange(&mut client, &retire);
        assert_eq!(outcome(&raw_retire, 7), Outcome::Applied);
        assert_eq!(exchange(&mut client, &retire), raw_retire);
        assert!(matches!(
            end(client, worker, &begin),
            ProtocolError::WrongPhase
        ));
        let after_retire = store.last_seq().unwrap();
        assert_eq!(after_retire, before_pin + 3);

        let successor = RevisionId(seq_iri(45));
        let new_begin = request(1, &successor, json!({ "op": "begin_with_heads" }));
        let (client, worker) = connected(&store, &successor, None);
        assert!(matches!(
            end(client, worker, &new_begin),
            ProtocolError::Lease(SchedulerLeaseError::TermLost)
        ));
        assert_eq!(store.last_seq().unwrap(), after_retire);
        let (mut client, worker) = connected_with_previous(&store, Some(term), &successor, None);
        assert!(matches!(
            outcome(&exchange(&mut client, &new_begin), 1),
            Outcome::StartupHeads(_)
        ));
        drop(client);
        assert!(matches!(
            worker.join().unwrap(),
            Err(ProtocolError::Input(_))
        ));
        assert_eq!(store.last_seq().unwrap(), after_retire + 1);
    }

    #[test]
    fn scheduler_private_protocol_rejects_changed_bytes_wrong_term_and_malformed_input() {
        let (_dir, _path, store) = fixture();
        guarded_receipt(&store, "recipient", 52);
        let term = RevisionId(seq_iri(51));
        let begin = request(1, &term, json!({ "op": "begin_with_heads" }));
        let before_begin = store.last_seq().unwrap();

        let (client, worker) = connected(&store, &term, None);
        let wrong_term = request(
            1,
            &RevisionId(seq_iri(50)),
            json!({ "op": "begin_with_heads" }),
        );
        assert!(matches!(
            end(client, worker, &wrong_term),
            ProtocolError::WrongTerm
        ));
        let (client, worker) = connected(&store, &term, None);
        let client_predecessor = request(
            1,
            &term,
            json!({ "op": "begin_with_heads", "previous": null }),
        );
        assert!(matches!(
            end(client, worker, &client_predecessor),
            ProtocolError::Malformed(_)
        ));
        let (client, worker) = connected(&store, &term, None);
        let zero_token = request(0, &term, json!({ "op": "begin_with_heads" }));
        assert!(matches!(
            end(client, worker, &zero_token),
            ProtocolError::InvalidToken
        ));
        assert_eq!(store.last_seq().unwrap(), before_begin);

        let (mut client, worker) = connected(&store, &term, None);
        assert!(matches!(
            outcome(&exchange(&mut client, &begin), 1),
            Outcome::StartupHeads(_)
        ));
        let mut changed_bytes = begin;
        changed_bytes.push(b' ');
        assert!(matches!(
            end(client, worker, &changed_bytes),
            ProtocolError::TokenReused
        ));
        assert_eq!(store.last_seq().unwrap(), before_begin + 1);
    }

    #[test]
    fn scheduler_private_protocol_cache_never_skips_epoch_or_file_identity() {
        for lose_term in [false, true] {
            let (_dir, path, store) = fixture();
            guarded_receipt(&store, "recipient", 62);
            let term = RevisionId(seq_iri(61));
            let (mut client, worker) = connected(&store, &term, None);
            let begin = request(1, &term, json!({ "op": "begin_with_heads" }));
            assert!(matches!(
                outcome(&exchange(&mut client, &begin), 1),
                Outcome::StartupHeads(_)
            ));
            if lose_term {
                assert_eq!(
                    store.wire_queue_retention(&Op::Retire { term }).unwrap(),
                    Outcome::Applied
                );
                assert!(matches!(
                    end(client, worker, &begin),
                    ProtocolError::Lease(SchedulerLeaseError::TermLost)
                ));
            } else {
                let moved = path.with_extension("moved");
                fs::rename(&path, &moved).unwrap();
                fs::copy(&moved, &path).unwrap();
                assert!(matches!(
                    end(client, worker, &begin),
                    ProtocolError::Lease(SchedulerLeaseError::BindingLost)
                ));
            }
        }
    }

    #[test]
    fn scheduler_private_protocol_counts_exact_serialized_request_and_reply() {
        let (_dir, _path, store) = fixture();
        guarded_receipt(&store, "recipient", 72);
        let term = RevisionId(seq_iri(71));
        let begin = request(1, &term, json!({ "op": "begin_with_heads" }));
        let expected = store
            .with_read(|txn| {
                Ok(plan_wire_retention(
                    txn,
                    &Op::BeginWithHeads {
                        previous: None,
                        term: term.clone(),
                    },
                )?
                .result)
            })
            .unwrap();
        let expected_reply = serde_json::to_vec(&server::unix_success_reply(1, expected)).unwrap();
        let exact_bytes = begin.len() + expected_reply.len();
        let before_begin = store.last_seq().unwrap();

        let (client, worker) = connected(
            &store,
            &term,
            Some(ReplayLimits {
                entries: 2,
                bytes: exact_bytes - 1,
            }),
        );
        assert!(matches!(
            end(client, worker, &begin),
            ProtocolError::Lease(SchedulerLeaseError::ReplyBudget(_))
        ));
        assert_eq!(store.last_seq().unwrap(), before_begin);
        let (mut client, worker) = connected(
            &store,
            &term,
            Some(ReplayLimits {
                entries: 2,
                bytes: exact_bytes,
            }),
        );
        assert_eq!(exchange(&mut client, &begin), expected_reply);
        assert_eq!(exchange(&mut client, &begin), expected_reply);
        let retire = request(2, &term, json!({ "op": "retire" }));
        assert!(matches!(
            end(client, worker, &retire),
            ProtocolError::CacheLimit
        ));
        assert_eq!(store.last_seq().unwrap(), before_begin + 1);

        let (_dir, _path, store) = fixture();
        guarded_receipt(&store, "recipient", 72);
        let before_begin = store.last_seq().unwrap();
        let (mut client, worker) = connected(
            &store,
            &term,
            Some(ReplayLimits {
                entries: 1,
                bytes: REPLAY_BYTES,
            }),
        );
        assert_eq!(exchange(&mut client, &begin), expected_reply);
        assert_eq!(exchange(&mut client, &begin), expected_reply);
        assert!(matches!(
            end(client, worker, &retire),
            ProtocolError::CacheLimit
        ));
        assert_eq!(store.last_seq().unwrap(), before_begin + 1);
    }

    #[test]
    fn scheduler_private_protocol_lost_reply_does_not_allow_a_fresh_connection_to_replay() {
        let (_dir, _path, store) = fixture();
        guarded_receipt(&store, "recipient", 82);
        let term = RevisionId(seq_iri(81));
        let begin = request(1, &term, json!({ "op": "begin_with_heads" }));
        let before_begin = store.last_seq().unwrap();

        let (mut client, worker) = connected(&store, &term, None);
        client.shutdown(Shutdown::Read).unwrap();
        server::write_frame_bytes(&mut client, &begin).unwrap();
        assert!(matches!(
            worker.join().unwrap(),
            Err(ProtocolError::ReplyLost(_))
        ));
        assert_eq!(store.last_seq().unwrap(), before_begin + 1);
        let (client, worker) = connected(&store, &term, None);
        assert!(matches!(
            end(client, worker, &begin),
            ProtocolError::Lease(SchedulerLeaseError::TermAlreadyStarted)
        ));
        assert_eq!(store.last_seq().unwrap(), before_begin + 1);
    }

    fn send_args() -> SendWireArgs {
        use fl_core::ferrowire::{MessageKind, MessageUrgency, WireAddress};
        use fl_core::ids::MessageId;

        SendWireArgs {
            id: Some(MessageId(seq_iri(104))),
            sender_id: None,
            sender_name: "sender".into(),
            sender_host: None,
            to: WireAddress::AgentName("recipient".into()),
            kind: MessageKind::Mail,
            urgency: MessageUrgency::Normal,
            durable: false,
            subject: "private enrollment".into(),
            body: "fixture only".into(),
            reply_to: None,
            thread_id: None,
            deadline_at: None,
            at: At::from_unix_millis(10),
        }
    }

    fn set_runtime(store: &FerroStore, persona: &str, hosted: bool) -> fl_core::state::StateEntry {
        set_runtime_with(store, persona, hosted, |_| {})
    }

    fn set_runtime_with(
        store: &FerroStore,
        persona: &str,
        hosted: bool,
        edit: impl FnOnce(&mut serde_json::Value),
    ) -> fl_core::state::StateEntry {
        use fl_core::ferrowire::hosted_codex_runtime_slug;
        use fl_core::state::{
            MergeMode, RuntimeEntry, SensitivityPatch, StatePayload, StateScope, UpsertStateArgs,
        };
        use fl_core::store::StateStore;

        let mut value = json!({
            "hosted": hosted,
            "status": "running",
            "role": "assistant",
            "persona": persona,
            "vendor": "codex",
            "session_id": format!("codex:{persona}"),
        });
        edit(&mut value);
        store
            .upsert_state(UpsertStateArgs {
                scope: StateScope::Workspace,
                slug: hosted_codex_runtime_slug(persona),
                sensitivity: SensitivityPatch::Inherit,
                payload: StatePayload::Runtime(RuntimeEntry {
                    value,
                    merge_mode: MergeMode::LastWriter,
                }),
                at: At::from_unix_millis(9),
                by: "fixture".into(),
            })
            .unwrap()
    }

    #[test]
    fn scheduler_enrolled_send_preserves_ordinary_proof_and_replays_no_write() {
        use fl_core::wire_queue_retention::WireQueueRetentionOp;

        let (_dir, _path, ordinary) = fixture();
        guarded_receipt(&ordinary, "seed", 102);
        let term = RevisionId(seq_iri(101));
        let args = send_args();
        let queued_at = At::from_unix_millis(11);
        ordinary
            .wire_queue_retention(&WireQueueRetentionOp::BeginWithHeads {
                previous: None,
                term: term.clone(),
            })
            .unwrap();
        let expected = ordinary
            .send_wire_enrolled(args.clone(), &term, queued_at.clone())
            .unwrap();

        let (_dir, path, store) = fixture();
        guarded_receipt(&store, "seed", 102);
        let revision = set_runtime(&store, "recipient", true).head_revision;
        let (mut client, worker) = connected(&store, &term, None);
        let begin = request(1, &term, json!({ "op": "begin_with_heads" }));
        assert!(matches!(
            outcome(&exchange(&mut client, &begin), 1),
            Outcome::StartupHeads(_)
        ));
        let before = store.last_seq().unwrap();
        let send = request(
            2,
            &term,
            json!({
                "op": "enrolled_send",
                "args": args,
                "queued_at": queued_at,
                "runtime_revision": revision,
            }),
        );
        let raw_reply = exchange(&mut client, &send);
        let reply: Value = serde_json::from_slice(&raw_reply).unwrap();
        assert_eq!(
            reply,
            json!({
                "id": 2,
                "ok": true,
                "result": {
                    "message": expected.message,
                    "message_seq": expected.message_seq,
                    "receipts": expected.receipts,
                },
            })
        );
        assert_eq!(exchange(&mut client, &send), raw_reply);
        assert_eq!(store.last_seq().unwrap(), before + 1);
        drop(client);
        assert!(matches!(
            worker.join().unwrap(),
            Err(ProtocolError::Input(_))
        ));
        let admissions = store.list_wire_delivery_admissions().unwrap();
        assert_eq!(
            admissions,
            ordinary.list_wire_delivery_admissions().unwrap()
        );
        assert!(admissions.iter().any(|entry| {
            entry.message_id == expected.message.id
                && entry
                    .hosted
                    .as_ref()
                    .is_some_and(|hosted| !hosted.allow_external)
        }));
        drop(store);
        drop(ordinary);
        let reopened = FerroStore::open(path).unwrap();
        assert_eq!(
            reopened.get_wire_message(&expected.message.id).unwrap(),
            Some(expected.message)
        );
        assert_eq!(reopened.last_seq().unwrap(), before + 1);
    }

    #[test]
    fn scheduler_enrolled_send_refuses_nonhosted_ambiguous_and_over_budget_writes() {
        use fl_core::ferrowire::WireAddress;

        let term = RevisionId(seq_iri(101));
        for mode in [
            "missing",
            "nonhosted",
            "stale",
            "group",
            "no-id",
            "unknown-agent-id",
            "duplicate",
            "budget",
        ] {
            let (_dir, _path, store) = fixture();
            let existing =
                guarded_receipt(&store, "seed", if mode == "duplicate" { 104 } else { 102 });
            let mut revision = match mode {
                "missing" => RevisionId(seq_iri(109)),
                "nonhosted" => set_runtime(&store, "recipient", false).head_revision,
                _ => set_runtime(&store, "recipient", true).head_revision,
            };
            let lease = SchedulerLease::acquire(store.clone()).unwrap();
            lease
                .mutate_retention(&Op::BeginWithHeads {
                    previous: None,
                    term: term.clone(),
                })
                .unwrap();
            let before = store.last_seq().unwrap();
            let mut args = send_args();
            let message_id = args.id.clone().unwrap();
            match mode {
                "stale" => revision = RevisionId(seq_iri(109)),
                "group" => args.to = WireAddress::All,
                "no-id" => args.id = None,
                "unknown-agent-id" => {
                    args.to = WireAddress::AgentId(fl_core::ids::AgentId(seq_iri(110)))
                }
                _ => {}
            }
            let budget = if mode == "budget" { 1 } else { REQUEST_BYTES };
            let error = lease
                .enrolled_send_for_protocol(
                    &args,
                    &At::from_unix_millis(11),
                    &term,
                    &revision,
                    2,
                    budget,
                )
                .unwrap_err();
            if mode == "budget" {
                assert!(
                    matches!(error, SchedulerLeaseError::ReplyBudget(_)),
                    "{error:?}"
                );
            } else {
                assert!(
                    matches!(error, SchedulerLeaseError::Store(_)),
                    "{mode}: {error:?}"
                );
            }
            assert_eq!(store.last_seq().unwrap(), before, "{mode}");
            let stored = store.get_wire_message(&message_id).unwrap();
            if mode == "duplicate" {
                let stored = stored.unwrap();
                assert_eq!(stored.id, existing.message_id);
                assert_eq!(stored.to, WireAddress::AgentName("seed".into()));
            } else {
                assert_eq!(stored, None);
            }
            assert!(store.list_wire_delivery_admissions().unwrap().is_empty());
        }
    }

    #[test]
    fn scheduler_enrolled_send_rejects_other_vendor_without_changing_ordinary_enrollment() {
        let (_dir, _path, store) = fixture();
        guarded_receipt(&store, "seed", 102);
        let revision = set_runtime_with(&store, "recipient", true, |value| {
            value["vendor"] = json!(fl_core::telemetry::AdapterKind::Claude.vendor_id());
        })
        .head_revision;
        let term = RevisionId(seq_iri(101));
        let lease = SchedulerLease::acquire(store.clone()).unwrap();
        lease
            .mutate_retention(&Op::BeginWithHeads {
                previous: None,
                term: term.clone(),
            })
            .unwrap();
        let before = store.last_seq().unwrap();
        let args = send_args();
        let queued_at = At::from_unix_millis(11);
        let error = lease
            .enrolled_send_for_protocol(&args, &queued_at, &term, &revision, 2, REQUEST_BYTES)
            .unwrap_err();
        assert!(
            matches!(&error, SchedulerLeaseError::Store(error)
                if error.to_string().contains("requires an exact hosted runtime")),
            "{error:?}"
        );
        assert_eq!(store.last_seq().unwrap(), before);
        assert!(store.list_wire_delivery_admissions().unwrap().is_empty());
        assert_eq!(
            store.get_wire_message(args.id.as_ref().unwrap()).unwrap(),
            None
        );

        let enrolled = store.send_wire_enrolled(args, &term, queued_at).unwrap();
        assert_eq!(store.last_seq().unwrap(), before + 1);
        assert_eq!(
            store.get_wire_message(&enrolled.message.id).unwrap(),
            Some(enrolled.message)
        );
    }

    #[test]
    fn scheduler_enrolled_send_refuses_only_the_exact_runtime_conflict() {
        use fl_core::ferrowire::hosted_codex_runtime_slug;
        use fl_core::state::{MergeMode, StateConcern, StatePayload, StateScope};
        use fl_core::store::StateStore;

        for conflict_persona in ["recipient", "other"] {
            let (_dir, _path, store) = fixture();
            guarded_receipt(&store, "seed", 102);
            let original = set_runtime(&store, "recipient", true);
            let recipient_conflict = conflict_persona == "recipient";
            let base = if recipient_conflict {
                original.clone()
            } else {
                set_runtime(&store, conflict_persona, true)
            };
            let local = set_runtime(&store, conflict_persona, true);
            let expected = if recipient_conflict {
                &local
            } else {
                &original
            };
            let mut remote = store
                .state_revisions(&base.id)
                .unwrap()
                .into_iter()
                .find(|row| row.revision_id == base.head_revision)
                .unwrap();
            remote.parent_revisions = vec![remote.revision_id];
            remote.revision_id = RevisionId(seq_iri(107));
            let StatePayload::Runtime(runtime) = &mut remote.payload else {
                panic!("expected a runtime revision");
            };
            runtime.merge_mode = MergeMode::Conflict;
            runtime.value["status"] = json!("stopped");
            store
                .import_state_revisions(&[remote], At::from_unix_millis(10))
                .unwrap();
            let conflicts = store.list_conflicts().unwrap();
            assert_eq!(conflicts.len(), 1);
            assert_eq!(conflicts[0].entry_id, local.id);
            assert_eq!(conflicts[0].local_head, local.head_revision);
            assert_eq!(
                store
                    .get_state_by_key(
                        &StateScope::Workspace,
                        StateConcern::Runtime,
                        &hosted_codex_runtime_slug("recipient"),
                    )
                    .unwrap()
                    .as_ref(),
                Some(expected)
            );

            let term = RevisionId(seq_iri(101));
            let lease = SchedulerLease::acquire(store.clone()).unwrap();
            lease
                .mutate_retention(&Op::BeginWithHeads {
                    previous: None,
                    term: term.clone(),
                })
                .unwrap();
            let before = store.last_seq().unwrap();
            let args = send_args();
            let result = lease.enrolled_send_for_protocol(
                &args,
                &At::from_unix_millis(11),
                &term,
                &expected.head_revision,
                2,
                REQUEST_BYTES,
            );
            if recipient_conflict {
                let error = result.unwrap_err();
                assert!(
                    matches!(&error, SchedulerLeaseError::Store(error)
                        if error.to_string().contains("runtime has an unresolved State conflict")),
                    "{error:?}"
                );
                assert_eq!(store.last_seq().unwrap(), before);
                assert!(store.list_wire_delivery_admissions().unwrap().is_empty());
                assert_eq!(
                    store.get_wire_message(args.id.as_ref().unwrap()).unwrap(),
                    None
                );
            } else {
                result.unwrap();
                assert_eq!(store.last_seq().unwrap(), before + 1);
                let admissions = store.list_wire_delivery_admissions().unwrap();
                assert_eq!(admissions.len(), 1);
                assert_eq!(&admissions[0].message_id, args.id.as_ref().unwrap());
            }
        }
    }

    #[test]
    fn scheduler_enrolled_send_lost_reply_preserves_commit_without_replay() {
        let (_dir, path, store) = fixture();
        guarded_receipt(&store, "seed", 102);
        let revision = set_runtime(&store, "recipient", true).head_revision;
        let term = RevisionId(seq_iri(101));
        let (mut client, worker) = connected(&store, &term, None);
        let begin = request(1, &term, json!({ "op": "begin_with_heads" }));
        assert!(matches!(
            outcome(&exchange(&mut client, &begin), 1),
            Outcome::StartupHeads(_)
        ));
        let before = store.last_seq().unwrap();
        let args = send_args();
        let message_id = args.id.clone().unwrap();
        let send = request(
            2,
            &term,
            json!({
                "op": "enrolled_send",
                "args": args,
                "queued_at": At::from_unix_millis(11),
                "runtime_revision": revision,
            }),
        );
        client.shutdown(Shutdown::Read).unwrap();
        server::write_frame_bytes(&mut client, &send).unwrap();
        assert!(matches!(
            worker.join().unwrap(),
            Err(ProtocolError::ReplyLost(_))
        ));
        drop(client);
        drop(store);
        let reopened = Arc::new(FerroStore::open(path).unwrap());
        assert_eq!(reopened.last_seq().unwrap(), before + 1);
        assert!(reopened.get_wire_message(&message_id).unwrap().is_some());
        let admissions = reopened.list_wire_delivery_admissions().unwrap();
        assert_eq!(admissions.len(), 1);
        assert_eq!(admissions[0].message_id, message_id);
        assert!(
            admissions[0]
                .hosted
                .as_ref()
                .is_some_and(|hosted| !hosted.allow_external)
        );
        let (client, worker) = connected(&reopened, &term, None);
        assert!(matches!(
            end(client, worker, &begin),
            ProtocolError::Lease(SchedulerLeaseError::TermAlreadyStarted)
        ));
        assert_eq!(reopened.last_seq().unwrap(), before + 1);
    }

    #[test]
    fn scheduler_enrolled_send_checks_exact_staged_keys_values_and_count() {
        use super::super::super::layout::Op as StoreOp;
        use super::super::super::traits_wire::SchedulerEnrolledSend;
        use super::super::super::{Txn, doc};

        let (_dir, _path, store) = fixture();
        guarded_receipt(&store, "seed", 102);
        let term = RevisionId(seq_iri(101));
        let revision = set_runtime(&store, "recipient", true).head_revision;
        let lease = SchedulerLease::acquire(store.clone()).unwrap();
        lease
            .mutate_retention(&Op::BeginWithHeads {
                previous: None,
                term: term.clone(),
            })
            .unwrap();
        let before = store.last_seq().unwrap();
        let mut txn = Txn::new(store.read_state().unwrap());
        let send = SchedulerEnrolledSend::prepare(
            &mut txn,
            &store.label,
            &send_args(),
            &At::from_unix_millis(11),
            &term,
            &revision,
        )
        .unwrap();
        let mut staged = txn.finish_disk().unwrap().unwrap();
        send.validate_staged(&staged).unwrap();
        staged.ops.push(StoreOp::Delete {
            collection: doc::WIRE_MESSAGES.into(),
            id: send.enrollment.message.id.as_str().into(),
        });
        assert!(send.validate_staged(&staged).is_err());
        staged.ops.pop();

        staged.ops.push(StoreOp::Put {
            collection: doc::WIRE_AWAITING_DAEMON.into(),
            id: send.enrollment.message.id.as_str().into(),
            doc: json!(At::from_unix_millis(11)),
        });
        assert!(send.validate_staged(&staged).is_err(), "unexpected Put");
        staged.ops.pop();

        let required = staged.ops.pop().unwrap();
        assert!(send.validate_staged(&staged).is_err(), "missing Put");
        staged.ops.push(required.clone());
        send.validate_staged(&staged).unwrap();

        staged.ops.push(required);
        assert!(send.validate_staged(&staged).is_err(), "duplicate Put");
        staged.ops.pop();

        let StoreOp::Put { doc, .. } = &mut staged.ops[0] else {
            panic!("expected a typed Put");
        };
        *doc = json!(true);
        assert!(send.validate_staged(&staged).is_err());
        assert_eq!(store.last_seq().unwrap(), before);
    }

    struct ClaimFixture {
        _dir: tempfile::TempDir,
        path: std::path::PathBuf,
        store: Arc<FerroStore>,
        client: UnixStream,
        worker: JoinHandle<Result<(), ProtocolError>>,
        term: RevisionId,
        pin: WireQueueReceiptPin,
        acknowledged: fl_core::ferrowire::WireQueueGuardEvidence,
        revision: RevisionId,
        tail: CachedEnrollment,
    }

    impl ClaimFixture {
        fn new() -> Self {
            let (dir, path, store) = fixture();
            let head = guarded_receipt(&store, "recipient", 102);
            let revision = set_runtime(&store, "recipient", true).head_revision;
            let term = RevisionId(seq_iri(101));
            let (mut client, worker) = connected(&store, &term, None);
            let begin = request(1, &term, json!({ "op": "begin_with_heads" }));
            let Outcome::StartupHeads(mut heads) = outcome(&exchange(&mut client, &begin), 1)
            else {
                panic!("expected retained head");
            };
            assert_eq!(heads.len(), 1);
            let pin = heads.remove(0).pin;

            let send = request(
                2,
                &term,
                json!({
                    "op": "enrolled_send",
                    "args": send_args(),
                    "queued_at": At::from_unix_millis(11),
                    "runtime_revision": revision,
                }),
            );
            let reply: CachedReply<CachedEnrollment> =
                serde_json::from_slice(&exchange(&mut client, &send)).unwrap();
            assert!(reply.ok);
            assert_eq!(reply.id, 2);
            let tail = reply.result;
            assert_eq!(tail.receipts.len(), 1);
            let advance = request(3, &term, json!({ "op": "advance", "pin": pin }));
            assert_eq!(
                outcome(&exchange(&mut client, &advance), 3),
                Outcome::Missing
            );
            let ack = store
                .update_wire_receipt_for_recipient_id(
                    &head.message_id,
                    &head.recipient_id,
                    DeliveryStatus::Acked,
                    false,
                    At::from_unix_millis(12),
                )
                .unwrap()
                .unwrap();
            let advance = request(4, &term, json!({ "op": "advance", "pin": pin }));
            let Outcome::AckHeld(acknowledged) = outcome(&exchange(&mut client, &advance), 4)
            else {
                panic!("expected retained ACK");
            };
            assert_eq!(acknowledged.receipt, ack);
            let observe = request(5, &term, json!({ "op": "observe", "pin": pin }));
            assert!(matches!(
                outcome(&exchange(&mut client, &observe), 5),
                Outcome::ExactReceipt(evidence) if evidence.receipt == ack
            ));
            Self {
                _dir: dir,
                path,
                store,
                client,
                worker,
                term,
                pin,
                acknowledged,
                revision,
                tail,
            }
        }

        fn claim(&self, id: u64) -> Vec<u8> {
            claim_request(id, &self.term, 2, 4)
        }

        fn enroll(&mut self, token: u64, message: u64) -> CachedEnrollment {
            let args = SendWireArgs {
                id: Some(fl_core::ids::MessageId(seq_iri(message))),
                ..send_args()
            };
            let raw = request(
                token,
                &self.term,
                json!({
                    "op": "enrolled_send",
                    "args": args,
                    "queued_at": At::from_unix_millis(11),
                    "runtime_revision": self.revision,
                }),
            );
            let reply: CachedReply<CachedEnrollment> =
                serde_json::from_slice(&exchange(&mut self.client, &raw)).unwrap();
            assert!(reply.ok);
            assert_eq!(reply.id, token);
            reply.result
        }

        fn plan(&self) -> SchedulerClaimAfterAck {
            SchedulerClaimAfterAck::new(
                WireSendEnrollment {
                    message: self.tail.message.clone(),
                    message_seq: self.tail.message_seq,
                    receipts: self.tail.receipts.clone(),
                },
                At::from_unix_millis(11),
                self.revision.clone(),
                self.term.clone(),
                self.pin.clone(),
                self.acknowledged.clone(),
                Vec::new(),
            )
            .unwrap()
        }
    }

    fn claim_request(id: u64, term: &RevisionId, send_token: u64, ack_token: u64) -> Vec<u8> {
        request(
            id,
            term,
            json!({ "op": "claim_after_ack", "send_token": send_token, "ack_token": ack_token }),
        )
    }

    fn claim_outcome(reply: &[u8], id: u64) -> fl_core::wire_queue_retention::WireQueueTailClaim {
        let reply: CachedReply<fl_core::wire_queue_retention::WireQueueTailClaimReply> =
            serde_json::from_slice(reply).unwrap();
        assert!(reply.ok);
        assert_eq!(reply.id, id);
        reply.result.into()
    }

    #[test]
    fn scheduler_claim_after_ack_issues_once_and_preserves_original_records() {
        use fl_core::wire_queue_retention::WireQueueTailClaim as Claim;

        let mut fixture = ClaimFixture::new();
        let before = fixture.store.last_seq().unwrap();
        let messages = fixture.store.wire_messages_after(0).unwrap();
        let journal = fixture.store.wire_receipts_after(0).unwrap();
        let claim = fixture.claim(6);
        assert_eq!(
            claim_outcome(&exchange(&mut fixture.client, &claim), 6),
            Claim::Claimed
        );
        assert_eq!(fixture.store.last_seq().unwrap(), before + 1);
        let new_token = fixture.claim(7);
        let held = exchange(&mut fixture.client, &new_token);
        assert_eq!(claim_outcome(&held, 7), Claim::Held);
        assert_eq!(exchange(&mut fixture.client, &new_token), held);
        assert!(matches!(
            end(fixture.client, fixture.worker, &claim),
            ProtocolError::ClaimReplay
        ));
        assert!(
            fixture
                .store
                .list_wire_delivery_admissions()
                .unwrap()
                .is_empty()
        );
        assert_eq!(fixture.store.wire_messages_after(0).unwrap(), messages);
        assert_eq!(fixture.store.wire_receipts_after(0).unwrap(), journal);
        assert_eq!(fixture.store.last_seq().unwrap(), before + 1);
        drop(fixture.store);
        let reopened = FerroStore::open(&fixture.path).unwrap();
        assert_eq!(
            reopened
                .get_doc(
                    super::super::super::doc::WIRE_CLAIMED_HOSTED,
                    fixture.tail.message.id.as_str()
                )
                .unwrap(),
            Some(Value::Null)
        );
        assert_eq!(reopened.wire_messages_after(0).unwrap(), messages);
        assert_eq!(reopened.wire_receipts_after(0).unwrap(), journal);
    }

    #[test]
    fn scheduler_claim_after_ack_waits_for_exact_older_enrollment_delivery() {
        use fl_core::wire_queue_retention::WireQueueTailClaim as Claim;

        let mut fixture = ClaimFixture::new();
        // Request IDs need not be monotonic. Only the assigned message sequence orders the lane.
        let younger = fixture.enroll(17, 105);
        assert!(younger.message_seq > fixture.tail.message_seq);
        let younger_claim = |id| claim_request(id, &fixture.term, 17, 4);
        let before = fixture.store.last_seq().unwrap();
        assert_eq!(
            claim_outcome(&exchange(&mut fixture.client, &younger_claim(6)), 6),
            Claim::Held
        );
        assert_eq!(fixture.store.last_seq().unwrap(), before);

        let older_claim = fixture.claim(7);
        assert_eq!(
            claim_outcome(&exchange(&mut fixture.client, &older_claim), 7),
            Claim::Claimed
        );
        assert_eq!(
            fixture
                .store
                .list_wire_receipts(&fixture.tail.message.id)
                .unwrap(),
            fixture.tail.receipts
        );
        assert_eq!(
            claim_outcome(&exchange(&mut fixture.client, &younger_claim(8)), 8),
            Claim::Held
        );
        assert_eq!(fixture.store.last_seq().unwrap(), before + 1);

        let recipient = &fixture.tail.receipts[0].recipient_id;
        let terminal = fixture
            .store
            .update_wire_receipt_for_recipient_id(
                &fixture.tail.message.id,
                recipient,
                DeliveryStatus::Delivered,
                true,
                At::from_unix_millis(12),
            )
            .unwrap()
            .unwrap();
        assert_eq!(terminal.status, DeliveryStatus::Delivered);
        assert_eq!(
            claim_outcome(&exchange(&mut fixture.client, &younger_claim(9)), 9),
            Claim::Claimed
        );
    }

    #[test]
    fn scheduler_claim_after_ack_rechecks_older_enrollment_identity() {
        use super::super::super::doc;
        use fl_core::wire_queue_retention::WireQueueTailClaim as Claim;

        for remove in [false, true] {
            let mut fixture = ClaimFixture::new();
            let younger = fixture.enroll(6, 105);
            let older = &fixture.tail.receipts[0];
            let key = doc::pair(older.recipient_id.as_str(), older.message_id.as_str());
            fixture
                .store
                .with_write(|txn| {
                    if remove {
                        txn.delete(doc::WIRE_INBOX, &key);
                        return Ok(());
                    }
                    let mut wrong = older.clone();
                    wrong.status = DeliveryStatus::Delivered;
                    wrong.recipient_name = "someone-else".into();
                    doc::put_json(txn, doc::WIRE_INBOX, &key, &wrong)
                })
                .unwrap();
            let before = fixture.store.last_seq().unwrap();
            let raw = claim_request(7, &fixture.term, 6, 4);
            assert_eq!(
                claim_outcome(&exchange(&mut fixture.client, &raw), 7),
                Claim::Held
            );
            assert_eq!(fixture.store.last_seq().unwrap(), before);
            assert!(
                fixture
                    .store
                    .list_wire_delivery_admissions()
                    .unwrap()
                    .iter()
                    .any(|proof| proof.message_id == younger.message.id)
            );
        }
    }

    #[test]
    fn scheduler_claim_after_ack_refuses_wrong_and_missing_cache_evidence() {
        for (send, ack) in [
            (0, 4),
            (77, 4),
            (1, 4),
            (4, 4),
            (2, 0),
            (2, 3),
            (2, 5),
            (2, 2),
            (2, 78),
        ] {
            let fixture = ClaimFixture::new();
            let before = fixture.store.last_seq().unwrap();
            let raw = claim_request(6, &fixture.term, send, ack);
            assert!(matches!(
                end(fixture.client, fixture.worker, &raw),
                ProtocolError::InvalidClaimEvidence
            ));
            assert_eq!(fixture.store.last_seq().unwrap(), before);
            assert_eq!(
                fixture.store.list_wire_delivery_admissions().unwrap().len(),
                1
            );
        }
        let fixture = ClaimFixture::new();
        drop(fixture.client);
        assert!(matches!(
            fixture.worker.join().unwrap(),
            Err(ProtocolError::Input(_))
        ));
        let new_term = RevisionId(seq_iri(110));
        let (mut client, worker) =
            connected_with_previous(&fixture.store, Some(fixture.term), &new_term, None);
        let begin = request(1, &new_term, json!({ "op": "begin_with_heads" }));
        assert!(matches!(
            outcome(&exchange(&mut client, &begin), 1),
            Outcome::StartupHeads(_)
        ));
        let before = fixture.store.last_seq().unwrap();
        let raw = claim_request(6, &new_term, 2, 4);
        assert!(matches!(
            end(client, worker, &raw),
            ProtocolError::InvalidClaimEvidence
        ));
        assert_eq!(fixture.store.last_seq().unwrap(), before);
        assert_eq!(
            fixture.store.list_wire_delivery_admissions().unwrap().len(),
            1
        );
    }

    #[test]
    fn scheduler_claim_after_ack_refuses_wrong_and_retired_terms() {
        let fixture = ClaimFixture::new();
        let before = fixture.store.last_seq().unwrap();
        let raw = claim_request(6, &RevisionId(seq_iri(110)), 2, 4);
        assert!(matches!(
            end(fixture.client, fixture.worker, &raw),
            ProtocolError::WrongTerm
        ));
        assert_eq!(fixture.store.last_seq().unwrap(), before);

        let mut fixture = ClaimFixture::new();
        let retire = request(6, &fixture.term, json!({ "op": "retire" }));
        assert_eq!(
            outcome(&exchange(&mut fixture.client, &retire), 6),
            Outcome::Applied
        );
        let before = fixture.store.last_seq().unwrap();
        let claim = fixture.claim(7);
        assert!(matches!(
            end(fixture.client, fixture.worker, &claim),
            ProtocolError::WrongPhase
        ));
        assert_eq!(fixture.store.last_seq().unwrap(), before);
        assert_eq!(
            fixture.store.list_wire_delivery_admissions().unwrap().len(),
            1
        );
    }

    #[test]
    fn scheduler_claim_after_ack_checks_current_ack_receipt_fifo_incarnation_and_runtime() {
        use super::super::super::doc;
        use fl_core::wire_queue_retention::WireQueueTailClaim as Claim;

        for mode in ["ack", "receipt", "fifo", "envelope", "sequence", "runtime"] {
            let mut fixture = ClaimFixture::new();
            let store = &fixture.store;
            let tail = &fixture.tail;
            match mode {
                "ack" => {
                    let changed = store
                        .update_wire_receipt_for_recipient_id(
                            &fixture.pin.message_id,
                            &fixture.pin.recipient_id,
                            DeliveryStatus::Acked,
                            false,
                            At::from_unix_millis(13),
                        )
                        .unwrap()
                        .unwrap();
                    assert_eq!(changed.status, DeliveryStatus::Acked);
                    assert_eq!(changed.updated_at, At::from_unix_millis(13));
                }
                "receipt" => {
                    let changed = store
                        .update_wire_receipt_for_recipient_id(
                            &tail.message.id,
                            &tail.receipts[0].recipient_id,
                            DeliveryStatus::Pending,
                            false,
                            At::from_unix_millis(13),
                        )
                        .unwrap()
                        .unwrap();
                    assert!(changed.is_unattempted());
                    assert_ne!(changed, tail.receipts[0]);
                }
                "fifo" => {
                    guarded_receipt(store, "recipient", 105);
                }
                "envelope" => {
                    let mut replacement = tail.message.clone();
                    replacement.body = "replacement".into();
                    store
                        .put_doc_unchecked(
                            doc::WIRE_MESSAGES,
                            replacement.id.as_str(),
                            &json!(replacement),
                            false,
                        )
                        .unwrap();
                }
                "sequence" => {
                    let sequence = tail.message_seq + 1;
                    store
                        .with_write(|txn| {
                            txn.delete(doc::WIRE_MSG_LOG, doc::key_u64(tail.message_seq));
                            doc::put_json(
                                txn,
                                doc::WIRE_MSG_LOG,
                                &doc::key_u64(sequence),
                                &tail.message.id,
                            )?;
                            doc::put_json(
                                txn,
                                doc::WIRE_MSG_SEQ,
                                tail.message.id.as_str(),
                                &sequence,
                            )?;
                            doc::put_json(txn, doc::META, doc::NEXT_WIRE_MSG_SEQ, &sequence)
                        })
                        .unwrap();
                    assert!(
                        store
                            .wire_messages_after(0)
                            .unwrap()
                            .contains(&(sequence, tail.message.clone()))
                    );
                }
                "runtime" => {
                    set_runtime(store, "recipient", true);
                }
                _ => unreachable!(),
            }
            let admission = store.list_wire_delivery_admissions().unwrap();
            let before = store.last_seq().unwrap();
            let journal = store.wire_receipts_after(0).unwrap();
            let messages = store.wire_messages_after(0).unwrap();
            let raw = fixture.claim(6);
            let expected = if mode == "runtime" {
                Claim::RuntimeChanged
            } else {
                Claim::Held
            };
            assert_eq!(
                claim_outcome(&exchange(&mut fixture.client, &raw), 6),
                expected,
                "{mode}"
            );
            assert_eq!(store.last_seq().unwrap(), before, "{mode}");
            assert_eq!(
                store.list_wire_delivery_admissions().unwrap(),
                admission,
                "{mode}"
            );
            assert_eq!(store.wire_receipts_after(0).unwrap(), journal, "{mode}");
            assert_eq!(store.wire_messages_after(0).unwrap(), messages, "{mode}");
            drop(fixture.client);
            assert!(matches!(
                fixture.worker.join().unwrap(),
                Err(ProtocolError::Input(_))
            ));
        }
    }

    #[test]
    fn scheduler_claim_after_ack_checks_exact_publication_shape_and_reply_budget() {
        use super::super::super::{Txn, doc, layout::Op as StoreOp};
        use fl_core::wire_queue_retention::WireQueueTailClaim as Claim;

        let fixture = ClaimFixture::new();
        let claim = fixture.plan();
        let mut txn = Txn::new(fixture.store.read_state().unwrap());
        assert_eq!(
            claim.stage(&mut txn, &fixture.store.label).unwrap(),
            Claim::Claimed
        );
        let mut staged = txn.finish_disk().unwrap().unwrap();
        claim.validate_staged(&staged).unwrap();
        let delete = staged.ops.pop().unwrap();
        assert!(claim.validate_staged(&staged).is_err());
        staged.ops.push(delete);
        staged.ops.push(StoreOp::Delete {
            collection: doc::WIRE_AWAITING_DAEMON.into(),
            id: fixture.tail.message.id.as_str().into(),
        });
        assert!(claim.validate_staged(&staged).is_err());
        drop(staged);

        drop(fixture.client);
        assert!(matches!(
            fixture.worker.join().unwrap(),
            Err(ProtocolError::Input(_))
        ));
        let lease = SchedulerLease::acquire(fixture.store.clone()).unwrap();
        let before = fixture.store.last_seq().unwrap();
        let expected = br#"{"id":6,"ok":true,"result":"claimed"}"#.to_vec();
        assert!(matches!(
            lease.claim_after_ack_for_protocol(&claim, 6, expected.len() - 1),
            Err(SchedulerLeaseError::ReplyBudget(_))
        ));
        assert_eq!(fixture.store.last_seq().unwrap(), before);
        assert_eq!(
            fixture.store.list_wire_delivery_admissions().unwrap().len(),
            1
        );
        assert_eq!(
            lease
                .claim_after_ack_for_protocol(&claim, 6, expected.len())
                .unwrap(),
            (expected, true)
        );
        assert_eq!(fixture.store.last_seq().unwrap(), before + 1);
    }

    #[test]
    fn scheduler_claim_after_ack_lost_reply_never_reissues_the_permit() {
        use super::super::super::doc;

        let mut fixture = ClaimFixture::new();
        let before = fixture.store.last_seq().unwrap();
        let raw = fixture.claim(6);
        fixture.client.shutdown(Shutdown::Read).unwrap();
        server::write_frame_bytes(&mut fixture.client, &raw).unwrap();
        assert!(matches!(
            fixture.worker.join().unwrap(),
            Err(ProtocolError::ReplyLost(_))
        ));
        assert_eq!(fixture.store.last_seq().unwrap(), before + 1);
        drop(fixture.client);
        drop(fixture.store);
        let reopened = Arc::new(FerroStore::open(&fixture.path).unwrap());
        assert_eq!(
            reopened
                .get_doc(doc::WIRE_CLAIMED_HOSTED, fixture.tail.message.id.as_str())
                .unwrap(),
            Some(Value::Null)
        );
        assert!(reopened.list_wire_delivery_admissions().unwrap().is_empty());
        assert_eq!(
            reopened
                .list_wire_receipts(&fixture.tail.message.id)
                .unwrap(),
            fixture.tail.receipts
        );
        let (client, worker) = connected(&reopened, &fixture.term, None);
        let begin = request(1, &fixture.term, json!({ "op": "begin_with_heads" }));
        assert!(matches!(
            end(client, worker, &begin),
            ProtocolError::Lease(SchedulerLeaseError::TermAlreadyStarted)
        ));
        assert_eq!(reopened.last_seq().unwrap(), before + 1);
    }

    #[test]
    fn scheduler_private_protocol_is_unavailable_to_ordinary_unix_owner() {
        let (dir, path, store) = fixture();
        guarded_receipt(&store, "recipient", 92);
        let before = store.last_seq().unwrap();
        let socket = dir.path().join("ordinary.sock");
        let mut server =
            FerroStoreServer::bind_unix(&socket, FerroStore::open(&path).unwrap()).unwrap();
        let owner = FerroStore::connect_uri(&format!("unix://{}", socket.display())).unwrap();
        assert_eq!(owner.last_seq().unwrap(), before);
        let Inner::Remote(client) = &owner.inner else {
            panic!("expected an ordinary remote Owner");
        };
        let operation = json!({
            "term": RevisionId(seq_iri(91)),
            "operation": {"op": "begin_with_heads"},
        });
        for method in [
            "scheduler_retention",
            "begin_with_heads",
            "enrolled_send",
            "claim_after_ack",
        ] {
            let error = client.call_req(method, operation.clone()).unwrap_err();
            assert!(
                error
                    .to_string()
                    .contains(&format!("no such method `{method}`")),
                "{error}"
            );
        }
        assert_eq!(owner.last_seq().unwrap(), before);
        drop(owner);
        server.shutdown().unwrap();
    }
}
