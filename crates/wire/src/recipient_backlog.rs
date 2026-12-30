//! Read-only diagnostics for the owners of unacknowledged Wire receipts.

use std::collections::BTreeMap;

use fl_core::agent::{AgentRecord, AgentStatus, RegistryEventKind};
use fl_core::at::At;
use fl_core::ferrowire::{DeliveryReceipt, WireFilter, WireMessage, fallback_agent_iri};
use fl_core::iri::Iri;
use fl_core::store::{AgentRegistry, MessageStore, StoreError};
use serde::{Deserialize, Serialize};

use crate::identity::normalize_persona;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RecipientAssignment {
    Active,
    Retired,
    PriorAssignment,
    Reserved,
    Unresolved,
}

impl RecipientAssignment {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Retired => "retired",
            Self::PriorAssignment => "prior_assignment",
            Self::Reserved => "reserved",
            Self::Unresolved => "unresolved",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecipientBacklog {
    pub recipient: String,
    pub recipient_id: Iri,
    pub assignment: RecipientAssignment,
    pub durable_count: usize,
    pub transient_count: usize,
}

#[derive(Default)]
struct AssignmentHistory {
    last_at: Option<At>,
    last_status: Option<AgentStatus>,
    retired_at: Option<At>,
    resumed_at: Option<At>,
    ambiguous: bool,
}

impl AssignmentHistory {
    fn record(&mut self, status: AgentStatus, at: At) {
        if self.last_at.as_ref().is_some_and(|last_at| &at < last_at) {
            self.ambiguous = true;
        }
        match status {
            AgentStatus::Retired => {
                self.retired_at = Some(at.clone());
                self.resumed_at = None;
            }
            AgentStatus::Active => {
                if let Some(retired_at) = self.retired_at.take() {
                    self.resumed_at = (retired_at < at).then(|| at.clone());
                }
            }
        }
        self.last_at = Some(at);
        self.last_status = Some(status);
    }

    fn predates_current_assignment(&self, agent: &AgentRecord, created_at: &At) -> bool {
        !self.ambiguous
            && self.last_status == Some(AgentStatus::Active)
            && self.last_at.as_ref() == Some(&agent.updated_at)
            && self
                .resumed_at
                .as_ref()
                .is_some_and(|since| created_at < since)
    }
}

/// Exact local registry IDs only. A matching name or a redirect by itself gives
/// no evidence that a receipt belongs to the current or former assignment.
pub struct RecipientAssignments {
    agents: BTreeMap<Iri, (AgentRecord, AssignmentHistory)>,
}

impl RecipientAssignments {
    pub fn read(store: &impl AgentRegistry) -> Result<Self, StoreError> {
        let mut agents: BTreeMap<_, _> = store
            .list_agents(None, true)?
            .into_iter()
            .map(|agent| (agent.id.0.clone(), (agent, AssignmentHistory::default())))
            .collect();
        for (_, event) in store.registry_events_after(0)? {
            match event.kind {
                RegistryEventKind::AgentRetire { id } => {
                    if let Some((_, history)) = agents.get_mut(&id.0) {
                        history.record(AgentStatus::Retired, event.at);
                    }
                }
                RegistryEventKind::AgentUpsert(observed) => {
                    if let Some((agent, history)) = agents.get_mut(&observed.id.0) {
                        if observed.name_key != agent.name_key || observed.updated_at != event.at {
                            history.ambiguous = true;
                        }
                        history.record(observed.status, event.at);
                    }
                }
                _ => {}
            }
        }
        Ok(Self { agents })
    }

    pub fn classify(
        &self,
        message: &WireMessage,
        receipt: &DeliveryReceipt,
    ) -> RecipientAssignment {
        let Some(name) = normalize_persona(&receipt.recipient_name) else {
            return RecipientAssignment::Unresolved;
        };
        let reserved = matches!(name.as_str(), "owner" | "system");
        let Some((agent, history)) = self.agents.get(&receipt.recipient_id) else {
            return if reserved && receipt.recipient_id == fallback_agent_iri(&name) {
                RecipientAssignment::Reserved
            } else {
                RecipientAssignment::Unresolved
            };
        };
        if name != agent.name_key {
            return RecipientAssignment::Unresolved;
        }
        if reserved {
            return RecipientAssignment::Reserved;
        }
        match agent.status {
            AgentStatus::Retired => RecipientAssignment::Retired,
            AgentStatus::Active
                if history.predates_current_assignment(agent, &message.created_at) =>
            {
                RecipientAssignment::PriorAssignment
            }
            AgentStatus::Active => RecipientAssignment::Active,
        }
    }
}

pub fn collect_recipient_backlog(
    store: &(impl MessageStore + AgentRegistry),
) -> Result<Vec<RecipientBacklog>, StoreError> {
    let items = store.list_wire_inbox(&WireFilter {
        unread_only: true,
        ..Default::default()
    })?;
    if items.is_empty() {
        return Ok(Vec::new());
    }

    let assignments = RecipientAssignments::read(store)?;
    let mut counts = BTreeMap::new();
    for item in items {
        let assignment = assignments.classify(&item.message, &item.receipt);
        let (durable, transient) = counts
            .entry((
                item.receipt.recipient_name,
                item.receipt.recipient_id,
                assignment,
            ))
            .or_insert((0, 0));
        if item.message.durable {
            *durable += 1;
        } else {
            *transient += 1;
        }
    }
    Ok(counts
        .into_iter()
        .map(
            |((recipient, recipient_id, assignment), (durable_count, transient_count))| {
                RecipientBacklog {
                    recipient,
                    recipient_id,
                    assignment,
                    durable_count,
                    transient_count,
                }
            },
        )
        .collect())
}

#[cfg(test)]
mod tests {
    use fl_core::agent::{AgentRole, RegisterAgentArgs};
    use fl_core::at::At;
    use fl_core::ferrowire::{MessageKind, MessageUrgency, SendWireArgs, WireAddress};
    use fl_store::RedbStore;

    use super::*;

    fn register(
        store: &impl AgentRegistry,
        name: &str,
        project: &str,
        at: u64,
        replace: bool,
    ) -> fl_core::agent::AgentRecord {
        store
            .register_agent(RegisterAgentArgs {
                display_name: name.into(),
                email: None,
                project: project.into(),
                role: AgentRole::Assistant,
                extra_areas: vec![],
                create_area: true,
                replace,
                at: At::from_unix_millis(at),
                by: "owner".into(),
            })
            .unwrap()
    }

    fn mail(to: &str, durable: bool, at: u64) -> SendWireArgs {
        SendWireArgs {
            id: None,
            sender_id: None,
            sender_name: "system".into(),
            sender_host: None,
            to: WireAddress::AgentName(to.into()),
            kind: MessageKind::Mail,
            urgency: MessageUrgency::Normal,
            durable,
            subject: "Synthetic mail".into(),
            body: "Synthetic body".into(),
            reply_to: None,
            thread_id: None,
            deadline_at: None,
            at: At::from_unix_millis(at),
        }
    }

    #[test]
    fn separates_retired_and_previous_assignments_from_fresh_and_reserved_receipts() {
        let tmp = tempfile::tempdir().unwrap();
        let store = RedbStore::open(&tmp.path().join("fixture.redb")).unwrap();
        let recipient = "fixture-recipient";
        let (_, fallback_receipts) = store.send_wire(mail(recipient, false, 5)).unwrap();
        let original = register(&store, recipient, "original", 10, false);
        store.send_wire(mail(recipient, true, 20)).unwrap();
        store.send_wire(mail(recipient, false, 21)).unwrap();
        let (ask, _) = store
            .send_wire(SendWireArgs {
                sender_name: recipient.into(),
                kind: MessageKind::Ask,
                ..mail("owner", true, 22)
            })
            .unwrap();
        store
            .send_wire(SendWireArgs {
                sender_name: "owner".into(),
                kind: MessageKind::Reply,
                reply_to: Some(ask.id),
                ..mail(recipient, true, 23)
            })
            .unwrap();
        let count = |id: &Iri, assignment| {
            collect_recipient_backlog(&store)
                .unwrap()
                .into_iter()
                .find(|row| &row.recipient_id == id && row.assignment == assignment)
                .map(|row| (row.durable_count, row.transient_count))
        };
        assert_eq!(
            count(&original.id.0, RecipientAssignment::Active),
            Some((2, 1))
        );

        store
            .retire_agent(&original.id, At::from_unix_millis(30), "owner")
            .unwrap();
        store.send_wire(mail(recipient, false, 35)).unwrap();
        assert_eq!(
            count(&original.id.0, RecipientAssignment::Retired),
            Some((2, 2))
        );
        assert_eq!(count(&original.id.0, RecipientAssignment::Active), None);

        let replacement = register(&store, recipient, "replacement", 40, true);
        assert_eq!(replacement.id, original.id);
        store.send_wire(mail(recipient, false, 40)).unwrap();
        store.send_wire(mail(recipient, true, 50)).unwrap();
        register(&store, recipient, "replacement", 60, true);
        assert_eq!(
            count(&original.id.0, RecipientAssignment::PriorAssignment),
            Some((2, 2))
        );
        assert_eq!(
            count(&original.id.0, RecipientAssignment::Active),
            Some((1, 1))
        );
        assert_eq!(
            count(
                &fallback_receipts[0].recipient_id,
                RecipientAssignment::Unresolved
            ),
            Some((0, 1))
        );
        assert_eq!(
            count(
                &fl_core::ferrowire::fallback_agent_iri("owner"),
                RecipientAssignment::Reserved
            ),
            Some((1, 0))
        );

        let rows = collect_recipient_backlog(&store).unwrap();
        assert_eq!(rows.len(), 4);
        let serialized = serde_json::to_string(&rows).unwrap();
        assert!(!serialized.contains("Synthetic mail"));
        assert!(!serialized.contains("Synthetic body"));
    }

    #[test]
    fn ignores_a_reactivation_with_clock_order_ambiguity() {
        let tmp = tempfile::tempdir().unwrap();
        let store = RedbStore::open(&tmp.path().join("fixture.redb")).unwrap();
        let name = "fixture-recipient";
        let agent = register(&store, name, "original", 10, false);
        store.send_wire(mail(name, false, 15)).unwrap();
        store
            .retire_agent(&agent.id, At::from_unix_millis(30), "owner")
            .unwrap();
        register(&store, name, "replacement", 25, true);
        let rows = collect_recipient_backlog(&store).unwrap();
        assert!(matches!(
            rows.as_slice(),
            [RecipientBacklog {
                assignment: RecipientAssignment::Active,
                ..
            }]
        ));
    }
}
