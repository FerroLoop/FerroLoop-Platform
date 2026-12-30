//! Assignment and acknowledgment rules for Wire inbox receipts.

use std::cmp::Ordering;
use std::collections::{BTreeMap, btree_map::Entry};

use fl_core::agent::{AgentRecord, AgentRole, AgentStatus, RegistryEventKind};
use fl_core::at::At;
use fl_core::ferrowire::{
    DeliveryReceipt, DeliveryStatus, WireDeliveryAdmission, WireFilter, WireInboxItem, WireMessage,
    fallback_agent_iri,
};
use fl_core::ids::{AgentId, MessageId};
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
    max_at: Option<At>,
    last_status: Option<AgentStatus>,
    retired_at: Option<At>,
    resumed_at: Option<At>,
    ambiguous: bool,
    active_lead_project: Option<String>,
}

impl AssignmentHistory {
    fn record(&mut self, status: AgentStatus, at: At) {
        if self.max_at.as_ref().is_some_and(|max_at| &at < max_at) {
            self.ambiguous = true;
        }
        self.observe_time(&at);
        match status {
            AgentStatus::Retired => {
                self.retired_at = Some(at.clone());
                self.resumed_at = None;
                self.active_lead_project = None;
            }
            AgentStatus::Active => {
                if let Some(retired_at) = self.retired_at.take() {
                    self.ambiguous |= retired_at >= at;
                    self.resumed_at = Some(at.clone());
                }
            }
        }
        self.last_at = Some(at);
        self.last_status = Some(status);
    }

    fn observe_time(&mut self, at: &At) {
        if self.max_at.as_ref().is_none_or(|max_at| at > max_at) {
            self.max_at = Some(at.clone());
        }
    }

    fn classify_active(
        &self,
        agent: &AgentRecord,
        envelope_at: &At,
        locally_admitted_at: Option<&At>,
    ) -> RecipientAssignment {
        if self.last_status == Some(AgentStatus::Retired)
            || self
                .last_at
                .as_ref()
                .is_some_and(|last_at| last_at != &agent.updated_at)
        {
            return RecipientAssignment::Unresolved;
        }
        if self.ambiguous {
            // A trusted admission strictly after every observed event still
            // belongs to the current assignment when earlier clocks disagree.
            return if locally_admitted_at.is_some_and(|admitted_at| {
                self.max_at
                    .as_ref()
                    .is_some_and(|max_at| admitted_at > max_at)
            }) {
                RecipientAssignment::Active
            } else {
                RecipientAssignment::Unresolved
            };
        }
        let Some(resumed_at) = &self.resumed_at else {
            return RecipientAssignment::Active;
        };
        if let Some(admitted_at) = locally_admitted_at {
            return match admitted_at.cmp(resumed_at) {
                Ordering::Less => RecipientAssignment::PriorAssignment,
                Ordering::Equal => RecipientAssignment::Unresolved,
                Ordering::Greater => RecipientAssignment::Active,
            };
        }

        // Peer envelopes retain a remote clock. They can identify receipts whose
        // age needs an operator's attention, but cannot establish prior ownership.
        if envelope_at <= resumed_at {
            return RecipientAssignment::Unresolved;
        }
        RecipientAssignment::Active
    }
}

/// Registry assignments indexed by physical receipt ID, including documented
/// Store redirects. A shared name alone does not bind a receipt to a registry row.
pub struct RecipientAssignments {
    agents: BTreeMap<Iri, (AgentRecord, AssignmentHistory)>,
    aliases: BTreeMap<Iri, Option<Iri>>,
}

impl RecipientAssignments {
    pub fn read(store: &impl AgentRegistry) -> Result<Self, StoreError> {
        let mut agents: BTreeMap<_, _> = store
            .list_agents(None, true)?
            .into_iter()
            .map(|agent| (agent.id.0.clone(), (agent, AssignmentHistory::default())))
            .collect();
        let mut aliases: BTreeMap<Iri, Option<Iri>> = BTreeMap::new();
        for (_, event) in store.registry_events_after(0)? {
            let (id, upsert) = match &event.kind {
                RegistryEventKind::AgentRetire { id } => (id, None),
                RegistryEventKind::AgentUpsert(agent) => (&agent.id, Some(agent)),
                _ => continue,
            };
            let target = if agents.contains_key(&id.0) {
                Some(id.0.clone())
            } else {
                match aliases.entry(id.0.clone()) {
                    Entry::Occupied(entry) => entry.get().clone(),
                    Entry::Vacant(entry) => {
                        let current = registry_agent(store, id)?.filter(|agent| {
                            agents
                                .get(&agent.id.0)
                                .is_some_and(|(listed, _)| listed.name_key == agent.name_key)
                        });
                        entry.insert(current.map(|agent| agent.id.0)).clone()
                    }
                }
            };
            let active_lead = upsert.filter(|agent| {
                agent.role == AgentRole::Lead && agent.status == AgentStatus::Active
            });
            if let Some(lead) = active_lead {
                // Trusted imported Lead upserts can displace the previous Lead
                // without a separate retirement event in the registry journal.
                for (other_id, (_, history)) in &mut agents {
                    if Some(other_id) != target.as_ref()
                        && history.active_lead_project.as_ref() == Some(&lead.project)
                    {
                        history.record(AgentStatus::Retired, event.at.clone());
                        if lead.updated_at != event.at {
                            history.ambiguous = true;
                            history.observe_time(&lead.updated_at);
                        }
                    }
                }
            }
            let Some((agent, history)) = target.as_ref().and_then(|id| agents.get_mut(id)) else {
                continue;
            };
            let status = upsert.map_or(AgentStatus::Retired, |observed| observed.status);
            if &agent.id != id {
                // A present redirect cannot tell us which physical record an
                // earlier event changed. Preserve its time and uncertainty.
                history.ambiguous |= status == AgentStatus::Retired
                    || history.last_at.is_some()
                    || history.max_at.as_ref().is_some_and(|at| at > &event.at);
                history.observe_time(&event.at);
            } else {
                history.record(status, event.at.clone());
            }
            if let Some(observed) = upsert
                && (observed.name_key != agent.name_key || observed.updated_at != event.at)
            {
                history.ambiguous = true;
                history.observe_time(&observed.updated_at);
            }
            history.active_lead_project = active_lead.map(|lead| lead.project.clone());
        }
        Ok(Self { agents, aliases })
    }

    /// Use a locally recorded time for this receipt's admission if one is known.
    /// A message's envelope timestamp is never proof of admission.
    pub fn classify(
        &self,
        message: &WireMessage,
        receipt: &DeliveryReceipt,
        locally_admitted_at: Option<&At>,
    ) -> RecipientAssignment {
        let Some(name) = normalize_persona(&receipt.recipient_name) else {
            return RecipientAssignment::Unresolved;
        };
        let reserved = matches!(name.as_str(), "owner" | "system");
        let Some((agent, history)) = self.assigned_agent(receipt, &name) else {
            return if reserved && receipt.recipient_id == fallback_agent_iri(&name) {
                RecipientAssignment::Reserved
            } else {
                RecipientAssignment::Unresolved
            };
        };
        if reserved {
            return RecipientAssignment::Reserved;
        }
        match agent.status {
            AgentStatus::Retired => RecipientAssignment::Retired,
            AgentStatus::Active => {
                let assignment =
                    history.classify_active(agent, &message.created_at, locally_admitted_at);
                // Fresh sends resolve to the canonical ID. A later admission
                // cannot assign an old physical alias to that replacement.
                if agent.id.0 != receipt.recipient_id
                    && assignment == RecipientAssignment::Active
                    && (history.resumed_at.is_some() || history.ambiguous)
                {
                    RecipientAssignment::Unresolved
                } else {
                    assignment
                }
            }
        }
    }

    /// Require an explicit acknowledgment for a retired or prior recipient,
    /// or when a known registry assignment cannot resolve the receipt.
    /// Unresolved fallback IDs preserve their ordinary inbox behavior.
    pub fn requires_explicit_ack(
        &self,
        message: &WireMessage,
        receipt: &DeliveryReceipt,
        locally_admitted_at: Option<&At>,
    ) -> bool {
        self.held_assignment(message, receipt, locally_admitted_at)
            .is_some()
    }

    pub(crate) fn held_assignment(
        &self,
        message: &WireMessage,
        receipt: &DeliveryReceipt,
        locally_admitted_at: Option<&At>,
    ) -> Option<RecipientAssignment> {
        let assignment = self.classify(message, receipt, locally_admitted_at);
        match assignment {
            RecipientAssignment::Retired | RecipientAssignment::PriorAssignment => Some(assignment),
            RecipientAssignment::Unresolved => {
                let known_alias = self
                    .aliases
                    .get(&receipt.recipient_id)
                    .is_some_and(Option::is_some);
                let known_assignment = normalize_persona(&receipt.recipient_name)
                    .is_some_and(|name| self.assigned_agent(receipt, &name).is_some());
                (known_alias || known_assignment).then_some(assignment)
            }
            RecipientAssignment::Active | RecipientAssignment::Reserved => None,
        }
    }

    fn assigned_agent(
        &self,
        receipt: &DeliveryReceipt,
        name: &str,
    ) -> Option<&(AgentRecord, AssignmentHistory)> {
        let id = self
            .aliases
            .get(&receipt.recipient_id)
            .and_then(Option::as_ref)
            .unwrap_or(&receipt.recipient_id);
        self.agents
            .get(id)
            .filter(|(agent, _)| agent.name_key == name)
    }
}

fn registry_agent(
    store: &impl AgentRegistry,
    id: &AgentId,
) -> Result<Option<AgentRecord>, StoreError> {
    match store.get_agent(id) {
        Err(StoreError::NotOwned { id: missing, .. }) if missing == id.0 => Ok(None),
        result => result,
    }
}

/// Check the receipt's exact assignment after selecting a transport route.
/// Reconstructed replay has no trusted admission time and leaves possibly older
/// inbox entries available for explicit handling.
pub(crate) fn allows_daemon_dispatch(
    store: &impl AgentRegistry,
    message: &WireMessage,
    receipt: &DeliveryReceipt,
    locally_admitted_at: Option<&At>,
) -> Result<bool, StoreError> {
    let Some(name) = normalize_persona(&receipt.recipient_name) else {
        return Ok(true);
    };
    if matches!(name.as_str(), "owner" | "system") {
        return Ok(true);
    }
    let Some(agent) = registry_agent(store, &AgentId(receipt.recipient_id.clone()))? else {
        return Ok(true);
    };
    if name != agent.name_key {
        return Ok(agent.id.0 == receipt.recipient_id);
    }
    if agent.status == AgentStatus::Retired {
        return Ok(false);
    }
    let assignments = RecipientAssignments::read(store)?;
    Ok(assignments.assigned_agent(receipt, &name).is_some()
        && !assignments.requires_explicit_ack(message, receipt, locally_admitted_at))
}

/// Recover the locally stored admission time. Hosted imports bind an exact
/// receipt. A generic marker records the local admission of the whole message.
pub fn receipt_admission_time<'a>(
    receipt: &DeliveryReceipt,
    admission: &'a WireDeliveryAdmission,
) -> Option<&'a At> {
    (admission.message_id == receipt.message_id
        && admission
            .hosted
            .as_ref()
            .is_none_or(|proof| proof.matches(receipt) && proof.queued_at == admission.queued_at))
    .then_some(&admission.queued_at)
}

/// List a scoped inbox for routine acknowledgment. Rows held for earlier or
/// unresolved assignments remain available to plain reads and explicit ACKs.
pub fn list_inbox_for_ack(
    store: &(impl MessageStore + AgentRegistry),
    filter: &WireFilter,
) -> Result<Vec<WireInboxItem>, StoreError> {
    if filter.limit == Some(0) {
        return Ok(Vec::new());
    }
    let mut items = store.list_wire_inbox(&WireFilter {
        limit: None,
        ..filter.clone()
    })?;
    if items.is_empty() {
        return Ok(items);
    }
    let assignments = RecipientAssignments::read(store)?;
    let admissions = delivery_admissions(store)?;
    items.retain(|item| {
        let admitted_at = admissions
            .get(&item.message.id)
            .and_then(|admission| receipt_admission_time(&item.receipt, admission));
        !assignments.requires_explicit_ack(&item.message, &item.receipt, admitted_at)
    });
    if let Some(limit) = filter.limit {
        items.truncate(limit);
    }
    Ok(items)
}

/// Acknowledge an already selected physical inbox row without resolving aliases.
pub fn acknowledge_inbox_receipt(
    store: &impl MessageStore,
    receipt: &DeliveryReceipt,
    at: At,
) -> Result<DeliveryReceipt, StoreError> {
    if receipt.status == DeliveryStatus::Acked {
        return Ok(receipt.clone());
    }
    let message_id = &receipt.message_id;
    let recipient_id = &receipt.recipient_id;
    let updated = store
        .update_wire_receipt_for_recipient_id(
            message_id,
            recipient_id,
            DeliveryStatus::Acked,
            false,
            at,
        )?
        .ok_or_else(|| missing_receipt(message_id, recipient_id))?;
    if &updated.message_id != message_id
        || &updated.recipient_id != recipient_id
        || updated.status != DeliveryStatus::Acked
    {
        return Err(StoreError::InvalidState(format!(
            "could not confirm acknowledgment of message {message_id} for recipient ID {recipient_id}"
        )));
    }
    Ok(updated)
}

/// Select a physical receipt without resolving the supplied ID.
pub fn select_exact_receipt<'a>(
    receipts: &'a [DeliveryReceipt],
    message_id: &MessageId,
    recipient_id: &Iri,
) -> Result<&'a DeliveryReceipt, StoreError> {
    receipts
        .iter()
        .find(|receipt| &receipt.message_id == message_id && &receipt.recipient_id == recipient_id)
        .ok_or_else(|| missing_receipt(message_id, recipient_id))
}

fn missing_receipt(message_id: &MessageId, recipient_id: &Iri) -> StoreError {
    StoreError::InvalidState(format!(
        "no Wire receipt for message {message_id} and recipient ID {recipient_id}"
    ))
}

fn delivery_admissions(
    store: &impl MessageStore,
) -> Result<BTreeMap<MessageId, WireDeliveryAdmission>, StoreError> {
    Ok(store
        .list_wire_delivery_admissions()?
        .into_iter()
        .map(|admission| (admission.message_id.clone(), admission))
        .collect())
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
    let admissions = delivery_admissions(store)?;
    let mut counts = BTreeMap::new();
    for item in items {
        let admitted_at = admissions
            .get(&item.message.id)
            .and_then(|admission| receipt_admission_time(&item.receipt, admission));
        let assignment = assignments.classify(&item.message, &item.receipt, admitted_at);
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
    use fl_core::agent::{RegisterAgentArgs, RegistryEvent};
    use fl_core::at::At;
    use fl_core::ferrowire::{MessageKind, MessageUrgency, SendWireArgs, WireAddress};
    use fl_core::ids::seq_iri;
    use fl_store::{RedbStore, ferrostore::FerroStore};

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
        store
            .send_wire_awaiting_daemon(mail(recipient, false, 21))
            .unwrap();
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
        store
            .send_wire_awaiting_daemon(mail(recipient, false, 35))
            .unwrap();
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
            Some((0, 2))
        );
        assert_eq!(
            count(&original.id.0, RecipientAssignment::Unresolved),
            Some((2, 1))
        );
        assert_eq!(
            count(&original.id.0, RecipientAssignment::Active),
            Some((1, 0))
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
        assert_eq!(rows.len(), 5);
        let serialized = serde_json::to_string(&rows).unwrap();
        assert!(!serialized.contains("Synthetic mail"));
        assert!(!serialized.contains("Synthetic body"));
    }

    #[test]
    fn skewed_peer_clock_does_not_prove_an_old_assignment() {
        let tmp = tempfile::tempdir().unwrap();
        let store = RedbStore::open(&tmp.path().join("local.redb")).unwrap();
        let peer = RedbStore::open(&tmp.path().join("peer.redb")).unwrap();
        let name = "fixture-recipient";
        let agent = register(&store, name, "original", 10, false);
        store
            .retire_agent(&agent.id, At::from_unix_millis(30), "owner")
            .unwrap();
        register(&store, name, "replacement", 40, true);

        let events = store
            .registry_events_after(0)
            .unwrap()
            .into_iter()
            .map(|(_, event)| event)
            .collect::<Vec<_>>();
        peer.import_registry_events(&events).unwrap();
        let (unproved, unproved_receipts) = peer.send_wire(mail(name, true, 14)).unwrap();
        let (fresh, fresh_receipts) = peer.send_wire(mail(name, false, 15)).unwrap();
        assert_eq!(fresh_receipts[0].recipient_id, agent.id.0);
        store
            .import_wire_batch(std::slice::from_ref(&unproved), &unproved_receipts)
            .unwrap();
        let report = store
            .import_wire_batch_with_delivery(
                std::slice::from_ref(&fresh),
                &fresh_receipts,
                Some(At::from_unix_millis(50)),
                &[fresh.id.clone()].into(),
            )
            .unwrap();
        assert!(report.hosted_delivery.contains(&fresh.id));

        let assignments = RecipientAssignments::read(&store).unwrap();
        assert!(assignments.requires_explicit_ack(&unproved, &unproved_receipts[0], None));
        let admissions = store.list_wire_delivery_admissions().unwrap();
        let [admission] = admissions.as_slice() else {
            panic!("expected one admission for proved peer mail");
        };
        let receipt = &fresh_receipts[0];
        let fresh_at = receipt_admission_time(receipt, admission);
        assert_eq!(fresh_at, Some(&At::from_unix_millis(50)));
        assert!(!assignments.requires_explicit_ack(&fresh, receipt, fresh_at));
        assert_eq!(
            receipt_admission_time(&unproved_receipts[0], admission),
            None
        );

        let mismatched = DeliveryReceipt {
            recipient_id: fallback_agent_iri(name),
            ..receipt.clone()
        };
        assert_eq!(receipt_admission_time(&mismatched, admission), None);
        assert!(!assignments.requires_explicit_ack(&fresh, &mismatched, None));

        let rows = collect_recipient_backlog(&store).unwrap();
        assert_eq!(
            rows.into_iter()
                .map(|row| (row.assignment, row.durable_count, row.transient_count))
                .collect::<Vec<_>>(),
            [
                (RecipientAssignment::Active, 0, 1),
                (RecipientAssignment::Unresolved, 1, 0),
            ]
        );
    }

    #[test]
    fn imported_alias_retirement_holds_the_exact_recipient_across_reactivation() {
        let tmp = tempfile::tempdir().unwrap();
        let store = FerroStore::open(tmp.path().join("fixture.fls")).unwrap();
        let at = At::from_unix_millis;
        let name = "fixture-recipient";
        let alias = register(&store, name, "original", 10, false);
        let canonical = AgentRecord {
            id: AgentId(seq_iri(1000)),
            updated_at: at(15),
            ..alias.clone()
        };
        store
            .import_ordinary_registry_events(&[RegistryEvent {
                event_id: seq_iri(1001),
                at: at(15),
                by: "remote".into(),
                kind: RegistryEventKind::AgentUpsert(canonical.clone()),
            }])
            .unwrap();
        assert_eq!(
            store.get_agent(&alias.id).unwrap().unwrap().id,
            canonical.id
        );
        let (old, original_receipts) = store
            .send_wire_awaiting_daemon(mail(name, false, 20))
            .unwrap();
        let receipt = &original_receipts[0];
        assert_eq!(receipt.recipient_id, canonical.id.0);

        let retirement = RegistryEvent {
            event_id: seq_iri(1002),
            at: at(45),
            by: "remote".into(),
            kind: RegistryEventKind::AgentRetire { id: alias.id },
        };
        store
            .import_ordinary_registry_events(std::slice::from_ref(&retirement))
            .unwrap();
        assert_eq!(
            store.get_agent(&canonical.id).unwrap().unwrap().status,
            AgentStatus::Retired
        );
        assert_eq!(
            store.registry_events_after(0).unwrap().last().unwrap().1,
            retirement
        );
        assert_eq!(
            register(&store, name, "replacement", 40, true).id,
            canonical.id
        );

        let assignments = RecipientAssignments::read(&store).unwrap();
        assert_eq!(
            assignments.classify(&old, receipt, Some(&at(20))),
            RecipientAssignment::Unresolved
        );
        assert!(assignments.requires_explicit_ack(&old, receipt, Some(&at(20))));
        assert!(!allows_daemon_dispatch(&store, &old, receipt, Some(&at(20))).unwrap());
        assert!(!allows_daemon_dispatch(&store, &old, receipt, Some(&at(43))).unwrap());
        assert_eq!(
            store.list_wire_receipts(&old.id).unwrap(),
            original_receipts
        );

        let (fresh, fresh_receipts) = store.send_wire(mail(name, false, 50)).unwrap();
        assert!(allows_daemon_dispatch(&store, &fresh, &fresh_receipts[0], Some(&at(50))).unwrap());
        let mismatched = DeliveryReceipt {
            recipient_id: fallback_agent_iri(name),
            ..receipt.clone()
        };
        assert!(allows_daemon_dispatch(&store, &old, &mismatched, Some(&at(20))).unwrap());
    }

    #[test]
    fn lead_review_holds_the_physical_alias_receipt_after_registry_merge() {
        let tmp = tempfile::tempdir().unwrap();
        let store = FerroStore::open(tmp.path().join("fixture.fls")).unwrap();
        let at = At::from_unix_millis;
        let name = "fixture-recipient";
        let alias = register(&store, name, "original", 10, false);
        let (old, old_receipts) = store
            .send_wire_awaiting_daemon(mail(name, false, 15))
            .unwrap();
        let old_receipt = &old_receipts[0];
        assert_eq!(old_receipt.recipient_id, alias.id.0);
        let canonical = AgentRecord {
            id: AgentId(seq_iri(1000)),
            updated_at: at(20),
            ..alias.clone()
        };
        store
            .import_ordinary_registry_events(&[RegistryEvent {
                event_id: seq_iri(1001),
                at: at(20),
                by: "remote".into(),
                kind: RegistryEventKind::AgentUpsert(canonical.clone()),
            }])
            .unwrap();
        assert_eq!(
            store.get_agent(&alias.id).unwrap().unwrap().id,
            canonical.id
        );
        assert!(allows_daemon_dispatch(&store, &old, old_receipt, Some(&at(15))).unwrap());
        store.retire_agent(&canonical.id, at(30), "owner").unwrap();
        let filter = WireFilter {
            recipient: Some(name.into()),
            unread_only: true,
            ..Default::default()
        };
        assert_eq!(
            store.list_wire_inbox(&filter).unwrap()[0].receipt,
            *old_receipt
        );
        assert_eq!(
            collect_recipient_backlog(&store).unwrap()[0].assignment,
            RecipientAssignment::Retired,
        );
        assert!(list_inbox_for_ack(&store, &filter).unwrap().is_empty());
        assert!(!allows_daemon_dispatch(&store, &old, old_receipt, Some(&at(15))).unwrap());

        assert_eq!(
            register(&store, name, "replacement", 40, true).id,
            canonical.id
        );
        let (fresh, fresh_receipts) = store
            .send_wire_awaiting_daemon(mail(name, true, 50))
            .unwrap();
        let assignments = RecipientAssignments::read(&store).unwrap();
        assert_eq!(
            assignments.classify(&old, old_receipt, Some(&at(15))),
            RecipientAssignment::PriorAssignment,
        );
        assert!(assignments.requires_explicit_ack(&old, old_receipt, Some(&at(50))));
        assert!(!allows_daemon_dispatch(&store, &old, old_receipt, Some(&at(50))).unwrap());
        assert!(allows_daemon_dispatch(&store, &fresh, &fresh_receipts[0], Some(&at(50))).unwrap());
        let routine = list_inbox_for_ack(&store, &filter).unwrap();
        assert_eq!(routine.len(), 1);
        assert_eq!(routine[0].receipt, fresh_receipts[0]);
        let acknowledged = acknowledge_inbox_receipt(&store, old_receipt, at(55)).unwrap();
        assert_eq!(acknowledged.recipient_id, alias.id.0);
    }

    #[test]
    fn lead_review_marks_a_retired_alias_upsert_as_uncertain_history() {
        let tmp = tempfile::tempdir().unwrap();
        let store = FerroStore::open(tmp.path().join("fixture.fls")).unwrap();
        let at = At::from_unix_millis;
        let name = "fixture-recipient";
        let alias = register(&store, name, "original", 10, false);
        let (old, receipts) = store.send_wire(mail(name, true, 90)).unwrap();
        let retired = AgentRecord {
            status: AgentStatus::Retired,
            updated_at: at(20),
            ..alias.clone()
        };
        let canonical = AgentRecord {
            id: AgentId(seq_iri(1000)),
            updated_at: at(30),
            ..alias
        };
        store
            .import_ordinary_registry_events(&[
                RegistryEvent {
                    event_id: seq_iri(1001),
                    at: at(20),
                    by: "remote".into(),
                    kind: RegistryEventKind::AgentUpsert(retired),
                },
                RegistryEvent {
                    event_id: seq_iri(1002),
                    at: at(30),
                    by: "remote".into(),
                    kind: RegistryEventKind::AgentUpsert(canonical),
                },
            ])
            .unwrap();
        let assignments = RecipientAssignments::read(&store).unwrap();
        assert!(assignments.requires_explicit_ack(&old, &receipts[0], Some(&at(90))));
        assert!(!allows_daemon_dispatch(&store, &old, &receipts[0], Some(&at(90))).unwrap());
        let (_, current) = store
            .send_wire_awaiting_daemon(mail(name, true, 35))
            .unwrap();
        let routine = list_inbox_for_ack(
            &store,
            &WireFilter {
                recipient: Some(name.into()),
                unread_only: true,
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(routine.len(), 1);
        assert_eq!(routine[0].receipt, current[0]);
    }

    #[test]
    fn lead_review_infers_imported_lead_displacement_across_reactivation() {
        let tmp = tempfile::tempdir().unwrap();
        let store = FerroStore::open(tmp.path().join("fixture.fls")).unwrap();
        let at = At::from_unix_millis;
        let project = "fixture-project";
        let local = |timestamp, replace| {
            store
                .register_agent(RegisterAgentArgs {
                    display_name: "original-lead".into(),
                    email: None,
                    project: project.into(),
                    role: AgentRole::Lead,
                    extra_areas: vec![],
                    create_area: true,
                    replace,
                    at: at(timestamp),
                    by: "owner".into(),
                })
                .unwrap()
        };
        let original = local(10, false);
        let (old, old_receipts) = store
            .send_wire_awaiting_daemon(mail(&original.name_key, true, 20))
            .unwrap();
        let replacement = AgentRecord {
            id: AgentId(seq_iri(1000)),
            name_key: "imported-lead".into(),
            display_name: "imported-lead".into(),
            updated_at: at(30),
            ..original.clone()
        };
        let displacement = RegistryEvent {
            event_id: seq_iri(1001),
            at: at(30),
            by: "remote".into(),
            kind: RegistryEventKind::AgentUpsert(replacement.clone()),
        };
        store
            .import_registry_events(std::slice::from_ref(&displacement))
            .unwrap();
        assert_eq!(
            store.get_agent(&original.id).unwrap().unwrap().status,
            AgentStatus::Retired
        );
        assert_eq!(
            store.registry_events_after(0).unwrap().last().unwrap().1,
            displacement
        );
        let (replacement_mail, replacement_receipts) = store
            .send_wire_awaiting_daemon(mail(&replacement.name_key, true, 35))
            .unwrap();
        assert!(
            allows_daemon_dispatch(
                &store,
                &replacement_mail,
                &replacement_receipts[0],
                Some(&at(35))
            )
            .unwrap()
        );
        assert_eq!(local(40, true).id, original.id);
        assert!(!store.registry_events_after(0).unwrap().iter().any(|(_, event)| {
            matches!(&event.kind, RegistryEventKind::AgentRetire { id } if id == &original.id)
        }));
        let (fresh, fresh_receipts) = store
            .send_wire_awaiting_daemon(mail(&original.name_key, true, 50))
            .unwrap();
        let assignments = RecipientAssignments::read(&store).unwrap();
        assert_eq!(
            assignments.classify(&old, &old_receipts[0], Some(&at(20))),
            RecipientAssignment::PriorAssignment
        );
        assert!(!allows_daemon_dispatch(&store, &old, &old_receipts[0], Some(&at(20))).unwrap());
        assert!(allows_daemon_dispatch(&store, &fresh, &fresh_receipts[0], Some(&at(50))).unwrap());
        let routine = list_inbox_for_ack(
            &store,
            &WireFilter {
                recipient: Some(original.name_key),
                unread_only: true,
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(routine.len(), 1);
        assert_eq!(routine[0].receipt, fresh_receipts[0]);
    }

    #[test]
    fn reactivation_with_reversed_or_tied_registry_clock_is_unresolved() {
        for replacement_at in [25, 30] {
            let tmp = tempfile::tempdir().unwrap();
            let store = RedbStore::open(&tmp.path().join("fixture.redb")).unwrap();
            let name = "fixture-recipient";
            let agent = register(&store, name, "original", 10, false);
            store.send_wire(mail(name, false, 15)).unwrap();
            store
                .retire_agent(&agent.id, At::from_unix_millis(30), "owner")
                .unwrap();
            register(&store, name, "replacement", replacement_at, true);
            let rows = collect_recipient_backlog(&store).unwrap();
            assert!(matches!(
                rows.as_slice(),
                [RecipientBacklog {
                    assignment: RecipientAssignment::Unresolved,
                    ..
                }]
            ));
        }
    }
}
