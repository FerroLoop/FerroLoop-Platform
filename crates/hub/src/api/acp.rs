//! Hub API projections and authenticated local handoff for managed sessions.

use std::io;
use std::os::unix::fs::PermissionsExt;
use std::sync::Arc;
use std::time::Duration;

use fl_core::SessionProtocolKind;
use fl_core::vendor_adapter::{
    AdapterIdentityBinding, AdapterReadiness, InteractiveActivitySnapshot,
    InteractiveSessionDriver, InteractiveTranscriptAvailability, InteractiveTranscriptRole,
    TurnDeliveryOutcome, VendorAdapterError,
};
use fl_store::registry_authority::RegistryAuthorityGuard;
use fl_wire::hub_managed::{
    HubEnqueueRequest, HubEnqueueResponse, read_enqueue_request, write_enqueue_response,
};
use fl_wire::identity::{RouteTable, VendorRoute, canonical_vendor_id, parse_hosted_identity};
use serde_json::{Value, json};

use super::{DiscoveredSessionSummary, HttpResponse, operator_prompt_refusal, queue_unavailable};
use crate::acp_sessions::{production_admitted, record_matches_driver};
use crate::discovery::{ContextWindowSource, SessionContextUsage, TranscriptTurn};
use crate::lifecycle::{self, HostedSessionRecord, STATUS_RUNNING};
use crate::{
    DirectPromptInput, DirectQueueRefusal, HubState, QueuedDeliveryState, QueuedOperatorPrompt,
    SavedPromptAttachment,
};

pub(crate) fn target<'a>(
    records: &'a [HostedSessionRecord],
    raw: &str,
) -> Option<&'a HostedSessionRecord> {
    let requested = raw.trim();
    let live = records
        .iter()
        .filter(|record| lifecycle::is_live_hosted(record));
    if let Some(record) = live.clone().find(|record| record.session_id == requested) {
        return Some(record);
    }
    let qualified = parse_hosted_identity(requested).ok();
    let mut candidates = live.filter(|record| {
        record.acp_session_id.as_deref() == Some(requested)
            || qualified.as_ref().map_or_else(
                || record.persona.eq_ignore_ascii_case(requested),
                |(vendor, persona)| &record.vendor == vendor && &record.persona == persona,
            )
    });
    let first = candidates.next()?;
    candidates.next().is_none().then_some(first)
}

enum MatchCardinality<T> {
    None,
    One(T),
    Multiple,
}

fn match_cardinality<T>(mut iter: impl Iterator<Item = T>) -> MatchCardinality<T> {
    let Some(first) = iter.next() else {
        return MatchCardinality::None;
    };
    if iter.next().is_some() {
        MatchCardinality::Multiple
    } else {
        MatchCardinality::One(first)
    }
}

#[cfg(test)]
pub(super) fn target_for_transcript<'a>(
    records: &'a [HostedSessionRecord],
    discovered: &[DiscoveredSessionSummary],
    raw: &str,
) -> Option<&'a HostedSessionRecord> {
    target_for_transcript_with_routes(records, discovered, None, raw)
}

pub(super) fn target_for_transcript_with_routes<'a>(
    records: &'a [HostedSessionRecord],
    discovered: &[DiscoveredSessionSummary],
    routes: Option<&RouteTable>,
    raw: &str,
) -> Option<&'a HostedSessionRecord> {
    let requested = raw.trim();
    if requested.is_empty() {
        return None;
    }
    let live = records.iter().filter(|record| {
        record.session_protocol == SessionProtocolKind::AcpV1Stdio
            && lifecycle::is_live_hosted(record)
    });
    match match_cardinality(live.clone().filter(|record| record.session_id == requested)) {
        MatchCardinality::One(record) => return Some(record),
        MatchCardinality::Multiple => return None,
        MatchCardinality::None => {}
    }
    match match_cardinality(
        live.clone()
            .filter(|record| record.acp_session_id.as_deref() == Some(requested)),
    ) {
        MatchCardinality::One(record) => return Some(record),
        MatchCardinality::Multiple => return None,
        MatchCardinality::None => {}
    }
    if let Ok((vendor, persona)) = parse_hosted_identity(requested) {
        return match match_cardinality(live.filter(|record| {
            record.vendor == vendor && record.persona.eq_ignore_ascii_case(&persona)
        })) {
            MatchCardinality::One(record) => Some(record),
            MatchCardinality::None | MatchCardinality::Multiple => None,
        };
    }
    let MatchCardinality::One(first) =
        match_cardinality(live.filter(|record| record.persona.eq_ignore_ascii_case(requested)))
    else {
        return None;
    };
    let conflicts_with_non_managed = discovered.iter().any(|session| {
        session.source != "hub_managed"
            && (session.id == requested
                || session
                    .persona
                    .as_deref()
                    .is_some_and(|persona| persona.eq_ignore_ascii_case(requested)))
            && !(canonical_vendor_id(&session.adapter).eq_ignore_ascii_case(&first.vendor)
                && (session.id == first.session_id
                    || first.acp_session_id.as_deref() == Some(session.id.as_str())))
    });
    let conflicts_with_routes = routes.is_some_and(|route_table| {
        route_table.entries.iter().any(|(persona, entry)| {
            !entry.route.is_hub_managed()
                && (persona.eq_ignore_ascii_case(requested)
                    || entry.route.matches_session_id(requested))
                && !(canonical_vendor_id(entry.route.canonical_vendor())
                    .eq_ignore_ascii_case(&first.vendor)
                    && (entry.route.matches_session_id(&first.session_id)
                        || first
                            .acp_session_id
                            .as_deref()
                            .is_some_and(|native_id| entry.route.matches_session_id(native_id))))
        })
    });
    (!conflicts_with_non_managed && !conflicts_with_routes).then_some(first)
}

/// A persisted managed route is never permission to attempt a native delivery.
pub(super) fn is_managed_route(state: &HubState, raw: &str) -> bool {
    let requested = raw.trim();
    let qualified = parse_hosted_identity(requested).ok();
    state
        .route_files()
        .load()
        .entries
        .iter()
        .any(|(persona, entry)| {
            entry.route.is_hub_managed()
                && (entry.route.matches_session_id(requested)
                    || persona.eq_ignore_ascii_case(requested)
                    || qualified.as_ref().is_some_and(|(vendor, name)| {
                        persona == name && entry.route.canonical_vendor() == vendor
                    }))
        })
}

pub(crate) fn active_driver(
    state: &HubState,
    record: &HostedSessionRecord,
) -> Option<Arc<dyn InteractiveSessionDriver>> {
    (record.status == STATUS_RUNNING)
        .then(|| state.acp_driver(&record.session_id))
        .flatten()
        .filter(|driver| record_matches_driver(record, driver.as_ref()))
}

pub(crate) fn active_driver_with_epoch(
    state: &HubState,
    record: &HostedSessionRecord,
) -> Option<(Arc<dyn InteractiveSessionDriver>, String)> {
    (record.status == STATUS_RUNNING)
        .then(|| state.acp_driver_with_epoch(&record.session_id))
        .flatten()
        .filter(|(driver, _)| record_matches_driver(record, driver.as_ref()))
}

fn scoped_acp_display_key(
    hosted_session_id: &str,
    acp_session_id: Option<&str>,
    transcript_epoch: &str,
    raw_entry_key: &str,
) -> String {
    use std::fmt::Write as _;

    use sha2::{Digest, Sha256};

    let mut hasher = Sha256::new();
    let update_len_prefixed = |hasher: &mut Sha256, bytes: &[u8]| {
        hasher.update((bytes.len() as u64).to_be_bytes());
        hasher.update(bytes);
    };
    hasher.update(b"fl.acp.transcript.entry_key.v1\0");
    update_len_prefixed(&mut hasher, hosted_session_id.as_bytes());
    update_len_prefixed(&mut hasher, acp_session_id.unwrap_or("").as_bytes());
    update_len_prefixed(&mut hasher, transcript_epoch.as_bytes());
    update_len_prefixed(&mut hasher, raw_entry_key.as_bytes());

    let digest = hasher.finalize();
    let mut out = String::with_capacity("acp-turn-".len() + 32);
    out.push_str("acp-turn-");
    for byte in &digest[..16] {
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

fn observe_acp_activity(
    driver: &Arc<dyn InteractiveSessionDriver>,
    driver_binding: &AdapterIdentityBinding,
) -> Result<InteractiveActivitySnapshot, VendorAdapterError> {
    driver.observe_activity(driver_binding, Duration::from_millis(250))
}

fn derive_acp_activity(
    activity: &Result<InteractiveActivitySnapshot, VendorAdapterError>,
    in_flight_unconfirmed: bool,
    is_sending: bool,
    has_uncertain_permission_fences: bool,
) -> (bool, bool) {
    let idle = matches!(
        activity,
        Ok(snap) if snap.readiness == AdapterReadiness::ReadyIdle
    );
    let is_working = match activity {
        Ok(InteractiveActivitySnapshot {
            readiness: AdapterReadiness::Busy,
            active_work: Some(active),
        }) => *active,
        Ok(InteractiveActivitySnapshot {
            readiness: AdapterReadiness::Busy,
            active_work: None,
        }) => !has_uncertain_permission_fences && !in_flight_unconfirmed,
        _ => false,
    };
    let is_busy = !idle
        || is_working
        || in_flight_unconfirmed
        || is_sending
        || has_uncertain_permission_fences;
    (is_busy, is_working)
}

fn record_uncertain_permission_fences(
    record: &HostedSessionRecord,
) -> Vec<lifecycle::AcpUncertainPermissionFence> {
    record
        .acp_uncertain_permission_fences
        .iter()
        .filter(|fence| fence.key.matches_record_session(record))
        .cloned()
        .collect()
}

#[cfg(test)]
fn matching_uncertain_permission_fences(
    state: &HubState,
    record: &HostedSessionRecord,
) -> Vec<lifecycle::AcpUncertainPermissionFence> {
    if let Some(driver) = active_driver(state, record)
        && let Some(fences) =
            state.acp_uncertain_permission_fences_for_binding(&record.session_id, &driver.binding())
    {
        return fences;
    }
    record_uncertain_permission_fences(record)
}

struct LiveAcpSessionRowData {
    transcript_epoch: String,
    operation_support: fl_core::vendor_adapter::InteractiveOperationSupport,
    acp_config: fl_core::vendor_adapter::InteractiveSessionConfig,
    acp_usage: Option<fl_core::vendor_adapter::InteractiveUsageSnapshot>,
    pending_permissions: Vec<fl_core::vendor_adapter::InteractivePendingPermission>,
}

fn build_acp_session_row(
    record: &HostedSessionRecord,
    live: Option<LiveAcpSessionRowData>,
    uncertain_permission_fences: Vec<lifecycle::AcpUncertainPermissionFence>,
    queue_state: Option<(bool, bool, bool)>,
) -> Value {
    let is_live = live.is_some();
    let (transcript_epoch, operation_support, acp_config, acp_usage, pending_permissions) =
        match live {
            Some(live) => (
                Some(live.transcript_epoch),
                Some(live.operation_support),
                Some(live.acp_config),
                live.acp_usage,
                live.pending_permissions,
            ),
            None => (None, None, None, None, Vec::new()),
        };
    let mut row = json!({
        "id": record.session_id,
        "source": if is_live { "route" } else { "hosted" },
        "adapter": record.vendor,
        "persona": record.persona,
        "status": if is_live { "active" } else { &record.status },
        "cwd": record.cwd,
        "model": record.model,
        "thinking_level": record.thinking_level,
        "stop_reason": record.stop_reason,
        "session_protocol": record.session_protocol,
        "acp_session_id": record.acp_session_id,
        "acp_generation": record.acp_generation,
        "acp_transcript_epoch": transcript_epoch,
        "acp_production_admitted": production_admitted(None, None),
        "operation_support": operation_support,
        "acp_operation_support": operation_support,
        "acp_config": acp_config,
        "acp_usage": acp_usage,
        "pending_permissions_count": pending_permissions.len(),
        "acp_pending_permissions": pending_permissions,
        "acp_permission_fenced": !uncertain_permission_fences.is_empty(),
        "uncertain_permission_fences_count": uncertain_permission_fences.len(),
        "acp_uncertain_permission_fences": uncertain_permission_fences,
    });
    if let Some((is_busy, is_working, in_flight_unconfirmed)) = queue_state {
        row["is_busy"] = json!(is_busy);
        row["is_working"] = json!(is_working);
        row["in_flight_unconfirmed"] = json!(in_flight_unconfirmed);
    } else {
        row["queue_unavailable"] = json!(true);
    }
    row
}

fn load_latest_live_acp_record(state: &HubState, session_id: &str) -> LiveRecordLookup {
    let Ok(store) = state.open_store() else {
        return LiveRecordLookup::StoreUnavailable;
    };
    if lifecycle::ensure_known_hosted_selector(&*store, session_id).is_err() {
        return LiveRecordLookup::StoreUnavailable;
    }
    let current = match lifecycle::get_hosted_session_by_id(&*store, session_id) {
        Ok(current) => current,
        Err(_) => return LiveRecordLookup::StoreUnavailable,
    };
    drop(store);
    match current {
        Some(current)
            if current.session_protocol == SessionProtocolKind::AcpV1Stdio
                && lifecycle::is_live_hosted(&current) =>
        {
            LiveRecordLookup::MatchingLive(Box::new(current))
        }
        _ => LiveRecordLookup::RetiredOrReplaced,
    }
}

const MAX_SESSIONS_VIEW_RETRIES: usize = 3;

fn project_acp_session_row(
    state: &HubState,
    initial_record: &HostedSessionRecord,
) -> Option<Value> {
    let mut record = initial_record.clone();
    for _ in 0..MAX_SESSIONS_VIEW_RETRIES {
        if let Some((driver, transcript_epoch)) = active_driver_with_epoch(state, &record) {
            let driver_binding = driver.binding();
            // Snapshot all potentially blocking driver calls up front, strictly outside Hub locks.
            let (pending_permissions, acp_usage) =
                state.sync_acp_driver_events(&record.session_id, &driver);
            let operation_support = driver.operation_support();
            let acp_config = driver.config();
            let activity = observe_acp_activity(&driver, &driver_binding);

            let current =
                match driver_and_epoch_still_owned_live(state, &record, &driver, &transcript_epoch)
                {
                    DriverOwnershipLookup::Owned(current) => current,
                    DriverOwnershipLookup::ChangedOrStopped => {
                        match load_latest_live_acp_record(state, &record.session_id) {
                            LiveRecordLookup::MatchingLive(fresh) => {
                                record = *fresh;
                                continue;
                            }
                            LiveRecordLookup::RetiredOrReplaced
                            | LiveRecordLookup::StoreUnavailable => return None,
                        }
                    }
                    DriverOwnershipLookup::StoreUnavailable => return None,
                };

            let Some(uncertain_permission_fences) = state
                .acp_uncertain_permission_fences_for_driver(
                    &current.session_id,
                    &driver,
                    &transcript_epoch,
                    &driver_binding,
                )
            else {
                match load_latest_live_acp_record(state, &record.session_id) {
                    LiveRecordLookup::MatchingLive(fresh) => {
                        record = *fresh;
                        continue;
                    }
                    LiveRecordLookup::RetiredOrReplaced | LiveRecordLookup::StoreUnavailable => {
                        return None;
                    }
                }
            };
            let queue = state.acp_queue_with_history(&current.session_id);
            let queue_available = state.queue_available();

            let current =
                match driver_and_epoch_still_owned_live(state, &record, &driver, &transcript_epoch)
                {
                    DriverOwnershipLookup::Owned(current) => current,
                    DriverOwnershipLookup::ChangedOrStopped => {
                        match load_latest_live_acp_record(state, &record.session_id) {
                            LiveRecordLookup::MatchingLive(fresh) => {
                                record = *fresh;
                                continue;
                            }
                            LiveRecordLookup::RetiredOrReplaced
                            | LiveRecordLookup::StoreUnavailable => return None,
                        }
                    }
                    DriverOwnershipLookup::StoreUnavailable => return None,
                };
            let queue_available = queue_available && state.queue_available();

            let mut current_items = queue.iter().filter(|item| {
                !item.retired_acp
                    && current.acp_session_id.as_deref().is_some_and(|native_id| {
                        item.acp_same_conversation(&current.session_id, native_id)
                    })
            });
            let in_flight_unconfirmed = current_items
                .clone()
                .any(|item| item.delivery_state == QueuedDeliveryState::Unconfirmed);
            let is_sending =
                current_items.any(|item| item.delivery_state == QueuedDeliveryState::Sending);
            let (is_busy, is_working) = derive_acp_activity(
                &activity,
                in_flight_unconfirmed,
                is_sending,
                !uncertain_permission_fences.is_empty(),
            );

            return Some(build_acp_session_row(
                &current,
                Some(LiveAcpSessionRowData {
                    transcript_epoch,
                    operation_support,
                    acp_config,
                    acp_usage,
                    pending_permissions,
                }),
                uncertain_permission_fences,
                queue_available.then_some((is_busy, is_working, in_flight_unconfirmed)),
            ));
        }

        // Stopped (or unpinned) path: no live driver matched `record`.
        let queue = state.acp_queue_with_history(&record.session_id);
        let queue_available = state.queue_available();
        match load_matching_live_acp_record(state, &record) {
            LiveRecordLookup::MatchingLive(fresh_current) => {
                if fresh_current.status != record.status
                    || state
                        .acp_driver_with_epoch(&fresh_current.session_id)
                        .is_some()
                {
                    record = *fresh_current;
                    continue;
                }
                let queue_available = queue_available && state.queue_available();
                let uncertain_permission_fences =
                    record_uncertain_permission_fences(&fresh_current);
                let in_flight_unconfirmed = queue.iter().any(|item| {
                    !item.retired_acp
                        && item.delivery_state == QueuedDeliveryState::Unconfirmed
                        && fresh_current
                            .acp_session_id
                            .as_deref()
                            .is_some_and(|native_id| {
                                item.acp_same_conversation(&fresh_current.session_id, native_id)
                            })
                });
                return Some(build_acp_session_row(
                    &fresh_current,
                    None,
                    uncertain_permission_fences,
                    queue_available.then_some((true, false, in_flight_unconfirmed)),
                ));
            }
            LiveRecordLookup::RetiredOrReplaced => {
                match load_latest_live_acp_record(state, &record.session_id) {
                    LiveRecordLookup::MatchingLive(fresh) => {
                        record = *fresh;
                        continue;
                    }
                    LiveRecordLookup::RetiredOrReplaced | LiveRecordLookup::StoreUnavailable => {
                        return None;
                    }
                }
            }
            LiveRecordLookup::StoreUnavailable => return None,
        }
    }
    None
}

pub(super) fn sessions_view(
    state: &HubState,
    discovery: Vec<DiscoveredSessionSummary>,
    records: &[HostedSessionRecord],
) -> Vec<Value> {
    let mut sessions = Vec::with_capacity(discovery.len() + records.len());
    for session in discovery {
        if session.source == "hub_managed"
            || (session.source == "route"
                && records.iter().any(|record| {
                    session.adapter == record.vendor
                        && (session.id == record.session_id
                            || record.acp_session_id.as_deref() == Some(session.id.as_str()))
                }))
        {
            continue;
        }
        let mut item = serde_json::to_value(session).unwrap_or_default();
        item["session_protocol"] = json!(SessionProtocolKind::Native);
        item["acp_session_id"] = Value::Null;
        item["acp_generation"] = Value::Null;
        item["acp_transcript_epoch"] = Value::Null;
        item["acp_production_admitted"] = json!(false);
        item["operation_support"] = Value::Null;
        item["acp_operation_support"] = Value::Null;
        item["acp_config"] = Value::Null;
        item["acp_usage"] = Value::Null;
        item["pending_permissions_count"] = json!(0);
        item["acp_pending_permissions"] = json!([]);
        item["uncertain_permission_fences_count"] = json!(0);
        item["acp_uncertain_permission_fences"] = json!([]);
        item["acp_permission_fenced"] = json!(false);
        sessions.push(item);
    }
    let acp_start = sessions.len();
    let mut any_queue_unavailable = false;
    for record in records {
        if let Some(row) = project_acp_session_row(state, record) {
            if row
                .get("queue_unavailable")
                .and_then(Value::as_bool)
                .unwrap_or(false)
            {
                any_queue_unavailable = true;
            }
            sessions.push(row);
        }
    }
    if acp_start < sessions.len() && (any_queue_unavailable || !state.queue_available()) {
        for row in &mut sessions[acp_start..] {
            if let Some(obj) = row.as_object_mut() {
                obj.remove("is_busy");
                obj.remove("is_working");
                obj.remove("in_flight_unconfirmed");
                obj.insert("queue_unavailable".to_string(), json!(true));
            }
        }
    }
    sessions
}

pub(super) fn prompt_input(
    record: &HostedSessionRecord,
    prompt: String,
    effective_body: String,
    by: String,
    attachments: Vec<SavedPromptAttachment>,
) -> DirectPromptInput {
    DirectPromptInput {
        persona: Some(record.persona.clone()),
        intended_vendor: Some(record.vendor.clone()),
        queue_target: None,
        claude_terminal: false,
        claude_binding: None,
        intended_codex_thread_id: None,
        codex_registration: None,
        prompt,
        effective_body,
        by,
        attachments,
    }
}

enum AcpQueueProjection {
    Live {
        queue: Vec<QueuedOperatorPrompt>,
        queue_epoch: uuid::Uuid,
        is_busy: bool,
        is_working: bool,
        in_flight_unconfirmed: bool,
        uncertain_permission_fences: Vec<lifecycle::AcpUncertainPermissionFence>,
    },
    HistoryOnly {
        queue: Vec<QueuedOperatorPrompt>,
        queue_epoch: uuid::Uuid,
    },
}

impl AcpQueueProjection {
    fn attach_to(self, body: &mut Value) {
        match self {
            Self::Live {
                queue,
                queue_epoch,
                is_busy,
                is_working,
                in_flight_unconfirmed,
                uncertain_permission_fences,
            } => {
                let uncertain_permission_fences_count = uncertain_permission_fences.len();
                body["queue"] = json!(queue);
                body["queue_epoch"] = json!(queue_epoch);
                body["is_busy"] = json!(is_busy);
                body["is_working"] = json!(is_working);
                body["in_flight_unconfirmed"] = json!(in_flight_unconfirmed);
                body["uncertain_permission_fences"] = json!(uncertain_permission_fences);
                body["uncertain_permission_fences_count"] =
                    json!(uncertain_permission_fences_count);
            }
            Self::HistoryOnly { queue, queue_epoch } => {
                body["queue"] = json!(queue);
                body["queue_epoch"] = json!(queue_epoch);
            }
        }
    }
}

fn same_acp_conversation(expected: &HostedSessionRecord, current: &HostedSessionRecord) -> bool {
    current.session_protocol == SessionProtocolKind::AcpV1Stdio
        && current.session_id == expected.session_id
        && current.vendor == expected.vendor
        && current.acp_session_id == expected.acp_session_id
        && current.acp_generation == expected.acp_generation
        && current.acp_assignment == expected.acp_assignment
        && lifecycle::is_live_hosted(current)
}

enum LiveRecordLookup {
    MatchingLive(Box<HostedSessionRecord>),
    RetiredOrReplaced,
    StoreUnavailable,
}

fn load_matching_live_acp_record(
    state: &HubState,
    record: &HostedSessionRecord,
) -> LiveRecordLookup {
    let Ok(store) = state.open_store() else {
        return LiveRecordLookup::StoreUnavailable;
    };
    if lifecycle::ensure_known_hosted_selector(&*store, &record.session_id).is_err() {
        return LiveRecordLookup::StoreUnavailable;
    }
    let current = match lifecycle::get_hosted_session_by_id(&*store, &record.session_id) {
        Ok(current) => current,
        Err(_) => return LiveRecordLookup::StoreUnavailable,
    };
    drop(store);
    match current {
        Some(current) if same_acp_conversation(record, &current) => {
            LiveRecordLookup::MatchingLive(Box::new(current))
        }
        _ => LiveRecordLookup::RetiredOrReplaced,
    }
}

enum DriverOwnershipLookup {
    Owned(Box<HostedSessionRecord>),
    ChangedOrStopped,
    StoreUnavailable,
}

fn driver_and_epoch_still_owned_live(
    state: &HubState,
    record: &HostedSessionRecord,
    driver: &Arc<dyn InteractiveSessionDriver>,
    expected_epoch: &str,
) -> DriverOwnershipLookup {
    let current = match load_matching_live_acp_record(state, record) {
        LiveRecordLookup::MatchingLive(current) => current,
        LiveRecordLookup::RetiredOrReplaced => return DriverOwnershipLookup::ChangedOrStopped,
        LiveRecordLookup::StoreUnavailable => return DriverOwnershipLookup::StoreUnavailable,
    };
    if current.status != STATUS_RUNNING {
        return DriverOwnershipLookup::ChangedOrStopped;
    }
    let Some((installed, installed_epoch)) = state.acp_driver_with_epoch(&record.session_id) else {
        return DriverOwnershipLookup::ChangedOrStopped;
    };
    if Arc::ptr_eq(&installed, driver) && installed_epoch == expected_epoch {
        DriverOwnershipLookup::Owned(current)
    } else {
        DriverOwnershipLookup::ChangedOrStopped
    }
}

fn retired_record_queue_projection(
    state: &HubState,
    record: &HostedSessionRecord,
) -> AcpQueueProjection {
    let id = &record.session_id;
    let queue = state
        .retired_acp_queue(id)
        .into_iter()
        .filter(|item| {
            item.retired_acp
                && record
                    .acp_session_id
                    .as_deref()
                    .is_some_and(|native_id| item.acp_same_conversation(id, native_id))
        })
        .collect();
    AcpQueueProjection::HistoryOnly {
        queue,
        queue_epoch: state.queue_epoch,
    }
}

enum StoppedQueueProjection {
    Ready(AcpQueueProjection),
    StoreUnavailable,
}

fn stopped_or_unpinned_queue_projection(
    state: &HubState,
    record: &HostedSessionRecord,
    current: &HostedSessionRecord,
) -> StoppedQueueProjection {
    let id = &current.session_id;
    let queue: Vec<_> = state
        .acp_queue_with_history(id)
        .into_iter()
        .filter(|item| {
            item.retired_acp
                || current
                    .acp_session_id
                    .as_deref()
                    .is_some_and(|native_id| item.acp_same_conversation(id, native_id))
        })
        .collect();
    let fresh_current = match load_matching_live_acp_record(state, record) {
        LiveRecordLookup::MatchingLive(fresh_current) => fresh_current,
        LiveRecordLookup::RetiredOrReplaced => {
            return StoppedQueueProjection::Ready(retired_record_queue_projection(state, record));
        }
        LiveRecordLookup::StoreUnavailable => return StoppedQueueProjection::StoreUnavailable,
    };
    let in_flight_unconfirmed = queue.iter().any(|item| {
        !item.retired_acp
            && item.delivery_state == QueuedDeliveryState::Unconfirmed
            && fresh_current
                .acp_session_id
                .as_deref()
                .is_some_and(|native_id| item.acp_same_conversation(id, native_id))
    });
    let uncertain_permission_fences = fresh_current
        .acp_uncertain_permission_fences
        .iter()
        .filter(|fence| fence.key.matches_record_session(&fresh_current))
        .cloned()
        .collect();
    StoppedQueueProjection::Ready(AcpQueueProjection::Live {
        queue,
        queue_epoch: state.queue_epoch,
        is_busy: true,
        is_working: false,
        in_flight_unconfirmed,
        uncertain_permission_fences,
    })
}

enum LiveQueueProjection {
    Ready(AcpQueueProjection),
    DriverChangedOrStopped,
    StoreUnavailable,
}

fn live_queue_projection(
    state: &HubState,
    record: &HostedSessionRecord,
    driver: &Arc<dyn InteractiveSessionDriver>,
    transcript_epoch: &str,
    driver_binding: &AdapterIdentityBinding,
) -> LiveQueueProjection {
    let activity = observe_acp_activity(driver, driver_binding);
    let current = match driver_and_epoch_still_owned_live(state, record, driver, transcript_epoch) {
        DriverOwnershipLookup::Owned(current) => current,
        DriverOwnershipLookup::ChangedOrStopped => {
            return LiveQueueProjection::DriverChangedOrStopped;
        }
        DriverOwnershipLookup::StoreUnavailable => return LiveQueueProjection::StoreUnavailable,
    };
    let id = &current.session_id;
    let Some(uncertain_permission_fences) = state.acp_uncertain_permission_fences_for_driver(
        id,
        driver,
        transcript_epoch,
        driver_binding,
    ) else {
        return LiveQueueProjection::DriverChangedOrStopped;
    };
    let queue: Vec<_> = state
        .acp_queue_with_history(id)
        .into_iter()
        .filter(|item| {
            item.retired_acp
                || current
                    .acp_session_id
                    .as_deref()
                    .is_some_and(|native_id| item.acp_same_conversation(id, native_id))
        })
        .collect();
    match driver_and_epoch_still_owned_live(state, record, driver, transcript_epoch) {
        DriverOwnershipLookup::Owned(_) => {}
        DriverOwnershipLookup::ChangedOrStopped => {
            return LiveQueueProjection::DriverChangedOrStopped;
        }
        DriverOwnershipLookup::StoreUnavailable => return LiveQueueProjection::StoreUnavailable,
    }
    let mut current_items = queue.iter().filter(|item| {
        !item.retired_acp
            && current
                .acp_session_id
                .as_deref()
                .is_some_and(|native_id| item.acp_same_conversation(id, native_id))
    });
    let in_flight_unconfirmed = current_items
        .clone()
        .any(|item| item.delivery_state == QueuedDeliveryState::Unconfirmed);
    let is_sending = current_items.any(|item| item.delivery_state == QueuedDeliveryState::Sending);
    let (is_busy, is_working) = derive_acp_activity(
        &activity,
        in_flight_unconfirmed,
        is_sending,
        !uncertain_permission_fences.is_empty(),
    );
    LiveQueueProjection::Ready(AcpQueueProjection::Live {
        queue,
        queue_epoch: state.queue_epoch,
        is_busy,
        is_working,
        in_flight_unconfirmed,
        uncertain_permission_fences,
    })
}

fn attach_checked_projection(state: &HubState, body: &mut Value, projection: AcpQueueProjection) {
    if state.queue_available() {
        projection.attach_to(body);
    } else {
        body["queue_unavailable"] = json!(true);
    }
}

fn driver_changed_transcript_unavailable(state: &HubState) -> HttpResponse {
    let mut body = json!({
        "code": "transcript_unavailable",
        "reason": "unstable_or_unreadable",
    });
    if !state.queue_available() {
        body["queue_unavailable"] = json!(true);
    }
    HttpResponse::json(503, body)
}

fn store_unavailable_transcript_response() -> HttpResponse {
    HttpResponse::json(
        503,
        json!({
            "code": "transcript_unavailable",
            "reason": "unstable_or_unreadable",
            "queue_unavailable": true,
        }),
    )
}

pub(super) fn queue_view(state: &HubState, record: &HostedSessionRecord) -> HttpResponse {
    let id = &record.session_id;
    if !state.queue_available() {
        return queue_unavailable(id);
    }
    let current = match load_matching_live_acp_record(state, record) {
        LiveRecordLookup::MatchingLive(current) => current,
        LiveRecordLookup::RetiredOrReplaced => {
            let projection = retired_record_queue_projection(state, record);
            if !state.queue_available() {
                return queue_unavailable(id);
            }
            let mut body = json!({
                "session_id": id,
            });
            projection.attach_to(&mut body);
            return HttpResponse::json(200, body);
        }
        LiveRecordLookup::StoreUnavailable => return queue_unavailable(id),
    };
    state.schedule_acp_queue_drain(id);
    let projection = if let Some((driver, transcript_epoch)) =
        active_driver_with_epoch(state, &current)
    {
        let driver_binding = driver.binding();
        match live_queue_projection(state, record, &driver, &transcript_epoch, &driver_binding) {
            LiveQueueProjection::Ready(projection) => projection,
            LiveQueueProjection::StoreUnavailable => return queue_unavailable(id),
            LiveQueueProjection::DriverChangedOrStopped => {
                if !state.queue_available() {
                    return queue_unavailable(id);
                }
                match load_matching_live_acp_record(state, record) {
                    LiveRecordLookup::MatchingLive(fresh_current) => {
                        match stopped_or_unpinned_queue_projection(state, record, &fresh_current) {
                            StoppedQueueProjection::Ready(projection) => projection,
                            StoppedQueueProjection::StoreUnavailable => {
                                return queue_unavailable(id);
                            }
                        }
                    }
                    LiveRecordLookup::RetiredOrReplaced => {
                        retired_record_queue_projection(state, record)
                    }
                    LiveRecordLookup::StoreUnavailable => return queue_unavailable(id),
                }
            }
        }
    } else {
        match stopped_or_unpinned_queue_projection(state, record, &current) {
            StoppedQueueProjection::Ready(projection) => projection,
            StoppedQueueProjection::StoreUnavailable => return queue_unavailable(id),
        }
    };
    if !state.queue_available() {
        return queue_unavailable(id);
    }
    let mut body = json!({
        "session_id": id,
    });
    projection.attach_to(&mut body);
    HttpResponse::json(200, body)
}

pub(super) fn transcript_view(
    state: &HubState,
    record: &HostedSessionRecord,
    requested_session_id: &str,
    limit_raw: Option<&str>,
) -> HttpResponse {
    let current = match load_matching_live_acp_record(state, record) {
        LiveRecordLookup::MatchingLive(current) => current,
        LiveRecordLookup::RetiredOrReplaced => {
            let mut body = json!({
                "code": "transcript_unavailable",
                "reason": "source_not_available",
            });
            if state.queue_available() {
                let projection = retired_record_queue_projection(state, record);
                attach_checked_projection(state, &mut body, projection);
            } else {
                body["queue_unavailable"] = json!(true);
            }
            return HttpResponse::json(503, body);
        }
        LiveRecordLookup::StoreUnavailable => return store_unavailable_transcript_response(),
    };
    if state.queue_available() {
        state.schedule_acp_queue_drain(&current.session_id);
    }

    let Some((driver, transcript_epoch)) = active_driver_with_epoch(state, &current) else {
        let mut body = json!({
            "code": "transcript_unavailable",
            "reason": "source_not_available",
        });
        if state.queue_available() {
            match stopped_or_unpinned_queue_projection(state, record, &current) {
                StoppedQueueProjection::Ready(projection) => {
                    attach_checked_projection(state, &mut body, projection);
                }
                StoppedQueueProjection::StoreUnavailable => {
                    return store_unavailable_transcript_response();
                }
            }
        } else {
            body["queue_unavailable"] = json!(true);
        }
        return HttpResponse::json(503, body);
    };
    let driver_binding = driver.binding();
    let snapshot = driver.transcript_snapshot();
    match driver_and_epoch_still_owned_live(state, record, &driver, &transcript_epoch) {
        DriverOwnershipLookup::Owned(_) => {}
        DriverOwnershipLookup::ChangedOrStopped => {
            return driver_changed_transcript_unavailable(state);
        }
        DriverOwnershipLookup::StoreUnavailable => {
            return store_unavailable_transcript_response();
        }
    }

    let attach_live_queue = |body: &mut Value| -> Result<(), HttpResponse> {
        if state.queue_available() {
            match live_queue_projection(state, record, &driver, &transcript_epoch, &driver_binding)
            {
                LiveQueueProjection::Ready(projection) => {
                    attach_checked_projection(state, body, projection);
                }
                LiveQueueProjection::DriverChangedOrStopped => {
                    return Err(driver_changed_transcript_unavailable(state));
                }
                LiveQueueProjection::StoreUnavailable => {
                    return Err(store_unavailable_transcript_response());
                }
            }
        } else {
            match driver_and_epoch_still_owned_live(state, record, &driver, &transcript_epoch) {
                DriverOwnershipLookup::Owned(_) => {}
                DriverOwnershipLookup::ChangedOrStopped => {
                    return Err(driver_changed_transcript_unavailable(state));
                }
                DriverOwnershipLookup::StoreUnavailable => {
                    return Err(store_unavailable_transcript_response());
                }
            }
            body["queue_unavailable"] = json!(true);
        }
        Ok(())
    };
    let live_unavailable_response = |reason: &str, include_identity: bool| {
        let mut body = json!({
            "code": "transcript_unavailable",
            "reason": reason,
        });
        if include_identity {
            body["resolved_session_id"] = json!(current.session_id);
            body["acp_session_id"] = json!(current.acp_session_id);
            body["transcript_epoch"] = json!(transcript_epoch);
        }
        if let Err(response) = attach_live_queue(&mut body) {
            return response;
        }
        HttpResponse::json(503, body)
    };

    let binding_matches = |snap_binding: &AdapterIdentityBinding| {
        snap_binding == &driver_binding
            && snap_binding.vendor_session_id == current.acp_session_id
            && Some(snap_binding.generation) == current.acp_generation
    };
    let availability = match snapshot.availability {
        InteractiveTranscriptAvailability::Available => "available",
        InteractiveTranscriptAvailability::Partial => "partial",
        InteractiveTranscriptAvailability::Unavailable => {
            if snapshot
                .binding
                .as_ref()
                .is_some_and(|snap_binding| !binding_matches(snap_binding))
            {
                return live_unavailable_response("unstable_or_unreadable", false);
            }
            let reason = snapshot
                .unavailable_reason
                .as_deref()
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .unwrap_or("source_not_available");
            return live_unavailable_response(reason, true);
        }
    };
    if !snapshot.binding.as_ref().is_some_and(binding_matches) {
        return live_unavailable_response("unstable_or_unreadable", false);
    }

    // Count trimmed non-empty raw `entry_key` frequencies across the full snapshot BEFORE `?limit=`
    // slicing so ambiguous duplicate raw-key groups omit `entry_key` rather than shifting keys on
    // window eviction.
    let entry_keys: Vec<Option<String>> = {
        let mut raw_key_counts: std::collections::HashMap<&str, usize> =
            std::collections::HashMap::new();
        for entry in &snapshot.entries {
            if let Some(raw) = entry
                .entry_key
                .as_deref()
                .map(str::trim)
                .filter(|key| !key.is_empty())
            {
                *raw_key_counts.entry(raw).or_insert(0) += 1;
            }
        }
        snapshot
            .entries
            .iter()
            .map(|entry| {
                entry
                    .entry_key
                    .as_deref()
                    .map(str::trim)
                    .filter(|key| !key.is_empty())
                    .filter(|key| raw_key_counts.get(key).copied() == Some(1))
                    .map(|raw| {
                        scoped_acp_display_key(
                            &current.session_id,
                            current.acp_session_id.as_deref(),
                            &transcript_epoch,
                            raw,
                        )
                    })
            })
            .collect()
    };
    let all_turns: Vec<TranscriptTurn> = snapshot
        .entries
        .into_iter()
        .zip(entry_keys)
        .enumerate()
        .map(|(index, (entry, entry_key))| TranscriptTurn {
            index,
            role: match entry.role {
                InteractiveTranscriptRole::User => "user".to_string(),
                InteractiveTranscriptRole::Assistant => "assistant".to_string(),
            },
            content: entry.content,
            thinking: None,
            tool_calls: Vec::new(),
            created_at: entry.created_at,
            entry_key,
            streaming: Some(entry.streaming),
        })
        .collect();
    let total_turns = all_turns.len();
    let limit_opt = match limit_raw.map(str::trim) {
        Some("all" | "0") => None,
        Some(raw) => raw.parse::<usize>().ok().or(Some(250)),
        None => Some(250),
    };
    let turns = match limit_opt {
        Some(limit) if total_turns > limit => &all_turns[total_turns - limit..],
        _ => &all_turns[..],
    };
    let context_usage = driver.usage_snapshot().and_then(|usage| {
        match (usage.used_tokens, usage.context_window_tokens) {
            (Some(used_tokens), Some(max_tokens)) if max_tokens > 0 => Some(SessionContextUsage {
                used_tokens,
                max_tokens,
                source: ContextWindowSource::Reported,
                offered_windows: Vec::new(),
            }),
            _ => None,
        }
    });

    let mut body = json!({
        "session_id": requested_session_id,
        "resolved_session_id": current.session_id,
        "acp_session_id": current.acp_session_id,
        "transcript_epoch": transcript_epoch,
        "turns": turns,
        "total_turns": total_turns,
        "context_usage": context_usage,
        "quota_usage": Value::Null,
        "transcript_availability": availability,
        "transcript_truncated": snapshot.truncated,
        "transcript_revision": snapshot.revision,
    });
    if let Err(response) = attach_live_queue(&mut body) {
        return response;
    }
    HttpResponse::json(200, body)
}

pub(super) fn retired_queue_view(state: &HubState, id: &str) -> Option<HttpResponse> {
    let queue = state.retired_acp_queue(id);
    if queue.is_empty() {
        return None;
    }
    if !state.queue_available() {
        return Some(queue_unavailable(id));
    }
    Some(HttpResponse::json(
        200,
        json!({
            "session_id": id,
            "queue": queue,
            "queue_epoch": state.queue_epoch,
        }),
    ))
}

pub(super) fn cancel_pending_prompt(state: &HubState, id: &str, prompt_id: &str) -> HttpResponse {
    let removed = state
        .remove_queued_prompt(id, prompt_id)
        .map(|(item, _)| (item, state.acp_queue_with_history(id)))
        .or_else(|| state.remove_retired_acp_pending_prompt(id, prompt_id));
    let Some((item, queue)) = removed else {
        if !state.queue_available() {
            return queue_unavailable(id);
        }
        return operator_prompt_refusal(
            id,
            409,
            "acp_prompt_not_cancellable",
            "Only unclaimed ACP prompts awaiting delivery can be cancelled.",
        );
    };
    let mut update = json!({
        "session_id": id,
        "queue": queue,
    });
    // A history-only mutation gives no activity information about a successor.
    if !item.retired_acp {
        let in_flight_unconfirmed = queue.iter().any(|item| {
            !item.retired_acp && item.delivery_state == QueuedDeliveryState::Unconfirmed
        });
        let is_busy = in_flight_unconfirmed
            || queue
                .iter()
                .any(|item| item.delivery_state == QueuedDeliveryState::Sending)
            || state.acp_driver(id).is_none_or(|driver| {
                let binding = driver.binding();
                !matches!(
                    driver.observe(&binding, Duration::from_millis(250)),
                    Ok(AdapterReadiness::ReadyIdle)
                ) || state
                    .acp_uncertain_permission_fences_for_binding(id, &binding)
                    .is_none_or(|fences| !fences.is_empty())
            });
        update["is_busy"] = json!(is_busy);
        update["in_flight_unconfirmed"] = json!(in_flight_unconfirmed);
    }
    let mut event = update.clone();
    event["persona"] = json!(item.persona);
    state.broadcast("session", "queue_updated", event);
    state.schedule_acp_queue_drain(id);
    update["status"] = json!("cancelled");
    update["prompt_id"] = json!(prompt_id);
    update["queue_epoch"] = json!(state.queue_epoch);
    HttpResponse::json(200, update)
}

pub(crate) fn unavailable(id: &str) -> HttpResponse {
    operator_prompt_refusal(
        id,
        409,
        "acp_session_unavailable",
        "The exact hosted ACP session is unavailable.",
    )
}

pub(super) fn legacy_control_refused(operation: &str) -> HttpResponse {
    HttpResponse::json(
        409,
        json!({
            "error": format!("ACP does not support {operation} through this endpoint"),
            "code": "unsupported_operation",
            "operation": operation,
        }),
    )
}

pub(super) fn reset_or_compact_refused(
    state: &HubState,
    record: Option<&HostedSessionRecord>,
    compact: bool,
) -> HttpResponse {
    let advertised = record
        .and_then(|record| active_driver(state, record))
        .is_some_and(|driver| {
            let support = driver.operation_support();
            if compact {
                support.compact
            } else {
                support.reset
            }
            .is_supported()
        });
    let operation = if compact { "compact" } else { "reset" };
    if advertised {
        // The current neutral driver contract has no reset or compact call.
        return HttpResponse::json(
            409,
            json!({
                "error": format!("The ACP driver advertises {operation} but has no verified control for it"),
                "code": "unsupported_operation",
                "operation": operation,
            }),
        );
    }
    legacy_control_refused(operation)
}

pub(super) fn interrupt(
    state: &HubState,
    record: &HostedSessionRecord,
    reason: Option<String>,
    by: &str,
) -> HttpResponse {
    enum InterruptAttempt {
        Dispatched {
            outcome: TurnDeliveryOutcome,
            guard: Box<crate::acp_sessions::AcpInterruptGuard>,
        },
        NoActiveTurn,
        AlreadyInProgress,
        Superseded,
    }

    let id = &record.session_id;
    let already_in_progress = || {
        HttpResponse::json(
            409,
            json!({
                "error": "ACP interrupt is already in progress",
                "code": "interrupt_rejected",
            }),
        )
    };
    let superseded = || {
        HttpResponse::json(
            409,
            json!({
                "error": "ACP interrupt request was superseded by another interrupt or turn transition",
                "code": "interrupt_rejected",
            }),
        )
    };

    if record.status != STATUS_RUNNING {
        return unavailable(id);
    }

    // Snapshot the live driver entry, monotonic interrupt admission epoch, and initial Sending
    // queue head BEFORE ANY `driver.*` call (`record_matches_driver`, `operation_support`,
    // `driver.binding()`, `driver.active_interrupt_target()`), with ZERO driver calls inside
    // any lock.
    let (driver, interrupt_admission_epoch) = match state.acp_interrupt_entry_snapshot(id) {
        crate::acp_sessions::AcpInterruptEntrySnapshot::Ready {
            driver,
            interrupt_admission_epoch,
        } => (driver, interrupt_admission_epoch),
        crate::acp_sessions::AcpInterruptEntrySnapshot::AlreadyInProgress => {
            return already_in_progress();
        }
        crate::acp_sessions::AcpInterruptEntrySnapshot::Unavailable => {
            return unavailable(id);
        }
    };
    let initial_sending_head = record
        .acp_session_id
        .as_deref()
        .and_then(|native| state.acp_current_sending_head_request_id(id, native));

    if !record_matches_driver(record, driver.as_ref()) {
        return unavailable(id);
    }
    if !driver.operation_support().interrupt.is_supported() {
        return legacy_control_refused("interrupt");
    }
    let binding = driver.binding();
    let Some(target) = driver.active_interrupt_target() else {
        if state.acp_interrupt_in_progress(id, &driver) {
            return already_in_progress();
        }
        return HttpResponse::json(
            409,
            json!({"error": "No active ACP turn", "code": "no_active_turn"}),
        );
    };
    if !target.is_valid() {
        return HttpResponse::json(
            409,
            json!({"error": "No active ACP turn", "code": "no_active_turn"}),
        );
    }
    // Pin against the initial Sending head captured BEFORE any driver call so an overlapping
    // Stop delayed at `driver.binding()` cannot observe and cancel a queued successor B.
    if let Some(req_id) = target.request_id() {
        let initial_matches = initial_sending_head
            .as_ref()
            .is_some_and(|(init_gen, init_req)| {
                *init_gen == binding.generation && init_req == req_id
            });
        if !initial_matches {
            if state.acp_interrupt_in_progress(id, &driver) {
                return already_in_progress();
            }
            if initial_sending_head.is_some()
                && (state.acp_interrupt_epoch_changed(id, &driver, interrupt_admission_epoch)
                    || state.acp_sending_head_matches(id, &binding, req_id))
            {
                return superseded();
            }
            return HttpResponse::json(
                409,
                json!({"error": "No active ACP turn", "code": "no_active_turn"}),
            );
        }
    }
    let Some(attempt) = with_owned_live_driver(state, id, &driver, |owned_record, active, _| {
        if *active != binding || owned_record.acp_generation != Some(binding.generation) {
            return None;
        }
        if let Some(req_id) = target.request_id()
            && !state.acp_sending_head_matches(id, &binding, req_id)
        {
            return Some(InterruptAttempt::NoActiveTurn);
        }
        let interrupt_guard =
            match state.begin_acp_interrupt(id, &driver, interrupt_admission_epoch) {
                crate::acp_sessions::BeginAcpInterrupt::Acquired(guard) => guard,
                crate::acp_sessions::BeginAcpInterrupt::AlreadyInProgress => {
                    return Some(InterruptAttempt::AlreadyInProgress);
                }
                crate::acp_sessions::BeginAcpInterrupt::Superseded => {
                    return Some(InterruptAttempt::Superseded);
                }
                crate::acp_sessions::BeginAcpInterrupt::Unavailable => return None,
            };
        if let Some(req_id) = target.request_id()
            && !state.acp_sending_head_matches(id, &binding, req_id)
        {
            interrupt_guard.finish_rejected();
            return Some(InterruptAttempt::NoActiveTurn);
        }
        let outcome = driver.interrupt_target(&binding, &target, Duration::from_secs(5));
        Some(InterruptAttempt::Dispatched {
            outcome,
            guard: interrupt_guard,
        })
    }) else {
        return unavailable(id);
    };
    let (outcome, interrupt_guard) = match attempt {
        InterruptAttempt::Dispatched { outcome, guard } => (outcome, guard),
        InterruptAttempt::NoActiveTurn => {
            return HttpResponse::json(
                409,
                json!({"error": "No active ACP turn", "code": "no_active_turn"}),
            );
        }
        InterruptAttempt::AlreadyInProgress => {
            return already_in_progress();
        }
        InterruptAttempt::Superseded => {
            return superseded();
        }
    };
    match outcome {
        TurnDeliveryOutcome::Accepted {
            turn_id: confirmed_turn_id,
        } => {
            interrupt_guard.finish_invalidating();
            let _ = state.sync_acp_driver_events(id, &driver);
            let data = json!({
                "session_id": id,
                "interrupted": true,
                "vendor": record.vendor,
                "method": "acp",
                "turn_id": confirmed_turn_id,
            });
            let mut event = data.clone();
            event["persona"] = json!(record.persona);
            event["reason"] = json!(reason);
            event["by"] = json!(by);
            state.publish_acp_events_for_driver(id, &driver, || {
                state.broadcast("sessions", "session.interrupted", event);
            });
            HttpResponse::json(200, data)
        }
        TurnDeliveryOutcome::Rejected { reason } => {
            interrupt_guard.finish_rejected();
            HttpResponse::json(409, json!({"error": reason, "code": "interrupt_rejected"}))
        }
        TurnDeliveryOutcome::OutcomeUnknown { .. } => {
            interrupt_guard.finish_invalidating();
            let _ = state.sync_acp_driver_events(id, &driver);
            HttpResponse::json(
                502,
                json!({"error": "ACP interrupt outcome is unknown", "code": "interrupt_unconfirmed"}),
            )
        }
    }
}

pub(crate) struct WireIngress {
    state: HubState,
    task: tokio::task::JoinHandle<()>,
    _directory: tempfile::TempDir,
}

impl Drop for WireIngress {
    fn drop(&mut self) {
        self.state.set_acp_wire_socket(None);
        self.task.abort();
    }
}

impl WireIngress {
    pub(crate) fn start(state: &HubState) -> io::Result<Self> {
        let directory = tempfile::Builder::new().prefix("fl-hub-").tempdir()?;
        std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o700))?;
        let path = directory.path().canonicalize()?.join("wire.sock");
        let listener = tokio::net::UnixListener::bind(&path)?;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
        state.set_acp_wire_socket(Some(path));
        let worker_state = state.clone();
        let task = tokio::spawn(async move {
            let listener = &listener;
            loop {
                let stream = accept_wire_connection(|| async move {
                    listener.accept().await.map(|(stream, _)| stream)
                })
                .await;
                let connection_state = worker_state.clone();
                let Ok(stream) = stream.into_std() else {
                    continue;
                };
                // The Wire codec uses bounded synchronous reads and writes. A single worker
                // bounds local ingress concurrency without using the HTTP or FIFO worker.
                let _ = tokio::task::spawn_blocking(move || {
                    stream.set_nonblocking(false)?;
                    let request = read_enqueue_request(&stream)?;
                    let accepted = enqueue_wire(&connection_state, request);
                    write_enqueue_response(&stream, &HubEnqueueResponse { accepted })
                })
                .await;
            }
        });
        Ok(Self {
            state: state.clone(),
            task,
            _directory: directory,
        })
    }
}

async fn accept_wire_connection<F>(mut accept: impl FnMut() -> F) -> tokio::net::UnixStream
where
    F: std::future::Future<Output = io::Result<tokio::net::UnixStream>>,
{
    loop {
        match accept().await {
            Ok(stream) => return stream,
            Err(error) => {
                eprintln!("hub: ACP Wire ingress accept failed: {error}");
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }
    }
}

fn verify_owned_live_session(
    state: &HubState,
    session_id: &str,
    expected_driver: Option<&Arc<dyn InteractiveSessionDriver>>,
) -> Option<(
    HostedSessionRecord,
    AdapterIdentityBinding,
    RegistryAuthorityGuard,
)> {
    let store = state.open_store().ok()?;
    let authority = RegistryAuthorityGuard::acquire(&store, false).ok()?;
    lifecycle::ensure_known_hosted_selector(&*store, session_id).ok()?;
    let record = lifecycle::get_hosted_session_by_id(&*store, session_id).ok()??;
    if record.status != STATUS_RUNNING || !lifecycle::is_live_hosted(&record) {
        return None;
    }
    let agent = lifecycle::ensure_acp_assignment(&*store, &record).ok()?;
    let live = active_driver(state, &record)?;
    if let Some(driver) = expected_driver
        && !Arc::ptr_eq(&live, driver)
    {
        return None;
    }
    let binding = live.binding();
    let socket = state.acp_wire_socket()?;
    let expected = VendorRoute::HubManaged {
        vendor: record.vendor.clone(),
        hosted_id: record.session_id.clone(),
        session_protocol: record.session_protocol,
        hub_socket_path: socket,
        native_session_id: record.acp_session_id.clone()?,
        generation: record.acp_generation?,
    };
    let routes = RouteTable::read_dispatch_file(&state.route_files().primary()).ok()??;
    super::ensure_known_prompt_route_protocol(&routes, &record.persona).ok()?;
    let route = routes.get(&record.persona)?;
    if binding.agent_id != agent.id.as_str() || !route.explicit || route.route != expected {
        return None;
    }
    drop(store);
    Some((record, binding, authority))
}

/// Recheck the durable owner and route and retain shared authority for the operation.
/// The callback runs with the Store released.
fn with_owned_binding<T>(
    state: &HubState,
    session_id: &str,
    operation: impl FnOnce(&HostedSessionRecord, &AdapterIdentityBinding) -> Option<T>,
) -> Option<T> {
    let (record, binding, _authority) = verify_owned_live_session(state, session_id, None)?;
    operation(&record, &binding)
}

/// Recheck the durable owner, assignment, managed route, and exact live driver identity while
/// retaining non-blocking shared registry authority across the callback.
/// The Store handle is released before invoking `operation`.
pub(crate) fn with_owned_live_driver<T>(
    state: &HubState,
    session_id: &str,
    driver: &Arc<dyn InteractiveSessionDriver>,
    operation: impl FnOnce(
        &HostedSessionRecord,
        &AdapterIdentityBinding,
        &RegistryAuthorityGuard,
    ) -> Option<T>,
) -> Option<T> {
    let (record, binding, authority) = verify_owned_live_session(state, session_id, Some(driver))?;
    operation(&record, &binding, &authority)
}

pub(super) fn enqueue_operator(
    state: &HubState,
    selected: &HostedSessionRecord,
    binding: &AdapterIdentityBinding,
    input: DirectPromptInput,
) -> Result<Option<(QueuedOperatorPrompt, Vec<QueuedOperatorPrompt>)>, DirectQueueRefusal> {
    with_owned_binding(state, &selected.session_id, |record, current| {
        (current == binding)
            .then(|| state.enqueue_acp_prompt(&record.session_id, current, input, None))
    })
    .unwrap_or(Err(DirectQueueRefusal::Unavailable))
}

fn enqueue_wire(state: &HubState, request: HubEnqueueRequest) -> bool {
    if request.session_protocol != SessionProtocolKind::AcpV1Stdio
        || fl_core::Iri::parse(&request.wire_message_id).is_err()
        || request.body.trim().is_empty()
    {
        return false;
    }
    let accepted = with_owned_binding(state, &request.hosted_id, |record, binding| {
        if record.vendor != request.vendor
            || record.session_protocol != request.session_protocol
            || record.acp_session_id.as_deref() != Some(request.native_session_id.as_str())
            || record.acp_generation != Some(request.generation)
        {
            return None;
        }
        let input = prompt_input(
            record,
            request.body.clone(),
            request.body,
            "wire".into(),
            Vec::new(),
        );
        let admission = state
            .enqueue_acp_prompt(
                &record.session_id,
                binding,
                input,
                Some(&request.wire_message_id),
            )
            .ok()?;
        Some((record.session_id.clone(), admission))
    });
    let Some((id, admission)) = accepted else {
        return false;
    };
    if let Some((item, queue)) = admission {
        state.broadcast(
            "session",
            "queue_updated",
            json!({
                "session_id": id,
                "persona": item.persona,
                "queue": queue,
                "is_busy": true,
            }),
        );
    }
    state.schedule_acp_queue_drain(&id);
    true
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;
    use std::sync::{Arc, Barrier};

    use fl_core::At;
    use fl_core::ferrowire::{MessageKind, MessageUrgency, SendWireArgs, WireAddress};
    use fl_core::store::MessageStore;
    use fl_core::vendor_adapter::{Adapter, InteractiveSessionDriver, InteractiveSessionProtocol};
    use fl_store::registry_authority::RegistryAuthorityGuard;
    use fl_wire::dispatcher::dispatch_to_route_with_status;
    use serde_json::{Value, json};

    use super::{HubState, RouteTable, VendorRoute, WireIngress};
    use crate::acp_sessions::tests::FakeFactory;
    use crate::api::{
        ANTIGRAVITY_VENDOR, HttpRequest, HttpResponse, HubAuthority, handle_delete_queued_prompt,
        handle_http_request, lifecycle_env,
    };
    use crate::lifecycle::{self, Caller, SpinUpRequest};
    use crate::{DirectPromptInput, QueuedDeliveryState};

    const SETTINGS: &str = "/api/v1/settings";
    const SESSIONS: &str = "/api/v1/sessions";
    const SPIN_UP: &str = "/api/v1/sessions/spin-up";

    fn fixture() -> (tempfile::TempDir, HubState, Arc<FakeFactory>) {
        fixture_with_factory(FakeFactory::default())
    }

    fn fixture_with_factory(
        factory: FakeFactory,
    ) -> (tempfile::TempDir, HubState, Arc<FakeFactory>) {
        let home = tempfile::tempdir().unwrap();
        std::fs::set_permissions(home.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let state = HubState::new(crate::HubServerConfig {
            repo_root: home.path().into(),
            store_path: home.path().join("store.redb"),
            home_override: Some(home.path().into()),
            owner_token: Some("owner-token".into()),
            ..Default::default()
        });
        let factory = Arc::new(factory);
        state
            .acp_sessions
            .registry
            .register(InteractiveSessionProtocol::AcpV1Stdio, factory.clone());
        (home, state, factory)
    }

    fn request(state: &HubState, method: &str, path: &str, body: Option<Value>) -> HttpResponse {
        let mut request =
            HttpRequest::new(method, path).with_header("Authorization", "Bearer owner-token");
        if let Some(body) = body {
            request = request.with_json_body(&body);
        }
        handle_http_request(state, &request)
    }

    fn spin_up(state: &HubState, home: &tempfile::TempDir, vendor: &str) -> HttpResponse {
        request(
            state,
            "POST",
            SPIN_UP,
            Some(json!({
                "session_protocol": "acp_v1_stdio",
                "persona": "acp-test",
                "project": "test-project",
                "role": "assistant",
                "vendor": vendor,
                "cwd": home.path().canonicalize().unwrap(),
                "posture": "auto",
            })),
        )
    }

    fn check(response: HttpResponse, status: u16) -> Value {
        let body = response.json_value().unwrap();
        assert_eq!(response.status, status, "{body:?}");
        body
    }

    #[test]
    fn spin_up_refuses_explicit_acp_without_opt_in() {
        let (home, state, factory) = fixture();
        assert_eq!(
            check(request(&state, "GET", SETTINGS, None), 200)["acp_opt_in"],
            false
        );
        assert_eq!(
            check(spin_up(&state, &home, factory.vendor_id()), 409)["code"],
            "acp_opt_in_disabled"
        );
        assert!(factory.launches.lock().unwrap().is_empty());
        assert_eq!(
            check(
                request(&state, "PUT", SETTINGS, Some(json!({"acp_opt_in": true}))),
                200
            )["acp_opt_in"],
            true
        );
        assert_eq!(
            check(spin_up(&state, &home, "unregistered-vendor"), 409)["code"],
            "acp_vendor_unsupported"
        );
        assert!(factory.launches.lock().unwrap().is_empty());
        let legacy: crate::lifecycle::SpinUpRequest = serde_json::from_value(json!({
            "persona": "native-test", "project": "test-project",
            "role": "assistant", "vendor": factory.vendor_id(),
        }))
        .unwrap();
        assert_eq!(
            legacy.session_protocol,
            fl_core::SessionProtocolKind::Native
        );
    }

    #[tokio::test]
    async fn wire_accept_retries_a_transient_error() {
        let (client, server) = tokio::net::UnixStream::pair().unwrap();
        let mut server = Some(server);
        let mut attempts = 0;
        let accepted = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            super::accept_wire_connection(|| {
                attempts += 1;
                std::future::ready(if attempts == 1 {
                    Err(std::io::Error::from(std::io::ErrorKind::ConnectionAborted))
                } else {
                    Ok(server.take().unwrap())
                })
            }),
        )
        .await
        .unwrap();
        assert_eq!(attempts, 2);
        client.try_write(b"x").unwrap();
        accepted.readable().await.unwrap();
        let mut byte = [0];
        assert_eq!(accepted.try_read(&mut byte).unwrap(), 1);
        assert_eq!(&byte, b"x");
    }

    #[tokio::test]
    async fn interrupt_holds_assignment_authority_through_driver_call() {
        let (home, state, factory) = fixture();
        let _ingress = WireIngress::start(&state).unwrap();
        check(
            request(&state, "PUT", SETTINGS, Some(json!({"acp_opt_in": true}))),
            200,
        );
        let response = spin_up(&state, &home, factory.vendor_id());
        assert!(
            matches!(response.status, 200 | 201),
            "{:?}",
            response.json_value()
        );
        let hosted_id = format!("{}:acp-test", factory.vendor_id());
        let (path, backend) = {
            let store = state.open_store().unwrap();
            (store.registry_path().unwrap(), store.kind())
        };
        *factory.interrupt_registry_probe.lock().unwrap() = Some((path.clone(), backend));
        *factory.active_turn.lock().unwrap() = Some("active-turn".into());

        check(
            request(
                &state,
                "POST",
                &format!("{SESSIONS}/{hosted_id}/interrupt"),
                None,
            ),
            200,
        );
        assert!(factory.interrupt_registry_probe.lock().unwrap().is_none());
        assert!(RegistryAuthorityGuard::acquire_for_bound_file(path, backend, true).is_ok());
    }

    #[tokio::test]
    async fn owner_can_cancel_only_exact_unsent_acp_items_without_forgetting_wire_receipts() {
        let (home, state, factory) =
            fixture_with_factory(FakeFactory::with_vendor(ANTIGRAVITY_VENDOR));
        let _ingress = WireIngress::start(&state).unwrap();
        check(
            request(&state, "PUT", SETTINGS, Some(json!({"acp_opt_in": true}))),
            200,
        );
        let response = spin_up(&state, &home, factory.vendor_id());
        assert!(
            matches!(response.status, 200 | 201),
            "{:?}",
            response.json_value()
        );
        let hosted_id = format!("{}:acp-test", factory.vendor_id());
        let binding = state.acp_driver(&hosted_id).unwrap().binding();
        let wire_id = format!("urn:uuid:{}", uuid::Uuid::now_v7());
        let input = || DirectPromptInput {
            queue_target: None,
            claude_terminal: false,
            claude_binding: None,
            intended_vendor: None,
            intended_codex_thread_id: None,
            codex_registration: None,
            persona: Some("acp-test".into()),
            prompt: "Wire prompt".into(),
            effective_body: "Wire prompt".into(),
            by: "same-peer".into(),
            attachments: Vec::new(),
        };
        let (item, _) = state
            .enqueue_acp_prompt(&hosted_id, &binding, input(), Some(&wire_id))
            .ok()
            .flatten()
            .expect("Wire prompt admission");
        let canonical = format!("{SESSIONS}/{hosted_id}/queue/{}", item.id);
        let alias = format!("{SESSIONS}/acp-test/queue/{}", item.id);
        assert_eq!(request(&state, "DELETE", &alias, None).status, 409);
        let peer = HubAuthority::Peer {
            agent: Some("same-peer".into()),
        };
        assert_eq!(
            handle_delete_queued_prompt(&state, &peer, &hosted_id, &item.id).status,
            403
        );

        for status in [
            QueuedDeliveryState::Sending,
            QueuedDeliveryState::Unconfirmed,
        ] {
            state
                .prompt_queues
                .lock()
                .unwrap()
                .queues
                .get_mut(&hosted_id)
                .unwrap()[0]
                .delivery_state = status;
            assert_eq!(request(&state, "DELETE", &canonical, None).status, 409);
            assert_eq!(state.session_queue(&hosted_id)[0].delivery_state, status);
        }
        {
            let mut queue = state.prompt_queues.lock().unwrap();
            queue.queues.get_mut(&hosted_id).unwrap()[0].delivery_state =
                QueuedDeliveryState::Pending;
            queue.active_queue_sends.insert(hosted_id.clone());
        }
        assert_eq!(request(&state, "DELETE", &canonical, None).status, 409);
        state
            .prompt_queues
            .lock()
            .unwrap()
            .active_queue_sends
            .remove(&hosted_id);
        assert_eq!(
            check(request(&state, "DELETE", &canonical, None), 200)["status"],
            "cancelled"
        );
        assert!(state.session_queue(&hosted_id).is_empty());
        assert!(matches!(
            state.enqueue_acp_prompt(&hosted_id, &binding, input(), Some(&wire_id)),
            Ok(None)
        ));

        let (uncertain, _) = state
            .enqueue_acp_prompt(&hosted_id, &binding, input(), None)
            .ok()
            .flatten()
            .expect("uncertain prompt admission");
        let (pending, _) = state
            .enqueue_acp_prompt(&hosted_id, &binding, input(), None)
            .ok()
            .flatten()
            .expect("pending prompt admission");
        state
            .prompt_queues
            .lock()
            .unwrap()
            .queues
            .get_mut(&hosted_id)
            .unwrap()[0]
            .mark_unconfirmed();
        check(
            request(
                &state,
                "POST",
                &format!("{SESSIONS}/{hosted_id}/decommission"),
                Some(json!({"mode": "teardown"})),
            ),
            200,
        );
        let history = state.retired_acp_queue(&hosted_id);
        assert_eq!(history.len(), 2);
        assert!(history.iter().all(|item| item.retired_acp));

        let mut env = lifecycle_env(&state);
        env.spawn_runtime = false;
        let native: SpinUpRequest = serde_json::from_value(json!({
            "persona": "acp-test",
            "project": "test-project",
            "role": "assistant",
            "vendor": factory.vendor_id(),
            "cwd": home.path().canonicalize().unwrap(),
        }))
        .unwrap();
        lifecycle::spin_up(
            &*state.open_store().unwrap(),
            &env,
            &native,
            "owner",
            Caller::Owner,
        )
        .unwrap();
        assert!(state.acp_driver(&hosted_id).is_none());

        let no_history = format!("{SESSIONS}/{}:missing/queue", factory.vendor_id());
        assert_eq!(request(&state, "GET", &no_history, None).status, 409);
        let alias = format!("{SESSIONS}/acp-test.{}/queue", factory.vendor_id());
        assert_eq!(request(&state, "GET", &alias, None).status, 409);

        let retired_path = format!("{SESSIONS}/{hosted_id}/queue");
        let history = check(request(&state, "GET", &retired_path, None), 200);
        assert!(history.get("is_busy").is_none());
        assert!(history.get("in_flight_unconfirmed").is_none());
        assert_eq!(history["queue"][0]["id"], uncertain.id);
        assert_eq!(history["queue"][0]["delivery_state"], "unconfirmed");
        assert_eq!(history["queue"][1]["id"], pending.id);
        let refused = check(
            request(
                &state,
                "DELETE",
                &format!("{retired_path}/{}", uncertain.id),
                None,
            ),
            409,
        );
        assert_eq!(refused["refusal_reason"], "acp_prompt_not_cancellable");
        let cancelled = check(
            request(
                &state,
                "DELETE",
                &format!("{retired_path}/{}", pending.id),
                None,
            ),
            200,
        );
        assert!(cancelled.get("is_busy").is_none());
        assert!(cancelled.get("in_flight_unconfirmed").is_none());
        assert_eq!(cancelled["queue"].as_array().unwrap().len(), 1);
        assert_eq!(cancelled["queue"][0]["id"], uncertain.id);
        assert_eq!(cancelled["queue"][0]["delivery_state"], "unconfirmed");
        assert_eq!(cancelled["queue"][0]["retired_acp"], true);
    }

    #[tokio::test]
    async fn retired_acp_history_has_no_active_session_or_busy_state() {
        let (home, state, factory) = fixture();
        let _ingress = WireIngress::start(&state).unwrap();
        check(
            request(&state, "PUT", SETTINGS, Some(json!({"acp_opt_in": true}))),
            200,
        );
        let response = spin_up(&state, &home, factory.vendor_id());
        assert!(matches!(response.status, 200 | 201));
        let hosted_id = format!("{}:acp-test", factory.vendor_id());
        let session = format!("{SESSIONS}/{hosted_id}");
        let binding = state.acp_driver(&hosted_id).unwrap().binding();
        let record = lifecycle::find_hosted_session(&*state.open_store().unwrap(), &[&hosted_id])
            .unwrap()
            .unwrap();
        let (prompt, _) = state
            .enqueue_acp_prompt(
                &hosted_id,
                &binding,
                super::prompt_input(
                    &record,
                    "Keep this in the retired journal".into(),
                    "Keep this in the retired journal".into(),
                    "owner".into(),
                    Vec::new(),
                ),
                None,
            )
            .ok()
            .flatten()
            .unwrap();
        for _ in 0..2 {
            check(
                request(
                    &state,
                    "POST",
                    &format!("{session}/decommission"),
                    Some(json!({"mode": "teardown"})),
                ),
                200,
            );
        }

        let sessions = check(request(&state, "GET", SESSIONS, None), 200);
        assert!(
            sessions["sessions"]
                .as_array()
                .unwrap()
                .iter()
                .all(|row| row["id"] != hosted_id),
            "{sessions}",
        );
        let history = check(
            request(&state, "GET", &format!("{session}/queue"), None),
            200,
        );
        assert_eq!(history["session_id"], hosted_id);
        assert_eq!(history["queue"][0]["id"], prompt.id);
        assert_eq!(history["queue"][0]["retired_acp"], true);
        assert!(history.get("is_busy").is_none(), "{history}");
        assert!(history.get("in_flight_unconfirmed").is_none(), "{history}");
    }

    fn retired_acp_with_native_route(
        retired_vendor: &'static str,
        native: &str,
    ) -> (tempfile::TempDir, HubState, String) {
        use fl_core::agent::{AgentRole, RegisterAgentArgs};
        use fl_core::store::AgentRegistry;

        let (home, state, factory) = fixture_with_factory(FakeFactory::with_vendor(retired_vendor));
        let _ingress = WireIngress::start(&state).unwrap();
        check(
            request(&state, "PUT", SETTINGS, Some(json!({"acp_opt_in": true}))),
            200,
        );
        let response = spin_up(&state, &home, factory.vendor_id());
        assert!(matches!(response.status, 200 | 201));
        let hosted_id = format!("{}:acp-test", factory.vendor_id());
        let lifecycle_path = format!("{SESSIONS}/{hosted_id}/decommission");
        check(
            request(
                &state,
                "POST",
                &lifecycle_path,
                Some(json!({"mode": "teardown"})),
            ),
            200,
        );

        state
            .open_store()
            .unwrap()
            .register_agent(RegisterAgentArgs {
                display_name: "acp-test".into(),
                email: None,
                project: "test-project".into(),
                role: AgentRole::Assistant,
                extra_areas: vec![],
                create_area: false,
                replace: true,
                at: crate::stamp::now(),
                by: "owner".into(),
            })
            .unwrap();
        save_native_successor_route(&state.route_files().primary(), native);
        (home, state, hosted_id)
    }

    fn save_native_successor_route(path: &std::path::Path, native: &str) {
        let mut routes = RouteTable::default();
        routes.upsert_explicit(
            "acp-test",
            VendorRoute::Agy {
                conversation_id: native.into(),
                ls_pid: None,
                ls_address: None,
                csrf_token: None,
                agentapi_exe: None,
            },
            crate::stamp::now(),
        );
        routes.save(Some(path)).unwrap();
    }

    #[tokio::test]
    async fn retired_acp_does_not_shadow_a_registered_native_successor() {
        let native = "native-successor";
        let (_home, state, hosted_id) = retired_acp_with_native_route(ANTIGRAVITY_VENDOR, native);
        let lifecycle_path = format!("{SESSIONS}/{hosted_id}/decommission");

        let sessions = check(request(&state, "GET", SESSIONS, None), 200);
        let rows = sessions["sessions"].as_array().unwrap();
        assert!(!rows.iter().any(|row| row["id"] == hosted_id), "{sessions}");
        let row = rows
            .iter()
            .find(|row| row["id"] == native)
            .expect("Native route");
        assert_eq!(row["session_protocol"], "native");
        assert_eq!(row["source"], "route");

        let model = check(
            request(
                &state,
                "POST",
                &format!("{SESSIONS}/{native}/model"),
                Some(json!({"model": "gemini-3.1-pro-high"})),
            ),
            200,
        );
        assert_eq!(model["persisted"], false);
        let retired = lifecycle::find_hosted_session(&*state.open_store().unwrap(), &[&hosted_id])
            .unwrap()
            .unwrap();
        assert!(lifecycle::is_retired_acp(&retired));
        assert!(retired.model.is_none());

        state.mark_session_in_flight_released(native);
        let prompt = check(
            request(
                &state,
                "POST",
                &format!("{SESSIONS}/{hosted_id}/prompt"),
                Some(json!({"prompt": "Native successor prompt"})),
            ),
            200,
        );
        assert_eq!(prompt["session_id"], native);
        assert_eq!(prompt["queued"], true);

        let queue = check(
            request(
                &state,
                "GET",
                &format!("{SESSIONS}/{hosted_id}/queue"),
                None,
            ),
            200,
        );
        assert_eq!(queue["session_id"], native);
        assert_eq!(queue["queue"][0]["id"], prompt["prompt_id"]);
        assert_eq!(queue["is_busy"], true);

        let prepare = check(
            request(
                &state,
                "POST",
                &lifecycle_path,
                Some(json!({"mode": "prepare"})),
            ),
            200,
        );
        assert_eq!(prepare["session_id"], native);
        assert_eq!(prepare["handshake_dispatched"], false);
        assert!(state.session_queue(&hosted_id).is_empty());
        let native_queue = state.session_queue(native);
        assert_eq!(native_queue.len(), 2);
        assert_eq!(native_queue[0].id, prompt["prompt_id"]);
        let handshake = &native_queue[1];
        assert_eq!(handshake.session_id, native);
        assert_eq!(handshake.prompt, prepare["prompt"]);
        let binding = handshake.antigravity_target.as_ref().unwrap();
        assert_eq!(binding.session_id, native);
        assert_eq!(binding.persona.as_deref(), Some("acp-test"));
        let registration = binding.registration.as_ref().unwrap();
        assert_eq!(
            registration.route.session_identity().map(|(_, id)| id),
            Some(native),
        );
        let queue_after_prepare = check(
            request(
                &state,
                "GET",
                &format!("{SESSIONS}/{hosted_id}/queue"),
                None,
            ),
            200,
        );
        assert_eq!(queue_after_prepare["session_id"], native);
        assert_eq!(queue_after_prepare["queue"][1]["id"], handshake.id);
        assert!(state.acp_driver(&hosted_id).is_none());
        let teardown = check(
            request(
                &state,
                "POST",
                &lifecycle_path,
                Some(json!({"mode": "teardown"})),
            ),
            200,
        );
        assert_eq!(teardown["session_id"], native);
        assert_eq!(teardown["unregistered"], true);
    }

    #[tokio::test]
    async fn retired_acp_prepare_queues_on_unqualified_native_successor() {
        let native = "native-successor";
        for address in [native, "acp-test"] {
            let (_home, state, hosted_id) =
                retired_acp_with_native_route(ANTIGRAVITY_VENDOR, native);
            let prepare = check(
                request(
                    &state,
                    "POST",
                    &format!("{SESSIONS}/{address}/decommission"),
                    Some(json!({"mode": "prepare"})),
                ),
                200,
            );

            assert_eq!(prepare["session_id"], native);
            assert_eq!(prepare["handshake_dispatched"], false);
            assert!(state.session_queue(&hosted_id).is_empty(), "{address}");
            let queue = state.session_queue(native);
            let [handshake] = queue.as_slice() else {
                panic!("expected one Native handshake for {address}");
            };
            assert_eq!(handshake.prompt, prepare["prompt"]);
            let target = handshake.antigravity_target.as_ref().unwrap();
            assert_eq!(target.session_id, native);
            assert_eq!(target.persona.as_deref(), Some("acp-test"));
            assert_eq!(
                target
                    .registration
                    .as_ref()
                    .unwrap()
                    .route
                    .session_identity()
                    .map(|(_, id)| id),
                Some(native),
            );
        }
    }

    #[tokio::test]
    async fn retired_acp_allows_cross_vendor_native_lifecycle() {
        let native = "native-successor";
        for (path, body, status) in [
            (
                "decommission",
                json!({"mode": "prepare"}),
                "decommissioning",
            ),
            (
                "decommission",
                json!({"mode": "teardown"}),
                "decommissioned",
            ),
            (
                "remodel",
                json!({"mode": "prepare", "vendor": "grok", "hosted": false}),
                "decommissioning",
            ),
        ] {
            let (_home, state, hosted_id) = retired_acp_with_native_route("claude", native);
            let retired =
                lifecycle::get_hosted_session_record(&*state.open_store().unwrap(), &hosted_id)
                    .unwrap()
                    .unwrap();

            check(
                request(
                    &state,
                    "POST",
                    &format!("{SESSIONS}/{hosted_id}/decommission"),
                    Some(json!({"mode": "prepare"})),
                ),
                409,
            );
            let response = check(
                request(
                    &state,
                    "POST",
                    &format!("{SESSIONS}/{native}/{path}"),
                    Some(body),
                ),
                200,
            );
            assert_eq!(response["session_id"], native);
            assert_eq!(response["status"], status);

            let store = state.open_store().unwrap();
            assert_eq!(
                lifecycle::get_hosted_session_record(&*store, &hosted_id).unwrap(),
                Some(retired),
            );
            let successor = lifecycle::get_hosted_session_record(&*store, native)
                .unwrap()
                .unwrap();
            assert_eq!(
                successor.session_protocol,
                fl_core::SessionProtocolKind::Native
            );
            assert_eq!(successor.vendor, ANTIGRAVITY_VENDOR);
            assert_eq!(successor.status, status);
        }
    }

    #[tokio::test]
    async fn retired_acp_refuses_a_native_successor_in_another_personas_hosted_slot() {
        for (native, occupied) in [
            ("aaa-successor", "aaa-successor"),
            ("zzz-successor", "zzz-successor"),
            ("codex-other-test", "codex:other-test"),
        ] {
            let (_home, state, hosted_id) =
                retired_acp_with_native_route(ANTIGRAVITY_VENDOR, native);
            let (retired, foreign) = {
                let store = state.open_store().unwrap();
                let retired = lifecycle::get_hosted_session_record(&*store, &hosted_id)
                    .unwrap()
                    .unwrap();
                let foreign = lifecycle::HostedSessionRecord {
                    session_id: occupied.into(),
                    persona: "other-test".into(),
                    vendor: "codex".into(),
                    session_protocol: fl_core::SessionProtocolKind::Native,
                    status: lifecycle::STATUS_RUNNING.into(),
                    acp_session_id: None,
                    acp_generation: None,
                    acp_profile_fingerprint: None,
                    acp_assignment: None,
                    tombstone_ids: Vec::new(),
                    ..retired.clone()
                };
                lifecycle::persist_hosted_session(&*store, &foreign, "owner").unwrap();
                let direct = lifecycle::SessionTarget::resolve(
                    &*store,
                    &hosted_id,
                    Some((native.into(), Some("acp-test".into()))),
                );
                assert!(matches!(
                    direct,
                    Err(lifecycle::LifecycleError::Conflict(_))
                ));
                (retired, foreign)
            };

            state.mark_session_in_flight_released(native);
            check(
                request(
                    &state,
                    "POST",
                    &format!("{SESSIONS}/{hosted_id}/prompt"),
                    Some(json!({"prompt": "Do not enqueue on an occupied hosted slot"})),
                ),
                409,
            );
            assert!(state.session_queue(native).is_empty());

            let lifecycle_path = format!("{SESSIONS}/{hosted_id}/decommission");
            check(
                request(
                    &state,
                    "POST",
                    &lifecycle_path,
                    Some(json!({"mode": "prepare"})),
                ),
                409,
            );
            let response = check(
                request(
                    &state,
                    "POST",
                    &lifecycle_path,
                    Some(json!({"mode": "teardown"})),
                ),
                200,
            );
            assert_eq!(response["session_id"], hosted_id);
            assert_eq!(response["unregistered"], false);

            let store = state.open_store().unwrap();
            assert_eq!(
                lifecycle::get_hosted_session_record(&*store, &hosted_id).unwrap(),
                Some(retired),
            );
            assert_eq!(
                lifecycle::get_hosted_session_record(&*store, occupied).unwrap(),
                Some(foreign),
            );
            if occupied != native {
                assert!(
                    lifecycle::get_hosted_session_record(&*store, native)
                        .unwrap()
                        .is_none()
                );
            }
        }
    }

    #[tokio::test]
    async fn retired_acp_refuses_a_provisional_native_successor_alias() {
        let provisional = "agy:acp-test";
        let (_home, state, hosted_id) =
            retired_acp_with_native_route(ANTIGRAVITY_VENDOR, provisional);
        let lifecycle_path = format!("{SESSIONS}/{hosted_id}/decommission");
        let retired =
            lifecycle::get_hosted_session_record(&*state.open_store().unwrap(), &hosted_id)
                .unwrap()
                .unwrap();

        check(
            request(
                &state,
                "POST",
                &lifecycle_path,
                Some(json!({"mode": "prepare"})),
            ),
            409,
        );
        assert!(state.session_queue(&hosted_id).is_empty());
        assert!(state.session_queue(provisional).is_empty());

        let teardown = check(
            request(
                &state,
                "POST",
                &lifecycle_path,
                Some(json!({"mode": "teardown"})),
            ),
            200,
        );
        assert_eq!(teardown["session_id"], hosted_id);
        assert_eq!(teardown["unregistered"], false);

        let store = state.open_store().unwrap();
        assert_eq!(
            lifecycle::get_hosted_session_record(&*store, &hosted_id).unwrap(),
            Some(retired),
        );
        assert!(
            lifecycle::get_hosted_session_record(&*store, provisional)
                .unwrap()
                .is_none()
        );
    }

    #[tokio::test]
    async fn retired_acp_lifecycle_detects_a_successor_change_after_adoption() {
        let native = "native-successor";
        let (_home, state, hosted_id) = retired_acp_with_native_route(ANTIGRAVITY_VENDOR, native);
        let lifecycle_path = format!("{SESSIONS}/{hosted_id}/decommission");
        let prepare = json!({"mode": "prepare"});
        let first = check(
            request(&state, "POST", &lifecycle_path, Some(prepare.clone())),
            200,
        );
        assert_eq!(first["session_id"], native);

        let path = state.route_files().primary();
        super::super::BEFORE_LIFECYCLE_ARTIFACT_READ.with_borrow_mut(|slot| {
            *slot = Some(Box::new(move || {
                save_native_successor_route(&path, "second-native-successor");
            }));
        });
        let refused = check(request(&state, "POST", &lifecycle_path, Some(prepare)), 409);
        assert_eq!(
            refused["error"],
            "lifecycle discovery changed during selection"
        );
        assert!(
            lifecycle::get_hosted_session_record(
                &*state.open_store().unwrap(),
                "second-native-successor",
            )
            .unwrap()
            .is_none()
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn managed_wire_and_operator_share_fifo_and_interrupt_bypasses_it() {
        let (home, state, factory) = fixture();
        let _ingress = WireIngress::start(&state).unwrap();
        check(
            request(&state, "PUT", SETTINGS, Some(json!({"acp_opt_in": true}))),
            200,
        );
        let spin_up = spin_up(&state, &home, factory.vendor_id());
        assert!(
            matches!(spin_up.status, 200 | 201),
            "{:?}",
            spin_up.json_value()
        );
        assert_eq!(factory.launches.lock().unwrap().len(), 1);
        let hosted_id = format!("{}:acp-test", factory.vendor_id());
        let session_path = format!("{SESSIONS}/{hosted_id}");
        let sessions = check(request(&state, "GET", SESSIONS, None), 200);
        let rows = sessions["sessions"].as_array().unwrap();
        let row = rows.iter().find(|row| row["id"] == hosted_id).unwrap();
        assert_eq!(rows.iter().filter(|row| row["id"] == hosted_id).count(), 1);
        assert_eq!(row["status"], "active");
        assert_eq!(row["session_protocol"], "acp_v1_stdio");
        assert!(row["acp_session_id"].as_str().is_some());
        assert!(row["acp_generation"].as_u64().is_some());
        assert_eq!(row["acp_production_admitted"], false);
        assert!(row["operation_support"].is_object());
        assert_eq!(row["acp_operation_support"], row["operation_support"]);
        assert!(row["acp_config"].is_object());
        assert_eq!(row["pending_permissions_count"], 0);
        assert_eq!(row["acp_pending_permissions"], json!([]));

        let routes = RouteTable::read_writer_file(&state.route_files().primary())
            .unwrap()
            .unwrap();
        let route = routes.get("acp-test").unwrap().route.clone();
        let message = fl_core::mem::MemStore::default()
            .send_wire(SendWireArgs {
                id: None,
                sender_id: None,
                sender_name: "synthetic-sender".into(),
                sender_host: None,
                to: WireAddress::AgentName("acp-test".into()),
                kind: MessageKind::Mail,
                urgency: MessageUrgency::Normal,
                durable: false,
                subject: "Fixture".into(),
                body: "Wire prompt".into(),
                reply_to: None,
                thread_id: None,
                deadline_at: None,
                at: At::from_unix_millis(10),
            })
            .unwrap()
            .0;
        let message_id = message.id.to_string();

        *factory.active_turn.lock().unwrap() = Some("active-turn".into());
        let gate = Arc::new(Barrier::new(2));
        let operator_gate = gate.clone();
        let operator_state = state.clone();
        let prompt_path = format!("{session_path}/prompt");
        let operator = tokio::task::spawn_blocking(move || {
            operator_gate.wait();
            check(
                request(
                    &operator_state,
                    "POST",
                    &prompt_path,
                    Some(json!({"prompt":"Operator prompt"})),
                ),
                200,
            )
        });
        let worker_wire = tokio::task::spawn_blocking(move || {
            gate.wait();
            let mut wrong_generation = route.clone();
            let VendorRoute::HubManaged { generation, .. } = &mut wrong_generation else {
                panic!("expected a published managed route");
            };
            *generation += 1;
            assert!(dispatch_to_route_with_status(&wrong_generation, &message).is_err());
            let mut wrong_thread = route.clone();
            let VendorRoute::HubManaged {
                native_session_id, ..
            } = &mut wrong_thread
            else {
                panic!("expected a published managed route");
            };
            *native_session_id = "different-session".into();
            assert!(dispatch_to_route_with_status(&wrong_thread, &message).is_err());
            dispatch_to_route_with_status(&route, &message).unwrap();
            dispatch_to_route_with_status(&route, &message).unwrap();
        });
        let operator = operator.await.unwrap();
        worker_wire.await.unwrap();
        assert_eq!(operator["status"], "queued");
        let queue_path = format!("{session_path}/queue");
        let snapshot = check(request(&state, "GET", &queue_path, None), 200);
        let queue = snapshot["queue"].as_array().unwrap();
        assert_eq!(queue.len(), 2, "{queue:?}");
        assert_eq!(
            queue
                .iter()
                .filter(|item| item["source"] == "operator")
                .count(),
            1
        );
        let wire = queue.iter().find(|item| item["source"] == "wire").unwrap();
        assert_eq!(wire["wire_message_id"], message_id);
        assert!(
            queue.iter().all(|item| item["delivery_state"] == "pending"
                && item["acp_request_id"].as_str().is_some())
        );
        let admitted = state.session_queue(&hosted_id);
        assert!(admitted[0].admission_seq < admitted[1].admission_seq);
        assert_eq!(queue[0]["id"], admitted[0].id);
        assert_eq!(queue[1]["id"], admitted[1].id);

        let response = check(
            request(&state, "POST", &format!("{session_path}/interrupt"), None),
            200,
        );
        assert_eq!(response["turn_id"], "active-turn");
        assert_eq!(&*factory.interrupts.lock().unwrap(), &["active-turn"]);
        let current = check(request(&state, "GET", &queue_path, None), 200);
        assert_eq!(current["queue"], snapshot["queue"]);
        let clear = check(
            request(
                &state,
                "POST",
                &format!("{session_path}/clear"),
                Some(json!({"mode": "clear"})),
            ),
            409,
        );
        assert_eq!(clear["code"], "unsupported_operation");
        assert_eq!(clear["operation"], "reset");
        let bulk = format!("{SESSIONS}/bulk-action");
        for (action, operation) in [
            ("clear", "reset"),
            ("reforge", "reset"),
            ("compact", "compact"),
        ] {
            let result = check(
                request(&state, "POST", &bulk, Some(json!({"action":action}))),
                409,
            );
            assert_eq!(result["code"], "unsupported_operation");
            assert_eq!(result["operation"], operation);
        }
        assert_eq!(factory.launches.lock().unwrap().len(), 1);
    }

    type SyncGate = (std::sync::mpsc::Sender<()>, std::sync::mpsc::Receiver<()>);
    type OneShotAction = Box<dyn FnOnce() + Send>;

    #[derive(Default)]
    struct OneShotHook(std::sync::Mutex<Option<OneShotAction>>);

    impl std::fmt::Debug for OneShotHook {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("OneShotHook")
                .field("armed", &self.0.lock().unwrap().is_some())
                .finish()
        }
    }

    impl OneShotHook {
        fn arm(&self, hook: impl FnOnce() + Send + 'static) {
            *self.0.lock().unwrap() = Some(Box::new(hook));
        }

        fn fire(&self) {
            if let Some(hook) = self.0.lock().unwrap().take() {
                hook();
            }
        }
    }

    #[derive(Default)]
    struct NthBindingHook(std::sync::Mutex<Option<(usize, OneShotAction)>>);

    impl std::fmt::Debug for NthBindingHook {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            let remaining = self.0.lock().unwrap().as_ref().map(|(n, _)| *n);
            f.debug_struct("NthBindingHook")
                .field("remaining", &remaining)
                .finish()
        }
    }

    impl NthBindingHook {
        fn arm(&self, remaining_before_fire: usize, hook: impl FnOnce() + Send + 'static) {
            *self.0.lock().unwrap() = Some((remaining_before_fire, Box::new(hook)));
        }

        fn tick(&self) {
            let fire = {
                let mut guard = self.0.lock().unwrap();
                match guard.as_mut() {
                    Some((0, _)) => guard.take().map(|(_, hook)| hook),
                    Some((remaining, _)) => {
                        *remaining -= 1;
                        None
                    }
                    None => None,
                }
            };
            if let Some(hook) = fire {
                hook();
            }
        }
    }

    #[derive(Debug)]
    struct InteractiveControlDriver {
        vendor: &'static str,
        binding: fl_core::vendor_adapter::AdapterIdentityBinding,
        config: std::sync::Mutex<fl_core::vendor_adapter::InteractiveSessionConfig>,
        permissions: std::sync::Mutex<Vec<fl_core::vendor_adapter::InteractivePendingPermission>>,
        usage: std::sync::Mutex<Option<fl_core::vendor_adapter::InteractiveUsageSnapshot>>,
        readiness: std::sync::Mutex<fl_core::vendor_adapter::AdapterReadiness>,
        active_work_override: std::sync::Mutex<Option<bool>>,
        approval_tx: std::sync::Mutex<Option<std::sync::mpsc::Sender<()>>>,
        approval_rx: std::sync::Mutex<Option<std::sync::mpsc::Receiver<()>>>,
        post_approval_usage:
            std::sync::Mutex<Option<fl_core::vendor_adapter::InteractiveUsageSnapshot>>,
        pending_permissions_calls: std::sync::atomic::AtomicUsize,
        usage_snapshot_calls: std::sync::atomic::AtomicUsize,
        mutate_after_pending_read:
            std::sync::Mutex<Option<Vec<fl_core::vendor_adapter::InteractivePendingPermission>>>,
        mutate_after_usage_read:
            std::sync::Mutex<Option<Option<fl_core::vendor_adapter::InteractiveUsageSnapshot>>>,
        pending_read_gate: std::sync::Mutex<Option<SyncGate>>,
        set_model_gate: std::sync::Mutex<Option<SyncGate>>,
        set_mode_gate: std::sync::Mutex<Option<SyncGate>>,
        active_turn: std::sync::Mutex<Option<String>>,
        active_interrupt_target_override:
            std::sync::Mutex<Option<fl_core::vendor_adapter::ActiveInterruptTarget>>,
        hide_interrupt_target_while_in_progress: std::sync::atomic::AtomicBool,
        interrupt_in_progress: std::sync::atomic::AtomicUsize,
        interrupt_clears_permissions: std::sync::atomic::AtomicBool,
        interrupt_outcome_override:
            std::sync::Mutex<Option<fl_core::vendor_adapter::TurnDeliveryOutcome>>,
        interrupt_gate: std::sync::Mutex<Option<SyncGate>>,
        interrupt_calls: std::sync::atomic::AtomicUsize,
        last_interrupt_target:
            std::sync::Mutex<Option<fl_core::vendor_adapter::ActiveInterruptTarget>>,
        respond_outcome_override:
            std::sync::Mutex<Option<fl_core::vendor_adapter::TurnDeliveryOutcome>>,
        respond_disposition_override:
            std::sync::Mutex<Option<fl_core::vendor_adapter::PermissionWriteDisposition>>,
        respond_gate: std::sync::Mutex<Option<SyncGate>>,
        respond_calls: std::sync::atomic::AtomicUsize,
        set_thought_error: std::sync::Mutex<Option<String>>,
        delivered_prompts: std::sync::Mutex<Vec<String>>,
        deliver_outcome_override:
            std::sync::Mutex<Option<fl_core::vendor_adapter::TurnDeliveryOutcome>>,
        reconcile_outcome_override:
            std::sync::Mutex<Option<fl_core::vendor_adapter::TurnDeliveryOutcome>>,
        reconcile_calls: std::sync::atomic::AtomicUsize,
        close_calls: std::sync::atomic::AtomicUsize,
        observe_calls: std::sync::atomic::AtomicUsize,
        on_transcript_snapshot: OneShotHook,
        on_observe: OneShotHook,
        on_binding: NthBindingHook,
        fenced_on_unknown_permission: std::sync::atomic::AtomicBool,
        clear_pending_on_unknown: std::sync::atomic::AtomicBool,
        transcript_snapshot_override:
            std::sync::Mutex<Option<fl_core::vendor_adapter::InteractiveTranscriptSnapshot>>,
    }

    impl InteractiveControlDriver {
        fn new(
            vendor: &'static str,
            binding: fl_core::vendor_adapter::AdapterIdentityBinding,
            initial_permission: bool,
            block_for_approval: bool,
        ) -> Arc<Self> {
            use fl_core::vendor_adapter::{
                InteractiveConfigAxis, InteractiveConfigOption, InteractivePendingPermission,
                InteractiveSessionConfig, PermissionRequest,
            };
            let permissions = if initial_permission {
                vec![InteractivePendingPermission {
                    request: PermissionRequest {
                        binding: binding.clone(),
                        turn_id: "turn-init-1".into(),
                        request_id: "perm-init-1".into(),
                    },
                    tool_call_id: "tc-init-1".into(),
                    tool_name: Some("shell_exec".into()),
                    title: Some("Run check".into()),
                    allow_once_available: true,
                    deny_available: true,
                }]
            } else {
                Vec::new()
            };
            let (approval_tx, approval_rx) = if block_for_approval {
                let (tx, rx) = std::sync::mpsc::channel();
                (Some(tx), Some(rx))
            } else {
                (None, None)
            };
            Arc::new(Self {
                vendor,
                binding,
                config: std::sync::Mutex::new(InteractiveSessionConfig {
                    model: Some(InteractiveConfigAxis {
                        id: "model".into(),
                        name: "Model".into(),
                        current_value: "model-alpha".into(),
                        options: vec![
                            InteractiveConfigOption {
                                value: "model-alpha".into(),
                                name: "Model Alpha".into(),
                                description: None,
                            },
                            InteractiveConfigOption {
                                value: "model-beta".into(),
                                name: "Model Beta".into(),
                                description: None,
                            },
                            InteractiveConfigOption {
                                value: "model-gamma".into(),
                                name: "Model Gamma".into(),
                                description: None,
                            },
                        ],
                    }),
                    thought_level: Some(InteractiveConfigAxis {
                        id: "thought_level".into(),
                        name: "Thought Level".into(),
                        current_value: "medium".into(),
                        options: vec![
                            InteractiveConfigOption {
                                value: "low".into(),
                                name: "Low".into(),
                                description: None,
                            },
                            InteractiveConfigOption {
                                value: "medium".into(),
                                name: "Medium".into(),
                                description: None,
                            },
                            InteractiveConfigOption {
                                value: "high".into(),
                                name: "High".into(),
                                description: None,
                            },
                        ],
                    }),
                    mode: Some(InteractiveConfigAxis {
                        id: "mode".into(),
                        name: "Mode".into(),
                        current_value: "default".into(),
                        options: vec![
                            InteractiveConfigOption {
                                value: "plan".into(),
                                name: "Plan".into(),
                                description: None,
                            },
                            InteractiveConfigOption {
                                value: "default".into(),
                                name: "Default".into(),
                                description: None,
                            },
                            InteractiveConfigOption {
                                value: "auto".into(),
                                name: "Auto".into(),
                                description: None,
                            },
                        ],
                    }),
                    tier_name: Some("Standard".into()),
                }),
                permissions: std::sync::Mutex::new(permissions),
                usage: std::sync::Mutex::new(None),
                readiness: std::sync::Mutex::new(
                    fl_core::vendor_adapter::AdapterReadiness::ReadyIdle,
                ),
                active_work_override: std::sync::Mutex::new(None),
                approval_tx: std::sync::Mutex::new(approval_tx),
                approval_rx: std::sync::Mutex::new(approval_rx),
                post_approval_usage: std::sync::Mutex::new(None),
                pending_permissions_calls: std::sync::atomic::AtomicUsize::new(0),
                usage_snapshot_calls: std::sync::atomic::AtomicUsize::new(0),
                mutate_after_pending_read: std::sync::Mutex::new(None),
                mutate_after_usage_read: std::sync::Mutex::new(None),
                pending_read_gate: std::sync::Mutex::new(None),
                set_model_gate: std::sync::Mutex::new(None),
                set_mode_gate: std::sync::Mutex::new(None),
                active_turn: std::sync::Mutex::new(None),
                active_interrupt_target_override: std::sync::Mutex::new(None),
                hide_interrupt_target_while_in_progress: std::sync::atomic::AtomicBool::new(false),
                interrupt_in_progress: std::sync::atomic::AtomicUsize::new(0),
                interrupt_clears_permissions: std::sync::atomic::AtomicBool::new(false),
                interrupt_outcome_override: std::sync::Mutex::new(None),
                interrupt_gate: std::sync::Mutex::new(None),
                interrupt_calls: std::sync::atomic::AtomicUsize::new(0),
                last_interrupt_target: std::sync::Mutex::new(None),
                respond_outcome_override: std::sync::Mutex::new(None),
                respond_disposition_override: std::sync::Mutex::new(None),
                respond_gate: std::sync::Mutex::new(None),
                respond_calls: std::sync::atomic::AtomicUsize::new(0),
                set_thought_error: std::sync::Mutex::new(None),
                delivered_prompts: std::sync::Mutex::new(Vec::new()),
                deliver_outcome_override: std::sync::Mutex::new(None),
                reconcile_outcome_override: std::sync::Mutex::new(None),
                reconcile_calls: std::sync::atomic::AtomicUsize::new(0),
                close_calls: std::sync::atomic::AtomicUsize::new(0),
                observe_calls: std::sync::atomic::AtomicUsize::new(0),
                on_transcript_snapshot: OneShotHook::default(),
                on_observe: OneShotHook::default(),
                on_binding: NthBindingHook::default(),
                fenced_on_unknown_permission: std::sync::atomic::AtomicBool::new(false),
                clear_pending_on_unknown: std::sync::atomic::AtomicBool::new(false),
                transcript_snapshot_override: std::sync::Mutex::new(None),
            })
        }

        fn support() -> fl_core::vendor_adapter::InteractiveOperationSupport {
            use fl_core::vendor_adapter::InteractiveOperationCapability::{
                Supported, Unproven, Unsupported,
            };
            fl_core::vendor_adapter::InteractiveOperationSupport {
                approvals: Supported,
                interrupt: Supported,
                reset: Unsupported,
                compact: Unsupported,
                thread_identity: Supported,
                usage: Unproven,
            }
        }
    }

    impl Adapter for InteractiveControlDriver {
        fn vendor_id(&self) -> &'static str {
            self.vendor
        }
    }

    impl fl_core::vendor_adapter::SessionObserver for InteractiveControlDriver {
        fn observe(
            &self,
            binding: &fl_core::vendor_adapter::AdapterIdentityBinding,
            _: std::time::Duration,
        ) -> Result<
            fl_core::vendor_adapter::AdapterReadiness,
            fl_core::vendor_adapter::VendorAdapterError,
        > {
            assert_eq!(binding, &self.binding);
            self.observe_calls
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let readiness = *self.readiness.lock().unwrap();
            self.on_observe.fire();
            Ok(readiness)
        }
    }

    impl fl_core::vendor_adapter::TurnDelivery for InteractiveControlDriver {
        fn deliver(
            &self,
            _request: fl_core::vendor_adapter::TurnRequest<'_>,
            body: &str,
            _timeout: std::time::Duration,
        ) -> fl_core::vendor_adapter::TurnDeliveryOutcome {
            self.delivered_prompts.lock().unwrap().push(body.to_owned());
            if let Some(rx) = self.approval_rx.lock().unwrap().take() {
                if self
                    .fenced_on_unknown_permission
                    .load(std::sync::atomic::Ordering::SeqCst)
                {
                    *self.active_turn.lock().unwrap() = Some("turn-live-1".into());
                    *self.readiness.lock().unwrap() =
                        fl_core::vendor_adapter::AdapterReadiness::Busy;
                }
                self.permissions.lock().unwrap().push(
                    fl_core::vendor_adapter::InteractivePendingPermission {
                        request: fl_core::vendor_adapter::PermissionRequest {
                            binding: self.binding.clone(),
                            turn_id: "turn-live-1".into(),
                            request_id: "perm-live-1".into(),
                        },
                        tool_call_id: "tc-live-1".into(),
                        tool_name: Some("shell_exec".into()),
                        title: Some("Run verification".into()),
                        allow_once_available: true,
                        deny_available: true,
                    },
                );
                let _ = rx.recv_timeout(std::time::Duration::from_secs(10));
            }
            if let Some(usage) = self.post_approval_usage.lock().unwrap().take() {
                *self.usage.lock().unwrap() = Some(usage);
            }
            if let Some(override_outcome) = self.deliver_outcome_override.lock().unwrap().clone() {
                return override_outcome;
            }
            fl_core::vendor_adapter::TurnDeliveryOutcome::Accepted {
                turn_id: Some("turn-live-1".into()),
            }
        }
    }

    impl fl_core::vendor_adapter::TurnReconciliation for InteractiveControlDriver {
        fn reconcile(
            &self,
            _: fl_core::vendor_adapter::TurnRequest<'_>,
            _: std::time::Duration,
        ) -> fl_core::vendor_adapter::TurnDeliveryOutcome {
            self.reconcile_calls
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            if let Some(override_outcome) = self.reconcile_outcome_override.lock().unwrap().clone()
            {
                return override_outcome;
            }
            fl_core::vendor_adapter::TurnDeliveryOutcome::Accepted { turn_id: None }
        }
    }

    impl InteractiveControlDriver {
        fn execute_interrupt(
            &self,
            default_turn_id: Option<String>,
        ) -> fl_core::vendor_adapter::TurnDeliveryOutcome {
            struct InProgressGuard<'a>(&'a std::sync::atomic::AtomicUsize);
            impl Drop for InProgressGuard<'_> {
                fn drop(&mut self) {
                    self.0.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
                }
            }
            self.interrupt_in_progress
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let _in_progress = InProgressGuard(&self.interrupt_in_progress);
            self.interrupt_calls
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            if self
                .interrupt_clears_permissions
                .load(std::sync::atomic::Ordering::SeqCst)
            {
                self.permissions.lock().unwrap().clear();
            }
            let gate = self.interrupt_gate.lock().unwrap().take();
            if let Some((entered_tx, release_rx)) = gate {
                let _ = entered_tx.send(());
                let _ = release_rx.recv_timeout(std::time::Duration::from_secs(10));
            }
            if let Some(outcome) = self.interrupt_outcome_override.lock().unwrap().take() {
                return outcome;
            }
            fl_core::vendor_adapter::TurnDeliveryOutcome::Accepted {
                turn_id: default_turn_id,
            }
        }
    }

    impl fl_core::vendor_adapter::TurnInterrupt for InteractiveControlDriver {
        fn interrupt(
            &self,
            _: &fl_core::vendor_adapter::AdapterIdentityBinding,
            turn_id: &str,
            _: std::time::Duration,
        ) -> fl_core::vendor_adapter::TurnDeliveryOutcome {
            *self.last_interrupt_target.lock().unwrap() = Some(
                fl_core::vendor_adapter::ActiveInterruptTarget::VendorTurnId {
                    turn_id: turn_id.to_string(),
                    request_id: None,
                },
            );
            self.execute_interrupt(Some(turn_id.to_string()))
        }

        fn interrupt_target(
            &self,
            _: &fl_core::vendor_adapter::AdapterIdentityBinding,
            target: &fl_core::vendor_adapter::ActiveInterruptTarget,
            _: std::time::Duration,
        ) -> fl_core::vendor_adapter::TurnDeliveryOutcome {
            *self.last_interrupt_target.lock().unwrap() = Some(target.clone());
            self.execute_interrupt(target.vendor_turn_id().map(str::to_owned))
        }
    }

    impl fl_core::vendor_adapter::PermissionResponder for InteractiveControlDriver {
        fn respond(
            &self,
            response: fl_core::vendor_adapter::PermissionResponse,
            _: std::time::Duration,
        ) -> fl_core::vendor_adapter::TurnDeliveryOutcome {
            self.respond_calls
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let req_id = response.request().request_id.clone();
            let override_outcome = self.respond_outcome_override.lock().unwrap().clone();
            let remove_pending = self
                .fenced_on_unknown_permission
                .load(std::sync::atomic::Ordering::SeqCst)
                || self
                    .clear_pending_on_unknown
                    .load(std::sync::atomic::Ordering::SeqCst)
                || !matches!(
                    override_outcome,
                    Some(
                        fl_core::vendor_adapter::TurnDeliveryOutcome::OutcomeUnknown { .. }
                            | fl_core::vendor_adapter::TurnDeliveryOutcome::Rejected { .. }
                    )
                );
            let present = if remove_pending {
                let mut perms = self.permissions.lock().unwrap();
                let before = perms.len();
                // Match the production AcpSession::respond contract key.
                perms.retain(|p| p.request != *response.request());
                perms.len() < before
            } else {
                self.permissions
                    .lock()
                    .unwrap()
                    .iter()
                    .any(|p| p.request.request_id == req_id)
            };
            if !present && override_outcome.is_none() {
                return fl_core::vendor_adapter::TurnDeliveryOutcome::Rejected {
                    reason: format!("permission `{req_id}` is no longer pending"),
                };
            }
            let gate = self.respond_gate.lock().unwrap().take();
            if let Some((entered_tx, release_rx)) = gate {
                let _ = entered_tx.send(());
                let _ = release_rx.recv_timeout(std::time::Duration::from_secs(10));
            }
            if let Some(outcome) = override_outcome {
                if outcome.is_outcome_unknown()
                    && self
                        .fenced_on_unknown_permission
                        .load(std::sync::atomic::Ordering::SeqCst)
                {
                    *self.active_turn.lock().unwrap() = None;
                    *self.readiness.lock().unwrap() =
                        fl_core::vendor_adapter::AdapterReadiness::Busy;
                    if let Some(tx) = self.approval_tx.lock().unwrap().take() {
                        let _ = tx.send(());
                    }
                }
                return outcome;
            }
            if response.decision() == fl_core::vendor_adapter::PermissionDecision::AllowOnce
                && let Some(tx) = self.approval_tx.lock().unwrap().take()
            {
                let _ = tx.send(());
            }
            fl_core::vendor_adapter::TurnDeliveryOutcome::Accepted {
                turn_id: Some(response.request().turn_id.clone()),
            }
        }

        fn respond_with_disposition(
            &self,
            response: fl_core::vendor_adapter::PermissionResponse,
            timeout: std::time::Duration,
        ) -> fl_core::vendor_adapter::PermissionRespondResult {
            let disposition_override = *self.respond_disposition_override.lock().unwrap();
            let outcome = self.respond(response, timeout);
            let write_disposition = disposition_override.unwrap_or(match outcome {
                fl_core::vendor_adapter::TurnDeliveryOutcome::Rejected { .. } => {
                    fl_core::vendor_adapter::PermissionWriteDisposition::ProvedZeroBytesWritten
                }
                fl_core::vendor_adapter::TurnDeliveryOutcome::Accepted { .. }
                | fl_core::vendor_adapter::TurnDeliveryOutcome::OutcomeUnknown { .. } => {
                    fl_core::vendor_adapter::PermissionWriteDisposition::WrittenOrUnknown
                }
            });
            fl_core::vendor_adapter::PermissionRespondResult {
                outcome,
                write_disposition,
            }
        }
    }

    impl fl_core::vendor_adapter::InteractiveSessionDriver for InteractiveControlDriver {
        fn binding(&self) -> fl_core::vendor_adapter::AdapterIdentityBinding {
            self.on_binding.tick();
            self.binding.clone()
        }

        fn vendor_session_id(&self) -> String {
            self.binding.vendor_session_id.clone().unwrap_or_default()
        }

        fn active_turn_id(&self) -> Option<String> {
            self.active_turn.lock().unwrap().clone()
        }

        fn active_interrupt_target(
            &self,
        ) -> Option<fl_core::vendor_adapter::ActiveInterruptTarget> {
            if self
                .hide_interrupt_target_while_in_progress
                .load(std::sync::atomic::Ordering::SeqCst)
                && self
                    .interrupt_in_progress
                    .load(std::sync::atomic::Ordering::SeqCst)
                    > 0
            {
                return None;
            }
            if let Some(target) = self
                .active_interrupt_target_override
                .lock()
                .unwrap()
                .clone()
            {
                return Some(target);
            }
            self.active_turn_id().map(|turn_id| {
                fl_core::vendor_adapter::ActiveInterruptTarget::VendorTurnId {
                    turn_id,
                    request_id: None,
                }
            })
        }

        fn config(&self) -> fl_core::vendor_adapter::InteractiveSessionConfig {
            self.config.lock().unwrap().clone()
        }

        fn set_model(
            &self,
            model: &str,
            _: std::time::Duration,
        ) -> Result<
            fl_core::vendor_adapter::InteractiveSessionConfig,
            fl_core::vendor_adapter::VendorAdapterError,
        > {
            let snapshot = {
                let mut cfg = self.config.lock().unwrap();
                if let Some(axis) = cfg.model.as_mut() {
                    axis.current_value = model.to_string();
                }
                cfg.clone()
            };
            let gate = self.set_model_gate.lock().unwrap().take();
            if let Some((entered_tx, release_rx)) = gate {
                let _ = entered_tx.send(());
                let _ = release_rx.recv_timeout(std::time::Duration::from_secs(10));
            }
            Ok(snapshot)
        }

        fn set_thought_level(
            &self,
            level: &str,
            _: std::time::Duration,
        ) -> Result<
            fl_core::vendor_adapter::InteractiveSessionConfig,
            fl_core::vendor_adapter::VendorAdapterError,
        > {
            if let Some(reason) = self.set_thought_error.lock().unwrap().take() {
                return Err(fl_core::vendor_adapter::VendorAdapterError::Transport {
                    vendor: self.vendor.into(),
                    reason,
                });
            }
            let mut cfg = self.config.lock().unwrap();
            if let Some(axis) = cfg.thought_level.as_mut() {
                axis.current_value = level.to_string();
            }
            Ok(cfg.clone())
        }

        fn set_mode(
            &self,
            mode: &str,
            allow_escalation: bool,
            _: std::time::Duration,
        ) -> Result<
            fl_core::vendor_adapter::InteractiveSessionConfig,
            fl_core::vendor_adapter::VendorAdapterError,
        > {
            let gate = self.set_mode_gate.lock().unwrap().take();
            if let Some((entered_tx, release_rx)) = gate {
                let _ = entered_tx.send(());
                let _ = release_rx.recv_timeout(std::time::Duration::from_secs(10));
            }
            let mut cfg = self.config.lock().unwrap();
            if mode == "auto" && !allow_escalation {
                return Err(
                    fl_core::vendor_adapter::VendorAdapterError::PermissionRefused {
                        vendor: self.vendor.into(),
                        reason: "mode escalation requires confirmation".into(),
                    },
                );
            }
            if let Some(axis) = cfg.mode.as_mut() {
                axis.current_value = mode.to_string();
            }
            Ok(cfg.clone())
        }

        fn pending_permissions(
            &self,
        ) -> Vec<fl_core::vendor_adapter::InteractivePendingPermission> {
            self.pending_permissions_calls
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let snapshot = {
                let mut perms = self.permissions.lock().unwrap();
                let snapshot = perms.clone();
                if let Some(next) = self.mutate_after_pending_read.lock().unwrap().take() {
                    *perms = next;
                }
                snapshot
            };
            let gate = self.pending_read_gate.lock().unwrap().take();
            if let Some((entered_tx, release_rx)) = gate {
                let _ = entered_tx.send(());
                let _ = release_rx.recv_timeout(std::time::Duration::from_secs(10));
            }
            snapshot
        }

        fn usage_snapshot(&self) -> Option<fl_core::vendor_adapter::InteractiveUsageSnapshot> {
            self.usage_snapshot_calls
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let mut usage = self.usage.lock().unwrap();
            let snapshot = usage.clone();
            if let Some(next) = self.mutate_after_usage_read.lock().unwrap().take() {
                *usage = next;
            }
            snapshot
        }

        fn transcript_snapshot(&self) -> fl_core::vendor_adapter::InteractiveTranscriptSnapshot {
            self.on_transcript_snapshot.fire();
            if let Some(snapshot) = self.transcript_snapshot_override.lock().unwrap().clone() {
                return snapshot;
            }
            fl_core::vendor_adapter::InteractiveTranscriptSnapshot::unavailable(
                "source_not_available",
            )
            .with_binding(self.binding.clone())
        }

        fn operation_support(&self) -> fl_core::vendor_adapter::InteractiveOperationSupport {
            Self::support()
        }

        fn observe_activity(
            &self,
            binding: &fl_core::vendor_adapter::AdapterIdentityBinding,
            timeout: std::time::Duration,
        ) -> Result<
            fl_core::vendor_adapter::InteractiveActivitySnapshot,
            fl_core::vendor_adapter::VendorAdapterError,
        > {
            use fl_core::vendor_adapter::SessionObserver;
            let readiness = self.observe(binding, timeout)?;
            let active_work = *self.active_work_override.lock().unwrap();
            Ok(fl_core::vendor_adapter::InteractiveActivitySnapshot {
                readiness,
                active_work,
            })
        }

        fn close_session(
            &self,
            _: std::time::Duration,
        ) -> Result<(), fl_core::vendor_adapter::VendorAdapterError> {
            self.close_calls
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Ok(())
        }
    }

    #[derive(Debug)]
    struct InteractiveControlFactory {
        vendor: &'static str,
        initial_permission: bool,
        block_for_approval: bool,
        allow_resume: std::sync::Mutex<bool>,
        resumes: std::sync::Mutex<Vec<fl_core::vendor_adapter::InteractiveResumeRequest>>,
        drivers: std::sync::Mutex<Vec<Arc<InteractiveControlDriver>>>,
    }

    impl InteractiveControlFactory {
        fn new(initial_permission: bool, block_for_approval: bool) -> Arc<Self> {
            Self::with_vendor(
                FakeFactory::default().vendor_id(),
                initial_permission,
                block_for_approval,
            )
        }

        fn with_vendor(
            vendor: &'static str,
            initial_permission: bool,
            block_for_approval: bool,
        ) -> Arc<Self> {
            Arc::new(Self {
                vendor,
                initial_permission,
                block_for_approval,
                allow_resume: std::sync::Mutex::new(false),
                resumes: std::sync::Mutex::new(Vec::new()),
                drivers: std::sync::Mutex::new(Vec::new()),
            })
        }

        fn latest_driver(&self) -> Arc<InteractiveControlDriver> {
            self.drivers.lock().unwrap().last().unwrap().clone()
        }
    }

    impl Adapter for InteractiveControlFactory {
        fn vendor_id(&self) -> &'static str {
            self.vendor
        }
    }

    impl fl_core::vendor_adapter::InteractiveSessionFactory for InteractiveControlFactory {
        fn launch(
            &self,
            request: &fl_core::vendor_adapter::InteractiveLaunchRequest,
            _: std::time::Duration,
        ) -> Result<
            Arc<dyn fl_core::vendor_adapter::InteractiveSessionDriver>,
            fl_core::vendor_adapter::VendorAdapterError,
        > {
            let mut drivers = self.drivers.lock().unwrap();
            let native_id = format!("live-acp-native-{}", drivers.len() + 1);
            let binding = request.binding.clone().with_vendor_session_id(native_id);
            let driver = InteractiveControlDriver::new(
                self.vendor,
                binding,
                self.initial_permission,
                self.block_for_approval,
            );
            drivers.push(driver.clone());
            Ok(driver)
        }

        fn resume(
            &self,
            request: &fl_core::vendor_adapter::InteractiveResumeRequest,
            _: std::time::Duration,
        ) -> Result<
            Arc<dyn fl_core::vendor_adapter::InteractiveSessionDriver>,
            fl_core::vendor_adapter::VendorAdapterError,
        > {
            self.resumes.lock().unwrap().push(request.clone());
            if !*self.allow_resume.lock().unwrap() {
                return Err(fl_core::vendor_adapter::VendorAdapterError::Transport {
                    vendor: self.vendor.into(),
                    reason: "synthetic resume refusal".into(),
                });
            }
            let mut drivers = self.drivers.lock().unwrap();
            let driver = InteractiveControlDriver::new(
                self.vendor,
                request.request.binding.clone(),
                false,
                false,
            );
            drivers.push(driver.clone());
            Ok(driver)
        }

        fn operation_support(&self) -> fl_core::vendor_adapter::InteractiveOperationSupport {
            InteractiveControlDriver::support()
        }
    }

    fn interactive_fixture(
        initial_permission: bool,
        block_for_approval: bool,
    ) -> (tempfile::TempDir, HubState, Arc<InteractiveControlFactory>) {
        let home = tempfile::tempdir().unwrap();
        std::fs::set_permissions(home.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let state = HubState::new(crate::HubServerConfig {
            repo_root: home.path().into(),
            store_path: home.path().join("store.redb"),
            home_override: Some(home.path().into()),
            owner_token: Some("owner-token".into()),
            peer_token: Some("peer-token".into()),
            ..Default::default()
        });
        let factory = InteractiveControlFactory::new(initial_permission, block_for_approval);
        state
            .acp_sessions
            .registry
            .register(InteractiveSessionProtocol::AcpV1Stdio, factory.clone());
        (home, state, factory)
    }

    fn peer_request(
        state: &HubState,
        method: &str,
        path: &str,
        body: Option<Value>,
    ) -> HttpResponse {
        let mut request =
            HttpRequest::new(method, path).with_header("Authorization", "Bearer peer-token");
        if let Some(body) = body {
            request = request.with_json_body(&body);
        }
        handle_http_request(state, &request)
    }

    #[tokio::test]
    async fn live_acp_controls_sessions_parity_and_model_route_work_without_test_override() {
        let (home, state, factory) = interactive_fixture(true, false);
        let _ingress = WireIngress::start(&state).unwrap();
        check(
            request(&state, "PUT", SETTINGS, Some(json!({"acp_opt_in": true}))),
            200,
        );
        let response = spin_up(&state, &home, factory.vendor_id());
        assert!(
            matches!(response.status, 200 | 201),
            "{:?}",
            response.json_value()
        );
        let hosted_id = format!("{}:acp-test", factory.vendor_id());
        let driver = factory.latest_driver();
        let native_id = driver.vendor_session_id();

        // Add a sibling native route so GET /api/v1/sessions exercises both Native and ACP parity.
        let mut routes = RouteTable::read_writer_file(&state.route_files().primary())
            .unwrap()
            .unwrap();
        routes.upsert_explicit(
            "native-peer",
            VendorRoute::Agy {
                conversation_id: "native-conv-1".into(),
                ls_pid: None,
                ls_address: None,
                csrf_token: None,
                agentapi_exe: None,
            },
            crate::stamp::now(),
        );
        routes.save(Some(&state.route_files().primary())).unwrap();

        let mut ws_rx = state.subscribe();

        // 1. GET /api/v1/sessions emits both Phase 2B and Phase 2C fields cleanly.
        let sessions = check(request(&state, "GET", SESSIONS, None), 200);
        let rows = sessions["sessions"].as_array().unwrap();
        let acp_row = rows.iter().find(|r| r["id"] == hosted_id).unwrap();
        assert_eq!(acp_row["operation_support"]["reset"], "unsupported");
        assert_eq!(acp_row["operation_support"]["compact"], "unsupported");
        assert_eq!(
            acp_row["acp_operation_support"],
            acp_row["operation_support"]
        );
        assert_eq!(acp_row["pending_permissions_count"], 1);
        assert_eq!(
            acp_row["acp_pending_permissions"].as_array().unwrap().len(),
            1
        );
        assert_eq!(
            acp_row["acp_pending_permissions"][0]["request"]["request_id"],
            "perm-init-1"
        );
        let native_row = rows.iter().find(|r| r["id"] == "native-conv-1").unwrap();
        assert!(native_row["operation_support"].is_null());
        assert!(native_row["acp_operation_support"].is_null());
        assert_eq!(native_row["pending_permissions_count"], 0);
        assert_eq!(native_row["acp_pending_permissions"], json!([]));

        // sessions_view synced the initial pending permission once; drain it.
        let init_perm_frame = ws_rx.try_recv().expect("initial acp.permission_requested");
        assert_eq!(init_perm_frame.channel, crate::ws::ACP_WS_CHANNEL);
        assert_eq!(
            init_perm_frame.event,
            crate::ws::ACP_EVENT_PERMISSION_REQUESTED
        );
        assert_eq!(init_perm_frame.data["session_id"], hosted_id);

        // 2. acp_controls_api resolves live driver WITHOUT TestAcpDrivers and normalizes aliases.
        use crate::acp_controls_api::AcpDriverLookup;
        assert!(state.lookup_driver(&hosted_id).is_some());
        assert!(state.lookup_driver("acp-test").is_some());
        assert!(state.lookup_driver(&native_id).is_some());
        let perms = check(
            peer_request(
                &state,
                "GET",
                &format!("{SESSIONS}/acp-test/permissions"),
                None,
            ),
            200,
        );
        assert_eq!(perms["session_id"], hosted_id);
        assert_eq!(perms["permissions"].as_array().unwrap().len(), 1);
        assert!(
            ws_rx.try_recv().is_err(),
            "already-announced permission must not be broadcast twice"
        );

        let cfg = check(
            peer_request(
                &state,
                "GET",
                &format!("{SESSIONS}/{native_id}/acp/config"),
                None,
            ),
            200,
        );
        assert_eq!(cfg["session_id"], hosted_id);
        assert_eq!(cfg["config"]["model"]["current_value"], "model-alpha");
        assert_eq!(cfg["operation_support"]["reset"], "unsupported");

        // POST /acp/model via alias normalizes canonical session_id and persists model.
        let acp_model = check(
            request(
                &state,
                "POST",
                &format!("{SESSIONS}/acp-test/acp/model"),
                Some(json!({"model": "model-beta"})),
            ),
            200,
        );
        assert_eq!(acp_model["session_id"], hosted_id);
        assert_eq!(acp_model["config"]["model"]["current_value"], "model-beta");
        let cfg_frame = ws_rx
            .try_recv()
            .expect("acp.config_updated from /acp/model");
        assert_eq!(cfg_frame.event, crate::ws::ACP_EVENT_CONFIG_UPDATED);
        assert_eq!(cfg_frame.data["session_id"], hosted_id);
        assert_eq!(
            cfg_frame.data["config"]["model"]["current_value"],
            "model-beta"
        );

        // POST /acp/mode enforces escalation confirmation and normalizes session_id.
        let refused_mode = check(
            request(
                &state,
                "POST",
                &format!("{SESSIONS}/acp-test/acp/mode"),
                Some(json!({"mode": "auto"})),
            ),
            409,
        );
        assert_eq!(refused_mode["code"], "escalation_confirmation_required");
        let confirmed_mode = check(
            request(
                &state,
                "POST",
                &format!("{SESSIONS}/acp-test/acp/mode"),
                Some(json!({"mode": "auto", "confirm_escalation": true})),
            ),
            200,
        );
        assert_eq!(confirmed_mode["session_id"], hosted_id);
        assert_eq!(confirmed_mode["config"]["mode"]["current_value"], "auto");
        let mode_frame = ws_rx.try_recv().expect("acp.config_updated from /acp/mode");
        assert_eq!(mode_frame.event, crate::ws::ACP_EVENT_CONFIG_UPDATED);
        assert_eq!(mode_frame.data["session_id"], hosted_id);

        // 3. Core POST /api/v1/sessions/:id/model delegates to validated ACP driver path.
        assert_eq!(
            peer_request(
                &state,
                "POST",
                &format!("{SESSIONS}/{hosted_id}/model"),
                Some(json!({"model": "model-alpha"})),
            )
            .status,
            403
        );
        let unadvertised = check(
            request(
                &state,
                "POST",
                &format!("{SESSIONS}/{hosted_id}/model"),
                Some(json!({"model": "not-advertised"})),
            ),
            400,
        );
        assert_eq!(unadvertised["code"], "unadvertised_model");
        let unadvertised_level = check(
            request(
                &state,
                "POST",
                &format!("{SESSIONS}/{hosted_id}/model"),
                Some(json!({"thinking_level": "extreme"})),
            ),
            400,
        );
        assert_eq!(unadvertised_level["code"], "unadvertised_thinking_level");

        let switched = check(
            request(
                &state,
                "POST",
                &format!("{SESSIONS}/acp-test/model"),
                Some(json!({"model": "model-alpha", "thinking_level": "high"})),
            ),
            200,
        );
        assert_eq!(switched["session_id"], hosted_id);
        assert_eq!(switched["config"]["model"]["current_value"], "model-alpha");
        assert_eq!(switched["config"]["thought_level"]["current_value"], "high");
        let model_frame = ws_rx.try_recv().expect("acp.config_updated from /model");
        assert_eq!(model_frame.event, crate::ws::ACP_EVENT_CONFIG_UPDATED);
        assert_eq!(model_frame.data["session_id"], hosted_id);
        assert_eq!(
            model_frame.data["config"]["model"]["current_value"],
            "model-alpha"
        );
        assert_eq!(
            model_frame.data["config"]["thought_level"]["current_value"],
            "high"
        );

        // Store and GET /api/v1/sessions reflect the persisted model and thinking_level.
        let sessions_after = check(request(&state, "GET", SESSIONS, None), 200);
        let row_after = sessions_after["sessions"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["id"] == hosted_id)
            .unwrap();
        assert_eq!(row_after["model"], "model-alpha");
        assert_eq!(row_after["thinking_level"], "high");

        // POST /permissions/:id/respond via alias resolves and normalizes session_id.
        let responded = check(
            request(
                &state,
                "POST",
                &format!("{SESSIONS}/acp-test/permissions/perm-init-1/respond"),
                Some(json!({"decision": "allow_once"})),
            ),
            200,
        );
        assert_eq!(responded["session_id"], hosted_id);
        assert_eq!(responded["outcome"], "confirmed");
        let resolved_frame = ws_rx.try_recv().expect("acp.permission_resolved");
        assert_eq!(
            resolved_frame.event,
            crate::ws::ACP_EVENT_PERMISSION_RESOLVED
        );
        assert_eq!(resolved_frame.data["session_id"], hosted_id);
        assert_eq!(resolved_frame.data["permission_id"], "perm-init-1");
        assert_eq!(resolved_frame.data["outcome"], "confirmed");

        // 4. Stopped ACP session returns 404 on control routes and 409 unavailable on /model.
        *driver.readiness.lock().unwrap() = fl_core::vendor_adapter::AdapterReadiness::Exited;
        lifecycle::reconcile_and_respawn_hosted_sessions_in_hub(&state).unwrap();
        assert!(state.lookup_driver(&hosted_id).is_none());
        assert!(state.lookup_driver("acp-test").is_none());
        for (method, path, body) in [
            ("GET", format!("{SESSIONS}/{hosted_id}/permissions"), None),
            ("GET", format!("{SESSIONS}/{hosted_id}/acp/config"), None),
            (
                "POST",
                format!("{SESSIONS}/{hosted_id}/acp/model"),
                Some(json!({"model": "model-beta"})),
            ),
            (
                "POST",
                format!("{SESSIONS}/{hosted_id}/acp/mode"),
                Some(json!({"mode": "plan"})),
            ),
        ] {
            let resp = check(request(&state, method, &path, body), 404);
            assert_eq!(resp["code"], "acp_session_not_found", "{path}");
        }
        let stopped_model = check(
            request(
                &state,
                "POST",
                &format!("{SESSIONS}/{hosted_id}/model"),
                Some(json!({"model": "model-beta"})),
            ),
            409,
        );
        assert_eq!(stopped_model["refusal_reason"], "acp_session_unavailable");

        // 5. Retired/decommissioned ACP session is unreachable through control routes (404).
        check(
            request(
                &state,
                "POST",
                &format!("{SESSIONS}/{hosted_id}/decommission"),
                Some(json!({"mode": "teardown"})),
            ),
            200,
        );
        assert_eq!(
            request(
                &state,
                "GET",
                &format!("{SESSIONS}/{hosted_id}/permissions"),
                None
            )
            .status,
            404
        );
        assert_eq!(
            request(
                &state,
                "GET",
                &format!("{SESSIONS}/{hosted_id}/acp/config"),
                None
            )
            .status,
            404
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn in_flight_acp_delivery_streams_permission_request_approval_and_usage_over_ws() {
        let (home, state, factory) = interactive_fixture(false, true);
        let _ingress = WireIngress::start(&state).unwrap();
        check(
            request(&state, "PUT", SETTINGS, Some(json!({"acp_opt_in": true}))),
            200,
        );
        let response = spin_up(&state, &home, factory.vendor_id());
        assert!(
            matches!(response.status, 200 | 201),
            "{:?}",
            response.json_value()
        );
        let hosted_id = format!("{}:acp-test", factory.vendor_id());
        let driver = factory.latest_driver();
        *driver.post_approval_usage.lock().unwrap() =
            Some(fl_core::vendor_adapter::InteractiveUsageSnapshot {
                used_tokens: None,
                context_window_tokens: None,
                input_tokens: Some(1_200),
                output_tokens: Some(350),
                cached_read_tokens: Some(100),
                cached_write_tokens: Some(450),
                thought_tokens: None,
                total_tokens: Some(1_550),
            });

        let mut ws_rx = state.subscribe();

        // Enqueue prompt; AcpDrainClaim starts deliver() and blocks waiting on permission approval.
        check(
            request(
                &state,
                "POST",
                &format!("{SESSIONS}/{hosted_id}/prompt"),
                Some(json!({"prompt": "Run check"})),
            ),
            200,
        );

        // Watcher thread must broadcast acp.permission_requested in real time while deliver() blocks.
        let perm_requested = tokio::time::timeout(std::time::Duration::from_secs(5), async {
            loop {
                let frame = ws_rx.recv().await.unwrap();
                if frame.event == crate::ws::ACP_EVENT_PERMISSION_REQUESTED {
                    break frame;
                }
            }
        })
        .await
        .expect("timed out waiting for real-time acp.permission_requested");
        assert_eq!(perm_requested.channel, crate::ws::ACP_WS_CHANNEL);
        assert_eq!(perm_requested.data["session_id"], hosted_id);
        assert_eq!(
            perm_requested.data["permission"]["request"]["request_id"],
            "perm-live-1"
        );

        // Wait across multiple watcher ticks + explicit GETs: permission must NOT be broadcast again.
        tokio::time::sleep(std::time::Duration::from_millis(160)).await;
        let sessions = check(request(&state, "GET", SESSIONS, None), 200);
        let row = sessions["sessions"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["id"] == hosted_id)
            .unwrap();
        assert_eq!(row["pending_permissions_count"], 1);
        assert_eq!(row["acp_pending_permissions"].as_array().unwrap().len(), 1);
        check(
            request(
                &state,
                "GET",
                &format!("{SESSIONS}/{hosted_id}/permissions"),
                None,
            ),
            200,
        );
        while let Ok(frame) = ws_rx.try_recv() {
            assert_ne!(
                frame.event,
                crate::ws::ACP_EVENT_PERMISSION_REQUESTED,
                "duplicate acp.permission_requested must never be broadcast"
            );
        }

        // Approving with allow_once unblocks deliver(), broadcasts acp.permission_resolved, and
        // completion broadcasts acp.usage_updated with nullable context + cached_write_tokens.
        let respond = check(
            request(
                &state,
                "POST",
                &format!("{SESSIONS}/{hosted_id}/permissions/perm-live-1/respond"),
                Some(json!({"decision": "allow_once"})),
            ),
            200,
        );
        assert_eq!(respond["outcome"], "confirmed");

        let mut saw_resolved = false;
        let mut saw_usage = None;
        let mut saw_prompt_sent = false;
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            while !(saw_resolved && saw_usage.is_some() && saw_prompt_sent) {
                let frame = ws_rx.recv().await.unwrap();
                match frame.event.as_str() {
                    crate::ws::ACP_EVENT_PERMISSION_RESOLVED => {
                        assert_eq!(frame.data["session_id"], hosted_id);
                        assert_eq!(frame.data["permission_id"], "perm-live-1");
                        assert_eq!(frame.data["outcome"], "confirmed");
                        saw_resolved = true;
                    }
                    crate::ws::ACP_EVENT_USAGE_UPDATED => {
                        assert_eq!(frame.channel, crate::ws::ACP_WS_CHANNEL);
                        assert_eq!(frame.data["session_id"], hosted_id);
                        saw_usage = Some(frame.data["usage"].clone());
                    }
                    "prompt_sent" => {
                        saw_prompt_sent = true;
                    }
                    crate::ws::ACP_EVENT_PERMISSION_REQUESTED => {
                        panic!("unexpected duplicate acp.permission_requested: {frame:?}");
                    }
                    _ => {}
                }
            }
        })
        .await
        .expect("timed out waiting for permission_resolved, usage_updated, and prompt_sent");

        let usage = saw_usage.unwrap();
        assert!(usage.get("used_tokens").is_none());
        assert!(usage.get("context_window_tokens").is_none());
        assert_eq!(usage["cached_write_tokens"], 450);
        assert_eq!(usage["total_tokens"], 1_550);

        // Polling config again when usage is unchanged must not emit a duplicate usage frame.
        check(
            request(
                &state,
                "GET",
                &format!("{SESSIONS}/{hosted_id}/acp/config"),
                None,
            ),
            200,
        );
        while let Ok(frame) = ws_rx.try_recv() {
            assert_ne!(
                frame.event,
                crate::ws::ACP_EVENT_USAGE_UPDATED,
                "unchanged usage must not re-broadcast acp.usage_updated"
            );
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn replaced_acp_driver_cannot_overwrite_model_or_broadcast_stale_config_updated() {
        let (home, state, factory) = interactive_fixture(true, false);
        *factory.allow_resume.lock().unwrap() = true;
        let _ingress = WireIngress::start(&state).unwrap();
        check(
            request(&state, "PUT", SETTINGS, Some(json!({"acp_opt_in": true}))),
            200,
        );
        let response = spin_up(&state, &home, factory.vendor_id());
        assert!(
            matches!(response.status, 200 | 201),
            "{:?}",
            response.json_value()
        );
        let hosted_id = format!("{}:acp-test", factory.vendor_id());
        let d1 = factory.latest_driver();

        // 1. Start an in-flight POST /acp/model on D1 and pause inside D1.set_model().
        //    Because live controls now hold shared RegistryAuthorityGuard through mutation,
        //    persistence, and WS publish, a concurrent restart is fenced with 409 Conflict.
        let (entered_tx, entered_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        *d1.set_model_gate.lock().unwrap() = Some((entered_tx, release_rx));

        let d1_state = state.clone();
        let d1_path = format!("{SESSIONS}/{hosted_id}/acp/model");
        let d1_thread = std::thread::spawn(move || {
            check(
                request(
                    &d1_state,
                    "POST",
                    &d1_path,
                    Some(json!({"model": "model-beta"})),
                ),
                200,
            )
        });
        entered_rx
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("D1 should enter set_model");

        let fenced_restart = request(
            &state,
            "POST",
            &format!("/api/v1/hosted-sessions/{hosted_id}/restart"),
            None,
        );
        assert_eq!(
            fenced_restart.status, 409,
            "restart must be fenced while live ACP model control holds shared registry authority"
        );
        release_tx.send(()).unwrap();
        let _ = d1_thread.join().unwrap();

        // 2. Now restart the hosted ACP session via resume_acp_fenced, replacing D1 with D2
        //    under the exact same session_id, acp_session_id, and acp_generation.
        check(
            request(
                &state,
                "POST",
                &format!("/api/v1/hosted-sessions/{hosted_id}/restart"),
                None,
            ),
            200,
        );
        let d2 = factory.latest_driver();
        assert!(!Arc::ptr_eq(&d1, &d2));
        assert_eq!(d1.binding(), d2.binding());

        // Set D2's model to model-gamma and confirm durable store reflects D2's model.
        check(
            request(
                &state,
                "POST",
                &format!("{SESSIONS}/{hosted_id}/model"),
                Some(json!({"model": "model-gamma"})),
            ),
            200,
        );
        {
            let store = state.open_store().unwrap();
            let saved = lifecycle::get_hosted_session_by_id(&*store, &hosted_id)
                .unwrap()
                .unwrap();
            assert_eq!(saved.model.as_deref(), Some("model-gamma"));
        }

        // 3. Invoking handle_post_acp_model_for_driver with stale replaced D1 fails closed with
        //    409 acp_session_unavailable, does not mutate D1, does not overwrite D2's persisted
        //    model, and broadcasts zero stale acp.config_updated frames.
        let mut ws_rx = state.subscribe();
        let stale_d1: Arc<dyn InteractiveSessionDriver> = d1.clone();
        let d1_before = d1.config();
        let stale_req = HttpRequest::new("POST", format!("{SESSIONS}/{hosted_id}/model"))
            .with_json_body(&json!({"model": "model-alpha"}));
        let stale_resp = crate::acp_controls_api::handle_post_acp_model_for_driver(
            &state,
            &HubAuthority::Owner {
                login: "owner".into(),
            },
            &hosted_id,
            &stale_d1,
            &stale_req,
        );
        assert_eq!(stale_resp.status, 409);
        assert_eq!(
            stale_resp.json_value().unwrap()["refusal_reason"],
            "acp_session_unavailable"
        );
        assert_eq!(d1.config(), d1_before);
        {
            let store = state.open_store().unwrap();
            let saved = lifecycle::get_hosted_session_by_id(&*store, &hosted_id)
                .unwrap()
                .unwrap();
            assert_eq!(
                saved.model.as_deref(),
                Some("model-gamma"),
                "replaced D1 must never overwrite D2's persisted model"
            );
        }
        while let Ok(frame) = ws_rx.try_recv() {
            assert_ne!(
                frame.event,
                crate::ws::ACP_EVENT_CONFIG_UPDATED,
                "replaced D1 must never broadcast stale acp.config_updated: {frame:?}"
            );
        }

        // 4. Verify POST /acp/mode also holds shared registry authority during driver.set_mode()
        //    and replaced D2 cannot publish WS events after restart installs D3.
        let (mode_entered_tx, mode_entered_rx) = std::sync::mpsc::channel();
        let (mode_release_tx, mode_release_rx) = std::sync::mpsc::channel();
        *d2.set_mode_gate.lock().unwrap() = Some((mode_entered_tx, mode_release_rx));

        let d2_state = state.clone();
        let d2_mode_path = format!("{SESSIONS}/{hosted_id}/acp/mode");
        let d2_mode_thread = std::thread::spawn(move || {
            check(
                request(
                    &d2_state,
                    "POST",
                    &d2_mode_path,
                    Some(json!({"mode": "plan"})),
                ),
                200,
            )
        });
        mode_entered_rx
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("D2 should enter set_mode");

        assert_eq!(
            request(
                &state,
                "POST",
                &format!("/api/v1/hosted-sessions/{hosted_id}/restart"),
                None,
            )
            .status,
            409,
            "restart must be fenced while live ACP mode control holds shared registry authority"
        );
        mode_release_tx.send(()).unwrap();
        let _ = d2_mode_thread.join().unwrap();

        check(
            request(
                &state,
                "POST",
                &format!("/api/v1/hosted-sessions/{hosted_id}/restart"),
                None,
            ),
            200,
        );
        let d3 = factory.latest_driver();
        assert!(!Arc::ptr_eq(&d2, &d3));
        let stale_d2: Arc<dyn InteractiveSessionDriver> = d2.clone();
        let mut ws_rx = state.subscribe();
        assert!(
            !state.publish_acp_events_for_driver(&hosted_id, &stale_d2, || {
                crate::ws::broadcast_acp_config_updated(&state, &hosted_id, d2.config());
            }),
            "replaced D2 must never publish WS events"
        );
        assert!(ws_rx.try_recv().is_err());

        // 5. While an exclusive RegistryAuthorityGuard is held (e.g. concurrent lifecycle mutation),
        //    live D3 fails closed with 409 acp_session_unavailable on all live controls with ZERO
        //    driver mutations, store writes, or WS broadcasts.
        let (store_path, store_kind) = {
            let store = state.open_store().unwrap();
            (store.registry_path().unwrap(), store.kind())
        };
        let d3_before = d3.config();
        let _exclusive =
            RegistryAuthorityGuard::acquire_for_bound_file(store_path, store_kind, true).unwrap();
        let mut ws_rx = state.subscribe();
        for (path, body) in [
            (
                format!("{SESSIONS}/{hosted_id}/acp/model"),
                json!({"model": "model-beta"}),
            ),
            (
                format!("{SESSIONS}/{hosted_id}/model"),
                json!({"model": "model-beta"}),
            ),
            (
                format!("{SESSIONS}/{hosted_id}/acp/mode"),
                json!({"mode": "plan"}),
            ),
            (
                format!("{SESSIONS}/{hosted_id}/permissions/perm-init-1/respond"),
                json!({"decision": "deny"}),
            ),
        ] {
            let resp = check(request(&state, "POST", &path, Some(body)), 409);
            assert_eq!(resp["refusal_reason"], "acp_session_unavailable", "{path}");
        }
        assert_eq!(
            d3.config(),
            d3_before,
            "fenced controls must not mutate live driver"
        );
        {
            let store = state.open_store().unwrap();
            let saved = lifecycle::get_hosted_session_by_id(&*store, &hosted_id)
                .unwrap()
                .unwrap();
            assert_eq!(
                saved.model.as_deref(),
                Some("model-gamma"),
                "model persistence must respect exclusive RegistryAuthorityGuard"
            );
        }
        assert!(
            ws_rx.try_recv().is_err(),
            "fenced controls must not broadcast WS events"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn permissions_config_and_sessions_view_serve_synchronized_snapshot_without_stale_rebroadcast()
     {
        use std::sync::atomic::Ordering;

        let (home, state, factory) = interactive_fixture(true, false);
        *factory.allow_resume.lock().unwrap() = true;
        let _ingress = WireIngress::start(&state).unwrap();
        check(
            request(&state, "PUT", SETTINGS, Some(json!({"acp_opt_in": true}))),
            200,
        );
        let response = spin_up(&state, &home, factory.vendor_id());
        assert!(
            matches!(response.status, 200 | 201),
            "{:?}",
            response.json_value()
        );
        let hosted_id = format!("{}:acp-test", factory.vendor_id());
        let d1 = factory.latest_driver();
        let make_perm = |id: &str| fl_core::vendor_adapter::InteractivePendingPermission {
            request: fl_core::vendor_adapter::PermissionRequest {
                binding: d1.binding(),
                turn_id: "turn-sync".into(),
                request_id: id.into(),
            },
            tool_call_id: format!("tc-{id}"),
            tool_name: Some("shell_exec".into()),
            title: Some(format!("Approve {id}")),
            allow_once_available: true,
            deny_available: true,
        };
        let make_usage = |total: u64| fl_core::vendor_adapter::InteractiveUsageSnapshot {
            used_tokens: Some(total),
            context_window_tokens: Some(200_000),
            input_tokens: Some(total),
            output_tokens: Some(0),
            cached_read_tokens: None,
            cached_write_tokens: None,
            thought_tokens: None,
            total_tokens: Some(total),
        };

        // 1. GET /permissions calls pending_permissions() ONCE inside sync_acp_driver_events
        //    and returns that exact synchronized snapshot even if driver state mutates right after.
        let mut ws_rx = state.subscribe();
        d1.pending_permissions_calls.store(0, Ordering::SeqCst);
        *d1.mutate_after_pending_read.lock().unwrap() = Some(vec![make_perm("perm-mutated-later")]);
        let perms = check(
            request(
                &state,
                "GET",
                &format!("{SESSIONS}/{hosted_id}/permissions"),
                None,
            ),
            200,
        );
        assert_eq!(d1.pending_permissions_calls.load(Ordering::SeqCst), 1);
        assert_eq!(perms["permissions"].as_array().unwrap().len(), 1);
        assert_eq!(
            perms["permissions"][0]["request"]["request_id"],
            "perm-init-1"
        );
        let frame = ws_rx.try_recv().expect("synced acp.permission_requested");
        assert_eq!(frame.event, crate::ws::ACP_EVENT_PERMISSION_REQUESTED);
        assert_eq!(
            frame.data["permission"]["request"]["request_id"],
            "perm-init-1"
        );
        assert!(ws_rx.try_recv().is_err());

        // 2. GET /api/v1/sessions (sessions_view) serves the exact synchronized (permissions, usage)
        //    returned by sync_acp_driver_events with a single driver read each.
        *d1.permissions.lock().unwrap() = vec![make_perm("perm-view-1")];
        *d1.usage.lock().unwrap() = Some(make_usage(1_111));
        *d1.mutate_after_pending_read.lock().unwrap() = Some(Vec::new());
        *d1.mutate_after_usage_read.lock().unwrap() = Some(Some(make_usage(2_222)));
        d1.pending_permissions_calls.store(0, Ordering::SeqCst);
        d1.usage_snapshot_calls.store(0, Ordering::SeqCst);

        let sessions = check(request(&state, "GET", SESSIONS, None), 200);
        assert_eq!(d1.pending_permissions_calls.load(Ordering::SeqCst), 1);
        assert_eq!(d1.usage_snapshot_calls.load(Ordering::SeqCst), 1);
        let row = sessions["sessions"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["id"] == hosted_id)
            .unwrap();
        assert_eq!(row["pending_permissions_count"], 1);
        assert_eq!(
            row["acp_pending_permissions"][0]["request"]["request_id"],
            "perm-view-1"
        );
        assert_eq!(row["acp_usage"]["total_tokens"], 1_111);
        let mut saw_view_perm = false;
        let mut saw_view_usage = false;
        while let Ok(frame) = ws_rx.try_recv() {
            match frame.event.as_str() {
                crate::ws::ACP_EVENT_PERMISSION_REQUESTED => {
                    assert_eq!(
                        frame.data["permission"]["request"]["request_id"],
                        "perm-view-1"
                    );
                    saw_view_perm = true;
                }
                crate::ws::ACP_EVENT_USAGE_UPDATED => {
                    assert_eq!(frame.data["usage"]["total_tokens"], 1_111);
                    saw_view_usage = true;
                }
                _ => {}
            }
        }
        assert!(saw_view_perm && saw_view_usage);

        // 3. GET /acp/config serves the exact synchronized usage snapshot with a single read.
        *d1.mutate_after_usage_read.lock().unwrap() = Some(Some(make_usage(3_333)));
        d1.usage_snapshot_calls.store(0, Ordering::SeqCst);
        let cfg = check(
            request(
                &state,
                "GET",
                &format!("{SESSIONS}/{hosted_id}/acp/config"),
                None,
            ),
            200,
        );
        assert_eq!(d1.usage_snapshot_calls.load(Ordering::SeqCst), 1);
        assert_eq!(cfg["usage"]["total_tokens"], 2_222);
        let withdrawn_frame = ws_rx
            .try_recv()
            .expect("disappeared perm-view-1 must emit acp.permission_resolved");
        assert_eq!(
            withdrawn_frame.event,
            crate::ws::ACP_EVENT_PERMISSION_RESOLVED
        );
        assert_eq!(withdrawn_frame.data["permission_id"], "perm-view-1");
        assert_eq!(withdrawn_frame.data["outcome"], "cancelled_or_expired");
        let usage_frame = ws_rx.try_recv().expect("synced acp.usage_updated");
        assert_eq!(usage_frame.event, crate::ws::ACP_EVENT_USAGE_UPDATED);
        assert_eq!(usage_frame.data["usage"]["total_tokens"], 2_222);

        // 4. Concurrent/stale poll during permission resolution cannot re-broadcast
        //    acp.permission_requested either during or after resolution.
        *d1.permissions.lock().unwrap() = vec![make_perm("perm-race-1")];
        let initial = check(
            request(
                &state,
                "GET",
                &format!("{SESSIONS}/{hosted_id}/permissions"),
                None,
            ),
            200,
        );
        assert_eq!(initial["permissions"].as_array().unwrap().len(), 1);
        let announced = ws_rx.try_recv().expect("initial perm-race-1 broadcast");
        assert_eq!(announced.event, crate::ws::ACP_EVENT_PERMISSION_REQUESTED);
        assert_eq!(
            announced.data["permission"]["request"]["request_id"],
            "perm-race-1"
        );
        while ws_rx.try_recv().is_ok() {}

        let (entered_tx, entered_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        *d1.pending_read_gate.lock().unwrap() = Some((entered_tx, release_rx));

        let poll1_state = state.clone();
        let poll1_path = format!("{SESSIONS}/{hosted_id}/permissions");
        let poll1 =
            std::thread::spawn(move || check(request(&poll1_state, "GET", &poll1_path, None), 200));
        entered_rx
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("poll1 should snapshot perm-race-1 under event_sync_lock");

        // Resolve perm-race-1 while poll1 holds the pre-resolution snapshot inside event_sync_lock.
        let resolved = check(
            request(
                &state,
                "POST",
                &format!("{SESSIONS}/{hosted_id}/permissions/perm-race-1/respond"),
                Some(json!({"decision": "allow_once"})),
            ),
            200,
        );
        assert_eq!(resolved["outcome"], "confirmed");

        let poll2_state = state.clone();
        let poll2 =
            std::thread::spawn(move || check(request(&poll2_state, "GET", SESSIONS, None), 200));

        release_tx.send(()).unwrap();
        let poll1_body = poll1.join().unwrap();
        assert_eq!(
            poll1_body["permissions"][0]["request"]["request_id"],
            "perm-race-1"
        );
        let poll2_body = poll2.join().unwrap();
        let poll2_row = poll2_body["sessions"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["id"] == hosted_id)
            .unwrap();
        assert_eq!(poll2_row["pending_permissions_count"], 0);
        assert_eq!(poll2_row["acp_pending_permissions"], json!([]));

        // Follow-up polls also return empty permissions and emit zero acp.permission_requested.
        let after_perms = check(
            request(
                &state,
                "GET",
                &format!("{SESSIONS}/{hosted_id}/permissions"),
                None,
            ),
            200,
        );
        assert_eq!(after_perms["permissions"], json!([]));
        while let Ok(frame) = ws_rx.try_recv() {
            assert_ne!(
                frame.event,
                crate::ws::ACP_EVENT_PERMISSION_REQUESTED,
                "stale poll must never re-broadcast acp.permission_requested after resolution: {frame:?}"
            );
        }

        // 5. After D1 is replaced by D2, calling sync_acp_driver_events with stale D1 emits
        //    nothing and returns (Vec::new(), None).
        *d1.permissions.lock().unwrap() = vec![make_perm("perm-stale-d1")];
        *d1.usage.lock().unwrap() = Some(make_usage(9_999));
        check(
            request(
                &state,
                "POST",
                &format!("/api/v1/hosted-sessions/{hosted_id}/restart"),
                None,
            ),
            200,
        );
        let stale_driver: Arc<dyn fl_core::vendor_adapter::InteractiveSessionDriver> = d1.clone();
        while ws_rx.try_recv().is_ok() {}
        let (stale_perms, stale_usage) = state.sync_acp_driver_events(&hosted_id, &stale_driver);
        assert!(stale_perms.is_empty());
        assert!(stale_usage.is_none());
        assert!(
            ws_rx.try_recv().is_err(),
            "stale replaced driver must emit no WS events"
        );
    }

    fn retire_and_reregister_same_agent(state: &HubState, persona: &str) {
        use fl_core::agent::RegisterAgentArgs;
        use fl_core::store::AgentRegistry;

        let store = state.open_store().unwrap();
        let agent = store.agent_by_name(persona).unwrap().unwrap();
        // Registry reuse with identical ID, role, project and timestamp is still a
        // different assignment after an explicit retirement.
        store
            .retire_agent(&agent.id, agent.updated_at.clone(), "owner")
            .unwrap();
        let renewed = store
            .register_agent(RegisterAgentArgs {
                display_name: agent.display_name,
                email: Some(agent.email),
                project: agent.project,
                role: agent.role,
                extra_areas: agent.extra_areas,
                create_area: false,
                replace: true,
                at: agent.updated_at,
                by: "owner".into(),
            })
            .unwrap();
        assert_eq!(renewed.id, agent.id);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn concurrent_acp_model_updates_serialize_driver_and_persistence() {
        let (home, state, factory) = interactive_fixture(false, false);
        let _ingress = WireIngress::start(&state).unwrap();
        check(
            request(&state, "PUT", SETTINGS, Some(json!({"acp_opt_in": true}))),
            200,
        );
        assert!(matches!(
            spin_up(&state, &home, factory.vendor_id()).status,
            200 | 201
        ));
        let hosted_id = format!("{}:acp-test", factory.vendor_id());
        let driver = factory.latest_driver();

        let (entered_tx, entered_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        *driver.set_model_gate.lock().unwrap() = Some((entered_tx, release_rx));
        let first_state = state.clone();
        let first_path = format!("{SESSIONS}/{hosted_id}/acp/model");
        let first = std::thread::spawn(move || {
            request(
                &first_state,
                "POST",
                &first_path,
                Some(json!({"model": "model-beta"})),
            )
            .status
        });
        entered_rx
            .recv_timeout(std::time::Duration::from_secs(3))
            .unwrap();

        let second_state = state.clone();
        let second_path = format!("{SESSIONS}/{hosted_id}/model");
        let (tx, rx) = std::sync::mpsc::channel();
        let second = std::thread::spawn(move || {
            let result = request(
                &second_state,
                "POST",
                &second_path,
                Some(json!({"model": "model-gamma"})),
            );
            tx.send(result.status).ok();
            result.status
        });
        assert!(
            rx.recv_timeout(std::time::Duration::from_millis(200))
                .is_err(),
            "second model update must wait for first model update's control_mutation_lock"
        );
        release_tx.send(()).unwrap();
        let responses = (first.join().unwrap(), second.join().unwrap());
        assert_eq!(responses, (200, 200));
        let store = state.open_store().unwrap();
        let saved = lifecycle::get_hosted_session_by_id(&*store, &hosted_id)
            .unwrap()
            .unwrap();
        assert_eq!(
            saved.model,
            Some(driver.config().model.unwrap().current_value),
            "persistence vs live driver after {responses:?}"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn stale_acp_assignment_is_refused_before_model_mode_and_permission_controls() {
        for (label, path_suffix, body) in [
            ("model", "/model", json!({"model": "model-beta"})),
            ("acp_model", "/acp/model", json!({"model": "model-beta"})),
            ("acp_mode", "/acp/mode", json!({"mode": "plan"})),
            (
                "permission",
                "/permissions/perm-init-1/respond",
                json!({"decision": "deny"}),
            ),
        ] {
            let (home, state, factory) = interactive_fixture(true, false);
            let _ingress = WireIngress::start(&state).unwrap();
            check(
                request(&state, "PUT", SETTINGS, Some(json!({"acp_opt_in": true}))),
                200,
            );
            assert!(matches!(
                spin_up(&state, &home, factory.vendor_id()).status,
                200 | 201
            ));
            let hosted_id = format!("{}:acp-test", factory.vendor_id());
            let driver = factory.latest_driver();
            let old_config = driver.config();
            let old_perms = driver.pending_permissions();

            retire_and_reregister_same_agent(&state, "acp-test");

            let mut ws_rx = state.subscribe();
            let response = request(
                &state,
                "POST",
                &format!("{SESSIONS}/{hosted_id}{path_suffix}"),
                Some(body),
            );
            assert_eq!(
                response.status,
                409,
                "{label}: stale assignment must fail closed with 409: {:?}",
                response.json_value()
            );
            assert_eq!(
                response.json_value().unwrap()["refusal_reason"],
                "acp_session_unavailable",
                "{label}"
            );
            assert_eq!(driver.config(), old_config, "{label}: zero config mutation");
            assert_eq!(
                driver.pending_permissions(),
                old_perms,
                "{label}: zero permission mutation"
            );
            assert!(
                ws_rx.try_recv().is_err(),
                "{label}: stale assignment must emit zero WS events"
            );
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn permission_rpc_id_reuse_broadcasts_new_permission_requested_after_confirmation() {
        let (home, state, factory) = interactive_fixture(true, false);
        let _ingress = WireIngress::start(&state).unwrap();
        check(
            request(&state, "PUT", SETTINGS, Some(json!({"acp_opt_in": true}))),
            200,
        );
        assert!(matches!(
            spin_up(&state, &home, factory.vendor_id()).status,
            200 | 201
        ));
        let hosted_id = format!("{}:acp-test", factory.vendor_id());
        let driver = factory.latest_driver();

        let mut ws = state.subscribe();
        let path = format!("{SESSIONS}/{hosted_id}/permissions");
        let mut item = driver.pending_permissions()[0].clone();
        check(request(&state, "GET", &path, None), 200);
        assert!(
            std::iter::from_fn(|| ws.try_recv().ok())
                .any(|f| f.event == crate::ws::ACP_EVENT_PERMISSION_REQUESTED)
        );
        let outcome = check(
            request(
                &state,
                "POST",
                &format!("{path}/perm-init-1/respond"),
                Some(json!({"decision": "deny"})),
            ),
            200,
        );
        assert_eq!(outcome["outcome"], "confirmed");
        item.tool_call_id = "tool-B".into();
        driver.permissions.lock().unwrap().push(item);
        let second = check(request(&state, "GET", &path, None), 200);
        assert_eq!(second["permissions"][0]["tool_call_id"], "tool-B");
        assert!(
            std::iter::from_fn(|| ws.try_recv().ok()).any(|f| {
                f.event == crate::ws::ACP_EVENT_PERMISSION_REQUESTED
                    && f.data["permission"]["tool_call_id"] == "tool-B"
            }),
            "reused permission request_id for tool-B must emit acp.permission_requested"
        );
        // Repeated poll must not re-announce tool-B.
        check(request(&state, "GET", &path, None), 200);
        assert!(
            ws.try_recv().is_err(),
            "tool-B must be announced exactly once"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn late_config_publish_cannot_broadcast_after_restart_or_close() {
        let (home, state, factory) = interactive_fixture(false, false);
        *factory.allow_resume.lock().unwrap() = true;
        let _ingress = WireIngress::start(&state).unwrap();
        check(
            request(&state, "PUT", SETTINGS, Some(json!({"acp_opt_in": true}))),
            200,
        );
        assert!(matches!(
            spin_up(&state, &home, factory.vendor_id()).status,
            200 | 201
        ));
        let hosted_id = format!("{}:acp-test", factory.vendor_id());
        let d1 = factory.latest_driver();

        // 1. Real HTTP POST /model holds shared RegistryAuthorityGuard through WS publication,
        //    so pausing right before publish_acp_events_for_driver acquires drivers.lock() fences
        //    restart (409) until the in-flight publish finishes.
        let (entered_tx, entered_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let first_state = state.clone();
        let target = hosted_id.clone();
        let first = std::thread::spawn(move || {
            let _gate =
                crate::acp_sessions::test_hooks::arm_pre_publish_lock_gate(entered_tx, release_rx);
            check(
                request(
                    &first_state,
                    "POST",
                    &format!("{SESSIONS}/{target}/model"),
                    Some(json!({"model": "model-beta"})),
                ),
                200,
            );
        });
        entered_rx
            .recv_timeout(std::time::Duration::from_secs(3))
            .expect("POST /model should pause before publish lock");
        assert_eq!(
            request(
                &state,
                "POST",
                &format!("/api/v1/hosted-sessions/{hosted_id}/restart"),
                None,
            )
            .status,
            409,
            "restart must be fenced while POST /model holds registry authority across WS publish"
        );
        release_tx.send(()).unwrap();
        first.join().unwrap();

        // 2. When a publish attempt on D1 pauses right before publish_acp_events_for_driver
        //    acquires drivers.lock(), restart succeeds (200), installs D2, updates D2 to
        //    model-gamma, and D1's late publish emits zero stale WS frames to post-restart clients.
        let (pub_entered_tx, pub_entered_rx) = std::sync::mpsc::channel();
        let (pub_release_tx, pub_release_rx) = std::sync::mpsc::channel();
        let pub_state = state.clone();
        let pub_session = hosted_id.clone();
        let d1_dyn: Arc<dyn InteractiveSessionDriver> = d1.clone();
        let d1_cfg = d1.config();
        let late_pub = std::thread::spawn(move || {
            let _gate = crate::acp_sessions::test_hooks::arm_pre_publish_lock_gate(
                pub_entered_tx,
                pub_release_rx,
            );
            pub_state.publish_acp_events_for_driver(&pub_session, &d1_dyn, || {
                crate::ws::broadcast_acp_config_updated(&pub_state, &pub_session, d1_cfg);
            })
        });
        pub_entered_rx
            .recv_timeout(std::time::Duration::from_secs(3))
            .expect("publish_acp_events_for_driver should pause before drivers lock");

        check(
            request(
                &state,
                "POST",
                &format!("/api/v1/hosted-sessions/{hosted_id}/restart"),
                None,
            ),
            200,
        );
        check(
            request(
                &state,
                "POST",
                &format!("{SESSIONS}/{hosted_id}/model"),
                Some(json!({"model": "model-gamma"})),
            ),
            200,
        );
        let mut ws = state.subscribe();
        pub_release_tx.send(()).unwrap();
        assert!(
            !late_pub.join().unwrap(),
            "publish_acp_events_for_driver must return false for replaced D1"
        );
        while let Ok(frame) = ws.try_recv() {
            assert_ne!(
                frame.event,
                crate::ws::ACP_EVENT_CONFIG_UPDATED,
                "old driver broadcast after restart: {:?}",
                frame.data
            );
        }

        // 3. When the live driver is marked closing, publish_acp_events_for_driver returns false
        //    and never invokes the publish callback.
        let d2 = factory.latest_driver();
        let d2_dyn: Arc<dyn InteractiveSessionDriver> = d2.clone();
        let mut ws = state.subscribe();
        state.set_acp_driver_closing_for_test(&hosted_id, true);
        let mut invoked = false;
        let published = state.publish_acp_events_for_driver(&hosted_id, &d2_dyn, || {
            invoked = true;
            crate::ws::broadcast_acp_config_updated(&state, &hosted_id, d2.config());
        });
        state.set_acp_driver_closing_for_test(&hosted_id, false);
        assert!(!published);
        assert!(!invoked);
        assert!(ws.try_recv().is_err());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn late_usage_sync_cannot_broadcast_after_restart() {
        let (home, state, factory) = interactive_fixture(false, false);
        *factory.allow_resume.lock().unwrap() = true;
        let _ingress = WireIngress::start(&state).unwrap();
        check(
            request(&state, "PUT", SETTINGS, Some(json!({"acp_opt_in": true}))),
            200,
        );
        assert!(matches!(
            spin_up(&state, &home, factory.vendor_id()).status,
            200 | 201
        ));
        let hosted_id = format!("{}:acp-test", factory.vendor_id());
        let driver = factory.latest_driver();

        let (entered_tx, entered_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let first_state = state.clone();
        let target = hosted_id.clone();
        let first = std::thread::spawn(move || {
            let _gate =
                crate::acp_sessions::test_hooks::arm_pre_publish_lock_gate(entered_tx, release_rx);
            *driver.usage.lock().unwrap() =
                Some(fl_core::vendor_adapter::InteractiveUsageSnapshot {
                    used_tokens: Some(123),
                    context_window_tokens: Some(999),
                    input_tokens: None,
                    output_tokens: None,
                    cached_read_tokens: None,
                    cached_write_tokens: None,
                    thought_tokens: None,
                    total_tokens: None,
                });
            check(
                request(
                    &first_state,
                    "GET",
                    &format!("{SESSIONS}/{target}/acp/config"),
                    None,
                ),
                200,
            );
        });
        entered_rx
            .recv_timeout(std::time::Duration::from_secs(3))
            .expect("sync_acp_driver_events should pause before publish lock");

        // Restart MUST succeed while sync_acp_driver_events is paused before the drivers lock.
        check(
            request(
                &state,
                "POST",
                &format!("/api/v1/hosted-sessions/{hosted_id}/restart"),
                None,
            ),
            200,
        );
        check(
            request(
                &state,
                "POST",
                &format!("{SESSIONS}/{hosted_id}/model"),
                Some(json!({"model": "model-gamma"})),
            ),
            200,
        );

        let mut ws = state.subscribe();
        release_tx.send(()).unwrap();
        first.join().unwrap();
        while let Ok(frame) = ws.try_recv() {
            assert_ne!(
                frame.event,
                crate::ws::ACP_EVENT_USAGE_UPDATED,
                "old driver usage broadcast after restart: {:?}",
                frame.data
            );
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn concurrent_acp_model_partial_success_persists_applied_model_and_broadcasts() {
        let (home, state, factory) = interactive_fixture(false, false);
        let _ingress = WireIngress::start(&state).unwrap();
        check(
            request(&state, "PUT", SETTINGS, Some(json!({"acp_opt_in": true}))),
            200,
        );
        assert!(matches!(
            spin_up(&state, &home, factory.vendor_id()).status,
            200 | 201
        ));
        let hosted_id = format!("{}:acp-test", factory.vendor_id());
        let driver = factory.latest_driver();
        let mut ws = state.subscribe();

        // 1. Concurrent POST /acp/model (partial success: set_model succeeds, invalid
        //    thinking_level fails 400) serialized with POST /model (model-gamma).
        let (entered_tx, entered_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        *driver.set_model_gate.lock().unwrap() = Some((entered_tx, release_rx));

        let first_state = state.clone();
        let first_path = format!("{SESSIONS}/{hosted_id}/acp/model");
        let first = std::thread::spawn(move || {
            request(
                &first_state,
                "POST",
                &first_path,
                Some(json!({"model": "model-beta", "thinking_level": "extreme-invalid"})),
            )
        });
        entered_rx
            .recv_timeout(std::time::Duration::from_secs(3))
            .unwrap();

        let second_state = state.clone();
        let second_path = format!("{SESSIONS}/{hosted_id}/model");
        let (tx, rx) = std::sync::mpsc::channel();
        let second = std::thread::spawn(move || {
            let resp = request(
                &second_state,
                "POST",
                &second_path,
                Some(json!({"model": "model-gamma"})),
            );
            let _ = tx.send(resp.status);
            resp
        });
        assert!(
            rx.recv_timeout(std::time::Duration::from_millis(200))
                .is_err(),
            "second request must wait until first partial-success update finishes persisting & publishing"
        );
        release_tx.send(()).unwrap();

        let first_resp = first.join().unwrap();
        let second_resp = second.join().unwrap();
        assert_eq!(first_resp.status, 400);
        assert_eq!(
            first_resp.json_value().unwrap()["code"],
            "unadvertised_thinking_level"
        );
        assert_eq!(second_resp.status, 200);

        let models_broadcast: Vec<String> = std::iter::from_fn(|| ws.try_recv().ok())
            .filter(|f| f.event == crate::ws::ACP_EVENT_CONFIG_UPDATED)
            .map(|f| {
                f.data["config"]["model"]["current_value"]
                    .as_str()
                    .unwrap()
                    .to_string()
            })
            .collect();
        assert_eq!(models_broadcast, vec!["model-beta", "model-gamma"]);

        let store = state.open_store().unwrap();
        let saved = lifecycle::get_hosted_session_by_id(&*store, &hosted_id)
            .unwrap()
            .unwrap();
        assert_eq!(saved.model.as_deref(), Some("model-gamma"));
        assert_eq!(driver.config().model.unwrap().current_value, "model-gamma");
        drop(store);

        // 2. Partial success when set_model succeeds and set_thought_level fails with 503.
        *driver.set_thought_error.lock().unwrap() = Some("transient bridge error".into());
        let partial_503 = check(
            request(
                &state,
                "POST",
                &format!("{SESSIONS}/{hosted_id}/acp/model"),
                Some(json!({"model": "model-alpha", "thinking_level": "high"})),
            ),
            503,
        );
        assert_eq!(partial_503["code"], "driver_unavailable");
        let store = state.open_store().unwrap();
        let saved = lifecycle::get_hosted_session_by_id(&*store, &hosted_id)
            .unwrap()
            .unwrap();
        assert_eq!(saved.model.as_deref(), Some("model-alpha"));
        let frame = ws
            .try_recv()
            .expect("partial-success 503 must still broadcast applied model");
        assert_eq!(frame.event, crate::ws::ACP_EVENT_CONFIG_UPDATED);
        assert_eq!(
            frame.data["config"]["model"]["current_value"],
            "model-alpha"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn withdrawn_and_interrupted_permissions_emit_cancelled_or_expired_once() {
        let (home, state, factory) = interactive_fixture(true, false);
        let _ingress = WireIngress::start(&state).unwrap();
        check(
            request(&state, "PUT", SETTINGS, Some(json!({"acp_opt_in": true}))),
            200,
        );
        assert!(matches!(
            spin_up(&state, &home, factory.vendor_id()).status,
            200 | 201
        ));
        let hosted_id = format!("{}:acp-test", factory.vendor_id());
        let driver = factory.latest_driver();
        let perms_path = format!("{SESSIONS}/{hosted_id}/permissions");
        let mut ws = state.subscribe();

        // 1. Announce perm-init-1, then interrupt withdraws it -> emits cancelled_or_expired ONCE.
        check(request(&state, "GET", &perms_path, None), 200);
        let requested = ws.try_recv().expect("initial permission_requested");
        assert_eq!(requested.event, crate::ws::ACP_EVENT_PERMISSION_REQUESTED);

        *driver.active_turn.lock().unwrap() = Some("turn-int-1".into());
        driver
            .interrupt_clears_permissions
            .store(true, std::sync::atomic::Ordering::SeqCst);
        check(
            request(
                &state,
                "POST",
                &format!("{SESSIONS}/{hosted_id}/interrupt"),
                None,
            ),
            200,
        );
        let interrupt_events: Vec<_> = std::iter::from_fn(|| ws.try_recv().ok())
            .filter(|f| f.event == crate::ws::ACP_EVENT_PERMISSION_RESOLVED)
            .collect();
        assert_eq!(interrupt_events.len(), 1);
        assert_eq!(interrupt_events[0].data["permission_id"], "perm-init-1");
        assert_eq!(interrupt_events[0].data["outcome"], "cancelled_or_expired");

        // Follow-up poll emits zero duplicates.
        check(request(&state, "GET", &perms_path, None), 200);
        assert!(ws.try_recv().is_err());

        // 2. Announce perm-2, withdraw before next poll, then respond -> emits cancelled_or_expired
        //    once; second respond emits nothing.
        let make_perm =
            |id: &str, tc: &str| fl_core::vendor_adapter::InteractivePendingPermission {
                request: fl_core::vendor_adapter::PermissionRequest {
                    binding: driver.binding(),
                    turn_id: "turn-2".into(),
                    request_id: id.into(),
                },
                tool_call_id: tc.into(),
                tool_name: Some("shell_exec".into()),
                title: Some(format!("Run {tc}")),
                allow_once_available: true,
                deny_available: true,
            };
        *driver.permissions.lock().unwrap() = vec![make_perm("perm-2", "tc-2")];
        check(request(&state, "GET", &perms_path, None), 200);
        assert_eq!(
            ws.try_recv().unwrap().event,
            crate::ws::ACP_EVENT_PERMISSION_REQUESTED
        );
        driver.permissions.lock().unwrap().clear();

        let resp = check(
            request(
                &state,
                "POST",
                &format!("{perms_path}/perm-2/respond"),
                Some(json!({"decision": "deny"})),
            ),
            200,
        );
        assert_eq!(resp["outcome"], "cancelled_or_expired");
        let resolved = ws
            .try_recv()
            .expect("absent announced permission must emit cancelled_or_expired once");
        assert_eq!(resolved.event, crate::ws::ACP_EVENT_PERMISSION_RESOLVED);
        assert_eq!(resolved.data["permission_id"], "perm-2");
        assert_eq!(resolved.data["outcome"], "cancelled_or_expired");

        check(
            request(
                &state,
                "POST",
                &format!("{perms_path}/perm-2/respond"),
                Some(json!({"decision": "deny"})),
            ),
            200,
        );
        assert!(
            ws.try_recv().is_err(),
            "already-resolved permission must not emit duplicate cancelled_or_expired"
        );

        // 3. In-flight respond guard: concurrent sync_acp_driver_events while driver.respond()
        //    has removed perm-3 but has not returned yet must NOT emit cancelled_or_expired!
        *driver.permissions.lock().unwrap() = vec![make_perm("perm-3", "tc-3")];
        check(request(&state, "GET", &perms_path, None), 200);
        assert_eq!(
            ws.try_recv().unwrap().event,
            crate::ws::ACP_EVENT_PERMISSION_REQUESTED
        );

        let (entered_tx, entered_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        *driver.respond_gate.lock().unwrap() = Some((entered_tx, release_rx));
        let respond_state = state.clone();
        let respond_path = format!("{perms_path}/perm-3/respond");
        let responder = std::thread::spawn(move || {
            check(
                request(
                    &respond_state,
                    "POST",
                    &respond_path,
                    Some(json!({"decision": "allow_once"})),
                ),
                200,
            )
        });
        entered_rx
            .recv_timeout(std::time::Duration::from_secs(3))
            .expect("driver.respond should pause after removing perm-3");

        let mid_poll = check(request(&state, "GET", &perms_path, None), 200);
        assert_eq!(mid_poll["permissions"], json!([]));
        assert!(
            ws.try_recv().is_err(),
            "concurrent poll during in-flight respond must not emit bogus cancelled_or_expired"
        );

        release_tx.send(()).unwrap();
        let respond_body = responder.join().unwrap();
        assert_eq!(respond_body["outcome"], "confirmed");
        let confirmed = ws.try_recv().expect("confirmed permission_resolved");
        assert_eq!(confirmed.event, crate::ws::ACP_EVENT_PERMISSION_RESOLVED);
        assert_eq!(confirmed.data["permission_id"], "perm-3");
        assert_eq!(confirmed.data["outcome"], "confirmed");
        assert!(ws.try_recv().is_err());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn outcome_unknown_permission_does_not_emit_cancelled_or_expired_on_disappearance() {
        let (home, state, factory) = interactive_fixture(true, false);
        let _ingress = WireIngress::start(&state).unwrap();
        check(
            request(&state, "PUT", SETTINGS, Some(json!({"acp_opt_in": true}))),
            200,
        );
        assert!(matches!(
            spin_up(&state, &home, factory.vendor_id()).status,
            200 | 201
        ));
        let hosted_id = format!("{}:acp-test", factory.vendor_id());
        let driver = factory.latest_driver();
        let perms_path = format!("{SESSIONS}/{hosted_id}/permissions");
        let mut ws = state.subscribe();

        check(request(&state, "GET", &perms_path, None), 200);
        assert_eq!(
            ws.try_recv().unwrap().event,
            crate::ws::ACP_EVENT_PERMISSION_REQUESTED
        );

        *driver.respond_outcome_override.lock().unwrap() = Some(
            fl_core::vendor_adapter::TurnDeliveryOutcome::OutcomeUnknown {
                stage: "session/request_permission".into(),
                message: "stdio closed after write".into(),
            },
        );
        let resp = check(
            request(
                &state,
                "POST",
                &format!("{perms_path}/perm-init-1/respond"),
                Some(json!({"decision": "allow_once"})),
            ),
            200,
        );
        assert_eq!(resp["outcome"], "outcome_unknown");
        let unknown_frame = ws.try_recv().expect("outcome_unknown ws frame");
        assert_eq!(
            unknown_frame.event,
            crate::ws::ACP_EVENT_PERMISSION_RESOLVED
        );
        assert_eq!(unknown_frame.data["permission_id"], "perm-init-1");
        assert_eq!(unknown_frame.data["outcome"], "outcome_unknown");

        // Still pending on driver: polling must not re-announce or overwrite outcome_unknown.
        check(request(&state, "GET", &perms_path, None), 200);
        assert!(ws.try_recv().is_err());

        // Permission disappears (e.g. EOF): polling and responding must NOT emit cancelled_or_expired!
        driver.permissions.lock().unwrap().clear();
        let after = check(request(&state, "GET", &perms_path, None), 200);
        assert_eq!(after["permissions"], json!([]));
        assert!(
            ws.try_recv().is_err(),
            "disappearance after outcome_unknown must not emit bogus cancelled_or_expired"
        );
        check(
            request(
                &state,
                "POST",
                &format!("{perms_path}/perm-init-1/respond"),
                Some(json!({"decision": "deny"})),
            ),
            200,
        );
        assert!(ws.try_recv().is_err());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn concurrent_permission_respond_emits_only_winning_outcome() {
        let (home, state, factory) = interactive_fixture(true, false);
        let _ingress = WireIngress::start(&state).unwrap();
        check(
            request(&state, "PUT", SETTINGS, Some(json!({"acp_opt_in": true}))),
            200,
        );
        assert!(matches!(
            spin_up(&state, &home, factory.vendor_id()).status,
            200 | 201
        ));
        let hosted_id = format!("{}:acp-test", factory.vendor_id());
        let driver = factory.latest_driver();
        let perms_path = format!("{SESSIONS}/{hosted_id}/permissions");
        let make_perm =
            |id: &str, tc: &str| fl_core::vendor_adapter::InteractivePendingPermission {
                request: fl_core::vendor_adapter::PermissionRequest {
                    binding: driver.binding(),
                    turn_id: format!("turn-{tc}"),
                    request_id: id.into(),
                },
                tool_call_id: tc.into(),
                tool_name: Some("shell_exec".into()),
                title: Some(format!("Run {tc}")),
                allow_once_available: true,
                deny_available: true,
            };
        let mut ws = state.subscribe();

        // 1. Primary race: Responder A claims perm-init-1, removes it, and pauses awaiting
        //    confirmation; concurrent Responder B (which observed perm-init-1 pending before A
        //    claimed it) hits exclusive per-request_id in-flight ownership -> 409
        //    permission_response_in_progress with ZERO driver.respond() call and ZERO WS event.
        //    Only ONE acp.permission_resolved WS event fires — `confirmed` from Responder A.
        check(request(&state, "GET", &perms_path, None), 200);
        assert_eq!(
            ws.try_recv().unwrap().event,
            crate::ws::ACP_EVENT_PERMISSION_REQUESTED
        );
        driver
            .respond_calls
            .store(0, std::sync::atomic::Ordering::SeqCst);

        let (b_read_entered_tx, b_read_entered_rx) = std::sync::mpsc::channel();
        let (b_read_release_tx, b_read_release_rx) = std::sync::mpsc::channel();
        *driver.pending_read_gate.lock().unwrap() = Some((b_read_entered_tx, b_read_release_rx));
        let b_state = state.clone();
        let respond_path = format!("{perms_path}/perm-init-1/respond");
        let b_path = respond_path.clone();
        let responder_b = std::thread::spawn(move || {
            check(
                request(&b_state, "POST", &b_path, Some(json!({"decision": "deny"}))),
                409,
            )
        });
        b_read_entered_rx
            .recv_timeout(std::time::Duration::from_secs(3))
            .expect("Responder B should observe perm-init-1 pending and pause");

        let (a_respond_entered_tx, a_respond_entered_rx) = std::sync::mpsc::channel();
        let (a_respond_release_tx, a_respond_release_rx) = std::sync::mpsc::channel();
        *driver.respond_gate.lock().unwrap() = Some((a_respond_entered_tx, a_respond_release_rx));
        let a_state = state.clone();
        let a_path = respond_path.clone();
        let responder_a = std::thread::spawn(move || {
            check(
                request(
                    &a_state,
                    "POST",
                    &a_path,
                    Some(json!({"decision": "allow_once"})),
                ),
                200,
            )
        });
        a_respond_entered_rx
            .recv_timeout(std::time::Duration::from_secs(3))
            .expect("Responder A should remove perm-init-1 and pause awaiting confirmation");

        b_read_release_tx.send(()).unwrap();
        let b_body = responder_b.join().unwrap();
        assert_eq!(b_body["code"], "permission_response_in_progress");
        assert_eq!(
            driver
                .respond_calls
                .load(std::sync::atomic::Ordering::SeqCst),
            1,
            "losing concurrent responder must not invoke driver.respond()"
        );
        assert!(
            ws.try_recv().is_err(),
            "losing concurrent responder must not emit cancelled_or_expired while winner is in-flight"
        );

        a_respond_release_tx.send(()).unwrap();
        let a_body = responder_a.join().unwrap();
        assert_eq!(a_body["outcome"], "confirmed");

        let phase1_resolved: Vec<_> = std::iter::from_fn(|| ws.try_recv().ok())
            .filter(|f| f.event == crate::ws::ACP_EVENT_PERMISSION_RESOLVED)
            .collect();
        assert_eq!(phase1_resolved.len(), 1, "{phase1_resolved:?}");
        assert_eq!(phase1_resolved[0].data["permission_id"], "perm-init-1");
        assert_eq!(phase1_resolved[0].data["outcome"], "confirmed");

        // 2. Stale loser after Confirmed winner finishes: Responder B observed perm-race-confirmed
        //    before Responder A resolved it; when B resumes after A finishes Confirmed, B gets
        //    200 cancelled_or_expired with ZERO driver.respond() call and ZERO extra WS event.
        *driver.permissions.lock().unwrap() = vec![make_perm("perm-race-confirmed", "tc-rc")];
        check(request(&state, "GET", &perms_path, None), 200);
        assert_eq!(
            ws.try_recv().unwrap().event,
            crate::ws::ACP_EVENT_PERMISSION_REQUESTED
        );
        driver
            .respond_calls
            .store(0, std::sync::atomic::Ordering::SeqCst);

        let (b_read_entered_tx, b_read_entered_rx) = std::sync::mpsc::channel();
        let (b_read_release_tx, b_read_release_rx) = std::sync::mpsc::channel();
        *driver.pending_read_gate.lock().unwrap() = Some((b_read_entered_tx, b_read_release_rx));
        let b_state = state.clone();
        let respond_path_2 = format!("{perms_path}/perm-race-confirmed/respond");
        let b_path_2 = respond_path_2.clone();
        let responder_b2 = std::thread::spawn(move || {
            check(
                request(
                    &b_state,
                    "POST",
                    &b_path_2,
                    Some(json!({"decision": "deny"})),
                ),
                200,
            )
        });
        b_read_entered_rx
            .recv_timeout(std::time::Duration::from_secs(3))
            .unwrap();

        let a2_body = check(
            request(
                &state,
                "POST",
                &respond_path_2,
                Some(json!({"decision": "allow_once"})),
            ),
            200,
        );
        assert_eq!(a2_body["outcome"], "confirmed");

        b_read_release_tx.send(()).unwrap();
        let b2_body = responder_b2.join().unwrap();
        assert_eq!(b2_body["outcome"], "cancelled_or_expired");
        assert_eq!(
            driver
                .respond_calls
                .load(std::sync::atomic::Ordering::SeqCst),
            1,
            "stale loser after Confirmed must not invoke driver.respond()"
        );

        let phase2_resolved: Vec<_> = std::iter::from_fn(|| ws.try_recv().ok())
            .filter(|f| f.event == crate::ws::ACP_EVENT_PERMISSION_RESOLVED)
            .collect();
        assert_eq!(phase2_resolved.len(), 1, "{phase2_resolved:?}");
        assert_eq!(
            phase2_resolved[0].data["permission_id"],
            "perm-race-confirmed"
        );
        assert_eq!(phase2_resolved[0].data["outcome"], "confirmed");

        // 3. Stale loser after OutcomeUnknown winner finishes and transport drops pending
        //    permission: only ONE `outcome_unknown` WS event and ZERO `cancelled_or_expired`
        //    events, and ZERO second driver.respond() call.
        *driver.permissions.lock().unwrap() = vec![make_perm("perm-race-unknown", "tc-ru")];
        check(request(&state, "GET", &perms_path, None), 200);
        assert_eq!(
            ws.try_recv().unwrap().event,
            crate::ws::ACP_EVENT_PERMISSION_REQUESTED
        );
        driver
            .respond_calls
            .store(0, std::sync::atomic::Ordering::SeqCst);

        let (b_read_entered_tx, b_read_entered_rx) = std::sync::mpsc::channel();
        let (b_read_release_tx, b_read_release_rx) = std::sync::mpsc::channel();
        *driver.pending_read_gate.lock().unwrap() = Some((b_read_entered_tx, b_read_release_rx));
        let b_state = state.clone();
        let respond_path_3 = format!("{perms_path}/perm-race-unknown/respond");
        let b_path_3 = respond_path_3.clone();
        let responder_b3 = std::thread::spawn(move || {
            check(
                request(
                    &b_state,
                    "POST",
                    &b_path_3,
                    Some(json!({"decision": "deny"})),
                ),
                200,
            )
        });
        b_read_entered_rx
            .recv_timeout(std::time::Duration::from_secs(3))
            .unwrap();

        *driver.respond_outcome_override.lock().unwrap() = Some(
            fl_core::vendor_adapter::TurnDeliveryOutcome::OutcomeUnknown {
                stage: "session/request_permission".into(),
                message: "stdio closed after write".into(),
            },
        );
        let (a_respond_entered_tx, a_respond_entered_rx) = std::sync::mpsc::channel();
        let (a_respond_release_tx, a_respond_release_rx) = std::sync::mpsc::channel();
        *driver.respond_gate.lock().unwrap() = Some((a_respond_entered_tx, a_respond_release_rx));
        let a_state = state.clone();
        let a_path_3 = respond_path_3.clone();
        let responder_a3 = std::thread::spawn(move || {
            check(
                request(
                    &a_state,
                    "POST",
                    &a_path_3,
                    Some(json!({"decision": "allow_once"})),
                ),
                200,
            )
        });
        a_respond_entered_rx
            .recv_timeout(std::time::Duration::from_secs(3))
            .unwrap();

        // Simulate transport dropping pending permissions after A wrote with unknown outcome.
        *driver.respond_outcome_override.lock().unwrap() = None;
        driver.permissions.lock().unwrap().clear();

        a_respond_release_tx.send(()).unwrap();
        assert_eq!(responder_a3.join().unwrap()["outcome"], "outcome_unknown");

        b_read_release_tx.send(()).unwrap();
        let b3_body = responder_b3.join().unwrap();
        assert_eq!(b3_body["outcome"], "cancelled_or_expired");
        assert_eq!(
            driver
                .respond_calls
                .load(std::sync::atomic::Ordering::SeqCst),
            1,
            "stale loser after OutcomeUnknown disappearance must not invoke driver.respond()"
        );

        let phase3_resolved: Vec<_> = std::iter::from_fn(|| ws.try_recv().ok())
            .filter(|f| f.event == crate::ws::ACP_EVENT_PERMISSION_RESOLVED)
            .collect();
        assert_eq!(phase3_resolved.len(), 1, "{phase3_resolved:?}");
        assert_eq!(
            phase3_resolved[0].data["permission_id"],
            "perm-race-unknown"
        );
        assert_eq!(phase3_resolved[0].data["outcome"], "outcome_unknown");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn late_stale_permission_response_does_not_consume_reused_request_id() {
        verify_permission_lifecycle_race("stale");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn stale_absent_permission_snapshot_does_not_cancel_newer_request() {
        verify_permission_lifecycle_race("absent");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn permission_id_reuse_publishes_resolution_before_successor_request() {
        verify_permission_lifecycle_race("ordered");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn withdrawal_during_still_pending_rejection_emits_single_cancellation() {
        verify_permission_lifecycle_race("withdrawn");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn interrupted_event_is_suppressed_after_driver_restart() {
        verify_permission_lifecycle_race("interrupt");
    }

    fn verify_permission_lifecycle_race(case: &'static str) {
        use crate::ws::{
            ACP_EVENT_PERMISSION_REQUESTED as REQ, ACP_EVENT_PERMISSION_RESOLVED as RES,
        };

        let (home, state, factory) = interactive_fixture(true, false);
        *factory.allow_resume.lock().unwrap() = true;
        let _ingress = WireIngress::start(&state).unwrap();
        check(
            request(&state, "PUT", SETTINGS, Some(json!({"acp_opt_in": true}))),
            200,
        );
        assert!(matches!(
            spin_up(&state, &home, factory.vendor_id()).status,
            200 | 201
        ));
        let id = format!("{}:acp-test", factory.vendor_id());
        let driver = factory.latest_driver();
        *driver.active_turn.lock().unwrap() = Some("turn-init-1".into());
        driver
            .interrupt_clears_permissions
            .store(true, std::sync::atomic::Ordering::SeqCst);
        let path = format!("{SESSIONS}/{id}/permissions");
        let resp = format!("{path}/perm-init-1/respond");
        let interrupt = format!("{SESSIONS}/{id}/interrupt");
        let mut next = driver.pending_permissions()[0].clone();
        next.tool_call_id = "tool-B".into();
        next.title = Some("Second tool".into());
        let mut ws = state.subscribe();
        check(request(&state, "GET", &path, None), 200);
        assert_eq!(ws.try_recv().unwrap().event, REQ);
        let deny = || request(&state, "POST", &resp, Some(json!({"decision": "deny"})));
        if case == "absent" {
            assert_eq!(check(deny(), 200)["outcome"], "confirmed");
            assert_eq!(ws.try_recv().unwrap().event, RES);
        }
        if case == "withdrawn" {
            *driver.respond_outcome_override.lock().unwrap() =
                Some(fl_core::vendor_adapter::TurnDeliveryOutcome::Rejected {
                    reason: "temporarily unavailable".into(),
                });
        }
        let (tx, rx) = std::sync::mpsc::channel();
        let (go, wait) = std::sync::mpsc::channel();
        let s = state.clone();
        let p = resp.clone();
        let i = interrupt.clone();
        let publish_gate = matches!(case, "interrupt" | "ordered" | "withdrawn");
        let d = driver.clone();
        let other = std::thread::spawn(move || {
            let _guard = if publish_gate {
                Some(crate::acp_sessions::test_hooks::arm_pre_publish_lock_gate(
                    tx, wait,
                ))
            } else {
                *d.pending_read_gate.lock().unwrap() = Some((tx, wait));
                None
            };
            if case == "interrupt" {
                request(&s, "POST", &i, None)
            } else {
                request(&s, "POST", &p, Some(json!({"decision": "deny"})))
            }
        });
        rx.recv_timeout(std::time::Duration::from_secs(3)).unwrap();
        if case == "stale" {
            assert_eq!(check(deny(), 200)["outcome"], "confirmed");
            assert_eq!(ws.try_recv().unwrap().event, RES);
        }
        if matches!(case, "stale" | "absent" | "ordered") {
            *driver.permissions.lock().unwrap() = vec![next.clone()];
            let latest = check(request(&state, "GET", &path, None), 200);
            if case == "ordered" {
                assert!(
                    latest["permissions"].as_array().unwrap().is_empty(),
                    "reused request_id successor must stay hidden while prior response is publishing: {latest}"
                );
            } else {
                assert_eq!(
                    ws.try_recv().unwrap().data["permission"]["tool_call_id"],
                    "tool-B"
                );
            }
        }
        if case == "withdrawn" {
            check(request(&state, "POST", &interrupt, None), 200);
            check(request(&state, "GET", &path, None), 200);
        }
        let mut restarted = false;
        if case == "interrupt" {
            let result = request(
                &state,
                "POST",
                &format!("/api/v1/hosted-sessions/{id}/restart"),
                None,
            );
            restarted = result.status == 200;
            assert!(restarted, "restart must succeed: {:?}", result.json_value());
            ws = state.subscribe();
        }
        go.send(()).unwrap();
        let result = other.join().unwrap();
        let frames: Vec<_> = std::iter::from_fn(|| ws.try_recv().ok()).collect();
        let events: Vec<&str> = frames.iter().map(|f| f.event.as_str()).collect();
        match case {
            "stale" => {
                assert_eq!(result.status, 200);
                assert_eq!(
                    result.json_value().unwrap()["outcome"],
                    "cancelled_or_expired"
                );
                assert_eq!(
                    driver.pending_permissions(),
                    vec![next],
                    "stale A response must not consume B"
                );
                assert!(
                    events.is_empty(),
                    "stale A response must not emit WS events: {events:?}"
                );
            }
            "absent" => {
                assert_eq!(result.status, 200);
                assert!(
                    !events.contains(&RES),
                    "stale A absence must not cancel B: {events:?}"
                );
                assert_eq!(driver.pending_permissions(), vec![next]);
            }
            "ordered" => {
                assert_eq!(result.status, 200);
                assert_eq!(result.json_value().unwrap()["outcome"], "confirmed");
                assert_eq!(
                    events,
                    vec![RES, REQ],
                    "resolution of A must be published strictly before request for B"
                );
                assert_eq!(frames[0].data["outcome"], "confirmed");
                assert_eq!(frames[1].data["permission"]["tool_call_id"], "tool-B");
                assert_eq!(driver.pending_permissions(), vec![next]);
            }
            "withdrawn" => {
                assert_eq!(result.status, 503);
                let resolved: Vec<_> = frames.iter().filter(|f| f.event == RES).collect();
                assert_eq!(
                    resolved.len(),
                    1,
                    "withdrawal during StillPending must emit exactly one cancellation: {frames:?}"
                );
                assert_eq!(resolved[0].data["outcome"], "cancelled_or_expired");
            }
            "interrupt" => {
                assert!(restarted);
                assert!(
                    !events.contains(&"session.interrupted"),
                    "stale session.interrupted event must be suppressed after restart: {events:?}"
                );
            }
            _ => unreachable!(),
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn post_confirmed_unannounced_reused_permission_announces_request_before_response() {
        use crate::ws::{
            ACP_EVENT_PERMISSION_REQUESTED as REQ, ACP_EVENT_PERMISSION_RESOLVED as RES,
        };

        let (home, state, factory) = interactive_fixture(true, false);
        let _ingress = WireIngress::start(&state).unwrap();
        check(
            request(&state, "PUT", SETTINGS, Some(json!({"acp_opt_in": true}))),
            200,
        );
        assert!(matches!(
            spin_up(&state, &home, factory.vendor_id()).status,
            200 | 201
        ));
        let id = format!("{}:acp-test", factory.vendor_id());
        let driver = factory.latest_driver();
        let path = format!("{SESSIONS}/{id}/permissions");
        let respond_path = format!("{path}/perm-init-1/respond");
        let initial = driver.pending_permissions()[0].clone();
        let mut successor = initial.clone();
        successor.tool_call_id = "tool-B".into();
        successor.title = Some("Second tool".into());

        let mut ws = state.subscribe();
        check(request(&state, "GET", &path, None), 200);

        // Responder 2 starts before A resolves and pauses before reading pending_permissions().
        let (stale_entered_tx, stale_entered_rx) = std::sync::mpsc::channel();
        let (stale_release_tx, stale_release_rx) = std::sync::mpsc::channel();
        let stale_state = state.clone();
        let stale_path = respond_path.clone();
        let stale_responder = std::thread::spawn(move || {
            let _guard = crate::acp_sessions::test_hooks::arm_pre_permission_lookup_gate(
                stale_entered_tx,
                stale_release_rx,
            );
            request(
                &stale_state,
                "POST",
                &stale_path,
                Some(json!({"decision": "deny"})),
            )
        });
        stale_entered_rx
            .recv_timeout(std::time::Duration::from_secs(3))
            .expect("stale responder should capture start_epoch and pause before lookup");

        // Responder 1 resolves A (Confirmed) and pauses after RES(A), before try_reconcile runs.
        let (finish_entered_tx, finish_entered_rx) = std::sync::mpsc::channel();
        let (finish_release_tx, finish_release_rx) = std::sync::mpsc::channel();
        let r1_state = state.clone();
        let r1_path = respond_path.clone();
        let responder_1 = std::thread::spawn(move || {
            let _guard = crate::acp_sessions::test_hooks::arm_pre_post_finish_reconcile_gate(
                finish_entered_tx,
                finish_release_rx,
            );
            request(
                &r1_state,
                "POST",
                &r1_path,
                Some(json!({"decision": "allow_once"})),
            )
        });
        finish_entered_rx
            .recv_timeout(std::time::Duration::from_secs(3))
            .expect("Responder 1 should pause after RES(A) before try_reconcile");

        // B is now pending on the driver while absent from announced_permissions.
        *driver.permissions.lock().unwrap() = vec![successor.clone()];
        driver
            .respond_calls
            .store(0, std::sync::atomic::Ordering::SeqCst);

        // Releasing pre-RES(A) stale responder in this window must NOT consume B.
        stale_release_tx.send(()).unwrap();
        let stale_resp = check(stale_responder.join().unwrap(), 200);
        assert_eq!(stale_resp["outcome"], "cancelled_or_expired");
        assert_eq!(
            driver
                .respond_calls
                .load(std::sync::atomic::Ordering::SeqCst),
            0,
            "pre-RES(A) responder must not invoke driver.respond() on unannounced B"
        );
        assert_eq!(driver.pending_permissions(), vec![successor.clone()]);

        // A fresh post-RES(A) respond directly for unannounced B must announce REQ(B) before RES(B).
        let fresh_resp = check(
            request(
                &state,
                "POST",
                &respond_path,
                Some(json!({"decision": "allow_once"})),
            ),
            200,
        );
        assert_eq!(fresh_resp["outcome"], "confirmed");
        assert_eq!(
            driver
                .respond_calls
                .load(std::sync::atomic::Ordering::SeqCst),
            1
        );

        finish_release_tx.send(()).unwrap();
        let r1_resp = check(responder_1.join().unwrap(), 200);
        assert_eq!(r1_resp["outcome"], "confirmed");
        assert!(driver.pending_permissions().is_empty());

        let frames: Vec<_> = std::iter::from_fn(|| ws.try_recv().ok()).collect();
        let events: Vec<&str> = frames.iter().map(|f| f.event.as_str()).collect();
        assert_eq!(
            events,
            vec![REQ, RES, REQ, RES],
            "subscribers must observe [REQ(A), RES(A), REQ(B), RES(B)]: {frames:?}"
        );
        assert_eq!(
            frames[0].data["permission"]["tool_call_id"],
            initial.tool_call_id
        );
        assert_eq!(frames[1].data["outcome"], "confirmed");
        assert_eq!(frames[2].data["permission"]["tool_call_id"], "tool-B");
        assert_eq!(frames[3].data["outcome"], "confirmed");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn pre_resolution_start_epoch_responder_does_not_consume_reused_successor() {
        use crate::ws::{
            ACP_EVENT_PERMISSION_REQUESTED as REQ, ACP_EVENT_PERMISSION_RESOLVED as RES,
        };

        let (home, state, factory) = interactive_fixture(true, false);
        let _ingress = WireIngress::start(&state).unwrap();
        check(
            request(&state, "PUT", SETTINGS, Some(json!({"acp_opt_in": true}))),
            200,
        );
        assert!(matches!(
            spin_up(&state, &home, factory.vendor_id()).status,
            200 | 201
        ));
        let id = format!("{}:acp-test", factory.vendor_id());
        let driver = factory.latest_driver();
        let path = format!("{SESSIONS}/{id}/permissions");
        let respond_path = format!("{path}/perm-init-1/respond");
        let initial = driver.pending_permissions()[0].clone();
        let mut perm_b = initial.clone();
        perm_b.tool_call_id = "tool-B".into();
        perm_b.title = Some("Second tool".into());
        let mut perm_c = initial;
        perm_c.tool_call_id = "tool-C".into();
        perm_c.title = Some("Third tool".into());

        let mut ws = state.subscribe();
        check(request(&state, "GET", &path, None), 200);
        assert_eq!(ws.try_recv().unwrap().event, REQ);

        // 1. Confirmed A -> announced B: responder started before A resolved reads matched = B
        //    after B is announced, and must NOT consume B or emit RES(B).
        let (entered_tx, entered_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let r2_state = state.clone();
        let r2_path = respond_path.clone();
        let responder_2 = std::thread::spawn(move || {
            let _guard = crate::acp_sessions::test_hooks::arm_pre_permission_lookup_gate(
                entered_tx, release_rx,
            );
            request(
                &r2_state,
                "POST",
                &r2_path,
                Some(json!({"decision": "deny"})),
            )
        });
        entered_rx
            .recv_timeout(std::time::Duration::from_secs(3))
            .expect("Responder 2 should capture start_epoch before A resolves");

        let r1 = check(
            request(
                &state,
                "POST",
                &respond_path,
                Some(json!({"decision": "allow_once"})),
            ),
            200,
        );
        assert_eq!(r1["outcome"], "confirmed");
        let res_a = ws.try_recv().expect("RES(A)");
        assert_eq!(res_a.event, RES);
        assert_eq!(res_a.data["outcome"], "confirmed");

        *driver.permissions.lock().unwrap() = vec![perm_b.clone()];
        check(request(&state, "GET", &path, None), 200);
        let req_b = ws.try_recv().expect("REQ(B)");
        assert_eq!(req_b.event, REQ);
        assert_eq!(req_b.data["permission"]["tool_call_id"], "tool-B");

        driver
            .respond_calls
            .store(0, std::sync::atomic::Ordering::SeqCst);
        release_tx.send(()).unwrap();
        let r2 = check(responder_2.join().unwrap(), 200);
        assert_eq!(r2["outcome"], "cancelled_or_expired");
        assert_eq!(
            driver
                .respond_calls
                .load(std::sync::atomic::Ordering::SeqCst),
            0,
            "pre-resolution Responder 2 must not call driver.respond() on B"
        );
        assert_eq!(driver.pending_permissions().len(), 1);
        assert_eq!(driver.pending_permissions(), vec![perm_b]);
        assert!(
            ws.try_recv().is_err(),
            "rejected pre-resolution Responder 2 must emit zero WS events"
        );

        // 2. OutcomeUnknown B -> announced C: responder started before B ended with OutcomeUnknown
        //    must likewise be blocked from consuming reused successor C.
        let (entered_tx, entered_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let r3_state = state.clone();
        let r3_path = respond_path.clone();
        let responder_3 = std::thread::spawn(move || {
            let _guard = crate::acp_sessions::test_hooks::arm_pre_permission_lookup_gate(
                entered_tx, release_rx,
            );
            request(
                &r3_state,
                "POST",
                &r3_path,
                Some(json!({"decision": "deny"})),
            )
        });
        entered_rx
            .recv_timeout(std::time::Duration::from_secs(3))
            .expect("Responder 3 should capture start_epoch before OutcomeUnknown");

        *driver.respond_outcome_override.lock().unwrap() = Some(
            fl_core::vendor_adapter::TurnDeliveryOutcome::OutcomeUnknown {
                stage: "session/request_permission".into(),
                message: "stdio closed after write".into(),
            },
        );
        let b_resp = check(
            request(
                &state,
                "POST",
                &respond_path,
                Some(json!({"decision": "allow_once"})),
            ),
            200,
        );
        assert_eq!(b_resp["outcome"], "outcome_unknown");
        let res_b = ws.try_recv().expect("RES(B, outcome_unknown)");
        assert_eq!(res_b.event, RES);
        assert_eq!(res_b.data["outcome"], "outcome_unknown");

        *driver.respond_outcome_override.lock().unwrap() = None;
        *driver.permissions.lock().unwrap() = vec![perm_c.clone()];
        check(request(&state, "GET", &path, None), 200);
        let req_c = ws.try_recv().expect("REQ(C)");
        assert_eq!(req_c.event, REQ);
        assert_eq!(req_c.data["permission"]["tool_call_id"], "tool-C");

        driver
            .respond_calls
            .store(0, std::sync::atomic::Ordering::SeqCst);
        release_tx.send(()).unwrap();
        let r3 = check(responder_3.join().unwrap(), 200);
        assert_eq!(r3["outcome"], "cancelled_or_expired");
        assert_eq!(
            driver
                .respond_calls
                .load(std::sync::atomic::Ordering::SeqCst),
            0,
            "pre-OutcomeUnknown Responder 3 must not call driver.respond() on C"
        );
        assert_eq!(driver.pending_permissions().len(), 1);
        assert_eq!(driver.pending_permissions(), vec![perm_c]);
        assert!(
            ws.try_recv().is_err(),
            "rejected pre-OutcomeUnknown Responder 3 must emit zero WS events"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn unannounced_interrupted_permission_emits_no_request_or_resolution_events() {
        use crate::ws::{
            ACP_EVENT_PERMISSION_REQUESTED as REQ, ACP_EVENT_PERMISSION_RESOLVED as RES,
        };

        let (home, state, factory) = interactive_fixture(true, false);
        *factory.allow_resume.lock().unwrap() = true;
        let _ingress = WireIngress::start(&state).unwrap();
        check(
            request(&state, "PUT", SETTINGS, Some(json!({"acp_opt_in": true}))),
            200,
        );
        assert!(matches!(
            spin_up(&state, &home, factory.vendor_id()).status,
            200 | 201
        ));
        let id = format!("{}:acp-test", factory.vendor_id());
        let driver = factory.latest_driver();
        *driver.active_turn.lock().unwrap() = Some("turn-init-1".into());
        driver
            .interrupt_clears_permissions
            .store(true, std::sync::atomic::Ordering::SeqCst);
        let path = format!("{SESSIONS}/{id}/permissions");
        let resp = format!("{path}/perm-init-1/respond");
        let interrupt = format!("{SESSIONS}/{id}/interrupt");

        // Do NOT call GET /permissions first: perm-init-1 is still unannounced when POST reads it.
        let mut ws = state.subscribe();
        let (tx, rx) = std::sync::mpsc::channel();
        let (go, wait) = std::sync::mpsc::channel();
        let s = state.clone();
        let p = resp.clone();
        *driver.pending_read_gate.lock().unwrap() = Some((tx, wait));
        let other =
            std::thread::spawn(move || request(&s, "POST", &p, Some(json!({"decision":"deny"}))));
        rx.recv_timeout(std::time::Duration::from_secs(3)).unwrap();

        check(request(&state, "POST", &interrupt, None), 200);
        assert!(driver.pending_permissions().is_empty());

        go.send(()).unwrap();
        let result = check(other.join().unwrap(), 200);
        assert_eq!(result["outcome"], "cancelled_or_expired");
        assert_eq!(
            driver
                .respond_calls
                .load(std::sync::atomic::Ordering::SeqCst),
            0,
            "interrupted unannounced permission must not dispatch driver.respond()"
        );

        let events: Vec<_> = std::iter::from_fn(|| ws.try_recv().ok())
            .map(|frame| frame.event)
            .collect();
        assert!(
            events.iter().any(|e| e == "session.interrupted"),
            "expected session.interrupted event: {events:?}"
        );
        assert!(
            !events.iter().any(|e| e == REQ),
            "unexpected permission_requested after interrupt: {events:?}"
        );
        assert!(
            !events.iter().any(|e| e == RES),
            "unexpected permission_resolved after interrupt: {events:?}"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn unannounced_interrupted_permission_paused_after_second_read_emits_no_events() {
        use crate::ws::{
            ACP_EVENT_PERMISSION_REQUESTED as REQ, ACP_EVENT_PERMISSION_RESOLVED as RES,
        };

        let (home, state, factory) = interactive_fixture(true, false);
        *factory.allow_resume.lock().unwrap() = true;
        let _ingress = WireIngress::start(&state).unwrap();
        check(
            request(&state, "PUT", SETTINGS, Some(json!({"acp_opt_in": true}))),
            200,
        );
        assert!(matches!(
            spin_up(&state, &home, factory.vendor_id()).status,
            200 | 201
        ));
        let id = format!("{}:acp-test", factory.vendor_id());
        let driver = factory.latest_driver();
        *driver.active_turn.lock().unwrap() = Some("turn-init-1".into());
        driver
            .interrupt_clears_permissions
            .store(true, std::sync::atomic::Ordering::SeqCst);
        let path = format!("{SESSIONS}/{id}/permissions");
        let resp = format!("{path}/perm-init-1/respond");
        let interrupt = format!("{SESSIONS}/{id}/interrupt");

        // Do NOT call GET /permissions first: perm-init-1 is still unannounced when POST reads it.
        let mut ws = state.subscribe();
        let (tx, rx) = std::sync::mpsc::channel();
        let (go, wait) = std::sync::mpsc::channel();
        let s = state.clone();
        let p = resp.clone();
        *driver.pending_read_gate.lock().unwrap() = Some((tx, wait));
        let other =
            std::thread::spawn(move || request(&s, "POST", &p, Some(json!({"decision":"deny"}))));
        rx.recv_timeout(std::time::Duration::from_secs(3)).unwrap();

        // Pause the post-claim second read just after it copies A.
        let (tx2, rx2) = std::sync::mpsc::channel();
        let (go2, wait2) = std::sync::mpsc::channel();
        *driver.pending_read_gate.lock().unwrap() = Some((tx2, wait2));
        go.send(()).unwrap();
        rx2.recv_timeout(std::time::Duration::from_secs(3)).unwrap();

        check(request(&state, "POST", &interrupt, None), 200);
        assert!(driver.pending_permissions().is_empty());

        go2.send(()).unwrap();
        let result = check(other.join().unwrap(), 200);
        assert_eq!(result["outcome"], "cancelled_or_expired");
        let events: Vec<_> = std::iter::from_fn(|| ws.try_recv().ok())
            .map(|frame| frame.event)
            .collect();
        assert!(
            events.iter().any(|e| e == "session.interrupted"),
            "expected session.interrupted event: {events:?}"
        );
        assert!(
            !events.iter().any(|e| e == REQ),
            "unexpected permission_requested after interrupt: {events:?}"
        );
        assert!(
            !events.iter().any(|e| e == RES),
            "unexpected permission_resolved after interrupt: {events:?}"
        );
        assert_eq!(
            driver
                .respond_calls
                .load(std::sync::atomic::Ordering::SeqCst),
            0,
            "interrupted unannounced permission must not dispatch driver.respond()"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn stale_pre_lookup_post_across_interrupted_unannounced_permission_cannot_consume_successor()
     {
        use crate::ws::{
            ACP_EVENT_PERMISSION_REQUESTED as REQ, ACP_EVENT_PERMISSION_RESOLVED as RES,
        };

        let (home, state, factory) = interactive_fixture(true, false);
        *factory.allow_resume.lock().unwrap() = true;
        let _ingress = WireIngress::start(&state).unwrap();
        check(
            request(&state, "PUT", SETTINGS, Some(json!({"acp_opt_in": true}))),
            200,
        );
        assert!(matches!(
            spin_up(&state, &home, factory.vendor_id()).status,
            200 | 201
        ));
        let id = format!("{}:acp-test", factory.vendor_id());
        let driver = factory.latest_driver();
        *driver.active_turn.lock().unwrap() = Some("turn-init-1".into());
        driver
            .interrupt_clears_permissions
            .store(true, std::sync::atomic::Ordering::SeqCst);
        let path = format!("{SESSIONS}/{id}/permissions");
        let resp = format!("{path}/perm-init-1/respond");
        let interrupt = format!("{SESSIONS}/{id}/interrupt");

        // Do NOT call GET /permissions first: perm-init-1 is still unannounced when POST reads it.
        let mut successor = driver.pending_permissions()[0].clone();
        successor.request.turn_id = "later-turn".into();
        successor.tool_call_id = "tool-B".into();
        successor.title = Some("Second tool".into());

        // Responder 2 starts before A resolves and pauses before reading pending_permissions().
        let (stale_entered_tx, stale_entered_rx) = std::sync::mpsc::channel();
        let (stale_release_tx, stale_release_rx) = std::sync::mpsc::channel();
        let stale_state = state.clone();
        let stale_path = resp.clone();
        let stale_responder = std::thread::spawn(move || {
            let _guard = crate::acp_sessions::test_hooks::arm_pre_permission_lookup_gate(
                stale_entered_tx,
                stale_release_rx,
            );
            request(
                &stale_state,
                "POST",
                &stale_path,
                Some(json!({"decision": "allow_once"})),
            )
        });
        stale_entered_rx
            .recv_timeout(std::time::Duration::from_secs(3))
            .expect("stale responder should capture start_epoch and pause before lookup");

        let mut ws = state.subscribe();
        let (tx, rx) = std::sync::mpsc::channel();
        let (go, wait) = std::sync::mpsc::channel();
        let s = state.clone();
        let p = resp.clone();
        *driver.pending_read_gate.lock().unwrap() = Some((tx, wait));
        let other =
            std::thread::spawn(move || request(&s, "POST", &p, Some(json!({"decision":"deny"}))));
        rx.recv_timeout(std::time::Duration::from_secs(3)).unwrap();

        check(request(&state, "POST", &interrupt, None), 200);
        assert!(driver.pending_permissions().is_empty());

        go.send(()).unwrap();
        let result = check(other.join().unwrap(), 200);
        assert_eq!(result["outcome"], "cancelled_or_expired");
        assert_eq!(
            driver
                .respond_calls
                .load(std::sync::atomic::Ordering::SeqCst),
            0,
            "interrupted unannounced permission must not dispatch driver.respond()"
        );

        let events: Vec<_> = std::iter::from_fn(|| ws.try_recv().ok())
            .map(|frame| frame.event)
            .collect();
        assert!(
            events.iter().any(|e| e == "session.interrupted"),
            "expected session.interrupted event: {events:?}"
        );
        assert!(
            !events.iter().any(|e| e == REQ),
            "unexpected permission_requested after interrupt: {events:?}"
        );
        assert!(
            !events.iter().any(|e| e == RES),
            "unexpected permission_resolved after interrupt: {events:?}"
        );

        *driver.active_turn.lock().unwrap() = Some("later-turn".into());
        *driver.permissions.lock().unwrap() = vec![successor.clone()];
        stale_release_tx.send(()).unwrap();
        let stale = check(stale_responder.join().unwrap(), 200);
        let calls = driver
            .respond_calls
            .load(std::sync::atomic::Ordering::SeqCst);
        let pending = driver.pending_permissions();
        assert_eq!(
            (stale["outcome"].as_str(), calls, pending.len()),
            (Some("cancelled_or_expired"), 0, 1),
            "stale response {stale:?}"
        );
        assert_eq!(pending, vec![successor]);
        let fresh = check(
            request(
                &state,
                "POST",
                &resp,
                Some(json!({"decision": "allow_once"})),
            ),
            200,
        );
        assert_eq!(fresh["outcome"], "confirmed");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn announced_interrupted_permission_paused_after_second_read_resolves_once_and_blocks_stale()
     {
        use crate::ws::{
            ACP_EVENT_PERMISSION_REQUESTED as REQ, ACP_EVENT_PERMISSION_RESOLVED as RES,
        };

        let (home, state, factory) = interactive_fixture(true, false);
        *factory.allow_resume.lock().unwrap() = true;
        let _ingress = WireIngress::start(&state).unwrap();
        check(
            request(&state, "PUT", SETTINGS, Some(json!({"acp_opt_in": true}))),
            200,
        );
        assert!(matches!(
            spin_up(&state, &home, factory.vendor_id()).status,
            200 | 201
        ));
        let id = format!("{}:acp-test", factory.vendor_id());
        let driver = factory.latest_driver();
        *driver.active_turn.lock().unwrap() = Some("turn-init-1".into());
        driver
            .interrupt_clears_permissions
            .store(true, std::sync::atomic::Ordering::SeqCst);
        let path = format!("{SESSIONS}/{id}/permissions");
        let resp = format!("{path}/perm-init-1/respond");
        let interrupt = format!("{SESSIONS}/{id}/interrupt");

        let mut successor = driver.pending_permissions()[0].clone();
        successor.request.turn_id = "later-turn".into();
        successor.tool_call_id = "tool-B".into();
        successor.title = Some("Second tool".into());

        // Announce A first via GET /permissions.
        let mut ws = state.subscribe();
        check(request(&state, "GET", &path, None), 200);
        assert_eq!(ws.try_recv().unwrap().event, REQ);

        // Stale pre-lookup responder captures start_epoch before the interrupt.
        let (stale_entered_tx, stale_entered_rx) = std::sync::mpsc::channel();
        let (stale_release_tx, stale_release_rx) = std::sync::mpsc::channel();
        let stale_state = state.clone();
        let stale_path = resp.clone();
        let stale_responder = std::thread::spawn(move || {
            let _guard = crate::acp_sessions::test_hooks::arm_pre_permission_lookup_gate(
                stale_entered_tx,
                stale_release_rx,
            );
            request(
                &stale_state,
                "POST",
                &stale_path,
                Some(json!({"decision": "allow_once"})),
            )
        });
        stale_entered_rx
            .recv_timeout(std::time::Duration::from_secs(3))
            .expect("stale responder should capture start_epoch before interrupt");

        // Primary responder claims A and pauses at the post-claim second read right after copying A.
        let (tx, rx) = std::sync::mpsc::channel();
        let (go, wait) = std::sync::mpsc::channel();
        let s = state.clone();
        let p = resp.clone();
        *driver.pending_read_gate.lock().unwrap() = Some((tx, wait));
        let other =
            std::thread::spawn(move || request(&s, "POST", &p, Some(json!({"decision":"deny"}))));
        rx.recv_timeout(std::time::Duration::from_secs(3)).unwrap();

        let (tx2, rx2) = std::sync::mpsc::channel();
        let (go2, wait2) = std::sync::mpsc::channel();
        *driver.pending_read_gate.lock().unwrap() = Some((tx2, wait2));
        go.send(()).unwrap();
        rx2.recv_timeout(std::time::Duration::from_secs(3)).unwrap();

        check(request(&state, "POST", &interrupt, None), 200);
        assert!(driver.pending_permissions().is_empty());

        go2.send(()).unwrap();
        let result = check(other.join().unwrap(), 200);
        assert_eq!(result["outcome"], "cancelled_or_expired");
        assert_eq!(
            driver
                .respond_calls
                .load(std::sync::atomic::Ordering::SeqCst),
            0,
            "interrupted announced permission must not dispatch driver.respond()"
        );

        let frames: Vec<_> = std::iter::from_fn(|| ws.try_recv().ok()).collect();
        let events: Vec<&str> = frames.iter().map(|f| f.event.as_str()).collect();
        assert!(
            events.contains(&"session.interrupted"),
            "expected session.interrupted event: {events:?}"
        );
        assert!(
            !events.contains(&REQ),
            "must not emit duplicate REQ(A) after interrupt: {events:?}"
        );
        let res_frames: Vec<_> = frames.iter().filter(|f| f.event == RES).collect();
        assert_eq!(
            res_frames.len(),
            1,
            "expected RES(A, cancelled_or_expired) exactly once: {frames:?}"
        );
        assert_eq!(res_frames[0].data["outcome"], "cancelled_or_expired");

        // Later-turn B on same request_id must be protected from the stale pre-lookup POST.
        *driver.active_turn.lock().unwrap() = Some("later-turn".into());
        *driver.permissions.lock().unwrap() = vec![successor.clone()];
        stale_release_tx.send(()).unwrap();
        let stale = check(stale_responder.join().unwrap(), 200);
        assert_eq!(stale["outcome"], "cancelled_or_expired");
        assert_eq!(
            driver
                .respond_calls
                .load(std::sync::atomic::Ordering::SeqCst),
            0,
            "stale pre-lookup POST must not consume B"
        );
        assert_eq!(driver.pending_permissions(), vec![successor]);

        let fresh = check(
            request(
                &state,
                "POST",
                &resp,
                Some(json!({"decision": "allow_once"})),
            ),
            200,
        );
        assert_eq!(fresh["outcome"], "confirmed");
        assert_eq!(
            driver
                .respond_calls
                .load(std::sync::atomic::Ordering::SeqCst),
            1
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn paused_uncertain_interrupt_with_withdrawal_defers_sync_and_invalidates_stale() {
        use crate::ws::{
            ACP_EVENT_PERMISSION_REQUESTED as REQ, ACP_EVENT_PERMISSION_RESOLVED as RES,
        };

        let (home, state, factory) = interactive_fixture(true, false);
        *factory.allow_resume.lock().unwrap() = true;
        let _ingress = WireIngress::start(&state).unwrap();
        check(
            request(&state, "PUT", SETTINGS, Some(json!({"acp_opt_in": true}))),
            200,
        );
        assert!(matches!(
            spin_up(&state, &home, factory.vendor_id()).status,
            200 | 201
        ));
        let id = format!("{}:acp-test", factory.vendor_id());
        let driver = factory.latest_driver();
        *driver.active_turn.lock().unwrap() = Some("turn-init-1".into());
        driver
            .interrupt_clears_permissions
            .store(true, std::sync::atomic::Ordering::SeqCst);

        let initial = driver.pending_permissions()[0].clone();
        let mut perm_a2 = initial.clone();
        perm_a2.request.request_id = "perm-init-2".into();
        perm_a2.tool_call_id = "tc-init-2".into();
        *driver.permissions.lock().unwrap() = vec![initial.clone(), perm_a2];

        let mut successor = initial;
        successor.request.turn_id = "later-turn".into();
        successor.tool_call_id = "tool-B".into();
        successor.title = Some("Second tool".into());

        let path = format!("{SESSIONS}/{id}/permissions");
        let resp_1 = format!("{path}/perm-init-1/respond");
        let resp_2 = format!("{path}/perm-init-2/respond");
        let interrupt = format!("{SESSIONS}/{id}/interrupt");

        let mut ws = state.subscribe();

        // Stale pre-lookup responder captures start_epoch before the uncertain interrupt.
        let (stale_entered_tx, stale_entered_rx) = std::sync::mpsc::channel();
        let (stale_release_tx, stale_release_rx) = std::sync::mpsc::channel();
        let stale_state = state.clone();
        let stale_path = resp_1.clone();
        let stale_responder = std::thread::spawn(move || {
            let _guard = crate::acp_sessions::test_hooks::arm_pre_permission_lookup_gate(
                stale_entered_tx,
                stale_release_rx,
            );
            request(
                &stale_state,
                "POST",
                &stale_path,
                Some(json!({"decision": "allow_once"})),
            )
        });
        stale_entered_rx
            .recv_timeout(std::time::Duration::from_secs(3))
            .expect("stale responder should capture start_epoch before interrupt");

        // Responder 1 pauses at first read on unannounced perm-init-1 (tests BeginPermissionResponse::InterruptInProgress).
        let (r1_entered_tx, r1_entered_rx) = std::sync::mpsc::channel();
        let (r1_go_tx, r1_go_rx) = std::sync::mpsc::channel();
        let r1_state = state.clone();
        let r1_path = resp_1.clone();
        *driver.pending_read_gate.lock().unwrap() = Some((r1_entered_tx, r1_go_rx));
        let responder_1 = std::thread::spawn(move || {
            request(
                &r1_state,
                "POST",
                &r1_path,
                Some(json!({"decision": "deny"})),
            )
        });
        r1_entered_rx
            .recv_timeout(std::time::Duration::from_secs(3))
            .unwrap();

        // Responder 2 claims unannounced perm-init-2 and pauses at post-claim second read (tests EnsureAnnounced::InterruptInProgress).
        let (r2_a_tx, r2_a_rx) = std::sync::mpsc::channel();
        let (r2_a_go_tx, r2_a_go_rx) = std::sync::mpsc::channel();
        let r2_state = state.clone();
        let r2_path = resp_2.clone();
        *driver.pending_read_gate.lock().unwrap() = Some((r2_a_tx, r2_a_go_rx));
        let responder_2 = std::thread::spawn(move || {
            request(
                &r2_state,
                "POST",
                &r2_path,
                Some(json!({"decision": "deny"})),
            )
        });
        r2_a_rx
            .recv_timeout(std::time::Duration::from_secs(3))
            .unwrap();
        let (r2_b_tx, r2_b_rx) = std::sync::mpsc::channel();
        let (r2_b_go_tx, r2_b_go_rx) = std::sync::mpsc::channel();
        *driver.pending_read_gate.lock().unwrap() = Some((r2_b_tx, r2_b_go_rx));
        r2_a_go_tx.send(()).unwrap();
        r2_b_rx
            .recv_timeout(std::time::Duration::from_secs(3))
            .unwrap();

        // A GET /permissions poll reads unannounced [A1, A2] and pauses before re-acquiring drivers.
        let (get_entered_tx, get_entered_rx) = std::sync::mpsc::channel();
        let (get_go_tx, get_go_rx) = std::sync::mpsc::channel();
        let get_state = state.clone();
        let get_path = path.clone();
        let paused_get = std::thread::spawn(move || {
            let _guard = crate::acp_sessions::test_hooks::arm_pre_publish_lock_gate(
                get_entered_tx,
                get_go_rx,
            );
            request(&get_state, "GET", &get_path, None)
        });
        get_entered_rx
            .recv_timeout(std::time::Duration::from_secs(3))
            .expect("GET /permissions should pause after reading stale pending snapshot");

        // Start POST /interrupt that withdraws permissions, pauses mid-interrupt, and will return OutcomeUnknown.
        let (int_entered_tx, int_entered_rx) = std::sync::mpsc::channel();
        let (int_go_tx, int_go_rx) = std::sync::mpsc::channel();
        *driver.interrupt_gate.lock().unwrap() = Some((int_entered_tx, int_go_rx));
        *driver.interrupt_outcome_override.lock().unwrap() = Some(
            fl_core::vendor_adapter::TurnDeliveryOutcome::OutcomeUnknown {
                stage: "session/cancel".into(),
                message: "cancel confirmation timed out".into(),
            },
        );
        let int_state = state.clone();
        let int_path = interrupt.clone();
        let interrupt_thread =
            std::thread::spawn(move || request(&int_state, "POST", &int_path, None));
        int_entered_rx
            .recv_timeout(std::time::Duration::from_secs(3))
            .expect("interrupt should clear permissions and pause mid-interrupt");
        assert!(driver.pending_permissions().is_empty());

        // While paused mid-interrupt:
        // 1. Releasing the pre-interrupt GET discards stale [A1, A2] without spinning or emitting REQ.
        get_go_tx.send(()).unwrap();
        let paused_get_body = check(paused_get.join().unwrap(), 200);
        assert!(
            paused_get_body["permissions"]
                .as_array()
                .unwrap()
                .is_empty(),
            "stale pre-interrupt GET must not expose withdrawn unannounced permissions: {paused_get_body}"
        );

        // 2. A fresh concurrent GET /permissions returns promptly with zero driver I/O and no spin.
        let reads_before = driver
            .pending_permissions_calls
            .load(std::sync::atomic::Ordering::SeqCst);
        let live_get_body = check(request(&state, "GET", &path, None), 200);
        assert!(live_get_body["permissions"].as_array().unwrap().is_empty());
        assert_eq!(
            driver
                .pending_permissions_calls
                .load(std::sync::atomic::Ordering::SeqCst),
            reads_before,
            "GET /permissions during interrupt_in_progress must return without driver I/O or spin"
        );

        // 3. Both paused POST responders finish 200 cancelled_or_expired with respond_calls == 0 and zero REQ/RES.
        r1_go_tx.send(()).unwrap();
        assert_eq!(
            check(responder_1.join().unwrap(), 200)["outcome"],
            "cancelled_or_expired"
        );
        r2_b_go_tx.send(()).unwrap();
        assert_eq!(
            check(responder_2.join().unwrap(), 200)["outcome"],
            "cancelled_or_expired"
        );
        assert_eq!(
            driver
                .respond_calls
                .load(std::sync::atomic::Ordering::SeqCst),
            0
        );

        // Release interrupt returning OutcomeUnknown -> 502 interrupt_unconfirmed, NO session.interrupted.
        int_go_tx.send(()).unwrap();
        let int_body = check(interrupt_thread.join().unwrap(), 502);
        assert_eq!(int_body["code"], "interrupt_unconfirmed");

        let events: Vec<_> = std::iter::from_fn(|| ws.try_recv().ok())
            .map(|frame| frame.event)
            .collect();
        assert!(
            !events.iter().any(|e| e == "session.interrupted"),
            "OutcomeUnknown interrupt must not emit session.interrupted: {events:?}"
        );
        assert!(
            !events.iter().any(|e| e == REQ),
            "withdrawn unannounced permissions must not emit REQ: {events:?}"
        );
        assert!(
            !events.iter().any(|e| e == RES),
            "withdrawn unannounced permissions must not emit RES: {events:?}"
        );

        // Install later-turn B on perm-init-1 -> released old pre-lookup POST cannot consume B.
        *driver.active_turn.lock().unwrap() = Some("later-turn".into());
        *driver.permissions.lock().unwrap() = vec![successor.clone()];
        stale_release_tx.send(()).unwrap();
        let stale = check(stale_responder.join().unwrap(), 200);
        assert_eq!(stale["outcome"], "cancelled_or_expired");
        assert_eq!(
            driver
                .respond_calls
                .load(std::sync::atomic::Ordering::SeqCst),
            0
        );
        assert_eq!(driver.pending_permissions(), vec![successor]);

        // Fresh post-interrupt POST confirms B.
        let fresh = check(
            request(
                &state,
                "POST",
                &resp_1,
                Some(json!({"decision": "allow_once"})),
            ),
            200,
        );
        assert_eq!(fresh["outcome"], "confirmed");
        assert_eq!(
            driver
                .respond_calls
                .load(std::sync::atomic::Ordering::SeqCst),
            1
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn rejected_interrupt_preserves_still_pending_permissions_and_pre_interrupt_responders() {
        use crate::ws::ACP_EVENT_PERMISSION_RESOLVED as RES;

        let (home, state, factory) = interactive_fixture(true, false);
        *factory.allow_resume.lock().unwrap() = true;
        let _ingress = WireIngress::start(&state).unwrap();
        check(
            request(&state, "PUT", SETTINGS, Some(json!({"acp_opt_in": true}))),
            200,
        );
        assert!(matches!(
            spin_up(&state, &home, factory.vendor_id()).status,
            200 | 201
        ));
        let id = format!("{}:acp-test", factory.vendor_id());
        let driver = factory.latest_driver();
        *driver.active_turn.lock().unwrap() = Some("turn-init-1".into());
        // Interrupt is rejected and does NOT clear permissions.
        driver
            .interrupt_clears_permissions
            .store(false, std::sync::atomic::Ordering::SeqCst);

        let perm_a1 = driver.pending_permissions()[0].clone();
        let mut perm_a2 = perm_a1.clone();
        perm_a2.request.request_id = "perm-init-2".into();
        perm_a2.tool_call_id = "tc-init-2".into();
        *driver.permissions.lock().unwrap() = vec![perm_a1, perm_a2];

        let path = format!("{SESSIONS}/{id}/permissions");
        let resp_1 = format!("{path}/perm-init-1/respond");
        let resp_2 = format!("{path}/perm-init-2/respond");
        let interrupt = format!("{SESSIONS}/{id}/interrupt");

        let mut ws = state.subscribe();

        // Pre-interrupt responder for A1 captures start_epoch before the rejected interrupt.
        let (pre_entered_tx, pre_entered_rx) = std::sync::mpsc::channel();
        let (pre_release_tx, pre_release_rx) = std::sync::mpsc::channel();
        let pre_state = state.clone();
        let pre_path = resp_1.clone();
        let pre_interrupt_responder = std::thread::spawn(move || {
            let _guard = crate::acp_sessions::test_hooks::arm_pre_permission_lookup_gate(
                pre_entered_tx,
                pre_release_rx,
            );
            request(
                &pre_state,
                "POST",
                &pre_path,
                Some(json!({"decision": "allow_once"})),
            )
        });
        pre_entered_rx
            .recv_timeout(std::time::Duration::from_secs(3))
            .expect("pre-interrupt responder should capture start_epoch");

        // Responder for A2 claims A2 and pauses at post-claim second read before interrupt starts.
        let (r2_a_tx, r2_a_rx) = std::sync::mpsc::channel();
        let (r2_a_go_tx, r2_a_go_rx) = std::sync::mpsc::channel();
        let r2_state = state.clone();
        let r2_path = resp_2.clone();
        *driver.pending_read_gate.lock().unwrap() = Some((r2_a_tx, r2_a_go_rx));
        let claimed_responder = std::thread::spawn(move || {
            request(
                &r2_state,
                "POST",
                &r2_path,
                Some(json!({"decision": "allow_once"})),
            )
        });
        r2_a_rx
            .recv_timeout(std::time::Duration::from_secs(3))
            .unwrap();
        let (r2_b_tx, r2_b_rx) = std::sync::mpsc::channel();
        let (r2_b_go_tx, r2_b_go_rx) = std::sync::mpsc::channel();
        *driver.pending_read_gate.lock().unwrap() = Some((r2_b_tx, r2_b_go_rx));
        r2_a_go_tx.send(()).unwrap();
        r2_b_rx
            .recv_timeout(std::time::Duration::from_secs(3))
            .unwrap();

        // Pause a definite Rejected interrupt mid-flight.
        let (int_entered_tx, int_entered_rx) = std::sync::mpsc::channel();
        let (int_go_tx, int_go_rx) = std::sync::mpsc::channel();
        *driver.interrupt_gate.lock().unwrap() = Some((int_entered_tx, int_go_rx));
        *driver.interrupt_outcome_override.lock().unwrap() =
            Some(fl_core::vendor_adapter::TurnDeliveryOutcome::Rejected {
                reason: "interrupt refused by driver".into(),
            });
        let int_state = state.clone();
        let int_path = interrupt.clone();
        let interrupt_thread =
            std::thread::spawn(move || request(&int_state, "POST", &int_path, None));
        int_entered_rx
            .recv_timeout(std::time::Duration::from_secs(3))
            .expect("rejected interrupt should pause mid-flight");

        // Concurrent POST during paused interrupt (BeginPermissionResponse::InterruptInProgress) -> 409 interrupt_in_progress.
        let mid_conflict_1 = check(
            request(
                &state,
                "POST",
                &resp_1,
                Some(json!({"decision": "allow_once"})),
            ),
            409,
        );
        assert_eq!(mid_conflict_1["code"], "interrupt_in_progress");

        // Already-claimed POST resuming during paused interrupt (EnsureAnnounced::InterruptInProgress) -> 409 interrupt_in_progress.
        r2_b_go_tx.send(()).unwrap();
        let mid_conflict_2 = check(claimed_responder.join().unwrap(), 409);
        assert_eq!(mid_conflict_2["code"], "interrupt_in_progress");

        assert_eq!(driver.pending_permissions().len(), 2);
        assert_eq!(
            driver
                .respond_calls
                .load(std::sync::atomic::Ordering::SeqCst),
            0
        );

        // Release Rejected interrupt -> 409 interrupt_rejected, NO session.interrupted, NO cancellation.
        int_go_tx.send(()).unwrap();
        let rejected = check(interrupt_thread.join().unwrap(), 409);
        assert_eq!(rejected["code"], "interrupt_rejected");

        let mid_events: Vec<_> = std::iter::from_fn(|| ws.try_recv().ok())
            .map(|frame| frame.event)
            .collect();
        assert!(
            !mid_events.iter().any(|e| e == "session.interrupted"),
            "Rejected interrupt must not emit session.interrupted: {mid_events:?}"
        );
        assert!(
            !mid_events.iter().any(|e| e == RES),
            "Rejected interrupt and 409 interrupt_in_progress must not cancel pending permissions: {mid_events:?}"
        );

        // After rejection, pre-interrupt responder can STILL confirm A1.
        pre_release_tx.send(()).unwrap();
        let confirmed_pre = check(pre_interrupt_responder.join().unwrap(), 200);
        assert_eq!(confirmed_pre["outcome"], "confirmed");

        // And a fresh post-rejection responder can STILL confirm A2.
        let confirmed_fresh = check(
            request(
                &state,
                "POST",
                &resp_2,
                Some(json!({"decision": "allow_once"})),
            ),
            200,
        );
        assert_eq!(confirmed_fresh["outcome"], "confirmed");
        assert!(driver.pending_permissions().is_empty());
        assert_eq!(
            driver
                .respond_calls
                .load(std::sync::atomic::Ordering::SeqCst),
            2
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn resolved_history_blocks_pre_resolution_responder_at_255_withdrawals() {
        assert_pre_resolution_responder_blocked_after_withdrawals(255);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn resolved_history_eviction_watermark_blocks_pre_resolution_responder_at_256_withdrawals()
     {
        assert_pre_resolution_responder_blocked_after_withdrawals(256);
    }

    fn assert_pre_resolution_responder_blocked_after_withdrawals(count: usize) {
        use crate::ws::{
            ACP_EVENT_PERMISSION_REQUESTED as REQ, ACP_EVENT_PERMISSION_RESOLVED as RES,
        };

        let (home, state, factory) = interactive_fixture(true, false);
        let _ingress = WireIngress::start(&state).unwrap();
        check(
            request(&state, "PUT", SETTINGS, Some(json!({"acp_opt_in": true}))),
            200,
        );
        assert!(matches!(
            spin_up(&state, &home, factory.vendor_id()).status,
            200 | 201
        ));
        let id = format!("{}:acp-test", factory.vendor_id());
        let driver = factory.latest_driver();
        let path = format!("{SESSIONS}/{id}/permissions");
        let respond_path = format!("{path}/perm-init-1/respond");
        let initial = driver.pending_permissions()[0].clone();
        let mut perm_b = initial.clone();
        perm_b.tool_call_id = "tool-B".into();
        perm_b.request.turn_id = "later-turn".into();
        perm_b.title = Some("Second tool".into());
        let mut ws = state.subscribe();
        check(request(&state, "GET", &path, None), 200);
        assert_eq!(ws.try_recv().unwrap().event, REQ);

        // Responder 2 captures start_epoch before A resolves, then waits while A resolves and
        // `count` unrelated permissions are announced and withdrawn.
        let (entered_tx, entered_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let r2_state = state.clone();
        let r2_path = respond_path.clone();
        let responder_2 = std::thread::spawn(move || {
            let _guard = crate::acp_sessions::test_hooks::arm_pre_permission_lookup_gate(
                entered_tx, release_rx,
            );
            request(
                &r2_state,
                "POST",
                &r2_path,
                Some(json!({"decision": "deny"})),
            )
        });
        entered_rx
            .recv_timeout(std::time::Duration::from_secs(3))
            .expect("Responder 2 should capture start_epoch before A resolves");

        let r1 = check(
            request(
                &state,
                "POST",
                &respond_path,
                Some(json!({"decision": "allow_once"})),
            ),
            200,
        );
        assert_eq!(r1["outcome"], "confirmed");
        let res_a = ws.try_recv().expect("RES(A)");
        assert_eq!(res_a.event, RES);
        assert_eq!(res_a.data["outcome"], "confirmed");

        // Withdraw `count` unrelated permissions while the original HTTP request is waiting.
        *driver.permissions.lock().unwrap() = (0..count)
            .map(|n| {
                let mut item = initial.clone();
                item.request.request_id = format!("unrelated-{n}");
                item.tool_call_id = format!("tool-{n}");
                item
            })
            .collect();
        check(request(&state, "GET", &path, None), 200);
        driver.permissions.lock().unwrap().clear();
        check(request(&state, "GET", &path, None), 200);

        let mut ws = state.subscribe();
        *driver.permissions.lock().unwrap() = vec![perm_b.clone()];
        check(request(&state, "GET", &path, None), 200);
        let req_b = ws.try_recv().expect("REQ(B)");
        assert_eq!(req_b.event, REQ);
        assert_eq!(req_b.data["permission"]["tool_call_id"], "tool-B");

        driver
            .respond_calls
            .store(0, std::sync::atomic::Ordering::SeqCst);
        release_tx.send(()).unwrap();
        let r2 = check(responder_2.join().unwrap(), 200);
        assert_eq!(
            r2["outcome"],
            "cancelled_or_expired",
            "count={count} calls={} pending={}",
            driver
                .respond_calls
                .load(std::sync::atomic::Ordering::SeqCst),
            driver.pending_permissions().len()
        );
        assert_eq!(
            driver
                .respond_calls
                .load(std::sync::atomic::Ordering::SeqCst),
            0,
            "pre-resolution Responder 2 must not call driver.respond() on B"
        );
        assert_eq!(driver.pending_permissions().len(), 1);
        assert_eq!(driver.pending_permissions(), vec![perm_b]);
        assert!(
            ws.try_recv().is_err(),
            "rejected pre-resolution Responder 2 must emit zero WS events"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn outcome_unknown_interrupt_without_withdrawal_at_first_read_returns_stale_conflict_not_cancellation()
     {
        use crate::ws::{
            ACP_EVENT_PERMISSION_REQUESTED as REQ, ACP_EVENT_PERMISSION_RESOLVED as RES,
        };

        let (home, state, factory) = interactive_fixture(true, false);
        let _ingress = WireIngress::start(&state).unwrap();
        check(
            request(&state, "PUT", SETTINGS, Some(json!({"acp_opt_in": true}))),
            200,
        );
        assert!(matches!(
            spin_up(&state, &home, factory.vendor_id()).status,
            200 | 201
        ));
        let id = format!("{}:acp-test", factory.vendor_id());
        let driver = factory.latest_driver();
        *driver.active_turn.lock().unwrap() = Some("turn-init-1".into());
        // OutcomeUnknown interrupt does NOT withdraw A.
        driver
            .interrupt_clears_permissions
            .store(false, std::sync::atomic::Ordering::SeqCst);

        let path = format!("{SESSIONS}/{id}/permissions");
        let resp = format!("{path}/perm-init-1/respond");
        let interrupt = format!("{SESSIONS}/{id}/interrupt");

        // Announce A first via GET /permissions.
        let mut ws = state.subscribe();
        check(request(&state, "GET", &path, None), 200);
        assert_eq!(ws.try_recv().unwrap().event, REQ);

        // Pause the first read after copying A, before acquiring the claim.
        let (tx1, rx1) = std::sync::mpsc::channel();
        let (go1, wait1) = std::sync::mpsc::channel();
        let s = state.clone();
        let p = resp.clone();
        *driver.pending_read_gate.lock().unwrap() = Some((tx1, wait1));
        let claimed_post = std::thread::spawn(move || {
            request(&s, "POST", &p, Some(json!({"decision": "allow_once"})))
        });
        rx1.recv_timeout(std::time::Duration::from_secs(3)).unwrap();

        // OutcomeUnknown interrupt advances interrupt_invalidated_through_epoch without withdrawing A.
        *driver.interrupt_outcome_override.lock().unwrap() = Some(
            fl_core::vendor_adapter::TurnDeliveryOutcome::OutcomeUnknown {
                stage: "session/cancel".into(),
                message: "cancel confirmation timed out".into(),
            },
        );
        let int_body = check(request(&state, "POST", &interrupt, None), 502);
        assert_eq!(int_body["code"], "interrupt_unconfirmed");
        assert_eq!(driver.pending_permissions().len(), 1);

        // Resume the stale POST. A is still pending and has not been withdrawn.
        go1.send(()).unwrap();
        let conflict = check(claimed_post.join().unwrap(), 409);
        assert_eq!(conflict["code"], "stale_permission");
        assert_eq!(
            driver
                .respond_calls
                .load(std::sync::atomic::Ordering::SeqCst),
            0,
            "invalidated POST must not dispatch driver.respond()"
        );
        assert_eq!(driver.pending_permissions().len(), 1);

        let mid_events: Vec<_> = std::iter::from_fn(|| ws.try_recv().ok())
            .map(|frame| frame.event)
            .collect();
        assert!(
            !mid_events.iter().any(|e| e == RES),
            "still-pending permission must not emit bogus RES(A): {mid_events:?}"
        );
        assert!(
            !mid_events.iter().any(|e| e == REQ),
            "already-announced permission must not emit duplicate REQ(A): {mid_events:?}"
        );
        assert!(
            !mid_events.iter().any(|e| e == "session.interrupted"),
            "OutcomeUnknown interrupt must not emit session.interrupted: {mid_events:?}"
        );

        // A fresh POST confirms still-pending A cleanly.
        let fresh = check(
            request(
                &state,
                "POST",
                &resp,
                Some(json!({"decision": "allow_once"})),
            ),
            200,
        );
        assert_eq!(fresh["outcome"], "confirmed");
        assert_eq!(
            driver
                .respond_calls
                .load(std::sync::atomic::Ordering::SeqCst),
            1
        );
        assert!(driver.pending_permissions().is_empty());

        let final_frames: Vec<_> = std::iter::from_fn(|| ws.try_recv().ok()).collect();
        assert_eq!(final_frames.len(), 1, "{final_frames:?}");
        assert_eq!(final_frames[0].event, RES);
        assert_eq!(final_frames[0].data["outcome"], "confirmed");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn outcome_unknown_interrupt_unannounced_or_superseded_at_first_read_returns_cancellation()
     {
        use crate::ws::{
            ACP_EVENT_PERMISSION_REQUESTED as REQ, ACP_EVENT_PERMISSION_RESOLVED as RES,
        };

        // Control 1: unannounced A paused at first read before OutcomeUnknown interrupt without
        // withdrawal still returns 200 cancelled_or_expired with zero respond calls.
        {
            let (home, state, factory) = interactive_fixture(true, false);
            let _ingress = WireIngress::start(&state).unwrap();
            check(
                request(&state, "PUT", SETTINGS, Some(json!({"acp_opt_in": true}))),
                200,
            );
            assert!(matches!(
                spin_up(&state, &home, factory.vendor_id()).status,
                200 | 201
            ));
            let id = format!("{}:acp-test", factory.vendor_id());
            let driver = factory.latest_driver();
            *driver.active_turn.lock().unwrap() = Some("turn-init-1".into());
            driver
                .interrupt_clears_permissions
                .store(false, std::sync::atomic::Ordering::SeqCst);

            let path = format!("{SESSIONS}/{id}/permissions");
            let resp = format!("{path}/perm-init-1/respond");
            let interrupt = format!("{SESSIONS}/{id}/interrupt");

            // Do NOT announce A via GET /permissions before the stale POST starts.
            let mut ws = state.subscribe();
            let (tx1, rx1) = std::sync::mpsc::channel();
            let (go1, wait1) = std::sync::mpsc::channel();
            let s = state.clone();
            let p = resp.clone();
            *driver.pending_read_gate.lock().unwrap() = Some((tx1, wait1));
            let stale_post = std::thread::spawn(move || {
                request(&s, "POST", &p, Some(json!({"decision": "allow_once"})))
            });
            rx1.recv_timeout(std::time::Duration::from_secs(3)).unwrap();

            *driver.interrupt_outcome_override.lock().unwrap() = Some(
                fl_core::vendor_adapter::TurnDeliveryOutcome::OutcomeUnknown {
                    stage: "session/cancel".into(),
                    message: "cancel confirmation timed out".into(),
                },
            );
            let int_body = check(request(&state, "POST", &interrupt, None), 502);
            assert_eq!(int_body["code"], "interrupt_unconfirmed");
            assert_eq!(driver.pending_permissions().len(), 1);
            // Post-interrupt sync announces still-pending A at an epoch > start_epoch.
            let post_int_frames: Vec<_> = std::iter::from_fn(|| ws.try_recv().ok()).collect();
            assert_eq!(post_int_frames.len(), 1, "{post_int_frames:?}");
            assert_eq!(post_int_frames[0].event, REQ);

            go1.send(()).unwrap();
            let stale_body = check(stale_post.join().unwrap(), 200);
            assert_eq!(stale_body["outcome"], "cancelled_or_expired");
            assert_eq!(
                driver
                    .respond_calls
                    .load(std::sync::atomic::Ordering::SeqCst),
                0
            );
            assert_eq!(driver.pending_permissions().len(), 1);
            assert!(
                ws.try_recv().is_err(),
                "unannounced stale cancellation must emit zero WS events"
            );

            // Fresh POST still confirms live A cleanly.
            let fresh = check(
                request(
                    &state,
                    "POST",
                    &resp,
                    Some(json!({"decision": "allow_once"})),
                ),
                200,
            );
            assert_eq!(fresh["outcome"], "confirmed");
            assert_eq!(
                driver
                    .respond_calls
                    .load(std::sync::atomic::Ordering::SeqCst),
                1
            );
            assert!(driver.pending_permissions().is_empty());
            let final_frames: Vec<_> = std::iter::from_fn(|| ws.try_recv().ok()).collect();
            assert_eq!(final_frames.len(), 1, "{final_frames:?}");
            assert_eq!(final_frames[0].event, RES);
            assert_eq!(final_frames[0].data["outcome"], "confirmed");
        }

        // Control 2: A is withdrawn and superseded by later-turn B (announced after start_epoch);
        // stale POST (both pre-lookup reading announced B and first-read copying A) returns 200
        // cancelled_or_expired, never dispatches respond, and fresh POST confirms B.
        for pause_before_lookup in [false, true] {
            let (home, state, factory) = interactive_fixture(true, false);
            let _ingress = WireIngress::start(&state).unwrap();
            check(
                request(&state, "PUT", SETTINGS, Some(json!({"acp_opt_in": true}))),
                200,
            );
            assert!(matches!(
                spin_up(&state, &home, factory.vendor_id()).status,
                200 | 201
            ));
            let id = format!("{}:acp-test", factory.vendor_id());
            let driver = factory.latest_driver();
            *driver.active_turn.lock().unwrap() = Some("turn-init-1".into());
            driver
                .interrupt_clears_permissions
                .store(true, std::sync::atomic::Ordering::SeqCst);

            let perm_a = driver.pending_permissions()[0].clone();
            let mut perm_b = perm_a.clone();
            perm_b.request.turn_id = "later-turn".into();
            perm_b.tool_call_id = "tool-B".into();
            perm_b.title = Some("Second tool".into());

            let path = format!("{SESSIONS}/{id}/permissions");
            let resp = format!("{path}/perm-init-1/respond");
            let interrupt = format!("{SESSIONS}/{id}/interrupt");

            let mut ws = state.subscribe();
            if !pause_before_lookup {
                // Announce A before start_epoch so we verify superseded announced A too.
                check(request(&state, "GET", &path, None), 200);
                assert_eq!(ws.try_recv().unwrap().event, REQ);
            }

            let (tx1, rx1) = std::sync::mpsc::channel();
            let (go1, wait1) = std::sync::mpsc::channel();
            let s = state.clone();
            let p = resp.clone();
            let stale_post = if pause_before_lookup {
                std::thread::spawn(move || {
                    let _guard =
                        crate::acp_sessions::test_hooks::arm_pre_permission_lookup_gate(tx1, wait1);
                    request(&s, "POST", &p, Some(json!({"decision": "deny"})))
                })
            } else {
                *driver.pending_read_gate.lock().unwrap() = Some((tx1, wait1));
                std::thread::spawn(move || {
                    request(&s, "POST", &p, Some(json!({"decision": "deny"})))
                })
            };
            rx1.recv_timeout(std::time::Duration::from_secs(3)).unwrap();

            // OutcomeUnknown interrupt withdraws A and advances interrupt_invalidated_through_epoch.
            *driver.interrupt_outcome_override.lock().unwrap() = Some(
                fl_core::vendor_adapter::TurnDeliveryOutcome::OutcomeUnknown {
                    stage: "session/cancel".into(),
                    message: "cancel confirmation timed out".into(),
                },
            );
            let int_body = check(request(&state, "POST", &interrupt, None), 502);
            assert_eq!(int_body["code"], "interrupt_unconfirmed");
            assert!(driver.pending_permissions().is_empty());

            // Later-turn B appears on the same request_id and is announced after start_epoch.
            *driver.active_turn.lock().unwrap() = Some("later-turn".into());
            *driver.permissions.lock().unwrap() = vec![perm_b.clone()];
            check(request(&state, "GET", &path, None), 200);
            let sync_frames: Vec<_> = std::iter::from_fn(|| ws.try_recv().ok()).collect();
            assert!(
                sync_frames.iter().any(|f| {
                    f.event == REQ && f.data["permission"]["tool_call_id"] == "tool-B"
                }),
                "expected REQ(B) after GET /permissions: {sync_frames:?}"
            );

            // Resume stale POST -> must return 200 cancelled_or_expired and never consume B.
            go1.send(()).unwrap();
            let stale_body = check(stale_post.join().unwrap(), 200);
            assert_eq!(
                stale_body["outcome"], "cancelled_or_expired",
                "pause_before_lookup={pause_before_lookup}: {stale_body}"
            );
            assert_eq!(
                driver
                    .respond_calls
                    .load(std::sync::atomic::Ordering::SeqCst),
                0,
                "stale POST must not call driver.respond() on B"
            );
            assert_eq!(driver.pending_permissions(), vec![perm_b]);
            assert!(
                ws.try_recv().is_err(),
                "stale POST must emit zero extra WS events"
            );

            // Fresh POST confirms live B cleanly with a single RES(B, confirmed).
            let fresh = check(
                request(
                    &state,
                    "POST",
                    &resp,
                    Some(json!({"decision": "allow_once"})),
                ),
                200,
            );
            assert_eq!(fresh["outcome"], "confirmed");
            assert_eq!(
                driver
                    .respond_calls
                    .load(std::sync::atomic::Ordering::SeqCst),
                1
            );
            assert!(driver.pending_permissions().is_empty());

            let final_frames: Vec<_> = std::iter::from_fn(|| ws.try_recv().ok()).collect();
            assert_eq!(final_frames.len(), 1, "{final_frames:?}");
            assert_eq!(final_frames[0].event, RES);
            assert_eq!(final_frames[0].data["outcome"], "confirmed");
        }

        // Control 3: previously announced A survives the OutcomeUnknown interrupt RPC, then is
        // withdrawn and superseded by unannounced later-turn B before the stale POST resumes
        // (no intervening GET /permissions), hitting StalePreviouslyAnnounced -> !still_pending ->
        // reconciles A as cancelled_or_expired without consuming B, and fresh POST confirms B.
        {
            let (home, state, factory) = interactive_fixture(true, false);
            let _ingress = WireIngress::start(&state).unwrap();
            check(
                request(&state, "PUT", SETTINGS, Some(json!({"acp_opt_in": true}))),
                200,
            );
            assert!(matches!(
                spin_up(&state, &home, factory.vendor_id()).status,
                200 | 201
            ));
            let id = format!("{}:acp-test", factory.vendor_id());
            let driver = factory.latest_driver();
            *driver.active_turn.lock().unwrap() = Some("turn-init-1".into());
            // Delayed cancel: A is still pending when the 502 interrupt response returns.
            driver
                .interrupt_clears_permissions
                .store(false, std::sync::atomic::Ordering::SeqCst);

            let perm_a = driver.pending_permissions()[0].clone();
            let mut perm_b = perm_a.clone();
            perm_b.request.turn_id = "later-turn".into();
            perm_b.tool_call_id = "tool-B".into();
            perm_b.title = Some("Second tool".into());

            let path = format!("{SESSIONS}/{id}/permissions");
            let resp = format!("{path}/perm-init-1/respond");
            let interrupt = format!("{SESSIONS}/{id}/interrupt");

            let mut ws = state.subscribe();
            check(request(&state, "GET", &path, None), 200);
            assert_eq!(ws.try_recv().unwrap().event, REQ);

            let (tx1, rx1) = std::sync::mpsc::channel();
            let (go1, wait1) = std::sync::mpsc::channel();
            let s = state.clone();
            let p = resp.clone();
            *driver.pending_read_gate.lock().unwrap() = Some((tx1, wait1));
            let stale_post = std::thread::spawn(move || {
                request(&s, "POST", &p, Some(json!({"decision": "deny"})))
            });
            rx1.recv_timeout(std::time::Duration::from_secs(3)).unwrap();

            *driver.interrupt_outcome_override.lock().unwrap() = Some(
                fl_core::vendor_adapter::TurnDeliveryOutcome::OutcomeUnknown {
                    stage: "session/cancel".into(),
                    message: "cancel confirmation timed out".into(),
                },
            );
            let int_body = check(request(&state, "POST", &interrupt, None), 502);
            assert_eq!(int_body["code"], "interrupt_unconfirmed");
            assert_eq!(driver.pending_permissions().len(), 1);
            assert!(ws.try_recv().is_err());

            // Delayed cancel now withdraws A and later-turn B reuses the request_id.
            *driver.active_turn.lock().unwrap() = Some("later-turn".into());
            *driver.permissions.lock().unwrap() = vec![perm_b.clone()];

            go1.send(()).unwrap();
            let stale_body = check(stale_post.join().unwrap(), 200);
            assert_eq!(stale_body["outcome"], "cancelled_or_expired");
            assert_eq!(
                driver
                    .respond_calls
                    .load(std::sync::atomic::Ordering::SeqCst),
                0
            );
            assert_eq!(driver.pending_permissions(), vec![perm_b]);

            let mid_frames: Vec<_> = std::iter::from_fn(|| ws.try_recv().ok()).collect();
            assert_eq!(mid_frames.len(), 1, "{mid_frames:?}");
            assert_eq!(mid_frames[0].event, RES);
            assert_eq!(mid_frames[0].data["outcome"], "cancelled_or_expired");

            let fresh = check(
                request(
                    &state,
                    "POST",
                    &resp,
                    Some(json!({"decision": "allow_once"})),
                ),
                200,
            );
            assert_eq!(fresh["outcome"], "confirmed");
            assert_eq!(
                driver
                    .respond_calls
                    .load(std::sync::atomic::Ordering::SeqCst),
                1
            );
            assert!(driver.pending_permissions().is_empty());

            let final_frames: Vec<_> = std::iter::from_fn(|| ws.try_recv().ok()).collect();
            assert_eq!(final_frames.len(), 2, "{final_frames:?}");
            assert_eq!(final_frames[0].event, REQ);
            assert_eq!(final_frames[0].data["permission"]["tool_call_id"], "tool-B");
            assert_eq!(final_frames[1].event, RES);
            assert_eq!(final_frames[1].data["outcome"], "confirmed");
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn outcome_unknown_interrupt_without_withdrawal_returns_stale_conflict_not_cancellation()
    {
        use crate::ws::{
            ACP_EVENT_PERMISSION_REQUESTED as REQ, ACP_EVENT_PERMISSION_RESOLVED as RES,
        };

        let (home, state, factory) = interactive_fixture(true, false);
        let _ingress = WireIngress::start(&state).unwrap();
        check(
            request(&state, "PUT", SETTINGS, Some(json!({"acp_opt_in": true}))),
            200,
        );
        assert!(matches!(
            spin_up(&state, &home, factory.vendor_id()).status,
            200 | 201
        ));
        let id = format!("{}:acp-test", factory.vendor_id());
        let driver = factory.latest_driver();
        *driver.active_turn.lock().unwrap() = Some("turn-init-1".into());
        // OutcomeUnknown interrupt does NOT withdraw A.
        driver
            .interrupt_clears_permissions
            .store(false, std::sync::atomic::Ordering::SeqCst);

        let path = format!("{SESSIONS}/{id}/permissions");
        let resp = format!("{path}/perm-init-1/respond");
        let interrupt = format!("{SESSIONS}/{id}/interrupt");

        // Announce A first via GET /permissions.
        let mut ws = state.subscribe();
        check(request(&state, "GET", &path, None), 200);
        assert_eq!(ws.try_recv().unwrap().event, REQ);

        // Claim A with a POST and pause at its post-claim second read.
        let (tx1, rx1) = std::sync::mpsc::channel();
        let (go1, wait1) = std::sync::mpsc::channel();
        let s = state.clone();
        let p = resp.clone();
        *driver.pending_read_gate.lock().unwrap() = Some((tx1, wait1));
        let claimed_post = std::thread::spawn(move || {
            request(&s, "POST", &p, Some(json!({"decision": "allow_once"})))
        });
        rx1.recv_timeout(std::time::Duration::from_secs(3)).unwrap();

        let (tx2, rx2) = std::sync::mpsc::channel();
        let (go2, wait2) = std::sync::mpsc::channel();
        *driver.pending_read_gate.lock().unwrap() = Some((tx2, wait2));
        go1.send(()).unwrap();
        rx2.recv_timeout(std::time::Duration::from_secs(3)).unwrap();

        // OutcomeUnknown interrupt advances interrupt_invalidated_through_epoch without withdrawing A.
        *driver.interrupt_outcome_override.lock().unwrap() = Some(
            fl_core::vendor_adapter::TurnDeliveryOutcome::OutcomeUnknown {
                stage: "session/cancel".into(),
                message: "cancel confirmation timed out".into(),
            },
        );
        let int_body = check(request(&state, "POST", &interrupt, None), 502);
        assert_eq!(int_body["code"], "interrupt_unconfirmed");
        assert_eq!(driver.pending_permissions().len(), 1);

        // Resume paused POST -> EnsureAnnounced::InterruptedOrSuperseded sees A still pending -> 409 stale_permission.
        go2.send(()).unwrap();
        let conflict = check(claimed_post.join().unwrap(), 409);
        assert_eq!(conflict["code"], "stale_permission");
        assert_eq!(
            driver
                .respond_calls
                .load(std::sync::atomic::Ordering::SeqCst),
            0,
            "invalidated POST must not dispatch driver.respond()"
        );
        assert_eq!(driver.pending_permissions().len(), 1);

        let mid_events: Vec<_> = std::iter::from_fn(|| ws.try_recv().ok())
            .map(|frame| frame.event)
            .collect();
        assert!(
            !mid_events.iter().any(|e| e == RES),
            "still-pending permission must not emit bogus RES(A): {mid_events:?}"
        );
        assert!(
            !mid_events.iter().any(|e| e == REQ),
            "already-announced permission must not emit duplicate REQ(A): {mid_events:?}"
        );
        assert!(
            !mid_events.iter().any(|e| e == "session.interrupted"),
            "OutcomeUnknown interrupt must not emit session.interrupted: {mid_events:?}"
        );

        // A fresh POST confirms still-pending A cleanly.
        let fresh = check(
            request(
                &state,
                "POST",
                &resp,
                Some(json!({"decision": "allow_once"})),
            ),
            200,
        );
        assert_eq!(fresh["outcome"], "confirmed");
        assert_eq!(
            driver
                .respond_calls
                .load(std::sync::atomic::Ordering::SeqCst),
            1
        );
        assert!(driver.pending_permissions().is_empty());

        let final_frames: Vec<_> = std::iter::from_fn(|| ws.try_recv().ok()).collect();
        assert_eq!(final_frames.len(), 1, "{final_frames:?}");
        assert_eq!(final_frames[0].event, RES);
        assert_eq!(final_frames[0].data["outcome"], "confirmed");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn stale_not_dispatched_after_interrupt_does_not_poison_fresh_post_interrupt_successor() {
        assert_stale_absent_cleanup_does_not_poison_successor(true);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn stale_reconcile_interrupted_absent_does_not_poison_fresh_post_interrupt_successor() {
        assert_stale_absent_cleanup_does_not_poison_successor(false);
    }

    fn assert_stale_absent_cleanup_does_not_poison_successor(
        via_claimed_stale_not_dispatched: bool,
    ) {
        let (home, state, factory) = interactive_fixture(true, false);
        let _ingress = WireIngress::start(&state).unwrap();
        check(
            request(&state, "PUT", SETTINGS, Some(json!({"acp_opt_in": true}))),
            200,
        );
        assert!(matches!(
            spin_up(&state, &home, factory.vendor_id()).status,
            200 | 201
        ));
        let id = format!("{}:acp-test", factory.vendor_id());
        let driver = factory.latest_driver();
        *driver.active_turn.lock().unwrap() = Some("turn-init-1".into());
        driver
            .interrupt_clears_permissions
            .store(true, std::sync::atomic::Ordering::SeqCst);

        let initial = driver.pending_permissions()[0].clone();
        let mut successor = initial;
        successor.request.turn_id = "later-turn".into();
        successor.tool_call_id = "tool-B".into();
        successor.title = Some("Second tool".into());

        let path = format!("{SESSIONS}/{id}/permissions");
        let resp = format!("{path}/perm-init-1/respond");
        let interrupt = format!("{SESSIONS}/{id}/interrupt");

        // Do NOT call GET /permissions: A is unannounced when the stale responder starts.
        let (r1_read1_tx, r1_read1_rx) = std::sync::mpsc::channel();
        let (r1_read1_go_tx, r1_read1_go_rx) = std::sync::mpsc::channel();
        let (r1_pub_tx, r1_pub_rx) = std::sync::mpsc::channel();
        let (r1_pub_go_tx, r1_pub_go_rx) = std::sync::mpsc::channel();
        *driver.pending_read_gate.lock().unwrap() = Some((r1_read1_tx, r1_read1_go_rx));
        let r1_state = state.clone();
        let r1_path = resp.clone();
        let stale_responder = std::thread::spawn(move || {
            let _guard =
                crate::acp_sessions::test_hooks::arm_pre_publish_lock_gate(r1_pub_tx, r1_pub_go_rx);
            request(
                &r1_state,
                "POST",
                &r1_path,
                Some(json!({"decision": "deny"})),
            )
        });
        r1_read1_rx
            .recv_timeout(std::time::Duration::from_secs(3))
            .expect("stale responder should pause at first read");

        let r1_resume_tx = if via_claimed_stale_not_dispatched {
            let (r1_read2_tx, r1_read2_rx) = std::sync::mpsc::channel();
            let (r1_read2_go_tx, r1_read2_go_rx) = std::sync::mpsc::channel();
            *driver.pending_read_gate.lock().unwrap() = Some((r1_read2_tx, r1_read2_go_rx));
            r1_read1_go_tx.send(()).unwrap();
            r1_read2_rx
                .recv_timeout(std::time::Duration::from_secs(3))
                .expect("stale responder should claim A and pause at post-claim second read");
            r1_read2_go_tx
        } else {
            r1_read1_go_tx
        };

        // Start a paused interrupt that clears unannounced A.
        let (int_tx, int_rx) = std::sync::mpsc::channel();
        let (int_go_tx, int_go_rx) = std::sync::mpsc::channel();
        *driver.interrupt_gate.lock().unwrap() = Some((int_tx, int_go_rx));
        let int_state = state.clone();
        let int_path = interrupt.clone();
        let interrupt_thread =
            std::thread::spawn(move || request(&int_state, "POST", &int_path, None));
        int_rx
            .recv_timeout(std::time::Duration::from_secs(3))
            .expect("interrupt should clear A and pause mid-interrupt");
        assert!(driver.pending_permissions().is_empty());

        // Resume stale responder: it observes InterruptInProgress + !still_pending and stalls
        // right before locking drivers in finish(StaleNotDispatched) or reconcile_interrupted_absent_permission.
        r1_resume_tx.send(()).unwrap();
        r1_pub_rx
            .recv_timeout(std::time::Duration::from_secs(3))
            .expect("stale responder should pause before acquiring drivers lock");

        // Interrupt finishes (finish_invalidating advances interrupt_invalidated_through_epoch).
        int_go_tx.send(()).unwrap();
        check(interrupt_thread.join().unwrap(), 200);

        // Turn 2 installs successor B on the same request_id.
        *driver.active_turn.lock().unwrap() = Some("later-turn".into());
        *driver.permissions.lock().unwrap() = vec![successor];

        // Fresh post-interrupt responder captures post-interrupt start_epoch and reads B,
        // pausing pre-claim while the stale responder wakes up and runs its cleanup.
        let (r2_tx, r2_rx) = std::sync::mpsc::channel();
        let (r2_go_tx, r2_go_rx) = std::sync::mpsc::channel();
        *driver.pending_read_gate.lock().unwrap() = Some((r2_tx, r2_go_rx));
        let r2_state = state.clone();
        let r2_path = resp.clone();
        let fresh_responder = std::thread::spawn(move || {
            request(
                &r2_state,
                "POST",
                &r2_path,
                Some(json!({"decision": "allow_once"})),
            )
        });
        r2_rx
            .recv_timeout(std::time::Duration::from_secs(3))
            .expect("fresh post-interrupt responder should capture start_epoch and read B");

        // Let stale responder finish its cleanup while fresh responder is waiting pre-claim.
        r1_pub_go_tx.send(()).unwrap();
        let stale_body = check(stale_responder.join().unwrap(), 200);
        assert_eq!(stale_body["outcome"], "cancelled_or_expired");

        // Fresh post-interrupt responder must NOT be poisoned and must confirm live B.
        r2_go_tx.send(()).unwrap();
        let fresh_body = check(fresh_responder.join().unwrap(), 200);
        assert_eq!(
            fresh_body["outcome"], "confirmed",
            "stale cleanup must not poison fresh post-interrupt responder for B: {fresh_body}"
        );
        assert_eq!(
            driver
                .respond_calls
                .load(std::sync::atomic::Ordering::SeqCst),
            1
        );
        assert!(driver.pending_permissions().is_empty());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn stale_reconcile_after_rejected_interrupt_and_confirmation_does_not_poison_successor() {
        let (home, state, factory) = interactive_fixture(true, false);
        let _ingress = WireIngress::start(&state).unwrap();
        check(
            request(&state, "PUT", SETTINGS, Some(json!({"acp_opt_in": true}))),
            200,
        );
        assert!(matches!(
            spin_up(&state, &home, factory.vendor_id()).status,
            200 | 201
        ));
        let id = format!("{}:acp-test", factory.vendor_id());
        let driver = factory.latest_driver();
        *driver.active_turn.lock().unwrap() = Some("turn-init-1".into());
        driver
            .interrupt_clears_permissions
            .store(false, std::sync::atomic::Ordering::SeqCst);

        let perm_a = driver.pending_permissions()[0].clone();
        let mut perm_b = perm_a.clone();
        perm_b.request.turn_id = "later-turn".into();
        perm_b.tool_call_id = "tool-B".into();
        perm_b.title = Some("Second tool".into());

        let driver_dyn: Arc<dyn InteractiveSessionDriver> = driver.clone();
        let pre_confirm_epoch = state.acp_permission_state_epoch(&id, &driver_dyn).unwrap();

        // A definite Rejected interrupt leaves interrupt_invalidated_through_epoch unchanged.
        *driver.interrupt_outcome_override.lock().unwrap() =
            Some(fl_core::vendor_adapter::TurnDeliveryOutcome::Rejected {
                reason: "interrupt refused".into(),
            });
        check(
            request(&state, "POST", &format!("{SESSIONS}/{id}/interrupt"), None),
            409,
        );

        let resp = format!("{SESSIONS}/{id}/permissions/perm-init-1/respond");
        // Another responder confirms A before successor B appears.
        let confirm_a = check(
            request(
                &state,
                "POST",
                &resp,
                Some(json!({"decision": "allow_once"})),
            ),
            200,
        );
        assert_eq!(confirm_a["outcome"], "confirmed");

        driver
            .respond_calls
            .store(0, std::sync::atomic::Ordering::SeqCst);
        *driver.active_turn.lock().unwrap() = Some("later-turn".into());
        *driver.permissions.lock().unwrap() = vec![perm_b];

        // Fresh responder for B captures post-confirmation start_epoch and reads B.
        let (r2_tx, r2_rx) = std::sync::mpsc::channel();
        let (r2_go_tx, r2_go_rx) = std::sync::mpsc::channel();
        *driver.pending_read_gate.lock().unwrap() = Some((r2_tx, r2_go_rx));
        let r2_state = state.clone();
        let r2_path = resp.clone();
        let fresh_responder = std::thread::spawn(move || {
            request(
                &r2_state,
                "POST",
                &r2_path,
                Some(json!({"decision": "allow_once"})),
            )
        });
        r2_rx
            .recv_timeout(std::time::Duration::from_secs(3))
            .expect("fresh responder should capture post-confirm start_epoch and read B");

        // Stale pre-confirmation cleanup wakes up late and must be a no-op because A already resolved since pre_confirm_epoch.
        state.reconcile_interrupted_absent_permission(&id, &driver_dyn, perm_a, pre_confirm_epoch);

        r2_go_tx.send(()).unwrap();
        let fresh_body = check(fresh_responder.join().unwrap(), 200);
        assert_eq!(fresh_body["outcome"], "confirmed");
        assert_eq!(
            driver
                .respond_calls
                .load(std::sync::atomic::Ordering::SeqCst),
            1
        );
        assert!(driver.pending_permissions().is_empty());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn rejected_interrupt_drains_deferred_permission_resync_immediately() {
        use crate::ws::{
            ACP_EVENT_PERMISSION_REQUESTED as REQ, ACP_EVENT_PERMISSION_RESOLVED as RES,
        };

        let (home, state, factory) = interactive_fixture(true, false);
        let _ingress = WireIngress::start(&state).unwrap();
        check(
            request(&state, "PUT", SETTINGS, Some(json!({"acp_opt_in": true}))),
            200,
        );
        assert!(matches!(
            spin_up(&state, &home, factory.vendor_id()).status,
            200 | 201
        ));
        let id = format!("{}:acp-test", factory.vendor_id());
        let driver = factory.latest_driver();
        *driver.active_turn.lock().unwrap() = Some("turn-init-1".into());
        driver
            .interrupt_clears_permissions
            .store(false, std::sync::atomic::Ordering::SeqCst);

        let path = format!("{SESSIONS}/{id}/permissions");
        let interrupt = format!("{SESSIONS}/{id}/interrupt");

        // Unannounced A is pending on the driver. Pause a definite Rejected interrupt.
        let mut ws = state.subscribe();
        let (int_tx, int_rx) = std::sync::mpsc::channel();
        let (int_go_tx, int_go_rx) = std::sync::mpsc::channel();
        *driver.interrupt_gate.lock().unwrap() = Some((int_tx, int_go_rx));
        *driver.interrupt_outcome_override.lock().unwrap() =
            Some(fl_core::vendor_adapter::TurnDeliveryOutcome::Rejected {
                reason: "interrupt refused by driver".into(),
            });
        let int_state = state.clone();
        let int_path = interrupt.clone();
        let interrupt_thread =
            std::thread::spawn(move || request(&int_state, "POST", &int_path, None));
        int_rx
            .recv_timeout(std::time::Duration::from_secs(3))
            .expect("rejected interrupt should pause mid-flight");

        // GET /permissions hits interrupt_in_progress > 0, sets needs_permission_resync = true, and returns early.
        let during = check(request(&state, "GET", &path, None), 200);
        assert!(
            during["permissions"].as_array().unwrap().is_empty(),
            "deferred GET during interrupt must not announce A yet: {during}"
        );
        assert!(
            ws.try_recv().is_err(),
            "deferred GET during interrupt must not broadcast REQ(A) yet"
        );

        // Complete the Rejected interrupt -> finish_rejected must drain try_reconcile_acp_driver_events immediately.
        int_go_tx.send(()).unwrap();
        let rejected = check(interrupt_thread.join().unwrap(), 409);
        assert_eq!(rejected["code"], "interrupt_rejected");

        let frames: Vec<_> = std::iter::from_fn(|| ws.try_recv().ok()).collect();
        let events: Vec<&str> = frames.iter().map(|f| f.event.as_str()).collect();
        assert_eq!(
            events,
            vec![REQ],
            "finish_rejected must immediately drain deferred resync and broadcast REQ(A) without another HTTP poll: {frames:?}"
        );
        assert_eq!(frames[0].data["permission"]["tool_call_id"], "tc-init-1");
        assert!(
            !events.contains(&RES),
            "rejected interrupt must not emit RES(A): {frames:?}"
        );

        // Subsequent GET /permissions returns A without emitting a duplicate REQ(A).
        let after = check(request(&state, "GET", &path, None), 200);
        assert_eq!(after["permissions"].as_array().unwrap().len(), 1);
        assert!(
            ws.try_recv().is_err(),
            "subsequent GET /permissions must not emit duplicate REQ(A)"
        );
    }

    async fn wait_for_queue_claim_idle(
        state: &HubState,
        driver: &InteractiveControlDriver,
        hosted_id: &str,
        min_observe_calls: usize,
    ) {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while std::time::Instant::now() < deadline {
            let observed = driver
                .observe_calls
                .load(std::sync::atomic::Ordering::SeqCst);
            let active = state
                .prompt_queues
                .lock()
                .unwrap()
                .active_queue_sends
                .contains(hosted_id);
            if observed >= min_observe_calls && !active {
                return;
            }
            tokio::task::yield_now().await;
        }
        panic!(
            "timed out waiting for ACP queue claim idle on {hosted_id} (observe_calls={}, min={min_observe_calls})",
            driver
                .observe_calls
                .load(std::sync::atomic::Ordering::SeqCst)
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn outcome_unknown_permission_fence_holds_fifo_and_recovers_via_restart() {
        use crate::ws::{
            ACP_EVENT_PERMISSION_REQUESTED as REQ, ACP_EVENT_PERMISSION_RESOLVED as RES,
            ACP_WS_CHANNEL,
        };
        use fl_core::vendor_adapter::InteractiveResumeMode;

        const S5_UNCERTAIN_MSG: &str = "permission decision was written, but turn completion arrived before local post-write publication could prove causality; inspect tool side effects and recover explicitly via session restart or teardown (do not blindly retry)";

        for decision in ["allow_once", "deny"] {
            let (home, state, factory) = interactive_fixture(false, true);
            *factory.allow_resume.lock().unwrap() = true;
            let _ingress = WireIngress::start(&state).unwrap();
            check(
                request(&state, "PUT", SETTINGS, Some(json!({"acp_opt_in": true}))),
                200,
            );
            assert!(matches!(
                spin_up(&state, &home, factory.vendor_id()).status,
                200 | 201
            ));
            let hosted_id = format!("{}:acp-test", factory.vendor_id());
            let driver1 = factory.latest_driver();
            let native_id = driver1.vendor_session_id();
            driver1
                .fenced_on_unknown_permission
                .store(true, std::sync::atomic::Ordering::SeqCst);
            *driver1.respond_outcome_override.lock().unwrap() = Some(
                fl_core::vendor_adapter::TurnDeliveryOutcome::OutcomeUnknown {
                    stage: "session/request_permission".into(),
                    message: S5_UNCERTAIN_MSG.into(),
                },
            );

            let mut ws_rx = state.subscribe();

            // Enqueue Turn 1 (blocks on perm-live-1).
            check(
                request(
                    &state,
                    "POST",
                    &format!("{SESSIONS}/{hosted_id}/prompt"),
                    Some(json!({"prompt": "Turn 1 gated tool"})),
                ),
                200,
            );
            tokio::time::timeout(std::time::Duration::from_secs(5), async {
                loop {
                    let frame = ws_rx.recv().await.unwrap();
                    if frame.channel == ACP_WS_CHANNEL
                        && frame.event == REQ
                        && frame.data["permission"]["request"]["request_id"] == "perm-live-1"
                    {
                        break;
                    }
                }
            })
            .await
            .expect("real-time acp.permission_requested");

            // Queue Turn 2 (to cancel) and Turn 3 (to retain across restart) while Turn 1 is active.
            let q2 = check(
                request(
                    &state,
                    "POST",
                    &format!("{SESSIONS}/{hosted_id}/prompt"),
                    Some(json!({"prompt": "Turn 2 unwanted follow-up"})),
                ),
                200,
            );
            let turn2_id = q2["prompt_id"].as_str().unwrap().to_owned();
            let q3 = check(
                request(
                    &state,
                    "POST",
                    &format!("{SESSIONS}/{hosted_id}/prompt"),
                    Some(json!({"prompt": "Turn 3 retained follow-up"})),
                ),
                200,
            );
            let turn3_id = q3["prompt_id"].as_str().unwrap().to_owned();

            // Respond to perm-live-1 -> OutcomeUnknown while Turn 1 completes and driver stays fenced Busy.
            let respond = check(
                request(
                    &state,
                    "POST",
                    &format!("{SESSIONS}/{hosted_id}/permissions/perm-live-1/respond"),
                    Some(json!({"decision": decision})),
                ),
                200,
            );
            assert_eq!(respond["outcome"], "outcome_unknown");
            let detail = respond["detail"].as_str().unwrap();
            assert!(
                detail.contains("written")
                    && detail.contains("restart")
                    && detail.contains("teardown")
                    && !detail.contains("before permission decision was transmitted"),
                "decision={decision}: unexpected outcome_unknown detail: {detail}"
            );

            // Wait for BOTH acp.permission_resolved(outcome_unknown) AND Turn 1's prompt_sent.
            let mut resolved_unknown_count = 0usize;
            let mut saw_turn1_sent = false;
            tokio::time::timeout(std::time::Duration::from_secs(5), async {
                while resolved_unknown_count == 0 || !saw_turn1_sent {
                    let frame = ws_rx.recv().await.unwrap();
                    if frame.channel == ACP_WS_CHANNEL
                        && frame.event == RES
                        && frame.data["permission_id"] == "perm-live-1"
                    {
                        assert_eq!(frame.data["outcome"], "outcome_unknown");
                        resolved_unknown_count += 1;
                    } else if frame.channel == "session"
                        && frame.event == "prompt_sent"
                        && frame.data["prompt"] == "Turn 1 gated tool"
                    {
                        saw_turn1_sent = true;
                    }
                }
            })
            .await
            .expect("permission_resolved(outcome_unknown) and Turn 1 prompt_sent");
            assert_eq!(resolved_unknown_count, 1);
            // Turn 1's prepare called observe() once; Turn 1's AcpDrainClaim::drop reschedules,
            // and the durable permission fence blocks Turn 2 at claim_acp_queue_head with 0 extra
            // observe() calls.
            wait_for_queue_claim_idle(&state, &driver1, &hosted_id, 1).await;

            // Drive multiple drain_ready_session_queues ticks: queued follow-ups MUST stay pending
            // (`is_busy: true`) with ZERO extra claims, observe(), or deliver() calls.
            let obs_before_ticks = driver1
                .observe_calls
                .load(std::sync::atomic::Ordering::SeqCst);
            for _ in 0..3 {
                crate::drain_ready_session_queues(&state);
                wait_for_queue_claim_idle(&state, &driver1, &hosted_id, obs_before_ticks).await;
            }
            assert_eq!(
                driver1
                    .observe_calls
                    .load(std::sync::atomic::Ordering::SeqCst),
                obs_before_ticks
            );

            // GET /queue calls observe() synchronously (+1) while schedule_acp_queue_drain is
            // blocked at claim by the durable permission fence (+0).
            let before_obs = driver1
                .observe_calls
                .load(std::sync::atomic::Ordering::SeqCst);
            let queue_body = check(
                request(
                    &state,
                    "GET",
                    &format!("{SESSIONS}/{hosted_id}/queue"),
                    None,
                ),
                200,
            );
            wait_for_queue_claim_idle(&state, &driver1, &hosted_id, before_obs + 1).await;
            assert_eq!(queue_body["is_busy"], true);
            assert_eq!(queue_body["in_flight_unconfirmed"], false);
            assert_eq!(queue_body["uncertain_permission_fences_count"], 1);
            assert_eq!(
                queue_body["uncertain_permission_fences"]
                    .as_array()
                    .unwrap()
                    .len(),
                1
            );
            let items = queue_body["queue"].as_array().unwrap();
            assert_eq!(items.len(), 2);
            assert_eq!(items[0]["id"], turn2_id);
            assert_eq!(items[0]["delivery_state"], "pending");
            assert_eq!(items[1]["id"], turn3_id);
            assert_eq!(items[1]["delivery_state"], "pending");
            assert_eq!(
                &*driver1.delivered_prompts.lock().unwrap(),
                &["Turn 1 gated tool"],
                "decision={decision}: fenced driver must never dispatch queued follow-ups"
            );

            // GET /permissions returns [] (no blind retry) and emits no duplicate WS resolved event.
            let perms = check(
                request(
                    &state,
                    "GET",
                    &format!("{SESSIONS}/{hosted_id}/permissions"),
                    None,
                ),
                200,
            );
            assert!(perms["permissions"].as_array().unwrap().is_empty());
            while let Ok(frame) = ws_rx.try_recv() {
                assert_ne!(
                    frame.event, RES,
                    "must not broadcast duplicate acp.permission_resolved: {frame:?}"
                );
            }

            // POST /interrupt returns 409 because Turn 1 already ended (no active turn to cancel).
            let interrupt = check(
                request(
                    &state,
                    "POST",
                    &format!("{SESSIONS}/{hosted_id}/interrupt"),
                    None,
                ),
                409,
            );
            assert_eq!(interrupt["code"], "no_active_turn");

            // DELETE /queue/:turn2_id cleanly cancels the unwanted queued prompt (200), calling
            // observe() synchronously (+1) while schedule_acp_queue_drain is blocked at claim (+0).
            let before_obs = driver1
                .observe_calls
                .load(std::sync::atomic::Ordering::SeqCst);
            let cancelled = check(
                request(
                    &state,
                    "DELETE",
                    &format!("{SESSIONS}/{hosted_id}/queue/{turn2_id}"),
                    None,
                ),
                200,
            );
            wait_for_queue_claim_idle(&state, &driver1, &hosted_id, before_obs + 1).await;
            assert_eq!(cancelled["status"], "cancelled");
            assert_eq!(cancelled["prompt_id"], turn2_id);
            assert_eq!(cancelled["is_busy"], true);
            assert_eq!(cancelled["queue"].as_array().unwrap().len(), 1);
            assert_eq!(cancelled["queue"][0]["id"], turn3_id);

            // Explicit safe recovery Path A: POST /api/v1/hosted-sessions/:id/restart succeeds
            // with 200 (NOT 409 acp_queue_busy), closes the fenced driver, resumes the exact
            // acp_session_id via Resume, clears the fence, and drains retained Turn 3 cleanly.
            let restarted = check(
                request(
                    &state,
                    "POST",
                    &format!("/api/v1/hosted-sessions/{hosted_id}/restart"),
                    None,
                ),
                200,
            );
            assert_eq!(restarted["runtime_live"], true);
            assert_eq!(
                driver1
                    .close_calls
                    .load(std::sync::atomic::Ordering::SeqCst),
                1,
                "restart must close the fenced driver"
            );
            {
                let resumes = factory.resumes.lock().unwrap();
                assert_eq!(resumes.len(), 1);
                assert_eq!(resumes[0].mode, InteractiveResumeMode::Resume);
                assert_eq!(resumes[0].request.vendor_session_id, native_id);
                assert_eq!(
                    resumes[0].request.binding.vendor_session_id.as_deref(),
                    Some(native_id.as_str())
                );
            }
            let driver2 = factory.latest_driver();
            assert!(!Arc::ptr_eq(&driver1, &driver2));

            crate::drain_ready_session_queues(&state);
            tokio::time::timeout(std::time::Duration::from_secs(5), async {
                loop {
                    let frame = ws_rx.recv().await.unwrap();
                    if frame.channel == "session"
                        && frame.event == "prompt_sent"
                        && frame.data["prompt_id"] == turn3_id
                    {
                        break;
                    }
                }
            })
            .await
            .expect("retained Turn 3 should drain cleanly after restart");
            wait_for_queue_claim_idle(&state, &driver2, &hosted_id, 1).await;

            let post_queue = check(
                request(
                    &state,
                    "GET",
                    &format!("{SESSIONS}/{hosted_id}/queue"),
                    None,
                ),
                200,
            );
            assert!(post_queue["queue"].as_array().unwrap().is_empty());
            assert_eq!(post_queue["is_busy"], false);
            assert_eq!(post_queue["in_flight_unconfirmed"], false);
            assert_eq!(
                &*driver1.delivered_prompts.lock().unwrap(),
                &["Turn 1 gated tool"]
            );
            assert_eq!(
                &*driver2.delivered_prompts.lock().unwrap(),
                &["Turn 3 retained follow-up"]
            );
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn outcome_unknown_permission_fence_recovers_directly_via_teardown() {
        use crate::ws::{
            ACP_EVENT_PERMISSION_REQUESTED as REQ, ACP_EVENT_PERMISSION_RESOLVED as RES,
            ACP_WS_CHANNEL,
        };

        let (home, state, factory) = interactive_fixture(false, true);
        let _ingress = WireIngress::start(&state).unwrap();
        check(
            request(&state, "PUT", SETTINGS, Some(json!({"acp_opt_in": true}))),
            200,
        );
        assert!(matches!(
            spin_up(&state, &home, factory.vendor_id()).status,
            200 | 201
        ));
        let hosted_id = format!("{}:acp-test", factory.vendor_id());
        let driver1 = factory.latest_driver();
        driver1
            .fenced_on_unknown_permission
            .store(true, std::sync::atomic::Ordering::SeqCst);
        *driver1.respond_outcome_override.lock().unwrap() = Some(
            fl_core::vendor_adapter::TurnDeliveryOutcome::OutcomeUnknown {
                stage: "session/request_permission".into(),
                message: "permission decision was written, but turn completion arrived before local post-write publication could prove causality; inspect tool side effects and recover explicitly via session restart or teardown (do not blindly retry)".into(),
            },
        );

        let mut ws_rx = state.subscribe();

        check(
            request(
                &state,
                "POST",
                &format!("{SESSIONS}/{hosted_id}/prompt"),
                Some(json!({"prompt": "Turn 1 gated tool"})),
            ),
            200,
        );
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            loop {
                let frame = ws_rx.recv().await.unwrap();
                if frame.channel == ACP_WS_CHANNEL
                    && frame.event == REQ
                    && frame.data["permission"]["request"]["request_id"] == "perm-live-1"
                {
                    break;
                }
            }
        })
        .await
        .expect("real-time acp.permission_requested");

        let q2 = check(
            request(
                &state,
                "POST",
                &format!("{SESSIONS}/{hosted_id}/prompt"),
                Some(json!({"prompt": "Turn 2 held while fenced"})),
            ),
            200,
        );
        let turn2_id = q2["prompt_id"].as_str().unwrap().to_owned();

        let respond = check(
            request(
                &state,
                "POST",
                &format!("{SESSIONS}/{hosted_id}/permissions/perm-live-1/respond"),
                Some(json!({"decision": "allow_once"})),
            ),
            200,
        );
        assert_eq!(respond["outcome"], "outcome_unknown");

        let mut saw_resolved = false;
        let mut saw_turn1_sent = false;
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            while !saw_resolved || !saw_turn1_sent {
                let frame = ws_rx.recv().await.unwrap();
                if frame.channel == ACP_WS_CHANNEL
                    && frame.event == RES
                    && frame.data["permission_id"] == "perm-live-1"
                    && frame.data["outcome"] == "outcome_unknown"
                {
                    saw_resolved = true;
                } else if frame.channel == "session"
                    && frame.event == "prompt_sent"
                    && frame.data["prompt"] == "Turn 1 gated tool"
                {
                    saw_turn1_sent = true;
                }
            }
        })
        .await
        .expect("permission_resolved(outcome_unknown) and Turn 1 prompt_sent");
        wait_for_queue_claim_idle(&state, &driver1, &hosted_id, 1).await;

        let before_obs = driver1
            .observe_calls
            .load(std::sync::atomic::Ordering::SeqCst);
        crate::drain_ready_session_queues(&state);
        wait_for_queue_claim_idle(&state, &driver1, &hosted_id, before_obs).await;

        assert_eq!(
            &*driver1.delivered_prompts.lock().unwrap(),
            &["Turn 1 gated tool"]
        );
        assert!(
            check(
                request(
                    &state,
                    "GET",
                    &format!("{SESSIONS}/{hosted_id}/permissions"),
                    None,
                ),
                200,
            )["permissions"]
                .as_array()
                .unwrap()
                .is_empty()
        );

        // Explicit safe recovery Path B: POST /decommission {"mode": "teardown"} directly from
        // the fenced state succeeds with 200 (NOT 409 acp_queue_busy), closes the fenced driver,
        // and archives the held follow-up prompt.
        let teardown = check(
            request(
                &state,
                "POST",
                &format!("{SESSIONS}/{hosted_id}/decommission"),
                Some(json!({"mode": "teardown"})),
            ),
            200,
        );
        assert_eq!(teardown["status"], "decommissioned");
        assert_eq!(teardown["runtime_stopped"], true);
        assert_eq!(teardown["unregistered"], true);
        assert_eq!(
            driver1
                .close_calls
                .load(std::sync::atomic::Ordering::SeqCst),
            1
        );
        assert_eq!(
            &*driver1.delivered_prompts.lock().unwrap(),
            &["Turn 1 gated tool"]
        );
        let retired_queue = check(
            request(
                &state,
                "GET",
                &format!("{SESSIONS}/{hosted_id}/queue"),
                None,
            ),
            200,
        );
        let retired_items = retired_queue["queue"].as_array().unwrap();
        assert_eq!(retired_items.len(), 1);
        assert_eq!(retired_items[0]["id"], turn2_id);
        assert_eq!(retired_items[0]["retired_acp"], true);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn post_publish_cancel_ready_idle_keeps_durable_fence_while_proved_zero_bytes_clears_and_drains()
     {
        use fl_core::vendor_adapter::{
            AdapterReadiness, PermissionWriteDisposition, SessionObserver, TurnDeliveryOutcome,
        };

        let (home, state, factory) = interactive_fixture(true, false);
        let _ingress = WireIngress::start(&state).unwrap();
        check(
            request(&state, "PUT", SETTINGS, Some(json!({"acp_opt_in": true}))),
            200,
        );
        assert!(matches!(
            spin_up(&state, &home, factory.vendor_id()).status,
            200 | 201
        ));
        let hosted_id = format!("{}:acp-test", factory.vendor_id());
        let driver = factory.latest_driver();
        let native_id = driver.vendor_session_id();
        let binding = driver.binding();

        // Add a sibling native route to verify native sessions emit zeroed fence fields.
        {
            let mut routes = RouteTable::read_writer_file(&state.route_files().primary())
                .unwrap()
                .unwrap();
            routes.upsert_explicit(
                "native-sibling",
                VendorRoute::Agy {
                    conversation_id: "native-sib-1".into(),
                    ls_pid: None,
                    ls_address: None,
                    csrf_token: None,
                    agentapi_exe: None,
                },
                crate::stamp::now(),
            );
            routes.save(Some(&state.route_files().primary())).unwrap();
        }

        // Part 1: Post-P cancel + ReadyIdle + empty pending_permissions() with WrittenOrUnknown.
        // Driver stays ReadyIdle and removes perm-init-1, yet returns OutcomeUnknown + WrittenOrUnknown!
        *driver.readiness.lock().unwrap() = AdapterReadiness::ReadyIdle;
        driver
            .clear_pending_on_unknown
            .store(true, std::sync::atomic::Ordering::SeqCst);
        *driver.respond_outcome_override.lock().unwrap() =
            Some(TurnDeliveryOutcome::OutcomeUnknown {
                stage: "session/request_permission".into(),
                message: "cancelled after permission write publication".into(),
            });
        *driver.respond_disposition_override.lock().unwrap() =
            Some(PermissionWriteDisposition::WrittenOrUnknown);

        let respond = check(
            request(
                &state,
                "POST",
                &format!("{SESSIONS}/{hosted_id}/permissions/perm-init-1/respond"),
                Some(json!({"decision": "allow_once"})),
            ),
            200,
        );
        assert_eq!(respond["outcome"], "outcome_unknown");
        assert!(driver.pending_permissions().is_empty());
        assert_eq!(
            driver
                .observe(&binding, std::time::Duration::from_millis(50))
                .unwrap(),
            AdapterReadiness::ReadyIdle
        );

        // Durable store & mirror MUST BOTH stay latched despite ReadyIdle + empty permissions!
        {
            let store = state.open_store().unwrap();
            let rec = lifecycle::get_hosted_session_by_id(&*store, &hosted_id)
                .unwrap()
                .unwrap();
            assert_eq!(rec.acp_uncertain_permission_fences.len(), 1);
            assert_eq!(
                rec.acp_uncertain_permission_fences[0].key.permission_id,
                "perm-init-1"
            );
            assert_eq!(
                rec.acp_uncertain_permission_fences[0].decision,
                "allow_once"
            );
        }
        assert!(state.has_acp_uncertain_permission_fence(&hosted_id, &binding));

        // Enqueue BOTH an Operator prompt and a Wire prompt while ReadyIdle + fenced.
        let op_queued = check(
            request(
                &state,
                "POST",
                &format!("{SESSIONS}/{hosted_id}/prompt"),
                Some(json!({"prompt": "Operator prompt held by ReadyIdle fence"})),
            ),
            200,
        );
        let op_id = op_queued["prompt_id"].as_str().unwrap().to_owned();
        let wire_msg_id = format!("urn:uuid:{}", uuid::Uuid::now_v7());
        assert!(super::enqueue_wire(
            &state,
            fl_wire::hub_managed::HubEnqueueRequest {
                vendor: factory.vendor_id().into(),
                hosted_id: hosted_id.clone(),
                session_protocol: fl_core::SessionProtocolKind::AcpV1Stdio,
                native_session_id: native_id.clone(),
                generation: binding.generation,
                wire_message_id: wire_msg_id,
                body: "Wire prompt held by ReadyIdle fence".into(),
            },
        ));

        crate::drain_ready_session_queues(&state);
        assert!(
            driver.delivered_prompts.lock().unwrap().is_empty(),
            "ReadyIdle + empty permissions must NOT unblock queued Operator/Wire prompts"
        );

        // GET /queue reports is_busy: true and non-empty uncertain_permission_fences.
        let queue_body = check(
            request(
                &state,
                "GET",
                &format!("{SESSIONS}/{hosted_id}/queue"),
                None,
            ),
            200,
        );
        assert_eq!(queue_body["is_busy"], true);
        assert_eq!(queue_body["uncertain_permission_fences_count"], 1);
        assert_eq!(
            queue_body["uncertain_permission_fences"][0]["key"]["permission_id"],
            "perm-init-1"
        );
        assert_eq!(queue_body["queue"].as_array().unwrap().len(), 2);

        // GET /sessions reports acp_permission_fenced: true, is_busy: true on ACP row, and 0/false on native row.
        let sessions = check(request(&state, "GET", SESSIONS, None), 200);
        let rows = sessions["sessions"].as_array().unwrap();
        let acp_row = rows.iter().find(|r| r["id"] == hosted_id).unwrap();
        assert_eq!(acp_row["is_busy"], true);
        assert_eq!(acp_row["acp_permission_fenced"], true);
        assert_eq!(acp_row["uncertain_permission_fences_count"], 1);
        assert_eq!(
            acp_row["acp_uncertain_permission_fences"]
                .as_array()
                .unwrap()
                .len(),
            1
        );
        let native_row = rows.iter().find(|r| r["id"] == "native-sib-1").unwrap();
        assert_eq!(native_row["acp_permission_fenced"], false);
        assert_eq!(native_row["uncertain_permission_fences_count"], 0);
        assert_eq!(native_row["acp_uncertain_permission_fences"], json!([]));

        // DELETE /queue/:op_id MUST succeed cleanly even while fenced, and still report is_busy: true!
        let cancelled = check(
            request(
                &state,
                "DELETE",
                &format!("{SESSIONS}/{hosted_id}/queue/{op_id}"),
                None,
            ),
            200,
        );
        assert_eq!(cancelled["status"], "cancelled");
        assert_eq!(cancelled["prompt_id"], op_id);
        assert_eq!(cancelled["is_busy"], true);
        assert_eq!(cancelled["queue"].as_array().unwrap().len(), 1);
        assert!(driver.delivered_prompts.lock().unwrap().is_empty());

        // Part 2: Explicit ProvedZeroBytesWritten (OutcomeUnknown AND Rejected) clears exact fence
        // cleanly on a fresh session and lets queued Operator & Wire prompts drain!
        for (case_label, outcome) in [
            (
                "outcome_unknown_zero_bytes",
                TurnDeliveryOutcome::OutcomeUnknown {
                    stage: "session/request_permission".into(),
                    message: "proved zero-byte pre-write error".into(),
                },
            ),
            (
                "rejected_zero_bytes",
                TurnDeliveryOutcome::Rejected {
                    reason: "permission expired before write".into(),
                },
            ),
        ] {
            let (home2, state2, factory2) = interactive_fixture(true, false);
            let _ingress2 = WireIngress::start(&state2).unwrap();
            check(
                request(&state2, "PUT", SETTINGS, Some(json!({"acp_opt_in": true}))),
                200,
            );
            assert!(matches!(
                spin_up(&state2, &home2, factory2.vendor_id()).status,
                200 | 201
            ));
            let hosted2 = format!("{}:acp-test", factory2.vendor_id());
            let driver2 = factory2.latest_driver();
            let native2 = driver2.vendor_session_id();
            let binding2 = driver2.binding();
            // Hold driver Busy while queueing prompts so they sit Pending until permission responds.
            *driver2.readiness.lock().unwrap() = AdapterReadiness::Busy;
            driver2
                .clear_pending_on_unknown
                .store(true, std::sync::atomic::Ordering::SeqCst);
            *driver2.respond_outcome_override.lock().unwrap() = Some(outcome);
            *driver2.respond_disposition_override.lock().unwrap() =
                Some(PermissionWriteDisposition::ProvedZeroBytesWritten);

            check(
                request(
                    &state2,
                    "POST",
                    &format!("{SESSIONS}/{hosted2}/prompt"),
                    Some(json!({"prompt": "Operator after zero-byte clear"})),
                ),
                200,
            );
            assert!(super::enqueue_wire(
                &state2,
                fl_wire::hub_managed::HubEnqueueRequest {
                    vendor: factory2.vendor_id().into(),
                    hosted_id: hosted2.clone(),
                    session_protocol: fl_core::SessionProtocolKind::AcpV1Stdio,
                    native_session_id: native2,
                    generation: binding2.generation,
                    wire_message_id: format!("urn:uuid:{}", uuid::Uuid::now_v7()),
                    body: "Wire after zero-byte clear".into(),
                },
            ));
            wait_for_queue_claim_idle(&state2, &driver2, &hosted2, 1).await;
            assert!(driver2.delivered_prompts.lock().unwrap().is_empty());

            // Transition to ReadyIdle right as respond_with_disposition clears the exact attempt fence.
            *driver2.readiness.lock().unwrap() = AdapterReadiness::ReadyIdle;
            let mut ws2 = state2.subscribe();
            let resp2 = check(
                request(
                    &state2,
                    "POST",
                    &format!("{SESSIONS}/{hosted2}/permissions/perm-init-1/respond"),
                    Some(json!({"decision": "deny"})),
                ),
                200,
            );
            assert!(
                matches!(
                    resp2["outcome"].as_str(),
                    Some("outcome_unknown" | "cancelled_or_expired")
                ),
                "case={case_label}: {resp2:?}"
            );

            // Wait deterministically for both queued prompts to deliver via prompt_sent WS events.
            let mut sent_count = 0usize;
            tokio::time::timeout(std::time::Duration::from_secs(5), async {
                while sent_count < 2 {
                    let frame = ws2.recv().await.unwrap();
                    if frame.channel == "session" && frame.event == "prompt_sent" {
                        sent_count += 1;
                    }
                }
            })
            .await
            .unwrap_or_else(|_| panic!("case={case_label}: queued prompts did not drain"));
            wait_for_queue_claim_idle(&state2, &driver2, &hosted2, 2).await;

            assert_eq!(
                &*driver2.delivered_prompts.lock().unwrap(),
                &[
                    "Operator after zero-byte clear",
                    "Wire after zero-byte clear"
                ],
                "case={case_label}"
            );
            assert!(
                !state2.has_acp_uncertain_permission_fence(&hosted2, &binding2),
                "case={case_label}"
            );
            let q2 = check(
                request(&state2, "GET", &format!("{SESSIONS}/{hosted2}/queue"), None),
                200,
            );
            assert_eq!(q2["is_busy"], false, "case={case_label}");
            assert_eq!(
                q2["uncertain_permission_fences_count"], 0,
                "case={case_label}"
            );
            assert_eq!(
                q2["uncertain_permission_fences"],
                json!([]),
                "case={case_label}"
            );
            let s2 = check(request(&state2, "GET", SESSIONS, None), 200);
            let row2 = s2["sessions"]
                .as_array()
                .unwrap()
                .iter()
                .find(|r| r["id"] == hosted2)
                .unwrap();
            assert_eq!(row2["is_busy"], false, "case={case_label}");
            assert_eq!(row2["acp_permission_fenced"], false, "case={case_label}");
            assert_eq!(
                row2["uncertain_permission_fences_count"], 0,
                "case={case_label}"
            );
            assert_eq!(
                row2["acp_uncertain_permission_fences"],
                json!([]),
                "case={case_label}"
            );
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn mid_write_crash_reboot_load_preserves_fence_blocks_operator_and_wire_pending_but_reconciles_unconfirmed()
     {
        use fl_core::vendor_adapter::{
            AdapterReadiness, InteractiveResumeMode, TurnDeliveryOutcome,
        };

        // Case A: Mid-write crash during respond_with_disposition -> reboot (Load) preserves fence
        // and blocks BOTH Operator and Wire Pending prompts (0 deliver calls).
        let (home, state, factory) = interactive_fixture(true, false);
        *factory.allow_resume.lock().unwrap() = true;
        let _ingress = WireIngress::start(&state).unwrap();
        check(
            request(&state, "PUT", SETTINGS, Some(json!({"acp_opt_in": true}))),
            200,
        );
        assert!(matches!(
            spin_up(&state, &home, factory.vendor_id()).status,
            200 | 201
        ));
        let hosted_id = format!("{}:acp-test", factory.vendor_id());
        let driver1 = factory.latest_driver();
        let native_id = driver1.vendor_session_id();
        let binding1 = driver1.binding();

        // Pause inside driver1.respond_with_disposition AFTER the write-ahead fence is latched!
        *driver1.respond_outcome_override.lock().unwrap() =
            Some(TurnDeliveryOutcome::OutcomeUnknown {
                stage: "session/request_permission".into(),
                message: "hub crashed mid-write".into(),
            });
        let (entered_tx, entered_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        *driver1.respond_gate.lock().unwrap() = Some((entered_tx, release_rx));
        let respond_state = state.clone();
        let respond_path = format!("{SESSIONS}/{hosted_id}/permissions/perm-init-1/respond");
        let responder = std::thread::spawn(move || {
            request(
                &respond_state,
                "POST",
                &respond_path,
                Some(json!({"decision": "allow_once"})),
            )
        });
        entered_rx
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("respond_with_disposition should pause after latching write-ahead fence");

        // Confirm durable write-ahead fence is ALREADY on disk mid-write!
        let mid_write_record = {
            let store = state.open_store().unwrap();
            lifecycle::get_hosted_session_by_id(&*store, &hosted_id)
                .unwrap()
                .unwrap()
        };
        assert_eq!(mid_write_record.acp_uncertain_permission_fences.len(), 1);
        assert!(
            mid_write_record.acp_uncertain_permission_fences[0]
                .detail
                .contains("in flight")
        );

        // Queue BOTH an Operator Pending prompt and a Wire Pending prompt while mid-write fence is latched.
        check(
            request(
                &state,
                "POST",
                &format!("{SESSIONS}/{hosted_id}/prompt"),
                Some(json!({"prompt": "Operator queued before crash"})),
            ),
            200,
        );
        assert!(super::enqueue_wire(
            &state,
            fl_wire::hub_managed::HubEnqueueRequest {
                vendor: factory.vendor_id().into(),
                hosted_id: hosted_id.clone(),
                session_protocol: fl_core::SessionProtocolKind::AcpV1Stdio,
                native_session_id: native_id.clone(),
                generation: binding1.generation,
                wire_message_id: format!("urn:uuid:{}", uuid::Uuid::now_v7()),
                body: "Wire queued before crash".into(),
            },
        ));
        assert!(driver1.delivered_prompts.lock().unwrap().is_empty());

        // Release paused responder (which settles OutcomeUnknown + WrittenOrUnknown, keeping the
        // durable fence intact) and tear down the old Hub before booting a fresh cold Hub.
        let _ = release_tx.send(());
        let crashed_resp = responder.join().unwrap();
        assert_eq!(crashed_resp.status, 200);
        let before_reboot = {
            let store = state.open_store().unwrap();
            lifecycle::get_hosted_session_by_id(&*store, &hosted_id)
                .unwrap()
                .unwrap()
        };
        assert_eq!(before_reboot.acp_uncertain_permission_fences.len(), 1);
        drop(_ingress);
        let cold_config = state.config.clone();
        drop(state);

        // Boot a cold Hub and run automatic reconcile_acp_sessions_at_boot (InteractiveResumeMode::Load).
        let cold = HubState::new(cold_config);
        cold.acp_sessions
            .registry
            .register(InteractiveSessionProtocol::AcpV1Stdio, factory.clone());
        let _cold_ingress = WireIngress::start(&cold).unwrap();
        lifecycle::reconcile_acp_sessions_at_boot(&cold, std::slice::from_ref(&before_reboot));

        {
            let resumes = factory.resumes.lock().unwrap();
            assert_eq!(resumes.len(), 1);
            assert_eq!(resumes[0].mode, InteractiveResumeMode::Load);
            assert_eq!(resumes[0].request.vendor_session_id, native_id);
        }
        let booted_driver = factory.latest_driver();
        assert!(!Arc::ptr_eq(&driver1, &booted_driver));
        *booted_driver.readiness.lock().unwrap() = AdapterReadiness::ReadyIdle;

        // Booted Hub MUST preserve fence on disk & mirror and hold Operator + Wire Pending prompts (0 delivers)!
        assert!(cold.has_acp_uncertain_permission_fence(&hosted_id, &booted_driver.binding()));
        for _ in 0..3 {
            crate::drain_ready_session_queues(&cold);
        }
        assert!(
            booted_driver.delivered_prompts.lock().unwrap().is_empty(),
            "automatic boot Load must keep Operator & Wire Pending prompts held across reboot"
        );
        let cold_queue = check(
            request(&cold, "GET", &format!("{SESSIONS}/{hosted_id}/queue"), None),
            200,
        );
        assert_eq!(cold_queue["is_busy"], true);
        assert_eq!(cold_queue["uncertain_permission_fences_count"], 1);
        assert_eq!(cold_queue["queue"].as_array().unwrap().len(), 2);

        let cold_sessions = check(request(&cold, "GET", SESSIONS, None), 200);
        let cold_row = cold_sessions["sessions"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["id"] == hosted_id)
            .unwrap();
        assert_eq!(cold_row["is_busy"], true);
        assert_eq!(cold_row["acp_permission_fenced"], true);
        assert_eq!(cold_row["uncertain_permission_fences_count"], 1);

        // Case B: If the head is Unconfirmed followed by Pending (Operator & Wire), boot Load +
        // permission fence MUST still allow read-only Unconfirmed reconciliation while continuing
        // to hold the Pending tail!
        {
            let mut queues = cold.prompt_queues.lock().unwrap();
            let q = queues.queues.get_mut(&hosted_id).unwrap();
            q[0].mark_unconfirmed();
            q[0].unconfirmed_since = None;
            assert!(queues.checkpoint());
        }
        *booted_driver.reconcile_outcome_override.lock().unwrap() =
            Some(TurnDeliveryOutcome::Rejected {
                reason: "proved pre-execution rejection during boot reconciliation".into(),
            });
        let mut cold_ws = cold.subscribe();
        crate::drain_ready_session_queues(&cold);
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            loop {
                let frame = cold_ws.recv().await.unwrap();
                if frame.channel == "session" && frame.event == "prompt_refused" {
                    break;
                }
            }
        })
        .await
        .expect("Unconfirmed head must reconcile even while permission fence is latched");
        wait_for_queue_claim_idle(&cold, &booted_driver, &hosted_id, 0).await;

        assert_eq!(
            booted_driver
                .reconcile_calls
                .load(std::sync::atomic::Ordering::SeqCst),
            1
        );
        // Remaining Wire Pending prompt MUST still stay held (0 delivers)!
        crate::drain_ready_session_queues(&cold);
        assert!(booted_driver.delivered_prompts.lock().unwrap().is_empty());
        let after_reconcile_queue = check(
            request(&cold, "GET", &format!("{SESSIONS}/{hosted_id}/queue"), None),
            200,
        );
        assert_eq!(after_reconcile_queue["is_busy"], true);
        assert_eq!(after_reconcile_queue["in_flight_unconfirmed"], false);
        assert_eq!(
            after_reconcile_queue["uncertain_permission_fences_count"],
            1
        );
        assert_eq!(after_reconcile_queue["queue"].as_array().unwrap().len(), 1);
        assert_eq!(after_reconcile_queue["queue"][0]["source"], "wire");
        assert_eq!(
            after_reconcile_queue["queue"][0]["delivery_state"],
            "pending"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn clean_s6_accepted_clears_fence_and_drains_and_restart_vs_failed_restart_preserves_eof_unconfirmed()
     {
        use crate::ws::{
            ACP_EVENT_PERMISSION_REQUESTED as REQ, ACP_EVENT_PERMISSION_RESOLVED as RES,
            ACP_WS_CHANNEL,
        };
        use fl_core::vendor_adapter::{
            AdapterReadiness, InteractiveResumeMode, TurnDeliveryOutcome,
        };

        // Phase A: Clean S6 Accepted clears exact write-ahead fence and drains queued FIFO.
        {
            let (home, state, factory) = interactive_fixture(false, true);
            let _ingress = WireIngress::start(&state).unwrap();
            check(
                request(&state, "PUT", SETTINGS, Some(json!({"acp_opt_in": true}))),
                200,
            );
            assert!(matches!(
                spin_up(&state, &home, factory.vendor_id()).status,
                200 | 201
            ));
            let hosted_id = format!("{}:acp-test", factory.vendor_id());
            let driver = factory.latest_driver();
            let mut ws = state.subscribe();

            check(
                request(
                    &state,
                    "POST",
                    &format!("{SESSIONS}/{hosted_id}/prompt"),
                    Some(json!({"prompt": "Turn 1 clean S6"})),
                ),
                200,
            );
            tokio::time::timeout(std::time::Duration::from_secs(5), async {
                loop {
                    let frame = ws.recv().await.unwrap();
                    if frame.channel == ACP_WS_CHANNEL
                        && frame.event == REQ
                        && frame.data["permission"]["request"]["request_id"] == "perm-live-1"
                    {
                        break;
                    }
                }
            })
            .await
            .expect("perm-live-1 requested");

            check(
                request(
                    &state,
                    "POST",
                    &format!("{SESSIONS}/{hosted_id}/prompt"),
                    Some(json!({"prompt": "Turn 2 drains after S6"})),
                ),
                200,
            );

            let resp = check(
                request(
                    &state,
                    "POST",
                    &format!("{SESSIONS}/{hosted_id}/permissions/perm-live-1/respond"),
                    Some(json!({"decision": "allow_once"})),
                ),
                200,
            );
            assert_eq!(resp["outcome"], "confirmed");

            let mut saw_confirmed = false;
            let mut saw_turn2 = false;
            tokio::time::timeout(std::time::Duration::from_secs(5), async {
                while !saw_confirmed || !saw_turn2 {
                    let frame = ws.recv().await.unwrap();
                    if frame.channel == ACP_WS_CHANNEL
                        && frame.event == RES
                        && frame.data["outcome"] == "confirmed"
                    {
                        saw_confirmed = true;
                    } else if frame.channel == "session"
                        && frame.event == "prompt_sent"
                        && frame.data["prompt"] == "Turn 2 drains after S6"
                    {
                        saw_turn2 = true;
                    }
                }
            })
            .await
            .expect("Turn 2 must drain after clean S6 Accepted clears write-ahead fence");
            wait_for_queue_claim_idle(&state, &driver, &hosted_id, 2).await;

            assert!(!state.has_acp_uncertain_permission_fence(&hosted_id, &driver.binding()));
            let q = check(
                request(
                    &state,
                    "GET",
                    &format!("{SESSIONS}/{hosted_id}/queue"),
                    None,
                ),
                200,
            );
            assert_eq!(q["is_busy"], false);
            assert_eq!(q["uncertain_permission_fences_count"], 0);
            assert_eq!(
                &*driver.delivered_prompts.lock().unwrap(),
                &["Turn 1 clean S6", "Turn 2 drains after S6"]
            );
        }

        // Phase B: Failed restart keeps fences latched & blocks drains; successful explicit
        // restart (Resume) clears permission-only fence while preserving post-EOF [unconfirmed, pending]!
        let (home, state, factory) = interactive_fixture(true, false);
        *factory.allow_resume.lock().unwrap() = false;
        let _ingress = WireIngress::start(&state).unwrap();
        check(
            request(&state, "PUT", SETTINGS, Some(json!({"acp_opt_in": true}))),
            200,
        );
        assert!(matches!(
            spin_up(&state, &home, factory.vendor_id()).status,
            200 | 201
        ));
        let hosted_id = format!("{}:acp-test", factory.vendor_id());
        let driver1 = factory.latest_driver();
        driver1
            .clear_pending_on_unknown
            .store(true, std::sync::atomic::Ordering::SeqCst);
        *driver1.respond_outcome_override.lock().unwrap() =
            Some(TurnDeliveryOutcome::OutcomeUnknown {
                stage: "session/request_permission".into(),
                message: "s5 fence before eof".into(),
            });
        check(
            request(
                &state,
                "POST",
                &format!("{SESSIONS}/{hosted_id}/permissions/perm-init-1/respond"),
                Some(json!({"decision": "allow_once"})),
            ),
            200,
        );

        // Queue [Unconfirmed, Pending] representing post-EOF turn uncertainty + retained follow-up.
        check(
            request(
                &state,
                "POST",
                &format!("{SESSIONS}/{hosted_id}/prompt"),
                Some(json!({"prompt": "Post-EOF unconfirmed head"})),
            ),
            200,
        );
        check(
            request(
                &state,
                "POST",
                &format!("{SESSIONS}/{hosted_id}/prompt"),
                Some(json!({"prompt": "Post-EOF pending tail"})),
            ),
            200,
        );
        {
            let mut queues = state.prompt_queues.lock().unwrap();
            let q = queues.queues.get_mut(&hosted_id).unwrap();
            q[0].mark_unconfirmed();
            assert!(queues.checkpoint());
        }

        // 1. Failed restart (allow_resume = false) keeps durable fence latched and projections busy!
        let failed = check(
            request(
                &state,
                "POST",
                &format!("/api/v1/hosted-sessions/{hosted_id}/restart"),
                None,
            ),
            409,
        );
        assert_eq!(failed["code"], "acp_resume_failed");
        {
            let store = state.open_store().unwrap();
            let rec = lifecycle::get_hosted_session_by_id(&*store, &hosted_id)
                .unwrap()
                .unwrap();
            assert_eq!(rec.acp_uncertain_permission_fences.len(), 1);
        }
        let failed_q = check(
            request(
                &state,
                "GET",
                &format!("{SESSIONS}/{hosted_id}/queue"),
                None,
            ),
            200,
        );
        assert_eq!(failed_q["is_busy"], true);
        assert_eq!(failed_q["uncertain_permission_fences_count"], 1);
        let failed_s = check(request(&state, "GET", SESSIONS, None), 200);
        let failed_row = failed_s["sessions"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["id"] == hosted_id)
            .unwrap();
        assert_eq!(failed_row["is_busy"], true);
        assert_eq!(failed_row["acp_permission_fenced"], true);
        assert_eq!(failed_row["uncertain_permission_fences_count"], 1);

        // 2. Successful explicit restart (Resume) clears the permission fence cleanly,
        //    WHILE PRESERVING the post-EOF [Unconfirmed, Pending] queue head protection!
        *factory.allow_resume.lock().unwrap() = true;
        let restarted = check(
            request(
                &state,
                "POST",
                &format!("/api/v1/hosted-sessions/{hosted_id}/restart"),
                None,
            ),
            200,
        );
        assert_eq!(restarted["runtime_live"], true);
        assert_eq!(
            factory.resumes.lock().unwrap().last().unwrap().mode,
            InteractiveResumeMode::Resume
        );
        let driver2 = factory.latest_driver();
        *driver2.readiness.lock().unwrap() = AdapterReadiness::ReadyIdle;
        *driver2.reconcile_outcome_override.lock().unwrap() =
            Some(TurnDeliveryOutcome::OutcomeUnknown {
                stage: "reconcile".into(),
                message: "still unconfirmed after resume".into(),
            });

        assert!(!state.has_acp_uncertain_permission_fence(&hosted_id, &driver2.binding()));
        let resumed_q = check(
            request(
                &state,
                "GET",
                &format!("{SESSIONS}/{hosted_id}/queue"),
                None,
            ),
            200,
        );
        assert_eq!(resumed_q["uncertain_permission_fences_count"], 0);
        assert_eq!(resumed_q["in_flight_unconfirmed"], true);
        assert_eq!(resumed_q["is_busy"], true);
        assert_eq!(resumed_q["queue"].as_array().unwrap().len(), 2);
        assert_eq!(resumed_q["queue"][0]["delivery_state"], "unconfirmed");
        assert_eq!(resumed_q["queue"][1]["delivery_state"], "pending");
        // Pending tail MUST NOT dispatch while Unconfirmed head remains unresolved!
        crate::drain_ready_session_queues(&state);
        assert!(driver2.delivered_prompts.lock().unwrap().is_empty());

        let resumed_s = check(request(&state, "GET", SESSIONS, None), 200);
        let resumed_row = resumed_s["sessions"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["id"] == hosted_id)
            .unwrap();
        assert_eq!(resumed_row["acp_permission_fenced"], false);
        assert_eq!(resumed_row["uncertain_permission_fences_count"], 0);
        assert_eq!(resumed_row["is_busy"], true);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn matching_uncertain_permission_fences_falls_back_to_record_when_driver_missing_or_closing()
     {
        let (home, state, factory) = interactive_fixture(true, false);
        let _ingress = WireIngress::start(&state).unwrap();
        check(
            request(&state, "PUT", SETTINGS, Some(json!({"acp_opt_in": true}))),
            200,
        );
        assert!(matches!(
            spin_up(&state, &home, factory.vendor_id()).status,
            200 | 201
        ));
        let hosted_id = format!("{}:acp-test", factory.vendor_id());
        let driver = factory.latest_driver();
        let binding = driver.binding();

        // Latch one matching fence on the live session.
        let matching_key = lifecycle::AcpPermissionFenceKey {
            hosted_session_id: hosted_id.clone(),
            vendor_session_id: binding.vendor_session_id.clone().unwrap(),
            agent_id: binding.agent_id.clone(),
            generation: binding.generation,
            turn_id: "turn-1".into(),
            permission_id: "perm-fallback".into(),
            attempt_id: "att-fallback".into(),
        };
        let foreign_fence = lifecycle::AcpUncertainPermissionFence {
            key: lifecycle::AcpPermissionFenceKey {
                generation: binding.generation + 7,
                permission_id: "perm-foreign".into(),
                attempt_id: "att-foreign".into(),
                ..matching_key.clone()
            },
            decision: "deny".into(),
            detail: "foreign-generation-fence".into(),
            latched_at_ms: 1,
        };
        {
            let store = state.open_store().unwrap();
            let auth = fl_store::registry_authority::RegistryAuthorityGuard::acquire(&store, false)
                .unwrap();
            drop(store);
            let dyn_driver: Arc<dyn InteractiveSessionDriver> = driver.clone();
            state
                .latch_acp_uncertain_permission_fence(
                    &auth,
                    &hosted_id,
                    &dyn_driver,
                    matching_key.clone(),
                    "allow_once",
                    "record-fallback-fence",
                    "owner",
                )
                .unwrap();
            state
                .mutate_live_acp_hosted_session_record(
                    &auth,
                    &hosted_id,
                    &dyn_driver,
                    "owner",
                    |rec| {
                        rec.acp_uncertain_permission_fences
                            .push(foreign_fence.clone());
                        Ok((true, ()))
                    },
                )
                .unwrap();
        }
        let rec = {
            let store = state.open_store().unwrap();
            lifecycle::get_hosted_session_by_id(&*store, &hosted_id)
                .unwrap()
                .unwrap()
        };

        // 1. Concurrent close between `active_driver` (binding call #0) and
        //    `acp_uncertain_permission_fences_for_binding` (binding call #1): must fall back to
        //    filtering `record.acp_uncertain_permission_fences` (returning only matching_key).
        let state_for_close = state.clone();
        let id_for_close = hosted_id.clone();
        driver.on_binding.arm(1, move || {
            state_for_close.set_acp_driver_closing_for_test(&id_for_close, true);
        });
        let closing_race_fences = super::matching_uncertain_permission_fences(&state, &rec);
        assert_eq!(closing_race_fences.len(), 1);
        assert_eq!(closing_race_fences[0].key, matching_key);

        // 2. Driver already marked closing before lookup: falls back to record fences.
        let already_closing_fences = super::matching_uncertain_permission_fences(&state, &rec);
        assert_eq!(already_closing_fences.len(), 1);
        assert_eq!(already_closing_fences[0].key, matching_key);

        // 3. Concurrent driver removal between `active_driver` (binding call #0) and
        //    `acp_uncertain_permission_fences_for_binding` (binding call #1): falls back to record.
        state.set_acp_driver_closing_for_test(&hosted_id, false);
        let state_for_remove = state.clone();
        let id_for_remove = hosted_id.clone();
        let dyn_for_remove: Arc<dyn InteractiveSessionDriver> = driver.clone();
        driver.on_binding.arm(1, move || {
            assert!(
                state_for_remove
                    .remove_exited_acp_driver(&id_for_remove, &dyn_for_remove)
                    .is_some()
            );
        });
        let remove_race_fences = super::matching_uncertain_permission_fences(&state, &rec);
        assert_eq!(remove_race_fences.len(), 1);
        assert_eq!(remove_race_fences[0].key, matching_key);

        // 4. Driver absent from `acp_sessions.drivers`: falls back to record fences.
        let missing_driver_fences = super::matching_uncertain_permission_fences(&state, &rec);
        assert_eq!(missing_driver_fences.len(), 1);
        assert_eq!(missing_driver_fences[0].key, matching_key);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn cancel_pending_prompt_fails_closed_busy_when_driver_closes_after_ready_idle_observe() {
        let (home, state, factory) = interactive_fixture(false, false);
        let _ingress = WireIngress::start(&state).unwrap();
        check(
            request(&state, "PUT", SETTINGS, Some(json!({"acp_opt_in": true}))),
            200,
        );
        assert!(matches!(
            spin_up(&state, &home, factory.vendor_id()).status,
            200 | 201
        ));
        let hosted_id = format!("{}:acp-test", factory.vendor_id());
        let driver = factory.latest_driver();
        let binding = driver.binding();

        // Enqueue a Pending prompt without draining so we can cancel it.
        let (queued, _) = state
            .enqueue_acp_prompt(
                &hosted_id,
                &binding,
                crate::DirectPromptInput {
                    persona: Some("acp-test".into()),
                    intended_vendor: Some(factory.vendor_id().into()),
                    queue_target: None,
                    claude_terminal: false,
                    claude_binding: None,
                    intended_codex_thread_id: None,
                    codex_registration: None,
                    prompt: "cancel-while-closing".into(),
                    effective_body: "cancel-while-closing".into(),
                    by: "owner".into(),
                    attachments: Vec::new(),
                },
                None,
            )
            .ok()
            .flatten()
            .expect("prompt admitted");

        // Driver reports ReadyIdle in `observe()`, then marks closing before the mirror check.
        *driver.readiness.lock().unwrap() = fl_core::vendor_adapter::AdapterReadiness::ReadyIdle;
        let state_for_close = state.clone();
        let id_for_close = hosted_id.clone();
        driver.on_observe.arm(move || {
            state_for_close.set_acp_driver_closing_for_test(&id_for_close, true);
        });

        let resp = check(
            request(
                &state,
                "DELETE",
                &format!("{SESSIONS}/{hosted_id}/queue/{}", queued.id),
                None,
            ),
            200,
        );
        assert_eq!(resp["status"], "cancelled");
        assert_eq!(
            resp["is_busy"], true,
            "driver closing after ReadyIdle observe must fail closed to is_busy: true"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn permission_respond_interrupt_during_write_ahead_latch_aborts_clears_fence_and_allows_fresh_retry()
     {
        use crate::ws::{
            ACP_EVENT_PERMISSION_REQUESTED as REQ, ACP_EVENT_PERMISSION_RESOLVED as RES,
        };

        let (home, state, factory) = interactive_fixture(true, false);
        let _ingress = WireIngress::start(&state).unwrap();
        check(
            request(&state, "PUT", SETTINGS, Some(json!({"acp_opt_in": true}))),
            200,
        );
        assert!(matches!(
            spin_up(&state, &home, factory.vendor_id()).status,
            200 | 201
        ));
        let id = format!("{}:acp-test", factory.vendor_id());
        let driver = factory.latest_driver();
        let binding = driver.binding();
        *driver.active_turn.lock().unwrap() = Some("turn-init-1".into());
        driver
            .interrupt_clears_permissions
            .store(false, std::sync::atomic::Ordering::SeqCst);

        let path = format!("{SESSIONS}/{id}/permissions");
        let resp_path = format!("{path}/perm-init-1/respond");
        let interrupt_path = format!("{SESSIONS}/{id}/interrupt");

        // Announce perm-init-1 first via GET /permissions.
        let mut ws = state.subscribe();
        check(request(&state, "GET", &path, None), 200);
        assert_eq!(ws.try_recv().unwrap().event, REQ);

        // Pause announced allow_once POST inside the write-ahead latch RMW.
        let (entered_tx, entered_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let post_state = state.clone();
        let post_path = resp_path.clone();
        let paused_post = std::thread::spawn(move || {
            let _gate = crate::acp_sessions::test_hooks::arm_inside_record_mutation_gate(
                entered_tx, release_rx,
            );
            request(
                &post_state,
                "POST",
                &post_path,
                Some(json!({"decision": "allow_once"})),
            )
        });
        entered_rx
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("POST /respond should pause inside write-ahead latch");

        // Concurrent POST /interrupt returns 502 interrupt_unconfirmed while perm-init-1 stays pending.
        *driver.interrupt_outcome_override.lock().unwrap() = Some(
            fl_core::vendor_adapter::TurnDeliveryOutcome::OutcomeUnknown {
                stage: "session/cancel".into(),
                message: "cancel confirmation timed out".into(),
            },
        );
        let int_body = check(request(&state, "POST", &interrupt_path, None), 502);
        assert_eq!(int_body["code"], "interrupt_unconfirmed");
        assert_eq!(driver.pending_permissions().len(), 1);

        // Release paused POST: must abort pre-dispatch with 409 stale_permission, 0 respond calls,
        // and clear the exact attempt fence from both durable store and live mirror.
        release_tx.send(()).unwrap();
        let conflict = check(paused_post.join().unwrap(), 409);
        assert_eq!(conflict["code"], "stale_permission");
        assert_eq!(
            driver
                .respond_calls
                .load(std::sync::atomic::Ordering::SeqCst),
            0,
            "invalidated POST must not invoke driver.respond_with_disposition()"
        );
        assert_eq!(driver.pending_permissions().len(), 1);
        {
            let store = state.open_store().unwrap();
            let saved = lifecycle::get_hosted_session_by_id(&*store, &id)
                .unwrap()
                .unwrap();
            assert!(
                saved.acp_uncertain_permission_fences.is_empty(),
                "unsent attempt fence must be cleared from store: {:?}",
                saved.acp_uncertain_permission_fences
            );
        }
        assert!(
            !state.has_acp_uncertain_permission_fence(&id, &binding),
            "unsent attempt fence must be cleared from live mirror"
        );

        let mid_events: Vec<_> = std::iter::from_fn(|| ws.try_recv().ok())
            .map(|frame| frame.event)
            .collect();
        assert!(
            !mid_events.iter().any(|e| e == REQ),
            "must not emit duplicate REQ: {mid_events:?}"
        );
        assert!(
            !mid_events.iter().any(|e| e == RES),
            "still-pending pre-dispatch abort must not emit bogus RES: {mid_events:?}"
        );
        assert!(
            !mid_events.iter().any(|e| e == "session.interrupted"),
            "OutcomeUnknown interrupt must not emit session.interrupted: {mid_events:?}"
        );

        // Fresh retry succeeds cleanly with 1 driver.respond call and a single RES(confirmed).
        let fresh = check(
            request(
                &state,
                "POST",
                &resp_path,
                Some(json!({"decision": "allow_once"})),
            ),
            200,
        );
        assert_eq!(fresh["outcome"], "confirmed");
        assert_eq!(
            driver
                .respond_calls
                .load(std::sync::atomic::Ordering::SeqCst),
            1
        );
        assert!(driver.pending_permissions().is_empty());
        {
            let store = state.open_store().unwrap();
            let saved = lifecycle::get_hosted_session_by_id(&*store, &id)
                .unwrap()
                .unwrap();
            assert!(saved.acp_uncertain_permission_fences.is_empty());
        }
        assert!(!state.has_acp_uncertain_permission_fence(&id, &binding));

        let final_frames: Vec<_> = std::iter::from_fn(|| ws.try_recv().ok()).collect();
        assert_eq!(final_frames.len(), 1, "{final_frames:?}");
        assert_eq!(final_frames[0].event, RES);
        assert_eq!(final_frames[0].data["outcome"], "confirmed");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn permission_respond_withdrawn_during_write_ahead_latch_aborts_and_clears_fence() {
        use crate::ws::{
            ACP_EVENT_PERMISSION_REQUESTED as REQ, ACP_EVENT_PERMISSION_RESOLVED as RES,
        };

        // Case A: Accepted interrupt withdraws permission during latch.
        // Case B: Direct withdrawal without interrupt during latch.
        for via_interrupt in [true, false] {
            let (home, state, factory) = interactive_fixture(true, false);
            let _ingress = WireIngress::start(&state).unwrap();
            check(
                request(&state, "PUT", SETTINGS, Some(json!({"acp_opt_in": true}))),
                200,
            );
            assert!(matches!(
                spin_up(&state, &home, factory.vendor_id()).status,
                200 | 201
            ));
            let id = format!("{}:acp-test", factory.vendor_id());
            let driver = factory.latest_driver();
            let binding = driver.binding();
            *driver.active_turn.lock().unwrap() = Some("turn-init-1".into());
            driver
                .interrupt_clears_permissions
                .store(true, std::sync::atomic::Ordering::SeqCst);

            let path = format!("{SESSIONS}/{id}/permissions");
            let resp_path = format!("{path}/perm-init-1/respond");
            let interrupt_path = format!("{SESSIONS}/{id}/interrupt");

            let mut ws = state.subscribe();
            check(request(&state, "GET", &path, None), 200);
            assert_eq!(ws.try_recv().unwrap().event, REQ);

            let (entered_tx, entered_rx) = std::sync::mpsc::channel();
            let (release_tx, release_rx) = std::sync::mpsc::channel();
            let post_state = state.clone();
            let post_path = resp_path.clone();
            let paused_post = std::thread::spawn(move || {
                let _gate = crate::acp_sessions::test_hooks::arm_inside_record_mutation_gate(
                    entered_tx, release_rx,
                );
                request(
                    &post_state,
                    "POST",
                    &post_path,
                    Some(json!({"decision": "allow_once"})),
                )
            });
            entered_rx
                .recv_timeout(std::time::Duration::from_secs(5))
                .expect("POST /respond should pause inside write-ahead latch");

            if via_interrupt {
                check(request(&state, "POST", &interrupt_path, None), 200);
            } else {
                driver.permissions.lock().unwrap().clear();
            }
            assert!(driver.pending_permissions().is_empty());

            release_tx.send(()).unwrap();
            let body = check(paused_post.join().unwrap(), 200);
            assert_eq!(
                body["outcome"], "cancelled_or_expired",
                "via_interrupt={via_interrupt}: {body:?}"
            );
            assert_eq!(
                driver
                    .respond_calls
                    .load(std::sync::atomic::Ordering::SeqCst),
                0,
                "via_interrupt={via_interrupt}: must not dispatch respond after withdrawal"
            );
            {
                let store = state.open_store().unwrap();
                let saved = lifecycle::get_hosted_session_by_id(&*store, &id)
                    .unwrap()
                    .unwrap();
                assert!(
                    saved.acp_uncertain_permission_fences.is_empty(),
                    "via_interrupt={via_interrupt}: fence must be cleared in store"
                );
            }
            assert!(
                !state.has_acp_uncertain_permission_fence(&id, &binding),
                "via_interrupt={via_interrupt}: fence must be cleared in mirror"
            );

            let frames: Vec<_> = std::iter::from_fn(|| ws.try_recv().ok()).collect();
            let res_frames: Vec<_> = frames.iter().filter(|f| f.event == RES).collect();
            assert_eq!(
                res_frames.len(),
                1,
                "via_interrupt={via_interrupt}: expected exact single RES(cancelled_or_expired): {frames:?}"
            );
            assert_eq!(res_frames[0].data["outcome"], "cancelled_or_expired");
            assert!(
                !frames.iter().any(|f| f.event == REQ),
                "via_interrupt={via_interrupt}: must not emit duplicate REQ: {frames:?}"
            );
        }

        // Case C: Interrupt runs during the post-latch pending_permissions() read window, proving
        // the second revalidate_before_dispatch() closes the post-read dispatch window.
        {
            let (home, state, factory) = interactive_fixture(true, false);
            let _ingress = WireIngress::start(&state).unwrap();
            check(
                request(&state, "PUT", SETTINGS, Some(json!({"acp_opt_in": true}))),
                200,
            );
            assert!(matches!(
                spin_up(&state, &home, factory.vendor_id()).status,
                200 | 201
            ));
            let id = format!("{}:acp-test", factory.vendor_id());
            let driver = factory.latest_driver();
            let binding = driver.binding();
            *driver.active_turn.lock().unwrap() = Some("turn-init-1".into());
            driver
                .interrupt_clears_permissions
                .store(false, std::sync::atomic::Ordering::SeqCst);

            let path = format!("{SESSIONS}/{id}/permissions");
            let resp_path = format!("{path}/perm-init-1/respond");
            let interrupt_path = format!("{SESSIONS}/{id}/interrupt");

            let mut ws = state.subscribe();
            check(request(&state, "GET", &path, None), 200);
            assert_eq!(ws.try_recv().unwrap().event, REQ);

            let (latch_tx, latch_rx) = std::sync::mpsc::channel();
            let (latch_go_tx, latch_go_rx) = std::sync::mpsc::channel();
            let post_state = state.clone();
            let post_path = resp_path.clone();
            let paused_post = std::thread::spawn(move || {
                let _gate = crate::acp_sessions::test_hooks::arm_inside_record_mutation_gate(
                    latch_tx,
                    latch_go_rx,
                );
                request(
                    &post_state,
                    "POST",
                    &post_path,
                    Some(json!({"decision": "allow_once"})),
                )
            });
            latch_rx
                .recv_timeout(std::time::Duration::from_secs(5))
                .expect("POST should pause inside write-ahead latch");

            // Arm pending_read_gate before releasing latch so POST pauses inside the post-latch
            // pending_permissions() recheck!
            let (read_tx, read_rx) = std::sync::mpsc::channel();
            let (read_go_tx, read_go_rx) = std::sync::mpsc::channel();
            *driver.pending_read_gate.lock().unwrap() = Some((read_tx, read_go_rx));
            latch_go_tx.send(()).unwrap();
            read_rx
                .recv_timeout(std::time::Duration::from_secs(5))
                .expect("POST should pause inside post-latch pending_permissions() read");

            *driver.interrupt_outcome_override.lock().unwrap() = Some(
                fl_core::vendor_adapter::TurnDeliveryOutcome::OutcomeUnknown {
                    stage: "session/cancel".into(),
                    message: "cancel during post-latch read".into(),
                },
            );
            let int_body = check(request(&state, "POST", &interrupt_path, None), 502);
            assert_eq!(int_body["code"], "interrupt_unconfirmed");

            read_go_tx.send(()).unwrap();
            let conflict = check(paused_post.join().unwrap(), 409);
            assert_eq!(conflict["code"], "stale_permission");
            assert_eq!(
                driver
                    .respond_calls
                    .load(std::sync::atomic::Ordering::SeqCst),
                0
            );
            {
                let store = state.open_store().unwrap();
                let saved = lifecycle::get_hosted_session_by_id(&*store, &id)
                    .unwrap()
                    .unwrap();
                assert!(saved.acp_uncertain_permission_fences.is_empty());
            }
            assert!(!state.has_acp_uncertain_permission_fence(&id, &binding));
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn permission_respond_interrupt_in_progress_during_write_ahead_latch_aborts_and_clears_only_unsent_attempt()
     {
        use crate::ws::{
            ACP_EVENT_PERMISSION_REQUESTED as REQ, ACP_EVENT_PERMISSION_RESOLVED as RES,
        };

        let (home, state, factory) = interactive_fixture(true, false);
        let _ingress = WireIngress::start(&state).unwrap();
        check(
            request(&state, "PUT", SETTINGS, Some(json!({"acp_opt_in": true}))),
            200,
        );
        assert!(matches!(
            spin_up(&state, &home, factory.vendor_id()).status,
            200 | 201
        ));
        let id = format!("{}:acp-test", factory.vendor_id());
        let driver = factory.latest_driver();
        let binding = driver.binding();
        *driver.active_turn.lock().unwrap() = Some("turn-init-1".into());
        driver
            .interrupt_clears_permissions
            .store(false, std::sync::atomic::Ordering::SeqCst);

        // Pre-seed an unrelated fence so we verify pre-dispatch abort removes ONLY this exact
        // unsent attempt's latch while preserving unrelated fences untouched.
        let unrelated_key = lifecycle::AcpPermissionFenceKey {
            hosted_session_id: id.clone(),
            vendor_session_id: binding.vendor_session_id.clone().unwrap(),
            agent_id: binding.agent_id.clone(),
            generation: binding.generation,
            turn_id: "turn-prior".into(),
            permission_id: "perm-unrelated".into(),
            attempt_id: "att-unrelated".into(),
        };
        {
            let store = state.open_store().unwrap();
            let auth = RegistryAuthorityGuard::acquire(&store, false).unwrap();
            drop(store);
            let dyn_driver: Arc<dyn InteractiveSessionDriver> = driver.clone();
            state
                .latch_acp_uncertain_permission_fence(
                    &auth,
                    &id,
                    &dyn_driver,
                    unrelated_key.clone(),
                    "deny",
                    "pre-existing-unrelated-fence",
                    "owner",
                )
                .unwrap();
        }

        let path = format!("{SESSIONS}/{id}/permissions");
        let resp_path = format!("{path}/perm-init-1/respond");
        let interrupt_path = format!("{SESSIONS}/{id}/interrupt");

        let mut ws = state.subscribe();
        check(request(&state, "GET", &path, None), 200);
        assert_eq!(ws.try_recv().unwrap().event, REQ);

        // Pause POST /respond inside write-ahead latch.
        let (entered_tx, entered_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let post_state = state.clone();
        let post_path = resp_path.clone();
        let paused_post = std::thread::spawn(move || {
            let _gate = crate::acp_sessions::test_hooks::arm_inside_record_mutation_gate(
                entered_tx, release_rx,
            );
            request(
                &post_state,
                "POST",
                &post_path,
                Some(json!({"decision": "allow_once"})),
            )
        });
        entered_rx
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("POST /respond should pause inside write-ahead latch");

        // Start POST /interrupt and hold it actively in progress inside driver.interrupt().
        let (int_entered_tx, int_entered_rx) = std::sync::mpsc::channel();
        let (int_release_tx, int_release_rx) = std::sync::mpsc::channel();
        *driver.interrupt_gate.lock().unwrap() = Some((int_entered_tx, int_release_rx));
        let int_state = state.clone();
        let int_thread =
            std::thread::spawn(move || request(&int_state, "POST", &interrupt_path, None));
        int_entered_rx
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("interrupt should be actively in progress");

        // Release paused POST while interrupt_in_progress > 0.
        release_tx.send(()).unwrap();
        let conflict = check(paused_post.join().unwrap(), 409);
        assert_eq!(conflict["code"], "interrupt_in_progress");
        assert_eq!(
            driver
                .respond_calls
                .load(std::sync::atomic::Ordering::SeqCst),
            0
        );
        {
            let store = state.open_store().unwrap();
            let saved = lifecycle::get_hosted_session_by_id(&*store, &id)
                .unwrap()
                .unwrap();
            assert_eq!(saved.acp_uncertain_permission_fences.len(), 1);
            assert_eq!(saved.acp_uncertain_permission_fences[0].key, unrelated_key);
        }
        let mirrored = state
            .acp_uncertain_permission_fences_for_binding(&id, &binding)
            .unwrap();
        assert_eq!(mirrored.len(), 1);
        assert_eq!(mirrored[0].key, unrelated_key);

        let mid_events: Vec<_> = std::iter::from_fn(|| ws.try_recv().ok())
            .map(|frame| frame.event)
            .collect();
        assert!(!mid_events.iter().any(|e| e == REQ));
        assert!(!mid_events.iter().any(|e| e == RES));

        int_release_tx.send(()).unwrap();
        check(int_thread.join().unwrap(), 200);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn permission_respond_failed_cleanup_on_pre_dispatch_abort_stays_fenced_fail_closed() {
        use crate::ws::{
            ACP_EVENT_PERMISSION_REQUESTED as REQ, ACP_EVENT_PERMISSION_RESOLVED as RES,
        };

        for clear_on_interrupt in [false, true] {
            let (home, state, factory) = interactive_fixture(true, false);
            let _ingress = WireIngress::start(&state).unwrap();
            check(
                request(&state, "PUT", SETTINGS, Some(json!({"acp_opt_in": true}))),
                200,
            );
            assert!(matches!(
                spin_up(&state, &home, factory.vendor_id()).status,
                200 | 201
            ));
            let id = format!("{}:acp-test", factory.vendor_id());
            let driver = factory.latest_driver();
            let binding = driver.binding();
            *driver.active_turn.lock().unwrap() = Some("turn-init-1".into());
            driver
                .interrupt_clears_permissions
                .store(clear_on_interrupt, std::sync::atomic::Ordering::SeqCst);

            // Enqueue a Pending prompt so we prove the retained fence keeps drains blocked.
            state
                .enqueue_acp_prompt(
                    &id,
                    &binding,
                    DirectPromptInput {
                        queue_target: None,
                        claude_terminal: false,
                        claude_binding: None,
                        intended_vendor: Some(factory.vendor_id().into()),
                        intended_codex_thread_id: None,
                        codex_registration: None,
                        persona: Some("acp-test".into()),
                        prompt: "held-after-pre-dispatch-cleanup-fail".into(),
                        effective_body: "held-after-pre-dispatch-cleanup-fail".into(),
                        by: "owner".into(),
                        attachments: Vec::new(),
                    },
                    None,
                )
                .ok()
                .flatten()
                .expect("prompt admitted");

            let path = format!("{SESSIONS}/{id}/permissions");
            let resp_path = format!("{path}/perm-init-1/respond");
            let interrupt_path = format!("{SESSIONS}/{id}/interrupt");

            let mut ws = state.subscribe();
            check(request(&state, "GET", &path, None), 200);
            assert_eq!(ws.try_recv().unwrap().event, REQ);

            let (entered_tx, entered_rx) = std::sync::mpsc::channel();
            let (release_tx, release_rx) = std::sync::mpsc::channel();
            let post_state = state.clone();
            let post_path = resp_path.clone();
            // Arm fail_after(1) on the worker thread so persist #0 (write-ahead latch) succeeds
            // and persist #1 (pre-dispatch abort cleanup) fails.
            let paused_post = std::thread::spawn(move || {
                let _gate = crate::acp_sessions::test_hooks::arm_inside_record_mutation_gate(
                    entered_tx, release_rx,
                );
                let _fail = lifecycle::TestHostedPersistFailure::fail_after(1);
                request(
                    &post_state,
                    "POST",
                    &post_path,
                    Some(json!({"decision": "allow_once"})),
                )
            });
            entered_rx
                .recv_timeout(std::time::Duration::from_secs(5))
                .expect("POST /respond should pause inside write-ahead latch");

            if !clear_on_interrupt {
                *driver.interrupt_outcome_override.lock().unwrap() = Some(
                    fl_core::vendor_adapter::TurnDeliveryOutcome::OutcomeUnknown {
                        stage: "session/cancel".into(),
                        message: "cancel confirmation timed out".into(),
                    },
                );
                check(request(&state, "POST", &interrupt_path, None), 502);
            } else {
                check(request(&state, "POST", &interrupt_path, None), 200);
            }

            release_tx.send(()).unwrap();
            let err_body = check(paused_post.join().unwrap(), 503);
            assert_eq!(
                err_body["code"], "permission_fence_cleanup_failed",
                "clear_on_interrupt={clear_on_interrupt}: {err_body:?}"
            );
            assert_eq!(
                driver
                    .respond_calls
                    .load(std::sync::atomic::Ordering::SeqCst),
                0,
                "clear_on_interrupt={clear_on_interrupt}: must not invoke driver.respond"
            );

            // BOTH durable store and live mirror MUST stay latched fail-closed!
            {
                let store = state.open_store().unwrap();
                let saved = lifecycle::get_hosted_session_by_id(&*store, &id)
                    .unwrap()
                    .unwrap();
                assert_eq!(
                    saved.acp_uncertain_permission_fences.len(),
                    1,
                    "clear_on_interrupt={clear_on_interrupt}: durable fence must remain latched"
                );
                assert_eq!(
                    saved.acp_uncertain_permission_fences[0].key.permission_id,
                    "perm-init-1"
                );
            }
            assert!(
                state.has_acp_uncertain_permission_fence(&id, &binding),
                "clear_on_interrupt={clear_on_interrupt}: mirror fence must remain latched"
            );
            crate::drain_ready_session_queues(&state);
            assert!(driver.delivered_prompts.lock().unwrap().is_empty());

            let frames: Vec<_> = std::iter::from_fn(|| ws.try_recv().ok()).collect();
            assert!(!frames.iter().any(|f| f.event == REQ));
            let res_frames: Vec<_> = frames.iter().filter(|f| f.event == RES).collect();
            if clear_on_interrupt {
                assert_eq!(res_frames.len(), 1, "{frames:?}");
                assert_eq!(res_frames[0].data["outcome"], "cancelled_or_expired");
            } else {
                assert!(res_frames.is_empty(), "{frames:?}");
            }
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn permission_respond_rejected_interrupt_during_write_ahead_latch_still_dispatches_and_clears_fence()
     {
        use crate::ws::{
            ACP_EVENT_PERMISSION_REQUESTED as REQ, ACP_EVENT_PERMISSION_RESOLVED as RES,
        };

        let (home, state, factory) = interactive_fixture(true, false);
        let _ingress = WireIngress::start(&state).unwrap();
        check(
            request(&state, "PUT", SETTINGS, Some(json!({"acp_opt_in": true}))),
            200,
        );
        assert!(matches!(
            spin_up(&state, &home, factory.vendor_id()).status,
            200 | 201
        ));
        let id = format!("{}:acp-test", factory.vendor_id());
        let driver = factory.latest_driver();
        let binding = driver.binding();
        *driver.active_turn.lock().unwrap() = Some("turn-init-1".into());
        driver
            .interrupt_clears_permissions
            .store(false, std::sync::atomic::Ordering::SeqCst);

        let path = format!("{SESSIONS}/{id}/permissions");
        let resp_path = format!("{path}/perm-init-1/respond");
        let interrupt_path = format!("{SESSIONS}/{id}/interrupt");

        let mut ws = state.subscribe();
        check(request(&state, "GET", &path, None), 200);
        assert_eq!(ws.try_recv().unwrap().event, REQ);

        let (entered_tx, entered_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let post_state = state.clone();
        let post_path = resp_path.clone();
        let paused_post = std::thread::spawn(move || {
            let _gate = crate::acp_sessions::test_hooks::arm_inside_record_mutation_gate(
                entered_tx, release_rx,
            );
            request(
                &post_state,
                "POST",
                &post_path,
                Some(json!({"decision": "allow_once"})),
            )
        });
        entered_rx
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("POST /respond should pause inside write-ahead latch");

        // Definite Rejected interrupt must NOT invalidate the pending permission observation.
        *driver.interrupt_outcome_override.lock().unwrap() =
            Some(fl_core::vendor_adapter::TurnDeliveryOutcome::Rejected {
                reason: "interrupt rejected by vendor".into(),
            });
        let rej_body = check(request(&state, "POST", &interrupt_path, None), 409);
        assert_eq!(rej_body["code"], "interrupt_rejected");

        release_tx.send(()).unwrap();
        let ok_body = check(paused_post.join().unwrap(), 200);
        assert_eq!(ok_body["outcome"], "confirmed");
        assert_eq!(
            driver
                .respond_calls
                .load(std::sync::atomic::Ordering::SeqCst),
            1
        );
        assert!(driver.pending_permissions().is_empty());
        {
            let store = state.open_store().unwrap();
            let saved = lifecycle::get_hosted_session_by_id(&*store, &id)
                .unwrap()
                .unwrap();
            assert!(saved.acp_uncertain_permission_fences.is_empty());
        }
        assert!(!state.has_acp_uncertain_permission_fence(&id, &binding));

        let final_frames: Vec<_> = std::iter::from_fn(|| ws.try_recv().ok()).collect();
        assert_eq!(final_frames.len(), 1, "{final_frames:?}");
        assert_eq!(final_frames[0].event, RES);
        assert_eq!(final_frames[0].data["outcome"], "confirmed");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn acp_model_and_legacy_model_persist_failure_surfaces_503_broadcasts_once_and_preserves_fences()
     {
        for endpoint_suffix in ["acp/model", "model"] {
            let (home, state, factory) = interactive_fixture(false, false);
            let _ingress = WireIngress::start(&state).unwrap();
            check(
                request(&state, "PUT", SETTINGS, Some(json!({"acp_opt_in": true}))),
                200,
            );
            assert!(matches!(
                spin_up(&state, &home, factory.vendor_id()).status,
                200 | 201
            ));
            let hosted_id = format!("{}:acp-test", factory.vendor_id());
            let driver = factory.latest_driver();
            let binding = driver.binding();

            // Establish initial persisted model "model-alpha".
            check(
                request(
                    &state,
                    "POST",
                    &format!("{SESSIONS}/{hosted_id}/{endpoint_suffix}"),
                    Some(json!({"model": "model-alpha"})),
                ),
                200,
            );

            // Latch an existing permission fence to prove failed model persistence never clobbers it.
            let fence_key = lifecycle::AcpPermissionFenceKey {
                hosted_session_id: hosted_id.clone(),
                vendor_session_id: binding.vendor_session_id.clone().unwrap(),
                agent_id: binding.agent_id.clone(),
                generation: binding.generation,
                turn_id: "turn-model-keep".into(),
                permission_id: "perm-model-keep".into(),
                attempt_id: "att-model-keep".into(),
            };
            let latched_fence = {
                let store = state.open_store().unwrap();
                let auth = RegistryAuthorityGuard::acquire(&store, false).unwrap();
                drop(store);
                let dyn_driver: Arc<dyn InteractiveSessionDriver> = driver.clone();
                state
                    .latch_acp_uncertain_permission_fence(
                        &auth,
                        &hosted_id,
                        &dyn_driver,
                        fence_key,
                        "allow_once",
                        "preserve-across-model-persist-failure",
                        "owner",
                    )
                    .unwrap()
            };

            let mut ws = state.subscribe();
            let body = {
                let _fail = lifecycle::TestHostedPersistFailure::fail_after(0);
                check(
                    request(
                        &state,
                        "POST",
                        &format!("{SESSIONS}/{hosted_id}/{endpoint_suffix}"),
                        Some(json!({"model": "model-beta", "thinking_level": "high"})),
                    ),
                    503,
                )
            };
            assert_eq!(
                body["code"], "config_persist_failed",
                "endpoint={endpoint_suffix}: {body:?}"
            );
            assert_eq!(body["session_id"], hosted_id);
            assert_eq!(body["live_applied"], true);
            assert_eq!(body["persisted"], false);
            assert_eq!(body["config"]["model"]["current_value"], "model-beta");
            assert_eq!(body["config"]["thought_level"]["current_value"], "high");

            // Live driver updated; durable store model remains unchanged and fence stays intact.
            assert_eq!(driver.config().model.unwrap().current_value, "model-beta");
            assert_eq!(driver.config().thought_level.unwrap().current_value, "high");
            {
                let store = state.open_store().unwrap();
                let saved = lifecycle::get_hosted_session_by_id(&*store, &hosted_id)
                    .unwrap()
                    .unwrap();
                assert_eq!(saved.model.as_deref(), Some("model-alpha"));
                assert_eq!(
                    saved.acp_uncertain_permission_fences,
                    vec![latched_fence.clone()]
                );
            }
            assert_eq!(
                state.acp_uncertain_permission_fences_for_binding(&hosted_id, &binding),
                Some(vec![latched_fence])
            );

            // acp.config_updated MUST broadcast exactly once with the applied live config.
            let config_frames: Vec<_> = std::iter::from_fn(|| ws.try_recv().ok())
                .filter(|f| f.event == crate::ws::ACP_EVENT_CONFIG_UPDATED)
                .collect();
            assert_eq!(
                config_frames.len(),
                1,
                "endpoint={endpoint_suffix}: expected exact single acp.config_updated: {config_frames:?}"
            );
            assert_eq!(
                config_frames[0].data["config"]["model"]["current_value"],
                "model-beta"
            );
            assert_eq!(
                config_frames[0].data["config"]["thought_level"]["current_value"],
                "high"
            );
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn acp_model_partial_error_with_persist_failure_preserves_original_error_broadcasts_once_and_preserves_fences()
     {
        let (home, state, factory) = interactive_fixture(false, false);
        let _ingress = WireIngress::start(&state).unwrap();
        check(
            request(&state, "PUT", SETTINGS, Some(json!({"acp_opt_in": true}))),
            200,
        );
        assert!(matches!(
            spin_up(&state, &home, factory.vendor_id()).status,
            200 | 201
        ));
        let hosted_id = format!("{}:acp-test", factory.vendor_id());
        let driver = factory.latest_driver();
        let binding = driver.binding();

        // Establish initial persisted model "model-alpha".
        check(
            request(
                &state,
                "POST",
                &format!("{SESSIONS}/{hosted_id}/acp/model"),
                Some(json!({"model": "model-alpha"})),
            ),
            200,
        );

        let latched_fence = {
            let store = state.open_store().unwrap();
            let auth = RegistryAuthorityGuard::acquire(&store, false).unwrap();
            drop(store);
            let dyn_driver: Arc<dyn InteractiveSessionDriver> = driver.clone();
            state
                .latch_acp_uncertain_permission_fence(
                    &auth,
                    &hosted_id,
                    &dyn_driver,
                    lifecycle::AcpPermissionFenceKey {
                        hosted_session_id: hosted_id.clone(),
                        vendor_session_id: binding.vendor_session_id.clone().unwrap(),
                        agent_id: binding.agent_id.clone(),
                        generation: binding.generation,
                        turn_id: "turn-partial".into(),
                        permission_id: "perm-partial".into(),
                        attempt_id: "att-partial".into(),
                    },
                    "deny",
                    "preserve-across-partial-error-persist-failure",
                    "owner",
                )
                .unwrap()
        };

        // 1. Partial 400 unadvertised_thinking_level after successful set_model on /acp/model.
        let mut ws = state.subscribe();
        let body_400 = {
            let _fail = lifecycle::TestHostedPersistFailure::fail_after(0);
            check(
                request(
                    &state,
                    "POST",
                    &format!("{SESSIONS}/{hosted_id}/acp/model"),
                    Some(json!({"model": "model-beta", "thinking_level": "extreme-invalid"})),
                ),
                400,
            )
        };
        assert_eq!(body_400["code"], "unadvertised_thinking_level");
        assert!(
            body_400["error"]
                .as_str()
                .is_some_and(|msg| msg.contains("extreme-invalid")),
            "{body_400:?}"
        );
        assert_eq!(body_400["live_applied"], true);
        assert_eq!(body_400["persisted"], false);
        assert!(
            body_400["persist_error"]
                .as_str()
                .is_some_and(|msg| !msg.is_empty()),
            "{body_400:?}"
        );
        assert_eq!(driver.config().model.unwrap().current_value, "model-beta");
        {
            let store = state.open_store().unwrap();
            let saved = lifecycle::get_hosted_session_by_id(&*store, &hosted_id)
                .unwrap()
                .unwrap();
            assert_eq!(saved.model.as_deref(), Some("model-alpha"));
            assert_eq!(
                saved.acp_uncertain_permission_fences,
                vec![latched_fence.clone()]
            );
        }
        assert_eq!(
            state.acp_uncertain_permission_fences_for_binding(&hosted_id, &binding),
            Some(vec![latched_fence.clone()])
        );
        let frames_400: Vec<_> = std::iter::from_fn(|| ws.try_recv().ok())
            .filter(|f| f.event == crate::ws::ACP_EVENT_CONFIG_UPDATED)
            .collect();
        assert_eq!(frames_400.len(), 1, "{frames_400:?}");
        assert_eq!(
            frames_400[0].data["config"]["model"]["current_value"],
            "model-beta"
        );

        // 2. Partial set_thought_level driver error (503 driver_unavailable) after successful
        //    set_model on /model.
        *driver.set_thought_error.lock().unwrap() = Some("transient bridge error".into());
        let body_503 = {
            let _fail = lifecycle::TestHostedPersistFailure::fail_after(0);
            check(
                request(
                    &state,
                    "POST",
                    &format!("{SESSIONS}/{hosted_id}/model"),
                    Some(json!({"model": "model-gamma", "thinking_level": "high"})),
                ),
                503,
            )
        };
        assert_eq!(body_503["code"], "driver_unavailable");
        assert!(
            body_503["error"]
                .as_str()
                .is_some_and(|msg| msg.contains("transient bridge error")),
            "{body_503:?}"
        );
        assert_eq!(body_503["live_applied"], true);
        assert_eq!(body_503["persisted"], false);
        assert!(
            body_503["persist_error"]
                .as_str()
                .is_some_and(|msg| !msg.is_empty()),
            "{body_503:?}"
        );
        assert_eq!(driver.config().model.unwrap().current_value, "model-gamma");
        {
            let store = state.open_store().unwrap();
            let saved = lifecycle::get_hosted_session_by_id(&*store, &hosted_id)
                .unwrap()
                .unwrap();
            assert_eq!(saved.model.as_deref(), Some("model-alpha"));
            assert_eq!(
                saved.acp_uncertain_permission_fences,
                vec![latched_fence.clone()]
            );
        }
        assert_eq!(
            state.acp_uncertain_permission_fences_for_binding(&hosted_id, &binding),
            Some(vec![latched_fence])
        );
        let frames_503: Vec<_> = std::iter::from_fn(|| ws.try_recv().ok())
            .filter(|f| f.event == crate::ws::ACP_EVENT_CONFIG_UPDATED)
            .collect();
        assert_eq!(frames_503.len(), 1, "{frames_503:?}");
        assert_eq!(
            frames_503[0].data["config"]["model"]["current_value"],
            "model-gamma"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn acp_model_stale_driver_ownership_after_set_model_returns_409_and_broadcasts_zero_config_updated()
     {
        for (remove_driver, endpoint_suffix) in [(false, "acp/model"), (true, "model")] {
            let (home, state, factory) = interactive_fixture(false, false);
            let _ingress = WireIngress::start(&state).unwrap();
            check(
                request(&state, "PUT", SETTINGS, Some(json!({"acp_opt_in": true}))),
                200,
            );
            assert!(matches!(
                spin_up(&state, &home, factory.vendor_id()).status,
                200 | 201
            ));
            let hosted_id = format!("{}:acp-test", factory.vendor_id());
            let driver = factory.latest_driver();

            check(
                request(
                    &state,
                    "POST",
                    &format!("{SESSIONS}/{hosted_id}/{endpoint_suffix}"),
                    Some(json!({"model": "model-alpha"})),
                ),
                200,
            );

            let (entered_tx, entered_rx) = std::sync::mpsc::channel();
            let (release_tx, release_rx) = std::sync::mpsc::channel();
            *driver.set_model_gate.lock().unwrap() = Some((entered_tx, release_rx));

            let mut ws = state.subscribe();
            let req_state = state.clone();
            let req_path = format!("{SESSIONS}/{hosted_id}/{endpoint_suffix}");
            let model_thread = std::thread::spawn(move || {
                request(
                    &req_state,
                    "POST",
                    &req_path,
                    Some(json!({"model": "model-beta"})),
                )
            });
            entered_rx
                .recv_timeout(std::time::Duration::from_secs(5))
                .expect("model request should pause inside driver.set_model");

            if remove_driver {
                let dyn_driver: Arc<dyn InteractiveSessionDriver> = driver.clone();
                assert!(
                    state
                        .remove_exited_acp_driver(&hosted_id, &dyn_driver)
                        .is_some()
                );
            } else {
                state.set_acp_driver_closing_for_test(&hosted_id, true);
            }

            release_tx.send(()).unwrap();
            let body = check(model_thread.join().unwrap(), 409);
            assert_eq!(
                body["refusal_reason"], "acp_session_unavailable",
                "remove_driver={remove_driver}: {body:?}"
            );

            {
                let store = state.open_store().unwrap();
                let saved = lifecycle::get_hosted_session_by_id(&*store, &hosted_id)
                    .unwrap()
                    .unwrap();
                assert_eq!(
                    saved.model.as_deref(),
                    Some("model-alpha"),
                    "remove_driver={remove_driver}: stale driver must not overwrite persisted model"
                );
            }
            let config_frames: Vec<_> = std::iter::from_fn(|| ws.try_recv().ok())
                .filter(|f| f.event == crate::ws::ACP_EVENT_CONFIG_UPDATED)
                .collect();
            assert!(
                config_frames.is_empty(),
                "remove_driver={remove_driver}: stale driver must broadcast ZERO acp.config_updated: {config_frames:?}"
            );
        }
    }

    fn test_acp_prompt_input(vendor: &str, body: &str) -> DirectPromptInput {
        DirectPromptInput {
            queue_target: None,
            claude_terminal: false,
            claude_binding: None,
            intended_vendor: Some(vendor.into()),
            intended_codex_thread_id: None,
            codex_registration: None,
            persona: Some("acp-test".into()),
            prompt: body.into(),
            effective_body: body.into(),
            by: "owner".into(),
            attachments: Vec::new(),
        }
    }

    #[tokio::test]
    async fn pre_ttft_in_flight_request_id_interrupt_returns_null_turn_id_and_broadcasts_null() {
        use fl_core::vendor_adapter::ActiveInterruptTarget;

        let (home, state, factory) = interactive_fixture(false, false);
        let _ingress = WireIngress::start(&state).unwrap();
        check(
            request(&state, "PUT", SETTINGS, Some(json!({"acp_opt_in": true}))),
            200,
        );
        assert!(matches!(
            spin_up(&state, &home, factory.vendor_id()).status,
            200 | 201
        ));
        let id = format!("{}:acp-test", factory.vendor_id());
        let driver = factory.latest_driver();
        let binding = driver.binding();

        let (item, _) = state
            .enqueue_acp_prompt(
                &id,
                &binding,
                test_acp_prompt_input(factory.vendor_id(), "pre-ttft prompt"),
                None,
            )
            .ok()
            .flatten()
            .expect("prompt admitted");
        let req_id = item.acp_request_id.clone().expect("acp_request_id");
        {
            let mut queues = state.prompt_queues.lock().unwrap();
            queues.queues.get_mut(&id).unwrap()[0].delivery_state = QueuedDeliveryState::Sending;
        }
        let target = ActiveInterruptTarget::InFlightRequestId(req_id.clone());
        *driver.active_interrupt_target_override.lock().unwrap() = Some(target.clone());
        assert!(driver.active_turn_id().is_none());

        let mut ws = state.subscribe();
        let body = check(
            request(&state, "POST", &format!("{SESSIONS}/{id}/interrupt"), None),
            200,
        );
        assert_eq!(body["session_id"], id);
        assert_eq!(body["interrupted"], true);
        assert_eq!(body["method"], "acp");
        assert_eq!(
            body.get("turn_id"),
            Some(&Value::Null),
            "pre-TTFT interrupt must return explicit turn_id: null (never invent a vendor turn_id): {body:?}"
        );
        assert_eq!(
            driver
                .interrupt_calls
                .load(std::sync::atomic::Ordering::SeqCst),
            1
        );
        assert_eq!(*driver.last_interrupt_target.lock().unwrap(), Some(target));

        let interrupted_frames: Vec<_> = std::iter::from_fn(|| ws.try_recv().ok())
            .filter(|f| f.channel == "sessions" && f.event == "session.interrupted")
            .collect();
        assert_eq!(interrupted_frames.len(), 1, "{interrupted_frames:?}");
        assert_eq!(interrupted_frames[0].data["interrupted"], true);
        assert_eq!(
            interrupted_frames[0].data.get("turn_id"),
            Some(&Value::Null),
            "WS session.interrupted must carry explicit turn_id: null for pre-TTFT cancel: {:?}",
            interrupted_frames[0].data
        );
    }

    #[tokio::test]
    async fn pre_ttft_in_flight_request_id_interrupt_propagates_refined_vendor_turn_id() {
        use fl_core::vendor_adapter::{ActiveInterruptTarget, TurnDeliveryOutcome};

        let (home, state, factory) = interactive_fixture(false, false);
        let _ingress = WireIngress::start(&state).unwrap();
        check(
            request(&state, "PUT", SETTINGS, Some(json!({"acp_opt_in": true}))),
            200,
        );
        assert!(matches!(
            spin_up(&state, &home, factory.vendor_id()).status,
            200 | 201
        ));
        let id = format!("{}:acp-test", factory.vendor_id());
        let driver = factory.latest_driver();
        let binding = driver.binding();

        let (item, _) = state
            .enqueue_acp_prompt(
                &id,
                &binding,
                test_acp_prompt_input(factory.vendor_id(), "refined turn prompt"),
                None,
            )
            .ok()
            .flatten()
            .expect("prompt admitted");
        let req_id = item.acp_request_id.clone().expect("acp_request_id");
        {
            let mut queues = state.prompt_queues.lock().unwrap();
            queues.queues.get_mut(&id).unwrap()[0].delivery_state = QueuedDeliveryState::Sending;
        }
        *driver.active_interrupt_target_override.lock().unwrap() =
            Some(ActiveInterruptTarget::InFlightRequestId(req_id.clone()));
        *driver.interrupt_outcome_override.lock().unwrap() = Some(TurnDeliveryOutcome::Accepted {
            turn_id: Some("msg-refined".into()),
        });

        let mut ws = state.subscribe();
        let body = check(
            request(&state, "POST", &format!("{SESSIONS}/{id}/interrupt"), None),
            200,
        );
        assert_eq!(body["interrupted"], true);
        assert_eq!(body["turn_id"], "msg-refined");
        assert_ne!(body["turn_id"], req_id);

        let interrupted_frames: Vec<_> = std::iter::from_fn(|| ws.try_recv().ok())
            .filter(|f| f.channel == "sessions" && f.event == "session.interrupted")
            .collect();
        assert_eq!(interrupted_frames.len(), 1, "{interrupted_frames:?}");
        assert_eq!(interrupted_frames[0].data["turn_id"], "msg-refined");
    }

    #[tokio::test]
    async fn pre_ttft_interrupt_rejects_mismatched_or_non_sending_queue_head_without_calling_driver()
     {
        use fl_core::vendor_adapter::ActiveInterruptTarget;

        let (home, state, factory) = interactive_fixture(false, false);
        let _ingress = WireIngress::start(&state).unwrap();
        check(
            request(&state, "PUT", SETTINGS, Some(json!({"acp_opt_in": true}))),
            200,
        );
        assert!(matches!(
            spin_up(&state, &home, factory.vendor_id()).status,
            200 | 201
        ));
        let id = format!("{}:acp-test", factory.vendor_id());
        let driver = factory.latest_driver();
        let binding = driver.binding();
        let interrupt_path = format!("{SESSIONS}/{id}/interrupt");

        let mut ws = state.subscribe();
        let assert_refused_no_driver_call = |label: &str,
                                             ws: &mut tokio::sync::broadcast::Receiver<
            crate::HubWsFrame,
        >| {
            let body = check(request(&state, "POST", &interrupt_path, None), 409);
            assert_eq!(body["code"], "no_active_turn", "{label}: {body:?}");
            assert_eq!(
                driver
                    .interrupt_calls
                    .load(std::sync::atomic::Ordering::SeqCst),
                0,
                "{label}: driver.interrupt_target must not be called"
            );
            let interrupted_frames: Vec<_> = std::iter::from_fn(|| ws.try_recv().ok())
                .filter(|f| f.event == "session.interrupted")
                .collect();
            assert!(
                interrupted_frames.is_empty(),
                "{label}: must broadcast ZERO session.interrupted events: {interrupted_frames:?}"
            );
        };

        // 0. Invalid target identity is rejected before touching the driver.
        *driver.active_interrupt_target_override.lock().unwrap() =
            Some(ActiveInterruptTarget::InFlightRequestId("   ".into()));
        assert_refused_no_driver_call("invalid_target", &mut ws);

        // 1a. Empty queue -> 409 no_active_turn.
        *driver.active_interrupt_target_override.lock().unwrap() = Some(
            ActiveInterruptTarget::InFlightRequestId("req-missing".into()),
        );
        assert_refused_no_driver_call("empty_queue", &mut ws);

        // Enqueue head item.
        let (head_item, _) = state
            .enqueue_acp_prompt(
                &id,
                &binding,
                test_acp_prompt_input(factory.vendor_id(), "head prompt"),
                None,
            )
            .ok()
            .flatten()
            .expect("head prompt admitted");
        let head_req_id = head_item.acp_request_id.clone().expect("head req_id");
        assert_ne!(head_item.id, head_req_id);

        // 1b. Pending head with matching acp_request_id -> 409 no_active_turn.
        *driver.active_interrupt_target_override.lock().unwrap() = Some(
            ActiveInterruptTarget::InFlightRequestId(head_req_id.clone()),
        );
        assert_refused_no_driver_call("pending_head", &mut ws);

        // 1c. Unconfirmed head with matching acp_request_id -> 409 no_active_turn.
        {
            let mut queues = state.prompt_queues.lock().unwrap();
            queues.queues.get_mut(&id).unwrap()[0].delivery_state =
                QueuedDeliveryState::Unconfirmed;
        }
        assert_refused_no_driver_call("unconfirmed_head", &mut ws);

        // 2. Row item.id equals expected_request_id while item.acp_request_id differs -> 409.
        {
            let mut queues = state.prompt_queues.lock().unwrap();
            queues.queues.get_mut(&id).unwrap()[0].delivery_state = QueuedDeliveryState::Sending;
        }
        *driver.active_interrupt_target_override.lock().unwrap() = Some(
            ActiveInterruptTarget::InFlightRequestId(head_item.id.clone()),
        );
        assert_refused_no_driver_call("row_id_instead_of_acp_request_id", &mut ws);

        // Also prove VendorTurnId with mismatched request_id fails closed via acp_sending_head_matches.
        *driver.active_interrupt_target_override.lock().unwrap() =
            Some(ActiveInterruptTarget::VendorTurnId {
                turn_id: "msg-1".into(),
                request_id: Some("req-mismatch".into()),
            });
        assert_refused_no_driver_call("vendor_turn_id_request_mismatch", &mut ws);

        // 3. Binding generation mismatch on the Sending head -> 409 no_active_turn.
        let mut wrong_gen_binding = binding.clone();
        wrong_gen_binding.generation = binding.generation + 1;
        {
            let mut queues = state.prompt_queues.lock().unwrap();
            queues.queues.get_mut(&id).unwrap()[0].acp_binding =
                crate::acp_queue::AcpQueueBinding::capture_for_test(&wrong_gen_binding);
        }
        *driver.active_interrupt_target_override.lock().unwrap() = Some(
            ActiveInterruptTarget::InFlightRequestId(head_req_id.clone()),
        );
        assert_refused_no_driver_call("generation_mismatch", &mut ws);

        // Restore exact binding on head item, enqueue a second item in the same conversation,
        // and verify targeting the SECOND item fails closed while head is a different item.
        {
            let mut queues = state.prompt_queues.lock().unwrap();
            queues.queues.get_mut(&id).unwrap()[0].acp_binding =
                crate::acp_queue::AcpQueueBinding::capture_for_test(&binding);
        }
        let (second_item, _) = state
            .enqueue_acp_prompt(
                &id,
                &binding,
                test_acp_prompt_input(factory.vendor_id(), "second prompt"),
                None,
            )
            .ok()
            .flatten()
            .expect("second prompt admitted");
        let second_req_id = second_item.acp_request_id.clone().expect("second req_id");
        {
            let mut queues = state.prompt_queues.lock().unwrap();
            queues.queues.get_mut(&id).unwrap()[1].delivery_state = QueuedDeliveryState::Sending;
        }
        *driver.active_interrupt_target_override.lock().unwrap() =
            Some(ActiveInterruptTarget::InFlightRequestId(second_req_id));
        assert_refused_no_driver_call("second_item_not_conversation_head", &mut ws);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn jarvis_782_overlapping_stop_cannot_cancel_successor() {
        use fl_core::vendor_adapter::ActiveInterruptTarget;
        let (home, state, factory) = interactive_fixture(false, false);
        let _ingress = WireIngress::start(&state).unwrap();
        check(
            request(&state, "PUT", SETTINGS, Some(json!({"acp_opt_in": true}))),
            200,
        );
        assert!(matches!(
            spin_up(&state, &home, factory.vendor_id()).status,
            200 | 201
        ));
        let id = format!("{}:acp-test", factory.vendor_id());
        let driver = factory.latest_driver();
        let binding = driver.binding();
        let path = format!("{SESSIONS}/{id}/interrupt");
        let admit = |text: &str| {
            state
                .enqueue_acp_prompt(
                    &id,
                    &binding,
                    test_acp_prompt_input(factory.vendor_id(), text),
                    None,
                )
                .ok()
                .flatten()
                .unwrap()
                .0
                .acp_request_id
                .unwrap()
        };
        let a = admit("first");
        let b = admit("second");
        assert_ne!(a, b);
        {
            let mut queues = state.prompt_queues.lock().unwrap();
            queues.queues.get_mut(&id).unwrap()[0].delivery_state = QueuedDeliveryState::Sending;
        }
        *driver.active_interrupt_target_override.lock().unwrap() =
            Some(ActiveInterruptTarget::InFlightRequestId(a.clone()));
        let mut ws = state.subscribe();
        // Same pause as hub_interrupt_enforces_single_flight_exclusion_while_in_progress.
        let (entered_tx, entered_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        driver.on_binding.arm(1, move || {
            entered_tx.send(()).unwrap();
            release_rx
                .recv_timeout(std::time::Duration::from_secs(10))
                .unwrap();
        });
        let state2 = state.clone();
        let path2 = path.clone();
        let slow = std::thread::spawn(move || request(&state2, "POST", &path2, None));
        entered_rx
            .recv_timeout(std::time::Duration::from_secs(5))
            .unwrap();
        let first = check(request(&state, "POST", &path, None), 200);
        assert_eq!(first["interrupted"], true);
        assert_eq!(first.get("turn_id"), Some(&Value::Null));
        assert_eq!(
            *driver.last_interrupt_target.lock().unwrap(),
            Some(ActiveInterruptTarget::InFlightRequestId(a))
        );
        // Model settle(A), then prepare(B) and successful write/flush(B), same binding.
        {
            let mut queues = state.prompt_queues.lock().unwrap();
            let items = queues.queues.get_mut(&id).unwrap();
            items.remove(0);
            items[0].delivery_state = QueuedDeliveryState::Sending;
        }
        *driver.active_interrupt_target_override.lock().unwrap() =
            Some(ActiveInterruptTarget::InFlightRequestId(b.clone()));
        release_tx.send(()).unwrap();
        let response = slow.join().unwrap();
        assert_eq!(
            driver
                .interrupt_calls
                .load(std::sync::atomic::Ordering::SeqCst),
            1,
            "duplicate Stop received HTTP {} and hit {:?}, successor request={b}",
            response.status,
            driver.last_interrupt_target.lock().unwrap()
        );
        let rejected = check(response, 409);
        assert_eq!(rejected["code"], "interrupt_rejected");

        let interrupted_frames: Vec<_> = std::iter::from_fn(|| ws.try_recv().ok())
            .filter(|f| f.channel == "sessions" && f.event == "session.interrupted")
            .collect();
        assert_eq!(
            interrupted_frames.len(),
            1,
            "superseded overlapping Stop must emit ZERO second session.interrupted event: {interrupted_frames:?}"
        );
        assert_eq!(
            interrupted_frames[0].data.get("turn_id"),
            Some(&Value::Null)
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn hub_interrupt_enforces_single_flight_exclusion_while_in_progress() {
        use fl_core::vendor_adapter::ActiveInterruptTarget;

        let (home, state, factory) = interactive_fixture(false, false);
        let _ingress = WireIngress::start(&state).unwrap();
        check(
            request(&state, "PUT", SETTINGS, Some(json!({"acp_opt_in": true}))),
            200,
        );
        assert!(matches!(
            spin_up(&state, &home, factory.vendor_id()).status,
            200 | 201
        ));
        let id = format!("{}:acp-test", factory.vendor_id());
        let driver = factory.latest_driver();
        let binding = driver.binding();

        let (item, _) = state
            .enqueue_acp_prompt(
                &id,
                &binding,
                test_acp_prompt_input(factory.vendor_id(), "single-flight prompt"),
                None,
            )
            .ok()
            .flatten()
            .expect("prompt admitted");
        let req_id = item.acp_request_id.clone().expect("acp_request_id");
        {
            let mut queues = state.prompt_queues.lock().unwrap();
            queues.queues.get_mut(&id).unwrap()[0].delivery_state = QueuedDeliveryState::Sending;
        }
        *driver.active_interrupt_target_override.lock().unwrap() =
            Some(ActiveInterruptTarget::InFlightRequestId(req_id));
        driver
            .hide_interrupt_target_while_in_progress
            .store(true, std::sync::atomic::Ordering::SeqCst);

        let interrupt_path = format!("{SESSIONS}/{id}/interrupt");
        let mut ws = state.subscribe();

        // Park a racing POST /interrupt right after the pre-check and before
        // `driver.active_interrupt_target()` so it observes `None` once the first
        // interrupt is paused at `interrupt_gate`.
        let (race_entered_tx, race_entered_rx) = std::sync::mpsc::channel();
        let (race_release_tx, race_release_rx) = std::sync::mpsc::channel();
        driver.on_binding.arm(1, move || {
            let _ = race_entered_tx.send(());
            let _ = race_release_rx.recv_timeout(std::time::Duration::from_secs(10));
        });
        let racing_state = state.clone();
        let racing_path = interrupt_path.clone();
        let racing_thread =
            std::thread::spawn(move || request(&racing_state, "POST", &racing_path, None));
        race_entered_rx
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("racing POST /interrupt should pause right before active_interrupt_target");

        let (entered_tx, entered_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        *driver.interrupt_gate.lock().unwrap() = Some((entered_tx, release_rx));

        let first_state = state.clone();
        let first_path = interrupt_path.clone();
        let first_thread =
            std::thread::spawn(move || request(&first_state, "POST", &first_path, None));
        entered_rx
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("first POST /interrupt should pause inside driver.interrupt_target");

        let dyn_driver: Arc<dyn InteractiveSessionDriver> = driver.clone();
        assert!(
            state.acp_interrupt_in_progress(&id, &dyn_driver),
            "acp_interrupt_in_progress must report true while interrupt_gate is active"
        );
        assert!(
            matches!(
                state.begin_acp_interrupt(&id, &dyn_driver, 0),
                crate::acp_sessions::BeginAcpInterrupt::AlreadyInProgress
            ),
            "atomic begin_acp_interrupt gate must also return AlreadyInProgress while active"
        );
        assert!(
            driver.active_interrupt_target().is_none(),
            "driver must return None from active_interrupt_target() while interrupt_gate is active"
        );

        // Fresh concurrent Stop arriving while interrupt is in progress MUST fail immediately
        // with 409 interrupt_rejected (not 409 no_active_turn) and never reach driver.
        let duplicate = check(request(&state, "POST", &interrupt_path, None), 409);
        assert_eq!(duplicate["code"], "interrupt_rejected");
        assert_eq!(duplicate["error"], "ACP interrupt is already in progress");
        assert_eq!(
            driver
                .interrupt_calls
                .load(std::sync::atomic::Ordering::SeqCst),
            1,
            "duplicate concurrent POST /interrupt must not invoke driver.interrupt_target twice"
        );

        // Racing Stop that already passed the pre-check before the first interrupt began now
        // observes `active_interrupt_target() == None` and MUST also return 409 interrupt_rejected.
        race_release_tx.send(()).unwrap();
        let racing_duplicate = check(racing_thread.join().unwrap(), 409);
        assert_eq!(racing_duplicate["code"], "interrupt_rejected");
        assert_eq!(
            racing_duplicate["error"],
            "ACP interrupt is already in progress"
        );
        assert_eq!(
            driver
                .interrupt_calls
                .load(std::sync::atomic::Ordering::SeqCst),
            1,
            "racing concurrent POST /interrupt must not invoke driver.interrupt_target twice"
        );

        release_tx.send(()).unwrap();
        let first_body = check(first_thread.join().unwrap(), 200);
        assert_eq!(first_body["interrupted"], true);
        assert_eq!(first_body.get("turn_id"), Some(&Value::Null));
        assert_eq!(
            driver
                .interrupt_calls
                .load(std::sync::atomic::Ordering::SeqCst),
            1
        );
        assert!(!state.acp_interrupt_in_progress(&id, &dyn_driver));
        assert!(driver.active_interrupt_target().is_some());

        let interrupted_frames: Vec<_> = std::iter::from_fn(|| ws.try_recv().ok())
            .filter(|f| f.channel == "sessions" && f.event == "session.interrupted")
            .collect();
        assert_eq!(interrupted_frames.len(), 1, "{interrupted_frames:?}");
        assert_eq!(
            interrupted_frames[0].data.get("turn_id"),
            Some(&Value::Null)
        );
    }

    #[tokio::test]
    async fn rejected_zero_byte_pre_ttft_interrupt_preserves_pending_permission_and_emits_no_events()
     {
        use crate::ws::{
            ACP_EVENT_PERMISSION_REQUESTED as REQ, ACP_EVENT_PERMISSION_RESOLVED as RES,
        };
        use fl_core::vendor_adapter::{ActiveInterruptTarget, TurnDeliveryOutcome};

        let (home, state, factory) = interactive_fixture(true, false);
        let _ingress = WireIngress::start(&state).unwrap();
        check(
            request(&state, "PUT", SETTINGS, Some(json!({"acp_opt_in": true}))),
            200,
        );
        assert!(matches!(
            spin_up(&state, &home, factory.vendor_id()).status,
            200 | 201
        ));
        let id = format!("{}:acp-test", factory.vendor_id());
        let driver = factory.latest_driver();
        let binding = driver.binding();

        let perms_path = format!("{SESSIONS}/{id}/permissions");
        let mut ws = state.subscribe();
        let initial_perms = check(request(&state, "GET", &perms_path, None), 200);
        assert_eq!(initial_perms["permissions"].as_array().unwrap().len(), 1);
        assert_eq!(ws.try_recv().unwrap().event, REQ);

        let (item, _) = state
            .enqueue_acp_prompt(
                &id,
                &binding,
                test_acp_prompt_input(factory.vendor_id(), "tool-first prompt"),
                None,
            )
            .ok()
            .flatten()
            .expect("prompt admitted");
        let req_id = item.acp_request_id.clone().expect("acp_request_id");
        {
            let mut queues = state.prompt_queues.lock().unwrap();
            queues.queues.get_mut(&id).unwrap()[0].delivery_state = QueuedDeliveryState::Sending;
        }
        *driver.active_interrupt_target_override.lock().unwrap() =
            Some(ActiveInterruptTarget::InFlightRequestId(req_id));
        driver
            .interrupt_clears_permissions
            .store(false, std::sync::atomic::Ordering::SeqCst);
        *driver.interrupt_outcome_override.lock().unwrap() = Some(TurnDeliveryOutcome::Rejected {
            reason: "zero-byte cancel write failed".into(),
        });

        let body = check(
            request(&state, "POST", &format!("{SESSIONS}/{id}/interrupt"), None),
            409,
        );
        assert_eq!(body["code"], "interrupt_rejected");
        assert_eq!(body["error"], "zero-byte cancel write failed");

        let frames: Vec<_> = std::iter::from_fn(|| ws.try_recv().ok()).collect();
        assert!(
            !frames.iter().any(|f| f.event == "session.interrupted"),
            "rejected zero-byte interrupt must not emit session.interrupted: {frames:?}"
        );
        assert!(
            !frames.iter().any(|f| f.event == RES),
            "rejected zero-byte interrupt must not emit acp.permission_resolved: {frames:?}"
        );

        let after_perms = check(request(&state, "GET", &perms_path, None), 200);
        let perms = after_perms["permissions"].as_array().unwrap();
        assert_eq!(
            perms.len(),
            1,
            "permission must remain live: {after_perms:?}"
        );
        assert_eq!(perms[0]["request"]["request_id"], "perm-init-1");
    }

    #[tokio::test]
    async fn in_flight_request_id_and_rejected_interrupt_preserve_durable_uncertain_permission_fences()
     {
        use fl_core::vendor_adapter::{ActiveInterruptTarget, TurnDeliveryOutcome};

        let (home, state, factory) = interactive_fixture(false, false);
        let _ingress = WireIngress::start(&state).unwrap();
        check(
            request(&state, "PUT", SETTINGS, Some(json!({"acp_opt_in": true}))),
            200,
        );
        assert!(matches!(
            spin_up(&state, &home, factory.vendor_id()).status,
            200 | 201
        ));
        let id = format!("{}:acp-test", factory.vendor_id());
        let driver = factory.latest_driver();
        let binding = driver.binding();

        let fence_key = lifecycle::AcpPermissionFenceKey {
            hosted_session_id: id.clone(),
            vendor_session_id: binding.vendor_session_id.clone().unwrap(),
            agent_id: binding.agent_id.clone(),
            generation: binding.generation,
            turn_id: "turn-prior".into(),
            permission_id: "perm-preserved".into(),
            attempt_id: "att-preserved".into(),
        };
        let latched = {
            let store = state.open_store().unwrap();
            let auth = RegistryAuthorityGuard::acquire(&store, false).unwrap();
            drop(store);
            let dyn_driver: Arc<dyn InteractiveSessionDriver> = driver.clone();
            state
                .latch_acp_uncertain_permission_fence(
                    &auth,
                    &id,
                    &dyn_driver,
                    fence_key,
                    "allow_once",
                    "must-survive-interrupt",
                    "owner",
                )
                .unwrap()
        };

        let (item, _) = state
            .enqueue_acp_prompt(
                &id,
                &binding,
                test_acp_prompt_input(factory.vendor_id(), "prompt with pre-existing fence"),
                None,
            )
            .ok()
            .flatten()
            .expect("prompt admitted");
        let req_id = item.acp_request_id.clone().expect("acp_request_id");
        {
            let mut queues = state.prompt_queues.lock().unwrap();
            queues.queues.get_mut(&id).unwrap()[0].delivery_state = QueuedDeliveryState::Sending;
        }
        *driver.active_interrupt_target_override.lock().unwrap() =
            Some(ActiveInterruptTarget::InFlightRequestId(req_id));

        // 1. Accepted InFlightRequestId interrupt preserves durable + mirrored fence untouched.
        let accepted = check(
            request(&state, "POST", &format!("{SESSIONS}/{id}/interrupt"), None),
            200,
        );
        assert_eq!(accepted["interrupted"], true);
        assert_eq!(accepted.get("turn_id"), Some(&Value::Null));
        {
            let store = state.open_store().unwrap();
            let saved = lifecycle::get_hosted_session_by_id(&*store, &id)
                .unwrap()
                .unwrap();
            assert_eq!(saved.acp_uncertain_permission_fences, vec![latched.clone()]);
        }
        assert_eq!(
            state.acp_uncertain_permission_fences_for_binding(&id, &binding),
            Some(vec![latched.clone()])
        );

        // 2. Rejected interrupt also preserves durable + mirrored fence untouched.
        *driver.interrupt_outcome_override.lock().unwrap() = Some(TurnDeliveryOutcome::Rejected {
            reason: "cancel rejected while fenced".into(),
        });
        let rejected = check(
            request(&state, "POST", &format!("{SESSIONS}/{id}/interrupt"), None),
            409,
        );
        assert_eq!(rejected["code"], "interrupt_rejected");
        {
            let store = state.open_store().unwrap();
            let saved = lifecycle::get_hosted_session_by_id(&*store, &id)
                .unwrap()
                .unwrap();
            assert_eq!(saved.acp_uncertain_permission_fences, vec![latched.clone()]);
        }
        assert_eq!(
            state.acp_uncertain_permission_fences_for_binding(&id, &binding),
            Some(vec![latched])
        );
    }

    fn antigravity_interactive_fixture()
    -> (tempfile::TempDir, HubState, Arc<InteractiveControlFactory>) {
        let home = tempfile::tempdir().unwrap();
        std::fs::set_permissions(home.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let state = HubState::new(crate::HubServerConfig {
            repo_root: home.path().into(),
            store_path: home.path().join("store.redb"),
            home_override: Some(home.path().into()),
            owner_token: Some("owner-token".into()),
            peer_token: Some("peer-token".into()),
            ..Default::default()
        });
        let factory = InteractiveControlFactory::with_vendor(ANTIGRAVITY_VENDOR, false, false);
        state
            .acp_sessions
            .registry
            .register(InteractiveSessionProtocol::AcpV1Stdio, factory.clone());
        (home, state, factory)
    }

    fn make_transcript_entry(
        role: fl_core::vendor_adapter::InteractiveTranscriptRole,
        content: &str,
        created_at: Option<&str>,
    ) -> fl_core::vendor_adapter::InteractiveTranscriptEntry {
        fl_core::vendor_adapter::InteractiveTranscriptEntry {
            role,
            content: content.to_string(),
            streaming: false,
            entry_key: None,
            turn_id: None,
            message_id: None,
            client_request_id: None,
            created_at: created_at.map(str::to_string),
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn jarvis_783_snapshot_restart_same_binding() {
        use fl_core::vendor_adapter::{
            InteractiveTranscriptRole as Role, InteractiveTranscriptSnapshot,
        };
        let (home, state, factory) = antigravity_interactive_fixture();
        *factory.allow_resume.lock().unwrap() = true;
        let _ingress = WireIngress::start(&state).unwrap();
        check(
            request(&state, "PUT", SETTINGS, Some(json!({"acp_opt_in":true}))),
            200,
        );
        assert!(matches!(
            spin_up(&state, &home, ANTIGRAVITY_VENDOR).status,
            200 | 201
        ));
        let id = format!("{ANTIGRAVITY_VENDOR}:acp-test");
        let d1 = factory.latest_driver();
        *d1.transcript_snapshot_override.lock().unwrap() = Some(
            InteractiveTranscriptSnapshot::available(
                vec![make_transcript_entry(
                    Role::Assistant,
                    "pre-restart-only",
                    None,
                )],
                false,
                1,
            )
            .with_binding(d1.binding()),
        );
        let (tx, rx) = std::sync::mpsc::channel();
        let (go, wait) = std::sync::mpsc::channel();
        d1.on_transcript_snapshot.arm(move || {
            tx.send(()).unwrap();
            wait.recv_timeout(std::time::Duration::from_secs(5))
                .unwrap();
        });
        let path = format!("{SESSIONS}/{id}/transcript");
        let state2 = state.clone();
        let reader = std::thread::spawn(move || request(&state2, "GET", &path, None));
        rx.recv_timeout(std::time::Duration::from_secs(5)).unwrap();
        let restart = request(
            &state,
            "POST",
            &format!("/api/v1/hosted-sessions/{id}/restart"),
            None,
        );
        if restart.status == 409 {
            go.send(()).unwrap();
            reader.join().unwrap();
            return;
        }
        check(restart, 200);
        let d2 = factory.latest_driver();
        assert!(!Arc::ptr_eq(&d1, &d2));
        assert_eq!(d1.binding(), d2.binding());
        *d2.readiness.lock().unwrap() = fl_core::vendor_adapter::AdapterReadiness::Busy;
        state
            .enqueue_acp_prompt(
                &id,
                &d2.binding(),
                test_acp_prompt_input(ANTIGRAVITY_VENDOR, "post-restart-only"),
                None,
            )
            .ok()
            .flatten()
            .expect("prompt queued");
        go.send(()).unwrap();
        let response = reader.join().unwrap().json_value().unwrap();
        let body = response.to_string();
        assert!(
            !(body.contains("pre-restart-only") && body.contains("post-restart-only")),
            "mixed driver incarnations: {body}"
        );
    }

    #[tokio::test]
    async fn jarvis_783r_store_error_must_not_report_retired_empty_idle() {
        let (home, mut state, factory) = antigravity_interactive_fixture();
        let _ingress = WireIngress::start(&state).unwrap();
        check(
            request(&state, "PUT", SETTINGS, Some(json!({"acp_opt_in":true}))),
            200,
        );
        assert!(matches!(
            spin_up(&state, &home, ANTIGRAVITY_VENDOR).status,
            200 | 201
        ));
        let hosted = format!("{ANTIGRAVITY_VENDOR}:acp-test");
        let d = factory.latest_driver();
        *d.readiness.lock().unwrap() = fl_core::vendor_adapter::AdapterReadiness::Busy;
        let native = d.vendor_session_id();
        let snap = state.cached_discovery_snapshot().unwrap();
        let old = super::target_for_transcript(&snap.acp_records, &[], &native).unwrap();
        state
            .enqueue_acp_prompt(
                &hosted,
                &d.binding(),
                test_acp_prompt_input(ANTIGRAVITY_VENDOR, "still queued"),
                None,
            )
            .ok()
            .flatten()
            .expect("prompt queued");
        let baseline = check(super::queue_view(&state, old), 200);
        assert_eq!(baseline["queue"].as_array().unwrap().len(), 1);
        assert_eq!(baseline["is_busy"], true);
        let previous = state.config.store_path.clone();
        let dir = home.path().join("store-is-a-directory");
        std::fs::create_dir(&dir).unwrap();
        state.config.store_path = dir;
        assert!(state.open_store().is_err());
        assert!(state.queue_available());
        let q = super::queue_view(&state, old);
        let tx = super::transcript_view(&state, old, &native, None);
        state.config.store_path = previous;
        assert_eq!(
            check(super::queue_view(&state, old), 200)["queue"],
            baseline["queue"]
        );
        let body = tx.json_value().unwrap();
        assert!(
            q.status == 503
                && tx.status == 503
                && body["queue_unavailable"] == true
                && body.get("queue").is_none()
                && body.get("is_busy").is_none(),
            "q={} {:?}, tx={} {}",
            q.status,
            q.json_value(),
            tx.status,
            body
        );
    }

    #[tokio::test]
    async fn jarvis_783r_history_only_is_not_idle() {
        let (home, state, factory) = antigravity_interactive_fixture();
        let _ingress = WireIngress::start(&state).unwrap();
        check(
            request(&state, "PUT", SETTINGS, Some(json!({"acp_opt_in":true}))),
            200,
        );
        assert!(matches!(
            spin_up(&state, &home, ANTIGRAVITY_VENDOR).status,
            200 | 201
        ));
        let id = format!("{ANTIGRAVITY_VENDOR}:acp-test");
        let old_native = factory.latest_driver().vendor_session_id();
        let snap = state.cached_discovery_snapshot().unwrap();
        let old = super::target_for_transcript(&snap.acp_records, &[], &old_native).unwrap();
        check(
            request(
                &state,
                "POST",
                &format!("{SESSIONS}/{id}/decommission"),
                Some(json!({"mode":"teardown"})),
            ),
            200,
        );
        assert!(matches!(
            spin_up(&state, &home, ANTIGRAVITY_VENDOR).status,
            200 | 201
        ));
        let next = factory.latest_driver();
        assert_ne!(next.vendor_session_id(), old_native);
        *next.readiness.lock().unwrap() = fl_core::vendor_adapter::AdapterReadiness::Busy;
        state
            .enqueue_acp_prompt(
                &id,
                &next.binding(),
                test_acp_prompt_input(ANTIGRAVITY_VENDOR, "replacement-only"),
                None,
            )
            .ok()
            .flatten()
            .expect("prompt queued");
        let r = check(super::transcript_view(&state, old, &old_native, None), 503);
        assert!(
            !r.to_string().contains("replacement-only"),
            "retired ID returned successor data: {r}"
        );
        let queue = super::queue_view(&state, old);
        let q = queue.json_value().unwrap();
        for body in [q, r] {
            assert!(
                body.get("is_busy").is_none()
                    && body.get("in_flight_unconfirmed").is_none()
                    && body.get("uncertain_permission_fences").is_none(),
                "stale projection fabricated readiness {body}"
            );
        }
    }

    #[tokio::test]
    async fn jarvis_783_old_native_id_does_not_expose_successor_queue() {
        let (home, state, factory) = antigravity_interactive_fixture();
        let _ingress = WireIngress::start(&state).unwrap();
        check(
            request(&state, "PUT", SETTINGS, Some(json!({"acp_opt_in":true}))),
            200,
        );
        assert!(matches!(
            spin_up(&state, &home, ANTIGRAVITY_VENDOR).status,
            200 | 201
        ));
        let id = format!("{ANTIGRAVITY_VENDOR}:acp-test");
        let old_native = factory.latest_driver().vendor_session_id();
        let snap = state.cached_discovery_snapshot().unwrap();
        let old = super::target_for_transcript(&snap.acp_records, &[], &old_native).unwrap();
        check(
            request(
                &state,
                "POST",
                &format!("{SESSIONS}/{id}/decommission"),
                Some(json!({"mode":"teardown"})),
            ),
            200,
        );
        assert!(matches!(
            spin_up(&state, &home, ANTIGRAVITY_VENDOR).status,
            200 | 201
        ));
        let next = factory.latest_driver();
        assert_ne!(next.vendor_session_id(), old_native);
        *next.readiness.lock().unwrap() = fl_core::vendor_adapter::AdapterReadiness::Busy;
        state
            .enqueue_acp_prompt(
                &id,
                &next.binding(),
                test_acp_prompt_input(ANTIGRAVITY_VENDOR, "replacement-only"),
                None,
            )
            .ok()
            .flatten()
            .expect("prompt queued");
        let r = check(super::transcript_view(&state, old, &old_native, None), 503);
        assert!(
            !r.to_string().contains("replacement-only"),
            "retired ID returned successor data: {r}"
        );
    }

    #[tokio::test]
    async fn jarvis_783_checkpoint_fails_during_projection() {
        let (home, state, factory) = antigravity_interactive_fixture();
        let _ingress = WireIngress::start(&state).unwrap();
        check(
            request(&state, "PUT", SETTINGS, Some(json!({"acp_opt_in":true}))),
            200,
        );
        assert!(matches!(
            spin_up(&state, &home, ANTIGRAVITY_VENDOR).status,
            200 | 201
        ));
        let d = factory.latest_driver();
        let id = d.vendor_session_id();
        let snap = state.cached_discovery_snapshot().unwrap();
        let old = super::target_for_transcript(&snap.acp_records, &[], &id).unwrap();
        assert!(state.prompt_queues.lock().unwrap().checkpoint());
        let blocker = home.path().join("store.fls.operator-queue/write.tmp");
        let state2 = state.clone();
        d.on_observe.arm(move || {
            std::fs::create_dir(&blocker).unwrap();
            assert!(!state2.prompt_queues.lock().unwrap().checkpoint());
        });
        let r = check(super::transcript_view(&state, old, &id, None), 503);
        assert!(!state.queue_available());
        assert!(
            r.get("queue").is_none() && r["queue_unavailable"] == true,
            "stale response {r}"
        );
    }

    #[tokio::test]
    async fn jarvis_783_native_alias_collapse() {
        use fl_core::agent::{AgentRole, RegisterAgentArgs};
        use fl_core::store::AgentRegistry;
        use fl_core::vendor_adapter::{
            InteractiveTranscriptRole as Role, InteractiveTranscriptSnapshot,
        };
        let (home, state, factory) = antigravity_interactive_fixture();
        let _ingress = WireIngress::start(&state).unwrap();
        check(
            request(&state, "PUT", SETTINGS, Some(json!({"acp_opt_in":true}))),
            200,
        );
        assert!(matches!(
            spin_up(&state, &home, ANTIGRAVITY_VENDOR).status,
            200 | 201
        ));
        let d = factory.latest_driver();
        *d.transcript_snapshot_override.lock().unwrap() = Some(
            InteractiveTranscriptSnapshot::available(
                vec![make_transcript_entry(Role::Assistant, "acp-only", None)],
                false,
                1,
            )
            .with_binding(d.binding()),
        );
        state
            .open_store()
            .unwrap()
            .register_agent(RegisterAgentArgs {
                display_name: "aaa".into(),
                email: None,
                project: "test-project".into(),
                role: AgentRole::Assistant,
                extra_areas: vec![],
                create_area: false,
                replace: true,
                at: crate::stamp::now(),
                by: "owner".into(),
            })
            .unwrap();
        let mut routes = RouteTable::default();
        let at = crate::stamp::now();
        for name in ["acp-test", "aaa"] {
            routes.upsert_explicit(
                name,
                if name == "aaa" {
                    VendorRoute::Agy {
                        conversation_id: "01999999-9999-7999-8999-999999999999".into(),
                        ls_pid: None,
                        ls_address: None,
                        csrf_token: None,
                        agentapi_exe: None,
                    }
                } else {
                    VendorRoute::Codex {
                        thread_id: "01999999-9999-7999-8999-999999999999".into(),
                        cwd: Some(home.path().to_path_buf()),
                    }
                },
                at.clone(),
            );
        }
        assert_eq!(routes.entries.len(), 2);
        routes.save(Some(&state.route_files().primary())).unwrap();
        state.discovery_snapshots.invalidate();
        let snap = state.cached_discovery_snapshot().unwrap();
        let (rows, table) =
            crate::discovery::lookup_sessions_with_routes(&snap, state.route_files());
        assert!(table.get("acp-test").is_some() && table.get("aaa").is_some());
        assert!(rows.iter().any(|s| s.persona.as_deref() == Some("aaa")));
        assert!(
            !rows
                .iter()
                .any(|s| s.persona.as_deref() == Some("acp-test"))
        );
        let r = request(
            &state,
            "GET",
            &format!("{SESSIONS}/acp-test/transcript"),
            None,
        )
        .json_value()
        .unwrap();
        assert!(
            !r.to_string().contains("acp-only"),
            "ambiguous bare name selected ACP {r}"
        );
    }

    #[tokio::test]
    async fn acp_transcript_available_empty_partial_truncated_limit_and_nullable_context_usage() {
        use fl_core::vendor_adapter::{
            InteractiveTranscriptRole as Role, InteractiveTranscriptSnapshot,
            InteractiveUsageSnapshot,
        };

        let (home, state, factory) = antigravity_interactive_fixture();
        let _ingress = WireIngress::start(&state).unwrap();
        check(
            request(&state, "PUT", SETTINGS, Some(json!({"acp_opt_in": true}))),
            200,
        );
        assert!(matches!(
            spin_up(&state, &home, ANTIGRAVITY_VENDOR).status,
            200 | 201
        ));
        let hosted_id = format!("{ANTIGRAVITY_VENDOR}:acp-test");
        let driver = factory.latest_driver();
        let binding = driver.binding();
        let native_id = driver.vendor_session_id();
        let path = format!("{SESSIONS}/{hosted_id}/transcript");

        // 1. Verified empty `Available` snapshot -> 200 with empty turns and queue parity.
        *driver.transcript_snapshot_override.lock().unwrap() = Some(
            InteractiveTranscriptSnapshot::available(Vec::new(), false, 0)
                .with_binding(binding.clone()),
        );
        let empty = check(request(&state, "GET", &path, None), 200);
        assert_eq!(empty["session_id"], hosted_id);
        assert_eq!(empty["resolved_session_id"], hosted_id);
        assert_eq!(empty["acp_session_id"], native_id);
        assert_eq!(empty["turns"], json!([]));
        assert_eq!(empty["total_turns"], 0);
        assert!(empty["context_usage"].is_null());
        assert!(empty["quota_usage"].is_null());
        assert_eq!(empty["transcript_availability"], "available");
        assert_eq!(empty["transcript_truncated"], false);
        assert_eq!(empty["transcript_revision"], 0);
        assert_eq!(empty["queue"], json!([]));
        assert_eq!(empty["queue_epoch"], json!(state.queue_epoch));
        assert_eq!(empty["is_busy"], false);
        assert_eq!(empty["in_flight_unconfirmed"], false);
        assert_eq!(empty["uncertain_permission_fences"], json!([]));
        assert_eq!(empty["uncertain_permission_fences_count"], 0);

        // 2. Populated `Available` entries + `?limit=` tail slicing preserving original indices.
        let entries = vec![
            make_transcript_entry(Role::User, "prompt 0", Some("2027-01-01T00:00:00Z")),
            make_transcript_entry(Role::Assistant, "reply 1", Some("2027-01-01T00:00:01Z")),
            make_transcript_entry(Role::User, "prompt 2", None),
            make_transcript_entry(Role::Assistant, "reply 3", None),
        ];
        *driver.transcript_snapshot_override.lock().unwrap() = Some(
            InteractiveTranscriptSnapshot::available(entries, false, 7)
                .with_binding(binding.clone()),
        );
        let full = check(request(&state, "GET", &path, None), 200);
        assert_eq!(full["total_turns"], 4);
        assert_eq!(full["transcript_availability"], "available");
        assert_eq!(full["transcript_truncated"], false);
        assert_eq!(full["transcript_revision"], 7);
        let turns = full["turns"].as_array().unwrap();
        assert_eq!(turns.len(), 4);
        assert_eq!(turns[0]["index"], 0);
        assert_eq!(turns[0]["role"], "user");
        assert_eq!(turns[0]["content"], "prompt 0");
        assert_eq!(turns[0]["created_at"], "2027-01-01T00:00:00Z");
        assert_eq!(turns[0]["tool_calls"], json!([]));
        assert!(turns[0].get("thinking").is_none());
        assert_eq!(turns[1]["index"], 1);
        assert_eq!(turns[1]["role"], "assistant");
        assert_eq!(turns[1]["content"], "reply 1");
        assert!(turns[1].get("thinking").is_none());
        assert!(turns[2].get("created_at").is_none());

        let sliced = check(
            request(&state, "GET", &format!("{path}?limit=2"), None),
            200,
        );
        assert_eq!(sliced["total_turns"], 4);
        let sliced_turns = sliced["turns"].as_array().unwrap();
        assert_eq!(sliced_turns.len(), 2);
        assert_eq!(sliced_turns[0]["index"], 2);
        assert_eq!(sliced_turns[0]["content"], "prompt 2");
        assert_eq!(sliced_turns[1]["index"], 3);
        assert_eq!(sliced_turns[1]["content"], "reply 3");

        for limit in ["all", "0"] {
            let all_resp = check(
                request(&state, "GET", &format!("{path}?limit={limit}"), None),
                200,
            );
            assert_eq!(all_resp["total_turns"], 4);
            assert_eq!(all_resp["turns"].as_array().unwrap().len(), 4);
        }

        // Default limit caps at last 250 turns while preserving `total_turns` and original indices.
        let many: Vec<_> = (0..260)
            .map(|i| {
                make_transcript_entry(
                    if i % 2 == 0 {
                        Role::User
                    } else {
                        Role::Assistant
                    },
                    &format!("msg-{i}"),
                    None,
                )
            })
            .collect();
        *driver.transcript_snapshot_override.lock().unwrap() = Some(
            InteractiveTranscriptSnapshot::available(many, false, 9).with_binding(binding.clone()),
        );
        let default_capped = check(request(&state, "GET", &path, None), 200);
        assert_eq!(default_capped["total_turns"], 260);
        let capped_turns = default_capped["turns"].as_array().unwrap();
        assert_eq!(capped_turns.len(), 250);
        assert_eq!(capped_turns[0]["index"], 10);
        assert_eq!(capped_turns[0]["content"], "msg-10");
        assert_eq!(capped_turns[249]["index"], 259);
        assert_eq!(capped_turns[249]["content"], "msg-259");

        // 3. `Partial` + `truncated: true`.
        *driver.transcript_snapshot_override.lock().unwrap() = Some(
            InteractiveTranscriptSnapshot::partial(
                vec![make_transcript_entry(Role::Assistant, "suffix reply", None)],
                true,
                11,
            )
            .with_binding(binding.clone()),
        );
        let partial = check(request(&state, "GET", &path, None), 200);
        assert_eq!(partial["transcript_availability"], "partial");
        assert_eq!(partial["transcript_truncated"], true);
        assert_eq!(partial["transcript_revision"], 11);
        assert_eq!(partial["total_turns"], 1);
        assert_eq!(partial["turns"][0]["content"], "suffix reply");

        // 4. `context_usage` strictly preserves nullable occupancy (`None` vs `Some(0)`),
        //    requires `max > 0`, and never alters `acp_production_admitted` or `Usage` capability.
        *driver.usage.lock().unwrap() = Some(InteractiveUsageSnapshot {
            used_tokens: None,
            context_window_tokens: Some(200_000),
            ..Default::default()
        });
        assert!(check(request(&state, "GET", &path, None), 200)["context_usage"].is_null());

        *driver.usage.lock().unwrap() = Some(InteractiveUsageSnapshot {
            used_tokens: Some(100),
            context_window_tokens: None,
            ..Default::default()
        });
        assert!(check(request(&state, "GET", &path, None), 200)["context_usage"].is_null());

        *driver.usage.lock().unwrap() = Some(InteractiveUsageSnapshot {
            used_tokens: Some(100),
            context_window_tokens: Some(0),
            ..Default::default()
        });
        assert!(check(request(&state, "GET", &path, None), 200)["context_usage"].is_null());

        *driver.usage.lock().unwrap() = Some(InteractiveUsageSnapshot {
            used_tokens: Some(0),
            context_window_tokens: Some(200_000),
            ..Default::default()
        });
        let zero_usage = check(request(&state, "GET", &path, None), 200);
        assert_eq!(
            zero_usage["context_usage"],
            json!({
                "used_tokens": 0,
                "max_tokens": 200_000,
                "source": "reported",
            })
        );

        *driver.usage.lock().unwrap() = Some(InteractiveUsageSnapshot {
            used_tokens: Some(12_500),
            context_window_tokens: Some(200_000),
            ..Default::default()
        });
        let reported_usage = check(request(&state, "GET", &path, None), 200);
        assert_eq!(
            reported_usage["context_usage"],
            json!({
                "used_tokens": 12_500,
                "max_tokens": 200_000,
                "source": "reported",
            })
        );

        let sessions = check(request(&state, "GET", SESSIONS, None), 200);
        let row = sessions["sessions"]
            .as_array()
            .unwrap()
            .iter()
            .find(|s| s["id"] == hosted_id)
            .unwrap();
        assert_eq!(row["acp_production_admitted"], false);
        assert_eq!(row["operation_support"]["usage"], "unproven");
    }

    #[tokio::test]
    async fn acp_transcript_unavailable_stopped_binding_mismatch_queue_parity_and_stale_hub() {
        use fl_core::vendor_adapter::{
            InteractiveTranscriptRole as Role, InteractiveTranscriptSnapshot,
        };

        let (home, state, factory) = antigravity_interactive_fixture();
        let _ingress = WireIngress::start(&state).unwrap();
        check(
            request(&state, "PUT", SETTINGS, Some(json!({"acp_opt_in": true}))),
            200,
        );
        assert!(matches!(
            spin_up(&state, &home, ANTIGRAVITY_VENDOR).status,
            200 | 201
        ));
        let hosted_id = format!("{ANTIGRAVITY_VENDOR}:acp-test");
        let driver = factory.latest_driver();
        let binding = driver.binding();
        let path = format!("{SESSIONS}/{hosted_id}/transcript");
        let queue_path = format!("{SESSIONS}/{hosted_id}/queue");

        // Latch an S5 fence + unconfirmed queue item so parity is verified on every 503 path.
        let fence_key = lifecycle::AcpPermissionFenceKey {
            hosted_session_id: hosted_id.clone(),
            vendor_session_id: binding.vendor_session_id.clone().unwrap(),
            agent_id: binding.agent_id.clone(),
            generation: binding.generation,
            turn_id: "turn-s5".into(),
            permission_id: "perm-s5".into(),
            attempt_id: "att-s5".into(),
        };
        {
            let store = state.open_store().unwrap();
            let auth = RegistryAuthorityGuard::acquire(&store, false).unwrap();
            drop(store);
            let dyn_driver: Arc<dyn InteractiveSessionDriver> = driver.clone();
            state
                .latch_acp_uncertain_permission_fence(
                    &auth,
                    &hosted_id,
                    &dyn_driver,
                    fence_key,
                    "allow_once",
                    "uncertain-write",
                    "owner",
                )
                .unwrap();
        }
        let _ = state
            .enqueue_acp_prompt(
                &hosted_id,
                &binding,
                test_acp_prompt_input(ANTIGRAVITY_VENDOR, "unconfirmed head"),
                None,
            )
            .ok()
            .flatten()
            .expect("admitted prompt");
        *driver.reconcile_outcome_override.lock().unwrap() = Some(
            fl_core::vendor_adapter::TurnDeliveryOutcome::OutcomeUnknown {
                stage: "session/load".into(),
                message: "inconclusive replay".into(),
            },
        );
        {
            let mut queues = state.prompt_queues.lock().unwrap();
            queues.queues.get_mut(&hosted_id).unwrap()[0].mark_unconfirmed();
        }

        let assert_queue_parity = |tx_body: &Value| {
            let q = check(request(&state, "GET", &queue_path, None), 200);
            for key in [
                "queue",
                "queue_epoch",
                "is_busy",
                "in_flight_unconfirmed",
                "uncertain_permission_fences",
                "uncertain_permission_fences_count",
            ] {
                assert_eq!(
                    tx_body[key], q[key],
                    "parity mismatch on `{key}`: {tx_body} vs {q}"
                );
            }
            assert_eq!(tx_body["is_busy"], true);
            assert_eq!(tx_body["in_flight_unconfirmed"], true);
            assert_eq!(tx_body["uncertain_permission_fences_count"], 1);
            assert_eq!(tx_body["queue"].as_array().unwrap().len(), 1);
        };

        // 1. Default `Unavailable("source_not_available")` snapshot -> 503 + exact parity.
        let unavail_default = check(request(&state, "GET", &path, None), 503);
        assert_eq!(unavail_default["code"], "transcript_unavailable");
        assert_eq!(unavail_default["reason"], "source_not_available");
        assert_queue_parity(&unavail_default);

        // 2. Explicit `Unavailable("protocol_integrity_fenced")` -> 503 preserving reason + parity.
        *driver.transcript_snapshot_override.lock().unwrap() = Some(
            InteractiveTranscriptSnapshot::unavailable("protocol_integrity_fenced")
                .with_binding(binding.clone()),
        );
        let fenced_unavail = check(request(&state, "GET", &path, None), 503);
        assert_eq!(fenced_unavail["code"], "transcript_unavailable");
        assert_eq!(fenced_unavail["reason"], "protocol_integrity_fenced");
        assert_queue_parity(&fenced_unavail);

        // 3. Snapshot binding mismatch (wrong vendor_session_id or generation) -> 503 unstable_or_unreadable.
        let mut wrong_sid_binding = binding.clone();
        wrong_sid_binding.vendor_session_id = Some("other-vendor-session".into());
        *driver.transcript_snapshot_override.lock().unwrap() = Some(
            InteractiveTranscriptSnapshot::available(
                vec![make_transcript_entry(Role::Assistant, "leaked?", None)],
                false,
                2,
            )
            .with_binding(wrong_sid_binding),
        );
        let wrong_sid = check(request(&state, "GET", &path, None), 503);
        assert_eq!(wrong_sid["code"], "transcript_unavailable");
        assert_eq!(wrong_sid["reason"], "unstable_or_unreadable");
        assert!(wrong_sid.get("turns").is_none());
        assert_queue_parity(&wrong_sid);

        let mut wrong_gen_binding = binding.clone();
        wrong_gen_binding.generation = binding.generation + 1;
        *driver.transcript_snapshot_override.lock().unwrap() = Some(
            InteractiveTranscriptSnapshot::available(
                vec![make_transcript_entry(Role::Assistant, "leaked?", None)],
                false,
                3,
            )
            .with_binding(wrong_gen_binding),
        );
        let wrong_gen = check(request(&state, "GET", &path, None), 503);
        assert_eq!(wrong_gen["code"], "transcript_unavailable");
        assert_eq!(wrong_gen["reason"], "unstable_or_unreadable");
        assert_queue_parity(&wrong_gen);

        // 4. Stale Hub (`!state.queue_available()`) emits `queue_unavailable: true` on BOTH 200 and 503.
        *driver.transcript_snapshot_override.lock().unwrap() = Some(
            InteractiveTranscriptSnapshot::available(
                vec![make_transcript_entry(
                    Role::Assistant,
                    "stale-hub readable",
                    None,
                )],
                false,
                4,
            )
            .with_binding(binding.clone()),
        );
        let blocker = home.path().join("store.fls.operator-queue/write.tmp");
        std::fs::create_dir(&blocker).unwrap();
        assert!(!state.prompt_queues.lock().unwrap().checkpoint());
        assert!(!state.queue_available());
        let stale_ok = check(request(&state, "GET", &path, None), 200);
        assert_eq!(stale_ok["queue_unavailable"], true);
        assert_eq!(stale_ok["turns"][0]["content"], "stale-hub readable");
        for omitted in [
            "queue",
            "queue_epoch",
            "is_busy",
            "in_flight_unconfirmed",
            "uncertain_permission_fences",
            "uncertain_permission_fences_count",
        ] {
            assert!(
                stale_ok.get(omitted).is_none(),
                "stale Hub must omit `{omitted}`: {stale_ok}"
            );
        }
        *driver.transcript_snapshot_override.lock().unwrap() = Some(
            InteractiveTranscriptSnapshot::unavailable("source_not_available")
                .with_binding(binding.clone()),
        );
        let stale_503 = check(request(&state, "GET", &path, None), 503);
        assert_eq!(stale_503["code"], "transcript_unavailable");
        assert_eq!(stale_503["queue_unavailable"], true);
        assert!(stale_503.get("queue").is_none());
        assert!(stale_503.get("is_busy").is_none());

        // 5. Stopped seat / missing driver (`acp_resume_failed`) on a fresh Hub -> 503 + exact parity.
        let (home2, state2, factory2) = antigravity_interactive_fixture();
        let _ingress2 = WireIngress::start(&state2).unwrap();
        check(
            request(&state2, "PUT", SETTINGS, Some(json!({"acp_opt_in": true}))),
            200,
        );
        assert!(matches!(
            spin_up(&state2, &home2, ANTIGRAVITY_VENDOR).status,
            200 | 201
        ));
        let driver2 = factory2.latest_driver();
        let binding2 = driver2.binding();
        let fence_key2 = lifecycle::AcpPermissionFenceKey {
            hosted_session_id: hosted_id.clone(),
            vendor_session_id: binding2.vendor_session_id.clone().unwrap(),
            agent_id: binding2.agent_id.clone(),
            generation: binding2.generation,
            turn_id: "turn-stopped".into(),
            permission_id: "perm-stopped".into(),
            attempt_id: "att-stopped".into(),
        };
        {
            let store = state2.open_store().unwrap();
            let auth = RegistryAuthorityGuard::acquire(&store, false).unwrap();
            drop(store);
            let dyn_driver: Arc<dyn InteractiveSessionDriver> = driver2.clone();
            state2
                .latch_acp_uncertain_permission_fence(
                    &auth,
                    &hosted_id,
                    &dyn_driver,
                    fence_key2,
                    "deny",
                    "stopped-seat-fence",
                    "owner",
                )
                .unwrap();
        }
        let _ = state2
            .enqueue_acp_prompt(
                &hosted_id,
                &binding2,
                test_acp_prompt_input(ANTIGRAVITY_VENDOR, "pending while stopped"),
                None,
            )
            .ok()
            .flatten()
            .expect("pending prompt");
        {
            let store = state2.open_store().unwrap();
            let mut rec = lifecycle::get_hosted_session_by_id(&*store, &hosted_id)
                .unwrap()
                .unwrap();
            rec.status = lifecycle::STATUS_STOPPED.to_string();
            rec.stop_reason = Some("acp_resume_failed".into());
            lifecycle::persist_hosted_session(&*store, &rec, "test").unwrap();
        }
        let dyn_driver2: Arc<dyn InteractiveSessionDriver> = driver2.clone();
        state2.remove_exited_acp_driver(&hosted_id, &dyn_driver2);
        state2.discovery_snapshots.invalidate();

        let stopped_503 = check(request(&state2, "GET", &path, None), 503);
        let stopped_q = check(request(&state2, "GET", &queue_path, None), 200);
        assert_eq!(stopped_503["code"], "transcript_unavailable");
        assert_eq!(stopped_503["reason"], "source_not_available");
        assert_eq!(stopped_503["is_busy"], true);
        assert_eq!(stopped_503["uncertain_permission_fences_count"], 1);
        assert_eq!(
            stopped_503["uncertain_permission_fences"],
            stopped_q["uncertain_permission_fences"]
        );
        assert_eq!(stopped_503["queue"], stopped_q["queue"]);
        assert_eq!(stopped_503["queue_epoch"], stopped_q["queue_epoch"]);
        assert_eq!(
            stopped_503["in_flight_unconfirmed"],
            stopped_q["in_flight_unconfirmed"]
        );
    }

    #[tokio::test]
    async fn acp_transcript_access_wrong_vendor_bare_persona_safety_and_replacement_isolation() {
        use fl_core::vendor_adapter::{
            InteractiveTranscriptRole as Role, InteractiveTranscriptSnapshot,
        };

        let (home, state, factory) = antigravity_interactive_fixture();
        let _ingress = WireIngress::start(&state).unwrap();
        check(
            request(&state, "PUT", SETTINGS, Some(json!({"acp_opt_in": true}))),
            200,
        );
        assert!(matches!(
            spin_up(&state, &home, ANTIGRAVITY_VENDOR).status,
            200 | 201
        ));
        let hosted_id = format!("{ANTIGRAVITY_VENDOR}:acp-test");
        let driver1 = factory.latest_driver();
        let native_id_1 = driver1.vendor_session_id();
        *driver1.transcript_snapshot_override.lock().unwrap() = Some(
            InteractiveTranscriptSnapshot::available(
                vec![
                    make_transcript_entry(Role::User, "seat 1 prompt", None),
                    make_transcript_entry(Role::Assistant, "seat 1 reply", None),
                ],
                false,
                2,
            )
            .with_binding(driver1.binding()),
        );

        // 1. Unauthenticated -> 401.
        let unauth = handle_http_request(
            &state,
            &HttpRequest::new("GET", format!("{SESSIONS}/{hosted_id}/transcript")),
        );
        assert_eq!(unauth.status, 401);

        // 2. Owner and Peer can both read via hosted_id, native_id, agy: alias, and bare persona.
        for target_id in [
            hosted_id.as_str(),
            native_id_1.as_str(),
            "agy:acp-test",
            "acp-test",
        ] {
            let tx_path = format!("{SESSIONS}/{target_id}/transcript");
            let owner_body = check(request(&state, "GET", &tx_path, None), 200);
            assert_eq!(owner_body["session_id"], target_id);
            assert_eq!(owner_body["resolved_session_id"], hosted_id);
            assert_eq!(owner_body["acp_session_id"], native_id_1);
            assert_eq!(owner_body["turns"][1]["content"], "seat 1 reply");

            let peer_body = check(peer_request(&state, "GET", &tx_path, None), 200);
            assert_eq!(peer_body["session_id"], target_id);
            assert_eq!(peer_body["resolved_session_id"], hosted_id);
            assert_eq!(peer_body["acp_session_id"], native_id_1);
            assert_eq!(peer_body["turns"][1]["content"], "seat 1 reply");
        }

        // 3. Wrong-vendor qualified request (`codex:acp-test`) MUST NOT resolve to Antigravity ACP.
        let wrong_vendor = check(
            request(
                &state,
                "GET",
                &format!("{SESSIONS}/codex:acp-test/transcript"),
                None,
            ),
            503,
        );
        assert_eq!(wrong_vendor["code"], "transcript_unavailable");

        // 4. Replacement isolation: decommission seat 1 -> old native_id returns 503;
        //    replacement seat 2 on same persona starts verified empty with zero history bleed.
        check(
            request(
                &state,
                "POST",
                &format!("{SESSIONS}/{hosted_id}/decommission"),
                Some(json!({"mode": "teardown"})),
            ),
            200,
        );
        let retired_old_id = check(
            request(
                &state,
                "GET",
                &format!("{SESSIONS}/{native_id_1}/transcript"),
                None,
            ),
            503,
        );
        assert_eq!(retired_old_id["code"], "transcript_unavailable");
        let retired_hosted = check(
            request(
                &state,
                "GET",
                &format!("{SESSIONS}/{hosted_id}/transcript"),
                None,
            ),
            503,
        );
        assert_eq!(retired_hosted["code"], "transcript_unavailable");

        assert!(matches!(
            spin_up(&state, &home, ANTIGRAVITY_VENDOR).status,
            200 | 201
        ));
        let driver2 = factory.latest_driver();
        let native_id_2 = driver2.vendor_session_id();
        assert_ne!(native_id_1, native_id_2);
        *driver2.transcript_snapshot_override.lock().unwrap() = Some(
            InteractiveTranscriptSnapshot::available(Vec::new(), false, 0)
                .with_binding(driver2.binding()),
        );

        // Old native_id STILL returns 503 even after replacement is running.
        let still_retired = check(
            request(
                &state,
                "GET",
                &format!("{SESSIONS}/{native_id_1}/transcript"),
                None,
            ),
            503,
        );
        assert_eq!(still_retired["code"], "transcript_unavailable");

        // Replacement seat returns verified empty turns with zero retired history.
        let fresh = check(
            request(
                &state,
                "GET",
                &format!("{SESSIONS}/{hosted_id}/transcript"),
                None,
            ),
            200,
        );
        assert_eq!(fresh["resolved_session_id"], hosted_id);
        assert_eq!(fresh["acp_session_id"], native_id_2);
        assert_eq!(fresh["turns"], json!([]));
        assert_eq!(fresh["total_turns"], 0);
        assert_eq!(fresh["transcript_availability"], "available");
    }

    #[tokio::test]
    async fn acp_transcript_text_never_clears_unconfirmed_or_s5_permission_fences() {
        use fl_core::vendor_adapter::{
            InteractiveTranscriptRole as Role, InteractiveTranscriptSnapshot,
        };

        let (home, state, factory) = antigravity_interactive_fixture();
        let _ingress = WireIngress::start(&state).unwrap();
        check(
            request(&state, "PUT", SETTINGS, Some(json!({"acp_opt_in": true}))),
            200,
        );
        assert!(matches!(
            spin_up(&state, &home, ANTIGRAVITY_VENDOR).status,
            200 | 201
        ));
        let hosted_id = format!("{ANTIGRAVITY_VENDOR}:acp-test");
        let driver = factory.latest_driver();
        let binding = driver.binding();
        let tx_path = format!("{SESSIONS}/{hosted_id}/transcript");
        let queue_path = format!("{SESSIONS}/{hosted_id}/queue");

        // Driver is ReadyIdle and reports a complete visible assistant reply.
        *driver.readiness.lock().unwrap() = fl_core::vendor_adapter::AdapterReadiness::ReadyIdle;
        *driver.transcript_snapshot_override.lock().unwrap() = Some(
            InteractiveTranscriptSnapshot::available(
                vec![
                    make_transcript_entry(Role::User, "finish the task", None),
                    make_transcript_entry(Role::Assistant, "All done!", None),
                ],
                false,
                2,
            )
            .with_binding(binding.clone()),
        );

        // Case A: Unconfirmed queue head stays unconfirmed & busy despite visible reply text.
        *driver.reconcile_outcome_override.lock().unwrap() = Some(
            fl_core::vendor_adapter::TurnDeliveryOutcome::OutcomeUnknown {
                stage: "session/load".into(),
                message: "inconclusive replay".into(),
            },
        );
        let _ = state
            .enqueue_acp_prompt(
                &hosted_id,
                &binding,
                test_acp_prompt_input(ANTIGRAVITY_VENDOR, "finish the task"),
                None,
            )
            .ok()
            .flatten()
            .expect("admitted prompt");
        {
            let mut queues = state.prompt_queues.lock().unwrap();
            queues.queues.get_mut(&hosted_id).unwrap()[0].mark_unconfirmed();
        }
        for _ in 0..2 {
            let tx = check(request(&state, "GET", &tx_path, None), 200);
            let q = check(request(&state, "GET", &queue_path, None), 200);
            assert_eq!(tx["turns"][1]["content"], "All done!");
            assert_eq!(tx["is_busy"], true);
            assert_eq!(tx["in_flight_unconfirmed"], true);
            assert_eq!(tx["queue"], q["queue"]);
            assert_eq!(tx["is_busy"], q["is_busy"]);
            assert_eq!(tx["in_flight_unconfirmed"], q["in_flight_unconfirmed"]);
        }

        // Case B: Clear queue item, latch S5 permission fence -> stays busy & fenced despite text.
        state
            .prompt_queues
            .lock()
            .unwrap()
            .queues
            .remove(&hosted_id);
        let fence_key = lifecycle::AcpPermissionFenceKey {
            hosted_session_id: hosted_id.clone(),
            vendor_session_id: binding.vendor_session_id.clone().unwrap(),
            agent_id: binding.agent_id.clone(),
            generation: binding.generation,
            turn_id: "turn-fence".into(),
            permission_id: "perm-fence".into(),
            attempt_id: "att-fence".into(),
        };
        {
            let store = state.open_store().unwrap();
            let auth = RegistryAuthorityGuard::acquire(&store, false).unwrap();
            drop(store);
            let dyn_driver: Arc<dyn InteractiveSessionDriver> = driver.clone();
            state
                .latch_acp_uncertain_permission_fence(
                    &auth,
                    &hosted_id,
                    &dyn_driver,
                    fence_key,
                    "allow_once",
                    "reply-text-is-not-proof",
                    "owner",
                )
                .unwrap();
        }
        for _ in 0..2 {
            let tx = check(request(&state, "GET", &tx_path, None), 200);
            let q = check(request(&state, "GET", &queue_path, None), 200);
            assert_eq!(tx["turns"][1]["content"], "All done!");
            assert_eq!(tx["is_busy"], true);
            assert_eq!(tx["in_flight_unconfirmed"], false);
            assert_eq!(tx["uncertain_permission_fences_count"], 1);
            assert_eq!(
                tx["uncertain_permission_fences"],
                q["uncertain_permission_fences"]
            );
        }
    }

    #[test]
    fn jarvis_783_exact_discovered_id_beats_bare_persona() {
        let make_record = |vendor: &str, persona: &str, native_id: &str, status: &str| {
            serde_json::from_value::<lifecycle::HostedSessionRecord>(json!({
                "session_id": format!("{vendor}:{persona}"),
                "persona": persona,
                "project": "proj",
                "role": "assistant",
                "vendor": vendor,
                "model": null,
                "node_id": "node-local",
                "hosted": true,
                "status": status,
                "restart_policy": "never",
                "restart_count": 0,
                "tmux_target": null,
                "cwd": "/tmp/proj",
                "hydration_dispatched": false,
                "created_at_ms": 1,
                "updated_at_ms": 1,
                "session_protocol": "acp_v1_stdio",
                "acp_session_id": native_id,
                "acp_generation": 1,
            }))
            .unwrap()
        };
        let make_discovered = |source: &str, adapter: &str, persona: &str, id: &str| {
            super::DiscoveredSessionSummary {
                id: id.into(),
                source: source.into(),
                adapter: adapter.into(),
                persona: Some(persona.into()),
                hosted_launch: None,
                status: "active".into(),
                updated_at: None,
                cwd: None,
                record_id: None,
                transcript_path: None,
                quota_usage: None,
                model: None,
                thinking_level: None,
                available_models: Vec::new(),
                context_usage: None,
                execution_mode: None,
                model_is_default: false,
            }
        };

        let id = "abaaaaaa-aaaa-4aaa-aaaa-aaaaaaaaaaaa";
        let hosted = make_record(
            "antigravity",
            id,
            "native-acp-id",
            lifecycle::STATUS_RUNNING,
        );
        let native = make_discovered("route", "codex", "another-persona", id);
        assert!(super::target_for_transcript(&[hosted], &[native], id).is_none());
    }

    #[test]
    fn target_for_transcript_enforces_unambiguous_live_acp_and_bare_persona_isolation() {
        let make_record = |vendor: &str, persona: &str, native_id: &str, status: &str| {
            serde_json::from_value::<lifecycle::HostedSessionRecord>(json!({
                "session_id": format!("{vendor}:{persona}"),
                "persona": persona,
                "project": "proj",
                "role": "assistant",
                "vendor": vendor,
                "model": null,
                "node_id": "node-local",
                "hosted": true,
                "status": status,
                "restart_policy": "never",
                "restart_count": 0,
                "tmux_target": null,
                "cwd": "/tmp/proj",
                "hydration_dispatched": false,
                "created_at_ms": 1,
                "updated_at_ms": 1,
                "session_protocol": "acp_v1_stdio",
                "acp_session_id": native_id,
                "acp_generation": 1,
            }))
            .unwrap()
        };
        let make_discovered = |source: &str, adapter: &str, persona: &str, id: &str| {
            super::DiscoveredSessionSummary {
                id: id.into(),
                source: source.into(),
                adapter: adapter.into(),
                persona: Some(persona.into()),
                hosted_launch: None,
                status: "active".into(),
                updated_at: None,
                cwd: None,
                record_id: None,
                transcript_path: None,
                quota_usage: None,
                model: None,
                thinking_level: None,
                available_models: Vec::new(),
                context_usage: None,
                execution_mode: None,
                model_is_default: false,
            }
        };

        let live_agy = make_record(
            "antigravity",
            "ada",
            "acp-uuid-1",
            lifecycle::STATUS_RUNNING,
        );
        let retired_agy = make_record("antigravity", "bea", "acp-old-uuid", "decommissioned");
        let mut native_rec = make_record(
            "antigravity",
            "cara",
            "native-uuid",
            lifecycle::STATUS_RUNNING,
        );
        native_rec.session_protocol = fl_core::SessionProtocolKind::Native;
        let records = vec![live_agy.clone(), retired_agy, native_rec];

        // Retired and Native records are NEVER matched.
        assert!(super::target_for_transcript(&records, &[], "antigravity:bea").is_none());
        assert!(super::target_for_transcript(&records, &[], "acp-old-uuid").is_none());
        assert!(super::target_for_transcript(&records, &[], "bea").is_none());
        assert!(super::target_for_transcript(&records, &[], "antigravity:cara").is_none());
        assert!(super::target_for_transcript(&records, &[], "cara").is_none());

        // Hub-managed discovery entry for same ACP session does NOT block bare persona match.
        let own_managed = vec![make_discovered(
            "hub_managed",
            "antigravity",
            "ada",
            "antigravity:ada",
        )];
        assert_eq!(
            super::target_for_transcript(&records, &own_managed, "ADA")
                .map(|r| r.session_id.as_str()),
            Some("antigravity:ada")
        );

        // Non-hub_managed discovered session on another vendor blocks bare persona hijacking,
        // while exact session_id, native acp_session_id, and qualified vendor:persona still match.
        let with_native_codex = vec![
            make_discovered("hub_managed", "antigravity", "ada", "antigravity:ada"),
            make_discovered("route", "codex", "ada", "codex-thread-99"),
        ];
        assert!(super::target_for_transcript(&records, &with_native_codex, "ada").is_none());
        assert!(super::target_for_transcript(&records, &with_native_codex, "codex:ada").is_none());
        assert_eq!(
            super::target_for_transcript(&records, &with_native_codex, "antigravity:ada")
                .map(|r| r.session_id.as_str()),
            Some("antigravity:ada")
        );
        assert_eq!(
            super::target_for_transcript(&records, &with_native_codex, "agy:ada")
                .map(|r| r.session_id.as_str()),
            Some("antigravity:ada")
        );
        assert_eq!(
            super::target_for_transcript(&records, &with_native_codex, "acp-uuid-1")
                .map(|r| r.session_id.as_str()),
            Some("antigravity:ada")
        );

        // Two live ACP records sharing bare persona on different vendors -> bare persona is None,
        // qualified vendor:persona is unambiguous.
        let two_live = vec![
            live_agy,
            make_record("codex", "ada", "acp-uuid-2", lifecycle::STATUS_RUNNING),
        ];
        assert!(super::target_for_transcript(&two_live, &[], "ada").is_none());
        assert_eq!(
            super::target_for_transcript(&two_live, &[], "codex:ada")
                .map(|r| r.session_id.as_str()),
            Some("codex:ada")
        );
    }

    #[tokio::test]
    async fn acp_transcript_missing_binding_on_available_or_partial_returns_503() {
        use fl_core::vendor_adapter::{
            InteractiveTranscriptRole as Role, InteractiveTranscriptSnapshot,
        };

        let (home, state, factory) = antigravity_interactive_fixture();
        let _ingress = WireIngress::start(&state).unwrap();
        check(
            request(&state, "PUT", SETTINGS, Some(json!({"acp_opt_in": true}))),
            200,
        );
        assert!(matches!(
            spin_up(&state, &home, ANTIGRAVITY_VENDOR).status,
            200 | 201
        ));
        let hosted_id = format!("{ANTIGRAVITY_VENDOR}:acp-test");
        let driver = factory.latest_driver();
        let path = format!("{SESSIONS}/{hosted_id}/transcript");
        let queue_path = format!("{SESSIONS}/{hosted_id}/queue");

        let available_no_binding = InteractiveTranscriptSnapshot::available(
            vec![make_transcript_entry(Role::Assistant, "unverified", None)],
            false,
            1,
        );
        assert!(available_no_binding.binding.is_none());
        *driver.transcript_snapshot_override.lock().unwrap() = Some(available_no_binding);
        let resp = check(request(&state, "GET", &path, None), 503);
        let q = check(request(&state, "GET", &queue_path, None), 200);
        assert_eq!(resp["code"], "transcript_unavailable");
        assert_eq!(resp["reason"], "unstable_or_unreadable");
        assert!(resp.get("turns").is_none());
        assert_eq!(resp["queue"], q["queue"]);
        assert_eq!(resp["queue_epoch"], q["queue_epoch"]);
        assert_eq!(resp["is_busy"], q["is_busy"]);

        let partial_no_binding = InteractiveTranscriptSnapshot::partial(
            vec![make_transcript_entry(Role::Assistant, "unverified", None)],
            false,
            2,
        );
        assert!(partial_no_binding.binding.is_none());
        *driver.transcript_snapshot_override.lock().unwrap() = Some(partial_no_binding);
        let partial_resp = check(request(&state, "GET", &path, None), 503);
        assert_eq!(partial_resp["code"], "transcript_unavailable");
        assert_eq!(partial_resp["reason"], "unstable_or_unreadable");
        assert!(partial_resp.get("turns").is_none());
    }

    #[tokio::test]
    async fn acp_transcript_native_rollback_serves_native_transcript_without_retired_acp_bleed() {
        use fl_core::vendor_adapter::{
            InteractiveTranscriptRole as Role, InteractiveTranscriptSnapshot,
        };

        let (home, state, factory) = antigravity_interactive_fixture();
        let _ingress = WireIngress::start(&state).unwrap();
        check(
            request(&state, "PUT", SETTINGS, Some(json!({"acp_opt_in": true}))),
            200,
        );
        assert!(matches!(
            spin_up(&state, &home, ANTIGRAVITY_VENDOR).status,
            200 | 201
        ));
        let hosted_id = format!("{ANTIGRAVITY_VENDOR}:acp-test");
        let driver = factory.latest_driver();
        let old_acp_session_id = driver.vendor_session_id();
        *driver.transcript_snapshot_override.lock().unwrap() = Some(
            InteractiveTranscriptSnapshot::available(
                vec![
                    make_transcript_entry(Role::User, "retired acp prompt", None),
                    make_transcript_entry(Role::Assistant, "RETIRED_ACP_ONLY_CONTENT", None),
                ],
                false,
                2,
            )
            .with_binding(driver.binding()),
        );

        let before = check(
            request(
                &state,
                "GET",
                &format!("{SESSIONS}/acp-test/transcript"),
                None,
            ),
            200,
        );
        assert_eq!(before["resolved_session_id"], hosted_id);
        assert_eq!(before["acp_session_id"], old_acp_session_id);
        assert_eq!(before["turns"][1]["content"], "RETIRED_ACP_ONLY_CONTENT");

        // Decommission the live ACP seat on persona `acp-test`.
        check(
            request(
                &state,
                "POST",
                &format!("{SESSIONS}/{hosted_id}/decommission"),
                Some(json!({"mode": "teardown"})),
            ),
            200,
        );

        // Attach a Native Antigravity session with a real transcript file on the same persona.
        let native_conv_id = "native-rollback-conv-1";
        let native_logs = home
            .path()
            .join(".gemini/antigravity-cli/brain")
            .join(native_conv_id)
            .join(".system_generated/logs");
        std::fs::create_dir_all(&native_logs).unwrap();
        let native_body = [
            json!({
                "step_index": 0,
                "type": "USER_INPUT",
                "content": "native rollback prompt",
                "created_at": "2027-01-01T00:00:00Z",
            })
            .to_string(),
            json!({
                "step_index": 1,
                "type": "PLANNER_RESPONSE",
                "content": "native rollback reply",
                "created_at": "2027-01-01T00:00:01Z",
            })
            .to_string(),
        ]
        .join("\n");
        std::fs::write(
            native_logs.join("transcript.jsonl"),
            format!("{native_body}\n"),
        )
        .unwrap();
        save_native_successor_route(&state.route_files().primary(), native_conv_id);
        state.discovery_snapshots.invalidate();

        // Bare persona serves the Native transcript with zero retired ACP bleed.
        let native_tx = check(
            request(
                &state,
                "GET",
                &format!("{SESSIONS}/acp-test/transcript"),
                None,
            ),
            200,
        );
        assert_eq!(native_tx["session_id"], "acp-test");
        assert_eq!(native_tx["resolved_session_id"], native_conv_id);
        assert!(native_tx.get("acp_session_id").is_none());
        let turns = native_tx["turns"].as_array().unwrap();
        assert_eq!(turns.len(), 2, "{native_tx}");
        assert_eq!(turns[0]["role"], "user");
        assert_eq!(turns[0]["content"], "native rollback prompt");
        assert_eq!(turns[1]["role"], "assistant");
        assert_eq!(turns[1]["content"], "native rollback reply");
        assert!(
            !native_tx.to_string().contains("RETIRED_ACP_ONLY_CONTENT"),
            "retired ACP history bled into native rollback transcript: {native_tx}"
        );

        // Old retired ACP native UUID stays 503 transcript_unavailable.
        let old_acp_503 = check(
            request(
                &state,
                "GET",
                &format!("{SESSIONS}/{old_acp_session_id}/transcript"),
                None,
            ),
            503,
        );
        assert_eq!(old_acp_503["code"], "transcript_unavailable");
        assert!(old_acp_503.get("turns").is_none());

        // Retired ACP hosted identity also stays 503 transcript_unavailable.
        let old_hosted_503 = check(
            request(
                &state,
                "GET",
                &format!("{SESSIONS}/{hosted_id}/transcript"),
                None,
            ),
            503,
        );
        assert_eq!(old_hosted_503["code"], "transcript_unavailable");
    }

    #[tokio::test]
    async fn acp_transcript_ambiguous_bare_persona_does_not_hijack_onto_acp_while_qualified_serves_acp()
     {
        use fl_core::vendor_adapter::{
            InteractiveTranscriptRole as Role, InteractiveTranscriptSnapshot,
        };

        let (home, state, factory) = antigravity_interactive_fixture();
        let _ingress = WireIngress::start(&state).unwrap();
        check(
            request(&state, "PUT", SETTINGS, Some(json!({"acp_opt_in": true}))),
            200,
        );
        assert!(matches!(
            spin_up(&state, &home, ANTIGRAVITY_VENDOR).status,
            200 | 201
        ));
        let hosted_id = format!("{ANTIGRAVITY_VENDOR}:acp-test");
        let driver = factory.latest_driver();
        let native_acp_id = driver.vendor_session_id();
        *driver.transcript_snapshot_override.lock().unwrap() = Some(
            InteractiveTranscriptSnapshot::available(
                vec![
                    make_transcript_entry(Role::User, "acp seat prompt", None),
                    make_transcript_entry(Role::Assistant, "ACP_SEAT_ONLY_REPLY", None),
                ],
                false,
                2,
            )
            .with_binding(driver.binding()),
        );

        // Coexisting non-hub_managed Native Codex route on the same persona `acp-test`.
        let codex_thread_id = "01999999-9999-7999-8999-999999999999";
        let codex_dir = home.path().join(".codex/sessions/2026/10/30");
        std::fs::create_dir_all(&codex_dir).unwrap();
        let codex_rollout = codex_dir.join(format!(
            "rollout-2026-10-30T01-02-03-{codex_thread_id}.jsonl"
        ));
        let codex_body = [
            json!({"type": "session_meta", "payload": {"id": codex_thread_id}}).to_string(),
            json!({
                "type": "response_item",
                "payload": {
                    "type": "message",
                    "role": "user",
                    "content": [{"type": "input_text", "text": "codex native prompt"}],
                }
            })
            .to_string(),
            json!({
                "type": "response_item",
                "payload": {
                    "type": "message",
                    "role": "assistant",
                    "content": [{"type": "output_text", "text": "CODEX_NATIVE_REPLY"}],
                }
            })
            .to_string(),
        ]
        .join("\n");
        std::fs::write(&codex_rollout, format!("{codex_body}\n")).unwrap();

        let mut routes = RouteTable::read_writer_file(&state.route_files().primary())
            .unwrap()
            .unwrap_or_default();
        // Replace the hub-managed route entry with a non-hub_managed Native Codex route on the
        // same persona to simulate an ambiguous cross-vendor route while the ACP seat is live.
        routes.entries.remove("acp-test");
        routes.upsert_explicit(
            "acp-test",
            VendorRoute::Codex {
                thread_id: codex_thread_id.into(),
                cwd: Some(home.path().to_path_buf()),
            },
            crate::stamp::now(),
        );
        assert!(matches!(
            routes.get("acp-test").map(|e| &e.route),
            Some(VendorRoute::Codex { .. })
        ));
        routes.save(Some(&state.route_files().primary())).unwrap();
        state.discovery_snapshots.invalidate();

        // Bare persona MUST NOT hijack onto the Antigravity ACP seat; it falls through to Codex.
        let bare = check(
            request(
                &state,
                "GET",
                &format!("{SESSIONS}/acp-test/transcript"),
                None,
            ),
            200,
        );
        assert_eq!(bare["session_id"], "acp-test");
        assert_eq!(bare["resolved_session_id"], codex_thread_id);
        assert!(bare.get("acp_session_id").is_none());
        let bare_turns = bare["turns"].as_array().unwrap();
        assert_eq!(bare_turns.len(), 2, "{bare}");
        assert_eq!(bare_turns[1]["content"], "CODEX_NATIVE_REPLY");
        assert!(
            !bare.to_string().contains("ACP_SEAT_ONLY_REPLY"),
            "bare persona hijacked onto ACP seat: {bare}"
        );

        // Qualified `codex:acp-test` also resolves to the Native Codex transcript.
        let codex_qual = check(
            request(
                &state,
                "GET",
                &format!("{SESSIONS}/codex:acp-test/transcript"),
                None,
            ),
            200,
        );
        assert_eq!(codex_qual["resolved_session_id"], codex_thread_id);
        assert_eq!(codex_qual["turns"][1]["content"], "CODEX_NATIVE_REPLY");

        // Qualified `antigravity:acp-test` (and `agy:acp-test` / native ACP UUID) serves ACP.
        for acp_target in [hosted_id.as_str(), "agy:acp-test", native_acp_id.as_str()] {
            let acp_tx = check(
                request(
                    &state,
                    "GET",
                    &format!("{SESSIONS}/{acp_target}/transcript"),
                    None,
                ),
                200,
            );
            assert_eq!(acp_tx["session_id"], acp_target);
            assert_eq!(acp_tx["resolved_session_id"], hosted_id);
            assert_eq!(acp_tx["acp_session_id"], native_acp_id);
            assert_eq!(acp_tx["turns"][1]["content"], "ACP_SEAT_ONLY_REPLY");
            assert!(
                !acp_tx.to_string().contains("CODEX_NATIVE_REPLY"),
                "native Codex transcript bled into qualified ACP read: {acp_tx}"
            );
        }

        // Even when the Codex rollout file is absent, bare persona still refuses to hijack ACP.
        std::fs::remove_file(&codex_rollout).unwrap();
        state.discovery_snapshots.invalidate();
        let bare_no_file = check(
            request(
                &state,
                "GET",
                &format!("{SESSIONS}/acp-test/transcript"),
                None,
            ),
            503,
        );
        assert_eq!(bare_no_file["code"], "transcript_unavailable");
        assert!(bare_no_file.get("turns").is_none());

        let qual_still_ok = check(
            request(
                &state,
                "GET",
                &format!("{SESSIONS}/{hosted_id}/transcript"),
                None,
            ),
            200,
        );
        assert_eq!(qual_still_ok["resolved_session_id"], hosted_id);
        assert_eq!(qual_still_ok["acp_session_id"], native_acp_id);
        assert_eq!(qual_still_ok["turns"][1]["content"], "ACP_SEAT_ONLY_REPLY");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn acp_transcript_restart_during_observe_fails_closed_without_mixing_incarnations() {
        use fl_core::vendor_adapter::{
            InteractiveTranscriptRole as Role, InteractiveTranscriptSnapshot,
        };

        let (home, state, factory) = antigravity_interactive_fixture();
        *factory.allow_resume.lock().unwrap() = true;
        let _ingress = WireIngress::start(&state).unwrap();
        check(
            request(&state, "PUT", SETTINGS, Some(json!({"acp_opt_in": true}))),
            200,
        );
        assert!(matches!(
            spin_up(&state, &home, ANTIGRAVITY_VENDOR).status,
            200 | 201
        ));
        let id = format!("{ANTIGRAVITY_VENDOR}:acp-test");
        let d1 = factory.latest_driver();
        *d1.transcript_snapshot_override.lock().unwrap() = Some(
            InteractiveTranscriptSnapshot::available(
                vec![make_transcript_entry(
                    Role::Assistant,
                    "pre-observe-restart-only",
                    None,
                )],
                false,
                1,
            )
            .with_binding(d1.binding()),
        );
        let (tx, rx) = std::sync::mpsc::channel();
        let (go, wait) = std::sync::mpsc::channel();
        d1.on_observe.arm(move || {
            tx.send(()).unwrap();
            wait.recv_timeout(std::time::Duration::from_secs(5))
                .unwrap();
        });
        let path = format!("{SESSIONS}/{id}/transcript");
        let state2 = state.clone();
        let reader = std::thread::spawn(move || request(&state2, "GET", &path, None));
        rx.recv_timeout(std::time::Duration::from_secs(5)).unwrap();
        let restart = request(
            &state,
            "POST",
            &format!("/api/v1/hosted-sessions/{id}/restart"),
            None,
        );
        check(restart, 200);
        let d2 = factory.latest_driver();
        assert!(!Arc::ptr_eq(&d1, &d2));
        assert_eq!(d1.binding(), d2.binding());
        *d2.readiness.lock().unwrap() = fl_core::vendor_adapter::AdapterReadiness::Busy;
        state
            .enqueue_acp_prompt(
                &id,
                &d2.binding(),
                test_acp_prompt_input(ANTIGRAVITY_VENDOR, "post-observe-restart-only"),
                None,
            )
            .ok()
            .flatten()
            .expect("prompt queued");
        go.send(()).unwrap();
        let resp = check(reader.join().unwrap(), 503);
        assert_eq!(resp["code"], "transcript_unavailable");
        assert_eq!(resp["reason"], "unstable_or_unreadable");
        let body = resp.to_string();
        assert!(!body.contains("pre-observe-restart-only"), "{body}");
        assert!(!body.contains("post-observe-restart-only"), "{body}");
    }

    #[tokio::test]
    async fn acp_queue_view_revalidates_queue_health_after_observe() {
        let (home, state, factory) = antigravity_interactive_fixture();
        let _ingress = WireIngress::start(&state).unwrap();
        check(
            request(&state, "PUT", SETTINGS, Some(json!({"acp_opt_in": true}))),
            200,
        );
        assert!(matches!(
            spin_up(&state, &home, ANTIGRAVITY_VENDOR).status,
            200 | 201
        ));
        let id = format!("{ANTIGRAVITY_VENDOR}:acp-test");
        let d = factory.latest_driver();
        assert!(state.prompt_queues.lock().unwrap().checkpoint());
        let blocker = home.path().join("store.fls.operator-queue/write.tmp");
        let state2 = state.clone();
        d.on_observe.arm(move || {
            std::fs::create_dir(&blocker).unwrap();
            assert!(!state2.prompt_queues.lock().unwrap().checkpoint());
        });
        let resp = check(
            request(&state, "GET", &format!("{SESSIONS}/{id}/queue"), None),
            503,
        );
        assert!(!state.queue_available());
        assert_eq!(resp["refusal_reason"], "queue_unavailable");
        assert!(resp.get("queue").is_none(), "{resp}");
    }

    #[tokio::test]
    async fn acp_store_error_during_driver_recheck_fails_closed_for_queue_and_transcript() {
        use fl_core::vendor_adapter::{
            InteractiveTranscriptRole as Role, InteractiveTranscriptSnapshot,
        };

        fn atomic_replace_from(src: &std::path::Path, dst: &std::path::Path, tag: &str) {
            let tmp = dst.with_file_name(format!("store.fls.{tag}.tmp"));
            std::fs::copy(src, &tmp).unwrap();
            std::fs::rename(&tmp, dst).unwrap();
        }

        let (home, state, factory) = antigravity_interactive_fixture();
        let ingress = WireIngress::start(&state).unwrap();
        check(
            request(&state, "PUT", SETTINGS, Some(json!({"acp_opt_in": true}))),
            200,
        );
        assert!(matches!(
            spin_up(&state, &home, ANTIGRAVITY_VENDOR).status,
            200 | 201
        ));
        drop(ingress);
        let hosted_id = format!("{ANTIGRAVITY_VENDOR}:acp-test");
        let d = factory.latest_driver();
        *d.readiness.lock().unwrap() = fl_core::vendor_adapter::AdapterReadiness::Busy;
        *d.transcript_snapshot_override.lock().unwrap() = Some(
            InteractiveTranscriptSnapshot::available(
                vec![make_transcript_entry(Role::Assistant, "live turn", None)],
                false,
                1,
            )
            .with_binding(d.binding()),
        );
        let native = d.vendor_session_id();
        let snap = state.cached_discovery_snapshot().unwrap();
        let record = super::target_for_transcript(&snap.acp_records, &[], &native).unwrap();
        state
            .enqueue_acp_prompt(
                &hosted_id,
                &d.binding(),
                test_acp_prompt_input(ANTIGRAVITY_VENDOR, "in-flight queued"),
                None,
            )
            .ok()
            .flatten()
            .expect("prompt queued");

        let fls_path = home.path().join("store.fls");
        let backup_path = home.path().join("store.fls.bak");
        let corrupt_path = home.path().join("store.fls.corrupt");
        assert!(fls_path.is_file());
        {
            let _store_guard = state.open_store().unwrap();
            std::fs::copy(&fls_path, &backup_path).unwrap();
        }
        std::fs::write(&corrupt_path, b"not-a-valid-ferrostore-header\n").unwrap();

        // Sanity-check atomic swap: invalid header fails open_store() and restore recovers cleanly.
        atomic_replace_from(&corrupt_path, &fls_path, "corrupt-preflight");
        assert!(
            state.open_store().is_err(),
            "corrupt store.fls must fail state.open_store()"
        );
        atomic_replace_from(&backup_path, &fls_path, "restore-preflight");
        assert!(
            state.open_store().is_ok(),
            "restored store.fls must reopen cleanly"
        );

        // Hold active_queue_sends during the on_observe hooks so a background queue-drain claim
        // cannot steal the one-shot on_observe hook before live_queue_projection runs.
        state
            .prompt_queues
            .lock()
            .unwrap()
            .active_queue_sends
            .insert(hosted_id.clone());

        // 1. Store becomes unreadable mid-observe during queue_view -> 503 queue_unavailable.
        let fls_for_q = fls_path.clone();
        let corrupt_for_q = corrupt_path.clone();
        d.on_observe.arm(move || {
            atomic_replace_from(&corrupt_for_q, &fls_for_q, "corrupt-queue");
        });
        let q_resp = check(super::queue_view(&state, record), 503);
        assert_eq!(q_resp["refusal_reason"], "queue_unavailable");
        for omitted in ["queue", "is_busy", "is_working", "transcript_epoch"] {
            assert!(
                q_resp.get(omitted).is_none(),
                "store error during queue observe must omit `{omitted}`: {q_resp}"
            );
        }
        atomic_replace_from(&backup_path, &fls_path, "restore-queue");

        // 2. Store becomes unreadable mid-observe during transcript_view -> 503 + queue_unavailable.
        let fls_for_tx = fls_path.clone();
        let corrupt_for_tx = corrupt_path.clone();
        d.on_observe.arm(move || {
            atomic_replace_from(&corrupt_for_tx, &fls_for_tx, "corrupt-transcript-observe");
        });
        let tx_resp = check(super::transcript_view(&state, record, &native, None), 503);
        assert_eq!(tx_resp["code"], "transcript_unavailable");
        assert_eq!(tx_resp["reason"], "unstable_or_unreadable");
        assert_eq!(tx_resp["queue_unavailable"], true);
        for omitted in [
            "turns",
            "queue",
            "queue_epoch",
            "is_busy",
            "is_working",
            "transcript_epoch",
            "in_flight_unconfirmed",
            "uncertain_permission_fences",
            "uncertain_permission_fences_count",
        ] {
            assert!(
                tx_resp.get(omitted).is_none(),
                "store error during observe must omit `{omitted}`: {tx_resp}"
            );
        }
        atomic_replace_from(&backup_path, &fls_path, "restore-transcript-observe");

        state
            .prompt_queues
            .lock()
            .unwrap()
            .active_queue_sends
            .remove(&hosted_id);

        // 3. Store becomes unreadable during transcript_snapshot() -> 503 + queue_unavailable.
        let fls_for_snap = fls_path.clone();
        let corrupt_for_snap = corrupt_path.clone();
        d.on_transcript_snapshot.arm(move || {
            atomic_replace_from(
                &corrupt_for_snap,
                &fls_for_snap,
                "corrupt-transcript-snapshot",
            );
        });
        let snap_resp = check(super::transcript_view(&state, record, &native, None), 503);
        assert_eq!(snap_resp["code"], "transcript_unavailable");
        assert_eq!(snap_resp["reason"], "unstable_or_unreadable");
        assert_eq!(snap_resp["queue_unavailable"], true);
        for omitted in [
            "turns",
            "queue",
            "queue_epoch",
            "is_busy",
            "is_working",
            "transcript_epoch",
            "in_flight_unconfirmed",
            "uncertain_permission_fences",
            "uncertain_permission_fences_count",
        ] {
            assert!(
                snap_resp.get(omitted).is_none(),
                "store error during snapshot must omit `{omitted}`: {snap_resp}"
            );
        }
        wait_for_queue_claim_idle(&state, &d, &hosted_id, 0).await;
        atomic_replace_from(&backup_path, &fls_path, "restore-transcript-snapshot");

        // After restoring store access, both queue and transcript recover intact.
        let recovered_q = check(super::queue_view(&state, record), 200);
        assert_eq!(recovered_q["queue"].as_array().unwrap().len(), 1);
        assert_eq!(recovered_q["is_busy"], true);
        let recovered_tx = check(super::transcript_view(&state, record, &native, None), 200);
        assert_eq!(recovered_tx["turns"][0]["content"], "live turn");
        assert_eq!(recovered_tx["queue"], recovered_q["queue"]);
        wait_for_queue_claim_idle(&state, &d, &hosted_id, 0).await;
    }

    #[tokio::test]
    async fn acp_history_only_projection_omits_all_live_fields_and_keeps_retired_items() {
        let (home, state, factory) = antigravity_interactive_fixture();
        let _ingress = WireIngress::start(&state).unwrap();
        check(
            request(&state, "PUT", SETTINGS, Some(json!({"acp_opt_in": true}))),
            200,
        );
        assert!(matches!(
            spin_up(&state, &home, ANTIGRAVITY_VENDOR).status,
            200 | 201
        ));
        let hosted_id = format!("{ANTIGRAVITY_VENDOR}:acp-test");
        let old_driver = factory.latest_driver();
        let old_native = old_driver.vendor_session_id();
        let snap = state.cached_discovery_snapshot().unwrap();
        let old = super::target_for_transcript(&snap.acp_records, &[], &old_native).unwrap();
        let (old_item, _) = state
            .enqueue_acp_prompt(
                &hosted_id,
                &old_driver.binding(),
                test_acp_prompt_input(ANTIGRAVITY_VENDOR, "old-retired-prompt"),
                None,
            )
            .ok()
            .flatten()
            .expect("old prompt queued");
        check(
            request(
                &state,
                "POST",
                &format!("{SESSIONS}/{hosted_id}/decommission"),
                Some(json!({"mode": "teardown"})),
            ),
            200,
        );
        assert!(matches!(
            spin_up(&state, &home, ANTIGRAVITY_VENDOR).status,
            200 | 201
        ));
        let next = factory.latest_driver();
        assert_ne!(next.vendor_session_id(), old_native);
        state
            .enqueue_acp_prompt(
                &hosted_id,
                &next.binding(),
                test_acp_prompt_input(ANTIGRAVITY_VENDOR, "successor-only-prompt"),
                None,
            )
            .ok()
            .flatten()
            .expect("successor prompt queued");

        let q = check(super::queue_view(&state, old), 200);
        let tx = check(super::transcript_view(&state, old, &old_native, None), 503);
        assert_eq!(q["session_id"], hosted_id);
        assert_eq!(tx["code"], "transcript_unavailable");
        assert_eq!(tx["reason"], "source_not_available");
        for body in [&q, &tx] {
            let items = body["queue"].as_array().unwrap();
            assert_eq!(items.len(), 1, "{body}");
            assert_eq!(items[0]["id"], old_item.id);
            assert_eq!(items[0]["retired_acp"], true);
            assert!(body["queue_epoch"].is_string(), "{body}");
            assert!(
                !body.to_string().contains("successor-only-prompt"),
                "{body}"
            );
            for omitted in [
                "is_busy",
                "is_working",
                "in_flight_unconfirmed",
                "uncertain_permission_fences",
                "uncertain_permission_fences_count",
                "transcript_epoch",
            ] {
                assert!(
                    body.get(omitted).is_none(),
                    "history-only projection must omit `{omitted}`: {body}"
                );
            }
        }
    }

    fn assert_valid_opaque_acp_entry_key(key: &str) {
        assert_eq!(
            key.len(),
            41,
            "opaque ACP entry_key must be exactly 41 chars: {key:?}"
        );
        let hex = key
            .strip_prefix("acp-turn-")
            .unwrap_or_else(|| panic!("opaque ACP entry_key missing prefix: {key:?}"));
        assert!(
            hex.bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
            "opaque ACP entry_key suffix must be 32 lowercase hex chars: {key:?}"
        );
    }

    #[tokio::test]
    async fn acp_transcript_streaming_eviction_and_safe_opaque_entry_key_stability() {
        use fl_core::vendor_adapter::{
            InteractiveTranscriptRole as Role, InteractiveTranscriptSnapshot,
        };

        // Length-prefixed framing prevents boundary collisions across components and sessions.
        let k_a_bc = super::scoped_acp_display_key("a", Some("bc"), "ep", "raw");
        let k_ab_c = super::scoped_acp_display_key("ab", Some("c"), "ep", "raw");
        let k_diff_sid = super::scoped_acp_display_key("a", Some("bd"), "ep", "raw");
        let k_diff_ep = super::scoped_acp_display_key("a", Some("bc"), "ep2", "raw");
        assert_valid_opaque_acp_entry_key(&k_a_bc);
        assert_valid_opaque_acp_entry_key(&k_ab_c);
        assert_ne!(k_a_bc, k_ab_c);
        assert_ne!(k_a_bc, k_diff_sid);
        assert_ne!(k_a_bc, k_diff_ep);

        let (home, state, factory) = antigravity_interactive_fixture();
        let _ingress = WireIngress::start(&state).unwrap();
        check(
            request(&state, "PUT", SETTINGS, Some(json!({"acp_opt_in": true}))),
            200,
        );
        assert!(matches!(
            spin_up(&state, &home, ANTIGRAVITY_VENDOR).status,
            200 | 201
        ));
        let hosted_id = format!("{ANTIGRAVITY_VENDOR}:acp-test");
        let driver = factory.latest_driver();
        let binding = driver.binding();
        let native_id = driver.vendor_session_id();
        let path = format!("{SESSIONS}/{hosted_id}/transcript");

        let make_keyed = |role, content: &str, raw_key: Option<&str>, streaming: bool| {
            let mut entry = make_transcript_entry(role, content, None);
            entry.entry_key = raw_key.map(ToOwned::to_owned);
            entry.streaming = streaming;
            entry
        };

        let secret_raw_0 = "secret-user-prompt-key:req-999-alpha";
        let secret_raw_1 = "secret-assistant-msg-key:msg-888-beta";

        // 1. Mid-stream snapshot: assistant turn is streaming: true, entry_key is opaque and safe.
        *driver.transcript_snapshot_override.lock().unwrap() = Some(
            InteractiveTranscriptSnapshot::available(
                vec![
                    make_keyed(Role::User, "TOP_SECRET_PROMPT_0", Some(secret_raw_0), false),
                    make_keyed(
                        Role::Assistant,
                        "partial stream...",
                        Some(secret_raw_1),
                        true,
                    ),
                ],
                false,
                1,
            )
            .with_binding(binding.clone()),
        );
        let mid = check(request(&state, "GET", &path, None), 200);
        let epoch = mid["transcript_epoch"].as_str().unwrap().to_string();
        assert!(!epoch.is_empty());
        let mid_k0 = mid["turns"][0]["entry_key"].as_str().unwrap().to_string();
        let mid_k1 = mid["turns"][1]["entry_key"].as_str().unwrap().to_string();
        assert_valid_opaque_acp_entry_key(&mid_k0);
        assert_valid_opaque_acp_entry_key(&mid_k1);
        assert_ne!(mid_k0, mid_k1);
        assert_eq!(mid["turns"][0]["streaming"], false);
        assert_eq!(mid["turns"][1]["streaming"], true);
        for key in [&mid_k0, &mid_k1] {
            for leaked in [
                secret_raw_0,
                secret_raw_1,
                "TOP_SECRET_PROMPT_0",
                hosted_id.as_str(),
                native_id.as_str(),
                epoch.as_str(),
            ] {
                assert!(
                    !key.contains(leaked),
                    "opaque entry_key `{key}` leaked `{leaked}`"
                );
            }
        }

        // 2. Settled stream (`streaming: true` -> `false`) + repeated reads preserve exact keys.
        *driver.transcript_snapshot_override.lock().unwrap() = Some(
            InteractiveTranscriptSnapshot::available(
                vec![
                    make_keyed(Role::User, "TOP_SECRET_PROMPT_0", Some(secret_raw_0), false),
                    make_keyed(
                        Role::Assistant,
                        "partial stream... done",
                        Some(secret_raw_1),
                        false,
                    ),
                ],
                false,
                2,
            )
            .with_binding(binding.clone()),
        );
        for _ in 0..2 {
            let settled = check(request(&state, "GET", &path, None), 200);
            assert_eq!(settled["transcript_epoch"], epoch);
            assert_eq!(settled["turns"][0]["entry_key"], mid_k0);
            assert_eq!(settled["turns"][1]["entry_key"], mid_k1);
            assert_eq!(settled["turns"][1]["streaming"], false);
        }

        // 3. `?limit=1` tail slicing and bounded tail eviction (index 1 -> index 0) keep `entry_key`
        //    IDENTICAL!
        let sliced = check(
            request(&state, "GET", &format!("{path}?limit=1"), None),
            200,
        );
        assert_eq!(sliced["turns"][0]["index"], 1);
        assert_eq!(sliced["turns"][0]["entry_key"], mid_k1);

        *driver.transcript_snapshot_override.lock().unwrap() = Some(
            InteractiveTranscriptSnapshot::available(
                vec![
                    make_keyed(
                        Role::Assistant,
                        "partial stream... done",
                        Some(secret_raw_1),
                        false,
                    ),
                    make_keyed(Role::User, "follow up", Some("entry:2"), false),
                ],
                true,
                3,
            )
            .with_binding(binding.clone()),
        );
        let evicted = check(request(&state, "GET", &path, None), 200);
        assert_eq!(evicted["transcript_truncated"], true);
        assert_eq!(evicted["turns"][0]["index"], 0);
        assert_eq!(evicted["turns"][0]["content"], "partial stream... done");
        assert_eq!(
            evicted["turns"][0]["entry_key"], mid_k1,
            "bounded tail eviction shifting index 1 -> 0 must NOT shift entry_key"
        );

        // 4. Ambiguous duplicate raw keys (including whitespace-trimmed matches) omit `entry_key`
        //    BEFORE `?limit=` slicing so eviction can never reassign keys, while unique keys in
        //    the same snapshot remain stable and `None`/whitespace-only raw keys omit `entry_key`.
        *driver.transcript_snapshot_override.lock().unwrap() = Some(
            InteractiveTranscriptSnapshot::available(
                vec![
                    make_keyed(Role::User, "dup A", Some("dup-key"), false),
                    make_keyed(Role::Assistant, "unique mid", Some(secret_raw_1), false),
                    make_keyed(Role::Assistant, "dup B", Some(" dup-key "), false),
                    make_keyed(Role::User, "no key", None, false),
                    make_keyed(Role::Assistant, "blank key", Some("   \t\n "), true),
                ],
                false,
                4,
            )
            .with_binding(binding),
        );
        let edge = check(request(&state, "GET", &path, None), 200);
        assert!(edge["turns"][0].get("entry_key").is_none(), "{edge}");
        assert_eq!(edge["turns"][1]["entry_key"], mid_k1);
        assert!(edge["turns"][2].get("entry_key").is_none(), "{edge}");
        assert!(edge["turns"][3].get("entry_key").is_none(), "{edge}");
        assert_eq!(edge["turns"][3]["streaming"], false);
        assert!(edge["turns"][4].get("entry_key").is_none(), "{edge}");
        assert_eq!(edge["turns"][4]["streaming"], true);

        // `?limit=4` keeps only the second `"dup-key"` in the returned window, yet it MUST still
        // omit `entry_key` because duplicate detection ran on the full snapshot before slicing.
        let edge_sliced = check(
            request(&state, "GET", &format!("{path}?limit=4"), None),
            200,
        );
        assert_eq!(edge_sliced["turns"][0]["content"], "unique mid");
        assert_eq!(edge_sliced["turns"][0]["entry_key"], mid_k1);
        assert_eq!(edge_sliced["turns"][1]["content"], "dup B");
        assert!(
            edge_sliced["turns"][1].get("entry_key").is_none(),
            "sliced duplicate must still omit entry_key: {edge_sliced}"
        );
    }

    #[tokio::test]
    async fn acp_transcript_restart_same_binding_rotates_epoch_keys_and_allows_revision_reset() {
        use fl_core::vendor_adapter::{
            InteractiveTranscriptRole as Role, InteractiveTranscriptSnapshot,
        };

        let (home, state, factory) = antigravity_interactive_fixture();
        *factory.allow_resume.lock().unwrap() = true;
        let _ingress = WireIngress::start(&state).unwrap();
        check(
            request(&state, "PUT", SETTINGS, Some(json!({"acp_opt_in": true}))),
            200,
        );
        assert!(matches!(
            spin_up(&state, &home, ANTIGRAVITY_VENDOR).status,
            200 | 201
        ));
        let hosted_id = format!("{ANTIGRAVITY_VENDOR}:acp-test");
        let path = format!("{SESSIONS}/{hosted_id}/transcript");

        let make_keyed = |role, content: &str, raw_key: &str| {
            let mut entry = make_transcript_entry(role, content, None);
            entry.entry_key = Some(raw_key.to_string());
            entry
        };

        // Driver incarnation D1 at revision 12 with raw keys "entry:0" and "prompt:req-1".
        let d1 = factory.latest_driver();
        *d1.transcript_snapshot_override.lock().unwrap() = Some(
            InteractiveTranscriptSnapshot::available(
                vec![
                    make_keyed(Role::User, "d1 prompt", "entry:0"),
                    make_keyed(Role::Assistant, "d1 reply", "prompt:req-1"),
                ],
                false,
                12,
            )
            .with_binding(d1.binding()),
        );
        let tx1 = check(request(&state, "GET", &path, None), 200);
        let epoch_1 = tx1["transcript_epoch"].as_str().unwrap().to_string();
        let k1_0 = tx1["turns"][0]["entry_key"].as_str().unwrap().to_string();
        let k1_1 = tx1["turns"][1]["entry_key"].as_str().unwrap().to_string();
        assert_valid_opaque_acp_entry_key(&k1_0);
        assert_valid_opaque_acp_entry_key(&k1_1);
        assert_eq!(tx1["transcript_revision"], 12);

        let sessions_1 = check(request(&state, "GET", SESSIONS, None), 200);
        let row_1 = sessions_1["sessions"]
            .as_array()
            .unwrap()
            .iter()
            .find(|s| s["id"] == hosted_id)
            .unwrap();
        assert_eq!(row_1["acp_transcript_epoch"], epoch_1);

        // Explicit Resume restart D1 -> D2 on the EXACT SAME acp_session_id + acp_generation.
        check(
            request(
                &state,
                "POST",
                &format!("/api/v1/hosted-sessions/{hosted_id}/restart"),
                None,
            ),
            200,
        );
        let d2 = factory.latest_driver();
        assert!(!Arc::ptr_eq(&d1, &d2));
        assert_eq!(d1.binding(), d2.binding());

        // D2 restarts revision at 1 (< 12) and reuses raw keys "entry:0" and "prompt:req-1".
        *d2.transcript_snapshot_override.lock().unwrap() = Some(
            InteractiveTranscriptSnapshot::partial(
                vec![
                    make_keyed(Role::User, "d2 prompt", "entry:0"),
                    make_keyed(Role::Assistant, "d2 reply", "prompt:req-1"),
                ],
                false,
                1,
            )
            .with_binding(d2.binding()),
        );
        let tx2 = check(request(&state, "GET", &path, None), 200);
        let epoch_2 = tx2["transcript_epoch"].as_str().unwrap().to_string();
        let k2_0 = tx2["turns"][0]["entry_key"].as_str().unwrap().to_string();
        let k2_1 = tx2["turns"][1]["entry_key"].as_str().unwrap().to_string();
        assert_valid_opaque_acp_entry_key(&k2_0);
        assert_valid_opaque_acp_entry_key(&k2_1);
        assert_ne!(
            epoch_2, epoch_1,
            "D1 -> D2 restart must mint a distinct transcript_epoch"
        );
        assert_ne!(
            k2_0, k1_0,
            "D2 reusing raw entry:0 must get a distinct opaque entry_key"
        );
        assert_ne!(
            k2_1, k1_1,
            "D2 reusing raw prompt:req-1 must get a distinct opaque entry_key"
        );
        assert_eq!(tx2["transcript_revision"], 1);
        assert_eq!(tx2["transcript_availability"], "partial");

        let sessions_2 = check(request(&state, "GET", SESSIONS, None), 200);
        let row_2 = sessions_2["sessions"]
            .as_array()
            .unwrap()
            .iter()
            .find(|s| s["id"] == hosted_id)
            .unwrap();
        assert_eq!(row_2["acp_transcript_epoch"], epoch_2);
    }

    #[tokio::test]
    async fn acp_transcript_replacement_isolates_epoch_and_entry_keys() {
        use fl_core::vendor_adapter::{
            InteractiveTranscriptRole as Role, InteractiveTranscriptSnapshot,
        };

        let (home, state, factory) = antigravity_interactive_fixture();
        let _ingress = WireIngress::start(&state).unwrap();
        check(
            request(&state, "PUT", SETTINGS, Some(json!({"acp_opt_in": true}))),
            200,
        );
        assert!(matches!(
            spin_up(&state, &home, ANTIGRAVITY_VENDOR).status,
            200 | 201
        ));
        let hosted_id = format!("{ANTIGRAVITY_VENDOR}:acp-test");
        let path = format!("{SESSIONS}/{hosted_id}/transcript");

        let d1 = factory.latest_driver();
        let sid_1 = d1.vendor_session_id();
        let mut e1 = make_transcript_entry(Role::Assistant, "SEAT_1_ONLY_TEXT", None);
        e1.entry_key = Some("entry:0".into());
        *d1.transcript_snapshot_override.lock().unwrap() = Some(
            InteractiveTranscriptSnapshot::available(vec![e1], false, 1).with_binding(d1.binding()),
        );
        let tx1 = check(request(&state, "GET", &path, None), 200);
        let epoch_1 = tx1["transcript_epoch"].as_str().unwrap().to_string();
        let key_1 = tx1["turns"][0]["entry_key"].as_str().unwrap().to_string();
        assert_valid_opaque_acp_entry_key(&key_1);

        check(
            request(
                &state,
                "POST",
                &format!("{SESSIONS}/{hosted_id}/decommission"),
                Some(json!({"mode": "teardown"})),
            ),
            200,
        );
        assert!(matches!(
            spin_up(&state, &home, ANTIGRAVITY_VENDOR).status,
            200 | 201
        ));
        let d2 = factory.latest_driver();
        let sid_2 = d2.vendor_session_id();
        assert_ne!(sid_1, sid_2);
        let mut e2 = make_transcript_entry(Role::Assistant, "SEAT_2_ONLY_TEXT", None);
        e2.entry_key = Some("entry:0".into());
        *d2.transcript_snapshot_override.lock().unwrap() = Some(
            InteractiveTranscriptSnapshot::available(vec![e2], false, 1).with_binding(d2.binding()),
        );
        let tx2 = check(request(&state, "GET", &path, None), 200);
        let epoch_2 = tx2["transcript_epoch"].as_str().unwrap().to_string();
        let key_2 = tx2["turns"][0]["entry_key"].as_str().unwrap().to_string();
        assert_valid_opaque_acp_entry_key(&key_2);
        assert_ne!(epoch_2, epoch_1);
        assert_ne!(key_2, key_1);
        assert_eq!(tx2["acp_session_id"], sid_2);
        assert!(!tx2.to_string().contains("SEAT_1_ONLY_TEXT"));
        assert!(!tx2.to_string().contains(&key_1));

        let old_503 = check(
            request(
                &state,
                "GET",
                &format!("{SESSIONS}/{sid_1}/transcript"),
                None,
            ),
            503,
        );
        assert!(old_503.get("transcript_epoch").is_none(), "{old_503}");
    }

    #[tokio::test]
    async fn acp_is_working_vs_is_busy_separation_and_sessions_queue_transcript_parity() {
        use std::sync::atomic::Ordering;

        use fl_core::vendor_adapter::{AdapterReadiness, InteractiveTranscriptSnapshot};

        let (home, state, factory) = antigravity_interactive_fixture();
        let _ingress = WireIngress::start(&state).unwrap();
        check(
            request(&state, "PUT", SETTINGS, Some(json!({"acp_opt_in": true}))),
            200,
        );
        assert!(matches!(
            spin_up(&state, &home, ANTIGRAVITY_VENDOR).status,
            200 | 201
        ));
        let hosted_id = format!("{ANTIGRAVITY_VENDOR}:acp-test");
        let driver = factory.latest_driver();
        let binding = driver.binding();
        let tx_path = format!("{SESSIONS}/{hosted_id}/transcript");
        let q_path = format!("{SESSIONS}/{hosted_id}/queue");

        // Verified empty transcript (0 turns) so tool-only / pre-text Busy is also exercised.
        *driver.transcript_snapshot_override.lock().unwrap() = Some(
            InteractiveTranscriptSnapshot::available(Vec::new(), false, 0)
                .with_binding(binding.clone()),
        );

        let assert_parity = |expected_busy: bool, expected_working: bool, expected_unconf: bool| {
            let obs_before = driver.observe_calls.load(Ordering::SeqCst);
            let sessions = check(request(&state, "GET", SESSIONS, None), 200);
            let obs_after_sessions = driver.observe_calls.load(Ordering::SeqCst);
            assert_eq!(
                obs_after_sessions - obs_before,
                1,
                "GET /sessions must call driver.observe() exactly once"
            );

            let row = sessions["sessions"]
                .as_array()
                .unwrap()
                .iter()
                .find(|s| s["id"] == hosted_id)
                .unwrap();

            let q = check(request(&state, "GET", &q_path, None), 200);
            let obs_after_q = driver.observe_calls.load(Ordering::SeqCst);
            assert_eq!(
                obs_after_q - obs_after_sessions,
                1,
                "GET /queue must call driver.observe() exactly once"
            );

            let tx = check(request(&state, "GET", &tx_path, None), 200);
            let obs_after_tx = driver.observe_calls.load(Ordering::SeqCst);
            assert_eq!(
                obs_after_tx - obs_after_q,
                1,
                "GET /transcript must call driver.observe() exactly once"
            );

            assert_eq!(row["acp_transcript_epoch"], tx["transcript_epoch"]);
            for (label, body) in [("sessions", row), ("queue", &q), ("transcript", &tx)] {
                assert_eq!(body["is_busy"], expected_busy, "{label}: {body}");
                assert_eq!(body["is_working"], expected_working, "{label}: {body}");
                assert_eq!(
                    body["in_flight_unconfirmed"], expected_unconf,
                    "{label}: {body}"
                );
            }
        };

        // 1. Clean ReadyIdle -> is_busy: false, is_working: false, in_flight_unconfirmed: false.
        *driver.readiness.lock().unwrap() = AdapterReadiness::ReadyIdle;
        assert_parity(false, false, false);

        // 2. Busy with 0 turns (tool-only / pre-text turn) -> is_busy: true, is_working: true.
        *driver.readiness.lock().unwrap() = AdapterReadiness::Busy;
        assert_parity(true, true, false);

        // 3. ReadyIdle + in_flight_unconfirmed -> is_busy: true, is_working: false, unconfirmed: true.
        *driver.readiness.lock().unwrap() = AdapterReadiness::ReadyIdle;
        *driver.reconcile_outcome_override.lock().unwrap() = Some(
            fl_core::vendor_adapter::TurnDeliveryOutcome::OutcomeUnknown {
                stage: "session/load".into(),
                message: "inconclusive".into(),
            },
        );
        let _ = state
            .enqueue_acp_prompt(
                &hosted_id,
                &binding,
                test_acp_prompt_input(ANTIGRAVITY_VENDOR, "unconfirmed item"),
                None,
            )
            .ok()
            .flatten()
            .expect("queued");
        {
            let mut queues = state.prompt_queues.lock().unwrap();
            queues.queues.get_mut(&hosted_id).unwrap()[0].mark_unconfirmed();
            queues.active_queue_sends.insert(hosted_id.clone());
        }
        assert_parity(true, false, true);

        // 4. ReadyIdle + S5 uncertain_permission_fence (no unconfirmed) -> is_busy: true, is_working: false.
        {
            let mut queues = state.prompt_queues.lock().unwrap();
            queues.active_queue_sends.remove(&hosted_id);
            queues.queues.remove(&hosted_id);
        }
        let fence_key = lifecycle::AcpPermissionFenceKey {
            hosted_session_id: hosted_id.clone(),
            vendor_session_id: binding.vendor_session_id.clone().unwrap(),
            agent_id: binding.agent_id.clone(),
            generation: binding.generation,
            turn_id: "turn-working".into(),
            permission_id: "perm-working".into(),
            attempt_id: "att-working".into(),
        };
        {
            let store = state.open_store().unwrap();
            let auth = RegistryAuthorityGuard::acquire(&store, false).unwrap();
            drop(store);
            let dyn_driver: Arc<dyn InteractiveSessionDriver> = driver.clone();
            state
                .latch_acp_uncertain_permission_fence(
                    &auth,
                    &hosted_id,
                    &dyn_driver,
                    fence_key,
                    "allow_once",
                    "fenced-idle",
                    "owner",
                )
                .unwrap();
        }
        assert_parity(true, false, false);

        // 5. Stopped seat (no live driver) -> is_busy: true, is_working: false, epoch null/omitted.
        {
            let store = state.open_store().unwrap();
            let mut rec = lifecycle::get_hosted_session_by_id(&*store, &hosted_id)
                .unwrap()
                .unwrap();
            rec.status = lifecycle::STATUS_STOPPED.to_string();
            rec.stop_reason = Some("acp_resume_failed".into());
            lifecycle::persist_hosted_session(&*store, &rec, "test").unwrap();
        }
        let dyn_driver: Arc<dyn InteractiveSessionDriver> = driver.clone();
        state.remove_exited_acp_driver(&hosted_id, &dyn_driver);
        state.discovery_snapshots.invalidate();

        let stopped_sessions = check(request(&state, "GET", SESSIONS, None), 200);
        let stopped_row = stopped_sessions["sessions"]
            .as_array()
            .unwrap()
            .iter()
            .find(|s| s["id"] == hosted_id)
            .unwrap();
        assert_eq!(stopped_row.get("acp_transcript_epoch"), Some(&Value::Null));
        assert_eq!(stopped_row["is_busy"], true);
        assert_eq!(stopped_row["is_working"], false);
        assert_eq!(stopped_row["in_flight_unconfirmed"], false);

        let stopped_q = check(request(&state, "GET", &q_path, None), 200);
        assert_eq!(stopped_q["is_busy"], true);
        assert_eq!(stopped_q["is_working"], false);

        let stopped_tx = check(request(&state, "GET", &tx_path, None), 503);
        assert_eq!(stopped_tx["is_busy"], true);
        assert_eq!(stopped_tx["is_working"], false);
        assert!(stopped_tx.get("transcript_epoch").is_none(), "{stopped_tx}");

        // 6. Stale Hub (`queue_unavailable`) omits `is_working`, `is_busy`, `in_flight_unconfirmed`
        //    on BOTH stopped `/sessions` row and `/transcript`.
        let blocker = home.path().join("store.fls.operator-queue/write.tmp");
        std::fs::create_dir(&blocker).unwrap();
        assert!(!state.prompt_queues.lock().unwrap().checkpoint());
        let stale_sessions = check(request(&state, "GET", SESSIONS, None), 200);
        let stale_stopped_row = stale_sessions["sessions"]
            .as_array()
            .unwrap()
            .iter()
            .find(|s| s["id"] == hosted_id)
            .unwrap();
        assert_eq!(stale_stopped_row["queue_unavailable"], true);
        assert_eq!(
            stale_stopped_row.get("acp_transcript_epoch"),
            Some(&Value::Null)
        );
        for omitted in ["is_working", "is_busy", "in_flight_unconfirmed"] {
            assert!(
                stale_stopped_row.get(omitted).is_none(),
                "stopped row with queue_unavailable must omit `{omitted}`: {stale_stopped_row}"
            );
        }
        let stale_tx = check(request(&state, "GET", &tx_path, None), 503);
        assert_eq!(stale_tx["queue_unavailable"], true);
        for omitted in [
            "is_working",
            "is_busy",
            "in_flight_unconfirmed",
            "uncertain_permission_fences",
            "uncertain_permission_fences_count",
        ] {
            assert!(stale_tx.get(omitted).is_none(), "{stale_tx}");
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn acp_transcript_live_503_identity_scope_vs_fail_closed_503s() {
        use fl_core::vendor_adapter::{
            AdapterReadiness, InteractiveTranscriptRole as Role, InteractiveTranscriptSnapshot,
        };

        let (home, mut state, factory) = antigravity_interactive_fixture();
        *factory.allow_resume.lock().unwrap() = true;
        let _ingress = WireIngress::start(&state).unwrap();
        check(
            request(&state, "PUT", SETTINGS, Some(json!({"acp_opt_in": true}))),
            200,
        );
        assert!(matches!(
            spin_up(&state, &home, ANTIGRAVITY_VENDOR).status,
            200 | 201
        ));
        let hosted_id = format!("{ANTIGRAVITY_VENDOR}:acp-test");
        let driver = factory.latest_driver();
        let binding = driver.binding();
        let native_id = driver.vendor_session_id();
        let (_, live_epoch) = state.acp_driver_with_epoch(&hosted_id).unwrap();
        let path = format!("{SESSIONS}/{hosted_id}/transcript");

        // 1. Genuine live Unavailable("protocol_integrity_fenced") with matching binding ->
        //    includes resolved_session_id, acp_session_id, transcript_epoch + live queue fields.
        *driver.readiness.lock().unwrap() = AdapterReadiness::Busy;
        *driver.transcript_snapshot_override.lock().unwrap() = Some(
            InteractiveTranscriptSnapshot::unavailable("protocol_integrity_fenced")
                .with_binding(binding.clone()),
        );
        let fenced = check(request(&state, "GET", &path, None), 503);
        assert_eq!(fenced["code"], "transcript_unavailable");
        assert_eq!(fenced["reason"], "protocol_integrity_fenced");
        assert_eq!(fenced["resolved_session_id"], hosted_id);
        assert_eq!(fenced["acp_session_id"], native_id);
        assert_eq!(fenced["transcript_epoch"], live_epoch);
        assert_eq!(fenced["is_busy"], true);
        assert_eq!(fenced["is_working"], true);

        // 2. Genuine live Unavailable("source_not_available") with binding: None ->
        //    also includes resolved_session_id, acp_session_id, transcript_epoch + live queue.
        *driver.readiness.lock().unwrap() = AdapterReadiness::ReadyIdle;
        *driver.transcript_snapshot_override.lock().unwrap() = Some(
            InteractiveTranscriptSnapshot::unavailable("source_not_available"),
        );
        let unavail_no_binding = check(request(&state, "GET", &path, None), 503);
        assert_eq!(unavail_no_binding["code"], "transcript_unavailable");
        assert_eq!(unavail_no_binding["reason"], "source_not_available");
        assert_eq!(unavail_no_binding["resolved_session_id"], hosted_id);
        assert_eq!(unavail_no_binding["acp_session_id"], native_id);
        assert_eq!(unavail_no_binding["transcript_epoch"], live_epoch);
        assert_eq!(unavail_no_binding["is_busy"], false);
        assert_eq!(unavail_no_binding["is_working"], false);

        // 3. Binding-mismatch on Unavailable OR Available/Partial -> 503 unstable_or_unreadable
        //    and MUST OMIT resolved_session_id, acp_session_id, transcript_epoch!
        let mut bad_binding = binding.clone();
        bad_binding.vendor_session_id = Some("other-session".into());
        for snapshot in [
            InteractiveTranscriptSnapshot::unavailable("protocol_integrity_fenced")
                .with_binding(bad_binding.clone()),
            InteractiveTranscriptSnapshot::available(
                vec![make_transcript_entry(Role::Assistant, "unverified", None)],
                false,
                1,
            )
            .with_binding(bad_binding),
            InteractiveTranscriptSnapshot::available(
                vec![make_transcript_entry(Role::Assistant, "missing", None)],
                false,
                2,
            ),
        ] {
            *driver.transcript_snapshot_override.lock().unwrap() = Some(snapshot);
            let mismatch = check(request(&state, "GET", &path, None), 503);
            assert_eq!(mismatch["code"], "transcript_unavailable");
            assert_eq!(mismatch["reason"], "unstable_or_unreadable");
            for omitted in ["resolved_session_id", "acp_session_id", "transcript_epoch"] {
                assert!(
                    mismatch.get(omitted).is_none(),
                    "binding-mismatch 503 must omit `{omitted}`: {mismatch}"
                );
            }
        }

        // 4. StoreUnavailable -> minimal fail-closed 503 omitting identity, epoch, and is_working
        //    on both queue_view and transcript_view.
        let snap = state.cached_discovery_snapshot().unwrap();
        let record = super::target_for_transcript(&snap.acp_records, &[], &native_id)
            .unwrap()
            .clone();
        let prev_store = state.config.store_path.clone();
        let dir = home.path().join("store-unavailable-dir");
        std::fs::create_dir(&dir).unwrap();
        state.config.store_path = dir;
        let store_q_err = check(super::queue_view(&state, &record), 503);
        let store_err = check(
            super::transcript_view(&state, &record, &native_id, None),
            503,
        );
        state.config.store_path = prev_store;
        assert_eq!(store_q_err["refusal_reason"], "queue_unavailable");
        for omitted in ["queue", "is_busy", "is_working", "transcript_epoch"] {
            assert!(
                store_q_err.get(omitted).is_none(),
                "StoreUnavailable queue_view 503 must omit `{omitted}`: {store_q_err}"
            );
        }
        assert_eq!(store_err["code"], "transcript_unavailable");
        assert_eq!(store_err["reason"], "unstable_or_unreadable");
        assert_eq!(store_err["queue_unavailable"], true);
        for omitted in [
            "resolved_session_id",
            "acp_session_id",
            "transcript_epoch",
            "is_working",
            "is_busy",
        ] {
            assert!(
                store_err.get(omitted).is_none(),
                "StoreUnavailable 503 must omit `{omitted}`: {store_err}"
            );
        }

        // 5. DriverChangedOrStopped (D1 -> D2 mid-snapshot) -> minimal 503 omitting epoch & identity.
        *driver.transcript_snapshot_override.lock().unwrap() = Some(
            InteractiveTranscriptSnapshot::unavailable("protocol_integrity_fenced")
                .with_binding(binding.clone()),
        );
        let (tx, rx) = std::sync::mpsc::channel();
        let (go, wait) = std::sync::mpsc::channel();
        driver.on_transcript_snapshot.arm(move || {
            tx.send(()).unwrap();
            wait.recv_timeout(std::time::Duration::from_secs(5))
                .unwrap();
        });
        let path_clone = path.clone();
        let state_clone = state.clone();
        let reader = std::thread::spawn(move || request(&state_clone, "GET", &path_clone, None));
        rx.recv_timeout(std::time::Duration::from_secs(5)).unwrap();
        check(
            request(
                &state,
                "POST",
                &format!("/api/v1/hosted-sessions/{hosted_id}/restart"),
                None,
            ),
            200,
        );
        go.send(()).unwrap();
        let changed = check(reader.join().unwrap(), 503);
        assert_eq!(changed["code"], "transcript_unavailable");
        assert_eq!(changed["reason"], "unstable_or_unreadable");
        for omitted in [
            "resolved_session_id",
            "acp_session_id",
            "transcript_epoch",
            "is_working",
            "is_busy",
        ] {
            assert!(
                changed.get(omitted).is_none(),
                "DriverChangedOrStopped 503 must omit `{omitted}`: {changed}"
            );
        }

        // 5b. DriverChangedOrStopped mid-observe during live Unavailable("protocol_integrity_fenced"):
        //     `live_unavailable_response` already staged identity/epoch before `attach_live_queue`
        //     calls `observe()`, so a same-binding driver restart (`d2 -> d3`) inside `on_observe`
        //     must discard all staged identity, epoch, and live queue fields cleanly.
        let d2 = factory.latest_driver();
        assert!(!Arc::ptr_eq(&driver, &d2));
        assert_eq!(d2.binding(), binding);
        let (_, d2_epoch) = state.acp_driver_with_epoch(&hosted_id).unwrap();
        assert_ne!(d2_epoch, live_epoch);
        *d2.readiness.lock().unwrap() = AdapterReadiness::Busy;
        *d2.transcript_snapshot_override.lock().unwrap() = Some(
            InteractiveTranscriptSnapshot::unavailable("protocol_integrity_fenced")
                .with_binding(d2.binding()),
        );
        let (tx, rx) = std::sync::mpsc::channel();
        let (go, wait) = std::sync::mpsc::channel();
        d2.on_observe.arm(move || {
            tx.send(()).unwrap();
            wait.recv_timeout(std::time::Duration::from_secs(5))
                .unwrap();
        });
        let path_clone = path.clone();
        let state_clone = state.clone();
        let reader = std::thread::spawn(move || request(&state_clone, "GET", &path_clone, None));
        rx.recv_timeout(std::time::Duration::from_secs(5)).unwrap();
        check(
            request(
                &state,
                "POST",
                &format!("/api/v1/hosted-sessions/{hosted_id}/restart"),
                None,
            ),
            200,
        );
        let d3 = factory.latest_driver();
        assert!(!Arc::ptr_eq(&d2, &d3));
        assert_eq!(d2.binding(), d3.binding());
        let (_, d3_epoch) = state.acp_driver_with_epoch(&hosted_id).unwrap();
        assert_ne!(d3_epoch, d2_epoch);
        go.send(()).unwrap();
        let changed_observe = check(reader.join().unwrap(), 503);
        assert_eq!(changed_observe["code"], "transcript_unavailable");
        assert_eq!(changed_observe["reason"], "unstable_or_unreadable");
        for omitted in [
            "resolved_session_id",
            "acp_session_id",
            "transcript_epoch",
            "is_working",
            "is_busy",
        ] {
            assert!(
                changed_observe.get(omitted).is_none(),
                "mid-observe DriverChangedOrStopped 503 must omit `{omitted}`: {changed_observe}"
            );
        }
        let changed_observe_body = changed_observe.to_string();
        assert!(
            !changed_observe_body.contains(&d2_epoch) && !changed_observe_body.contains(&d3_epoch),
            "mid-observe restart 503 must not leak pre- or post-restart epoch: {changed_observe}"
        );

        // 6. RetiredOrReplaced (HistoryOnly) -> omits identity, transcript_epoch, is_working,
        //    and is_busy on both queue_view and transcript_view.
        check(
            request(
                &state,
                "POST",
                &format!("{SESSIONS}/{hosted_id}/decommission"),
                Some(json!({"mode": "teardown"})),
            ),
            200,
        );
        let retired_q = check(super::queue_view(&state, &record), 200);
        for omitted in ["is_busy", "is_working", "transcript_epoch"] {
            assert!(
                retired_q.get(omitted).is_none(),
                "RetiredOrReplaced queue_view must omit `{omitted}`: {retired_q}"
            );
        }
        let retired = check(
            super::transcript_view(&state, &record, &native_id, None),
            503,
        );
        assert_eq!(retired["code"], "transcript_unavailable");
        assert_eq!(retired["reason"], "source_not_available");
        for omitted in [
            "resolved_session_id",
            "acp_session_id",
            "transcript_epoch",
            "is_working",
            "is_busy",
        ] {
            assert!(
                retired.get(omitted).is_none(),
                "RetiredOrReplaced 503 must omit `{omitted}`: {retired}"
            );
        }
    }

    #[tokio::test]
    async fn acp_bridge_keeps_native_transcript_and_sessions_backwards_compatible() {
        let (home, state, _factory) = antigravity_interactive_fixture();
        let native_conv_id = "native-compat-conv-1";
        let native_logs = home
            .path()
            .join(".gemini/antigravity-cli/brain")
            .join(native_conv_id)
            .join(".system_generated/logs");
        std::fs::create_dir_all(&native_logs).unwrap();
        let native_body = [
            json!({
                "step_index": 0,
                "type": "USER_INPUT",
                "content": "native prompt",
                "created_at": "2027-01-01T00:00:00Z",
            })
            .to_string(),
            json!({
                "step_index": 1,
                "type": "PLANNER_RESPONSE",
                "content": "native reply",
                "created_at": "2027-01-01T00:00:01Z",
            })
            .to_string(),
        ]
        .join("\n");
        std::fs::write(
            native_logs.join("transcript.jsonl"),
            format!("{native_body}\n"),
        )
        .unwrap();
        save_native_successor_route(&state.route_files().primary(), native_conv_id);
        state.discovery_snapshots.invalidate();

        let tx = check(
            request(
                &state,
                "GET",
                &format!("{SESSIONS}/{native_conv_id}/transcript"),
                None,
            ),
            200,
        );
        for forbidden in [
            "transcript_epoch",
            "acp_session_id",
            "transcript_availability",
            "transcript_truncated",
            "transcript_revision",
        ] {
            assert!(
                tx.get(forbidden).is_none(),
                "native transcript must not emit ACP field `{forbidden}`: {tx}"
            );
        }
        let turns = tx["turns"].as_array().unwrap();
        assert_eq!(turns.len(), 2, "{tx}");
        for turn in turns {
            assert!(turn.get("entry_key").is_none(), "native turn: {turn}");
            assert!(turn.get("streaming").is_none(), "native turn: {turn}");
        }

        let sessions = check(request(&state, "GET", SESSIONS, None), 200);
        let native_row = sessions["sessions"]
            .as_array()
            .unwrap()
            .iter()
            .find(|s| s["id"] == native_conv_id)
            .expect("native session row");
        assert_eq!(native_row["session_protocol"], "native");
        assert_eq!(native_row.get("acp_transcript_epoch"), Some(&Value::Null));
        assert!(
            native_row.get("is_working").is_none(),
            "native session row must not gain ACP is_working: {native_row}"
        );
        assert!(
            native_row.get("in_flight_unconfirmed").is_none(),
            "native session row must not gain ACP in_flight_unconfirmed: {native_row}"
        );
    }

    #[tokio::test]
    async fn acp_activity_parity_across_hold_only_busy_active_while_fenced_and_default_fallback() {
        use std::sync::atomic::Ordering;

        use fl_core::vendor_adapter::{AdapterReadiness, InteractiveTranscriptSnapshot};

        let (home, state, factory) = antigravity_interactive_fixture();
        let _ingress = WireIngress::start(&state).unwrap();
        check(
            request(&state, "PUT", SETTINGS, Some(json!({"acp_opt_in": true}))),
            200,
        );
        assert!(matches!(
            spin_up(&state, &home, ANTIGRAVITY_VENDOR).status,
            200 | 201
        ));
        let hosted_id = format!("{ANTIGRAVITY_VENDOR}:acp-test");
        let driver = factory.latest_driver();
        let binding = driver.binding();
        let tx_path = format!("{SESSIONS}/{hosted_id}/transcript");
        let q_path = format!("{SESSIONS}/{hosted_id}/queue");
        *driver.transcript_snapshot_override.lock().unwrap() = Some(
            InteractiveTranscriptSnapshot::available(Vec::new(), false, 0)
                .with_binding(binding.clone()),
        );

        let assert_parity = |label: &str, expected_busy: bool, expected_working: bool| {
            let obs_before = driver.observe_calls.load(Ordering::SeqCst);
            let sessions = check(request(&state, "GET", SESSIONS, None), 200);
            let obs_after_sessions = driver.observe_calls.load(Ordering::SeqCst);
            assert_eq!(obs_after_sessions - obs_before, 1, "{label}: /sessions");
            let row = sessions["sessions"]
                .as_array()
                .unwrap()
                .iter()
                .find(|s| s["id"] == hosted_id)
                .unwrap();

            let q = check(request(&state, "GET", &q_path, None), 200);
            let obs_after_q = driver.observe_calls.load(Ordering::SeqCst);
            assert_eq!(obs_after_q - obs_after_sessions, 1, "{label}: /queue");

            let tx = check(request(&state, "GET", &tx_path, None), 200);
            let obs_after_tx = driver.observe_calls.load(Ordering::SeqCst);
            assert_eq!(obs_after_tx - obs_after_q, 1, "{label}: /transcript");

            for (ep, body) in [("sessions", row), ("queue", &q), ("transcript", &tx)] {
                assert_eq!(body["is_busy"], expected_busy, "{label} {ep}: {body}");
                assert_eq!(body["is_working"], expected_working, "{label} {ep}: {body}");
                assert!(
                    body.get("queue_unavailable").is_none(),
                    "{label} {ep} healthy row must omit queue_unavailable: {body}"
                );
            }
        };

        // 1. Hold-only Busy (`readiness: Busy`, `active_work: Some(false)`) with NO Hub fence ->
        //    is_busy: true, is_working: false across all three projections.
        *driver.readiness.lock().unwrap() = AdapterReadiness::Busy;
        *driver.active_work_override.lock().unwrap() = Some(false);
        assert_parity("hold_only_busy_unfenced", true, false);

        // 2. Default fallback (`active_work: None`) when Busy and unfenced/confirmed ->
        //    is_busy: true, is_working: true.
        *driver.active_work_override.lock().unwrap() = None;
        assert_parity("default_fallback_busy_unfenced", true, true);

        // Latch an S5 uncertain permission fence on the live driver.
        let fence_key = lifecycle::AcpPermissionFenceKey {
            hosted_session_id: hosted_id.clone(),
            vendor_session_id: binding.vendor_session_id.clone().unwrap(),
            agent_id: binding.agent_id.clone(),
            generation: binding.generation,
            turn_id: "turn-act-1".into(),
            permission_id: "perm-act-1".into(),
            attempt_id: "att-act-1".into(),
        };
        {
            let store = state.open_store().unwrap();
            let auth = RegistryAuthorityGuard::acquire(&store, false).unwrap();
            drop(store);
            let dyn_driver: Arc<dyn InteractiveSessionDriver> = driver.clone();
            state
                .latch_acp_uncertain_permission_fence(
                    &auth,
                    &hosted_id,
                    &dyn_driver,
                    fence_key,
                    "allow_once",
                    "fenced-parity",
                    "owner",
                )
                .unwrap();
        }

        // 3. Default fallback (`active_work: None`) when Busy AND fenced ->
        //    is_busy: true, is_working: false.
        *driver.active_work_override.lock().unwrap() = None;
        assert_parity("default_fallback_busy_fenced", true, false);

        // 4. Hold-only Busy (`active_work: Some(false)`) AND fenced ->
        //    is_busy: true, is_working: false.
        *driver.active_work_override.lock().unwrap() = Some(false);
        assert_parity("hold_only_busy_fenced", true, false);

        // 5. Confirmed active work while fenced (`active_work: Some(true)`) ->
        //    is_busy: true, is_working: true.
        *driver.active_work_override.lock().unwrap() = Some(true);
        assert_parity("active_work_while_fenced", true, true);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn jarvis_785_list_must_not_mix_a_epoch_with_b_unconfirmed() {
        let (home, state, factory) = antigravity_interactive_fixture();
        *factory.allow_resume.lock().unwrap() = true;
        let _ingress = WireIngress::start(&state).unwrap();
        check(
            request(&state, "PUT", SETTINGS, Some(json!({"acp_opt_in": true}))),
            200,
        );
        assert!(matches!(
            spin_up(&state, &home, ANTIGRAVITY_VENDOR).status,
            200 | 201
        ));
        let id = format!("{ANTIGRAVITY_VENDOR}:acp-test");
        let d1 = factory.latest_driver();
        let (_, epoch1) = state.acp_driver_with_epoch(&id).unwrap();
        let (entered, rx) = std::sync::mpsc::channel();
        let (go, pause) = std::sync::mpsc::channel();
        *d1.pending_read_gate.lock().unwrap() = Some((entered, pause));
        let state2 = state.clone();
        let reader = std::thread::spawn(move || request(&state2, "GET", SESSIONS, None));
        rx.recv_timeout(std::time::Duration::from_secs(5)).unwrap();
        check(
            request(
                &state,
                "POST",
                &format!("/api/v1/hosted-sessions/{id}/restart"),
                None,
            ),
            200,
        );
        let d2 = factory.latest_driver();
        let (_, epoch2) = state.acp_driver_with_epoch(&id).unwrap();
        assert_ne!(epoch1, epoch2);
        assert!(!Arc::ptr_eq(&d1, &d2));
        assert_eq!(d1.binding(), d2.binding());
        *d2.readiness.lock().unwrap() = fl_core::vendor_adapter::AdapterReadiness::Busy;
        state
            .enqueue_acp_prompt(
                &id,
                &d2.binding(),
                test_acp_prompt_input(ANTIGRAVITY_VENDOR, "only in d2"),
                None,
            )
            .ok()
            .flatten()
            .expect("d2 queued");
        {
            let mut qs = state.prompt_queues.lock().unwrap();
            qs.queues.get_mut(&id).unwrap()[0].mark_unconfirmed();
            qs.active_queue_sends.insert(id.clone());
        }
        go.send(()).unwrap();
        let resp = check(reader.join().unwrap(), 200);
        if let Some(row) = resp["sessions"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["id"] == id)
        {
            assert!(
                !(row["acp_transcript_epoch"] == epoch1 && row["in_flight_unconfirmed"] == true),
                "new uncertainty incorrectly assigned to the prior incarnation: {row}"
            );
        }
    }

    #[tokio::test]
    async fn jarvis_785_list_lost_queue_during_observe() {
        let (home, state, factory) = antigravity_interactive_fixture();
        let _ingress = WireIngress::start(&state).unwrap();
        check(
            request(&state, "PUT", SETTINGS, Some(json!({"acp_opt_in": true}))),
            200,
        );
        assert!(matches!(
            spin_up(&state, &home, ANTIGRAVITY_VENDOR).status,
            200 | 201
        ));
        let id = format!("{ANTIGRAVITY_VENDOR}:acp-test");
        let d = factory.latest_driver();
        assert!(state.prompt_queues.lock().unwrap().checkpoint());
        let blocker = home.path().join("store.fls.operator-queue/write.tmp");
        let state2 = state.clone();
        d.on_observe.arm(move || {
            std::fs::create_dir(&blocker).unwrap();
            assert!(!state2.prompt_queues.lock().unwrap().checkpoint());
        });
        let resp = check(request(&state, "GET", SESSIONS, None), 200);
        assert!(!state.queue_available());
        let tx = check(
            request(&state, "GET", &format!("{SESSIONS}/{id}/transcript"), None),
            503,
        );
        assert_eq!(tx["queue_unavailable"], true);
        assert!(tx.get("in_flight_unconfirmed").is_none());
        let row = resp["sessions"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["id"] == id)
            .unwrap();
        assert_eq!(row["queue_unavailable"], true);
        assert!(
            row.get("is_busy").is_none(),
            "journal lost, is_busy unknown: {row}"
        );
        assert!(
            row.get("is_working").is_none(),
            "journal lost, is_working unknown: {row}"
        );
        assert!(
            row.get("in_flight_unconfirmed").is_none(),
            "journal lost, uncertainty unknown: {row}"
        );
    }

    #[tokio::test]
    async fn jarvis_785_duplicate_source_key_eviction_cannot_reassign_a_to_b() {
        use fl_core::vendor_adapter::{
            InteractiveTranscriptRole as Role, InteractiveTranscriptSnapshot,
        };
        let (home, state, factory) = antigravity_interactive_fixture();
        let _ingress = WireIngress::start(&state).unwrap();
        check(
            request(&state, "PUT", SETTINGS, Some(json!({"acp_opt_in": true}))),
            200,
        );
        assert!(matches!(
            spin_up(&state, &home, ANTIGRAVITY_VENDOR).status,
            200 | 201
        ));
        let id = format!("{ANTIGRAVITY_VENDOR}:acp-test");
        let d = factory.latest_driver();
        let read = |texts: &[&str], rev| {
            let entries = texts
                .iter()
                .map(|text| {
                    let mut t = make_transcript_entry(Role::Assistant, text, None);
                    t.entry_key = Some("repeated".to_string());
                    t
                })
                .collect();
            *d.transcript_snapshot_override.lock().unwrap() = Some(
                InteractiveTranscriptSnapshot::available(entries, rev > 1, rev)
                    .with_binding(d.binding()),
            );
            check(
                request(&state, "GET", &format!("{SESSIONS}/{id}/transcript"), None),
                200,
            )
        };
        let first = read(&["old", "retained"], 1);
        let next = read(&["retained", "new"], 2);
        assert_eq!(first["transcript_epoch"], next["transcript_epoch"]);
        let old = &first["turns"][0]["entry_key"];
        let retained = &next["turns"][0]["entry_key"];
        assert!(
            old.is_null() || retained.is_null() || old != retained,
            "eviction silently reassigned key: {first} => {next}"
        );
    }

    #[tokio::test]
    async fn jarvis_785r_journal_health_across_sessions() {
        let (home, state, factory) = antigravity_interactive_fixture();
        let _ingress = WireIngress::start(&state).unwrap();
        check(
            request(&state, "PUT", SETTINGS, Some(json!({"acp_opt_in": true}))),
            200,
        );
        let mut drivers = Vec::new();
        for name in ["acp-one", "acp-two"] {
            let resp = request(
                &state,
                "POST",
                SPIN_UP,
                Some(json!({
                    "session_protocol": "acp_v1_stdio", "persona": name,
                    "project": "test-project", "role": "assistant", "vendor": ANTIGRAVITY_VENDOR,
                    "cwd": home.path().canonicalize().unwrap(), "posture": "auto"
                })),
            );
            assert!(matches!(resp.status, 200 | 201), "{:?}", resp.json_value());
            drivers.push(factory.latest_driver());
        }
        let mut routes = RouteTable::read_writer_file(&state.route_files().primary())
            .unwrap()
            .unwrap_or_default();
        routes.upsert_explicit(
            "native-peer",
            VendorRoute::Agy {
                conversation_id: "native-conv-1".into(),
                ls_pid: None,
                ls_address: None,
                csrf_token: None,
                agentapi_exe: None,
            },
            crate::stamp::now(),
        );
        routes.save(Some(&state.route_files().primary())).unwrap();

        let listing = check(request(&state, "GET", SESSIONS, None), 200);
        let before_rows = listing["sessions"].as_array().unwrap();
        let native_before = before_rows
            .iter()
            .find(|r| r["id"] == "native-conv-1")
            .expect("native peer row present in baseline listing")
            .clone();
        assert_eq!(native_before["session_protocol"], "native");
        assert!(native_before.get("queue_unavailable").is_none());

        let ids: Vec<String> = before_rows
            .iter()
            .filter(|r| r["acp_transcript_epoch"].is_string())
            .map(|r| r["id"].as_str().unwrap().to_owned())
            .collect();
        assert_eq!(ids.len(), 2);
        let last = &drivers[usize::from(ids[1].ends_with("acp-two"))];
        assert!(state.prompt_queues.lock().unwrap().checkpoint());
        let blocker = home.path().join("store.fls.operator-queue/write.tmp");
        let state2 = state.clone();
        last.on_observe.arm(move || {
            std::fs::create_dir(&blocker).unwrap();
            assert!(!state2.prompt_queues.lock().unwrap().checkpoint());
        });
        let body = check(request(&state, "GET", SESSIONS, None), 200);
        assert!(!state.queue_available());
        let rows = body["sessions"].as_array().unwrap();
        for id in ids.iter().rev() {
            let before_row = before_rows.iter().find(|r| r["id"] == *id).unwrap();
            let row = rows.iter().find(|r| r["id"] == *id).unwrap();
            assert_eq!(
                row["queue_unavailable"], true,
                "stale queue for {id}: {row}"
            );
            assert!(
                row.get("is_busy").is_none(),
                "journal lost, is_busy unknown for {id}: {row}"
            );
            assert!(
                row.get("is_working").is_none(),
                "journal lost, is_working unknown for {id}: {row}"
            );
            assert!(
                row.get("in_flight_unconfirmed").is_none(),
                "journal lost, uncertainty unknown for {id}: {row}"
            );
            assert!(
                row["acp_transcript_epoch"].is_string(),
                "acp_transcript_epoch lost for {id}: {row}"
            );
            assert_eq!(
                row["acp_transcript_epoch"],
                before_row["acp_transcript_epoch"]
            );
            assert_eq!(row["acp_config"], before_row["acp_config"]);
            assert_eq!(
                row["acp_operation_support"],
                before_row["acp_operation_support"]
            );
            assert_eq!(
                row["acp_pending_permissions"],
                before_row["acp_pending_permissions"]
            );
            assert_eq!(
                row["acp_uncertain_permission_fences"],
                before_row["acp_uncertain_permission_fences"]
            );
        }
        let native_after = rows
            .iter()
            .find(|r| r["id"] == "native-conv-1")
            .expect("native peer row present after journal loss");
        assert!(
            native_after.get("queue_unavailable").is_none(),
            "native row must not gain queue_unavailable: {native_after}"
        );
        assert_eq!(
            native_after, &native_before,
            "native row changed across ACP journal loss"
        );
    }
}
