//! Hub API projections and authenticated local handoff for managed sessions.

use std::io;
use std::os::unix::fs::PermissionsExt;
use std::sync::Arc;
use std::time::Duration;

use fl_core::SessionProtocolKind;
use fl_core::vendor_adapter::{
    AdapterIdentityBinding, AdapterReadiness, InteractiveSessionDriver, TurnDeliveryOutcome,
};
use fl_store::registry_authority::RegistryAuthorityGuard;
use fl_wire::hub_managed::{
    HubEnqueueRequest, HubEnqueueResponse, read_enqueue_request, write_enqueue_response,
};
use fl_wire::identity::{RouteTable, VendorRoute, parse_hosted_identity};
use serde_json::{Value, json};

use super::{DiscoveredSessionSummary, HttpResponse, operator_prompt_refusal, queue_unavailable};
use crate::acp_sessions::{production_admitted, record_matches_driver};
use crate::lifecycle::{self, HostedSessionRecord, STATUS_RUNNING};
use crate::{
    DirectPromptInput, DirectQueueRefusal, HubState, QueuedDeliveryState, QueuedOperatorPrompt,
    SavedPromptAttachment,
};

pub(super) fn target<'a>(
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

pub(super) fn active_driver(
    state: &HubState,
    record: &HostedSessionRecord,
) -> Option<Arc<dyn InteractiveSessionDriver>> {
    (record.status == STATUS_RUNNING)
        .then(|| state.acp_driver(&record.session_id))
        .flatten()
        .filter(|driver| record_matches_driver(record, driver.as_ref()))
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
        item["acp_production_admitted"] = json!(false);
        item["operation_support"] = Value::Null;
        item["acp_config"] = Value::Null;
        item["acp_usage"] = Value::Null;
        item["pending_permissions_count"] = json!(0);
        sessions.push(item);
    }
    for record in records {
        let live = active_driver(state, record);
        sessions.push(json!({
            "id": record.session_id,
            "source": if live.is_some() { "route" } else { "hosted" },
            "adapter": record.vendor,
            "persona": record.persona,
            "status": if live.is_some() { "active" } else { &record.status },
            "cwd": record.cwd,
            "model": record.model,
            "thinking_level": record.thinking_level,
            "stop_reason": record.stop_reason,
            "session_protocol": record.session_protocol,
            "acp_session_id": record.acp_session_id,
            "acp_generation": record.acp_generation,
            "acp_production_admitted": production_admitted(None, None),
            "operation_support": live.as_ref().map(|driver| driver.operation_support()),
            "acp_config": live.as_ref().map(|driver| driver.config()),
            "acp_usage": live.as_ref().and_then(|driver| driver.usage_snapshot()),
            "pending_permissions_count": live.as_ref().map_or(0, |driver| driver.pending_permissions().len()),
        }));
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

pub(super) fn queue_view(state: &HubState, record: &HostedSessionRecord) -> HttpResponse {
    let id = &record.session_id;
    if !state.queue_available() {
        return queue_unavailable(id);
    }
    state.schedule_acp_queue_drain(id);
    let queue = state.acp_queue_with_history(id);
    let mut current_items = queue.iter().filter(|item| {
        !item.retired_acp
            && record
                .acp_session_id
                .as_deref()
                .is_some_and(|native_id| item.acp_same_conversation(id, native_id))
    });
    let in_flight_unconfirmed = current_items
        .clone()
        .any(|item| item.delivery_state == QueuedDeliveryState::Unconfirmed);
    let is_sending = current_items.any(|item| item.delivery_state == QueuedDeliveryState::Sending);
    let idle = active_driver(state, record).is_some_and(|driver| {
        matches!(
            driver.observe(&driver.binding(), Duration::from_millis(250)),
            Ok(AdapterReadiness::ReadyIdle)
        )
    });
    HttpResponse::json(
        200,
        json!({
            "session_id": id,
            "queue": queue,
            "queue_epoch": state.queue_epoch,
            "is_busy": !idle || in_flight_unconfirmed || is_sending,
            "in_flight_unconfirmed": in_flight_unconfirmed,
        }),
    )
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
                !matches!(
                    driver.observe(&driver.binding(), Duration::from_millis(250)),
                    Ok(AdapterReadiness::ReadyIdle)
                )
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

pub(super) fn unavailable(id: &str) -> HttpResponse {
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
    let id = &record.session_id;
    let Some(driver) = active_driver(state, record) else {
        return unavailable(id);
    };
    if !driver.operation_support().interrupt.is_supported() {
        return legacy_control_refused("interrupt");
    }
    let Some(turn_id) = driver.active_turn_id() else {
        return HttpResponse::json(
            409,
            json!({"error": "No active ACP turn", "code": "no_active_turn"}),
        );
    };
    let binding = driver.binding();
    let Some(outcome) = with_owned_binding(state, id, |_, active| {
        (*active == binding
            && state
                .acp_driver(id)
                .is_some_and(|current| Arc::ptr_eq(&current, &driver)))
        .then(|| driver.interrupt(&binding, &turn_id, Duration::from_secs(5)))
    }) else {
        return unavailable(id);
    };
    match outcome {
        TurnDeliveryOutcome::Accepted { .. } => {
            let data = json!({
                "session_id": id,
                "interrupted": true,
                "vendor": record.vendor,
                "method": "acp",
                "turn_id": turn_id,
            });
            let mut event = data.clone();
            event["persona"] = json!(record.persona);
            event["reason"] = json!(reason);
            event["by"] = json!(by);
            state.broadcast("sessions", "session.interrupted", event);
            HttpResponse::json(200, data)
        }
        TurnDeliveryOutcome::Rejected { reason } => {
            HttpResponse::json(409, json!({"error": reason, "code": "interrupt_rejected"}))
        }
        TurnDeliveryOutcome::OutcomeUnknown { .. } => HttpResponse::json(
            502,
            json!({"error": "ACP interrupt outcome is unknown", "code": "interrupt_unconfirmed"}),
        ),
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

/// Recheck the durable owner and route and retain shared authority for the operation.
/// The callback runs with the Store released.
fn with_owned_binding<T>(
    state: &HubState,
    session_id: &str,
    operation: impl FnOnce(&HostedSessionRecord, &AdapterIdentityBinding) -> Option<T>,
) -> Option<T> {
    let store = state.open_store().ok()?;
    let _authority = RegistryAuthorityGuard::acquire(&store, false).ok()?;
    let record = lifecycle::get_hosted_session_by_id(&*store, session_id).ok()??;
    let agent = lifecycle::ensure_acp_assignment(&*store, &record).ok()?;
    let driver = active_driver(state, &record)?;
    let binding = driver.binding();
    let socket = state.acp_wire_socket()?;
    let expected = VendorRoute::HubManaged {
        vendor: record.vendor.clone(),
        hosted_id: record.session_id.clone(),
        session_protocol: record.session_protocol,
        hub_socket_path: socket,
        native_session_id: record.acp_session_id.clone()?,
        generation: record.acp_generation?,
    };
    let routes = RouteTable::read_writer_file(&state.route_files().primary()).ok()??;
    let route = routes.get(&record.persona)?;
    if binding.agent_id != agent.id.as_str() || !route.explicit || route.route != expected {
        return None;
    }
    drop(store);
    operation(&record, &binding)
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
    use fl_core::vendor_adapter::Adapter;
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
        state.acp_sessions.registry.register(factory.clone());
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
        assert!(row["acp_config"].is_object());
        assert_eq!(row["pending_permissions_count"], 0);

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
}
