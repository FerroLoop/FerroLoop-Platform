use super::*;
use ferrohost_codex_app_server_client::fake_server::{ServerConn, serve};
use ferrohost_codex_app_server_protocol::{OP_CLOSE, OP_TEXT};
use ferrohost_contracts::AttachOrResumeRequest;
use ferrohost_contracts::interactive::{
    InteractiveResumeMode, InteractiveTranscriptAvailability, InteractiveTranscriptRole,
};
use std::os::unix::net::UnixListener;
use std::sync::mpsc;
use tempfile::TempDir;

mod activity;
mod review_guards;
#[cfg(target_os = "linux")]
mod supervised;

const THREAD: &str = "01234567-89ab-cdef-0123-456789abcdef";
const OTHER: &str = "01234567-89ab-cdef-0123-456789abcdea";
const TEST_WAIT: Duration = Duration::from_secs(2);

fn fixture() -> (TempDir, CodexInteractiveSessionFactory, UnixListener) {
    let temp = tempfile::tempdir().unwrap();
    let socket = temp.path().join(crate::CODEX_CONTROL_SOCKET_REL);
    std::fs::create_dir_all(socket.parent().unwrap()).unwrap();
    let listener = UnixListener::bind(&socket).unwrap();
    let endpoint = VendorDaemonLaunchEvidence {
        config_home: temp.path().to_owned(),
        peer_pid: Some(std::process::id()),
        socket_identity: VendorDaemonLaunchEvidence::socket_identity(&socket),
        socket,
    };
    (
        temp,
        CodexInteractiveSessionFactory::with_attested_endpoint(endpoint),
        listener,
    )
}

fn bind() -> AdapterIdentityBinding {
    AdapterIdentityBinding::new("agent", 7, "host", None)
}

fn launch_request(tmp: &TempDir) -> InteractiveLaunchRequest {
    InteractiveLaunchRequest {
        binding: bind(),
        cwd: tmp.path().to_owned(),
        posture: Posture::Ask,
        sandbox: true,
        binary_override: None,
        system_prompt_append: None,
        extra_env: Vec::new(),
    }
}

fn rpc(c: &mut ServerConn, method: &str) -> Value {
    let request = c.expect_json();
    assert_eq!(request["method"], method, "{request}");
    request
}

fn reply(c: &mut ServerConn, request: &Value, result: Value) {
    c.send_text(&json!({"id":request["id"], "result":result}).to_string());
}

fn ready(c: &mut ServerConn) {
    c.handshake();
    let init = rpc(c, "initialize");
    reply(c, &init, json!({"userAgent":"codex-cli/0.180.0"}));
    rpc(c, "initialized");
}

fn thread(cwd: &Path, id: &str, status: &str) -> Value {
    json!({"id":id,"cwd":cwd,"historyMode":"paginated","status":{"type":status},
        "canAcceptDirectInput":true})
}

fn allocation(cwd: &Path, id: &str) -> Value {
    json!({"thread":thread(cwd,id,"idle"),"cwd":cwd,"approvalPolicy":"on-request",
        "approvalsReviewer":"user","sandbox":{"type":"workspaceWrite","networkAccess":false,
        "excludeSlashTmp":true,"excludeTmpdirEnvVar":true,"writableRoots":[]}})
}

fn read_thread(c: &mut ServerConn, cwd: &Path, status: &str) {
    let request = rpc(c, "thread/read");
    assert_eq!(
        request["params"],
        json!({"threadId":THREAD,"includeTurns":false})
    );
    reply(c, &request, json!({"thread":thread(cwd,THREAD,status)}));
}

fn turns(c: &mut ServerConn, full: bool, rows: Value) {
    let request = rpc(c, "thread/turns/list");
    assert_eq!(request["params"]["threadId"], THREAD);
    assert_eq!(
        request["params"]["itemsView"],
        if full { "full" } else { "notLoaded" }
    );
    reply(c, &request, json!({"data":rows,"nextCursor":null}));
}

fn boot(c: &mut ServerConn, cwd: &Path) {
    ready(c);
    let start = rpc(c, "thread/start");
    assert_eq!(start["params"]["cwd"], cwd.to_str().unwrap());
    assert_eq!(start["params"]["historyMode"], "paginated");
    assert_eq!(start["params"]["approvalPolicy"], "on-request");
    assert_eq!(start["params"]["approvalsReviewer"], "user");
    assert_eq!(start["params"]["sandbox"], "workspace-write");
    reply(c, &start, allocation(cwd, THREAD));
    read_thread(c, cwd, "idle");
    turns(c, true, json!([]));
}

#[test]
fn explicit_launch_attaches_an_exact_thread_without_process_control() {
    let (tmp, factory, listener) = fixture();
    let cwd = tmp.path().to_owned();
    let server = serve(Box::new(listener), move |c| {
        boot(c, &cwd);
        read_thread(c, &cwd, "idle");
        turns(c, false, json!([]));
        assert_eq!(
            c.read_client_frame().unwrap().opcode,
            ferrohost_codex_app_server_protocol::OP_CLOSE
        );
    });
    let session = factory.launch(&launch_request(&tmp), TEST_WAIT).unwrap();
    assert_eq!(session.binding(), bind().with_vendor_session_id(THREAD));
    assert_eq!(
        session.observe(&session.binding(), TEST_WAIT).unwrap(),
        AdapterReadiness::ReadyIdle
    );
    session.close_session(TEST_WAIT).unwrap();
    server.join().unwrap();
}

#[test]
fn exact_resume_mismatch_never_allocates_a_replacement() {
    for mode in [InteractiveResumeMode::Resume, InteractiveResumeMode::Load] {
        let (tmp, factory, listener) = fixture();
        let cwd = tmp.path().to_owned();
        let server = serve(Box::new(listener), move |c| {
            ready(c);
            let resume = rpc(c, "thread/resume");
            assert_eq!(
                resume["params"],
                json!({"threadId":THREAD,"excludeTurns":true})
            );
            reply(c, &resume, allocation(&cwd, OTHER));
            assert!(c.read_client_frame().is_none());
        });
        let request = InteractiveResumeRequest {
            request: AttachOrResumeRequest::new(bind().with_vendor_session_id(THREAD), THREAD),
            cwd: tmp.path().to_owned(),
            posture: Posture::Ask,
            sandbox: true,
            binary_override: None,
            extra_env: Vec::new(),
            mode,
        };
        assert!(factory.resume(&request, TEST_WAIT).is_err());
        server.join().unwrap();
    }
}

#[test]
fn wrong_permission_readback_never_dispatches() {
    let (tmp, factory, listener) = fixture();
    let cwd = tmp.path().to_owned();
    let server = serve(Box::new(listener), move |c| {
        ready(c);
        let start = rpc(c, "thread/start");
        let mut bad = allocation(&cwd, THREAD);
        bad["sandbox"]["networkAccess"] = json!(true);
        reply(c, &start, bad);
        assert!(c.read_client_frame().is_none());
    });
    assert!(factory.launch(&launch_request(&tmp), TEST_WAIT).is_err());
    server.join().unwrap();
}

#[test]
fn timed_out_start_reconciles_without_replaying_and_rejects_stale_generation() {
    let (tmp, factory, listener) = fixture();
    let cwd = tmp.path().to_owned();
    let (received, wait_received) = mpsc::sync_channel(1);
    let (release, wait_release) = mpsc::sync_channel(1);
    let server = serve(Box::new(listener), move |c| {
        boot(c, &cwd);
        read_thread(c, &cwd, "idle");
        turns(c, false, json!([]));
        let start = rpc(c, "turn/start");
        assert_eq!(start["params"]["threadId"], THREAD);
        received.send(()).unwrap();
        wait_release.recv_timeout(TEST_WAIT).unwrap();
        reply(
            c,
            &start,
            json!({"turn":{"id":"turn-one","status":"inProgress"}}),
        );
        assert_eq!(
            c.read_client_frame().unwrap().opcode,
            ferrohost_codex_app_server_protocol::OP_CLOSE
        );
    });
    let session = factory.launch(&launch_request(&tmp), TEST_WAIT).unwrap();
    let binding = session.binding();
    let stale = AdapterIdentityBinding {
        generation: binding.generation + 1,
        ..binding.clone()
    };
    let stale_request = TurnRequest::new(&stale, "same-request").unwrap();
    assert!(matches!(
        session.deliver(stale_request, "user", TEST_WAIT),
        TurnDeliveryOutcome::Rejected { .. }
    ));
    let request = || TurnRequest::new(&binding, "same-request").unwrap();
    assert!(matches!(
        session.deliver(request(), "user", Duration::from_millis(120)),
        TurnDeliveryOutcome::OutcomeUnknown { .. }
    ));
    wait_received.recv_timeout(TEST_WAIT).unwrap();
    assert!(matches!(
        session.deliver(request(), "different text", TEST_WAIT),
        TurnDeliveryOutcome::Rejected { .. }
    ));
    release.send(()).unwrap();
    assert!(
        matches!(session.reconcile(request(), TEST_WAIT), TurnDeliveryOutcome::Accepted { turn_id } if turn_id.as_deref() == Some("turn-one"))
    );
    session.close_session(TEST_WAIT).unwrap();
    server.join().unwrap();
}

fn notice(c: &mut ServerConn, method: &str, params: Value) {
    c.send_text(&json!({"method":method,"params":params}).to_string());
}

fn exact_turn(id: &str, status: &str) -> Value {
    json!({"id":id,"status":status})
}

#[test]
fn concurrent_delivery_writes_one_start() {
    let (tmp, factory, listener) = fixture();
    let cwd = tmp.path().to_owned();
    let (entered, wait_entered) = mpsc::sync_channel(1);
    let (release, wait_release) = mpsc::sync_channel(1);
    let server = serve(Box::new(listener), move |c| {
        boot(c, &cwd);
        read_thread(c, &cwd, "idle");
        turns(c, false, json!([]));
        let request = rpc(c, "turn/start");
        entered.send(()).unwrap();
        wait_release.recv_timeout(TEST_WAIT).unwrap();
        reply(c, &request, json!({"turn":exact_turn("one","inProgress")}));
        assert_eq!(
            c.read_client_frame().unwrap().opcode,
            ferrohost_codex_app_server_protocol::OP_CLOSE
        );
    });
    let session = factory.launch(&launch_request(&tmp), TEST_WAIT).unwrap();
    std::thread::scope(|scope| {
        let first = scope.spawn(|| {
            let binding = session.binding();
            session.deliver(
                TurnRequest::new(&binding, "first").unwrap(),
                "input one",
                TEST_WAIT,
            )
        });
        wait_entered.recv_timeout(TEST_WAIT).unwrap();
        let binding = session.binding();
        let second = session.deliver(
            TurnRequest::new(&binding, "second").unwrap(),
            "input two",
            TEST_WAIT,
        );
        assert!(matches!(second, TurnDeliveryOutcome::Rejected { .. }));
        release.send(()).unwrap();
        assert!(matches!(
            first.join().unwrap(),
            TurnDeliveryOutcome::Accepted { .. }
        ));
    });
    session.close_session(TEST_WAIT).unwrap();
    server.join().unwrap();
}

#[test]
fn known_tool_keeps_idle_thread_blocked_until_exact_item_completion() {
    let (tmp, factory, listener) = fixture();
    let cwd = tmp.path().to_owned();
    let server = serve(Box::new(listener), move |c| {
        boot(c, &cwd);
        read_thread(c, &cwd, "idle");
        turns(c, false, json!([]));
        let start = rpc(c, "turn/start");
        notice(
            c,
            "turn/started",
            json!({"threadId":THREAD,"turn":exact_turn("one","inProgress")}),
        );
        notice(
            c,
            "item/started",
            json!({"threadId":THREAD,"turnId":"one",
            "item":{"type":"commandExecution","id":"tool","status":"inProgress"}}),
        );
        notice(
            c,
            "turn/completed",
            json!({"threadId":THREAD,"turn":exact_turn("one","completed")}),
        );
        reply(c, &start, json!({"turn":exact_turn("one","inProgress")}));
        read_thread(c, &cwd, "idle");
        turns(c, false, json!([exact_turn("one", "completed")]));
        let read = rpc(c, "thread/read");
        notice(
            c,
            "item/completed",
            json!({"threadId":OTHER,"turnId":"one",
            "item":{"type":"commandExecution","id":"tool","status":"completed"}}),
        );
        reply(c, &read, json!({"thread":thread(&cwd,THREAD,"idle")}));
        turns(c, false, json!([exact_turn("one", "completed")]));
        for item in [
            json!({"type":"fileChange","id":"tool","status":"completed"}),
            json!({"type":"commandExecution","id":"tool","status":"inProgress"}),
        ] {
            let read = rpc(c, "thread/read");
            notice(
                c,
                "item/completed",
                json!({"threadId":THREAD,"turnId":"one","item":item}),
            );
            reply(c, &read, json!({"thread":thread(&cwd,THREAD,"idle")}));
            turns(c, false, json!([exact_turn("one", "completed")]));
            read_thread(c, &cwd, "idle");
            turns(c, false, json!([exact_turn("one", "completed")]));
        }
        let read = rpc(c, "thread/read");
        notice(
            c,
            "item/completed",
            json!({"threadId":THREAD,"turnId":"one",
            "item":{"type":"commandExecution","id":"tool","status":"completed"}}),
        );
        reply(c, &read, json!({"thread":thread(&cwd,THREAD,"idle")}));
        turns(c, false, json!([exact_turn("one", "completed")]));
        read_thread(c, &cwd, "idle");
        turns(c, false, json!([exact_turn("one", "completed")]));
        c.read_client_frame().unwrap();
    });
    let session = factory.launch(&launch_request(&tmp), TEST_WAIT).unwrap();
    let binding = session.binding();
    assert!(matches!(
        session.deliver(
            TurnRequest::new(&binding, "req").unwrap(),
            "start",
            TEST_WAIT
        ),
        TurnDeliveryOutcome::Accepted { .. }
    ));
    assert_eq!(
        session.observe(&binding, TEST_WAIT).unwrap(),
        AdapterReadiness::Busy
    );
    assert_eq!(
        session.observe(&binding, TEST_WAIT).unwrap(),
        AdapterReadiness::Busy
    );
    for _ in 0..2 {
        assert_ne!(
            session.observe(&binding, TEST_WAIT).unwrap(),
            AdapterReadiness::ReadyIdle
        );
        assert_eq!(
            session.observe(&binding, TEST_WAIT).unwrap(),
            AdapterReadiness::Busy
        );
    }
    assert_ne!(
        session.observe(&binding, TEST_WAIT).unwrap(),
        AdapterReadiness::ReadyIdle
    );
    assert_eq!(
        session.observe(&binding, TEST_WAIT).unwrap(),
        AdapterReadiness::ReadyIdle
    );
    session.close_session(TEST_WAIT).unwrap();
    server.join().unwrap();
}

fn coalesced_latest_turn(conn: &mut ServerConn, rows: Value, method: &str, params: Value) {
    let latest = rpc(conn, "thread/turns/list");
    assert_eq!(latest["params"]["threadId"], THREAD);
    assert_eq!(latest["params"]["itemsView"], "notLoaded");
    conn.send_text_batch(&[
        &json!({"id":latest["id"],"result":{"data":rows,"nextCursor":null}}).to_string(),
        &json!({"method":method,"params":params}).to_string(),
    ]);
}

#[test]
fn coalesced_running_tool_prevents_start_after_idle_observation() {
    let (tmp, factory, listener) = fixture();
    let cwd = tmp.path().to_owned();
    let server = serve(Box::new(listener), move |conn| {
        boot(conn, &cwd);
        read_thread(conn, &cwd, "idle");
        coalesced_latest_turn(
            conn,
            json!([exact_turn("one", "completed")]),
            "item/started",
            json!({"threadId":THREAD,"turnId":"one",
                "item":{"type":"commandExecution","id":"tool","status":"inProgress"}}),
        );
        assert_eq!(conn.read_client_frame().unwrap().opcode, OP_CLOSE);
    });
    let session = factory.launch(&launch_request(&tmp), TEST_WAIT).unwrap();
    let binding = session.binding();
    let outcome = session.deliver(
        TurnRequest::new(&binding, "req").unwrap(),
        "start",
        TEST_WAIT,
    );
    assert!(matches!(outcome, TurnDeliveryOutcome::Rejected { .. }));
    session.close_session(TEST_WAIT).unwrap();
    server.join().unwrap();
}

#[test]
fn coalesced_partial_frame_blocks_start_until_evidence_can_be_classified() {
    let (tmp, factory, listener) = fixture();
    let cwd = tmp.path().to_owned();
    let server = serve(Box::new(listener), move |conn| {
        boot(conn, &cwd);
        read_thread(conn, &cwd, "idle");
        let latest = rpc(conn, "thread/turns/list");
        let reply = json!({"id":latest["id"],"result":{"data":[],"nextCursor":null}}).to_string();
        assert!(reply.len() < 126);
        let mut bytes = vec![0x80 | OP_TEXT, reply.len() as u8];
        bytes.extend_from_slice(reply.as_bytes());
        bytes.push(0x80 | OP_TEXT);
        conn.write_raw(&bytes);
        assert_eq!(conn.read_client_frame().unwrap().opcode, OP_CLOSE);
    });
    let session = factory.launch(&launch_request(&tmp), TEST_WAIT).unwrap();
    let binding = session.binding();
    let outcome = session.deliver(
        TurnRequest::new(&binding, "req").unwrap(),
        "start",
        TEST_WAIT,
    );
    assert!(matches!(outcome, TurnDeliveryOutcome::Rejected { .. }));
    session.close_session(TEST_WAIT).unwrap();
    server.join().unwrap();
}

#[test]
fn coalesced_turn_completion_prevents_interrupt_after_active_observation() {
    let (tmp, factory, listener) = fixture();
    let cwd = tmp.path().to_owned();
    let server = serve(Box::new(listener), move |conn| {
        boot(conn, &cwd);
        read_thread(conn, &cwd, "active");
        coalesced_latest_turn(
            conn,
            json!([exact_turn("one", "inProgress")]),
            "turn/completed",
            json!({"threadId":THREAD,"turn":exact_turn("one","completed")}),
        );
        assert_eq!(conn.read_client_frame().unwrap().opcode, OP_CLOSE);
    });
    let session = factory.launch(&launch_request(&tmp), TEST_WAIT).unwrap();
    let outcome = session.interrupt(&session.binding(), "one", TEST_WAIT);
    assert!(matches!(outcome, TurnDeliveryOutcome::Rejected { .. }));
    session.close_session(TEST_WAIT).unwrap();
    server.join().unwrap();
}

#[test]
fn coalesced_withdrawal_prevents_permission_response() {
    use ferrohost_contracts::interactive::{PendingPermission, PermissionDecision};

    let (tmp, factory, listener) = fixture();
    let cwd = tmp.path().to_owned();
    let server = serve(Box::new(listener), move |conn| {
        boot(conn, &cwd);
        read_thread(conn, &cwd, "idle");
        turns(conn, false, json!([]));
        let start = rpc(conn, "turn/start");
        notice(
            conn,
            "turn/started",
            json!({"threadId":THREAD,"turn":exact_turn("one","inProgress")}),
        );
        conn.send_text(
            &json!({"id":7,"method":"item/commandExecution/requestApproval",
                "params":{"threadId":THREAD,"turnId":"one","itemId":"tool",
                    "availableDecisions":["accept","decline"]}})
            .to_string(),
        );
        reply(conn, &start, json!({"turn":exact_turn("one","inProgress")}));
        read_thread(conn, &cwd, "active");
        coalesced_latest_turn(
            conn,
            json!([exact_turn("one", "inProgress")]),
            "serverRequest/resolved",
            json!({"threadId":THREAD,"requestId":7}),
        );
        assert_eq!(conn.read_client_frame().unwrap().opcode, OP_CLOSE);
    });
    let session = factory.launch(&launch_request(&tmp), TEST_WAIT).unwrap();
    let binding = session.binding();
    let outcome = session.deliver(
        TurnRequest::new(&binding, "req").unwrap(),
        "start",
        TEST_WAIT,
    );
    assert!(matches!(outcome, TurnDeliveryOutcome::Accepted { .. }));
    let pending = session.pending_permissions();
    let request = &pending.first().unwrap().request;
    let response = PendingPermission::new(request.clone())
        .unwrap()
        .decide(request, PermissionDecision::AllowOnce)
        .unwrap();
    let result = session.respond_with_disposition(response, TEST_WAIT);
    assert!(matches!(
        result.outcome,
        TurnDeliveryOutcome::Rejected { .. }
    ));
    assert_eq!(
        result.write_disposition,
        PermissionWriteDisposition::ProvedZeroBytesWritten
    );
    session.close_session(TEST_WAIT).unwrap();
    server.join().unwrap();
}

#[test]
fn interrupt_never_writes_for_pre_id_stale_or_repeated_targets() {
    let (tmp, factory, listener) = fixture();
    let cwd = tmp.path().to_owned();
    let server = serve(Box::new(listener), move |c| {
        boot(c, &cwd);
        for attempt in 0..3 {
            read_thread(c, &cwd, "active");
            turns(c, false, json!([exact_turn("one", "inProgress")]));
            if attempt == 1 {
                let interrupt = rpc(c, "turn/interrupt");
                assert_eq!(
                    interrupt["params"],
                    json!({"threadId":THREAD,"turnId":"one"})
                );
                reply(c, &interrupt, json!({}));
            }
        }
        read_thread(c, &cwd, "active");
        turns(c, false, json!([exact_turn("one", "inProgress")]));
        c.read_client_frame().unwrap();
    });
    let session = factory.launch(&launch_request(&tmp), TEST_WAIT).unwrap();
    let binding = session.binding();
    assert!(matches!(
        session.interrupt_target(
            &binding,
            &ActiveInterruptTarget::InFlightRequestId("local".into()),
            TEST_WAIT
        ),
        TurnDeliveryOutcome::Rejected { .. }
    ));
    assert!(matches!(
        session.interrupt(&binding, "old", TEST_WAIT),
        TurnDeliveryOutcome::Rejected { .. }
    ));
    assert!(matches!(
        session.interrupt(&binding, "one", TEST_WAIT),
        TurnDeliveryOutcome::Accepted { .. }
    ));
    assert!(matches!(
        session.interrupt(&binding, "one", TEST_WAIT),
        TurnDeliveryOutcome::Rejected { .. }
    ));
    assert_eq!(
        session.observe(&binding, TEST_WAIT).unwrap(),
        AdapterReadiness::Busy
    );
    session.close_session(TEST_WAIT).unwrap();
    server.join().unwrap();
}

#[test]
fn typed_permission_responses_are_one_shot_and_usage_is_thread_scoped() {
    use ferrohost_contracts::interactive::{
        PendingPermission, PermissionDecision, PermissionRequest,
    };

    let (tmp, factory, listener) = fixture();
    let cwd = tmp.path().to_owned();
    let server = serve(Box::new(listener), move |c| {
        boot(c, &cwd);
        read_thread(c, &cwd, "idle");
        turns(c, false, json!([]));
        let start = rpc(c, "turn/start");
        notice(
            c,
            "turn/started",
            json!({"threadId":THREAD,"turn":exact_turn("one","inProgress")}),
        );
        for (id, item) in [(json!(7), "int-item"), (json!("7"), "string-item")] {
            c.send_text(
                &json!({"id":id,"method":"item/commandExecution/requestApproval",
                "params":{"threadId":THREAD,"turnId":"one","itemId":item,
                    "availableDecisions":["accept","decline","acceptForSession"]}})
                .to_string(),
            );
        }
        notice(
            c,
            "thread/tokenUsage/updated",
            json!({"threadId":THREAD,"turnId":"one",
            "tokenUsage":{"total":{"totalTokens":13,"cachedInputTokens":3},"modelContextWindow":500}}),
        );
        notice(
            c,
            "thread/tokenUsage/updated",
            json!({"threadId":OTHER,"turnId":"one",
            "tokenUsage":{"total":{"totalTokens":30}}}),
        );
        notice(
            c,
            "thread/tokenUsage/updated",
            json!({"threadId":THREAD,"turnId":"old",
            "tokenUsage":{"total":{"totalTokens":20}}}),
        );
        reply(c, &start, json!({"turn":exact_turn("one","inProgress")}));
        for (id, decision) in [(json!(7), "accept"), (json!("7"), "decline")] {
            read_thread(c, &cwd, "active");
            turns(c, false, json!([exact_turn("one", "inProgress")]));
            assert_eq!(
                c.expect_json(),
                json!({"id":id,"result":{"decision":decision}})
            );
        }
        notice(
            c,
            "serverRequest/resolved",
            json!({"threadId":THREAD,"requestId":7}),
        );
        notice(
            c,
            "serverRequest/resolved",
            json!({"threadId":THREAD,"requestId":"7"}),
        );
        read_thread(c, &cwd, "active");
        turns(c, false, json!([exact_turn("one", "inProgress")]));
        c.read_client_frame().unwrap();
    });
    let session = factory.launch(&launch_request(&tmp), TEST_WAIT).unwrap();
    let binding = session.binding();
    assert!(matches!(
        session.deliver(
            TurnRequest::new(&binding, "request").unwrap(),
            "input",
            TEST_WAIT
        ),
        TurnDeliveryOutcome::Accepted { .. }
    ));
    let usage = session.usage_snapshot().unwrap();
    assert_eq!(usage.total_tokens, Some(13));
    assert_eq!(usage.cached_read_tokens, Some(3));
    assert_eq!(usage.cached_write_tokens, None);
    assert_eq!(usage.input_tokens, None);
    let permissions = session.pending_permissions();
    assert_eq!(permissions.len(), 2);
    let int = &permissions
        .iter()
        .find(|item| item.tool_call_id == "int-item")
        .unwrap()
        .request;
    let string = &permissions
        .iter()
        .find(|item| item.tool_call_id == "string-item")
        .unwrap()
        .request;
    assert_ne!(int.request_id, string.request_id);
    let response = |req: &PermissionRequest, decision| {
        PendingPermission::new(req.clone())
            .unwrap()
            .decide(req, decision)
            .unwrap()
    };
    for (request, decision) in [
        (int, PermissionDecision::AllowOnce),
        (string, PermissionDecision::Deny),
    ] {
        let result = session.respond_with_disposition(response(request, decision), TEST_WAIT);
        assert_eq!(
            result.write_disposition,
            PermissionWriteDisposition::WrittenOrUnknown
        );
        assert!(matches!(
            result.outcome,
            TurnDeliveryOutcome::OutcomeUnknown { .. }
        ));
        let duplicate = session.respond_with_disposition(response(request, decision), TEST_WAIT);
        assert_eq!(
            duplicate.write_disposition,
            PermissionWriteDisposition::WrittenOrUnknown
        );
        assert!(matches!(
            duplicate.outcome,
            TurnDeliveryOutcome::OutcomeUnknown { .. }
        ));
    }
    let _ = session.observe(&binding, TEST_WAIT);
    assert!(session.pending_permissions().is_empty());
    session.close_session(TEST_WAIT).unwrap();
    server.join().unwrap();
}

#[test]
fn verified_empty_transcript_is_bound_and_contention_is_unavailable() {
    let (tmp, factory, listener) = fixture();
    let cwd = tmp.path().to_owned();
    let server = serve(Box::new(listener), move |c| {
        boot(c, &cwd);
        assert_eq!(c.read_client_frame().unwrap().opcode, OP_CLOSE);
    });

    let request = launch_request(&tmp);
    let permissions = interactive_permissions(request.posture, request.sandbox).unwrap();
    let concrete = Arc::new(
        factory
            .open(&request.binding, &request.cwd, permissions, None, TEST_WAIT)
            .unwrap(),
    );
    let driver: Arc<dyn InteractiveSessionDriver> = concrete.clone();
    let binding = driver.binding();
    let empty = driver.transcript_snapshot();
    assert_eq!(
        empty.availability,
        InteractiveTranscriptAvailability::Available
    );
    assert_eq!(empty.binding.as_ref(), Some(&binding));
    assert!(empty.entries.is_empty());
    assert_eq!(empty.unavailable_reason, None);
    assert!(!empty.truncated);

    let held = concrete.state.lock().unwrap();
    let unavailable = driver.transcript_snapshot();
    assert_eq!(
        unavailable.availability,
        InteractiveTranscriptAvailability::Unavailable
    );
    assert_eq!(unavailable.binding.as_ref(), Some(&binding));
    assert_eq!(
        unavailable.unavailable_reason.as_deref(),
        Some("unstable_or_unreadable")
    );
    assert!(unavailable.entries.is_empty());
    drop(held);
    assert_eq!(driver.transcript_snapshot(), empty);

    driver.close_session(TEST_WAIT).unwrap();
    server.join().unwrap();
}

#[test]
fn transcript_bootstrap_is_exact_paginated_and_omits_unverified_user_items() {
    let (tmp, factory, listener) = fixture();
    let cwd = tmp.path().to_owned();
    let server = serve(Box::new(listener), move |c| {
        ready(c);
        let start = rpc(c, "thread/start");
        reply(c, &start, allocation(&cwd, THREAD));
        read_thread(c, &cwd, "idle");
        let first = rpc(c, "thread/turns/list");
        assert_eq!(first["params"]["threadId"], THREAD);
        assert_eq!(first["params"]["itemsView"], "full");
        reply(
            c,
            &first,
            json!({"data":[{"id":"turn-2","status":"completed","itemsView":"full",
            "items":[{"type":"agentMessage","id":"a2","text":"second"},
                {"type":"reasoning","id":"r2","text":"PRIVATE"},
                {"type":"userMessage","id":"u2","content":[{"type":"text","text":"UNATTESTED"}]}]}],
            "nextCursor":"opaque"}),
        );
        let second = rpc(c, "thread/turns/list");
        assert_eq!(second["params"]["cursor"], "opaque");
        assert_eq!(second["params"]["threadId"], THREAD);
        reply(
            c,
            &second,
            json!({"data":[{"id":"turn-1","status":"completed","itemsView":"full",
            "items":[{"type":"agentMessage","id":"a1","text":"first","startedAtMs":0}]}],
            "nextCursor":null}),
        );
        c.read_client_frame().unwrap();
    });
    let session = factory.launch(&launch_request(&tmp), TEST_WAIT).unwrap();
    let snapshot = session.transcript_snapshot();
    let contents: Vec<_> = snapshot
        .entries
        .iter()
        .map(|entry| entry.content.as_str())
        .collect();
    assert_eq!(contents, ["first", "second"]);
    assert_eq!(
        snapshot.availability,
        InteractiveTranscriptAvailability::Partial
    );
    assert_eq!(snapshot.binding, Some(session.binding()));
    assert_eq!(snapshot.unavailable_reason, None);
    assert!(snapshot.revision > 0);
    assert!(!snapshot.truncated);
    let first = &snapshot.entries[0];
    assert_eq!(first.role, InteractiveTranscriptRole::Assistant);
    assert_eq!(first.turn_id.as_deref(), Some("turn-1"));
    assert_eq!(first.message_id.as_deref(), Some("a1"));
    assert!(first.entry_key.as_ref().is_some_and(|key| !key.is_empty()));
    assert_eq!(first.client_request_id, None);
    assert_eq!(
        first.created_at.as_deref(),
        Some("1970-01-01T00:00:00.000Z")
    );
    assert_eq!(snapshot.entries[1].created_at, None);
    assert!(!first.streaming);
    assert_eq!(session.transcript_snapshot(), snapshot);
    session.close_session(TEST_WAIT).unwrap();
    server.join().unwrap();
}

#[test]
fn both_resume_modes_seed_history_without_dispatching_a_cold_request() {
    for mode in [InteractiveResumeMode::Resume, InteractiveResumeMode::Load] {
        let (tmp, factory, listener) = fixture();
        let cwd = tmp.path().to_owned();
        let server = serve(Box::new(listener), move |c| {
            ready(c);
            let resume = rpc(c, "thread/resume");
            assert_eq!(
                resume["params"],
                json!({"threadId":THREAD,"excludeTurns":true})
            );
            reply(c, &resume, allocation(&cwd, THREAD));
            read_thread(c, &cwd, "idle");
            turns(
                c,
                true,
                json!([{
                    "id":"old","status":"completed","itemsView":"full","items":[
                        {"type":"commandExecution","id":"still-running","status":"inProgress"}
                    ]
                }]),
            );
            read_thread(c, &cwd, "idle");
            turns(c, false, json!([exact_turn("old", "completed")]));
            assert_eq!(
                c.read_client_frame().unwrap().opcode,
                ferrohost_codex_app_server_protocol::OP_CLOSE
            );
        });
        let binding = bind().with_vendor_session_id(THREAD);
        let request = InteractiveResumeRequest {
            request: AttachOrResumeRequest::new(binding.clone(), THREAD),
            cwd: tmp.path().to_owned(),
            posture: Posture::Ask,
            sandbox: true,
            binary_override: None,
            extra_env: Vec::new(),
            mode,
        };
        let session = factory.resume(&request, TEST_WAIT).unwrap();
        assert_eq!(session.binding(), binding);
        assert!(matches!(
            session.reconcile(
                TurnRequest::new(&binding, "cold-request").unwrap(),
                TEST_WAIT
            ),
            TurnDeliveryOutcome::OutcomeUnknown { .. }
        ));
        assert_eq!(
            session.observe(&binding, TEST_WAIT).unwrap(),
            AdapterReadiness::Busy
        );
        session.close_session(TEST_WAIT).unwrap();
        server.join().unwrap();
    }
}

#[test]
fn observers_intake_unsolicited_events_after_start_acknowledgement_and_detect_disconnect() {
    let (tmp, factory, listener) = fixture();
    let cwd = tmp.path().to_owned();
    let (publish, await_publish) = mpsc::sync_channel(1);
    let (published, await_published) = mpsc::sync_channel(1);
    let (disconnect, await_disconnect) = mpsc::sync_channel(1);
    let (closed, await_closed) = mpsc::sync_channel(1);
    let server = serve(Box::new(listener), move |c| {
        boot(c, &cwd);
        read_thread(c, &cwd, "idle");
        turns(c, false, json!([]));
        let start = rpc(c, "turn/start");
        reply(c, &start, json!({"turn":exact_turn("one","inProgress")}));
        await_publish.recv_timeout(TEST_WAIT).unwrap();
        c.send_text(
            &json!({"id":7,"method":"item/commandExecution/requestApproval",
            "params":{"threadId":THREAD,"turnId":"one","itemId":"tool",
                "availableDecisions":["accept","decline"]}})
            .to_string(),
        );
        notice(
            c,
            "thread/tokenUsage/updated",
            json!({"threadId":THREAD,"turnId":"one",
                "tokenUsage":{"total":{"totalTokens":13}}}),
        );
        notice(
            c,
            "item/completed",
            json!({"threadId":THREAD,"turnId":"one",
                "item":{"id":"message","type":"agentMessage","text":"unsolicited"}}),
        );
        published.send(()).unwrap();
        await_disconnect.recv_timeout(TEST_WAIT).unwrap();
        c.send_frame(
            true,
            ferrohost_codex_app_server_protocol::OP_CLOSE,
            &1000u16.to_be_bytes(),
        );
        closed.send(()).unwrap();
        assert!(
            c.read_client_frame().is_none(),
            "the read surfaces must not send RPCs"
        );
    });
    let session = factory.launch(&launch_request(&tmp), TEST_WAIT).unwrap();
    let binding = session.binding();
    assert!(matches!(
        session.deliver(
            TurnRequest::new(&binding, "request").unwrap(),
            "input",
            TEST_WAIT
        ),
        TurnDeliveryOutcome::Accepted { .. }
    ));
    publish.send(()).unwrap();
    await_published.recv_timeout(TEST_WAIT).unwrap();
    let snapshot = session.transcript_snapshot();
    assert_eq!(snapshot.entries[0].content, "input");
    assert_eq!(snapshot.entries[1].content, "unsolicited");
    assert_eq!(
        snapshot.availability,
        InteractiveTranscriptAvailability::Available
    );
    assert_eq!(snapshot.binding.as_ref(), Some(&binding));
    assert_eq!(session.pending_permissions().len(), 1);
    assert_eq!(session.usage_snapshot().unwrap().total_tokens, Some(13));
    disconnect.send(()).unwrap();
    await_closed.recv_timeout(TEST_WAIT).unwrap();

    let disconnected = session.transcript_snapshot();
    assert_eq!(
        disconnected.availability,
        InteractiveTranscriptAvailability::Partial
    );
    assert_eq!(disconnected.binding.as_ref(), Some(&binding));
    assert!(disconnected.revision > snapshot.revision);
    assert_eq!(disconnected.entries, snapshot.entries);
    assert!(session.pending_permissions().is_empty());
    assert!(session.usage_snapshot().is_none());
    server.join().unwrap();
}

#[test]
fn cold_resume_refuses_incomplete_or_unattested_control_history() {
    let candidates = [
        json!({"error":{"code":-32601,"message":"history denied"}}),
        json!({"result":{"threadId":OTHER,"data":[],"nextCursor":null}}),
        json!({"result":{"data":[{
            "id":"unknown","status":"completed","itemsView":"notLoaded"
        }],"nextCursor":null}}),
        json!({"result":{"data":[{
            "id":"unknown","status":"completed","itemsView":"full",
            "items":[{"id":"tool","type":"commandExecution","status":"unproven"}]
        }],"nextCursor":null}}),
        json!({"result":{"data":[],"nextCursor": "repeated"}}),
    ];
    for history in candidates {
        let (tmp, factory, listener) = fixture();
        let cwd = tmp.path().to_owned();
        let server = serve(Box::new(listener), move |c| {
            ready(c);
            let resume = rpc(c, "thread/resume");
            reply(c, &resume, allocation(&cwd, THREAD));
            read_thread(c, &cwd, "idle");
            let request = rpc(c, "thread/turns/list");
            let mut envelope = history;
            envelope["id"] = request["id"].clone();
            c.send_text(&envelope.to_string());
            if envelope["result"]["nextCursor"] == "repeated" {
                let next = rpc(c, "thread/turns/list");
                assert_eq!(next["params"]["cursor"], "repeated");
                envelope["id"] = next["id"].clone();
                c.send_text(&envelope.to_string());
            }
            assert!(c.read_client_frame().is_none());
        });
        let request = InteractiveResumeRequest {
            request: AttachOrResumeRequest::new(bind().with_vendor_session_id(THREAD), THREAD),
            cwd: tmp.path().to_owned(),
            posture: Posture::Ask,
            sandbox: true,
            binary_override: None,
            extra_env: Vec::new(),
            mode: InteractiveResumeMode::Load,
        };
        assert!(factory.resume(&request, TEST_WAIT).is_err());
        server.join().unwrap();
    }
}

#[test]
fn late_observation_replies_do_not_accumulate_transport_slots() {
    let (tmp, factory, listener) = fixture();
    let cwd = tmp.path().to_owned();
    let (release, await_release) = mpsc::sync_channel(1);
    let (released, await_released) = mpsc::sync_channel(1);
    let server = serve(Box::new(listener), move |c| {
        boot(c, &cwd);
        for _ in 0..20 {
            let request = rpc(c, "thread/read");
            await_release.recv_timeout(TEST_WAIT).unwrap();
            reply(c, &request, json!({"thread":thread(&cwd,THREAD,"idle")}));
            released.send(()).unwrap();
        }
        read_thread(c, &cwd, "idle");
        turns(c, false, json!([]));
        let start = rpc(c, "turn/start");
        reply(c, &start, json!({"turn":exact_turn("one","inProgress")}));
        assert_eq!(
            c.read_client_frame().unwrap().opcode,
            ferrohost_codex_app_server_protocol::OP_CLOSE
        );
    });
    let request = launch_request(&tmp);
    let permissions = interactive_permissions(request.posture, request.sandbox).unwrap();
    let session = factory
        .open(&request.binding, &request.cwd, permissions, None, TEST_WAIT)
        .unwrap();
    for _ in 0..20 {
        let result = session.read_rpc(
            "thread/read",
            read_params(THREAD),
            Instant::now() + Duration::from_millis(25),
        );
        assert!(result.is_err());
        release.send(()).unwrap();
        await_released.recv_timeout(TEST_WAIT).unwrap();
        assert!(session.pending_permissions().is_empty());
    }
    let binding = session.binding();
    assert!(matches!(
        session.deliver(
            TurnRequest::new(&binding, "request").unwrap(),
            "input",
            TEST_WAIT
        ),
        TurnDeliveryOutcome::Accepted { .. }
    ));
    session.close_session(TEST_WAIT).unwrap();
    server.join().unwrap();
}

#[test]
fn a_native_turn_id_cannot_acknowledge_two_distinct_requests() {
    let (tmp, factory, listener) = fixture();
    let cwd = tmp.path().to_owned();
    let server = serve(Box::new(listener), move |c| {
        boot(c, &cwd);
        read_thread(c, &cwd, "idle");
        turns(c, false, json!([]));
        let first = rpc(c, "turn/start");
        notice(
            c,
            "turn/completed",
            json!({"threadId":THREAD,"turn":exact_turn("one","completed")}),
        );
        reply(c, &first, json!({"turn":exact_turn("one","completed")}));
        read_thread(c, &cwd, "idle");
        turns(c, false, json!([exact_turn("one", "completed")]));
        let second = rpc(c, "turn/start");
        reply(c, &second, json!({"turn":exact_turn("one","inProgress")}));
        assert_eq!(
            c.read_client_frame().unwrap().opcode,
            ferrohost_codex_app_server_protocol::OP_CLOSE
        );
    });
    let session = factory.launch(&launch_request(&tmp), TEST_WAIT).unwrap();
    let binding = session.binding();
    let first = TurnRequest::new(&binding, "first").unwrap();
    let second = TurnRequest::new(&binding, "second").unwrap();
    assert!(matches!(
        session.deliver(first, "input", TEST_WAIT),
        TurnDeliveryOutcome::Accepted { turn_id } if turn_id.as_deref() == Some("one")
    ));
    assert!(matches!(
        session.deliver(second, "another input", TEST_WAIT),
        TurnDeliveryOutcome::OutcomeUnknown { .. }
    ));
    assert!(session.active_interrupt_target().is_none());
    session.close_session(TEST_WAIT).unwrap();
    server.join().unwrap();
}

#[test]
fn missing_transient_replies_explicitly_close_the_connection() {
    let (tmp, factory, listener) = fixture();
    let cwd = tmp.path().to_owned();
    let server = serve(Box::new(listener), move |c| {
        boot(c, &cwd);
        while let Some(frame) = c.read_client_frame() {
            assert_eq!(frame.json()["method"], "thread/read");
        }
    });
    let request = launch_request(&tmp);
    let permissions = interactive_permissions(request.posture, request.sandbox).unwrap();
    let session = factory
        .open(&request.binding, &request.cwd, permissions, None, TEST_WAIT)
        .unwrap();
    for _ in 0..16 {
        let result = session.read_rpc(
            "thread/read",
            read_params(THREAD),
            Instant::now() + Duration::from_millis(25),
        );
        assert!(result.is_err());
    }
    let binding = session.binding();
    assert!(matches!(
        session.deliver(
            TurnRequest::new(&binding, "request").unwrap(),
            "input",
            TEST_WAIT
        ),
        TurnDeliveryOutcome::Rejected { .. }
    ));
    assert!(!session.state.lock().unwrap().conn.is_open());
    let trace = server.join().unwrap();
    let observation_count = trace
        .iter()
        .filter(|frame| frame.json()["method"] == "thread/read")
        .count();
    assert!((2..17).contains(&observation_count));
}

#[test]
fn an_observed_native_turn_cannot_acknowledge_a_new_request() {
    let (tmp, factory, listener) = fixture();
    let cwd = tmp.path().to_owned();
    let server = serve(Box::new(listener), move |c| {
        boot(c, &cwd);
        read_thread(c, &cwd, "idle");
        turns(c, false, json!([exact_turn("preexisting", "completed")]));
        let start = rpc(c, "turn/start");
        reply(
            c,
            &start,
            json!({"turn":exact_turn("preexisting","completed")}),
        );
        assert_eq!(
            c.read_client_frame().unwrap().opcode,
            ferrohost_codex_app_server_protocol::OP_CLOSE
        );
    });
    let session = factory.launch(&launch_request(&tmp), TEST_WAIT).unwrap();
    let binding = session.binding();
    assert!(matches!(
        session.deliver(
            TurnRequest::new(&binding, "request").unwrap(),
            "input",
            TEST_WAIT
        ),
        TurnDeliveryOutcome::OutcomeUnknown { .. }
    ));
    assert!(session.active_interrupt_target().is_none());
    session.close_session(TEST_WAIT).unwrap();
    server.join().unwrap();
}

#[path = "transcript_tests.rs"]
mod transcript_tests;
