use super::*;
use ferrohost_codex_app_server_protocol::{OP_PING, OP_PONG};
use ferrohost_contracts::interactive::{PendingPermission, PermissionDecision};

fn assert_unavailable(session: &dyn InteractiveSessionDriver, reason: &str) {
    let snapshot = session.transcript_snapshot();
    assert_eq!(snapshot.binding.as_ref(), Some(&session.binding()));
    assert_eq!(
        snapshot.availability,
        InteractiveTranscriptAvailability::Unavailable
    );
    assert_eq!(snapshot.unavailable_reason.as_deref(), Some(reason));
    assert!(snapshot.entries.is_empty());
}

fn assistant_item(c: &mut ServerConn) {
    notice(
        c,
        "item/completed",
        json!({"threadId":THREAD,"turnId":"one",
            "item":{"id":"message","type":"agentMessage","text":"retained public reply"}}),
    );
}

#[test]
fn transcript_distinguishes_explicit_close_from_retained_transport_history() {
    let (tmp, factory, listener) = fixture();
    let cwd = tmp.path().to_owned();
    let (published, await_publication) = mpsc::sync_channel(1);
    let server = serve(Box::new(listener), move |c| {
        boot(c, &cwd);
        assistant_item(c);
        published.send(()).unwrap();
        assert_eq!(c.read_client_frame().unwrap().opcode, OP_CLOSE);
    });
    let session = factory.launch(&launch_request(&tmp), TEST_WAIT).unwrap();
    await_publication.recv_timeout(TEST_WAIT).unwrap();
    assert_eq!(session.transcript_snapshot().entries.len(), 1);
    session.close_session(TEST_WAIT).unwrap();
    assert_unavailable(session.as_ref(), "source_not_available");
    server.join().unwrap();
}

#[test]
fn transcript_withholds_entries_when_a_protocol_violation_fences_the_state() {
    for fence_before_snapshot in [false, true] {
        let (tmp, factory, listener) = fixture();
        let cwd = tmp.path().to_owned();
        let (publish, await_publish) = mpsc::sync_channel(1);
        let (published, await_publication) = mpsc::sync_channel(1);
        let (fence, await_fence) = mpsc::sync_channel(1);
        let (fenced, await_notice) = mpsc::sync_channel(1);
        let server = serve(Box::new(listener), move |c| {
            boot(c, &cwd);
            await_publish.recv_timeout(TEST_WAIT).unwrap();
            assistant_item(c);
            published.send(()).unwrap();
            await_fence.recv_timeout(TEST_WAIT).unwrap();
            notice(c, "turn/started", json!({"threadId":THREAD,"turn":{}}));
            fenced.send(()).unwrap();
            assert_eq!(c.read_client_frame().unwrap().opcode, OP_CLOSE);
        });

        let session = factory.launch(&launch_request(&tmp), TEST_WAIT).unwrap();
        publish.send(()).unwrap();
        await_publication.recv_timeout(TEST_WAIT).unwrap();
        assert_eq!(session.transcript_snapshot().entries.len(), 1);
        fence.send(()).unwrap();
        await_notice.recv_timeout(TEST_WAIT).unwrap();
        if fence_before_snapshot {
            let _ = session.active_interrupt_target();
        }
        assert_unavailable(session.as_ref(), "protocol_integrity_fenced");
        session.close_session(TEST_WAIT).unwrap();
        server.join().unwrap();
    }
}

#[test]
fn observe_wire_protocol_error_withholds_transcript() {
    assert_rpc_wire_protocol_error_withholds_transcript("thread/read");
}

#[test]
fn delivery_wire_protocol_error_withholds_transcript() {
    assert_rpc_wire_protocol_error_withholds_transcript("turn/start");
}

fn assert_rpc_wire_protocol_error_withholds_transcript(method: &'static str) {
    let (tmp, factory, listener) = fixture();
    let cwd = tmp.path().to_owned();
    let (published, await_publication) = mpsc::sync_channel(1);
    let server = serve(Box::new(listener), move |c| {
        boot(c, &cwd);
        assistant_item(c);
        published.send(()).unwrap();
        if method == "turn/start" {
            read_thread(c, &cwd, "idle");
            turns(c, false, json!([exact_turn("one", "completed")]));
        }
        let request = rpc(c, method);
        c.send_text(&json!({"id":request["id"],"result":{},"method":"invalidReply"}).to_string());
        assert!(c.read_client_frame().is_none());
    });

    let session = factory.launch(&launch_request(&tmp), TEST_WAIT).unwrap();
    await_publication.recv_timeout(TEST_WAIT).unwrap();
    let snapshot = session.transcript_snapshot();
    assert_eq!(snapshot.entries[0].content, "retained public reply");
    let binding = session.binding();
    if method == "turn/start" {
        let request = TurnRequest::new(&binding, "malformed-turn-reply").unwrap();
        assert!(matches!(
            session.deliver(request, "prompt", TEST_WAIT),
            TurnDeliveryOutcome::OutcomeUnknown { .. }
        ));
    } else {
        assert!(session.observe(&binding, TEST_WAIT).is_err());
    }
    assert_unavailable(session.as_ref(), "protocol_integrity_fenced");
    server.join().unwrap();
}

#[test]
fn buffered_wire_protocol_error_withholds_transcript() {
    let (tmp, factory, listener) = fixture();
    let cwd = tmp.path().to_owned();
    let (published, await_publication) = mpsc::sync_channel(1);
    let (flush, await_flush) = mpsc::sync_channel(1);
    let (buffered, await_buffered) = mpsc::sync_channel(1);
    let server = serve(Box::new(listener), move |c| {
        boot(c, &cwd);
        assistant_item(c);
        published.send(()).unwrap();
        await_flush.recv_timeout(TEST_WAIT).unwrap();
        c.send_text_batch(&[r#"{"method":"marker","params":{}}"#, "not-json"]);
        buffered.send(()).unwrap();
        assert!(c.read_client_frame().is_none());
    });

    let request = launch_request(&tmp);
    let permissions = interactive_permissions(request.posture, request.sandbox).unwrap();
    let session = factory
        .open(&request.binding, &request.cwd, permissions, None, TEST_WAIT)
        .unwrap();
    await_publication.recv_timeout(TEST_WAIT).unwrap();
    assert_eq!(
        session.transcript_snapshot().entries[0].content,
        "retained public reply"
    );
    flush.send(()).unwrap();
    await_buffered.recv_timeout(TEST_WAIT).unwrap();
    {
        let mut state = session.state.lock().unwrap();
        let deadline = Instant::now() + TEST_WAIT;
        // Consume the first event so the malformed frame from the same write stays buffered.
        state.conn.next_event(deadline).unwrap();
        assert!(!state.flush_buffered_events(&session.binding(), deadline));
        assert!(!state.conn.is_open());
    }
    assert_unavailable(&session, "protocol_integrity_fenced");
    server.join().unwrap();
}

#[test]
fn passive_search_and_generation_items_preserve_readiness_and_transcript() {
    let (tmp, factory, listener) = fixture();
    let cwd = tmp.path().to_owned();
    let (publish, await_publish) = mpsc::sync_channel(1);
    let (published, await_publication) = mpsc::sync_channel(1);
    let server = serve(Box::new(listener), move |c| {
        boot(c, &cwd);
        await_publish.recv_timeout(TEST_WAIT).unwrap();
        for (id, kind) in [("search", "webSearch"), ("image", "imageGeneration")] {
            for method in ["item/started", "item/completed"] {
                notice(
                    c,
                    method,
                    json!({"threadId":THREAD,"turnId":"one",
                        "item":{"id":id,"type":kind}}),
                );
            }
        }
        assistant_item(c);
        published.send(()).unwrap();
        read_thread(c, &cwd, "idle");
        turns(c, false, json!([exact_turn("one", "completed")]));
        assert_eq!(c.read_client_frame().unwrap().opcode, OP_CLOSE);
    });
    let session = factory.launch(&launch_request(&tmp), TEST_WAIT).unwrap();
    publish.send(()).unwrap();
    await_publication.recv_timeout(TEST_WAIT).unwrap();
    let snapshot = session.transcript_snapshot();
    assert_eq!(
        snapshot.availability,
        InteractiveTranscriptAvailability::Available
    );
    assert_eq!(snapshot.entries.len(), 1);
    assert_eq!(
        session.observe(&session.binding(), TEST_WAIT).unwrap(),
        AdapterReadiness::ReadyIdle
    );
    session.close_session(TEST_WAIT).unwrap();
    server.join().unwrap();
}

#[test]
fn stale_binding_reconciliation_retains_uncertainty_without_writing() {
    let (tmp, factory, listener) = fixture();
    let cwd = tmp.path().to_owned();
    let server = serve(Box::new(listener), move |c| {
        boot(c, &cwd);
        assert_eq!(c.read_client_frame().unwrap().opcode, OP_CLOSE);
    });
    let session = factory.launch(&launch_request(&tmp), TEST_WAIT).unwrap();
    let stale = AdapterIdentityBinding {
        generation: session.binding().generation + 1,
        ..session.binding()
    };
    assert!(matches!(
        session.reconcile(TurnRequest::new(&stale, "same-request").unwrap(), TEST_WAIT),
        TurnDeliveryOutcome::OutcomeUnknown { .. }
    ));
    session.close_session(TEST_WAIT).unwrap();
    server.join().unwrap();
}

#[test]
fn read_only_snapshot_defers_a_backpressured_pong_without_disconnecting() {
    const PING_COUNT: usize = 32;

    let (tmp, factory, listener) = fixture();
    let cwd = tmp.path().to_owned();
    let (publish, await_publish) = mpsc::sync_channel(1);
    let (published, await_publication) = mpsc::sync_channel(1);
    let (drain, await_drain) = mpsc::sync_channel(1);
    let server = serve(Box::new(listener), move |c| {
        boot(c, &cwd);
        await_publish.recv_timeout(TEST_WAIT).unwrap();
        notice(
            c,
            "turn/started",
            json!({"threadId":THREAD,"turn":exact_turn("one","inProgress")}),
        );
        c.write_raw(&[0x80 | OP_PING, 0].repeat(PING_COUNT));
        notice(
            c,
            "thread/tokenUsage/updated",
            json!({"threadId":THREAD,"turnId":"one","tokenUsage":{"total":{"totalTokens":13}}}),
        );
        published.send(()).unwrap();
        await_drain.recv_timeout(TEST_WAIT).unwrap();
        for _ in 0..PING_COUNT {
            assert_eq!(c.read_client_frame().unwrap().opcode, OP_PONG);
        }
        assert_eq!(c.read_client_frame().unwrap().opcode, OP_CLOSE);
    });

    let request = launch_request(&tmp);
    let permissions = interactive_permissions(request.posture, request.sandbox).unwrap();
    let session = factory
        .open(&request.binding, &request.cwd, permissions, None, TEST_WAIT)
        .unwrap();
    session
        .state
        .lock()
        .unwrap()
        .conn
        .limit_test_send_buffer()
        .unwrap();
    publish.send(()).unwrap();
    await_publication.recv_timeout(TEST_WAIT).unwrap();
    for _ in 0..8 {
        assert!(session.usage_snapshot().is_none());
        assert!(session.state.lock().unwrap().conn.is_open());
    }

    drain.send(()).unwrap();
    let deadline = Instant::now() + TEST_WAIT;
    let observed = loop {
        if let Some(usage) = session.usage_snapshot() {
            break usage;
        }
        assert!(Instant::now() < deadline, "Pongs did not drain");
        std::thread::yield_now();
    };
    assert_eq!(observed.total_tokens, Some(13));
    session.close_session(TEST_WAIT).unwrap();
    server.join().unwrap();
}

#[test]
fn permission_write_requires_busy_observation_of_the_exact_active_turn() {
    for status in ["idle", "notLoaded", "systemError"] {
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
            c.send_text(
                &json!({"id":7,"method":"item/commandExecution/requestApproval",
                    "params":{"threadId":THREAD,"turnId":"one","itemId":"tool",
                        "availableDecisions":["accept","decline"]}})
                .to_string(),
            );
            reply(c, &start, json!({"turn":exact_turn("one","inProgress")}));
            read_thread(c, &cwd, status);
            turns(c, false, json!([exact_turn("one", "inProgress")]));
            assert_eq!(c.read_client_frame().unwrap().opcode, OP_CLOSE);
        });
        let session = factory.launch(&launch_request(&tmp), TEST_WAIT).unwrap();
        let binding = session.binding();
        let outcome = session.deliver(
            TurnRequest::new(&binding, "request").unwrap(),
            "input",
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
        assert_eq!(
            result.write_disposition,
            PermissionWriteDisposition::ProvedZeroBytesWritten
        );
        assert!(matches!(
            result.outcome,
            TurnDeliveryOutcome::Rejected { .. }
        ));
        session.close_session(TEST_WAIT).unwrap();
        server.join().unwrap();
    }
}

#[test]
fn invalid_launch_identity_and_resume_persona_refuse_before_connecting() {
    let (tmp, factory, listener) = fixture();
    listener.set_nonblocking(true).unwrap();
    let timeout = Duration::from_millis(20);
    for identity in ["", "   ", " leading", "trailing ", "a\tb"] {
        let mut request = launch_request(&tmp);
        request.binding.agent_id = identity.into();
        assert!(factory.launch(&request, timeout).is_err());
        request.binding = bind();
        request.binding.host_session = identity.into();
        assert!(factory.launch(&request, timeout).is_err());
    }
    let mut attach = AttachOrResumeRequest::new(bind().with_vendor_session_id(THREAD), THREAD);
    attach.persona = Some("unsupported-persona".into());
    let request = InteractiveResumeRequest {
        request: attach,
        cwd: tmp.path().to_owned(),
        posture: Posture::Ask,
        sandbox: true,
        binary_override: None,
        extra_env: Vec::new(),
        mode: InteractiveResumeMode::Resume,
    };
    assert!(factory.resume(&request, timeout).is_err());
    assert_eq!(
        listener.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
}

#[test]
fn malformed_first_history_page_is_unavailable_and_a_later_one_is_partial() {
    for valid_first in [false, true] {
        let (tmp, factory, listener) = fixture();
        let cwd = tmp.path().to_owned();
        let server = serve(Box::new(listener), move |c| {
            ready(c);
            let start = rpc(c, "thread/start");
            reply(c, &start, allocation(&cwd, THREAD));
            read_thread(c, &cwd, "idle");
            if valid_first {
                let page = rpc(c, "thread/turns/list");
                reply(
                    c,
                    &page,
                    json!({"data":[{"id":"one","status":"completed",
                    "itemsView":"full","items":[{"id":"message","type":"agentMessage","text":"a"}]}],
                    "nextCursor":"next"}),
                );
            }
            let malformed = rpc(c, "thread/turns/list");
            reply(
                c,
                &malformed,
                json!({"threadId":OTHER,"data":[],"nextCursor":null}),
            );
            assert_eq!(c.read_client_frame().unwrap().opcode, OP_CLOSE);
        });
        let session = factory.launch(&launch_request(&tmp), TEST_WAIT).unwrap();
        if valid_first {
            let snapshot = session.transcript_snapshot();
            assert_eq!(
                snapshot.availability,
                InteractiveTranscriptAvailability::Partial
            );
            assert_eq!(snapshot.entries.len(), 1);
        } else {
            assert_unavailable(session.as_ref(), "history_unavailable");
        }
        session.close_session(TEST_WAIT).unwrap();
        server.join().unwrap();
    }
}
