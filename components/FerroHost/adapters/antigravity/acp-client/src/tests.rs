//! Deterministic offline conformance, fault-injection, and real Unix subprocess supervision
//! test suite for `ferrohost-antigravity-acp-client`.

use std::sync::{Arc, Barrier};
use std::thread;
use std::time::Duration;

use ferrohost_antigravity_acp_protocol::{
    AcpOperation, AcpOperationStatus, AcpSessionId, AcpSessionUpdate, AcpSessionUpdateKind,
    AcpStopReason, ERR_AUTH_REQUIRED, ERR_INVALID_PARAMS, ERR_SESSION_NOT_FOUND, RpcId,
};
use ferrohost_contracts::interactive::{
    ActiveInterruptTarget, InteractiveOperation, InteractiveTranscriptAvailability,
    InteractiveTranscriptRole, PendingPermission, PermissionDecision, PermissionResponder,
    Qualification, SessionObserver, TurnDelivery, TurnInterrupt, TurnReconciliation, TurnRequest,
    conformance,
};
use ferrohost_contracts::{
    Adapter, AdapterIdentityBinding, AdapterReadiness, AttachOrResumeRequest, TurnDeliveryOutcome,
    VendorAdapterError,
};
use serde_json::json;

use crate::error::AcpClientError;
use crate::fake_server::{
    OTHER_SESSION_ID, StaticReplayLoader, TEST_SESSION_ID, WireReplayLoader,
    always_only_permission_options, carbon_config_options, orchestrator_config_options,
    spawn_fake_server, spawn_fake_server_blocking, spawn_fake_server_with_flush_gate,
    standard_initialize_result, standard_permission_options,
};
use crate::process::{AcpLaunchConfig, test_abs_path};
use crate::session::{
    AcpResumeMode, AcpSession, MAX_RETAINED_COMPLETED_PERMISSION_TURNS,
    MAX_SEEN_PUBLIC_PERMISSION_KEYS, PermissionTurnScope,
};

const TIMEOUT: Duration = Duration::from_secs(2);

fn assert_send_sync<T: Send + Sync>() {}

fn test_repo_cwd() -> String {
    test_abs_path("work/repo")
}

fn launch_cfg() -> AcpLaunchConfig {
    AcpLaunchConfig::new(test_repo_cwd())
}

fn binding_seed() -> AdapterIdentityBinding {
    AdapterIdentityBinding::new("ferris", 7, "host-slot-1", Some((4242, 998877)))
}

fn bound_binding(session_id: &str) -> AdapterIdentityBinding {
    binding_seed().with_vendor_session_id(session_id)
}

fn user_chunk_update(
    session_id: &str,
    text: &str,
    message_id: Option<&str>,
    client_request_id: Option<&str>,
) -> AcpSessionUpdate {
    AcpSessionUpdate {
        session_id: AcpSessionId::parse(session_id).unwrap(),
        kind: AcpSessionUpdateKind::UserMessageChunk {
            text: Some(text.to_owned()),
            content_type: Some("text".to_owned()),
        },
        message_id: message_id.map(ToOwned::to_owned),
        client_request_id: client_request_id.map(ToOwned::to_owned),
    }
}

// ===========================================================================
// Canonical ferrohost_contracts::interactive::conformance harnesses (ALL 3)
// ===========================================================================

#[test]
fn conformance_late_acceptance_via_wire_session_load_replay() {
    assert_send_sync::<AcpSession>();

    let (transport, server) = spawn_fake_server(|s| {
        s.handle_standard_initialize();
        s.handle_standard_session_new(TEST_SESSION_ID);

        // Receive exact single `session/prompt`, then drop reply by closing stdout.
        let prompt = s.expect_method("session/prompt");
        assert_eq!(prompt["params"]["prompt"][0]["text"], "fixture");
        assert_eq!(prompt["params"]["_meta"]["clientRequestId"], "req-late-1");
        s.close_stdout();
    });

    // Real read-only `initialize` + `session/load` wire replay proving causal acceptance.
    let replay_loader = WireReplayLoader::new(|s| {
        s.handle_standard_initialize();
        let load = s.expect_method("session/load");
        assert_eq!(load["params"]["sessionId"], TEST_SESSION_ID);
        s.send_update(
            TEST_SESSION_ID,
            json!({
                "sessionUpdate": "user_message_chunk",
                "messageId": "msg-late-1",
                "content": { "type": "text", "text": "fixture" }
            }),
            Some(json!({ "clientRequestId": "req-late-1" })),
        );
        s.send_result(&load["id"], json!({ "configOptions": [] }));
        assert!(s.read_frame().is_none());
    });

    let session =
        AcpSession::launch_with_transport(launch_cfg(), binding_seed(), transport, None, TIMEOUT)
            .unwrap()
            .with_reconcile_loader(Arc::clone(&replay_loader) as _);

    assert_eq!(session.vendor_id(), "antigravity");
    let binding = session.binding().clone();
    let req = TurnRequest::new(&binding, "req-late-1").unwrap();
    let recorder = server.recorder.clone();

    conformance::late_acceptance(&session, &session, req, "msg-late-1", || {
        recorder.prompt_count()
    });

    // Verify reconciliation replay was strictly read-only (zero prompts, zero session/new).
    let replay_traffic = replay_loader.last_traffic().unwrap();
    assert_eq!(replay_traffic.prompt_frames.len(), 0);
    assert_eq!(replay_traffic.session_new_count, 0);
    assert_eq!(replay_traffic.methods, vec!["initialize", "session/load"]);

    drop(session);
    server.join();
}

#[test]
fn conformance_exact_interrupt_cancels_only_matching_active_turn() {
    let (transport, server) = spawn_fake_server(|s| {
        s.handle_standard_initialize();
        s.handle_standard_session_new(TEST_SESSION_ID);

        let prompt = s.expect_method("session/prompt");
        let prompt_id = prompt["id"].clone();
        s.send_update(
            TEST_SESSION_ID,
            json!({
                "sessionUpdate": "user_message_chunk",
                "messageId": "turn-exact-1",
                "content": { "type": "text", "text": "long running work" }
            }),
            None,
        );

        let cancel = s.expect_method("session/cancel");
        assert!(
            cancel.get("id").is_none(),
            "session/cancel must be notification"
        );
        assert_eq!(cancel["params"]["sessionId"], TEST_SESSION_ID);

        s.send_result(&prompt_id, json!({ "stopReason": "cancelled" }));
        assert!(s.read_frame().is_none());
    });

    let session =
        AcpSession::launch_with_transport(launch_cfg(), binding_seed(), transport, None, TIMEOUT)
            .unwrap();
    let binding = session.binding().clone();
    let req = TurnRequest::new(&binding, "req-int-1").unwrap();

    let turn = session.start_turn(req, "long running work").unwrap();
    assert_eq!(
        session.wait_for_active_turn_id(TIMEOUT).as_deref(),
        Some("turn-exact-1")
    );

    conformance::exact_interrupt(&session, &session, &binding, "turn-exact-1");

    assert_eq!(
        session.wait_for_turn(&turn, TIMEOUT),
        TurnDeliveryOutcome::Accepted {
            turn_id: Some("turn-exact-1".to_owned()),
        }
    );
    assert_eq!(session.last_stop_reason(), Some(AcpStopReason::Cancelled));
    assert_eq!(server.recorder.cancel_count(), 1);

    drop(session);
    server.join();
}

#[test]
fn conformance_lost_permission_reply_never_redecides() {
    let (transport, server) = spawn_fake_server(|s| {
        s.handle_standard_initialize();
        s.handle_standard_session_new(TEST_SESSION_ID);

        let _prompt = s.expect_method("session/prompt");
        s.send_update(
            TEST_SESSION_ID,
            json!({
                "sessionUpdate": "user_message_chunk",
                "messageId": "turn-perm-1",
                "content": { "type": "text", "text": "run shell" }
            }),
            None,
        );
        // Send string RpcId `"1"` matching live `agy acp 1.6.5`.
        s.send_permission_request(
            json!("1"),
            TEST_SESSION_ID,
            "tc-perm-1",
            standard_permission_options(),
        );

        let reply = s.read_frame().expect("expected permission reply");
        assert_eq!(reply["id"], json!("1"), "must preserve string RpcId");
        assert_eq!(reply["result"]["outcome"]["outcome"], "selected");
        assert_eq!(reply["result"]["outcome"]["optionId"], "opt-deny-once");

        // Lose acknowledgement by closing stdout without emitting progress.
        s.close_stdout();
    });

    let session =
        AcpSession::launch_with_transport(launch_cfg(), binding_seed(), transport, None, TIMEOUT)
            .unwrap();
    let binding = session.binding().clone();
    let req = TurnRequest::new(&binding, "req-perm-1").unwrap();
    let _turn = session.start_turn(req, "run shell").unwrap();

    let perm_req = session
        .wait_for_pending_permission(TIMEOUT)
        .expect("pending permission");
    assert_eq!(perm_req.turn_id, "turn-perm-1");
    assert_eq!(perm_req.request_id, "1");

    let recorder = server.recorder.clone();
    conformance::lost_permission_reply(&session, perm_req, || recorder.permission_decisions());

    drop(session);
    server.join();
}

// ===========================================================================
// 1. Capability checks, AuthRequired (-32000), version & qualification checks
// ===========================================================================

#[test]
fn capability_and_version_checks_reject_and_teardown_cleanly() {
    // 1a. protocolVersion != 1
    {
        let (transport, server) = spawn_fake_server(|s| {
            let req = s.expect_method("initialize");
            let mut init = standard_initialize_result();
            init["protocolVersion"] = json!(2);
            s.send_result(&req["id"], init);
            while s.read_frame().is_some() {}
        });
        let err = AcpSession::launch_with_transport(
            launch_cfg(),
            binding_seed(),
            transport,
            None,
            TIMEOUT,
        )
        .unwrap_err();
        assert!(matches!(err, AcpClientError::Unsupported { .. }), "{err:?}");
        assert!(server.control.was_shutdown());
        assert_eq!(server.recorder.session_new_count(), 0);
        server.join();
    }

    // 1b. Each of the 5 required capabilities missing -> Unsupported + zero session/new
    type CapMutator = fn(&mut serde_json::Value);
    let missing_cases: [(&str, CapMutator); 5] = [
        ("loadSession", |v| {
            v["agentCapabilities"]["loadSession"] = json!(false);
            v["agentCapabilities"]["load_session"] = json!(false);
        }),
        ("sessionCapabilities.list", |v| {
            v["agentCapabilities"]["sessionCapabilities"]["list"] = json!(false);
        }),
        ("sessionCapabilities.load", |v| {
            v["agentCapabilities"]["sessionCapabilities"]["load"] = json!(false);
        }),
        ("sessionCapabilities.resume", |v| {
            v["agentCapabilities"]["sessionCapabilities"]["resume"] = json!(false);
        }),
        ("sessionCapabilities.close", |v| {
            v["agentCapabilities"]["sessionCapabilities"]["close"] = json!(false);
        }),
    ];
    for (cap_name, mutate) in missing_cases {
        let (transport, server) = spawn_fake_server(move |s| {
            let req = s.expect_method("initialize");
            let mut init = standard_initialize_result();
            mutate(&mut init);
            s.send_result(&req["id"], init);
            while s.read_frame().is_some() {}
        });
        let err = AcpSession::launch_with_transport(
            launch_cfg(),
            binding_seed(),
            transport,
            None,
            TIMEOUT,
        )
        .unwrap_err();
        assert!(
            matches!(err, AcpClientError::Unsupported { ref operation, .. } if operation == cap_name),
            "expected Unsupported({cap_name}), got {err:?}"
        );
        assert!(server.control.was_shutdown());
        assert_eq!(server.recorder.session_new_count(), 0);
        server.join();
    }

    // 1c. -32000 AuthRequired during session/new preserves exact error code + VendorAdapterError
    {
        let (transport, server) = spawn_fake_server(|s| {
            s.handle_standard_initialize();
            let req = s.expect_method("session/new");
            s.send_error(&req["id"], ERR_AUTH_REQUIRED, "Google login required");
            while s.read_frame().is_some() {}
        });
        let err = AcpSession::launch_with_transport(
            launch_cfg(),
            binding_seed(),
            transport,
            None,
            TIMEOUT,
        )
        .unwrap_err();
        assert!(matches!(err, AcpClientError::AuthRequired(_)), "{err:?}");
        assert_eq!(err.rpc_error_code(), Some(ERR_AUTH_REQUIRED));
        assert!(matches!(
            VendorAdapterError::from(err),
            VendorAdapterError::PermissionRefused { ref reason, .. } if reason.contains("-32000")
        ));
        assert!(server.control.was_shutdown());
        server.join();
    }

    // 1d. Invalid SemVer agent version rejected
    {
        let (transport, server) = spawn_fake_server(|s| {
            let req = s.expect_method("initialize");
            let mut init = standard_initialize_result();
            init["agentInfo"]["version"] = json!("dev-build");
            s.send_result(&req["id"], init);
            while s.read_frame().is_some() {}
        });
        let err = AcpSession::launch_with_transport(
            launch_cfg(),
            binding_seed(),
            transport,
            None,
            TIMEOUT,
        )
        .unwrap_err();
        assert!(matches!(err, AcpClientError::Unsupported { .. }), "{err:?}");
        assert!(server.control.was_shutdown());
        server.join();
    }

    // 1e. Optional Qualification check rejects unqualified version
    {
        const QUALS: &[Qualification] = &[Qualification {
            version: "1.6.4",
            operations: &[InteractiveOperation::Launch],
        }];
        let (transport, server) = spawn_fake_server(|s| {
            s.handle_standard_initialize(); // advertises 1.6.5
            while s.read_frame().is_some() {}
        });
        let err = AcpSession::launch_with_transport(
            launch_cfg(),
            binding_seed(),
            transport,
            Some(QUALS),
            TIMEOUT,
        )
        .unwrap_err();
        assert!(matches!(err, AcpClientError::Unsupported { .. }), "{err:?}");
        assert_eq!(server.recorder.session_new_count(), 0);
        server.join();
    }

    // 1f. Launch rejects binding_seed that already carries vendor_session_id (zero bytes written!)
    {
        let (transport, server) = spawn_fake_server(|s| {
            assert!(s.read_frame().is_none(), "no frame may be written");
        });
        let err = AcpSession::launch_with_transport(
            launch_cfg(),
            bound_binding(TEST_SESSION_ID),
            transport,
            None,
            TIMEOUT,
        )
        .unwrap_err();
        assert!(matches!(err, AcpClientError::InvalidConfig(_)), "{err:?}");
        assert!(server.recorder.snapshot().frames.is_empty());
        server.join();
    }
}

// ===========================================================================
// 2. Model-specific settings, live switching & non-escalation enforcement
// ===========================================================================

#[test]
fn model_specific_settings_live_switching_and_non_escalation() {
    let (transport, server) = spawn_fake_server(|s| {
        s.handle_standard_initialize();
        s.handle_standard_session_new(TEST_SESSION_ID);

        // 1. set_thought_level("high") succeeds on gemini-4-carbon
        let req1 = s.expect_method("session/set_config_option");
        assert_eq!(req1["params"]["configId"], "thought_level");
        assert_eq!(req1["params"]["value"], "high");
        let mut updated_carbon = carbon_config_options();
        updated_carbon[1]["currentValue"] = json!("high");
        s.send_result(&req1["id"], json!({ "configOptions": updated_carbon }));

        // 2. set_model("gemini-pro-orchestrator-neon") drops thought_level axis
        let req2 = s.expect_method("session/set_config_option");
        assert_eq!(req2["params"]["configId"], "model");
        assert_eq!(req2["params"]["value"], "gemini-pro-orchestrator-neon");
        s.send_result(
            &req2["id"],
            json!({ "configOptions": orchestrator_config_options() }),
        );

        // 3. set_mode("plan", false) de-escalation succeeds
        let req3 = s.expect_method("session/set_mode");
        assert_eq!(req3["params"]["modeId"], "plan");
        s.send_result(&req3["id"], json!({}));

        // 4. set_mode("auto", true) explicitly requested, but server rejects with -32602!
        let req4 = s.expect_method("session/set_mode");
        assert_eq!(req4["params"]["modeId"], "auto");
        s.send_error(
            &req4["id"],
            ERR_INVALID_PARAMS,
            "mode `auto` is unsupported on this session",
        );

        // 5. list_sessions & close_session
        let expected_cwd = test_repo_cwd();
        let req5 = s.expect_method("session/list");
        assert_eq!(req5["params"]["cwd"], expected_cwd);
        s.send_result(
            &req5["id"],
            json!({
                "sessions": [
                    { "sessionId": TEST_SESSION_ID, "cwd": expected_cwd, "title": "Main" }
                ]
            }),
        );

        let req6 = s.expect_method("session/close");
        assert_eq!(req6["params"]["sessionId"], TEST_SESSION_ID);
        s.send_result(&req6["id"], json!({}));
        while s.read_frame().is_some() {}
    });

    let session =
        AcpSession::launch_with_transport(launch_cfg(), binding_seed(), transport, None, TIMEOUT)
            .unwrap();

    // `gemini-4-carbon` only advertises low/medium/high -> `xhigh` refused BEFORE writing!
    assert!(matches!(
        session.set_thought_level("xhigh", TIMEOUT),
        Err(AcpClientError::InvalidConfig(_))
    ));
    // Unadvertised model refused BEFORE writing!
    assert!(matches!(
        session.set_model("gemini-4-argon", TIMEOUT),
        Err(AcpClientError::InvalidConfig(_))
    ));
    // Silent privilege escalation (`default` -> `accept-edits`, `default` -> `auto`) refused BEFORE writing!
    assert!(matches!(
        session.set_mode("accept-edits", false, TIMEOUT),
        Err(AcpClientError::PrivilegeEscalationRefused { ref from, ref to })
            if from == "default" && to == "accept-edits"
    ));
    assert!(matches!(
        session.set_mode("auto", false, TIMEOUT),
        Err(AcpClientError::PrivilegeEscalationRefused { ref from, ref to })
            if from == "default" && to == "auto"
    ));

    // Valid thought_level change on carbon succeeds and preserves tier!
    let cfg1 = session.set_thought_level("high", TIMEOUT).unwrap();
    assert_eq!(cfg1.thought_level.as_ref().unwrap().current_value, "high");
    assert_eq!(cfg1.tier.as_ref().unwrap().id, "g1-ultra-tier");

    // Switching to orchestrator clears `thought_level` and refuses ANY effort BEFORE writing!
    let cfg2 = session
        .set_model("gemini-pro-orchestrator-neon", TIMEOUT)
        .unwrap();
    assert_eq!(
        cfg2.model.as_ref().unwrap().current_value,
        "gemini-pro-orchestrator-neon"
    );
    assert!(cfg2.thought_level.is_none());
    assert_eq!(cfg2.tier.as_ref().unwrap().id, "g1-ultra-tier");
    for effort in ["low", "medium", "high", "xhigh"] {
        assert!(matches!(
            session.set_thought_level(effort, TIMEOUT),
            Err(AcpClientError::InvalidConfig(_))
        ));
    }

    // De-escalation `default` -> `plan` succeeds without escalation flag.
    let cfg3 = session.set_mode("plan", false, TIMEOUT).unwrap();
    assert_eq!(cfg3.mode.as_ref().unwrap().current_value, "plan");

    // Explicit escalation `plan` -> `auto` reaches server; server -32602 leaves mode = `plan`!
    let auto_err = session.set_mode("auto", true, TIMEOUT).unwrap_err();
    assert_eq!(auto_err.rpc_error_code(), Some(ERR_INVALID_PARAMS));
    assert_eq!(
        session.config().mode.as_ref().unwrap().current_value,
        "plan"
    );

    // list_sessions and close_session work cleanly.
    let expected_cwd = test_repo_cwd();
    let listed = session.list_sessions(Some(&expected_cwd), TIMEOUT).unwrap();
    assert_eq!(listed.sessions.len(), 1);
    assert_eq!(listed.sessions[0].session_id.as_str(), TEST_SESSION_ID);

    session.close_session(TIMEOUT).unwrap();
    assert_eq!(
        session.observe(session.binding(), TIMEOUT),
        Ok(AdapterReadiness::Exited)
    );
    server.join();
}

// ===========================================================================
// 3. Single-in-flight across concurrent callers + premature end_turn tool guard
// ===========================================================================

#[test]
fn single_in_flight_concurrent_callers_and_premature_end_turn_tool_guard() {
    let release_tool = Arc::new(Barrier::new(2));
    let release_tool_server = Arc::clone(&release_tool);

    let (transport, server) = spawn_fake_server(move |s| {
        s.handle_standard_initialize();
        s.handle_standard_session_new(TEST_SESSION_ID);

        // Turn 1: emits active tool `tc-bg`, then emits PREMATURE `end_turn` BEFORE tool finishes!
        let p1 = s.expect_method("session/prompt");
        s.send_update(
            TEST_SESSION_ID,
            json!({
                "sessionUpdate": "tool_call",
                "toolCallId": "tc-bg",
                "title": "Background build",
                "kind": "execute",
                "status": "in_progress"
            }),
            None,
        );
        s.send_result(&p1["id"], json!({ "stopReason": "end_turn" }));

        // Hold tool in_progress until client finishes asserting Busy + Rejected!
        release_tool_server.wait();

        s.send_update(
            TEST_SESSION_ID,
            json!({
                "sessionUpdate": "tool_call_update",
                "toolCallId": "tc-bg",
                "status": "completed"
            }),
            None,
        );

        // Turn 2: now accepted once tool completes!
        let p2 = s.expect_method("session/prompt");
        s.send_result(&p2["id"], json!({ "stopReason": "end_turn" }));
        assert!(s.read_frame().is_none());
    });

    let session = Arc::new(
        AcpSession::launch_with_transport(launch_cfg(), binding_seed(), transport, None, TIMEOUT)
            .unwrap(),
    );
    let binding = session.binding().clone();

    // Concurrent single-flight test: two threads race to deliver simultaneously;
    // exactly ONE wins and the other is Rejected with zero extra wire writes!
    let start_barrier = Arc::new(Barrier::new(2));
    let s1 = Arc::clone(&session);
    let b1 = binding.clone();
    let sb1 = Arc::clone(&start_barrier);
    let t1 = thread::spawn(move || {
        let req = TurnRequest::new(&b1, "req-race-1").unwrap();
        sb1.wait();
        s1.deliver(req, "race-1", TIMEOUT)
    });

    let s2 = Arc::clone(&session);
    let b2 = binding.clone();
    let sb2 = Arc::clone(&start_barrier);
    let t2 = thread::spawn(move || {
        let req = TurnRequest::new(&b2, "req-race-2").unwrap();
        sb2.wait();
        s2.deliver(req, "race-2", TIMEOUT)
    });

    let o1 = t1.join().unwrap();
    let o2 = t2.join().unwrap();
    let accepted_count = usize::from(o1.is_accepted()) + usize::from(o2.is_accepted());
    let rejected_count = usize::from(o1.is_rejected()) + usize::from(o2.is_rejected());
    assert_eq!(accepted_count, 1, "o1={o1:?}, o2={o2:?}");
    assert_eq!(rejected_count, 1, "o1={o1:?}, o2={o2:?}");
    assert_eq!(server.recorder.prompt_count(), 1);

    // Premature `end_turn` already returned, yet `tc-bg` is still InProgress:
    // SessionObserver MUST stay `Busy` and next TurnDelivery MUST be `Rejected` with 0 writes!
    assert_eq!(
        session.observe(&binding, TIMEOUT),
        Ok(AdapterReadiness::Busy)
    );
    let blocked_req = TurnRequest::new(&binding, "req-blocked-by-tool").unwrap();
    assert!(
        session
            .deliver(blocked_req, "too early", TIMEOUT)
            .is_rejected()
    );
    assert_eq!(server.recorder.prompt_count(), 1);

    // Unrelated binding observe returns Unknown without I/O.
    let mut wrong_binding = binding.clone();
    wrong_binding.generation += 1;
    assert_eq!(
        session.observe(&wrong_binding, TIMEOUT),
        Ok(AdapterReadiness::Unknown)
    );

    // Release tool completion -> observe transitions to ReadyIdle and next prompt succeeds!
    release_tool.wait();
    let deadline = std::time::Instant::now() + TIMEOUT;
    while session.observe(&binding, TIMEOUT) != Ok(AdapterReadiness::ReadyIdle) {
        assert!(
            std::time::Instant::now() < deadline,
            "timed out waiting for ReadyIdle after tool completion"
        );
        thread::sleep(Duration::from_millis(2));
    }

    let next_req = TurnRequest::new(&binding, "req-after-tool").unwrap();
    assert!(
        session
            .deliver(next_req, "now ready", TIMEOUT)
            .is_accepted()
    );
    assert_eq!(server.recorder.prompt_count(), 2);

    drop(session);
    server.join();
}

// ===========================================================================
// 4. Identical prompt sent twice + verbatim wire text (ZERO marker injection)
// ===========================================================================

#[test]
fn identical_prompt_sent_twice_stays_outcome_unknown_and_zero_marker_injection() {
    let raw_prompt = "  --version\nrun cargo test\r\n<USER_REQUEST>verbatim</USER_REQUEST>  ";

    let (transport, server) = spawn_fake_server(move |s| {
        s.handle_standard_initialize();
        s.handle_standard_session_new(TEST_SESSION_ID);

        // 1st prompt succeeds normally.
        let p1 = s.expect_method("session/prompt");
        s.send_update(
            TEST_SESSION_ID,
            json!({
                "sessionUpdate": "user_message_chunk",
                "messageId": "msg-first",
                "content": { "type": "text", "text": raw_prompt }
            }),
            Some(json!({ "clientRequestId": "req-dup-1" })),
        );
        s.send_result(&p1["id"], json!({ "stopReason": "end_turn" }));

        // 2nd identical prompt: server drops the reply without echoing clientRequestId or a new messageId!
        let _p2 = s.expect_method("session/prompt");
        // Keep connection open so we test live ack timeout!
        let _ = s.read_frame();
    });

    // Replay ONLY contains the 1st turn's identical prompt text (and even an uncorrelated duplicate text).
    let replay_loader = StaticReplayLoader::ok(vec![
        user_chunk_update(
            TEST_SESSION_ID,
            raw_prompt,
            Some("msg-first"),
            Some("req-dup-1"),
        ),
        user_chunk_update(TEST_SESSION_ID, raw_prompt, Some("msg-uncorrelated"), None),
    ]);

    let session =
        AcpSession::launch_with_transport(launch_cfg(), binding_seed(), transport, None, TIMEOUT)
            .unwrap()
            .with_reconcile_loader(Arc::clone(&replay_loader) as _);
    let binding = session.binding().clone();

    let req1 = TurnRequest::new(&binding, "req-dup-1").unwrap();
    assert_eq!(
        session.deliver(req1, raw_prompt, TIMEOUT),
        TurnDeliveryOutcome::Accepted {
            turn_id: Some("msg-first".to_owned()),
        }
    );

    // 2nd send times out -> OutcomeUnknown + unconfirmed fence latched!
    let req2 = TurnRequest::new(&binding, "req-dup-2").unwrap();
    assert!(
        session
            .deliver(req2, raw_prompt, Duration::from_millis(40))
            .is_outcome_unknown()
    );
    assert_eq!(
        session.observe(&binding, TIMEOUT),
        Ok(AdapterReadiness::Busy)
    );
    // Blind retry while fenced MUST be rejected with ZERO additional writes!
    assert!(session.deliver(req2, raw_prompt, TIMEOUT).is_rejected());
    assert_eq!(server.recorder.prompt_count(), 2);

    // Reconcile against replay containing identical prompt text MUST stay OutcomeUnknown (NEVER Accepted, NEVER Rejected)!
    assert!(session.reconcile(req2, TIMEOUT).is_outcome_unknown());
    assert_eq!(replay_loader.call_count(), 1);
    // Fence remains latched!
    assert_eq!(
        session.observe(&binding, TIMEOUT),
        Ok(AdapterReadiness::Busy)
    );

    // Assert exact wire `session/prompt` payloads had ZERO injected markers!
    let prompts = server.recorder.snapshot().prompt_frames;
    assert_eq!(prompts.len(), 2);
    for (idx, expected_req_id) in [(0, "req-dup-1"), (1, "req-dup-2")] {
        assert_eq!(
            prompts[idx]["params"]["prompt"].as_array().unwrap().len(),
            1
        );
        assert_eq!(prompts[idx]["params"]["prompt"][0]["type"], "text");
        assert_eq!(prompts[idx]["params"]["prompt"][0]["text"], raw_prompt);
        assert_eq!(
            prompts[idx]["params"]["_meta"]["clientRequestId"],
            expected_req_id
        );
    }

    drop(session);
    server.join();
}

// ===========================================================================
// 5. Missing / empty / stale / wrong-session / failing replay stays OutcomeUnknown
// ===========================================================================

#[test]
fn missing_empty_stale_wrong_session_or_failing_replay_stays_outcome_unknown() {
    let cases: Vec<(&str, Arc<StaticReplayLoader>)> = vec![
        ("empty", StaticReplayLoader::ok(vec![])),
        (
            "stale",
            StaticReplayLoader::ok(vec![user_chunk_update(
                TEST_SESSION_ID,
                "hello",
                Some("msg-old"),
                Some("req-old"),
            )]),
        ),
        (
            "wrong_session",
            StaticReplayLoader::ok(vec![user_chunk_update(
                OTHER_SESSION_ID,
                "hello",
                Some("msg-2"),
                Some("req-2"),
            )]),
        ),
        (
            "loader_error",
            StaticReplayLoader::err(AcpClientError::SessionNotFound("gone".into())),
        ),
    ];

    for (label, loader) in cases {
        let (transport, server) = spawn_fake_server(|s| {
            s.handle_standard_initialize();
            s.handle_standard_session_new(TEST_SESSION_ID);
            let _p = s.expect_method("session/prompt");
            s.send_update(
                TEST_SESSION_ID,
                json!({
                    "sessionUpdate": "user_message_chunk",
                    "messageId": "msg-2",
                    "content": { "type": "text", "text": "hello" }
                }),
                None,
            );
            s.close_stdout();
        });

        let session = AcpSession::launch_with_transport(
            launch_cfg(),
            binding_seed(),
            transport,
            None,
            TIMEOUT,
        )
        .unwrap()
        .with_reconcile_loader(loader);
        let binding = session.binding().clone();
        let req = TurnRequest::new(&binding, "req-2").unwrap();

        assert!(session.deliver(req, "hello", TIMEOUT).is_outcome_unknown());
        let reconciled = session.reconcile(req, TIMEOUT);
        assert!(
            reconciled.is_outcome_unknown(),
            "case `{label}` must stay OutcomeUnknown, got {reconciled:?}"
        );
        assert!(
            !reconciled.is_rejected(),
            "case `{label}` must NEVER return Rejected"
        );

        drop(session);
        server.join();
    }
}

// ===========================================================================
// 6. Strict resume/load failure (ZERO session/new fallback!) + Load replay seeding
// ===========================================================================

#[test]
fn resume_and_load_failures_never_fallback_to_session_new() {
    // 6a. -32002 Session not found on BOTH Resume and Load -> ZERO session/new!
    for mode in [AcpResumeMode::Resume, AcpResumeMode::Load] {
        let expected_method = match mode {
            AcpResumeMode::Resume => "session/resume",
            AcpResumeMode::Load => "session/load",
        };
        let (transport, server) = spawn_fake_server(move |s| {
            s.handle_standard_initialize();
            let req = s.expect_method(expected_method);
            assert_eq!(req["params"]["sessionId"], TEST_SESSION_ID);
            s.send_error(&req["id"], ERR_SESSION_NOT_FOUND, "session missing");
            assert!(
                s.read_frame().is_none(),
                "must NEVER send session/new after {expected_method} failure"
            );
        });
        let resume_req =
            AttachOrResumeRequest::new(bound_binding(TEST_SESSION_ID), TEST_SESSION_ID);
        let err = AcpSession::resume_with_transport(
            launch_cfg(),
            &resume_req,
            mode,
            transport,
            None,
            TIMEOUT,
        )
        .unwrap_err();
        assert!(matches!(err, AcpClientError::SessionNotFound(_)), "{err:?}");
        assert_eq!(err.rpc_error_code(), Some(ERR_SESSION_NOT_FOUND));
        assert_eq!(server.recorder.session_new_count(), 0);
        assert!(server.control.was_shutdown());
        server.join();
    }

    // 6b. Server crash/EOF during resume -> ZERO session/new!
    {
        let (transport, server) = spawn_fake_server(|s| {
            s.handle_standard_initialize();
            let _req = s.expect_method("session/resume");
            s.kill();
        });
        let resume_req =
            AttachOrResumeRequest::new(bound_binding(TEST_SESSION_ID), TEST_SESSION_ID);
        let err = AcpSession::resume_with_transport(
            launch_cfg(),
            &resume_req,
            AcpResumeMode::Resume,
            transport,
            None,
            TIMEOUT,
        )
        .unwrap_err();
        assert!(matches!(err, AcpClientError::Exited(_)), "{err:?}");
        assert_eq!(server.recorder.session_new_count(), 0);
        server.join();
    }

    // 6c. Invalid UUID, mismatched binding, and missing vendor_session_id -> rejected BEFORE sending ANY frame!
    let bad_requests = [
        AttachOrResumeRequest::new(bound_binding("not-a-uuid"), "not-a-uuid"),
        AttachOrResumeRequest::new(
            bound_binding("00000000-0000-0000-0000-000000000000"),
            "00000000-0000-0000-0000-000000000000",
        ),
        AttachOrResumeRequest::new(bound_binding(TEST_SESSION_ID), OTHER_SESSION_ID),
        AttachOrResumeRequest::new(binding_seed(), TEST_SESSION_ID),
    ];
    for bad in bad_requests {
        let (transport, server) = spawn_fake_server(|s| {
            assert!(
                s.read_frame().is_none(),
                "invalid resume request must not write any wire frame"
            );
        });
        let err = AcpSession::resume_with_transport(
            launch_cfg(),
            &bad,
            AcpResumeMode::Resume,
            transport,
            None,
            TIMEOUT,
        )
        .unwrap_err();
        assert!(
            matches!(
                err,
                AcpClientError::MissingIdentity(_) | AcpClientError::IdentityMismatch(_)
            ),
            "unexpected error for {bad:?}: {err:?}"
        );
        assert!(server.recorder.snapshot().frames.is_empty());
        assert_eq!(server.recorder.session_new_count(), 0);
        server.join();
    }

    // 6d. AcpResumeMode::Load seeds prior message_ids and terminal tools from replay so prior
    // IDs cannot hijack future turns!
    {
        let (transport, server) = spawn_fake_server(|s| {
            s.handle_standard_initialize();
            let load = s.expect_method("session/load");
            assert_eq!(load["params"]["sessionId"], TEST_SESSION_ID);
            // Replay historical turn with messageId `msg-hist-1` and terminal tool `tc-hist`.
            s.send_update(
                TEST_SESSION_ID,
                json!({
                    "sessionUpdate": "user_message_chunk",
                    "messageId": "msg-hist-1",
                    "content": { "type": "text", "text": "old turn" }
                }),
                None,
            );
            s.send_update(
                TEST_SESSION_ID,
                json!({
                    "sessionUpdate": "tool_call",
                    "toolCallId": "tc-hist",
                    "status": "completed"
                }),
                None,
            );
            s.send_result(
                &load["id"],
                json!({
                    "sessionId": TEST_SESSION_ID,
                    "configOptions": carbon_config_options()
                }),
            );

            // Next live turn: late retransmission of `msg-hist-1` MUST NOT hijack observed_turn_id,
            // and late `tc-hist` in_progress MUST NOT wedge readiness!
            let p1 = s.expect_method("session/prompt");
            s.send_update(
                TEST_SESSION_ID,
                json!({
                    "sessionUpdate": "user_message_chunk",
                    "messageId": "msg-hist-1",
                    "content": { "type": "text", "text": "stale retransmit" }
                }),
                None,
            );
            s.send_update(
                TEST_SESSION_ID,
                json!({
                    "sessionUpdate": "tool_call",
                    "toolCallId": "tc-hist",
                    "status": "in_progress"
                }),
                None,
            );
            s.send_update(
                TEST_SESSION_ID,
                json!({
                    "sessionUpdate": "user_message_chunk",
                    "messageId": "msg-live-2",
                    "content": { "type": "text", "text": "fresh turn" }
                }),
                None,
            );
            s.send_result(&p1["id"], json!({ "stopReason": "end_turn" }));
            assert!(s.read_frame().is_none());
        });

        let resume_req =
            AttachOrResumeRequest::new(bound_binding(TEST_SESSION_ID), TEST_SESSION_ID);
        let session = AcpSession::resume_with_transport(
            launch_cfg(),
            &resume_req,
            AcpResumeMode::Load,
            transport,
            None,
            TIMEOUT,
        )
        .unwrap();
        assert_eq!(server.recorder.session_new_count(), 0);
        assert_eq!(
            session.observe(session.binding(), TIMEOUT),
            Ok(AdapterReadiness::ReadyIdle)
        );

        let req = TurnRequest::new(session.binding(), "req-post-load").unwrap();
        assert_eq!(
            session.deliver(req, "fresh turn", TIMEOUT),
            TurnDeliveryOutcome::Accepted {
                turn_id: Some("msg-live-2".to_owned()),
            }
        );
        assert_eq!(
            session.observe(session.binding(), TIMEOUT),
            Ok(AdapterReadiness::ReadyIdle)
        );

        drop(session);
        server.join();
    }
}

// ===========================================================================
// 7. Permission handling: allow_once-only, reject_once, cancel, lost reply
// ===========================================================================

#[test]
fn permission_handling_allow_once_only_refuses_allow_always_and_cancel_clears_pending() {
    // 7a. Server offers ONLY allow_always + reject_always -> AllowOnce AND Deny MUST refuse BEFORE writing!
    {
        let (transport, server) = spawn_fake_server(|s| {
            s.handle_standard_initialize();
            s.handle_standard_session_new(TEST_SESSION_ID);

            let p = s.expect_method("session/prompt");
            s.send_update(
                TEST_SESSION_ID,
                json!({
                    "sessionUpdate": "user_message_chunk",
                    "messageId": "turn-always-only",
                    "content": { "type": "text", "text": "run" }
                }),
                None,
            );
            s.send_permission_request(
                json!("perm-always-1"),
                TEST_SESSION_ID,
                "tc-always",
                always_only_permission_options(),
            );

            // Client refuses AllowOnce and Deny without writing any selection; then cancels cleanly!
            let cancel = s.expect_method("session/cancel");
            assert_eq!(cancel["params"]["sessionId"], TEST_SESSION_ID);
            let perm_cancel = s.read_frame().expect("permission cancelled response");
            assert_eq!(perm_cancel["id"], json!("perm-always-1"));
            assert_eq!(perm_cancel["result"]["outcome"]["outcome"], "cancelled");

            s.send_result(&p["id"], json!({ "stopReason": "cancelled" }));
            assert!(s.read_frame().is_none());
        });

        let session = AcpSession::launch_with_transport(
            launch_cfg(),
            binding_seed(),
            transport,
            None,
            TIMEOUT,
        )
        .unwrap();
        let binding = session.binding().clone();
        let turn = session
            .start_turn(TurnRequest::new(&binding, "req-always").unwrap(), "run")
            .unwrap();

        let perm_req = session
            .wait_for_pending_permission(TIMEOUT)
            .expect("pending permission");

        // AllowOnce refused before writing (never escalates to allow_always!).
        let mut p1 = PendingPermission::new(perm_req.clone()).unwrap();
        let resp_allow = p1.decide(&perm_req, PermissionDecision::AllowOnce).unwrap();
        assert!(session.respond(resp_allow, TIMEOUT).is_rejected());
        assert!(server.recorder.permission_responses().is_empty());

        // Deny also refused before writing when server only offers reject_always!
        let mut p2 = PendingPermission::new(perm_req.clone()).unwrap();
        let resp_deny = p2.decide(&perm_req, PermissionDecision::Deny).unwrap();
        assert!(session.respond(resp_deny, TIMEOUT).is_rejected());
        assert!(server.recorder.permission_responses().is_empty());

        // `session/cancel` cancels the pending permission and returns session to ReadyIdle!
        assert_eq!(
            session.interrupt(&binding, "turn-always-only", TIMEOUT),
            TurnDeliveryOutcome::Accepted {
                turn_id: Some("turn-always-only".to_owned()),
            }
        );
        assert!(session.pending_permissions().is_empty());
        assert_eq!(
            session.observe(&binding, TIMEOUT),
            Ok(AdapterReadiness::ReadyIdle)
        );
        assert!(session.wait_for_turn(&turn, TIMEOUT).is_accepted());

        // Subsequent permission reply for already-cancelled request is Rejected with 0 writes.
        let mut p3 = PendingPermission::new(perm_req.clone()).unwrap();
        let resp_late = p3.decide(&perm_req, PermissionDecision::Deny).unwrap();
        assert!(session.respond(resp_late, TIMEOUT).is_rejected());

        drop(session);
        server.join();
    }

    // 7b. Happy path AllowOnce selects strictly `allow_once` (numeric RpcId preserved) and confirms progress;
    // then Deny selects strictly `reject_once` (string RpcId preserved) and confirms progress;
    // then a live-timeout lost permission reply stays OutcomeUnknown.
    {
        let (transport, server) = spawn_fake_server(|s| {
            s.handle_standard_initialize();
            s.handle_standard_session_new(TEST_SESSION_ID);

            let p = s.expect_method("session/prompt");
            s.send_update(
                TEST_SESSION_ID,
                json!({
                    "sessionUpdate": "user_message_chunk",
                    "messageId": "turn-perm-happy",
                    "content": { "type": "text", "text": "tools" }
                }),
                None,
            );

            // Permission 1: numeric id 42 -> AllowOnce -> server sends ToolCallUpdate progress.
            s.send_permission_request(
                json!(42),
                TEST_SESSION_ID,
                "tc-1",
                standard_permission_options(),
            );
            let r1 = s.read_frame().unwrap();
            assert_eq!(r1["id"], json!(42));
            assert_eq!(r1["result"]["outcome"]["optionId"], "opt-allow-once");
            s.send_update(
                TEST_SESSION_ID,
                json!({
                    "sessionUpdate": "tool_call_update",
                    "toolCallId": "tc-1",
                    "status": "completed"
                }),
                None,
            );

            // Permission 2: string id "99" -> Deny -> server sends AgentMessageChunk progress.
            s.send_permission_request(
                json!("99"),
                TEST_SESSION_ID,
                "tc-2",
                standard_permission_options(),
            );
            let r2 = s.read_frame().unwrap();
            assert_eq!(r2["id"], json!("99"));
            assert_eq!(r2["result"]["outcome"]["optionId"], "opt-deny-once");
            s.send_update(
                TEST_SESSION_ID,
                json!({
                    "sessionUpdate": "agent_message_chunk",
                    "content": { "type": "text", "text": "Understood, skipped." }
                }),
                None,
            );

            // Permission 3: server drops ack (hangs until client closes).
            s.send_permission_request(
                json!("100"),
                TEST_SESSION_ID,
                "tc-3",
                standard_permission_options(),
            );
            let r3 = s.read_frame().unwrap();
            assert_eq!(r3["id"], json!("100"));
            assert_eq!(r3["result"]["outcome"]["optionId"], "opt-deny-once");
            let _ = p;
            let _ = s.read_frame();
        });

        let session = AcpSession::launch_with_transport(
            launch_cfg(),
            binding_seed(),
            transport,
            None,
            TIMEOUT,
        )
        .unwrap();
        let binding = session.binding().clone();
        let _turn = session
            .start_turn(TurnRequest::new(&binding, "req-happy").unwrap(), "tools")
            .unwrap();

        let pr1 = session.wait_for_pending_permission(TIMEOUT).unwrap();
        assert_eq!(pr1.request_id, "42");
        let mut pend1 = PendingPermission::new(pr1.clone()).unwrap();
        let resp1 = pend1.decide(&pr1, PermissionDecision::AllowOnce).unwrap();
        assert_eq!(
            session.respond(resp1, TIMEOUT),
            TurnDeliveryOutcome::Accepted {
                turn_id: Some("turn-perm-happy".to_owned()),
            }
        );

        let pr2 = session.wait_for_pending_permission(TIMEOUT).unwrap();
        assert_eq!(pr2.request_id, "99");
        let mut pend2 = PendingPermission::new(pr2.clone()).unwrap();
        let resp2 = pend2.decide(&pr2, PermissionDecision::Deny).unwrap();
        assert_eq!(
            session.respond(resp2, TIMEOUT),
            TurnDeliveryOutcome::Accepted {
                turn_id: Some("turn-perm-happy".to_owned()),
            }
        );

        let pr3 = session.wait_for_pending_permission(TIMEOUT).unwrap();
        assert_eq!(pr3.request_id, "100");
        let mut pend3 = PendingPermission::new(pr3.clone()).unwrap();
        let resp3 = pend3.decide(&pr3, PermissionDecision::Deny).unwrap();
        assert!(
            session
                .respond(resp3, Duration::from_millis(40))
                .is_outcome_unknown()
        );

        drop(session);
        server.join();
    }
}

// ===========================================================================
// 8. operation_support() keeps Reset and Compact explicitly Unsupported
// ===========================================================================

#[test]
fn operation_support_reports_reset_and_compact_unsupported() {
    let (transport, server) = spawn_fake_server(|s| {
        s.handle_standard_initialize();
        s.handle_standard_session_new(TEST_SESSION_ID);
    });

    let session =
        AcpSession::launch_with_transport(launch_cfg(), binding_seed(), transport, None, TIMEOUT)
            .unwrap();

    let support = session.operation_support();
    assert_eq!(
        support.status(AcpOperation::Reset),
        AcpOperationStatus::Unsupported
    );
    assert_eq!(
        support.status(AcpOperation::Compact),
        AcpOperationStatus::Unsupported
    );
    assert!(!support.is_supported(AcpOperation::Reset));
    assert!(!support.is_supported(AcpOperation::Compact));
    assert_eq!(
        support.status(AcpOperation::Approvals),
        AcpOperationStatus::Supported
    );
    assert_eq!(
        support.status(AcpOperation::Interrupt),
        AcpOperationStatus::Supported
    );
    assert_eq!(
        support.status(AcpOperation::ThreadIdentity),
        AcpOperationStatus::Supported
    );
    assert_eq!(
        support.status(AcpOperation::Usage),
        AcpOperationStatus::Supported
    );

    drop(session);
    server.join();
}

// ===========================================================================
// 9. Real Unix subprocess supervision: spawn, env/args, SIGKILL -> Exited,
//    and kill-on-drop reaping with ZERO leaked processes!
// ===========================================================================

#[cfg(unix)]
#[test]
fn real_unix_subprocess_spawn_sigkill_exited_and_kill_on_drop_reaping() {
    use std::fs;
    use std::os::unix::fs::PermissionsExt;

    let tmp = tempfile::tempdir().unwrap();
    let workspace = tmp.path().join("workspace");
    fs::create_dir_all(&workspace).unwrap();
    let args_log = tmp.path().join("args.txt");
    let env_log = tmp.path().join("env.txt");
    let grandchild_pid_file = tmp.path().join("grandchild.pid");

    // Minimal POSIX `/bin/sh` ACP responder script that:
    // - Records argv and selected env vars to temp files
    // - Spawns a long-lived background `sleep 30` grandchild in the SAME process group
    // - Handles `initialize` and `session/new` over stdio NDJSON
    // - Blocks waiting for stdin lines (and traps SIGTERM to test SIGKILL escalation if needed!)
    let script_path = tmp.path().join("fake-agy.sh");
    let script = format!(
        r#"#!/bin/sh
printf '%s\n' "$@" > "{args_log}"
printf 'AUTO_UPDATE=%s\nFL_LEAK=%s\nAGENT_LEAK=%s\nFERRO_LEAK=%s\n' \
    "${{AGY_CLI_DISABLE_AUTO_UPDATE:-}}" \
    "${{FL_TEST_SECRET:-}}" \
    "${{AGENT_TEST_SECRET:-}}" \
    "${{FERRO_TEST_SECRET:-}}" > "{env_log}"
echo "startup diagnostic line" >&2
sleep 30 &
echo $! > "{gc_pid}"
while IFS= read -r line; do
    case "$line" in
        *'"method":"initialize"'*)
            printf '%s\n' '{{"jsonrpc":"2.0","id":1,"result":{{"protocolVersion":1,"agentInfo":{{"name":"sh-acp","version":"1.6.5"}},"agentCapabilities":{{"loadSession":true,"sessionCapabilities":{{"list":{{}},"load":{{}},"resume":{{}},"close":{{}}}}}}}}}}'
            ;;
        *'"method":"session/new"'*)
            printf '%s\n' '{{"jsonrpc":"2.0","id":2,"result":{{"sessionId":"550e8400-e29b-41d4-a716-446655440000","configOptions":[]}}}}'
            ;;
    esac
done
"#,
        args_log = args_log.display(),
        env_log = env_log.display(),
        gc_pid = grandchild_pid_file.display(),
    );
    fs::write(&script_path, script).unwrap();
    let mut perms = fs::metadata(&script_path).unwrap().permissions();
    perms.set_mode(0o755);
    fs::set_permissions(&script_path, perms).unwrap();

    // Case A: launch real subprocess, verify args + env + stderr tail, then SIGKILL -> Exited.
    let mut cfg = AcpLaunchConfig::new(&workspace);
    cfg.binary = script_path.clone();

    let session_a = AcpSession::launch(cfg.clone(), binding_seed(), TIMEOUT).unwrap();
    let pid_a = session_a.child_pid().expect("real child pid");
    assert_eq!(
        session_a.observe(session_a.binding(), TIMEOUT),
        Ok(AdapterReadiness::ReadyIdle)
    );

    // Verify rendered CLI args & injected env.
    let recorded_args = fs::read_to_string(&args_log).unwrap();
    assert!(recorded_args.contains("acp\n"));
    assert!(recorded_args.contains("--stdio\n"));
    assert!(!recorded_args.contains("--dangerously-skip-permissions"));
    let recorded_env = fs::read_to_string(&env_log).unwrap();
    assert!(recorded_env.contains("AUTO_UPDATE=true\n"));
    assert!(recorded_env.contains("FL_LEAK=\n"));
    assert!(recorded_env.contains("AGENT_LEAK=\n"));
    assert!(recorded_env.contains("FERRO_LEAK=\n"));

    // SIGKILL child process and verify observe() reports Exited & deliver() refuses!
    unsafe {
        assert_eq!(libc::kill(pid_a as libc::pid_t, libc::SIGKILL), 0);
    }
    let deadline = std::time::Instant::now() + TIMEOUT;
    while session_a.observe(session_a.binding(), TIMEOUT) != Ok(AdapterReadiness::Exited) {
        assert!(
            std::time::Instant::now() < deadline,
            "timed out waiting for Exited after SIGKILL"
        );
        thread::sleep(Duration::from_millis(5));
    }
    let req = TurnRequest::new(session_a.binding(), "req-dead").unwrap();
    assert!(session_a.deliver(req, "hello", TIMEOUT).is_rejected());
    assert!(session_a.stderr_tail().contains("startup diagnostic line"));
    drop(session_a);

    // Verify process is reaped (ESRCH).
    let rc_a = unsafe { libc::kill(pid_a as libc::pid_t, 0) };
    assert_eq!(rc_a, -1);
    assert_eq!(
        std::io::Error::last_os_error().raw_os_error(),
        Some(libc::ESRCH)
    );

    // Case B: launch second real subprocess that ignores stdin EOF? Even with normal shell +
    // background `sleep 30` grandchild, verify Drop reaps BOTH the child AND its grandchild!
    let _ = fs::remove_file(&grandchild_pid_file);
    let session_b = AcpSession::launch(cfg, binding_seed(), TIMEOUT).unwrap();
    let pid_b = session_b.child_pid().expect("real child pid");
    let gc_pid: i32 = {
        let dl = std::time::Instant::now() + TIMEOUT;
        loop {
            if let Ok(raw) = fs::read_to_string(&grandchild_pid_file)
                && let Ok(parsed) = raw.trim().parse::<i32>()
            {
                break parsed;
            }
            assert!(std::time::Instant::now() < dl, "grandchild pid not written");
            thread::sleep(Duration::from_millis(5));
        }
    };

    // Both child and grandchild are alive before Drop.
    assert_eq!(unsafe { libc::kill(pid_b as libc::pid_t, 0) }, 0);
    assert_eq!(unsafe { libc::kill(gc_pid, 0) }, 0);

    drop(session_b);

    // Immediately after Drop, child MUST be reaped (ESRCH) and grandchild MUST be dead too!
    assert_eq!(unsafe { libc::kill(pid_b as libc::pid_t, 0) }, -1);
    assert_eq!(
        std::io::Error::last_os_error().raw_os_error(),
        Some(libc::ESRCH)
    );

    let gc_deadline = std::time::Instant::now() + TIMEOUT;
    loop {
        if unsafe { libc::kill(gc_pid, 0) } == -1
            && std::io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH)
        {
            break;
        }
        assert!(
            std::time::Instant::now() < gc_deadline,
            "grandchild pid {gc_pid} leaked after Drop!"
        );
        thread::sleep(Duration::from_millis(5));
    }

    // Case C: child ignores stdin EOF AND traps SIGTERM -> verifies SIGKILL process-group
    // escalation reaps it cleanly with zero leaked processes!
    let stubborn_path = tmp.path().join("stubborn-agy.sh");
    let stubborn = r#"#!/bin/sh
trap '' TERM
while IFS= read -r line; do
    case "$line" in
        *'"method":"initialize"'*)
            printf '%s\n' '{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":1,"agentInfo":{"name":"sh-acp","version":"1.6.5"},"agentCapabilities":{"loadSession":true,"sessionCapabilities":{"list":{},"load":{},"resume":{},"close":{}}}}}'
            ;;
        *'"method":"session/new"'*)
            printf '%s\n' '{"jsonrpc":"2.0","id":2,"result":{"sessionId":"550e8400-e29b-41d4-a716-446655440000","configOptions":[]}}'
            break
            ;;
    esac
done
sleep 30
"#;
    fs::write(&stubborn_path, stubborn).unwrap();
    let mut sp = fs::metadata(&stubborn_path).unwrap().permissions();
    sp.set_mode(0o755);
    fs::set_permissions(&stubborn_path, sp).unwrap();

    let mut stubborn_cfg = AcpLaunchConfig::new(&workspace);
    stubborn_cfg.binary = stubborn_path;
    let session_c = AcpSession::launch(stubborn_cfg, binding_seed(), TIMEOUT).unwrap();
    let pid_c = session_c.child_pid().expect("stubborn child pid");
    assert_eq!(unsafe { libc::kill(pid_c as libc::pid_t, 0) }, 0);
    drop(session_c);
    assert_eq!(unsafe { libc::kill(pid_c as libc::pid_t, 0) }, -1);
    assert_eq!(
        std::io::Error::last_os_error().raw_os_error(),
        Some(libc::ESRCH)
    );
}

// ===========================================================================
// 10. Additional fault-injection: RPC error classification, Leg-2 live recovery,
//     corrupt frames, non-cancelled interrupt, and posture/live config updates
// ===========================================================================

#[test]
fn prompt_error_classification_pre_execution_vs_transport_uncertainty() {
    // Pre-execution JSON-RPC errors (-32000, -32002, -32602) return Rejected & leave ReadyIdle;
    // internal error (-32603) latches fence & returns OutcomeUnknown.
    let (transport, server) = spawn_fake_server(|s| {
        s.handle_standard_initialize();
        s.handle_standard_session_new(TEST_SESSION_ID);

        for (code, msg) in [
            (ERR_AUTH_REQUIRED, "token expired"),
            (ERR_SESSION_NOT_FOUND, "session gone"),
            (ERR_INVALID_PARAMS, "bad prompt"),
        ] {
            let p = s.expect_method("session/prompt");
            s.send_error(&p["id"], code, msg);
        }

        // -32603 internal error -> OutcomeUnknown + latched fence!
        let p4 = s.expect_method("session/prompt");
        s.send_error(&p4["id"], -32603, "internal crash mid-turn");
        assert!(s.read_frame().is_none());
    });

    let session =
        AcpSession::launch_with_transport(launch_cfg(), binding_seed(), transport, None, TIMEOUT)
            .unwrap();
    let binding = session.binding().clone();

    // Zero timeout rejects BEFORE writing a single byte!
    let req_zero = TurnRequest::new(&binding, "req-zero").unwrap();
    assert!(
        session
            .deliver(req_zero, "hi", Duration::ZERO)
            .is_rejected()
    );
    assert_eq!(server.recorder.prompt_count(), 0);

    for (idx, req_id) in ["req-auth", "req-notfound", "req-badparam"]
        .into_iter()
        .enumerate()
    {
        let req = TurnRequest::new(&binding, req_id).unwrap();
        let outcome = session.deliver(req, "hi", TIMEOUT);
        assert!(outcome.is_rejected(), "idx={idx} got {outcome:?}");
        assert_eq!(
            session.observe(&binding, TIMEOUT),
            Ok(AdapterReadiness::ReadyIdle)
        );
    }

    let req_internal = TurnRequest::new(&binding, "req-internal").unwrap();
    assert!(
        session
            .deliver(req_internal, "hi", TIMEOUT)
            .is_outcome_unknown()
    );
    assert_eq!(
        session.observe(&binding, TIMEOUT),
        Ok(AdapterReadiness::Busy)
    );
    // Blind retry rejected while fenced.
    assert!(session.deliver(req_internal, "hi", TIMEOUT).is_rejected());
    assert_eq!(server.recorder.prompt_count(), 4);

    drop(session);
    server.join();

    // Malformed `session/prompt` result (missing stopReason) -> OutcomeUnknown + fence.
    {
        let (transport, server) = spawn_fake_server(|s| {
            s.handle_standard_initialize();
            s.handle_standard_session_new(TEST_SESSION_ID);
            let p = s.expect_method("session/prompt");
            s.send_result(&p["id"], json!({ "unexpected": true }));
            assert!(s.read_frame().is_none());
        });
        let session = AcpSession::launch_with_transport(
            launch_cfg(),
            binding_seed(),
            transport,
            None,
            TIMEOUT,
        )
        .unwrap();
        let req = TurnRequest::new(session.binding(), "req-malformed").unwrap();
        assert!(session.deliver(req, "hi", TIMEOUT).is_outcome_unknown());
        assert_eq!(
            session.observe(session.binding(), TIMEOUT),
            Ok(AdapterReadiness::Busy)
        );
        drop(session);
        server.join();
    }

    // Duplicate-key corrupt JSON frame mid-turn -> OutcomeUnknown + reader shuts down cleanly.
    {
        let (transport, server) = spawn_fake_server(|s| {
            s.handle_standard_initialize();
            s.handle_standard_session_new(TEST_SESSION_ID);
            let _p = s.expect_method("session/prompt");
            s.send_raw(r#"{"jsonrpc":"2.0","id":3,"result":{"stopReason":"end_turn","stopReason":"cancelled"}}"#);
        });
        let session = AcpSession::launch_with_transport(
            launch_cfg(),
            binding_seed(),
            transport,
            None,
            TIMEOUT,
        )
        .unwrap();
        let req = TurnRequest::new(session.binding(), "req-corrupt").unwrap();
        assert!(session.deliver(req, "hi", TIMEOUT).is_outcome_unknown());
        assert_eq!(
            session.observe(session.binding(), TIMEOUT),
            Ok(AdapterReadiness::Exited)
        );
        drop(session);
        server.join();
    }
}

#[test]
fn live_timeout_leg2_reconcile_clears_fence_and_recovers_next_turn() {
    let release_late_reply = Arc::new(Barrier::new(2));
    let release_late_reply_srv = Arc::clone(&release_late_reply);

    let (transport, server) = spawn_fake_server(move |s| {
        s.handle_standard_initialize();
        s.handle_standard_session_new(TEST_SESSION_ID);

        // Turn 1: emits messageId `msg-leg2-live` + active tool `tc-leg2`, then delays reply!
        let p1 = s.expect_method("session/prompt");
        s.send_update(
            TEST_SESSION_ID,
            json!({
                "sessionUpdate": "user_message_chunk",
                "messageId": "msg-leg2-live",
                "content": { "type": "text", "text": "slow turn" }
            }),
            None,
        );
        s.send_update(
            TEST_SESSION_ID,
            json!({
                "sessionUpdate": "tool_call",
                "toolCallId": "tc-leg2",
                "status": "in_progress"
            }),
            None,
        );

        release_late_reply_srv.wait();
        // Send late reply for p1 after client already timed out & reconciled.
        s.send_result(&p1["id"], json!({ "stopReason": "end_turn" }));

        // Turn 2 proceeds cleanly after fence cleared!
        let p2 = s.expect_method("session/prompt");
        s.send_update(
            TEST_SESSION_ID,
            json!({
                "sessionUpdate": "user_message_chunk",
                "messageId": "msg-turn-2",
                "content": { "type": "text", "text": "after recovery" }
            }),
            None,
        );
        s.send_result(&p2["id"], json!({ "stopReason": "end_turn" }));
        assert!(s.read_frame().is_none());
    });

    // Replay proves acceptance via Leg 2 (`observed_turn_id == "msg-leg2-live"`, NO clientRequestId!)
    // AND shows `tc-leg2` completed so `seed_from_replay` clears the active tool cleanly!
    let replay_loader = StaticReplayLoader::ok(vec![
        user_chunk_update(TEST_SESSION_ID, "slow turn", Some("msg-leg2-live"), None),
        AcpSessionUpdate {
            session_id: AcpSessionId::parse(TEST_SESSION_ID).unwrap(),
            kind: AcpSessionUpdateKind::ToolCallUpdate(
                ferrohost_antigravity_acp_protocol::AcpToolCallUpdate {
                    tool_call_id: "tc-leg2".to_owned(),
                    title: None,
                    kind: None,
                    status: Some(ferrohost_antigravity_acp_protocol::AcpToolCallStatus::Completed),
                    raw_output: None,
                },
            ),
            message_id: None,
            client_request_id: None,
        },
    ]);

    let session =
        AcpSession::launch_with_transport(launch_cfg(), binding_seed(), transport, None, TIMEOUT)
            .unwrap()
            .with_reconcile_loader(replay_loader);
    let binding = session.binding().clone();

    let req1 = TurnRequest::new(&binding, "req-leg2-1").unwrap();
    assert!(
        session
            .deliver(req1, "slow turn", Duration::from_millis(50))
            .is_outcome_unknown()
    );
    assert_eq!(
        session.observe(&binding, TIMEOUT),
        Ok(AdapterReadiness::Busy)
    );

    // Reconcile clears the fence AND clears `tc-leg2` via `seed_from_replay`,
    // yet the timed-out `session/prompt` RPC has NOT received its late server reply yet,
    // so `observe()` MUST remain `Busy` and concurrent `deliver()` MUST be `Rejected`!
    assert_eq!(
        session.reconcile(req1, TIMEOUT),
        TurnDeliveryOutcome::Accepted {
            turn_id: Some("msg-leg2-live".to_owned()),
        }
    );
    assert_eq!(
        session.observe(&binding, TIMEOUT),
        Ok(AdapterReadiness::Busy)
    );
    let concurrent_req = TurnRequest::new(&binding, "req-leg2-concurrent").unwrap();
    assert!(
        session
            .deliver(
                concurrent_req,
                "too early while timed-out prompt still running",
                TIMEOUT
            )
            .is_rejected()
    );
    assert_eq!(server.recorder.prompt_count(), 1);

    // Release late stale reply from Turn 1 -> observe transitions to ReadyIdle, then Turn 2 succeeds!
    release_late_reply.wait();
    let deadline = std::time::Instant::now() + TIMEOUT;
    while session.observe(&binding, TIMEOUT) != Ok(AdapterReadiness::ReadyIdle) {
        assert!(
            std::time::Instant::now() < deadline,
            "timed out waiting for ReadyIdle after late timed-out prompt reply"
        );
        thread::sleep(Duration::from_millis(2));
    }

    let req2 = TurnRequest::new(&binding, "req-leg2-2").unwrap();
    assert_eq!(
        session.deliver(req2, "after recovery", TIMEOUT),
        TurnDeliveryOutcome::Accepted {
            turn_id: Some("msg-turn-2".to_owned()),
        }
    );
    assert_eq!(server.recorder.prompt_count(), 2);

    drop(session);
    server.join();
}

#[test]
fn interrupt_returns_outcome_unknown_when_turn_ends_without_cancelled_and_posture_plan_applies() {
    let (transport, server) = spawn_fake_server(|s| {
        s.handle_standard_initialize();
        s.handle_standard_session_new(TEST_SESSION_ID);

        // `AcpLaunchPosture::Plan` de-escalates from `default` to `plan` on launch!
        let set_mode = s.expect_method("session/set_mode");
        assert_eq!(set_mode["params"]["modeId"], "plan");
        s.send_result(&set_mode["id"], json!({}));

        let p = s.expect_method("session/prompt");
        s.send_update(
            TEST_SESSION_ID,
            json!({
                "sessionUpdate": "user_message_chunk",
                "messageId": "turn-noncancel",
                "content": { "type": "text", "text": "fast finish" }
            }),
            None,
        );
        // Server also pushes an async `current_mode_update` notification.
        s.send_update(
            TEST_SESSION_ID,
            json!({
                "sessionUpdate": "current_mode_update",
                "currentModeId": "default"
            }),
            None,
        );

        let _cancel = s.expect_method("session/cancel");
        // Server finished naturally with `end_turn` instead of `cancelled`!
        s.send_result(&p["id"], json!({ "stopReason": "end_turn" }));
        assert!(s.read_frame().is_none());
    });

    let mut cfg = launch_cfg();
    cfg.posture = ferrohost_antigravity_acp_protocol::AcpLaunchPosture::Plan;
    let session =
        AcpSession::launch_with_transport(cfg, binding_seed(), transport, None, TIMEOUT).unwrap();
    assert_eq!(
        session.config().mode.as_ref().unwrap().current_value,
        "plan"
    );

    let binding = session.binding().clone();
    let _turn = session
        .start_turn(TurnRequest::new(&binding, "req-nc").unwrap(), "fast finish")
        .unwrap();
    assert_eq!(
        session.wait_for_active_turn_id(TIMEOUT).as_deref(),
        Some("turn-noncancel")
    );

    // Zero-timeout interrupt is rejected before writing!
    assert!(
        session
            .interrupt(&binding, "turn-noncancel", Duration::ZERO)
            .is_rejected()
    );
    assert_eq!(server.recorder.cancel_count(), 0);

    // Non-cancelled stop_reason during interrupt MUST return OutcomeUnknown (not Accepted)!
    assert!(
        session
            .interrupt(&binding, "turn-noncancel", TIMEOUT)
            .is_outcome_unknown()
    );
    assert_eq!(
        session.config().mode.as_ref().unwrap().current_value,
        "default"
    );

    drop(session);
    server.join();
}

// ===========================================================================
// 11. Regression tests for review findings (interrupt pending-permission
//     cleanup, correlated permission progress & fencing, resume posture
//     enforcement, sanitized replay probe, checked fenced replay, and
//     resolved AllowOnce premature-end_turn tool guard)
// ===========================================================================

#[test]
fn interrupt_with_pending_permission_non_cancelled_end_turn_does_not_wedge_readiness() {
    let (transport, server) = spawn_fake_server(|s| {
        s.handle_standard_initialize();
        s.handle_standard_session_new(TEST_SESSION_ID);

        let p1 = s.expect_method("session/prompt");
        s.send_update(
            TEST_SESSION_ID,
            json!({
                "sessionUpdate": "user_message_chunk",
                "messageId": "turn-int-perm",
                "content": { "type": "text", "text": "work" }
            }),
            None,
        );
        s.send_permission_request(
            json!("perm-int-1"),
            TEST_SESSION_ID,
            "tc-int-1",
            standard_permission_options(),
        );

        let cancel = s.expect_method("session/cancel");
        assert_eq!(cancel["params"]["sessionId"], TEST_SESSION_ID);
        let perm_cancel = s.read_frame().expect("expected permission cancelled frame");
        assert_eq!(perm_cancel["id"], json!("perm-int-1"));
        assert_eq!(perm_cancel["result"]["outcome"]["outcome"], "cancelled");

        // Server ignores cancel and ends turn with non-Cancelled `end_turn`!
        s.send_result(&p1["id"], json!({ "stopReason": "end_turn" }));

        // Subsequent turn MUST be accepted (session MUST NOT be permanently wedged at Busy).
        let p2 = s.expect_method("session/prompt");
        s.send_update(
            TEST_SESSION_ID,
            json!({
                "sessionUpdate": "user_message_chunk",
                "messageId": "turn-after-int",
                "content": { "type": "text", "text": "next" }
            }),
            None,
        );
        s.send_result(&p2["id"], json!({ "stopReason": "end_turn" }));
        assert!(s.read_frame().is_none());
    });

    let session =
        AcpSession::launch_with_transport(launch_cfg(), binding_seed(), transport, None, TIMEOUT)
            .unwrap();
    let binding = session.binding().clone();
    let turn1 = session
        .start_turn(TurnRequest::new(&binding, "req-int-perm").unwrap(), "work")
        .unwrap();

    let _perm = session
        .wait_for_pending_permission(TIMEOUT)
        .expect("pending permission");
    assert!(
        session
            .interrupt(&binding, "turn-int-perm", TIMEOUT)
            .is_outcome_unknown()
    );
    assert!(session.wait_for_turn(&turn1, TIMEOUT).is_accepted());
    assert!(session.pending_permissions().is_empty());
    assert!(session.pending_acp_permissions().is_empty());
    assert_eq!(
        session.observe(&binding, TIMEOUT),
        Ok(AdapterReadiness::ReadyIdle)
    );

    let req2 = TurnRequest::new(&binding, "req-after-int").unwrap();
    assert_eq!(
        session.deliver(req2, "next", TIMEOUT),
        TurnDeliveryOutcome::Accepted {
            turn_id: Some("turn-after-int".to_owned()),
        }
    );

    drop(session);
    server.join();

    // Also verify RPC error during cancel with a pending permission clears pending permissions
    // (no permission wedge) while preserving the execution-evidence fence until reconciled.
    {
        let (transport, server) = spawn_fake_server(|s| {
            s.handle_standard_initialize();
            s.handle_standard_session_new(TEST_SESSION_ID);

            let p1 = s.expect_method("session/prompt");
            s.send_update(
                TEST_SESSION_ID,
                json!({
                    "sessionUpdate": "user_message_chunk",
                    "messageId": "turn-int-err",
                    "content": { "type": "text", "text": "work" }
                }),
                None,
            );
            s.send_permission_request(
                json!("perm-int-err"),
                TEST_SESSION_ID,
                "tc-int-err",
                standard_permission_options(),
            );

            let _cancel = s.expect_method("session/cancel");
            let perm_cancel = s.read_frame().expect("permission cancelled frame");
            assert_eq!(perm_cancel["id"], json!("perm-int-err"));
            assert_eq!(perm_cancel["result"]["outcome"]["outcome"], "cancelled");

            s.send_error(&p1["id"], ERR_INVALID_PARAMS, "prompt failed during cancel");
            assert!(s.read_frame().is_none());
        });

        let session = AcpSession::launch_with_transport(
            launch_cfg(),
            binding_seed(),
            transport,
            None,
            TIMEOUT,
        )
        .unwrap()
        .with_reconcile_loader(StaticReplayLoader::ok(vec![user_chunk_update(
            TEST_SESSION_ID,
            "work",
            Some("turn-int-err"),
            Some("req-int-err"),
        )]));
        let binding = session.binding().clone();
        let req1 = TurnRequest::new(&binding, "req-int-err").unwrap();
        let turn1 = session.start_turn(req1, "work").unwrap();
        let _perm = session
            .wait_for_pending_permission(TIMEOUT)
            .expect("pending permission");
        assert!(
            session
                .interrupt(&binding, "turn-int-err", TIMEOUT)
                .is_outcome_unknown()
        );
        // Because live execution evidence arrived before `-32602`, the turn is OutcomeUnknown
        // (fenced Busy), yet cancelled pending permissions are cleared cleanly so reconciling the
        // fence restores ReadyIdle immediately!
        assert!(session.wait_for_turn(&turn1, TIMEOUT).is_outcome_unknown());
        assert!(session.pending_permissions().is_empty());
        assert!(session.pending_acp_permissions().is_empty());
        assert_eq!(
            session.observe(&binding, TIMEOUT),
            Ok(AdapterReadiness::Busy)
        );
        assert!(session.reconcile(req1, TIMEOUT).is_accepted());
        assert_eq!(
            session.observe(&binding, TIMEOUT),
            Ok(AdapterReadiness::ReadyIdle)
        );
        drop(session);
        server.join();
    }
}

#[test]
fn permission_respond_ignores_unrelated_tool_statusless_update_and_second_permission_and_fences_unknown()
 {
    // Subcase A: AllowOnce whose reply is dropped while unrelated tool completes, same tool emits
    // status-less and Pending updates, a second permission request arrives, and an assistant chunk
    // streams. Must return OutcomeUnknown, refuse re-decision, and stay fenced at Busy even after
    // `end_turn`!
    {
        let finish_turn = Arc::new(Barrier::new(2));
        let finish_turn_srv = Arc::clone(&finish_turn);

        let (transport, server) = spawn_fake_server(move |s| {
            s.handle_standard_initialize();
            s.handle_standard_session_new(TEST_SESSION_ID);

            let p = s.expect_method("session/prompt");
            s.send_update(
                TEST_SESSION_ID,
                json!({
                    "sessionUpdate": "user_message_chunk",
                    "messageId": "turn-perm-noise",
                    "content": { "type": "text", "text": "run tools" }
                }),
                None,
            );
            s.send_permission_request(
                json!("perm-target"),
                TEST_SESSION_ID,
                "tc-target",
                standard_permission_options(),
            );

            let reply = s.read_frame().expect("permission reply");
            assert_eq!(reply["id"], json!("perm-target"));
            assert_eq!(reply["result"]["outcome"]["optionId"], "opt-allow-once");

            // Emit ONLY non-confirming noise (NEVER a non-Pending status change for `tc-target`):
            // 1. Status-less ToolCallUpdate for `tc-target`
            s.send_update(
                TEST_SESSION_ID,
                json!({
                    "sessionUpdate": "tool_call_update",
                    "toolCallId": "tc-target",
                    "title": "still waiting"
                }),
                None,
            );
            // 2. Pending ToolCallUpdate for `tc-target`
            s.send_update(
                TEST_SESSION_ID,
                json!({
                    "sessionUpdate": "tool_call_update",
                    "toolCallId": "tc-target",
                    "status": "pending"
                }),
                None,
            );
            // 3. Completed ToolCallUpdate for an UNRELATED tool
            s.send_update(
                TEST_SESSION_ID,
                json!({
                    "sessionUpdate": "tool_call_update",
                    "toolCallId": "tc-unrelated",
                    "status": "completed"
                }),
                None,
            );
            // 4. Incoming second `session/request_permission`
            s.send_permission_request(
                json!("perm-second"),
                TEST_SESSION_ID,
                "tc-second",
                standard_permission_options(),
            );
            // 5. Assistant chunk (must NOT confirm AllowOnce, nor confirm while perm-second is pending)
            s.send_update(
                TEST_SESSION_ID,
                json!({
                    "sessionUpdate": "agent_message_chunk",
                    "content": { "type": "text", "text": "unrelated commentary" }
                }),
                None,
            );

            finish_turn_srv.wait();
            // Even if the server later emits `end_turn`, the unresolved OutcomeUnknown permission
            // keeps the session fenced!
            s.send_result(&p["id"], json!({ "stopReason": "end_turn" }));
            assert!(s.read_frame().is_none());
        });

        let session = AcpSession::launch_with_transport(
            launch_cfg(),
            binding_seed(),
            transport,
            None,
            TIMEOUT,
        )
        .unwrap();
        let binding = session.binding().clone();
        let turn = session
            .start_turn(
                TurnRequest::new(&binding, "req-perm-noise").unwrap(),
                "run tools",
            )
            .unwrap();

        let pr1 = session
            .wait_for_pending_permission(TIMEOUT)
            .expect("perm-target");
        assert_eq!(pr1.request_id, "perm-target");
        let mut pending = PendingPermission::new(pr1.clone()).unwrap();
        let resp = pending.decide(&pr1, PermissionDecision::AllowOnce).unwrap();

        assert!(
            session
                .respond(resp, Duration::from_millis(80))
                .is_outcome_unknown()
        );
        // Re-deciding `perm-target` is strictly rejected with zero extra writes.
        let mut retry_pending = PendingPermission::new(pr1.clone()).unwrap();
        let retry_resp = retry_pending
            .decide(&pr1, PermissionDecision::Deny)
            .unwrap();
        assert!(session.respond(retry_resp, TIMEOUT).is_rejected());
        assert_eq!(server.recorder.permission_responses().len(), 1);

        // Even after `end_turn`, `tracker.pending_permissions` still holds `perm-target`, keeping
        // the session fenced at Busy and rejecting subsequent `deliver()`!
        finish_turn.wait();
        assert!(session.wait_for_turn(&turn, TIMEOUT).is_accepted());
        assert_eq!(
            session.observe(&binding, TIMEOUT),
            Ok(AdapterReadiness::Busy)
        );
        assert!(
            session
                .deliver(
                    TurnRequest::new(&binding, "req-after-fenced-perm").unwrap(),
                    "blocked",
                    TIMEOUT,
                )
                .is_rejected()
        );
        assert_eq!(server.recorder.prompt_count(), 1);

        drop(session);
        server.join();
    }

    // Subcase B: Deny whose reply is dropped while an unrelated tool updates and a second
    // permission arrives before an assistant chunk -> must NOT falsely mark Deny as Accepted!
    {
        let (transport, server) = spawn_fake_server(|s| {
            s.handle_standard_initialize();
            s.handle_standard_session_new(TEST_SESSION_ID);

            let _p = s.expect_method("session/prompt");
            s.send_update(
                TEST_SESSION_ID,
                json!({
                    "sessionUpdate": "user_message_chunk",
                    "messageId": "turn-deny-noise",
                    "content": { "type": "text", "text": "deny test" }
                }),
                None,
            );
            s.send_permission_request(
                json!("perm-deny-1"),
                TEST_SESSION_ID,
                "tc-deny-1",
                standard_permission_options(),
            );
            let reply = s.read_frame().expect("deny reply");
            assert_eq!(reply["id"], json!("perm-deny-1"));
            assert_eq!(reply["result"]["outcome"]["optionId"], "opt-deny-once");

            s.send_update(
                TEST_SESSION_ID,
                json!({
                    "sessionUpdate": "tool_call_update",
                    "toolCallId": "tc-other",
                    "status": "completed"
                }),
                None,
            );
            s.send_permission_request(
                json!("perm-deny-2"),
                TEST_SESSION_ID,
                "tc-deny-2",
                standard_permission_options(),
            );
            s.send_update(
                TEST_SESSION_ID,
                json!({
                    "sessionUpdate": "agent_message_chunk",
                    "content": { "type": "text", "text": "chunk while another permission pending" }
                }),
                None,
            );
            let _ = s.read_frame();
        });

        let session = AcpSession::launch_with_transport(
            launch_cfg(),
            binding_seed(),
            transport,
            None,
            TIMEOUT,
        )
        .unwrap();
        let binding = session.binding().clone();
        let _turn = session
            .start_turn(
                TurnRequest::new(&binding, "req-deny-noise").unwrap(),
                "deny test",
            )
            .unwrap();

        let pr1 = session
            .wait_for_pending_permission(TIMEOUT)
            .expect("perm-deny-1");
        let mut pending = PendingPermission::new(pr1.clone()).unwrap();
        let resp = pending.decide(&pr1, PermissionDecision::Deny).unwrap();
        assert!(
            session
                .respond(resp, Duration::from_millis(80))
                .is_outcome_unknown()
        );
        assert_eq!(
            session.observe(&binding, TIMEOUT),
            Ok(AdapterReadiness::Busy)
        );

        drop(session);
        server.join();
    }
}

#[test]
fn resume_and_load_enforce_launch_posture_downgrade_and_refuse_escalation() {
    let saved_accept_edits_config = || {
        let mut opts = carbon_config_options();
        opts[2]["currentValue"] = json!("accept-edits");
        opts
    };

    // 5a. Both `Resume` and `Load` saved in `accept-edits` downgrade to `plan` under `Plan`.
    for mode in [AcpResumeMode::Resume, AcpResumeMode::Load] {
        let expected_method = match mode {
            AcpResumeMode::Resume => "session/resume",
            AcpResumeMode::Load => "session/load",
        };
        let cfg_opts = saved_accept_edits_config();
        let (transport, server) = spawn_fake_server(move |s| {
            s.handle_standard_initialize();
            let req = s.expect_method(expected_method);
            assert_eq!(req["params"]["sessionId"], TEST_SESSION_ID);
            s.send_result(
                &req["id"],
                json!({
                    "sessionId": TEST_SESSION_ID,
                    "configOptions": cfg_opts,
                }),
            );
            let set_mode = s.expect_method("session/set_mode");
            assert_eq!(set_mode["params"]["sessionId"], TEST_SESSION_ID);
            assert_eq!(set_mode["params"]["modeId"], "plan");
            s.send_result(&set_mode["id"], json!({}));
            assert!(s.read_frame().is_none());
        });

        let mut cfg = launch_cfg();
        cfg.posture = ferrohost_antigravity_acp_protocol::AcpLaunchPosture::Plan;
        let resume_req =
            AttachOrResumeRequest::new(bound_binding(TEST_SESSION_ID), TEST_SESSION_ID);
        let session =
            AcpSession::resume_with_transport(cfg, &resume_req, mode, transport, None, TIMEOUT)
                .unwrap();
        assert_eq!(
            session.config().mode.as_ref().unwrap().current_value,
            "plan"
        );
        assert_eq!(server.recorder.session_new_count(), 0);
        drop(session);
        server.join();
    }

    // 5b. If server fails the downgrade `session/set_mode("plan")`, resume MUST fail (never
    // silently stay in `accept-edits`!).
    {
        let cfg_opts = saved_accept_edits_config();
        let (transport, server) = spawn_fake_server(move |s| {
            s.handle_standard_initialize();
            let req = s.expect_method("session/resume");
            s.send_result(
                &req["id"],
                json!({
                    "sessionId": TEST_SESSION_ID,
                    "configOptions": cfg_opts,
                }),
            );
            let set_mode = s.expect_method("session/set_mode");
            assert_eq!(set_mode["params"]["modeId"], "plan");
            s.send_error(&set_mode["id"], ERR_INVALID_PARAMS, "cannot change mode");
            assert!(s.read_frame().is_none());
        });

        let mut cfg = launch_cfg();
        cfg.posture = ferrohost_antigravity_acp_protocol::AcpLaunchPosture::Plan;
        let resume_req =
            AttachOrResumeRequest::new(bound_binding(TEST_SESSION_ID), TEST_SESSION_ID);
        let err = AcpSession::resume_with_transport(
            cfg,
            &resume_req,
            AcpResumeMode::Resume,
            transport,
            None,
            TIMEOUT,
        )
        .unwrap_err();
        assert_eq!(err.rpc_error_code(), Some(ERR_INVALID_PARAMS));
        assert!(server.control.was_shutdown());
        server.join();
    }

    // 5c. Session saved in `plan` resumed under `Default` refuses silent escalation BEFORE writing!
    {
        let mut plan_opts = carbon_config_options();
        plan_opts[2]["currentValue"] = json!("plan");
        let (transport, server) = spawn_fake_server(move |s| {
            s.handle_standard_initialize();
            let req = s.expect_method("session/resume");
            s.send_result(
                &req["id"],
                json!({
                    "sessionId": TEST_SESSION_ID,
                    "configOptions": plan_opts,
                }),
            );
            assert!(
                s.read_frame().is_none(),
                "must refuse silent escalation from plan -> default without sending set_mode"
            );
        });

        let resume_req =
            AttachOrResumeRequest::new(bound_binding(TEST_SESSION_ID), TEST_SESSION_ID);
        let err = AcpSession::resume_with_transport(
            launch_cfg(),
            &resume_req,
            AcpResumeMode::Resume,
            transport,
            None,
            TIMEOUT,
        )
        .unwrap_err();
        assert!(
            matches!(
                err,
                AcpClientError::PrivilegeEscalationRefused { ref from, ref to }
                    if from == "plan" && to == "default"
            ),
            "unexpected error: {err:?}"
        );
        assert!(server.control.was_shutdown());
        server.join();
    }
}

#[test]
fn reconcile_wire_probe_uses_sanitized_read_only_config() {
    let (transport, server) = spawn_fake_server(|s| {
        s.handle_standard_initialize();
        let new_req = s.expect_method("session/new");
        assert_eq!(new_req["params"]["mcpServers"].as_array().unwrap().len(), 1);
        s.send_result(
            &new_req["id"],
            json!({
                "sessionId": TEST_SESSION_ID,
                "configOptions": carbon_config_options(),
            }),
        );
        let _p = s.expect_method("session/prompt");
        s.close_stdout();
    });

    let replay_loader = WireReplayLoader::new(|s| {
        s.handle_standard_initialize();
        let load = s.expect_method("session/load");
        assert_eq!(load["params"]["sessionId"], TEST_SESSION_ID);
        assert_eq!(
            load["params"]["mcpServers"],
            json!([]),
            "read-only replay probe must strip mcpServers"
        );
        s.send_update(
            TEST_SESSION_ID,
            json!({
                "sessionUpdate": "user_message_chunk",
                "messageId": "msg-sanitized",
                "content": { "type": "text", "text": "hi" }
            }),
            Some(json!({ "clientRequestId": "req-sanitized" })),
        );
        s.send_result(&load["id"], json!({ "configOptions": [] }));
        assert!(s.read_frame().is_none());
    });

    let mut cfg = launch_cfg();
    cfg.posture = ferrohost_antigravity_acp_protocol::AcpLaunchPosture::Bypass;
    cfg.log_file = Some(std::path::PathBuf::from(test_abs_path("tmp/live-acp.log")));
    cfg.mcp_servers = vec![json!({ "name": "live-mcp", "command": "mcp-tool" })];
    cfg.system_prompt_append = Some("Live system prompt".to_owned());

    let session = AcpSession::launch_with_transport(cfg, binding_seed(), transport, None, TIMEOUT)
        .unwrap()
        .with_reconcile_loader(Arc::clone(&replay_loader) as _);
    let binding = session.binding().clone();
    let req = TurnRequest::new(&binding, "req-sanitized").unwrap();

    assert!(session.deliver(req, "hi", TIMEOUT).is_outcome_unknown());
    assert_eq!(
        session.reconcile(req, TIMEOUT),
        TurnDeliveryOutcome::Accepted {
            turn_id: Some("msg-sanitized".to_owned()),
        }
    );

    drop(session);
    server.join();
}

#[test]
fn reconcile_uses_checked_tracker_fenced_replay_across_live_conflicts_and_active_tools() {
    // 7a. Before-disconnect contradiction `(M, req-a)` + `(M, req-b)`, then EOF, followed by
    // partial replay `[(M, req-a)]` -> MUST return OutcomeUnknown and NEVER clear the fence!
    {
        let (transport, server) = spawn_fake_server(|s| {
            s.handle_standard_initialize();
            s.handle_standard_session_new(TEST_SESSION_ID);

            let _p = s.expect_method("session/prompt");
            s.send_update(
                TEST_SESSION_ID,
                json!({
                    "sessionUpdate": "agent_message_chunk",
                    "messageId": "msg-conflict-before",
                    "content": { "type": "text", "text": "part 1" }
                }),
                Some(json!({ "clientRequestId": "req-a" })),
            );
            s.send_update(
                TEST_SESSION_ID,
                json!({
                    "sessionUpdate": "agent_message_chunk",
                    "messageId": "msg-conflict-before",
                    "content": { "type": "text", "text": "conflicting claim" }
                }),
                Some(json!({ "clientRequestId": "req-b" })),
            );
            s.close_stdout();
        });

        let partial_replay = StaticReplayLoader::ok(vec![user_chunk_update(
            TEST_SESSION_ID,
            "hello",
            Some("msg-conflict-before"),
            Some("req-a"),
        )]);
        let session = AcpSession::launch_with_transport(
            launch_cfg(),
            binding_seed(),
            transport,
            None,
            TIMEOUT,
        )
        .unwrap()
        .with_reconcile_loader(Arc::clone(&partial_replay) as _);
        let binding = session.binding().clone();
        let req_a = TurnRequest::new(&binding, "req-a").unwrap();

        assert!(
            session
                .deliver(req_a, "hello", TIMEOUT)
                .is_outcome_unknown()
        );
        assert!(session.reconcile(req_a, TIMEOUT).is_outcome_unknown());
        assert_eq!(partial_replay.call_count(), 1);
        // Fence was NOT cleared, so a second reconcile call still hits the active fence and fails closed.
        assert!(session.reconcile(req_a, TIMEOUT).is_outcome_unknown());
        assert_eq!(partial_replay.call_count(), 2);

        drop(session);
        server.join();
    }

    // 7b. After-fence contradiction: `(M, req-a)` arrives, live ack times out (latching fence),
    // THEN `(M, req-b)` arrives after transport uncertainty -> partial replay `[(M, req-a)]`
    // MUST return OutcomeUnknown and NEVER clear the fence!
    {
        let send_after_fence = Arc::new(Barrier::new(2));
        let send_after_fence_srv = Arc::clone(&send_after_fence);

        let (transport, server) = spawn_fake_server(move |s| {
            s.handle_standard_initialize();
            s.handle_standard_session_new(TEST_SESSION_ID);

            let p = s.expect_method("session/prompt");
            s.send_update(
                TEST_SESSION_ID,
                json!({
                    "sessionUpdate": "agent_message_chunk",
                    "messageId": "msg-conflict-after",
                    "content": { "type": "text", "text": "initial claim" }
                }),
                Some(json!({ "clientRequestId": "req-a" })),
            );

            // Wait until client times out and latches unconfirmed fence.
            send_after_fence_srv.wait();

            // Send conflicting `(M, req-b)` AFTER fence latched, plus late prompt reply (clearing
            // timed_out_prompt_rpcs) and mode sentinel so the client knows both were processed.
            s.send_update(
                TEST_SESSION_ID,
                json!({
                    "sessionUpdate": "agent_message_chunk",
                    "messageId": "msg-conflict-after",
                    "content": { "type": "text", "text": "foreign claim after uncertainty" }
                }),
                Some(json!({ "clientRequestId": "req-b" })),
            );
            s.send_result(&p["id"], json!({ "stopReason": "end_turn" }));
            s.send_update(
                TEST_SESSION_ID,
                json!({
                    "sessionUpdate": "current_mode_update",
                    "currentModeId": "plan"
                }),
                None,
            );
            assert!(s.read_frame().is_none());
        });

        let partial_replay = StaticReplayLoader::ok(vec![user_chunk_update(
            TEST_SESSION_ID,
            "hello",
            Some("msg-conflict-after"),
            Some("req-a"),
        )]);
        let session = AcpSession::launch_with_transport(
            launch_cfg(),
            binding_seed(),
            transport,
            None,
            TIMEOUT,
        )
        .unwrap()
        .with_reconcile_loader(Arc::clone(&partial_replay) as _);
        let binding = session.binding().clone();
        let req_a = TurnRequest::new(&binding, "req-a").unwrap();

        assert!(
            session
                .deliver(req_a, "hello", Duration::from_millis(50))
                .is_outcome_unknown()
        );
        send_after_fence.wait();

        // Wait deterministically until reader processed `(M, req-b)`, late reply, and sentinel.
        let deadline = std::time::Instant::now() + TIMEOUT;
        while session
            .config()
            .mode
            .as_ref()
            .map(|m| m.current_value.as_str())
            != Some("plan")
        {
            assert!(
                std::time::Instant::now() < deadline,
                "timed out awaiting after-fence contradiction sentinel"
            );
            thread::sleep(Duration::from_millis(2));
        }

        // Partial replay `[(M, req-a)]` MUST fail closed and leave the fence latched (`Busy`,
        // `deliver()` Rejected with zero extra writes)!
        assert!(session.reconcile(req_a, TIMEOUT).is_outcome_unknown());
        assert_eq!(
            session.observe(&binding, TIMEOUT),
            Ok(AdapterReadiness::Busy)
        );
        assert!(
            session
                .deliver(
                    TurnRequest::new(&binding, "req-blocked-by-conflict-fence").unwrap(),
                    "blocked",
                    TIMEOUT,
                )
                .is_rejected()
        );
        assert_eq!(server.recorder.prompt_count(), 1);

        drop(session);
        server.join();
    }

    // 7c. Replay containing a still-active tool clears the fence (`Accepted`) yet keeps
    // `observe() == Busy` and rejects new prompts until that tool reaches a terminal status!
    {
        let release_late_reply = Arc::new(Barrier::new(2));
        let release_late_reply_srv = Arc::clone(&release_late_reply);
        let finish_tool = Arc::new(Barrier::new(2));
        let finish_tool_srv = Arc::clone(&finish_tool);

        let (transport, server) = spawn_fake_server(move |s| {
            s.handle_standard_initialize();
            s.handle_standard_session_new(TEST_SESSION_ID);

            let p1 = s.expect_method("session/prompt");
            // Wait for client timeout, then deliver late reply + mode sentinel so
            // `timed_out_prompt_rpcs` is empty BEFORE reconcile runs (isolating the still-active
            // tool guard seeded from replay!).
            release_late_reply_srv.wait();
            s.send_result(&p1["id"], json!({ "stopReason": "end_turn" }));
            s.send_update(
                TEST_SESSION_ID,
                json!({
                    "sessionUpdate": "current_mode_update",
                    "currentModeId": "plan"
                }),
                None,
            );

            finish_tool_srv.wait();
            s.send_update(
                TEST_SESSION_ID,
                json!({
                    "sessionUpdate": "tool_call_update",
                    "toolCallId": "tc-replay-active",
                    "status": "completed"
                }),
                None,
            );

            let p2 = s.expect_method("session/prompt");
            s.send_update(
                TEST_SESSION_ID,
                json!({
                    "sessionUpdate": "user_message_chunk",
                    "messageId": "msg-after-replay-tool",
                    "content": { "type": "text", "text": "next" }
                }),
                None,
            );
            s.send_result(&p2["id"], json!({ "stopReason": "end_turn" }));
            assert!(s.read_frame().is_none());
        });

        let replay_with_active_tool = StaticReplayLoader::ok(vec![
            user_chunk_update(
                TEST_SESSION_ID,
                "run background job",
                Some("msg-replay-active"),
                Some("req-replay-active"),
            ),
            AcpSessionUpdate {
                session_id: AcpSessionId::parse(TEST_SESSION_ID).unwrap(),
                kind: AcpSessionUpdateKind::ToolCall(
                    ferrohost_antigravity_acp_protocol::AcpToolCall {
                        tool_call_id: "tc-replay-active".to_owned(),
                        title: Some("Background job".to_owned()),
                        kind: Some("execute".to_owned()),
                        status: ferrohost_antigravity_acp_protocol::AcpToolCallStatus::InProgress,
                        raw_input: None,
                        raw_output: None,
                    },
                ),
                message_id: None,
                client_request_id: None,
            },
        ]);

        let session = AcpSession::launch_with_transport(
            launch_cfg(),
            binding_seed(),
            transport,
            None,
            TIMEOUT,
        )
        .unwrap()
        .with_reconcile_loader(replay_with_active_tool);
        let binding = session.binding().clone();
        let req1 = TurnRequest::new(&binding, "req-replay-active").unwrap();

        assert!(
            session
                .deliver(req1, "run background job", Duration::from_millis(50))
                .is_outcome_unknown()
        );
        release_late_reply.wait();

        let deadline = std::time::Instant::now() + TIMEOUT;
        while session
            .config()
            .mode
            .as_ref()
            .map(|m| m.current_value.as_str())
            != Some("plan")
        {
            assert!(
                std::time::Instant::now() < deadline,
                "timed out awaiting late reply sentinel"
            );
            thread::sleep(Duration::from_millis(2));
        }

        // Reconcile clears the fence, yet `seed_from_replay` preserves `tc-replay-active` as
        // InProgress so `observe()` MUST remain Busy and `deliver()` MUST be Rejected!
        assert_eq!(
            session.reconcile(req1, TIMEOUT),
            TurnDeliveryOutcome::Accepted {
                turn_id: Some("msg-replay-active".to_owned()),
            }
        );
        assert_eq!(
            session.observe(&binding, TIMEOUT),
            Ok(AdapterReadiness::Busy)
        );
        assert!(
            session
                .deliver(
                    TurnRequest::new(&binding, "req-too-early-after-reconcile").unwrap(),
                    "too early",
                    TIMEOUT,
                )
                .is_rejected()
        );
        assert_eq!(server.recorder.prompt_count(), 1);

        // Once the replay-seeded active tool completes on the live stream, ReadyIdle returns!
        finish_tool.wait();
        let idle_deadline = std::time::Instant::now() + TIMEOUT;
        while session.observe(&binding, TIMEOUT) != Ok(AdapterReadiness::ReadyIdle) {
            assert!(
                std::time::Instant::now() < idle_deadline,
                "timed out waiting for ReadyIdle after replay-seeded active tool completed"
            );
            thread::sleep(Duration::from_millis(2));
        }

        let req2 = TurnRequest::new(&binding, "req-after-replay-tool").unwrap();
        assert_eq!(
            session.deliver(req2, "next", TIMEOUT),
            TurnDeliveryOutcome::Accepted {
                turn_id: Some("msg-after-replay-tool".to_owned()),
            }
        );
        assert_eq!(server.recorder.prompt_count(), 2);

        drop(session);
        server.join();
    }
}

#[test]
fn resolved_allow_once_tool_in_progress_premature_end_turn_keeps_busy_until_completed() {
    let release_tool_complete = Arc::new(Barrier::new(2));
    let release_tool_complete_srv = Arc::clone(&release_tool_complete);

    let (transport, server) = spawn_fake_server(move |s| {
        s.handle_standard_initialize();
        s.handle_standard_session_new(TEST_SESSION_ID);

        let p1 = s.expect_method("session/prompt");
        s.send_update(
            TEST_SESSION_ID,
            json!({
                "sessionUpdate": "user_message_chunk",
                "messageId": "turn-allow-premature",
                "content": { "type": "text", "text": "run approved tool" }
            }),
            None,
        );
        // Send ONLY `session/request_permission` (no prior `tool_call` update).
        s.send_permission_request(
            json!("perm-bg-1"),
            TEST_SESSION_ID,
            "tc-perm-bg",
            standard_permission_options(),
        );

        let reply = s.read_frame().expect("permission reply");
        assert_eq!(reply["id"], json!("perm-bg-1"));
        assert_eq!(reply["result"]["outcome"]["optionId"], "opt-allow-once");

        // Approved tool begins executing via `ToolCallUpdate(in_progress)`, then server emits
        // a premature `end_turn` while `tc-perm-bg` is still running!
        s.send_update(
            TEST_SESSION_ID,
            json!({
                "sessionUpdate": "tool_call_update",
                "toolCallId": "tc-perm-bg",
                "status": "in_progress"
            }),
            None,
        );
        s.send_result(&p1["id"], json!({ "stopReason": "end_turn" }));

        release_tool_complete_srv.wait();
        s.send_update(
            TEST_SESSION_ID,
            json!({
                "sessionUpdate": "tool_call_update",
                "toolCallId": "tc-perm-bg",
                "status": "completed"
            }),
            None,
        );

        let p2 = s.expect_method("session/prompt");
        s.send_update(
            TEST_SESSION_ID,
            json!({
                "sessionUpdate": "user_message_chunk",
                "messageId": "turn-after-perm-tool",
                "content": { "type": "text", "text": "done" }
            }),
            None,
        );
        s.send_result(&p2["id"], json!({ "stopReason": "end_turn" }));
        assert!(s.read_frame().is_none());
    });

    let session =
        AcpSession::launch_with_transport(launch_cfg(), binding_seed(), transport, None, TIMEOUT)
            .unwrap();
    let binding = session.binding().clone();
    let turn1 = session
        .start_turn(
            TurnRequest::new(&binding, "req-allow-premature").unwrap(),
            "run approved tool",
        )
        .unwrap();

    let perm_req = session
        .wait_for_pending_permission(TIMEOUT)
        .expect("pending permission");
    assert_eq!(perm_req.request_id, "perm-bg-1");
    let mut pending = PendingPermission::new(perm_req.clone()).unwrap();
    let resp = pending
        .decide(&perm_req, PermissionDecision::AllowOnce)
        .unwrap();
    assert_eq!(
        session.respond(resp, TIMEOUT),
        TurnDeliveryOutcome::Accepted {
            turn_id: Some("turn-allow-premature".to_owned()),
        }
    );

    // Premature `end_turn` resolves the prompt RPC, yet `tc-perm-bg` is still `in_progress`.
    assert_eq!(
        session.wait_for_turn(&turn1, TIMEOUT),
        TurnDeliveryOutcome::Accepted {
            turn_id: Some("turn-allow-premature".to_owned()),
        }
    );
    assert!(session.pending_permissions().is_empty());
    assert!(session.pending_acp_permissions().is_empty());
    assert_eq!(
        session.observe(&binding, TIMEOUT),
        Ok(AdapterReadiness::Busy)
    );
    assert!(
        session
            .deliver(
                TurnRequest::new(&binding, "req-blocked-by-perm-tool").unwrap(),
                "too early",
                TIMEOUT,
            )
            .is_rejected()
    );
    assert_eq!(server.recorder.prompt_count(), 1);

    // Completing `tc-perm-bg` restores `ReadyIdle` and admits the next turn!
    release_tool_complete.wait();
    let deadline = std::time::Instant::now() + TIMEOUT;
    while session.observe(&binding, TIMEOUT) != Ok(AdapterReadiness::ReadyIdle) {
        assert!(
            std::time::Instant::now() < deadline,
            "timed out waiting for ReadyIdle after approved tool completed"
        );
        thread::sleep(Duration::from_millis(2));
    }

    let req2 = TurnRequest::new(&binding, "req-after-perm-tool").unwrap();
    assert_eq!(
        session.deliver(req2, "done", TIMEOUT),
        TurnDeliveryOutcome::Accepted {
            turn_id: Some("turn-after-perm-tool".to_owned()),
        }
    );
    assert_eq!(server.recorder.prompt_count(), 2);

    drop(session);
    server.join();
}

// ===========================================================================
// 12. Regression tests for Round 2 scoped re-review findings (event-time
//     permission confirmation latching without TOCTOU wedge, and cancelled
//     turn / cancelled tool never falsely confirming PermissionResponder)
// ===========================================================================

#[test]
fn permission_deny_burst_agent_chunk_then_second_permission_accepts_first_and_keeps_second_pending()
{
    let (transport, server, flush_gate) = spawn_fake_server_with_flush_gate(|s| {
        s.handle_standard_initialize();
        s.handle_standard_session_new(TEST_SESSION_ID);

        let p = s.expect_method("session/prompt");
        s.send_update(
            TEST_SESSION_ID,
            json!({
                "sessionUpdate": "user_message_chunk",
                "messageId": "turn-deny-burst",
                "content": { "type": "text", "text": "try tools" }
            }),
            None,
        );
        s.send_permission_request(
            json!("perm-1"),
            TEST_SESSION_ID,
            "tc-burst-1",
            standard_permission_options(),
        );

        let reply1 = s.read_frame().expect("deny reply for perm-1");
        assert_eq!(reply1["id"], json!("perm-1"));
        assert_eq!(reply1["result"]["outcome"]["optionId"], "opt-deny-once");

        // Emit `AgentMessageChunk` (NO ToolCallUpdate for `tc-burst-1`) immediately followed by
        // `session/request_permission(perm-2)` in the same read burst BEFORE `respond(perm-1)`
        // wakes up!
        s.send_burst(&[
            json!({
                "jsonrpc": "2.0",
                "method": "session/update",
                "params": {
                    "sessionId": TEST_SESSION_ID,
                    "update": {
                        "sessionUpdate": "agent_message_chunk",
                        "content": { "type": "text", "text": "Denied first tool; requesting fallback." }
                    }
                }
            }),
            json!({
                "jsonrpc": "2.0",
                "id": "perm-2",
                "method": "session/request_permission",
                "params": {
                    "sessionId": TEST_SESSION_ID,
                    "toolCall": {
                        "toolCallId": "tc-burst-2",
                        "title": "Fallback tool",
                        "kind": "execute",
                        "status": "pending"
                    },
                    "options": standard_permission_options()
                }
            }),
        ]);

        // After `perm-1` returns Accepted and leaves ONLY `perm-2` pending, answer `perm-2` and
        // finish the turn cleanly so we also verify zero permanent Busy wedge.
        let reply2 = s.read_frame().expect("allow reply for perm-2");
        assert_eq!(reply2["id"], json!("perm-2"));
        assert_eq!(reply2["result"]["outcome"]["optionId"], "opt-allow-once");
        s.send_update(
            TEST_SESSION_ID,
            json!({
                "sessionUpdate": "tool_call_update",
                "toolCallId": "tc-burst-2",
                "status": "completed"
            }),
            None,
        );
        s.send_result(&p["id"], json!({ "stopReason": "end_turn" }));
        assert!(s.read_frame().is_none());
    });

    let session =
        AcpSession::launch_with_transport(launch_cfg(), binding_seed(), transport, None, TIMEOUT)
            .unwrap();
    let binding = session.binding().clone();
    let turn = session
        .start_turn(
            TurnRequest::new(&binding, "req-deny-burst").unwrap(),
            "try tools",
        )
        .unwrap();

    let pr1 = session
        .wait_for_pending_permission(TIMEOUT)
        .expect("perm-1");
    assert_eq!(pr1.request_id, "perm-1");
    let mut pend1 = PendingPermission::new(pr1.clone()).unwrap();
    let resp1 = pend1.decide(&pr1, PermissionDecision::Deny).unwrap();

    // Pause `respond(perm-1, Deny)` immediately after flushing `reject_once` until `reader_loop`
    // has processed BOTH `AgentMessageChunk` AND `session/request_permission(perm-2)`!
    flush_gate.arm_next_flush();
    let (outcome1, pr2) = thread::scope(|scope| {
        let _release_guard = flush_gate.release_on_drop();
        let respond_handle = scope.spawn(|| session.respond(resp1, TIMEOUT));
        flush_gate.wait_until_paused();

        // Observing `perm-2` in `tracked_permissions` proves `reader_loop` already processed
        // `AgentMessageChunk` AND inserted `perm-2` before `respond(perm-1)` enters its wait loop.
        let pr2 = session
            .wait_for_pending_permission(TIMEOUT)
            .expect("perm-2 must arrive in the burst");
        assert_eq!(pr2.request_id, "perm-2");

        flush_gate.release();
        (respond_handle.join().unwrap(), pr2)
    });

    assert_eq!(
        outcome1,
        TurnDeliveryOutcome::Accepted {
            turn_id: Some("turn-deny-burst".to_owned()),
        }
    );

    // `perm-1` MUST be removed from `tracker.pending_permissions`, while `perm-2` remains pending!
    let pending_contract = session.pending_permissions();
    assert_eq!(pending_contract.len(), 1);
    assert_eq!(pending_contract[0].request_id, "perm-2");

    let pending_acp = session.pending_acp_permissions();
    assert_eq!(pending_acp.len(), 1);
    assert_eq!(pending_acp[0].rpc_id.to_string(), "perm-2");
    assert_eq!(pending_acp[0].tool_call_id, "tc-burst-2");

    // Answering `perm-2` and completing the turn restores `ReadyIdle` (no Busy wedge).
    let mut pend2 = PendingPermission::new(pr2.clone()).unwrap();
    let resp2 = pend2.decide(&pr2, PermissionDecision::AllowOnce).unwrap();
    assert_eq!(
        session.respond(resp2, TIMEOUT),
        TurnDeliveryOutcome::Accepted {
            turn_id: Some("turn-deny-burst".to_owned()),
        }
    );
    assert_eq!(
        session.wait_for_turn(&turn, TIMEOUT),
        TurnDeliveryOutcome::Accepted {
            turn_id: Some("turn-deny-burst".to_owned()),
        }
    );
    assert!(session.pending_permissions().is_empty());
    assert!(session.pending_acp_permissions().is_empty());
    assert_eq!(
        session.observe(&binding, TIMEOUT),
        Ok(AdapterReadiness::ReadyIdle)
    );

    drop(session);
    server.join();
}

#[test]
fn permission_allow_once_cancelled_tool_and_cancelled_turn_burst_returns_outcome_unknown() {
    // Subcase A: Same-burst `ToolCallUpdate(tc, Cancelled)` + `PromptResult(Cancelled)` after
    // `respond(P1, AllowOnce)` MUST return `OutcomeUnknown` (NOT `Accepted`!).
    {
        let (transport, server, flush_gate) = spawn_fake_server_with_flush_gate(|s| {
            s.handle_standard_initialize();
            s.handle_standard_session_new(TEST_SESSION_ID);

            let p = s.expect_method("session/prompt");
            s.send_update(
                TEST_SESSION_ID,
                json!({
                    "sessionUpdate": "user_message_chunk",
                    "messageId": "turn-allow-cancel-burst",
                    "content": { "type": "text", "text": "run tool" }
                }),
                None,
            );
            s.send_permission_request(
                json!("perm-allow-cancel"),
                TEST_SESSION_ID,
                "tc-allow-cancel",
                standard_permission_options(),
            );

            let reply = s.read_frame().expect("allow_once reply");
            assert_eq!(reply["id"], json!("perm-allow-cancel"));
            assert_eq!(reply["result"]["outcome"]["optionId"], "opt-allow-once");

            s.send_burst(&[
                json!({
                    "jsonrpc": "2.0",
                    "method": "session/update",
                    "params": {
                        "sessionId": TEST_SESSION_ID,
                        "update": {
                            "sessionUpdate": "tool_call_update",
                            "toolCallId": "tc-allow-cancel",
                            "status": "cancelled"
                        }
                    }
                }),
                json!({
                    "jsonrpc": "2.0",
                    "id": p["id"],
                    "result": { "stopReason": "cancelled" }
                }),
            ]);
            assert!(s.read_frame().is_none());
        });

        let session = AcpSession::launch_with_transport(
            launch_cfg(),
            binding_seed(),
            transport,
            None,
            TIMEOUT,
        )
        .unwrap();
        let binding = session.binding().clone();
        let turn = session
            .start_turn(
                TurnRequest::new(&binding, "req-allow-cancel-burst").unwrap(),
                "run tool",
            )
            .unwrap();

        let pr = session
            .wait_for_pending_permission(TIMEOUT)
            .expect("perm-allow-cancel");
        let mut pend = PendingPermission::new(pr.clone()).unwrap();
        let resp = pend.decide(&pr, PermissionDecision::AllowOnce).unwrap();

        flush_gate.arm_next_flush();
        let outcome = thread::scope(|scope| {
            let _release_guard = flush_gate.release_on_drop();
            let respond_handle = scope.spawn(|| session.respond(resp, TIMEOUT));
            flush_gate.wait_until_paused();

            // Waiting for `turn` completion proves BOTH `ToolCallUpdate(tc, Cancelled)` AND
            // `PromptResult(Cancelled)` have been processed by `reader_loop` before wakeup.
            assert!(session.wait_for_turn(&turn, TIMEOUT).is_accepted());
            assert_eq!(session.last_stop_reason(), Some(AcpStopReason::Cancelled));

            flush_gate.release();
            respond_handle.join().unwrap()
        });

        assert!(
            outcome.is_outcome_unknown(),
            "AllowOnce + ToolCallUpdate(Cancelled) + PromptResult(Cancelled) must return OutcomeUnknown, got {outcome:?}"
        );
        assert!(session.pending_permissions().is_empty());
        assert!(session.pending_acp_permissions().is_empty());

        drop(session);
        server.join();
    }

    // Subcase B: Standalone `ToolCallUpdate(tc, Cancelled)` (even BEFORE `PromptResult(Cancelled)`)
    // MUST NOT confirm `AllowOnce`!
    {
        let (transport, server) = spawn_fake_server(|s| {
            s.handle_standard_initialize();
            s.handle_standard_session_new(TEST_SESSION_ID);

            let _p = s.expect_method("session/prompt");
            s.send_update(
                TEST_SESSION_ID,
                json!({
                    "sessionUpdate": "user_message_chunk",
                    "messageId": "turn-allow-cancel-only",
                    "content": { "type": "text", "text": "run tool" }
                }),
                None,
            );
            s.send_permission_request(
                json!("perm-allow-cancel-only"),
                TEST_SESSION_ID,
                "tc-allow-cancel-only",
                standard_permission_options(),
            );

            let reply = s.read_frame().expect("allow_once reply");
            assert_eq!(reply["id"], json!("perm-allow-cancel-only"));
            assert_eq!(reply["result"]["outcome"]["optionId"], "opt-allow-once");

            s.send_update(
                TEST_SESSION_ID,
                json!({
                    "sessionUpdate": "tool_call_update",
                    "toolCallId": "tc-allow-cancel-only",
                    "status": "cancelled"
                }),
                None,
            );
            let _ = s.read_frame();
        });

        let session = AcpSession::launch_with_transport(
            launch_cfg(),
            binding_seed(),
            transport,
            None,
            TIMEOUT,
        )
        .unwrap();
        let binding = session.binding().clone();
        let _turn = session
            .start_turn(
                TurnRequest::new(&binding, "req-allow-cancel-only").unwrap(),
                "run tool",
            )
            .unwrap();

        let pr = session
            .wait_for_pending_permission(TIMEOUT)
            .expect("perm-allow-cancel-only");
        let mut pend = PendingPermission::new(pr.clone()).unwrap();
        let resp = pend.decide(&pr, PermissionDecision::AllowOnce).unwrap();
        let outcome = session.respond(resp, Duration::from_millis(60));
        assert!(
            outcome.is_outcome_unknown(),
            "ToolCallUpdate(Cancelled) alone must never confirm AllowOnce, got {outcome:?}"
        );

        drop(session);
        server.join();
    }
}

#[test]
fn permission_deny_burst_agent_chunk_and_cancelled_turn_returns_outcome_unknown() {
    // Subcase A: `AgentMessageChunk` followed immediately by `PromptResult(Cancelled)` in the same
    // burst after `respond(P1, Deny)` MUST return `OutcomeUnknown` (NOT `Accepted`!).
    {
        let (transport, server, flush_gate) = spawn_fake_server_with_flush_gate(|s| {
            s.handle_standard_initialize();
            s.handle_standard_session_new(TEST_SESSION_ID);

            let p = s.expect_method("session/prompt");
            s.send_update(
                TEST_SESSION_ID,
                json!({
                    "sessionUpdate": "user_message_chunk",
                    "messageId": "turn-deny-cancel-a",
                    "content": { "type": "text", "text": "deny then cancel" }
                }),
                None,
            );
            s.send_permission_request(
                json!("perm-deny-cancel-a"),
                TEST_SESSION_ID,
                "tc-deny-cancel-a",
                standard_permission_options(),
            );

            let reply = s.read_frame().expect("deny reply");
            assert_eq!(reply["id"], json!("perm-deny-cancel-a"));
            assert_eq!(reply["result"]["outcome"]["optionId"], "opt-deny-once");

            s.send_burst(&[
                json!({
                    "jsonrpc": "2.0",
                    "method": "session/update",
                    "params": {
                        "sessionId": TEST_SESSION_ID,
                        "update": {
                            "sessionUpdate": "agent_message_chunk",
                            "content": { "type": "text", "text": "trailing chunk before cancel" }
                        }
                    }
                }),
                json!({
                    "jsonrpc": "2.0",
                    "id": p["id"],
                    "result": { "stopReason": "cancelled" }
                }),
            ]);
            assert!(s.read_frame().is_none());
        });

        let session = AcpSession::launch_with_transport(
            launch_cfg(),
            binding_seed(),
            transport,
            None,
            TIMEOUT,
        )
        .unwrap();
        let binding = session.binding().clone();
        let turn = session
            .start_turn(
                TurnRequest::new(&binding, "req-deny-cancel-a").unwrap(),
                "deny then cancel",
            )
            .unwrap();

        let pr = session
            .wait_for_pending_permission(TIMEOUT)
            .expect("perm-deny-cancel-a");
        let mut pend = PendingPermission::new(pr.clone()).unwrap();
        let resp = pend.decide(&pr, PermissionDecision::Deny).unwrap();

        flush_gate.arm_next_flush();
        let outcome = thread::scope(|scope| {
            let _release_guard = flush_gate.release_on_drop();
            let respond_handle = scope.spawn(|| session.respond(resp, TIMEOUT));
            flush_gate.wait_until_paused();

            assert!(session.wait_for_turn(&turn, TIMEOUT).is_accepted());
            assert_eq!(session.last_stop_reason(), Some(AcpStopReason::Cancelled));

            flush_gate.release();
            respond_handle.join().unwrap()
        });

        assert!(
            outcome.is_outcome_unknown(),
            "Deny + AgentMessageChunk + PromptResult(Cancelled) burst must return OutcomeUnknown, got {outcome:?}"
        );
        assert!(session.pending_permissions().is_empty());
        assert!(session.pending_acp_permissions().is_empty());

        drop(session);
        server.join();
    }

    // Subcase B: `PromptResult(Cancelled)` (clearing `pending_permissions` to 0) followed
    // immediately by a trailing `AgentMessageChunk` in the same burst MUST also return
    // `OutcomeUnknown` (verifying `pending_permissions().len() == 0` never vacuously confirms!).
    {
        let (transport, server, flush_gate) = spawn_fake_server_with_flush_gate(|s| {
            s.handle_standard_initialize();
            s.handle_standard_session_new(TEST_SESSION_ID);

            let p = s.expect_method("session/prompt");
            s.send_update(
                TEST_SESSION_ID,
                json!({
                    "sessionUpdate": "user_message_chunk",
                    "messageId": "turn-deny-cancel-b",
                    "content": { "type": "text", "text": "cancel then trailing chunk" }
                }),
                None,
            );
            s.send_permission_request(
                json!("perm-deny-cancel-b"),
                TEST_SESSION_ID,
                "tc-deny-cancel-b",
                standard_permission_options(),
            );

            let reply = s.read_frame().expect("deny reply");
            assert_eq!(reply["id"], json!("perm-deny-cancel-b"));
            assert_eq!(reply["result"]["outcome"]["optionId"], "opt-deny-once");

            s.send_burst(&[
                json!({
                    "jsonrpc": "2.0",
                    "id": p["id"],
                    "result": { "stopReason": "cancelled" }
                }),
                json!({
                    "jsonrpc": "2.0",
                    "method": "session/update",
                    "params": {
                        "sessionId": TEST_SESSION_ID,
                        "update": {
                            "sessionUpdate": "agent_message_chunk",
                            "content": { "type": "text", "text": "trailing chunk after cancel" }
                        }
                    }
                }),
                json!({
                    "jsonrpc": "2.0",
                    "method": "session/update",
                    "params": {
                        "sessionId": TEST_SESSION_ID,
                        "update": {
                            "sessionUpdate": "current_mode_update",
                            "currentModeId": "plan"
                        }
                    }
                }),
            ]);
            assert!(s.read_frame().is_none());
        });

        let session = AcpSession::launch_with_transport(
            launch_cfg(),
            binding_seed(),
            transport,
            None,
            TIMEOUT,
        )
        .unwrap();
        let binding = session.binding().clone();
        let turn = session
            .start_turn(
                TurnRequest::new(&binding, "req-deny-cancel-b").unwrap(),
                "cancel then trailing chunk",
            )
            .unwrap();

        let pr = session
            .wait_for_pending_permission(TIMEOUT)
            .expect("perm-deny-cancel-b");
        let mut pend = PendingPermission::new(pr.clone()).unwrap();
        let resp = pend.decide(&pr, PermissionDecision::Deny).unwrap();

        flush_gate.arm_next_flush();
        let outcome = thread::scope(|scope| {
            let _release_guard = flush_gate.release_on_drop();
            let respond_handle = scope.spawn(|| session.respond(resp, TIMEOUT));
            flush_gate.wait_until_paused();

            assert!(session.wait_for_turn(&turn, TIMEOUT).is_accepted());
            let deadline = std::time::Instant::now() + TIMEOUT;
            while session
                .config()
                .mode
                .as_ref()
                .map(|m| m.current_value.as_str())
                != Some("plan")
            {
                assert!(
                    std::time::Instant::now() < deadline,
                    "timed out awaiting post-cancel burst sentinel"
                );
                thread::sleep(Duration::from_millis(2));
            }

            flush_gate.release();
            respond_handle.join().unwrap()
        });

        assert!(
            outcome.is_outcome_unknown(),
            "PromptResult(Cancelled) + trailing AgentMessageChunk burst must return OutcomeUnknown, got {outcome:?}"
        );
        assert!(session.pending_permissions().is_empty());
        assert!(session.pending_acp_permissions().is_empty());

        drop(session);
        server.join();
    }
}

// ===========================================================================
// 13. Jarvis PR #772 review regressions (all 14 reproduced cases) +
//     receive-order config updates, mcp_http gating, and local InvalidArgument
// ===========================================================================

#[test]
fn jarvis_772_handle_belongs_to_issuing_connection() {
    let open = |sid: &'static str| {
        let (transport, server) = spawn_fake_server(move |s| {
            s.handle_standard_initialize();
            s.handle_standard_session_new(sid);
            let p = s.expect_method("session/prompt");
            s.send_update(
                sid,
                json!({"sessionUpdate":"user_message_chunk","messageId":sid,"content":{"type":"text","text":"x"}}),
                None,
            );
            s.send_result(&p["id"], json!({"stopReason":"end_turn"}));
            while s.read_frame().is_some() {}
        });
        (
            AcpSession::launch_with_transport(
                launch_cfg(),
                binding_seed(),
                transport,
                None,
                TIMEOUT,
            )
            .unwrap(),
            server,
        )
    };
    let (a, sa) = open(TEST_SESSION_ID);
    let (b, sb) = open(OTHER_SESSION_ID);
    let h = a
        .start_turn(TurnRequest::new(a.binding(), "req").unwrap(), "x")
        .unwrap();
    let k = b
        .start_turn(TurnRequest::new(b.binding(), "req").unwrap(), "x")
        .unwrap();
    assert!(a.wait_for_turn(&h, TIMEOUT).is_accepted());
    assert!(b.wait_for_turn(&k, TIMEOUT).is_accepted());
    let wrong = b.wait_for_turn(&h, Duration::ZERO);
    drop((a, b));
    sa.join();
    sb.join();
    assert!(!wrong.is_accepted(), "foreign handle claimed {wrong:?}");
}

#[test]
fn jarvis_772_repeat_wait_cannot_refence_after_reconciliation() {
    let (tx, rx) = std::sync::mpsc::channel();
    let (transport, server) = spawn_fake_server(move |s| {
        s.handle_standard_initialize();
        s.handle_standard_session_new(TEST_SESSION_ID);
        let p = s.expect_method("session/prompt");
        s.send_update(
            TEST_SESSION_ID,
            json!({"sessionUpdate":"user_message_chunk","messageId":"M","content":{"type":"text","text":"x"}}),
            None,
        );
        if rx.recv_timeout(TIMEOUT).is_ok() {
            s.send_result(&p["id"], json!({"stopReason":"end_turn"}));
        }
        if let Some(r) = s.read_frame() {
            s.send_result(&r["id"], json!({"sessions":[]}));
        }
        while s.read_frame().is_some() {}
    });
    let session =
        AcpSession::launch_with_transport(launch_cfg(), binding_seed(), transport, None, TIMEOUT)
            .unwrap()
            .with_reconcile_loader(StaticReplayLoader::ok(vec![user_chunk_update(
                TEST_SESSION_ID,
                "x",
                Some("M"),
                Some("R"),
            )]));
    let req = TurnRequest::new(session.binding(), "R").unwrap();
    let h = session.start_turn(req, "x").unwrap();
    assert_eq!(
        session.wait_for_active_turn_id(TIMEOUT).as_deref(),
        Some("M")
    );
    assert!(
        session
            .wait_for_turn(&h, Duration::from_millis(5))
            .is_outcome_unknown()
    );
    assert!(session.reconcile(req, TIMEOUT).is_accepted());
    tx.send(()).unwrap();
    session.list_sessions(None, TIMEOUT).unwrap(); // reader has seen late reply
    assert_eq!(
        session.observe(session.binding(), TIMEOUT),
        Ok(AdapterReadiness::ReadyIdle)
    );
    let _ = session.wait_for_turn(&h, Duration::ZERO);
    let after = session.observe(session.binding(), TIMEOUT);
    drop(session);
    server.join();
    assert_eq!(
        after,
        Ok(AdapterReadiness::ReadyIdle),
        "repeat wait on settled handle re-installed the fence"
    );
}

#[test]
fn jarvis_772_plan_requires_matching_snapshot() {
    let (transport, server) = spawn_fake_server(|s| {
        s.handle_standard_initialize();
        s.handle_standard_session_new(TEST_SESSION_ID);
        let r = s.expect_method("session/set_mode");
        assert_eq!(r["params"]["modeId"], "plan");
        let mut cfg = carbon_config_options();
        cfg[2]["currentValue"] = json!("accept-edits");
        s.send_result(&r["id"], json!({"configOptions":cfg}));
        while s.read_frame().is_some() {}
    });
    let mut cfg = launch_cfg();
    cfg.posture = crate::AcpLaunchPosture::Plan;
    let result = AcpSession::launch_with_transport(cfg, binding_seed(), transport, None, TIMEOUT);
    let actual = result
        .as_ref()
        .ok()
        .map(|s| s.config().mode.map(|m| m.current_value));
    let was_shutdown = server.control.was_shutdown();
    drop(result);
    server.join();
    assert!(
        actual.is_none(),
        "Plan launch returned success with {actual:?}"
    );
    assert!(was_shutdown, "failed Plan launch must tear down child");
}

#[test]
fn jarvis_772_lost_mode_reply_must_not_authorize_upgrade() {
    let (transport, server) = spawn_fake_server(|s| {
        s.handle_standard_initialize();
        s.handle_standard_session_new(TEST_SESSION_ID);
        let m = s.expect_method("session/set_mode");
        assert_eq!(m["params"]["modeId"], "plan"); // applied, reply lost
        while let Some(next) = s.read_frame() {
            s.send_result(&next["id"], json!({}));
        }
    });
    let session =
        AcpSession::launch_with_transport(launch_cfg(), binding_seed(), transport, None, TIMEOUT)
            .unwrap();
    assert!(
        session
            .set_mode("plan", false, Duration::from_millis(30))
            .is_err()
    );
    let _ = session.set_mode("default", false, TIMEOUT);
    drop(session);
    let recorder = server.recorder.clone();
    server.join();
    let modes: Vec<_> = recorder
        .snapshot()
        .frames
        .iter()
        .filter_map(|f| f["params"]["modeId"].as_str().map(str::to_owned))
        .collect();
    assert_eq!(modes, vec!["plan"]);
}

#[test]
fn jarvis_772_advertised_axis_ids() {
    let (transport, server) = spawn_fake_server(|s| {
        s.handle_standard_initialize();
        let new = s.expect_method("session/new");
        let mut cfg = carbon_config_options();
        cfg[0]["id"] = json!("agy_model");
        cfg[1]["id"] = json!("agy_effort");
        s.send_result(
            &new["id"],
            json!({"sessionId":TEST_SESSION_ID,"configOptions":cfg}),
        );
        while let Some(r) = s.read_frame() {
            s.send_result(&r["id"], json!({"configOptions":cfg}));
        }
    });
    let session =
        AcpSession::launch_with_transport(launch_cfg(), binding_seed(), transport, None, TIMEOUT)
            .unwrap();
    let _ = session.set_model("gemini-4-carbon", TIMEOUT);
    let _ = session.set_thought_level("medium", TIMEOUT);
    drop(session);
    let recorder = server.recorder.clone();
    server.join();
    let ids: Vec<_> = recorder
        .snapshot()
        .frames
        .iter()
        .filter_map(|f| f["params"]["configId"].as_str().map(str::to_owned))
        .collect();
    assert_eq!(ids, vec!["agy_model", "agy_effort"]);
}

#[test]
fn jarvis_772_user_evidence_beats_late_session_error() {
    let (transport, server) = spawn_fake_server(|s| {
        s.handle_standard_initialize();
        s.handle_standard_session_new(TEST_SESSION_ID);
        let p = s.expect_method("session/prompt");
        s.send_update(
            TEST_SESSION_ID,
            json!({"sessionUpdate":"user_message_chunk","messageId":"M","content":{"type":"text","text":"x"}}),
            Some(json!({"clientRequestId":"R"})),
        );
        s.send_update(
            TEST_SESSION_ID,
            json!({"sessionUpdate":"tool_call","toolCallId":"T","status":"completed"}),
            None,
        );
        s.send_error(&p["id"], ERR_SESSION_NOT_FOUND, "worker gone");
        while s.read_frame().is_some() {}
    });
    let session =
        AcpSession::launch_with_transport(launch_cfg(), binding_seed(), transport, None, TIMEOUT)
            .unwrap();
    let result = session.deliver(
        TurnRequest::new(session.binding(), "R").unwrap(),
        "x",
        TIMEOUT,
    );
    let after = session.observe(session.binding(), TIMEOUT);
    drop(session);
    server.join();
    assert!(
        result.is_outcome_unknown() && after == Ok(AdapterReadiness::Busy),
        "got {result:?}, {after:?}"
    );
}

#[test]
fn jarvis_772_bad_tool_update_must_not_admit_next_turn() {
    let (transport, server) = spawn_fake_server(|s| {
        s.handle_standard_initialize();
        s.handle_standard_session_new(TEST_SESSION_ID);
        let p = s.expect_method("session/prompt");
        s.send_update(
            TEST_SESSION_ID,
            json!({"sessionUpdate":"tool_call","toolCallId":"T","status":"in_progress","messageId":" "}),
            None,
        );
        s.send_result(&p["id"], json!({"stopReason":"end_turn"}));
        while s.read_frame().is_some() {}
    });
    let session =
        AcpSession::launch_with_transport(launch_cfg(), binding_seed(), transport, None, TIMEOUT)
            .unwrap();
    let _ = session.deliver(
        TurnRequest::new(session.binding(), "R").unwrap(),
        "x",
        TIMEOUT,
    );
    let after = session.observe(session.binding(), TIMEOUT);
    let next_attempt = session.deliver(
        TurnRequest::new(session.binding(), "R2").unwrap(),
        "y",
        TIMEOUT,
    );
    drop(session);
    server.join();
    assert_ne!(after, Ok(AdapterReadiness::ReadyIdle));
    assert!(next_attempt.is_rejected());
}

fn jarvis_pre_write_race(interrupt: bool) {
    let (tx, rx) = std::sync::mpsc::channel();
    let (transport, server, gate) = spawn_fake_server_with_flush_gate(move |s| {
        s.handle_standard_initialize();
        s.handle_standard_session_new(TEST_SESSION_ID);
        let p = s.expect_method("session/prompt");
        s.send_update(
            TEST_SESSION_ID,
            json!({"sessionUpdate":"user_message_chunk","messageId":"M","content":{"type":"text","text":"x"}}),
            None,
        );
        s.send_permission_request(
            json!("P"),
            TEST_SESSION_ID,
            "TC",
            standard_permission_options(),
        );
        let list = s.expect_method("session/list");
        s.send_result(&list["id"], json!({"sessions":[]}));
        if rx.recv_timeout(TIMEOUT).is_ok() {
            // No cancel or permission response written yet. Server finished on its own.
            s.send_result(&p["id"], json!({"stopReason":"end_turn"}));
        }
        while s.read_frame().is_some() {}
    });
    let session =
        AcpSession::launch_with_transport(launch_cfg(), binding_seed(), transport, None, TIMEOUT)
            .unwrap();
    let h = session
        .start_turn(TurnRequest::new(session.binding(), "R").unwrap(), "x")
        .unwrap();
    let req = session.wait_for_pending_permission(TIMEOUT).unwrap();
    let response = PendingPermission::new(req.clone())
        .unwrap()
        .decide(&req, PermissionDecision::AllowOnce)
        .unwrap();
    gate.arm_next_flush();
    let outcome = thread::scope(|scope| {
        let _guard = gate.release_on_drop();
        let list = scope.spawn(|| session.list_sessions(None, TIMEOUT));
        gate.wait_until_paused();
        let reply = scope.spawn(|| {
            if interrupt {
                session.interrupt(session.binding(), "M", TIMEOUT)
            } else {
                session.respond(response, TIMEOUT)
            }
        });
        let cutoff = std::time::Instant::now() + Duration::from_millis(200);
        while !session.pending_permissions().is_empty() && std::time::Instant::now() < cutoff {
            thread::sleep(Duration::from_millis(1));
        }
        tx.send(()).unwrap();
        let result = session.wait_for_turn(&h, TIMEOUT);
        let before = server.recorder.snapshot();
        gate.release();
        assert!(result.is_accepted());
        assert_eq!(before.cancel_count, 0);
        assert!(before.permission_responses.is_empty());
        let _ = list.join().unwrap();
        reply.join().unwrap()
    });
    drop(session);
    let recorder = server.recorder.clone();
    server.join();
    if interrupt {
        assert_eq!(
            recorder.cancel_count(),
            0,
            "sent session/cancel for finished turn"
        );
    } else {
        assert!(
            !outcome.is_accepted(),
            "no progress after decision, got {outcome:?}"
        );
    }
}

#[test]
fn jarvis_772_cancel_stale_at_write() {
    jarvis_pre_write_race(true);
}

#[test]
fn jarvis_772_no_confirmation_before_permission_sent() {
    jarvis_pre_write_race(false);
}

#[cfg(unix)]
fn jarvis_child(tmp: &std::path::Path, script: &str) -> AcpSession {
    use std::os::unix::fs::PermissionsExt;
    let path = tmp.join("fake.sh");
    let sh = format!(
        r#"#!/bin/sh
IFS= read -r line || exit 1
printf '%s\n' '{}'
IFS= read -r line || exit 1
printf '%s\n' '{}'
{}
"#,
        json!({"jsonrpc":"2.0","id":1,"result":standard_initialize_result()}),
        json!({"jsonrpc":"2.0","id":2,"result":{"sessionId":TEST_SESSION_ID,"configOptions":[]}}),
        script
    );
    std::fs::write(&path, sh).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
    let mut cfg = AcpLaunchConfig::new(tmp);
    cfg.binary = path;
    AcpSession::launch(cfg, binding_seed(), TIMEOUT).unwrap()
}

#[test]
#[cfg(unix)]
fn jarvis_772_blocked_pipe_deadline() {
    let tmp = tempfile::tempdir().unwrap();
    let session = jarvis_child(tmp.path(), "exec sleep 0.85");
    let text = "x".repeat(1024 * 1024);
    let now = std::time::Instant::now();
    let result = session.deliver(
        TurnRequest::new(session.binding(), "R").unwrap(),
        &text,
        Duration::from_millis(100),
    );
    let elapsed = now.elapsed();
    drop(session);
    assert!(
        elapsed < Duration::from_millis(500),
        "100 ms delivery took {elapsed:?}, got {result:?}"
    );
}

#[test]
fn jarvis_772_close_timeout_retires_child() {
    let (transport, server) = spawn_fake_server(|s| {
        s.handle_standard_initialize();
        s.handle_standard_session_new(TEST_SESSION_ID);
        let _ = s.expect_method("session/close");
        while s.read_frame().is_some() {}
    });
    let session =
        AcpSession::launch_with_transport(launch_cfg(), binding_seed(), transport, None, TIMEOUT)
            .unwrap();
    assert!(session.close_session(Duration::from_millis(30)).is_err());
    let status = session.observe(session.binding(), TIMEOUT);
    let shutdown = server.control.was_shutdown();
    drop(session);
    server.join();
    assert!(
        shutdown && status == Ok(AdapterReadiness::Exited),
        "after failed close shutdown={shutdown} status={status:?}"
    );
}

#[derive(Debug)]
struct JarvisPartialLoader(std::sync::atomic::AtomicBool);
impl crate::ReconcileReplayLoader for JarvisPartialLoader {
    fn load_replay(
        &self,
        _: &AcpLaunchConfig,
        sid: &AcpSessionId,
        _: Duration,
    ) -> Result<Vec<AcpSessionUpdate>, AcpClientError> {
        if self.0.swap(true, std::sync::atomic::Ordering::SeqCst) {
            return Ok(vec![user_chunk_update(
                TEST_SESSION_ID,
                "x",
                Some("M"),
                Some("R"),
            )]);
        }
        Ok(vec![AcpSessionUpdate {
            session_id: sid.clone(),
            message_id: None,
            client_request_id: None,
            kind: AcpSessionUpdateKind::ToolCall(crate::AcpToolCall {
                tool_call_id: "T".to_owned(),
                kind: None,
                title: None,
                status: crate::AcpToolCallStatus::InProgress,
                raw_input: None,
                raw_output: None,
            }),
        }])
    }
}

#[test]
fn jarvis_772_partial_replay_tool_survives_second_reconcile() {
    let (transport, server) = spawn_fake_server(|s| {
        s.handle_standard_initialize();
        s.handle_standard_session_new(TEST_SESSION_ID);
        let p = s.expect_method("session/prompt");
        s.send_error(&p["id"], -32603, "interrupted");
        while s.read_frame().is_some() {}
    });
    let session =
        AcpSession::launch_with_transport(launch_cfg(), binding_seed(), transport, None, TIMEOUT)
            .unwrap()
            .with_reconcile_loader(Arc::new(JarvisPartialLoader(false.into())));
    let req = TurnRequest::new(session.binding(), "R").unwrap();
    assert!(session.deliver(req, "x", TIMEOUT).is_outcome_unknown());
    assert!(session.reconcile(req, TIMEOUT).is_outcome_unknown());
    assert!(session.reconcile(req, TIMEOUT).is_accepted());
    let status = session.observe(session.binding(), TIMEOUT);
    drop(session);
    server.join();
    assert_eq!(
        status,
        Ok(AdapterReadiness::Busy),
        "tool evidence lost without terminal update"
    );
}

#[test]
#[cfg(unix)]
fn jarvis_772_observe_during_shutdown() {
    let tmp = tempfile::tempdir().unwrap();
    let session = jarvis_child(
        tmp.path(),
        "trap '' TERM\ncat >/dev/null\ntouch closing\nsleep 0.9",
    );
    let elapsed = thread::scope(|scope| {
        let close = scope.spawn(|| session.shutdown());
        let cutoff = std::time::Instant::now() + TIMEOUT;
        while !tmp.path().join("closing").is_file() && std::time::Instant::now() < cutoff {
            thread::sleep(Duration::from_millis(1));
        }
        assert!(tmp.path().join("closing").is_file());
        let now = std::time::Instant::now();
        let _ = session.observe(session.binding(), Duration::from_millis(5));
        let elapsed = now.elapsed();
        close.join().unwrap();
        elapsed
    });
    assert!(
        elapsed < Duration::from_millis(100),
        "5 ms observe blocked {elapsed:?}"
    );
}

#[test]
#[cfg(target_os = "linux")]
fn jarvis_772_inherited_pipe_shutdown() {
    if !std::path::Path::new("/usr/bin/setsid").exists() {
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let session = jarvis_child(
        tmp.path(),
        "/usr/bin/setsid sh -c 'touch started; exec sleep 0.9' &\ncat >/dev/null",
    );
    let cutoff = std::time::Instant::now() + TIMEOUT;
    while !tmp.path().join("started").is_file() && std::time::Instant::now() < cutoff {
        thread::sleep(Duration::from_millis(1));
    }
    assert!(tmp.path().join("started").is_file());
    let now = std::time::Instant::now();
    session.shutdown();
    let elapsed = now.elapsed();
    drop(session);
    assert!(
        elapsed < Duration::from_millis(600),
        "supervised child exited, shutdown waited {elapsed:?} for inherited pipes"
    );
}

#[test]
fn config_response_burst_never_overwrites_newer_server_notification() {
    let (transport, server, gate) = spawn_fake_server_with_flush_gate(|s| {
        s.handle_standard_initialize();
        s.handle_standard_session_new(TEST_SESSION_ID);

        let req = s.expect_method("session/set_config_option");
        let mut updated = carbon_config_options();
        updated[1]["currentValue"] = json!("high");
        // Send response (mode = default) IMMEDIATELY followed by current_mode_update (mode = plan)
        // in one atomic burst while caller is paused in flush!
        s.send_burst(&[
            json!({
                "jsonrpc": "2.0",
                "id": req["id"],
                "result": { "configOptions": updated }
            }),
            json!({
                "jsonrpc": "2.0",
                "method": "session/update",
                "params": {
                    "sessionId": TEST_SESSION_ID,
                    "update": {
                        "sessionUpdate": "current_mode_update",
                        "currentModeId": "plan"
                    }
                }
            }),
        ]);
        while s.read_frame().is_some() {}
    });

    let session =
        AcpSession::launch_with_transport(launch_cfg(), binding_seed(), transport, None, TIMEOUT)
            .unwrap();

    gate.arm_next_flush();
    let result = thread::scope(|scope| {
        let _guard = gate.release_on_drop();
        let handle = scope.spawn(|| session.set_thought_level("high", TIMEOUT));
        gate.wait_until_paused();

        // Wait until reader_loop has processed BOTH frames in receive order!
        let cutoff = std::time::Instant::now() + TIMEOUT;
        while session
            .config()
            .mode
            .as_ref()
            .map(|m| m.current_value.as_str())
            != Some("plan")
        {
            assert!(std::time::Instant::now() < cutoff);
            thread::sleep(Duration::from_millis(1));
        }
        gate.release();
        handle.join().unwrap()
    })
    .unwrap();

    // Waking thread MUST preserve newer `plan` notification (not overwrite with response's `default`).
    assert_eq!(result.thought_level.as_ref().unwrap().current_value, "high");
    assert_eq!(result.mode.as_ref().unwrap().current_value, "plan");
    assert_eq!(
        session.config().mode.as_ref().unwrap().current_value,
        "plan"
    );
    drop(session);
    server.join();
}

#[test]
fn mcp_http_capability_gates_http_mcp_servers_and_distinguishes_local_invalid_argument() {
    // When `mcpCapabilities.http == false`, HTTP mcpServers entries are refused BEFORE sending
    // session/new, session/resume, or session/load!
    for entry in [
        json!({ "name": "remote", "type": "http", "url": "https://example.invalid/mcp" }),
        json!({ "name": "remote-url", "url": "http://127.0.0.1:8080/mcp" }),
    ] {
        let (transport, server) = spawn_fake_server(|s| {
            let init = s.expect_method("initialize");
            let mut init_res = standard_initialize_result();
            init_res["agentCapabilities"]["mcpCapabilities"]["http"] = json!(false);
            s.send_result(&init["id"], init_res);
            assert!(
                s.read_frame().is_none(),
                "must NOT send session/new when mcpCapabilities.http is false"
            );
        });
        let mut cfg = launch_cfg();
        cfg.mcp_servers = vec![entry.clone()];
        let err = AcpSession::launch_with_transport(cfg, binding_seed(), transport, None, TIMEOUT)
            .unwrap_err();
        assert!(matches!(
            err,
            AcpClientError::Unsupported { ref operation, .. } if operation == "mcpCapabilities.http"
        ));
        server.join();

        // Also refused on resume/load!
        let (transport, server) = spawn_fake_server(|s| {
            let init = s.expect_method("initialize");
            let mut init_res = standard_initialize_result();
            init_res["agentCapabilities"]["mcpCapabilities"]["http"] = json!(false);
            s.send_result(&init["id"], init_res);
            assert!(
                s.read_frame().is_none(),
                "must NOT send session/resume when mcpCapabilities.http is false"
            );
        });
        let mut cfg = launch_cfg();
        cfg.mcp_servers = vec![entry];
        let resume_req =
            AttachOrResumeRequest::new(bound_binding(TEST_SESSION_ID), TEST_SESSION_ID);
        let err = AcpSession::resume_with_transport(
            cfg,
            &resume_req,
            AcpResumeMode::Resume,
            transport,
            None,
            TIMEOUT,
        )
        .unwrap_err();
        assert!(matches!(
            err,
            AcpClientError::Unsupported { ref operation, .. } if operation == "mcpCapabilities.http"
        ));
        server.join();
    }

    // Stdio mcpServers still succeed when `mcpCapabilities.http == false`, and local invalid
    // arguments (e.g. blank `cwd` on `list_sessions`) return `InvalidArgument` with
    // `rpc_error_code() == None` (NOT server -32602).
    let (transport, server) = spawn_fake_server(|s| {
        let init = s.expect_method("initialize");
        let mut init_res = standard_initialize_result();
        init_res["agentCapabilities"]["mcpCapabilities"]["http"] = json!(false);
        s.send_result(&init["id"], init_res);
        s.handle_standard_session_new(TEST_SESSION_ID);
        while s.read_frame().is_some() {}
    });
    let mut cfg = launch_cfg();
    cfg.mcp_servers = vec![json!({ "name": "stdio-fs", "command": "mcp-fs" })];
    let session =
        AcpSession::launch_with_transport(cfg, binding_seed(), transport, None, TIMEOUT).unwrap();
    let local_err = session.list_sessions(Some("   "), TIMEOUT).unwrap_err();
    assert!(matches!(local_err, AcpClientError::InvalidArgument(_)));
    assert_eq!(local_err.rpc_error_code(), None);
    drop(session);
    server.join();
}

#[test]
fn concurrent_config_mutations_serialize_and_reject_stale_thought_level() {
    let (model_sent_tx, model_sent_rx) = std::sync::mpsc::channel();
    let (release_model_tx, release_model_rx) = std::sync::mpsc::channel();
    let (transport, server) = spawn_fake_server(move |s| {
        s.handle_standard_initialize();
        s.handle_standard_session_new(TEST_SESSION_ID);

        let req = s.expect_method("session/set_config_option");
        assert_eq!(req["params"]["configId"], "model");
        assert_eq!(req["params"]["value"], "gemini-pro-orchestrator-neon");
        let _ = model_sent_tx.send(());
        let _ = release_model_rx.recv_timeout(TIMEOUT);
        s.send_result(
            &req["id"],
            json!({ "configOptions": orchestrator_config_options() }),
        );
        // Must NOT receive any stale `set_thought_level` frame after switching to orchestrator!
        assert!(
            s.read_frame().is_none(),
            "stale thought_level mutation must be serialized and rejected before writing"
        );
    });

    let session =
        AcpSession::launch_with_transport(launch_cfg(), binding_seed(), transport, None, TIMEOUT)
            .unwrap();

    let (model_res, effort_res) = thread::scope(|scope| {
        let t_model = scope.spawn(|| session.set_model("gemini-pro-orchestrator-neon", TIMEOUT));
        model_sent_rx.recv_timeout(TIMEOUT).unwrap();
        let t_effort = scope.spawn(|| session.set_thought_level("high", TIMEOUT));
        thread::sleep(Duration::from_millis(20));
        let _ = release_model_tx.send(());
        (t_model.join().unwrap(), t_effort.join().unwrap())
    });

    assert!(model_res.is_ok());
    assert!(matches!(effort_res, Err(AcpClientError::InvalidConfig(_))));
    drop(session);
    server.join();
}

#[test]
fn set_mode_in_flight_mode_update_before_empty_reply_latches_mode_uncertain_and_blocks_escalation()
{
    let (transport, server) = spawn_fake_server(|s| {
        s.handle_standard_initialize();
        s.handle_standard_session_new(TEST_SESSION_ID);

        let req = s.expect_method("session/set_mode");
        assert_eq!(req["params"]["modeId"], "plan");
        // An in-flight `current_mode_update("accept-edits")` arrives right before `{}` for
        // `set_mode("plan")`. Ordering is ambiguous: the server may now be in `"plan"`, so the
        // client MUST latch `mode_uncertain = true` and refuse a subsequent non-escalating
        // `set_mode("default", false)` without sending a wire frame.
        s.send_burst(&[
            json!({
                "jsonrpc": "2.0",
                "method": "session/update",
                "params": {
                    "sessionId": TEST_SESSION_ID,
                    "update": {
                        "sessionUpdate": "current_mode_update",
                        "currentModeId": "accept-edits"
                    }
                }
            }),
            json!({
                "jsonrpc": "2.0",
                "id": req["id"],
                "result": {}
            }),
        ]);
        while s.read_frame().is_some() {}
    });

    let session =
        AcpSession::launch_with_transport(launch_cfg(), binding_seed(), transport, None, TIMEOUT)
            .unwrap();

    let first_err = session.set_mode("plan", false, TIMEOUT).unwrap_err();
    assert!(
        matches!(first_err, AcpClientError::Protocol(_)),
        "mismatched effective mode after in-flight current_mode_update must error, got {first_err:?}"
    );

    let escalation_err = session.set_mode("default", false, TIMEOUT).unwrap_err();
    assert!(
        matches!(
            escalation_err,
            AcpClientError::PrivilegeEscalationRefused { ref from, ref to }
                if from == "unknown" && to == "default"
        ),
        "mode_uncertain must block non-escalating set_mode(\"default\", false), got {escalation_err:?}"
    );

    drop(session);
    let recorder = server.recorder.clone();
    server.join();
    let sent_modes: Vec<_> = recorder
        .snapshot()
        .frames
        .iter()
        .filter_map(|f| f["params"]["modeId"].as_str().map(str::to_owned))
        .collect();
    assert_eq!(sent_modes, vec!["plan"]);
}

#[test]
fn late_timed_out_set_mode_empty_reply_does_not_suppress_subsequent_in_order_set_mode() {
    let (transport, server) = spawn_fake_server(|s| {
        s.handle_standard_initialize();
        s.handle_standard_session_new(TEST_SESSION_ID);

        // First `set_mode("plan")` times out on the client; server holds its `{}` reply until
        // the client sends the subsequent `set_mode("accept-edits")`.
        let first = s.expect_method("session/set_mode");
        assert_eq!(first["params"]["modeId"], "plan");

        let second = s.expect_method("session/set_mode");
        assert_eq!(second["params"]["modeId"], "accept-edits");

        // Server sends BOTH bare `{}` replies in FIFO order.
        s.send_burst(&[
            json!({
                "jsonrpc": "2.0",
                "id": first["id"],
                "result": {}
            }),
            json!({
                "jsonrpc": "2.0",
                "id": second["id"],
                "result": {}
            }),
        ]);

        // Follow-up non-escalating downgrade confirms `mode_uncertain` was cleared by the
        // in-order confirmation.
        let third = s.expect_method("session/set_mode");
        assert_eq!(third["params"]["modeId"], "default");
        s.send_result(&third["id"], json!({}));

        while s.read_frame().is_some() {}
    });

    let session =
        AcpSession::launch_with_transport(launch_cfg(), binding_seed(), transport, None, TIMEOUT)
            .unwrap();

    let first_err = session
        .set_mode("plan", false, Duration::from_millis(30))
        .unwrap_err();
    assert!(
        matches!(first_err, AcpClientError::Timeout { .. }),
        "expected first set_mode to time out, got {first_err:?}"
    );

    let cfg = session
        .set_mode("accept-edits", true, TIMEOUT)
        .expect("late timed-out set_mode {{}} reply must not suppress subsequent in-order set_mode {{}} reply");
    assert_eq!(
        cfg.mode.as_ref().map(|m| m.current_value.as_str()),
        Some("accept-edits")
    );
    assert_eq!(
        session
            .config()
            .mode
            .as_ref()
            .map(|m| m.current_value.as_str()),
        Some("accept-edits")
    );

    let downgraded = session.set_mode("default", false, TIMEOUT).unwrap();
    assert_eq!(
        downgraded.mode.as_ref().map(|m| m.current_value.as_str()),
        Some("default")
    );

    drop(session);
    server.join();
}

#[test]
fn plan_posture_fails_when_server_sends_same_mode_config_option_update_before_empty_reply() {
    // 1. `ConfigOptionUpdate` with unchanged mode (`default` == `default`) followed by `{}` for
    //    `session/set_mode("plan")` MUST NOT let `set_mode` overwrite local mode to `plan`.
    let (transport, server) = spawn_fake_server(|s| {
        s.handle_standard_initialize();
        s.handle_standard_session_new(TEST_SESSION_ID);

        let req = s.expect_method("session/set_mode");
        assert_eq!(req["params"]["modeId"], "plan");

        // `carbon_config_options()` carries mode = "default" (same as initial session mode).
        s.send_burst(&[
            json!({
                "jsonrpc": "2.0",
                "method": "session/update",
                "params": {
                    "sessionId": TEST_SESSION_ID,
                    "update": {
                        "sessionUpdate": "config_option_update",
                        "configOptions": carbon_config_options()
                    }
                }
            }),
            json!({
                "jsonrpc": "2.0",
                "id": req["id"],
                "result": {}
            }),
        ]);
        while s.read_frame().is_some() {}
    });

    let mut cfg = launch_cfg();
    cfg.posture = crate::AcpLaunchPosture::Plan;
    let result = AcpSession::launch_with_transport(cfg, binding_seed(), transport, None, TIMEOUT);
    let was_shutdown = server.control.was_shutdown();
    assert!(
        result.is_err(),
        "Plan posture launch must fail when server pushes config_option_update(mode=default) + {{}}"
    );
    drop(result);
    server.join();
    assert!(was_shutdown, "failed Plan launch must tear down child");

    // 2. Late `SetConfigOption` response carrying unchanged mode (`default`) followed by `{}`
    //    for `session/set_mode("plan")` MUST ALSO fail `set_mode` and latch `mode_uncertain`.
    let (transport, server) = spawn_fake_server(|s| {
        s.handle_standard_initialize();
        s.handle_standard_session_new(TEST_SESSION_ID);

        let set_effort = s.expect_method("session/set_config_option");
        let set_mode = s.expect_method("session/set_mode");
        assert_eq!(set_mode["params"]["modeId"], "plan");

        let mut updated = carbon_config_options();
        updated[1]["currentValue"] = json!("high");
        // Mode remains `"default"` in the `SetConfigOption` snapshot.
        s.send_burst(&[
            json!({
                "jsonrpc": "2.0",
                "id": set_effort["id"],
                "result": { "configOptions": updated }
            }),
            json!({
                "jsonrpc": "2.0",
                "id": set_mode["id"],
                "result": {}
            }),
        ]);
        while s.read_frame().is_some() {}
    });

    let session =
        AcpSession::launch_with_transport(launch_cfg(), binding_seed(), transport, None, TIMEOUT)
            .unwrap();
    let effort_err = session
        .set_thought_level("high", Duration::from_millis(30))
        .unwrap_err();
    assert!(matches!(effort_err, AcpClientError::Timeout { .. }));

    let mode_err = session.set_mode("plan", false, TIMEOUT).unwrap_err();
    assert!(
        matches!(mode_err, AcpClientError::Protocol(_)),
        "late SetConfigOption(mode=default) + set_mode(plan) {{}} must fail, got {mode_err:?}"
    );
    let follow_up_err = session.set_mode("default", false, TIMEOUT).unwrap_err();
    assert!(matches!(
        follow_up_err,
        AcpClientError::PrivilegeEscalationRefused { ref from, ref to }
            if from == "unknown" && to == "default"
    ));

    drop(session);
    server.join();
}

#[test]
fn corrupt_bound_update_followed_by_session_not_found_returns_outcome_unknown_not_rejected() {
    // 1. Corrupt bound `session/update` followed by `-32002` (`ERR_SESSION_NOT_FOUND`).
    let (transport, server) = spawn_fake_server(|s| {
        s.handle_standard_initialize();
        s.handle_standard_session_new(TEST_SESSION_ID);

        let p = s.expect_method("session/prompt");
        s.send_update(
            TEST_SESSION_ID,
            json!({"sessionUpdate":"tool_call","toolCallId":"T","status":"in_progress","messageId":" "}),
            None,
        );
        s.send_error(&p["id"], ERR_SESSION_NOT_FOUND, "session not found");
        while s.read_frame().is_some() {}
    });

    let session =
        AcpSession::launch_with_transport(launch_cfg(), binding_seed(), transport, None, TIMEOUT)
            .unwrap();
    let outcome = session.deliver(
        TurnRequest::new(session.binding(), "req-corrupt-update-32002").unwrap(),
        "hello",
        TIMEOUT,
    );
    let observed = session.observe(session.binding(), TIMEOUT);
    let next_attempt = session.deliver(
        TurnRequest::new(session.binding(), "req-after-corrupt-update").unwrap(),
        "follow-up",
        TIMEOUT,
    );
    drop(session);
    server.join();

    assert!(
        outcome.is_outcome_unknown() && !outcome.is_rejected(),
        "corrupt bound session/update + -32002 must return OutcomeUnknown (NOT Rejected), got {outcome:?}"
    );
    assert_ne!(observed, Ok(AdapterReadiness::ReadyIdle));
    assert_eq!(observed, Ok(AdapterReadiness::Unknown));
    assert!(next_attempt.is_rejected());

    // 2. Corrupt bound `session/request_permission` followed by `-32002`.
    let (transport, server) = spawn_fake_server(|s| {
        s.handle_standard_initialize();
        s.handle_standard_session_new(TEST_SESSION_ID);

        let p = s.expect_method("session/prompt");
        s.send_json(&json!({
            "jsonrpc": "2.0",
            "id": "perm-corrupt",
            "method": "session/request_permission",
            "params": {
                "sessionId": TEST_SESSION_ID,
                "options": []
            }
        }));
        s.send_error(&p["id"], ERR_SESSION_NOT_FOUND, "session not found");
        while s.read_frame().is_some() {}
    });

    let session =
        AcpSession::launch_with_transport(launch_cfg(), binding_seed(), transport, None, TIMEOUT)
            .unwrap();
    let outcome = session.deliver(
        TurnRequest::new(session.binding(), "req-corrupt-perm-32002").unwrap(),
        "hello",
        TIMEOUT,
    );
    let observed = session.observe(session.binding(), TIMEOUT);
    drop(session);
    server.join();

    assert!(
        outcome.is_outcome_unknown() && !outcome.is_rejected(),
        "corrupt bound session/request_permission + -32002 must return OutcomeUnknown, got {outcome:?}"
    );
    assert_ne!(observed, Ok(AdapterReadiness::ReadyIdle));
    assert_eq!(observed, Ok(AdapterReadiness::Unknown));
}

// ===========================================================================
// 14. Jarvis PR #772 Round 2 review regressions (review 6570613617)
// ===========================================================================

#[test]
fn r2_772_expired_before_first_byte_keeps_idle() {
    let (transport, server) = spawn_fake_server(|s| {
        s.handle_standard_initialize();
        s.handle_standard_session_new(TEST_SESSION_ID);
        while let Some(p) = s.read_frame() {
            s.send_result(&p["id"], json!({"stopReason":"end_turn"}));
        }
    });
    let session =
        AcpSession::launch_with_transport(launch_cfg(), binding_seed(), transport, None, TIMEOUT)
            .unwrap();
    let req = TurnRequest::new(session.binding(), "R").unwrap();
    let first = session.deliver(req, &"x".repeat(1024 * 1024), Duration::from_nanos(1));
    let after = session.observe(session.binding(), TIMEOUT);
    let next = session.deliver(
        TurnRequest::new(session.binding(), "Next").unwrap(),
        "new",
        TIMEOUT,
    );
    drop(session);
    let rec = server.recorder.clone();
    server.join();
    let sent = rec.snapshot().prompt_frames;
    assert!(
        first.is_rejected()
            && after == Ok(AdapterReadiness::ReadyIdle)
            && next.is_accepted()
            && sent.len() == 1
            && sent[0]["params"]["_meta"]["clientRequestId"] == "Next",
        "first={first:?}, after={after:?}, next={next:?}, count={}",
        sent.len()
    );
}

#[test]
fn r2_772_decision_after_local_wait_timeout() {
    let (transport, server) = spawn_fake_server(|s| {
        s.handle_standard_initialize();
        s.handle_standard_session_new(TEST_SESSION_ID);
        let p = s.expect_method("session/prompt");
        s.send_permission_request(
            json!("P"),
            TEST_SESSION_ID,
            "T",
            standard_permission_options(),
        );
        if let Some(answer) = s.read_frame() {
            assert_eq!(answer["id"], json!("P"));
            s.send_update(
                TEST_SESSION_ID,
                json!({"sessionUpdate":"tool_call_update","toolCallId":"T","status":"failed"}),
                None,
            );
            s.send_result(&p["id"], json!({"stopReason":"end_turn"}));
        }
        while s.read_frame().is_some() {}
    });
    let session =
        AcpSession::launch_with_transport(launch_cfg(), binding_seed(), transport, None, TIMEOUT)
            .unwrap();
    let h = session
        .start_turn(TurnRequest::new(session.binding(), "R").unwrap(), "x")
        .unwrap();
    let req = session.wait_for_pending_permission(TIMEOUT).unwrap();
    assert!(
        session
            .wait_for_turn(&h, Duration::from_millis(5))
            .is_outcome_unknown()
    );
    let response = PendingPermission::new(req.clone())
        .unwrap()
        .decide(&req, PermissionDecision::Deny)
        .unwrap();
    let answer = session.respond(response, TIMEOUT);
    let visible = session.pending_permissions().len();
    let after = session.observe(session.binding(), TIMEOUT);
    drop(session);
    let rec = server.recorder.clone();
    server.join();
    assert!(
        answer.is_accepted() && rec.permission_responses().len() == 1,
        "still-live permission, reply={answer:?}, count={}, visible={visible}, state={after:?}",
        rec.permission_responses().len()
    );
    assert_eq!(visible, 0);
    assert_eq!(after, Ok(AdapterReadiness::Busy));
}

struct R2StalledWrite {
    inner: Box<dyn std::io::Write + Send>,
    entered: std::sync::mpsc::Sender<()>,
    release: std::sync::mpsc::Receiver<()>,
}
impl std::io::Write for R2StalledWrite {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        if String::from_utf8_lossy(buf).contains("opt-allow-once") {
            self.entered.send(()).unwrap();
            self.release.recv_timeout(TIMEOUT).unwrap();
        }
        self.inner.write(buf)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}
#[test]
fn r2_772_end_before_actual_permission_bytes() {
    let (entered, rx) = std::sync::mpsc::channel();
    let (tx, release) = std::sync::mpsc::channel();
    let (mut transport, server) = spawn_fake_server(move |s| {
        s.handle_standard_initialize();
        s.handle_standard_session_new(TEST_SESSION_ID);
        let p = s.expect_method("session/prompt");
        s.send_permission_request(
            json!("P"),
            TEST_SESSION_ID,
            "T",
            standard_permission_options(),
        );
        rx.recv_timeout(TIMEOUT).unwrap();
        s.send_result(&p["id"], json!({"stopReason":"end_turn"}));
        while s.read_frame().is_some() {}
    });
    transport.writer = Box::new(R2StalledWrite {
        inner: transport.writer,
        entered,
        release,
    });
    let session =
        AcpSession::launch_with_transport(launch_cfg(), binding_seed(), transport, None, TIMEOUT)
            .unwrap();
    let h = session
        .start_turn(TurnRequest::new(session.binding(), "R").unwrap(), "x")
        .unwrap();
    let req = session.wait_for_pending_permission(TIMEOUT).unwrap();
    let response = PendingPermission::new(req.clone())
        .unwrap()
        .decide(&req, PermissionDecision::AllowOnce)
        .unwrap();
    let result = thread::scope(|scope| {
        let replied = scope.spawn(|| session.respond(response, TIMEOUT));
        let before = session.wait_for_turn(&h, TIMEOUT);
        assert_eq!(server.recorder.permission_responses().len(), 0);
        tx.send(()).unwrap();
        assert!(before.is_accepted());
        replied.join().unwrap()
    });
    drop(session);
    server.join();
    assert!(
        !result.is_accepted(),
        "no progress after bytes, got {result:?}"
    );
}

#[test]
fn r2_772_late_config_reply_cannot_supersede_plan() {
    let (transport, server) = spawn_fake_server(|s| {
        s.handle_standard_initialize();
        s.handle_standard_session_new(TEST_SESSION_ID);
        let level = s.expect_method("session/set_config_option");
        let mode = s.expect_method("session/set_mode");
        assert_eq!(mode["params"]["modeId"], "plan");
        s.send_result(&mode["id"], json!({}));
        let list = s.expect_method("session/list");
        let mut stale = carbon_config_options();
        stale[1]["currentValue"] = json!("high");
        s.send_result(&level["id"], json!({"configOptions":stale}));
        s.send_result(&list["id"], json!({"sessions":[]}));
        while let Some(r) = s.read_frame() {
            s.send_result(&r["id"], json!({}));
        }
    });
    let session =
        AcpSession::launch_with_transport(launch_cfg(), binding_seed(), transport, None, TIMEOUT)
            .unwrap();
    assert!(
        session
            .set_thought_level("high", Duration::from_millis(40))
            .is_err()
    );
    assert_eq!(
        session
            .set_mode("plan", false, TIMEOUT)
            .unwrap()
            .mode
            .unwrap()
            .current_value,
        "plan"
    );
    session.list_sessions(None, TIMEOUT).unwrap();
    let mode = session.config().mode.unwrap().current_value;
    let result = session.set_mode("default", false, TIMEOUT);
    drop(session);
    let rec = server.recorder.clone();
    server.join();
    let modes: Vec<_> = rec
        .snapshot()
        .frames
        .iter()
        .filter_map(|f| f["params"]["modeId"].as_str().map(str::to_owned))
        .collect();
    assert!(
        result.is_err() && modes == ["plan"],
        "older effort reply changed cached mode to {mode}, sent {modes:?}"
    );
}

struct FlushPauseOnMatchWriter {
    inner: Box<dyn std::io::Write + Send>,
    needle: &'static str,
    matched: bool,
    paused_tx: Option<std::sync::mpsc::Sender<()>>,
    release_rx: Option<std::sync::mpsc::Receiver<()>>,
}

impl std::io::Write for FlushPauseOnMatchWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        if String::from_utf8_lossy(buf).contains(self.needle) {
            self.matched = true;
        }
        self.inner.write(buf)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()?;
        if self.matched {
            self.matched = false;
            if let Some(tx) = self.paused_tx.take() {
                let _ = tx.send(());
            }
            if let Some(rx) = self.release_rx.take() {
                let _ = rx.recv_timeout(TIMEOUT);
            }
        }
        Ok(())
    }
}

#[test]
fn open_time_pre_bind_updates_are_retained_and_observed_by_launch_posture() {
    // Subcase A: `session/new` opens in `plan`, followed immediately by `current_mode_update(default)`
    // before `bind_session`. `Plan` posture MUST observe `"default"` and enforce `session/set_mode("plan")`.
    {
        let (paused_tx, paused_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let (processed_tx, processed_rx) = std::sync::mpsc::channel();
        let (mut transport, server) = spawn_fake_server(|s| {
            s.handle_standard_initialize();
            let new_req = s.expect_method("session/new");
            let mut plan_opts = carbon_config_options();
            plan_opts[2]["currentValue"] = json!("plan");
            s.send_burst(&[
                json!({
                    "jsonrpc": "2.0",
                    "id": new_req["id"],
                    "result": {
                        "sessionId": TEST_SESSION_ID,
                        "configOptions": plan_opts
                    }
                }),
                json!({
                    "jsonrpc": "2.0",
                    "method": "session/update",
                    "params": {
                        "sessionId": TEST_SESSION_ID,
                        "update": {
                            "sessionUpdate": "current_mode_update",
                            "currentModeId": "default"
                        }
                    }
                }),
            ]);

            let set_mode = s.expect_method("session/set_mode");
            assert_eq!(set_mode["params"]["modeId"], "plan");
            s.send_result(&set_mode["id"], json!({}));
            while s.read_frame().is_some() {}
        });

        transport.writer = Box::new(FlushPauseOnMatchWriter {
            inner: transport.writer,
            needle: "\"session/new\"",
            matched: false,
            paused_tx: Some(paused_tx),
            release_rx: Some(release_rx),
        });
        // 3 lines: initialize result (1) + session/new result (2) + current_mode_update (3).
        transport.notify_after_handled_frames(3, processed_tx);

        let mut cfg = launch_cfg();
        cfg.posture = crate::AcpLaunchPosture::Plan;
        let session = thread::scope(|scope| {
            let launch_handle = scope.spawn(|| {
                AcpSession::launch_with_transport(cfg, binding_seed(), transport, None, TIMEOUT)
            });
            paused_rx.recv_timeout(TIMEOUT).unwrap();
            processed_rx.recv_timeout(TIMEOUT).unwrap();
            release_tx.send(()).unwrap();
            launch_handle.join().unwrap()
        })
        .unwrap();

        assert_eq!(
            session.config().mode.as_ref().unwrap().current_value,
            "plan"
        );
        drop(session);
        let rec = server.recorder.clone();
        server.join();
        let sent_modes: Vec<_> = rec
            .snapshot()
            .frames
            .iter()
            .filter_map(|f| f["params"]["modeId"].as_str().map(str::to_owned))
            .collect();
        assert_eq!(sent_modes, vec!["plan"]);
    }

    // Subcase B: `session/new` opens in `default`, followed immediately by
    // `config_option_update(mode=plan)` before `bind_session`. `Default` posture MUST refuse
    // silent escalation from `plan` -> `default` without sending `session/set_mode`.
    {
        let (paused_tx, paused_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let (processed_tx, processed_rx) = std::sync::mpsc::channel();
        let (mut transport, server) = spawn_fake_server(|s| {
            s.handle_standard_initialize();
            let new_req = s.expect_method("session/new");
            let mut plan_opts = carbon_config_options();
            plan_opts[2]["currentValue"] = json!("plan");
            s.send_burst(&[
                json!({
                    "jsonrpc": "2.0",
                    "id": new_req["id"],
                    "result": {
                        "sessionId": TEST_SESSION_ID,
                        "configOptions": carbon_config_options()
                    }
                }),
                json!({
                    "jsonrpc": "2.0",
                    "method": "session/update",
                    "params": {
                        "sessionId": TEST_SESSION_ID,
                        "update": {
                            "sessionUpdate": "config_option_update",
                            "configOptions": plan_opts
                        }
                    }
                }),
            ]);
            while s.read_frame().is_some() {}
        });

        transport.writer = Box::new(FlushPauseOnMatchWriter {
            inner: transport.writer,
            needle: "\"session/new\"",
            matched: false,
            paused_tx: Some(paused_tx),
            release_rx: Some(release_rx),
        });
        transport.notify_after_handled_frames(3, processed_tx);

        let err = thread::scope(|scope| {
            let launch_handle = scope.spawn(|| {
                AcpSession::launch_with_transport(
                    launch_cfg(),
                    binding_seed(),
                    transport,
                    None,
                    TIMEOUT,
                )
            });
            paused_rx.recv_timeout(TIMEOUT).unwrap();
            processed_rx.recv_timeout(TIMEOUT).unwrap();
            release_tx.send(()).unwrap();
            launch_handle.join().unwrap()
        })
        .unwrap_err();

        assert!(
            matches!(
                err,
                AcpClientError::PrivilegeEscalationRefused { ref from, ref to }
                    if from == "plan" && to == "default"
            ),
            "expected PrivilegeEscalationRefused(plan -> default), got {err:?}"
        );
        assert!(server.control.was_shutdown());
        let rec = server.recorder.clone();
        server.join();
        assert!(
            !rec.snapshot()
                .methods
                .iter()
                .any(|m| m == "session/set_mode"),
            "must refuse escalation without sending session/set_mode"
        );
    }

    // Subcase C: `session/load` replays history, returns `mode = "plan"`, and immediately emits
    // `current_mode_update("default")` in the same burst before `bind_session`. `Plan` posture
    // MUST observe `"default"` and send `session/set_mode("plan")`.
    {
        let (paused_tx, paused_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let (processed_tx, processed_rx) = std::sync::mpsc::channel();
        let (mut transport, server) = spawn_fake_server(|s| {
            s.handle_standard_initialize();
            let load_req = s.expect_method("session/load");
            let mut plan_opts = carbon_config_options();
            plan_opts[2]["currentValue"] = json!("plan");
            s.send_burst(&[
                json!({
                    "jsonrpc": "2.0",
                    "method": "session/update",
                    "params": {
                        "sessionId": TEST_SESSION_ID,
                        "update": {
                            "sessionUpdate": "user_message_chunk",
                            "messageId": "prior-msg-1",
                            "content": { "type": "text", "text": "old" }
                        }
                    }
                }),
                json!({
                    "jsonrpc": "2.0",
                    "id": load_req["id"],
                    "result": {
                        "sessionId": TEST_SESSION_ID,
                        "configOptions": plan_opts
                    }
                }),
                json!({
                    "jsonrpc": "2.0",
                    "method": "session/update",
                    "params": {
                        "sessionId": TEST_SESSION_ID,
                        "update": {
                            "sessionUpdate": "current_mode_update",
                            "currentModeId": "default"
                        }
                    }
                }),
            ]);

            let set_mode = s.expect_method("session/set_mode");
            assert_eq!(set_mode["params"]["modeId"], "plan");
            s.send_result(&set_mode["id"], json!({}));
            while s.read_frame().is_some() {}
        });

        transport.writer = Box::new(FlushPauseOnMatchWriter {
            inner: transport.writer,
            needle: "\"session/load\"",
            matched: false,
            paused_tx: Some(paused_tx),
            release_rx: Some(release_rx),
        });
        // 4 lines: initialize (1) + replayed chunk (2) + session/load result (3) + post-load mode update (4).
        transport.notify_after_handled_frames(4, processed_tx);

        let mut cfg = launch_cfg();
        cfg.posture = crate::AcpLaunchPosture::Plan;
        let resume_req =
            AttachOrResumeRequest::new(bound_binding(TEST_SESSION_ID), TEST_SESSION_ID);
        let session = thread::scope(|scope| {
            let load_handle = scope.spawn(|| {
                AcpSession::resume_with_transport(
                    cfg,
                    &resume_req,
                    AcpResumeMode::Load,
                    transport,
                    None,
                    TIMEOUT,
                )
            });
            paused_rx.recv_timeout(TIMEOUT).unwrap();
            processed_rx.recv_timeout(TIMEOUT).unwrap();
            release_tx.send(()).unwrap();
            load_handle.join().unwrap()
        })
        .unwrap();

        assert_eq!(
            session.config().mode.as_ref().unwrap().current_value,
            "plan"
        );
        drop(session);
        let rec = server.recorder.clone();
        server.join();
        let sent_modes: Vec<_> = rec
            .snapshot()
            .frames
            .iter()
            .filter_map(|f| f["params"]["modeId"].as_str().map(str::to_owned))
            .collect();
        assert_eq!(sent_modes, vec!["plan"]);
    }

    // Subcase D: Overflowing `pre_bind_updates` (>1,024 updates before `bind_session`) refuses
    // session open cleanly with a protocol error and tears down the child without trusting
    // dropped lifecycle or mode updates.
    {
        let (paused_tx, paused_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let (processed_tx, processed_rx) = std::sync::mpsc::channel();
        let (mut transport, server) = spawn_fake_server(|s| {
            s.handle_standard_initialize();
            let new_req = s.expect_method("session/new");
            let mut plan_opts = carbon_config_options();
            plan_opts[2]["currentValue"] = json!("plan");
            let mut burst = Vec::with_capacity(1026);
            burst.push(json!({
                "jsonrpc": "2.0",
                "id": new_req["id"],
                "result": {
                    "sessionId": TEST_SESSION_ID,
                    "configOptions": plan_opts
                }
            }));
            for i in 0..1025 {
                burst.push(json!({
                    "jsonrpc": "2.0",
                    "method": "session/update",
                    "params": {
                        "sessionId": TEST_SESSION_ID,
                        "update": {
                            "sessionUpdate": "agent_thought_chunk",
                            "content": { "type": "text", "text": format!("pre-bind-{i}") }
                        }
                    }
                }));
            }
            s.send_burst(&burst);
            while s.read_frame().is_some() {}
        });

        transport.writer = Box::new(FlushPauseOnMatchWriter {
            inner: transport.writer,
            needle: "\"session/new\"",
            matched: false,
            paused_tx: Some(paused_tx),
            release_rx: Some(release_rx),
        });
        // 1 + 1 + 1025 = 1027 lines.
        transport.notify_after_handled_frames(1027, processed_tx);

        let mut cfg = launch_cfg();
        cfg.posture = crate::AcpLaunchPosture::Plan;
        let err = thread::scope(|scope| {
            let launch_handle = scope.spawn(|| {
                AcpSession::launch_with_transport(cfg, binding_seed(), transport, None, TIMEOUT)
            });
            paused_rx.recv_timeout(TIMEOUT).unwrap();
            processed_rx.recv_timeout(TIMEOUT).unwrap();
            release_tx.send(()).unwrap();
            launch_handle.join().unwrap()
        })
        .unwrap_err();

        assert!(
            matches!(err, AcpClientError::Protocol(_)),
            "pre-bind overflow must fail session open closed with Protocol error, got {err:?}"
        );
        assert!(server.control.was_shutdown());
        server.join();
    }
}

struct ZeroByteFailOnceWrite {
    inner: Box<dyn std::io::Write + Send>,
    needle: &'static str,
    failed_once: bool,
}

impl std::io::Write for ZeroByteFailOnceWrite {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        if !self.failed_once && String::from_utf8_lossy(buf).contains(self.needle) {
            self.failed_once = true;
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "simulated zero-byte write timeout",
            ));
        }
        self.inner.write(buf)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

#[test]
fn zero_byte_permission_write_timeout_does_not_consume_pending_permission() {
    let (mut transport, server) = spawn_fake_server(|s| {
        s.handle_standard_initialize();
        s.handle_standard_session_new(TEST_SESSION_ID);
        let p = s.expect_method("session/prompt");
        s.send_permission_request(
            json!("perm-zero-byte"),
            TEST_SESSION_ID,
            "tc-zero-byte",
            standard_permission_options(),
        );
        let reply = s.read_frame().expect("retry permission reply");
        assert_eq!(reply["id"], json!("perm-zero-byte"));
        assert_eq!(reply["result"]["outcome"]["optionId"], "opt-allow-once");
        s.send_update(
            TEST_SESSION_ID,
            json!({
                "sessionUpdate": "tool_call_update",
                "toolCallId": "tc-zero-byte",
                "status": "completed"
            }),
            None,
        );
        s.send_result(&p["id"], json!({ "stopReason": "end_turn" }));
        while s.read_frame().is_some() {}
    });
    transport.writer = Box::new(ZeroByteFailOnceWrite {
        inner: transport.writer,
        needle: "opt-allow-once",
        failed_once: false,
    });

    let session =
        AcpSession::launch_with_transport(launch_cfg(), binding_seed(), transport, None, TIMEOUT)
            .unwrap();
    let h = session
        .start_turn(
            TurnRequest::new(session.binding(), "req-zero-byte-perm").unwrap(),
            "run",
        )
        .unwrap();
    let req = session.wait_for_pending_permission(TIMEOUT).unwrap();
    let first_resp = PendingPermission::new(req.clone())
        .unwrap()
        .decide(&req, PermissionDecision::AllowOnce)
        .unwrap();

    // First attempt fails at 0 bytes: MUST NOT consume the live permission!
    let first_outcome = session.respond(first_resp, TIMEOUT);
    assert!(
        first_outcome.is_outcome_unknown(),
        "expected OutcomeUnknown on zero-byte write timeout, got {first_outcome:?}"
    );
    assert_eq!(server.recorder.permission_responses().len(), 0);
    let still_pending = session.pending_permissions();
    assert_eq!(still_pending.len(), 1);
    assert_eq!(still_pending[0], req);

    // Permission is still live and can be answered cleanly on retry!
    let retry_resp = PendingPermission::new(still_pending[0].clone())
        .unwrap()
        .decide(&still_pending[0], PermissionDecision::AllowOnce)
        .unwrap();
    let retry_outcome = session.respond(retry_resp, TIMEOUT);
    assert!(
        retry_outcome.is_accepted(),
        "retry after zero-byte permission write failure must succeed, got {retry_outcome:?}"
    );
    assert!(session.pending_permissions().is_empty());
    assert!(session.wait_for_turn(&h, TIMEOUT).is_accepted());

    drop(session);
    let rec = server.recorder.clone();
    server.join();
    assert_eq!(rec.permission_responses().len(), 1);
}

struct PartialThenCountWrites {
    inner: Box<dyn std::io::Write + Send>,
    needle: &'static str,
    partial_in_progress: bool,
    partial_failed: bool,
    entered_partial: Option<std::sync::mpsc::Sender<()>>,
    release_partial: Option<std::sync::mpsc::Receiver<()>>,
    writes_after_partial: Arc<std::sync::atomic::AtomicUsize>,
}

impl std::io::Write for PartialThenCountWrites {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        if self.partial_failed {
            self.writes_after_partial
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            return self.inner.write(buf);
        }
        if self.partial_in_progress {
            if let Some(tx) = self.entered_partial.take() {
                let _ = tx.send(());
            }
            if let Some(rx) = self.release_partial.take() {
                let _ = rx.recv_timeout(TIMEOUT);
            }
            self.partial_failed = true;
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "simulated partial write stall",
            ));
        }
        if String::from_utf8_lossy(buf).contains(self.needle) && buf.len() > 8 {
            self.partial_in_progress = true;
            return self.inner.write(&buf[..8]);
        }
        self.inner.write(buf)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

#[test]
fn partial_write_retires_writer_before_releasing_lease_blocking_waiting_callers() {
    let (entered_tx, entered_rx) = std::sync::mpsc::channel();
    let (release_tx, release_rx) = std::sync::mpsc::channel();
    let writes_after_partial = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let writes_after_partial_writer = Arc::clone(&writes_after_partial);

    // Use a raw pipe server that handles init + session/new and then simply drains EOF without
    // panicking on the intentionally truncated partial JSON frame.
    let (c2s_reader, c2s_writer) = crate::fake_server::pipe_pair();
    let (s2c_reader, s2c_waiter, mut s2c_writer) = crate::fake_server::pipe_pair_with_waiter();
    let control = Arc::new(crate::fake_server::FakeProcessControl::new());
    let server_control = Arc::clone(&control);
    let server_thread = thread::spawn(move || {
        use std::io::{BufReader, Read, Write};
        let mut reader = BufReader::new(c2s_reader);
        // 1. initialize
        let init_line = crate::process::read_acp_frame_line(&mut reader)
            .unwrap()
            .unwrap();
        let init_val: serde_json::Value = serde_json::from_str(&init_line).unwrap();
        let init_reply = serde_json::to_string(&json!({
            "jsonrpc": "2.0",
            "id": init_val["id"],
            "result": standard_initialize_result(),
        }))
        .unwrap();
        writeln!(s2c_writer, "{init_reply}").unwrap();
        s2c_writer.flush().unwrap();

        // 2. session/new
        let new_line = crate::process::read_acp_frame_line(&mut reader)
            .unwrap()
            .unwrap();
        let new_val: serde_json::Value = serde_json::from_str(&new_line).unwrap();
        let new_reply = serde_json::to_string(&json!({
            "jsonrpc": "2.0",
            "id": new_val["id"],
            "result": {
                "sessionId": TEST_SESSION_ID,
                "configOptions": carbon_config_options(),
            },
        }))
        .unwrap();
        writeln!(s2c_writer, "{new_reply}").unwrap();
        s2c_writer.flush().unwrap();

        // 3. Drain remaining raw bytes until client retires & drops stdin.
        let mut sink = [0u8; 256];
        while let Ok(n) = reader.read(&mut sink) {
            if n == 0 {
                break;
            }
        }
        let _ = server_control;
    });

    let transport = crate::process::AcpTransport::new_nonblocking(
        Box::new(s2c_reader),
        s2c_waiter,
        Box::new(PartialThenCountWrites {
            inner: Box::new(c2s_writer),
            needle: "TRUNCATE_ME",
            partial_in_progress: false,
            partial_failed: false,
            entered_partial: Some(entered_tx),
            release_partial: Some(release_rx),
            writes_after_partial: writes_after_partial_writer,
        }),
        Arc::clone(&control) as Arc<dyn crate::process::AcpProcessControl>,
    );
    assert!(transport.is_nonblocking());

    let session =
        AcpSession::launch_with_transport(launch_cfg(), binding_seed(), transport, None, TIMEOUT)
            .unwrap();

    let (prompt_outcome, waiting_list_err) = thread::scope(|scope| {
        let failing_prompt = scope.spawn(|| {
            session.deliver(
                TurnRequest::new(session.binding(), "req-partial-retire").unwrap(),
                "TRUNCATE_ME",
                TIMEOUT,
            )
        });
        entered_rx.recv_timeout(TIMEOUT).unwrap();
        // Spawn a waiting concurrent caller that blocks on `BoundedWriter::acquire()`.
        let waiter = scope.spawn(|| session.list_sessions(None, TIMEOUT));
        thread::sleep(Duration::from_millis(25));
        release_tx.send(()).unwrap();
        (failing_prompt.join().unwrap(), waiter.join().unwrap())
    });

    assert!(
        prompt_outcome.is_outcome_unknown(),
        "partial prompt write must return OutcomeUnknown, got {prompt_outcome:?}"
    );
    assert!(
        matches!(waiting_list_err, Err(AcpClientError::Exited(_))),
        "waiting caller must immediately fail closed with Exited once partial writer retires, got {waiting_list_err:?}"
    );
    assert_eq!(
        writes_after_partial.load(std::sync::atomic::Ordering::SeqCst),
        0,
        "no waiting caller may ever write bytes onto a truncated stream"
    );

    drop(session);
    server_thread.join().unwrap();
}

#[test]
fn late_prompt_result_or_error_for_timed_out_prompt_retires_permissions_and_preserves_fence() {
    // Subcase A: Late `PromptResult(end_turn)` for a locally timed-out prompt retires unanswered
    // `tracked_permissions` while keeping the unconfirmed delivery fence intact until reconciled.
    {
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let (transport, server) = spawn_fake_server(move |s| {
            s.handle_standard_initialize();
            s.handle_standard_session_new(TEST_SESSION_ID);
            let p = s.expect_method("session/prompt");
            s.send_permission_request(
                json!("perm-timed-out-end"),
                TEST_SESSION_ID,
                "tc-timed-out-end",
                standard_permission_options(),
            );
            release_rx.recv_timeout(TIMEOUT).unwrap();
            s.send_result(&p["id"], json!({ "stopReason": "end_turn" }));
            while s.read_frame().is_some() {}
        });

        let replay = StaticReplayLoader::ok(vec![user_chunk_update(
            TEST_SESSION_ID,
            "run",
            Some("msg-timed-out-end"),
            Some("req-timed-out-end"),
        )]);
        let session = AcpSession::launch_with_transport(
            launch_cfg(),
            binding_seed(),
            transport,
            None,
            TIMEOUT,
        )
        .unwrap()
        .with_reconcile_loader(replay);

        let binding = session.binding().clone();
        let req = TurnRequest::new(&binding, "req-timed-out-end").unwrap();
        let h = session.start_turn(req, "run").unwrap();
        let _perm = session.wait_for_pending_permission(TIMEOUT).unwrap();
        assert!(
            session
                .wait_for_turn(&h, Duration::from_millis(5))
                .is_outcome_unknown()
        );
        assert_eq!(session.pending_permissions().len(), 1);

        // Now deliver the late `PromptResult(end_turn)` from the server.
        release_tx.send(()).unwrap();
        let cutoff = std::time::Instant::now() + TIMEOUT;
        while !session.pending_permissions().is_empty() {
            assert!(
                std::time::Instant::now() < cutoff,
                "timed out waiting for late PromptResult to retire unanswered permission"
            );
            thread::sleep(Duration::from_millis(2));
        }
        assert!(session.pending_acp_permissions().is_empty());

        // Delivery fence MUST remain intact separately!
        assert_eq!(
            session.observe(&binding, TIMEOUT),
            Ok(AdapterReadiness::Busy)
        );
        assert!(
            session
                .deliver(
                    TurnRequest::new(&binding, "req-blocked-by-fence").unwrap(),
                    "blocked",
                    TIMEOUT,
                )
                .is_rejected()
        );
        // Causal reconciliation resolves the fence cleanly and restores ReadyIdle.
        assert_eq!(
            session.reconcile(req, TIMEOUT),
            TurnDeliveryOutcome::Accepted {
                turn_id: Some("msg-timed-out-end".to_owned()),
            }
        );
        assert_eq!(
            session.observe(&binding, TIMEOUT),
            Ok(AdapterReadiness::ReadyIdle)
        );

        drop(session);
        server.join();
    }

    // Subcase B: Late `ErrorResponse` for a locally timed-out prompt also retires unanswered
    // `tracked_permissions` while keeping the unconfirmed delivery fence intact.
    {
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let (transport, server) = spawn_fake_server(move |s| {
            s.handle_standard_initialize();
            s.handle_standard_session_new(TEST_SESSION_ID);
            let p = s.expect_method("session/prompt");
            s.send_permission_request(
                json!("perm-timed-out-err"),
                TEST_SESSION_ID,
                "tc-timed-out-err",
                standard_permission_options(),
            );
            release_rx.recv_timeout(TIMEOUT).unwrap();
            s.send_error(&p["id"], -32603, "internal abort");
            while s.read_frame().is_some() {}
        });

        let replay = StaticReplayLoader::ok(vec![user_chunk_update(
            TEST_SESSION_ID,
            "run",
            Some("msg-timed-out-err"),
            Some("req-timed-out-err"),
        )]);
        let session = AcpSession::launch_with_transport(
            launch_cfg(),
            binding_seed(),
            transport,
            None,
            TIMEOUT,
        )
        .unwrap()
        .with_reconcile_loader(replay);

        let binding = session.binding().clone();
        let req = TurnRequest::new(&binding, "req-timed-out-err").unwrap();
        let h = session.start_turn(req, "run").unwrap();
        let _perm = session.wait_for_pending_permission(TIMEOUT).unwrap();
        assert!(
            session
                .wait_for_turn(&h, Duration::from_millis(5))
                .is_outcome_unknown()
        );
        assert_eq!(session.pending_permissions().len(), 1);

        release_tx.send(()).unwrap();
        let cutoff = std::time::Instant::now() + TIMEOUT;
        while !session.pending_permissions().is_empty() {
            assert!(
                std::time::Instant::now() < cutoff,
                "timed out waiting for late ErrorResponse to retire unanswered permission"
            );
            thread::sleep(Duration::from_millis(2));
        }
        assert!(session.pending_acp_permissions().is_empty());

        // Delivery fence MUST remain intact separately!
        assert_eq!(
            session.observe(&binding, TIMEOUT),
            Ok(AdapterReadiness::Busy)
        );
        assert!(
            session
                .deliver(
                    TurnRequest::new(&binding, "req-blocked-by-err-fence").unwrap(),
                    "blocked",
                    TIMEOUT,
                )
                .is_rejected()
        );
        assert_eq!(
            session.reconcile(req, TIMEOUT),
            TurnDeliveryOutcome::Accepted {
                turn_id: Some("msg-timed-out-err".to_owned()),
            }
        );
        assert_eq!(
            session.observe(&binding, TIMEOUT),
            Ok(AdapterReadiness::ReadyIdle)
        );

        drop(session);
        server.join();
    }
}

#[test]
fn set_mode_stale_reply_after_newer_uncertainty_and_out_of_order_pending_set_mode() {
    // Subcase A: `SetMode(accept-edits, seq=1)` times out, then newer `SetMode(plan, seq=2)`
    // returns a malformed reply (latching `last_mode_uncertain_seq = 2` with
    // `last_applied_config_rpc_seq = 0`). A late bare `{}` reply for `seq=1` MUST NOT overwrite
    // cached mode or clear `mode_uncertain`.
    {
        let (transport, server) = spawn_fake_server(|s| {
            s.handle_standard_initialize();
            s.handle_standard_session_new(TEST_SESSION_ID);

            let first = s.expect_method("session/set_mode");
            assert_eq!(first["params"]["modeId"], "accept-edits");

            let second = s.expect_method("session/set_mode");
            assert_eq!(second["params"]["modeId"], "plan");
            s.send_result(&second["id"], json!("malformed-non-object"));

            let list = s.expect_method("session/list");
            s.send_burst(&[
                json!({
                    "jsonrpc": "2.0",
                    "id": first["id"],
                    "result": {}
                }),
                json!({
                    "jsonrpc": "2.0",
                    "id": list["id"],
                    "result": { "sessions": [] }
                }),
            ]);
            while s.read_frame().is_some() {}
        });

        let session = AcpSession::launch_with_transport(
            launch_cfg(),
            binding_seed(),
            transport,
            None,
            TIMEOUT,
        )
        .unwrap();

        let err1 = session
            .set_mode("accept-edits", true, Duration::from_millis(30))
            .unwrap_err();
        assert!(matches!(err1, AcpClientError::Timeout { .. }), "{err1:?}");

        let err2 = session.set_mode("plan", true, TIMEOUT).unwrap_err();
        assert!(matches!(err2, AcpClientError::Protocol(_)), "{err2:?}");

        // Sync barrier guarantees `reader_loop` has processed the late `seq=1` reply.
        session.list_sessions(None, TIMEOUT).unwrap();

        assert_eq!(
            session.config().mode.as_ref().unwrap().current_value,
            "default",
            "late seq=1 bare {{}} reply must not overwrite cached mode"
        );
        let escalation_err = session.set_mode("default", false, TIMEOUT).unwrap_err();
        assert!(
            matches!(
                escalation_err,
                AcpClientError::PrivilegeEscalationRefused { ref from, ref to }
                    if from == "unknown" && to == "default"
            ),
            "late seq=1 reply must not clear mode_uncertain, got {escalation_err:?}"
        );

        drop(session);
        let rec = server.recorder.clone();
        server.join();
        let sent_modes: Vec<_> = rec
            .snapshot()
            .frames
            .iter()
            .filter_map(|f| f["params"]["modeId"].as_str().map(str::to_owned))
            .collect();
        assert_eq!(sent_modes, vec!["accept-edits", "plan"]);
    }

    // Subcase B: `SetMode(accept-edits, seq=1)` times out, then newer `SetMode(plan, seq=2)`
    // times out (`last_mode_uncertain_seq = 2`, `last_applied_config_rpc_seq = 0`) and receives
    // an `ErrorResponse`. A late `configOptions` reply for `seq=1` carrying `mode="accept-edits"`
    // MUST NOT overwrite cached mode or clear `mode_uncertain`.
    {
        let (transport, server) = spawn_fake_server(|s| {
            s.handle_standard_initialize();
            s.handle_standard_session_new(TEST_SESSION_ID);

            let first = s.expect_method("session/set_mode");
            assert_eq!(first["params"]["modeId"], "accept-edits");

            let second = s.expect_method("session/set_mode");
            assert_eq!(second["params"]["modeId"], "plan");

            let list = s.expect_method("session/list");
            let mut accept_opts = carbon_config_options();
            accept_opts[2]["currentValue"] = json!("accept-edits");
            s.send_burst(&[
                json!({
                    "jsonrpc": "2.0",
                    "id": second["id"],
                    "error": { "code": -32603, "message": "internal error" }
                }),
                json!({
                    "jsonrpc": "2.0",
                    "id": first["id"],
                    "result": { "configOptions": accept_opts }
                }),
                json!({
                    "jsonrpc": "2.0",
                    "id": list["id"],
                    "result": { "sessions": [] }
                }),
            ]);
            while s.read_frame().is_some() {}
        });

        let session = AcpSession::launch_with_transport(
            launch_cfg(),
            binding_seed(),
            transport,
            None,
            TIMEOUT,
        )
        .unwrap();

        assert!(matches!(
            session.set_mode("accept-edits", true, Duration::from_millis(30)),
            Err(AcpClientError::Timeout { .. })
        ));
        assert!(matches!(
            session.set_mode("plan", true, Duration::from_millis(30)),
            Err(AcpClientError::Timeout { .. })
        ));

        session.list_sessions(None, TIMEOUT).unwrap();

        assert_eq!(
            session.config().mode.as_ref().unwrap().current_value,
            "default",
            "late seq=1 configOptions reply must not overwrite cached mode"
        );
        let escalation_err = session.set_mode("default", false, TIMEOUT).unwrap_err();
        assert!(
            matches!(
                escalation_err,
                AcpClientError::PrivilegeEscalationRefused { ref from, ref to }
                    if from == "unknown" && to == "default"
            ),
            "late seq=1 configOptions reply must not clear mode_uncertain, got {escalation_err:?}"
        );

        drop(session);
        server.join();
    }

    // Subcase C: Out-of-order `SetMode` completing while another `SetMode` is still pending
    // (`has_pending_set_mode() == true`) MUST latch `mode_uncertain` and MUST NOT return `Ok`
    // claiming a confirmed mode (tested for both bare `{}` and `configOptions` replies).
    for use_config_options in [false, true] {
        let (transport, server) = spawn_fake_server(move |s| {
            s.handle_standard_initialize();
            s.handle_standard_session_new(TEST_SESSION_ID);

            let first = s.expect_method("session/set_mode");
            assert_eq!(first["params"]["modeId"], "accept-edits");

            let second = s.expect_method("session/set_mode");
            assert_eq!(second["params"]["modeId"], "plan");

            // Reply to `second` while `first` is STILL pending on the server.
            if use_config_options {
                let mut plan_opts = carbon_config_options();
                plan_opts[2]["currentValue"] = json!("plan");
                s.send_result(&second["id"], json!({ "configOptions": plan_opts }));
            } else {
                s.send_result(&second["id"], json!({}));
            }
            while s.read_frame().is_some() {}
        });

        let session = AcpSession::launch_with_transport(
            launch_cfg(),
            binding_seed(),
            transport,
            None,
            TIMEOUT,
        )
        .unwrap();

        assert!(matches!(
            session.set_mode("accept-edits", true, Duration::from_millis(30)),
            Err(AcpClientError::Timeout { .. })
        ));

        let second_res = session.set_mode("plan", true, TIMEOUT);
        assert!(
            matches!(second_res, Err(AcpClientError::Protocol(_))),
            "set_mode completing while another SetMode is pending (configOptions={use_config_options}) must fail closed, got {second_res:?}"
        );

        let follow_up_err = session.set_mode("default", false, TIMEOUT).unwrap_err();
        assert!(
            matches!(
                follow_up_err,
                AcpClientError::PrivilegeEscalationRefused { ref from, ref to }
                    if from == "unknown" && to == "default"
            ),
            "mode_uncertain must remain latched after out-of-order SetMode reply, got {follow_up_err:?}"
        );

        drop(session);
        server.join();
    }
}

#[test]
fn open_rpc_seals_pre_reply_vs_post_reply_updates_on_resume_and_new() {
    // Subcase A: Pre-reply `current_mode_update("plan")` arriving BEFORE `session/resume` reply
    // carrying `mode = "default"` MUST NOT override `res.config`'s `"default"`, so `Plan` posture
    // still enforces `session/set_mode("plan")`.
    {
        let (transport, server) = spawn_fake_server(|s| {
            s.handle_standard_initialize();
            let resume_req = s.expect_method("session/resume");
            s.send_burst(&[
                json!({
                    "jsonrpc": "2.0",
                    "method": "session/update",
                    "params": {
                        "sessionId": TEST_SESSION_ID,
                        "update": {
                            "sessionUpdate": "current_mode_update",
                            "currentModeId": "plan"
                        }
                    }
                }),
                json!({
                    "jsonrpc": "2.0",
                    "id": resume_req["id"],
                    "result": {
                        "sessionId": TEST_SESSION_ID,
                        "configOptions": carbon_config_options()
                    }
                }),
            ]);

            let set_mode = s.expect_method("session/set_mode");
            assert_eq!(set_mode["params"]["modeId"], "plan");
            s.send_result(&set_mode["id"], json!({}));
            while s.read_frame().is_some() {}
        });

        let mut cfg = launch_cfg();
        cfg.posture = crate::AcpLaunchPosture::Plan;
        let resume_req =
            AttachOrResumeRequest::new(bound_binding(TEST_SESSION_ID), TEST_SESSION_ID);
        let session = AcpSession::resume_with_transport(
            cfg,
            &resume_req,
            AcpResumeMode::Resume,
            transport,
            None,
            TIMEOUT,
        )
        .unwrap();

        assert_eq!(
            session.config().mode.as_ref().unwrap().current_value,
            "plan"
        );
        drop(session);
        let rec = server.recorder.clone();
        server.join();
        let sent_modes: Vec<_> = rec
            .snapshot()
            .frames
            .iter()
            .filter_map(|f| f["params"]["modeId"].as_str().map(str::to_owned))
            .collect();
        assert_eq!(sent_modes, vec!["plan"]);
    }

    // Subcase B: Pre-reply `current_mode_update("plan")` arriving BEFORE `session/new` reply
    // carrying `mode = "default"` MUST NOT override `res.config`'s `"default"`, so `Plan` posture
    // still enforces `session/set_mode("plan")`.
    {
        let (transport, server) = spawn_fake_server(|s| {
            s.handle_standard_initialize();
            let new_req = s.expect_method("session/new");
            s.send_burst(&[
                json!({
                    "jsonrpc": "2.0",
                    "method": "session/update",
                    "params": {
                        "sessionId": TEST_SESSION_ID,
                        "update": {
                            "sessionUpdate": "current_mode_update",
                            "currentModeId": "plan"
                        }
                    }
                }),
                json!({
                    "jsonrpc": "2.0",
                    "id": new_req["id"],
                    "result": {
                        "sessionId": TEST_SESSION_ID,
                        "configOptions": carbon_config_options()
                    }
                }),
            ]);

            let set_mode = s.expect_method("session/set_mode");
            assert_eq!(set_mode["params"]["modeId"], "plan");
            s.send_result(&set_mode["id"], json!({}));
            while s.read_frame().is_some() {}
        });

        let mut cfg = launch_cfg();
        cfg.posture = crate::AcpLaunchPosture::Plan;
        let session =
            AcpSession::launch_with_transport(cfg, binding_seed(), transport, None, TIMEOUT)
                .unwrap();

        assert_eq!(
            session.config().mode.as_ref().unwrap().current_value,
            "plan"
        );
        drop(session);
        let rec = server.recorder.clone();
        server.join();
        let sent_modes: Vec<_> = rec
            .snapshot()
            .frames
            .iter()
            .filter_map(|f| f["params"]["modeId"].as_str().map(str::to_owned))
            .collect();
        assert_eq!(sent_modes, vec!["plan"]);
    }

    // Subcase C: Post-reply pre-bind `current_mode_update("default")` arriving AFTER
    // `session/resume` reply carrying `mode = "plan"` (and before `bind_session`) MUST override
    // `res.config`'s `"plan"`, so `Plan` posture enforces `session/set_mode("plan")`.
    {
        let (paused_tx, paused_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let (processed_tx, processed_rx) = std::sync::mpsc::channel();
        let (mut transport, server) = spawn_fake_server(|s| {
            s.handle_standard_initialize();
            let resume_req = s.expect_method("session/resume");
            let mut plan_opts = carbon_config_options();
            plan_opts[2]["currentValue"] = json!("plan");
            s.send_burst(&[
                json!({
                    "jsonrpc": "2.0",
                    "id": resume_req["id"],
                    "result": {
                        "sessionId": TEST_SESSION_ID,
                        "configOptions": plan_opts
                    }
                }),
                json!({
                    "jsonrpc": "2.0",
                    "method": "session/update",
                    "params": {
                        "sessionId": TEST_SESSION_ID,
                        "update": {
                            "sessionUpdate": "current_mode_update",
                            "currentModeId": "default"
                        }
                    }
                }),
            ]);

            let set_mode = s.expect_method("session/set_mode");
            assert_eq!(set_mode["params"]["modeId"], "plan");
            s.send_result(&set_mode["id"], json!({}));
            while s.read_frame().is_some() {}
        });

        transport.writer = Box::new(FlushPauseOnMatchWriter {
            inner: transport.writer,
            needle: "\"session/resume\"",
            matched: false,
            paused_tx: Some(paused_tx),
            release_rx: Some(release_rx),
        });
        // 3 lines: initialize result (1) + session/resume result (2) + post-reply mode update (3).
        transport.notify_after_handled_frames(3, processed_tx);

        let mut cfg = launch_cfg();
        cfg.posture = crate::AcpLaunchPosture::Plan;
        let resume_req =
            AttachOrResumeRequest::new(bound_binding(TEST_SESSION_ID), TEST_SESSION_ID);
        let session = thread::scope(|scope| {
            let resume_handle = scope.spawn(|| {
                AcpSession::resume_with_transport(
                    cfg,
                    &resume_req,
                    AcpResumeMode::Resume,
                    transport,
                    None,
                    TIMEOUT,
                )
            });
            paused_rx.recv_timeout(TIMEOUT).unwrap();
            processed_rx.recv_timeout(TIMEOUT).unwrap();
            release_tx.send(()).unwrap();
            resume_handle.join().unwrap()
        })
        .unwrap();

        assert_eq!(
            session.config().mode.as_ref().unwrap().current_value,
            "plan"
        );
        drop(session);
        let rec = server.recorder.clone();
        server.join();
        let sent_modes: Vec<_> = rec
            .snapshot()
            .frames
            .iter()
            .filter_map(|f| f["params"]["modeId"].as_str().map(str::to_owned))
            .collect();
        assert_eq!(sent_modes, vec!["plan"]);
    }
}

#[test]
fn permission_respond_exits_immediately_on_prompt_error_and_turn_completed_before_arm_with_pending_tool()
 {
    let long_timeout = Duration::from_secs(5);
    let fast_bound = Duration::from_millis(500);

    // Subcase A1: Active prompt settles with an `ErrorResponse` after permission transmission.
    // `PermissionResponder::respond()` MUST wake and return `OutcomeUnknown` immediately instead
    // of stalling until `long_timeout`.
    {
        let (transport, server) = spawn_fake_server(|s| {
            s.handle_standard_initialize();
            s.handle_standard_session_new(TEST_SESSION_ID);
            let p = s.expect_method("session/prompt");
            s.send_permission_request(
                json!("perm-prompt-err"),
                TEST_SESSION_ID,
                "tc-prompt-err",
                standard_permission_options(),
            );
            let reply = s.read_frame().expect("permission reply");
            assert_eq!(reply["id"], json!("perm-prompt-err"));
            s.send_error(&p["id"], -32603, "prompt failed after permission reply");
            while s.read_frame().is_some() {}
        });

        let session = AcpSession::launch_with_transport(
            launch_cfg(),
            binding_seed(),
            transport,
            None,
            TIMEOUT,
        )
        .unwrap();
        let h = session
            .start_turn(
                TurnRequest::new(session.binding(), "req-perm-prompt-err").unwrap(),
                "run",
            )
            .unwrap();
        let req = session.wait_for_pending_permission(TIMEOUT).unwrap();
        let resp = PendingPermission::new(req.clone())
            .unwrap()
            .decide(&req, PermissionDecision::AllowOnce)
            .unwrap();

        let started = std::time::Instant::now();
        let outcome = session.respond(resp, long_timeout);
        let elapsed = started.elapsed();

        assert!(
            outcome.is_outcome_unknown(),
            "expected OutcomeUnknown when prompt fails with ErrorResponse, got {outcome:?}"
        );
        assert!(
            elapsed < fast_bound,
            "respond() stalled for {elapsed:?} instead of exiting immediately on prompt ErrorResponse"
        );
        assert!(session.wait_for_turn(&h, TIMEOUT).is_outcome_unknown());

        drop(session);
        server.join();
    }

    // Subcase A2: Locally timed-out prompt settles with a late `ErrorResponse` after permission
    // transmission. `respond()` MUST also wake and return `OutcomeUnknown` immediately.
    {
        let (transport, server) = spawn_fake_server(|s| {
            s.handle_standard_initialize();
            s.handle_standard_session_new(TEST_SESSION_ID);
            let p = s.expect_method("session/prompt");
            s.send_permission_request(
                json!("perm-timed-out-prompt-err"),
                TEST_SESSION_ID,
                "tc-timed-out-prompt-err",
                standard_permission_options(),
            );
            let reply = s.read_frame().expect("permission reply");
            assert_eq!(reply["id"], json!("perm-timed-out-prompt-err"));
            s.send_error(&p["id"], -32603, "late prompt failure");
            while s.read_frame().is_some() {}
        });

        let session = AcpSession::launch_with_transport(
            launch_cfg(),
            binding_seed(),
            transport,
            None,
            TIMEOUT,
        )
        .unwrap();
        let h = session
            .start_turn(
                TurnRequest::new(session.binding(), "req-perm-timed-out-err").unwrap(),
                "run",
            )
            .unwrap();
        let req = session.wait_for_pending_permission(TIMEOUT).unwrap();
        assert!(
            session
                .wait_for_turn(&h, Duration::from_millis(5))
                .is_outcome_unknown()
        );
        let resp = PendingPermission::new(req.clone())
            .unwrap()
            .decide(&req, PermissionDecision::AllowOnce)
            .unwrap();

        let started = std::time::Instant::now();
        let outcome = session.respond(resp, long_timeout);
        let elapsed = started.elapsed();

        assert!(
            outcome.is_outcome_unknown(),
            "expected OutcomeUnknown on late ErrorResponse for timed-out prompt, got {outcome:?}"
        );
        assert!(
            elapsed < fast_bound,
            "respond() stalled for {elapsed:?} instead of exiting immediately on late ErrorResponse"
        );

        drop(session);
        server.join();
    }

    // Subcase B: `turn_completed_before_arm` happens while a `ToolCall(Pending)` was previously
    // emitted for the permission's `tool_call_id`. `respond()` MUST return `OutcomeUnknown`
    // immediately instead of stalling until `long_timeout`.
    {
        let (entered, rx) = std::sync::mpsc::channel();
        let (tx, release) = std::sync::mpsc::channel();
        let (mut transport, server) = spawn_fake_server(move |s| {
            s.handle_standard_initialize();
            s.handle_standard_session_new(TEST_SESSION_ID);
            let p = s.expect_method("session/prompt");
            s.send_update(
                TEST_SESSION_ID,
                json!({
                    "sessionUpdate": "tool_call",
                    "toolCallId": "tc-pending-before-arm",
                    "title": "Run tool",
                    "kind": "execute",
                    "status": "pending"
                }),
                None,
            );
            s.send_permission_request(
                json!("perm-pending-before-arm"),
                TEST_SESSION_ID,
                "tc-pending-before-arm",
                standard_permission_options(),
            );
            rx.recv_timeout(TIMEOUT).unwrap();
            s.send_result(&p["id"], json!({ "stopReason": "end_turn" }));
            while s.read_frame().is_some() {}
        });
        transport.writer = Box::new(R2StalledWrite {
            inner: transport.writer,
            entered,
            release,
        });

        let session = AcpSession::launch_with_transport(
            launch_cfg(),
            binding_seed(),
            transport,
            None,
            TIMEOUT,
        )
        .unwrap();
        let h = session
            .start_turn(
                TurnRequest::new(session.binding(), "req-pending-before-arm").unwrap(),
                "run",
            )
            .unwrap();
        let req = session.wait_for_pending_permission(TIMEOUT).unwrap();
        let resp = PendingPermission::new(req.clone())
            .unwrap()
            .decide(&req, PermissionDecision::AllowOnce)
            .unwrap();

        let (outcome, elapsed) = thread::scope(|scope| {
            let replied = scope.spawn(|| session.respond(resp, long_timeout));
            let before = session.wait_for_turn(&h, TIMEOUT);
            assert!(before.is_accepted());
            assert_eq!(server.recorder.permission_responses().len(), 0);
            let released_at = std::time::Instant::now();
            tx.send(()).unwrap();
            let outcome = replied.join().unwrap();
            (outcome, released_at.elapsed())
        });

        assert!(
            outcome.is_outcome_unknown(),
            "expected OutcomeUnknown when turn completed before arm with pending tool, got {outcome:?}"
        );
        assert!(
            elapsed < fast_bound,
            "respond() stalled for {elapsed:?} instead of exiting immediately on turn_completed_before_arm"
        );

        drop(session);
        server.join();
    }
}

struct R3PreByte {
    inner: Box<dyn std::io::Write + Send>,
    entered: std::sync::mpsc::Sender<()>,
    release: std::sync::mpsc::Receiver<()>,
}
impl std::io::Write for R3PreByte {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let text = String::from_utf8_lossy(buf);
        if text.contains("optionId") {
            self.entered.send(()).unwrap();
            self.release.recv_timeout(TIMEOUT).unwrap();
        }
        self.inner.write(buf)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}
fn r3_pre_byte(deny: bool) {
    let (entered, rx) = std::sync::mpsc::channel();
    let (tx, release) = std::sync::mpsc::channel();
    let (observed_tx, observed_rx) = std::sync::mpsc::channel();
    let (mut transport, server) = spawn_fake_server(move |s| {
        s.handle_standard_initialize();
        s.handle_standard_session_new(TEST_SESSION_ID);
        let _p = s.expect_method("session/prompt");
        s.send_permission_request(
            json!("P"),
            TEST_SESSION_ID,
            "T",
            standard_permission_options(),
        );
        rx.recv_timeout(TIMEOUT).unwrap();
        let update = if deny {
            json!({"sessionUpdate":"agent_message_chunk","content":{"type":"text","text":"a"}})
        } else {
            json!({"sessionUpdate":"tool_call_update","toolCallId":"T","status":"in_progress"})
        };
        s.send_update(TEST_SESSION_ID, update, None);
        while s.read_frame().is_some() {}
    });
    transport.notify_after_handled_frames(4, observed_tx);
    transport.writer = Box::new(R3PreByte {
        inner: transport.writer,
        entered,
        release,
    });
    let session =
        AcpSession::launch_with_transport(launch_cfg(), binding_seed(), transport, None, TIMEOUT)
            .unwrap();
    let _h = session
        .start_turn(TurnRequest::new(session.binding(), "R").unwrap(), "x")
        .unwrap();
    let req = session.wait_for_pending_permission(TIMEOUT).unwrap();
    let response = PendingPermission::new(req.clone())
        .unwrap()
        .decide(
            &req,
            if deny {
                PermissionDecision::Deny
            } else {
                PermissionDecision::AllowOnce
            },
        )
        .unwrap();
    let result = thread::scope(|scope| {
        let replied = scope.spawn(|| session.respond(response, Duration::from_millis(350)));
        observed_rx.recv_timeout(TIMEOUT).unwrap();
        assert_eq!(server.recorder.permission_responses().len(), 0);
        tx.send(()).unwrap();
        replied.join().unwrap()
    });
    drop(session);
    server.join();
    assert!(
        !result.is_accepted(),
        "no progress after bytes, got {result:?}"
    );
}
#[test]
fn r3_772_pre_byte_tool() {
    r3_pre_byte(false);
}
#[test]
fn r3_772_pre_byte_chunk() {
    r3_pre_byte(true);
}

#[test]
fn r3_772_progress_then_prompt_error() {
    let (go, paused) = std::sync::mpsc::channel();
    let (transport, server, gate) = spawn_fake_server_with_flush_gate(move |s| {
        s.handle_standard_initialize();
        s.handle_standard_session_new(TEST_SESSION_ID);
        let p = s.expect_method("session/prompt");
        s.send_permission_request(
            json!("P"),
            TEST_SESSION_ID,
            "T",
            standard_permission_options(),
        );
        paused.recv_timeout(TIMEOUT).unwrap();
        let answer = s.read_frame().unwrap();
        assert_eq!(answer["id"], json!("P"));
        s.send_update(
            TEST_SESSION_ID,
            json!({"sessionUpdate":"tool_call_update","toolCallId":"T","status":"completed"}),
            None,
        );
        s.send_error(&p["id"], -32603, "later prompt failure");
        while s.read_frame().is_some() {}
    });
    let session =
        AcpSession::launch_with_transport(launch_cfg(), binding_seed(), transport, None, TIMEOUT)
            .unwrap()
            .with_reconcile_loader(StaticReplayLoader::ok(vec![user_chunk_update(
                TEST_SESSION_ID,
                "x",
                Some("M"),
                Some("R"),
            )]));
    let request = TurnRequest::new(session.binding(), "R").unwrap();
    let h = session.start_turn(request, "x").unwrap();
    let req = session.wait_for_pending_permission(TIMEOUT).unwrap();
    let response = PendingPermission::new(req.clone())
        .unwrap()
        .decide(&req, PermissionDecision::AllowOnce)
        .unwrap();
    gate.arm_next_flush();
    let result = thread::scope(|scope| {
        let _g = gate.release_on_drop();
        let r = scope.spawn(|| session.respond(response, TIMEOUT));
        gate.wait_until_paused();
        go.send(()).unwrap();
        assert!(session.wait_for_turn(&h, TIMEOUT).is_outcome_unknown());
        gate.release();
        r.join().unwrap()
    });
    let reconciled = session.reconcile(request, TIMEOUT);
    let state = session.observe(session.binding(), TIMEOUT);
    let visible = session.pending_permissions().len();
    drop(session);
    server.join();
    assert!(
        result.is_accepted()
            && reconciled.is_accepted()
            && state == Ok(AdapterReadiness::ReadyIdle),
        "decision={result:?}, reconciled={reconciled:?}, state={state:?}, visible={visible}"
    );
}

#[test]
fn r3_772_late_plan_snapshot() {
    let (transport, server) = spawn_fake_server(|s| {
        s.handle_standard_initialize();
        s.handle_standard_session_new(TEST_SESSION_ID);
        let mode = s.expect_method("session/set_mode");
        assert_eq!(mode["params"]["modeId"], "plan");
        let list = s.expect_method("session/list");
        s.send_update(
            TEST_SESSION_ID,
            json!({"sessionUpdate":"current_mode_update","currentModeId":"default"}),
            None,
        );
        s.send_result(&list["id"], json!({"sessions":[]}));
        let level = s.expect_method("session/set_config_option");
        let mut opts = carbon_config_options();
        opts[1]["currentValue"] = json!("high");
        opts[2]["currentValue"] = json!("plan");
        s.send_result(&level["id"], json!({"configOptions":opts}));
        while let Some(frame) = s.read_frame() {
            s.send_result(&frame["id"], json!({}));
        }
    });
    let session =
        AcpSession::launch_with_transport(launch_cfg(), binding_seed(), transport, None, TIMEOUT)
            .unwrap();
    assert!(matches!(
        session.set_mode("plan", false, Duration::from_millis(40)),
        Err(AcpClientError::Timeout { .. })
    ));
    session.list_sessions(None, TIMEOUT).unwrap();
    let effort = session.set_thought_level("high", TIMEOUT);
    let cached = session.config().mode.unwrap().current_value;
    let follow = session.set_mode("default", false, TIMEOUT);
    drop(session);
    let rec = server.recorder.clone();
    server.join();
    let modes: Vec<_> = rec
        .snapshot()
        .frames
        .iter()
        .filter_map(|f| f["params"]["modeId"].as_str().map(str::to_owned))
        .collect();
    assert!(
        follow.is_err() && modes == ["plan"],
        "cached={cached:?}, effort_ok={}, follow={follow:?}, sent={modes:?}",
        effort.is_ok()
    );
}

fn r3_overflow(complete: bool, events: usize) {
    let (paused_tx, paused_rx) = std::sync::mpsc::channel();
    let (release_tx, release_rx) = std::sync::mpsc::channel();
    let (processed_tx, processed_rx) = std::sync::mpsc::channel();
    let (mut transport, server) = spawn_fake_server(move |s| {
        s.handle_standard_initialize();
        s.handle_standard_session_new(TEST_SESSION_ID);
        for _ in 0..if complete { events - 2 } else { events - 1 } {
            s.send_update(
                TEST_SESSION_ID,
                json!({"sessionUpdate":"agent_message_chunk","content":{"type":"text","text":"a"}}),
                None,
            );
        }
        s.send_update(
            TEST_SESSION_ID,
            json!({"sessionUpdate":"tool_call","toolCallId":"T","status":"in_progress","title":"active"}),
            None,
        );
        if complete {
            s.send_update(
                TEST_SESSION_ID,
                json!({"sessionUpdate":"tool_call_update","toolCallId":"T","status":"completed"}),
                None,
            );
        }
        while s.read_frame().is_some() {}
    });
    transport.writer = Box::new(FlushPauseOnMatchWriter {
        inner: transport.writer,
        needle: "\"session/new\"",
        matched: false,
        paused_tx: Some(paused_tx),
        release_rx: Some(release_rx),
    });
    transport.notify_after_handled_frames(events + 2, processed_tx);
    let mut cfg = launch_cfg();
    cfg.posture = crate::AcpLaunchPosture::Bypass;
    let opened = thread::scope(|scope| {
        let h = scope.spawn(|| {
            AcpSession::launch_with_transport(cfg, binding_seed(), transport, None, TIMEOUT)
        });
        paused_rx.recv_timeout(TIMEOUT).unwrap();
        processed_rx.recv_timeout(TIMEOUT).unwrap();
        release_tx.send(()).unwrap();
        h.join().unwrap()
    });
    let state = opened
        .as_ref()
        .ok()
        .map(|session| session.observe(session.binding(), TIMEOUT));
    drop(opened);
    server.join();
    assert!(
        match state {
            None | Some(Ok(AdapterReadiness::Unknown)) => true,
            Some(Ok(AdapterReadiness::ReadyIdle)) => complete,
            Some(Ok(AdapterReadiness::Busy)) => !complete,
            _ => false,
        },
        "completed={complete}, readiness={state:?}"
    );
}
#[test]
fn r3_772_prebind_lost_start() {
    r3_overflow(false, 1025);
}
#[test]
fn r3_772_prebind_lost_completion() {
    r3_overflow(true, 1025);
}
#[test]
fn r3_772_control_at_capacity() {
    r3_overflow(false, 1024);
    r3_overflow(true, 1024);
}

fn r4_boundary(complete: bool, events: usize) {
    let (paused_tx, paused_rx) = std::sync::mpsc::channel();
    let (release_tx, release_rx) = std::sync::mpsc::channel();
    let (processed_tx, processed_rx) = std::sync::mpsc::channel();
    let (mut transport, server) = spawn_fake_server(move |s| {
        s.handle_standard_initialize();
        s.handle_standard_session_new(TEST_SESSION_ID);
        for _ in 0..if complete { events - 2 } else { events - 1 } {
            s.send_update(
                TEST_SESSION_ID,
                json!({"sessionUpdate":"agent_message_chunk","content":{"type":"text","text":"a"}}),
                None,
            );
        }
        s.send_update(
            TEST_SESSION_ID,
            json!({"sessionUpdate":"tool_call","toolCallId":"T","status":"in_progress","title":"active"}),
            None,
        );
        if complete {
            s.send_update(
                TEST_SESSION_ID,
                json!({"sessionUpdate":"tool_call_update","toolCallId":"T","status":"completed"}),
                None,
            );
        }
        while s.read_frame().is_some() {}
    });
    transport.writer = Box::new(FlushPauseOnMatchWriter {
        inner: transport.writer,
        needle: "\"session/new\"",
        matched: false,
        paused_tx: Some(paused_tx),
        release_rx: Some(release_rx),
    });
    transport.notify_after_handled_frames(events + 2, processed_tx);
    let mut cfg = launch_cfg();
    cfg.posture = crate::AcpLaunchPosture::Bypass;
    let opened = thread::scope(|scope| {
        let h = scope.spawn(|| {
            AcpSession::launch_with_transport(cfg, binding_seed(), transport, None, TIMEOUT)
        });
        paused_rx.recv_timeout(TIMEOUT).unwrap();
        processed_rx.recv_timeout(TIMEOUT).unwrap();
        release_tx.send(()).unwrap();
        h.join().unwrap()
    });
    let shutdown_at_return = server.control.was_shutdown();
    let state = opened
        .as_ref()
        .ok()
        .map(|session| session.observe(session.binding(), TIMEOUT));
    let protocol_refusal = matches!(&opened, Err(AcpClientError::Protocol(_)));
    drop(opened);
    server.join();
    if events == 1024 {
        let expected = if complete {
            AdapterReadiness::ReadyIdle
        } else {
            AdapterReadiness::Busy
        };
        assert!(
            !shutdown_at_return && state == Some(Ok(expected)),
            "must open at capacity, completed={complete}, state={state:?}, shutdown={shutdown_at_return}"
        );
    } else {
        assert!(
            protocol_refusal && shutdown_at_return,
            "overflow must refuse and tear down before return, completed={complete}, state={state:?}, protocol={protocol_refusal}, shutdown={shutdown_at_return}"
        );
    }
}
#[test]
fn r4_772_exact_capacity_active() {
    r4_boundary(false, 1024);
}
#[test]
fn r4_772_exact_capacity_completed() {
    r4_boundary(true, 1024);
}
#[test]
fn r4_772_overflow_active() {
    r4_boundary(false, 1025);
}
#[test]
fn r4_772_overflow_completed() {
    r4_boundary(true, 1025);
}
#[test]
fn r4_772_progress_then_late_prompt_error() {
    let (go, paused) = std::sync::mpsc::channel();
    let (transport, server, gate) = spawn_fake_server_with_flush_gate(move |s| {
        s.handle_standard_initialize();
        s.handle_standard_session_new(TEST_SESSION_ID);
        let p = s.expect_method("session/prompt");
        s.send_permission_request(
            json!("P"),
            TEST_SESSION_ID,
            "T",
            standard_permission_options(),
        );
        paused.recv_timeout(TIMEOUT).unwrap();
        let answer = s.read_frame().unwrap();
        assert_eq!(answer["id"], json!("P"));
        s.send_update(
            TEST_SESSION_ID,
            json!({"sessionUpdate":"tool_call_update","toolCallId":"T","status":"completed"}),
            None,
        );
        s.send_error(&p["id"], -32603, "later prompt failure");
        while s.read_frame().is_some() {}
    });
    let (processed_tx, processed_rx) = std::sync::mpsc::channel();
    let mut transport = transport;
    transport.notify_after_handled_frames(5, processed_tx);
    let session =
        AcpSession::launch_with_transport(launch_cfg(), binding_seed(), transport, None, TIMEOUT)
            .unwrap()
            .with_reconcile_loader(StaticReplayLoader::ok(vec![user_chunk_update(
                TEST_SESSION_ID,
                "x",
                Some("M"),
                Some("R"),
            )]));
    let request = TurnRequest::new(session.binding(), "R").unwrap();
    let h = session.start_turn(request, "x").unwrap();
    let req = session.wait_for_pending_permission(TIMEOUT).unwrap();
    let response = PendingPermission::new(req.clone())
        .unwrap()
        .decide(&req, PermissionDecision::AllowOnce)
        .unwrap();
    assert!(
        session
            .wait_for_turn(&h, Duration::from_millis(5))
            .is_outcome_unknown()
    );
    gate.arm_next_flush();
    let result = thread::scope(|scope| {
        let _g = gate.release_on_drop();
        let r = scope.spawn(|| session.respond(response, TIMEOUT));
        gate.wait_until_paused();
        go.send(()).unwrap();
        processed_rx.recv_timeout(TIMEOUT).unwrap();
        gate.release();
        r.join().unwrap()
    });
    let reconciled = session.reconcile(request, TIMEOUT);
    let state = session.observe(session.binding(), TIMEOUT);
    let visible = session.pending_permissions().len();
    drop(session);
    server.join();
    assert!(
        result.is_accepted()
            && reconciled.is_accepted()
            && state == Ok(AdapterReadiness::ReadyIdle),
        "decision={result:?}, reconciled={reconciled:?}, state={state:?}, visible={visible}"
    );
}

#[test]
fn set_mode_recovers_from_mode_uncertain_with_matching_async_notification_and_fails_closed_on_mismatch()
 {
    // Recovery subcases: after `mode_uncertain` is latched (with `pending_config_rpcs` empty via
    // an earlier malformed `set_mode` reply), calling `set_mode("plan", true, TIMEOUT)` against a
    // server that emits a matching `current_mode_update("plan")` or `config_option_update(plan)`
    // immediately before `{}` OR `configOptions(mode="plan")` MUST succeed cleanly, clear
    // `mode_uncertain`, and allow subsequent normal mode operations.
    for (use_config_option_update, reply_with_config_options) in
        [(false, false), (false, true), (true, false), (true, true)]
    {
        let (transport, server) = spawn_fake_server(move |s| {
            s.handle_standard_initialize();
            s.handle_standard_session_new(TEST_SESSION_ID);

            // 1. Malformed `session/set_mode` reply latches `mode_uncertain` while removing the
            //    pending RPC so `pending_config_rpcs` is empty.
            let bad = s.expect_method("session/set_mode");
            assert_eq!(bad["params"]["modeId"], "plan");
            s.send_result(&bad["id"], json!("malformed-non-object"));

            // 2. Recovery `session/set_mode("plan")`: server emits matching async notification
            //    immediately before replying `{}` or `configOptions(mode="plan")`.
            let recover = s.expect_method("session/set_mode");
            assert_eq!(recover["params"]["modeId"], "plan");
            let mut plan_opts = carbon_config_options();
            plan_opts[2]["currentValue"] = json!("plan");
            let notif_update = if use_config_option_update {
                json!({
                    "sessionUpdate": "config_option_update",
                    "configOptions": plan_opts.clone()
                })
            } else {
                json!({
                    "sessionUpdate": "current_mode_update",
                    "currentModeId": "plan"
                })
            };
            let reply_result = if reply_with_config_options {
                json!({ "configOptions": plan_opts })
            } else {
                json!({})
            };
            s.send_burst(&[
                json!({
                    "jsonrpc": "2.0",
                    "method": "session/update",
                    "params": {
                        "sessionId": TEST_SESSION_ID,
                        "update": notif_update
                    }
                }),
                json!({
                    "jsonrpc": "2.0",
                    "id": recover["id"],
                    "result": reply_result
                }),
            ]);

            // 3. Subsequent normal mode operations prove `mode_uncertain` was cleared.
            let stay_plan = s.expect_method("session/set_mode");
            assert_eq!(stay_plan["params"]["modeId"], "plan");
            s.send_result(&stay_plan["id"], json!({}));

            let escalate = s.expect_method("session/set_mode");
            assert_eq!(escalate["params"]["modeId"], "accept-edits");
            s.send_result(&escalate["id"], json!({}));

            let downgrade = s.expect_method("session/set_mode");
            assert_eq!(downgrade["params"]["modeId"], "default");
            s.send_result(&downgrade["id"], json!({}));

            while s.read_frame().is_some() {}
        });

        let session = AcpSession::launch_with_transport(
            launch_cfg(),
            binding_seed(),
            transport,
            None,
            TIMEOUT,
        )
        .unwrap();

        let bad_err = session.set_mode("plan", false, TIMEOUT).unwrap_err();
        assert!(
            matches!(bad_err, AcpClientError::Protocol(_)),
            "malformed set_mode reply must fail with Protocol error, got {bad_err:?}"
        );

        let latched_err = session.set_mode("plan", false, TIMEOUT).unwrap_err();
        assert!(
            matches!(
                latched_err,
                AcpClientError::PrivilegeEscalationRefused { ref from, ref to }
                    if from == "unknown" && to == "plan"
            ),
            "mode_uncertain must be latched after malformed reply, got {latched_err:?}"
        );

        let recovered = session
            .set_mode("plan", true, TIMEOUT)
            .unwrap_or_else(|err| {
                panic!(
                    "expected recovery from mode_uncertain (config_option_update={use_config_option_update}, reply_config_options={reply_with_config_options}), got {err:?}"
                )
            });
        assert_eq!(
            recovered.mode.as_ref().map(|m| m.current_value.as_str()),
            Some("plan")
        );
        assert_eq!(
            session
                .config()
                .mode
                .as_ref()
                .map(|m| m.current_value.as_str()),
            Some("plan")
        );

        // Non-escalating `set_mode` would fail with `PrivilegeEscalationRefused { from: "unknown" }`
        // if `mode_uncertain` had stayed latched.
        let still_plan = session.set_mode("plan", false, TIMEOUT).unwrap();
        assert_eq!(
            still_plan.mode.as_ref().map(|m| m.current_value.as_str()),
            Some("plan")
        );

        let escalated = session.set_mode("accept-edits", true, TIMEOUT).unwrap();
        assert_eq!(
            escalated.mode.as_ref().map(|m| m.current_value.as_str()),
            Some("accept-edits")
        );

        let downgraded = session.set_mode("default", false, TIMEOUT).unwrap();
        assert_eq!(
            downgraded.mode.as_ref().map(|m| m.current_value.as_str()),
            Some("default")
        );

        drop(session);
        server.join();
    }

    // Fail-closed subcases: mismatching `current_mode_update("default")` before `{}` or
    // `configOptions(mode="plan")` for `set_mode("plan", true)` while `mode_uncertain == true`
    // MUST fail closed with `AcpClientError::Protocol` and keep `mode_uncertain` latched.
    for reply_with_config_options in [false, true] {
        let (transport, server) = spawn_fake_server(move |s| {
            s.handle_standard_initialize();
            s.handle_standard_session_new(TEST_SESSION_ID);

            let bad = s.expect_method("session/set_mode");
            assert_eq!(bad["params"]["modeId"], "plan");
            s.send_result(&bad["id"], json!("malformed-non-object"));

            let attempt = s.expect_method("session/set_mode");
            assert_eq!(attempt["params"]["modeId"], "plan");
            let reply_result = if reply_with_config_options {
                let mut plan_opts = carbon_config_options();
                plan_opts[2]["currentValue"] = json!("plan");
                json!({ "configOptions": plan_opts })
            } else {
                json!({})
            };
            s.send_burst(&[
                json!({
                    "jsonrpc": "2.0",
                    "method": "session/update",
                    "params": {
                        "sessionId": TEST_SESSION_ID,
                        "update": {
                            "sessionUpdate": "current_mode_update",
                            "currentModeId": "default"
                        }
                    }
                }),
                json!({
                    "jsonrpc": "2.0",
                    "id": attempt["id"],
                    "result": reply_result
                }),
            ]);

            while s.read_frame().is_some() {}
        });

        let session = AcpSession::launch_with_transport(
            launch_cfg(),
            binding_seed(),
            transport,
            None,
            TIMEOUT,
        )
        .unwrap();

        assert!(matches!(
            session.set_mode("plan", false, TIMEOUT),
            Err(AcpClientError::Protocol(_))
        ));

        let mismatch_err = session.set_mode("plan", true, TIMEOUT).unwrap_err();
        assert!(
            matches!(mismatch_err, AcpClientError::Protocol(_)),
            "mismatching current_mode_update(\"default\") before reply (configOptions={reply_with_config_options}) must fail closed, got {mismatch_err:?}"
        );

        let follow_up_err = session.set_mode("default", false, TIMEOUT).unwrap_err();
        assert!(
            matches!(
                follow_up_err,
                AcpClientError::PrivilegeEscalationRefused { ref from, ref to }
                    if from == "unknown" && to == "default"
            ),
            "mode_uncertain must remain latched after mismatching notification (configOptions={reply_with_config_options}), got {follow_up_err:?}"
        );

        drop(session);
        let rec = server.recorder.clone();
        server.join();
        let sent_modes: Vec<_> = rec
            .snapshot()
            .frames
            .iter()
            .filter_map(|f| f["params"]["modeId"].as_str().map(str::to_owned))
            .collect();
        assert_eq!(sent_modes, vec!["plan", "plan"]);
    }
}

mod newline {
    use super::*;

    struct R4DelayTerminator {
        inner: Box<dyn std::io::Write + Send>,
        waiting_for_lf: bool,
        after: bool,
        entered: std::sync::mpsc::Sender<()>,
        release: std::sync::mpsc::Receiver<()>,
    }
    impl std::io::Write for R4DelayTerminator {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            let text = String::from_utf8_lossy(buf);
            if text.contains("optionId") {
                self.waiting_for_lf = true;
                if buf.ends_with(b"\n") {
                    return self.inner.write(&buf[..buf.len() - 1]);
                }
            }
            if !self.after && self.waiting_for_lf && buf == b"\n" {
                self.waiting_for_lf = false;
                self.entered.send(()).unwrap();
                self.release.recv_timeout(TIMEOUT).unwrap();
            }
            self.inner.write(buf)
        }
        fn flush(&mut self) -> std::io::Result<()> {
            self.inner.flush()?;
            if self.after && self.waiting_for_lf {
                self.waiting_for_lf = false;
                self.entered.send(()).unwrap();
                self.release.recv_timeout(TIMEOUT).unwrap();
            }
            Ok(())
        }
    }
    #[test]
    fn jarvis_already_seen_frame_temporarily_hidden_must_not_confirm() {
        struct Visible {
            inner: Box<dyn std::io::BufRead + Send>,
            lines: usize,
            release_writer: std::sync::mpsc::Sender<()>,
            written: std::sync::mpsc::Receiver<()>,
            checked: bool,
        }
        impl std::io::Read for Visible {
            fn read(&mut self, b: &mut [u8]) -> std::io::Result<usize> {
                let mut src = std::io::BufRead::fill_buf(self)?;
                let n = std::io::Read::read(&mut src, b)?;
                std::io::BufRead::consume(self, n);
                Ok(n)
            }
        }
        impl std::io::BufRead for Visible {
            fn fill_buf(&mut self) -> std::io::Result<&[u8]> {
                if self.lines == 5 && !self.checked {
                    self.checked = true;
                    self.release_writer.send(()).unwrap();
                    self.written.recv_timeout(TIMEOUT).unwrap();
                }
                let b = self.inner.fill_buf()?;
                if self.lines == 3 {
                    assert_eq!(b.iter().filter(|x| **x == b'\n').count(), 4);
                    assert!(
                        b.windows(b"tool_call_update".len())
                            .any(|w| w == b"tool_call_update")
                    );
                }
                if self.lines == 4 {
                    return Ok(&b[..=b.iter().position(|c| *c == b'\n').unwrap()]);
                }
                Ok(b)
            }
            fn consume(&mut self, n: usize) {
                self.lines += self.inner.fill_buf().unwrap()[..n]
                    .iter()
                    .filter(|x| **x == b'\n')
                    .count();
                self.inner.consume(n);
            }
        }

        let (entered, stalled) = std::sync::mpsc::channel();
        let (release_writer, release) = std::sync::mpsc::channel();
        let (published, written) = std::sync::mpsc::channel();
        let (mut transport, server) = spawn_fake_server_blocking(move |s| {
            s.handle_standard_initialize();
            s.handle_standard_session_new(TEST_SESSION_ID);
            s.expect_method("session/prompt");
            s.send_permission_request(
                json!("P"),
                TEST_SESSION_ID,
                "T",
                standard_permission_options(),
            );
            stalled.recv_timeout(TIMEOUT).unwrap();
            let wrap = |v: serde_json::Value| {
                json!({
                    "jsonrpc": "2.0",
                    "method": "session/update",
                    "params": {"sessionId": TEST_SESSION_ID, "update": v}
                })
            };
            let info = wrap(json!({"sessionUpdate": "usage_update", "used": 101, "size": 1000}));
            let event = wrap(
                json!({"sessionUpdate": "tool_call_update", "toolCallId": "T", "status": "in_progress"}),
            );
            s.send_burst(&[info.clone(), info.clone(), event, info]);
            assert_eq!(s.read_frame().unwrap()["id"], "P");
            published.send(()).unwrap();
            while s.read_frame().is_some() {}
        });
        assert!(!transport.is_nonblocking());
        transport.map_blocking_reader(|inner| {
            Box::new(Visible {
                inner,
                lines: 0,
                checked: false,
                release_writer,
                written,
            })
        });
        transport.writer = Box::new(R4DelayTerminator {
            inner: transport.writer,
            waiting_for_lf: false,
            after: false,
            entered,
            release,
        });
        let session = AcpSession::launch_with_transport(
            launch_cfg(),
            binding_seed(),
            transport,
            None,
            TIMEOUT,
        )
        .unwrap();
        let _h = session
            .start_turn(TurnRequest::new(session.binding(), "R").unwrap(), "x")
            .unwrap();
        let req = session.wait_for_pending_permission(TIMEOUT).unwrap();
        let response = PendingPermission::new(req.clone())
            .unwrap()
            .decide(&req, PermissionDecision::AllowOnce)
            .unwrap();
        let result = session.respond(response, Duration::from_millis(450));
        let rec = server.recorder.clone();
        drop(session);
        server.join();
        assert_eq!(rec.permission_responses().len(), 1);
        assert!(
            result.is_outcome_unknown(),
            "pre-LF event, no later evidence, got {result:?}"
        );
    }
    fn r4_terminator(deny: bool, end: bool, after: bool) {
        let (entered, rx) = std::sync::mpsc::channel();
        let (tx, release) = std::sync::mpsc::channel();
        let (observed_tx, observed_rx) = std::sync::mpsc::channel();
        let (mut transport, server) = spawn_fake_server(move |s| {
            s.handle_standard_initialize();
            s.handle_standard_session_new(TEST_SESSION_ID);
            let p = s.expect_method("session/prompt");
            s.send_permission_request(
                json!("P"),
                TEST_SESSION_ID,
                "T",
                standard_permission_options(),
            );
            rx.recv_timeout(TIMEOUT).unwrap();
            if after {
                assert_eq!(s.read_frame().unwrap()["id"], json!("P"));
            }
            let update = if deny {
                json!({"sessionUpdate":"agent_message_chunk","content":{"type":"text","text":"a"}})
            } else {
                json!({"sessionUpdate":"tool_call_update","toolCallId":"T","status":"in_progress"})
            };
            if end {
                s.send_result(&p["id"], json!({"stopReason":"end_turn"}));
            } else {
                s.send_update(TEST_SESSION_ID, update, None);
            }
            while s.read_frame().is_some() {}
        });
        transport.notify_after_handled_frames(4, observed_tx);
        transport.writer = Box::new(R4DelayTerminator {
            inner: transport.writer,
            waiting_for_lf: false,
            after,
            entered,
            release,
        });
        let session = AcpSession::launch_with_transport(
            launch_cfg(),
            binding_seed(),
            transport,
            None,
            TIMEOUT,
        )
        .unwrap();
        let _h = session
            .start_turn(TurnRequest::new(session.binding(), "R").unwrap(), "x")
            .unwrap();
        let req = session.wait_for_pending_permission(TIMEOUT).unwrap();
        let response = PendingPermission::new(req.clone())
            .unwrap()
            .decide(
                &req,
                if deny {
                    PermissionDecision::Deny
                } else {
                    PermissionDecision::AllowOnce
                },
            )
            .unwrap();
        let result = thread::scope(|scope| {
            let replied = scope.spawn(|| session.respond(response, Duration::from_millis(350)));
            observed_rx.recv_timeout(TIMEOUT).unwrap();
            assert_eq!(
                server.recorder.permission_responses().len(),
                usize::from(after)
            );
            tx.send(()).unwrap();
            replied.join().unwrap()
        });
        drop(session);
        server.join();
        assert_eq!(
            result.is_accepted(),
            after,
            "progress after complete line={after}, got {result:?}"
        );
    }
    #[test]
    fn r4_772_before_newline_tool() {
        r4_terminator(false, false, false);
    }
    #[test]
    fn r4_772_before_newline_chunk() {
        r4_terminator(true, false, false);
    }
    #[test]
    fn r4_772_before_newline_end_turn() {
        r4_terminator(false, true, false);
    }
    #[test]
    fn r4_772_after_newline_tool() {
        r4_terminator(false, false, true);
    }
    #[test]
    fn r4_772_after_newline_chunk() {
        r4_terminator(true, false, true);
    }
    #[test]
    fn r4_772_after_newline_end_turn() {
        r4_terminator(false, true, true);
    }

    fn jarvis778_lock_order_case(deny: bool, end: bool, after: bool, reader_wins_lock: bool) {
        use std::time::Instant;

        use ferrohost_antigravity_acp_protocol::RpcId;

        use crate::session::test_hooks::{
            arm_after_full_line_before_arm_gate, arm_reader_before_state_lock_gate,
        };

        let (entered, rx) = std::sync::mpsc::channel();
        let (tx, release) = std::sync::mpsc::channel();
        let (observed_tx, observed_rx) = std::sync::mpsc::channel();
        let (mut transport, server) = spawn_fake_server(move |s| {
            s.handle_standard_initialize();
            s.handle_standard_session_new(TEST_SESSION_ID);
            let p = s.expect_method("session/prompt");
            s.send_permission_request(
                json!("P"),
                TEST_SESSION_ID,
                "T",
                standard_permission_options(),
            );
            if after {
                assert_eq!(s.read_frame().unwrap()["id"], json!("P"));
            } else {
                rx.recv_timeout(TIMEOUT).unwrap();
            }
            let update = if deny {
                json!({"sessionUpdate":"agent_message_chunk","content":{"type":"text","text":"a"}})
            } else {
                json!({"sessionUpdate":"tool_call_update","toolCallId":"T","status":"in_progress"})
            };
            if end {
                s.send_result(&p["id"], json!({"stopReason":"end_turn"}));
            } else {
                s.send_update(TEST_SESSION_ID, update, None);
            }
            while s.read_frame().is_some() {}
        });
        transport.notify_after_handled_frames(4, observed_tx);
        if !after {
            transport.writer = Box::new(R4DelayTerminator {
                inner: transport.writer,
                waiting_for_lf: false,
                after: false,
                entered,
                release,
            });
        }
        let session = AcpSession::launch_with_transport(
            launch_cfg(),
            binding_seed(),
            transport,
            None,
            TIMEOUT,
        )
        .unwrap();
        let _h = session
            .start_turn(TurnRequest::new(session.binding(), "R").unwrap(), "x")
            .unwrap();
        let req = session.wait_for_pending_permission(TIMEOUT).unwrap();
        let response = PendingPermission::new(req.clone())
            .unwrap()
            .decide(
                &req,
                if deny {
                    PermissionDecision::Deny
                } else {
                    PermissionDecision::AllowOnce
                },
            )
            .unwrap();
        let rpc_id = RpcId::String("P".to_owned());
        let reader_gate = arm_reader_before_state_lock_gate(session.conn.conn_id);
        let writer_gate = arm_after_full_line_before_arm_gate(session.conn.conn_id, rpc_id.clone());
        let respond_timeout = if after || end {
            TIMEOUT
        } else {
            Duration::from_millis(200)
        };
        let (result, settle_elapsed) = thread::scope(|scope| {
            let replied = scope.spawn(|| session.respond(response, respond_timeout));
            if !after {
                // Frame is read and decoded BEFORE the writer writes `\n`.
                assert!(reader_gate.wait_until_paused(TIMEOUT));
                assert!(server.recorder.permission_responses().is_empty());
                tx.send(()).unwrap();
                assert!(writer_gate.wait_until_paused(TIMEOUT));
            } else {
                // Genuine post-publication: writer publishes full line, server replies, reader
                // reads and decodes at `received_at_publish_seq >= published_seq`.
                assert!(writer_gate.wait_until_paused(TIMEOUT));
                assert!(reader_gate.wait_until_paused(TIMEOUT));
            }
            let started = if reader_wins_lock {
                reader_gate.release();
                observed_rx.recv_timeout(TIMEOUT).unwrap();
                let t0 = Instant::now();
                writer_gate.release();
                t0
            } else {
                writer_gate.release();
                {
                    let (lock, cvar) = &*session.conn.state;
                    let guard = lock.lock().unwrap();
                    let (guard, _) = cvar
                        .wait_timeout_while(guard, TIMEOUT, |st| {
                            st.transmitting_permission.is_some()
                        })
                        .unwrap();
                    assert!(guard.transmitting_permission.is_none());
                    assert!(guard.in_flight_permissions.contains_key(&rpc_id));
                }
                let t0 = Instant::now();
                reader_gate.release();
                observed_rx.recv_timeout(TIMEOUT).unwrap();
                t0
            };
            let result = replied.join().unwrap();
            (result, started.elapsed())
        });
        if !after && end {
            {
                let guard = session.conn.state.0.lock().unwrap();
                assert!(
                    guard.tracked_permissions.is_empty(),
                    "pre-LF end_turn must still retire tracked_permissions (reader_wins_lock={reader_wins_lock})"
                );
                assert!(
                    guard
                        .tracker
                        .as_ref()
                        .unwrap()
                        .pending_permissions()
                        .contains_key(&rpc_id),
                    "pre-LF end_turn OutcomeUnknown must retain permission fence in tracker.pending_permissions() (reader_wins_lock={reader_wins_lock})"
                );
            }
            let readiness = session.observe(session.binding(), TIMEOUT);
            assert_eq!(
                readiness,
                Ok(AdapterReadiness::Busy),
                "pre-LF end_turn OutcomeUnknown must NOT falsely report ReadyIdle (reader_wins_lock={reader_wins_lock})"
            );
        }
        drop(session);
        let rec = server.recorder.clone();
        server.join();
        assert_eq!(rec.permission_responses().len(), 1);
        assert_eq!(
            result.is_accepted(),
            after,
            "after={after}, reader_wins_lock={reader_wins_lock}, deny={deny}, end={end}, got {result:?}"
        );
        if !after {
            assert!(
                result.is_outcome_unknown(),
                "pre-LF event must return OutcomeUnknown, got {result:?}"
            );
            if end {
                assert!(
                    settle_elapsed < Duration::from_millis(500),
                    "pre-LF end_turn must exit promptly without stalling for timeout (elapsed={settle_elapsed:?}, reader_wins_lock={reader_wins_lock})"
                );
            }
        }
    }

    #[test]
    fn jarvis778_pre_lf_reader_wins_tool() {
        jarvis778_lock_order_case(false, false, false, true);
    }

    #[test]
    fn jarvis778_pre_lf_reader_wins_chunk() {
        jarvis778_lock_order_case(true, false, false, true);
    }

    #[test]
    fn jarvis778_pre_lf_reader_wins_end_turn() {
        jarvis778_lock_order_case(false, true, false, true);
    }

    #[test]
    fn jarvis778_pre_lf_writer_wins_tool() {
        jarvis778_lock_order_case(false, false, false, false);
    }

    #[test]
    fn jarvis778_pre_lf_writer_wins_chunk() {
        jarvis778_lock_order_case(true, false, false, false);
    }

    #[test]
    fn jarvis778_pre_lf_writer_wins_end_turn() {
        jarvis778_lock_order_case(false, true, false, false);
    }

    #[test]
    fn jarvis778_post_lf_reader_wins_tool() {
        jarvis778_lock_order_case(false, false, true, true);
    }

    #[test]
    fn jarvis778_post_lf_reader_wins_chunk() {
        jarvis778_lock_order_case(true, false, true, true);
    }

    #[test]
    fn jarvis778_post_lf_reader_wins_end_turn() {
        jarvis778_lock_order_case(false, true, true, true);
    }

    #[test]
    fn jarvis778_post_lf_writer_wins_tool() {
        jarvis778_lock_order_case(false, false, true, false);
    }

    #[test]
    fn jarvis778_post_lf_writer_wins_chunk() {
        jarvis778_lock_order_case(true, false, true, false);
    }

    #[test]
    fn jarvis778_post_lf_writer_wins_end_turn() {
        jarvis778_lock_order_case(false, true, true, false);
    }

    struct ChunkedTargetLineBufRead {
        inner: Box<dyn std::io::BufRead + Send>,
        target_line: usize,
        seen_newlines: usize,
        chunk_active: Vec<u8>,
        chunk_pos: usize,
        deferred_tail: Option<Vec<u8>>,
        first_chunk_consumed_tx: Option<std::sync::mpsc::Sender<()>>,
        allow_second_chunk_rx: Option<std::sync::mpsc::Receiver<()>>,
        after_target_processed_tx: Option<std::sync::mpsc::Sender<()>>,
    }

    impl std::io::Read for ChunkedTargetLineBufRead {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            self.inner.read(buf)
        }
    }

    impl std::io::BufRead for ChunkedTargetLineBufRead {
        fn fill_buf(&mut self) -> std::io::Result<&[u8]> {
            if self.chunk_pos < self.chunk_active.len() {
                return Ok(&self.chunk_active[self.chunk_pos..]);
            }
            if let Some(tail) = self.deferred_tail.take() {
                if let Some(rx) = self.allow_second_chunk_rx.take() {
                    let _ = rx.recv_timeout(TIMEOUT);
                }
                self.chunk_active = tail;
                self.chunk_pos = 0;
                return Ok(&self.chunk_active[..]);
            }
            if self.seen_newlines == self.target_line - 1 && self.first_chunk_consumed_tx.is_some()
            {
                let mut full_line = Vec::new();
                let n = self.inner.read_until(b'\n', &mut full_line)?;
                if n == 0 {
                    return Ok(&[]);
                }
                assert!(
                    full_line.len() >= 2 && full_line.ends_with(b"\n"),
                    "expected non-empty newline-terminated target line"
                );
                let split = full_line.len() / 2;
                let tail = full_line.split_off(split);
                self.chunk_active = full_line;
                self.chunk_pos = 0;
                self.deferred_tail = Some(tail);
                return Ok(&self.chunk_active[..]);
            }
            if self.seen_newlines >= self.target_line
                && let Some(tx) = self.after_target_processed_tx.take()
            {
                let _ = tx.send(());
            }
            self.inner.fill_buf()
        }

        fn consume(&mut self, amt: usize) {
            if self.chunk_pos < self.chunk_active.len() {
                let end = (self.chunk_pos + amt).min(self.chunk_active.len());
                self.seen_newlines += self.chunk_active[self.chunk_pos..end]
                    .iter()
                    .filter(|&&b| b == b'\n')
                    .count();
                self.chunk_pos = end;
                if self.chunk_pos == self.chunk_active.len() {
                    self.chunk_active.clear();
                    self.chunk_pos = 0;
                    if self.deferred_tail.is_some()
                        && let Some(tx) = self.first_chunk_consumed_tx.take()
                    {
                        let _ = tx.send(());
                    }
                }
                return;
            }
            if let Ok(buf) = self.inner.fill_buf() {
                let slice = &buf[..amt.min(buf.len())];
                self.seen_newlines += slice.iter().filter(|&&b| b == b'\n').count();
            }
            self.inner.consume(amt);
        }
    }

    #[test]
    fn chunked_multi_fill_pre_lf_tool_call_update_fails_closed() {
        use std::sync::atomic::Ordering;

        use ferrohost_antigravity_acp_protocol::RpcId;

        use crate::session::test_hooks::arm_after_full_line_before_arm_gate;

        for reader_wins_lock in [true, false] {
            let (entered, rx) = std::sync::mpsc::channel();
            let (tx, release) = std::sync::mpsc::channel();
            let (first_chunk_tx, first_chunk_rx) = std::sync::mpsc::channel();
            let (allow_second_chunk_tx, allow_second_chunk_rx) = std::sync::mpsc::channel();
            let (processed_tx, processed_rx) = std::sync::mpsc::channel();

            let (mut transport, server) = spawn_fake_server_blocking(move |s| {
                s.handle_standard_initialize();
                s.handle_standard_session_new(TEST_SESSION_ID);
                let _p = s.expect_method("session/prompt");
                s.send_permission_request(
                    json!("P"),
                    TEST_SESSION_ID,
                    "T",
                    standard_permission_options(),
                );
                // Wait until writer stalls right before emitting `\n` for `"P"`.
                rx.recv_timeout(TIMEOUT).unwrap();
                // Emit pre-LF `tool_call_update(completed)` whose delivery is split across two
                // `PublishSeqReader::fill_buf()` calls straddling `permission_publish_seq` 0 -> 1.
                s.send_update(
                    TEST_SESSION_ID,
                    json!({
                        "sessionUpdate": "tool_call_update",
                        "toolCallId": "T",
                        "status": "completed"
                    }),
                    None,
                );
                while s.read_frame().is_some() {}
            });
            assert!(!transport.is_nonblocking());
            transport.map_blocking_reader(|inner| {
                Box::new(ChunkedTargetLineBufRead {
                    inner,
                    target_line: 4,
                    seen_newlines: 0,
                    chunk_active: Vec::new(),
                    chunk_pos: 0,
                    deferred_tail: None,
                    first_chunk_consumed_tx: Some(first_chunk_tx),
                    allow_second_chunk_rx: Some(allow_second_chunk_rx),
                    after_target_processed_tx: Some(processed_tx),
                })
            });
            transport.writer = Box::new(R4DelayTerminator {
                inner: transport.writer,
                waiting_for_lf: false,
                after: false,
                entered,
                release,
            });

            let session = AcpSession::launch_with_transport(
                launch_cfg(),
                binding_seed(),
                transport,
                None,
                TIMEOUT,
            )
            .unwrap();
            let _h = session
                .start_turn(TurnRequest::new(session.binding(), "R").unwrap(), "x")
                .unwrap();
            let req = session.wait_for_pending_permission(TIMEOUT).unwrap();
            let response = PendingPermission::new(req.clone())
                .unwrap()
                .decide(&req, PermissionDecision::AllowOnce)
                .unwrap();

            let rpc_id = RpcId::String("P".to_owned());
            let writer_gate =
                arm_after_full_line_before_arm_gate(session.conn.conn_id, rpc_id.clone());
            let outcome = thread::scope(|scope| {
                let replied = scope.spawn(|| session.respond(response, Duration::from_millis(200)));
                // Fill 1 of line 4 is read and consumed BEFORE `\n` is written (`publish_seq == 0`).
                first_chunk_rx.recv_timeout(TIMEOUT).unwrap();
                assert_eq!(
                    session.conn.permission_publish_seq.load(Ordering::Acquire),
                    0
                );
                assert!(server.recorder.permission_responses().is_empty());

                // Release `\n` so `permission_publish_seq` advances to 1 BEFORE fill 2 returns.
                tx.send(()).unwrap();
                assert!(writer_gate.wait_until_paused(TIMEOUT));
                assert_eq!(
                    session.conn.permission_publish_seq.load(Ordering::Acquire),
                    1
                );

                if !reader_wins_lock {
                    writer_gate.release();
                    let (lock, cvar) = &*session.conn.state;
                    let guard = lock.lock().unwrap();
                    let (guard, _) = cvar
                        .wait_timeout_while(guard, TIMEOUT, |st| {
                            st.transmitting_permission.is_some()
                        })
                        .unwrap();
                    assert!(guard.in_flight_permissions.contains_key(&rpc_id));
                }

                // Now deliver fill 2 of line 4 while `permission_publish_seq == 1`.
                allow_second_chunk_tx.send(()).unwrap();
                processed_rx.recv_timeout(TIMEOUT).unwrap();

                if reader_wins_lock {
                    {
                        let guard = session.conn.state.0.lock().unwrap();
                        assert!(
                            guard.transmitting_permission.is_some(),
                            "pre-LF multi-fill tool_call_update must keep first-fill seq 0 and not promote transmitting_permission"
                        );
                        assert!(guard.in_flight_permissions.is_empty());
                    }
                    writer_gate.release();
                }

                replied.join().unwrap()
            });

            assert!(
                matches!(
                    outcome,
                    TurnDeliveryOutcome::OutcomeUnknown {
                        ref stage,
                        ref message,
                    } if stage == "session/request_permission"
                        && message.contains("awaiting permission progress confirmation")
                ),
                "chunked multi-fill pre-LF tool_call_update (reader_wins_lock={reader_wins_lock}) must fail closed with OutcomeUnknown, got {outcome:?}"
            );
            {
                let guard = session.conn.state.0.lock().unwrap();
                assert!(
                    guard
                        .tracker
                        .as_ref()
                        .unwrap()
                        .pending_permissions()
                        .contains_key(&rpc_id),
                    "unconfirmed permission fence must remain in tracker.pending_permissions()"
                );
            }
            drop(session);
            let rec = server.recorder.clone();
            server.join();
            assert_eq!(rec.permission_responses().len(), 1);
        }
    }
}

mod mode_control {
    use super::*;

    #[test]
    fn r4_772_same_plan_retry_after_timeout() {
        let (transport, server) = spawn_fake_server(|s| {
            s.handle_standard_initialize();
            s.handle_standard_session_new(TEST_SESSION_ID);
            let first = s.expect_method("session/set_mode");
            let retry = s.expect_method("session/set_mode");
            assert_eq!(first["params"]["modeId"], "plan");
            assert_eq!(retry["params"]["modeId"], "plan");
            let mut plan = carbon_config_options();
            plan[2]["currentValue"] = json!("plan");
            s.send_result(&first["id"], json!({"configOptions": plan}));
            s.send_update(
                TEST_SESSION_ID,
                json!({"sessionUpdate":"current_mode_update","currentModeId":"plan"}),
                None,
            );
            s.send_result(&retry["id"], json!({}));
            while let Some(frame) = s.read_frame() {
                s.send_result(&frame["id"], json!({}));
            }
        });
        let session = AcpSession::launch_with_transport(
            launch_cfg(),
            binding_seed(),
            transport,
            None,
            TIMEOUT,
        )
        .unwrap();
        assert!(matches!(
            session.set_mode("plan", false, Duration::from_millis(50)),
            Err(AcpClientError::Timeout { .. })
        ));
        let retry = session
            .set_mode("plan", true, TIMEOUT)
            .map(|cfg| cfg.mode.unwrap().current_value);
        let cache = session.config().mode.unwrap().current_value;
        let ordinary = session
            .set_mode("plan", false, TIMEOUT)
            .map(|cfg| cfg.mode.unwrap().current_value);
        let explicit = session
            .set_mode("plan", true, TIMEOUT)
            .map(|cfg| cfg.mode.unwrap().current_value);
        drop(session);
        server.join();
        assert!(
            matches!(&retry, Ok(v) if v == "plan") && ordinary.is_ok(),
            "retry={retry:?}, cache={cache}, subsequent={ordinary:?}, explicit={explicit:?}"
        );
    }

    #[test]
    fn post_notification_snapshot_or_contradictory_update_before_retry_still_fails_closed() {
        // Subcase A: A `SetConfigOption` snapshot carrying `mode = "default"` arrives *after*
        // the matching `current_mode_update("plan")` before `retry`'s `{}`. Must fail closed and
        // keep `mode_uncertain` latched.
        {
            let (transport, server) = spawn_fake_server(|s| {
                s.handle_standard_initialize();
                s.handle_standard_session_new(TEST_SESSION_ID);
                let first = s.expect_method("session/set_mode");
                let effort = s.expect_method("session/set_config_option");
                let retry = s.expect_method("session/set_mode");
                assert_eq!(first["params"]["modeId"], "plan");
                assert_eq!(retry["params"]["modeId"], "plan");
                let mut plan = carbon_config_options();
                plan[2]["currentValue"] = json!("plan");
                let mut default_high = carbon_config_options();
                default_high[1]["currentValue"] = json!("high");
                s.send_result(&first["id"], json!({"configOptions": plan}));
                s.send_update(
                    TEST_SESSION_ID,
                    json!({"sessionUpdate":"current_mode_update","currentModeId":"plan"}),
                    None,
                );
                s.send_result(&effort["id"], json!({"configOptions": default_high}));
                s.send_result(&retry["id"], json!({}));
                while let Some(frame) = s.read_frame() {
                    s.send_result(&frame["id"], json!({}));
                }
            });
            let session = AcpSession::launch_with_transport(
                launch_cfg(),
                binding_seed(),
                transport,
                None,
                TIMEOUT,
            )
            .unwrap();
            assert!(matches!(
                session.set_mode("plan", false, Duration::from_millis(50)),
                Err(AcpClientError::Timeout { .. })
            ));
            assert!(matches!(
                session.set_thought_level("high", Duration::from_millis(50)),
                Err(AcpClientError::Timeout { .. })
            ));
            let retry_err = session.set_mode("plan", true, TIMEOUT).unwrap_err();
            assert!(
                matches!(retry_err, AcpClientError::Protocol(_)),
                "expected Protocol error when SetConfigOption snapshot intervenes after current_mode_update, got {retry_err:?}"
            );
            let follow_up_err = session.set_mode("plan", false, TIMEOUT).unwrap_err();
            assert!(
                matches!(
                    follow_up_err,
                    AcpClientError::PrivilegeEscalationRefused { ref from, ref to }
                        if from == "unknown" && to == "plan"
                ),
                "mode_uncertain must remain latched after SetConfigOption snapshot, got {follow_up_err:?}"
            );
            drop(session);
            let rec = server.recorder.clone();
            server.join();
            let sent_modes: Vec<_> = rec
                .snapshot()
                .frames
                .iter()
                .filter_map(|f| f["params"]["modeId"].as_str().map(str::to_owned))
                .collect();
            assert_eq!(sent_modes, vec!["plan", "plan"]);
        }

        // Subcase B: A contradictory `current_mode_update("default")` arrives *after* the matching
        // `current_mode_update("plan")` before `retry`'s `{}`. Must fail closed and keep
        // `mode_uncertain` latched.
        {
            let (transport, server) = spawn_fake_server(|s| {
                s.handle_standard_initialize();
                s.handle_standard_session_new(TEST_SESSION_ID);
                let first = s.expect_method("session/set_mode");
                let retry = s.expect_method("session/set_mode");
                assert_eq!(first["params"]["modeId"], "plan");
                assert_eq!(retry["params"]["modeId"], "plan");
                let mut plan = carbon_config_options();
                plan[2]["currentValue"] = json!("plan");
                s.send_result(&first["id"], json!({"configOptions": plan}));
                s.send_update(
                    TEST_SESSION_ID,
                    json!({"sessionUpdate":"current_mode_update","currentModeId":"plan"}),
                    None,
                );
                s.send_update(
                    TEST_SESSION_ID,
                    json!({"sessionUpdate":"current_mode_update","currentModeId":"default"}),
                    None,
                );
                s.send_result(&retry["id"], json!({}));
                while let Some(frame) = s.read_frame() {
                    s.send_result(&frame["id"], json!({}));
                }
            });
            let session = AcpSession::launch_with_transport(
                launch_cfg(),
                binding_seed(),
                transport,
                None,
                TIMEOUT,
            )
            .unwrap();
            assert!(matches!(
                session.set_mode("plan", false, Duration::from_millis(50)),
                Err(AcpClientError::Timeout { .. })
            ));
            let retry_err = session.set_mode("plan", true, TIMEOUT).unwrap_err();
            assert!(
                matches!(retry_err, AcpClientError::Protocol(_)),
                "expected Protocol error when contradictory current_mode_update arrives before retry {{}}, got {retry_err:?}"
            );
            let follow_up_err = session.set_mode("plan", false, TIMEOUT).unwrap_err();
            assert!(
                matches!(
                    follow_up_err,
                    AcpClientError::PrivilegeEscalationRefused { ref from, ref to }
                        if from == "unknown" && to == "plan"
                ),
                "mode_uncertain must remain latched after contradictory mode update, got {follow_up_err:?}"
            );
            drop(session);
            let rec = server.recorder.clone();
            server.join();
            let sent_modes: Vec<_> = rec
                .snapshot()
                .frames
                .iter()
                .filter_map(|f| f["params"]["modeId"].as_str().map(str::to_owned))
                .collect();
            assert_eq!(sent_modes, vec!["plan", "plan"]);
        }

        // Subcase C: `first`'s `configOptions(mode = "plan")` snapshot arrives *after* the
        // matching `current_mode_update("plan")` before `retry`'s `{}`. Because `retry` is still
        // pending when `first` arrives, `first` latches `mode_uncertain` (clearing
        // `last_valid_async_mode_notification_version`), so `retry`'s `{}` MUST still fail closed.
        {
            let (transport, server) = spawn_fake_server(|s| {
                s.handle_standard_initialize();
                s.handle_standard_session_new(TEST_SESSION_ID);
                let first = s.expect_method("session/set_mode");
                let retry = s.expect_method("session/set_mode");
                assert_eq!(first["params"]["modeId"], "plan");
                assert_eq!(retry["params"]["modeId"], "plan");
                let mut plan = carbon_config_options();
                plan[2]["currentValue"] = json!("plan");
                s.send_update(
                    TEST_SESSION_ID,
                    json!({"sessionUpdate":"current_mode_update","currentModeId":"plan"}),
                    None,
                );
                s.send_result(&first["id"], json!({"configOptions": plan}));
                s.send_result(&retry["id"], json!({}));
                while let Some(frame) = s.read_frame() {
                    s.send_result(&frame["id"], json!({}));
                }
            });
            let session = AcpSession::launch_with_transport(
                launch_cfg(),
                binding_seed(),
                transport,
                None,
                TIMEOUT,
            )
            .unwrap();
            assert!(matches!(
                session.set_mode("plan", false, Duration::from_millis(50)),
                Err(AcpClientError::Timeout { .. })
            ));
            let retry_err = session.set_mode("plan", true, TIMEOUT).unwrap_err();
            assert!(
                matches!(retry_err, AcpClientError::Protocol(_)),
                "expected Protocol error when older SetMode snapshot arrives after current_mode_update before retry {{}}, got {retry_err:?}"
            );
            let follow_up_err = session.set_mode("plan", false, TIMEOUT).unwrap_err();
            assert!(
                matches!(
                    follow_up_err,
                    AcpClientError::PrivilegeEscalationRefused { ref from, ref to }
                        if from == "unknown" && to == "plan"
                ),
                "mode_uncertain must remain latched when older SetMode snapshot arrives after current_mode_update, got {follow_up_err:?}"
            );
            drop(session);
            let rec = server.recorder.clone();
            server.join();
            let sent_modes: Vec<_> = rec
                .snapshot()
                .frames
                .iter()
                .filter_map(|f| f["params"]["modeId"].as_str().map(str::to_owned))
                .collect();
            assert_eq!(sent_modes, vec!["plan", "plan"]);
        }
    }
}

#[test]
fn resume_load_seeds_usage_snapshot_from_matching_session_replayed_updates() {
    use ferrohost_contracts::interactive::InteractiveUsageSnapshot;

    let (transport, server) = spawn_fake_server(|s| {
        s.handle_standard_initialize();
        let load = s.expect_method("session/load");
        assert_eq!(load["params"]["sessionId"], TEST_SESSION_ID);

        // Matching-session usage_update with full context window and turn token breakdown.
        s.send_update(
            TEST_SESSION_ID,
            json!({
                "sessionUpdate": "usage_update",
                "used": 1200,
                "size": 200000,
                "usage": {
                    "inputTokens": 800,
                    "outputTokens": 400,
                    "cachedReadTokens": 100,
                    "thoughtTokens": 50,
                    "totalTokens": 1200
                }
            }),
            None,
        );
        // Foreign-session usage_update MUST be ignored during bind_session replay seeding.
        s.send_update(
            OTHER_SESSION_ID,
            json!({
                "sessionUpdate": "usage_update",
                "used": 999999,
                "size": 999999,
                "usage": {
                    "inputTokens": 999999,
                    "outputTokens": 999999,
                    "totalTokens": 999999
                }
            }),
            None,
        );
        // Later matching-session partial usage_update updates `used` while preserving `size`
        // and prior turn usage breakdown.
        s.send_update(
            TEST_SESSION_ID,
            json!({
                "sessionUpdate": "usage_update",
                "used": 1500
            }),
            None,
        );
        s.send_result(
            &load["id"],
            json!({
                "sessionId": TEST_SESSION_ID,
                "configOptions": carbon_config_options()
            }),
        );
        assert!(s.read_frame().is_none());
    });

    let resume_req = AttachOrResumeRequest::new(bound_binding(TEST_SESSION_ID), TEST_SESSION_ID);
    let session = AcpSession::resume_with_transport(
        launch_cfg(),
        &resume_req,
        AcpResumeMode::Load,
        transport,
        None,
        TIMEOUT,
    )
    .unwrap();

    assert_eq!(
        session.usage_snapshot(),
        Some(InteractiveUsageSnapshot {
            used_tokens: Some(1500),
            context_window_tokens: Some(200_000),
            input_tokens: Some(800),
            output_tokens: Some(400),
            cached_read_tokens: Some(100),
            cached_write_tokens: None,
            thought_tokens: Some(50),
            total_tokens: Some(1200),
        })
    );
    let last_update = session
        .last_usage_update()
        .expect("replayed usage_update should be recorded");
    assert_eq!(last_update.used, Some(1500));
    assert_eq!(last_update.size, Some(200_000));

    drop(session);
    server.join();
}

// ===========================================================================
// 15. Jarvis PR #773 review regressions (review 6570640077)
// ===========================================================================

#[test]
fn review773_usage_is_scoped_to_turn() {
    let (transport, server) = spawn_fake_server(|s| {
        s.handle_standard_initialize();
        s.handle_standard_session_new(TEST_SESSION_ID);
        let first = s.expect_method("session/prompt");
        s.send_result(
            &first["id"],
            json!({"stopReason":"end_turn","usage":{"inputTokens":12,"outputTokens":8,"totalTokens":20}}),
        );
        let second = s.expect_method("session/prompt");
        s.send_update(
            TEST_SESSION_ID,
            json!({"sessionUpdate":"usage_update","used":811,"size":1000}),
            None,
        );
        s.send_result(&second["id"], json!({"stopReason":"end_turn"}));
        while s.read_frame().is_some() {}
    });
    let session =
        AcpSession::launch_with_transport(launch_cfg(), binding_seed(), transport, None, TIMEOUT)
            .unwrap();
    assert!(
        session
            .deliver(
                TurnRequest::new(session.binding(), "r1").unwrap(),
                "first",
                TIMEOUT
            )
            .is_accepted()
    );
    assert_eq!(session.usage_snapshot().unwrap().total_tokens, Some(20));
    assert!(
        session
            .deliver(
                TurnRequest::new(session.binding(), "r2").unwrap(),
                "second",
                TIMEOUT
            )
            .is_accepted()
    );
    let after = session.usage_snapshot().unwrap();
    let tracker = session.last_usage();
    drop(session);
    server.join();
    assert!(tracker.is_none());
    assert_eq!(after.used_tokens, Some(811));
    assert_eq!(after.context_window_tokens, Some(1000));
    assert_eq!(after.input_tokens, None);
    assert_eq!(after.output_tokens, None);
    assert_eq!(
        after.total_tokens, None,
        "second snapshot includes first turn: {after:?}"
    );
}

#[test]
fn review773_no_context_from_turn_usage() {
    let (transport, server) = spawn_fake_server(|s| {
        s.handle_standard_initialize();
        s.handle_standard_session_new(TEST_SESSION_ID);
        let p = s.expect_method("session/prompt");
        s.send_result(
            &p["id"],
            json!({"stopReason":"end_turn","usage":{"totalTokens":44,"cachedWriteTokens":12}}),
        );
        while s.read_frame().is_some() {}
    });
    let session =
        AcpSession::launch_with_transport(launch_cfg(), binding_seed(), transport, None, TIMEOUT)
            .unwrap();
    assert!(
        session
            .deliver(
                TurnRequest::new(session.binding(), "r1").unwrap(),
                "first",
                TIMEOUT
            )
            .is_accepted()
    );
    let snap = session.usage_snapshot().unwrap();
    assert_eq!(session.last_usage().unwrap().cached_write_tokens, Some(12));
    drop(session);
    server.join();
    assert_eq!(
        snap.used_tokens, None,
        "only turn totals reported, no context occupancy: {snap:?}"
    );
    assert_eq!(
        snap.context_window_tokens, None,
        "only turn totals reported, no context window: {snap:?}"
    );
    assert_eq!(snap.total_tokens, Some(44));
    assert_eq!(snap.cached_write_tokens, Some(12));
}

#[test]
fn review773_permission_snapshot_after_turn_end() {
    let (transport, server) = spawn_fake_server(|s| {
        s.handle_standard_initialize();
        s.handle_standard_session_new(TEST_SESSION_ID);
        let p = s.expect_method("session/prompt");
        s.send_permission_request(
            json!("P"),
            TEST_SESSION_ID,
            "T",
            standard_permission_options(),
        );
        s.send_result(&p["id"], json!({"stopReason":"end_turn"}));
        while s.read_frame().is_some() {}
    });
    let session =
        AcpSession::launch_with_transport(launch_cfg(), binding_seed(), transport, None, TIMEOUT)
            .unwrap();
    assert!(
        session
            .deliver(
                TurnRequest::new(session.binding(), "r1").unwrap(),
                "first",
                TIMEOUT
            )
            .is_accepted()
    );
    let pending = session.pending_interactive_permissions();
    drop(session);
    server.join();
    assert!(
        !pending
            .iter()
            .any(|p| p.allow_once_available || p.deny_available),
        "finished turn still advertises {} action(s)",
        pending.len()
    );
    assert!(pending.is_empty());
}

#[test]
fn cancelled_turn_without_usage_clears_prior_turn_totals_and_preserves_context() {
    use ferrohost_contracts::interactive::InteractiveUsageSnapshot;

    let (transport, server) = spawn_fake_server(|s| {
        s.handle_standard_initialize();
        s.handle_standard_session_new(TEST_SESSION_ID);

        let first = s.expect_method("session/prompt");
        s.send_update(
            TEST_SESSION_ID,
            json!({
                "sessionUpdate": "usage_update",
                "used": 640,
                "size": 2000,
                "usage": {
                    "inputTokens": 30,
                    "outputTokens": 10,
                    "cachedWriteTokens": 4,
                    "totalTokens": 40
                }
            }),
            None,
        );
        s.send_result(
            &first["id"],
            json!({
                "stopReason": "end_turn",
                "usage": {
                    "inputTokens": 30,
                    "outputTokens": 10,
                    "cachedWriteTokens": 4,
                    "totalTokens": 40
                }
            }),
        );

        let second = s.expect_method("session/prompt");
        s.send_update(
            TEST_SESSION_ID,
            json!({
                "sessionUpdate": "agent_message_chunk",
                "messageId": "msg-cancel-2",
                "content": { "type": "text", "text": "working" }
            }),
            None,
        );
        let cancel = s.expect_method("session/cancel");
        assert_eq!(cancel["params"]["sessionId"], TEST_SESSION_ID);
        s.send_result(&second["id"], json!({ "stopReason": "cancelled" }));
        while s.read_frame().is_some() {}
    });

    let session =
        AcpSession::launch_with_transport(launch_cfg(), binding_seed(), transport, None, TIMEOUT)
            .unwrap();
    assert!(
        session
            .deliver(
                TurnRequest::new(session.binding(), "r1").unwrap(),
                "first",
                TIMEOUT,
            )
            .is_accepted()
    );
    assert_eq!(
        session.usage_snapshot(),
        Some(InteractiveUsageSnapshot {
            used_tokens: Some(640),
            context_window_tokens: Some(2000),
            input_tokens: Some(30),
            output_tokens: Some(10),
            cached_read_tokens: None,
            cached_write_tokens: Some(4),
            thought_tokens: None,
            total_tokens: Some(40),
        })
    );

    let handle = session
        .start_turn(TurnRequest::new(session.binding(), "r2").unwrap(), "second")
        .unwrap();
    let turn_id = session
        .wait_for_active_turn_id(TIMEOUT)
        .expect("active turn id");
    assert_eq!(turn_id, "msg-cancel-2");
    assert!(
        session
            .interrupt(session.binding(), &turn_id, TIMEOUT)
            .is_accepted()
    );
    assert!(session.wait_for_turn(&handle, TIMEOUT).is_accepted());

    // Prior turn token counters MUST be cleared while latest observed context occupancy persists.
    assert_eq!(
        session.usage_snapshot(),
        Some(InteractiveUsageSnapshot {
            used_tokens: Some(640),
            context_window_tokens: Some(2000),
            input_tokens: None,
            output_tokens: None,
            cached_read_tokens: None,
            cached_write_tokens: None,
            thought_tokens: None,
            total_tokens: None,
        })
    );
    let last_update = session
        .last_usage_update()
        .expect("session context occupancy should persist in last_usage_update");
    assert_eq!(last_update.used, Some(640));
    assert_eq!(last_update.size, Some(2000));
    assert_eq!(last_update.turn_usage, None);

    drop(session);
    server.join();
}

#[test]
fn same_turn_streaming_usage_and_measured_zero_context_preserved_when_prompt_result_omits_usage() {
    use ferrohost_contracts::interactive::InteractiveUsageSnapshot;

    let (transport, server) = spawn_fake_server(|s| {
        s.handle_standard_initialize();
        s.handle_standard_session_new(TEST_SESSION_ID);

        let first = s.expect_method("session/prompt");
        s.send_update(
            TEST_SESSION_ID,
            json!({
                "sessionUpdate": "usage_update",
                "used": 0,
                "size": 1000,
                "usage": {
                    "inputTokens": 15,
                    "cachedWriteTokens": 7
                }
            }),
            None,
        );
        s.send_update(
            TEST_SESSION_ID,
            json!({
                "sessionUpdate": "usage_update",
                "usage": {
                    "outputTokens": 9,
                    "totalTokens": 24
                }
            }),
            None,
        );
        // PromptResult omits `usage`; same-turn partial streaming counters MUST survive.
        s.send_result(&first["id"], json!({ "stopReason": "end_turn" }));
        while s.read_frame().is_some() {}
    });

    let session =
        AcpSession::launch_with_transport(launch_cfg(), binding_seed(), transport, None, TIMEOUT)
            .unwrap();
    assert!(
        session
            .deliver(
                TurnRequest::new(session.binding(), "r1").unwrap(),
                "first",
                TIMEOUT,
            )
            .is_accepted()
    );

    // Measured `used: 0, size: 1000` reports `Some(0)` / `Some(1000)` (distinct from `None`),
    // and merged same-turn streaming counters survive when PromptResult omits `usage`.
    assert_eq!(
        session.usage_snapshot(),
        Some(InteractiveUsageSnapshot {
            used_tokens: Some(0),
            context_window_tokens: Some(1000),
            input_tokens: Some(15),
            output_tokens: Some(9),
            cached_read_tokens: None,
            cached_write_tokens: Some(7),
            thought_tokens: None,
            total_tokens: Some(24),
        })
    );

    drop(session);
    server.join();
}

#[test]
fn zero_byte_prompt_failure_unwind_restores_prior_turn_usage() {
    let (transport, server) = spawn_fake_server(|s| {
        s.handle_standard_initialize();
        s.handle_standard_session_new(TEST_SESSION_ID);
        let first = s.expect_method("session/prompt");
        s.send_result(
            &first["id"],
            json!({
                "stopReason": "end_turn",
                "usage": {
                    "inputTokens": 12,
                    "outputTokens": 8,
                    "cachedWriteTokens": 3,
                    "totalTokens": 20
                }
            }),
        );
        while s.read_frame().is_some() {}
    });

    let session =
        AcpSession::launch_with_transport(launch_cfg(), binding_seed(), transport, None, TIMEOUT)
            .unwrap();
    assert!(
        session
            .deliver(
                TurnRequest::new(session.binding(), "r1").unwrap(),
                "first",
                TIMEOUT,
            )
            .is_accepted()
    );
    let before = session.usage_snapshot().unwrap();
    assert_eq!(before.total_tokens, Some(20));
    assert_eq!(before.cached_write_tokens, Some(3));

    // Zero-byte deadline expiration before writing any bytes unwinds without clobbering Turn 1.
    let rejected = session.deliver(
        TurnRequest::new(session.binding(), "r2").unwrap(),
        &"x".repeat(1024 * 1024),
        Duration::from_nanos(1),
    );
    assert!(
        rejected.is_rejected(),
        "expected zero-byte pre-write rejection, got {rejected:?}"
    );
    assert_eq!(session.usage_snapshot(), Some(before));

    drop(session);
    server.join();
}

#[test]
fn resume_load_resets_per_turn_usage_across_replayed_user_turn_boundary() {
    use ferrohost_contracts::interactive::InteractiveUsageSnapshot;

    let (transport, server) = spawn_fake_server(|s| {
        s.handle_standard_initialize();
        let load = s.expect_method("session/load");
        assert_eq!(load["params"]["sessionId"], TEST_SESSION_ID);

        // Replayed Turn 1: reports context occupancy + turn tokens.
        s.send_update(
            TEST_SESSION_ID,
            json!({
                "sessionUpdate": "user_message_chunk",
                "content": { "type": "text", "text": "turn 1" }
            }),
            None,
        );
        s.send_update(
            TEST_SESSION_ID,
            json!({
                "sessionUpdate": "usage_update",
                "used": 500,
                "size": 1000,
                "usage": {
                    "inputTokens": 12,
                    "outputTokens": 8,
                    "totalTokens": 20
                }
            }),
            None,
        );
        // Replayed Turn 2: new user turn boundary, updates context occupancy only (no turn tokens).
        s.send_update(
            TEST_SESSION_ID,
            json!({
                "sessionUpdate": "user_message_chunk",
                "content": { "type": "text", "text": "turn 2" }
            }),
            None,
        );
        s.send_update(
            TEST_SESSION_ID,
            json!({
                "sessionUpdate": "usage_update",
                "used": 811,
                "size": 1000
            }),
            None,
        );
        s.send_result(
            &load["id"],
            json!({
                "sessionId": TEST_SESSION_ID,
                "configOptions": carbon_config_options()
            }),
        );
        assert!(s.read_frame().is_none());
    });

    let resume_req = AttachOrResumeRequest::new(bound_binding(TEST_SESSION_ID), TEST_SESSION_ID);
    let session = AcpSession::resume_with_transport(
        launch_cfg(),
        &resume_req,
        AcpResumeMode::Load,
        transport,
        None,
        TIMEOUT,
    )
    .unwrap();

    assert_eq!(
        session.usage_snapshot(),
        Some(InteractiveUsageSnapshot {
            used_tokens: Some(811),
            context_window_tokens: Some(1000),
            input_tokens: None,
            output_tokens: None,
            cached_read_tokens: None,
            cached_write_tokens: None,
            thought_tokens: None,
            total_tokens: None,
        })
    );

    drop(session);
    server.join();
}

// ===========================================================================
// 16. Post-full-line permission handoff & ungated transport controls
// ===========================================================================

mod post_full_line_handoff {
    use ferrohost_antigravity_acp_protocol::RpcId;

    use super::*;
    use crate::session::test_hooks::arm_after_full_line_before_arm_gate;

    struct AfterInnerWriteHoldReturnWriter {
        inner: Box<dyn std::io::Write + Send>,
        needle: &'static str,
        entered_tx: Option<std::sync::mpsc::Sender<()>>,
        release_rx: Option<std::sync::mpsc::Receiver<()>>,
    }

    impl std::io::Write for AfterInnerWriteHoldReturnWriter {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            let matched =
                self.entered_tx.is_some() && String::from_utf8_lossy(buf).contains(self.needle);
            let n = self.inner.write(buf)?;
            if matched {
                if let Some(tx) = self.entered_tx.take() {
                    let _ = tx.send(());
                }
                if let Some(rx) = self.release_rx.take() {
                    let _ = rx.recv_timeout(TIMEOUT);
                }
            }
            Ok(n)
        }

        fn flush(&mut self) -> std::io::Result<()> {
            self.inner.flush()
        }
    }

    struct FailFlushOnMatchWriter {
        inner: Box<dyn std::io::Write + Send>,
        needle: &'static str,
        fail_next_flush: bool,
    }

    impl std::io::Write for FailFlushOnMatchWriter {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            if String::from_utf8_lossy(buf).contains(self.needle) {
                self.fail_next_flush = true;
            }
            self.inner.write(buf)
        }

        fn flush(&mut self) -> std::io::Result<()> {
            if self.fail_next_flush {
                self.fail_next_flush = false;
                return Err(std::io::Error::new(
                    std::io::ErrorKind::BrokenPipe,
                    "injected post-write flush failure",
                ));
            }
            self.inner.flush()
        }
    }

    #[test]
    fn timed_out_prompt_immediate_settlement_before_after_write_accepts() {
        let (processed_tx, processed_rx) = std::sync::mpsc::channel();
        let (mut transport, server) = spawn_fake_server(|s| {
            s.handle_standard_initialize();
            s.handle_standard_session_new(TEST_SESSION_ID);
            let p = s.expect_method("session/prompt");
            s.send_permission_request(
                json!("P"),
                TEST_SESSION_ID,
                "T",
                standard_permission_options(),
            );
            let answer = s.read_frame().expect("permission reply");
            assert_eq!(answer["id"], json!("P"));
            s.send_update(
                TEST_SESSION_ID,
                json!({
                    "sessionUpdate": "tool_call_update",
                    "toolCallId": "T",
                    "status": "failed"
                }),
                None,
            );
            s.send_result(&p["id"], json!({ "stopReason": "end_turn" }));
            while s.read_frame().is_some() {}
        });
        // 5 lines: initialize (1), session/new (2), request_permission (3),
        // tool_call_update(failed) (4), PromptResult(end_turn) (5).
        transport.notify_after_handled_frames(5, processed_tx);

        let session = AcpSession::launch_with_transport(
            launch_cfg(),
            binding_seed(),
            transport,
            None,
            TIMEOUT,
        )
        .unwrap();
        let h = session
            .start_turn(TurnRequest::new(session.binding(), "R").unwrap(), "x")
            .unwrap();
        let req = session.wait_for_pending_permission(TIMEOUT).unwrap();
        assert!(
            session
                .wait_for_turn(&h, Duration::from_nanos(1))
                .is_outcome_unknown()
        );
        let response = PendingPermission::new(req.clone())
            .unwrap()
            .decide(&req, PermissionDecision::Deny)
            .unwrap();

        let rpc_id = RpcId::String("P".to_owned());
        let gate = arm_after_full_line_before_arm_gate(session.conn.conn_id, rpc_id.clone());
        let answer = thread::scope(|scope| {
            let replied = scope.spawn(|| session.respond(response, TIMEOUT));
            assert!(
                gate.wait_until_paused(TIMEOUT),
                "after_write gate must pause after full-line publication"
            );
            processed_rx
                .recv_timeout(TIMEOUT)
                .expect("reader_loop must process tool_call_update + PromptResult while after_write is paused");
            {
                let guard = session.conn.state.0.lock().unwrap();
                assert!(guard.transmitting_permission.is_none());
                assert!(
                    guard
                        .in_flight_permissions
                        .get(&rpc_id)
                        .is_some_and(|inf| inf.confirmed && !inf.settled_before_write)
                );
            }
            gate.release();
            replied.join().unwrap()
        });

        let visible = session.pending_permissions().len();
        let after = session.observe(session.binding(), TIMEOUT);
        drop(session);
        let rec = server.recorder.clone();
        server.join();

        assert!(
            answer.is_accepted(),
            "post-full-line reader-first timed-out settlement must accept, got {answer:?}"
        );
        assert_eq!(rec.permission_responses().len(), 1);
        assert_eq!(visible, 0);
        assert_eq!(after, Ok(AdapterReadiness::Busy));
    }

    #[test]
    fn active_and_timed_out_prompt_immediate_end_turn_only_before_after_write_accepts() {
        for timed_out in [false, true] {
            let (processed_tx, processed_rx) = std::sync::mpsc::channel();
            let (mut transport, server) = spawn_fake_server(|s| {
                s.handle_standard_initialize();
                s.handle_standard_session_new(TEST_SESSION_ID);
                let p = s.expect_method("session/prompt");
                s.send_permission_request(
                    json!("P"),
                    TEST_SESSION_ID,
                    "T",
                    standard_permission_options(),
                );
                let answer = s.read_frame().expect("permission reply");
                assert_eq!(answer["id"], json!("P"));
                // Immediate PromptResult(end_turn) ONLY — no tool_call_update.
                s.send_result(&p["id"], json!({ "stopReason": "end_turn" }));
                while s.read_frame().is_some() {}
            });
            // 4 lines: initialize (1), session/new (2), request_permission (3), PromptResult (4).
            transport.notify_after_handled_frames(4, processed_tx);

            let session = AcpSession::launch_with_transport(
                launch_cfg(),
                binding_seed(),
                transport,
                None,
                TIMEOUT,
            )
            .unwrap();
            let h = session
                .start_turn(TurnRequest::new(session.binding(), "R").unwrap(), "x")
                .unwrap();
            let req = session.wait_for_pending_permission(TIMEOUT).unwrap();
            if timed_out {
                assert!(
                    session
                        .wait_for_turn(&h, Duration::from_nanos(1))
                        .is_outcome_unknown()
                );
            }
            let response = PendingPermission::new(req.clone())
                .unwrap()
                .decide(&req, PermissionDecision::AllowOnce)
                .unwrap();

            let rpc_id = RpcId::String("P".to_owned());
            let gate = arm_after_full_line_before_arm_gate(session.conn.conn_id, rpc_id.clone());
            let answer = thread::scope(|scope| {
                let replied = scope.spawn(|| session.respond(response, TIMEOUT));
                assert!(gate.wait_until_paused(TIMEOUT));
                processed_rx.recv_timeout(TIMEOUT).unwrap();
                {
                    let guard = session.conn.state.0.lock().unwrap();
                    assert!(guard.transmitting_permission.is_none());
                    assert!(
                        guard
                            .in_flight_permissions
                            .get(&rpc_id)
                            .is_some_and(|inf| inf.confirmed && !inf.settled_before_write)
                    );
                }
                gate.release();
                replied.join().unwrap()
            });

            assert!(
                answer.is_accepted(),
                "immediate PromptResult(end_turn) only (timed_out={timed_out}) must accept, got {answer:?}"
            );
            assert!(session.pending_permissions().is_empty());
            if timed_out {
                assert_eq!(
                    session.observe(session.binding(), TIMEOUT),
                    Ok(AdapterReadiness::Busy)
                );
            } else {
                assert!(session.wait_for_turn(&h, TIMEOUT).is_accepted());
                assert_eq!(
                    session.observe(session.binding(), TIMEOUT),
                    Ok(AdapterReadiness::ReadyIdle)
                );
            }
            drop(session);
            let rec = server.recorder.clone();
            server.join();
            assert_eq!(rec.permission_responses().len(), 1);
        }
    }

    #[test]
    fn tool_call_fallback_permission_fast_completed_before_after_write_accepts() {
        let (session_ready_tx, session_ready_rx) = std::sync::mpsc::channel();
        let (processed_tx, processed_rx) = std::sync::mpsc::channel();
        let (mut transport, server) = spawn_fake_server(move |s| {
            s.handle_standard_initialize();
            s.handle_standard_session_new(TEST_SESSION_ID);
            // Synchronize AFTER `launch_with_transport` binds the session so `state.binding` is
            // present and `prompt_rpc_id == None` (ToolCall-fallback permission).
            session_ready_rx.recv_timeout(TIMEOUT).unwrap();
            s.send_permission_request(
                json!("perm-live"),
                TEST_SESSION_ID,
                "tc-fallback",
                standard_permission_options(),
            );
            let answer = s.read_frame().expect("permission reply");
            assert_eq!(answer["id"], json!("perm-live"));
            s.send_update(
                TEST_SESSION_ID,
                json!({
                    "sessionUpdate": "tool_call_update",
                    "toolCallId": "tc-fallback",
                    "status": "completed"
                }),
                None,
            );
            while s.read_frame().is_some() {}
        });
        // 4 lines: initialize (1), session/new (2), perm-live (3), tool_call_update(completed) (4).
        transport.notify_after_handled_frames(4, processed_tx);

        let session = AcpSession::launch_with_transport(
            launch_cfg(),
            binding_seed(),
            transport,
            None,
            TIMEOUT,
        )
        .unwrap();
        session_ready_tx.send(()).unwrap();

        let req = session.wait_for_pending_permission(TIMEOUT).unwrap();
        assert_eq!(req.turn_id, "tc-fallback");
        {
            let guard = session.conn.state.0.lock().unwrap();
            assert_eq!(guard.tracked_permissions.len(), 1);
            assert!(
                guard.tracked_permissions[0].prompt_rpc_id.is_none(),
                "expected ToolCall-fallback permission with prompt_rpc_id == None"
            );
        }

        let response = PendingPermission::new(req.clone())
            .unwrap()
            .decide(&req, PermissionDecision::AllowOnce)
            .unwrap();
        let rpc_id = RpcId::String("perm-live".to_owned());
        let gate = arm_after_full_line_before_arm_gate(session.conn.conn_id, rpc_id.clone());
        let outcome = thread::scope(|scope| {
            let replied = scope.spawn(|| session.respond(response, TIMEOUT));
            assert!(gate.wait_until_paused(TIMEOUT));
            processed_rx.recv_timeout(TIMEOUT).unwrap();
            {
                let guard = session.conn.state.0.lock().unwrap();
                assert!(guard.transmitting_permission.is_none());
                assert!(
                    guard
                        .in_flight_permissions
                        .get(&rpc_id)
                        .is_some_and(|inf| inf.confirmed && !inf.settled_before_write)
                );
            }
            gate.release();
            replied.join().unwrap()
        });

        assert_eq!(
            outcome,
            TurnDeliveryOutcome::Accepted {
                turn_id: Some("tc-fallback".to_owned()),
            }
        );
        assert!(session.pending_permissions().is_empty());
        drop(session);
        let rec = server.recorder.clone();
        server.join();
        assert_eq!(rec.permission_responses().len(), 1);
    }

    #[test]
    fn post_deny_agent_message_chunk_before_after_write_accepts_before_prompt_result() {
        let (allow_end_turn_tx, allow_end_turn_rx) = std::sync::mpsc::channel();
        let (processed_tx, processed_rx) = std::sync::mpsc::channel();
        let (mut transport, server) = spawn_fake_server(move |s| {
            s.handle_standard_initialize();
            s.handle_standard_session_new(TEST_SESSION_ID);
            let p = s.expect_method("session/prompt");
            s.send_permission_request(
                json!("P"),
                TEST_SESSION_ID,
                "T",
                standard_permission_options(),
            );
            let answer = s.read_frame().expect("permission reply");
            assert_eq!(answer["id"], json!("P"));
            assert_eq!(answer["result"]["outcome"]["optionId"], "opt-deny-once");
            s.send_update(
                TEST_SESSION_ID,
                json!({
                    "sessionUpdate": "agent_message_chunk",
                    "content": { "type": "text", "text": "Understood, skipping that tool." }
                }),
                None,
            );
            // Gate PromptResult(end_turn) until test asserts confirmation + acceptance first.
            let _ = allow_end_turn_rx.recv_timeout(TIMEOUT);
            s.send_result(&p["id"], json!({ "stopReason": "end_turn" }));
            while s.read_frame().is_some() {}
        });
        // 4 lines: initialize (1), session/new (2), request_permission (3), agent_message_chunk (4).
        transport.notify_after_handled_frames(4, processed_tx);

        let session = AcpSession::launch_with_transport(
            launch_cfg(),
            binding_seed(),
            transport,
            None,
            TIMEOUT,
        )
        .unwrap();
        let h = session
            .start_turn(TurnRequest::new(session.binding(), "R").unwrap(), "x")
            .unwrap();
        let req = session.wait_for_pending_permission(TIMEOUT).unwrap();
        let response = PendingPermission::new(req.clone())
            .unwrap()
            .decide(&req, PermissionDecision::Deny)
            .unwrap();

        let rpc_id = RpcId::String("P".to_owned());
        let gate = arm_after_full_line_before_arm_gate(session.conn.conn_id, rpc_id.clone());
        let outcome = thread::scope(|scope| {
            let replied = scope.spawn(|| session.respond(response, TIMEOUT));
            assert!(gate.wait_until_paused(TIMEOUT));
            processed_rx.recv_timeout(TIMEOUT).unwrap();
            {
                let guard = session.conn.state.0.lock().unwrap();
                assert!(
                    guard
                        .in_flight_permissions
                        .get(&rpc_id)
                        .is_some_and(|inf| inf.confirmed && !inf.settled_before_write),
                    "agent_message_chunk after full-line write must latch in_flight.confirmed"
                );
                assert!(
                    !guard.server_settled_prompt_rpcs.contains(h.rpc_id()),
                    "prompt must still be unsettled before allow_end_turn_tx fires"
                );
                assert!(
                    guard
                        .tracker
                        .as_ref()
                        .and_then(|t| t.active_prompt())
                        .is_some(),
                    "active prompt must still be in flight"
                );
            }
            gate.release();
            replied.join().unwrap()
        });

        assert!(
            outcome.is_accepted(),
            "post-deny agent_message_chunk must accept before PromptResult arrives, got {outcome:?}"
        );
        {
            let guard = session.conn.state.0.lock().unwrap();
            assert!(
                !guard.server_settled_prompt_rpcs.contains(h.rpc_id()),
                "prompt must remain unsettled when outcome.is_accepted() returns"
            );
        }

        // Only now release PromptResult(end_turn).
        allow_end_turn_tx.send(()).unwrap();
        assert!(session.wait_for_turn(&h, TIMEOUT).is_accepted());
        assert!(session.pending_permissions().is_empty());

        drop(session);
        let rec = server.recorder.clone();
        server.join();
        assert_eq!(rec.permission_responses().len(), 1);
    }

    #[test]
    fn ungated_held_outer_write_return_fast_tool_progress_fails_closed_without_replay() {
        let (entered_tx, entered_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let (processed_tx, processed_rx) = std::sync::mpsc::channel();
        let (mut transport, server) = spawn_fake_server(|s| {
            s.disable_permission_publish_sync();
            s.handle_standard_initialize();
            s.handle_standard_session_new(TEST_SESSION_ID);
            let _p = s.expect_method("session/prompt");
            s.send_permission_request(
                json!("P"),
                TEST_SESSION_ID,
                "T",
                standard_permission_options(),
            );
            let answer = s.read_frame().expect("permission reply");
            assert_eq!(answer["id"], json!("P"));
            s.send_update(
                TEST_SESSION_ID,
                json!({
                    "sessionUpdate": "tool_call_update",
                    "toolCallId": "T",
                    "status": "completed"
                }),
                None,
            );
            while s.read_frame().is_some() {}
        });
        transport.writer = Box::new(AfterInnerWriteHoldReturnWriter {
            inner: transport.writer,
            needle: "opt-allow-once",
            entered_tx: Some(entered_tx),
            release_rx: Some(release_rx),
        });
        // 4 lines: initialize (1), session/new (2), request_permission (3),
        // tool_call_update(completed) (4).
        transport.notify_after_handled_frames(4, processed_tx);

        let session = AcpSession::launch_with_transport(
            launch_cfg(),
            binding_seed(),
            transport,
            None,
            TIMEOUT,
        )
        .unwrap();
        let _h = session
            .start_turn(TurnRequest::new(session.binding(), "R").unwrap(), "x")
            .unwrap();
        let req = session.wait_for_pending_permission(TIMEOUT).unwrap();
        let response = PendingPermission::new(req.clone())
            .unwrap()
            .decide(&req, PermissionDecision::AllowOnce)
            .unwrap();

        let outcome = thread::scope(|scope| {
            let replied = scope.spawn(|| session.respond(response, Duration::from_millis(250)));
            entered_rx.recv_timeout(TIMEOUT).unwrap();
            processed_rx.recv_timeout(TIMEOUT).unwrap();
            assert_eq!(server.recorder.permission_responses().len(), 1);
            {
                let guard = session.conn.state.0.lock().unwrap();
                assert!(
                    guard.transmitting_permission.is_some(),
                    "transmitting_permission must NOT promote before outer Write::write returns"
                );
                assert!(guard.in_flight_permissions.is_empty());
            }
            release_tx.send(()).unwrap();
            replied.join().unwrap()
        });

        assert!(
            matches!(
                outcome,
                TurnDeliveryOutcome::OutcomeUnknown {
                    ref stage,
                    ref message,
                } if stage == "session/request_permission"
                    && message.contains("awaiting permission progress confirmation")
            ),
            "held outer write return must fail closed without retroactively confirming pre-return tool progress, got {outcome:?}"
        );
        drop(session);
        let rec = server.recorder.clone();
        server.join();
        assert_eq!(
            rec.permission_responses().len(),
            1,
            "must transmit permission response once with zero replay"
        );
    }

    #[test]
    fn ungated_held_outer_write_return_timed_out_settlement_fails_closed_without_replay() {
        let (entered_tx, entered_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let (processed_tx, processed_rx) = std::sync::mpsc::channel();
        let (mut transport, server) = spawn_fake_server(|s| {
            s.disable_permission_publish_sync();
            s.handle_standard_initialize();
            s.handle_standard_session_new(TEST_SESSION_ID);
            let p = s.expect_method("session/prompt");
            s.send_permission_request(
                json!("P"),
                TEST_SESSION_ID,
                "T",
                standard_permission_options(),
            );
            let answer = s.read_frame().expect("permission reply");
            assert_eq!(answer["id"], json!("P"));
            s.send_update(
                TEST_SESSION_ID,
                json!({
                    "sessionUpdate": "tool_call_update",
                    "toolCallId": "T",
                    "status": "failed"
                }),
                None,
            );
            s.send_result(&p["id"], json!({ "stopReason": "end_turn" }));
            while s.read_frame().is_some() {}
        });
        transport.writer = Box::new(AfterInnerWriteHoldReturnWriter {
            inner: transport.writer,
            needle: "opt-deny-once",
            entered_tx: Some(entered_tx),
            release_rx: Some(release_rx),
        });
        // 5 lines: initialize (1), session/new (2), request_permission (3),
        // tool_call_update(failed) (4), PromptResult(end_turn) (5).
        transport.notify_after_handled_frames(5, processed_tx);

        let session = AcpSession::launch_with_transport(
            launch_cfg(),
            binding_seed(),
            transport,
            None,
            TIMEOUT,
        )
        .unwrap();
        let h = session
            .start_turn(TurnRequest::new(session.binding(), "R").unwrap(), "x")
            .unwrap();
        let req = session.wait_for_pending_permission(TIMEOUT).unwrap();
        assert!(
            session
                .wait_for_turn(&h, Duration::from_nanos(1))
                .is_outcome_unknown()
        );
        let response = PendingPermission::new(req.clone())
            .unwrap()
            .decide(&req, PermissionDecision::Deny)
            .unwrap();

        let outcome = thread::scope(|scope| {
            let replied = scope.spawn(|| session.respond(response, TIMEOUT));
            entered_rx.recv_timeout(TIMEOUT).unwrap();
            processed_rx.recv_timeout(TIMEOUT).unwrap();
            assert_eq!(server.recorder.permission_responses().len(), 1);
            {
                let guard = session.conn.state.0.lock().unwrap();
                assert!(
                    guard
                        .transmitting_permission
                        .as_ref()
                        .is_some_and(|tx| tx.settled_before_write),
                    "settlement while outer Write::write return is held must latch settled_before_write"
                );
                assert!(guard.in_flight_permissions.is_empty());
            }
            release_tx.send(()).unwrap();
            replied.join().unwrap()
        });

        assert_eq!(
            outcome,
            TurnDeliveryOutcome::OutcomeUnknown {
                stage: "session/request_permission".to_owned(),
                message: "permission decision was written, but turn completion arrived before local post-write publication could prove causality; inspect tool side effects and recover explicitly via session restart or teardown (do not blindly retry)"
                    .to_owned(),
            }
        );
        assert!(session.pending_permissions().is_empty());
        assert!(
            session
                .conn
                .state
                .0
                .lock()
                .unwrap()
                .tracker
                .as_ref()
                .unwrap()
                .pending_permissions()
                .contains_key(&RpcId::String("P".to_owned())),
            "written permission settled before publication must remain fenced in tracker.pending_permissions()"
        );
        drop(session);
        let rec = server.recorder.clone();
        server.join();
        assert_eq!(
            rec.permission_responses().len(),
            1,
            "must transmit permission response once with zero replay"
        );
    }

    #[test]
    fn flush_failure_after_full_line_and_reader_confirmation_fails_closed_and_shuts_down() {
        let (processed_tx, processed_rx) = std::sync::mpsc::channel();
        let (mut transport, server) = spawn_fake_server(|s| {
            s.handle_standard_initialize();
            s.handle_standard_session_new(TEST_SESSION_ID);
            let _p = s.expect_method("session/prompt");
            s.send_permission_request(
                json!("P"),
                TEST_SESSION_ID,
                "T",
                standard_permission_options(),
            );
            let answer = s.read_frame().expect("permission reply");
            assert_eq!(answer["id"], json!("P"));
            s.send_update(
                TEST_SESSION_ID,
                json!({
                    "sessionUpdate": "tool_call_update",
                    "toolCallId": "T",
                    "status": "completed"
                }),
                None,
            );
            while s.read_frame().is_some() {}
        });
        transport.writer = Box::new(FailFlushOnMatchWriter {
            inner: transport.writer,
            needle: "opt-allow-once",
            fail_next_flush: false,
        });
        // 4 lines: initialize (1), session/new (2), request_permission (3),
        // tool_call_update(completed) (4).
        transport.notify_after_handled_frames(4, processed_tx);

        let session = AcpSession::launch_with_transport(
            launch_cfg(),
            binding_seed(),
            transport,
            None,
            TIMEOUT,
        )
        .unwrap();
        let _h = session
            .start_turn(TurnRequest::new(session.binding(), "R").unwrap(), "x")
            .unwrap();
        let req = session.wait_for_pending_permission(TIMEOUT).unwrap();
        let response = PendingPermission::new(req.clone())
            .unwrap()
            .decide(&req, PermissionDecision::AllowOnce)
            .unwrap();

        let rpc_id = RpcId::String("P".to_owned());
        let gate = arm_after_full_line_before_arm_gate(session.conn.conn_id, rpc_id.clone());
        let outcome = thread::scope(|scope| {
            let replied = scope.spawn(|| session.respond(response, TIMEOUT));
            assert!(gate.wait_until_paused(TIMEOUT));
            processed_rx.recv_timeout(TIMEOUT).unwrap();
            // Confirm `reader_loop` ALREADY promoted & latched `confirmed = true` BEFORE flush fails.
            {
                let guard = session.conn.state.0.lock().unwrap();
                assert!(guard.transmitting_permission.is_none());
                assert!(
                    guard
                        .in_flight_permissions
                        .get(&rpc_id)
                        .is_some_and(|inf| inf.confirmed)
                );
            }
            gate.release();
            replied.join().unwrap()
        });

        assert!(
            matches!(
                outcome,
                TurnDeliveryOutcome::OutcomeUnknown {
                    ref stage,
                    ref message,
                } if stage == "session/request_permission"
                    && message.contains("injected post-write flush failure")
            ),
            "flush failure after reader confirmation must still fail closed with OutcomeUnknown, got {outcome:?}"
        );
        assert!(
            server.control.was_shutdown(),
            "flush failure must shut down session"
        );
        assert_eq!(
            session.observe(session.binding(), TIMEOUT),
            Ok(AdapterReadiness::Exited)
        );
        assert!(
            matches!(
                session.conn.writer.acquire("probe", None),
                Err(AcpClientError::Exited(_))
            ),
            "writer must be retired after flush failure"
        );
        {
            let guard = session.conn.state.0.lock().unwrap();
            assert!(
                guard.in_flight_permissions.is_empty(),
                "in_flight_permissions must be cleared on flush failure"
            );
            assert!(guard.transmitting_permission.is_none());
        }

        drop(session);
        server.join();
    }

    #[test]
    fn malformed_prompt_result_before_after_write_fails_closed_for_active_and_timed_out_prompt() {
        for timed_out in [false, true] {
            for decision in [PermissionDecision::AllowOnce, PermissionDecision::Deny] {
                let follow_up_status = match decision {
                    PermissionDecision::AllowOnce => "completed",
                    PermissionDecision::Deny => "failed",
                };
                let (processed_tx, processed_rx) = std::sync::mpsc::channel();
                let (mut transport, server) = spawn_fake_server(move |s| {
                    s.handle_standard_initialize();
                    s.handle_standard_session_new(TEST_SESSION_ID);
                    let p = s.expect_method("session/prompt");
                    s.send_permission_request(
                        json!("P"),
                        TEST_SESSION_ID,
                        "T",
                        standard_permission_options(),
                    );
                    let answer = s.read_frame().expect("permission reply");
                    assert_eq!(answer["id"], json!("P"));
                    // Malformed PromptResult (missing required `stopReason`) followed immediately
                    // by tool_call_update and agent_message_chunk: neither follow-up frame may
                    // confirm the evicted entry.
                    s.send_result(&p["id"], json!({}));
                    s.send_update(
                        TEST_SESSION_ID,
                        json!({
                            "sessionUpdate": "tool_call_update",
                            "toolCallId": "T",
                            "status": follow_up_status
                        }),
                        None,
                    );
                    s.send_update(
                        TEST_SESSION_ID,
                        json!({
                            "sessionUpdate": "agent_message_chunk",
                            "content": { "type": "text", "text": "late chunk after malformed result" }
                        }),
                        None,
                    );
                    while s.read_frame().is_some() {}
                });
                // 6 lines: init (1), new (2), perm (3), malformed PromptResult (4),
                // tool_call_update (5), agent_message_chunk (6).
                transport.notify_after_handled_frames(6, processed_tx);

                let session = AcpSession::launch_with_transport(
                    launch_cfg(),
                    binding_seed(),
                    transport,
                    None,
                    TIMEOUT,
                )
                .unwrap();
                let h = session
                    .start_turn(TurnRequest::new(session.binding(), "R").unwrap(), "x")
                    .unwrap();
                let req = session.wait_for_pending_permission(TIMEOUT).unwrap();
                if timed_out {
                    assert!(
                        session
                            .wait_for_turn(&h, Duration::from_nanos(1))
                            .is_outcome_unknown()
                    );
                }
                let response = PendingPermission::new(req.clone())
                    .unwrap()
                    .decide(&req, decision)
                    .unwrap();

                let rpc_id = RpcId::String("P".to_owned());
                let gate =
                    arm_after_full_line_before_arm_gate(session.conn.conn_id, rpc_id.clone());
                let outcome = thread::scope(|scope| {
                    let replied = scope.spawn(|| session.respond(response, TIMEOUT));
                    assert!(gate.wait_until_paused(TIMEOUT));
                    processed_rx.recv_timeout(TIMEOUT).unwrap();
                    {
                        let guard = session.conn.state.0.lock().unwrap();
                        assert!(guard.transmitting_permission.is_none());
                        assert!(
                            guard.in_flight_permissions.is_empty(),
                            "malformed PromptResult (timed_out={timed_out}, decision={decision:?}) must evict unconfirmed in_flight entry so follow-up updates cannot confirm it"
                        );
                    }
                    gate.release();
                    replied.join().unwrap()
                });

                assert_eq!(
                    outcome,
                    TurnDeliveryOutcome::OutcomeUnknown {
                        stage: "session/request_permission".to_owned(),
                        message:
                            "active turn ended before permission decision progress was confirmed"
                                .to_owned(),
                    },
                    "malformed PromptResult (timed_out={timed_out}, decision={decision:?}) must fail closed immediately without timeout"
                );
                drop(session);
                server.join();
            }
        }
    }

    #[test]
    fn prompt_error_response_before_after_write_fails_closed_immediately() {
        for timed_out in [false, true] {
            let (processed_tx, processed_rx) = std::sync::mpsc::channel();
            let (mut transport, server) = spawn_fake_server(|s| {
                s.handle_standard_initialize();
                s.handle_standard_session_new(TEST_SESSION_ID);
                let p = s.expect_method("session/prompt");
                s.send_permission_request(
                    json!("P"),
                    TEST_SESSION_ID,
                    "T",
                    standard_permission_options(),
                );
                let answer = s.read_frame().expect("permission reply");
                assert_eq!(answer["id"], json!("P"));
                s.send_error(&p["id"], -32603, "internal prompt error");
                s.send_update(
                    TEST_SESSION_ID,
                    json!({
                        "sessionUpdate": "tool_call_update",
                        "toolCallId": "T",
                        "status": "completed"
                    }),
                    None,
                );
                while s.read_frame().is_some() {}
            });
            // 5 lines: init (1), new (2), perm (3), ErrorResponse (4), late tool_call_update (5).
            transport.notify_after_handled_frames(5, processed_tx);

            let session = AcpSession::launch_with_transport(
                launch_cfg(),
                binding_seed(),
                transport,
                None,
                TIMEOUT,
            )
            .unwrap();
            let h = session
                .start_turn(TurnRequest::new(session.binding(), "R").unwrap(), "x")
                .unwrap();
            let req = session.wait_for_pending_permission(TIMEOUT).unwrap();
            if timed_out {
                assert!(
                    session
                        .wait_for_turn(&h, Duration::from_nanos(1))
                        .is_outcome_unknown()
                );
            }
            let response = PendingPermission::new(req.clone())
                .unwrap()
                .decide(&req, PermissionDecision::AllowOnce)
                .unwrap();

            let rpc_id = RpcId::String("P".to_owned());
            let gate = arm_after_full_line_before_arm_gate(session.conn.conn_id, rpc_id.clone());
            let outcome = thread::scope(|scope| {
                let replied = scope.spawn(|| session.respond(response, TIMEOUT));
                assert!(gate.wait_until_paused(TIMEOUT));
                processed_rx.recv_timeout(TIMEOUT).unwrap();
                {
                    let guard = session.conn.state.0.lock().unwrap();
                    assert!(guard.in_flight_permissions.is_empty());
                }
                gate.release();
                replied.join().unwrap()
            });

            assert_eq!(
                outcome,
                TurnDeliveryOutcome::OutcomeUnknown {
                    stage: "session/request_permission".to_owned(),
                    message: "active turn ended before permission decision progress was confirmed"
                        .to_owned(),
                },
                "Prompt ErrorResponse (timed_out={timed_out}) must fail closed immediately"
            );
            drop(session);
            server.join();
        }
    }

    #[test]
    fn prompt_cancelled_before_after_write_fails_closed_immediately() {
        for timed_out in [false, true] {
            let (processed_tx, processed_rx) = std::sync::mpsc::channel();
            let (mut transport, server) = spawn_fake_server(|s| {
                s.handle_standard_initialize();
                s.handle_standard_session_new(TEST_SESSION_ID);
                let p = s.expect_method("session/prompt");
                s.send_permission_request(
                    json!("P"),
                    TEST_SESSION_ID,
                    "T",
                    standard_permission_options(),
                );
                let answer = s.read_frame().expect("permission reply");
                assert_eq!(answer["id"], json!("P"));
                s.send_result(&p["id"], json!({ "stopReason": "cancelled" }));
                while s.read_frame().is_some() {}
            });
            // 4 lines: init (1), new (2), perm (3), PromptResult(cancelled) (4).
            transport.notify_after_handled_frames(4, processed_tx);

            let session = AcpSession::launch_with_transport(
                launch_cfg(),
                binding_seed(),
                transport,
                None,
                TIMEOUT,
            )
            .unwrap();
            let h = session
                .start_turn(TurnRequest::new(session.binding(), "R").unwrap(), "x")
                .unwrap();
            let req = session.wait_for_pending_permission(TIMEOUT).unwrap();
            if timed_out {
                assert!(
                    session
                        .wait_for_turn(&h, Duration::from_nanos(1))
                        .is_outcome_unknown()
                );
            }
            let response = PendingPermission::new(req.clone())
                .unwrap()
                .decide(&req, PermissionDecision::AllowOnce)
                .unwrap();

            let rpc_id = RpcId::String("P".to_owned());
            let gate = arm_after_full_line_before_arm_gate(session.conn.conn_id, rpc_id.clone());
            let outcome = thread::scope(|scope| {
                let replied = scope.spawn(|| session.respond(response, TIMEOUT));
                assert!(gate.wait_until_paused(TIMEOUT));
                processed_rx.recv_timeout(TIMEOUT).unwrap();
                gate.release();
                replied.join().unwrap()
            });

            assert_eq!(
                outcome,
                TurnDeliveryOutcome::OutcomeUnknown {
                    stage: "session/request_permission".to_owned(),
                    message:
                        "active turn was cancelled before permission decision progress was confirmed"
                            .to_owned(),
                },
                "Prompt Cancelled (timed_out={timed_out}) must fail closed immediately"
            );
            drop(session);
            server.join();
        }
    }

    #[test]
    fn ambiguous_or_unrelated_tool_update_before_after_write_fails_closed() {
        for (label, tool_call_id, status) in [
            ("pending_status", "T", "pending"),
            ("unrelated_tool_call_id", "T-other", "completed"),
        ] {
            let (processed_tx, processed_rx) = std::sync::mpsc::channel();
            let (mut transport, server) = spawn_fake_server(move |s| {
                s.handle_standard_initialize();
                s.handle_standard_session_new(TEST_SESSION_ID);
                let _p = s.expect_method("session/prompt");
                s.send_permission_request(
                    json!("P"),
                    TEST_SESSION_ID,
                    "T",
                    standard_permission_options(),
                );
                let answer = s.read_frame().expect("permission reply");
                assert_eq!(answer["id"], json!("P"));
                s.send_update(
                    TEST_SESSION_ID,
                    json!({
                        "sessionUpdate": "tool_call_update",
                        "toolCallId": tool_call_id,
                        "status": status
                    }),
                    None,
                );
                while s.read_frame().is_some() {}
            });
            // 4 lines: init (1), new (2), perm (3), ambiguous/unrelated tool_call_update (4).
            transport.notify_after_handled_frames(4, processed_tx);

            let session = AcpSession::launch_with_transport(
                launch_cfg(),
                binding_seed(),
                transport,
                None,
                TIMEOUT,
            )
            .unwrap();
            let _h = session
                .start_turn(TurnRequest::new(session.binding(), "R").unwrap(), "x")
                .unwrap();
            let req = session.wait_for_pending_permission(TIMEOUT).unwrap();
            let response = PendingPermission::new(req.clone())
                .unwrap()
                .decide(&req, PermissionDecision::AllowOnce)
                .unwrap();

            let rpc_id = RpcId::String("P".to_owned());
            let gate = arm_after_full_line_before_arm_gate(session.conn.conn_id, rpc_id.clone());
            let outcome = thread::scope(|scope| {
                let replied = scope.spawn(|| session.respond(response, Duration::from_millis(150)));
                assert!(gate.wait_until_paused(TIMEOUT));
                processed_rx.recv_timeout(TIMEOUT).unwrap();
                {
                    let guard = session.conn.state.0.lock().unwrap();
                    assert!(guard.transmitting_permission.is_none());
                    assert!(
                        guard
                            .in_flight_permissions
                            .get(&rpc_id)
                            .is_some_and(|inf| !inf.confirmed && !inf.settled_before_write),
                        "case `{label}` must NOT latch confirmation"
                    );
                }
                gate.release();
                replied.join().unwrap()
            });

            assert!(
                matches!(
                    outcome,
                    TurnDeliveryOutcome::OutcomeUnknown {
                        ref stage,
                        ref message,
                    } if stage == "session/request_permission"
                        && message.contains("awaiting permission progress confirmation")
                ),
                "case `{label}` must fail closed with OutcomeUnknown, got {outcome:?}"
            );
            {
                let guard = session.conn.state.0.lock().unwrap();
                assert!(guard.in_flight_permissions.is_empty());
            }
            drop(session);
            server.join();
        }
    }

    struct ZeroByteFailThenPauseSecondWriter {
        inner: Box<dyn std::io::Write + Send>,
        needle: &'static str,
        match_count: usize,
        attempt1_entered_tx: Option<std::sync::mpsc::Sender<()>>,
        attempt1_release_rx: Option<std::sync::mpsc::Receiver<()>>,
        attempt2_entered_tx: Option<std::sync::mpsc::Sender<()>>,
        attempt2_release_rx: Option<std::sync::mpsc::Receiver<()>>,
    }

    impl std::io::Write for ZeroByteFailThenPauseSecondWriter {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            if String::from_utf8_lossy(buf).contains(self.needle) {
                self.match_count += 1;
                if self.match_count == 1 {
                    if let Some(tx) = self.attempt1_entered_tx.take() {
                        let _ = tx.send(());
                    }
                    if let Some(rx) = self.attempt1_release_rx.take() {
                        let _ = rx.recv_timeout(TIMEOUT);
                    }
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "simulated zero-byte write timeout",
                    ));
                }
                if self.match_count == 2 {
                    if let Some(tx) = self.attempt2_entered_tx.take() {
                        let _ = tx.send(());
                    }
                    if let Some(rx) = self.attempt2_release_rx.take() {
                        let _ = rx.recv_timeout(TIMEOUT);
                    }
                }
            }
            self.inner.write(buf)
        }

        fn flush(&mut self) -> std::io::Result<()> {
            self.inner.flush()
        }
    }

    struct PreWriteStallOnceWriter {
        inner: Box<dyn std::io::Write + Send>,
        needle: &'static str,
        entered_tx: Option<std::sync::mpsc::Sender<()>>,
        release_rx: Option<std::sync::mpsc::Receiver<()>>,
    }

    impl std::io::Write for PreWriteStallOnceWriter {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            if self.entered_tx.is_some() && String::from_utf8_lossy(buf).contains(self.needle) {
                if let Some(tx) = self.entered_tx.take() {
                    let _ = tx.send(());
                }
                if let Some(rx) = self.release_rx.take() {
                    let _ = rx.recv_timeout(TIMEOUT);
                }
            }
            self.inner.write(buf)
        }

        fn flush(&mut self) -> std::io::Result<()> {
            self.inner.flush()
        }
    }

    #[test]
    fn concurrent_respond_after_zero_byte_write_failure_preserves_second_transmitting_permission() {
        let (attempt1_entered_tx, attempt1_entered_rx) = std::sync::mpsc::channel();
        let (attempt1_release_tx, attempt1_release_rx) = std::sync::mpsc::channel();
        let (attempt2_entered_tx, attempt2_entered_rx) = std::sync::mpsc::channel();
        let (attempt2_release_tx, attempt2_release_rx) = std::sync::mpsc::channel();

        let (mut transport, server) = spawn_fake_server(|s| {
            s.handle_standard_initialize();
            s.handle_standard_session_new(TEST_SESSION_ID);
            let p = s.expect_method("session/prompt");
            s.send_permission_request(
                json!("P"),
                TEST_SESSION_ID,
                "T",
                standard_permission_options(),
            );
            let answer = s.read_frame().expect("second caller permission reply");
            assert_eq!(answer["id"], json!("P"));
            assert_eq!(answer["result"]["outcome"]["optionId"], "opt-allow-once");
            s.send_update(
                TEST_SESSION_ID,
                json!({
                    "sessionUpdate": "tool_call_update",
                    "toolCallId": "T",
                    "status": "completed"
                }),
                None,
            );
            s.send_result(&p["id"], json!({ "stopReason": "end_turn" }));
            while s.read_frame().is_some() {}
        });
        transport.writer = Box::new(ZeroByteFailThenPauseSecondWriter {
            inner: transport.writer,
            needle: "opt-allow-once",
            match_count: 0,
            attempt1_entered_tx: Some(attempt1_entered_tx),
            attempt1_release_rx: Some(attempt1_release_rx),
            attempt2_entered_tx: Some(attempt2_entered_tx),
            attempt2_release_rx: Some(attempt2_release_rx),
        });

        let session = AcpSession::launch_with_transport(
            launch_cfg(),
            binding_seed(),
            transport,
            None,
            TIMEOUT,
        )
        .unwrap();
        let h = session
            .start_turn(TurnRequest::new(session.binding(), "R").unwrap(), "x")
            .unwrap();
        let req = session.wait_for_pending_permission(TIMEOUT).unwrap();
        let resp1 = PendingPermission::new(req.clone())
            .unwrap()
            .decide(&req, PermissionDecision::AllowOnce)
            .unwrap();
        let resp2 = PendingPermission::new(req.clone())
            .unwrap()
            .decide(&req, PermissionDecision::AllowOnce)
            .unwrap();

        let (outcome1, outcome2) = thread::scope(|scope| {
            let caller1 = scope.spawn(|| session.respond(resp1, TIMEOUT));
            attempt1_entered_rx.recv_timeout(TIMEOUT).unwrap();

            // Caller 2 waits on `WriterLease` for the same permission while caller 1 holds it.
            let caller2 = scope.spawn(|| session.respond(resp2, TIMEOUT));
            assert!(
                session.conn.writer.wait_for_waiters(1, TIMEOUT),
                "caller 2 must be waiting on WriterLease before releasing caller 1"
            );

            // Release caller 1 to fail at 0 bytes; caller 1 must clear its own
            // `transmitting_permission` BEFORE dropping `WriterLease`, then caller 2 acquires
            // `WriterLease`, installs its own `transmitting_permission`, and pauses in write().
            attempt1_release_tx.send(()).unwrap();
            attempt2_entered_rx.recv_timeout(TIMEOUT).unwrap();

            // Join caller 1 while caller 2 is still paused inside write(): caller 1's error path
            // and RAII guard must NOT have wiped out caller 2's `transmitting_permission`.
            let outcome1 = caller1.join().unwrap();
            {
                let guard = session.conn.state.0.lock().unwrap();
                assert!(
                    guard
                        .transmitting_permission
                        .as_ref()
                        .is_some_and(|tx| tx.rpc_id == RpcId::String("P".to_owned())),
                    "caller 2's transmitting_permission must remain intact after caller 1 exits"
                );
            }

            attempt2_release_tx.send(()).unwrap();
            let outcome2 = caller2.join().unwrap();
            (outcome1, outcome2)
        });

        assert!(
            matches!(
                outcome1,
                TurnDeliveryOutcome::OutcomeUnknown {
                    ref stage,
                    ref message,
                } if stage == "session/request_permission"
                    && message.contains("timed out")
            ),
            "caller 1 must return OutcomeUnknown on zero-byte write timeout, got {outcome1:?}"
        );
        assert!(
            outcome2.is_accepted(),
            "caller 2 must succeed cleanly with Accepted, got {outcome2:?}"
        );
        assert!(session.wait_for_turn(&h, TIMEOUT).is_accepted());
        {
            let guard = session.conn.state.0.lock().unwrap();
            assert!(
                guard.tracked_permissions.is_empty(),
                "tracked_permissions must be empty after caller 2 succeeds"
            );
            assert!(guard.transmitting_permission.is_none());
            assert!(guard.in_flight_permissions.is_empty());
        }
        assert!(session.pending_permissions().is_empty());

        drop(session);
        let rec = server.recorder.clone();
        server.join();
        assert_eq!(
            rec.permission_responses().len(),
            1,
            "exactly one permission response must be transmitted"
        );
    }

    #[test]
    fn duplicate_permission_id_while_transmitting_after_settlement_latches_fence() {
        for (label, orig_id_json, dup_id_json, orig_rpc_id) in [
            (
                "exact_string_reuse",
                json!("P"),
                json!("P"),
                RpcId::String("P".to_owned()),
            ),
            (
                "number_then_string_collision",
                json!(1),
                json!("1"),
                RpcId::Number(1),
            ),
            (
                "string_then_number_collision",
                json!("1"),
                json!(1),
                RpcId::String("1".to_owned()),
            ),
        ] {
            let (entered_tx, entered_rx) = std::sync::mpsc::channel();
            let (release_tx, release_rx) = std::sync::mpsc::channel();
            let (server_go_tx, server_go_rx) = std::sync::mpsc::channel();
            let (processed_tx, processed_rx) = std::sync::mpsc::channel();
            let orig_for_server = orig_id_json.clone();
            let dup_for_server = dup_id_json.clone();

            let (mut transport, server) = spawn_fake_server(move |s| {
                s.handle_standard_initialize();
                s.handle_standard_session_new(TEST_SESSION_ID);
                let p = s.expect_method("session/prompt");
                s.send_permission_request(
                    orig_for_server,
                    TEST_SESSION_ID,
                    "T",
                    standard_permission_options(),
                );
                server_go_rx.recv_timeout(TIMEOUT).unwrap();
                // Prompt settles while `respond(orig_id)` is stalled pre-write, retiring `orig_id`
                // from `tracked_permissions` and `tracker.pending_permissions()` while
                // `transmitting_permission` still holds it. Server then reuses/collides the ID.
                s.send_result(&p["id"], json!({ "stopReason": "end_turn" }));
                s.send_permission_request(
                    dup_for_server,
                    TEST_SESSION_ID,
                    "T-dup",
                    standard_permission_options(),
                );
                while s.read_frame().is_some() {}
            });
            transport.writer = Box::new(PreWriteStallOnceWriter {
                inner: transport.writer,
                needle: "opt-allow-once",
                entered_tx: Some(entered_tx),
                release_rx: Some(release_rx),
            });
            // 5 lines: initialize (1), session/new (2), orig permission (3),
            // PromptResult(end_turn) (4), colliding duplicate permission (5).
            transport.notify_after_handled_frames(5, processed_tx);

            let session = AcpSession::launch_with_transport(
                launch_cfg(),
                binding_seed(),
                transport,
                None,
                TIMEOUT,
            )
            .unwrap();
            let _h = session
                .start_turn(TurnRequest::new(session.binding(), "R").unwrap(), "x")
                .unwrap();
            let req = session.wait_for_pending_permission(TIMEOUT).unwrap();
            let response = PendingPermission::new(req.clone())
                .unwrap()
                .decide(&req, PermissionDecision::AllowOnce)
                .unwrap();

            let outcome = thread::scope(|scope| {
                let replied = scope.spawn(|| session.respond(response, TIMEOUT));
                entered_rx.recv_timeout(TIMEOUT).unwrap();
                server_go_tx.send(()).unwrap();
                processed_rx.recv_timeout(TIMEOUT).unwrap();

                {
                    let guard = session.conn.state.0.lock().unwrap();
                    assert!(
                        guard.protocol_integrity_fence,
                        "case `{label}`: duplicate against transmitting_permission must latch protocol_integrity_fence"
                    );
                    assert!(
                        guard.tracked_permissions.is_empty(),
                        "case `{label}`: duplicate must NOT be admitted into tracked_permissions"
                    );
                    let tracker_pending = guard.tracker.as_ref().unwrap().pending_permissions();
                    assert_eq!(
                        tracker_pending.len(),
                        1,
                        "case `{label}`: tracker.pending_permissions() must keep ONLY orig_rpc_id fenced and never admit colliding duplicate"
                    );
                    assert_eq!(
                        tracker_pending
                            .get(&orig_rpc_id)
                            .map(|perm| perm.tool_call_id.as_str()),
                        Some("T"),
                        "case `{label}`: tracker.pending_permissions() must fence original tool `T`, never `T-dup`"
                    );
                    assert!(
                        guard.transmitting_permission.as_ref().is_some_and(|tx| {
                            tx.rpc_id == orig_rpc_id && tx.settled_before_write
                        }),
                        "case `{label}`: transmitting_permission must remain intact with settled_before_write latched"
                    );
                }

                release_tx.send(()).unwrap();
                replied.join().unwrap()
            });

            assert_eq!(
                outcome,
                TurnDeliveryOutcome::OutcomeUnknown {
                    stage: "session/request_permission".to_owned(),
                    message: "permission decision was written, but turn completion arrived before local post-write publication could prove causality; inspect tool side effects and recover explicitly via session restart or teardown (do not blindly retry)"
                        .to_owned(),
                },
                "case `{label}`: pre-write settled respond must return OutcomeUnknown"
            );
            {
                let guard = session.conn.state.0.lock().unwrap();
                assert!(guard.protocol_integrity_fence);
                assert!(
                    guard.tracked_permissions.is_empty(),
                    "case `{label}`: tracked_permissions must remain empty after write unblocks"
                );
                let tracker_pending = guard.tracker.as_ref().unwrap().pending_permissions();
                assert_eq!(
                    tracker_pending.len(),
                    1,
                    "case `{label}`: tracker.pending_permissions() must hold ONLY orig_rpc_id uncertain fence after write unblocks"
                );
                assert_eq!(
                    tracker_pending
                        .get(&orig_rpc_id)
                        .map(|perm| perm.tool_call_id.as_str()),
                    Some("T"),
                    "case `{label}`: colliding duplicate `T-dup` must never enter tracker.pending_permissions()"
                );
                assert!(guard.transmitting_permission.is_none());
                assert!(guard.in_flight_permissions.is_empty());
            }
            assert_eq!(
                session.observe(session.binding(), TIMEOUT),
                Ok(AdapterReadiness::Unknown),
                "case `{label}`: protocol_integrity_fence must report AdapterReadiness::Unknown"
            );

            drop(session);
            server.join();
        }
    }

    #[test]
    fn duplicate_permission_id_against_in_flight_latches_fence() {
        use std::time::Instant;

        for (label, orig_id_json, dup_id_json, orig_rpc_id, dup_rpc_id) in [
            (
                "in_flight_exact_string_reuse",
                json!("P"),
                json!("P"),
                RpcId::String("P".to_owned()),
                RpcId::String("P".to_owned()),
            ),
            (
                "in_flight_number_vs_string",
                json!(1),
                json!("1"),
                RpcId::Number(1),
                RpcId::String("1".to_owned()),
            ),
            (
                "in_flight_string_vs_number",
                json!("1"),
                json!(1),
                RpcId::String("1".to_owned()),
                RpcId::Number(1),
            ),
        ] {
            let (processed_tx, processed_rx) = std::sync::mpsc::channel();
            let orig_for_server = orig_id_json.clone();
            let dup_for_server = dup_id_json.clone();

            let (mut transport, server) = spawn_fake_server(move |s| {
                s.handle_standard_initialize();
                s.handle_standard_session_new(TEST_SESSION_ID);
                let _p = s.expect_method("session/prompt");
                s.send_permission_request(
                    orig_for_server.clone(),
                    TEST_SESSION_ID,
                    "T",
                    standard_permission_options(),
                );
                let answer = s.read_frame().expect("permission reply");
                assert_eq!(answer["id"], orig_for_server);
                // `orig_id` is now published and promoted into `in_flight_permissions` while
                // `after_write()` is paused. Send a colliding String/Number ID followed by
                // `tool_call_update("T", "completed")`: the collision must poison confirmation
                // and force `respond()` to fail closed with `OutcomeUnknown`.
                s.send_permission_request(
                    dup_for_server,
                    TEST_SESSION_ID,
                    "T-dup",
                    standard_permission_options(),
                );
                s.send_update(
                    TEST_SESSION_ID,
                    json!({
                        "sessionUpdate": "tool_call_update",
                        "toolCallId": "T",
                        "status": "completed"
                    }),
                    None,
                );
                while s.read_frame().is_some() {}
            });
            // 5 lines: initialize (1), session/new (2), orig permission (3), colliding dup (4),
            // tool_call_update(completed) (5).
            transport.notify_after_handled_frames(5, processed_tx);

            let session = AcpSession::launch_with_transport(
                launch_cfg(),
                binding_seed(),
                transport,
                None,
                TIMEOUT,
            )
            .unwrap();
            let _h = session
                .start_turn(TurnRequest::new(session.binding(), "R").unwrap(), "x")
                .unwrap();
            let req = session.wait_for_pending_permission(TIMEOUT).unwrap();
            let response = PendingPermission::new(req.clone())
                .unwrap()
                .decide(&req, PermissionDecision::AllowOnce)
                .unwrap();

            let gate =
                arm_after_full_line_before_arm_gate(session.conn.conn_id, orig_rpc_id.clone());
            let (outcome, exit_elapsed) = thread::scope(|scope| {
                let replied = scope.spawn(|| session.respond(response, TIMEOUT));
                assert!(gate.wait_until_paused(TIMEOUT));
                processed_rx.recv_timeout(TIMEOUT).unwrap();

                {
                    let guard = session.conn.state.0.lock().unwrap();
                    assert!(
                        guard.protocol_integrity_fence,
                        "case `{label}`: duplicate against in_flight_permissions must latch protocol_integrity_fence"
                    );
                    assert!(
                        guard
                            .protocol_integrity_reason
                            .as_deref()
                            .is_some_and(|r| r.contains("invalid or duplicate")),
                        "case `{label}`: duplicate guard must record duplicate reason, got {:?}",
                        guard.protocol_integrity_reason
                    );
                    assert!(
                        guard.tracked_permissions.is_empty(),
                        "case `{label}`: colliding duplicate must NOT be admitted into tracked_permissions"
                    );
                    assert!(guard.transmitting_permission.is_none());
                    assert_eq!(guard.in_flight_permissions.len(), 1);
                    assert!(
                        guard
                            .in_flight_permissions
                            .get(&orig_rpc_id)
                            .is_some_and(|inf| inf.ambiguous_collision && !inf.confirmed),
                        "case `{label}`: colliding permission must mark ambiguous_collision and block confirmation"
                    );
                    let pending = guard.tracker.as_ref().unwrap().pending_permissions();
                    assert_eq!(
                        pending.len(),
                        1,
                        "case `{label}`: colliding duplicate must NOT be admitted into tracker.pending_permissions()"
                    );
                    assert!(pending.contains_key(&orig_rpc_id));
                    if dup_rpc_id != orig_rpc_id {
                        assert!(!pending.contains_key(&dup_rpc_id));
                    }
                }

                let t0 = Instant::now();
                gate.release();
                (replied.join().unwrap(), t0.elapsed())
            });

            assert!(
                matches!(
                    outcome,
                    TurnDeliveryOutcome::OutcomeUnknown {
                        ref stage,
                        ref message,
                    } if stage == "session/request_permission"
                        && message.contains("ambiguous")
                ),
                "case `{label}`: colliding in-flight permission must fail closed with OutcomeUnknown, got {outcome:?}"
            );
            assert!(
                exit_elapsed < Duration::from_millis(500),
                "case `{label}`: ambiguous collision must wake respond() promptly (elapsed={exit_elapsed:?})"
            );
            {
                let guard = session.conn.state.0.lock().unwrap();
                assert!(guard.protocol_integrity_fence);
                assert!(guard.tracked_permissions.is_empty());
                assert!(guard.active_permission_responders.is_empty());
                let pending = guard.tracker.as_ref().unwrap().pending_permissions();
                assert_eq!(
                    pending.len(),
                    1,
                    "case `{label}`: unresolved fenced original permission must stay tracked, without duplicate"
                );
                assert!(pending.contains_key(&orig_rpc_id));
                if dup_rpc_id != orig_rpc_id {
                    assert!(!pending.contains_key(&dup_rpc_id));
                }
                assert!(guard.in_flight_permissions.is_empty());
            }
            assert_eq!(
                session.observe(session.binding(), TIMEOUT),
                Ok(AdapterReadiness::Unknown)
            );

            drop(session);
            server.join();
        }
    }

    #[test]
    fn jarvis778_late_cancel_reuse() {
        jarvis778_id_case(true);
    }

    #[test]
    fn jarvis778_colliding_completed() {
        jarvis778_id_case(false);
    }

    fn jarvis778_id_case(cancel: bool) {
        use std::time::Instant;

        let (processed, seen) = std::sync::mpsc::channel();
        let (mut transport, server) = spawn_fake_server(move |s| {
            s.handle_standard_initialize();
            s.handle_standard_session_new(TEST_SESSION_ID);
            let p = s.expect_method("session/prompt");
            s.send_permission_request(
                json!("1"),
                TEST_SESSION_ID,
                "A",
                standard_permission_options(),
            );
            let response = s.read_frame().unwrap();
            assert_eq!(response["id"], json!("1"));
            if cancel {
                s.send_result(&p["id"], json!({"stopReason": "cancelled"}));
                s.send_permission_request(
                    json!("1"),
                    TEST_SESSION_ID,
                    "B",
                    standard_permission_options(),
                );
            } else {
                s.send_permission_request(
                    json!(1),
                    TEST_SESSION_ID,
                    "A",
                    standard_permission_options(),
                );
                s.send_update(
                    TEST_SESSION_ID,
                    json!({
                        "sessionUpdate": "tool_call_update",
                        "toolCallId": "A",
                        "status": "completed"
                    }),
                    None,
                );
            }
            while s.read_frame().is_some() {}
        });
        transport.notify_after_handled_frames(5, processed);
        let session = AcpSession::launch_with_transport(
            launch_cfg(),
            binding_seed(),
            transport,
            None,
            TIMEOUT,
        )
        .unwrap();
        let h = session
            .start_turn(TurnRequest::new(session.binding(), "R").unwrap(), "x")
            .unwrap();
        let a = session.wait_for_pending_permission(TIMEOUT).unwrap();
        if cancel {
            assert!(
                session
                    .wait_for_turn(&h, Duration::from_millis(5))
                    .is_outcome_unknown()
            );
        }
        let make = |d| {
            PendingPermission::new(a.clone())
                .unwrap()
                .decide(&a, d)
                .unwrap()
        };
        let first_resp = make(PermissionDecision::Deny);
        let stale_resp = make(PermissionDecision::AllowOnce);
        let gate = arm_after_full_line_before_arm_gate(
            session.conn.conn_id,
            RpcId::String("1".to_owned()),
        );
        let (first, next, later, release_elapsed) = thread::scope(|scope| {
            let t = scope.spawn(|| session.respond(first_resp, TIMEOUT));
            assert!(gate.wait_until_paused(TIMEOUT));
            seen.recv_timeout(TIMEOUT).unwrap();
            let next = session.pending_interactive_permissions();
            let later = cancel
                .then(|| scope.spawn(|| session.respond(stale_resp, Duration::from_millis(500))));
            let t0 = Instant::now();
            gate.release();
            let first = t.join().unwrap();
            let elapsed = t0.elapsed();
            (first, next, later.map(|s| s.join().unwrap()), elapsed)
        });
        let fenced = {
            let guard = session.conn.state.0.lock().unwrap();
            assert!(guard.tracked_permissions.is_empty());
            assert!(guard.active_permission_responders.is_empty());
            guard.protocol_integrity_fence
        };
        let rec = server.recorder.clone();
        drop(session);
        server.join();
        let frames = rec.permission_responses();
        let tools = next
            .iter()
            .map(|n| (&n.tool_call_id, n.request == a))
            .collect::<Vec<_>>();
        assert!(
            frames.len() == 1 && !first.is_accepted(),
            "first={first:?}, next={tools:?}, stale={later:?}, frames={frames:?}"
        );
        assert!(
            fenced,
            "protocol_integrity_fence must be latched (cancel={cancel})"
        );
        assert!(
            next.is_empty(),
            "replacement/colliding permission must not appear in pending_interactive_permissions: {tools:?}"
        );
        assert!(
            release_elapsed < Duration::from_millis(500),
            "first respond() must exit promptly without waiting for TIMEOUT (cancel={cancel}, elapsed={release_elapsed:?})"
        );
        if cancel {
            assert!(
                matches!(later, Some(TurnDeliveryOutcome::Rejected { .. })),
                "stale approval must be Rejected, got {later:?}"
            );
        } else {
            assert!(
                matches!(
                    first,
                    TurnDeliveryOutcome::OutcomeUnknown {
                        ref stage,
                        ref message,
                    } if stage == "session/request_permission"
                        && message.contains("ambiguous")
                ),
                "colliding permission must return ambiguous OutcomeUnknown, got {first:?}"
            );
        }
    }

    #[test]
    fn late_cancel_reuse_after_first_responder_exits_rejects_replacement_and_stale_approval() {
        let (send_b_tx, send_b_rx) = std::sync::mpsc::channel();
        let (processed_tx, processed_rx) = std::sync::mpsc::channel();
        let (mut transport, server) = spawn_fake_server(move |s| {
            s.handle_standard_initialize();
            s.handle_standard_session_new(TEST_SESSION_ID);
            let p = s.expect_method("session/prompt");
            s.send_permission_request(
                json!("1"),
                TEST_SESSION_ID,
                "A",
                standard_permission_options(),
            );
            let response = s.read_frame().unwrap();
            assert_eq!(response["id"], json!("1"));
            s.send_result(&p["id"], json!({"stopReason": "cancelled"}));
            // Wait until the first `respond()` has completely exited before reusing `"1"` for `"B"`.
            send_b_rx.recv_timeout(TIMEOUT).unwrap();
            s.send_permission_request(
                json!("1"),
                TEST_SESSION_ID,
                "B",
                standard_permission_options(),
            );
            while s.read_frame().is_some() {}
        });
        // 5 lines: initialize (1), session/new (2), perm A (3), PromptResult(cancelled) (4),
        // reused perm B (5).
        transport.notify_after_handled_frames(5, processed_tx);
        let session = AcpSession::launch_with_transport(
            launch_cfg(),
            binding_seed(),
            transport,
            None,
            TIMEOUT,
        )
        .unwrap();
        let h = session
            .start_turn(TurnRequest::new(session.binding(), "R").unwrap(), "x")
            .unwrap();
        let a = session.wait_for_pending_permission(TIMEOUT).unwrap();
        assert!(
            session
                .wait_for_turn(&h, Duration::from_millis(5))
                .is_outcome_unknown()
        );
        let first_resp = PendingPermission::new(a.clone())
            .unwrap()
            .decide(&a, PermissionDecision::Deny)
            .unwrap();
        let stale_resp = PendingPermission::new(a.clone())
            .unwrap()
            .decide(&a, PermissionDecision::AllowOnce)
            .unwrap();

        let first = session.respond(first_resp, TIMEOUT);
        assert!(
            first.is_outcome_unknown(),
            "first responder must return OutcomeUnknown after cancel, got {first:?}"
        );
        {
            let guard = session.conn.state.0.lock().unwrap();
            assert!(
                guard.active_permission_responders.is_empty(),
                "first responder must have exited and released its active reservation before B arrives"
            );
            assert!(guard.tracked_permissions.is_empty());
            assert!(guard.in_flight_permissions.is_empty());
        }

        send_b_tx.send(()).unwrap();
        processed_rx.recv_timeout(TIMEOUT).unwrap();
        assert!(
            session.pending_interactive_permissions().is_empty(),
            "reused (turn_id, request_id) permission B must be rejected even after first responder exits"
        );
        {
            let guard = session.conn.state.0.lock().unwrap();
            assert!(
                guard.protocol_integrity_fence,
                "reused (turn_id, request_id) key must latch protocol_integrity_fence"
            );
            assert!(guard.tracked_permissions.is_empty());
        }

        let stale = session.respond(stale_resp, Duration::from_millis(500));
        assert!(
            matches!(stale, TurnDeliveryOutcome::Rejected { .. }),
            "stale approval must be Rejected, got {stale:?}"
        );

        let rec = server.recorder.clone();
        drop(session);
        server.join();
        assert_eq!(
            rec.permission_responses().len(),
            1,
            "must write only the original response, never a second frame for B"
        );
    }

    #[test]
    fn rejected_permission_ambiguity_blocks_session_level_chunk_and_end_turn_confirmation() {
        for (label, deny, end, colliding_same_id) in [
            ("colliding_id_t_dup_agent_chunk", true, false, true),
            ("colliding_id_t_dup_end_turn", false, true, true),
            ("invalid_id_t_dup_agent_chunk", true, false, false),
            ("invalid_id_t_dup_end_turn", false, true, false),
        ] {
            let (processed_tx, processed_rx) = std::sync::mpsc::channel();
            let (mut transport, server) = spawn_fake_server(move |s| {
                s.handle_standard_initialize();
                s.handle_standard_session_new(TEST_SESSION_ID);
                let p = s.expect_method("session/prompt");
                s.send_permission_request(
                    json!("1"),
                    TEST_SESSION_ID,
                    "T",
                    standard_permission_options(),
                );
                let answer = s.read_frame().expect("permission reply");
                assert_eq!(answer["id"], json!("1"));
                let rejected_id = if colliding_same_id {
                    json!(1)
                } else {
                    json!(" ")
                };
                s.send_permission_request(
                    rejected_id,
                    TEST_SESSION_ID,
                    "T-dup",
                    standard_permission_options(),
                );
                if end {
                    s.send_result(&p["id"], json!({ "stopReason": "end_turn" }));
                } else {
                    s.send_update(
                        TEST_SESSION_ID,
                        json!({
                            "sessionUpdate": "agent_message_chunk",
                            "content": { "type": "text", "text": "post-deny text" }
                        }),
                        None,
                    );
                }
                while s.read_frame().is_some() {}
            });
            // 5 lines: initialize (1), session/new (2), perm "1" (3), rejected perm (4),
            // agent_message_chunk or PromptResult(end_turn) (5).
            transport.notify_after_handled_frames(5, processed_tx);

            let session = AcpSession::launch_with_transport(
                launch_cfg(),
                binding_seed(),
                transport,
                None,
                TIMEOUT,
            )
            .unwrap();
            let _h = session
                .start_turn(TurnRequest::new(session.binding(), "R").unwrap(), "x")
                .unwrap();
            let req = session.wait_for_pending_permission(TIMEOUT).unwrap();
            let decision = if deny {
                PermissionDecision::Deny
            } else {
                PermissionDecision::AllowOnce
            };
            let response = PendingPermission::new(req.clone())
                .unwrap()
                .decide(&req, decision)
                .unwrap();

            let rpc_id = RpcId::String("1".to_owned());
            let gate = arm_after_full_line_before_arm_gate(session.conn.conn_id, rpc_id.clone());
            let outcome = thread::scope(|scope| {
                let replied = scope.spawn(|| session.respond(response, Duration::from_millis(200)));
                assert!(gate.wait_until_paused(TIMEOUT));
                processed_rx.recv_timeout(TIMEOUT).unwrap();
                {
                    let guard = session.conn.state.0.lock().unwrap();
                    assert!(guard.protocol_integrity_fence);
                    assert!(
                        guard
                            .in_flight_permissions
                            .get(&rpc_id)
                            .is_some_and(|inf| !inf.confirmed),
                        "case `{label}`: session-level confirmation must be blocked by rejected permission ambiguity"
                    );
                }
                gate.release();
                replied.join().unwrap()
            });

            assert!(
                outcome.is_outcome_unknown(),
                "case `{label}`: must return OutcomeUnknown, got {outcome:?}"
            );
            let rec = server.recorder.clone();
            drop(session);
            server.join();
            assert_eq!(rec.permission_responses().len(), 1);
        }
    }

    #[test]
    fn colliding_permission_while_tracked_poisons_subsequent_respond_and_tool_update() {
        let (send_dup_tx, send_dup_rx) = std::sync::mpsc::channel();
        let (dup_processed_tx, dup_processed_rx) = std::sync::mpsc::channel();
        let (mut transport, server) = spawn_fake_server(move |s| {
            s.handle_standard_initialize();
            s.handle_standard_session_new(TEST_SESSION_ID);
            let _p = s.expect_method("session/prompt");
            // Original permission String("1") for tool "T", followed BEFORE `respond()` starts
            // by colliding Number(1) for tool "T-dup".
            s.send_permission_request(
                json!("1"),
                TEST_SESSION_ID,
                "T",
                standard_permission_options(),
            );
            send_dup_rx.recv_timeout(TIMEOUT).unwrap();
            s.send_permission_request(
                json!(1),
                TEST_SESSION_ID,
                "T-dup",
                standard_permission_options(),
            );
            while s.read_frame().is_some() {}
        });
        // Line 4 = colliding Number(1) processed while String("1") is still in `tracked_permissions`.
        transport.notify_after_handled_frames(4, dup_processed_tx);

        let session = AcpSession::launch_with_transport(
            launch_cfg(),
            binding_seed(),
            transport,
            None,
            TIMEOUT,
        )
        .unwrap();
        let _h = session
            .start_turn(TurnRequest::new(session.binding(), "R").unwrap(), "x")
            .unwrap();
        let req = session.wait_for_pending_permission(TIMEOUT).unwrap();
        assert_eq!(req.request_id, "1");
        let response = PendingPermission::new(req.clone())
            .unwrap()
            .decide(&req, PermissionDecision::AllowOnce)
            .unwrap();

        // Now deliver colliding Number(1) before `respond()` runs and wait until processed.
        send_dup_tx.send(()).unwrap();
        dup_processed_rx.recv_timeout(TIMEOUT).unwrap();
        {
            let guard = session.conn.state.0.lock().unwrap();
            assert!(guard.protocol_integrity_fence);
            assert_eq!(guard.tracked_permissions.len(), 1);
            assert_eq!(
                guard.tracked_permissions[0].rpc_id,
                RpcId::String("1".to_owned())
            );
            assert!(
                guard.tracked_permissions[0].ambiguous_collision,
                "colliding Number(1) while String(\"1\") is in tracked_permissions must poison TrackedPermission::ambiguous_collision"
            );
        }
        assert!(
            session.pending_interactive_permissions().is_empty(),
            "poisoned tracked permission must be hidden from pending_interactive_permissions()"
        );
        assert!(
            session.pending_permissions().is_empty(),
            "poisoned tracked permission must be hidden from pending_permissions()"
        );

        let outcome = session.respond(response, TIMEOUT);
        assert!(
            matches!(
                outcome,
                TurnDeliveryOutcome::Rejected { ref reason } if reason.contains("ambiguous")
            ),
            "colliding Number(1) before respond() must reject pre-flight with zero wire frames, got {outcome:?}"
        );
        assert_eq!(
            session.observe(session.binding(), TIMEOUT),
            Ok(AdapterReadiness::Unknown)
        );

        let rec = server.recorder.clone();
        drop(session);
        server.join();
        assert!(
            rec.permission_responses().is_empty(),
            "pre-flight ambiguity rejection must transmit zero wire frames, got {:?}",
            rec.permission_responses()
        );
    }

    #[test]
    fn corrupt_permission_request_with_unrelated_id_poisons_in_flight_and_tracked_permissions() {
        use std::time::Instant;

        for while_in_flight in [true, false] {
            let (send_corrupt_tx, send_corrupt_rx) = std::sync::mpsc::channel();
            let (corrupt_before_respond_tx, corrupt_before_respond_rx) = std::sync::mpsc::channel();
            let (update_processed_tx, update_processed_rx) = std::sync::mpsc::channel();

            let (mut transport, server) = spawn_fake_server(move |s| {
                s.handle_standard_initialize();
                s.handle_standard_session_new(TEST_SESSION_ID);
                let _p = s.expect_method("session/prompt");
                s.send_permission_request(
                    json!("1"),
                    TEST_SESSION_ID,
                    "A",
                    standard_permission_options(),
                );
                let corrupt_frame = json!({
                    "jsonrpc": "2.0",
                    "id": "corrupt-99",
                    "method": "session/request_permission",
                    "params": {
                        "sessionId": TEST_SESSION_ID,
                        "toolCall": "invalid-tool-call-shape",
                        "options": []
                    }
                });
                if !while_in_flight {
                    // Corrupt request arrives while `"1"` for `"A"` is still in `tracked_permissions`.
                    send_corrupt_rx.recv_timeout(TIMEOUT).unwrap();
                    s.send_json(&corrupt_frame);
                    while s.read_frame().is_some() {}
                    return;
                }
                let answer = s.read_frame().expect("permission reply for \"1\"");
                assert_eq!(answer["id"], json!("1"));
                // Corrupt request with unrelated id `"corrupt-99"` arrives while `"1"` for `"A"` is in flight.
                s.send_json(&corrupt_frame);
                s.send_update(
                    TEST_SESSION_ID,
                    json!({
                        "sessionUpdate": "tool_call_update",
                        "toolCallId": "A",
                        "status": "completed"
                    }),
                    None,
                );
                while s.read_frame().is_some() {}
            });
            if while_in_flight {
                transport.notify_after_handled_frames(5, update_processed_tx);
            } else {
                transport.notify_after_handled_frames(4, corrupt_before_respond_tx);
            }

            let session = AcpSession::launch_with_transport(
                launch_cfg(),
                binding_seed(),
                transport,
                None,
                TIMEOUT,
            )
            .unwrap();
            let _h = session
                .start_turn(TurnRequest::new(session.binding(), "R").unwrap(), "x")
                .unwrap();
            let req = session.wait_for_pending_permission(TIMEOUT).unwrap();
            assert_eq!(req.request_id, "1");
            let response = PendingPermission::new(req.clone())
                .unwrap()
                .decide(&req, PermissionDecision::AllowOnce)
                .unwrap();

            if !while_in_flight {
                send_corrupt_tx.send(()).unwrap();
                corrupt_before_respond_rx.recv_timeout(TIMEOUT).unwrap();
                {
                    let guard = session.conn.state.0.lock().unwrap();
                    assert!(guard.protocol_integrity_fence);
                    assert!(
                        guard.tracked_permissions[0].ambiguous_collision,
                        "corrupt permission request must poison tracked_permissions entries"
                    );
                }
                assert!(
                    session.pending_interactive_permissions().is_empty(),
                    "corrupt permission request must hide tracked permissions from pending_interactive_permissions()"
                );
                assert!(
                    session.pending_permissions().is_empty(),
                    "corrupt permission request must hide tracked permissions from pending_permissions()"
                );
                let outcome = session.respond(response, TIMEOUT);
                assert!(
                    matches!(
                        outcome,
                        TurnDeliveryOutcome::Rejected { ref reason } if reason.contains("ambiguous")
                    ),
                    "pre-dispatch corrupt permission request must reject respond() with zero wire frames, got {outcome:?}"
                );
                assert_eq!(
                    session.observe(session.binding(), TIMEOUT),
                    Ok(AdapterReadiness::Unknown)
                );

                let rec = server.recorder.clone();
                drop(session);
                server.join();
                assert!(
                    rec.permission_responses().is_empty(),
                    "pre-dispatch corrupt permission rejection must transmit zero wire frames, got {:?}",
                    rec.permission_responses()
                );
                continue;
            }

            let rpc_id = RpcId::String("1".to_owned());
            let gate = arm_after_full_line_before_arm_gate(session.conn.conn_id, rpc_id.clone());
            let (outcome, exit_elapsed) = thread::scope(|scope| {
                let replied = scope.spawn(|| session.respond(response, TIMEOUT));
                assert!(gate.wait_until_paused(TIMEOUT));
                update_processed_rx.recv_timeout(TIMEOUT).unwrap();
                {
                    let guard = session.conn.state.0.lock().unwrap();
                    assert!(guard.protocol_integrity_fence);
                    assert!(
                        guard
                            .in_flight_permissions
                            .get(&rpc_id)
                            .is_some_and(|inf| inf.ambiguous_collision && !inf.confirmed),
                        "corrupt session/request_permission (while_in_flight={while_in_flight}) must poison in_flight \"1\" and block tool_call_update(\"A\", \"completed\")"
                    );
                }
                let t0 = Instant::now();
                gate.release();
                (replied.join().unwrap(), t0.elapsed())
            });

            assert!(
                matches!(
                    outcome,
                    TurnDeliveryOutcome::OutcomeUnknown {
                        ref stage,
                        ref message,
                    } if stage == "session/request_permission" && message.contains("ambiguous")
                ),
                "corrupt permission request with unrelated id (while_in_flight={while_in_flight}) must force OutcomeUnknown (NOT Accepted), got {outcome:?}"
            );
            assert!(
                exit_elapsed < Duration::from_millis(500),
                "corrupt permission poisoning must exit respond() promptly (elapsed={exit_elapsed:?})"
            );
            assert_eq!(
                session.observe(session.binding(), TIMEOUT),
                Ok(AdapterReadiness::Unknown)
            );

            let rec = server.recorder.clone();
            drop(session);
            server.join();
            assert_eq!(rec.permission_responses().len(), 1);
        }
    }
}

#[test]
fn jarvis_preflight_identical_rpc_id_does_not_transmit() {
    let (send, resume) = std::sync::mpsc::channel();
    let (tx, rx) = std::sync::mpsc::channel();
    let (mut transport, server) = spawn_fake_server(move |s| {
        s.handle_standard_initialize();
        s.handle_standard_session_new(TEST_SESSION_ID);
        s.expect_method("session/prompt");
        s.send_permission_request(
            json!("same"),
            TEST_SESSION_ID,
            "A",
            standard_permission_options(),
        );
        resume.recv_timeout(TIMEOUT).unwrap();
        s.send_permission_request(
            json!("same"),
            TEST_SESSION_ID,
            "B",
            standard_permission_options(),
        );
        while s.read_frame().is_some() {}
    });
    transport.notify_after_handled_frames(4, tx);
    let session =
        AcpSession::launch_with_transport(launch_cfg(), binding_seed(), transport, None, TIMEOUT)
            .unwrap();
    let _h = session
        .start_turn(
            TurnRequest::new(session.binding(), "one-turn").unwrap(),
            "x",
        )
        .unwrap();
    let req = session.wait_for_pending_permission(TIMEOUT).unwrap();
    let decision = PendingPermission::new(req.clone())
        .unwrap()
        .decide(&req, PermissionDecision::AllowOnce)
        .unwrap();
    send.send(()).unwrap();
    rx.recv_timeout(TIMEOUT).unwrap();
    assert!(
        session
            .conn
            .state
            .0
            .lock()
            .unwrap()
            .protocol_integrity_fence
    );
    let pending = session.pending_interactive_permissions();
    let reply = session.respond(decision, Duration::from_millis(500));
    let rec = server.recorder.clone();
    drop(session);
    server.join();
    let frames = rec.permission_responses();
    assert!(
        frames.is_empty()
            && pending.is_empty()
            && matches!(reply, TurnDeliveryOutcome::Rejected { .. }),
        "visible={} reply={reply:?} frames={frames:?}",
        pending.len()
    );
}

#[test]
fn jarvis_rollover_last_retained() {
    jarvis_rollover_case(4095);
}

#[test]
fn jarvis_rollover_first_evicted() {
    jarvis_rollover_case(4096);
}

fn jarvis_rollover_case(n: usize) {
    let (tx, rx) = std::sync::mpsc::channel();
    let (mut transport, server) = spawn_fake_server(move |s| {
        s.handle_standard_initialize();
        s.handle_standard_session_new(TEST_SESSION_ID);
        s.expect_method("session/prompt");
        for i in 0..4096 {
            let t = format!("tool-{i}");
            s.send_permission_request(
                json!(format!("req-{i}")),
                TEST_SESSION_ID,
                &t,
                standard_permission_options(),
            );
            let reply = s.read_frame().expect("deny");
            assert_eq!(reply["id"], format!("req-{i}"));
            s.send_update(
                TEST_SESSION_ID,
                json!({"sessionUpdate":"tool_call_update","toolCallId":t,"status":"completed"}),
                None,
            );
        }
        if n == 4096 {
            // Leave this unrelated request outstanding if it is admitted.
            s.send_permission_request(
                json!("spill"),
                TEST_SESSION_ID,
                "spill",
                standard_permission_options(),
            );
        }
        s.send_permission_request(
            json!("req-0"),
            TEST_SESSION_ID,
            "replacement",
            standard_permission_options(),
        );
        if let Some(f) = s.read_frame() {
            assert_eq!(f["id"], "req-0");
            s.send_update(
                TEST_SESSION_ID,
                json!({"sessionUpdate":"tool_call_update","toolCallId":"replacement","status":"completed"}),
                None,
            );
        }
        while s.read_frame().is_some() {}
    });
    transport.notify_after_handled_frames(3 + 2 * 4096 + usize::from(n == 4096), tx);
    let session =
        AcpSession::launch_with_transport(launch_cfg(), binding_seed(), transport, None, TIMEOUT)
            .unwrap();
    let _h = session
        .start_turn(
            TurnRequest::new(session.binding(), "one-turn").unwrap(),
            "x",
        )
        .unwrap();
    let mut stale = None;
    for i in 0..4096 {
        let req = session.wait_for_pending_permission(TIMEOUT).unwrap();
        assert_eq!(req.request_id, format!("req-{i}"));
        let make = |d| {
            PendingPermission::new(req.clone())
                .unwrap()
                .decide(&req, d)
                .unwrap()
        };
        if i == 0 {
            stale = Some(make(PermissionDecision::AllowOnce));
        }
        let res = session.respond(make(PermissionDecision::Deny), TIMEOUT);
        assert!(res.is_accepted(), "at {i}: {res:?}");
    }
    rx.recv_timeout(TIMEOUT).unwrap();
    let pending = session.pending_interactive_permissions();
    assert!(
        pending.is_empty(),
        "even the 4097th distinct key must be refused"
    );
    {
        let state = session.conn.state.0.lock().unwrap();
        assert!(state.protocol_integrity_fence);
        assert_eq!(state.seen_public_permission_keys.len(), 4096);
        assert!(
            state
                .seen_public_permission_keys
                .contains(&("one-turn".to_string(), "req-0".to_string()))
        );
        assert!(
            state
                .seen_public_permission_keys
                .contains(&("one-turn".to_string(), "req-4095".to_string()))
        );
        assert!(
            state
                .tracker
                .as_ref()
                .unwrap()
                .pending_permissions()
                .is_empty()
        );
        assert!(state.tracked_permissions.is_empty());
    }
    let next = pending
        .iter()
        .map(|p| p.tool_call_id.clone())
        .collect::<Vec<_>>();
    let stale_result = session.respond(stale.unwrap(), TIMEOUT);
    let rec = server.recorder.clone();
    drop(session);
    server.join();
    let frames = rec.permission_responses();
    let count = frames.len();
    let last = frames.last();
    assert!(
        count == 4096 && !stale_result.is_accepted() && !next.iter().any(|t| t == "replacement"),
        "n={n} next={next:?} count={count} last={last:?} stale_result={stale_result:?}"
    );
}

#[test]
fn jarvis_post_cancel_third_same_id() {
    use crate::session::test_hooks::arm_after_full_line_before_arm_gate;
    use ferrohost_antigravity_acp_protocol::RpcId;
    let (send, resume) = std::sync::mpsc::channel();
    let (tx, rx) = std::sync::mpsc::channel();
    let (tx2, rx2) = std::sync::mpsc::channel();
    let (mut transport, server) = spawn_fake_server(move |s| {
        s.handle_standard_initialize();
        s.handle_standard_session_new(TEST_SESSION_ID);
        let p = s.expect_method("session/prompt");
        s.send_permission_request(
            json!("same"),
            TEST_SESSION_ID,
            "A",
            standard_permission_options(),
        );
        let reply = s.read_frame().unwrap();
        assert_eq!(reply["id"], "same");
        s.send_result(&p["id"], json!({"stopReason":"cancelled"}));
        s.send_permission_request(
            json!("same"),
            TEST_SESSION_ID,
            "B",
            standard_permission_options(),
        );
        resume.recv_timeout(TIMEOUT).unwrap();
        s.send_permission_request(
            json!("same"),
            TEST_SESSION_ID,
            "C",
            standard_permission_options(),
        );
        if let Some(f) = s.read_frame() {
            assert_eq!(f["id"], "same");
            s.send_update(
                TEST_SESSION_ID,
                json!({"sessionUpdate":"tool_call_update","toolCallId":"C","status":"completed"}),
                None,
            );
        }
        while s.read_frame().is_some() {}
    });
    transport.notify_after_handled_frames(5, tx);
    transport.notify_after_handled_frames(6, tx2);
    let session =
        AcpSession::launch_with_transport(launch_cfg(), binding_seed(), transport, None, TIMEOUT)
            .unwrap();
    let _h = session
        .start_turn(
            TurnRequest::new(session.binding(), "one-turn").unwrap(),
            "x",
        )
        .unwrap();
    let req = session.wait_for_pending_permission(TIMEOUT).unwrap();
    let decision = PendingPermission::new(req.clone())
        .unwrap()
        .decide(&req, PermissionDecision::Deny)
        .unwrap();
    let gate =
        arm_after_full_line_before_arm_gate(session.conn.conn_id, RpcId::String("same".into()));
    thread::scope(|scope| {
        let reply = scope.spawn(|| session.respond(decision, TIMEOUT));
        assert!(gate.wait_until_paused(TIMEOUT));
        rx.recv_timeout(TIMEOUT).unwrap();
        assert!(
            session
                .conn
                .state
                .0
                .lock()
                .unwrap()
                .protocol_integrity_fence
        );
        assert!(session.pending_interactive_permissions().is_empty());
        gate.release();
        assert!(reply.join().unwrap().is_outcome_unknown());
    });
    send.send(()).unwrap();
    rx2.recv_timeout(TIMEOUT).unwrap();
    let pending = session.pending_interactive_permissions();
    let next = pending.first().map(|p| p.tool_call_id.clone());
    let outcome = pending.first().map(|p| {
        let d = PendingPermission::new(p.request.clone())
            .unwrap()
            .decide(&p.request, PermissionDecision::AllowOnce)
            .unwrap();
        session.respond(d, Duration::from_millis(500))
    });
    let rec = server.recorder.clone();
    drop(session);
    server.join();
    let frames = rec.permission_responses();
    assert!(
        frames.len() == 1 && pending.is_empty(),
        "next={next:?} outcome={outcome:?} frames={frames:?}"
    );
}

mod acp_receive_ordering_3b_tests {
    use std::io;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Condvar, Mutex};
    use std::thread;
    use std::time::{Duration, Instant};

    use ferrohost_antigravity_acp_protocol::{AcpProtocolError, MAX_FRAME_BYTES, RpcId};
    use ferrohost_contracts::interactive::{
        PendingPermission, PermissionDecision, PermissionRespondResult, PermissionResponder,
        PermissionWriteDisposition, SessionObserver, TurnRequest,
    };
    use ferrohost_contracts::{AdapterReadiness, TurnDeliveryOutcome};
    use serde_json::json;

    use super::{
        TIMEOUT, binding_seed, launch_cfg, standard_initialize_result, standard_permission_options,
    };
    use crate::error::AcpClientError;
    use crate::fake_server::{
        FakeProcessControl, PipeReader, TEST_SESSION_ID, carbon_config_options,
        pipe_pair_with_waiter, spawn_fake_server,
    };
    use crate::process::{
        AcpProcessControl, AcpReadWaiter, AcpTransport, NonBlockingAcpReader, TryReadStatus,
    };
    use crate::session::AcpSession;
    use crate::session::test_hooks::{
        arm_after_full_line_before_arm_gate, arm_after_nonblocking_try_read_gate,
        arm_after_promote_before_wait_gate, arm_before_publish_io_epoch_gate,
        arm_reader_before_state_lock_gate, arm_reader_before_wait_readable_gate,
    };

    #[derive(Clone, Copy, Debug)]
    enum OrderingEvent {
        Tool,
        Chunk,
        EndTurn,
    }

    impl OrderingEvent {
        fn decision(self) -> PermissionDecision {
            match self {
                Self::Tool | Self::EndTurn => PermissionDecision::AllowOnce,
                Self::Chunk => PermissionDecision::Deny,
            }
        }

        fn needle(self) -> &'static str {
            match self {
                Self::Tool => "tool_call_update",
                Self::Chunk => "agent_message_chunk",
                Self::EndTurn => "end_turn",
            }
        }

        fn send(self, s: &mut crate::fake_server::ServerConn, prompt_id: &serde_json::Value) {
            match self {
                Self::Tool => s.send_update(
                    TEST_SESSION_ID,
                    json!({
                        "sessionUpdate": "tool_call_update",
                        "toolCallId": "T",
                        "status": "in_progress"
                    }),
                    None,
                ),
                Self::Chunk => s.send_update(
                    TEST_SESSION_ID,
                    json!({
                        "sessionUpdate": "agent_message_chunk",
                        "content": { "type": "text", "text": "a" }
                    }),
                    None,
                ),
                Self::EndTurn => s.send_result(prompt_id, json!({ "stopReason": "end_turn" })),
            }
        }
    }

    struct DelayLfWriter {
        inner: Box<dyn io::Write + Send>,
        waiting_for_lf: bool,
        entered: std::sync::mpsc::Sender<()>,
        release: std::sync::mpsc::Receiver<()>,
    }

    impl io::Write for DelayLfWriter {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            if self.waiting_for_lf {
                self.waiting_for_lf = false;
                self.entered.send(()).unwrap();
                self.release.recv_timeout(TIMEOUT).unwrap();
                return self.inner.write(buf);
            }
            let text = String::from_utf8_lossy(buf);
            if text.contains("optionId") && buf.ends_with(b"\n") && buf.len() > 1 {
                self.waiting_for_lf = true;
                return self.inner.write(&buf[..buf.len() - 1]);
            }
            self.inner.write(buf)
        }

        fn flush(&mut self) -> io::Result<()> {
            self.inner.flush()
        }
    }

    /// Schedule S1: `try_read` returns pre-LF event bytes and `reader_loop` is preempted BEFORE
    /// tagging them with `publish_seq` while the writer writes `\n` (`W`) and attempts `P`.
    /// Because `reader_loop` holds `io_epoch` across `try_read` + queue tagging, `P` MUST wait
    /// until `reader_loop` tags those bytes at `seq = 0`, failing closed in BOTH `SessionState`
    /// lock orders with zero replay.
    fn run_s1_case(event: OrderingEvent, reader_wins_state_lock: bool) {
        let (pre_lf_tx, pre_lf_rx) = std::sync::mpsc::channel();
        let (release_lf_tx, release_lf_rx) = std::sync::mpsc::channel();
        let (server_got_p_tx, server_got_p_rx) = std::sync::mpsc::channel();
        let (handled_tx, handled_rx) = std::sync::mpsc::channel();

        let (mut transport, server) = spawn_fake_server(move |s| {
            s.disable_permission_publish_sync();
            s.handle_standard_initialize();
            s.handle_standard_session_new(TEST_SESSION_ID);
            let p = s.expect_method("session/prompt");
            s.send_permission_request(
                json!("P"),
                TEST_SESSION_ID,
                "T",
                standard_permission_options(),
            );
            pre_lf_rx.recv_timeout(TIMEOUT).unwrap();
            event.send(s, &p["id"]);
            let reply = s.read_frame().expect("permission reply P");
            assert_eq!(reply["id"], json!("P"));
            server_got_p_tx.send(()).unwrap();
            while s.read_frame().is_some() {}
        });
        assert!(transport.is_nonblocking());
        transport.notify_after_handled_frames(4, handled_tx);
        transport.writer = Box::new(DelayLfWriter {
            inner: transport.writer,
            waiting_for_lf: false,
            entered: pre_lf_tx,
            release: release_lf_rx,
        });

        let session = AcpSession::launch_with_transport(
            launch_cfg(),
            binding_seed(),
            transport,
            None,
            TIMEOUT,
        )
        .unwrap();
        let _h = session
            .start_turn(TurnRequest::new(session.binding(), "R").unwrap(), "x")
            .unwrap();
        let req = session.wait_for_pending_permission(TIMEOUT).unwrap();
        let response = PendingPermission::new(req.clone())
            .unwrap()
            .decide(&req, event.decision())
            .unwrap();

        let rpc_id = RpcId::String("P".to_owned());
        let try_read_gate =
            arm_after_nonblocking_try_read_gate(session.conn.conn_id, Some(event.needle()));
        let publish_epoch_gate = arm_before_publish_io_epoch_gate(session.conn.conn_id);
        let reader_state_gate = arm_reader_before_state_lock_gate(session.conn.conn_id);
        let writer_after_write_gate =
            arm_after_full_line_before_arm_gate(session.conn.conn_id, rpc_id.clone());
        let after_promote_gate = (!reader_wins_state_lock)
            .then(|| arm_after_promote_before_wait_gate(session.conn.conn_id, rpc_id.clone()));

        let respond_timeout = if matches!(event, OrderingEvent::EndTurn) {
            TIMEOUT
        } else {
            Duration::from_millis(300)
        };
        let (outcome, settle_elapsed) = thread::scope(|scope| {
            let replied = scope.spawn(|| session.respond(response, respond_timeout));
            // 1. Reader receives pre-LF event via `try_read` and pauses WHILE HOLDING `io_epoch`.
            assert!(try_read_gate.wait_until_paused(TIMEOUT));
            assert!(server.recorder.permission_responses().is_empty());

            // 2. Release `\n`: writer finishes `W`, server receives `"P"`, writer reaches `P`.
            release_lf_tx.send(()).unwrap();
            server_got_p_rx.recv_timeout(TIMEOUT).unwrap();
            assert!(publish_epoch_gate.wait_until_paused(TIMEOUT));
            // Release `publish_epoch_gate` so writer attempts `io_epoch.lock()` (blocked on reader).
            publish_epoch_gate.release();

            // 3. Release `try_read_gate`: reader tags bytes at seq=0 and releases `io_epoch`,
            //    pausing before `SessionState`; writer then acquires `io_epoch` and publishes seq=1.
            try_read_gate.release();
            assert!(reader_state_gate.wait_until_paused(TIMEOUT));
            assert!(writer_after_write_gate.wait_until_paused(TIMEOUT));

            let started = if reader_wins_state_lock {
                reader_state_gate.release();
                handled_rx.recv_timeout(TIMEOUT).unwrap();
                let t0 = Instant::now();
                writer_after_write_gate.release();
                t0
            } else {
                let after_promote = after_promote_gate.as_ref().unwrap();
                writer_after_write_gate.release();
                assert!(
                    after_promote.wait_until_paused(TIMEOUT),
                    "responder must pause after promotion before entering wait loop"
                );
                {
                    let (lock, _) = &*session.conn.state;
                    let guard = lock.lock().unwrap();
                    assert!(guard.transmitting_permission.is_none());
                    assert!(
                        guard.in_flight_permissions.contains_key(&rpc_id),
                        "promoted permission must remain present while responder is parked before wait loop"
                    );
                }
                reader_state_gate.release();
                handled_rx.recv_timeout(TIMEOUT).unwrap();
                {
                    let (lock, _) = &*session.conn.state;
                    let guard = lock.lock().unwrap();
                    let in_flight = guard.in_flight_permissions.get(&rpc_id).expect(
                        "in-flight permission entry must still be present before wait loop",
                    );
                    assert!(
                        !in_flight.confirmed,
                        "S1 pre-LF event ({event:?}) must NOT confirm in-flight permission"
                    );
                    if matches!(event, OrderingEvent::EndTurn) {
                        assert!(
                            in_flight.settled_before_write,
                            "S1 pre-LF EndTurn must latch settled_before_write"
                        );
                    }
                }
                let t0 = Instant::now();
                after_promote.release();
                t0
            };
            (replied.join().unwrap(), started.elapsed())
        });

        let rec = server.recorder.clone();
        drop(session);
        server.join();
        assert_eq!(
            rec.permission_responses().len(),
            1,
            "S1 must transmit once with zero replay"
        );
        assert!(
            outcome.is_outcome_unknown(),
            "S1 ({event:?}, reader_wins_state_lock={reader_wins_state_lock}) must fail closed, got {outcome:?}"
        );
        if matches!(event, OrderingEvent::EndTurn) {
            assert!(
                settle_elapsed < Duration::from_millis(500),
                "S1 EndTurn must exit promptly (elapsed={settle_elapsed:?})"
            );
        }
    }

    #[test]
    fn jarvis_fill_tool() {
        run_s1_case(OrderingEvent::Tool, true);
        run_s1_case(OrderingEvent::Tool, false);
    }

    #[test]
    fn jarvis_fill_chunk() {
        run_s1_case(OrderingEvent::Chunk, true);
        run_s1_case(OrderingEvent::Chunk, false);
    }

    #[test]
    fn jarvis_fill_end() {
        run_s1_case(OrderingEvent::EndTurn, true);
        run_s1_case(OrderingEvent::EndTurn, false);
    }

    /// Schedule S2: `reader_loop` is genuinely parked inside `wait_readable()` when a pre-`W`
    /// frame enters stdout; `P` drains it at old `seq = 0` and calls `waiter.wake()`, unblocking
    /// `reader_loop` directly out of `wait_readable()`.
    #[test]
    fn s2_parked_wait_readable_drained_and_woken_by_publish_fails_closed() {
        struct ParkOnThirdWaitWaiter {
            inner: Arc<dyn AcpReadWaiter>,
            park_enabled: AtomicBool,
            parked_tx: Mutex<Option<std::sync::mpsc::Sender<()>>>,
            wake_state: (Mutex<bool>, Condvar),
        }

        impl AcpReadWaiter for ParkOnThirdWaitWaiter {
            fn wait_readable(&self) -> io::Result<()> {
                if self.park_enabled.swap(false, Ordering::AcqRel) {
                    if let Some(tx) = self.parked_tx.lock().unwrap().take() {
                        let _ = tx.send(());
                    }
                    let (lock, cvar) = &self.wake_state;
                    let mut woken = lock.lock().unwrap();
                    while !*woken {
                        woken = cvar.wait(woken).unwrap();
                    }
                    *woken = false;
                    return Ok(());
                }
                self.inner.wait_readable()
            }

            fn wake(&self) {
                {
                    let (lock, cvar) = &self.wake_state;
                    let mut woken = lock.lock().unwrap();
                    *woken = true;
                    cvar.notify_all();
                }
                self.inner.wake();
            }

            fn retire(&self) {
                self.wake();
                self.inner.retire();
            }
        }

        for event in [OrderingEvent::Tool, OrderingEvent::EndTurn] {
            let (c2s_reader, c2s_writer) = crate::fake_server::pipe_pair();
            let (s2c_reader, s2c_inner_waiter, mut s2c_writer) = pipe_pair_with_waiter();
            let control = Arc::new(FakeProcessControl::new());

            let (send_pre_w_tx, send_pre_w_rx) = std::sync::mpsc::channel();
            let (pre_w_sent_tx, pre_w_sent_rx) = std::sync::mpsc::channel();
            let (parked_tx, parked_rx) = std::sync::mpsc::channel();
            let (perm_seen_tx, perm_seen_rx) = std::sync::mpsc::channel();

            let waiter = Arc::new(ParkOnThirdWaitWaiter {
                inner: s2c_inner_waiter,
                park_enabled: AtomicBool::new(false),
                parked_tx: Mutex::new(Some(parked_tx)),
                wake_state: (Mutex::new(false), Condvar::new()),
            });
            let waiter_handle = Arc::clone(&waiter);

            let sent_replies = Arc::new(Mutex::new(Vec::<serde_json::Value>::new()));
            let sent_replies_server = Arc::clone(&sent_replies);
            let server_thread = thread::spawn(move || {
                use std::io::{BufReader, Write};
                let mut reader = BufReader::new(c2s_reader);
                let send = |w: &mut crate::fake_server::PipeWriter, val: &serde_json::Value| {
                    let mut line = val.to_string();
                    line.push('\n');
                    let _ = w.write_all(line.as_bytes());
                    let _ = w.flush();
                };
                let read = |r: &mut BufReader<PipeReader>| -> Option<serde_json::Value> {
                    let line = crate::process::read_acp_frame_line(r).unwrap()?;
                    Some(serde_json::from_str(&line).unwrap())
                };

                let init = read(&mut reader).unwrap();
                send(
                    &mut s2c_writer,
                    &json!({ "jsonrpc": "2.0", "id": init["id"], "result": standard_initialize_result() }),
                );
                let new_req = read(&mut reader).unwrap();
                send(
                    &mut s2c_writer,
                    &json!({
                        "jsonrpc": "2.0",
                        "id": new_req["id"],
                        "result": {
                            "sessionId": TEST_SESSION_ID,
                            "configOptions": carbon_config_options(),
                        }
                    }),
                );
                let prompt = read(&mut reader).unwrap();
                send(
                    &mut s2c_writer,
                    &json!({
                        "jsonrpc": "2.0",
                        "id": "P",
                        "method": "session/request_permission",
                        "params": {
                            "sessionId": TEST_SESSION_ID,
                            "toolCall": {
                                "toolCallId": "T",
                                "title": "Run tool",
                                "kind": "execute",
                                "status": "pending"
                            },
                            "options": standard_permission_options(),
                        }
                    }),
                );

                // Wait until `reader_loop` is genuinely parked inside `wait_readable()`.
                send_pre_w_rx.recv_timeout(TIMEOUT).unwrap();
                let ev = match event {
                    OrderingEvent::Tool => json!({
                        "jsonrpc": "2.0",
                        "method": "session/update",
                        "params": {
                            "sessionId": TEST_SESSION_ID,
                            "update": {
                                "sessionUpdate": "tool_call_update",
                                "toolCallId": "T",
                                "status": "in_progress"
                            }
                        }
                    }),
                    OrderingEvent::EndTurn => json!({
                        "jsonrpc": "2.0",
                        "id": prompt["id"],
                        "result": { "stopReason": "end_turn" }
                    }),
                    OrderingEvent::Chunk => unreachable!(),
                };
                send(&mut s2c_writer, &ev);
                pre_w_sent_tx.send(()).unwrap();

                while let Some(frame) = read(&mut reader) {
                    if frame.get("result").is_some() {
                        sent_replies_server.lock().unwrap().push(frame);
                    }
                }
            });

            let mut transport = AcpTransport::new_nonblocking(
                Box::new(s2c_reader),
                waiter,
                Box::new(c2s_writer),
                control as Arc<dyn AcpProcessControl>,
            );
            assert!(transport.is_nonblocking());
            transport.notify_after_handled_frames(3, perm_seen_tx);

            let session = AcpSession::launch_with_transport(
                launch_cfg(),
                binding_seed(),
                transport,
                None,
                TIMEOUT,
            )
            .unwrap();
            // Arm the next `wait_readable()` park strictly BEFORE `start_turn` so `reader_loop`
            // cannot handle frame #3 and enter `wait_readable()` before the gate is armed.
            let wait_gate = arm_reader_before_wait_readable_gate(session.conn.conn_id, 3);
            let _h = session
                .start_turn(TurnRequest::new(session.binding(), "R").unwrap(), "x")
                .unwrap();

            perm_seen_rx.recv_timeout(TIMEOUT).unwrap();
            assert!(wait_gate.wait_until_paused(TIMEOUT));
            waiter_handle.park_enabled.store(true, Ordering::Release);
            wait_gate.release();

            // Wait until `reader_loop` is genuinely blocked inside `wait_readable()`.
            parked_rx.recv_timeout(TIMEOUT).unwrap();

            // Server writes pre-`W` unread frame into stdout while `reader_loop` is parked.
            send_pre_w_tx.send(()).unwrap();
            pre_w_sent_rx.recv_timeout(TIMEOUT).unwrap();

            let req = session.wait_for_pending_permission(TIMEOUT).unwrap();
            let response = PendingPermission::new(req.clone())
                .unwrap()
                .decide(&req, event.decision())
                .unwrap();

            let t0 = Instant::now();
            let respond_timeout = if matches!(event, OrderingEvent::EndTurn) {
                TIMEOUT
            } else {
                Duration::from_millis(120)
            };
            let outcome = session.respond(response, respond_timeout);
            let elapsed = t0.elapsed();

            drop(session);
            server_thread.join().unwrap();

            assert_eq!(sent_replies.lock().unwrap().len(), 1);
            assert!(
                outcome.is_outcome_unknown(),
                "S2 ({event:?}) must fail closed, got {outcome:?}"
            );
            if matches!(event, OrderingEvent::EndTurn) {
                assert!(
                    elapsed < Duration::from_millis(500),
                    "S2 EndTurn must wake parked reader and exit promptly (elapsed={elapsed:?})"
                );
            }
        }
    }

    /// Schedule S3 (`EWPR`): pre-`W` unread frame enters stdout before `W`, `P` drains it out of
    /// the pipe at `seq = 0` leaving the pipe empty and latches `waiter.wake()`, then `reader_loop`
    /// enters `wait_readable()` on the empty pipe and processes the drained frame at `seq = 0`.
    #[test]
    fn s3_ewpr_pre_write_unread_frame_drained_by_publish_fails_closed_all_events() {
        for event in [
            OrderingEvent::Tool,
            OrderingEvent::Chunk,
            OrderingEvent::EndTurn,
        ] {
            let (send_e_tx, send_e_rx) = std::sync::mpsc::channel();
            let (e_sent_tx, e_sent_rx) = std::sync::mpsc::channel();
            let (handled_tx, handled_rx) = std::sync::mpsc::channel();

            let (mut transport, server) = spawn_fake_server(move |s| {
                s.disable_permission_publish_sync();
                s.handle_standard_initialize();
                s.handle_standard_session_new(TEST_SESSION_ID);
                let p = s.expect_method("session/prompt");
                s.send_permission_request(
                    json!("P"),
                    TEST_SESSION_ID,
                    "T",
                    standard_permission_options(),
                );
                send_e_rx.recv_timeout(TIMEOUT).unwrap();
                event.send(s, &p["id"]);
                e_sent_tx.send(()).unwrap();
                while s.read_frame().is_some() {}
            });
            assert!(transport.is_nonblocking());
            transport.notify_after_handled_frames(4, handled_tx);

            let session = AcpSession::launch_with_transport(
                launch_cfg(),
                binding_seed(),
                transport,
                None,
                TIMEOUT,
            )
            .unwrap();
            let wait_gate = arm_reader_before_wait_readable_gate(session.conn.conn_id, 3);
            let _h = session
                .start_turn(TurnRequest::new(session.binding(), "R").unwrap(), "x")
                .unwrap();
            let req = session.wait_for_pending_permission(TIMEOUT).unwrap();
            assert!(wait_gate.wait_until_paused(TIMEOUT));

            // E happens BEFORE W while reader is paused right before `wait_readable()`.
            send_e_tx.send(()).unwrap();
            e_sent_rx.recv_timeout(TIMEOUT).unwrap();

            let response = PendingPermission::new(req.clone())
                .unwrap()
                .decide(&req, event.decision())
                .unwrap();
            let rpc_id = RpcId::String("P".to_owned());
            let writer_gate =
                arm_after_full_line_before_arm_gate(session.conn.conn_id, rpc_id.clone());

            let respond_timeout = if matches!(event, OrderingEvent::EndTurn) {
                TIMEOUT
            } else {
                Duration::from_millis(120)
            };
            let (outcome, elapsed) = thread::scope(|scope| {
                let replied = scope.spawn(|| session.respond(response, respond_timeout));
                // W + P complete: P drained E at seq=0 leaving the pipe EMPTY and latched wake!
                assert!(writer_gate.wait_until_paused(TIMEOUT));
                let t0 = Instant::now();
                writer_gate.release();
                wait_gate.release();
                // Reader MUST wake from `wait_readable()` on the empty pipe and handle frame #4!
                handled_rx.recv_timeout(TIMEOUT).unwrap();
                (replied.join().unwrap(), t0.elapsed())
            });

            let rec = server.recorder.clone();
            drop(session);
            server.join();
            assert_eq!(rec.permission_responses().len(), 1);
            assert!(
                outcome.is_outcome_unknown(),
                "S3 EWPR ({event:?}) must fail closed, got {outcome:?}"
            );
            if matches!(event, OrderingEvent::EndTurn) {
                assert!(
                    elapsed < Duration::from_millis(500),
                    "S3 EWPR EndTurn must exit promptly (elapsed={elapsed:?})"
                );
            }
        }
    }

    /// Schedule S4 (`EWRP`): E enters stdout before W, W completes, R reads E at seq=0 BEFORE P
    /// acquires `io_epoch`, then P publishes seq=1.
    #[test]
    fn s4_ewrp_pre_write_read_before_publish_epoch_fails_closed_all_events() {
        for event in [
            OrderingEvent::Tool,
            OrderingEvent::Chunk,
            OrderingEvent::EndTurn,
        ] {
            let (send_e_tx, send_e_rx) = std::sync::mpsc::channel();
            let (e_sent_tx, e_sent_rx) = std::sync::mpsc::channel();
            let (handled_tx, handled_rx) = std::sync::mpsc::channel();

            let (mut transport, server) = spawn_fake_server(move |s| {
                s.disable_permission_publish_sync();
                s.handle_standard_initialize();
                s.handle_standard_session_new(TEST_SESSION_ID);
                let p = s.expect_method("session/prompt");
                s.send_permission_request(
                    json!("P"),
                    TEST_SESSION_ID,
                    "T",
                    standard_permission_options(),
                );
                send_e_rx.recv_timeout(TIMEOUT).unwrap();
                event.send(s, &p["id"]);
                e_sent_tx.send(()).unwrap();
                while s.read_frame().is_some() {}
            });
            assert!(transport.is_nonblocking());
            transport.notify_after_handled_frames(4, handled_tx);

            let session = AcpSession::launch_with_transport(
                launch_cfg(),
                binding_seed(),
                transport,
                None,
                TIMEOUT,
            )
            .unwrap();
            let wait_gate = arm_reader_before_wait_readable_gate(session.conn.conn_id, 3);
            let _h = session
                .start_turn(TurnRequest::new(session.binding(), "R").unwrap(), "x")
                .unwrap();
            let req = session.wait_for_pending_permission(TIMEOUT).unwrap();
            assert!(wait_gate.wait_until_paused(TIMEOUT));

            // 1. E arrives before W.
            send_e_tx.send(()).unwrap();
            e_sent_rx.recv_timeout(TIMEOUT).unwrap();

            let response = PendingPermission::new(req.clone())
                .unwrap()
                .decide(&req, event.decision())
                .unwrap();
            let publish_gate = arm_before_publish_io_epoch_gate(session.conn.conn_id);
            let respond_timeout = if matches!(event, OrderingEvent::EndTurn) {
                TIMEOUT
            } else {
                Duration::from_millis(120)
            };

            let outcome = thread::scope(|scope| {
                let replied = scope.spawn(|| session.respond(response, respond_timeout));
                // 2. W completes, pausing strictly BEFORE P acquires `io_epoch`.
                assert!(publish_gate.wait_until_paused(TIMEOUT));
                // 3. R reads and handles E at seq=0 BEFORE P runs.
                wait_gate.release();
                handled_rx.recv_timeout(TIMEOUT).unwrap();
                // 4. P runs AFTER R.
                publish_gate.release();
                replied.join().unwrap()
            });

            let rec = server.recorder.clone();
            drop(session);
            server.join();
            assert_eq!(rec.permission_responses().len(), 1);
            assert!(
                outcome.is_outcome_unknown(),
                "S4 EWRP ({event:?}) must fail closed, got {outcome:?}"
            );
        }
    }

    /// Schedule S5 (`WERP` and `WEPR`): fast post-`W` server reply enters stdout before `P`
    /// observes an empty pipe. Local receive ordering cannot distinguish this from pre-`W`
    /// async evidence, so BOTH `WERP` and `WEPR` MUST fail closed conservatively to
    /// `OutcomeUnknown` with zero replay.
    #[test]
    fn s5_werp_and_wepr_fast_post_write_reply_before_publish_fails_closed_without_replay() {
        for is_wepr in [false, true] {
            for event in [OrderingEvent::Tool, OrderingEvent::EndTurn] {
                let (e_sent_tx, e_sent_rx) = std::sync::mpsc::channel();
                let (handled_tx, handled_rx) = std::sync::mpsc::channel();

                let (mut transport, server) = spawn_fake_server(move |s| {
                    s.disable_permission_publish_sync();
                    s.handle_standard_initialize();
                    s.handle_standard_session_new(TEST_SESSION_ID);
                    let p = s.expect_method("session/prompt");
                    s.send_permission_request(
                        json!("P"),
                        TEST_SESSION_ID,
                        "T",
                        standard_permission_options(),
                    );
                    // Wait for W, then immediately emit E BEFORE P executes!
                    let reply = s.read_frame().expect("permission reply P");
                    assert_eq!(reply["id"], json!("P"));
                    event.send(s, &p["id"]);
                    e_sent_tx.send(()).unwrap();
                    while s.read_frame().is_some() {}
                });
                assert!(transport.is_nonblocking());
                transport.notify_after_handled_frames(4, handled_tx);

                let session = AcpSession::launch_with_transport(
                    launch_cfg(),
                    binding_seed(),
                    transport,
                    None,
                    TIMEOUT,
                )
                .unwrap();
                let wait_gate = if is_wepr {
                    Some(arm_reader_before_wait_readable_gate(
                        session.conn.conn_id,
                        3,
                    ))
                } else {
                    None
                };
                let _h = session
                    .start_turn(TurnRequest::new(session.binding(), "R").unwrap(), "x")
                    .unwrap();
                let req = session.wait_for_pending_permission(TIMEOUT).unwrap();
                if let Some(gate) = &wait_gate {
                    assert!(gate.wait_until_paused(TIMEOUT));
                }

                let response = PendingPermission::new(req.clone())
                    .unwrap()
                    .decide(&req, event.decision())
                    .unwrap();
                let publish_gate = arm_before_publish_io_epoch_gate(session.conn.conn_id);
                let rpc_id = RpcId::String("P".to_owned());
                let writer_gate = if is_wepr {
                    Some(arm_after_full_line_before_arm_gate(
                        session.conn.conn_id,
                        rpc_id.clone(),
                    ))
                } else {
                    None
                };
                let respond_timeout = if matches!(event, OrderingEvent::EndTurn) {
                    TIMEOUT
                } else {
                    Duration::from_millis(120)
                };

                let outcome = thread::scope(|scope| {
                    let replied = scope.spawn(|| session.respond(response, respond_timeout));
                    // W completes and pauses before P; server receives W and emits E.
                    assert!(publish_gate.wait_until_paused(TIMEOUT));
                    e_sent_rx.recv_timeout(TIMEOUT).unwrap();
                    if is_wepr {
                        // WEPR: P runs FIRST (drains E at seq=0), THEN R pops E from queue.
                        publish_gate.release();
                        assert!(writer_gate.as_ref().unwrap().wait_until_paused(TIMEOUT));
                        writer_gate.as_ref().unwrap().release();
                        wait_gate.as_ref().unwrap().release();
                        handled_rx.recv_timeout(TIMEOUT).unwrap();
                    } else {
                        // WERP: R reads and handles E at seq=0 FIRST, THEN P runs.
                        handled_rx.recv_timeout(TIMEOUT).unwrap();
                        publish_gate.release();
                    }
                    replied.join().unwrap()
                });

                assert!(
                    session.pending_permissions().is_empty(),
                    "S5 (is_wepr={is_wepr}, {event:?}) must clear pending_permissions() to prevent blind retry"
                );
                assert!(
                    session.pending_interactive_permissions().is_empty(),
                    "S5 (is_wepr={is_wepr}, {event:?}) must clear pending_interactive_permissions()"
                );
                {
                    let guard = session.conn.state.0.lock().unwrap();
                    assert!(
                        guard
                            .tracker
                            .as_ref()
                            .unwrap()
                            .pending_permissions()
                            .contains_key(&rpc_id),
                        "S5 (is_wepr={is_wepr}, {event:?}) must keep `{rpc_id}` fenced in tracker.pending_permissions()"
                    );
                }
                assert_eq!(
                    session.observe(session.binding(), TIMEOUT),
                    Ok(AdapterReadiness::Busy),
                    "S5 (is_wepr={is_wepr}, {event:?}) must report AdapterReadiness::Busy while fenced"
                );
                match &outcome {
                    TurnDeliveryOutcome::OutcomeUnknown { stage, message } => {
                        assert_eq!(stage, "session/request_permission");
                        assert!(
                            !message.contains("before permission decision was transmitted"),
                            "S5 must not falsely claim non-transmission: {message}"
                        );
                        if matches!(event, OrderingEvent::EndTurn) {
                            assert!(
                                message.contains("written")
                                    && message.contains("restart")
                                    && message.contains("teardown"),
                                "S5 EndTurn message must report uncertainty and explicit recovery: {message}"
                            );
                        }
                    }
                    other => panic!(
                        "S5 (is_wepr={is_wepr}, {event:?}) must fail closed conservatively, got {other:?}"
                    ),
                }

                let rec = server.recorder.clone();
                drop(session);
                server.join();
                assert_eq!(rec.permission_responses().len(), 1);
            }
        }
    }

    /// Comprehensive Schedule S5 (`WERP` / `reader_first` and `WEPR` / `publication_first`) fence
    /// and explicit recovery test across BOTH `AllowOnce` and `Deny`:
    /// - Both schedules keep `tracker.pending_permissions()` fenced (`observe() == Busy`), clear
    ///   `pending_permissions()` / `pending_interactive_permissions()` (no blind retry), reject
    ///   follow-up turns without sending a second prompt on wire, and report accurate uncertainty
    ///   + restart/teardown recovery guidance.
    /// - Explicit safe recovery (`close_session` + exact `resume_with_transport` on exact
    ///   `session_id`) restores `ReadyIdle` and delivers the follow-up turn cleanly.
    #[test]
    fn s5_werp_and_wepr_end_turn_fences_follow_up_and_recovers_via_close_and_resume() {
        use crate::session::AcpResumeMode;
        use ferrohost_contracts::AttachOrResumeRequest;
        use ferrohost_contracts::interactive::TurnDelivery;

        for is_wepr in [false, true] {
            for decision in [PermissionDecision::AllowOnce, PermissionDecision::Deny] {
                let expected_option = match decision {
                    PermissionDecision::AllowOnce => "opt-allow-once",
                    PermissionDecision::Deny => "opt-deny-once",
                };
                let (e_sent_tx, e_sent_rx) = std::sync::mpsc::channel();
                let (handled_tx, handled_rx) = std::sync::mpsc::channel();

                let (mut transport, server) = spawn_fake_server(move |s| {
                    s.disable_permission_publish_sync();
                    s.handle_standard_initialize();
                    s.handle_standard_session_new(TEST_SESSION_ID);
                    let p = s.expect_method("session/prompt");
                    s.send_permission_request(
                        json!("P"),
                        TEST_SESSION_ID,
                        "T",
                        standard_permission_options(),
                    );
                    let reply = s.read_frame().expect("permission reply P");
                    assert_eq!(reply["id"], json!("P"));
                    assert_eq!(reply["result"]["outcome"]["optionId"], expected_option);
                    s.send_result(&p["id"], json!({ "stopReason": "end_turn" }));
                    e_sent_tx.send(()).unwrap();
                    if let Some(close_req) = s.read_frame() {
                        assert_eq!(close_req["method"], "session/close");
                        assert_eq!(close_req["params"]["sessionId"], TEST_SESSION_ID);
                        s.send_result(&close_req["id"], json!({}));
                    }
                    assert!(s.read_frame().is_none());
                });
                assert!(transport.is_nonblocking());
                transport.notify_after_handled_frames(4, handled_tx);

                let session = AcpSession::launch_with_transport(
                    launch_cfg(),
                    binding_seed(),
                    transport,
                    None,
                    TIMEOUT,
                )
                .unwrap();
                let wait_gate = if is_wepr {
                    Some(arm_reader_before_wait_readable_gate(
                        session.conn.conn_id,
                        3,
                    ))
                } else {
                    None
                };
                let h = session
                    .start_turn(
                        TurnRequest::new(session.binding(), "R-1").unwrap(),
                        "turn 1",
                    )
                    .unwrap();
                let req = session.wait_for_pending_permission(TIMEOUT).unwrap();
                if let Some(gate) = &wait_gate {
                    assert!(gate.wait_until_paused(TIMEOUT));
                }

                let response = PendingPermission::new(req.clone())
                    .unwrap()
                    .decide(&req, decision)
                    .unwrap();
                let publish_gate = arm_before_publish_io_epoch_gate(session.conn.conn_id);
                let rpc_id = RpcId::String("P".to_owned());
                let writer_gate = if is_wepr {
                    Some(arm_after_full_line_before_arm_gate(
                        session.conn.conn_id,
                        rpc_id.clone(),
                    ))
                } else {
                    None
                };

                let outcome = thread::scope(|scope| {
                    let replied = scope.spawn(|| session.respond(response, TIMEOUT));
                    assert!(publish_gate.wait_until_paused(TIMEOUT));
                    e_sent_rx.recv_timeout(TIMEOUT).unwrap();
                    if is_wepr {
                        publish_gate.release();
                        assert!(writer_gate.as_ref().unwrap().wait_until_paused(TIMEOUT));
                        writer_gate.as_ref().unwrap().release();
                        wait_gate.as_ref().unwrap().release();
                        handled_rx.recv_timeout(TIMEOUT).unwrap();
                    } else {
                        handled_rx.recv_timeout(TIMEOUT).unwrap();
                        publish_gate.release();
                    }
                    replied.join().unwrap()
                });

                assert!(
                    session.wait_for_turn(&h, TIMEOUT).is_accepted(),
                    "turn 1 PromptResult(end_turn) completed"
                );
                match &outcome {
                    TurnDeliveryOutcome::OutcomeUnknown { stage, message } => {
                        assert_eq!(stage, "session/request_permission");
                        assert!(
                            !message.contains("before permission decision was transmitted"),
                            "case (is_wepr={is_wepr}, {decision:?}) must not falsely claim non-transmission: {message}"
                        );
                        assert!(
                            message.contains("written")
                                && message.contains("restart")
                                && message.contains("teardown"),
                            "case (is_wepr={is_wepr}, {decision:?}) must explain uncertainty and restart/teardown recovery: {message}"
                        );
                    }
                    other => panic!(
                        "case (is_wepr={is_wepr}, {decision:?}) expected OutcomeUnknown, got {other:?}"
                    ),
                }

                // Both schedules expose identical fail-closed fence invariants.
                assert!(session.pending_permissions().is_empty());
                assert!(session.pending_interactive_permissions().is_empty());
                assert!(session.active_turn_id().is_none());
                {
                    let guard = session.conn.state.0.lock().unwrap();
                    let tracker_pending = guard.tracker.as_ref().unwrap().pending_permissions();
                    assert_eq!(
                        tracker_pending.len(),
                        1,
                        "case (is_wepr={is_wepr}, {decision:?}) must keep fenced permission in tracker"
                    );
                    assert!(tracker_pending.contains_key(&rpc_id));
                }
                assert_eq!(
                    session.observe(session.binding(), TIMEOUT),
                    Ok(AdapterReadiness::Busy),
                    "case (is_wepr={is_wepr}, {decision:?}) must remain Busy while fenced"
                );

                // Follow-up prompts MUST be rejected locally without sending a second prompt on wire.
                let start_rejected = session.start_turn(
                    TurnRequest::new(session.binding(), "R-followup-start").unwrap(),
                    "queued turn 2",
                );
                assert!(
                    matches!(start_rejected, Err(TurnDeliveryOutcome::Rejected { .. })),
                    "start_turn must reject while S5 fence holds, got {start_rejected:?}"
                );
                let deliver_rejected = session.deliver(
                    TurnRequest::new(session.binding(), "R-followup-deliver").unwrap(),
                    "queued turn 2",
                    TIMEOUT,
                );
                assert!(
                    deliver_rejected.is_rejected(),
                    "deliver must reject while S5 fence holds, got {deliver_rejected:?}"
                );
                assert_eq!(
                    server.recorder.prompt_count(),
                    1,
                    "zero follow-up prompts may hit wire while fenced"
                );
                assert_eq!(
                    server.recorder.permission_responses().len(),
                    1,
                    "exactly one permission response may hit wire (zero replay)"
                );

                // Explicit safe recovery: close_session + exact session/resume clears fence and
                // delivers follow-up turn cleanly.
                let saved_binding = session.binding().clone();
                session.close_session(TIMEOUT).unwrap();
                assert_eq!(
                    session.observe(&saved_binding, TIMEOUT),
                    Ok(AdapterReadiness::Exited)
                );
                let rec = server.recorder.clone();
                drop(session);
                server.join();
                assert_eq!(rec.prompt_count(), 1);
                assert_eq!(rec.permission_responses().len(), 1);

                let (resume_transport, resume_server) = spawn_fake_server(|s| {
                    s.handle_standard_initialize();
                    let resume_rpc = s.expect_method("session/resume");
                    assert_eq!(resume_rpc["params"]["sessionId"], TEST_SESSION_ID);
                    s.send_result(
                        &resume_rpc["id"],
                        json!({
                            "sessionId": TEST_SESSION_ID,
                            "configOptions": carbon_config_options(),
                        }),
                    );
                    let p2 = s.expect_method("session/prompt");
                    assert_eq!(p2["params"]["sessionId"], TEST_SESSION_ID);
                    s.send_update(
                        TEST_SESSION_ID,
                        json!({
                            "sessionUpdate": "user_message_chunk",
                            "messageId": "turn-recovered-2",
                            "content": { "type": "text", "text": "follow-up after resume" }
                        }),
                        None,
                    );
                    s.send_result(&p2["id"], json!({ "stopReason": "end_turn" }));
                    assert!(s.read_frame().is_none());
                });

                let resume_req = AttachOrResumeRequest::new(saved_binding, TEST_SESSION_ID);
                let resumed = AcpSession::resume_with_transport(
                    launch_cfg(),
                    &resume_req,
                    AcpResumeMode::Resume,
                    resume_transport,
                    None,
                    TIMEOUT,
                )
                .unwrap();
                assert_eq!(resume_server.recorder.session_new_count(), 0);
                assert_eq!(
                    resumed.observe(resumed.binding(), TIMEOUT),
                    Ok(AdapterReadiness::ReadyIdle)
                );
                assert_eq!(
                    resumed.deliver(
                        TurnRequest::new(resumed.binding(), "R-recovered-2").unwrap(),
                        "follow-up after resume",
                        TIMEOUT,
                    ),
                    TurnDeliveryOutcome::Accepted {
                        turn_id: Some("turn-recovered-2".to_owned()),
                    }
                );
                assert_eq!(
                    resumed.observe(resumed.binding(), TIMEOUT),
                    Ok(AdapterReadiness::ReadyIdle)
                );
                drop(resumed);
                resume_server.join();
            }
        }
    }

    struct PreWriteStallThenZeroByteFailWriter {
        inner: Box<dyn io::Write + Send>,
        needle: &'static str,
        entered_tx: Option<std::sync::mpsc::Sender<()>>,
        release_rx: Option<std::sync::mpsc::Receiver<()>>,
    }

    impl io::Write for PreWriteStallThenZeroByteFailWriter {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            if self.entered_tx.is_some() && String::from_utf8_lossy(buf).contains(self.needle) {
                if let Some(tx) = self.entered_tx.take() {
                    let _ = tx.send(());
                }
                if let Some(rx) = self.release_rx.take() {
                    let _ = rx.recv_timeout(TIMEOUT);
                }
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "simulated zero-byte permission write timeout after settlement",
                ));
            }
            self.inner.write(buf)
        }

        fn flush(&mut self) -> io::Result<()> {
            self.inner.flush()
        }
    }

    /// Proved zero-byte write failure while the prompt settles concurrently (`transmitting_permission`
    /// armed and `retire_unanswered_permissions_for_prompt` already retired the tracked entry):
    /// because zero bytes hit stdin (`!partial_bytes_written` and `published_seq == 0`), the
    /// deferred tracker fence MUST be released cleanly so `observe()` returns `ReadyIdle` and a
    /// follow-up turn delivers cleanly with zero permission responses transmitted.
    #[test]
    fn zero_byte_permission_write_failure_after_prompt_settlement_releases_deferred_fence() {
        use ferrohost_contracts::interactive::TurnDelivery;

        let (entered_tx, entered_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let (server_settle_tx, server_settle_rx) = std::sync::mpsc::channel();
        let (settled_tx, settled_rx) = std::sync::mpsc::channel();

        let (mut transport, server) = spawn_fake_server(move |s| {
            s.handle_standard_initialize();
            s.handle_standard_session_new(TEST_SESSION_ID);
            let p1 = s.expect_method("session/prompt");
            s.send_permission_request(
                json!("P-tx"),
                TEST_SESSION_ID,
                "T-tx",
                standard_permission_options(),
            );
            s.send_permission_request(
                json!("P-other"),
                TEST_SESSION_ID,
                "T-other",
                standard_permission_options(),
            );
            server_settle_rx.recv_timeout(TIMEOUT).unwrap();
            s.send_result(&p1["id"], json!({ "stopReason": "end_turn" }));
            let p2 = s.expect_method("session/prompt");
            s.send_update(
                TEST_SESSION_ID,
                json!({
                    "sessionUpdate": "user_message_chunk",
                    "messageId": "turn-after-zero-byte",
                    "content": { "type": "text", "text": "second prompt" }
                }),
                None,
            );
            s.send_result(&p2["id"], json!({ "stopReason": "end_turn" }));
            assert!(s.read_frame().is_none());
        });
        transport.writer = Box::new(PreWriteStallThenZeroByteFailWriter {
            inner: transport.writer,
            needle: "opt-allow-once",
            entered_tx: Some(entered_tx),
            release_rx: Some(release_rx),
        });
        // 5 lines: initialize (1), session/new (2), P-tx (3), P-other (4), PromptResult(end_turn) (5).
        transport.notify_after_handled_frames(5, settled_tx);

        let session = AcpSession::launch_with_transport(
            launch_cfg(),
            binding_seed(),
            transport,
            None,
            TIMEOUT,
        )
        .unwrap();
        let h1 = session
            .start_turn(
                TurnRequest::new(session.binding(), "R-1").unwrap(),
                "turn 1",
            )
            .unwrap();
        let req_tx = session.wait_for_pending_permission(TIMEOUT).unwrap();
        assert_eq!(req_tx.request_id, "P-tx");
        let response = PendingPermission::new(req_tx.clone())
            .unwrap()
            .decide(&req_tx, PermissionDecision::AllowOnce)
            .unwrap();

        let outcome = thread::scope(|scope| {
            let replied = scope.spawn(|| session.respond(response, TIMEOUT));
            entered_rx.recv_timeout(TIMEOUT).unwrap();
            server_settle_tx.send(()).unwrap();
            settled_rx.recv_timeout(TIMEOUT).unwrap();

            // While the zero-byte write is still stalled, `P-other` was resolved immediately while
            // `P-tx` remains conservatively fenced in `tracker.pending_permissions()` (and retired
            // from `tracked_permissions`).
            {
                let guard = session.conn.state.0.lock().unwrap();
                assert!(guard.tracked_permissions.is_empty());
                let tracker_pending = guard.tracker.as_ref().unwrap().pending_permissions();
                assert_eq!(tracker_pending.len(), 1);
                assert!(tracker_pending.contains_key(&RpcId::String("P-tx".to_owned())));
            }
            assert_eq!(
                session.observe(session.binding(), TIMEOUT),
                Ok(AdapterReadiness::Busy)
            );

            release_tx.send(()).unwrap();
            replied.join().unwrap()
        });

        assert!(
            matches!(
                outcome,
                TurnDeliveryOutcome::OutcomeUnknown {
                    ref stage,
                    ref message,
                } if stage == "session/request_permission" && message.contains("timed out")
            ),
            "proved zero-byte failure should return OutcomeUnknown timeout, got {outcome:?}"
        );
        assert!(session.wait_for_turn(&h1, TIMEOUT).is_accepted());
        {
            let guard = session.conn.state.0.lock().unwrap();
            assert!(guard.tracked_permissions.is_empty());
            assert!(guard.transmitting_permission.is_none());
            assert!(guard.in_flight_permissions.is_empty());
            assert!(guard.unresolved_permission_scopes.is_empty());
            assert!(
                guard
                    .tracker
                    .as_ref()
                    .unwrap()
                    .pending_permissions()
                    .is_empty(),
                "proved zero-byte failure after settlement must release deferred tracker fence"
            );
        }
        assert!(session.pending_permissions().is_empty());
        assert_eq!(
            session.observe(session.binding(), TIMEOUT),
            Ok(AdapterReadiness::ReadyIdle)
        );
        assert_eq!(
            session.deliver(
                TurnRequest::new(session.binding(), "R-2").unwrap(),
                "second prompt",
                TIMEOUT,
            ),
            TurnDeliveryOutcome::Accepted {
                turn_id: Some("turn-after-zero-byte".to_owned()),
            }
        );

        let rec = server.recorder.clone();
        drop(session);
        server.join();
        assert_eq!(
            rec.permission_responses().len(),
            0,
            "zero permission responses may hit wire on proved zero-byte failure"
        );
        assert_eq!(rec.prompt_count(), 2);
    }

    /// Schedule S5 (`WERP` / `reader_first`, and `WEPR` / `publication_first` in BOTH
    /// `after_write`-before-reader AND reader-before-`after_write` lock orders) with fast
    /// unrequested `stopReason = "cancelled"` (NO operator `TurnInterrupt::interrupt`) across BOTH
    /// `AllowOnce` and `Deny`:
    /// - Returns `OutcomeUnknown` with accurate uncertainty + explicit restart/teardown guidance.
    /// - Keeps `pending_permissions()` AND `pending_acp_permissions()` empty (strictly
    ///   non-actionable, zero blind retry) while holding the non-actionable S5 uncertainty fence
    ///   (`uncertain_permission_fence_ids`), reporting `observe() == Busy`, and rejecting follow-up
    ///   `start_turn()` / `deliver()` locally (0 second prompt on wire, 1 permission response).
    /// - Preserves live-scope and duplicate-ID protection: a colliding `session/request_permission`
    ///   reusing the fenced ID latches `protocol_integrity_fence` (`observe() == Unknown`).
    /// - Explicit `close_session` + exact `resume_with_transport` restores `ReadyIdle` and delivers
    ///   the follow-up turn cleanly.
    #[test]
    fn s5_werp_and_wepr_unrequested_cancelled_fences_follow_up_and_recovers_via_close_and_resume() {
        use crate::session::AcpResumeMode;
        use ferrohost_antigravity_acp_protocol::AcpStopReason;
        use ferrohost_contracts::AttachOrResumeRequest;
        use ferrohost_contracts::interactive::TurnDelivery;

        #[derive(Clone, Copy, Debug)]
        enum S5CancelSchedule {
            ReaderFirstWerp,
            PublicationFirstWeprAfterWriteFirst,
            PublicationFirstWeprReaderFirst,
        }

        for schedule in [
            S5CancelSchedule::ReaderFirstWerp,
            S5CancelSchedule::PublicationFirstWeprAfterWriteFirst,
            S5CancelSchedule::PublicationFirstWeprReaderFirst,
        ] {
            for decision in [PermissionDecision::AllowOnce, PermissionDecision::Deny] {
                let expected_option = match decision {
                    PermissionDecision::AllowOnce => "opt-allow-once",
                    PermissionDecision::Deny => "opt-deny-once",
                };
                let (e_sent_tx, e_sent_rx) = std::sync::mpsc::channel();
                let (send_dup_tx, send_dup_rx) = std::sync::mpsc::channel();
                let (handled_tx, handled_rx) = std::sync::mpsc::channel();
                let (dup_handled_tx, dup_handled_rx) = std::sync::mpsc::channel();

                let (mut transport, server) = spawn_fake_server(move |s| {
                    s.disable_permission_publish_sync();
                    s.handle_standard_initialize();
                    s.handle_standard_session_new(TEST_SESSION_ID);
                    let p = s.expect_method("session/prompt");
                    s.send_permission_request(
                        json!("P"),
                        TEST_SESSION_ID,
                        "T",
                        standard_permission_options(),
                    );
                    let reply = s.read_frame().expect("permission reply P");
                    assert_eq!(reply["id"], json!("P"));
                    assert_eq!(reply["result"]["outcome"]["optionId"], expected_option);
                    s.send_result(&p["id"], json!({ "stopReason": "cancelled" }));
                    e_sent_tx.send(()).unwrap();

                    send_dup_rx.recv_timeout(TIMEOUT).unwrap();
                    s.send_permission_request(
                        json!("P"),
                        TEST_SESSION_ID,
                        "T-dup-after-cancel",
                        standard_permission_options(),
                    );

                    if let Some(close_req) = s.read_frame() {
                        assert_eq!(close_req["method"], "session/close");
                        assert_eq!(close_req["params"]["sessionId"], TEST_SESSION_ID);
                        s.send_result(&close_req["id"], json!({}));
                    }
                    assert!(s.read_frame().is_none());
                });
                assert!(transport.is_nonblocking());
                // Frames: init (1), session/new (2), perm P (3), PromptResult(cancelled) (4),
                // duplicate perm P (5).
                transport.notify_after_handled_frames(4, handled_tx);
                transport.notify_after_handled_frames(5, dup_handled_tx);

                let session = AcpSession::launch_with_transport(
                    launch_cfg(),
                    binding_seed(),
                    transport,
                    None,
                    TIMEOUT,
                )
                .unwrap();
                let wait_gate = match schedule {
                    S5CancelSchedule::ReaderFirstWerp => None,
                    S5CancelSchedule::PublicationFirstWeprAfterWriteFirst
                    | S5CancelSchedule::PublicationFirstWeprReaderFirst => Some(
                        arm_reader_before_wait_readable_gate(session.conn.conn_id, 3),
                    ),
                };
                let h = session
                    .start_turn(
                        TurnRequest::new(session.binding(), "R-cancel-1").unwrap(),
                        "turn 1 unrequested cancel",
                    )
                    .unwrap();
                let req = session.wait_for_pending_permission(TIMEOUT).unwrap();
                if let Some(gate) = &wait_gate {
                    assert!(gate.wait_until_paused(TIMEOUT));
                }

                let response = PendingPermission::new(req.clone())
                    .unwrap()
                    .decide(&req, decision)
                    .unwrap();
                let rpc_id = RpcId::String("P".to_owned());
                let publish_gate = arm_before_publish_io_epoch_gate(session.conn.conn_id);
                let after_promote_gate = matches!(
                    schedule,
                    S5CancelSchedule::PublicationFirstWeprAfterWriteFirst
                )
                .then(|| arm_after_promote_before_wait_gate(session.conn.conn_id, rpc_id.clone()));
                let writer_after_write_gate = matches!(
                    schedule,
                    S5CancelSchedule::PublicationFirstWeprReaderFirst
                )
                .then(|| arm_after_full_line_before_arm_gate(session.conn.conn_id, rpc_id.clone()));

                let outcome = thread::scope(|scope| {
                    let replied = scope.spawn(|| session.respond(response, TIMEOUT));
                    assert!(publish_gate.wait_until_paused(TIMEOUT));
                    e_sent_rx.recv_timeout(TIMEOUT).unwrap();

                    match schedule {
                        S5CancelSchedule::ReaderFirstWerp => {
                            handled_rx.recv_timeout(TIMEOUT).unwrap();
                            {
                                let guard = session.conn.state.0.lock().unwrap();
                                assert!(guard.transmitting_permission.is_some());
                                assert!(guard.uncertain_permission_fence_ids.contains(&rpc_id));
                            }
                            publish_gate.release();
                        }
                        S5CancelSchedule::PublicationFirstWeprAfterWriteFirst => {
                            let after_promote = after_promote_gate.as_ref().unwrap();
                            publish_gate.release();
                            assert!(after_promote.wait_until_paused(TIMEOUT));
                            {
                                let guard = session.conn.state.0.lock().unwrap();
                                assert!(guard.transmitting_permission.is_none());
                                assert!(guard.in_flight_permissions.contains_key(&rpc_id));
                            }
                            wait_gate.as_ref().unwrap().release();
                            handled_rx.recv_timeout(TIMEOUT).unwrap();
                            {
                                let guard = session.conn.state.0.lock().unwrap();
                                assert!(guard.uncertain_permission_fence_ids.contains(&rpc_id));
                                assert!(guard.in_flight_permissions.is_empty());
                            }
                            after_promote.release();
                        }
                        S5CancelSchedule::PublicationFirstWeprReaderFirst => {
                            let writer_gate = writer_after_write_gate.as_ref().unwrap();
                            publish_gate.release();
                            assert!(writer_gate.wait_until_paused(TIMEOUT));
                            {
                                let guard = session.conn.state.0.lock().unwrap();
                                assert!(guard.transmitting_permission.as_ref().is_some_and(|tx| {
                                    tx.published_seq.load(Ordering::Acquire) == 1
                                }));
                            }
                            wait_gate.as_ref().unwrap().release();
                            handled_rx.recv_timeout(TIMEOUT).unwrap();
                            {
                                let guard = session.conn.state.0.lock().unwrap();
                                assert!(guard.transmitting_permission.is_some());
                                assert!(guard.uncertain_permission_fence_ids.contains(&rpc_id));
                            }
                            writer_gate.release();
                        }
                    }

                    replied.join().unwrap()
                });

                assert!(
                    session.wait_for_turn(&h, TIMEOUT).is_accepted(),
                    "case ({schedule:?}, {decision:?}) turn 1 PromptResult(cancelled) completed"
                );
                assert_eq!(session.last_stop_reason(), Some(AcpStopReason::Cancelled));
                match &outcome {
                    TurnDeliveryOutcome::OutcomeUnknown { stage, message } => {
                        assert_eq!(stage, "session/request_permission");
                        assert!(
                            message.contains("written")
                                && message.contains("unrequested turn cancellation")
                                && message.contains("restart")
                                && message.contains("teardown"),
                            "case ({schedule:?}, {decision:?}) must report S5 cancel uncertainty and recovery: {message}"
                        );
                    }
                    other => panic!(
                        "case ({schedule:?}, {decision:?}) expected OutcomeUnknown, got {other:?}"
                    ),
                }

                // Strictly non-actionable AND tracker pending_permissions empty, while the
                // uncertainty fence holds Busy and blocks follow-up delivery locally.
                assert!(session.pending_permissions().is_empty());
                assert!(session.pending_interactive_permissions().is_empty());
                assert!(session.pending_acp_permissions().is_empty());
                assert!(session.active_turn_id().is_none());
                {
                    let guard = session.conn.state.0.lock().unwrap();
                    assert!(guard.transmitting_permission.is_none());
                    assert!(guard.in_flight_permissions.is_empty());
                    assert!(guard.tracked_permissions.is_empty());
                    assert!(guard.uncertain_permission_fence_ids.contains(&rpc_id));
                    assert!(guard.unresolved_permission_scopes.contains_key(&rpc_id));
                    assert!(!guard.protocol_integrity_fence);
                }
                assert_eq!(
                    session.observe(session.binding(), TIMEOUT),
                    Ok(AdapterReadiness::Busy),
                    "case ({schedule:?}, {decision:?}) must stay Busy under S5 cancel fence"
                );

                let start_rejected = session.start_turn(
                    TurnRequest::new(session.binding(), "R-cancel-followup-start").unwrap(),
                    "queued turn 2",
                );
                assert!(
                    matches!(
                        &start_rejected,
                        Err(TurnDeliveryOutcome::Rejected { reason })
                            if reason.contains("fenced after an unconfirmed permission decision")
                                && reason.contains("restart")
                                && reason.contains("teardown")
                    ),
                    "case ({schedule:?}, {decision:?}) start_turn must reject under S5 cancel fence, got {start_rejected:?}"
                );
                let deliver_rejected = session.deliver(
                    TurnRequest::new(session.binding(), "R-cancel-followup-deliver").unwrap(),
                    "queued turn 2",
                    TIMEOUT,
                );
                assert!(
                    matches!(
                        &deliver_rejected,
                        TurnDeliveryOutcome::Rejected { reason }
                            if reason.contains("fenced after an unconfirmed permission decision")
                    ),
                    "case ({schedule:?}, {decision:?}) deliver must reject under S5 cancel fence, got {deliver_rejected:?}"
                );
                assert_eq!(server.recorder.prompt_count(), 1);
                assert_eq!(server.recorder.permission_responses().len(), 1);

                // Colliding duplicate `session/request_permission` reusing the fenced ID after S5
                // cancellation MUST latch `protocol_integrity_fence` (`observe() == Unknown`).
                send_dup_tx.send(()).unwrap();
                dup_handled_rx.recv_timeout(TIMEOUT).unwrap();
                assert!(session.pending_permissions().is_empty());
                assert!(session.pending_acp_permissions().is_empty());
                assert_eq!(
                    session.observe(session.binding(), TIMEOUT),
                    Ok(AdapterReadiness::Unknown),
                    "case ({schedule:?}, {decision:?}) duplicate permission ID must latch protocol_integrity_fence"
                );
                {
                    let guard = session.conn.state.0.lock().unwrap();
                    assert!(guard.protocol_integrity_fence);
                    assert!(
                        guard
                            .protocol_integrity_reason
                            .as_deref()
                            .is_some_and(|r| r.contains("duplicate session/request_permission id")),
                        "unexpected protocol_integrity_reason: {:?}",
                        guard.protocol_integrity_reason
                    );
                    assert!(
                        guard
                            .ambiguous_permission_tools
                            .contains("T-dup-after-cancel")
                    );
                }

                // Explicit safe recovery: close_session + exact session/resume restores ReadyIdle
                // and delivers the follow-up turn cleanly.
                let saved_binding = session.binding().clone();
                session.close_session(TIMEOUT).unwrap();
                assert_eq!(
                    session.observe(&saved_binding, TIMEOUT),
                    Ok(AdapterReadiness::Exited)
                );
                let rec = server.recorder.clone();
                drop(session);
                server.join();
                assert_eq!(rec.prompt_count(), 1);
                assert_eq!(rec.permission_responses().len(), 1);

                let (resume_transport, resume_server) = spawn_fake_server(|s| {
                    s.handle_standard_initialize();
                    let resume_rpc = s.expect_method("session/resume");
                    assert_eq!(resume_rpc["params"]["sessionId"], TEST_SESSION_ID);
                    s.send_result(
                        &resume_rpc["id"],
                        json!({
                            "sessionId": TEST_SESSION_ID,
                            "configOptions": carbon_config_options(),
                        }),
                    );
                    let p2 = s.expect_method("session/prompt");
                    assert_eq!(p2["params"]["sessionId"], TEST_SESSION_ID);
                    s.send_update(
                        TEST_SESSION_ID,
                        json!({
                            "sessionUpdate": "user_message_chunk",
                            "messageId": "turn-recovered-cancel-2",
                            "content": { "type": "text", "text": "follow-up after S5 cancel resume" }
                        }),
                        None,
                    );
                    s.send_result(&p2["id"], json!({ "stopReason": "end_turn" }));
                    assert!(s.read_frame().is_none());
                });

                let resume_req = AttachOrResumeRequest::new(saved_binding, TEST_SESSION_ID);
                let resumed = AcpSession::resume_with_transport(
                    launch_cfg(),
                    &resume_req,
                    AcpResumeMode::Resume,
                    resume_transport,
                    None,
                    TIMEOUT,
                )
                .unwrap();
                assert_eq!(resume_server.recorder.session_new_count(), 0);
                assert_eq!(
                    resumed.observe(resumed.binding(), TIMEOUT),
                    Ok(AdapterReadiness::ReadyIdle)
                );
                assert_eq!(
                    resumed.deliver(
                        TurnRequest::new(resumed.binding(), "R-recovered-cancel-2").unwrap(),
                        "follow-up after S5 cancel resume",
                        TIMEOUT,
                    ),
                    TurnDeliveryOutcome::Accepted {
                        turn_id: Some("turn-recovered-cancel-2".to_owned()),
                    }
                );
                assert_eq!(
                    resumed.observe(resumed.binding(), TIMEOUT),
                    Ok(AdapterReadiness::ReadyIdle)
                );
                drop(resumed);
                resume_server.join();
            }
        }
    }

    /// Proved zero-byte write failure during a concurrent unrequested `PromptResult(cancelled)`:
    /// `uncertain_permission_fence_ids` is conservatively latched while stalled, then cleared
    /// cleanly once zero bytes written (`!partial_bytes_written` and `published_seq == 0`) is
    /// proved, restoring `ReadyIdle` so the follow-up turn delivers cleanly with 0 permission
    /// responses on wire.
    #[test]
    fn zero_byte_permission_write_failure_during_unrequested_cancel_releases_uncertain_fence() {
        use ferrohost_antigravity_acp_protocol::AcpStopReason;
        use ferrohost_contracts::interactive::TurnDelivery;

        let (entered_tx, entered_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let (server_cancel_tx, server_cancel_rx) = std::sync::mpsc::channel();
        let (cancelled_tx, cancelled_rx) = std::sync::mpsc::channel();

        let (mut transport, server) = spawn_fake_server(move |s| {
            s.handle_standard_initialize();
            s.handle_standard_session_new(TEST_SESSION_ID);
            let p1 = s.expect_method("session/prompt");
            s.send_permission_request(
                json!("P-cancel-zero"),
                TEST_SESSION_ID,
                "T-cancel-zero",
                standard_permission_options(),
            );
            server_cancel_rx.recv_timeout(TIMEOUT).unwrap();
            s.send_result(&p1["id"], json!({ "stopReason": "cancelled" }));
            let p2 = s.expect_method("session/prompt");
            s.send_update(
                TEST_SESSION_ID,
                json!({
                    "sessionUpdate": "user_message_chunk",
                    "messageId": "turn-after-cancel-zero-byte",
                    "content": { "type": "text", "text": "second prompt after zero-byte cancel" }
                }),
                None,
            );
            s.send_result(&p2["id"], json!({ "stopReason": "end_turn" }));
            assert!(s.read_frame().is_none());
        });
        transport.writer = Box::new(PreWriteStallThenZeroByteFailWriter {
            inner: transport.writer,
            needle: "opt-allow-once",
            entered_tx: Some(entered_tx),
            release_rx: Some(release_rx),
        });
        // 4 lines: initialize (1), session/new (2), P-cancel-zero (3), PromptResult(cancelled) (4).
        transport.notify_after_handled_frames(4, cancelled_tx);

        let session = AcpSession::launch_with_transport(
            launch_cfg(),
            binding_seed(),
            transport,
            None,
            TIMEOUT,
        )
        .unwrap();
        let h1 = session
            .start_turn(
                TurnRequest::new(session.binding(), "R-cancel-zero-1").unwrap(),
                "turn 1",
            )
            .unwrap();
        let req = session.wait_for_pending_permission(TIMEOUT).unwrap();
        assert_eq!(req.request_id, "P-cancel-zero");
        let response = PendingPermission::new(req.clone())
            .unwrap()
            .decide(&req, PermissionDecision::AllowOnce)
            .unwrap();

        let rpc_id = RpcId::String("P-cancel-zero".to_owned());
        let outcome = thread::scope(|scope| {
            let replied = scope.spawn(|| session.respond(response, TIMEOUT));
            entered_rx.recv_timeout(TIMEOUT).unwrap();
            server_cancel_tx.send(()).unwrap();
            cancelled_rx.recv_timeout(TIMEOUT).unwrap();

            // While the zero-byte write is still stalled, the S5 cancel hold is active and Busy.
            {
                let guard = session.conn.state.0.lock().unwrap();
                assert!(guard.tracked_permissions.is_empty());
                assert!(guard.uncertain_permission_fence_ids.contains(&rpc_id));
                assert!(guard.unresolved_permission_scopes.contains_key(&rpc_id));
            }
            assert_eq!(
                session.observe(session.binding(), TIMEOUT),
                Ok(AdapterReadiness::Busy)
            );

            release_tx.send(()).unwrap();
            replied.join().unwrap()
        });

        assert!(
            matches!(
                outcome,
                TurnDeliveryOutcome::OutcomeUnknown {
                    ref stage,
                    ref message,
                } if stage == "session/request_permission" && message.contains("timed out")
            ),
            "proved zero-byte failure should return OutcomeUnknown timeout, got {outcome:?}"
        );
        assert!(session.wait_for_turn(&h1, TIMEOUT).is_accepted());
        assert_eq!(session.last_stop_reason(), Some(AcpStopReason::Cancelled));
        {
            let guard = session.conn.state.0.lock().unwrap();
            assert!(guard.tracked_permissions.is_empty());
            assert!(guard.transmitting_permission.is_none());
            assert!(guard.in_flight_permissions.is_empty());
            assert!(
                guard.uncertain_permission_fence_ids.is_empty(),
                "proved zero-byte failure must clear uncertain_permission_fence_ids"
            );
            assert!(guard.unresolved_permission_scopes.is_empty());
            assert!(
                guard
                    .tracker
                    .as_ref()
                    .unwrap()
                    .pending_permissions()
                    .is_empty()
            );
        }
        assert!(session.pending_permissions().is_empty());
        assert!(session.pending_acp_permissions().is_empty());
        assert_eq!(
            session.observe(session.binding(), TIMEOUT),
            Ok(AdapterReadiness::ReadyIdle)
        );
        assert_eq!(
            session.deliver(
                TurnRequest::new(session.binding(), "R-cancel-zero-2").unwrap(),
                "second prompt after zero-byte cancel",
                TIMEOUT,
            ),
            TurnDeliveryOutcome::Accepted {
                turn_id: Some("turn-after-cancel-zero-byte".to_owned()),
            }
        );

        let rec = server.recorder.clone();
        drop(session);
        server.join();
        assert_eq!(
            rec.permission_responses().len(),
            0,
            "zero permission responses may hit wire on proved zero-byte failure"
        );
        assert_eq!(rec.prompt_count(), 2);
    }

    /// Ordinary confirmed operator interrupt (`TurnInterrupt::interrupt` ->
    /// `PromptResult(cancelled)`) while a permission response is in flight cleans up cleanly
    /// without latching `uncertain_permission_fence_ids`, restoring `ReadyIdle` so a follow-up
    /// turn delivers cleanly.
    #[test]
    fn operator_interrupt_during_in_flight_permission_cleans_up_without_uncertain_fence() {
        use ferrohost_antigravity_acp_protocol::AcpStopReason;
        use ferrohost_contracts::interactive::{TurnDelivery, TurnInterrupt};

        let (perm_written_tx, perm_written_rx) = std::sync::mpsc::channel();
        let (transport, server) = spawn_fake_server(move |s| {
            s.handle_standard_initialize();
            s.handle_standard_session_new(TEST_SESSION_ID);
            let p1 = s.expect_method("session/prompt");
            s.send_update(
                TEST_SESSION_ID,
                json!({
                    "sessionUpdate": "user_message_chunk",
                    "messageId": "turn-op-int-1",
                    "content": { "type": "text", "text": "interrupt me" }
                }),
                None,
            );
            s.send_permission_request(
                json!("P-op-int"),
                TEST_SESSION_ID,
                "T-op-int",
                standard_permission_options(),
            );
            let reply = s.read_frame().expect("permission reply P-op-int");
            assert_eq!(reply["id"], json!("P-op-int"));
            perm_written_tx.send(()).unwrap();

            let cancel = s.expect_method("session/cancel");
            assert_eq!(cancel["params"]["sessionId"], TEST_SESSION_ID);
            s.send_result(&p1["id"], json!({ "stopReason": "cancelled" }));

            let p2 = s.expect_method("session/prompt");
            s.send_update(
                TEST_SESSION_ID,
                json!({
                    "sessionUpdate": "user_message_chunk",
                    "messageId": "turn-op-int-2",
                    "content": { "type": "text", "text": "follow-up after interrupt" }
                }),
                None,
            );
            s.send_result(&p2["id"], json!({ "stopReason": "end_turn" }));
            assert!(s.read_frame().is_none());
        });

        let session = AcpSession::launch_with_transport(
            launch_cfg(),
            binding_seed(),
            transport,
            None,
            TIMEOUT,
        )
        .unwrap();
        let binding = session.binding().clone();
        let h1 = session
            .start_turn(
                TurnRequest::new(&binding, "R-op-int-1").unwrap(),
                "interrupt me",
            )
            .unwrap();
        let req = session.wait_for_pending_permission(TIMEOUT).unwrap();
        let response = PendingPermission::new(req.clone())
            .unwrap()
            .decide(&req, PermissionDecision::AllowOnce)
            .unwrap();

        let (perm_outcome, interrupt_outcome) = thread::scope(|scope| {
            let replied = scope.spawn(|| session.respond(response, TIMEOUT));
            perm_written_rx.recv_timeout(TIMEOUT).unwrap();
            let int_res = session.interrupt(&binding, "turn-op-int-1", TIMEOUT);
            (replied.join().unwrap(), int_res)
        });

        assert_eq!(
            interrupt_outcome,
            TurnDeliveryOutcome::Accepted {
                turn_id: Some("turn-op-int-1".to_owned()),
            }
        );
        assert_eq!(
            perm_outcome,
            TurnDeliveryOutcome::OutcomeUnknown {
                stage: "session/request_permission".to_owned(),
                message:
                    "active turn was cancelled before permission decision progress was confirmed"
                        .to_owned(),
            }
        );
        assert!(session.wait_for_turn(&h1, TIMEOUT).is_accepted());
        assert_eq!(session.last_stop_reason(), Some(AcpStopReason::Cancelled));
        {
            let guard = session.conn.state.0.lock().unwrap();
            assert!(guard.uncertain_permission_fence_ids.is_empty());
            assert!(guard.in_flight_permissions.is_empty());
            assert!(guard.unresolved_permission_scopes.is_empty());
        }
        assert!(session.pending_permissions().is_empty());
        assert!(session.pending_acp_permissions().is_empty());
        assert_eq!(
            session.observe(&binding, TIMEOUT),
            Ok(AdapterReadiness::ReadyIdle)
        );
        assert_eq!(
            session.deliver(
                TurnRequest::new(&binding, "R-op-int-2").unwrap(),
                "follow-up after interrupt",
                TIMEOUT,
            ),
            TurnDeliveryOutcome::Accepted {
                turn_id: Some("turn-op-int-2".to_owned()),
            }
        );

        drop(session);
        server.join();
    }

    /// `unprovable_receive_order` (>256 KiB unread stdout backlog during `P`) causes `respond()`
    /// to return `OutcomeUnknown` BEFORE `reader_loop` processes a subsequent unrequested
    /// `PromptResult(Cancelled)` (`cancel_in_progress == 0`, received at `seq == published_seq`
    /// beyond the 256 KiB drain cap). `unconfirmed_permission_exits` must preserve the exit
    /// metadata so `retain_uncertain_s5_permissions_on_cancel` transfers the ID into
    /// `uncertain_permission_fence_ids` on BOTH active-prompt and timed-out-prompt cancel paths,
    /// keeping `pending_permissions()` and `pending_acp_permissions()` empty, `observe() == Busy`,
    /// follow-up `deliver()` rejected, and duplicate permission ID latching
    /// `protocol_integrity_fence`.
    #[test]
    fn unprovable_receive_order_backlog_then_unrequested_cancelled_fences_follow_up() {
        use crate::session::MAX_PRE_PUBLISH_DRAIN_BYTES;
        use ferrohost_antigravity_acp_protocol::AcpStopReason;
        use ferrohost_contracts::interactive::TurnDelivery;

        const BACKLOG_FRAMES: usize = 5;
        const CHUNK_LEN: usize = 64 * 1024;
        const { assert!(BACKLOG_FRAMES * CHUNK_LEN > MAX_PRE_PUBLISH_DRAIN_BYTES) };

        for timed_out_prompt in [false, true] {
            let (send_backlog_tx, send_backlog_rx) = std::sync::mpsc::channel();
            let (backlog_sent_tx, backlog_sent_rx) = std::sync::mpsc::channel();
            let (send_dup_tx, send_dup_rx) = std::sync::mpsc::channel();
            let (handled_tx, handled_rx) = std::sync::mpsc::channel();
            let (dup_handled_tx, dup_handled_rx) = std::sync::mpsc::channel();

            let (mut transport, server) = spawn_fake_server(move |s| {
                s.disable_permission_publish_sync();
                s.handle_standard_initialize();
                s.handle_standard_session_new(TEST_SESSION_ID);
                let p = s.expect_method("session/prompt");
                s.send_permission_request(
                    json!("P"),
                    TEST_SESSION_ID,
                    "T",
                    standard_permission_options(),
                );
                send_backlog_rx.recv_timeout(TIMEOUT).unwrap();
                // Queue >256 KiB of unread stdout frames BEFORE `P` runs, followed by an
                // unrequested `PromptResult(Cancelled)` beyond the 256 KiB pre-publish drain cap.
                let chunk_text = "b".repeat(CHUNK_LEN);
                for _ in 0..BACKLOG_FRAMES {
                    s.send_update(
                        TEST_SESSION_ID,
                        json!({
                            "sessionUpdate": "agent_message_chunk",
                            "content": { "type": "text", "text": chunk_text }
                        }),
                        None,
                    );
                }
                s.send_result(&p["id"], json!({ "stopReason": "cancelled" }));
                backlog_sent_tx.send(()).unwrap();

                let reply = s.read_frame().expect("permission reply P");
                assert_eq!(reply["id"], json!("P"));
                assert_eq!(reply["result"]["outcome"]["optionId"], "opt-allow-once");

                send_dup_rx.recv_timeout(TIMEOUT).unwrap();
                s.send_permission_request(
                    json!("P"),
                    TEST_SESSION_ID,
                    "T-dup-unprovable",
                    standard_permission_options(),
                );
                assert!(s.read_frame().is_none());
            });
            assert!(transport.is_nonblocking());
            // Frames: init (1), session/new (2), perm P (3), 5 backlog chunks (4..=8),
            // PromptResult(cancelled) (9), duplicate perm P (10).
            let cancel_frame_num = 3 + BACKLOG_FRAMES + 1;
            transport.notify_after_handled_frames(cancel_frame_num, handled_tx);
            transport.notify_after_handled_frames(cancel_frame_num + 1, dup_handled_tx);

            let session = AcpSession::launch_with_transport(
                launch_cfg(),
                binding_seed(),
                transport,
                None,
                TIMEOUT,
            )
            .unwrap();
            let wait_gate = arm_reader_before_wait_readable_gate(session.conn.conn_id, 3);
            let h = session
                .start_turn(
                    TurnRequest::new(session.binding(), "R-unprovable-cancel").unwrap(),
                    "turn 1 backlog unprovable",
                )
                .unwrap();
            let req = session.wait_for_pending_permission(TIMEOUT).unwrap();
            assert!(wait_gate.wait_until_paused(TIMEOUT));
            if timed_out_prompt {
                assert!(
                    session
                        .wait_for_turn(&h, Duration::from_millis(5))
                        .is_outcome_unknown()
                );
            }

            send_backlog_tx.send(()).unwrap();
            backlog_sent_rx.recv_timeout(TIMEOUT).unwrap();

            let response = PendingPermission::new(req.clone())
                .unwrap()
                .decide(&req, PermissionDecision::AllowOnce)
                .unwrap();
            let rpc_id = RpcId::String("P".to_owned());

            // `respond()` writes P, hits the real 256 KiB pre-publish drain cap during `P`,
            // records `unconfirmed_permission_exits`, and returns `OutcomeUnknown` BEFORE
            // `reader_loop` is released to process the queued `PromptResult(Cancelled)`.
            let outcome = session.respond(response, TIMEOUT);
            assert!(
                matches!(
                    &outcome,
                    TurnDeliveryOutcome::OutcomeUnknown { stage, message }
                        if stage == "session/request_permission" && message.contains("unprovable")
                ),
                "timed_out_prompt={timed_out_prompt}: expected unprovable OutcomeUnknown, got {outcome:?}"
            );
            {
                let guard = session.conn.state.0.lock().unwrap();
                assert!(guard.transmitting_permission.is_none());
                assert!(guard.in_flight_permissions.is_empty());
                let exit = guard
                    .unconfirmed_permission_exits
                    .get(&rpc_id)
                    .expect("unprovable exit metadata must be preserved before cancel arrives");
                assert_eq!(exit.prompt_rpc_id.as_ref(), Some(h.rpc_id()));
                assert_eq!(exit.published_seq, 1);
                assert!(exit.unprovable_receive_order);
                assert!(guard.uncertain_permission_fence_ids.is_empty());
            }
            assert_eq!(
                session.observe(session.binding(), TIMEOUT),
                Ok(AdapterReadiness::Busy)
            );

            // Release `reader_loop` so it processes the >256 KiB backlog + unrequested
            // `PromptResult(Cancelled)` stamped at `seq == 1` (`cancel_in_progress == 0`).
            wait_gate.release();
            handled_rx.recv_timeout(TIMEOUT).unwrap();

            if !timed_out_prompt {
                assert!(session.wait_for_turn(&h, TIMEOUT).is_accepted());
                assert_eq!(session.last_stop_reason(), Some(AcpStopReason::Cancelled));
            }
            assert!(session.pending_permissions().is_empty());
            assert!(session.pending_interactive_permissions().is_empty());
            assert!(
                session.pending_acp_permissions().is_empty(),
                "timed_out_prompt={timed_out_prompt}: pending_acp_permissions must be empty after transfer to uncertain_permission_fence_ids"
            );
            {
                let guard = session.conn.state.0.lock().unwrap();
                assert!(guard.transmitting_permission.is_none());
                assert!(guard.in_flight_permissions.is_empty());
                assert!(
                    guard.unconfirmed_permission_exits.is_empty(),
                    "timed_out_prompt={timed_out_prompt}: unconfirmed_permission_exits must be drained on cancel"
                );
                assert!(
                    guard.uncertain_permission_fence_ids.contains(&rpc_id),
                    "timed_out_prompt={timed_out_prompt}: uncertain_permission_fence_ids must hold P"
                );
                assert!(guard.unresolved_permission_scopes.contains_key(&rpc_id));
                assert!(!guard.protocol_integrity_fence);
            }
            assert_eq!(
                session.observe(session.binding(), TIMEOUT),
                Ok(AdapterReadiness::Busy),
                "timed_out_prompt={timed_out_prompt}: observe() must stay Busy under S5 fence"
            );

            let deliver_rejected = session.deliver(
                TurnRequest::new(session.binding(), "R-unprovable-followup").unwrap(),
                "queued turn 2",
                TIMEOUT,
            );
            assert!(
                matches!(
                    &deliver_rejected,
                    TurnDeliveryOutcome::Rejected { reason }
                        if reason.contains("fenced after an unconfirmed permission decision")
                ),
                "timed_out_prompt={timed_out_prompt}: follow-up deliver must reject, got {deliver_rejected:?}"
            );
            assert_eq!(server.recorder.prompt_count(), 1);
            assert_eq!(server.recorder.permission_responses().len(), 1);

            // Colliding duplicate `session/request_permission` reusing `"P"` MUST latch
            // `protocol_integrity_fence` (`observe() == Unknown`).
            send_dup_tx.send(()).unwrap();
            dup_handled_rx.recv_timeout(TIMEOUT).unwrap();
            assert!(session.pending_permissions().is_empty());
            assert!(session.pending_acp_permissions().is_empty());
            assert_eq!(
                session.observe(session.binding(), TIMEOUT),
                Ok(AdapterReadiness::Unknown)
            );
            {
                let guard = session.conn.state.0.lock().unwrap();
                assert!(guard.protocol_integrity_fence);
                assert!(
                    guard
                        .protocol_integrity_reason
                        .as_deref()
                        .is_some_and(|r| r.contains("duplicate session/request_permission id")),
                    "unexpected protocol_integrity_reason: {:?}",
                    guard.protocol_integrity_reason
                );
            }

            let rec = server.recorder.clone();
            drop(session);
            server.join();
            assert_eq!(rec.prompt_count(), 1);
            assert_eq!(rec.permission_responses().len(), 1);
        }
    }

    /// `WEPR` where `respond()` times out (`now >= deadline`) BEFORE `reader_loop` handles the
    /// pre-`P` unrequested `PromptResult(Cancelled)` (`cancel_in_progress == 0`) on BOTH active
    /// prompt and timed-out prompt paths: `unconfirmed_permission_exits` must preserve `(prompt,
    /// published_seq, unprovable_receive_order)` across `respond()` exit so `reader_loop`
    /// transfers `"P"` cleanly into `uncertain_permission_fence_ids` (clearing
    /// `pending_acp_permissions()` and `unconfirmed_permission_exits`), holding `Busy`, rejecting
    /// follow-up `deliver()`, and latching `protocol_integrity_fence` on colliding duplicate ID.
    #[test]
    fn wepr_respond_timeout_before_reader_handles_pre_p_unrequested_cancel_fences_follow_up() {
        use ferrohost_antigravity_acp_protocol::AcpStopReason;
        use ferrohost_contracts::interactive::TurnDelivery;

        for timed_out_prompt in [false, true] {
            let (e_sent_tx, e_sent_rx) = std::sync::mpsc::channel();
            let (send_dup_tx, send_dup_rx) = std::sync::mpsc::channel();
            let (handled_tx, handled_rx) = std::sync::mpsc::channel();
            let (dup_handled_tx, dup_handled_rx) = std::sync::mpsc::channel();

            let (mut transport, server) = spawn_fake_server(move |s| {
                s.disable_permission_publish_sync();
                s.handle_standard_initialize();
                s.handle_standard_session_new(TEST_SESSION_ID);
                let p = s.expect_method("session/prompt");
                s.send_permission_request(
                    json!("P"),
                    TEST_SESSION_ID,
                    "T",
                    standard_permission_options(),
                );
                let reply = s.read_frame().expect("permission reply P");
                assert_eq!(reply["id"], json!("P"));
                assert_eq!(reply["result"]["outcome"]["optionId"], "opt-allow-once");
                // Send unrequested `PromptResult(Cancelled)` right after full-line write, BEFORE
                // local publication `P` runs, so `P` drains it at `received_at_publish_seq == 0`.
                s.send_result(&p["id"], json!({ "stopReason": "cancelled" }));
                e_sent_tx.send(()).unwrap();

                send_dup_rx.recv_timeout(TIMEOUT).unwrap();
                s.send_permission_request(
                    json!("P"),
                    TEST_SESSION_ID,
                    "T-dup-wepr-timeout",
                    standard_permission_options(),
                );
                assert!(s.read_frame().is_none());
            });
            assert!(transport.is_nonblocking());
            // Frames: init (1), session/new (2), perm P (3), PromptResult(cancelled) (4),
            // duplicate perm P (5).
            transport.notify_after_handled_frames(4, handled_tx);
            transport.notify_after_handled_frames(5, dup_handled_tx);

            let session = AcpSession::launch_with_transport(
                launch_cfg(),
                binding_seed(),
                transport,
                None,
                TIMEOUT,
            )
            .unwrap();
            let wait_gate = arm_reader_before_wait_readable_gate(session.conn.conn_id, 3);
            let h = session
                .start_turn(
                    TurnRequest::new(session.binding(), "R-wepr-timeout").unwrap(),
                    "turn 1 wepr respond timeout",
                )
                .unwrap();
            let req = session.wait_for_pending_permission(TIMEOUT).unwrap();
            assert!(wait_gate.wait_until_paused(TIMEOUT));
            if timed_out_prompt {
                assert!(
                    session
                        .wait_for_turn(&h, Duration::from_millis(5))
                        .is_outcome_unknown()
                );
            }

            let response = PendingPermission::new(req.clone())
                .unwrap()
                .decide(&req, PermissionDecision::AllowOnce)
                .unwrap();
            let rpc_id = RpcId::String("P".to_owned());
            let publish_gate = arm_before_publish_io_epoch_gate(session.conn.conn_id);

            let outcome = thread::scope(|scope| {
                let replied = scope.spawn(|| session.respond(response, Duration::from_millis(80)));
                assert!(publish_gate.wait_until_paused(TIMEOUT));
                e_sent_rx.recv_timeout(TIMEOUT).unwrap();
                // Release publication `P` while `reader_loop` remains parked at `wait_gate`:
                // `P` drains `PromptResult(Cancelled)` into epoch 0 (`seq = 0`), publishes
                // `seq = 1`, promotes `in_flight_permissions`, and then `respond()` times out at
                // `now >= deadline` BEFORE `reader_loop` handles Frame 4.
                publish_gate.release();
                replied.join().unwrap()
            });

            assert!(
                matches!(
                    &outcome,
                    TurnDeliveryOutcome::OutcomeUnknown { stage, message }
                        if stage == "session/request_permission"
                            && message.contains("awaiting permission progress confirmation")
                ),
                "timed_out_prompt={timed_out_prompt}: expected respond() wait-loop timeout OutcomeUnknown, got {outcome:?}"
            );
            {
                let guard = session.conn.state.0.lock().unwrap();
                assert!(guard.transmitting_permission.is_none());
                assert!(guard.in_flight_permissions.is_empty());
                let exit = guard
                    .unconfirmed_permission_exits
                    .get(&rpc_id)
                    .expect("timeout exit metadata must be preserved before reader handles cancel");
                assert_eq!(exit.prompt_rpc_id.as_ref(), Some(h.rpc_id()));
                assert_eq!(exit.published_seq, 1);
                assert!(!exit.unprovable_receive_order);
                assert!(guard.uncertain_permission_fence_ids.is_empty());
            }
            assert_eq!(
                session.observe(session.binding(), TIMEOUT),
                Ok(AdapterReadiness::Busy)
            );

            // Now let `reader_loop` handle the pre-`P` unrequested `PromptResult(Cancelled)`.
            wait_gate.release();
            handled_rx.recv_timeout(TIMEOUT).unwrap();

            if !timed_out_prompt {
                assert!(session.wait_for_turn(&h, TIMEOUT).is_accepted());
                assert_eq!(session.last_stop_reason(), Some(AcpStopReason::Cancelled));
            }
            assert!(session.pending_permissions().is_empty());
            assert!(session.pending_interactive_permissions().is_empty());
            assert!(
                session.pending_acp_permissions().is_empty(),
                "timed_out_prompt={timed_out_prompt}: pending_acp_permissions must be empty after cancel transfer"
            );
            {
                let guard = session.conn.state.0.lock().unwrap();
                assert!(guard.transmitting_permission.is_none());
                assert!(guard.in_flight_permissions.is_empty());
                assert!(
                    guard.unconfirmed_permission_exits.is_empty(),
                    "timed_out_prompt={timed_out_prompt}: unconfirmed_permission_exits must be cleared on cancel"
                );
                assert!(
                    guard.uncertain_permission_fence_ids.contains(&rpc_id),
                    "timed_out_prompt={timed_out_prompt}: uncertain_permission_fence_ids must hold P"
                );
                assert!(guard.unresolved_permission_scopes.contains_key(&rpc_id));
                assert!(!guard.protocol_integrity_fence);
            }
            assert_eq!(
                session.observe(session.binding(), TIMEOUT),
                Ok(AdapterReadiness::Busy)
            );

            let deliver_rejected = session.deliver(
                TurnRequest::new(session.binding(), "R-wepr-timeout-followup").unwrap(),
                "queued turn 2",
                TIMEOUT,
            );
            assert!(
                matches!(
                    &deliver_rejected,
                    TurnDeliveryOutcome::Rejected { reason }
                        if reason.contains("fenced after an unconfirmed permission decision")
                ),
                "timed_out_prompt={timed_out_prompt}: follow-up deliver must reject, got {deliver_rejected:?}"
            );
            assert_eq!(server.recorder.prompt_count(), 1);
            assert_eq!(server.recorder.permission_responses().len(), 1);

            send_dup_tx.send(()).unwrap();
            dup_handled_rx.recv_timeout(TIMEOUT).unwrap();
            assert!(session.pending_permissions().is_empty());
            assert!(session.pending_acp_permissions().is_empty());
            assert_eq!(
                session.observe(session.binding(), TIMEOUT),
                Ok(AdapterReadiness::Unknown)
            );
            {
                let guard = session.conn.state.0.lock().unwrap();
                assert!(guard.protocol_integrity_fence);
            }

            let rec = server.recorder.clone();
            drop(session);
            server.join();
            assert_eq!(rec.prompt_count(), 1);
            assert_eq!(rec.permission_responses().len(), 1);
        }
    }

    /// An ordinary confirmed operator interrupt (`TurnInterrupt::interrupt`,
    /// `cancel_in_progress > 0`) AFTER `respond()` has already timed out (recording an entry in
    /// `unconfirmed_permission_exits`) MUST still clean up cleanly without latching
    /// `uncertain_permission_fence_ids`, restoring `ReadyIdle` so a follow-up turn delivers
    /// cleanly.
    #[test]
    fn operator_interrupt_after_permission_respond_timeout_cleans_up_without_uncertain_fence() {
        use ferrohost_antigravity_acp_protocol::AcpStopReason;
        use ferrohost_contracts::interactive::{TurnDelivery, TurnInterrupt};

        let (transport, server) = spawn_fake_server(move |s| {
            s.handle_standard_initialize();
            s.handle_standard_session_new(TEST_SESSION_ID);
            let p1 = s.expect_method("session/prompt");
            s.send_update(
                TEST_SESSION_ID,
                json!({
                    "sessionUpdate": "user_message_chunk",
                    "messageId": "turn-to-int-1",
                    "content": { "type": "text", "text": "slow permission then interrupt" }
                }),
                None,
            );
            s.send_permission_request(
                json!("P-to-int"),
                TEST_SESSION_ID,
                "T-to-int",
                standard_permission_options(),
            );
            let reply = s.read_frame().expect("permission reply P-to-int");
            assert_eq!(reply["id"], json!("P-to-int"));
            // Intentionally send no tool progress so `respond()` times out into
            // `unconfirmed_permission_exits`, then wait for the operator's `session/cancel`.
            let cancel = s.expect_method("session/cancel");
            assert_eq!(cancel["params"]["sessionId"], TEST_SESSION_ID);
            s.send_result(&p1["id"], json!({ "stopReason": "cancelled" }));

            let p2 = s.expect_method("session/prompt");
            s.send_update(
                TEST_SESSION_ID,
                json!({
                    "sessionUpdate": "user_message_chunk",
                    "messageId": "turn-to-int-2",
                    "content": { "type": "text", "text": "follow-up after timeout interrupt" }
                }),
                None,
            );
            s.send_result(&p2["id"], json!({ "stopReason": "end_turn" }));
            assert!(s.read_frame().is_none());
        });

        let session = AcpSession::launch_with_transport(
            launch_cfg(),
            binding_seed(),
            transport,
            None,
            TIMEOUT,
        )
        .unwrap();
        let binding = session.binding().clone();
        let h1 = session
            .start_turn(
                TurnRequest::new(&binding, "R-to-int-1").unwrap(),
                "slow permission then interrupt",
            )
            .unwrap();
        let req = session.wait_for_pending_permission(TIMEOUT).unwrap();
        let response = PendingPermission::new(req.clone())
            .unwrap()
            .decide(&req, PermissionDecision::AllowOnce)
            .unwrap();
        let rpc_id = RpcId::String("P-to-int".to_owned());

        let perm_outcome = session.respond(response, Duration::from_millis(80));
        assert!(
            matches!(
                &perm_outcome,
                TurnDeliveryOutcome::OutcomeUnknown { stage, message }
                    if stage == "session/request_permission"
                        && message.contains("awaiting permission progress confirmation")
            ),
            "expected respond() timeout OutcomeUnknown, got {perm_outcome:?}"
        );
        {
            let guard = session.conn.state.0.lock().unwrap();
            assert!(guard.in_flight_permissions.is_empty());
            assert!(guard.unconfirmed_permission_exits.contains_key(&rpc_id));
            assert!(guard.uncertain_permission_fence_ids.is_empty());
        }
        assert_eq!(
            session.observe(&binding, TIMEOUT),
            Ok(AdapterReadiness::Busy)
        );

        let interrupt_outcome = session.interrupt(&binding, "turn-to-int-1", TIMEOUT);
        assert_eq!(
            interrupt_outcome,
            TurnDeliveryOutcome::Accepted {
                turn_id: Some("turn-to-int-1".to_owned()),
            }
        );
        assert!(session.wait_for_turn(&h1, TIMEOUT).is_accepted());
        assert_eq!(session.last_stop_reason(), Some(AcpStopReason::Cancelled));
        {
            let guard = session.conn.state.0.lock().unwrap();
            assert!(guard.uncertain_permission_fence_ids.is_empty());
            assert!(guard.unconfirmed_permission_exits.is_empty());
            assert!(guard.in_flight_permissions.is_empty());
            assert!(guard.unresolved_permission_scopes.is_empty());
        }
        assert!(session.pending_permissions().is_empty());
        assert!(session.pending_acp_permissions().is_empty());
        assert_eq!(
            session.observe(&binding, TIMEOUT),
            Ok(AdapterReadiness::ReadyIdle)
        );
        assert_eq!(
            session.deliver(
                TurnRequest::new(&binding, "R-to-int-2").unwrap(),
                "follow-up after timeout interrupt",
                TIMEOUT,
            ),
            TurnDeliveryOutcome::Accepted {
                turn_id: Some("turn-to-int-2".to_owned()),
            }
        );

        drop(session);
        server.join();
    }

    /// Deterministic zero-sleep paired regression for `retain_uncertain_s5_permissions_on_cancel`
    /// under `cancel_in_progress > 0`:
    /// 1. Pre-`P` buffered `PromptResult(Cancelled)` (`WEPR`, `received_at_publish_seq == 0 <
    ///    published_seq == 1`) -> `respond()` times out into `unconfirmed_permission_exits` (or
    ///    stays in `in_flight_permissions`) -> later `TurnInterrupt::interrupt()` acquires
    ///    `WriterLease`, increments `cancel_in_progress`, and stalls before byte 1 via
    ///    `PreWriteStallThenZeroByteFailWriter` -> `reader_loop` processes the pre-`P` cancel
    ///    while `cancel_in_progress == 1` -> `interrupt()` fails zero-byte (`Rejected`),
    ///    `perm_outcome` is `OutcomeUnknown`, `pending_permissions()` and
    ///    `pending_acp_permissions()` are empty, `uncertain_permission_fence_ids` contains `"P"`,
    ///    `observe() == Busy`, follow-up `deliver()` is `Rejected`, `prompt_count == 1`, and
    ///    `permission_responses().len() == 1`.
    /// 2. Paired confirmed post-`P` `interrupt()` after `respond()` timeout (`PromptResult(Cancelled)`
    ///    sent only after `session/cancel`, so `received_at_publish_seq == 1 >= published_seq == 1`
    ///    and `!unprovable_receive_order`) still cleans up cleanly without latching
    ///    `uncertain_permission_fence_ids`, restoring `ReadyIdle` so a follow-up prompt delivers.
    #[test]
    fn wepr_pre_p_cancel_stalled_zero_byte_interrupt_fences_paired_with_post_p_cleanup() {
        use ferrohost_antigravity_acp_protocol::AcpStopReason;
        use ferrohost_contracts::interactive::{TurnDelivery, TurnInterrupt};

        // Part 1: pre-`P` buffered PromptResult(Cancelled) MUST fence even if a later
        // `TurnInterrupt::interrupt()` starts (`cancel_in_progress > 0`) and stalls pre-write
        // before failing zero-byte (tested both after `respond()` times out into
        // `unconfirmed_permission_exits` and while `respond()` is still in `in_flight_permissions`).
        for respond_timed_out_before_interrupt in [true, false] {
            let (e_sent_tx, e_sent_rx) = std::sync::mpsc::channel();
            let (cancel_entered_tx, cancel_entered_rx) = std::sync::mpsc::channel();
            let (cancel_release_tx, cancel_release_rx) = std::sync::mpsc::channel();
            let (cancel_handled_tx, cancel_handled_rx) = std::sync::mpsc::channel();

            let (mut transport, server) = spawn_fake_server(move |s| {
                s.disable_permission_publish_sync();
                s.handle_standard_initialize();
                s.handle_standard_session_new(TEST_SESSION_ID);
                let p = s.expect_method("session/prompt");
                s.send_update(
                    TEST_SESSION_ID,
                    json!({
                        "sessionUpdate": "user_message_chunk",
                        "messageId": "turn-wepr-stalled-int-1",
                        "content": { "type": "text", "text": "wepr then stalled interrupt" }
                    }),
                    None,
                );
                s.send_permission_request(
                    json!("P"),
                    TEST_SESSION_ID,
                    "T",
                    standard_permission_options(),
                );
                let reply = s.read_frame().expect("permission reply P");
                assert_eq!(reply["id"], json!("P"));
                assert_eq!(reply["result"]["outcome"]["optionId"], "opt-allow-once");
                // Send unrequested `PromptResult(Cancelled)` immediately after `W`, BEFORE `P`,
                // so `P` drains it into epoch 0 (`received_at_publish_seq == 0 < published_seq == 1`).
                s.send_result(&p["id"], json!({ "stopReason": "cancelled" }));
                e_sent_tx.send(()).unwrap();
                // Neither `session/cancel` (zero-byte failure) nor any follow-up `session/prompt`
                // may ever reach the wire.
                assert!(s.read_frame().is_none());
            });
            assert!(transport.is_nonblocking());
            transport.writer = Box::new(PreWriteStallThenZeroByteFailWriter {
                inner: transport.writer,
                needle: "session/cancel",
                entered_tx: Some(cancel_entered_tx),
                release_rx: Some(cancel_release_rx),
            });
            // Frames: init (1), session/new (2), user_message_chunk (3), perm P (4),
            // PromptResult(cancelled) (5).
            transport.notify_after_handled_frames(5, cancel_handled_tx);

            let session = AcpSession::launch_with_transport(
                launch_cfg(),
                binding_seed(),
                transport,
                None,
                TIMEOUT,
            )
            .unwrap();
            let binding = session.binding().clone();
            let wait_gate = arm_reader_before_wait_readable_gate(session.conn.conn_id, 4);
            let h = session
                .start_turn(
                    TurnRequest::new(&binding, "R-wepr-stalled-int-1").unwrap(),
                    "wepr then stalled interrupt",
                )
                .unwrap();
            let req = session.wait_for_pending_permission(TIMEOUT).unwrap();
            assert!(wait_gate.wait_until_paused(TIMEOUT));

            let response = PendingPermission::new(req.clone())
                .unwrap()
                .decide(&req, PermissionDecision::AllowOnce)
                .unwrap();
            let rpc_id = RpcId::String("P".to_owned());
            let publish_gate = arm_before_publish_io_epoch_gate(session.conn.conn_id);

            let (perm_outcome, interrupt_outcome) = if respond_timed_out_before_interrupt {
                let perm_outcome = thread::scope(|scope| {
                    let replied =
                        scope.spawn(|| session.respond(response, Duration::from_millis(80)));
                    assert!(publish_gate.wait_until_paused(TIMEOUT));
                    e_sent_rx.recv_timeout(TIMEOUT).unwrap();
                    // `P` drains pre-`P` cancel at seq 0, publishes seq 1, and `respond()` times
                    // out into `unconfirmed_permission_exits` while `reader_loop` stays parked.
                    publish_gate.release();
                    replied.join().unwrap()
                });
                {
                    let guard = session.conn.state.0.lock().unwrap();
                    assert!(guard.transmitting_permission.is_none());
                    assert!(guard.in_flight_permissions.is_empty());
                    let exit = guard
                        .unconfirmed_permission_exits
                        .get(&rpc_id)
                        .expect("respond() timeout must record unconfirmed_permission_exits");
                    assert_eq!(exit.prompt_rpc_id.as_ref(), Some(h.rpc_id()));
                    assert_eq!(exit.published_seq, 1);
                    assert!(!exit.unprovable_receive_order);
                    assert!(guard.uncertain_permission_fence_ids.is_empty());
                }

                let interrupt_outcome = thread::scope(|scope| {
                    let interrupting = scope
                        .spawn(|| session.interrupt(&binding, "turn-wepr-stalled-int-1", TIMEOUT));
                    // Wait until `interrupt()` has incremented `cancel_in_progress` and stalled
                    // pre-write before byte 1.
                    cancel_entered_rx.recv_timeout(TIMEOUT).unwrap();
                    {
                        let guard = session.conn.state.0.lock().unwrap();
                        assert_eq!(guard.cancel_in_progress, 1);
                        assert!(guard.unconfirmed_permission_exits.contains_key(&rpc_id));
                    }
                    // Release `reader_loop` to handle the pre-`P` PromptResult(Cancelled) WHILE
                    // `cancel_in_progress == 1`, then fail `interrupt()` with zero bytes written.
                    wait_gate.release();
                    cancel_handled_rx.recv_timeout(TIMEOUT).unwrap();
                    cancel_release_tx.send(()).unwrap();
                    interrupting.join().unwrap()
                });
                (perm_outcome, interrupt_outcome)
            } else {
                thread::scope(|scope| {
                    let replied = scope.spawn(|| session.respond(response, TIMEOUT));
                    assert!(publish_gate.wait_until_paused(TIMEOUT));
                    e_sent_rx.recv_timeout(TIMEOUT).unwrap();
                    publish_gate.release();

                    // Spawn `interrupt()` now: `WriterLease` strictly orders it after `respond()`'s
                    // `W` + `P`, so once `cancel_entered_rx` fires `in_flight_permissions` is
                    // already promoted with `published_seq == 1` and `cancel_in_progress == 1`.
                    let interrupting = scope
                        .spawn(|| session.interrupt(&binding, "turn-wepr-stalled-int-1", TIMEOUT));
                    cancel_entered_rx.recv_timeout(TIMEOUT).unwrap();
                    {
                        let guard = session.conn.state.0.lock().unwrap();
                        assert_eq!(guard.cancel_in_progress, 1);
                        let in_flight = guard.in_flight_permissions.get(&rpc_id).expect(
                            "in_flight_permissions must hold P before reader handles cancel",
                        );
                        assert_eq!(in_flight.published_seq, 1);
                        assert!(!in_flight.unprovable_receive_order);
                    }
                    wait_gate.release();
                    cancel_handled_rx.recv_timeout(TIMEOUT).unwrap();
                    cancel_release_tx.send(()).unwrap();
                    (replied.join().unwrap(), interrupting.join().unwrap())
                })
            };

            assert!(
                matches!(
                    &perm_outcome,
                    TurnDeliveryOutcome::OutcomeUnknown { stage, .. }
                        if stage == "session/request_permission"
                ),
                "respond_timed_out={respond_timed_out_before_interrupt}: expected permission OutcomeUnknown, got {perm_outcome:?}"
            );
            assert!(
                matches!(
                    &interrupt_outcome,
                    TurnDeliveryOutcome::Rejected { reason }
                        if reason.contains("session/cancel")
                ),
                "respond_timed_out={respond_timed_out_before_interrupt}: proved zero-byte cancel failure must return Rejected, got {interrupt_outcome:?}"
            );
            assert_eq!(session.active_interrupt_target(), None);
            assert!(session.wait_for_turn(&h, TIMEOUT).is_accepted());
            assert_eq!(session.last_stop_reason(), Some(AcpStopReason::Cancelled));
            assert!(session.pending_permissions().is_empty());
            assert!(session.pending_interactive_permissions().is_empty());
            assert!(session.pending_acp_permissions().is_empty());
            {
                let guard = session.conn.state.0.lock().unwrap();
                assert_eq!(guard.cancel_in_progress, 0);
                assert!(guard.transmitting_permission.is_none());
                assert!(guard.in_flight_permissions.is_empty());
                assert!(guard.unconfirmed_permission_exits.is_empty());
                assert!(
                    guard.uncertain_permission_fence_ids.contains(&rpc_id),
                    "respond_timed_out={respond_timed_out_before_interrupt}: pre-P cancel must latch uncertain_permission_fence_ids even when cancel_in_progress > 0"
                );
                assert!(guard.unresolved_permission_scopes.contains_key(&rpc_id));
                assert!(!guard.protocol_integrity_fence);
            }
            assert_eq!(
                session.observe(&binding, TIMEOUT),
                Ok(AdapterReadiness::Busy),
                "respond_timed_out={respond_timed_out_before_interrupt}: observe() must stay Busy"
            );
            let followup = session.deliver(
                TurnRequest::new(&binding, "R-wepr-stalled-int-followup").unwrap(),
                "must be rejected under S5 fence",
                TIMEOUT,
            );
            assert!(
                matches!(
                    &followup,
                    TurnDeliveryOutcome::Rejected { reason }
                        if reason.contains("fenced after an unconfirmed permission decision")
                ),
                "respond_timed_out={respond_timed_out_before_interrupt}: follow-up deliver must reject, got {followup:?}"
            );

            let rec = server.recorder.clone();
            drop(session);
            server.join();
            assert_eq!(rec.prompt_count(), 1);
            assert_eq!(rec.permission_responses().len(), 1);
        }

        // Part 2: paired confirmed post-`P` `interrupt()` after `respond()` timeout (`PromptResult`
        // emitted only after `session/cancel`, so `received_at_publish_seq == 1 >= published_seq`
        // and `!unprovable_receive_order`) MUST clean up without latching S5 and restore ReadyIdle.
        {
            let (transport, server) = spawn_fake_server(move |s| {
                s.handle_standard_initialize();
                s.handle_standard_session_new(TEST_SESSION_ID);
                let p1 = s.expect_method("session/prompt");
                s.send_update(
                    TEST_SESSION_ID,
                    json!({
                        "sessionUpdate": "user_message_chunk",
                        "messageId": "turn-post-p-int-1",
                        "content": { "type": "text", "text": "post-P interrupt" }
                    }),
                    None,
                );
                s.send_permission_request(
                    json!("P"),
                    TEST_SESSION_ID,
                    "T",
                    standard_permission_options(),
                );
                let reply = s.read_frame().expect("permission reply P");
                assert_eq!(reply["id"], json!("P"));
                assert_eq!(reply["result"]["outcome"]["optionId"], "opt-allow-once");
                let cancel = s.expect_method("session/cancel");
                assert_eq!(cancel["params"]["sessionId"], TEST_SESSION_ID);
                s.send_result(&p1["id"], json!({ "stopReason": "cancelled" }));

                let p2 = s.expect_method("session/prompt");
                s.send_update(
                    TEST_SESSION_ID,
                    json!({
                        "sessionUpdate": "user_message_chunk",
                        "messageId": "turn-post-p-int-2",
                        "content": { "type": "text", "text": "follow-up after confirmed post-P interrupt" }
                    }),
                    None,
                );
                s.send_result(&p2["id"], json!({ "stopReason": "end_turn" }));
                assert!(s.read_frame().is_none());
            });

            let session = AcpSession::launch_with_transport(
                launch_cfg(),
                binding_seed(),
                transport,
                None,
                TIMEOUT,
            )
            .unwrap();
            let binding = session.binding().clone();
            let h1 = session
                .start_turn(
                    TurnRequest::new(&binding, "R-post-p-int-1").unwrap(),
                    "post-P interrupt",
                )
                .unwrap();
            let req = session.wait_for_pending_permission(TIMEOUT).unwrap();
            let response = PendingPermission::new(req.clone())
                .unwrap()
                .decide(&req, PermissionDecision::AllowOnce)
                .unwrap();
            let rpc_id = RpcId::String("P".to_owned());

            let perm_outcome = session.respond(response, Duration::from_millis(80));
            assert!(matches!(
                &perm_outcome,
                TurnDeliveryOutcome::OutcomeUnknown { stage, .. }
                    if stage == "session/request_permission"
            ));
            {
                let guard = session.conn.state.0.lock().unwrap();
                assert!(guard.unconfirmed_permission_exits.contains_key(&rpc_id));
                assert!(guard.uncertain_permission_fence_ids.is_empty());
            }

            let interrupt_outcome = session.interrupt(&binding, "turn-post-p-int-1", TIMEOUT);
            assert_eq!(
                interrupt_outcome,
                TurnDeliveryOutcome::Accepted {
                    turn_id: Some("turn-post-p-int-1".to_owned()),
                }
            );
            assert!(session.wait_for_turn(&h1, TIMEOUT).is_accepted());
            assert_eq!(session.last_stop_reason(), Some(AcpStopReason::Cancelled));
            assert!(session.pending_permissions().is_empty());
            assert!(session.pending_acp_permissions().is_empty());
            {
                let guard = session.conn.state.0.lock().unwrap();
                assert_eq!(guard.cancel_in_progress, 0);
                assert!(guard.unconfirmed_permission_exits.is_empty());
                assert!(guard.uncertain_permission_fence_ids.is_empty());
                assert!(guard.unresolved_permission_scopes.is_empty());
            }
            assert_eq!(
                session.observe(&binding, TIMEOUT),
                Ok(AdapterReadiness::ReadyIdle)
            );
            assert_eq!(
                session.deliver(
                    TurnRequest::new(&binding, "R-post-p-int-2").unwrap(),
                    "follow-up after confirmed post-P interrupt",
                    TIMEOUT,
                ),
                TurnDeliveryOutcome::Accepted {
                    turn_id: Some("turn-post-p-int-2".to_owned()),
                }
            );

            let rec = server.recorder.clone();
            drop(session);
            server.join();
            assert_eq!(rec.prompt_count(), 2);
            assert_eq!(rec.permission_responses().len(), 1);
        }
    }

    /// Schedule S6 (`WPER`): valid immediate post-publication replies (tool / chunk / end_turn)
    /// MUST be accepted in BOTH `SessionState` lock orders on the non-blocking transport.
    #[test]
    fn s6_wper_valid_immediate_replies_accept_in_both_lock_orders() {
        for event in [
            OrderingEvent::Tool,
            OrderingEvent::Chunk,
            OrderingEvent::EndTurn,
        ] {
            for reader_wins_state_lock in [true, false] {
                let (handled_tx, handled_rx) = std::sync::mpsc::channel();
                let (mut transport, server) = spawn_fake_server(move |s| {
                    s.handle_standard_initialize();
                    s.handle_standard_session_new(TEST_SESSION_ID);
                    let p = s.expect_method("session/prompt");
                    s.send_permission_request(
                        json!("P"),
                        TEST_SESSION_ID,
                        "T",
                        standard_permission_options(),
                    );
                    // Default `sync_permission_publish = true` guarantees E is sent strictly AFTER P.
                    let reply = s.read_frame().expect("permission reply P");
                    assert_eq!(reply["id"], json!("P"));
                    event.send(s, &p["id"]);
                    while s.read_frame().is_some() {}
                });
                assert!(transport.is_nonblocking());
                transport.notify_after_handled_frames(4, handled_tx);

                let session = AcpSession::launch_with_transport(
                    launch_cfg(),
                    binding_seed(),
                    transport,
                    None,
                    TIMEOUT,
                )
                .unwrap();
                let _h = session
                    .start_turn(TurnRequest::new(session.binding(), "R").unwrap(), "x")
                    .unwrap();
                let req = session.wait_for_pending_permission(TIMEOUT).unwrap();
                let response = PendingPermission::new(req.clone())
                    .unwrap()
                    .decide(&req, event.decision())
                    .unwrap();

                let rpc_id = RpcId::String("P".to_owned());
                let reader_gate = arm_reader_before_state_lock_gate(session.conn.conn_id);
                let writer_gate =
                    arm_after_full_line_before_arm_gate(session.conn.conn_id, rpc_id.clone());

                let outcome = thread::scope(|scope| {
                    let replied = scope.spawn(|| session.respond(response, TIMEOUT));
                    assert!(writer_gate.wait_until_paused(TIMEOUT));
                    assert!(reader_gate.wait_until_paused(TIMEOUT));
                    if reader_wins_state_lock {
                        reader_gate.release();
                        handled_rx.recv_timeout(TIMEOUT).unwrap();
                        writer_gate.release();
                    } else {
                        writer_gate.release();
                        {
                            let (lock, cvar) = &*session.conn.state;
                            let guard = lock.lock().unwrap();
                            let (guard, _) = cvar
                                .wait_timeout_while(guard, TIMEOUT, |st| {
                                    st.transmitting_permission.is_some()
                                })
                                .unwrap();
                            assert!(guard.in_flight_permissions.contains_key(&rpc_id));
                        }
                        reader_gate.release();
                        handled_rx.recv_timeout(TIMEOUT).unwrap();
                    }
                    replied.join().unwrap()
                });

                let rec = server.recorder.clone();
                drop(session);
                server.join();
                assert_eq!(rec.permission_responses().len(), 1);
                assert!(
                    outcome.is_accepted(),
                    "S6 WPER ({event:?}, reader_wins_state_lock={reader_wins_state_lock}) must accept, got {outcome:?}"
                );
            }
        }
    }

    /// Jarvis `edges.py` #2 (`EofInGap`): `P` drains complete frame(s) + trailing unterminated
    /// frame + `EOF` while `reader_loop` is in the gap before `wait_readable()`. ALL queued lines
    /// and trailing bytes MUST be delivered at old `seq = 0` BEFORE `EOF`, with zero lost bytes
    /// and zero false confirmation.
    #[test]
    fn eof_in_gap_delivers_all_complete_and_unterminated_trailing_frames_at_old_seq_before_eof() {
        let (send_eof_burst_tx, send_eof_burst_rx) = std::sync::mpsc::channel();
        let (eof_sent_tx, eof_sent_rx) = std::sync::mpsc::channel();

        let (transport, server) = spawn_fake_server(move |s| {
            s.disable_permission_publish_sync();
            s.handle_standard_initialize();
            s.handle_standard_session_new(TEST_SESSION_ID);
            let _p = s.expect_method("session/prompt");
            s.send_permission_request(
                json!("P"),
                TEST_SESSION_ID,
                "T",
                standard_permission_options(),
            );
            send_eof_burst_rx.recv_timeout(TIMEOUT).unwrap();

            // Two complete `\n`-terminated frames PLUS a trailing UNTERMINATED JSON frame (no `\n`)
            // followed immediately by stdout EOF.
            s.send_update(
                TEST_SESSION_ID,
                json!({
                    "sessionUpdate": "usage_update",
                    "used": 777,
                    "size": 10000
                }),
                None,
            );
            s.send_update(
                TEST_SESSION_ID,
                json!({
                    "sessionUpdate": "tool_call_update",
                    "toolCallId": "T",
                    "status": "completed"
                }),
                None,
            );
            let trailing = serde_json::to_string(&json!({
                "jsonrpc": "2.0",
                "method": "session/update",
                "params": {
                    "sessionId": TEST_SESSION_ID,
                    "update": {
                        "sessionUpdate": "agent_message_chunk",
                        "messageId": "msg-unterminated-eof",
                        "content": { "type": "text", "text": "tail" }
                    }
                }
            }))
            .unwrap();
            s.send_raw_bytes(trailing.as_bytes());
            s.close_stdout();
            eof_sent_tx.send(()).unwrap();
            while s.read_frame().is_some() {}
        });
        assert!(transport.is_nonblocking());

        let session = AcpSession::launch_with_transport(
            launch_cfg(),
            binding_seed(),
            transport,
            None,
            TIMEOUT,
        )
        .unwrap();
        let wait_gate = arm_reader_before_wait_readable_gate(session.conn.conn_id, 3);
        let _h = session
            .start_turn(TurnRequest::new(session.binding(), "R").unwrap(), "x")
            .unwrap();
        let req = session.wait_for_pending_permission(TIMEOUT).unwrap();
        assert!(wait_gate.wait_until_paused(TIMEOUT));

        send_eof_burst_tx.send(()).unwrap();
        eof_sent_rx.recv_timeout(TIMEOUT).unwrap();

        let response = PendingPermission::new(req.clone())
            .unwrap()
            .decide(&req, PermissionDecision::AllowOnce)
            .unwrap();
        let rpc_id = RpcId::String("P".to_owned());
        let writer_gate = arm_after_full_line_before_arm_gate(session.conn.conn_id, rpc_id);

        let (outcome, elapsed) = thread::scope(|scope| {
            let replied = scope.spawn(|| session.respond(response, TIMEOUT));
            // P drains both complete frames, the unterminated trailing frame, AND EOF at seq=0!
            assert!(writer_gate.wait_until_paused(TIMEOUT));
            let t0 = Instant::now();
            writer_gate.release();
            wait_gate.release();
            (replied.join().unwrap(), t0.elapsed())
        });

        // Wait until `reader_loop` has processed EOF cleanly.
        {
            let (lock, cvar) = &*session.conn.state;
            let guard = lock.lock().unwrap();
            let (guard, _) = cvar
                .wait_timeout_while(guard, TIMEOUT, |st| !st.reader_closed)
                .unwrap();
            assert!(guard.reader_closed);
            assert!(
                guard.reader_error.is_none(),
                "clean EofInGap must not record a reader error, got {:?}",
                guard.reader_error
            );
        }

        assert!(
            outcome.is_outcome_unknown(),
            "EofInGap pre-W tool_call_update must not confirm, got {outcome:?}"
        );
        assert!(
            elapsed < Duration::from_millis(500),
            "EofInGap must exit promptly without hanging (elapsed={elapsed:?})"
        );
        assert_eq!(
            session.usage_snapshot().and_then(|u| u.used_tokens),
            Some(777),
            "first complete pre-EOF frame must be delivered"
        );
        {
            let guard = session.conn.state.0.lock().unwrap();
            let fence_turn_id = guard
                .tracker
                .as_ref()
                .and_then(|t| t.unconfirmed_fence())
                .and_then(|f| f.observed_turn_id.as_deref());
            assert_eq!(
                fence_turn_id,
                Some("msg-unterminated-eof"),
                "trailing unterminated frame must be delivered BEFORE EOF transitioned the active prompt into the unconfirmed fence"
            );
        }

        let rec = server.recorder.clone();
        drop(session);
        server.join();
        assert_eq!(rec.permission_responses().len(), 1);
    }

    /// Bounded drain cap (`max_pre_publish_drain_bytes`) hit during `P` with unread bytes still in
    /// stdout MUST latch `unprovable_receive_order` and fail closed (`OutcomeUnknown`, zero replay)
    /// EVEN when `reader_loop` wins the next `SessionState` lock and receives `tool_call_update`
    /// at `seq = 1`.
    #[test]
    fn bounded_drain_cap_during_publish_fails_closed_when_reader_wins_state_lock() {
        let (send_backlog_tx, send_backlog_rx) = std::sync::mpsc::channel();
        let (backlog_sent_tx, backlog_sent_rx) = std::sync::mpsc::channel();
        let (handled_tx, handled_rx) = std::sync::mpsc::channel();

        let (mut transport, server) = spawn_fake_server(move |s| {
            s.disable_permission_publish_sync();
            s.handle_standard_initialize();
            s.handle_standard_session_new(TEST_SESSION_ID);
            let _p = s.expect_method("session/prompt");
            s.send_permission_request(
                json!("P"),
                TEST_SESSION_ID,
                "T",
                standard_permission_options(),
            );
            send_backlog_rx.recv_timeout(TIMEOUT).unwrap();
            // Frame 4 (> 64 bytes) + Frame 5 (`tool_call_update(completed)`).
            s.send_update(
                TEST_SESSION_ID,
                json!({
                    "sessionUpdate": "usage_update",
                    "used": 1234,
                    "size": 1000000
                }),
                None,
            );
            s.send_update(
                TEST_SESSION_ID,
                json!({
                    "sessionUpdate": "tool_call_update",
                    "toolCallId": "T",
                    "status": "completed"
                }),
                None,
            );
            backlog_sent_tx.send(()).unwrap();
            while s.read_frame().is_some() {}
        });
        assert!(transport.is_nonblocking());
        transport.set_epoch_limits_for_test(64, 4096);
        transport.notify_after_handled_frames(5, handled_tx);

        let session = AcpSession::launch_with_transport(
            launch_cfg(),
            binding_seed(),
            transport,
            None,
            TIMEOUT,
        )
        .unwrap();
        let wait_gate = arm_reader_before_wait_readable_gate(session.conn.conn_id, 3);
        let _h = session
            .start_turn(TurnRequest::new(session.binding(), "R").unwrap(), "x")
            .unwrap();
        let req = session.wait_for_pending_permission(TIMEOUT).unwrap();
        assert!(wait_gate.wait_until_paused(TIMEOUT));

        send_backlog_tx.send(()).unwrap();
        backlog_sent_rx.recv_timeout(TIMEOUT).unwrap();

        let response = PendingPermission::new(req.clone())
            .unwrap()
            .decide(&req, PermissionDecision::AllowOnce)
            .unwrap();
        let rpc_id = RpcId::String("P".to_owned());
        let writer_gate = arm_after_full_line_before_arm_gate(session.conn.conn_id, rpc_id.clone());

        let (outcome, elapsed) = thread::scope(|scope| {
            let replied = scope.spawn(|| session.respond(response, TIMEOUT));
            // P hits `max_pre_publish_drain_bytes = 64`, sees unread bytes, latches `unprovable`.
            assert!(writer_gate.wait_until_paused(TIMEOUT));
            // Release reader FIRST so `reader_loop` WINS the next `SessionState` lock and
            // processes Frame 5 (`tool_call_update(completed)`) at `seq = 1`!
            wait_gate.release();
            handled_rx.recv_timeout(TIMEOUT).unwrap();
            {
                let guard = session.conn.state.0.lock().unwrap();
                assert!(guard.transmitting_permission.is_none());
                assert!(
                    guard
                        .in_flight_permissions
                        .get(&rpc_id)
                        .is_some_and(|inf| inf.unprovable_receive_order && !inf.confirmed),
                    "reader-wins promotion must copy unprovable_receive_order and refuse confirmation"
                );
            }
            let t0 = Instant::now();
            writer_gate.release();
            (replied.join().unwrap(), t0.elapsed())
        });

        let rec = server.recorder.clone();
        drop(session);
        server.join();
        assert_eq!(rec.permission_responses().len(), 1);
        assert!(
            matches!(
                outcome,
                TurnDeliveryOutcome::OutcomeUnknown { ref stage, ref message }
                    if stage == "session/request_permission" && message.contains("unprovable")
            ),
            "drain cap must fail closed to OutcomeUnknown, got {outcome:?}"
        );
        assert!(
            elapsed < Duration::from_millis(500),
            "unprovable_receive_order must exit respond() promptly (elapsed={elapsed:?})"
        );
    }

    /// Total queue cap (`max_epoch_queue_bytes`) hit during `P` with unread bytes remaining MUST
    /// latch `unprovable_receive_order` and fail closed (`OutcomeUnknown`, zero replay) EVEN when
    /// `reader_loop` wins the next `SessionState` lock.
    #[test]
    fn total_epoch_queue_cap_during_publish_fails_closed_when_reader_wins_state_lock() {
        let (send_backlog_tx, send_backlog_rx) = std::sync::mpsc::channel();
        let (backlog_sent_tx, backlog_sent_rx) = std::sync::mpsc::channel();
        let (handled_tx, handled_rx) = std::sync::mpsc::channel();

        let (mut transport, server) = spawn_fake_server(move |s| {
            s.disable_permission_publish_sync();
            s.handle_standard_initialize();
            s.handle_standard_session_new(TEST_SESSION_ID);
            let _p = s.expect_method("session/prompt");
            s.send_permission_request(
                json!("P"),
                TEST_SESSION_ID,
                "T",
                standard_permission_options(),
            );
            send_backlog_rx.recv_timeout(TIMEOUT).unwrap();
            // Send 24 `usage_update` frames (~3 KiB total) + `tool_call_update(completed)` so
            // total queued bytes exceed `max_epoch_queue_bytes = 2048` while staying well below
            // `max_pre_publish_drain_bytes = 8192` (and allowing handshake frames <= 2048 bytes).
            for i in 0..24u64 {
                s.send_update(
                    TEST_SESSION_ID,
                    json!({
                        "sessionUpdate": "usage_update",
                        "used": 200 + i,
                        "size": 1000000
                    }),
                    None,
                );
            }
            s.send_update(
                TEST_SESSION_ID,
                json!({
                    "sessionUpdate": "tool_call_update",
                    "toolCallId": "T",
                    "status": "completed"
                }),
                None,
            );
            backlog_sent_tx.send(()).unwrap();
            while s.read_frame().is_some() {}
        });
        assert!(transport.is_nonblocking());
        transport.set_epoch_limits_for_test(8192, 2048);
        // Frames: init(1), new(2), perm(3), 24 usage_updates(4..27), tool_call_update(28).
        transport.notify_after_handled_frames(28, handled_tx);

        let session = AcpSession::launch_with_transport(
            launch_cfg(),
            binding_seed(),
            transport,
            None,
            TIMEOUT,
        )
        .unwrap();
        let wait_gate = arm_reader_before_wait_readable_gate(session.conn.conn_id, 3);
        let _h = session
            .start_turn(TurnRequest::new(session.binding(), "R").unwrap(), "x")
            .unwrap();
        let req = session.wait_for_pending_permission(TIMEOUT).unwrap();
        assert!(wait_gate.wait_until_paused(TIMEOUT));

        send_backlog_tx.send(()).unwrap();
        backlog_sent_rx.recv_timeout(TIMEOUT).unwrap();

        let response = PendingPermission::new(req.clone())
            .unwrap()
            .decide(&req, PermissionDecision::AllowOnce)
            .unwrap();
        let rpc_id = RpcId::String("P".to_owned());
        let writer_gate = arm_after_full_line_before_arm_gate(session.conn.conn_id, rpc_id.clone());

        let outcome = thread::scope(|scope| {
            let replied = scope.spawn(|| session.respond(response, TIMEOUT));
            assert!(writer_gate.wait_until_paused(TIMEOUT));
            // Release reader FIRST so `reader_loop` pops Frame 4, frees queue space, reads Frame 5
            // at `seq = 1`, and wins the `SessionState` lock!
            wait_gate.release();
            handled_rx.recv_timeout(TIMEOUT).unwrap();
            {
                let guard = session.conn.state.0.lock().unwrap();
                assert!(
                    guard
                        .in_flight_permissions
                        .get(&rpc_id)
                        .is_some_and(|inf| inf.unprovable_receive_order && !inf.confirmed),
                    "total queue cap must block confirmation even when reader wins SessionState lock"
                );
            }
            writer_gate.release();
            replied.join().unwrap()
        });

        let rec = server.recorder.clone();
        drop(session);
        server.join();
        assert_eq!(rec.permission_responses().len(), 1);
        assert!(
            matches!(
                outcome,
                TurnDeliveryOutcome::OutcomeUnknown { ref stage, ref message }
                    if stage == "session/request_permission" && message.contains("unprovable")
            ),
            "queue cap must fail closed to OutcomeUnknown, got {outcome:?}"
        );
    }

    /// Oversize frame (`> MAX_FRAME_BYTES`) observed during `P` MUST latch `FrameTooLarge` and
    /// `unprovable_receive_order`, failing closed EVEN when `reader_loop` wins the next
    /// `SessionState` lock.
    #[test]
    fn oversize_frame_too_large_during_publish_fails_closed_when_reader_wins_state_lock() {
        let (send_oversize_tx, send_oversize_rx) = std::sync::mpsc::channel();
        let (oversize_sent_tx, oversize_sent_rx) = std::sync::mpsc::channel();

        let (mut transport, server) = spawn_fake_server(move |s| {
            s.disable_permission_publish_sync();
            s.handle_standard_initialize();
            s.handle_standard_session_new(TEST_SESSION_ID);
            let _p = s.expect_method("session/prompt");
            s.send_permission_request(
                json!("P"),
                TEST_SESSION_ID,
                "T",
                standard_permission_options(),
            );
            send_oversize_rx.recv_timeout(TIMEOUT).unwrap();
            let mut oversize = vec![b'x'; MAX_FRAME_BYTES + 32];
            oversize.push(b'\n');
            s.send_raw_bytes(&oversize);
            oversize_sent_tx.send(()).unwrap();
            while s.read_frame().is_some() {}
        });
        assert!(transport.is_nonblocking());
        transport.set_epoch_limits_for_test(MAX_FRAME_BYTES + 4096, MAX_FRAME_BYTES + 8192);

        let session = AcpSession::launch_with_transport(
            launch_cfg(),
            binding_seed(),
            transport,
            None,
            TIMEOUT,
        )
        .unwrap();
        let wait_gate = arm_reader_before_wait_readable_gate(session.conn.conn_id, 3);
        let _h = session
            .start_turn(TurnRequest::new(session.binding(), "R").unwrap(), "x")
            .unwrap();
        let req = session.wait_for_pending_permission(TIMEOUT).unwrap();
        assert!(wait_gate.wait_until_paused(TIMEOUT));

        send_oversize_tx.send(()).unwrap();
        oversize_sent_rx.recv_timeout(TIMEOUT).unwrap();

        let response = PendingPermission::new(req.clone())
            .unwrap()
            .decide(&req, PermissionDecision::AllowOnce)
            .unwrap();
        let rpc_id = RpcId::String("P".to_owned());
        let writer_gate = arm_after_full_line_before_arm_gate(session.conn.conn_id, rpc_id);

        let outcome = thread::scope(|scope| {
            let replied = scope.spawn(|| session.respond(response, TIMEOUT));
            assert!(writer_gate.wait_until_paused(TIMEOUT));
            // Let `reader_loop` run first and close with `FrameTooLarge` BEFORE `after_write()`.
            wait_gate.release();
            {
                let (lock, cvar) = &*session.conn.state;
                let guard = lock.lock().unwrap();
                let (guard, _) = cvar
                    .wait_timeout_while(guard, TIMEOUT, |st| !st.reader_closed)
                    .unwrap();
                assert!(matches!(
                    guard.reader_error,
                    Some(AcpClientError::Protocol(
                        AcpProtocolError::FrameTooLarge { .. }
                    ))
                ));
            }
            writer_gate.release();
            replied.join().unwrap()
        });

        let rec = server.recorder.clone();
        drop(session);
        server.join();
        assert_eq!(rec.permission_responses().len(), 1);
        assert!(
            outcome.is_outcome_unknown(),
            "oversize FrameTooLarge during P must fail closed, got {outcome:?}"
        );
    }

    /// Stdout `try_read` I/O error during `P` (even after draining a valid `tool_call_update`)
    /// MUST latch `terminal_error` + `unprovable_receive_order` and fail closed EVEN when
    /// `reader_loop` wins the next `SessionState` lock.
    #[test]
    fn stdout_try_read_io_error_during_publish_fails_closed_when_reader_wins_state_lock() {
        struct FailAfterArmedRead {
            inner: PipeReader,
            arm_fail_after_next_bytes: Arc<AtomicBool>,
            saw_bytes_since_arm: bool,
        }

        impl NonBlockingAcpReader for FailAfterArmedRead {
            fn try_read(&mut self, buf: &mut [u8]) -> io::Result<TryReadStatus> {
                if self.saw_bytes_since_arm {
                    return Err(io::Error::other("injected stdout read EIO during publish"));
                }
                let res = self.inner.try_read(buf)?;
                if matches!(res, TryReadStatus::Bytes(n) if n > 0)
                    && self.arm_fail_after_next_bytes.load(Ordering::Acquire)
                {
                    self.saw_bytes_since_arm = true;
                }
                Ok(res)
            }

            fn is_readable_nonblocking(&self) -> io::Result<bool> {
                self.inner.is_readable_nonblocking()
            }
        }

        let (c2s_reader, c2s_writer) = crate::fake_server::pipe_pair();
        let (s2c_reader, s2c_waiter, mut s2c_writer) = pipe_pair_with_waiter();
        let control = Arc::new(FakeProcessControl::new());
        let arm_fail = Arc::new(AtomicBool::new(false));
        let sent_replies = Arc::new(Mutex::new(Vec::<serde_json::Value>::new()));
        let sent_replies_server = Arc::clone(&sent_replies);

        let (send_event_tx, send_event_rx) = std::sync::mpsc::channel();
        let (event_sent_tx, event_sent_rx) = std::sync::mpsc::channel();

        let server_thread = thread::spawn(move || {
            use std::io::{BufReader, Write};
            let mut reader = BufReader::new(c2s_reader);
            let send = |w: &mut crate::fake_server::PipeWriter, val: &serde_json::Value| {
                let mut line = val.to_string();
                line.push('\n');
                let _ = w.write_all(line.as_bytes());
                let _ = w.flush();
            };
            let read = |r: &mut BufReader<PipeReader>| -> Option<serde_json::Value> {
                let line = crate::process::read_acp_frame_line(r).unwrap()?;
                Some(serde_json::from_str(&line).unwrap())
            };

            let init = read(&mut reader).unwrap();
            send(
                &mut s2c_writer,
                &json!({ "jsonrpc": "2.0", "id": init["id"], "result": standard_initialize_result() }),
            );
            let new_req = read(&mut reader).unwrap();
            send(
                &mut s2c_writer,
                &json!({
                    "jsonrpc": "2.0",
                    "id": new_req["id"],
                    "result": {
                        "sessionId": TEST_SESSION_ID,
                        "configOptions": carbon_config_options(),
                    }
                }),
            );
            let _prompt = read(&mut reader).unwrap();
            send(
                &mut s2c_writer,
                &json!({
                    "jsonrpc": "2.0",
                    "id": "P",
                    "method": "session/request_permission",
                    "params": {
                        "sessionId": TEST_SESSION_ID,
                        "toolCall": {
                            "toolCallId": "T",
                            "title": "Run tool",
                            "kind": "execute",
                            "status": "pending"
                        },
                        "options": standard_permission_options(),
                    }
                }),
            );
            send_event_rx.recv_timeout(TIMEOUT).unwrap();
            send(
                &mut s2c_writer,
                &json!({
                    "jsonrpc": "2.0",
                    "method": "session/update",
                    "params": {
                        "sessionId": TEST_SESSION_ID,
                        "update": {
                            "sessionUpdate": "tool_call_update",
                            "toolCallId": "T",
                            "status": "completed"
                        }
                    }
                }),
            );
            event_sent_tx.send(()).unwrap();

            while let Some(frame) = read(&mut reader) {
                if frame.get("result").is_some() {
                    sent_replies_server.lock().unwrap().push(frame);
                }
            }
        });

        let transport = AcpTransport::new_nonblocking(
            Box::new(FailAfterArmedRead {
                inner: s2c_reader,
                arm_fail_after_next_bytes: Arc::clone(&arm_fail),
                saw_bytes_since_arm: false,
            }),
            s2c_waiter,
            Box::new(c2s_writer),
            control as Arc<dyn AcpProcessControl>,
        );
        assert!(transport.is_nonblocking());

        let session = AcpSession::launch_with_transport(
            launch_cfg(),
            binding_seed(),
            transport,
            None,
            TIMEOUT,
        )
        .unwrap();
        let wait_gate = arm_reader_before_wait_readable_gate(session.conn.conn_id, 3);
        let _h = session
            .start_turn(TurnRequest::new(session.binding(), "R").unwrap(), "x")
            .unwrap();
        let req = session.wait_for_pending_permission(TIMEOUT).unwrap();
        assert!(wait_gate.wait_until_paused(TIMEOUT));

        arm_fail.store(true, Ordering::Release);
        send_event_tx.send(()).unwrap();
        event_sent_rx.recv_timeout(TIMEOUT).unwrap();

        let response = PendingPermission::new(req.clone())
            .unwrap()
            .decide(&req, PermissionDecision::AllowOnce)
            .unwrap();
        let rpc_id = RpcId::String("P".to_owned());
        let writer_gate = arm_after_full_line_before_arm_gate(session.conn.conn_id, rpc_id);

        let outcome = thread::scope(|scope| {
            let replied = scope.spawn(|| session.respond(response, TIMEOUT));
            // P drains `tool_call_update(completed)`, then hits `Err(EIO)` on the next `try_read`.
            assert!(writer_gate.wait_until_paused(TIMEOUT));
            // Release reader FIRST: Step 1 MUST observe `terminal_error` before buffered lines and
            // close the reader before `after_write()` runs!
            wait_gate.release();
            {
                let (lock, cvar) = &*session.conn.state;
                let guard = lock.lock().unwrap();
                let (guard, _) = cvar
                    .wait_timeout_while(guard, TIMEOUT, |st| !st.reader_closed)
                    .unwrap();
                assert!(matches!(
                    guard.reader_error,
                    Some(AcpClientError::Transport(ref msg)) if msg.contains("injected stdout read EIO")
                ));
            }
            writer_gate.release();
            replied.join().unwrap()
        });

        drop(session);
        server_thread.join().unwrap();
        assert_eq!(sent_replies.lock().unwrap().len(), 1);
        assert!(
            outcome.is_outcome_unknown(),
            "stdout read error during P must fail closed, got {outcome:?}"
        );
    }

    /// Observes when `reader_loop` is genuinely parked inside `inner.wait_readable()` without
    /// altering wake semantics or introducing any sleeps.
    struct ParkObservingWaiter<W> {
        inner: Arc<W>,
        parked: (Mutex<bool>, Condvar),
    }

    impl<W> ParkObservingWaiter<W> {
        fn new(inner: Arc<W>) -> Self {
            Self {
                inner,
                parked: (Mutex::new(false), Condvar::new()),
            }
        }

        fn wait_until_parked(&self, timeout: Duration) -> bool {
            let (lock, cvar) = &self.parked;
            let guard = lock.lock().unwrap_or_else(|e| e.into_inner());
            let (guard, _) = cvar
                .wait_timeout_while(guard, timeout, |is_parked| !*is_parked)
                .unwrap_or_else(|e| e.into_inner());
            *guard
        }
    }

    impl<W: AcpReadWaiter> AcpReadWaiter for ParkObservingWaiter<W> {
        fn wait_readable(&self) -> io::Result<()> {
            struct ClearOnExit<'a>(&'a (Mutex<bool>, Condvar));
            impl Drop for ClearOnExit<'_> {
                fn drop(&mut self) {
                    let (lock, cvar) = self.0;
                    *lock.lock().unwrap_or_else(|e| e.into_inner()) = false;
                    cvar.notify_all();
                }
            }
            {
                let (lock, cvar) = &self.parked;
                *lock.lock().unwrap_or_else(|e| e.into_inner()) = true;
                cvar.notify_all();
            }
            let _clear = ClearOnExit(&self.parked);
            self.inner.wait_readable()
        }

        fn wake(&self) {
            self.inner.wake();
        }

        fn retire(&self) {
            self.inner.retire();
        }
    }

    /// Invalid `TryReadStatus::Bytes(0)` or `TryReadStatus::Bytes(n > to_read)` returned by a
    /// custom `NonBlockingAcpReader` (during either `publish_after_full_line` or
    /// `pop_or_try_read_locked`) MUST fail closed to `OutcomeUnknown` with zero panic or spin.
    #[test]
    fn invalid_nonblocking_read_byte_counts_fail_closed_without_panic_or_spin() {
        #[derive(Clone, Copy, Debug)]
        enum BadCount {
            Zero,
            ExceedsCapacity,
        }
        #[derive(Clone, Copy, Debug)]
        enum TriggerSite {
            DuringPublish,
            DuringReaderPop,
        }

        struct InjectBadCountReader {
            inner: PipeReader,
            armed: Arc<AtomicBool>,
            bad_count: BadCount,
            injected_calls: Arc<std::sync::atomic::AtomicUsize>,
        }

        impl NonBlockingAcpReader for InjectBadCountReader {
            fn try_read(&mut self, buf: &mut [u8]) -> io::Result<TryReadStatus> {
                if self.armed.load(Ordering::Acquire) {
                    self.injected_calls.fetch_add(1, Ordering::AcqRel);
                    return Ok(match self.bad_count {
                        BadCount::Zero => TryReadStatus::Bytes(0),
                        BadCount::ExceedsCapacity => TryReadStatus::Bytes(buf.len() + 1),
                    });
                }
                self.inner.try_read(buf)
            }

            fn is_readable_nonblocking(&self) -> io::Result<bool> {
                self.inner.is_readable_nonblocking()
            }
        }

        for bad_count in [BadCount::Zero, BadCount::ExceedsCapacity] {
            for site in [TriggerSite::DuringPublish, TriggerSite::DuringReaderPop] {
                let (c2s_reader, c2s_writer) = crate::fake_server::pipe_pair();
                let (s2c_reader, s2c_waiter, mut s2c_writer) = pipe_pair_with_waiter();
                let waiter_handle = Arc::clone(&s2c_waiter);
                let control = Arc::new(FakeProcessControl::new());
                let armed = Arc::new(AtomicBool::new(false));
                let injected_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
                let sent_replies = Arc::new(Mutex::new(Vec::<serde_json::Value>::new()));
                let sent_replies_server = Arc::clone(&sent_replies);

                let server_thread = thread::spawn(move || {
                    use std::io::{BufReader, Write};
                    let mut reader = BufReader::new(c2s_reader);
                    let send = |w: &mut crate::fake_server::PipeWriter, val: &serde_json::Value| {
                        let mut line = val.to_string();
                        line.push('\n');
                        let _ = w.write_all(line.as_bytes());
                        let _ = w.flush();
                    };
                    let read = |r: &mut BufReader<PipeReader>| -> Option<serde_json::Value> {
                        let line = crate::process::read_acp_frame_line(r).unwrap()?;
                        Some(serde_json::from_str(&line).unwrap())
                    };

                    let init = read(&mut reader).unwrap();
                    send(
                        &mut s2c_writer,
                        &json!({ "jsonrpc": "2.0", "id": init["id"], "result": standard_initialize_result() }),
                    );
                    let new_req = read(&mut reader).unwrap();
                    send(
                        &mut s2c_writer,
                        &json!({
                            "jsonrpc": "2.0",
                            "id": new_req["id"],
                            "result": {
                                "sessionId": TEST_SESSION_ID,
                                "configOptions": carbon_config_options(),
                            }
                        }),
                    );
                    let _prompt = read(&mut reader).unwrap();
                    send(
                        &mut s2c_writer,
                        &json!({
                            "jsonrpc": "2.0",
                            "id": "P",
                            "method": "session/request_permission",
                            "params": {
                                "sessionId": TEST_SESSION_ID,
                                "toolCall": {
                                    "toolCallId": "T",
                                    "title": "Run tool",
                                    "kind": "execute",
                                    "status": "pending"
                                },
                                "options": standard_permission_options(),
                            }
                        }),
                    );
                    while let Some(frame) = read(&mut reader) {
                        if frame.get("result").is_some() {
                            sent_replies_server.lock().unwrap().push(frame);
                        }
                    }
                });

                let transport = AcpTransport::new_nonblocking(
                    Box::new(InjectBadCountReader {
                        inner: s2c_reader,
                        armed: Arc::clone(&armed),
                        bad_count,
                        injected_calls: Arc::clone(&injected_calls),
                    }),
                    s2c_waiter,
                    Box::new(c2s_writer),
                    control as Arc<dyn AcpProcessControl>,
                );
                assert!(transport.is_nonblocking());

                let session = AcpSession::launch_with_transport(
                    launch_cfg(),
                    binding_seed(),
                    transport,
                    None,
                    TIMEOUT,
                )
                .unwrap();
                let wait_gate = arm_reader_before_wait_readable_gate(session.conn.conn_id, 3);
                let _h = session
                    .start_turn(TurnRequest::new(session.binding(), "R").unwrap(), "x")
                    .unwrap();
                let req = session.wait_for_pending_permission(TIMEOUT).unwrap();
                assert!(wait_gate.wait_until_paused(TIMEOUT));

                if matches!(site, TriggerSite::DuringPublish) {
                    armed.store(true, Ordering::Release);
                }

                let response = PendingPermission::new(req.clone())
                    .unwrap()
                    .decide(&req, PermissionDecision::AllowOnce)
                    .unwrap();
                let rpc_id = RpcId::String("P".to_owned());
                let writer_gate = arm_after_full_line_before_arm_gate(session.conn.conn_id, rpc_id);

                let outcome = thread::scope(|scope| {
                    let replied = scope.spawn(|| session.respond(response, TIMEOUT));
                    assert!(writer_gate.wait_until_paused(TIMEOUT));
                    if matches!(site, TriggerSite::DuringReaderPop) {
                        armed.store(true, Ordering::Release);
                        waiter_handle.wake();
                    }
                    wait_gate.release();
                    {
                        let (lock, cvar) = &*session.conn.state;
                        let guard = lock.lock().unwrap();
                        let (guard, _) = cvar
                            .wait_timeout_while(guard, TIMEOUT, |st| !st.reader_closed)
                            .unwrap();
                        assert!(
                            matches!(
                                guard.reader_error,
                                Some(AcpClientError::Transport(ref msg))
                                    if msg.contains("invalid non-blocking read byte count")
                            ),
                            "expected latched invalid byte count transport error for ({bad_count:?}, {site:?}), got {:?}",
                            guard.reader_error
                        );
                    }
                    writer_gate.release();
                    replied.join().unwrap()
                });

                drop(session);
                server_thread.join().unwrap();
                assert_eq!(sent_replies.lock().unwrap().len(), 1);
                assert_eq!(
                    injected_calls.load(Ordering::Acquire),
                    1,
                    "invalid byte count ({bad_count:?}, {site:?}) must fail once with zero spin"
                );
                assert!(
                    outcome.is_outcome_unknown(),
                    "invalid byte count ({bad_count:?}, {site:?}) must fail closed, got {outcome:?}"
                );
            }
        }
    }

    /// Real Unix `os.pipe()` (`UnixNonBlockingStdout` + `UnixPipeReadWaiter`) end-to-end
    /// `AcpSession` test covering live `O_NONBLOCK` + `poll`, immediate valid reply (`Accepted`),
    /// pre-LF drain (`OutcomeUnknown`), and `shutdown()` waking a parked `poll()` while stdout
    /// stays open.
    #[cfg(unix)]
    #[test]
    fn unix_os_pipe_end_to_end_session_ordering_drain_and_shutdown_wake() {
        use std::fs::File;
        use std::io::{BufReader, Write};

        use crate::process::{test_unix_cloexec_pipe, unix_nonblocking_fd_reader};

        let (c2s_read_fd, c2s_write_fd) = test_unix_cloexec_pipe();
        let (s2c_read_fd, s2c_write_fd) = test_unix_cloexec_pipe();

        let (stdout_reader, raw_stdout_waiter) = unix_nonblocking_fd_reader(s2c_read_fd).unwrap();
        let stdout_waiter = Arc::new(ParkObservingWaiter::new(raw_stdout_waiter));
        let shutdown_waiter = Arc::clone(&stdout_waiter);
        let client_writer = File::from(c2s_write_fd);
        let server_reader_file = File::from(c2s_read_fd);
        let mut server_writer_file = File::from(s2c_write_fd);
        let control = Arc::new(FakeProcessControl::new());
        let server_control = Arc::clone(&control);

        let (send_pre_w_tx, send_pre_w_rx) = std::sync::mpsc::channel();
        let (pre_w_sent_tx, pre_w_sent_rx) = std::sync::mpsc::channel();
        let (release_server_stdout_tx, release_server_stdout_rx) = std::sync::mpsc::channel();
        let perm_reply_count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let perm_reply_count_server = Arc::clone(&perm_reply_count);
        let extra_frames = Arc::new(Mutex::new(Vec::<serde_json::Value>::new()));
        let extra_frames_server = Arc::clone(&extra_frames);

        let server_thread = thread::spawn(move || {
            let mut reader = BufReader::new(server_reader_file);
            let send = |w: &mut File, val: &serde_json::Value| {
                let mut line = val.to_string();
                line.push('\n');
                let _ = w.write_all(line.as_bytes());
                let _ = w.flush();
            };
            let read = |r: &mut BufReader<File>| -> Option<serde_json::Value> {
                let line = crate::process::read_acp_frame_line(r).unwrap()?;
                Some(serde_json::from_str(&line).unwrap())
            };

            let init = read(&mut reader).unwrap();
            send(
                &mut server_writer_file,
                &json!({ "jsonrpc": "2.0", "id": init["id"], "result": standard_initialize_result() }),
            );
            let new_req = read(&mut reader).unwrap();
            send(
                &mut server_writer_file,
                &json!({
                    "jsonrpc": "2.0",
                    "id": new_req["id"],
                    "result": {
                        "sessionId": TEST_SESSION_ID,
                        "configOptions": carbon_config_options(),
                    }
                }),
            );

            // Turn 1: Valid post-publication reply -> Accepted.
            let p1 = read(&mut reader).unwrap();
            send(
                &mut server_writer_file,
                &json!({
                    "jsonrpc": "2.0",
                    "id": "unix-p1",
                    "method": "session/request_permission",
                    "params": {
                        "sessionId": TEST_SESSION_ID,
                        "toolCall": {
                            "toolCallId": "unix-t1",
                            "title": "Run 1",
                            "kind": "execute",
                            "status": "pending"
                        },
                        "options": standard_permission_options(),
                    }
                }),
            );
            let r1 = read(&mut reader).unwrap();
            assert_eq!(r1["id"], json!("unix-p1"));
            perm_reply_count_server.fetch_add(1, Ordering::AcqRel);
            assert_eq!(
                server_control.wait_for_permission_line_published(1, TIMEOUT),
                crate::fake_server::PublishWaitOutcome::Published
            );
            send(
                &mut server_writer_file,
                &json!({
                    "jsonrpc": "2.0",
                    "method": "session/update",
                    "params": {
                        "sessionId": TEST_SESSION_ID,
                        "update": {
                            "sessionUpdate": "tool_call_update",
                            "toolCallId": "unix-t1",
                            "status": "completed"
                        }
                    }
                }),
            );
            send(
                &mut server_writer_file,
                &json!({
                    "jsonrpc": "2.0",
                    "id": p1["id"],
                    "result": { "stopReason": "end_turn" }
                }),
            );

            // Turn 2: Pre-W unread `PromptResult(end_turn)` drained by P over real Unix pipe!
            let p2 = read(&mut reader).unwrap();
            send(
                &mut server_writer_file,
                &json!({
                    "jsonrpc": "2.0",
                    "id": "unix-p2",
                    "method": "session/request_permission",
                    "params": {
                        "sessionId": TEST_SESSION_ID,
                        "toolCall": {
                            "toolCallId": "unix-t2",
                            "title": "Run 2",
                            "kind": "execute",
                            "status": "pending"
                        },
                        "options": standard_permission_options(),
                    }
                }),
            );
            send_pre_w_rx.recv_timeout(TIMEOUT).unwrap();
            send(
                &mut server_writer_file,
                &json!({
                    "jsonrpc": "2.0",
                    "id": p2["id"],
                    "result": { "stopReason": "end_turn" }
                }),
            );
            pre_w_sent_tx.send(()).unwrap();
            let r2 = read(&mut reader).unwrap();
            assert_eq!(r2["id"], json!("unix-p2"));
            perm_reply_count_server.fetch_add(1, Ordering::AcqRel);

            // Keep draining client stdin until EOF (closed by `session.shutdown()`) while keeping
            // `server_writer_file` (stdout write end) OPEN until the test verifies
            // `session.shutdown()` wakes real Unix `poll()` promptly without waiting for EOF.
            while let Some(extra) = read(&mut reader) {
                if extra.get("result").is_some() {
                    perm_reply_count_server.fetch_add(1, Ordering::AcqRel);
                }
                extra_frames_server.lock().unwrap().push(extra);
            }
            let _ = release_server_stdout_rx.recv_timeout(TIMEOUT);
            drop(server_writer_file);
        });

        let mut transport = AcpTransport::new_nonblocking(
            Box::new(stdout_reader),
            stdout_waiter,
            Box::new(client_writer),
            control as Arc<dyn AcpProcessControl>,
        );
        assert!(transport.is_nonblocking());
        let (turn2_settled_tx, turn2_settled_rx) = std::sync::mpsc::channel();
        // Frames: init(1), new(2), p1(3), tcu1(4), end1(5), p2(6), end2(7).
        transport.notify_after_handled_frames(7, turn2_settled_tx);

        let session = AcpSession::launch_with_transport(
            launch_cfg(),
            binding_seed(),
            transport,
            None,
            TIMEOUT,
        )
        .unwrap();

        // Turn 1: Valid immediate post-publication reply -> Accepted.
        let h1 = session
            .start_turn(
                TurnRequest::new(session.binding(), "unix-r1").unwrap(),
                "go",
            )
            .unwrap();
        let req1 = session.wait_for_pending_permission(TIMEOUT).unwrap();
        let resp1 = PendingPermission::new(req1.clone())
            .unwrap()
            .decide(&req1, PermissionDecision::AllowOnce)
            .unwrap();
        assert!(session.respond(resp1, TIMEOUT).is_accepted());
        assert!(session.wait_for_turn(&h1, TIMEOUT).is_accepted());

        // Turn 2: Pre-W unread `PromptResult(end_turn)` drained by P over real Unix pipe!
        let wait_gate = arm_reader_before_wait_readable_gate(session.conn.conn_id, 6);
        let _h2 = session
            .start_turn(
                TurnRequest::new(session.binding(), "unix-r2").unwrap(),
                "go2",
            )
            .unwrap();
        let req2 = session.wait_for_pending_permission(TIMEOUT).unwrap();
        assert!(wait_gate.wait_until_paused(TIMEOUT));

        send_pre_w_tx.send(()).unwrap();
        pre_w_sent_rx.recv_timeout(TIMEOUT).unwrap();

        let resp2 = PendingPermission::new(req2.clone())
            .unwrap()
            .decide(&req2, PermissionDecision::AllowOnce)
            .unwrap();
        let rpc_id2 = RpcId::String("unix-p2".to_owned());
        let writer_gate = arm_after_full_line_before_arm_gate(session.conn.conn_id, rpc_id2);
        let outcome2 = thread::scope(|scope| {
            let replied = scope.spawn(|| session.respond(resp2, TIMEOUT));
            assert!(writer_gate.wait_until_paused(TIMEOUT));
            writer_gate.release();
            wait_gate.release();
            turn2_settled_rx.recv_timeout(TIMEOUT).unwrap();
            replied.join().unwrap()
        });
        assert!(
            outcome2.is_outcome_unknown(),
            "Unix os.pipe pre-W end_turn drained during P must fail closed, got {outcome2:?}"
        );

        // Turn 3 / Shutdown: wait until `reader_loop` is genuinely parked in real Unix `poll()`
        // with stdout STILL OPEN. `session.shutdown()` must wake the self-wake pipe and join
        // `reader_loop` (`is_reader_done()`) strictly BEFORE the server releases stdout!
        assert!(
            shutdown_waiter.wait_until_parked(TIMEOUT),
            "reader_loop must be parked in Unix poll() before shutdown()"
        );
        assert!(
            !session.conn.is_reader_done(),
            "reader_loop must still be parked while stdout remains open"
        );
        let t0 = Instant::now();
        session.shutdown();
        let shutdown_elapsed = t0.elapsed();
        assert!(
            session.conn.is_reader_done(),
            "shutdown() must wake Unix poll() and join reader_loop strictly before stdout closes"
        );
        assert!(
            shutdown_elapsed < Duration::from_millis(500),
            "Unix self-wake pipe must wake poll() promptly on shutdown (elapsed={shutdown_elapsed:?})"
        );
        assert_eq!(
            session.observe(session.binding(), TIMEOUT),
            Ok(AdapterReadiness::Exited)
        );
        release_server_stdout_tx.send(()).unwrap();
        drop(session);
        server_thread.join().unwrap();
        let extras = extra_frames.lock().unwrap();
        assert!(
            extras.is_empty(),
            "unexpected extra client frames after unix-p2: {extras:?}"
        );
        assert_eq!(perm_reply_count.load(Ordering::Acquire), 2);
    }

    /// Partial write failure, cancellation racing with `P`, and `shutdown()` waking a parked
    /// `PipeReadWaiter::wait_readable()` while stdout remains open on the non-blocking path.
    #[test]
    fn nonblocking_partial_write_cancellation_and_shutdown_wake_behaviors() {
        // (a) Partial permission write retires stream, shuts down, and fails closed without arming.
        {
            struct FailMidPermissionWriter {
                inner: Box<dyn io::Write + Send>,
                failed: bool,
            }
            impl io::Write for FailMidPermissionWriter {
                fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
                    if self.failed {
                        return Err(io::Error::new(
                            io::ErrorKind::BrokenPipe,
                            "partial write failure",
                        ));
                    }
                    if String::from_utf8_lossy(buf).contains("optionId") && buf.len() > 8 {
                        self.failed = true;
                        return self.inner.write(&buf[..8]);
                    }
                    self.inner.write(buf)
                }
                fn flush(&mut self) -> io::Result<()> {
                    self.inner.flush()
                }
            }

            let (c2s_reader, c2s_writer) = crate::fake_server::pipe_pair();
            let (s2c_reader, s2c_waiter, mut s2c_writer) = pipe_pair_with_waiter();
            let control = Arc::new(FakeProcessControl::new());
            let server_thread = thread::spawn(move || {
                use std::io::{BufReader, Read, Write};
                let mut reader = BufReader::new(c2s_reader);
                let send = |w: &mut crate::fake_server::PipeWriter, val: &serde_json::Value| {
                    let mut line = val.to_string();
                    line.push('\n');
                    let _ = w.write_all(line.as_bytes());
                    let _ = w.flush();
                };
                let read = |r: &mut BufReader<PipeReader>| -> serde_json::Value {
                    let line = crate::process::read_acp_frame_line(r).unwrap().unwrap();
                    serde_json::from_str(&line).unwrap()
                };
                let init = read(&mut reader);
                send(
                    &mut s2c_writer,
                    &json!({ "jsonrpc": "2.0", "id": init["id"], "result": standard_initialize_result() }),
                );
                let new_req = read(&mut reader);
                send(
                    &mut s2c_writer,
                    &json!({
                        "jsonrpc": "2.0",
                        "id": new_req["id"],
                        "result": { "sessionId": TEST_SESSION_ID, "configOptions": carbon_config_options() }
                    }),
                );
                let _p = read(&mut reader);
                send(
                    &mut s2c_writer,
                    &json!({
                        "jsonrpc": "2.0",
                        "id": "P",
                        "method": "session/request_permission",
                        "params": {
                            "sessionId": TEST_SESSION_ID,
                            "toolCall": { "toolCallId": "T", "title": "Run", "kind": "execute", "status": "pending" },
                            "options": standard_permission_options(),
                        }
                    }),
                );
                let mut sink = [0u8; 256];
                while let Ok(n) = reader.read(&mut sink) {
                    if n == 0 {
                        break;
                    }
                }
            });

            let transport = AcpTransport::new_nonblocking(
                Box::new(s2c_reader),
                s2c_waiter,
                Box::new(FailMidPermissionWriter {
                    inner: Box::new(c2s_writer),
                    failed: false,
                }),
                Arc::clone(&control) as Arc<dyn AcpProcessControl>,
            );
            assert!(transport.is_nonblocking());
            let session = AcpSession::launch_with_transport(
                launch_cfg(),
                binding_seed(),
                transport,
                None,
                TIMEOUT,
            )
            .unwrap();
            let _h = session
                .start_turn(TurnRequest::new(session.binding(), "R").unwrap(), "x")
                .unwrap();
            let req = session.wait_for_pending_permission(TIMEOUT).unwrap();
            let resp = PendingPermission::new(req.clone())
                .unwrap()
                .decide(&req, PermissionDecision::AllowOnce)
                .unwrap();
            let outcome = session.respond(resp, TIMEOUT);
            assert!(outcome.is_outcome_unknown());
            assert!(control.was_shutdown());
            assert_eq!(
                session.conn.permission_publish_seq.load(Ordering::Acquire),
                0,
                "partial write before LF must never increment permission_publish_seq"
            );
            drop(session);
            server_thread.join().unwrap();
        }

        // (b) `PromptResult(cancelled)` arriving right after `P` while `after_write` is paused
        // fails closed promptly to `OutcomeUnknown` with zero replay.
        {
            let (handled_tx, handled_rx) = std::sync::mpsc::channel();
            let (mut transport, server) = spawn_fake_server(move |s| {
                s.handle_standard_initialize();
                s.handle_standard_session_new(TEST_SESSION_ID);
                let p = s.expect_method("session/prompt");
                s.send_permission_request(
                    json!("P"),
                    TEST_SESSION_ID,
                    "T",
                    standard_permission_options(),
                );
                let reply = s.read_frame().unwrap();
                assert_eq!(reply["id"], json!("P"));
                s.send_result(&p["id"], json!({ "stopReason": "cancelled" }));
                while s.read_frame().is_some() {}
            });
            assert!(transport.is_nonblocking());
            transport.notify_after_handled_frames(4, handled_tx);

            let session = AcpSession::launch_with_transport(
                launch_cfg(),
                binding_seed(),
                transport,
                None,
                TIMEOUT,
            )
            .unwrap();
            let _h = session
                .start_turn(TurnRequest::new(session.binding(), "R").unwrap(), "x")
                .unwrap();
            let req = session.wait_for_pending_permission(TIMEOUT).unwrap();
            let resp = PendingPermission::new(req.clone())
                .unwrap()
                .decide(&req, PermissionDecision::AllowOnce)
                .unwrap();
            let gate = arm_after_full_line_before_arm_gate(
                session.conn.conn_id,
                RpcId::String("P".to_owned()),
            );
            let (outcome, elapsed) = thread::scope(|scope| {
                let replied = scope.spawn(|| session.respond(resp, TIMEOUT));
                assert!(gate.wait_until_paused(TIMEOUT));
                handled_rx.recv_timeout(TIMEOUT).unwrap();
                let t0 = Instant::now();
                gate.release();
                (replied.join().unwrap(), t0.elapsed())
            });
            let rec = server.recorder.clone();
            drop(session);
            server.join();
            assert_eq!(rec.permission_responses().len(), 1);
            assert!(outcome.is_outcome_unknown());
            assert!(elapsed < Duration::from_millis(500));
        }

        // (c) `shutdown()` wakes `reader_loop` parked in `PipeReadWaiter::wait_readable()` and
        // joins the reader thread (`is_reader_done()`) strictly BEFORE the server closes stdout.
        {
            let (c2s_reader, c2s_writer) = crate::fake_server::pipe_pair();
            let (s2c_reader, raw_s2c_waiter, mut s2c_writer) = pipe_pair_with_waiter();
            let s2c_waiter = Arc::new(ParkObservingWaiter::new(raw_s2c_waiter));
            let shutdown_waiter = Arc::clone(&s2c_waiter);
            let control = Arc::new(FakeProcessControl::new());

            let (release_server_tx, release_server_rx) = std::sync::mpsc::channel();
            let (init_settled_tx, init_settled_rx) = std::sync::mpsc::channel();
            let server_thread = thread::spawn(move || {
                use std::io::{BufReader, Write};
                let mut reader = BufReader::new(c2s_reader);
                let send = |w: &mut crate::fake_server::PipeWriter, val: &serde_json::Value| {
                    let mut line = val.to_string();
                    line.push('\n');
                    let _ = w.write_all(line.as_bytes());
                    let _ = w.flush();
                };
                let read = |r: &mut BufReader<PipeReader>| -> serde_json::Value {
                    let line = crate::process::read_acp_frame_line(r).unwrap().unwrap();
                    serde_json::from_str(&line).unwrap()
                };
                let init = read(&mut reader);
                send(
                    &mut s2c_writer,
                    &json!({ "jsonrpc": "2.0", "id": init["id"], "result": standard_initialize_result() }),
                );
                let new_req = read(&mut reader);
                send(
                    &mut s2c_writer,
                    &json!({
                        "jsonrpc": "2.0",
                        "id": new_req["id"],
                        "result": { "sessionId": TEST_SESSION_ID, "configOptions": carbon_config_options() }
                    }),
                );
                let _ = release_server_rx.recv_timeout(TIMEOUT);
                drop(s2c_writer);
            });

            let mut transport = AcpTransport::new_nonblocking(
                Box::new(s2c_reader),
                s2c_waiter,
                Box::new(c2s_writer),
                control as Arc<dyn AcpProcessControl>,
            );
            assert!(transport.is_nonblocking());
            // Frames: initialize(1), session/new(2).
            transport.notify_after_handled_frames(2, init_settled_tx);

            let session = AcpSession::launch_with_transport(
                launch_cfg(),
                binding_seed(),
                transport,
                None,
                TIMEOUT,
            )
            .unwrap();
            init_settled_rx.recv_timeout(TIMEOUT).unwrap();
            assert!(
                shutdown_waiter.wait_until_parked(TIMEOUT),
                "reader_loop must be parked in PipeReadWaiter::wait_readable() before shutdown()"
            );
            assert!(
                !session.conn.is_reader_done(),
                "reader_loop must still be parked while stdout remains open"
            );

            let t0 = Instant::now();
            session.shutdown();
            let elapsed = t0.elapsed();
            assert!(
                session.conn.is_reader_done(),
                "shutdown() must wake PipeReadWaiter and join reader_loop strictly before stdout closes"
            );
            assert!(
                elapsed < Duration::from_millis(500),
                "shutdown() must wake PipeReadWaiter promptly while stdout stays open (elapsed={elapsed:?})"
            );
            assert_eq!(
                session.observe(session.binding(), TIMEOUT),
                Ok(AdapterReadiness::Exited)
            );
            release_server_tx.send(()).unwrap();
            drop(session);
            server_thread.join().unwrap();
        }
    }

    /// Real Unix pipe `AcpSession` regression tests verifying stdout and wake descriptors are
    /// closed immediately upon `session.shutdown()` AND upon malformed-JSON reader exit EVEN
    /// WHILE `AcpSession` / `RawConnection` remains alive.
    #[cfg(unix)]
    #[test]
    fn unix_session_reader_exit_releases_stdout_pipe_while_session_alive() {
        use std::fs::File;
        use std::io::{BufReader, Write};

        use crate::process::{
            test_unix_cloexec_pipe, test_unix_pipe_no_fork_guard, unix_nonblocking_fd_reader,
        };

        let _no_fork = test_unix_pipe_no_fork_guard();
        for malformed_exit in [false, true] {
            let (c2s_read_fd, c2s_write_fd) = test_unix_cloexec_pipe();
            let (s2c_read_fd, s2c_write_fd) = test_unix_cloexec_pipe();

            let (stdout_reader, stdout_waiter) = unix_nonblocking_fd_reader(s2c_read_fd).unwrap();
            let client_writer = File::from(c2s_write_fd);
            let server_reader_file = File::from(c2s_read_fd);
            let server_writer_file = File::from(s2c_write_fd);
            let control = Arc::new(FakeProcessControl::new());

            let (writer_back_tx, writer_back_rx) = std::sync::mpsc::channel();
            let server_thread = thread::spawn(move || {
                let mut reader = BufReader::new(server_reader_file);
                let mut writer = server_writer_file;
                let send = |w: &mut File, val: &serde_json::Value| {
                    let mut line = val.to_string();
                    line.push('\n');
                    w.write_all(line.as_bytes()).unwrap();
                    w.flush().unwrap();
                };
                let read = |r: &mut BufReader<File>| -> Option<serde_json::Value> {
                    let line = crate::process::read_acp_frame_line(r).unwrap()?;
                    Some(serde_json::from_str(&line).unwrap())
                };

                let init = read(&mut reader).unwrap();
                send(
                    &mut writer,
                    &json!({ "jsonrpc": "2.0", "id": init["id"], "result": standard_initialize_result() }),
                );
                let new_req = read(&mut reader).unwrap();
                send(
                    &mut writer,
                    &json!({
                        "jsonrpc": "2.0",
                        "id": new_req["id"],
                        "result": { "sessionId": TEST_SESSION_ID, "configOptions": carbon_config_options() }
                    }),
                );
                writer_back_tx.send(writer).unwrap();
                while read(&mut reader).is_some() {}
            });

            let transport = AcpTransport::new_nonblocking(
                Box::new(stdout_reader),
                stdout_waiter,
                Box::new(client_writer),
                control as Arc<dyn AcpProcessControl>,
            );
            let session = AcpSession::launch_with_transport(
                launch_cfg(),
                binding_seed(),
                transport,
                None,
                TIMEOUT,
            )
            .unwrap();
            let mut peer_stdout_writer = writer_back_rx.recv_timeout(TIMEOUT).unwrap();

            if malformed_exit {
                peer_stdout_writer.write_all(b"{malformed-json\n").unwrap();
                peer_stdout_writer.flush().unwrap();
                {
                    let (lock, cvar) = &*session.conn.state;
                    let guard = lock.lock().unwrap();
                    let (guard, _) = cvar
                        .wait_timeout_while(guard, TIMEOUT, |st| !st.reader_closed)
                        .unwrap();
                    assert!(guard.reader_closed);
                    assert!(guard.reader_error.is_some());
                }
                // Strictly BEFORE waiting for `is_reader_done()` or dropping `session`, the read
                // end of stdout must already be closed because retirement runs before
                // `mark_reader_closed`.
                let err = peer_stdout_writer.write(&[1]).unwrap_err();
                assert_eq!(
                    err.kind(),
                    io::ErrorKind::BrokenPipe,
                    "malformed-JSON reader exit must close stdout FD before reader_closed is visible"
                );
                let done_deadline = Instant::now() + TIMEOUT;
                while !session.conn.is_reader_done() {
                    assert!(
                        Instant::now() < done_deadline,
                        "reader thread did not finish"
                    );
                    thread::yield_now();
                }
                let err_after_done = peer_stdout_writer.write(&[1]).unwrap_err();
                assert_eq!(err_after_done.kind(), io::ErrorKind::BrokenPipe);
            } else {
                session.shutdown();
                assert!(session.conn.is_reader_done());
                let err = peer_stdout_writer.write(&[1]).unwrap_err();
                assert_eq!(
                    err.kind(),
                    io::ErrorKind::BrokenPipe,
                    "session.shutdown() must close stdout FD immediately while session remains alive"
                );
            }

            // Keep `session` alive across all assertions above, then drop cleanly.
            drop(session);
            server_thread.join().unwrap();
        }
    }

    /// Racing `EpochReadEngine::publish_after_full_line` against (or after) reader retirement
    /// MUST mark `unprovable_receive_order = true`, advance `permission_publish_seq`, and yield a
    /// clean terminal `OutcomeUnknown` without panicking or hanging.
    #[test]
    fn publish_after_full_line_racing_reader_retirement_marks_unprovable_outcome_unknown() {
        let (send_malformed_tx, send_malformed_rx) = std::sync::mpsc::channel();

        let (transport, server) = spawn_fake_server(move |s| {
            s.disable_permission_publish_sync();
            s.handle_standard_initialize();
            s.handle_standard_session_new(TEST_SESSION_ID);
            let _p = s.expect_method("session/prompt");
            s.send_permission_request(
                json!("P"),
                TEST_SESSION_ID,
                "T",
                standard_permission_options(),
            );
            let reply = s.read_frame().expect("permission reply P");
            assert_eq!(reply["id"], json!("P"));
            send_malformed_rx.recv_timeout(TIMEOUT).unwrap();
            s.send_raw("{malformed-json");
            while s.read_frame().is_some() {}
        });
        assert!(transport.is_nonblocking());

        let session = AcpSession::launch_with_transport(
            launch_cfg(),
            binding_seed(),
            transport,
            None,
            TIMEOUT,
        )
        .unwrap();
        let _h = session
            .start_turn(TurnRequest::new(session.binding(), "R").unwrap(), "x")
            .unwrap();
        let req = session.wait_for_pending_permission(TIMEOUT).unwrap();
        let response = PendingPermission::new(req.clone())
            .unwrap()
            .decide(&req, PermissionDecision::AllowOnce)
            .unwrap();

        let publish_epoch_gate = arm_before_publish_io_epoch_gate(session.conn.conn_id);
        let outcome = thread::scope(|scope| {
            let replied = scope.spawn(|| session.respond(response, TIMEOUT));
            // Pause writer strictly after full-line write and strictly before `io_epoch.lock()`.
            assert!(publish_epoch_gate.wait_until_paused(TIMEOUT));

            // Cause reader_loop_nonblocking to retire `EpochReadEngine` and exit cleanly.
            send_malformed_tx.send(()).unwrap();
            {
                let (lock, cvar) = &*session.conn.state;
                let guard = lock.lock().unwrap();
                let (guard, _) = cvar
                    .wait_timeout_while(guard, TIMEOUT, |st| !st.reader_closed)
                    .unwrap();
                assert!(guard.reader_closed);
            }
            let done_deadline = Instant::now() + TIMEOUT;
            while !session.conn.is_reader_done() {
                assert!(
                    Instant::now() < done_deadline,
                    "reader thread did not finish"
                );
                thread::yield_now();
            }

            // Release writer into `publish_after_full_line` after reader retirement.
            publish_epoch_gate.release();
            replied.join().unwrap()
        });

        assert_eq!(
            session.conn.permission_publish_seq.load(Ordering::Acquire),
            1
        );
        assert!(
            matches!(
                outcome,
                TurnDeliveryOutcome::OutcomeUnknown {
                    ref stage,
                    ref message,
                } if stage == "session/request_permission" && message.contains("unprovable")
            ),
            "publication after reader retirement must yield terminal unprovable OutcomeUnknown, got {outcome:?}"
        );
        let rec = server.recorder.clone();
        drop(session);
        server.join();
        assert_eq!(rec.permission_responses().len(), 1);
    }

    /// End-to-end non-blocking `AcpSession` split-prefix test: the first half of
    /// `tool_call_update("T", "in_progress")` arrives BEFORE `\n` (buffered in `DatedLineQueue`
    /// at `seq = 0`, both when already read by `reader_loop` and when drained during `P`), writer
    /// publishes `\n` (`seq = 1`), and the second half of that frame + a coalesced next frame
    /// arrive in a single write AFTER `\n`. The split pre-LF `tool_call_update` MUST retain
    /// `seq = 0` and fail closed (`OutcomeUnknown`, `frames.len() == 1`) while the coalesced
    /// post-LF frame is still delivered cleanly at `seq = 1`.
    #[test]
    fn nonblocking_split_prefix_across_publish_with_coalesced_next_frame_fails_closed() {
        let split_update = serde_json::to_string(&json!({
            "jsonrpc": "2.0",
            "method": "session/update",
            "params": {
                "sessionId": TEST_SESSION_ID,
                "update": {
                    "sessionUpdate": "tool_call_update",
                    "toolCallId": "T",
                    "status": "in_progress"
                }
            }
        }))
        .unwrap();
        let split_at = split_update.len() / 2;
        let (first_half, second_half) = split_update.split_at(split_at);
        assert!(first_half.contains("session/update"));

        let coalesced_usage = serde_json::to_string(&json!({
            "jsonrpc": "2.0",
            "method": "session/update",
            "params": {
                "sessionId": TEST_SESSION_ID,
                "update": {
                    "sessionUpdate": "usage_update",
                    "used": 4321,
                    "size": 10000
                }
            }
        }))
        .unwrap();

        for prefix_already_buffered_by_reader in [true, false] {
            let (send_prefix_tx, send_prefix_rx) = std::sync::mpsc::channel();
            let (prefix_sent_tx, prefix_sent_rx) = std::sync::mpsc::channel();
            let (handled_tx, handled_rx) = std::sync::mpsc::channel();

            let first_bytes = first_half.as_bytes().to_vec();
            let mut remainder_bytes =
                Vec::with_capacity(second_half.len() + coalesced_usage.len() + 2);
            remainder_bytes.extend_from_slice(second_half.as_bytes());
            remainder_bytes.push(b'\n');
            remainder_bytes.extend_from_slice(coalesced_usage.as_bytes());
            remainder_bytes.push(b'\n');

            let (mut transport, server) = spawn_fake_server(move |s| {
                s.handle_standard_initialize();
                s.handle_standard_session_new(TEST_SESSION_ID);
                let _p = s.expect_method("session/prompt");
                s.send_permission_request(
                    json!("P"),
                    TEST_SESSION_ID,
                    "T",
                    standard_permission_options(),
                );
                send_prefix_rx.recv_timeout(TIMEOUT).unwrap();
                s.send_raw_bytes(&first_bytes);
                prefix_sent_tx.send(()).unwrap();

                // Default `sync_permission_publish` waits until `publish_after_full_line()`
                // completes (`seq = 1`) before sending `second_half\n + coalesced_usage\n`.
                let reply = s.read_frame().expect("permission reply P");
                assert_eq!(reply["id"], json!("P"));
                s.send_raw_bytes(&remainder_bytes);
                while s.read_frame().is_some() {}
            });
            assert!(transport.is_nonblocking());
            // Frames: init(1), new(2), perm(3), split tool_call_update(4), coalesced usage(5).
            transport.notify_after_handled_frames(5, handled_tx);

            let session = AcpSession::launch_with_transport(
                launch_cfg(),
                binding_seed(),
                transport,
                None,
                TIMEOUT,
            )
            .unwrap();
            let wait_gate = if prefix_already_buffered_by_reader {
                None
            } else {
                Some(arm_reader_before_wait_readable_gate(
                    session.conn.conn_id,
                    3,
                ))
            };
            let _h = session
                .start_turn(TurnRequest::new(session.binding(), "R").unwrap(), "x")
                .unwrap();
            let req = session.wait_for_pending_permission(TIMEOUT).unwrap();

            let wait_gate = if prefix_already_buffered_by_reader {
                let try_read_gate = arm_after_nonblocking_try_read_gate(
                    session.conn.conn_id,
                    Some("session/update"),
                );
                send_prefix_tx.send(()).unwrap();
                prefix_sent_rx.recv_timeout(TIMEOUT).unwrap();
                assert!(try_read_gate.wait_until_paused(TIMEOUT));
                let gate = arm_reader_before_wait_readable_gate(session.conn.conn_id, 3);
                try_read_gate.release();
                assert!(gate.wait_until_paused(TIMEOUT));
                gate
            } else {
                let gate = wait_gate.unwrap();
                assert!(gate.wait_until_paused(TIMEOUT));
                send_prefix_tx.send(()).unwrap();
                prefix_sent_rx.recv_timeout(TIMEOUT).unwrap();
                gate
            };

            let response = PendingPermission::new(req.clone())
                .unwrap()
                .decide(&req, PermissionDecision::AllowOnce)
                .unwrap();
            let rpc_id = RpcId::String("P".to_owned());
            let after_promote_gate =
                arm_after_promote_before_wait_gate(session.conn.conn_id, rpc_id.clone());

            let outcome = thread::scope(|scope| {
                let replied = scope.spawn(|| session.respond(response, Duration::from_millis(250)));
                assert!(after_promote_gate.wait_until_paused(TIMEOUT));
                wait_gate.release();
                handled_rx.recv_timeout(TIMEOUT).unwrap();
                assert_eq!(
                    session.usage_snapshot().and_then(|u| u.used_tokens),
                    Some(4321),
                    "coalesced post-LF frame must be delivered cleanly after split pre-LF frame"
                );
                {
                    let (lock, _) = &*session.conn.state;
                    let guard = lock.lock().unwrap();
                    let in_flight = guard
                        .in_flight_permissions
                        .get(&rpc_id)
                        .expect("in-flight permission must remain unconfirmed before wait loop");
                    assert!(
                        !in_flight.confirmed,
                        "split pre-LF tool_call_update (buffered={prefix_already_buffered_by_reader}) must NOT confirm"
                    );
                }
                after_promote_gate.release();
                replied.join().unwrap()
            });

            let rec = server.recorder.clone();
            drop(session);
            server.join();
            assert_eq!(
                rec.permission_responses().len(),
                1,
                "split-prefix failure must transmit once with zero replay"
            );
            assert!(
                outcome.is_outcome_unknown(),
                "split pre-LF tool_call_update (buffered={prefix_already_buffered_by_reader}) must fail closed, got {outcome:?}"
            );
        }
    }

    #[test]
    fn permission_write_disposition_preflight_rejected_is_proved_zero_bytes_written() {
        let (transport, server) = spawn_fake_server(|s| {
            s.handle_standard_initialize();
            s.handle_standard_session_new(TEST_SESSION_ID);
            let _p = s.expect_method("session/prompt");
            s.send_permission_request(
                json!("P-preflight"),
                TEST_SESSION_ID,
                "T-preflight",
                standard_permission_options(),
            );
            while s.read_frame().is_some() {}
        });

        let session = AcpSession::launch_with_transport(
            launch_cfg(),
            binding_seed(),
            transport,
            None,
            TIMEOUT,
        )
        .unwrap();
        let _h = session
            .start_turn(
                TurnRequest::new(session.binding(), "R-preflight").unwrap(),
                "preflight",
            )
            .unwrap();
        let req = session.wait_for_pending_permission(TIMEOUT).unwrap();

        // (a) Zero timeout -> pre-flight Rejected + ProvedZeroBytesWritten.
        let resp_zero_timeout = PendingPermission::new(req.clone())
            .unwrap()
            .decide(&req, PermissionDecision::AllowOnce)
            .unwrap();
        let zero_timeout_res = session.respond_with_disposition(resp_zero_timeout, Duration::ZERO);
        assert!(zero_timeout_res.outcome.is_rejected());
        assert_eq!(
            zero_timeout_res.write_disposition,
            PermissionWriteDisposition::ProvedZeroBytesWritten
        );

        // (b) Binding mismatch -> pre-flight Rejected + ProvedZeroBytesWritten.
        let mut bad_binding_req = req.clone();
        bad_binding_req.binding.generation += 1;
        let resp_bad_binding = PendingPermission::new(bad_binding_req.clone())
            .unwrap()
            .decide(&bad_binding_req, PermissionDecision::Deny)
            .unwrap();
        let bad_binding_res = session.respond_with_disposition(resp_bad_binding, TIMEOUT);
        assert!(bad_binding_res.outcome.is_rejected());
        assert_eq!(
            bad_binding_res.write_disposition,
            PermissionWriteDisposition::ProvedZeroBytesWritten
        );

        // (c) Unknown/stale request_id -> pre-flight Rejected + ProvedZeroBytesWritten.
        let mut stale_req = req.clone();
        stale_req.request_id = "P-unknown".to_owned();
        let resp_stale = PendingPermission::new(stale_req.clone())
            .unwrap()
            .decide(&stale_req, PermissionDecision::AllowOnce)
            .unwrap();
        let stale_res = session.respond_with_disposition(resp_stale, TIMEOUT);
        assert!(stale_res.outcome.is_rejected());
        assert_eq!(
            stale_res.write_disposition,
            PermissionWriteDisposition::ProvedZeroBytesWritten
        );

        let rec = server.recorder.clone();
        drop(session);
        server.join();
        assert_eq!(
            rec.permission_responses().len(),
            0,
            "pre-flight rejections must write zero permission replies"
        );
    }

    #[test]
    fn permission_write_disposition_zero_byte_write_failure_is_proved_zero_bytes_written() {
        let (mut transport, server) = spawn_fake_server(|s| {
            s.handle_standard_initialize();
            s.handle_standard_session_new(TEST_SESSION_ID);
            let p = s.expect_method("session/prompt");
            s.send_permission_request(
                json!("P-zero-disp"),
                TEST_SESSION_ID,
                "T-zero-disp",
                standard_permission_options(),
            );
            let reply = s.read_frame().expect("retry permission reply");
            assert_eq!(reply["id"], json!("P-zero-disp"));
            assert_eq!(reply["result"]["outcome"]["optionId"], "opt-allow-once");
            s.send_update(
                TEST_SESSION_ID,
                json!({
                    "sessionUpdate": "tool_call_update",
                    "toolCallId": "T-zero-disp",
                    "status": "completed"
                }),
                None,
            );
            s.send_result(&p["id"], json!({ "stopReason": "end_turn" }));
            while s.read_frame().is_some() {}
        });
        transport.writer = Box::new(super::ZeroByteFailOnceWrite {
            inner: transport.writer,
            needle: "opt-allow-once",
            failed_once: false,
        });

        let session = AcpSession::launch_with_transport(
            launch_cfg(),
            binding_seed(),
            transport,
            None,
            TIMEOUT,
        )
        .unwrap();
        let h = session
            .start_turn(
                TurnRequest::new(session.binding(), "R-zero-disp").unwrap(),
                "zero byte disposition",
            )
            .unwrap();
        let req = session.wait_for_pending_permission(TIMEOUT).unwrap();
        let first_resp = PendingPermission::new(req.clone())
            .unwrap()
            .decide(&req, PermissionDecision::AllowOnce)
            .unwrap();

        let first_res = session.respond_with_disposition(first_resp, TIMEOUT);
        assert!(
            first_res.outcome.is_outcome_unknown(),
            "zero-byte write error must return OutcomeUnknown, got {first_res:?}"
        );
        assert_eq!(
            first_res.write_disposition,
            PermissionWriteDisposition::ProvedZeroBytesWritten
        );
        assert_eq!(
            session.conn.permission_publish_seq.load(Ordering::Acquire),
            0
        );
        assert_eq!(server.recorder.permission_responses().len(), 0);
        assert_eq!(session.pending_permissions(), vec![req.clone()]);

        // Retry writes cleanly and returns Accepted + WrittenOrUnknown.
        let retry_resp = PendingPermission::new(req.clone())
            .unwrap()
            .decide(&req, PermissionDecision::AllowOnce)
            .unwrap();
        let retry_res = session.respond_with_disposition(retry_resp, TIMEOUT);
        assert_eq!(
            retry_res,
            PermissionRespondResult {
                outcome: TurnDeliveryOutcome::Accepted {
                    turn_id: Some("R-zero-disp".to_owned()),
                },
                write_disposition: PermissionWriteDisposition::WrittenOrUnknown,
            }
        );
        assert!(session.wait_for_turn(&h, TIMEOUT).is_accepted());

        let rec = server.recorder.clone();
        drop(session);
        server.join();
        assert_eq!(rec.permission_responses().len(), 1);
    }

    #[test]
    fn permission_write_disposition_partial_and_flush_failures_are_written_or_unknown() {
        // (a) Partial-byte write failure (!published_seq, partial_bytes_written == true) -> WrittenOrUnknown.
        {
            struct PartialFailPermissionWriter {
                inner: Box<dyn io::Write + Send>,
                failed: bool,
            }
            impl io::Write for PartialFailPermissionWriter {
                fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
                    if self.failed {
                        return Err(io::Error::new(
                            io::ErrorKind::BrokenPipe,
                            "simulated partial permission write failure",
                        ));
                    }
                    if String::from_utf8_lossy(buf).contains("optionId") && buf.len() > 8 {
                        self.failed = true;
                        return self.inner.write(&buf[..8]);
                    }
                    self.inner.write(buf)
                }
                fn flush(&mut self) -> io::Result<()> {
                    self.inner.flush()
                }
            }

            let (c2s_reader, c2s_writer) = crate::fake_server::pipe_pair();
            let (s2c_reader, s2c_waiter, mut s2c_writer) = pipe_pair_with_waiter();
            let control = Arc::new(FakeProcessControl::new());
            let server_thread = thread::spawn(move || {
                use std::io::{BufReader, Read, Write};
                let mut reader = BufReader::new(c2s_reader);
                let send = |w: &mut crate::fake_server::PipeWriter, val: &serde_json::Value| {
                    let mut line = val.to_string();
                    line.push('\n');
                    let _ = w.write_all(line.as_bytes());
                    let _ = w.flush();
                };
                let read = |r: &mut BufReader<PipeReader>| -> serde_json::Value {
                    let line = crate::process::read_acp_frame_line(r).unwrap().unwrap();
                    serde_json::from_str(&line).unwrap()
                };
                let init = read(&mut reader);
                send(
                    &mut s2c_writer,
                    &json!({ "jsonrpc": "2.0", "id": init["id"], "result": standard_initialize_result() }),
                );
                let new_req = read(&mut reader);
                send(
                    &mut s2c_writer,
                    &json!({
                        "jsonrpc": "2.0",
                        "id": new_req["id"],
                        "result": { "sessionId": TEST_SESSION_ID, "configOptions": carbon_config_options() }
                    }),
                );
                let _p = read(&mut reader);
                send(
                    &mut s2c_writer,
                    &json!({
                        "jsonrpc": "2.0",
                        "id": "P-partial",
                        "method": "session/request_permission",
                        "params": {
                            "sessionId": TEST_SESSION_ID,
                            "toolCall": { "toolCallId": "T-partial", "title": "Run", "kind": "execute", "status": "pending" },
                            "options": standard_permission_options(),
                        }
                    }),
                );
                let mut sink = [0u8; 256];
                while let Ok(n) = reader.read(&mut sink) {
                    if n == 0 {
                        break;
                    }
                }
            });

            let transport = AcpTransport::new_nonblocking(
                Box::new(s2c_reader),
                s2c_waiter,
                Box::new(PartialFailPermissionWriter {
                    inner: Box::new(c2s_writer),
                    failed: false,
                }),
                Arc::clone(&control) as Arc<dyn AcpProcessControl>,
            );
            let session = AcpSession::launch_with_transport(
                launch_cfg(),
                binding_seed(),
                transport,
                None,
                TIMEOUT,
            )
            .unwrap();
            let _h = session
                .start_turn(
                    TurnRequest::new(session.binding(), "R-partial").unwrap(),
                    "partial",
                )
                .unwrap();
            let req = session.wait_for_pending_permission(TIMEOUT).unwrap();
            let resp = PendingPermission::new(req.clone())
                .unwrap()
                .decide(&req, PermissionDecision::AllowOnce)
                .unwrap();

            let res = session.respond_with_disposition(resp, TIMEOUT);
            assert!(res.outcome.is_outcome_unknown(), "got {res:?}");
            assert_eq!(
                res.write_disposition,
                PermissionWriteDisposition::WrittenOrUnknown
            );
            assert!(control.was_shutdown());
            assert_eq!(
                session.conn.permission_publish_seq.load(Ordering::Acquire),
                0
            );
            drop(session);
            server_thread.join().unwrap();
        }

        // (b) Flush failure after full permission frame written (`published_seq != 0`) -> WrittenOrUnknown.
        {
            struct FailFlushAfterPermissionWrite {
                inner: Box<dyn io::Write + Send>,
                fail_next_flush: bool,
            }
            impl io::Write for FailFlushAfterPermissionWrite {
                fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
                    if String::from_utf8_lossy(buf).contains("optionId") {
                        self.fail_next_flush = true;
                    }
                    self.inner.write(buf)
                }
                fn flush(&mut self) -> io::Result<()> {
                    if self.fail_next_flush {
                        self.fail_next_flush = false;
                        return Err(io::Error::new(
                            io::ErrorKind::BrokenPipe,
                            "simulated flush failure after full permission line write",
                        ));
                    }
                    self.inner.flush()
                }
            }

            let (mut transport, server) = spawn_fake_server(|s| {
                s.handle_standard_initialize();
                s.handle_standard_session_new(TEST_SESSION_ID);
                let _p = s.expect_method("session/prompt");
                s.send_permission_request(
                    json!("P-flush-fail"),
                    TEST_SESSION_ID,
                    "T-flush-fail",
                    standard_permission_options(),
                );
                let reply = s
                    .read_frame()
                    .expect("permission reply written before flush");
                assert_eq!(reply["id"], json!("P-flush-fail"));
                while s.read_frame().is_some() {}
            });
            transport.writer = Box::new(FailFlushAfterPermissionWrite {
                inner: transport.writer,
                fail_next_flush: false,
            });

            let session = AcpSession::launch_with_transport(
                launch_cfg(),
                binding_seed(),
                transport,
                None,
                TIMEOUT,
            )
            .unwrap();
            let _h = session
                .start_turn(
                    TurnRequest::new(session.binding(), "R-flush-fail").unwrap(),
                    "flush fail",
                )
                .unwrap();
            let req = session.wait_for_pending_permission(TIMEOUT).unwrap();
            let resp = PendingPermission::new(req.clone())
                .unwrap()
                .decide(&req, PermissionDecision::Deny)
                .unwrap();

            let res = session.respond_with_disposition(resp, TIMEOUT);
            assert!(res.outcome.is_outcome_unknown(), "got {res:?}");
            assert_eq!(
                res.write_disposition,
                PermissionWriteDisposition::WrittenOrUnknown
            );
            assert_eq!(
                session.conn.permission_publish_seq.load(Ordering::Acquire),
                1
            );
            let rec = server.recorder.clone();
            drop(session);
            server.join();
            assert_eq!(rec.permission_responses().len(), 1);
        }
    }

    #[test]
    fn permission_write_disposition_post_p_confirmed_cancel_with_ready_idle_is_written_or_unknown()
    {
        use ferrohost_antigravity_acp_protocol::AcpStopReason;
        use ferrohost_contracts::interactive::TurnInterrupt;

        let (perm_written_tx, perm_written_rx) = std::sync::mpsc::channel();
        let (transport, server) = spawn_fake_server(move |s| {
            s.handle_standard_initialize();
            s.handle_standard_session_new(TEST_SESSION_ID);
            let p1 = s.expect_method("session/prompt");
            s.send_update(
                TEST_SESSION_ID,
                json!({
                    "sessionUpdate": "user_message_chunk",
                    "messageId": "turn-post-p-cancel",
                    "content": { "type": "text", "text": "post-P cancel test" }
                }),
                None,
            );
            s.send_permission_request(
                json!("P-post-p-cancel"),
                TEST_SESSION_ID,
                "T-post-p-cancel",
                standard_permission_options(),
            );
            // Default `sync_permission_publish = true` guarantees local publication `P` finished
            // before `read_frame()` returns.
            let reply = s.read_frame().expect("permission reply P-post-p-cancel");
            assert_eq!(reply["id"], json!("P-post-p-cancel"));
            perm_written_tx.send(()).unwrap();

            let cancel = s.expect_method("session/cancel");
            assert_eq!(cancel["params"]["sessionId"], TEST_SESSION_ID);
            s.send_result(&p1["id"], json!({ "stopReason": "cancelled" }));
            assert!(s.read_frame().is_none());
        });

        let session = AcpSession::launch_with_transport(
            launch_cfg(),
            binding_seed(),
            transport,
            None,
            TIMEOUT,
        )
        .unwrap();
        let binding = session.binding().clone();
        let h1 = session
            .start_turn(
                TurnRequest::new(&binding, "R-post-p-cancel").unwrap(),
                "post-P cancel test",
            )
            .unwrap();
        let req = session.wait_for_pending_permission(TIMEOUT).unwrap();
        let response = PendingPermission::new(req.clone())
            .unwrap()
            .decide(&req, PermissionDecision::AllowOnce)
            .unwrap();

        let (perm_res, interrupt_outcome) = thread::scope(|scope| {
            let replied = scope.spawn(|| session.respond_with_disposition(response, TIMEOUT));
            perm_written_rx.recv_timeout(TIMEOUT).unwrap();
            let int_res = session.interrupt(&binding, "turn-post-p-cancel", TIMEOUT);
            (replied.join().unwrap(), int_res)
        });

        assert_eq!(
            interrupt_outcome,
            TurnDeliveryOutcome::Accepted {
                turn_id: Some("turn-post-p-cancel".to_owned()),
            }
        );
        assert!(
            perm_res.outcome.is_outcome_unknown(),
            "post-P cancel must return OutcomeUnknown, got {perm_res:?}"
        );
        assert_eq!(
            perm_res.write_disposition,
            PermissionWriteDisposition::WrittenOrUnknown,
            "post-P confirmed cancel transmitted 1 reply and MUST report WrittenOrUnknown even when ReadyIdle with empty pending_permissions"
        );
        assert!(session.wait_for_turn(&h1, TIMEOUT).is_accepted());
        assert_eq!(session.last_stop_reason(), Some(AcpStopReason::Cancelled));
        // Explicitly prove ReadyIdle + empty pending_permissions NEVER implies ProvedZeroBytesWritten.
        assert_eq!(
            session.observe(&binding, TIMEOUT),
            Ok(AdapterReadiness::ReadyIdle)
        );
        assert!(session.pending_permissions().is_empty());
        assert!(session.pending_interactive_permissions().is_empty());

        let rec = server.recorder.clone();
        drop(session);
        server.join();
        assert_eq!(rec.permission_responses().len(), 1);
    }

    #[test]
    fn permission_write_disposition_s5_end_turn_and_unrequested_cancelled_are_written_or_unknown() {
        for stop_reason in ["end_turn", "cancelled"] {
            for is_wepr in [false, true] {
                let (e_sent_tx, e_sent_rx) = std::sync::mpsc::channel();
                let (handled_tx, handled_rx) = std::sync::mpsc::channel();

                let (mut transport, server) = spawn_fake_server(move |s| {
                    s.disable_permission_publish_sync();
                    s.handle_standard_initialize();
                    s.handle_standard_session_new(TEST_SESSION_ID);
                    let p = s.expect_method("session/prompt");
                    s.send_permission_request(
                        json!("P-s5-disp"),
                        TEST_SESSION_ID,
                        "T-s5-disp",
                        standard_permission_options(),
                    );
                    let reply = s.read_frame().expect("permission reply P-s5-disp");
                    assert_eq!(reply["id"], json!("P-s5-disp"));
                    s.send_result(&p["id"], json!({ "stopReason": stop_reason }));
                    e_sent_tx.send(()).unwrap();
                    while s.read_frame().is_some() {}
                });
                assert!(transport.is_nonblocking());
                transport.notify_after_handled_frames(4, handled_tx);

                let session = AcpSession::launch_with_transport(
                    launch_cfg(),
                    binding_seed(),
                    transport,
                    None,
                    TIMEOUT,
                )
                .unwrap();
                let wait_gate =
                    is_wepr.then(|| arm_reader_before_wait_readable_gate(session.conn.conn_id, 3));
                let h = session
                    .start_turn(
                        TurnRequest::new(session.binding(), "R-s5-disp").unwrap(),
                        "s5 disposition",
                    )
                    .unwrap();
                let req = session.wait_for_pending_permission(TIMEOUT).unwrap();
                if let Some(gate) = &wait_gate {
                    assert!(gate.wait_until_paused(TIMEOUT));
                }

                let response = PendingPermission::new(req.clone())
                    .unwrap()
                    .decide(&req, PermissionDecision::AllowOnce)
                    .unwrap();
                let rpc_id = RpcId::String("P-s5-disp".to_owned());
                let publish_gate = arm_before_publish_io_epoch_gate(session.conn.conn_id);
                let writer_gate = is_wepr.then(|| {
                    arm_after_full_line_before_arm_gate(session.conn.conn_id, rpc_id.clone())
                });

                let res = thread::scope(|scope| {
                    let replied =
                        scope.spawn(|| session.respond_with_disposition(response, TIMEOUT));
                    assert!(publish_gate.wait_until_paused(TIMEOUT));
                    e_sent_rx.recv_timeout(TIMEOUT).unwrap();
                    if is_wepr {
                        publish_gate.release();
                        assert!(writer_gate.as_ref().unwrap().wait_until_paused(TIMEOUT));
                        writer_gate.as_ref().unwrap().release();
                        wait_gate.as_ref().unwrap().release();
                        handled_rx.recv_timeout(TIMEOUT).unwrap();
                    } else {
                        handled_rx.recv_timeout(TIMEOUT).unwrap();
                        publish_gate.release();
                    }
                    replied.join().unwrap()
                });

                assert!(session.wait_for_turn(&h, TIMEOUT).is_accepted());
                assert!(
                    res.outcome.is_outcome_unknown(),
                    "S5 ({stop_reason}, is_wepr={is_wepr}) must return OutcomeUnknown, got {res:?}"
                );
                assert_eq!(
                    res.write_disposition,
                    PermissionWriteDisposition::WrittenOrUnknown,
                    "S5 ({stop_reason}, is_wepr={is_wepr}) must report WrittenOrUnknown"
                );
                assert_eq!(
                    session.observe(session.binding(), TIMEOUT),
                    Ok(AdapterReadiness::Busy)
                );

                let rec = server.recorder.clone();
                drop(session);
                server.join();
                assert_eq!(rec.permission_responses().len(), 1);
            }
        }
    }

    #[test]
    fn permission_write_disposition_clean_s6_wper_is_accepted_and_written_or_unknown() {
        let (handled_tx, handled_rx) = std::sync::mpsc::channel();
        let (release_end_turn_tx, release_end_turn_rx) = std::sync::mpsc::channel();
        let (mut transport, server) = spawn_fake_server(move |s| {
            s.handle_standard_initialize();
            s.handle_standard_session_new(TEST_SESSION_ID);
            let p = s.expect_method("session/prompt");
            s.send_permission_request(
                json!("P-s6-disp"),
                TEST_SESSION_ID,
                "T-s6-disp",
                standard_permission_options(),
            );
            // Default `sync_permission_publish = true` guarantees post-P ordering (WPER).
            let reply = s.read_frame().expect("permission reply P-s6-disp");
            assert_eq!(reply["id"], json!("P-s6-disp"));
            s.send_update(
                TEST_SESSION_ID,
                json!({
                    "sessionUpdate": "tool_call_update",
                    "toolCallId": "T-s6-disp",
                    "status": "in_progress"
                }),
                None,
            );
            if release_end_turn_rx.recv_timeout(TIMEOUT).is_ok() {
                s.send_result(&p["id"], json!({ "stopReason": "end_turn" }));
            }
            while s.read_frame().is_some() {}
        });
        assert!(transport.is_nonblocking());
        transport.notify_after_handled_frames(4, handled_tx);

        let session = AcpSession::launch_with_transport(
            launch_cfg(),
            binding_seed(),
            transport,
            None,
            TIMEOUT,
        )
        .unwrap();
        let h = session
            .start_turn(
                TurnRequest::new(session.binding(), "R-s6-disp").unwrap(),
                "s6 disposition",
            )
            .unwrap();
        let req = session.wait_for_pending_permission(TIMEOUT).unwrap();
        let response = PendingPermission::new(req.clone())
            .unwrap()
            .decide(&req, PermissionDecision::AllowOnce)
            .unwrap();

        let rpc_id = RpcId::String("P-s6-disp".to_owned());
        let reader_gate = arm_reader_before_state_lock_gate(session.conn.conn_id);
        let writer_gate = arm_after_full_line_before_arm_gate(session.conn.conn_id, rpc_id.clone());

        let res = thread::scope(|scope| {
            let replied = scope.spawn(|| session.respond_with_disposition(response, TIMEOUT));
            assert!(writer_gate.wait_until_paused(TIMEOUT));
            assert!(reader_gate.wait_until_paused(TIMEOUT));
            reader_gate.release();
            handled_rx.recv_timeout(TIMEOUT).unwrap();
            writer_gate.release();
            replied.join().unwrap()
        });

        assert_eq!(
            res,
            PermissionRespondResult {
                outcome: TurnDeliveryOutcome::Accepted {
                    turn_id: Some("R-s6-disp".to_owned()),
                },
                write_disposition: PermissionWriteDisposition::WrittenOrUnknown,
            }
        );
        release_end_turn_tx.send(()).unwrap();
        assert!(session.wait_for_turn(&h, TIMEOUT).is_accepted());

        let rec = server.recorder.clone();
        drop(session);
        server.join();
        assert_eq!(rec.permission_responses().len(), 1);
    }

    #[test]
    fn permission_write_disposition_unprovable_receive_order_is_written_or_unknown() {
        use crate::session::MAX_PRE_PUBLISH_DRAIN_BYTES;

        const BACKLOG_FRAMES: usize = 5;
        const CHUNK_LEN: usize = 64 * 1024;
        const { assert!(BACKLOG_FRAMES * CHUNK_LEN > MAX_PRE_PUBLISH_DRAIN_BYTES) };

        let (send_backlog_tx, send_backlog_rx) = std::sync::mpsc::channel();
        let (backlog_sent_tx, backlog_sent_rx) = std::sync::mpsc::channel();

        let (transport, server) = spawn_fake_server(move |s| {
            s.disable_permission_publish_sync();
            s.handle_standard_initialize();
            s.handle_standard_session_new(TEST_SESSION_ID);
            let _p = s.expect_method("session/prompt");
            s.send_permission_request(
                json!("P-unprovable-disp"),
                TEST_SESSION_ID,
                "T-unprovable-disp",
                standard_permission_options(),
            );
            send_backlog_rx.recv_timeout(TIMEOUT).unwrap();
            let chunk_text = "b".repeat(CHUNK_LEN);
            for _ in 0..BACKLOG_FRAMES {
                s.send_update(
                    TEST_SESSION_ID,
                    json!({
                        "sessionUpdate": "agent_message_chunk",
                        "content": { "type": "text", "text": chunk_text }
                    }),
                    None,
                );
            }
            backlog_sent_tx.send(()).unwrap();

            let reply = s.read_frame().expect("permission reply P-unprovable-disp");
            assert_eq!(reply["id"], json!("P-unprovable-disp"));
            assert_eq!(reply["result"]["outcome"]["optionId"], "opt-allow-once");
            while s.read_frame().is_some() {}
        });
        assert!(transport.is_nonblocking());

        let session = AcpSession::launch_with_transport(
            launch_cfg(),
            binding_seed(),
            transport,
            None,
            TIMEOUT,
        )
        .unwrap();
        let wait_gate = arm_reader_before_wait_readable_gate(session.conn.conn_id, 3);
        let _h = session
            .start_turn(
                TurnRequest::new(session.binding(), "R-unprovable-disp").unwrap(),
                "unprovable receive order disposition",
            )
            .unwrap();
        let req = session.wait_for_pending_permission(TIMEOUT).unwrap();
        assert!(wait_gate.wait_until_paused(TIMEOUT));

        send_backlog_tx.send(()).unwrap();
        backlog_sent_rx.recv_timeout(TIMEOUT).unwrap();

        let response = PendingPermission::new(req.clone())
            .unwrap()
            .decide(&req, PermissionDecision::AllowOnce)
            .unwrap();
        let rpc_id = RpcId::String("P-unprovable-disp".to_owned());

        let res = session.respond_with_disposition(response, TIMEOUT);
        wait_gate.release();

        assert!(res.outcome.is_outcome_unknown(), "got {res:?}");
        assert!(
            matches!(
                &res.outcome,
                TurnDeliveryOutcome::OutcomeUnknown { stage, message }
                    if stage == "session/request_permission"
                        && message.contains("receive ordering was unprovable")
            ),
            "expected unprovable_receive_order OutcomeUnknown, got {res:?}"
        );
        assert_eq!(
            res.write_disposition,
            PermissionWriteDisposition::WrittenOrUnknown
        );
        assert_eq!(
            session.conn.permission_publish_seq.load(Ordering::Acquire),
            1
        );
        assert!(
            session
                .conn
                .state
                .0
                .lock()
                .unwrap()
                .unconfirmed_permission_exits
                .contains_key(&rpc_id)
        );

        let rec = server.recorder.clone();
        drop(session);
        server.join();
        assert_eq!(rec.permission_responses().len(), 1);
    }

    #[test]
    fn permission_write_disposition_post_write_confirmation_timeout_is_written_or_unknown() {
        let (perm_received_tx, perm_received_rx) = std::sync::mpsc::channel();
        let (transport, server) = spawn_fake_server(move |s| {
            s.handle_standard_initialize();
            s.handle_standard_session_new(TEST_SESSION_ID);
            let _p = s.expect_method("session/prompt");
            s.send_permission_request(
                json!("P-timeout-disp"),
                TEST_SESSION_ID,
                "T-timeout-disp",
                standard_permission_options(),
            );
            let reply = s.read_frame().expect("permission reply P-timeout-disp");
            assert_eq!(reply["id"], json!("P-timeout-disp"));
            assert_eq!(reply["result"]["outcome"]["optionId"], "opt-allow-once");
            perm_received_tx.send(()).unwrap();
            // Intentionally send no confirmation frame so respond_with_disposition times out
            // after writing and publishing the permission response.
            while s.read_frame().is_some() {}
        });

        let session = AcpSession::launch_with_transport(
            launch_cfg(),
            binding_seed(),
            transport,
            None,
            TIMEOUT,
        )
        .unwrap();
        let _h = session
            .start_turn(
                TurnRequest::new(session.binding(), "R-timeout-disp").unwrap(),
                "post-write confirmation timeout disposition",
            )
            .unwrap();
        let req = session.wait_for_pending_permission(TIMEOUT).unwrap();
        let response = PendingPermission::new(req.clone())
            .unwrap()
            .decide(&req, PermissionDecision::AllowOnce)
            .unwrap();
        let rpc_id = RpcId::String("P-timeout-disp".to_owned());

        let res = session.respond_with_disposition(response, Duration::from_millis(80));
        perm_received_rx.recv_timeout(TIMEOUT).unwrap();

        assert!(res.outcome.is_outcome_unknown(), "got {res:?}");
        assert!(
            matches!(
                &res.outcome,
                TurnDeliveryOutcome::OutcomeUnknown { stage, message }
                    if stage == "session/request_permission"
                        && message.contains("awaiting permission progress confirmation")
            ),
            "expected post-write confirmation timeout OutcomeUnknown, got {res:?}"
        );
        assert_eq!(
            res.write_disposition,
            PermissionWriteDisposition::WrittenOrUnknown
        );
        assert_eq!(
            session.conn.permission_publish_seq.load(Ordering::Acquire),
            1
        );
        assert!(
            session
                .conn
                .state
                .0
                .lock()
                .unwrap()
                .unconfirmed_permission_exits
                .contains_key(&rpc_id)
        );

        let rec = server.recorder.clone();
        drop(session);
        server.join();
        assert_eq!(rec.permission_responses().len(), 1);
    }

    #[test]
    fn permission_write_disposition_reader_closed_after_write_is_written_or_unknown() {
        let (transport, server) = spawn_fake_server(move |s| {
            s.handle_standard_initialize();
            s.handle_standard_session_new(TEST_SESSION_ID);
            let _p = s.expect_method("session/prompt");
            s.send_permission_request(
                json!("P-eof-disp"),
                TEST_SESSION_ID,
                "T-eof-disp",
                standard_permission_options(),
            );
            // Default `sync_permission_publish = true` guarantees the permission response was
            // written and locally published before closing stdout.
            let reply = s.read_frame().expect("permission reply P-eof-disp");
            assert_eq!(reply["id"], json!("P-eof-disp"));
            assert_eq!(reply["result"]["outcome"]["optionId"], "opt-allow-once");
            s.close_stdout();
            while s.read_frame().is_some() {}
        });

        let session = AcpSession::launch_with_transport(
            launch_cfg(),
            binding_seed(),
            transport,
            None,
            TIMEOUT,
        )
        .unwrap();
        let _h = session
            .start_turn(
                TurnRequest::new(session.binding(), "R-eof-disp").unwrap(),
                "reader closed disposition",
            )
            .unwrap();
        let req = session.wait_for_pending_permission(TIMEOUT).unwrap();
        let response = PendingPermission::new(req.clone())
            .unwrap()
            .decide(&req, PermissionDecision::AllowOnce)
            .unwrap();

        let res = session.respond_with_disposition(response, TIMEOUT);

        assert!(res.outcome.is_outcome_unknown(), "got {res:?}");
        assert!(
            matches!(
                &res.outcome,
                TurnDeliveryOutcome::OutcomeUnknown { stage, message }
                    if stage == "session/request_permission"
                        && message.contains("ACP server closed stdout before acknowledging permission decision")
            ),
            "expected reader_closed OutcomeUnknown, got {res:?}"
        );
        assert_eq!(
            res.write_disposition,
            PermissionWriteDisposition::WrittenOrUnknown
        );
        assert_eq!(
            session.conn.permission_publish_seq.load(Ordering::Acquire),
            1
        );
        assert!(session.conn.state.0.lock().unwrap().reader_closed);

        let rec = server.recorder.clone();
        drop(session);
        server.join();
        assert_eq!(rec.permission_responses().len(), 1);
    }

    #[test]
    fn permission_write_disposition_ambiguous_collision_after_write_is_written_or_unknown() {
        let (processed_tx, processed_rx) = std::sync::mpsc::channel();
        let (mut transport, server) = spawn_fake_server(move |s| {
            s.handle_standard_initialize();
            s.handle_standard_session_new(TEST_SESSION_ID);
            let _p = s.expect_method("session/prompt");
            s.send_permission_request(
                json!("P-ambig-disp"),
                TEST_SESSION_ID,
                "T-ambig-disp",
                standard_permission_options(),
            );
            let reply = s.read_frame().expect("permission reply P-ambig-disp");
            assert_eq!(reply["id"], json!("P-ambig-disp"));
            assert_eq!(reply["result"]["outcome"]["optionId"], "opt-allow-once");
            // Colliding permission ID followed by a matching tool_call_update must poison
            // `in_flight.ambiguous_collision` and force `OutcomeUnknown` + `WrittenOrUnknown`.
            s.send_permission_request(
                json!("P-ambig-disp"),
                TEST_SESSION_ID,
                "T-ambig-dup",
                standard_permission_options(),
            );
            s.send_update(
                TEST_SESSION_ID,
                json!({
                    "sessionUpdate": "tool_call_update",
                    "toolCallId": "T-ambig-disp",
                    "status": "completed"
                }),
                None,
            );
            while s.read_frame().is_some() {}
        });
        // 5 frames: initialize (1), session/new (2), orig permission (3), colliding dup (4),
        // tool_call_update(completed) (5).
        transport.notify_after_handled_frames(5, processed_tx);

        let session = AcpSession::launch_with_transport(
            launch_cfg(),
            binding_seed(),
            transport,
            None,
            TIMEOUT,
        )
        .unwrap();
        let _h = session
            .start_turn(
                TurnRequest::new(session.binding(), "R-ambig-disp").unwrap(),
                "ambiguous collision disposition",
            )
            .unwrap();
        let req = session.wait_for_pending_permission(TIMEOUT).unwrap();
        let response = PendingPermission::new(req.clone())
            .unwrap()
            .decide(&req, PermissionDecision::AllowOnce)
            .unwrap();

        let rpc_id = RpcId::String("P-ambig-disp".to_owned());
        let gate = arm_after_full_line_before_arm_gate(session.conn.conn_id, rpc_id.clone());
        let res = thread::scope(|scope| {
            let replied = scope.spawn(|| session.respond_with_disposition(response, TIMEOUT));
            assert!(gate.wait_until_paused(TIMEOUT));
            processed_rx.recv_timeout(TIMEOUT).unwrap();
            {
                let guard = session.conn.state.0.lock().unwrap();
                assert!(guard.protocol_integrity_fence);
                assert!(
                    guard
                        .in_flight_permissions
                        .get(&rpc_id)
                        .is_some_and(|inf| inf.ambiguous_collision && !inf.confirmed),
                    "colliding permission must mark ambiguous_collision and block confirmation"
                );
            }
            gate.release();
            replied.join().unwrap()
        });

        assert!(res.outcome.is_outcome_unknown(), "got {res:?}");
        assert!(
            matches!(
                &res.outcome,
                TurnDeliveryOutcome::OutcomeUnknown { stage, message }
                    if stage == "session/request_permission"
                        && message.contains("colliding permission request made decision progress ambiguous")
            ),
            "expected ambiguous_collision OutcomeUnknown, got {res:?}"
        );
        assert_eq!(
            res.write_disposition,
            PermissionWriteDisposition::WrittenOrUnknown
        );
        assert_eq!(
            session.conn.permission_publish_seq.load(Ordering::Acquire),
            1
        );
        assert_eq!(
            session.observe(session.binding(), TIMEOUT),
            Ok(AdapterReadiness::Unknown)
        );

        let rec = server.recorder.clone();
        drop(session);
        server.join();
        assert_eq!(rec.permission_responses().len(), 1);
    }
}

#[test]
fn same_turn_permission_request_id_reuse_latches_protocol_integrity_fence() {
    let (perm_a_done_tx, perm_a_done_rx) = std::sync::mpsc::channel();
    let (end_turn_tx, end_turn_rx) = std::sync::mpsc::channel();
    let (transport, server) = spawn_fake_server(move |s| {
        s.handle_standard_initialize();
        s.handle_standard_session_new(TEST_SESSION_ID);

        let p1 = s.expect_method("session/prompt");
        s.send_permission_request(
            json!("perm-1"),
            TEST_SESSION_ID,
            "tool-A",
            standard_permission_options(),
        );
        let reply = s.read_frame().expect("permission reply for tool-A");
        assert_eq!(reply["id"], json!("perm-1"));
        s.send_update(
            TEST_SESSION_ID,
            json!({
                "sessionUpdate": "tool_call_update",
                "toolCallId": "tool-A",
                "status": "completed"
            }),
            None,
        );

        // Wait until `session.respond(resp_a, TIMEOUT)` returns and releases `perm-1` from
        // `in_flight_permissions` + `active_permission_responders` so the reused `perm-1`
        // deterministically exercises the same-turn `seen_turn_permission_ids` check.
        perm_a_done_rx
            .recv_timeout(TIMEOUT)
            .expect("test thread must finish respond(tool-A) before duplicate perm-1");

        // Reuse the exact same `request_id` on the SAME turn for a different tool call.
        s.send_permission_request(
            json!("perm-1"),
            TEST_SESSION_ID,
            "tool-B",
            standard_permission_options(),
        );
        // Emit a deterministic marker frame after the duplicate permission so the test can
        // synchronize on reader-thread processing while turn 1 is still active.
        s.send_update(
            TEST_SESSION_ID,
            json!({
                "sessionUpdate": "usage_update",
                "used": 123,
                "size": 1000
            }),
            None,
        );
        let _ = end_turn_rx.recv_timeout(TIMEOUT);
        s.send_result(&p1["id"], json!({ "stopReason": "end_turn" }));
        while s.read_frame().is_some() {}
    });

    let session =
        AcpSession::launch_with_transport(launch_cfg(), binding_seed(), transport, None, TIMEOUT)
            .unwrap();
    let h1 = session
        .start_turn(
            TurnRequest::new(session.binding(), "req-same-turn-1").unwrap(),
            "turn 1",
        )
        .unwrap();

    let req_a = session
        .wait_for_pending_permission(TIMEOUT)
        .expect("initial perm-1 for tool-A");
    assert_eq!(req_a.request_id, "perm-1");
    assert_eq!(
        session.pending_interactive_permissions()[0].tool_call_id,
        "tool-A"
    );

    let resp_a = PendingPermission::new(req_a.clone())
        .unwrap()
        .decide(&req_a, PermissionDecision::AllowOnce)
        .unwrap();
    assert!(
        session.respond(resp_a, TIMEOUT).is_accepted(),
        "tool-A permission must confirm cleanly"
    );
    perm_a_done_tx.send(()).unwrap();

    // Wait until the reader has processed both the duplicate `perm-1` (`tool-B`) and the
    // subsequent `usage_update` marker on the same FIFO stdout stream.
    let deadline = std::time::Instant::now() + TIMEOUT;
    while session.usage_snapshot().and_then(|u| u.used_tokens) != Some(123) {
        assert!(
            std::time::Instant::now() < deadline,
            "timed out waiting for post-duplicate marker frame"
        );
        thread::sleep(Duration::from_millis(5));
    }

    assert!(
        session.pending_permissions().is_empty(),
        "same-turn duplicate perm-1 (tool-B) must NOT be exposed as pending"
    );
    assert!(
        session.pending_interactive_permissions().is_empty(),
        "same-turn duplicate perm-1 (tool-B) must NOT be exposed as actionable"
    );
    assert_eq!(
        session.observe(session.binding(), TIMEOUT),
        Ok(AdapterReadiness::Unknown),
        "protocol integrity fence must downgrade readiness to Unknown"
    );

    end_turn_tx.send(()).unwrap();
    let _ = session.wait_for_turn(&h1, TIMEOUT);
    assert_eq!(
        session.observe(session.binding(), TIMEOUT),
        Ok(AdapterReadiness::Unknown),
        "protocol integrity fence must persist after turn completion"
    );
    let next = session.deliver(
        TurnRequest::new(session.binding(), "req-after-dup-perm").unwrap(),
        "follow-up",
        TIMEOUT,
    );
    assert!(
        matches!(
            &next,
            TurnDeliveryOutcome::Rejected { reason }
                if reason.contains("protocol integrity")
                    && reason.contains("duplicate session/request_permission key")
        ),
        "subsequent turn must be rejected due to protocol integrity fence, got {next:?}"
    );

    drop(session);
    server.join();
}

#[test]
fn later_turn_permission_request_id_reuse_is_actionable_and_completes_cleanly() {
    let (transport, server) = spawn_fake_server(|s| {
        s.handle_standard_initialize();
        s.handle_standard_session_new(TEST_SESSION_ID);

        // Turn 1: perm-1 for tool-A.
        let p1 = s.expect_method("session/prompt");
        s.send_permission_request(
            json!("perm-1"),
            TEST_SESSION_ID,
            "tool-A",
            standard_permission_options(),
        );
        let reply1 = s.read_frame().expect("permission reply for tool-A");
        assert_eq!(reply1["id"], json!("perm-1"));
        s.send_update(
            TEST_SESSION_ID,
            json!({
                "sessionUpdate": "tool_call_update",
                "toolCallId": "tool-A",
                "status": "completed"
            }),
            None,
        );
        s.send_result(&p1["id"], json!({ "stopReason": "end_turn" }));

        // Turn 2: same request_id "perm-1", distinct turn_id, for tool-B.
        let p2 = s.expect_method("session/prompt");
        s.send_permission_request(
            json!("perm-1"),
            TEST_SESSION_ID,
            "tool-B",
            standard_permission_options(),
        );
        let reply2 = s.read_frame().expect("permission reply for tool-B");
        assert_eq!(reply2["id"], json!("perm-1"));
        s.send_update(
            TEST_SESSION_ID,
            json!({
                "sessionUpdate": "tool_call_update",
                "toolCallId": "tool-B",
                "status": "completed"
            }),
            None,
        );
        s.send_result(&p2["id"], json!({ "stopReason": "end_turn" }));
        while s.read_frame().is_some() {}
    });

    let session =
        AcpSession::launch_with_transport(launch_cfg(), binding_seed(), transport, None, TIMEOUT)
            .unwrap();

    // Turn 1.
    let h1 = session
        .start_turn(
            TurnRequest::new(session.binding(), "req-turn-1").unwrap(),
            "turn 1",
        )
        .unwrap();
    let req_a = session
        .wait_for_pending_permission(TIMEOUT)
        .expect("turn 1 perm-1");
    assert_eq!(req_a.request_id, "perm-1");
    assert_eq!(
        session.pending_interactive_permissions()[0].tool_call_id,
        "tool-A"
    );
    let resp_a = PendingPermission::new(req_a.clone())
        .unwrap()
        .decide(&req_a, PermissionDecision::AllowOnce)
        .unwrap();
    assert!(session.respond(resp_a, TIMEOUT).is_accepted());
    assert!(session.wait_for_turn(&h1, TIMEOUT).is_accepted());

    // Turn 2 with distinct turn_id reusing request_id = "perm-1".
    let h2 = session
        .start_turn(
            TurnRequest::new(session.binding(), "req-turn-2").unwrap(),
            "turn 2",
        )
        .unwrap();
    let req_b = session
        .wait_for_pending_permission(TIMEOUT)
        .expect("turn 2 perm-1");
    assert_eq!(req_b.request_id, "perm-1");
    assert_ne!(req_b.turn_id, req_a.turn_id);
    assert_eq!(
        session.pending_interactive_permissions()[0].tool_call_id,
        "tool-B"
    );
    let resp_b = PendingPermission::new(req_b.clone())
        .unwrap()
        .decide(&req_b, PermissionDecision::AllowOnce)
        .unwrap();
    assert!(
        session.respond(resp_b, TIMEOUT).is_accepted(),
        "tool-B permission on turn 2 must confirm cleanly"
    );
    assert!(session.wait_for_turn(&h2, TIMEOUT).is_accepted());
    assert_eq!(
        session.observe(session.binding(), TIMEOUT),
        Ok(AdapterReadiness::ReadyIdle)
    );

    drop(session);
    server.join();
}

#[test]
fn same_turn_permission_request_id_reuse_across_observed_turn_id_latch_latches_fence() {
    let (end_turn_tx, end_turn_rx) = std::sync::mpsc::channel();
    let (send_dup_tx, send_dup_rx) = std::sync::mpsc::channel();
    let (transport, server) = spawn_fake_server(move |s| {
        s.handle_standard_initialize();
        s.handle_standard_session_new(TEST_SESSION_ID);

        let p1 = s.expect_method("session/prompt");
        // Permission 1 arrives BEFORE any message chunk latches `observed_turn_id`.
        s.send_permission_request(
            json!("perm-1"),
            TEST_SESSION_ID,
            "tool-before-latch",
            standard_permission_options(),
        );
        let reply = s
            .read_frame()
            .expect("permission reply for tool-before-latch");
        assert_eq!(reply["id"], json!("perm-1"));
        s.send_update(
            TEST_SESSION_ID,
            json!({
                "sessionUpdate": "tool_call_update",
                "toolCallId": "tool-before-latch",
                "status": "completed"
            }),
            None,
        );

        // Now latch `observed_turn_id` on the same active prompt.
        s.send_update(
            TEST_SESSION_ID,
            json!({
                "sessionUpdate": "agent_message_chunk",
                "messageId": "msg-latched-1",
                "content": { "type": "text", "text": "hello" }
            }),
            None,
        );

        // Wait until the client observes `observed_turn_id == "msg-latched-1"`, then reuse
        // `perm-1` on the same turn.
        let _ = send_dup_rx.recv_timeout(TIMEOUT);
        s.send_permission_request(
            json!("perm-1"),
            TEST_SESSION_ID,
            "tool-after-latch",
            standard_permission_options(),
        );
        s.send_update(
            TEST_SESSION_ID,
            json!({
                "sessionUpdate": "usage_update",
                "used": 124,
                "size": 1000
            }),
            None,
        );

        let _ = end_turn_rx.recv_timeout(TIMEOUT);
        s.send_result(&p1["id"], json!({ "stopReason": "end_turn" }));
        while s.read_frame().is_some() {}
    });

    let session =
        AcpSession::launch_with_transport(launch_cfg(), binding_seed(), transport, None, TIMEOUT)
            .unwrap();
    let h1 = session
        .start_turn(
            TurnRequest::new(session.binding(), "req-obs-latch-1").unwrap(),
            "turn 1",
        )
        .unwrap();

    let req_a = session
        .wait_for_pending_permission(TIMEOUT)
        .expect("initial perm-1 before observed_turn_id latch");
    assert_eq!(req_a.request_id, "perm-1");
    assert_eq!(req_a.turn_id, "req-obs-latch-1");

    let resp_a = PendingPermission::new(req_a.clone())
        .unwrap()
        .decide(&req_a, PermissionDecision::AllowOnce)
        .unwrap();
    assert!(
        session.respond(resp_a, TIMEOUT).is_accepted(),
        "first permission must confirm cleanly"
    );

    assert_eq!(
        session.wait_for_active_turn_id(TIMEOUT).as_deref(),
        Some("msg-latched-1"),
        "observed_turn_id must latch before duplicate permission arrives"
    );
    send_dup_tx.send(()).unwrap();

    let deadline = std::time::Instant::now() + TIMEOUT;
    while session.usage_snapshot().and_then(|u| u.used_tokens) != Some(124) {
        assert!(
            std::time::Instant::now() < deadline,
            "timed out waiting for post-duplicate marker frame"
        );
        thread::sleep(Duration::from_millis(5));
    }

    assert!(
        session.pending_permissions().is_empty(),
        "duplicate perm-1 after observed_turn_id latch must NOT be admitted"
    );
    assert!(
        session.pending_acp_permissions().is_empty(),
        "duplicate perm-1 after observed_turn_id latch must NOT be recorded in tracker"
    );
    assert_eq!(
        session.observe(session.binding(), TIMEOUT),
        Ok(AdapterReadiness::Unknown),
        "protocol integrity fence must downgrade readiness to Unknown"
    );

    end_turn_tx.send(()).unwrap();
    let _ = session.wait_for_turn(&h1, TIMEOUT);
    let next = session.deliver(
        TurnRequest::new(session.binding(), "req-after-obs-latch-dup").unwrap(),
        "follow-up",
        TIMEOUT,
    );
    assert!(
        matches!(
            &next,
            TurnDeliveryOutcome::Rejected { reason }
                if reason.contains("protocol integrity")
                    && reason.contains("duplicate session/request_permission key")
        ),
        "subsequent turn must be rejected due to protocol integrity fence, got {next:?}"
    );

    drop(session);
    server.join();
}

#[test]
fn same_turn_permission_request_id_reuse_across_premature_end_turn_latches_fence() {
    let (send_dup_tx, send_dup_rx) = std::sync::mpsc::channel();
    let (finish_tool_tx, finish_tool_rx) = std::sync::mpsc::channel();
    let (transport, server) = spawn_fake_server(move |s| {
        s.handle_standard_initialize();
        s.handle_standard_session_new(TEST_SESSION_ID);

        let p1 = s.expect_method("session/prompt");
        s.send_update(
            TEST_SESSION_ID,
            json!({
                "sessionUpdate": "tool_call",
                "toolCallId": "tool-bg",
                "title": "background command",
                "status": "pending"
            }),
            None,
        );
        s.send_permission_request(
            json!("perm-1"),
            TEST_SESSION_ID,
            "tool-bg",
            standard_permission_options(),
        );
        let reply = s.read_frame().expect("permission reply for tool-bg");
        assert_eq!(reply["id"], json!("perm-1"));
        // Confirm permission via `in_progress` while keeping `tool-bg` active.
        s.send_update(
            TEST_SESSION_ID,
            json!({
                "sessionUpdate": "tool_call_update",
                "toolCallId": "tool-bg",
                "status": "in_progress"
            }),
            None,
        );
        // Send premature `end_turn` while `tool-bg` is still active.
        s.send_result(&p1["id"], json!({ "stopReason": "end_turn" }));

        let _ = send_dup_rx.recv_timeout(TIMEOUT);
        // Reuse `perm-1` during post-`end_turn` active-tool window.
        s.send_permission_request(
            json!("perm-1"),
            TEST_SESSION_ID,
            "tool-bg-2",
            standard_permission_options(),
        );
        s.send_update(
            TEST_SESSION_ID,
            json!({
                "sessionUpdate": "usage_update",
                "used": 125,
                "size": 1000
            }),
            None,
        );

        let _ = finish_tool_rx.recv_timeout(TIMEOUT);
        s.send_update(
            TEST_SESSION_ID,
            json!({
                "sessionUpdate": "tool_call_update",
                "toolCallId": "tool-bg",
                "status": "completed"
            }),
            None,
        );
        while s.read_frame().is_some() {}
    });

    let session =
        AcpSession::launch_with_transport(launch_cfg(), binding_seed(), transport, None, TIMEOUT)
            .unwrap();
    let h1 = session
        .start_turn(
            TurnRequest::new(session.binding(), "req-post-end-turn-1").unwrap(),
            "turn 1",
        )
        .unwrap();

    let req_a = session
        .wait_for_pending_permission(TIMEOUT)
        .expect("initial perm-1 for tool-bg");
    assert_eq!(req_a.request_id, "perm-1");
    let resp_a = PendingPermission::new(req_a.clone())
        .unwrap()
        .decide(&req_a, PermissionDecision::AllowOnce)
        .unwrap();
    assert!(
        session.respond(resp_a, TIMEOUT).is_accepted(),
        "tool-bg permission must confirm cleanly on in_progress"
    );

    assert!(
        session.wait_for_turn(&h1, TIMEOUT).is_accepted(),
        "premature end_turn completes prompt RPC while tool-bg remains active"
    );
    {
        let (lock, _) = &*session.conn.state;
        let guard = lock.lock().unwrap_or_else(|e| e.into_inner());
        let tracker = guard.tracker.as_ref().expect("tracker");
        assert!(tracker.active_prompt().is_none());
        assert!(tracker.is_awaiting_post_end_turn_tools());
        assert!(tracker.active_tools().contains_key("tool-bg"));
    }
    assert_eq!(
        session.observe(session.binding(), TIMEOUT),
        Ok(AdapterReadiness::Busy)
    );

    send_dup_tx.send(()).unwrap();
    let deadline = std::time::Instant::now() + TIMEOUT;
    while session.usage_snapshot().and_then(|u| u.used_tokens) != Some(125) {
        assert!(
            std::time::Instant::now() < deadline,
            "timed out waiting for post-duplicate marker frame"
        );
        thread::sleep(Duration::from_millis(5));
    }

    assert!(
        session.pending_permissions().is_empty(),
        "duplicate perm-1 during awaiting_post_end_turn_tools must NOT be admitted"
    );
    assert!(
        session.pending_acp_permissions().is_empty(),
        "duplicate perm-1 during awaiting_post_end_turn_tools must NOT enter pending_permissions"
    );
    assert_eq!(
        session.observe(session.binding(), TIMEOUT),
        Ok(AdapterReadiness::Unknown),
        "protocol integrity fence must downgrade readiness to Unknown"
    );

    finish_tool_tx.send(()).unwrap();
    let next = session.deliver(
        TurnRequest::new(session.binding(), "req-after-post-end-turn-dup").unwrap(),
        "follow-up",
        TIMEOUT,
    );
    assert!(
        matches!(
            &next,
            TurnDeliveryOutcome::Rejected { reason }
                if reason.contains("protocol integrity")
                    && reason.contains("duplicate session/request_permission key")
        ),
        "subsequent turn must be rejected due to protocol integrity fence, got {next:?}"
    );

    drop(session);
    server.join();
}

#[test]
fn duplicate_in_flight_permission_rpc_id_latches_protocol_integrity_fence() {
    let (session_ready_tx, session_ready_rx) = std::sync::mpsc::channel();
    let (send_dup_tx, send_dup_rx) = std::sync::mpsc::channel();
    let (confirm_tx, confirm_rx) = std::sync::mpsc::channel();
    let (transport, server) = spawn_fake_server(move |s| {
        s.handle_standard_initialize();
        s.handle_standard_session_new(TEST_SESSION_ID);
        let _ = session_ready_rx.recv_timeout(TIMEOUT);

        s.send_permission_request(
            json!("perm-inflight"),
            TEST_SESSION_ID,
            "tool-inflight-1",
            standard_permission_options(),
        );
        let reply = s.read_frame().expect("permission reply for perm-inflight");
        assert_eq!(reply["id"], json!("perm-inflight"));

        let _ = send_dup_rx.recv_timeout(TIMEOUT);
        // Send a duplicate with the same rpc_id on a different tool_call_id while `perm-inflight`
        // is still in `in_flight_permissions`.
        s.send_permission_request(
            json!("perm-inflight"),
            TEST_SESSION_ID,
            "tool-inflight-2",
            standard_permission_options(),
        );
        s.send_update(
            TEST_SESSION_ID,
            json!({
                "sessionUpdate": "usage_update",
                "used": 126,
                "size": 1000
            }),
            None,
        );

        let _ = confirm_rx.recv_timeout(TIMEOUT);
        s.send_update(
            TEST_SESSION_ID,
            json!({
                "sessionUpdate": "tool_call_update",
                "toolCallId": "tool-inflight-1",
                "status": "completed"
            }),
            None,
        );
        while s.read_frame().is_some() {}
    });

    let session = Arc::new(
        AcpSession::launch_with_transport(launch_cfg(), binding_seed(), transport, None, TIMEOUT)
            .unwrap(),
    );
    session_ready_tx.send(()).unwrap();
    let req = session
        .wait_for_pending_permission(TIMEOUT)
        .expect("initial perm-inflight");
    let resp = PendingPermission::new(req.clone())
        .unwrap()
        .decide(&req, PermissionDecision::AllowOnce)
        .unwrap();

    let responder_session = Arc::clone(&session);
    let respond_handle = thread::spawn(move || responder_session.respond(resp, TIMEOUT));

    let in_flight_id = RpcId::String("perm-inflight".to_owned());
    let deadline = std::time::Instant::now() + TIMEOUT;
    loop {
        let is_in_flight = {
            let (lock, _) = &*session.conn.state;
            let guard = lock.lock().unwrap_or_else(|e| e.into_inner());
            guard.in_flight_permissions.contains_key(&in_flight_id)
                && guard.tracked_permissions.is_empty()
        };
        if is_in_flight {
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "timed out waiting for perm-inflight to move into in_flight_permissions"
        );
        thread::sleep(Duration::from_millis(5));
    }

    send_dup_tx.send(()).unwrap();
    let marker_deadline = std::time::Instant::now() + TIMEOUT;
    while session.usage_snapshot().and_then(|u| u.used_tokens) != Some(126) {
        assert!(
            std::time::Instant::now() < marker_deadline,
            "timed out waiting for post-duplicate marker frame"
        );
        thread::sleep(Duration::from_millis(5));
    }

    assert!(
        session.pending_permissions().is_empty(),
        "duplicate in-flight rpc_id must NOT be admitted into tracked_permissions"
    );
    assert_eq!(
        session.observe(session.binding(), TIMEOUT),
        Ok(AdapterReadiness::Unknown)
    );
    {
        let (lock, _) = &*session.conn.state;
        let guard = lock.lock().unwrap_or_else(|e| e.into_inner());
        assert!(guard.protocol_integrity_fence);
        assert!(
            guard
                .protocol_integrity_reason
                .as_deref()
                .is_some_and(|r| r.contains("invalid or duplicate session/request_permission id")),
            "unexpected integrity reason: {:?}",
            guard.protocol_integrity_reason
        );
    }

    confirm_tx.send(()).unwrap();
    let outcome = respond_handle.join().unwrap();
    assert!(
        matches!(
            outcome,
            TurnDeliveryOutcome::OutcomeUnknown {
                ref stage,
                ref message,
            } if stage == "session/request_permission" && message.contains("ambiguous")
        ),
        "colliding in-flight permission must fail closed with OutcomeUnknown after ambiguity poisoning, got {outcome:?}"
    );

    drop(session);
    server.join();
}

#[test]
fn live_tool_call_fallback_permission_scope_not_evicted_across_64_completed_scopes() {
    // Subcase A: Live `ToolCall`-fallback scope stays pinned first while IN-FLIGHT, then while
    // its tool remains active in `tracker.active_tools()`, across 65+ completed scopes each phase,
    // and still catches duplicate `request_id` reuse by latching `protocol_integrity_fence`.
    {
        let (session_ready_tx, session_ready_rx) = std::sync::mpsc::channel();
        let (in_flight_ready_tx, in_flight_ready_rx) = std::sync::mpsc::channel();
        let (confirm_live_tx, confirm_live_rx) = std::sync::mpsc::channel();
        let (active_phase_tx, active_phase_rx) = std::sync::mpsc::channel();
        let count_per_phase = MAX_RETAINED_COMPLETED_PERMISSION_TURNS + 1;

        let (transport, server) = spawn_fake_server(move |s| {
            s.handle_standard_initialize();
            s.handle_standard_session_new(TEST_SESSION_ID);
            let _ = session_ready_rx.recv_timeout(TIMEOUT);

            s.send_update(
                TEST_SESSION_ID,
                json!({
                    "sessionUpdate": "tool_call",
                    "toolCallId": "tool-live-active",
                    "title": "long tool",
                    "status": "pending"
                }),
                None,
            );
            s.send_permission_request(
                json!("perm-live"),
                TEST_SESSION_ID,
                "tool-live-active",
                standard_permission_options(),
            );
            let live_reply = s.read_frame().expect("reply for perm-live");
            assert_eq!(live_reply["id"], json!("perm-live"));

            // Phase 1: `perm-live` is in-flight. Send 65 completed ToolCall-fallback scopes.
            let _ = in_flight_ready_rx.recv_timeout(TIMEOUT);
            for i in 0..count_per_phase {
                let perm_id = format!("perm-p1-{i}");
                let tool_id = format!("tool-p1-{i}");
                s.send_permission_request(
                    json!(perm_id),
                    TEST_SESSION_ID,
                    &tool_id,
                    standard_permission_options(),
                );
                let reply = s.read_frame().expect("reply for phase-1 permission");
                assert_eq!(reply["id"], json!(perm_id));
                s.send_update(
                    TEST_SESSION_ID,
                    json!({
                        "sessionUpdate": "tool_call_update",
                        "toolCallId": tool_id,
                        "status": "completed"
                    }),
                    None,
                );
            }

            // Confirm `perm-live` with `in_progress` so permission resolves while `tool-live-active`
            // remains active in `tracker.active_tools()`.
            let _ = confirm_live_rx.recv_timeout(TIMEOUT);
            s.send_update(
                TEST_SESSION_ID,
                json!({
                    "sessionUpdate": "tool_call_update",
                    "toolCallId": "tool-live-active",
                    "status": "in_progress"
                }),
                None,
            );

            // Phase 2: `perm-live` is resolved, ONLY `tracker.active_tools()` holds
            // `tool-live-active`. Send 65 more completed ToolCall-fallback scopes.
            let _ = active_phase_rx.recv_timeout(TIMEOUT);
            for i in 0..count_per_phase {
                let perm_id = format!("perm-p2-{i}");
                let tool_id = format!("tool-p2-{i}");
                s.send_permission_request(
                    json!(perm_id),
                    TEST_SESSION_ID,
                    &tool_id,
                    standard_permission_options(),
                );
                let reply = s.read_frame().expect("reply for phase-2 permission");
                assert_eq!(reply["id"], json!(perm_id));
                s.send_update(
                    TEST_SESSION_ID,
                    json!({
                        "sessionUpdate": "tool_call_update",
                        "toolCallId": tool_id,
                        "status": "completed"
                    }),
                    None,
                );
            }

            // Now reuse `perm-live` on `tool-live-active` -> MUST still be remembered and latch
            // `protocol_integrity_fence`.
            s.send_permission_request(
                json!("perm-live"),
                TEST_SESSION_ID,
                "tool-live-active",
                standard_permission_options(),
            );
            s.send_update(
                TEST_SESSION_ID,
                json!({
                    "sessionUpdate": "usage_update",
                    "used": 201,
                    "size": 1000
                }),
                None,
            );
            while s.read_frame().is_some() {}
        });

        let session = Arc::new(
            AcpSession::launch_with_transport(
                launch_cfg(),
                binding_seed(),
                transport,
                None,
                TIMEOUT,
            )
            .unwrap(),
        );
        session_ready_tx.send(()).unwrap();
        let live_req = session
            .wait_for_pending_permission(TIMEOUT)
            .expect("initial perm-live");
        let live_resp = PendingPermission::new(live_req.clone())
            .unwrap()
            .decide(&live_req, PermissionDecision::AllowOnce)
            .unwrap();

        let responder_session = Arc::clone(&session);
        let respond_handle = thread::spawn(move || responder_session.respond(live_resp, TIMEOUT));

        let live_rpc_id = RpcId::String("perm-live".to_owned());
        let wait_deadline = std::time::Instant::now() + TIMEOUT;
        loop {
            let armed = {
                let (lock, _) = &*session.conn.state;
                let guard = lock.lock().unwrap_or_else(|e| e.into_inner());
                guard.in_flight_permissions.contains_key(&live_rpc_id)
                    && guard.tracked_permissions.is_empty()
            };
            if armed {
                break;
            }
            assert!(
                std::time::Instant::now() < wait_deadline,
                "timed out waiting for perm-live to become in-flight"
            );
            thread::sleep(Duration::from_millis(5));
        }

        in_flight_ready_tx.send(()).unwrap();
        for i in 0..count_per_phase {
            let expected_id = format!("perm-p1-{i}");
            let req = session
                .wait_for_pending_permission(TIMEOUT)
                .expect("phase-1 permission");
            assert_eq!(req.request_id, expected_id);
            let resp = PendingPermission::new(req.clone())
                .unwrap()
                .decide(&req, PermissionDecision::AllowOnce)
                .unwrap();
            assert!(
                session.respond(resp, TIMEOUT).is_accepted(),
                "phase-1 permission {expected_id} must confirm"
            );
        }

        let live_scope = PermissionTurnScope::ToolCall("tool-live-active".to_owned());
        {
            let (lock, _) = &*session.conn.state;
            let guard = lock.lock().unwrap_or_else(|e| e.into_inner());
            assert!(
                guard.seen_turn_permission_ids.contains_key(&live_scope),
                "in-flight ToolCall scope must NOT be evicted across 65 completed scopes"
            );
            assert!(
                guard.seen_turn_permission_ids.len() <= MAX_RETAINED_COMPLETED_PERMISSION_TURNS
            );
        }

        confirm_live_tx.send(()).unwrap();
        assert!(
            respond_handle.join().unwrap().is_accepted(),
            "perm-live must confirm on in_progress"
        );
        {
            let (lock, _) = &*session.conn.state;
            let guard = lock.lock().unwrap_or_else(|e| e.into_inner());
            let tracker = guard.tracker.as_ref().expect("tracker");
            assert!(guard.tracked_permissions.is_empty());
            assert!(guard.in_flight_permissions.is_empty());
            assert!(guard.unresolved_permission_scopes.is_empty());
            assert!(tracker.pending_permissions().is_empty());
            assert!(tracker.active_tools().contains_key("tool-live-active"));
        }

        active_phase_tx.send(()).unwrap();
        for i in 0..count_per_phase {
            let expected_id = format!("perm-p2-{i}");
            let req = session
                .wait_for_pending_permission(TIMEOUT)
                .expect("phase-2 permission");
            assert_eq!(req.request_id, expected_id);
            let resp = PendingPermission::new(req.clone())
                .unwrap()
                .decide(&req, PermissionDecision::AllowOnce)
                .unwrap();
            assert!(
                session.respond(resp, TIMEOUT).is_accepted(),
                "phase-2 permission {expected_id} must confirm"
            );
        }

        let marker_deadline = std::time::Instant::now() + TIMEOUT;
        while session.usage_snapshot().and_then(|u| u.used_tokens) != Some(201) {
            assert!(
                std::time::Instant::now() < marker_deadline,
                "timed out waiting for phase-2 duplicate marker frame"
            );
            thread::sleep(Duration::from_millis(5));
        }

        assert!(session.pending_permissions().is_empty());
        assert!(session.pending_acp_permissions().is_empty());
        assert_eq!(
            session.observe(session.binding(), TIMEOUT),
            Ok(AdapterReadiness::Unknown)
        );
        {
            let (lock, _) = &*session.conn.state;
            let guard = lock.lock().unwrap_or_else(|e| e.into_inner());
            assert!(guard.protocol_integrity_fence);
            assert!(
                guard
                    .protocol_integrity_reason
                    .as_deref()
                    .is_some_and(|r| r.contains("duplicate session/request_permission key")),
                "expected duplicate key integrity reason, got {:?}",
                guard.protocol_integrity_reason
            );
            assert!(guard.seen_turn_permission_ids.contains_key(&live_scope));
        }

        drop(session);
        server.join();
    }

    // Subcase B: Live `ToolCall`-fallback scope whose permission hit `OutcomeUnknown` stays pinned
    // via `tracker.pending_permissions()` / `unresolved_permission_scopes` across 65 completed
    // scopes and still catches duplicate `request_id` reuse by latching `protocol_integrity_fence`.
    {
        let (session_ready_tx, session_ready_rx) = std::sync::mpsc::channel();
        let (after_unknown_tx, after_unknown_rx) = std::sync::mpsc::channel();
        let count = MAX_RETAINED_COMPLETED_PERMISSION_TURNS + 1;

        let (transport, server) = spawn_fake_server(move |s| {
            s.handle_standard_initialize();
            s.handle_standard_session_new(TEST_SESSION_ID);
            let _ = session_ready_rx.recv_timeout(TIMEOUT);

            s.send_permission_request(
                json!("perm-unknown"),
                TEST_SESSION_ID,
                "tool-unknown",
                standard_permission_options(),
            );
            let unknown_reply = s.read_frame().expect("reply for perm-unknown");
            assert_eq!(unknown_reply["id"], json!("perm-unknown"));
            // Intentionally withhold confirmation so `respond()` returns `OutcomeUnknown`.

            let _ = after_unknown_rx.recv_timeout(TIMEOUT);
            for i in 0..count {
                let perm_id = format!("perm-u-{i}");
                let tool_id = format!("tool-u-{i}");
                s.send_permission_request(
                    json!(perm_id),
                    TEST_SESSION_ID,
                    &tool_id,
                    standard_permission_options(),
                );
                let reply = s.read_frame().expect("reply for completed permission");
                assert_eq!(reply["id"], json!(perm_id));
                s.send_update(
                    TEST_SESSION_ID,
                    json!({
                        "sessionUpdate": "tool_call_update",
                        "toolCallId": tool_id,
                        "status": "completed"
                    }),
                    None,
                );
            }

            // Reuse `perm-unknown` on `tool-unknown` after 65 other completed scopes.
            s.send_permission_request(
                json!("perm-unknown"),
                TEST_SESSION_ID,
                "tool-unknown",
                standard_permission_options(),
            );
            s.send_update(
                TEST_SESSION_ID,
                json!({
                    "sessionUpdate": "usage_update",
                    "used": 202,
                    "size": 1000
                }),
                None,
            );
            while s.read_frame().is_some() {}
        });

        let session = AcpSession::launch_with_transport(
            launch_cfg(),
            binding_seed(),
            transport,
            None,
            TIMEOUT,
        )
        .unwrap();
        session_ready_tx.send(()).unwrap();
        let req_u = session
            .wait_for_pending_permission(TIMEOUT)
            .expect("initial perm-unknown");
        let resp_u = PendingPermission::new(req_u.clone())
            .unwrap()
            .decide(&req_u, PermissionDecision::AllowOnce)
            .unwrap();
        let outcome = session.respond(resp_u, Duration::from_millis(50));
        assert!(
            matches!(outcome, TurnDeliveryOutcome::OutcomeUnknown { .. }),
            "expected OutcomeUnknown on unconfirmed permission, got {outcome:?}"
        );
        {
            let (lock, _) = &*session.conn.state;
            let guard = lock.lock().unwrap_or_else(|e| e.into_inner());
            let tracker = guard.tracker.as_ref().expect("tracker");
            assert!(guard.tracked_permissions.is_empty());
            assert!(guard.in_flight_permissions.is_empty());
            assert!(tracker.active_tools().is_empty());
            assert!(
                tracker
                    .pending_permissions()
                    .contains_key(&RpcId::String("perm-unknown".to_owned()))
            );
            assert!(
                guard
                    .unresolved_permission_scopes
                    .contains_key(&RpcId::String("perm-unknown".to_owned()))
            );
        }

        after_unknown_tx.send(()).unwrap();
        for i in 0..count {
            let expected_id = format!("perm-u-{i}");
            let req = session
                .wait_for_pending_permission(TIMEOUT)
                .expect("other completed permission");
            assert_eq!(req.request_id, expected_id);
            let resp = PendingPermission::new(req.clone())
                .unwrap()
                .decide(&req, PermissionDecision::AllowOnce)
                .unwrap();
            assert!(
                session.respond(resp, TIMEOUT).is_accepted(),
                "permission {expected_id} must confirm cleanly"
            );
        }

        let marker_deadline = std::time::Instant::now() + TIMEOUT;
        while session.usage_snapshot().and_then(|u| u.used_tokens) != Some(202) {
            assert!(
                std::time::Instant::now() < marker_deadline,
                "timed out waiting for OutcomeUnknown duplicate marker frame"
            );
            thread::sleep(Duration::from_millis(5));
        }

        assert!(session.pending_permissions().is_empty());
        assert_eq!(
            session.pending_acp_permissions().len(),
            1,
            "duplicate perm-unknown must NOT be added alongside existing OutcomeUnknown entry"
        );
        assert_eq!(
            session.observe(session.binding(), TIMEOUT),
            Ok(AdapterReadiness::Unknown)
        );
        {
            let (lock, _) = &*session.conn.state;
            let guard = lock.lock().unwrap_or_else(|e| e.into_inner());
            assert!(guard.protocol_integrity_fence);
            assert!(
                guard
                    .protocol_integrity_reason
                    .as_deref()
                    .is_some_and(|r| r.contains("duplicate session/request_permission key")),
                "expected duplicate key integrity reason, got {:?}",
                guard.protocol_integrity_reason
            );
            assert!(
                guard
                    .seen_turn_permission_ids
                    .contains_key(&PermissionTurnScope::ToolCall("tool-unknown".to_owned()))
            );
            assert!(
                guard.seen_turn_permission_ids.len() <= MAX_RETAINED_COMPLETED_PERMISSION_TURNS
            );
        }

        drop(session);
        server.join();
    }
}

#[test]
fn uncapped_live_tool_call_fallback_permissions_latch_fence_at_scope_limit() {
    let (session_ready_tx, session_ready_rx) = std::sync::mpsc::channel();
    let total_requests = MAX_RETAINED_COMPLETED_PERMISSION_TURNS + 1;
    let (transport, server) = spawn_fake_server(move |s| {
        s.handle_standard_initialize();
        s.handle_standard_session_new(TEST_SESSION_ID);
        let _ = session_ready_rx.recv_timeout(TIMEOUT);

        // With `active_prompt == None`, pre-mark 65 distinct `tool_call_id`s terminal (bypassing
        // `MAX_KNOWN_PERMISSION_TOOLS`) and send 65 live unanswered `session/request_permission`
        // requests. The 65th must hit the hard live-scope capacity ceiling and latch
        // `protocol_integrity_fence` BEFORE touching `tracker.on_permission_request`.
        for i in 0..total_requests {
            let tool_id = format!("term-tool-{i}");
            let perm_id = format!("perm-term-{i}");
            s.send_update(
                TEST_SESSION_ID,
                json!({
                    "sessionUpdate": "tool_call",
                    "toolCallId": tool_id,
                    "title": "pre-completed tool",
                    "status": "completed"
                }),
                None,
            );
            s.send_permission_request(
                json!(perm_id),
                TEST_SESSION_ID,
                &tool_id,
                standard_permission_options(),
            );
        }
        s.send_update(
            TEST_SESSION_ID,
            json!({
                "sessionUpdate": "usage_update",
                "used": 303,
                "size": 1000
            }),
            None,
        );
        while s.read_frame().is_some() {}
    });

    let session =
        AcpSession::launch_with_transport(launch_cfg(), binding_seed(), transport, None, TIMEOUT)
            .unwrap();
    session_ready_tx.send(()).unwrap();

    let deadline = std::time::Instant::now() + TIMEOUT;
    while session.usage_snapshot().and_then(|u| u.used_tokens) != Some(303) {
        assert!(
            std::time::Instant::now() < deadline,
            "timed out waiting for post-65th-permission marker frame"
        );
        thread::sleep(Duration::from_millis(5));
    }

    assert_eq!(
        session.observe(session.binding(), TIMEOUT),
        Ok(AdapterReadiness::Unknown),
        "65th live ToolCall-fallback permission must latch protocol_integrity_fence"
    );

    let overflow_perm_id = format!("perm-term-{MAX_RETAINED_COMPLETED_PERMISSION_TURNS}");
    let overflow_tool_id = format!("term-tool-{MAX_RETAINED_COMPLETED_PERMISSION_TURNS}");

    let pending_contract = session.pending_permissions();
    assert_eq!(
        pending_contract.len(),
        MAX_RETAINED_COMPLETED_PERMISSION_TURNS
    );
    assert!(
        !pending_contract
            .iter()
            .any(|p| p.request_id == overflow_perm_id),
        "65th permission must NOT be added to tracked_permissions"
    );

    let pending_acp = session.pending_acp_permissions();
    assert_eq!(pending_acp.len(), MAX_RETAINED_COMPLETED_PERMISSION_TURNS);
    assert!(
        !pending_acp
            .iter()
            .any(|p| p.tool_call_id == overflow_tool_id),
        "65th permission must NOT be added to tracker.pending_permissions"
    );

    {
        let (lock, _) = &*session.conn.state;
        let guard = lock.lock().unwrap_or_else(|e| e.into_inner());
        assert!(guard.protocol_integrity_fence);
        assert!(
            guard
                .protocol_integrity_reason
                .as_deref()
                .is_some_and(|r| r.contains("live permission turn scope limit")),
            "unexpected protocol_integrity_reason: {:?}",
            guard.protocol_integrity_reason
        );
        assert_eq!(
            guard.tracked_permissions.len(),
            MAX_RETAINED_COMPLETED_PERMISSION_TURNS
        );
        assert_eq!(
            guard.seen_turn_permission_ids.len(),
            MAX_RETAINED_COMPLETED_PERMISSION_TURNS
        );
        assert_eq!(
            guard.seen_turn_permission_order.len(),
            MAX_RETAINED_COMPLETED_PERMISSION_TURNS
        );
        assert_eq!(
            guard.unresolved_permission_scopes.len(),
            MAX_RETAINED_COMPLETED_PERMISSION_TURNS
        );
        assert!(
            !guard
                .seen_turn_permission_ids
                .contains_key(&PermissionTurnScope::ToolCall(overflow_tool_id))
        );
    }

    let next = session.deliver(
        TurnRequest::new(session.binding(), "req-after-scope-cap").unwrap(),
        "follow-up",
        TIMEOUT,
    );
    assert!(
        matches!(
            &next,
            TurnDeliveryOutcome::Rejected { reason }
                if reason.contains("protocol integrity")
                    && reason.contains("live permission turn scope limit")
        ),
        "subsequent turn must be rejected due to protocol integrity fence, got {next:?}"
    );

    drop(session);
    server.join();
}

#[test]
fn duplicate_public_permission_tuple_across_distinct_scopes_latches_fence_and_blocks_stale() {
    exercise_public_permission_tuple_across_distinct_scopes("turn-T");
}

#[test]
fn distinct_turn_permission_tuple_across_distinct_scopes_is_admitted_and_blocks_stale() {
    exercise_public_permission_tuple_across_distinct_scopes("turn-U");
}

fn exercise_public_permission_tuple_across_distinct_scopes(next: &str) {
    let (sent, received) = std::sync::mpsc::channel();
    let (transport, server) = spawn_fake_server(move |s| {
        s.handle_standard_initialize();
        s.handle_standard_session_new(TEST_SESSION_ID);
        let a = s.expect_method("session/prompt");
        s.send_update(
            TEST_SESSION_ID,
            json!({
                "sessionUpdate": "user_message_chunk",
                "messageId": "turn-T",
                "content": {"type": "text", "text": "work"}
            }),
            None,
        );
        s.send_permission_request(
            json!("perm-1"),
            TEST_SESSION_ID,
            "tool-A",
            standard_permission_options(),
        );
        s.expect_method("session/cancel");
        let cancel = s.read_frame().unwrap();
        assert_eq!(cancel["id"], "perm-1");
        assert_eq!(cancel["result"]["outcome"]["outcome"], "cancelled");
        s.send_result(&a["id"], json!({"stopReason": "cancelled"}));

        let b = s.expect_method("session/prompt");
        s.send_update(
            TEST_SESSION_ID,
            json!({
                "sessionUpdate": "tool_call",
                "toolCallId": "bg",
                "title": "background command",
                "status": "pending"
            }),
            None,
        );
        s.send_result(&b["id"], json!({"stopReason": "end_turn"}));
        s.send_permission_request(
            json!("perm-1"),
            TEST_SESSION_ID,
            "tool-B",
            standard_permission_options(),
        );
        if let Some(frame) = s.read_frame() {
            sent.send(frame).unwrap();
            s.send_update(
                TEST_SESSION_ID,
                json!({
                    "sessionUpdate": "tool_call_update",
                    "toolCallId": "tool-B",
                    "status": "completed"
                }),
                None,
            );
        }
        while s.read_frame().is_some() {}
    });

    let session =
        AcpSession::launch_with_transport(launch_cfg(), binding_seed(), transport, None, TIMEOUT)
            .unwrap();
    let binding = session.binding().clone();
    let h = session
        .start_turn(TurnRequest::new(&binding, "request-A").unwrap(), "work")
        .unwrap();
    let a = session.wait_for_pending_permission(TIMEOUT).unwrap();
    assert_eq!(a.turn_id, "turn-T");
    assert_eq!(
        session.pending_interactive_permissions()[0].tool_call_id,
        "tool-A"
    );
    let stale = PendingPermission::new(a.clone())
        .unwrap()
        .decide(&a, PermissionDecision::AllowOnce)
        .unwrap();
    let _ = session.interrupt(&binding, "turn-T", TIMEOUT);
    let _ = session.wait_for_turn(&h, TIMEOUT);
    assert_eq!(
        session.observe(&binding, TIMEOUT),
        Ok(AdapterReadiness::ReadyIdle)
    );

    let h2 = session
        .start_turn(TurnRequest::new(&binding, next).unwrap(), "next")
        .unwrap();
    assert!(session.wait_for_turn(&h2, TIMEOUT).is_accepted());

    let b = session.wait_for_pending_permission(TIMEOUT);
    if next == "turn-T" {
        assert!(
            b.is_none(),
            "duplicate public (binding, turn-T, perm-1) must be refused: {b:?}"
        );
        assert!(session.pending_permissions().is_empty());
        assert!(session.pending_acp_permissions().is_empty());
        {
            let (lock, _) = &*session.conn.state;
            let guard = lock.lock().unwrap_or_else(|e| e.into_inner());
            assert!(guard.protocol_integrity_fence);
            assert!(
                guard.protocol_integrity_reason.as_deref().is_some_and(|r| {
                    r.contains("duplicate public") && r.contains("turn-T") && r.contains("perm-1")
                }),
                "expected duplicate public key diagnostic naming (turn-T, perm-1), got {:?}",
                guard.protocol_integrity_reason
            );
            assert!(guard.tracked_permissions.is_empty());
            assert!(
                guard
                    .tracker
                    .as_ref()
                    .expect("tracker")
                    .pending_permissions()
                    .is_empty()
            );
        }
    } else {
        let admitted = b.expect("distinct turn-U permission must be admitted");
        assert_eq!(admitted.turn_id, "turn-U");
        assert_ne!(admitted, a);
        assert_eq!(
            session.pending_interactive_permissions()[0].tool_call_id,
            "tool-B"
        );
        {
            let (lock, _) = &*session.conn.state;
            let guard = lock.lock().unwrap_or_else(|e| e.into_inner());
            assert!(!guard.protocol_integrity_fence);
        }
    }

    let result = session.respond(stale, TIMEOUT);
    drop(session);
    server.join();
    let sent_frame = received.try_recv().ok();
    assert!(
        matches!(result, TurnDeliveryOutcome::Rejected { .. }),
        "stale permission response must be Rejected, got {result:?}"
    );
    assert!(
        sent_frame.is_none(),
        "stale permission response must not write any wire frame, got {sent_frame:?}"
    );
}

#[test]
fn public_permission_key_from_turn_0_remains_rejected_after_65_completed_turns() {
    let rollover_turns = MAX_RETAINED_COMPLETED_PERMISSION_TURNS + 1;
    let (unexpected_tx, unexpected_rx) = std::sync::mpsc::channel();
    let (transport, server) = spawn_fake_server(move |s| {
        s.handle_standard_initialize();
        s.handle_standard_session_new(TEST_SESSION_ID);

        for t in 0..=rollover_turns {
            let prompt = s.expect_method("session/prompt");
            let perm_id = format!("perm-r-{t}");
            let tool_id = format!("tool-r-{t}");
            s.send_permission_request(
                json!(perm_id),
                TEST_SESSION_ID,
                &tool_id,
                standard_permission_options(),
            );
            s.send_update(
                TEST_SESSION_ID,
                json!({
                    "sessionUpdate": "tool_call_update",
                    "toolCallId": tool_id,
                    "status": "completed"
                }),
                None,
            );
            s.send_result(&prompt["id"], json!({"stopReason": "end_turn"}));
        }

        // Turn 66 replays Turn 0's public key ("turn-r-0", "perm-r-0") via server-assigned
        // `messageId: "turn-r-0"` on a fresh prompt `request_id` after `seen_turn_permission_ids`
        // has already rolled over at 64 turns.
        let replay_prompt = s.expect_method("session/prompt");
        s.send_update(
            TEST_SESSION_ID,
            json!({
                "sessionUpdate": "agent_message_chunk",
                "messageId": "turn-r-0",
                "content": { "type": "text", "text": "replaying turn-r-0" }
            }),
            None,
        );
        s.send_permission_request(
            json!("perm-r-0"),
            TEST_SESSION_ID,
            "tool-replay-0",
            standard_permission_options(),
        );
        s.send_update(
            TEST_SESSION_ID,
            json!({
                "sessionUpdate": "usage_update",
                "used": 700,
                "size": 1000
            }),
            None,
        );
        s.send_result(&replay_prompt["id"], json!({"stopReason": "end_turn"}));
        if let Some(frame) = s.read_frame() {
            let _ = unexpected_tx.send(frame);
        }
        while s.read_frame().is_some() {}
    });

    let session =
        AcpSession::launch_with_transport(launch_cfg(), binding_seed(), transport, None, TIMEOUT)
            .unwrap();
    let binding = session.binding().clone();

    for t in 0..=rollover_turns {
        let req_id = format!("turn-r-{t}");
        let h = session
            .start_turn(TurnRequest::new(&binding, &req_id).unwrap(), "work")
            .unwrap();
        assert!(session.wait_for_turn(&h, TIMEOUT).is_accepted());
    }

    {
        let (lock, _) = &*session.conn.state;
        let guard = lock.lock().unwrap_or_else(|e| e.into_inner());
        assert!(!guard.protocol_integrity_fence);
        assert_eq!(
            guard.seen_turn_permission_ids.len(),
            MAX_RETAINED_COMPLETED_PERMISSION_TURNS
        );
        assert!(
            !guard
                .seen_turn_permission_ids
                .contains_key(&PermissionTurnScope::Prompt("turn-r-0".to_owned())),
            "seen_turn_permission_ids must have rolled over past turn-r-0"
        );
        assert_eq!(guard.seen_public_permission_keys.len(), rollover_turns + 1);
        assert!(
            guard
                .seen_public_permission_keys
                .contains(&("turn-r-0".to_owned(), "perm-r-0".to_owned()))
        );
    }

    // Reusing Turn 0's public key ("turn-r-0", "perm-r-0") on a fresh prompt `request_id` MUST
    // still be rejected even after `seen_turn_permission_ids` has rolled over.
    let replay = session
        .start_turn(
            TurnRequest::new(&binding, "turn-r-replay").unwrap(),
            "replay",
        )
        .unwrap();
    assert!(session.wait_for_pending_permission(TIMEOUT).is_none());
    assert!(session.wait_for_turn(&replay, TIMEOUT).is_accepted());

    let deadline = std::time::Instant::now() + TIMEOUT;
    while session.usage_snapshot().and_then(|u| u.used_tokens) != Some(700) {
        assert!(std::time::Instant::now() < deadline);
        thread::sleep(Duration::from_millis(5));
    }

    assert!(session.pending_permissions().is_empty());
    assert!(session.pending_acp_permissions().is_empty());
    {
        let (lock, _) = &*session.conn.state;
        let guard = lock.lock().unwrap_or_else(|e| e.into_inner());
        assert!(guard.protocol_integrity_fence);
        assert!(
            guard.protocol_integrity_reason.as_deref().is_some_and(|r| {
                r.contains("duplicate public") && r.contains("turn-r-0") && r.contains("perm-r-0")
            }),
            "expected duplicate public key diagnostic for turn-r-0/perm-r-0, got {:?}",
            guard.protocol_integrity_reason
        );
        assert!(guard.tracked_permissions.is_empty());
        assert!(
            guard
                .tracker
                .as_ref()
                .expect("tracker")
                .pending_permissions()
                .is_empty()
        );
    }

    drop(session);
    server.join();
    assert!(
        unexpected_rx.try_recv().is_err(),
        "rejected replay permission must not produce any wire write"
    );
}

#[test]
fn per_binding_public_permission_key_capacity_enforces_exact_4096_boundary_across_turns() {
    // 65 turns * 63 permissions = 4095 keys (> 64 turns so seen_turn_permission_ids rolls over),
    // Turn 65 admits and answers key #4096 cleanly, and Turn 66 refuses key #4097 without eviction.
    const BULK_TURNS: usize = 65;
    const PERMS_PER_BULK_TURN: usize = 63;
    assert_eq!(
        BULK_TURNS * PERMS_PER_BULK_TURN + 1,
        MAX_SEEN_PUBLIC_PERMISSION_KEYS
    );

    let (unexpected_tx, unexpected_rx) = std::sync::mpsc::channel();
    let (transport, server) = spawn_fake_server(move |s| {
        s.handle_standard_initialize();
        s.handle_standard_session_new(TEST_SESSION_ID);

        for t in 0..BULK_TURNS {
            let prompt = s.expect_method("session/prompt");
            for i in 0..PERMS_PER_BULK_TURN {
                let perm_id = format!("p-{t}-{i}");
                let tool_id = format!("tc-{t}-{i}");
                s.send_permission_request(
                    json!(perm_id),
                    TEST_SESSION_ID,
                    &tool_id,
                    standard_permission_options(),
                );
                s.send_update(
                    TEST_SESSION_ID,
                    json!({
                        "sessionUpdate": "tool_call_update",
                        "toolCallId": tool_id,
                        "status": "completed"
                    }),
                    None,
                );
            }
            s.send_result(&prompt["id"], json!({"stopReason": "end_turn"}));
        }

        // Turn 65: key #4096 MUST be admitted AND answerable with Accepted.
        let p4096 = s.expect_method("session/prompt");
        s.send_permission_request(
            json!("perm-4096"),
            TEST_SESSION_ID,
            "tool-4096",
            standard_permission_options(),
        );
        let reply_4096 = s.read_frame().expect("client response for perm-4096");
        assert_eq!(reply_4096["id"], "perm-4096");
        s.send_update(
            TEST_SESSION_ID,
            json!({
                "sessionUpdate": "tool_call_update",
                "toolCallId": "tool-4096",
                "status": "completed"
            }),
            None,
        );
        s.send_result(&p4096["id"], json!({"stopReason": "end_turn"}));

        // Turn 66: key #4097 MUST be refused before mutating tracker/tracked_permissions.
        let p4097 = s.expect_method("session/prompt");
        s.send_permission_request(
            json!("perm-4097"),
            TEST_SESSION_ID,
            "tool-4097",
            standard_permission_options(),
        );
        s.send_update(
            TEST_SESSION_ID,
            json!({
                "sessionUpdate": "usage_update",
                "used": 4097,
                "size": 8192
            }),
            None,
        );
        s.send_result(&p4097["id"], json!({"stopReason": "end_turn"}));

        if let Some(frame) = s.read_frame() {
            let _ = unexpected_tx.send(frame);
        }
        while s.read_frame().is_some() {}
    });

    let session =
        AcpSession::launch_with_transport(launch_cfg(), binding_seed(), transport, None, TIMEOUT)
            .unwrap();
    let binding = session.binding().clone();

    for t in 0..BULK_TURNS {
        let req_id = format!("cap-turn-{t}");
        let h = session
            .start_turn(TurnRequest::new(&binding, &req_id).unwrap(), "batch")
            .unwrap();
        assert!(session.wait_for_turn(&h, TIMEOUT).is_accepted());
    }

    // Turn 65 admits key #4096 and confirms answering it.
    let h4096 = session
        .start_turn(TurnRequest::new(&binding, "cap-turn-65").unwrap(), "4096th")
        .unwrap();
    let req_4096 = session
        .wait_for_pending_permission(TIMEOUT)
        .expect("4096th unique public key must be admitted");
    assert_eq!(req_4096.turn_id, "cap-turn-65");
    assert_eq!(req_4096.request_id, "perm-4096");
    {
        let (lock, _) = &*session.conn.state;
        let guard = lock.lock().unwrap_or_else(|e| e.into_inner());
        assert!(!guard.protocol_integrity_fence);
        assert_eq!(
            guard.seen_public_permission_keys.len(),
            MAX_SEEN_PUBLIC_PERMISSION_KEYS
        );
        assert_eq!(
            guard.seen_turn_permission_ids.len(),
            MAX_RETAINED_COMPLETED_PERMISSION_TURNS
        );
        assert!(
            !guard
                .seen_turn_permission_ids
                .contains_key(&PermissionTurnScope::Prompt("cap-turn-0".to_owned()))
        );
        assert!(
            guard
                .seen_public_permission_keys
                .contains(&("cap-turn-0".to_owned(), "p-0-0".to_owned()))
        );
    }
    let resp_4096 = PendingPermission::new(req_4096.clone())
        .unwrap()
        .decide(&req_4096, PermissionDecision::AllowOnce)
        .unwrap();
    assert!(
        session.respond(resp_4096, TIMEOUT).is_accepted(),
        "4096th permission must be answerable with Accepted"
    );
    assert!(session.wait_for_turn(&h4096, TIMEOUT).is_accepted());
    {
        let (lock, _) = &*session.conn.state;
        let guard = lock.lock().unwrap_or_else(|e| e.into_inner());
        assert!(!guard.protocol_integrity_fence);
        assert_eq!(
            guard.seen_public_permission_keys.len(),
            MAX_SEEN_PUBLIC_PERMISSION_KEYS
        );
    }

    // Turn 66 sends key #4097 -> refused cleanly, protocol_integrity_fence latched, zero eviction.
    let h4097 = session
        .start_turn(TurnRequest::new(&binding, "cap-turn-66").unwrap(), "4097th")
        .unwrap();
    assert!(
        session.wait_for_pending_permission(TIMEOUT).is_none(),
        "4097th permission must be refused promptly"
    );
    assert!(session.wait_for_turn(&h4097, TIMEOUT).is_accepted());

    let deadline = std::time::Instant::now() + TIMEOUT;
    while session.usage_snapshot().and_then(|u| u.used_tokens) != Some(4097) {
        assert!(std::time::Instant::now() < deadline);
        thread::sleep(Duration::from_millis(5));
    }

    assert!(session.pending_permissions().is_empty());
    assert!(session.pending_acp_permissions().is_empty());
    assert_eq!(
        session.observe(&binding, TIMEOUT),
        Ok(AdapterReadiness::Unknown)
    );
    {
        let (lock, _) = &*session.conn.state;
        let guard = lock.lock().unwrap_or_else(|e| e.into_inner());
        assert!(guard.protocol_integrity_fence);
        assert!(
            guard
                .protocol_integrity_reason
                .as_deref()
                .is_some_and(|r| r.contains("4096")),
            "expected exhaustion diagnostic mentioning 4096, got {:?}",
            guard.protocol_integrity_reason
        );
        assert!(guard.tracked_permissions.is_empty());
        assert!(
            guard
                .tracker
                .as_ref()
                .expect("tracker")
                .pending_permissions()
                .is_empty()
        );
        assert_eq!(
            guard.seen_public_permission_keys.len(),
            MAX_SEEN_PUBLIC_PERMISSION_KEYS
        );
        assert!(
            !guard
                .seen_public_permission_keys
                .contains(&("cap-turn-66".to_owned(), "perm-4097".to_owned()))
        );
        assert!(
            guard
                .seen_public_permission_keys
                .contains(&("cap-turn-0".to_owned(), "p-0-0".to_owned())),
            "Turn 0 key must not be silently evicted at 4096 cap"
        );
    }

    // Subsequent prompt must be rejected without auto-restart or silent fallback.
    let follow_up = session.deliver(
        TurnRequest::new(&binding, "cap-turn-67").unwrap(),
        "after-cap",
        TIMEOUT,
    );
    assert!(
        matches!(
            &follow_up,
            TurnDeliveryOutcome::Rejected { reason }
                if reason.contains("protocol integrity") && reason.contains("4096")
        ),
        "follow-up turn after 4096 cap must be Rejected, got {follow_up:?}"
    );

    drop(session);
    server.join();
    assert!(
        unexpected_rx.try_recv().is_err(),
        "refused 4097th permission must not write any wire frame"
    );
}

// ===========================================================================
// Pre-TTFT ActiveInterruptTarget, confirmed prompt write/flush gating,
// single-flight cancel exclusion, and zero-byte cancel permission preservation
// ===========================================================================

#[test]
fn pre_ttft_interrupt_in_flight_request_id_cancels_before_first_chunk_and_successor_succeeds() {
    let (transport, server) = spawn_fake_server(|s| {
        s.handle_standard_initialize();
        s.handle_standard_session_new(TEST_SESSION_ID);

        // Turn 1: server receives prompt, emits ZERO chunks/updates, waits for cancel.
        let p1 = s.expect_method("session/prompt");
        assert_eq!(p1["params"]["_meta"]["clientRequestId"], "req-pre-ttft-1");
        let cancel = s.expect_method("session/cancel");
        assert!(cancel.get("id").is_none());
        assert_eq!(cancel["params"]["sessionId"], TEST_SESSION_ID);
        s.send_result(&p1["id"], json!({ "stopReason": "cancelled" }));

        // Turn 2: successor turn executes once cleanly.
        let p2 = s.expect_method("session/prompt");
        assert_eq!(p2["params"]["_meta"]["clientRequestId"], "req-pre-ttft-2");
        s.send_update(
            TEST_SESSION_ID,
            json!({
                "sessionUpdate": "agent_message_chunk",
                "messageId": "msg-successor-2",
                "content": { "type": "text", "text": "hello" }
            }),
            None,
        );
        s.send_result(&p2["id"], json!({ "stopReason": "end_turn" }));
        assert!(s.read_frame().is_none());
    });

    let session =
        AcpSession::launch_with_transport(launch_cfg(), binding_seed(), transport, None, TIMEOUT)
            .unwrap();
    let binding = session.binding().clone();

    assert_eq!(session.active_interrupt_target(), None);

    let handle = session
        .start_turn(
            TurnRequest::new(&binding, "req-pre-ttft-1").unwrap(),
            "slow thinking",
        )
        .unwrap();
    let expected_target = ActiveInterruptTarget::InFlightRequestId("req-pre-ttft-1".to_owned());
    assert_eq!(session.active_turn_id(), None);
    assert_eq!(
        session.active_interrupt_target(),
        Some(expected_target.clone())
    );
    assert_eq!(
        session.wait_for_active_interrupt_target(TIMEOUT),
        Some(expected_target.clone())
    );

    let int_res = session.interrupt_target(&binding, &expected_target, TIMEOUT);
    assert_eq!(int_res, TurnDeliveryOutcome::Accepted { turn_id: None });
    assert_eq!(
        session.wait_for_turn(&handle, TIMEOUT),
        TurnDeliveryOutcome::Accepted { turn_id: None }
    );
    assert_eq!(session.last_stop_reason(), Some(AcpStopReason::Cancelled));
    assert_eq!(session.active_turn_id(), None);
    assert_eq!(session.active_interrupt_target(), None);
    assert_eq!(
        session.observe(&binding, TIMEOUT),
        Ok(AdapterReadiness::ReadyIdle)
    );

    let successor = session.deliver(
        TurnRequest::new(&binding, "req-pre-ttft-2").unwrap(),
        "after cancel",
        TIMEOUT,
    );
    assert_eq!(
        successor,
        TurnDeliveryOutcome::Accepted {
            turn_id: Some("msg-successor-2".to_owned()),
        }
    );

    let rec = server.recorder.clone();
    drop(session);
    server.join();
    assert_eq!(rec.cancel_count(), 1);
    assert_eq!(rec.prompt_count(), 2);
}

#[test]
fn pre_ttft_interrupt_tool_first_permission_cancels_without_executing_or_duplicate_reply() {
    let (transport, server) = spawn_fake_server(|s| {
        s.handle_standard_initialize();
        s.handle_standard_session_new(TEST_SESSION_ID);

        let p1 = s.expect_method("session/prompt");
        assert_eq!(p1["params"]["_meta"]["clientRequestId"], "req-tool-first-1");
        // Zero text/thought chunks — immediately ask for permission.
        s.send_permission_request(
            json!("perm-tool-first-1"),
            TEST_SESSION_ID,
            "tc-tool-first-1",
            standard_permission_options(),
        );

        let cancel = s.expect_method("session/cancel");
        assert_eq!(cancel["params"]["sessionId"], TEST_SESSION_ID);
        let perm_cancel = s
            .read_frame()
            .expect("expected permission_cancelled response");
        assert_eq!(perm_cancel["id"], json!("perm-tool-first-1"));
        assert_eq!(perm_cancel["result"]["outcome"]["outcome"], "cancelled");

        s.send_result(&p1["id"], json!({ "stopReason": "cancelled" }));
        // Zero tool execution and zero duplicate permission replies after cancel.
        assert!(s.read_frame().is_none());
    });

    let session =
        AcpSession::launch_with_transport(launch_cfg(), binding_seed(), transport, None, TIMEOUT)
            .unwrap();
    let binding = session.binding().clone();

    let handle = session
        .start_turn(
            TurnRequest::new(&binding, "req-tool-first-1").unwrap(),
            "run tool immediately",
        )
        .unwrap();
    let perm = session
        .wait_for_pending_permission(TIMEOUT)
        .expect("tool-first pending permission");
    assert_eq!(session.active_turn_id(), None);
    let target = ActiveInterruptTarget::InFlightRequestId("req-tool-first-1".to_owned());
    assert_eq!(session.active_interrupt_target(), Some(target.clone()));

    let int_res = session.interrupt_target(&binding, &target, TIMEOUT);
    assert_eq!(int_res, TurnDeliveryOutcome::Accepted { turn_id: None });
    assert_eq!(
        session.wait_for_turn(&handle, TIMEOUT),
        TurnDeliveryOutcome::Accepted { turn_id: None }
    );
    assert!(session.pending_permissions().is_empty());
    assert!(session.pending_acp_permissions().is_empty());
    assert_eq!(session.active_interrupt_target(), None);
    assert_eq!(
        session.observe(&binding, TIMEOUT),
        Ok(AdapterReadiness::ReadyIdle)
    );

    // Attempting to respond to the cancelled permission MUST be rejected with zero wire writes.
    let stale_resp = PendingPermission::new(perm.clone())
        .unwrap()
        .decide(&perm, PermissionDecision::AllowOnce)
        .unwrap();
    assert!(session.respond(stale_resp, TIMEOUT).is_rejected());

    let rec = server.recorder.clone();
    drop(session);
    server.join();
    assert_eq!(rec.cancel_count(), 1);
    assert_eq!(rec.permission_responses().len(), 1);
    assert!(rec.permission_decisions().is_empty());
}

#[test]
fn pre_ttft_interrupt_native_id_refinement_preserves_same_attempt_and_returns_real_turn_id() {
    let (emit_chunk_tx, emit_chunk_rx) = std::sync::mpsc::channel();
    let (transport, server) = spawn_fake_server(move |s| {
        s.handle_standard_initialize();
        s.handle_standard_session_new(TEST_SESSION_ID);

        let p1 = s.expect_method("session/prompt");
        assert_eq!(p1["params"]["_meta"]["clientRequestId"], "req-refine-1");
        emit_chunk_rx.recv_timeout(TIMEOUT).unwrap();
        s.send_update(
            TEST_SESSION_ID,
            json!({
                "sessionUpdate": "agent_message_chunk",
                "messageId": "msg-refined-1",
                "content": { "type": "text", "text": "starting..." }
            }),
            None,
        );
        let cancel = s.expect_method("session/cancel");
        assert_eq!(cancel["params"]["sessionId"], TEST_SESSION_ID);
        s.send_result(&p1["id"], json!({ "stopReason": "cancelled" }));
        assert!(s.read_frame().is_none());
    });

    let session =
        AcpSession::launch_with_transport(launch_cfg(), binding_seed(), transport, None, TIMEOUT)
            .unwrap();
    let binding = session.binding().clone();

    let handle = session
        .start_turn(
            TurnRequest::new(&binding, "req-refine-1").unwrap(),
            "refine me",
        )
        .unwrap();
    let captured_pre_ttft = session
        .active_interrupt_target()
        .expect("pre-TTFT target must be available");
    assert_eq!(
        captured_pre_ttft,
        ActiveInterruptTarget::InFlightRequestId("req-refine-1".to_owned())
    );
    assert_eq!(session.active_turn_id(), None);

    // Server now emits a real native messageId on THAT SAME attempt.
    emit_chunk_tx.send(()).unwrap();
    assert_eq!(
        session.wait_for_active_turn_id(TIMEOUT).as_deref(),
        Some("msg-refined-1")
    );
    assert_eq!(
        session.active_interrupt_target(),
        Some(ActiveInterruptTarget::VendorTurnId {
            turn_id: "msg-refined-1".to_owned(),
            request_id: Some("req-refine-1".to_owned()),
        })
    );

    // Interrupting with the already-captured InFlightRequestId refines cleanly on the same attempt.
    let int_res = session.interrupt_target(&binding, &captured_pre_ttft, TIMEOUT);
    assert_eq!(
        int_res,
        TurnDeliveryOutcome::Accepted {
            turn_id: Some("msg-refined-1".to_owned()),
        }
    );
    assert_eq!(
        session.wait_for_turn(&handle, TIMEOUT),
        TurnDeliveryOutcome::Accepted {
            turn_id: Some("msg-refined-1".to_owned()),
        }
    );

    let rec = server.recorder.clone();
    drop(session);
    server.join();
    assert_eq!(rec.cancel_count(), 1);
}

#[test]
fn pre_ttft_interrupt_never_retargets_successor_turn() {
    let (emit_t2_chunk_tx, emit_t2_chunk_rx) = std::sync::mpsc::channel();
    let (finish_t2_tx, finish_t2_rx) = std::sync::mpsc::channel();
    let (finish_t3_tx, finish_t3_rx) = std::sync::mpsc::channel();

    let (transport, server) = spawn_fake_server(move |s| {
        s.handle_standard_initialize();
        s.handle_standard_session_new(TEST_SESSION_ID);

        // Turn 1 completes normally with messageId "msg-1".
        let p1 = s.expect_method("session/prompt");
        assert_eq!(p1["params"]["_meta"]["clientRequestId"], "req-succ-1");
        s.send_update(
            TEST_SESSION_ID,
            json!({
                "sessionUpdate": "agent_message_chunk",
                "messageId": "msg-1",
                "content": { "type": "text", "text": "one" }
            }),
            None,
        );
        s.send_result(&p1["id"], json!({ "stopReason": "end_turn" }));

        // Turn 2 starts pre-TTFT, then emits "msg-2", then completes undisturbed.
        let p2 = s.expect_method("session/prompt");
        assert_eq!(p2["params"]["_meta"]["clientRequestId"], "req-succ-2");
        emit_t2_chunk_rx.recv_timeout(TIMEOUT).unwrap();
        s.send_update(
            TEST_SESSION_ID,
            json!({
                "sessionUpdate": "agent_message_chunk",
                "messageId": "msg-2",
                "content": { "type": "text", "text": "two" }
            }),
            None,
        );
        finish_t2_rx.recv_timeout(TIMEOUT).unwrap();
        s.send_result(&p2["id"], json!({ "stopReason": "end_turn" }));

        // Turn 3 emits fresh messageId "msg-3" under request_id "req-succ-3":
        // pinned VendorTurnId { turn_id: "msg-3", request_id: Some("req-succ-1") } rejects,
        // while VendorTurnId { turn_id: "msg-3", request_id: Some("req-succ-3") } would match.
        let p3 = s.expect_method("session/prompt");
        assert_eq!(p3["params"]["_meta"]["clientRequestId"], "req-succ-3");
        s.send_update(
            TEST_SESSION_ID,
            json!({
                "sessionUpdate": "agent_message_chunk",
                "messageId": "msg-3",
                "content": { "type": "text", "text": "three" }
            }),
            None,
        );
        finish_t3_rx.recv_timeout(TIMEOUT).unwrap();
        s.send_result(&p3["id"], json!({ "stopReason": "end_turn" }));
        assert!(s.read_frame().is_none());
    });

    let session =
        AcpSession::launch_with_transport(launch_cfg(), binding_seed(), transport, None, TIMEOUT)
            .unwrap();
    let binding = session.binding().clone();

    assert_eq!(
        session.deliver(
            TurnRequest::new(&binding, "req-succ-1").unwrap(),
            "first",
            TIMEOUT,
        ),
        TurnDeliveryOutcome::Accepted {
            turn_id: Some("msg-1".to_owned()),
        }
    );

    let h2 = session
        .start_turn(TurnRequest::new(&binding, "req-succ-2").unwrap(), "second")
        .unwrap();
    // Stale targets against pre-TTFT Turn 2 MUST reject with zero frames.
    assert!(
        session
            .interrupt_target(
                &binding,
                &ActiveInterruptTarget::InFlightRequestId("req-succ-1".to_owned()),
                TIMEOUT,
            )
            .is_rejected()
    );
    assert!(
        session
            .interrupt_target(
                &binding,
                &ActiveInterruptTarget::VendorTurnId {
                    turn_id: "msg-1".to_owned(),
                    request_id: Some("req-succ-1".to_owned()),
                },
                TIMEOUT,
            )
            .is_rejected()
    );

    // Emit "msg-2" on Turn 2 and verify stale targets (including current turn_id with stale request_id) reject.
    emit_t2_chunk_tx.send(()).unwrap();
    assert_eq!(
        session.wait_for_active_turn_id(TIMEOUT).as_deref(),
        Some("msg-2")
    );
    assert!(
        session
            .interrupt_target(
                &binding,
                &ActiveInterruptTarget::InFlightRequestId("req-succ-1".to_owned()),
                TIMEOUT,
            )
            .is_rejected()
    );
    assert!(
        session
            .interrupt_target(
                &binding,
                &ActiveInterruptTarget::VendorTurnId {
                    turn_id: "msg-1".to_owned(),
                    request_id: Some("req-succ-1".to_owned()),
                },
                TIMEOUT,
            )
            .is_rejected()
    );
    assert!(
        session
            .interrupt_target(
                &binding,
                &ActiveInterruptTarget::VendorTurnId {
                    turn_id: "msg-2".to_owned(),
                    request_id: Some("req-succ-1".to_owned()),
                },
                TIMEOUT,
            )
            .is_rejected()
    );
    finish_t2_tx.send(()).unwrap();
    assert_eq!(
        session.wait_for_turn(&h2, TIMEOUT),
        TurnDeliveryOutcome::Accepted {
            turn_id: Some("msg-2".to_owned()),
        }
    );

    // Turn 3 has native turn_id "msg-3" under request_id "req-succ-3": pinned stale request_id rejects.
    let h3 = session
        .start_turn(TurnRequest::new(&binding, "req-succ-3").unwrap(), "third")
        .unwrap();
    assert_eq!(
        session.wait_for_active_turn_id(TIMEOUT).as_deref(),
        Some("msg-3")
    );
    assert!(
        session
            .interrupt_target(
                &binding,
                &ActiveInterruptTarget::VendorTurnId {
                    turn_id: "msg-3".to_owned(),
                    request_id: Some("req-succ-2".to_owned()),
                },
                TIMEOUT,
            )
            .is_rejected()
    );
    finish_t3_tx.send(()).unwrap();
    assert_eq!(
        session.wait_for_turn(&h3, TIMEOUT),
        TurnDeliveryOutcome::Accepted {
            turn_id: Some("msg-3".to_owned()),
        }
    );

    let rec = server.recorder.clone();
    drop(session);
    server.join();
    assert_eq!(rec.cancel_count(), 0);
    assert_eq!(rec.prompt_count(), 3);
}

#[test]
fn pre_ttft_interrupt_legacy_interrupt_rejects_request_id_with_zero_frames() {
    let (finish_tx, finish_rx) = std::sync::mpsc::channel();
    let (transport, server) = spawn_fake_server(move |s| {
        s.handle_standard_initialize();
        s.handle_standard_session_new(TEST_SESSION_ID);

        let p1 = s.expect_method("session/prompt");
        assert_eq!(
            p1["params"]["_meta"]["clientRequestId"],
            "req-legacy-pre-ttft"
        );
        finish_rx.recv_timeout(TIMEOUT).unwrap();
        s.send_result(&p1["id"], json!({ "stopReason": "end_turn" }));
        assert!(s.read_frame().is_none());
    });

    let session =
        AcpSession::launch_with_transport(launch_cfg(), binding_seed(), transport, None, TIMEOUT)
            .unwrap();
    let binding = session.binding().clone();

    let h = session
        .start_turn(
            TurnRequest::new(&binding, "req-legacy-pre-ttft").unwrap(),
            "no chunks yet",
        )
        .unwrap();
    assert_eq!(session.active_turn_id(), None);
    assert_eq!(
        session.active_interrupt_target(),
        Some(ActiveInterruptTarget::InFlightRequestId(
            "req-legacy-pre-ttft".to_owned()
        ))
    );

    // Legacy TurnInterrupt::interrupt MUST strictly require observed native turn_id.
    let legacy_res = session.interrupt(&binding, "req-legacy-pre-ttft", TIMEOUT);
    assert!(
        legacy_res.is_rejected(),
        "legacy interrupt must reject request_id pre-TTFT, got {legacy_res:?}"
    );
    assert_eq!(server.recorder.cancel_count(), 0);

    finish_tx.send(()).unwrap();
    assert_eq!(
        session.wait_for_turn(&h, TIMEOUT),
        TurnDeliveryOutcome::Accepted { turn_id: None }
    );

    let rec = server.recorder.clone();
    drop(session);
    server.join();
    assert_eq!(rec.cancel_count(), 0);
}

#[test]
fn pre_ttft_interrupt_prompt_write_and_flush_gate_blocks_until_confirmed() {
    struct BlockPromptOnceWriter {
        inner: Box<dyn std::io::Write + Send>,
        block_in_flush: bool,
        matched_write: bool,
        entered_tx: Option<std::sync::mpsc::Sender<()>>,
        release_rx: Option<std::sync::mpsc::Receiver<()>>,
    }

    impl std::io::Write for BlockPromptOnceWriter {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            if self.entered_tx.is_some()
                && String::from_utf8_lossy(buf).contains("\"session/prompt\"")
            {
                if self.block_in_flush {
                    self.matched_write = true;
                } else {
                    if let Some(tx) = self.entered_tx.take() {
                        let _ = tx.send(());
                    }
                    if let Some(rx) = self.release_rx.take() {
                        let _ = rx.recv_timeout(TIMEOUT);
                    }
                }
            }
            self.inner.write(buf)
        }

        fn flush(&mut self) -> std::io::Result<()> {
            if self.block_in_flush && self.matched_write {
                self.matched_write = false;
                if let Some(tx) = self.entered_tx.take() {
                    let _ = tx.send(());
                }
                if let Some(rx) = self.release_rx.take() {
                    let _ = rx.recv_timeout(TIMEOUT);
                }
            }
            self.inner.flush()
        }
    }

    for block_in_flush in [false, true] {
        let (entered_tx, entered_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();

        let (mut transport, server) = spawn_fake_server(move |s| {
            s.handle_standard_initialize();
            s.handle_standard_session_new(TEST_SESSION_ID);

            let p1 = s.expect_method("session/prompt");
            let cancel = s.expect_method("session/cancel");
            assert_eq!(cancel["params"]["sessionId"], TEST_SESSION_ID);
            s.send_result(&p1["id"], json!({ "stopReason": "cancelled" }));
            assert!(s.read_frame().is_none());
        });
        transport.writer = Box::new(BlockPromptOnceWriter {
            inner: transport.writer,
            block_in_flush,
            matched_write: false,
            entered_tx: Some(entered_tx),
            release_rx: Some(release_rx),
        });

        let session = AcpSession::launch_with_transport(
            launch_cfg(),
            binding_seed(),
            transport,
            None,
            TIMEOUT,
        )
        .unwrap();
        let binding = session.binding().clone();
        let target = ActiveInterruptTarget::InFlightRequestId("req-blocked-1".to_owned());

        let (handle, waited_target) = thread::scope(|scope| {
            let starting = scope.spawn(|| {
                session.start_turn(
                    TurnRequest::new(&binding, "req-blocked-1").unwrap(),
                    "blocked prompt",
                )
            });
            entered_rx.recv_timeout(TIMEOUT).unwrap();

            // Prompt is registered in tracker, but write/flush has NOT completed yet.
            assert_eq!(
                session.active_interrupt_target(),
                None,
                "block_in_flush={block_in_flush}: active_interrupt_target must be None while write/flush is blocked"
            );
            let early_int = session.interrupt_target(&binding, &target, Duration::from_millis(40));
            assert!(
                early_int.is_rejected(),
                "block_in_flush={block_in_flush}: interrupt_target must reject while prompt write/flush is blocked, got {early_int:?}"
            );
            assert_eq!(server.recorder.cancel_count(), 0);

            // Spawn wait_for_active_interrupt_target so it wakes immediately when write+flush finishes.
            let waiter = scope.spawn(|| session.wait_for_active_interrupt_target(TIMEOUT));
            release_tx.send(()).unwrap();
            (starting.join().unwrap().unwrap(), waiter.join().unwrap())
        });

        assert_eq!(waited_target, Some(target.clone()));
        assert_eq!(session.active_interrupt_target(), Some(target.clone()));
        assert_eq!(
            session.interrupt_target(&binding, &target, TIMEOUT),
            TurnDeliveryOutcome::Accepted { turn_id: None }
        );
        assert_eq!(
            session.wait_for_turn(&handle, TIMEOUT),
            TurnDeliveryOutcome::Accepted { turn_id: None }
        );

        let rec = server.recorder.clone();
        drop(session);
        server.join();
        assert_eq!(rec.cancel_count(), 1);
    }
}

#[test]
fn pre_ttft_interrupt_prompt_zero_byte_write_failure_rolls_back_under_writer_lease() {
    struct StallThenZeroByteFailPromptWriter {
        inner: Box<dyn std::io::Write + Send>,
        needle: &'static str,
        entered_tx: Option<std::sync::mpsc::Sender<()>>,
        release_rx: Option<std::sync::mpsc::Receiver<()>>,
    }

    impl std::io::Write for StallThenZeroByteFailPromptWriter {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            if self.entered_tx.is_some() && String::from_utf8_lossy(buf).contains(self.needle) {
                if let Some(tx) = self.entered_tx.take() {
                    let _ = tx.send(());
                }
                if let Some(rx) = self.release_rx.take() {
                    let _ = rx.recv_timeout(TIMEOUT);
                }
                return Err(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "simulated zero-byte prompt write timeout",
                ));
            }
            self.inner.write(buf)
        }

        fn flush(&mut self) -> std::io::Result<()> {
            self.inner.flush()
        }
    }

    let (entered_tx, entered_rx) = std::sync::mpsc::channel();
    let (release_tx, release_rx) = std::sync::mpsc::channel();

    let (mut transport, server) = spawn_fake_server(move |s| {
        s.handle_standard_initialize();
        s.handle_standard_session_new(TEST_SESSION_ID);

        // Turn 1 establishes prior turn usage.
        let p1 = s.expect_method("session/prompt");
        s.send_result(
            &p1["id"],
            json!({
                "stopReason": "end_turn",
                "usage": { "inputTokens": 10, "outputTokens": 5, "totalTokens": 15 }
            }),
        );

        // Turn 2 fails at 0 bytes (never hits wire); Turn 3 succeeds cleanly.
        let p3 = s.expect_method("session/prompt");
        assert_eq!(p3["params"]["_meta"]["clientRequestId"], "req-zb-after");
        s.send_result(&p3["id"], json!({ "stopReason": "end_turn" }));
        assert!(s.read_frame().is_none());
    });
    transport.writer = Box::new(StallThenZeroByteFailPromptWriter {
        inner: transport.writer,
        needle: "req-zb-fail",
        entered_tx: Some(entered_tx),
        release_rx: Some(release_rx),
    });

    let session =
        AcpSession::launch_with_transport(launch_cfg(), binding_seed(), transport, None, TIMEOUT)
            .unwrap();
    let binding = session.binding().clone();

    assert!(
        session
            .deliver(
                TurnRequest::new(&binding, "req-zb-prior").unwrap(),
                "prior",
                TIMEOUT,
            )
            .is_accepted()
    );
    let usage_before = session.usage_snapshot().unwrap();
    assert_eq!(usage_before.total_tokens, Some(15));

    let (start_res, queued_int_res) = thread::scope(|scope| {
        let starting = scope.spawn(|| {
            session.start_turn(
                TurnRequest::new(&binding, "req-zb-fail").unwrap(),
                "fails at zero bytes",
            )
        });
        entered_rx.recv_timeout(TIMEOUT).unwrap();
        assert_eq!(session.active_interrupt_target(), None);

        // Queue an interrupt_target behind the held WriterLease: because rollback runs BEFORE
        // WriterLease is dropped, the queued interrupt MUST see rolled-back state and reject!
        let queued = scope.spawn(|| {
            session.interrupt_target(
                &binding,
                &ActiveInterruptTarget::InFlightRequestId("req-zb-fail".to_owned()),
                TIMEOUT,
            )
        });
        assert!(
            session.conn.writer.wait_for_waiters(1, TIMEOUT),
            "interrupt_target must queue on WriterLease"
        );
        release_tx.send(()).unwrap();
        (starting.join().unwrap(), queued.join().unwrap())
    });

    assert!(
        matches!(start_res, Err(TurnDeliveryOutcome::Rejected { .. })),
        "zero-byte prompt failure must return Rejected, got {start_res:?}"
    );
    assert!(
        queued_int_res.is_rejected(),
        "queued interrupt after zero-byte prompt rollback must reject, got {queued_int_res:?}"
    );
    assert_eq!(session.active_interrupt_target(), None);
    assert_eq!(session.usage_snapshot(), Some(usage_before));
    assert_eq!(
        session.observe(&binding, TIMEOUT),
        Ok(AdapterReadiness::ReadyIdle)
    );
    assert!(
        session
            .deliver(
                TurnRequest::new(&binding, "req-zb-after").unwrap(),
                "follow-up succeeds",
                TIMEOUT,
            )
            .is_accepted()
    );

    let rec = server.recorder.clone();
    drop(session);
    server.join();
    assert_eq!(rec.cancel_count(), 0);
    assert_eq!(rec.prompt_count(), 2);
}

#[test]
fn pre_ttft_interrupt_prompt_partial_write_failure_fences_and_releases_lease_before_shutdown() {
    #[derive(Debug)]
    struct ShutdownPauseControl {
        inner: crate::fake_server::FakeProcessControl,
        entered_tx: std::sync::Mutex<Option<std::sync::mpsc::Sender<()>>>,
        release_rx: std::sync::Mutex<Option<std::sync::mpsc::Receiver<()>>>,
    }

    impl crate::process::AcpProcessControl for ShutdownPauseControl {
        fn is_alive(&self) -> bool {
            self.inner.is_alive()
        }

        fn stderr_tail(&self) -> String {
            self.inner.stderr_tail()
        }

        fn shutdown(&self, grace: Duration) {
            if let Some(tx) = self.entered_tx.lock().unwrap().take() {
                let _ = tx.send(());
            }
            if let Some(rx) = self.release_rx.lock().unwrap().take() {
                let _ = rx.recv_timeout(TIMEOUT);
            }
            self.inner.shutdown(grace);
        }
    }

    struct PartialFailPromptWriter {
        inner: Box<dyn std::io::Write + Send>,
        needle: &'static str,
        wrote_prefix: bool,
    }

    impl std::io::Write for PartialFailPromptWriter {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            if self.wrote_prefix {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "simulated partial prompt write failure",
                ));
            }
            if String::from_utf8_lossy(buf).contains(self.needle) && buf.len() > 8 {
                self.wrote_prefix = true;
                return self.inner.write(&buf[..8]);
            }
            self.inner.write(buf)
        }

        fn flush(&mut self) -> std::io::Result<()> {
            self.inner.flush()
        }
    }

    let (shutdown_entered_tx, shutdown_entered_rx) = std::sync::mpsc::channel();
    let (shutdown_release_tx, shutdown_release_rx) = std::sync::mpsc::channel();

    let (c2s_reader, c2s_writer) = crate::fake_server::pipe_pair();
    let (s2c_reader, s2c_waiter, mut s2c_writer) = crate::fake_server::pipe_pair_with_waiter();
    let control = Arc::new(ShutdownPauseControl {
        inner: crate::fake_server::FakeProcessControl::new(),
        entered_tx: std::sync::Mutex::new(Some(shutdown_entered_tx)),
        release_rx: std::sync::Mutex::new(Some(shutdown_release_rx)),
    });

    let server_thread = thread::spawn(move || {
        use std::io::{BufReader, Read, Write};
        let mut reader = BufReader::new(c2s_reader);
        let init_line = crate::process::read_acp_frame_line(&mut reader)
            .unwrap()
            .unwrap();
        let init_val: serde_json::Value = serde_json::from_str(&init_line).unwrap();
        writeln!(
            s2c_writer,
            "{}",
            json!({
                "jsonrpc": "2.0",
                "id": init_val["id"],
                "result": standard_initialize_result(),
            })
        )
        .unwrap();
        s2c_writer.flush().unwrap();

        let new_line = crate::process::read_acp_frame_line(&mut reader)
            .unwrap()
            .unwrap();
        let new_val: serde_json::Value = serde_json::from_str(&new_line).unwrap();
        writeln!(
            s2c_writer,
            "{}",
            json!({
                "jsonrpc": "2.0",
                "id": new_val["id"],
                "result": {
                    "sessionId": TEST_SESSION_ID,
                    "configOptions": carbon_config_options(),
                },
            })
        )
        .unwrap();
        s2c_writer.flush().unwrap();

        let mut sink = [0u8; 256];
        while let Ok(n) = reader.read(&mut sink) {
            if n == 0 {
                break;
            }
        }
    });

    let transport = crate::process::AcpTransport::new_nonblocking(
        Box::new(s2c_reader),
        s2c_waiter,
        Box::new(PartialFailPromptWriter {
            inner: Box::new(c2s_writer),
            needle: "req-partial-prompt",
            wrote_prefix: false,
        }),
        Arc::clone(&control) as Arc<dyn crate::process::AcpProcessControl>,
    );

    let session =
        AcpSession::launch_with_transport(launch_cfg(), binding_seed(), transport, None, TIMEOUT)
            .unwrap();
    let binding = session.binding().clone();

    let start_res = thread::scope(|scope| {
        let starting = scope.spawn(|| {
            session.start_turn(
                TurnRequest::new(&binding, "req-partial-prompt").unwrap(),
                "partial write",
            )
        });
        shutdown_entered_rx.recv_timeout(TIMEOUT).unwrap();
        // Inside shutdown(): WriterLease MUST already be released AND uncertainty fence latched!
        assert!(
            !session.conn.writer.is_in_use(),
            "WriterLease must be dropped BEFORE shutdown_with_grace is invoked"
        );
        {
            let guard = session.conn.state.0.lock().unwrap();
            assert!(guard.confirmed_prompt_rpc.is_none());
            assert!(
                guard
                    .tracker
                    .as_ref()
                    .and_then(|t| t.unconfirmed_fence())
                    .is_some_and(|f| f.request_id == "req-partial-prompt"),
                "uncertainty fence must be latched BEFORE releasing WriterLease / shutting down"
            );
        }
        assert_eq!(session.active_interrupt_target(), None);
        shutdown_release_tx.send(()).unwrap();
        starting.join().unwrap()
    });

    assert!(
        matches!(start_res, Err(TurnDeliveryOutcome::OutcomeUnknown { .. })),
        "partial prompt write failure must return OutcomeUnknown, got {start_res:?}"
    );
    assert!(control.inner.was_shutdown());
    drop(session);
    server_thread.join().unwrap();
}

#[test]
fn pre_ttft_interrupt_fast_prompt_result_before_flush_never_publishes_confirmed_prompt_rpc() {
    let (result_handled_tx, result_handled_rx) = std::sync::mpsc::channel();
    let (mut transport, server, flush_gate) = spawn_fake_server_with_flush_gate(|s| {
        s.handle_standard_initialize();
        s.handle_standard_session_new(TEST_SESSION_ID);

        let p1 = s.expect_method("session/prompt");
        assert_eq!(p1["params"]["_meta"]["clientRequestId"], "req-fast-1");
        s.send_result(&p1["id"], json!({ "stopReason": "end_turn" }));
        assert!(s.read_frame().is_none());
    });
    // Frames: initialize (1), session/new (2), PromptResult(end_turn) (3).
    transport.notify_after_handled_frames(3, result_handled_tx);

    let session =
        AcpSession::launch_with_transport(launch_cfg(), binding_seed(), transport, None, TIMEOUT)
            .unwrap();
    let binding = session.binding().clone();

    flush_gate.arm_next_flush();
    let handle = thread::scope(|scope| {
        let _release_guard = flush_gate.release_on_drop();
        let starting = scope.spawn(|| {
            session.start_turn(
                TurnRequest::new(&binding, "req-fast-1").unwrap(),
                "instant completion",
            )
        });
        flush_gate.wait_until_paused();
        // Wait until reader_loop has completely settled PromptResult(end_turn) BEFORE flush returns.
        result_handled_rx.recv_timeout(TIMEOUT).unwrap();
        assert_eq!(session.active_interrupt_target(), None);
        flush_gate.release();
        starting.join().unwrap().unwrap()
    });

    {
        let guard = session.conn.state.0.lock().unwrap();
        assert!(
            guard.confirmed_prompt_rpc.is_none(),
            "confirmed_prompt_rpc must NOT be published when PromptResult settled before flush returned"
        );
    }
    assert_eq!(session.active_interrupt_target(), None);
    assert!(
        session
            .interrupt_target(
                &binding,
                &ActiveInterruptTarget::InFlightRequestId("req-fast-1".to_owned()),
                TIMEOUT,
            )
            .is_rejected()
    );
    assert_eq!(
        session.wait_for_turn(&handle, TIMEOUT),
        TurnDeliveryOutcome::Accepted { turn_id: None }
    );

    let rec = server.recorder.clone();
    drop(session);
    server.join();
    assert_eq!(rec.cancel_count(), 0);
}

#[test]
fn pre_ttft_interrupt_fail_closed_negative_targets_write_zero_frames() {
    // 1. Idle, wrong binding, invalid targets, zero timeout, completed turn, timed-out prompt,
    //    and protocol_integrity_fence (all return Rejected with ZERO session/cancel frames).
    {
        let (corrupt_tx, corrupt_rx) = std::sync::mpsc::channel();
        let (finish_p3_tx, finish_p3_rx) = std::sync::mpsc::channel();
        let (transport, server) = spawn_fake_server(move |s| {
            s.handle_standard_initialize();
            s.handle_standard_session_new(TEST_SESSION_ID);

            // Turn 1: completes normally.
            let p1 = s.expect_method("session/prompt");
            s.send_result(&p1["id"], json!({ "stopReason": "end_turn" }));

            // Turn 2: stalls so wait_for_turn times out (`timed_out_prompt_rpcs` non-empty).
            let p2 = s.expect_method("session/prompt");
            corrupt_rx.recv_timeout(TIMEOUT).unwrap();
            s.send_result(&p2["id"], json!({ "stopReason": "end_turn" }));

            // Turn 3: receives corrupt session/update while active -> latches protocol_integrity_fence.
            let p3 = s.expect_method("session/prompt");
            s.send_json(&json!({
                "jsonrpc": "2.0",
                "method": "session/update",
                "params": {
                    "sessionId": TEST_SESSION_ID,
                    "update": { "sessionUpdate": "tool_call" }
                }
            }));
            finish_p3_rx.recv_timeout(TIMEOUT).unwrap();
            s.send_result(&p3["id"], json!({ "stopReason": "end_turn" }));
            assert!(s.read_frame().is_none());
        });

        let session = AcpSession::launch_with_transport(
            launch_cfg(),
            binding_seed(),
            transport,
            None,
            TIMEOUT,
        )
        .unwrap()
        .with_reconcile_loader(StaticReplayLoader::ok(vec![user_chunk_update(
            TEST_SESSION_ID,
            "timeout prompt",
            Some("msg-to-2"),
            Some("req-neg-2"),
        )]));
        let binding = session.binding().clone();
        let wrong_binding = AdapterIdentityBinding::new("other", 99, "wrong-slot", None)
            .with_vendor_session_id(TEST_SESSION_ID);

        // Idle + invalid targets + wrong binding + zero timeout.
        assert_eq!(session.active_interrupt_target(), None);
        assert!(
            session
                .interrupt_target(
                    &wrong_binding,
                    &ActiveInterruptTarget::InFlightRequestId("req-idle".to_owned()),
                    TIMEOUT,
                )
                .is_rejected()
        );
        for invalid in [
            ActiveInterruptTarget::InFlightRequestId(String::new()),
            ActiveInterruptTarget::InFlightRequestId(" padded ".to_owned()),
            ActiveInterruptTarget::InFlightRequestId("bad\nid".to_owned()),
            ActiveInterruptTarget::VendorTurnId {
                turn_id: String::new(),
                request_id: None,
            },
            ActiveInterruptTarget::VendorTurnId {
                turn_id: "valid".to_owned(),
                request_id: Some(String::new()),
            },
        ] {
            assert!(
                session
                    .interrupt_target(&binding, &invalid, TIMEOUT)
                    .is_rejected()
            );
        }
        assert!(
            session
                .interrupt_target(
                    &binding,
                    &ActiveInterruptTarget::InFlightRequestId("req-idle".to_owned()),
                    Duration::ZERO,
                )
                .is_rejected()
        );
        assert!(
            session
                .interrupt_target(
                    &binding,
                    &ActiveInterruptTarget::InFlightRequestId("req-idle".to_owned()),
                    TIMEOUT,
                )
                .is_rejected()
        );

        // Completed turn.
        assert!(
            session
                .deliver(
                    TurnRequest::new(&binding, "req-neg-1").unwrap(),
                    "done",
                    TIMEOUT,
                )
                .is_accepted()
        );
        assert_eq!(session.active_interrupt_target(), None);
        assert!(
            session
                .interrupt_target(
                    &binding,
                    &ActiveInterruptTarget::InFlightRequestId("req-neg-1".to_owned()),
                    TIMEOUT,
                )
                .is_rejected()
        );

        // Timed-out prompt (`timed_out_prompt_rpcs` non-empty).
        let req2 = TurnRequest::new(&binding, "req-neg-2").unwrap();
        let h2 = session.start_turn(req2, "timeout prompt").unwrap();
        assert!(
            session
                .wait_for_turn(&h2, Duration::from_millis(15))
                .is_outcome_unknown()
        );
        assert_eq!(session.active_interrupt_target(), None);
        assert!(
            session
                .interrupt_target(
                    &binding,
                    &ActiveInterruptTarget::InFlightRequestId("req-neg-2".to_owned()),
                    TIMEOUT,
                )
                .is_rejected()
        );
        // Settle timed-out prompt and reconcile fence so we can test protocol_integrity_fence on Turn 3.
        corrupt_tx.send(()).unwrap();
        let settle_deadline = std::time::Instant::now() + TIMEOUT;
        while !session
            .conn
            .state
            .0
            .lock()
            .unwrap()
            .timed_out_prompt_rpcs
            .is_empty()
        {
            assert!(std::time::Instant::now() < settle_deadline);
            thread::sleep(Duration::from_millis(5));
        }
        assert!(session.reconcile(req2, TIMEOUT).is_accepted());

        // Protocol integrity fence while Turn 3 is active.
        let h3 = session
            .start_turn(
                TurnRequest::new(&binding, "req-neg-3").unwrap(),
                "corrupt update",
            )
            .unwrap();
        let fence_deadline = std::time::Instant::now() + TIMEOUT;
        while !session
            .conn
            .state
            .0
            .lock()
            .unwrap()
            .protocol_integrity_fence
        {
            assert!(std::time::Instant::now() < fence_deadline);
            thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(session.active_interrupt_target(), None);
        assert!(
            session
                .interrupt_target(
                    &binding,
                    &ActiveInterruptTarget::InFlightRequestId("req-neg-3".to_owned()),
                    TIMEOUT,
                )
                .is_rejected()
        );
        finish_p3_tx.send(()).unwrap();
        assert!(session.wait_for_turn(&h3, TIMEOUT).is_accepted());

        let rec = server.recorder.clone();
        drop(session);
        server.join();
        assert_eq!(rec.cancel_count(), 0);
    }

    // 2. Unconfirmed EOF fence (`close_stdout` while prompt in flight).
    {
        let (transport, server) = spawn_fake_server(|s| {
            s.handle_standard_initialize();
            s.handle_standard_session_new(TEST_SESSION_ID);
            let _p = s.expect_method("session/prompt");
            s.close_stdout();
            assert!(s.read_frame().is_none());
        });
        let session = AcpSession::launch_with_transport(
            launch_cfg(),
            binding_seed(),
            transport,
            None,
            TIMEOUT,
        )
        .unwrap();
        let binding = session.binding().clone();
        let h = session
            .start_turn(TurnRequest::new(&binding, "req-eof-1").unwrap(), "eof")
            .unwrap();
        assert!(session.wait_for_turn(&h, TIMEOUT).is_outcome_unknown());
        assert_eq!(session.active_interrupt_target(), None);
        assert!(
            session
                .interrupt_target(
                    &binding,
                    &ActiveInterruptTarget::InFlightRequestId("req-eof-1".to_owned()),
                    TIMEOUT,
                )
                .is_rejected()
        );
        let rec = server.recorder.clone();
        drop(session);
        server.join();
        assert_eq!(rec.cancel_count(), 0);
    }

    // 3. Active S5 `uncertain_permission_fence_ids` (even while an active prompt is confirmed).
    {
        let (finish_tx, finish_rx) = std::sync::mpsc::channel();
        let (transport, server) = spawn_fake_server(move |s| {
            s.handle_standard_initialize();
            s.handle_standard_session_new(TEST_SESSION_ID);
            let p = s.expect_method("session/prompt");
            finish_rx.recv_timeout(TIMEOUT).unwrap();
            s.send_result(&p["id"], json!({ "stopReason": "end_turn" }));
            assert!(s.read_frame().is_none());
        });
        let session = AcpSession::launch_with_transport(
            launch_cfg(),
            binding_seed(),
            transport,
            None,
            TIMEOUT,
        )
        .unwrap();
        let binding = session.binding().clone();
        let h = session
            .start_turn(TurnRequest::new(&binding, "req-s5-1").unwrap(), "work")
            .unwrap();
        let target = ActiveInterruptTarget::InFlightRequestId("req-s5-1".to_owned());
        assert_eq!(session.active_interrupt_target(), Some(target.clone()));

        {
            let mut guard = session.conn.state.0.lock().unwrap();
            guard
                .uncertain_permission_fence_ids
                .insert(RpcId::String("perm-s5-fence".to_owned()));
        }
        assert_eq!(session.active_interrupt_target(), None);
        assert!(
            session
                .interrupt_target(&binding, &target, TIMEOUT)
                .is_rejected()
        );

        finish_tx.send(()).unwrap();
        assert!(session.wait_for_turn(&h, TIMEOUT).is_accepted());
        let rec = server.recorder.clone();
        drop(session);
        server.join();
        assert_eq!(rec.cancel_count(), 0);
    }
}

#[test]
fn pre_ttft_interrupt_single_flight_cancel_excludes_concurrent_duplicate_stop() {
    let (cancel_received_tx, cancel_received_rx) = std::sync::mpsc::channel();
    let (release_cancel_tx, release_cancel_rx) = std::sync::mpsc::channel();

    let (transport, server) = spawn_fake_server(move |s| {
        s.handle_standard_initialize();
        s.handle_standard_session_new(TEST_SESSION_ID);

        let p1 = s.expect_method("session/prompt");
        let cancel = s.expect_method("session/cancel");
        assert_eq!(cancel["params"]["sessionId"], TEST_SESSION_ID);
        cancel_received_tx.send(()).unwrap();
        release_cancel_rx.recv_timeout(TIMEOUT).unwrap();
        s.send_result(&p1["id"], json!({ "stopReason": "cancelled" }));
        assert!(s.read_frame().is_none());
    });

    let session =
        AcpSession::launch_with_transport(launch_cfg(), binding_seed(), transport, None, TIMEOUT)
            .unwrap();
    let binding = session.binding().clone();
    let target = ActiveInterruptTarget::InFlightRequestId("req-sf-1".to_owned());

    let h = session
        .start_turn(
            TurnRequest::new(&binding, "req-sf-1").unwrap(),
            "single flight",
        )
        .unwrap();

    let (stop1, stop2) = thread::scope(|scope| {
        let first = scope.spawn(|| session.interrupt_target(&binding, &target, TIMEOUT));
        cancel_received_rx.recv_timeout(TIMEOUT).unwrap();

        // While Stop #1 is waiting for PromptResult(Cancelled), active_interrupt_target() is None
        // and duplicate Stop #2 MUST reject immediately with ZERO second session/cancel frame!
        assert_eq!(session.active_interrupt_target(), None);
        let second = session.interrupt_target(&binding, &target, TIMEOUT);
        assert!(
            second.is_rejected(),
            "concurrent duplicate interrupt_target must reject immediately, got {second:?}"
        );

        release_cancel_tx.send(()).unwrap();
        (first.join().unwrap(), second)
    });

    assert_eq!(stop1, TurnDeliveryOutcome::Accepted { turn_id: None });
    assert!(stop2.is_rejected());
    assert_eq!(
        session.wait_for_turn(&h, TIMEOUT),
        TurnDeliveryOutcome::Accepted { turn_id: None }
    );

    let rec = server.recorder.clone();
    drop(session);
    server.join();
    assert_eq!(rec.cancel_count(), 1);
}

#[test]
fn pre_ttft_interrupt_zero_byte_cancel_failure_preserves_pending_permission_for_answer_or_retry() {
    // Subcase A: zero-byte cancel failure preserves pending permission, then operator answers AllowOnce.
    {
        let (mut transport, server) = spawn_fake_server(|s| {
            s.handle_standard_initialize();
            s.handle_standard_session_new(TEST_SESSION_ID);

            let p1 = s.expect_method("session/prompt");
            s.send_permission_request(
                json!("perm-zb-answer"),
                TEST_SESSION_ID,
                "tc-zb-answer",
                standard_permission_options(),
            );
            // Zero-byte cancel never hits wire; next frame MUST be the AllowOnce response.
            let reply = s.read_frame().expect("expected permission AllowOnce reply");
            assert_eq!(reply["id"], json!("perm-zb-answer"));
            assert_eq!(reply["result"]["outcome"]["outcome"], "selected");
            assert_eq!(reply["result"]["outcome"]["optionId"], "opt-allow-once");

            s.send_update(
                TEST_SESSION_ID,
                json!({
                    "sessionUpdate": "tool_call_update",
                    "toolCallId": "tc-zb-answer",
                    "status": "completed"
                }),
                None,
            );
            s.send_result(&p1["id"], json!({ "stopReason": "end_turn" }));
            assert!(s.read_frame().is_none());
        });
        transport.writer = Box::new(ZeroByteFailOnceWrite {
            inner: transport.writer,
            needle: "session/cancel",
            failed_once: false,
        });

        let session = AcpSession::launch_with_transport(
            launch_cfg(),
            binding_seed(),
            transport,
            None,
            TIMEOUT,
        )
        .unwrap();
        let binding = session.binding().clone();
        let target = ActiveInterruptTarget::InFlightRequestId("req-zb-cancel-a".to_owned());

        let h = session
            .start_turn(
                TurnRequest::new(&binding, "req-zb-cancel-a").unwrap(),
                "tool first",
            )
            .unwrap();
        let perm = session.wait_for_pending_permission(TIMEOUT).unwrap();
        assert_eq!(session.active_turn_id(), None);
        assert_eq!(session.active_interrupt_target(), Some(target.clone()));

        let failed_int = session.interrupt_target(&binding, &target, TIMEOUT);
        assert!(
            failed_int.is_rejected(),
            "proved zero-byte cancel write failure must return Rejected, got {failed_int:?}"
        );
        assert_eq!(server.recorder.cancel_count(), 0);
        assert!(server.recorder.permission_responses().is_empty());
        assert_eq!(session.pending_permissions(), vec![perm.clone()]);
        assert_eq!(session.pending_acp_permissions().len(), 1);
        assert_eq!(session.active_interrupt_target(), Some(target));

        // Preserved permission can still be answered cleanly!
        let resp = PendingPermission::new(perm.clone())
            .unwrap()
            .decide(&perm, PermissionDecision::AllowOnce)
            .unwrap();
        assert!(session.respond(resp, TIMEOUT).is_accepted());
        assert!(session.pending_permissions().is_empty());
        assert!(session.wait_for_turn(&h, TIMEOUT).is_accepted());

        let rec = server.recorder.clone();
        drop(session);
        server.join();
        assert_eq!(rec.cancel_count(), 0);
        assert_eq!(rec.permission_responses().len(), 1);
    }

    // Subcase B: zero-byte cancel failure preserves pending permission, then retry interrupt succeeds.
    {
        let (mut transport, server) = spawn_fake_server(|s| {
            s.handle_standard_initialize();
            s.handle_standard_session_new(TEST_SESSION_ID);

            let p1 = s.expect_method("session/prompt");
            s.send_permission_request(
                json!("perm-zb-retry"),
                TEST_SESSION_ID,
                "tc-zb-retry",
                standard_permission_options(),
            );
            let cancel = s.expect_method("session/cancel");
            assert_eq!(cancel["params"]["sessionId"], TEST_SESSION_ID);
            let perm_cancel = s.read_frame().expect("permission_cancelled on retry");
            assert_eq!(perm_cancel["id"], json!("perm-zb-retry"));
            assert_eq!(perm_cancel["result"]["outcome"]["outcome"], "cancelled");

            s.send_result(&p1["id"], json!({ "stopReason": "cancelled" }));
            assert!(s.read_frame().is_none());
        });
        transport.writer = Box::new(ZeroByteFailOnceWrite {
            inner: transport.writer,
            needle: "session/cancel",
            failed_once: false,
        });

        let session = AcpSession::launch_with_transport(
            launch_cfg(),
            binding_seed(),
            transport,
            None,
            TIMEOUT,
        )
        .unwrap();
        let binding = session.binding().clone();
        let target = ActiveInterruptTarget::InFlightRequestId("req-zb-cancel-b".to_owned());

        let h = session
            .start_turn(
                TurnRequest::new(&binding, "req-zb-cancel-b").unwrap(),
                "tool first",
            )
            .unwrap();
        let perm = session.wait_for_pending_permission(TIMEOUT).unwrap();
        assert!(
            session
                .interrupt_target(&binding, &target, TIMEOUT)
                .is_rejected()
        );
        assert_eq!(session.pending_permissions(), vec![perm]);
        assert_eq!(session.active_interrupt_target(), Some(target.clone()));

        let retry_int = session.interrupt_target(&binding, &target, TIMEOUT);
        assert_eq!(retry_int, TurnDeliveryOutcome::Accepted { turn_id: None });
        assert!(session.pending_permissions().is_empty());
        assert!(session.pending_acp_permissions().is_empty());
        assert_eq!(
            session.wait_for_turn(&h, TIMEOUT),
            TurnDeliveryOutcome::Accepted { turn_id: None }
        );
        assert_eq!(
            session.observe(&binding, TIMEOUT),
            Ok(AdapterReadiness::ReadyIdle)
        );

        let rec = server.recorder.clone();
        drop(session);
        server.join();
        assert_eq!(rec.cancel_count(), 1);
        assert_eq!(rec.permission_responses().len(), 1);
    }
}

#[test]
fn pre_ttft_interrupt_partial_cancel_write_failure_cleans_permissions_and_drops_lease_before_shutdown()
 {
    #[derive(Debug)]
    struct ShutdownPauseControl {
        inner: crate::fake_server::FakeProcessControl,
        entered_tx: std::sync::Mutex<Option<std::sync::mpsc::Sender<()>>>,
        release_rx: std::sync::Mutex<Option<std::sync::mpsc::Receiver<()>>>,
    }

    impl crate::process::AcpProcessControl for ShutdownPauseControl {
        fn is_alive(&self) -> bool {
            self.inner.is_alive()
        }

        fn stderr_tail(&self) -> String {
            self.inner.stderr_tail()
        }

        fn shutdown(&self, grace: Duration) {
            if let Some(tx) = self.entered_tx.lock().unwrap().take() {
                let _ = tx.send(());
            }
            if let Some(rx) = self.release_rx.lock().unwrap().take() {
                let _ = rx.recv_timeout(TIMEOUT);
            }
            self.inner.shutdown(grace);
        }
    }

    struct PartialFailCancelWriter {
        inner: Box<dyn std::io::Write + Send>,
        wrote_prefix: bool,
    }

    impl std::io::Write for PartialFailCancelWriter {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            if self.wrote_prefix {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "simulated partial cancel write failure",
                ));
            }
            if String::from_utf8_lossy(buf).contains("\"session/cancel\"") && buf.len() > 8 {
                self.wrote_prefix = true;
                return self.inner.write(&buf[..8]);
            }
            self.inner.write(buf)
        }

        fn flush(&mut self) -> std::io::Result<()> {
            self.inner.flush()
        }
    }

    let (shutdown_entered_tx, shutdown_entered_rx) = std::sync::mpsc::channel();
    let (shutdown_release_tx, shutdown_release_rx) = std::sync::mpsc::channel();

    let (c2s_reader, c2s_writer) = crate::fake_server::pipe_pair();
    let (s2c_reader, s2c_waiter, mut s2c_writer) = crate::fake_server::pipe_pair_with_waiter();
    let control = Arc::new(ShutdownPauseControl {
        inner: crate::fake_server::FakeProcessControl::new(),
        entered_tx: std::sync::Mutex::new(Some(shutdown_entered_tx)),
        release_rx: std::sync::Mutex::new(Some(shutdown_release_rx)),
    });

    let server_thread = thread::spawn(move || {
        use std::io::{BufReader, Read, Write};
        let mut reader = BufReader::new(c2s_reader);
        let init_line = crate::process::read_acp_frame_line(&mut reader)
            .unwrap()
            .unwrap();
        let init_val: serde_json::Value = serde_json::from_str(&init_line).unwrap();
        writeln!(
            s2c_writer,
            "{}",
            json!({
                "jsonrpc": "2.0",
                "id": init_val["id"],
                "result": standard_initialize_result(),
            })
        )
        .unwrap();
        s2c_writer.flush().unwrap();

        let new_line = crate::process::read_acp_frame_line(&mut reader)
            .unwrap()
            .unwrap();
        let new_val: serde_json::Value = serde_json::from_str(&new_line).unwrap();
        writeln!(
            s2c_writer,
            "{}",
            json!({
                "jsonrpc": "2.0",
                "id": new_val["id"],
                "result": {
                    "sessionId": TEST_SESSION_ID,
                    "configOptions": carbon_config_options(),
                },
            })
        )
        .unwrap();
        s2c_writer.flush().unwrap();

        let _prompt_line = crate::process::read_acp_frame_line(&mut reader)
            .unwrap()
            .unwrap();
        writeln!(
            s2c_writer,
            "{}",
            json!({
                "jsonrpc": "2.0",
                "id": "perm-partial-cancel",
                "method": "session/request_permission",
                "params": {
                    "sessionId": TEST_SESSION_ID,
                    "toolCall": {
                        "toolCallId": "tc-partial-cancel",
                        "title": "Run tool",
                        "kind": "execute",
                        "status": "pending"
                    },
                    "options": standard_permission_options(),
                }
            })
        )
        .unwrap();
        s2c_writer.flush().unwrap();

        let mut sink = [0u8; 256];
        while let Ok(n) = reader.read(&mut sink) {
            if n == 0 {
                break;
            }
        }
    });

    let transport = crate::process::AcpTransport::new_nonblocking(
        Box::new(s2c_reader),
        s2c_waiter,
        Box::new(PartialFailCancelWriter {
            inner: Box::new(c2s_writer),
            wrote_prefix: false,
        }),
        Arc::clone(&control) as Arc<dyn crate::process::AcpProcessControl>,
    );

    let session =
        AcpSession::launch_with_transport(launch_cfg(), binding_seed(), transport, None, TIMEOUT)
            .unwrap();
    let binding = session.binding().clone();
    let target = ActiveInterruptTarget::InFlightRequestId("req-partial-cancel".to_owned());

    let _h = session
        .start_turn(
            TurnRequest::new(&binding, "req-partial-cancel").unwrap(),
            "tool first",
        )
        .unwrap();
    let _perm = session.wait_for_pending_permission(TIMEOUT).unwrap();

    let int_res = thread::scope(|scope| {
        let cancelling = scope.spawn(|| session.interrupt_target(&binding, &target, TIMEOUT));
        shutdown_entered_rx.recv_timeout(TIMEOUT).unwrap();
        assert!(
            !session.conn.writer.is_in_use(),
            "WriterLease must be dropped BEFORE shutdown_with_grace on partial cancel write failure"
        );
        {
            let guard = session.conn.state.0.lock().unwrap();
            assert!(guard.tracked_permissions.is_empty());
            assert!(
                guard
                    .tracker
                    .as_ref()
                    .unwrap()
                    .pending_permissions()
                    .is_empty()
            );
        }
        shutdown_release_tx.send(()).unwrap();
        cancelling.join().unwrap()
    });

    assert!(
        matches!(
            int_res,
            TurnDeliveryOutcome::OutcomeUnknown { ref stage, .. } if stage == "session/cancel"
        ),
        "partial cancel write failure must return OutcomeUnknown, got {int_res:?}"
    );
    assert!(control.inner.was_shutdown());
    drop(session);
    server_thread.join().unwrap();
}

// Standalone cases for PR 782.
#[test]
fn jarvis_782_stale_snapshot_when_client_request_id_reused() {
    let (release_tx, release_rx) = std::sync::mpsc::channel();
    let (transport, server) = spawn_fake_server(move |s| {
        s.handle_standard_initialize();
        s.handle_standard_session_new(TEST_SESSION_ID);
        let a = s.expect_method("session/prompt");
        release_rx.recv_timeout(TIMEOUT).unwrap();
        s.send_result(&a["id"], json!({"stopReason":"end_turn"}));
        if let Some(b) = s.read_frame() {
            assert_eq!(b["method"], "session/prompt");
            assert_ne!(a["id"], b["id"]);
            if let Some(c) = s.read_frame() {
                assert_eq!(c["method"], "session/cancel");
                s.send_result(&b["id"], json!({"stopReason":"cancelled"}));
                assert!(s.read_frame().is_none());
            }
        }
    });
    let session =
        AcpSession::launch_with_transport(launch_cfg(), binding_seed(), transport, None, TIMEOUT)
            .unwrap();
    let binding = session.binding().clone();
    let req = TurnRequest::new(&binding, "shared-request").unwrap();
    let h1 = session.start_turn(req, "first").unwrap();
    let stale = session.active_interrupt_target().unwrap();
    release_tx.send(()).unwrap();
    assert!(session.wait_for_turn(&h1, TIMEOUT).is_accepted());
    let got = session
        .start_turn(req, "second")
        .ok()
        .map(|_| session.interrupt_target(&binding, &stale, TIMEOUT));
    drop(session);
    let rec = server.recorder.clone();
    server.join();
    assert_eq!(
        rec.cancel_count(),
        0,
        "stale snapshot cancelled a different RPC: {got:?}"
    );
}

#[test]
fn jarvis_782_cancel_contradicted_id_is_not_confirmed() {
    let (transport, server) = spawn_fake_server(|s| {
        s.handle_standard_initialize();
        s.handle_standard_session_new(TEST_SESSION_ID);
        let a = s.expect_method("session/prompt");
        let frame = json!({"sessionUpdate": "agent_message_chunk", "messageId":"M",
                        "content":{"type":"text","text":"text"}});
        s.send_update(TEST_SESSION_ID, frame.clone(), None);
        s.expect_method("session/cancel");
        s.send_update(
            TEST_SESSION_ID,
            frame,
            Some(json!({"clientRequestId":"foreign"})),
        );
        s.send_result(&a["id"], json!({"stopReason":"cancelled"}));
        assert!(s.read_frame().is_none());
    });
    let session =
        AcpSession::launch_with_transport(launch_cfg(), binding_seed(), transport, None, TIMEOUT)
            .unwrap();
    let binding = session.binding().clone();
    let h = session
        .start_turn(TurnRequest::new(&binding, "r1").unwrap(), "one")
        .unwrap();
    assert_eq!(
        session.wait_for_active_turn_id(TIMEOUT).as_deref(),
        Some("M")
    );
    let target = session.active_interrupt_target().unwrap();
    let got = session.interrupt_target(&binding, &target, TIMEOUT);
    let actual = session.wait_for_turn(&h, TIMEOUT);
    drop(session);
    server.join();
    assert_eq!(actual, TurnDeliveryOutcome::Accepted { turn_id: None });
    assert_eq!(got, actual, "cancel resurrected contradicted ID");
}

#[test]
fn jarvis_782_unrelated_frame_before_prompt_write() {
    struct PauseFirstWrite {
        inner: Box<dyn std::io::Write + Send>,
        send: std::sync::mpsc::Sender<()>,
        release: std::sync::mpsc::Receiver<()>,
    }
    impl std::io::Write for PauseFirstWrite {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            if String::from_utf8_lossy(buf).contains("\"session/prompt\"") {
                self.send.send(()).unwrap();
                self.release.recv_timeout(TIMEOUT).unwrap();
            }
            self.inner.write(buf)
        }
        fn flush(&mut self) -> std::io::Result<()> {
            self.inner.flush()
        }
    }
    let (send, recv) = std::sync::mpsc::channel();
    let (sent, ready) = std::sync::mpsc::channel();
    let (allow, release) = std::sync::mpsc::channel();
    let (mut transport, server) = spawn_fake_server(move |s| {
        s.handle_standard_initialize();
        s.handle_standard_session_new(TEST_SESSION_ID);
        recv.recv_timeout(TIMEOUT).unwrap();
        s.send_update(
            TEST_SESSION_ID,
            json!({"sessionUpdate": "agent_message_chunk",
                    "messageId":"OLD", "content":{"type":"text","text":"straggler"}}),
            None,
        );
        sent.send(()).unwrap();
        let a = s.expect_method("session/prompt");
        if let Some(c) = s.read_frame() {
            assert_eq!(c["method"], "session/cancel");
            s.send_result(&a["id"], json!({"stopReason":"cancelled"}));
            assert!(s.read_frame().is_none());
        }
    });
    transport.writer = Box::new(PauseFirstWrite {
        inner: transport.writer,
        send,
        release,
    });
    let session =
        AcpSession::launch_with_transport(launch_cfg(), binding_seed(), transport, None, TIMEOUT)
            .unwrap();
    let binding = session.binding().clone();
    let _h = thread::scope(|s| {
        let t = s.spawn(|| session.start_turn(TurnRequest::new(&binding, "new").unwrap(), "new"));
        ready.recv_timeout(TIMEOUT).unwrap();
        let _ = session.wait_for_active_turn_id(Duration::from_millis(300));
        allow.send(()).unwrap();
        t.join().unwrap().unwrap()
    });
    let snapshot = session.active_interrupt_target();
    let legacy = session.interrupt(&binding, "OLD", TIMEOUT);
    drop(session);
    let rec = server.recorder.clone();
    server.join();
    assert_eq!(
        rec.cancel_count(),
        0,
        "legacy interrupt accepted pre-byte ID: {legacy:?}, snapshot={snapshot:?}"
    );
    assert_ne!(
        snapshot.as_ref().and_then(|t| t.vendor_turn_id()),
        Some("OLD")
    );
}

#[test]
fn prompt_request_id_zero_byte_write_failure_allows_exact_retry_then_forbids_reuse() {
    let (mut transport, server) = spawn_fake_server(|s| {
        s.handle_standard_initialize();
        s.handle_standard_session_new(TEST_SESSION_ID);

        let p1 = s.expect_method("session/prompt");
        assert_eq!(p1["params"]["_meta"]["clientRequestId"], "req-zb-retry");
        s.send_update(
            TEST_SESSION_ID,
            json!({
                "sessionUpdate": "agent_message_chunk",
                "messageId": "msg-zb-retry",
                "content": { "type": "text", "text": "ok" },
            }),
            None,
        );
        s.send_result(&p1["id"], json!({ "stopReason": "end_turn" }));
        // Subsequent reuse of the same request_id must be rejected locally with ZERO frames.
        assert!(s.read_frame().is_none());
    });
    transport.writer = Box::new(ZeroByteFailOnceWrite {
        inner: transport.writer,
        needle: "session/prompt",
        failed_once: false,
    });

    let session =
        AcpSession::launch_with_transport(launch_cfg(), binding_seed(), transport, None, TIMEOUT)
            .unwrap();
    let binding = session.binding().clone();
    let req = TurnRequest::new(&binding, "req-zb-retry").unwrap();

    // Proved zero-byte write failure must return Rejected and MUST NOT burn `req-zb-retry`.
    let first_attempt = session.start_turn(req, "retryable");
    assert!(
        matches!(first_attempt, Err(TurnDeliveryOutcome::Rejected { .. })),
        "zero-byte prompt failure must reject cleanly: {first_attempt:?}"
    );

    // Retrying with the exact same TurnRequest must succeed cleanly.
    let retry_handle = session.start_turn(req, "retryable").unwrap();
    assert_eq!(
        session.wait_for_turn(&retry_handle, TIMEOUT),
        TurnDeliveryOutcome::Accepted {
            turn_id: Some("msg-zb-retry".to_owned()),
        }
    );

    // After a non-zero-byte submission, reusing the exact same request_id MUST be rejected locally.
    let reuse = session.start_turn(req, "duplicate");
    assert!(
        matches!(reuse, Err(TurnDeliveryOutcome::Rejected { .. })),
        "reusing request_id after non-zero-byte write must reject locally: {reuse:?}"
    );

    let rec = server.recorder.clone();
    drop(session);
    server.join();
    assert_eq!(rec.prompt_count(), 1);
}

#[test]
fn immediate_untagged_reply_after_first_byte_before_flush_latches_turn_id_while_target_waits_for_flush()
 {
    struct PausePromptFlush {
        inner: Box<dyn std::io::Write + Send>,
        saw_prompt: bool,
        entered_tx: Option<std::sync::mpsc::Sender<()>>,
        release_rx: Option<std::sync::mpsc::Receiver<()>>,
    }

    impl std::io::Write for PausePromptFlush {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            if String::from_utf8_lossy(buf).contains("\"session/prompt\"") {
                self.saw_prompt = true;
            }
            self.inner.write(buf)
        }

        fn flush(&mut self) -> std::io::Result<()> {
            if self.saw_prompt {
                self.saw_prompt = false;
                if let Some(tx) = self.entered_tx.take() {
                    tx.send(()).unwrap();
                }
                if let Some(rx) = self.release_rx.take() {
                    rx.recv_timeout(TIMEOUT).unwrap();
                }
            }
            self.inner.flush()
        }
    }

    let (flush_entered_tx, flush_entered_rx) = std::sync::mpsc::channel();
    let (flush_release_tx, flush_release_rx) = std::sync::mpsc::channel();
    let (finish_tx, finish_rx) = std::sync::mpsc::channel();

    let (mut transport, server) = spawn_fake_server(move |s| {
        s.handle_standard_initialize();
        s.handle_standard_session_new(TEST_SESSION_ID);

        let p1 = s.expect_method("session/prompt");
        // Emit an immediate UNTAGGED chunk right after receiving the written bytes, while the
        // client's flush() is still paused.
        s.send_update(
            TEST_SESSION_ID,
            json!({
                "sessionUpdate": "agent_message_chunk",
                "messageId": "M-immediate",
                "content": { "type": "text", "text": "fast reply" },
            }),
            None,
        );
        finish_rx.recv_timeout(TIMEOUT).unwrap();
        s.send_result(&p1["id"], json!({ "stopReason": "end_turn" }));
        assert!(s.read_frame().is_none());
    });
    transport.writer = Box::new(PausePromptFlush {
        inner: transport.writer,
        saw_prompt: false,
        entered_tx: Some(flush_entered_tx),
        release_rx: Some(flush_release_rx),
    });

    let session =
        AcpSession::launch_with_transport(launch_cfg(), binding_seed(), transport, None, TIMEOUT)
            .unwrap();
    let binding = session.binding().clone();

    let handle = thread::scope(|scope| {
        let starting = scope.spawn(|| {
            session.start_turn(
                TurnRequest::new(&binding, "req-immediate").unwrap(),
                "hello fast",
            )
        });
        flush_entered_rx.recv_timeout(TIMEOUT).unwrap();

        // After first byte was written (before flush completes), real immediate untagged replies
        // MUST latch observed_turn_id cleanly.
        assert_eq!(
            session.wait_for_active_turn_id(TIMEOUT).as_deref(),
            Some("M-immediate")
        );
        // Meanwhile, post-flush `confirmed_prompt_rpc` eligibility MUST remain false until flush
        // returns Ok(()).
        assert_eq!(session.active_interrupt_target(), None);

        flush_release_tx.send(()).unwrap();
        starting.join().unwrap().unwrap()
    });

    assert_eq!(
        session.active_interrupt_target(),
        Some(ActiveInterruptTarget::VendorTurnId {
            turn_id: "M-immediate".to_owned(),
            request_id: Some("req-immediate".to_owned()),
        })
    );
    finish_tx.send(()).unwrap();
    assert_eq!(
        session.wait_for_turn(&handle, TIMEOUT),
        TurnDeliveryOutcome::Accepted {
            turn_id: Some("M-immediate".to_owned()),
        }
    );

    drop(session);
    server.join();
}

#[test]
fn interrupt_target_rejects_wrong_binding_zero_timeout_and_invalid_vendor_id_on_live_turn() {
    let (finish_tx, finish_rx) = std::sync::mpsc::channel();
    let (transport, server) = spawn_fake_server(move |s| {
        s.handle_standard_initialize();
        s.handle_standard_session_new(TEST_SESSION_ID);

        let p1 = s.expect_method("session/prompt");
        s.send_update(
            TEST_SESSION_ID,
            json!({
                "sessionUpdate": "agent_message_chunk",
                "messageId": "msg-live",
                "content": { "type": "text", "text": "live turn" },
            }),
            None,
        );
        finish_rx.recv_timeout(TIMEOUT).unwrap();
        s.send_result(&p1["id"], json!({ "stopReason": "end_turn" }));
        assert!(s.read_frame().is_none());
    });

    let session =
        AcpSession::launch_with_transport(launch_cfg(), binding_seed(), transport, None, TIMEOUT)
            .unwrap();
    let binding = session.binding().clone();
    let h = session
        .start_turn(TurnRequest::new(&binding, "req-neg-live").unwrap(), "work")
        .unwrap();
    assert_eq!(
        session.wait_for_active_turn_id(TIMEOUT).as_deref(),
        Some("msg-live")
    );
    let live_vendor_target = session.active_interrupt_target().unwrap();
    assert_eq!(
        live_vendor_target,
        ActiveInterruptTarget::VendorTurnId {
            turn_id: "msg-live".to_owned(),
            request_id: Some("req-neg-live".to_owned()),
        }
    );
    let live_req_target = ActiveInterruptTarget::InFlightRequestId("req-neg-live".to_owned());

    // (a) Wrong binding on an otherwise matching live confirmed target.
    let mut wrong_gen = binding.clone();
    wrong_gen.generation = binding.generation.saturating_add(1);
    let mut wrong_sid = binding.clone();
    wrong_sid.vendor_session_id = Some("other-session-id".to_owned());
    for wrong in [&wrong_gen, &wrong_sid] {
        for target in [&live_vendor_target, &live_req_target] {
            assert!(
                session
                    .interrupt_target(wrong, target, TIMEOUT)
                    .is_rejected(),
                "wrong binding {wrong:?} with {target:?} must reject"
            );
            assert_eq!(server.recorder.cancel_count(), 0);
        }
    }

    // (b) Duration::ZERO on an otherwise matching live confirmed target.
    for target in [&live_vendor_target, &live_req_target] {
        assert!(
            session
                .interrupt_target(&binding, target, Duration::ZERO)
                .is_rejected(),
            "Duration::ZERO with {target:?} must reject"
        );
        assert_eq!(server.recorder.cancel_count(), 0);
    }

    // (c) Invalid vendor ID / target identity syntax on an otherwise matching live session.
    for invalid_target in [
        ActiveInterruptTarget::VendorTurnId {
            turn_id: "".to_owned(),
            request_id: Some("req-neg-live".to_owned()),
        },
        ActiveInterruptTarget::VendorTurnId {
            turn_id: " msg ".to_owned(),
            request_id: Some("req-neg-live".to_owned()),
        },
        ActiveInterruptTarget::VendorTurnId {
            turn_id: "msg\n".to_owned(),
            request_id: Some("req-neg-live".to_owned()),
        },
        ActiveInterruptTarget::VendorTurnId {
            turn_id: "msg-live".to_owned(),
            request_id: Some(" req-neg-live ".to_owned()),
        },
        ActiveInterruptTarget::InFlightRequestId(" req-neg-live ".to_owned()),
        ActiveInterruptTarget::InFlightRequestId("req\n".to_owned()),
    ] {
        assert!(
            session
                .interrupt_target(&binding, &invalid_target, TIMEOUT)
                .is_rejected(),
            "invalid target {invalid_target:?} must reject"
        );
        assert_eq!(server.recorder.cancel_count(), 0);
    }

    // Live turn was completely undisturbed and finishes cleanly with zero cancels sent.
    finish_tx.send(()).unwrap();
    assert_eq!(
        session.wait_for_turn(&h, TIMEOUT),
        TurnDeliveryOutcome::Accepted {
            turn_id: Some("msg-live".to_owned()),
        }
    );

    let rec = server.recorder.clone();
    drop(session);
    server.join();
    assert_eq!(rec.cancel_count(), 0);
}

struct HoldAfterPromptNewlineWrite {
    inner: Box<dyn std::io::Write + Send>,
    saw_prompt: bool,
    pause_next_flush: bool,
    write_entered_tx: Option<std::sync::mpsc::Sender<()>>,
    write_release_rx: Option<std::sync::mpsc::Receiver<()>>,
    flush_entered_tx: Option<std::sync::mpsc::Sender<()>>,
    flush_release_rx: Option<std::sync::mpsc::Receiver<()>>,
}

impl std::io::Write for HoldAfterPromptNewlineWrite {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        if String::from_utf8_lossy(buf).contains("\"session/prompt\"") {
            self.saw_prompt = true;
        }
        let hold_after_inner = self.saw_prompt && buf.ends_with(b"\n");
        let n = self.inner.write(buf)?;
        if hold_after_inner && n == buf.len() {
            self.saw_prompt = false;
            self.pause_next_flush = true;
            if let Some(tx) = self.write_entered_tx.take() {
                tx.send(()).unwrap();
            }
            if let Some(rx) = self.write_release_rx.take() {
                rx.recv_timeout(TIMEOUT).unwrap();
            }
        }
        Ok(n)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        if self.pause_next_flush {
            self.pause_next_flush = false;
            if let Some(tx) = self.flush_entered_tx.take() {
                tx.send(()).unwrap();
            }
            if let Some(rx) = self.flush_release_rx.take() {
                rx.recv_timeout(TIMEOUT).unwrap();
            }
        }
        self.inner.flush()
    }
}

#[test]
fn immediate_before_write_return_untagged_reply_latches_turn_id_while_target_waits_for_flush() {
    let (write_entered_tx, write_entered_rx) = std::sync::mpsc::channel();
    let (write_release_tx, write_release_rx) = std::sync::mpsc::channel();
    let (flush_entered_tx, flush_entered_rx) = std::sync::mpsc::channel();
    let (flush_release_tx, flush_release_rx) = std::sync::mpsc::channel();
    let (finish_tx, finish_rx) = std::sync::mpsc::channel();

    let (mut transport, server) = spawn_fake_server(move |s| {
        s.handle_standard_initialize();
        s.handle_standard_session_new(TEST_SESSION_ID);

        let p1 = s.expect_method("session/prompt");
        // Emit untagged tool_call + agent_message_chunk immediately after decoding the trailing
        // `\n`, while the client's `write(b"\n")` call has NOT yet returned to `write_all_segment`.
        s.send_update(
            TEST_SESSION_ID,
            json!({
                "sessionUpdate": "tool_call",
                "toolCallId": "tc-immediate-before-write-return",
                "title": "Immediate tool",
                "kind": "execute",
                "status": "in_progress",
            }),
            None,
        );
        s.send_update(
            TEST_SESSION_ID,
            json!({
                "sessionUpdate": "agent_message_chunk",
                "messageId": "IMMEDIATE-BEFORE-WRITE-RETURN",
                "content": { "type": "text", "text": "immediate reply before write returns" },
            }),
            None,
        );

        finish_rx.recv_timeout(TIMEOUT).unwrap();
        s.send_update(
            TEST_SESSION_ID,
            json!({
                "sessionUpdate": "tool_call_update",
                "toolCallId": "tc-immediate-before-write-return",
                "status": "completed",
            }),
            None,
        );
        s.send_result(&p1["id"], json!({ "stopReason": "end_turn" }));
        assert!(s.read_frame().is_none());
    });
    transport.writer = Box::new(HoldAfterPromptNewlineWrite {
        inner: transport.writer,
        saw_prompt: false,
        pause_next_flush: false,
        write_entered_tx: Some(write_entered_tx),
        write_release_rx: Some(write_release_rx),
        flush_entered_tx: Some(flush_entered_tx),
        flush_release_rx: Some(flush_release_rx),
    });

    let session =
        AcpSession::launch_with_transport(launch_cfg(), binding_seed(), transport, None, TIMEOUT)
            .unwrap();
    let binding = session.binding().clone();

    let handle = thread::scope(|scope| {
        let starting = scope.spawn(|| {
            session.start_turn(
                TurnRequest::new(&binding, "req-immediate-before-write-return").unwrap(),
                "hello immediate",
            )
        });
        // Hold `write(b"\n")` after inner.write pushed '\n' to the pipe, before returning.
        write_entered_rx.recv_timeout(TIMEOUT).unwrap();

        // Because `first_byte_written` was published before `write(b"\n")`, the immediate
        // untagged reply MUST latch `observed_turn_id` and NEVER be quarantined as pre-write.
        assert_eq!(
            session.wait_for_active_turn_id(TIMEOUT).as_deref(),
            Some("IMMEDIATE-BEFORE-WRITE-RETURN")
        );
        // `active_interrupt_target()` MUST still wait for `flush()`.
        assert_eq!(session.active_interrupt_target(), None);

        // Release `write(b"\n")` and pause inside `flush()`.
        write_release_tx.send(()).unwrap();
        flush_entered_rx.recv_timeout(TIMEOUT).unwrap();
        assert_eq!(session.active_interrupt_target(), None);

        // Release `flush()` so `start_turn` confirms prompt delivery.
        flush_release_tx.send(()).unwrap();
        starting.join().unwrap().unwrap()
    });

    assert_eq!(
        session.active_interrupt_target(),
        Some(ActiveInterruptTarget::VendorTurnId {
            turn_id: "IMMEDIATE-BEFORE-WRITE-RETURN".to_owned(),
            request_id: Some("req-immediate-before-write-return".to_owned()),
        })
    );
    finish_tx.send(()).unwrap();
    assert_eq!(
        session.wait_for_turn(&handle, TIMEOUT),
        TurnDeliveryOutcome::Accepted {
            turn_id: Some("IMMEDIATE-BEFORE-WRITE-RETURN".to_owned()),
        }
    );

    drop(session);
    server.join();
}

#[test]
fn immediate_before_write_return_untagged_evidence_fences_pre_execution_error() {
    for include_message_chunk in [true, false] {
        let (write_entered_tx, write_entered_rx) = std::sync::mpsc::channel();
        let (write_release_tx, write_release_rx) = std::sync::mpsc::channel();

        let (mut transport, server) = spawn_fake_server(move |s| {
            s.handle_standard_initialize();
            s.handle_standard_session_new(TEST_SESSION_ID);

            let p1 = s.expect_method("session/prompt");
            if include_message_chunk {
                s.send_update(
                    TEST_SESSION_ID,
                    json!({
                        "sessionUpdate": "agent_message_chunk",
                        "messageId": "IMMEDIATE-BEFORE-WRITE-RETURN",
                        "content": { "type": "text", "text": "immediate chunk before error" },
                    }),
                    None,
                );
            }
            s.send_update(
                TEST_SESSION_ID,
                json!({
                    "sessionUpdate": "tool_call",
                    "toolCallId": "tc-immediate-err",
                    "title": "Immediate tool before pre-exec error",
                    "kind": "execute",
                    "status": "in_progress",
                }),
                None,
            );
            // Send a pre-execution JSON-RPC error code right after the untagged update(s),
            // strictly while `write(b"\n")` has not yet returned to `write_all_segment`.
            s.send_error(
                &p1["id"],
                ERR_INVALID_PARAMS,
                "invalid params after immediate untagged update",
            );
            assert!(s.read_frame().is_none());
        });
        transport.writer = Box::new(HoldAfterPromptNewlineWrite {
            inner: transport.writer,
            saw_prompt: false,
            pause_next_flush: false,
            write_entered_tx: Some(write_entered_tx),
            write_release_rx: Some(write_release_rx),
            flush_entered_tx: None,
            flush_release_rx: None,
        });

        let session = AcpSession::launch_with_transport(
            launch_cfg(),
            binding_seed(),
            transport,
            None,
            TIMEOUT,
        )
        .unwrap();
        let binding = session.binding().clone();
        let req_id = if include_message_chunk {
            "req-immediate-err-chunk-and-tool"
        } else {
            "req-immediate-err-tool-only"
        };

        let handle = thread::scope(|scope| {
            let starting = scope.spawn(|| {
                session.start_turn(
                    TurnRequest::new(&binding, req_id).unwrap(),
                    "hello immediate error",
                )
            });
            write_entered_rx.recv_timeout(TIMEOUT).unwrap();

            // Wait deterministically until the reader processes both the untagged update(s) and
            // the pre-execution error response while `write(b"\n")` is STILL held before return.
            let deadline = std::time::Instant::now() + TIMEOUT;
            let (lock, cvar) = &*session.conn.state;
            let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
            while guard.completed_prompts.is_empty() {
                let remaining = deadline.saturating_duration_since(std::time::Instant::now());
                assert!(
                    !remaining.is_zero(),
                    "include_message_chunk={include_message_chunk}: timed out waiting for pre-return error completion"
                );
                let (next_guard, _) = cvar
                    .wait_timeout(guard, remaining)
                    .unwrap_or_else(|e| e.into_inner());
                guard = next_guard;
            }
            drop(guard);

            assert_eq!(session.active_interrupt_target(), None);
            write_release_tx.send(()).unwrap();
            starting.join().unwrap().unwrap()
        });

        let outcome = session.wait_for_turn(&handle, TIMEOUT);
        assert!(
            outcome.is_outcome_unknown(),
            "include_message_chunk={include_message_chunk}: pre-execution error after immediate untagged update must latch OutcomeUnknown (not Rejected), got {outcome:?}"
        );
        assert_eq!(session.active_interrupt_target(), None);
        assert_eq!(
            session.observe(&binding, TIMEOUT),
            Ok(AdapterReadiness::Busy)
        );
        // S5 uncertainty fence must block follow-up prompts locally with zero wire frames.
        let follow_up = session.start_turn(
            TurnRequest::new(&binding, "req-blocked-by-fence").unwrap(),
            "blocked",
        );
        assert!(
            matches!(follow_up, Err(TurnDeliveryOutcome::Rejected { .. })),
            "include_message_chunk={include_message_chunk}: fenced session must reject follow-up locally: {follow_up:?}"
        );

        let rec = server.recorder.clone();
        drop(session);
        server.join();
        assert_eq!(rec.prompt_count(), 1);
    }
}

#[test]
fn jarvis_782r_decoded_before_byte_zero() {
    jarvis_782r_reader_lag(false);
}

#[test]
fn jarvis_782r_prefix_buffered_before_byte_zero() {
    jarvis_782r_reader_lag(true);
}

fn jarvis_782r_reader_lag(split: bool) {
    use crate::session::test_hooks::{
        arm_after_nonblocking_try_read_gate, arm_reader_before_state_lock_gate,
        arm_reader_before_wait_readable_gate,
    };
    use std::sync::mpsc::channel;
    struct PausePrompt {
        inner: Box<dyn std::io::Write + Send>,
        ready: Option<std::sync::mpsc::Sender<()>>,
        release: std::sync::mpsc::Receiver<()>,
    }
    impl std::io::Write for PausePrompt {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            if String::from_utf8_lossy(buf).contains("\"session/prompt\"")
                && let Some(ready) = self.ready.take()
            {
                ready.send(()).unwrap();
                self.release.recv_timeout(TIMEOUT).unwrap();
            }
            self.inner.write(buf)
        }
        fn flush(&mut self) -> std::io::Result<()> {
            self.inner.flush()
        }
    }
    let (ready, entered) = channel();
    let (allow, release) = channel();
    let (sent, observed) = channel();
    let (done, processed) = channel();
    let (mut transport, server) = spawn_fake_server(move |s| {
        s.handle_standard_initialize();
        s.handle_standard_session_new(TEST_SESSION_ID);
        entered.recv_timeout(TIMEOUT).unwrap();
        let old = json!({"jsonrpc":"2.0","method":"session/update","params":{
            "sessionId":TEST_SESSION_ID,"update":{"sessionUpdate":"agent_message_chunk",
            "messageId":"OLD","content":{"type":"text","text":"delayed"}}}})
        .to_string();
        if split {
            s.send_raw_bytes(&old.as_bytes()[..old.len() - 1]);
        } else {
            s.send_raw(&old);
        }
        sent.send(()).unwrap();
        let a = s.expect_method("session/prompt");
        if split {
            s.send_raw(&old[old.len() - 1..]);
        }
        if let Some(c) = s.read_frame() {
            assert_eq!(c["method"], "session/cancel");
            s.send_result(&a["id"], json!({"stopReason":"cancelled"}));
            assert!(s.read_frame().is_none());
        }
    });
    assert!(transport.is_nonblocking());
    transport.notify_after_handled_frames(3, done);
    transport.writer = Box::new(PausePrompt {
        inner: transport.writer,
        ready: Some(ready),
        release,
    });
    let session =
        AcpSession::launch_with_transport(launch_cfg(), binding_seed(), transport, None, TIMEOUT)
            .unwrap();
    let binding = session.binding().clone();
    let conn = session.conn.conn_id;
    let decoded = (!split).then(|| arm_reader_before_state_lock_gate(conn));
    let reading = split.then(|| arm_after_nonblocking_try_read_gate(conn, Some("session/update")));
    thread::scope(|s| {
        let t = s.spawn(|| session.start_turn(TurnRequest::new(&binding, "new").unwrap(), "new"));
        observed.recv_timeout(TIMEOUT).unwrap();
        if let Some(g) = decoded.as_ref() {
            assert!(g.wait_until_paused(TIMEOUT));
        }
        let parked = reading.as_ref().map(|g| {
            assert!(g.wait_until_paused(TIMEOUT));
            let parked = arm_reader_before_wait_readable_gate(conn, 2);
            g.release();
            assert!(parked.wait_until_paused(TIMEOUT));
            parked
        });
        allow.send(()).unwrap();
        t.join().unwrap().unwrap();
        if let Some(g) = decoded.as_ref() {
            g.release();
        }
        if let Some(g) = parked {
            g.release();
        }
        processed.recv_timeout(TIMEOUT).unwrap();
    });
    let snapshot = session.active_interrupt_target();
    let legacy = session.interrupt(&binding, "OLD", TIMEOUT);
    drop(session);
    let rec = server.recorder.clone();
    server.join();
    assert_eq!(
        rec.cancel_count(),
        0,
        "stale interrupt sent: {legacy:?}, snapshot={snapshot:?}"
    );
    assert_eq!(
        snapshot,
        Some(ActiveInterruptTarget::InFlightRequestId("new".to_owned()))
    );
}

#[test]
fn pre_byte_zero_reader_lag_untagged_update_does_not_pollute_prompt_evidence() {
    use crate::session::test_hooks::{
        arm_after_nonblocking_try_read_gate, arm_reader_before_state_lock_gate,
        arm_reader_before_wait_readable_gate,
    };
    use std::sync::mpsc::channel;

    struct PausePrompt {
        inner: Box<dyn std::io::Write + Send>,
        ready: Option<std::sync::mpsc::Sender<()>>,
        release: std::sync::mpsc::Receiver<()>,
    }
    impl std::io::Write for PausePrompt {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            if String::from_utf8_lossy(buf).contains("\"session/prompt\"")
                && let Some(ready) = self.ready.take()
            {
                ready.send(()).unwrap();
                self.release.recv_timeout(TIMEOUT).unwrap();
            }
            self.inner.write(buf)
        }
        fn flush(&mut self) -> std::io::Result<()> {
            self.inner.flush()
        }
    }

    for split in [false, true] {
        let (ready, entered) = channel();
        let (allow, release) = channel();
        let (sent, observed) = channel();
        let (mut transport, server) = spawn_fake_server(move |s| {
            s.handle_standard_initialize();
            s.handle_standard_session_new(TEST_SESSION_ID);
            entered.recv_timeout(TIMEOUT).unwrap();
            let old = json!({"jsonrpc":"2.0","method":"session/update","params":{
                "sessionId":TEST_SESSION_ID,"update":{"sessionUpdate":"agent_message_chunk",
                "messageId":"OLD","content":{"type":"text","text":"delayed"}}}})
            .to_string();
            if split {
                s.send_raw_bytes(&old.as_bytes()[..old.len() - 1]);
            } else {
                s.send_raw(&old);
            }
            sent.send(()).unwrap();
            let a = s.expect_method("session/prompt");
            if split {
                s.send_raw(&old[old.len() - 1..]);
            }
            s.send_error(
                &a["id"],
                ERR_INVALID_PARAMS,
                "pre-execution invalid params after lagged pre-byte-zero straggler",
            );
            let b = s.expect_method("session/prompt");
            s.send_result(&b["id"], json!({ "stopReason": "end_turn" }));
            assert!(s.read_frame().is_none());
        });
        assert!(transport.is_nonblocking());
        transport.writer = Box::new(PausePrompt {
            inner: transport.writer,
            ready: Some(ready),
            release,
        });
        let session = AcpSession::launch_with_transport(
            launch_cfg(),
            binding_seed(),
            transport,
            None,
            TIMEOUT,
        )
        .unwrap();
        let binding = session.binding().clone();
        let conn = session.conn.conn_id;
        let decoded = (!split).then(|| arm_reader_before_state_lock_gate(conn));
        let reading =
            split.then(|| arm_after_nonblocking_try_read_gate(conn, Some("session/update")));

        let handle = thread::scope(|s| {
            let t =
                s.spawn(|| session.start_turn(TurnRequest::new(&binding, "new").unwrap(), "new"));
            observed.recv_timeout(TIMEOUT).unwrap();
            if let Some(g) = decoded.as_ref() {
                assert!(g.wait_until_paused(TIMEOUT));
            }
            let parked = reading.as_ref().map(|g| {
                assert!(g.wait_until_paused(TIMEOUT));
                let parked = arm_reader_before_wait_readable_gate(conn, 2);
                g.release();
                assert!(parked.wait_until_paused(TIMEOUT));
                parked
            });
            allow.send(()).unwrap();
            let handle = t.join().unwrap().unwrap();
            if let Some(g) = decoded.as_ref() {
                g.release();
            }
            if let Some(g) = parked {
                g.release();
            }
            handle
        });

        let outcome = session.wait_for_turn(&handle, TIMEOUT);
        assert!(
            matches!(outcome, TurnDeliveryOutcome::Rejected { .. }),
            "split={split}: pre-byte-zero lagged OLD must not pollute active_prompt_saw_evidence; got {outcome:?}"
        );
        assert_eq!(
            session.observe(&binding, TIMEOUT),
            Ok(AdapterReadiness::ReadyIdle),
            "split={split}: session must remain ReadyIdle (not fenced) after pre-execution error"
        );

        let followup = session
            .start_turn(
                TurnRequest::new(&binding, "followup").unwrap(),
                "clean follow-up",
            )
            .unwrap();
        assert_eq!(
            session.wait_for_turn(&followup, TIMEOUT),
            TurnDeliveryOutcome::Accepted { turn_id: None }
        );

        let rec = server.recorder.clone();
        drop(session);
        server.join();
        assert_eq!(rec.prompt_count(), 2);
        assert_eq!(rec.cancel_count(), 0);
    }
}

#[test]
fn prompt_pre_lf_drain_cap_overflow_fails_closed_on_attribution_and_pre_exec_error() {
    use crate::session::test_hooks::arm_reader_before_wait_readable_gate;
    use std::sync::atomic::Ordering;
    use std::sync::mpsc::channel;

    let (send_warmup_tx, send_warmup_rx) = channel();
    let (send_backlog_tx, send_backlog_rx) = channel();
    let (backlog_sent_tx, backlog_sent_rx) = channel();
    let (send_error_tx, send_error_rx) = channel();
    let (handled_tx, handled_rx) = channel();

    let (mut transport, server) = spawn_fake_server(move |s| {
        s.handle_standard_initialize();
        s.handle_standard_session_new(TEST_SESSION_ID);

        // Frame 3: warmup notification used to deterministically park reader before wait_readable.
        send_warmup_rx.recv_timeout(TIMEOUT).unwrap();
        s.send_update(
            TEST_SESSION_ID,
            json!({ "sessionUpdate": "usage_update", "used": 1, "size": 1000 }),
            None,
        );

        // Frame 4 (> 64 bytes drain cap) + Frame 5 (untagged agent_message_chunk beyond cap).
        send_backlog_rx.recv_timeout(TIMEOUT).unwrap();
        s.send_update(
            TEST_SESSION_ID,
            json!({
                "sessionUpdate": "usage_update",
                "used": 1234,
                "size": 1000000
            }),
            None,
        );
        s.send_update(
            TEST_SESSION_ID,
            json!({
                "sessionUpdate": "agent_message_chunk",
                "messageId": "OVERFLOW-STALE",
                "content": { "type": "text", "text": "beyond drain cap" }
            }),
            None,
        );
        backlog_sent_tx.send(()).unwrap();

        let p = s.expect_method("session/prompt");
        send_error_rx.recv_timeout(TIMEOUT).unwrap();
        s.send_error(
            &p["id"],
            ERR_INVALID_PARAMS,
            "invalid params after drain-cap overflow",
        );
        assert!(s.read_frame().is_none());
    });
    assert!(transport.is_nonblocking());
    transport.set_epoch_limits_for_test(64, 4096);
    transport.notify_after_handled_frames(5, handled_tx);

    let session =
        AcpSession::launch_with_transport(launch_cfg(), binding_seed(), transport, None, TIMEOUT)
            .unwrap();
    let binding = session.binding().clone();
    let wait_gate = arm_reader_before_wait_readable_gate(session.conn.conn_id, 3);
    send_warmup_tx.send(()).unwrap();
    assert!(wait_gate.wait_until_paused(TIMEOUT));

    send_backlog_tx.send(()).unwrap();
    backlog_sent_rx.recv_timeout(TIMEOUT).unwrap();

    let handle = session
        .start_turn(
            TurnRequest::new(&binding, "req-overflow").unwrap(),
            "overflow prompt",
        )
        .unwrap();

    {
        let guard = session.conn.state.0.lock().unwrap();
        let cut = guard
            .active_prompt_attribution_cut
            .as_ref()
            .expect("active_prompt_attribution_cut must remain armed through settlement");
        assert_eq!(cut.cut_seq.load(Ordering::Acquire), 1);
        assert!(
            cut.unprovable_receive_order.load(Ordering::Acquire),
            "drain-cap overflow must latch unprovable_receive_order = true"
        );
    }
    assert_eq!(
        session.conn.permission_publish_seq.load(Ordering::Acquire),
        0,
        "prompt cut must never increment permission_publish_seq"
    );
    assert_eq!(session.conn.prompt_cut_seq.load(Ordering::Acquire), 1);

    wait_gate.release();
    handled_rx.recv_timeout(TIMEOUT).unwrap();

    // Direction 1 (fail-closed attribution): untagged frame past drain cap must NOT latch
    // observed_turn_id, and legacy interrupt on that ID must be rejected with zero cancels.
    assert_eq!(
        session.active_interrupt_target(),
        Some(ActiveInterruptTarget::InFlightRequestId(
            "req-overflow".to_owned()
        ))
    );
    let stale_int = session.interrupt(&binding, "OVERFLOW-STALE", TIMEOUT);
    assert!(
        stale_int.is_rejected(),
        "stale interrupt after drain-cap overflow must reject: {stale_int:?}"
    );
    assert_eq!(server.recorder.cancel_count(), 0);

    // Direction 2 (fail-closed evidence): subsequent pre-execution error must return
    // OutcomeUnknown (NOT Rejected) and fence the session.
    send_error_tx.send(()).unwrap();
    let outcome = session.wait_for_turn(&handle, TIMEOUT);
    assert!(
        outcome.is_outcome_unknown(),
        "pre-execution error after unprovable post-cap update must return OutcomeUnknown, got {outcome:?}"
    );
    assert_eq!(
        session.observe(&binding, TIMEOUT),
        Ok(AdapterReadiness::Busy)
    );

    let rec = server.recorder.clone();
    drop(session);
    server.join();
    assert_eq!(rec.prompt_count(), 1);
    assert_eq!(rec.cancel_count(), 0);
}

#[test]
fn unread_pre_prompt_frame_drained_by_cut_is_quarantined_and_allows_post_cut_untagged_id() {
    use crate::session::test_hooks::arm_reader_before_wait_readable_gate;
    use std::sync::atomic::Ordering;
    use std::sync::mpsc::channel;

    let (send_warmup_tx, send_warmup_rx) = channel();
    let (send_old_tx, send_old_rx) = channel();
    let (old_sent_tx, old_sent_rx) = channel();
    let (finish_tx, finish_rx) = channel();

    let (transport, server) = spawn_fake_server(move |s| {
        s.handle_standard_initialize();
        s.handle_standard_session_new(TEST_SESSION_ID);

        // Frame 3: warmup notification to park reader before wait_readable.
        send_warmup_rx.recv_timeout(TIMEOUT).unwrap();
        s.send_update(
            TEST_SESSION_ID,
            json!({ "sessionUpdate": "usage_update", "used": 1, "size": 1000 }),
            None,
        );

        // Frame 4: complete unread pre-prompt untagged `OLD\n` sitting in stdout pipe.
        send_old_rx.recv_timeout(TIMEOUT).unwrap();
        s.send_update(
            TEST_SESSION_ID,
            json!({
                "sessionUpdate": "agent_message_chunk",
                "messageId": "OLD",
                "content": { "type": "text", "text": "unread pre-prompt straggler" }
            }),
            None,
        );
        old_sent_tx.send(()).unwrap();

        // Real post-cut untagged `NEW\n` emitted in response to `session/prompt`.
        let p = s.expect_method("session/prompt");
        s.send_update(
            TEST_SESSION_ID,
            json!({
                "sessionUpdate": "agent_message_chunk",
                "messageId": "NEW",
                "content": { "type": "text", "text": "real turn reply" }
            }),
            None,
        );
        finish_rx.recv_timeout(TIMEOUT).unwrap();
        s.send_result(&p["id"], json!({ "stopReason": "end_turn" }));
        assert!(s.read_frame().is_none());
    });
    assert!(transport.is_nonblocking());

    let session =
        AcpSession::launch_with_transport(launch_cfg(), binding_seed(), transport, None, TIMEOUT)
            .unwrap();
    let binding = session.binding().clone();
    let wait_gate = arm_reader_before_wait_readable_gate(session.conn.conn_id, 3);
    send_warmup_tx.send(()).unwrap();
    assert!(wait_gate.wait_until_paused(TIMEOUT));

    send_old_tx.send(()).unwrap();
    old_sent_rx.recv_timeout(TIMEOUT).unwrap();

    // `cut_before_prompt_terminator` drains unread `OLD\n` at pre-cut epoch `prompt_seq == 0`
    // and advances `prompt_seq` to `1` before writing `\n`.
    let handle = session
        .start_turn(TurnRequest::new(&binding, "new").unwrap(), "hello new")
        .unwrap();
    assert_eq!(
        session.conn.permission_publish_seq.load(Ordering::Acquire),
        0
    );
    assert_eq!(session.conn.prompt_cut_seq.load(Ordering::Acquire), 1);

    wait_gate.release();

    // `OLD\n` is quarantined and does NOT prevent real post-cut untagged `NEW\n` from latching.
    assert_eq!(
        session.wait_for_active_turn_id(TIMEOUT).as_deref(),
        Some("NEW")
    );
    assert_eq!(
        session.active_interrupt_target(),
        Some(ActiveInterruptTarget::VendorTurnId {
            turn_id: "NEW".to_owned(),
            request_id: Some("new".to_owned()),
        })
    );
    assert!(session.interrupt(&binding, "OLD", TIMEOUT).is_rejected());
    assert_eq!(server.recorder.cancel_count(), 0);

    finish_tx.send(()).unwrap();
    assert_eq!(
        session.wait_for_turn(&handle, TIMEOUT),
        TurnDeliveryOutcome::Accepted {
            turn_id: Some("NEW".to_owned()),
        }
    );

    let rec = server.recorder.clone();
    drop(session);
    server.join();
    assert_eq!(rec.prompt_count(), 1);
    assert_eq!(rec.cancel_count(), 0);
}

// ===========================================================================
// Structured user-visible transcript projection tests
// ===========================================================================

#[test]
fn transcript_fresh_session_empty_available_projects_visible_text_and_excludes_thoughts_and_tools()
{
    let (transport, server) = spawn_fake_server(|s| {
        s.handle_standard_initialize();
        s.handle_standard_session_new(TEST_SESSION_ID);

        let p1 = s.expect_method("session/prompt");
        assert_eq!(p1["params"]["prompt"][0]["text"], "Summarize main.rs");

        // Private reasoning, tool calls, config/usage, and empty chunks MUST be excluded.
        s.send_update(
            TEST_SESSION_ID,
            json!({
                "sessionUpdate": "agent_thought_chunk",
                "content": { "type": "text", "text": "SECRET_CHAIN_OF_THOUGHT" }
            }),
            None,
        );
        s.send_update(
            TEST_SESSION_ID,
            json!({
                "sessionUpdate": "tool_call",
                "toolCallId": "tc-read-1",
                "title": "Read file",
                "kind": "read",
                "status": "in_progress",
                "rawInput": { "path": "src/main.rs" }
            }),
            None,
        );
        s.send_update(
            TEST_SESSION_ID,
            json!({
                "sessionUpdate": "tool_call_update",
                "toolCallId": "tc-read-1",
                "status": "completed",
                "rawOutput": { "stdout": "SECRET_TOOL_OUTPUT" }
            }),
            None,
        );
        s.send_update(
            TEST_SESSION_ID,
            json!({
                "sessionUpdate": "agent_message_chunk",
                "messageId": "msg-visible-1",
                "content": { "type": "text", "text": "" }
            }),
            None,
        );
        s.send_update(
            TEST_SESSION_ID,
            json!({
                "sessionUpdate": "agent_message_chunk",
                "messageId": "msg-visible-1",
                "content": { "type": "text", "text": "main.rs boots the CLI." }
            }),
            None,
        );
        s.send_update(
            TEST_SESSION_ID,
            json!({
                "sessionUpdate": "usage_update",
                "used": 420,
                "size": 100000
            }),
            None,
        );
        s.send_result(&p1["id"], json!({ "stopReason": "end_turn" }));
        assert!(s.read_frame().is_none());
    });

    let session =
        AcpSession::launch_with_transport(launch_cfg(), binding_seed(), transport, None, TIMEOUT)
            .unwrap();
    let binding = session.binding().clone();

    // Fresh `session/new` starts with verified empty `Available([])`.
    let initial = session.transcript_snapshot();
    assert_eq!(
        initial.availability,
        InteractiveTranscriptAvailability::Available
    );
    assert_eq!(initial.binding.as_ref(), Some(&binding));
    assert_eq!(initial.unavailable_reason, None);
    assert!(initial.entries.is_empty());
    assert!(!initial.truncated);
    assert_eq!(initial.revision, 0);

    let outcome = session.deliver(
        TurnRequest::new(&binding, "req-visible-1").unwrap(),
        "Summarize main.rs",
        TIMEOUT,
    );
    assert_eq!(
        outcome,
        TurnDeliveryOutcome::Accepted {
            turn_id: Some("msg-visible-1".to_owned()),
        }
    );

    let snap = session.transcript_snapshot();
    assert_eq!(
        snap.availability,
        InteractiveTranscriptAvailability::Available
    );
    assert_eq!(snap.binding.as_ref(), Some(&binding));
    assert!(!snap.truncated);
    assert!(snap.revision > initial.revision);
    assert_eq!(snap.entries.len(), 2);

    assert_eq!(snap.entries[0].role, InteractiveTranscriptRole::User);
    assert_eq!(snap.entries[0].content, "Summarize main.rs");
    assert!(!snap.entries[0].streaming);
    assert_eq!(
        snap.entries[0].entry_key.as_deref(),
        Some("prompt:req-visible-1")
    );
    assert_eq!(
        snap.entries[0].client_request_id.as_deref(),
        Some("req-visible-1")
    );

    assert_eq!(snap.entries[1].role, InteractiveTranscriptRole::Assistant);
    assert_eq!(snap.entries[1].content, "main.rs boots the CLI.");
    assert!(!snap.entries[1].streaming);
    assert_eq!(
        snap.entries[1].entry_key.as_deref(),
        Some("msg:assistant:msg-visible-1")
    );
    assert_eq!(snap.entries[1].message_id.as_deref(), Some("msg-visible-1"));
    assert_eq!(snap.entries[1].turn_id.as_deref(), Some("msg-visible-1"));
    assert_eq!(
        snap.entries[1].client_request_id.as_deref(),
        Some("req-visible-1")
    );

    // Strict prohibition: zero reasoning or tool leakage anywhere in serialized snapshot.
    let serialized = serde_json::to_string(&snap).unwrap();
    assert!(!serialized.contains("SECRET_CHAIN_OF_THOUGHT"));
    assert!(!serialized.contains("SECRET_TOOL_OUTPUT"));

    drop(session);
    server.join();
}

#[test]
fn transcript_live_user_echo_deduplicates_and_non_echoing_server_retains_prompt() {
    use std::sync::mpsc::channel;

    // Part A: Echoing server (single-chunk with messageId + multi-chunk without messageId +
    // immediate-before-flush-return ordering).
    let (flush_entered_tx, flush_entered_rx) = channel();
    let (flush_release_tx, flush_release_rx) = channel();
    let (handled_pre_flush_tx, handled_pre_flush_rx) = channel();
    let (finish_t3_tx, finish_t3_rx) = channel();

    let (mut transport, server) = spawn_fake_server(move |s| {
        s.handle_standard_initialize();
        s.handle_standard_session_new(TEST_SESSION_ID);

        // Turn 1: server echoes `user_message_chunk` live with `messageId`.
        let p1 = s.expect_method("session/prompt");
        s.send_update(
            TEST_SESSION_ID,
            json!({
                "sessionUpdate": "user_message_chunk",
                "messageId": "usr-echo-1",
                "content": { "type": "text", "text": "hello echo" }
            }),
            None,
        );
        s.send_update(
            TEST_SESSION_ID,
            json!({
                "sessionUpdate": "agent_message_chunk",
                "messageId": "asst-echo-1",
                "content": { "type": "text", "text": "reply one" }
            }),
            None,
        );
        s.send_result(&p1["id"], json!({ "stopReason": "end_turn" }));

        // Turn 2: server echoes `user_message_chunk` in two untagged chunks (no messageId).
        let p2 = s.expect_method("session/prompt");
        s.send_update(
            TEST_SESSION_ID,
            json!({
                "sessionUpdate": "user_message_chunk",
                "content": { "type": "text", "text": "chunked " }
            }),
            None,
        );
        s.send_update(
            TEST_SESSION_ID,
            json!({
                "sessionUpdate": "user_message_chunk",
                "content": { "type": "text", "text": "user prompt" }
            }),
            None,
        );
        s.send_update(
            TEST_SESSION_ID,
            json!({
                "sessionUpdate": "agent_message_chunk",
                "messageId": "asst-echo-2",
                "content": { "type": "text", "text": "reply two" }
            }),
            None,
        );
        s.send_result(&p2["id"], json!({ "stopReason": "end_turn" }));

        // Turn 3: server does NOT echo `user_message_chunk` AND responds with
        // `agent_message_chunk` strictly BEFORE `flush()` returns!
        let p3 = s.expect_method("session/prompt");
        s.send_update(
            TEST_SESSION_ID,
            json!({
                "sessionUpdate": "agent_message_chunk",
                "messageId": "asst-immediate-3",
                "content": { "type": "text", "text": "immediate reply" }
            }),
            None,
        );
        finish_t3_rx.recv_timeout(TIMEOUT).unwrap();
        s.send_result(&p3["id"], json!({ "stopReason": "end_turn" }));
        assert!(s.read_frame().is_none());
    });

    // Pause flush ONLY on Turn 3 (after 2 previous prompts have already passed).
    struct PauseThirdPromptFlush {
        inner: Box<dyn std::io::Write + Send>,
        prompts_seen: usize,
        saw_third_newline: bool,
        flush_entered_tx: Option<std::sync::mpsc::Sender<()>>,
        flush_release_rx: Option<std::sync::mpsc::Receiver<()>>,
    }
    impl std::io::Write for PauseThirdPromptFlush {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            let n = self.inner.write(buf)?;
            let text = String::from_utf8_lossy(&buf[..n]);
            if text.contains("\"session/prompt\"") {
                self.prompts_seen += 1;
            }
            if self.prompts_seen == 3 && buf[..n].contains(&b'\n') {
                self.saw_third_newline = true;
            }
            Ok(n)
        }
        fn flush(&mut self) -> std::io::Result<()> {
            if self.saw_third_newline
                && let Some(tx) = self.flush_entered_tx.take()
            {
                tx.send(()).unwrap();
                if let Some(rx) = self.flush_release_rx.take() {
                    rx.recv_timeout(TIMEOUT).unwrap();
                }
            }
            self.inner.flush()
        }
    }
    transport.writer = Box::new(PauseThirdPromptFlush {
        inner: transport.writer,
        prompts_seen: 0,
        saw_third_newline: false,
        flush_entered_tx: Some(flush_entered_tx),
        flush_release_rx: Some(flush_release_rx),
    });
    // Frame count: 1(init) + 1(new) + 3(T1) + 4(T2) + 1(T3 immediate agent chunk) = 10.
    transport.notify_after_handled_frames(10, handled_pre_flush_tx);

    let session =
        AcpSession::launch_with_transport(launch_cfg(), binding_seed(), transport, None, TIMEOUT)
            .unwrap();
    let binding = session.binding().clone();

    assert!(
        session
            .deliver(
                TurnRequest::new(&binding, "req-echo-1").unwrap(),
                "hello echo",
                TIMEOUT,
            )
            .is_accepted()
    );
    assert!(
        session
            .deliver(
                TurnRequest::new(&binding, "req-echo-2").unwrap(),
                "chunked user prompt",
                TIMEOUT,
            )
            .is_accepted()
    );

    // Turn 3: verify `[User, Assistant]` chronological order even BEFORE `flush()` returns!
    let h3 = thread::scope(|scope| {
        let starting = scope.spawn(|| {
            session.start_turn(
                TurnRequest::new(&binding, "req-noecho-3").unwrap(),
                "non-echoed prompt",
            )
        });
        flush_entered_rx.recv_timeout(TIMEOUT).unwrap();
        handled_pre_flush_rx.recv_timeout(TIMEOUT).unwrap();

        let pre_flush_snap = session.transcript_snapshot();
        assert_eq!(pre_flush_snap.entries.len(), 6);
        assert_eq!(
            pre_flush_snap.entries[4].role,
            InteractiveTranscriptRole::User
        );
        assert_eq!(pre_flush_snap.entries[4].content, "non-echoed prompt");
        assert_eq!(
            pre_flush_snap.entries[5].role,
            InteractiveTranscriptRole::Assistant
        );
        assert_eq!(pre_flush_snap.entries[5].content, "immediate reply");
        assert!(pre_flush_snap.entries[5].streaming);

        flush_release_tx.send(()).unwrap();
        starting.join().unwrap().unwrap()
    });

    finish_t3_tx.send(()).unwrap();
    assert!(session.wait_for_turn(&h3, TIMEOUT).is_accepted());

    let snap = session.transcript_snapshot();
    assert_eq!(snap.entries.len(), 6, "zero duplicate User entries");
    let summary: Vec<(InteractiveTranscriptRole, &str, bool)> = snap
        .entries
        .iter()
        .map(|e| (e.role, e.content.as_str(), e.streaming))
        .collect();
    assert_eq!(
        summary,
        vec![
            (InteractiveTranscriptRole::User, "hello echo", false),
            (InteractiveTranscriptRole::Assistant, "reply one", false),
            (
                InteractiveTranscriptRole::User,
                "chunked user prompt",
                false
            ),
            (InteractiveTranscriptRole::Assistant, "reply two", false),
            (InteractiveTranscriptRole::User, "non-echoed prompt", false),
            (
                InteractiveTranscriptRole::Assistant,
                "immediate reply",
                false
            ),
        ]
    );
    assert_eq!(snap.entries[0].message_id.as_deref(), Some("usr-echo-1"));
    assert!(
        matches!(
            snap.entries[0].entry_key.as_deref(),
            Some("prompt:req-echo-1" | "msg:user:usr-echo-1")
        ),
        "expected stable prompt key or role-scoped message key, got {:?}",
        snap.entries[0].entry_key
    );
    assert_eq!(
        snap.entries[2].entry_key.as_deref(),
        Some("prompt:req-echo-2")
    );
    assert_eq!(
        snap.entries[4].entry_key.as_deref(),
        Some("prompt:req-noecho-3")
    );

    drop(session);
    server.join();
}

#[test]
fn transcript_partial_streaming_coalesces_without_duplication_across_polls_and_separates_distinct_ids()
 {
    use std::sync::mpsc::channel;

    let (send_chunk2_tx, send_chunk2_rx) = channel();
    let (send_msg2_tx, send_msg2_rx) = channel();
    let (finish_t1_tx, finish_t1_rx) = channel();
    let (c1_done_tx, c1_done_rx) = channel();
    let (c2_done_tx, c2_done_rx) = channel();
    let (m2_done_tx, m2_done_rx) = channel();

    let (mut transport, server) = spawn_fake_server(move |s| {
        s.handle_standard_initialize();
        s.handle_standard_session_new(TEST_SESSION_ID);

        // Turn 1: two untagged chunks coalesced + one distinct messageId entry.
        let p1 = s.expect_method("session/prompt");
        s.send_update(
            TEST_SESSION_ID,
            json!({
                "sessionUpdate": "agent_message_chunk",
                "content": { "type": "text", "text": "Hello " }
            }),
            None,
        );
        send_chunk2_rx.recv_timeout(TIMEOUT).unwrap();
        s.send_update(
            TEST_SESSION_ID,
            json!({
                "sessionUpdate": "agent_message_chunk",
                "content": { "type": "text", "text": "world!" }
            }),
            None,
        );
        send_msg2_rx.recv_timeout(TIMEOUT).unwrap();
        s.send_update(
            TEST_SESSION_ID,
            json!({
                "sessionUpdate": "agent_message_chunk",
                "messageId": "msg-second",
                "content": { "type": "text", "text": "Second block" }
            }),
            None,
        );
        finish_t1_rx.recv_timeout(TIMEOUT).unwrap();
        s.send_result(&p1["id"], json!({ "stopReason": "end_turn" }));

        // Turn 2: untagged chunk must NEVER merge into Turn 1's completed entry.
        let p2 = s.expect_method("session/prompt");
        s.send_update(
            TEST_SESSION_ID,
            json!({
                "sessionUpdate": "agent_message_chunk",
                "content": { "type": "text", "text": "Fresh turn two" }
            }),
            None,
        );
        s.send_result(&p2["id"], json!({ "stopReason": "end_turn" }));
        assert!(s.read_frame().is_none());
    });
    transport.notify_after_handled_frames(3, c1_done_tx);
    transport.notify_after_handled_frames(4, c2_done_tx);
    transport.notify_after_handled_frames(5, m2_done_tx);

    let session =
        AcpSession::launch_with_transport(launch_cfg(), binding_seed(), transport, None, TIMEOUT)
            .unwrap();
    let binding = session.binding().clone();

    let h1 = session
        .start_turn(TurnRequest::new(&binding, "req-stream-1").unwrap(), "hi")
        .unwrap();
    c1_done_rx.recv_timeout(TIMEOUT).unwrap();

    let snap1a = session.transcript_snapshot();
    let snap1b = session.transcript_snapshot();
    assert_eq!(snap1a, snap1b, "repeated polls must be identical");
    assert_eq!(snap1a.entries.len(), 2);
    assert_eq!(snap1a.entries[1].content, "Hello ");
    assert!(snap1a.entries[1].streaming);

    send_chunk2_tx.send(()).unwrap();
    c2_done_rx.recv_timeout(TIMEOUT).unwrap();
    let snap2 = session.transcript_snapshot();
    assert!(snap2.revision > snap1a.revision);
    assert_eq!(snap2.entries.len(), 2);
    assert_eq!(snap2.entries[1].content, "Hello world!");
    assert!(snap2.entries[1].streaming);
    assert_eq!(snap2.entries[1].entry_key, snap1a.entries[1].entry_key);

    send_msg2_tx.send(()).unwrap();
    m2_done_rx.recv_timeout(TIMEOUT).unwrap();
    let snap3 = session.transcript_snapshot();
    assert_eq!(snap3.entries.len(), 3);
    assert_eq!(snap3.entries[2].content, "Second block");
    assert_eq!(snap3.entries[2].message_id.as_deref(), Some("msg-second"));
    assert!(snap3.entries[2].streaming);

    finish_t1_tx.send(()).unwrap();
    assert!(session.wait_for_turn(&h1, TIMEOUT).is_accepted());

    let settled = session.transcript_snapshot();
    assert!(settled.revision > snap3.revision);
    assert!(settled.entries.iter().all(|e| !e.streaming));

    // Turn 2 stays completely separate.
    assert!(
        session
            .deliver(
                TurnRequest::new(&binding, "req-stream-2").unwrap(),
                "next",
                TIMEOUT,
            )
            .is_accepted()
    );
    let after_t2 = session.transcript_snapshot();
    assert_eq!(after_t2.entries.len(), 5);
    assert_eq!(after_t2.entries[3].role, InteractiveTranscriptRole::User);
    assert_eq!(after_t2.entries[3].content, "next");
    assert_eq!(
        after_t2.entries[4].role,
        InteractiveTranscriptRole::Assistant
    );
    assert_eq!(after_t2.entries[4].content, "Fresh turn two");
    assert!(!after_t2.entries[4].streaming);

    drop(session);
    server.join();
}

#[test]
fn transcript_split_old_reply_coalesced_fresh_reply_and_session_load_replay_zero_duplication() {
    use crate::session::test_hooks::{
        arm_after_nonblocking_try_read_gate, arm_reader_before_wait_readable_gate,
    };
    use std::sync::mpsc::channel;

    for with_message_id in [true, false] {
        struct PauseSecondPrompt {
            inner: Box<dyn std::io::Write + Send>,
            prompts_seen: usize,
            ready: Option<std::sync::mpsc::Sender<()>>,
            release: std::sync::mpsc::Receiver<()>,
        }
        impl std::io::Write for PauseSecondPrompt {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                if String::from_utf8_lossy(buf).contains("\"session/prompt\"") {
                    self.prompts_seen += 1;
                    if self.prompts_seen == 2
                        && let Some(ready) = self.ready.take()
                    {
                        ready.send(()).unwrap();
                        self.release.recv_timeout(TIMEOUT).unwrap();
                    }
                }
                self.inner.write(buf)
            }
            fn flush(&mut self) -> std::io::Result<()> {
                self.inner.flush()
            }
        }

        let (ready_tx, ready_rx) = channel();
        let (allow_tx, allow_rx) = channel();
        let (prefix_sent_tx, prefix_sent_rx) = channel();

        let (mut transport, server) = spawn_fake_server(move |s| {
            s.handle_standard_initialize();
            s.handle_standard_session_new(TEST_SESSION_ID);

            // Turn 1: emits M1 part 1 ("alpha-"), then finishes Turn 1.
            let p1 = s.expect_method("session/prompt");
            let mut m1_part1 = json!({
                "sessionUpdate": "agent_message_chunk",
                "content": { "type": "text", "text": "alpha-" }
            });
            if with_message_id {
                m1_part1["messageId"] = json!("M1");
            }
            s.send_update(TEST_SESSION_ID, m1_part1, None);
            s.send_result(&p1["id"], json!({ "stopReason": "end_turn" }));

            // Wait until Turn 2 is paused strictly before writing byte 0 of Turn 2's prompt.
            ready_rx.recv_timeout(TIMEOUT).unwrap();

            // Send M1 part 2 ("omega") MINUS its final byte so it is prefix-buffered at pre-cut
            // epoch `prompt_seq == 1` (strictly before Turn 2's pre-LF cut advances to `2`).
            let mut m1_part2_update = json!({
                "sessionUpdate": "agent_message_chunk",
                "content": { "type": "text", "text": "omega" }
            });
            if with_message_id {
                m1_part2_update["messageId"] = json!("M1");
            }
            let m1_part2_line = json!({
                "jsonrpc": "2.0",
                "method": "session/update",
                "params": {
                    "sessionId": TEST_SESSION_ID,
                    "update": m1_part2_update
                }
            })
            .to_string();
            s.send_raw_bytes(&m1_part2_line.as_bytes()[..m1_part2_line.len() - 1]);
            prefix_sent_tx.send(()).unwrap();

            // Now receive Turn 2's `session/prompt` and emit BOTH the final byte + `\n` of M1
            // part 2 AND Turn 2's fresh M2 reply in ONE SINGLE COALESCED WRITE!
            let p2 = s.expect_method("session/prompt");
            let mut m2_update = json!({
                "sessionUpdate": "agent_message_chunk",
                "content": { "type": "text", "text": "fresh-reply" }
            });
            if with_message_id {
                m2_update["messageId"] = json!("M2");
            }
            let m2_line = json!({
                "jsonrpc": "2.0",
                "method": "session/update",
                "params": {
                    "sessionId": TEST_SESSION_ID,
                    "update": m2_update
                }
            })
            .to_string();
            let coalesced = format!(
                "{}\n{}\n",
                &m1_part2_line[m1_part2_line.len() - 1..],
                m2_line
            );
            s.send_raw_bytes(coalesced.as_bytes());
            s.send_result(&p2["id"], json!({ "stopReason": "end_turn" }));
            assert!(s.read_frame().is_none());
        });
        assert!(transport.is_nonblocking());
        transport.writer = Box::new(PauseSecondPrompt {
            inner: transport.writer,
            prompts_seen: 0,
            ready: Some(ready_tx),
            release: allow_rx,
        });

        let session = AcpSession::launch_with_transport(
            launch_cfg(),
            binding_seed(),
            transport,
            None,
            TIMEOUT,
        )
        .unwrap();
        let binding = session.binding().clone();

        // Turn 1 settles cleanly with "alpha-".
        assert!(
            session
                .deliver(
                    TurnRequest::new(&binding, "req-split-1").unwrap(),
                    "turn 1 prompt",
                    TIMEOUT,
                )
                .is_accepted()
        );
        let after_t1 = session.transcript_snapshot();
        assert_eq!(after_t1.entries.len(), 2);
        assert_eq!(after_t1.entries[1].content, "alpha-");

        // Turn 2: deterministically buffer M1 part 2's prefix BEFORE byte 0 of Turn 2.
        let conn = session.conn.conn_id;
        let reading_gate = arm_after_nonblocking_try_read_gate(conn, Some("omega"));
        let h2 = thread::scope(|scope| {
            let starting = scope.spawn(|| {
                session.start_turn(
                    TurnRequest::new(&binding, "req-split-2").unwrap(),
                    "turn 2 prompt",
                )
            });
            prefix_sent_rx.recv_timeout(TIMEOUT).unwrap();
            assert!(reading_gate.wait_until_paused(TIMEOUT));
            // Handled frames so far: 1(init) + 1(new) + 1(M1 part 1) + 1(p1 result) = 4.
            let parked = arm_reader_before_wait_readable_gate(conn, 4);
            reading_gate.release();
            assert!(parked.wait_until_paused(TIMEOUT));

            allow_tx.send(()).unwrap();
            let handle = starting.join().unwrap().unwrap();
            parked.release();
            handle
        });
        assert!(session.wait_for_turn(&h2, TIMEOUT).is_accepted());

        let live_snap = session.transcript_snapshot();
        assert_eq!(
            live_snap.availability,
            InteractiveTranscriptAvailability::Available,
            "with_message_id={with_message_id}"
        );
        assert_eq!(
            live_snap.entries.len(),
            4,
            "with_message_id={with_message_id}: got {:?}",
            live_snap.entries
        );
        let live_pairs: Vec<(InteractiveTranscriptRole, &str, bool)> = live_snap
            .entries
            .iter()
            .map(|e| (e.role, e.content.as_str(), e.streaming))
            .collect();
        assert_eq!(
            live_pairs,
            vec![
                (InteractiveTranscriptRole::User, "turn 1 prompt", false),
                (InteractiveTranscriptRole::Assistant, "alpha-omega", false),
                (InteractiveTranscriptRole::User, "turn 2 prompt", false),
                (InteractiveTranscriptRole::Assistant, "fresh-reply", false),
            ],
            "with_message_id={with_message_id}: M1 must stay complete in Turn 1 strictly before Turn 2 User, and M2 strictly after Turn 2 User"
        );
        if with_message_id {
            assert_eq!(live_snap.entries[1].message_id.as_deref(), Some("M1"));
            assert_eq!(live_snap.entries[3].message_id.as_deref(), Some("M2"));
        }

        drop(session);
        server.join();
    }

    // Now verify `AcpSession::resume_with_transport(..., AcpResumeMode::Load)` replaying Turn 1
    // (split M1 + thought + tool + foreign session noise) & Turn 2 produces the EXACT 4 entries
    // with ZERO duplicates, and folds any post-response `pre_bind_updates` once without duplication!
    let (load_transport, load_server) = spawn_fake_server(|s| {
        s.handle_standard_initialize();
        let load = s.expect_method("session/load");
        assert_eq!(load["params"]["sessionId"], TEST_SESSION_ID);

        // Foreign session update MUST be ignored.
        s.send_update(
            OTHER_SESSION_ID,
            json!({
                "sessionUpdate": "agent_message_chunk",
                "messageId": "FOREIGN",
                "content": { "type": "text", "text": "FOREIGN_LEAK" }
            }),
            None,
        );
        // Turn 1 replay (including thought & tool which must be filtered out).
        s.send_update(
            TEST_SESSION_ID,
            json!({
                "sessionUpdate": "user_message_chunk",
                "content": { "type": "text", "text": "turn 1 prompt" }
            }),
            None,
        );
        s.send_update(
            TEST_SESSION_ID,
            json!({
                "sessionUpdate": "agent_thought_chunk",
                "content": { "type": "text", "text": "REPLAY_SECRET_THOUGHT" }
            }),
            None,
        );
        s.send_update(
            TEST_SESSION_ID,
            json!({
                "sessionUpdate": "tool_call",
                "toolCallId": "tc-replay-1",
                "title": "Read",
                "kind": "read",
                "status": "completed"
            }),
            None,
        );
        s.send_update(
            TEST_SESSION_ID,
            json!({
                "sessionUpdate": "agent_message_chunk",
                "messageId": "M1",
                "content": { "type": "text", "text": "alpha-" }
            }),
            None,
        );
        s.send_update(
            TEST_SESSION_ID,
            json!({
                "sessionUpdate": "agent_message_chunk",
                "messageId": "M1",
                "content": { "type": "text", "text": "omega" }
            }),
            None,
        );
        // Turn 2 replay.
        s.send_update(
            TEST_SESSION_ID,
            json!({
                "sessionUpdate": "user_message_chunk",
                "content": { "type": "text", "text": "turn 2 prompt" }
            }),
            None,
        );
        s.send_update(
            TEST_SESSION_ID,
            json!({
                "sessionUpdate": "agent_message_chunk",
                "messageId": "M2",
                "content": { "type": "text", "text": "fresh-" }
            }),
            None,
        );
        // Coalesce the `session/load` result + a post-open `pre_bind_updates` continuation chunk
        // for `M2` in one burst so `pre_bind_updates` folding is exercised deterministically!
        s.send_burst(&[
            json!({
                "jsonrpc": "2.0",
                "id": load["id"],
                "result": {
                    "sessionId": TEST_SESSION_ID,
                    "configOptions": carbon_config_options(),
                }
            }),
            json!({
                "jsonrpc": "2.0",
                "method": "session/update",
                "params": {
                    "sessionId": TEST_SESSION_ID,
                    "update": {
                        "sessionUpdate": "agent_message_chunk",
                        "messageId": "M2",
                        "content": { "type": "text", "text": "reply" }
                    }
                }
            }),
        ]);
        assert!(s.read_frame().is_none());
    });

    let resume_req = AttachOrResumeRequest::new(bound_binding(TEST_SESSION_ID), TEST_SESSION_ID);
    let loaded = AcpSession::resume_with_transport(
        launch_cfg(),
        &resume_req,
        AcpResumeMode::Load,
        load_transport,
        None,
        TIMEOUT,
    )
    .unwrap();

    // Wait briefly if the post-response chunk landed after `bind_session` rather than in
    // `pre_bind_updates` (both paths fold M2 cleanly without duplication!).
    let deadline = std::time::Instant::now() + TIMEOUT;
    let load_snap = loop {
        let snap = loaded.transcript_snapshot();
        if snap.entries.len() == 4 && snap.entries[3].content == "fresh-reply" {
            break snap;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "timed out waiting for loaded replay snapshot: {snap:?}"
        );
        std::thread::sleep(Duration::from_millis(2));
    };

    assert_eq!(
        load_snap.availability,
        InteractiveTranscriptAvailability::Available
    );
    assert_eq!(load_snap.binding.as_ref(), Some(loaded.binding()));
    assert!(!load_snap.truncated);
    let load_pairs: Vec<(InteractiveTranscriptRole, &str, bool)> = load_snap
        .entries
        .iter()
        .map(|e| (e.role, e.content.as_str(), e.streaming))
        .collect();
    assert_eq!(
        load_pairs,
        vec![
            (InteractiveTranscriptRole::User, "turn 1 prompt", false),
            (InteractiveTranscriptRole::Assistant, "alpha-omega", false),
            (InteractiveTranscriptRole::User, "turn 2 prompt", false),
            (InteractiveTranscriptRole::Assistant, "fresh-reply", false),
        ]
    );
    assert_eq!(load_snap.entries[1].message_id.as_deref(), Some("M1"));
    assert_eq!(load_snap.entries[3].message_id.as_deref(), Some("M2"));
    let serialized = serde_json::to_string(&load_snap).unwrap();
    assert!(!serialized.contains("FOREIGN_LEAK"));
    assert!(!serialized.contains("REPLAY_SECRET_THOUGHT"));

    drop(loaded);
    load_server.join();
}

#[test]
fn transcript_earlier_client_request_id_placement_and_drain_cap_overflow_sets_partial() {
    use crate::session::test_hooks::arm_reader_before_wait_readable_gate;
    use std::sync::mpsc::channel;

    // Subcase A: Tier 2 — explicit `clientRequestId` matching earlier Turn 1 arrives during Turn 2
    // and stays strictly inside Turn 1 (before Turn 2's User slot).
    let (transport, server) = spawn_fake_server(|s| {
        s.handle_standard_initialize();
        s.handle_standard_session_new(TEST_SESSION_ID);

        let p1 = s.expect_method("session/prompt");
        s.send_update(
            TEST_SESSION_ID,
            json!({
                "sessionUpdate": "agent_message_chunk",
                "messageId": "t1-m1",
                "content": { "type": "text", "text": "turn1-part1" }
            }),
            Some(json!({ "clientRequestId": "req-tier2-1" })),
        );
        s.send_result(&p1["id"], json!({ "stopReason": "end_turn" }));

        let p2 = s.expect_method("session/prompt");
        // Late distinct message tagged explicitly with Turn 1's `clientRequestId` arrives after
        // Turn 2 started!
        s.send_update(
            TEST_SESSION_ID,
            json!({
                "sessionUpdate": "agent_message_chunk",
                "messageId": "t1-late-m2",
                "content": { "type": "text", "text": "turn1-late-extra" }
            }),
            Some(json!({ "clientRequestId": "req-tier2-1" })),
        );
        s.send_update(
            TEST_SESSION_ID,
            json!({
                "sessionUpdate": "agent_message_chunk",
                "messageId": "t2-m1",
                "content": { "type": "text", "text": "turn2-reply" }
            }),
            Some(json!({ "clientRequestId": "req-tier2-2" })),
        );
        s.send_result(&p2["id"], json!({ "stopReason": "end_turn" }));
        assert!(s.read_frame().is_none());
    });

    let session =
        AcpSession::launch_with_transport(launch_cfg(), binding_seed(), transport, None, TIMEOUT)
            .unwrap();
    let binding = session.binding().clone();

    assert!(
        session
            .deliver(
                TurnRequest::new(&binding, "req-tier2-1").unwrap(),
                "turn 1",
                TIMEOUT,
            )
            .is_accepted()
    );
    assert!(
        session
            .deliver(
                TurnRequest::new(&binding, "req-tier2-2").unwrap(),
                "turn 2",
                TIMEOUT,
            )
            .is_accepted()
    );
    let snap = session.transcript_snapshot();
    let pairs: Vec<(InteractiveTranscriptRole, &str)> = snap
        .entries
        .iter()
        .map(|e| (e.role, e.content.as_str()))
        .collect();
    assert_eq!(
        pairs,
        vec![
            (InteractiveTranscriptRole::User, "turn 1"),
            (InteractiveTranscriptRole::Assistant, "turn1-part1"),
            (InteractiveTranscriptRole::Assistant, "turn1-late-extra"),
            (InteractiveTranscriptRole::User, "turn 2"),
            (InteractiveTranscriptRole::Assistant, "turn2-reply"),
        ]
    );
    drop(session);
    server.join();

    // Subcase B: Pre-LF drain-cap overflow (`unprovable_prompt_order == true`) honestly marks the
    // transcript snapshot `Partial`.
    let (send_warmup_tx, send_warmup_rx) = channel();
    let (send_backlog_tx, send_backlog_rx) = channel();
    let (backlog_sent_tx, backlog_sent_rx) = channel();
    let (handled_tx, handled_rx) = channel();
    let (finish_tx, finish_rx) = channel();

    let (mut transport_ov, server_ov) = spawn_fake_server(move |s| {
        s.handle_standard_initialize();
        s.handle_standard_session_new(TEST_SESSION_ID);

        send_warmup_rx.recv_timeout(TIMEOUT).unwrap();
        s.send_update(
            TEST_SESSION_ID,
            json!({ "sessionUpdate": "usage_update", "used": 1, "size": 1000 }),
            None,
        );

        send_backlog_rx.recv_timeout(TIMEOUT).unwrap();
        s.send_update(
            TEST_SESSION_ID,
            json!({ "sessionUpdate": "usage_update", "used": 1234, "size": 1000000 }),
            None,
        );
        s.send_update(
            TEST_SESSION_ID,
            json!({
                "sessionUpdate": "agent_message_chunk",
                "messageId": "OVERFLOW-CHUNK",
                "content": { "type": "text", "text": "beyond drain cap" }
            }),
            None,
        );
        backlog_sent_tx.send(()).unwrap();

        let p = s.expect_method("session/prompt");
        finish_rx.recv_timeout(TIMEOUT).unwrap();
        s.send_result(&p["id"], json!({ "stopReason": "end_turn" }));
        assert!(s.read_frame().is_none());
    });
    transport_ov.set_epoch_limits_for_test(64, 4096);
    transport_ov.notify_after_handled_frames(5, handled_tx);

    let session_ov = AcpSession::launch_with_transport(
        launch_cfg(),
        binding_seed(),
        transport_ov,
        None,
        TIMEOUT,
    )
    .unwrap();
    let binding_ov = session_ov.binding().clone();
    let wait_gate = arm_reader_before_wait_readable_gate(session_ov.conn.conn_id, 3);
    send_warmup_tx.send(()).unwrap();
    assert!(wait_gate.wait_until_paused(TIMEOUT));

    send_backlog_tx.send(()).unwrap();
    backlog_sent_rx.recv_timeout(TIMEOUT).unwrap();

    let h = session_ov
        .start_turn(
            TurnRequest::new(&binding_ov, "req-ov-partial").unwrap(),
            "overflow prompt",
        )
        .unwrap();
    wait_gate.release();
    handled_rx.recv_timeout(TIMEOUT).unwrap();

    let snap_ov = session_ov.transcript_snapshot();
    assert_eq!(
        snap_ov.availability,
        InteractiveTranscriptAvailability::Partial,
        "overflowed pre-LF drain cap must honestly report Partial availability"
    );

    finish_tx.send(()).unwrap();
    assert!(session_ov.wait_for_turn(&h, TIMEOUT).is_accepted());
    drop(session_ov);
    server_ov.join();
}

#[test]
fn transcript_tool_first_pending_permission_cancelled_then_successor_turn_clean() {
    let (transport, server) = spawn_fake_server(|s| {
        s.handle_standard_initialize();
        s.handle_standard_session_new(TEST_SESSION_ID);

        // Turn 1: tool-first turn emits thought + tool_call + pending permission, then Stop.
        let p1 = s.expect_method("session/prompt");
        s.send_update(
            TEST_SESSION_ID,
            json!({
                "sessionUpdate": "agent_thought_chunk",
                "content": { "type": "text", "text": "PRIVATE_TOOL_PLAN" }
            }),
            None,
        );
        s.send_update(
            TEST_SESSION_ID,
            json!({
                "sessionUpdate": "tool_call",
                "toolCallId": "tc-perm-cancel",
                "title": "Run dangerous shell command",
                "kind": "execute",
                "status": "pending",
                "rawInput": { "cmd": "rm -rf /tmp/fake" }
            }),
            None,
        );
        s.send_permission_request(
            json!("perm-cancel-1"),
            TEST_SESSION_ID,
            "tc-perm-cancel",
            standard_permission_options(),
        );

        let cancel = s.expect_method("session/cancel");
        assert_eq!(cancel["params"]["sessionId"], TEST_SESSION_ID);
        let perm_reply = s.read_frame().expect("permission cancelled response");
        assert_eq!(perm_reply["id"], "perm-cancel-1");
        assert_eq!(perm_reply["result"]["outcome"]["outcome"], "cancelled");

        s.send_result(&p1["id"], json!({ "stopReason": "cancelled" }));

        // Queued successor Turn 2: clean visible reply.
        let p2 = s.expect_method("session/prompt");
        s.send_update(
            TEST_SESSION_ID,
            json!({
                "sessionUpdate": "agent_message_chunk",
                "messageId": "msg-turn2-clean",
                "content": { "type": "text", "text": "Here is the safe explanation." }
            }),
            None,
        );
        s.send_result(&p2["id"], json!({ "stopReason": "end_turn" }));
        assert!(s.read_frame().is_none());
    });

    let session =
        AcpSession::launch_with_transport(launch_cfg(), binding_seed(), transport, None, TIMEOUT)
            .unwrap();
    let binding = session.binding().clone();

    let h1 = session
        .start_turn(
            TurnRequest::new(&binding, "req-tool-stop-1").unwrap(),
            "run dangerous command",
        )
        .unwrap();
    let _perm = session
        .wait_for_pending_permission(TIMEOUT)
        .expect("pending permission");
    let target = session
        .active_interrupt_target()
        .expect("confirmed pre-TTFT interrupt target");
    assert_eq!(
        target,
        ActiveInterruptTarget::InFlightRequestId("req-tool-stop-1".to_owned())
    );
    assert_eq!(
        session.interrupt_target(&binding, &target, TIMEOUT),
        TurnDeliveryOutcome::Accepted { turn_id: None }
    );
    assert!(session.wait_for_turn(&h1, TIMEOUT).is_accepted());

    let after_cancel = session.transcript_snapshot();
    assert_eq!(after_cancel.entries.len(), 1);
    assert_eq!(
        after_cancel.entries[0].role,
        InteractiveTranscriptRole::User
    );
    assert_eq!(after_cancel.entries[0].content, "run dangerous command");
    let cancel_json = serde_json::to_string(&after_cancel).unwrap();
    assert!(!cancel_json.contains("PRIVATE_TOOL_PLAN"));
    assert!(!cancel_json.contains("tc-perm-cancel"));
    assert!(!cancel_json.contains("rm -rf"));

    // Queued successor Turn 2.
    assert_eq!(
        session.deliver(
            TurnRequest::new(&binding, "req-tool-stop-2").unwrap(),
            "explain safely instead",
            TIMEOUT,
        ),
        TurnDeliveryOutcome::Accepted {
            turn_id: Some("msg-turn2-clean".to_owned()),
        }
    );

    let after_t2 = session.transcript_snapshot();
    assert_eq!(after_t2.entries.len(), 3);
    assert_eq!(after_t2.entries[1].role, InteractiveTranscriptRole::User);
    assert_eq!(after_t2.entries[1].content, "explain safely instead");
    assert_eq!(
        after_t2.entries[2].role,
        InteractiveTranscriptRole::Assistant
    );
    assert_eq!(after_t2.entries[2].content, "Here is the safe explanation.");
    assert!(!after_t2.entries[2].streaming);

    drop(session);
    server.join();
}

#[test]
fn transcript_zero_byte_write_failure_and_pre_exec_error_rollback_leave_zero_phantom_entries() {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::mpsc::channel;

    // Subcase A: Zero-byte write failure (`!partial_bytes_written`) drops uncommitted slot cleanly.
    struct FailOnceOnPromptZeroBytes {
        inner: Box<dyn std::io::Write + Send>,
        fail_next_prompt: Arc<AtomicBool>,
    }
    impl std::io::Write for FailOnceOnPromptZeroBytes {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            if String::from_utf8_lossy(buf).contains("\"session/prompt\"")
                && self.fail_next_prompt.swap(false, Ordering::AcqRel)
            {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::WouldBlock,
                    "simulated zero-byte write failure",
                ));
            }
            self.inner.write(buf)
        }
        fn flush(&mut self) -> std::io::Result<()> {
            self.inner.flush()
        }
    }

    let fail_once = Arc::new(AtomicBool::new(true));
    let (flush_entered_tx, flush_entered_rx) = channel();
    let (flush_release_tx, flush_release_rx) = channel();

    let (mut transport, server) = spawn_fake_server(move |s| {
        s.handle_standard_initialize();
        s.handle_standard_session_new(TEST_SESSION_ID);

        // Prompt 1 (Subcase B): pre-exec JSON-RPC error after flush -> must drop committed local
        // User slot cleanly.
        let p1 = s.expect_method("session/prompt");
        assert_eq!(p1["params"]["prompt"][0]["text"], "rejected after flush");
        s.send_error(
            &p1["id"],
            ERR_INVALID_PARAMS,
            "pre-execution invalid params",
        );

        // Prompt 2 (Subcase C): pre-exec JSON-RPC error racing BEFORE flush() returns!
        let p2 = s.expect_method("session/prompt");
        assert_eq!(p2["params"]["prompt"][0]["text"], "rejected before flush");
        s.send_error(
            &p2["id"],
            ERR_SESSION_NOT_FOUND,
            "pre-execution error before flush returns",
        );

        // Prompt 3: healthy turn succeeds cleanly with zero prior phantoms.
        let p3 = s.expect_method("session/prompt");
        s.send_update(
            TEST_SESSION_ID,
            json!({
                "sessionUpdate": "agent_message_chunk",
                "messageId": "msg-healthy",
                "content": { "type": "text", "text": "healthy reply" }
            }),
            None,
        );
        s.send_result(&p3["id"], json!({ "stopReason": "end_turn" }));
        assert!(s.read_frame().is_none());
    });

    struct PauseSecondSentPromptFlush {
        inner: Box<dyn std::io::Write + Send>,
        sent_prompts: usize,
        saw_second_newline: bool,
        flush_entered_tx: Option<std::sync::mpsc::Sender<()>>,
        flush_release_rx: Option<std::sync::mpsc::Receiver<()>>,
    }
    impl std::io::Write for PauseSecondSentPromptFlush {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            let n = self.inner.write(buf)?;
            if String::from_utf8_lossy(&buf[..n]).contains("\"session/prompt\"") {
                self.sent_prompts += 1;
            }
            if self.sent_prompts == 2 && buf[..n].contains(&b'\n') {
                self.saw_second_newline = true;
            }
            Ok(n)
        }
        fn flush(&mut self) -> std::io::Result<()> {
            if self.saw_second_newline
                && let Some(tx) = self.flush_entered_tx.take()
            {
                tx.send(()).unwrap();
                if let Some(rx) = self.flush_release_rx.take() {
                    rx.recv_timeout(TIMEOUT).unwrap();
                }
            }
            self.inner.flush()
        }
    }

    let inner_writer = Box::new(PauseSecondSentPromptFlush {
        inner: transport.writer,
        sent_prompts: 0,
        saw_second_newline: false,
        flush_entered_tx: Some(flush_entered_tx),
        flush_release_rx: Some(flush_release_rx),
    });
    transport.writer = Box::new(FailOnceOnPromptZeroBytes {
        inner: inner_writer,
        fail_next_prompt: Arc::clone(&fail_once),
    });

    let session =
        AcpSession::launch_with_transport(launch_cfg(), binding_seed(), transport, None, TIMEOUT)
            .unwrap();
    let binding = session.binding().clone();

    // Subcase A: zero-byte write failure -> Rejected, zero phantom entry, revision stays 0.
    let err_zero = session.start_turn(
        TurnRequest::new(&binding, "req-zero-byte").unwrap(),
        "phantom zero byte",
    );
    assert!(matches!(
        err_zero,
        Err(TurnDeliveryOutcome::Rejected { .. })
    ));
    let snap_a = session.transcript_snapshot();
    assert!(snap_a.entries.is_empty());
    assert_eq!(snap_a.revision, 0);
    assert!(!snap_a.truncated);

    // Subcase B: pre-execution JSON-RPC error after flush -> Rejected, zero phantom entry.
    let res_b = session.deliver(
        TurnRequest::new(&binding, "req-preexec-after").unwrap(),
        "rejected after flush",
        TIMEOUT,
    );
    assert!(res_b.is_rejected(), "expected Rejected, got {res_b:?}");
    let snap_b = session.transcript_snapshot();
    assert!(
        snap_b.entries.is_empty(),
        "pre-exec error must drop local User slot: {snap_b:?}"
    );

    // Subcase C: pre-execution JSON-RPC error arriving BEFORE flush() returns -> still zero
    // phantom entry even after start_turn finishes flush!
    let h_c = thread::scope(|scope| {
        let starting = scope.spawn(|| {
            session.start_turn(
                TurnRequest::new(&binding, "req-preexec-before").unwrap(),
                "rejected before flush",
            )
        });
        flush_entered_rx.recv_timeout(TIMEOUT).unwrap();
        let deadline = std::time::Instant::now() + TIMEOUT;
        loop {
            {
                let guard = session.conn.state.0.lock().unwrap();
                if guard.completed_prompts.len() >= 2 {
                    break;
                }
            }
            assert!(std::time::Instant::now() < deadline);
            std::thread::sleep(Duration::from_millis(2));
        }
        flush_release_tx.send(()).unwrap();
        starting.join().unwrap().unwrap()
    });
    assert!(session.wait_for_turn(&h_c, TIMEOUT).is_rejected());
    let snap_c = session.transcript_snapshot();
    assert!(
        snap_c.entries.is_empty(),
        "pre-exec error before flush must not resurrect phantom User slot: {snap_c:?}"
    );

    // Follow-up healthy turn appears cleanly with only its 2 entries.
    assert!(
        session
            .deliver(
                TurnRequest::new(&binding, "req-healthy-after-rollbacks").unwrap(),
                "real question",
                TIMEOUT,
            )
            .is_accepted()
    );
    let snap_final = session.transcript_snapshot();
    assert_eq!(snap_final.entries.len(), 2);
    assert_eq!(snap_final.entries[0].content, "real question");
    assert_eq!(snap_final.entries[1].content, "healthy reply");

    drop(session);
    server.join();
}

#[test]
fn transcript_bounded_retention_entry_count_total_bytes_and_multibyte_utf8_clipping() {
    // Case 1: Entry-count FIFO eviction (`max_entries = 2`).
    let (mut t_count, s_count) = spawn_fake_server(|s| {
        s.handle_standard_initialize();
        s.handle_standard_session_new(TEST_SESSION_ID);
        for idx in 1..=2 {
            let p = s.expect_method("session/prompt");
            s.send_update(
                TEST_SESSION_ID,
                json!({
                    "sessionUpdate": "agent_message_chunk",
                    "messageId": format!("m-{idx}"),
                    "content": { "type": "text", "text": format!("reply-{idx}") }
                }),
                None,
            );
            s.send_result(&p["id"], json!({ "stopReason": "end_turn" }));
        }
        assert!(s.read_frame().is_none());
    });
    t_count.set_transcript_limits_for_test(2, 1024, 64 * 1024);
    let sess_count =
        AcpSession::launch_with_transport(launch_cfg(), binding_seed(), t_count, None, TIMEOUT)
            .unwrap();
    let b_count = sess_count.binding().clone();
    assert!(
        sess_count
            .deliver(
                TurnRequest::new(&b_count, "req-c1").unwrap(),
                "prompt-1",
                TIMEOUT,
            )
            .is_accepted()
    );
    assert!(!sess_count.transcript_snapshot().truncated);
    assert!(
        sess_count
            .deliver(
                TurnRequest::new(&b_count, "req-c2").unwrap(),
                "prompt-2",
                TIMEOUT,
            )
            .is_accepted()
    );
    let snap_count = sess_count.transcript_snapshot();
    assert!(snap_count.truncated);
    assert_eq!(snap_count.entries.len(), 2);
    assert_eq!(snap_count.entries[0].content, "prompt-2");
    assert_eq!(snap_count.entries[1].content, "reply-2");
    drop(sess_count);
    s_count.join();

    // Case 2: Total-bytes FIFO eviction (`max_total_bytes = 20`).
    let (mut t_bytes, s_bytes) = spawn_fake_server(|s| {
        s.handle_standard_initialize();
        s.handle_standard_session_new(TEST_SESSION_ID);
        for idx in 1..=2 {
            let p = s.expect_method("session/prompt");
            s.send_update(
                TEST_SESSION_ID,
                json!({
                    "sessionUpdate": "agent_message_chunk",
                    "messageId": format!("mb-{idx}"),
                    "content": { "type": "text", "text": format!("123456789{idx}") }
                }),
                None,
            );
            s.send_result(&p["id"], json!({ "stopReason": "end_turn" }));
        }
        assert!(s.read_frame().is_none());
    });
    t_bytes.set_transcript_limits_for_test(16, 64, 20);
    let sess_bytes =
        AcpSession::launch_with_transport(launch_cfg(), binding_seed(), t_bytes, None, TIMEOUT)
            .unwrap();
    let b_bytes = sess_bytes.binding().clone();
    assert!(
        sess_bytes
            .deliver(
                TurnRequest::new(&b_bytes, "req-b1").unwrap(),
                "aaaaaaaaaa", // 10 bytes
                TIMEOUT,
            )
            .is_accepted()
    );
    assert!(!sess_bytes.transcript_snapshot().truncated);
    assert!(
        sess_bytes
            .deliver(
                TurnRequest::new(&b_bytes, "req-b2").unwrap(),
                "bbbbbbbbbb", // 10 bytes -> pushes total to 30, then 40 -> FIFO evicts oldest!
                TIMEOUT,
            )
            .is_accepted()
    );
    let snap_bytes = sess_bytes.transcript_snapshot();
    assert!(snap_bytes.truncated);
    let total_len: usize = snap_bytes.entries.iter().map(|e| e.content.len()).sum();
    assert!(total_len <= 20);
    assert_eq!(snap_bytes.entries.len(), 2);
    assert_eq!(snap_bytes.entries[0].content, "bbbbbbbbbb");
    assert_eq!(snap_bytes.entries[1].content, "1234567892");
    drop(sess_bytes);
    s_bytes.join();

    // Case 3: Multi-byte UTF-8 entry clipping (`max_entry_bytes = 5`) — zero panics, valid UTF-8,
    // latches `truncated = true`.
    let (mut t_utf8, s_utf8) = spawn_fake_server(|s| {
        s.handle_standard_initialize();
        s.handle_standard_session_new(TEST_SESSION_ID);
        let p = s.expect_method("session/prompt");
        // Streaming chunks split across a 4-byte emoji ('🦀' = 4 bytes) past the 5-byte cap.
        s.send_update(
            TEST_SESSION_ID,
            json!({
                "sessionUpdate": "agent_message_chunk",
                "messageId": "m-utf8",
                "content": { "type": "text", "text": "ab" }
            }),
            None,
        );
        s.send_update(
            TEST_SESSION_ID,
            json!({
                "sessionUpdate": "agent_message_chunk",
                "messageId": "m-utf8",
                "content": { "type": "text", "text": "🦀!" }
            }),
            None,
        );
        s.send_result(&p["id"], json!({ "stopReason": "end_turn" }));
        assert!(s.read_frame().is_none());
    });
    t_utf8.set_transcript_limits_for_test(16, 5, 1024);
    let sess_utf8 =
        AcpSession::launch_with_transport(launch_cfg(), binding_seed(), t_utf8, None, TIMEOUT)
            .unwrap();
    let b_utf8 = sess_utf8.binding().clone();
    assert!(
        sess_utf8
            .deliver(
                TurnRequest::new(&b_utf8, "req-utf8").unwrap(),
                "hi 🦀!", // 3 + 4 + 1 = 8 bytes -> clipped to "hi " (3 bytes) on char boundary!
                TIMEOUT,
            )
            .is_accepted()
    );
    let snap_utf8 = sess_utf8.transcript_snapshot();
    assert!(snap_utf8.truncated);
    assert_eq!(snap_utf8.entries.len(), 2);
    assert_eq!(snap_utf8.entries[0].content, "hi ");
    assert_eq!(snap_utf8.entries[1].content, "ab");
    drop(sess_utf8);
    s_utf8.join();
}

#[test]
fn transcript_honest_partial_on_resume_and_unavailable_on_fence_error_closed_and_unbound() {
    // 1. Unbound `SessionState` -> Unavailable("source_not_available") with `binding == None`.
    let unbound = crate::session::SessionState::new_for_test().transcript_snapshot(false, true);
    assert_eq!(
        unbound.availability,
        InteractiveTranscriptAvailability::Unavailable
    );
    assert_eq!(
        unbound.unavailable_reason.as_deref(),
        Some("source_not_available")
    );
    assert_eq!(unbound.binding, None);
    assert!(unbound.entries.is_empty());

    // 2. Non-replaying `AcpResumeMode::Resume` -> honest `Partial` initially AND after new turns!
    let (t_resume, s_resume) = spawn_fake_server(|s| {
        s.handle_standard_initialize();
        let res = s.expect_method("session/resume");
        assert_eq!(res["params"]["sessionId"], TEST_SESSION_ID);
        s.send_result(
            &res["id"],
            json!({
                "sessionId": TEST_SESSION_ID,
                "configOptions": carbon_config_options(),
            }),
        );
        let p = s.expect_method("session/prompt");
        s.send_update(
            TEST_SESSION_ID,
            json!({
                "sessionUpdate": "agent_message_chunk",
                "messageId": "post-resume-m1",
                "content": { "type": "text", "text": "post-resume reply" }
            }),
            None,
        );
        s.send_result(&p["id"], json!({ "stopReason": "end_turn" }));
        let close = s.expect_method("session/close");
        s.send_result(&close["id"], json!({}));
        assert!(s.read_frame().is_none());
    });
    let resume_req = AttachOrResumeRequest::new(bound_binding(TEST_SESSION_ID), TEST_SESSION_ID);
    let resumed = AcpSession::resume_with_transport(
        launch_cfg(),
        &resume_req,
        AcpResumeMode::Resume,
        t_resume,
        None,
        TIMEOUT,
    )
    .unwrap();
    let b_resumed = resumed.binding().clone();
    let init_partial = resumed.transcript_snapshot();
    assert_eq!(
        init_partial.availability,
        InteractiveTranscriptAvailability::Partial
    );
    assert_eq!(init_partial.binding.as_ref(), Some(&b_resumed));
    assert!(init_partial.entries.is_empty());

    assert!(
        resumed
            .deliver(
                TurnRequest::new(&b_resumed, "req-post-resume").unwrap(),
                "continue",
                TIMEOUT,
            )
            .is_accepted()
    );
    let after_resume_turn = resumed.transcript_snapshot();
    assert_eq!(
        after_resume_turn.availability,
        InteractiveTranscriptAvailability::Partial
    );
    assert_eq!(after_resume_turn.entries.len(), 2);
    assert_eq!(after_resume_turn.entries[0].content, "continue");
    assert_eq!(after_resume_turn.entries[1].content, "post-resume reply");

    // 3. Closed session -> honest `Unavailable("source_not_available")` with binding.
    resumed.close_session(TIMEOUT).unwrap();
    let after_close = resumed.transcript_snapshot();
    assert_eq!(
        after_close.availability,
        InteractiveTranscriptAvailability::Unavailable
    );
    assert_eq!(
        after_close.unavailable_reason.as_deref(),
        Some("source_not_available")
    );
    assert_eq!(after_close.binding.as_ref(), Some(&b_resumed));
    assert!(after_close.entries.is_empty());
    drop(resumed);
    s_resume.join();

    // 4. `protocol_integrity_fence` -> honest `Unavailable("protocol_integrity_fenced")`.
    let (send_corrupt_tx, send_corrupt_rx) = std::sync::mpsc::channel();
    let (corrupt_done_tx, corrupt_done_rx) = std::sync::mpsc::channel();
    let (mut t_fence, s_fence) = spawn_fake_server(move |s| {
        s.handle_standard_initialize();
        s.handle_standard_session_new(TEST_SESSION_ID);
        send_corrupt_rx.recv_timeout(TIMEOUT).unwrap();
        // Send corrupt `session/update` (missing `sessionUpdate` field) on the bound session.
        s.send_json(&json!({
            "jsonrpc": "2.0",
            "method": "session/update",
            "params": {
                "sessionId": TEST_SESSION_ID,
                "update": { "broken": true }
            }
        }));
        assert!(s.read_frame().is_none());
    });
    t_fence.notify_after_handled_frames(3, corrupt_done_tx);
    let sess_fence =
        AcpSession::launch_with_transport(launch_cfg(), binding_seed(), t_fence, None, TIMEOUT)
            .unwrap();
    send_corrupt_tx.send(()).unwrap();
    corrupt_done_rx.recv_timeout(TIMEOUT).unwrap();
    let fenced_snap = sess_fence.transcript_snapshot();
    assert_eq!(
        fenced_snap.availability,
        InteractiveTranscriptAvailability::Unavailable
    );
    assert_eq!(
        fenced_snap.unavailable_reason.as_deref(),
        Some("protocol_integrity_fenced")
    );
    assert_eq!(fenced_snap.binding.as_ref(), Some(sess_fence.binding()));
    assert!(fenced_snap.entries.is_empty());
    drop(sess_fence);
    s_fence.join();

    // 5. Transport/frame error (`reader_closed && reader_error.is_some()`) ->
    //    honest `Unavailable("unstable_or_unreadable")`.
    let (send_bad_frame_tx, send_bad_frame_rx) = std::sync::mpsc::channel();
    let (t_err, s_err) = spawn_fake_server(move |s| {
        s.handle_standard_initialize();
        s.handle_standard_session_new(TEST_SESSION_ID);
        send_bad_frame_rx.recv_timeout(TIMEOUT).unwrap();
        s.send_raw("not-valid-json-at-all");
        assert!(s.read_frame().is_none());
    });
    let sess_err =
        AcpSession::launch_with_transport(launch_cfg(), binding_seed(), t_err, None, TIMEOUT)
            .unwrap();
    send_bad_frame_tx.send(()).unwrap();
    let deadline = std::time::Instant::now() + TIMEOUT;
    let err_snap = loop {
        let snap = sess_err.transcript_snapshot();
        if snap.availability == InteractiveTranscriptAvailability::Unavailable {
            break snap;
        }
        assert!(std::time::Instant::now() < deadline);
        std::thread::sleep(Duration::from_millis(2));
    };
    assert_eq!(
        err_snap.unavailable_reason.as_deref(),
        Some("unstable_or_unreadable")
    );
    assert_eq!(err_snap.binding.as_ref(), Some(sess_err.binding()));
    assert!(err_snap.entries.is_empty());
    drop(sess_err);
    s_err.join();

    // 6. Clean EOF / exited session -> honest `Unavailable("source_not_available")`.
    let (send_eof_tx, send_eof_rx) = std::sync::mpsc::channel();
    let (t_eof, s_eof) = spawn_fake_server(move |s| {
        s.handle_standard_initialize();
        s.handle_standard_session_new(TEST_SESSION_ID);
        send_eof_rx.recv_timeout(TIMEOUT).unwrap();
        s.close_stdout();
    });
    let sess_eof =
        AcpSession::launch_with_transport(launch_cfg(), binding_seed(), t_eof, None, TIMEOUT)
            .unwrap();
    send_eof_tx.send(()).unwrap();
    let deadline = std::time::Instant::now() + TIMEOUT;
    let eof_snap = loop {
        let snap = sess_eof.transcript_snapshot();
        if snap.availability == InteractiveTranscriptAvailability::Unavailable {
            break snap;
        }
        assert!(std::time::Instant::now() < deadline);
        std::thread::sleep(Duration::from_millis(2));
    };
    assert_eq!(
        eof_snap.unavailable_reason.as_deref(),
        Some("source_not_available")
    );
    assert_eq!(eof_snap.binding.as_ref(), Some(sess_eof.binding()));
    drop(sess_eof);
    s_eof.join();
}

#[test]
fn transcript_visible_assistant_text_never_clears_outcome_unknown_or_s5_permission_fence() {
    // Subcase A: Visible assistant reply before unconfirmed EOF NEVER clears OutcomeUnknown.
    let (t_eof, s_eof) = spawn_fake_server(|s| {
        s.handle_standard_initialize();
        s.handle_standard_session_new(TEST_SESSION_ID);

        let _p = s.expect_method("session/prompt");
        s.send_update(
            TEST_SESSION_ID,
            json!({
                "sessionUpdate": "agent_message_chunk",
                "messageId": "msg-before-eof",
                "content": { "type": "text", "text": "Looks totally complete!" }
            }),
            None,
        );
        // Close stdout without sending `session/prompt` result!
        s.close_stdout();
    });
    let sess_eof =
        AcpSession::launch_with_transport(launch_cfg(), binding_seed(), t_eof, None, TIMEOUT)
            .unwrap();
    let b_eof = sess_eof.binding().clone();
    let outcome_eof = sess_eof.deliver(
        TurnRequest::new(&b_eof, "req-eof-proof").unwrap(),
        "say complete",
        TIMEOUT,
    );
    assert!(
        outcome_eof.is_outcome_unknown(),
        "visible text must NEVER clear OutcomeUnknown on EOF: {outcome_eof:?}"
    );
    drop(sess_eof);
    s_eof.join();

    // Subcase B: Visible assistant reply before pre-exec error code NEVER clears unconfirmed
    // delivery fence, even while transcript honestly displays the visible text!
    let (t_fence, s_fence) = spawn_fake_server(|s| {
        s.handle_standard_initialize();
        s.handle_standard_session_new(TEST_SESSION_ID);

        let p = s.expect_method("session/prompt");
        s.send_update(
            TEST_SESSION_ID,
            json!({
                "sessionUpdate": "agent_message_chunk",
                "messageId": "msg-before-err",
                "content": { "type": "text", "text": "Visible answer before error" }
            }),
            None,
        );
        s.send_error(&p["id"], ERR_INVALID_PARAMS, "late invalid params");
        assert!(s.read_frame().is_none());
    });
    let sess_fence =
        AcpSession::launch_with_transport(launch_cfg(), binding_seed(), t_fence, None, TIMEOUT)
            .unwrap();
    let b_fence = sess_fence.binding().clone();
    let outcome_fence = sess_fence.deliver(
        TurnRequest::new(&b_fence, "req-fence-proof").unwrap(),
        "trigger error after text",
        TIMEOUT,
    );
    assert!(
        outcome_fence.is_outcome_unknown(),
        "visible text must NEVER turn post-evidence error into Accepted/Rejected: {outcome_fence:?}"
    );
    assert_eq!(
        sess_fence.observe(&b_fence, TIMEOUT),
        Ok(AdapterReadiness::Busy),
        "unconfirmed fence must remain Busy"
    );
    let snap = sess_fence.transcript_snapshot();
    assert_eq!(
        snap.availability,
        InteractiveTranscriptAvailability::Available
    );
    assert_eq!(snap.entries.len(), 2);
    assert_eq!(snap.entries[1].content, "Visible answer before error");
    assert!(!snap.entries[1].streaming);
    // Fence must still block follow-up prompts locally.
    assert!(
        sess_fence
            .start_turn(
                TurnRequest::new(&b_fence, "req-blocked-by-fence").unwrap(),
                "blocked",
            )
            .is_err()
    );
    let rec = s_fence.recorder.clone();
    drop(sess_fence);
    s_fence.join();
    assert_eq!(rec.prompt_count(), 1);

    // Subcase C: Visible assistant text during an S5 pre-publication cancel fence NEVER clears
    // the S5 permission uncertainty fence.
    use crate::session::test_hooks::arm_before_publish_io_epoch_gate;
    let (cancel_sent_tx, cancel_sent_rx) = std::sync::mpsc::channel();
    let (t_s5, s_s5) = spawn_fake_server(move |s| {
        s.disable_permission_publish_sync();
        s.handle_standard_initialize();
        s.handle_standard_session_new(TEST_SESSION_ID);

        let p = s.expect_method("session/prompt");
        s.send_update(
            TEST_SESSION_ID,
            json!({
                "sessionUpdate": "agent_message_chunk",
                "messageId": "msg-s5-visible",
                "content": { "type": "text", "text": "Running tool now..." }
            }),
            None,
        );
        s.send_permission_request(
            json!("perm-s5-1"),
            TEST_SESSION_ID,
            "tc-s5-1",
            standard_permission_options(),
        );
        let _perm_resp = s.read_frame().expect("permission response");
        // Emit visible text + Cancelled while WriterLease is paused strictly before `io_epoch`
        // publication cut `P` (WERP schedule -> latches S5 uncertain permission fence).
        s.send_update(
            TEST_SESSION_ID,
            json!({
                "sessionUpdate": "agent_message_chunk",
                "messageId": "msg-s5-visible",
                "content": { "type": "text", "text": " done!" }
            }),
            None,
        );
        s.send_result(&p["id"], json!({ "stopReason": "cancelled" }));
        cancel_sent_tx.send(()).unwrap();
        assert!(s.read_frame().is_none());
    });
    let sess_s5 =
        AcpSession::launch_with_transport(launch_cfg(), binding_seed(), t_s5, None, TIMEOUT)
            .unwrap();
    let b_s5 = sess_s5.binding().clone();
    let h_s5 = sess_s5
        .start_turn(
            TurnRequest::new(&b_s5, "req-s5-proof").unwrap(),
            "run s5 tool",
        )
        .unwrap();
    let perm_req = sess_s5
        .wait_for_pending_permission(TIMEOUT)
        .expect("pending s5 permission");
    let perm_resp = PendingPermission::new(perm_req.clone())
        .unwrap()
        .decide(&perm_req, PermissionDecision::AllowOnce)
        .unwrap();

    let pub_gate = arm_before_publish_io_epoch_gate(sess_s5.conn.conn_id);
    let resp_outcome = thread::scope(|scope| {
        let responding = scope.spawn(|| sess_s5.respond(perm_resp, TIMEOUT));
        assert!(pub_gate.wait_until_paused(TIMEOUT));
        cancel_sent_rx.recv_timeout(TIMEOUT).unwrap();
        pub_gate.release();
        responding.join().unwrap()
    });
    assert!(
        resp_outcome.is_outcome_unknown(),
        "S5 pre-publication cancel must return OutcomeUnknown despite visible assistant text: {resp_outcome:?}"
    );
    assert!(sess_s5.wait_for_turn(&h_s5, TIMEOUT).is_accepted());
    assert_eq!(
        sess_s5.observe(&b_s5, TIMEOUT),
        Ok(AdapterReadiness::Busy),
        "S5 uncertainty fence must stay Busy despite visible assistant text"
    );
    assert!(
        sess_s5
            .start_turn(
                TurnRequest::new(&b_s5, "req-s5-blocked").unwrap(),
                "blocked by s5",
            )
            .is_err()
    );
    // Transcript still accurately reflects the visible assistant text without clearing the fence.
    let s5_snap = sess_s5.transcript_snapshot();
    assert_eq!(s5_snap.entries.len(), 2);
    assert_eq!(s5_snap.entries[1].content, "Running tool now... done!");
    assert!(!s5_snap.entries[1].streaming);

    drop(sess_s5);
    s_s5.join();
}

#[test]
fn jarvis_783_timeout_then_untagged_echo() {
    let (go_tx, go_rx) = std::sync::mpsc::channel();
    let (done_tx, done_rx) = std::sync::mpsc::channel();
    let (mut t, server) = spawn_fake_server(move |s| {
        s.handle_standard_initialize();
        s.handle_standard_session_new(TEST_SESSION_ID);
        let p = s.expect_method("session/prompt");
        go_rx.recv_timeout(TIMEOUT).unwrap();
        s.send_update(
            TEST_SESSION_ID,
            json!({"sessionUpdate":"user_message_chunk","content":{"type":"text","text":"the question"}}),
            None,
        );
        s.send_update(
            TEST_SESSION_ID,
            json!({"sessionUpdate":"agent_message_chunk","content":{"type":"text","text":"the answer"}}),
            None,
        );
        s.send_result(&p["id"], json!({"stopReason":"end_turn"}));
        assert!(s.read_frame().is_none());
    });
    t.notify_after_handled_frames(5, done_tx);
    let session =
        AcpSession::launch_with_transport(launch_cfg(), binding_seed(), t, None, TIMEOUT).unwrap();
    let h = session
        .start_turn(
            TurnRequest::new(session.binding(), "req-late").unwrap(),
            "the question",
        )
        .unwrap();
    assert!(
        session
            .wait_for_turn(&h, Duration::ZERO)
            .is_outcome_unknown()
    );
    go_tx.send(()).unwrap();
    done_rx.recv_timeout(TIMEOUT).unwrap();
    let snap = session.transcript_snapshot();
    let readiness = session.observe(session.binding(), TIMEOUT);
    drop(session);
    server.join();
    assert_eq!(readiness, Ok(AdapterReadiness::Busy));
    assert_eq!(
        snap.entries
            .iter()
            .map(|e| e.content.as_str())
            .collect::<Vec<_>>(),
        ["the question", "the answer"]
    );
}

#[test]
fn jarvis_783_unattributed_old_user_on_cap() {
    use crate::session::test_hooks::arm_reader_before_wait_readable_gate;
    use std::sync::mpsc::channel;
    let (send_warmup_tx, send_warmup_rx) = channel();
    let (send_backlog_tx, send_backlog_rx) = channel();
    let (backlog_sent_tx, backlog_sent_rx) = channel();
    let (handled_tx, handled_rx) = channel();
    let (finish_tx, finish_rx) = channel();

    let (mut transport_ov, server_ov) = spawn_fake_server(move |s| {
        s.handle_standard_initialize();
        s.handle_standard_session_new(TEST_SESSION_ID);

        send_warmup_rx.recv_timeout(TIMEOUT).unwrap();
        s.send_update(
            TEST_SESSION_ID,
            json!({ "sessionUpdate": "usage_update", "used": 1, "size": 1000 }),
            None,
        );

        send_backlog_rx.recv_timeout(TIMEOUT).unwrap();
        s.send_update(
            TEST_SESSION_ID,
            json!({ "sessionUpdate": "usage_update", "used": 1234, "size": 1000000 }),
            None,
        );
        s.send_update(
            TEST_SESSION_ID,
            json!({
                "sessionUpdate": "user_message_chunk",
                "messageId": "OVERFLOW-CHUNK",
                "content": { "type": "text", "text": "beyond drain cap" }
            }),
            None,
        );
        backlog_sent_tx.send(()).unwrap();

        let p = s.expect_method("session/prompt");
        finish_rx.recv_timeout(TIMEOUT).unwrap();
        s.send_result(&p["id"], json!({ "stopReason": "end_turn" }));
        assert!(s.read_frame().is_none());
    });
    transport_ov.set_epoch_limits_for_test(64, 4096);
    transport_ov.notify_after_handled_frames(5, handled_tx);

    let session_ov = AcpSession::launch_with_transport(
        launch_cfg(),
        binding_seed(),
        transport_ov,
        None,
        TIMEOUT,
    )
    .unwrap();
    let binding_ov = session_ov.binding().clone();
    let wait_gate = arm_reader_before_wait_readable_gate(session_ov.conn.conn_id, 3);
    send_warmup_tx.send(()).unwrap();
    assert!(wait_gate.wait_until_paused(TIMEOUT));

    send_backlog_tx.send(()).unwrap();
    backlog_sent_rx.recv_timeout(TIMEOUT).unwrap();

    let h = session_ov
        .start_turn(
            TurnRequest::new(&binding_ov, "req-ov-partial").unwrap(),
            "overflow prompt",
        )
        .unwrap();
    wait_gate.release();
    handled_rx.recv_timeout(TIMEOUT).unwrap();

    let snap_ov = session_ov.transcript_snapshot();
    assert_eq!(
        snap_ov.availability,
        InteractiveTranscriptAvailability::Partial,
        "overflowed pre-LF drain cap must honestly report Partial availability"
    );

    finish_tx.send(()).unwrap();
    assert!(session_ov.wait_for_turn(&h, TIMEOUT).is_accepted());
    drop(session_ov);
    server_ov.join();
    assert!(
        snap_ov
            .entries
            .iter()
            .any(|e| e.content == "overflow prompt"),
        "{:?}",
        snap_ov
    );
    assert!(
        !snap_ov
            .entries
            .iter()
            .any(|e| e.content == "beyond drain cap"
                && e.client_request_id.as_deref() == Some("req-ov-partial"))
    );
}

#[test]
fn jarvis_783r_unattributed_old_user_on_cap_and_timeout() {
    use crate::session::test_hooks::arm_reader_before_wait_readable_gate;
    use std::sync::mpsc::channel;
    let (send_warmup_tx, send_warmup_rx) = channel();
    let (send_backlog_tx, send_backlog_rx) = channel();
    let (backlog_sent_tx, backlog_sent_rx) = channel();
    let (handled_tx, handled_rx) = channel();
    let (finish_tx, finish_rx) = channel();

    let (mut transport_ov, server_ov) = spawn_fake_server(move |s| {
        s.handle_standard_initialize();
        s.handle_standard_session_new(TEST_SESSION_ID);

        send_warmup_rx.recv_timeout(TIMEOUT).unwrap();
        s.send_update(
            TEST_SESSION_ID,
            json!({ "sessionUpdate": "usage_update", "used": 1, "size": 1000 }),
            None,
        );

        send_backlog_rx.recv_timeout(TIMEOUT).unwrap();
        s.send_update(
            TEST_SESSION_ID,
            json!({ "sessionUpdate": "usage_update", "used": 1234, "size": 1000000 }),
            None,
        );
        s.send_update(
            TEST_SESSION_ID,
            json!({
                "sessionUpdate": "user_message_chunk",
                "messageId": "OVERFLOW-CHUNK",
                "content": { "type": "text", "text": "overflow" }
            }),
            None,
        );
        s.send_update(
            TEST_SESSION_ID,
            json!({
                "sessionUpdate": "user_message_chunk",
                "messageId": "OVERFLOW-CHUNK",
                "content": { "type": "text", "text": "-old" }
            }),
            None,
        );
        backlog_sent_tx.send(()).unwrap();

        let p = s.expect_method("session/prompt");
        finish_rx.recv_timeout(TIMEOUT).unwrap();
        s.send_result(&p["id"], json!({ "stopReason": "end_turn" }));
        assert!(s.read_frame().is_none());
    });
    transport_ov.set_epoch_limits_for_test(64, 4096);
    transport_ov.notify_after_handled_frames(7, handled_tx);

    let session_ov = AcpSession::launch_with_transport(
        launch_cfg(),
        binding_seed(),
        transport_ov,
        None,
        TIMEOUT,
    )
    .unwrap();
    let binding_ov = session_ov.binding().clone();
    let wait_gate = arm_reader_before_wait_readable_gate(session_ov.conn.conn_id, 3);
    send_warmup_tx.send(()).unwrap();
    assert!(wait_gate.wait_until_paused(TIMEOUT));

    send_backlog_tx.send(()).unwrap();
    backlog_sent_rx.recv_timeout(TIMEOUT).unwrap();

    let h = session_ov
        .start_turn(
            TurnRequest::new(&binding_ov, "req-ov-partial").unwrap(),
            "overflow prompt",
        )
        .unwrap();
    assert!(
        session_ov
            .wait_for_turn(&h, Duration::ZERO)
            .is_outcome_unknown()
    );
    wait_gate.release();
    finish_tx.send(()).unwrap();
    handled_rx.recv_timeout(TIMEOUT).unwrap();

    let snap_ov = session_ov.transcript_snapshot();
    drop(session_ov);
    server_ov.join();
    assert!(
        snap_ov
            .entries
            .iter()
            .any(|e| e.content == "overflow prompt"
                && e.client_request_id.as_deref() == Some("req-ov-partial")
                && e.message_id.as_deref() != Some("OVERFLOW-CHUNK")),
        "{snap_ov:?}"
    );
    assert_eq!(
        snap_ov.availability,
        InteractiveTranscriptAvailability::Partial
    );
}

#[test]
fn jarvis_783s_pre_b_two_chunks_after_b_timeout() {
    use crate::session::test_hooks::arm_reader_before_wait_readable_gate;
    use std::sync::mpsc::channel;
    let (warm_tx, warm_rx) = channel();
    let (send_tx, send_rx) = channel();
    let (sent_tx, sent_rx) = channel();
    let (handled_tx, handled_rx) = channel();
    let (finish_tx, finish_rx) = channel();
    let (mut transport, server) = spawn_fake_server(move |s| {
        s.handle_standard_initialize();
        s.handle_standard_session_new(TEST_SESSION_ID);
        let a = s.expect_method("session/prompt");
        s.send_result(&a["id"], json!({"stopReason":"end_turn"}));
        warm_rx.recv_timeout(TIMEOUT).unwrap();
        s.send_update(
            TEST_SESSION_ID,
            json!({"sessionUpdate":"usage_update","used":1,"size":1000}),
            None,
        );
        send_rx.recv_timeout(TIMEOUT).unwrap();
        for part in ["hel", "p"] {
            s.send_update(
                TEST_SESSION_ID,
                json!({"sessionUpdate":"user_message_chunk","messageId":"U",
                "content":{"type":"text","text":part}}),
                None,
            );
        }
        sent_tx.send(()).unwrap();
        let b = s.expect_method("session/prompt");
        finish_rx.recv_timeout(TIMEOUT).unwrap();
        s.send_result(&b["id"], json!({"stopReason":"end_turn"}));
        assert!(s.read_frame().is_none());
    });
    transport.notify_after_handled_frames(7, handled_tx);
    let session =
        AcpSession::launch_with_transport(launch_cfg(), binding_seed(), transport, None, TIMEOUT)
            .unwrap();
    let binding = session.binding().clone();
    let a = session
        .start_turn(TurnRequest::new(&binding, "A").unwrap(), "hello")
        .unwrap();
    assert!(session.wait_for_turn(&a, TIMEOUT).is_accepted());
    assert_eq!(session.transcript_snapshot().entries[0].content, "hello");
    let gate = arm_reader_before_wait_readable_gate(session.conn.conn_id, 4);
    warm_tx.send(()).unwrap();
    assert!(gate.wait_until_paused(TIMEOUT));
    send_tx.send(()).unwrap();
    sent_rx.recv_timeout(TIMEOUT).unwrap();
    let b = session
        .start_turn(TurnRequest::new(&binding, "B").unwrap(), "next")
        .unwrap();
    assert!(
        session
            .wait_for_turn(&b, Duration::ZERO)
            .is_outcome_unknown()
    );
    gate.release();
    finish_tx.send(()).unwrap();
    handled_rx.recv_timeout(TIMEOUT).unwrap();
    let snap = session.transcript_snapshot();
    drop(session);
    server.join();
    assert_eq!(
        snap.entries
            .iter()
            .find(|e| e.client_request_id.as_deref() == Some("A"))
            .unwrap()
            .content,
        "hello",
        "{snap:?}"
    );
    assert_eq!(
        snap.entries
            .iter()
            .find(|e| e.client_request_id.as_deref() == Some("B"))
            .unwrap()
            .content,
        "next"
    );
    assert!(
        snap.entries
            .iter()
            .any(|e| e.content == "help" && e.client_request_id.is_none())
    );
}

#[test]
fn observe_activity_distinguishes_s5_permission_hold_from_active_work_in_werp_wepr_and_post_p() {
    use crate::session::test_hooks::{
        arm_after_promote_before_wait_gate, arm_before_publish_io_epoch_gate,
        arm_reader_before_wait_readable_gate,
    };
    use ferrohost_contracts::interactive::InteractiveActivitySnapshot;

    #[derive(Clone, Copy, Debug)]
    enum S5Schedule {
        ReaderFirstWerp,
        PublicationFirstWepr,
        PostPublicationCancel,
    }

    for schedule in [
        S5Schedule::ReaderFirstWerp,
        S5Schedule::PublicationFirstWepr,
        S5Schedule::PostPublicationCancel,
    ] {
        let (e_sent_tx, e_sent_rx) = std::sync::mpsc::channel();
        let (send_cancel_tx, send_cancel_rx) = std::sync::mpsc::channel();
        let (handled_tx, handled_rx) = std::sync::mpsc::channel();

        let (mut transport, server) = spawn_fake_server(move |s| {
            s.disable_permission_publish_sync();
            s.handle_standard_initialize();
            s.handle_standard_session_new(TEST_SESSION_ID);
            let p = s.expect_method("session/prompt");
            s.send_permission_request(
                json!("P"),
                TEST_SESSION_ID,
                "T",
                standard_permission_options(),
            );
            let reply = s.read_frame().expect("permission reply P");
            assert_eq!(reply["id"], json!("P"));
            if matches!(schedule, S5Schedule::PostPublicationCancel) {
                send_cancel_rx.recv_timeout(TIMEOUT).unwrap();
            }
            s.send_result(&p["id"], json!({ "stopReason": "cancelled" }));
            e_sent_tx.send(()).unwrap();
            assert!(s.read_frame().is_none());
        });
        assert!(transport.is_nonblocking());
        // Frames: init (1), session/new (2), perm P (3), PromptResult(cancelled) (4).
        transport.notify_after_handled_frames(4, handled_tx);

        let session = AcpSession::launch_with_transport(
            launch_cfg(),
            binding_seed(),
            transport,
            None,
            TIMEOUT,
        )
        .unwrap();
        let binding = session.binding().clone();
        let wait_gate = matches!(schedule, S5Schedule::PublicationFirstWepr)
            .then(|| arm_reader_before_wait_readable_gate(session.conn.conn_id, 3));

        let h = session
            .start_turn(
                TurnRequest::new(&binding, "R-s5-activity-1").unwrap(),
                "s5 activity probe",
            )
            .unwrap();
        let req = session.wait_for_pending_permission(TIMEOUT).unwrap();
        // While the turn is genuinely active and awaiting permission, active_work is Some(true).
        assert_eq!(
            session.observe_activity(&binding, TIMEOUT),
            Ok(InteractiveActivitySnapshot {
                readiness: AdapterReadiness::Busy,
                active_work: Some(true),
            }),
            "case {schedule:?}: in-flight turn waiting on permission must report active_work=Some(true)"
        );
        if let Some(gate) = &wait_gate {
            assert!(gate.wait_until_paused(TIMEOUT));
        }

        let response = PendingPermission::new(req.clone())
            .unwrap()
            .decide(&req, PermissionDecision::AllowOnce)
            .unwrap();
        let rpc_id = RpcId::String("P".to_owned());
        let publish_gate = arm_before_publish_io_epoch_gate(session.conn.conn_id);
        let after_promote_gate = matches!(
            schedule,
            S5Schedule::PublicationFirstWepr | S5Schedule::PostPublicationCancel
        )
        .then(|| arm_after_promote_before_wait_gate(session.conn.conn_id, rpc_id.clone()));

        let outcome = thread::scope(|scope| {
            let replied = scope.spawn(|| session.respond(response, TIMEOUT));
            assert!(publish_gate.wait_until_paused(TIMEOUT));
            match schedule {
                S5Schedule::ReaderFirstWerp => {
                    e_sent_rx.recv_timeout(TIMEOUT).unwrap();
                    handled_rx.recv_timeout(TIMEOUT).unwrap();
                    publish_gate.release();
                }
                S5Schedule::PublicationFirstWepr => {
                    e_sent_rx.recv_timeout(TIMEOUT).unwrap();
                    let after_promote = after_promote_gate.as_ref().unwrap();
                    publish_gate.release();
                    assert!(after_promote.wait_until_paused(TIMEOUT));
                    wait_gate.as_ref().unwrap().release();
                    handled_rx.recv_timeout(TIMEOUT).unwrap();
                    after_promote.release();
                }
                S5Schedule::PostPublicationCancel => {
                    let after_promote = after_promote_gate.as_ref().unwrap();
                    publish_gate.release();
                    assert!(after_promote.wait_until_paused(TIMEOUT));
                    // Now publication P has finished BEFORE the server sends Cancelled.
                    send_cancel_tx.send(()).unwrap();
                    e_sent_rx.recv_timeout(TIMEOUT).unwrap();
                    handled_rx.recv_timeout(TIMEOUT).unwrap();
                    after_promote.release();
                }
            }
            replied.join().unwrap()
        });

        assert!(
            outcome.is_outcome_unknown(),
            "case {schedule:?}: expected OutcomeUnknown, got {outcome:?}"
        );
        assert!(session.wait_for_turn(&h, TIMEOUT).is_accepted());

        let expected_readiness = match schedule {
            S5Schedule::ReaderFirstWerp | S5Schedule::PublicationFirstWepr => {
                AdapterReadiness::Busy
            }
            S5Schedule::PostPublicationCancel => AdapterReadiness::ReadyIdle,
        };
        assert_eq!(
            session.observe(&binding, TIMEOUT),
            Ok(expected_readiness),
            "case {schedule:?}: observe() readiness must remain unchanged"
        );
        assert_eq!(
            session.observe_activity(&binding, TIMEOUT),
            Ok(InteractiveActivitySnapshot {
                readiness: expected_readiness,
                active_work: Some(false),
            }),
            "case {schedule:?}: settled S5 turn must report active_work=Some(false)"
        );

        if matches!(
            schedule,
            S5Schedule::ReaderFirstWerp | S5Schedule::PublicationFirstWepr
        ) {
            {
                let guard = session.conn.state.0.lock().unwrap();
                assert!(guard.uncertain_permission_fence_ids.contains(&rpc_id));
            }
            assert!(
                session
                    .start_turn(
                        TurnRequest::new(&binding, "R-s5-blocked").unwrap(),
                        "must stay blocked under S5 fence",
                    )
                    .is_err(),
                "case {schedule:?}: S5 fence must continue blocking prompt admission"
            );
        }

        drop(session);
        server.join();
    }
}

#[test]
fn observe_activity_distinguishes_pre_text_prompt_post_end_turn_tool_and_delivery_fence() {
    use ferrohost_contracts::interactive::InteractiveActivitySnapshot;

    let (p1_received_tx, p1_received_rx) = std::sync::mpsc::channel();
    let (p1_emit_tool_tx, p1_emit_tool_rx) = std::sync::mpsc::channel();
    let (p1_finish_tool_tx, p1_finish_tool_rx) = std::sync::mpsc::channel();
    let (p2_received_tx, p2_received_rx) = std::sync::mpsc::channel();
    let (p2_settle_tx, p2_settle_rx) = std::sync::mpsc::channel();
    let (tool_done_tx, tool_done_rx) = std::sync::mpsc::channel();
    let (p2_done_tx, p2_done_rx) = std::sync::mpsc::channel();

    let (mut transport, server) = spawn_fake_server(move |s| {
        s.handle_standard_initialize();
        s.handle_standard_session_new(TEST_SESSION_ID);

        // Turn 1: pause before ANY update (genuine pre-text / pre-TTFT prompt), then emit an
        // in-progress tool + premature `end_turn`, then complete the tool post-`end_turn`.
        let p1 = s.expect_method("session/prompt");
        p1_received_tx.send(()).unwrap();
        p1_emit_tool_rx.recv_timeout(TIMEOUT).unwrap();
        s.send_update(
            TEST_SESSION_ID,
            json!({
                "sessionUpdate": "tool_call",
                "toolCallId": "tool-post-end",
                "title": "Background work",
                "kind": "execute",
                "status": "in_progress"
            }),
            None,
        );
        s.send_result(&p1["id"], json!({ "stopReason": "end_turn" }));
        p1_finish_tool_rx.recv_timeout(TIMEOUT).unwrap();
        s.send_update(
            TEST_SESSION_ID,
            json!({
                "sessionUpdate": "tool_call_update",
                "toolCallId": "tool-post-end",
                "status": "completed"
            }),
            None,
        );

        // Turn 2: hold reply so wait_for_turn times out (`timed_out_prompt_rpcs` +
        // `unconfirmed_fence`), then deliver late reply so only `unconfirmed_fence` remains.
        let p2 = s.expect_method("session/prompt");
        p2_received_tx.send(()).unwrap();
        p2_settle_rx.recv_timeout(TIMEOUT).unwrap();
        s.send_result(&p2["id"], json!({ "stopReason": "end_turn" }));

        if let Some(close_req) = s.read_frame() {
            assert_eq!(close_req["method"], "session/close");
            s.send_result(&close_req["id"], json!({}));
        }
        assert!(s.read_frame().is_none());
    });
    // Frames:
    // 1: init, 2: session/new, 3: tool_call, 4: p1 end_turn, 5: tool_call_update(completed),
    // 6: p2 late end_turn.
    transport.notify_after_handled_frames(5, tool_done_tx);
    transport.notify_after_handled_frames(6, p2_done_tx);

    let session =
        AcpSession::launch_with_transport(launch_cfg(), binding_seed(), transport, None, TIMEOUT)
            .unwrap();
    let binding = session.binding().clone();

    // Idle & binding mismatch checks.
    assert_eq!(
        session.observe_activity(&binding, TIMEOUT),
        Ok(InteractiveActivitySnapshot {
            readiness: AdapterReadiness::ReadyIdle,
            active_work: Some(false),
        })
    );
    let mut wrong_binding = binding.clone();
    wrong_binding.vendor_session_id = Some("other-session".to_owned());
    assert_eq!(
        session.observe_activity(&wrong_binding, TIMEOUT),
        Ok(InteractiveActivitySnapshot {
            readiness: AdapterReadiness::Unknown,
            active_work: Some(false),
        })
    );

    // 1. Genuine pre-text (pre-TTFT) prompt -> Busy + active_work: Some(true).
    let h1 = session
        .start_turn(
            TurnRequest::new(&binding, "req-pre-text-1").unwrap(),
            "pre-text work",
        )
        .unwrap();
    p1_received_rx.recv_timeout(TIMEOUT).unwrap();
    assert_eq!(
        session.observe(&binding, TIMEOUT),
        Ok(AdapterReadiness::Busy)
    );
    assert_eq!(
        session.observe_activity(&binding, TIMEOUT),
        Ok(InteractiveActivitySnapshot {
            readiness: AdapterReadiness::Busy,
            active_work: Some(true),
        })
    );

    // 2. Post-`end_turn` active tool (`active_prompt == None`, `!active_tools.is_empty()`) ->
    //    Busy + active_work: Some(true), then ReadyIdle + active_work: Some(false) once terminal.
    p1_emit_tool_tx.send(()).unwrap();
    assert!(session.wait_for_turn(&h1, TIMEOUT).is_accepted());
    {
        let guard = session.conn.state.0.lock().unwrap();
        let tracker = guard.tracker.as_ref().unwrap();
        assert!(tracker.active_prompt().is_none());
        assert!(tracker.active_tools().contains_key("tool-post-end"));
    }
    assert_eq!(
        session.observe(&binding, TIMEOUT),
        Ok(AdapterReadiness::Busy)
    );
    assert_eq!(
        session.observe_activity(&binding, TIMEOUT),
        Ok(InteractiveActivitySnapshot {
            readiness: AdapterReadiness::Busy,
            active_work: Some(true),
        })
    );
    p1_finish_tool_tx.send(()).unwrap();
    tool_done_rx.recv_timeout(TIMEOUT).unwrap();
    assert_eq!(
        session.observe_activity(&binding, TIMEOUT),
        Ok(InteractiveActivitySnapshot {
            readiness: AdapterReadiness::ReadyIdle,
            active_work: Some(false),
        })
    );

    // 3. Unresolved delivery evidence (`timed_out_prompt_rpcs` AND `unconfirmed_fence` only) ->
    //    Busy + active_work: Some(false), while admission remains blocked.
    let h2 = session
        .start_turn(
            TurnRequest::new(&binding, "req-fence-2").unwrap(),
            "will time out",
        )
        .unwrap();
    p2_received_rx.recv_timeout(TIMEOUT).unwrap();
    assert!(
        session
            .wait_for_turn(&h2, Duration::from_millis(15))
            .is_outcome_unknown()
    );
    {
        let guard = session.conn.state.0.lock().unwrap();
        let tracker = guard.tracker.as_ref().unwrap();
        assert!(!guard.timed_out_prompt_rpcs.is_empty());
        assert!(tracker.unconfirmed_fence().is_some());
        assert!(tracker.active_prompt().is_none());
        assert!(tracker.active_tools().is_empty());
    }
    assert_eq!(
        session.observe(&binding, TIMEOUT),
        Ok(AdapterReadiness::Busy)
    );
    assert_eq!(
        session.observe_activity(&binding, TIMEOUT),
        Ok(InteractiveActivitySnapshot {
            readiness: AdapterReadiness::Busy,
            active_work: Some(false),
        })
    );
    assert!(
        session
            .start_turn(
                TurnRequest::new(&binding, "req-blocked-by-timeout").unwrap(),
                "blocked",
            )
            .is_err()
    );

    // Late server reply clears `timed_out_prompt_rpcs`, leaving only `unconfirmed_fence`.
    p2_settle_tx.send(()).unwrap();
    p2_done_rx.recv_timeout(TIMEOUT).unwrap();
    {
        let guard = session.conn.state.0.lock().unwrap();
        let tracker = guard.tracker.as_ref().unwrap();
        assert!(guard.timed_out_prompt_rpcs.is_empty());
        assert!(tracker.unconfirmed_fence().is_some());
        assert!(tracker.active_prompt().is_none());
        assert!(tracker.active_tools().is_empty());
    }
    assert_eq!(
        session.observe(&binding, TIMEOUT),
        Ok(AdapterReadiness::Busy)
    );
    assert_eq!(
        session.observe_activity(&binding, TIMEOUT),
        Ok(InteractiveActivitySnapshot {
            readiness: AdapterReadiness::Busy,
            active_work: Some(false),
        })
    );

    // 4. Exited session reports Exited + active_work: Some(false).
    session.close_session(TIMEOUT).unwrap();
    assert_eq!(
        session.observe_activity(&binding, TIMEOUT),
        Ok(InteractiveActivitySnapshot {
            readiness: AdapterReadiness::Exited,
            active_work: Some(false),
        })
    );

    drop(session);
    server.join();
}
