//! Deterministic offline conformance, fault-injection, and real Unix subprocess supervision
//! test suite for `ferrohost-antigravity-acp-client`.

use std::sync::{Arc, Barrier};
use std::thread;
use std::time::Duration;

use ferrohost_antigravity_acp_protocol::{
    AcpOperation, AcpOperationStatus, AcpSessionId, AcpSessionUpdate, AcpSessionUpdateKind,
    AcpStopReason, ERR_AUTH_REQUIRED, ERR_INVALID_PARAMS, ERR_SESSION_NOT_FOUND,
};
use ferrohost_contracts::interactive::{
    InteractiveOperation, PendingPermission, PermissionDecision, PermissionResponder,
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
    spawn_fake_server, standard_initialize_result, standard_permission_options,
};
use crate::process::AcpLaunchConfig;
use crate::session::{AcpResumeMode, AcpSession};

const TIMEOUT: Duration = Duration::from_secs(2);

fn assert_send_sync<T: Send + Sync>() {}

fn launch_cfg() -> AcpLaunchConfig {
    AcpLaunchConfig::new("/work/repo")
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
        let req5 = s.expect_method("session/list");
        assert_eq!(req5["params"]["cwd"], "/work/repo");
        s.send_result(
            &req5["id"],
            json!({
                "sessions": [
                    { "sessionId": TEST_SESSION_ID, "cwd": "/work/repo", "title": "Main" }
                ]
            }),
        );

        let req6 = s.expect_method("session/close");
        assert_eq!(req6["params"]["sessionId"], TEST_SESSION_ID);
        s.send_result(&req6["id"], json!({}));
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
    let listed = session.list_sessions(Some("/work/repo"), TIMEOUT).unwrap();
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

    // Reconcile clears the fence AND clears `tc-leg2` via `seed_from_replay`!
    assert_eq!(
        session.reconcile(req1, TIMEOUT),
        TurnDeliveryOutcome::Accepted {
            turn_id: Some("msg-leg2-live".to_owned()),
        }
    );
    assert_eq!(
        session.observe(&binding, TIMEOUT),
        Ok(AdapterReadiness::ReadyIdle)
    );

    // Release late stale reply from Turn 1, then send Turn 2!
    release_late_reply.wait();
    let req2 = TurnRequest::new(&binding, "req-leg2-2").unwrap();
    assert_eq!(
        session.deliver(req2, "after recovery", TIMEOUT),
        TurnDeliveryOutcome::Accepted {
            turn_id: Some("msg-turn-2".to_owned()),
        }
    );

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
