//! Public-API regression test suite for Antigravity ACP protocol invariants.

use ferrohost_antigravity_acp_protocol::*;
use serde_json::json;

fn sid() -> AcpSessionId {
    AcpSessionId::parse("550e8400-e29b-41d4-a716-446655440000").unwrap()
}

fn chunk(msg: &str, req: Option<&str>) -> AcpSessionUpdate {
    let mut u = json!({"sessionUpdate":"agent_message_chunk","messageId":msg,"content":{"type":"text","text":"same"}});
    if let Some(r) = req {
        u["_meta"] = json!({"clientRequestId":r});
    }
    decode_session_update(&json!({"sessionId":sid(),"update":u})).unwrap()
}

fn tool(status: &str) -> AcpSessionUpdate {
    decode_session_update(&json!({"sessionId":sid(),"update":{"sessionUpdate":"tool_call","toolCallId":"T","status":status}})).unwrap()
}

#[test]
fn replay_two_claims_one_message() {
    for (a, b) in [("A", "B"), ("B", "A")] {
        let both = [chunk("M", Some(a)), chunk("M", Some(b))];
        for id in ["A", "B"] {
            let result = reconcile_replay(&sid(), id, None, &both);
            assert!(
                result.is_outcome_unknown(),
                "accepted {id} from conflicting claims: {result:?}"
            );
        }
    }
}

#[test]
fn live_late_disproof() {
    let mut t = AcpTurnTracker::new(sid());
    t.begin_prompt(3.into(), "A".into(), true).unwrap();
    t.on_session_update(&chunk("M", None)).unwrap();
    if t.on_session_update(&chunk("M", Some("B"))).is_err() {
        return;
    }
    t.on_transport_uncertainty("A".into(), "disconnect".into())
        .unwrap();
    let obs = t.unconfirmed_fence().unwrap().observed_turn_id.as_deref();
    let result = reconcile_replay(&sid(), "A", obs, &[chunk("M", None)]);
    assert!(
        result.is_outcome_unknown(),
        "foreign msg M used for A after loss: {result:?}"
    );
}

#[test]
fn replay_keeps_active_tools_busy() {
    let mut t = AcpTurnTracker::new(sid());
    t.begin_prompt(3.into(), "A".into(), true).unwrap();
    t.on_transport_uncertainty("A".into(), "disconnect".into())
        .unwrap();
    let replay = [chunk("M", Some("A")), tool("in_progress")];
    t.seed_from_replay(&replay);
    let result = reconcile_replay(&sid(), "A", None, &replay);
    assert!(t.clear_unconfirmed_fence_on_reconciled("A", &result));
    assert!(
        !t.can_accept_prompt(true),
        "admitted after replay with T still in_progress"
    );
    t.on_session_update(&tool("completed")).unwrap();
    assert!(t.can_accept_prompt(true));
}

#[test]
fn raw_control_roundtrip() {
    for c in [char::from(127), char::from(133)] {
        let line = encode_session_prompt(1.into(), &sid(), &c.to_string(), None).unwrap();
        let value = parse_unique_json_frame(&line).unwrap();
        assert_eq!(value["params"]["prompt"][0]["text"], c.to_string());
    }
}

#[test]
fn valid_multimessage_control() {
    let ok = [
        chunk("M1", Some("A")),
        chunk("M2", Some("A")),
        chunk("M3", Some("B")),
    ];
    assert!(reconcile_replay(&sid(), "A", Some("M2"), &ok).is_accepted());
    assert!(reconcile_replay(&sid(), "A", None, &ok).is_accepted());
    assert!(reconcile_replay(&sid(), "C", None, &ok).is_outcome_unknown());
}

#[test]
fn invalid_id_is_not_absent() {
    let result = decode_session_update(
        &json!({"sessionId":sid(),"update":{"sessionUpdate":"agent_message_chunk","messageId":"M","_meta":{"clientRequestId":" "}}}),
    );
    if let Ok(u) = result {
        let r = reconcile_replay(&sid(), "A", Some("M"), &[u]);
        assert!(
            r.is_outcome_unknown(),
            "blank clientRequestId accepted: {r:?}"
        );
    }
}

#[test]
fn invalid_replay_message_id() {
    let result = decode_session_update(
        &json!({"sessionId":sid(),"update":{"sessionUpdate":"agent_message_chunk","messageId":" M ","_meta":{"clientRequestId":"A"}}}),
    );
    if let Ok(u) = result {
        let r = reconcile_replay(&sid(), "A", None, &[u]);
        assert!(r.is_outcome_unknown(), "invalid messageId accepted: {r:?}");
    }
}

#[test]
fn resolved_permission_tool_still_running() {
    let mut t = AcpTurnTracker::new(sid());
    t.begin_prompt(3.into(), "A".into(), true).unwrap();
    let p = decode_permission_request(&json!({"sessionId":sid(),"toolCall":{"toolCallId":"T","status":"pending"},"options":[{"optionId":"allow","kind":"allow_once","name":"Allow once"}]})).unwrap();
    t.on_permission_request("p".into(), p).unwrap();
    t.on_permission_resolved(&"p".into()).unwrap();
    let u = decode_session_update(&json!({"sessionId":sid(),"update":{"sessionUpdate":"tool_call_update","toolCallId":"T","status":"in_progress"}})).unwrap();
    t.on_session_update(&u).unwrap();
    t.on_prompt_result(
        &3.into(),
        PromptResult {
            stop_reason: AcpStopReason::EndTurn,
            usage: None,
        },
    )
    .unwrap();
    assert!(
        !t.can_accept_prompt(true),
        "lost in-progress tool after resolving its permission"
    );
    t.on_session_update(&tool("completed")).unwrap();
    assert!(t.can_accept_prompt(true));
}

#[test]
fn stale_uncertainty() {
    let mut t = AcpTurnTracker::new(sid());
    t.begin_prompt(3.into(), "B".into(), true).unwrap();
    let _ = t.on_transport_uncertainty("A".into(), "late".into());
    t.on_transport_uncertainty("B".into(), "disconnect".into())
        .unwrap();
    assert_eq!(t.unconfirmed_fence().unwrap().request_id, "B");
}

#[test]
fn old_history_overflow() {
    let mut t = AcpTurnTracker::new(sid());
    t.record_known_message_ids((0..4097).map(|n| format!("m{n}")));
    t.begin_prompt(3.into(), "A".into(), true).unwrap();
    t.on_session_update(&chunk("m0", None)).unwrap();
    t.on_transport_uncertainty("A".into(), "disconnect".into())
        .unwrap();
    let obs = t.unconfirmed_fence().unwrap().observed_turn_id.as_deref();
    let r = reconcile_replay(&sid(), "A", obs, &[chunk("m0", None)]);
    assert!(
        r.is_outcome_unknown(),
        "stale replay after history eviction: {r:?}"
    );
}

#[test]
fn config_mixed_axes() {
    let options = [
        json!({"id":"mode","category":"model","currentValue":"default","options":[{"value":"auto","name":"Auto"},{"value":"default","name":"Default"}]}),
        json!({"id":"mode","category":"mode","currentValue":"default","options":[{"value":"default","name":"Default"}]}),
    ];
    if let Ok(cfg) = AcpSessionConfig::from_config_options(&options) {
        assert!(
            cfg.validate_model("auto").is_err(),
            "mode value accepted as model"
        );
    }
}

#[test]
fn partial_nested_antigravity_meta_merges_with_top_level_and_rejects_conflicts() {
    let base = json!({
        "protocolVersion": 1,
        "agentInfo": { "name": "antigravity", "version": "1.6.5" },
        "agentCapabilities": {
            "loadSession": true,
            "sessionCapabilities": { "list": {}, "load": {}, "resume": {}, "close": {} },
            "_meta": {
                "antigravity": {
                    "tier": true
                }
            }
        },
        "_meta": {
            "antigravity": {
                "turnUsage": true,
                "autoReview": true,
                "systemPrompt": { "append": true }
            }
        }
    });
    let init = InitializeResult::from_value(&base).unwrap();
    assert!(init.capabilities.antigravity_tier);
    assert!(init.capabilities.antigravity_turn_usage);
    assert!(init.capabilities.antigravity_auto_review);
    assert!(init.capabilities.antigravity_system_prompt_append);

    let mut conflict = base;
    conflict["agentCapabilities"]["_meta"]["antigravity"]["turnUsage"] = json!(false);
    assert!(matches!(
        InitializeResult::from_value(&conflict),
        Err(AcpProtocolError::InvalidJsonRpc(_))
    ));
}

#[test]
fn permission_option_id_validation_matches_encoder_constraints() {
    for bad_opt in [" allow", "allow ", "allow\n", "allow\x7f", "allow\u{0085}"] {
        assert!(matches!(
            decode_permission_request(&json!({
                "sessionId": sid(),
                "toolCall": { "toolCallId": "T", "status": "pending" },
                "options": [{ "optionId": bad_opt, "kind": "allow_once", "name": "Allow" }]
            })),
            Err(AcpProtocolError::InvalidJsonRpc(_))
        ));
        assert!(matches!(
            encode_permission_selected("p".into(), bad_opt),
            Err(AcpProtocolError::InvalidParams(_))
        ));
    }
}

#[test]
fn apply_config_options_replaces_model_mode_and_thought_level() {
    let mut cfg = AcpSessionConfig::from_value(&json!({
        "configOptions": [
            {
                "id": "model",
                "category": "model",
                "currentValue": "m-old",
                "options": [
                    { "value": "m-old", "name": "Old" },
                    { "value": "m-new", "name": "New" }
                ]
            },
            {
                "id": "thought_level",
                "category": "thought_level",
                "currentValue": "high",
                "options": [{ "value": "high", "name": "High" }]
            },
            {
                "id": "mode",
                "category": "mode",
                "currentValue": "default",
                "options": [
                    { "value": "plan", "name": "Plan" },
                    { "value": "default", "name": "Default" },
                    { "value": "auto", "name": "Auto" }
                ]
            }
        ],
        "_meta": { "antigravity": { "tier": { "id": "pro", "name": "Pro" } } }
    }))
    .unwrap();

    cfg.apply_config_options(&[
        json!({
            "id": "model",
            "category": "model",
            "currentValue": "m-new",
            "options": [{ "value": "m-new", "name": "New" }]
        }),
        json!({
            "id": "mode",
            "category": "mode",
            "currentValue": "plan",
            "options": [{ "value": "plan", "name": "Plan" }]
        }),
    ])
    .unwrap();

    assert!(cfg.validate_model("m-new").is_ok());
    assert!(cfg.validate_model("m-old").is_err());
    assert!(cfg.validate_mode_transition("plan", false).is_ok());
    assert!(cfg.validate_mode_transition("auto", true).is_err());
    assert!(cfg.validate_thought_level("high").is_err());
    assert_eq!(
        cfg.tier,
        Some(AcpTierInfo {
            id: "pro".into(),
            name: "Pro".into(),
        })
    );
}

#[test]
fn invalid_observed_turn_id_rejected_even_with_valid_request_echo_without_message_id() {
    let echoed_no_msg = AcpSessionUpdate {
        session_id: sid(),
        kind: AcpSessionUpdateKind::AgentMessageChunk {
            text: Some("ok".into()),
            content_type: Some("text".into()),
        },
        message_id: None,
        client_request_id: Some("A".into()),
    };
    for bad_obs in ["", " ", " M", "M ", "M\n", "M\x7f"] {
        assert!(
            reconcile_replay(
                &sid(),
                "A",
                Some(bad_obs),
                std::slice::from_ref(&echoed_no_msg)
            )
            .is_outcome_unknown(),
            "accepted invalid observed_turn_id {bad_obs:?} without message_id"
        );
    }
}

#[test]
fn scoped_live_conflict_then_partial_replay() {
    for contradiction_after_loss in [false, true] {
        let mut t = AcpTurnTracker::new(sid());
        t.begin_prompt(3.into(), "A".into(), true).unwrap();
        let a = chunk("M", Some("A"));
        let b = chunk("M", Some("B"));
        t.on_session_update(&a).unwrap();
        if !contradiction_after_loss {
            t.on_session_update(&b).unwrap();
        }
        t.on_transport_uncertainty("A".into(), "disconnect".into())
            .unwrap();
        if contradiction_after_loss {
            t.on_session_update(&b).unwrap();
        }
        let obs = t.unconfirmed_fence().unwrap().observed_turn_id.as_deref();
        let outcome = reconcile_replay(&sid(), "A", obs, &[a]);
        let cleared = t.clear_unconfirmed_fence_on_reconciled("A", &outcome);
        assert!(
            !cleared && !t.can_accept_prompt(true),
            "conflicting live evidence lost, after_loss={contradiction_after_loss}, replay={outcome:?}, cleared={cleared}"
        );
    }
}

#[test]
fn scoped_permission_capacity() {
    let mut t = AcpTurnTracker::new(sid());
    t.begin_prompt(3.into(), "A".into(), true).unwrap();
    for i in 0..=4096 {
        let id = RpcId::String(format!("p{i}"));
        let p = decode_permission_request(&json!({"sessionId":sid(),"toolCall":{"toolCallId":format!("T{i}"),"status":"pending"},"options":[{"optionId":"allow","kind":"allow_once","name":"Allow once"}]})).unwrap();
        if t.on_permission_request(id.clone(), p).is_err() {
            return;
        }
        t.on_permission_resolved(&id).unwrap();
    }
    let u = decode_session_update(&json!({"sessionId":sid(),"update":{"sessionUpdate":"tool_call_update","toolCallId":"T0","status":"in_progress"}})).unwrap();
    if t.on_session_update(&u).is_err() {
        return;
    }
    t.on_prompt_result(
        &3.into(),
        PromptResult {
            stop_reason: AcpStopReason::EndTurn,
            usage: None,
        },
    )
    .unwrap();
    assert!(
        !t.can_accept_prompt(true),
        "T0 is still running after its permission record was evicted"
    );
}

#[test]
fn scoped_replay_terminal_capacity() {
    let mut t = AcpTurnTracker::new(sid());
    let mut history = vec![tool("completed")];
    for i in 0..4096 {
        let mut u = tool("completed");
        if let AcpSessionUpdateKind::ToolCall(c) = &mut u.kind {
            c.tool_call_id = format!("other-{i}");
        }
        history.push(u);
    }
    history.push(tool("in_progress"));
    t.seed_from_replay(&history);
    assert!(
        t.active_tools().is_empty(),
        "terminal tool resurrected after eviction"
    );
}

#[test]
fn reconcile_fenced_replay_refuses_disputed_messages_and_accepts_clean_multimessage() {
    // Both before-loss and after-loss contradictions must fail closed via reconcile_fenced_replay
    // without clearing the fence, including across repeated transport uncertainty notifications.
    for contradiction_after_loss in [false, true] {
        let mut t = AcpTurnTracker::new(sid());
        t.begin_prompt(1.into(), "A".into(), true).unwrap();
        let a = chunk("M", Some("A"));
        let b = chunk("M", Some("B"));
        t.on_session_update(&a).unwrap();
        if !contradiction_after_loss {
            t.on_session_update(&b).unwrap();
        }
        t.on_transport_uncertainty("A".into(), "disconnect".into())
            .unwrap();
        if contradiction_after_loss {
            t.on_session_update(&b).unwrap();
        }
        // Repeated uncertainty for the same request preserves conflicted attribution.
        t.on_transport_uncertainty("A".into(), "eof".into())
            .unwrap();

        let outcome = t.reconcile_fenced_replay("A", &[a]);
        assert!(
            outcome.is_outcome_unknown(),
            "reconcile_fenced_replay accepted disputed message (after_loss={contradiction_after_loss}): {outcome:?}"
        );
        assert!(t.unconfirmed_fence().is_some());
        assert!(!t.can_accept_prompt(true));
    }

    // Clean multi-message delivery ((M1, A) + (M2, A) + (M3, B)) shares no message ID between
    // A and B, so reconcile_fenced_replay accepts and clears the fence cleanly.
    let mut clean = AcpTurnTracker::new(sid());
    clean.begin_prompt(2.into(), "A".into(), true).unwrap();
    let m1_a = chunk("M1", Some("A"));
    let m2_a = chunk("M2", Some("A"));
    let m3_b = chunk("M3", Some("B"));
    clean.on_session_update(&m1_a).unwrap();
    clean.on_session_update(&m2_a).unwrap();
    clean.on_session_update(&m3_b).unwrap();
    clean
        .on_transport_uncertainty("A".into(), "disconnect".into())
        .unwrap();

    let outcome = clean.reconcile_fenced_replay("A", &[m1_a, m2_a, m3_b]);
    assert_eq!(
        outcome,
        ferrohost_contracts::TurnDeliveryOutcome::Accepted {
            turn_id: Some("M1".to_owned()),
        }
    );
    assert!(clean.unconfirmed_fence().is_none());
    assert!(clean.can_accept_prompt(true));
}

#[test]
fn ordinary_long_session_sequential_permission_tool_cycles_progress_cleanly() {
    let mut t = AcpTurnTracker::new(sid());
    for i in 0..5_000 {
        let perm_id = RpcId::String(format!("p{i}"));
        let tool_id = format!("T{i}");
        let perm = decode_permission_request(&json!({
            "sessionId": sid(),
            "toolCall": { "toolCallId": tool_id, "status": "pending" },
            "options": [{ "optionId": "allow", "kind": "allow_once", "name": "Allow once" }]
        }))
        .unwrap();
        t.on_permission_request(perm_id.clone(), perm).unwrap();
        t.on_permission_resolved(&perm_id).unwrap();

        let in_progress = decode_session_update(&json!({
            "sessionId": sid(),
            "update": {
                "sessionUpdate": "tool_call_update",
                "toolCallId": tool_id,
                "status": "in_progress"
            }
        }))
        .unwrap();
        t.on_session_update(&in_progress).unwrap();
        assert!(!t.can_accept_prompt(true));

        let completed = decode_session_update(&json!({
            "sessionId": sid(),
            "update": {
                "sessionUpdate": "tool_call_update",
                "toolCallId": tool_id,
                "status": "completed"
            }
        }))
        .unwrap();
        t.on_session_update(&completed).unwrap();
        assert!(t.can_accept_prompt(true));
    }
    assert!(t.active_tools().is_empty());
    assert!(t.pending_permissions().is_empty());
    assert!(t.can_accept_prompt(true));
}

#[test]
fn claimed_overflow_contradiction_blocks_reconciliation_live_and_replay() {
    // Live contradiction of evicted M1 after M0..M4097 for A.
    let mut live = AcpTurnTracker::new(sid());
    live.begin_prompt(1.into(), "A".into(), true).unwrap();
    for i in 0..=4097 {
        live.on_session_update(&chunk(&format!("M{i}"), Some("A")))
            .unwrap();
    }
    live.on_transport_uncertainty("A".into(), "disconnect".into())
        .unwrap();
    live.on_session_update(&chunk("M1", Some("B"))).unwrap();

    let m0_a = chunk("M0", Some("A"));
    let obs = live
        .unconfirmed_fence()
        .unwrap()
        .observed_turn_id
        .as_deref();
    let outcome = reconcile_replay(&sid(), "A", obs, std::slice::from_ref(&m0_a));
    assert!(!live.clear_unconfirmed_fence_on_reconciled("A", &outcome));
    assert!(
        live.reconcile_fenced_replay("A", std::slice::from_ref(&m0_a))
            .is_outcome_unknown()
    );
    assert!(!live.can_accept_prompt(true));

    // Replayed contradiction of evicted M1 after M0..M4097 for A.
    let mut replayed = AcpTurnTracker::new(sid());
    replayed.begin_prompt(2.into(), "A".into(), true).unwrap();
    for i in 0..=4097 {
        replayed
            .on_session_update(&chunk(&format!("M{i}"), Some("A")))
            .unwrap();
    }
    replayed
        .on_transport_uncertainty("A".into(), "disconnect".into())
        .unwrap();
    assert!(
        replayed
            .reconcile_fenced_replay("A", &[m0_a.clone(), chunk("M1", Some("B"))])
            .is_outcome_unknown()
    );
    assert!(!replayed.can_accept_prompt(true));
}

#[test]
fn foreign_overflow_eviction_blocks_conflicting_live_and_replayed_claims() {
    // Live (M, B) evicted by 4,096 foreign (F0..F4095, B) updates, then live (M, A).
    let mut live = AcpTurnTracker::new(sid());
    live.begin_prompt(1.into(), "A".into(), true).unwrap();
    live.on_session_update(&chunk("M", Some("B"))).unwrap();
    for i in 0..4096 {
        live.on_session_update(&chunk(&format!("F{i}"), Some("B")))
            .unwrap();
    }
    let m_a = chunk("M", Some("A"));
    live.on_session_update(&m_a).unwrap();
    live.on_transport_uncertainty("A".into(), "disconnect".into())
        .unwrap();
    let obs = live
        .unconfirmed_fence()
        .unwrap()
        .observed_turn_id
        .as_deref();
    let outcome = reconcile_replay(&sid(), "A", obs, std::slice::from_ref(&m_a));
    assert!(!live.clear_unconfirmed_fence_on_reconciled("A", &outcome));
    assert!(
        live.reconcile_fenced_replay("A", std::slice::from_ref(&m_a))
            .is_outcome_unknown()
    );
    assert!(!live.can_accept_prompt(true));

    // Live (M, B) evicted by 4,096 foreign (F0..F4095, B) updates, then replayed (M, A).
    let mut replayed = AcpTurnTracker::new(sid());
    replayed.begin_prompt(2.into(), "A".into(), true).unwrap();
    replayed.on_session_update(&chunk("M", Some("B"))).unwrap();
    for i in 0..4096 {
        replayed
            .on_session_update(&chunk(&format!("F{i}"), Some("B")))
            .unwrap();
    }
    replayed
        .on_transport_uncertainty("A".into(), "disconnect".into())
        .unwrap();
    let obs = replayed
        .unconfirmed_fence()
        .unwrap()
        .observed_turn_id
        .as_deref();
    let outcome = reconcile_replay(&sid(), "A", obs, std::slice::from_ref(&m_a));
    assert!(!replayed.clear_unconfirmed_fence_on_reconciled("A", &outcome));
    assert!(
        replayed
            .reconcile_fenced_replay("A", std::slice::from_ref(&m_a))
            .is_outcome_unknown()
    );
    assert!(!replayed.can_accept_prompt(true));
}

#[test]
fn seed_from_replay_same_request_conflict_blocks_partial_replay_clearance() {
    let mut t = AcpTurnTracker::new(sid());
    t.begin_prompt(1.into(), "A".into(), true).unwrap();
    let m1_a = chunk("M1", Some("A"));
    let m2_a = chunk("M2", Some("A"));
    let m2_b = chunk("M2", Some("B"));
    t.on_session_update(&m1_a).unwrap();
    t.on_transport_uncertainty("A".into(), "disconnect".into())
        .unwrap();

    t.seed_from_replay(&[m2_a, m2_b]);
    let obs = t.unconfirmed_fence().unwrap().observed_turn_id.as_deref();
    let outcome = reconcile_replay(&sid(), "A", obs, std::slice::from_ref(&m1_a));
    assert!(!t.clear_unconfirmed_fence_on_reconciled("A", &outcome));
    assert!(
        t.reconcile_fenced_replay("A", std::slice::from_ref(&m1_a))
            .is_outcome_unknown()
    );
    assert!(t.unconfirmed_fence().is_some());
    assert!(!t.can_accept_prompt(true));
}

#[test]
fn partial_after_conflicting_replay() {
    let mut t = AcpTurnTracker::new(sid());
    t.begin_prompt(1.into(), "A".into(), true).unwrap();
    let a = chunk("M", Some("A"));
    let b = chunk("M", Some("B"));
    t.on_session_update(&a).unwrap();
    t.on_transport_uncertainty("A".into(), "disconnect".into())
        .unwrap();
    assert!(t.reconcile_fenced_replay("A", &[b]).is_outcome_unknown());
    assert!(
        t.reconcile_fenced_replay("A", &[a]).is_outcome_unknown(),
        "contradiction lost on second reconciliation"
    );
    assert!(!t.can_accept_prompt(true));
}

#[test]
fn last_completion_counts_as_recent() {
    let mut t = AcpTurnTracker::new(sid());
    let mut history = vec![tool("in_progress")];
    for i in 0..4095 {
        let mut completion = tool("completed");
        if let AcpSessionUpdateKind::ToolCall(tc) = &mut completion.kind {
            tc.tool_call_id = format!("other-{i}");
        }
        history.push(completion);
    }
    history.push(tool("completed"));
    let mut last = tool("completed");
    if let AcpSessionUpdateKind::ToolCall(tc) = &mut last.kind {
        tc.tool_call_id = "U".into();
    }
    history.push(last);
    t.seed_from_replay(&history);
    assert!(t.can_accept_prompt(true));
    t.on_session_update(&tool("in_progress")).unwrap();
    assert!(
        t.can_accept_prompt(true),
        "T's recent completion was forgotten"
    );
}

#[test]
fn last_completion_counts_as_recent_tool_call_update() {
    let tool_update = |tool_call_id: &str, status: &str| {
        decode_session_update(&json!({
            "sessionId": sid(),
            "update": {
                "sessionUpdate": "tool_call_update",
                "toolCallId": tool_call_id,
                "status": status
            }
        }))
        .unwrap()
    };

    let mut t = AcpTurnTracker::new(sid());
    let perm = decode_permission_request(&json!({
        "sessionId": sid(),
        "toolCall": { "toolCallId": "T", "status": "pending" },
        "options": [{ "optionId": "allow", "kind": "allow_once", "name": "Allow once" }]
    }))
    .unwrap();
    t.on_permission_request("p".into(), perm).unwrap();
    t.on_permission_resolved(&"p".into()).unwrap();

    let mut history = vec![tool_update("T", "in_progress")];
    for i in 0..4095 {
        history.push(tool_update(&format!("other-{i}"), "completed"));
    }
    history.push(tool_update("T", "completed"));
    history.push(tool_update("U", "completed"));

    t.seed_from_replay(&history);
    assert!(t.can_accept_prompt(true));
    t.on_session_update(&tool_update("T", "in_progress"))
        .unwrap();
    t.on_session_update(&tool("in_progress")).unwrap();
    assert!(
        t.can_accept_prompt(true),
        "T's recent ToolCallUpdate completion was forgotten"
    );
}
