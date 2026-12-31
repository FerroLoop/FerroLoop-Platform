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
