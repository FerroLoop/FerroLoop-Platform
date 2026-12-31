use super::*;

#[test]
fn default_plan_model_does_not_require_a_catalog() {
    let body =
        r#"{"defaultOverrideModelConfig":{"modelOrAlias":{"model":"  MODEL_PLACEHOLDER_M418  "}}}"#;
    assert_eq!(
        parse_default_plan_model(body).as_deref(),
        Some("MODEL_PLACEHOLDER_M418")
    );
    assert!(parse_model_config(body).is_none());
    for body in [
        "",
        "{}",
        r#"{"defaultOverrideModelConfig":{"modelOrAlias":{"model":"  "}}}"#,
        r#"{"defaultOverrideModelConfig":{"modelOrAlias":{"model":418}}}"#,
    ] {
        assert_eq!(parse_default_plan_model(body), None);
    }
}

fn catalog() -> Vec<String> {
    strings(&[
        "gemini-4-argon",
        "gemini-3.8-flash",
        "claude-opus-5-5",
        "claude-sonnet-5-5",
    ])
}

fn strings(list: &[&str]) -> Vec<String> {
    list.iter().map(|s| (*s).to_string()).collect()
}

fn parse_agy_generator_model(body: &str) -> Option<String> {
    trajectory_model(body, 0, None, true, &catalog)
}

fn parse_agy_complete_generator_model(body: &str) -> Option<String> {
    trajectory_model(body, 0, None, false, &catalog)
}

fn resolve_agy_model_info(config: &ModelConfig, placeholder: Option<&str>) -> ResolvedModel {
    resolve_model(config, placeholder, &catalog)
}

fn agy_transcript_tail_settings_model(tail: &str) -> Option<(Option<u64>, String)> {
    transcript_settings_model(tail, &catalog)
}

fn parse_settings_notice(text: &str) -> Option<String> {
    parse_agy_user_settings_change_model(text, &catalog)
}

const AGY_CONFIG_FIXTURE: &str = r#"{
    "clientModelConfigs": [
        {"label":"Gemini 4 Argon (High)","modelId":"gemini-4-argon-high","modelOrAlias":{"model":"MODEL_PLACEHOLDER_M417"}},
        {"label":"Gemini 4 Argon (Low)","modelId":"gemini-4-argon-low","modelOrAlias":{"model":"MODEL_PLACEHOLDER_M416"}},
        {"label":"Gemini 3.8 Flash","modelId":"gemini-3.8-flash-medium","modelOrAlias":{"model":"MODEL_PLACEHOLDER_M420"}},
        {"label":"Claude Opus 5.5","modelId":"claude-opus-5-5-low","modelOrAlias":{"model":"MODEL_PLACEHOLDER_M430"}},
        {"label":"GPT-OSS","modelId":"gpt-oss-120b-medium","modelOrAlias":{"model":"MODEL_PLACEHOLDER_M440"}},
        {"label":"Bare","modelId":"bare-model","modelOrAlias":{"model":"MODEL_PLACEHOLDER_M450"}},
        {"label":"No id","modelOrAlias":{"model":"MODEL_PLACEHOLDER_M999"}}
    ],
    "defaultOverrideModelConfig": {"modelOrAlias":{"model":"MODEL_PLACEHOLDER_M420"}}
}"#;

const AGY_TRAJECTORY_FIXTURE: &str = r#"{"trajectory":{"steps":[
    {"metadata":{"generatorModel":"MODEL_PLACEHOLDER_M416"}},
    {"metadata":{}},
    {"metadata":{"generatorModel":"MODEL_PLACEHOLDER_M417"}},
    {"type":"USER_INPUT"}
]}}"#;

const AGY_STEPS_FIXTURE: &str = r#"{"steps":[
    {"metadata":{"generatorModel":"MODEL_PLACEHOLDER_M416"}},
    {"metadata":{}},
    {"metadata":{"generatorModel":"MODEL_PLACEHOLDER_M417"}},
    {"type":"USER_INPUT"}
]}"#;

#[test]
fn generator_observation_uses_fresh_tail_and_preserves_raw_fallbacks() {
    use std::cell::Cell;

    let settings = serde_json::json!({
        "step_index": 7,
        "type": "USER_INPUT",
        "content": "<USER_SETTINGS_CHANGE>\nThe user changed setting `Model Selection` from Gemini 3.8 Flash (High) to Gemini 4 Argon (Low).\n</USER_SETTINGS_CHANGE>"
    });
    let fresh_index = r#"{"step_index":100,"type":"PLANNER_RESPONSE"}"#;
    let truncated = r#"{"steps":[{"metadata":{"generatorModel":"MODEL_PLACEHOLDER_M417"}},"#;
    let tail_query = TrajectoryQuery::Tail { step_offset: 90 };
    for (tail, expected, expected_queries) in [
        (truncated, "MODEL_PLACEHOLDER_M417", &[tail_query][..]),
        (
            "not JSON",
            "gemini-4-argon-low",
            &[tail_query, TrajectoryQuery::Full][..],
        ),
    ] {
        let reads = Cell::new(0);
        let mut queries = Vec::new();
        let model = observe_generator_model(
            || {
                let index = reads.get();
                reads.set(index + 1);
                match index {
                    0 => Some(settings.to_string()),
                    1 => Some(fresh_index.to_string()),
                    _ => panic!("unexpected transcript read {index}"),
                }
            },
            |query| {
                assert_eq!(reads.get(), 2, "both transcript reads precede each query");
                queries.push(query);
                Some(match query {
                    TrajectoryQuery::Tail { .. } => tail.to_string(),
                    TrajectoryQuery::Full => truncated.to_string(),
                })
            },
            &catalog,
        );
        assert_eq!(model.as_deref(), Some(expected));
        assert_eq!(queries, expected_queries);
    }
}

#[test]
fn agy_config_and_trajectory_fixtures_resolve_the_live_model() {
    let config = parse_model_config(AGY_CONFIG_FIXTURE).expect("config parses");
    assert_eq!(
        config.models.len(),
        6,
        "an entry with no modelId is skipped"
    );
    let placeholder = parse_agy_generator_model(AGY_TRAJECTORY_FIXTURE);
    assert_eq!(placeholder.as_deref(), Some("MODEL_PLACEHOLDER_M417"));

    let info = resolve_agy_model_info(&config, placeholder.as_deref());
    assert_eq!(info.model.as_deref(), Some("gemini-4-argon"));
    assert_eq!(info.thinking_level.as_deref(), Some("high"));
    assert_eq!(
        info.available_models,
        strings(&[
            "gemini-4-argon",
            "gemini-3.8-flash",
            "claude-opus-5-5",
            "gpt-oss-120b",
            "bare-model"
        ]),
        "base ids are deduplicated in config order"
    );

    // No trajectory model falls back to the default override.
    let info = resolve_agy_model_info(&config, None);
    assert_eq!(info.model.as_deref(), Some("gemini-3.8-flash"));
    assert_eq!(info.thinking_level.as_deref(), Some("medium"));
    // An unknown placeholder falls back too.
    let info = resolve_agy_model_info(&config, Some("MODEL_PLACEHOLDER_M000"));
    assert_eq!(info.model.as_deref(), Some("gemini-3.8-flash"));
    // A model with no thinking suffix keeps the whole id.
    let info = resolve_agy_model_info(&config, Some("MODEL_PLACEHOLDER_M450"));
    assert_eq!(info.model.as_deref(), Some("bare-model"));
    assert_eq!(info.thinking_level, None);
}

#[test]
fn agy_parsers_reject_malformed_bodies_and_read_truncated_trajectories() {
    assert!(parse_model_config("not json").is_none());
    assert!(parse_model_config(r#"{"clientModelConfigs":[]}"#).is_none());
    assert!(parse_model_config(r#"{"other":1}"#).is_none());
    assert!(parse_agy_generator_model(r#"{"trajectory":{"steps":[{"metadata":{}}]}}"#).is_none());
    assert!(parse_agy_generator_model(r#"{"trajectory":{}}"#).is_none());
    // A body cut off by the size cap is invalid JSON; the last generatorModel that arrived wins.
    let truncated = r#"{"trajectory":{"steps":[{"metadata":{"generatorModel":"MODEL_PLACEHOLDER_M416"}},{"metadata":{"generatorModel": "MODEL_PLACEHOLDER_M417"}},{"metadata":{"generatorMo"#;
    assert_eq!(
        parse_agy_generator_model(truncated).as_deref(),
        Some("MODEL_PLACEHOLDER_M417")
    );
    assert!(parse_agy_generator_model("garbage").is_none());
}

/// A model config that names the placeholders a trajectory's pending choice can carry, with
/// the mapping the language server reports: M318-M320 Gemini 3.8 Flash High/Medium/Low,
/// M400-M402 Claude Opus 5.5 Low/Medium/High, M403-M405 Claude Sonnet 5.5 Low/Medium/High,
/// M417-M419 Gemini 4 Argon High/Medium/Low.
const AGY_PENDING_CONFIG_FIXTURE: &str = r#"{
    "clientModelConfigs": [
        {"modelId":"gemini-4-argon-high","modelOrAlias":{"model":"MODEL_PLACEHOLDER_M417"}},
        {"modelId":"gemini-4-argon-medium","modelOrAlias":{"model":"MODEL_PLACEHOLDER_M418"}},
        {"modelId":"gemini-4-argon-low","modelOrAlias":{"model":"MODEL_PLACEHOLDER_M419"}},
        {"modelId":"claude-sonnet-5-5-high","modelOrAlias":{"model":"MODEL_PLACEHOLDER_M405"}},
        {"modelId":"claude-sonnet-5-5-medium","modelOrAlias":{"model":"MODEL_PLACEHOLDER_M404"}},
        {"modelId":"claude-sonnet-5-5-low","modelOrAlias":{"model":"MODEL_PLACEHOLDER_M403"}},
        {"modelId":"claude-opus-5-5-high","modelOrAlias":{"model":"MODEL_PLACEHOLDER_M402"}},
        {"modelId":"claude-opus-5-5-medium","modelOrAlias":{"model":"MODEL_PLACEHOLDER_M401"}},
        {"modelId":"claude-opus-5-5-low","modelOrAlias":{"model":"MODEL_PLACEHOLDER_M400"}},
        {"modelId":"gemini-3.8-flash-high","modelOrAlias":{"model":"MODEL_PLACEHOLDER_M318"}},
        {"modelId":"gemini-3.8-flash-medium","modelOrAlias":{"model":"MODEL_PLACEHOLDER_M319"}},
        {"modelId":"gemini-3.8-flash-low","modelOrAlias":{"model":"MODEL_PLACEHOLDER_M320"}},
        {"modelId":"gpt-oss-120b-medium","modelOrAlias":{"model":"MODEL_OPENAI_GPT_OSS_120B_MEDIUM"}}
    ],
    "defaultOverrideModelConfig": {"modelOrAlias":{"model":"MODEL_PLACEHOLDER_M319"}}
}"#;

/// A `CORTEX_STEP_TYPE_USER_INPUT` step as the language server returns it: the model the
/// user picked sits under `userInput` on the step itself.
fn user_input_step(user: Option<&str>, last: Option<&str>) -> Value {
    let mut input = serde_json::Map::new();
    for (key, value) in [("userConfig", user), ("lastUserConfig", last)] {
        if let Some(value) = value {
            input.insert(
                key.into(),
                serde_json::json!({ "plannerConfig": { "planModel": value } }),
            );
        }
    }
    serde_json::json!({
        "type": "CORTEX_STEP_TYPE_USER_INPUT",
        "status": "CORTEX_STEP_STATUS_DONE",
        "userInput": input,
    })
}

fn planner_step(model: &str) -> Value {
    serde_json::json!({
        "type": "CORTEX_STEP_TYPE_PLANNER_RESPONSE",
        "status": "CORTEX_STEP_STATUS_DONE",
        "metadata": { "generatorModel": model },
    })
}

/// A tool step that carries no model signal.
fn tool_step() -> Value {
    serde_json::json!({
        "type": "CORTEX_STEP_TYPE_RUN_COMMAND",
        "status": "CORTEX_STEP_STATUS_DONE",
        "metadata": { "toolCall": { "name": "run_command" } },
    })
}

/// The same steps as a `GetCascadeTrajectory` body and as a `GetCascadeTrajectorySteps` body.
fn agy_step_bodies(steps: &[Value]) -> [String; 2] {
    [
        serde_json::json!({
            "trajectory": {
                "trajectoryId": "t1",
                "cascadeId": "c1",
                "steps": steps,
                "generatorMetadata": [],
                "metadata": {},
            },
            "status": "CASCADE_RUN_STATUS_IDLE",
            "numTotalSteps": steps.len(),
        })
        .to_string(),
        serde_json::json!({ "steps": steps }).to_string(),
    ]
}

/// A planner or tool step with only a `modelUsage.model`, as a `PLANNER_RESPONSE` step can
/// carry it when `generatorModel` is absent.
fn model_usage_step(model: &str) -> Value {
    serde_json::json!({
        "type": "CORTEX_STEP_TYPE_PLANNER_RESPONSE",
        "metadata": { "modelUsage": { "model": model } },
    })
}

/// A tool step that ran under `model`: it has a `generatorModel` and no `modelUsage`.
fn tool_step_with_model(model: &str) -> Value {
    serde_json::json!({
        "type": "CORTEX_STEP_TYPE_RUN_COMMAND",
        "status": "CORTEX_STEP_STATUS_RUNNING",
        "metadata": { "generatorModel": model, "toolCall": { "name": "run_command" } },
    })
}

/// Assert that a step list names the model `want` through both the tail parser and
/// the complete-body parser, in both body shapes.
fn assert_agy_steps_model(steps: &[Value], want: Option<&str>) {
    for body in agy_step_bodies(steps) {
        assert_eq!(parse_agy_generator_model(&body).as_deref(), want, "{body}");
        assert_eq!(
            parse_agy_complete_generator_model(&body).as_deref(),
            want,
            "{body}"
        );
    }
}

#[test]
fn agy_newer_non_interrupting_user_input_replaces_an_older_generator_step_by_recency() {
    let steps = [
        user_input_step(Some("MODEL_PLACEHOLDER_M417"), None),
        planner_step("MODEL_PLACEHOLDER_M418"),
        tool_step_with_model("MODEL_PLACEHOLDER_M418"),
        user_input_step(Some("MODEL_PLACEHOLDER_M401"), None),
    ];
    assert_agy_steps_model(&steps, Some("MODEL_PLACEHOLDER_M401"));
    assert_agy_steps_model(
        &[
            planner_step("MODEL_PLACEHOLDER_M418"),
            user_input_step(None, Some("MODEL_PLACEHOLDER_M401")),
        ],
        Some("MODEL_PLACEHOLDER_M401"),
    );
    // An input sent while a tool step runs is flagged (`isInterruptingStep`), and the
    // planner keeps its running model.
    let mut interrupting = user_input_step(Some("MODEL_PLACEHOLDER_M401"), None);
    interrupting["metadata"] = serde_json::json!({ "isInterruptingStep": true });
    assert_agy_steps_model(
        &[
            planner_step("MODEL_PLACEHOLDER_M418"),
            tool_step_with_model("MODEL_PLACEHOLDER_M418"),
            interrupting,
        ],
        Some("MODEL_PLACEHOLDER_M418"),
    );
    // On a single step that carries both `generatorModel` and `userInput`, the step's
    // own `generatorModel` takes precedence.
    let mut same_step = user_input_step(Some("MODEL_PLACEHOLDER_M401"), None);
    same_step["metadata"] = serde_json::json!({ "generatorModel": "MODEL_PLACEHOLDER_M418" });
    assert_agy_steps_model(&[same_step], Some("MODEL_PLACEHOLDER_M418"));
}

#[test]
fn agy_a_planner_step_after_a_user_input_shows_the_model_that_ran() {
    assert_agy_steps_model(
        &[
            planner_step("MODEL_PLACEHOLDER_M418"),
            user_input_step(Some("MODEL_PLACEHOLDER_M401"), None),
            planner_step("MODEL_PLACEHOLDER_M401"),
        ],
        Some("MODEL_PLACEHOLDER_M401"),
    );
    assert_agy_steps_model(
        &[
            user_input_step(Some("MODEL_PLACEHOLDER_M405"), None),
            planner_step("MODEL_PLACEHOLDER_M400"),
        ],
        Some("MODEL_PLACEHOLDER_M400"),
    );
}

#[test]
fn agy_the_latest_step_with_a_running_model_wins_over_newer_silent_steps() {
    assert_agy_steps_model(
        &[
            planner_step("MODEL_PLACEHOLDER_M400"),
            planner_step("MODEL_PLACEHOLDER_M319"),
            tool_step(),
            serde_json::json!({ "type": "CORTEX_STEP_TYPE_EPHEMERAL_MESSAGE" }),
            tool_step(),
        ],
        Some("MODEL_PLACEHOLDER_M319"),
    );
    // A tool step with a generatorModel and no modelUsage counts.
    assert_agy_steps_model(
        &[
            planner_step("MODEL_PLACEHOLDER_M400"),
            tool_step_with_model("MODEL_PLACEHOLDER_M319"),
            tool_step(),
        ],
        Some("MODEL_PLACEHOLDER_M319"),
    );
    // A user input with no model signal hides nothing.
    assert_agy_steps_model(
        &[
            planner_step("MODEL_PLACEHOLDER_M400"),
            tool_step(),
            user_input_step(None, None),
            tool_step(),
        ],
        Some("MODEL_PLACEHOLDER_M400"),
    );
}

#[test]
fn agy_model_usage_names_the_running_model_when_generator_model_is_absent() {
    assert_agy_steps_model(
        &[model_usage_step("MODEL_PLACEHOLDER_M420")],
        Some("MODEL_PLACEHOLDER_M420"),
    );
    // A newer step with only modelUsage beats an older generatorModel.
    assert_agy_steps_model(
        &[
            planner_step("MODEL_PLACEHOLDER_M418"),
            model_usage_step("MODEL_PLACEHOLDER_M420"),
            tool_step(),
        ],
        Some("MODEL_PLACEHOLDER_M420"),
    );
    // generatorModel is preferred when both are present on one step.
    let both = serde_json::json!({
        "metadata": {
            "generatorModel": "MODEL_PLACEHOLDER_M418",
            "modelUsage": { "model": "MODEL_PLACEHOLDER_M420" },
        },
    });
    assert_agy_steps_model(&[both], Some("MODEL_PLACEHOLDER_M418"));
    // A blank generatorModel falls back to the same step's modelUsage.
    let blank = serde_json::json!({
        "metadata": {
            "generatorModel": "  ",
            "modelUsage": { "model": "MODEL_PLACEHOLDER_M420" },
        },
    });
    assert_agy_steps_model(
        &[planner_step("MODEL_PLACEHOLDER_M418"), blank],
        Some("MODEL_PLACEHOLDER_M420"),
    );
}

#[test]
fn agy_before_the_first_turn_the_requested_model_is_the_only_signal() {
    assert_agy_steps_model(
        &[user_input_step(Some("MODEL_PLACEHOLDER_M405"), None)],
        Some("MODEL_PLACEHOLDER_M405"),
    );
    // lastUserConfig is used when userConfig is absent, empty or blank on the step.
    assert_agy_steps_model(
        &[user_input_step(None, Some("MODEL_PLACEHOLDER_M417"))],
        Some("MODEL_PLACEHOLDER_M417"),
    );
    for blank in ["", "   "] {
        assert_agy_steps_model(
            &[user_input_step(Some(blank), Some("claude-sonnet-5-5-high"))],
            Some("claude-sonnet-5-5-high"),
        );
    }
    // userConfig wins over lastUserConfig on one step.
    assert_agy_steps_model(
        &[user_input_step(
            Some("MODEL_PLACEHOLDER_M405"),
            Some("MODEL_PLACEHOLDER_M417"),
        )],
        Some("MODEL_PLACEHOLDER_M405"),
    );
    // The newest user-input step comes first, and steps with no model do not hide it.
    assert_agy_steps_model(
        &[
            user_input_step(Some("MODEL_PLACEHOLDER_M417"), None),
            user_input_step(Some("MODEL_PLACEHOLDER_M405"), None),
            tool_step(),
        ],
        Some("MODEL_PLACEHOLDER_M405"),
    );
    // A newest step with only blank requests falls back to an older step's request.
    assert_agy_steps_model(
        &[
            user_input_step(Some("MODEL_PLACEHOLDER_M417"), None),
            user_input_step(Some("  "), Some("")),
        ],
        Some("MODEL_PLACEHOLDER_M417"),
    );
    // The value is trimmed.
    assert_agy_steps_model(
        &[user_input_step(Some(" gpt-oss-120b-medium "), None)],
        Some("gpt-oss-120b-medium"),
    );
}

#[test]
fn agy_shared_placeholder_across_different_thinking_suffixes_returns_unknown_thinking_level() {
    let shared_config_json = r#"{
        "clientModelConfigs": [
            {"label":"Gemini 4 Argon (High)","modelId":"gemini-4-argon-high","modelOrAlias":{"model":"MODEL_PLACEHOLDER_M417"}},
            {"label":"Gemini 4 Argon (Medium)","modelId":"gemini-4-argon-medium","modelOrAlias":{"model":"MODEL_PLACEHOLDER_M417"}},
            {"label":"Gemini 4 Argon (Low)","modelId":"gemini-4-argon-low","modelOrAlias":{"model":"MODEL_PLACEHOLDER_M417"}},
            {"label":"Gemini 3.8 Flash (High)","modelId":"gemini-3.8-flash-high","modelOrAlias":{"model":"MODEL_PLACEHOLDER_M318"}}
        ],
        "defaultOverrideModelConfig": {"modelOrAlias":{"model":"MODEL_PLACEHOLDER_M417"}}
    }"#;
    let config = parse_model_config(shared_config_json).expect("shared config parses");
    // Ambiguous shared placeholder must never guess effort from config order (`high`).
    let info = resolve_agy_model_info(&config, Some("MODEL_PLACEHOLDER_M417"));
    assert_eq!(info.model.as_deref(), Some("gemini-4-argon"));
    assert_eq!(info.thinking_level, None);

    // Default fallback through the shared placeholder also leaves `thinking_level: None`.
    let fallback = resolve_agy_model_info(&config, None);
    assert_eq!(fallback.model.as_deref(), Some("gemini-4-argon"));
    assert_eq!(fallback.thinking_level, None);
    assert_eq!(fallback.source, Some(ModelSource::ConfigDefault));

    // An explicit effort-suffixed id (e.g. from `<USER_SETTINGS_CHANGE>` or `planModel`)
    // still resolves its concrete thinking level even when the placeholder is shared.
    let low = resolve_agy_model_info(&config, Some("gemini-4-argon-low"));
    assert_eq!(low.model.as_deref(), Some("gemini-4-argon"));
    assert_eq!(low.thinking_level.as_deref(), Some("low"));
}

#[test]
fn agy_user_settings_change_parses_model_selection_and_follows_step_recency() {
    let change_to_argon_low = "<USER_REQUEST>\nContinue\n</USER_REQUEST>\n<USER_SETTINGS_CHANGE>\nThe user changed setting `Model Selection` from Gemini 3.8 Flash (High) to Gemini 4 Argon (Low). No need to comment on this change; just continue fulfilling the user's request.\n</USER_SETTINGS_CHANGE>";
    assert_eq!(
        parse_settings_notice(change_to_argon_low).as_deref(),
        Some("gemini-4-argon-low")
    );
    let change_to_sonnet_high = "<USER_SETTINGS_CHANGE>\nThe user changed setting `Model Selection` from Gemini 4 Argon (Low) to Claude Sonnet 5.5 (High).\n</USER_SETTINGS_CHANGE>";
    assert_eq!(
        parse_settings_notice(change_to_sonnet_high).as_deref(),
        Some("claude-sonnet-5-5-high")
    );

    let settings_step = serde_json::json!({
        "type": "CORTEX_STEP_TYPE_USER_INPUT",
        "status": "CORTEX_STEP_STATUS_DONE",
        "content": change_to_argon_low,
    });
    // `<USER_SETTINGS_CHANGE>` newer than the last generator step wins.
    assert_agy_steps_model(
        &[
            planner_step("MODEL_PLACEHOLDER_M318"),
            settings_step.clone(),
        ],
        Some("gemini-4-argon-low"),
    );
    // Generator step newer than `<USER_SETTINGS_CHANGE>` wins.
    assert_agy_steps_model(
        &[settings_step, planner_step("MODEL_PLACEHOLDER_M318")],
        Some("MODEL_PLACEHOLDER_M318"),
    );

    // Tool-output (`GENERIC` / `MODEL` / `CORTEX_STEP_TYPE_RUN_COMMAND`) and `SYSTEM_MESSAGE`
    // steps carrying `<USER_SETTINGS_CHANGE>` are ignored and never override `PLANNER_RESPONSE`.
    for non_user_step in [
        serde_json::json!({
            "step_index": 2,
            "type": "GENERIC",
            "source": "MODEL",
            "content": change_to_argon_low,
        }),
        serde_json::json!({
            "step_index": 2,
            "type": "CORTEX_STEP_TYPE_RUN_COMMAND",
            "content": change_to_argon_low,
        }),
        serde_json::json!({
            "step_index": 2,
            "type": "SYSTEM_MESSAGE",
            "source": "SYSTEM",
            "content": change_to_argon_low,
        }),
        serde_json::json!({
            "step_index": 2,
            "type": "USER_INPUT",
            "source": "SYSTEM",
            "content": change_to_argon_low,
        }),
        serde_json::json!({
            "step_index": 2,
            "type": "USER_INPUT",
            "source": "USER_EXPLICIT",
            "content": format!("<SYSTEM_MESSAGE>\n{change_to_sonnet_high}\n</SYSTEM_MESSAGE>"),
        }),
        serde_json::json!({
            "step_index": 2,
            "type": "USER_INPUT",
            "source": "USER_EXPLICIT",
            "content": format!("<USER_REQUEST>\n{change_to_sonnet_high}\n</USER_REQUEST>"),
        }),
    ] {
        assert_eq!(
            step_user_settings_change_model(&non_user_step, &catalog),
            None,
            "{non_user_step}"
        );
        assert_agy_steps_model(
            &[
                planner_step("MODEL_PLACEHOLDER_M318"),
                non_user_step.clone(),
            ],
            Some("MODEL_PLACEHOLDER_M318"),
        );
        let tail = format!(
            "{}\n{}\n",
            serde_json::json!({
                "step_index": 1,
                "type": "PLANNER_RESPONSE",
                "source": "MODEL",
                "content": "ok"
            }),
            non_user_step
        );
        assert_eq!(
            agy_transcript_tail_settings_model(&tail),
            None,
            "{non_user_step}"
        );
    }

    // Truncated parentheticals (`"(Hi"`) or unclosed `<USER_SETTINGS_CHANGE>` tags return `None`.
    for malformed in [
        "<USER_SETTINGS_CHANGE>\nThe user changed setting `Model Selection` from A to Gemini 4 Argon (Hi",
        "<USER_SETTINGS_CHANGE>\nThe user changed setting `Model Selection` from A to Gemini 4 Argon (Hi\n</USER_SETTINGS_CHANGE>",
        "<USER_SETTINGS_CHANGE>\nThe user changed setting `Model Selection` from A to (Hi.\n</USER_SETTINGS_CHANGE>",
        "<USER_SETTINGS_CHANGE>\nThe user changed setting `Model Selection` from A to Gemini 4 Argon (Unknown).\n</USER_SETTINGS_CHANGE>",
    ] {
        assert_eq!(parse_settings_notice(malformed), None, "{malformed}");
    }

    // `resolve_agy_model_info` matches configured models by `label` (e.g. `"GPT-OSS"` -> `gpt-oss-120b`)
    // and rejects truncated parenthetical strings.
    let config = parse_model_config(AGY_CONFIG_FIXTURE).expect("config parses");
    let gpt_oss = resolve_agy_model_info(&config, Some("GPT-OSS"));
    assert_eq!(gpt_oss.model.as_deref(), Some("gpt-oss-120b"));
    assert_eq!(gpt_oss.thinking_level.as_deref(), Some("medium"));
    let argon_label = resolve_agy_model_info(&config, Some("Gemini 4 Argon (Low)"));
    assert_eq!(argon_label.model.as_deref(), Some("gemini-4-argon"));
    assert_eq!(argon_label.thinking_level.as_deref(), Some("low"));
    let truncated_info = resolve_agy_model_info(&config, Some("Gemini 4 Argon (Hi"));
    assert_eq!(truncated_info.source, Some(ModelSource::ConfigDefault));
    assert_eq!(truncated_info.model.as_deref(), Some("gemini-3.8-flash"));
}

#[test]
fn agy_steps_without_a_usable_model_signal_name_no_model() {
    assert_agy_steps_model(&[], None);
    assert_agy_steps_model(&[tool_step(), tool_step()], None);
    // Whitespace-only and non-string values are ignored.
    assert_agy_steps_model(&[user_input_step(Some("  "), Some(""))], None);
    assert_agy_steps_model(
        &[
            serde_json::json!({ "metadata": { "generatorModel": "  " } }),
            serde_json::json!({ "metadata": { "modelUsage": { "model": " " } } }),
            serde_json::json!({ "metadata": { "generatorModel": 7 } }),
            serde_json::json!({
                "userInput": { "userConfig": { "plannerConfig": { "planModel": 7 } } }
            }),
            serde_json::json!({ "userInput": { "userConfig": { "plannerConfig": {} } } }),
        ],
        None,
    );
    // A blank signal on a newer step does not hide an older one.
    assert_agy_steps_model(
        &[
            planner_step("MODEL_PLACEHOLDER_M400"),
            serde_json::json!({ "metadata": { "generatorModel": "" } }),
            user_input_step(Some("  "), Some("")),
        ],
        Some("MODEL_PLACEHOLDER_M400"),
    );
    // No steps array at all.
    assert_eq!(parse_agy_generator_model(r#"{"trajectory":{}}"#), None);
    assert_eq!(parse_agy_generator_model(r#"{"status":"IDLE"}"#), None);
    // `userInput` is read from steps only, never from the body root or the trajectory.
    let misplaced = r#"{"userInput":{"userConfig":{"plannerConfig":{"planModel":"MODEL_PLACEHOLDER_M405"}}},"trajectory":{"userInput":{"userConfig":{"plannerConfig":{"planModel":"MODEL_PLACEHOLDER_M405"}}},"steps":[]}}"#;
    assert_eq!(parse_agy_generator_model(misplaced), None);
    assert_eq!(parse_agy_complete_generator_model(misplaced), None);
}

#[test]
fn agy_cut_off_bodies_ignore_the_requested_plan_model() {
    // The string scan is for the tail-steps call; it never reads planModel.
    let cut = r#"{"trajectory":{"steps":[{"type":"CORTEX_STEP_TYPE_USER_INPUT","userInput":{"userConfig":{"plannerConfig":{"planModel":"MODEL_PLACEHOLDER_M405"}}}},{"metadata":{"generatorMo"#;
    assert_eq!(parse_agy_generator_model(cut), None);
    assert_eq!(parse_agy_complete_generator_model(cut), None);
    let cut_with_step = r#"{"trajectory":{"steps":[{"type":"CORTEX_STEP_TYPE_USER_INPUT","userInput":{"userConfig":{"plannerConfig":{"planModel":"MODEL_PLACEHOLDER_M405"}}}},{"metadata":{"generatorModel":"MODEL_PLACEHOLDER_M400"}},{"metadata":{"generatorMo"#;
    assert_eq!(
        parse_agy_generator_model(cut_with_step).as_deref(),
        Some("MODEL_PLACEHOLDER_M400")
    );
    assert_eq!(parse_agy_complete_generator_model(cut_with_step), None);
}

#[test]
fn agy_requested_plan_model_from_a_step_resolves_as_a_placeholder_or_an_effort_suffixed_id() {
    let config = parse_model_config(AGY_PENDING_CONFIG_FIXTURE).expect("config parses");
    for (value, model, level) in [
        ("MODEL_PLACEHOLDER_M417", "gemini-4-argon", Some("high")),
        ("MODEL_PLACEHOLDER_M405", "claude-sonnet-5-5", Some("high")),
        ("claude-sonnet-5-5-high", "claude-sonnet-5-5", Some("high")),
        ("gpt-oss-120b-medium", "gpt-oss-120b", Some("medium")),
    ] {
        let [body, _] = agy_step_bodies(&[user_input_step(Some(value), None)]);
        let found = parse_agy_complete_generator_model(&body);
        assert_eq!(found.as_deref(), Some(value));
        let info = resolve_agy_model_info(&config, found.as_deref());
        assert_eq!(info.model.as_deref(), Some(model), "{value}");
        assert_eq!(info.thinking_level.as_deref(), level, "{value}");
    }
}

#[test]
fn agy_pending_plan_model_resolves_as_a_placeholder_or_an_effort_suffixed_id() {
    let config = parse_model_config(AGY_PENDING_CONFIG_FIXTURE).expect("config parses");
    for (value, model, level) in [
        // Placeholders come from the model config.
        ("MODEL_PLACEHOLDER_M417", "gemini-4-argon", Some("high")),
        ("MODEL_PLACEHOLDER_M405", "claude-sonnet-5-5", Some("high")),
        ("MODEL_PLACEHOLDER_M400", "claude-opus-5-5", Some("low")),
        ("MODEL_PLACEHOLDER_M319", "gemini-3.8-flash", Some("medium")),
        ("MODEL_PLACEHOLDER_M318", "gemini-3.8-flash", Some("high")),
        ("MODEL_PLACEHOLDER_M320", "gemini-3.8-flash", Some("low")),
        ("MODEL_PLACEHOLDER_M401", "claude-opus-5-5", Some("medium")),
        ("MODEL_PLACEHOLDER_M402", "claude-opus-5-5", Some("high")),
        ("MODEL_PLACEHOLDER_M403", "claude-sonnet-5-5", Some("low")),
        (
            "MODEL_PLACEHOLDER_M404",
            "claude-sonnet-5-5",
            Some("medium"),
        ),
        ("MODEL_PLACEHOLDER_M418", "gemini-4-argon", Some("medium")),
        ("MODEL_PLACEHOLDER_M419", "gemini-4-argon", Some("low")),
        (
            "MODEL_OPENAI_GPT_OSS_120B_MEDIUM",
            "gpt-oss-120b",
            Some("medium"),
        ),
        // Effort-suffixed ids, in the config or not, keep their effort.
        ("claude-sonnet-5-5-high", "claude-sonnet-5-5", Some("high")),
        ("gemini-4-argon-medium", "gemini-4-argon", Some("medium")),
        ("gpt-oss-120b-medium", "gpt-oss-120b", Some("medium")),
        ("Claude-Sonnet-5-5-HIGH", "claude-sonnet-5-5", Some("high")),
        ("claude-opus-5-5-low", "claude-opus-5-5", Some("low")),
    ] {
        let info = resolve_agy_model_info(&config, Some(value));
        assert_eq!(info.model.as_deref(), Some(model), "{value}");
        assert_eq!(info.thinking_level.as_deref(), level, "{value}");
    }
    // An unknown placeholder still falls back to the config default.
    let info = resolve_agy_model_info(&config, Some("MODEL_PLACEHOLDER_M9999"));
    assert_eq!(info.model.as_deref(), Some("gemini-3.8-flash"));
    assert_eq!(info.thinking_level.as_deref(), Some("medium"));
}

#[test]
fn agy_default_model_fallback_is_flagged_and_a_trajectory_model_is_not() {
    let config = parse_model_config(AGY_CONFIG_FIXTURE).expect("config parses");
    // The trajectory's own model, by placeholder or as a plain id: not a guess.
    for found in [Some("MODEL_PLACEHOLDER_M417"), Some("Some-Model-Low")] {
        let info = resolve_agy_model_info(&config, found);
        assert!(info.model.is_some(), "{found:?}");
        assert_eq!(info.source, Some(ModelSource::Observed), "{found:?}");
    }
    // No trajectory model, or one the config does not know: the default stands in.
    for found in [None, Some("MODEL_PLACEHOLDER_M000")] {
        let info = resolve_agy_model_info(&config, found);
        assert_eq!(info.model.as_deref(), Some("gemini-3.8-flash"), "{found:?}");
        assert_eq!(info.source, Some(ModelSource::ConfigDefault), "{found:?}");
    }
    // With no default either, there is no model and nothing to flag.
    let mut bare = config.clone();
    bare.default_placeholder = None;
    let info = resolve_agy_model_info(&bare, None);
    assert_eq!(info.model, None);
    assert_eq!(info.source, None);
}

#[test]
fn agy_steps_responses_parse_under_steps_and_trajectory_steps() {
    assert_eq!(
        parse_agy_generator_model(AGY_STEPS_FIXTURE).as_deref(),
        Some("MODEL_PLACEHOLDER_M417")
    );
    assert_eq!(
        parse_agy_generator_model(
            r#"{"trajectory":{"steps":[{"metadata":{"generatorModel":"MODEL_PLACEHOLDER_M420"}}]}}"#
        )
        .as_deref(),
        Some("MODEL_PLACEHOLDER_M420")
    );
    assert!(parse_agy_generator_model(r#"{"steps":[{"metadata":{}}]}"#).is_none());
    assert!(parse_agy_generator_model(r#"{"steps":[]}"#).is_none());
    assert!(parse_agy_generator_model("{}").is_none());
}

#[test]
fn agy_xhigh_and_unsuffixed_models_preserve_native_ids_and_parse_settings_changes() {
    assert!(is_effort("xhigh"));
    assert_eq!(
        split_agy_thinking_suffix("gemini-helium-xhigh"),
        ("gemini-helium".to_owned(), Some("xhigh".to_owned()))
    );
    assert_eq!(
        agy_cli_model_id("gemini-helium-xhigh", None),
        "gemini-helium-xhigh"
    );
    assert_eq!(
        agy_cli_model_id("gemini-helium", Some("XHIGH")),
        "gemini-helium-xhigh"
    );
    assert_eq!(
        agy_cli_model_id("gemini-pro-orchestrator-neon", None),
        "gemini-pro-orchestrator-neon"
    );
    assert_eq!(
        agy_cli_model_id("gemini-pro-orchestrator", Some("high")),
        "gemini-pro-orchestrator"
    );
    assert!(has_double_thinking_suffix("gemini-helium-xhigh-medium"));
    assert!(has_double_thinking_suffix("gemini-4-neon-high-low"));
    assert!(!has_double_thinking_suffix("gemini-helium-xhigh"));
    assert!(!has_double_thinking_suffix("gemini-pro-orchestrator-neon"));

    let xhigh_notice = "<USER_SETTINGS_CHANGE>\nThe user changed setting `Model Selection` from None to Gemini Helium (XHigh).\n</USER_SETTINGS_CHANGE>";
    assert_eq!(
        parse_settings_notice(xhigh_notice).as_deref(),
        Some("gemini-helium-xhigh")
    );
    let orchestrator_notice = "<USER_SETTINGS_CHANGE>\nThe user changed setting `Model Selection` from Gemini Neon (XHigh) to Orchestrator (Neon).\n</USER_SETTINGS_CHANGE>";
    assert_eq!(
        parse_settings_notice(orchestrator_notice).as_deref(),
        Some("gemini-pro-orchestrator-neon")
    );
    let carbon_orch = "<USER_SETTINGS_CHANGE>\nThe user changed setting `Model Selection` from None to Orchestrator (Carbon).\n</USER_SETTINGS_CHANGE>";
    assert_eq!(
        parse_settings_notice(carbon_orch).as_deref(),
        Some("gemini-pro-orchestrator")
    );

    let config = parse_model_config(
        r#"{
            "clientModelConfigs": [
                {"label":"Gemini Helium (XHigh)","modelId":"gemini-helium-xhigh","modelOrAlias":{"model":"MODEL_PLACEHOLDER_M501"}},
                {"label":"Orchestrator (Neon)","modelId":"gemini-pro-orchestrator-neon","modelOrAlias":{"model":"MODEL_PLACEHOLDER_M502"}}
            ]
        }"#,
    )
    .expect("config parses");
    let helium = resolve_agy_model_info(&config, Some("MODEL_PLACEHOLDER_M501"));
    assert_eq!(helium.model.as_deref(), Some("gemini-helium"));
    assert_eq!(helium.thinking_level.as_deref(), Some("xhigh"));
    let orch = resolve_agy_model_info(&config, Some("Orchestrator (Neon)"));
    assert_eq!(orch.model.as_deref(), Some("gemini-pro-orchestrator-neon"));
    assert_eq!(orch.thinking_level, None);
}

#[test]
fn resolve_model_normalizes_dotted_display_names_against_config_when_catalog_is_empty() {
    let config = parse_model_config(AGY_PENDING_CONFIG_FIXTURE).expect("config parses");
    assert_eq!(
        config.base_model_ids(),
        strings(&[
            "gemini-4-argon",
            "claude-sonnet-5-5",
            "claude-opus-5-5",
            "gemini-3.8-flash",
            "gpt-oss-120b",
        ])
    );

    let info = resolve_model(&config, Some("Claude Sonnet 5.5 (High)"), &Vec::new);
    assert_eq!(info.model.as_deref(), Some("claude-sonnet-5-5"));
    assert_eq!(info.thinking_level.as_deref(), Some("high"));
    assert_eq!(info.source, Some(ModelSource::Observed));
    assert!(
        info.available_models
            .iter()
            .any(|model| model == "claude-sonnet-5-5")
    );
}
