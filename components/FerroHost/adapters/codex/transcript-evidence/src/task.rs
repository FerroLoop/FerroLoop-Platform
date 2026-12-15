//! Typed evidence from individual native rollout rows.

use serde_json::Value;

use super::{RESPONSE_ITEM, RolloutRecord, response_item};

/// What a single rollout row reports about a native task.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TaskRecord<'a> {
    Start {
        id: Option<&'a str>,
        trigger: Option<TaskTrigger>,
        attribution_id: Option<&'a str>,
        has_parent: bool,
    },
    Terminal {
        id: Option<&'a str>,
        outcome: TaskOutcome<'a>,
    },
    Progress {
        id: Option<&'a str>,
        /// A present, non-null ID failed native ID validation.
        malformed_id: bool,
        message: Option<TaskMessage<'a>>,
    },
    Other,
}

/// Native start attribution. An unrecognized string remains distinct from an absent trigger.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TaskTrigger {
    Queue,
    User,
    Other,
}

/// The outcome named by a task's terminal row.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TaskOutcome<'a> {
    Aborted,
    Completed(ReportedAnswer<'a>),
}

/// The answer field of a completion row, which distinguishes explicit null from missing data.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReportedAnswer<'a> {
    Text(&'a str),
    Null,
    Unknown,
}

/// Message evidence associated with progress in a native task.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TaskMessage<'a> {
    /// The harness can insert environment context under the user role before the first input.
    EnvironmentContext { id: Option<&'a str> },
    User {
        id: Option<&'a str>,
        text: Option<&'a str>,
    },
    Assistant {
        phase: AnswerPhase,
        text: Option<&'a str>,
    },
}

/// Explicit final answer or an assistant message from a rollout with no phase on the row.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AnswerPhase {
    Final,
    Unphased,
}

/// Read the native session ID from a session metadata row.
pub fn rollout_session_id(row: &Value) -> Option<&str> {
    if row["type"] != "session_meta" {
        return None;
    }
    native_id(&row["payload"]["id"])
}

/// Decode native task evidence, preserving recognized rows even when their IDs are invalid.
pub fn task_record(row: &Value) -> TaskRecord<'_> {
    let payload = &row["payload"];
    match (row["type"].as_str(), payload["type"].as_str()) {
        (Some("event_msg"), Some("task_started")) => {
            let attribution = &payload["turn_attribution"];
            TaskRecord::Start {
                id: native_id(&payload["turn_id"]),
                trigger: attribution["turn_trigger"]
                    .as_str()
                    .map(|trigger| match trigger {
                        "queue" => TaskTrigger::Queue,
                        "user" => TaskTrigger::User,
                        _ => TaskTrigger::Other,
                    }),
                attribution_id: native_id(&attribution["turn_id"]),
                has_parent: !attribution["parent_turn_id"].is_null(),
            }
        }
        (Some("event_msg"), Some("task_complete")) => TaskRecord::Terminal {
            id: native_id(&payload["turn_id"]),
            outcome: TaskOutcome::Completed(match payload.get("last_agent_message") {
                Some(Value::String(text)) => ReportedAnswer::Text(text),
                Some(Value::Null) => ReportedAnswer::Null,
                _ => ReportedAnswer::Unknown,
            }),
        },
        (Some("event_msg"), Some("turn_aborted")) => TaskRecord::Terminal {
            id: native_id(&payload["turn_id"]),
            outcome: TaskOutcome::Aborted,
        },
        (
            Some("event_msg"),
            Some(
                "item_started" | "item_completed" | "user_message" | "agent_message"
                | "agent_reasoning",
            ),
        )
        | (Some("turn_context" | "token_usage_record"), _) => progress(&payload["turn_id"], None),
        (Some(RESPONSE_ITEM), _) => task_response_item(payload),
        _ => TaskRecord::Other,
    }
}

fn task_response_item(payload: &Value) -> TaskRecord<'_> {
    let metadata = &payload["internal_chat_message_metadata_passthrough"];
    let message = match response_item(payload) {
        RolloutRecord::Message {
            role: "user",
            content,
        } => {
            let id = native_id(&payload["id"]);
            let text = single_text_part(content, "input_text");
            Some(if is_harness_environment(metadata, text) {
                TaskMessage::EnvironmentContext { id }
            } else {
                TaskMessage::User { id, text }
            })
        }
        RolloutRecord::Message {
            role: "assistant",
            content,
        } => {
            let phase = &payload["phase"];
            let phase = if phase.is_null() {
                Some(AnswerPhase::Unphased)
            } else if phase == "final_answer" {
                Some(AnswerPhase::Final)
            } else {
                None
            };
            phase.map(|phase| TaskMessage::Assistant {
                phase,
                text: single_text_part(content, "output_text")
                    .filter(|text| !text.trim().is_empty()),
            })
        }
        RolloutRecord::Reasoning(_)
        | RolloutRecord::ToolCall { .. }
        | RolloutRecord::ToolOutput(_) => None,
        RolloutRecord::Ignored | RolloutRecord::Message { .. } => return TaskRecord::Other,
    };
    progress(&metadata["turn_id"], message)
}

fn is_harness_environment(metadata: &Value, text: Option<&str>) -> bool {
    // Text alone is ambiguous: an operator can submit the same markup verbatim.
    let (Some([kind]), Some([item])) = (
        metadata["content_item_kinds"].as_array().map(Vec::as_slice),
        metadata["content_item_metadata"]
            .as_array()
            .map(Vec::as_slice),
    ) else {
        return false;
    };
    kind == "environments.environment_context"
        && item["provenance"]["type"] == "harness"
        && item["provenance"]["hook"].as_bool() == Some(false)
        && text.is_some_and(|text| {
            text.starts_with("<environment_context>") && text.ends_with("</environment_context>")
        })
}

fn native_id(value: &Value) -> Option<&str> {
    value.as_str().filter(|id| !id.trim().is_empty())
}

fn progress<'a>(raw_id: &'a Value, message: Option<TaskMessage<'a>>) -> TaskRecord<'a> {
    let id = native_id(raw_id);
    TaskRecord::Progress {
        id,
        malformed_id: !raw_id.is_null() && id.is_none(),
        message,
    }
}

fn single_text_part<'a>(content: Option<&'a Value>, part_type: &str) -> Option<&'a str> {
    let [part] = content?.as_array()?.as_slice() else {
        return None;
    };
    if part["type"] != part_type {
        return None;
    }
    part["text"].as_str()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn session_metadata_requires_a_nonblank_string_id() {
        assert_eq!(
            rollout_session_id(&json!({"type": "session_meta", "payload": {"id": " exact "}})),
            Some(" exact ")
        );
        for row in [
            json!({"type": "session_meta"}),
            json!({"type": "session_meta", "payload": {"id": "\u{2003}"}}),
            json!({"type": "session_meta", "payload": {"id": 42}}),
            json!({"type": "turn_context", "payload": {"id": "exact"}}),
        ] {
            assert_eq!(rollout_session_id(&row), None, "{row}");
        }
    }

    #[test]
    fn start_keeps_the_task_and_attributed_ids_independent() {
        for (trigger, expected) in [
            (json!("queue"), Some(TaskTrigger::Queue)),
            (json!("user"), Some(TaskTrigger::User)),
            (json!("Queue"), Some(TaskTrigger::Other)),
            (json!(""), Some(TaskTrigger::Other)),
            (json!(42), None),
            (Value::Null, None),
        ] {
            let row = json!({"type": "event_msg", "payload": {
                "type": "task_started", "turn_id": "task",
                "turn_attribution": {"turn_id": "other", "turn_trigger": trigger, "parent_turn_id": false}
            }});
            assert_eq!(
                task_record(&row),
                TaskRecord::Start {
                    id: Some("task"),
                    trigger: expected,
                    attribution_id: Some("other"),
                    has_parent: true,
                }
            );
        }
        for attribution in [
            Value::Null,
            json!({}),
            json!({"turn_id": "", "parent_turn_id": null}),
        ] {
            assert_eq!(
                task_record(&json!({"type": "event_msg", "payload": {
                    "type": "task_started", "turn_id": " ", "turn_attribution": attribution
                }})),
                TaskRecord::Start {
                    id: None,
                    trigger: None,
                    attribution_id: None,
                    has_parent: false,
                }
            );
        }
    }

    #[test]
    fn terminals_distinguish_an_explicit_null_answer_from_missing_or_malformed_data() {
        let mut row =
            json!({"type": "event_msg", "payload": {"type": "task_complete", "turn_id": "task"}});
        assert_eq!(
            task_record(&row),
            TaskRecord::Terminal {
                id: Some("task"),
                outcome: TaskOutcome::Completed(ReportedAnswer::Unknown),
            }
        );
        for (answer, expected) in [
            (Value::Null, ReportedAnswer::Null),
            (json!([]), ReportedAnswer::Unknown),
            (json!(""), ReportedAnswer::Text("")),
            (json!(" answer "), ReportedAnswer::Text(" answer ")),
        ] {
            row["payload"]["last_agent_message"] = answer;
            assert_eq!(
                task_record(&row),
                TaskRecord::Terminal {
                    id: Some("task"),
                    outcome: TaskOutcome::Completed(expected),
                }
            );
        }
        assert_eq!(
            task_record(
                &json!({"type": "event_msg", "payload": {"type": "turn_aborted", "turn_id": 1}})
            ),
            TaskRecord::Terminal {
                id: None,
                outcome: TaskOutcome::Aborted
            }
        );
    }

    #[test]
    fn progress_distinguishes_malformed_ids_from_null_or_absent_ids() {
        let mut row = json!({"type": "turn_context", "payload": {}});
        assert_eq!(
            task_record(&row),
            TaskRecord::Progress {
                id: None,
                malformed_id: false,
                message: None
            }
        );
        for (id, expected, malformed_id) in [
            (Value::Null, None, false),
            (json!(" \t"), None, true),
            (json!({}), None, true),
            (json!(4), None, true),
            (json!(" task "), Some(" task "), false),
        ] {
            row["payload"]["turn_id"] = id;
            assert_eq!(
                task_record(&row),
                TaskRecord::Progress {
                    id: expected,
                    malformed_id,
                    message: None
                }
            );
        }
    }

    #[test]
    fn progress_interprets_only_the_recognized_native_record_shapes() {
        for row in [
            json!({"type": "token_usage_record", "payload": {"turn_id": "task"}}),
            json!({"type": "event_msg", "payload": {"type": "item_completed", "turn_id": "task"}}),
            json!({"type": "response_item", "payload": {"type": "reasoning", "internal_chat_message_metadata_passthrough": {"turn_id": "task"}}}),
            json!({"type": "response_item", "payload": {"type": "function_call", "name": "tool", "internal_chat_message_metadata_passthrough": {"turn_id": "task"}}}),
            json!({"type": "response_item", "payload": {"type": "function_call_output", "output": null, "internal_chat_message_metadata_passthrough": {"turn_id": "task"}}}),
        ] {
            assert_eq!(
                task_record(&row),
                TaskRecord::Progress {
                    id: Some("task"),
                    malformed_id: false,
                    message: None
                },
                "{row}"
            );
        }
        for row in [
            json!({"type": "event_msg", "payload": {"type": "unknown", "turn_id": "task"}}),
            json!({"type": "response_item"}),
            json!({"type": "response_item", "payload": {"type": "function_call"}}),
            json!({"type": "response_item", "payload": {"type": "function_call_output"}}),
            json!({"type": "response_item", "payload": {"type": "message", "role": "developer"}}),
        ] {
            assert_eq!(task_record(&row), TaskRecord::Other, "{row}");
        }
    }

    #[test]
    fn user_message_requires_exactly_one_input_text_part_for_text_evidence() {
        for (content, text) in [
            (
                json!([{"type": "input_text", "text": " exact "}]),
                Some(" exact "),
            ),
            (json!([{"type": "input_text", "text": ""}]), Some("")),
            (json!([{"type": "input_text", "text": 3}]), None),
            (json!([{"type": "output_text", "text": "read"}]), None),
            (
                json!([{"type": "input_text", "text": "one"}, {"type": "input_text", "text": "two"}]),
                None,
            ),
            (json!([]), None),
            (Value::Null, None),
        ] {
            let row = json!({"type": "response_item", "payload": {
                "type": "message", "role": "user", "id": "message", "content": content,
                "internal_chat_message_metadata_passthrough": {"turn_id": "task"}
            }});
            assert_eq!(
                task_record(&row),
                TaskRecord::Progress {
                    id: Some("task"),
                    malformed_id: false,
                    message: Some(TaskMessage::User {
                        id: Some("message"),
                        text
                    }),
                }
            );
        }
        assert_eq!(
            task_record(
                &json!({"type": "response_item", "payload": {"type": "message", "role": "user", "id": 4, "turn_id": "outer"}})
            ),
            TaskRecord::Progress {
                id: None,
                malformed_id: false,
                message: Some(TaskMessage::User {
                    id: None,
                    text: None
                })
            }
        );
    }

    #[test]
    fn assistant_progress_keeps_final_phase_even_without_usable_text() {
        let output = json!([{"type": "output_text", "text": " answer "}]);
        let mut row =
            json!({"type": "response_item", "payload": {"type": "message", "content": output}});
        assert_eq!(
            task_record(&row),
            TaskRecord::Progress {
                id: None,
                malformed_id: false,
                message: Some(TaskMessage::Assistant {
                    phase: AnswerPhase::Unphased,
                    text: Some(" answer ")
                }),
            }
        );
        row["payload"]["role"] = json!("assistant");
        for phase in [json!("commentary"), json!(false)] {
            row["payload"]["phase"] = phase;
            assert_eq!(
                task_record(&row),
                TaskRecord::Progress {
                    id: None,
                    malformed_id: false,
                    message: None
                }
            );
        }
        row["payload"]["phase"] = json!("final_answer");
        for content in [
            json!([{"type": "output_text", "text": " \t"}]),
            json!([{"type": "input_text", "text": "wrong part type"}]),
            json!([{"type": "output_text", "text": 2}]),
            json!([{"type": "output_text", "text": "one"}, {"type": "output_text", "text": "two"}]),
            Value::Null,
        ] {
            row["payload"]["content"] = content;
            assert_eq!(
                task_record(&row),
                TaskRecord::Progress {
                    id: None,
                    malformed_id: false,
                    message: Some(TaskMessage::Assistant {
                        phase: AnswerPhase::Final,
                        text: None
                    }),
                }
            );
        }
    }
}
