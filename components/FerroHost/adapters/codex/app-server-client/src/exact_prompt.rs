//! Single-connection prompt delivery for a journaled exact thread.
use super::*;

// Stable 0.172.0 was verified with experimentalApi for same-socket queue add
// on loaded idle and active threads. Queue inspection has its own version floor.
const MIN_QUEUE_ADD_VERSION: Version = Version::new(0, 172, 0);
const ADD_METHOD: &str = "thread/queue/add";
const ADD_ID: i64 = 3;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CodexExactPromptIntent {
    Ordinary,
    OwnerSendNow,
}

#[derive(Debug, PartialEq, Eq)]
pub enum CodexExactPromptAck {
    Queued,
    Steered(CodexSteerAck),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CodexQueueAddRefusal {
    Unsupported,
    RequestTooLarge,
    Rejected { code: i64 },
}

impl std::fmt::Display for CodexQueueAddRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unsupported => f.write_str("Codex app-server does not support native queue add."),
            Self::RequestTooLarge => f.write_str("Codex queue request exceeds the size limit."),
            Self::Rejected { code } => {
                write!(f, "Codex app-server refused queue add (code {code}).")
            }
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum CodexExactPromptError {
    /// An exact thread could not be proven, or the owner's steering request failed.
    Steer(CodexSteerError),
    QueueRefused(CodexQueueAddRefusal),
    /// The queue write might have been accepted. It must not be replayed.
    QueueUnconfirmed,
}

/// Prove the thread and submit exactly one mutation on that connection. Ordinary
/// delivery can enqueue to a proven unloaded thread without resuming it. Owner
/// Send Now steers the latest proven active turn or enqueues after observing idle.
pub fn submit_exact_prompt(
    sock: &Path,
    thread_id: &str,
    text: &str,
    message_id: &str,
    intent: CodexExactPromptIntent,
    timeout: Duration,
    check_socket: impl Fn(&Path) -> io::Result<()>,
) -> Result<CodexExactPromptAck, CodexExactPromptError> {
    use CodexExactPromptError::{QueueRefused, Steer};
    use CodexSteerRefusalReason as Reason;
    use CodexSteerStage as Stage;

    let refuse = |stage, reason, message| Steer(CodexSteerError::refused(stage, reason, message));
    let deadline = Instant::now().checked_add(timeout).ok_or_else(|| {
        refuse(
            Stage::Connect,
            Reason::Transport,
            "invalid Codex socket deadline",
        )
    })?;
    if thread_id.len() > MAX_STEER_INPUT || text.len() > MAX_STEER_INPUT {
        return Err(QueueRefused(CodexQueueAddRefusal::RequestTooLarge));
    }
    if thread_id.trim().is_empty() || !valid_submission_id(message_id) {
        return Err(refuse(
            Stage::Route,
            Reason::InvalidResponse,
            "invalid exact Codex prompt identity",
        ));
    }
    if intent == CodexExactPromptIntent::OwnerSendNow {
        encode_steering_request(io::sink(), thread_id, "", text).map_err(Steer)?;
    }

    let stream = connect_for_steering(sock, deadline, &check_socket).map_err(|_| {
        refuse(
            Stage::Connect,
            Reason::Transport,
            "could not connect to the Codex control socket",
        )
    })?;
    let mut conn = Conn {
        stream,
        rbuf: Vec::new(),
        rng: SystemRandom::new(),
        deadline,
    };
    conn.handshake().map_err(|_| {
        refuse(
            Stage::Handshake,
            Reason::Transport,
            "could not upgrade the Codex control socket",
        )
    })?;
    conn.send_json(&json!({"id": 1, "method": "initialize", "params": queue_init_params()}))
        .map_err(|_| {
            refuse(
                Stage::Initialize,
                Reason::Transport,
                "could not send Codex initialize",
            )
        })?;
    let initialize =
        exact_steering_reply(&mut conn, 1, "initialize", Stage::Initialize).map_err(Steer)?;
    conn.send_json(&json!({"method": "initialized", "params": {}}))
        .map_err(|_| {
            refuse(
                Stage::Initialize,
                Reason::Transport,
                "could not finish Codex initialize",
            )
        })?;
    conn.send_json(&json!({
        "id": 2, "method": "thread/read",
        "params": {"threadId": thread_id, "includeTurns": false},
    }))
    .map_err(|_| {
        refuse(
            Stage::ThreadRead,
            Reason::Transport,
            "could not send Codex thread/read",
        )
    })?;
    let metadata =
        exact_steering_reply(&mut conn, 2, "thread/read", Stage::ThreadRead).map_err(Steer)?;
    let thread = &metadata["thread"];
    if thread["id"].as_str() != Some(thread_id) {
        return Err(refuse(
            Stage::ThreadRead,
            Reason::InvalidResponse,
            "thread/read did not prove the requested thread identity",
        ));
    }
    // Recheck the pathname after proving the thread, at the first mutation boundary.
    let check_before_write = || {
        check_socket(sock).map_err(|_| {
            CodexSteerError::refused(
                Stage::Connect,
                Reason::Transport,
                "Codex control socket identity changed during preflight",
            )
        })
    };
    let owner = intent == CodexExactPromptIntent::OwnerSendNow;
    let refusal = match thread["status"]["type"].as_str() {
        Some("notLoaded") if owner => Reason::NotLoaded,
        Some("active" | "idle")
            if owner && thread["canAcceptDirectInput"].as_bool() != Some(true) =>
        {
            Reason::DirectInputUnavailable
        }
        Some("active") if owner => {
            return steer_proven_active_thread(
                &mut conn,
                thread_id,
                text,
                exact_steering_reply,
                check_before_write,
            )
            .map(CodexExactPromptAck::Steered)
            .map_err(Steer);
        }
        Some("active" | "idle" | "notLoaded") => {
            // A turn can start after the idle observation. Queue add has no
            // atomic idle precondition and applies Codex's normal FIFO behavior.
            let supports_add = extract_codex_server_version(&initialize)
                .and_then(|version| Version::parse(version).ok())
                .is_some_and(|version| version.cmp_precedence(&MIN_QUEUE_ADD_VERSION).is_ge());
            if !supports_add {
                return Err(QueueRefused(CodexQueueAddRefusal::Unsupported));
            }
            return queue_add(&mut conn, thread_id, message_id, text, check_before_write);
        }
        Some("systemError") => Reason::NotActive,
        _ => Reason::InvalidResponse,
    };
    Err(refuse(
        Stage::ThreadRead,
        refusal,
        "thread/read did not prove an eligible Codex thread",
    ))
}

fn exact_steering_reply(
    conn: &mut Conn,
    id: i64,
    method: &str,
    stage: CodexSteerStage,
) -> Result<Value, CodexSteerError> {
    use CodexSteerRefusalReason as Reason;
    // Do not include server-supplied error text or close reasons in journal results.
    match conn.await_exact_rpc_reply(id, method) {
        Ok(Ok(result)) => Ok(result),
        Ok(Err(error)) => match refusal_code(&error) {
            Some(code) => Err(CodexSteerError::refused(
                stage,
                if code == -32601 {
                    Reason::Unsupported
                } else {
                    Reason::Rejected
                },
                format!("Codex app-server refused {method} (code {code})"),
            )),
            None => Err(CodexSteerError::failure(
                stage,
                Reason::Rejected,
                format!("Codex app-server could not confirm {method}"),
            )),
        },
        Err(_) => Err(CodexSteerError::failure(
            stage,
            Reason::InvalidResponse,
            format!("Codex app-server did not return a valid {method} reply"),
        )),
    }
}

fn refusal_code(error: &Value) -> Option<i64> {
    error["code"]
        .as_i64()
        .filter(|code| matches!(code, -32602..=-32600) && error["message"].is_string())
}

fn valid_submission_id(id: &str) -> bool {
    // The vendor schema defines an opaque string. Accept bounded identifier tokens,
    // including the UUIDs produced by the supported app-server versions.
    !id.is_empty()
        && id.len() <= 128
        && id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
}

fn queue_add(
    conn: &mut Conn,
    thread_id: &str,
    message_id: &str,
    text: &str,
    check_before_write: impl FnOnce() -> Result<(), CodexSteerError>,
) -> Result<CodexExactPromptAck, CodexExactPromptError> {
    use CodexExactPromptError::{QueueRefused, QueueUnconfirmed};
    #[derive(Serialize)]
    struct Request<'a> {
        id: i64,
        method: &'static str,
        params: Params<'a>,
    }
    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    struct Params<'a> {
        thread_id: &'a str,
        client_user_message_id: &'a str,
        input: [Input<'a>; 1],
    }
    #[derive(Serialize)]
    struct Input<'a> {
        r#type: &'static str,
        text: &'a str,
    }
    let mut bytes = Vec::new();
    serde_json::to_writer(
        BoundedWriter {
            inner: &mut bytes,
            left: MAX_MESSAGE,
        },
        &Request {
            id: ADD_ID,
            method: ADD_METHOD,
            params: Params {
                thread_id,
                client_user_message_id: message_id,
                input: [Input {
                    r#type: "text",
                    text,
                }],
            },
        },
    )
    .map_err(|_| QueueRefused(CodexQueueAddRefusal::RequestTooLarge))?;
    check_before_write().map_err(CodexExactPromptError::Steer)?;
    conn.send(OP_TEXT, &bytes).map_err(|_| QueueUnconfirmed)?;
    let result = match conn.await_exact_rpc_reply(ADD_ID, ADD_METHOD) {
        Ok(Ok(result)) => {
            let ack = &result["queuedSubmission"];
            let echoed_text = ack["input"]
                .as_array()
                .and_then(|items| match items.as_slice() {
                    [item] => item.as_object(),
                    _ => None,
                })
                .filter(|item| {
                    item.get("type").and_then(Value::as_str) == Some("text")
                        && item
                            .get("text_elements")
                            .is_none_or(|elements| elements.as_array().is_some_and(Vec::is_empty))
                })
                .and_then(|item| item.get("text"))
                .and_then(Value::as_str);
            if ack["id"].as_str().is_some_and(valid_submission_id)
                && ack["clientUserMessageId"].as_str() == Some(message_id)
                && echoed_text == Some(text)
                && ack
                    .get("responsesapiClientMetadata")
                    .is_none_or(Value::is_null)
                && [result.get("threadId"), ack.get("threadId")]
                    .into_iter()
                    .flatten()
                    .all(|id| id.as_str() == Some(thread_id))
            {
                Ok(CodexExactPromptAck::Queued)
            } else {
                Err(QueueUnconfirmed)
            }
        }
        Ok(Err(error)) => Err(queue_refusal(&error).map_or(QueueUnconfirmed, QueueRefused)),
        Err(_) => Err(QueueUnconfirmed),
    };
    let _ = conn.send(OP_CLOSE, &1000u16.to_be_bytes());
    result
}

// Codex also uses -32600 for failures beyond JSON-RPC validation. Only known
// protocol refusals establish that the server declined this mutation.
fn queue_refusal(error: &Value) -> Option<CodexQueueAddRefusal> {
    let code = refusal_code(error)?;
    let message = error["message"].as_str()?;
    match code {
        -32601 => Some(CodexQueueAddRefusal::Unsupported),
        -32602 => Some(CodexQueueAddRefusal::Rejected { code }),
        -32600
            if message == "thread/queue/add requires experimentalApi capability"
                || message.starts_with("Invalid request: unknown variant `thread/queue/add`,") =>
        {
            Some(CodexQueueAddRefusal::Unsupported)
        }
        -32600 if message == "Not initialized" => Some(CodexQueueAddRefusal::Rejected { code }),
        _ => None,
    }
}
