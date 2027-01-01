//! Minimal client for the Codex app-server control socket.
//!
//! `codex queue --message "/compact"` injects the literal text as a chat turn; it does not run
//! the TUI slash command. Compaction is an app-server RPC (`thread/compact/start`), reachable
//! over the app-server's control socket, which speaks JSON-RPC over a WebSocket (RFC 6455) on a
//! Unix stream. This crate is that client: handshake, masked text frames, ping/pong, close and
//! fragmented messages, with an overall deadline. Nothing here falls back to `codex queue`.
//!
//! The wire shapes follow `codex app-server generate-json-schema`: JSON-RPC messages carry no
//! `"jsonrpc"` member, `initialize` takes `clientInfo {name, version}`, `initialized` is a
//! notification, and `thread/compact/start` takes `{threadId}`. Active-turn steering follows
//! the generated Codex 0.166.0 schema: metadata-only `thread/read`, latest `thread/turns/list`,
//! then `turn/steer` with an `expectedTurnId` precondition. Schema and mock coverage do not
//! establish that an installed daemon exposes or accepts these methods at runtime.

#![cfg(unix)]
use std::io::{self, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::{Duration, Instant};

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use ferrohost_codex_app_server_protocol::{
    Frame, OP_BINARY, OP_CLOSE, OP_PING, OP_PONG, OP_TEXT, decode_server_frame, encode_client_frame,
};
use ring::rand::{SecureRandom, SystemRandom};
use semver::Version;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

mod exact_prompt;
pub mod interactive;
mod interrupt;
pub use interrupt::PreparedInterrupt;
mod unique_json;
pub use exact_prompt::{
    CodexExactPromptAck, CodexExactPromptError, CodexExactPromptIntent, CodexQueueAddRefusal,
    submit_exact_prompt,
};

/// Earliest Codex app-server release eligible for a read-only `thread/queue/list` probe.
pub const MIN_CODEX_QUEUE_RPC_VERSION: &str = "0.167.0";
/// Bound version metadata shown in queue diagnostics after validating the original version.
const MAX_CODEX_VERSION_DISPLAY_LEN: usize = 64;
/// Page size requested from `thread/queue/list`. When `nextCursor` is non-null, `has_more`
/// marks the returned depth as a lower bound (`"at least N"`).
pub const CODEX_QUEUE_LIST_LIMIT: u32 = 100;
const _: () = assert!(CODEX_QUEUE_LIST_LIMIT > 0);
/// Longest a single socket read may block.
const IO_TIMEOUT: Duration = Duration::from_secs(5);
/// Largest reassembled message accepted from the server.
const MAX_MESSAGE: usize = 1024 * 1024;
/// Raw steering text and thread ID must each fit within this bound before any copying.
const MAX_STEER_INPUT: usize = 1024 * 1024;
/// Largest encoded steering JSON payload (WebSocket framing adds at most 14 bytes).
const MAX_STEER_REQUEST: usize = 1024 * 1024;
/// Longest RPC error text carried into an `Err`.
const MAX_ERROR_TEXT: usize = 300;
/// Ask the Codex app-server behind `sock` to compact `thread_id`. Returns once the server has
/// accepted the request (`thread/compact/start` replied with a result).
pub fn compact_thread(
    sock: &Path,
    thread_id: &str,
    timeout: Duration,
    check_socket: impl Fn(&Path) -> io::Result<()>,
) -> Result<(), String> {
    let deadline = Instant::now()
        .checked_add(timeout)
        .ok_or("invalid Codex compaction deadline")?;
    if thread_id.trim().is_empty() || thread_id.len() > MAX_STEER_INPUT {
        return Err("invalid Codex compaction thread identity".into());
    }
    let stream = connect_for_steering(sock, deadline, &check_socket).map_err(|e| {
        format!(
            "cannot connect to the Codex app-server control socket {}: {e}",
            sock.display()
        )
    })?;
    let mut conn = Conn {
        stream,
        rbuf: Vec::new(),
        rng: SystemRandom::new(),
        deadline,
    };
    conn.handshake()?;

    conn.send_json(&json!({
        "id": 1,
        "method": "initialize",
        "params": { "clientInfo": { "name": "ferroloop", "version": "0.1.0" } },
    }))?;
    conn.await_response(1, "initialize")?;
    conn.send_json(&json!({ "method": "initialized", "params": {} }))?;
    check_socket(sock)
        .map_err(|e| format!("Codex compaction socket changed during preflight: {e}"))?;
    conn.send_json(&json!({
        "id": 2,
        "method": "thread/compact/start",
        "params": { "threadId": thread_id },
    }))?;
    let outcome = conn.await_response(2, "thread/compact/start").map(|_| ());
    // Best effort: the outcome is already decided.
    let _ = conn.send(OP_CLOSE, &1000u16.to_be_bytes());
    outcome
}

/// Read-only inspection result for a single Codex route's app-server submission queue.
///
/// An unverified, unreachable, timed-out, or rejected query is always [`Self::Unknown`] and
/// never reports `depth: 0`. Unrecognized future daemon states deserialize to
/// [`Self::Unsupported`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum CodexQueueInspection {
    Known {
        depth: usize,
        #[serde(default)]
        has_more: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        estimated_oldest_age_secs: Option<u64>,
        /// Version of the server that answered the capability probe.
        verified_codex_version: String,
    },
    Unknown {
        reason: String,
        /// Minimum eligible version, retained under the existing wire field name.
        verified_codex_version: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        detected_codex_version: Option<String>,
    },
    #[serde(other)]
    Unsupported,
}

impl CodexQueueInspection {
    pub fn unknown(reason: impl Into<String>, detected_codex_version: Option<String>) -> Self {
        Self::Unknown {
            reason: reason.into(),
            verified_codex_version: MIN_CODEX_QUEUE_RPC_VERSION.to_string(),
            detected_codex_version,
        }
    }
}

/// Parse an RFC 9562 canonical `8-4-4-4-12` UUIDv7 string and extract its upper 48-bit
/// big-endian Unix epoch timestamp in milliseconds. Returns `None` for any non-canonical
/// format, non-hex character, non-v7 version nibble, or non-RFC-9562 (`0b10`) variant.
pub fn parse_uuid_v7_unix_ms(id: &str) -> Option<u64> {
    let raw = id.as_bytes();
    if raw.len() != 36 {
        return None;
    }
    if raw[8] != b'-' || raw[13] != b'-' || raw[18] != b'-' || raw[23] != b'-' {
        return None;
    }
    fn hex_nibble(b: u8) -> Option<u8> {
        match b {
            b'0'..=b'9' => Some(b - b'0'),
            b'a'..=b'f' => Some(b - b'a' + 10),
            b'A'..=b'F' => Some(b - b'A' + 10),
            _ => None,
        }
    }
    let mut bytes = [0u8; 16];
    let mut src = 0usize;
    for dst in &mut bytes {
        if matches!(src, 8 | 13 | 18 | 23) {
            src += 1;
        }
        let hi = hex_nibble(*raw.get(src)?)?;
        let lo = hex_nibble(*raw.get(src + 1)?)?;
        *dst = (hi << 4) | lo;
        src += 2;
    }
    if src != 36 {
        return None;
    }
    if (bytes[6] >> 4) != 7 || (bytes[8] >> 6) != 0b10 {
        return None;
    }
    let ts_ms = (u64::from(bytes[0]) << 40)
        | (u64::from(bytes[1]) << 32)
        | (u64::from(bytes[2]) << 24)
        | (u64::from(bytes[3]) << 16)
        | (u64::from(bytes[4]) << 8)
        | u64::from(bytes[5]);
    Some(ts_ms)
}

#[cfg(test)]
pub(crate) fn estimate_uuid_v7_age_secs(id: &str, now_ms: u64) -> Option<u64> {
    let ts_ms = parse_uuid_v7_unix_ms(id)?;
    if ts_ms <= now_ms {
        Some((now_ms - ts_ms) / 1000)
    } else if ts_ms <= now_ms.saturating_add(5_000) {
        Some(0)
    } else {
        None
    }
}

/// Extract the Codex server version from the leading `userAgent` product or, when
/// `userAgent` is absent, from `serverInfo.version`.
///
/// The first `initialize` can latch the originator for the daemon's lifetime, including
/// the literal `Codex Desktop` product name. Other product names must be HTTP tokens.
fn extract_codex_server_version(init_result: &Value) -> Option<&str> {
    if let Some(ua_val) = init_result.get("userAgent") {
        let (product, version_and_suffix) = ua_val.as_str()?.trim_start().split_once('/')?;
        if product.is_empty()
            || (product != "Codex Desktop"
                && !product
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b)))
        {
            return None;
        }
        let version = version_and_suffix.split(char::is_whitespace).next()?;
        return (!version.is_empty() && !version.contains('/')).then_some(version);
    }
    init_result
        .get("serverInfo")
        .and_then(Value::as_object)
        .and_then(|info| info.get("version"))
        .and_then(Value::as_str)
        .filter(|version| !version.is_empty())
}

fn queue_page(result: &Value) -> Result<(&[Value], bool), &'static str> {
    let Some(data) = result.get("data").and_then(Value::as_array) else {
        return Err(
            "Codex app-server sent a malformed `thread/queue/list` response: missing `data` array",
        );
    };
    if !data.iter().all(Value::is_object) {
        return Err(
            "Codex app-server sent a malformed `thread/queue/list` response: non-object queue item",
        );
    }
    let has_more = match result.get("nextCursor") {
        None | Some(Value::Null) => false,
        Some(Value::String(_)) => true,
        Some(_) => {
            return Err(
                "Codex app-server sent a malformed `thread/queue/list` response: invalid `nextCursor`",
            );
        }
    };
    if data.is_empty() && has_more {
        return Err(
            "Codex app-server sent a malformed `thread/queue/list` response: empty page with `nextCursor`",
        );
    }
    Ok((data, has_more))
}

fn parse_queue_list_result(result: &Value, now_ms: u64, version: &str) -> CodexQueueInspection {
    let (data, has_more) = match queue_page(result) {
        Ok(page) => page,
        Err(error) => return CodexQueueInspection::unknown(error, Some(version.to_owned())),
    };
    // `thread/queue/reorder` can place newer or non-UUIDv7 entries at `data[0]`; scan the whole
    // page and use the minimum plausible RFC 9562 UUIDv7 timestamp as the oldest queued age.
    let max_plausible_ms = now_ms.saturating_add(5_000);
    let estimated_oldest_age_secs = data
        .iter()
        .filter_map(|item| item.get("id").and_then(Value::as_str))
        .filter_map(parse_uuid_v7_unix_ms)
        .filter(|&ts_ms| ts_ms <= max_plausible_ms)
        .min()
        .map(|oldest_ms| now_ms.saturating_sub(oldest_ms) / 1000);
    CodexQueueInspection::Known {
        depth: data.len(),
        has_more,
        estimated_oldest_age_secs,
        verified_codex_version: version.to_owned(),
    }
}

fn queue_init_params() -> Value {
    json!({
        "clientInfo": {"name": "ferroloop", "version": "0.1.0"},
        "capabilities": {
            "experimentalApi": true,
            "requestAttestation": false,
            "optOutNotificationMethods": null,
        },
    })
}

/// Inspect `thread/queue/list` for one or more `thread_ids` sharing `sock` using a single
/// WebSocket handshake and `initialize` exchange. A validated list response is the capability
/// probe for its thread. Never mutates server or queue state, and fails closed to
/// [`CodexQueueInspection::Unknown`] on any transport, version, or RPC error.
pub fn inspect_thread_queues(
    sock: &Path,
    thread_ids: &[&str],
    now_ms: u64,
    timeout: Duration,
    check_socket: impl FnOnce(&Path) -> io::Result<()>,
) -> Vec<CodexQueueInspection> {
    let mut results: Vec<Option<CodexQueueInspection>> = vec![None; thread_ids.len()];
    let mut valid_indices = Vec::with_capacity(thread_ids.len());
    for (idx, tid) in thread_ids.iter().enumerate() {
        let trimmed = tid.trim();
        if trimmed.is_empty() {
            results[idx] = Some(CodexQueueInspection::unknown(
                "Codex route has no thread_id",
                None,
            ));
        } else if trimmed.len() > MAX_STEER_INPUT {
            results[idx] = Some(CodexQueueInspection::unknown(
                "Codex route thread_id exceeds maximum length",
                None,
            ));
        } else {
            valid_indices.push(idx);
        }
    }
    if valid_indices.is_empty() {
        return results
            .into_iter()
            .map(|r| r.expect("every slot populated"))
            .collect();
    }

    let sock_display = sock.to_string_lossy();
    let redact_sock = |reason: &str| -> String {
        let trimmed = sock_display.trim();
        if trimmed.is_empty() || trimmed == "/" {
            reason.to_string()
        } else {
            reason.replace(trimmed, "[redacted]")
        }
    };
    let finalize = |results: Vec<Option<CodexQueueInspection>>| -> Vec<CodexQueueInspection> {
        results
            .into_iter()
            .map(|r| match r.expect("every slot populated") {
                CodexQueueInspection::Unknown {
                    reason,
                    verified_codex_version,
                    detected_codex_version,
                } => CodexQueueInspection::Unknown {
                    reason: redact_sock(&reason),
                    verified_codex_version,
                    detected_codex_version,
                },
                known @ CodexQueueInspection::Known { .. } => known,
                CodexQueueInspection::Unsupported => CodexQueueInspection::Unsupported,
            })
            .collect()
    };

    let fill_remaining = |results: &mut [Option<CodexQueueInspection>],
                          indices: &[usize],
                          reason: &str,
                          detected: Option<&str>| {
        let sanitized = redact_sock(reason);
        for &idx in indices {
            results[idx] = Some(CodexQueueInspection::unknown(
                &sanitized,
                detected.map(str::to_owned),
            ));
        }
    };

    let deadline = Instant::now() + timeout;
    let stream = match connect_for_steering(sock, deadline, check_socket) {
        Ok(stream) => stream,
        Err(err) => {
            let reason = match err.kind() {
                io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused => {
                    "Codex app-server control socket is offline".to_string()
                }
                io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock => {
                    "timed out connecting to Codex app-server control socket".to_string()
                }
                kind => format!("cannot connect to Codex app-server control socket ({kind})"),
            };
            fill_remaining(&mut results, &valid_indices, &reason, None);
            return finalize(results);
        }
    };

    let mut conn = Conn {
        stream,
        rbuf: Vec::new(),
        rng: SystemRandom::new(),
        deadline,
    };
    if let Err(err) = conn.handshake() {
        fill_remaining(&mut results, &valid_indices, &err, None);
        return finalize(results);
    }
    if let Err(err) = conn.send_json(&json!({
        "id": 1,
        "method": "initialize",
        "params": queue_init_params(),
    })) {
        fill_remaining(&mut results, &valid_indices, &err, None);
        return finalize(results);
    }

    let init_result = match conn.await_strict_rpc_response(1, "initialize") {
        Ok(Ok(res)) => res,
        Ok(Err(rpc_err)) | Err(rpc_err) => {
            let _ = conn.send(OP_CLOSE, &1000u16.to_be_bytes());
            fill_remaining(&mut results, &valid_indices, &rpc_err, None);
            return finalize(results);
        }
    };

    let minimum = Version::parse(MIN_CODEX_QUEUE_RPC_VERSION).expect("valid minimum Codex SemVer");
    let version_check = match extract_codex_server_version(&init_result).map(Version::parse) {
        Some(Ok(parsed)) => {
            let version: String = parsed
                .to_string()
                .chars()
                .take(MAX_CODEX_VERSION_DISPLAY_LEN)
                .collect();
            if parsed.cmp_precedence(&minimum).is_lt() {
                Err((
                    format!("Codex app-server version {version} is below the minimum"),
                    Some(version),
                ))
            } else {
                Ok(version)
            }
        }
        Some(Err(_)) => Err((
            "Codex app-server initialize response has a malformed server version".into(),
            None,
        )),
        None => Err((
            "Codex app-server initialize response missing server version".into(),
            None,
        )),
    };
    let version = match version_check {
        Ok(version) => version,
        Err((reason, detected)) => {
            let _ = conn.send(OP_CLOSE, &1000u16.to_be_bytes());
            let reason = format!("{reason} (minimum {MIN_CODEX_QUEUE_RPC_VERSION})");
            fill_remaining(&mut results, &valid_indices, &reason, detected.as_deref());
            return finalize(results);
        }
    };

    if let Err(err) = conn.send_json(&json!({ "method": "initialized", "params": {} })) {
        fill_remaining(&mut results, &valid_indices, &err, Some(&version));
        return finalize(results);
    }

    for (seq, &idx) in valid_indices.iter().enumerate() {
        let req_id = 2 + seq as i64;
        let thread_id = thread_ids[idx].trim();
        if let Err(err) = conn.send_json(&json!({
            "id": req_id,
            "method": "thread/queue/list",
            "params": {
                "threadId": thread_id,
                "limit": CODEX_QUEUE_LIST_LIMIT,
            },
        })) {
            fill_remaining(&mut results, &valid_indices[seq..], &err, Some(&version));
            break;
        }
        match conn.await_strict_rpc_response(req_id, "thread/queue/list") {
            Ok(Ok(result)) => {
                results[idx] = Some(parse_queue_list_result(&result, now_ms, &version));
            }
            Ok(Err(rpc_err)) => {
                results[idx] = Some(CodexQueueInspection::unknown(
                    redact_sock(&rpc_err),
                    Some(version.clone()),
                ));
            }
            Err(transport_err) => {
                fill_remaining(
                    &mut results,
                    &valid_indices[seq..],
                    &transport_err,
                    Some(&version),
                );
                break;
            }
        }
    }

    let _ = conn.send(OP_CLOSE, &1000u16.to_be_bytes());
    finalize(results)
}

/// What a bounded occupancy probe established for the specified native thread and rollout.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CodexExactQueueIdle {
    IdleEmpty,
    Occupied,
    Unsupported,
    Unavailable,
}

/// Read the exact thread on both sides of a queue inspection, on one connection.
/// An idle thread alone does not exclude pending queue work. An empty queue alone
/// does not exclude an active turn. Neither observation identifies a delivered item.
pub fn inspect_exact_queue_idle(
    sock: &Path,
    thread_id: &str,
    rollout_path: &Path,
    timeout: Duration,
    check_socket: impl FnOnce(&Path) -> io::Result<()>,
) -> CodexExactQueueIdle {
    use CodexExactQueueIdle::{IdleEmpty, Occupied, Unavailable, Unsupported};

    let Some(path) = rollout_path.to_str().filter(|_| rollout_path.is_absolute()) else {
        return Unavailable;
    };
    if thread_id.trim().is_empty() || thread_id.len() > MAX_STEER_INPUT {
        return Unavailable;
    }
    let Some(deadline) = Instant::now().checked_add(timeout) else {
        return Unavailable;
    };
    let Ok(stream) = connect_for_steering(sock, deadline, check_socket) else {
        return Unavailable;
    };
    let mut conn = Conn {
        stream,
        rbuf: Vec::new(),
        rng: SystemRandom::new(),
        deadline,
    };
    if conn.handshake().is_err() {
        return Unavailable;
    }

    let result = (|| {
        let init = conn.exact_queue_rpc(1, "initialize", queue_init_params())?;
        let version = extract_codex_server_version(&init)
            .and_then(|version| Version::parse(version).ok())
            .ok_or(Unavailable)?;
        let minimum =
            Version::parse(MIN_CODEX_QUEUE_RPC_VERSION).expect("valid minimum Codex SemVer");
        conn.send_json(&json!({"method": "initialized", "params": {}}))
            .map_err(|_| Unavailable)?;
        let read_idle = |id, conn: &mut Conn| {
            let result = conn.exact_queue_rpc(
                id,
                "thread/read",
                json!({"threadId": thread_id, "includeTurns": false}),
            )?;
            let thread = &result["thread"];
            if thread["id"].as_str() != Some(thread_id) || thread["path"].as_str() != Some(path) {
                return Err(Unavailable);
            }
            match thread["status"]["type"].as_str() {
                Some("active") => Err(Occupied),
                Some("idle") if thread["canAcceptDirectInput"].as_bool() == Some(true) => Ok(()),
                _ => Err(Unavailable),
            }
        };
        read_idle(2, &mut conn)?;
        if version.cmp_precedence(&minimum).is_lt() {
            return Err(Unsupported);
        }
        let queue = conn.exact_queue_rpc(
            3,
            "thread/queue/list",
            json!({"threadId": thread_id, "limit": 1}),
        )?;
        let (data, _) = queue_page(&queue).map_err(|_| Unavailable)?;
        if !data.is_empty() {
            return Err(Occupied);
        }
        read_idle(4, &mut conn)?;
        Ok(IdleEmpty)
    })();
    let _ = conn.send(OP_CLOSE, &1000u16.to_be_bytes());
    result.unwrap_or_else(|outcome| outcome)
}

/// An app-server acknowledgment that an existing turn accepted steering input.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CodexSteerAck {
    pub turn_id: String,
}

/// The operation whose outcome failed to be established.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CodexSteerStage {
    Route,
    Connect,
    Handshake,
    Initialize,
    ThreadRead,
    TurnsList,
    Steer,
}

/// Machine-readable preflight or protocol refusal; it never authorizes automatic delivery.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CodexSteerRefusalReason {
    Idle,
    NotLoaded,
    DirectInputUnavailable,
    NotActive,
    NoActiveTurn,
    InvalidResponse,
    Unsupported,
    Rejected,
    Transport,
}

/// Whether a steering failure is known to have avoided accepting input.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CodexSteerError {
    /// Preflight failed, or the server rejected steering with JSON-RPC invalid request,
    /// method-not-found, or invalid-params. This does not authorize an automatic retry.
    Refused {
        stage: CodexSteerStage,
        reason: CodexSteerRefusalReason,
        message: String,
    },
    /// A steer write may have reached the server, but its acknowledgment cannot be confirmed.
    /// Callers must not automatically retry or enqueue the same input.
    Unconfirmed {
        stage: CodexSteerStage,
        message: String,
    },
}

impl CodexSteerError {
    pub fn stage(&self) -> CodexSteerStage {
        match self {
            Self::Refused { stage, .. } | Self::Unconfirmed { stage, .. } => *stage,
        }
    }

    pub fn refusal_reason(&self) -> Option<CodexSteerRefusalReason> {
        match self {
            Self::Refused { reason, .. } => Some(*reason),
            Self::Unconfirmed { .. } => None,
        }
    }

    fn refused(
        stage: CodexSteerStage,
        reason: CodexSteerRefusalReason,
        message: impl Into<String>,
    ) -> Self {
        Self::Refused {
            stage,
            reason,
            message: message.into(),
        }
    }

    fn failure(
        stage: CodexSteerStage,
        reason: CodexSteerRefusalReason,
        message: impl Into<String>,
    ) -> Self {
        if stage == CodexSteerStage::Steer {
            Self::Unconfirmed {
                stage,
                message: message.into(),
            }
        } else {
            Self::refused(stage, reason, message)
        }
    }
}

impl std::fmt::Display for CodexSteerError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Refused { stage, message, .. } => {
                write!(f, "Codex steering refused at {stage:?}: {message}")
            }
            Self::Unconfirmed { stage, message } => {
                write!(f, "Codex steering unconfirmed at {stage:?}: {message}")
            }
        }
    }
}

impl std::error::Error for CodexSteerError {}

/// Steer only the latest proven active turn. No method here loads/resumes a thread, starts a
/// turn, modifies a queue, or retries steering. The server's `expectedTurnId` precondition must
/// reject a turn that changes between preflight and the steering request.
pub fn steer_active_turn(
    sock: &Path,
    thread_id: &str,
    text: &str,
    timeout: Duration,
    check_socket: impl FnOnce(&Path) -> io::Result<()>,
) -> Result<CodexSteerAck, CodexSteerError> {
    steer_active_turn_before_write(sock, thread_id, text, timeout, check_socket, || Ok(()))
}

/// Use the caller's admission guard after read-only preflight and before native input.
pub fn steer_active_turn_before_write(
    sock: &Path,
    thread_id: &str,
    text: &str,
    timeout: Duration,
    check_socket: impl FnOnce(&Path) -> io::Result<()>,
    check_before_write: impl FnOnce() -> Result<(), CodexSteerError>,
) -> Result<CodexSteerAck, CodexSteerError> {
    use CodexSteerRefusalReason as Reason;
    use CodexSteerStage as Stage;
    let deadline = Instant::now() + timeout;
    // Validate caller-controlled fields before connecting, cloning or masking them. An empty
    // turn ID lets us bound all known JSON, including escaping; the proven ID is checked below.
    if thread_id.len() > MAX_STEER_INPUT || text.len() > MAX_STEER_INPUT {
        return Err(oversized_steering_request());
    }
    encode_steering_request(io::sink(), thread_id, "", text)?;
    let stream = connect_for_steering(sock, deadline, check_socket).map_err(|e| {
        CodexSteerError::refused(
            Stage::Connect,
            Reason::Transport,
            format!(
                "cannot connect to the Codex app-server control socket {}: {e}",
                sock.display()
            ),
        )
    })?;
    let mut conn = Conn {
        stream,
        rbuf: Vec::new(),
        rng: SystemRandom::new(),
        deadline,
    };
    conn.handshake().map_err(|message| {
        CodexSteerError::refused(Stage::Handshake, Reason::Transport, message)
    })?;
    conn.send_json(&json!({
        "id": 1, "method": "initialize",
        "params": {"clientInfo": {"name": "ferroloop", "version": "0.1.0"}},
    }))
    .map_err(|message| CodexSteerError::refused(Stage::Initialize, Reason::Transport, message))?;
    conn.await_steering_response(1, "initialize", Stage::Initialize)?;
    conn.send_json(&json!({"method": "initialized", "params": {}}))
        .map_err(|message| {
            CodexSteerError::refused(Stage::Initialize, Reason::Transport, message)
        })?;
    conn.send_json(&json!({
        "id": 2, "method": "thread/read",
        "params": {"threadId": thread_id, "includeTurns": false},
    }))
    .map_err(|message| CodexSteerError::refused(Stage::ThreadRead, Reason::Transport, message))?;
    let metadata = conn.await_steering_response(2, "thread/read", Stage::ThreadRead)?;
    let thread = &metadata["thread"];
    if thread_id.trim().is_empty() || thread["id"].as_str() != Some(thread_id) {
        return Err(CodexSteerError::refused(
            Stage::ThreadRead,
            Reason::InvalidResponse,
            "thread/read did not prove the requested thread identity",
        ));
    }
    let refusal = match thread["status"]["type"].as_str() {
        Some("notLoaded") => Some(Reason::NotLoaded),
        Some("active" | "idle") if thread["canAcceptDirectInput"].as_bool() != Some(true) => {
            Some(Reason::DirectInputUnavailable)
        }
        Some("idle") => Some(Reason::Idle),
        Some("systemError") => Some(Reason::NotActive),
        Some("active") => None,
        _ => Some(Reason::InvalidResponse),
    };
    if let Some(reason) = refusal {
        return Err(CodexSteerError::refused(
            Stage::ThreadRead,
            reason,
            "thread/read did not prove an active thread accepting direct input",
        ));
    }
    steer_proven_active_thread(
        &mut conn,
        thread_id,
        text,
        Conn::await_steering_response,
        check_before_write,
    )
}

fn steer_proven_active_thread(
    conn: &mut Conn,
    thread_id: &str,
    text: &str,
    await_response: fn(&mut Conn, i64, &str, CodexSteerStage) -> Result<Value, CodexSteerError>,
    check_before_write: impl FnOnce() -> Result<(), CodexSteerError>,
) -> Result<CodexSteerAck, CodexSteerError> {
    use CodexSteerRefusalReason as Reason;
    use CodexSteerStage as Stage;
    conn.send_json(&json!({
        "id": 3, "method": "thread/turns/list",
        "params": {"threadId": thread_id, "limit": 1, "sortDirection": "desc", "itemsView": "notLoaded"},
    })).map_err(|message| CodexSteerError::refused(Stage::TurnsList, Reason::Transport, message))?;
    let turns = await_response(conn, 3, "thread/turns/list", Stage::TurnsList)?;
    let turn_id = active_turn_from_latest_page(&turns, thread_id)?;
    // Encoding is bounded before the first mutating write. A large proven turn ID or the
    // combined fields can still exceed the cap even though the caller's fields passed above.
    let mut request = Vec::new();
    encode_steering_request(&mut request, thread_id, turn_id, text)?;
    check_before_write()?;
    // From the first write attempt onward, a transport failure cannot prove non-delivery.
    conn.send(OP_TEXT, &request)
        .map_err(|message| CodexSteerError::failure(Stage::Steer, Reason::Transport, message))?;
    let outcome = await_response(conn, 4, "turn/steer", Stage::Steer).and_then(|ack| {
        if ack["turnId"].as_str() != Some(turn_id)
            || ack
                .get("threadId")
                .is_some_and(|id| id.as_str() != Some(thread_id))
        {
            return Err(CodexSteerError::failure(
                Stage::Steer,
                Reason::InvalidResponse,
                "turn/steer acknowledgment did not match the requested thread and active turn",
            ));
        }
        Ok(CodexSteerAck {
            turn_id: turn_id.to_owned(),
        })
    });
    // A close failure cannot change the acknowledgment's meaning.
    let _ = conn.send(OP_CLOSE, &1000u16.to_be_bytes());
    outcome
}

/// Only a validated empty page or a known terminal latest turn can be classified as
/// no active turn. Ordinary queue admission may use that distinction after a read check.
fn active_turn_from_latest_page<'a>(
    page: &'a Value,
    thread_id: &str,
) -> Result<&'a str, CodexSteerError> {
    use CodexSteerRefusalReason as Reason;
    use CodexSteerStage as Stage;

    let invalid = || {
        CodexSteerError::refused(
            Stage::TurnsList,
            Reason::InvalidResponse,
            "thread/turns/list returned ambiguous turn evidence",
        )
    };
    let no_active = || {
        CodexSteerError::refused(
            Stage::TurnsList,
            Reason::NoActiveTurn,
            "thread/turns/list shows no active latest turn",
        )
    };
    if page
        .get("threadId")
        .is_some_and(|id| id.as_str() != Some(thread_id))
    {
        return Err(invalid());
    }
    let has_more = match page.get("nextCursor") {
        None | Some(Value::Null) => false,
        Some(Value::String(cursor)) if !cursor.trim().is_empty() => true,
        Some(_) => return Err(invalid()),
    };
    let turns = page
        .get("data")
        .and_then(Value::as_array)
        .ok_or_else(invalid)?;
    let turn = match turns.as_slice() {
        [] if !has_more => return Err(no_active()),
        [turn] => turn,
        _ => return Err(invalid()),
    };
    let id = turn
        .get("id")
        .and_then(Value::as_str)
        .filter(|id| !id.trim().is_empty())
        .ok_or_else(invalid)?;
    match turn.get("status").and_then(Value::as_str) {
        Some("inProgress") => Ok(id),
        Some("completed" | "interrupted" | "failed") => Err(no_active()),
        _ => Err(invalid()),
    }
}

fn oversized_steering_request() -> CodexSteerError {
    CodexSteerError::refused(
        CodexSteerStage::Steer,
        CodexSteerRefusalReason::Rejected,
        format!("Codex steering request exceeds {MAX_STEER_REQUEST} bytes"),
    )
}

struct BoundedWriter<W> {
    inner: W,
    left: usize,
}
impl<W: Write> Write for BoundedWriter<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if buf.len() > self.left {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let written = self.inner.write(buf)?;
        self.left -= written;
        Ok(written)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}
/// Borrow the potentially large strings and stop serialization at the cap, rather than
/// allocating a JSON value and an arbitrarily expanded encoded copy. A sink checks the known
/// fields before transport; a Vec stores the final request only after proving the active turn.
fn encode_steering_request(
    writer: impl Write,
    thread_id: &str,
    turn_id: &str,
    text: &str,
) -> Result<(), CodexSteerError> {
    #[derive(Serialize)]
    struct Request<'a> {
        id: u8,
        method: &'static str,
        params: Params<'a>,
    }
    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    struct Params<'a> {
        thread_id: &'a str,
        expected_turn_id: &'a str,
        input: [Input<'a>; 1],
    }
    #[derive(Serialize)]
    struct Input<'a> {
        r#type: &'static str,
        text: &'a str,
    }
    serde_json::to_writer(
        BoundedWriter {
            inner: writer,
            left: MAX_STEER_REQUEST,
        },
        &Request {
            id: 4,
            method: "turn/steer",
            params: Params {
                thread_id,
                expected_turn_id: turn_id,
                input: [Input {
                    r#type: "text",
                    text,
                }],
            },
        },
    )
    .map_err(|_| oversized_steering_request())
}

/// Nonblocking connect + deadline-bounded poll, with descriptor ownership held by `Socket`
/// throughout. A full Unix backlog may fail immediately; it is never retried.
/// `peer_addr` prevents an unconnected writable socket from being
/// mistaken for success on platforms whose backlog handling differs.
fn connect_for_steering(
    sock: &Path,
    deadline: Instant,
    check_socket: impl FnOnce(&Path) -> io::Result<()>,
) -> io::Result<UnixStream> {
    use socket2::{Domain, SockAddr, Socket, Type};
    let remaining = || {
        deadline
            .checked_duration_since(Instant::now())
            .filter(|left| !left.is_zero())
            .ok_or_else(|| io::Error::from(io::ErrorKind::TimedOut))
    };
    remaining()?;
    check_socket(sock)?;
    let address = SockAddr::unix(sock)?;
    let socket = Socket::new(Domain::UNIX, Type::STREAM, None)?;
    socket.connect_timeout(&address, remaining()?)?;
    if let Some(error) = socket.take_error()? {
        return Err(error);
    }
    socket.peer_addr()?;
    remaining()?;
    let descriptor: std::os::fd::OwnedFd = socket.into();
    Ok(UnixStream::from(descriptor))
}

/// SO_SNDTIMEO only bounds each blocking send, so a progressing peer can keep write_all alive
/// past the operation deadline. Nonblocking sends plus poll bound both partial progress and
/// readiness waits. This connection is exclusively owned; restore blocking mode on every exit
/// so its existing deadline readers retain their behavior. No worker thread outlives a call.
fn write_with_deadline(stream: &UnixStream, bytes: &[u8], deadline: Instant) -> io::Result<()> {
    write_with_progress(stream, bytes, deadline).map_err(|error| error.source)
}

#[derive(Debug)]
struct SocketWriteError {
    source: io::Error,
    wrote: bool,
}

fn write_with_progress(
    stream: &UnixStream,
    mut bytes: &[u8],
    deadline: Instant,
) -> Result<(), SocketWriteError> {
    use std::os::fd::AsRawFd;
    let socket = socket2::SockRef::from(stream);
    socket
        .set_nonblocking(true)
        .map_err(|source| SocketWriteError {
            source,
            wrote: false,
        })?;
    let initial_len = bytes.len();
    let result = (|| {
        let mut writer = stream;
        while !bytes.is_empty() {
            if Instant::now() >= deadline {
                return Err(io::ErrorKind::TimedOut.into());
            }
            // Keep std's platform-specific SIGPIPE suppression when writing a closed peer.
            match writer.write(bytes) {
                Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
                Ok(n) => bytes = &bytes[n..],
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    let left = deadline.saturating_duration_since(Instant::now());
                    if left.is_zero() {
                        return Err(io::ErrorKind::TimedOut.into());
                    }
                    let mut fd = libc::pollfd {
                        fd: stream.as_raw_fd(),
                        events: libc::POLLOUT,
                        revents: 0,
                    };
                    // Round up to avoid treating a fractional millisecond as no time left.
                    let wait_ms = left.as_millis().saturating_add(1).min(i32::MAX as u128) as i32;
                    // SAFETY: fd is one initialized pollfd, borrowed from the live stream;
                    // poll neither retains the pointer nor takes descriptor ownership.
                    let ready = unsafe { libc::poll(&mut fd, 1, wait_ms) };
                    if ready < 0 {
                        let error = io::Error::last_os_error();
                        if error.kind() != io::ErrorKind::Interrupted {
                            return Err(error);
                        }
                    }
                    // Recheck the absolute deadline after every wake, including EINTR and
                    // readiness errors. The next nonblocking send reports a closed peer.
                }
                Err(e) => return Err(e),
            }
        }
        Ok(())
    })();
    let restored = socket.set_nonblocking(false);
    result.and(restored).map_err(|source| SocketWriteError {
        source,
        wrote: bytes.len() != initial_len,
    })
}

fn read_with_timeout(
    mut stream: &UnixStream,
    buf: &mut [u8],
    timeout: Duration,
) -> io::Result<usize> {
    match stream.set_read_timeout(Some(timeout)) {
        Ok(()) => stream.read(buf),
        #[cfg(target_vendor = "apple")]
        Err(timeout_error) if timeout_error.raw_os_error() == Some(libc::EINVAL) => {
            // Darwin rejects SO_RCVTIMEO after the peer disconnects, even when the receive
            // queue still holds data. A nonblocking receive can drain it or observe EOF.
            read_available(stream, buf).map_err(|read_error| {
                if read_error.kind() == io::ErrorKind::WouldBlock {
                    timeout_error
                } else {
                    read_error
                }
            })
        }
        Err(error) => Err(error),
    }
}

fn read_available(stream: &UnixStream, buf: &mut [u8]) -> io::Result<usize> {
    use std::os::fd::AsRawFd;

    // SAFETY: the stream owns a live socket and buf is writable for its full length.
    let received = unsafe {
        libc::recv(
            stream.as_raw_fd(),
            buf.as_mut_ptr().cast(),
            buf.len(),
            libc::MSG_DONTWAIT,
        )
    };
    if received >= 0 {
        Ok(received as usize)
    } else {
        Err(io::Error::last_os_error())
    }
}

/// Reads from a socket under an overall deadline: before every read it computes the time left
/// (at most `IO_TIMEOUT`) and fails with `TimedOut` once none is left.
struct DeadlineReader<'a> {
    stream: &'a UnixStream,
    deadline: Instant,
}

impl Read for DeadlineReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let left = self.deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(io::ErrorKind::TimedOut.into());
        }
        read_with_timeout(self.stream, buf, left.min(IO_TIMEOUT))
    }
}

struct Conn {
    stream: UnixStream,
    /// Bytes read but not yet forming a whole frame.
    rbuf: Vec<u8>,
    rng: SystemRandom,
    deadline: Instant,
}

impl Conn {
    /// Time left before the overall deadline, capped at one socket operation's budget.
    fn io_budget(&self) -> Result<Duration, String> {
        let left = self.deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(timed_out());
        }
        Ok(left.min(IO_TIMEOUT))
    }

    fn handshake(&mut self) -> Result<(), String> {
        let mut nonce = [0u8; 16];
        self.rng
            .fill(&mut nonce)
            .map_err(|_| "random number generator failure".to_string())?;
        let key = BASE64.encode(nonce);
        let request = format!(
            "GET / HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\n\
             Connection: Upgrade\r\nSec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n"
        );
        write_with_deadline(&self.stream, request.as_bytes(), self.deadline)
            .map_err(|e| io_failure("sending the WebSocket handshake", &e))?;
        // `read_http_headers` reads one byte at a time; the reader re-arms the socket timeout
        // before every read so a slow drip cannot outlast the overall deadline.
        let mut reader = DeadlineReader {
            stream: &self.stream,
            deadline: self.deadline,
        };
        let headers = read_http_headers(&mut reader).map_err(|error| match error {
            HeaderError::Io(error) => io_failure("reading the WebSocket handshake reply", &error),
            HeaderError::Invalid(detail) => format!(
                "Codex app-server WebSocket handshake failed: WebSocket handshake failed: {detail}"
            ),
        })?;

        let mut lines = headers.split("\r\n");
        let status_line = lines.next().unwrap_or_default();
        if status_line.split_whitespace().nth(1) != Some("101") {
            return Err(format!(
                "Codex app-server refused the WebSocket upgrade: {}",
                truncate(status_line, MAX_ERROR_TEXT)
            ));
        }
        let accept = lines.find_map(|line| {
            let (name, value) = line.split_once(':')?;
            name.trim()
                .eq_ignore_ascii_case("sec-websocket-accept")
                .then(|| value.trim().to_string())
        });
        match accept {
            Some(accept) if accept == compute_accept_key(&key) => Ok(()),
            Some(_) => Err("Codex app-server sent a wrong Sec-WebSocket-Accept".to_string()),
            None => Err("Codex app-server upgrade reply has no Sec-WebSocket-Accept".to_string()),
        }
    }

    fn send_json(&mut self, value: &Value) -> Result<(), String> {
        let bytes = serde_json::to_vec(value).map_err(|e| format!("cannot encode request: {e}"))?;
        self.send(OP_TEXT, &bytes)
    }

    fn send(&mut self, opcode: u8, payload: &[u8]) -> Result<(), String> {
        let mut mask = [0u8; 4];
        self.rng
            .fill(&mut mask)
            .map_err(|_| "random number generator failure".to_string())?;
        let frame = encode_client_frame(opcode, payload, mask);
        write_with_deadline(&self.stream, &frame, self.deadline)
            .map_err(|e| io_failure("writing to the Codex app-server", &e))
    }

    fn read_frame(&mut self) -> Result<Frame, String> {
        loop {
            if let Some((frame, used)) = decode_server_frame(&self.rbuf)? {
                self.rbuf.drain(..used);
                return Ok(frame);
            }
            let mut chunk = [0u8; 8192];
            match read_with_timeout(&self.stream, &mut chunk, self.io_budget()?) {
                Ok(0) => return Err("Codex app-server closed the connection".to_string()),
                Ok(n) => self.rbuf.extend_from_slice(&chunk[..n]),
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(io_failure("reading from the Codex app-server", &e)),
            }
        }
    }

    /// Next whole text message: answers pings, skips pongs and binary messages, reassembles
    /// fragments, and fails on a close frame.
    fn recv_text(&mut self) -> Result<String, String> {
        // (is_text, bytes) of the fragmented message being assembled.
        let mut partial: Option<(bool, Vec<u8>)> = None;
        loop {
            self.io_budget()?;
            let frame = self.read_frame()?;
            let (is_text, bytes) = match frame.opcode {
                OP_PING => {
                    self.send(OP_PONG, &frame.payload)?;
                    continue;
                }
                OP_PONG => continue,
                OP_CLOSE => return Err(close_error(&frame.payload)),
                OP_TEXT | OP_BINARY => {
                    if partial.is_some() {
                        return Err("Codex app-server started a new message inside a \
                                    fragmented one"
                            .to_string());
                    }
                    if !frame.fin {
                        partial = Some((frame.opcode == OP_TEXT, frame.payload));
                        continue;
                    }
                    (frame.opcode == OP_TEXT, frame.payload)
                }
                _ => {
                    let Some((is_text, mut bytes)) = partial.take() else {
                        return Err("Codex app-server sent a stray continuation frame".to_string());
                    };
                    if bytes.len() + frame.payload.len() > MAX_MESSAGE {
                        return Err(format!(
                            "Codex app-server message exceeds {MAX_MESSAGE} bytes"
                        ));
                    }
                    bytes.extend_from_slice(&frame.payload);
                    if !frame.fin {
                        partial = Some((is_text, bytes));
                        continue;
                    }
                    (is_text, bytes)
                }
            };
            if !is_text {
                continue;
            }
            return String::from_utf8(bytes)
                .map_err(|_| "Codex app-server sent a text message that is not UTF-8".to_string());
        }
    }

    /// Steering fails closed on malformed messages or unrelated response IDs. Compaction keeps
    /// its existing tolerant reader below. Only protocol validation errors establish refusal;
    /// unknown/internal errors after a steer write may follow partial handling.
    fn await_steering_response(
        &mut self,
        id: i64,
        method: &str,
        stage: CodexSteerStage,
    ) -> Result<Value, CodexSteerError> {
        use CodexSteerRefusalReason as Reason;
        loop {
            let text = self
                .recv_text()
                .map_err(|message| CodexSteerError::failure(stage, Reason::Transport, message))?;
            let malformed = || {
                CodexSteerError::failure(
                    stage,
                    Reason::InvalidResponse,
                    format!("Codex app-server sent a malformed response to `{method}`"),
                )
            };
            let message: Value = serde_json::from_str(&text).map_err(|_| malformed())?;
            if !message.is_object() {
                return Err(malformed());
            }
            if let Some(method) = message.get("method") {
                if method.is_string()
                    && message.get("result").is_none()
                    && message.get("error").is_none()
                {
                    continue; // Server notification or request, never an acknowledgment.
                }
                return Err(malformed());
            }
            if message.get("id").and_then(Value::as_i64) != Some(id) {
                return Err(CodexSteerError::failure(
                    stage,
                    Reason::InvalidResponse,
                    format!("Codex app-server response ID did not match `{method}`"),
                ));
            }
            return match (
                message.get("error").filter(|error| !error.is_null()),
                message.get("result"),
            ) {
                (Some(error), None) => {
                    let description = format!(
                        "Codex app-server rejected `{method}`: {}",
                        describe_rpc_error(error)
                    );
                    let code = error.get("code").and_then(Value::as_i64);
                    let reason = if code == Some(-32601) {
                        Reason::Unsupported
                    } else {
                        Reason::Rejected
                    };
                    if error.get("message").is_some_and(Value::is_string)
                        && matches!(code, Some(-32602..=-32600))
                    {
                        Err(CodexSteerError::refused(stage, reason, description))
                    } else {
                        Err(CodexSteerError::failure(stage, reason, description))
                    }
                }
                (None, Some(result)) if result.is_object() => Ok(result.clone()),
                _ => Err(malformed()),
            };
        }
    }

    /// Strict read-only RPC response reader for queue inspection: skips server notifications and
    /// requests, returns `Err` on transport/framing/ID/malformed-response failures (session cannot
    /// continue), `Ok(Err(_))` on a valid JSON-RPC `error` reply for `id` (session remains aligned
    /// for subsequent requests), and `Ok(Ok(result))` when `result` is a JSON object.
    fn await_strict_rpc_response(
        &mut self,
        id: i64,
        method: &str,
    ) -> Result<Result<Value, String>, String> {
        self.await_strict_rpc_reply(id, method).map(|result| {
            result.map_err(|error| {
                format!(
                    "Codex app-server rejected `{method}`: {}",
                    describe_rpc_error(&error)
                )
            })
        })
    }

    fn exact_queue_rpc(
        &mut self,
        id: i64,
        method: &str,
        params: Value,
    ) -> Result<Value, CodexExactQueueIdle> {
        use CodexExactQueueIdle::{Unavailable, Unsupported};
        self.send_json(&json!({"id": id, "method": method, "params": params}))
            .map_err(|_| Unavailable)?;
        match self.await_strict_rpc_reply(id, method) {
            Ok(Ok(result)) => Ok(result),
            Ok(Err(error))
                if method == "thread/queue/list"
                    && error["code"].as_i64() == Some(-32601)
                    && error["message"].is_string() =>
            {
                Err(Unsupported)
            }
            _ => Err(Unavailable),
        }
    }

    fn await_strict_rpc_reply(
        &mut self,
        id: i64,
        method: &str,
    ) -> Result<Result<Value, Value>, String> {
        self.await_rpc_reply(id, method, false)
    }

    fn await_exact_rpc_reply(
        &mut self,
        id: i64,
        method: &str,
    ) -> Result<Result<Value, Value>, String> {
        self.await_rpc_reply(id, method, true)
    }

    fn await_rpc_reply(
        &mut self,
        id: i64,
        method: &str,
        exact: bool,
    ) -> Result<Result<Value, Value>, String> {
        loop {
            let text = self.recv_text()?;
            let malformed = || format!("Codex app-server sent a malformed response to `{method}`");
            let message: Value = if exact {
                unique_json::from_str(&text)
            } else {
                serde_json::from_str(&text)
            }
            .map_err(|_| malformed())?;
            if !message.is_object() {
                return Err(malformed());
            }
            if let Some(m) = message.get("method") {
                if m.is_string()
                    && message.get("result").is_none()
                    && message.get("error").is_none()
                {
                    continue;
                }
                return Err(malformed());
            }
            if message.get("id").and_then(Value::as_i64) != Some(id) {
                return Err(format!(
                    "Codex app-server response ID did not match `{method}`"
                ));
            }
            return match (
                message
                    .get("error")
                    .filter(|error| exact || !error.is_null()),
                message.get("result"),
            ) {
                (Some(error), None) => Ok(Err(error.clone())),
                (None, Some(result)) if result.is_object() => Ok(Ok(result.clone())),
                _ => Err(malformed()),
            };
        }
    }

    /// Read messages until the JSON-RPC response to request `id` arrives. Notifications, server
    /// requests (they carry a `method`) and responses to other ids are ignored.
    fn await_response(&mut self, id: i64, method: &str) -> Result<Value, String> {
        loop {
            let text = self.recv_text()?;
            let Ok(message) = serde_json::from_str::<Value>(&text) else {
                continue;
            };
            if message.get("method").is_some()
                || message.get("id").and_then(Value::as_i64) != Some(id)
            {
                continue;
            }
            // A null `error` is no error; success needs a present `result` (`{}` is one).
            return match (
                message.get("error").filter(|e| !e.is_null()),
                message.get("result"),
            ) {
                (Some(error), _) => Err(format!(
                    "Codex app-server rejected `{method}`: {}",
                    describe_rpc_error(error)
                )),
                (None, Some(_)) => Ok(message),
                (None, None) => Err(format!(
                    "Codex app-server sent a malformed response to `{method}`: \
                     neither `result` nor `error`"
                )),
            };
        }
    }
}

/// Error text built only from the server's `message` (string) and `code` (number); `data` and
/// anything else is dropped, control characters are stripped, and the length is bounded.
fn describe_rpc_error(error: &Value) -> String {
    let message: Option<String> = error
        .get("message")
        .and_then(Value::as_str)
        .map(|m| m.chars().filter(|c| !c.is_control()).collect());
    let code = error.get("code").and_then(Value::as_i64);
    let text = match (message.filter(|m| !m.is_empty()), code) {
        (Some(message), Some(code)) => format!("{message} (code {code})"),
        (Some(message), None) => message,
        (None, Some(code)) => format!("(code {code})"),
        (None, None) => "no message".to_string(),
    };
    truncate(&text, MAX_ERROR_TEXT)
}

fn close_error(payload: &[u8]) -> String {
    match payload {
        [hi, lo, ..] => format!(
            "Codex app-server closed the connection (code {})",
            u16::from_be_bytes([*hi, *lo])
        ),
        _ => "Codex app-server closed the connection".to_string(),
    }
}

fn truncate(text: &str, max_chars: usize) -> String {
    let mut out: String = text.chars().take(max_chars).collect();
    if text.chars().count() > max_chars {
        out.push_str("...");
    }
    out
}

fn timed_out() -> String {
    "timed out waiting for the Codex app-server".to_string()
}

fn io_failure(doing: &str, e: &io::Error) -> String {
    match e.kind() {
        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut => timed_out(),
        _ => format!("error {doing}: {e}"),
    }
}

#[derive(Debug)]
enum HeaderError {
    Io(io::Error),
    Invalid(String),
}

fn read_http_headers<R: Read>(reader: &mut R) -> Result<String, HeaderError> {
    let mut buf = Vec::with_capacity(512);
    let mut byte = [0u8; 1];
    while buf.len() < 16_384 {
        // A signal (a child's SIGCHLD is enough) interrupts a read on a socket with a receive
        // timeout and Linux does not restart it; no byte was consumed, so read again.
        let n = match reader.read(&mut byte) {
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(HeaderError::Io(e)),
        };
        if n == 0 {
            return Err(HeaderError::Invalid(
                "unexpected EOF reading headers".into(),
            ));
        }
        buf.push(byte[0]);
        if buf.ends_with(b"\r\n\r\n") {
            return String::from_utf8(buf)
                .map_err(|e| HeaderError::Invalid(format!("non-UTF8 HTTP headers: {e}")));
        }
    }
    Err(HeaderError::Invalid("HTTP headers exceeded 16 KB".into()))
}

fn compute_accept_key(sec_key: &str) -> String {
    use ring::digest::{Context, SHA1_FOR_LEGACY_USE_ONLY};

    const WS_GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
    let mut digest = Context::new(&SHA1_FOR_LEGACY_USE_ONLY);
    digest.update(sec_key.trim().as_bytes());
    digest.update(WS_GUID.as_bytes());
    BASE64.encode(digest.finish())
}

/// Scripted listener shared by the adapter and Wire tests.
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub mod fake_server;

#[cfg(test)]
mod tests;
