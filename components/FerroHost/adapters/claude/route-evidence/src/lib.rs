//! Claude transcript paths, native session records, hook payloads, and direct messaging.

use std::fs;
use std::path::{Path, PathBuf};

use serde::Deserialize;
use serde_json::Value;

mod direct_binding;
pub mod hook;
mod messaging_key;
#[cfg(unix)]
mod peer_socket;
mod terminal_address;

pub use direct_binding::{
    DirectRouteBinding, LEGACY_PID_FIELD, LEGACY_TEXT_FIELDS, LEGACY_TYPED_FIELDS,
    messaging_socket_pid,
};
pub use messaging_key::{read_claude_key, resolve_claude_key_path};
#[cfg(unix)]
pub use peer_socket::{PeerSocketError, send_peer_prompt, send_peer_prompt_before_write};
pub use terminal_address::{
    has_hosted_session_suffix, qualified_host_target, transcript_target_persona_hint,
};

/// Canonical vendor name for a persisted route envelope.
pub const VENDOR_ID: &str = "claude";

/// Prefix accepted before a native ID in legacy session lookups.
pub const LEGACY_SESSION_ID_PREFIX: &str = "claude-";

/// Native payload of a persisted Claude route. The envelope carries the session ID.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PersistedRoutePayload {
    pub pid: u32,
    pub socket_path: PathBuf,
    pub key_path: Option<PathBuf>,
}

/// Environment marker set by the Claude Code harness.
pub const CLI_MARKER_ENV: &str = "CLAUDECODE";

/// Session ID exported by the Claude Code harness.
pub const SESSION_ID_ENV: &str = "CLAUDE_SESSION_ID";

/// Native messaging socket path.
pub const MESSAGING_SOCKET_ENV: &str = "CLAUDE_CODE_MESSAGING_SOCKET";

const DATA_DIR_NAME: &str = ".claude";

/// Return the default Claude data directory without resolving the path.
pub fn default_data_dir(home: &Path) -> PathBuf {
    home.join(DATA_DIR_NAME)
}

/// Match the case-sensitive Claude marker in a lossy transcript path string.
pub fn has_transcript_path_marker(path: &str) -> bool {
    path.contains(DATA_DIR_NAME)
}

/// Return the default Usage discovery root with its legacy lexical spelling.
pub fn usage_transcript_root(home: &Path) -> PathBuf {
    home.join(".claude/projects")
}

/// Read the raw stem of a Usage JSONL candidate at any depth under the root.
/// The collector decides whether a particular kind of JSONL file is counted.
pub fn usage_transcript_stem(path: &Path) -> Option<&str> {
    if !path.file_name()?.to_str()?.ends_with(".jsonl") {
        return None;
    }
    path.file_stem()?.to_str()
}

/// Read the raw parent candidate from the nearest Claude subagent directory.
/// The caller validates the returned ID.
pub fn usage_subagent_parent_candidate<'a>(session_id: &str, path: &'a Path) -> Option<&'a str> {
    if !session_id.starts_with("agent-") {
        return None;
    }
    let subagents = path
        .parent()?
        .ancestors()
        .find(|p| p.file_name().and_then(|name| name.to_str()) == Some("subagents"))?;
    subagents.parent()?.file_name()?.to_str()
}

/// Native timestamp evidence for a structurally attributed usage transcript.
#[derive(Debug, PartialEq)]
pub struct UsageSubagentRecord {
    pub timestamp: Option<Value>,
}

/// Decode the first record when available. An explicit string session ID that
/// differs from the raw parent invalidates attribution.
pub fn usage_subagent_first_record(
    first_line: Option<&[u8]>,
    parent: &str,
) -> Option<UsageSubagentRecord> {
    let mut record = first_line.and_then(|line| serde_json::from_slice::<Value>(line).ok());
    if record
        .as_ref()
        .and_then(session_id)
        .is_some_and(|reported| reported != parent)
    {
        return None;
    }
    let timestamp = record
        .as_mut()
        .and_then(Value::as_object_mut)
        .and_then(|fields| fields.remove("timestamp"));
    Some(UsageSubagentRecord { timestamp })
}

/// Return the default native sessions directory without resolving the path.
pub fn sessions_root(home: &Path) -> PathBuf {
    default_data_dir(home).join("sessions")
}

fn is_json_path(path: &Path) -> bool {
    path.extension().and_then(|ext| ext.to_str()) == Some("json")
}

/// Parse the numeric stem of a native session record candidate.
pub fn session_record_pid(path: &Path) -> Option<u32> {
    if !is_json_path(path) {
        return None;
    }
    path.file_stem()?.to_str()?.parse().ok()
}

/// Read a session record at the supplied path, preserving its filename spelling.
pub fn read_session_record(path: &Path) -> Option<Value> {
    let raw = fs::read_to_string(path).ok()?;
    serde_json::from_str(&raw).ok()
}

/// Read the canonical decimal `<pid>.json` record under a sessions directory.
pub fn read_pid_session_record(sessions_dir: &Path, pid: u32) -> Option<Value> {
    read_session_record(&sessions_dir.join(format!("{pid}.json")))
}

/// The raw session ID.
pub fn session_id(record: &Value) -> Option<&str> {
    record.get("sessionId")?.as_str()
}

/// The raw native messaging socket path.
pub fn messaging_socket_path(record: &Value) -> Option<&str> {
    record.get("messagingSocketPath")?.as_str()
}

/// The raw peer token from a parsed native messaging key file.
pub fn peer_token(key: &Value) -> Option<&str> {
    key.get("peerToken")?.as_str()
}

/// Encode the newline-terminated auth and user frames for a Claude peer prompt.
pub fn peer_prompt_payload(token: &str, sender: &str, body: &str) -> String {
    let auth = serde_json::json!({
        "type": "auth",
        "token": token,
    });
    let user = serde_json::json!({
        "type": "user",
        "from": sender,
        "priority": "next",
        "message": {
            "role": "user",
            "content": body,
        }
    });
    format!("{auth}\n{user}\n")
}

/// The raw session name.
pub fn session_name(record: &Value) -> Option<&str> {
    record.get("name")?.as_str()
}

/// The raw source of the session name.
pub fn session_name_source(record: &Value) -> Option<&str> {
    record.get("nameSource")?.as_str()
}

/// True only for Claude's case-sensitive derived-name marker.
pub fn session_name_is_derived(record: &Value) -> bool {
    session_name_source(record) == Some("derived")
}

/// The raw reported tmux target.
pub fn session_tmux(record: &Value) -> Option<&str> {
    record.get("tmux")?.as_str()
}

/// The raw session status.
pub fn session_status(record: &Value) -> Option<&str> {
    record.get("status")?.as_str()
}

/// Activity reported by a Claude session record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionActivity {
    Idle,
    Shell,
    Busy,
    Other,
}

/// Classify a nonempty session status after trimming and ASCII case folding.
pub fn session_activity(record: &Value) -> Option<SessionActivity> {
    match session_status(record)?.trim() {
        "" => None,
        status if status.eq_ignore_ascii_case("idle") => Some(SessionActivity::Idle),
        status if status.eq_ignore_ascii_case("shell") => Some(SessionActivity::Shell),
        status if status.eq_ignore_ascii_case("busy") => Some(SessionActivity::Busy),
        _ => Some(SessionActivity::Other),
    }
}

/// The untrimmed session component before the first colon, or the full unsplit target.
pub fn reported_tmux_session(record: &Value) -> Option<&str> {
    session_tmux(record)?.split(':').next()
}

/// Take the final dot-separated component of the trimmed reported tmux target.
pub fn reported_tmux_pane(record: &Value) -> Option<&str> {
    session_tmux(record)?.trim().rsplit('.').next()
}

/// Read matching session IDs in directory order, leaving ID validation to the caller.
/// The reported pane suffix is evidence and can include nonnumeric pane names.
pub fn session_ids_for_reported_tmux_pane<'a>(
    home: &'a Path,
    pane: &'a str,
) -> impl Iterator<Item = String> + 'a {
    fs::read_dir(sessions_root(home))
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(move |entry| {
            let path = entry.path();
            if !is_json_path(&path) {
                return None;
            }
            let session = read_session_record(&path)?;
            if reported_tmux_pane(&session)? != pane {
                return None;
            }
            Some(session_id(&session)?.trim().to_owned())
        })
}

/// Enumerate one candidate per project-directory entry in native directory order.
/// The caller decides what kind of path and contents it accepts.
pub fn project_transcript_candidates(
    home: &Path,
    session_id: &str,
) -> impl Iterator<Item = PathBuf> {
    let file_name = format!("{session_id}.jsonl");
    fs::read_dir(home.join(".claude").join("projects"))
        .into_iter()
        .flatten()
        .flatten()
        .map(move |entry| entry.path().join(&file_name))
}

/// Decode the text of a user turn from one native transcript row.
pub fn user_turn_text(line: &str) -> Option<String> {
    let line = line.trim();
    if !line.contains("\"user\"") {
        return None;
    }
    let row: Value = serde_json::from_str(line).ok()?;
    if row.get("type").and_then(Value::as_str) != Some("user")
        || row.get("isMeta").and_then(Value::as_bool) == Some(true)
        || row.get("isCompactSummary").and_then(Value::as_bool) == Some(true)
        || row.get("synthetic_reason").is_some()
        || row.pointer("/message/synthetic_reason").is_some()
        || row.get("toolUseResult").is_some()
    {
        return None;
    }

    match row.pointer("/message/content")? {
        Value::String(text) => Some(text.clone()),
        Value::Array(blocks) => {
            let mut turn_text = String::new();
            for block in blocks {
                if block.get("type").and_then(Value::as_str) == Some("text")
                    && let Some(text) = block.get("text").and_then(Value::as_str)
                {
                    if !turn_text.is_empty() {
                        turn_text.push('\n');
                    }
                    turn_text.push_str(text);
                }
            }
            Some(turn_text)
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn user_turn_text_preserves_literal_prefilter_and_marker_types() {
        assert_eq!(
            user_turn_text(r#"{"type":"us\u0065r","message":{"content":"text"}}"#),
            None
        );
        assert_eq!(
            user_turn_text(r#"{"type":"us\u0065r","isMeta":"true","isCompactSummary":1,"message":{"role":"user","content":"  text\n"}}"#).as_deref(),
            Some("  text\n")
        );
        for line in [
            r#"{"type":"user","toolUseResult":null,"message":{"content":"text"}}"#,
            r#"{"type":"user","synthetic_reason":null,"message":{"content":"text"}}"#,
            r#"{"type":"user","message":{"synthetic_reason":null,"content":"text"}}"#,
        ] {
            assert_eq!(user_turn_text(line), None, "{line}");
        }
    }

    #[test]
    fn user_turn_text_preserves_text_block_order_and_joining() {
        let line = serde_json::json!({
            "type": "user",
            "message": {
                "content": [
                    {"type": "text", "text": ""},
                    {"type": "tool_result", "text": "ignored"},
                    {"type": "text", "text": "first"},
                    {"type": "text", "text": ""},
                    {"type": "text", "text": 42},
                    {"type": "text", "text": "last"},
                ],
            },
        })
        .to_string();
        assert_eq!(user_turn_text(&line).as_deref(), Some("first\n\nlast"));
    }

    #[test]
    fn session_record_pid_requires_a_lowercase_json_extension_and_a_numeric_stem() {
        for (path, pid) in [
            ("sessions/0042.json", Some(42)),
            ("sessions/42.JSON", None),
            ("sessions/named.json", None),
        ] {
            assert_eq!(session_record_pid(Path::new(path)), pid);
        }
    }

    #[test]
    fn session_record_fields_preserve_raw_strings() {
        let record = serde_json::json!({
            "sessionId": "  native  ",
            "messagingSocketPath": "",
            "name": "  Name  ",
            "nameSource": "Derived",
            "tmux": "  main:@1.%legacy-pane  ",
            "status": "  SHELL  ",
        });
        assert_eq!(session_id(&record), Some("  native  "));
        assert_eq!(messaging_socket_path(&record), Some(""));
        assert_eq!(session_name(&record), Some("  Name  "));
        assert_eq!(session_name_source(&record), Some("Derived"));
        assert_eq!(session_tmux(&record), Some("  main:@1.%legacy-pane  "));
        assert_eq!(reported_tmux_pane(&record), Some("%legacy-pane"));
        assert_eq!(session_status(&record), Some("  SHELL  "));
        assert_eq!(session_activity(&record), Some(SessionActivity::Shell));
        assert_eq!(session_id(&serde_json::json!({"sessionId": 42})), None);
        assert_eq!(messaging_socket_path(&Value::Null), None);
    }

    #[test]
    fn derived_names_require_the_exact_native_marker() {
        for (source, expected) in [
            (serde_json::json!("derived"), true),
            (serde_json::json!("Derived"), false),
            (serde_json::json!(" derived"), false),
            (serde_json::json!("derived "), false),
            (serde_json::json!(""), false),
            (serde_json::json!(false), false),
            (Value::Null, false),
        ] {
            assert_eq!(
                session_name_is_derived(&serde_json::json!({"nameSource": source})),
                expected
            );
        }
        assert!(!session_name_is_derived(&serde_json::json!({})));
    }

    #[test]
    fn reported_tmux_session_preserves_the_raw_first_component() {
        for (target, expected) in [
            ("  Main :@1.%2 ", "  Main "),
            ("Session:window:detail", "Session"),
            ("no-window", "no-window"),
            (":window", ""),
            ("", ""),
        ] {
            assert_eq!(
                reported_tmux_session(&serde_json::json!({"tmux": target})),
                Some(expected)
            );
        }
        assert_eq!(reported_tmux_session(&serde_json::json!({"tmux": 7})), None);
        assert_eq!(reported_tmux_session(&serde_json::json!({})), None);
    }

    #[test]
    fn messaging_key_accepts_only_the_raw_peer_token_string() {
        for token in ["", "  token\n"] {
            assert_eq!(
                peer_token(&serde_json::json!({"peerToken": token})),
                Some(token)
            );
        }
        for key in [
            serde_json::json!({"peer_token": "other field"}),
            serde_json::json!({"peerToken": null}),
            serde_json::json!({"peerToken": 42}),
        ] {
            assert_eq!(peer_token(&key), None);
        }
    }

    #[test]
    fn usage_transcript_stem_is_lexical_and_leaves_journal_policy_to_the_caller() {
        for (path, stem) in [
            ("p/s/subagents/ not-a-uuid .jsonl", Some(" not-a-uuid ")),
            ("p/s/workflows/w/journal.jsonl", Some("journal")),
            ("p/.jsonl", Some(".jsonl")),
            ("p/id.JSONL", None),
        ] {
            assert_eq!(usage_transcript_stem(Path::new(path)), stem);
        }
    }

    #[test]
    fn usage_subagent_parent_candidate_uses_nearest_directory_and_supplied_id() {
        let raw = "AAAAAAAA-AAAA-4AAA-8AAA-AAAAAAAAAAAA";
        let direct = Path::new(raw).join("subagents/ordinary.jsonl");
        assert_eq!(
            usage_subagent_parent_candidate("agent-x", &direct),
            Some(raw)
        );
        assert_eq!(usage_subagent_parent_candidate("Agent-x", &direct), None);

        let nested = Path::new(raw).join("subagents/inner/subagents/workflows/w/agent-x.jsonl");
        assert_eq!(
            usage_subagent_parent_candidate("agent-x", &nested),
            Some("inner")
        );
        assert_eq!(usage_subagent_parent_candidate("ordinary", &nested), None);
        assert_eq!(
            usage_subagent_parent_candidate("agent-x", Path::new("subagents/agent-x.jsonl")),
            None
        );
    }

    #[cfg(unix)]
    #[test]
    fn usage_subagent_parent_candidate_does_not_fall_back_past_non_utf8_parent() {
        use std::ffi::OsStr;
        use std::os::unix::ffi::OsStrExt;

        let path = Path::new("outer/subagents")
            .join(OsStr::from_bytes(b"\xff"))
            .join("subagents/agent-x.jsonl");
        assert_eq!(usage_subagent_parent_candidate("agent-x", &path), None);
    }

    #[test]
    fn usage_subagent_first_record_keeps_structural_attribution_without_native_evidence() {
        let unavailable: [Option<&[u8]>; 5] =
            [None, Some(b""), Some(b"{"), Some(b"[{}]"), Some(b"\xff")];
        for line in unavailable {
            assert_eq!(
                usage_subagent_first_record(line, "parent"),
                Some(UsageSubagentRecord { timestamp: None })
            );
        }
        for (line, timestamp) in [
            (r#"{"timestamp":null}"#, Value::Null),
            (r#"{"sessionId":42,"timestamp":7}"#, Value::from(7)),
            (
                r#"{"sessionId":"parent","timestamp":" 2026-11-10T12:30:00Z "}"#,
                Value::from(" 2026-11-10T12:30:00Z "),
            ),
        ] {
            assert_eq!(
                usage_subagent_first_record(Some(line.as_bytes()), "parent"),
                Some(UsageSubagentRecord {
                    timestamp: Some(timestamp),
                })
            );
        }
        for line in [
            r#"{"sessionId":""}"#,
            r#"{"sessionId":"Parent"}"#,
            r#"{"sessionId":"parent "}"#,
        ] {
            assert_eq!(
                usage_subagent_first_record(Some(line.as_bytes()), "parent"),
                None
            );
        }
    }
}
