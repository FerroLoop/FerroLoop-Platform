//! Native Antigravity route, transcript, and quota request facts.

pub mod agentapi;
mod brain;
mod cli_log;
pub mod control;
#[cfg(target_os = "linux")]
mod linux_owner;

use std::path::{Path, PathBuf};

use serde::Deserialize;
use serde_json::Value;

pub use brain::{PassiveBrainCandidate, passive_brain_candidates};
pub use cli_log::{cli_log_candidates, read_cli_log_ports};

/// Canonical vendor name used in native hosted fallback session names.
pub const VENDOR_ID: &str = "antigravity";

/// Short vendor ID used in legacy routes and hosted fallback session names.
pub const LEGACY_ROUTE_ID: &str = "agy";

/// Default executable name for the Antigravity CLI.
pub const AGY_BINARY: &str = "agy";

/// Antigravity's legacy skill directory relative to the user's home.
pub const HOME_SKILLS_DIR: &str = ".gemini/config/skills";

/// Arguments to run the Antigravity CLI's own updater.
pub const SELF_UPDATE_ARGS: &[&str] = &["update"];

/// Prefix accepted before a native ID in legacy session lookups.
pub const LEGACY_SESSION_ID_PREFIX: &str = "agy-";

const CONVERSATION_ID_FIELD: &str = "conversation_id";
const LS_ADDRESS_FIELD: &str = "ls_address";
const CSRF_TOKEN_FIELD: &str = "csrf_token";
const AGENTAPI_EXE_FIELD: &str = "agentapi_exe";

/// PID field accepted in flat legacy route rows.
pub const LEGACY_PID_FIELD: &str = "ls_pid";

/// Text fields accepted in flat legacy route rows, including unused discovery hints.
pub const LEGACY_TEXT_FIELDS: &[&str] = &[
    CONVERSATION_ID_FIELD,
    LS_ADDRESS_FIELD,
    CSRF_TOKEN_FIELD,
    AGENTAPI_EXE_FIELD,
    "cwd",
];

/// Fields accepted inside the tagged legacy route (aside from its kind).
pub const LEGACY_TYPED_FIELDS: &[&str] = &[
    CONVERSATION_ID_FIELD,
    LEGACY_PID_FIELD,
    LS_ADDRESS_FIELD,
    CSRF_TOKEN_FIELD,
    AGENTAPI_EXE_FIELD,
];

/// Native payload of a persisted Antigravity route. The envelope carries the conversation ID.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PersistedRoutePayload {
    pub ls_pid: Option<u32>,
    pub ls_address: Option<String>,
    pub csrf_token: Option<String>,
    pub agentapi_exe: Option<PathBuf>,
}

impl PersistedRoutePayload {
    /// Decode historical flat route evidence. Strict writers validate the original row.
    pub fn from_legacy(item: &Value) -> Option<(&str, Self)> {
        let conversation_id = item.get(CONVERSATION_ID_FIELD)?.as_str()?;
        Some((
            conversation_id,
            Self {
                // The historical recovery reader narrows wide PIDs.
                ls_pid: item
                    .get(LEGACY_PID_FIELD)
                    .and_then(Value::as_u64)
                    .map(|pid| pid as u32),
                ls_address: item
                    .get(LS_ADDRESS_FIELD)
                    .and_then(Value::as_str)
                    .map(ToOwned::to_owned),
                csrf_token: item
                    .get(CSRF_TOKEN_FIELD)
                    .and_then(Value::as_str)
                    .map(ToOwned::to_owned),
                agentapi_exe: item
                    .get(AGENTAPI_EXE_FIELD)
                    .and_then(Value::as_str)
                    .map(PathBuf::from),
            },
        ))
    }
}

/// Environment marker set by the Antigravity harness.
pub const AGENT_ENV: &str = "ANTIGRAVITY_AGENT";

/// Conversation ID exported to an Antigravity session's subprocesses.
pub const CONVERSATION_ID_ENV: &str = "ANTIGRAVITY_CONVERSATION_ID";

/// Native language-server address.
pub const LS_ADDRESS_ENV: &str = "ANTIGRAVITY_LS_ADDRESS";

/// Native language-server CSRF token.
pub const CSRF_TOKEN_ENV: &str = "ANTIGRAVITY_CSRF_TOKEN";

/// Native agent API executable path.
pub const AGENTAPI_EXE_ENV: &str = "ANTIGRAVITY_AGENTAPI_EXE";

/// The current Antigravity CLI log basename.
pub const CURRENT_CLI_LOG: &str = "cli.log";
/// The directory of rotated Antigravity CLI logs.
pub const CLI_LOG_DIR: &str = "log";

/// Match the basename of a rotated CLI log without accessing the filesystem.
pub fn is_timestamped_cli_log(path: &Path) -> bool {
    path.file_name()
        .and_then(|name| name.to_str())
        .is_some_and(|name| name.starts_with("cli-") && name.ends_with(".log"))
}

/// Parse a local language-server address as a port, without making a connection.
/// Accepts bare ports, empty hosts, IPv4 or IPv6 loopback, and localhost.
pub fn loopback_ls_port(addr: &str) -> Option<u16> {
    let addr = addr.trim();
    if addr.is_empty() {
        return None;
    }
    let (host, port_src) = if let Some(rest) = addr.strip_prefix('[') {
        let (host, after) = rest.split_once(']')?;
        (format!("[{host}]"), after.strip_prefix(':')?)
    } else if let Some((host, port)) = addr.rsplit_once(':') {
        (host.to_string(), port)
    } else {
        (String::new(), addr)
    };
    let host = host.trim().to_ascii_lowercase();
    if !matches!(host.as_str(), "" | "127.0.0.1" | "localhost" | "[::1]") {
        return None;
    }
    let digits: String = port_src
        .trim()
        .chars()
        .take_while(|c| c.is_ascii_digit())
        .collect();
    if digits.is_empty() {
        return None;
    }
    digits.parse().ok()
}

/// The language-server HTTP ports a log names, newest first, that were not shut down: ports
/// logged before the last `Language server shutting down` line belong to servers that exited,
/// so a log that ends in a shutdown yields none. HTTPS (gRPC) listeners are not the endpoint.
pub fn live_http_ports(log_text: &str) -> Vec<String> {
    const LISTENING: &str = "Language server listening on random port at ";
    let mut ports = Vec::new();
    for line in log_text.lines() {
        if line.contains("Language server shutting down") {
            ports.clear();
        } else if !line.contains("for HTTPS")
            && let Some(idx) = line.find(LISTENING)
        {
            let port: String = line[idx + LISTENING.len()..]
                .chars()
                .take_while(|c| c.is_ascii_digit())
                .collect();
            if !port.is_empty() {
                ports.push(port);
            }
        }
    }
    ports.reverse();
    ports
}

/// Native route values observed in one process environment. The caller supplies
/// the checks for whether an address or executable can be used.
#[derive(Default)]
pub struct ProcessRouteEvidence<'a> {
    pub csrf_token: Option<&'a str>,
    pub ls_address: Option<&'a str>,
    pub agentapi_exe: Option<&'a Path>,
}

/// Read the first usable value of each route variable from a NUL-separated environment.
pub fn process_route_evidence(
    env: &[u8],
    mut address_is_usable: impl FnMut(&str) -> bool,
    mut executable_is_usable: impl FnMut(&Path) -> bool,
) -> ProcessRouteEvidence<'_> {
    let mut evidence = ProcessRouteEvidence::default();
    for entry in env.split(|&byte| byte == 0) {
        let Ok(entry) = std::str::from_utf8(entry) else {
            continue;
        };
        let Some((name, value)) = entry.split_once('=') else {
            continue;
        };
        match name {
            CSRF_TOKEN_ENV if evidence.csrf_token.is_none() && !value.trim().is_empty() => {
                evidence.csrf_token = Some(value);
            }
            LS_ADDRESS_ENV
                if evidence.ls_address.is_none()
                    && !value.trim().is_empty()
                    && address_is_usable(value) =>
            {
                evidence.ls_address = Some(value);
            }
            AGENTAPI_EXE_ENV if evidence.agentapi_exe.is_none() => {
                let executable = Path::new(value);
                if executable_is_usable(executable) {
                    evidence.agentapi_exe = Some(executable);
                }
            }
            _ => {}
        }
    }
    evidence
}

/// Native language-server procedures used to read account quota.
pub enum QuotaRpc {
    Summary,
    UserStatus,
}

impl QuotaRpc {
    /// Returns the procedure name and body expected by the language server.
    pub const fn request(self) -> (&'static str, &'static str) {
        let method = match self {
            Self::Summary => "RetrieveUserQuotaSummary",
            Self::UserStatus => "GetUserStatus",
        };
        (method, "{}")
    }
}

/// Read a legacy persona hint from the native conversation ID.
pub fn host_fallback_persona_hint(conversation_id: &str) -> Option<&str> {
    let conversation_id = conversation_id.trim();
    let matches_vendor = |part: &str| {
        part.eq_ignore_ascii_case(VENDOR_ID) || part.eq_ignore_ascii_case(LEGACY_ROUTE_ID)
    };
    if let Some((first, second)) = conversation_id.split_once(['.', ':']) {
        if matches_vendor(second) {
            return Some(first);
        }
        return matches_vendor(first).then_some(second);
    }
    conversation_id
        .strip_prefix(LEGACY_ROUTE_ID)?
        .strip_prefix('-')
}

/// Return the native Antigravity CLI directory under the given home.
pub fn cli_root(home: &Path) -> PathBuf {
    home.join(".gemini").join("antigravity-cli")
}

/// Return the brain directory under the CLI directory using a native separator.
pub fn brain_root_from_cli(cli_dir: &Path) -> PathBuf {
    cli_dir.join("brain")
}

/// Return the default brain directory with its legacy lexical spelling.
pub fn brain_root(home: &Path) -> PathBuf {
    home.join(".gemini/antigravity-cli/brain")
}

pub use brain_root as usage_transcript_root;

/// A compact Usage transcript has an exact basename at any depth below the brain.
/// Its ID is the first component under the root, even for a file directly there.
pub fn usage_compact_transcript_session_id<'a>(root: &Path, path: &'a Path) -> Option<&'a str> {
    if path.file_name()?.to_str()? != "transcript.jsonl" {
        return None;
    }
    path.strip_prefix(root)
        .ok()?
        .components()
        .next()?
        .as_os_str()
        .to_str()
}

/// Validate the raw conversation ID before using it as a control target.
pub fn validate_conversation_id(conversation_id: &str) -> Result<(), String> {
    if conversation_id.is_empty()
        || conversation_id.contains(['/', '\\', '\0'])
        || conversation_id.contains("..")
        || conversation_id.trim() == "."
    {
        return Err(format!(
            "antigravity conversation id `{conversation_id}` is not a single directory name"
        ));
    }
    Ok(())
}

/// Build the compact transcript path from the raw conversation ID.
pub fn compact_transcript_path(home: &Path, conversation_id: &str) -> PathBuf {
    // Keep the component-wise joins so the reported path uses native separators.
    brain_root_from_cli(&cli_root(home))
        .join(conversation_id)
        .join(".system_generated")
        .join("logs")
        .join("transcript.jsonl")
}

pub use compact_transcript_path as host_fallback_transcript_path;

/// Whether the first nonblank record in the supplied transcript window marks a subagent.
///
/// The caller chooses the scan window and projects the record into its existing text form.
pub fn first_message_is_subagent<'a>(
    lines: impl Iterator<Item = &'a str>,
    row_text: impl FnOnce(&Value) -> Option<String>,
) -> bool {
    let Some(line) = lines.map(str::trim).find(|line| !line.is_empty()) else {
        return false;
    };
    let Ok(row) = serde_json::from_str::<Value>(line) else {
        return false;
    };
    row.get("type").and_then(Value::as_str) == Some("SYSTEM_MESSAGE")
        && row_text(&row).is_some_and(|content| content.contains("<SYSTEM_MESSAGE>"))
}

/// Recognize legacy compact transcript paths by their lossy slash or backslash spelling.
pub fn is_compact_transcript(path: &Path) -> bool {
    let lossy = path.to_string_lossy();
    lossy.contains(".system_generated/logs/transcript.jsonl")
        || lossy.contains(".system_generated\\logs\\transcript.jsonl")
}

/// Name the full transcript beside a compact transcript without accessing the filesystem.
pub fn full_transcript_path(compact: &Path) -> PathBuf {
    compact.with_file_name("transcript_full.jsonl")
}

/// Match either native CLI basename using exact case.
pub fn is_cli_basename(basename: &str) -> bool {
    matches!(basename, AGY_BINARY | VENDOR_ID)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_conversation_id_preserves_control_target_grammar() {
        for id in ["", ".", " . ", "..", "a..b", "a/b", "a\\b", "a\0b"] {
            assert_eq!(
                validate_conversation_id(id).unwrap_err(),
                format!("antigravity conversation id `{id}` is not a single directory name")
            );
        }
        for id in ["conv-1", "a.b", "résumé", " conv-1 ", " "] {
            assert!(validate_conversation_id(id).is_ok(), "{id:?}");
        }
    }

    #[test]
    fn subagent_evidence_only_checks_the_first_nonblank_record() {
        let marker = r#"{"type":"SYSTEM_MESSAGE","content":"header <SYSTEM_MESSAGE> subagent"}"#;
        let row_text = |row: &Value| row.get("content")?.as_str().map(str::to_owned);
        assert!(first_message_is_subagent(
            [" ", "\t", marker].into_iter(),
            row_text
        ));
        assert!(!first_message_is_subagent(
            [r#"{"type":"SYSTEM_MESSAGE","content":"no marker"}"#, marker].into_iter(),
            row_text,
        ));
        assert!(!first_message_is_subagent(
            [r#"{"type":"SYSTEM_MESSAGE"}"#, marker].into_iter(),
            row_text,
        ));
        for first in [
            "invalid JSON",
            r#"{"type":"USER_INPUT","content":"<SYSTEM_MESSAGE>"}"#,
            r#"{"type":"system_message","content":"<SYSTEM_MESSAGE>"}"#,
            r#"{"role":"SYSTEM_MESSAGE","content":"<SYSTEM_MESSAGE>"}"#,
        ] {
            assert!(!first_message_is_subagent(
                [first, marker].into_iter(),
                |_| { panic!("unexpected text projection for {first}") }
            ));
        }
    }

    #[test]
    fn local_language_server_addresses_keep_their_lexical_port_rules() {
        for (address, port) in [
            (" 4242 ", 4242),
            ("LOCALHOST : 42 (HTTP)", 42),
            (":42", 42),
            ("127.0.0.1:42", 42),
            ("[::1]:42", 42),
            ("localhost:0", 0),
        ] {
            assert_eq!(loopback_ls_port(address), Some(port), "{address}");
        }
        for address in [
            "",
            "127.0.0.2:42",
            "192.0.2.1:42",
            "[::]:42",
            "[::1]42",
            "localhost:65536",
            "localhost:+42",
        ] {
            assert_eq!(loopback_ls_port(address), None, "{address}");
        }
    }

    #[test]
    fn cli_log_evidence_preserves_candidate_spelling_and_order() {
        assert_eq!(CURRENT_CLI_LOG, "cli.log");
        assert_eq!(CLI_LOG_DIR, "log");
        assert!(is_timestamped_cli_log(Path::new("log/cli-.log")));
        assert!(is_timestamped_cli_log(Path::new("log/cli-2026.12.log")));
        assert!(!is_timestamped_cli_log(Path::new("cli.log")));
        assert!(!is_timestamped_cli_log(Path::new("log/cli-2026.LOG")));
        assert!(!is_timestamped_cli_log(Path::new("log/cli-2026.log.old")));

        let log = concat!(
            "Language server listening on random port at 111 for HTTP\n",
            "Language server shutting down Language server listening on random port at 222\n",
            "Language server listening on random port at 333 for HTTPS\n",
            "Language server listening on random port at 00044 for HTTP\n",
            "INFO Language server listening on random port at 65536 trailing\n",
            "Language server listening on random port at 00044\n",
            "Language server listening on random port at +555\n",
        );
        assert_eq!(live_http_ports(log), ["00044", "65536", "00044"]);
    }

    #[test]
    fn process_route_evidence_keeps_the_first_usable_raw_values() {
        let mut addresses = Vec::new();
        let mut executables = Vec::new();
        let evidence = process_route_evidence(
            b"UNRELATED=ignore\0ANTIGRAVITY_CSRF_TOKEN= \0ANTIGRAVITY_CSRF_TOKEN=\xff\0\
              ANTIGRAVITY_LS_ADDRESS= \0ANTIGRAVITY_LS_ADDRESS=old\0ANTIGRAVITY_LS_ADDRESS= live \0\
              ANTIGRAVITY_LS_ADDRESS=later\0ANTIGRAVITY_CSRF_TOKEN= token=value \0\
              ANTIGRAVITY_CSRF_TOKEN=later\0ANTIGRAVITY_AGENTAPI_EXE=old\0\
              ANTIGRAVITY_AGENTAPI_EXE= path=value \0ANTIGRAVITY_AGENTAPI_EXE=later",
            |address| {
                addresses.push(address.to_owned());
                address == " live "
            },
            |executable| {
                executables.push(executable.to_owned());
                executable == Path::new(" path=value ")
            },
        );
        assert_eq!(evidence.csrf_token, Some(" token=value "));
        assert_eq!(evidence.ls_address, Some(" live "));
        assert_eq!(evidence.agentapi_exe, Some(Path::new(" path=value ")));
        assert_eq!(addresses, ["old", " live "]);
        assert_eq!(
            executables,
            [PathBuf::from("old"), PathBuf::from(" path=value ")]
        );
    }

    #[test]
    fn brain_root_keeps_legacy_separator_spelling() {
        let expected = if cfg!(windows) {
            r"custom-home\.gemini/antigravity-cli/brain"
        } else {
            "custom-home/.gemini/antigravity-cli/brain"
        };
        assert_eq!(
            brain_root(Path::new("custom-home")).as_os_str(),
            std::ffi::OsStr::new(expected)
        );
    }

    #[test]
    fn usage_compact_transcript_uses_exact_basename_and_first_component() {
        let root = Path::new("brain");
        for (path, id) in [
            (
                "brain/ raw id /unusual/logs/transcript.jsonl",
                Some(" raw id "),
            ),
            ("brain/transcript.jsonl", Some("transcript.jsonl")),
            ("brain/session/transcript_full.jsonl", None),
            ("brain/session/Transcript.jsonl", None),
            ("other/session/transcript.jsonl", None),
        ] {
            assert_eq!(
                usage_compact_transcript_session_id(root, Path::new(path)),
                id
            );
        }
    }

    #[test]
    fn compact_transcript_recognition_matches_legacy_path_substrings() {
        for path in [
            "session/.system_generated/logs/transcript.jsonl",
            "session/x.system_generated/logs/transcript.jsonl.backup",
            r"session\.system_generated\logs\transcript.jsonl",
        ] {
            assert!(is_compact_transcript(Path::new(path)), "{path}");
        }
        for path in [
            "transcript.jsonl",
            "session/.system_generated/logs/transcript_full.jsonl",
            "session/.system_generated/logs/Transcript.jsonl",
            r"session/.system_generated\logs/transcript.jsonl",
        ] {
            assert!(!is_compact_transcript(Path::new(path)), "{path}");
        }

        assert_eq!(
            full_transcript_path(Path::new("session/.system_generated/logs/transcript.jsonl")),
            Path::new("session/.system_generated/logs/transcript_full.jsonl")
        );
        let backslash = Path::new(r"session\.system_generated\logs\transcript.jsonl");
        let expected = if cfg!(windows) {
            r"session\.system_generated\logs\transcript_full.jsonl"
        } else {
            "transcript_full.jsonl"
        };
        assert_eq!(full_transcript_path(backslash), Path::new(expected));
    }

    #[cfg(unix)]
    #[test]
    fn compact_transcript_recognition_accepts_lossy_paths() {
        use std::ffi::OsStr;
        use std::os::unix::ffi::OsStrExt;

        let path = Path::new(OsStr::from_bytes(
            b"session\xff/.system_generated/logs/transcript.jsonl",
        ));
        assert!(is_compact_transcript(path));
        assert_eq!(
            full_transcript_path(path).as_os_str().as_bytes(),
            b"session\xff/.system_generated/logs/transcript_full.jsonl"
        );
    }

    #[test]
    fn hosted_fallback_persona_hints_preserve_legacy_spelling_and_precedence() {
        for (conversation_id, expected) in [
            (" Feira.AgY ", Some("Feira")),
            ("ANTIGRAVITY:Feira", Some("Feira")),
            ("agy:antigravity", Some("agy")),
            ("agy:Feira.other", Some("Feira.other")),
            ("agy-Feira:antigravity", Some("agy-Feira")),
            ("Feira .agy", Some("Feira ")),
            ("Feira. agy", None),
            ("agy:", Some("")),
            (":agy", Some("")),
            (" agy-Feira ", Some("Feira")),
            ("AGY-Feira", None),
            ("agy-Feira.other", None),
            ("unqualified", None),
        ] {
            assert_eq!(host_fallback_persona_hint(conversation_id), expected);
        }
    }

    #[test]
    fn hosted_fallback_transcript_path_keeps_the_raw_conversation_id() {
        let expected = if cfg!(windows) {
            r"custom-home\.gemini\antigravity-cli\brain\ trace-identity \.system_generated\logs\transcript.jsonl"
        } else {
            "custom-home/.gemini/antigravity-cli/brain/ trace-identity /.system_generated/logs/transcript.jsonl"
        };
        assert_eq!(
            host_fallback_transcript_path(Path::new("custom-home"), " trace-identity ").as_os_str(),
            std::ffi::OsStr::new(expected)
        );
    }
}
