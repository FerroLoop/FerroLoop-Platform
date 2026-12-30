//! Wire selection and caller budgets for the local Codex control socket.

#[cfg(unix)]
use std::collections::HashSet;
use std::env;
use std::ffi::OsStr;
use std::io;
use std::path::{Path, PathBuf};
use std::time::Duration;

use ferrohost_codex_app_server_client as client;
use ferrohost_codex_config_syntax::HOME_ENV as CODEX_HOME_ENV;
use ferrohost_codex_route_evidence::DirectRouteBinding;
use ferrohost_codex_terminal::CODEX_BINARY_ENV_VAR;
use ferrohost_codex_terminal::delivery::{
    CodexControlSocketError, resolve_codex_control_socket_path,
};
use fl_core::vendor_adapter::VendorDaemonLaunchEvidence;
use serde::{Deserialize, Serialize};
#[cfg(unix)]
use serde_json::{Value, json};

pub use client::{
    CODEX_QUEUE_LIST_LIMIT, CodexExactQueueIdle, CodexQueueInspection, CodexSteerAck,
    CodexSteerError, CodexSteerRefusalReason, CodexSteerStage, MIN_CODEX_QUEUE_RPC_VERSION,
    parse_uuid_v7_unix_ms,
};

/// Overall budget for one compaction request (connect through the `thread/compact/start` reply).
pub(crate) const COMPACT_TIMEOUT: Duration = Duration::from_secs(10);
/// Overall budget for active-turn socket connect, preflight, and acknowledgment.
pub(crate) const STEER_TIMEOUT: Duration = Duration::from_secs(10);
/// Connect, handshake, `initialize`, and `thread/queue/list` budget per control socket session.
pub const CODEX_QUEUE_INSPECT_TIMEOUT: Duration = Duration::from_millis(750);

/// Display diagnosis of archive or unloaded state for an exact Codex thread.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CodexThreadUnavailable {
    Archived,
    Unloaded,
}

impl std::fmt::Display for CodexThreadUnavailable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Archived => "The target Codex chat is archived.",
            Self::Unloaded => "The target Codex chat is currently unloaded or unavailable.",
        })
    }
}

/// `Ok(None)` means the `FL_WIRE_CODEX_BIN` test override suppresses implicit
/// socket lookup. An explicit control socket still takes precedence.
fn resolve_control_socket(
    sock_override: Option<&OsStr>,
    codex_bin: Option<&OsStr>,
    codex_home: Option<&OsStr>,
    home: Option<&OsStr>,
) -> Result<Option<PathBuf>, CodexControlSocketError> {
    let sock_override = sock_override.filter(|socket| !socket.is_empty());
    if sock_override.is_none() && codex_bin.is_some() {
        return Ok(None);
    }
    resolve_codex_control_socket_path(sock_override, codex_home, home).map(Some)
}

/// A caller-supplied home bypasses all process environment overrides.
pub(crate) fn resolve_control_socket_for_home(
    home_override: Option<&Path>,
) -> Result<Option<PathBuf>, CodexControlSocketError> {
    if let Some(home) = home_override {
        return resolve_control_socket(None, None, None, Some(home.as_os_str()));
    }
    resolve_control_socket(
        env::var_os("FL_WIRE_CODEX_CONTROL_SOCK").as_deref(),
        env::var_os(CODEX_BINARY_ENV_VAR).as_deref(),
        env::var_os(CODEX_HOME_ENV).as_deref(),
        env::var_os("HOME").as_deref(),
    )
}

/// Journal delivery speaks directly to the control socket and uses no queue binary.
pub(crate) fn resolve_journal_control_socket() -> Result<PathBuf, CodexControlSocketError> {
    resolve_codex_control_socket_path(
        env::var_os("FL_WIRE_CODEX_CONTROL_SOCK").as_deref(),
        env::var_os(CODEX_HOME_ENV).as_deref(),
        env::var_os("HOME").as_deref(),
    )
}

#[cfg(unix)]
struct CodexReadSession {
    ws: crate::ws::WsStream,
    deadline: std::time::Instant,
    id: u64,
}

#[cfg(unix)]
impl CodexReadSession {
    fn connect(socket: &Path, timeout: Duration) -> Result<Self, String> {
        Self::connect_with_peer(socket, timeout, None)
    }

    fn connect_with_peer(
        socket: &Path,
        timeout: Duration,
        expected_peer_pid: Option<u32>,
    ) -> Result<Self, String> {
        let deadline = std::time::Instant::now() + timeout;
        let ws = crate::ws::WsStream::connect_unix(socket, deadline, expected_peer_pid)
            .map_err(|error| format!("Codex control socket: {error}"))?;
        let mut session = Self {
            ws,
            deadline,
            id: 0,
        };
        session.rpc(
            "initialize",
            json!({
                "clientInfo": {"name": "ferroloop", "version": "0.1.0"},
                "capabilities": {"experimentalApi": true}
            }),
        )?;
        session
            .ws
            .send_json(&json!({"method": "initialized", "params": {}}))
            .map_err(|_| "could not initialize Codex control session")?;
        Ok(session)
    }

    fn rpc(&mut self, method: &str, params: Value) -> Result<Value, String> {
        if std::time::Instant::now() >= self.deadline {
            return Err(format!("Codex {method} timed out"));
        }
        self.id += 1;
        self.ws
            .send_json(&json!({"id": self.id, "method": method, "params": params}))
            .map_err(|_| format!("could not send Codex {method}"))?;
        loop {
            if std::time::Instant::now() >= self.deadline {
                return Err(format!("Codex {method} timed out"));
            }
            let crate::unique_json::UniqueJson(mut reply) = self
                .ws
                .recv_native_json(self.deadline)
                .map_err(|_| format!("could not read unambiguous Codex {method} evidence"))?;
            if std::time::Instant::now() >= self.deadline {
                return Err(format!("Codex {method} timed out"));
            }
            if reply.get("id").is_none()
                && reply["method"].is_string()
                && reply.get("result").is_none()
                && reply.get("error").is_none()
            {
                continue; // Unsolicited notification.
            }
            if reply["id"].as_u64() != Some(self.id)
                || reply.get("error").is_some()
                || reply.get("method").is_some()
            {
                return Err(format!(
                    "Codex {method} refused or returned a mismatched response"
                ));
            }
            return reply
                .get_mut("result")
                .map(Value::take)
                .ok_or_else(|| format!("missing Codex {method} result"));
        }
    }

    fn read_thread(&mut self, thread_id: &str) -> Result<Value, String> {
        let mut result = self.rpc(
            "thread/read",
            json!({"threadId": thread_id, "includeTurns": false}),
        )?;
        Ok(result
            .get_mut("thread")
            .map(Value::take)
            .unwrap_or_default())
    }

    fn archived_thread_exists(
        &mut self,
        cwd: &str,
        matches_id: impl Fn(&Value) -> bool,
    ) -> Result<bool, String> {
        let mut cursor = None;
        let mut seen_cursors = HashSet::new();
        for _ in 0..10 {
            let mut params = json!({"archived": true, "limit": 100, "cwd": cwd});
            if let Some(previous) = &cursor {
                params["cursor"] = json!(previous);
            }
            let page = self.rpc("thread/list", params)?;
            let data = page["data"]
                .as_array()
                .ok_or("missing Codex archived thread list")?;
            cursor = match page.get("nextCursor") {
                Some(Value::Null) => None,
                Some(Value::String(next))
                    if !next.is_empty() && seen_cursors.insert(next.clone()) =>
                {
                    Some(next.clone())
                }
                _ => return Err("invalid Codex archive cursor".into()),
            };
            if data
                .iter()
                .any(|thread| matches_id(&thread["id"]) && thread["cwd"].as_str() == Some(cwd))
            {
                return Ok(true);
            }
            if cursor.is_none() {
                break;
            }
        }
        Ok(false)
    }

    fn verify_archived_thread(
        &mut self,
        thread_id: uuid::Uuid,
        allowed_cwds: &[&str],
    ) -> Result<(), String> {
        let thread = self.read_thread(&thread_id.to_string())?;
        let cwd = thread["cwd"]
            .as_str()
            .filter(|cwd| allowed_cwds.contains(cwd))
            .ok_or("Codex incumbent cwd does not match the registered binding")?;
        if !matches_thread(&thread["id"], thread_id)
            || thread["status"]["type"].as_str() != Some("notLoaded")
        {
            return Err("Codex did not return the exact unloaded incumbent".into());
        }
        if !self.archived_thread_exists(cwd, |id| matches_thread(id, thread_id))? {
            return Err("Codex archived thread list did not confirm the incumbent".into());
        }
        Ok(())
    }
}

#[cfg(unix)]
fn matches_thread(value: &Value, expected: uuid::Uuid) -> bool {
    value.as_str().and_then(|id| uuid::Uuid::parse_str(id).ok()) == Some(expected)
}

/// Read archive evidence from the allocation's explicit launch socket. The caller
/// must verify the recorded daemon instance before and after this read.
#[cfg(unix)]
pub fn verify_hosted_predecessor_archive(
    endpoint: &VendorDaemonLaunchEvidence,
    predecessor: uuid::Uuid,
    cwd: &str,
) -> Result<(), String> {
    let peer = endpoint
        .peer_pid
        .ok_or("Codex launch daemon peer is unavailable")?;
    CodexReadSession::connect_with_peer(&endpoint.socket, Duration::from_secs(3), Some(peer))?
        .verify_archived_thread(predecessor, &[cwd])
}

#[cfg(not(unix))]
pub fn verify_hosted_predecessor_archive(
    _: &VendorDaemonLaunchEvidence,
    _: uuid::Uuid,
    _: &str,
) -> Result<(), String> {
    Err("Codex control socket is unavailable on this platform".into())
}

/// Read-only diagnostics after a typed NotLoaded refusal or a queue that could not spawn.
/// Archive proof requires unambiguous evidence from both requests within one deadline.
#[cfg(unix)]
pub(crate) fn diagnose_unloaded_codex_thread(
    socket: &Path,
    binding: DirectRouteBinding<'_>,
) -> Option<CodexThreadUnavailable> {
    const ARCHIVE_LOOKUP_TIMEOUT: Duration = Duration::from_millis(750);
    let thread_id = binding.raw_thread_id();
    if !uuid::Uuid::parse_str(thread_id).is_ok_and(|id| id.hyphenated().to_string() == thread_id) {
        return None;
    }
    let cwd = binding
        .cwd()
        .filter(|cwd| cwd.is_absolute())
        .and_then(Path::to_str)?;
    let mut session = CodexReadSession::connect(socket, ARCHIVE_LOOKUP_TIMEOUT).ok()?;
    let thread = session.read_thread(thread_id).ok()?;
    if thread["id"].as_str() != Some(thread_id)
        || thread["cwd"].as_str() != Some(cwd)
        || thread["status"]["type"].as_str() != Some("notLoaded")
    {
        return None;
    }
    // Native replies, paths and lookup errors stay private.
    Some(
        match session.archived_thread_exists(cwd, |id| id.as_str() == Some(thread_id)) {
            Ok(true) => CodexThreadUnavailable::Archived,
            _ => CodexThreadUnavailable::Unloaded,
        },
    )
}

#[cfg(not(unix))]
pub(crate) fn diagnose_unloaded_codex_thread(
    _: &Path,
    _: DirectRouteBinding<'_>,
) -> Option<CodexThreadUnavailable> {
    None
}

/// A read-only Codex control connection. Prepare it before acquiring publication locks.
pub struct CodexExternalRebindProof {
    #[cfg(unix)]
    session: CodexReadSession,
}

impl CodexExternalRebindProof {
    #[cfg(not(unix))]
    pub fn connect(_: Option<&Path>) -> Result<Self, String> {
        Err("Codex control socket is unavailable on this platform".into())
    }

    #[cfg(unix)]
    pub fn connect(home_override: Option<&Path>) -> Result<Self, String> {
        let socket = resolve_control_socket_for_home(home_override)
            .map_err(|error| error.to_string())?
            .ok_or("Codex control socket is unavailable")?;
        let session = CodexReadSession::connect(&socket, Duration::from_secs(3))?;
        Ok(Self { session })
    }

    /// Confirm the archived incumbent followed by the loaded successor. The caller
    /// supplies the vetted cwd allowlist and revalidates it under publication locks afterward.
    #[cfg(unix)]
    pub fn verify(
        mut self,
        incumbent: uuid::Uuid,
        incumbent_cwds: &[&str],
        successor: uuid::Uuid,
        successor_cwd: &str,
    ) -> Result<(), String> {
        self.session
            .verify_archived_thread(incumbent, incumbent_cwds)?;
        let new = self.session.read_thread(&successor.to_string())?;
        if !matches_thread(&new["id"], successor) || new["cwd"].as_str() != Some(successor_cwd) {
            return Err("Codex successor ID or cwd does not match the requested binding".into());
        }
        if !matches!(new["status"]["type"].as_str(), Some("idle" | "active")) {
            return Err("Codex successor is not loaded".into());
        }
        Ok(())
    }

    #[cfg(not(unix))]
    pub fn verify(self, _: uuid::Uuid, _: &[&str], _: uuid::Uuid, _: &str) -> Result<(), String> {
        Err("Codex control socket is unavailable on this platform".into())
    }
}

/// Queue status can expose the failure reason without disclosing a configured home path.
pub(crate) fn queue_status_socket_diagnostic(error: CodexControlSocketError) -> String {
    match error {
        CodexControlSocketError::RelativeCodexHome(_) => {
            "CODEX_HOME must be an absolute path".to_owned()
        }
        CodexControlSocketError::MissingHome => error.to_string(),
    }
}

/// Display-only Codex queue visibility snapshot for one registered persona route.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CodexRouteQueueStatus {
    pub persona: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub thread_id: Option<String>,
    pub queue: CodexQueueInspection,
}

pub(crate) fn interrupt_active_turn(
    socket: &Path,
    thread_id: &str,
    cwd: Option<&Path>,
    binding: Option<&ferrohost_contracts::AdapterIdentityBinding>,
    still_current: impl FnOnce() -> bool,
) -> Result<(), String> {
    use ferrohost_contracts::{
        AdapterIdentityBinding, TurnDeliveryOutcome, interactive::TurnInterrupt,
    };
    // A direct route is scoped to the native thread itself, with no hosted epoch.
    let direct;
    let binding = match binding {
        Some(b) if b.vendor_session_id.as_deref() == Some(thread_id) => b,
        Some(_) => return Err("native thread does not match the hosted binding".into()),
        None => {
            direct = AdapterIdentityBinding::new(thread_id, 0, thread_id, None)
                .with_vendor_session_id(thread_id);
            &direct
        }
    };
    let observation =
        client::PreparedInterrupt::observe(socket, binding, cwd, STEER_TIMEOUT, check_socket)?;
    if !still_current() {
        return Err("session changed during interrupt preflight".into());
    }
    match observation.interrupt(binding, observation.turn_id(), STEER_TIMEOUT) {
        TurnDeliveryOutcome::Accepted { .. } => Ok(()),
        TurnDeliveryOutcome::Rejected { reason } => Err(reason),
        TurnDeliveryOutcome::OutcomeUnknown { message, .. } => Err(message),
    }
}

pub(crate) fn compact_thread(
    sock: &Path,
    thread_id: &str,
    timeout: Duration,
    check_identity: impl Fn() -> io::Result<()>,
) -> Result<(), String> {
    client::compact_thread(sock, thread_id, timeout, |path| {
        check_socket(path)?;
        check_identity()
    })
}

pub(crate) fn inspect_thread_queues(
    sock: &Path,
    thread_ids: &[&str],
    now_ms: u64,
    timeout: Duration,
) -> Vec<CodexQueueInspection> {
    client::inspect_thread_queues(sock, thread_ids, now_ms, timeout, check_socket)
}

pub(crate) fn inspect_exact_queue_idle(
    sock: &Path,
    thread_id: &str,
    rollout: &Path,
) -> CodexExactQueueIdle {
    client::inspect_exact_queue_idle(
        sock,
        thread_id,
        rollout,
        CODEX_QUEUE_INSPECT_TIMEOUT,
        check_socket,
    )
}

pub(crate) fn steer_active_turn(
    sock: &Path,
    thread_id: &str,
    text: &str,
    timeout: Duration,
) -> Result<CodexSteerAck, CodexSteerError> {
    client::steer_active_turn(sock, thread_id, text, timeout, check_socket)
}

pub(crate) fn steer_active_turn_before_write(
    sock: &Path,
    thread_id: &str,
    text: &str,
    before_write: impl FnOnce() -> Result<(), CodexSteerError>,
) -> Result<CodexSteerAck, CodexSteerError> {
    client::steer_active_turn_before_write(
        sock,
        thread_id,
        text,
        STEER_TIMEOUT,
        check_socket,
        before_write,
    )
}

pub use client::CodexQueueAddRefusal;
pub(crate) use client::{CodexExactPromptAck, CodexExactPromptError, CodexExactPromptIntent};

pub(crate) fn submit_exact_prompt(
    sock: &Path,
    thread_id: &str,
    text: &str,
    message_id: &str,
    intent: CodexExactPromptIntent,
    check_identity: impl Fn() -> io::Result<()>,
) -> Result<CodexExactPromptAck, CodexExactPromptError> {
    client::submit_exact_prompt(
        sock,
        thread_id,
        text,
        message_id,
        intent,
        STEER_TIMEOUT,
        |path| {
            check_socket(path)?;
            check_identity()
        },
    )
}

// Preserve Wire's fixture isolation at the transport's existing pre-connect boundary.
#[cfg(feature = "wire-test-isolation")]
fn check_socket(sock: &Path) -> io::Result<()> {
    crate::test_isolation::ensure_socket(sock)
}

#[cfg(not(feature = "wire-test-isolation"))]
fn check_socket(_: &Path) -> io::Result<()> {
    Ok(())
}

#[cfg(test)]
pub(crate) mod fake_server {
    use super::*;
    use client::fake_server::{Received, ServerConn, serve};
    use std::thread::JoinHandle;

    /// Bind `dir/codex.sock` and run `script` against the first connection on a thread. The
    /// handle yields every client frame the server read.
    pub(crate) fn spawn(
        dir: &Path,
        script: impl FnOnce(&mut ServerConn) + Send + 'static,
    ) -> (PathBuf, JoinHandle<Vec<Received>>) {
        let sock = dir.join("codex.sock");
        let handle = spawn_at(&sock, script);
        (sock, handle)
    }

    /// Bind `sock` (creating parent directories if needed) and run `script` against the first
    /// connection on a thread.
    pub(crate) fn spawn_at(
        sock: &Path,
        script: impl FnOnce(&mut ServerConn) + Send + 'static,
    ) -> JoinHandle<Vec<Received>> {
        if let Some(parent) = sock.parent() {
            std::fs::create_dir_all(parent).expect("create fake control socket parent");
        }
        let listener =
            crate::test_isolation::bind_unix_fixture(sock).expect("bind fake control socket");
        serve(listener, script)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::OsString;
    use tempfile::TempDir;

    const SHORT: Duration = Duration::from_secs(10);

    fn os(s: &str) -> OsString {
        OsString::from(s)
    }

    #[test]
    fn socket_resolution_order() {
        let sock = os("/run/x.sock");
        let bin = os("/bin/fake-codex");
        let ch = os("/codex-home");
        let home = os("/home/u");
        let r = |s: Option<&OsString>,
                 b: Option<&OsString>,
                 c: Option<&OsString>,
                 h: Option<&OsString>| {
            resolve_control_socket(
                s.map(OsString::as_os_str),
                b.map(OsString::as_os_str),
                c.map(OsString::as_os_str),
                h.map(OsString::as_os_str),
            )
        };
        // 1: the override wins over everything.
        assert_eq!(
            r(Some(&sock), Some(&bin), Some(&ch), Some(&home)),
            Ok(Some(PathBuf::from("/run/x.sock")))
        );
        // 2: a fake-binary override with no socket override keeps the queue path.
        assert_eq!(r(None, Some(&bin), Some(&ch), Some(&home)), Ok(None));
        assert_eq!(
            r(Some(&os("")), Some(&bin), Some(&ch), Some(&home)),
            Ok(None)
        );
        assert_eq!(
            r(Some(&os("")), Some(&os("")), Some(&os("relative")), None),
            Ok(None)
        );
        // 3: CODEX_HOME.
        assert_eq!(
            r(None, None, Some(&ch), Some(&home)),
            Ok(Some(PathBuf::from(
                "/codex-home/app-server-control/app-server-control.sock"
            )))
        );
        // 4: HOME/.codex, also when CODEX_HOME is empty.
        let expected = Ok(Some(PathBuf::from(
            "/home/u/.codex/app-server-control/app-server-control.sock",
        )));
        assert_eq!(r(None, None, None, Some(&home)), expected);
        assert_eq!(r(None, None, Some(&os("")), Some(&home)), expected);
        assert_eq!(r(Some(&os("")), None, None, Some(&home)), expected);
        assert_eq!(
            r(None, None, None, Some(&os("relative//../home")))
                .unwrap()
                .unwrap()
                .into_os_string(),
            os("relative//../home/.codex/app-server-control/app-server-control.sock")
        );
        // A relative CODEX_HOME is refused, not resolved against the daemon's cwd.
        assert_eq!(
            r(None, None, Some(&os("rel/codex")), Some(&home))
                .unwrap_err()
                .to_string(),
            "CODEX_HOME must be an absolute path, got `rel/codex`"
        );
        // ... but an override still wins over it.
        assert_eq!(
            r(Some(&sock), None, Some(&os("rel")), Some(&home)),
            Ok(Some(PathBuf::from("/run/x.sock")))
        );
        let raw_override = os(" unix://relative//x.sock ");
        assert_eq!(
            r(Some(&raw_override), Some(&os("")), Some(&os("rel")), None)
                .unwrap()
                .unwrap()
                .into_os_string(),
            raw_override
        );
        // Nothing to go on.
        let missing = Err(CodexControlSocketError::MissingHome);
        assert_eq!(r(None, None, None, None), missing);
        assert_eq!(r(None, None, Some(&os("")), Some(&os(""))), missing);
    }

    #[test]
    fn queue_status_preserves_resolution_diagnostics_without_the_configured_path() {
        let relative =
            resolve_control_socket(None, None, Some(OsStr::new("relative/private")), None)
                .unwrap_err();
        assert_eq!(
            queue_status_socket_diagnostic(relative),
            "CODEX_HOME must be an absolute path"
        );
        let missing = resolve_control_socket(None, None, None, None).unwrap_err();
        assert_eq!(
            queue_status_socket_diagnostic(missing),
            "cannot locate the Codex app-server control socket: set FL_WIRE_CODEX_CONTROL_SOCK, CODEX_HOME or HOME"
        );
    }

    #[test]
    fn archive_page_validates_cursor_before_accepting_exact_match() {
        let dir = TempDir::new().unwrap();
        for (cursor, expected) in [
            (Some(Value::Null), Ok(true)),
            (Some(json!("next-page")), Ok(true)),
            (Some(json!(42)), Err("invalid Codex archive cursor".into())),
            (None, Err("invalid Codex archive cursor".into())),
        ] {
            let (socket, server) = fake_server::spawn(dir.path(), move |connection| {
                connection.handshake();
                assert_eq!(connection.expect_json()["method"], "initialize");
                connection.send_text(r#"{"id":1,"result":{}}"#);
                assert_eq!(connection.expect_json()["method"], "initialized");
                let request = connection.expect_json();
                assert_eq!(request["method"], "thread/list");
                assert_eq!(request["params"]["archived"], true);
                let mut page = json!({"data": [{"id": "thread-fixture", "cwd": "/fixture"}]});
                if let Some(cursor) = cursor {
                    page["nextCursor"] = cursor;
                }
                connection.send_text(&json!({"id": request["id"], "result": page}).to_string());
            });
            let mut session = CodexReadSession::connect(&socket, SHORT).unwrap();
            assert_eq!(
                session
                    .archived_thread_exists("/fixture", |id| id.as_str() == Some("thread-fixture")),
                expected
            );
            drop(session);
            server.join().unwrap();
            std::fs::remove_file(socket).unwrap();
        }
    }

    #[test]
    fn native_rpc_skips_binary_and_reassembles_fragmented_text_with_control_frames() {
        let dir = TempDir::new().unwrap();
        let (socket, server) = fake_server::spawn(dir.path(), |connection| {
            connection.handshake();
            assert_eq!(connection.expect_json()["method"], "initialize");
            connection.send_text(r#"{"id":1,"result":{}}"#);
            assert_eq!(connection.expect_json()["method"], "initialized");
            assert_eq!(connection.expect_json()["method"], "thread/read");
            connection.send_frame(true, 2, br#"{"id":2,"result":{"thread":{"id":"forged"}}}"#);
            connection.send_frame(false, 2, b"ignored");
            connection.send_frame(true, 0, b" binary");
            connection.send_frame(false, 1, br#"{"id":2,"result":{"thread":{"id":"exact"#);
            connection.send_frame(true, 9, b"fixture ping");
            connection.send_frame(false, 0, b"-");
            connection.send_frame(true, 0, br#"thread"}}}"#);
            let pong = connection.read_client_frame().expect("pong");
            assert_eq!(pong.opcode, 10);
            assert_eq!(pong.payload, b"fixture ping");
        });
        let mut session = CodexReadSession::connect(&socket, CODEX_QUEUE_INSPECT_TIMEOUT).unwrap();
        assert_eq!(
            session.read_thread("exact-thread").unwrap()["id"],
            "exact-thread"
        );
        drop(session);
        server.join().unwrap();
    }

    #[test]
    fn native_rpc_rejects_non_minimal_continuation_lengths() {
        let mut length_64 = vec![0x80, 127];
        length_64.extend_from_slice(&126_u64.to_be_bytes());
        length_64.push(b'}');
        length_64.extend_from_slice(&[b' '; 125]);
        for frame in [vec![0x80, 126, 0, 1, b'}'], length_64] {
            let dir = TempDir::new().unwrap();
            let (socket, server) = fake_server::spawn(dir.path(), move |connection| {
                connection.handshake();
                assert_eq!(connection.expect_json()["method"], "initialize");
                connection.send_frame(false, 1, br#"{"id":1,"result":{}"#);
                connection.write_raw(&frame);
                connection.drain_until_eof();
            });
            let error = CodexReadSession::connect(&socket, SHORT).err();
            server.join().unwrap();
            assert_eq!(
                error.as_deref(),
                Some("could not read unambiguous Codex initialize evidence")
            );
        }
    }

    #[test]
    fn native_rpc_rejects_fragments_over_the_cumulative_limit() {
        let dir = TempDir::new().unwrap();
        let (socket, server) = fake_server::spawn(dir.path(), |connection| {
            connection.handshake();
            assert_eq!(connection.expect_json()["method"], "initialize");
            let start = br#"{"id":1,"result":{"padding":""#;
            let mut part = vec![b'x'; 512 * 1024];
            part[..start.len()].copy_from_slice(start);
            connection.send_frame(false, 1, &part);
            connection.send_frame(false, 0, &vec![b'x'; 512 * 1024]);
            connection.send_frame(true, 0, br#""}}"#);
        });
        let error = CodexReadSession::connect(&socket, SHORT).err().unwrap();
        assert_eq!(
            error,
            "could not read unambiguous Codex initialize evidence"
        );
        server.join().unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn external_rebind_refuses_duplicate_keys_in_archive_evidence() {
        let dir = TempDir::new().unwrap();
        let old = uuid::Uuid::from_u128(1);
        let new = uuid::Uuid::from_u128(2);
        let server = fake_server::spawn_at(
            &dir.path()
                .join(".codex/app-server-control/app-server-control.sock"),
            move |conn| {
                conn.handshake();
                let initialize = conn.expect_json();
                assert_eq!(initialize["method"], "initialize");
                conn.send_text(&json!({"id":initialize["id"],"result":{}}).to_string());
                assert_eq!(conn.expect_json()["method"], "initialized");
                let read = conn.expect_json();
                assert_eq!(read["method"], "thread/read");
                conn.send_text(&json!({
                    "id":read["id"],
                    "result":{"thread":{"id":old, "cwd":"/project", "status":{"type":"notLoaded"}}}
                }).to_string());
                let archive = conn.expect_json();
                assert_eq!(archive["method"], "thread/list");
                conn.send_text(&format!(
                    r#"{{"id":{},"result":{{"data":[{{"id":"{new}","id":"{old}","cwd":"/project"}}],"nextCursor":null}}}}"#,
                    archive["id"]
                ));
                assert!(conn.read_client_frame().is_none());
            },
        );
        let proof = CodexExternalRebindProof::connect(Some(dir.path())).unwrap();
        let error = proof
            .verify(old, &["/project"], new, "/project")
            .unwrap_err();
        assert!(error.contains("unambiguous Codex thread/list"), "{error}");
        server.join().unwrap();
    }

    #[test]
    fn missing_socket_is_a_clear_error() {
        let dir = TempDir::new().unwrap();
        let sock = dir.path().join("absent.sock");
        let unregistered = compact_thread(&sock, "t", SHORT, || Ok(())).unwrap_err();
        assert!(
            unregistered.contains("unregistered wire test socket"),
            "{unregistered}"
        );
        // Keep a registered socket of the wrong type so the stream connection
        // fails before the handshake even if another test is spawning processes.
        let _socket = std::os::unix::net::UnixDatagram::bind(&sock).unwrap();
        let _fixture = crate::test_isolation::register_unix_socket(&sock).unwrap();
        let err = compact_thread(&sock, "t", SHORT, || Ok(())).unwrap_err();
        assert!(
            err.contains("cannot connect") && err.contains("absent.sock"),
            "{err}"
        );
    }

    #[test]
    fn socket_admission_preserves_steering_and_queue_refusals() {
        let dir = TempDir::new().unwrap();
        let sock = dir.path().join("unregistered.sock");
        let listener = std::os::unix::net::UnixListener::bind(&sock).unwrap();

        let queue = inspect_thread_queues(&sock, &[" ", "thread-1"], 0, SHORT);
        assert_eq!(
            queue,
            [
                CodexQueueInspection::unknown("Codex route has no thread_id", None),
                CodexQueueInspection::unknown(
                    format!(
                        "cannot connect to Codex app-server control socket ({})",
                        io::ErrorKind::PermissionDenied
                    ),
                    None
                ),
            ],
        );
        assert_eq!(
            steer_active_turn(&sock, "thread-1", "hello", SHORT),
            Err(CodexSteerError::Refused {
                stage: CodexSteerStage::Connect,
                reason: CodexSteerRefusalReason::Transport,
                message: format!(
                    "cannot connect to the Codex app-server control socket {}: unregistered wire test socket",
                    sock.display()
                ),
            }),
        );
        listener.set_nonblocking(true).unwrap();
        assert_eq!(
            listener.accept().unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
    }
}
