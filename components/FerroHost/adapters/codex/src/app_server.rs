//! Hosted Codex app-server control over Unix WebSocket JSON-RPC.

#[cfg(unix)]
use std::io::{self, Read, Write};
#[cfg(unix)]
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::Duration;
#[cfg(unix)]
use std::time::Instant;

#[cfg(unix)]
use crate::thread_permissions::ThreadPermissions;
#[cfg(unix)]
use base64::Engine;
#[cfg(unix)]
use base64::engine::general_purpose::STANDARD as BASE64;
#[cfg(unix)]
use ferrohost_codex_app_server_protocol::{
    Frame, OP_BINARY, OP_CLOSE, OP_PING, OP_PONG, OP_TEXT, decode_server_frame, encode_client_frame,
};
#[cfg(unix)]
use ferrohost_codex_terminal::delivery::is_compact_command;
pub use ferrohost_codex_terminal::delivery::{
    CODEX_CONTROL_SOCKET_REL, resolve_codex_control_socket,
};
#[cfg(unix)]
use ferrohost_contracts::valid_release_version;
use ferrohost_contracts::{
    AdapterReadiness, LaunchPrerequisiteRefusal, LaunchSignInIssue, TeardownOutcome,
    TeardownTarget, TurnDeliveryOutcome, VendorAdapterError, VendorDaemonLaunchEvidence,
};
#[cfg(unix)]
use ring::rand::{SecureRandom, SystemRandom};
#[cfg(unix)]
use semver::Version;
#[cfg(unix)]
use serde::Serialize;
#[cfg(unix)]
use serde_json::Value;
#[cfg(unix)]
use serde_json::json;

/// Default overall timeout for a Codex app-server control socket RPC sequence.
pub const CODEX_RPC_TIMEOUT: Duration = Duration::from_secs(10);
/// Longest a single socket read may block.
#[cfg(unix)]
const IO_TIMEOUT: Duration = Duration::from_secs(5);
/// Largest reassembled text message accepted from the server.
#[cfg(unix)]
const MAX_MESSAGE: usize = 1024 * 1024;
/// Raw turn input text and thread ID must each fit within this bound before any copying.
#[cfg(unix)]
const MAX_TURN_INPUT: usize = 1024 * 1024;
/// Largest encoded JSON-RPC request payload (WebSocket framing adds at most 14 bytes).
#[cfg(unix)]
const MAX_RPC_REQUEST: usize = 1024 * 1024;
/// Longest RPC error text carried into a rejection or error string.
#[cfg(unix)]
const MAX_ERROR_TEXT: usize = 300;
/// Deadline for connecting to the hosted client's managed daemon.
#[cfg(unix)]
const LAUNCH_CONNECT_TIMEOUT: Duration = Duration::from_millis(250);
/// Shared deadline for the sign-in RPCs after connecting.
#[cfg(unix)]
const LAUNCH_AUTH_PROBE_TIMEOUT: Duration = Duration::from_millis(750);
/// Earliest Codex version with verified launch-auth replies.
#[cfg(unix)]
const MIN_LAUNCH_AUTH_DAEMON_VERSION: Version = Version::new(0, 172, 0);
#[cfg(unix)]
const ACCOUNT_RATE_LIMITS_READ: &str = "account/rateLimits/read";
#[cfg(unix)]
const CODEX_DEFAULT_CHATGPT_BASE_URL: &str = "https://chatgpt.com/backend-api";
#[cfg(unix)]
const CODEX_DEFAULT_CHATGPT_USAGE_URL: &str = "https://chatgpt.com/backend-api/wham/usage";

#[cfg(unix)]
const WS_GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

/// Resolve a hosted control endpoint from an explicit endpoint, a home override, or the
/// ambient socket, Codex home and home variables in that order.
pub fn resolve_hosted_control_socket(
    explicit_endpoint: Option<&str>,
    home_dir: Option<&Path>,
) -> Result<PathBuf, String> {
    if let Some(endpoint) = explicit_endpoint.map(str::trim).filter(|s| !s.is_empty()) {
        return Ok(PathBuf::from(
            endpoint.strip_prefix("unix://").unwrap_or(endpoint),
        ));
    }
    if let Some(home) = home_dir.filter(|path| !path.as_os_str().is_empty()) {
        return Ok(codex_launch_control_socket(&home.join(".codex")));
    }
    let env_sock = std::env::var_os("FL_WIRE_CODEX_CONTROL_SOCK");
    let env_codex_home = std::env::var_os("CODEX_HOME");
    let env_home = std::env::var_os("HOME");
    resolve_codex_control_socket(
        env_sock.as_deref(),
        env_codex_home.as_deref(),
        env_home.as_deref(),
    )
}

/// Archive the explicit owned thread in a hosted teardown target.
pub fn archive_codex_target(
    target: &TeardownTarget,
    timeout: Duration,
) -> Result<TeardownOutcome, VendorAdapterError> {
    let thread_id = target
        .vendor_session_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| VendorAdapterError::MissingSessionIdentity {
            vendor: "codex".into(),
            reason: "Codex archive requires an explicit owned thread_id".into(),
        })?;
    let sock = resolve_hosted_control_socket(
        target.control_endpoint.as_deref(),
        target.home_dir.as_deref(),
    )
    .map_err(|reason| VendorAdapterError::Transport {
        vendor: "codex".into(),
        reason,
    })?;
    archive_codex_thread(&sock, thread_id, timeout)
}

/// Derive the hosted socket from the configuration directory pinned into the launch.
fn codex_launch_control_socket(config_home: &Path) -> PathBuf {
    config_home.join(CODEX_CONTROL_SOCKET_REL)
}

#[cfg(unix)]
fn pinned_startup_connection(
    endpoint: &VendorDaemonLaunchEvidence,
    timeout: Duration,
) -> Result<Conn, String> {
    if !endpoint.config_home.is_absolute()
        || endpoint.socket != codex_launch_control_socket(&endpoint.config_home)
    {
        return Err("managed Codex startup endpoint is not pinned".into());
    }
    let (Some(pid), Some(identity)) = (endpoint.peer_pid, endpoint.socket_identity) else {
        return Err("managed Codex startup peer identity is unavailable".into());
    };
    let deadline = Instant::now() + timeout;
    let stream = connect_unix_with_deadline(&endpoint.socket, deadline)
        .map_err(|_| "managed Codex startup socket is unavailable")?;
    if unix_peer_pid(&stream) != Some(pid)
        || VendorDaemonLaunchEvidence::socket_identity(&endpoint.socket) != Some(identity)
    {
        return Err("managed Codex startup peer changed".into());
    }
    let (mut conn, _) = Conn::initialize_with_capabilities(stream, deadline, "ferroloop", true)
        .map_err(|_| "managed Codex startup handshake failed")?;
    conn.send_initialized()
        .map_err(|_| "managed Codex startup handshake failed")?;
    Ok(conn)
}

#[cfg(unix)]
fn managed_thread_permissions(args: &[String]) -> Result<ThreadPermissions, VendorAdapterError> {
    ThreadPermissions::from_args(args).map_err(|reason| VendorAdapterError::PermissionRefused {
        vendor: "codex".into(),
        reason: reason.into(),
    })
}

#[cfg(unix)]
fn check_web_search_requirements(
    conn: &mut Conn,
    permissions: &ThreadPermissions,
) -> Result<(), VendorAdapterError> {
    if permissions.has_web_search_override() {
        let refusal = |reason: &str| VendorAdapterError::PermissionRefused {
            vendor: "codex".into(),
            reason: reason.into(),
        };
        let requirements = conn
            .rpc_reply(6, "configRequirements/read", json!({}))
            .map_err(|_| refusal("managed Codex could not check web-search requirements"))?;
        permissions
            .check_web_search_requirements(&requirements)
            .map_err(refusal)?;
    }
    Ok(())
}

#[cfg(unix)]
pub(super) fn validate_hosted_thread_options(
    endpoint: &VendorDaemonLaunchEvidence,
    permission_args: &[String],
    timeout: Duration,
) -> Result<(), VendorAdapterError> {
    let permissions = managed_thread_permissions(permission_args)?;
    if permissions.has_web_search_override() {
        let mut conn = pinned_startup_connection(endpoint, timeout).map_err(|reason| {
            VendorAdapterError::Protocol {
                vendor: "codex".into(),
                reason,
            }
        })?;
        check_web_search_requirements(&mut conn, &permissions)?;
    }
    Ok(())
}

#[cfg(not(unix))]
pub(super) fn validate_hosted_thread_options(
    _endpoint: &VendorDaemonLaunchEvidence,
    _permission_args: &[String],
    _timeout: Duration,
) -> Result<(), VendorAdapterError> {
    Err(managed_startup_requires_unix_socket())
}

#[cfg(not(unix))]
fn managed_startup_requires_unix_socket() -> VendorAdapterError {
    VendorAdapterError::Protocol {
        vendor: "codex".into(),
        reason: "managed Codex startup requires a Unix socket".into(),
    }
}

pub(super) fn provision_hosted_thread(
    endpoint: &VendorDaemonLaunchEvidence,
    cwd: &Path,
    persona: &str,
    model: Option<&str>,
    effort: Option<&str>,
    permission_args: &[String],
    timeout: Duration,
) -> Result<String, VendorAdapterError> {
    #[cfg(unix)]
    {
        let fail = |reason: &str| VendorAdapterError::Protocol {
            vendor: "codex".into(),
            reason: reason.into(),
        };
        if !cwd.is_absolute() {
            return Err(fail(
                "managed Codex startup requires an absolute project directory",
            ));
        }
        let permission = managed_thread_permissions(permission_args)?;
        let mut conn =
            pinned_startup_connection(endpoint, timeout).map_err(|reason| fail(&reason))?;
        check_web_search_requirements(&mut conn, &permission)?;
        let mut params = json!({"cwd":cwd,"historyMode":"paginated"});
        if let Some(model) = model {
            params["model"] = json!(model);
        }
        if let Some(effort) = effort {
            params["config"] = json!({"model_reasoning_effort":effort});
        }
        permission.apply(&mut params);
        let start = conn.rpc_reply(2, "thread/start", params).map_err(|_| {
            fail("managed Codex daemon could not allocate a thread with paginated history")
        })?;
        let id = provisioned_thread_id(&start).map_err(fail)?;
        let verify_config = |result: &Value| {
            if model.is_some_and(|model| result["model"].as_str() != Some(model)) {
                return Err("managed Codex daemon did not select the requested model");
            }
            permission.verify(result)
        };
        let admitted = (|| {
            verify_provisioned_thread_metadata(&start, cwd)?;
            verify_config(&start)?;
            conn.rpc_reply(3, "thread/name/set", json!({"threadId":id,"name":persona}))
                .map_err(|_| "managed Codex daemon could not persist the thread")?;
            // Resume only the fresh, empty thread allocated on this connection. Sending no
            // overrides or prompt observes the configuration the bound TUI will inherit.
            let resumed = conn
                .rpc_reply(4, "thread/resume", json!({"threadId":id}))
                .map_err(|_| "managed Codex daemon could not verify the bound thread resume")?;
            if provisioned_thread_id(&resumed)? != id {
                return Err("managed Codex daemon resumed a different native thread");
            }
            verify_provisioned_thread_metadata(&resumed, cwd)?;
            verify_config(&resumed)
        })();
        if let Err(reason) = admitted {
            // Only the correlated, exact new thread can be cleaned up. Never issue a second
            // allocation or assume cleanup on a broken connection.
            return match archive_pinned_thread(&mut conn, 5, id) {
                Ok(_) => Err(fail(reason)),
                Err(_) => Err(fail(&format!("{reason}; allocation cleanup unconfirmed"))),
            };
        }
        Ok(id.to_owned())
    }
    #[cfg(not(unix))]
    {
        let _ = (
            endpoint,
            cwd,
            persona,
            model,
            effort,
            permission_args,
            timeout,
        );
        Err(managed_startup_requires_unix_socket())
    }
}

#[cfg(unix)]
pub(super) fn provisioned_thread_id(response: &Value) -> Result<&str, &'static str> {
    response["thread"]["id"]
        .as_str()
        .filter(|id| crate::startup::valid_thread_id(id))
        .ok_or("managed Codex daemon did not return a valid native thread ID")
}

#[cfg(unix)]
pub(super) fn verify_provisioned_thread_metadata(
    response: &Value,
    cwd: &Path,
) -> Result<(), &'static str> {
    let thread = &response["thread"];
    if thread["historyMode"] != "paginated" {
        return Err("managed Codex daemon did not return paginated history");
    }
    if [thread, response]
        .into_iter()
        .any(|result| result["cwd"].as_str().map(Path::new) != Some(cwd))
    {
        return Err("managed Codex daemon did not return the requested project directory");
    }
    Ok(())
}

#[cfg(unix)]
pub(super) fn startup_page(
    endpoint: &VendorDaemonLaunchEvidence,
    thread_id: &str,
) -> Option<Value> {
    let mut conn = pinned_startup_connection(endpoint, Duration::from_millis(750)).ok()?;
    let metadata = conn
        .rpc_reply(
            2,
            "thread/read",
            json!({"threadId":thread_id,"includeTurns":false}),
        )
        .ok()?;
    let thread = &metadata["thread"];
    if thread["id"] != thread_id || thread["historyMode"] != "paginated" {
        return None;
    }
    conn.rpc_reply(
        3,
        "thread/turns/list",
        json!({"threadId":thread_id,"limit":1,"sortDirection":"asc","itemsView":"full"}),
    )
    .ok()
}

fn codex_prerequisite_refusal(socket: &Path, result: &str) -> LaunchPrerequisiteRefusal {
    // Keep the probe result visible even for a very long path. Do not carry arbitrary peer
    // response/error text, CLI output or environment contents into a durable record.
    let path: String = socket
        .to_string_lossy()
        .chars()
        .filter(|c| !c.is_control())
        .collect();
    let suffix = format!(": {result}");
    let max_path = 512usize.saturating_sub(suffix.len());
    let mut end = path.len().min(max_path);
    while !path.is_char_boundary(end) {
        end -= 1;
    }
    LaunchPrerequisiteRefusal {
        code: "codex_app_server_unavailable".into(),
        detail: format!("{}{suffix}", &path[..end]),
    }
}

/// Connect to the pinned hosted socket and capture its identity and peer PID.
pub fn preflight_hosted_codex_daemon(
    config_home: Option<&Path>,
) -> Result<VendorDaemonLaunchEvidence, LaunchPrerequisiteRefusal> {
    let config_home = config_home.ok_or_else(|| {
        codex_prerequisite_refusal(
            Path::new("<unresolved CODEX_HOME>"),
            "configuration home unavailable",
        )
    })?;
    let socket = codex_launch_control_socket(config_home);
    #[cfg(unix)]
    {
        let socket_identity = VendorDaemonLaunchEvidence::socket_identity(&socket);
        let stream =
            connect_unix_with_deadline(&socket, Instant::now() + LAUNCH_CONNECT_TIMEOUT)
                .map_err(|e| codex_prerequisite_refusal(&socket, &format!("{:?}", e.kind())))?;
        let socket_identity = socket_identity.filter(|identity| {
            VendorDaemonLaunchEvidence::socket_identity(&socket).as_ref() == Some(identity)
        });
        Ok(VendorDaemonLaunchEvidence {
            config_home: config_home.to_owned(),
            socket,
            socket_identity,
            peer_pid: unix_peer_pid(&stream),
        })
    }
    #[cfg(not(unix))]
    {
        Err(codex_prerequisite_refusal(
            &socket,
            "unix remote sockets unsupported on this platform",
        ))
    }
}

/// Probe managed sign-in using the socket selected by the pinned launch configuration.
pub fn probe_codex_launch_auth(config_home: &Path, cwd: &Path) -> Option<LaunchSignInIssue> {
    #[cfg(unix)]
    if let Some(cwd) = cwd.to_str() {
        let socket = codex_launch_control_socket(config_home);
        let connect_deadline = Instant::now() + LAUNCH_CONNECT_TIMEOUT;
        if let Ok(stream) = connect_unix_with_deadline(&socket, connect_deadline) {
            return launch_account_sign_in_issue(stream, cwd);
        }
    }
    #[cfg(not(unix))]
    let _ = (config_home, cwd);
    Some(LaunchSignInIssue::Inconclusive)
}

#[cfg(unix)]
pub(crate) fn observe_daemon_version(
    config_home: &Path,
    expected_peer_pid: Option<u32>,
) -> Option<String> {
    let socket = codex_launch_control_socket(config_home);
    let deadline = Instant::now() + Duration::from_millis(500);
    // Codex exempts this internal identity from changing the daemon's originator
    // and starting gateway login. The probe needs only the initialize result.
    let (_, result) = Conn::connect_and_read_initialize_with_peer(
        &socket,
        deadline,
        "codex_app_server_daemon",
        expected_peer_pid,
    )
    .ok()?;
    initialize_server_version(&result).map(str::to_owned)
}

#[cfg(unix)]
fn initialize_server_version(result: &Value) -> Option<&str> {
    let version = if let Some(user_agent) = result.get("userAgent") {
        // The product name follows the first client, but the product version identifies
        // the daemon. The client version can appear later in the user-agent comment.
        let product = user_agent.as_str()?.split_whitespace().next()?;
        let (name, version) = product.split_once('/')?;
        if name.is_empty() {
            return None;
        }
        version
    } else {
        result.get("serverInfo")?.get("version")?.as_str()?
    };
    valid_release_version(version)
}

#[cfg(not(unix))]
const NON_UNIX_CONTROL_SOCKET_REASON: &str = "codex unix:// control socket requires a Unix host";

/// Metadata observed for the requested native Codex thread.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CodexThreadReadiness {
    /// The matching thread reported `notLoaded`. This evidence does not authorize a retry.
    NotLoaded,
    /// The existing adapter readiness classification for other thread statuses.
    Readiness(AdapterReadiness),
}

/// Probe `thread/read` over the Codex app-server control socket and map `thread.status.type`
/// into [`AdapterReadiness`].
pub fn probe_codex_thread_readiness(
    sock: &Path,
    thread_id: &str,
    timeout: Duration,
) -> Result<AdapterReadiness, String> {
    probe_codex_thread_readiness_evidence(sock, thread_id, timeout).map(|evidence| match evidence {
        CodexThreadReadiness::NotLoaded => AdapterReadiness::Starting,
        CodexThreadReadiness::Readiness(readiness) => readiness,
    })
}

/// Read the requested thread's metadata once. This probe does not submit input or resume a thread.
#[cfg(not(unix))]
pub fn probe_codex_thread_readiness_evidence(
    _sock: &Path,
    _thread_id: &str,
    _timeout: Duration,
) -> Result<CodexThreadReadiness, String> {
    Err(NON_UNIX_CONTROL_SOCKET_REASON.to_string())
}

/// Submit a turn (or `/compact` via `thread/compact/start`) over the Codex app-server control
/// socket.
#[cfg(not(unix))]
pub fn submit_codex_turn(
    _sock: &Path,
    _thread_id: &str,
    _text: &str,
    _timeout: Duration,
) -> TurnDeliveryOutcome {
    TurnDeliveryOutcome::Rejected {
        reason: NON_UNIX_CONTROL_SOCKET_REASON.to_string(),
    }
}

/// Steer an active turn over the Codex app-server control socket using `expectedTurnId`.
#[cfg(not(unix))]
pub fn steer_codex_turn(
    _sock: &Path,
    _thread_id: &str,
    _expected_turn_id: Option<&str>,
    _text: &str,
    _timeout: Duration,
) -> TurnDeliveryOutcome {
    TurnDeliveryOutcome::Rejected {
        reason: NON_UNIX_CONTROL_SOCKET_REASON.to_string(),
    }
}

/// Interrupt an active turn on `thread_id` via `turn/interrupt` over the Codex app-server control socket.
#[cfg(not(unix))]
pub fn interrupt_codex_turn(
    _sock: &Path,
    _thread_id: &str,
    _turn_id: Option<&str>,
    _timeout: Duration,
) -> TurnDeliveryOutcome {
    TurnDeliveryOutcome::Rejected {
        reason: NON_UNIX_CONTROL_SOCKET_REASON.to_string(),
    }
}

/// Archive `thread_id` using the native `thread/archive` JSON-RPC method over the Codex
/// app-server control socket, scoped strictly to `thread_id`.
#[cfg(not(unix))]
pub fn archive_codex_thread(
    _sock: &Path,
    _thread_id: &str,
    _timeout: Duration,
) -> Result<TeardownOutcome, VendorAdapterError> {
    Err(VendorAdapterError::Transport {
        vendor: "codex".into(),
        reason: NON_UNIX_CONTROL_SOCKET_REASON.to_string(),
    })
}

#[cfg(unix)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RpcStage {
    Connect,
    Handshake,
    Initialize,
    ThreadRead,
    TurnsList,
    TurnStart,
    CompactStart,
    TurnSteer,
    ThreadArchive,
}

#[cfg(unix)]
impl RpcStage {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Connect => "connect",
            Self::Handshake => "handshake",
            Self::Initialize => "initialize",
            Self::ThreadRead => "thread/read",
            Self::TurnsList => "thread/turns/list",
            Self::TurnStart => "turn/start",
            Self::CompactStart => "thread/compact/start",
            Self::TurnSteer => "turn/steer",
            Self::ThreadArchive => "thread/archive",
        }
    }

    const fn is_mutating_delivery(self) -> bool {
        matches!(self, Self::TurnStart | Self::CompactStart | Self::TurnSteer)
    }
}

/// Verify managed ChatGPT sign-in through the daemon's authenticated backend usage request.
#[cfg(unix)]
fn launch_account_sign_in_issue(stream: UnixStream, cwd: &str) -> Option<LaunchSignInIssue> {
    let deadline = Instant::now() + LAUNCH_AUTH_PROBE_TIMEOUT;
    let Ok((mut conn, initialize)) = Conn::initialize_stream(stream, deadline, "ferroloop") else {
        return Some(LaunchSignInIssue::Inconclusive);
    };
    if conn.send_initialized().is_err() {
        return Some(LaunchSignInIssue::Inconclusive);
    }
    // The first initialize can latch the originator for the daemon's lifetime. Allow any
    // existing originator and check the version in the first userAgent product token.
    let supports_probe = initialize["userAgent"]
        .as_str()
        .and_then(|ua| ua.split_whitespace().next())
        .and_then(|token| token.split_once('/'))
        .filter(|(originator, _)| !originator.is_empty())
        .and_then(|(_, version)| Version::parse(version).ok())
        .is_some_and(|version| {
            !version
                .cmp_precedence(&MIN_LAUNCH_AUTH_DAEMON_VERSION)
                .is_lt()
        });
    let issue = if supports_probe {
        check_default_route_sign_in(&mut conn, cwd)
    } else {
        Some(LaunchSignInIssue::Inconclusive)
    };
    let _ = conn.send(OP_CLOSE, &1000u16.to_be_bytes());
    issue
}

#[cfg(unix)]
fn check_default_route_sign_in(conn: &mut Conn, cwd: &str) -> Option<LaunchSignInIssue> {
    use LaunchSignInIssue::{Inconclusive, NotSignedIn};

    let Ok(config) = conn.rpc_reply(2, "config/read", json!({ "cwd": cwd })) else {
        return Some(Inconclusive);
    };
    let config = &config["config"];
    let custom_provider = match config.get("model_provider") {
        Some(Value::Null) => false,
        Some(Value::String(provider)) if !provider.is_empty() => provider != "openai",
        _ => return Some(Inconclusive),
    };
    let custom_chatgpt_url = match config.get("chatgpt_base_url") {
        Some(Value::Null) => false,
        Some(Value::String(url)) if !url.is_empty() => {
            url.trim_end_matches('/') != CODEX_DEFAULT_CHATGPT_BASE_URL
        }
        _ => return Some(Inconclusive),
    };
    let custom_openai_url = match config.get("openai_base_url") {
        Some(Value::Null) => false,
        Some(Value::String(url)) if !url.is_empty() => true,
        _ => return Some(Inconclusive),
    };
    // A custom provider or backend can launch independently of the managed ChatGPT account.
    if custom_provider || custom_chatgpt_url || custom_openai_url {
        return None;
    }

    // The legacy status response exposes the exact auth mode. Account summaries
    // can group agent identity and programmatic tokens under "chatgpt".
    let Ok(auth) = conn.rpc_reply(
        3,
        "getAuthStatus",
        json!({ "includeToken": false, "refreshToken": false }),
    ) else {
        return Some(Inconclusive);
    };
    let Some(requires_auth) = auth["requiresOpenaiAuth"].as_bool() else {
        return Some(Inconclusive);
    };
    match auth.get("authMethod") {
        Some(Value::Null) if requires_auth => return Some(NotSignedIn),
        Some(Value::Null) => return None,
        Some(Value::String(method)) => match method.as_str() {
            "chatgpt" if requires_auth => {}
            "chatgpt"
            | "apikey"
            | "agentIdentity"
            | "personalAccessToken"
            | "chatgptAuthTokens"
            | "headers"
            | "bedrockApiKey"
            | "bedrockAccessKeys" => {
                return None;
            }
            _ => return Some(Inconclusive),
        },
        _ => return Some(Inconclusive),
    }

    match conn.rpc_reply(
        4,
        ACCOUNT_RATE_LIMITS_READ,
        json!({ "excludeResetCreditDetails": true }),
    ) {
        Ok(reply)
            if is_rate_limit_snapshot(&reply["rateLimits"])
                && reply["rateLimitsByLimitId"]
                    .as_object()
                    .is_some_and(|limits| {
                        !limits.is_empty() && limits.values().all(is_rate_limit_snapshot)
                    }) =>
        {
            None
        }
        Err(RpcReplyError::Rejected(error)) => Some(classify_launch_auth_error(&error)),
        _ => Some(Inconclusive),
    }
}

#[cfg(unix)]
fn is_rate_limit_snapshot(snapshot: &Value) -> bool {
    matches!(
        snapshot.get("limitId"),
        Some(Value::Null | Value::String(_))
    ) && ["primary", "secondary"].into_iter().all(|key| {
        matches!(snapshot.get(key), Some(Value::Null)) || snapshot[key]["usedPercent"].is_number()
    })
}

#[cfg(unix)]
fn classify_launch_auth_error(error: &Value) -> LaunchSignInIssue {
    use LaunchSignInIssue::{Inconclusive, NotSignedIn, Rejected};

    match (error["code"].as_i64(), error["message"].as_str()) {
        (
            Some(-32600),
            Some(
                "codex account authentication required to read rate limits"
                | "chatgpt authentication required to read rate limits",
            ),
        ) => NotSignedIn,
        // Codex 0.172.0 wraps the backend GET error in a JSON-RPC internal error.
        // Match the endpoint and HTTP status before the untrusted body.
        (Some(-32603), Some(message))
            if message
                .strip_prefix("failed to fetch codex rate limits: GET ")
                .and_then(|request| request.split_once(' '))
                .is_some_and(|(url, status)| {
                    url == CODEX_DEFAULT_CHATGPT_USAGE_URL
                        && status.starts_with("failed: 401 Unauthorized; content-type=")
                }) =>
        {
            Rejected
        }
        _ => Inconclusive,
    }
}

/// Read the requested thread's metadata once. This probe does not submit input or resume a thread.
#[cfg(unix)]
pub fn probe_codex_thread_readiness_evidence(
    sock: &Path,
    thread_id: &str,
    timeout: Duration,
) -> Result<CodexThreadReadiness, String> {
    let deadline = Instant::now() + timeout;
    let mut conn = Conn::connect_and_initialize(sock, deadline).map_err(|(_, msg)| msg)?;
    conn.send_json(&json!({
        "id": 2,
        "method": "thread/read",
        "params": { "threadId": thread_id, "includeTurns": false },
    }))?;
    let result = conn
        .await_rpc_result(2, "thread/read", RpcStage::ThreadRead)
        .map_err(|(_, msg)| msg)?;
    let _ = conn.send(OP_CLOSE, &1000u16.to_be_bytes());
    let thread = &result["thread"];
    if thread["id"].as_str() != Some(thread_id) {
        return Err("thread/read response did not match the requested threadId".into());
    }
    let readiness = match thread["status"]["type"].as_str() {
        Some("idle") => AdapterReadiness::ReadyIdle,
        Some("active") => AdapterReadiness::Busy,
        Some("notLoaded") if !thread_id.trim().is_empty() => {
            return Ok(CodexThreadReadiness::NotLoaded);
        }
        Some("notLoaded") => AdapterReadiness::Starting,
        Some("systemError") => AdapterReadiness::Exited,
        _ => AdapterReadiness::Unknown,
    };
    Ok(CodexThreadReadiness::Readiness(readiness))
}

/// Submit a turn (or `/compact` via `thread/compact/start`) over the Codex app-server control
/// socket.
///
/// Preflights the thread via `thread/read` to ensure `status.type == "idle"` and
/// `canAcceptDirectInput == true` before writing `turn/start`. Any failure before the mutating
/// write returns [`TurnDeliveryOutcome::Rejected`]; any transport or unverified error after the
/// mutating write begins returns [`TurnDeliveryOutcome::OutcomeUnknown`].
#[cfg(unix)]
pub fn submit_codex_turn(
    sock: &Path,
    thread_id: &str,
    text: &str,
    timeout: Duration,
) -> TurnDeliveryOutcome {
    if thread_id.trim().is_empty() {
        return TurnDeliveryOutcome::Rejected {
            reason: "thread_id must not be empty".into(),
        };
    }
    if thread_id.len() > MAX_TURN_INPUT || text.len() > MAX_TURN_INPUT {
        return TurnDeliveryOutcome::Rejected {
            reason: format!("Codex turn request exceeds {MAX_RPC_REQUEST} bytes"),
        };
    }

    let is_compact = is_compact_command(text);
    let mut encoded_mutation = Vec::new();
    let encode_res = if is_compact {
        encode_compact_request(&mut encoded_mutation, 3, thread_id)
    } else {
        encode_turn_start_request(&mut encoded_mutation, 3, thread_id, text)
    };
    if let Err(reason) = encode_res {
        return TurnDeliveryOutcome::Rejected { reason };
    }

    let deadline = Instant::now() + timeout;
    let mut conn = match Conn::connect_and_initialize(sock, deadline) {
        Ok(c) => c,
        Err((_stage, reason)) => return TurnDeliveryOutcome::Rejected { reason },
    };

    if is_compact {
        if let Err(message) = conn.send(OP_TEXT, &encoded_mutation) {
            return TurnDeliveryOutcome::OutcomeUnknown {
                stage: RpcStage::CompactStart.as_str().to_string(),
                message,
            };
        }
        let outcome = match conn.await_rpc_result(3, "thread/compact/start", RpcStage::CompactStart)
        {
            Ok(_) => TurnDeliveryOutcome::Accepted { turn_id: None },
            Err((OutcomeClass::Rejected, reason)) => TurnDeliveryOutcome::Rejected { reason },
            Err((OutcomeClass::Unknown, message)) => TurnDeliveryOutcome::OutcomeUnknown {
                stage: RpcStage::CompactStart.as_str().to_string(),
                message,
            },
        };
        let _ = conn.send(OP_CLOSE, &1000u16.to_be_bytes());
        return outcome;
    }

    // Preflight `thread/read` to verify the thread is idle and accepts direct input.
    if let Err(reason) = conn.send_json(&json!({
        "id": 2,
        "method": "thread/read",
        "params": { "threadId": thread_id, "includeTurns": false },
    })) {
        return TurnDeliveryOutcome::Rejected { reason };
    }
    let metadata = match conn.await_rpc_result(2, "thread/read", RpcStage::ThreadRead) {
        Ok(val) => val,
        Err((_, reason)) => {
            let _ = conn.send(OP_CLOSE, &1000u16.to_be_bytes());
            return TurnDeliveryOutcome::Rejected { reason };
        }
    };
    let thread = &metadata["thread"];
    if thread["id"].as_str() != Some(thread_id) {
        let _ = conn.send(OP_CLOSE, &1000u16.to_be_bytes());
        return TurnDeliveryOutcome::Rejected {
            reason: "thread/read did not prove the requested thread identity".into(),
        };
    }
    let status_type = thread["status"]["type"].as_str().unwrap_or("unknown");
    if status_type != "idle" {
        let _ = conn.send(OP_CLOSE, &1000u16.to_be_bytes());
        return TurnDeliveryOutcome::Rejected {
            reason: format!("thread `{thread_id}` is `{status_type}`, not `idle`"),
        };
    }
    if thread["canAcceptDirectInput"].as_bool() != Some(true) {
        let _ = conn.send(OP_CLOSE, &1000u16.to_be_bytes());
        return TurnDeliveryOutcome::Rejected {
            reason: format!("thread `{thread_id}` does not currently accept direct input"),
        };
    }

    // Mutating write: from this point on, any transport or non-validation failure is OutcomeUnknown.
    if let Err(message) = conn.send(OP_TEXT, &encoded_mutation) {
        return TurnDeliveryOutcome::OutcomeUnknown {
            stage: RpcStage::TurnStart.as_str().to_string(),
            message,
        };
    }
    let outcome = match conn.await_rpc_result(3, "turn/start", RpcStage::TurnStart) {
        Ok(ack) => {
            let turn_id = ack["turn"]["id"]
                .as_str()
                .or_else(|| ack["turnId"].as_str())
                .map(str::to_string);
            if ack
                .get("threadId")
                .and_then(Value::as_str)
                .is_some_and(|id| id != thread_id)
            {
                TurnDeliveryOutcome::OutcomeUnknown {
                    stage: RpcStage::TurnStart.as_str().to_string(),
                    message: "turn/start acknowledgment threadId did not match requested thread"
                        .into(),
                }
            } else {
                TurnDeliveryOutcome::Accepted { turn_id }
            }
        }
        Err((OutcomeClass::Rejected, reason)) => TurnDeliveryOutcome::Rejected { reason },
        Err((OutcomeClass::Unknown, message)) => TurnDeliveryOutcome::OutcomeUnknown {
            stage: RpcStage::TurnStart.as_str().to_string(),
            message,
        },
    };
    let _ = conn.send(OP_CLOSE, &1000u16.to_be_bytes());
    outcome
}

/// Steer an active turn over the Codex app-server control socket using `expectedTurnId`.
///
/// Preflights via `thread/read` (`status.type == "active"` and `canAcceptDirectInput == true`)
/// and `thread/turns/list` (`status == "inProgress"`). When `expected_turn_id` is supplied by
/// the caller, verifies that the server's active turn matches it before sending `turn/steer`.
#[cfg(unix)]
pub fn steer_codex_turn(
    sock: &Path,
    thread_id: &str,
    expected_turn_id: Option<&str>,
    text: &str,
    timeout: Duration,
) -> TurnDeliveryOutcome {
    if thread_id.trim().is_empty() {
        return TurnDeliveryOutcome::Rejected {
            reason: "thread_id must not be empty".into(),
        };
    }
    if thread_id.len() > MAX_TURN_INPUT || text.len() > MAX_TURN_INPUT {
        return TurnDeliveryOutcome::Rejected {
            reason: format!("Codex steering request exceeds {MAX_RPC_REQUEST} bytes"),
        };
    }
    if let Err(reason) = encode_turn_steer_request(io::sink(), 4, thread_id, "", text) {
        return TurnDeliveryOutcome::Rejected { reason };
    }

    let deadline = Instant::now() + timeout;
    let mut conn = match Conn::connect_and_initialize(sock, deadline) {
        Ok(c) => c,
        Err((_stage, reason)) => return TurnDeliveryOutcome::Rejected { reason },
    };

    if let Err(reason) = conn.send_json(&json!({
        "id": 2,
        "method": "thread/read",
        "params": { "threadId": thread_id, "includeTurns": false },
    })) {
        return TurnDeliveryOutcome::Rejected { reason };
    }
    let metadata = match conn.await_rpc_result(2, "thread/read", RpcStage::ThreadRead) {
        Ok(val) => val,
        Err((_, reason)) => {
            let _ = conn.send(OP_CLOSE, &1000u16.to_be_bytes());
            return TurnDeliveryOutcome::Rejected { reason };
        }
    };
    let thread = &metadata["thread"];
    if thread["id"].as_str() != Some(thread_id) {
        let _ = conn.send(OP_CLOSE, &1000u16.to_be_bytes());
        return TurnDeliveryOutcome::Rejected {
            reason: "thread/read did not prove the requested thread identity".into(),
        };
    }
    match thread["status"]["type"].as_str() {
        Some("active") if thread["canAcceptDirectInput"].as_bool() == Some(true) => {}
        Some(other) => {
            let _ = conn.send(OP_CLOSE, &1000u16.to_be_bytes());
            return TurnDeliveryOutcome::Rejected {
                reason: format!(
                    "thread/read did not prove an active thread accepting direct input (status `{other}`)"
                ),
            };
        }
        None => {
            let _ = conn.send(OP_CLOSE, &1000u16.to_be_bytes());
            return TurnDeliveryOutcome::Rejected {
                reason: "thread/read returned no status.type".into(),
            };
        }
    }

    if let Err(reason) = conn.send_json(&json!({
        "id": 3,
        "method": "thread/turns/list",
        "params": {
            "threadId": thread_id,
            "limit": 1,
            "sortDirection": "desc",
            "itemsView": "notLoaded"
        },
    })) {
        return TurnDeliveryOutcome::Rejected { reason };
    }
    let turns = match conn.await_rpc_result(3, "thread/turns/list", RpcStage::TurnsList) {
        Ok(val) => val,
        Err((_, reason)) => {
            let _ = conn.send(OP_CLOSE, &1000u16.to_be_bytes());
            return TurnDeliveryOutcome::Rejected { reason };
        }
    };
    let latest = turns["data"]
        .as_array()
        .filter(|arr| arr.len() == 1)
        .and_then(|arr| arr.first())
        .filter(|turn| turn["status"].as_str() == Some("inProgress"));
    let Some(proven_turn_id) = latest
        .and_then(|turn| turn["id"].as_str())
        .filter(|id| !id.trim().is_empty())
    else {
        let _ = conn.send(OP_CLOSE, &1000u16.to_be_bytes());
        return TurnDeliveryOutcome::Rejected {
            reason: "thread/turns/list did not prove one latest active turn".into(),
        };
    };

    if let Some(caller_expected) = expected_turn_id.map(str::trim).filter(|s| !s.is_empty())
        && caller_expected != proven_turn_id
    {
        let _ = conn.send(OP_CLOSE, &1000u16.to_be_bytes());
        return TurnDeliveryOutcome::Rejected {
            reason: format!(
                "expectedTurnId mismatch: caller expected `{caller_expected}`, active turn is `{proven_turn_id}`"
            ),
        };
    }

    let mut request_bytes = Vec::new();
    if let Err(reason) =
        encode_turn_steer_request(&mut request_bytes, 4, thread_id, proven_turn_id, text)
    {
        let _ = conn.send(OP_CLOSE, &1000u16.to_be_bytes());
        return TurnDeliveryOutcome::Rejected { reason };
    }

    if let Err(message) = conn.send(OP_TEXT, &request_bytes) {
        return TurnDeliveryOutcome::OutcomeUnknown {
            stage: RpcStage::TurnSteer.as_str().to_string(),
            message,
        };
    }
    let outcome = match conn.await_rpc_result(4, "turn/steer", RpcStage::TurnSteer) {
        Ok(ack) => {
            if ack["turnId"].as_str() != Some(proven_turn_id)
                || ack
                    .get("threadId")
                    .is_some_and(|id| id.as_str() != Some(thread_id))
            {
                TurnDeliveryOutcome::OutcomeUnknown {
                    stage: RpcStage::TurnSteer.as_str().to_string(),
                    message:
                        "turn/steer acknowledgment did not match the requested thread and active turn"
                            .into(),
                }
            } else {
                TurnDeliveryOutcome::Accepted {
                    turn_id: Some(proven_turn_id.to_string()),
                }
            }
        }
        Err((OutcomeClass::Rejected, reason)) => TurnDeliveryOutcome::Rejected { reason },
        Err((OutcomeClass::Unknown, message)) => TurnDeliveryOutcome::OutcomeUnknown {
            stage: RpcStage::TurnSteer.as_str().to_string(),
            message,
        },
    };
    let _ = conn.send(OP_CLOSE, &1000u16.to_be_bytes());
    outcome
}

/// Interrupt an active turn on `thread_id` via `turn/interrupt` over the Codex app-server control socket.
#[cfg(unix)]
pub fn interrupt_codex_turn(
    sock: &Path,
    thread_id: &str,
    turn_id: Option<&str>,
    timeout: Duration,
) -> TurnDeliveryOutcome {
    use ferrohost_codex_app_server_client::PreparedInterrupt;
    use ferrohost_contracts::interactive::TurnInterrupt;
    let Some(turn_id) = turn_id.filter(|id| !id.is_empty() && id.trim() == *id) else {
        return TurnDeliveryOutcome::Rejected {
            reason: "interrupt requires an exact turn ID".into(),
        };
    };
    let binding = ferrohost_contracts::AdapterIdentityBinding::new(thread_id, 0, thread_id, None)
        .with_vendor_session_id(thread_id);
    match PreparedInterrupt::observe(sock, &binding, None, timeout, |_| Ok(())) {
        Err(reason) => TurnDeliveryOutcome::Rejected { reason },
        Ok(observation) => observation.interrupt(&binding, turn_id, timeout),
    }
}

/// Archive `thread_id` using the native `thread/archive` JSON-RPC method over the Codex
/// app-server control socket, scoped strictly to `thread_id`.
#[cfg(unix)]
pub fn archive_codex_thread(
    sock: &Path,
    thread_id: &str,
    timeout: Duration,
) -> Result<TeardownOutcome, VendorAdapterError> {
    let thread_id = thread_id.trim();
    if thread_id.is_empty() {
        return Err(VendorAdapterError::MissingSessionIdentity {
            vendor: "codex".into(),
            reason: "thread_id must not be empty".into(),
        });
    }
    let deadline = Instant::now() + timeout;
    let conn = Conn::connect_and_initialize(sock, deadline).map_err(|(_, reason)| {
        VendorAdapterError::Transport {
            vendor: "codex".into(),
            reason,
        }
    })?;
    archive_on_connection(conn, thread_id)
}

pub(super) fn archive_provisioned_thread(
    endpoint: &VendorDaemonLaunchEvidence,
    thread: &str,
    timeout: Duration,
) -> Result<TeardownOutcome, VendorAdapterError> {
    #[cfg(unix)]
    {
        let mut conn = pinned_startup_connection(endpoint, timeout).map_err(|reason| {
            VendorAdapterError::Transport {
                vendor: "codex".into(),
                reason,
            }
        })?;
        let outcome = archive_pinned_thread(&mut conn, 2, thread);
        let _ = conn.send(OP_CLOSE, &1000u16.to_be_bytes());
        outcome
    }
    #[cfg(not(unix))]
    {
        let _ = (endpoint, thread, timeout);
        Err(VendorAdapterError::Transport {
            vendor: "codex".into(),
            reason: NON_UNIX_CONTROL_SOCKET_REASON.into(),
        })
    }
}

#[cfg(unix)]
fn archive_pinned_thread(
    conn: &mut Conn,
    request_id: i64,
    thread: &str,
) -> Result<TeardownOutcome, VendorAdapterError> {
    match conn.rpc_reply(request_id, "thread/archive", json!({ "threadId": thread })) {
        Ok(_) => Ok(TeardownOutcome::Completed),
        Err(RpcReplyError::Rejected(error)) if archive_already_applied(&error, thread) => {
            Ok(TeardownOutcome::AlreadyAbsent)
        }
        Err(error) => Err(VendorAdapterError::Protocol {
            vendor: "codex".into(),
            reason: match error {
                RpcReplyError::Rejected(error) => describe_rpc_error(&error),
                RpcReplyError::Protocol(reason) => reason,
            },
        }),
    }
}

/// Only a rejection about the requested thread proves that a retried archive is complete.
#[cfg(unix)]
fn archive_already_applied(error: &Value, thread: &str) -> bool {
    let Some(message) = error.get("message").and_then(Value::as_str) else {
        return false;
    };
    let message = message.trim();
    [
        "thread not found: ",
        "thread already archived: ",
        "no rollout found for thread id ",
        "no rollout found for thread id: ",
    ]
    .iter()
    .any(|prefix| message.strip_prefix(prefix) == Some(thread))
        || message == format!("thread {thread} is already archived")
        || message == "thread already archived"
}

#[cfg(unix)]
fn archive_on_connection(
    mut conn: Conn,
    thread_id: &str,
) -> Result<TeardownOutcome, VendorAdapterError> {
    conn.send_json(&json!({
        "id": 2,
        "method": "thread/archive",
        "params": { "threadId": thread_id },
    }))
    .map_err(|reason| VendorAdapterError::Transport {
        vendor: "codex".into(),
        reason,
    })?;
    let res = conn.await_rpc_result(2, "thread/archive", RpcStage::ThreadArchive);
    let _ = conn.send(OP_CLOSE, &1000u16.to_be_bytes());
    match res {
        Ok(_) => Ok(TeardownOutcome::Completed),
        Err((_class, reason)) => {
            let lower = reason.to_ascii_lowercase();
            if lower.contains("not found") || lower.contains("already archived") {
                Ok(TeardownOutcome::AlreadyAbsent)
            } else {
                Err(VendorAdapterError::Protocol {
                    vendor: "codex".into(),
                    reason,
                })
            }
        }
    }
}

#[cfg(unix)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OutcomeClass {
    Rejected,
    Unknown,
}

#[cfg(unix)]
struct BoundedWriter<W> {
    inner: W,
    left: usize,
}

#[cfg(unix)]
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

#[cfg(unix)]
fn encode_turn_start_request(
    writer: impl Write,
    id: u8,
    thread_id: &str,
    text: &str,
) -> Result<(), String> {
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
            left: MAX_RPC_REQUEST,
        },
        &Request {
            id,
            method: "turn/start",
            params: Params {
                thread_id,
                input: [Input {
                    r#type: "text",
                    text,
                }],
            },
        },
    )
    .map_err(|_| format!("Codex turn/start request exceeds {MAX_RPC_REQUEST} bytes"))
}

#[cfg(unix)]
fn encode_compact_request(writer: impl Write, id: u8, thread_id: &str) -> Result<(), String> {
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
    }
    serde_json::to_writer(
        BoundedWriter {
            inner: writer,
            left: MAX_RPC_REQUEST,
        },
        &Request {
            id,
            method: "thread/compact/start",
            params: Params { thread_id },
        },
    )
    .map_err(|_| format!("Codex thread/compact/start request exceeds {MAX_RPC_REQUEST} bytes"))
}

#[cfg(unix)]
fn encode_turn_steer_request(
    writer: impl Write,
    id: u8,
    thread_id: &str,
    expected_turn_id: &str,
    text: &str,
) -> Result<(), String> {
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
            left: MAX_RPC_REQUEST,
        },
        &Request {
            id,
            method: "turn/steer",
            params: Params {
                thread_id,
                expected_turn_id,
                input: [Input {
                    r#type: "text",
                    text,
                }],
            },
        },
    )
    .map_err(|_| format!("Codex steering request exceeds {MAX_RPC_REQUEST} bytes"))
}

#[cfg(unix)]
fn connect_unix_with_deadline(sock: &Path, deadline: Instant) -> io::Result<UnixStream> {
    use socket2::{Domain, SockAddr, Socket, Type};
    let remaining = || {
        deadline
            .checked_duration_since(Instant::now())
            .filter(|left| !left.is_zero())
            .ok_or_else(|| io::Error::from(io::ErrorKind::TimedOut))
    };
    remaining()?;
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

#[cfg(unix)]
fn write_with_deadline(stream: &UnixStream, mut bytes: &[u8], deadline: Instant) -> io::Result<()> {
    use std::os::fd::AsRawFd;
    let socket = socket2::SockRef::from(stream);
    socket.set_nonblocking(true)?;
    let result = (|| {
        let mut writer = stream;
        while !bytes.is_empty() {
            if Instant::now() >= deadline {
                return Err(io::ErrorKind::TimedOut.into());
            }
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
                    let wait_ms = left.as_millis().saturating_add(1).min(i32::MAX as u128) as i32;
                    // SAFETY: fd is one initialized pollfd borrowed from the live stream.
                    let ready = unsafe { libc::poll(&mut fd, 1, wait_ms) };
                    if ready < 0 {
                        let error = io::Error::last_os_error();
                        if error.kind() != io::ErrorKind::Interrupted {
                            return Err(error);
                        }
                    }
                }
                Err(e) => return Err(e),
            }
        }
        Ok(())
    })();
    let restored = socket.set_nonblocking(false);
    result.and(restored)
}

#[cfg(unix)]
struct DeadlineReader<'a> {
    stream: &'a UnixStream,
    deadline: Instant,
}

#[cfg(unix)]
impl Read for DeadlineReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let left = self.deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(io::ErrorKind::TimedOut.into());
        }
        self.stream.set_read_timeout(Some(left.min(IO_TIMEOUT)))?;
        self.stream.read(buf)
    }
}

#[cfg(unix)]
struct Conn {
    stream: UnixStream,
    rbuf: Vec<u8>,
    rng: SystemRandom,
    deadline: Instant,
}

#[cfg(unix)]
fn unix_peer_pid(stream: &UnixStream) -> Option<u32> {
    #[cfg(target_os = "linux")]
    {
        use std::os::fd::AsRawFd;

        let mut cred = std::mem::MaybeUninit::<libc::ucred>::uninit();
        let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
        // getsockopt writes the peer credentials into a correctly sized buffer.
        let rc = unsafe {
            libc::getsockopt(
                stream.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_PEERCRED,
                cred.as_mut_ptr().cast(),
                &mut len,
            )
        };
        if rc != 0 || len as usize != std::mem::size_of::<libc::ucred>() {
            return None;
        }
        u32::try_from(unsafe { cred.assume_init() }.pid)
            .ok()
            .filter(|pid| *pid > 0)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = stream;
        None
    }
}

#[cfg(unix)]
enum RpcReplyError {
    Protocol(String),
    Rejected(Value),
}

#[cfg(unix)]
impl Conn {
    fn connect_and_initialize(sock: &Path, deadline: Instant) -> Result<Self, (RpcStage, String)> {
        let (mut conn, _) = Self::connect_and_read_initialize(sock, deadline, "ferroloop")?;
        conn.send_initialized()?;
        Ok(conn)
    }

    fn connect_and_read_initialize(
        sock: &Path,
        deadline: Instant,
        client_name: &str,
    ) -> Result<(Self, Value), (RpcStage, String)> {
        Self::connect_and_read_initialize_with_peer(sock, deadline, client_name, None)
    }

    fn connect_and_read_initialize_with_peer(
        sock: &Path,
        deadline: Instant,
        client_name: &str,
        expected_peer_pid: Option<u32>,
    ) -> Result<(Self, Value), (RpcStage, String)> {
        let stream = connect_unix_with_deadline(sock, deadline).map_err(|e| {
            (
                RpcStage::Connect,
                format!(
                    "cannot connect to the Codex app-server control socket {}: {e}",
                    sock.display()
                ),
            )
        })?;
        if let Some(expected_pid) = expected_peer_pid
            && unix_peer_pid(&stream) != Some(expected_pid)
        {
            return Err((
                RpcStage::Connect,
                "app-server peer changed since launch".into(),
            ));
        }
        Self::initialize_stream(stream, deadline, client_name)
    }

    fn initialize_stream(
        stream: UnixStream,
        deadline: Instant,
        client_name: &str,
    ) -> Result<(Self, Value), (RpcStage, String)> {
        Self::initialize_with_capabilities(stream, deadline, client_name, false)
    }

    fn initialize_with_capabilities(
        stream: UnixStream,
        deadline: Instant,
        client_name: &str,
        experimental_api: bool,
    ) -> Result<(Self, Value), (RpcStage, String)> {
        let mut conn = Self {
            stream,
            rbuf: Vec::new(),
            rng: SystemRandom::new(),
            deadline,
        };
        conn.handshake().map_err(|msg| (RpcStage::Handshake, msg))?;
        let mut params = json!({"clientInfo":{"name": client_name, "version":"0.1.0"}});
        if experimental_api {
            params["capabilities"] = json!({"experimentalApi":true});
        }
        conn.send_json(&json!({"id":1, "method":"initialize", "params":params}))
            .map_err(|msg| (RpcStage::Initialize, msg))?;
        let result = conn
            .await_rpc_result(1, "initialize", RpcStage::Initialize)
            .map_err(|(_, msg)| (RpcStage::Initialize, msg))?;
        Ok((conn, result))
    }

    fn send_initialized(&mut self) -> Result<(), (RpcStage, String)> {
        self.send_json(&json!({ "method": "initialized", "params": {} }))
            .map_err(|msg| (RpcStage::Initialize, msg))
    }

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
        let mut reader = DeadlineReader {
            stream: &self.stream,
            deadline: self.deadline,
        };
        let headers = read_http_headers(&mut reader)?;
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
            self.stream
                .set_read_timeout(Some(self.io_budget()?))
                .map_err(|e| format!("Codex app-server socket error: {e}"))?;
            let mut chunk = [0u8; 8192];
            match self.stream.read(&mut chunk) {
                Ok(0) => return Err("Codex app-server closed the connection".to_string()),
                Ok(n) => self.rbuf.extend_from_slice(&chunk[..n]),
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(io_failure("reading from the Codex app-server", &e)),
            }
        }
    }

    fn recv_text(&mut self) -> Result<String, String> {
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

    fn await_rpc_result(
        &mut self,
        id: i64,
        method: &str,
        stage: RpcStage,
    ) -> Result<Value, (OutcomeClass, String)> {
        let default_class = if stage.is_mutating_delivery() {
            OutcomeClass::Unknown
        } else {
            OutcomeClass::Rejected
        };
        self.await_rpc_reply(id, method)
            .map_err(|error| match error {
                RpcReplyError::Protocol(description) => (default_class, description),
                RpcReplyError::Rejected(error) => {
                    let description = format!(
                        "Codex app-server rejected `{method}`: {}",
                        describe_rpc_error(&error)
                    );
                    let code = error.get("code").and_then(Value::as_i64);
                    // JSON-RPC protocol/validation errors (-32602..-32600) establish definite
                    // rejection even on mutating requests (for example stale expectedTurnId).
                    let class = if error.get("message").is_some_and(Value::is_string)
                        && matches!(code, Some(-32602..=-32600))
                    {
                        OutcomeClass::Rejected
                    } else {
                        default_class
                    };
                    (class, description)
                }
            })
    }

    fn rpc_reply(&mut self, id: i64, method: &str, params: Value) -> Result<Value, RpcReplyError> {
        self.send_json(&json!({ "id": id, "method": method, "params": params }))
            .map_err(RpcReplyError::Protocol)?;
        self.await_rpc_reply(id, method)
    }

    fn await_rpc_reply(&mut self, id: i64, method: &str) -> Result<Value, RpcReplyError> {
        loop {
            let text = self.recv_text().map_err(RpcReplyError::Protocol)?;
            let malformed = || {
                RpcReplyError::Protocol(format!(
                    "Codex app-server sent a malformed response to `{method}`"
                ))
            };
            let message: Value = serde_json::from_str(&text).map_err(|_| malformed())?;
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
                return Err(RpcReplyError::Protocol(format!(
                    "Codex app-server response ID did not match `{method}`"
                )));
            }
            return match (
                message.get("error").filter(|error| !error.is_null()),
                message.get("result"),
            ) {
                (Some(error), None) => Err(RpcReplyError::Rejected(error.clone())),
                (None, Some(result)) if result.is_object() => Ok(result.clone()),
                _ => Err(malformed()),
            };
        }
    }
}

#[cfg(unix)]
fn read_http_headers<R: Read>(reader: &mut R) -> Result<String, String> {
    let mut buf = Vec::with_capacity(512);
    let mut byte = [0u8; 1];
    while buf.len() < 16_384 {
        let n = match reader.read(&mut byte) {
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(io_failure("reading the WebSocket handshake reply", &e)),
        };
        if n == 0 {
            return Err(
                "Codex app-server WebSocket handshake failed: unexpected EOF reading headers"
                    .to_string(),
            );
        }
        buf.push(byte[0]);
        if buf.ends_with(b"\r\n\r\n") {
            return String::from_utf8(buf).map_err(|e| {
                format!("Codex app-server WebSocket handshake failed: non-UTF8 HTTP headers: {e}")
            });
        }
    }
    Err("Codex app-server WebSocket handshake failed: HTTP headers exceeded 16 KB".to_string())
}

#[cfg(unix)]
fn compute_accept_key(sec_key: &str) -> String {
    let mut input = Vec::with_capacity(sec_key.len() + WS_GUID.len());
    input.extend_from_slice(sec_key.trim().as_bytes());
    input.extend_from_slice(WS_GUID.as_bytes());
    let digest = sha1_digest(&input);
    BASE64.encode(digest)
}

/// Compact RFC 3174 SHA-1 implementation used solely for RFC 6455 `Sec-WebSocket-Accept`.
#[cfg(unix)]
fn sha1_digest(data: &[u8]) -> [u8; 20] {
    let mut h0: u32 = 0x67452301;
    let mut h1: u32 = 0xEFCDAB89;
    let mut h2: u32 = 0x98BADCFE;
    let mut h3: u32 = 0x10325476;
    let mut h4: u32 = 0xC3D2E1F0;

    let bit_len = (data.len() as u64) * 8;
    let mut msg = data.to_vec();
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in msg.as_chunks::<64>().0 {
        let mut w = [0u32; 80];
        for (i, word) in chunk.as_chunks::<4>().0.iter().enumerate() {
            w[i] = u32::from_be_bytes(*word);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }

        let mut a = h0;
        let mut b = h1;
        let mut c = h2;
        let mut d = h3;
        let mut e = h4;

        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A827999u32),
                20..=39 => (b ^ c ^ d, 0x6ED9EBA1u32),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1BBCDCu32),
                _ => (b ^ c ^ d, 0xCA62C1D6u32),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }

        h0 = h0.wrapping_add(a);
        h1 = h1.wrapping_add(b);
        h2 = h2.wrapping_add(c);
        h3 = h3.wrapping_add(d);
        h4 = h4.wrapping_add(e);
    }

    let mut out = [0u8; 20];
    out[0..4].copy_from_slice(&h0.to_be_bytes());
    out[4..8].copy_from_slice(&h1.to_be_bytes());
    out[8..12].copy_from_slice(&h2.to_be_bytes());
    out[12..16].copy_from_slice(&h3.to_be_bytes());
    out[16..20].copy_from_slice(&h4.to_be_bytes());
    out
}

#[cfg(unix)]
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

#[cfg(unix)]
fn close_error(payload: &[u8]) -> String {
    match payload {
        [hi, lo, ..] => format!(
            "Codex app-server closed the connection (code {})",
            u16::from_be_bytes([*hi, *lo])
        ),
        _ => "Codex app-server closed the connection".to_string(),
    }
}

#[cfg(unix)]
fn truncate(text: &str, max_chars: usize) -> String {
    let mut out: String = text.chars().take(max_chars).collect();
    if text.chars().count() > max_chars {
        out.push_str("...");
    }
    out
}

#[cfg(unix)]
fn timed_out() -> String {
    "timed out waiting for the Codex app-server".to_string()
}

#[cfg(unix)]
fn io_failure(doing: &str, e: &io::Error) -> String {
    match e.kind() {
        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut => timed_out(),
        _ => format!("error {doing}: {e}"),
    }
}

#[cfg(all(test, not(unix)))]
mod unsupported_startup_tests {
    use super::*;

    #[test]
    fn managed_startup_preflight_refuses_unavailable_transport() {
        let endpoint = VendorDaemonLaunchEvidence {
            config_home: PathBuf::new(),
            socket: PathBuf::new(),
            socket_identity: None,
            peer_pid: None,
        };
        let error = validate_hosted_thread_options(&endpoint, &[], CODEX_RPC_TIMEOUT).unwrap_err();
        let allocation = provision_hosted_thread(
            &endpoint,
            Path::new("."),
            "agent",
            None,
            None,
            &[],
            CODEX_RPC_TIMEOUT,
        );
        assert_eq!(allocation, Err(error));
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::CodexVersionAdapter;
    use ferrohost_contracts::Doctor;
    use std::os::unix::net::UnixListener;
    use std::thread::JoinHandle;
    use tempfile::TempDir;

    #[test]
    fn public_control_socket_helpers_keep_hosted_precedence_and_native_path_bytes() {
        use std::ffi::OsStr;
        use std::os::unix::ffi::OsStrExt;

        let native_override = OsStr::from_bytes(b" unix://relative/non-unicode-\xff.sock ");
        let host_home = Path::new("fixture//host-home");
        assert_eq!(
            crate::resolve_codex_control_socket(
                Some(native_override),
                Some(OsStr::new("invalid-relative-config")),
                Some(host_home.as_os_str()),
            )
            .unwrap()
            .as_os_str(),
            native_override,
        );
        assert_eq!(
            crate::resolve_hosted_control_socket(
                Some(" unix://relative//x.sock "),
                Some(host_home),
            )
            .unwrap()
            .as_os_str(),
            "relative//x.sock",
        );
        assert_eq!(
            crate::resolve_hosted_control_socket(Some(" "), Some(host_home))
                .unwrap()
                .as_os_str(),
            "fixture//host-home/.codex/app-server-control/app-server-control.sock",
        );
        assert_eq!(
            crate::CODEX_CONTROL_SOCKET_REL,
            "app-server-control/app-server-control.sock",
        );
    }

    #[derive(Debug, Clone)]
    struct Received {
        masked: bool,
        opcode: u8,
        payload: Vec<u8>,
    }

    impl Received {
        fn json(&self) -> Value {
            serde_json::from_slice(&self.payload).expect("client text frame is JSON")
        }
    }

    struct ServerConn {
        stream: UnixStream,
        rbuf: Vec<u8>,
        log: Vec<Received>,
    }

    impl ServerConn {
        fn handshake(&mut self) {
            let request = read_http_headers(&mut self.stream).expect("upgrade request");
            let key = request
                .split("\r\n")
                .find_map(|l| {
                    let (n, v) = l.split_once(':')?;
                    n.trim()
                        .eq_ignore_ascii_case("Sec-WebSocket-Key")
                        .then(|| v.trim().to_string())
                })
                .expect("Sec-WebSocket-Key");
            let accept = compute_accept_key(&key);
            let _ = self.stream.write_all(
                format!(
                    "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\
                     Connection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
                )
                .as_bytes(),
            );
            let _ = self.stream.flush();
        }

        fn send_text(&mut self, text: &str) {
            let payload = text.as_bytes();
            let mut out = vec![0x80 | OP_TEXT];
            if payload.len() < 126 {
                out.push(payload.len() as u8);
            } else {
                out.push(126);
                out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
            }
            out.extend_from_slice(payload);
            let _ = self.stream.write_all(&out);
            let _ = self.stream.flush();
        }

        fn read_client_frame(&mut self) -> Option<Received> {
            loop {
                if let Some((received, used)) = parse_client_frame(&self.rbuf) {
                    self.rbuf.drain(..used);
                    self.log.push(received.clone());
                    return Some(received);
                }
                let mut chunk = [0u8; 4096];
                match self.stream.read(&mut chunk) {
                    Ok(0) | Err(_) => return None,
                    Ok(n) => self.rbuf.extend_from_slice(&chunk[..n]),
                }
            }
        }

        fn expect_json(&mut self) -> Value {
            let frame = self.read_client_frame().expect("client frame");
            assert_eq!(frame.opcode, OP_TEXT);
            frame.json()
        }

        fn drain_until_eof(&mut self) {
            while self.read_client_frame().is_some() {}
        }
    }

    fn parse_client_frame(buf: &[u8]) -> Option<(Received, usize)> {
        if buf.len() < 2 {
            return None;
        }
        let opcode = buf[0] & 0x0F;
        let masked = buf[1] & 0x80 != 0;
        let mut pos = 2;
        let mut len = (buf[1] & 0x7F) as usize;
        if len == 126 {
            if buf.len() < 4 {
                return None;
            }
            len = u16::from_be_bytes([buf[2], buf[3]]) as usize;
            pos = 4;
        } else if len == 127 {
            if buf.len() < 10 {
                return None;
            }
            len = u64::from_be_bytes(buf[2..10].try_into().unwrap()) as usize;
            pos = 10;
        }
        let mut mask = [0u8; 4];
        if masked {
            if buf.len() < pos + 4 {
                return None;
            }
            mask.copy_from_slice(&buf[pos..pos + 4]);
            pos += 4;
        }
        if buf.len() < pos + len {
            return None;
        }
        let mut payload = buf[pos..pos + len].to_vec();
        if masked {
            for (i, b) in payload.iter_mut().enumerate() {
                *b ^= mask[i & 3];
            }
        }
        Some((
            Received {
                masked,
                opcode,
                payload,
            },
            pos + len,
        ))
    }

    fn spawn_fake_server(
        dir: &Path,
        script: impl FnOnce(&mut ServerConn) + Send + 'static,
    ) -> (PathBuf, JoinHandle<Vec<Received>>) {
        let sock = dir.join("codex.sock");
        let _ = std::fs::remove_file(&sock);
        let handle = spawn_fake_server_at(&sock, script);
        (sock, handle)
    }

    fn spawn_fake_server_at(
        socket: &Path,
        script: impl FnOnce(&mut ServerConn) + Send + 'static,
    ) -> JoinHandle<Vec<Received>> {
        let listener = UnixListener::bind(socket).expect("bind fake control socket");
        spawn_fake_server_on(listener, script)
    }

    fn spawn_fake_server_on(
        listener: UnixListener,
        script: impl FnOnce(&mut ServerConn) + Send + 'static,
    ) -> JoinHandle<Vec<Received>> {
        std::thread::spawn(move || {
            listener.set_nonblocking(true).unwrap();
            let give_up = Instant::now() + Duration::from_secs(3);
            let stream = loop {
                match listener.accept() {
                    Ok((stream, _)) => break stream,
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        assert!(Instant::now() < give_up, "no client connected");
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    Err(e) => panic!("accept: {e}"),
                }
            };
            stream.set_nonblocking(false).unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let mut conn = ServerConn {
                stream,
                rbuf: Vec::new(),
                log: Vec::new(),
            };
            script(&mut conn);
            conn.log
        })
    }

    fn thread_read_exchange<T>(
        reply: Value,
        thread_id: &'static str,
        call: impl FnOnce(&Path, &str, Duration) -> T,
    ) -> T {
        let tmp = TempDir::new().unwrap();
        let sock = tmp.path().join("codex.sock");
        let listener = UnixListener::bind(&sock).unwrap();
        let server = spawn_fake_server_on(listener.try_clone().unwrap(), move |conn| {
            conn.handshake();
            assert_eq!(conn.expect_json()["method"], "initialize");
            conn.send_text(r#"{"id":1,"result":{}}"#);
            assert_eq!(conn.expect_json()["method"], "initialized");
            assert_eq!(
                conn.expect_json(),
                json!({
                    "id": 2, "method": "thread/read",
                    "params": {"threadId": thread_id, "includeTurns": false},
                })
            );
            conn.send_text(&reply.to_string());
            conn.drain_until_eof();
        });
        let result = call(&sock, thread_id, Duration::from_secs(1));
        let requests = server
            .join()
            .unwrap()
            .iter()
            .filter(|frame| frame.opcode == OP_TEXT)
            .map(|frame| frame.json()["method"].as_str().unwrap().to_owned())
            .collect::<Vec<_>>();
        assert_eq!(requests, ["initialize", "initialized", "thread/read"]);
        assert!(
            matches!(
                listener.accept(),
                Err(err) if err.kind() == io::ErrorKind::WouldBlock
            ),
            "unexpected second app-server connection"
        );
        result
    }

    fn thread_read_reply(thread_id: &str, status: Value) -> Value {
        json!({"id": 2, "result": {"thread": {
            "id": thread_id, "status": status, "canAcceptDirectInput": true,
        }}})
    }

    #[test]
    fn thread_readiness_evidence_preserves_exact_unloaded_and_existing_readiness() {
        let unloaded = thread_read_reply("thread-42", json!({"type": "notLoaded"}));
        assert_eq!(
            thread_read_exchange(
                unloaded.clone(),
                "thread-42",
                probe_codex_thread_readiness_evidence
            ),
            Ok(CodexThreadReadiness::NotLoaded)
        );
        assert_eq!(
            thread_read_exchange(unloaded, "thread-42", probe_codex_thread_readiness),
            Ok(AdapterReadiness::Starting)
        );
        assert_eq!(
            thread_read_exchange(
                thread_read_reply("", json!({"type": "notLoaded"})),
                "",
                probe_codex_thread_readiness_evidence,
            ),
            Ok(CodexThreadReadiness::Readiness(AdapterReadiness::Starting))
        );
        for (status, readiness) in [
            (json!({"type": "idle"}), AdapterReadiness::ReadyIdle),
            (json!({"type": "active"}), AdapterReadiness::Busy),
            (json!({"type": "systemError"}), AdapterReadiness::Exited),
            (json!({"type": "futureState"}), AdapterReadiness::Unknown),
            (json!({}), AdapterReadiness::Unknown),
        ] {
            let reply = thread_read_reply("thread-42", status);
            assert_eq!(
                thread_read_exchange(
                    reply.clone(),
                    "thread-42",
                    probe_codex_thread_readiness_evidence
                ),
                Ok(CodexThreadReadiness::Readiness(readiness))
            );
            assert_eq!(
                thread_read_exchange(reply, "thread-42", probe_codex_thread_readiness),
                Ok(readiness)
            );
        }
    }

    #[test]
    fn thread_readiness_evidence_distinguishes_mismatched_and_ambiguous_replies() {
        let unloaded = thread_read_reply("thread-42", json!({"type": "notLoaded"}));
        let mut wrong_rpc_id = unloaded.clone();
        wrong_rpc_id["id"] = json!(9);
        let mut ambiguous = unloaded;
        ambiguous["error"] = json!({"code": -32603, "message": "ambiguous"});
        for (reply, message) in [
            (
                thread_read_reply("different-thread", json!({"type": "notLoaded"})),
                "thread/read response did not match the requested threadId",
            ),
            (
                wrong_rpc_id,
                "Codex app-server response ID did not match `thread/read`",
            ),
            (
                ambiguous,
                "Codex app-server sent a malformed response to `thread/read`",
            ),
        ] {
            assert_eq!(
                thread_read_exchange(
                    reply.clone(),
                    "thread-42",
                    probe_codex_thread_readiness_evidence
                ),
                Err(message.into())
            );
            assert_eq!(
                thread_read_exchange(reply, "thread-42", probe_codex_thread_readiness),
                Err(message.into())
            );
        }
    }

    #[test]
    fn thread_readiness_unloaded_refuses_native_submit_and_steer_before_mutation() {
        let reply = thread_read_reply("thread-42", json!({"type": "notLoaded"}));
        assert_eq!(
            thread_read_exchange(reply.clone(), "thread-42", |sock, id, timeout| {
                submit_codex_turn(sock, id, "fixture", timeout)
            }),
            TurnDeliveryOutcome::Rejected {
                reason: "thread `thread-42` is `notLoaded`, not `idle`".into(),
            }
        );
        assert_eq!(
            thread_read_exchange(reply, "thread-42", |sock, id, timeout| {
                steer_codex_turn(sock, id, None, "fixture", timeout)
            }),
            TurnDeliveryOutcome::Rejected {
                reason: "thread/read did not prove an active thread accepting direct input (status `notLoaded`)".into(),
            }
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn supervisor_thread_is_allocated_on_the_checked_peer_and_persisted() {
        let home = tempfile::tempdir().unwrap();
        let socket = codex_launch_control_socket(home.path());
        std::fs::create_dir_all(socket.parent().unwrap()).unwrap();
        let thread = "aaaaaaaa-0000-4000-8000-000000000001";
        let server = spawn_fake_server_at(&socket, move |conn| {
            conn.handshake();
            assert_eq!(
                conn.expect_json()["params"]["capabilities"]["experimentalApi"],
                true
            );
            conn.send_text(r#"{"id":1,"result":{}}"#);
            assert_eq!(conn.expect_json()["method"], "initialized");
            let start = conn.expect_json();
            assert_eq!(start["method"], "thread/start");
            assert_eq!(
                start["params"],
                json!({"cwd":"/fixture","historyMode":"paginated"})
            );
            conn.send_text(
                &json!({"id":2,"result":{
                    "thread":{"id":thread,"historyMode":"paginated","cwd":"/fixture"},
                    "cwd":"/fixture","approvalsReviewer":"auto_review"
                }})
                .to_string(),
            );
            let persist = conn.expect_json();
            assert_eq!(persist["method"], "thread/name/set");
            assert_eq!(
                persist["params"],
                json!({"threadId":thread,"name":"fixture"})
            );
            conn.send_text(r#"{"id":3,"result":{}}"#);
            let resume = conn.expect_json();
            assert_eq!(resume["method"], "thread/resume");
            assert_eq!(resume["params"], json!({"threadId":thread}));
            conn.send_text(
                &json!({"id":4,"result":{
                    "thread":{"id":thread,"historyMode":"paginated","cwd":"/fixture"},
                    "cwd":"/fixture","approvalsReviewer":"auto_review"
                }})
                .to_string(),
            );
        });
        let endpoint = VendorDaemonLaunchEvidence {
            config_home: home.path().into(),
            socket_identity: VendorDaemonLaunchEvidence::socket_identity(&socket),
            socket,
            peer_pid: Some(std::process::id()),
        };
        assert_eq!(
            provision_hosted_thread(
                &endpoint,
                Path::new("/fixture"),
                "fixture",
                None,
                None,
                &[],
                CODEX_RPC_TIMEOUT
            )
            .unwrap(),
            thread
        );
        server.join().unwrap();
    }

    #[cfg(target_os = "linux")]
    fn observe_supervisor_startup(
        metadata_thread: &str,
        role: &str,
        command_generation: &str,
    ) -> bool {
        use ferrohost_contracts::{HostedStartupClaim, VendorHostAdapter};
        use sha2::{Digest, Sha256};

        const THREAD: &str = "aaaaaaaa-0000-4000-8000-000000000001";
        const GENERATION: &str = "aaaaaaaa-0000-7000-8000-000000000001";
        const PROMPT: &str = "Perform fixture startup and register the exact launch.";
        const CWD: &str = "/fixture";

        let home = tempfile::tempdir().unwrap();
        let socket = codex_launch_control_socket(home.path());
        std::fs::create_dir_all(socket.parent().unwrap()).unwrap();
        let metadata_thread = metadata_thread.to_owned();
        let command = format!(
            "/usr/bin/zsh -c 'AGENT_PERSONA=fixture AGENT_HYDRATION_GENERATION={command_generation} \
             fl wire register Fixture --project fixture --role {role} --replace --json'"
        );
        let server = spawn_fake_server_at(&socket, move |conn| {
            conn.handshake();
            assert_eq!(
                conn.expect_json()["params"]["capabilities"]["experimentalApi"],
                true
            );
            conn.send_text(r#"{"id":1,"result":{}}"#);
            assert_eq!(conn.expect_json()["method"], "initialized");
            assert_eq!(
                conn.expect_json(),
                json!({"id":2,"method":"thread/read","params":{"threadId":THREAD,"includeTurns":false}})
            );
            conn.send_text(
                &json!({"id":2,"result":{"thread":{"id":metadata_thread,"historyMode":"paginated","cwd":CWD}}}).to_string(),
            );
            if metadata_thread != THREAD {
                assert!(conn.read_client_frame().is_none());
                return;
            }
            assert_eq!(
                conn.expect_json(),
                json!({"id":3,"method":"thread/turns/list","params":{
                    "threadId":THREAD,"limit":1,"sortDirection":"asc","itemsView":"full"
                }})
            );
            conn.send_text(
                &json!({"id":3,"result":{"nextCursor":"next-turn","data":[{
                    "id":"turn-1","itemsView":"full","status":"completed","items":[
                        {"type":"userMessage","content":[{"type":"text","text":PROMPT}]},
                        {"type":"commandExecution","source":"unifiedExecStartup","status":"completed",
                         "exitCode":0,"cwd":CWD,"command":command}
                    ]
                }]}}).to_string(),
            );
        });
        let endpoint = VendorDaemonLaunchEvidence {
            config_home: home.path().into(),
            socket_identity: VendorDaemonLaunchEvidence::socket_identity(&socket),
            socket,
            peer_pid: Some(std::process::id()),
        };
        let adapter =
            crate::HostedCodexAdapter::new(|_, _| panic!("startup does not compile permissions"));
        let observed = adapter.confirms_startup(&HostedStartupClaim {
            endpoint: &endpoint,
            vendor_session_id: THREAD,
            cwd: Path::new(CWD),
            persona: "fixture",
            project: "fixture",
            role: "lab_manager",
            generation: GENERATION,
            prompt_digest: &format!("{:x}", Sha256::digest(PROMPT.as_bytes())),
        });
        server.join().unwrap();
        observed
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn supervisor_startup_accepts_the_cli_lab_manager_role_alias() {
        assert!(observe_supervisor_startup(
            "aaaaaaaa-0000-4000-8000-000000000001",
            "lab-manager",
            "aaaaaaaa-0000-7000-8000-000000000001"
        ));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn supervisor_startup_rejects_mismatched_registration_evidence() {
        let thread = "aaaaaaaa-0000-4000-8000-000000000001";
        let generation = "aaaaaaaa-0000-7000-8000-000000000001";
        assert!(observe_supervisor_startup(
            thread,
            "lab_manager",
            generation
        ));
        assert!(!observe_supervisor_startup(thread, "lead", generation));
        assert!(!observe_supervisor_startup(
            thread,
            "custom:lab-manager",
            generation
        ));
        assert!(!observe_supervisor_startup(
            thread,
            "lab-manager",
            "aaaaaaaa-0000-7000-8000-000000000002"
        ));
        assert!(!observe_supervisor_startup(
            "aaaaaaaa-0000-4000-8000-000000000002",
            "lab-manager",
            generation
        ));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn supervisor_rejected_start_archives_only_a_valid_correlated_thread() {
        let thread = "aaaaaaaa-0000-4000-8000-000000000001";
        for (id, history, cwd, archive_accepted, expected) in [
            (
                Some(thread),
                "paginated",
                "/different",
                Some(true),
                "requested project directory",
            ),
            (
                Some(thread),
                "embedded",
                "/fixture",
                Some(true),
                "paginated history",
            ),
            (
                Some(thread),
                "paginated",
                "/different",
                Some(false),
                "allocation cleanup unconfirmed",
            ),
            (
                Some("invalid-thread-id"),
                "paginated",
                "/fixture",
                None,
                "valid native thread ID",
            ),
            (
                None,
                "paginated",
                "/fixture",
                None,
                "valid native thread ID",
            ),
        ] {
            let home = tempfile::tempdir().unwrap();
            let socket = codex_launch_control_socket(home.path());
            std::fs::create_dir_all(socket.parent().unwrap()).unwrap();
            let server = spawn_fake_server_at(&socket, move |conn| {
                conn.handshake();
                assert_eq!(conn.expect_json()["method"], "initialize");
                conn.send_text(r#"{"id":1,"result":{}}"#);
                assert_eq!(conn.expect_json()["method"], "initialized");
                assert_eq!(conn.expect_json()["method"], "thread/start");
                let mut result = json!({"thread":{"historyMode":history,"cwd":cwd},"cwd":cwd});
                if let Some(id) = id {
                    result["thread"]["id"] = json!(id);
                }
                conn.send_text(&json!({"id":2,"result":result}).to_string());
                if let Some(accepted) = archive_accepted {
                    let archive = conn.expect_json();
                    assert_eq!(archive["method"], "thread/archive");
                    assert_eq!(archive["params"], json!({"threadId":thread}));
                    conn.send_text(if accepted {
                        r#"{"id":5,"result":{}}"#
                    } else {
                        r#"{"id":5,"error":{"code":-32000,"message":"archive unavailable"}}"#
                    });
                }
                assert_eq!(conn.stream.read(&mut [0; 1]).unwrap(), 0);
            });
            let endpoint = VendorDaemonLaunchEvidence {
                config_home: home.path().into(),
                socket_identity: VendorDaemonLaunchEvidence::socket_identity(&socket),
                socket,
                peer_pid: Some(std::process::id()),
            };
            let error = provision_hosted_thread(
                &endpoint,
                Path::new("/fixture"),
                "fixture",
                None,
                None,
                &[],
                CODEX_RPC_TIMEOUT,
            )
            .unwrap_err();
            assert!(error.to_string().contains(expected), "{error}");
            server.join().unwrap();
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn supervisor_rejected_resume_archives_only_the_allocation() {
        let home = tempfile::tempdir().unwrap();
        let socket = codex_launch_control_socket(home.path());
        std::fs::create_dir_all(socket.parent().unwrap()).unwrap();
        let thread = "aaaaaaaa-0000-4000-8000-000000000001";
        let server = spawn_fake_server_at(&socket, move |conn| {
            conn.handshake();
            assert_eq!(conn.expect_json()["method"], "initialize");
            conn.send_text(r#"{"id":1,"result":{}}"#);
            assert_eq!(conn.expect_json()["method"], "initialized");
            assert_eq!(conn.expect_json()["method"], "thread/start");
            let result = |id| json!({"thread":{"id":id,"historyMode":"paginated","cwd":"/fixture"}, "cwd":"/fixture"});
            conn.send_text(&json!({"id":2,"result":result(thread)}).to_string());
            assert_eq!(conn.expect_json()["method"], "thread/name/set");
            conn.send_text(r#"{"id":3,"result":{}}"#);
            let resume = conn.expect_json();
            assert_eq!(resume["method"], "thread/resume");
            assert_eq!(resume["params"], json!({"threadId":thread}));
            let other = "bbbbbbbb-0000-4000-8000-000000000001";
            conn.send_text(&json!({"id":4,"result":result(other)}).to_string());
            let archive = conn.expect_json();
            assert_eq!(archive["method"], "thread/archive");
            assert_eq!(archive["params"], json!({"threadId":thread}));
            conn.send_text(r#"{"id":5,"result":{}}"#);
            assert_eq!(conn.stream.read(&mut [0; 1]).unwrap(), 0);
        });
        let endpoint = VendorDaemonLaunchEvidence {
            config_home: home.path().into(),
            socket_identity: VendorDaemonLaunchEvidence::socket_identity(&socket),
            socket,
            peer_pid: Some(std::process::id()),
        };
        let error = provision_hosted_thread(
            &endpoint,
            Path::new("/fixture"),
            "fixture",
            None,
            None,
            &[],
            CODEX_RPC_TIMEOUT,
        )
        .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("resumed a different native thread")
        );
        server.join().unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn supervisor_allocation_verifies_explicit_native_permission_axes() {
        let ask_human = &[
            "-a",
            "on-request",
            "-s",
            "workspace-write",
            "-c",
            r#"approvals_reviewer="user""#,
        ][..];
        for (args, approval, sandbox, reviewer, start_reviewer, resume_reviewer, web_search) in [
            (
                &["--approve-for-me"][..],
                "on-request",
                "workspace-write",
                Some("auto_review"),
                "auto_review",
                "auto_review",
                None,
            ),
            (
                ask_human,
                "on-request",
                "workspace-write",
                Some("user"),
                "user",
                "user",
                None,
            ),
            (
                ask_human,
                "on-request",
                "workspace-write",
                Some("user"),
                "auto_review",
                "auto_review",
                None,
            ),
            (
                ask_human,
                "on-request",
                "workspace-write",
                Some("user"),
                "user",
                "auto_review",
                None,
            ),
            (
                &["-a", "on-request", "-s", "read-only"][..],
                "on-request",
                "read-only",
                None,
                "user",
                "user",
                None,
            ),
            (
                &["-a", "never", "-s", "danger-full-access"][..],
                "never",
                "danger-full-access",
                None,
                "user",
                "user",
                None,
            ),
            (
                &["--approve-for-me", "--search"][..],
                "on-request",
                "workspace-write",
                Some("auto_review"),
                "auto_review",
                "auto_review",
                Some("live"),
            ),
            (
                &[
                    "-a",
                    "on-request",
                    "-s",
                    "read-only",
                    "-c",
                    r#"web_search="disabled""#,
                ][..],
                "on-request",
                "read-only",
                None,
                "user",
                "user",
                Some("disabled"),
            ),
        ] {
            let home = tempfile::tempdir().unwrap();
            let socket = codex_launch_control_socket(home.path());
            std::fs::create_dir_all(socket.parent().unwrap()).unwrap();
            let thread = "aaaaaaaa-0000-4000-8000-000000000001";
            let start_matches = reviewer.is_none_or(|reviewer| reviewer == start_reviewer);
            let matches =
                start_matches && reviewer.is_none_or(|reviewer| reviewer == resume_reviewer);
            let server = spawn_fake_server_at(&socket, move |conn| {
                conn.handshake();
                assert_eq!(conn.expect_json()["method"], "initialize");
                conn.send_text(r#"{"id":1,"result":{}}"#);
                assert_eq!(conn.expect_json()["method"], "initialized");
                if let Some(mode) = web_search {
                    let requirements = conn.expect_json();
                    assert_eq!(requirements["method"], "configRequirements/read");
                    conn.send_text(
                        &json!({
                            "id":requirements["id"],
                            "result":{"requirements":{"allowedWebSearchModes":[mode]}}
                        })
                        .to_string(),
                    );
                }
                let start = conn.expect_json();
                assert_eq!(start["method"], "thread/start");
                let mut expected = json!({"cwd":"/fixture","historyMode":"paginated",
                    "approvalPolicy":approval,"sandbox":sandbox,"model":"fixture-model",
                    "config":{"model_reasoning_effort":"high"}
                });
                if let Some(reviewer) = reviewer {
                    expected["approvalsReviewer"] = json!(reviewer);
                }
                if let Some(mode) = web_search {
                    expected["config"]["web_search"] = json!(mode);
                }
                assert_eq!(start["params"], expected);
                let sandbox_type = match sandbox {
                    "workspace-write" => "workspaceWrite",
                    "read-only" => "readOnly",
                    _ => "dangerFullAccess",
                };
                let mut result = json!({
                    "thread":{"id":thread,"historyMode":"paginated","cwd":"/fixture"},
                    "cwd":"/fixture","approvalsReviewer":start_reviewer,
                    "approvalPolicy":approval,"sandbox":{"type":sandbox_type},"model":"fixture-model"
                });
                conn.send_text(&json!({"id":2,"result":result}).to_string());
                if start_matches {
                    let next = conn.expect_json();
                    assert_eq!(next["method"], "thread/name/set");
                    assert_eq!(next["params"], json!({"threadId":thread,"name":"fixture"}));
                    conn.send_text(r#"{"id":3,"result":{}}"#);
                    let resume = conn.expect_json();
                    assert_eq!(resume["method"], "thread/resume");
                    assert_eq!(resume["params"], json!({"threadId":thread}));
                    result["approvalsReviewer"] = json!(resume_reviewer);
                    conn.send_text(&json!({"id":4,"result":result}).to_string());
                }
                if !matches {
                    let next = conn.expect_json();
                    assert_eq!(next["method"], "thread/archive");
                    assert_eq!(next["params"], json!({"threadId":thread}));
                    conn.send_text(r#"{"id":5,"result":{}}"#);
                }
            });
            let endpoint = VendorDaemonLaunchEvidence {
                config_home: home.path().into(),
                socket_identity: VendorDaemonLaunchEvidence::socket_identity(&socket),
                socket,
                peer_pid: Some(std::process::id()),
            };
            let result = provision_hosted_thread(
                &endpoint,
                Path::new("/fixture"),
                "fixture",
                Some("fixture-model"),
                Some("high"),
                &args.iter().map(|arg| (*arg).to_owned()).collect::<Vec<_>>(),
                CODEX_RPC_TIMEOUT,
            );
            if matches {
                assert_eq!(result.unwrap(), thread);
            } else {
                assert!(
                    result
                        .unwrap_err()
                        .to_string()
                        .contains("requested approvals reviewer")
                );
            }
            server.join().unwrap();
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn supervisor_web_search_requirements_refuse_before_allocating_a_thread() {
        let home = tempfile::tempdir().unwrap();
        let socket = codex_launch_control_socket(home.path());
        std::fs::create_dir_all(socket.parent().unwrap()).unwrap();
        let server = spawn_fake_server_at(&socket, |conn| {
            conn.handshake();
            assert_eq!(conn.expect_json()["method"], "initialize");
            conn.send_text(r#"{"id":1,"result":{}}"#);
            assert_eq!(conn.expect_json()["method"], "initialized");
            let requirements = conn.expect_json();
            assert_eq!(requirements["method"], "configRequirements/read");
            conn.send_text(
                &json!({
                    "id":requirements["id"],
                    "result":{"requirements":{"allowedWebSearchModes":["cached","disabled"]}}
                })
                .to_string(),
            );
            assert!(conn.read_client_frame().is_none());
        });
        let endpoint = VendorDaemonLaunchEvidence {
            config_home: home.path().into(),
            socket_identity: VendorDaemonLaunchEvidence::socket_identity(&socket),
            socket,
            peer_pid: Some(std::process::id()),
        };
        let error = provision_hosted_thread(
            &endpoint,
            Path::new("/fixture"),
            "fixture",
            None,
            None,
            &["--search".into()],
            CODEX_RPC_TIMEOUT,
        )
        .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("forbid the requested web-search mode")
        );
        server.join().unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn supervisor_allocation_refuses_a_changed_peer_before_sending_any_request() {
        let home = tempfile::tempdir().unwrap();
        let socket = codex_launch_control_socket(home.path());
        std::fs::create_dir_all(socket.parent().unwrap()).unwrap();
        let server = spawn_fake_server_at(&socket, |conn| {
            assert_eq!(conn.stream.read(&mut [0; 1]).unwrap(), 0)
        });
        let endpoint = VendorDaemonLaunchEvidence {
            config_home: home.path().into(),
            socket_identity: VendorDaemonLaunchEvidence::socket_identity(&socket),
            socket,
            peer_pid: Some(u32::MAX),
        };
        assert!(
            provision_hosted_thread(
                &endpoint,
                Path::new("/fixture"),
                "fixture",
                None,
                None,
                &[],
                CODEX_RPC_TIMEOUT
            )
            .is_err()
        );
        assert!(server.join().unwrap().is_empty());
    }

    #[test]
    fn initialize_version_uses_server_product_instead_of_client_comment() {
        assert_eq!(
            initialize_server_version(&json!({
                "userAgent": "codex_cli_rs/0.172.0-beta.2 (ferroloop; 0.1.0)"
            })),
            Some("0.172.0-beta.2")
        );
        assert_eq!(
            initialize_server_version(&json!({"serverInfo": {"version": "0.167.0"}})),
            Some("0.167.0")
        );
        assert_eq!(
            initialize_server_version(&json!({"userAgent": "codex/test"})),
            None
        );
    }

    #[test]
    fn daemon_version_observation_reads_only_the_initialize_exchange() {
        let home = tempfile::tempdir().unwrap();
        let socket = codex_launch_control_socket(home.path());
        std::fs::create_dir_all(socket.parent().unwrap()).unwrap();
        let (fake, server) = spawn_fake_server(home.path(), |conn| {
            conn.handshake();
            assert_eq!(
                conn.expect_json(),
                json!({
                    "id": 1,
                    "method": "initialize",
                    "params": {
                        "clientInfo": { "name": "codex_app_server_daemon", "version": "0.1.0" }
                    }
                })
            );
            conn.send_text(
                r#"{"id":1,"result":{"userAgent":"codex_cli_rs/0.172.0 (codex_app_server_daemon; 0.1.0)"}}"#,
            );
            conn.drain_until_eof();
        });
        std::os::unix::fs::symlink(fake, socket).unwrap();
        assert_eq!(
            CodexVersionAdapter
                .observe_daemon_version(home.path())
                .as_deref(),
            Some("0.172.0")
        );
        assert_eq!(server.join().unwrap().len(), 1);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn launched_daemon_observation_rejects_a_different_peer_before_the_handshake() {
        let home = tempfile::tempdir().unwrap();
        let socket = codex_launch_control_socket(home.path());
        std::fs::create_dir_all(socket.parent().unwrap()).unwrap();
        let server = spawn_fake_server_at(&socket, |conn| {
            assert_eq!(conn.stream.read(&mut [0; 1]).unwrap(), 0);
        });

        assert_eq!(
            CodexVersionAdapter.observe_launched_daemon_version(home.path(), 0),
            None
        );
        assert!(server.join().unwrap().is_empty());
    }

    #[test]
    fn submit_codex_turn_preflights_idle_thread_and_starts_turn() {
        for body in ["run tests", "\u{a0}/ClEaR ", "/new", "/compact now"] {
            let tmp = TempDir::new().unwrap();
            let (sock, server) = spawn_fake_server(tmp.path(), move |c| {
                c.handshake();
                assert_eq!(
                    c.expect_json(),
                    json!({
                        "id": 1,
                        "method": "initialize",
                        "params": { "clientInfo": { "name": "ferroloop", "version": "0.1.0" } }
                    })
                );
                c.send_text(r#"{"id":1,"result":{}}"#);
                assert_eq!(c.expect_json()["method"], "initialized");
                let read_req = c.expect_json();
                assert_eq!(read_req["method"], "thread/read");
                assert_eq!(read_req["params"]["threadId"], "thread-42");
                c.send_text(
                    r#"{"id":2,"result":{"thread":{"id":"thread-42","status":{"type":"idle"},"canAcceptDirectInput":true}}}"#,
                );
                let start_req = c.expect_json();
                assert_eq!(start_req["method"], "turn/start");
                assert_eq!(start_req["params"]["threadId"], "thread-42");
                assert_eq!(start_req["params"]["input"][0]["text"], body);
                c.send_text(r#"{"id":3,"result":{"turn":{"id":"turn-101"}}}"#);
                c.drain_until_eof();
            });

            let outcome = submit_codex_turn(&sock, "thread-42", body, CODEX_RPC_TIMEOUT);
            assert_eq!(
                outcome,
                TurnDeliveryOutcome::Accepted {
                    turn_id: Some("turn-101".into())
                },
                "{body:?}"
            );
            let frames = server.join().unwrap();
            assert!(frames.iter().all(|f| f.masked));
        }
    }

    #[test]
    fn submit_codex_turn_compacts_without_reading_or_starting_a_turn() {
        let tmp = TempDir::new().unwrap();
        let (sock, server) = spawn_fake_server(tmp.path(), |c| {
            c.handshake();
            assert_eq!(c.expect_json()["method"], "initialize");
            c.send_text(r#"{"id":1,"result":{}}"#);
            assert_eq!(c.expect_json()["method"], "initialized");
            assert_eq!(
                c.expect_json(),
                json!({
                    "id": 3,
                    "method": "thread/compact/start",
                    "params": { "threadId": " thread-42 " }
                })
            );
            c.send_text(r#"{"id":3,"result":{}}"#);
            c.drain_until_eof();
        });

        assert_eq!(
            submit_codex_turn(
                &sock,
                " thread-42 ",
                "\u{2003}/CoMpAcT\u{a0}",
                CODEX_RPC_TIMEOUT
            ),
            TurnDeliveryOutcome::Accepted { turn_id: None }
        );
        let frames = server.join().unwrap();
        assert!(frames.iter().all(|f| f.masked));
    }

    #[test]
    fn submit_codex_turn_returns_outcome_unknown_when_socket_closes_after_write() {
        let tmp = TempDir::new().unwrap();
        let (sock, server) = spawn_fake_server(tmp.path(), |c| {
            c.handshake();
            c.expect_json();
            c.send_text(r#"{"id":1,"result":{}}"#);
            c.expect_json();
            c.expect_json();
            c.send_text(
                r#"{"id":2,"result":{"thread":{"id":"thread-42","status":{"type":"idle"},"canAcceptDirectInput":true}}}"#,
            );
            // Receive `turn/start` and drop connection without replying.
            let start_req = c.expect_json();
            assert_eq!(start_req["method"], "turn/start");
        });

        let outcome = submit_codex_turn(&sock, "thread-42", "ambiguous turn", CODEX_RPC_TIMEOUT);
        assert!(
            matches!(
                outcome,
                TurnDeliveryOutcome::OutcomeUnknown { ref stage, .. } if stage == "turn/start"
            ),
            "expected OutcomeUnknown after turn/start write, got {outcome:?}"
        );
        server.join().unwrap();
    }

    #[test]
    fn native_interrupt_requires_turn_id_before_connecting() {
        let outcome = interrupt_codex_turn(Path::new("/absent"), "id", None, CODEX_RPC_TIMEOUT);
        assert!(
            matches!(outcome, TurnDeliveryOutcome::Rejected { reason } if reason.contains("turn ID"))
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn native_interrupt_preserves_the_requested_turn() {
        const ID: &str = "019df4e5-99d9-727b-926d-5b4c819270b7";
        for turn in ["turn-1", "stale"] {
            let tmp = TempDir::new().unwrap();
            let (sock, server) = spawn_fake_server(tmp.path(), move |c| {
                c.handshake();
                c.expect_json();
                c.send_text(r#"{"id":1,"result":{"userAgent":"client/0.180.0"}}"#);
                c.expect_json();
                c.expect_json();
                c.send_text(
                    &json!({"id":2,"result":{"thread":{"id":ID,"status":{"type":"active"}}}})
                        .to_string(),
                );
                c.expect_json();
                c.send_text(
                    r#"{"id":3,"result":{"data":[{"id":"turn-1","status":"inProgress"}]}}"#,
                );
                if turn == "turn-1" {
                    assert_eq!(
                        c.expect_json()["params"],
                        json!({"threadId":ID,"turnId":turn})
                    );
                    c.send_text(r#"{"id":4,"result":{}}"#);
                }
                c.drain_until_eof();
            });
            let result = interrupt_codex_turn(&sock, ID, Some(turn), CODEX_RPC_TIMEOUT);
            assert_eq!(result.is_accepted(), turn == "turn-1");
            server.join().unwrap();
        }
    }

    #[test]
    fn steer_codex_turn_enforces_expected_turn_id_and_handles_protocol_rejection() {
        let tmp = TempDir::new().unwrap();
        let (sock, server) = spawn_fake_server(tmp.path(), |c| {
            c.handshake();
            c.expect_json();
            c.send_text(r#"{"id":1,"result":{}}"#);
            c.expect_json();
            c.expect_json();
            c.send_text(
                r#"{"id":2,"result":{"thread":{"id":"thread-9","status":{"type":"active"},"canAcceptDirectInput":true}}}"#,
            );
            c.expect_json();
            c.send_text(r#"{"id":3,"result":{"data":[{"id":"turn-7","status":"inProgress"}]}}"#);
            let steer_req = c.expect_json();
            assert_eq!(steer_req["method"], "turn/steer");
            assert_eq!(steer_req["params"]["expectedTurnId"], "turn-7");
            c.send_text(r#"{"id":4,"result":{"turnId":"turn-7"}}"#);
            c.drain_until_eof();
        });

        let outcome = steer_codex_turn(
            &sock,
            "thread-9",
            Some("turn-7"),
            "steer input",
            CODEX_RPC_TIMEOUT,
        );
        assert_eq!(
            outcome,
            TurnDeliveryOutcome::Accepted {
                turn_id: Some("turn-7".into())
            }
        );
        server.join().unwrap();

        // Caller expectedTurnId mismatch is rejected during preflight before writing turn/steer.
        let (sock_mismatch, server_mismatch) = spawn_fake_server(tmp.path(), |c| {
            c.handshake();
            c.expect_json();
            c.send_text(r#"{"id":1,"result":{}}"#);
            c.expect_json();
            c.expect_json();
            c.send_text(
                r#"{"id":2,"result":{"thread":{"id":"thread-9","status":{"type":"active"},"canAcceptDirectInput":true}}}"#,
            );
            c.expect_json();
            c.send_text(r#"{"id":3,"result":{"data":[{"id":"turn-8","status":"inProgress"}]}}"#);
            c.drain_until_eof();
        });
        let mismatch = steer_codex_turn(
            &sock_mismatch,
            "thread-9",
            Some("turn-7"),
            "steer input",
            CODEX_RPC_TIMEOUT,
        );
        assert!(
            mismatch.is_rejected(),
            "expected Rejected, got {mismatch:?}"
        );
        let log = server_mismatch.join().unwrap();
        assert!(
            !log.iter()
                .filter(|f| f.opcode == OP_TEXT)
                .any(|f| f.json()["method"] == "turn/steer"),
            "turn/steer must not be sent when caller expectedTurnId mismatches active turn"
        );
    }

    #[test]
    fn provisioned_archive_retry_requires_absence_of_the_requested_thread() {
        let rejected = |message| json!({"code":-32600, "message":message});
        for message in [
            "thread not found: t-9",
            "thread already archived: t-9",
            "no rollout found for thread id t-9",
            "thread already archived",
        ] {
            assert!(archive_already_applied(&rejected(message), "t-9"));
        }
        for message in [
            "method not found",
            "thread not found: t-99",
            "archive directory not found",
            "failed to check whether thread already archived",
        ] {
            assert!(!archive_already_applied(&rejected(message), "t-9"));
        }
    }

    #[test]
    fn archive_sends_native_thread_archive_rpc_for_owned_thread_id() {
        let tmp = TempDir::new().unwrap();
        let (sock, server) = spawn_fake_server(tmp.path(), |c| {
            c.handshake();
            assert_eq!(c.expect_json()["method"], "initialize");
            c.send_text(r#"{"id":1,"result":{}}"#);
            assert_eq!(c.expect_json()["method"], "initialized");
            let archive_req = c.expect_json();
            assert_eq!(archive_req["method"], "thread/archive");
            assert_eq!(archive_req["params"]["threadId"], "thread-archive-99");
            c.send_text(r#"{"id":2,"result":{}}"#);
            c.drain_until_eof();
        });

        let mut target = TeardownTarget {
            binding: ferrohost_contracts::AdapterIdentityBinding::new(
                "codex:test",
                1,
                "Test.codex",
                None,
            )
            .with_vendor_session_id("other-thread"),
            vendor_session_id: Some("  ".into()),
            control_endpoint: Some(format!("  unix://{}  ", sock.display())),
            home_dir: Some(tmp.path().to_owned()),
        };
        assert_eq!(
            archive_codex_target(&target, CODEX_RPC_TIMEOUT),
            Err(VendorAdapterError::MissingSessionIdentity {
                vendor: "codex".into(),
                reason: "Codex archive requires an explicit owned thread_id".into(),
            })
        );
        target.vendor_session_id = Some("  thread-archive-99  ".into());
        let outcome = archive_codex_target(&target, CODEX_RPC_TIMEOUT).expect("archive succeeds");
        assert_eq!(outcome, TeardownOutcome::Completed);

        let frames = server.join().unwrap();
        let methods: Vec<String> = frames
            .iter()
            .filter(|f| f.opcode == OP_TEXT)
            .map(|f| f.json()["method"].as_str().unwrap().to_string())
            .collect();
        assert_eq!(methods, ["initialize", "initialized", "thread/archive"]);
    }

    fn captured_launch_auth() -> Value {
        serde_json::from_str(include_str!(
            "../tests/fixtures/codex-0.172.0-launch-sign-in.json"
        ))
        .unwrap()
    }

    fn replay_launch_auth(replies: Vec<Value>) -> Option<LaunchSignInIssue> {
        let home = tempfile::tempdir().unwrap();
        let socket = codex_launch_control_socket(home.path());
        std::fs::create_dir_all(socket.parent().unwrap()).unwrap();
        let project = home.path().join("project");
        let cwd = project.clone();
        let replies_count = replies.len();
        let server = spawn_fake_server_at(&socket, move |conn| {
            conn.handshake();
            assert_eq!(
                conn.expect_json(),
                json!({
                    "id": 1,
                    "method": "initialize",
                    "params": {"clientInfo": {"name": "ferroloop", "version": "0.1.0"}},
                })
            );
            let mut replies = replies.into_iter();
            conn.send_text(&replies.next().unwrap().to_string());
            assert_eq!(conn.expect_json()["method"], "initialized");
            let expected_requests = [
                json!({"id": 2, "method": "config/read", "params": {"cwd": cwd}}),
                json!({
                    "id": 3,
                    "method": "getAuthStatus",
                    "params": {"includeToken": false, "refreshToken": false},
                }),
                json!({
                    "id": 4,
                    "method": "account/rateLimits/read",
                    "params": {"excludeResetCreditDetails": true},
                }),
            ];
            for (reply, expected_request) in replies.zip(expected_requests) {
                assert_eq!(conn.expect_json(), expected_request);
                conn.send_text(&reply.to_string());
            }
            conn.drain_until_eof();
        });
        let issue = probe_codex_launch_auth(home.path(), &project);
        let frames = server.join().unwrap();
        // One initialize notification in addition to the correlated request/reply pairs.
        assert_eq!(
            frames
                .iter()
                .filter(|frame| frame.opcode == OP_TEXT)
                .count(),
            replies_count + 1
        );
        issue
    }

    #[test]
    fn launch_auth_accepts_the_captured_and_newer_compatible_daemon_replies() {
        let capture = captured_launch_auth();
        let mut newer_initialize = capture["initialize"].clone();
        newer_initialize["result"]["userAgent"] =
            json!("latched-client/0.173.0+build (ferroloop; 0.1.0)");
        for initialize in [capture["initialize"].clone(), newer_initialize] {
            assert_eq!(
                replay_launch_auth(vec![
                    initialize,
                    capture["config_read"].clone(),
                    capture["get_auth_status"].clone(),
                    capture["account_rate_limits_read"].clone(),
                ]),
                None
            );
        }
    }

    #[test]
    fn launch_auth_classifies_only_correlated_rate_limit_results() {
        use LaunchSignInIssue::{Inconclusive, NotSignedIn, Rejected};

        const AUTH_REJECTION: &str = "failed to fetch codex rate limits: GET https://chatgpt.com/backend-api/wham/usage failed: 401 Unauthorized; content-type=application/json; body=private detail";
        let responses = [
            (
                json!({"id": 4, "error": {"code": -32603, "message": AUTH_REJECTION}}),
                Rejected,
            ),
            (
                json!({"id": 4, "error": {"code": -32600, "message": "chatgpt authentication required to read rate limits"}}),
                NotSignedIn,
            ),
            (
                json!({"id": 4, "error": {"code": -32600, "message": "codex account authentication required to read rate limits"}}),
                NotSignedIn,
            ),
            (
                json!({"id": 4, "error": {"code": -32600, "message": "chatgpt authentication required to read rate limits: additional text"}}),
                Inconclusive,
            ),
            (
                json!({"id": 4, "error": {"code": -32603, "message": AUTH_REJECTION.replace("chatgpt.com", "other.example")}}),
                Inconclusive,
            ),
            (
                json!({"id": 4, "error": {"code": -32601, "message": "method not found"}}),
                Inconclusive,
            ),
            (
                json!({"id": 4, "error": {"code": -32603, "message": "failed to fetch codex rate limits: GET https://chatgpt.com/backend-api/wham/usage failed: 503 Service Unavailable; content-type=application/json; body=failed: 401 Unauthorized; content-type=application/json"}}),
                Inconclusive,
            ),
            (
                json!({"id": 5, "error": {"code": -32603, "message": AUTH_REJECTION}}),
                Inconclusive,
            ),
            (
                json!({"id": 4, "error": {"code": -32603, "message": AUTH_REJECTION}, "result": {}}),
                Inconclusive,
            ),
            (json!({"id": 4, "result": {"rateLimits": {}}}), Inconclusive),
            (
                json!({"id": 4, "result": {"rateLimits": {"newField": true}, "rateLimitsByLimitId": {"codex": {"newField": true}}}}),
                Inconclusive,
            ),
            (
                json!({"id": 4, "result": {"rateLimits": {"limitId": "codex", "primary": null, "secondary": null}, "rateLimitsByLimitId": {"codex": true}}}),
                Inconclusive,
            ),
        ];
        let mut capture = captured_launch_auth();
        capture["initialize"]["result"]["userAgent"] = json!("codex-tui/0.173.0");
        for (response, expected) in responses {
            assert_eq!(
                replay_launch_auth(vec![
                    capture["initialize"].clone(),
                    capture["config_read"].clone(),
                    capture["get_auth_status"].clone(),
                    response,
                ]),
                Some(expected)
            );
        }
    }

    #[test]
    fn launch_auth_accepts_any_numeric_used_percent_and_rejects_non_numbers() {
        let capture = captured_launch_auth();
        for (used_percent, expected) in [
            (json!(12.5), None),
            (json!(12), None),
            (json!("12.5"), Some(LaunchSignInIssue::Inconclusive)),
            (json!(null), Some(LaunchSignInIssue::Inconclusive)),
        ] {
            let mut reply = capture["account_rate_limits_read"].clone();
            reply["result"]["rateLimits"]["primary"]["usedPercent"] = used_percent.clone();
            reply["result"]["rateLimitsByLimitId"]["codex"]["primary"]["usedPercent"] =
                used_percent.clone();
            assert_eq!(
                replay_launch_auth(vec![
                    capture["initialize"].clone(),
                    capture["config_read"].clone(),
                    capture["get_auth_status"].clone(),
                    reply,
                ]),
                expected,
                "usedPercent {used_percent}"
            );
        }
    }

    #[test]
    fn launch_auth_skips_usage_for_other_providers_or_auth_modes() {
        let capture = captured_launch_auth();
        for (field, value) in [
            ("model_provider", "custom"),
            ("chatgpt_base_url", "https://other.example"),
            ("openai_base_url", "https://other.example"),
        ] {
            let mut config = capture["config_read"].clone();
            config["result"]["config"][field] = json!(value);
            assert_eq!(
                replay_launch_auth(vec![capture["initialize"].clone(), config]),
                None
            );
        }
        for method in [
            "apikey",
            "agentIdentity",
            "personalAccessToken",
            "chatgptAuthTokens",
            "headers",
            "bedrockApiKey",
            "bedrockAccessKeys",
        ] {
            let mut auth = capture["get_auth_status"].clone();
            auth["result"]["authMethod"] = json!(method);
            assert_eq!(
                replay_launch_auth(vec![
                    capture["initialize"].clone(),
                    capture["config_read"].clone(),
                    auth,
                ]),
                None
            );
        }
    }

    #[test]
    fn launch_auth_reports_daemon_sign_in_status_before_checking_rate_limits() {
        use LaunchSignInIssue::{Inconclusive, NotSignedIn};

        let capture = captured_launch_auth();
        for (status, expected) in [
            (
                json!({"authMethod": null, "authToken": null, "requiresOpenaiAuth": true}),
                Some(NotSignedIn),
            ),
            (
                json!({"authMethod": null, "authToken": null, "requiresOpenaiAuth": false}),
                None,
            ),
            (json!({"requiresOpenaiAuth": true}), Some(Inconclusive)),
            (json!({"authMethod": null}), Some(Inconclusive)),
            (
                json!({"authMethod": "unknown-mode", "requiresOpenaiAuth": true}),
                Some(Inconclusive),
            ),
        ] {
            assert_eq!(
                replay_launch_auth(vec![
                    capture["initialize"].clone(),
                    capture["config_read"].clone(),
                    json!({"id": 3, "result": status}),
                ]),
                expected
            );
        }
    }

    #[test]
    fn launch_auth_does_not_query_unknown_daemon_versions_or_config_shapes() {
        let capture = captured_launch_auth();
        for user_agent in [
            "codex-tui/0.171.9",
            "codex-tui/0.172.0-beta.1",
            "codex-tui/0.173",
            "/0.173.0",
            "unknown",
        ] {
            assert_eq!(
                replay_launch_auth(vec![json!({"id": 1, "result": {"userAgent": user_agent}})]),
                Some(LaunchSignInIssue::Inconclusive)
            );
        }
        for config in [
            json!({}),
            json!({"model_provider": 0}),
            json!({"model_provider": "custom"}),
            json!({"model_provider": null, "chatgpt_base_url": "https://other.example"}),
            Value::Null,
        ] {
            assert_eq!(
                replay_launch_auth(vec![
                    capture["initialize"].clone(),
                    json!({"id": 2, "result": {"config": config}}),
                ]),
                Some(LaunchSignInIssue::Inconclusive)
            );
        }
    }

    #[test]
    fn launch_auth_reports_an_unresponsive_daemon_as_inconclusive() {
        let home = tempfile::tempdir().unwrap();
        let socket = codex_launch_control_socket(home.path());
        std::fs::create_dir_all(socket.parent().unwrap()).unwrap();
        let server = spawn_fake_server_at(&socket, |conn| {
            conn.handshake();
            assert_eq!(conn.expect_json()["method"], "initialize");
            conn.drain_until_eof();
        });
        assert_eq!(
            probe_codex_launch_auth(home.path(), home.path()),
            Some(LaunchSignInIssue::Inconclusive)
        );
        server.join().unwrap();
    }

    #[test]
    fn launch_prerequisite_detail_is_bounded_and_single_line() {
        let refusal = codex_prerequisite_refusal(Path::new(&"é\n".repeat(400)), "PermissionDenied");
        assert_eq!(refusal.code, "codex_app_server_unavailable");
        assert!(refusal.detail.len() <= 512);
        assert!(!refusal.detail.chars().any(char::is_control));
        assert!(refusal.detail.ends_with("PermissionDenied"));
    }

    // CI only: private Unix socket; never run under the local #539 restriction.
    #[test]
    fn launch_prerequisite_refuses_missing_and_stale_socket_and_accepts_listener() {
        let home = tempfile::tempdir().unwrap();
        let socket = codex_launch_control_socket(home.path());
        std::fs::create_dir_all(socket.parent().unwrap()).unwrap();
        let missing = preflight_hosted_codex_daemon(Some(home.path())).unwrap_err();
        assert_eq!(missing.code, "codex_app_server_unavailable");
        let listener = std::os::unix::net::UnixListener::bind(&socket).unwrap();
        let evidence = preflight_hosted_codex_daemon(Some(home.path())).unwrap();
        assert_eq!(evidence.config_home, home.path());
        assert_eq!(evidence.socket, socket);
        assert_eq!(
            evidence.socket_identity,
            VendorDaemonLaunchEvidence::socket_identity(&socket)
        );
        assert!(evidence.socket_identity.is_some());
        #[cfg(target_os = "linux")]
        assert_eq!(evidence.peer_pid, Some(std::process::id()));
        drop(listener);
        // Poll for refusal in case a concurrent fork still holds the listener descriptor.
        let deadline = Instant::now() + Duration::from_secs(5);
        let stale = loop {
            if let Err(refusal) = preflight_hosted_codex_daemon(Some(home.path()))
                && refusal.detail.ends_with("ConnectionRefused")
            {
                break refusal;
            }
            assert!(
                Instant::now() < deadline,
                "stale socket did not refuse connections within 5s"
            );
            std::thread::sleep(Duration::from_millis(25));
        };
        assert_eq!(stale.code, missing.code);
        assert!(stale.detail.ends_with("ConnectionRefused"));
    }
    #[test]
    fn launch_prerequisite_expired_deadline_refuses_before_socket_io() {
        let deadline = Instant::now() - Duration::from_millis(1);
        let err = connect_unix_with_deadline(Path::new("/not-opened/control.sock"), deadline)
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
    }

    // CI only: Linux enforces write permission on a pathname Unix socket.
    #[cfg(target_os = "linux")]
    #[test]
    fn launch_prerequisite_refuses_socket_without_connect_permission() {
        use std::os::unix::fs::PermissionsExt;
        if unsafe { libc::geteuid() } == 0 {
            return;
        }
        let home = tempfile::tempdir().unwrap();
        let socket = codex_launch_control_socket(home.path());
        std::fs::create_dir_all(socket.parent().unwrap()).unwrap();
        let _listener = std::os::unix::net::UnixListener::bind(&socket).unwrap();
        std::fs::set_permissions(&socket, std::fs::Permissions::from_mode(0o000)).unwrap();
        let refusal = preflight_hosted_codex_daemon(Some(home.path())).unwrap_err();
        assert!(refusal.detail.ends_with("PermissionDenied"));
    }

    // CI only: an occupied listener backlog must not hang launch preflight.
    #[cfg(target_os = "linux")]
    #[test]
    fn launch_prerequisite_full_backlog_is_bounded() {
        use socket2::{Domain, SockAddr, Socket, Type};
        let home = tempfile::tempdir().unwrap();
        let socket = codex_launch_control_socket(home.path());
        std::fs::create_dir_all(socket.parent().unwrap()).unwrap();
        let listener = Socket::new(Domain::UNIX, Type::STREAM, None).unwrap();
        listener.bind(&SockAddr::unix(&socket).unwrap()).unwrap();
        listener.listen(0).unwrap();
        let _queued = UnixStream::connect(&socket).unwrap();
        let start = Instant::now();
        assert!(preflight_hosted_codex_daemon(Some(home.path())).is_err());
        assert!(start.elapsed() < Duration::from_secs(2));
    }
}
