//! Local Unix domain socket server/client (`fl-wire.sock`) and multi-peer WebSocket relay daemon (spec §3.3, §3.4).
//!
//! After a crash, an accepted pending message may or may not have been pushed before its
//! receipt was updated. Startup does not scan or replay these ambiguous messages; they remain
//! readable in the inbox for manual recovery. A no-route delivery likewise stays in the inbox
//! after its worker exits; a later push can overtake it. A live recipient worker preserves its
//! queued push order. Durable backlog ordering and dispatch claims are deferred to Record #143.
//!
//! If a delivery is unresolved or a recipient exceeds its in-memory dispatch limit, later
//! sends to that recipient remain in its inbox for the lifetime of this daemon. The operator
//! can read and acknowledge them; the daemon does not replay them automatically. A separate
//! bound limits tracked recipient queues independently of the active worker limit. Once both
//! tracked-queue and overflow-fence metadata bounds are exhausted, new recipients remain pending
//! too; already-tracked recipients continue to use their own queues.

use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::{self, Receiver, Sender, SyncSender};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use fl_core::agent::{AgentRecord, AgentRole, AgentStatus, RegistryEvent};
use fl_core::at::At;
use fl_core::ferrowire::{
    DeliveryReceipt, DeliveryStatus, SendWireArgs, TreeWireImport, WireDeliveryClaim,
    WireDeliveryClaimGuard, WireDeliveryRuntime, WireFilter, WireImportRejectReason,
    WireImportReport, WireInboxItem, WireMessage, hosted_codex_runtime_slug,
};
use fl_core::ids::MessageId;
use fl_core::iri::Iri;
use fl_core::state::{StateConcern, StatePayload, StateScope};
use fl_core::store::{AgentRegistry, MessageStore, StateStore, StoreError, WireReceiptSnapshot};
use fl_store::AnyStore;
use fl_store::registry_authority::{RegistryAuthorityGuard, RegistryAuthorityIdentity};
use serde::{Deserialize, Serialize};

pub use crate::codex_control::{
    CODEX_QUEUE_INSPECT_TIMEOUT, CODEX_QUEUE_LIST_LIMIT, CodexQueueInspection,
    CodexRouteQueueStatus, MIN_CODEX_QUEUE_RPC_VERSION, parse_uuid_v7_unix_ms,
};
// Keep the previous public constant name available to library callers.
pub use crate::codex_control::MIN_CODEX_QUEUE_RPC_VERSION as VERIFIED_CODEX_QUEUE_RPC_VERSION;
use crate::dispatch_diagnostics::{
    DiagnosticsState, DispatchCallOutcome, DispatchDiagnostics, DispatchReport, FailureStage,
    FenceDiagnostic, FenceReason, FenceRecoveryAttempt, FenceRecoveryOutcome,
    RouteRegistrationDiagnostic, SuppressionPhase,
};
use crate::dispatcher::{
    DirectAdmission, RecoveryReadiness, RecoveryTarget, claim_direct_route,
    dispatch_message_for_recipient_on_recovery_target, dispatch_message_for_recipient_with_report,
    hosted_native_control_pending, permits_direct_hosted_route, probe_retained_fence_readiness,
    write_dispatch_receipt,
};
use crate::hosted_socket_hook::HostedClaudeHook;
use crate::identity::{
    HostedCodexAssistantBinding, LockedRouteSnapshot, RouteEntry, RouteTable, VendorRoute,
    hosted_codex_assistant_binding, hosted_codex_delivery_binding, normalize_persona,
};
use crate::peer::{DirectDeliveryProof, PeerFrame, handshake_peer_with_cursors};
use crate::recipient_backlog::{
    RecipientAssignments, RecipientBacklog, acknowledge_inbox_receipt, allows_daemon_dispatch,
    collect_recipient_backlog, list_inbox_for_ack, receipt_admission_time, select_exact_receipt,
};
use crate::ws::{MAX_FRAME_PAYLOAD, WsError, WsOpcode, WsStream};

#[cfg(test)]
mod dependent_delivery;

/// How long a [`LocalClient`] waits for `fl wire daemon` to read a request or answer it: the
/// socket's read and write timeout. A daemon's store is a remote FerroStore, so a reply can take
/// many store round trips. It does not bound the connect: a missing socket, or one nothing
/// listens on, still fails at once. Only a daemon that accepts and then is slow or hung makes a
/// caller wait this long. [`LocalClient::wait_for_event`] sets its own read timeout.
pub const DEFAULT_LOCAL_RPC_TIMEOUT: Duration = Duration::from_secs(5);

/// Longest request line the daemon reads from a local client: a send carries at most a 256 KiB
/// body, which JSON escaping can at most roughly six-fold, plus the other fields.
pub const MAX_LOCAL_REQUEST_BYTES: u64 = 2 * 1024 * 1024;

/// How many inbound peer connections may be open (handshaking or synced) at once.
pub const MAX_INBOUND_PEER_CONNECTIONS: usize = 64;

/// Lock `m`, recovering the data if a panicking thread poisoned it. The daemon's state stays
/// consistent across a panic (every update is one statement), and a poisoned lock must not turn
/// one failed connection thread into a daemon that panics on every later request.
fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Write one daemon warning line to stderr, where the daemon's other diagnostics go. A test
/// build also records the line, so a test can assert what was warned without capturing stderr.
fn warn(line: &str) {
    #[cfg(test)]
    tests::WARNINGS.with(|w| w.borrow_mut().push(line.to_string()));
    eprintln!("fl-wire: warning: {line}");
}

/// The longest a peer-supplied string may be in a warning line, in characters.
const WARN_FIELD_MAX_CHARS: usize = 80;

/// How many skipped items one warning line lists before it says "and N more".
const WARN_MAX_LISTED_SKIPS: usize = 10;

/// Render a peer-controlled string for a warning line: control characters are escaped, so a peer
/// cannot inject terminal escapes or new lines, and the text is cut to `WARN_FIELD_MAX_CHARS`
/// characters with an ellipsis, so a peer cannot make one line unbounded.
fn sanitize_for_warning(text: &str) -> String {
    let mut out = String::new();
    for (count, c) in text.chars().enumerate() {
        if count == WARN_FIELD_MAX_CHARS {
            out.push('\u{2026}');
            break;
        }
        if c.is_control() {
            out.extend(c.escape_default());
        } else {
            out.push(c);
        }
    }
    out
}

/// The warning for one peer import that skipped something or failed, or `None` for a clean one.
/// Lists message ids and the reason for each skip, never a message body or its validation text.
/// The peer label and ids come from the peer, so they are escaped and cut (see
/// `sanitize_for_warning`), and at most `WARN_MAX_LISTED_SKIPS` skips are listed.
fn import_warning(
    peer: &str,
    frame: &str,
    result: &Result<WireImportReport, fl_core::store::StoreError>,
) -> Option<String> {
    let peer = sanitize_for_warning(peer);
    match result {
        Ok(report) if report.is_clean() => None,
        Ok(report) => {
            let mut skipped: Vec<String> = report
                .rejected
                .iter()
                .take(WARN_MAX_LISTED_SKIPS)
                .map(|r| {
                    format!(
                        "{} {} ({})",
                        if r.is_receipt {
                            "receipt for"
                        } else {
                            "message"
                        },
                        sanitize_for_warning(r.message_id.as_str()),
                        sanitize_for_warning(&r.reason.to_string())
                    )
                })
                .collect();
            let unlisted = report.rejected.len().saturating_sub(WARN_MAX_LISTED_SKIPS);
            if unlisted > 0 {
                skipped.push(format!("and {unlisted} more"));
            }
            Some(format!(
                "{frame} from {peer}: skipped {} item(s), imported {} message(s) and {} receipt(s): {}",
                report.rejected.len(),
                report.imported_messages,
                report.imported_receipts,
                skipped.join("; ")
            ))
        }
        Err(e) => Some(format!(
            "{frame} from {peer}: import failed: {}",
            sanitize_for_warning(&e.to_string())
        )),
    }
}

/// A claimed slot among `limit`; the slot is released on drop.
struct SlotGuard<'a> {
    counter: &'a AtomicUsize,
}

impl<'a> SlotGuard<'a> {
    fn try_claim(counter: &'a AtomicUsize, limit: usize) -> Option<Self> {
        let mut current = counter.load(Ordering::Relaxed);
        loop {
            if current >= limit {
                return None;
            }
            match counter.compare_exchange_weak(
                current,
                current + 1,
                Ordering::AcqRel,
                Ordering::Relaxed,
            ) {
                Ok(_) => return Some(Self { counter }),
                Err(seen) => current = seen,
            }
        }
    }
}

impl Drop for SlotGuard<'_> {
    fn drop(&mut self) {
        self.counter.fetch_sub(1, Ordering::AcqRel);
    }
}

pub fn default_socket_path_with(
    xdg_runtime_dir: Option<&std::ffi::OsStr>,
    run_user_dir: Option<&Path>,
    home: Option<&std::ffi::OsStr>,
) -> PathBuf {
    if let Some(rt) = crate::identity::runtime_dir_path_with(xdg_runtime_dir, run_user_dir) {
        return rt.join("fl-wire.sock");
    }
    if let Some(home) = home.filter(|s| !s.is_empty()) {
        let p = PathBuf::from(home);
        if p.is_absolute() {
            return p.join(".cache").join("fl").join("wire.sock");
        }
    }
    PathBuf::from("/tmp/fl-wire.sock")
}

pub fn default_socket_path() -> PathBuf {
    if let Some(rt) = crate::identity::runtime_dir_path() {
        return rt.join("fl-wire.sock");
    }
    default_socket_path_with(None, None, std::env::var_os("HOME").as_deref())
}

#[cfg(unix)]
pub fn default_socket_path_for_root(
    xdg_runtime_dir: Option<&std::ffi::OsStr>,
    run_user_root: &Path,
    home: Option<&std::ffi::OsStr>,
    expected_uid: u32,
) -> PathBuf {
    let probed = crate::identity::probe_run_user_dir(run_user_root, expected_uid);
    default_socket_path_with(xdg_runtime_dir, probed.as_deref(), home)
}

pub fn resolve_socket_path(
    explicit: Option<&Path>,
    configured: Option<&Path>,
    explicit_db: Option<&Path>,
) -> PathBuf {
    if let Some(p) = explicit {
        return p.to_path_buf();
    }
    if let Some(s) = std::env::var_os("FL_WIRE_SOCKET") {
        let p = PathBuf::from(s);
        if p.is_absolute() {
            return p;
        }
    }
    if let Some(p) = configured {
        return p.to_path_buf();
    }
    if let Some(dir) = explicit_db
        .and_then(|p| p.parent())
        .filter(|d| !d.as_os_str().is_empty())
    {
        return dir.join("fl-wire.sock");
    }
    default_socket_path()
}

fn now_at() -> At {
    let millis = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64;
    At::from_unix_millis(millis)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum LocalRequest {
    Send {
        args: SendWireArgs,
    },
    Read {
        filter: WireFilter,
        ack: bool,
    },
    Ack {
        message_ids: Vec<MessageId>,
        recipient: String,
    },
    AckExact {
        message_id: MessageId,
        recipient_id: Iri,
    },
    AckWorkspaceReceipt {
        registry: RegistryAuthorityIdentity,
        message_id: MessageId,
        recipient: String,
    },
    RegisterRoute {
        persona: String,
        route: VendorRoute,
        #[serde(default)]
        explicit: bool,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        replace: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        hosted_id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        hydration_generation: Option<String>,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        hosted_session_verified: bool,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        unverified_process: bool,
    },
    RegisterWorkspaceRoute {
        registry: RegistryAuthorityIdentity,
        expected_agent: Option<AgentRecord>,
        #[serde(flatten)]
        registration: WorkspaceRouteRegistration,
    },
    RegisterRouteWithReceipt {
        #[serde(flatten)]
        registration: WorkspaceRouteRegistration,
    },
    RegisterHostedClaudeRoute {
        registry: RegistryAuthorityIdentity,
        claim: HostedClaudeHook,
        route: VendorRoute,
    },
    ReadHostedClaudeInbox {
        registry: RegistryAuthorityIdentity,
        claim: HostedClaudeHook,
    },
    RecordRegistrationDiagnostic {
        diagnostic: RouteRegistrationDiagnostic,
    },
    RefreshRoutes,
    UnregisterRoute {
        persona: String,
    },
    Subscribe {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        recipient: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        correlation_id: Option<MessageId>,
    },
    Status {
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        include_codex_queues: bool,
    },
    RecipientBacklog,
    Shutdown,
}

/// Local route publication paired with an agent registration in the same workspace.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkspaceRouteRegistration {
    pub persona: String,
    pub route: VendorRoute,
    pub explicit: bool,
    pub replace: bool,
    pub hosted_id: Option<String>,
    pub hydration_generation: Option<String>,
    pub hosted_session_verified: bool,
    pub unverified_process: bool,
}

impl LocalRequest {
    pub fn register(persona: impl Into<String>, route: VendorRoute, explicit: bool) -> Self {
        Self::RegisterRoute {
            persona: persona.into(),
            route,
            explicit,
            replace: false,
            hosted_id: None,
            hydration_generation: None,
            hosted_session_verified: false,
            unverified_process: false,
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PeerCred {
    pub pid: Option<u32>,
    pub ppid: Option<u32>,
    pub start_time: Option<u64>,
}

pub(crate) fn extract_peer_cred(stream: &UnixStream) -> PeerCred {
    #[cfg(target_os = "linux")]
    {
        use std::os::fd::AsRawFd;
        let mut cred: libc::ucred = unsafe { std::mem::zeroed() };
        let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
        let rc = unsafe {
            libc::getsockopt(
                stream.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_PEERCRED,
                (&raw mut cred).cast::<libc::c_void>(),
                &raw mut len,
            )
        };
        if rc == 0 && len == std::mem::size_of::<libc::ucred>() as libc::socklen_t && cred.pid > 0 {
            let pid = cred.pid as u32;
            let (ppid, start_time) = crate::identity::proc_ppid_and_start_time(pid)
                .map(|(p, st)| (Some(p), Some(st)))
                .unwrap_or((None, None));
            return PeerCred {
                pid: Some(pid),
                ppid,
                start_time,
            };
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = stream;
    }
    PeerCred::default()
}

// Read the hosted reference from the daemon's store, never from a route or client claim.
// Missing, unavailable, or pid-less records retain the existing unverified behavior.
type HostedReference = (u32, Option<u64>);
type RecoveryHostLookup<S> =
    fn(&S, &str, &RouteEntry) -> Result<Option<RecoveryHostBinding>, FenceRecoveryOutcome>;

#[derive(Debug, PartialEq, Eq)]
struct RecoveryHostBinding {
    session_id: String,
    runtime_leader_pid: Option<u32>,
    startup_confirmed: bool,
}

fn recovery_host_session<S: StateStore>(
    store: &S,
    recipient: &str,
    route: &RouteEntry,
) -> Result<Option<RecoveryHostBinding>, FenceRecoveryOutcome> {
    use FenceRecoveryOutcome::HostedBindingUnavailable;

    let vendor = route.route.canonical_vendor();
    let slug = format!("hosted-session-{vendor}-{recipient}");
    let state = store
        .get_state_by_key(&StateScope::Workspace, StateConcern::Runtime, &slug)
        .map_err(|_| HostedBindingUnavailable)?;
    let claims_host = route.hosted_id.is_some() || route.hydration_generation.is_some();
    let Some(state) = state else {
        return if claims_host {
            Err(HostedBindingUnavailable)
        } else {
            Ok(None)
        };
    };
    let StatePayload::Runtime(runtime) = state.payload else {
        return Err(HostedBindingUnavailable);
    };
    let value = &runtime.value;
    if !claims_host && value["hosted"].as_bool() == Some(false) {
        return Ok(None);
    }
    let matching_identity = |raw: Option<&str>| {
        raw.and_then(|id| crate::identity::parse_hosted_identity(id).ok())
            .is_some_and(|(v, p)| v == vendor && p == recipient)
    };
    let generation = value["hydration_generation"]
        .as_str()
        .filter(|g| !g.is_empty());
    if !matching_identity(route.hosted_id.as_deref())
        || !matching_identity(value["session_id"].as_str())
        || !value["persona"]
            .as_str()
            .is_some_and(|name| name.eq_ignore_ascii_case(recipient))
        || value["vendor"]
            .as_str()
            .map(crate::identity::canonical_vendor_id)
            != Some(vendor)
        || generation.is_none()
        || generation != route.hydration_generation.as_deref()
        || value["vendor_session_id"]
            .as_str()
            .filter(|id| crate::identity::is_native_session_id(id))
            .is_some_and(|id| {
                !route
                    .route
                    .session_identity()
                    .is_some_and(|(_, registered)| registered == id)
            })
    {
        return Err(HostedBindingUnavailable);
    }
    if value["status"].as_str() != Some("running") {
        return Err(FenceRecoveryOutcome::DeadRoute);
    }
    let host_session_id = value["host_session_id"].as_str();
    if !matching_identity(host_session_id) {
        return Err(HostedBindingUnavailable);
    }
    Ok(host_session_id.map(|session_id| RecoveryHostBinding {
        session_id: session_id.to_owned(),
        runtime_leader_pid: value["runtime_leader_pid"]
            .as_u64()
            .and_then(|raw| u32::try_from(raw).ok())
            .filter(|pid| *pid > 0),
        startup_confirmed: value["hydration_status"].as_str() == Some("confirmed"),
    }))
}
type HostedCodexLookup<S> = fn(&S, &str) -> Result<Option<HostedCodexAssistantBinding>, StoreError>;
type HostedCodexDeliveryLookup<S> = fn(
    &S,
    &str,
) -> Result<
    (
        Option<HostedCodexAssistantBinding>,
        Option<WireDeliveryRuntime>,
    ),
    StoreError,
>;
type HostedLookup<S> = fn(&S, &str, &str, Option<&str>, Option<&str>) -> Option<HostedReference>;

fn hosted_reference<S: StateStore>(
    store: &S,
    persona: &str,
    vendor: &str,
    _hosted_id: Option<&str>,
    _generation: Option<&str>,
) -> Option<HostedReference> {
    if !crate::vendor_adapter::tool_processes_descend_from_cli(vendor) {
        return None;
    }
    let slug = format!("hosted-session-{vendor}-{persona}");
    let entry = store
        .get_state_by_key(&StateScope::Workspace, StateConcern::Runtime, &slug)
        .ok()??;
    let StatePayload::Runtime(runtime) = entry.payload else {
        return None;
    };
    let value = runtime.value;
    let session_id = value.get("session_id")?.as_str()?;
    let pair = crate::identity::parse_hosted_identity(session_id).ok()?;
    if pair != (vendor.to_owned(), persona.to_owned())
        || !value
            .get("persona")?
            .as_str()?
            .eq_ignore_ascii_case(persona)
        || crate::identity::canonical_vendor_id(value.get("vendor")?.as_str()?) != vendor
        || value
            .get("status")?
            .as_str()?
            .eq_ignore_ascii_case("decommissioned")
    {
        return None;
    }
    // A claim is untrusted input: even a malformed ID or stale generation must not
    // suppress checking the independently selected persona/vendor reference PID.
    let pid = u32::try_from(value.get("pid")?.as_u64()?)
        .ok()
        .filter(|p| *p > 0)?;
    let start = value.get("pid_start_time").and_then(|v| v.as_u64());
    Some((pid, start))
}

fn verify_peer_cred_for_hosted_claim(
    peer_cred: PeerCred,
    trusted_reference: Option<HostedReference>,
    replace: bool,
    challenger_route: &VendorRoute,
    challenger_generation: Option<&str>,
    incumbent: Option<&RouteEntry>,
    incumbent_is_dead: bool,
) -> bool {
    if !cfg!(target_os = "linux") {
        return true;
    }
    let Some(peer_pid) = peer_cred.pid else {
        return true;
    };
    if let Some((pid, start)) = trusted_reference {
        if !crate::identity::proc_alive_matching_start(pid, start) {
            return false;
        }
        let effective_pid = if crate::identity::proc_is_shell_wrapper(pid) {
            crate::identity::resolve_vendor_cli_pid(pid).unwrap_or(pid)
        } else {
            pid
        };
        let effective_start = if effective_pid == pid {
            start
        } else {
            crate::identity::proc_start_time_ticks(effective_pid)
        };
        if !crate::identity::pid_is_nearest_vendor_ancestor(
            peer_pid,
            effective_pid,
            effective_start,
        ) {
            return false;
        }
    }
    if let Some(challenger_pid) = challenger_route.route_pid()
        && !(trusted_reference.is_some() && matches!(challenger_route, VendorRoute::Agy { .. }))
        && !crate::identity::pid_is_nearest_vendor_ancestor(peer_pid, challenger_pid, None)
    {
        return false;
    }
    // A detached tool process cannot prove ancestry against either the hosted CLI or
    // an incumbent. Explicit replacement still applies, but remains unverified.
    let detached_tool_replacement = replace
        && !crate::vendor_adapter::tool_processes_descend_from_cli(
            challenger_route.canonical_vendor(),
        );
    if !(replace && trusted_reference.is_some() || detached_tool_replacement)
        && let Some(inc) = incumbent
        && inc.explicit
        && !incumbent_is_dead
        && let Some(inc_pid) = inc.route.route_pid()
    {
        let generation_rotated = inc.hydration_generation.is_some()
            && challenger_generation.is_some()
            && inc.hydration_generation.as_deref() != challenger_generation;
        if !generation_rotated {
            if let Some(challenger_pid) = challenger_route.route_pid()
                && challenger_pid != inc_pid
            {
                return false;
            }
            if !crate::identity::pid_is_nearest_vendor_ancestor(
                peer_pid,
                inc_pid,
                inc.pid_start_time,
            ) {
                return false;
            }
        }
    }
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum LocalResponse {
    Sent {
        message: WireMessage,
        receipts: Vec<DeliveryReceipt>,
    },
    Inbox {
        items: Vec<WireInboxItem>,
    },
    Acked {
        receipts: Vec<DeliveryReceipt>,
    },
    WorkspaceReceiptAck(WorkspaceReceiptAck),
    RouteRegistered,
    RouteAlreadyRegistered,
    RegistrationDiagnosticRecorded,
    RoutesRefreshed,
    RouteUnregistered,
    Subscribed,
    Status(DaemonStatus),
    RecipientBacklog {
        rows: Vec<RecipientBacklog>,
    },
    ShuttingDown,
    Error {
        message: String,
    },
}

#[derive(Serialize, Deserialize)]
struct LocalStatusResponse {
    #[serde(flatten)]
    response: LocalResponse,
    #[serde(default)]
    recipient_backlog_supported: bool,
}

/// The daemon always uses this typed response once it accepts AckWorkspaceReceipt.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum WorkspaceReceiptAck {
    Applied {
        receipt: Option<Box<DeliveryReceipt>>,
    },
    StoreMismatch,
    MessageNotFound,
    Unconfirmed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PendingHoldReason {
    DeadExplicitRoute,
    #[serde(other)]
    Unsupported,
}

fn is_zero_usize(n: &usize) -> bool {
    *n == 0
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecipientPendingSummary {
    pub recipient: String,
    pub pending_count: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oldest_pending_at: Option<At>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oldest_pending_age_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hold_reason: Option<PendingHoldReason>,
    #[serde(default, skip_serializing_if = "is_zero_usize")]
    pub awaiting_daemon_count: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oldest_awaiting_daemon_at: Option<At>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oldest_awaiting_daemon_age_ms: Option<u64>,
}

pub fn annotate_dead_explicit_pending_holds(
    pending: &mut [RecipientPendingSummary],
    routes: &RouteTable,
    allow_host_probes: bool,
) {
    for row in pending {
        if row.pending_count == 0 {
            continue;
        }
        if let Some(entry) = routes.get(&row.recipient)
            && entry.explicit
            && crate::identity::explicit_route_entry_is_dead(
                entry,
                Some(&row.recipient),
                allow_host_probes,
            )
        {
            row.hold_reason = Some(PendingHoldReason::DeadExplicitRoute);
        }
    }
}

pub const MAX_WIRE_DELIVERY_OBSERVATIONS: usize = 64;

/// Last observed hold for one exact receipt. This conveys neither liveness nor retry authority.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WireDeliveryObservation {
    pub message_id: MessageId,
    pub recipient_id: Iri,
    pub observed_at: At,
    pub reason: WireDeliveryObservationReason,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WireDeliveryObservationReason {
    AwaitingHostedRoute,
    DeliveryUncertain,
    #[serde(other)]
    Unsupported,
}

impl WireDeliveryObservation {
    /// Only canonical opaque IDs are safe to copy into operational diagnostics.
    pub fn has_opaque_identity(&self) -> bool {
        let is_uuid = |value: &str| {
            value.strip_prefix("urn:uuid:").is_some_and(|raw| {
                uuid::Uuid::parse_str(raw).is_ok_and(|id| id.hyphenated().to_string() == raw)
            })
        };
        is_uuid(self.message_id.as_str()) && is_uuid(self.recipient_id.as_str())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DaemonStatus {
    pub node_id: String,
    pub host: String,
    pub socket_path: PathBuf,
    pub listen_addr: Option<String>,
    pub connected_peers: Vec<String>,
    pub routes: Vec<RouteEntry>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dispatch_diagnostics: Option<DispatchDiagnostics>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub registration_diagnostics: Vec<RouteRegistrationDiagnostic>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pending_recipients: Vec<RecipientPendingSummary>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub delivery_observations: Vec<WireDeliveryObservation>,
    /// Whether the snapshot fit all its exact observations. Delivery requires separate evidence.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delivery_observations_complete: Option<bool>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub codex_queues: Vec<CodexRouteQueueStatus>,
}

/// Inspect Codex app-server queue depth/age for all registered Codex routes in `routes`.
///
/// Must be called outside any daemon state lock: performs read-only WebSocket RPC over the
/// Codex control socket, reusing a single handshake when multiple Codex routes share the socket.
pub fn collect_codex_route_queues(
    routes: &[RouteEntry],
    registry: Option<&dyn AgentRegistry>,
    home_override: Option<&Path>,
    now_ms: u64,
) -> Vec<CodexRouteQueueStatus> {
    struct RouteSnapshot {
        persona: String,
        project: Option<String>,
        thread_id: Option<String>,
    }

    let mut items = Vec::new();
    for entry in routes {
        let Some(binding) = entry.route.codex_binding() else {
            continue;
        };
        let project = registry
            .and_then(|reg| reg.agent_by_name(&entry.persona).ok().flatten())
            .map(|agent| agent.project)
            .filter(|p| !p.trim().is_empty());
        items.push(RouteSnapshot {
            persona: entry.persona.clone(),
            project,
            thread_id: binding.normalized_thread_id().map(str::to_owned),
        });
    }
    if items.is_empty() {
        return Vec::new();
    }

    let resolved_sock = crate::codex_control::resolve_control_socket_for_home(home_override);

    match resolved_sock {
        Ok(Some(sock)) => {
            let thread_refs: Vec<&str> = items
                .iter()
                .map(|item| item.thread_id.as_deref().unwrap_or(""))
                .collect();
            let inspections = crate::codex_control::inspect_thread_queues(
                &sock,
                &thread_refs,
                now_ms,
                CODEX_QUEUE_INSPECT_TIMEOUT,
            );
            items
                .into_iter()
                .zip(inspections)
                .map(|(item, queue)| CodexRouteQueueStatus {
                    persona: item.persona,
                    project: item.project,
                    thread_id: item.thread_id,
                    queue,
                })
                .collect()
        }
        Ok(None) => items
            .into_iter()
            .map(|item| {
                let reason = if item.thread_id.is_none() {
                    "Codex route has no thread_id"
                } else {
                    "Codex control socket disabled while FL_WIRE_CODEX_BIN is set without FL_WIRE_CODEX_CONTROL_SOCK"
                };
                CodexRouteQueueStatus {
                    persona: item.persona,
                    project: item.project,
                    thread_id: item.thread_id,
                    queue: CodexQueueInspection::unknown(reason, None),
                }
            })
            .collect(),
        Err(err) => {
            let safe_err = crate::codex_control::queue_status_socket_diagnostic(err);
            items
                .into_iter()
                .map(|item| {
                    let reason = if item.thread_id.is_none() {
                        "Codex route has no thread_id".to_string()
                    } else {
                        safe_err.clone()
                    };
                    CodexRouteQueueStatus {
                        persona: item.persona,
                        project: item.project,
                        thread_id: item.thread_id,
                        queue: CodexQueueInspection::unknown(reason, None),
                    }
                })
                .collect()
        }
    }
}

pub fn collect_pending_recipient_summaries<S: MessageStore>(
    store: &S,
    now: &At,
) -> Vec<RecipientPendingSummary> {
    let awaiting: BTreeMap<MessageId, At> = store
        .list_wire_awaiting_daemon()
        .unwrap_or_default()
        .into_iter()
        .collect();
    summarize_pending_map_with_awaiting(&seed_pending_map_from_store(store), &awaiting, now)
}

fn seed_pending_map_from_store<S: MessageStore>(
    store: &S,
) -> BTreeMap<String, BTreeMap<MessageId, At>> {
    let Ok(items) = store.list_wire_inbox(&WireFilter {
        unread_only: true,
        ..Default::default()
    }) else {
        return BTreeMap::new();
    };
    seed_pending_map_from_items(&items)
}

fn seed_pending_map_from_items(
    items: &[WireInboxItem],
) -> BTreeMap<String, BTreeMap<MessageId, At>> {
    let mut by_recipient = BTreeMap::<String, BTreeMap<MessageId, At>>::new();
    for item in items {
        if matches!(
            item.receipt.status,
            DeliveryStatus::Pending | DeliveryStatus::Delivered
        ) {
            let key = normalize_persona(&item.receipt.recipient_name)
                .unwrap_or_else(|| item.receipt.recipient_name.trim().to_ascii_lowercase());
            if !key.is_empty() {
                by_recipient
                    .entry(key)
                    .or_default()
                    .insert(item.message.id.clone(), item.message.created_at.clone());
            }
        }
    }
    by_recipient
}

fn summarize_pending_map_with_awaiting(
    by_recipient: &BTreeMap<String, BTreeMap<MessageId, At>>,
    awaiting_by_msg: &BTreeMap<MessageId, At>,
    now: &At,
) -> Vec<RecipientPendingSummary> {
    let now_ms = now.unix_millis();
    let mut out = Vec::new();
    for (recipient, messages) in by_recipient {
        if messages.is_empty() {
            continue;
        }
        let oldest_ms = messages.values().map(At::unix_millis).min();
        let mut awaiting_count = 0usize;
        let mut oldest_awaiting_ms: Option<u64> = None;
        for mid in messages.keys() {
            if let Some(queued_at) = awaiting_by_msg.get(mid) {
                awaiting_count += 1;
                let q_ms = queued_at.unix_millis();
                oldest_awaiting_ms = Some(oldest_awaiting_ms.map_or(q_ms, |prev| prev.min(q_ms)));
            }
        }
        out.push(RecipientPendingSummary {
            recipient: recipient.clone(),
            pending_count: messages.len(),
            oldest_pending_at: oldest_ms.map(At::from_unix_millis),
            oldest_pending_age_ms: oldest_ms.map(|ms| now_ms.saturating_sub(ms)),
            hold_reason: None,
            awaiting_daemon_count: awaiting_count,
            oldest_awaiting_daemon_at: oldest_awaiting_ms.map(At::from_unix_millis),
            oldest_awaiting_daemon_age_ms: oldest_awaiting_ms.map(|ms| now_ms.saturating_sub(ms)),
        });
    }
    out
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum LocalEvent {
    Message { message: WireMessage },
    Receipt { receipt: DeliveryReceipt },
}

pub struct LocalClient {
    reader: BufReader<UnixStream>,
    writer: UnixStream,
}

impl LocalClient {
    pub fn connect(socket_path: &Path, timeout: Duration) -> io::Result<Self> {
        #[cfg(feature = "wire-test-isolation")]
        crate::test_isolation::ensure_socket(socket_path)?;
        let stream = UnixStream::connect(socket_path)?;
        stream.set_read_timeout(Some(timeout))?;
        stream.set_write_timeout(Some(timeout))?;
        let writer = stream.try_clone()?;
        Ok(Self {
            reader: BufReader::new(stream),
            writer,
        })
    }

    pub fn request(&mut self, req: &LocalRequest) -> Result<LocalResponse, String> {
        match self.request_response(req)? {
            LocalResponse::Error { message } => Err(message),
            response => Ok(response),
        }
    }

    pub fn status_with_recipient_backlog(
        socket_path: &Path,
        timeout: Duration,
    ) -> Result<(DaemonStatus, Option<Vec<RecipientBacklog>>), String> {
        let mut client = Self::connect(socket_path, timeout).map_err(|error| error.to_string())?;
        let reply: LocalStatusResponse = client.request_response(&LocalRequest::Status {
            include_codex_queues: true,
        })?;
        let status = match reply.response {
            LocalResponse::Status(status) => status,
            LocalResponse::Error { message } => return Err(message),
            _ => return Err("invalid daemon status response".into()),
        };
        let backlog = if reply.recipient_backlog_supported {
            Self::connect(socket_path, timeout)
                .ok()
                .and_then(
                    |mut client| match client.request(&LocalRequest::RecipientBacklog) {
                        Ok(LocalResponse::RecipientBacklog { rows }) => Some(rows),
                        _ => None,
                    },
                )
        } else {
            None
        };
        Ok((status, backlog))
    }

    /// None is a definitive rejection of the new operation by a legacy
    /// daemon. This operation never uses the generic error response after
    /// decoding, and transport errors leave a write unconfirmed.
    pub fn acknowledge_workspace_receipt(
        &mut self,
        registry: RegistryAuthorityIdentity,
        message_id: MessageId,
        recipient: String,
    ) -> Result<Option<WorkspaceReceiptAck>, String> {
        let response = self.request_response(&LocalRequest::AckWorkspaceReceipt {
            registry,
            message_id: message_id.clone(),
            recipient,
        })?;
        match response {
            LocalResponse::WorkspaceReceiptAck(WorkspaceReceiptAck::Applied {
                receipt: Some(ref receipt),
            }) if receipt.message_id != message_id || receipt.status != DeliveryStatus::Acked => {
                Err("mismatched workspace receipt acknowledgement".into())
            }
            LocalResponse::WorkspaceReceiptAck(ack) => Ok(Some(ack)),
            LocalResponse::Error { .. } => Ok(None),
            _ => Err("invalid workspace receipt acknowledgement".into()),
        }
    }

    fn request_response<T: serde::de::DeserializeOwned>(
        &mut self,
        req: &LocalRequest,
    ) -> Result<T, String> {
        let mut line = serde_json::to_string(req).map_err(|e| e.to_string())?;
        line.push('\n');
        self.writer
            .write_all(line.as_bytes())
            .and_then(|()| self.writer.flush())
            .map_err(|e| e.to_string())?;
        let mut resp_line = String::new();
        let n = self
            .reader
            .read_line(&mut resp_line)
            .map_err(|e| e.to_string())?;
        if n == 0 {
            return Err("unexpected EOF from fl-wire daemon".into());
        }
        serde_json::from_str(&resp_line).map_err(|e| format!("invalid daemon response: {e}"))
    }

    pub fn subscribe(
        &mut self,
        recipient: Option<String>,
        correlation_id: Option<MessageId>,
    ) -> Result<(), String> {
        let resp = self.request(&LocalRequest::Subscribe {
            recipient,
            correlation_id,
        })?;
        match resp {
            LocalResponse::Subscribed => Ok(()),
            other => Err(format!("unexpected subscribe response: {other:?}")),
        }
    }

    pub fn wait_for_event(&mut self, timeout: Duration) -> Result<Option<LocalEvent>, String> {
        self.reader
            .get_ref()
            .set_read_timeout(Some(timeout))
            .map_err(|e| e.to_string())?;
        let mut line = String::new();
        match self.reader.read_line(&mut line) {
            Ok(0) => Ok(None),
            Ok(_) => {
                let ev: LocalEvent = serde_json::from_str(&line)
                    .map_err(|e| format!("invalid daemon event: {e}"))?;
                Ok(Some(ev))
            }
            Err(e)
                if e.kind() == io::ErrorKind::WouldBlock || e.kind() == io::ErrorKind::TimedOut =>
            {
                Ok(None)
            }
            Err(e) => Err(e.to_string()),
        }
    }
}

#[derive(Debug, Clone)]
pub struct DaemonConfig {
    pub node_id: String,
    pub host: String,
    pub socket_path: PathBuf,
    pub routes_path: Option<PathBuf>,
    pub home_override: Option<PathBuf>,
    pub listen_addr: Option<String>,
    pub peers: Vec<String>,
    pub psk: Vec<u8>,
}

struct Subscriber {
    started_at: Instant,
    recipient: Option<String>,
    correlation_id: Option<MessageId>,
    tx: SyncSender<LocalEvent>,
}

enum MessageAudience {
    All,
    SubscribedBefore(Instant),
    Unfiltered,
    RecipientsBefore(Instant),
}

struct PeerRecipientAudience {
    cutoff: Instant,
    assignments: RecipientAssignments,
}

impl PeerRecipientAudience {
    fn read(store: &impl AgentRegistry) -> Result<Self, StoreError> {
        Ok(Self {
            cutoff: Instant::now(),
            assignments: RecipientAssignments::read(store)?,
        })
    }

    fn allows(&self, message: &WireMessage, receipt: &DeliveryReceipt) -> bool {
        // Seeing an envelope for the first time does not prove which
        // assignment its remote sender was addressing.
        !self
            .assignments
            .requires_explicit_ack(message, receipt, None)
    }
}

const MAX_SUBSCRIBER_BUFFER: usize = 256;
const MAX_SYNC_BATCH_BYTES: usize = 4 * 1024 * 1024;
const MAX_SYNC_BATCH_ITEMS: usize = 256;
const MAX_REGISTER_ROUTE_ATTEMPTS: usize = 8;
const REGISTER_ROUTE_DEADLINE: Duration = Duration::from_secs(2);

fn build_sync_batches(
    registry_events: Vec<RegistryEvent>,
    messages: Vec<WireMessage>,
    receipts: Vec<DeliveryReceipt>,
    direct_delivery_proofs: Vec<DeliveryReceipt>,
) -> Vec<PeerFrame> {
    if registry_events.is_empty() && messages.is_empty() && receipts.is_empty() {
        return vec![PeerFrame::SyncBatch {
            registry_events: Vec::new(),
            messages: Vec::new(),
            receipts: Vec::new(),
            direct_delivery_proofs: Some(Vec::new()),
        }];
    }
    let byte_limit = MAX_SYNC_BATCH_BYTES.min(MAX_FRAME_PAYLOAD.saturating_sub(64 * 1024));
    let mut batches = Vec::new();
    let mut cur_events = Vec::new();
    let mut cur_msgs = Vec::new();
    let mut cur_rcpts = Vec::new();
    let mut cur_proofs = Vec::new();
    let mut proofs: BTreeMap<_, _> = direct_delivery_proofs
        .into_iter()
        .map(|proof| (proof.message_id.clone(), proof))
        .collect();
    let mut cur_bytes = 64usize;
    let mut cur_items = 0usize;

    let flush = |batches: &mut Vec<PeerFrame>,
                 cur_events: &mut Vec<RegistryEvent>,
                 cur_msgs: &mut Vec<WireMessage>,
                 cur_rcpts: &mut Vec<DeliveryReceipt>,
                 cur_proofs: &mut Vec<DeliveryReceipt>,
                 cur_bytes: &mut usize,
                 cur_items: &mut usize| {
        if !cur_events.is_empty() || !cur_msgs.is_empty() || !cur_rcpts.is_empty() {
            batches.push(PeerFrame::SyncBatch {
                registry_events: std::mem::take(cur_events),
                messages: std::mem::take(cur_msgs),
                receipts: std::mem::take(cur_rcpts),
                direct_delivery_proofs: Some(std::mem::take(cur_proofs)),
            });
            *cur_bytes = 64;
            *cur_items = 0;
        }
    };

    for ev in registry_events {
        let sz = serde_json::to_vec(&ev).map(|v| v.len() + 2).unwrap_or(256);
        if cur_items > 0 && (cur_items >= MAX_SYNC_BATCH_ITEMS || cur_bytes + sz > byte_limit) {
            flush(
                &mut batches,
                &mut cur_events,
                &mut cur_msgs,
                &mut cur_rcpts,
                &mut cur_proofs,
                &mut cur_bytes,
                &mut cur_items,
            );
        }
        cur_bytes += sz;
        cur_items += 1;
        cur_events.push(ev);
    }
    for msg in messages {
        let proof = proofs.remove(&msg.id).filter(|_| msg.to.is_direct());
        let proof_bytes = proof.as_ref().map_or(0, |receipt| {
            serde_json::to_vec(receipt)
                .map(|v| v.len() + 2)
                .unwrap_or(256)
        });
        let sz = serde_json::to_vec(&msg).map(|v| v.len() + 2).unwrap_or(512) + proof_bytes;
        if cur_items > 0 && (cur_items >= MAX_SYNC_BATCH_ITEMS || cur_bytes + sz > byte_limit) {
            flush(
                &mut batches,
                &mut cur_events,
                &mut cur_msgs,
                &mut cur_rcpts,
                &mut cur_proofs,
                &mut cur_bytes,
                &mut cur_items,
            );
        }
        cur_bytes += sz;
        cur_items += 1;
        cur_msgs.push(msg);
        cur_proofs.extend(proof);
    }
    for rcpt in receipts {
        let sz = serde_json::to_vec(&rcpt)
            .map(|v| v.len() + 2)
            .unwrap_or(256);
        if cur_items > 0 && (cur_items >= MAX_SYNC_BATCH_ITEMS || cur_bytes + sz > byte_limit) {
            flush(
                &mut batches,
                &mut cur_events,
                &mut cur_msgs,
                &mut cur_rcpts,
                &mut cur_proofs,
                &mut cur_bytes,
                &mut cur_items,
            );
        }
        cur_bytes += sz;
        cur_items += 1;
        cur_rcpts.push(rcpt);
    }
    flush(
        &mut batches,
        &mut cur_events,
        &mut cur_msgs,
        &mut cur_rcpts,
        &mut cur_proofs,
        &mut cur_bytes,
        &mut cur_items,
    );
    batches
}

/// Limits keep a stuck vendor from causing unbounded threads or queued metadata. Messages beyond
/// a recipient's metadata bound remain persisted in the inbox for manual recovery.
const MAX_DISPATCH_RECIPIENTS: usize = 128;
/// Bound queued recipient metadata independently of active workers.
const MAX_TRACKED_RECIPIENTS: usize = 512;
const MAX_QUEUED_PER_RECIPIENT: usize = 1024;
const MAX_OVERFLOW_RECIPIENTS: usize = 128;
const DEFAULT_FENCE_RECOVERY_DELAY_SECS: u64 = 300;
const DEFAULT_FENCE_RECOVERY_MAX_ATTEMPTS: u32 = 3;
const MAX_FENCE_PROBES_PER_POLL: usize = 4;
const FENCE_BUSY_ATTENTION_PROBES: u32 = 12;

#[derive(Clone, Copy)]
struct FenceRecoveryPolicy {
    delay_ms: u64,
    max_attempts: u32,
}

impl Default for FenceRecoveryPolicy {
    fn default() -> Self {
        Self {
            delay_ms: DEFAULT_FENCE_RECOVERY_DELAY_SECS * 1_000,
            max_attempts: DEFAULT_FENCE_RECOVERY_MAX_ATTEMPTS,
        }
    }
}

impl FenceRecoveryPolicy {
    fn from_env() -> Self {
        Self {
            delay_ms: recovery_env(
                "FL_WIRE_FENCE_RECOVERY_DELAY_SECS",
                DEFAULT_FENCE_RECOVERY_DELAY_SECS,
                1,
            )
            .saturating_mul(1_000),
            max_attempts: recovery_env(
                "FL_WIRE_FENCE_RECOVERY_MAX_ATTEMPTS",
                DEFAULT_FENCE_RECOVERY_MAX_ATTEMPTS,
                0,
            ),
        }
    }
}

fn recovery_env<T>(key: &str, default: T, minimum: T) -> T
where
    T: std::str::FromStr + PartialOrd + std::fmt::Display,
{
    let value = match std::env::var(key) {
        Ok(value) => value.parse::<T>().ok(),
        Err(std::env::VarError::NotPresent) => return default,
        Err(std::env::VarError::NotUnicode(_)) => None,
    };
    if let Some(value) = value
        && value >= minimum
    {
        return value;
    }
    warn(&format!(
        "{key} must be an integer of at least {minimum}; using the default"
    ));
    default
}

#[derive(Clone)]
struct RouteFenceRelease {
    winning: VendorRoute,
    explicit: bool,
    route_gone_before: bool,
    at: At,
}

#[derive(Default)]
struct DeferredFenceRelease {
    route: Option<RouteFenceRelease>,
    ack: Option<At>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum RetainedFencePhase {
    Waiting,
    InProgress,
    /// Unadmitted messages keep the fence after the timed run ends.
    OverflowOnly,
    /// A fault stopped automatic replay and requires a winning route replacement.
    ReplayStopped,
    /// A launched Codex queue may have submitted the head. Only its exact ACK releases it.
    QueueGuarded,
}

struct RetainedFenceRecovery {
    token: Arc<()>,
    route: Option<RouteEntry>,
    pending: VecDeque<QueuedDelivery>,
    /// No unrelated inbox item or pre-restart delivery is admitted to this queue.
    pending_capacity_exhausted: bool,
    queue_guard_head: Option<DeliveryReceipt>,
    queue_guard_uncertainty_observed_at: Option<At>,
    queue_guard_head_acked: bool,
    queue_guard_ack_revision: u64,
    queue_guard_release_checked_at: Option<At>,
    since: At,
    last_attempt: Option<At>,
    attempts: u32,
    busy_since: Option<At>,
    consecutive_busy_probes: u32,
    phase: RetainedFencePhase,
    deferred_release: DeferredFenceRelease,
}

fn ack_matches_queue_guard(ack: &DeliveryReceipt, head: &DeliveryReceipt) -> bool {
    ack.status == DeliveryStatus::Acked
        && ack.recipient_id == head.recipient_id
        && ack.message_id == head.message_id
}

impl RetainedFenceRecovery {
    fn new(route: Option<RouteEntry>, since: At, phase: RetainedFencePhase) -> Self {
        Self {
            token: Arc::new(()),
            route,
            pending: VecDeque::new(),
            pending_capacity_exhausted: false,
            queue_guard_head: None,
            queue_guard_uncertainty_observed_at: None,
            queue_guard_head_acked: false,
            queue_guard_ack_revision: 0,
            queue_guard_release_checked_at: None,
            since,
            last_attempt: None,
            attempts: 0,
            busy_since: None,
            consecutive_busy_probes: 0,
            phase,
            deferred_release: DeferredFenceRelease::default(),
        }
    }

    fn hold(&mut self, delivery: QueuedDelivery) {
        if let Some(pending) = self
            .pending
            .iter_mut()
            .find(|pending| pending.message_id == delivery.message_id)
        {
            if delivery.direct == DirectDispatch::Claimed {
                pending.direct = delivery.direct;
            }
            return;
        }
        if self.pending.len() < MAX_QUEUED_PER_RECIPIENT {
            self.pending.push_back(delivery);
        } else {
            self.pending_capacity_exhausted = true;
        }
    }
}

#[derive(Clone)]
struct FenceRecoveryRun {
    token: Arc<()>,
    route: Option<RouteEntry>,
    attempt: u32,
    at: At,
}

impl FenceRecoveryRun {
    fn is_current(&self, recovery: &RetainedFenceRecovery) -> bool {
        Arc::ptr_eq(&self.token, &recovery.token)
            && self.attempt == recovery.attempts
            && recovery.last_attempt.as_ref() == Some(&self.at)
            && recovery.phase == RetainedFencePhase::InProgress
    }
}

const TIMED_FENCE_REDELIVERY_NOTICE: &str = "Note: this is a redelivery after timed fence recovery; an earlier delivery attempt was unconfirmed and may already have been received.";

#[derive(Clone, Debug, PartialEq, Eq)]
enum DirectDispatch {
    Existing,
    LegacyPeerExternal(Arc<LegacyPeerDelivery>),
    FirstClaim { require_hosted: bool },
    Claimed,
    ExternalFenceReplay,
}

#[derive(Debug, PartialEq, Eq)]
struct LegacyPeerDelivery {
    receipt: DeliveryReceipt,
    runtime: WireDeliveryRuntime,
    claimed: bool,
}

#[derive(Clone)]
struct QueueGuardRetry {
    head: DeliveryReceipt,
    route: RouteEntry,
    runtime: Option<WireDeliveryRuntime>,
}

struct DeferredQueueGuard {
    head: DeliveryReceipt,
    retry: Option<QueueGuardRetry>,
    checked_at: Option<At>,
}

struct HostedRouteDenial {
    receipt: DeliveryReceipt,
    runtime: WireDeliveryRuntime,
    generation: uuid::Uuid,
    observed_at: At,
    observed_monotonic_at: Instant,
}

struct HostedRouteWait {
    route_generation: u64,
    denial: Arc<HostedRouteDenial>,
}

struct DirectDispatchAttempt {
    locally_admitted_at: Option<At>,
    guard_retry: Option<QueueGuardRetry>,
    authorization: RefCell<DirectDispatch>,
    legacy_claimed: Cell<bool>,
    legacy_continuation: RefCell<Option<Arc<LegacyPeerDelivery>>>,
    skipped: Cell<bool>,
    hosted_retry_blocked: Cell<bool>,
    hosted_route_denial: RefCell<Option<HostedRouteDenial>>,
}

impl DirectDispatchAttempt {
    fn new(authorization: DirectDispatch) -> Self {
        Self {
            locally_admitted_at: None,
            guard_retry: None,
            authorization: RefCell::new(authorization),
            legacy_claimed: Cell::new(false),
            legacy_continuation: RefCell::new(None),
            skipped: Cell::new(false),
            hosted_retry_blocked: Cell::new(false),
            hosted_route_denial: RefCell::new(None),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct QueuedDelivery {
    message_id: MessageId,
    enqueued_at: At,
    /// Original local admission time. A retry or recovered fence may change the enqueue time.
    locally_admitted_at: Option<At>,
    direct: DirectDispatch,
    /// This job came from a fresh live or durable admission for this exact Inbox row.
    admitted_recipient_id: Option<Iri>,
}

impl QueuedDelivery {
    #[cfg(test)]
    fn new(message_id: MessageId, enqueued_at: At) -> Self {
        Self {
            message_id,
            enqueued_at,
            locally_admitted_at: None,
            direct: DirectDispatch::Existing,
            admitted_recipient_id: None,
        }
    }
}

#[derive(Default)]
struct RecipientDispatchQueue {
    pending: VecDeque<QueuedDelivery>,
    #[cfg(test)]
    dependent_delivery: Option<dependent_delivery::DependentDelivery>,
    in_flight: Option<MessageId>,
    in_flight_ack: Option<DeliveryReceipt>,
    /// A Store fault stopped this head before delivery. Keep the FIFO in memory
    /// without claiming the receipt has a durable queue guard.
    queue_guard_deferred: Option<DeferredQueueGuard>,
    queue_guard_retry: Option<QueueGuardRetry>,
    overflowed: bool,
    waiting_for_route: bool,
    waiting_for_route_refresh: bool,
    waiting_for_hosted_registration: bool,
    /// The exact current head observed waiting, for status only.
    hosted_wait_observation: Option<HostedRouteWait>,
    waiting_for_capacity: bool,
    worker_active: bool,
    route_generation: u64,
    recovery: Option<FenceRecoveryRun>,
    recovery_redeliveries: BTreeSet<MessageId>,
    released_route: Option<RouteEntry>,
    composer_retry_at: Option<At>,
    composer_backoff: Duration,
    composer_reprobes: u32,
    composer_busy_since: Option<At>,
}

impl RecipientDispatchQueue {
    fn current_hosted_wait(&self, now: Instant) -> Option<&HostedRouteWait> {
        self.hosted_wait_observation.as_ref().filter(|wait| {
            self.waiting_for_hosted_registration
                && !self.worker_active
                && self.in_flight.is_none()
                && wait.route_generation == self.route_generation
                && now.saturating_duration_since(wait.denial.observed_monotonic_at)
                    < HOSTED_WAIT_FRESHNESS
                && self.pending.front().is_some_and(|head| {
                    head.message_id == wait.denial.receipt.message_id
                        && head.admitted_recipient_id.as_ref()
                            == Some(&wait.denial.receipt.recipient_id)
                })
        })
    }
}

#[derive(Clone, Copy)]
enum DispatchOutcome {
    Resolved,
    RecoverySubmitted,
    ComposerBusy,
    QueueGuardDeferred,
    RouteRefreshDeferred,
    NoRoute,
    Unconfirmed,
}

/// Acquire entropy once per instance; unavailable entropy never blocks startup.
fn new_dispatch_diagnostics() -> DiagnosticsState {
    use ring::rand::{SecureRandom, SystemRandom};
    let mut bytes = [0u8; 16];
    #[cfg(test)]
    let failed = tests::ENTROPY_FAILURE.with(|failure| failure.get());
    #[cfg(not(test))]
    let failed = false;
    #[cfg(test)]
    tests::ENTROPY_ATTEMPTS.with(|n| n.set(n.get() + 1));
    let nonce = if !failed && SystemRandom::new().fill(&mut bytes).is_ok() {
        Some(bytes.iter().map(|byte| format!("{byte:02x}")).collect())
    } else {
        None
    };
    DiagnosticsState::new(now_at(), nonce)
}

fn failure_reason(stage: FailureStage) -> FenceReason {
    match stage {
        FailureStage::MessageLookupMissing => FenceReason::MessageLookupMissing,
        FailureStage::MessageLookupError => FenceReason::MessageLookupError,
        FailureStage::InitialReceiptReadError => FenceReason::InitialReceiptReadError,
        FailureStage::InitialReceiptReadMissing => FenceReason::InitialReceiptReadMissing,
        FailureStage::InitialReceiptReadAmbiguous => FenceReason::InitialReceiptReadAmbiguous,
        FailureStage::TransportError => FenceReason::TransportError,
        FailureStage::DeadExplicitRoute => FenceReason::DeadExplicitRoute,
        FailureStage::ComposerOccupiedByNonWireInput => FenceReason::ComposerOccupiedByNonWireInput,
        FailureStage::ReceiptWriteError => FenceReason::ReceiptWriteError,
        FailureStage::ReceiptWriteMissing => FenceReason::ReceiptWriteMissing,
        FailureStage::FinalReceiptReadError => FenceReason::FinalReceiptReadError,
        FailureStage::FinalReceiptReadMissing => FenceReason::FinalReceiptReadMissing,
        FailureStage::UnresolvedReceiptStatus => FenceReason::UnresolvedReceiptStatus,
        FailureStage::UnconfirmedReceiptAfterSubmit => FenceReason::UnconfirmedReceiptAfterSubmit,
        FailureStage::WorkerPanic => FenceReason::WorkerPanic,
        FailureStage::Unsupported => FenceReason::Unsupported,
    }
}

/// Prepare immutable safe fields outside scheduler/fence locks. The timestamp
/// is replaced at the actual marker transition, never taken from enqueue time.
fn hold_evidence(
    recipient: &str,
    id: Option<&MessageId>,
    phase: SuppressionPhase,
    reason: FenceReason,
    report: &DispatchReport,
) -> FenceDiagnostic {
    let mut row = FenceDiagnostic::from_report(recipient, id, now_at(), phase, reason, report);
    if let Some(stage) = report.failure_stages.first() {
        row.first_reason = failure_reason(*stage);
    }
    if let Some(stage) = report.failure_stages.last() {
        row.decisive_reason = failure_reason(*stage);
    }
    row
}

/// True when `new` is a different route identity than `old`: another vendor, another
/// vendor session, or (for identity-less routes such as webhooks) a different endpoint.
fn route_identity_changed(
    old: &crate::identity::VendorRoute,
    new: &crate::identity::VendorRoute,
) -> bool {
    old.canonical_vendor() != new.canonical_vendor()
        || old.session_identity() != new.session_identity()
        || (old.session_identity().is_none() && old != new)
}

fn readiness_result(
    readiness: RecoveryReadiness,
    startup_confirmed: bool,
) -> Result<RecoveryTarget, FenceRecoveryOutcome> {
    match readiness {
        RecoveryReadiness::Hold(
            outcome @ (FenceRecoveryOutcome::VendorSignIn | FenceRecoveryOutcome::DialogWaiting),
        ) => Err(outcome),
        _ if !startup_confirmed => Err(FenceRecoveryOutcome::UnconfirmedStartup),
        RecoveryReadiness::Ready(target) => Ok(target),
        RecoveryReadiness::Hold(outcome) => Err(outcome),
    }
}

fn is_transport_failure(stage: FailureStage) -> bool {
    matches!(
        stage,
        FailureStage::TransportError
            | FailureStage::DeadExplicitRoute
            | FailureStage::ComposerOccupiedByNonWireInput
            | FailureStage::UnresolvedReceiptStatus
    )
}

fn replay_stop_outcome(report: &DispatchReport) -> Option<FenceRecoveryOutcome> {
    if report.omitted_failure_stages > 0
        || report
            .failure_stages
            .iter()
            .any(|stage| matches!(stage, FailureStage::WorkerPanic | FailureStage::Unsupported))
    {
        Some(FenceRecoveryOutcome::ReplayWorkerFailed)
    } else if report
        .failure_stages
        .iter()
        .any(|stage| !is_transport_failure(*stage))
    {
        Some(FenceRecoveryOutcome::ReceiptBookkeepingFailed)
    } else {
        None
    }
}

fn is_confirmed_receipt(receipt: &DeliveryReceipt) -> bool {
    matches!(
        receipt.status,
        DeliveryStatus::Delivered | DeliveryStatus::Acked
    )
}

fn transport_fence_can_recover(row: &FenceDiagnostic) -> bool {
    row.route_dispatch_calls > 0
        && row.omitted_failure_stages == 0
        && row.failure_stages.iter().copied().all(is_transport_failure)
        && row
            .route_observations
            .iter()
            .all(|observation| observation.outcome == DispatchCallOutcome::ReturnedError)
}

fn log_first_holds(rows: Vec<FenceDiagnostic>) {
    for row in rows {
        // All strings are bounded safe projections; JSON escapes control bytes.
        if let Ok(json) = serde_json::to_string(&row) {
            warn(&format!("dispatch hold: {json}"));
        }
    }
}

#[cfg(test)]
type RegistrationProbeHook = Box<dyn FnMut(&mut RouteTable) + Send>;

#[cfg(test)]
type FenceRecoveryProbeHook = Box<dyn FnMut() -> RecoveryReadiness + Send>;

#[cfg(test)]
type ComposerProbeHook = Box<dyn FnMut(&str, &VendorRoute) -> Option<bool> + Send>;

const MAX_AWAITING_DAEMON_AGE_MS: u64 = 24 * 60 * 60 * 1000;
const AWAITING_DAEMON_POLL_INTERVAL: Duration = if cfg!(test) {
    Duration::from_millis(50)
} else {
    Duration::from_secs(2)
};
const HOSTED_WAIT_FRESHNESS: Duration = Duration::from_secs(8);

pub const COMPOSER_OCCUPIED_REPROBE_INITIAL_BACKOFF: Duration = Duration::from_secs(10);
pub const COMPOSER_OCCUPIED_REPROBE_MAX_BACKOFF: Duration = Duration::from_secs(120);
pub const COMPOSER_OCCUPIED_MAX_REPROBES: u32 = 16;

#[derive(Debug, Clone)]
struct ComposerOccupiedReprobeEntry {
    next_probe_at: At,
    backoff: Duration,
    probes_run: u32,
    /// Recognised composer payload (`"/clear"`/`"/new"`) at hold time, if any.
    recognised_payload: Option<&'static str>,
    legacy_continuation: Option<Arc<LegacyPeerDelivery>>,
    waiting_for_ack: bool,
}

fn recognised_payload_suffix(payload: Option<&'static str>) -> String {
    match payload {
        Some(payload) => format!("; holds \"{payload}\"; repair: Backspace, then Ctrl-U"),
        None => String::new(),
    }
}

#[derive(Default)]
struct AwaitingDaemonEntry {
    direct_singleton: bool,
    // Volatile provenance for socket-only diagnostics.
    accepted_local_send: bool,
    // Exact unattempted receipt selected by explicit local delegation.
    locally_delegated_receipt: Option<DeliveryReceipt>,
    require_hosted: bool,
    transport_started: bool,
    queued_at: Option<At>,
    notified: bool,
    waiting_for_route: bool,
    scheduled_routed: BTreeSet<String>,
    tried_unrouted: BTreeSet<String>,
    unscheduled_recipients: BTreeSet<String>,
    retain_assignment_evidence: bool,
}

struct ConnectedPeer {
    label: String,
    tx: Sender<PeerFrame>,
    /// The advertised starting cursor plus receipt rows committed on this link.
    receipt_sync_position: u64,
}

struct StartupGuardSnapshot {
    ack_revision: u64,
    unread: Vec<WireInboxItem>,
}

impl StartupGuardSnapshot {
    fn read(store: &impl MessageStore, ack_revision: &AtomicU64) -> Result<Self, StoreError> {
        // A local ACK can commit after the inbox read while its guard remains
        // visible to the later guard lookup. Include both reads in the revision check.
        let ack_revision = ack_revision.load(Ordering::SeqCst);
        let unread = store.list_wire_inbox(&WireFilter {
            unread_only: true,
            ..Default::default()
        })?;
        Ok(Self {
            ack_revision,
            unread,
        })
    }
}

struct DaemonInner<S> {
    store: Arc<S>,
    workspace_registry: Option<Arc<AnyStore>>,
    hosted_lookup: HostedLookup<S>,
    hosted_codex_lookup: HostedCodexLookup<S>,
    hosted_codex_delivery_lookup: HostedCodexDeliveryLookup<S>,
    lookup_native_control_hold: fn(&S, &str) -> Result<bool, StoreError>,
    attach_recovery_excerpts: fn(&S, &WireFilter, &mut [WireInboxItem]),
    recovery_host_lookup: RecoveryHostLookup<S>,
    fence_recovery_policy: FenceRecoveryPolicy,
    fence_recoveries: Mutex<BTreeMap<String, RetainedFenceRecovery>>,
    #[cfg(test)]
    fence_recovery_probe_hook: Mutex<Option<FenceRecoveryProbeHook>>,
    config: DaemonConfig,
    routes: Mutex<RouteTable>,
    routes_disk: Mutex<RouteTable>,
    #[cfg(test)]
    deferred_legacy_routes_path: Option<PathBuf>,
    /// Serializes only persistence and enqueue, never vendor execution.
    enqueue_gate: Mutex<()>,
    #[cfg(test)]
    before_worker_receipt_write: Mutex<Option<Box<dyn FnOnce() + Send>>>,
    #[cfg(test)]
    after_wire_accept: Mutex<Option<Box<dyn FnOnce() + Send>>>,
    #[cfg(test)]
    before_direct_route_admission: Mutex<Option<Box<dyn FnOnce() + Send>>>,
    dispatch_queues: Mutex<BTreeMap<String, RecipientDispatchQueue>>,
    startup_queue_guards_known: AtomicBool,
    startup_guard_ack_revision: AtomicU64,
    /// Recipients that could not acquire a worker; blocked until daemon restart so later
    /// messages cannot overtake their already-stored backlog.
    overflow_recipients: Mutex<BTreeSet<String>>,
    /// At the hard metadata limit we can no longer distinguish additional recipients safely.
    overflow_capacity_exhausted: AtomicBool,
    dispatch_diagnostics: Mutex<DiagnosticsState>,
    pending_by_recipient: Mutex<BTreeMap<String, BTreeMap<MessageId, At>>>,
    awaiting_daemon_state: Mutex<BTreeMap<MessageId, AwaitingDaemonEntry>>,
    awaiting_daemon_drain: Mutex<()>,
    // Daemon-lifetime only: in-memory reprobe state, lost on restart (which re-arms the
    // budget). An exhausted entry is reset only by a new message, a read/ack, or restart.
    composer_occupied_reprobes: Mutex<BTreeMap<String, ComposerOccupiedReprobeEntry>>,
    /// Route identity recorded when a fence was raised, for B2/S2 release checks.
    fence_routes: Mutex<BTreeMap<String, crate::identity::VendorRoute>>,
    #[cfg(test)]
    composer_probe_hook: Mutex<Option<ComposerProbeHook>>,
    #[cfg(test)]
    no_route_hook: Mutex<Option<(Sender<()>, Receiver<()>)>>,
    #[cfg(test)]
    empty_exit_hook: Mutex<Option<(Sender<()>, Receiver<()>)>>,
    #[cfg(test)]
    fail_next_worker_spawn: AtomicBool,
    #[cfg(test)]
    queue_limit_override: AtomicUsize,
    #[cfg(test)]
    registration_locked_hook: Mutex<Option<(Sender<()>, Receiver<()>)>>,
    #[cfg(test)]
    registration_probe_hook: Mutex<Option<RegistrationProbeHook>>,
    peers: Mutex<BTreeMap<u64, ConnectedPeer>>,
    peer_sync_cursors: Mutex<BTreeMap<String, (u64, u64, u64)>>,
    subscribers: Mutex<Vec<Subscriber>>,
    next_peer_id: Mutex<u64>,
    inbound_peers: AtomicUsize,
    shutdown: AtomicBool,
}

impl<S> DaemonInner<S>
where
    S: MessageStore + AgentRegistry + Send + Sync + 'static,
{
    #[cfg(test)]
    fn run_after_wire_accept_hook(&self) {
        let hook = lock(&self.after_wire_accept).take();
        if let Some(hook) = hook {
            hook();
        }
    }

    fn register_peer(
        &self,
        label: String,
        tx: Sender<PeerFrame>,
        receipt_sync_position: u64,
    ) -> u64 {
        let mut id_guard = lock(&self.next_peer_id);
        *id_guard = id_guard.wrapping_add(1);
        let id = *id_guard;
        lock(&self.peers).insert(
            id,
            ConnectedPeer {
                label,
                tx,
                receipt_sync_position,
            },
        );
        id
    }

    fn unregister_peer(&self, id: u64) {
        lock(&self.peers).remove(&id);
    }

    fn broadcast_to_peers(&self, exclude_peer: Option<u64>, frame: &PeerFrame) {
        let mut peers = lock(&self.peers);
        peers.retain(|&id, peer| {
            if Some(id) == exclude_peer {
                return true;
            }
            peer.tx.send(frame.clone()).is_ok()
        });
    }

    fn notify_subscribers_message(&self, msg: &WireMessage, receipts: &[DeliveryReceipt]) {
        self.notify_subscribers_message_scoped(msg, receipts, MessageAudience::All);
    }

    fn notify_subscribers_message_scoped(
        &self,
        msg: &WireMessage,
        receipts: &[DeliveryReceipt],
        audience: MessageAudience,
    ) {
        let mut subs = lock(&self.subscribers);
        subs.retain(|sub| {
            if matches!(audience, MessageAudience::SubscribedBefore(cutoff) | MessageAudience::RecipientsBefore(cutoff) if sub.started_at >= cutoff) {
                return true;
            }
            let matches_corr = sub
                .correlation_id
                .as_ref()
                .is_none_or(|cid| msg.correlation_id.as_ref() == Some(cid));
            let matches_rcpt = match (&sub.recipient, &audience) {
                (Some(_), MessageAudience::Unfiltered)
                | (None, MessageAudience::RecipientsBefore(_)) => {
                    false
                }
                (None, _) => true,
                (Some(recipient), _) => {
                    let norm = recipient.to_ascii_lowercase();
                    receipts
                        .iter()
                        .any(|receipt| receipt.recipient_name == norm)
                }
            };
            if matches_corr && matches_rcpt {
                sub.tx
                    .try_send(LocalEvent::Message {
                        message: msg.clone(),
                    })
                    .is_ok()
            } else {
                true
            }
        });
    }

    fn notify_subscribers_receipt(&self, rcpt: &DeliveryReceipt) {
        let mut subs = lock(&self.subscribers);
        subs.retain(|sub| {
            if sub.correlation_id.is_some() {
                return true;
            }
            let matches_rcpt = sub
                .recipient
                .as_ref()
                .is_none_or(|r| r.eq_ignore_ascii_case(&rcpt.recipient_name));
            if matches_rcpt {
                sub.tx
                    .try_send(LocalEvent::Receipt {
                        receipt: rcpt.clone(),
                    })
                    .is_ok()
            } else {
                true
            }
        });
    }

    fn commit_worker_receipt(
        &self,
        receipt: &DeliveryReceipt,
        exact: bool,
        status: DeliveryStatus,
        increment_attempts: bool,
        at: At,
    ) -> Result<Option<DeliveryReceipt>, StoreError> {
        #[cfg(test)]
        {
            let hook = lock(&self.before_worker_receipt_write).take();
            if let Some(hook) = hook {
                hook();
            }
        }
        // Peer catch-up snapshots and registers under this same gate. An update
        // must go to a joining peer via either its snapshot or its live queue.
        let _order = lock(&self.enqueue_gate);
        let updated = write_dispatch_receipt(
            self.store.as_ref(),
            receipt,
            exact,
            status,
            increment_attempts,
            at,
        )?;
        if let Some(receipt) = &updated {
            self.broadcast_to_peers(
                None,
                &PeerFrame::ReceiptUpdate {
                    receipt: receipt.clone(),
                },
            );
        }
        Ok(updated)
    }

    fn dispatch_and_propagate(
        self: &Arc<Self>,
        msg: &WireMessage,
        recipient: &str,
        now: At,
        recovery: Option<(&RouteEntry, RecoveryTarget, Option<RecoveryHostBinding>)>,
        direct: &DirectDispatchAttempt,
        report: &mut DispatchReport,
    ) -> Result<(DispatchOutcome, Option<RouteEntry>), FenceRecoveryOutcome> {
        let pinned_replay = recovery.is_some();
        let mut route_refresh_failed = false;
        let check_assignment = |receipt: &DeliveryReceipt| {
            allows_daemon_dispatch(
                self.store.as_ref(),
                msg,
                receipt,
                direct.locally_admitted_at.as_ref(),
            )
        };
        let (updated, attempted, route) = if let Some((entry, target, binding)) = recovery {
            let _home_scope = self
                .config
                .home_override
                .as_deref()
                .map(crate::runtime_context::pin_vendor_home);
            let gate_read_failure = std::cell::Cell::new(None);
            let required_receipt_id = report.required_receipt_id.clone();
            let result = dispatch_message_for_recipient_on_recovery_target(
                Some(&check_assignment),
                self.store.as_ref(),
                msg,
                now.clone(),
                recipient,
                report,
                entry,
                target,
                &|receipt, exact, status, increment, at| {
                    self.commit_worker_receipt(receipt, exact, status, increment, at)
                },
                |owns_guard| {
                    let binding_check = if let Some(ref expected) = binding {
                        (self.recovery_host_lookup)(self.store.as_ref(), recipient, entry).and_then(
                            |current| match current {
                                Some(current) if !current.startup_confirmed => {
                                    Err(FenceRecoveryOutcome::UnconfirmedStartup)
                                }
                                Some(current) if &current == expected => Ok(()),
                                _ => Err(FenceRecoveryOutcome::HostedBindingUnavailable),
                            },
                        )
                    } else {
                        Ok(())
                    };
                    // Acknowledgments can arrive during host capture or controller
                    // acquisition. Read the receipt again before mutating the terminal.
                    let receipt = self
                        .store
                        .list_wire_receipts(&msg.id)
                        .map_err(|_| {
                            gate_read_failure.set(Some(FailureStage::InitialReceiptReadError));
                            FenceRecoveryOutcome::InboxUnavailable
                        })?
                        .into_iter()
                        .find(|receipt| {
                            receipt.recipient_name.eq_ignore_ascii_case(recipient)
                                && required_receipt_id
                                    .as_ref()
                                    .is_none_or(|id| id == &receipt.recipient_id)
                        })
                        .ok_or_else(|| {
                            gate_read_failure.set(Some(FailureStage::InitialReceiptReadMissing));
                            FenceRecoveryOutcome::InboxUnavailable
                        })?;
                    if receipt.status != DeliveryStatus::Pending {
                        return Ok(false);
                    }
                    binding_check?;
                    match self.store.wire_queue_guarded(&receipt) {
                        Ok(guarded) if guarded == owns_guard => (),
                        _ => return Err(FenceRecoveryOutcome::InboxUnavailable),
                    }
                    if receipt.attempts >= crate::dispatcher::MAX_DELIVER {
                        return Err(FenceRecoveryOutcome::ReplayFailed);
                    }
                    if !self.recovery_route_is_current(recipient, entry) {
                        return Err(FenceRecoveryOutcome::RouteChanged);
                    }
                    if matches!(
                        &*direct.authorization.borrow(),
                        DirectDispatch::FirstClaim { .. }
                            | DirectDispatch::ExternalFenceReplay
                            | DirectDispatch::LegacyPeerExternal(_)
                    ) {
                        return match self.admit_direct_route(&receipt, Some(entry), direct, false) {
                            DirectAdmission::Permit => Ok(true),
                            DirectAdmission::Skip => Ok(false),
                            DirectAdmission::Wait | DirectAdmission::DeferQueueGuard => {
                                Err(FenceRecoveryOutcome::RouteChanged)
                            }
                        };
                    }
                    Ok(true)
                },
            );
            if let Some(stage) = gate_read_failure.get() {
                report.record_failure(stage);
            }
            let (updated, attempted) = result?;
            if report.assignment_check_deferred {
                return Err(FenceRecoveryOutcome::InboxUnavailable);
            }
            (updated, attempted, Some(entry.clone()))
        } else {
            match self.dispatch_and_refresh_route(msg, recipient, now.clone(), direct, report) {
                Ok(dispatch) => dispatch,
                Err(error) => {
                    warn(&format!("cannot refresh routes before dispatch: {error}"));
                    route_refresh_failed = true;
                    (Vec::new(), None, None)
                }
            }
        };
        // The pinned path selects one recipient. A declined submission observes
        // ReturnedOk for AlreadyResolved but leaves attempted false.
        let recovery_submitted = pinned_replay
            && attempted == Some(true)
            && report
                .route_observations
                .iter()
                .any(|row| row.outcome == DispatchCallOutcome::ReturnedOk);
        let confirmed_update = recovery_submitted && updated.iter().any(is_confirmed_receipt);
        for rcpt in &updated {
            self.notify_subscribers_receipt(rcpt);
        }
        let receipt = match self.store.list_wire_receipts(&msg.id) {
            Ok(receipts) => {
                let receipt = receipts.into_iter().find(|receipt| {
                    let recipient_id = report
                        .queue_guard_hold
                        .as_ref()
                        .map(|hold| &hold.receipt.recipient_id)
                        .or_else(|| {
                            report
                                .queue_guard_deferred
                                .as_ref()
                                .map(|receipt| &receipt.recipient_id)
                        })
                        .or(report.required_receipt_id.as_ref())
                        .or(report.assignment_eligible_receipt_id.as_ref());
                    receipt.recipient_name.eq_ignore_ascii_case(recipient)
                        && recipient_id.is_none_or(|id| id == &receipt.recipient_id)
                });
                if receipt.is_none() {
                    report.record_failure(FailureStage::FinalReceiptReadMissing);
                }
                receipt
            }
            Err(_) => {
                report.record_failure(FailureStage::FinalReceiptReadError);
                None
            }
        };
        if let Some(ref rcpt) = receipt
            && !matches!(
                rcpt.status,
                DeliveryStatus::Pending | DeliveryStatus::Delivered
            )
        {
            self.clear_pending_receipt(&rcpt.recipient_name, &msg.id);
        }
        let confirmed_submit =
            confirmed_update && receipt.as_ref().is_some_and(is_confirmed_receipt);
        let had_failure = !report.failure_stages.is_empty() || report.omitted_failure_stages > 0;
        {
            let mut denial = direct.hosted_route_denial.borrow_mut();
            if denial.as_ref().is_some_and(|denial| {
                pinned_replay
                    || had_failure
                    || attempted != Some(false)
                    || report.route_dispatch_calls != 0
                    || receipt.as_ref() != Some(&denial.receipt)
            }) {
                *denial = None;
            }
        }
        if direct.legacy_claimed.get()
            && report.composer_held_without_keys
            && report.route_dispatch_calls == 1
            && report.omitted_failure_stages == 0
            && report.failure_stages == [FailureStage::ComposerOccupiedByNonWireInput]
            && let Some(receipt) = receipt.as_ref()
            && receipt.is_unattempted()
            && updated.contains(receipt)
            && let DirectDispatch::LegacyPeerExternal(legacy) = &*direct.authorization.borrow()
            && receipt.recipient_id == legacy.receipt.recipient_id
            && receipt.recipient_name == legacy.receipt.recipient_name
        {
            direct
                .legacy_continuation
                .replace(Some(Arc::new(LegacyPeerDelivery {
                    receipt: receipt.clone(),
                    runtime: legacy.runtime.clone(),
                    claimed: true,
                })));
        }
        if recovery_submitted && !confirmed_submit && !had_failure {
            report.record_failure(FailureStage::UnconfirmedReceiptAfterSubmit);
        }
        let outcome = match receipt {
            _ if confirmed_submit && !had_failure => DispatchOutcome::RecoverySubmitted,
            // Even a concurrent ACK cannot confirm that this attempt's receipt write
            // succeeded. Stop timed replay before it reaches another message.
            _ if pinned_replay && (had_failure || recovery_submitted) => {
                DispatchOutcome::Unconfirmed
            }
            // A settled sibling cannot resolve an assignment we failed to check.
            _ if report.route_dispatch_calls == 0 && report.assignment_check_deferred => {
                DispatchOutcome::RouteRefreshDeferred
            }
            Some(receipt)
                if matches!(
                    receipt.status,
                    DeliveryStatus::Delivered | DeliveryStatus::Acked | DeliveryStatus::Expired
                ) =>
            {
                DispatchOutcome::Resolved
            }
            _ if route_refresh_failed => DispatchOutcome::RouteRefreshDeferred,
            _ if report.route_dispatch_calls == 0 && report.recipient_assignment_inbox_only => {
                DispatchOutcome::Resolved
            }
            _ if report.queue_guard_hold.is_some() => DispatchOutcome::Unconfirmed,
            _ if report.queue_guard_deferred.is_some() => DispatchOutcome::QueueGuardDeferred,
            // A conversation hold leaves the envelope in the inbox. The worker has no
            // transport to retry and must not park subsequent work behind this receipt.
            _ if report.native_control_inbox_only => DispatchOutcome::Resolved,
            Some(_)
                if attempted == Some(false)
                    && direct.skipped.get()
                    && !report.waiting_for_hosted_registration =>
            {
                // The inbox item no longer has permission for this worker to send it.
                DispatchOutcome::Resolved
            }
            Some(receipt)
                if attempted == Some(false)
                    && receipt.attempts < crate::dispatcher::MAX_DELIVER =>
            {
                DispatchOutcome::NoRoute
            }
            _ => {
                if receipt.is_some()
                    && report.failure_stages.last() != Some(&FailureStage::DeadExplicitRoute)
                {
                    let allow_probes =
                        crate::identity::host_probes_allowed(self.config.home_override.as_deref());
                    let explicit_entry = lock(&self.routes)
                        .get(recipient)
                        .filter(|entry| entry.explicit)
                        .cloned();
                    let dead_explicit = explicit_entry.is_some_and(|entry| {
                        crate::identity::explicit_route_entry_is_dead(
                            &entry,
                            Some(recipient),
                            allow_probes,
                        )
                    });
                    if dead_explicit {
                        report.record_failure(FailureStage::DeadExplicitRoute);
                    } else {
                        report.record_failure(FailureStage::UnresolvedReceiptStatus);
                    }
                }
                DispatchOutcome::Unconfirmed
            }
        };
        Ok((outcome, route))
    }

    /// A writer may enter with the enqueue gate held. All route writers take
    /// the shared file lock before the in-memory table and its disk snapshot.
    fn lock_route_writer(
        &self,
        deadline: Instant,
    ) -> io::Result<(fs::File, MutexGuard<'_, RouteTable>)> {
        let routes_path = self.config.routes_path.as_deref();
        let path = crate::identity::resolve_routes_path(
            routes_path,
            std::env::var_os("FL_WIRE_ROUTES").as_deref(),
            None,
        );
        let writer = RouteTable::lock_registration_file_until(&path, deadline)?;
        let latest = RouteTable::load_for_write(routes_path)?;
        Ok((writer, self.apply_route_snapshot(latest)))
    }

    fn apply_route_snapshot(&self, latest: RouteTable) -> MutexGuard<'_, RouteTable> {
        let mut live = lock(&self.routes);
        let mut previous_disk = lock(&self.routes_disk);
        live.apply_persisted_delta(&previous_disk, &latest, |name| {
            (self.hosted_codex_lookup)(self.store.as_ref(), name)
        });
        *previous_disk = latest;
        live
    }

    fn routes_for_status(&self) -> RouteTable {
        let (mut live, previous_disk) = {
            let live = lock(&self.routes);
            (live.clone(), lock(&self.routes_disk).clone())
        };
        // Hub can publish a rebind between dispatches. Reflect the checked file
        // in this response without mutating routes or waking delivery workers.
        if let Ok(latest) = RouteTable::load_for_write(self.config.routes_path.as_deref()) {
            live.apply_persisted_delta(&previous_disk, &latest, |name| {
                (self.hosted_codex_lookup)(self.store.as_ref(), name)
            });
        }
        live
    }

    /// The caller holds the writer file and the live table. Write the change
    /// to the latest disk snapshot without persisting unrelated cached routes.
    fn persist_route_change(&self, before: RouteTable, live: &mut RouteTable) -> io::Result<()> {
        let mut previous_disk = lock(&self.routes_disk);
        let mut disk = previous_disk.clone();
        disk.apply_persisted_delta(&before, live, |name| {
            (self.hosted_codex_lookup)(self.store.as_ref(), name)
        });
        if let Err(error) = disk.save(self.config.routes_path.as_deref()) {
            *live = before;
            return Err(error);
        }
        *previous_disk = disk;
        Ok(())
    }

    fn refresh_routes_and_wake_hosted(self: &Arc<Self>) -> io::Result<()> {
        let mut first_holds = Vec::new();
        {
            let (_writer, routes) =
                self.lock_route_writer(Instant::now() + REGISTER_ROUTE_DEADLINE)?;
            let mut queues = lock(&self.dispatch_queues);
            let ready: Vec<_> = queues
                .iter_mut()
                .filter(|(_, queue)| queue.waiting_for_hosted_registration)
                .filter_map(|(name, queue)| {
                    let entry = routes.get(name)?;
                    let binding = (self.hosted_codex_lookup)(self.store.as_ref(), name);
                    let ready = binding.as_ref().is_ok_and(|binding| {
                        binding
                            .as_ref()
                            .is_none_or(|binding| binding.allows_route(name, Some(entry)))
                    });
                    // Use the existing wake read to invalidate old evidence.
                    // A still-refused route alone cannot refresh the receipt proof.
                    if let Some(wait) = queue.current_hosted_wait(Instant::now())
                        && (ready
                            || !matches!(&binding, Ok(Some(binding))
                            if binding.matches_observed_runtime(
                                wait.denial.generation,
                                &wait.denial.runtime,
                            )))
                    {
                        queue.hosted_wait_observation = None;
                    }
                    ready.then(|| name.clone())
                })
                .collect();
            for name in ready {
                let evidence = hold_evidence(
                    &name,
                    None,
                    SuppressionPhase::RetainedFence,
                    FenceReason::WorkerSpawnFailure,
                    &DispatchReport::default(),
                );
                self.wake_recipient_after_registration(
                    &mut queues,
                    &name,
                    &evidence,
                    &mut first_holds,
                );
            }
        }
        log_first_holds(first_holds);
        Ok(())
    }

    fn invalidate_hosted_wait(&self, name: &str, denial: &Arc<HostedRouteDenial>) {
        let mut queues = lock(&self.dispatch_queues);
        if let Some(queue) = queues.get_mut(name)
            && queue
                .current_hosted_wait(Instant::now())
                .is_some_and(|wait| Arc::ptr_eq(&wait.denial, denial))
        {
            queue.hosted_wait_observation = None;
        }
    }

    fn codex_unowned(&self, name: &str) -> bool {
        matches!(
            (self.hosted_codex_lookup)(self.store.as_ref(), name),
            Ok(None)
        )
    }

    fn direct_dispatch(&self, id: &MessageId) -> DirectDispatch {
        lock(&self.awaiting_daemon_state)
            .get(id)
            .filter(|local| local.direct_singleton && !local.transport_started)
            .map_or(DirectDispatch::Existing, |local| {
                DirectDispatch::FirstClaim {
                    require_hosted: local.require_hosted,
                }
            })
    }

    fn local_direct_delivery_requires_hosted(
        &self,
        id: &MessageId,
        authorization: &DirectDispatch,
    ) -> Option<bool> {
        let DirectDispatch::FirstClaim { require_hosted } = *authorization else {
            return None;
        };
        lock(&self.awaiting_daemon_state)
            .get(id)
            .filter(|entry| entry.accepted_local_send)
            .map(|_| require_hosted)
    }

    // The caller holds enqueue_gate and retains the snapshot file guards
    // through Store admission. The primary lock also prevents a legacy snapshot
    // from being superseded by a newly published primary.
    fn lock_queue_guard_retry_route(
        &self,
        retry: &QueueGuardRetry,
        receipt: &DeliveryReceipt,
        entry: Option<&RouteEntry>,
        may_have_sent_keys: bool,
    ) -> Option<LockedRouteSnapshot> {
        if may_have_sent_keys
            || receipt != &retry.head
            || !entry.is_some_and(|entry| retry.route.same_registration_identity(entry))
        {
            return None;
        }
        let (writer, latest) = RouteTable::lock_snapshot_for_deferred_admission(
            self.config.routes_path.as_deref(),
            #[cfg(test)]
            self.deferred_legacy_routes_path.as_deref(),
            Instant::now() + REGISTER_ROUTE_DEADLINE,
        )
        .ok()?;
        let live = self.apply_route_snapshot(latest);
        live.get(&receipt.recipient_name)
            .is_some_and(|live| retry.route.same_registration_identity(live))
            .then_some(writer)
    }

    fn admit_direct_route(
        &self,
        receipt: &DeliveryReceipt,
        entry: Option<&RouteEntry>,
        direct: &DirectDispatchAttempt,
        may_have_sent_keys: bool,
    ) -> DirectAdmission {
        *direct.hosted_route_denial.borrow_mut() = None;
        let recipient = &receipt.recipient_name;
        let lookup = || {
            let current = (self.hosted_codex_delivery_lookup)(self.store.as_ref(), recipient)?;
            if direct
                .guard_retry
                .as_ref()
                .is_some_and(|retry| current.1 != retry.runtime)
            {
                return Err(StoreError::Backend(
                    "queue guard retry runtime changed".into(),
                ));
            }
            Ok(current)
        };
        let authorization = direct.authorization.borrow().clone();
        if let DirectDispatch::LegacyPeerExternal(legacy) = &authorization {
            let current = matches!(
                lookup(),
                Ok((None, Some(runtime))) if runtime == legacy.runtime
            );
            let permit = receipt == &legacy.receipt
                && current
                && !may_have_sent_keys
                && (entry.is_none() || {
                    let _order = lock(&self.enqueue_gate);
                    match self.store.claim_wire_delivery_with_guard(
                        receipt,
                        Some(&legacy.runtime),
                        WireDeliveryClaimGuard::LegacyPeerExternal {
                            claimed: legacy.claimed || direct.legacy_claimed.get(),
                        },
                    ) {
                        Ok(WireDeliveryClaim::Claimed) => {
                            direct.legacy_claimed.set(true);
                            true
                        }
                        _ => false,
                    }
                });
            return if permit {
                DirectAdmission::Permit
            } else {
                direct.skipped.set(true);
                DirectAdmission::Skip
            };
        }
        if authorization == DirectDispatch::ExternalFenceReplay {
            return if matches!(lookup(), Ok((None, _))) {
                DirectAdmission::Permit
            } else {
                direct.skipped.set(true);
                DirectAdmission::Skip
            };
        }
        let allows = |binding: Option<&HostedCodexAssistantBinding>,
                      runtime: Option<&WireDeliveryRuntime>| {
            let route_allowed =
                permits_direct_hosted_route(binding, recipient, entry, may_have_sent_keys);
            // Record only a first-claim denial from the visible generation and
            // revision read together at the ordinary route admission boundary.
            if !route_allowed
                && !may_have_sent_keys
                && direct.guard_retry.is_none()
                && matches!(authorization, DirectDispatch::FirstClaim { .. })
                && receipt.is_unattempted()
                && let Some(runtime) = runtime.filter(|runtime| {
                    runtime.head_revision.is_some()
                        && runtime.slug == hosted_codex_runtime_slug(recipient)
                })
                && let Some(generation) =
                    binding.and_then(HostedCodexAssistantBinding::canonical_observed_generation)
            {
                *direct.hosted_route_denial.borrow_mut() = Some(HostedRouteDenial {
                    receipt: receipt.clone(),
                    runtime: runtime.clone(),
                    generation,
                    observed_at: now_at(),
                    observed_monotonic_at: Instant::now(),
                });
            }
            (!matches!(
                authorization,
                DirectDispatch::FirstClaim {
                    require_hosted: true
                }
            ) || binding.is_some())
                && route_allowed
        };
        if matches!(authorization, DirectDispatch::FirstClaim { .. }) && entry.is_some() {
            let _order = lock(&self.enqueue_gate);
            let _writer = if let Some(retry) = &direct.guard_retry {
                let Some(writer) =
                    self.lock_queue_guard_retry_route(retry, receipt, entry, may_have_sent_keys)
                else {
                    return DirectAdmission::DeferQueueGuard;
                };
                Some(writer)
            } else {
                None
            };
            let result = claim_direct_route(self.store.as_ref(), receipt, lookup, allows)
                .unwrap_or(DirectAdmission::Wait);
            match result {
                DirectAdmission::Permit => {
                    direct.authorization.replace(DirectDispatch::Claimed);
                    if let Some(local) =
                        lock(&self.awaiting_daemon_state).get_mut(&receipt.message_id)
                    {
                        local.transport_started = true;
                    }
                }
                DirectAdmission::Skip => direct.skipped.set(true),
                DirectAdmission::Wait | DirectAdmission::DeferQueueGuard => (),
            }
            return result;
        }
        match lookup() {
            Ok((binding, runtime)) if allows(binding.as_ref(), runtime.as_ref()) => {
                DirectAdmission::Permit
            }
            Ok((Some(_), _)) if may_have_sent_keys => {
                direct.hosted_retry_blocked.set(true);
                DirectAdmission::Wait
            }
            _ => DirectAdmission::Wait,
        }
    }

    fn dispatch_and_refresh_route(
        self: &Arc<Self>,
        msg: &WireMessage,
        recipient: &str,
        now: At,
        direct: &DirectDispatchAttempt,
        report: &mut DispatchReport,
    ) -> io::Result<(Vec<DeliveryReceipt>, Option<bool>, Option<RouteEntry>)> {
        let base = if direct.guard_retry.is_some() {
            // Deferred admission checks its pinned snapshot under the writer locks.
            lock(&self.routes).clone()
        } else {
            // An Owner can publish a route outside this process. Refresh before selecting
            // a transport, keeping the normal receipt/binding gates and replay policy.
            let (_writer, live) =
                self.lock_route_writer(Instant::now() + REGISTER_ROUTE_DEADLINE)?;
            live.clone()
        };
        let mut working = base.clone();
        #[cfg(test)]
        let dispatch = tests::dispatch_with_test_transport;
        #[cfg(not(test))]
        let dispatch = dispatch_message_for_recipient_with_report;
        let local_hosted_requirement =
            self.local_direct_delivery_requires_hosted(&msg.id, &direct.authorization.borrow());
        report.observe_external_codex_refusal = local_hosted_requirement == Some(false);
        report.first_local_direct_delivery = local_hosted_requirement.is_some();
        if matches!(
            *direct.authorization.borrow(),
            DirectDispatch::FirstClaim { .. }
        ) {
            report.locally_delegated_receipt = lock(&self.awaiting_daemon_state)
                .get(&msg.id)
                .and_then(|entry| entry.locally_delegated_receipt.as_ref())
                .filter(|receipt| {
                    Some(&receipt.recipient_id) == report.required_receipt_id.as_ref()
                })
                .cloned();
        }
        report.rechecking_queue_guard = direct.guard_retry.is_some();
        let admitted_recipient = std::cell::RefCell::new(None);
        let (updated, attempted) = dispatch(
            Some(&|receipt| {
                allows_daemon_dispatch(
                    self.store.as_ref(),
                    msg,
                    receipt,
                    direct.locally_admitted_at.as_ref(),
                )
            }),
            self.store.as_ref(),
            &mut working,
            self.config.home_override.as_deref(),
            msg,
            now.clone(),
            recipient,
            report,
            Some(&|receipt, exact, status, increment, at| {
                self.commit_worker_receipt(receipt, exact, status, increment, at)
            }),
            Some(&|receipt, entry, may_have_sent_keys| {
                if admitted_recipient
                    .borrow()
                    .as_ref()
                    .is_some_and(|id| id != &receipt.recipient_id)
                {
                    return DirectAdmission::Skip;
                }
                #[cfg(test)]
                {
                    let hook = lock(&self.before_direct_route_admission).take();
                    if let Some(hook) = hook {
                        hook();
                    }
                }
                if let Some(retry) = &direct.guard_retry {
                    if !msg.to.is_direct() {
                        let _order = lock(&self.enqueue_gate);
                        let Some(_writer) = self.lock_queue_guard_retry_route(
                            retry,
                            receipt,
                            entry,
                            may_have_sent_keys,
                        ) else {
                            return DirectAdmission::DeferQueueGuard;
                        };
                        return if matches!(
                            (self.hosted_codex_delivery_lookup)(self.store.as_ref(), recipient),
                            Ok((_, runtime)) if runtime == retry.runtime
                        ) {
                            DirectAdmission::Permit
                        } else {
                            DirectAdmission::DeferQueueGuard
                        };
                    }
                    if entry.is_none()
                        || may_have_sent_keys
                        || !matches!(
                            &*direct.authorization.borrow(),
                            DirectDispatch::FirstClaim { .. }
                        )
                    {
                        return DirectAdmission::DeferQueueGuard;
                    }
                }
                let admission = self.admit_direct_route(receipt, entry, direct, may_have_sent_keys);
                if direct.guard_retry.is_some() && admission != DirectAdmission::Permit {
                    return DirectAdmission::DeferQueueGuard;
                }
                if admission == DirectAdmission::Permit && entry.is_some() {
                    admitted_recipient.replace(Some(receipt.recipient_id.clone()));
                }
                admission
            }),
            &|native| (self.lookup_native_control_hold)(self.store.as_ref(), native),
        );
        // Discovery inside the dispatch also learns replaced sessions and prunes dead routes;
        // carry both back, and persist them so a restart starts from the refreshed table.
        let attempted_route = report
            .queue_guard_hold
            .as_ref()
            .and_then(|hold| hold.attempted_route.clone())
            .or_else(|| working.get(recipient).cloned());
        let changed = !working.same_routes(&base);
        let (writer, mut live) =
            match self.lock_route_writer(Instant::now() + REGISTER_ROUTE_DEADLINE) {
                Ok(writer) => writer,
                Err(error) => {
                    warn(&format!("cannot update route discovery: {error}"));
                    return Ok((updated, attempted, attempted_route));
                }
            };
        let before = live.clone();
        // Dispatch discovery has no new registration diagnostics of its own.
        working.registration_diagnostics.clear();
        live.merge_daemon_dispatch_result(&base, working);
        if changed && let Err(error) = self.persist_route_change(before, &mut live) {
            warn(&format!("cannot save route discovery: {error}"));
        }
        let winning_after_merge = live.get(recipient).map(|e| e.route.clone());
        drop(live);
        drop(writer);
        if let Some(winning) = winning_after_merge {
            // Passive discovery: vendor change alone satisfies the S2 gate.
            let gone = base.get(recipient).is_none();
            if self.should_release_fence_for(recipient, &winning, false, gone) {
                self.release_fence_for_new_route(
                    recipient,
                    RouteFenceRelease {
                        winning,
                        explicit: false,
                        route_gone_before: gone,
                        at: now,
                    },
                    None,
                );
            }
        }
        Ok((updated, attempted, attempted_route))
    }

    fn admit_pending_receipts(&self, msg: &WireMessage, receipts: &[DeliveryReceipt]) {
        let mut pending = lock(&self.pending_by_recipient);
        for rcpt in receipts {
            if matches!(
                rcpt.status,
                DeliveryStatus::Pending | DeliveryStatus::Delivered
            ) {
                let key = normalize_persona(&rcpt.recipient_name)
                    .unwrap_or_else(|| rcpt.recipient_name.trim().to_ascii_lowercase());
                if !key.is_empty() {
                    pending
                        .entry(key)
                        .or_default()
                        .entry(msg.id.clone())
                        .or_insert_with(|| msg.created_at.clone());
                }
            }
        }
    }

    fn clear_pending_receipt(&self, recipient_name: &str, msg_id: &MessageId) {
        let key = normalize_persona(recipient_name)
            .unwrap_or_else(|| recipient_name.trim().to_ascii_lowercase());
        if key.is_empty() {
            return;
        }
        let mut pending = lock(&self.pending_by_recipient);
        if let Some(map) = pending.get_mut(&key) {
            map.remove(msg_id);
            if map.is_empty() {
                pending.remove(&key);
            }
        }
        drop(pending);
        let should_clear_marker = {
            let mut state = lock(&self.awaiting_daemon_state);
            if let Some(entry) = state.get_mut(msg_id) {
                if entry.direct_singleton && !entry.transport_started {
                    return;
                }
                entry.unscheduled_recipients.remove(&key);
                if entry.unscheduled_recipients.is_empty() && !entry.retain_assignment_evidence {
                    state.remove(msg_id);
                    true
                } else {
                    false
                }
            } else {
                false
            }
        };
        if should_clear_marker {
            let _ = self.store.clear_wire_awaiting_daemon(msg_id);
        }
    }

    /// The pending index and waiting marker use names, while receipts use
    /// physical recipient IDs. Keep a shared name entry until its last
    /// outstanding receipt for the message is resolved.
    fn clear_resolved_pending_receipts<'a>(
        &self,
        resolved: impl IntoIterator<Item = &'a DeliveryReceipt>,
        remaining: impl IntoIterator<Item = &'a DeliveryReceipt>,
    ) {
        let mut names_by_message = BTreeMap::<_, BTreeSet<_>>::new();
        for receipt in resolved {
            names_by_message
                .entry(&receipt.message_id)
                .or_default()
                .insert(receipt.recipient_name.trim().to_ascii_lowercase());
        }
        for receipt in remaining {
            if matches!(
                receipt.status,
                DeliveryStatus::Pending | DeliveryStatus::Delivered
            ) && let Some(names) = names_by_message.get_mut(&receipt.message_id)
            {
                names.remove(&receipt.recipient_name.trim().to_ascii_lowercase());
            }
        }
        for (message_id, names) in names_by_message {
            for name in names {
                self.clear_pending_receipt(&name, message_id);
            }
        }
    }

    fn pending_recipients_snapshot(&self, now: &At) -> Vec<RecipientPendingSummary> {
        let merged = lock(&self.pending_by_recipient).clone();
        let awaiting_by_msg: BTreeMap<MessageId, At> = lock(&self.awaiting_daemon_state)
            .iter()
            .filter_map(|(mid, entry)| {
                (!entry.unscheduled_recipients.is_empty())
                    .then(|| entry.queued_at.as_ref().map(|at| (mid.clone(), at.clone())))
                    .flatten()
            })
            .collect();
        summarize_pending_map_with_awaiting(&merged, &awaiting_by_msg, now)
    }

    fn wire_delivery_observations(&self) -> (Vec<WireDeliveryObservation>, bool) {
        let mut observations: Vec<WireDeliveryObservation> = Vec::new();
        let mut record = |observation: WireDeliveryObservation| {
            if !observation.has_opaque_identity()
                || observations.iter().any(|row| {
                    row.message_id == observation.message_id
                        && row.recipient_id == observation.recipient_id
                })
            {
                return true;
            }
            if observations.len() == MAX_WIRE_DELIVERY_OBSERVATIONS {
                return false;
            }
            observations.push(observation);
            true
        };
        {
            let recoveries = lock(&self.fence_recoveries);
            for hold in recoveries.values() {
                if hold.phase == RetainedFencePhase::QueueGuarded
                    && !hold.queue_guard_head_acked
                    && let Some(receipt) = &hold.queue_guard_head
                    && receipt.status == DeliveryStatus::Pending
                    && let Some(at) = &hold.queue_guard_uncertainty_observed_at
                    && !record(WireDeliveryObservation {
                        message_id: receipt.message_id.clone(),
                        recipient_id: receipt.recipient_id.clone(),
                        observed_at: at.clone(),
                        reason: WireDeliveryObservationReason::DeliveryUncertain,
                    })
                {
                    return (observations, false);
                }
            }
        }
        let queues = lock(&self.dispatch_queues);
        let now = Instant::now();
        for queue in queues.values() {
            if let Some(wait) = queue.current_hosted_wait(now)
                && !record(WireDeliveryObservation {
                    message_id: wait.denial.receipt.message_id.clone(),
                    recipient_id: wait.denial.receipt.recipient_id.clone(),
                    observed_at: wait.denial.observed_at.clone(),
                    reason: WireDeliveryObservationReason::AwaitingHostedRoute,
                })
            {
                return (observations, false);
            }
        }
        (observations, true)
    }

    /// Start one queued worker, or retain it until an active slot becomes available.
    /// The queue mutex is held by the caller, so a worker cannot race its admission.
    fn start_queued_worker(
        self: &Arc<Self>,
        queues: &mut BTreeMap<String, RecipientDispatchQueue>,
        recipient: &str,
        evidence: &FenceDiagnostic,
        first_holds: &mut Vec<FenceDiagnostic>,
    ) -> Result<(), String> {
        let active = queues.values().filter(|queue| queue.worker_active).count();
        let Some(queue) = queues.get_mut(recipient) else {
            return Ok(());
        };
        if queue.worker_active || queue.pending.is_empty() || queue.queue_guard_deferred.is_some() {
            return Ok(());
        }
        if !self.startup_queue_guards_known.load(Ordering::SeqCst)
            || active >= MAX_DISPATCH_RECIPIENTS
        {
            queue.waiting_for_capacity = true;
            if queue.recovery.is_some() {
                lock(&self.dispatch_diagnostics).set_fence_recovery_attention(
                    recipient,
                    FenceRecoveryOutcome::WaitingForWorker,
                    false,
                );
            }
            return Ok(());
        }
        queue.waiting_for_capacity = false;
        queue.waiting_for_route = false;
        queue.waiting_for_route_refresh = false;
        queue.waiting_for_hosted_registration = false;
        queue.hosted_wait_observation = None;
        queue.composer_retry_at = None;
        queue.worker_active = true;
        if let Err(error) = self.spawn_recipient_worker(recipient.to_string()) {
            let recovery = queue.recovery.take();
            let mut row = evidence.clone();
            row.phase = SuppressionPhase::RetainedFence;
            row.first_reason = FenceReason::WorkerSpawnFailure;
            row.decisive_reason = FenceReason::WorkerSpawnFailure;
            if let Some(log) = self
                .retain_overflow_fence_at(
                    recipient,
                    row,
                    recovery.as_ref().and_then(|run| run.route.as_ref()),
                    false,
                )
                .0
            {
                first_holds.push(log);
            }
            queues.remove(recipient);
            if let Some(run) = recovery {
                self.finish_fence_recovery(
                    recipient,
                    &run,
                    FenceRecoveryOutcome::ReplayFailed,
                    false,
                );
            }
            return Err(format!("could not start delivery worker: {error}"));
        }
        Ok(())
    }

    fn spawn_recipient_worker(self: &Arc<Self>, recipient: String) -> io::Result<()> {
        #[cfg(test)]
        if self.fail_next_worker_spawn.swap(false, Ordering::SeqCst) {
            return Err(io::Error::other("injected worker spawn failure"));
        }
        let owner = Arc::clone(self);
        #[cfg(test)]
        let endpoint = crate::runtime_context::pinned_endpoint();
        std::thread::Builder::new()
            .name("fl-wire-dispatch".into())
            .spawn(move || {
                #[cfg(test)]
                let _scope = endpoint.map(|endpoint| crate::runtime_context::pin(endpoint, None));
                owner.run_recipient_queue(recipient);
            })?;
        Ok(())
    }

    /// A departing worker releases its slot to a queued, capacity-waiting recipient.
    fn wake_capacity_waiters(self: &Arc<Self>) {
        self.wake_dispatch_waiters(None);
    }

    fn wake_dispatch_waiters(self: &Arc<Self>, now: Option<&At>) {
        if self.shutdown.load(Ordering::SeqCst) {
            return;
        }
        // Snapshot inputs only, then project without scheduler locks. Admission
        // below revalidates existence, pending work, worker state and capacity.
        let can_wake = |queue: &RecipientDispatchQueue| {
            !queue.pending.is_empty()
                && (queue.waiting_for_capacity
                    || now.is_some_and(|now| {
                        queue.waiting_for_route_refresh
                            || queue
                                .composer_retry_at
                                .as_ref()
                                .is_some_and(|retry_at| now.unix_millis() >= retry_at.unix_millis())
                    }))
        };
        let candidates: Vec<_> = lock(&self.dispatch_queues)
            .iter()
            .filter(|(_, queue)| can_wake(queue))
            .map(|(name, queue)| {
                (
                    name.clone(),
                    queue.pending.front().map(|job| job.message_id.clone()),
                )
            })
            .collect();
        let candidates: Vec<_> = candidates
            .into_iter()
            .map(|(name, id)| {
                let row = hold_evidence(
                    &name,
                    id.as_ref(),
                    SuppressionPhase::RetainedFence,
                    FenceReason::WorkerSpawnFailure,
                    &DispatchReport::default(),
                );
                (name, id, row)
            })
            .collect();
        let mut first_holds = Vec::new();
        let mut queues = lock(&self.dispatch_queues);
        for (name, id, mut row) in candidates {
            if queues.values().filter(|queue| queue.worker_active).count()
                >= MAX_DISPATCH_RECIPIENTS
            {
                break;
            }
            if !queues.get(&name).is_some_and(can_wake) {
                continue;
            }
            if queues
                .get(&name)
                .and_then(|queue| queue.pending.front())
                .map(|job| &job.message_id)
                != id.as_ref()
            {
                // A different oldest job may have arrived during projection.
                // Keep scheduling unchanged and leave its trigger unknown.
                row.trigger_message_id = None;
                row.trigger_message_id_digest = None;
                row.trigger_message_id_omitted = false;
            }
            if let Err(error) = self.start_queued_worker(&mut queues, &name, &row, &mut first_holds)
            {
                warn(&format!("{}: {error}", sanitize_for_warning(&name)));
            }
        }
        drop(queues);
        log_first_holds(first_holds);
    }

    /// Enqueue while the caller holds `enqueue_gate`. A worker owns each persona until its
    /// queue empties, so IDs are deduplicated even while a push is in flight.
    /// Return safe first holds through `first_holds`; the caller logs them after
    /// releasing its enqueue guard as well as the scheduler/fence guards.
    fn schedule_dispatch(
        self: &Arc<Self>,
        msg: &WireMessage,
        recipients: &[DeliveryReceipt],
        now: At,
        first_holds: &mut Vec<FenceDiagnostic>,
    ) -> Result<(), String> {
        self.schedule_delivery(
            msg,
            recipients,
            QueuedDelivery {
                message_id: msg.id.clone(),
                locally_admitted_at: Some(now.clone()),
                enqueued_at: now,
                direct: self.direct_dispatch(&msg.id),
                admitted_recipient_id: None,
            },
            true,
            first_holds,
        )
    }

    fn schedule_delivery(
        self: &Arc<Self>,
        msg: &WireMessage,
        recipients: &[DeliveryReceipt],
        delivery: QueuedDelivery,
        fresh_admission: bool,
        first_holds: &mut Vec<FenceDiagnostic>,
    ) -> Result<(), String> {
        let evidence: Vec<_> = recipients
            .iter()
            .map(|receipt| {
                hold_evidence(
                    &receipt.recipient_name.to_ascii_lowercase(),
                    Some(&msg.id),
                    SuppressionPhase::PrefixDraining,
                    FenceReason::QueueOverflow,
                    &DispatchReport::default(),
                )
            })
            .collect();
        let mut queues = lock(&self.dispatch_queues);
        let mut errors = Vec::new();
        for (receipt, evidence) in recipients.iter().zip(evidence) {
            if matches!(
                receipt.status,
                DeliveryStatus::Delivered | DeliveryStatus::Acked | DeliveryStatus::Expired
            ) {
                continue;
            }
            let name = receipt.recipient_name.to_ascii_lowercase();
            let mut delivery = delivery.clone();
            if fresh_admission {
                delivery.admitted_recipient_id = Some(receipt.recipient_id.clone());
            }
            if let Some(queue) = queues.get_mut(&name) {
                if queue.in_flight.as_ref() == Some(&msg.id)
                    || queue.pending.iter().any(|job| job.message_id == msg.id)
                {
                    continue;
                }
                #[cfg(test)]
                let queue_limit = self.queue_limit_override.load(Ordering::SeqCst);
                #[cfg(not(test))]
                let queue_limit = MAX_QUEUED_PER_RECIPIENT;
                if queue.overflowed || queue.pending.len() >= queue_limit {
                    self.track_fence_message(&name, delivery.clone());
                    if !queue.overflowed {
                        queue.overflowed = true;
                        let first_hold = if let Some(route) = &queue.released_route
                            && queue.recovery.is_none()
                        {
                            // The ordinary drain can still lose a receipt write. Hold
                            // ACK releases until it finishes, even if overflow began
                            // after the timed submit had already cleared the fence.
                            let (first_hold, since) =
                                self.retain_overflow_fence_at(&name, evidence.clone(), None, false);
                            if lock(&self.overflow_recipients).contains(&name) {
                                // Route capture is best effort while holding dispatch_queues.
                                // Preserve the captured identity or fall back to the released
                                // route so a later registration can clear this fence.
                                lock(&self.fence_routes)
                                    .entry(name.clone())
                                    .or_insert_with(|| route.route.clone());
                                lock(&self.fence_recoveries).insert(
                                    name.clone(),
                                    RetainedFenceRecovery::new(
                                        Some(route.clone()),
                                        since,
                                        RetainedFencePhase::OverflowOnly,
                                    ),
                                );
                            }
                            first_hold
                        } else {
                            if queue.recovery.is_none() {
                                self.record_fence_route(&name);
                            }
                            let _blocked = lock(&self.overflow_recipients);
                            let mut diagnostics = lock(&self.dispatch_diagnostics);
                            let mut row = evidence.clone();
                            row.hold_observed_at = now_at();
                            diagnostics.retain(row)
                        };
                        if let Some(log) = first_hold {
                            first_holds.push(log);
                        }
                    }
                    queue.route_generation = queue.route_generation.wrapping_add(1);
                    let wake = queue.waiting_for_route && !queue.pending.is_empty();
                    if wake
                        && let Err(error) =
                            self.start_queued_worker(&mut queues, &name, &evidence, first_holds)
                    {
                        warn(&format!("{}: {error}", sanitize_for_warning(&name)));
                    }
                    errors.push(name);
                    continue;
                }
                if queue.recovery.is_some() {
                    self.track_fence_message(&name, delivery.clone());
                }
                queue.pending.push_back(delivery.clone());
                // An arrival during an in-flight no-route lookup is also a wake request.
                // Otherwise the worker can exit after this arrival without observing it.
                queue.route_generation = queue.route_generation.wrapping_add(1);
                let wake = queue.waiting_for_route;
                if wake
                    && let Err(error) =
                        self.start_queued_worker(&mut queues, &name, &evidence, first_holds)
                {
                    warn(&format!("{}: {error}", sanitize_for_warning(&name)));
                    errors.push(name);
                }
                continue;
            }
            if lock(&self.overflow_recipients).contains(&name)
                || self.overflow_capacity_exhausted.load(Ordering::SeqCst)
            {
                self.track_fence_message(&name, delivery.clone());
                errors.push(name);
                continue;
            }
            if queues.len() >= MAX_TRACKED_RECIPIENTS {
                let mut row = evidence.clone();
                row.phase = SuppressionPhase::RetainedFence;
                if let Some(log) = self.retain_overflow_fence(&name, row) {
                    first_holds.push(log);
                }
                errors.push(name);
                continue;
            }
            let mut queue = RecipientDispatchQueue::default();
            queue.pending.push_back(delivery.clone());
            queues.insert(name.clone(), queue);
            if let Err(error) = self.start_queued_worker(&mut queues, &name, &evidence, first_holds)
            {
                warn(&format!(
                    "could not start delivery worker for {}: {error}",
                    sanitize_for_warning(&name)
                ));
                errors.push(name);
            }
        }
        drop(queues);
        if errors.is_empty() {
            Ok(())
        } else {
            let names = errors
                .iter()
                .take(WARN_MAX_LISTED_SKIPS)
                .map(|name| sanitize_for_warning(name))
                .collect::<Vec<_>>()
                .join(", ");
            Err(format!(
                "message {} is stored; delivery remains pending for {} recipient(s): {names}",
                msg.id,
                errors.len()
            ))
        }
    }

    fn run_recipient_queue(self: Arc<Self>, recipient: String) {
        loop {
            #[cfg(test)]
            let has_dependent_delivery;
            let empty_evidence = hold_evidence(
                &recipient,
                None,
                SuppressionPhase::RetainedFence,
                FenceReason::QueueOverflow,
                &DispatchReport::default(),
            );
            let (
                mut delivery,
                route_generation,
                recovery,
                released_route,
                composer_reprobes,
                composer_busy_since,
                guard_retry,
                redeliver,
            ) = {
                let mut queues = lock(&self.dispatch_queues);
                if self.shutdown.load(Ordering::SeqCst) {
                    queues.remove(&recipient);
                    drop(queues);
                    self.wake_capacity_waiters();
                    return;
                }
                let Some(queue) = queues.get_mut(&recipient) else {
                    return;
                };
                let Some(delivery) = queue.pending.pop_front() else {
                    #[cfg(test)]
                    if let Some((entered, resume)) = lock(&self.empty_exit_hook).take() {
                        let _ = entered.send(());
                        let _ = resume.recv_timeout(Duration::from_secs(5));
                    }
                    let recovery = queue.recovery.take();
                    let overflowed = queue.overflowed;
                    let first_hold = if overflowed {
                        self.retain_overflow_fence_at(
                            &recipient,
                            empty_evidence,
                            recovery.as_ref().and_then(|run| run.route.as_ref()),
                            false,
                        )
                        .0
                    } else {
                        None
                    };
                    if let Some(run) = recovery {
                        self.finish_fence_recovery(
                            &recipient,
                            &run,
                            FenceRecoveryOutcome::Resolved,
                            overflowed,
                        );
                    }
                    queues.remove(&recipient);
                    drop(queues);
                    log_first_holds(first_hold.into_iter().collect());
                    self.wake_capacity_waiters();
                    return;
                };
                #[cfg(test)]
                {
                    has_dependent_delivery = queue.dependent_delivery.is_some();
                }
                queue.in_flight = Some(delivery.message_id.clone());
                let guard_retry = queue
                    .queue_guard_retry
                    .take()
                    .filter(|retry| retry.head.message_id == delivery.message_id);
                let redeliver = queue.recovery.is_some()
                    || queue.recovery_redeliveries.contains(&delivery.message_id);
                (
                    delivery,
                    queue.route_generation,
                    queue.recovery.clone(),
                    queue.released_route.clone(),
                    queue.composer_reprobes,
                    queue.composer_busy_since.clone(),
                    guard_retry,
                    redeliver,
                )
            };
            #[cfg(test)]
            if has_dependent_delivery {
                let delivered = self.dispatch_dependent_delivery(&recipient, &delivery);
                let mut queues = lock(&self.dispatch_queues);
                let Some(queue) = queues.get_mut(&recipient) else {
                    return;
                };
                queue.in_flight = None;
                queue.in_flight_ack = None;
                if !delivered {
                    queue.pending.push_front(delivery);
                    queue.worker_active = false;
                    return;
                }
                continue;
            }
            let message_id = delivery.message_id.clone();
            let enqueued_at = delivery.enqueued_at.clone();
            let mut direct = DirectDispatchAttempt::new(delivery.direct.clone());
            direct.locally_admitted_at = delivery.locally_admitted_at.clone();
            direct.guard_retry = guard_retry;
            let mut report = DispatchReport {
                required_receipt_id: delivery.admitted_recipient_id.clone(),
                ..DispatchReport::default()
            };
            let mut failed_recovery = None;
            let message = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                self.store.get_wire_message(&message_id)
            }));
            let mut is_group = false;
            let mut pre_dispatch_runtime = None;
            let (mut outcome, attempted_route) = match message {
                Ok(Ok(Some(mut msg))) => {
                    is_group = !msg.to.is_direct();
                    if redeliver {
                        msg.body = format!("{TIMED_FENCE_REDELIVERY_NOTICE}\n\n{}", msg.body);
                    }
                    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        let target = if let Some(run) = &recovery {
                            match self.probe_fence_recovery_route(&recipient, run.route.as_ref()) {
                                Ok((target, binding)) => {
                                    run.route.as_ref().map(|route| (route, target, binding))
                                }
                                Err(reason) => return Err(reason),
                            }
                        } else {
                            if let Some(route) = &released_route
                                && matches!(
                                    self.probe_fence_recovery_route(&recipient, Some(route)),
                                    Err(FenceRecoveryOutcome::SeatBusy)
                                )
                            {
                                return Ok((DispatchOutcome::ComposerBusy, None));
                            }
                            None
                        };
                        // Save the live runtime before the first guard access.
                        // A subsequent Store outage cannot tell us what used to own this route.
                        if direct.guard_retry.is_none()
                            && recovery.is_none()
                            && delivery.admitted_recipient_id.is_some()
                            && (matches!(delivery.direct, DirectDispatch::FirstClaim { .. })
                                || (is_group && delivery.direct == DirectDispatch::Existing))
                        {
                            pre_dispatch_runtime = (self.hosted_codex_delivery_lookup)(
                                self.store.as_ref(),
                                &recipient,
                            )
                            .ok()
                            .map(|(_, runtime)| runtime);
                        }
                        let result = self.dispatch_and_propagate(
                            &msg,
                            &recipient,
                            enqueued_at.clone(),
                            target,
                            &direct,
                            &mut report,
                        )?;
                        if released_route.is_some()
                            && report.composer_busy
                            && report.route_dispatch_calls == 1
                            && report.omitted_failure_stages == 0
                            && report.failure_stages.iter().all(|stage| {
                                matches!(
                                    stage,
                                    FailureStage::ComposerOccupiedByNonWireInput
                                        | FailureStage::UnresolvedReceiptStatus
                                )
                            })
                            && matches!(result.0, DispatchOutcome::Unconfirmed)
                        {
                            return Ok((DispatchOutcome::ComposerBusy, result.1));
                        }
                        Ok(result)
                    })) {
                        Ok(Ok(outcome)) => outcome,
                        Ok(Err(reason)) => {
                            failed_recovery = Some(reason);
                            (DispatchOutcome::Unconfirmed, None)
                        }
                        Err(_) => {
                            report.record_failure(FailureStage::WorkerPanic);
                            (DispatchOutcome::Unconfirmed, None)
                        }
                    }
                }
                Ok(Ok(None)) => {
                    report.record_failure(FailureStage::MessageLookupMissing);
                    (DispatchOutcome::Unconfirmed, None)
                }
                Ok(Err(_)) => {
                    report.record_failure(FailureStage::MessageLookupError);
                    (DispatchOutcome::Unconfirmed, None)
                }
                Err(_) => {
                    report.record_failure(FailureStage::WorkerPanic);
                    (DispatchOutcome::Unconfirmed, None)
                }
            };
            if let Some(retry) = &direct.guard_retry
                && report.route_dispatch_calls == 0
                && report.queue_guard_hold.is_none()
                && matches!(
                    outcome,
                    DispatchOutcome::NoRoute | DispatchOutcome::Unconfirmed
                )
            {
                report.queue_guard_deferred = Some(retry.head.clone());
                outcome = DispatchOutcome::QueueGuardDeferred;
            }
            delivery.direct = direct.authorization.into_inner();
            let deferred_guard = report.queue_guard_deferred.as_ref().map(|head| {
                // Preserve the original zero-submit evidence across temporary reads.
                // A consumed claim remains ACK-only, even if its queue process did not start.
                let already_retrying = direct.guard_retry.is_some();
                let retry_allowed = recovery.is_none()
                    && (matches!(delivery.direct, DirectDispatch::FirstClaim { .. })
                        || ((is_group || already_retrying)
                            && delivery.direct == DirectDispatch::Existing))
                    && delivery.admitted_recipient_id.as_ref() == Some(&head.recipient_id)
                    && head.is_unattempted();
                let retry = if !retry_allowed {
                    None
                } else if let Some(retry) = direct.guard_retry.as_ref() {
                    (head == &retry.head).then(|| retry.clone())
                } else {
                    attempted_route
                        .as_ref()
                        .zip(pre_dispatch_runtime.take())
                        .map(|(route, runtime)| QueueGuardRetry {
                            head: head.clone(),
                            route: route.clone(),
                            runtime,
                        })
                };
                DeferredQueueGuard {
                    head: head.clone(),
                    retry,
                    checked_at: None,
                }
            });
            let legacy_continuation = direct.legacy_continuation.into_inner();
            if matches!(outcome, DispatchOutcome::ComposerBusy)
                && let Some(continuation) = &legacy_continuation
            {
                delivery.direct = DirectDispatch::LegacyPeerExternal(Arc::clone(continuation));
            }
            if recovery.is_some() && matches!(outcome, DispatchOutcome::NoRoute) {
                outcome = DispatchOutcome::Unconfirmed;
                failed_recovery = Some(FenceRecoveryOutcome::RouteChanged);
            }
            let composer_exhausted = matches!(outcome, DispatchOutcome::ComposerBusy)
                && composer_reprobes >= COMPOSER_OCCUPIED_MAX_REPROBES;
            if composer_exhausted {
                report.record_failure(FailureStage::ComposerOccupiedByNonWireInput);
                outcome = DispatchOutcome::Unconfirmed;
            }
            let mut evidence = hold_evidence(
                &recipient,
                Some(&message_id),
                SuppressionPhase::RetainedFence,
                FenceReason::UnresolvedReceiptStatus,
                &report,
            );
            #[cfg(test)]
            if matches!(outcome, DispatchOutcome::NoRoute) {
                let hook = lock(&self.no_route_hook).take();
                if let Some((entered, resume)) = hook {
                    let _ = entered.send(());
                    let _ = resume.recv_timeout(Duration::from_secs(5));
                }
            }
            let mut evicted_no_route = false;
            let mut parked_dispatch = false;
            let mut parked_composer = false;
            let mut unresolved = false;
            let mut replay_stop = recovery.as_ref().and_then(|_| replay_stop_outcome(&report));
            let mut prefix_overflowed = false;
            let mut held_jobs = VecDeque::new();
            let mut in_flight_ack = None;
            let is_composer_occupied_hold =
                evidence.first_reason == FenceReason::ComposerOccupiedByNonWireInput;
            let recognised_payload = evidence
                .recognised_composer_payload
                .as_deref()
                .and_then(crate::dispatcher::recognised_composer_payload);
            let job_at = enqueued_at.clone();
            let mut queues = lock(&self.dispatch_queues);
            if let Some(queue) = queues.get_mut(&recipient) {
                queue.in_flight = None;
                in_flight_ack = queue.in_flight_ack.take();
                if recovery.is_none()
                    && released_route.is_some()
                    && queue.overflowed
                    && !matches!(outcome, DispatchOutcome::RouteRefreshDeferred)
                {
                    replay_stop = replay_stop_outcome(&report);
                    // An ACK can resolve the receipt while the push's receipt
                    // write is failing. The overflow fence still needs that fault.
                    if replay_stop.is_some() {
                        outcome = DispatchOutcome::Unconfirmed;
                    }
                }
                match outcome {
                    DispatchOutcome::RecoverySubmitted | DispatchOutcome::Unconfirmed => {
                        if matches!(outcome, DispatchOutcome::RecoverySubmitted)
                            && let Some(run) = queue.recovery.take()
                        {
                            queue.recovery_redeliveries.remove(&message_id);
                            queue.released_route = run.route.clone();
                            // Keep the admitted prefix in order while ownership passes
                            // from timed recovery to the regular worker.
                            let result = if queue.overflowed {
                                FenceRecoveryOutcome::PrefixOverflow
                            } else {
                                lock(&self.fence_routes).remove(&recipient);
                                lock(&self.overflow_recipients).remove(&recipient);
                                lock(&self.dispatch_diagnostics).clear_recipient(&recipient);
                                FenceRecoveryOutcome::Released
                            };
                            self.finish_fence_recovery(&recipient, &run, result, false);
                        } else {
                            if matches!(outcome, DispatchOutcome::RecoverySubmitted) {
                                replay_stop = Some(FenceRecoveryOutcome::ReplayWorkerFailed);
                                evidence.first_reason = FenceReason::ReplayStateUnavailable;
                                evidence.decisive_reason = FenceReason::ReplayStateUnavailable;
                                outcome = DispatchOutcome::Unconfirmed;
                            }
                            // Never let a later message overtake an unconfirmed push.
                            held_jobs = std::mem::take(&mut queue.pending);
                            prefix_overflowed = queue.overflowed;
                            queue.overflowed = true;
                            queue.worker_active = false;
                            unresolved = true;
                        }
                    }
                    DispatchOutcome::Resolved => {
                        queue.recovery_redeliveries.remove(&message_id);
                        queue.composer_reprobes = 0;
                        queue.composer_busy_since = None;
                        queue.composer_backoff = Duration::ZERO;
                        if let Some(run) = &recovery {
                            let mut recoveries = lock(&self.fence_recoveries);
                            if let Some(recovery) = recoveries.get_mut(&recipient)
                                && run.is_current(recovery)
                            {
                                recovery.pending.retain(|job| job.message_id != message_id);
                            }
                        }
                    }
                    DispatchOutcome::ComposerBusy => {
                        // A turn started by the confirmed replay can occupy the composer.
                        // Keep the oldest job queued without spending another recovery attempt.
                        queue.pending.push_front(delivery.clone());
                        queue.composer_reprobes += 1;
                        queue.composer_backoff = (queue.composer_backoff * 2).clamp(
                            COMPOSER_OCCUPIED_REPROBE_INITIAL_BACKOFF,
                            COMPOSER_OCCUPIED_REPROBE_MAX_BACKOFF,
                        );
                        let park_at = now_at();
                        queue.composer_retry_at = Some(At::from_unix_millis(
                            park_at
                                .unix_millis()
                                .saturating_add(queue.composer_backoff.as_millis() as u64),
                        ));
                        queue.composer_busy_since.get_or_insert(park_at);
                        queue.worker_active = false;
                        parked_composer = true;
                    }
                    DispatchOutcome::RouteRefreshDeferred => {
                        // The route snapshot failed before admission or transport. Keep
                        // the exact head and let the next scheduler poll retry it.
                        queue.pending.push_front(delivery.clone());
                        queue.waiting_for_route_refresh = true;
                        queue.worker_active = false;
                        parked_dispatch = true;
                    }
                    DispatchOutcome::QueueGuardDeferred => {
                        let deferred = deferred_guard.expect("deferred receipt");
                        if !in_flight_ack
                            .as_ref()
                            .is_some_and(|ack| ack_matches_queue_guard(ack, &deferred.head))
                        {
                            queue.pending.push_front(delivery.clone());
                            queue.queue_guard_deferred = Some(deferred);
                            queue.worker_active = false;
                            parked_dispatch = true;
                        }
                    }
                    DispatchOutcome::NoRoute => {
                        if queue.route_generation == route_generation {
                            if report.waiting_for_hosted_registration
                                || queue.overflowed
                                || queue.released_route.is_some()
                            {
                                // The accepted prefix must remain ordered and wakeable; only
                                // messages beyond the bound stay exclusively in the inbox.
                                queue.pending.push_front(delivery.clone());
                                queue.waiting_for_route = true;
                                queue.waiting_for_hosted_registration =
                                    report.waiting_for_hosted_registration;
                                queue.hosted_wait_observation = direct
                                    .hosted_route_denial
                                    .take()
                                    .filter(|denial| {
                                        !is_group
                                            && report.waiting_for_hosted_registration
                                            && denial.receipt.message_id == message_id
                                            && denial.receipt.recipient_name == recipient
                                            && delivery.admitted_recipient_id.as_ref()
                                                == Some(&denial.receipt.recipient_id)
                                            && !in_flight_ack.as_ref().is_some_and(|ack| {
                                                ack_matches_queue_guard(ack, &denial.receipt)
                                            })
                                    })
                                    .map(|denial| HostedRouteWait {
                                        route_generation,
                                        denial: Arc::new(denial),
                                    });
                                queue.worker_active = false;
                                parked_dispatch = true;
                            } else {
                                // No route and no concurrent wake: leave messages in the inbox.
                                evicted_no_route = true;
                            }
                        } else {
                            // Registration or a new arrival raced discovery. Retry the oldest
                            // message while still owning this recipient's worker.
                            queue.pending.push_front(delivery.clone());
                        }
                    }
                }
            }
            if evicted_no_route && let Some(queue) = queues.remove(&recipient) {
                let mut admissions = lock(&self.awaiting_daemon_state);
                for id in std::iter::once(&message_id)
                    .chain(queue.pending.iter().map(|job| &job.message_id))
                {
                    if let Some(entry) = admissions.get_mut(id) {
                        // The old unowned no-route work is inbox-only. Keep its
                        // marker available if Store takes hosted ownership later.
                        entry.require_hosted = true;
                    }
                }
            }
            let mut first_hold = None;
            let queue_guard_hold = report.queue_guard_hold.as_ref();
            if unresolved {
                // Fence and remove while holding the same map lock: no sender may create
                // a replacement worker between those two actions.
                // A prefix overflow has already left untracked messages in the inbox.
                // A long hosted turn can exhaust the ordinary parks without
                // any push call. Reuse the exact registration released by the
                // preceding timed submit so the next probe cannot switch routes.
                let exhausted_busy_route = released_route.as_ref().filter(|_| composer_exhausted);
                let retryable = replay_stop.is_none()
                    && queue_guard_hold.is_none()
                    // A timed replay must respect the refused uncertain hosted retry.
                    && !direct.hosted_retry_blocked.get()
                    && !matches!(delivery.direct, DirectDispatch::LegacyPeerExternal(_))
                    && !prefix_overflowed
                    && (exhausted_busy_route.is_some() || transport_fence_can_recover(&evidence));
                // The normal drain may have switched routes after the timed submit.
                // A deferred registration for the route that received this push
                // must not release a stopped fence.
                let fenced_route = recovery
                    .as_ref()
                    .and_then(|run| run.route.as_ref())
                    .or(exhausted_busy_route)
                    .or(attempted_route
                        .as_ref()
                        .filter(|_| replay_stop.is_some() || queue_guard_hold.is_some()));
                let since = self.retain_overflow_fence_at(
                    &recipient,
                    evidence,
                    fenced_route,
                    replay_stop.is_some(),
                );
                first_hold = since.0;
                if let Some(hold) = queue_guard_hold {
                    if lock(&self.overflow_recipients).contains(&recipient) {
                        let mut state = RetainedFenceRecovery::new(
                            attempted_route,
                            since.1,
                            RetainedFencePhase::QueueGuarded,
                        );
                        state.queue_guard_head_acked = in_flight_ack
                            .as_ref()
                            .is_some_and(|ack| ack_matches_queue_guard(ack, &hold.receipt));
                        state.queue_guard_head = Some(hold.receipt.clone());
                        state.queue_guard_uncertainty_observed_at = (hold.uncertain_submission
                            && !state.queue_guard_head_acked
                            && hold.receipt.message_id == message_id
                            && delivery.admitted_recipient_id.as_ref()
                                == Some(&hold.receipt.recipient_id))
                        .then(now_at);
                        for held in held_jobs {
                            if held.admitted_recipient_id.is_some() {
                                state.hold(held);
                            }
                        }
                        lock(&self.fence_recoveries).insert(recipient.clone(), state);
                    }
                } else if let Some(run) = &recovery {
                    let mut recoveries = lock(&self.fence_recoveries);
                    if let Some(recovery) = recoveries.get_mut(&recipient)
                        && run.is_current(recovery)
                        && replay_stop.is_none()
                    {
                        recovery.hold(delivery.clone());
                        for held in held_jobs {
                            recovery.hold(held);
                        }
                    }
                    drop(recoveries);
                    self.finish_fence_recovery(
                        &recipient,
                        run,
                        replay_stop
                            .or(failed_recovery)
                            .unwrap_or(FenceRecoveryOutcome::ReplayFailed),
                        false,
                    );
                } else if let Some(reason) = replay_stop {
                    if let Some(state) = lock(&self.fence_recoveries).get_mut(&recipient) {
                        state.phase = RetainedFencePhase::ReplayStopped;
                        state.pending.clear();
                        lock(&self.dispatch_diagnostics)
                            .set_fence_recovery_attention(&recipient, reason, false);
                    }
                } else if retryable
                    && normalize_persona(&recipient).as_deref() == Some(recipient.as_str())
                    && lock(&self.overflow_recipients).contains(&recipient)
                {
                    let mut recoveries = lock(&self.fence_recoveries);
                    let recovery = recoveries.entry(recipient.clone()).or_insert_with(|| {
                        let mut state = RetainedFenceRecovery::new(
                            exhausted_busy_route.cloned().or(attempted_route),
                            since.1,
                            RetainedFencePhase::Waiting,
                        );
                        let mut diagnostics = lock(&self.dispatch_diagnostics);
                        if self.fence_recovery_policy.max_attempts == 0 {
                            diagnostics.set_fence_recovery_attention(
                                &recipient,
                                FenceRecoveryOutcome::RecoveryDisabled,
                                false,
                            );
                        } else if exhausted_busy_route.is_some() {
                            let busy_since =
                                composer_busy_since.unwrap_or_else(|| state.since.clone());
                            state.busy_since = Some(busy_since.clone());
                            diagnostics.set_busy_fence_recovery_status(
                                &recipient,
                                FenceRecoveryOutcome::SeatBusy,
                                busy_since,
                                &state.since,
                            );
                        } else {
                            diagnostics.set_fence_recovery_attention(
                                &recipient,
                                FenceRecoveryOutcome::WaitingForDelay,
                                false,
                            );
                        }
                        state
                    });
                    recovery.hold(delivery);
                    for held in held_jobs {
                        recovery.hold(held);
                    }
                }
                if is_composer_occupied_hold
                    && recovery.is_none()
                    && replay_stop.is_none()
                    && !composer_exhausted
                    && let Some(continuation) = &legacy_continuation
                    && lock(&self.overflow_recipients).contains(&recipient)
                {
                    // Publish the volatile permission before an ACK or ready probe can
                    // clear this fence. Only this worker knows the prior call sent no keys.
                    self.record_composer_occupied_reprobe(
                        &recipient,
                        &job_at,
                        recognised_payload,
                        Some(Arc::clone(continuation)),
                    );
                }
                queues.remove(&recipient);
            }
            drop(queues);
            if matches!(
                outcome,
                DispatchOutcome::Resolved | DispatchOutcome::RecoverySubmitted
            ) {
                lock(&self.composer_occupied_reprobes).remove(&recipient);
            }
            log_first_holds(first_hold.into_iter().collect());
            if evicted_no_route || parked_dispatch || parked_composer {
                self.wake_capacity_waiters();
                return;
            }
            if unresolved {
                if queue_guard_hold.is_some() {
                    // An explicit ACK may have committed before this worker installed the hold.
                    self.resume_queue_guard_after_ack(&recipient);
                }
                if is_composer_occupied_hold
                    && recovery.is_none()
                    && replay_stop.is_none()
                    && !composer_exhausted
                    && legacy_continuation.is_none()
                {
                    self.schedule_composer_occupied_reprobe(
                        &recipient,
                        &job_at,
                        recognised_payload,
                    );
                }
                warn(&format!(
                    "delivery unresolved for message {}; later messages for {} remain pending",
                    message_id,
                    sanitize_for_warning(&recipient)
                ));
                self.wake_capacity_waiters();
                return;
            }
        }
    }

    /// The caller holds `dispatch_queues`; this matches `schedule_dispatch` lock order.
    fn record_fence_route(&self, recipient: &str) {
        let norm =
            normalize_persona(recipient).unwrap_or_else(|| recipient.trim().to_ascii_lowercase());
        // Registration may already hold `routes` on this thread; recording then would
        // deadlock and would capture the winning route instead of the fenced one.
        let Ok(routes) = self.routes.try_lock() else {
            return;
        };
        if let Some(entry) = routes.get(&norm) {
            lock(&self.fence_routes).insert(norm, entry.route.clone());
        }
    }

    fn retain_overflow_fence(
        &self,
        recipient: &str,
        row: FenceDiagnostic,
    ) -> Option<FenceDiagnostic> {
        self.retain_overflow_fence_at(recipient, row, None, false).0
    }

    fn retain_overflow_fence_at(
        &self,
        recipient: &str,
        mut row: FenceDiagnostic,
        fenced_route: Option<&RouteEntry>,
        replace_evidence: bool,
    ) -> (Option<FenceDiagnostic>, At) {
        if let Some(entry) = fenced_route {
            lock(&self.fence_routes).insert(recipient.to_string(), entry.route.clone());
        } else if !lock(&self.fence_recoveries)
            .get(recipient)
            .is_some_and(|state| state.phase == RetainedFencePhase::OverflowOnly)
        {
            // A timed submit that left an overflow fence recorded its old route.
            // Keep it available for a deferred winning registration during prefix drain.
            self.record_fence_route(recipient);
        }
        let mut blocked = lock(&self.overflow_recipients);
        let mut diagnostics = lock(&self.dispatch_diagnostics);
        row.hold_observed_at = now_at();
        if blocked.contains(recipient) || blocked.len() < MAX_OVERFLOW_RECIPIENTS {
            blocked.insert(recipient.to_string());
        } else {
            self.overflow_capacity_exhausted
                .store(true, Ordering::SeqCst);
            if row.failure_stages.is_empty() {
                row.first_reason = FenceReason::GlobalMetadataCap;
            }
            row.decisive_reason = FenceReason::GlobalMetadataCap;
        }
        diagnostics.snapshot.global_capacity_exhausted =
            self.overflow_capacity_exhausted.load(Ordering::SeqCst);
        let retained_at = row.hold_observed_at.clone();
        (
            diagnostics.retain_with_replacement(row, replace_evidence),
            retained_at,
        )
    }

    fn track_fence_message(&self, recipient: &str, delivery: QueuedDelivery) {
        if let Some(recovery) = lock(&self.fence_recoveries).get_mut(recipient) {
            if recovery.phase == RetainedFencePhase::QueueGuarded {
                if delivery.admitted_recipient_id.is_some() {
                    recovery.hold(delivery);
                }
                return;
            }
            if !matches!(
                recovery.phase,
                RetainedFencePhase::Waiting | RetainedFencePhase::InProgress
            ) {
                return;
            }
            if recovery.phase == RetainedFencePhase::Waiting
                && recovery.pending.is_empty()
                && recovery.attempts < self.fence_recovery_policy.max_attempts
            {
                lock(&self.dispatch_diagnostics).set_fence_recovery_attention(
                    recipient,
                    FenceRecoveryOutcome::WaitingForDelay,
                    false,
                );
            }
            recovery.hold(delivery);
        }
    }

    fn is_recipient_fenced(&self, recipient: &str) -> bool {
        let queues = lock(&self.dispatch_queues);
        self.has_recipient_fence(recipient, queues.get(recipient))
    }

    fn has_recipient_fence(&self, recipient: &str, queue: Option<&RecipientDispatchQueue>) -> bool {
        lock(&self.overflow_recipients).contains(recipient)
            || queue.is_some_and(|queue| queue.overflowed && queue.recovery.is_none())
    }

    fn clear_recovery_fence(&self, recipient: &str) {
        lock(&self.fence_recoveries).remove(recipient);
    }

    fn finish_fence_recovery(
        &self,
        recipient: &str,
        run: &FenceRecoveryRun,
        outcome: FenceRecoveryOutcome,
        resolved_prefix_overflowed: bool,
    ) {
        let mut recoveries = lock(&self.fence_recoveries);
        let mut current = recoveries
            .get_mut(recipient)
            .filter(|state| run.is_current(state));
        if let Some(state) = current.as_mut()
            && outcome != FenceRecoveryOutcome::SeatBusy
        {
            state.busy_since = None;
            state.consecutive_busy_probes = 0;
        }
        let mut diagnostics = lock(&self.dispatch_diagnostics);
        let mut busy_probe_count = None;
        let outcome = match current {
            Some(state) if outcome == FenceRecoveryOutcome::SeatBusy => {
                // A typed busy refusal proves zero writes. Keep the delay
                // anchored to this poll but return its reserved attempt.
                state.attempts = state.attempts.saturating_sub(1);
                state.phase = RetainedFencePhase::Waiting;
                state.consecutive_busy_probes = state.consecutive_busy_probes.saturating_add(1);
                busy_probe_count = Some(state.consecutive_busy_probes);
                let busy_since = state.busy_since.get_or_insert_with(|| run.at.clone());
                let status = if state.consecutive_busy_probes >= FENCE_BUSY_ATTENTION_PROBES {
                    FenceRecoveryOutcome::SeatBusyProlonged
                } else {
                    FenceRecoveryOutcome::SeatBusy
                };
                diagnostics.set_busy_fence_recovery_status(
                    recipient,
                    status,
                    busy_since.clone(),
                    &run.at,
                );
                outcome
            }
            Some(_) if outcome == FenceRecoveryOutcome::Released => {
                recoveries.remove(recipient);
                diagnostics.clear_fence_recovery_attention(recipient);
                outcome
            }
            Some(state) if outcome == FenceRecoveryOutcome::PrefixOverflow => {
                state.phase = RetainedFencePhase::OverflowOnly;
                state.pending.clear();
                diagnostics.set_fence_recovery_attention(recipient, outcome, false);
                outcome
            }
            Some(state) if outcome == FenceRecoveryOutcome::Resolved => {
                state.attempts = state.attempts.saturating_sub(1);
                if resolved_prefix_overflowed {
                    state.phase = RetainedFencePhase::OverflowOnly;
                    state.pending.clear();
                    diagnostics.set_fence_recovery_attention(
                        recipient,
                        FenceRecoveryOutcome::PrefixOverflow,
                        false,
                    );
                } else {
                    state.phase = RetainedFencePhase::Waiting;
                    if state.pending.is_empty() {
                        diagnostics.clear_fence_recovery_attention(recipient);
                    } else {
                        diagnostics.set_fence_recovery_attention(
                            recipient,
                            FenceRecoveryOutcome::WaitingForDelay,
                            false,
                        );
                    }
                }
                outcome
            }
            Some(state)
                if matches!(
                    outcome,
                    FenceRecoveryOutcome::ReceiptBookkeepingFailed
                        | FenceRecoveryOutcome::ReplayWorkerFailed
                ) =>
            {
                state.phase = RetainedFencePhase::ReplayStopped;
                state.pending.clear();
                diagnostics.set_fence_recovery_attention(recipient, outcome, false);
                outcome
            }
            Some(state) => {
                state.phase = RetainedFencePhase::Waiting;
                diagnostics.set_fence_recovery_attention(
                    recipient,
                    outcome,
                    run.attempt >= self.fence_recovery_policy.max_attempts,
                );
                outcome
            }
            None => FenceRecoveryOutcome::FenceSuperseded,
        };
        let attempt = FenceRecoveryAttempt {
            recipient: recipient.to_string(),
            attempt: run.attempt,
            limit: self.fence_recovery_policy.max_attempts,
            at: run.at.clone(),
            outcome,
            busy_probe_count,
        };
        diagnostics.record_fence_recovery(attempt);
    }

    fn recovery_route_is_current(&self, recipient: &str, entry: &RouteEntry) -> bool {
        lock(&self.routes)
            .get(recipient)
            .is_some_and(|current| entry.same_registration_identity(current))
    }

    fn probe_fence_recovery_route(
        &self,
        recipient: &str,
        route: Option<&RouteEntry>,
    ) -> Result<(RecoveryTarget, Option<RecoveryHostBinding>), FenceRecoveryOutcome> {
        let Some(route) = route else {
            return Err(FenceRecoveryOutcome::DeadRoute);
        };
        {
            let routes = lock(&self.routes);
            let current = routes
                .get(recipient)
                .ok_or(FenceRecoveryOutcome::DeadRoute)?;
            if !route.same_registration_identity(current) {
                return Err(FenceRecoveryOutcome::RouteChanged);
            }
        }
        #[cfg(test)]
        if let Some(hook) = lock(&self.fence_recovery_probe_hook).as_mut() {
            return readiness_result(hook(), true).map(|target| (target, None));
        }
        if !matches!(route.route.canonical_vendor(), "claude" | "codex" | "muse") {
            return Err(FenceRecoveryOutcome::UnsupportedRoute);
        }
        let binding = (self.recovery_host_lookup)(self.store.as_ref(), recipient, route)?
            .ok_or(FenceRecoveryOutcome::NonHostedRoute)?;
        let readiness = probe_retained_fence_readiness(
            route,
            recipient,
            Some(&binding.session_id),
            self.config.home_override.as_deref(),
            binding.runtime_leader_pid,
        );
        readiness_result(readiness, binding.startup_confirmed).map(|target| (target, Some(binding)))
    }

    /// The caller holds the enqueue gate and queue lock. Keep manual releases until
    /// the timed replay ends. An ACK waits for the whole overflow prefix, while a
    /// route change waits for an in-flight prefix job's receipt result.
    fn defer_fence_release(
        &self,
        recipient: &str,
        queue: Option<&RecipientDispatchQueue>,
        wait_for_overflow_prefix: bool,
        update: impl FnOnce(&mut DeferredFenceRelease),
    ) -> bool {
        let Some(queue) = queue else {
            return false;
        };
        let wait_for_overflow = wait_for_overflow_prefix || queue.in_flight.is_some();
        let mut recoveries = lock(&self.fence_recoveries);
        let Some(state) = recoveries.get_mut(recipient).filter(|state| {
            queue
                .recovery
                .as_ref()
                .is_some_and(|run| run.is_current(state))
                || (wait_for_overflow && state.phase == RetainedFencePhase::OverflowOnly)
        }) else {
            // A saturated fence map cannot retain a release. It still must not
            // release a post-replay overflow while the prefix is running.
            return wait_for_overflow && queue.overflowed && queue.released_route.is_some();
        };
        update(&mut state.deferred_release);
        true
    }

    fn recovery_fence_matches(&self, recipient: &str, expected: Option<&Arc<()>>) -> bool {
        expected.is_none_or(|expected| {
            lock(&self.fence_recoveries)
                .get(recipient)
                .is_some_and(|state| Arc::ptr_eq(expected, &state.token))
        })
    }

    fn release_deferred_fences(self: &Arc<Self>) {
        let ready: Vec<_> = {
            let queues = lock(&self.dispatch_queues);
            lock(&self.fence_recoveries)
                .iter_mut()
                .filter(|(_, state)| state.phase != RetainedFencePhase::InProgress)
                .filter_map(|(recipient, state)| {
                    // A replacement can release the fence while an ordinary tail is
                    // parked. Keep the ACK until that prefix no longer owns the queue.
                    let ack = if state.phase == RetainedFencePhase::OverflowOnly
                        && queues.contains_key(recipient)
                    {
                        None
                    } else {
                        state.deferred_release.ack.take()
                    };
                    let route = state.deferred_release.route.take();
                    (route.is_some() || ack.is_some())
                        .then(|| (recipient.clone(), Arc::clone(&state.token), route, ack))
                })
                .collect()
        };
        for (recipient, token, route, ack) in ready {
            if let Some(route) = route {
                self.release_fence_for_new_route(&recipient, route, Some(&token));
            }
            if let Some(at) = ack {
                self.unfence_after_ack(&recipient, at, Some(&token));
            }
        }
    }

    fn recheck_deferred_queue_guards(&self, now: &At) {
        let candidates: Vec<_> = {
            let mut queues = lock(&self.dispatch_queues);
            let mut parked: Vec<_> = queues
                .iter_mut()
                .filter_map(|(name, queue)| {
                    queue
                        .queue_guard_deferred
                        .as_mut()
                        .map(|deferred| (name, deferred))
                })
                .collect();
            parked.sort_by(|(_, a), (_, b)| a.checked_at.cmp(&b.checked_at));
            parked
                .into_iter()
                .take(MAX_FENCE_PROBES_PER_POLL)
                .map(|(name, deferred)| {
                    deferred.checked_at = Some(now.clone());
                    (name.clone(), deferred.head.clone(), deferred.retry.clone())
                })
                .collect()
        };
        for (name, head, retry) in candidates {
            let Ok(current) = self.store.list_wire_receipts(&head.message_id) else {
                continue;
            };
            if let Some(ack) = current
                .iter()
                .find(|row| ack_matches_queue_guard(row, &head))
            {
                self.remember_queue_guard_ack(ack);
                continue;
            }
            let Some(retry) = retry else {
                continue;
            };
            if !current.contains(&head)
                || !matches!(self.store.wire_queue_guarded(&head), Ok(false))
            {
                continue;
            }
            let route_matches = lock(&self.routes)
                .get(&name)
                .map(|route| retry.route.same_registration_identity(route));
            let Ok((_, runtime)) = (self.hosted_codex_delivery_lookup)(self.store.as_ref(), &name)
            else {
                continue;
            };
            let binding_changed = route_matches == Some(false) || runtime != retry.runtime;
            if route_matches.is_none() && !binding_changed {
                continue;
            }
            let mut queues = lock(&self.dispatch_queues);
            if let Some(queue) = queues.get_mut(&name)
                && !queue.worker_active
                && queue.pending.front().is_some_and(|job| {
                    job.message_id == retry.head.message_id
                        && job.admitted_recipient_id.as_ref() == Some(&retry.head.recipient_id)
                })
                && queue.queue_guard_deferred.as_ref().is_some_and(|deferred| {
                    deferred.head == retry.head
                        && deferred.checked_at.as_ref() == Some(now)
                        && deferred.retry.is_some()
                })
            {
                if binding_changed {
                    if let Some(deferred) = queue.queue_guard_deferred.as_mut() {
                        deferred.retry = None;
                    }
                } else {
                    queue.queue_guard_deferred = None;
                    queue.queue_guard_retry = Some(retry);
                    queue.waiting_for_capacity = true;
                }
            }
        }
    }

    fn poll_retained_fences(self: &Arc<Self>, now: At) {
        if !self.initialize_dispatch_inventory(None) {
            return;
        }
        self.release_deferred_fences();
        self.recheck_deferred_queue_guards(&now);
        self.wake_dispatch_waiters(Some(&now));
        let guard_releases: Vec<_> = {
            let mut recoveries = lock(&self.fence_recoveries);
            let mut ready: Vec<_> = recoveries
                .iter_mut()
                .filter(|(_, state)| state.phase == RetainedFencePhase::QueueGuarded)
                .collect();
            ready.sort_by(|(_, lhs), (_, rhs)| {
                (
                    !lhs.queue_guard_head_acked,
                    lhs.queue_guard_release_checked_at.as_ref(),
                )
                    .cmp(&(
                        !rhs.queue_guard_head_acked,
                        rhs.queue_guard_release_checked_at.as_ref(),
                    ))
            });
            ready
                .into_iter()
                .take(MAX_FENCE_PROBES_PER_POLL)
                .map(|(name, state)| {
                    state.queue_guard_release_checked_at = Some(now.clone());
                    name.clone()
                })
                .collect()
        };
        for recipient in guard_releases {
            self.resume_queue_guard_after_ack(&recipient);
        }
        let policy = self.fence_recovery_policy;
        let now_ms = now.unix_millis();
        let due: Vec<_> = {
            let mut recoveries = lock(&self.fence_recoveries);
            let mut eligible: Vec<_> = recoveries
                .iter_mut()
                .filter_map(|(name, state)| {
                    if state.phase != RetainedFencePhase::Waiting
                        || state.pending.is_empty()
                        || state.attempts >= policy.max_attempts
                    {
                        return None;
                    }
                    let eligible_at = state
                        .last_attempt
                        .as_ref()
                        .unwrap_or(&state.since)
                        .unix_millis()
                        .saturating_add(policy.delay_ms);
                    (now_ms >= eligible_at).then_some((eligible_at, name, state))
                })
                .collect();
            // Read-only busy probes can retry indefinitely. Serve the oldest
            // eligibility time first, keeping recipient order for equal times.
            eligible.sort_by_key(|(eligible_at, _, _)| *eligible_at);
            eligible
                .into_iter()
                .take(MAX_FENCE_PROBES_PER_POLL)
                .map(|(_, name, state)| {
                    state.phase = RetainedFencePhase::InProgress;
                    state.attempts += 1;
                    state.last_attempt = Some(now.clone());
                    (
                        name.clone(),
                        FenceRecoveryRun {
                            token: Arc::clone(&state.token),
                            route: state.route.clone(),
                            attempt: state.attempts,
                            at: now.clone(),
                        },
                    )
                })
                .collect()
        };
        for (recipient, run) in due {
            let result = self
                .probe_fence_recovery_route(&recipient, run.route.as_ref())
                .and_then(|_| self.resume_retained_fence(&recipient, &run));
            if let Err(reason) = result {
                self.finish_fence_recovery(&recipient, &run, reason, false);
            }
        }
    }

    fn resume_retained_fence(
        self: &Arc<Self>,
        recipient: &str,
        run: &FenceRecoveryRun,
    ) -> Result<(), FenceRecoveryOutcome> {
        use FenceRecoveryOutcome::{InboxUnavailable, ReplayFailed, Resolved, RouteChanged};

        let _order = lock(&self.enqueue_gate);
        let unread = self
            .store
            .list_wire_inbox(&WireFilter {
                recipient: Some(recipient.to_string()),
                unread_only: true,
                ..Default::default()
            })
            .map_err(|_| InboxUnavailable)?;
        // Match route registration's lock order. No I/O while routes and queues
        // are held together, and the worker revalidates its pin before each send.
        let routes = lock(&self.routes);
        if !run.route.as_ref().is_some_and(|expected| {
            routes
                .get(recipient)
                .is_some_and(|current| expected.same_registration_identity(current))
        }) {
            return Err(RouteChanged);
        }
        let mut queues = lock(&self.dispatch_queues);
        if queues.contains_key(recipient) || !lock(&self.overflow_recipients).contains(recipient) {
            return Err(RouteChanged);
        }
        if queues.len() >= MAX_TRACKED_RECIPIENTS
            || self.overflow_capacity_exhausted.load(Ordering::SeqCst)
        {
            return Err(ReplayFailed);
        }
        let mut recoveries = lock(&self.fence_recoveries);
        let state = recoveries
            .get_mut(recipient)
            .filter(|state| run.is_current(state))
            .ok_or(RouteChanged)?;
        if state.pending_capacity_exhausted {
            return Err(ReplayFailed);
        }
        let mut queue = RecipientDispatchQueue {
            recovery: Some(run.clone()),
            ..Default::default()
        };
        let pending_ids: BTreeSet<_> = state.pending.iter().map(|job| &job.message_id).collect();
        let unread_pending: BTreeMap<_, _> = unread
            .into_iter()
            .filter(|item| {
                item.receipt.status == DeliveryStatus::Pending
                    && pending_ids.contains(&item.message.id)
            })
            .map(|item| (item.message.id, item.receipt.attempts))
            .collect();
        for delivery in &state.pending {
            let Some(&attempts) = unread_pending.get(&delivery.message_id) else {
                continue;
            };
            if attempts >= crate::dispatcher::MAX_DELIVER {
                // Do not let later messages bypass a held receipt that cannot be attempted.
                return Err(ReplayFailed);
            }
            if attempts > 0 {
                queue
                    .recovery_redeliveries
                    .insert(delivery.message_id.clone());
            }
            queue.pending.push_back(QueuedDelivery {
                enqueued_at: run.at.clone(),
                ..delivery.clone()
            });
        }
        state
            .pending
            .retain(|job| unread_pending.contains_key(&job.message_id));
        if queue.pending.is_empty() {
            return Err(Resolved);
        }
        drop(recoveries);
        drop(routes);

        let evidence = hold_evidence(
            recipient,
            queue.pending.front().map(|job| &job.message_id),
            SuppressionPhase::RetainedFence,
            FenceReason::WorkerSpawnFailure,
            &DispatchReport::default(),
        );
        lock(&self.composer_occupied_reprobes).remove(recipient);
        // Preserve the original fence identity while the timed worker owns the queue,
        // so a concurrent winning registration can still satisfy the normal release gate.
        if let Some(entry) = &run.route {
            lock(&self.fence_routes).insert(recipient.to_string(), entry.route.clone());
        }
        // A replay worker still owns the fence's overflow slot in case the
        // worker has to retain the fence again. Only a confirmed submit releases it.
        queues.insert(recipient.to_string(), queue);
        let mut first_holds = Vec::new();
        if let Err(error) =
            self.start_queued_worker(&mut queues, recipient, &evidence, &mut first_holds)
        {
            // The worker-admission path has already restored and recorded the fence.
            warn(&format!("{}: {error}", sanitize_for_warning(recipient)));
        }
        drop(queues);
        log_first_holds(first_holds);
        Ok(())
    }

    fn diagnostics_snapshot(&self) -> DispatchDiagnostics {
        lock(&self.dispatch_diagnostics).snapshot.clone()
    }

    /// Wake only work admitted by this daemon instance. A pre-startup Pending receipt may
    /// already have been delivered and must not be replayed from the store.
    fn wake_recipient_after_registration(
        self: &Arc<Self>,
        queues: &mut BTreeMap<String, RecipientDispatchQueue>,
        recipient: &str,
        evidence: &FenceDiagnostic,
        first_holds: &mut Vec<FenceDiagnostic>,
    ) {
        let Some(queue) = queues.get_mut(recipient) else {
            return;
        };
        queue.route_generation = queue.route_generation.wrapping_add(1);
        if !queue.pending.is_empty()
            && !queue.worker_active
            && let Err(error) = self.start_queued_worker(queues, recipient, evidence, first_holds)
        {
            warn(&format!("{}: {error}", sanitize_for_warning(recipient)));
        }
    }

    fn fence_guarded_messages(
        &self,
        unread: &[WireInboxItem],
    ) -> Result<BTreeSet<MessageId>, StoreError> {
        let direct = unread.iter().filter(|item| {
            item.message.to.is_direct() && item.receipt.status == DeliveryStatus::Pending
        });
        let pending: Vec<_> = direct.clone().map(|item| &item.message.id).collect();
        let unattempted: Vec<_> = direct
            .filter(|item| item.receipt.is_unattempted())
            .map(|item| &item.message.id)
            .collect();
        let mut guarded = self.store.wire_guarded_delivery_messages(&unattempted)?;
        guarded.extend(self.store.wire_peer_inbox_only_messages(&pending)?);
        Ok(guarded)
    }

    fn queue_guarded_inbox(
        &self,
        unread: &[WireInboxItem],
    ) -> Result<BTreeSet<(Iri, MessageId)>, StoreError> {
        let pending: Vec<_> = unread
            .iter()
            .filter(|item| item.receipt.status == DeliveryStatus::Pending)
            .map(|item| item.receipt.clone())
            .collect();
        let mut guarded = BTreeSet::new();
        for batch in pending.chunks(fl_core::ferrowire::WIRE_QUEUE_GUARD_BATCH_LIMIT) {
            guarded.extend(self.store.wire_queue_guarded_receipts(batch)?);
        }
        Ok(guarded)
    }

    fn fence_reschedule_authorization(
        &self,
        item: &WireInboxItem,
        guarded: &BTreeSet<MessageId>,
        queue_guarded: &BTreeSet<(Iri, MessageId)>,
        externally_owned: bool,
        legacy_continuation: Option<&Arc<LegacyPeerDelivery>>,
    ) -> Option<DirectDispatch> {
        if item.receipt.status != DeliveryStatus::Pending
            || queue_guarded.contains(&(
                item.receipt.recipient_id.clone(),
                item.receipt.message_id.clone(),
            ))
        {
            return None;
        }
        if !item.message.to.is_direct() {
            return Some(DirectDispatch::Existing);
        }
        if !guarded.contains(&item.message.id) {
            // An inbox sweep cannot establish that historical direct mail was
            // never sent. Keep the old external fence replay, with an ownership
            // check at the delivery boundary if ownership changes again.
            return externally_owned.then_some(DirectDispatch::ExternalFenceReplay);
        }
        if externally_owned
            && let Some(continuation) = legacy_continuation
            && item.receipt == continuation.receipt
        {
            return Some(DirectDispatch::LegacyPeerExternal(Arc::clone(continuation)));
        }
        let mut awaiting = lock(&self.awaiting_daemon_state);
        if let Some(local) = awaiting.get_mut(&item.message.id)
            && !local.transport_started
        {
            if !local.require_hosted {
                // This daemon accepted the send. Keep its first claim attached
                // to the job as it goes through the retained fence.
                return Some(DirectDispatch::FirstClaim {
                    require_hosted: false,
                });
            }
            // The durable drain owns startup or inline work requiring hosted
            // ownership. Revisit work it previously found behind this fence.
            local.scheduled_routed.clear();
            local.tried_unrouted.clear();
            local.waiting_for_route = false;
        }
        None
    }

    /// Release a retained fence because a winning registration replaced the route
    /// identity recorded on the fence (remodel/vendor change). Redelivery after a
    /// release is at-least-once: a message with `attempts > 0` may already have been
    /// received, so it is redelivered with a notice line before the body.
    fn release_fence_for_new_route(
        self: &Arc<Self>,
        recipient: &str,
        release: RouteFenceRelease,
        expected: Option<&Arc<()>>,
    ) {
        let name =
            normalize_persona(recipient).unwrap_or_else(|| recipient.trim().to_ascii_lowercase());
        if name.is_empty() {
            return;
        }
        let _order = lock(&self.enqueue_gate);
        let still_winning = |routes: &RouteTable| {
            routes
                .get(&name)
                .is_some_and(|current| current.route == release.winning)
        };
        let can_release = |queue: Option<&RecipientDispatchQueue>| {
            self.recovery_fence_matches(&name, expected)
                && self.should_release_fence_for(
                    &name,
                    &release.winning,
                    release.explicit,
                    release.route_gone_before,
                )
                && !self.defer_fence_release(&name, queue, false, |deferred| {
                    deferred.route = Some(release.clone());
                })
                && self.has_recipient_fence(&name, queue)
        };
        if !still_winning(&lock(&self.routes)) {
            return;
        }
        if !can_release(lock(&self.dispatch_queues).get(&name)) {
            return;
        }
        // Do not hold scheduler locks across the store read. Recheck before opening
        // the fence because the ordinary drain may have recorded a receipt fault.
        let Ok(unread) = self.store.list_wire_inbox(&WireFilter {
            recipient: Some(name.clone()),
            unread_only: true,
            ..Default::default()
        }) else {
            return;
        };
        let Ok(guarded) = self.fence_guarded_messages(&unread) else {
            return;
        };
        let Ok(queue_guarded) = self.queue_guarded_inbox(&unread) else {
            return;
        };
        let legacy_continuation = {
            let routes = lock(&self.routes);
            let mut queues = lock(&self.dispatch_queues);
            if !still_winning(&routes) || !can_release(queues.get(&name)) {
                return;
            }
            let reprobe = lock(&self.composer_occupied_reprobes).remove(&name);
            lock(&self.fence_routes).remove(&name);
            self.clear_recovery_fence(&name);
            lock(&self.dispatch_diagnostics).clear_recipient(&name);
            lock(&self.overflow_recipients).remove(&name);
            if let Some(queue) = queues.get_mut(&name) {
                queue.overflowed = false;
            }
            reprobe.and_then(|entry| entry.legacy_continuation)
        };
        warn(&format!(
            "released retained fence for {}: route identity replaced by remodel/vendor change; rescheduling pending delivery to the new route (at-least-once)",
            sanitize_for_warning(&name)
        ));
        let mut first_holds = Vec::new();
        let externally_owned = self.codex_unowned(&name);
        for item in &unread {
            let Some(direct) = self.fence_reschedule_authorization(
                item,
                &guarded,
                &queue_guarded,
                externally_owned,
                legacy_continuation.as_ref(),
            ) else {
                continue;
            };
            let delivery = QueuedDelivery {
                message_id: item.message.id.clone(),
                enqueued_at: release.at.clone(),
                locally_admitted_at: None,
                direct,
                admitted_recipient_id: None,
            };
            let receipt = std::slice::from_ref(&item.receipt);
            let result = if item.receipt.attempts > 0 {
                let mut msg = item.message.clone();
                msg.body = format!(
                    "Note: this is a redelivery after a session change; an earlier delivery attempt was unconfirmed and may already have been received.\n\n{}",
                    msg.body
                );
                self.schedule_delivery(&msg, receipt, delivery, false, &mut first_holds)
            } else {
                self.schedule_delivery(&item.message, receipt, delivery, false, &mut first_holds)
            };
            if let Err(message) = result {
                warn(&message);
            }
        }
        drop(_order);
        log_first_holds(first_holds);
    }

    /// S2 gate: release only when the winning identity differs from the fence-recorded
    /// identity AND (explicit OR vendor changed OR fenced route gone).
    fn should_release_fence_for(
        &self,
        norm: &str,
        winning: &crate::identity::VendorRoute,
        explicit: bool,
        route_gone_before: bool,
    ) -> bool {
        if lock(&self.fence_recoveries)
            .get(norm)
            .is_some_and(|state| state.phase == RetainedFencePhase::QueueGuarded)
        {
            return false;
        }
        let recorded = lock(&self.fence_routes).get(norm).cloned();
        let Some(old) = recorded else {
            // No recorded identity: the S2 gate requires a recorded identity that
            // differs, so there is nothing to prove a release from.
            return false;
        };
        if !route_identity_changed(&old, winning) {
            return false;
        }
        explicit || route_gone_before || old.canonical_vendor() != winning.canonical_vendor()
    }

    /// Complete guard inventory before any worker may start. Store reads happen
    /// outside the enqueue and scheduler locks. During a fault, incoming work
    /// may be stored and queued, but cannot bypass an unknown older guard.
    fn initialize_dispatch_inventory(
        self: &Arc<Self>,
        initial: Option<&StartupGuardSnapshot>,
    ) -> bool {
        if self.startup_queue_guards_known.load(Ordering::SeqCst) {
            return true;
        }
        let fetched;
        let snapshot = match initial {
            Some(snapshot) => snapshot,
            None => {
                let Ok(snapshot) = StartupGuardSnapshot::read(
                    self.store.as_ref(),
                    &self.startup_guard_ack_revision,
                ) else {
                    return false;
                };
                fetched = snapshot;
                &fetched
            }
        };
        if self.seed_queue_guard_holds(snapshot).is_err() {
            return false;
        }
        // Queue the pre-restart admissions before opening the worker gate.
        if self.drain_awaiting_daemon_messages_inner(true).is_err() {
            return false;
        }
        let _order = lock(&self.enqueue_gate);
        let mut queues = lock(&self.dispatch_queues);
        for queue in queues.values_mut() {
            queue.pending.make_contiguous().sort_by(|a, b| {
                (&a.enqueued_at, &a.message_id).cmp(&(&b.enqueued_at, &b.message_id))
            });
        }
        for hold in lock(&self.fence_recoveries).values_mut() {
            hold.pending.make_contiguous().sort_by(|a, b| {
                (&a.enqueued_at, &a.message_id).cmp(&(&b.enqueued_at, &b.message_id))
            });
        }
        self.startup_queue_guards_known
            .store(true, Ordering::SeqCst);
        true
    }

    /// Startup cannot reconstruct a volatile tail from pending history.
    fn seed_queue_guard_holds(&self, snapshot: &StartupGuardSnapshot) -> Result<(), StoreError> {
        let guarded = self.queue_guarded_inbox(&snapshot.unread)?;
        let _order = lock(&self.enqueue_gate);
        if self.startup_guard_ack_revision.load(Ordering::SeqCst) != snapshot.ack_revision {
            return Err(StoreError::Backend(
                "Wire ACK changed the startup guard snapshot".into(),
            ));
        }
        let mut queues = lock(&self.dispatch_queues);
        let mut first_holds = Vec::new();
        for item in &snapshot.unread {
            let receipt = &item.receipt;
            if !guarded.contains(&(receipt.recipient_id.clone(), receipt.message_id.clone())) {
                continue;
            }
            let name = receipt.recipient_name.trim().to_ascii_lowercase();
            if name.is_empty()
                || lock(&self.fence_recoveries)
                    .get(&name)
                    .is_some_and(|state| state.phase == RetainedFencePhase::QueueGuarded)
            {
                continue;
            }
            let row = hold_evidence(
                &name,
                Some(&receipt.message_id),
                SuppressionPhase::RetainedFence,
                FenceReason::UnresolvedReceiptStatus,
                &DispatchReport::default(),
            );
            let (evidence, since) = self.retain_overflow_fence_at(&name, row, None, false);
            first_holds.extend(evidence);
            if lock(&self.overflow_recipients).contains(&name) {
                let mut hold =
                    RetainedFenceRecovery::new(None, since, RetainedFencePhase::QueueGuarded);
                hold.queue_guard_head = Some(receipt.clone());
                if let Some(queue) = queues.remove(&name) {
                    for delivery in queue.pending {
                        if delivery.admitted_recipient_id.is_some() {
                            hold.hold(delivery);
                        }
                    }
                }
                lock(&self.fence_recoveries).insert(name, hold);
            }
        }
        if self.overflow_capacity_exhausted.load(Ordering::SeqCst) {
            // Incomplete per-recipient guard tracking must not release a
            // worker that was queued before the metadata cap was reached.
            queues.clear();
        }
        drop(queues);
        drop(_order);
        log_first_holds(first_holds);
        Ok(())
    }

    /// Clear `overflow_recipients` and resume queued/pending push delivery for `recipient`
    /// once all unconfirmed (`Pending` with `attempts > 0`) receipts have been acknowledged.
    fn maybe_unfence_and_resume(self: &Arc<Self>, recipient: &str, now: At) {
        let name =
            normalize_persona(recipient).unwrap_or_else(|| recipient.trim().to_ascii_lowercase());
        if !self.resume_queue_guard_after_ack(&name) {
            self.unfence_after_ack(recipient, now, None);
        }
    }

    fn invalidate_startup_guard_snapshot(&self) {
        if !self.startup_queue_guards_known.load(Ordering::SeqCst) {
            self.startup_guard_ack_revision
                .fetch_add(1, Ordering::SeqCst);
        }
    }

    /// Retain the exact ACK returned by the Store even if a concurrent prune
    /// removes the acknowledged row before the scheduler can inspect it.
    /// Return whether an existing queue has a tail ready for a capacity wake.
    fn remember_queue_guard_ack(&self, ack: &DeliveryReceipt) -> bool {
        if ack.status != DeliveryStatus::Acked {
            return false;
        }
        let mut wake_tail = false;
        self.invalidate_startup_guard_snapshot();
        let name = ack.recipient_name.trim().to_ascii_lowercase();
        let mut queues = lock(&self.dispatch_queues);
        if let Some(queue) = queues.get_mut(&name) {
            #[cfg(test)]
            if let Some(dependent) = queue.dependent_delivery.as_mut() {
                dependent.remember_ack(ack);
            }
            if queue.in_flight.as_ref() == Some(&ack.message_id) {
                queue.in_flight_ack = Some(ack.clone());
            }
            if queue
                .hosted_wait_observation
                .as_ref()
                .is_some_and(|wait| ack_matches_queue_guard(ack, &wait.denial.receipt))
            {
                queue.hosted_wait_observation = None;
            }
            if queue
                .queue_guard_deferred
                .as_ref()
                .is_some_and(|deferred| ack_matches_queue_guard(ack, &deferred.head))
            {
                queue.queue_guard_deferred = None;
                if queue
                    .pending
                    .front()
                    .is_some_and(|head| head.message_id == ack.message_id)
                {
                    queue.pending.pop_front();
                }
                queue.waiting_for_capacity = !queue.pending.is_empty();
                wake_tail = queue.waiting_for_capacity;
            }
        }
        if let Some(hold) = lock(&self.fence_recoveries).get_mut(&name)
            && let Some(head) = &hold.queue_guard_head
        {
            if ack_matches_queue_guard(ack, head) {
                hold.queue_guard_head_acked = true;
                hold.queue_guard_uncertainty_observed_at = None;
            } else {
                // Invalidate an inbox snapshot that may still show this ACK
                // as a second pending guarded head.
                hold.queue_guard_ack_revision = hold.queue_guard_ack_revision.wrapping_add(1);
            }
        }
        wake_tail
    }

    /// A guarded head has one known Inbox key and no replay permission. Resume
    /// only the existing worker's admitted exact zero-attempt tail after ACK.
    /// Inbox-only history and separately claimed work never enter this tail.
    fn resume_queue_guard_after_ack(self: &Arc<Self>, recipient: &str) -> bool {
        #[cfg(test)]
        if self.resume_dependent_delivery_after_ack(recipient) {
            return true;
        }
        let (head, token, pending, head_acked, ack_revision) = {
            let holds = lock(&self.fence_recoveries);
            let Some(hold) = holds
                .get(recipient)
                .filter(|hold| hold.phase == RetainedFencePhase::QueueGuarded)
            else {
                return false;
            };
            let Some(head) = hold.queue_guard_head.as_ref() else {
                return true;
            };
            (
                head.clone(),
                Arc::clone(&hold.token),
                hold.pending.clone(),
                hold.queue_guard_head_acked,
                hold.queue_guard_ack_revision,
            )
        };
        if !head_acked {
            let Ok(receipts) = self.store.list_wire_receipts(&head.message_id) else {
                return true;
            };
            let Some(ack) = receipts
                .iter()
                .find(|receipt| ack_matches_queue_guard(receipt, &head))
            else {
                return true;
            };
            self.remember_queue_guard_ack(ack);
        }
        let Ok(unread) = self.store.list_wire_inbox(&WireFilter {
            recipient: Some(recipient.to_string()),
            unread_only: true,
            ..Default::default()
        }) else {
            return true;
        };
        let Ok(guarded) = self.queue_guarded_inbox(&unread) else {
            return true;
        };
        let next_head = unread.iter().find(|item| {
            guarded.contains(&(
                item.receipt.recipient_id.clone(),
                item.receipt.message_id.clone(),
            ))
        });

        let _order = lock(&self.enqueue_gate);
        {
            let mut holds = lock(&self.fence_recoveries);
            let Some(hold) = holds.get_mut(recipient).filter(|hold| {
                Arc::ptr_eq(&token, &hold.token)
                    && hold.phase == RetainedFencePhase::QueueGuarded
                    && hold.queue_guard_head.as_ref() == Some(&head)
                    && hold.queue_guard_head_acked
                    && hold.queue_guard_ack_revision == ack_revision
                    && hold.pending == pending
            }) else {
                return true;
            };
            if let Some(item) = next_head {
                hold.queue_guard_head = Some(item.receipt.clone());
                hold.queue_guard_uncertainty_observed_at = None;
                hold.queue_guard_head_acked = false;
                return true;
            }
        }
        let admitted = pending
            .into_iter()
            .filter(|delivery| {
                unread.iter().any(|item| {
                    delivery.message_id == item.message.id
                        && delivery.admitted_recipient_id.as_ref()
                            == Some(&item.receipt.recipient_id)
                        && item.receipt.is_unattempted()
                        && (!item.message.to.is_direct()
                            || matches!(
                                delivery.direct,
                                DirectDispatch::FirstClaim { .. }
                                    | DirectDispatch::LegacyPeerExternal(_)
                            ))
                })
            })
            .collect::<VecDeque<_>>();

        let mut queues = lock(&self.dispatch_queues);
        if queues.contains_key(recipient)
            || (!admitted.is_empty() && queues.len() >= MAX_TRACKED_RECIPIENTS)
            || !self.recovery_fence_matches(recipient, Some(&token))
        {
            return true;
        }
        self.clear_recovery_fence(recipient);
        lock(&self.dispatch_diagnostics).clear_recipient(recipient);
        lock(&self.fence_routes).remove(recipient);
        lock(&self.overflow_recipients).remove(recipient);
        if !admitted.is_empty() {
            let evidence = hold_evidence(
                recipient,
                admitted.front().map(|job| &job.message_id),
                SuppressionPhase::RetainedFence,
                FenceReason::WorkerSpawnFailure,
                &DispatchReport::default(),
            );
            let mut first_holds = Vec::new();
            queues.insert(
                recipient.to_string(),
                RecipientDispatchQueue {
                    pending: admitted,
                    ..Default::default()
                },
            );
            if let Err(error) =
                self.start_queued_worker(&mut queues, recipient, &evidence, &mut first_holds)
            {
                warn(&format!("{}: {error}", sanitize_for_warning(recipient)));
            }
            drop(queues);
            log_first_holds(first_holds);
        }
        true
    }

    fn unfence_after_ack(self: &Arc<Self>, recipient: &str, now: At, expected: Option<&Arc<()>>) {
        let name =
            normalize_persona(recipient).unwrap_or_else(|| recipient.trim().to_ascii_lowercase());
        if name.is_empty() {
            return;
        }
        let _order = lock(&self.enqueue_gate);
        if !self.recovery_fence_matches(&name, expected)
            || lock(&self.fence_recoveries)
                .get(&name)
                .is_some_and(|state| state.phase == RetainedFencePhase::QueueGuarded)
            || {
                let queues = lock(&self.dispatch_queues);
                self.defer_fence_release(&name, queues.get(&name), true, |deferred| {
                    deferred.ack = Some(now.clone());
                })
            }
            || !self.is_recipient_fenced(&name)
            || lock(&self.fence_recoveries)
                .get(&name)
                .is_some_and(|state| state.phase == RetainedFencePhase::ReplayStopped)
        {
            return;
        }
        {
            let diagnostics = lock(&self.dispatch_diagnostics);
            if diagnostics.snapshot.records.iter().any(|r| {
                r.recipient.as_deref() == Some(name.as_str())
                    && (!matches!(
                        r.first_reason,
                        FenceReason::TransportError
                            | FenceReason::DeadExplicitRoute
                            | FenceReason::ComposerOccupiedByNonWireInput
                            | FenceReason::UnresolvedReceiptStatus
                            | FenceReason::QueueOverflow
                    ) || !matches!(
                        r.decisive_reason,
                        FenceReason::TransportError
                            | FenceReason::DeadExplicitRoute
                            | FenceReason::ComposerOccupiedByNonWireInput
                            | FenceReason::UnresolvedReceiptStatus
                            | FenceReason::QueueOverflow
                    ) || r
                        .failure_stages
                        .iter()
                        .any(|stage| !is_transport_failure(*stage))
                        || r.route_observations
                            .iter()
                            .any(|o| o.outcome == DispatchCallOutcome::ReturnedOk))
            }) {
                return;
            }
        }
        let Ok(unread) = self.store.list_wire_inbox(&WireFilter {
            recipient: Some(name.clone()),
            unread_only: true,
            ..Default::default()
        }) else {
            return;
        };
        let Ok(guarded) = self.fence_guarded_messages(&unread) else {
            return;
        };
        let Ok(queue_guarded) = self.queue_guarded_inbox(&unread) else {
            return;
        };
        if unread
            .iter()
            .any(|item| item.receipt.status == DeliveryStatus::Pending && item.receipt.attempts > 0)
        {
            return;
        }
        let mut first_holds = Vec::new();
        self.clear_recovery_fence(&name);
        lock(&self.dispatch_diagnostics).clear_recipient(&name);
        lock(&self.fence_routes).remove(&name);
        lock(&self.overflow_recipients).remove(&name);
        if let Some(queue) = lock(&self.dispatch_queues).get_mut(&name) {
            queue.overflowed = false;
        }
        let legacy_continuation = lock(&self.composer_occupied_reprobes)
            .get_mut(&name)
            .and_then(|entry| entry.legacy_continuation.take());
        let externally_owned = self.codex_unowned(&name);
        let mut has_pending = false;
        for item in &unread {
            if let Some(direct) = self.fence_reschedule_authorization(
                item,
                &guarded,
                &queue_guarded,
                externally_owned,
                legacy_continuation.as_ref(),
            ) {
                has_pending = true;
                if let Err(message) = self.schedule_delivery(
                    &item.message,
                    std::slice::from_ref(&item.receipt),
                    QueuedDelivery {
                        message_id: item.message.id.clone(),
                        enqueued_at: now.clone(),
                        locally_admitted_at: None,
                        direct,
                        admitted_recipient_id: None,
                    },
                    false,
                    &mut first_holds,
                ) {
                    warn(&message);
                }
            }
        }
        if !has_pending {
            lock(&self.composer_occupied_reprobes).remove(&name);
        }
        drop(_order);
        log_first_holds(first_holds);
    }

    fn recipient_has_zero_attempt_pending_only(&self, recipient: &str) -> bool {
        let Ok(unread) = self.store.list_wire_inbox(&WireFilter {
            recipient: Some(recipient.to_string()),
            unread_only: true,
            ..Default::default()
        }) else {
            return false;
        };
        let mut any_pending = false;
        for item in unread {
            if item.receipt.status == DeliveryStatus::Pending {
                if item.receipt.attempts > 0
                    || !matches!(self.store.wire_queue_guarded(&item.receipt), Ok(false))
                {
                    return false;
                }
                any_pending = true;
            }
        }
        any_pending
    }

    fn schedule_composer_occupied_reprobe(
        &self,
        recipient: &str,
        observed_at: &At,
        recognised_payload: Option<&'static str>,
    ) {
        if !self.recipient_has_zero_attempt_pending_only(recipient) {
            self.pause_composer_reprobe(recipient);
            return;
        }
        self.record_composer_occupied_reprobe(recipient, observed_at, recognised_payload, None);
    }

    fn pause_composer_reprobe(&self, recipient: &str) {
        let mut reprobes = lock(&self.composer_occupied_reprobes);
        if let Some(entry) = reprobes.get_mut(recipient)
            && entry.legacy_continuation.is_some()
        {
            // An uncertain receipt blocks probes and dispatch. Keep only the worker's
            // exact zero-key continuation until ACK can release it.
            entry.waiting_for_ack = true;
        } else {
            reprobes.remove(recipient);
        }
    }

    fn record_composer_occupied_reprobe(
        &self,
        recipient: &str,
        observed_at: &At,
        recognised_payload: Option<&'static str>,
        legacy_continuation: Option<Arc<LegacyPeerDelivery>>,
    ) {
        let now_ms = observed_at.unix_millis();
        let mut reprobes = lock(&self.composer_occupied_reprobes);
        reprobes
            .entry(recipient.to_string())
            .and_modify(|entry| {
                // Every new hold overwrites the recognised payload: an
                // unrecognised hold clears a stale "/clear" from an earlier hold.
                entry.recognised_payload = recognised_payload;
                // Never reset an exhausted entry here: this is also called by the hold a
                // reprobe's own dispatch produces, so resetting would defeat the bound.
                // Only a new message, read/ack (see `reset_composer_occupied_reprobe`), or
                // daemon restart re-arms it.
                if entry.probes_run < COMPOSER_OCCUPIED_MAX_REPROBES {
                    entry.next_probe_at = At::from_unix_millis(
                        now_ms.saturating_add(entry.backoff.as_millis() as u64),
                    );
                }
            })
            .or_insert_with(|| {
                let backoff = COMPOSER_OCCUPIED_REPROBE_INITIAL_BACKOFF;
                ComposerOccupiedReprobeEntry {
                    next_probe_at: At::from_unix_millis(
                        now_ms.saturating_add(backoff.as_millis() as u64),
                    ),
                    backoff,
                    probes_run: 0,
                    recognised_payload,
                    legacy_continuation: None,
                    waiting_for_ack: false,
                }
            })
            .legacy_continuation = legacy_continuation;
    }

    /// Re-arm an exhausted reprobe entry; called only on a new message or a read/ack.
    fn reset_composer_occupied_reprobe(&self, recipient: &str, now: &At) {
        let name = recipient.trim().to_ascii_lowercase();
        let mut reprobes = lock(&self.composer_occupied_reprobes);
        if let Some(entry) = reprobes.get_mut(&name) {
            entry.probes_run = 0;
            entry.waiting_for_ack = false;
            // Keep `recognised_payload`: a reset re-arms probing but must not erase
            // what the composer was seen holding; the next real hold overwrites it.
            entry.backoff = COMPOSER_OCCUPIED_REPROBE_INITIAL_BACKOFF;
            entry.next_probe_at = At::from_unix_millis(
                now.unix_millis()
                    .saturating_add(COMPOSER_OCCUPIED_REPROBE_INITIAL_BACKOFF.as_millis() as u64),
            );
        }
    }

    /// Re-probe recipients held by a zero-key `ComposerOccupiedByNonWireInput` fence on a bounded
    /// exponential backoff schedule (`10s -> 20s -> 40s -> 80s -> 120s`, up to
    /// [`COMPOSER_OCCUPIED_MAX_REPROBES`]). Unconfirmed pastes (`attempts > 0`) are never
    /// auto-retried here and continue to wait for an explicit `fl wire ack` / `fl wire read --ack`.
    pub(crate) fn poll_composer_occupied_holds(self: &Arc<Self>, now: At) {
        let now_ms = now.unix_millis();
        let due: Vec<String> = lock(&self.composer_occupied_reprobes)
            .iter()
            .filter(|(_, entry)| {
                !entry.waiting_for_ack
                    && entry.probes_run < COMPOSER_OCCUPIED_MAX_REPROBES
                    && now_ms >= entry.next_probe_at.unix_millis()
            })
            .map(|(recipient, _)| recipient.clone())
            .collect();
        for recipient in due {
            if !lock(&self.overflow_recipients).contains(&recipient) {
                lock(&self.composer_occupied_reprobes).remove(&recipient);
                continue;
            }
            if !self.recipient_has_zero_attempt_pending_only(&recipient) {
                self.pause_composer_reprobe(&recipient);
                continue;
            }
            let route = lock(&self.routes).get(&recipient).map(|e| e.route.clone());
            let Some(route) = route else {
                // A missing route still consumes probe budget and is logged, so polling
                // stays bounded instead of retrying silently forever.
                let counted = {
                    let mut reprobes = lock(&self.composer_occupied_reprobes);
                    reprobes.get_mut(&recipient).map(|entry| {
                        entry.probes_run = entry.probes_run.saturating_add(1);
                        entry.backoff =
                            (entry.backoff * 2).min(COMPOSER_OCCUPIED_REPROBE_MAX_BACKOFF);
                        entry.next_probe_at = At::from_unix_millis(
                            now_ms.saturating_add(entry.backoff.as_millis() as u64),
                        );
                        (entry.probes_run, entry.backoff, entry.recognised_payload)
                    })
                };
                if let Some((probes_run, backoff, payload)) = counted {
                    warn(&format!(
                        "composer-occupied reprobe {probes_run}/{COMPOSER_OCCUPIED_MAX_REPROBES} for {recipient}: ready=None (no route), next backoff {backoff:?}"
                    ));
                    if probes_run >= COMPOSER_OCCUPIED_MAX_REPROBES {
                        warn(&format!(
                            "composer-occupied reprobes exhausted for {recipient} after {COMPOSER_OCCUPIED_MAX_REPROBES} probes; holding until new message, read/ack, or daemon restart{}",
                            recognised_payload_suffix(payload)
                        ));
                    }
                }
                continue;
            };
            let ready = {
                #[cfg(test)]
                {
                    let mut hook = lock(&self.composer_probe_hook);
                    if let Some(ref mut f) = *hook {
                        f(&recipient, &route)
                    } else if tests::has_test_transport() {
                        None
                    } else {
                        crate::dispatcher::probe_route_composer_ready(&route)
                    }
                }
                #[cfg(not(test))]
                {
                    crate::dispatcher::probe_route_composer_ready(&route)
                }
            };
            let (probes_run, backoff, payload) = {
                let mut reprobes = lock(&self.composer_occupied_reprobes);
                if let Some(entry) = reprobes.get_mut(&recipient) {
                    entry.probes_run = entry.probes_run.saturating_add(1);
                    entry.backoff = (entry.backoff * 2).min(COMPOSER_OCCUPIED_REPROBE_MAX_BACKOFF);
                    entry.next_probe_at = At::from_unix_millis(
                        now_ms.saturating_add(entry.backoff.as_millis() as u64),
                    );
                    (entry.probes_run, entry.backoff, entry.recognised_payload)
                } else {
                    continue;
                }
            };
            warn(&format!(
                "composer-occupied reprobe {probes_run}/{COMPOSER_OCCUPIED_MAX_REPROBES} for {recipient}: ready={ready:?}, next backoff {backoff:?}"
            ));
            if probes_run >= COMPOSER_OCCUPIED_MAX_REPROBES {
                warn(&format!(
                    "composer-occupied reprobes exhausted for {recipient} after {COMPOSER_OCCUPIED_MAX_REPROBES} probes; holding until new message, read/ack, or daemon restart{}",
                    recognised_payload_suffix(payload)
                ));
            }
            // Fail closed: only a probe that positively observed a clean composer (or one
            // exactly matching recorded deliveries) may resume dispatch. `Some(false)` means
            // the composer still holds non-wire input or a dialog, and `None` means the probe
            // could not observe the composer at all; both keep the fence and never send keys.
            if ready != Some(true) {
                continue;
            }
            self.maybe_unfence_and_resume(&recipient, now.clone());
        }
    }

    #[cfg(test)]
    fn handle_local_request(
        self: &Arc<Self>,
        req: LocalRequest,
    ) -> (LocalResponse, Option<Receiver<LocalEvent>>) {
        self.handle_local_request_with_peer(req, PeerCred::default())
    }

    fn protect_workspace_route(
        &self,
        registry: &RegistryAuthorityIdentity,
        expected_agent: Option<&AgentRecord>,
        registration: &WorkspaceRouteRegistration,
    ) -> Result<(RegistryAuthorityGuard, bool), String> {
        // Acquire before any daemon route or enqueue locks. Owner operations hold the exclusive
        // guard while calling Wire, so waiting for it here would deadlock against those operations.
        if !registration.explicit {
            return Err("workspace route registration must be explicit".into());
        }
        let store = self.workspace_registry.as_deref().ok_or_else(|| {
            "workspace route registration requires a Wire daemon bound to the workspace registry"
                .to_owned()
        })?;
        let assignments =
            RegistryAuthorityGuard::acquire(store, false).map_err(|error| error.to_string())?;
        if assignments.identity() != registry {
            return Err("Wire daemon is bound to a different workspace registry".into());
        }
        let persona =
            normalize_persona(&registration.persona).ok_or_else(|| "invalid persona".to_owned())?;
        let agent = store
            .agent_by_name(&persona)
            .map_err(|error| error.to_string())?;
        let supervisor = agent
            .as_ref()
            .filter(|agent| agent.role.has_review_authority());
        if agent.as_ref() != expected_agent {
            return Err(format!(
                "workspace registry assignment for `{persona}` changed; retry"
            ));
        }
        if let Some(agent) = supervisor {
            Self::verify_supervisor_route(store, agent, registration)?;
        }
        Ok((assignments, supervisor.is_some()))
    }

    fn verify_supervisor_route(
        store: &AnyStore,
        agent: &AgentRecord,
        registration: &WorkspaceRouteRegistration,
    ) -> Result<(), String> {
        let refused = || {
            format!(
                "workspace route for supervisor `{}` must match the verified hosted assignment",
                agent.name_key
            )
        };
        if agent.status != AgentStatus::Active
            || !registration.replace
            || !registration.hosted_session_verified
        {
            return Err(refused());
        }
        let vendor = registration.route.canonical_vendor();
        let hosted_id = format!("{vendor}:{}", agent.name_key);
        let Some(generation) = registration
            .hydration_generation
            .as_deref()
            .filter(|g| !g.is_empty())
        else {
            return Err(refused());
        };
        if registration.hosted_id.as_deref() != Some(hosted_id.as_str()) {
            return Err(refused());
        }
        let slug = format!("hosted-session-{vendor}-{}", agent.name_key);
        let entry = store
            .get_state_by_key(&StateScope::Workspace, StateConcern::Runtime, &slug)
            .map_err(|error| error.to_string())?
            .ok_or_else(refused)?;
        let StatePayload::Runtime(runtime) = entry.payload else {
            return Err(refused());
        };
        let value = runtime.value;
        let session = registration
            .route
            .session_identity()
            .map(|(_, id)| id)
            .filter(|id| crate::identity::is_native_session_id(id))
            .ok_or_else(refused)?;
        if value["session_id"].as_str() != Some(hosted_id.as_str())
            || !value["persona"]
                .as_str()
                .is_some_and(|name| name.eq_ignore_ascii_case(&agent.name_key))
            || value["vendor"]
                .as_str()
                .map(crate::identity::canonical_vendor_id)
                != Some(vendor)
            || value["status"].as_str() != Some("running")
            || value["hosted"].as_bool() != Some(true)
            || !value["project"]
                .as_str()
                .is_some_and(|project| project.eq_ignore_ascii_case(&agent.project))
            || value["role"]
                .as_str()
                .and_then(|role| AgentRole::from_wire(role).ok())
                .as_ref()
                != Some(&agent.role)
            || value["hydration_generation"].as_str() != Some(generation)
            || value["vendor_session_id"].as_str() != Some(session)
        {
            return Err(refused());
        }
        if let Some(binding) = registration.route.codex_binding()
            && (value["cwd"].as_str().map(Path::new) != binding.cwd()
                || !crate::supervisor_startup::writable_thread(
                    store,
                    agent,
                    &hosted_id,
                    generation,
                    session,
                    binding.cwd(),
                ))
        {
            return Err(refused());
        }
        Ok(())
    }

    fn protect_hosted_claude_hook(
        &self,
        registry: &RegistryAuthorityIdentity,
        claim: &HostedClaudeHook,
        route: Option<&VendorRoute>,
        peer: PeerCred,
    ) -> Result<RegistryAuthorityGuard, String> {
        let store = self
            .workspace_registry
            .as_deref()
            .ok_or("hosted Claude hooks require a Wire daemon bound to the workspace registry")?;
        let assignments =
            RegistryAuthorityGuard::acquire(store, false).map_err(|error| error.to_string())?;
        if assignments.identity() != registry {
            return Err("Wire daemon is bound to a different workspace registry".into());
        }
        self.verify_hosted_claude_hook(claim, route, peer)?;
        Ok(assignments)
    }

    fn verify_hosted_claude_hook(
        &self,
        claim: &HostedClaudeHook,
        route: Option<&VendorRoute>,
        peer: PeerCred,
    ) -> Result<(), String> {
        let store = self
            .workspace_registry
            .as_deref()
            .ok_or("hosted Claude hooks require a Wire daemon bound to the workspace registry")?;
        #[cfg(target_os = "linux")]
        let pid = peer
            .pid
            .zip(peer.start_time)
            .filter(|(pid, start)| crate::identity::proc_alive_matching_start(*pid, Some(*start)))
            .map(|(pid, _)| pid)
            .ok_or("could not authenticate hosted Claude hook process")?;
        #[cfg(not(target_os = "linux"))]
        let pid = peer.pid.unwrap_or(0);
        let home = self
            .config
            .home_override
            .clone()
            .or_else(|| std::env::var_os("HOME").map(PathBuf::from))
            .ok_or("could not resolve the hosted Claude home")?;
        claim.verify(store, pid, route, &home)
    }

    fn publish_local_receipt_ack(&self, receipt: &DeliveryReceipt, clear_pending: bool) -> bool {
        let wake_tail = self.remember_queue_guard_ack(receipt);
        if clear_pending {
            self.clear_pending_receipt(&receipt.recipient_name, &receipt.message_id);
        }
        self.notify_subscribers_receipt(receipt);
        self.broadcast_to_peers(
            None,
            &PeerFrame::ReceiptUpdate {
                receipt: receipt.clone(),
            },
        );
        wake_tail
    }

    fn acknowledge_local_receipts(
        self: &Arc<Self>,
        message_ids: Vec<MessageId>,
        recipient: &str,
        now: At,
        order: MutexGuard<'_, ()>,
    ) -> Result<Vec<DeliveryReceipt>, StoreError> {
        let mut out = Vec::new();
        let mut wake_tail = false;
        for mid in message_ids {
            if let Some(receipt) = self.store.update_wire_receipt(
                &mid,
                recipient,
                DeliveryStatus::Acked,
                false,
                now.clone(),
            )? {
                wake_tail |= self.publish_local_receipt_ack(&receipt, true);
                out.push(receipt);
            }
        }
        drop(order);
        if !out.is_empty() {
            self.reset_composer_occupied_reprobe(recipient, &now);
            self.maybe_unfence_and_resume(recipient, now);
            for receipt in &out {
                if !receipt.recipient_name.eq_ignore_ascii_case(recipient) {
                    let name = receipt.recipient_name.trim().to_ascii_lowercase();
                    self.resume_queue_guard_after_ack(&name);
                }
            }
        }
        if wake_tail {
            self.wake_capacity_waiters();
        }
        Ok(out)
    }

    fn acknowledge_exact_local_receipt(
        self: &Arc<Self>,
        message_id: &MessageId,
        recipient_id: &Iri,
        now: At,
    ) -> Result<DeliveryReceipt, StoreError> {
        let order = lock(&self.enqueue_gate);
        let receipts = self.store.list_wire_receipts(message_id)?;
        let receipt = select_exact_receipt(&receipts, message_id, recipient_id)?;
        if receipt.status == DeliveryStatus::Acked {
            return Ok(receipt.clone());
        }
        let receipt = acknowledge_inbox_receipt(self.store.as_ref(), receipt, now.clone())?;
        self.clear_resolved_pending_receipts(
            [&receipt],
            receipts
                .iter()
                .filter(|other| other.recipient_id != receipt.recipient_id),
        );
        let wake_tail = self.publish_local_receipt_ack(&receipt, false);
        drop(order);
        self.reset_composer_occupied_reprobe(&receipt.recipient_name, &now);
        self.maybe_unfence_and_resume(&receipt.recipient_name, now);
        if wake_tail {
            self.wake_capacity_waiters();
        }
        Ok(receipt)
    }

    fn handle_local_request_with_peer(
        self: &Arc<Self>,
        req: LocalRequest,
        peer_cred: PeerCred,
    ) -> (LocalResponse, Option<Receiver<LocalEvent>>) {
        let report_route_write = matches!(&req, LocalRequest::RegisterRouteWithReceipt { .. });
        let hosted_claude_route = matches!(&req, LocalRequest::RegisterHostedClaudeRoute { .. });
        let _hosted_guard;
        let mut hosted_claude_claim = None;
        let req = match req {
            LocalRequest::RegisterRouteWithReceipt { registration } => {
                LocalRequest::RegisterRoute {
                    persona: registration.persona,
                    route: registration.route,
                    explicit: registration.explicit,
                    replace: registration.replace,
                    hosted_id: registration.hosted_id,
                    hydration_generation: registration.hydration_generation,
                    hosted_session_verified: registration.hosted_session_verified,
                    unverified_process: registration.unverified_process,
                }
            }
            LocalRequest::RegisterHostedClaudeRoute {
                registry,
                claim,
                route,
            } => {
                _hosted_guard = match self.protect_hosted_claude_hook(
                    &registry,
                    &claim,
                    Some(&route),
                    peer_cred,
                ) {
                    Ok(guard) => guard,
                    Err(message) => return (LocalResponse::Error { message }, None),
                };
                hosted_claude_claim = Some(claim.clone());
                LocalRequest::RegisterRoute {
                    hosted_id: normalize_persona(&claim.persona)
                        .map(|name| format!("claude:{name}")),
                    hydration_generation: Some(claim.generation),
                    persona: claim.persona,
                    route,
                    explicit: true,
                    replace: false,
                    hosted_session_verified: true,
                    unverified_process: false,
                }
            }
            LocalRequest::ReadHostedClaudeInbox { registry, claim } => {
                _hosted_guard =
                    match self.protect_hosted_claude_hook(&registry, &claim, None, peer_cred) {
                        Ok(guard) => guard,
                        Err(message) => return (LocalResponse::Error { message }, None),
                    };
                hosted_claude_claim = Some(claim.clone());
                LocalRequest::Read {
                    filter: WireFilter {
                        recipient: normalize_persona(&claim.persona),
                        unread_only: true,
                        thread_id: None,
                        correlation_id: None,
                        limit: None,
                    },
                    ack: true,
                }
            }
            request => request,
        };
        let now = now_at();
        // The client may have timed out or disconnected before this handler publishes. Its
        // own fence cannot cover this thread, so keep this guard through the whole request.
        let assignment_checked =
            hosted_claude_route || matches!(&req, LocalRequest::RegisterWorkspaceRoute { .. });
        let (_assignments, supervisor_route) = match &req {
            LocalRequest::RegisterWorkspaceRoute {
                registry,
                expected_agent,
                registration,
            } => {
                match self.protect_workspace_route(registry, expected_agent.as_ref(), registration)
                {
                    Ok((guard, supervisor)) => (Some(guard), supervisor),
                    Err(message) => return (LocalResponse::Error { message }, None),
                }
            }
            LocalRequest::RegisterRoute { .. } if hosted_claude_route => (None, false),
            LocalRequest::RegisterRoute { .. } => match &self.workspace_registry {
                Some(store) => match RegistryAuthorityGuard::acquire(store, false) {
                    Ok(guard) => (Some(guard), false),
                    Err(error) => {
                        return (
                            LocalResponse::Error {
                                message: error.to_string(),
                            },
                            None,
                        );
                    }
                },
                None => (None, false),
            },
            _ => (None, false),
        };
        match req {
            LocalRequest::Send { mut args } => {
                let mut first_holds = Vec::new();
                let _order = lock(&self.enqueue_gate);
                if args.sender_host.is_none() {
                    args.sender_host = Some(self.config.host.clone());
                }
                let direct = args.to.is_direct();
                let stored = if direct {
                    self.store.send_wire_recover_hosted(args, now.clone())
                } else {
                    self.store.send_wire(args)
                };
                match stored {
                    Ok((msg, receipts)) => {
                        #[cfg(test)]
                        self.run_after_wire_accept_hook();
                        if direct && receipts.len() == 1 {
                            lock(&self.awaiting_daemon_state).insert(
                                msg.id.clone(),
                                AwaitingDaemonEntry {
                                    direct_singleton: true,
                                    accepted_local_send: true,
                                    notified: true,
                                    queued_at: Some(now.clone()),
                                    ..Default::default()
                                },
                            );
                        }
                        for rcpt in &receipts {
                            self.reset_composer_occupied_reprobe(&rcpt.recipient_name, &now);
                        }
                        self.admit_pending_receipts(&msg, &receipts);
                        self.notify_subscribers_message(&msg, &receipts);
                        self.broadcast_to_peers(
                            None,
                            &PeerFrame::Publish {
                                message: msg.clone(),
                                receipts: receipts.clone(),
                                direct_delivery_proof: self.direct_publish_proof(&msg),
                            },
                        );
                        if let Err(message) =
                            self.schedule_dispatch(&msg, &receipts, now, &mut first_holds)
                        {
                            warn(&message);
                        }
                        drop(_order);
                        log_first_holds(first_holds);
                        (
                            LocalResponse::Sent {
                                message: msg,
                                receipts,
                            },
                            None,
                        )
                    }
                    Err(e) => (
                        LocalResponse::Error {
                            message: e.to_string(),
                        },
                        None,
                    ),
                }
            }
            LocalRequest::Read { filter, ack } => {
                if ack && let Some(ref rec) = filter.recipient {
                    let _assignments = match self
                        .workspace_registry
                        .as_deref()
                        .filter(|_| hosted_claude_claim.is_none())
                        .map(|store| RegistryAuthorityGuard::acquire(store, false))
                        .transpose()
                    {
                        Ok(guard) => guard,
                        Err(error) => {
                            return (
                                LocalResponse::Error {
                                    message: error.to_string(),
                                },
                                None,
                            );
                        }
                    };
                    let order = lock(&self.enqueue_gate);
                    if let Some(claim) = &hosted_claude_claim
                        && let Err(message) = self.verify_hosted_claude_hook(claim, None, peer_cred)
                    {
                        return (LocalResponse::Error { message }, None);
                    }
                    let mut items = match list_inbox_for_ack(self.store.as_ref(), &filter) {
                        Ok(items) => items,
                        Err(error) => {
                            return (
                                LocalResponse::Error {
                                    message: error.to_string(),
                                },
                                None,
                            );
                        }
                    };
                    // A scoped or limited read can omit physical siblings.
                    // Inventory them before any ACK so a read failure is retryable.
                    let outstanding = if items.iter().any(|item| {
                        matches!(
                            item.receipt.status,
                            DeliveryStatus::Pending | DeliveryStatus::Delivered
                        )
                    }) {
                        match self.store.list_wire_inbox(&WireFilter {
                            recipient: None,
                            unread_only: true,
                            limit: None,
                            ..filter.clone()
                        }) {
                            Ok(outstanding) => outstanding,
                            Err(error) => {
                                return (
                                    LocalResponse::Error {
                                        message: error.to_string(),
                                    },
                                    None,
                                );
                            }
                        }
                    } else {
                        Vec::new()
                    };
                    let mut wake_tail = false;
                    let mut acknowledged_receipts = Vec::new();
                    let acknowledged: Result<(), StoreError> =
                        items.iter_mut().try_for_each(|item| {
                            if matches!(
                                item.receipt.status,
                                DeliveryStatus::Pending | DeliveryStatus::Delivered
                            ) {
                                item.receipt = acknowledge_inbox_receipt(
                                    self.store.as_ref(),
                                    &item.receipt,
                                    now.clone(),
                                )?;
                                wake_tail |= self.publish_local_receipt_ack(&item.receipt, false);
                                acknowledged_receipts.push(&item.receipt);
                            }
                            Ok(())
                        });
                    if !acknowledged_receipts.is_empty() {
                        // A partial write must leave any failed sibling in the inventory.
                        let acknowledged_ids: BTreeSet<_> = acknowledged_receipts
                            .iter()
                            .map(|receipt| (&receipt.message_id, &receipt.recipient_id))
                            .collect();
                        let remaining =
                            outstanding
                                .iter()
                                .map(|item| &item.receipt)
                                .filter(|receipt| {
                                    !acknowledged_ids
                                        .contains(&(&receipt.message_id, &receipt.recipient_id))
                                });
                        self.clear_resolved_pending_receipts(
                            acknowledged_receipts.iter().copied(),
                            remaining,
                        );
                    }
                    drop(order);
                    self.reset_composer_occupied_reprobe(rec, &now);
                    self.maybe_unfence_and_resume(rec, now.clone());
                    for item in &items {
                        if !item.receipt.recipient_name.eq_ignore_ascii_case(rec)
                            && item.receipt.status == DeliveryStatus::Acked
                        {
                            let name = item.receipt.recipient_name.trim().to_ascii_lowercase();
                            self.resume_queue_guard_after_ack(&name);
                        }
                    }
                    if wake_tail {
                        self.wake_capacity_waiters();
                    }
                    if let Err(error) = acknowledged {
                        return (
                            LocalResponse::Error {
                                message: error.to_string(),
                            },
                            None,
                        );
                    }
                    (self.attach_recovery_excerpts)(&self.store, &filter, &mut items);
                    (LocalResponse::Inbox { items }, None)
                } else {
                    match self.store.list_wire_inbox(&filter) {
                        Ok(mut items) => {
                            (self.attach_recovery_excerpts)(&self.store, &filter, &mut items);
                            (LocalResponse::Inbox { items }, None)
                        }
                        Err(e) => (
                            LocalResponse::Error {
                                message: e.to_string(),
                            },
                            None,
                        ),
                    }
                }
            }
            LocalRequest::Ack {
                message_ids,
                recipient,
            } => {
                let order = lock(&self.enqueue_gate);
                let response =
                    match self.acknowledge_local_receipts(message_ids, &recipient, now, order) {
                        Ok(receipts) => LocalResponse::Acked { receipts },
                        Err(error) => LocalResponse::Error {
                            message: error.to_string(),
                        },
                    };
                (response, None)
            }
            LocalRequest::AckExact {
                message_id,
                recipient_id,
            } => {
                let response =
                    match self.acknowledge_exact_local_receipt(&message_id, &recipient_id, now) {
                        Ok(receipt) => LocalResponse::Acked {
                            receipts: vec![receipt],
                        },
                        Err(error) => LocalResponse::Error {
                            message: error.to_string(),
                        },
                    };
                (response, None)
            }
            LocalRequest::AckWorkspaceReceipt {
                registry,
                message_id,
                recipient,
            } => {
                // FerroStore tracks the bound pathname. A Redb handle can
                // keep an older inode open at the same registry pathname.
                // Keep the Store identity lookup outside the queue lock.
                let binding = self
                    .workspace_registry
                    .as_deref()
                    .filter(|store| store.kind() == fl_store::BackendKind::Ferro)
                    .and_then(|store| RegistryAuthorityIdentity::from_store(store).ok());
                if binding.as_ref() != Some(&registry) {
                    return (
                        LocalResponse::WorkspaceReceiptAck(WorkspaceReceiptAck::StoreMismatch),
                        None,
                    );
                }

                let outcome = match self.acknowledge_local_receipts(
                    vec![message_id],
                    &recipient,
                    now,
                    lock(&self.enqueue_gate),
                ) {
                    Ok(mut receipts) => WorkspaceReceiptAck::Applied {
                        receipt: receipts.pop().map(Box::new),
                    },
                    Err(StoreError::MessageNotFound(_)) => WorkspaceReceiptAck::MessageNotFound,
                    Err(_) => WorkspaceReceiptAck::Unconfirmed,
                };
                (LocalResponse::WorkspaceReceiptAck(outcome), None)
            }
            LocalRequest::RegisterRoute {
                persona,
                route,
                explicit,
                replace,
                hosted_id,
                hydration_generation,
                hosted_session_verified,
                unverified_process,
            }
            | LocalRequest::RegisterWorkspaceRoute {
                registration:
                    WorkspaceRouteRegistration {
                        persona,
                        route,
                        explicit,
                        replace,
                        hosted_id,
                        hydration_generation,
                        hosted_session_verified,
                        unverified_process,
                    },
                ..
            } => {
                let Some(norm) = normalize_persona(&persona) else {
                    return (
                        LocalResponse::Error {
                            message: "invalid persona".into(),
                        },
                        None,
                    );
                };
                // This is a property of the adapter, not a trustworthy client claim.
                let unverified_process = unverified_process
                    || (explicit
                        && (hosted_id.is_some() || hydration_generation.is_some())
                        && !crate::vendor_adapter::tool_processes_descend_from_cli(
                            route.canonical_vendor(),
                        ));
                let evidence = hold_evidence(
                    &norm,
                    None,
                    SuppressionPhase::RetainedFence,
                    FenceReason::WorkerSpawnFailure,
                    &DispatchReport::default(),
                );
                let mut first_holds = Vec::new();
                let mut fence_release = None;
                let allow_probes =
                    crate::identity::host_probes_allowed(self.config.home_override.as_deref());
                let deadline = Instant::now() + REGISTER_ROUTE_DEADLINE;
                for attempt in 0..MAX_REGISTER_ROUTE_ATTEMPTS {
                    let current_incumbent = lock(&self.routes).get(&norm).cloned();
                    let mut current_dead = None;
                    if explicit
                        && let Some(ref inc) = current_incumbent
                        && inc.explicit
                    {
                        let conflict = crate::identity::incumbent_conflict_reason(
                            inc,
                            route.canonical_vendor(),
                            route.session_identity(),
                            route.route_pid(),
                            hosted_id.as_deref(),
                            hydration_generation.as_deref(),
                        );
                        if conflict.is_some() || inc.route.route_pid().is_some() {
                            // Run liveness / host probes completely outside all daemon locks.
                            current_dead = Some(crate::identity::explicit_route_entry_is_dead(
                                inc,
                                Some(&norm),
                                allow_probes,
                            ));
                        }
                    }
                    let peer_matches = if !hosted_claude_route
                        && explicit
                        && (hosted_id.is_some() || hydration_generation.is_some())
                    {
                        verify_peer_cred_for_hosted_claim(
                            peer_cred,
                            (self.hosted_lookup)(
                                self.store.as_ref(),
                                &norm,
                                route.canonical_vendor(),
                                hosted_id.as_deref(),
                                hydration_generation.as_deref(),
                            ),
                            replace,
                            &route,
                            hydration_generation.as_deref(),
                            current_incumbent.as_ref(),
                            current_dead.unwrap_or(false),
                        )
                    } else {
                        true
                    };
                    if !peer_matches {
                        return (
                            LocalResponse::Error {
                                message: "process_mismatch: caller does not match hosted process"
                                    .into(),
                            },
                            None,
                        );
                    }
                    let effective_verified = hosted_session_verified && peer_matches;

                    #[cfg(test)]
                    if let Some(ref mut hook) = *lock(&self.registration_probe_hook) {
                        let mut routes = lock(&self.routes);
                        hook(&mut routes);
                    }

                    // Publish a route only while ordered with persistence and backlog enqueue.
                    // Otherwise a concurrent send could overtake older pending messages.
                    let _order = lock(&self.enqueue_gate);
                    let (writer, mut routes) = match self.lock_route_writer(deadline) {
                        Ok(writer) => writer,
                        Err(error) => {
                            return (
                                LocalResponse::Error {
                                    message: format!("cannot update route table: {error}"),
                                },
                                None,
                            );
                        }
                    };
                    if let Some(claim) = &hosted_claude_claim
                        && let Err(message) =
                            self.verify_hosted_claude_hook(claim, Some(&route), peer_cred)
                    {
                        return (LocalResponse::Error { message }, None);
                    }
                    {
                        if let Some(registry) = self.workspace_registry.as_deref() {
                            match routes.workspace_registration_needs_write(
                                registry,
                                &norm,
                                &route,
                                assignment_checked,
                            ) {
                                Ok(true) => {}
                                Ok(false) => {
                                    let response = if report_route_write {
                                        LocalResponse::RouteAlreadyRegistered
                                    } else {
                                        LocalResponse::RouteRegistered
                                    };
                                    return (response, None);
                                }
                                Err(message) => return (LocalResponse::Error { message }, None),
                            }
                        }
                        if explicit
                            && !crate::identity::same_opt_registration_identity(
                                routes.get(&norm),
                                current_incumbent.as_ref(),
                            )
                        {
                            if attempt + 1 < MAX_REGISTER_ROUTE_ATTEMPTS
                                && Instant::now() < deadline
                            {
                                continue;
                            }
                            let latest_inc = routes.get(&norm);
                            let diag = RouteRegistrationDiagnostic {
                                at: now.clone(),
                                last_seen_at: None,
                                count: 1,
                                persona: norm,
                                outcome: crate::dispatch_diagnostics::RegistrationDiagnosticOutcome::Refused,
                                reason: crate::dispatch_diagnostics::RegistrationConflictReason::RegistrationContention,
                                incumbent_adapter: latest_inc.map(|e| {
                                    crate::dispatch_diagnostics::RouteAdapter::from_route(&e.route)
                                }),
                                challenger_adapter:
                                    crate::dispatch_diagnostics::RouteAdapter::from_route(&route),
                                incumbent_hosted_id: latest_inc.and_then(|e| e.hosted_id.clone()),
                                challenger_hosted_id: hosted_id,
                                incumbent_generation: latest_inc
                                    .and_then(|e| e.hydration_generation.clone()),
                                challenger_generation: hydration_generation,
                                replace,
                                unverified_process,
                            }
                            .sanitized();
                            let before = routes.clone();
                            routes.push_registration_diagnostic(diag);
                            if let Err(error) = self.persist_route_change(before, &mut routes) {
                                warn(&format!("cannot save route diagnostic: {error}"));
                            }
                            return (
                                LocalResponse::Error {
                                    message: "registration_contention: incumbent route changed concurrently; retry registration"
                                        .into(),
                                },
                                None,
                            );
                        }
                        if supervisor_route
                            && !matches!(route, VendorRoute::Codex { .. })
                            && routes.get(&norm).is_none_or(|entry| entry.route != route)
                        {
                            return (
                                LocalResponse::Error {
                                    message: format!(
                                        "workspace route for supervisor `{norm}` must match the installed route"
                                    ),
                                },
                                None,
                            );
                        }
                        if !explicit {
                            let conflicts_with_binding = routes.get(&norm).is_some_and(|entry| {
                                entry.explicit
                                    && std::mem::discriminant(&entry.route)
                                        != std::mem::discriminant(&route)
                            });
                            let claims_bound_alias =
                                route.session_identity().is_some_and(|identity| {
                                    routes.entries.iter().any(|(name, entry)| {
                                        name != &norm
                                            && entry.explicit
                                            && entry.route.session_identity() == Some(identity)
                                    })
                                });
                            if conflicts_with_binding || claims_bound_alias {
                                return (
                                    LocalResponse::Error {
                                        message:
                                            "observed route conflicts with an explicit binding"
                                                .into(),
                                    },
                                    None,
                                );
                            }
                        }
                        // Keep the worker from evicting its queue while a route is published.
                        let mut queues = lock(&self.dispatch_queues);
                        #[cfg(test)]
                        if let Some((entered, resume)) = lock(&self.registration_locked_hook).take()
                        {
                            let _ = entered.send(());
                            let _ = resume.recv_timeout(Duration::from_secs(5));
                        }
                        let before = routes.clone();
                        if explicit {
                            if let Err(refusal) = routes.register_workspace_hosted_route_checked(
                                crate::identity::RegisterRouteCheckArgs {
                                    persona: norm.clone(),
                                    route,
                                    explicit: true,
                                    replace,
                                    hosted_id,
                                    hydration_generation,
                                    hosted_session_verified: effective_verified,
                                    unverified_process,
                                    allow_host_probes: false,
                                    incumbent_dead_override: current_dead,
                                    at: now.clone(),
                                },
                                |name| (self.hosted_codex_lookup)(self.store.as_ref(), name),
                            ) {
                                if let Err(error) = self.persist_route_change(before, &mut routes) {
                                    warn(&format!("cannot save route diagnostic: {error}"));
                                }
                                return (
                                    LocalResponse::Error {
                                        message: refusal.message,
                                    },
                                    None,
                                );
                            }
                        } else {
                            routes.upsert(&persona, route, now.clone());
                        }
                        let route_gone_before = !before.entries.contains_key(&norm);
                        if let Err(error) = self.persist_route_change(before, &mut routes) {
                            return (
                                LocalResponse::Error {
                                    message: format!("cannot save route: {error}"),
                                },
                                None,
                            );
                        }
                        // Any route-identity change (explicit `--replace`, a different
                        // vendor, or a new session identity on the same vendor) creates a
                        // new route identity when the new entry won registration: the
                        // retained fence belonged to the old route and must be released
                        // after publication. A passive same-identity re-registration
                        // keeps the fence, since the unconfirmed delivery may have
                        // reached that same session.
                        if let Some(new_entry) = routes.get(&norm) {
                            let gone = route_gone_before;
                            if self.should_release_fence_for(
                                &norm,
                                &new_entry.route,
                                explicit,
                                gone,
                            ) {
                                fence_release = Some(RouteFenceRelease {
                                    winning: new_entry.route.clone(),
                                    explicit,
                                    route_gone_before: gone,
                                    at: now.clone(),
                                });
                            }
                        }
                        // Route publication and the worker's wake generation must be observed
                        // together: a no-route worker may not evict in between them.
                        self.wake_recipient_after_registration(
                            &mut queues,
                            &norm,
                            &evidence,
                            &mut first_holds,
                        );
                    }
                    drop(routes);
                    drop(writer);
                    drop(_order);
                    break;
                }
                log_first_holds(first_holds);
                if let Some(release) = fence_release {
                    self.release_fence_for_new_route(&norm, release, None);
                }
                self.drain_awaiting_daemon_messages(true);
                (LocalResponse::RouteRegistered, None)
            }
            LocalRequest::RegisterRouteWithReceipt { .. }
            | LocalRequest::RegisterHostedClaudeRoute { .. }
            | LocalRequest::ReadHostedClaudeInbox { .. } => {
                unreachable!("request normalized above")
            }
            LocalRequest::RecordRegistrationDiagnostic { diagnostic } => {
                let (_writer, mut routes) =
                    match self.lock_route_writer(Instant::now() + REGISTER_ROUTE_DEADLINE) {
                        Ok(writer) => writer,
                        Err(error) => {
                            return (
                                LocalResponse::Error {
                                    message: error.to_string(),
                                },
                                None,
                            );
                        }
                    };
                let before = routes.clone();
                routes.push_registration_diagnostic(diagnostic);
                if let Err(error) = self.persist_route_change(before, &mut routes) {
                    return (
                        LocalResponse::Error {
                            message: format!("cannot save route diagnostic: {error}"),
                        },
                        None,
                    );
                }
                (LocalResponse::RegistrationDiagnosticRecorded, None)
            }
            LocalRequest::RefreshRoutes => {
                let reply = match self.refresh_routes_and_wake_hosted() {
                    Ok(_) => LocalResponse::RoutesRefreshed,
                    Err(error) => LocalResponse::Error {
                        message: error.to_string(),
                    },
                };
                (reply, None)
            }
            LocalRequest::UnregisterRoute { persona } => {
                let Some(persona) = normalize_persona(&persona) else {
                    return (
                        LocalResponse::Error {
                            message: "invalid persona".into(),
                        },
                        None,
                    );
                };
                let (_writer, mut routes) =
                    match self.lock_route_writer(Instant::now() + REGISTER_ROUTE_DEADLINE) {
                        Ok(writer) => writer,
                        Err(error) => {
                            return (
                                LocalResponse::Error {
                                    message: error.to_string(),
                                },
                                None,
                            );
                        }
                    };
                let before = routes.clone();
                routes.unregister_route(&persona);
                if let Err(error) = self.persist_route_change(before, &mut routes) {
                    return (
                        LocalResponse::Error {
                            message: format!("cannot save route removal: {error}"),
                        },
                        None,
                    );
                };
                (LocalResponse::RouteUnregistered, None)
            }
            LocalRequest::Subscribe {
                recipient,
                correlation_id,
            } => {
                let (tx, rx) = mpsc::sync_channel(MAX_SUBSCRIBER_BUFFER);
                let norm_rcpt = recipient.as_deref().and_then(normalize_persona);
                lock(&self.subscribers).push(Subscriber {
                    started_at: Instant::now(),
                    recipient: norm_rcpt,
                    correlation_id,
                    tx,
                });
                (LocalResponse::Subscribed, Some(rx))
            }
            LocalRequest::Status {
                include_codex_queues,
            } => {
                let connected_peers = lock(&self.peers)
                    .values()
                    .map(|peer| peer.label.clone())
                    .collect();
                let routes_table = self.routes_for_status();
                let routes: Vec<RouteEntry> = routes_table.entries.values().cloned().collect();
                let registration_diagnostics = routes_table.registration_diagnostics.clone();
                let mut pending_recipients = self.pending_recipients_snapshot(&now);
                let allow_probes = include_codex_queues
                    && crate::identity::host_probes_allowed(self.config.home_override.as_deref());
                annotate_dead_explicit_pending_holds(
                    &mut pending_recipients,
                    &routes_table,
                    allow_probes,
                );
                let mut diag_snapshot = self.diagnostics_snapshot();
                for row in &pending_recipients {
                    if row.hold_reason != Some(PendingHoldReason::DeadExplicitRoute) {
                        continue;
                    }
                    if let Some(existing) = diag_snapshot
                        .records
                        .iter_mut()
                        .find(|r| r.recipient.as_deref() == Some(row.recipient.as_str()))
                    {
                        if matches!(
                            existing.decisive_reason,
                            FenceReason::TransportError | FenceReason::UnresolvedReceiptStatus
                        ) {
                            existing.decisive_reason = FenceReason::DeadExplicitRoute;
                        }
                    } else if diag_snapshot.records.len() < 128 {
                        let mut report = DispatchReport::default();
                        report.record_failure(FailureStage::DeadExplicitRoute);
                        diag_snapshot.records.push(FenceDiagnostic::from_report(
                            &row.recipient,
                            None,
                            row.oldest_pending_at.clone().unwrap_or_else(|| now.clone()),
                            SuppressionPhase::RetainedFence,
                            FenceReason::DeadExplicitRoute,
                            &report,
                        ));
                    }
                }
                let dispatch_diagnostics = Some(diag_snapshot);
                // All daemon state mutexes are dropped before any store lookup or control-socket I/O.
                let codex_queues = if include_codex_queues {
                    collect_codex_route_queues(
                        &routes,
                        Some(self.store.as_ref() as &dyn AgentRegistry),
                        self.config.home_override.as_deref(),
                        now.unix_millis(),
                    )
                } else {
                    Vec::new()
                };
                let (delivery_observations, complete) = self.wire_delivery_observations();
                (
                    LocalResponse::Status(DaemonStatus {
                        node_id: self.config.node_id.clone(),
                        host: self.config.host.clone(),
                        socket_path: self.config.socket_path.clone(),
                        listen_addr: self.config.listen_addr.clone(),
                        connected_peers,
                        routes,
                        dispatch_diagnostics,
                        registration_diagnostics,
                        pending_recipients,
                        delivery_observations,
                        delivery_observations_complete: Some(complete),
                        codex_queues,
                    }),
                    None,
                )
            }
            LocalRequest::RecipientBacklog => {
                let response = match collect_recipient_backlog(self.store.as_ref()) {
                    Ok(rows) => LocalResponse::RecipientBacklog { rows },
                    Err(error) => LocalResponse::Error {
                        message: format!("cannot read recipient backlog: {error}"),
                    },
                };
                (response, None)
            }
            LocalRequest::Shutdown => {
                self.shutdown.store(true, Ordering::SeqCst);
                (LocalResponse::ShuttingDown, None)
            }
        }
    }

    fn project_historical_tree_receipts(snapshot: &mut WireReceiptSnapshot) {
        // The sender's receipt cursor counts slots, even when several slots
        // describe the same key. Use only the final receipt in this snapshot
        // so a chunk boundary cannot expose an already resolved delivery.
        let replacements = {
            let mut last_by_key = BTreeMap::new();
            let mut replacements = Vec::new();
            for (index, (_, receipt)) in snapshot.rows.iter().enumerate().rev() {
                if !snapshot.tree_messages.contains(&receipt.message_id) {
                    continue;
                }
                let last = *last_by_key
                    .entry((&receipt.message_id, &receipt.recipient_id))
                    .or_insert(index);
                if last != index && receipt != &snapshot.rows[last].1 {
                    replacements.push((index, last));
                }
            }
            replacements
        };
        for (index, last) in replacements {
            snapshot.rows[index].1 = snapshot.rows[last].1.clone();
        }
    }

    fn register_peer_with_catchup(
        &self,
        hs: crate::peer::PeerHandshakeOutcome,
        advertised_receipt_cursor: u64,
    ) -> Result<(u64, Vec<PeerFrame>, Receiver<PeerFrame>), StoreError> {
        let registry_events: Vec<RegistryEvent> = self
            .store
            .registry_events_after(hs.remote_last_agent_seq)
            .unwrap_or_default()
            .into_iter()
            .map(|(_, e)| e)
            .collect();
        // A delivery must fall before both wire snapshots or after live registration.
        let order = lock(&self.enqueue_gate);
        let messages: Vec<WireMessage> = self
            .store
            .wire_messages_after(hs.remote_last_msg_seq)
            .unwrap_or_default()
            .into_iter()
            .map(|(_, m)| m)
            .collect();
        let mut receipt_snapshot = self
            .store
            .wire_receipt_snapshot_after(hs.remote_last_rcpt_seq)?;
        let direct_delivery_proofs = self.eligible_direct_delivery_proofs(&messages)?;

        let (tx, rx) = mpsc::channel::<PeerFrame>();
        let peer_label = format!("{}@{}", hs.remote_node_id, hs.remote_host);
        let peer_id = self.register_peer(peer_label, tx, advertised_receipt_cursor);
        drop(order);
        Self::project_historical_tree_receipts(&mut receipt_snapshot);
        let receipts = receipt_snapshot
            .rows
            .into_iter()
            .map(|(_, receipt)| receipt)
            .collect();
        Ok((
            peer_id,
            build_sync_batches(registry_events, messages, receipts, direct_delivery_proofs),
            rx,
        ))
    }

    fn handle_peer_connection(self: &Arc<Self>, mut ws: WsStream) -> Result<(), WsError> {
        let mut advertised_receipt_cursor = 0;
        let hs = handshake_peer_with_cursors(
            &mut ws,
            &self.config.node_id,
            &self.config.host,
            &self.config.psk,
            |remote_node_id| {
                let cursors = lock(&self.peer_sync_cursors)
                    .get(remote_node_id)
                    .copied()
                    .unwrap_or((0, 0, 0));
                advertised_receipt_cursor = cursors.1;
                cursors
            },
        )?;
        ws.enter_peer_mode()?;
        let (peer_id, catchup, rx) = self
            .register_peer_with_catchup(hs, advertised_receipt_cursor)
            .map_err(|_| {
                WsError::Io(io::Error::other("could not read the peer receipt snapshot"))
            })?;
        let mut catchup = catchup.into_iter();
        let mut last_ping = Instant::now();
        let mut pending = None;
        let mut pending_pong: Option<Vec<u8>> = None;
        let mut closing = None;
        let mut close_queued = false;

        let res = loop {
            // We ping every PEER_PING_INTERVAL; a live peer answers with a pong. Silence for
            // PEER_READ_TIMEOUT means the connection is dead (or the peer is hung).
            if closing.is_none() {
                if self.shutdown.load(Ordering::SeqCst) {
                    closing = Some(Ok(()));
                } else if ws.idle_for() >= crate::peer::PEER_READ_TIMEOUT {
                    closing = Some(Err(WsError::Io(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "peer sent nothing for the read timeout",
                    ))));
                }
            }

            // Never interrupt an encoded frame with another frame, even for Pong or Close.
            if pending.is_none() {
                if close_queued && let Some(result) = closing.take() {
                    break result;
                }
                let next = if closing.is_some() {
                    close_queued = true;
                    ws.prepare_peer_write(WsOpcode::Close, &[]).map(Some)
                } else if let Some(payload) = pending_pong.take() {
                    ws.prepare_peer_write(WsOpcode::Pong, &payload).map(Some)
                } else if last_ping.elapsed() >= crate::peer::PEER_PING_INTERVAL {
                    last_ping = Instant::now();
                    ws.prepare_peer_write(WsOpcode::Ping, b"ka").map(Some)
                } else {
                    // Catch-up frames always go first, even when live updates are queued.
                    catchup
                        .next()
                        .or_else(|| rx.try_recv().ok())
                        .map(|frame| ws.prepare_peer_json(&frame))
                        .transpose()
                };
                pending = match next {
                    Ok(next) => next,
                    Err(error) => break closing.unwrap_or(Err(error)),
                };
            }

            let wrote = match ws.advance_peer_write(&mut pending, crate::peer::HANDSHAKE_TIMEOUT) {
                Ok(wrote) => wrote,
                Err(error) => break closing.unwrap_or(Err(error)),
            };
            let read = match ws.read_peer_frame() {
                Ok(frame) => {
                    if closing.is_none() {
                        match frame.opcode {
                            WsOpcode::Text | WsOpcode::Binary => {
                                let incoming = match serde_json::from_slice(&frame.payload) {
                                    Ok(incoming) => incoming,
                                    Err(error) => break Err(error.into()),
                                };
                                if self.process_incoming_peer_frame(peer_id, incoming).is_err() {
                                    // Later batches cannot advance the cursor past a failed import.
                                    break Err(WsError::Io(io::Error::other(
                                        "could not import the peer catch-up batch",
                                    )));
                                }
                            }
                            WsOpcode::Ping => pending_pong = Some(frame.payload),
                            WsOpcode::Pong => {}
                            WsOpcode::Close => closing = Some(Ok(())),
                            WsOpcode::Continuation => {
                                break Err(WsError::Protocol(
                                    "unexpected fragmented continuation frame".into(),
                                ));
                            }
                        }
                    }
                    true
                }
                Err(WsError::Io(ref error))
                    if matches!(
                        error.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                    ) =>
                {
                    false
                }
                Err(WsError::Closed) => break closing.unwrap_or(Ok(())),
                Err(error) => break closing.unwrap_or(Err(error)),
            };
            if !wrote && !read {
                std::thread::sleep(Duration::from_millis(10));
            }
        };

        self.unregister_peer(peer_id);
        res
    }

    fn peer_label(&self, id: u64) -> String {
        lock(&self.peers)
            .get(&id)
            .map(|peer| peer.label.clone())
            .unwrap_or_else(|| format!("peer #{id}"))
    }

    fn advance_peer_sync_cursors(
        &self,
        from_peer_id: u64,
        msg_delta: u64,
        rcpt_delta: u64,
        agent_delta: u64,
    ) {
        let (node_id, receipt_sync_position) = {
            let mut peers = lock(&self.peers);
            let Some(peer) = peers.get_mut(&from_peer_id) else {
                return;
            };
            let node_id = peer.label.split('@').next().unwrap_or(&peer.label);
            peer.receipt_sync_position = peer.receipt_sync_position.saturating_add(rcpt_delta);
            (node_id.to_string(), peer.receipt_sync_position)
        };
        if node_id.is_empty() {
            return;
        }
        let mut cursors = lock(&self.peer_sync_cursors);
        let entry = cursors.entry(node_id).or_insert((0, 0, 0));
        entry.0 = entry.0.saturating_add(msg_delta);
        // Concurrent links may receive the same catch-up suffix.
        entry.1 = entry.1.max(receipt_sync_position);
        entry.2 = entry.2.saturating_add(agent_delta);
    }

    /// Warn about a peer import that skipped an item or failed.
    fn warn_on_import(
        &self,
        from_peer_id: u64,
        frame: &str,
        result: &Result<WireImportReport, fl_core::store::StoreError>,
    ) {
        let peer = self.peer_label(from_peer_id);
        if let Some(line) = import_warning(&peer, frame, result) {
            warn(&line);
        }
    }

    fn announce_imported_legacy_message(
        &self,
        from_peer_id: u64,
        message: &WireMessage,
        receipts: &[DeliveryReceipt],
        audience: &PeerRecipientAudience,
    ) -> Vec<DeliveryReceipt> {
        self.admit_pending_receipts(message, receipts);
        let eligible = receipts
            .iter()
            .filter(|receipt| audience.allows(message, receipt))
            .cloned()
            .collect::<Vec<_>>();
        self.notify_subscribers_message_scoped(message, &[], MessageAudience::Unfiltered);
        self.notify_subscribers_message_scoped(
            message,
            &eligible,
            MessageAudience::RecipientsBefore(audience.cutoff),
        );
        self.broadcast_to_peers(
            Some(from_peer_id),
            &PeerFrame::Publish {
                message: message.clone(),
                receipts: receipts.to_vec(),
                direct_delivery_proof: self.direct_publish_proof(message),
            },
        );
        eligible
    }

    fn eligible_direct_delivery_proofs(
        &self,
        messages: &[WireMessage],
    ) -> Result<Vec<DeliveryReceipt>, StoreError> {
        let direct: BTreeMap<_, _> = messages
            .iter()
            .filter(|message| message.to.is_direct())
            .map(|message| (&message.id, message))
            .collect();
        if direct.is_empty() {
            return Ok(Vec::new());
        }
        let mut proofs = self
            .store
            .wire_unattempted_delivery_proofs(&direct.keys().copied().collect::<Vec<_>>())?;
        if proofs.is_empty() {
            return Ok(proofs);
        }

        // A durable marker can remain as chronological evidence after it
        // stops authorizing delivery. Do not relay it as a current proof.
        let admissions = self.store.list_wire_delivery_admissions()?;
        let admissions: BTreeMap<_, _> = admissions
            .iter()
            .map(|marker| (&marker.message_id, marker))
            .collect();
        let assignments = RecipientAssignments::read(self.store.as_ref())?;
        proofs.retain(|receipt| {
            let Some(message) = direct.get(&receipt.message_id) else {
                return false;
            };
            let admitted_at = admissions
                .get(&receipt.message_id)
                .and_then(|marker| receipt_admission_time(receipt, marker));
            admitted_at
                .is_some_and(|at| !assignments.requires_explicit_ack(message, receipt, Some(at)))
        });
        Ok(proofs)
    }

    fn direct_publish_proof(&self, message: &WireMessage) -> Option<DirectDeliveryProof> {
        message.to.is_direct().then(|| {
            self.eligible_direct_delivery_proofs(std::slice::from_ref(message))
                .unwrap_or_default()
                .pop()
                .map_or(DirectDeliveryProof::Ambiguous, |receipt| {
                    DirectDeliveryProof::Unattempted(Box::new(receipt))
                })
        })
    }

    /// Proofs are current snapshots, independent of journal offsets. Accept them
    /// only with their envelope, and merge them in the same write as the journal.
    fn import_peer_deliveries(
        &self,
        messages: &[WireMessage],
        receipts: &[DeliveryReceipt],
        proofs: &[DeliveryReceipt],
        now: &At,
        audience: &PeerRecipientAudience,
    ) -> Result<WireImportReport, StoreError> {
        let mut proved = BTreeSet::new();
        let mut ineligible = BTreeSet::new();
        let mut combined = receipts.to_vec();
        for proof in proofs {
            if !proof.is_unattempted() {
                continue;
            }
            let Some(message) = messages
                .iter()
                .find(|message| message.id == proof.message_id && message.to.is_direct())
            else {
                continue;
            };
            if !audience.allows(message, proof) || !proved.insert(proof.message_id.clone()) {
                ineligible.insert(proof.message_id.clone());
            }
            if !receipts.contains(proof) {
                combined.push(proof.clone());
            }
        }
        for id in ineligible {
            proved.remove(&id);
        }
        let imported = self.store.import_wire_batch_with_delivery(
            messages,
            &combined,
            Some(now.clone()),
            &proved,
        );
        if imported.is_ok()
            && receipts
                .iter()
                .any(|receipt| receipt.status == DeliveryStatus::Acked)
        {
            self.invalidate_startup_guard_snapshot();
        }
        imported
    }

    fn schedule_imported_delivery(
        self: &Arc<Self>,
        message: &WireMessage,
        receipts: &[DeliveryReceipt],
        now: &At,
        first_holds: &mut Vec<FenceDiagnostic>,
        admitted: bool,
    ) {
        if message.to.is_direct() {
            if !admitted {
                return;
            }
            lock(&self.awaiting_daemon_state).insert(
                message.id.clone(),
                AwaitingDaemonEntry {
                    direct_singleton: true,
                    queued_at: Some(now.clone()),
                    notified: true,
                    ..Default::default()
                },
            );
        }
        if let Err(error) = self.schedule_delivery(
            message,
            receipts,
            QueuedDelivery {
                message_id: message.id.clone(),
                enqueued_at: now.clone(),
                locally_admitted_at: admitted.then(|| now.clone()),
                direct: self.direct_dispatch(&message.id),
                admitted_recipient_id: None,
            },
            true,
            first_holds,
        ) {
            warn(&format!("peer message scheduling failed: {error}"));
        }
    }

    fn announce_imported_tree_message(&self, from_peer_id: u64, tree: &TreeWireImport) {
        if tree.new_message {
            let message = &tree.message;
            self.notify_subscribers_message_scoped(message, &[], MessageAudience::Unfiltered);
            self.broadcast_to_peers(
                Some(from_peer_id),
                &PeerFrame::Publish {
                    message: message.clone(),
                    receipts: Vec::new(),
                    direct_delivery_proof: None,
                },
            );
        }
    }

    fn relay_imported_tree_receipts(&self, from_peer_id: u64, report: &WireImportReport) {
        // Preserve each journal position while exposing only the transaction's
        // final receipt for a key. A split across frames cannot admit an
        // intermediate Pending delivery that this transaction already resolved.
        for written in &report.tree_receipt_appends {
            let receipt =
                &report.tree[&written.message_id].receipts[&written.recipient_id].committed;
            self.broadcast_to_peers(
                Some(from_peer_id),
                &PeerFrame::ReceiptUpdate {
                    receipt: receipt.clone(),
                },
            );
        }
    }

    fn admit_imported_tree_receipts<'a>(
        &self,
        from_peer_id: u64,
        report: &'a WireImportReport,
        audience: &PeerRecipientAudience,
    ) -> Vec<(&'a WireMessage, &'a DeliveryReceipt)> {
        self.relay_imported_tree_receipts(from_peer_id, report);
        let mut dispatches = Vec::new();
        let mut announced_receipts = BTreeSet::new();
        let mut announced_messages = BTreeSet::new();
        for written in &report.tree_receipt_appends {
            if !announced_receipts.insert((&written.message_id, &written.recipient_id)) {
                continue;
            }
            let tree = &report.tree[&written.message_id];
            let change = &tree.receipts[&written.recipient_id];
            let message = &tree.message;
            let receipt = &change.committed;
            let single = std::slice::from_ref(receipt);
            let added = change.previous.is_none();
            let eligible = added && audience.allows(message, receipt);
            if let Some(previous) = &change.previous {
                let renamed = !previous
                    .recipient_name
                    .eq_ignore_ascii_case(&receipt.recipient_name);
                if renamed {
                    self.clear_pending_receipt(&previous.recipient_name, &message.id);
                    self.admit_pending_receipts(message, single);
                }
            } else {
                self.admit_pending_receipts(message, single);
                if eligible && announced_messages.insert((&message.id, &receipt.recipient_name)) {
                    self.notify_subscribers_message_scoped(
                        message,
                        single,
                        MessageAudience::RecipientsBefore(audience.cutoff),
                    );
                }
            }
            self.notify_subscribers_receipt(receipt);
            if eligible && receipt.status == DeliveryStatus::Pending {
                dispatches.push((message, receipt));
            }
        }
        dispatches
    }

    fn schedule_imported_tree_delivery(
        self: &Arc<Self>,
        dispatches: Vec<(&WireMessage, &DeliveryReceipt)>,
        now: &At,
        first_holds: &mut Vec<FenceDiagnostic>,
    ) {
        for (message, receipt) in dispatches {
            self.schedule_imported_delivery(
                message,
                std::slice::from_ref(receipt),
                now,
                first_holds,
                false,
            );
        }
    }

    fn clear_imported_resolved_receipts(
        &self,
        receipts: &[DeliveryReceipt],
        report: &WireImportReport,
    ) -> Result<(), StoreError> {
        let mut terminal_keys = BTreeMap::<_, BTreeSet<_>>::new();
        for receipt in receipts {
            if matches!(
                receipt.status,
                DeliveryStatus::Acked | DeliveryStatus::Expired
            ) && !report.rejects(&receipt.message_id)
            {
                terminal_keys
                    .entry(&receipt.message_id)
                    .or_default()
                    .insert(&receipt.recipient_id);
            }
        }
        for (message_id, keys) in terminal_keys {
            let committed = self.store.list_wire_receipts(message_id)?;
            let resolved = committed.iter().filter(|receipt| {
                keys.contains(&receipt.recipient_id)
                    && matches!(
                        receipt.status,
                        DeliveryStatus::Acked | DeliveryStatus::Expired
                    )
            });
            self.clear_resolved_pending_receipts(resolved, &committed);
        }
        Ok(())
    }

    fn process_incoming_peer_frame(
        self: &Arc<Self>,
        from_peer_id: u64,
        frame: PeerFrame,
    ) -> Result<(), fl_core::store::StoreError> {
        let now = now_at();
        match frame {
            PeerFrame::SyncBatch {
                registry_events,
                messages,
                receipts,
                direct_delivery_proofs,
            } => {
                self.advance_peer_sync_cursors(from_peer_id, 0, 0, registry_events.len() as u64);
                let mut first_holds = Vec::new();
                let _order = lock(&self.enqueue_gate);
                if !registry_events.is_empty()
                    && let Err(e) = self.store.import_registry_events(&registry_events)
                {
                    let peer = self.peer_label(from_peer_id);
                    warn(&format!(
                        "SyncBatch from {peer}: registry import failed: {e}"
                    ));
                }
                let audience = PeerRecipientAudience::read(self.store.as_ref())?;
                let imported = self.import_peer_deliveries(
                    &messages,
                    &receipts,
                    direct_delivery_proofs.as_deref().unwrap_or_default(),
                    &now,
                    &audience,
                );
                self.warn_on_import(from_peer_id, "SyncBatch", &imported);
                let report = imported?;
                #[cfg(test)]
                self.run_after_wire_accept_hook();
                let mut announced = BTreeSet::new();
                let mut deferred_legacy = Vec::new();
                for message in &messages {
                    if let Some(tree) = report.tree.get(&message.id) {
                        if announced.insert(&message.id) {
                            self.announce_imported_tree_message(from_peer_id, tree);
                        }
                    } else if report.new_legacy.contains(&message.id)
                        && !report.rejects_message(&message.id)
                        && announced.insert(&message.id)
                    {
                        let committed = self
                            .store
                            .list_wire_receipts(&message.id)
                            .unwrap_or_default();
                        let eligible = self.announce_imported_legacy_message(
                            from_peer_id,
                            message,
                            &committed,
                            &audience,
                        );
                        if report.tree_receipt_appends.is_empty() {
                            self.schedule_imported_delivery(
                                message,
                                &eligible,
                                &now,
                                &mut first_holds,
                                report.hosted_delivery.contains(&message.id),
                            );
                        } else {
                            deferred_legacy.push((message, eligible));
                        }
                    }
                }
                // Workers can append new receipts. Enqueue every tree relay first.
                let dispatches =
                    self.admit_imported_tree_receipts(from_peer_id, &report, &audience);
                for (message, eligible) in deferred_legacy {
                    self.schedule_imported_delivery(
                        message,
                        &eligible,
                        &now,
                        &mut first_holds,
                        report.hosted_delivery.contains(&message.id),
                    );
                }
                self.schedule_imported_tree_delivery(dispatches, &now, &mut first_holds);
                let cleaned = self.clear_imported_resolved_receipts(&receipts, &report);
                if cleaned.is_ok() {
                    for receipt in &receipts {
                        if !report.tree.contains_key(&receipt.message_id)
                            && !report.rejects(&receipt.message_id)
                        {
                            self.notify_subscribers_receipt(receipt);
                        }
                    }
                    // Only catch-up carries an ordered receipt journal suffix.
                    // If cleanup fails, the same accepted state can be replayed.
                    self.advance_peer_sync_cursors(
                        from_peer_id,
                        messages.len() as u64,
                        receipts.len() as u64,
                        0,
                    );
                }
                drop(_order);
                log_first_holds(first_holds);
                cleaned?;
            }
            PeerFrame::Publish {
                message,
                mut receipts,
                direct_delivery_proof,
            } => {
                let mut first_holds = Vec::new();
                let _order = lock(&self.enqueue_gate);
                let existing = if message.to.is_tree() {
                    None
                } else {
                    self.store.get_wire_message(&message.id).ok().flatten()
                };
                let tree_envelope =
                    message.to.is_tree() || existing.as_ref().is_some_and(|m| m.to.is_tree());
                let mut skipped = Vec::new();
                receipts.retain(|receipt| {
                    if receipt.message_id != message.id
                        && (tree_envelope
                            || self
                                .store
                                .get_wire_message(&receipt.message_id)
                                .ok()
                                .flatten()
                                .is_some_and(|m| m.to.is_tree()))
                    {
                        skipped.push(receipt.message_id.clone());
                        return false;
                    }
                    true
                });
                // V2 authenticates a shared-secret peer, not the immutable envelope's origin.
                // Legacy peers can rebroadcast catch-up history in a bare Publish. Only a
                // positive current proof can authorize automatic direct delivery.
                let proof = match &direct_delivery_proof {
                    Some(DirectDeliveryProof::Unattempted(receipt)) => {
                        std::slice::from_ref(receipt.as_ref())
                    }
                    Some(DirectDeliveryProof::Ambiguous) | None => &[],
                };
                let audience = PeerRecipientAudience::read(self.store.as_ref())?;
                let mut imported = self.import_peer_deliveries(
                    std::slice::from_ref(&message),
                    &receipts,
                    proof,
                    &now,
                    &audience,
                );
                if let Ok(report) = &mut imported {
                    for id in skipped {
                        report.reject(
                            &id,
                            true,
                            WireImportRejectReason::MismatchedReceipt,
                            "tree receipt does not match its publish envelope",
                        );
                    }
                }
                self.warn_on_import(from_peer_id, "Publish", &imported);
                let mut cleaned = Ok(());
                if let Ok(report) = imported {
                    #[cfg(test)]
                    self.run_after_wire_accept_hook();
                    if let Some(tree) = report.tree.get(&message.id) {
                        self.announce_imported_tree_message(from_peer_id, tree);
                        let dispatches =
                            self.admit_imported_tree_receipts(from_peer_id, &report, &audience);
                        self.schedule_imported_tree_delivery(dispatches, &now, &mut first_holds);
                        cleaned = self.clear_imported_resolved_receipts(&receipts, &report);
                    } else if !tree_envelope {
                        if report.new_legacy.contains(&message.id)
                            && !report.rejects_message(&message.id)
                        {
                            let committed = self.store.list_wire_receipts(&message.id);
                            let committed = committed.as_deref().unwrap_or(&receipts);
                            let eligible = self.announce_imported_legacy_message(
                                from_peer_id,
                                &message,
                                committed,
                                &audience,
                            );
                            self.schedule_imported_delivery(
                                &message,
                                &eligible,
                                &now,
                                &mut first_holds,
                                report.hosted_delivery.contains(&message.id),
                            );
                        } else {
                            cleaned = self.clear_imported_resolved_receipts(&receipts, &report);
                        }
                    }
                }
                drop(_order);
                log_first_holds(first_holds);
                cleaned?;
                self.advance_peer_sync_cursors(from_peer_id, 1, 0, 0);
            }
            PeerFrame::ReceiptUpdate { receipt } => {
                let mut first_holds = Vec::new();
                let _order = lock(&self.enqueue_gate);
                let tree_message = self
                    .store
                    .get_wire_message(&receipt.message_id)?
                    .is_some_and(|m| m.to.is_tree());
                let audience = tree_message
                    .then(|| PeerRecipientAudience::read(self.store.as_ref()))
                    .transpose()?;
                let terminal = matches!(
                    receipt.status,
                    DeliveryStatus::Acked | DeliveryStatus::Expired
                );
                let legacy_receipts = if tree_message {
                    None
                } else {
                    match self.store.list_wire_receipts(&receipt.message_id) {
                        Ok(receipts) => Some(receipts),
                        // Let the import report an unknown envelope as before.
                        Err(StoreError::MessageNotFound(_)) => None,
                        // A terminal write needs a sibling snapshot for pending cleanup.
                        Err(error) if terminal => return Err(error),
                        Err(_) => None,
                    }
                };
                let legacy_previous = legacy_receipts.as_ref().and_then(|receipts| {
                    receipts
                        .iter()
                        .find(|previous| previous.recipient_id == receipt.recipient_id)
                });
                let legacy_previous_rank =
                    legacy_previous.map_or(0, |previous| previous.status.rank());
                let imported = self
                    .store
                    .import_wire_batch(&[], std::slice::from_ref(&receipt));
                if imported.is_ok() && receipt.status == DeliveryStatus::Acked {
                    self.invalidate_startup_guard_snapshot();
                }
                self.warn_on_import(from_peer_id, "ReceiptUpdate", &imported);
                let mut cleaned = Ok(());
                if let Ok(report) = imported {
                    if let Some(audience) = &audience {
                        let dispatches =
                            self.admit_imported_tree_receipts(from_peer_id, &report, audience);
                        self.schedule_imported_tree_delivery(dispatches, &now, &mut first_holds);
                        cleaned = self.clear_imported_resolved_receipts(
                            std::slice::from_ref(&receipt),
                            &report,
                        );
                    } else if !tree_message
                        && report.is_clean()
                        && receipt.status.rank() > legacy_previous_rank
                    {
                        if terminal && let Some(receipts) = legacy_receipts.as_ref() {
                            self.clear_resolved_pending_receipts(
                                std::iter::once(&receipt).chain(legacy_previous),
                                receipts
                                    .iter()
                                    .filter(|other| other.recipient_id != receipt.recipient_id),
                            );
                        }
                        self.notify_subscribers_receipt(&receipt);
                        self.broadcast_to_peers(
                            Some(from_peer_id),
                            &PeerFrame::ReceiptUpdate { receipt },
                        );
                    }
                }
                drop(_order);
                log_first_holds(first_holds);
                cleaned?;
            }
            PeerFrame::RegistryUpdate { event } => {
                self.advance_peer_sync_cursors(from_peer_id, 0, 0, 1);
                if self
                    .store
                    .import_registry_events(std::slice::from_ref(&event))
                    .is_ok()
                {
                    self.broadcast_to_peers(
                        Some(from_peer_id),
                        &PeerFrame::RegistryUpdate { event },
                    );
                }
            }
            PeerFrame::Challenge { .. } | PeerFrame::Auth { .. } => {}
        }
        Ok(())
    }

    fn drain_awaiting_daemon_messages(self: &Arc<Self>, recheck_unrouted: bool) {
        if self.startup_queue_guards_known.load(Ordering::SeqCst) {
            let _ = self.drain_awaiting_daemon_messages_inner(recheck_unrouted);
        }
    }

    fn drain_awaiting_daemon_messages_inner(
        self: &Arc<Self>,
        recheck_unrouted: bool,
    ) -> Result<(), StoreError> {
        let _drain = lock(&self.awaiting_daemon_drain);
        // Snapshot a bounded set of witnesses before the existing Store reads.
        // The poll can withdraw evidence from those reads but never extends
        // the lifetime of an observation or does extra I/O to keep it fresh.
        let poll_started = Instant::now();
        let hosted_waits: BTreeMap<_, _> = lock(&self.dispatch_queues)
            .iter()
            .filter_map(|(name, queue)| {
                let wait = queue.current_hosted_wait(poll_started)?;
                Some((
                    wait.denial.receipt.message_id.clone(),
                    (name.clone(), Arc::clone(&wait.denial)),
                ))
            })
            .take(MAX_WIRE_DELIVERY_OBSERVATIONS)
            .collect();
        // A claim completed before this fresh Store read cannot appear in it.
        // Keep claims made during the read visible to this drain, and preserve
        // sends that install their durable marker after the read begins.
        lock(&self.awaiting_daemon_state).retain(|_, entry| !entry.transport_started);
        let awaiting = self.store.list_wire_delivery_admissions()?;
        if awaiting.is_empty() {
            return Ok(());
        }
        let mut read_error = None;
        let now = now_at();
        let routed_snapshot: BTreeSet<String> =
            lock(&self.routes).entries.keys().cloned().collect();

        for marker in &awaiting {
            let mid = &marker.message_id;
            let wait = hosted_waits.get(mid);
            let queued_at = &marker.queued_at;
            let expired = now.unix_millis().saturating_sub(queued_at.unix_millis())
                >= MAX_AWAITING_DAEMON_AGE_MS;
            if !expired && !recheck_unrouted {
                let skip = lock(&self.awaiting_daemon_state)
                    .get(mid)
                    .is_some_and(|entry| {
                        entry.waiting_for_route
                            && !entry
                                .unscheduled_recipients
                                .iter()
                                .any(|key| routed_snapshot.contains(key))
                    });
                if skip {
                    continue;
                }
            }

            // Store reads happen outside `enqueue_gate` so a slow store never blocks
            // local accept or client sends.
            let message = self.store.get_wire_message(mid);
            if let Some((name, denial)) = wait
                && !matches!(&message, Ok(Some(_)))
            {
                self.invalidate_hosted_wait(name, denial);
            }
            let msg = match message {
                Ok(Some(msg)) => msg,
                Ok(None) => {
                    let _ = self.store.clear_wire_awaiting_daemon(mid);
                    lock(&self.awaiting_daemon_state).remove(mid);
                    continue;
                }
                Err(error) => {
                    read_error.get_or_insert(error);
                    continue;
                }
            };
            let receipts = self.store.list_wire_receipts(mid);
            if let Some((name, denial)) = wait
                && !receipts
                    .as_ref()
                    .is_ok_and(|receipts| receipts.contains(&denial.receipt))
            {
                self.invalidate_hosted_wait(name, denial);
            }
            let receipts = match receipts {
                Ok(receipts) => receipts,
                Err(StoreError::MessageNotFound(_)) => {
                    // The message was removed after the first read.
                    lock(&self.awaiting_daemon_state).remove(mid);
                    continue;
                }
                Err(error) => {
                    read_error.get_or_insert(error);
                    continue;
                }
            };
            let direct_singleton =
                msg.to.is_direct() && (receipts.len() == 1 || marker.hosted.is_some());
            // Local explicit delegation stores the exact receipt and the message's
            // creation time. Peer import cannot set allow_external on its proof.
            let locally_delegated_receipt = if msg.to.is_direct()
                && let [receipt] = receipts.as_slice()
                && receipt.is_unattempted()
                && marker.hosted.as_ref().is_some_and(|proof| {
                    proof.allow_external
                        && proof.queued_at == msg.created_at
                        && proof.matches(receipt)
                }) {
                Some(receipt.clone())
            } else {
                None
            };
            let outstanding = receipts.into_iter().filter(|receipt| {
                matches!(
                    receipt.status,
                    DeliveryStatus::Pending | DeliveryStatus::Delivered
                ) && marker
                    .hosted
                    .as_ref()
                    .is_none_or(|proof| proof.matches(receipt))
            });
            let mut outstanding = outstanding.peekable();
            // A subscriber that joins after checking this marker may belong
            // to a replacement assignment that this registry read did not see.
            let subscriber_cutoff = Instant::now();
            let mut preserve_admission = false;
            let mut pending_receipts = Vec::new();
            if outstanding.peek().is_some() {
                let assignments = RecipientAssignments::read(self.store.as_ref())?;
                for receipt in outstanding {
                    let held = assignments.requires_explicit_ack(
                        &msg,
                        &receipt,
                        receipt_admission_time(&receipt, marker),
                    );
                    preserve_admission |= held;
                    if !expired && !held && receipt.is_unattempted() {
                        pending_receipts.push(receipt);
                    }
                }
            }
            if pending_receipts.is_empty() {
                if let Some((name, denial)) = wait {
                    self.invalidate_hosted_wait(name, denial);
                }
                // Delivery can expire without destroying the only assignment
                // evidence for an outstanding receipt.
                if !preserve_admission {
                    let _ = self.store.clear_wire_awaiting_daemon(mid);
                }
                lock(&self.awaiting_daemon_state).remove(mid);
                continue;
            }

            let initially_requires_hosted = marker
                .hosted
                .as_ref()
                .is_some_and(|proof| !proof.allow_external);
            if initially_requires_hosted
                && !lock(&self.awaiting_daemon_state)
                    .get(mid)
                    .is_some_and(|entry| !entry.require_hosted)
                && pending_receipts
                    .iter()
                    .any(|receipt| self.codex_unowned(&receipt.recipient_name))
            {
                continue;
            }
            let mut first_holds = Vec::new();
            let clear_marker = {
                let _order = lock(&self.enqueue_gate);
                let routed_keys: BTreeSet<String> =
                    lock(&self.routes).entries.keys().cloned().collect();
                let mut state = lock(&self.awaiting_daemon_state);
                let entry = state
                    .entry(mid.clone())
                    .or_insert_with(|| AwaitingDaemonEntry {
                        require_hosted: initially_requires_hosted,
                        ..Default::default()
                    });
                if entry.transport_started {
                    continue;
                }
                entry.direct_singleton = direct_singleton;
                entry.retain_assignment_evidence = preserve_admission;
                // A generic or peer marker must not inherit a previously observed
                // explicit delegation on a subsequent drain.
                entry.locally_delegated_receipt = locally_delegated_receipt;
                entry.require_hosted &= initially_requires_hosted;
                entry.queued_at.get_or_insert_with(|| queued_at.clone());
                let should_notify = !entry.notified;
                entry.notified = true;
                let mut to_schedule = Vec::new();
                let mut all_routed = true;
                let mut unscheduled = BTreeSet::new();
                for rcpt in &pending_receipts {
                    let key = normalize_persona(&rcpt.recipient_name)
                        .unwrap_or_else(|| rcpt.recipient_name.trim().to_ascii_lowercase());
                    let is_routed = !key.is_empty() && routed_keys.contains(&key);
                    if is_routed {
                        if !entry.scheduled_routed.contains(&key) {
                            to_schedule.push((key, true, rcpt.clone()));
                        }
                    } else {
                        all_routed = false;
                        if !key.is_empty() {
                            unscheduled.insert(key.clone());
                        }
                        if !entry.tried_unrouted.contains(&key) {
                            to_schedule.push((key, false, rcpt.clone()));
                        }
                    }
                }
                entry.unscheduled_recipients = unscheduled;
                drop(state);
                self.admit_pending_receipts(&msg, &pending_receipts);

                if should_notify {
                    self.notify_subscribers_message_scoped(
                        &msg,
                        &pending_receipts,
                        MessageAudience::SubscribedBefore(subscriber_cutoff),
                    );
                    self.broadcast_to_peers(
                        None,
                        &PeerFrame::Publish {
                            message: msg.clone(),
                            receipts: pending_receipts.clone(),
                            direct_delivery_proof: self.direct_publish_proof(&msg),
                        },
                    );
                }

                let mut schedule_ok = true;
                if !to_schedule.is_empty() {
                    let rcpts_to_schedule: Vec<DeliveryReceipt> =
                        to_schedule.iter().map(|(_, _, r)| r.clone()).collect();
                    let enqueued_at = if self.startup_queue_guards_known.load(Ordering::SeqCst) {
                        now.clone()
                    } else {
                        queued_at.clone()
                    };
                    let locally_admitted_at = rcpts_to_schedule
                        .first()
                        .and_then(|receipt| receipt_admission_time(receipt, marker))
                        .cloned();
                    match self.schedule_delivery(
                        &msg,
                        &rcpts_to_schedule,
                        QueuedDelivery {
                            message_id: msg.id.clone(),
                            enqueued_at,
                            locally_admitted_at,
                            direct: self.direct_dispatch(mid),
                            admitted_recipient_id: None,
                        },
                        true,
                        &mut first_holds,
                    ) {
                        Ok(()) => {
                            let mut state = lock(&self.awaiting_daemon_state);
                            if let Some(entry) = state.get_mut(mid) {
                                for (key, is_routed, _) in to_schedule {
                                    if is_routed {
                                        entry.scheduled_routed.insert(key);
                                    } else {
                                        entry.tried_unrouted.insert(key);
                                    }
                                }
                                entry.waiting_for_route = !all_routed;
                            }
                        }
                        Err(message) => {
                            schedule_ok = false;
                            let mut state = lock(&self.awaiting_daemon_state);
                            if let Some(entry) = state.get_mut(mid) {
                                entry.waiting_for_route = false;
                                for (key, _, _) in to_schedule {
                                    if !key.is_empty() {
                                        entry.unscheduled_recipients.insert(key);
                                    }
                                }
                            }
                            warn(&message);
                        }
                    }
                } else {
                    let mut state = lock(&self.awaiting_daemon_state);
                    if let Some(entry) = state.get_mut(mid) {
                        entry.waiting_for_route = !all_routed;
                    }
                }

                // The worker claims a direct marker immediately before
                // transport. Until then this singleton can resume after restart.
                all_routed && schedule_ok && !direct_singleton && !preserve_admission
            };

            log_first_holds(first_holds);
            if clear_marker {
                let _ = self.store.clear_wire_awaiting_daemon(mid);
                lock(&self.awaiting_daemon_state).remove(mid);
            }
        }
        read_error.map_or(Ok(()), Err)
    }
}

pub struct DaemonHandle {
    socket_path: PathBuf,
    listen_addr: Option<String>,
    shutdown: Arc<AtomicBool>,
    join_handle: Option<std::thread::JoinHandle<()>>,
    poll_join_handle: Option<std::thread::JoinHandle<()>>,
    #[cfg(feature = "wire-test-isolation")]
    _tcp_fixture: Option<crate::test_isolation::TcpFixture>,
    #[cfg(feature = "wire-test-isolation")]
    _unix_fixture: Option<crate::test_isolation::UnixFixture>,
}

impl DaemonHandle {
    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    pub fn listen_addr(&self) -> Option<&str> {
        self.listen_addr.as_deref()
    }

    pub fn stop(&mut self) {
        self.shutdown.store(true, Ordering::SeqCst);
        #[cfg(feature = "wire-test-isolation")]
        let unix_safe = crate::test_isolation::ensure_socket(&self.socket_path).is_ok();
        #[cfg(not(feature = "wire-test-isolation"))]
        let unix_safe = true;
        if unix_safe {
            let _ = UnixStream::connect(&self.socket_path);
        }
        if let Some(ref addr) = self.listen_addr {
            #[cfg(feature = "wire-test-isolation")]
            let tcp_safe = addr
                .parse()
                .ok()
                .is_some_and(|address| crate::test_isolation::ensure_tcp(&address).is_ok());
            #[cfg(not(feature = "wire-test-isolation"))]
            let tcp_safe = true;
            if tcp_safe {
                #[cfg(feature = "wire-test-isolation")]
                if crate::test_isolation::is_enabled() {
                    if let Ok(address) = addr.parse::<std::net::SocketAddr>() {
                        let _ = TcpStream::connect(address);
                    }
                } else {
                    let _ = TcpStream::connect(addr);
                }
                #[cfg(not(feature = "wire-test-isolation"))]
                let _ = TcpStream::connect(addr);
            }
        }
        if let Some(h) = self.join_handle.take() {
            let _ = h.join();
        }
        if let Some(h) = self.poll_join_handle.take() {
            let _ = h.join();
        }
        let _ = fs::remove_file(&self.socket_path);
    }
}

impl Drop for DaemonHandle {
    fn drop(&mut self) {
        self.stop();
    }
}

fn handle_local_connection<S>(stream: UnixStream, inner: &Arc<DaemonInner<S>>)
where
    S: MessageStore + AgentRegistry + StateStore + Send + Sync + 'static,
{
    // A listener in non-blocking mode can hand out non-blocking streams
    // (BSD and macOS do); the reads below expect blocking ones.
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_read_timeout(Some(DEFAULT_LOCAL_RPC_TIMEOUT));
    let _ = stream.set_write_timeout(Some(DEFAULT_LOCAL_RPC_TIMEOUT));
    let peer_cred = extract_peer_cred(&stream);
    let Ok(mut writer) = stream.try_clone() else {
        return;
    };
    let mut reader = BufReader::new(stream).take(MAX_LOCAL_REQUEST_BYTES);
    let mut line = String::new();
    if reader.read_line(&mut line).unwrap_or(0) == 0 {
        return;
    };
    if !line.ends_with('\n') && line.len() as u64 >= MAX_LOCAL_REQUEST_BYTES {
        let err = LocalResponse::Error {
            message: format!("request line exceeds {MAX_LOCAL_REQUEST_BYTES} bytes"),
        };
        let _ = writeln!(writer, "{}", serde_json::to_string(&err).unwrap());
        return;
    }
    let req: LocalRequest = match serde_json::from_str(&line) {
        Ok(r) => r,
        Err(e) => {
            let err = LocalResponse::Error {
                message: format!("invalid request JSON: {e}"),
            };
            let _ = writeln!(writer, "{}", serde_json::to_string(&err).unwrap());
            return;
        }
    };
    let (resp, sub_rx) = inner.handle_local_request_with_peer(req, peer_cred);
    let response = if matches!(resp, LocalResponse::Status(_)) {
        serde_json::to_string(&LocalStatusResponse {
            response: resp,
            recipient_backlog_supported: true,
        })
    } else {
        serde_json::to_string(&resp)
    };
    if writeln!(writer, "{}", response.unwrap()).is_err() {
        return;
    }
    let _ = writer.flush();

    if let Some(rx) = sub_rx {
        while !inner.shutdown.load(Ordering::SeqCst) {
            match rx.recv_timeout(Duration::from_millis(100)) {
                Ok(ev) => {
                    if writeln!(writer, "{}", serde_json::to_string(&ev).unwrap()).is_err() {
                        break;
                    }
                    let _ = writer.flush();
                }
                Err(mpsc::RecvTimeoutError::Timeout) => continue,
                Err(mpsc::RecvTimeoutError::Disconnected) => break,
            }
        }
    }
}

pub fn spawn_daemon<S>(store: Arc<S>, config: DaemonConfig) -> io::Result<DaemonHandle>
where
    S: MessageStore + AgentRegistry + StateStore + Send + Sync + 'static,
{
    spawn_daemon_inner(store, config, None)
}

/// Serve workspace route registration using the daemon's actual registry handle.
pub fn spawn_workspace_daemon(
    store: Arc<AnyStore>,
    config: DaemonConfig,
) -> io::Result<DaemonHandle> {
    spawn_daemon_inner(Arc::clone(&store), config, Some(store))
}

fn spawn_daemon_inner<S>(
    store: Arc<S>,
    mut config: DaemonConfig,
    workspace_registry: Option<Arc<AnyStore>>,
) -> io::Result<DaemonHandle>
where
    S: MessageStore + AgentRegistry + StateStore + Send + Sync + 'static,
{
    #[cfg(feature = "wire-test-isolation")]
    crate::test_isolation::ensure_fixture(&config.socket_path)?;
    if config.psk.is_empty() && (config.listen_addr.is_some() || !config.peers.is_empty()) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "a daemon that listens for or dials peers needs a non-empty pre-shared key",
        ));
    }
    if let Some(parent) = config.socket_path.parent() {
        fs::create_dir_all(parent)?;
    }
    if let Ok(meta) = fs::symlink_metadata(&config.socket_path) {
        use std::os::unix::fs::FileTypeExt;
        if !meta.file_type().is_socket() {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                format!(
                    "{} exists and is not a socket; refusing to remove it",
                    config.socket_path.display()
                ),
            ));
        }
    }
    if config.socket_path.exists() {
        // Connect-only liveness probe: it sends no request, so its short read/write timeout never applies.
        if LocalClient::connect(&config.socket_path, Duration::from_millis(50)).is_ok() {
            return Err(io::Error::new(
                io::ErrorKind::AddrInUse,
                format!(
                    "fl-wire daemon is already listening at {}",
                    config.socket_path.display()
                ),
            ));
        }
        let _ = fs::remove_file(&config.socket_path);
    }

    let unix_listener = UnixListener::bind(&config.socket_path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&config.socket_path, fs::Permissions::from_mode(0o600))?;
    }
    unix_listener.set_nonblocking(true)?;
    #[cfg(feature = "wire-test-isolation")]
    let unix_fixture = if crate::test_isolation::is_enabled() {
        Some(crate::test_isolation::register_unix_socket(
            &config.socket_path,
        )?)
    } else {
        None
    };

    let tcp_listener = if let Some(ref bind_addr) = config.listen_addr {
        #[cfg(feature = "wire-test-isolation")]
        if crate::test_isolation::is_enabled()
            && bind_addr != "127.0.0.1:0"
            && bind_addr != "[::1]:0"
        {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "wire tests must bind a fresh loopback TCP fixture",
            ));
        }
        let l = TcpListener::bind(bind_addr)?;
        let actual = l.local_addr()?.to_string();
        config.listen_addr = Some(actual);
        l.set_nonblocking(true)?;
        Some(l)
    } else {
        None
    };

    #[cfg(feature = "wire-test-isolation")]
    let tcp_fixture = if crate::test_isolation::is_enabled() {
        tcp_listener
            .as_ref()
            .map(crate::test_isolation::register_tcp_listener)
            .transpose()?
    } else {
        None
    };
    let initial_routes = RouteTable::load(config.routes_path.as_deref());
    let startup_guard_ack_revision = AtomicU64::new(0);
    let startup_snapshot = StartupGuardSnapshot::read(store.as_ref(), &startup_guard_ack_revision);
    let initial_pending = startup_snapshot
        .as_ref()
        .map(|snapshot| seed_pending_map_from_items(&snapshot.unread))
        .unwrap_or_default();
    let inner = Arc::new(DaemonInner {
        store,
        workspace_registry,
        hosted_lookup: hosted_reference::<S>,
        hosted_codex_lookup: hosted_codex_assistant_binding::<S>,
        hosted_codex_delivery_lookup: hosted_codex_delivery_binding::<S>,
        lookup_native_control_hold: hosted_native_control_pending,
        attach_recovery_excerpts: crate::hosted_recovery_notice::attach_to_local_inbox,
        recovery_host_lookup: recovery_host_session::<S>,
        fence_recovery_policy: FenceRecoveryPolicy::from_env(),
        fence_recoveries: Mutex::new(BTreeMap::new()),
        #[cfg(test)]
        fence_recovery_probe_hook: Mutex::new(None),
        config: config.clone(),
        routes: Mutex::new(initial_routes.clone()),
        routes_disk: Mutex::new(initial_routes),
        #[cfg(test)]
        deferred_legacy_routes_path: None,
        enqueue_gate: Mutex::new(()),
        #[cfg(test)]
        before_worker_receipt_write: Mutex::new(None),
        #[cfg(test)]
        after_wire_accept: Mutex::new(None),
        #[cfg(test)]
        before_direct_route_admission: Mutex::new(None),
        dispatch_queues: Mutex::new(BTreeMap::new()),
        startup_queue_guards_known: AtomicBool::new(false),
        startup_guard_ack_revision,
        overflow_recipients: Mutex::new(BTreeSet::new()),
        overflow_capacity_exhausted: AtomicBool::new(false),
        dispatch_diagnostics: Mutex::new(new_dispatch_diagnostics()),
        fence_routes: Mutex::new(BTreeMap::new()),
        pending_by_recipient: Mutex::new(initial_pending),
        awaiting_daemon_state: Mutex::new(BTreeMap::new()),
        awaiting_daemon_drain: Mutex::new(()),
        composer_occupied_reprobes: Mutex::new(BTreeMap::new()),
        #[cfg(test)]
        composer_probe_hook: Mutex::new(None),
        #[cfg(test)]
        no_route_hook: Mutex::new(None),
        #[cfg(test)]
        empty_exit_hook: Mutex::new(None),
        #[cfg(test)]
        fail_next_worker_spawn: AtomicBool::new(false),
        #[cfg(test)]
        queue_limit_override: AtomicUsize::new(MAX_QUEUED_PER_RECIPIENT),
        #[cfg(test)]
        registration_locked_hook: Mutex::new(None),
        #[cfg(test)]
        registration_probe_hook: Mutex::new(None),
        peers: Mutex::new(BTreeMap::new()),
        peer_sync_cursors: Mutex::new(BTreeMap::new()),
        subscribers: Mutex::new(Vec::new()),
        next_peer_id: Mutex::new(0),
        inbound_peers: AtomicUsize::new(0),
        shutdown: AtomicBool::new(false),
    });

    warn(
        "startup: pre-restart pending messages remain readable in the inbox; delivery may be unconfirmed",
    );
    if let Ok(snapshot) = &startup_snapshot
        && inner.initialize_dispatch_inventory(Some(snapshot))
    {
        inner.wake_capacity_waiters();
    } else {
        warn("startup: dispatch paused until the Store can verify all Codex queue guards");
    }

    // Spawn outbound peer loops
    for peer_url in config.peers.clone() {
        let inner_peer = Arc::clone(&inner);
        std::thread::spawn(move || {
            let mut backoff = Duration::from_millis(100);
            while !inner_peer.shutdown.load(Ordering::SeqCst) {
                if let Ok(ws) = WsStream::connect(&peer_url, Duration::from_secs(2)) {
                    backoff = Duration::from_millis(100);
                    let _ = inner_peer.handle_peer_connection(ws);
                }
                if inner_peer.shutdown.load(Ordering::SeqCst) {
                    break;
                }
                std::thread::sleep(backoff);
                backoff = (backoff * 2).min(Duration::from_secs(5));
            }
        });
    }

    let shutdown_flag = Arc::new(AtomicBool::new(false));
    let shutdown_poll = Arc::clone(&shutdown_flag);
    let inner_poll = Arc::clone(&inner);
    let poll_join_handle = std::thread::Builder::new()
        .name("fl-wire-awaiting-poll".into())
        .spawn(move || {
            let mut last_poll = Instant::now();
            while !shutdown_poll.load(Ordering::SeqCst)
                && !inner_poll.shutdown.load(Ordering::SeqCst)
            {
                if last_poll.elapsed() >= AWAITING_DAEMON_POLL_INTERVAL {
                    last_poll = Instant::now();
                    let has_hosted_waiters = lock(&inner_poll.dispatch_queues)
                        .values()
                        .any(|queue| queue.waiting_for_hosted_registration);
                    if has_hosted_waiters {
                        let _ = inner_poll.refresh_routes_and_wake_hosted();
                    }
                    inner_poll.drain_awaiting_daemon_messages(false);
                    let now = now_at();
                    inner_poll.poll_composer_occupied_holds(now.clone());
                    inner_poll.poll_retained_fences(now);
                } else {
                    std::thread::sleep(Duration::from_millis(10));
                }
            }
        })?;

    let shutdown_clone = Arc::clone(&shutdown_flag);
    let inner_main = Arc::clone(&inner);

    let join_handle = std::thread::spawn(move || {
        while !shutdown_clone.load(Ordering::SeqCst) && !inner_main.shutdown.load(Ordering::SeqCst)
        {
            let mut did_work = false;

            if let Ok((stream, _)) = unix_listener.accept() {
                did_work = true;
                let inner_conn = Arc::clone(&inner_main);
                std::thread::spawn(move || handle_local_connection(stream, &inner_conn));
            }

            if let Some(ref tcp) = tcp_listener
                && let Ok((stream, _)) = tcp.accept()
            {
                did_work = true;
                let inner_ws = Arc::clone(&inner_main);
                let _ = stream.set_nonblocking(false);
                std::thread::spawn(move || {
                    // Every inbound connection costs a thread before it has proved it holds
                    // the PSK, so the number open at once is capped.
                    let Some(_slot) =
                        SlotGuard::try_claim(&inner_ws.inbound_peers, MAX_INBOUND_PEER_CONNECTIONS)
                    else {
                        return;
                    };
                    if let Ok(ws) = WsStream::accept(stream, Duration::from_secs(5)) {
                        let _ = inner_ws.handle_peer_connection(ws);
                    }
                });
            }

            if !did_work {
                std::thread::sleep(Duration::from_millis(10));
            }
        }
        inner_main.shutdown.store(true, Ordering::SeqCst);
    });

    Ok(DaemonHandle {
        socket_path: config.socket_path,
        listen_addr: config.listen_addr,
        shutdown: shutdown_flag,
        join_handle: Some(join_handle),
        poll_join_handle: Some(poll_join_handle),
        #[cfg(feature = "wire-test-isolation")]
        _tcp_fixture: tcp_fixture,
        #[cfg(feature = "wire-test-isolation")]
        _unix_fixture: unix_fixture,
    })
}

#[cfg(test)]
mod tests {
    use fl_store::registry_authority::RegistryAuthorityError;

    use super::*;
    use crate::peer::handshake_peer;
    use fl_core::ferrowire::{MessageKind, MessageUrgency, WireAddress};
    use fl_store::RedbStore;
    use tempfile::TempDir;

    thread_local! {
        pub(super) static TRANSPORT_PANIC: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
        pub(super) static TRANSPORT_RESULT: std::cell::RefCell<Option<Result<(), String>>> = const { std::cell::RefCell::new(None) };
        pub(super) static TRANSPORT_CALLS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
        pub(super) static ENTROPY_FAILURE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
        pub(super) static ENTROPY_ATTEMPTS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
        /// The warning lines `warn` wrote on this thread.
        pub(super) static WARNINGS: std::cell::RefCell<Vec<String>> =
            const { std::cell::RefCell::new(Vec::new()) };
    }

    fn take_warnings() -> Vec<String> {
        WARNINGS.with(|w| std::mem::take(&mut *w.borrow_mut()))
    }

    fn send_args(subject: &str, body: &str, ms: u64) -> SendWireArgs {
        SendWireArgs {
            id: None,
            sender_id: None,
            sender_name: "synthetic-sender".into(),
            sender_host: Some("node-a".into()),
            to: WireAddress::AgentName("synthetic-recipient".into()),
            kind: MessageKind::Mail,
            urgency: MessageUrgency::Normal,
            durable: true,
            subject: subject.into(),
            body: body.into(),
            reply_to: None,
            thread_id: None,
            deadline_at: None,
            at: At::from_unix_millis(ms),
        }
    }

    /// A daemon core over a fresh store (no sockets), one "sender" peer and one "observer" peer
    /// whose channel shows what the daemon forwards.
    struct Rig {
        _tmp: TempDir,
        inner: Arc<DaemonInner<RedbStore>>,
        sender: u64,
        observed: Receiver<PeerFrame>,
        source: RedbStore,
    }

    #[test]
    fn workspace_registration_remains_fenced_after_local_client_disconnects() {
        let tmp = tempfile::tempdir().unwrap();
        let store = Arc::new(fl_store::open_store(&tmp.path().join("registry.fls")).unwrap());
        let mut inner = rig_inner(&tmp, Arc::clone(&store), hosted_reference, |_, _, _| {});
        Arc::get_mut(&mut inner).unwrap().workspace_registry = Some(Arc::clone(&store));
        let route = VendorRoute::Webhook {
            socket_path: tmp.path().join("recipient.sock"),
        };
        let caller_guard = RegistryAuthorityGuard::acquire(&store, false).unwrap();
        let request = LocalRequest::RegisterWorkspaceRoute {
            registry: caller_guard.identity().clone(),
            expected_agent: None,
            registration: WorkspaceRouteRegistration {
                persona: "leslie".into(),
                route: route.clone(),
                explicit: true,
                replace: false,
                hosted_id: None,
                hydration_generation: None,
                hosted_session_verified: false,
                unverified_process: false,
            },
        };
        let (entered, inside) = mpsc::channel();
        let (resume, blocked) = mpsc::channel();
        *lock(&inner.registration_locked_hook) = Some((entered, blocked));
        let (server, mut client) = UnixStream::pair().unwrap();
        std::thread::scope(|scope| {
            let service = scope.spawn(|| handle_local_connection(server, &inner));
            writeln!(client, "{}", serde_json::to_string(&request).unwrap()).unwrap();
            inside.recv_timeout(Duration::from_secs(5)).unwrap();
            drop(client);
            drop(caller_guard);
            // No CLI guard survives the disconnection. The actual socket handler must
            // hold its own until it finishes publishing and releases the assignment fence.
            assert!(matches!(
                RegistryAuthorityGuard::acquire(&store, true),
                Err(RegistryAuthorityError::Busy)
            ));
            resume.send(()).unwrap();
            service.join().unwrap();
        });
        let persisted = RouteTable::load(inner.config.routes_path.as_deref());
        assert_eq!(persisted.get("leslie").unwrap().route, route);
        assert!(RegistryAuthorityGuard::acquire(&store, true).is_ok());
    }

    #[test]
    fn legacy_workspace_registration_holds_the_recast_fence_through_publication() {
        let tmp = tempfile::tempdir().unwrap();
        let store = Arc::new(fl_store::open_store(&tmp.path().join("registry.fls")).unwrap());
        let mut inner = rig_inner(&tmp, Arc::clone(&store), hosted_reference, |_, _, _| {});
        Arc::get_mut(&mut inner).unwrap().workspace_registry = Some(Arc::clone(&store));
        let route = VendorRoute::Webhook {
            socket_path: tmp.path().join("recipient.sock"),
        };
        let request = LocalRequest::register("leslie", route.clone(), true);
        let (entered, inside) = mpsc::channel();
        let (resume, blocked) = mpsc::channel();
        *lock(&inner.registration_locked_hook) = Some((entered, blocked));
        std::thread::scope(|scope| {
            let service = scope.spawn(|| inner.handle_local_request(request).0);
            inside.recv_timeout(Duration::from_secs(5)).unwrap();
            let owner_attempt = RegistryAuthorityGuard::acquire(&store, true);
            resume.send(()).unwrap();
            assert!(matches!(owner_attempt, Err(RegistryAuthorityError::Busy)));
            assert!(matches!(
                service.join().unwrap(),
                LocalResponse::RouteRegistered
            ));
        });
        let persisted = RouteTable::load(inner.config.routes_path.as_deref());
        assert_eq!(persisted.get("leslie").unwrap().route, route);
        assert!(RegistryAuthorityGuard::acquire(&store, true).is_ok());
    }

    fn workspace_supervisor_route_rig(
        tmp: &tempfile::TempDir,
    ) -> (Arc<DaemonInner<AnyStore>>, VendorRoute) {
        use fl_core::agent::RegisterAgentArgs;

        let store = Arc::new(fl_store::open_store(&tmp.path().join("registry.fls")).unwrap());
        store
            .register_agent(RegisterAgentArgs {
                display_name: "Leslie".into(),
                email: None,
                project: "sample".into(),
                role: AgentRole::Lead,
                extra_areas: vec![],
                create_area: true,
                replace: false,
                at: At::from_unix_millis(1),
                by: "owner".into(),
            })
            .unwrap();
        let mut inner = rig_inner(tmp, Arc::clone(&store), hosted_reference, |_, _, _| {});
        Arc::get_mut(&mut inner).unwrap().workspace_registry = Some(store);
        let route = VendorRoute::Codex {
            thread_id: "current-native-thread".into(),
            cwd: Some(tmp.path().to_path_buf()),
        };
        (inner, route)
    }

    #[test]
    fn legacy_workspace_registration_cannot_create_a_supervisor_route() {
        let tmp = tempfile::tempdir().unwrap();
        let (inner, route) = workspace_supervisor_route_rig(&tmp);
        let response = inner
            .handle_local_request(LocalRequest::register("leslie", route, true))
            .0;
        assert!(matches!(response, LocalResponse::Error { message }
            if message.contains("verified hosted assignment")));
        assert!(lock(&inner.routes).get("leslie").is_none());
        assert!(!inner.config.routes_path.as_deref().unwrap().exists());
    }

    #[test]
    fn legacy_workspace_registration_keeps_only_an_installed_supervisor_route() {
        let tmp = tempfile::tempdir().unwrap();
        let (inner, route) = workspace_supervisor_route_rig(&tmp);
        let request =
            |persona: &str, route: VendorRoute| LocalRequest::register(persona, route, true);
        let path = inner.config.routes_path.as_deref().unwrap();
        {
            let mut routes = lock(&inner.routes);
            routes.upsert_explicit("leslie", route.clone(), At::from_unix_millis(100));
            routes.save(Some(path)).unwrap();
        }
        let before = std::fs::read(path).unwrap();
        let stale_route = VendorRoute::Codex {
            thread_id: "retired-native-thread".into(),
            cwd: Some(tmp.path().to_path_buf()),
        };
        assert!(matches!(
            inner.handle_local_request(request("leslie", stale_route)).0,
            LocalResponse::Error { message } if message.contains("verified hosted assignment")
        ));
        assert!(matches!(
            inner
                .handle_local_request(request("leslie", route.clone()))
                .0,
            LocalResponse::RouteRegistered
        ));
        assert!(matches!(
            inner.handle_local_request(request("alias", route)).0,
            LocalResponse::Error { message } if message.contains("supervisor")
        ));
        assert_eq!(std::fs::read(path).unwrap(), before);
        assert!(lock(&inner.routes).get("alias").is_none());
    }

    #[test]
    fn workspace_registration_rejects_registry_mismatch_and_stale_assignment() {
        use fl_core::agent::RegisterAgentArgs;

        let tmp = tempfile::tempdir().unwrap();
        let store = Arc::new(fl_store::open_store(&tmp.path().join("registry.fls")).unwrap());
        let different_store = fl_store::open_store(&tmp.path().join("different.fls")).unwrap();
        let mut inner = rig_inner(&tmp, Arc::clone(&store), hosted_reference, |_, _, _| {});
        let registration = WorkspaceRouteRegistration {
            persona: "leslie".into(),
            route: VendorRoute::Webhook {
                socket_path: tmp.path().join("recipient.sock"),
            },
            explicit: true,
            replace: false,
            hosted_id: None,
            hydration_generation: None,
            hosted_session_verified: false,
            unverified_process: false,
        };
        let request = |registry: &AnyStore| LocalRequest::RegisterWorkspaceRoute {
            registry: RegistryAuthorityGuard::acquire(registry, false)
                .unwrap()
                .identity()
                .clone(),
            expected_agent: None,
            registration: registration.clone(),
        };
        let response = inner.handle_local_request(request(&store)).0;
        assert!(matches!(response, LocalResponse::Error { message }
            if message.contains("requires a Wire daemon bound to the workspace registry")));

        Arc::get_mut(&mut inner).unwrap().workspace_registry = Some(Arc::clone(&store));
        let response = inner.handle_local_request(request(&different_store)).0;
        assert!(matches!(response, LocalResponse::Error { message }
            if message.contains("bound to a different workspace registry")));

        let stale = request(&store);
        let owner = RegistryAuthorityGuard::acquire(&store, true).unwrap();
        store
            .register_agent(RegisterAgentArgs {
                display_name: "Leslie".into(),
                email: None,
                project: "ferroloop".into(),
                role: AgentRole::Director,
                extra_areas: vec![],
                create_area: true,
                replace: false,
                at: now_at(),
                by: "owner".into(),
            })
            .unwrap();
        let response = inner.handle_local_request(stale.clone()).0;
        assert!(matches!(response, LocalResponse::Error { message }
            if message.contains("operation is in progress")));
        drop(owner);
        let response = inner.handle_local_request(stale).0;
        assert!(matches!(response, LocalResponse::Error { message }
            if message.contains("workspace registry assignment for `leslie` changed")));
        assert!(lock(&inner.routes).get("leslie").is_none());
    }

    pub(super) fn rig_inner<S>(
        tmp: &TempDir,
        store: Arc<S>,
        hosted_lookup: HostedLookup<S>,
        attach_recovery_excerpts: fn(&S, &WireFilter, &mut [WireInboxItem]),
    ) -> Arc<DaemonInner<S>> {
        let initial_routes = RouteTable::load(Some(&tmp.path().join("routes-b.json")));
        Arc::new(DaemonInner {
            store,
            workspace_registry: None,
            hosted_lookup,
            hosted_codex_lookup: |_, _| Ok(None),
            hosted_codex_delivery_lookup: |_, _| Ok((None, None)),
            lookup_native_control_hold: |_, _| Ok(false),
            attach_recovery_excerpts,
            recovery_host_lookup: |_, _, _| Ok(None),
            fence_recovery_policy: FenceRecoveryPolicy::default(),
            fence_recoveries: Mutex::new(BTreeMap::new()),
            fence_recovery_probe_hook: Mutex::new(None),
            config: DaemonConfig {
                node_id: "node-b".into(),
                host: "host-b".into(),
                socket_path: tmp.path().join("b.sock"),
                routes_path: Some(tmp.path().join("routes-b.json")),
                home_override: Some(tmp.path().to_path_buf()),
                listen_addr: None,
                peers: vec![],
                psk: b"top-secret-psk".to_vec(),
            },
            // The table of this rig's own `routes_path`: `load(None)` would read the machine's
            // real route table (and panics under test, see `refuse_default_route_path`).
            routes: Mutex::new(initial_routes.clone()),
            routes_disk: Mutex::new(initial_routes),
            deferred_legacy_routes_path: None,
            enqueue_gate: Mutex::new(()),
            before_worker_receipt_write: Mutex::new(None),
            #[cfg(test)]
            after_wire_accept: Mutex::new(None),
            #[cfg(test)]
            before_direct_route_admission: Mutex::new(None),
            dispatch_queues: Mutex::new(BTreeMap::new()),
            startup_queue_guards_known: AtomicBool::new(true),
            startup_guard_ack_revision: AtomicU64::new(0),
            overflow_recipients: Mutex::new(BTreeSet::new()),
            overflow_capacity_exhausted: AtomicBool::new(false),
            dispatch_diagnostics: Mutex::new(new_dispatch_diagnostics()),
            fence_routes: Mutex::new(BTreeMap::new()),
            pending_by_recipient: Mutex::new(BTreeMap::new()),
            awaiting_daemon_state: Mutex::new(BTreeMap::new()),
            awaiting_daemon_drain: Mutex::new(()),
            composer_occupied_reprobes: Mutex::new(BTreeMap::new()),
            composer_probe_hook: Mutex::new(None),
            no_route_hook: Mutex::new(None),
            empty_exit_hook: Mutex::new(None),
            fail_next_worker_spawn: AtomicBool::new(false),
            queue_limit_override: AtomicUsize::new(MAX_QUEUED_PER_RECIPIENT),
            registration_locked_hook: Mutex::new(None),
            registration_probe_hook: Mutex::new(None),
            peers: Mutex::new(BTreeMap::new()),
            peer_sync_cursors: Mutex::new(BTreeMap::new()),
            subscribers: Mutex::new(Vec::new()),
            next_peer_id: Mutex::new(0),
            inbound_peers: AtomicUsize::new(0),
            shutdown: AtomicBool::new(false),
        })
    }

    fn rig() -> Rig {
        let tmp = TempDir::new().unwrap();
        let store = Arc::new(RedbStore::open(&tmp.path().join("dest.redb")).unwrap());
        let source = RedbStore::open(&tmp.path().join("src.redb")).unwrap();
        let mut inner = rig_inner(
            &tmp,
            store,
            hosted_reference::<RedbStore>,
            crate::hosted_recovery_notice::attach_to_local_inbox,
        );
        let test = Arc::get_mut(&mut inner).unwrap();
        test.hosted_codex_lookup = hosted_codex_assistant_binding;
        test.hosted_codex_delivery_lookup = hosted_codex_delivery_binding;
        let (tx, _unused) = mpsc::channel();
        let sender = inner.register_peer("peer-a".into(), tx, 0);
        let (tx, observed) = mpsc::channel();
        inner.register_peer("observer".into(), tx, 0);
        take_warnings();
        Rig {
            _tmp: tmp,
            inner,
            sender,
            observed,
            source,
        }
    }

    fn published_ids(rx: &Receiver<PeerFrame>) -> Vec<MessageId> {
        rx.try_iter()
            .filter_map(|f| match f {
                PeerFrame::Publish { message, .. } => Some(message.id),
                _ => None,
            })
            .collect()
    }

    use fl_core::{
        agent::{AgentRecord, AreaRecord, RegisterAgentArgs},
        ferrowire::ThreadId,
        ids::AgentId,
        store::StoreError,
    };

    #[derive(Clone, Copy, Default)]
    enum Fault {
        #[default]
        Forward,
        Error,
        Missing,
        Panic,
        LeaveReceiptPending,
    }

    type SnapshotHook = Mutex<Option<Box<dyn FnOnce() + Send>>>;

    struct FaultStore<S = RedbStore> {
        inner: S,
        gets: Mutex<VecDeque<Fault>>,
        reads: Mutex<VecDeque<Fault>>,
        writes: Mutex<VecDeque<Fault>>,
        after_receipt_write: Mutex<Option<Box<dyn FnOnce() + Send>>>,
        after_message_snapshot: Mutex<Option<Box<dyn FnOnce() + Send>>>,
        after_awaiting_snapshot: Mutex<Option<Box<dyn FnOnce() + Send>>>,
        after_inbox_snapshot: SnapshotHook,
        after_queue_guard_inventory: SnapshotHook,
        after_registry_snapshot: SnapshotHook,
        at_delivery_claim: SnapshotHook,
        before_delivery_runtime_lookup: Mutex<Option<Box<dyn FnOnce() + Send>>>,
        fail_delivery_admission_reads: AtomicBool,
        fail_runtime_reads: AtomicBool,
        fail_receipt_snapshot: AtomicBool,
        fail_next_unscoped_inbox_read: AtomicBool,
        fail_next_wire_import: AtomicBool,
        fail_next_agent_read: AtomicBool,
        fail_queue_guard_reads: AtomicBool,
        calls: Mutex<Vec<&'static str>>,
    }

    const SECRET_FAULT: &str = "ERROR_SECRET /private/token panic=PRIVATE_PAYLOAD";
    impl<S> FaultStore<S> {
        fn fault(&self, queue: &Mutex<VecDeque<Fault>>) -> Fault {
            lock(queue).pop_front().unwrap_or_default()
        }
    }
    impl<S: MessageStore> MessageStore for FaultStore<S> {
        fn wire_queue_guarded(&self, receipt: &DeliveryReceipt) -> Result<bool, StoreError> {
            if self.fail_queue_guard_reads.load(Ordering::SeqCst) {
                self.fail_runtime_reads.store(true, Ordering::SeqCst);
                return Err(StoreError::Backend(SECRET_FAULT.into()));
            }
            self.inner.wire_queue_guarded(receipt)
        }

        fn wire_queue_guarded_receipts(
            &self,
            receipts: &[DeliveryReceipt],
        ) -> Result<BTreeSet<(Iri, MessageId)>, StoreError> {
            if self.fail_queue_guard_reads.load(Ordering::SeqCst) {
                return Err(StoreError::Backend(SECRET_FAULT.into()));
            }
            let guarded = self.inner.wire_queue_guarded_receipts(receipts);
            let after_snapshot = lock(&self.after_queue_guard_inventory).take();
            if let Some(after_snapshot) = after_snapshot {
                after_snapshot();
            }
            guarded
        }

        fn arm_wire_queue_guard(
            &self,
            receipt: &DeliveryReceipt,
            allow_format_raise: bool,
        ) -> Result<fl_core::ferrowire::WireQueueGuardArm, StoreError> {
            self.inner.arm_wire_queue_guard(receipt, allow_format_raise)
        }

        fn clear_wire_queue_guard_after_no_spawn(
            &self,
            receipt: &DeliveryReceipt,
        ) -> Result<bool, StoreError> {
            self.inner.clear_wire_queue_guard_after_no_spawn(receipt)
        }

        fn update_wire_receipt_for_recipient_id(
            &self,
            message_id: &MessageId,
            recipient_id: &fl_core::iri::Iri,
            status: DeliveryStatus,
            increment_attempts: bool,
            at: At,
        ) -> Result<Option<DeliveryReceipt>, StoreError> {
            self.test_receipt_write(status, |status| {
                self.inner.update_wire_receipt_for_recipient_id(
                    message_id,
                    recipient_id,
                    status,
                    increment_attempts,
                    at,
                )
            })
        }
        fn send_wire(
            &self,
            args: SendWireArgs,
        ) -> Result<(WireMessage, Vec<DeliveryReceipt>), StoreError> {
            lock(&self.calls).push("send");
            self.inner.send_wire(args)
        }
        fn send_wire_awaiting_daemon(
            &self,
            args: SendWireArgs,
        ) -> Result<(WireMessage, Vec<DeliveryReceipt>), StoreError> {
            lock(&self.calls).push("send");
            self.inner.send_wire_awaiting_daemon(args)
        }
        fn send_wire_recover_hosted(
            &self,
            args: SendWireArgs,
            queued_at: At,
        ) -> Result<(WireMessage, Vec<DeliveryReceipt>), StoreError> {
            lock(&self.calls).push("send");
            self.inner.send_wire_recover_hosted(args, queued_at)
        }
        fn wire_guarded_delivery_messages(
            &self,
            messages: &[&MessageId],
        ) -> Result<BTreeSet<MessageId>, StoreError> {
            self.inner.wire_guarded_delivery_messages(messages)
        }
        fn wire_peer_inbox_only_messages(
            &self,
            messages: &[&MessageId],
        ) -> Result<BTreeSet<MessageId>, StoreError> {
            self.inner.wire_peer_inbox_only_messages(messages)
        }
        fn wire_unattempted_delivery_proofs(
            &self,
            messages: &[&MessageId],
        ) -> Result<Vec<DeliveryReceipt>, StoreError> {
            self.inner.wire_unattempted_delivery_proofs(messages)
        }
        fn claim_wire_delivery_with_guard(
            &self,
            receipt: &DeliveryReceipt,
            runtime: Option<&WireDeliveryRuntime>,
            guard: WireDeliveryClaimGuard,
        ) -> Result<WireDeliveryClaim, StoreError> {
            let at_claim = lock(&self.at_delivery_claim).take();
            if let Some(at_claim) = at_claim {
                at_claim();
            }
            self.inner
                .claim_wire_delivery_with_guard(receipt, runtime, guard)
        }
        fn mark_wire_awaiting_daemon(
            &self,
            message_id: &MessageId,
            queued_at: At,
        ) -> Result<(), StoreError> {
            self.inner.mark_wire_awaiting_daemon(message_id, queued_at)
        }

        fn list_wire_awaiting_daemon(&self) -> Result<Vec<(MessageId, At)>, StoreError> {
            self.inner.list_wire_awaiting_daemon()
        }
        fn list_wire_delivery_admissions(
            &self,
        ) -> Result<Vec<fl_core::ferrowire::WireDeliveryAdmission>, StoreError> {
            if self.fail_delivery_admission_reads.load(Ordering::SeqCst) {
                return Err(StoreError::Backend(SECRET_FAULT.into()));
            }
            let markers = self.inner.list_wire_delivery_admissions();
            let after_snapshot = lock(&self.after_awaiting_snapshot).take();
            if let Some(after_snapshot) = after_snapshot {
                after_snapshot();
            }
            markers
        }
        fn clear_wire_awaiting_daemon(&self, message_id: &MessageId) -> Result<(), StoreError> {
            self.inner.clear_wire_awaiting_daemon(message_id)
        }
        fn get_wire_message(&self, id: &MessageId) -> Result<Option<WireMessage>, StoreError> {
            lock(&self.calls).push("get");
            match self.fault(&self.gets) {
                Fault::Error => Err(StoreError::Backend(SECRET_FAULT.into())),
                Fault::Missing => Ok(None),
                Fault::Panic => panic!("{SECRET_FAULT}"),
                Fault::Forward => self.inner.get_wire_message(id),
                Fault::LeaveReceiptPending => unreachable!("receipt write fault"),
            }
        }
        fn list_wire_receipts(&self, id: &MessageId) -> Result<Vec<DeliveryReceipt>, StoreError> {
            lock(&self.calls).push("receipts");
            match self.fault(&self.reads) {
                Fault::Error => Err(StoreError::Backend(SECRET_FAULT.into())),
                Fault::Missing => Ok(Vec::new()),
                Fault::Panic => panic!("{SECRET_FAULT}"),
                Fault::Forward => self.inner.list_wire_receipts(id),
                Fault::LeaveReceiptPending => unreachable!("receipt write fault"),
            }
        }
        fn update_wire_receipt(
            &self,
            id: &MessageId,
            recipient: &str,
            status: DeliveryStatus,
            increment: bool,
            at: At,
        ) -> Result<Option<DeliveryReceipt>, StoreError> {
            self.test_receipt_write(status, |status| {
                self.inner
                    .update_wire_receipt(id, recipient, status, increment, at)
            })
        }
        fn list_wire_inbox(&self, filter: &WireFilter) -> Result<Vec<WireInboxItem>, StoreError> {
            lock(&self.calls).push("inbox");
            if filter.recipient.is_none()
                && self
                    .fail_next_unscoped_inbox_read
                    .swap(false, Ordering::SeqCst)
            {
                return Err(StoreError::Backend(SECRET_FAULT.into()));
            }
            let result = self.inner.list_wire_inbox(filter);
            let hook = lock(&self.after_inbox_snapshot).take();
            if let Some(hook) = hook {
                hook();
            }
            result
        }
        fn list_wire_thread(&self, id: &ThreadId) -> Result<Vec<WireMessage>, StoreError> {
            lock(&self.calls).push("thread");
            self.inner.list_wire_thread(id)
        }
        fn list_wire_replies(&self, id: &MessageId) -> Result<Vec<WireMessage>, StoreError> {
            lock(&self.calls).push("replies");
            self.inner.list_wire_replies(id)
        }
        fn wire_messages_after(&self, seq: u64) -> Result<Vec<(u64, WireMessage)>, StoreError> {
            lock(&self.calls).push("messages_after");
            let result = self.inner.wire_messages_after(seq);
            let hook = lock(&self.after_message_snapshot).take();
            if let Some(hook) = hook {
                hook();
            }
            result
        }
        fn wire_receipts_after(&self, seq: u64) -> Result<Vec<(u64, DeliveryReceipt)>, StoreError> {
            lock(&self.calls).push("receipts_after");
            self.inner.wire_receipts_after(seq)
        }
        fn wire_receipt_snapshot_after(&self, seq: u64) -> Result<WireReceiptSnapshot, StoreError> {
            lock(&self.calls).push("receipt_snapshot_after");
            if self.fail_receipt_snapshot.load(Ordering::SeqCst) {
                return Err(StoreError::Backend(SECRET_FAULT.into()));
            }
            self.inner.wire_receipt_snapshot_after(seq)
        }
        fn import_wire_batch(
            &self,
            messages: &[WireMessage],
            receipts: &[DeliveryReceipt],
        ) -> Result<WireImportReport, StoreError> {
            self.import_wire_batch_with_delivery(messages, receipts, None, &BTreeSet::new())
        }
        fn import_wire_batch_with_delivery(
            &self,
            messages: &[WireMessage],
            receipts: &[DeliveryReceipt],
            queued_at: Option<At>,
            proved: &BTreeSet<MessageId>,
        ) -> Result<WireImportReport, StoreError> {
            lock(&self.calls).push("import");
            if self.fail_next_wire_import.swap(false, Ordering::SeqCst) {
                return Err(StoreError::Backend(SECRET_FAULT.into()));
            }
            self.inner
                .import_wire_batch_with_delivery(messages, receipts, queued_at, proved)
        }
        fn prune_wire(&self, before: At) -> Result<usize, StoreError> {
            lock(&self.calls).push("prune");
            self.inner.prune_wire(before)
        }
    }
    impl<S: AgentRegistry> AgentRegistry for FaultStore<S> {
        fn upsert_area(&self, area: AreaRecord) -> Result<AreaRecord, StoreError> {
            self.inner.upsert_area(area)
        }
        fn get_area(&self, key: &str) -> Result<Option<AreaRecord>, StoreError> {
            self.inner.get_area(key)
        }
        fn list_areas(&self) -> Result<Vec<AreaRecord>, StoreError> {
            self.inner.list_areas()
        }
        fn delete_area(&self, key: &str, at: At, by: &str) -> Result<bool, StoreError> {
            self.inner.delete_area(key, at, by)
        }
        fn register_agent(&self, args: RegisterAgentArgs) -> Result<AgentRecord, StoreError> {
            self.inner.register_agent(args)
        }
        fn retire_agent(&self, id: &AgentId, at: At, by: &str) -> Result<AgentRecord, StoreError> {
            self.inner.retire_agent(id, at, by)
        }
        fn get_agent(&self, id: &AgentId) -> Result<Option<AgentRecord>, StoreError> {
            if self.fail_next_agent_read.swap(false, Ordering::SeqCst) {
                return Err(StoreError::Backend(SECRET_FAULT.into()));
            }
            self.inner.get_agent(id)
        }
        fn agent_by_name(&self, key: &str) -> Result<Option<AgentRecord>, StoreError> {
            self.inner.agent_by_name(key)
        }
        fn list_agents(
            &self,
            project: Option<&str>,
            retired: bool,
        ) -> Result<Vec<AgentRecord>, StoreError> {
            self.inner.list_agents(project, retired)
        }
        fn registry_events_after(&self, seq: u64) -> Result<Vec<(u64, RegistryEvent)>, StoreError> {
            let events = self.inner.registry_events_after(seq);
            let after_snapshot = lock(&self.after_registry_snapshot).take();
            if let Some(after_snapshot) = after_snapshot {
                after_snapshot();
            }
            events
        }
        fn import_registry_events(&self, events: &[RegistryEvent]) -> Result<(), StoreError> {
            self.inner.import_registry_events(events)
        }
    }

    impl<S> FaultStore<S> {
        fn test_receipt_write(
            &self,
            status: DeliveryStatus,
            write: impl FnOnce(DeliveryStatus) -> Result<Option<DeliveryReceipt>, StoreError>,
        ) -> Result<Option<DeliveryReceipt>, StoreError> {
            lock(&self.calls).push("update");
            let result = match self.fault(&self.writes) {
                Fault::Error => Err(StoreError::Backend(SECRET_FAULT.into())),
                Fault::Missing => Ok(None),
                Fault::Panic => panic!("{SECRET_FAULT}"),
                Fault::Forward => write(status),
                Fault::LeaveReceiptPending => write(DeliveryStatus::Pending),
            };
            let hook = lock(&self.after_receipt_write).take();
            if let Some(hook) = hook {
                hook();
            }
            result
        }
    }

    fn fault_rig() -> (TempDir, Arc<DaemonInner<FaultStore>>) {
        let tmp = TempDir::new().unwrap();
        let store = RedbStore::open(&tmp.path().join("fault.redb")).unwrap();
        let inner = fault_rig_with_store(&tmp, store);
        (tmp, inner)
    }

    fn fault_rig_with_store<S>(tmp: &TempDir, store: S) -> Arc<DaemonInner<FaultStore<S>>>
    where
        S: MessageStore + StateStore + AgentRegistry + Send + Sync + 'static,
    {
        let store = Arc::new(FaultStore {
            inner: store,
            gets: Mutex::new(VecDeque::new()),
            reads: Mutex::new(VecDeque::new()),
            writes: Mutex::new(VecDeque::new()),
            after_receipt_write: Mutex::new(None),
            after_message_snapshot: Mutex::new(None),
            after_awaiting_snapshot: Mutex::new(None),
            after_inbox_snapshot: Mutex::new(None),
            after_queue_guard_inventory: Mutex::new(None),
            after_registry_snapshot: Mutex::new(None),
            at_delivery_claim: Mutex::new(None),
            before_delivery_runtime_lookup: Mutex::new(None),
            fail_delivery_admission_reads: AtomicBool::new(false),
            fail_runtime_reads: AtomicBool::new(false),
            fail_receipt_snapshot: AtomicBool::new(false),
            fail_next_unscoped_inbox_read: AtomicBool::new(false),
            fail_next_wire_import: AtomicBool::new(false),
            fail_next_agent_read: AtomicBool::new(false),
            fail_queue_guard_reads: AtomicBool::new(false),
            calls: Mutex::new(Vec::new()),
        });
        let inner = rig_inner(
            tmp,
            store,
            |store: &FaultStore<S>, p, v, h, g| hosted_reference(&store.inner, p, v, h, g),
            |store, filter, items| {
                crate::hosted_recovery_notice::attach_to_local_inbox(&store.inner, filter, items);
            },
        );
        lock(&inner.routes).upsert_explicit(
            "held",
            VendorRoute::Codex {
                thread_id: "SESSION_SECRET".into(),
                cwd: Some("/CWD_SECRET".into()),
            },
            now_at(),
        );
        inner
    }

    fn run_fault_job(inner: &Arc<DaemonInner<FaultStore>>, recipient: &str) -> MessageId {
        let (msg, _) = inner
            .store
            .send_wire(mail(recipient, "BODY_SECRET"))
            .unwrap();
        lock(&inner.dispatch_queues).insert(
            recipient.into(),
            RecipientDispatchQueue {
                pending: VecDeque::from([QueuedDelivery::new(
                    msg.id.clone(),
                    At::from_unix_millis(1),
                )]),
                worker_active: true,
                ..Default::default()
            },
        );
        Arc::clone(inner).run_recipient_queue(recipient.into());
        msg.id
    }

    pub(super) fn has_test_transport() -> bool {
        TRANSPORT_RESULT.with(|cell| cell.borrow().is_some())
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn dispatch_with_test_transport<S: MessageStore>(
        check_assignment: Option<&crate::dispatcher::RecipientAssignmentGate<'_>>,
        store: &S,
        routes: &mut RouteTable,
        home: Option<&Path>,
        msg: &WireMessage,
        now: At,
        recipient: &str,
        report: &mut DispatchReport,
        write_receipt: Option<&crate::dispatcher::DispatchReceiptWriter<'_>>,
        admit_direct: Option<&crate::dispatcher::DirectRouteAdmission<'_>>,
        lookup_control_hold: &crate::dispatcher::NativeControlLookup<'_>,
    ) -> (Vec<DeliveryReceipt>, Option<bool>) {
        if TRANSPORT_RESULT.with(|cell| cell.borrow().is_some()) {
            crate::dispatcher::dispatch_message_for_recipient_with_test_dispatch(
                check_assignment,
                store,
                routes,
                home,
                msg,
                now,
                recipient,
                report,
                write_receipt,
                admit_direct,
                |_, _| {
                    TRANSPORT_CALLS.with(|n| n.set(n.get() + 1));
                    TRANSPORT_PANIC.with(|flag| {
                        if flag.get() {
                            panic!("{SECRET_FAULT}");
                        }
                    });
                    TRANSPORT_RESULT.with(|cell| cell.borrow().as_ref().unwrap().clone())
                },
            )
        } else {
            dispatch_message_for_recipient_with_report(
                check_assignment,
                store,
                routes,
                home,
                msg,
                now,
                recipient,
                report,
                write_receipt,
                admit_direct,
                lookup_control_hold,
            )
        }
    }

    fn with_transport<T>(outcome: Result<(), String>, f: impl FnOnce() -> T) -> T {
        TRANSPORT_RESULT.with(|cell| *cell.borrow_mut() = Some(outcome));
        TRANSPORT_CALLS.with(|n| n.set(0));
        let out = f();
        TRANSPORT_RESULT.with(|cell| *cell.borrow_mut() = None);
        out
    }

    pub(super) fn assert_no_ordinary_transport<T>(f: impl FnOnce() -> T) -> T {
        with_transport(Err("unexpected ordinary transport".into()), || {
            let result = f();
            assert_eq!(TRANSPORT_CALLS.with(std::cell::Cell::get), 0);
            result
        })
    }

    fn check_fault(
        gets: &[Fault],
        reads: &[Fault],
        writes: &[Fault],
        stages: &[FailureStage],
        calls: u64,
        store_calls: &[&str],
    ) {
        let (_tmp, inner) = fault_rig();
        lock(&inner.store.gets).extend(gets);
        lock(&inner.store.reads).extend(reads);
        lock(&inner.store.writes).extend(writes);
        with_transport(Ok(()), || {
            run_fault_job(&inner, "held");
            let snapshot = inner.diagnostics_snapshot();
            assert_eq!(snapshot.records.len(), 1);
            let row = &snapshot.records[0];
            assert_eq!(row.failure_stages, stages);
            assert_eq!(row.route_dispatch_calls, calls);
            assert_eq!(*lock(&inner.store.calls), store_calls);
            assert_eq!(row.first_reason, failure_reason(stages[0]));
            assert_eq!(row.decisive_reason, failure_reason(*stages.last().unwrap()));
            assert_eq!(row.phase, SuppressionPhase::RetainedFence);
            assert!(lock(&inner.overflow_recipients).contains("held"));
            assert!(!serde_json::to_string(row).unwrap().contains("SECRET"));
            assert!(!take_warnings().iter().any(|line| line.contains("SECRET")));
        });
    }

    #[test]
    fn diagnostics_message_lookup_missing() {
        check_fault(
            &[Fault::Missing],
            &[],
            &[],
            &[FailureStage::MessageLookupMissing],
            0,
            &["send", "get"],
        );
    }
    #[test]
    fn diagnostics_message_lookup_error() {
        check_fault(
            &[Fault::Error],
            &[],
            &[],
            &[FailureStage::MessageLookupError],
            0,
            &["send", "get"],
        );
    }
    #[test]
    fn diagnostics_initial_receipt_read_error() {
        check_fault(
            &[],
            &[Fault::Error],
            &[],
            &[
                FailureStage::InitialReceiptReadError,
                FailureStage::UnresolvedReceiptStatus,
            ],
            0,
            &["send", "get", "receipts", "receipts"],
        );
    }
    #[test]
    fn diagnostics_receipt_write_error_preserves_successful_call() {
        check_fault(
            &[],
            &[],
            &[Fault::Error],
            &[
                FailureStage::ReceiptWriteError,
                FailureStage::UnresolvedReceiptStatus,
            ],
            1,
            &["send", "get", "receipts", "update", "receipts"],
        );
    }
    #[test]
    fn diagnostics_receipt_write_missing_is_distinct() {
        check_fault(
            &[],
            &[],
            &[Fault::Missing],
            &[
                FailureStage::ReceiptWriteMissing,
                FailureStage::UnresolvedReceiptStatus,
            ],
            1,
            &["send", "get", "receipts", "update", "receipts"],
        );
    }
    #[test]
    fn diagnostics_final_receipt_read_error() {
        check_fault(
            &[],
            &[Fault::Forward, Fault::Error],
            &[],
            &[FailureStage::FinalReceiptReadError],
            1,
            &["send", "get", "receipts", "update", "receipts"],
        );
    }
    #[test]
    fn diagnostics_final_receipt_read_missing() {
        check_fault(
            &[],
            &[Fault::Forward, Fault::Missing],
            &[],
            &[FailureStage::FinalReceiptReadMissing],
            1,
            &["send", "get", "receipts", "update", "receipts"],
        );
    }
    #[test]
    fn diagnostics_worker_panic_preserves_report() {
        check_fault(
            &[],
            &[],
            &[Fault::Panic],
            &[FailureStage::WorkerPanic],
            1,
            &["send", "get", "receipts", "update"],
        );
    }
    #[test]
    fn diagnostics_transport_panic_keeps_unknown_started_call() {
        let (_tmp, inner) = fault_rig();
        with_transport(Ok(()), || {
            TRANSPORT_PANIC.with(|flag| flag.set(true));
            run_fault_job(&inner, "held");
            TRANSPORT_PANIC.with(|flag| flag.set(false));
            let row = inner.diagnostics_snapshot().records.remove(0);
            assert_eq!(row.failure_stages, vec![FailureStage::WorkerPanic]);
            assert_eq!(row.route_dispatch_calls, 1);
            assert_eq!(
                row.route_observations[0].outcome,
                crate::dispatch_diagnostics::DispatchCallOutcome::Unknown
            );
            assert_eq!(
                inner
                    .store
                    .inner
                    .list_wire_inbox(&WireFilter {
                        recipient: Some("held".into()),
                        ..WireFilter::default()
                    })
                    .unwrap()[0]
                    .receipt
                    .attempts,
                0
            );
        });
    }

    #[test]
    fn diagnostics_panic_appends_to_prior_failure() {
        let (_tmp, inner) = fault_rig();
        lock(&inner.store.writes).push_back(Fault::Panic);
        with_transport(Err(SECRET_FAULT.into()), || {
            run_fault_job(&inner, "held");
            let row = inner.diagnostics_snapshot().records.remove(0);
            assert_eq!(
                row.failure_stages,
                vec![FailureStage::TransportError, FailureStage::WorkerPanic]
            );
            assert_eq!(row.first_reason, FenceReason::TransportError);
            assert_eq!(row.decisive_reason, FenceReason::WorkerPanic);
        });
    }

    #[test]
    fn diagnostics_nested_schedule_defers_first_hold_log() {
        let rig = rig();
        rig.inner
            .fail_next_worker_spawn
            .store(true, Ordering::SeqCst);
        let (message, receipts) = rig
            .inner
            .store
            .send_wire(mail("held", "BODY_SECRET"))
            .unwrap();
        let gate = lock(&rig.inner.enqueue_gate);
        let mut first_holds = Vec::new();
        assert!(
            rig.inner
                .schedule_dispatch(&message, &receipts, now_at(), &mut first_holds)
                .is_err()
        );
        assert_eq!(first_holds.len(), 1);
        assert!(
            take_warnings()
                .iter()
                .all(|line| !line.starts_with("dispatch hold:"))
        );
        drop(gate);
        assert!(rig.inner.enqueue_gate.try_lock().is_ok());
        assert!(rig.inner.dispatch_queues.try_lock().is_ok());
        assert!(rig.inner.overflow_recipients.try_lock().is_ok());
        assert!(rig.inner.dispatch_diagnostics.try_lock().is_ok());
        log_first_holds(first_holds);
        let warnings = take_warnings();
        assert_eq!(warnings.len(), 1);
        assert!(warnings[0].starts_with("dispatch hold:"));
        assert!(!warnings[0].contains("SECRET"));
    }

    #[test]
    fn diagnostics_transport_error_is_mutation_unknown() {
        let (_tmp, inner) = fault_rig();
        with_transport(Err(SECRET_FAULT.into()), || {
            run_fault_job(&inner, "held");
            let row = &inner.diagnostics_snapshot().records[0];
            assert_eq!(
                row.failure_stages,
                vec![
                    FailureStage::TransportError,
                    FailureStage::UnresolvedReceiptStatus
                ]
            );
            assert_eq!(row.route_dispatch_calls, 1);
            assert_eq!(
                row.route_observations[0].outcome,
                crate::dispatch_diagnostics::DispatchCallOutcome::ReturnedError
            );
        });
    }

    #[test]
    fn diagnostics_composer_occupied_fences_and_unfences_on_ack() {
        let (_tmp, inner) = fault_rig();
        let occupied_err =
            "composer_occupied_by_non_wire_input: composer holds non-wire input or active dialog; holding delivery without sending keys"
                .to_string();
        with_transport(Err(occupied_err), || {
            let id = run_fault_job(&inner, "held");
            let row = &inner.diagnostics_snapshot().records[0];
            assert_eq!(
                row.first_reason,
                FenceReason::ComposerOccupiedByNonWireInput
            );
            assert_eq!(row.decisive_reason, FenceReason::UnresolvedReceiptStatus);
            assert_eq!(
                row.failure_stages,
                vec![
                    FailureStage::ComposerOccupiedByNonWireInput,
                    FailureStage::UnresolvedReceiptStatus,
                ]
            );
            assert!(lock(&inner.overflow_recipients).contains("held"));
            let (response, _) = inner.handle_local_request(LocalRequest::Ack {
                recipient: "held".into(),
                message_ids: vec![id],
            });
            assert!(matches!(response, LocalResponse::Acked { .. }));
            assert!(
                !lock(&inner.overflow_recipients).contains("held"),
                "fl wire read --ack must unfence ComposerOccupiedByNonWireInput once resolved"
            );
        });
    }

    #[test]
    fn diagnostics_ack_and_register_preserve_first_hold() {
        let (_tmp, inner) = fault_rig();
        lock(&inner.store.writes).push_back(Fault::Error);
        with_transport(Ok(()), || {
            let id = run_fault_job(&inner, "held");
            let first = inner.diagnostics_snapshot();
            assert_eq!(
                first.records[0].route_observations[0].outcome,
                crate::dispatch_diagnostics::DispatchCallOutcome::ReturnedOk
            );
            let (response, _) = inner.handle_local_request(LocalRequest::Ack {
                recipient: "held".into(),
                message_ids: vec![id.clone()],
            });
            assert!(matches!(response, LocalResponse::Acked { .. }));
            let (response, _) = inner.handle_local_request(LocalRequest::register(
                "held",
                VendorRoute::Codex {
                    thread_id: "new-session".into(),
                    cwd: None,
                },
                true,
            ));
            assert!(matches!(response, LocalResponse::RouteRegistered));
            // S6: fence release clears the diagnostics record.
            assert!(
                inner.diagnostics_snapshot().records.is_empty(),
                "release must clear diagnostics record"
            );
            let calls = TRANSPORT_CALLS.with(|n| n.get());
            // Park `held` behind an already-active worker (as `run_fault_job`
            // does): the send below is then queued without spawning a queue
            // worker, whose asynchronous real dispatch would otherwise race
            // the `attempts == 0` and empty-diagnostics assertions below.
            lock(&inner.dispatch_queues).insert(
                "held".into(),
                RecipientDispatchQueue {
                    worker_active: true,
                    ..Default::default()
                },
            );
            let (response, _) = inner.handle_local_request(LocalRequest::Send {
                args: mail("held", "later"),
            });
            let LocalResponse::Sent { message, .. } = response else {
                panic!("send did not persist")
            };
            // Synchronize on the queue worker state, not on timing: with a
            // bounded deadline, `later` must be pending behind the active
            // worker and must not have been dispatched.
            let deadline = Instant::now() + Duration::from_secs(5);
            loop {
                let queued = lock(&inner.dispatch_queues)
                    .get("held")
                    .is_some_and(|queue| {
                        queue.worker_active
                            && queue.pending.iter().any(|job| job.message_id == message.id)
                    });
                if queued {
                    break;
                }
                assert!(
                    Instant::now() < deadline,
                    "later message was not queued behind the active held worker"
                );
                std::thread::sleep(Duration::from_millis(10));
            }
            assert_eq!(TRANSPORT_CALLS.with(|n| n.get()), calls);
            assert_eq!(
                inner.store.inner.list_wire_receipts(&message.id).unwrap()[0].attempts,
                0
            );
            lock(&inner.routes).upsert_explicit(
                "other",
                VendorRoute::Codex {
                    thread_id: "other-session".into(),
                    cwd: None,
                },
                now_at(),
            );
            let other = run_fault_job(&inner, "other");
            assert_eq!(TRANSPORT_CALLS.with(|n| n.get()), calls + 1);
            assert_eq!(
                inner.store.inner.list_wire_receipts(&other).unwrap()[0].status,
                DeliveryStatus::Acked
            );
            assert!(inner.diagnostics_snapshot().records.is_empty());
        });
    }

    fn timed_recovery_fixture() -> (
        TempDir,
        Arc<DaemonInner<FaultStore>>,
        crate::test_isolation::RegisteredUnixListener,
        MessageId,
        At,
    ) {
        let (tmp, inner) = fault_rig();
        let socket = tmp.path().join("timed-replay.sock");
        let listener = crate::test_isolation::bind_unix_fixture(&socket).unwrap();
        listener.set_nonblocking(true).unwrap();
        lock(&inner.routes).upsert_explicit(
            "held",
            VendorRoute::Webhook {
                socket_path: socket,
            },
            now_at(),
        );
        let first = with_transport(Err("initial delivery uncertain".into()), || {
            run_fault_job(&inner, "held")
        });
        let since = inner.diagnostics_snapshot().records[0]
            .hold_observed_at
            .clone();
        (tmp, inner, listener, first, since)
    }

    fn production_recovery_rig() -> (TempDir, Arc<DaemonInner<FaultStore>>) {
        let (tmp, mut inner) = fault_rig();
        Arc::get_mut(&mut inner).unwrap().recovery_host_lookup =
            |store, recipient, route| recovery_host_session(&store.inner, recipient, route);
        (tmp, inner)
    }

    fn put_recovery_runtime(
        inner: &DaemonInner<FaultStore>,
        vendor: &str,
        value: serde_json::Value,
    ) {
        use fl_core::state::{MergeMode, RuntimeEntry, SensitivityPatch, UpsertStateArgs};
        inner
            .store
            .inner
            .upsert_state(UpsertStateArgs {
                scope: StateScope::Workspace,
                slug: format!("hosted-session-{vendor}-held"),
                sensitivity: SensitivityPatch::Inherit,
                payload: StatePayload::Runtime(RuntimeEntry {
                    value,
                    merge_mode: MergeMode::LastWriter,
                }),
                at: now_at(),
                by: "test".into(),
            })
            .unwrap();
    }

    fn hold_recovery_mail(inner: &Arc<DaemonInner<FaultStore>>) -> (MessageId, At) {
        let id = with_transport(Err("initial delivery uncertain".into()), || {
            run_fault_job(inner, "held")
        });
        let since = inner.diagnostics_snapshot().records[0]
            .hold_observed_at
            .clone();
        (id, since)
    }

    fn wait_on_recovery(predicate: impl Fn() -> bool) {
        let deadline = Instant::now() + Duration::from_secs(5);
        while !predicate() {
            assert!(
                Instant::now() < deadline,
                "dispatch worker did not reach expected state"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    #[test]
    fn timed_fence_recovery_production_rejects_unsupported_routes_with_zero_sends() {
        let (tmp, mut inner) = production_recovery_rig();
        // With no home override, unit discovery leaves the fixture registration
        // intact rather than applying an Antigravity executable fallback.
        Arc::get_mut(&mut inner).unwrap().config.home_override = None;
        let socket_path = tmp.path().join("unsupported-replay.sock");
        let listener = crate::test_isolation::bind_unix_fixture(&socket_path).unwrap();
        listener.set_nonblocking(true).unwrap();
        let routes = [
            VendorRoute::Webhook { socket_path },
            VendorRoute::Agy {
                conversation_id: "antigravity:held".into(),
                ls_pid: None,
                ls_address: None,
                csrf_token: None,
                agentapi_exe: None,
            },
            VendorRoute::Grok {
                session_id: "grok:held".into(),
                cwd: None,
                tmux_target: None,
                tmux_pane: None,
            },
        ];
        for route in routes {
            lock(&inner.routes).upsert_explicit("held", route, now_at());
            let (id, since) = hold_recovery_mail(&inner);
            inner.poll_retained_fences(At::from_unix_millis(since.unix_millis() + 300_000));
            let status = inner.diagnostics_snapshot();
            assert_eq!(
                status.fence_recovery_attempts.last().unwrap().outcome,
                FenceRecoveryOutcome::UnsupportedRoute
            );
            assert_eq!(
                status.fence_recovery_attention[0].outcome,
                FenceRecoveryOutcome::UnsupportedRoute
            );
            assert!(inner.is_recipient_fenced("held"));
            assert_eq!(inner.store.list_wire_receipts(&id).unwrap()[0].attempts, 1);
            assert_eq!(
                listener.accept().unwrap_err().kind(),
                io::ErrorKind::WouldBlock
            );
            // Reset only the scheduler between fixtures.
            lock(&inner.overflow_recipients).clear();
            lock(&inner.fence_routes).clear();
            inner.clear_recovery_fence("held");
            lock(&inner.dispatch_diagnostics).clear_recipient("held");
        }
    }

    #[test]
    fn timed_fence_recovery_production_rejects_unproven_host_binding() {
        use FenceRecoveryOutcome::{
            DeadRoute, HostedBindingUnavailable, HostedLeaderPidUnavailable, NonHostedRoute,
        };
        use serde_json::json;

        let _env_lock = lock(&crate::dispatcher::TMUX_ENV_LOCK);
        for (hosted_id, route_generation, runtime_generation, state, pid, expected) in [
            (None, None, None, "running", Some(42), NonHostedRoute),
            (
                Some("codex:other"),
                Some("gen-2"),
                Some("gen-2"),
                "running",
                Some(42),
                HostedBindingUnavailable,
            ),
            (
                Some("codex:held"),
                Some("gen-2"),
                Some("gen-1"),
                "running",
                Some(42),
                HostedBindingUnavailable,
            ),
            (
                Some("codex:held"),
                Some("gen-2"),
                Some("gen-2"),
                "exited",
                Some(42),
                DeadRoute,
            ),
            (
                Some("codex:held"),
                Some("gen-2"),
                Some("gen-2"),
                "running",
                None,
                HostedLeaderPidUnavailable,
            ),
        ] {
            let (tmp, mut inner) = production_recovery_rig();
            Arc::get_mut(&mut inner).unwrap().config.home_override = None;
            let endpoint =
                fl_host_proto::HostEndpoint::unix(tmp.path().join("no-probe.sock")).unwrap();
            let _scope = crate::runtime_context::pin(endpoint, None);
            lock(&inner.routes).upsert_explicit_with_meta(
                "held",
                VendorRoute::Codex {
                    thread_id: "SESSION_SECRET".into(),
                    cwd: None,
                },
                now_at(),
                hosted_id.map(str::to_string),
                route_generation.map(str::to_string),
                true,
            );
            if let Some(runtime_generation) = runtime_generation {
                put_recovery_runtime(
                    &inner,
                    "codex",
                    json!({
                        "session_id": "codex:held",
                        "vendor": "codex",
                        "persona": "held",
                        "hosted": true,
                        "host_session_id": "Held.codex",
                        "status": state,
                        "hydration_generation": runtime_generation,
                        "hydration_status": "confirmed",
                        "runtime_leader_pid": pid,
                    }),
                );
            }
            let (id, since) = hold_recovery_mail(&inner);
            inner.poll_retained_fences(At::from_unix_millis(since.unix_millis() + 300_000));
            let status = inner.diagnostics_snapshot();
            assert_eq!(status.fence_recovery_attempts[0].outcome, expected);
            assert_eq!(status.fence_recovery_attention[0].outcome, expected);
            assert!(inner.is_recipient_fenced("held"));
            assert_eq!(inner.store.list_wire_receipts(&id).unwrap()[0].attempts, 1);
        }
    }

    #[test]
    fn timed_fence_recovery_zero_cap_disables_probes_and_preserves_fence() {
        let (_tmp, mut inner) = fault_rig();
        Arc::get_mut(&mut inner)
            .unwrap()
            .fence_recovery_policy
            .max_attempts = 0;
        let (id, since) = hold_recovery_mail(&inner);
        *lock(&inner.fence_recovery_probe_hook) = Some(Box::new(|| panic!("recovery disabled")));
        inner.poll_retained_fences(At::from_unix_millis(since.unix_millis() + 1_200_000));
        let status = inner.diagnostics_snapshot();
        assert!(status.fence_recovery_attempts.is_empty());
        assert_eq!(
            status.fence_recovery_attention[0].outcome,
            FenceRecoveryOutcome::RecoveryDisabled
        );
        assert!(inner.is_recipient_fenced("held"));
        assert_eq!(inner.store.list_wire_receipts(&id).unwrap()[0].attempts, 1);
    }

    #[test]
    fn timed_fence_recovery_notices_zero_attempt_replay_and_waits_for_worker() {
        let (tmp, inner) = fault_rig();
        let socket_path = tmp.path().join("zero-attempt.sock");
        let listener = crate::test_isolation::bind_unix_fixture(&socket_path).unwrap();
        listener.set_nonblocking(true).unwrap();
        lock(&inner.routes).upsert_explicit("held", VendorRoute::Webhook { socket_path }, now_at());
        let composer_draft =
            "composer_occupied_by_non_wire_input: holding delivery without sending keys";
        let first = with_transport(Err(composer_draft.into()), || run_fault_job(&inner, "held"));
        assert_eq!(
            inner.store.list_wire_receipts(&first).unwrap()[0].attempts,
            0
        );
        let since = inner.diagnostics_snapshot().records[0]
            .hold_observed_at
            .clone();
        assert_eq!(
            inner.diagnostics_snapshot().fence_recovery_attention[0].outcome,
            FenceRecoveryOutcome::WaitingForDelay
        );
        *lock(&inner.fence_recovery_probe_hook) = Some(Box::new(|| {
            RecoveryReadiness::Ready(RecoveryTarget::FixtureWebhook)
        }));
        for slot in 0..MAX_DISPATCH_RECIPIENTS {
            lock(&inner.dispatch_queues).insert(
                format!("occupied-{slot}"),
                RecipientDispatchQueue {
                    worker_active: true,
                    ..Default::default()
                },
            );
        }
        inner.poll_retained_fences(At::from_unix_millis(since.unix_millis() + 300_000));
        assert_eq!(
            inner.diagnostics_snapshot().fence_recovery_attention[0].outcome,
            FenceRecoveryOutcome::WaitingForWorker
        );
        assert!(inner.is_recipient_fenced("held"));
        assert_eq!(
            listener.accept().unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        lock(&inner.dispatch_queues).retain(|name, _| name == "held");
        inner.wake_capacity_waiters();
        wait_on_recovery(|| !inner.is_recipient_fenced("held"));
        let (stream, _) = listener.accept().unwrap();
        let mut line = String::new();
        BufReader::new(stream).read_line(&mut line).unwrap();
        let received: WireMessage = serde_json::from_str(&line).unwrap();
        assert_eq!(received.id, first);
        assert!(received.body.starts_with(TIMED_FENCE_REDELIVERY_NOTICE));
        assert_eq!(
            inner.diagnostics_snapshot().fence_recovery_attempts[0].outcome,
            FenceRecoveryOutcome::Released
        );
    }

    #[test]
    fn timed_fence_recovery_keeps_fence_after_submit_receipt_write_failure_until_route_change() {
        let (tmp, inner, listener, first, since) = timed_recovery_fixture();
        let tail = send_to_held_recipient(&inner, "waiting behind the failed receipt");
        lock(&inner.store.writes).push_back(Fault::Error);
        *lock(&inner.fence_recovery_probe_hook) = Some(Box::new(|| {
            RecoveryReadiness::Ready(RecoveryTarget::FixtureWebhook)
        }));
        inner.poll_retained_fences(At::from_unix_millis(since.unix_millis() + 300_000));
        wait_on_recovery(|| {
            !inner
                .diagnostics_snapshot()
                .fence_recovery_attempts
                .is_empty()
        });
        let (stream, _) = listener.accept().unwrap();
        let mut line = String::new();
        BufReader::new(stream).read_line(&mut line).unwrap();
        let received: WireMessage = serde_json::from_str(&line).unwrap();
        assert_eq!(received.id, first);
        assert!(inner.is_recipient_fenced("held"));
        inner.poll_retained_fences(At::from_unix_millis(since.unix_millis() + 600_001));
        wait_on_recovery(|| !lock(&inner.dispatch_queues).contains_key("held"));
        assert_eq!(
            listener.accept().unwrap_err().kind(),
            io::ErrorKind::WouldBlock,
            "receipt bookkeeping must prevent a later timed replay"
        );
        let (response, _) = inner.handle_local_request(LocalRequest::Ack {
            recipient: "held".into(),
            message_ids: vec![first.clone()],
        });
        assert!(matches!(response, LocalResponse::Acked { .. }));
        assert!(inner.is_recipient_fenced("held"));
        assert_eq!(
            inner.store.list_wire_receipts(&tail).unwrap()[0].attempts,
            0
        );
        assert_eq!(
            inner.diagnostics_snapshot().fence_recovery_attempts.len(),
            1
        );
        assert!(
            inner.diagnostics_snapshot().records[0]
                .failure_stages
                .contains(&FailureStage::ReceiptWriteError)
        );
        assert_eq!(
            inner.diagnostics_snapshot().fence_recovery_attempts[0].outcome,
            FenceRecoveryOutcome::ReceiptBookkeepingFailed
        );
        assert_eq!(
            inner.diagnostics_snapshot().fence_recovery_attention[0].outcome,
            FenceRecoveryOutcome::ReceiptBookkeepingFailed
        );
        assert_eq!(
            inner.store.list_wire_receipts(&first).unwrap()[0].attempts,
            1
        );
        let replacement_path = tmp.path().join("timed-receipt-failure-replacement.sock");
        let replacement = crate::test_isolation::bind_unix_fixture(&replacement_path).unwrap();
        replacement.set_nonblocking(true).unwrap();
        let (response, _) = inner.handle_local_request(LocalRequest::RegisterRoute {
            persona: "held".into(),
            route: VendorRoute::Webhook {
                socket_path: replacement_path,
            },
            explicit: true,
            replace: true,
            hosted_id: None,
            hydration_generation: None,
            hosted_session_verified: false,
            unverified_process: false,
        });
        assert!(matches!(response, LocalResponse::RouteRegistered));
        wait_on_recovery(|| !lock(&inner.dispatch_queues).contains_key("held"));
        assert!(!inner.is_recipient_fenced("held"));
        assert!(
            inner
                .diagnostics_snapshot()
                .fence_recovery_attention
                .is_empty()
        );
        let (stream, _) = replacement.accept().unwrap();
        let mut line = String::new();
        BufReader::new(stream).read_line(&mut line).unwrap();
        let delivered: WireMessage = serde_json::from_str(&line).unwrap();
        assert_eq!(delivered.id, tail);
    }

    #[test]
    fn timed_fence_recovery_stops_when_run_is_missing_after_confirmed_submit() {
        let (_tmp, inner, listener, first, since) = timed_recovery_fixture();
        let tail = send_to_held_recipient(&inner, "waiting behind the submitted message");
        let daemon = Arc::downgrade(&inner);
        *lock(&inner.before_worker_receipt_write) = Some(Box::new(move || {
            let inner = daemon.upgrade().unwrap();
            let mut queues = lock(&inner.dispatch_queues);
            assert!(queues.get_mut("held").unwrap().recovery.take().is_some());
        }));
        *lock(&inner.fence_recovery_probe_hook) = Some(Box::new(|| {
            RecoveryReadiness::Ready(RecoveryTarget::FixtureWebhook)
        }));
        let due = since.unix_millis() + 300_000;
        inner.poll_retained_fences(At::from_unix_millis(due));
        wait_on_recovery(|| !lock(&inner.dispatch_queues).contains_key("held"));

        let (stream, _) = listener.accept().unwrap();
        let mut line = String::new();
        BufReader::new(stream).read_line(&mut line).unwrap();
        let replayed: WireMessage = serde_json::from_str(&line).unwrap();
        assert_eq!(replayed.id, first);
        assert_eq!(
            inner.store.list_wire_receipts(&first).unwrap()[0].status,
            DeliveryStatus::Acked
        );
        assert_eq!(
            inner.store.list_wire_receipts(&tail).unwrap()[0].attempts,
            0
        );
        assert!(inner.is_recipient_fenced("held"));
        let status = inner.diagnostics_snapshot();
        assert_eq!(
            status.records[0].decisive_reason,
            FenceReason::ReplayStateUnavailable
        );
        assert_eq!(
            status.fence_recovery_attempts[0].outcome,
            FenceRecoveryOutcome::ReplayWorkerFailed
        );
        assert_eq!(
            status.fence_recovery_attention[0].outcome,
            FenceRecoveryOutcome::ReplayWorkerFailed
        );

        inner.poll_retained_fences(At::from_unix_millis(due + 300_001));
        wait_on_recovery(|| !lock(&inner.dispatch_queues).contains_key("held"));
        assert_eq!(
            listener.accept().unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        assert_eq!(
            inner.diagnostics_snapshot().fence_recovery_attempts.len(),
            1
        );
    }

    #[test]
    fn timed_fence_recovery_stops_on_pre_submit_store_faults() {
        for (fault, stage) in [
            (Fault::Error, FailureStage::MessageLookupError),
            (Fault::Missing, FailureStage::MessageLookupMissing),
            (Fault::Error, FailureStage::InitialReceiptReadError),
            (Fault::Missing, FailureStage::InitialReceiptReadMissing),
        ] {
            let (_tmp, inner, listener, first, since) = timed_recovery_fixture();
            let faults = match stage {
                FailureStage::MessageLookupError | FailureStage::MessageLookupMissing => {
                    &inner.store.gets
                }
                _ => &inner.store.reads,
            };
            lock(faults).push_back(fault);
            *lock(&inner.fence_recovery_probe_hook) = Some(Box::new(|| {
                RecoveryReadiness::Ready(RecoveryTarget::FixtureWebhook)
            }));
            let due = since.unix_millis() + 300_000;
            inner.poll_retained_fences(At::from_unix_millis(due));
            wait_on_recovery(|| !lock(&inner.dispatch_queues).contains_key("held"));
            assert_eq!(
                listener.accept().unwrap_err().kind(),
                io::ErrorKind::WouldBlock
            );
            let status = inner.diagnostics_snapshot();
            assert!(status.records[0].failure_stages.contains(&stage));
            assert_eq!(
                status.fence_recovery_attempts[0].outcome,
                FenceRecoveryOutcome::ReceiptBookkeepingFailed
            );
            assert_eq!(
                status.fence_recovery_attention[0].outcome,
                FenceRecoveryOutcome::ReceiptBookkeepingFailed
            );

            inner.poll_retained_fences(At::from_unix_millis(due + 300_001));
            wait_on_recovery(|| !lock(&inner.dispatch_queues).contains_key("held"));
            assert_eq!(
                listener.accept().unwrap_err().kind(),
                io::ErrorKind::WouldBlock
            );
            assert_eq!(
                inner.diagnostics_snapshot().fence_recovery_attempts.len(),
                1
            );
            assert!(inner.is_recipient_fenced("held"));
            let receipt = inner.store.list_wire_receipts(&first).unwrap().remove(0);
            assert_eq!(receipt.status, DeliveryStatus::Pending);
            assert_eq!(receipt.attempts, 1);
        }
    }

    #[test]
    fn timed_fence_recovery_stops_before_sending_case_colliding_receipts() {
        let (_tmp, inner, listener, first, since) = timed_recovery_fixture();
        let original = inner.store.list_wire_receipts(&first).unwrap().remove(0);
        let alias = DeliveryReceipt {
            recipient_id: fl_core::ids::seq_iri(42),
            recipient_name: "HeLd".into(),
            ..original.clone()
        };
        assert_ne!(alias.recipient_id, original.recipient_id);
        let imported = inner.store.import_wire_batch(&[], &[alias]).unwrap();
        assert_eq!(imported.imported_receipts, 1);
        let before = inner.store.list_wire_receipts(&first).unwrap();
        assert_eq!(before.len(), 2);
        assert!(before.iter().all(|receipt| {
            receipt.recipient_name.eq_ignore_ascii_case("held")
                && receipt.status == DeliveryStatus::Pending
                && receipt.attempts == 1
        }));
        *lock(&inner.fence_recovery_probe_hook) = Some(Box::new(|| {
            RecoveryReadiness::Ready(RecoveryTarget::FixtureWebhook)
        }));
        let due = since.unix_millis() + 300_000;
        inner.poll_retained_fences(At::from_unix_millis(due));
        wait_on_recovery(|| !lock(&inner.dispatch_queues).contains_key("held"));

        assert_eq!(
            listener.accept().unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        assert_eq!(inner.store.list_wire_receipts(&first).unwrap(), before);
        assert!(inner.is_recipient_fenced("held"));
        let status = inner.diagnostics_snapshot();
        assert_eq!(status.records[0].route_dispatch_calls, 0);
        assert_eq!(
            status.records[0].first_reason,
            FenceReason::InitialReceiptReadAmbiguous
        );
        assert_eq!(
            status.fence_recovery_attempts[0].outcome,
            FenceRecoveryOutcome::ReceiptBookkeepingFailed
        );
        assert_eq!(
            status.fence_recovery_attention[0].outcome,
            FenceRecoveryOutcome::ReceiptBookkeepingFailed
        );

        inner.poll_retained_fences(At::from_unix_millis(due + 300_001));
        wait_on_recovery(|| !lock(&inner.dispatch_queues).contains_key("held"));
        assert_eq!(
            listener.accept().unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        assert_eq!(
            inner.diagnostics_snapshot().fence_recovery_attempts.len(),
            1
        );
    }

    #[test]
    fn timed_fence_recovery_stops_after_submit_without_receipt_confirmation() {
        for (fault, stage, outcome) in [
            (
                Fault::Missing,
                FailureStage::ReceiptWriteMissing,
                FenceRecoveryOutcome::ReceiptBookkeepingFailed,
            ),
            (
                Fault::LeaveReceiptPending,
                FailureStage::UnconfirmedReceiptAfterSubmit,
                FenceRecoveryOutcome::ReceiptBookkeepingFailed,
            ),
            (
                Fault::Forward,
                FailureStage::FinalReceiptReadError,
                FenceRecoveryOutcome::ReceiptBookkeepingFailed,
            ),
            (
                Fault::Panic,
                FailureStage::WorkerPanic,
                FenceRecoveryOutcome::ReplayWorkerFailed,
            ),
        ] {
            let (_tmp, inner, listener, _, since) = timed_recovery_fixture();
            if matches!(fault, Fault::Forward) {
                let daemon = Arc::downgrade(&inner);
                *lock(&inner.before_worker_receipt_write) = Some(Box::new(move || {
                    lock(&daemon.upgrade().unwrap().store.reads).push_back(Fault::Error);
                }));
            }
            lock(&inner.store.writes).push_back(fault);
            *lock(&inner.fence_recovery_probe_hook) = Some(Box::new(|| {
                RecoveryReadiness::Ready(RecoveryTarget::FixtureWebhook)
            }));
            let due = since.unix_millis() + 300_000;
            inner.poll_retained_fences(At::from_unix_millis(due));
            wait_on_recovery(|| !lock(&inner.dispatch_queues).contains_key("held"));
            listener.accept().unwrap();
            inner.poll_retained_fences(At::from_unix_millis(due + 300_000));
            wait_on_recovery(|| !lock(&inner.dispatch_queues).contains_key("held"));
            assert_eq!(
                listener.accept().unwrap_err().kind(),
                io::ErrorKind::WouldBlock
            );
            assert!(inner.is_recipient_fenced("held"));
            let diagnostics = inner.diagnostics_snapshot();
            assert_eq!(diagnostics.fence_recovery_attempts.len(), 1);
            assert_eq!(diagnostics.fence_recovery_attention[0].outcome, outcome);
            assert!(diagnostics.records[0].failure_stages.contains(&stage));
        }
    }

    #[test]
    fn timed_fence_recovery_refunds_a_run_resolved_without_sending() {
        for resolve_during_worker in [false, true] {
            let (_tmp, inner, listener, first, since) = timed_recovery_fixture();
            let daemon = Arc::downgrade(&inner);
            let resolved_id = first.clone();
            let mut probes = 0;
            *lock(&inner.fence_recovery_probe_hook) = Some(Box::new(move || {
                probes += 1;
                let resolve_at = if resolve_during_worker { 2 } else { 1 };
                if probes == resolve_at {
                    daemon
                        .upgrade()
                        .unwrap()
                        .store
                        .inner
                        .update_wire_receipt(
                            &resolved_id,
                            "held",
                            DeliveryStatus::Acked,
                            false,
                            now_at(),
                        )
                        .unwrap()
                        .unwrap();
                }
                RecoveryReadiness::Ready(RecoveryTarget::FixtureWebhook)
            }));
            let due = since.unix_millis() + 300_000;
            inner.poll_retained_fences(At::from_unix_millis(due));
            wait_on_recovery(|| {
                !inner
                    .diagnostics_snapshot()
                    .fence_recovery_attempts
                    .is_empty()
            });
            assert_eq!(
                listener.accept().unwrap_err().kind(),
                io::ErrorKind::WouldBlock
            );
            assert!(inner.is_recipient_fenced("held"));
            assert_eq!(lock(&inner.fence_recoveries)["held"].attempts, 0);
            assert_eq!(
                inner.diagnostics_snapshot().fence_recovery_attempts[0].outcome,
                FenceRecoveryOutcome::Resolved
            );
            assert!(
                inner
                    .diagnostics_snapshot()
                    .fence_recovery_attention
                    .is_empty()
            );
            inner.poll_retained_fences(At::from_unix_millis(due + 300_000));
            assert_eq!(
                inner.diagnostics_snapshot().fence_recovery_attempts.len(),
                1
            );

            let next = send_to_held_recipient(&inner, "newly admitted after no-op");
            inner.poll_retained_fences(At::from_unix_millis(due + 300_001));
            wait_on_recovery(|| !inner.is_recipient_fenced("held"));
            let (stream, _) = listener.accept().unwrap();
            let mut line = String::new();
            BufReader::new(stream).read_line(&mut line).unwrap();
            let replayed: WireMessage = serde_json::from_str(&line).unwrap();
            assert_eq!(replayed.id, next);
            assert_eq!(
                inner.diagnostics_snapshot().fence_recovery_attempts[1].attempt,
                1
            );
        }
    }

    fn send_to_held_recipient(inner: &Arc<DaemonInner<FaultStore>>, body: &str) -> MessageId {
        let (response, _) = inner.handle_local_request(LocalRequest::Send {
            args: mail("held", body),
        });
        let LocalResponse::Sent { message, .. } = response else {
            panic!("held input was not stored: {response:?}");
        };
        message.id
    }

    fn record_prior_attempt_for_held_job(inner: &DaemonInner<FaultStore>, id: &MessageId) {
        let receipt = inner.store.list_wire_receipts(id).unwrap().remove(0);
        let route = lock(&inner.routes).get("held").unwrap().clone();
        let attempt = DirectDispatchAttempt::new(DirectDispatch::FirstClaim {
            require_hosted: false,
        });
        assert!(matches!(
            inner.admit_direct_route(&receipt, Some(&route), &attempt, false),
            DirectAdmission::Permit
        ));
        // The fixture simulates an attempt by this retained job, not an
        // unrelated sender stealing its outstanding claim.
        let mut queues = lock(&inner.dispatch_queues);
        let mut recoveries = lock(&inner.fence_recoveries);
        let mut updated_queue = false;
        for job in queues
            .get_mut("held")
            .into_iter()
            .flat_map(|queue| &mut queue.pending)
            .chain(
                recoveries
                    .get_mut("held")
                    .into_iter()
                    .flat_map(|recovery| &mut recovery.pending),
            )
            .filter(|job| &job.message_id == id)
        {
            job.direct = attempt.authorization.borrow().clone();
            updated_queue = true;
        }
        assert!(updated_queue);
        drop(recoveries);
        drop(queues);
        inner
            .store
            .update_wire_receipt(id, "held", DeliveryStatus::Pending, true, now_at())
            .unwrap()
            .unwrap();
    }

    #[test]
    fn timed_fence_recovery_receipt_write_error_wins_over_concurrent_ack() {
        let (_tmp, inner, listener, first, since) = timed_recovery_fixture();
        let tail = send_to_held_recipient(&inner, "waiting behind the first message");
        let acknowledger = Arc::downgrade(&inner);
        let ack_id = first.clone();
        *lock(&inner.before_worker_receipt_write) = Some(Box::new(move || {
            let inner = acknowledger.upgrade().unwrap();
            let (response, _) = inner.handle_local_request(LocalRequest::Ack {
                recipient: "held".into(),
                message_ids: vec![ack_id],
            });
            assert!(matches!(response, LocalResponse::Acked { .. }));
            lock(&inner.store.writes).push_back(Fault::Error);
        }));
        *lock(&inner.fence_recovery_probe_hook) = Some(Box::new(|| {
            RecoveryReadiness::Ready(RecoveryTarget::FixtureWebhook)
        }));
        inner.poll_retained_fences(At::from_unix_millis(since.unix_millis() + 300_000));
        wait_on_recovery(|| !lock(&inner.dispatch_queues).contains_key("held"));

        let (stream, _) = listener.accept().unwrap();
        let mut body = String::new();
        BufReader::new(stream).read_line(&mut body).unwrap();
        let replayed: WireMessage = serde_json::from_str(&body).unwrap();
        assert_eq!(replayed.id, first);
        assert_eq!(
            listener.accept().unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        assert_eq!(
            inner.store.list_wire_receipts(&first).unwrap()[0].status,
            DeliveryStatus::Acked
        );
        assert_eq!(
            inner.store.list_wire_receipts(&tail).unwrap()[0].attempts,
            0
        );
        assert!(inner.is_recipient_fenced("held"));
        assert_eq!(
            inner.diagnostics_snapshot().fence_recovery_attempts[0].outcome,
            FenceRecoveryOutcome::ReceiptBookkeepingFailed
        );
        lock(&inner.dispatch_diagnostics).snapshot.records.clear();
        inner.poll_retained_fences(At::from_unix_millis(since.unix_millis() + 600_000));
        wait_on_recovery(|| !lock(&inner.dispatch_queues).contains_key("held"));
        assert!(inner.is_recipient_fenced("held"));
        assert_eq!(
            listener.accept().unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
    }

    #[test]
    fn timed_fence_recovery_preserves_manual_release_after_prefix_overflow() {
        for use_route_replacement in [false, true] {
            let (tmp, inner, _listener, first, since) = timed_recovery_fixture();
            let fenced_route = lock(&inner.fence_routes).get("held").unwrap().clone();
            let replacement_path = tmp.path().join("timed-overflow-winner.sock");
            let _replacement = crate::test_isolation::bind_unix_fixture(&replacement_path).unwrap();
            let (write_entered_tx, write_entered_rx) = mpsc::channel();
            let (write_resume_tx, write_resume_rx) = mpsc::channel();
            *lock(&inner.before_worker_receipt_write) = Some(Box::new(move || {
                write_entered_tx.send(()).unwrap();
                write_resume_rx
                    .recv_timeout(Duration::from_secs(5))
                    .unwrap();
            }));
            *lock(&inner.fence_recovery_probe_hook) = Some(Box::new(|| {
                RecoveryReadiness::Ready(RecoveryTarget::FixtureWebhook)
            }));
            inner.queue_limit_override.store(1, Ordering::SeqCst);
            let due = since.unix_millis() + 300_000;
            inner.poll_retained_fences(At::from_unix_millis(due));
            write_entered_rx
                .recv_timeout(Duration::from_secs(5))
                .unwrap();

            let tail = send_to_held_recipient(&inner, "admitted to the prefix");
            let overflow = send_to_held_recipient(&inner, "stored beyond the prefix");
            assert!(lock(&inner.dispatch_queues)["held"].overflowed);
            if use_route_replacement {
                let (response, _) = inner.handle_local_request(LocalRequest::RegisterRoute {
                    persona: "held".into(),
                    route: VendorRoute::Webhook {
                        socket_path: replacement_path,
                    },
                    explicit: true,
                    replace: true,
                    hosted_id: None,
                    hydration_generation: None,
                    hosted_session_verified: false,
                    unverified_process: false,
                });
                assert!(matches!(response, LocalResponse::RouteRegistered));
            } else {
                let (response, _) = inner.handle_local_request(LocalRequest::Ack {
                    recipient: "held".into(),
                    message_ids: vec![first],
                });
                assert!(matches!(response, LocalResponse::Acked { .. }));
            }
            write_resume_tx.send(()).unwrap();
            wait_on_recovery(|| !lock(&inner.dispatch_queues).contains_key("held"));

            assert!(inner.is_recipient_fenced("held"));
            assert_eq!(lock(&inner.fence_routes).get("held"), Some(&fenced_route));
            let status = inner.diagnostics_snapshot();
            assert_eq!(status.fence_recovery_attempts.len(), 1);
            assert_eq!(
                status.fence_recovery_attempts[0].outcome,
                FenceRecoveryOutcome::PrefixOverflow
            );
            assert_eq!(
                status.fence_recovery_attention[0].outcome,
                FenceRecoveryOutcome::PrefixOverflow
            );
            assert_eq!(
                inner.store.list_wire_receipts(&tail).unwrap()[0].attempts,
                1
            );
            assert_eq!(
                inner.store.list_wire_receipts(&overflow).unwrap()[0].attempts,
                0
            );

            inner.poll_retained_fences(At::from_unix_millis(due + 300_000));
            wait_on_recovery(|| !lock(&inner.dispatch_queues).contains_key("held"));
            assert!(!inner.is_recipient_fenced("held"));
            assert_eq!(
                inner.store.list_wire_receipts(&overflow).unwrap()[0].attempts,
                1
            );
            assert_eq!(
                inner.diagnostics_snapshot().fence_recovery_attempts.len(),
                1
            );
        }
    }

    #[test]
    fn timed_fence_recovery_stops_after_overflow_prefix_receipt_write_failure() {
        for overflow_during_tail in [false, true] {
            let (tmp, inner, listener, first, since) = timed_recovery_fixture();
            let register = |socket_path| {
                let (response, _) = inner.handle_local_request(LocalRequest::RegisterRoute {
                    persona: "held".into(),
                    route: VendorRoute::Webhook { socket_path },
                    explicit: true,
                    replace: true,
                    hosted_id: None,
                    hydration_generation: None,
                    hosted_session_verified: false,
                    unverified_process: false,
                });
                assert!(matches!(response, LocalResponse::RouteRegistered));
            };
            let tail_path = tmp.path().join("overflow-receipt-tail.sock");
            let tail_listener = crate::test_isolation::bind_unix_fixture(&tail_path).unwrap();
            tail_listener.set_nonblocking(true).unwrap();
            let block_receipt_write = || {
                let (entered_tx, entered_rx) = mpsc::channel();
                let (resume_tx, resume_rx) = mpsc::channel();
                *lock(&inner.before_worker_receipt_write) = Some(Box::new(move || {
                    entered_tx.send(()).unwrap();
                    resume_rx.recv_timeout(Duration::from_secs(5)).unwrap();
                }));
                (entered_rx, resume_tx)
            };
            let ack = |id: &MessageId| {
                let (response, _) = inner.handle_local_request(LocalRequest::Ack {
                    recipient: "held".into(),
                    message_ids: vec![id.clone()],
                });
                assert!(matches!(response, LocalResponse::Acked { .. }));
            };
            let (first_write, finish_first) = block_receipt_write();
            *lock(&inner.fence_recovery_probe_hook) = Some(Box::new(|| {
                RecoveryReadiness::Ready(RecoveryTarget::FixtureWebhook)
            }));
            inner.queue_limit_override.store(1, Ordering::SeqCst);
            let due = since.unix_millis() + 300_000;
            inner.poll_retained_fences(At::from_unix_millis(due));
            first_write.recv_timeout(Duration::from_secs(5)).unwrap();

            register(tail_path.clone());
            assert!(
                lock(&inner.fence_recoveries)["held"]
                    .deferred_release
                    .route
                    .is_some()
            );
            let tail = send_to_held_recipient(&inner, "admitted prefix tail");
            let (tail_write, finish_tail) = block_receipt_write();
            if overflow_during_tail {
                finish_first.send(()).unwrap();
                tail_write.recv_timeout(Duration::from_secs(5)).unwrap();
                send_to_held_recipient(&inner, "queued behind in-flight tail");
            }
            let overflow = {
                // Force the late overflow to retain its fence while routes is locked.
                let _routes = overflow_during_tail.then(|| lock(&inner.routes));
                send_to_held_recipient(&inner, "stored beyond the prefix")
            };
            assert!(lock(&inner.dispatch_queues)["held"].overflowed);
            if overflow_during_tail {
                // Resolve the receipt while its ordinary delivery write is failing.
                ack(&tail);
                assert!(lock(&inner.dispatch_queues)["held"].overflowed);
            } else {
                finish_first.send(()).unwrap();
                tail_write.recv_timeout(Duration::from_secs(5)).unwrap();
            }
            // The previously deferred route and an explicit re-registration of it
            // must both wait until the in-flight job has a receipt result.
            inner.poll_retained_fences(At::from_unix_millis(due + 1));
            register(tail_path.clone());
            assert!(lock(&inner.dispatch_queues)["held"].overflowed);
            lock(&inner.store.writes).push_back(Fault::Error);
            finish_tail.send(()).unwrap();
            wait_on_recovery(|| !lock(&inner.dispatch_queues).contains_key("held"));

            for (receiver, expected) in [(&listener, &first), (&tail_listener, &tail)] {
                let (stream, _) = receiver.accept().unwrap();
                let mut line = String::new();
                BufReader::new(stream).read_line(&mut line).unwrap();
                let sent: WireMessage = serde_json::from_str(&line).unwrap();
                assert_eq!(&sent.id, expected);
            }

            ack(&first);
            inner.queue_limit_override.store(8, Ordering::SeqCst);
            inner.poll_retained_fences(At::from_unix_millis(due + 300_000));
            wait_on_recovery(|| !lock(&inner.dispatch_queues).contains_key("held"));
            assert!(
                inner.is_recipient_fenced("held"),
                "deferred tail route must keep the fence"
            );
            register(tail_path);
            wait_on_recovery(|| !lock(&inner.dispatch_queues).contains_key("held"));
            assert!(
                inner.is_recipient_fenced("held"),
                "re-registering the tail route must keep the fence"
            );

            assert_eq!(
                tail_listener.accept().unwrap_err().kind(),
                io::ErrorKind::WouldBlock
            );
            for id in [&tail, &overflow] {
                assert_eq!(inner.store.list_wire_receipts(id).unwrap()[0].attempts, 0);
            }
            let status = inner.diagnostics_snapshot();
            let hold = status
                .records
                .iter()
                .find(|hold| hold.recipient.as_deref() == Some("held"))
                .unwrap();
            assert_eq!(hold.first_reason, FenceReason::ReceiptWriteError);
            assert_eq!(
                status.fence_recovery_attention[0].outcome,
                FenceRecoveryOutcome::ReceiptBookkeepingFailed
            );
            assert_eq!(status.fence_recovery_attempts.len(), 1);

            let replacement_path = tmp.path().join("overflow-receipt-replacement.sock");
            let replacement = crate::test_isolation::bind_unix_fixture(&replacement_path).unwrap();
            replacement.set_nonblocking(true).unwrap();
            register(replacement_path);
            wait_on_recovery(|| !lock(&inner.dispatch_queues).contains_key("held"));
            assert!(!inner.is_recipient_fenced("held"));
            assert!(replacement.accept().is_ok());
            assert_eq!(
                inner.store.list_wire_receipts(&overflow).unwrap()[0].attempts,
                1
            );
        }
    }

    #[test]
    fn timed_fence_recovery_retains_deferred_ack_while_overflow_prefix_drains() {
        for ack_during_replay in [true, false] {
            let (_tmp, inner, _listener, first, since) = timed_recovery_fixture();
            let block_receipt_write = || {
                let (entered_tx, entered_rx) = mpsc::channel();
                let (resume_tx, resume_rx) = mpsc::channel();
                *lock(&inner.before_worker_receipt_write) = Some(Box::new(move || {
                    entered_tx.send(()).unwrap();
                    resume_rx.recv_timeout(Duration::from_secs(5)).unwrap();
                }));
                (entered_rx, resume_tx)
            };
            let ack_first = || {
                let (response, _) = inner.handle_local_request(LocalRequest::Ack {
                    recipient: "held".into(),
                    message_ids: vec![first.clone()],
                });
                assert!(matches!(response, LocalResponse::Acked { .. }));
            };
            let (first_write, finish_first) = block_receipt_write();
            *lock(&inner.fence_recovery_probe_hook) = Some(Box::new(|| {
                RecoveryReadiness::Ready(RecoveryTarget::FixtureWebhook)
            }));
            inner.queue_limit_override.store(1, Ordering::SeqCst);
            let due = since.unix_millis() + 300_000;
            inner.poll_retained_fences(At::from_unix_millis(due));
            first_write.recv_timeout(Duration::from_secs(5)).unwrap();

            let tail = send_to_held_recipient(&inner, "previously attempted prefix tail");
            record_prior_attempt_for_held_job(&inner, &tail);
            let overflow = send_to_held_recipient(&inner, "stored beyond the prefix");
            assert!(lock(&inner.dispatch_queues)["held"].overflowed);
            if ack_during_replay {
                ack_first();
            }
            let (tail_write, finish_tail) = block_receipt_write();
            finish_first.send(()).unwrap();
            tail_write.recv_timeout(Duration::from_secs(5)).unwrap();
            if !ack_during_replay {
                ack_first();
            }

            assert_eq!(
                lock(&inner.dispatch_queues)["held"].in_flight.as_ref(),
                Some(&tail)
            );
            let receipt = &inner.store.list_wire_receipts(&tail).unwrap()[0];
            assert_eq!(receipt.status, DeliveryStatus::Pending);
            assert_eq!(receipt.attempts, 1);
            inner.poll_retained_fences(At::from_unix_millis(due + 300_000));
            let ack_retained = lock(&inner.fence_recoveries)["held"]
                .deferred_release
                .ack
                .is_some();
            let fenced_during_tail = inner.is_recipient_fenced("held");
            finish_tail.send(()).unwrap();
            assert!(
                ack_retained,
                "prefix poll lost ACK (during replay: {ack_during_replay})"
            );
            assert!(fenced_during_tail);
            wait_on_recovery(|| !lock(&inner.dispatch_queues).contains_key("held"));

            inner.poll_retained_fences(At::from_unix_millis(due + 600_000));
            wait_on_recovery(|| !lock(&inner.dispatch_queues).contains_key("held"));
            assert!(!inner.is_recipient_fenced("held"));
            assert_eq!(
                inner.store.list_wire_receipts(&overflow).unwrap()[0].attempts,
                1
            );
            let attempts = inner.diagnostics_snapshot().fence_recovery_attempts;
            assert_eq!(attempts.len(), 1);
            assert_eq!(attempts[0].outcome, FenceRecoveryOutcome::PrefixOverflow);
        }
    }

    #[test]
    fn timed_fence_recovery_one_submit_releases_hosted_backlog_before_claude_turn_finishes() {
        if !run_timed_claude_recovery_in_isolation(
            "timed_fence_recovery_one_submit_releases_hosted_backlog_before_claude_turn_finishes",
        ) {
            exercise_timed_recovery_hosted_busy_backlog(false);
        }
    }

    #[test]
    fn timed_fence_recovery_retries_after_hosted_busy_parks_are_exhausted() {
        if !run_timed_claude_recovery_in_isolation(
            "timed_fence_recovery_retries_after_hosted_busy_parks_are_exhausted",
        ) {
            exercise_timed_recovery_hosted_busy_backlog(true);
        }
    }

    fn run_timed_claude_recovery_in_isolation(test: &str) -> bool {
        const CHILD: &str = "FL_WIRE_TEST_TIMED_CLAUDE_RECOVERY";
        if std::env::var_os(CHILD).is_some() {
            return false;
        }
        let home = TempDir::new().unwrap();
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                &format!("daemon::tests::{test}"),
                "--test-threads=1",
            ])
            .env("HOME", home.path())
            .env(CHILD, "1")
            .env_remove("FL_WIRE_QUEUE_GUARD_ENABLE")
            .env_remove("FL_WIRE_DISABLE_HOST_DISCOVERY")
            .output()
            .unwrap();
        assert!(
            output.status.success()
                && String::from_utf8_lossy(&output.stdout).contains("running 1 test"),
            "isolated timed Claude recovery failed: {}\n{}\n{}",
            output.status,
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        true
    }

    fn enable_hosted_recovery_guard(inner: &DaemonInner<FaultStore>, receipt: &DeliveryReceipt) {
        assert_eq!(
            inner.store.arm_wire_queue_guard(receipt, true).unwrap(),
            fl_core::ferrowire::WireQueueGuardArm::Armed
        );
        assert!(
            inner
                .store
                .clear_wire_queue_guard_after_no_spawn(receipt)
                .unwrap()
        );
    }

    #[derive(Debug, Default)]
    struct HostedRecoveryScreen {
        writes: Vec<String>,
        captures: usize,
        busy: bool,
        busy_captures: usize,
        busy_on_capture: Option<usize>,
        busy_after_paste: bool,
        refuse_first_write: bool,
    }

    struct HostedRecoveryFixture {
        endpoint: fl_host_proto::HostEndpoint,
        screen: Arc<Mutex<HostedRecoveryScreen>>,
        listener: crate::test_isolation::RegisteredUnixListener,
        stop: tokio::sync::oneshot::Sender<()>,
        server: std::thread::JoinHandle<()>,
    }

    impl HostedRecoveryFixture {
        fn stop(self) {
            self.stop.send(()).unwrap();
            self.server.join().unwrap();
        }
    }

    // Give each scenario a distinct host session so the in-process paste ledger stays isolated.
    fn hosted_claude_recovery_fixture(
        inner: &DaemonInner<FaultStore>,
        tmp: &TempDir,
        host_session: &str,
        record_native_transcript: bool,
    ) -> HostedRecoveryFixture {
        use fl_host_proto::{
            ChildRecord, ChildState, ControllerLease, ExtensionLimits, ExtensionRequest,
            ExtensionResponse, HostConfig, HostEndpoint, HostInstance, HostListener, HostRequest,
            HostResponse, InputState, RENDERED_PTY_FEATURE, RenderedScreen, SendOutcome,
            SessionEpoch, SessionId, SessionMode, SessionSummary, SpawnKind, StreamId,
        };
        use std::os::unix::fs::PermissionsExt;

        const NATIVE_SESSION: &str = "550e8400-e29b-41d4-a716-446655440066";
        let transcript = record_native_transcript.then(|| {
            let project =
                PathBuf::from(std::env::var_os("HOME").unwrap()).join(".claude/projects/recovery");
            fs::create_dir_all(&project).unwrap();
            project.join(format!("{NATIVE_SESSION}.jsonl"))
        });
        fs::set_permissions(tmp.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let endpoint = HostEndpoint::unix(tmp.path().join("fl-host.sock")).unwrap();
        let session_id = SessionId::new(host_session).unwrap();
        let stream = StreamId {
            host: HostInstance::new([6; 16]),
            session: session_id.clone(),
            epoch: SessionEpoch(1),
        };
        let session = SessionSummary {
            stream: stream.clone(),
            mode: SessionMode::Pty,
            state: ChildState::Running(ChildRecord {
                session: session_id,
                session_epoch: stream.epoch,
                kind: SpawnKind::Pty,
                pid: 42,
                input: InputState::Writable,
                started_at_ms: 0,
                exit: None,
                consumer_stalled: false,
            }),
            input: InputState::Writable,
            acked: 0,
            latest: 0,
        };
        let screen_state = Arc::new(Mutex::new(HostedRecoveryScreen::default()));
        let observed = Arc::clone(&screen_state);
        let (ready_tx, ready_rx) = mpsc::channel();
        let (stop_tx, mut stop_rx) = tokio::sync::oneshot::channel::<()>();
        let server_endpoint = endpoint.clone();
        let server = std::thread::spawn(move || {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
                .block_on(async move {
                    let mut config = HostConfig::new(server_endpoint);
                    config.minor = 1;
                    let mut listener = HostListener::bind(config).await.unwrap();
                    let _fixture = crate::test_isolation::register_unix_socket(
                        listener.endpoint().socket_path(),
                    )
                    .unwrap();
                    ready_tx.send(()).unwrap();
                    loop {
                        let mut conn = tokio::select! {
                            conn = listener.accept() => conn.unwrap(),
                            _ = &mut stop_rx => break,
                        };
                        while let Ok(HostRequest::Extended { id, request }) = conn.recv().await {
                            let response = match request {
                                ExtensionRequest::ListSessions => ExtensionResponse::Sessions {
                                    records: vec![session.clone()],
                                },
                                ExtensionRequest::CheckSessionOwner { stream, hosted_id } => {
                                    ExtensionResponse::SessionOwner {
                                        matches: stream == session.stream
                                            && hosted_id == "claude:held",
                                    }
                                }
                                ExtensionRequest::Capabilities => ExtensionResponse::Capabilities {
                                    host: session.stream.host.clone(),
                                    features: RENDERED_PTY_FEATURE
                                        | fl_host_proto::SESSION_OWNER_FEATURE,
                                    limits: ExtensionLimits::default(),
                                },
                                ExtensionRequest::ClaimController { .. } => {
                                    ExtensionResponse::Controller {
                                        lease: ControllerLease(1),
                                        acked: 0,
                                        latest: 0,
                                    }
                                }
                                ExtensionRequest::CaptureRendered { stream } => {
                                    let mut state = lock(&observed);
                                    let rule = "────────────────────────────────────────";
                                    state.captures += 1;
                                    let pasted =
                                        state.writes.last().filter(|write| write.as_str() != "\r");
                                    let busy = state.busy
                                        || state.busy_on_capture == Some(state.captures)
                                        || (state.busy_after_paste && pasted.is_some());
                                    let composer = pasted
                                        .map(|paste| {
                                            paste
                                                .strip_prefix("\x1b[200~")
                                                .unwrap()
                                                .strip_suffix("\x1b[201~")
                                                .unwrap()
                                                .replace('\n', "\n  ")
                                        })
                                        .unwrap_or_default();
                                    let footer = if busy {
                                        state.busy_captures += 1;
                                        "esc to interrupt"
                                    } else {
                                        "? for shortcuts"
                                    };
                                    ExtensionResponse::RenderedCapture {
                                        screen: RenderedScreen {
                                            schema: 1,
                                            stream,
                                            contents: format!(
                                                "{rule}\n❯ {composer}\n{rule}\n{footer}"
                                            ),
                                            cursor_row: 1,
                                            cursor_col: 2,
                                            rows: 24,
                                            cols: 100,
                                            generation: 1,
                                            output_seq: 0,
                                            output_bytes: 0,
                                        },
                                    }
                                }
                                ExtensionRequest::Write { bytes, .. } => {
                                    let bytes = String::from_utf8(bytes.into_vec()).unwrap();
                                    let mut state = lock(&observed);
                                    assert!(
                                        !state.busy,
                                        "write attempted during active Claude turn"
                                    );
                                    let outcome = if std::mem::take(&mut state.refuse_first_write) {
                                        SendOutcome::NotWritten {
                                            reason: fl_host_proto::SendBlock::QueueFull,
                                        }
                                    } else {
                                        if bytes == "\r" {
                                            state.busy = true;
                                            if let Some(transcript) = &transcript {
                                                use std::io::Write;
                                                let paste = state.writes.last().unwrap();
                                                let payload = paste
                                                    .strip_prefix("\x1b[200~")
                                                    .and_then(|text| text.strip_suffix("\x1b[201~"))
                                                    .unwrap();
                                                let row = serde_json::json!({
                                                    "type": "user",
                                                    "message": { "content": payload }
                                                });
                                                let mut file = fs::OpenOptions::new()
                                                    .create(true)
                                                    .append(true)
                                                    .open(transcript)
                                                    .unwrap();
                                                writeln!(file, "{row}").unwrap();
                                            }
                                        }
                                        state.writes.push(bytes);
                                        SendOutcome::Written
                                    };
                                    ExtensionResponse::Input { outcome }
                                }
                                request => {
                                    panic!("unexpected recovery fixture request: {request:?}")
                                }
                            };
                            conn.respond(&HostResponse::Extended { id, response })
                                .await
                                .unwrap();
                        }
                    }
                });
        });
        ready_rx.recv_timeout(Duration::from_secs(5)).unwrap();

        // Ordinary dispatch goes through Claude's native message socket after
        // the test releases the active turn on the hosted stream.
        let socket_path = tmp.path().join("claude-peer.sock");
        let listener = crate::test_isolation::bind_unix_fixture(&socket_path).unwrap();
        listener.set_nonblocking(true).unwrap();
        let key_path = tmp.path().join("0.key");
        fs::write(&key_path, r#"{"peerToken":"fixture"}"#).unwrap();
        lock(&inner.routes).upsert_explicit_with_meta(
            "held",
            VendorRoute::Claude {
                pid: 0,
                session_id: NATIVE_SESSION.into(),
                socket_path,
                key_path: Some(key_path),
            },
            now_at(),
            Some("claude:held".into()),
            Some("gen-1".into()),
            true,
        );
        put_recovery_runtime(
            inner,
            "claude",
            serde_json::json!({
                "session_id": "claude:held",
                "vendor": "claude",
                "persona": "held",
                "hosted": true,
                "host_session_id": host_session,
                "status": "running",
                "hydration_generation": "gen-1",
                "hydration_status": "confirmed",
                "runtime_leader_pid": 42,
            }),
        );
        HostedRecoveryFixture {
            endpoint,
            screen: screen_state,
            listener,
            stop: stop_tx,
            server,
        }
    }

    #[test]
    fn timed_claude_recovery_keeps_unconfirmed_terminal_input_pending() {
        if run_timed_claude_recovery_in_isolation(
            "timed_claude_recovery_keeps_unconfirmed_terminal_input_pending",
        ) {
            return;
        }
        let _env_lock = lock(&crate::dispatcher::TMUX_ENV_LOCK);
        let (tmp, mut inner) = production_recovery_rig();
        Arc::get_mut(&mut inner).unwrap().config.home_override = None;
        let host = hosted_claude_recovery_fixture(&inner, &tmp, "hEld.claude", false);
        let _scope = crate::runtime_context::pin(host.endpoint.clone(), None);
        let (message, since) = hold_recovery_mail(&inner);
        let before = inner.store.list_wire_receipts(&message).unwrap().remove(0);
        enable_hosted_recovery_guard(&inner, &before);
        let delay = inner.fence_recovery_policy.delay_ms;
        let due = since.unix_millis() + delay;
        inner.poll_retained_fences(At::from_unix_millis(due));
        wait_on_recovery(|| {
            lock(&inner.fence_recoveries)["held"].phase == RetainedFencePhase::QueueGuarded
        });

        let receipt = inner.store.list_wire_receipts(&message).unwrap().remove(0);
        assert_eq!(receipt.status, DeliveryStatus::Pending);
        assert!(receipt.acked_at.is_none());
        assert!(inner.store.wire_queue_guarded(&receipt).unwrap());
        assert_eq!(receipt.attempts, before.attempts + 1);
        assert!(inner.is_recipient_fenced("held"));
        let captures = {
            let mut screen = lock(&host.screen);
            assert_eq!(screen.writes.len(), 2);
            screen.busy = false;
            screen.captures
        };
        inner.poll_retained_fences(At::from_unix_millis(due + delay * 2));
        {
            let screen = lock(&host.screen);
            assert_eq!(screen.captures, captures);
            assert_eq!(screen.writes.len(), 2);
        }
        host.stop();
    }

    #[test]
    fn timed_claude_recovery_leaves_unwritten_receipts_unmodified() {
        if run_timed_claude_recovery_in_isolation(
            "timed_claude_recovery_leaves_unwritten_receipts_unmodified",
        ) {
            return;
        }
        for (host_session, guard_enabled) in [("heLd.claude", false), ("helD.claude", true)] {
            let (tmp, mut inner) = production_recovery_rig();
            Arc::get_mut(&mut inner).unwrap().config.home_override = None;
            let host = hosted_claude_recovery_fixture(&inner, &tmp, host_session, false);
            let _scope = crate::runtime_context::pin(host.endpoint.clone(), None);
            lock(&host.screen).refuse_first_write = true;
            let (message, since) = hold_recovery_mail(&inner);
            let before = inner.store.list_wire_receipts(&message).unwrap().remove(0);
            if guard_enabled {
                enable_hosted_recovery_guard(&inner, &before);
            }
            inner.poll_retained_fences(At::from_unix_millis(
                since.unix_millis() + inner.fence_recovery_policy.delay_ms,
            ));
            wait_on_recovery(|| {
                !inner
                    .diagnostics_snapshot()
                    .fence_recovery_attempts
                    .is_empty()
            });

            assert_eq!(
                inner.store.list_wire_receipts(&message).unwrap(),
                std::slice::from_ref(&before)
            );
            assert!(!inner.store.wire_queue_guarded(&before).unwrap());
            assert!(inner.is_recipient_fenced("held"));
            {
                let screen = lock(&host.screen);
                assert!(screen.writes.is_empty());
                // The older Store must stop before sending the request.
                assert_eq!(screen.refuse_first_write, !guard_enabled);
            }
            host.stop();
        }
    }

    #[test]
    fn timed_fence_recovery_refunds_busy_at_target_dispatch() {
        if run_timed_claude_recovery_in_isolation(
            "timed_fence_recovery_refunds_busy_at_target_dispatch",
        ) {
            return;
        }
        let _env_lock = lock(&crate::dispatcher::TMUX_ENV_LOCK);
        let (tmp, mut inner) = production_recovery_rig();
        let daemon = Arc::get_mut(&mut inner).unwrap();
        daemon.config.home_override = None;
        daemon.fence_recovery_policy.max_attempts = 1;
        let host = hosted_claude_recovery_fixture(&inner, &tmp, "HELD.claude", true);
        let _scope = crate::runtime_context::pin(host.endpoint.clone(), None);
        // The scheduler and worker probes find a ready composer. Only the
        // pinned RecoveryTarget's own capture observes the busy footer.
        lock(&host.screen).busy_on_capture = Some(3);
        let (message, since) = hold_recovery_mail(&inner);
        let before = inner.store.list_wire_receipts(&message).unwrap();
        enable_hosted_recovery_guard(&inner, &before[0]);
        let delay = inner.fence_recovery_policy.delay_ms;
        let due = since.unix_millis() + delay;

        inner.poll_retained_fences(At::from_unix_millis(due));
        wait_on_recovery(|| {
            !inner
                .diagnostics_snapshot()
                .fence_recovery_attempts
                .is_empty()
        });
        let status = inner.diagnostics_snapshot();
        let attempt = &status.fence_recovery_attempts[0];
        assert_eq!(attempt.outcome, FenceRecoveryOutcome::SeatBusy);
        assert_eq!(attempt.attempt, 1);
        assert_eq!(attempt.busy_probe_count, Some(1));
        assert!(!status.fence_recovery_attention[0].exhausted);
        assert!(inner.is_recipient_fenced("held"));
        assert_eq!(lock(&inner.fence_recoveries)["held"].attempts, 0);
        assert_eq!(inner.store.list_wire_receipts(&message).unwrap(), before);
        {
            let screen = lock(&host.screen);
            assert_eq!(screen.captures, 3);
            assert_eq!(screen.busy_captures, 1);
            assert!(screen.writes.is_empty());
        }

        inner.poll_retained_fences(At::from_unix_millis(due + delay));
        wait_on_recovery(|| inner.diagnostics_snapshot().fence_recovery_attempts.len() == 2);
        let status = inner.diagnostics_snapshot();
        assert_eq!(
            status.fence_recovery_attempts[1].outcome,
            FenceRecoveryOutcome::Released
        );
        assert_eq!(status.fence_recovery_attempts[1].attempt, 1);
        assert!(!inner.is_recipient_fenced("held"));
        let receipt = &inner.store.list_wire_receipts(&message).unwrap()[0];
        assert_eq!(receipt.status, DeliveryStatus::Acked);
        assert_eq!(receipt.attempts, before[0].attempts + 1);
        {
            let screen = lock(&host.screen);
            assert_eq!(screen.writes.len(), 2);
            assert!(screen.writes[0].contains(message.as_str()));
            assert_eq!(screen.writes[1], "\r");
        }
        host.stop();
    }

    #[test]
    fn timed_fence_recovery_holds_busy_after_hosted_paste() {
        let _env_lock = lock(&crate::dispatcher::TMUX_ENV_LOCK);
        let (tmp, mut inner) = production_recovery_rig();
        let daemon = Arc::get_mut(&mut inner).unwrap();
        daemon.config.home_override = None;
        daemon.fence_recovery_policy.max_attempts = 1;
        let host = hosted_claude_recovery_fixture(&inner, &tmp, "held.claude", false);
        let _scope = crate::runtime_context::pin(host.endpoint.clone(), None);
        lock(&host.screen).busy_after_paste = true;
        let (message, since) = hold_recovery_mail(&inner);
        let before = inner.store.list_wire_receipts(&message).unwrap();
        enable_hosted_recovery_guard(&inner, &before[0]);
        let delay = inner.fence_recovery_policy.delay_ms;
        let due = since.unix_millis() + delay;

        inner.poll_retained_fences(At::from_unix_millis(due));
        wait_on_recovery(|| {
            lock(&inner.fence_recoveries)["held"].phase == RetainedFencePhase::QueueGuarded
        });
        assert!(inner.is_recipient_fenced("held"));
        let receipt = &inner.store.list_wire_receipts(&message).unwrap()[0];
        assert_eq!(receipt.status, DeliveryStatus::Pending);
        assert_eq!(receipt.attempts, before[0].attempts + 1);
        assert!(inner.store.wire_queue_guarded(receipt).unwrap());
        let captures = {
            let screen = lock(&host.screen);
            assert!(screen.busy_captures > 0);
            assert_eq!(screen.writes.len(), 1);
            let paste = &screen.writes[0];
            assert!(paste.starts_with("\x1b[200~"));
            assert!(paste.contains(message.as_str()));
            assert!(paste.ends_with("\x1b[201~"));
            screen.captures
        };
        inner.poll_retained_fences(At::from_unix_millis(due + delay));
        {
            let screen = lock(&host.screen);
            assert_eq!(screen.captures, captures);
            assert_eq!(screen.writes.len(), 1);
        }
        host.stop();
    }

    fn exercise_timed_recovery_hosted_busy_backlog(exhaust_busy_parks: bool) {
        let _env_lock = lock(&crate::dispatcher::TMUX_ENV_LOCK);
        let (tmp, mut inner) = production_recovery_rig();
        Arc::get_mut(&mut inner).unwrap().config.home_override = None;
        let host = hosted_claude_recovery_fixture(&inner, &tmp, "Held.claude", true);
        let _scope = crate::runtime_context::pin(host.endpoint.clone(), None);
        let screen_state = &host.screen;
        let listener = &host.listener;
        let (first, since) = hold_recovery_mail(&inner);
        let first_receipt = inner.store.list_wire_receipts(&first).unwrap().remove(0);
        enable_hosted_recovery_guard(&inner, &first_receipt);
        let admit_tail = |n| {
            let (response, _) = inner.handle_local_request(LocalRequest::Send {
                args: SendWireArgs {
                    id: Some(MessageId(fl_core::ids::seq_iri(n))),
                    ..mail("held", "later")
                },
            });
            let LocalResponse::Sent { message, .. } = response else {
                panic!("held input was not stored: {response:?}");
            };
            message.id
        };
        let second = admit_tail(2);
        let third = admit_tail(1);
        assert!(third < second && second < first);
        record_prior_attempt_for_held_job(&inner, &second);

        inner.poll_retained_fences(At::from_unix_millis(since.unix_millis() + 300_000));
        wait_on_recovery(|| {
            !inner
                .diagnostics_snapshot()
                .fence_recovery_attempts
                .is_empty()
        });
        assert_eq!(
            inner.diagnostics_snapshot().fence_recovery_attempts[0].outcome,
            FenceRecoveryOutcome::Released,
            "fixture capture state: {:?}",
            lock(screen_state)
        );
        wait_on_recovery(|| {
            lock(&inner.dispatch_queues)
                .get("held")
                .is_none_or(|queue| queue.composer_retry_at.is_some())
        });
        assert!(!inner.is_recipient_fenced("held"));
        let status = inner.diagnostics_snapshot();
        assert!(status.records.is_empty() && status.fence_recovery_attention.is_empty());
        assert_eq!(status.fence_recovery_attempts.len(), 1);
        assert_eq!(
            listener.accept().unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        {
            let screen = lock(screen_state);
            assert_eq!(screen.writes.len(), 2);
            assert!(screen.writes[0].contains(first.as_str()));
            assert!(screen.writes[0].contains(TIMED_FENCE_REDELIVERY_NOTICE));
            assert_eq!(screen.writes[1], "\r");
            assert!(screen.busy_captures > 0);
        }

        const BUSY_POLLS: u32 = 13;
        if exhaust_busy_parks {
            let busy_since = lock(&inner.dispatch_queues)["held"]
                .composer_busy_since
                .clone();
            assert!(busy_since.is_some());
            // The first park is already in place. Revisit each parked head
            // without sleeping for the production backoff.
            for reprobes in 1..=COMPOSER_OCCUPIED_MAX_REPROBES {
                let retry_at = {
                    let queues = lock(&inner.dispatch_queues);
                    let queue = &queues["held"];
                    assert_eq!(queue.composer_reprobes, reprobes);
                    queue.composer_retry_at.clone().unwrap()
                };
                inner.poll_retained_fences(retry_at);
                wait_on_recovery(|| {
                    lock(&inner.dispatch_queues)
                        .get("held")
                        .is_none_or(|queue| {
                            queue.composer_reprobes > reprobes && queue.composer_retry_at.is_some()
                        })
                });
            }

            let status = inner.diagnostics_snapshot();
            assert!(inner.is_recipient_fenced("held"));
            assert_eq!(status.fence_recovery_attempts.len(), 1);
            assert_eq!(
                status.fence_recovery_attention[0].outcome,
                FenceRecoveryOutcome::SeatBusy
            );
            assert_eq!(status.fence_recovery_attention[0].busy_since, busy_since);
            let hold_at = status.records[0].hold_observed_at.unix_millis();
            let delay = inner.fence_recovery_policy.delay_ms;
            for probe in 1..=BUSY_POLLS {
                let due = hold_at + u64::from(probe) * delay;
                inner.poll_retained_fences(At::from_unix_millis(due - 1));
                assert_eq!(
                    inner
                        .diagnostics_snapshot()
                        .fence_recovery_attempts
                        .last()
                        .unwrap()
                        .busy_probe_count,
                    (probe > 1).then_some(probe - 1)
                );
                inner.poll_retained_fences(At::from_unix_millis(due));
                let status = inner.diagnostics_snapshot();
                assert_eq!(status.fence_recovery_attempts.len(), 2);
                let probe_row = &status.fence_recovery_attempts[1];
                assert_eq!(probe_row.outcome, FenceRecoveryOutcome::SeatBusy);
                assert_eq!(probe_row.busy_probe_count, Some(probe));
                assert_eq!(probe_row.at.unix_millis(), due);
                assert_eq!(lock(&inner.fence_recoveries)["held"].attempts, 0);
                let busy = &status.fence_recovery_attention[0];
                assert_eq!(
                    busy.outcome,
                    if probe >= 12 {
                        FenceRecoveryOutcome::SeatBusyProlonged
                    } else {
                        FenceRecoveryOutcome::SeatBusy
                    }
                );
                assert_eq!(busy.busy_since, busy_since);
                assert!(!busy.exhausted);
                assert!(inner.is_recipient_fenced("held"));
            }
            assert_eq!(
                listener.accept().unwrap_err().kind(),
                io::ErrorKind::WouldBlock
            );
            assert_eq!(
                inner.store.list_wire_receipts(&second).unwrap()[0].attempts,
                1
            );
            {
                let mut screen = lock(screen_state);
                assert_eq!(screen.writes.len(), 2);
                assert!(screen.busy_captures > COMPOSER_OCCUPIED_MAX_REPROBES as usize);
                screen.busy = false;
            }
            inner.poll_retained_fences(At::from_unix_millis(
                hold_at + (u64::from(BUSY_POLLS) + 1) * delay,
            ));
            wait_on_recovery(|| {
                lock(&inner.dispatch_queues)
                    .get("held")
                    .is_some_and(|queue| queue.composer_retry_at.is_some())
            });
            let status = inner.diagnostics_snapshot();
            assert_eq!(status.fence_recovery_attempts.len(), 3);
            let replay = status.fence_recovery_attempts.last().unwrap();
            assert_eq!(replay.attempt, 1);
            assert_eq!(replay.outcome, FenceRecoveryOutcome::Released);
            assert!(!inner.is_recipient_fenced("held"));
            let screen = lock(screen_state);
            assert_eq!(screen.writes.len(), 4);
            assert!(screen.writes[2].contains(second.as_str()));
            assert!(screen.writes[2].contains(TIMED_FENCE_REDELIVERY_NOTICE));
            assert_eq!(screen.writes[3], "\r");
        }

        lock(screen_state).busy = false;
        let retry_at = lock(&inner.dispatch_queues)["held"]
            .composer_retry_at
            .clone()
            .unwrap();
        inner.poll_retained_fences(retry_at);
        wait_on_recovery(|| !lock(&inner.dispatch_queues).contains_key("held"));
        if !exhaust_busy_parks {
            assert_hosted_claude_peer_delivery(listener, &second, true);
        }
        assert_hosted_claude_peer_delivery(listener, &third, false);
        for id in [&second, &third] {
            assert_eq!(
                inner.store.list_wire_receipts(id).unwrap()[0].status,
                if exhaust_busy_parks && id == &second {
                    DeliveryStatus::Acked
                } else {
                    DeliveryStatus::Delivered
                }
            );
        }
        assert_eq!(
            listener.accept().unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        assert_eq!(
            inner.diagnostics_snapshot().fence_recovery_attempts.len(),
            if exhaust_busy_parks { 3 } else { 1 }
        );
        assert_eq!(
            lock(screen_state).writes.len(),
            if exhaust_busy_parks { 4 } else { 2 }
        );
        host.stop();
    }

    fn assert_hosted_claude_peer_delivery(
        listener: &crate::test_isolation::RegisteredUnixListener,
        id: &MessageId,
        already_attempted: bool,
    ) {
        let (socket, _) = listener.accept().unwrap();
        let user_frame: serde_json::Value =
            serde_json::from_str(&BufReader::new(socket).lines().nth(1).unwrap().unwrap()).unwrap();
        let body = user_frame["message"]["content"].as_str().unwrap();
        assert!(body.contains(id.as_str()), "{body}");
        assert_eq!(
            body.contains(TIMED_FENCE_REDELIVERY_NOTICE),
            already_attempted
        );
    }

    #[test]
    fn timed_fence_recovery_resumes_admitted_unread_in_order_with_notice() {
        let (_tmp, inner, listener, first, since) = timed_recovery_fixture();
        let (not_admitted, _) = inner.store.send_wire(mail("held", "unrelated")).unwrap();
        let (response, _) = inner.handle_local_request(LocalRequest::Send {
            args: SendWireArgs {
                id: Some(MessageId(fl_core::ids::seq_iri(1))),
                ..mail("held", "later")
            },
        });
        let LocalResponse::Sent { message, .. } = response else {
            panic!("held input was not stored: {response:?}");
        };
        let second = message.id;
        assert!(
            second < first,
            "store ID order differs from admission order"
        );
        *lock(&inner.fence_recovery_probe_hook) = Some(Box::new(|| {
            RecoveryReadiness::Ready(crate::dispatcher::RecoveryTarget::FixtureWebhook)
        }));
        let due = since.unix_millis() + 300_000;
        inner.poll_retained_fences(At::from_unix_millis(due - 1));
        assert!(lock(&inner.overflow_recipients).contains("held"));
        assert_eq!(
            listener.accept().unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        inner.poll_retained_fences(At::from_unix_millis(due));

        let deadline = Instant::now() + Duration::from_secs(3);
        let mut received = Vec::<WireMessage>::new();
        while received.len() < 2 && Instant::now() < deadline {
            if let Ok((stream, _)) = listener.accept() {
                let mut line = String::new();
                BufReader::new(stream).read_line(&mut line).unwrap();
                received.push(serde_json::from_str(&line).unwrap());
            } else {
                std::thread::sleep(Duration::from_millis(10));
            }
        }
        assert_eq!(
            received.iter().map(|msg| &msg.id).collect::<Vec<_>>(),
            vec![&first, &second]
        );
        assert!(
            received[0]
                .body
                .contains("redelivery after timed fence recovery")
        );
        assert_eq!(received[1].body, "body");
        assert_eq!(
            inner.store.get_wire_message(&first).unwrap().unwrap().body,
            "body"
        );
        assert_eq!(
            inner.store.list_wire_receipts(&not_admitted.id).unwrap()[0].attempts,
            0
        );
        while lock(&inner.overflow_recipients).contains("held") && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(!lock(&inner.overflow_recipients).contains("held"));
    }

    #[test]
    fn timed_fence_recovery_busy_reprobes_do_not_starve_older_eligible_fences() {
        let (tmp, mut inner) = fault_rig();
        Arc::get_mut(&mut inner)
            .unwrap()
            .fence_recovery_policy
            .delay_ms = 1_000;
        let socket_path = tmp.path().join("busy-reprobes.sock");
        let listener = crate::test_isolation::bind_unix_fixture(&socket_path).unwrap();
        listener.set_nonblocking(true).unwrap();
        let recipients = ["agent-a", "agent-b", "agent-c", "agent-d", "agent-e"];
        with_transport(Err("initial delivery uncertain".into()), || {
            for recipient in recipients {
                lock(&inner.routes).upsert_explicit(
                    recipient,
                    VendorRoute::Webhook {
                        socket_path: socket_path.clone(),
                    },
                    now_at(),
                );
                run_fault_job(&inner, recipient);
            }
        });
        *lock(&inner.fence_recovery_probe_hook) = Some(Box::new(|| {
            RecoveryReadiness::Hold(FenceRecoveryOutcome::SeatBusy)
        }));
        let since = 100_000;
        for state in lock(&inner.fence_recoveries).values_mut() {
            state.since = At::from_unix_millis(since);
        }

        inner.poll_retained_fences(At::from_unix_millis(since + 1_000));
        let attempts = inner.diagnostics_snapshot().fence_recovery_attempts;
        assert_eq!(attempts.len(), MAX_FENCE_PROBES_PER_POLL);
        assert!(attempts.iter().all(|row| row.recipient != "agent-e"));

        // The first four are due again by this tick. The last recipient has
        // waited longer and must be probed before those busy seats retry.
        inner.poll_retained_fences(At::from_unix_millis(since + 3_000));
        let attempts = inner.diagnostics_snapshot().fence_recovery_attempts;
        assert_eq!(attempts.len(), recipients.len());
        assert_eq!(
            attempts
                .iter()
                .map(|row| (row.recipient.as_str(), row.busy_probe_count))
                .collect::<Vec<_>>(),
            [
                ("agent-d", Some(1)),
                ("agent-e", Some(1)),
                ("agent-a", Some(2)),
                ("agent-b", Some(2)),
                ("agent-c", Some(2)),
            ]
        );
        assert!(
            attempts
                .iter()
                .all(|row| { row.attempt == 1 && row.outcome == FenceRecoveryOutcome::SeatBusy })
        );
        assert!(
            recipients
                .iter()
                .all(|name| inner.is_recipient_fenced(name))
        );
        assert_eq!(
            listener.accept().unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
    }

    #[test]
    fn timed_fence_recovery_refunds_worker_busy_and_resets_streak_on_other_outcomes() {
        let (_tmp, mut inner, listener, first, since) = timed_recovery_fixture();
        Arc::get_mut(&mut inner)
            .unwrap()
            .fence_recovery_policy
            .delay_ms = 31_000;
        let mut call = 0;
        *lock(&inner.fence_recovery_probe_hook) = Some(Box::new(move || {
            call += 1;
            match call {
                // The twelfth timed poll sees readiness, but its worker's
                // second read-only check sees busy before attempting delivery.
                12 => RecoveryReadiness::Ready(RecoveryTarget::FixtureWebhook),
                15 => RecoveryReadiness::Hold(FenceRecoveryOutcome::Inconclusive),
                _ => RecoveryReadiness::Hold(FenceRecoveryOutcome::SeatBusy),
            }
        }));
        let delay = inner.fence_recovery_policy.delay_ms;
        let due = |period| At::from_unix_millis(since.unix_millis() + period * delay);
        for period in 1..=12 {
            inner.poll_retained_fences(due(period));
        }
        wait_on_recovery(|| !lock(&inner.dispatch_queues).contains_key("held"));
        let diagnostics = inner.diagnostics_snapshot();
        assert_eq!(diagnostics.fence_recovery_attempts.len(), 1);
        let probe_row = &diagnostics.fence_recovery_attempts[0];
        assert_eq!(probe_row.attempt, 1);
        assert_eq!(probe_row.outcome, FenceRecoveryOutcome::SeatBusy);
        assert_eq!(probe_row.busy_probe_count, Some(12));
        let busy = &diagnostics.fence_recovery_attention[0];
        assert_eq!(busy.outcome, FenceRecoveryOutcome::SeatBusyProlonged);
        assert_eq!(busy.busy_since, Some(due(1)));
        assert_eq!(busy.busy_elapsed_ms, Some(341_000));
        assert_eq!(busy.reason_label(), "seat has been in a turn for 5m 41s");
        assert_eq!(lock(&inner.fence_recoveries)["held"].attempts, 0);

        inner.poll_retained_fences(due(13));
        let diagnostics = inner.diagnostics_snapshot();
        let busy = &diagnostics.fence_recovery_attention[0];
        assert_eq!(busy.busy_since, Some(due(1)));
        assert_eq!(busy.busy_elapsed_ms, Some(372_000));

        inner.poll_retained_fences(due(14));
        let diagnostics = inner.diagnostics_snapshot();
        assert_eq!(
            diagnostics.fence_recovery_attention[0].outcome,
            FenceRecoveryOutcome::Inconclusive
        );
        assert_eq!(diagnostics.fence_recovery_attention[0].busy_since, None);
        assert_eq!(
            diagnostics.fence_recovery_attention[0].busy_elapsed_ms,
            None
        );
        assert_eq!(lock(&inner.fence_recoveries)["held"].attempts, 1);

        inner.poll_retained_fences(due(15));
        let diagnostics = inner.diagnostics_snapshot();
        assert_eq!(diagnostics.fence_recovery_attempts.len(), 3);
        assert_eq!(
            diagnostics.fence_recovery_attempts[2].busy_probe_count,
            Some(1)
        );
        assert_eq!(
            diagnostics.fence_recovery_attention[0].outcome,
            FenceRecoveryOutcome::SeatBusy
        );
        assert_eq!(
            diagnostics.fence_recovery_attention[0].busy_since,
            Some(due(15))
        );
        assert_eq!(lock(&inner.fence_recoveries)["held"].attempts, 1);
        assert_eq!(
            listener.accept().unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        assert_eq!(
            inner.store.list_wire_receipts(&first).unwrap()[0].attempts,
            1
        );
    }

    fn exhausted_session_busy_fence(
        max_attempts: u32,
    ) -> (
        TempDir,
        Arc<DaemonInner<FaultStore>>,
        crate::test_isolation::RegisteredUnixListener,
        MessageId,
    ) {
        let (tmp, mut inner) = fault_rig();
        Arc::get_mut(&mut inner)
            .unwrap()
            .fence_recovery_policy
            .max_attempts = max_attempts;
        let socket_path = tmp.path().join("exhausted-session-busy.sock");
        let listener = crate::test_isolation::bind_unix_fixture(&socket_path).unwrap();
        listener.set_nonblocking(true).unwrap();
        let now = now_at();
        lock(&inner.routes).upsert_explicit(
            "held",
            VendorRoute::Webhook { socket_path },
            now.clone(),
        );
        let route = lock(&inner.routes).get("held").unwrap().clone();
        let (mail, _) = inner.store.send_wire(mail("held", "session busy")).unwrap();
        inner
            .store
            .update_wire_receipt(&mail.id, "held", DeliveryStatus::Pending, true, now.clone())
            .unwrap()
            .unwrap();
        // Start from the final ordinary park after a timed release. The
        // unsupported probe route lets ordinary dispatch run. The transport
        // seam supplies Claude's zero-key session-busy return to the real
        // dispatch report, receipt update and queue worker.
        assert!(matches!(
            inner.probe_fence_recovery_route("held", Some(&route)),
            Err(FenceRecoveryOutcome::UnsupportedRoute)
        ));
        lock(&inner.dispatch_queues).insert(
            "held".into(),
            RecipientDispatchQueue {
                pending: VecDeque::from([QueuedDelivery::new(mail.id.clone(), now.clone())]),
                worker_active: true,
                released_route: Some(route),
                composer_reprobes: COMPOSER_OCCUPIED_MAX_REPROBES,
                composer_busy_since: Some(now),
                ..Default::default()
            },
        );
        let busy = "composer_occupied_by_non_wire_input: session_busy: Claude session is not idle; holding delivery without sending keys";
        assert!(crate::dispatcher::is_composer_session_busy_error(busy));
        with_transport(Err(busy.into()), || {
            Arc::clone(&inner).run_recipient_queue("held".into())
        });
        assert_eq!(TRANSPORT_CALLS.with(std::cell::Cell::get), 1);
        assert!(inner.is_recipient_fenced("held"));
        let diagnostics = inner.diagnostics_snapshot();
        assert_eq!(diagnostics.records[0].route_observations.len(), 1);
        assert_eq!(
            diagnostics.records[0].decisive_reason,
            FenceReason::ComposerOccupiedByNonWireInput
        );
        assert_eq!(
            inner.store.list_wire_receipts(&mail.id).unwrap()[0].attempts,
            1
        );
        assert_eq!(
            listener.accept().unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        (tmp, inner, listener, mail.id)
    }

    #[test]
    fn timed_fence_recovery_exhausted_session_busy_respects_disabled_policy() {
        let (_tmp, inner, listener, first) = exhausted_session_busy_fence(0);
        *lock(&inner.fence_recovery_probe_hook) =
            Some(Box::new(|| panic!("disabled recovery probed")));
        let since = lock(&inner.fence_recoveries)["held"].since.unix_millis();
        let delay = inner.fence_recovery_policy.delay_ms;
        inner.poll_retained_fences(At::from_unix_millis(since + delay));
        inner.poll_retained_fences(At::from_unix_millis(since + delay * 20));
        let diagnostics = inner.diagnostics_snapshot();
        assert!(diagnostics.fence_recovery_attempts.is_empty());
        assert_eq!(
            diagnostics.fence_recovery_attention[0].outcome,
            FenceRecoveryOutcome::RecoveryDisabled
        );
        assert!(inner.is_recipient_fenced("held"));
        assert_eq!(
            inner.store.list_wire_receipts(&first).unwrap()[0].attempts,
            1
        );
        assert_eq!(
            listener.accept().unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
    }

    #[test]
    fn timed_fence_recovery_exhausted_session_busy_can_resume_after_ack() {
        let (_tmp, inner, listener, first) =
            exhausted_session_busy_fence(DEFAULT_FENCE_RECOVERY_MAX_ATTEMPTS);
        let diagnostics = inner.diagnostics_snapshot();
        assert_eq!(
            diagnostics.fence_recovery_attention[0].outcome,
            FenceRecoveryOutcome::SeatBusy
        );
        assert!(diagnostics.fence_recovery_attention[0].busy_since.is_some());
        let tail = send_to_held_recipient(&inner, "waiting for the ACK");
        let (response, _) = inner.handle_local_request(LocalRequest::Ack {
            recipient: "held".into(),
            message_ids: vec![first],
        });
        assert!(matches!(response, LocalResponse::Acked { .. }));
        wait_on_recovery(|| !lock(&inner.dispatch_queues).contains_key("held"));
        assert!(!inner.is_recipient_fenced("held"));
        assert!(
            inner
                .diagnostics_snapshot()
                .fence_recovery_attention
                .is_empty()
        );
        let (stream, _) = listener.accept().unwrap();
        let mut line = String::new();
        BufReader::new(stream).read_line(&mut line).unwrap();
        let delivered: WireMessage = serde_json::from_str(&line).unwrap();
        assert_eq!(delivered.id, tail);
        assert_eq!(
            listener.accept().unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
    }

    #[test]
    fn timed_fence_recovery_bounds_dead_route_probes_and_sends_nothing() {
        let (_tmp, inner, listener, first, since) = timed_recovery_fixture();
        let probes = Arc::new(AtomicUsize::new(0));
        let count = Arc::clone(&probes);
        *lock(&inner.fence_recovery_probe_hook) = Some(Box::new(move || {
            count.fetch_add(1, Ordering::SeqCst);
            RecoveryReadiness::Hold(FenceRecoveryOutcome::DeadRoute)
        }));
        for period in 1..=5 {
            let tick = At::from_unix_millis(since.unix_millis() + period * 300_000);
            inner.poll_retained_fences(tick.clone());
            inner.poll_retained_fences(tick);
        }

        assert_eq!(probes.load(Ordering::SeqCst), 3);
        assert!(lock(&inner.overflow_recipients).contains("held"));
        assert_eq!(
            listener.accept().unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        assert_eq!(
            inner.store.list_wire_receipts(&first).unwrap()[0].attempts,
            1
        );
        let diagnostics = serde_json::to_value(inner.diagnostics_snapshot()).unwrap();
        assert!(diagnostics.to_string().contains("dead_route"));
        assert!(diagnostics.to_string().contains("\"exhausted\":true"));
    }

    #[test]
    fn timed_fence_recovery_discards_probe_when_registration_identity_changes() {
        let (tmp, inner, listener, first, since) = timed_recovery_fixture();
        let replacement_path = tmp.path().join("timed-replay-replacement.sock");
        let replacement = crate::test_isolation::bind_unix_fixture(&replacement_path).unwrap();
        replacement.set_nonblocking(true).unwrap();
        let daemon = Arc::downgrade(&inner);
        *lock(&inner.fence_recovery_probe_hook) = Some(Box::new(move || {
            let inner = daemon.upgrade().unwrap();
            lock(&inner.routes).upsert_explicit(
                "held",
                VendorRoute::Webhook {
                    socket_path: replacement_path.clone(),
                },
                now_at(),
            );
            RecoveryReadiness::Ready(crate::dispatcher::RecoveryTarget::FixtureWebhook)
        }));
        inner.poll_retained_fences(At::from_unix_millis(since.unix_millis() + 300_000));

        assert!(lock(&inner.overflow_recipients).contains("held"));
        assert_eq!(
            listener.accept().unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        assert_eq!(
            replacement.accept().unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        assert_eq!(
            inner.store.list_wire_receipts(&first).unwrap()[0].attempts,
            1
        );
    }

    #[test]
    fn timed_fence_recovery_yields_to_winning_registration_during_replay() {
        let (tmp, inner, listener, first, since) = timed_recovery_fixture();
        let replacement_path = tmp.path().join("timed-replay-winner.sock");
        let replacement = crate::test_isolation::bind_unix_fixture(&replacement_path).unwrap();
        replacement.set_nonblocking(true).unwrap();
        let (replaying_tx, replaying_rx) = mpsc::channel();
        let (resume_tx, resume_rx) = mpsc::channel();
        let mut probes = 0;
        *lock(&inner.fence_recovery_probe_hook) = Some(Box::new(move || {
            probes += 1;
            if probes == 2 {
                replaying_tx.send(()).unwrap();
                resume_rx.recv_timeout(Duration::from_secs(5)).unwrap();
            }
            RecoveryReadiness::Ready(crate::dispatcher::RecoveryTarget::FixtureWebhook)
        }));
        let due = At::from_unix_millis(since.unix_millis() + 300_000);
        inner.poll_retained_fences(due.clone());
        replaying_rx.recv_timeout(Duration::from_secs(5)).unwrap();
        assert!(lock(&inner.overflow_recipients).contains("held"));

        let (response, _) = inner.handle_local_request(LocalRequest::RegisterRoute {
            persona: "held".into(),
            route: VendorRoute::Webhook {
                socket_path: replacement_path,
            },
            explicit: true,
            replace: true,
            hosted_id: None,
            hydration_generation: None,
            hosted_session_verified: false,
            unverified_process: false,
        });
        assert!(matches!(response, LocalResponse::RouteRegistered));
        resume_tx.send(()).unwrap();

        let deadline = Instant::now() + Duration::from_secs(5);
        let stream = loop {
            inner.poll_retained_fences(due.clone());
            match replacement.accept() {
                Ok((stream, _)) => break stream,
                Err(error)
                    if error.kind() == io::ErrorKind::WouldBlock && Instant::now() < deadline =>
                {
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(error) => panic!("winning registration did not resume dispatch: {error}"),
            }
        };
        let mut line = String::new();
        BufReader::new(stream).read_line(&mut line).unwrap();
        let delivered: WireMessage = serde_json::from_str(&line).unwrap();
        assert_eq!(delivered.id, first);
        assert_eq!(
            listener.accept().unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
    }

    #[test]
    fn timed_fence_recovery_keeps_budget_after_an_unsuccessful_replay() {
        let (_tmp, inner, listener, first, since) = timed_recovery_fixture();
        drop(listener);
        *lock(&inner.fence_recovery_probe_hook) = Some(Box::new(|| {
            RecoveryReadiness::Ready(crate::dispatcher::RecoveryTarget::FixtureWebhook)
        }));
        for attempt in 1..=3 {
            inner.poll_retained_fences(At::from_unix_millis(
                since.unix_millis() + attempt * 300_000,
            ));
            let deadline = Instant::now() + Duration::from_secs(3);
            while inner.diagnostics_snapshot().fence_recovery_attempts.len() < attempt as usize
                && Instant::now() < deadline
            {
                std::thread::sleep(Duration::from_millis(10));
            }
            let snapshot = inner.diagnostics_snapshot();
            let row = snapshot
                .fence_recovery_attempts
                .last()
                .expect("replay result");
            assert_eq!(u64::from(row.attempt), attempt);
            assert_eq!(row.outcome, FenceRecoveryOutcome::ReplayFailed);
            assert!(lock(&inner.overflow_recipients).contains("held"));
        }

        inner.poll_retained_fences(At::from_unix_millis(since.unix_millis() + 1_200_000));
        let snapshot = inner.diagnostics_snapshot();
        assert_eq!(snapshot.fence_recovery_attempts.len(), 3);
        assert!(snapshot.fence_recovery_attention[0].exhausted);
        assert_eq!(
            inner.store.list_wire_receipts(&first).unwrap()[0].attempts,
            4
        );
    }

    #[test]
    fn timed_fence_recovery_transport_failure_preserves_ack_release() {
        let (_tmp, inner, listener, first, since) = timed_recovery_fixture();
        let acked_while_held = send_to_held_recipient(&inner, "read manually while held");
        let tail = send_to_held_recipient(&inner, "waiting for the ACK to resume dispatch");
        let socket = listener
            .local_addr()
            .unwrap()
            .as_pathname()
            .unwrap()
            .to_path_buf();
        let failed_socket = crate::test_isolation::register_unix_socket(&socket).unwrap();
        drop(listener);
        *lock(&inner.fence_recovery_probe_hook) = Some(Box::new(|| {
            RecoveryReadiness::Ready(RecoveryTarget::FixtureWebhook)
        }));
        inner.poll_retained_fences(At::from_unix_millis(since.unix_millis() + 300_000));
        wait_on_recovery(|| !lock(&inner.dispatch_queues).contains_key("held"));
        assert_eq!(
            inner.diagnostics_snapshot().fence_recovery_attempts[0].outcome,
            FenceRecoveryOutcome::ReplayFailed
        );
        assert_eq!(
            inner.store.list_wire_receipts(&first).unwrap()[0].attempts,
            2
        );

        drop(failed_socket);
        std::fs::remove_file(&socket).unwrap();
        let listener = crate::test_isolation::bind_unix_fixture(&socket).unwrap();
        listener.set_nonblocking(true).unwrap();
        let (response, _) = inner.handle_local_request(LocalRequest::Ack {
            recipient: "held".into(),
            message_ids: vec![acked_while_held],
        });
        assert!(matches!(response, LocalResponse::Acked { .. }));
        assert!(inner.is_recipient_fenced("held"));
        assert_eq!(
            listener.accept().unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );

        let (response, _) = inner.handle_local_request(LocalRequest::Ack {
            recipient: "held".into(),
            message_ids: vec![first],
        });
        assert!(matches!(response, LocalResponse::Acked { .. }));
        wait_on_recovery(|| !lock(&inner.dispatch_queues).contains_key("held"));
        assert!(!inner.is_recipient_fenced("held"));
        assert!(
            inner
                .diagnostics_snapshot()
                .fence_recovery_attention
                .is_empty()
        );
        let (stream, _) = listener.accept().unwrap();
        let mut line = String::new();
        BufReader::new(stream).read_line(&mut line).unwrap();
        let delivered: WireMessage = serde_json::from_str(&line).unwrap();
        assert_eq!(delivered.id, tail);
        assert_eq!(
            listener.accept().unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
    }

    #[test]
    fn timed_fence_recovery_validates_hosted_generation_and_hydration() {
        use fl_core::state::{MergeMode, RuntimeEntry, SensitivityPatch, UpsertStateArgs};
        let rig = rig();
        let store = rig.inner.store.as_ref();
        let route = RouteEntry {
            persona: "held".into(),
            route: VendorRoute::Codex {
                thread_id: "018f1e22-9b8b-761c-8c07-b95a99913201".into(),
                cwd: None,
            },
            updated_at: At::from_unix_millis(1),
            identity_at: None,
            explicit: true,
            hosted_id: Some("codex:held".into()),
            hydration_generation: Some("gen-2".into()),
            registered_hosted_native_id: None,
            external_rebind_from: None,
            pid_start_time: None,
        };
        let write_record = |at, generation, hydration| {
            store
                .upsert_state(UpsertStateArgs {
                    scope: StateScope::Workspace,
                    slug: "hosted-session-codex-held".into(),
                    sensitivity: SensitivityPatch::Inherit,
                    payload: StatePayload::Runtime(RuntimeEntry {
                        value: serde_json::json!({
                            "session_id": "codex:held",
                            "persona": "Held",
                            "vendor": "codex",
                            "hosted": true,
                            "host_session_id": "Held.codex",
                            "status": "running",
                            "hydration_generation": generation,
                            "hydration_status": hydration,
                            "runtime_leader_pid": 42,
                            "vendor_session_id": "018f1e22-9b8b-761c-8c07-b95a99913201"
                        }),
                        merge_mode: MergeMode::LastWriter,
                    }),
                    at: At::from_unix_millis(at),
                    by: "test".into(),
                })
                .unwrap();
        };

        write_record(1, "gen-1", "confirmed");
        assert_eq!(
            recovery_host_session(store, "held", &route),
            Err(FenceRecoveryOutcome::HostedBindingUnavailable)
        );
        write_record(2, "gen-2", "unconfirmed");
        assert_eq!(
            recovery_host_session(store, "held", &route),
            Ok(Some(RecoveryHostBinding {
                session_id: "Held.codex".into(),
                runtime_leader_pid: Some(42),
                startup_confirmed: false,
            }))
        );
        write_record(3, "gen-2", "confirmed");
        assert_eq!(
            recovery_host_session(store, "held", &route),
            Ok(Some(RecoveryHostBinding {
                session_id: "Held.codex".into(),
                runtime_leader_pid: Some(42),
                startup_confirmed: true,
            }))
        );
    }

    #[test]
    fn retained_fence_recovery_reports_proven_startup_blockers() {
        use FenceRecoveryOutcome::{DialogWaiting, Inconclusive, UnconfirmedStartup, VendorSignIn};

        assert_eq!(
            readiness_result(RecoveryReadiness::Hold(VendorSignIn), false),
            Err(VendorSignIn)
        );
        assert_eq!(
            readiness_result(RecoveryReadiness::Hold(DialogWaiting), false),
            Err(DialogWaiting)
        );
        assert_eq!(
            readiness_result(RecoveryReadiness::Hold(Inconclusive), false),
            Err(UnconfirmedStartup)
        );
        assert_eq!(
            readiness_result(
                RecoveryReadiness::Ready(RecoveryTarget::FixtureWebhook),
                false
            ),
            Err(UnconfirmedStartup)
        );
    }

    #[test]
    fn remodel_new_vendor_route_releases_fence_and_redelivers_pending() {
        let (tmp, inner) = fault_rig();
        lock(&inner.store.writes).push_back(Fault::Error);
        with_transport(Ok(()), || {
            let first_id = run_fault_job(&inner, "held");
            assert!(lock(&inner.overflow_recipients).contains("held"));
            // A second message arrives while fenced: stored, never dispatched.
            let (second, _) = inner.store.send_wire(mail("held", "second")).unwrap();
            let second_id = second.id.clone();

            // Remodel: a new vendor route replaces the old Codex route (`--replace`).
            let socket = tmp.path().join("remodel.sock");
            let listener = crate::test_isolation::bind_unix_fixture(&socket).unwrap();
            listener.set_nonblocking(true).unwrap();
            let (response, _) = inner.handle_local_request(LocalRequest::RegisterRoute {
                persona: "held".into(),
                route: VendorRoute::Webhook {
                    socket_path: socket,
                },
                explicit: true,
                replace: true,
                hosted_id: None,
                hydration_generation: None,
                hosted_session_verified: false,
                unverified_process: false,
            });
            assert!(matches!(response, LocalResponse::RouteRegistered));
            assert!(
                !lock(&inner.overflow_recipients).contains("held"),
                "fence from the dead old route must not block the remodelled session"
            );
            // Both pending messages are delivered to the new route, in order.
            let deadline = Instant::now() + Duration::from_secs(5);
            let mut received = Vec::new();
            while received.len() < 2 && Instant::now() < deadline {
                if let Ok((stream, _)) = listener.accept() {
                    let mut line = String::new();
                    BufReader::new(stream).read_line(&mut line).unwrap();
                    received.push(serde_json::from_str::<WireMessage>(&line).unwrap().id);
                } else {
                    std::thread::sleep(Duration::from_millis(10));
                }
            }
            assert_eq!(received, vec![first_id, second_id]);
        });
    }

    #[test]
    fn unregister_then_register_new_vendor_releases_fence_b2() {
        let (_tmp, inner) = fault_rig();
        lock(&inner.store.writes).push_back(Fault::Error);
        with_transport(Ok(()), || {
            let _first = run_fault_job(&inner, "held");
            assert!(lock(&inner.overflow_recipients).contains("held"));
            let (r, _) = inner.handle_local_request(LocalRequest::UnregisterRoute {
                persona: "held".into(),
            });
            assert!(matches!(r, LocalResponse::RouteUnregistered));
            assert!(
                lock(&inner.overflow_recipients).contains("held"),
                "unregister alone keeps fence"
            );
            let (r, _) = inner.handle_local_request(LocalRequest::register(
                "held",
                VendorRoute::Claude {
                    pid: 0,
                    session_id: "new-claude".into(),
                    socket_path: std::path::PathBuf::from("/tmp/x.sock"),
                    key_path: None,
                },
                true,
            ));
            assert!(matches!(r, LocalResponse::RouteRegistered));
            assert!(
                !lock(&inner.overflow_recipients).contains("held"),
                "register after unregister must release fence (B2 remodel)"
            );
            assert!(
                inner
                    .diagnostics_snapshot()
                    .records
                    .iter()
                    .all(|r| r.recipient.as_deref() != Some("held")),
                "S6 diagnostics cleared"
            );
        });
    }

    #[test]
    fn same_vendor_new_session_without_replace_releases_fence() {
        let (_tmp, inner) = fault_rig();
        lock(&inner.store.writes).push_back(Fault::Error);
        with_transport(Ok(()), || {
            let _first = run_fault_job(&inner, "held");
            assert!(lock(&inner.overflow_recipients).contains("held"));
            // Same-identity passive re-registration keeps the fence.
            let (response, _) = inner.handle_local_request(LocalRequest::register(
                "held",
                VendorRoute::Codex {
                    thread_id: "SESSION_SECRET".into(),
                    cwd: Some("/CWD_SECRET".into()),
                },
                false,
            ));
            assert!(matches!(response, LocalResponse::RouteRegistered));
            assert!(
                lock(&inner.overflow_recipients).contains("held"),
                "same-identity passive re-registration must keep the fence"
            );
            // S2: passive same-vendor new session over a live incumbent does NOT release.
            let (response, _) = inner.handle_local_request(LocalRequest::register(
                "held",
                VendorRoute::Codex {
                    thread_id: "new-session".into(),
                    cwd: None,
                },
                false,
            ));
            assert!(matches!(response, LocalResponse::RouteRegistered));
            assert!(
                lock(&inner.overflow_recipients).contains("held"),
                "passive same-vendor registration must keep the fence (S2)"
            );
            // Explicit registration with the new identity does release.
            let (response, _) = inner.handle_local_request(LocalRequest::register(
                "held",
                VendorRoute::Codex {
                    thread_id: "new-session".into(),
                    cwd: None,
                },
                true,
            ));
            assert!(matches!(response, LocalResponse::RouteRegistered));
            assert!(
                !lock(&inner.overflow_recipients).contains("held"),
                "explicit new-session registration must release the old fence (S2)"
            );
        });
    }

    #[test]
    fn diagnostics_fence_and_snapshot_are_atomic() {
        let rig = rig();
        rig.inner
            .fail_next_worker_spawn
            .store(true, Ordering::SeqCst);
        let (msg, receipts) = rig.inner.store.send_wire(mail("atomic", "stored")).unwrap();
        let guard = lock(&rig.inner.dispatch_diagnostics);
        let owner = Arc::clone(&rig.inner);
        let (done_tx, done_rx) = mpsc::channel();
        let worker = std::thread::spawn(move || {
            assert!(
                owner
                    .schedule_dispatch(&msg, &receipts, now_at(), &mut Vec::new())
                    .is_err()
            );
            done_tx.send(()).unwrap();
        });
        let deadline = Instant::now() + Duration::from_secs(3);
        while rig.inner.dispatch_queues.try_lock().is_ok() {
            assert!(Instant::now() < deadline);
            std::thread::yield_now();
        }
        assert!(guard.snapshot.records.is_empty());
        assert!(done_rx.recv_timeout(Duration::from_millis(20)).is_err());
        drop(guard);
        done_rx.recv_timeout(Duration::from_secs(3)).unwrap();
        worker.join().unwrap();
        assert!(lock(&rig.inner.overflow_recipients).contains("atomic"));
        assert_eq!(
            rig.inner.diagnostics_snapshot().records[0]
                .recipient
                .as_deref(),
            Some("atomic")
        );
    }

    #[test]
    fn diagnostics_ordinary_no_route_exit_has_no_hold() {
        let rig = rig();
        let (msg, _) = rig
            .inner
            .store
            .send_wire(mail("offline", "pending"))
            .unwrap();
        lock(&rig.inner.dispatch_queues).insert(
            "offline".into(),
            RecipientDispatchQueue {
                pending: VecDeque::from([QueuedDelivery::new(msg.id, At::from_unix_millis(1))]),
                worker_active: true,
                ..Default::default()
            },
        );
        Arc::clone(&rig.inner).run_recipient_queue("offline".into());
        assert!(rig.inner.diagnostics_snapshot().records.is_empty());
        assert!(lock(&rig.inner.overflow_recipients).is_empty());
    }

    #[test]
    fn diagnostics_imported_names_keep_scheduler_prefixes_independent() {
        let (_tmp, inner) = fault_rig();
        inner.queue_limit_override.store(0, Ordering::SeqCst);
        let (message, receipts) = inner.store.send_wire(mail("alice", "rejected")).unwrap();
        lock(&inner.store.calls).clear();
        for name in ["alice", " alice ", "\talice\t"] {
            lock(&inner.dispatch_queues).insert(
                name.into(),
                RecipientDispatchQueue {
                    worker_active: true,
                    ..Default::default()
                },
            );
        }
        // Imported receipts preserve their name bytes; bypass send_wire's slug normalization.
        for name in ["Alice", " ALICE ", "\tAlice\t"] {
            let mut receipt = receipts[0].clone();
            receipt.recipient_name = name.into();
            assert!(
                inner
                    .schedule_dispatch(&message, &[receipt], now_at(), &mut Vec::new())
                    .is_err()
            );
        }
        let first = inner.diagnostics_snapshot();
        assert_eq!(first.records.len(), 3);
        assert_eq!(lock(&inner.dispatch_queues).len(), 3);
        assert!(
            lock(&inner.dispatch_queues)
                .values()
                .all(|queue| queue.overflowed)
        );
        assert!(lock(&inner.overflow_recipients).is_empty());
        assert_eq!(first.records[0].recipient.as_deref(), Some("alice"));
        assert!(
            first.records[1..]
                .iter()
                .all(|row| row.recipient_invalid && row.recipient.is_none())
        );
        let evidence = hold_evidence(
            " alice ",
            None,
            SuppressionPhase::RetainedFence,
            FenceReason::WorkerSpawnFailure,
            &DispatchReport::default(),
        );
        {
            let _queues = lock(&inner.dispatch_queues);
            assert!(inner.retain_overflow_fence(" alice ", evidence).is_none());
        }
        let after = inner.diagnostics_snapshot();
        assert_eq!(after.records[0], first.records[0]);
        assert_eq!(after.records[2], first.records[2]);
        let mut promoted = first.records[1].clone();
        promoted.phase = SuppressionPhase::RetainedFence;
        promoted.decisive_reason = FenceReason::WorkerSpawnFailure;
        assert_eq!(after.records[1], promoted);
        assert_eq!(
            promoted.trigger_message_id.as_deref(),
            Some(message.id.as_str())
        );
        assert!(lock(&inner.overflow_recipients).contains(" alice "));
        assert!(!lock(&inner.overflow_recipients).contains("alice"));
        assert!(lock(&inner.store.calls).is_empty());
    }

    #[test]
    fn diagnostics_padded_registration_promotes_only_canonical_prefix_on_spawn_failure() {
        let (_tmp, inner) = fault_rig();
        inner.queue_limit_override.store(1, Ordering::SeqCst);
        let (accepted, _) = inner.store.send_wire(mail("alice", "accepted")).unwrap();
        for name in ["alice", " alice "] {
            lock(&inner.dispatch_queues).insert(
                name.into(),
                RecipientDispatchQueue {
                    pending: VecDeque::from([QueuedDelivery::new(
                        accepted.id.clone(),
                        At::from_unix_millis(1),
                    )]),
                    worker_active: true,
                    ..Default::default()
                },
            );
            let (rejected, mut receipts) =
                inner.store.send_wire(mail("alice", "rejected")).unwrap();
            // Imported receipt names keep raw bytes, independently of route registration.
            receipts[0].recipient_name = name.into();
            assert!(
                inner
                    .schedule_dispatch(&rejected, &receipts, now_at(), &mut Vec::new())
                    .is_err()
            );
        }
        let before = inner.diagnostics_snapshot();
        assert_eq!(before.records.len(), 2);
        assert_eq!(before.records[0].recipient.as_deref(), Some("alice"));
        assert!(before.records[1].recipient_invalid);
        for row in &before.records {
            assert_eq!(row.phase, SuppressionPhase::PrefixDraining);
            assert_eq!(row.first_reason, FenceReason::QueueOverflow);
            assert!(row.trigger_message_id.is_some());
        }
        assert_ne!(
            before.records[0].trigger_message_id,
            before.records[1].trigger_message_id
        );
        {
            let mut queues = lock(&inner.dispatch_queues);
            let canonical = queues.get_mut("alice").unwrap();
            canonical.worker_active = false;
            canonical.waiting_for_route = true;
        }
        inner.fail_next_worker_spawn.store(true, Ordering::SeqCst);
        lock(&inner.store.calls).clear();
        let (response, _) = inner.handle_local_request(LocalRequest::register(
            " ALICE ",
            VendorRoute::Codex {
                thread_id: "registration-session".into(),
                cwd: None,
            },
            true,
        ));
        assert!(matches!(response, LocalResponse::RouteRegistered));
        assert!(lock(&inner.routes).get("alice").unwrap().explicit);
        assert_eq!(
            *lock(&inner.overflow_recipients),
            BTreeSet::from(["alice".into()])
        );
        {
            let queues = lock(&inner.dispatch_queues);
            assert!(!queues.contains_key("alice"));
            let raw = queues.get(" alice ").unwrap();
            assert_eq!(
                raw.pending.front().map(|job| &job.message_id),
                Some(&accepted.id)
            );
            assert_eq!(raw.pending.len(), 1);
            assert!(raw.worker_active && raw.overflowed);
            assert_eq!(raw.route_generation, 1);
        }
        let after = inner.diagnostics_snapshot();
        assert_eq!(after.records.len(), 2);
        let mut promoted = before.records[0].clone();
        promoted.phase = SuppressionPhase::RetainedFence;
        promoted.decisive_reason = FenceReason::WorkerSpawnFailure;
        // Full equality also preserves the first overflow trigger, timestamp and cause.
        assert_eq!(after.records[0], promoted);
        assert_eq!(after.records[1], before.records[1]);
        assert!(lock(&inner.store.calls).is_empty());
    }

    #[test]
    fn diagnostics_prefix_preserves_earliest_rejected_trigger_during_promotion() {
        let (_tmp, inner) = fault_rig();
        inner.queue_limit_override.store(1, Ordering::SeqCst);
        let (accepted, _) = inner.store.send_wire(mail("held", "accepted")).unwrap();
        lock(&inner.dispatch_queues).insert(
            "held".into(),
            RecipientDispatchQueue {
                pending: VecDeque::from([QueuedDelivery::new(
                    accepted.id,
                    At::from_unix_millis(1),
                )]),
                worker_active: true,
                ..Default::default()
            },
        );
        let (rejected, receipts) = inner
            .store
            .send_wire(mail("held", "first rejected"))
            .unwrap();
        assert!(
            inner
                .schedule_dispatch(
                    &rejected,
                    &receipts,
                    At::from_unix_millis(1),
                    &mut Vec::new()
                )
                .is_err()
        );
        let first = inner.diagnostics_snapshot().records[0].clone();
        assert_eq!(first.phase, SuppressionPhase::PrefixDraining);
        assert_eq!(
            first.trigger_message_id.as_deref(),
            Some(rejected.id.as_str())
        );
        assert!(!lock(&inner.overflow_recipients).contains("held"));
        let (later, receipts) = inner
            .store
            .send_wire(mail("held", "later rejected"))
            .unwrap();
        assert!(
            inner
                .schedule_dispatch(&later, &receipts, now_at(), &mut Vec::new())
                .is_err()
        );
        assert_eq!(inner.diagnostics_snapshot().records[0], first);
        lock(&inner.store.writes).push_back(Fault::Error);
        with_transport(Ok(()), || {
            Arc::clone(&inner).run_recipient_queue("held".into())
        });
        let promoted = inner.diagnostics_snapshot().records[0].clone();
        assert_eq!(promoted.phase, SuppressionPhase::RetainedFence);
        assert_eq!(promoted.trigger_message_id, first.trigger_message_id);
        assert_eq!(promoted.hold_observed_at, first.hold_observed_at);
        assert_eq!(promoted.first_reason, FenceReason::QueueOverflow);
        assert_eq!(
            promoted.decisive_reason,
            FenceReason::UnresolvedReceiptStatus
        );
        assert_eq!(
            promoted.failure_stages,
            vec![
                FailureStage::ReceiptWriteError,
                FailureStage::UnresolvedReceiptStatus
            ]
        );
        assert!(lock(&inner.overflow_recipients).contains("held"));
    }

    #[test]
    fn diagnostics_prefix_spawn_failure_keeps_first_evidence() {
        let rig = rig();
        rig.inner.queue_limit_override.store(1, Ordering::SeqCst);
        let (accepted, _) = rig
            .inner
            .store
            .send_wire(mail("parked", "accepted"))
            .unwrap();
        lock(&rig.inner.dispatch_queues).insert(
            "parked".into(),
            RecipientDispatchQueue {
                pending: VecDeque::from([QueuedDelivery::new(
                    accepted.id,
                    At::from_unix_millis(1),
                )]),
                waiting_for_route: true,
                ..Default::default()
            },
        );
        rig.inner
            .fail_next_worker_spawn
            .store(true, Ordering::SeqCst);
        let (rejected, receipts) = rig
            .inner
            .store
            .send_wire(mail("parked", "rejected"))
            .unwrap();
        assert!(
            rig.inner
                .schedule_dispatch(&rejected, &receipts, now_at(), &mut Vec::new())
                .is_err()
        );
        let row = rig.inner.diagnostics_snapshot().records[0].clone();
        assert_eq!(row.first_reason, FenceReason::QueueOverflow);
        assert_eq!(row.decisive_reason, FenceReason::WorkerSpawnFailure);
        assert_eq!(row.phase, SuppressionPhase::RetainedFence);
        assert_eq!(
            row.trigger_message_id.as_deref(),
            Some(rejected.id.as_str())
        );
        assert!(!lock(&rig.inner.dispatch_queues).contains_key("parked"));
    }

    #[test]
    fn diagnostics_hold_time_is_not_enqueue_time() {
        let rig = rig();
        rig.inner
            .fail_next_worker_spawn
            .store(true, Ordering::SeqCst);
        let (message, receipts) = rig.inner.store.send_wire(mail("held", "queued")).unwrap();
        let before = now_at();
        assert!(
            rig.inner
                .schedule_dispatch(
                    &message,
                    &receipts,
                    At::from_unix_millis(1),
                    &mut Vec::new()
                )
                .is_err()
        );
        let snapshot = rig.inner.diagnostics_snapshot();
        assert_eq!(snapshot.records.len(), 1);
        assert!(snapshot.records[0].hold_observed_at >= before);
        assert_eq!(
            snapshot.records[0].trigger_message_id.as_deref(),
            Some(message.id.as_str())
        );
        assert_eq!(
            snapshot.records[0].first_reason,
            FenceReason::WorkerSpawnFailure
        );
    }

    #[test]
    fn diagnostics_capacity_limit_preserves_suppression() {
        let rig = rig();
        for n in 0..128 {
            let row = FenceDiagnostic::from_report(
                &format!("evidence-{n}"),
                None,
                now_at(),
                SuppressionPhase::PrefixDraining,
                FenceReason::QueueOverflow,
                &DispatchReport::default(),
            );
            lock(&rig.inner.dispatch_diagnostics).retain(row);
        }
        rig.inner
            .fail_next_worker_spawn
            .store(true, Ordering::SeqCst);
        let (message, receipts) = rig.inner.store.send_wire(mail("held", "first")).unwrap();
        assert!(
            rig.inner
                .schedule_dispatch(&message, &receipts, now_at(), &mut Vec::new())
                .is_err()
        );
        assert!(lock(&rig.inner.overflow_recipients).contains("held"));
        assert!(!rig.inner.overflow_capacity_exhausted.load(Ordering::SeqCst));
        let snapshot = rig.inner.diagnostics_snapshot();
        assert_eq!(snapshot.records.len(), 128);
        assert!(snapshot.diagnostics_partial);
        assert_eq!(snapshot.omitted_evidence_total, 1);
        let (later, receipts) = rig.inner.store.send_wire(mail("held", "later")).unwrap();
        assert!(
            rig.inner
                .schedule_dispatch(&later, &receipts, now_at(), &mut Vec::new())
                .is_err()
        );
        assert!(lock(&rig.inner.dispatch_queues).is_empty());
        assert_eq!(
            rig.inner.store.list_wire_receipts(&later.id).unwrap()[0].attempts,
            0
        );
    }

    #[test]
    fn recipient_backlog_rpc_reads_without_acknowledging() {
        let (_tmp, inner) = fault_rig();
        let (message, receipts) = inner.store.send_wire(mail("owner", "fixture")).unwrap();
        let request = serde_json::from_str(r#"{"op":"recipient_backlog"}"#).unwrap();
        let (response, subscription) = inner.handle_local_request(request);
        assert!(subscription.is_none());
        assert_eq!(
            serde_json::to_value(response).unwrap(),
            serde_json::json!({
                "status": "recipient_backlog",
                "rows": [{
                    "recipient": "owner",
                    "recipient_id": receipts[0].recipient_id,
                    "assignment": "reserved",
                    "durable_count": 1,
                    "transient_count": 0
                }]
            })
        );
        assert_eq!(
            inner.store.list_wire_receipts(&message.id).unwrap(),
            receipts
        );
    }

    #[test]
    fn status_diagnostics_capability_and_serde_compatibility() {
        // A permissive older client knows only the pre-existing fields.
        #[derive(Debug, PartialEq, Deserialize)]
        struct OldStatus {
            node_id: String,
            host: String,
            socket_path: PathBuf,
            listen_addr: Option<String>,
            connected_peers: Vec<String>,
            routes: Vec<RouteEntry>,
        }
        let (_tmp, inner) = fault_rig();
        let (response, subscription) = inner.handle_local_request(LocalRequest::Status {
            include_codex_queues: false,
        });
        assert!(subscription.is_none());
        let LocalResponse::Status(status) = response else {
            panic!("expected Status")
        };
        let new_json = serde_json::to_value(&status).unwrap();
        assert!(
            new_json["dispatch_diagnostics"].is_object(),
            "supported-empty must be available"
        );
        assert_eq!(
            new_json["dispatch_diagnostics"]["records"],
            serde_json::json!([])
        );
        let old_client: OldStatus = serde_json::from_value(new_json.clone()).unwrap();
        let mut old_json = new_json;
        old_json
            .as_object_mut()
            .unwrap()
            .remove("dispatch_diagnostics");
        let new_client: DaemonStatus = serde_json::from_value(old_json.clone()).unwrap();
        assert!(new_client.dispatch_diagnostics.is_none());
        assert_eq!(serde_json::to_value(new_client).unwrap(), old_json);
        assert_eq!(
            serde_json::from_value::<OldStatus>(old_json).unwrap(),
            old_client
        );
    }

    #[test]
    fn status_reads_committed_external_codex_rebind_without_waking_parked_delivery() {
        let (_tmp, inner) = fault_rig();
        let path = inner.config.routes_path.as_deref().unwrap();
        let old = uuid::Uuid::from_u128(1);
        let new = uuid::Uuid::from_u128(2);
        let mut disk = RouteTable::default();
        disk.upsert_explicit(
            "ada",
            VendorRoute::codex(old.to_string(), None),
            At::from_unix_millis(1),
        );
        disk.save(Some(path)).unwrap();
        let read_status = || {
            let (LocalResponse::Status(status), _) =
                inner.handle_local_request(LocalRequest::Status {
                    include_codex_queues: false,
                })
            else {
                panic!("expected Status");
            };
            status
        };
        drop(inner.apply_route_snapshot(disk.clone()));
        let ada = |status: DaemonStatus| {
            status
                .routes
                .into_iter()
                .find(|row| row.persona == "ada")
                .unwrap()
        };
        assert_eq!(
            ada(read_status()).external_codex_thread_id(),
            Some(old.to_string().as_str())
        );

        lock(&inner.dispatch_queues).insert(
            "parked".into(),
            RecipientDispatchQueue {
                pending: VecDeque::from([QueuedDelivery::new(
                    MessageId(fl_core::ids::seq_iri(999)),
                    At::from_unix_millis(1),
                )]),
                waiting_for_hosted_registration: true,
                ..Default::default()
            },
        );
        disk.upsert(
            "parked",
            VendorRoute::codex("parked-thread".into(), None),
            At::from_unix_millis(2),
        );
        disk.upsert_external_rebind(
            "ada",
            old,
            new,
            _tmp.path().to_path_buf(),
            At::from_unix_millis(2),
        );
        disk.prepare_external_rebind(path, None)
            .unwrap()
            .publish()
            .unwrap();
        let bytes = fs::read(path).unwrap();

        let current = ada(read_status());
        assert_eq!(
            current.external_codex_thread_id(),
            Some(new.to_string().as_str())
        );
        assert_eq!(current.external_rebind_from, Some(old));
        assert_eq!(
            lock(&inner.routes).get("ada").unwrap().route,
            VendorRoute::codex(old.to_string(), None)
        );
        let queues = lock(&inner.dispatch_queues);
        let parked = queues.get("parked").unwrap();
        assert!(parked.waiting_for_hosted_registration);
        assert!(!parked.worker_active);
        assert_eq!(parked.pending.len(), 1);
        assert_eq!(fs::read(path).unwrap(), bytes);
    }

    #[test]
    fn repeated_status_clones_evidence_without_io_or_state_changes() {
        let (_tmp, inner) = fault_rig();
        lock(&inner.store.writes).push_back(Fault::Error);
        with_transport(Ok(()), || {
            run_fault_job(&inner, "held");
            let before = inner.diagnostics_snapshot();
            let calls = lock(&inner.store.calls).clone();
            let discoveries = crate::identity::DISCOVERIES.with(|n| n.get());
            lock(&inner.dispatch_queues).insert(
                "parked".into(),
                RecipientDispatchQueue {
                    pending: VecDeque::from([QueuedDelivery::new(
                        MessageId(fl_core::ids::seq_iri(999)),
                        At::from_unix_millis(1),
                    )]),
                    waiting_for_route: true,
                    ..Default::default()
                },
            );
            let queue_state = || {
                lock(&inner.dispatch_queues)
                    .iter()
                    .map(|(name, q)| {
                        (
                            name.clone(),
                            q.pending.clone(),
                            q.in_flight.clone(),
                            q.overflowed,
                            q.waiting_for_route,
                            q.waiting_for_capacity,
                            q.worker_active,
                            q.route_generation,
                        )
                    })
                    .collect::<Vec<_>>()
            };
            let queues = queue_state();
            let blocked = lock(&inner.overflow_recipients).clone();
            // Further I/O would fail, and must not consume the fault scripts.
            lock(&inner.store.gets).push_back(Fault::Panic);
            lock(&inner.store.reads).push_back(Fault::Panic);
            for _ in 0..5 {
                let (response, _) = inner.handle_local_request(LocalRequest::Status {
                    include_codex_queues: false,
                });
                // Serialize while explicitly owning the diagnostics lock: Status returned
                // an owned clone, so serialization needs no daemon guard.
                let _guard = lock(&inner.dispatch_diagnostics);
                let value = serde_json::to_value(response).unwrap();
                let snapshot = &value["dispatch_diagnostics"];
                assert_eq!(*snapshot, serde_json::to_value(&before).unwrap());
                assert!(snapshot["records"][0]["registration_generation"].is_null());
                assert_eq!(
                    snapshot["records"][0]["route_observations"][0]["outcome"],
                    "returned_ok"
                );
            }
            assert_eq!(*lock(&inner.store.calls), calls);
            assert_eq!(lock(&inner.store.gets).len(), 1);
            assert_eq!(lock(&inner.store.reads).len(), 1);
            assert_eq!(crate::identity::DISCOVERIES.with(|n| n.get()), discoveries);
            assert_eq!(TRANSPORT_CALLS.with(|n| n.get()), 1);
            assert_eq!(queue_state(), queues);
            assert_eq!(*lock(&inner.overflow_recipients), blocked);
            assert_eq!(inner.diagnostics_snapshot(), before);
        });
    }

    #[test]
    fn diagnostics_entropy_failure_does_not_block_startup_or_delivery() {
        ENTROPY_ATTEMPTS.with(|n| n.set(0));
        ENTROPY_FAILURE.with(|failure| failure.set(true));
        let (_tmp, inner) = fault_rig();
        ENTROPY_FAILURE.with(|failure| failure.set(false));
        assert!(inner.diagnostics_snapshot().instance_nonce.is_none());
        with_transport(Ok(()), || {
            let id = run_fault_job(&inner, "held");
            let receipt = inner.store.inner.list_wire_receipts(&id).unwrap().remove(0);
            assert_eq!(receipt.status, DeliveryStatus::Acked);
            assert_eq!(receipt.attempts, 1);
            assert_eq!(TRANSPORT_CALLS.with(|n| n.get()), 1);
        });
        let store_calls = lock(&inner.store.calls).clone();
        for _ in 0..3 {
            let (LocalResponse::Status(status), _) =
                inner.handle_local_request(LocalRequest::Status {
                    include_codex_queues: false,
                })
            else {
                panic!("expected Status");
            };
            assert!(
                status
                    .dispatch_diagnostics
                    .unwrap()
                    .instance_nonce
                    .is_none()
            );
        }
        assert_eq!(*lock(&inner.store.calls), store_calls);
        ENTROPY_ATTEMPTS.with(|n| assert_eq!(n.get(), 1));
    }

    #[test]
    fn registering_route_drains_parked_overflowed_prefix_then_fences() {
        let rig = rig();
        let mut ids = Vec::new();
        let mut pending = VecDeque::new();
        for subject in ["first", "second", "third"] {
            let (message, _) = rig
                .inner
                .store
                .send_wire(mail("overflow", subject))
                .unwrap();
            pending.push_back(QueuedDelivery::new(message.id.clone(), now_at()));
            ids.push(message.id);
        }
        lock(&rig.inner.dispatch_queues).insert(
            "overflow".into(),
            RecipientDispatchQueue {
                pending,
                overflowed: true,
                ..Default::default()
            },
        );
        let socket = rig._tmp.path().join("overflow.sock");
        let listener = crate::test_isolation::bind_unix_fixture(&socket).unwrap();
        listener.set_nonblocking(true).unwrap();
        let (response, _) = rig.inner.handle_local_request(LocalRequest::register(
            "overflow",
            VendorRoute::Webhook {
                socket_path: socket,
            },
            true,
        ));
        assert!(matches!(response, LocalResponse::RouteRegistered));
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut received = Vec::new();
        while received.len() < ids.len() && Instant::now() < deadline {
            if let Ok((stream, _)) = listener.accept() {
                let mut line = String::new();
                BufReader::new(stream).read_line(&mut line).unwrap();
                received.push(serde_json::from_str::<WireMessage>(&line).unwrap().id);
            } else {
                std::thread::sleep(Duration::from_millis(10));
            }
        }
        assert_eq!(
            received, ids,
            "overflowed accepted prefix must drain in order"
        );
        let deadline = Instant::now() + Duration::from_secs(3);
        while lock(&rig.inner.dispatch_queues).contains_key("overflow") {
            assert!(Instant::now() < deadline, "drained queue not removed");
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(lock(&rig.inner.overflow_recipients).contains("overflow"));
    }

    #[test]
    fn no_route_queue_reaching_limit_drains_accepted_prefix_on_registration() {
        let rig = rig();
        rig.inner.queue_limit_override.store(2, Ordering::SeqCst);
        let (entered_tx, entered_rx) = mpsc::channel();
        let (resume_tx, resume_rx) = mpsc::channel();
        *lock(&rig.inner.no_route_hook) = Some((entered_tx, resume_rx));
        let (first, _) = rig.inner.handle_local_request(LocalRequest::Send {
            args: mail("limited", "first"),
        });
        let LocalResponse::Sent { message: first, .. } = first else {
            panic!("first send failed")
        };
        entered_rx.recv_timeout(Duration::from_secs(3)).unwrap();
        let mut ids = vec![first.id];
        for subject in ["second", "third", "overflow"] {
            let (response, _) = rig.inner.handle_local_request(LocalRequest::Send {
                args: mail("limited", subject),
            });
            let LocalResponse::Sent { message, .. } = response else {
                panic!("send failed")
            };
            ids.push(message.id);
        }
        assert!(lock(&rig.inner.dispatch_queues)["limited"].overflowed);
        let first_hold = rig.inner.diagnostics_snapshot().records[0].clone();
        assert_eq!(first_hold.phase, SuppressionPhase::PrefixDraining);
        assert_eq!(
            first_hold.trigger_message_id.as_deref(),
            Some(ids[3].as_str())
        );
        resume_tx.send(()).unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let parked = lock(&rig.inner.dispatch_queues)
                .get("limited")
                .is_some_and(|q| q.waiting_for_route && q.overflowed && !q.worker_active);
            if parked {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "overflowed no-route prefix did not park"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(rig.inner.diagnostics_snapshot().records[0], first_hold);
        let socket = rig._tmp.path().join("limited.sock");
        let listener = crate::test_isolation::bind_unix_fixture(&socket).unwrap();
        listener.set_nonblocking(true).unwrap();
        let (response, _) = rig.inner.handle_local_request(LocalRequest::register(
            "limited",
            VendorRoute::Webhook {
                socket_path: socket,
            },
            true,
        ));
        assert!(matches!(response, LocalResponse::RouteRegistered));
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut received = Vec::new();
        while received.len() < 3 && Instant::now() < deadline {
            if let Ok((stream, _)) = listener.accept() {
                let mut line = String::new();
                BufReader::new(stream).read_line(&mut line).unwrap();
                received.push(serde_json::from_str::<WireMessage>(&line).unwrap().id);
            } else {
                std::thread::sleep(Duration::from_millis(10));
            }
        }
        assert_eq!(received, ids[..3]);
        let deadline = Instant::now() + Duration::from_secs(3);
        while !lock(&rig.inner.overflow_recipients).contains("limited") {
            assert!(Instant::now() < deadline, "drained overflow was not fenced");
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(!lock(&rig.inner.dispatch_queues).contains_key("limited"));
        let retained = rig.inner.diagnostics_snapshot().records[0].clone();
        assert_eq!(retained.phase, SuppressionPhase::RetainedFence);
        assert_eq!(retained.trigger_message_id, first_hold.trigger_message_id);
        assert_eq!(retained.hold_observed_at, first_hold.hold_observed_at);
        assert_eq!(retained.first_reason, FenceReason::QueueOverflow);
        assert_eq!(retained.decisive_reason, FenceReason::QueueOverflow);
        assert_eq!(
            rig.inner.store.list_wire_receipts(&ids[3]).unwrap()[0].status,
            DeliveryStatus::Pending
        );
    }

    #[test]
    fn route_publication_and_no_route_eviction_are_serialized() {
        let rig = rig();
        let (no_route_tx, no_route_rx) = mpsc::channel();
        let (resume_worker_tx, resume_worker_rx) = mpsc::channel();
        *lock(&rig.inner.no_route_hook) = Some((no_route_tx, resume_worker_rx));
        let (response, _) = rig.inner.handle_local_request(LocalRequest::Send {
            args: mail("register-race", "first"),
        });
        let LocalResponse::Sent { message, .. } = response else {
            panic!("send failed")
        };
        no_route_rx.recv_timeout(Duration::from_secs(3)).unwrap();
        let socket = rig._tmp.path().join("register-race.sock");
        let listener = crate::test_isolation::bind_unix_fixture(&socket).unwrap();
        listener.set_nonblocking(true).unwrap();
        let (locked_tx, locked_rx) = mpsc::channel();
        let (resume_register_tx, resume_register_rx) = mpsc::channel();
        *lock(&rig.inner.registration_locked_hook) = Some((locked_tx, resume_register_rx));
        let inner = Arc::clone(&rig.inner);
        let register = std::thread::spawn(move || {
            inner
                .handle_local_request(LocalRequest::register(
                    "register-race",
                    VendorRoute::Webhook {
                        socket_path: socket,
                    },
                    true,
                ))
                .0
        });
        locked_rx.recv_timeout(Duration::from_secs(3)).unwrap();
        resume_worker_tx.send(()).unwrap();
        resume_register_tx.send(()).unwrap();
        assert!(matches!(
            register.join().unwrap(),
            LocalResponse::RouteRegistered
        ));
        let deadline = Instant::now() + Duration::from_secs(5);
        let stream = loop {
            if let Ok((stream, _)) = listener.accept() {
                break stream;
            }
            assert!(Instant::now() < deadline, "registration wake was lost");
            std::thread::sleep(Duration::from_millis(10));
        };
        let mut line = String::new();
        BufReader::new(stream).read_line(&mut line).unwrap();
        assert_eq!(
            serde_json::from_str::<WireMessage>(&line).unwrap().id,
            message.id
        );
    }

    #[test]
    fn capacity_waiter_with_overflowed_prefix_starts_when_slot_frees() {
        let rig = rig();
        let (message, _) = rig.inner.store.send_wire(mail("waiter", "first")).unwrap();
        let (entered_tx, entered_rx) = mpsc::channel();
        let (resume_tx, resume_rx) = mpsc::channel();
        *lock(&rig.inner.no_route_hook) = Some((entered_tx, resume_rx));
        let mut queues = lock(&rig.inner.dispatch_queues);
        queues.insert(
            "waiter".into(),
            RecipientDispatchQueue {
                pending: VecDeque::from([QueuedDelivery::new(message.id, now_at())]),
                overflowed: true,
                waiting_for_capacity: true,
                ..Default::default()
            },
        );
        drop(queues);
        rig.inner.wake_capacity_waiters();
        entered_rx
            .recv_timeout(Duration::from_secs(3))
            .expect("overflowed capacity waiter was not started");
        assert!(
            lock(&rig.inner.dispatch_queues)
                .get("waiter")
                .unwrap()
                .worker_active,
            "overflow must fence new messages without stranding its accepted prefix"
        );
        resume_tx.send(()).unwrap();
        let deadline = Instant::now() + Duration::from_secs(3);
        while !lock(&rig.inner.dispatch_queues)
            .get("waiter")
            .is_some_and(|q| q.waiting_for_route && !q.worker_active)
        {
            assert!(
                Instant::now() < deadline,
                "capacity waiter did not park after no-route result"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    #[test]
    fn a_saturated_recipient_does_not_block_another() {
        let rig = rig();
        let first = rig.inner.store.send_wire(mail("slow", "overflow")).unwrap();
        let other = rig
            .inner
            .store
            .send_wire(mail("other", "independent"))
            .unwrap();
        let mut queue = RecipientDispatchQueue::default();
        for n in 1..=MAX_QUEUED_PER_RECIPIENT {
            queue.pending.push_back(QueuedDelivery::new(
                MessageId(fl_core::ids::seq_iri(n as u64 + 10_000)),
                now_at(),
            ));
        }
        lock(&rig.inner.dispatch_queues).insert("slow".into(), queue);
        assert!(
            rig.inner
                .schedule_dispatch(&first.0, &first.1, now_at(), &mut Vec::new())
                .is_err()
        );
        assert!(
            rig.inner
                .schedule_dispatch(&other.0, &other.1, now_at(), &mut Vec::new())
                .is_ok()
        );
    }

    #[test]
    fn empty_overflowed_worker_releases_its_queue_and_preserves_fence() {
        let rig = rig();
        lock(&rig.inner.dispatch_queues).insert(
            "slow".into(),
            RecipientDispatchQueue {
                worker_active: true,
                overflowed: true,
                ..Default::default()
            },
        );
        Arc::clone(&rig.inner).run_recipient_queue("slow".into());
        assert!(!lock(&rig.inner.dispatch_queues).contains_key("slow"));
        assert!(lock(&rig.inner.overflow_recipients).contains("slow"));
    }

    #[test]
    fn enqueue_racing_empty_worker_exit_starts_a_new_worker() {
        let rig = rig();
        let socket = rig._tmp.path().join("empty-exit.sock");
        let listener = crate::test_isolation::bind_unix_fixture(&socket).unwrap();
        listener.set_nonblocking(true).unwrap();
        lock(&rig.inner.routes).upsert_explicit(
            "live",
            VendorRoute::Webhook {
                socket_path: socket,
            },
            now_at(),
        );
        let (message, receipts) = rig.inner.store.send_wire(mail("live", "new")).unwrap();
        lock(&rig.inner.dispatch_queues).insert(
            "live".into(),
            RecipientDispatchQueue {
                worker_active: true,
                ..Default::default()
            },
        );
        let (entered_tx, entered_rx) = mpsc::channel();
        let (resume_tx, resume_rx) = mpsc::channel();
        *lock(&rig.inner.empty_exit_hook) = Some((entered_tx, resume_rx));
        let owner = Arc::clone(&rig.inner);
        let exiting = std::thread::spawn(move || owner.run_recipient_queue("live".into()));
        entered_rx.recv_timeout(Duration::from_secs(3)).unwrap();
        let owner = Arc::clone(&rig.inner);
        let (starting_tx, starting_rx) = mpsc::channel();
        let enqueue = std::thread::spawn(move || {
            starting_tx.send(()).unwrap();
            owner.schedule_dispatch(&message, &receipts, now_at(), &mut Vec::new())
        });
        starting_rx.recv_timeout(Duration::from_secs(3)).unwrap();
        resume_tx.send(()).unwrap();
        exiting.join().unwrap();
        enqueue.join().unwrap().unwrap();
        let deadline = Instant::now() + Duration::from_secs(3);
        loop {
            if listener.accept().is_ok() {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "enqueue was stranded during worker exit"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    #[test]
    fn no_route_workers_release_entries_and_leave_messages_in_inbox() {
        let rig = rig();
        for n in 0..=MAX_DISPATCH_RECIPIENTS {
            let name = format!("offline-{n}");
            let (response, _) = rig.inner.handle_local_request(LocalRequest::Send {
                args: mail(&name, "pending"),
            });
            assert!(matches!(response, LocalResponse::Sent { .. }));
            let deadline = Instant::now() + Duration::from_secs(5);
            while lock(&rig.inner.dispatch_queues).contains_key(&name) {
                assert!(
                    Instant::now() < deadline,
                    "idle queue was retained for {name}"
                );
                std::thread::sleep(Duration::from_millis(10));
            }
            let inbox = rig
                .inner
                .store
                .list_wire_inbox(&WireFilter {
                    recipient: Some(name),
                    unread_only: true,
                    ..Default::default()
                })
                .unwrap();
            assert_eq!(inbox.len(), 1);
            assert_eq!(inbox[0].receipt.status, DeliveryStatus::Pending);
        }
        assert!(lock(&rig.inner.dispatch_queues).is_empty());
        assert!(lock(&rig.inner.overflow_recipients).is_empty());
        let socket = rig._tmp.path().join("live.sock");
        let listener = crate::test_isolation::bind_unix_fixture(&socket).unwrap();
        listener.set_nonblocking(true).unwrap();
        lock(&rig.inner.routes).upsert_explicit(
            "live",
            VendorRoute::Webhook {
                socket_path: socket,
            },
            now_at(),
        );
        let (response, _) = rig.inner.handle_local_request(LocalRequest::Send {
            args: mail("live", "independent"),
        });
        assert!(matches!(response, LocalResponse::Sent { .. }));
        let deadline = Instant::now() + Duration::from_secs(3);
        while listener.accept().is_err() {
            assert!(
                Instant::now() < deadline,
                "offline recipients blocked a live recipient"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    #[test]
    fn no_route_exit_parks_the_accepted_overflow_prefix() {
        let rig = rig();
        let (entered_tx, entered_rx) = mpsc::channel();
        let (resume_tx, resume_rx) = mpsc::channel();
        *lock(&rig.inner.no_route_hook) = Some((entered_tx, resume_rx));
        let (response, _) = rig.inner.handle_local_request(LocalRequest::Send {
            args: mail("offline", "pending"),
        });
        assert!(matches!(response, LocalResponse::Sent { .. }));
        entered_rx.recv_timeout(Duration::from_secs(3)).unwrap();
        lock(&rig.inner.dispatch_queues)
            .get_mut("offline")
            .unwrap()
            .overflowed = true;
        resume_tx.send(()).unwrap();
        let deadline = Instant::now() + Duration::from_secs(3);
        loop {
            let parked = lock(&rig.inner.dispatch_queues)
                .get("offline")
                .is_some_and(|q| {
                    q.waiting_for_route && !q.worker_active && q.overflowed && q.pending.len() == 1
                });
            if parked {
                break;
            }
            assert!(Instant::now() < deadline, "overflow prefix was not parked");
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(!lock(&rig.inner.overflow_recipients).contains("offline"));
    }

    #[test]
    fn worker_spawn_failure_fences_and_removes_the_queue() {
        let rig = rig();
        rig.inner
            .fail_next_worker_spawn
            .store(true, Ordering::SeqCst);
        let (response, _) = rig.inner.handle_local_request(LocalRequest::Send {
            args: mail("spawn-failure", "persisted"),
        });
        assert!(matches!(response, LocalResponse::Sent { .. }));
        assert!(!lock(&rig.inner.dispatch_queues).contains_key("spawn-failure"));
        assert!(lock(&rig.inner.overflow_recipients).contains("spawn-failure"));
    }

    #[test]
    fn a_capacity_waiter_runs_when_a_worker_slot_is_released() {
        let rig = rig();
        for n in 0..MAX_DISPATCH_RECIPIENTS {
            lock(&rig.inner.dispatch_queues).insert(
                format!("active-{n}"),
                RecipientDispatchQueue {
                    worker_active: true,
                    ..Default::default()
                },
            );
        }
        let socket = rig._tmp.path().join("capacity.sock");
        let listener = crate::test_isolation::bind_unix_fixture(&socket).unwrap();
        listener.set_nonblocking(true).unwrap();
        lock(&rig.inner.routes).upsert_explicit(
            "live",
            VendorRoute::Webhook {
                socket_path: socket,
            },
            now_at(),
        );
        let (response, _) = rig.inner.handle_local_request(LocalRequest::Send {
            args: mail("live", "waiting"),
        });
        assert!(matches!(response, LocalResponse::Sent { .. }));
        assert!(lock(&rig.inner.dispatch_queues)["live"].waiting_for_capacity);
        lock(&rig.inner.dispatch_queues).remove("active-0");
        rig.inner.wake_capacity_waiters();
        let deadline = Instant::now() + Duration::from_secs(3);
        loop {
            if listener.accept().is_ok() {
                break;
            }
            assert!(Instant::now() < deadline, "capacity waiter never resumed");
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    #[test]
    fn unresolved_first_delivery_fences_only_its_recipient() {
        let rig = rig();
        let slow_socket = rig._tmp.path().join("unavailable.sock");
        lock(&rig.inner.routes).upsert_explicit(
            "slow",
            VendorRoute::Webhook {
                socket_path: slow_socket.clone(),
            },
            now_at(),
        );
        let (response, _) = rig.inner.handle_local_request(LocalRequest::Send {
            args: mail("slow", "first"),
        });
        let LocalResponse::Sent { message: first, .. } = response else {
            panic!("send failed: {response:?}")
        };
        let deadline = Instant::now() + Duration::from_secs(3);
        while rig.inner.store.list_wire_receipts(&first.id).unwrap()[0].attempts == 0 {
            assert!(Instant::now() < deadline, "first push never failed");
            std::thread::sleep(Duration::from_millis(10));
        }
        let slow_listener = crate::test_isolation::bind_unix_fixture(&slow_socket).unwrap();
        slow_listener.set_nonblocking(true).unwrap();
        let fast_socket = rig._tmp.path().join("other.sock");
        let fast_listener = crate::test_isolation::bind_unix_fixture(&fast_socket).unwrap();
        fast_listener.set_nonblocking(true).unwrap();
        lock(&rig.inner.routes).upsert_explicit(
            "other",
            VendorRoute::Webhook {
                socket_path: fast_socket,
            },
            now_at(),
        );
        let (later, _) = rig.inner.handle_local_request(LocalRequest::Send {
            args: mail("slow", "second"),
        });
        assert!(matches!(later, LocalResponse::Sent { .. }));
        let (other, _) = rig.inner.handle_local_request(LocalRequest::Send {
            args: mail("other", "independent"),
        });
        assert!(matches!(other, LocalResponse::Sent { .. }));
        let deadline = Instant::now() + Duration::from_secs(3);
        let mut other_received = false;
        while Instant::now() < deadline {
            if fast_listener.accept().is_ok() {
                other_received = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(other_received, "unrelated recipient did not receive");
        assert!(
            slow_listener.accept().is_err(),
            "second message overtook unresolved first delivery"
        );
        assert_eq!(
            rig.inner.store.list_wire_receipts(&first.id).unwrap()[0].status,
            DeliveryStatus::Pending
        );
    }

    #[test]
    fn saturated_send_is_acknowledged_as_stored_and_remains_readable() {
        let rig = rig();
        let mut queue = RecipientDispatchQueue::default();
        for n in 1..=MAX_QUEUED_PER_RECIPIENT {
            queue.pending.push_back(QueuedDelivery::new(
                MessageId(fl_core::ids::seq_iri(n as u64 + 20_000)),
                now_at(),
            ));
        }
        lock(&rig.inner.dispatch_queues).insert("slow".into(), queue);
        let (response, _) = rig.inner.handle_local_request(LocalRequest::Send {
            args: mail("slow", "stored"),
        });
        let LocalResponse::Sent { message, .. } = response else {
            panic!("expected persisted message acknowledgement: {response:?}")
        };
        assert!(
            rig.inner
                .store
                .get_wire_message(&message.id)
                .unwrap()
                .is_some()
        );
    }

    #[test]
    fn broadcast_still_delivers_other_recipients_if_one_is_saturated() {
        use fl_core::agent::{AgentRole, RegisterAgentArgs};
        let rig = rig();
        for name in ["slow", "fast"] {
            rig.inner
                .store
                .register_agent(RegisterAgentArgs {
                    display_name: name.into(),
                    email: None,
                    project: "test".into(),
                    role: AgentRole::Assistant,
                    extra_areas: vec![],
                    create_area: true,
                    replace: false,
                    at: now_at(),
                    by: "owner".into(),
                })
                .unwrap();
        }
        let socket = rig._tmp.path().join("broadcast-fast.sock");
        let listener = crate::test_isolation::bind_unix_fixture(&socket).unwrap();
        listener.set_nonblocking(true).unwrap();
        lock(&rig.inner.routes).upsert_explicit(
            "fast",
            VendorRoute::Webhook {
                socket_path: socket,
            },
            now_at(),
        );
        let mut queue = RecipientDispatchQueue::default();
        for n in 1..=MAX_QUEUED_PER_RECIPIENT {
            queue.pending.push_back(QueuedDelivery::new(
                MessageId(fl_core::ids::seq_iri(n as u64 + 30_000)),
                now_at(),
            ));
        }
        lock(&rig.inner.dispatch_queues).insert("slow".into(), queue);
        let mut args = mail("slow", "broadcast");
        args.to = WireAddress::All;
        let (response, _) = rig.inner.handle_local_request(LocalRequest::Send { args });
        assert!(matches!(response, LocalResponse::Sent { .. }));
        let deadline = Instant::now() + Duration::from_secs(3);
        loop {
            if listener.accept().is_ok() {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "unrelated broadcast recipient did not receive"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    #[test]
    fn startup_warns_about_inbox_recovery_without_dispatch() {
        let tmp = TempDir::new().unwrap();
        let socket = tmp.path().join("saved-route.sock");
        let listener = crate::test_isolation::bind_unix_fixture(&socket).unwrap();
        listener.set_nonblocking(true).unwrap();
        let store = Arc::new(RedbStore::open(&tmp.path().join("s.redb")).unwrap());
        let (pending, _) = store.send_wire(mail("slow", "pending")).unwrap();
        let (done, _) = store.send_wire(mail("slow", "already delivered")).unwrap();
        store
            .update_wire_receipt(&done.id, "slow", DeliveryStatus::Acked, true, now_at())
            .unwrap();
        store.send_wire(mail("other", "other pending")).unwrap();
        let cfg = test_config(tmp.path(), "startup-pending");
        let mut routes = RouteTable::load(cfg.routes_path.as_deref());
        routes.upsert_explicit(
            "slow",
            VendorRoute::Webhook {
                socket_path: socket,
            },
            now_at(),
        );
        routes.save(cfg.routes_path.as_deref()).unwrap();
        take_warnings();
        let daemon_socket = cfg.socket_path.clone();
        let _daemon = spawn_daemon(Arc::clone(&store), cfg).unwrap();
        let warnings = take_warnings();
        assert_eq!(warnings.len(), 1, "{warnings:?}");
        assert!(
            warnings[0].contains("pre-restart pending messages remain readable in the inbox"),
            "{warnings:?}"
        );
        std::thread::sleep(Duration::from_millis(200));
        assert!(
            listener.accept().is_err(),
            "startup must not replay ambiguous messages"
        );
        let mut client = LocalClient::connect(&daemon_socket, Duration::from_secs(2)).unwrap();
        client
            .request(&LocalRequest::register(
                "slow",
                VendorRoute::Webhook {
                    socket_path: tmp.path().join("saved-route.sock"),
                },
                true,
            ))
            .unwrap();
        std::thread::sleep(Duration::from_millis(200));
        assert!(
            listener.accept().is_err(),
            "registration must not replay pre-startup messages"
        );
        assert_eq!(
            store.get_wire_message(&pending.id).unwrap().unwrap().id,
            pending.id
        );
    }

    pub(super) fn set_hosted_codex_assistant(
        store: &impl StateStore,
        persona: &str,
        generation: &str,
        native_thread: Option<&str>,
    ) {
        set_hosted_codex_status(store, persona, generation, native_thread, None);
    }

    fn set_hosted_codex_status(
        store: &impl StateStore,
        persona: &str,
        generation: &str,
        native_thread: Option<&str>,
        stop_reason: Option<&str>,
    ) {
        use fl_core::state::{MergeMode, RuntimeEntry, SensitivityPatch, UpsertStateArgs};
        store
            .upsert_state(UpsertStateArgs {
                scope: StateScope::Workspace,
                slug: format!("hosted-session-codex-{persona}"),
                payload: StatePayload::Runtime(RuntimeEntry {
                    value: serde_json::json!({
                        "session_id": format!("codex:{persona}"),
                        "persona": persona,
                        "vendor": "codex",
                        "role": "assistant",
                        "hosted": true,
                        "status": if stop_reason.is_some() { "stopped" } else { "running" },
                        "restart_policy": "on-failure",
                        "stop_reason": stop_reason,
                        "hydration_status": "confirmed",
                        "hydration_generation": generation,
                        "vendor_session_id": native_thread,
                    }),
                    merge_mode: MergeMode::LastWriter,
                }),
                at: now_at(),
                sensitivity: SensitivityPatch::Inherit,
                by: "test".into(),
            })
            .unwrap();
    }

    #[test]
    fn hosted_codex_dispatch_waits_for_exact_generation_and_native_thread() {
        let rig = rig();
        let inner = &rig.inner;
        let codex = |thread: &str| VendorRoute::Codex {
            thread_id: thread.into(),
            cwd: None,
        };
        let bind = |thread, generation: &str| {
            lock(&inner.routes).upsert_explicit_with_meta(
                "slow",
                codex(thread),
                now_at(),
                Some("codex:slow".into()),
                Some(generation.into()),
                true,
            );
        };
        bind("previous-thread", "gen-1");
        set_hosted_codex_assistant(
            inner.store.as_ref(),
            "slow",
            "gen-2",
            Some("replacement-thread"),
        );
        let (msg, _) = inner
            .store
            .send_wire(mail("slow", "during recovery"))
            .unwrap();
        let dispatch = || {
            let mut report = DispatchReport::default();
            let (_outcome, _) = inner
                .dispatch_and_propagate(
                    &msg,
                    "slow",
                    now_at(),
                    None,
                    &DirectDispatchAttempt::new(DirectDispatch::Existing),
                    &mut report,
                )
                .unwrap();
            TRANSPORT_CALLS.with(std::cell::Cell::get)
        };
        assert_eq!(
            with_transport(Ok(()), dispatch),
            0,
            "stale generation dispatched"
        );
        let receipt = || inner.store.list_wire_receipts(&msg.id).unwrap().remove(0);
        assert_eq!(receipt().status, DeliveryStatus::Pending);
        assert_eq!(receipt().attempts, 0);

        // A route bearing the current generation but lacking exact native proof
        // was the persisted state observed during recovery.
        {
            let mut routes = lock(&inner.routes);
            let entry = routes.entries.get_mut("slow").unwrap();
            entry.hydration_generation = Some("gen-2".into());
            entry.registered_hosted_native_id = None;
        }
        assert_eq!(
            with_transport(Ok(()), dispatch),
            0,
            "unbound route dispatched"
        );
        bind("different-thread", "gen-2");
        assert_eq!(
            with_transport(Ok(()), dispatch),
            0,
            "wrong native thread dispatched"
        );
        assert_eq!(receipt().attempts, 0);

        lock(&inner.routes).entries.remove("slow");
        bind("replacement-thread", "gen-2");
        assert_eq!(with_transport(Ok(()), dispatch), 1);
        assert_eq!(receipt().status, DeliveryStatus::Acked);
    }

    #[test]
    fn hosted_ownership_at_refresh_leaves_uncertain_direct_transport_for_manual_recovery() {
        let rig = rig();
        let inner = &rig.inner;
        let persona = "resident";
        let native = "native-thread";
        let generation = "gen-2";
        let home = rig._tmp.path();
        let codex = home.join(".codex");
        fs::create_dir(&codex).unwrap();
        let mut routes = RouteTable::default();
        routes.upsert_explicit_with_meta(
            persona,
            VendorRoute::Codex {
                thread_id: native.into(),
                cwd: None,
            },
            At::from_unix_millis(1),
            Some(format!("codex:{persona}")),
            Some(generation.into()),
            true,
        );
        let (message, _) = inner
            .store
            .send_wire_awaiting_daemon(mail(persona, "Uncertain transport before assignment"))
            .unwrap();
        let direct = DirectDispatchAttempt::new(DirectDispatch::FirstClaim {
            require_hosted: false,
        });
        let mut report = DispatchReport::default();
        let mut calls = 0;
        let checked_refresh = Cell::new(false);
        let (updated, attempted) =
            crate::dispatcher::dispatch_message_for_recipient_with_test_dispatch(
                None,
                inner.store.as_ref(),
                &mut routes,
                Some(home),
                &message,
                now_at(),
                persona,
                &mut report,
                None,
                Some(&|receipt, entry, may_have_sent_keys| {
                    if may_have_sent_keys {
                        checked_refresh.set(true);
                        assert!(matches!(
                            entry.map(|entry| &entry.route),
                            Some(VendorRoute::Codex { cwd: Some(_), .. })
                        ));
                    }
                    inner.admit_direct_route(receipt, entry, &direct, may_have_sent_keys)
                }),
                |route, _| {
                    calls += 1;
                    if calls == 1 {
                        assert!(matches!(route, VendorRoute::Codex { cwd: None, .. }));
                        set_hosted_codex_assistant(
                            inner.store.as_ref(),
                            persona,
                            generation,
                            Some(native),
                        );
                        fs::write(
                            codex.join("session_index.jsonl"),
                            serde_json::json!({"id": native, "persona": persona, "cwd": home})
                                .to_string(),
                        )
                        .unwrap();
                    }
                    Err("transport may already have pasted".to_owned())
                },
            );
        assert_eq!(attempted, Some(true));
        assert_eq!(calls, 1);
        assert!(checked_refresh.get());
        assert!(direct.hosted_retry_blocked.get());
        assert_eq!(updated[0].status, DeliveryStatus::Pending);
        assert_eq!(updated[0].attempts, 1);
        let fresh_route = routes.get(persona).unwrap();
        assert!(matches!(
            fresh_route.route,
            VendorRoute::Codex { cwd: Some(_), .. }
        ));
        let binding = hosted_codex_assistant_binding(inner.store.as_ref(), persona)
            .unwrap()
            .unwrap();
        assert!(binding.allows_route(persona, Some(fresh_route)));
        assert!(matches!(
            inner.admit_direct_route(&updated[0], Some(fresh_route), &direct, false),
            DirectAdmission::Permit
        ));
    }

    #[test]
    fn hosted_codex_route_ownership_covers_backoff_and_allows_deliberate_release() {
        let rig = rig();
        let inner = &rig.inner;
        let persona = "resident";
        let former = "former-native";
        let native = "native-owner";
        let generation = "019b5a11-bc52-7000-8000-000000000001";
        let codex = |thread: &str| VendorRoute::Codex {
            thread_id: thread.into(),
            cwd: None,
        };
        let hosted_register = LocalRequest::RegisterRoute {
            persona: persona.into(),
            route: codex(native),
            explicit: true,
            replace: true,
            hosted_id: Some(format!("codex:{persona}")),
            hydration_generation: Some(generation.into()),
            hosted_session_verified: true,
            unverified_process: true,
        };
        let response = |request| inner.handle_local_request(request).0;
        set_hosted_codex_assistant(inner.store.as_ref(), persona, generation, Some(former));
        let mut former_registration = hosted_register.clone();
        if let LocalRequest::RegisterRoute { route, .. } = &mut former_registration {
            *route = codex(former);
        }
        assert!(matches!(
            response(former_registration),
            LocalResponse::RouteRegistered
        ));
        set_hosted_codex_assistant(inner.store.as_ref(), persona, generation, Some(native));
        assert!(matches!(
            response(hosted_register.clone()),
            LocalResponse::RouteRegistered
        ));
        assert_eq!(
            RouteTable::load(inner.config.routes_path.as_deref())
                .get(persona)
                .unwrap()
                .route,
            codex(native)
        );
        let replace = |name: &str, route: VendorRoute| LocalRequest::RegisterRoute {
            persona: name.into(),
            route,
            explicit: true,
            replace: true,
            hosted_id: None,
            hydration_generation: None,
            hosted_session_verified: false,
            unverified_process: false,
        };
        assert!(matches!(
            response(replace(
                persona,
                VendorRoute::Webhook {
                    socket_path: rig._tmp.path().join("other-vendor.sock")
                }
            )),
            LocalResponse::Error { .. }
        ));
        assert!(matches!(
            response(replace("other-persona", codex(native))),
            LocalResponse::Error { .. }
        ));
        for reason in ["runtime_gone", "crash_loop", "prerequisite_unavailable"] {
            set_hosted_codex_status(
                inner.store.as_ref(),
                persona,
                generation,
                Some(native),
                Some(reason),
            );
            assert!(matches!(
                response(hosted_register.clone()),
                LocalResponse::Error { .. }
            ));
            assert!(
                !hosted_codex_assistant_binding(inner.store.as_ref(), persona)
                    .unwrap()
                    .unwrap()
                    .allows_route(persona, lock(&inner.routes).get(persona))
            );
        }
        let external = codex("external-thread");
        set_hosted_codex_status(
            inner.store.as_ref(),
            persona,
            generation,
            Some(native),
            Some("clean_exit"),
        );
        assert!(matches!(
            response(replace(persona, external.clone())),
            LocalResponse::RouteRegistered
        ));
        let saved = RouteTable::load(inner.config.routes_path.as_deref());
        let entry = saved.get(persona).unwrap();
        assert_eq!(entry.route, external);
        assert_eq!(entry.registered_hosted_launch(persona), None);
        assert!(saved.get("other-persona").is_none());
    }

    #[test]
    fn hosted_codex_peer_admission_marks_only_new_unattempted_direct_mail() {
        let rig = rig();
        let inner = &rig.inner;
        set_hosted_codex_assistant(
            inner.store.as_ref(),
            "resident",
            "gen-2",
            Some("replacement"),
        );
        let mut args = mail("resident", "new peer mail");
        args.at = now_at();
        let (message, receipts) = rig.source.send_wire(args.clone()).unwrap();
        let publish = PeerFrame::Publish {
            message: message.clone(),
            direct_delivery_proof: Some(DirectDeliveryProof::Unattempted(Box::new(
                receipts[0].clone(),
            ))),
            receipts,
        };
        inner
            .process_incoming_peer_frame(rig.sender, publish.clone())
            .unwrap();
        assert_eq!(
            inner.store.list_wire_awaiting_daemon().unwrap()[0].0,
            message.id
        );
        let receipt = inner
            .store
            .list_wire_receipts(&message.id)
            .unwrap()
            .remove(0);
        assert_eq!(receipt.status, DeliveryStatus::Pending);
        assert_eq!(receipt.attempts, 0);
        inner.store.clear_wire_awaiting_daemon(&message.id).unwrap();
        inner
            .process_incoming_peer_frame(rig.sender, publish)
            .unwrap();
        assert!(inner.store.list_wire_awaiting_daemon().unwrap().is_empty());
        let (attempted, receipts) = rig.source.send_wire(args).unwrap();
        let receipts = receipts
            .into_iter()
            .map(|receipt| DeliveryReceipt {
                attempts: 1,
                ..receipt
            })
            .collect();
        inner
            .process_incoming_peer_frame(
                rig.sender,
                PeerFrame::Publish {
                    message: attempted,
                    receipts,
                    direct_delivery_proof: None,
                },
            )
            .unwrap();
        assert!(inner.store.list_wire_awaiting_daemon().unwrap().is_empty());
    }

    #[test]
    fn direct_admission_loses_to_ack_and_drain_during_route_discovery() {
        let rig = rig();
        let inner = &rig.inner;
        let socket = rig._tmp.path().join("ack-before-call.sock");
        let transport = crate::test_isolation::bind_unix_fixture(&socket).unwrap();
        transport.set_nonblocking(true).unwrap();
        assert!(matches!(
            inner
                .handle_local_request(LocalRequest::register(
                    "recipient",
                    VendorRoute::Webhook {
                        socket_path: socket
                    },
                    true,
                ))
                .0,
            LocalResponse::RouteRegistered
        ));
        let (at_boundary, boundary) = mpsc::channel();
        let (resume, resuming) = mpsc::channel();
        *lock(&inner.before_direct_route_admission) = Some(Box::new(move || {
            at_boundary.send(()).unwrap();
            resuming.recv_timeout(Duration::from_secs(5)).unwrap();
        }));
        let (LocalResponse::Sent { message, .. }, _) =
            inner.handle_local_request(LocalRequest::Send {
                args: mail("recipient", "Ack during discovery"),
            })
        else {
            panic!("direct send was rejected");
        };
        boundary.recv_timeout(Duration::from_secs(5)).unwrap();
        let [admission] = &inner.store.list_wire_delivery_admissions().unwrap()[..] else {
            panic!("new local send must have a durable admission");
        };
        assert_eq!(message.created_at, At::from_unix_millis(10));
        assert!(admission.queued_at > message.created_at);
        inner
            .store
            .update_wire_receipt(
                &message.id,
                "recipient",
                DeliveryStatus::Acked,
                false,
                now_at(),
            )
            .unwrap();
        inner.drain_awaiting_daemon_messages(false);
        assert!(
            inner
                .store
                .list_wire_delivery_admissions()
                .unwrap()
                .is_empty()
        );
        assert!(!lock(&inner.awaiting_daemon_state).contains_key(&message.id));
        resume.send(()).unwrap();
        let until = Instant::now() + Duration::from_secs(5);
        while Arc::strong_count(inner) != 1 {
            assert!(Instant::now() < until, "worker did not release its claim");
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(
            transport.accept().err().unwrap().kind(),
            io::ErrorKind::WouldBlock
        );
        let receipt = inner
            .store
            .list_wire_receipts(&message.id)
            .unwrap()
            .remove(0);
        assert_eq!(receipt.status, DeliveryStatus::Acked);
        assert_eq!(receipt.attempts, 0);
    }

    fn legacy_direct_frame(
        catch_up: bool,
        message: &WireMessage,
        receipts: &[DeliveryReceipt],
    ) -> serde_json::Value {
        if catch_up {
            serde_json::json!({
                "type": "sync_batch",
                "registry_events": [],
                "messages": [message],
                "receipts": receipts,
            })
        } else {
            serde_json::json!({
                "type": "publish",
                "message": message,
                "receipts": receipts,
            })
        }
    }

    fn schedule_verified_legacy_external_for_test(
        inner: &Arc<DaemonInner<RedbStore>>,
        message: &WireMessage,
        receipts: &[DeliveryReceipt],
    ) {
        let [receipt] = receipts else {
            panic!("the verified external fixture needs an exact singleton receipt");
        };
        assert!(receipt.is_unattempted());
        let (None, Some(runtime)) =
            (inner.hosted_codex_delivery_lookup)(inner.store.as_ref(), &receipt.recipient_name)
                .unwrap()
        else {
            panic!("the verified external fixture needs an external runtime");
        };
        let _order = lock(&inner.enqueue_gate);
        inner
            .schedule_delivery(
                message,
                receipts,
                QueuedDelivery {
                    message_id: message.id.clone(),
                    enqueued_at: now_at(),
                    locally_admitted_at: Some(now_at()),
                    direct: DirectDispatch::LegacyPeerExternal(Arc::new(LegacyPeerDelivery {
                        receipt: receipt.clone(),
                        runtime,
                        claimed: false,
                    })),
                    admitted_recipient_id: Some(receipt.recipient_id.clone()),
                },
                false,
                &mut Vec::new(),
            )
            .unwrap();
    }

    #[test]
    fn proofless_direct_history_and_bare_publish_never_dispatch() {
        let rig = rig();
        let inner = &rig.inner;
        let persona = "external";
        let socket = rig._tmp.path().join("legacy-external.sock");
        let transport = crate::test_isolation::bind_unix_fixture(&socket).unwrap();
        transport.set_nonblocking(true).unwrap();
        assert!(matches!(
            inner
                .handle_local_request(LocalRequest::register(
                    persona,
                    VendorRoute::Webhook {
                        socket_path: socket
                    },
                    true,
                ))
                .0,
            LocalResponse::RouteRegistered
        ));
        let (old_peer, _, _out) = inner
            .register_peer_with_catchup(
                crate::peer::PeerHandshakeOutcome {
                    remote_node_id: "old-a".into(),
                    remote_host: "node-a".into(),
                    remote_last_msg_seq: 0,
                    remote_last_rcpt_seq: 0,
                    remote_last_agent_seq: 0,
                },
                0,
            )
            .unwrap();
        let incoming = |json: serde_json::Value| {
            inner
                .process_incoming_peer_frame(
                    old_peer,
                    serde_json::from_slice(&serde_json::to_vec(&json).unwrap()).unwrap(),
                )
                .unwrap()
        };
        let assert_no_transport = || {
            wait_on_recovery(|| Arc::strong_count(inner) == 1);
            assert_eq!(
                transport.accept().err().unwrap().kind(),
                io::ErrorKind::WouldBlock
            );
        };

        let (history, offered) = rig
            .source
            .send_wire(mail(persona, "Historical direct message"))
            .unwrap();
        let first_frame = legacy_direct_frame(true, &history, &offered);
        incoming(first_frame.clone());
        assert_no_transport();
        assert_eq!(
            inner.store.list_wire_receipts(&history.id).unwrap(),
            offered
        );
        assert!(
            inner
                .store
                .wire_peer_inbox_only_messages(&[&history.id])
                .unwrap()
                .contains(&history.id)
        );

        // A retained external fence sweep may inspect the first batch before the
        // following terminal receipt arrives. It still cannot acquire authority.
        lock(&inner.overflow_recipients).insert(persona.into());
        inner.maybe_unfence_and_resume(persona, now_at());
        assert_no_transport();
        incoming(first_frame);
        let terminal = rig
            .source
            .update_wire_receipt(&history.id, persona, DeliveryStatus::Acked, true, now_at())
            .unwrap()
            .unwrap();
        incoming(serde_json::json!({
            "type": "sync_batch",
            "registry_events": [],
            "messages": [],
            "receipts": [terminal.clone()],
        }));
        assert_no_transport();
        assert_eq!(
            inner.store.list_wire_receipts(&history.id).unwrap(),
            [terminal]
        );

        // The sender_host field can match the ingress host or name another node.
        // V2's shared-secret authentication cannot verify origin in either case.
        for sender_host in [Some("node-a"), Some("node-other"), None] {
            let mut args = mail(persona, "Bare publish");
            args.sender_host = sender_host.map(str::to_owned);
            let (message, receipts) = rig.source.send_wire(args).unwrap();
            let bare = legacy_direct_frame(false, &message, &receipts);
            incoming(bare.clone());
            incoming(bare);
            let mut replay_with_proof = legacy_direct_frame(false, &message, &receipts);
            replay_with_proof["direct_delivery_proof"] = serde_json::to_value(
                DirectDeliveryProof::Unattempted(Box::new(receipts[0].clone())),
            )
            .unwrap();
            incoming(replay_with_proof);
            assert_eq!(
                inner.store.list_wire_receipts(&message.id).unwrap(),
                receipts
            );
            assert!(
                inner
                    .store
                    .wire_peer_inbox_only_messages(&[&message.id])
                    .unwrap()
                    .contains(&message.id)
            );
        }
        let (ambiguous, receipts) = rig
            .source
            .send_wire(mail(persona, "Ambiguous relay"))
            .unwrap();
        let mut relayed = legacy_direct_frame(false, &ambiguous, &receipts);
        relayed["direct_delivery_proof"] =
            serde_json::to_value(DirectDeliveryProof::Ambiguous).unwrap();
        incoming(relayed);
        assert!(
            inner
                .store
                .wire_peer_inbox_only_messages(&[&ambiguous.id])
                .unwrap()
                .contains(&ambiguous.id)
        );
        lock(&inner.overflow_recipients).insert(persona.into());
        inner.maybe_unfence_and_resume(persona, now_at());
        inner.drain_awaiting_daemon_messages(true);
        assert_no_transport();

        let (proved, receipts) = rig
            .source
            .send_wire(mail(persona, "Current proof"))
            .unwrap();
        let mut modern = legacy_direct_frame(false, &proved, &receipts);
        modern["direct_delivery_proof"] = serde_json::to_value(DirectDeliveryProof::Unattempted(
            Box::new(receipts[0].clone()),
        ))
        .unwrap();
        incoming(modern.clone());
        incoming(modern);
        wait_on_recovery(|| Arc::strong_count(inner) == 1);
        let (stream, _) = transport.accept().unwrap();
        let mut line = String::new();
        BufReader::new(stream).read_line(&mut line).unwrap();
        assert_eq!(
            serde_json::from_str::<WireMessage>(&line).unwrap().id,
            proved.id
        );
        assert_no_transport();
    }

    #[test]
    fn verified_external_delivery_stops_when_hosted_assignment_begins() {
        let rig = rig();
        let inner = &rig.inner;
        let persona = "external";
        let socket = rig._tmp.path().join("stale-external.sock");
        let transport = crate::test_isolation::bind_unix_fixture(&socket).unwrap();
        transport.set_nonblocking(true).unwrap();
        assert!(matches!(
            inner
                .handle_local_request(LocalRequest::register(
                    persona,
                    VendorRoute::Webhook {
                        socket_path: socket
                    },
                    true,
                ))
                .0,
            LocalResponse::RouteRegistered
        ));
        let store = Arc::clone(&inner.store);
        *lock(&inner.before_direct_route_admission) = Some(Box::new(move || {
            set_hosted_codex_assistant(store.as_ref(), persona, "gen-2", Some("replacement"));
        }));
        let (message, receipts) = inner
            .store
            .send_wire(mail(persona, "Ownership changed"))
            .unwrap();
        schedule_verified_legacy_external_for_test(inner, &message, &receipts);
        wait_on_recovery(|| Arc::strong_count(inner) == 1);
        assert!(lock(&inner.before_direct_route_admission).is_none());
        assert!(inner.store.list_wire_receipts(&message.id).unwrap()[0].is_unattempted());
        inner.drain_awaiting_daemon_messages(true);
        assert!(
            inner
                .store
                .list_wire_delivery_admissions()
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            transport.accept().err().unwrap().kind(),
            io::ErrorKind::WouldBlock
        );
    }

    #[test]
    fn legacy_external_composer_reprobe_only_resumes_a_proven_zero_key_hold() {
        let zero_keys =
            "composer_occupied_by_non_wire_input: holding delivery without sending keys";
        let session_busy = "composer_occupied_by_non_wire_input: session_busy: Claude session is not idle; holding delivery without sending keys";
        let uncertain = "composer_occupied_by_non_wire_input: composer holds input after paste";
        for (first_result, become_hosted) in [
            (zero_keys, false),
            (zero_keys, true),
            (session_busy, false),
            (uncertain, false),
        ] {
            let rig = rig();
            let inner = &rig.inner;
            let recipient = "external";
            let socket = rig._tmp.path().join("legacy-composer.sock");
            let transport = crate::test_isolation::bind_unix_fixture(&socket).unwrap();
            transport.set_nonblocking(true).unwrap();
            assert!(matches!(
                inner
                    .handle_local_request(LocalRequest::register(
                        recipient,
                        VendorRoute::Webhook {
                            socket_path: socket
                        },
                        true,
                    ))
                    .0,
                LocalResponse::RouteRegistered
            ));
            // Run an already-admitted job on this thread so its first real dispatch
            // attempt can use the composer test double.
            let released_route = (first_result == session_busy)
                .then(|| lock(&inner.routes).get(recipient).unwrap().clone());
            lock(&inner.dispatch_queues).insert(
                recipient.into(),
                RecipientDispatchQueue {
                    worker_active: true,
                    released_route,
                    ..Default::default()
                },
            );
            let (message, receipts) = inner
                .store
                .send_wire(mail(recipient, "Composer hold"))
                .unwrap();
            let legacy = legacy_direct_frame(false, &message, &receipts);
            schedule_verified_legacy_external_for_test(inner, &message, &receipts);
            with_transport(Err(first_result.into()), || {
                Arc::clone(inner).run_recipient_queue(recipient.into());
                assert_eq!(TRANSPORT_CALLS.with(Cell::get), 1);
            });
            let held = inner
                .store
                .list_wire_receipts(&message.id)
                .unwrap()
                .remove(0);
            let known_zero = first_result != uncertain;
            assert_eq!(held.status, DeliveryStatus::Pending);
            assert_eq!(held.attempts, u32::from(!known_zero));
            assert_ne!(held.updated_at, receipts[0].updated_at);
            assert!(
                inner
                    .store
                    .wire_guarded_delivery_messages(&[&message.id])
                    .unwrap()
                    .contains(&message.id)
            );
            assert!(
                inner
                    .store
                    .list_wire_delivery_admissions()
                    .unwrap()
                    .is_empty()
            );
            assert_eq!(
                transport.accept().err().unwrap().kind(),
                io::ErrorKind::WouldBlock
            );

            if become_hosted {
                let store = Arc::clone(&inner.store);
                *lock(&inner.before_direct_route_admission) = Some(Box::new(move || {
                    set_hosted_codex_assistant(
                        store.as_ref(),
                        recipient,
                        "gen-2",
                        Some("replacement"),
                    );
                }));
            }
            if first_result == session_busy {
                let retry_at = lock(&inner.dispatch_queues)[recipient]
                    .composer_retry_at
                    .clone()
                    .unwrap();
                inner.poll_retained_fences(retry_at);
            } else {
                *lock(&inner.composer_probe_hook) = Some(Box::new(|_, _| Some(true)));
                let now = if known_zero {
                    lock(&inner.composer_occupied_reprobes)[recipient]
                        .next_probe_at
                        .clone()
                } else {
                    assert!(!lock(&inner.composer_occupied_reprobes).contains_key(recipient));
                    At::from_unix_millis(now_at().unix_millis() + 60_000)
                };
                inner.poll_composer_occupied_holds(now);
            }
            wait_on_recovery(|| Arc::strong_count(inner) == 1);
            inner
                .process_incoming_peer_frame(rig.sender, serde_json::from_value(legacy).unwrap())
                .unwrap();
            wait_on_recovery(|| Arc::strong_count(inner) == 1);
            let receipt = inner
                .store
                .list_wire_receipts(&message.id)
                .unwrap()
                .remove(0);
            if known_zero && !become_hosted {
                let (stream, _) = transport.accept().unwrap();
                let mut line = String::new();
                BufReader::new(stream).read_line(&mut line).unwrap();
                assert_eq!(
                    serde_json::from_str::<WireMessage>(&line).unwrap().id,
                    message.id
                );
                assert_eq!(
                    (receipt.status, receipt.attempts),
                    (DeliveryStatus::Acked, 1)
                );
            } else {
                assert_eq!(receipt, held);
            }
            assert!(lock(&inner.before_direct_route_admission).is_none());
            assert_eq!(
                transport.accept().err().unwrap().kind(),
                io::ErrorKind::WouldBlock
            );
        }
    }

    #[test]
    fn legacy_zero_key_continuation_survives_older_uncertain_mail_until_ack() {
        let rig = rig();
        let inner = &rig.inner;
        let recipient = "external";
        let socket = rig._tmp.path().join("legacy-composer-ack.sock");
        let transport = crate::test_isolation::bind_unix_fixture(&socket).unwrap();
        transport.set_nonblocking(true).unwrap();
        assert!(matches!(
            inner
                .handle_local_request(LocalRequest::register(
                    recipient,
                    VendorRoute::Webhook {
                        socket_path: socket
                    },
                    true,
                ))
                .0,
            LocalResponse::RouteRegistered
        ));

        let (older, _) = inner
            .store
            .send_wire(mail(recipient, "Older uncertain mail"))
            .unwrap();
        let uncertain = inner
            .store
            .update_wire_receipt(
                &older.id,
                recipient,
                DeliveryStatus::Pending,
                true,
                now_at(),
            )
            .unwrap()
            .unwrap();
        assert_eq!(uncertain.attempts, 1);

        lock(&inner.dispatch_queues).insert(
            recipient.into(),
            RecipientDispatchQueue {
                worker_active: true,
                ..Default::default()
            },
        );
        let (message, receipts) = inner
            .store
            .send_wire(mail(recipient, "Proven zero-key composer hold"))
            .unwrap();
        schedule_verified_legacy_external_for_test(inner, &message, &receipts);
        with_transport(
            Err(
                "composer_occupied_by_non_wire_input: holding delivery without sending keys".into(),
            ),
            || {
                Arc::clone(inner).run_recipient_queue(recipient.into());
                assert_eq!(TRANSPORT_CALLS.with(Cell::get), 1);
            },
        );

        let (held, next_probe_at) = {
            let reprobes = lock(&inner.composer_occupied_reprobes);
            let entry = &reprobes[recipient];
            (
                entry.legacy_continuation.as_ref().unwrap().receipt.clone(),
                entry.next_probe_at.clone(),
            )
        };
        assert!(held.is_unattempted());
        assert_eq!(held.message_id, message.id);
        *lock(&inner.composer_probe_hook) = Some(Box::new(|_, _| {
            panic!("must not probe while the older attempted receipt is pending")
        }));
        inner.poll_composer_occupied_holds(next_probe_at);
        assert!(lock(&inner.composer_occupied_reprobes)[recipient].waiting_for_ack);
        assert_eq!(
            inner.store.list_wire_receipts(&older.id).unwrap(),
            [uncertain]
        );
        assert_eq!(inner.store.list_wire_receipts(&message.id).unwrap(), [held]);
        assert_eq!(
            transport.accept().err().unwrap().kind(),
            io::ErrorKind::WouldBlock
        );

        assert!(matches!(
            inner.handle_local_request(LocalRequest::Ack {
                message_ids: vec![older.id.clone()],
                recipient: recipient.into(),
            }).0,
            LocalResponse::Acked { receipts }
                if receipts.len() == 1 && receipts[0].message_id == older.id
        ));
        wait_on_recovery(|| Arc::strong_count(inner) == 1);
        let (stream, _) = transport.accept().unwrap();
        let mut line = String::new();
        BufReader::new(stream).read_line(&mut line).unwrap();
        assert_eq!(
            serde_json::from_str::<WireMessage>(&line).unwrap().id,
            message.id
        );
        let receipt = inner
            .store
            .list_wire_receipts(&message.id)
            .unwrap()
            .remove(0);
        assert_eq!(
            (receipt.status, receipt.attempts),
            (DeliveryStatus::Acked, 1)
        );
        let receipt = inner.store.list_wire_receipts(&older.id).unwrap().remove(0);
        assert_eq!(
            (receipt.status, receipt.attempts),
            (DeliveryStatus::Acked, 1)
        );
        assert!(!lock(&inner.composer_occupied_reprobes).contains_key(recipient));
        assert_eq!(
            transport.accept().err().unwrap().kind(),
            io::ErrorKind::WouldBlock
        );
    }

    #[test]
    fn external_codex_refusal_observation_requires_local_send_provenance() {
        let rig = rig();
        let inner = &rig.inner;
        inner.shutdown.store(true, Ordering::SeqCst);

        let mut recovered_args = mail("recovered", "durable admission");
        recovered_args.at = now_at();
        let (recovered, _) = inner
            .store
            .send_wire_awaiting_daemon(recovered_args)
            .unwrap();
        inner.drain_awaiting_daemon_messages(true);
        let first_external_claim = DirectDispatch::FirstClaim {
            require_hosted: false,
        };
        let recovered_authorization = inner.direct_dispatch(&recovered.id);
        assert_eq!(
            inner.local_direct_delivery_requires_hosted(&recovered.id, &recovered_authorization),
            None
        );
        assert_eq!(
            inner.local_direct_delivery_requires_hosted(&recovered.id, &first_external_claim),
            None,
            "recovered admission must never supply local-send provenance"
        );

        let peer_agent = inner
            .store
            .register_agent(RegisterAgentArgs {
                display_name: "External".into(),
                email: None,
                project: "ferroloop".into(),
                role: AgentRole::Assistant,
                extra_areas: Vec::new(),
                create_area: true,
                replace: false,
                at: now_at(),
                by: "test".into(),
            })
            .unwrap();
        lock(&inner.routes).upsert_explicit(
            &peer_agent.name_key,
            VendorRoute::codex("019b5a11-bc52-7000-8000-0000000000cc".into(), None),
            now_at(),
        );
        let mut peer_args = mail(&peer_agent.name_key, "imported admission");
        peer_args.at = now_at();
        let (peer, receipts) = rig
            .source
            .send_wire_recover_hosted(peer_args, now_at())
            .unwrap();
        inner
            .process_incoming_peer_frame(
                rig.sender,
                PeerFrame::Publish {
                    message: peer.clone(),
                    direct_delivery_proof: Some(DirectDeliveryProof::Unattempted(Box::new(
                        receipts[0].clone(),
                    ))),
                    receipts,
                },
            )
            .unwrap();

        let (LocalResponse::Sent { message: local, .. }, _) =
            inner.handle_local_request(LocalRequest::Send {
                args: mail("local", "local admission"),
            })
        else {
            panic!("local send was rejected");
        };
        for (ingress, message, expected) in [("peer", peer, false), ("local", local, true)] {
            let authorization = inner.direct_dispatch(&message.id);
            assert_eq!(
                authorization, first_external_claim,
                "{ingress} admission must qualify for an external claim"
            );
            assert_eq!(
                inner.local_direct_delivery_requires_hosted(&message.id, &authorization),
                expected.then_some(false),
                "{ingress} admission diagnostic provenance"
            );
            assert_eq!(
                inner.local_direct_delivery_requires_hosted(
                    &message.id,
                    &DirectDispatch::FirstClaim {
                        require_hosted: true
                    },
                ),
                expected.then_some(true),
                "{ingress} hosted admission diagnostic provenance"
            );
        }
    }

    #[test]
    fn admitted_peer_name_uses_known_external_route_with_fallback_receipt() {
        let rig = rig();
        let inner = &rig.inner;
        let socket = rig._tmp.path().join("external-peer.sock");
        let transport = crate::test_isolation::bind_unix_fixture(&socket).unwrap();
        transport.set_nonblocking(true).unwrap();
        let agent = inner
            .store
            .register_agent(RegisterAgentArgs {
                display_name: "External".into(),
                email: None,
                project: "ferroloop".into(),
                role: AgentRole::Assistant,
                extra_areas: Vec::new(),
                create_area: true,
                replace: false,
                at: now_at(),
                by: "test".into(),
            })
            .unwrap();
        assert!(matches!(
            inner
                .handle_local_request(LocalRequest::register(
                    &agent.name_key,
                    VendorRoute::Webhook {
                        socket_path: socket
                    },
                    true,
                ))
                .0,
            LocalResponse::RouteRegistered
        ));
        let (message, receipts) = rig
            .source
            .send_wire_recover_hosted(
                mail(&agent.name_key, "Direct mail with sender's fallback key"),
                now_at(),
            )
            .unwrap();
        assert_ne!(receipts[0].recipient_id, agent.id.0);
        let frame = PeerFrame::Publish {
            message: message.clone(),
            direct_delivery_proof: Some(DirectDeliveryProof::Unattempted(Box::new(
                receipts[0].clone(),
            ))),
            receipts,
        };
        inner
            .process_incoming_peer_frame(rig.sender, frame.clone())
            .unwrap();
        let until = Instant::now() + Duration::from_secs(5);
        let stream = loop {
            if let Ok((stream, _)) = transport.accept() {
                break stream;
            }
            assert!(
                Instant::now() < until,
                "peer mail did not reach external webhook"
            );
            std::thread::sleep(Duration::from_millis(5));
        };
        let mut line = String::new();
        BufReader::new(stream).read_line(&mut line).unwrap();
        assert_eq!(
            serde_json::from_str::<WireMessage>(&line).unwrap().id,
            message.id
        );
        while Arc::strong_count(inner) != 1 {
            assert!(Instant::now() < until, "worker did not persist receipt");
            std::thread::sleep(Duration::from_millis(5));
        }
        inner
            .process_incoming_peer_frame(rig.sender, frame)
            .unwrap();
        assert!(
            inner
                .store
                .list_wire_delivery_admissions()
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            inner.store.list_wire_receipts(&message.id).unwrap()[0].attempts,
            1
        );
        assert_eq!(
            transport.accept().err().unwrap().kind(),
            io::ErrorKind::WouldBlock
        );
    }

    #[test]
    fn admitted_peer_agent_id_delivers_before_the_receiving_registry_row() {
        let rig = rig();
        let inner = &rig.inner;
        let socket = rig._tmp.path().join("external-peer.sock");
        let transport = crate::test_isolation::bind_unix_fixture(&socket).unwrap();
        transport.set_nonblocking(true).unwrap();
        let agent = rig
            .source
            .register_agent(RegisterAgentArgs {
                display_name: "External".into(),
                email: None,
                project: "ferroloop".into(),
                role: AgentRole::Assistant,
                extra_areas: Vec::new(),
                create_area: true,
                replace: false,
                at: now_at(),
                by: "test".into(),
            })
            .unwrap();
        assert!(matches!(
            inner
                .handle_local_request(LocalRequest::register(
                    &agent.name_key,
                    VendorRoute::Webhook {
                        socket_path: socket
                    },
                    true,
                ))
                .0,
            LocalResponse::RouteRegistered
        ));
        assert!(
            inner
                .store
                .agent_by_name(&agent.name_key)
                .unwrap()
                .is_none()
        );
        let mut args = mail(&agent.name_key, "Positive proof before registry sync");
        args.to = WireAddress::AgentId(agent.id.clone());
        args.at = now_at();
        let (message, receipts) = rig.source.send_wire_awaiting_daemon(args).unwrap();
        assert_eq!(receipts[0].recipient_id, agent.id.0);
        let frame = PeerFrame::Publish {
            message: message.clone(),
            direct_delivery_proof: Some(DirectDeliveryProof::Unattempted(Box::new(
                receipts[0].clone(),
            ))),
            receipts,
        };
        inner
            .process_incoming_peer_frame(rig.sender, frame.clone())
            .unwrap();
        let until = Instant::now() + Duration::from_secs(5);
        let stream = loop {
            if let Ok((stream, _)) = transport.accept() {
                break stream;
            }
            assert!(
                Instant::now() < until,
                "peer mail did not reach external webhook"
            );
            std::thread::sleep(Duration::from_millis(5));
        };
        let mut line = String::new();
        BufReader::new(stream).read_line(&mut line).unwrap();
        assert_eq!(
            serde_json::from_str::<WireMessage>(&line).unwrap().id,
            message.id
        );
        while Arc::strong_count(inner) != 1 {
            assert!(Instant::now() < until, "worker did not persist receipt");
            std::thread::sleep(Duration::from_millis(5));
        }
        inner
            .process_incoming_peer_frame(rig.sender, frame)
            .unwrap();
        assert!(
            inner
                .store
                .list_wire_delivery_admissions()
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            inner.store.list_wire_receipts(&message.id).unwrap()[0].attempts,
            1
        );
        assert_eq!(
            transport.accept().err().unwrap().kind(),
            io::ErrorKind::WouldBlock
        );
    }

    #[test]
    fn delegated_direct_delivery_waits_for_late_external_registration() {
        let rig = rig();
        let inner = &rig.inner;
        let persona = "external";
        let mut args = mail(persona, "Delegated while daemon had no route");
        args.at = now_at();
        let (message, receipts) = inner.store.send_wire_awaiting_daemon(args).unwrap();
        assert_eq!(
            inner
                .store
                .wire_unattempted_delivery_proofs(&[&message.id])
                .unwrap(),
            receipts
        );
        inner.drain_awaiting_daemon_messages(true);
        wait_on_recovery(|| !lock(&inner.dispatch_queues).contains_key(persona));
        assert!(inner.store.list_wire_receipts(&message.id).unwrap()[0].is_unattempted());

        let path = rig._tmp.path().join("late-external.sock");
        let transport = crate::test_isolation::bind_unix_fixture(&path).unwrap();
        transport.set_nonblocking(true).unwrap();
        assert!(matches!(
            inner
                .handle_local_request(LocalRequest::register(
                    persona,
                    VendorRoute::Webhook { socket_path: path },
                    true,
                ))
                .0,
            LocalResponse::RouteRegistered
        ));
        inner.drain_awaiting_daemon_messages(true);
        wait_on_recovery(|| {
            inner.store.list_wire_receipts(&message.id).unwrap()[0].status == DeliveryStatus::Acked
                && Arc::strong_count(inner) == 1
        });
        let (stream, _) = transport.accept().unwrap();
        let mut line = String::new();
        BufReader::new(stream).read_line(&mut line).unwrap();
        assert_eq!(
            serde_json::from_str::<WireMessage>(&line).unwrap().id,
            message.id
        );
        assert_eq!(
            transport.accept().err().unwrap().kind(),
            io::ErrorKind::WouldBlock
        );
        assert_eq!(
            inner.store.list_wire_receipts(&message.id).unwrap()[0].attempts,
            1
        );
    }

    #[test]
    fn expired_hosted_delivery_cannot_send_when_its_parked_worker_wakes() {
        let rig = rig();
        let inner = &rig.inner;
        let persona = "resident";
        let generation = "gen-2";
        let native = "replacement";
        set_hosted_codex_assistant(inner.store.as_ref(), persona, generation, Some(native));
        let old = At::from_unix_millis(
            now_at()
                .unix_millis()
                .saturating_sub(MAX_AWAITING_DAEMON_AGE_MS),
        );
        let (expired, receipts) = inner
            .store
            .send_wire_recover_hosted(mail(persona, "Expires while awaiting registration"), old)
            .unwrap();
        {
            let _order = lock(&inner.enqueue_gate);
            lock(&inner.awaiting_daemon_state).insert(
                expired.id.clone(),
                AwaitingDaemonEntry {
                    direct_singleton: true,
                    require_hosted: true,
                    ..Default::default()
                },
            );
            inner
                .schedule_dispatch(&expired, &receipts, now_at(), &mut Vec::new())
                .unwrap();
        }
        wait_on_recovery(|| {
            lock(&inner.dispatch_queues)
                .get(persona)
                .is_some_and(|queue| queue.waiting_for_hosted_registration && !queue.worker_active)
                && Arc::strong_count(inner) == 1
        });
        // Retained or overflowing prefixes must not re-park an expired job after
        // the claim is rejected, or they could indefinitely block valid work.
        lock(&inner.dispatch_queues)
            .get_mut(persona)
            .unwrap()
            .overflowed = true;
        inner.drain_awaiting_daemon_messages(false);
        assert!(
            inner
                .store
                .list_wire_delivery_admissions()
                .unwrap()
                .is_empty()
        );
        assert!(!lock(&inner.awaiting_daemon_state).contains_key(&expired.id));

        let route = VendorRoute::Codex {
            thread_id: native.into(),
            cwd: None,
        };
        lock(&inner.routes).upsert_explicit_with_meta(
            persona,
            route,
            now_at(),
            Some(format!("codex:{persona}")),
            Some(generation.into()),
            true,
        );
        let binding = hosted_codex_assistant_binding(inner.store.as_ref(), persona)
            .unwrap()
            .unwrap();
        assert!(binding.allows_route(persona, lock(&inner.routes).get(persona)));
        let observed_boundary = Arc::new(AtomicBool::new(false));
        let probe = Arc::clone(&observed_boundary);
        *lock(&inner.before_direct_route_admission) = Some(Box::new(move || {
            probe.store(true, Ordering::SeqCst);
        }));
        with_transport(Ok(()), || {
            Arc::clone(inner).run_recipient_queue(persona.into());
            assert_eq!(TRANSPORT_CALLS.with(Cell::get), 0);
        });
        assert!(observed_boundary.load(Ordering::SeqCst));
        assert!(inner.store.list_wire_receipts(&expired.id).unwrap()[0].is_unattempted());
        assert!(!lock(&inner.dispatch_queues).contains_key(persona));
    }

    #[test]
    fn hosted_registration_and_ack_fence_sweeps_leave_history_for_manual_recovery() {
        for ack in [false, true] {
            let rig = rig();
            let inner = &rig.inner;
            let persona = "resident";
            let generation = "gen-2";
            let native = "replacement";
            set_hosted_codex_assistant(inner.store.as_ref(), persona, generation, Some(native));
            let register = || {
                inner
                    .handle_local_request(LocalRequest::RegisterRoute {
                        persona: persona.into(),
                        route: VendorRoute::Codex {
                            thread_id: native.into(),
                            cwd: None,
                        },
                        explicit: true,
                        replace: true,
                        hosted_id: Some(format!("codex:{persona}")),
                        hydration_generation: Some(generation.into()),
                        hosted_session_verified: true,
                        unverified_process: true,
                    })
                    .0
            };
            if ack {
                assert!(matches!(register(), LocalResponse::RouteRegistered));
            }
            let (historical, mut receipts) =
                rig.source.send_wire(mail(persona, "Historical")).unwrap();
            let attempts = u32::from(!ack);
            receipts[0].attempts = attempts;
            inner
                .process_incoming_peer_frame(
                    rig.sender,
                    PeerFrame::Publish {
                        message: historical.clone(),
                        receipts,
                        direct_delivery_proof: None,
                    },
                )
                .unwrap();
            assert!(
                inner
                    .store
                    .list_wire_delivery_admissions()
                    .unwrap()
                    .is_empty()
            );
            lock(&inner.overflow_recipients).insert(persona.into());
            lock(&inner.fence_routes).insert(
                persona.into(),
                VendorRoute::Codex {
                    thread_id: "retired".into(),
                    cwd: None,
                },
            );
            // Leave the spawn tripwire armed if the sweep correctly excludes
            // this history, making the assertion independent of worker timing.
            inner.fail_next_worker_spawn.store(true, Ordering::SeqCst);
            if ack {
                let (trigger, _) = inner
                    .store
                    .send_wire(mail(persona, "Independent ACK"))
                    .unwrap();
                assert!(matches!(
                    inner
                        .handle_local_request(LocalRequest::Ack {
                            recipient: persona.into(),
                            message_ids: vec![trigger.id],
                        })
                        .0,
                    LocalResponse::Acked { .. }
                ));
            } else {
                assert!(matches!(register(), LocalResponse::RouteRegistered));
            }
            assert!(!inner.is_recipient_fenced(persona));
            assert!(inner.fail_next_worker_spawn.load(Ordering::SeqCst));
            let receipt = &inner.store.list_wire_receipts(&historical.id).unwrap()[0];
            assert_eq!(
                (receipt.status, receipt.attempts),
                (DeliveryStatus::Pending, attempts)
            );
        }
    }

    #[test]
    fn retained_fence_release_does_not_steal_inline_and_claimed_direct_jobs() {
        let (tmp, inner, _, original, _) = timed_recovery_fixture();
        let (inline, _) = inner
            .store
            .send_wire_recover_hosted(mail("held", "Inline admission awaiting caller"), now_at())
            .unwrap();
        let (started, receipts) = inner
            .store
            .send_wire_recover_hosted(mail("held", "Inline caller has claimed delivery"), now_at())
            .unwrap();
        assert!(inner.store.claim_wire_delivery(&receipts[0]).unwrap());
        let socket = tmp.path().join("new-fence-route.sock");
        let transport = crate::test_isolation::bind_unix_fixture(&socket).unwrap();
        transport.set_nonblocking(true).unwrap();
        let (response, _) = inner.handle_local_request(LocalRequest::RegisterRoute {
            persona: "held".into(),
            route: VendorRoute::Webhook {
                socket_path: socket,
            },
            explicit: true,
            replace: true,
            hosted_id: None,
            hydration_generation: None,
            hosted_session_verified: false,
            unverified_process: false,
        });
        assert!(matches!(response, LocalResponse::RouteRegistered));
        wait_on_recovery(|| Arc::strong_count(&inner) == 1);
        let (stream, _) = transport.accept().unwrap();
        let mut line = String::new();
        BufReader::new(stream).read_line(&mut line).unwrap();
        assert_eq!(
            serde_json::from_str::<WireMessage>(&line).unwrap().id,
            original
        );
        for id in [&inline.id, &started.id] {
            assert!(inner.store.list_wire_receipts(id).unwrap()[0].is_unattempted());
        }
        assert_eq!(
            transport.accept().err().unwrap().kind(),
            io::ErrorKind::WouldBlock
        );
        assert_eq!(
            inner
                .store
                .wire_guarded_delivery_messages(&[&inline.id, &started.id])
                .unwrap(),
            BTreeSet::from([inline.id, started.id]),
        );
    }

    #[test]
    fn split_peer_catchup_attaches_only_current_unattempted_proof_to_envelope() {
        let rig = rig();
        let inner = &rig.inner;
        let queued_at = now_at();
        let (historical, _) = rig
            .source
            .send_wire_recover_hosted(mail("history", "Resolved before sync"), queued_at.clone())
            .unwrap();
        rig.source
            .update_wire_receipt(
                &historical.id,
                "history",
                DeliveryStatus::Acked,
                true,
                now_at(),
            )
            .unwrap();
        let (fresh, fresh_receipts) = rig
            .source
            .send_wire_recover_hosted(mail("fresh", "Still unattempted"), queued_at)
            .unwrap();
        let proofs = rig
            .source
            .wire_unattempted_delivery_proofs(&[&historical.id, &fresh.id])
            .unwrap();
        assert_eq!(proofs, fresh_receipts);
        let mut envelopes = vec![historical.clone(), fresh.clone()];
        for index in envelopes.len()..MAX_SYNC_BATCH_ITEMS {
            let mut filler = historical.clone();
            filler.id = MessageId(fl_core::ids::seq_iri(index as u64));
            filler.to = WireAddress::AgentName("unrelated".into());
            envelopes.push(filler);
        }
        let journal: Vec<_> = rig
            .source
            .wire_receipt_snapshot_after(0)
            .unwrap()
            .rows
            .into_iter()
            .map(|(_, receipt)| receipt)
            .collect();
        assert!(
            journal
                .iter()
                .any(|receipt| { receipt.message_id == historical.id && receipt.is_unattempted() })
        );
        let mut frames = build_sync_batches(Vec::new(), envelopes, journal, proofs).into_iter();
        let envelope_frame = frames.next().unwrap();
        assert!(matches!(
            &envelope_frame,
            PeerFrame::SyncBatch { messages, receipts, direct_delivery_proofs, .. }
                if messages.len() == MAX_SYNC_BATCH_ITEMS && receipts.is_empty()
                    && direct_delivery_proofs.as_ref() == Some(&fresh_receipts)
        ));
        inner
            .process_incoming_peer_frame(rig.sender, envelope_frame)
            .unwrap();
        let [waiting] = &inner.store.list_wire_delivery_admissions().unwrap()[..] else {
            panic!("only the current exact proof should create an admission");
        };
        assert_eq!(waiting.message_id, fresh.id);
        let relayed = rig.observed.try_iter().find(|frame| {
            matches!(frame, PeerFrame::Publish { message, .. } if message.id == historical.id)
        });
        assert!(matches!(
            relayed,
            Some(PeerFrame::Publish {
                direct_delivery_proof: Some(DirectDeliveryProof::Ambiguous),
                ..
            })
        ));
        for frame in frames {
            inner
                .process_incoming_peer_frame(rig.sender, frame)
                .unwrap();
        }
        let historical_receipt = inner
            .store
            .list_wire_receipts(&historical.id)
            .unwrap()
            .remove(0);
        assert_eq!(historical_receipt.status, DeliveryStatus::Acked);
        assert_eq!(historical_receipt.attempts, 1);
        assert_eq!(
            inner.store.list_wire_delivery_admissions().unwrap()[0].message_id,
            fresh.id
        );
    }

    #[test]
    fn hosted_codex_inline_hold_keeps_its_admission_when_the_launch_changes() {
        let rig = rig();
        let inner = &rig.inner;
        let persona = "resident";
        let mut routes = RouteTable::default();
        routes.upsert_explicit_with_meta(
            persona,
            VendorRoute::codex("old-thread".to_owned(), None),
            now_at(),
            Some(format!("codex:{persona}")),
            Some("gen-1".into()),
            true,
        );
        set_hosted_codex_assistant(inner.store.as_ref(), persona, "gen-1", Some("old-thread"));
        assert!(
            hosted_codex_assistant_binding(inner.store.as_ref(), persona)
                .unwrap()
                .unwrap()
                .allows_route(persona, routes.get(persona))
        );
        let (message, _) = inner
            .store
            .send_wire_recover_hosted(mail(persona, "inline during rotation"), now_at())
            .unwrap();
        set_hosted_codex_assistant(inner.store.as_ref(), persona, "gen-2", Some("replacement"));
        crate::dispatcher::dispatch_message_for_workspace_store(
            inner.store.as_ref(),
            &mut routes,
            Some(rig._tmp.path()),
            &message,
            now_at(),
        )
        .unwrap();
        assert_eq!(
            inner.store.list_wire_awaiting_daemon().unwrap()[0].0,
            message.id
        );
        let receipt = inner
            .store
            .list_wire_receipts(&message.id)
            .unwrap()
            .remove(0);
        assert_eq!(receipt.status, DeliveryStatus::Pending);
        assert_eq!(receipt.attempts, 0);
    }

    #[test]
    fn hosted_codex_empty_restart_snapshot_keeps_new_durable_admission() {
        let (_tmp, mut inner) = fault_rig();
        let test = Arc::get_mut(&mut inner).unwrap();
        test.hosted_codex_lookup =
            |store, recipient| hosted_codex_assistant_binding(&store.inner, recipient);
        test.hosted_codex_delivery_lookup =
            |store, recipient| hosted_codex_delivery_binding(&store.inner, recipient);
        set_hosted_codex_assistant(&inner.store.inner, "held", "gen-2", Some("replacement"));
        let (snapshot_read, reading) = mpsc::channel();
        let (resume, resuming) = mpsc::channel();
        *lock(&inner.store.after_awaiting_snapshot) = Some(Box::new(move || {
            snapshot_read.send(()).unwrap();
            resuming.recv_timeout(Duration::from_secs(5)).unwrap();
        }));
        std::thread::scope(|scope| {
            let drain = scope.spawn(|| inner.drain_awaiting_daemon_messages(false));
            reading.recv_timeout(Duration::from_secs(5)).unwrap();
            let mut args = mail("held", "new during empty snapshot");
            args.at = now_at();
            let (response, _) = inner.handle_local_request(LocalRequest::Send { args });
            let LocalResponse::Sent { message, .. } = response else {
                panic!("send did not succeed")
            };
            resume.send(()).unwrap();
            drain.join().unwrap();
            assert!(lock(&inner.awaiting_daemon_state).contains_key(&message.id));
        });
    }

    #[test]
    fn hosted_direct_admissions_survive_interrupted_acceptance_on_both_backends() {
        use crate::test_isolation::INTERRUPTED_ACCEPTANCE_BACKEND;
        use fl_store::BackendKind;

        if let Ok(backend) = std::env::var(INTERRUPTED_ACCEPTANCE_BACKEND) {
            let executable = PathBuf::from(std::env::var_os("FL_WIRE_CODEX_BIN").unwrap());
            exercise_interrupted_hosted_acceptance(
                BackendKind::parse(&backend).unwrap(),
                &executable,
            );
            return;
        }

        // Each backend gets a private fake Codex without changing other tests' environment.
        for backend in [BackendKind::Redb, BackendKind::Ferro] {
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "daemon::tests::hosted_direct_admissions_survive_interrupted_acceptance_on_both_backends",
                    "--test-threads=1",
                ])
                .env(INTERRUPTED_ACCEPTANCE_BACKEND, backend.as_str())
                .env_remove("FL_WIRE_CODEX_BIN")
                .env_remove("FL_WIRE_CODEX_CONTROL_SOCK")
                .output()
                .unwrap();
            assert!(
                output.status.success()
                    && String::from_utf8_lossy(&output.stdout).contains("running 1 test"),
                "{backend:?} child failed: {}\n{}\n{}",
                output.status,
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
        }
    }

    fn register_queue_guard_test_route<S>(
        tmp: &TempDir,
        inner: &Arc<DaemonInner<S>>,
    ) -> crate::test_isolation::RegisteredUnixListener
    where
        S: MessageStore + AgentRegistry + Send + Sync + 'static,
    {
        let path = tmp.path().join("queue-guard-recovery.sock");
        let listener = crate::test_isolation::bind_unix_fixture(&path).unwrap();
        listener.set_nonblocking(true).unwrap();
        assert!(matches!(
            inner
                .handle_local_request(LocalRequest::RegisterRoute {
                    persona: "held".into(),
                    route: VendorRoute::Webhook { socket_path: path },
                    explicit: true,
                    replace: true,
                    hosted_id: None,
                    hydration_generation: None,
                    hosted_session_verified: false,
                    unverified_process: false,
                })
                .0,
            LocalResponse::RouteRegistered
        ));
        listener
    }

    fn send_queue_guard_test_mail<S>(inner: &Arc<DaemonInner<S>>, subject: &str) -> WireMessage
    where
        S: MessageStore + AgentRegistry + Send + Sync + 'static,
    {
        let LocalResponse::Sent { message, .. } = inner
            .handle_local_request(LocalRequest::Send {
                args: mail("held", subject),
            })
            .0
        else {
            panic!("fixture could not store mail");
        };
        message
    }

    fn assert_queue_guard_test_pending<S>(
        inner: &Arc<DaemonInner<S>>,
        listener: &UnixListener,
        messages: &[&WireMessage],
    ) where
        S: MessageStore + AgentRegistry + Send + Sync + 'static,
    {
        for message in messages {
            assert!(inner.store.list_wire_receipts(&message.id).unwrap()[0].is_unattempted());
        }
        assert_eq!(
            listener.accept().unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
    }

    fn assert_queue_guard_test_fifo<S>(
        inner: &Arc<DaemonInner<S>>,
        listener: &UnixListener,
        messages: &[&WireMessage],
    ) where
        S: MessageStore + AgentRegistry + Send + Sync + 'static,
    {
        for expected in messages {
            wait_on_recovery(|| {
                let receipt = &inner.store.list_wire_receipts(&expected.id).unwrap()[0];
                receipt.status == DeliveryStatus::Acked && receipt.attempts == 1
            });
            let (stream, _) = listener.accept().unwrap();
            let mut line = String::new();
            BufReader::new(stream).read_line(&mut line).unwrap();
            assert_eq!(
                serde_json::from_str::<WireMessage>(&line).unwrap().id,
                expected.id
            );
        }
        assert_eq!(
            listener.accept().unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
    }

    #[test]
    fn deferred_queue_guard_read_ack_wakes_only_the_admitted_fifo_tail() {
        let (tmp, inner) = fault_rig();
        let listener = register_queue_guard_test_route(&tmp, &inner);
        let (historical, _) = inner.store.send_wire(mail("held", "historical")).unwrap();
        let (other, _) = inner.store.send_wire(mail("held", "other")).unwrap();

        inner
            .store
            .fail_queue_guard_reads
            .store(true, Ordering::SeqCst);
        let head = send_queue_guard_test_mail(&inner, "deferred head");
        wait_on_recovery(|| {
            lock(&inner.dispatch_queues)["held"]
                .queue_guard_deferred
                .is_some()
        });
        let first = send_queue_guard_test_mail(&inner, "first tail item");
        let second = send_queue_guard_test_mail(&inner, "second tail item");

        // A different receipt and an unacknowledged read must not release the head.
        let read = |message: &WireMessage, ack| {
            inner
                .handle_local_request(LocalRequest::Read {
                    filter: WireFilter {
                        recipient: Some("held".into()),
                        unread_only: true,
                        thread_id: Some(message.thread_id.clone()),
                        ..Default::default()
                    },
                    ack,
                })
                .0
        };
        assert!(matches!(
            read(&other, true),
            LocalResponse::Inbox { items }
                if items.len() == 1 && items[0].receipt.status == DeliveryStatus::Acked
        ));
        assert!(matches!(
            read(&head, false),
            LocalResponse::Inbox { items }
                if items.len() == 1 && items[0].receipt.is_unattempted()
        ));
        assert_queue_guard_test_pending(&inner, &listener, &[&head, &first, &second]);

        inner
            .store
            .fail_queue_guard_reads
            .store(false, Ordering::SeqCst);
        assert!(matches!(
            read(&head, true),
            LocalResponse::Inbox { items }
                if items.len() == 1 && items[0].receipt.status == DeliveryStatus::Acked
        ));
        // A real daemon poll is deliberately absent. The ACK must start the existing queue.
        assert_queue_guard_test_fifo(&inner, &listener, &[&first, &second]);
        assert_eq!(
            inner.store.list_wire_receipts(&head.id).unwrap()[0].attempts,
            0
        );
        assert!(inner.store.list_wire_receipts(&historical.id).unwrap()[0].is_unattempted());
    }

    #[test]
    fn transient_queue_guard_lookup_recovers_exact_unclaimed_head_before_tail() {
        for positive_guard in [false, true] {
            let (tmp, inner) = fault_rig();
            let listener = register_queue_guard_test_route(&tmp, &inner);
            inner
                .store
                .fail_queue_guard_reads
                .store(true, Ordering::SeqCst);
            let head = send_queue_guard_test_mail(&inner, "head");
            wait_on_recovery(|| {
                lock(&inner.dispatch_queues)["held"]
                    .queue_guard_deferred
                    .is_some()
            });
            let tail = send_queue_guard_test_mail(&inner, "tail");
            inner.poll_retained_fences(now_at());
            assert_queue_guard_test_pending(&inner, &listener, &[&head, &tail]);

            if positive_guard {
                let receipt = inner.store.list_wire_receipts(&head.id).unwrap().remove(0);
                assert_eq!(
                    inner.store.arm_wire_queue_guard(&receipt, true).unwrap(),
                    fl_core::ferrowire::WireQueueGuardArm::Armed,
                );
            }
            inner
                .store
                .fail_queue_guard_reads
                .store(false, Ordering::SeqCst);
            inner.poll_retained_fences(now_at());
            if positive_guard {
                assert_queue_guard_test_pending(&inner, &listener, &[&head, &tail]);
                assert_eq!(inner.wire_delivery_observations(), (Vec::new(), true));
                let ack = inner
                    .store
                    .inner
                    .update_wire_receipt(&head.id, "held", DeliveryStatus::Acked, false, now_at())
                    .unwrap()
                    .unwrap();
                assert_eq!(ack.attempts, 0);
                inner.poll_retained_fences(now_at());
                assert_queue_guard_test_fifo(&inner, &listener, &[&tail]);
            } else {
                assert_queue_guard_test_fifo(&inner, &listener, &[&head, &tail]);
            }
        }
    }

    #[test]
    fn guarded_queue_status_requires_live_submission_evidence_and_exact_ack() {
        queue_status_requires_live_submission_evidence_and_exact_ack(
            "daemon::tests::guarded_queue_status_requires_live_submission_evidence_and_exact_ack",
            true,
        );
    }

    #[test]
    fn ordinary_queue_status_requires_live_submission_evidence_and_exact_ack() {
        queue_status_requires_live_submission_evidence_and_exact_ack(
            "daemon::tests::ordinary_queue_status_requires_live_submission_evidence_and_exact_ack",
            false,
        );
    }

    #[test]
    fn durable_queue_uncertainty_requires_local_delegation() {
        use fl_store::{BackendKind, FerroStore, open_store_file};
        use std::os::unix::fs::PermissionsExt;

        if run_queue_status_test_in_isolation(
            "daemon::tests::durable_queue_uncertainty_requires_local_delegation",
            false,
        ) {
            return;
        }

        fs::create_dir(std::env::var_os("CODEX_HOME").unwrap()).unwrap();
        let executable = PathBuf::from(std::env::var_os("FL_WIRE_CODEX_BIN").unwrap());
        let calls = executable.with_file_name("durable-uncertainty-calls");
        fs::write(
            &executable,
            format!(
                "#!/bin/sh\nprintf 'call\\n' >> '{}'\nexit 1\n",
                calls.display()
            ),
        )
        .unwrap();
        fs::set_permissions(&executable, fs::Permissions::from_mode(0o755)).unwrap();
        let _fixture = crate::test_isolation::register_executable(&executable).unwrap();

        for (backend, delegated) in [
            (BackendKind::Redb, false),
            (BackendKind::Ferro, false),
            (BackendKind::Redb, true),
            (BackendKind::Ferro, true),
        ] {
            let tmp = TempDir::new().unwrap();
            let path = match backend {
                BackendKind::Redb => {
                    let path = tmp.path().join("fault.redb");
                    drop(RedbStore::open(&path).unwrap());
                    path
                }
                BackendKind::Ferro => {
                    let path = tmp.path().join("fault.fls");
                    drop(FerroStore::open(&path).unwrap());
                    path
                }
            };
            let mut inner = fault_rig_with_store(&tmp, open_store_file(&path, backend).unwrap());
            let test = Arc::get_mut(&mut inner).unwrap();
            test.hosted_codex_lookup =
                |store, recipient| hosted_codex_assistant_binding(&store.inner, recipient);
            test.hosted_codex_delivery_lookup =
                |store, recipient| hosted_codex_delivery_binding(&store.inner, recipient);
            let held = inner
                .store
                .register_agent(RegisterAgentArgs {
                    display_name: "held".into(),
                    email: None,
                    project: "fixture".into(),
                    role: AgentRole::Assistant,
                    extra_areas: vec![],
                    create_area: true,
                    replace: false,
                    at: now_at(),
                    by: "test".into(),
                })
                .unwrap();
            let native = "019b5a11-bc52-7000-8000-0000000000cc";
            let generation = "019b5a11-bc52-7000-8000-0000000000cd";
            set_hosted_codex_assistant(&inner.store.inner, "held", generation, Some(native));
            lock(&inner.routes).upsert_explicit_with_meta(
                "held",
                VendorRoute::codex(native.into(), None),
                now_at(),
                Some("codex:held".into()),
                Some(generation.into()),
                true,
            );

            let mut args = mail("held", "uncertain deferred attempt");
            args.at = now_at();
            let (message, receipts) = if delegated {
                inner.store.send_wire_awaiting_daemon(args).unwrap()
            } else {
                let (message, receipts) = inner.store.send_wire(args).unwrap();
                inner
                    .store
                    .mark_wire_awaiting_daemon(&message.id, now_at())
                    .unwrap();
                (message, receipts)
            };
            let [receipt] = receipts.as_slice() else {
                panic!("fixture requires one exact receipt");
            };
            assert_eq!(receipt.recipient_id, held.id.0);
            assert!(receipt.is_unattempted());
            let admissions = inner.store.list_wire_delivery_admissions().unwrap();
            assert!(
                matches!(admissions.as_slice(), [admission] if admission.message_id == message.id
                && admission.hosted.as_ref().is_some_and(|proof| proof.allow_external && proof.matches(receipt)) == delegated)
            );
            assert_eq!(inner.wire_delivery_observations(), (Vec::new(), true));
            let format = inner.store.inner.format_version().unwrap();
            assert!(format < Some(fl_store::FORMAT_WITH_WIRE_QUEUE_GUARD));

            inner.drain_awaiting_daemon_messages(true);
            wait_on_recovery(|| lock(&inner.fence_recoveries).contains_key("held"));
            assert_eq!(fs::read_to_string(&calls).unwrap(), "call\n");
            fs::remove_file(&calls).unwrap();
            let updated = inner
                .store
                .list_wire_receipts(&message.id)
                .unwrap()
                .remove(0);
            assert_eq!(
                (updated.status, updated.attempts),
                (DeliveryStatus::Pending, 1)
            );
            assert_eq!(inner.store.inner.format_version().unwrap(), format);
            assert!(!inner.store.wire_queue_guarded(&updated).unwrap());
            assert!(
                inner
                    .store
                    .list_wire_delivery_admissions()
                    .unwrap()
                    .is_empty()
            );
            let (rows, complete) = inner.wire_delivery_observations();
            assert!(complete);
            if delegated {
                assert!(
                    matches!(rows.as_slice(), [row] if row.message_id == message.id
                    && row.recipient_id == held.id.0 && row.reason == WireDeliveryObservationReason::DeliveryUncertain),
                    "missing uncertainty for the exact delegated receipt: {rows:?}"
                );
                assert!(matches!(inner.handle_local_request(LocalRequest::Ack {
                    recipient: "held".into(), message_ids: vec![message.id.clone()],
                }).0, LocalResponse::Acked { receipts } if receipts.len() == 1
                    && receipts[0].status == DeliveryStatus::Acked));
                assert_eq!(inner.wire_delivery_observations(), (Vec::new(), true));
            } else {
                assert!(rows.is_empty());
            }
        }
    }

    fn run_queue_status_test_in_isolation(test_name: &str, guard_enabled: bool) -> bool {
        use crate::test_isolation::PRE_UPGRADE_QUEUE_GUARD_FIXTURE;

        if std::env::var_os(PRE_UPGRADE_QUEUE_GUARD_FIXTURE).is_none() {
            let mut child = std::process::Command::new(std::env::current_exe().unwrap());
            child
                .args(["--exact", test_name, "--test-threads=1"])
                .env(PRE_UPGRADE_QUEUE_GUARD_FIXTURE, "1")
                .env_remove("FL_WIRE_CODEX_BIN")
                .env_remove("FL_WIRE_CODEX_CONTROL_SOCK");
            if guard_enabled {
                child.env("FL_WIRE_QUEUE_GUARD_ENABLE", "1");
            } else {
                child.env_remove("FL_WIRE_QUEUE_GUARD_ENABLE");
            }
            let output = child.output().unwrap();
            assert!(
                output.status.success()
                    && String::from_utf8_lossy(&output.stdout).contains("running 1 test"),
                "isolated test failed: {}\n{}\n{}",
                output.status,
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            return true;
        }

        false
    }

    fn queue_status_requires_live_submission_evidence_and_exact_ack(
        test_name: &str,
        guard_enabled: bool,
    ) {
        use fl_store::{BackendKind, FerroStore, open_store_file};
        use std::os::unix::fs::PermissionsExt;

        if run_queue_status_test_in_isolation(test_name, guard_enabled) {
            return;
        }

        fs::create_dir(std::env::var_os("CODEX_HOME").unwrap()).unwrap();
        let executable = PathBuf::from(std::env::var_os("FL_WIRE_CODEX_BIN").unwrap());
        let calls = executable.with_file_name("uncertainty-calls");
        for (spawned, exit_code, lost_write, early_ack, lost_final_read) in [
            (true, 1, false, false, false),
            (true, 1, false, true, false),
            (true, 1, true, true, true),
            (true, 0, true, false, false),
            (true, 0, true, true, false),
            (true, 0, true, true, true),
            (true, 0, false, false, false),
            (false, 1, false, false, false),
        ] {
            if !guard_enabled && exit_code == 0 && lost_final_read {
                continue;
            }
            let tmp = TempDir::new().unwrap();
            let (path, backend) = if guard_enabled {
                let path = tmp.path().join("fault.redb");
                drop(RedbStore::open(&path).unwrap());
                (path, BackendKind::Redb)
            } else {
                let path = tmp.path().join("fault.fls");
                drop(FerroStore::open(&path).unwrap());
                (path, BackendKind::Ferro)
            };
            let store = open_store_file(&path, backend).unwrap();
            let inner = fault_rig_with_store(&tmp, store);
            fs::write(
                &executable,
                if spawned {
                    format!(
                        "#!/bin/sh\nprintf 'call\\n' >> '{}'\nexit {exit_code}\n",
                        calls.display()
                    )
                } else {
                    "#!/nonexistent/guard-fixture-interpreter\n".into()
                },
            )
            .unwrap();
            fs::set_permissions(&executable, fs::Permissions::from_mode(0o755)).unwrap();
            let _fixture = crate::test_isolation::register_executable(&executable).unwrap();
            let held = inner
                .store
                .register_agent(RegisterAgentArgs {
                    display_name: "held".into(),
                    email: None,
                    project: "fixture".into(),
                    role: AgentRole::Assistant,
                    extra_areas: vec![],
                    create_area: true,
                    replace: false,
                    at: now_at(),
                    by: "test".into(),
                })
                .unwrap();
            let (historical, _) = inner
                .store
                .send_wire(mail("held", "historical pending"))
                .unwrap();
            let pending = inner
                .store
                .inner
                .update_wire_receipt(
                    &historical.id,
                    "held",
                    DeliveryStatus::Pending,
                    true,
                    now_at(),
                )
                .unwrap()
                .unwrap();
            assert_eq!(
                (pending.status, pending.attempts),
                (DeliveryStatus::Pending, 1)
            );
            let prior_format = inner.store.inner.format_version().unwrap();
            assert!(prior_format < Some(fl_store::FORMAT_WITH_WIRE_QUEUE_GUARD));
            assert_eq!(inner.wire_delivery_observations(), (Vec::new(), true));

            lock(&inner.routes).upsert_explicit(
                "held",
                VendorRoute::codex("019b5a11-bc52-7000-8000-0000000000cc".into(), None),
                now_at(),
            );

            let (entered, writing) = mpsc::channel();
            let (resume, resumed) = mpsc::channel();
            let daemon = Arc::downgrade(&inner);
            *lock(&inner.before_worker_receipt_write) = Some(Box::new(move || {
                entered.send(()).unwrap();
                resumed.recv_timeout(Duration::from_secs(5)).unwrap();
                if lost_write {
                    let daemon = daemon.upgrade().unwrap();
                    lock(&daemon.store.writes).push_back(Fault::Error);
                    if lost_final_read {
                        // Fail the worker's final receipt read and any attempt
                        // to look up the ACK again during hold reconciliation.
                        lock(&daemon.store.reads).extend([Fault::Error, Fault::Error]);
                    }
                }
            }));
            let head = send_queue_guard_test_mail(&inner, "exact queue attempt");
            writing.recv_timeout(Duration::from_secs(5)).unwrap();

            let ack = |message_id: &MessageId| {
                assert!(matches!(
                    inner.handle_local_request(LocalRequest::Ack {
                        recipient: "held".into(),
                        message_ids: vec![message_id.clone()],
                    }).0,
                    LocalResponse::Acked { receipts }
                        if receipts.len() == 1 && receipts[0].message_id == *message_id
                            && receipts[0].recipient_id == held.id.0
                ));
            };
            if early_ack {
                ack(&head.id);
            }
            let pause_early_release = lost_final_read.then(|| {
                // A readable final receipt resolves the durable ACK before the
                // worker holds. Fault that read to exercise the in-flight ACK
                // handoff, pausing before the acknowledged hold is discarded.
                let (entered, reading) = mpsc::channel();
                let (resume, resumed) = mpsc::channel();
                *lock(&inner.store.after_inbox_snapshot) = Some(Box::new(move || {
                    entered.send(()).unwrap();
                    resumed.recv_timeout(Duration::from_secs(5)).unwrap();
                }));
                (reading, resume)
            });
            resume.send(()).unwrap();
            wait_on_recovery(|| !lock(&inner.dispatch_queues).contains_key("held"));
            if let Some((reading, resume)) = pause_early_release {
                reading.recv_timeout(Duration::from_secs(5)).unwrap();
                {
                    let mut reads = lock(&inner.store.reads);
                    assert!(matches!(reads.pop_front(), Some(Fault::Error)));
                    assert!(reads.is_empty());
                }
                {
                    let holds = lock(&inner.fence_recoveries);
                    let hold = &holds["held"];
                    assert!(hold.queue_guard_head_acked);
                    assert_eq!(
                        hold.queue_guard_head
                            .as_ref()
                            .map(|receipt| &receipt.message_id),
                        Some(&head.id)
                    );
                }
                assert_eq!(inner.wire_delivery_observations(), (Vec::new(), true));
                resume.send(()).unwrap();
                wait_on_recovery(|| !lock(&inner.fence_recoveries).contains_key("held"));
            }
            if early_ack {
                assert!(!lock(&inner.fence_recoveries).contains_key("held"));
                assert!(lock(&inner.store.reads).is_empty());
                let receipts = inner.store.list_wire_receipts(&head.id).unwrap();
                assert!(matches!(
                    receipts.as_slice(),
                    [receipt] if receipt.recipient_id == held.id.0
                        && receipt.status == DeliveryStatus::Acked
                ));
            }

            let (rows, complete) = inner.wire_delivery_observations();
            assert!(complete);
            let expect_row =
                spawned && (exit_code != 0 || (guard_enabled && lost_write)) && !early_ack;
            if !guard_enabled {
                assert_eq!(inner.store.inner.format_version().unwrap(), prior_format);
                let receipt = inner.store.list_wire_receipts(&head.id).unwrap().remove(0);
                assert!(!inner.store.wire_queue_guarded(&receipt).unwrap());
            }
            if expect_row {
                assert_eq!(rows.len(), 1);
                assert_eq!(rows[0].message_id, head.id);
                assert_eq!(rows[0].recipient_id, held.id.0);
                assert_eq!(
                    rows[0].reason,
                    WireDeliveryObservationReason::DeliveryUncertain
                );
                let other = guard_enabled.then(|| {
                    let (other, receipts) = inner
                        .store
                        .send_wire(mail("held", "independent guard"))
                        .unwrap();
                    assert_eq!(
                        inner
                            .store
                            .arm_wire_queue_guard(&receipts[0], true)
                            .unwrap(),
                        fl_core::ferrowire::WireQueueGuardArm::Armed
                    );
                    other
                });
                ack(&historical.id);
                assert_eq!(inner.wire_delivery_observations(), (rows, true));
                ack(&head.id);
                assert_eq!(inner.wire_delivery_observations(), (Vec::new(), true));
                if let Some(other) = other {
                    assert_eq!(
                        lock(&inner.fence_recoveries)["held"]
                            .queue_guard_head
                            .as_ref()
                            .map(|receipt| &receipt.message_id),
                        Some(&other.id)
                    );
                } else {
                    assert!(!lock(&inner.fence_recoveries).contains_key("held"));
                }
            } else {
                assert!(rows.is_empty());
            }
            if spawned {
                assert_eq!(fs::read_to_string(&calls).unwrap(), "call\n");
                fs::remove_file(&calls).unwrap();
            } else {
                assert!(!calls.exists());
                let receipt = inner.store.list_wire_receipts(&head.id).unwrap().remove(0);
                assert!(!inner.store.wire_queue_guarded(&receipt).unwrap());
            }
        }
    }

    #[test]
    fn startup_queue_guard_inventory_fault_holds_durable_and_new_admissions() {
        let (tmp, inner) = fault_rig();
        let listener = register_queue_guard_test_route(&tmp, &inner);
        inner
            .store
            .register_agent(RegisterAgentArgs {
                display_name: "Held".into(),
                email: None,
                project: "ferroloop".into(),
                role: AgentRole::Assistant,
                extra_areas: vec![],
                create_area: true,
                replace: false,
                at: now_at(),
                by: "test".into(),
            })
            .unwrap();
        inner
            .startup_queue_guards_known
            .store(false, Ordering::SeqCst);
        let mut oldest = mail("held", "guarded at startup");
        oldest.at = At::from_unix_millis(now_at().unix_millis() - 2_000);
        let (head, receipts) = inner.store.send_wire(oldest).unwrap();
        assert_eq!(
            inner
                .store
                .arm_wire_queue_guard(&receipts[0], true)
                .unwrap(),
            fl_core::ferrowire::WireQueueGuardArm::Armed,
        );
        let mut younger = mail("held", "durable admission");
        younger.at = At::from_unix_millis(now_at().unix_millis() - 1_000);
        let (durable, _) = inner.store.send_wire_awaiting_daemon(younger).unwrap();
        inner
            .store
            .fail_queue_guard_reads
            .store(true, Ordering::SeqCst);
        inner.poll_retained_fences(now_at());
        let live = send_queue_guard_test_mail(&inner, "fresh admission");
        inner.drain_awaiting_daemon_messages(true);
        inner.poll_retained_fences(now_at());
        assert!(!inner.startup_queue_guards_known.load(Ordering::SeqCst));
        assert!(!lock(&inner.dispatch_queues)["held"].worker_active);
        assert_queue_guard_test_pending(&inner, &listener, &[&head, &durable, &live]);

        inner
            .store
            .fail_queue_guard_reads
            .store(false, Ordering::SeqCst);
        inner.poll_retained_fences(now_at());
        assert!(inner.startup_queue_guards_known.load(Ordering::SeqCst));
        assert!(
            lock(&inner.fence_recoveries)["held"]
                .queue_guard_head
                .as_ref()
                .is_some_and(|receipt| receipt.message_id == head.id)
        );
        assert_queue_guard_test_pending(&inner, &listener, &[&head, &durable, &live]);

        assert_eq!(inner.wire_delivery_observations(), (Vec::new(), true));

        // Model an authenticated ACK persisted directly by another local caller.
        let ack = inner
            .store
            .inner
            .update_wire_receipt(&head.id, "held", DeliveryStatus::Acked, false, now_at())
            .unwrap()
            .unwrap();
        assert_eq!(ack.attempts, 0);
        inner.poll_retained_fences(now_at());
        assert_queue_guard_test_fifo(&inner, &listener, &[&durable, &live]);
        assert_eq!(inner.wire_delivery_observations(), (Vec::new(), true));
    }

    #[test]
    fn delivery_observation_cap_reports_a_held_exact_receipt_was_omitted() {
        let (_tmp, inner) = fault_rig();
        let at = now_at();
        let held_message = MessageId(fl_core::ids::seq_iri(1_000));
        let held_recipient = fl_core::ids::seq_iri(2_000);
        let checked_at = Instant::now();
        lock(&inner.dispatch_queues).insert(
            "hosted".into(),
            RecipientDispatchQueue {
                pending: VecDeque::from([QueuedDelivery {
                    admitted_recipient_id: Some(held_recipient.clone()),
                    ..QueuedDelivery::new(held_message.clone(), at.clone())
                }]),
                waiting_for_hosted_registration: true,
                hosted_wait_observation: Some(HostedRouteWait {
                    route_generation: 0,
                    denial: Arc::new(HostedRouteDenial {
                        receipt: DeliveryReceipt {
                            message_id: held_message.clone(),
                            recipient_id: held_recipient.clone(),
                            recipient_name: "hosted".into(),
                            status: DeliveryStatus::Pending,
                            attempts: 0,
                            updated_at: at.clone(),
                            acked_at: None,
                        },
                        runtime: WireDeliveryRuntime {
                            slug: hosted_codex_runtime_slug("hosted"),
                            head_revision: Some(fl_core::ids::RevisionId(fl_core::ids::seq_iri(
                                3_000,
                            ))),
                        },
                        generation: uuid::Uuid::parse_str("019b5a11-bc52-7000-8000-0000000000cc")
                            .unwrap(),
                        observed_at: at.clone(),
                        observed_monotonic_at: checked_at,
                    }),
                }),
                ..RecipientDispatchQueue::default()
            },
        );
        let hosted_observation = WireDeliveryObservation {
            message_id: held_message,
            recipient_id: held_recipient,
            observed_at: at.clone(),
            reason: WireDeliveryObservationReason::AwaitingHostedRoute,
        };
        assert_eq!(
            inner.wire_delivery_observations(),
            (vec![hosted_observation.clone()], true),
        );

        {
            let mut recoveries = lock(&inner.fence_recoveries);
            for index in 0..MAX_WIRE_DELIVERY_OBSERVATIONS {
                let recipient_name = format!("guarded-{index}");
                let mut hold =
                    RetainedFenceRecovery::new(None, at.clone(), RetainedFencePhase::QueueGuarded);
                hold.queue_guard_uncertainty_observed_at = Some(at.clone());
                hold.queue_guard_head = Some(DeliveryReceipt {
                    message_id: MessageId(fl_core::ids::seq_iri(10 + index as u64)),
                    recipient_id: fl_core::ids::seq_iri(100 + index as u64),
                    recipient_name: recipient_name.clone(),
                    status: DeliveryStatus::Pending,
                    attempts: 0,
                    updated_at: at.clone(),
                    acked_at: None,
                });
                recoveries.insert(recipient_name, hold);
            }
        }
        let (response, _) = inner.handle_local_request(LocalRequest::Status {
            include_codex_queues: false,
        });
        let LocalResponse::Status(status) = response else {
            panic!("expected daemon status");
        };
        assert_eq!(
            status.delivery_observations.len(),
            MAX_WIRE_DELIVERY_OBSERVATIONS
        );
        assert_eq!(status.delivery_observations_complete, Some(false));
        assert!(!status.delivery_observations.contains(&hosted_observation));

        lock(&inner.fence_recoveries).remove("guarded-0");
        let (observations, complete) = inner.wire_delivery_observations();
        assert!(complete);
        assert_eq!(observations.len(), MAX_WIRE_DELIVERY_OBSERVATIONS);
        assert_eq!(observations.last(), Some(&hosted_observation));
    }

    #[test]
    fn direct_admission_store_fault_has_no_hosted_route_wait_evidence() {
        let (_tmp, mut inner) = fault_rig();
        Arc::get_mut(&mut inner)
            .unwrap()
            .hosted_codex_delivery_lookup =
            |_, _| Err(StoreError::Backend("fixture lookup fault".into()));
        let (_, receipts) = inner.store.send_wire(mail("held", "pending")).unwrap();
        let direct = DirectDispatchAttempt::new(DirectDispatch::FirstClaim {
            require_hosted: false,
        });
        assert!(matches!(
            inner.admit_direct_route(&receipts[0], None, &direct, false),
            DirectAdmission::Wait
        ));
        assert!(direct.hosted_route_denial.borrow().is_none());
    }

    #[test]
    fn hosted_route_wait_revalidates_only_the_original_exact_head_and_runtime() {
        const GENERATION: &str = "019b5a11-bc52-7000-8000-0000000000cc";
        const NATIVE: &str = "019b5a11-bc52-7000-8000-0000000000dd";
        for change in [
            "generation",
            "revision",
            "missing runtime",
            "runtime error",
            "changed receipt",
            "missing receipt",
            "different recipient",
            "expired witness",
            "exact ack",
        ] {
            let (_tmp, mut inner) = fault_rig();
            let config = Arc::get_mut(&mut inner).unwrap();
            config.hosted_codex_lookup = |store, name| {
                if store.fail_runtime_reads.load(Ordering::SeqCst) {
                    return Err(StoreError::Backend(SECRET_FAULT.into()));
                }
                hosted_codex_assistant_binding(&store.inner, name)
            };
            config.hosted_codex_delivery_lookup =
                |store, name| hosted_codex_delivery_binding(&store.inner, name);
            inner
                .store
                .register_agent(RegisterAgentArgs {
                    display_name: "Held".into(),
                    email: None,
                    project: "fixture".into(),
                    role: AgentRole::Assistant,
                    extra_areas: vec![],
                    create_area: true,
                    replace: false,
                    at: now_at(),
                    by: "test".into(),
                })
                .unwrap();
            if change == "missing runtime" {
                // Establish that a missing route can also witness denial.
                lock(&inner.routes).entries.remove("held");
            }
            set_hosted_codex_assistant(&inner.store.inner, "held", GENERATION, Some(NATIVE));
            let message = send_queue_guard_test_mail(&inner, "exact hosted wait");
            wait_on_recovery(|| {
                lock(&inner.dispatch_queues)
                    .get("held")
                    .is_some_and(|queue| {
                        queue.waiting_for_hosted_registration && !queue.worker_active
                    })
            });
            let receipt = inner
                .store
                .list_wire_receipts(&message.id)
                .unwrap()
                .remove(0);
            assert!(receipt.is_unattempted(), "{change}");
            let (rows, complete) = inner.wire_delivery_observations();
            assert!(complete);
            assert!(
                matches!(rows.as_slice(), [row]
                if row.message_id == message.id
                    && row.recipient_id == receipt.recipient_id
                    && row.reason == WireDeliveryObservationReason::AwaitingHostedRoute),
                "{change}"
            );
            inner.refresh_routes_and_wake_hosted().unwrap();
            inner.drain_awaiting_daemon_messages_inner(true).unwrap();
            assert_eq!(
                inner.wire_delivery_observations(),
                (rows.clone(), true),
                "{change}"
            );

            match change {
                "generation" => set_hosted_codex_assistant(
                    &inner.store.inner,
                    "held",
                    "019b5a11-bc52-7000-8000-0000000000cd",
                    Some(NATIVE),
                ),
                "revision" => {
                    set_hosted_codex_assistant(&inner.store.inner, "held", GENERATION, None)
                }
                "missing runtime" => {
                    assert!(
                        inner
                            .store
                            .inner
                            .delete_state_by_key(
                                &StateScope::Workspace,
                                StateConcern::Runtime,
                                &hosted_codex_runtime_slug("held"),
                            )
                            .unwrap()
                    );
                }
                "runtime error" => inner.store.fail_runtime_reads.store(true, Ordering::SeqCst),
                "changed receipt" => {
                    assert!(
                        inner
                            .store
                            .update_wire_receipt(
                                &message.id,
                                "held",
                                DeliveryStatus::Pending,
                                true,
                                now_at(),
                            )
                            .unwrap()
                            .is_some()
                    );
                }
                "missing receipt" => lock(&inner.store.reads).push_back(Fault::Missing),
                "different recipient" => {
                    let mut queues = lock(&inner.dispatch_queues);
                    queues
                        .get_mut("held")
                        .unwrap()
                        .pending
                        .front_mut()
                        .unwrap()
                        .admitted_recipient_id = Some(fl_core::ids::seq_iri(820));
                }
                "expired witness" => (),
                "exact ack" => {
                    let unrelated_ack =
                        receipt.with_status_update(DeliveryStatus::Acked, false, now_at());
                    let unrelated_ack = DeliveryReceipt {
                        recipient_id: fl_core::ids::seq_iri(810),
                        ..unrelated_ack
                    };
                    inner.remember_queue_guard_ack(&unrelated_ack);
                    assert_eq!(inner.wire_delivery_observations(), (rows.clone(), true));
                    let owner = Arc::downgrade(&inner);
                    *lock(&inner.store.after_awaiting_snapshot) = Some(Box::new(move || {
                        // The drain captured the witness before this ACK.
                        // Its later receipt result cannot modify a new witness.
                        let owner = owner.upgrade().unwrap();
                        assert!(matches!(
                            owner.handle_local_request(LocalRequest::Ack {
                                recipient: "held".into(),
                                message_ids: vec![message.id],
                            }).0, LocalResponse::Acked { receipts } if receipts.len() == 1
                        ));
                        assert!(owner.wire_delivery_observations().0.is_empty());
                    }));
                }
                _ => unreachable!(),
            }
            inner.refresh_routes_and_wake_hosted().unwrap();
            inner.drain_awaiting_daemon_messages_inner(true).unwrap();
            if matches!(change, "missing runtime" | "expired witness") {
                // There is no pre-existing runtime read while the route is
                // absent, and unchanged reads do not extend a witness.
                assert_eq!(inner.wire_delivery_observations(), (rows, true));
                let mut queues = lock(&inner.dispatch_queues);
                let queue = queues.get_mut("held").unwrap();
                let wait = queue.hosted_wait_observation.as_mut().unwrap();
                Arc::get_mut(&mut wait.denial)
                    .unwrap()
                    .observed_monotonic_at = Instant::now() - HOSTED_WAIT_FRESHNESS;
            }
            if change == "exact ack" {
                assert!(lock(&inner.store.after_awaiting_snapshot).is_none());
            }
            assert_eq!(
                inner.wire_delivery_observations(),
                (Vec::new(), true),
                "{change}"
            );
        }
    }

    #[test]
    fn hosted_route_wait_rejects_backoff_legacy_and_noncanonical_generations() {
        let (_tmp, mut inner) = fault_rig();
        Arc::get_mut(&mut inner)
            .unwrap()
            .hosted_codex_delivery_lookup =
            |store, name| hosted_codex_delivery_binding(&store.inner, name);
        let (_, receipts) = inner.store.send_wire(mail("held", "pending")).unwrap();
        let direct = DirectDispatchAttempt::new(DirectDispatch::FirstClaim {
            require_hosted: true,
        });
        assert!(matches!(
            inner.admit_direct_route(&receipts[0], None, &direct, false),
            DirectAdmission::Wait
        ));
        assert!(direct.hosted_route_denial.borrow().is_none());
        for (generation, stop_reason) in [
            ("legacy-gen", None),
            ("019b5a11-bc52-7000-8000-0000000000CC", None),
            (" 019b5a11-bc52-7000-8000-0000000000cc ", None),
            ("019b5a11-bc52-7000-c000-0000000000cc", None),
            ("019b5a11-bc52-7000-8000-0000000000cc", Some("runtime_gone")),
        ] {
            set_hosted_codex_status(&inner.store.inner, "held", generation, None, stop_reason);
            assert!(matches!(
                inner.admit_direct_route(&receipts[0], None, &direct, false),
                DirectAdmission::Wait
            ));
            assert!(
                direct.hosted_route_denial.borrow().is_none(),
                "{generation}"
            );
        }
    }

    #[test]
    fn startup_admission_read_fault_keeps_durable_head_ahead_of_live_send() {
        for failure in ["list", "message", "receipt"] {
            let (tmp, inner) = fault_rig();
            let listener = register_queue_guard_test_route(&tmp, &inner);
            inner
                .startup_queue_guards_known
                .store(false, Ordering::SeqCst);
            let mut old = mail("held", "durable head");
            old.at = At::from_unix_millis(now_at().unix_millis() - 2_000);
            let (head, _) = inner.store.send_wire_awaiting_daemon(old).unwrap();
            let tail = send_queue_guard_test_mail(&inner, "live tail");
            match failure {
                "list" => inner
                    .store
                    .fail_delivery_admission_reads
                    .store(true, Ordering::SeqCst),
                "message" => lock(&inner.store.gets).push_back(Fault::Error),
                "receipt" => lock(&inner.store.reads).push_back(Fault::Error),
                _ => unreachable!(),
            }
            inner.poll_retained_fences(now_at());
            assert!(
                !inner.startup_queue_guards_known.load(Ordering::SeqCst),
                "{failure}"
            );
            assert_queue_guard_test_pending(&inner, &listener, &[&head, &tail]);

            inner
                .store
                .fail_delivery_admission_reads
                .store(false, Ordering::SeqCst);
            inner.poll_retained_fences(now_at());
            assert!(inner.startup_queue_guards_known.load(Ordering::SeqCst));
            assert_queue_guard_test_fifo(&inner, &listener, &[&head, &tail]);
        }
    }

    #[test]
    fn startup_guard_snapshot_restarts_when_ack_precedes_guard_inventory() {
        use fl_store::{BackendKind, open_store_file};

        for backend in [BackendKind::Redb, BackendKind::Ferro] {
            let tmp = TempDir::new().unwrap();
            let path = match backend {
                BackendKind::Redb => {
                    let path = tmp.path().join("wire.redb");
                    drop(RedbStore::open(&path).unwrap());
                    path
                }
                BackendKind::Ferro => {
                    let path = tmp.path().join("wire.fls");
                    drop(fl_store::ferrostore::FerroStore::open(&path).unwrap());
                    path
                }
            };
            let store = open_store_file(&path, backend).unwrap();
            let inner = fault_rig_with_store(&tmp, store);
            assert_startup_inventory_retries_after_ack(&tmp, &inner, true);
        }
    }

    #[test]
    fn startup_guard_snapshot_restarts_after_local_ack_and_prune() {
        let (tmp, inner) = fault_rig();
        assert_startup_inventory_retries_after_ack(&tmp, &inner, false);
    }

    fn assert_startup_inventory_retries_after_ack<S>(
        tmp: &TempDir,
        inner: &Arc<DaemonInner<FaultStore<S>>>,
        ack_before_guard_inventory: bool,
    ) where
        S: MessageStore + AgentRegistry + Send + Sync + 'static,
    {
        let listener = register_queue_guard_test_route(tmp, inner);
        inner
            .startup_queue_guards_known
            .store(false, Ordering::SeqCst);
        let mut old = mail("held", "guarded head");
        old.at = At::from_unix_millis(now_at().unix_millis() - 2_000);
        old.durable = false;
        let (head, receipts) = inner.store.send_wire(old).unwrap();
        assert_eq!(
            inner
                .store
                .arm_wire_queue_guard(&receipts[0], true)
                .unwrap(),
            fl_core::ferrowire::WireQueueGuardArm::Armed,
        );
        let tail = send_queue_guard_test_mail(inner, "live tail");

        // ACK may list the inbox itself. The Store releases its read before pausing.
        let pause = |slot: &SnapshotHook| {
            let (snapshot, observed) = mpsc::channel();
            let (release, resume) = mpsc::channel();
            *lock(slot) = Some(Box::new(move || {
                snapshot.send(()).unwrap();
                resume.recv_timeout(Duration::from_secs(5)).unwrap();
            }));
            (observed, release)
        };
        let pause_at_inbox =
            ack_before_guard_inventory.then(|| pause(&inner.store.after_inbox_snapshot));
        let (inventory_observed, release_inventory) =
            pause(&inner.store.after_queue_guard_inventory);
        std::thread::scope(|scope| {
            let startup = scope.spawn(|| inner.poll_retained_fences(now_at()));
            if let Some((observed, _)) = &pause_at_inbox {
                observed.recv_timeout(Duration::from_secs(5)).unwrap();
            } else {
                inventory_observed
                    .recv_timeout(Duration::from_secs(5))
                    .unwrap();
            }
            let response = inner
                .handle_local_request(LocalRequest::Ack {
                    recipient: "held".into(),
                    message_ids: vec![head.id.clone()],
                })
                .0;
            assert!(matches!(response, LocalResponse::Acked { receipts }
                if receipts.len() == 1 && receipts[0].message_id == head.id));
            if let Some((_, release)) = pause_at_inbox {
                release.send(()).unwrap();
                // The guard lookup must observe the marker left by the ACK before prune.
                inventory_observed
                    .recv_timeout(Duration::from_secs(5))
                    .unwrap();
            }
            assert_eq!(inner.store.prune_wire(now_at()).unwrap(), 1);
            release_inventory.send(()).unwrap();
            startup.join().unwrap();
        });
        assert!(!inner.startup_queue_guards_known.load(Ordering::SeqCst));
        assert!(!lock(&inner.fence_recoveries).contains_key("held"));
        assert_queue_guard_test_pending(inner, &listener, &[&tail]);

        inner.poll_retained_fences(now_at());
        assert_queue_guard_test_fifo(inner, &listener, &[&tail]);
    }

    #[test]
    fn queue_guard_retry_survives_repeated_shared_store_outage() {
        let (tmp, mut inner) = fault_rig();
        Arc::get_mut(&mut inner)
            .unwrap()
            .hosted_codex_delivery_lookup = |store, recipient| {
            if store.fail_runtime_reads.load(Ordering::SeqCst) {
                return Err(StoreError::Backend(SECRET_FAULT.into()));
            }
            hosted_codex_delivery_binding(&store.inner, recipient)
        };
        let listener = register_queue_guard_test_route(&tmp, &inner);
        let set_fault = |fault| {
            inner
                .store
                .fail_queue_guard_reads
                .store(fault, Ordering::SeqCst);
            inner
                .store
                .fail_runtime_reads
                .store(false, Ordering::SeqCst);
        };
        set_fault(true);
        let head = send_queue_guard_test_mail(&inner, "deferred head");
        let wait_deferred = || {
            wait_on_recovery(|| {
                lock(&inner.dispatch_queues)["held"]
                    .queue_guard_deferred
                    .as_ref()
                    .is_some_and(|deferred| deferred.retry.is_some())
            });
            assert!(inner.store.fail_runtime_reads.load(Ordering::SeqCst));
        };
        wait_deferred();
        let tail = send_queue_guard_test_mail(&inner, "waiting tail");

        // The poll validates the exact proof, then Store fails again at the worker boundary.
        set_fault(false);
        let now = now_at();
        inner.recheck_deferred_queue_guards(&now);
        assert!(
            lock(&inner.dispatch_queues)["held"]
                .queue_guard_retry
                .is_some()
        );
        set_fault(true);
        inner.wake_dispatch_waiters(Some(&now));
        wait_deferred();
        assert_queue_guard_test_pending(&inner, &listener, &[&head, &tail]);

        set_fault(false);
        inner.poll_retained_fences(now_at());
        assert_queue_guard_test_fifo(&inner, &listener, &[&head, &tail]);
    }

    #[test]
    fn deferred_queue_guard_orders_route_mutation_against_admission() {
        use fl_store::{BackendKind, open_store_file};

        for backend in [BackendKind::Redb, BackendKind::Ferro] {
            for address in [WireAddress::AgentName("held".into()), WireAddress::All] {
                for use_legacy in [false, true] {
                    for unregister_before_admission in [false, true] {
                        let tmp = TempDir::new().unwrap();
                        let path = match backend {
                            BackendKind::Redb => {
                                let path = tmp.path().join("wire.redb");
                                drop(RedbStore::open(&path).unwrap());
                                path
                            }
                            BackendKind::Ferro => {
                                let path = tmp.path().join("wire.fls");
                                drop(fl_store::ferrostore::FerroStore::open(&path).unwrap());
                                path
                            }
                        };
                        let store = open_store_file(&path, backend).unwrap();
                        assert_deferred_queue_guard_route_order(
                            &tmp,
                            fault_rig_with_store(&tmp, store),
                            address.clone(),
                            use_legacy,
                            unregister_before_admission,
                        );
                    }
                }
            }
        }
    }

    fn assert_deferred_queue_guard_route_order(
        tmp: &TempDir,
        mut inner: Arc<DaemonInner<FaultStore<AnyStore>>>,
        address: WireAddress,
        use_legacy: bool,
        unregister_before_admission: bool,
    ) {
        let primary = inner.config.routes_path.clone().unwrap();
        let legacy = tmp.path().join("legacy-routes.json");
        let config = Arc::get_mut(&mut inner).unwrap();
        config.deferred_legacy_routes_path = Some(legacy.clone());
        config.hosted_codex_delivery_lookup = |store, recipient| {
            let hook = lock(&store.before_delivery_runtime_lookup).take();
            if let Some(hook) = hook {
                hook();
            }
            hosted_codex_delivery_binding(&store.inner, recipient)
        };
        let _listener = register_queue_guard_test_route(tmp, &inner);
        RouteTable::load_for_write(Some(&primary))
            .unwrap()
            .save(Some(&legacy))
            .unwrap();
        if use_legacy {
            fs::remove_file(&primary).unwrap();
        }
        inner
            .store
            .register_agent(RegisterAgentArgs {
                display_name: "held".into(),
                email: None,
                project: "fixture".into(),
                role: AgentRole::Assistant,
                extra_areas: Vec::new(),
                create_area: true,
                replace: false,
                at: now_at(),
                by: "test".into(),
            })
            .unwrap();
        let mut args = mail("held", "deferred before route write");
        let is_direct = address.is_direct();
        args.to = address;
        let (message, receipts, authorization) = if is_direct {
            let (message, receipts) = inner.store.send_wire_awaiting_daemon(args).unwrap();
            (
                message,
                receipts,
                DirectDispatch::FirstClaim {
                    require_hosted: false,
                },
            )
        } else {
            let (message, receipts) = inner.store.send_wire(args).unwrap();
            (message, receipts, DirectDispatch::Existing)
        };
        let [receipt] = receipts.as_slice() else {
            panic!("expected one receipt");
        };
        let route = lock(&inner.routes).get("held").unwrap().clone();
        let (_, runtime) =
            (inner.hosted_codex_delivery_lookup)(inner.store.as_ref(), "held").unwrap();
        let mut direct = DirectDispatchAttempt::new(authorization);
        direct.guard_retry = Some(QueueGuardRetry {
            head: receipt.clone(),
            route,
            runtime,
        });

        // A standalone writer can update disk without changing the daemon's table.
        if unregister_before_admission {
            let source = if use_legacy { &legacy } else { &primary };
            let _writer = RouteTable::lock_registration_file(source).unwrap();
            let mut disk = RouteTable::load_for_write(Some(source)).unwrap();
            disk.unregister_route("held");
            disk.save(Some(source)).unwrap();
            assert!(lock(&inner.routes).get("held").is_some());
        } else {
            let check_writer_locks = move || {
                let try_writer = |path: &Path| {
                    let mut lock_path = path.as_os_str().to_owned();
                    lock_path.push(".registration.lock");
                    fl_store::private::open_private_lock(Path::new(&lock_path))
                        .unwrap()
                        .try_lock()
                };
                assert!(matches!(
                    try_writer(&primary),
                    Err(fs::TryLockError::WouldBlock)
                ));
                let legacy_writer = try_writer(&legacy);
                if use_legacy {
                    assert!(matches!(legacy_writer, Err(fs::TryLockError::WouldBlock)));
                } else {
                    legacy_writer.unwrap();
                }
            };
            let hook = if is_direct {
                &inner.store.at_delivery_claim
            } else {
                &inner.store.before_delivery_runtime_lookup
            };
            *lock(hook) = Some(Box::new(check_writer_locks));
        }

        let mut report = DispatchReport::default();
        with_transport(Ok(()), || {
            inner
                .dispatch_and_refresh_route(&message, "held", now_at(), &direct, &mut report)
                .unwrap();
        });
        if unregister_before_admission {
            assert_eq!(report.route_dispatch_calls, 0);
            assert_eq!(report.queue_guard_deferred.as_ref(), Some(receipt));
            assert_eq!(
                inner.store.list_wire_receipts(&message.id).unwrap(),
                receipts
            );
        } else {
            assert!(lock(&inner.store.at_delivery_claim).is_none());
            assert!(lock(&inner.store.before_delivery_runtime_lookup).is_none());
            assert_eq!(report.route_dispatch_calls, 1);
            assert_eq!(report.queue_guard_deferred, None);
            assert_eq!(
                inner.store.list_wire_receipts(&message.id).unwrap()[0].status,
                DeliveryStatus::Acked
            );
        }
        if is_direct {
            assert_eq!(
                inner.store.list_wire_awaiting_daemon().unwrap().is_empty(),
                !unregister_before_admission
            );
        }
    }

    #[test]
    fn ordinary_dispatch_retries_failed_route_refresh_in_fifo_order() {
        for lock_timeout in [false, true] {
            let (tmp, inner) = fault_rig();
            let listener = register_queue_guard_test_route(&tmp, &inner);
            let path = inner.config.routes_path.as_deref().unwrap();
            let original = fs::read(path).unwrap();
            let writer = if lock_timeout {
                Some(RouteTable::lock_registration_file(path).unwrap())
            } else {
                fs::write(path, b"invalid route snapshot").unwrap();
                None
            };

            let head = send_queue_guard_test_mail(&inner, "route refresh head");
            wait_on_recovery(|| {
                lock(&inner.dispatch_queues)
                    .get("held")
                    .is_some_and(|queue| queue.waiting_for_route_refresh && !queue.worker_active)
            });
            let tail = send_queue_guard_test_mail(&inner, "route refresh tail");
            assert_queue_guard_test_pending(&inner, &listener, &[&head, &tail]);
            assert!(!lock(&inner.overflow_recipients).contains("held"));

            if lock_timeout {
                drop(writer);
            } else {
                fs::write(path, original).unwrap();
            }
            // The ordinary poll restarts the head even with no route registration.
            inner.poll_retained_fences(now_at());
            assert_queue_guard_test_fifo(&inner, &listener, &[&head, &tail]);
        }
    }

    #[test]
    fn ordinary_dispatch_observes_external_rebind_before_first_transport() {
        let (tmp, inner) = fault_rig();
        let path = inner.config.routes_path.as_deref().unwrap();
        let old = uuid::Uuid::from_u128(1);
        let new = uuid::Uuid::from_u128(2);
        let mut table = RouteTable::default();
        table.upsert_explicit("held", VendorRoute::codex(old.to_string(), None), now_at());
        table.save(Some(path)).unwrap();
        drop(inner.apply_route_snapshot(table.clone()));
        {
            let _writer = RouteTable::lock_registration_file(path).unwrap();
            table.upsert_external_rebind("held", old, new, tmp.path().into(), now_at());
            table.save(Some(path)).unwrap();
        }
        assert_eq!(
            lock(&inner.routes)
                .get("held")
                .unwrap()
                .external_codex_thread_id(),
            Some(old.to_string().as_str())
        );
        let (message, _) = inner
            .store
            .send_wire(mail("held", "ordinary after rebind"))
            .unwrap();
        let mut report = DispatchReport::default();
        let direct = DirectDispatchAttempt::new(DirectDispatch::Existing);
        with_transport(Ok(()), || {
            let (receipts, attempted, route) = inner
                .dispatch_and_refresh_route(&message, "held", now_at(), &direct, &mut report)
                .unwrap();
            assert_eq!(attempted, Some(true));
            assert_eq!(receipts[0].status, DeliveryStatus::Acked);
            assert_eq!(route.as_ref(), table.get("held"));
            assert_eq!(TRANSPORT_CALLS.with(std::cell::Cell::get), 1);
        });
        assert_no_ordinary_transport(|| {
            inner
                .dispatch_and_refresh_route(
                    &message,
                    "held",
                    now_at(),
                    &direct,
                    &mut DispatchReport::default(),
                )
                .unwrap();
        });
    }

    #[test]
    fn deferred_queue_guard_rechecks_live_route_inside_claim_boundary() {
        let (tmp, inner) = fault_rig();
        let old_route = register_queue_guard_test_route(&tmp, &inner);
        inner
            .store
            .fail_queue_guard_reads
            .store(true, Ordering::SeqCst);
        let head = send_queue_guard_test_mail(&inner, "deferred head");
        wait_on_recovery(|| {
            lock(&inner.dispatch_queues)["held"]
                .queue_guard_deferred
                .is_some()
        });
        let tail = send_queue_guard_test_mail(&inner, "waiting tail");

        let path = tmp.path().join("replacement.sock");
        let replacement = crate::test_isolation::bind_unix_fixture(&path).unwrap();
        replacement.set_nonblocking(true).unwrap();
        let weak = Arc::downgrade(&inner);
        *lock(&inner.before_direct_route_admission) = Some(Box::new(move || {
            let inner = weak.upgrade().unwrap();
            assert!(matches!(
                inner
                    .handle_local_request(LocalRequest::RegisterRoute {
                        persona: "held".into(),
                        route: VendorRoute::Webhook { socket_path: path },
                        explicit: true,
                        replace: true,
                        hosted_id: None,
                        hydration_generation: None,
                        hosted_session_verified: false,
                        unverified_process: false,
                    })
                    .0,
                LocalResponse::RouteRegistered
            ));
        }));
        inner
            .store
            .fail_queue_guard_reads
            .store(false, Ordering::SeqCst);
        inner.poll_retained_fences(now_at());
        wait_on_recovery(|| {
            lock(&inner.dispatch_queues)["held"]
                .queue_guard_deferred
                .is_some()
        });
        assert!(lock(&inner.before_direct_route_admission).is_none());
        assert_queue_guard_test_pending(&inner, &old_route, &[&head, &tail]);
        assert_queue_guard_test_pending(&inner, &replacement, &[&head, &tail]);
        inner.poll_retained_fences(now_at());
        assert!(
            lock(&inner.dispatch_queues)["held"]
                .queue_guard_deferred
                .as_ref()
                .is_some_and(|deferred| deferred.retry.is_none())
        );

        let response = inner
            .handle_local_request(LocalRequest::Ack {
                recipient: "held".into(),
                message_ids: vec![head.id],
            })
            .0;
        assert!(matches!(response, LocalResponse::Acked { receipts } if receipts.len() == 1));
        assert_queue_guard_test_fifo(&inner, &replacement, &[&tail]);
        assert_eq!(
            old_route.accept().unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
    }

    #[test]
    fn pre_upgrade_group_queue_waits_for_exact_ack_after_time_and_route_replacement() {
        use crate::test_isolation::PRE_UPGRADE_QUEUE_GUARD_FIXTURE;
        use std::os::unix::fs::PermissionsExt;

        if std::env::var_os(PRE_UPGRADE_QUEUE_GUARD_FIXTURE).is_none() {
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "daemon::tests::pre_upgrade_group_queue_waits_for_exact_ack_after_time_and_route_replacement",
                    "--test-threads=1",
                ])
                .env(PRE_UPGRADE_QUEUE_GUARD_FIXTURE, "1")
                .env_remove("FL_WIRE_CODEX_BIN")
                .env_remove("FL_WIRE_CODEX_CONTROL_SOCK")
                .env_remove("FL_WIRE_QUEUE_GUARD_ENABLE")
                .output()
                .unwrap();
            assert!(
                output.status.success()
                    && String::from_utf8_lossy(&output.stdout).contains("running 1 test"),
                "isolated test failed: {}\n{}\n{}",
                output.status,
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            return;
        }

        let (_tmp, inner) = fault_rig();
        fs::create_dir(std::env::var_os("CODEX_HOME").unwrap()).unwrap();
        let executable = PathBuf::from(std::env::var_os("FL_WIRE_CODEX_BIN").unwrap());
        let calls = executable.with_file_name("group-deliveries");
        fs::write(
            &executable,
            format!(
                r#"#!/bin/sh
printf '%s\n' "$3" >> '{}'
[ "$3" != old-thread ]
"#,
                calls.display()
            ),
        )
        .unwrap();
        fs::set_permissions(&executable, fs::Permissions::from_mode(0o755)).unwrap();
        let _executable_fixture = crate::test_isolation::register_executable(&executable).unwrap();
        inner
            .store
            .register_agent(RegisterAgentArgs {
                display_name: "held".into(),
                email: None,
                project: "fixture".into(),
                role: AgentRole::Assistant,
                extra_areas: Vec::new(),
                create_area: true,
                replace: false,
                at: now_at(),
                by: "test".into(),
            })
            .unwrap();

        let register = |thread: &str| {
            assert!(matches!(
                inner
                    .handle_local_request(LocalRequest::RegisterRoute {
                        persona: "held".into(),
                        route: VendorRoute::codex(thread.to_owned(), None),
                        explicit: true,
                        replace: true,
                        hosted_id: None,
                        hydration_generation: None,
                        hosted_session_verified: false,
                        unverified_process: false,
                    })
                    .0,
                LocalResponse::RouteRegistered
            ));
        };
        register("old-thread");
        let mut args = mail("held", "uncertain group delivery");
        args.to = WireAddress::All;
        let LocalResponse::Sent { message: head, .. } =
            inner.handle_local_request(LocalRequest::Send { args }).0
        else {
            panic!("fixture could not store group mail");
        };
        wait_on_recovery(|| lock(&inner.fence_recoveries).contains_key("held"));
        let head_receipt = inner.store.list_wire_receipts(&head.id).unwrap().remove(0);
        assert_eq!(
            (head_receipt.status, head_receipt.attempts),
            (DeliveryStatus::Pending, 1)
        );
        assert!(!inner.store.wire_queue_guarded(&head_receipt).unwrap());
        assert_eq!(inner.wire_delivery_observations(), (Vec::new(), true));
        let tail = send_queue_guard_test_mail(&inner, "retained direct tail");

        for delay in [360_000, 720_000] {
            inner.poll_retained_fences(At::from_unix_millis(now_at().unix_millis() + delay));
            assert!(
                lock(&inner.fence_recoveries)["held"].phase == RetainedFencePhase::QueueGuarded
            );
            register("replacement-thread");
            assert_eq!(fs::read_to_string(&calls).unwrap(), "old-thread\n");
            assert!(inner.store.list_wire_receipts(&tail.id).unwrap()[0].is_unattempted());
        }
        assert_eq!(
            inner.store.list_wire_receipts(&head.id).unwrap(),
            vec![head_receipt]
        );
        let unrelated = inner
            .store
            .send_wire(mail("held", "unrelated historical"))
            .unwrap()
            .0;
        let ack = |id| {
            inner
                .handle_local_request(LocalRequest::Ack {
                    recipient: "held".into(),
                    message_ids: vec![id],
                })
                .0
        };
        assert!(matches!(ack(unrelated.id), LocalResponse::Acked { .. }));
        assert_eq!(fs::read_to_string(&calls).unwrap(), "old-thread\n");
        assert!(matches!(ack(head.id), LocalResponse::Acked { receipts }
            if receipts.len() == 1 && receipts[0].attempts == 1));
        wait_on_recovery(|| {
            let receipt = &inner.store.list_wire_receipts(&tail.id).unwrap()[0];
            receipt.status == DeliveryStatus::Delivered && receipt.attempts == 1
        });
        assert_eq!(
            fs::read_to_string(calls).unwrap(),
            "old-thread\nreplacement-thread\n"
        );
    }

    #[test]
    fn guarded_codex_head_reopens_and_only_exact_ack_releases_admitted_tail() {
        use fl_core::ferrowire::WireQueueGuardArm;
        use fl_store::{BackendKind, open_store_file};

        for (backend, prune_before_release) in [
            (BackendKind::Redb, false),
            (BackendKind::Redb, true),
            (BackendKind::Ferro, false),
            (BackendKind::Ferro, true),
        ] {
            let tmp = TempDir::new().unwrap();
            let path = match backend {
                BackendKind::Redb => {
                    let path = tmp.path().join("wire.redb");
                    drop(RedbStore::open(&path).unwrap());
                    path
                }
                BackendKind::Ferro => {
                    let path = tmp.path().join("wire.fls");
                    drop(fl_store::ferrostore::FerroStore::open(&path).unwrap());
                    path
                }
            };
            let open = || Arc::new(open_store_file(&path, backend).unwrap());
            let recipient = "held";
            // Simulate interruption after the durable arm and before any receipt update.
            let (guarded, unrelated, tail) = {
                let store = open();
                let (guarded, receipts) = store.send_wire(mail(recipient, "guarded")).unwrap();
                assert_eq!(
                    store.arm_wire_queue_guard(&receipts[0], true).unwrap(),
                    WireQueueGuardArm::Armed,
                );
                let (unrelated, _) = store.send_wire(mail(recipient, "historical")).unwrap();
                let mut tail = mail(recipient, "tail");
                tail.at = now_at();
                let (tail, _) = store.send_wire_awaiting_daemon(tail).unwrap();
                (guarded, unrelated, tail)
            };
            let store = open();
            let inner = rig_inner(
                &tmp,
                Arc::clone(&store),
                hosted_reference::<AnyStore>,
                crate::hosted_recovery_notice::attach_to_local_inbox,
            );
            let snapshot =
                StartupGuardSnapshot::read(store.as_ref(), &inner.startup_guard_ack_revision)
                    .unwrap();
            inner.seed_queue_guard_holds(&snapshot).unwrap();
            assert_eq!(inner.wire_delivery_observations(), (Vec::new(), true));
            let first = tmp.path().join("old.sock");
            let first_listener = crate::test_isolation::bind_unix_fixture(&first).unwrap();
            first_listener.set_nonblocking(true).unwrap();
            let fresh = tmp.path().join("new.sock");
            let fresh_listener = crate::test_isolation::bind_unix_fixture(&fresh).unwrap();
            fresh_listener.set_nonblocking(true).unwrap();
            for path in [first, fresh.clone()] {
                assert!(matches!(
                    inner
                        .handle_local_request(LocalRequest::RegisterRoute {
                            persona: recipient.into(),
                            route: VendorRoute::Webhook { socket_path: path },
                            explicit: true,
                            replace: true,
                            hosted_id: None,
                            hydration_generation: None,
                            hosted_session_verified: false,
                            unverified_process: false,
                        })
                        .0,
                    LocalResponse::RouteRegistered,
                ));
            }
            assert_eq!(
                lock(&inner.routes).get(recipient).unwrap().route,
                VendorRoute::Webhook { socket_path: fresh }
            );

            inner.drain_awaiting_daemon_messages(true);
            let assert_zero = || {
                assert_eq!(
                    first_listener.accept().unwrap_err().kind(),
                    io::ErrorKind::WouldBlock
                );
                assert_eq!(
                    fresh_listener.accept().unwrap_err().kind(),
                    io::ErrorKind::WouldBlock
                );
                let receipt = store.list_wire_receipts(&guarded.id).unwrap().remove(0);
                assert_eq!(
                    (receipt.status, receipt.attempts),
                    (DeliveryStatus::Pending, 0)
                );
                assert!(store.wire_queue_guarded(&receipt).unwrap());
            };
            assert_zero();
            inner.poll_retained_fences(At::from_unix_millis(now_at().unix_millis() + 600_000));
            assert_zero();

            let (other, _) = store.send_wire(mail(recipient, "other ACK")).unwrap();
            let ack = |message_ids| {
                inner.handle_local_request(LocalRequest::Ack {
                    message_ids,
                    recipient: recipient.into(),
                })
            };
            assert!(matches!(ack(vec![other.id]).0, LocalResponse::Acked { .. }));
            assert_zero();
            if prune_before_release {
                let saved_ack = store
                    .update_wire_receipt(
                        &guarded.id,
                        recipient,
                        DeliveryStatus::Acked,
                        false,
                        now_at(),
                    )
                    .unwrap()
                    .unwrap();
                inner.remember_queue_guard_ack(&saved_ack);
                assert_eq!(
                    store
                        .prune_wire(At::from_unix_millis(now_at().unix_millis() + 1))
                        .unwrap(),
                    2
                );
                assert!(store.get_wire_message(&guarded.id).unwrap().is_none());
                inner.poll_retained_fences(now_at());
            } else {
                assert!(matches!(
                    ack(vec![guarded.id]).0,
                    LocalResponse::Acked { .. }
                ));
            }
            wait_on_recovery(|| {
                store.list_wire_receipts(&tail.id).unwrap()[0].status == DeliveryStatus::Acked
            });
            let (mut received, _) = fresh_listener.accept().unwrap();
            let mut body = String::new();
            received.read_to_string(&mut body).unwrap();
            assert!(body.contains("tail"));
            assert_eq!(
                fresh_listener.accept().unwrap_err().kind(),
                io::ErrorKind::WouldBlock
            );
            assert_eq!(
                first_listener.accept().unwrap_err().kind(),
                io::ErrorKind::WouldBlock
            );
            let historical = store.list_wire_receipts(&unrelated.id).unwrap().remove(0);
            assert_eq!(
                (historical.status, historical.attempts),
                (DeliveryStatus::Pending, 0)
            );
        }
    }

    fn exercise_interrupted_hosted_acceptance(backend: fl_store::BackendKind, executable: &Path) {
        use fl_store::{BackendKind, open_store_file};
        use std::os::unix::fs::PermissionsExt;
        use std::panic::{AssertUnwindSafe, catch_unwind};

        let tmp = TempDir::new().unwrap();
        let path = match backend {
            BackendKind::Redb => {
                let path = tmp.path().join("wire.redb");
                drop(RedbStore::open(&path).unwrap());
                path
            }
            BackendKind::Ferro => {
                let path = tmp.path().join("wire.fls");
                drop(fl_store::ferrostore::FerroStore::open(&path).unwrap());
                path
            }
        };
        let open = || Arc::new(open_store_file(&path, backend).unwrap());
        let cfg = test_config(tmp.path(), "atomic-restart");
        let calls = executable.with_file_name("deliveries");
        fs::write(
            executable,
            format!("#!/bin/sh\nprintf '%s\n' \"$3\" >> '{}'\n", calls.display()),
        )
        .unwrap();
        fs::set_permissions(executable, fs::Permissions::from_mode(0o755)).unwrap();
        let _executable_fixture = crate::test_isolation::register_executable(executable).unwrap();
        let generation = "019b5a11-bc52-7000-8000-000000000002";
        let codex = |thread: &str| VendorRoute::codex(thread.to_owned(), None);
        let mut routes = RouteTable::default();
        let prior = At::from_unix_millis(1);
        routes.upsert_explicit("resident", codex("old-peer-thread"), prior.clone());
        routes.upsert_explicit("transition", codex("old-local-thread"), prior);
        routes.upsert_explicit("external", codex("ordinary-external-thread"), now_at());
        routes.save(cfg.routes_path.as_deref()).unwrap();
        routes
            .save(Some(&tmp.path().join("routes-b.json")))
            .unwrap();
        let args = |recipient, subject| {
            let mut args = mail(recipient, subject);
            args.at = now_at();
            args
        };
        let rig_for = |store| {
            let mut inner = rig_inner(
                &tmp,
                store,
                hosted_reference::<AnyStore>,
                crate::hosted_recovery_notice::attach_to_local_inbox,
            );
            let test = Arc::get_mut(&mut inner).unwrap();
            test.hosted_codex_lookup = hosted_codex_assistant_binding;
            test.hosted_codex_delivery_lookup = hosted_codex_delivery_binding;
            inner
        };
        let source = RedbStore::open(&tmp.path().join("peer.redb")).unwrap();
        let (publish_msg, publish_receipts) =
            source.send_wire(args("resident", "Publish")).unwrap();
        let (sync_msg, sync_receipts) = source.send_wire(args("resident", "SyncBatch")).unwrap();
        let publish = PeerFrame::Publish {
            message: publish_msg.clone(),
            direct_delivery_proof: Some(DirectDeliveryProof::Unattempted(Box::new(
                publish_receipts[0].clone(),
            ))),
            receipts: publish_receipts,
        };
        let sync = PeerFrame::SyncBatch {
            registry_events: vec![],
            messages: vec![sync_msg.clone()],
            direct_delivery_proofs: Some(sync_receipts.clone()),
            receipts: sync_receipts,
        };
        let ambiguous = {
            let store = open();
            set_hosted_codex_assistant(
                store.as_ref(),
                "resident",
                generation,
                Some("peer-replacement"),
            );
            store
                .send_wire(args("resident", "Ambiguous historical mail"))
                .unwrap()
                .0
                .id
        };
        for frame in [publish.clone(), sync.clone()] {
            // Interrupt the real peer entry point at the first instruction after
            // Store's commit, before any scheduler or relay can persist more work.
            let inner = rig_for(open());
            *lock(&inner.after_wire_accept) = Some(Box::new(|| panic!("interrupted after commit")));
            let stopped = catch_unwind(AssertUnwindSafe(|| {
                inner.process_incoming_peer_frame(0, frame)
            }));
            assert_eq!(
                stopped.unwrap_err().downcast_ref::<&str>().copied(),
                Some("interrupted after commit"),
                "{backend:?}",
            );
            assert!(lock(&inner.awaiting_daemon_state).is_empty());
            assert!(lock(&inner.dispatch_queues).is_empty());
            drop(inner);
        }
        let wait = |label: &str, condition: &dyn Fn() -> bool| {
            let deadline = Instant::now() + Duration::from_secs(6);
            while !condition() {
                assert!(Instant::now() < deadline, "{backend:?}: {label}");
                std::thread::sleep(Duration::from_millis(10));
            }
        };
        let local = {
            let inner = rig_for(open());
            assert!(inner.codex_unowned("transition"));
            let agent = inner
                .store
                .register_agent(RegisterAgentArgs {
                    display_name: "Transition".into(),
                    email: None,
                    project: "ferroloop".into(),
                    role: AgentRole::Assistant,
                    extra_areas: vec![],
                    create_area: true,
                    replace: false,
                    at: now_at(),
                    by: "test".into(),
                })
                .unwrap();
            let mut direct = args("transition", "Ownership changed after acceptance");
            direct.to = WireAddress::AgentId(agent.id.clone());
            let store = Arc::clone(&inner.store);
            *lock(&inner.after_wire_accept) = Some(Box::new(move || {
                set_hosted_codex_assistant(
                    store.as_ref(),
                    "transition",
                    generation,
                    Some("local-replacement"),
                );
            }));
            let (LocalResponse::Sent { message, receipts }, _) =
                inner.handle_local_request(LocalRequest::Send { args: direct })
            else {
                panic!("local send failed");
            };
            assert_eq!(receipts[0].recipient_id, agent.id.0);
            assert_eq!(receipts[0].recipient_name, agent.name_key);
            wait("local worker parked at its real delivery boundary", &|| {
                lock(&inner.dispatch_queues)
                    .get("transition")
                    .is_some_and(|queue| queue.waiting_for_hosted_registration)
                    && Arc::strong_count(&inner) == 1
            });
            assert!(
                !calls.exists(),
                "{backend:?}: obsolete external transport ran"
            );
            assert!(inner.store.list_wire_receipts(&message.id).unwrap()[0].is_unattempted());
            let (LocalResponse::Status(status), _) =
                inner.handle_local_request(LocalRequest::Status {
                    include_codex_queues: false,
                })
            else {
                panic!("could not inspect the exact parked delivery");
            };
            assert_eq!(status.delivery_observations.len(), 1);
            assert_eq!(status.delivery_observations[0].message_id, message.id);
            assert_eq!(status.delivery_observations[0].recipient_id, agent.id.0);
            assert_eq!(
                status.delivery_observations[0].reason,
                WireDeliveryObservationReason::AwaitingHostedRoute
            );
            let (
                LocalResponse::Sent {
                    message: external, ..
                },
                _,
            ) = inner.handle_local_request(LocalRequest::Send {
                args: args("external", "Ordinary external mail"),
            })
            else {
                panic!("external send failed");
            };
            wait("ordinary external mail used its route", &|| {
                inner.store.list_wire_receipts(&external.id).unwrap()[0].status
                    == DeliveryStatus::Delivered
                    && Arc::strong_count(&inner) == 1
            });
            assert_eq!(
                fs::read_to_string(&calls).unwrap(),
                "ordinary-external-thread\n"
            );
            message.id
        };

        let store = open();
        let held = [&publish_msg.id, &sync_msg.id, &local];
        for id in held {
            assert!(store.list_wire_receipts(id).unwrap()[0].is_unattempted());
            assert!(
                store
                    .list_wire_delivery_admissions()
                    .unwrap()
                    .iter()
                    .any(|marker| { &marker.message_id == id && marker.hosted.is_some() }),
                "{backend:?}: receipt committed without its admission"
            );
        }

        let codex_home = tmp.path().join(".codex");
        fs::create_dir_all(&codex_home).unwrap();
        fs::write(codex_home.join("session_index.jsonl"),
            "{\"id\":\"peer-replacement\",\"persona\":\"resident\"}\n{\"id\":\"local-replacement\",\"persona\":\"transition\"}\n"
        ).unwrap();
        let mut daemon = spawn_daemon(Arc::clone(&store), cfg.clone()).unwrap();
        wait("passive discovery of both replacements", &|| {
            let routes = RouteTable::load(cfg.routes_path.as_deref());
            [
                ("resident", "peer-replacement"),
                ("transition", "local-replacement"),
            ]
            .iter()
            .all(|(persona, thread)| {
                routes
                    .get(persona)
                    .is_some_and(|entry| entry.route.session_identity() == Some(("codex", *thread)))
            })
        });
        assert_eq!(
            fs::read_to_string(&calls).unwrap(),
            "ordinary-external-thread\n"
        );
        for id in held {
            assert!(store.list_wire_receipts(id).unwrap()[0].is_unattempted());
        }
        for (persona, thread) in [
            ("resident", "peer-replacement"),
            ("transition", "local-replacement"),
        ] {
            let response = LocalClient::connect(&cfg.socket_path, Duration::from_secs(3))
                .unwrap()
                .request(&LocalRequest::RegisterRoute {
                    persona: persona.into(),
                    route: codex(thread),
                    explicit: true,
                    replace: true,
                    hosted_id: Some(format!("codex:{persona}")),
                    hydration_generation: Some(generation.into()),
                    hosted_session_verified: true,
                    unverified_process: true,
                })
                .unwrap();
            assert!(matches!(response, LocalResponse::RouteRegistered));
        }
        wait("all admitted receipts delivered precisely once", &|| {
            held.iter().all(|id| {
                let receipt = &store.list_wire_receipts(id).unwrap()[0];
                receipt.status == DeliveryStatus::Delivered && receipt.attempts == 1
            })
        });
        let response = LocalClient::connect(&cfg.socket_path, Duration::from_secs(3))
            .unwrap()
            .request(&LocalRequest::Status {
                include_codex_queues: false,
            })
            .unwrap();
        assert!(matches!(response, LocalResponse::Status(status)
            if status.delivery_observations.is_empty()));
        daemon.stop();
        drop(daemon);
        drop(store);

        let inner = rig_for(open());
        inner.process_incoming_peer_frame(0, publish).unwrap();
        inner.process_incoming_peer_frame(0, sync).unwrap();
        inner.drain_awaiting_daemon_messages(true);
        assert!(inner.store.list_wire_awaiting_daemon().unwrap().is_empty());
        assert!(inner.store.list_wire_receipts(&ambiguous).unwrap()[0].is_unattempted());
        let contents = fs::read_to_string(&calls).unwrap();
        let mut threads = contents.lines().collect::<Vec<_>>();
        threads.sort_unstable();
        assert_eq!(
            threads,
            [
                "local-replacement",
                "ordinary-external-thread",
                "peer-replacement",
                "peer-replacement"
            ]
        );
        eprintln!(
            "{backend:?}: survived both peer interruptions with zero stale calls and one replacement call per admitted receipt"
        );
    }

    #[test]
    fn hosted_codex_waiters_survive_a_restart_and_late_discovery() {
        use std::os::unix::fs::PermissionsExt;

        let _lock = crate::dispatcher::CODEX_ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let tmp = TempDir::new().unwrap();
        let executable = tmp.path().join("codex.sh");
        let deliveries = tmp.path().join("deliveries");
        let release = tmp.path().join("release");
        fs::write(
            &executable,
            format!(
                "#!/bin/sh\nprintf '%s\n' \"$3\" >> '{}'\nwhile [ ! -e '{}' ]; do sleep 0.02; done\n",
                deliveries.display(), release.display(),
            ),
        ).unwrap();
        fs::set_permissions(&executable, fs::Permissions::from_mode(0o755)).unwrap();
        let _executable_fixture = crate::test_isolation::register_executable(&executable).unwrap();
        struct RestoreCodexBin(Option<std::ffi::OsString>);
        impl Drop for RestoreCodexBin {
            fn drop(&mut self) {
                unsafe {
                    match &self.0 {
                        Some(value) => std::env::set_var("FL_WIRE_CODEX_BIN", value),
                        None => std::env::remove_var("FL_WIRE_CODEX_BIN"),
                    }
                }
            }
        }
        let _restore = RestoreCodexBin(std::env::var_os("FL_WIRE_CODEX_BIN"));
        unsafe { std::env::set_var("FL_WIRE_CODEX_BIN", &executable) };

        let store = Arc::new(RedbStore::open(&tmp.path().join("recovery.redb")).unwrap());
        let cfg = test_config(tmp.path(), "hosted-recovery");
        let recipient = "resident";
        let generation = "019b5a11-bc52-7000-8000-000000000002";
        let replacement = "replacement-thread";
        let codex = |thread: &str| VendorRoute::Codex {
            thread_id: thread.into(),
            cwd: None,
        };
        let mut routes = RouteTable::default();
        routes.upsert_explicit(recipient, codex("former-thread"), At::from_unix_millis(1));
        // Reproduce the old persisted shape with no exact native registration.
        let old = routes.entries.get_mut(recipient).unwrap();
        old.hosted_id = Some("codex:resident".into());
        old.hydration_generation = Some(generation.into());
        routes.save(cfg.routes_path.as_deref()).unwrap();
        set_hosted_codex_assistant(store.as_ref(), recipient, generation, Some(replacement));
        let (ambiguous, _) = store.send_wire(mail(recipient, "already pending")).unwrap();

        let mut first = spawn_daemon(Arc::clone(&store), cfg.clone()).unwrap();
        let request = |request| {
            LocalClient::connect(&cfg.socket_path, Duration::from_secs(3))
                .unwrap()
                .request(&request)
        };
        let send = |subject| {
            let mut args = mail(recipient, subject);
            args.at = now_at();
            let Ok(LocalResponse::Sent { message, .. }) = request(LocalRequest::Send { args })
            else {
                panic!("send did not succeed")
            };
            message.id
        };
        let held = send("held across restart");
        let assert_pending = |id| {
            let receipt = store.list_wire_receipts(id).unwrap().remove(0);
            assert_eq!(receipt.status, DeliveryStatus::Pending);
            assert_eq!(receipt.attempts, 0);
        };
        assert_pending(&held);
        assert_eq!(store.list_wire_awaiting_daemon().unwrap()[0].0, held);
        assert!(!deliveries.exists());
        first.stop();

        // On restart, late file discovery can find the right thread without
        // proving that it has registered the active launch.
        let codex_home = tmp.path().join(".codex");
        fs::create_dir_all(&codex_home).unwrap();
        fs::write(
            codex_home.join("session_index.jsonl"),
            serde_json::json!({"id": replacement, "persona": recipient}).to_string(),
        )
        .unwrap();
        let _second = spawn_daemon(Arc::clone(&store), cfg.clone()).unwrap();
        let wait_for = |stage: &str, condition: &dyn Fn() -> bool| {
            let until = Instant::now() + Duration::from_secs(5);
            while !condition() {
                assert!(
                    Instant::now() < until,
                    "hosted recovery fixture timed out: {stage}"
                );
                std::thread::sleep(Duration::from_millis(10));
            }
        };
        wait_for("passive discovery", &|| {
            RouteTable::load(cfg.routes_path.as_deref())
                .get(recipient)
                .is_some_and(|entry| entry.route.session_identity() == Some(("codex", replacement)))
        });
        let held_later = send("held after discovery");
        assert_pending(&held);
        assert_pending(&held_later);
        assert!(!deliveries.exists());
        assert_eq!(store.list_wire_awaiting_daemon().unwrap().len(), 2);

        let register = |thread| LocalRequest::RegisterRoute {
            persona: recipient.into(),
            route: codex(thread),
            explicit: true,
            replace: true,
            hosted_id: Some("codex:resident".into()),
            hydration_generation: Some(generation.into()),
            hosted_session_verified: true,
            unverified_process: true,
        };
        let mismatch = request(register("former-thread")).unwrap_err();
        assert!(mismatch.contains("does not match the current native binding"));
        // A standalone register can publish while the restarted daemon is
        // already waiting. The native thread does not change from discovery.
        let path = cfg.routes_path.as_deref().unwrap();
        {
            let _writer = RouteTable::lock_registration_file(path).unwrap();
            let mut table = RouteTable::load_for_write(Some(path)).unwrap();
            let before = table.get(recipient).unwrap();
            assert_eq!(
                before.route.session_identity(),
                Some(("codex", replacement))
            );
            assert_eq!(before.registered_hosted_launch(recipient), None);
            table
                .register_workspace_hosted_route_checked(
                    crate::identity::RegisterRouteCheckArgs {
                        persona: recipient.into(),
                        route: codex(replacement),
                        explicit: true,
                        replace: true,
                        hosted_id: Some(format!("codex:{recipient}")),
                        hydration_generation: Some(generation.into()),
                        hosted_session_verified: true,
                        unverified_process: true,
                        allow_host_probes: false,
                        incumbent_dead_override: None,
                        at: now_at(),
                    },
                    |name| hosted_codex_assistant_binding(store.as_ref(), name),
                )
                .unwrap();
            table.save(Some(path)).unwrap();
        }
        wait_for("exact disk registration wake", &|| deliveries.exists());
        // Claim before transport, while the vendor is still unable to
        // acknowledge the oldest message. It cannot be replayed after a crash.
        assert_pending(&held);
        assert_eq!(
            store
                .list_wire_awaiting_daemon()
                .unwrap()
                .into_iter()
                .map(|(id, _)| id)
                .collect::<Vec<_>>(),
            vec![held_later.clone()]
        );
        fs::write(release, "ready").unwrap();
        wait_for("both replacement deliveries", &|| {
            [&held, &held_later].iter().all(|id| {
                let receipts = store.list_wire_receipts(id).unwrap();
                receipts[0].status == DeliveryStatus::Delivered && receipts[0].attempts == 1
            })
        });
        assert_eq!(
            fs::read_to_string(deliveries).unwrap(),
            format!("{replacement}\n{replacement}\n")
        );
        assert!(store.list_wire_awaiting_daemon().unwrap().is_empty());
        assert_pending(&ambiguous.id);
    }

    #[test]
    fn late_registration_does_not_replay_evicted_no_route_message() {
        let rig = rig();
        let (response, _) = rig.inner.handle_local_request(LocalRequest::Send {
            args: mail("new-route", "first"),
        });
        let LocalResponse::Sent { message, .. } = response else {
            panic!("send failed")
        };
        let deadline = Instant::now() + Duration::from_secs(3);
        while lock(&rig.inner.dispatch_queues).contains_key("new-route") {
            assert!(Instant::now() < deadline, "no-route queue was retained");
            std::thread::sleep(Duration::from_millis(10));
        }
        let socket = rig._tmp.path().join("late-route.sock");
        let listener = crate::test_isolation::bind_unix_fixture(&socket).unwrap();
        listener.set_nonblocking(true).unwrap();
        let (response, _) = rig.inner.handle_local_request(LocalRequest::register(
            "new-route",
            VendorRoute::Webhook {
                socket_path: socket,
            },
            true,
        ));
        assert!(matches!(response, LocalResponse::RouteRegistered));
        std::thread::sleep(Duration::from_millis(100));
        assert!(
            listener.accept().is_err(),
            "registration replayed an evicted message"
        );
        let receipts = rig.inner.store.list_wire_receipts(&message.id).unwrap();
        assert_eq!(receipts[0].status, DeliveryStatus::Pending);
    }

    #[test]
    fn registration_during_no_route_discovery_wakes_the_inflight_message() {
        let rig = rig();
        let (entered_tx, entered_rx) = mpsc::channel();
        let (resume_tx, resume_rx) = mpsc::channel();
        *lock(&rig.inner.no_route_hook) = Some((entered_tx, resume_rx));
        let (response, _) = rig.inner.handle_local_request(LocalRequest::Send {
            args: mail("racing-route", "first"),
        });
        let LocalResponse::Sent { message, .. } = response else {
            panic!("send failed")
        };
        entered_rx
            .recv_timeout(Duration::from_secs(3))
            .expect("no-route discovery did not pause");
        let socket = rig._tmp.path().join("racing-route.sock");
        let listener = crate::test_isolation::bind_unix_fixture(&socket).unwrap();
        listener.set_nonblocking(true).unwrap();
        let (response, _) = rig.inner.handle_local_request(LocalRequest::register(
            "racing-route",
            VendorRoute::Webhook {
                socket_path: socket,
            },
            true,
        ));
        assert!(matches!(response, LocalResponse::RouteRegistered));
        resume_tx.send(()).unwrap();
        let deadline = Instant::now() + Duration::from_secs(3);
        let stream = loop {
            if let Ok((stream, _)) = listener.accept() {
                break stream;
            }
            assert!(
                Instant::now() < deadline,
                "in-flight no-route message was stranded"
            );
            std::thread::sleep(Duration::from_millis(10));
        };
        let mut line = String::new();
        BufReader::new(stream).read_line(&mut line).unwrap();
        assert_eq!(
            serde_json::from_str::<WireMessage>(&line).unwrap().id,
            message.id
        );
    }

    #[test]
    fn arrival_during_no_route_discovery_wakes_the_inflight_message() {
        let rig = rig();
        let (entered_tx, entered_rx) = mpsc::channel();
        let (resume_tx, resume_rx) = mpsc::channel();
        *lock(&rig.inner.no_route_hook) = Some((entered_tx, resume_rx));
        let (response, _) = rig.inner.handle_local_request(LocalRequest::Send {
            args: mail("passive-race", "first"),
        });
        let LocalResponse::Sent { message: first, .. } = response else {
            panic!("send failed")
        };
        entered_rx.recv_timeout(Duration::from_secs(3)).unwrap();
        let socket = rig._tmp.path().join("passive-race.sock");
        let listener = crate::test_isolation::bind_unix_fixture(&socket).unwrap();
        listener.set_nonblocking(true).unwrap();
        // Model a route becoming passively discoverable, without RegisterRoute.
        lock(&rig.inner.routes).upsert_explicit(
            "passive-race",
            VendorRoute::Webhook {
                socket_path: socket,
            },
            now_at(),
        );
        let (response, _) = rig.inner.handle_local_request(LocalRequest::Send {
            args: mail("passive-race", "second"),
        });
        let LocalResponse::Sent {
            message: second, ..
        } = response
        else {
            panic!("second send failed")
        };
        resume_tx.send(()).unwrap();
        let deadline = Instant::now() + Duration::from_secs(3);
        let mut ids = Vec::new();
        while ids.len() < 2 && Instant::now() < deadline {
            if let Ok((stream, _)) = listener.accept() {
                let mut line = String::new();
                BufReader::new(stream).read_line(&mut line).unwrap();
                ids.push(serde_json::from_str::<WireMessage>(&line).unwrap().id);
            } else {
                std::thread::sleep(Duration::from_millis(10));
            }
        }
        assert_eq!(ids, [first.id, second.id]);
    }

    #[test]
    fn blocked_no_route_work_does_not_hold_global_sequencing_gate() {
        let rig = rig();
        let (entered_tx, entered_rx) = mpsc::channel();
        let (resume_tx, resume_rx) = mpsc::channel();
        *lock(&rig.inner.no_route_hook) = Some((entered_tx, resume_rx));
        rig.inner.handle_local_request(LocalRequest::Send {
            args: mail("blocked", "first"),
        });
        entered_rx
            .recv_timeout(Duration::from_secs(3))
            .expect("no-route work did not pause");
        let inner = Arc::clone(&rig.inner);
        let (done_tx, done_rx) = mpsc::channel();
        let thread = std::thread::spawn(move || {
            let (send, _) = inner.handle_local_request(LocalRequest::Send {
                args: mail("other", "independent"),
            });
            let (register, _) = inner.handle_local_request(LocalRequest::register(
                "third",
                VendorRoute::Codex {
                    thread_id: "thread".into(),
                    cwd: None,
                },
                true,
            ));
            done_tx.send((send, register)).unwrap();
        });
        let answer = done_rx.recv_timeout(Duration::from_secs(1));
        resume_tx.send(()).unwrap();
        thread.join().unwrap();
        let (send, register) = answer.expect("unrelated RPCs waited on blocked no-route work");
        assert!(matches!(send, LocalResponse::Sent { .. }));
        assert!(matches!(register, LocalResponse::RouteRegistered));
    }

    #[test]
    fn registration_does_not_publish_route_before_backlog_sequencing() {
        let rig = rig();
        let gate = lock(&rig.inner.enqueue_gate);
        let inner = Arc::clone(&rig.inner);
        let (started_tx, started_rx) = mpsc::channel();
        let thread = std::thread::spawn(move || {
            started_tx.send(()).unwrap();
            inner.handle_local_request(LocalRequest::register(
                "new-persona",
                VendorRoute::Codex {
                    thread_id: "test".into(),
                    cwd: None,
                },
                true,
            ))
        });
        started_rx.recv().unwrap();
        let deadline = Instant::now() + Duration::from_millis(300);
        let mut published_early = false;
        while Instant::now() < deadline {
            if lock(&rig.inner.routes).get("new-persona").is_some() {
                published_early = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        drop(gate);
        let (response, _) = thread.join().unwrap();
        assert!(matches!(response, LocalResponse::RouteRegistered));
        assert!(
            !published_early,
            "registration published its route before backlog sequencing"
        );
    }

    #[test]
    fn worker_limit_fences_only_the_recipient_with_persisted_overflow() {
        let rig = rig();
        {
            let mut queues = lock(&rig.inner.dispatch_queues);
            for n in 0..MAX_TRACKED_RECIPIENTS {
                queues.insert(format!("occupied-{n}"), RecipientDispatchQueue::default());
            }
        }
        let (message, receipts) = rig.inner.store.send_wire(mail("slow", "overflow")).unwrap();
        let error = rig
            .inner
            .schedule_dispatch(&message, &receipts, now_at(), &mut Vec::new())
            .unwrap_err();
        assert!(error.contains(message.id.as_str()));
        assert!(lock(&rig.inner.overflow_recipients).contains("slow"));
        lock(&rig.inner.dispatch_queues).remove("occupied-0");
        let (later, later_receipts) = rig.inner.store.send_wire(mail("slow", "later")).unwrap();
        assert!(
            rig.inner
                .schedule_dispatch(&later, &later_receipts, now_at(), &mut Vec::new())
                .is_err()
        );
        let (other, other_receipts) = rig
            .inner
            .store
            .send_wire(mail("other", "independent"))
            .unwrap();
        assert!(
            rig.inner
                .schedule_dispatch(&other, &other_receipts, now_at(), &mut Vec::new())
                .is_ok()
        );
        assert!(
            rig.inner
                .store
                .get_wire_message(&message.id)
                .unwrap()
                .is_some()
        );
    }

    #[test]
    fn overflow_fence_survives_worker_drain() {
        let rig = rig();
        lock(&rig.inner.dispatch_queues).insert(
            "slow".into(),
            RecipientDispatchQueue {
                overflowed: true,
                ..Default::default()
            },
        );
        Arc::clone(&rig.inner).run_recipient_queue("slow".into());
        let (later, receipts) = rig.inner.store.send_wire(mail("slow", "later")).unwrap();
        assert!(
            rig.inner
                .schedule_dispatch(&later, &receipts, now_at(), &mut Vec::new())
                .is_err()
        );
    }

    #[test]
    fn exhausted_overflow_metadata_fails_closed_for_new_recipients() {
        let rig = rig();
        for n in 0..MAX_TRACKED_RECIPIENTS {
            lock(&rig.inner.dispatch_queues)
                .insert(format!("active-{n}"), RecipientDispatchQueue::default());
        }
        for n in 0..MAX_OVERFLOW_RECIPIENTS {
            lock(&rig.inner.overflow_recipients).insert(format!("blocked-{n}"));
        }
        let (first, receipts) = rig
            .inner
            .store
            .send_wire(mail("unknown", "overflow"))
            .unwrap();
        assert!(
            rig.inner
                .schedule_dispatch(&first, &receipts, now_at(), &mut Vec::new())
                .is_err()
        );
        assert!(rig.inner.overflow_capacity_exhausted.load(Ordering::SeqCst));
        let diagnostics = rig.inner.diagnostics_snapshot();
        assert!(diagnostics.global_capacity_exhausted);
        assert!(!diagnostics.diagnostics_partial);
        assert_eq!(
            diagnostics.records[0].first_reason,
            FenceReason::GlobalMetadataCap
        );
        assert_eq!(
            diagnostics.records[0].decisive_reason,
            FenceReason::GlobalMetadataCap
        );
        lock(&rig.inner.dispatch_queues).remove("active-0");
        let (later, receipts) = rig
            .inner
            .store
            .send_wire(mail("different", "later"))
            .unwrap();
        assert!(
            rig.inner
                .schedule_dispatch(&later, &receipts, now_at(), &mut Vec::new())
                .is_err()
        );
    }

    #[test]
    fn a_rig_daemon_registers_and_saves_routes_only_in_its_own_temp_dir() {
        let rig = rig();
        let path = rig._tmp.path().join("routes-b.json");
        assert!(rig.inner.routes.lock().unwrap().entries.is_empty());
        assert!(!path.exists());
        let (response, _) = rig.inner.handle_local_request(LocalRequest::register(
            "synthetic-route-owner",
            VendorRoute::Webhook {
                socket_path: rig._tmp.path().join("hook.sock"),
            },
            false,
        ));
        assert!(matches!(response, LocalResponse::RouteRegistered));
        // The registration reached the rig's own file, and `RouteTable::load(None)` / `save(None)`
        // (the real machine table) would have panicked above: they refuse under test.
        assert!(
            RouteTable::load(Some(&path))
                .get("synthetic-route-owner")
                .is_some()
        );
    }

    #[test]
    fn explicit_registration_and_unregister_update_the_live_and_saved_table() {
        let rig = rig();
        let path = rig._tmp.path().join("routes-b.json");
        let (reply, _) = rig.inner.handle_local_request(LocalRequest::register(
            "ada",
            VendorRoute::Codex {
                thread_id: "new".into(),
                cwd: None,
            },
            true,
        ));
        assert!(matches!(reply, LocalResponse::RouteRegistered));
        assert!(lock(&rig.inner.routes).get("ada").unwrap().explicit);
        assert!(RouteTable::load(Some(&path)).get("ada").unwrap().explicit);
        let (reply, _) = rig
            .inner
            .handle_local_request(LocalRequest::UnregisterRoute {
                persona: "ada".into(),
            });
        assert!(matches!(reply, LocalResponse::RouteUnregistered));
        assert!(lock(&rig.inner.routes).get("ada").is_none());
        assert!(RouteTable::load(Some(&path)).get("ada").is_none());
    }

    #[test]
    fn daemon_route_writers_preserve_live_routes_until_a_damaged_snapshot_is_restored() {
        let rig = rig();
        let path = rig._tmp.path().join("routes-b.json");
        let register = |persona: &str| {
            LocalRequest::register(
                persona,
                VendorRoute::Webhook {
                    socket_path: rig._tmp.path().join(format!("{persona}.sock")),
                },
                true,
            )
        };
        assert!(matches!(
            rig.inner.handle_local_request(register("ada")).0,
            LocalResponse::RouteRegistered
        ));
        let original = fs::read(&path).unwrap();
        let ada = lock(&rig.inner.routes).get("ada").unwrap().clone();
        let damaged_snapshots: &[&[u8]] = &[
            br#"{"unrelated":{"vendor":"codex","thread_id":"saved"},"ada":{"route":null}}"#,
            br#"{"entries":{},"unrelated":{"vendor":"codex","thread_id":"saved"}}"#,
            br#"{"entries":{},"format_version":2}"#,
        ];
        for &damaged in damaged_snapshots {
            fs::write(&path, damaged).unwrap();
            for request in [
                register("grace"),
                LocalRequest::UnregisterRoute {
                    persona: "unrelated".into(),
                },
            ] {
                let reply = rig.inner.handle_local_request(request).0;
                assert!(
                    matches!(&reply, LocalResponse::Error { message }
                    if message.contains("restore a valid route file")
                        && message.contains("routes-b.json")),
                    "{reply:?}"
                );
                assert_eq!(fs::read(&path).unwrap(), damaged);
                assert_eq!(lock(&rig.inner.routes).get("ada"), Some(&ada));
                assert_eq!(lock(&rig.inner.routes_disk).get("ada"), Some(&ada));
                assert!(lock(&rig.inner.routes).get("grace").is_none());
                assert!(lock(&rig.inner.routes_disk).get("grace").is_none());
            }
        }

        fs::write(&path, &original).unwrap();
        let mut restored = RouteTable::load(Some(&path));
        restored.upsert(
            "other-writer",
            VendorRoute::Codex {
                thread_id: "other-thread".into(),
                cwd: None,
            },
            now_at(),
        );
        restored.save(Some(&path)).unwrap();
        assert!(matches!(
            rig.inner.handle_local_request(register("grace")).0,
            LocalResponse::RouteRegistered
        ));
        let saved = RouteTable::load(Some(&path));
        assert_eq!(saved.get("ada"), Some(&ada));
        assert_eq!(saved.get("other-writer"), restored.get("other-writer"));
        assert!(saved.get("grace").is_some());
        assert_eq!(lock(&rig.inner.routes).entries, saved.entries);
    }

    #[test]
    fn daemon_route_writer_rolls_back_failed_save_and_can_retry() {
        let rig = rig();
        let path = rig._tmp.path().join("routes-b.json");
        let register = |persona: &str| {
            LocalRequest::register(
                persona,
                VendorRoute::Webhook {
                    socket_path: rig._tmp.path().join(format!("{persona}.sock")),
                },
                true,
            )
        };
        assert!(matches!(
            rig.inner.handle_local_request(register("ada")).0,
            LocalResponse::RouteRegistered
        ));
        let original = fs::read(&path).unwrap();
        let ada = lock(&rig.inner.routes).get("ada").unwrap().clone();
        let (entered, inside) = mpsc::channel();
        let (resume, blocked) = mpsc::channel();
        *lock(&rig.inner.registration_locked_hook) = Some((entered, blocked));
        let backup = path.with_extension("backup");
        let reply = std::thread::scope(|scope| {
            let worker = scope.spawn(|| rig.inner.handle_local_request(register("grace")).0);
            inside.recv_timeout(Duration::from_secs(5)).unwrap();
            // Force the atomic rename to fail after a successful snapshot read.
            fs::rename(&path, &backup).unwrap();
            fs::create_dir(&path).unwrap();
            resume.send(()).unwrap();
            worker.join().unwrap()
        });
        assert!(
            matches!(&reply, LocalResponse::Error { message }
            if message.contains("cannot save route")),
            "{reply:?}"
        );
        assert_eq!(lock(&rig.inner.routes).get("ada"), Some(&ada));
        assert_eq!(lock(&rig.inner.routes_disk).get("ada"), Some(&ada));
        assert!(lock(&rig.inner.routes).get("grace").is_none());
        assert!(lock(&rig.inner.routes_disk).get("grace").is_none());
        assert_eq!(fs::read(&backup).unwrap(), original);
        fs::remove_dir(&path).unwrap();
        fs::rename(&backup, &path).unwrap();
        assert!(matches!(
            rig.inner.handle_local_request(register("grace")).0,
            LocalResponse::RouteRegistered
        ));
        let saved = RouteTable::load(Some(&path));
        assert_eq!(saved.get("ada"), Some(&ada));
        assert!(saved.get("grace").is_some());
        assert_eq!(lock(&rig.inner.routes).entries, saved.entries);
    }

    #[test]
    fn daemon_incumbent_retry_shares_the_route_writer_deadline() {
        use std::sync::atomic::AtomicUsize;

        let rig = rig();
        let path = rig._tmp.path().join("routes-b.json");
        let route = |id: &str| VendorRoute::Codex {
            thread_id: id.into(),
            cwd: None,
        };
        assert!(matches!(
            rig.inner
                .handle_local_request(LocalRequest::register("ada", route("initial"), true))
                .0,
            LocalResponse::RouteRegistered
        ));
        let calls = Arc::new(AtomicUsize::new(0));
        let hook_calls = Arc::clone(&calls);
        let held_writer = Arc::new(Mutex::new(None));
        let hook_writer = Arc::clone(&held_writer);
        *lock(&rig.inner.registration_probe_hook) = Some(Box::new(move |table| {
            if hook_calls.fetch_add(1, Ordering::SeqCst) == 0 {
                std::thread::sleep(Duration::from_millis(1400));
                table.upsert_explicit("ada", route("incumbent"), now_at());
            } else {
                *lock(&hook_writer) = Some(RouteTable::lock_registration_file(&path).unwrap());
            }
        }));
        let started = Instant::now();
        let result = rig
            .inner
            .handle_local_request(LocalRequest::register("ada", route("challenger"), true))
            .0;
        let elapsed = started.elapsed();
        assert!(
            matches!(&result, LocalResponse::Error { message } if message.contains("route table writer is busy")),
            "{result:?}"
        );
        assert_eq!(calls.load(Ordering::SeqCst), 2);
        assert!(
            elapsed < Duration::from_secs(3),
            "writer retry took {elapsed:?}"
        );
        assert_eq!(
            lock(&rig.inner.routes).get("ada").unwrap().route,
            route("incumbent")
        );
    }

    #[test]
    fn a_passive_cross_harness_observation_is_refused_by_the_daemon() {
        let rig = rig();
        let route = VendorRoute::Codex {
            thread_id: "current".into(),
            cwd: None,
        };
        let (reply, _) =
            rig.inner
                .handle_local_request(LocalRequest::register("ada", route.clone(), true));
        assert!(matches!(reply, LocalResponse::RouteRegistered));
        let (reply, _) = rig.inner.handle_local_request(LocalRequest::register(
            "ada",
            VendorRoute::Muse {
                session_id: "old".into(),
                cwd: None,
                tmux_target: None,
                tmux_pane: None,
            },
            false,
        ));
        assert!(matches!(reply, LocalResponse::Error { .. }));
        assert_eq!(lock(&rig.inner.routes).get("ada").unwrap().route, route);
    }

    #[test]
    fn a_passive_alias_cannot_claim_an_explicit_session_but_same_vendor_refresh_works() {
        let rig = rig();
        let (reply, _) = rig.inner.handle_local_request(LocalRequest::register(
            "ada",
            VendorRoute::Codex {
                thread_id: "current".into(),
                cwd: None,
            },
            true,
        ));
        assert!(matches!(reply, LocalResponse::RouteRegistered));
        let (reply, _) = rig.inner.handle_local_request(LocalRequest::register(
            "old-alias",
            VendorRoute::Codex {
                thread_id: "current".into(),
                cwd: None,
            },
            false,
        ));
        assert!(matches!(reply, LocalResponse::Error { .. }));
        let (reply, _) = rig.inner.handle_local_request(LocalRequest::register(
            "ada",
            VendorRoute::Codex {
                thread_id: "refreshed".into(),
                cwd: None,
            },
            false,
        ));
        assert!(matches!(reply, LocalResponse::RouteRegistered));
        let routes = lock(&rig.inner.routes);
        let entry = routes.get("ada").unwrap();
        assert!(entry.explicit);
        assert!(
            matches!(&entry.route, VendorRoute::Codex { thread_id, .. } if thread_id == "refreshed")
        );
        assert!(routes.get("old-alias").is_none());
    }

    #[test]
    fn register_route_wire_format_defaults_to_passive_and_accepts_explicit() {
        let old =
            r#"{"op":"register_route","persona":"ada","route":{"kind":"codex","thread_id":"t"}}"#;
        assert!(matches!(
            serde_json::from_str::<LocalRequest>(old).unwrap(),
            LocalRequest::RegisterRoute {
                explicit: false,
                ..
            }
        ));
        let new = r#"{"op":"register_route","persona":"ada","route":{"kind":"codex","thread_id":" t ","cwd":"../work/./repo"},"explicit":true}"#;
        let request = serde_json::from_str::<LocalRequest>(new).unwrap();
        assert!(matches!(
            request,
            LocalRequest::RegisterRoute { explicit: true, .. }
        ));
        assert_eq!(serde_json::to_string(&request).unwrap(), new);
    }

    #[test]
    fn a_bad_message_in_a_sync_batch_is_skipped_warned_and_never_forwarded() {
        let rig = rig();
        let store = &rig.inner.store;
        let (existing, _) = store.send_wire(send_args("held", "held body", 5)).unwrap();
        let (good_a, _) = rig
            .source
            .send_wire(send_args("one", "first good body", 10))
            .unwrap();
        let (good_b, _) = rig
            .source
            .send_wire(send_args("two", "second good body", 11))
            .unwrap();
        let (bad_new, _) = rig
            .source
            .send_wire(send_args("bad", "valid when sent", 12))
            .unwrap();
        let mut tampered = existing.clone();
        tampered.body = "SECRET tampered body".into();
        let mut invalid = bad_new.clone();
        invalid.body = "   ".into();

        rig.inner
            .process_incoming_peer_frame(
                rig.sender,
                PeerFrame::SyncBatch {
                    registry_events: vec![],
                    messages: vec![good_a.clone(), tampered, invalid.clone(), good_b.clone()],
                    receipts: vec![],
                    direct_delivery_proofs: Some(Vec::new()),
                },
            )
            .unwrap();

        // Both good messages were imported around the two bad ones.
        assert_eq!(store.get_wire_message(&good_a.id).unwrap().unwrap(), good_a);
        assert_eq!(store.get_wire_message(&good_b.id).unwrap().unwrap(), good_b);
        // The tampered copy did not replace the stored one, and the invalid one was not stored.
        assert_eq!(
            store.get_wire_message(&existing.id).unwrap().unwrap(),
            existing
        );
        assert!(store.get_wire_message(&invalid.id).unwrap().is_none());
        // Only what was stored is forwarded; a refused message never reaches peers (or dispatch).
        let forwarded = published_ids(&rig.observed);
        assert_eq!(forwarded.len(), 2, "{forwarded:?}");
        assert!(forwarded.contains(&good_a.id) && forwarded.contains(&good_b.id));
        // One warning names the peer, the frame and both skipped ids, and never a body.
        let warnings = take_warnings();
        assert_eq!(warnings.len(), 1, "{warnings:?}");
        let line = &warnings[0];
        assert!(
            line.contains("SyncBatch") && line.contains("peer-a"),
            "{line}"
        );
        assert!(line.contains("skipped 2 item(s)"), "{line}");
        assert!(line.contains(existing.id.as_str()) && line.contains(invalid.id.as_str()));
        assert!(
            !line.contains("SECRET") && !line.contains("tampered body"),
            "{line}"
        );
    }

    #[test]
    fn a_clean_sync_batch_imports_everything_and_warns_about_nothing() {
        let rig = rig();
        let (a, _) = rig.source.send_wire(send_args("a", "body a", 10)).unwrap();
        let (b, _) = rig.source.send_wire(send_args("b", "body b", 11)).unwrap();
        rig.inner
            .process_incoming_peer_frame(
                rig.sender,
                PeerFrame::SyncBatch {
                    registry_events: vec![],
                    messages: vec![a.clone(), b.clone()],
                    receipts: vec![],
                    direct_delivery_proofs: Some(Vec::new()),
                },
            )
            .unwrap();
        assert!(rig.inner.store.get_wire_message(&a.id).unwrap().is_some());
        assert!(rig.inner.store.get_wire_message(&b.id).unwrap().is_some());
        assert_eq!(published_ids(&rig.observed).len(), 2);
        assert!(take_warnings().is_empty());
    }

    #[test]
    fn a_single_published_message_that_fails_validation_is_not_forwarded() {
        let rig = rig();
        let (m, _) = rig.source.send_wire(send_args("x", "body x", 10)).unwrap();
        let mut invalid = m.clone();
        invalid.body = "  ".into();
        rig.inner
            .process_incoming_peer_frame(
                rig.sender,
                PeerFrame::Publish {
                    message: invalid.clone(),
                    receipts: vec![],
                    direct_delivery_proof: None,
                },
            )
            .unwrap();
        assert!(
            rig.inner
                .store
                .get_wire_message(&invalid.id)
                .unwrap()
                .is_none()
        );
        assert!(published_ids(&rig.observed).is_empty());
        assert_eq!(take_warnings().len(), 1);
    }

    /// A subscriber on the rig's daemon that sees every message event.
    fn subscribe_all(rig: &Rig) -> Receiver<LocalEvent> {
        let (tx, rx) = mpsc::sync_channel(MAX_SUBSCRIBER_BUFFER);
        lock(&rig.inner.subscribers).push(Subscriber {
            started_at: Instant::now(),
            recipient: None,
            correlation_id: None,
            tx,
        });
        rx
    }

    fn message_events(rx: &Receiver<LocalEvent>) -> usize {
        rx.try_iter()
            .filter(|e| matches!(e, LocalEvent::Message { .. }))
            .count()
    }

    fn tree_delivery(
        source: &impl MessageStore,
        status: DeliveryStatus,
        at: u64,
    ) -> (WireMessage, DeliveryReceipt) {
        let (mut message, mut receipts) = source
            .send_wire(send_args("tree-reader", "tree delivery", at))
            .unwrap();
        message.to = WireAddress::parse("@tree:ops/tester").unwrap();
        let mut receipt = receipts.pop().unwrap();
        receipt.status = status;
        if status == DeliveryStatus::Acked {
            receipt.acked_at = Some(receipt.updated_at.clone());
        }
        (message, receipt)
    }

    #[test]
    fn tree_sync_announces_one_canonical_message_and_blocks_conflicting_receipts() {
        let rig = rig();
        let events = subscribe_all(&rig);
        let (original, receipt) = tree_delivery(&rig.source, DeliveryStatus::Pending, 10);
        let mut tampered = original.clone();
        tampered.body = "tampered".into();
        let send = |frame| {
            rig.inner
                .process_incoming_peer_frame(rig.sender, frame)
                .unwrap()
        };

        send(PeerFrame::SyncBatch {
            registry_events: vec![],
            messages: vec![original.clone(), original.clone(), tampered],
            receipts: vec![receipt.clone()],
            direct_delivery_proofs: Some(Vec::new()),
        });
        assert_eq!(
            rig.observed.try_iter().collect::<Vec<_>>(),
            [PeerFrame::Publish {
                message: original.clone(),
                receipts: vec![],
                direct_delivery_proof: None,
            }]
        );
        assert_eq!(message_events(&events), 1);
        assert!(
            rig.inner
                .store
                .list_wire_receipts(&original.id)
                .unwrap()
                .is_empty()
        );

        let late = PeerFrame::ReceiptUpdate {
            receipt: receipt.clone(),
        };
        send(late.clone());
        assert_eq!(
            rig.observed.try_iter().collect::<Vec<_>>(),
            std::slice::from_ref(&late)
        );
        assert!(matches!(events.try_iter().collect::<Vec<_>>().as_slice(),
                [LocalEvent::Receipt { receipt: received }] if received == &receipt));
        assert_eq!(
            rig.inner.store.list_wire_receipts(&original.id).unwrap(),
            std::slice::from_ref(&receipt)
        );
        send(late);
        assert!(rig.observed.try_iter().next().is_none());
        assert!(events.try_iter().next().is_none());
    }

    #[test]
    fn tree_sync_keeps_message_order_and_converges_local_events() {
        let rig = rig();
        let events = subscribe_all(&rig);
        let (known, late) = tree_delivery(&rig.source, DeliveryStatus::Delivered, 10);
        let (tx, recipient_events) = mpsc::sync_channel(MAX_SUBSCRIBER_BUFFER);
        lock(&rig.inner.subscribers).push(Subscriber {
            started_at: Instant::now(),
            recipient: Some(late.recipient_name.clone()),
            correlation_id: None,
            tx,
        });
        rig.inner
            .store
            .import_wire_batch(std::slice::from_ref(&known), &[])
            .unwrap();
        let (new, initial) = tree_delivery(&rig.source, DeliveryStatus::Delivered, 20);
        let send = |frame| {
            rig.inner
                .process_incoming_peer_frame(rig.sender, frame)
                .unwrap()
        };
        send(PeerFrame::SyncBatch {
            registry_events: vec![],
            messages: vec![new.clone(), new.clone()],
            receipts: vec![late.clone(), initial.clone(), initial.clone()],
            direct_delivery_proofs: Some(Vec::new()),
        });
        assert_eq!(
            rig.observed.try_iter().collect::<Vec<_>>(),
            [
                PeerFrame::Publish {
                    message: new.clone(),
                    receipts: vec![],
                    direct_delivery_proof: None,
                },
                PeerFrame::ReceiptUpdate {
                    receipt: late.clone()
                },
                PeerFrame::ReceiptUpdate {
                    receipt: initial.clone(),
                },
            ]
        );
        assert!(matches!(events.try_iter().collect::<Vec<_>>().as_slice(), [
                LocalEvent::Message { message },
                LocalEvent::Receipt { receipt: first },
                LocalEvent::Receipt { receipt: last },
            ] if first == &late && message == &new && last == &initial));
        assert!(
            matches!(recipient_events.try_iter().collect::<Vec<_>>().as_slice(), [
                LocalEvent::Message { message: first_message },
                LocalEvent::Receipt { receipt: first_receipt },
                LocalEvent::Message { message: next_message },
                LocalEvent::Receipt { receipt: next_receipt },
            ] if first_message == &known && first_receipt == &late
                && next_message == &new && next_receipt == &initial)
        );

        let mut expired = late.clone();
        expired.status = DeliveryStatus::Expired;
        let mut acked = expired.clone();
        acked.status = DeliveryStatus::Acked;
        acked.acked_at = Some(acked.updated_at.clone());
        send(PeerFrame::SyncBatch {
            registry_events: vec![],
            messages: vec![],
            receipts: vec![expired, acked.clone(), late.clone(), acked.clone()],
            direct_delivery_proofs: Some(Vec::new()),
        });
        assert_eq!(
            rig.observed.try_iter().collect::<Vec<_>>(),
            [
                PeerFrame::ReceiptUpdate {
                    receipt: acked.clone(),
                },
                PeerFrame::ReceiptUpdate {
                    receipt: acked.clone(),
                },
            ]
        );
        assert!(matches!(events.try_iter().collect::<Vec<_>>().as_slice(),
                [LocalEvent::Receipt { receipt }] if receipt == &acked));

        send(PeerFrame::Publish {
            message: known,
            receipts: vec![late.clone(), acked.clone()],
            direct_delivery_proof: None,
        });
        send(PeerFrame::ReceiptUpdate { receipt: late });
        assert!(rig.observed.try_iter().next().is_none());
        assert!(events.try_iter().next().is_none());

        acked.attempts += 1;
        send(PeerFrame::ReceiptUpdate {
            receipt: acked.clone(),
        });
        assert_eq!(
            rig.observed.try_iter().collect::<Vec<_>>(),
            [PeerFrame::ReceiptUpdate {
                receipt: acked.clone(),
            }]
        );
        assert!(matches!(events.try_iter().collect::<Vec<_>>().as_slice(),
                [LocalEvent::Receipt { receipt }] if receipt == &acked));
    }

    #[test]
    fn tree_sync_reconnect_resumes_after_actual_receipt_writes() {
        let rig = rig();
        let (known, unchanged) = tree_delivery(&rig.source, DeliveryStatus::Delivered, 10);
        rig.inner
            .store
            .import_wire_batch(
                std::slice::from_ref(&known),
                std::slice::from_ref(&unchanged),
            )
            .unwrap();
        let (new, first) = tree_delivery(&rig.source, DeliveryStatus::Delivered, 20);
        let mut advanced = unchanged.clone();
        advanced.attempts += 1;
        rig.inner
            .process_incoming_peer_frame(
                rig.sender,
                PeerFrame::SyncBatch {
                    registry_events: vec![],
                    messages: vec![new.clone()],
                    receipts: vec![unchanged, first.clone(), advanced.clone()],
                    direct_delivery_proofs: Some(Vec::new()),
                },
            )
            .unwrap();

        assert_eq!(
            rig.observed.try_recv().unwrap(),
            PeerFrame::Publish {
                message: new,
                receipts: vec![],
                direct_delivery_proof: None,
            }
        );
        // Take one live receipt, then reconnect without counting any of the rest.
        let live = rig.observed.try_recv().unwrap();
        let (peer, catchup, _) = rig
            .inner
            .register_peer_with_catchup(
                crate::peer::PeerHandshakeOutcome {
                    remote_node_id: "observer".into(),
                    remote_host: "host".into(),
                    remote_last_msg_seq: 2,
                    remote_last_rcpt_seq: 2,
                    remote_last_agent_seq: 0,
                },
                0,
            )
            .unwrap();
        assert_eq!(
            catchup,
            [PeerFrame::SyncBatch {
                registry_events: vec![],
                messages: vec![],
                receipts: vec![advanced.clone()],
                direct_delivery_proofs: Some(Vec::new()),
            }]
        );
        rig.inner.unregister_peer(peer);
        assert_eq!(live, PeerFrame::ReceiptUpdate { receipt: first });
        assert_eq!(
            rig.observed.try_iter().collect::<Vec<_>>(),
            [PeerFrame::ReceiptUpdate { receipt: advanced }]
        );
    }

    #[test]
    fn tree_repeated_receipt_writes_replay_without_admitting_an_intermediate_delivery() {
        let upstream = rig();
        let downstream = rig();
        let events = subscribe_all(&downstream);
        let (message, pending) = tree_delivery(&upstream.source, DeliveryStatus::Pending, 10);
        let mut acked = pending.clone();
        acked.status = DeliveryStatus::Acked;
        acked.acked_at = Some(acked.updated_at.clone());
        upstream
            .inner
            .process_incoming_peer_frame(
                upstream.sender,
                PeerFrame::Publish {
                    message: message.clone(),
                    receipts: vec![pending.clone(), acked.clone()],
                    direct_delivery_proof: None,
                },
            )
            .unwrap();
        let relayed = upstream.observed.try_iter().collect::<Vec<_>>();
        assert_eq!(
            relayed,
            [
                PeerFrame::Publish {
                    message: message.clone(),
                    receipts: vec![],
                    direct_delivery_proof: None,
                },
                PeerFrame::ReceiptUpdate {
                    receipt: acked.clone(),
                },
                PeerFrame::ReceiptUpdate {
                    receipt: acked.clone(),
                },
            ]
        );
        let upstream_rows = upstream.inner.store.wire_receipts_after(0).unwrap();
        assert_eq!(upstream_rows, [(1, pending), (2, acked.clone())]);
        for frame in relayed {
            downstream
                .inner
                .process_incoming_peer_frame(downstream.sender, frame)
                .unwrap();
        }
        assert_eq!(
            lock(&downstream.inner.peer_sync_cursors)["peer-a"],
            (1, 0, 0)
        );
        let rows = downstream.inner.store.wire_receipts_after(0).unwrap();
        assert_eq!(rows, [(1, acked.clone())]);
        assert_eq!(lock(&downstream.inner.pending_by_recipient).len(), 0);
        assert!(matches!(events.try_iter().collect::<Vec<_>>().as_slice(),
                [LocalEvent::Message { .. }, LocalEvent::Receipt { receipt }] if receipt == &acked));
        assert_eq!(
            downstream
                .inner
                .store
                .list_wire_receipts(&message.id)
                .unwrap(),
            [acked]
        );
        catch_up_relay_peer(&upstream, &downstream);
        assert_eq!(
            lock(&downstream.inner.peer_sync_cursors)["peer-a"],
            (1, 2, 0)
        );
        assert_eq!(downstream.inner.store.wire_receipts_after(0).unwrap(), rows);
        assert!(events.try_recv().is_err());
    }

    fn peer_frames_before_dispatch(rig: &Rig, input: PeerFrame, count: usize) -> Vec<PeerFrame> {
        // Hold the queue lock so scheduling cannot get past its first recipient.
        let queued = lock(&rig.inner.dispatch_queues);
        let inner = rig.inner.clone();
        let sender = rig.sender;
        let sending =
            std::thread::spawn(move || inner.process_incoming_peer_frame(sender, input).unwrap());
        let timeout = Duration::from_secs(5);
        let relayed: Result<Vec<_>, _> = (0..count)
            .map(|_| rig.observed.recv_timeout(timeout))
            .collect();
        rig.inner.shutdown.store(true, Ordering::SeqCst);
        drop(queued);
        sending.join().unwrap();
        relayed.expect("a worker was scheduled before all peer frames were queued")
    }

    #[test]
    fn tree_publish_relays_all_initial_receipts_before_scheduling() {
        let rig = rig();
        let (message, first) = tree_delivery(&rig.source, DeliveryStatus::Pending, 10);
        let (_, mut second) = tree_delivery(&rig.source, DeliveryStatus::Pending, 20);
        second.message_id = message.id.clone();
        second.recipient_id = fl_core::iri::Iri::parse("urn:agent:second").unwrap();
        second.recipient_name = "second".into();
        let publish = PeerFrame::Publish {
            message: message.clone(),
            receipts: vec![first.clone(), second.clone()],
            direct_delivery_proof: None,
        };
        assert_eq!(
            peer_frames_before_dispatch(&rig, publish, 3),
            [
                PeerFrame::Publish {
                    message,
                    receipts: vec![],
                    direct_delivery_proof: None,
                },
                PeerFrame::ReceiptUpdate { receipt: first },
                PeerFrame::ReceiptUpdate { receipt: second },
            ]
        );
    }

    #[test]
    fn tree_sync_relays_receipts_before_a_legacy_worker_can_start() {
        let rig = rig();
        let (legacy, legacy_receipts) = rig
            .source
            .send_wire_recover_hosted(send_args("legacy", "body", 10), now_at())
            .unwrap();
        let (tree, receipt) = tree_delivery(&rig.source, DeliveryStatus::Delivered, 20);
        let proof = Some(DirectDeliveryProof::Unattempted(Box::new(
            legacy_receipts[0].clone(),
        )));
        let batch = PeerFrame::SyncBatch {
            registry_events: vec![],
            messages: vec![legacy.clone(), tree.clone()],
            receipts: [legacy_receipts.clone(), vec![receipt.clone()]].concat(),
            direct_delivery_proofs: Some(legacy_receipts.clone()),
        };
        assert_eq!(
            peer_frames_before_dispatch(&rig, batch, 3),
            [
                PeerFrame::Publish {
                    message: legacy,
                    receipts: legacy_receipts,
                    direct_delivery_proof: proof,
                },
                PeerFrame::Publish {
                    message: tree,
                    receipts: vec![],
                    direct_delivery_proof: None,
                },
                PeerFrame::ReceiptUpdate { receipt },
            ]
        );
    }

    fn catch_up_relay_peer(relay: &Rig, downstream: &Rig) {
        let (messages, receipts, registry) = lock(&downstream.inner.peer_sync_cursors)["peer-a"];
        let (peer, frames, _live) = relay
            .inner
            .register_peer_with_catchup(
                crate::peer::PeerHandshakeOutcome {
                    remote_node_id: "downstream".into(),
                    remote_host: "host".into(),
                    remote_last_msg_seq: messages,
                    remote_last_rcpt_seq: receipts,
                    remote_last_agent_seq: registry,
                },
                0,
            )
            .unwrap();
        let (tx, _incoming) = mpsc::channel();
        let sender = downstream
            .inner
            .register_peer("peer-a".into(), tx, receipts);
        for frame in frames {
            downstream
                .inner
                .process_incoming_peer_frame(sender, frame)
                .unwrap();
        }
        downstream.inner.unregister_peer(sender);
        relay.inner.unregister_peer(peer);
    }

    #[test]
    fn peer_catchup_recovers_tree_receipt_after_partial_mixed_live_relay() {
        let relay = rig();
        let downstream = rig();
        let (legacy, mut legacy_receipts) = relay
            .source
            .send_wire(send_args("legacy", "legacy delivery", 10))
            .unwrap();
        let mut legacy_receipt = legacy_receipts.pop().unwrap();
        legacy_receipt.status = DeliveryStatus::Delivered;
        let (tree, receipt) = tree_delivery(&relay.source, DeliveryStatus::Delivered, 20);
        relay
            .inner
            .process_incoming_peer_frame(
                relay.sender,
                PeerFrame::SyncBatch {
                    registry_events: vec![],
                    messages: vec![legacy.clone(), tree.clone()],
                    receipts: vec![receipt.clone(), legacy_receipt.clone()],
                    direct_delivery_proofs: Some(Vec::new()),
                },
            )
            .unwrap();
        assert_eq!(
            relay.inner.store.wire_receipts_after(0).unwrap(),
            [(1, receipt.clone()), (2, legacy_receipt.clone())]
        );
        let [legacy_publish, tree_publish, tree_update]: [PeerFrame; 3] = relay
            .observed
            .try_iter()
            .collect::<Vec<_>>()
            .try_into()
            .unwrap();
        assert_eq!(
            legacy_publish,
            PeerFrame::Publish {
                message: legacy,
                receipts: vec![legacy_receipt],
                direct_delivery_proof: Some(DirectDeliveryProof::Ambiguous),
            }
        );
        assert_eq!(
            tree_publish,
            PeerFrame::Publish {
                message: tree.clone(),
                receipts: vec![],
                direct_delivery_proof: None,
            }
        );
        assert_eq!(
            tree_update,
            PeerFrame::ReceiptUpdate {
                receipt: receipt.clone(),
            }
        );
        for frame in [legacy_publish, tree_publish] {
            downstream
                .inner
                .process_incoming_peer_frame(downstream.sender, frame)
                .unwrap();
        }
        assert!(
            downstream
                .inner
                .store
                .list_wire_receipts(&tree.id)
                .unwrap()
                .is_empty()
        );

        catch_up_relay_peer(&relay, &downstream);
        assert_eq!(
            downstream.inner.store.list_wire_receipts(&tree.id).unwrap(),
            [receipt]
        );
    }

    #[test]
    fn peer_catchup_recovers_legacy_receipt_omitted_from_mixed_live_relay() {
        let relay = rig();
        let downstream = rig();
        let (legacy, mut receipts) = relay
            .source
            .send_wire(send_args("legacy", "legacy delivery", 10))
            .unwrap();
        let mut legacy_receipt = receipts.pop().unwrap();
        legacy_receipt.status = DeliveryStatus::Delivered;
        relay
            .inner
            .store
            .import_wire_batch(
                std::slice::from_ref(&legacy),
                std::slice::from_ref(&legacy_receipt),
            )
            .unwrap();
        lock(&downstream.inner.peer_sync_cursors).insert("peer-a".into(), (0, 0, 0));
        catch_up_relay_peer(&relay, &downstream);
        assert_eq!(
            lock(&downstream.inner.peer_sync_cursors)["peer-a"],
            (1, 1, 0)
        );

        let mut acked = legacy_receipt.clone();
        acked.status = DeliveryStatus::Acked;
        acked.acked_at = Some(acked.updated_at.clone());
        let (tree, receipt) = tree_delivery(&relay.source, DeliveryStatus::Delivered, 20);
        relay
            .inner
            .process_incoming_peer_frame(
                relay.sender,
                PeerFrame::SyncBatch {
                    registry_events: vec![],
                    messages: vec![tree],
                    receipts: vec![acked.clone(), receipt.clone()],
                    direct_delivery_proofs: Some(Vec::new()),
                },
            )
            .unwrap();
        assert_eq!(
            relay.inner.store.wire_receipts_after(1).unwrap(),
            [(2, acked.clone()), (3, receipt)]
        );
        for frame in relay.observed.try_iter() {
            downstream
                .inner
                .process_incoming_peer_frame(downstream.sender, frame)
                .unwrap();
        }
        assert_eq!(
            downstream
                .inner
                .store
                .list_wire_receipts(&legacy.id)
                .unwrap(),
            [legacy_receipt]
        );

        catch_up_relay_peer(&relay, &downstream);
        assert_eq!(
            downstream
                .inner
                .store
                .list_wire_receipts(&legacy.id)
                .unwrap(),
            [acked]
        );
    }

    #[test]
    fn peer_catchup_overlapping_links_count_the_same_receipt_suffix_once() {
        let relay = rig();
        let downstream = rig();
        let (original, first) = tree_delivery(&relay.source, DeliveryStatus::Delivered, 10);
        relay
            .inner
            .store
            .import_wire_batch(&[original], &[first])
            .unwrap();
        lock(&downstream.inner.peer_sync_cursors).insert("peer-a".into(), (0, 0, 0));
        catch_up_relay_peer(&relay, &downstream);
        assert_eq!(
            lock(&downstream.inner.peer_sync_cursors)["peer-a"],
            (1, 1, 0)
        );

        let (message, receipt) = tree_delivery(&relay.source, DeliveryStatus::Delivered, 20);
        let (tx, _first_incoming) = mpsc::channel();
        let first_link = downstream.inner.register_peer("peer-a@host".into(), tx, 1);
        let (tx, _second_incoming) = mpsc::channel();
        let second_link = downstream.inner.register_peer("peer-a@host".into(), tx, 1);
        let repeated = PeerFrame::SyncBatch {
            registry_events: vec![],
            messages: vec![message.clone()],
            receipts: vec![receipt.clone()],
            direct_delivery_proofs: Some(Vec::new()),
        };
        for link in [first_link, second_link] {
            downstream
                .inner
                .process_incoming_peer_frame(link, repeated.clone())
                .unwrap();
        }
        assert_eq!(lock(&downstream.inner.peer_sync_cursors)["peer-a"].1, 2);
        assert_eq!(
            downstream
                .inner
                .store
                .list_wire_receipts(&message.id)
                .unwrap(),
            [receipt]
        );
    }

    #[test]
    fn peer_catchup_makes_progress_when_both_receipt_suffixes_fill_the_socket() {
        const ROWS: usize = MAX_SYNC_BATCH_ITEMS + 1;
        const SOCKET_BUFFER: usize = 4096;
        let make_peer = |name: &str| {
            let temp = TempDir::new().unwrap();
            let store = Arc::new(RedbStore::open(&temp.path().join("wire.redb")).unwrap());
            let mut peer = rig_inner(&temp, store, hosted_reference::<RedbStore>, |_, _, _| {});
            Arc::get_mut(&mut peer).unwrap().config.node_id = name.into();
            (temp, peer)
        };
        let (_left_temp, left) = make_peer("left");
        let (_right_temp, right) = make_peer("right");
        let source = rig();
        let (message, template) = tree_delivery(&source.source, DeliveryStatus::Acked, 10);
        let make_receipt = |side: &str, index: usize| {
            let mut receipt = template.clone();
            receipt.recipient_id =
                fl_core::iri::Iri::parse(&format!("urn:agent:{side}-{index}")).unwrap();
            receipt.recipient_name = format!("{side}-{index}");
            receipt
        };
        let prepare = |peer: &DaemonInner<RedbStore>, other: &str| {
            let receipts: Vec<_> = (0..ROWS)
                .map(|index| make_receipt(&peer.config.node_id, index))
                .collect();
            let batches = build_sync_batches(vec![], vec![], receipts.clone(), vec![]);
            let frame_bytes = serde_json::to_vec(&batches[0]).unwrap().len();
            assert_eq!(batches.len(), 2);
            peer.store
                .import_wire_batch(std::slice::from_ref(&message), &receipts)
                .unwrap();
            // Only receipts need to replay. Both peers already know the message envelope.
            lock(&peer.peer_sync_cursors).insert(other.into(), (1, 0, 0));
            frame_bytes
        };
        let left_bytes = prepare(&left, "right");
        let right_bytes = prepare(&right, "left");
        let live = make_receipt("left", ROWS);
        let (events, observed) = mpsc::sync_channel(ROWS + 4);
        lock(&right.subscribers).push(Subscriber {
            started_at: Instant::now(),
            recipient: None,
            correlation_id: None,
            tx: events,
        });

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let listening = socket2::SockRef::from(&listener);
        listening.set_recv_buffer_size(SOCKET_BUFFER).unwrap();
        let _fixture = crate::test_isolation::register_tcp_listener(&listener).unwrap();
        let address = listener.local_addr().unwrap();
        let (left_result, right_result, delivered) = std::thread::scope(|scope| {
            let left_run = scope.spawn(|| {
                let ws = WsStream::connect(&format!("ws://{address}/wire"), Duration::from_secs(5))
                    .unwrap();
                assert!(left_bytes > 2 * ws.limit_test_socket_buffers(SOCKET_BUFFER));
                left.handle_peer_connection(ws)
            });
            let right_run = scope.spawn(|| {
                let (stream, _) = listener.accept().unwrap();
                let ws = WsStream::accept(stream, Duration::from_secs(5)).unwrap();
                assert!(right_bytes > 2 * ws.limit_test_socket_buffers(SOCKET_BUFFER));
                right.handle_peer_connection(ws)
            });
            let deadline = Instant::now() + Duration::from_secs(8);
            while lock(&left.peers).is_empty() && Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(5));
            }
            left.store
                .import_wire_batch(&[], std::slice::from_ref(&live))
                .unwrap();
            left.broadcast_to_peers(
                None,
                &PeerFrame::ReceiptUpdate {
                    receipt: live.clone(),
                },
            );
            let mut delivered = Vec::new();
            while Instant::now() < deadline {
                if let Ok(LocalEvent::Receipt { receipt }) =
                    observed.recv_timeout(Duration::from_millis(10))
                {
                    delivered.push(receipt);
                }
                if delivered.last() == Some(&live)
                    && lock(&left.peer_sync_cursors)["right"].1 == ROWS as u64
                {
                    break;
                }
            }
            left.shutdown.store(true, Ordering::SeqCst);
            right.shutdown.store(true, Ordering::SeqCst);
            (
                left_run.join().unwrap(),
                right_run.join().unwrap(),
                delivered,
            )
        });

        assert_eq!(
            lock(&left.peer_sync_cursors)["right"].1,
            ROWS as u64,
            "left={left_result:?}, right={right_result:?}"
        );
        assert_eq!(lock(&right.peer_sync_cursors)["left"].1, ROWS as u64);
        assert_eq!(
            delivered,
            (0..=ROWS)
                .map(|index| make_receipt("left", index))
                .collect::<Vec<_>>()
        );
    }

    #[test]
    fn peer_catchup_disconnects_on_failed_import_and_reuses_the_prior_cursor() {
        let (_tmp, inner) = fault_rig();
        let relay = rig();
        let (message, receipt) = tree_delivery(&relay.source, DeliveryStatus::Delivered, 10);
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let _fixture = crate::test_isolation::register_tcp_listener(&listener).unwrap();
        let address = listener.local_addr().unwrap();
        let frame = PeerFrame::SyncBatch {
            registry_events: vec![],
            messages: vec![message.clone()],
            receipts: vec![receipt.clone()],
            direct_delivery_proofs: Some(Vec::new()),
        };
        inner
            .store
            .fail_next_wire_import
            .store(true, Ordering::SeqCst);

        let config = &inner.config;
        for expect_error in [true, false] {
            std::thread::scope(|scope| {
                let receiver = scope.spawn(|| {
                    let (stream, _) = listener.accept().unwrap();
                    inner.handle_peer_connection(
                        WsStream::accept(stream, Duration::from_secs(5)).unwrap(),
                    )
                });
                let mut ws =
                    WsStream::connect(&format!("ws://{address}/wire"), Duration::from_secs(5))
                        .unwrap();
                let remote =
                    handshake_peer_with_cursors(&mut ws, "peer-a", "host", &config.psk, |_| {
                        (0, 0, 0)
                    })
                    .unwrap();
                assert_eq!(
                    (remote.remote_last_msg_seq, remote.remote_last_rcpt_seq),
                    (0, 0)
                );
                ws.send_json(&frame).unwrap();
                ws.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
                assert!(matches!(
                    ws.recv_json::<PeerFrame>().unwrap(),
                    PeerFrame::SyncBatch { .. }
                ));
                if expect_error {
                    assert!(matches!(ws.recv_json::<PeerFrame>(), Err(WsError::Closed)));
                } else {
                    // Confirm the second link committed before dropping the connection.
                    let deadline = Instant::now() + Duration::from_secs(5);
                    while lock(&inner.peer_sync_cursors)["peer-a"].1 != 1 {
                        assert!(
                            Instant::now() < deadline,
                            "receipt catch-up did not complete"
                        );
                        std::thread::sleep(Duration::from_millis(10));
                    }
                    ws.close().unwrap();
                }
                assert_eq!(receiver.join().unwrap().is_err(), expect_error);
            });
            assert!(lock(&inner.peers).is_empty());
        }
        assert_eq!(lock(&inner.peer_sync_cursors)["peer-a"], (1, 1, 0));
        assert_eq!(
            inner.store.list_wire_receipts(&message.id).unwrap(),
            [receipt]
        );
    }

    #[test]
    fn oversized_tree_relay_never_admits_pending_before_same_batch_ack() {
        let upstream = rig();
        let downstream = rig();
        downstream.inner.shutdown.store(true, Ordering::SeqCst);
        let events = subscribe_all(&downstream);
        let (message, pending) = tree_delivery(&upstream.source, DeliveryStatus::Pending, 1);
        let mut acked = pending.clone();
        acked.status = DeliveryStatus::Acked;
        acked.acked_at = Some(acked.updated_at.clone());
        for rig in [&upstream, &downstream] {
            rig.inner
                .store
                .import_wire_batch(std::slice::from_ref(&message), &[])
                .unwrap();
        }

        let mut incoming = vec![pending.clone()];
        for at in [10, 20, 30] {
            let (other, mut prior) = tree_delivery(&upstream.source, DeliveryStatus::Pending, at);
            // The longer stored name wins the equal-rank lexical merge with "z".
            prior.recipient_name = "a".repeat(3 * 1024 * 1024);
            upstream
                .inner
                .store
                .import_wire_batch(std::slice::from_ref(&other), std::slice::from_ref(&prior))
                .unwrap();
            downstream
                .inner
                .store
                .import_wire_batch(std::slice::from_ref(&other), &[])
                .unwrap();
            prior.recipient_name = "z".into();
            prior.attempts = 1;
            incoming.push(prior.clone());
            prior.status = DeliveryStatus::Acked;
            prior.acked_at = Some(prior.updated_at.clone());
            incoming.push(prior);
        }
        incoming.push(acked.clone());
        let input = PeerFrame::SyncBatch {
            registry_events: vec![],
            messages: vec![],
            receipts: incoming,
            direct_delivery_proofs: Some(Vec::new()),
        };
        assert!(serde_json::to_vec(&input).unwrap().len() < 4096);
        upstream
            .inner
            .process_incoming_peer_frame(upstream.sender, input)
            .unwrap();

        let journal: Vec<_> = upstream
            .inner
            .store
            .wire_receipts_after(3)
            .unwrap()
            .into_iter()
            .map(|(_, receipt)| receipt)
            .collect();
        assert_eq!(journal.len(), 8);
        assert_eq!(journal.first(), Some(&pending));
        assert_eq!(journal.last(), Some(&acked));
        assert!(
            journal
                .iter()
                .map(|receipt| receipt.recipient_name.len())
                .sum::<usize>()
                > MAX_FRAME_PAYLOAD
        );
        for frame in upstream.observed.try_iter() {
            assert!(serde_json::to_vec(&frame).unwrap().len() <= MAX_FRAME_PAYLOAD);
            downstream
                .inner
                .process_incoming_peer_frame(downstream.sender, frame)
                .unwrap();
            assert!(
                !lock(&downstream.inner.pending_by_recipient)
                    .values()
                    .any(|mail| mail.contains_key(&message.id)),
                "admitted the ordinary recipient before its same-batch acknowledgment"
            );
        }
        assert!(!lock(&downstream.inner.peer_sync_cursors).contains_key("peer-a"));
        assert_eq!(
            downstream
                .inner
                .store
                .list_wire_receipts(&message.id)
                .unwrap(),
            std::slice::from_ref(&acked)
        );
        assert_eq!(
            events
                .try_iter()
                .filter_map(|event| match event {
                    LocalEvent::Receipt { receipt } if receipt.message_id == message.id => {
                        Some(receipt)
                    }
                    _ => None,
                })
                .collect::<Vec<_>>(),
            [acked]
        );
    }

    #[test]
    fn peer_catchup_does_not_admit_a_tree_receipt_acked_in_the_next_chunk() {
        let upstream = rig();
        let downstream = rig();
        let (message, pending) = tree_delivery(&upstream.source, DeliveryStatus::Pending, 10);
        let mut acked = pending.clone();
        acked.status = DeliveryStatus::Acked;
        acked.acked_at = Some(acked.updated_at.clone());
        let mut legacy_args = send_args("legacy", "legacy delivery", 20);
        legacy_args.to = WireAddress::AgentName("legacy-recipient".into());
        let (legacy, mut legacy_receipts) = upstream.source.send_wire(legacy_args).unwrap();
        let legacy_pending = legacy_receipts.pop().unwrap();
        let mut legacy_delivered = legacy_pending.clone();
        legacy_delivered.status = DeliveryStatus::Delivered;
        let mut legacy_acked = legacy_delivered.clone();
        legacy_acked.status = DeliveryStatus::Acked;
        legacy_acked.acked_at = Some(legacy_acked.updated_at.clone());
        for rig in [&upstream, &downstream] {
            rig.inner
                .store
                .import_wire_batch(
                    &[message.clone(), legacy.clone()],
                    std::slice::from_ref(&legacy_pending),
                )
                .unwrap();
        }
        lock(&downstream.inner.peer_sync_cursors).insert("peer-a".into(), (2, 1, 0));
        let (tx, _incoming) = mpsc::channel();
        let sender = downstream.inner.register_peer("peer-a".into(), tx, 1);

        let (response, _) = downstream
            .inner
            .handle_local_request(LocalRequest::register(
                &pending.recipient_name,
                VendorRoute::Webhook {
                    socket_path: downstream._tmp.path().join("hook.sock"),
                },
                false,
            ));
        assert!(matches!(response, LocalResponse::RouteRegistered));
        let (tx, events) = mpsc::sync_channel(MAX_SUBSCRIBER_BUFFER);
        lock(&downstream.inner.subscribers).push(Subscriber {
            started_at: Instant::now(),
            recipient: Some(pending.recipient_name.clone()),
            correlation_id: None,
            tx,
        });
        // Detect a dispatch attempt without starting a worker or opening a socket.
        downstream
            .inner
            .fail_next_worker_spawn
            .store(true, Ordering::SeqCst);

        let mut journal = vec![legacy_delivered];
        for index in 0..MAX_SYNC_BATCH_ITEMS - 2 {
            let mut other = acked.clone();
            other.recipient_id =
                fl_core::iri::Iri::parse(&format!("urn:agent:filler-{index}")).unwrap();
            other.recipient_name = format!("filler-{index}");
            journal.push(other);
        }
        journal.extend([pending, acked.clone(), legacy_acked]);
        upstream
            .inner
            .store
            .import_wire_batch(&[], &journal)
            .unwrap();
        let raw_receipts = || {
            upstream
                .inner
                .store
                .wire_receipts_after(1)
                .unwrap()
                .into_iter()
                .map(|(_, receipt)| receipt)
                .collect::<Vec<_>>()
        };
        assert_eq!(raw_receipts(), journal);

        let (peer, catchup, live) = upstream
            .inner
            .register_peer_with_catchup(
                crate::peer::PeerHandshakeOutcome {
                    remote_node_id: "downstream".into(),
                    remote_host: "host".into(),
                    remote_last_msg_seq: 2,
                    remote_last_rcpt_seq: 1,
                    remote_last_agent_seq: 0,
                },
                0,
            )
            .unwrap();
        let [first, second]: [PeerFrame; 2] = catchup.try_into().unwrap();
        let consume = |frame: PeerFrame| {
            downstream
                .inner
                .process_incoming_peer_frame(sender, frame)
                .unwrap();
        };
        consume(first.clone());
        assert!(
            downstream
                .inner
                .fail_next_worker_spawn
                .load(Ordering::SeqCst),
            "catch-up tried to dispatch historical Pending from the first chunk"
        );
        assert!(matches!(events.try_iter().collect::<Vec<_>>().as_slice(), [
                LocalEvent::Message { message: received },
                LocalEvent::Receipt { receipt },
            ] if received == &message && receipt == &acked));
        assert_eq!(
            lock(&downstream.inner.peer_sync_cursors)["peer-a"],
            (2, 1 + MAX_SYNC_BATCH_ITEMS as u64, 0)
        );
        consume(second.clone());
        assert!(events.try_recv().is_err());
        assert_eq!(
            lock(&downstream.inner.peer_sync_cursors)["peer-a"],
            (2, 1 + journal.len() as u64, 0)
        );
        assert_eq!(raw_receipts(), journal);
        journal[MAX_SYNC_BATCH_ITEMS - 1] = acked.clone();
        for (frame, expected) in [first, second]
            .into_iter()
            .zip(journal.chunks(MAX_SYNC_BATCH_ITEMS))
        {
            assert_eq!(
                frame,
                PeerFrame::SyncBatch {
                    registry_events: vec![],
                    messages: vec![],
                    receipts: expected.to_vec(),
                    direct_delivery_proofs: Some(Vec::new()),
                }
            );
        }

        acked.attempts += 1;
        upstream
            .inner
            .process_incoming_peer_frame(
                upstream.sender,
                PeerFrame::ReceiptUpdate {
                    receipt: acked.clone(),
                },
            )
            .unwrap();
        consume(live.try_recv().unwrap());
        assert!(
            matches!(events.try_recv().unwrap(), LocalEvent::Receipt { receipt } if receipt == acked)
        );
        assert_eq!(
            lock(&downstream.inner.peer_sync_cursors)["peer-a"],
            (2, 1 + journal.len() as u64, 0)
        );
        assert_eq!(
            downstream
                .inner
                .store
                .get_wire_message(&message.id)
                .unwrap(),
            Some(message)
        );
        upstream.inner.unregister_peer(peer);
    }

    #[test]
    fn a_tree_receipt_cannot_be_attached_to_a_different_publish() {
        let rig = rig();
        let (tree, receipt) = tree_delivery(&rig.source, DeliveryStatus::Delivered, 10);
        rig.inner
            .store
            .import_wire_batch(std::slice::from_ref(&tree), &[])
            .unwrap();
        let (other_tree, _) = tree_delivery(&rig.source, DeliveryStatus::Delivered, 11);
        let (legacy, _) = rig
            .source
            .send_wire(send_args("legacy", "legacy publish", 12))
            .unwrap();
        for envelope in [other_tree, legacy] {
            rig.inner
                .process_incoming_peer_frame(
                    rig.sender,
                    PeerFrame::Publish {
                        message: envelope.clone(),
                        receipts: vec![receipt.clone()],
                        direct_delivery_proof: None,
                    },
                )
                .unwrap();
            assert_eq!(published_ids(&rig.observed), [envelope.id]);
            assert!(
                rig.inner
                    .store
                    .list_wire_receipts(&tree.id)
                    .unwrap()
                    .is_empty()
            );
        }
        let warnings = take_warnings();
        assert_eq!(warnings.len(), 2);
        assert!(
            warnings
                .iter()
                .all(|warning| warning.contains("publish envelope"))
        );
        rig.inner
            .process_incoming_peer_frame(
                rig.sender,
                PeerFrame::Publish {
                    message: tree,
                    receipts: vec![receipt.clone()],
                    direct_delivery_proof: None,
                },
            )
            .unwrap();
        assert_eq!(
            rig.observed.try_iter().collect::<Vec<_>>(),
            [PeerFrame::ReceiptUpdate { receipt }]
        );
    }

    #[test]
    fn peer_catchup_projects_receipts_without_a_second_message_read() {
        let (tmp, inner) = fault_rig();
        let source = RedbStore::open(&tmp.path().join("origin.redb")).unwrap();
        let (message, pending) = tree_delivery(&source, DeliveryStatus::Pending, 10);
        let mut acked = pending.clone();
        acked.status = DeliveryStatus::Acked;
        acked.acked_at = Some(acked.updated_at.clone());
        inner
            .store
            .inner
            .import_wire_batch(&[message], &[pending.clone(), acked.clone()])
            .unwrap();
        assert_eq!(
            inner.store.wire_receipts_after(0).unwrap(),
            [(1, pending), (2, acked.clone())]
        );
        lock(&inner.store.gets).push_back(Fault::Error);

        let (peer, catchup, _) = inner
            .register_peer_with_catchup(
                crate::peer::PeerHandshakeOutcome {
                    remote_node_id: "joining".into(),
                    remote_host: "host".into(),
                    remote_last_msg_seq: 1,
                    remote_last_rcpt_seq: 0,
                    remote_last_agent_seq: 0,
                },
                0,
            )
            .unwrap();
        inner.unregister_peer(peer);
        assert_eq!(
            catchup,
            [PeerFrame::SyncBatch {
                registry_events: vec![],
                messages: vec![],
                receipts: vec![acked.clone(), acked],
                direct_delivery_proofs: Some(Vec::new()),
            }]
        );
        assert!(!lock(&inner.store.calls).contains(&"get"));
    }

    #[test]
    fn failed_peer_receipt_snapshot_aborts_before_live_registration() {
        let (_tmp, inner) = fault_rig();
        inner
            .store
            .fail_receipt_snapshot
            .store(true, Ordering::SeqCst);
        let result = inner.register_peer_with_catchup(
            crate::peer::PeerHandshakeOutcome {
                remote_node_id: "joining".into(),
                remote_host: "host".into(),
                remote_last_msg_seq: 0,
                remote_last_rcpt_seq: 0,
                remote_last_agent_seq: 0,
            },
            0,
        );
        assert!(matches!(result, Err(StoreError::Backend(_))));
        assert!(lock(&inner.peers).is_empty());
    }

    #[test]
    fn peer_catchup_registers_before_a_delivery_can_cross_its_wire_snapshots() {
        let (tmp, inner) = fault_rig();
        let source = RedbStore::open(&tmp.path().join("origin.redb")).unwrap();
        let (message, receipt) = tree_delivery(&source, DeliveryStatus::Delivered, 10);
        let publish = PeerFrame::Publish {
            message: message.clone(),
            receipts: vec![receipt.clone()],
            direct_delivery_proof: None,
        };
        let (origin_tx, _origin_rx) = mpsc::channel();
        let origin = inner.register_peer("origin@host".into(), origin_tx, 0);
        let timeout = Duration::from_secs(5);

        let (snapshot_tx, snapshot_rx) = mpsc::channel();
        let (resume_tx, resume_rx) = mpsc::channel();
        *lock(&inner.store.after_message_snapshot) = Some(Box::new(move || {
            snapshot_tx.send(()).unwrap();
            resume_rx.recv_timeout(timeout).unwrap();
        }));
        let catchup = {
            let inner = inner.clone();
            std::thread::spawn(move || {
                inner.register_peer_with_catchup(
                    crate::peer::PeerHandshakeOutcome {
                        remote_node_id: "joining".into(),
                        remote_host: "host".into(),
                        remote_last_msg_seq: 0,
                        remote_last_rcpt_seq: 0,
                        remote_last_agent_seq: 0,
                    },
                    0,
                )
            })
        };
        snapshot_rx.recv_timeout(timeout).unwrap();
        assert!(inner.enqueue_gate.try_lock().is_err());
        let delivery = {
            let inner = inner.clone();
            let publish = publish.clone();
            std::thread::spawn(move || inner.process_incoming_peer_frame(origin, publish).unwrap())
        };
        resume_tx.send(()).unwrap();
        let (peer, catchup, received) = catchup.join().unwrap().unwrap();
        delivery.join().unwrap();
        assert_eq!(
            catchup
                .into_iter()
                .chain(received.try_iter())
                .collect::<Vec<_>>(),
            [
                PeerFrame::SyncBatch {
                    registry_events: vec![],
                    messages: vec![],
                    receipts: vec![],
                    direct_delivery_proofs: Some(Vec::new()),
                },
                PeerFrame::Publish {
                    message,
                    receipts: vec![],
                    direct_delivery_proof: None,
                },
                PeerFrame::ReceiptUpdate { receipt },
            ]
        );
        inner.unregister_peer(peer);
    }

    #[test]
    fn peer_catchup_gets_a_worker_receipt_exactly_once() {
        let (_tmp, inner) = fault_rig();
        let timeout = Duration::from_secs(5);
        let (committed_tx, committed_rx) = mpsc::channel();
        let (resume_tx, resume_rx) = mpsc::channel();
        *lock(&inner.store.after_receipt_write) = Some(Box::new(move || {
            committed_tx.send(()).unwrap();
            resume_rx.recv_timeout(timeout).unwrap();
        }));
        let worker = {
            let inner = inner.clone();
            std::thread::spawn(move || with_transport(Ok(()), || run_fault_job(&inner, "held")))
        };
        committed_rx.recv_timeout(timeout).unwrap();

        let join_peer = || {
            inner.register_peer_with_catchup(
                crate::peer::PeerHandshakeOutcome {
                    remote_node_id: "joining".into(),
                    remote_host: "host".into(),
                    remote_last_msg_seq: 0,
                    remote_last_rcpt_seq: 0,
                    remote_last_agent_seq: 0,
                },
                0,
            )
        };
        let registration = if inner.enqueue_gate.try_lock().is_ok() {
            // An unguarded write lets the peer see the committed receipt before
            // its live relay has been queued. Force that ordering as a control.
            let joined = join_peer();
            resume_tx.send(()).unwrap();
            joined
        } else {
            resume_tx.send(()).unwrap();
            join_peer()
        };
        let (peer, catchup, live) = registration.expect("register peer with catch-up");
        worker.join().unwrap();
        let received: Vec<_> = catchup
            .into_iter()
            .chain(live.try_iter())
            .flat_map(|frame| match frame {
                PeerFrame::SyncBatch { receipts, .. } => receipts,
                PeerFrame::ReceiptUpdate { receipt } => vec![receipt],
                _ => Vec::new(),
            })
            .collect();
        let journal: Vec<_> = inner
            .store
            .wire_receipts_after(0)
            .unwrap()
            .into_iter()
            .map(|(_, receipt)| receipt)
            .collect();
        assert_eq!(journal.len(), 2);
        assert_eq!(journal[1].status, DeliveryStatus::Acked);
        assert_eq!(received, journal);
        inner.unregister_peer(peer);
    }

    #[test]
    fn a_valid_publish_with_a_rejected_receipt_is_still_announced_once() {
        let rig = rig();
        let events = subscribe_all(&rig);
        let (m, _) = rig
            .source
            .send_wire(send_args("x", "valid body", 10))
            .unwrap();
        let (other, other_receipts) = rig
            .source
            .send_wire(send_args("y", "other body", 11))
            .unwrap();
        // A receipt for a message the destination has never seen: the store refuses it.
        let stray = other_receipts[0].clone();
        assert_eq!(stray.message_id, other.id);
        let publish = PeerFrame::Publish {
            message: m.clone(),
            receipts: vec![stray],
            direct_delivery_proof: None,
        };

        rig.inner
            .process_incoming_peer_frame(rig.sender, publish.clone())
            .unwrap();

        assert_eq!(rig.inner.store.get_wire_message(&m.id).unwrap().unwrap(), m);
        assert_eq!(published_ids(&rig.observed), vec![m.id.clone()]);
        assert_eq!(message_events(&events), 1);
        let warnings = take_warnings();
        assert_eq!(warnings.len(), 1, "{warnings:?}");
        assert!(
            warnings[0].contains("receipt for") && warnings[0].contains(other.id.as_str()),
            "{warnings:?}"
        );

        // The same publish arriving again is known: it is not announced or forwarded twice.
        rig.inner
            .process_incoming_peer_frame(rig.sender, publish)
            .unwrap();
        assert!(published_ids(&rig.observed).is_empty());
        assert_eq!(message_events(&events), 0);
    }

    #[test]
    fn a_warning_escapes_peer_controlled_text_and_caps_what_it_lists() {
        use fl_core::ferrowire::{WireImportRejectReason, WireImportRejection};
        let evil_peer = "node\u{1b}[31m@host\nforged: line";
        let id = |text: String| MessageId(fl_core::iri::Iri::parse(&text).unwrap());
        let long_id = id(format!("urn:m:{}", "z".repeat(500)));
        let rejected: Vec<WireImportRejection> = (0..25)
            .map(|i| WireImportRejection {
                message_id: if i == 0 {
                    long_id.clone()
                } else {
                    id(format!("urn:m:msg-{i}\u{1b}[2J"))
                },
                is_receipt: i % 2 == 1,
                reason: WireImportRejectReason::InvalidMessage,
                detail: "SECRET body text".into(),
            })
            .collect();
        let report = WireImportReport {
            imported_messages: 3,
            imported_receipts: 4,
            rejected,
            ..Default::default()
        };

        let line = import_warning(evil_peer, "SyncBatch", &Ok(report)).unwrap();

        assert!(!line.chars().any(char::is_control), "{line:?}");
        assert!(line.contains("\\u{1b}") && line.contains("\\n"), "{line}");
        assert!(line.contains("skipped 25 item(s)"), "{line}");
        assert!(line.contains("and 15 more"), "{line}");
        assert!(line.contains("msg-9") && !line.contains("msg-10"), "{line}");
        assert!(!line.contains(&"z".repeat(100)), "{line}");
        assert!(line.contains('\u{2026}'), "{line}");
        assert!(!line.contains("SECRET"), "{line}");
        // The whole line stays bounded however long the peer-supplied text was.
        assert!(line.chars().count() < 1500, "{}", line.chars().count());
    }

    #[test]
    fn two_daemons_sync_over_websocket_push_to_webhook_and_propagate_ack_and_reply() {
        let tmp = TempDir::new().unwrap();
        let store_a = Arc::new(RedbStore::open(&tmp.path().join("a.redb")).unwrap());
        let store_b = Arc::new(RedbStore::open(&tmp.path().join("b.redb")).unwrap());

        // Model the default CLI admission while no daemon is running. The first
        // catch-up must carry proof so the peer can reach its external route.
        let (boot_msg, _) = store_a
            .send_wire_awaiting_daemon(SendWireArgs {
                id: None,
                sender_id: None,
                sender_name: "synthetic-sender".into(),
                sender_host: Some("node-a".into()),
                to: WireAddress::AgentName("synthetic-recipient".into()),
                kind: MessageKind::Mail,
                urgency: MessageUrgency::Normal,
                durable: true,
                subject: "catchup".into(),
                body: "sent before peer connected".into(),
                reply_to: None,
                thread_id: None,
                deadline_at: None,
                at: now_at(),
            })
            .unwrap();

        assert!(
            store_a.list_wire_delivery_admissions().unwrap()[0]
                .hosted
                .as_ref()
                .unwrap()
                .allow_external
        );

        let sock_a = tmp.path().join("wire-a.sock");
        let daemon_a = spawn_daemon(
            Arc::clone(&store_a),
            DaemonConfig {
                node_id: "node-a".into(),
                host: "host-a".into(),
                socket_path: sock_a.clone(),
                routes_path: Some(tmp.path().join("routes-a.json")),
                home_override: Some(tmp.path().to_path_buf()),
                listen_addr: Some("127.0.0.1:0".into()),
                peers: vec![],
                psk: b"top-secret-psk".to_vec(),
            },
        )
        .unwrap();
        let addr_a = daemon_a.listen_addr().unwrap().to_string();

        // Set up a webhook Unix listener for Kayla on host B to verify push delivery + auto-Ack propagation
        let webhook_sock = tmp.path().join("kayla-webhook.sock");
        let webhook_listener = crate::test_isolation::bind_unix_fixture(&webhook_sock).unwrap();
        webhook_listener.set_nonblocking(true).unwrap();
        let accept_webhook = || {
            let limit = Instant::now() + Duration::from_secs(5);
            loop {
                match webhook_listener.accept() {
                    Ok((stream, _)) => break stream,
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                        assert!(Instant::now() < limit, "no delivery to fixture webhook");
                        std::thread::sleep(Duration::from_millis(10));
                    }
                    Err(error) => panic!("fixture webhook failed: {error}"),
                }
            }
        };
        let routes_b = tmp.path().join("routes-b.json");
        let mut routes = RouteTable::load(Some(&routes_b));
        routes.upsert_explicit(
            "synthetic-recipient",
            VendorRoute::Webhook {
                socket_path: webhook_sock,
            },
            now_at(),
        );
        routes.save(Some(&routes_b)).unwrap();

        let sock_b = tmp.path().join("wire-b.sock");
        let _daemon_b = spawn_daemon(
            Arc::clone(&store_b),
            DaemonConfig {
                node_id: "node-b".into(),
                host: "host-b".into(),
                socket_path: sock_b.clone(),
                routes_path: Some(routes_b),
                home_override: Some(tmp.path().to_path_buf()),
                listen_addr: None,
                peers: vec![format!("ws://{addr_a}/wire")],
                psk: b"top-secret-psk".to_vec(),
            },
        )
        .unwrap();

        // Wait for initial SyncBatch to reach store_b
        let deadline = Instant::now() + Duration::from_secs(3);
        while store_b.get_wire_message(&boot_msg.id).unwrap().is_none() {
            assert!(Instant::now() < deadline, "timed out waiting for SyncBatch");
            std::thread::sleep(Duration::from_millis(20));
        }

        // Accept the pushed boot_msg on Kayla's webhook socket
        let wh_stream = accept_webhook();
        let mut wh_line = String::new();
        BufReader::new(wh_stream).read_line(&mut wh_line).unwrap();
        let pushed: WireMessage = serde_json::from_str(&wh_line).unwrap();
        assert_eq!(pushed.id, boot_msg.id);

        // Verify Acked receipt propagated back to store_a over WebSocket!
        let deadline = Instant::now() + Duration::from_secs(3);
        loop {
            let rcpts = store_a.list_wire_receipts(&boot_msg.id).unwrap();
            if rcpts[0].status == DeliveryStatus::Acked {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "timed out waiting for Acked receipt propagation to store_a"
            );
            std::thread::sleep(Duration::from_millis(20));
        }

        // Now test live Ask -> Subscribe -> Reply across the two daemons
        let mut client_a = LocalClient::connect(&sock_a, Duration::from_secs(1)).unwrap();
        let LocalResponse::Sent {
            message: ask_msg, ..
        } = client_a
            .request(&LocalRequest::Send {
                args: SendWireArgs {
                    id: None,
                    sender_id: None,
                    sender_name: "synthetic-sender".into(),
                    sender_host: None,
                    to: WireAddress::AgentName("synthetic-recipient".into()),
                    kind: MessageKind::Ask,
                    urgency: MessageUrgency::Urgent,
                    durable: false,
                    subject: "status?".into(),
                    body: "need status".into(),
                    reply_to: None,
                    thread_id: None,
                    deadline_at: None,
                    at: At::from_unix_millis(50),
                },
            })
            .unwrap()
        else {
            panic!("expected Sent");
        };

        // Drain webhook push for ask_msg
        let _ = accept_webhook();

        // Subscribe on daemon A for replies correlated to ask_msg.id
        let mut sub_a = LocalClient::connect(&sock_a, Duration::from_secs(1)).unwrap();
        sub_a
            .subscribe(Some("synthetic-sender".into()), Some(ask_msg.id.clone()))
            .unwrap();

        // Wait until ask_msg is present on daemon B, then send Reply on daemon B
        let deadline = Instant::now() + Duration::from_secs(3);
        while store_b.get_wire_message(&ask_msg.id).unwrap().is_none() {
            assert!(Instant::now() < deadline, "timed out waiting for ask_msg");
            std::thread::sleep(Duration::from_millis(10));
        }

        let mut reply_client_b = LocalClient::connect(&sock_b, Duration::from_secs(1)).unwrap();
        reply_client_b
            .request(&LocalRequest::Send {
                args: SendWireArgs {
                    id: None,
                    sender_id: None,
                    sender_name: "synthetic-recipient".into(),
                    sender_host: None,
                    to: WireAddress::AgentName("synthetic-sender".into()),
                    kind: MessageKind::Reply,
                    urgency: MessageUrgency::Normal,
                    durable: false,
                    subject: "Re: status?".into(),
                    body: "all green".into(),
                    reply_to: Some(ask_msg.id.clone()),
                    thread_id: None,
                    deadline_at: None,
                    at: At::from_unix_millis(60),
                },
            })
            .unwrap();

        let ev = sub_a
            .wait_for_event(Duration::from_secs(3))
            .unwrap()
            .expect("expected reply event on subscriber");
        match ev {
            LocalEvent::Message { message } => {
                assert_eq!(message.kind, MessageKind::Reply);
                assert_eq!(message.correlation_id, Some(ask_msg.id));
                assert_eq!(message.body, "all green");
            }
            other => panic!("unexpected event: {other:?}"),
        }
    }

    fn test_config(tmp: &Path, name: &str) -> DaemonConfig {
        DaemonConfig {
            node_id: name.into(),
            host: format!("host-{name}"),
            socket_path: tmp.join(format!("{name}.sock")),
            routes_path: Some(tmp.join(format!("routes-{name}.json"))),
            home_override: Some(tmp.to_path_buf()),
            listen_addr: None,
            peers: vec![],
            psk: b"audit-psk".to_vec(),
        }
    }

    pub(super) fn mail(to: &str, subject: &str) -> SendWireArgs {
        SendWireArgs {
            id: None,
            sender_id: None,
            sender_name: "synthetic-sender".into(),
            sender_host: None,
            to: WireAddress::AgentName(to.into()),
            kind: MessageKind::Mail,
            urgency: MessageUrgency::Normal,
            durable: true,
            subject: subject.into(),
            body: "body".into(),
            reply_to: None,
            thread_id: None,
            deadline_at: None,
            at: At::from_unix_millis(10),
        }
    }

    /// A dispatch runs route discovery on a working copy; routes it prunes (a derived Claude
    /// session name, a dead pid) must leave the live table, `Status` and the saved file too.
    #[test]
    fn a_route_pruned_during_dispatch_leaves_status_and_the_saved_file() {
        let tmp = TempDir::new().unwrap();
        let sessions = tmp.path().join(".claude").join("sessions");
        fs::create_dir_all(&sessions).unwrap();
        fs::write(
            sessions.join("4242.json"),
            r#"{"sessionId":"s-derived","name":"lmcfarlin-e6","nameSource":"derived"}"#,
        )
        .unwrap();
        let store = Arc::new(RedbStore::open(&tmp.path().join("s.redb")).unwrap());
        let cfg = test_config(tmp.path(), "prune");
        let sock = cfg.socket_path.clone();
        let routes_file = cfg.routes_path.clone().unwrap();
        let _daemon = spawn_daemon(Arc::clone(&store), cfg).unwrap();
        let request = |req: LocalRequest| {
            LocalClient::connect(&sock, Duration::from_secs(5))
                .unwrap()
                .request(&req)
                .unwrap()
        };
        let status_personas = || match request(LocalRequest::Status {
            include_codex_queues: false,
        }) {
            LocalResponse::Status(st) => {
                st.routes.into_iter().map(|r| r.persona).collect::<Vec<_>>()
            }
            other => panic!("unexpected response: {other:?}"),
        };
        request(LocalRequest::register(
            "lmcfarlin-e6",
            VendorRoute::Claude {
                pid: 4242,
                session_id: "s-derived".into(),
                socket_path: tmp.path().join("claude.sock"),
                key_path: None,
            },
            false,
        ));
        assert_eq!(status_personas(), vec!["lmcfarlin-e6"]);

        // Any send runs a dispatch. With a home override every dispatch discovers (in production
        // the first one does, then one per `ROUTE_REDISCOVERY_INTERVAL`); that discovery prunes
        // the derived route.
        request(LocalRequest::Send {
            args: mail("synthetic-recipient", "prune"),
        });
        let deadline = Instant::now() + Duration::from_secs(3);
        while !status_personas().is_empty() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(
            status_personas().is_empty(),
            "the pruned route must not linger in Status"
        );
        // The next RegisterRoute saves the live table; the pruned route must not come back.
        request(LocalRequest::register(
            "other",
            VendorRoute::Codex {
                thread_id: "t".into(),
                cwd: None,
            },
            false,
        ));
        let saved = fs::read_to_string(&routes_file).unwrap();
        assert!(saved.contains("other"), "{saved}");
        assert!(!saved.contains("lmcfarlin-e6"), "{saved}");
    }

    /// Audit D-1: the dispatch ran vendor CLIs while holding the route-table lock, so one slow
    /// vendor delivery froze `Status` and `RegisterRoute` for as long as it ran. Hold the fake
    /// vendor binary open behind a filesystem gate and verify `Send`, `Status`, `RegisterRoute`,
    /// and delivery to another recipient all complete while the gate remains closed.
    #[test]
    fn status_and_route_registration_do_not_wait_behind_a_slow_vendor_delivery() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = TempDir::new().unwrap();
        let slow = tmp.path().join("slow-vendor.sh");
        let started_file = tmp.path().join("started");
        let gate_file = tmp.path().join("gate");
        let done_file = tmp.path().join("done");
        fs::write(
            &slow,
            format!(
                "#!/bin/sh\nprintf started > '{}'\nwhile [ ! -e '{}' ]; do sleep 0.01; done\nprintf done > '{}'\n",
                started_file.display(),
                gate_file.display(),
                done_file.display()
            ),
        )
        .unwrap();
        fs::set_permissions(&slow, fs::Permissions::from_mode(0o755)).unwrap();
        let _slow_fixture = crate::test_isolation::register_executable(&slow).unwrap();
        let listener = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
        let _endpoint_fixture = crate::test_isolation::register_tcp_listener(&listener).unwrap();

        let store = Arc::new(RedbStore::open(&tmp.path().join("s.redb")).unwrap());
        let (_, fixture) = store
            .send_wire(mail("guard-fixture", "initialize exact guard"))
            .unwrap();
        assert_eq!(
            store.arm_wire_queue_guard(&fixture[0], true).unwrap(),
            fl_core::ferrowire::WireQueueGuardArm::Armed,
        );
        assert!(
            store
                .clear_wire_queue_guard_after_no_spawn(&fixture[0])
                .unwrap()
        );
        let cfg = test_config(tmp.path(), "slow");
        let sock = cfg.socket_path.clone();
        let _daemon = spawn_daemon(Arc::clone(&store), cfg).unwrap();

        let mut reg = LocalClient::connect(&sock, Duration::from_secs(5)).unwrap();
        reg.request(&LocalRequest::register(
            "synthetic-recipient",
            VendorRoute::Agy {
                conversation_id: "t1".into(),
                ls_address: Some(listener.local_addr().unwrap().to_string()),
                csrf_token: Some("fixture-token".into()),
                agentapi_exe: Some(slow.clone()),
                ls_pid: None,
            },
            true,
        ))
        .unwrap();

        let send_sock = sock.clone();
        let (sent_tx, sent_rx) = mpsc::channel();
        let sender = std::thread::spawn(move || {
            let mut c = LocalClient::connect(&send_sock, Duration::from_secs(10)).unwrap();
            let result = c
                .request(&LocalRequest::Send {
                    args: mail("synthetic-recipient", "slow one"),
                })
                .map(|_| ());
            let _ = sent_tx.send(result);
        });
        let sent_promptly = sent_rx.recv_timeout(Duration::from_secs(10));
        assert!(
            matches!(sent_promptly, Ok(Ok(()))),
            "send waited for vendor delivery: {sent_promptly:?}"
        );
        assert!(
            !done_file.exists(),
            "vendor delivery finished before gate was released"
        );
        sender.join().unwrap();

        let deadline = Instant::now() + Duration::from_secs(10);
        while !started_file.exists() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(started_file.exists(), "slow delivery did not start");
        assert!(
            !done_file.exists(),
            "slow delivery finished while gate was still closed"
        );

        let mut probe = LocalClient::connect(&sock, Duration::from_secs(5)).unwrap();
        probe
            .request(&LocalRequest::Status {
                include_codex_queues: false,
            })
            .unwrap();
        let other_socket = tmp.path().join("other.sock");
        let other_listener = crate::test_isolation::bind_unix_fixture(&other_socket).unwrap();
        other_listener.set_nonblocking(true).unwrap();
        // The daemon serves one request per connection.
        let mut probe = LocalClient::connect(&sock, Duration::from_secs(5)).unwrap();
        probe
            .request(&LocalRequest::register(
                "other",
                VendorRoute::Webhook {
                    socket_path: other_socket,
                },
                false,
            ))
            .unwrap();
        let mut other = LocalClient::connect(&sock, Duration::from_secs(5)).unwrap();
        other
            .request(&LocalRequest::Send {
                args: mail("other", "fast one"),
            })
            .unwrap();
        let other_deadline = Instant::now() + Duration::from_secs(10);
        let mut delivered_other = false;
        while Instant::now() < other_deadline {
            if other_listener.accept().is_ok() {
                delivered_other = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(
            delivered_other,
            "other recipient did not receive while slow recipient was gate-held"
        );
        assert!(
            !done_file.exists(),
            "slow delivery finished before gate was released"
        );

        fs::write(&gate_file, "go").unwrap();
        let deadline = Instant::now() + Duration::from_secs(10);
        while !done_file.exists() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(done_file.exists(), "slow delivery did not finish");
    }

    #[test]
    fn a_recipients_blocked_delivery_preserves_fifo() {
        use std::os::unix::fs::PermissionsExt;
        let _lock = crate::dispatcher::CODEX_ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let tmp = TempDir::new().unwrap();
        let script = tmp.path().join("codex.sh");
        let log = tmp.path().join("log");
        let release = tmp.path().join("release");
        fs::write(&script, format!("#!/bin/sh\nprintf '%s\\n' \"$5\" >> '{}'\ncase \"$5\" in *first*) while [ ! -e '{}' ]; do sleep 0.02; done ;; esac\n", log.display(), release.display())).unwrap();
        fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
        let _script_fixture = crate::test_isolation::register_executable(&script).unwrap();
        let prev = std::env::var_os("FL_WIRE_CODEX_BIN");
        unsafe { std::env::set_var("FL_WIRE_CODEX_BIN", &script) };
        let store = Arc::new(RedbStore::open(&tmp.path().join("s.redb")).unwrap());
        let cfg = test_config(tmp.path(), "fifo");
        let sock = cfg.socket_path.clone();
        let _daemon = spawn_daemon(store, cfg).unwrap();
        LocalClient::connect(&sock, Duration::from_secs(2))
            .unwrap()
            .request(&LocalRequest::register(
                "synthetic-recipient",
                VendorRoute::Codex {
                    thread_id: "t".into(),
                    cwd: None,
                },
                false,
            ))
            .unwrap();
        for subject in ["first", "second"] {
            LocalClient::connect(&sock, Duration::from_secs(2))
                .unwrap()
                .request(&LocalRequest::Send {
                    args: mail("synthetic-recipient", subject),
                })
                .unwrap();
        }
        let deadline = Instant::now() + Duration::from_secs(5);
        while !fs::read_to_string(&log)
            .unwrap_or_default()
            .contains("first")
            && Instant::now() < deadline
        {
            std::thread::sleep(Duration::from_millis(10));
        }
        let before_release = fs::read_to_string(&log).unwrap_or_default();
        fs::write(&release, "go").unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        while !fs::read_to_string(&log)
            .unwrap_or_default()
            .contains("second")
            && Instant::now() < deadline
        {
            std::thread::sleep(Duration::from_millis(10));
        }
        let after_release = fs::read_to_string(&log).unwrap_or_default();
        unsafe {
            match prev {
                Some(v) => std::env::set_var("FL_WIRE_CODEX_BIN", v),
                None => std::env::remove_var("FL_WIRE_CODEX_BIN"),
            }
        }
        assert!(
            before_release.contains("first"),
            "first delivery never began: {before_release}"
        );
        assert!(
            !before_release.contains("second"),
            "second delivery overtook the first: {before_release}"
        );
        assert!(
            after_release.contains("second"),
            "second delivery never began: {after_release}"
        );
        assert!(after_release.find("first") < after_release.find("second"));
    }

    #[test]
    fn a_broadcast_delivers_to_other_recipients_while_one_is_blocked() {
        use fl_core::agent::{AgentRole, RegisterAgentArgs};
        use std::os::unix::fs::PermissionsExt;
        let _lock = crate::dispatcher::CODEX_ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let tmp = TempDir::new().unwrap();
        let script = tmp.path().join("codex.sh");
        let started = tmp.path().join("started");
        let release = tmp.path().join("release");
        let done = tmp.path().join("done");
        fs::write(
            &script,
            format!(
                "#!/bin/sh\ntouch '{}'\nwhile [ ! -e '{}' ]; do sleep 0.02; done\ntouch '{}'\n",
                started.display(),
                release.display(),
                done.display()
            ),
        )
        .unwrap();
        fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
        let _script_fixture = crate::test_isolation::register_executable(&script).unwrap();
        let prev = std::env::var_os("FL_WIRE_CODEX_BIN");
        unsafe { std::env::set_var("FL_WIRE_CODEX_BIN", &script) };
        let store = Arc::new(RedbStore::open(&tmp.path().join("s.redb")).unwrap());
        for name in ["slow", "fast"] {
            store
                .register_agent(RegisterAgentArgs {
                    display_name: name.into(),
                    email: None,
                    project: "test".into(),
                    role: AgentRole::Assistant,
                    extra_areas: vec![],
                    create_area: true,
                    replace: false,
                    at: At::from_unix_millis(1),
                    by: "owner".into(),
                })
                .unwrap();
        }
        let cfg = test_config(tmp.path(), "group");
        let sock = cfg.socket_path.clone();
        let _daemon = spawn_daemon(Arc::clone(&store), cfg).unwrap();
        let fast_socket = tmp.path().join("fast.sock");
        let listener = crate::test_isolation::bind_unix_fixture(&fast_socket).unwrap();
        listener.set_nonblocking(true).unwrap();
        for (persona, route) in [
            (
                "slow",
                VendorRoute::Codex {
                    thread_id: "t".into(),
                    cwd: None,
                },
            ),
            (
                "fast",
                VendorRoute::Webhook {
                    socket_path: fast_socket,
                },
            ),
        ] {
            LocalClient::connect(&sock, Duration::from_secs(2))
                .unwrap()
                .request(&LocalRequest::register(persona, route, false))
                .unwrap();
        }
        let mut args = mail("slow", "broadcast");
        args.to = WireAddress::All;
        LocalClient::connect(&sock, Duration::from_secs(2))
            .unwrap()
            .request(&LocalRequest::Send { args })
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(3);
        let mut fast_received = false;
        while Instant::now() < deadline {
            fast_received |= listener.accept().is_ok();
            if fast_received && started.exists() {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        let slow_started = started.exists();
        fs::write(&release, "go").unwrap();
        let deadline = Instant::now() + Duration::from_secs(3);
        while !done.exists() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(10));
        }
        unsafe {
            match prev {
                Some(v) => std::env::set_var("FL_WIRE_CODEX_BIN", v),
                None => std::env::remove_var("FL_WIRE_CODEX_BIN"),
            }
        }
        assert!(slow_started, "slow recipient did not start");
        assert!(
            fast_received,
            "broadcast fast recipient waited for slow recipient"
        );
        assert!(done.exists(), "slow recipient did not finish");
    }

    #[test]
    fn oversize_request_line_is_refused_and_the_daemon_keeps_serving() {
        let tmp = TempDir::new().unwrap();
        let store = Arc::new(RedbStore::open(&tmp.path().join("s.redb")).unwrap());
        let cfg = test_config(tmp.path(), "big");
        let sock = cfg.socket_path.clone();
        let _daemon = spawn_daemon(store, cfg).unwrap();

        crate::test_isolation::ensure_socket(&sock).unwrap();
        let mut raw = UnixStream::connect(&sock).unwrap();
        raw.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let chunk = vec![b'a'; 64 * 1024];
        let mut sent = 0u64;
        // The daemon stops reading at the cap; writes after that may fail, which is fine.
        while sent < MAX_LOCAL_REQUEST_BYTES + 1024 * 1024 {
            if raw.write_all(&chunk).is_err() {
                break;
            }
            sent += chunk.len() as u64;
        }
        let mut resp = String::new();
        BufReader::new(&raw).read_line(&mut resp).unwrap();
        assert!(resp.contains("exceeds"), "{resp}");

        let mut ok = LocalClient::connect(&sock, Duration::from_secs(2)).unwrap();
        assert!(matches!(
            ok.request(&LocalRequest::Status {
                include_codex_queues: false,
            })
            .unwrap(),
            LocalResponse::Status(_)
        ));
    }

    #[test]
    fn malformed_and_unknown_requests_get_an_error_not_a_dead_daemon() {
        let tmp = TempDir::new().unwrap();
        let store = Arc::new(RedbStore::open(&tmp.path().join("s.redb")).unwrap());
        let cfg = test_config(tmp.path(), "bad");
        let sock = cfg.socket_path.clone();
        let _daemon = spawn_daemon(store, cfg).unwrap();
        for line in [
            "not json\n",
            "{}\n",
            "{\"op\":\"nope\"}\n",
            "{\"op\":\"send\"}\n",
        ] {
            crate::test_isolation::ensure_socket(&sock).unwrap();
            let mut raw = UnixStream::connect(&sock).unwrap();
            raw.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
            raw.write_all(line.as_bytes()).unwrap();
            let mut resp = String::new();
            BufReader::new(&raw).read_line(&mut resp).unwrap();
            assert!(resp.contains("invalid request JSON"), "{line:?} -> {resp}");
        }
        // A client that connects and hangs up sends nothing; the daemon must shrug it off.
        crate::test_isolation::ensure_socket(&sock).unwrap();
        drop(UnixStream::connect(&sock).unwrap());
        let mut ok = LocalClient::connect(&sock, Duration::from_secs(2)).unwrap();
        assert!(
            ok.request(&LocalRequest::Status {
                include_codex_queues: false,
            })
            .is_ok()
        );
    }

    #[test]
    fn a_networked_daemon_needs_a_pre_shared_key() {
        let tmp = TempDir::new().unwrap();
        let store = Arc::new(RedbStore::open(&tmp.path().join("s.redb")).unwrap());
        let mut cfg = test_config(tmp.path(), "nopsk");
        cfg.psk.clear();
        cfg.listen_addr = Some("127.0.0.1:0".into());
        let err = spawn_daemon(Arc::clone(&store), cfg.clone()).err().unwrap();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        cfg.listen_addr = None;
        cfg.peers = vec!["ws://127.0.0.1:1/wire".into()];
        let err = spawn_daemon(Arc::clone(&store), cfg.clone()).err().unwrap();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        // A purely local daemon has no peer to authenticate.
        cfg.peers.clear();
        let r = spawn_daemon(store, cfg);
        assert!(r.is_ok(), "{:?}", r.err());
    }

    #[test]
    fn startup_never_deletes_a_file_that_is_not_a_socket() {
        let tmp = TempDir::new().unwrap();
        let store = Arc::new(RedbStore::open(&tmp.path().join("s.redb")).unwrap());
        let mut cfg = test_config(tmp.path(), "file");
        let precious = tmp.path().join("precious.txt");
        fs::write(&precious, "keep me").unwrap();
        cfg.socket_path = precious.clone();
        let err = spawn_daemon(store, cfg).err().unwrap();
        assert_eq!(err.kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(fs::read_to_string(&precious).unwrap(), "keep me");
    }

    /// Flake cause (reproduced, see the audit report): another test thread forks a child
    /// (`Command::spawn`) while this test's listener exists. The child holds a copy of the
    /// listener fd until it execs, so after the listener is dropped the socket file still
    /// accepts connections for a short while, `spawn_daemon` correctly reports `AddrInUse`, and
    /// a one-shot assertion fails under load. A socket that only a leaked fd keeps alive becomes
    /// stale once the child execs, so the replacement is retried within a bound.
    #[test]
    fn a_second_daemon_on_a_live_socket_is_refused_and_a_stale_socket_is_replaced() {
        let tmp = TempDir::new().unwrap();
        let store = Arc::new(RedbStore::open(&tmp.path().join("s.redb")).unwrap());
        let cfg = test_config(tmp.path(), "dup");
        let first = spawn_daemon(Arc::clone(&store), cfg.clone()).unwrap();
        let err = spawn_daemon(Arc::clone(&store), cfg.clone()).err().unwrap();
        assert_eq!(err.kind(), io::ErrorKind::AddrInUse);
        drop(first);
        // A socket file left behind by a crashed daemon is stale and gets replaced.
        let stale_listener = UnixListener::bind(&cfg.socket_path).unwrap();
        let _stale_fixture = crate::test_isolation::register_unix_socket(&cfg.socket_path).unwrap();
        drop(stale_listener);
        assert!(cfg.socket_path.exists());
        let deadline = Instant::now() + Duration::from_secs(10);
        let replaced = loop {
            match spawn_daemon(Arc::clone(&store), cfg.clone()) {
                Err(e) if e.kind() == io::ErrorKind::AddrInUse && Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(20));
                }
                other => break other,
            }
        };
        assert!(replaced.is_ok(), "{:?}", replaced.err());
    }

    #[test]
    fn a_peer_with_the_wrong_psk_is_refused_and_receives_no_messages() {
        let tmp = TempDir::new().unwrap();
        let store = Arc::new(RedbStore::open(&tmp.path().join("s.redb")).unwrap());
        store
            .send_wire(mail("synthetic-recipient", "secret subject"))
            .unwrap();
        let mut cfg = test_config(tmp.path(), "guarded");
        cfg.listen_addr = Some("127.0.0.1:0".into());
        let daemon = spawn_daemon(store, cfg).unwrap();
        let url = format!("ws://{}/wire", daemon.listen_addr().unwrap());

        let mut intruder = WsStream::connect(&url, Duration::from_secs(2)).unwrap();
        let outcome = handshake_peer(&mut intruder, "evil", "evil-host", b"guess", 0, 0, 0);
        assert!(outcome.is_err());
        // Whatever the daemon sends after a failed handshake must not be a SyncBatch.
        intruder
            .set_read_timeout(Some(Duration::from_millis(500)))
            .unwrap();
        if let Ok(frame) = intruder.recv_json::<PeerFrame>() {
            assert!(!matches!(frame, PeerFrame::SyncBatch { .. }), "{frame:?}");
        }
    }

    #[test]
    fn inbound_peer_slots_are_capped_and_released() {
        let counter = AtomicUsize::new(0);
        let a = SlotGuard::try_claim(&counter, 2).unwrap();
        let b = SlotGuard::try_claim(&counter, 2).unwrap();
        assert!(SlotGuard::try_claim(&counter, 2).is_none());
        drop(a);
        let c = SlotGuard::try_claim(&counter, 2).unwrap();
        drop((b, c));
        assert_eq!(counter.load(Ordering::SeqCst), 0);
        assert!(SlotGuard::try_claim(&counter, 0).is_none());
    }

    #[test]
    fn inbound_peer_slots_never_exceed_the_limit_under_contention() {
        let counter = Arc::new(AtomicUsize::new(0));
        let peak = Arc::new(AtomicUsize::new(0));
        let handles: Vec<_> = (0..16)
            .map(|_| {
                let counter = Arc::clone(&counter);
                let peak = Arc::clone(&peak);
                std::thread::spawn(move || {
                    for _ in 0..200 {
                        if let Some(_slot) = SlotGuard::try_claim(&counter, 3) {
                            let now = counter.load(Ordering::SeqCst);
                            peak.fetch_max(now, Ordering::SeqCst);
                            std::thread::yield_now();
                        }
                    }
                })
            })
            .collect();
        for h in handles {
            h.join().unwrap();
        }
        assert!(peak.load(Ordering::SeqCst) <= 3);
        assert_eq!(counter.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn a_poisoned_daemon_lock_is_recovered_not_propagated() {
        let m = Arc::new(Mutex::new(5u32));
        let m2 = Arc::clone(&m);
        let _ = std::thread::spawn(move || {
            let _g = m2.lock().unwrap();
            panic!("poison it");
        })
        .join();
        assert!(m.is_poisoned());
        assert_eq!(*lock(&m), 5);
    }

    #[test]
    fn subscriber_filters_match_recipient_and_correlation_case_insensitively() {
        let tmp = TempDir::new().unwrap();
        let store = Arc::new(RedbStore::open(&tmp.path().join("s.redb")).unwrap());
        let cfg = test_config(tmp.path(), "sub");
        let sock = cfg.socket_path.clone();
        let _daemon = spawn_daemon(Arc::clone(&store), cfg).unwrap();

        let mut sub = LocalClient::connect(&sock, Duration::from_secs(2)).unwrap();
        sub.subscribe(Some("SYNTHETIC-RECIPIENT".into()), None)
            .unwrap();
        let mut other = LocalClient::connect(&sock, Duration::from_secs(2)).unwrap();
        other.subscribe(Some("someone-else".into()), None).unwrap();

        let mut sender = LocalClient::connect(&sock, Duration::from_secs(2)).unwrap();
        sender
            .request(&LocalRequest::Send {
                args: mail("synthetic-recipient", "for synthetic-recipient"),
            })
            .unwrap();
        let ev = sub.wait_for_event(Duration::from_secs(3)).unwrap();
        assert!(matches!(ev, Some(LocalEvent::Message { .. })), "{ev:?}");
        assert!(
            other
                .wait_for_event(Duration::from_millis(300))
                .unwrap()
                .is_none(),
            "a subscriber for another recipient saw the message"
        );
    }

    #[test]
    fn a_request_to_a_slow_daemon_succeeds_with_the_default_timeout() {
        let dir = TempDir::new().unwrap();
        let sock = dir.path().join("slow.sock");
        let listener = crate::test_isolation::bind_unix_fixture(&sock).unwrap();
        let fake = std::thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut line = String::new();
            reader.read_line(&mut line).unwrap();
            assert!(line.contains("Status") || line.contains("status"), "{line}");
            // A daemon whose store is remote takes this long, or longer.
            std::thread::sleep(Duration::from_millis(200));
            let mut writer = stream;
            let mut reply = serde_json::to_string(&LocalResponse::RouteRegistered).unwrap();
            reply.push('\n');
            writer.write_all(reply.as_bytes()).unwrap();
        });
        let mut client = LocalClient::connect(&sock, DEFAULT_LOCAL_RPC_TIMEOUT).unwrap();
        let resp = client.request(&LocalRequest::Status {
            include_codex_queues: false,
        });
        fake.join().unwrap();
        assert!(
            matches!(resp, Ok(LocalResponse::RouteRegistered)),
            "{resp:?}"
        );
    }

    #[test]
    fn a_connect_to_a_missing_or_refused_socket_fails_at_once() {
        let dir = TempDir::new().unwrap();
        // A socket file that nothing listens on any more refuses the connect.
        let stale = dir.path().join("stale.sock");
        let stale_listener = UnixListener::bind(&stale).unwrap();
        let _stale_fixture = crate::test_isolation::register_unix_socket(&stale).unwrap();
        #[cfg(target_os = "linux")]
        {
            use std::os::fd::AsRawFd;

            // A concurrent fork can hold the listener open until exec.
            // SAFETY: stale_listener owns the descriptor throughout this call.
            let result = unsafe { libc::shutdown(stale_listener.as_raw_fd(), libc::SHUT_RDWR) };
            assert_eq!(result, 0, "{}", std::io::Error::last_os_error());
        }
        drop(stale_listener);
        for sock in [dir.path().join("none.sock"), stale] {
            let started = Instant::now();
            let err = LocalClient::connect(&sock, DEFAULT_LOCAL_RPC_TIMEOUT);
            assert!(err.is_err(), "{}", sock.display());
            assert!(
                started.elapsed() < Duration::from_secs(1),
                "{:?}",
                started.elapsed()
            );
        }
    }

    #[test]
    fn ack_and_read_ack_clear_overflow_fence_and_resume_push_delivery() {
        let rig = rig();

        // 1. Verify LocalRequest::Ack clears overflow_recipients and resumes pending push delivery.
        let ack_socket = rig._tmp.path().join("ack-recover.sock");
        lock(&rig.inner.routes).upsert_explicit(
            "ack-agent",
            VendorRoute::Webhook {
                socket_path: ack_socket.clone(),
            },
            now_at(),
        );
        let (resp1, _) = rig.inner.handle_local_request(LocalRequest::Send {
            args: mail("ack-agent", "first-unconfirmed"),
        });
        let LocalResponse::Sent { message: m1, .. } = resp1 else {
            panic!("send failed: {resp1:?}")
        };
        let deadline = Instant::now() + Duration::from_secs(3);
        while !lock(&rig.inner.overflow_recipients).contains("ack-agent") {
            assert!(Instant::now() < deadline, "ack-agent was never fenced");
            std::thread::sleep(Duration::from_millis(10));
        }

        let ack_listener = crate::test_isolation::bind_unix_fixture(&ack_socket).unwrap();
        ack_listener.set_nonblocking(true).unwrap();

        let (resp2, _) = rig.inner.handle_local_request(LocalRequest::Send {
            args: mail("ack-agent", "second-queued-behind-fence"),
        });
        let LocalResponse::Sent { message: m2, .. } = resp2 else {
            panic!("second send failed: {resp2:?}")
        };
        std::thread::sleep(Duration::from_millis(50));
        assert!(
            ack_listener.accept().is_err(),
            "second message must remain blocked while first is unacknowledged"
        );

        let (ack_resp, _) = rig.inner.handle_local_request(LocalRequest::Ack {
            message_ids: vec![m1.id.clone()],
            recipient: "ack-agent".into(),
        });
        assert!(matches!(ack_resp, LocalResponse::Acked { .. }));
        assert!(
            !lock(&rig.inner.overflow_recipients).contains("ack-agent"),
            "Ack should clear overflow_recipients"
        );

        let deadline = Instant::now() + Duration::from_secs(3);
        let mut accepted = false;
        while Instant::now() < deadline {
            if let Ok((mut stream, _)) = ack_listener.accept() {
                let mut payload = String::new();
                let _ = stream.read_to_string(&mut payload);
                assert!(
                    payload.contains(m2.id.as_str()),
                    "unexpected payload: {payload}"
                );
                accepted = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(
            accepted,
            "second message was not pushed after Ack cleared the fence"
        );

        // 2. Verify LocalRequest::Read { ack: true, .. } clears overflow_recipients and allows subsequent pushes.
        let read_socket = rig._tmp.path().join("read-recover.sock");
        lock(&rig.inner.routes).upsert_explicit(
            "read-agent",
            VendorRoute::Webhook {
                socket_path: read_socket.clone(),
            },
            now_at(),
        );
        let (resp3, _) = rig.inner.handle_local_request(LocalRequest::Send {
            args: mail("read-agent", "first-for-read"),
        });
        assert!(matches!(resp3, LocalResponse::Sent { .. }));
        let deadline = Instant::now() + Duration::from_secs(3);
        while !lock(&rig.inner.overflow_recipients).contains("read-agent") {
            assert!(Instant::now() < deadline, "read-agent was never fenced");
            std::thread::sleep(Duration::from_millis(10));
        }

        let read_listener = crate::test_isolation::bind_unix_fixture(&read_socket).unwrap();
        read_listener.set_nonblocking(true).unwrap();

        let (read_resp, _) = rig.inner.handle_local_request(LocalRequest::Read {
            filter: WireFilter {
                recipient: Some("read-agent".into()),
                unread_only: true,
                ..Default::default()
            },
            ack: true,
        });
        assert!(matches!(read_resp, LocalResponse::Inbox { .. }));
        assert!(
            !lock(&rig.inner.overflow_recipients).contains("read-agent"),
            "Read(ack=true) should clear overflow_recipients"
        );

        let (resp4, _) = rig.inner.handle_local_request(LocalRequest::Send {
            args: mail("read-agent", "after-read-ack"),
        });
        let LocalResponse::Sent { message: m4, .. } = resp4 else {
            panic!("fourth send failed: {resp4:?}")
        };
        let deadline = Instant::now() + Duration::from_secs(3);
        let mut read_accepted = false;
        while Instant::now() < deadline {
            if let Ok((mut stream, _)) = read_listener.accept() {
                let mut payload = String::new();
                let _ = stream.read_to_string(&mut payload);
                assert!(
                    payload.contains(m4.id.as_str()),
                    "unexpected payload: {payload}"
                );
                read_accepted = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(
            read_accepted,
            "subsequent message was not pushed after Read(ack=true)"
        );
    }

    #[test]
    fn peer_sync_cursors_and_chunked_sync_batch_sync_asymmetric_stores_within_frame_bounds() {
        let tmp = TempDir::new().unwrap();
        let store_a = Arc::new(RedbStore::open(&tmp.path().join("asym-a.redb")).unwrap());
        let store_b = Arc::new(RedbStore::open(&tmp.path().join("asym-b.redb")).unwrap());

        // Pre-populate store_a with 1 message and store_b with 3 messages BEFORE connecting:
        // Previously, store_b passed its local seq (3) as last_msg_seq to store_a, causing store_a
        // to skip its seq 1 message!
        let (msg_a1, _) = store_a
            .send_wire(mail("synthetic-recipient", "from-a-1"))
            .unwrap();
        let (msg_b1, _) = store_b
            .send_wire(mail("synthetic-recipient", "from-b-1"))
            .unwrap();
        let (msg_b2, _) = store_b
            .send_wire(mail("synthetic-recipient", "from-b-2"))
            .unwrap();
        let (msg_b3, _) = store_b
            .send_wire(mail("synthetic-recipient", "from-b-3"))
            .unwrap();

        // Also verify build_sync_batches chunks > MAX_SYNC_BATCH_ITEMS messages into multiple bounded batches.
        let many_msgs: Vec<WireMessage> = (0..(MAX_SYNC_BATCH_ITEMS + 5))
            .map(|_| msg_a1.clone())
            .collect();
        let chunks = build_sync_batches(vec![], many_msgs, vec![], vec![]);
        assert_eq!(chunks.len(), 2);
        for chunk in &chunks {
            let encoded = serde_json::to_vec(chunk).unwrap();
            assert!(encoded.len() < MAX_FRAME_PAYLOAD);
        }

        let mut cfg_a = test_config(tmp.path(), "asym-a");
        cfg_a.listen_addr = Some("127.0.0.1:0".into());
        let daemon_a = spawn_daemon(Arc::clone(&store_a), cfg_a).unwrap();
        let addr_a = daemon_a.listen_addr().unwrap().to_string();

        let mut cfg_b = test_config(tmp.path(), "asym-b");
        cfg_b.peers = vec![format!("ws://{addr_a}/wire")];
        let _daemon_b = spawn_daemon(Arc::clone(&store_b), cfg_b).unwrap();

        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let b_has_a1 = store_b.get_wire_message(&msg_a1.id).unwrap().is_some();
            let a_has_b1 = store_a.get_wire_message(&msg_b1.id).unwrap().is_some();
            let a_has_b2 = store_a.get_wire_message(&msg_b2.id).unwrap().is_some();
            let a_has_b3 = store_a.get_wire_message(&msg_b3.id).unwrap().is_some();
            if b_has_a1 && a_has_b1 && a_has_b2 && a_has_b3 {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "timed out waiting for bidirectional asymmetric SyncBatch (b_has_a1={b_has_a1}, a_has_b1={a_has_b1}, a_has_b2={a_has_b2}, a_has_b3={a_has_b3})"
            );
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    #[test]
    fn slow_subscriber_is_dropped_at_bounded_capacity_and_socket_is_mode_0600() {
        let tmp = TempDir::new().unwrap();
        let store = Arc::new(RedbStore::open(&tmp.path().join("sub-cap.redb")).unwrap());
        let cfg = test_config(tmp.path(), "sub-cap");
        let sock = cfg.socket_path.clone();
        let _daemon = spawn_daemon(Arc::clone(&store), cfg).unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&sock).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "expected 0o600 on fl-wire.sock, got {mode:#o}");
        }

        let rig = rig();
        let _rx = subscribe_all(&rig);
        assert_eq!(lock(&rig.inner.subscribers).len(), 1);
        let (msg, receipts) = rig
            .source
            .send_wire(send_args("cap", "bounded subscriber check", 1))
            .unwrap();
        for _ in 0..=MAX_SUBSCRIBER_BUFFER {
            rig.inner.notify_subscribers_message(&msg, &receipts);
        }
        assert!(
            lock(&rig.inner.subscribers).is_empty(),
            "slow subscriber exceeding MAX_SUBSCRIBER_BUFFER must be dropped via try_send"
        );
    }

    #[test]
    fn resolve_socket_path_follows_precedence_and_ignores_relative_env() {
        struct SocketEnvGuard(Option<std::ffi::OsString>);
        impl Drop for SocketEnvGuard {
            fn drop(&mut self) {
                unsafe {
                    match self.0.take() {
                        Some(v) => std::env::set_var("FL_WIRE_SOCKET", v),
                        None => std::env::remove_var("FL_WIRE_SOCKET"),
                    }
                }
            }
        }

        let _tmux_lock = crate::dispatcher::TMUX_ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let _codex_lock = crate::dispatcher::CODEX_ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let _env_guard = SocketEnvGuard(std::env::var_os("FL_WIRE_SOCKET"));

        let explicit = Path::new("/tmp/explicit-wire.sock");
        let configured = Path::new("/tmp/configured-wire.sock");
        let explicit_db = Path::new("/tmp/custom-db-dir/store.redb");
        let env_abs = Path::new("/tmp/env-wire.sock");

        // SAFETY: guarded by TMUX_ENV_LOCK and CODEX_ENV_LOCK; restored by _env_guard.
        unsafe {
            std::env::set_var("FL_WIRE_SOCKET", env_abs);
        }

        // 1. Explicit path wins over FL_WIRE_SOCKET, configured, and explicit_db.
        assert_eq!(
            resolve_socket_path(Some(explicit), Some(configured), Some(explicit_db)),
            explicit
        );

        // 2. Absolute FL_WIRE_SOCKET wins over configured and explicit_db.
        assert_eq!(
            resolve_socket_path(None, Some(configured), Some(explicit_db)),
            env_abs
        );

        // 3. Relative FL_WIRE_SOCKET is ignored; configured path wins over explicit_db.
        unsafe {
            std::env::set_var("FL_WIRE_SOCKET", "relative/wire.sock");
        }
        assert_eq!(
            resolve_socket_path(None, Some(configured), Some(explicit_db)),
            configured
        );

        // 4. Without explicit/env/configured, explicit_db parent directory supplies fl-wire.sock.
        assert_eq!(
            resolve_socket_path(None, None, Some(explicit_db)),
            PathBuf::from("/tmp/custom-db-dir/fl-wire.sock")
        );

        // 5. Bare filename explicit_db (empty parent) falls back to default_socket_path().
        unsafe {
            std::env::remove_var("FL_WIRE_SOCKET");
        }
        assert_eq!(
            resolve_socket_path(None, None, Some(Path::new("store.redb"))),
            default_socket_path()
        );
        assert_eq!(resolve_socket_path(None, None, None), default_socket_path());
    }

    #[test]
    fn status_populates_codex_queues_outside_daemon_state_locks_in_single_session() {
        use crate::codex_control::fake_server::spawn_at;
        use fl_core::agent::AgentRole;
        use serde_json::json;

        const CODEX_VERSION: &str = "0.172.0";

        let rig = rig();
        for (name, project) in [("Felix", "ferroloop"), ("Kacey", "ferroloop")] {
            rig.inner
                .store
                .register_agent(RegisterAgentArgs {
                    display_name: name.into(),
                    email: None,
                    project: project.into(),
                    role: AgentRole::Assistant,
                    extra_areas: vec![],
                    create_area: true,
                    replace: false,
                    at: now_at(),
                    by: name.to_ascii_lowercase(),
                })
                .unwrap();
        }

        for (persona, route) in [
            (
                "felix",
                VendorRoute::Codex {
                    thread_id: " thread-felix ".into(),
                    cwd: None,
                },
            ),
            (
                "ghost",
                VendorRoute::Codex {
                    thread_id: "   ".into(),
                    cwd: None,
                },
            ),
            (
                "kacey",
                VendorRoute::Codex {
                    thread_id: "thread-kacey".into(),
                    cwd: None,
                },
            ),
            (
                "ada",
                VendorRoute::Webhook {
                    socket_path: rig._tmp.path().join("ada.sock"),
                },
            ),
        ] {
            let (resp, _) = rig
                .inner
                .handle_local_request(LocalRequest::register(persona, route, true));
            assert!(matches!(resp, LocalResponse::RouteRegistered));
        }

        let control_sock = rig
            ._tmp
            .path()
            .join(".codex/app-server-control/app-server-control.sock");
        let (entered_tx, entered_rx) = mpsc::channel();
        let (resume_tx, resume_rx) = mpsc::channel();

        let now_ms = now_at().unix_millis();
        let ts_ms = now_ms.saturating_sub(15_000);
        let uuid_v7 = format!(
            "{:08x}-{:04x}-7000-8000-000000000001",
            (ts_ms >> 16) as u32,
            (ts_ms & 0xFFFF) as u16
        );

        let server = spawn_at(&control_sock, move |c| {
            c.handshake();
            let init = c.expect_json();
            assert_eq!(init["method"], "initialize");
            entered_tx.send(()).unwrap();
            resume_rx.recv_timeout(Duration::from_secs(3)).unwrap();
            c.send_text(
                &json!({
                    "id": 1,
                    "result": {
                        "userAgent": format!("ferroloop/{CODEX_VERSION} (Linux; x86_64)"),
                        "codexHome": "/tmp/.codex",
                        "platformFamily": "unix",
                        "platformOs": "linux",
                    }
                })
                .to_string(),
            );
            assert_eq!(c.expect_json()["method"], "initialized");

            let q1 = c.expect_json();
            assert_eq!(q1["id"], 2);
            assert_eq!(q1["params"]["threadId"], "thread-felix");
            c.send_text(
                &json!({
                    "id": 2,
                    "result": {
                        "data": [
                            {"id": uuid_v7, "clientUserMessageId": "c1", "input": []},
                            {"id": "msg-2", "clientUserMessageId": "c2", "input": []},
                        ],
                        "nextCursor": "100",
                    }
                })
                .to_string(),
            );

            let q2 = c.expect_json();
            assert_eq!(q2["id"], 3);
            assert_eq!(q2["params"]["threadId"], "thread-kacey");
            c.send_text(
                &json!({
                    "id": 3,
                    "result": {
                        "data": [],
                        "nextCursor": null,
                    }
                })
                .to_string(),
            );
            c.drain_until_eof();
        });

        let inner_for_status = Arc::clone(&rig.inner);
        let status_thread = std::thread::spawn(move || {
            inner_for_status.handle_local_request(LocalRequest::Status {
                include_codex_queues: true,
            })
        });

        // Wait until LocalRequest::Status is parked inside codex_control socket I/O.
        entered_rx
            .recv_timeout(Duration::from_secs(3))
            .expect("status entered codex_control socket I/O");

        // Prove no daemon state lock is held while Status waits on the control socket:
        // mutating route table, enqueue_gate, and diagnostics all complete promptly.
        let (reg_resp, _) = rig.inner.handle_local_request(LocalRequest::register(
            "concurrent",
            VendorRoute::Webhook {
                socket_path: rig._tmp.path().join("concurrent.sock"),
            },
            true,
        ));
        assert!(matches!(reg_resp, LocalResponse::RouteRegistered));
        let (unreg_resp, _) = rig
            .inner
            .handle_local_request(LocalRequest::UnregisterRoute {
                persona: "concurrent".into(),
            });
        assert!(matches!(unreg_resp, LocalResponse::RouteUnregistered));
        let _ = rig.inner.diagnostics_snapshot();

        resume_tx.send(()).unwrap();
        let (LocalResponse::Status(status), _) = status_thread.join().unwrap() else {
            panic!("expected Status");
        };
        let log = server.join().unwrap();
        // Single WebSocket handshake + 1 initialize + 1 initialized + 2 thread/queue/list frames (+ close).
        let text_methods: Vec<String> = log
            .iter()
            .filter(|f| f.opcode == 0x1)
            .map(|f| f.json()["method"].as_str().unwrap().to_owned())
            .collect();
        assert_eq!(
            text_methods,
            [
                "initialize",
                "initialized",
                "thread/queue/list",
                "thread/queue/list"
            ]
        );

        assert_eq!(status.codex_queues.len(), 3);
        assert_eq!(status.codex_queues[0].persona, "felix");
        assert_eq!(status.codex_queues[0].project.as_deref(), Some("ferroloop"));
        assert_eq!(
            status.codex_queues[0].thread_id.as_deref(),
            Some("thread-felix")
        );
        match &status.codex_queues[0].queue {
            CodexQueueInspection::Known {
                depth,
                has_more,
                estimated_oldest_age_secs,
                verified_codex_version,
            } => {
                assert_eq!(*depth, 2);
                assert!(*has_more);
                let age = estimated_oldest_age_secs.expect("UUIDv7 oldest age");
                assert!((14..=17).contains(&age), "unexpected age {age}");
                assert_eq!(verified_codex_version, CODEX_VERSION);
            }
            other => panic!("expected Known for felix, got {other:?}"),
        }

        assert_eq!(status.codex_queues[1].persona, "ghost");
        assert_eq!(status.codex_queues[1].thread_id, None);
        assert!(matches!(
            &status.codex_queues[1].queue,
            CodexQueueInspection::Unknown { reason, .. } if reason.contains("no thread_id")
        ));

        assert_eq!(status.codex_queues[2].persona, "kacey");
        assert_eq!(status.codex_queues[2].project.as_deref(), Some("ferroloop"));
        assert_eq!(
            status.codex_queues[2].queue,
            CodexQueueInspection::Known {
                depth: 0,
                has_more: false,
                estimated_oldest_age_secs: None,
                verified_codex_version: CODEX_VERSION.into(),
            }
        );

        let unavailable =
            collect_codex_route_queues(&status.routes, None, Some(Path::new("")), now_ms);
        assert_eq!(unavailable[0].persona, "felix");
        assert_eq!(
            unavailable[0].queue,
            CodexQueueInspection::unknown(
                "cannot locate the Codex app-server control socket: set FL_WIRE_CODEX_CONTROL_SOCK, CODEX_HOME or HOME",
                None,
            )
        );
        assert_eq!(unavailable[1].persona, "ghost");
        assert_eq!(
            unavailable[1].queue,
            CodexQueueInspection::unknown("Codex route has no thread_id", None)
        );

        // Older daemon JSON without `codex_queues` still deserializes cleanly to empty Vec.
        let mut legacy_json = serde_json::to_value(&status).unwrap();
        legacy_json.as_object_mut().unwrap().remove("codex_queues");
        let parsed: DaemonStatus = serde_json::from_value(legacy_json).unwrap();
        assert!(parsed.codex_queues.is_empty());

        // Future daemon JSON with an unrecognized queue `state` and extra unknown fields
        // deserializes cleanly to `CodexQueueInspection::Unsupported`.
        let mut future_json = serde_json::to_value(&status).unwrap();
        future_json["codex_queues"] = json!([
            {
                "persona": "felix",
                "project": "ferroloop",
                "queue": {
                    "state": "future_v2",
                    "extra": 42,
                    "nested": {"hint": "ignored"}
                }
            }
        ]);
        let future_parsed: DaemonStatus = serde_json::from_str(&future_json.to_string()).unwrap();
        assert_eq!(future_parsed.codex_queues.len(), 1);
        assert_eq!(
            future_parsed.codex_queues[0].queue,
            CodexQueueInspection::Unsupported
        );
    }

    #[test]
    fn status_without_opt_in_is_wire_compatible_and_opens_zero_codex_control_connections() {
        use serde_json::json;

        // 1. Wire-format backward compatibility with older clients and older daemons.
        #[derive(Debug, Deserialize, PartialEq, Eq)]
        #[serde(tag = "op", rename_all = "snake_case")]
        enum OldLocalRequest {
            Status,
        }

        let legacy_req: LocalRequest = serde_json::from_str(r#"{"op":"status"}"#).unwrap();
        assert!(matches!(
            legacy_req,
            LocalRequest::Status {
                include_codex_queues: false
            }
        ));
        let default_serialized = serde_json::to_value(&LocalRequest::Status {
            include_codex_queues: false,
        })
        .unwrap();
        assert_eq!(default_serialized, json!({"op": "status"}));
        assert_eq!(
            serde_json::from_value::<OldLocalRequest>(default_serialized).unwrap(),
            OldLocalRequest::Status
        );

        let opt_in_serialized = serde_json::to_value(&LocalRequest::Status {
            include_codex_queues: true,
        })
        .unwrap();
        assert_eq!(
            opt_in_serialized,
            json!({"op": "status", "include_codex_queues": true})
        );
        assert_eq!(
            serde_json::from_value::<OldLocalRequest>(opt_in_serialized.clone()).unwrap(),
            OldLocalRequest::Status
        );
        let opt_in_roundtrip: LocalRequest = serde_json::from_value(opt_in_serialized).unwrap();
        assert!(matches!(
            opt_in_roundtrip,
            LocalRequest::Status {
                include_codex_queues: true
            }
        ));

        // 2. Daemon with registered Codex routes + live mock Codex control socket listener:
        //    non-opt-in Status (both Rust variant and raw legacy `{"op":"status"}` wire JSON)
        //    must open ZERO connections on the Codex control socket and return empty `codex_queues`.
        let tmp = TempDir::new().unwrap();
        let control_sock = tmp
            .path()
            .join(".codex/app-server-control/app-server-control.sock");
        fs::create_dir_all(control_sock.parent().unwrap()).unwrap();
        let listener = crate::test_isolation::bind_unix_fixture(&control_sock).unwrap();
        listener.set_nonblocking(true).unwrap();

        let accept_count = Arc::new(AtomicUsize::new(0));
        let stop_accept = Arc::new(AtomicBool::new(false));
        let accept_count_bg = Arc::clone(&accept_count);
        let stop_accept_bg = Arc::clone(&stop_accept);
        let accept_watcher = std::thread::spawn(move || {
            while !stop_accept_bg.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((_stream, _)) => {
                        accept_count_bg.fetch_add(1, Ordering::SeqCst);
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });

        let store = Arc::new(RedbStore::open(&tmp.path().join("s.redb")).unwrap());
        let mut cfg = test_config(tmp.path(), "no-codex-probe");
        cfg.home_override = Some(tmp.path().to_path_buf());
        let daemon_sock = cfg.socket_path.clone();
        let mut daemon = spawn_daemon(Arc::clone(&store), cfg).unwrap();

        let mut reg = LocalClient::connect(&daemon_sock, DEFAULT_LOCAL_RPC_TIMEOUT).unwrap();
        let reg_resp = reg
            .request(&LocalRequest::register(
                "felix",
                VendorRoute::Codex {
                    thread_id: "thread-felix".into(),
                    cwd: None,
                },
                true,
            ))
            .unwrap();
        assert!(matches!(reg_resp, LocalResponse::RouteRegistered));

        // Default non-opt-in LocalRequest::Status via LocalClient.
        let mut c1 = LocalClient::connect(&daemon_sock, DEFAULT_LOCAL_RPC_TIMEOUT).unwrap();
        let LocalResponse::Status(st1) = c1
            .request(&LocalRequest::Status {
                include_codex_queues: false,
            })
            .unwrap()
        else {
            panic!("expected Status");
        };
        assert_eq!(st1.routes.len(), 1);
        assert!(st1.codex_queues.is_empty());

        // Legacy raw `{"op":"status"}` line from an older client.
        crate::test_isolation::ensure_socket(&daemon_sock).unwrap();
        let mut raw = UnixStream::connect(&daemon_sock).unwrap();
        raw.set_read_timeout(Some(DEFAULT_LOCAL_RPC_TIMEOUT))
            .unwrap();
        raw.write_all(b"{\"op\":\"status\"}\n").unwrap();
        let mut reply_line = String::new();
        BufReader::new(&raw).read_line(&mut reply_line).unwrap();
        let LocalResponse::Status(st2) = serde_json::from_str(&reply_line).unwrap() else {
            panic!("expected Status from legacy raw JSON, got {reply_line}");
        };
        assert_eq!(st2.routes.len(), 1);
        assert!(st2.codex_queues.is_empty());

        std::thread::sleep(Duration::from_millis(30));
        stop_accept.store(true, Ordering::SeqCst);
        accept_watcher.join().unwrap();
        daemon.stop();

        assert_eq!(
            accept_count.load(Ordering::SeqCst),
            0,
            "non-opt-in Status must open zero connections on Codex control socket"
        );
    }

    #[test]
    fn register_route_and_diagnostics_two_way_wire_compatibility() {
        use crate::dispatch_diagnostics::{
            RegistrationConflictReason, RegistrationDiagnosticOutcome, RouteAdapter,
        };
        use serde_json::json;

        #[derive(Debug, Deserialize, PartialEq, Eq)]
        #[serde(tag = "op", rename_all = "snake_case")]
        enum LegacyLocalRequest {
            RegisterRoute {
                persona: String,
                route: VendorRoute,
                #[serde(default)]
                explicit: bool,
            },
        }

        let new_req = LocalRequest::RegisterRoute {
            persona: "feira".into(),
            route: VendorRoute::Codex {
                thread_id: "t-compat".into(),
                cwd: None,
            },
            explicit: true,
            replace: true,
            hosted_id: Some("codex:feira".into()),
            hydration_generation: Some("gen-2".into()),
            hosted_session_verified: true,
            unverified_process: true,
        };
        let encoded = serde_json::to_string(&new_req).unwrap();
        let legacy_decoded: LegacyLocalRequest = serde_json::from_str(&encoded).unwrap();
        assert_eq!(
            legacy_decoded,
            LegacyLocalRequest::RegisterRoute {
                persona: "feira".into(),
                route: VendorRoute::Codex {
                    thread_id: "t-compat".into(),
                    cwd: None,
                },
                explicit: true,
            }
        );

        let rig = rig();
        let diag = RouteRegistrationDiagnostic {
            at: At::from_unix_millis(5000),
            last_seen_at: None,
            count: 1,
            persona: "Feira".into(),
            outcome: RegistrationDiagnosticOutcome::Refused,
            reason: RegistrationConflictReason::ForeignHostedEnv,
            incumbent_adapter: Some(RouteAdapter::Agy),
            challenger_adapter: RouteAdapter::Claude,
            incumbent_hosted_id: Some("antigravity:feira".into()),
            challenger_hosted_id: Some("antigravity:feira".into()),
            incumbent_generation: Some("g1".into()),
            challenger_generation: None,
            replace: false,
            unverified_process: false,
        };
        let (resp, _) = rig
            .inner
            .handle_local_request(LocalRequest::RecordRegistrationDiagnostic { diagnostic: diag });
        assert!(matches!(
            resp,
            LocalResponse::RegistrationDiagnosticRecorded
        ));

        let (LocalResponse::Status(status), _) =
            rig.inner.handle_local_request(LocalRequest::Status {
                include_codex_queues: false,
            })
        else {
            panic!("expected Status");
        };
        assert_eq!(status.registration_diagnostics.len(), 1);
        assert_eq!(status.registration_diagnostics[0].persona, "feira");

        let future_diag_json = json!({
            "at": status.registration_diagnostics[0].at,
            "persona": "feira",
            "outcome": "future_outcome",
            "reason": "future_reason",
            "challenger_adapter": "claude",
            "replace": false,
        });
        let future_diag: RouteRegistrationDiagnostic =
            serde_json::from_value(future_diag_json).unwrap();
        assert_eq!(
            future_diag.outcome,
            RegistrationDiagnosticOutcome::Unsupported
        );
        assert_eq!(future_diag.reason, RegistrationConflictReason::Unsupported);
    }

    #[test]
    fn dead_explicit_route_with_held_mail_reports_dead_explicit_route_in_daemon_status() {
        let mut child = std::process::Command::new("sh")
            .args(["-c", "exit 0"])
            .spawn()
            .unwrap();
        let dead_pid = child.id();
        let _ = child.wait();

        let rig = rig();
        let dead_route = VendorRoute::Claude {
            pid: dead_pid,
            session_id: "s-dead".into(),
            socket_path: rig._tmp.path().join("missing-claude.sock"),
            key_path: None,
        };
        let (reg_resp, _) = rig
            .inner
            .handle_local_request(LocalRequest::register("feira", dead_route, true));
        assert!(matches!(reg_resp, LocalResponse::RouteRegistered));

        let (sent_resp, _) = rig.inner.handle_local_request(LocalRequest::Send {
            args: mail("feira", "held behind dead explicit route"),
        });
        assert!(matches!(sent_resp, LocalResponse::Sent { .. }));

        let deadline = Instant::now() + Duration::from_secs(3);
        let status = loop {
            let (LocalResponse::Status(st), _) =
                rig.inner.handle_local_request(LocalRequest::Status {
                    include_codex_queues: false,
                })
            else {
                panic!("expected Status");
            };
            let settled = st
                .dispatch_diagnostics
                .as_ref()
                .is_some_and(|d| !d.records.is_empty());
            if settled || Instant::now() >= deadline {
                break st;
            }
            std::thread::sleep(Duration::from_millis(10));
        };

        let pending = status
            .pending_recipients
            .iter()
            .find(|p| p.recipient == "feira")
            .expect("feira pending summary");
        assert_eq!(pending.pending_count, 1);
        assert_eq!(
            pending.hold_reason,
            Some(PendingHoldReason::DeadExplicitRoute)
        );

        let diag = status
            .dispatch_diagnostics
            .as_ref()
            .and_then(|d| {
                d.records
                    .iter()
                    .find(|r| r.recipient.as_deref() == Some("feira"))
            })
            .expect("feira fence diagnostic");
        assert_eq!(diag.decisive_reason, FenceReason::DeadExplicitRoute);
    }

    #[test]
    fn status_preserves_store_and_scheduler_fence_reasons_over_dead_explicit_route() {
        let mut child = std::process::Command::new("sh")
            .args(["-c", "exit 0"])
            .spawn()
            .unwrap();
        let dead_pid = child.id();
        let _ = child.wait();

        let rig = rig();
        let dead_route = VendorRoute::Claude {
            pid: dead_pid,
            session_id: "s-dead".into(),
            socket_path: rig._tmp.path().join("missing-claude.sock"),
            key_path: None,
        };
        let (reg_resp, _) = rig
            .inner
            .handle_local_request(LocalRequest::register("feira", dead_route, true));
        assert!(matches!(reg_resp, LocalResponse::RouteRegistered));

        let (msg, receipts) = rig
            .inner
            .store
            .send_wire(mail("feira", "held after store fault"))
            .unwrap();
        rig.inner.admit_pending_receipts(&msg, &receipts);

        for preserved_reason in [
            FenceReason::ReceiptWriteError,
            FenceReason::FinalReceiptReadError,
            FenceReason::WorkerPanic,
            FenceReason::GlobalMetadataCap,
        ] {
            {
                let mut diags = lock(&rig.inner.dispatch_diagnostics);
                diags.snapshot.records.clear();
                diags.retain(FenceDiagnostic::from_report(
                    "feira",
                    Some(&msg.id),
                    At::from_unix_millis(10),
                    SuppressionPhase::RetainedFence,
                    preserved_reason,
                    &DispatchReport::default(),
                ));
            }
            let (LocalResponse::Status(status), _) =
                rig.inner.handle_local_request(LocalRequest::Status {
                    include_codex_queues: false,
                })
            else {
                panic!("expected Status");
            };
            let pending = status
                .pending_recipients
                .iter()
                .find(|p| p.recipient == "feira")
                .expect("feira pending summary");
            assert_eq!(
                pending.hold_reason,
                Some(PendingHoldReason::DeadExplicitRoute)
            );
            let diag = status
                .dispatch_diagnostics
                .as_ref()
                .and_then(|d| {
                    d.records
                        .iter()
                        .find(|r| r.recipient.as_deref() == Some("feira"))
                })
                .expect("feira fence diagnostic");
            assert_eq!(
                diag.decisive_reason, preserved_reason,
                "store/scheduler fault {preserved_reason:?} must not be overwritten by DeadExplicitRoute"
            );
        }

        for promoted_reason in [
            FenceReason::TransportError,
            FenceReason::UnresolvedReceiptStatus,
        ] {
            {
                let mut diags = lock(&rig.inner.dispatch_diagnostics);
                diags.snapshot.records.clear();
                diags.retain(FenceDiagnostic::from_report(
                    "feira",
                    Some(&msg.id),
                    At::from_unix_millis(10),
                    SuppressionPhase::RetainedFence,
                    promoted_reason,
                    &DispatchReport::default(),
                ));
            }
            let (LocalResponse::Status(status), _) =
                rig.inner.handle_local_request(LocalRequest::Status {
                    include_codex_queues: false,
                })
            else {
                panic!("expected Status");
            };
            let diag = status
                .dispatch_diagnostics
                .as_ref()
                .and_then(|d| {
                    d.records
                        .iter()
                        .find(|r| r.recipient.as_deref() == Some("feira"))
                })
                .expect("feira fence diagnostic");
            assert_eq!(
                diag.decisive_reason,
                FenceReason::DeadExplicitRoute,
                "transport-level {promoted_reason:?} should promote to DeadExplicitRoute"
            );
        }
    }

    #[test]
    fn hosted_recovery_notice_tail_is_local_to_its_active_direct_recipient() {
        use fl_core::agent::AgentRole;

        const SAFE: &str = "Exited with status 2 (vendor failure)";
        const TAIL: &str = "synthetic terminal excerpt";
        let rig = rig();
        let store = rig.inner.store.as_ref();
        let at = At::from_unix_millis(10);
        let system = store
            .register_agent(RegisterAgentArgs {
                display_name: "system".into(),
                email: None,
                project: "ferroloop".into(),
                role: AgentRole::Assistant,
                extra_areas: vec![],
                create_area: true,
                replace: false,
                at: at.clone(),
                by: "system".into(),
            })
            .unwrap();
        let lead = store
            .register_agent(RegisterAgentArgs {
                display_name: "Notice-Lead".into(),
                email: None,
                project: "ferroloop".into(),
                role: AgentRole::Lead,
                extra_areas: vec![],
                create_area: true,
                replace: false,
                at: at.clone(),
                by: "system".into(),
            })
            .unwrap();
        let id = crate::hosted_recovery_notice::prepare(
            store,
            &lead.id,
            "ferroloop",
            "codex:fixture",
            TAIL,
            at.clone(),
            "system",
        )
        .unwrap();
        let (notice, _) = store
            .send_wire(SendWireArgs {
                id: Some(id),
                sender_name: "system".into(),
                to: WireAddress::AgentId(lead.id.clone()),
                body: SAFE.into(),
                ..mail(&lead.name_key, "Crash loop")
            })
            .unwrap();

        assert_eq!(notice.sender_id.as_ref(), Some(&system.id));

        let read = |recipient: Option<&str>, ack| {
            let (LocalResponse::Inbox { items }, _) =
                rig.inner.handle_local_request(LocalRequest::Read {
                    filter: WireFilter {
                        recipient: recipient.map(str::to_owned),
                        ..Default::default()
                    },
                    ack,
                })
            else {
                panic!("expected local inbox");
            };
            items
        };
        assert_eq!(read(None, false)[0].message.body, SAFE);
        for recipient in ["", "*", "another-agent"] {
            assert!(read(Some(recipient), false).is_empty());
        }
        let direct_recipient = lead.id.as_str();
        assert_eq!(
            [" Notice-Lead ", direct_recipient]
                .map(|recipient| read(Some(recipient), false)[0].message.body.contains(TAIL)),
            [true, true],
            "named and ID-scoped inbox reads should include the excerpt"
        );
        let acked = &read(Some(direct_recipient), true)[0];
        assert!(acked.message.body.contains(TAIL));
        assert_eq!(acked.receipt.status, DeliveryStatus::Acked);
        assert_eq!(
            store.get_wire_message(&notice.id).unwrap().unwrap().body,
            SAFE
        );

        store.retire_agent(&lead.id, at, "system").unwrap();
        for recipient in [lead.name_key.as_str(), direct_recipient] {
            assert_eq!(read(Some(recipient), false)[0].message.body, SAFE);
        }
    }

    #[test]
    fn non_opt_in_status_skips_host_tcp_probes_for_explicit_routes() {
        let mut child = std::process::Command::new("sh")
            .args(["-c", "exit 0"])
            .spawn()
            .unwrap();
        let dead_pid = child.id();
        let _ = child.wait();

        let probe_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();

        let _probe_listener_fixture =
            crate::test_isolation::register_tcp_listener(&probe_listener).unwrap();
        probe_listener.set_nonblocking(true).unwrap();
        let probe_addr = probe_listener.local_addr().unwrap();

        let tmp = TempDir::new().unwrap();
        let store = Arc::new(RedbStore::open(&tmp.path().join("dest.redb")).unwrap());
        let mut inner = rig_inner(
            &tmp,
            store,
            hosted_reference::<RedbStore>,
            crate::hosted_recovery_notice::attach_to_local_inbox,
        );
        Arc::get_mut(&mut inner)
            .expect("unique inner")
            .config
            .home_override = None;

        let agy_route = VendorRoute::Agy {
            conversation_id: "conv-probe-gate".into(),
            ls_pid: Some(dead_pid),
            ls_address: Some(probe_addr.to_string()),
            csrf_token: None,
            agentapi_exe: None,
        };
        let (reg_resp, _) =
            inner.handle_local_request(LocalRequest::register("feira", agy_route, true));
        assert!(matches!(reg_resp, LocalResponse::RouteRegistered));

        let (msg, receipts) = inner.store.send_wire(mail("feira", "pending")).unwrap();
        inner.admit_pending_receipts(&msg, &receipts);

        let (LocalResponse::Status(_), _) = inner.handle_local_request(LocalRequest::Status {
            include_codex_queues: false,
        }) else {
            panic!("expected Status");
        };

        assert!(
            matches!(
                probe_listener.accept(),
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock
            ),
            "Status {{ include_codex_queues: false }} must not TCP-probe explicit Agy ls_address"
        );
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn codex_app_server_tool_can_register_with_generation_and_replace() {
        use fl_core::state::{
            MergeMode, RuntimeEntry, SensitivityPatch, StatePayload, StateScope, UpsertStateArgs,
        };
        use fl_core::store::StateStore;
        use std::io::{BufRead, BufReader};
        use std::os::unix::process::CommandExt;
        let rig = rig();
        let bin = rig._tmp.path().join("codex");
        std::os::unix::fs::symlink("/bin/sh", &bin).unwrap();
        let mut tui = std::process::Command::new(&bin)
            .args(["-c", "sleep 60"])
            .process_group(0)
            .spawn()
            .unwrap();
        let mut server = std::process::Command::new(&bin)
            .args(["-c", "sh -c 'echo HOOK:$$; sleep 60; :' & wait"])
            .stdout(std::process::Stdio::piped())
            .process_group(0)
            .spawn()
            .unwrap();
        let hook: u32 = BufReader::new(server.stdout.take().unwrap())
            .lines()
            .next()
            .unwrap()
            .unwrap()
            .strip_prefix("HOOK:")
            .unwrap()
            .parse()
            .unwrap();
        rig.inner.store.upsert_state(UpsertStateArgs {
            scope: StateScope::Workspace, slug: "hosted-session-codex-feira".into(), sensitivity: SensitivityPatch::Inherit,
            payload: StatePayload::Runtime(RuntimeEntry { value: serde_json::json!({"session_id":"codex:feira", "persona":"feira", "vendor":"codex", "status":"running", "hydration_generation":"gen-1", "pid":tui.id(), "pid_start_time":crate::identity::proc_start_time_ticks(tui.id())}), merge_mode: MergeMode::LastWriter }), at: At::from_unix_millis(1), by: "test".into(),
        }).unwrap();
        let request = |replace| LocalRequest::RegisterRoute {
            persona: "feira".into(),
            route: VendorRoute::Codex {
                thread_id: "thread".into(),
                cwd: None,
            },
            explicit: true,
            replace,
            hosted_id: None,
            hydration_generation: Some("gen-1".into()),
            hosted_session_verified: true,
            unverified_process: false,
        };
        let peer = PeerCred {
            pid: Some(hook),
            ppid: None,
            start_time: crate::identity::proc_start_time_ticks(hook),
        };
        let mut outcomes = Vec::new();
        for vendor in ["claude", "agy"] {
            let incumbent = if vendor == "claude" {
                VendorRoute::Claude {
                    pid: std::process::id(),
                    session_id: "incumbent".into(),
                    socket_path: rig._tmp.path().join("incumbent.sock"),
                    key_path: None,
                }
            } else {
                VendorRoute::Agy {
                    conversation_id: "incumbent".into(),
                    ls_pid: Some(std::process::id()),
                    ls_address: None,
                    csrf_token: None,
                    agentapi_exe: None,
                }
            };
            {
                let mut routes = lock(&rig.inner.routes);
                routes.upsert_explicit_with_meta(
                    "feira",
                    incumbent,
                    At::from_unix_millis(1),
                    None,
                    None,
                    true,
                );
                let entry = routes.get("feira").unwrap();
                assert!(!crate::identity::explicit_route_entry_is_dead(
                    entry,
                    Some("feira"),
                    false
                ));
            }
            let (without_replace, _) = rig
                .inner
                .handle_local_request_with_peer(request(false), peer);
            let (response, _) = rig
                .inner
                .handle_local_request_with_peer(request(true), peer);
            let routes = lock(&rig.inner.routes);
            let codex_route = matches!(
                routes.get("feira").unwrap().route,
                VendorRoute::Codex { .. }
            );
            let unverified = routes
                .registration_diagnostics
                .last()
                .is_some_and(|d| d.unverified_process);
            outcomes.push((vendor, without_replace, response, codex_route, unverified));
        }
        unsafe {
            libc::kill(-(server.id() as i32), libc::SIGKILL);
            libc::kill(-(tui.id() as i32), libc::SIGKILL);
        }
        let _ = server.wait();
        let _ = tui.wait();
        for (vendor, without_replace, response, codex_route, unverified) in outcomes {
            assert!(
                matches!(without_replace, LocalResponse::Error { .. }),
                "{vendor}: {without_replace:?}"
            );
            assert!(
                matches!(response, LocalResponse::RouteRegistered),
                "{vendor}: {response:?}"
            );
            assert!(codex_route, "{vendor}: Codex route missing");
            assert!(
                unverified,
                "{vendor}: replacement must record the unverified classification"
            );
        }
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn hosted_muse_and_grok_replace_checks_peer_against_runtime_record() {
        use fl_core::state::{
            MergeMode, RuntimeEntry, SensitivityPatch, StatePayload, StateScope, UpsertStateArgs,
        };
        use fl_core::store::StateStore;
        use std::io::{BufRead, BufReader};
        use std::os::unix::process::CommandExt;
        for vendor in ["muse", "grok"] {
            let rig = rig();
            let vendor_bin = rig._tmp.path().join(vendor);
            std::os::unix::fs::symlink("/bin/sh", &vendor_bin).unwrap();
            let script = r#"sh -c 'echo HOOK:$$; sleep 60; :' & "$1" -c 'echo CHILD:$$; sleep 60; :' & wait"#;
            let mut child = std::process::Command::new(&vendor_bin)
                .args(["-c", script, "_", vendor_bin.to_str().unwrap()])
                .stdout(std::process::Stdio::piped())
                .process_group(0)
                .spawn()
                .unwrap();
            let parent_pid = child.id();
            let output = child.stdout.take().unwrap();
            let mut hook_pid = None;
            let mut child_pid = None;
            for line in BufReader::new(output).lines() {
                let line = line.unwrap();
                if let Some(v) = line.strip_prefix("HOOK:") {
                    hook_pid = v.parse::<u32>().ok();
                }
                if let Some(v) = line.strip_prefix("CHILD:") {
                    child_pid = v.parse::<u32>().ok();
                }
                if hook_pid.is_some() && child_pid.is_some() {
                    break;
                }
            }
            let hook_pid = hook_pid.unwrap();
            let child_pid = child_pid.unwrap();
            assert!(crate::identity::proc_is_vendor_cli(child_pid));
            rig.inner.store.upsert_state(UpsertStateArgs {
                scope: StateScope::Workspace, slug: format!("hosted-session-{vendor}-feira"),
                sensitivity: SensitivityPatch::Inherit,
                payload: StatePayload::Runtime(RuntimeEntry { value: serde_json::json!({
                    "session_id": format!("{vendor}:feira"), "persona": "feira", "vendor": vendor,
                    "status": "running", "hydration_generation": "gen-1", "pid": parent_pid,
                    "pid_start_time": crate::identity::proc_start_time_ticks(parent_pid)
                }), merge_mode: MergeMode::LastWriter }), at: At::from_unix_millis(1), by: "test".into(),
            }).unwrap();
            let route = match vendor {
                "muse" => VendorRoute::Muse {
                    session_id: "sid".into(),
                    cwd: None,
                    tmux_target: None,
                    tmux_pane: None,
                },
                _ => VendorRoute::Grok {
                    session_id: "sid".into(),
                    cwd: None,
                    tmux_target: None,
                    tmux_pane: None,
                },
            };
            let request = |with_hosted_id: bool| LocalRequest::RegisterRoute {
                persona: "feira".into(),
                route: route.clone(),
                explicit: true,
                replace: true,
                hosted_id: with_hosted_id.then(|| format!("{vendor}:feira")),
                hydration_generation: Some("gen-1".into()),
                hosted_session_verified: false,
                unverified_process: false,
            };
            let peer = |pid| PeerCred {
                pid: Some(pid),
                ppid: None,
                start_time: crate::identity::proc_start_time_ticks(pid),
            };
            let results = [true, false].map(|with_hosted_id| {
                let (ok, _) = rig
                    .inner
                    .handle_local_request_with_peer(request(with_hosted_id), peer(hook_pid));
                let (bad, _) = rig
                    .inner
                    .handle_local_request_with_peer(request(with_hosted_id), peer(child_pid));
                (ok, bad)
            });
            // A caller cannot bypass the trusted runtime PID by changing its claim.
            // The actual hosted process remains eligible for process verification.
            let mut altered_results = Vec::new();
            for (hosted_id, generation) in [
                (None, Some("stale-gen".to_owned())),
                (Some("malformed".to_owned()), None),
                (Some(format!("{vendor}:someone-else")), None),
            ] {
                let altered_request = || LocalRequest::RegisterRoute {
                    persona: "feira".into(),
                    route: route.clone(),
                    explicit: true,
                    replace: true,
                    hosted_id: hosted_id.clone(),
                    hydration_generation: generation.clone(),
                    hosted_session_verified: false,
                    unverified_process: false,
                };
                let (genuine, _) = rig
                    .inner
                    .handle_local_request_with_peer(altered_request(), peer(hook_pid));
                let (child, _) = rig
                    .inner
                    .handle_local_request_with_peer(altered_request(), peer(child_pid));
                altered_results.push((genuine, child));
            }
            unsafe {
                libc::kill(-(parent_pid as i32), libc::SIGKILL);
            }
            let _ = child.wait();
            for (genuine, child) in altered_results {
                assert!(
                    matches!(child, LocalResponse::Error { .. }),
                    "{vendor} altered claim: {child:?}"
                );
                // An independently checked genuine peer must never be mistaken for a child.
                // Other registration fences may still refuse a conflicting claim.
                if let LocalResponse::Error { message } = genuine {
                    assert!(
                        !message.contains("process_mismatch"),
                        "{vendor} genuine peer: {message}"
                    );
                }
            }
            for (ok, bad) in results {
                assert!(
                    matches!(ok, LocalResponse::RouteRegistered),
                    "{vendor}: {ok:?}"
                );
                assert!(
                    matches!(bad, LocalResponse::Error { .. }),
                    "{vendor}: {bad:?}"
                );
            }
        }
    }

    #[test]
    fn so_peercred_verification_rejects_unverified_pid_claiming_hosted_session_verified() {
        let rig = rig();
        let mut incumbent_child = std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .unwrap();
        let incumbent_pid = incumbent_child.id();

        let (resp1, _) = rig.inner.handle_local_request(LocalRequest::RegisterRoute {
            persona: "feira".into(),
            route: VendorRoute::Claude {
                session_id: "sid-incumbent".into(),
                pid: incumbent_pid,
                socket_path: PathBuf::from(format!("/tmp/claude-{incumbent_pid}.sock")),
                key_path: None,
            },
            explicit: true,
            replace: false,
            hosted_id: Some("claude:feira".into()),
            hydration_generation: Some("gen-1".into()),
            hosted_session_verified: true,
            unverified_process: false,
        });
        assert!(matches!(resp1, LocalResponse::RouteRegistered));

        let mut challenger_child = std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .unwrap();
        let challenger_pid = challenger_child.id();

        // Challenger claims `hosted_session_verified: true` with the same generation,
        // but daemon-observed PeerCred shows `challenger_pid` is not `incumbent_pid` or its child.
        let (resp2, _) = rig.inner.handle_local_request_with_peer(
            LocalRequest::RegisterRoute {
                persona: "feira".into(),
                route: VendorRoute::Claude {
                    session_id: "sid-challenger".into(),
                    pid: challenger_pid,
                    socket_path: PathBuf::from(format!("/tmp/claude-{challenger_pid}.sock")),
                    key_path: None,
                },
                explicit: true,
                replace: true,
                hosted_id: Some("claude:feira".into()),
                hydration_generation: Some("gen-1".into()),
                hosted_session_verified: true,
                unverified_process: false,
            },
            PeerCred {
                pid: Some(challenger_pid),
                ppid: Some(std::process::id()),
                start_time: crate::identity::proc_start_time_ticks(challenger_pid),
            },
        );
        let (resp3, _) = rig.inner.handle_local_request_with_peer(
            LocalRequest::RegisterRoute {
                persona: "feira".into(),
                route: VendorRoute::Claude {
                    session_id: "sid-unverified".into(),
                    pid: challenger_pid,
                    socket_path: PathBuf::from(format!("/tmp/claude-{challenger_pid}.sock")),
                    key_path: None,
                },
                explicit: true,
                replace: true,
                hosted_id: None,
                hydration_generation: Some("gen-1".into()),
                hosted_session_verified: false,
                unverified_process: false,
            },
            PeerCred {
                pid: Some(challenger_pid),
                ppid: Some(std::process::id()),
                start_time: crate::identity::proc_start_time_ticks(challenger_pid),
            },
        );
        let _ = incumbent_child.kill();
        let _ = incumbent_child.wait();
        let _ = challenger_child.kill();
        let _ = challenger_child.wait();

        assert!(
            matches!(resp3, LocalResponse::Error { .. }),
            "a hosted claim cannot avoid the peer check by clearing verified"
        );
        assert!(
            matches!(resp2, LocalResponse::Error { .. }),
            "daemon must reject spoofed hosted_session_verified when PeerCred PID does not match live incumbent"
        );
    }

    #[test]
    fn register_route_ignores_updated_at_restamps_and_bounds_concurrent_incumbent_contention() {
        use crate::dispatch_diagnostics::{
            RegistrationConflictReason, RegistrationDiagnosticOutcome,
        };
        use std::sync::atomic::AtomicUsize;

        let rig = rig();

        let (resp1, _) = rig.inner.handle_local_request(LocalRequest::RegisterRoute {
            persona: "feira".into(),
            route: VendorRoute::Codex {
                thread_id: "thread-inc-0".into(),
                cwd: None,
            },
            explicit: true,
            replace: false,
            hosted_id: Some("codex:feira".into()),
            hydration_generation: Some("gen-1".into()),
            hosted_session_verified: true,
            unverified_process: true,
        });
        assert!(matches!(resp1, LocalResponse::RouteRegistered));

        // 1. Restamping `updated_at` and `identity_at` between the unlocked probe and lock
        // acquisition must NOT trigger a retry because route registration identity is unchanged.
        let restamp_calls = Arc::new(AtomicUsize::new(0));
        let restamp_calls_hook = Arc::clone(&restamp_calls);
        *lock(&rig.inner.registration_probe_hook) = Some(Box::new(move |routes| {
            restamp_calls_hook.fetch_add(1, Ordering::SeqCst);
            if let Some(entry) = routes.entries.get_mut("feira") {
                entry.updated_at = At::from_unix_millis(999_999);
                entry.identity_at = Some(At::from_unix_millis(888_888));
            }
        }));

        let (resp_restamp, _) = rig.inner.handle_local_request(LocalRequest::RegisterRoute {
            persona: "feira".into(),
            route: VendorRoute::Codex {
                thread_id: "thread-inc-0".into(),
                cwd: None,
            },
            explicit: true,
            replace: false,
            hosted_id: None,
            hydration_generation: None,
            hosted_session_verified: false,
            unverified_process: false,
        });
        assert!(matches!(resp_restamp, LocalResponse::RouteRegistered));
        assert_eq!(
            restamp_calls.load(Ordering::SeqCst),
            1,
            "updated_at restamp must not trigger retry passes"
        );

        // 2. When the incumbent's route identity changes on every attempt between the unlocked
        // probe and lock acquisition, `RegisterRoute` must return within the deadline with
        // `RegistrationContention`, apply nothing, and record a `RegistrationContention` diagnostic.
        let contention_calls = Arc::new(AtomicUsize::new(0));
        let contention_calls_hook = Arc::clone(&contention_calls);
        *lock(&rig.inner.registration_probe_hook) = Some(Box::new(move |routes| {
            let n = contention_calls_hook.fetch_add(1, Ordering::SeqCst) + 1;
            routes
                .register_workspace_hosted_route_checked(
                    crate::identity::RegisterRouteCheckArgs {
                        persona: "feira".into(),
                        route: VendorRoute::Agy {
                            conversation_id: format!("conv-concurrent-{n}"),
                            ls_pid: Some(std::process::id()),
                            ls_address: None,
                            csrf_token: None,
                            agentapi_exe: None,
                        },
                        at: At::from_unix_millis(1000 + n as u64),
                        explicit: true,
                        replace: true,
                        hosted_id: None,
                        hydration_generation: None,
                        hosted_session_verified: false,
                        unverified_process: false,
                        allow_host_probes: false,
                        incumbent_dead_override: Some(false),
                    },
                    |_| Ok(None),
                )
                .unwrap();
        }));

        let started = Instant::now();
        let (resp_contention, _) = rig.inner.handle_local_request(LocalRequest::RegisterRoute {
            persona: "feira".into(),
            route: VendorRoute::Claude {
                pid: std::process::id(),
                session_id: "claude-challenger".into(),
                socket_path: PathBuf::from("/tmp/claude-challenger.sock"),
                key_path: None,
            },
            explicit: true,
            replace: false,
            hosted_id: Some("claude:feira".into()),
            hydration_generation: Some("gen-challenger".into()),
            hosted_session_verified: true,
            unverified_process: false,
        });
        let elapsed = started.elapsed();
        *lock(&rig.inner.registration_probe_hook) = None;

        assert!(
            elapsed < REGISTER_ROUTE_DEADLINE,
            "contention bound must finish within deadline ({elapsed:?})"
        );
        assert_eq!(
            contention_calls.load(Ordering::SeqCst),
            MAX_REGISTER_ROUTE_ATTEMPTS
        );
        let LocalResponse::Error { message } = resp_contention else {
            panic!("expected contention error, got {resp_contention:?}");
        };
        assert!(
            message.contains("registration_contention"),
            "unexpected error message: {message}"
        );

        let routes = lock(&rig.inner.routes);
        let entry = routes.get("feira").expect("incumbent route preserved");
        assert!(
            matches!(
                &entry.route,
                VendorRoute::Agy { conversation_id, .. }
                    if conversation_id == &format!("conv-concurrent-{MAX_REGISTER_ROUTE_ATTEMPTS}")
            ),
            "challenger must not overwrite concurrently modified incumbent: {:?}",
            entry.route
        );
        let latest_diag = routes
            .registration_diagnostics
            .last()
            .expect("contention diagnostic recorded");
        assert_eq!(latest_diag.outcome, RegistrationDiagnosticOutcome::Refused);
        assert_eq!(
            latest_diag.reason,
            RegistrationConflictReason::RegistrationContention
        );
    }

    #[test]
    fn default_socket_path_with_precedence() {
        use std::ffi::OsStr;
        let tmp = TempDir::new().unwrap();
        let run_user = tmp.path().join("run-user-1000");
        fs::create_dir_all(&run_user).unwrap();
        let home = tmp.path().join("home");

        assert_eq!(
            default_socket_path_with(
                Some(OsStr::new("/xdg/rt")),
                Some(&run_user),
                Some(home.as_os_str()),
            ),
            PathBuf::from("/xdg/rt/fl-wire.sock")
        );
        assert_eq!(
            default_socket_path_with(None, Some(&run_user), Some(home.as_os_str())),
            run_user.join("fl-wire.sock")
        );
        assert_eq!(
            default_socket_path_with(
                None,
                Some(&tmp.path().join("missing")),
                Some(home.as_os_str()),
            ),
            home.join(".cache/fl/wire.sock")
        );
        assert_eq!(
            default_socket_path_with(None, None, None),
            PathBuf::from("/tmp/fl-wire.sock")
        );

        #[cfg(unix)]
        {
            let uid = unsafe { libc::geteuid() };
            let other_uid = uid.wrapping_add(1);
            let run_root = tmp.path().join("run/user");
            fs::create_dir_all(&run_root).unwrap();

            assert_eq!(
                default_socket_path_for_root(None, &run_root, Some(home.as_os_str()), uid),
                home.join(".cache/fl/wire.sock")
            );

            let my_dir = run_root.join(uid.to_string());
            fs::create_dir_all(&my_dir).unwrap();
            assert_eq!(
                default_socket_path_for_root(None, &run_root, Some(home.as_os_str()), uid),
                my_dir.join("fl-wire.sock")
            );

            let other_dir = run_root.join(other_uid.to_string());
            fs::create_dir_all(&other_dir).unwrap();
            assert_eq!(
                default_socket_path_for_root(None, &run_root, Some(home.as_os_str()), other_uid),
                home.join(".cache/fl/wire.sock")
            );

            fs::remove_dir(&my_dir).unwrap();
            let real_target = tmp.path().join("real-target");
            fs::create_dir_all(&real_target).unwrap();
            std::os::unix::fs::symlink(&real_target, &my_dir).unwrap();
            assert_eq!(
                default_socket_path_for_root(None, &run_root, Some(home.as_os_str()), uid),
                home.join(".cache/fl/wire.sock")
            );
        }
    }

    fn register_backlog_recipient(
        store: &impl AgentRegistry,
        name: &str,
        replace: bool,
        at: At,
    ) -> AgentRecord {
        store
            .register_agent(RegisterAgentArgs {
                display_name: name.into(),
                email: None,
                project: "fixture".into(),
                role: AgentRole::Assistant,
                extra_areas: vec![],
                create_area: true,
                replace,
                at,
                by: "test".into(),
            })
            .unwrap()
    }

    #[test]
    fn read_ack_skips_prior_and_ambiguous_receipts_before_applying_limit() {
        let (_tmp, inner) = fault_rig();
        let at = At::from_unix_millis;
        let recipient = register_backlog_recipient(inner.store.as_ref(), "reused", false, at(1));
        let send = |subject, id, timestamp| SendWireArgs {
            id: Some(MessageId(fl_core::ids::seq_iri(id))),
            at: at(timestamp),
            ..mail("reused", subject)
        };
        let (old, old_receipts) = inner
            .store
            .send_wire_awaiting_daemon(send("prior", 1, 2))
            .unwrap();
        inner
            .store
            .retire_agent(&recipient.id, at(3), "test")
            .unwrap();
        assert_eq!(
            register_backlog_recipient(inner.store.as_ref(), "reused", true, at(4)).id,
            recipient.id
        );
        let (uncertain, uncertain_receipts) =
            inner.store.send_wire(send("ambiguous", 2, 4)).unwrap();
        let (fresh, _) = inner.store.send_wire(send("current", 3, 2)).unwrap();
        inner
            .store
            .mark_wire_awaiting_daemon(&fresh.id, at(5))
            .unwrap();

        let read = |recipient: &str, limit, ack| {
            inner
                .handle_local_request(LocalRequest::Read {
                    filter: WireFilter {
                        recipient: Some(recipient.into()),
                        unread_only: true,
                        limit,
                        ..Default::default()
                    },
                    ack,
                })
                .0
        };
        let LocalResponse::Inbox { items } = read("reused", Some(1), true) else {
            panic!("expected acknowledged inbox");
        };
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].message.id, fresh.id);
        assert_eq!(items[0].receipt.status, DeliveryStatus::Acked);
        let LocalResponse::Inbox { items } = read(recipient.id.as_str(), None, false) else {
            panic!("expected forensic inbox");
        };
        assert_eq!(items.len(), 2);
        assert_eq!(
            inner.store.list_wire_receipts(&old.id).unwrap(),
            old_receipts
        );
        assert_eq!(
            inner.store.list_wire_receipts(&uncertain.id).unwrap(),
            uncertain_receipts
        );
    }

    fn same_name_pending_receipts(
        inner: &DaemonInner<impl MessageStore + AgentRegistry + Send + Sync + 'static>,
    ) -> (WireMessage, [DeliveryReceipt; 2], At) {
        let (message, receipts) = inner
            .store
            .send_wire_awaiting_daemon(mail("reused", "two physical receipts"))
            .unwrap();
        let original = receipts.into_iter().next().unwrap();
        let sibling = DeliveryReceipt {
            recipient_id: fl_core::ids::seq_iri(42),
            ..original.with_status_update(DeliveryStatus::Delivered, true, At::from_unix_millis(11))
        };
        inner
            .store
            .import_wire_batch(&[], std::slice::from_ref(&sibling))
            .unwrap();
        let mut receipts = [original, sibling];
        receipts.sort_by(|a, b| a.recipient_id.cmp(&b.recipient_id));
        inner.admit_pending_receipts(&message, &receipts);
        let (id, queued_at) = inner
            .store
            .list_wire_awaiting_daemon()
            .unwrap()
            .pop()
            .unwrap();
        assert_eq!(id, message.id);
        lock(&inner.awaiting_daemon_state).insert(
            message.id.clone(),
            AwaitingDaemonEntry {
                unscheduled_recipients: BTreeSet::from(["reused".into()]),
                ..Default::default()
            },
        );
        (message, receipts, queued_at)
    }

    #[test]
    fn read_ack_preserves_a_same_name_sibling_outside_the_limit() {
        let rig = rig();
        let (message, [first, second], queued_at) = same_name_pending_receipts(&rig.inner);
        let read = || {
            let LocalResponse::Inbox { items } = rig
                .inner
                .handle_local_request(LocalRequest::Read {
                    filter: WireFilter {
                        recipient: Some("reused".into()),
                        unread_only: true,
                        limit: Some(1),
                        ..Default::default()
                    },
                    ack: true,
                })
                .0
            else {
                panic!("expected acknowledged inbox");
            };
            assert_eq!(items.len(), 1);
            assert_eq!(items[0].receipt.status, DeliveryStatus::Acked);
            items.into_iter().next().unwrap().receipt
        };
        assert_eq!(read().recipient_id, first.recipient_id);
        assert!(
            rig.inner
                .store
                .list_wire_receipts(&message.id)
                .unwrap()
                .contains(&second)
        );
        assert!(lock(&rig.inner.pending_by_recipient)["reused"].contains_key(&message.id));
        assert_eq!(
            rig.inner.store.list_wire_awaiting_daemon().unwrap(),
            [(message.id.clone(), queued_at)]
        );

        assert_eq!(read().recipient_id, second.recipient_id);
        assert!(!lock(&rig.inner.pending_by_recipient).contains_key("reused"));
        assert!(
            rig.inner
                .store
                .list_wire_awaiting_daemon()
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn live_peer_ack_preserves_and_relays_same_name_physical_receipts() {
        let rig = rig();
        let (message, [first, second], queued_at) = same_name_pending_receipts(&rig.inner);
        let peer_ack = |receipt: &DeliveryReceipt| {
            let ack =
                receipt.with_status_update(DeliveryStatus::Acked, false, At::from_unix_millis(12));
            rig.inner
                .process_incoming_peer_frame(
                    rig.sender,
                    PeerFrame::ReceiptUpdate {
                        receipt: ack.clone(),
                    },
                )
                .unwrap();
            assert_eq!(
                rig.observed.try_recv().unwrap(),
                PeerFrame::ReceiptUpdate { receipt: ack }
            );
        };
        peer_ack(&first);
        assert!(
            rig.inner
                .store
                .list_wire_receipts(&message.id)
                .unwrap()
                .contains(&second)
        );
        assert!(lock(&rig.inner.pending_by_recipient)["reused"].contains_key(&message.id));
        assert_eq!(
            rig.inner.store.list_wire_awaiting_daemon().unwrap(),
            [(message.id.clone(), queued_at)]
        );

        peer_ack(&second);
        assert!(!lock(&rig.inner.pending_by_recipient).contains_key("reused"));
        assert!(
            rig.inner
                .store
                .list_wire_awaiting_daemon()
                .unwrap()
                .is_empty()
        );

        peer_ack(&DeliveryReceipt {
            recipient_id: fl_core::ids::seq_iri(43),
            ..first
        });
    }

    #[test]
    fn read_ack_sibling_lookup_failure_keeps_receipts_retryable() {
        let (_tmp, inner) = fault_rig();
        let (message, [first, second], queued_at) = same_name_pending_receipts(&inner);
        let (tx, observed) = mpsc::channel();
        inner.register_peer("observer".into(), tx, 0);
        let read = || {
            inner
                .handle_local_request(LocalRequest::Read {
                    filter: WireFilter {
                        recipient: Some("reused".into()),
                        unread_only: true,
                        ..Default::default()
                    },
                    ack: true,
                })
                .0
        };
        let assert_pending = || {
            assert!(lock(&inner.pending_by_recipient)["reused"].contains_key(&message.id));
            assert_eq!(
                inner.store.list_wire_awaiting_daemon().unwrap(),
                [(message.id.clone(), queued_at.clone())]
            );
        };

        inner
            .store
            .fail_next_unscoped_inbox_read
            .store(true, Ordering::SeqCst);
        assert!(matches!(read(), LocalResponse::Error { .. }));
        assert_eq!(
            inner.store.list_wire_receipts(&message.id).unwrap(),
            [first.clone(), second.clone()]
        );
        assert!(observed.try_recv().is_err());
        assert_pending();

        lock(&inner.store.writes).extend([Fault::Forward, Fault::Error]);
        assert!(matches!(read(), LocalResponse::Error { .. }));
        let persisted = inner.store.list_wire_receipts(&message.id).unwrap();
        assert_eq!(persisted[0].recipient_id, first.recipient_id);
        assert_eq!(persisted[0].status, DeliveryStatus::Acked);
        assert_eq!(persisted[1], second);
        assert_eq!(
            observed.try_recv().unwrap(),
            PeerFrame::ReceiptUpdate {
                receipt: persisted[0].clone()
            }
        );
        assert!(observed.try_recv().is_err());
        assert_pending();

        let LocalResponse::Inbox { items } = read() else {
            panic!("expected inbox on retry");
        };
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].receipt.recipient_id, second.recipient_id);
        assert_eq!(items[0].receipt.status, DeliveryStatus::Acked);
        assert!(!lock(&inner.pending_by_recipient).contains_key("reused"));
        assert!(inner.store.list_wire_awaiting_daemon().unwrap().is_empty());
    }

    #[test]
    fn live_peer_ack_sibling_lookup_failure_keeps_receipts_retryable() {
        let (_tmp, inner) = fault_rig();
        let (message, [first, second], queued_at) = same_name_pending_receipts(&inner);
        let (tx, _source) = mpsc::channel();
        let source = inner.register_peer("source".into(), tx, 0);
        let (tx, observed) = mpsc::channel();
        inner.register_peer("observer".into(), tx, 0);
        let frame = |receipt: &DeliveryReceipt| PeerFrame::ReceiptUpdate {
            receipt: receipt.with_status_update(
                DeliveryStatus::Acked,
                false,
                At::from_unix_millis(12),
            ),
        };
        let first_frame = frame(&first);
        inner
            .process_incoming_peer_frame(source, first_frame.clone())
            .unwrap();
        assert_eq!(observed.try_recv().unwrap(), first_frame);

        let second_frame = frame(&second);
        lock(&inner.store.reads).push_back(Fault::Error);
        assert!(
            inner
                .process_incoming_peer_frame(source, second_frame.clone())
                .is_err()
        );
        assert_eq!(
            inner.store.list_wire_receipts(&message.id).unwrap()[1],
            second
        );
        assert!(observed.try_recv().is_err());
        assert!(lock(&inner.pending_by_recipient)["reused"].contains_key(&message.id));
        assert_eq!(
            inner.store.list_wire_awaiting_daemon().unwrap(),
            [(message.id.clone(), queued_at)]
        );

        inner
            .process_incoming_peer_frame(source, second_frame.clone())
            .unwrap();
        assert_eq!(observed.try_recv().unwrap(), second_frame);
        assert_eq!(
            inner.store.list_wire_receipts(&message.id).unwrap()[1].status,
            DeliveryStatus::Acked
        );
        assert!(!lock(&inner.pending_by_recipient).contains_key("reused"));
        assert!(inner.store.list_wire_awaiting_daemon().unwrap().is_empty());
    }

    #[test]
    fn peer_replayed_ack_keeps_a_same_name_sibling_and_retries_failed_cleanup() {
        for (sync, tree) in [(true, false), (false, false), (true, true), (false, true)] {
            let (tmp, inner) = fault_rig();
            let (message, [first, second], queued_at) = if tree {
                let origin = RedbStore::open(&tmp.path().join("tree-origin.redb")).unwrap();
                let (message, mut first) = tree_delivery(&origin, DeliveryStatus::Pending, 10);
                first.recipient_name = "reused".into();
                let second = DeliveryReceipt {
                    recipient_id: fl_core::ids::seq_iri(42),
                    ..first.clone()
                };
                let receipts = [first, second];
                inner
                    .store
                    .import_wire_batch(std::slice::from_ref(&message), &receipts)
                    .unwrap();
                let queued_at = now_at();
                inner
                    .store
                    .mark_wire_awaiting_daemon(&message.id, queued_at.clone())
                    .unwrap();
                inner.admit_pending_receipts(&message, &receipts);
                lock(&inner.awaiting_daemon_state).insert(
                    message.id.clone(),
                    AwaitingDaemonEntry {
                        unscheduled_recipients: BTreeSet::from(["reused".into()]),
                        ..Default::default()
                    },
                );
                (message, receipts, queued_at)
            } else {
                same_name_pending_receipts(&inner)
            };
            let (tx, _source) = mpsc::channel();
            let source = inner.register_peer("replay-source".into(), tx, 0);
            let send = |receipt: &DeliveryReceipt| {
                let receipt = receipt.with_status_update(
                    DeliveryStatus::Acked,
                    false,
                    At::from_unix_millis(12),
                );
                let frame = if sync {
                    PeerFrame::SyncBatch {
                        registry_events: Vec::new(),
                        messages: Vec::new(),
                        receipts: vec![receipt],
                        direct_delivery_proofs: None,
                    }
                } else {
                    PeerFrame::Publish {
                        message: message.clone(),
                        receipts: vec![receipt],
                        direct_delivery_proof: None,
                    }
                };
                inner.process_incoming_peer_frame(source, frame)
            };

            send(&first).unwrap();
            assert!(
                inner
                    .store
                    .list_wire_receipts(&message.id)
                    .unwrap()
                    .contains(&second)
            );
            assert!(
                lock(&inner.pending_by_recipient)
                    .get("reused")
                    .is_some_and(|rows| rows.contains_key(&message.id))
            );
            assert_eq!(
                inner.store.list_wire_awaiting_daemon().unwrap(),
                [(message.id.clone(), queued_at.clone())]
            );
            let advanced = lock(&inner.peer_sync_cursors)["replay-source"];
            lock(&inner.store.reads).push_back(Fault::Error);
            assert!(send(&second).is_err());
            assert_eq!(lock(&inner.peer_sync_cursors)["replay-source"], advanced);
            assert!(lock(&inner.pending_by_recipient)["reused"].contains_key(&message.id));

            send(&second).unwrap();
            assert!(
                inner
                    .store
                    .list_wire_receipts(&message.id)
                    .unwrap()
                    .iter()
                    .all(|receipt| receipt.status == DeliveryStatus::Acked)
            );
            assert!(!lock(&inner.pending_by_recipient).contains_key("reused"));
            assert!(inner.store.list_wire_awaiting_daemon().unwrap().is_empty());
        }
    }

    #[test]
    fn exact_ack_selects_one_receipt_and_preserves_a_same_name_sibling() {
        let (_tmp, inner) = fault_rig();
        let recipient = register_backlog_recipient(
            inner.store.as_ref(),
            "reused",
            false,
            At::from_unix_millis(1),
        );
        let (message, receipts) = inner.store.send_wire(mail("reused", "prior")).unwrap();
        let original = receipts.into_iter().next().unwrap();
        let sibling = DeliveryReceipt {
            recipient_id: fl_core::ids::seq_iri(42),
            ..original.clone()
        };
        inner
            .store
            .import_wire_batch(&[], std::slice::from_ref(&sibling))
            .unwrap();
        inner.admit_pending_receipts(&message, &[original.clone(), sibling.clone()]);
        inner
            .store
            .retire_agent(&recipient.id, At::from_unix_millis(11), "test")
            .unwrap();

        let acknowledge = |recipient_id| {
            let request = LocalRequest::AckExact {
                message_id: message.id.clone(),
                recipient_id,
            };
            let encoded = serde_json::to_value(&request).unwrap();
            assert_eq!(encoded["op"], "ack_exact");
            inner
                .handle_local_request(serde_json::from_value(encoded).unwrap())
                .0
        };
        let alias_id = fl_core::ferrowire::fallback_agent_iri("reused");
        let missing = acknowledge(alias_id.clone());
        assert!(
            matches!(missing, LocalResponse::Error { message } if message.contains(alias_id.as_str()))
        );
        let LocalResponse::Acked { receipts } = acknowledge(original.recipient_id.clone()) else {
            panic!("expected exact acknowledgment");
        };
        let [acked] = receipts.as_slice() else {
            panic!("expected one acknowledged row");
        };
        assert_eq!(acked.recipient_id, original.recipient_id);
        assert_eq!(acked.status, DeliveryStatus::Acked);
        assert_eq!(acked.attempts, original.attempts);
        assert!(lock(&inner.pending_by_recipient)["reused"].contains_key(&message.id));
        assert!(
            inner
                .store
                .list_wire_receipts(&message.id)
                .unwrap()
                .contains(&sibling)
        );

        let LocalResponse::Acked { receipts: repeated } = acknowledge(original.recipient_id) else {
            panic!("expected idempotent acknowledgment");
        };
        assert_eq!(repeated, receipts);
    }

    #[test]
    fn read_ack_fails_closed_when_admission_evidence_is_unavailable() {
        let (_tmp, inner) = fault_rig();
        let (message, receipts) = inner.store.send_wire(mail("fixture", "pending")).unwrap();
        inner
            .store
            .fail_delivery_admission_reads
            .store(true, Ordering::SeqCst);
        let (response, _) = inner.handle_local_request(LocalRequest::Read {
            filter: WireFilter {
                recipient: Some("fixture".into()),
                unread_only: true,
                ..Default::default()
            },
            ack: true,
        });
        assert!(
            matches!(response, LocalResponse::Error { .. }),
            "{response:?}"
        );
        assert_eq!(
            inner.store.list_wire_receipts(&message.id).unwrap(),
            receipts
        );
    }

    #[test]
    fn recipient_assignment_awaiting_daemon_keeps_previous_receipts_in_the_inbox() {
        let (tmp, inner) = fault_rig();
        let base = now_at().unix_millis() - 100;
        let at = |offset| At::from_unix_millis(base + offset);
        let reused = register_backlog_recipient(inner.store.as_ref(), "reused", false, at(1));
        let retired = register_backlog_recipient(inner.store.as_ref(), "retired", false, at(2));
        let sibling = register_backlog_recipient(inner.store.as_ref(), "sibling", false, at(2));
        let mut old = mail("reused", "prior assignment");
        old.at = at(3);
        let (old, old_receipts) = inner.store.send_wire_awaiting_daemon(old).unwrap();
        let mut obsolete = mail("retired", "retired assignment");
        obsolete.at = at(4);
        let (obsolete, obsolete_receipts) =
            inner.store.send_wire_awaiting_daemon(obsolete).unwrap();
        let mut mixed = mail("sibling", "mixed assignments");
        mixed.to = fl_core::ferrowire::WireAddress::All;
        mixed.at = at(4);
        let (mixed, mixed_receipts) = inner.store.send_wire_awaiting_daemon(mixed).unwrap();
        assert_eq!(mixed_receipts.len(), 3);
        for agent in [&reused, &retired] {
            inner.store.retire_agent(&agent.id, at(5), "test").unwrap();
        }
        assert_eq!(
            register_backlog_recipient(inner.store.as_ref(), "reused", true, at(6)).id,
            reused.id
        );

        let hook_path = tmp.path().join("reused.sock");
        let hook = crate::test_isolation::bind_unix_fixture(&hook_path).unwrap();
        hook.set_nonblocking(true).unwrap();
        for name in ["reused", "retired", "sibling"] {
            lock(&inner.routes).upsert_explicit(
                name,
                VendorRoute::Webhook {
                    socket_path: hook_path.clone(),
                },
                at(7),
            );
        }
        let (_, subscription) = inner.handle_local_request(LocalRequest::Subscribe {
            recipient: None,
            correlation_id: None,
        });
        let subscription = subscription.unwrap();
        let mut fresh = mail("reused", "current assignment");
        fresh.at = at(8);
        let (fresh, _) = inner.store.send_wire_awaiting_daemon(fresh).unwrap();
        inner.drain_awaiting_daemon_messages_inner(true).unwrap();
        let announced = std::iter::from_fn(|| subscription.try_recv().ok())
            .filter_map(|event| match event {
                LocalEvent::Message { message } => Some(message.id),
                _ => None,
            })
            .collect::<Vec<_>>();
        assert_eq!(announced, [mixed.id.clone(), fresh.id.clone()]);
        wait_on_recovery(|| {
            inner
                .store
                .list_wire_delivery_admissions()
                .unwrap()
                .into_iter()
                .map(|marker| marker.message_id)
                .collect::<BTreeSet<_>>()
                == BTreeSet::from([old.id.clone(), obsolete.id.clone(), mixed.id.clone()])
        });
        wait_on_recovery(|| {
            inner
                .store
                .list_wire_receipts(&mixed.id)
                .unwrap()
                .iter()
                .any(|receipt| {
                    receipt.recipient_id == sibling.id.0 && is_confirmed_receipt(receipt)
                })
                && inner
                    .store
                    .list_wire_receipts(&fresh.id)
                    .unwrap()
                    .iter()
                    .any(is_confirmed_receipt)
        });
        let received = (0..2)
            .map(|_| {
                let (mut stream, _) = hook.accept().unwrap();
                let mut envelope = String::new();
                stream.read_to_string(&mut envelope).unwrap();
                serde_json::from_str::<WireMessage>(&envelope).unwrap().id
            })
            .collect::<BTreeSet<_>>();
        assert_eq!(received, BTreeSet::from([mixed.id.clone(), fresh.id]));
        assert!(hook.accept().is_err());
        let response = inner
            .handle_local_request(LocalRequest::AckExact {
                message_id: mixed.id.clone(),
                recipient_id: sibling.id.0.clone(),
            })
            .0;
        assert!(matches!(response, LocalResponse::Acked { .. }));
        assert!(
            inner
                .store
                .list_wire_delivery_admissions()
                .unwrap()
                .iter()
                .any(|marker| marker.message_id == mixed.id)
        );
        for receipt in inner.store.list_wire_receipts(&mixed.id).unwrap() {
            if receipt.recipient_id != sibling.id.0 {
                assert!(receipt.is_unattempted());
            }
        }
        assert_eq!(
            inner.store.list_wire_receipts(&old.id).unwrap(),
            old_receipts
        );
        assert_eq!(
            inner.store.list_wire_receipts(&obsolete.id).unwrap(),
            obsolete_receipts
        );
    }

    #[test]
    fn recipient_assignment_keeps_skewed_admission_evidence_past_delivery_expiry() {
        let (_tmp, inner) = fault_rig();
        let now = now_at().unix_millis();
        let at = |offset| At::from_unix_millis(now - MAX_AWAITING_DAEMON_AGE_MS - 100 + offset);
        let recipient = register_backlog_recipient(inner.store.as_ref(), "reused", false, at(1));
        let mut args = mail("reused", "forward-skewed peer");
        args.at = At::from_unix_millis(now + 10_000);
        let peer_store = fl_core::MemStore::default();
        let (message, mut receipts) = peer_store.send_wire(args).unwrap();
        receipts[0].recipient_id = recipient.id.0.clone();
        // Admit the exact peer receipt with a known local time independent of
        // the sender clock, using the same write as the peer admission path.
        let report = inner
            .store
            .import_wire_batch_with_delivery(
                std::slice::from_ref(&message),
                &receipts,
                Some(at(2)),
                &BTreeSet::from([message.id.clone()]),
            )
            .unwrap();
        assert!(report.hosted_delivery.contains(&message.id));
        let expected_marker = [(message.id.clone(), at(2))];
        assert_eq!(
            inner.store.list_wire_awaiting_daemon().unwrap(),
            expected_marker
        );

        inner
            .store
            .retire_agent(&recipient.id, at(3), "test")
            .unwrap();
        inner.drain_awaiting_daemon_messages_inner(true).unwrap();
        assert_eq!(
            inner.store.list_wire_awaiting_daemon().unwrap(),
            expected_marker
        );
        assert!(!lock(&inner.awaiting_daemon_state).contains_key(&message.id));
        assert_eq!(
            register_backlog_recipient(inner.store.as_ref(), "reused", true, at(4)).id,
            recipient.id
        );
        // A restart reconstructs only durable markers, not any queue evidence.
        lock(&inner.awaiting_daemon_state).clear();
        inner.drain_awaiting_daemon_messages_inner(true).unwrap();
        assert_eq!(
            inner.direct_publish_proof(&message),
            Some(DirectDeliveryProof::Ambiguous)
        );
        let (observer, catchup, _) = inner
            .register_peer_with_catchup(
                crate::peer::PeerHandshakeOutcome {
                    remote_node_id: "joining".into(),
                    remote_host: "host".into(),
                    remote_last_msg_seq: 0,
                    remote_last_rcpt_seq: 0,
                    remote_last_agent_seq: 0,
                },
                0,
            )
            .unwrap();
        inner.unregister_peer(observer);
        assert!(catchup.iter().any(|frame| matches!(
            frame,
            PeerFrame::SyncBatch { messages, direct_delivery_proofs: Some(proofs), .. }
                if messages.contains(&message) && proofs.is_empty()
        )));
        let filter = WireFilter {
            recipient: Some("reused".into()),
            unread_only: true,
            ..Default::default()
        };
        let (fresh, _) = inner
            .store
            .send_wire(SendWireArgs {
                at: At::from_unix_millis(now),
                ..mail("reused", "fresh")
            })
            .unwrap();
        let LocalResponse::Inbox { items } = inner
            .handle_local_request(LocalRequest::Read { filter, ack: true })
            .0
        else {
            panic!("expected ACKed inbox");
        };
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].message.id, fresh.id);
        assert_eq!(
            inner.store.list_wire_receipts(&message.id).unwrap(),
            receipts
        );

        let response = inner
            .handle_local_request(LocalRequest::AckExact {
                message_id: message.id.clone(),
                recipient_id: recipient.id.0,
            })
            .0;
        assert!(matches!(response, LocalResponse::Acked { .. }));
        inner.drain_awaiting_daemon_messages_inner(true).unwrap();
        assert!(inner.store.list_wire_awaiting_daemon().unwrap().is_empty());
    }

    #[test]
    fn historical_peer_catchup_blocks_recipient_bodies_and_transport() {
        let rig = rig();
        let at = At::from_unix_millis;
        let recipient =
            register_backlog_recipient(rig.inner.store.as_ref(), "reused", false, at(1));
        rig.inner
            .store
            .retire_agent(&recipient.id, at(20), "test")
            .unwrap();
        register_backlog_recipient(rig.inner.store.as_ref(), "reused", true, at(30));
        let (_, subscription) = rig.inner.handle_local_request(LocalRequest::Subscribe {
            recipient: Some("reused".into()),
            correlation_id: None,
        });
        let target_events = subscription.unwrap();
        let observer_events = subscribe_all(&rig);

        let hook_path = rig._tmp.path().join("reused-peer-hook.sock");
        let hook = crate::test_isolation::bind_unix_fixture(&hook_path).unwrap();
        hook.set_nonblocking(true).unwrap();
        lock(&rig.inner.routes).upsert_explicit(
            "reused",
            VendorRoute::Webhook {
                socket_path: hook_path,
            },
            at(31),
        );
        let (mut group, group_receipts) = rig
            .source
            .send_wire(send_args("reused", "old group", 10))
            .unwrap();
        group.to = WireAddress::All;
        let (tree, tree_receipt) = tree_delivery(&rig.source, DeliveryStatus::Pending, 11);
        let (mut fresh, fresh_receipts) = rig
            .source
            .send_wire(send_args("reused", "fresh group", 40))
            .unwrap();
        let (late_direct, late_receipts) = rig
            .source
            .send_wire(mail("reused", "old direct with proof"))
            .unwrap();
        fresh.to = WireAddress::All;
        let exact = |mut receipts: Vec<DeliveryReceipt>| {
            receipts[0].recipient_id = recipient.id.0.clone();
            receipts[0].recipient_name = "reused".into();
            receipts.pop().unwrap()
        };
        let stale_group = exact(group_receipts);
        let stale_tree = exact(vec![tree_receipt]);
        let fresh_receipt = exact(fresh_receipts);
        let stale_direct = exact(late_receipts);
        rig.inner
            .process_incoming_peer_frame(
                rig.sender,
                PeerFrame::SyncBatch {
                    registry_events: Vec::new(),
                    messages: vec![
                        group.clone(),
                        tree.clone(),
                        late_direct.clone(),
                        fresh.clone(),
                    ],
                    receipts: vec![
                        stale_group.clone(),
                        stale_tree.clone(),
                        stale_direct.clone(),
                        fresh_receipt,
                    ],
                    direct_delivery_proofs: Some(vec![stale_direct.clone()]),
                },
            )
            .unwrap();

        let ids = |events: &Receiver<LocalEvent>| {
            events
                .try_iter()
                .filter_map(|event| match event {
                    LocalEvent::Message { message } => Some(message.id),
                    LocalEvent::Receipt { .. } => None,
                })
                .collect::<BTreeSet<_>>()
        };
        assert_eq!(ids(&target_events), BTreeSet::from([fresh.id.clone()]));
        assert_eq!(
            ids(&observer_events),
            BTreeSet::from([
                group.id.clone(),
                tree.id.clone(),
                late_direct.id.clone(),
                fresh.id.clone()
            ])
        );
        wait_on_recovery(|| {
            rig.inner
                .store
                .list_wire_receipts(&fresh.id)
                .unwrap()
                .iter()
                .any(is_confirmed_receipt)
                && lock(&rig.inner.dispatch_queues)
                    .get("reused")
                    .is_none_or(|queue| !queue.worker_active)
        });
        assert_eq!(
            rig.inner.store.list_wire_receipts(&group.id).unwrap(),
            [stale_group]
        );
        assert_eq!(
            rig.inner.store.list_wire_receipts(&tree.id).unwrap(),
            [stale_tree]
        );
        assert_eq!(
            rig.inner.store.list_wire_receipts(&late_direct.id).unwrap(),
            [stale_direct]
        );
        assert!(
            rig.inner
                .store
                .list_wire_awaiting_daemon()
                .unwrap()
                .is_empty()
        );
        let (mut stream, _) = hook.accept().unwrap();
        let mut payload = String::new();
        stream.read_to_string(&mut payload).unwrap();
        assert_eq!(
            serde_json::from_str::<WireMessage>(&payload).unwrap().id,
            fresh.id
        );
        assert!(hook.accept().is_err());
    }

    #[test]
    fn recipient_assignment_mixed_same_name_ids_reconcile_the_eligible_receipt() {
        check_mixed_same_name_ids(true);
    }

    #[test]
    fn recipient_assignment_settled_alias_cannot_mask_an_eligible_receipt() {
        check_mixed_same_name_ids(false);
    }

    fn check_mixed_same_name_ids(prior_pending: bool) {
        let (tmp, inner) = fault_rig();
        let at = At::from_unix_millis;
        let retired = register_backlog_recipient(inner.store.as_ref(), "alias", false, at(1));
        let mut args = mail("alias", "mixed exact recipients");
        args.to = WireAddress::All;
        let (message, receipts) = inner.store.send_wire(args).unwrap();
        let obsolete = &receipts[0];
        assert_eq!(obsolete.recipient_id, retired.id.0);
        let eligible = DeliveryReceipt {
            recipient_id: Iri::parse("urn:zz:synthetic:eligible").unwrap(),
            ..obsolete.clone()
        };
        assert!(obsolete.recipient_id < eligible.recipient_id);
        let settled = DeliveryReceipt {
            recipient_id: Iri::parse("urn:zy:synthetic:settled").unwrap(),
            status: DeliveryStatus::Acked,
            acked_at: Some(at(11)),
            ..eligible.clone()
        };
        if prior_pending {
            inner
                .store
                .import_wire_batch(&[], &[eligible.clone(), settled])
                .unwrap();
        } else {
            inner
                .store
                .update_wire_receipt_for_recipient_id(
                    &message.id,
                    &obsolete.recipient_id,
                    DeliveryStatus::Acked,
                    false,
                    at(11),
                )
                .unwrap();
            inner
                .store
                .import_wire_batch(&[], std::slice::from_ref(&eligible))
                .unwrap();
        }
        let other_receipts = || {
            inner
                .store
                .list_wire_receipts(&message.id)
                .unwrap()
                .into_iter()
                .filter(|receipt| receipt.recipient_id != eligible.recipient_id)
                .collect::<Vec<_>>()
        };
        let unchanged = other_receipts();
        inner
            .store
            .retire_agent(&retired.id, at(20), "test")
            .unwrap();

        let dispatch = |report: &mut DispatchReport| {
            inner
                .dispatch_and_propagate(
                    &message,
                    "alias",
                    at(30),
                    None,
                    &DirectDispatchAttempt::new(DirectDispatch::Existing),
                    report,
                )
                .unwrap()
                .0
        };
        let mut no_route_report = DispatchReport::default();
        let no_route = assert_no_ordinary_transport(|| dispatch(&mut no_route_report));
        assert!(matches!(no_route, DispatchOutcome::NoRoute));

        inner
            .store
            .fail_next_agent_read
            .store(true, Ordering::SeqCst);
        let mut assignment_report = DispatchReport::default();
        let deferred = assert_no_ordinary_transport(|| dispatch(&mut assignment_report));
        assert!(assignment_report.assignment_check_deferred);
        assert!(matches!(deferred, DispatchOutcome::RouteRefreshDeferred));

        lock(&inner.routes).upsert_explicit(
            "alias",
            VendorRoute::Webhook {
                socket_path: tmp.path().join("unused.sock"),
            },
            at(30),
        );
        inner
            .store
            .fail_queue_guard_reads
            .store(true, Ordering::SeqCst);
        let mut guard_report = DispatchReport::default();
        let deferred = assert_no_ordinary_transport(|| dispatch(&mut guard_report));
        assert!(matches!(deferred, DispatchOutcome::QueueGuardDeferred));
        assert_eq!(guard_report.queue_guard_deferred.as_ref(), Some(&eligible));
        inner
            .store
            .fail_queue_guard_reads
            .store(false, Ordering::SeqCst);
        inner
            .store
            .fail_runtime_reads
            .store(false, Ordering::SeqCst);

        let mut report = DispatchReport::default();
        let outcome = with_transport(Ok(()), || dispatch(&mut report));
        assert!(matches!(outcome, DispatchOutcome::Resolved));
        assert_eq!(report.route_dispatch_calls, 1);
        assert_eq!(other_receipts(), unchanged);
        let rows = inner.store.list_wire_receipts(&message.id).unwrap();
        let current = rows
            .iter()
            .find(|receipt| receipt.recipient_id == eligible.recipient_id)
            .unwrap();
        assert!(is_confirmed_receipt(current));
    }

    #[test]
    fn recipient_assignment_ambiguous_admissions_remain_available() {
        for (retired_at, resumed_at, admitted_at) in [(20, 20, 10), (30, 20, 25), (20, 30, 30)] {
            let (_tmp, inner) = fault_rig();
            let base = now_at().unix_millis() - 100;
            let at = |offset| At::from_unix_millis(base + offset);
            let agent = register_backlog_recipient(inner.store.as_ref(), "held", false, at(1));
            let mut old = mail("held", "old assignment");
            old.at = at(admitted_at);
            let (old, receipts) = inner.store.send_wire_awaiting_daemon(old).unwrap();
            inner
                .store
                .retire_agent(&agent.id, at(retired_at), "test")
                .unwrap();
            assert_eq!(
                register_backlog_recipient(inner.store.as_ref(), "held", true, at(resumed_at)).id,
                agent.id
            );
            assert_no_ordinary_transport(|| {
                let result = inner
                    .dispatch_and_propagate(
                        &old,
                        "held",
                        at(40),
                        None,
                        &DirectDispatchAttempt {
                            locally_admitted_at: Some(at(admitted_at)),
                            ..DirectDispatchAttempt::new(DirectDispatch::Existing)
                        },
                        &mut DispatchReport::default(),
                    )
                    .unwrap();
                assert!(matches!(result.0, DispatchOutcome::Resolved));
            });
            let (_, subscription) = inner.handle_local_request(LocalRequest::Subscribe {
                recipient: Some("held".into()),
                correlation_id: None,
            });
            let subscription = subscription.unwrap();
            inner.drain_awaiting_daemon_messages_inner(true).unwrap();
            assert!(subscription.try_recv().is_err());
            assert_eq!(inner.store.list_wire_receipts(&old.id).unwrap(), receipts);
            assert!(
                inner
                    .store
                    .list_wire_delivery_admissions()
                    .unwrap()
                    .iter()
                    .any(|marker| marker.message_id == old.id)
            );
            let mut fresh = mail("held", "current assignment");
            fresh.at = at(40);
            let (fresh, receipts) = inner.store.send_wire(fresh).unwrap();
            assert!(
                allows_daemon_dispatch(inner.store.as_ref(), &fresh, &receipts[0], Some(&at(40)),)
                    .unwrap()
            );
        }
    }

    #[test]
    fn recipient_assignment_notification_uses_the_checked_subscriber_audience() {
        let (_tmp, inner) = fault_rig();
        let base = now_at().unix_millis() - 100;
        let at = move |offset| At::from_unix_millis(base + offset);
        let first = register_backlog_recipient(inner.store.as_ref(), "first", false, at(1));
        let second = register_backlog_recipient(inner.store.as_ref(), "second", false, at(1));
        for name in ["first", "second"] {
            let mut args = mail(name, "old assignment");
            args.at = at(2);
            inner.store.send_wire_awaiting_daemon(args).unwrap();
        }
        let during_drain = Arc::clone(&inner);
        let views = Arc::new(Mutex::new(Vec::new()));
        let replacement_views = Arc::clone(&views);
        *lock(&inner.store.after_registry_snapshot) = Some(Box::new(move || {
            for agent in [first, second] {
                during_drain
                    .store
                    .retire_agent(&agent.id, at(3), "test")
                    .unwrap();
                register_backlog_recipient(
                    during_drain.store.as_ref(),
                    &agent.name_key,
                    true,
                    at(4),
                );
                let (_, subscription) =
                    during_drain.handle_local_request(LocalRequest::Subscribe {
                        recipient: Some(agent.name_key),
                        correlation_id: None,
                    });
                lock(&replacement_views).push(subscription.unwrap());
            }
        }));
        inner.drain_awaiting_daemon_messages_inner(true).unwrap();
        for subscription in lock(&views).iter() {
            assert!(subscription.try_recv().is_err());
        }
    }

    #[test]
    fn recipient_assignment_parked_delivery_cannot_push_to_a_reused_slot() {
        let (_tmp, inner) = fault_rig();
        let at = At::from_unix_millis;
        let agent = register_backlog_recipient(inner.store.as_ref(), "held", false, at(1));
        let (message, receipts) = inner.store.send_wire(mail("held", "old job")).unwrap();
        let (replay, replay_receipts) = inner.store.send_wire(mail("held", "old replay")).unwrap();
        inner.store.retire_agent(&agent.id, at(20), "test").unwrap();
        assert_eq!(
            register_backlog_recipient(inner.store.as_ref(), "held", true, at(30)).id,
            agent.id
        );
        lock(&inner.dispatch_queues).insert(
            "held".into(),
            RecipientDispatchQueue {
                pending: VecDeque::from([
                    QueuedDelivery {
                        admitted_recipient_id: Some(receipts[0].recipient_id.clone()),
                        locally_admitted_at: Some(at(10)),
                        ..QueuedDelivery::new(message.id.clone(), at(40))
                    },
                    QueuedDelivery::new(replay.id.clone(), at(40)),
                ]),
                worker_active: true,
                ..Default::default()
            },
        );
        assert_no_ordinary_transport(|| Arc::clone(&inner).run_recipient_queue("held".into()));
        assert_eq!(
            inner.store.list_wire_receipts(&message.id).unwrap(),
            receipts
        );
        assert_eq!(
            inner.store.list_wire_receipts(&replay.id).unwrap(),
            replay_receipts
        );
        assert!(!lock(&inner.overflow_recipients).contains("held"));
    }

    #[test]
    fn awaiting_daemon_store_marker_delivers_at_startup_on_poll_on_late_route_and_once_across_restart()
     {
        let tmp = TempDir::new().unwrap();
        let store = Arc::new(RedbStore::open(&tmp.path().join("queue.redb")).unwrap());
        // Delivery can reach the webhook before the daemon removes the durable marker.
        // Wait for the actual store condition instead of racing the dispatch worker.
        let wait_for_marker_clear = || {
            let deadline = Instant::now() + Duration::from_secs(5);
            loop {
                if store.list_wire_awaiting_daemon().unwrap().is_empty() {
                    break;
                }
                assert!(
                    Instant::now() < deadline,
                    "daemon did not clear awaiting markers"
                );
                std::thread::sleep(Duration::from_millis(10));
            }
        };
        let sock = tmp.path().join("daemon.sock");
        let routes_file = tmp.path().join("routes.json");
        RouteTable::default().save(Some(&routes_file)).unwrap();

        let hook_sock = tmp.path().join("felicia-hook.sock");
        let hook_listener = crate::test_isolation::bind_unix_fixture(&hook_sock).unwrap();
        hook_listener.set_nonblocking(true).unwrap();

        let base_ms = now_at().unix_millis();

        // 1. Pre-startup message NOT marked via `send_wire_awaiting_daemon` must NOT be replayed.
        let (ambiguous_msg, _) = store
            .send_wire(SendWireArgs {
                id: None,
                sender_id: None,
                sender_name: "felix".into(),
                sender_host: Some("node-a".into()),
                to: WireAddress::AgentName("felicia".into()),
                kind: MessageKind::Mail,
                urgency: MessageUrgency::Normal,
                durable: true,
                subject: "ambiguous".into(),
                body: "do not replay".into(),
                reply_to: None,
                thread_id: None,
                deadline_at: None,
                at: At::from_unix_millis(base_ms),
            })
            .unwrap();

        // 2. Message queued by offline client before daemon starts (and before route is registered).
        let pre_at = At::from_unix_millis(base_ms + 1);
        let (queued_pre, _) = store
            .send_wire_awaiting_daemon(SendWireArgs {
                id: None,
                sender_id: None,
                sender_name: "felix".into(),
                sender_host: Some("node-a".into()),
                to: WireAddress::AgentName("felicia".into()),
                kind: MessageKind::Mail,
                urgency: MessageUrgency::Normal,
                durable: true,
                subject: "queued-pre".into(),
                body: "deliver after route registration".into(),
                reply_to: None,
                thread_id: None,
                deadline_at: None,
                at: pre_at.clone(),
            })
            .unwrap();
        assert_eq!(
            store.list_wire_awaiting_daemon().unwrap(),
            vec![(queued_pre.id.clone(), pre_at.clone())]
        );

        // Stale marker (> 24h old) for a recipient that never registers is pruned at startup.
        let stale_at =
            At::from_unix_millis(base_ms.saturating_sub(MAX_AWAITING_DAEMON_AGE_MS + 1000));
        let (stale_unrouted, _) = store
            .send_wire_awaiting_daemon(SendWireArgs {
                id: None,
                sender_id: None,
                sender_name: "felix".into(),
                sender_host: Some("node-a".into()),
                to: WireAddress::AgentName("never-registers".into()),
                kind: MessageKind::Mail,
                urgency: MessageUrgency::Normal,
                durable: true,
                subject: "stale-unrouted".into(),
                body: "prune marker after 24h".into(),
                reply_to: None,
                thread_id: None,
                deadline_at: None,
                at: stale_at,
            })
            .unwrap();

        let mut handle = spawn_daemon(
            Arc::clone(&store),
            DaemonConfig {
                node_id: "node-q".into(),
                host: "host-q".into(),
                socket_path: sock.clone(),
                routes_path: Some(routes_file.clone()),
                home_override: Some(tmp.path().to_path_buf()),
                listen_addr: None,
                peers: vec![],
                psk: vec![],
            },
        )
        .unwrap();

        // Before `felicia` registers her route, `queued_pre`'s marker remains in the store,
        // while `stale_unrouted`'s expired marker was pruned.
        let _ = stale_unrouted;
        assert_eq!(
            store.list_wire_awaiting_daemon().unwrap(),
            vec![(queued_pre.id.clone(), pre_at)]
        );

        // Now register `felicia`'s webhook route: `queued_pre` must be delivered and marker cleared,
        // while `ambiguous_msg` stays Pending!
        let mut client = LocalClient::connect(&sock, Duration::from_secs(2)).unwrap();
        let resp = client
            .request(&LocalRequest::register(
                "felicia",
                VendorRoute::Webhook {
                    socket_path: hook_sock.clone(),
                },
                true,
            ))
            .unwrap();
        assert!(matches!(resp, LocalResponse::RouteRegistered));

        let deadline = Instant::now() + Duration::from_secs(3);
        let mut received_subjects = Vec::new();
        while Instant::now() < deadline && received_subjects.is_empty() {
            if let Ok((mut stream, _)) = hook_listener.accept() {
                let mut buf = String::new();
                let _ = stream.read_to_string(&mut buf);
                let val: serde_json::Value = serde_json::from_str(buf.trim()).unwrap();
                received_subjects.push(val["subject"].as_str().unwrap().to_string());
            } else {
                std::thread::sleep(Duration::from_millis(10));
            }
        }
        assert_eq!(received_subjects, vec!["queued-pre".to_string()]);
        wait_for_marker_clear();
        let amb_rcpts = store.list_wire_receipts(&ambiguous_msg.id).unwrap();
        assert_eq!(amb_rcpts[0].status, DeliveryStatus::Pending);
        assert_eq!(amb_rcpts[0].attempts, 0);

        // 3. A client whose socket path is wrong while the daemon runs elsewhere writes to the
        // shared store via `send_wire_awaiting_daemon`: the running daemon picks it up on poll,
        // delivers it, and clears the marker.
        let (queued_live, _) = store
            .send_wire_awaiting_daemon(SendWireArgs {
                id: None,
                sender_id: None,
                sender_name: "felix".into(),
                sender_host: Some("node-a".into()),
                to: WireAddress::AgentName("felicia".into()),
                kind: MessageKind::Mail,
                urgency: MessageUrgency::Normal,
                durable: true,
                subject: "queued-live".into(),
                body: "deliver on poll".into(),
                reply_to: None,
                thread_id: None,
                deadline_at: None,
                at: At::from_unix_millis(base_ms + 2),
            })
            .unwrap();
        let _ = queued_live;

        let deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < deadline && received_subjects.len() < 2 {
            if let Ok((mut stream, _)) = hook_listener.accept() {
                let mut buf = String::new();
                let _ = stream.read_to_string(&mut buf);
                let val: serde_json::Value = serde_json::from_str(buf.trim()).unwrap();
                received_subjects.push(val["subject"].as_str().unwrap().to_string());
            } else {
                std::thread::sleep(Duration::from_millis(10));
            }
        }
        assert_eq!(
            received_subjects,
            vec!["queued-pre".to_string(), "queued-live".to_string()]
        );
        wait_for_marker_clear();
        handle.stop();

        // 4. Crash/restart between store write and daemon pickup -> delivered once across restarts.
        let (_queued_restart, _) = store
            .send_wire_awaiting_daemon(SendWireArgs {
                id: None,
                sender_id: None,
                sender_name: "felix".into(),
                sender_host: Some("node-a".into()),
                to: WireAddress::AgentName("felicia".into()),
                kind: MessageKind::Mail,
                urgency: MessageUrgency::Normal,
                durable: true,
                subject: "queued-restart".into(),
                body: "deliver once after restart".into(),
                reply_to: None,
                thread_id: None,
                deadline_at: None,
                at: At::from_unix_millis(base_ms + 3),
            })
            .unwrap();
        assert_eq!(store.list_wire_awaiting_daemon().unwrap().len(), 1);

        let mut handle_1 = spawn_daemon(
            Arc::clone(&store),
            DaemonConfig {
                node_id: "node-q".into(),
                host: "host-q".into(),
                socket_path: sock.clone(),
                routes_path: Some(routes_file.clone()),
                home_override: Some(tmp.path().to_path_buf()),
                listen_addr: None,
                peers: vec![],
                psk: vec![],
            },
        )
        .unwrap();

        let deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < deadline && received_subjects.len() < 3 {
            if let Ok((mut stream, _)) = hook_listener.accept() {
                let mut buf = String::new();
                let _ = stream.read_to_string(&mut buf);
                let val: serde_json::Value = serde_json::from_str(buf.trim()).unwrap();
                received_subjects.push(val["subject"].as_str().unwrap().to_string());
            } else {
                std::thread::sleep(Duration::from_millis(10));
            }
        }
        assert_eq!(
            received_subjects,
            vec![
                "queued-pre".to_string(),
                "queued-live".to_string(),
                "queued-restart".to_string(),
            ]
        );
        wait_for_marker_clear();
        handle_1.stop();

        // Starting a second daemon on the same store and routes must NOT re-deliver anything.
        let mut handle_2 = spawn_daemon(
            Arc::clone(&store),
            DaemonConfig {
                node_id: "node-q".into(),
                host: "host-q".into(),
                socket_path: sock,
                routes_path: Some(routes_file),
                home_override: Some(tmp.path().to_path_buf()),
                listen_addr: None,
                peers: vec![],
                psk: vec![],
            },
        )
        .unwrap();
        std::thread::sleep(Duration::from_millis(120));
        assert!(hook_listener.accept().is_err());
        handle_2.stop();
    }

    #[test]
    fn awaiting_daemon_keeps_marker_on_schedule_failure_and_skips_unrouted_polls_and_reports_status()
     {
        let (_tmp, inner) = fault_rig();
        let now_ms = now_at().unix_millis();

        // 1. Keep-on-failure: recipient "held" has an explicit route in `fault_rig()`.
        // Force `schedule_dispatch` to fail on worker spawn and verify the store marker is retained.
        let (msg_routed, _) = inner
            .store
            .send_wire_awaiting_daemon(SendWireArgs {
                id: None,
                sender_id: None,
                sender_name: "felix".into(),
                sender_host: Some("node-a".into()),
                to: WireAddress::AgentName("held".into()),
                kind: MessageKind::Mail,
                urgency: MessageUrgency::Normal,
                durable: true,
                subject: "routed-fail-spawn".into(),
                body: "keep marker when schedule_dispatch fails".into(),
                reply_to: None,
                thread_id: None,
                deadline_at: None,
                at: At::from_unix_millis(now_ms),
            })
            .unwrap();
        inner.fail_next_worker_spawn.store(true, Ordering::SeqCst);
        inner.drain_awaiting_daemon_messages(false);
        assert_eq!(
            inner.store.list_wire_awaiting_daemon().unwrap(),
            vec![(msg_routed.id.clone(), At::from_unix_millis(now_ms))],
            "marker must remain in store when schedule_dispatch fails"
        );
        inner
            .store
            .clear_wire_awaiting_daemon(&msg_routed.id)
            .unwrap();
        lock(&inner.awaiting_daemon_state).remove(&msg_routed.id);

        // 2. Unrouted recipient: first poll reads message + receipts, discovers no route, and
        // marks the entry waiting_for_route. Subsequent periodic polls (recheck_unrouted = false)
        // must skip get_wire_message and list_wire_receipts until routes change.
        let (_msg_unrouted, _) = inner
            .store
            .send_wire_awaiting_daemon(SendWireArgs {
                id: None,
                sender_id: None,
                sender_name: "felix".into(),
                sender_host: Some("node-a".into()),
                to: WireAddress::AgentName("pull-only-persona".into()),
                kind: MessageKind::Mail,
                urgency: MessageUrgency::Normal,
                durable: true,
                subject: "unrouted".into(),
                body: "skip store reads on subsequent periodic polls".into(),
                reply_to: None,
                thread_id: None,
                deadline_at: None,
                at: At::from_unix_millis(now_ms - 5_000),
            })
            .unwrap();
        inner.drain_awaiting_daemon_messages(false);
        assert_eq!(
            inner.store.list_wire_awaiting_daemon().unwrap().len(),
            1,
            "unrouted marker stays in store while awaiting a route"
        );

        // Status snapshot surfaces aged awaiting_daemon count and age for the recipient.
        let summaries = inner.pending_recipients_snapshot(&now_at());
        let pull_summary = summaries
            .iter()
            .find(|s| s.recipient == "pull-only-persona")
            .expect("pull-only-persona should appear in pending_recipients_snapshot");
        assert_eq!(pull_summary.awaiting_daemon_count, 1);
        assert!(pull_summary.oldest_awaiting_daemon_age_ms.unwrap_or(0) >= 5_000);

        // Wait for the initial unrouted worker thread to finish before measuring the second poll.
        let worker_deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < worker_deadline {
            let active = lock(&inner.dispatch_queues)
                .get("pull-only-persona")
                .is_some_and(|q| q.worker_active);
            if !active {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }

        // Clear recorded FaultStore calls and run another periodic poll (`recheck_unrouted = false`).
        lock(&inner.store.calls).clear();
        inner.drain_awaiting_daemon_messages(false);
        let calls_on_second_poll = lock(&inner.store.calls).clone();
        assert!(
            calls_on_second_poll.is_empty(),
            "periodic poll should skip get/receipts reads for unrouted markers when routes did not change, got {calls_on_second_poll:?}"
        );
    }

    #[test]
    fn composer_occupied_zero_key_hold_auto_retries_with_backoff_and_delivers_when_cleared() {
        let (tmp, inner) = fault_rig();
        let webhook_sock = tmp.path().join("held-webhook.sock");
        let webhook_listener = crate::test_isolation::bind_unix_fixture(&webhook_sock).unwrap();
        webhook_listener.set_nonblocking(true).unwrap();
        lock(&inner.routes).upsert_explicit(
            "held",
            VendorRoute::Webhook {
                socket_path: webhook_sock,
            },
            now_at(),
        );
        let occupied_err =
            "composer_occupied_by_non_wire_input: composer holds non-wire input or active dialog; holding delivery without sending keys"
                .to_string();

        let id = with_transport(Err(occupied_err), || run_fault_job(&inner, "held"));

        // 1. Pre-paste occupied composer leaves receipt `Pending` with `attempts == 0` and fences `held`.
        let rcpts = inner.store.list_wire_receipts(&id).unwrap();
        assert_eq!(rcpts.len(), 1);
        assert_eq!(rcpts[0].status, DeliveryStatus::Pending);
        assert_eq!(
            rcpts[0].attempts, 0,
            "zero-key pre-paste occupied hold must leave attempts at 0"
        );
        assert!(lock(&inner.overflow_recipients).contains("held"));
        {
            let reprobes = lock(&inner.composer_occupied_reprobes);
            let entry = reprobes
                .get("held")
                .expect("zero-key occupied hold must schedule background reprobe");
            assert_eq!(entry.backoff, Duration::from_secs(10));
            assert_eq!(entry.next_probe_at.unix_millis(), 1 + 10_000);
            assert_eq!(entry.probes_run, 0);
        }

        // 2. While composer remains occupied (`Some(false)`), polls advance exponential backoff
        //    `10s -> 20s -> 40s -> 80s -> 120s` (capped at 2m) and send zero keys.
        let ready_flag = Arc::new(AtomicBool::new(false));
        let ready_for_hook = Arc::clone(&ready_flag);
        *lock(&inner.composer_probe_hook) = Some(Box::new(move |_, _| {
            Some(ready_for_hook.load(Ordering::SeqCst))
        }));

        // Before initial 10s backoff expires -> no probe run.
        inner.poll_composer_occupied_holds(At::from_unix_millis(10_000));
        assert_eq!(
            lock(&inner.composer_occupied_reprobes)["held"].probes_run,
            0
        );
        assert!(webhook_listener.accept().is_err());

        // Expected schedule starting at t = 1:
        // Probe 1 at 10_001 -> backoff becomes 20s, next_probe_at = 30_001
        // Probe 2 at 30_001 -> backoff becomes 40s, next_probe_at = 70_001
        // Probe 3 at 70_001 -> backoff becomes 80s, next_probe_at = 150_001
        // Probe 4 at 150_001 -> backoff becomes 120s (capped), next_probe_at = 270_001
        let expected = [
            (10_001u64, 1u32, Duration::from_secs(20), 30_001u64),
            (30_001u64, 2u32, Duration::from_secs(40), 70_001u64),
            (70_001u64, 3u32, Duration::from_secs(80), 150_001u64),
            (150_001u64, 4u32, Duration::from_secs(120), 270_001u64),
        ];
        for (poll_ms, exp_probes, exp_backoff, exp_next_ms) in expected {
            inner.poll_composer_occupied_holds(At::from_unix_millis(poll_ms));
            let entry = lock(&inner.composer_occupied_reprobes)["held"].clone();
            assert_eq!(entry.probes_run, exp_probes);
            assert_eq!(entry.backoff, exp_backoff);
            assert_eq!(entry.next_probe_at.unix_millis(), exp_next_ms);
            assert!(
                webhook_listener.accept().is_err(),
                "occupied composer probe must send zero keys"
            );
            assert!(lock(&inner.overflow_recipients).contains("held"));
        }

        // 3. Human clears draft / submits their turn (`ready_flag = true`). Next due poll at
        //    270_001 unfences `held` and delivers the held message cleanly with `attempts == 1`.
        ready_flag.store(true, Ordering::SeqCst);
        inner.poll_composer_occupied_holds(At::from_unix_millis(270_001));

        let deadline = Instant::now() + Duration::from_secs(3);
        loop {
            let rcpts = inner.store.list_wire_receipts(&id).unwrap();
            if rcpts[0].status == DeliveryStatus::Acked {
                assert_eq!(
                    rcpts[0].attempts, 1,
                    "auto-retried delivery after zero-key hold must complete with attempts == 1"
                );
                break;
            }
            assert!(
                Instant::now() < deadline,
                "timed out waiting for auto-retried delivery of {id}"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(
            webhook_listener.accept().is_ok(),
            "expected exactly one delivery after composer became ready"
        );
        assert!(
            !lock(&inner.overflow_recipients).contains("held"),
            "recipient must be unfenced after auto-retry succeeds"
        );
        assert!(
            !lock(&inner.composer_occupied_reprobes).contains_key("held"),
            "reprobe state must be cleared once delivery resolves"
        );
    }

    #[test]
    fn composer_occupied_unobservable_probe_none_fails_closed_and_sends_no_keys() {
        let (_tmp, inner) = fault_rig();
        let occupied_err =
            "composer_occupied_by_non_wire_input: composer holds non-wire input or active dialog; holding delivery without sending keys"
                .to_string();
        let id = with_transport(Err(occupied_err), || run_fault_job(&inner, "held"));
        let rcpts = inner.store.list_wire_receipts(&id).unwrap();
        assert_eq!(rcpts[0].status, DeliveryStatus::Pending);
        assert_eq!(rcpts[0].attempts, 0);
        assert!(lock(&inner.overflow_recipients).contains("held"));

        // Probe cannot observe the composer (`None`): fence must stay, no dispatch, no keys.
        *lock(&inner.composer_probe_hook) = Some(Box::new(|_, _| None));
        with_transport(Ok(()), || {
            inner.poll_composer_occupied_holds(At::from_unix_millis(60_000));
            assert_eq!(
                TRANSPORT_CALLS.with(|n| n.get()),
                0,
                "unobservable composer probe (None) must not re-dispatch or send keys"
            );
            assert!(lock(&inner.overflow_recipients).contains("held"));
        });
        let rcpts = inner.store.list_wire_receipts(&id).unwrap();
        assert_eq!(rcpts[0].status, DeliveryStatus::Pending);
        assert_eq!(rcpts[0].attempts, 0);
    }

    #[test]
    fn composer_occupied_route_missing_probe_counts_toward_max_and_logs() {
        let (_tmp, inner) = fault_rig();
        let occupied_err =
            "composer_occupied_by_non_wire_input: composer holds non-wire input or active dialog; holding delivery without sending keys"
                .to_string();
        let _id = with_transport(Err(occupied_err), || run_fault_job(&inner, "held"));
        assert!(lock(&inner.composer_occupied_reprobes).contains_key("held"));
        // Route disappears before the first reprobe is due.
        lock(&inner.routes).entries.remove("held");
        let _ = take_warnings();

        inner.poll_composer_occupied_holds(At::from_unix_millis(10_001));
        assert_eq!(
            lock(&inner.composer_occupied_reprobes)["held"].probes_run,
            1,
            "route-missing probe must count toward COMPOSER_OCCUPIED_MAX_REPROBES"
        );
        let warnings = take_warnings();
        assert!(
            warnings
                .iter()
                .any(|w| w.contains("composer-occupied reprobe 1/")
                    && w.contains("held")
                    && w.contains("no route")),
            "route-missing probe must be logged via warn, got {warnings:?}"
        );

        // Drive the entry to exhaustion following its own schedule; further polls do nothing.
        loop {
            let entry = lock(&inner.composer_occupied_reprobes)["held"].clone();
            if entry.probes_run >= COMPOSER_OCCUPIED_MAX_REPROBES {
                break;
            }
            inner.poll_composer_occupied_holds(entry.next_probe_at.clone());
        }
        assert_eq!(
            lock(&inner.composer_occupied_reprobes)["held"].probes_run,
            COMPOSER_OCCUPIED_MAX_REPROBES
        );
        let entry = lock(&inner.composer_occupied_reprobes)["held"].clone();
        inner.poll_composer_occupied_holds(entry.next_probe_at.clone());
        assert_eq!(
            lock(&inner.composer_occupied_reprobes)["held"].probes_run,
            COMPOSER_OCCUPIED_MAX_REPROBES,
            "exhausted route-missing entry must not probe further"
        );
    }

    #[test]
    fn composer_occupied_exhausted_log_carries_only_recognised_payload() {
        assert_eq!(COMPOSER_OCCUPIED_MAX_REPROBES, 16);
        for (err_text, recognised) in [
            (
                "composer_occupied_by_non_wire_input: composer_occupied: composer holds \"/clear\"; repair: Backspace, then Ctrl-U; holding delivery without sending keys",
                Some("/clear"),
            ),
            (
                "composer_occupied_by_non_wire_input: composer holds owner secret draft; holding delivery without sending keys",
                None,
            ),
        ] {
            let (_tmp, inner) = fault_rig();
            let _id = with_transport(Err(err_text.to_string()), || run_fault_job(&inner, "held"));
            {
                let entry = &lock(&inner.composer_occupied_reprobes)["held"];
                assert_eq!(entry.recognised_payload, recognised, "{err_text}");
            }
            lock(&inner.routes).entries.remove("held");
            let _ = take_warnings();
            loop {
                let entry = lock(&inner.composer_occupied_reprobes)["held"].clone();
                if entry.probes_run >= COMPOSER_OCCUPIED_MAX_REPROBES {
                    break;
                }
                inner.poll_composer_occupied_holds(entry.next_probe_at.clone());
            }
            let warnings = take_warnings();
            let exhausted: Vec<_> = warnings
                .iter()
                .filter(|w| w.contains("reprobes exhausted"))
                .collect();
            assert_eq!(exhausted.len(), 1, "{warnings:?}");
            if let Some(payload) = recognised {
                assert!(
                    exhausted[0].contains(&format!("holds \"{payload}\"")),
                    "{exhausted:?}"
                );
                assert!(
                    exhausted[0].contains("Backspace, then Ctrl-U"),
                    "{exhausted:?}"
                );
            } else {
                assert!(!exhausted[0].contains("holds \""), "{exhausted:?}");
                assert!(
                    !exhausted[0].contains("owner secret draft"),
                    "{exhausted:?}"
                );
            }
        }
    }

    #[test]
    fn composer_occupied_fresh_hold_does_not_rearm_exhausted_reprobe_entry() {
        let (_tmp, inner) = fault_rig();
        let occupied_err =
            "composer_occupied_by_non_wire_input: composer holds non-wire input or active dialog; holding delivery without sending keys"
                .to_string();
        let _id = with_transport(Err(occupied_err), || run_fault_job(&inner, "held"));
        {
            let mut reprobes = lock(&inner.composer_occupied_reprobes);
            let entry = reprobes.get_mut("held").expect("reprobe entry");
            entry.probes_run = COMPOSER_OCCUPIED_MAX_REPROBES;
            entry.backoff = COMPOSER_OCCUPIED_REPROBE_MAX_BACKOFF;
            entry.next_probe_at = At::from_unix_millis(999_999);
        }
        // A fresh zero-key hold (e.g. from a reprobe's own dispatch) must NOT reset an
        // exhausted entry, or the 16-probe bound defeats itself.
        inner.schedule_composer_occupied_reprobe("held", &At::from_unix_millis(500_000), None);
        let entry = lock(&inner.composer_occupied_reprobes)["held"].clone();
        assert_eq!(
            entry.probes_run, COMPOSER_OCCUPIED_MAX_REPROBES,
            "fresh hold must not reset exhausted entry"
        );
        // Only an explicit reset (new message / read / ack) re-arms it.
        inner.reset_composer_occupied_reprobe("held", &At::from_unix_millis(500_000));
        let entry = lock(&inner.composer_occupied_reprobes)["held"].clone();
        assert_eq!(
            entry.probes_run, 0,
            "explicit reset must re-arm exhausted entry"
        );
        assert_eq!(entry.backoff, COMPOSER_OCCUPIED_REPROBE_INITIAL_BACKOFF);
        assert_eq!(entry.next_probe_at.unix_millis(), 510_000);

        // A non-exhausted entry is only rescheduled, not reset.
        {
            let mut reprobes = lock(&inner.composer_occupied_reprobes);
            reprobes.get_mut("held").unwrap().probes_run = 3;
        }
        inner.schedule_composer_occupied_reprobe("held", &At::from_unix_millis(600_000), None);
        let entry = lock(&inner.composer_occupied_reprobes)["held"].clone();
        assert_eq!(entry.probes_run, 3, "live entry must keep its probe count");
    }

    #[test]
    fn composer_occupied_new_hold_overwrites_recognised_payload() {
        let (_tmp, inner) = fault_rig();
        let clear_err = "composer_occupied_by_non_wire_input: composer_occupied: composer holds \"/clear\"; repair: Backspace, then Ctrl-U; holding delivery without sending keys".to_string();
        let _id = with_transport(Err(clear_err), || run_fault_job(&inner, "held"));
        assert_eq!(
            lock(&inner.composer_occupied_reprobes)["held"].recognised_payload,
            Some("/clear")
        );
        // Unrecognised hold clears the stale "/clear".
        inner.schedule_composer_occupied_reprobe("held", &At::from_unix_millis(500_000), None);
        assert_eq!(
            lock(&inner.composer_occupied_reprobes)["held"].recognised_payload,
            None,
            "unrecognised hold must clear stale recognised payload"
        );
        // Recognised hold overwrites with the new payload.
        inner.schedule_composer_occupied_reprobe(
            "held",
            &At::from_unix_millis(600_000),
            Some("/new"),
        );
        assert_eq!(
            lock(&inner.composer_occupied_reprobes)["held"].recognised_payload,
            Some("/new")
        );
        inner.schedule_composer_occupied_reprobe("held", &At::from_unix_millis(700_000), None);
        assert_eq!(
            lock(&inner.composer_occupied_reprobes)["held"].recognised_payload,
            None
        );
    }

    #[test]
    fn composer_occupied_reset_preserves_recognised_payload_through_exhaustion() {
        let (_tmp, inner) = fault_rig();
        let clear_err = "composer_occupied_by_non_wire_input: composer_occupied: composer holds \"/clear\"; repair: Backspace, then Ctrl-U; holding delivery without sending keys".to_string();
        let _id = with_transport(Err(clear_err), || run_fault_job(&inner, "held"));
        assert_eq!(
            lock(&inner.composer_occupied_reprobes)["held"].recognised_payload,
            Some("/clear")
        );
        // Reset (new message / read / ack) re-arms but must not erase the payload.
        inner.reset_composer_occupied_reprobe("held", &At::from_unix_millis(500_000));
        {
            let entry = &lock(&inner.composer_occupied_reprobes)["held"];
            assert_eq!(entry.probes_run, 0);
            assert_eq!(entry.recognised_payload, Some("/clear"));
        }
        lock(&inner.routes).entries.remove("held");
        let _ = take_warnings();
        loop {
            let entry = lock(&inner.composer_occupied_reprobes)["held"].clone();
            if entry.probes_run >= COMPOSER_OCCUPIED_MAX_REPROBES {
                break;
            }
            inner.poll_composer_occupied_holds(entry.next_probe_at.clone());
        }
        let warnings = take_warnings();
        let exhausted: Vec<_> = warnings
            .iter()
            .filter(|w| w.contains("reprobes exhausted"))
            .collect();
        assert_eq!(exhausted.len(), 1, "{warnings:?}");
        assert!(exhausted[0].contains("; holds \"/clear\""), "{exhausted:?}");
    }

    #[test]
    fn composer_occupied_with_nonzero_attempts_never_auto_retries_without_explicit_ack() {
        let (_tmp, inner) = fault_rig();
        let post_paste_occupied_err =
            "composer_occupied_by_non_wire_input: composer holds non-wire input after paste; aborting Enter retries"
                .to_string();

        let id = with_transport(Err(post_paste_occupied_err), || {
            run_fault_job(&inner, "held")
        });

        let rcpts = inner.store.list_wire_receipts(&id).unwrap();
        assert_eq!(rcpts[0].status, DeliveryStatus::Pending);
        assert_eq!(
            rcpts[0].attempts, 1,
            "post-paste occupied error must record attempts == 1 because keys were sent"
        );
        assert!(lock(&inner.overflow_recipients).contains("held"));
        assert!(
            !lock(&inner.composer_occupied_reprobes).contains_key("held"),
            "unconfirmed paste (attempts > 0) must never schedule background auto-retry"
        );

        *lock(&inner.composer_probe_hook) = Some(Box::new(|_, _| Some(true)));
        with_transport(Ok(()), || {
            inner.poll_composer_occupied_holds(At::from_unix_millis(60_000));
            assert_eq!(
                TRANSPORT_CALLS.with(|n| n.get()),
                0,
                "unconfirmed paste (attempts > 0) must not be re-dispatched by background poll"
            );
            assert!(lock(&inner.overflow_recipients).contains("held"));
        });
    }
}

#[cfg(all(test, target_os = "linux"))]
mod hydration_peer_review_tests {
    use super::*;
    use std::io::{BufRead, BufReader};
    use std::os::unix::process::CommandExt;
    use std::process::{Command, Stdio};

    #[test]
    fn verified_replacement_ignores_unrelated_incumbent_but_not_child_caller() {
        let tmp = tempfile::tempdir().unwrap();
        for vendor in ["claude", "agy"] {
            let bin = tmp.path().join(vendor);
            std::os::unix::fs::symlink("/bin/sh", &bin).unwrap();
            let mut process = Command::new(&bin).args(["-c", "sh -c 'echo HOOK:$$; sleep 60; :' & \"$1\" -c 'echo CHILD:$$; sleep 60; :' & wait", "_", bin.to_str().unwrap()])
                .stdout(Stdio::piped()).process_group(0).spawn().unwrap();
            let pid = process.id();
            let mut hook = None;
            let mut child = None;
            for line in BufReader::new(process.stdout.take().unwrap()).lines() {
                let line = line.unwrap();
                if let Some(id) = line.strip_prefix("HOOK:") {
                    hook = id.parse::<u32>().ok();
                }
                if let Some(id) = line.strip_prefix("CHILD:") {
                    child = id.parse::<u32>().ok();
                }
                if hook.is_some() && child.is_some() {
                    break;
                }
            }
            let route = if vendor == "claude" {
                VendorRoute::Claude {
                    pid,
                    session_id: "new".into(),
                    socket_path: tmp.path().join("new.sock"),
                    key_path: None,
                }
            } else {
                VendorRoute::Agy {
                    conversation_id: "new".into(),
                    ls_pid: Some(std::process::id()),
                    ls_address: None,
                    csrf_token: None,
                    agentapi_exe: None,
                }
            };
            let mut table = crate::identity::RouteTable::default();
            table.upsert_explicit_with_meta(
                "ada",
                VendorRoute::Claude {
                    pid: std::process::id(),
                    session_id: "old".into(),
                    socket_path: tmp.path().join("old.sock"),
                    key_path: None,
                },
                At::from_unix_millis(1),
                None,
                None,
                false,
            );
            let incumbent = table.get("ada");
            let peer = |pid| PeerCred {
                pid: Some(pid),
                ppid: None,
                start_time: crate::identity::proc_start_time_ticks(pid),
            };
            let reference = Some((pid, crate::identity::proc_start_time_ticks(pid)));
            let genuine = verify_peer_cred_for_hosted_claim(
                peer(hook.unwrap()),
                reference,
                true,
                &route,
                Some("gen"),
                incumbent,
                false,
            );
            let nested = verify_peer_cred_for_hosted_claim(
                peer(child.unwrap()),
                reference,
                true,
                &route,
                Some("gen"),
                incumbent,
                false,
            );
            let untrusted = verify_peer_cred_for_hosted_claim(
                peer(hook.unwrap()),
                None,
                true,
                &route,
                Some("gen"),
                incumbent,
                false,
            );
            unsafe {
                libc::kill(-(pid as i32), libc::SIGKILL);
            }
            let _ = process.wait();
            assert!(genuine, "{vendor} genuine replacement");
            assert!(!nested, "{vendor} nested child");
            assert!(
                !untrusted,
                "{vendor} incumbent requires independently proven replacement"
            );
        }
    }
}
