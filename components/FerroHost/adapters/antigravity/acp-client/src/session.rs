//! Zero-deadlock reader/writer ACP session controller (`AcpSession`), strict `launch` /
//! `resume` / `load` handshakes, live config updates, and pluggable read-only replay loader.

use std::collections::{HashMap, HashSet, VecDeque};
use std::fmt;
use std::io::{self, Write};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use ferrohost_antigravity_acp_protocol::{
    AcpAgentCapabilities, AcpLaunchPosture, AcpOperationSupport, AcpPermissionRequest,
    AcpProtocolError, AcpSessionConfig, AcpSessionId, AcpSessionUpdate, AcpSessionUpdateKind,
    AcpStopReason, AcpToolCallStatus, AcpTurnTracker, AcpTurnUsage, ERR_AUTH_REQUIRED,
    ERR_INVALID_PARAMS, ERR_METHOD_NOT_FOUND, ERR_SESSION_NOT_FOUND, IncomingMessage,
    InitializeResult, PendingAcpPermission, PromptResult, RpcErrorObject, RpcId, SessionListResult,
    decode_incoming_line, decode_permission_request, decode_prompt_result,
    decode_session_list_result, decode_session_load_result, decode_session_new_result,
    decode_session_resume_result, decode_session_update, decode_set_config_option_result,
    encode_initialize, encode_session_close, encode_session_list, encode_session_load,
    encode_session_new, encode_session_prompt, encode_session_resume, encode_set_config_option,
    encode_set_mode, prompt_meta_with_request_id, verify_required_capabilities,
};
use ferrohost_contracts::interactive::{
    InteractiveOperation, PermissionDecision, PermissionRequest, Qualification, TurnRequest,
    exact_resume_id, require_operation,
};
use ferrohost_contracts::{AdapterIdentityBinding, AttachOrResumeRequest, TurnDeliveryOutcome};
use serde_json::Value;

use crate::error::AcpClientError;
use crate::process::{
    AcpLaunchConfig, AcpProcessControl, AcpTransport, DEFAULT_SHUTDOWN_GRACE,
    PIPE_DRAIN_JOIN_GRACE, SupervisedStdioChild, ThreadDoneGuard, join_thread_bounded,
    read_acp_frame_line,
};

/// Canonical FerroHost vendor identifier for Antigravity.
pub const VENDOR_ID: &str = "antigravity";

/// Client name reported during the ACP `initialize` handshake.
pub const ACP_CLIENT_NAME: &str = "ferrohost-antigravity-acp-client";

/// Client version reported during the ACP `initialize` handshake.
pub const ACP_CLIENT_VERSION: &str = env!("CARGO_PKG_VERSION");

const MAX_COMPLETED_PROMPTS: usize = 64;
const MAX_PENDING_CONFIG_RPCS: usize = 64;

static NEXT_CONN_ID: AtomicU64 = AtomicU64::new(1);

/// Mode used when reattaching to an existing persisted Antigravity ACP session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AcpResumeMode {
    /// Reattach without replaying historical turns (`session/resume`).
    Resume,
    /// Reattach and replay historical turns (`session/load`), seeding the tracker with prior
    /// message IDs and terminal tools.
    Load,
}

/// Pluggable read-only replay loader invoked by [`ferrohost_contracts::interactive::TurnReconciliation`].
///
/// Implementations MUST be strictly read-only: they may call `initialize` and `session/load`,
/// and MUST NEVER call `session/prompt` or `session/new`.
pub trait ReconcileReplayLoader: fmt::Debug + Send + Sync {
    fn load_replay(
        &self,
        config: &AcpLaunchConfig,
        session_id: &AcpSessionId,
        timeout: Duration,
    ) -> Result<Vec<AcpSessionUpdate>, AcpClientError>;
}

/// Default read-only [`ReconcileReplayLoader`] that spawns a fresh isolated supervised stdio
/// process, runs `initialize` + `session/load`, collects all replayed `session/update` frames,
/// and tears the helper process down without ever sending `session/prompt` or `session/new`.
#[derive(Debug, Default, Clone, Copy)]
pub struct StdioReconcileReplayLoader;

impl StdioReconcileReplayLoader {
    pub fn new() -> Self {
        Self
    }
}

impl ReconcileReplayLoader for StdioReconcileReplayLoader {
    fn load_replay(
        &self,
        config: &AcpLaunchConfig,
        session_id: &AcpSessionId,
        timeout: Duration,
    ) -> Result<Vec<AcpSessionUpdate>, AcpClientError> {
        let sanitized = config.sanitized_for_read_only_replay();
        sanitized.validate()?;
        let transport = SupervisedStdioChild::spawn(&sanitized)?;
        load_replay_over_transport(transport, &sanitized, session_id, timeout)
    }
}

/// Execute the read-only `initialize` -> `session/load` -> collect replay -> shutdown sequence
/// over an arbitrary [`AcpTransport`] (used both by [`StdioReconcileReplayLoader`] and offline
/// tests).
pub fn load_replay_over_transport(
    transport: AcpTransport,
    config: &AcpLaunchConfig,
    session_id: &AcpSessionId,
    timeout: Duration,
) -> Result<Vec<AcpSessionUpdate>, AcpClientError> {
    let sanitized = config.sanitized_for_read_only_replay();
    sanitized.validate()?;
    let deadline = make_deadline("reconcile_load", timeout)?;
    let conn = RawConnection::start(transport)?;

    let init = conn.run_initialize(deadline)?;
    verify_required_capabilities(&init)?;

    conn.enable_replay_buffering();
    let cwd = sanitized.cwd_str()?;
    let rpc_id = conn.allocate_rpc_id();
    let frame = encode_session_load(rpc_id.clone(), session_id, cwd, &sanitized.mcp_servers)?;
    let result = conn.call_rpc_with_id(rpc_id, frame, "session/load", deadline)?;
    let load_res = decode_session_load_result(&result)?;
    if let Some(returned_id) = &load_res.session_id
        && returned_id != session_id
    {
        return Err(AcpClientError::IdentityMismatch(format!(
            "session/load returned `{returned_id}`, expected `{session_id}`"
        )));
    }
    let replayed = conn.take_replayed_updates()?;
    conn.shutdown();
    Ok(replayed)
}

/// Non-blocking handle returned by [`AcpSession::start_turn`] so callers can observe `Busy`,
/// issue `TurnInterrupt::interrupt`, or answer permissions while a prompt is in flight.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActiveTurnHandle {
    pub(crate) conn_id: u64,
    pub(crate) rpc_id: RpcId,
    pub(crate) request_id: String,
}

impl ActiveTurnHandle {
    pub fn rpc_id(&self) -> &RpcId {
        &self.rpc_id
    }

    pub fn request_id(&self) -> &str {
        &self.request_id
    }
}

/// Deadline-bounded serialization mutex (used for serializing concurrent config mutations
/// without risking unbounded blocking past caller deadlines).
pub(crate) struct DeadlineLock {
    held: Mutex<bool>,
    cvar: Condvar,
}

pub(crate) struct DeadlineLockGuard<'a> {
    parent: &'a DeadlineLock,
}

impl DeadlineLock {
    fn new() -> Self {
        Self {
            held: Mutex::new(false),
            cvar: Condvar::new(),
        }
    }

    fn lock_until(
        &self,
        stage: &'static str,
        deadline: Instant,
    ) -> Result<DeadlineLockGuard<'_>, AcpClientError> {
        let started = Instant::now();
        let mut guard = self.held.lock().unwrap_or_else(|e| e.into_inner());
        while *guard {
            let now = Instant::now();
            if now >= deadline {
                let timeout_ms = u64::try_from(now.saturating_duration_since(started).as_millis())
                    .unwrap_or(u64::MAX);
                return Err(AcpClientError::Timeout {
                    stage: stage.to_owned(),
                    timeout_ms,
                });
            }
            let (new_guard, _) = self
                .cvar
                .wait_timeout(guard, deadline - now)
                .unwrap_or_else(|e| e.into_inner());
            guard = new_guard;
        }
        *guard = true;
        Ok(DeadlineLockGuard { parent: self })
    }
}

impl Drop for DeadlineLockGuard<'_> {
    fn drop(&mut self) {
        let mut guard = self.parent.held.lock().unwrap_or_else(|e| e.into_inner());
        *guard = false;
        self.parent.cvar.notify_one();
    }
}

/// Error returned when writing one or more NDJSON frames fails, preserving whether partial bytes
/// may already have been written into the pipe (which desynchronizes framing and requires retiring
/// the stream).
#[derive(Debug)]
pub(crate) struct WriteFrameError {
    pub(crate) error: AcpClientError,
    pub(crate) partial_bytes_written: bool,
}

struct WriteDeadlineGuard<'a>(&'a dyn AcpProcessControl);

impl Drop for WriteDeadlineGuard<'_> {
    fn drop(&mut self) {
        self.0.set_write_deadline(None);
    }
}

struct WriterLockState {
    writer: Option<Box<dyn Write + Send>>,
    in_use: bool,
    closed: bool,
}

/// Deadline-bounded, non-blocking-shutdown-safe writer serializer.
///
/// The internal lock is ONLY held for nanoseconds while taking/returning the boxed writer, so
/// [`Self::close`] NEVER blocks on an in-flight wedged write and [`Self::acquire`] ALWAYS honors
/// caller deadlines.
pub(crate) struct BoundedWriter {
    inner: Mutex<WriterLockState>,
    cvar: Condvar,
}

pub(crate) struct WriterLease<'a> {
    parent: &'a BoundedWriter,
    writer: Option<Box<dyn Write + Send>>,
}

impl BoundedWriter {
    fn new(writer: Box<dyn Write + Send>) -> Self {
        Self {
            inner: Mutex::new(WriterLockState {
                writer: Some(writer),
                in_use: false,
                closed: false,
            }),
            cvar: Condvar::new(),
        }
    }

    pub(crate) fn acquire(
        &self,
        stage: &'static str,
        deadline: Option<Instant>,
    ) -> Result<WriterLease<'_>, AcpClientError> {
        let started = Instant::now();
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        loop {
            if guard.closed {
                return Err(AcpClientError::Exited("ACP stdin is closed".to_owned()));
            }
            if !guard.in_use {
                let Some(writer) = guard.writer.take() else {
                    return Err(AcpClientError::Exited("ACP stdin is closed".to_owned()));
                };
                guard.in_use = true;
                return Ok(WriterLease {
                    parent: self,
                    writer: Some(writer),
                });
            }
            match deadline {
                Some(dl) => {
                    let now = Instant::now();
                    if now >= dl {
                        let timeout_ms =
                            u64::try_from(now.saturating_duration_since(started).as_millis())
                                .unwrap_or(u64::MAX);
                        return Err(AcpClientError::Timeout {
                            stage: stage.to_owned(),
                            timeout_ms,
                        });
                    }
                    let (new_guard, _) = self
                        .cvar
                        .wait_timeout(guard, dl - now)
                        .unwrap_or_else(|e| e.into_inner());
                    guard = new_guard;
                }
                None => {
                    guard = self.cvar.wait(guard).unwrap_or_else(|e| e.into_inner());
                }
            }
        }
    }

    /// Close stdin without ever blocking on a wedged writer: drops the writer immediately if idle,
    /// otherwise marks it closed so the active lease drops it on release and all waiters wake up.
    pub(crate) fn close(&self) {
        let taken = {
            let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            guard.closed = true;
            self.cvar.notify_all();
            guard.writer.take()
        };
        drop(taken);
    }
}

impl WriterLease<'_> {
    pub(crate) fn write_frame_until(
        &mut self,
        frame: &str,
        control: &dyn AcpProcessControl,
        stage: &'static str,
        deadline: Option<Instant>,
    ) -> Result<(), WriteFrameError> {
        let mut payload = Vec::with_capacity(frame.len().saturating_add(1));
        payload.extend_from_slice(frame.as_bytes());
        payload.push(b'\n');
        self.write_payload_until(&payload, control, stage, deadline)
    }

    pub(crate) fn write_frames_until(
        &mut self,
        frames: &[String],
        control: &dyn AcpProcessControl,
        stage: &'static str,
        deadline: Option<Instant>,
    ) -> Result<(), WriteFrameError> {
        let total_len: usize = frames.iter().map(|f| f.len().saturating_add(1)).sum();
        let mut payload = Vec::with_capacity(total_len);
        for frame in frames {
            payload.extend_from_slice(frame.as_bytes());
            payload.push(b'\n');
        }
        self.write_payload_until(&payload, control, stage, deadline)
    }

    fn write_payload_until(
        &mut self,
        payload: &[u8],
        control: &dyn AcpProcessControl,
        stage: &'static str,
        deadline: Option<Instant>,
    ) -> Result<(), WriteFrameError> {
        let started = Instant::now();
        if let Some(dl) = deadline
            && started >= dl
        {
            return Err(WriteFrameError {
                error: AcpClientError::Timeout {
                    stage: stage.to_owned(),
                    timeout_ms: 0,
                },
                partial_bytes_written: false,
            });
        }

        let Some(writer) = self.writer.as_mut() else {
            return Err(WriteFrameError {
                error: AcpClientError::Exited("ACP stdin is closed".to_owned()),
                partial_bytes_written: false,
            });
        };

        control.set_write_deadline(deadline);
        let _dl_guard = WriteDeadlineGuard(control);

        let mut written = 0usize;
        while written < payload.len() {
            match writer.write(&payload[written..]) {
                Ok(0) => {
                    return Err(WriteFrameError {
                        error: AcpClientError::Transport(
                            "ACP stdin closed unexpectedly (wrote 0 bytes)".to_owned(),
                        ),
                        partial_bytes_written: written > 0,
                    });
                }
                Ok(n) => written += n,
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                Err(err) if err.kind() == io::ErrorKind::TimedOut => {
                    let timeout_ms =
                        u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
                    return Err(WriteFrameError {
                        error: AcpClientError::Timeout {
                            stage: stage.to_owned(),
                            timeout_ms,
                        },
                        partial_bytes_written: written > 0,
                    });
                }
                Err(err) => {
                    return Err(WriteFrameError {
                        error: AcpClientError::Transport(format!(
                            "failed writing ACP frame: {err}"
                        )),
                        partial_bytes_written: written > 0,
                    });
                }
            }
        }

        writer.flush().map_err(|err| WriteFrameError {
            error: if err.kind() == io::ErrorKind::TimedOut {
                AcpClientError::Timeout {
                    stage: stage.to_owned(),
                    timeout_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
                }
            } else {
                AcpClientError::Transport(format!("failed flushing ACP frame: {err}"))
            },
            partial_bytes_written: !payload.is_empty(),
        })
    }
}

impl Drop for WriterLease<'_> {
    fn drop(&mut self) {
        let discard = {
            let mut guard = self.parent.inner.lock().unwrap_or_else(|e| e.into_inner());
            guard.in_use = false;
            let writer = self.writer.take();
            let discard = if guard.closed {
                writer
            } else {
                guard.writer = writer;
                None
            };
            self.parent.cvar.notify_all();
            discard
        };
        drop(discard);
    }
}

#[derive(Debug, Clone)]
pub(crate) enum RpcReply {
    Result(Value),
    Error(RpcErrorObject),
}

#[derive(Debug, Clone)]
pub(crate) enum PromptCompletion {
    Accepted {
        turn_id: Option<String>,
        result: PromptResult,
    },
    Rejected {
        reason: String,
    },
    OutcomeUnknown {
        stage: String,
        message: String,
    },
}

#[derive(Debug, Clone)]
pub(crate) struct TrackedPermission {
    pub(crate) rpc_id: RpcId,
    pub(crate) tool_call_id: String,
    pub(crate) prompt_rpc_id: Option<RpcId>,
    pub(crate) turn_cancelled_seq: u64,
    pub(crate) contract_request: PermissionRequest,
    pub(crate) acp_request: AcpPermissionRequest,
}

#[derive(Debug, Clone)]
pub(crate) struct InFlightPermissionResponse {
    pub(crate) tool_call_id: String,
    pub(crate) decision: PermissionDecision,
    pub(crate) confirmed: bool,
}

#[derive(Debug, Clone)]
pub(crate) enum PendingConfigRpc {
    SetConfigOption,
    SetMode {
        requested_mode: String,
        notification_mode_version_at_send: u64,
        set_mode_seq: u64,
    },
}

#[derive(Debug, Clone)]
pub(crate) enum ConfigRpcApplied {
    ConfigOption(Result<AcpSessionConfig, AcpClientError>),
    Mode {
        effective_mode: Option<String>,
        decode_error: Option<AcpClientError>,
    },
}

pub(crate) struct SessionState {
    next_rpc_id: i64,
    pub(crate) binding: Option<AdapterIdentityBinding>,
    pub(crate) tracker: Option<AcpTurnTracker>,
    pub(crate) config: AcpSessionConfig,
    pub(crate) config_version: u64,
    pub(crate) mode_version: u64,
    pub(crate) notification_mode_version: u64,
    next_set_mode_seq: u64,
    last_completed_set_mode_seq: u64,
    pub(crate) mode_uncertain: bool,
    pending_rpcs: HashMap<RpcId, Option<RpcReply>>,
    pending_config_rpcs: HashMap<RpcId, PendingConfigRpc>,
    pending_config_rpc_order: VecDeque<RpcId>,
    config_rpc_outcomes: HashMap<RpcId, ConfigRpcApplied>,
    pub(crate) completed_prompts: HashMap<RpcId, PromptCompletion>,
    completed_prompt_order: VecDeque<RpcId>,
    pub(crate) timed_out_prompt_rpcs: HashSet<RpcId>,
    pub(crate) tracked_permissions: Vec<TrackedPermission>,
    pub(crate) in_flight_permissions: HashMap<RpcId, InFlightPermissionResponse>,
    pub(crate) turn_cancelled_seq: u64,
    pub(crate) cancel_in_progress: usize,
    pub(crate) active_prompt_saw_evidence: bool,
    pub(crate) protocol_integrity_fence: bool,
    pub(crate) protocol_integrity_reason: Option<String>,
    replay_buffer: Option<Vec<AcpSessionUpdate>>,
    replay_error: Option<AcpClientError>,
    pub(crate) reader_closed: bool,
    pub(crate) reader_error: Option<AcpClientError>,
}

impl SessionState {
    fn new() -> Self {
        Self {
            next_rpc_id: 1,
            binding: None,
            tracker: None,
            config: AcpSessionConfig::default(),
            config_version: 0,
            mode_version: 0,
            notification_mode_version: 0,
            next_set_mode_seq: 0,
            last_completed_set_mode_seq: 0,
            mode_uncertain: false,
            pending_rpcs: HashMap::new(),
            pending_config_rpcs: HashMap::new(),
            pending_config_rpc_order: VecDeque::new(),
            config_rpc_outcomes: HashMap::new(),
            completed_prompts: HashMap::new(),
            completed_prompt_order: VecDeque::new(),
            timed_out_prompt_rpcs: HashSet::new(),
            tracked_permissions: Vec::new(),
            in_flight_permissions: HashMap::new(),
            turn_cancelled_seq: 0,
            cancel_in_progress: 0,
            active_prompt_saw_evidence: false,
            protocol_integrity_fence: false,
            protocol_integrity_reason: None,
            replay_buffer: None,
            replay_error: None,
            reader_closed: false,
            reader_error: None,
        }
    }

    fn register_pending_config_rpc(&mut self, rpc_id: RpcId, kind: PendingConfigRpc) {
        if !self.pending_config_rpcs.contains_key(&rpc_id) {
            while self.pending_config_rpc_order.len() >= MAX_PENDING_CONFIG_RPCS {
                if let Some(evicted) = self.pending_config_rpc_order.pop_front() {
                    self.pending_config_rpcs.remove(&evicted);
                    self.config_rpc_outcomes.remove(&evicted);
                }
            }
            self.pending_config_rpc_order.push_back(rpc_id.clone());
        }
        self.pending_config_rpcs.insert(rpc_id, kind);
    }

    fn remove_pending_config_rpc(&mut self, rpc_id: &RpcId) -> Option<PendingConfigRpc> {
        if let Some(pos) = self
            .pending_config_rpc_order
            .iter()
            .position(|id| id == rpc_id)
        {
            self.pending_config_rpc_order.remove(pos);
        }
        self.pending_config_rpcs.remove(rpc_id)
    }

    fn has_pending_set_mode(&self) -> bool {
        self.pending_config_rpcs
            .values()
            .any(|kind| matches!(kind, PendingConfigRpc::SetMode { .. }))
    }

    fn latch_protocol_integrity_fence(&mut self, reason: String) {
        self.protocol_integrity_fence = true;
        if self.protocol_integrity_reason.is_none() {
            self.protocol_integrity_reason = Some(reason);
        }
        if self
            .tracker
            .as_ref()
            .and_then(|t| t.active_prompt())
            .is_some()
        {
            self.active_prompt_saw_evidence = true;
        }
    }

    pub(crate) fn allocate_rpc_id(&mut self) -> RpcId {
        let id = self.next_rpc_id;
        self.next_rpc_id = self.next_rpc_id.saturating_add(1);
        RpcId::Number(id)
    }

    pub(crate) fn record_completed_prompt(&mut self, rpc_id: RpcId, completion: PromptCompletion) {
        if !self.completed_prompts.contains_key(&rpc_id) {
            while self.completed_prompt_order.len() >= MAX_COMPLETED_PROMPTS {
                if let Some(evicted) = self.completed_prompt_order.pop_front() {
                    self.completed_prompts.remove(&evicted);
                }
            }
            self.completed_prompt_order.push_back(rpc_id.clone());
        }
        self.completed_prompts.insert(rpc_id, completion);
    }

    /// Latch confirmation at event time for an in-flight permission whose `tool_call_id`
    /// uniquely matches `tool_call_id` among unresolved permissions and whose decision accepts
    /// `status` as progress (`AllowOnce` rejects `Pending` and `Cancelled`; `Deny` accepts only
    /// terminal statuses).
    fn latch_tool_permission_confirmation(
        &mut self,
        tool_call_id: &str,
        status: AcpToolCallStatus,
    ) {
        let Some(tracker) = self.tracker.as_ref() else {
            return;
        };
        let mut matching_rpc_ids = tracker
            .pending_permissions()
            .iter()
            .filter(|(_, perm)| perm.tool_call_id == tool_call_id)
            .map(|(rpc_id, _)| rpc_id);
        let Some(sole_rpc_id) = matching_rpc_ids.next() else {
            return;
        };
        if matching_rpc_ids.next().is_some() {
            return;
        }
        if let Some(in_flight) = self.in_flight_permissions.get_mut(sole_rpc_id)
            && in_flight.tool_call_id == tool_call_id
            && status_confirms_permission_decision(in_flight.decision, status)
        {
            in_flight.confirmed = true;
        }
    }

    /// Latch confirmation at event time for the sole unresolved permission on a session-level
    /// progress event (non-cancelled `PromptResult`, or post-deny assistant response chunk).
    ///
    /// Strictly requires `tracked_permissions.is_empty()` and
    /// `tracker.pending_permissions().len() == 1` matching that exact in-flight `rpc_id`
    /// (never `<= 1` or vacuously true `.all()`).
    fn latch_sole_in_flight_permission_confirmation(&mut self, deny_only: bool) {
        if !self.tracked_permissions.is_empty() {
            return;
        }
        let Some(tracker) = self.tracker.as_ref() else {
            return;
        };
        let pending = tracker.pending_permissions();
        if pending.len() != 1 {
            return;
        }
        for (rpc_id, in_flight) in &mut self.in_flight_permissions {
            if pending.contains_key(rpc_id)
                && (!deny_only || in_flight.decision == PermissionDecision::Deny)
            {
                in_flight.confirmed = true;
            }
        }
    }

    fn apply_config_preserving_tier(&mut self, updated: AcpSessionConfig) {
        let preserved_tier = updated.tier.or_else(|| self.config.tier.clone());
        self.config = AcpSessionConfig {
            model: updated.model,
            thought_level: updated.thought_level,
            mode: updated.mode,
            tier: preserved_tier,
        };
        self.config_version = self.config_version.wrapping_add(1);
    }
}

/// Owned transport + reader thread + process supervisor with RAII cleanup on drop.
///
/// Lock discipline (strict DAG, zero cycles):
/// `config_mutation_lock` -> `writer` lease -> `state` (always held briefly for memory ops only;
/// NEVER held across I/O or shutdown waits). `reader_loop` ONLY touches `state`, and `shutdown()`
/// NEVER blocks on `writer` or `config_mutation_lock`.
pub(crate) struct RawConnection {
    pub(crate) conn_id: u64,
    pub(crate) state: Arc<(Mutex<SessionState>, Condvar)>,
    pub(crate) writer: BoundedWriter,
    pub(crate) control: Arc<dyn AcpProcessControl>,
    pub(crate) shutting_down: Arc<AtomicBool>,
    pub(crate) shutdown_complete: Arc<AtomicBool>,
    reader_thread: Mutex<Option<JoinHandle<()>>>,
    reader_done: Arc<(Mutex<bool>, Condvar)>,
    shutdown_lock: Mutex<()>,
}

impl RawConnection {
    fn start(transport: AcpTransport) -> Result<Self, AcpClientError> {
        let conn_id = NEXT_CONN_ID.fetch_add(1, Ordering::Relaxed);
        let state = Arc::new((Mutex::new(SessionState::new()), Condvar::new()));
        let reader_state = Arc::clone(&state);
        let shutting_down = Arc::new(AtomicBool::new(false));
        let reader_shutting_down = Arc::clone(&shutting_down);
        let reader_done = Arc::new((Mutex::new(false), Condvar::new()));
        let reader_done_clone = Arc::clone(&reader_done);
        let mut reader = transport.reader;
        let control = transport.control;

        let writer = transport.writer;
        let handle = match thread::Builder::new()
            .name("acp-stdout-reader".to_owned())
            .spawn(move || {
                let _done_guard = ThreadDoneGuard::new(reader_done_clone);
                reader_loop(&mut *reader, &reader_state, &reader_shutting_down);
            }) {
            Ok(handle) => handle,
            Err(err) => {
                drop(writer);
                control.shutdown(DEFAULT_SHUTDOWN_GRACE);
                return Err(AcpClientError::Transport(format!(
                    "failed to spawn ACP reader thread: {err}"
                )));
            }
        };

        Ok(Self {
            conn_id,
            state,
            writer: BoundedWriter::new(writer),
            control,
            shutting_down,
            shutdown_complete: Arc::new(AtomicBool::new(false)),
            reader_thread: Mutex::new(Some(handle)),
            reader_done,
            shutdown_lock: Mutex::new(()),
        })
    }

    pub(crate) fn allocate_rpc_id(&self) -> RpcId {
        let (lock, _) = &*self.state;
        let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
        guard.allocate_rpc_id()
    }

    pub(crate) fn is_alive(&self, state: &SessionState) -> bool {
        !self.shutting_down.load(Ordering::Acquire)
            && !state.reader_closed
            && self.control.is_alive()
    }

    pub(crate) fn call_rpc_with_id(
        &self,
        rpc_id: RpcId,
        frame: String,
        stage: &'static str,
        deadline: Instant,
    ) -> Result<Value, AcpClientError> {
        let started = Instant::now();
        if started >= deadline {
            return Err(AcpClientError::Timeout {
                stage: stage.to_owned(),
                timeout_ms: 0,
            });
        }

        let mut lease = self.writer.acquire(stage, Some(deadline))?;
        {
            let (lock, _) = &*self.state;
            let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
            if !self.is_alive(&guard) {
                return Err(self.exited_error(&guard));
            }
            guard.pending_rpcs.insert(rpc_id.clone(), None);
        }

        let write_result = lease.write_frame_until(&frame, &*self.control, stage, Some(deadline));
        drop(lease);

        if let Err(err) = write_result {
            {
                let (lock, _) = &*self.state;
                let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
                guard.pending_rpcs.remove(&rpc_id);
            }
            if err.partial_bytes_written {
                self.shutdown_with_grace(Duration::ZERO);
            }
            return Err(err.error);
        }

        self.wait_for_rpc_reply(rpc_id, false, stage, started, deadline)
            .map(|(val, _)| val)
    }

    fn call_config_rpc<F>(
        &self,
        is_set_mode: bool,
        stage: &'static str,
        deadline: Instant,
        prepare: F,
    ) -> Result<(Value, Option<ConfigRpcApplied>), AcpClientError>
    where
        F: FnOnce(&mut SessionState) -> Result<(RpcId, String, PendingConfigRpc), AcpClientError>,
    {
        let started = Instant::now();
        if started >= deadline {
            return Err(AcpClientError::Timeout {
                stage: stage.to_owned(),
                timeout_ms: 0,
            });
        }

        // Acquire writer lease FIRST (bounded by deadline), THEN lock SessionState to re-validate
        // against the latest live config and register the pending config RPC atomically right
        // before writing.
        let mut lease = self.writer.acquire(stage, Some(deadline))?;
        let (rpc_id, frame) = {
            let (lock, _) = &*self.state;
            let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
            if !self.is_alive(&guard) {
                return Err(self.exited_error(&guard));
            }
            let (rpc_id, frame, cfg_kind) = prepare(&mut guard)?;
            guard.pending_rpcs.insert(rpc_id.clone(), None);
            guard.register_pending_config_rpc(rpc_id.clone(), cfg_kind);
            (rpc_id, frame)
        };

        let write_result = lease.write_frame_until(&frame, &*self.control, stage, Some(deadline));
        drop(lease);

        if let Err(err) = write_result {
            {
                let (lock, _) = &*self.state;
                let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
                guard.pending_rpcs.remove(&rpc_id);
                guard.config_rpc_outcomes.remove(&rpc_id);
                if err.partial_bytes_written {
                    if is_set_mode {
                        guard.mode_uncertain = true;
                    }
                } else {
                    guard.remove_pending_config_rpc(&rpc_id);
                }
            }
            if err.partial_bytes_written {
                self.shutdown_with_grace(Duration::ZERO);
            }
            return Err(err.error);
        }

        self.wait_for_rpc_reply(rpc_id, is_set_mode, stage, started, deadline)
    }

    fn wait_for_rpc_reply(
        &self,
        rpc_id: RpcId,
        is_set_mode: bool,
        stage: &'static str,
        started: Instant,
        deadline: Instant,
    ) -> Result<(Value, Option<ConfigRpcApplied>), AcpClientError> {
        let (lock, cvar) = &*self.state;
        let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
        loop {
            if let Some(Some(reply)) = guard.pending_rpcs.get(&rpc_id) {
                let reply = reply.clone();
                guard.pending_rpcs.remove(&rpc_id);
                let config_outcome = guard.config_rpc_outcomes.remove(&rpc_id);
                return match reply {
                    RpcReply::Result(value) => Ok((value, config_outcome)),
                    RpcReply::Error(err_obj) => Err(AcpClientError::from_rpc_error(&err_obj)),
                };
            }
            if guard.reader_closed {
                guard.pending_rpcs.remove(&rpc_id);
                guard.config_rpc_outcomes.remove(&rpc_id);
                if is_set_mode {
                    guard.mode_uncertain = true;
                }
                return Err(self.exited_error(&guard));
            }
            let now = Instant::now();
            if now >= deadline {
                guard.pending_rpcs.remove(&rpc_id);
                guard.config_rpc_outcomes.remove(&rpc_id);
                if is_set_mode {
                    guard.mode_uncertain = true;
                }
                let timeout_ms = u64::try_from(now.saturating_duration_since(started).as_millis())
                    .unwrap_or(u64::MAX);
                return Err(AcpClientError::Timeout {
                    stage: stage.to_owned(),
                    timeout_ms,
                });
            }
            let remaining = deadline - now;
            let (new_guard, _) = cvar
                .wait_timeout(guard, remaining)
                .unwrap_or_else(|e| e.into_inner());
            guard = new_guard;
        }
    }

    fn call_rpc_timed(
        &self,
        rpc_id: RpcId,
        frame: String,
        stage: &'static str,
        timeout: Duration,
    ) -> Result<Value, AcpClientError> {
        let deadline = make_deadline(stage, timeout)?;
        self.call_rpc_with_id(rpc_id, frame, stage, deadline)
            .map_err(|err| match err {
                AcpClientError::Timeout { stage, .. } => AcpClientError::Timeout {
                    stage,
                    timeout_ms: u64::try_from(timeout.as_millis()).unwrap_or(u64::MAX),
                },
                other => other,
            })
    }

    fn run_initialize(&self, deadline: Instant) -> Result<InitializeResult, AcpClientError> {
        let rpc_id = self.allocate_rpc_id();
        let frame = encode_initialize(rpc_id.clone(), ACP_CLIENT_NAME, ACP_CLIENT_VERSION)?;
        let result = self.call_rpc_with_id(rpc_id, frame, "initialize", deadline)?;
        Ok(InitializeResult::from_value(&result)?)
    }

    fn enable_replay_buffering(&self) {
        let (lock, _) = &*self.state;
        let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
        guard.replay_buffer = Some(Vec::new());
        guard.replay_error = None;
    }

    fn take_replayed_updates(&self) -> Result<Vec<AcpSessionUpdate>, AcpClientError> {
        let (lock, _) = &*self.state;
        let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
        let buf = guard.replay_buffer.take().unwrap_or_default();
        if let Some(err) = guard.replay_error.take() {
            return Err(err);
        }
        Ok(buf)
    }

    fn bind_session(
        &self,
        binding: AdapterIdentityBinding,
        session_id: AcpSessionId,
        config: AcpSessionConfig,
        replayed: Option<&[AcpSessionUpdate]>,
    ) {
        let (lock, cvar) = &*self.state;
        let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
        let mut tracker = AcpTurnTracker::new(session_id);
        if let Some(updates) = replayed {
            tracker.seed_from_replay(updates);
        }
        guard.binding = Some(binding);
        guard.tracker = Some(tracker);
        guard.config = config;
        guard.config_version = guard.config_version.wrapping_add(1);
        guard.mode_version = guard.mode_version.wrapping_add(1);
        guard.notification_mode_version = guard.notification_mode_version.wrapping_add(1);
        guard.mode_uncertain = false;
        cvar.notify_all();
    }

    fn exited_error(&self, state: &SessionState) -> AcpClientError {
        if let Some(err) = &state.reader_error {
            return err.clone();
        }
        let tail = self.control.stderr_tail();
        if tail.trim().is_empty() {
            AcpClientError::Exited("ACP server closed stdout".to_owned())
        } else {
            let trimmed: String = tail.chars().take(300).collect();
            AcpClientError::Exited(format!("ACP server closed stdout (stderr: {trimmed})"))
        }
    }

    pub(crate) fn shutdown(&self) {
        self.shutdown_with_grace(DEFAULT_SHUTDOWN_GRACE);
    }

    pub(crate) fn shutdown_with_grace(&self, grace: Duration) {
        // 1. Latch shutting_down and abort/close stdin immediately without blocking on any wedged
        //    writer mutex so `observe()` returns Exiting/Exited in <1ms.
        self.shutting_down.store(true, Ordering::Release);
        self.control.abort_writes();
        self.writer.close();

        let _sd_guard = self.shutdown_lock.lock().unwrap_or_else(|e| e.into_inner());
        // 2. Gracefully wait, then SIGTERM / SIGKILL process group and reap.
        self.writer.close();
        self.control.shutdown(grace);
        // 3. Wait boundedly for stdout reader thread; detach if an out-of-pgid descendant
        //    inherited stdout and kept the pipe open after the supervised child exited.
        if let Some(handle) = self
            .reader_thread
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
        {
            join_thread_bounded(handle, &self.reader_done, PIPE_DRAIN_JOIN_GRACE);
        }
        {
            let (lock, cvar) = &*self.state;
            let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
            guard.reader_closed = true;
            cvar.notify_all();
        }
        self.shutdown_complete.store(true, Ordering::Release);
    }
}

impl Drop for RawConnection {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn reader_loop(
    reader: &mut dyn std::io::BufRead,
    state_pair: &(Mutex<SessionState>, Condvar),
    shutting_down: &AtomicBool,
) {
    let (lock, cvar) = state_pair;
    loop {
        if shutting_down.load(Ordering::Acquire) {
            mark_reader_closed(lock, cvar, None);
            return;
        }
        let line = match read_acp_frame_line(reader) {
            Ok(Some(line)) => line,
            Ok(None) => {
                mark_reader_closed(lock, cvar, None);
                return;
            }
            Err(err) => {
                mark_reader_closed(lock, cvar, Some(err));
                return;
            }
        };

        if shutting_down.load(Ordering::Acquire) {
            mark_reader_closed(lock, cvar, None);
            return;
        }

        let msg = match decode_incoming_line(&line) {
            Ok(msg) => msg,
            Err(proto_err) => {
                mark_reader_closed(lock, cvar, Some(AcpClientError::from(proto_err)));
                return;
            }
        };

        let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
        if guard.reader_closed || shutting_down.load(Ordering::Acquire) {
            guard.reader_closed = true;
            cvar.notify_all();
            return;
        }
        handle_incoming_message(&mut guard, msg);
        cvar.notify_all();
    }
}

fn mark_reader_closed(lock: &Mutex<SessionState>, cvar: &Condvar, error: Option<AcpClientError>) {
    let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
    guard.reader_closed = true;
    if guard.reader_error.is_none() {
        guard.reader_error = error.clone();
    }
    let active_info = guard
        .tracker
        .as_ref()
        .and_then(|t| t.active_prompt())
        .map(|a| (a.rpc_id.clone(), a.request_id.clone()));
    if let Some((rpc_id, request_id)) = active_info {
        let (stage, message) = match &error {
            Some(err) => ("transport_frame_error", err.to_string()),
            None => (
                "transport_eof",
                "ACP server closed stdout while prompt was in flight".to_owned(),
            ),
        };
        if let Some(tracker) = guard.tracker.as_mut() {
            let _ = tracker.on_transport_uncertainty(request_id, stage.to_owned());
        }
        guard.active_prompt_saw_evidence = false;
        guard.record_completed_prompt(
            rpc_id,
            PromptCompletion::OutcomeUnknown {
                stage: "session/prompt".to_owned(),
                message,
            },
        );
    }
    cvar.notify_all();
}

fn apply_config_rpc_response_in_receive_order(
    state: &mut SessionState,
    id: &RpcId,
    pending: PendingConfigRpc,
    result: &Value,
) {
    let record_outcome = state.pending_rpcs.contains_key(id);
    match pending {
        PendingConfigRpc::SetConfigOption => match decode_set_config_option_result(result) {
            Ok(decoded) => {
                let applied_cfg = decoded.config.clone();
                let prev_mode = state.config.mode.as_ref().map(|m| m.current_value.clone());
                let next_mode = decoded
                    .config
                    .mode
                    .as_ref()
                    .map(|m| m.current_value.clone());
                state.apply_config_preserving_tier(decoded.config);
                if next_mode.is_some() {
                    state.mode_version = state.mode_version.wrapping_add(1);
                    state.notification_mode_version =
                        state.notification_mode_version.wrapping_add(1);
                    state.mode_uncertain = false;
                } else if prev_mode != next_mode {
                    state.mode_version = state.mode_version.wrapping_add(1);
                }
                if record_outcome {
                    state
                        .config_rpc_outcomes
                        .insert(id.clone(), ConfigRpcApplied::ConfigOption(Ok(applied_cfg)));
                }
            }
            Err(err) => {
                if record_outcome {
                    state.config_rpc_outcomes.insert(
                        id.clone(),
                        ConfigRpcApplied::ConfigOption(Err(AcpClientError::from(err))),
                    );
                }
            }
        },
        PendingConfigRpc::SetMode {
            requested_mode,
            notification_mode_version_at_send,
            set_mode_seq,
        } => {
            let Some(obj) = result.as_object() else {
                state.mode_uncertain = true;
                if record_outcome {
                    state.config_rpc_outcomes.insert(
                        id.clone(),
                        ConfigRpcApplied::Mode {
                            effective_mode: None,
                            decode_error: Some(AcpClientError::Protocol(
                                AcpProtocolError::InvalidJsonRpc(
                                    "`session/set_mode` result must be a JSON object".to_owned(),
                                ),
                            )),
                        },
                    );
                }
                return;
            };

            if obj.contains_key("configOptions") || obj.contains_key("config_options") {
                match decode_set_config_option_result(result) {
                    Ok(decoded) => {
                        let effective_mode = decoded
                            .config
                            .mode
                            .as_ref()
                            .map(|m| m.current_value.clone());
                        state.apply_config_preserving_tier(decoded.config);
                        state.mode_version = state.mode_version.wrapping_add(1);
                        if effective_mode.is_some() {
                            state.notification_mode_version =
                                state.notification_mode_version.wrapping_add(1);
                        }
                        state.last_completed_set_mode_seq =
                            state.last_completed_set_mode_seq.max(set_mode_seq);
                        state.mode_uncertain = effective_mode.is_none();
                        if record_outcome {
                            state.config_rpc_outcomes.insert(
                                id.clone(),
                                ConfigRpcApplied::Mode {
                                    effective_mode,
                                    decode_error: None,
                                },
                            );
                        }
                    }
                    Err(err) => {
                        state.mode_uncertain = true;
                        if record_outcome {
                            state.config_rpc_outcomes.insert(
                                id.clone(),
                                ConfigRpcApplied::Mode {
                                    effective_mode: None,
                                    decode_error: Some(AcpClientError::from(err)),
                                },
                            );
                        }
                    }
                }
            } else if state.notification_mode_version == notification_mode_version_at_send
                && set_mode_seq > state.last_completed_set_mode_seq
            {
                // Server confirmed `requested_mode` via `{}` in order and no intervening
                // server notification or explicit config snapshot superseded it. Do NOT bump
                // `notification_mode_version` here so a late timed-out `{}` reply cannot
                // suppress a subsequent in-order `set_mode` `{}` reply.
                match state.config.apply_current_mode(&requested_mode) {
                    Ok(()) => {
                        state.config_version = state.config_version.wrapping_add(1);
                        state.mode_version = state.mode_version.wrapping_add(1);
                        state.last_completed_set_mode_seq = set_mode_seq;
                        if record_outcome || !state.has_pending_set_mode() {
                            state.mode_uncertain = false;
                        }
                        if record_outcome {
                            state.config_rpc_outcomes.insert(
                                id.clone(),
                                ConfigRpcApplied::Mode {
                                    effective_mode: Some(requested_mode),
                                    decode_error: None,
                                },
                            );
                        }
                    }
                    Err(err) => {
                        state.mode_uncertain = true;
                        if record_outcome {
                            state.config_rpc_outcomes.insert(
                                id.clone(),
                                ConfigRpcApplied::Mode {
                                    effective_mode: None,
                                    decode_error: Some(AcpClientError::from(err)),
                                },
                            );
                        }
                    }
                }
            } else {
                // An intervening server notification (`current_mode_update` /
                // `config_option_update`), explicit config snapshot, or newer `set_mode`
                // arrived before this bare `{}` reply. If the current authoritative effective
                // mode does not match `requested_mode`, ordering is ambiguous (the server may
                // have applied `requested_mode` after emitting that update), so fail closed
                // by latching `mode_uncertain = true`.
                let effective_mode = if state.mode_uncertain {
                    None
                } else {
                    state.config.mode.as_ref().map(|m| m.current_value.clone())
                };
                if effective_mode.as_deref() != Some(requested_mode.as_str()) {
                    state.mode_uncertain = true;
                }
                if record_outcome {
                    state.config_rpc_outcomes.insert(
                        id.clone(),
                        ConfigRpcApplied::Mode {
                            effective_mode,
                            decode_error: None,
                        },
                    );
                }
            }
        }
    }
}

fn extract_raw_session_id(params: &Value) -> Option<&str> {
    let obj = params.as_object()?;
    obj.get("sessionId")
        .or_else(|| obj.get("session_id"))
        .and_then(Value::as_str)
}

fn is_params_relevant_to_bound_session(state: &SessionState, params: &Value) -> bool {
    let Some(tracker) = state.tracker.as_ref() else {
        return false;
    };
    if let Some(raw_sid) = extract_raw_session_id(params)
        && let Ok(parsed) = AcpSessionId::parse(raw_sid)
        && parsed != *tracker.session_id()
    {
        return false;
    }
    true
}

fn handle_incoming_message(state: &mut SessionState, msg: IncomingMessage) {
    match msg {
        IncomingMessage::Response { id, result } => {
            // Apply config RPC responses strictly in receive order inside `reader_loop` BEFORE
            // waking callers, including late replies to previously timed-out config RPCs!
            if let Some(pending_cfg) = state.remove_pending_config_rpc(&id) {
                apply_config_rpc_response_in_receive_order(state, &id, pending_cfg, &result);
            }
            if let Some(slot) = state.pending_rpcs.get_mut(&id) {
                *slot = Some(RpcReply::Result(result));
                return;
            }

            let active_match = state
                .tracker
                .as_ref()
                .and_then(|t| t.active_prompt())
                .filter(|a| a.rpc_id == id)
                .map(|a| (a.request_id.clone(), a.observed_turn_id.clone()));

            if let Some((request_id, observed_turn_id)) = active_match {
                state.active_prompt_saw_evidence = false;
                match decode_prompt_result(&result) {
                    Ok(prompt_result) => {
                        let cancelled = prompt_result.stop_reason == AcpStopReason::Cancelled;
                        if let Some(tracker) = state.tracker.as_mut() {
                            let _ = tracker.on_prompt_result(&id, prompt_result.clone());
                        }
                        if cancelled {
                            state.tracked_permissions.clear();
                            state.in_flight_permissions.clear();
                            state.turn_cancelled_seq = state.turn_cancelled_seq.wrapping_add(1);
                        } else {
                            state.latch_sole_in_flight_permission_confirmation(false);
                        }
                        state.record_completed_prompt(
                            id,
                            PromptCompletion::Accepted {
                                turn_id: observed_turn_id,
                                result: prompt_result,
                            },
                        );
                    }
                    Err(proto_err) => {
                        if let Some(tracker) = state.tracker.as_mut() {
                            let _ = tracker.on_transport_uncertainty(
                                request_id,
                                "malformed_prompt_result".to_owned(),
                            );
                        }
                        state.record_completed_prompt(
                            id,
                            PromptCompletion::OutcomeUnknown {
                                stage: "session/prompt".to_owned(),
                                message: format!("malformed session/prompt result: {proto_err}"),
                            },
                        );
                    }
                }
                return;
            }

            // Absorb late replies to already-timed-out prompts without clearing the fence.
            state.timed_out_prompt_rpcs.remove(&id);
        }
        IncomingMessage::ErrorResponse { id, error } => {
            let _ = state.remove_pending_config_rpc(&id);
            if let Some(slot) = state.pending_rpcs.get_mut(&id) {
                *slot = Some(RpcReply::Error(error));
                return;
            }

            let active_req_id = state
                .tracker
                .as_ref()
                .and_then(|t| t.active_prompt())
                .filter(|a| a.rpc_id == id)
                .map(|a| a.request_id.clone());

            if let Some(request_id) = active_req_id {
                let saw_evidence = state.active_prompt_saw_evidence;
                state.active_prompt_saw_evidence = false;
                if is_pre_execution_prompt_error(error.code)
                    && !saw_evidence
                    && !state.protocol_integrity_fence
                {
                    if let Some(tracker) = state.tracker.as_mut() {
                        let _ = tracker.on_prompt_error(&id);
                    }
                    state.record_completed_prompt(
                        id,
                        PromptCompletion::Rejected {
                            reason: format!(
                                "ACP JSON-RPC error (code {}): {}",
                                error.code, error.message
                            ),
                        },
                    );
                } else {
                    if let Some(tracker) = state.tracker.as_mut() {
                        let _ = tracker.on_transport_uncertainty(
                            request_id,
                            format!("prompt_rpc_error_{}", error.code),
                        );
                    }
                    state.record_completed_prompt(
                        id,
                        PromptCompletion::OutcomeUnknown {
                            stage: "session/prompt".to_owned(),
                            message: format!(
                                "ACP JSON-RPC error (code {}): {}",
                                error.code, error.message
                            ),
                        },
                    );
                }
                return;
            }

            state.timed_out_prompt_rpcs.remove(&id);
        }
        IncomingMessage::Notification { method, params } => {
            if method != "session/update" {
                return;
            }
            match decode_session_update(&params) {
                Ok(update) => {
                    if let Some(buf) = state.replay_buffer.as_mut() {
                        buf.push(update);
                        return;
                    }
                    let bound_matches = state
                        .tracker
                        .as_ref()
                        .is_some_and(|t| t.session_id() == &update.session_id);
                    if !bound_matches {
                        return;
                    }

                    if state
                        .tracker
                        .as_ref()
                        .and_then(|t| t.active_prompt())
                        .is_some()
                        && matches!(
                            update.kind,
                            AcpSessionUpdateKind::UserMessageChunk { .. }
                                | AcpSessionUpdateKind::AgentMessageChunk { .. }
                                | AcpSessionUpdateKind::AgentThoughtChunk { .. }
                                | AcpSessionUpdateKind::ToolCall(_)
                                | AcpSessionUpdateKind::ToolCallUpdate(_)
                        )
                    {
                        state.active_prompt_saw_evidence = true;
                    }

                    if let Some(tracker) = state.tracker.as_mut() {
                        let _ = tracker.on_session_update(&update);
                    }

                    match &update.kind {
                        AcpSessionUpdateKind::ConfigOptionUpdate { config } => {
                            let prev_mode =
                                state.config.mode.as_ref().map(|m| m.current_value.clone());
                            let next_mode = config.mode.as_ref().map(|m| m.current_value.clone());
                            state.apply_config_preserving_tier(config.clone());
                            if next_mode.is_some() {
                                state.mode_version = state.mode_version.wrapping_add(1);
                                state.notification_mode_version =
                                    state.notification_mode_version.wrapping_add(1);
                                state.mode_uncertain = false;
                            } else if prev_mode != next_mode {
                                state.mode_version = state.mode_version.wrapping_add(1);
                            }
                        }
                        AcpSessionUpdateKind::CurrentModeUpdate { mode_id } => {
                            state.mode_version = state.mode_version.wrapping_add(1);
                            state.notification_mode_version =
                                state.notification_mode_version.wrapping_add(1);
                            if state.config.apply_current_mode(mode_id).is_ok() {
                                state.config_version = state.config_version.wrapping_add(1);
                                state.mode_uncertain = false;
                            } else {
                                state.mode_uncertain = true;
                            }
                        }
                        AcpSessionUpdateKind::ToolCall(tc) => {
                            state.latch_tool_permission_confirmation(&tc.tool_call_id, tc.status);
                        }
                        AcpSessionUpdateKind::ToolCallUpdate(tcu) => {
                            if let Some(status) = tcu.status {
                                state.latch_tool_permission_confirmation(&tcu.tool_call_id, status);
                            }
                        }
                        AcpSessionUpdateKind::AgentMessageChunk { .. }
                        | AcpSessionUpdateKind::AgentThoughtChunk { .. } => {
                            state.latch_sole_in_flight_permission_confirmation(true);
                        }
                        _ => {}
                    }
                }
                Err(proto_err) => {
                    if state.replay_buffer.is_some() {
                        if state.replay_error.is_none() {
                            state.replay_error = Some(AcpClientError::from(proto_err));
                        }
                    } else if is_params_relevant_to_bound_session(state, &params) {
                        state.latch_protocol_integrity_fence(format!(
                            "corrupt session/update on bound ACP session: {proto_err}"
                        ));
                    }
                }
            }
        }
        IncomingMessage::ServerRequest { id, method, params } => {
            if method != "session/request_permission" {
                return;
            }
            let perm_req = match decode_permission_request(&params) {
                Ok(req) => req,
                Err(proto_err) => {
                    if state.replay_buffer.is_none()
                        && is_params_relevant_to_bound_session(state, &params)
                    {
                        state.latch_protocol_integrity_fence(format!(
                            "corrupt session/request_permission on bound ACP session: {proto_err}"
                        ));
                    }
                    return;
                }
            };
            let Some(binding) = state.binding.clone() else {
                return;
            };
            let Some(tracker) = state.tracker.as_mut() else {
                return;
            };
            if perm_req.session_id != *tracker.session_id() {
                return;
            }
            let prompt_rpc_id = tracker.active_prompt().map(|a| a.rpc_id.clone());
            let has_active_prompt = prompt_rpc_id.is_some();
            let request_id_str = id.to_string();
            if !is_valid_contract_id(&request_id_str)
                || state
                    .tracked_permissions
                    .iter()
                    .any(|p| p.contract_request.request_id == request_id_str)
            {
                state.latch_protocol_integrity_fence(format!(
                    "invalid or duplicate session/request_permission id `{request_id_str}`"
                ));
                return;
            }
            let turn_id = tracker
                .active_prompt()
                .and_then(|a| a.observed_turn_id.clone())
                .or_else(|| tracker.active_prompt().map(|a| a.request_id.clone()))
                .unwrap_or_else(|| perm_req.tool_call.tool_call_id.clone());
            if !is_valid_contract_id(&turn_id) {
                state.latch_protocol_integrity_fence(
                    "invalid turn_id derived for session/request_permission".to_owned(),
                );
                return;
            }
            if tracker
                .on_permission_request(id.clone(), perm_req.clone())
                .is_ok()
            {
                if has_active_prompt {
                    state.active_prompt_saw_evidence = true;
                }
                let tool_call_id = perm_req.tool_call.tool_call_id.clone();
                let turn_cancelled_seq = state.turn_cancelled_seq;
                state.tracked_permissions.push(TrackedPermission {
                    rpc_id: id,
                    tool_call_id,
                    prompt_rpc_id,
                    turn_cancelled_seq,
                    contract_request: PermissionRequest {
                        binding,
                        turn_id,
                        request_id: request_id_str,
                    },
                    acp_request: perm_req,
                });
            } else {
                state.latch_protocol_integrity_fence(
                    "failed recording session/request_permission in tracker".to_owned(),
                );
            }
        }
    }
}

fn status_confirms_permission_decision(
    decision: PermissionDecision,
    status: AcpToolCallStatus,
) -> bool {
    match decision {
        PermissionDecision::AllowOnce => matches!(
            status,
            AcpToolCallStatus::InProgress
                | AcpToolCallStatus::Completed
                | AcpToolCallStatus::Failed
        ),
        PermissionDecision::Deny => matches!(
            status,
            AcpToolCallStatus::Completed | AcpToolCallStatus::Failed | AcpToolCallStatus::Cancelled
        ),
    }
}

fn is_pre_execution_prompt_error(code: i64) -> bool {
    matches!(
        code,
        ERR_AUTH_REQUIRED | ERR_SESSION_NOT_FOUND | ERR_INVALID_PARAMS | ERR_METHOD_NOT_FOUND
    )
}

fn is_valid_contract_id(id: &str) -> bool {
    !id.is_empty() && id.trim() == id && !id.chars().any(char::is_control)
}

fn make_deadline(stage: &'static str, timeout: Duration) -> Result<Instant, AcpClientError> {
    if timeout.is_zero() {
        return Err(AcpClientError::Timeout {
            stage: stage.to_owned(),
            timeout_ms: 0,
        });
    }
    Instant::now()
        .checked_add(timeout)
        .ok_or_else(|| AcpClientError::InvalidConfig(format!("invalid timeout for `{stage}`")))
}

fn validate_binding_seed_for_launch(
    binding_seed: &AdapterIdentityBinding,
) -> Result<(), AcpClientError> {
    if binding_seed.vendor_session_id.is_some() {
        return Err(AcpClientError::InvalidConfig(
            "launch requires an unbound binding_seed without vendor_session_id; use resume instead"
                .to_owned(),
        ));
    }
    if !is_valid_contract_id(&binding_seed.agent_id)
        || !is_valid_contract_id(&binding_seed.host_session)
    {
        return Err(AcpClientError::MissingIdentity(
            "binding_seed requires valid non-empty agent_id and host_session".to_owned(),
        ));
    }
    Ok(())
}

fn is_http_mcp_server(entry: &Value) -> bool {
    let Some(obj) = entry.as_object() else {
        return false;
    };
    if let Some(kind) = obj.get("type").and_then(Value::as_str)
        && kind.eq_ignore_ascii_case("http")
    {
        return true;
    }
    if let Some(url) = obj.get("url").and_then(Value::as_str) {
        let lower = url.trim().to_ascii_lowercase();
        if lower.starts_with("http://") || lower.starts_with("https://") {
            return true;
        }
        if obj.get("command").is_none() && obj.get("type").is_none() {
            return true;
        }
    }
    false
}

fn validate_mcp_servers_capabilities(
    mcp_servers: &[Value],
    capabilities: &AcpAgentCapabilities,
) -> Result<(), AcpClientError> {
    if !capabilities.mcp_http && mcp_servers.iter().any(is_http_mcp_server) {
        return Err(AcpClientError::Unsupported {
            operation: "mcpCapabilities.http".to_owned(),
            reason:
                "ACP server did not advertise `mcpCapabilities.http` for HTTP MCP server entries"
                    .to_owned(),
        });
    }
    Ok(())
}

/// Bound 1:1 supervised Antigravity ACP session implementing all five
/// `ferrohost_contracts::interactive` traits.
pub struct AcpSession {
    pub(crate) conn: RawConnection,
    config_mutation_lock: DeadlineLock,
    pub(crate) launch_config: AcpLaunchConfig,
    pub(crate) binding: AdapterIdentityBinding,
    pub(crate) session_id: AcpSessionId,
    initialize_result: InitializeResult,
    operation_support: AcpOperationSupport,
    pub(crate) reconcile_loader: Arc<dyn ReconcileReplayLoader>,
}

impl fmt::Debug for AcpSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AcpSession")
            .field("session_id", &self.session_id)
            .field("binding", &self.binding)
            .field("agent_name", &self.initialize_result.agent_name)
            .field("agent_version", &self.initialize_result.agent_version)
            .finish_non_exhaustive()
    }
}

impl AcpSession {
    /// Spawn a new supervised 1:1 ACP process and create a fresh session via `session/new`.
    ///
    /// Rejects if `binding_seed.vendor_session_id.is_some()` (use [`Self::resume`] instead).
    pub fn launch(
        config: AcpLaunchConfig,
        binding_seed: AdapterIdentityBinding,
        timeout: Duration,
    ) -> Result<Self, AcpClientError> {
        Self::launch_with_qualifications(config, binding_seed, None, timeout)
    }

    /// Spawn a new supervised 1:1 ACP process with an optional version/operation
    /// [`Qualification`] table check.
    pub fn launch_with_qualifications(
        config: AcpLaunchConfig,
        binding_seed: AdapterIdentityBinding,
        qualifications: Option<&[Qualification]>,
        timeout: Duration,
    ) -> Result<Self, AcpClientError> {
        config.validate()?;
        validate_binding_seed_for_launch(&binding_seed)?;
        let transport = SupervisedStdioChild::spawn(&config)?;
        Self::launch_with_transport(config, binding_seed, transport, qualifications, timeout)
    }

    /// Create a fresh ACP session over a caller-supplied [`AcpTransport`] (used by
    /// [`Self::launch`] and deterministic offline tests).
    pub fn launch_with_transport(
        config: AcpLaunchConfig,
        binding_seed: AdapterIdentityBinding,
        transport: AcpTransport,
        qualifications: Option<&[Qualification]>,
        timeout: Duration,
    ) -> Result<Self, AcpClientError> {
        // Ensure transport is cleanly shut down even on pre-handshake validation errors.
        let conn = RawConnection::start(transport)?;
        config.validate()?;
        validate_binding_seed_for_launch(&binding_seed)?;
        let deadline = make_deadline("launch", timeout)?;

        let init = conn.run_initialize(deadline)?;
        verify_required_capabilities(&init)?;
        if let Some(quals) = qualifications {
            require_operation(
                quals,
                InteractiveOperation::Launch,
                Some(&init.agent_version),
            )?;
        }
        if config.system_prompt_append.is_some()
            && !init.capabilities.antigravity_system_prompt_append
        {
            return Err(AcpClientError::Unsupported {
                operation: "systemPrompt.append".to_owned(),
                reason: "ACP server did not advertise `_meta.antigravity.systemPrompt.append`"
                    .to_owned(),
            });
        }
        validate_mcp_servers_capabilities(&config.mcp_servers, &init.capabilities)?;

        let cwd = config.cwd_str()?;
        let rpc_id = conn.allocate_rpc_id();
        let new_frame = encode_session_new(
            rpc_id.clone(),
            cwd,
            &config.mcp_servers,
            config.system_prompt_append.as_deref(),
        )?;
        let result = conn.call_rpc_with_id(rpc_id, new_frame, "session/new", deadline)?;
        let new_res = decode_session_new_result(&result)?;

        let binding = binding_seed.with_vendor_session_id(new_res.session_id.as_str());
        let operation_support = AcpOperationSupport::from_initialize(&init);
        conn.bind_session(
            binding.clone(),
            new_res.session_id.clone(),
            new_res.config,
            None,
        );

        let session = Self {
            conn,
            config_mutation_lock: DeadlineLock::new(),
            launch_config: config,
            binding,
            session_id: new_res.session_id,
            initialize_result: init,
            operation_support,
            reconcile_loader: Arc::new(StdioReconcileReplayLoader::new()),
        };

        if let Err(err) = session.apply_launch_posture(deadline) {
            session.shutdown();
            return Err(err);
        }

        Ok(session)
    }

    /// Enforce `launch_config.posture` after opening or resuming a session:
    /// - `Plan`: de-escalate to `plan` (never escalates) and verify effective mode == `plan`.
    /// - `Default`: if the server advertised a mode axis and opened elsewhere, de-escalate
    ///   to `default` (refuses silent escalation from `plan` to `default`) and verify.
    /// - `AcceptEdits`: switch to explicitly requested `accept-edits` and verify.
    /// - `Bypass`: `--dangerously-skip-permissions` was passed on CLI; no post-open RPC.
    fn apply_launch_posture(&self, deadline: Instant) -> Result<(), AcpClientError> {
        if let Some(target_mode) = self.launch_config.posture.target_session_mode() {
            let current = self.config().mode.as_ref().map(|m| m.current_value.clone());
            let needs_change = match (self.launch_config.posture, current.as_deref()) {
                (AcpLaunchPosture::Default, None) => false,
                (_, cur) => cur != Some(target_mode),
            };
            if needs_change {
                let remaining = deadline
                    .checked_duration_since(Instant::now())
                    .unwrap_or(Duration::ZERO);
                let allow_escalation = self.launch_config.posture == AcpLaunchPosture::AcceptEdits;
                self.set_mode(target_mode, allow_escalation, remaining)?;
            }
            let effective = self.config().mode.as_ref().map(|m| m.current_value.clone());
            let mode_matches = match (self.launch_config.posture, effective.as_deref()) {
                (AcpLaunchPosture::Default, None) => true,
                (_, eff) => eff == Some(target_mode),
            };
            if !mode_matches {
                return Err(AcpClientError::Protocol(AcpProtocolError::InvalidJsonRpc(
                    format!(
                        "launch posture `{:?}` requires mode `{target_mode}`, but server reported `{effective:?}`",
                        self.launch_config.posture
                    ),
                )));
            }
        }
        Ok(())
    }

    /// Spawn a supervised 1:1 ACP process and strictly reattach to the exact persisted session
    /// identified by `request` using ONLY `session/resume` or `session/load`.
    ///
    /// NEVER falls back to `session/new` on failure.
    pub fn resume(
        config: AcpLaunchConfig,
        request: &AttachOrResumeRequest,
        mode: AcpResumeMode,
        timeout: Duration,
    ) -> Result<Self, AcpClientError> {
        Self::resume_with_qualifications(config, request, mode, None, timeout)
    }

    /// Resume an exact persisted session with an optional version/operation [`Qualification`]
    /// check. Validates `exact_resume_id` and [`AcpSessionId::parse`] BEFORE spawning!
    pub fn resume_with_qualifications(
        config: AcpLaunchConfig,
        request: &AttachOrResumeRequest,
        mode: AcpResumeMode,
        qualifications: Option<&[Qualification]>,
        timeout: Duration,
    ) -> Result<Self, AcpClientError> {
        config.validate()?;
        let raw_id = exact_resume_id(request)?;
        let _ = AcpSessionId::parse(raw_id)?;
        let transport = SupervisedStdioChild::spawn(&config)?;
        Self::resume_with_transport(config, request, mode, transport, qualifications, timeout)
    }

    /// Strictly reattach to an existing ACP session over a caller-supplied [`AcpTransport`].
    ///
    /// Validates `exact_resume_id` and [`AcpSessionId::parse`] BEFORE sending any wire frame,
    /// and NEVER falls back to `session/new`.
    pub fn resume_with_transport(
        config: AcpLaunchConfig,
        request: &AttachOrResumeRequest,
        mode: AcpResumeMode,
        transport: AcpTransport,
        qualifications: Option<&[Qualification]>,
        timeout: Duration,
    ) -> Result<Self, AcpClientError> {
        let conn = RawConnection::start(transport)?;
        config.validate()?;
        let raw_id = exact_resume_id(request)?;
        let session_id = AcpSessionId::parse(raw_id)?;
        let deadline = make_deadline("resume", timeout)?;

        let init = conn.run_initialize(deadline)?;
        verify_required_capabilities(&init)?;
        if let Some(quals) = qualifications {
            require_operation(
                quals,
                InteractiveOperation::Resume,
                Some(&init.agent_version),
            )?;
        }
        validate_mcp_servers_capabilities(&config.mcp_servers, &init.capabilities)?;

        let cwd = config.cwd_str()?;
        let (session_config, replayed) = match mode {
            AcpResumeMode::Resume => {
                let rpc_id = conn.allocate_rpc_id();
                let frame =
                    encode_session_resume(rpc_id.clone(), &session_id, cwd, &config.mcp_servers)?;
                let result = conn.call_rpc_with_id(rpc_id, frame, "session/resume", deadline)?;
                let res = decode_session_resume_result(&result)?;
                if let Some(returned_id) = &res.session_id
                    && returned_id != &session_id
                {
                    return Err(AcpClientError::IdentityMismatch(format!(
                        "session/resume returned `{returned_id}`, expected `{session_id}`"
                    )));
                }
                (res.config, None)
            }
            AcpResumeMode::Load => {
                conn.enable_replay_buffering();
                let rpc_id = conn.allocate_rpc_id();
                let frame =
                    encode_session_load(rpc_id.clone(), &session_id, cwd, &config.mcp_servers)?;
                let result = conn.call_rpc_with_id(rpc_id, frame, "session/load", deadline)?;
                let res = decode_session_load_result(&result)?;
                if let Some(returned_id) = &res.session_id
                    && returned_id != &session_id
                {
                    return Err(AcpClientError::IdentityMismatch(format!(
                        "session/load returned `{returned_id}`, expected `{session_id}`"
                    )));
                }
                let replayed = conn.take_replayed_updates()?;
                (res.config, Some(replayed))
            }
        };

        let binding = request.binding.clone();
        let operation_support = AcpOperationSupport::from_initialize(&init);
        conn.bind_session(
            binding.clone(),
            session_id.clone(),
            session_config,
            replayed.as_deref(),
        );

        let session = Self {
            conn,
            config_mutation_lock: DeadlineLock::new(),
            launch_config: config,
            binding,
            session_id,
            initialize_result: init,
            operation_support,
            reconcile_loader: Arc::new(StdioReconcileReplayLoader::new()),
        };

        if let Err(err) = session.apply_launch_posture(deadline) {
            session.shutdown();
            return Err(err);
        }

        Ok(session)
    }

    /// Replace the read-only [`ReconcileReplayLoader`] used by
    /// [`ferrohost_contracts::interactive::TurnReconciliation`].
    pub fn with_reconcile_loader(mut self, loader: Arc<dyn ReconcileReplayLoader>) -> Self {
        self.reconcile_loader = loader;
        self
    }

    /// Switch the session's active model via `session/set_config_option`.
    ///
    /// Serialized against concurrent config mutations, validates against the current
    /// server-advertised `model.options` BEFORE sending, sends the server's actual advertised
    /// model axis `id`, applies responses in exact receive order inside `reader_loop`, and
    /// verifies the returned snapshot matches the requested `model`.
    pub fn set_model(
        &self,
        model: &str,
        timeout: Duration,
    ) -> Result<AcpSessionConfig, AcpClientError> {
        let stage = "session/set_config_option(model)";
        let deadline = make_deadline(stage, timeout)?;
        let _mutation_guard = self
            .config_mutation_lock
            .lock_until(stage, deadline)
            .map_err(|err| normalize_timeout_err(err, timeout))?;

        // Fail fast before acquiring the writer lease if currently invalid.
        {
            let (lock, _) = &*self.conn.state;
            let guard = lock.lock().unwrap_or_else(|e| e.into_inner());
            if !self.conn.is_alive(&guard) {
                return Err(self.conn.exited_error(&guard));
            }
            guard.config.validate_model(model)?;
        }

        let mut sent_config_id = String::from("model");
        let (_raw, applied) = self
            .conn
            .call_config_rpc(false, stage, deadline, |guard| {
                guard.config.validate_model(model)?;
                let config_id = guard
                    .config
                    .model
                    .as_ref()
                    .map(|axis| axis.id.clone())
                    .unwrap_or_else(|| "model".to_owned());
                sent_config_id = config_id.clone();
                let rpc_id = guard.allocate_rpc_id();
                let frame =
                    encode_set_config_option(rpc_id.clone(), &self.session_id, &config_id, model)?;
                Ok((rpc_id, frame, PendingConfigRpc::SetConfigOption))
            })
            .map_err(|err| normalize_timeout_err(err, timeout))?;

        let decoded_config = match applied {
            Some(ConfigRpcApplied::ConfigOption(res)) => res?,
            _ => {
                return Err(AcpClientError::Protocol(AcpProtocolError::InvalidJsonRpc(
                    "missing decoded configOptions snapshot for model update".to_owned(),
                )));
            }
        };
        let effective_model = decoded_config
            .model
            .as_ref()
            .map(|axis| axis.current_value.as_str());
        if effective_model != Some(model) {
            return Err(AcpClientError::Protocol(AcpProtocolError::InvalidJsonRpc(
                format!(
                    "session/set_config_option({sent_config_id}) returned effective model `{effective_model:?}`, expected `{model}`"
                ),
            )));
        }

        Ok(self.config())
    }

    /// Switch the session's `thought_level` via `session/set_config_option`.
    ///
    /// Serialized against concurrent config mutations, validates against the active model's
    /// server-advertised `thought_level.options` BEFORE sending, sends the server's actual
    /// advertised effort axis `id`, applies responses in exact receive order inside
    /// `reader_loop`, and verifies the returned snapshot matches the requested `level`.
    pub fn set_thought_level(
        &self,
        level: &str,
        timeout: Duration,
    ) -> Result<AcpSessionConfig, AcpClientError> {
        let stage = "session/set_config_option(thought_level)";
        let deadline = make_deadline(stage, timeout)?;
        let _mutation_guard = self
            .config_mutation_lock
            .lock_until(stage, deadline)
            .map_err(|err| normalize_timeout_err(err, timeout))?;

        {
            let (lock, _) = &*self.conn.state;
            let guard = lock.lock().unwrap_or_else(|e| e.into_inner());
            if !self.conn.is_alive(&guard) {
                return Err(self.conn.exited_error(&guard));
            }
            guard.config.validate_thought_level(level)?;
        }

        let mut sent_config_id = String::from("thought_level");
        let (_raw, applied) = self
            .conn
            .call_config_rpc(false, stage, deadline, |guard| {
                guard.config.validate_thought_level(level)?;
                let config_id = guard
                    .config
                    .thought_level
                    .as_ref()
                    .map(|axis| axis.id.clone())
                    .unwrap_or_else(|| "thought_level".to_owned());
                sent_config_id = config_id.clone();
                let rpc_id = guard.allocate_rpc_id();
                let frame =
                    encode_set_config_option(rpc_id.clone(), &self.session_id, &config_id, level)?;
                Ok((rpc_id, frame, PendingConfigRpc::SetConfigOption))
            })
            .map_err(|err| normalize_timeout_err(err, timeout))?;

        let decoded_config = match applied {
            Some(ConfigRpcApplied::ConfigOption(res)) => res?,
            _ => {
                return Err(AcpClientError::Protocol(AcpProtocolError::InvalidJsonRpc(
                    "missing decoded configOptions snapshot for thought_level update".to_owned(),
                )));
            }
        };
        let effective_level = decoded_config
            .thought_level
            .as_ref()
            .map(|axis| axis.current_value.as_str());
        if effective_level != Some(level) {
            return Err(AcpClientError::Protocol(AcpProtocolError::InvalidJsonRpc(
                format!(
                    "session/set_config_option({sent_config_id}) returned effective thought_level `{effective_level:?}`, expected `{level}`"
                ),
            )));
        }

        Ok(self.config())
    }

    /// Switch the session's permission mode via `session/set_mode`.
    ///
    /// Serialized against concurrent config mutations, validates against `mode.options`, the
    /// uncertain-mode fail-closed latch (refusing any `allow_escalation == false` transition
    /// after a lost/timed-out mode reply until a confirmed server update arrives), and the strict
    /// non-escalation order `plan < default < accept-edits < auto` BEFORE sending. Also verifies
    /// that the server's authoritative effective mode matches `mode`.
    pub fn set_mode(
        &self,
        mode: &str,
        allow_escalation: bool,
        timeout: Duration,
    ) -> Result<AcpSessionConfig, AcpClientError> {
        let stage = "session/set_mode";
        let deadline = make_deadline(stage, timeout)?;
        let _mutation_guard = self
            .config_mutation_lock
            .lock_until(stage, deadline)
            .map_err(|err| normalize_timeout_err(err, timeout))?;

        {
            let (lock, _) = &*self.conn.state;
            let guard = lock.lock().unwrap_or_else(|e| e.into_inner());
            if !self.conn.is_alive(&guard) {
                return Err(self.conn.exited_error(&guard));
            }
            if guard.mode_uncertain && !allow_escalation {
                return Err(AcpClientError::PrivilegeEscalationRefused {
                    from: "unknown".to_owned(),
                    to: mode.to_owned(),
                });
            }
            guard
                .config
                .validate_mode_transition(mode, allow_escalation)?;
        }

        let (_raw, applied) = self
            .conn
            .call_config_rpc(true, stage, deadline, |guard| {
                if guard.mode_uncertain && !allow_escalation {
                    return Err(AcpClientError::PrivilegeEscalationRefused {
                        from: "unknown".to_owned(),
                        to: mode.to_owned(),
                    });
                }
                guard
                    .config
                    .validate_mode_transition(mode, allow_escalation)?;
                let notification_mode_version_at_send = guard.notification_mode_version;
                guard.next_set_mode_seq = guard.next_set_mode_seq.wrapping_add(1);
                let set_mode_seq = guard.next_set_mode_seq;
                let rpc_id = guard.allocate_rpc_id();
                let frame = encode_set_mode(rpc_id.clone(), &self.session_id, mode)?;
                Ok((
                    rpc_id,
                    frame,
                    PendingConfigRpc::SetMode {
                        requested_mode: mode.to_owned(),
                        notification_mode_version_at_send,
                        set_mode_seq,
                    },
                ))
            })
            .map_err(|err| normalize_timeout_err(err, timeout))?;

        match applied {
            Some(ConfigRpcApplied::Mode {
                decode_error: Some(err),
                ..
            }) => return Err(err),
            Some(ConfigRpcApplied::Mode {
                effective_mode,
                decode_error: None,
            }) => {
                if effective_mode.as_deref() != Some(mode) {
                    return Err(AcpClientError::Protocol(AcpProtocolError::InvalidJsonRpc(
                        format!(
                            "session/set_mode({mode}) resulted in effective mode `{effective_mode:?}` instead of `{mode}`"
                        ),
                    )));
                }
            }
            _ => {
                return Err(AcpClientError::Protocol(AcpProtocolError::InvalidJsonRpc(
                    "missing effective mode confirmation for session/set_mode".to_owned(),
                )));
            }
        }

        Ok(self.config())
    }

    /// List persisted Antigravity ACP sessions known to this server (`session/list`).
    pub fn list_sessions(
        &self,
        cwd: Option<&str>,
        timeout: Duration,
    ) -> Result<SessionListResult, AcpClientError> {
        let rpc_id = self.conn.allocate_rpc_id();
        let frame = encode_session_list(rpc_id.clone(), cwd)?;
        let result = self
            .conn
            .call_rpc_timed(rpc_id, frame, "session/list", timeout)?;
        Ok(decode_session_list_result(&result)?)
    }

    /// Send `session/close` for the bound session and ALWAYS retire the supervised child process
    /// (even if `session/close` fails or times out).
    pub fn close_session(&self, timeout: Duration) -> Result<(), AcpClientError> {
        let result = (|| {
            let rpc_id = self.conn.allocate_rpc_id();
            let frame = encode_session_close(rpc_id.clone(), &self.session_id)?;
            let _ = self
                .conn
                .call_rpc_timed(rpc_id, frame, "session/close", timeout)?;
            Ok(())
        })();
        self.shutdown();
        result
    }

    /// Gracefully shut down and reap the supervised child process (idempotent).
    pub fn shutdown(&self) {
        self.conn.shutdown();
    }

    /// Start a single `session/prompt` turn without blocking for completion, allowing callers
    /// to observe `Busy`, issue `TurnInterrupt::interrupt`, or answer pending permissions while
    /// the turn is in flight.
    ///
    /// Operator `text` is sent verbatim with ZERO marker injection; `request.request_id()` is
    /// passed separately in `_meta.clientRequestId`.
    pub fn start_turn(
        &self,
        request: TurnRequest<'_>,
        text: &str,
    ) -> Result<ActiveTurnHandle, TurnDeliveryOutcome> {
        self.start_turn_with_deadline(request, text, None)
    }

    pub(crate) fn start_turn_with_deadline(
        &self,
        request: TurnRequest<'_>,
        text: &str,
        deadline: Option<Instant>,
    ) -> Result<ActiveTurnHandle, TurnDeliveryOutcome> {
        if request.binding() != &self.binding {
            return Err(TurnDeliveryOutcome::Rejected {
                reason: "session binding mismatch".to_owned(),
            });
        }

        let mut lease = match self.conn.writer.acquire("session/prompt", deadline) {
            Ok(lease) => lease,
            Err(err) => {
                return Err(TurnDeliveryOutcome::Rejected {
                    reason: err.to_string(),
                });
            }
        };

        let (rpc_id, frame) = {
            let (lock, _) = &*self.conn.state;
            let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
            let alive = self.conn.is_alive(&guard);
            let Some(tracker) = guard.tracker.as_ref() else {
                return Err(TurnDeliveryOutcome::Rejected {
                    reason: "ACP session is not initialized".to_owned(),
                });
            };
            if guard.protocol_integrity_fence {
                let detail = guard
                    .protocol_integrity_reason
                    .as_deref()
                    .unwrap_or("corrupt protocol frame observed");
                return Err(TurnDeliveryOutcome::Rejected {
                    reason: format!("ACP session protocol integrity compromised: {detail}"),
                });
            }
            if guard.cancel_in_progress > 0 {
                return Err(TurnDeliveryOutcome::Rejected {
                    reason: "ACP session cancellation is currently in progress".to_owned(),
                });
            }
            if !tracker.can_accept_prompt(alive) || !guard.timed_out_prompt_rpcs.is_empty() {
                let reason = if !alive {
                    "ACP session process has exited"
                } else if tracker.unconfirmed_fence().is_some() {
                    "ACP session has an unresolved unconfirmed delivery fence"
                } else if !guard.timed_out_prompt_rpcs.is_empty() {
                    "ACP session still has a timed-out prompt awaiting server reply"
                } else if !tracker.pending_permissions().is_empty() {
                    "ACP session has a pending permission request"
                } else if !tracker.active_tools().is_empty() {
                    "ACP session still has active tools running"
                } else {
                    "ACP session already has an active turn in flight"
                };
                return Err(TurnDeliveryOutcome::Rejected {
                    reason: reason.to_owned(),
                });
            }

            let rpc_id = guard.allocate_rpc_id();
            let meta = prompt_meta_with_request_id(request.request_id());
            let frame =
                match encode_session_prompt(rpc_id.clone(), &self.session_id, text, Some(&meta)) {
                    Ok(frame) => frame,
                    Err(err) => {
                        return Err(TurnDeliveryOutcome::Rejected {
                            reason: err.to_string(),
                        });
                    }
                };

            if let Some(tracker) = guard.tracker.as_mut()
                && let Err(err) =
                    tracker.begin_prompt(rpc_id.clone(), request.request_id().to_owned(), alive)
            {
                return Err(TurnDeliveryOutcome::Rejected {
                    reason: err.to_string(),
                });
            }
            guard.active_prompt_saw_evidence = false;
            (rpc_id, frame)
        };

        let write_result =
            lease.write_frame_until(&frame, &*self.conn.control, "session/prompt", deadline);
        drop(lease);

        if let Err(err) = write_result {
            {
                let (lock, cvar) = &*self.conn.state;
                let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
                guard.active_prompt_saw_evidence = false;
                if let Some(tracker) = guard.tracker.as_mut() {
                    let _ = tracker.on_transport_uncertainty(
                        request.request_id().to_owned(),
                        "prompt_write_error".to_owned(),
                    );
                }
                guard.record_completed_prompt(
                    rpc_id,
                    PromptCompletion::OutcomeUnknown {
                        stage: "session/prompt".to_owned(),
                        message: err.error.to_string(),
                    },
                );
                cvar.notify_all();
            }
            if err.partial_bytes_written {
                self.conn.shutdown_with_grace(Duration::ZERO);
            }
            return Err(TurnDeliveryOutcome::OutcomeUnknown {
                stage: "session/prompt".to_owned(),
                message: err.error.to_string(),
            });
        }

        Ok(ActiveTurnHandle {
            conn_id: self.conn.conn_id,
            rpc_id,
            request_id: request.request_id().to_owned(),
        })
    }

    /// Block up to `timeout` awaiting completion of a turn previously started via
    /// [`Self::start_turn`].
    ///
    /// Rejects handles issued by another connection without mutating state, never re-installs an
    /// unconfirmed delivery fence for already-settled or evicted handles, and latches
    /// `tracker.on_transport_uncertainty` on timeout for the matching active prompt without ever
    /// auto-retrying.
    pub fn wait_for_turn(
        &self,
        handle: &ActiveTurnHandle,
        timeout: Duration,
    ) -> TurnDeliveryOutcome {
        let Some(deadline) = Instant::now().checked_add(timeout) else {
            return TurnDeliveryOutcome::OutcomeUnknown {
                stage: "session/prompt".to_owned(),
                message: "invalid prompt wait timeout".to_owned(),
            };
        };
        self.wait_for_turn_until(handle, deadline, timeout)
    }

    pub(crate) fn wait_for_turn_until(
        &self,
        handle: &ActiveTurnHandle,
        deadline: Instant,
        reported_timeout: Duration,
    ) -> TurnDeliveryOutcome {
        if handle.conn_id != self.conn.conn_id {
            return TurnDeliveryOutcome::Rejected {
                reason: "turn handle does not belong to this ACP session connection".to_owned(),
            };
        }

        let (lock, cvar) = &*self.conn.state;
        let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
        loop {
            if let Some(completion) = guard.completed_prompts.get(&handle.rpc_id) {
                return match completion {
                    PromptCompletion::Accepted { turn_id, .. } => TurnDeliveryOutcome::Accepted {
                        turn_id: turn_id.clone(),
                    },
                    PromptCompletion::Rejected { reason } => TurnDeliveryOutcome::Rejected {
                        reason: reason.clone(),
                    },
                    PromptCompletion::OutcomeUnknown { stage, message } => {
                        TurnDeliveryOutcome::OutcomeUnknown {
                            stage: stage.clone(),
                            message: message.clone(),
                        }
                    }
                };
            }

            let is_active = guard
                .tracker
                .as_ref()
                .and_then(|t| t.active_prompt())
                .is_some_and(|a| a.rpc_id == handle.rpc_id && a.request_id == handle.request_id);
            if !is_active {
                // Already settled, reconciled, or evicted handle: return cleanly without
                // re-installing an unconfirmed fence or mutating readiness.
                return TurnDeliveryOutcome::OutcomeUnknown {
                    stage: "session/prompt".to_owned(),
                    message: "turn handle is no longer active on this ACP session".to_owned(),
                };
            }

            if guard.reader_closed {
                guard.active_prompt_saw_evidence = false;
                if let Some(tracker) = guard.tracker.as_mut() {
                    let _ = tracker.on_transport_uncertainty(
                        handle.request_id.clone(),
                        "transport_eof".to_owned(),
                    );
                }
                let message = self.conn.exited_error(&guard).to_string();
                guard.record_completed_prompt(
                    handle.rpc_id.clone(),
                    PromptCompletion::OutcomeUnknown {
                        stage: "session/prompt".to_owned(),
                        message: message.clone(),
                    },
                );
                return TurnDeliveryOutcome::OutcomeUnknown {
                    stage: "session/prompt".to_owned(),
                    message,
                };
            }

            let now = Instant::now();
            if now >= deadline {
                guard.timed_out_prompt_rpcs.insert(handle.rpc_id.clone());
                guard.active_prompt_saw_evidence = false;
                if let Some(tracker) = guard.tracker.as_mut() {
                    let _ = tracker.on_transport_uncertainty(
                        handle.request_id.clone(),
                        "prompt_ack_timeout".to_owned(),
                    );
                }
                let message = format!(
                    "timed out after {}ms awaiting session/prompt reply",
                    reported_timeout.as_millis()
                );
                guard.record_completed_prompt(
                    handle.rpc_id.clone(),
                    PromptCompletion::OutcomeUnknown {
                        stage: "session/prompt".to_owned(),
                        message: message.clone(),
                    },
                );
                cvar.notify_all();
                return TurnDeliveryOutcome::OutcomeUnknown {
                    stage: "session/prompt".to_owned(),
                    message,
                };
            }

            let remaining = deadline - now;
            let (new_guard, _) = cvar
                .wait_timeout(guard, remaining)
                .unwrap_or_else(|e| e.into_inner());
            guard = new_guard;
        }
    }

    /// Wait up to `timeout` for the active turn to report a server-assigned `messageId`
    /// (`observed_turn_id`), returning it immediately once observed.
    pub fn wait_for_active_turn_id(&self, timeout: Duration) -> Option<String> {
        let deadline = Instant::now().checked_add(timeout)?;
        let (lock, cvar) = &*self.conn.state;
        let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
        loop {
            if let Some(turn_id) = guard
                .tracker
                .as_ref()
                .and_then(|t| t.active_prompt())
                .and_then(|a| a.observed_turn_id.clone())
            {
                return Some(turn_id);
            }
            if guard.reader_closed
                || guard
                    .tracker
                    .as_ref()
                    .is_some_and(|t| t.active_prompt().is_none())
            {
                return None;
            }
            let now = Instant::now();
            if now >= deadline {
                return None;
            }
            let (new_guard, _) = cvar
                .wait_timeout(guard, deadline - now)
                .unwrap_or_else(|e| e.into_inner());
            guard = new_guard;
        }
    }

    /// Wait up to `timeout` for at least one pending permission request to arrive from the
    /// server.
    pub fn wait_for_pending_permission(&self, timeout: Duration) -> Option<PermissionRequest> {
        let deadline = Instant::now().checked_add(timeout)?;
        let (lock, cvar) = &*self.conn.state;
        let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
        loop {
            if let Some(first) = guard.tracked_permissions.first() {
                return Some(first.contract_request.clone());
            }
            if guard.reader_closed {
                return None;
            }
            let now = Instant::now();
            if now >= deadline {
                return None;
            }
            let (new_guard, _) = cvar
                .wait_timeout(guard, deadline - now)
                .unwrap_or_else(|e| e.into_inner());
            guard = new_guard;
        }
    }

    /// Decoded `initialize` handshake payload.
    pub fn initialize_result(&self) -> &InitializeResult {
        &self.initialize_result
    }

    /// Explicit operation-support matrix derived from `initialize`.
    ///
    /// `Reset` and `Compact` are ALWAYS reported as [`AcpOperationStatus::Unsupported`].
    pub fn operation_support(&self) -> &AcpOperationSupport {
        &self.operation_support
    }

    /// Snapshot of the current server-advertised dynamic session configuration.
    pub fn config(&self) -> AcpSessionConfig {
        let (lock, _) = &*self.conn.state;
        lock.lock()
            .unwrap_or_else(|e| e.into_inner())
            .config
            .clone()
    }

    /// Exact session identity binding pinned to this session.
    pub fn binding(&self) -> &AdapterIdentityBinding {
        &self.binding
    }

    /// Validated lowercase canonical UUID for this ACP session.
    pub fn session_id(&self) -> &AcpSessionId {
        &self.session_id
    }

    /// OS PID of the supervised child process when backed by a real subprocess.
    pub fn child_pid(&self) -> Option<u32> {
        self.conn.control.pid()
    }

    /// Bounded stderr diagnostic tail captured from the supervised child process.
    pub fn stderr_tail(&self) -> String {
        self.conn.control.stderr_tail()
    }

    /// Currently pending server-initiated permission requests mapped to contract
    /// [`PermissionRequest`] values.
    pub fn pending_permissions(&self) -> Vec<PermissionRequest> {
        let (lock, _) = &*self.conn.state;
        lock.lock()
            .unwrap_or_else(|e| e.into_inner())
            .tracked_permissions
            .iter()
            .map(|p| p.contract_request.clone())
            .collect()
    }

    /// Detailed ACP permission payloads currently awaiting a decision.
    pub fn pending_acp_permissions(&self) -> Vec<PendingAcpPermission> {
        let (lock, _) = &*self.conn.state;
        lock.lock()
            .unwrap_or_else(|e| e.into_inner())
            .tracker
            .as_ref()
            .map(|t| t.pending_permissions().values().cloned().collect())
            .unwrap_or_default()
    }

    /// Most recent completed turn stop reason, if any.
    pub fn last_stop_reason(&self) -> Option<AcpStopReason> {
        let (lock, _) = &*self.conn.state;
        lock.lock()
            .unwrap_or_else(|e| e.into_inner())
            .tracker
            .as_ref()
            .and_then(|t| t.last_stop_reason().cloned())
    }

    /// Most recent completed turn token usage, if reported.
    pub fn last_usage(&self) -> Option<AcpTurnUsage> {
        let (lock, _) = &*self.conn.state;
        lock.lock()
            .unwrap_or_else(|e| e.into_inner())
            .tracker
            .as_ref()
            .and_then(|t| t.last_usage().cloned())
    }
}

fn normalize_timeout_err(err: AcpClientError, timeout: Duration) -> AcpClientError {
    match err {
        AcpClientError::Timeout { stage, .. } => AcpClientError::Timeout {
            stage,
            timeout_ms: u64::try_from(timeout.as_millis()).unwrap_or(u64::MAX),
        },
        other => other,
    }
}
