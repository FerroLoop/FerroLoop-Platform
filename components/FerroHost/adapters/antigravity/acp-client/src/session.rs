//! Zero-deadlock reader/writer ACP session controller (`AcpSession`), strict `launch` /
//! `resume` / `load` handshakes, live config updates, and pluggable read-only replay loader.

use std::collections::{HashMap, HashSet, VecDeque};
use std::fmt;
use std::io::Write;
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use ferrohost_antigravity_acp_protocol::{
    AcpLaunchPosture, AcpOperationSupport, AcpPermissionRequest, AcpProtocolError,
    AcpSessionConfig, AcpSessionId, AcpSessionUpdate, AcpSessionUpdateKind, AcpStopReason,
    AcpToolCallStatus, AcpTurnTracker, AcpTurnUsage, ERR_AUTH_REQUIRED, ERR_INVALID_PARAMS,
    ERR_METHOD_NOT_FOUND, ERR_SESSION_NOT_FOUND, IncomingMessage, InitializeResult,
    PendingAcpPermission, PromptResult, RpcErrorObject, RpcId, SessionListResult,
    decode_incoming_line, decode_permission_request, decode_prompt_result,
    decode_session_list_result, decode_session_load_result, decode_session_new_result,
    decode_session_resume_result, decode_session_update, decode_set_config_option_result,
    encode_initialize, encode_session_close, encode_session_list, encode_session_load,
    encode_session_new, encode_session_prompt, encode_session_resume, encode_set_config_option,
    encode_set_mode, prompt_meta_with_request_id, verify_required_capabilities,
};
use ferrohost_contracts::interactive::{
    InteractiveOperation, PermissionRequest, Qualification, TurnRequest, exact_resume_id,
    require_operation,
};
use ferrohost_contracts::{AdapterIdentityBinding, AttachOrResumeRequest, TurnDeliveryOutcome};
use serde_json::Value;

use crate::error::AcpClientError;
use crate::process::{
    AcpLaunchConfig, AcpProcessControl, AcpTransport, DEFAULT_SHUTDOWN_GRACE, SupervisedStdioChild,
    read_acp_frame_line,
};

/// Canonical FerroHost vendor identifier for Antigravity.
pub const VENDOR_ID: &str = "antigravity";

/// Client name reported during the ACP `initialize` handshake.
pub const ACP_CLIENT_NAME: &str = "ferrohost-antigravity-acp-client";

/// Client version reported during the ACP `initialize` handshake.
pub const ACP_CLIENT_VERSION: &str = env!("CARGO_PKG_VERSION");

const MAX_COMPLETED_PROMPTS: usize = 64;
const MAX_TRACKED_TOOL_PROGRESS: usize = 4096;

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
    pub(crate) contract_request: PermissionRequest,
    pub(crate) acp_request: AcpPermissionRequest,
}

#[derive(Debug, Clone, Copy)]
struct ToolProgressEntry {
    status: AcpToolCallStatus,
    progress_seq: u64,
}

pub(crate) struct SessionState {
    next_rpc_id: i64,
    pub(crate) binding: Option<AdapterIdentityBinding>,
    pub(crate) tracker: Option<AcpTurnTracker>,
    pub(crate) config: AcpSessionConfig,
    pending_rpcs: HashMap<RpcId, Option<RpcReply>>,
    pub(crate) completed_prompts: HashMap<RpcId, PromptCompletion>,
    completed_prompt_order: VecDeque<RpcId>,
    pub(crate) timed_out_prompt_rpcs: HashSet<RpcId>,
    pub(crate) tracked_permissions: Vec<TrackedPermission>,
    tool_progress: HashMap<String, ToolProgressEntry>,
    tool_progress_order: VecDeque<String>,
    pub(crate) turn_completion_seq: u64,
    pub(crate) turn_cancelled_seq: u64,
    pub(crate) assistant_response_seq: u64,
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
            pending_rpcs: HashMap::new(),
            completed_prompts: HashMap::new(),
            completed_prompt_order: VecDeque::new(),
            timed_out_prompt_rpcs: HashSet::new(),
            tracked_permissions: Vec::new(),
            tool_progress: HashMap::new(),
            tool_progress_order: VecDeque::new(),
            turn_completion_seq: 0,
            turn_cancelled_seq: 0,
            assistant_response_seq: 0,
            replay_buffer: None,
            replay_error: None,
            reader_closed: false,
            reader_error: None,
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

    pub(crate) fn tool_progress_seq(&self, tool_call_id: &str) -> u64 {
        self.tool_progress
            .get(tool_call_id)
            .map_or(0, |entry| entry.progress_seq)
    }

    /// Record that `tool_call_id` is now pending permission without counting as progress.
    fn note_permission_tool_pending(&mut self, tool_call_id: &str) {
        if let Some(entry) = self.tool_progress.get_mut(tool_call_id) {
            entry.status = AcpToolCallStatus::Pending;
            return;
        }
        while self.tool_progress_order.len() >= MAX_TRACKED_TOOL_PROGRESS {
            if let Some(evicted) = self.tool_progress_order.pop_front() {
                self.tool_progress.remove(&evicted);
            }
        }
        self.tool_progress_order.push_back(tool_call_id.to_owned());
        self.tool_progress.insert(
            tool_call_id.to_owned(),
            ToolProgressEntry {
                status: AcpToolCallStatus::Pending,
                progress_seq: 0,
            },
        );
    }

    /// Record an observed tool status transition for `tool_call_id`. Only a status change to a
    /// non-`Pending` status advances that tool's progress sequence.
    fn record_tool_status(&mut self, tool_call_id: &str, status: AcpToolCallStatus) {
        let is_progress_status = status != AcpToolCallStatus::Pending;
        if let Some(entry) = self.tool_progress.get_mut(tool_call_id) {
            if entry.status != status {
                entry.status = status;
                if is_progress_status {
                    entry.progress_seq = entry.progress_seq.wrapping_add(1);
                }
            }
            return;
        }
        while self.tool_progress_order.len() >= MAX_TRACKED_TOOL_PROGRESS {
            if let Some(evicted) = self.tool_progress_order.pop_front() {
                self.tool_progress.remove(&evicted);
            }
        }
        self.tool_progress_order.push_back(tool_call_id.to_owned());
        self.tool_progress.insert(
            tool_call_id.to_owned(),
            ToolProgressEntry {
                status,
                progress_seq: u64::from(is_progress_status),
            },
        );
    }

    fn has_at_most_one_unresolved_permission(&self) -> bool {
        self.tracked_permissions.is_empty()
            && self
                .tracker
                .as_ref()
                .is_none_or(|t| t.pending_permissions().len() <= 1)
    }

    fn apply_config_preserving_tier(&mut self, updated: AcpSessionConfig) {
        let preserved_tier = updated.tier.or_else(|| self.config.tier.clone());
        self.config = AcpSessionConfig {
            model: updated.model,
            thought_level: updated.thought_level,
            mode: updated.mode,
            tier: preserved_tier,
        };
    }
}

/// Owned transport + reader thread + process supervisor with RAII cleanup on drop.
///
/// Lock discipline: `writer` and `state` are NEVER held simultaneously, guaranteeing zero
/// deadlocks across concurrent `observe`, `deliver`, `interrupt`, `respond`, and config RPCs.
pub(crate) struct RawConnection {
    pub(crate) state: Arc<(Mutex<SessionState>, Condvar)>,
    pub(crate) writer: Mutex<Option<Box<dyn Write + Send>>>,
    pub(crate) control: Arc<dyn AcpProcessControl>,
    reader_thread: Mutex<Option<JoinHandle<()>>>,
}

impl RawConnection {
    fn start(transport: AcpTransport) -> Result<Self, AcpClientError> {
        let state = Arc::new((Mutex::new(SessionState::new()), Condvar::new()));
        let reader_state = Arc::clone(&state);
        let mut reader = transport.reader;
        let control = transport.control;

        let writer = transport.writer;
        let handle = match thread::Builder::new()
            .name("acp-stdout-reader".to_owned())
            .spawn(move || reader_loop(&mut *reader, &reader_state))
        {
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
            state,
            writer: Mutex::new(Some(writer)),
            control,
            reader_thread: Mutex::new(Some(handle)),
        })
    }

    pub(crate) fn allocate_rpc_id(&self) -> RpcId {
        let (lock, _) = &*self.state;
        let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
        guard.allocate_rpc_id()
    }

    pub(crate) fn is_alive(&self, state: &SessionState) -> bool {
        !state.reader_closed && self.control.is_alive()
    }

    pub(crate) fn write_frame(&self, frame: &str) -> Result<(), AcpClientError> {
        let mut guard = self.writer.lock().unwrap_or_else(|e| e.into_inner());
        let Some(writer) = guard.as_mut() else {
            return Err(AcpClientError::Exited("ACP stdin is closed".to_owned()));
        };
        writer
            .write_all(frame.as_bytes())
            .and_then(|()| writer.write_all(b"\n"))
            .and_then(|()| writer.flush())
            .map_err(|err| AcpClientError::Transport(format!("failed writing ACP frame: {err}")))
    }

    pub(crate) fn write_frames(&self, frames: &[String]) -> Result<(), AcpClientError> {
        let mut guard = self.writer.lock().unwrap_or_else(|e| e.into_inner());
        let Some(writer) = guard.as_mut() else {
            return Err(AcpClientError::Exited("ACP stdin is closed".to_owned()));
        };
        for frame in frames {
            writer
                .write_all(frame.as_bytes())
                .and_then(|()| writer.write_all(b"\n"))
                .map_err(|err| {
                    AcpClientError::Transport(format!("failed writing ACP frame: {err}"))
                })?;
        }
        writer
            .flush()
            .map_err(|err| AcpClientError::Transport(format!("failed flushing ACP frames: {err}")))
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
        {
            let (lock, _) = &*self.state;
            let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
            if !self.is_alive(&guard) {
                return Err(self.exited_error(&guard));
            }
            guard.pending_rpcs.insert(rpc_id.clone(), None);
        }

        if let Err(err) = self.write_frame(&frame) {
            let (lock, _) = &*self.state;
            let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
            guard.pending_rpcs.remove(&rpc_id);
            return Err(err);
        }

        let (lock, cvar) = &*self.state;
        let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
        loop {
            if let Some(Some(reply)) = guard.pending_rpcs.get(&rpc_id) {
                let reply = reply.clone();
                guard.pending_rpcs.remove(&rpc_id);
                return match reply {
                    RpcReply::Result(value) => Ok(value),
                    RpcReply::Error(err_obj) => {
                        Err(AcpClientError::from(err_obj.into_protocol_error()))
                    }
                };
            }
            if guard.reader_closed {
                guard.pending_rpcs.remove(&rpc_id);
                return Err(self.exited_error(&guard));
            }
            let now = Instant::now();
            if now >= deadline {
                guard.pending_rpcs.remove(&rpc_id);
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
        // 1. Close stdin first so well-behaved processes exit cleanly on EOF.
        let _ = self.writer.lock().unwrap_or_else(|e| e.into_inner()).take();
        // 2. Gracefully wait, then SIGTERM / SIGKILL process group and reap.
        self.control.shutdown(DEFAULT_SHUTDOWN_GRACE);
        // 3. Join stdout reader thread (guaranteed to see EOF once child exits).
        if let Some(handle) = self
            .reader_thread
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
        {
            let _ = handle.join();
        }
        let (lock, cvar) = &*self.state;
        let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
        guard.reader_closed = true;
        cvar.notify_all();
    }
}

impl Drop for RawConnection {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn reader_loop(reader: &mut dyn std::io::BufRead, state_pair: &(Mutex<SessionState>, Condvar)) {
    let (lock, cvar) = state_pair;
    loop {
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

        let msg = match decode_incoming_line(&line) {
            Ok(msg) => msg,
            Err(proto_err) => {
                mark_reader_closed(lock, cvar, Some(AcpClientError::from(proto_err)));
                return;
            }
        };

        let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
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

fn handle_incoming_message(state: &mut SessionState, msg: IncomingMessage) {
    match msg {
        IncomingMessage::Response { id, result } => {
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
                match decode_prompt_result(&result) {
                    Ok(prompt_result) => {
                        let cancelled = prompt_result.stop_reason == AcpStopReason::Cancelled;
                        if let Some(tracker) = state.tracker.as_mut() {
                            let _ = tracker.on_prompt_result(&id, prompt_result.clone());
                        }
                        if cancelled {
                            state.tracked_permissions.clear();
                            state.turn_cancelled_seq = state.turn_cancelled_seq.wrapping_add(1);
                        } else if state.has_at_most_one_unresolved_permission() {
                            state.turn_completion_seq = state.turn_completion_seq.wrapping_add(1);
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
                if is_pre_execution_prompt_error(error.code) {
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

                    if let Some(tracker) = state.tracker.as_mut() {
                        let _ = tracker.on_session_update(&update);
                    }

                    match &update.kind {
                        AcpSessionUpdateKind::ConfigOptionUpdate { config } => {
                            state.apply_config_preserving_tier(config.clone());
                        }
                        AcpSessionUpdateKind::CurrentModeUpdate { mode_id } => {
                            let _ = state.config.apply_current_mode(mode_id);
                        }
                        AcpSessionUpdateKind::ToolCall(tc) => {
                            state.record_tool_status(&tc.tool_call_id, tc.status);
                        }
                        AcpSessionUpdateKind::ToolCallUpdate(tcu) => {
                            if let Some(status) = tcu.status {
                                state.record_tool_status(&tcu.tool_call_id, status);
                            }
                        }
                        AcpSessionUpdateKind::AgentMessageChunk { .. }
                        | AcpSessionUpdateKind::AgentThoughtChunk { .. }
                            if state.has_at_most_one_unresolved_permission() =>
                        {
                            state.assistant_response_seq =
                                state.assistant_response_seq.wrapping_add(1);
                        }
                        _ => {}
                    }
                }
                Err(proto_err) => {
                    if state.replay_buffer.is_some() && state.replay_error.is_none() {
                        state.replay_error = Some(AcpClientError::from(proto_err));
                    }
                }
            }
        }
        IncomingMessage::ServerRequest { id, method, params } => {
            if method != "session/request_permission" {
                return;
            }
            let Ok(perm_req) = decode_permission_request(&params) else {
                return;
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
            let request_id_str = id.to_string();
            if !is_valid_contract_id(&request_id_str)
                || state
                    .tracked_permissions
                    .iter()
                    .any(|p| p.contract_request.request_id == request_id_str)
            {
                return;
            }
            let turn_id = tracker
                .active_prompt()
                .and_then(|a| a.observed_turn_id.clone())
                .or_else(|| tracker.active_prompt().map(|a| a.request_id.clone()))
                .unwrap_or_else(|| perm_req.tool_call.tool_call_id.clone());
            if !is_valid_contract_id(&turn_id) {
                return;
            }
            if tracker
                .on_permission_request(id.clone(), perm_req.clone())
                .is_ok()
            {
                let tool_call_id = perm_req.tool_call.tool_call_id.clone();
                state.note_permission_tool_pending(&tool_call_id);
                state.tracked_permissions.push(TrackedPermission {
                    rpc_id: id,
                    tool_call_id,
                    contract_request: PermissionRequest {
                        binding,
                        turn_id,
                        request_id: request_id_str,
                    },
                    acp_request: perm_req,
                });
            }
        }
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

/// Bound 1:1 supervised Antigravity ACP session implementing all five
/// `ferrohost_contracts::interactive` traits.
pub struct AcpSession {
    pub(crate) conn: RawConnection,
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
            launch_config: config,
            binding,
            session_id: new_res.session_id,
            initialize_result: init,
            operation_support,
            reconcile_loader: Arc::new(StdioReconcileReplayLoader::new()),
        };

        session.apply_launch_posture(deadline)?;

        Ok(session)
    }

    /// Enforce `launch_config.posture` after opening or resuming a session:
    /// - `Plan`: de-escalate to `plan` (never escalates).
    /// - `Default`: if the server advertised a mode axis and opened elsewhere, de-escalate
    ///   to `default` (refuses silent escalation from `plan` to `default`).
    /// - `AcceptEdits`: switch to explicitly requested `accept-edits` if advertised.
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
            launch_config: config,
            binding,
            session_id,
            initialize_result: init,
            operation_support,
            reconcile_loader: Arc::new(StdioReconcileReplayLoader::new()),
        };

        session.apply_launch_posture(deadline)?;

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
    /// Validates against the current server-advertised `model.options` BEFORE sending, and
    /// updates the full [`AcpSessionConfig`] from the server's response (clearing
    /// `thought_level` when the new model does not advertise it).
    pub fn set_model(
        &self,
        model: &str,
        timeout: Duration,
    ) -> Result<AcpSessionConfig, AcpClientError> {
        {
            let (lock, _) = &*self.conn.state;
            let guard = lock.lock().unwrap_or_else(|e| e.into_inner());
            if !self.conn.is_alive(&guard) {
                return Err(self.conn.exited_error(&guard));
            }
            guard.config.validate_model(model)?;
        }

        let rpc_id = self.conn.allocate_rpc_id();
        let frame = encode_set_config_option(rpc_id.clone(), &self.session_id, "model", model)?;
        let result =
            self.conn
                .call_rpc_timed(rpc_id, frame, "session/set_config_option(model)", timeout)?;
        let decoded = decode_set_config_option_result(&result)?;

        let (lock, cvar) = &*self.conn.state;
        let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
        guard.apply_config_preserving_tier(decoded.config);
        cvar.notify_all();
        Ok(guard.config.clone())
    }

    /// Switch the session's `thought_level` via `session/set_config_option`.
    ///
    /// Validates against the active model's server-advertised `thought_level.options` BEFORE
    /// sending, refusing ANY level when the active model has no `thought_level` axis.
    pub fn set_thought_level(
        &self,
        level: &str,
        timeout: Duration,
    ) -> Result<AcpSessionConfig, AcpClientError> {
        {
            let (lock, _) = &*self.conn.state;
            let guard = lock.lock().unwrap_or_else(|e| e.into_inner());
            if !self.conn.is_alive(&guard) {
                return Err(self.conn.exited_error(&guard));
            }
            guard.config.validate_thought_level(level)?;
        }

        let rpc_id = self.conn.allocate_rpc_id();
        let frame =
            encode_set_config_option(rpc_id.clone(), &self.session_id, "thought_level", level)?;
        let result = self.conn.call_rpc_timed(
            rpc_id,
            frame,
            "session/set_config_option(thought_level)",
            timeout,
        )?;
        let decoded = decode_set_config_option_result(&result)?;

        let (lock, cvar) = &*self.conn.state;
        let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
        guard.apply_config_preserving_tier(decoded.config);
        cvar.notify_all();
        Ok(guard.config.clone())
    }

    /// Switch the session's permission mode via `session/set_mode`.
    ///
    /// Validates against `mode.options` AND the strict non-escalation order
    /// `plan < default < accept-edits < auto` BEFORE sending. Moving to a more permissive (or
    /// unranked) mode is refused with [`AcpClientError::PrivilegeEscalationRefused`] unless
    /// `allow_escalation == true`.
    pub fn set_mode(
        &self,
        mode: &str,
        allow_escalation: bool,
        timeout: Duration,
    ) -> Result<AcpSessionConfig, AcpClientError> {
        {
            let (lock, _) = &*self.conn.state;
            let guard = lock.lock().unwrap_or_else(|e| e.into_inner());
            if !self.conn.is_alive(&guard) {
                return Err(self.conn.exited_error(&guard));
            }
            guard
                .config
                .validate_mode_transition(mode, allow_escalation)?;
        }

        let rpc_id = self.conn.allocate_rpc_id();
        let frame = encode_set_mode(rpc_id.clone(), &self.session_id, mode)?;
        let result = self
            .conn
            .call_rpc_timed(rpc_id, frame, "session/set_mode", timeout)?;
        let obj = result.as_object().ok_or_else(|| {
            AcpClientError::Protocol(AcpProtocolError::InvalidJsonRpc(
                "`session/set_mode` result must be a JSON object".to_owned(),
            ))
        })?;

        let (lock, cvar) = &*self.conn.state;
        let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
        if obj.contains_key("configOptions") || obj.contains_key("config_options") {
            let decoded = decode_set_config_option_result(&result)?;
            guard.apply_config_preserving_tier(decoded.config);
        } else {
            guard.config.apply_current_mode(mode)?;
        }
        cvar.notify_all();
        Ok(guard.config.clone())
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

    /// Send `session/close` for the bound session and gracefully shut down the supervised
    /// child process.
    pub fn close_session(&self, timeout: Duration) -> Result<(), AcpClientError> {
        let rpc_id = self.conn.allocate_rpc_id();
        let frame = encode_session_close(rpc_id.clone(), &self.session_id)?;
        let _ = self
            .conn
            .call_rpc_timed(rpc_id, frame, "session/close", timeout)?;
        self.shutdown();
        Ok(())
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
        if request.binding() != &self.binding {
            return Err(TurnDeliveryOutcome::Rejected {
                reason: "session binding mismatch".to_owned(),
            });
        }

        let (rpc_id, frame) = {
            let (lock, _) = &*self.conn.state;
            let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
            let alive = self.conn.is_alive(&guard);
            let Some(tracker) = guard.tracker.as_ref() else {
                return Err(TurnDeliveryOutcome::Rejected {
                    reason: "ACP session is not initialized".to_owned(),
                });
            };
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
            (rpc_id, frame)
        };

        if let Err(err) = self.conn.write_frame(&frame) {
            let (lock, cvar) = &*self.conn.state;
            let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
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
                    message: err.to_string(),
                },
            );
            cvar.notify_all();
            return Err(TurnDeliveryOutcome::OutcomeUnknown {
                stage: "session/prompt".to_owned(),
                message: err.to_string(),
            });
        }

        Ok(ActiveTurnHandle {
            rpc_id,
            request_id: request.request_id().to_owned(),
        })
    }

    /// Block up to `timeout` awaiting completion of a turn previously started via
    /// [`Self::start_turn`].
    ///
    /// On timeout, latches `tracker.on_transport_uncertainty` and returns
    /// [`TurnDeliveryOutcome::OutcomeUnknown`] without ever auto-retrying.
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

            if guard.reader_closed {
                if let Some(tracker) = guard.tracker.as_mut() {
                    let _ = tracker.on_transport_uncertainty(
                        handle.request_id.clone(),
                        "transport_eof".to_owned(),
                    );
                }
                return TurnDeliveryOutcome::OutcomeUnknown {
                    stage: "session/prompt".to_owned(),
                    message: self.conn.exited_error(&guard).to_string(),
                };
            }

            let now = Instant::now();
            if now >= deadline {
                let was_active = guard
                    .tracker
                    .as_ref()
                    .and_then(|t| t.active_prompt())
                    .is_some_and(|a| a.rpc_id == handle.rpc_id);
                if was_active {
                    guard.timed_out_prompt_rpcs.insert(handle.rpc_id.clone());
                }
                if let Some(tracker) = guard.tracker.as_mut() {
                    let _ = tracker.on_transport_uncertainty(
                        handle.request_id.clone(),
                        "prompt_ack_timeout".to_owned(),
                    );
                }
                cvar.notify_all();
                return TurnDeliveryOutcome::OutcomeUnknown {
                    stage: "session/prompt".to_owned(),
                    message: format!(
                        "timed out after {}ms awaiting session/prompt reply",
                        timeout.as_millis()
                    ),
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
