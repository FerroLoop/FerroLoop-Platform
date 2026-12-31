//! Zero-deadlock reader/writer ACP session controller (`AcpSession`), strict `launch` /
//! `resume` / `load` handshakes, live config updates, and pluggable read-only replay loader.

use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};
use std::fmt;
use std::io::{self, Write};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use ferrohost_antigravity_acp_protocol::{
    AcpAgentCapabilities, AcpLaunchPosture, AcpOperationSupport, AcpPermissionRequest,
    AcpProtocolError, AcpSessionConfig, AcpSessionId, AcpSessionUpdate, AcpSessionUpdateKind,
    AcpStopReason, AcpToolCallStatus, AcpTurnTracker, AcpTurnUsage, AcpUsageUpdate,
    ERR_AUTH_REQUIRED, ERR_INVALID_PARAMS, ERR_METHOD_NOT_FOUND, ERR_SESSION_NOT_FOUND,
    IncomingMessage, InitializeResult, PendingAcpPermission, PromptResult, RpcErrorObject, RpcId,
    SessionListResult, decode_incoming_line, decode_permission_request, decode_prompt_result,
    decode_session_list_result, decode_session_load_result, decode_session_new_result,
    decode_session_resume_result, decode_session_update, decode_set_config_option_result,
    encode_initialize, encode_session_close, encode_session_list, encode_session_load,
    encode_session_new, encode_session_prompt, encode_session_resume, encode_set_config_option,
    encode_set_mode, prompt_meta_with_request_id, verify_required_capabilities,
};
use ferrohost_contracts::interactive::{
    InteractiveOperation, InteractivePendingPermission, InteractiveUsageSnapshot,
    PermissionDecision, PermissionRequest, Qualification, TurnRequest, exact_resume_id,
    require_operation,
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
const MAX_PRE_BIND_UPDATES: usize = 1024;
pub(crate) const MAX_SEEN_PUBLIC_PERMISSION_KEYS: usize = 4096;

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

    let rpc_id = conn.allocate_rpc_id();
    let open_guard = conn.begin_session_open(rpc_id.clone(), true);
    let cwd = sanitized.cwd_str()?;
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
    drop(open_guard);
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
    #[cfg(test)]
    waiters: usize,
}

/// Deadline-bounded, non-blocking-shutdown-safe writer serializer.
///
/// The internal lock is ONLY held for nanoseconds while taking/returning the boxed writer, so
/// [`Self::close`] NEVER blocks on an in-flight wedged write and [`Self::acquire`] ALWAYS honors
/// caller deadlines.
pub(crate) struct BoundedWriter {
    inner: Mutex<WriterLockState>,
    cvar: Condvar,
    #[cfg(test)]
    waiter_cvar: Condvar,
}

pub(crate) struct WriterLease<'a> {
    parent: &'a BoundedWriter,
    writer: Option<Box<dyn Write + Send>>,
    retired: bool,
}

impl BoundedWriter {
    fn new(writer: Box<dyn Write + Send>) -> Self {
        Self {
            inner: Mutex::new(WriterLockState {
                writer: Some(writer),
                in_use: false,
                closed: false,
                #[cfg(test)]
                waiters: 0,
            }),
            cvar: Condvar::new(),
            #[cfg(test)]
            waiter_cvar: Condvar::new(),
        }
    }

    pub(crate) fn acquire(
        &self,
        stage: &'static str,
        deadline: Option<Instant>,
    ) -> Result<WriterLease<'_>, AcpClientError> {
        let started = Instant::now();
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        #[cfg(test)]
        let mut counted_waiter = false;
        loop {
            if guard.closed {
                #[cfg(test)]
                if counted_waiter {
                    guard.waiters = guard.waiters.saturating_sub(1);
                }
                return Err(AcpClientError::Exited("ACP stdin is closed".to_owned()));
            }
            if !guard.in_use {
                #[cfg(test)]
                if counted_waiter {
                    guard.waiters = guard.waiters.saturating_sub(1);
                }
                let Some(writer) = guard.writer.take() else {
                    return Err(AcpClientError::Exited("ACP stdin is closed".to_owned()));
                };
                guard.in_use = true;
                return Ok(WriterLease {
                    parent: self,
                    writer: Some(writer),
                    retired: false,
                });
            }
            match deadline {
                Some(dl) => {
                    let now = Instant::now();
                    if now >= dl {
                        #[cfg(test)]
                        if counted_waiter {
                            guard.waiters = guard.waiters.saturating_sub(1);
                        }
                        let timeout_ms =
                            u64::try_from(now.saturating_duration_since(started).as_millis())
                                .unwrap_or(u64::MAX);
                        return Err(AcpClientError::Timeout {
                            stage: stage.to_owned(),
                            timeout_ms,
                        });
                    }
                    #[cfg(test)]
                    if !counted_waiter {
                        guard.waiters += 1;
                        counted_waiter = true;
                        self.waiter_cvar.notify_all();
                    }
                    let (new_guard, _) = self
                        .cvar
                        .wait_timeout(guard, dl - now)
                        .unwrap_or_else(|e| e.into_inner());
                    guard = new_guard;
                }
                None => {
                    #[cfg(test)]
                    if !counted_waiter {
                        guard.waiters += 1;
                        counted_waiter = true;
                        self.waiter_cvar.notify_all();
                    }
                    guard = self.cvar.wait(guard).unwrap_or_else(|e| e.into_inner());
                }
            }
        }
    }

    #[cfg(test)]
    pub(crate) fn wait_for_waiters(&self, target: usize, timeout: Duration) -> bool {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let (guard, _) = self
            .waiter_cvar
            .wait_timeout_while(guard, timeout, |state| {
                state.waiters < target && !state.closed
            })
            .unwrap_or_else(|e| e.into_inner());
        guard.waiters >= target
    }

    /// Close stdin without ever blocking on a wedged writer: drops the writer immediately if idle,
    /// otherwise marks it closed so the active lease drops it on release and all waiters wake up.
    pub(crate) fn close(&self) {
        let taken = {
            let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            guard.closed = true;
            self.cvar.notify_all();
            #[cfg(test)]
            self.waiter_cvar.notify_all();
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
        self.write_frame_until_with_after_write(frame, control, stage, deadline, None, || {})
    }

    pub(crate) fn write_frame_until_with_after_write<F>(
        &mut self,
        frame: &str,
        control: &dyn AcpProcessControl,
        stage: &'static str,
        deadline: Option<Instant>,
        permission_publish: Option<(&AtomicU64, &AtomicU64)>,
        after_write: F,
    ) -> Result<(), WriteFrameError>
    where
        F: FnOnce(),
    {
        // Assemble the complete NDJSON line (`frame + "\n"`) and write every byte (including the
        // trailing `'\n'` terminator) BEFORE publishing `permission_publish`, BEFORE invoking
        // `after_write()`, and strictly BEFORE calling `writer.flush()`. That guarantees zero-byte
        // failures and stalls before `'\n'` never arm permission confirmation, while
        // `reader_loop` can safely promote the transmitting permission once the full line has been
        // written and only for frames received at or after its monotonic publication sequence.
        let mut payload = Vec::with_capacity(frame.len().saturating_add(1));
        payload.extend_from_slice(frame.as_bytes());
        payload.push(b'\n');
        self.write_payload_until_with_after_write(
            &payload,
            control,
            stage,
            deadline,
            permission_publish,
            after_write,
        )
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
        self.write_payload_until_with_after_write(&payload, control, stage, deadline, None, || {})
    }

    fn retire_stream(&mut self) {
        self.retired = true;
        let discarded = self.writer.take();
        drop(discarded);
    }

    fn write_all_segment(
        writer: &mut dyn Write,
        bytes: &[u8],
        stage: &'static str,
        started: Instant,
        permission_publish: Option<(&AtomicU64, &AtomicU64)>,
    ) -> Result<bool, WriteFrameError> {
        let mut written = 0usize;
        while written < bytes.len() {
            match writer.write(&bytes[written..]) {
                Ok(0) => {
                    return Err(WriteFrameError {
                        error: AcpClientError::Transport(
                            "ACP stdin closed unexpectedly (wrote 0 bytes)".to_owned(),
                        ),
                        partial_bytes_written: written > 0,
                    });
                }
                Ok(n) => {
                    written += n;
                    if written >= bytes.len()
                        && let Some((global_seq, entry_seq)) = permission_publish
                    {
                        let next_seq = global_seq
                            .load(Ordering::Relaxed)
                            .checked_add(1)
                            .expect("ACP permission publish sequence overflowed u64::MAX");
                        // Publish `entry_seq` FIRST, then `global_seq` SECOND (both Release under
                        // the serialized `WriterLease`) so any reader observing
                        // `global_seq >= next_seq` via Acquire is guaranteed to observe
                        // `entry_seq == next_seq`.
                        entry_seq.store(next_seq, Ordering::Release);
                        global_seq.store(next_seq, Ordering::Release);
                    }
                }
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
        Ok(written > 0)
    }

    fn write_payload_until_with_after_write<F>(
        &mut self,
        payload: &[u8],
        control: &dyn AcpProcessControl,
        stage: &'static str,
        deadline: Option<Instant>,
        permission_publish: Option<(&AtomicU64, &AtomicU64)>,
        after_write: F,
    ) -> Result<(), WriteFrameError>
    where
        F: FnOnce(),
    {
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

        if self.writer.is_none() {
            return Err(WriteFrameError {
                error: AcpClientError::Exited("ACP stdin is closed".to_owned()),
                partial_bytes_written: false,
            });
        }

        control.set_write_deadline(deadline);
        let _dl_guard = WriteDeadlineGuard(control);

        let any_written = match Self::write_all_segment(
            self.writer
                .as_mut()
                .expect("checked writer presence")
                .as_mut(),
            payload,
            stage,
            started,
            permission_publish,
        ) {
            Ok(any_written) => any_written,
            Err(err) => {
                if err.partial_bytes_written {
                    self.retire_stream();
                }
                return Err(err);
            }
        };

        #[cfg(test)]
        if permission_publish.is_some() {
            control.on_permission_full_line_published();
        }

        after_write();

        let flush_result = self
            .writer
            .as_mut()
            .expect("writer still present before flush")
            .flush();
        if let Err(err) = flush_result {
            if any_written {
                self.retire_stream();
            }
            return Err(WriteFrameError {
                error: if err.kind() == io::ErrorKind::TimedOut {
                    AcpClientError::Timeout {
                        stage: stage.to_owned(),
                        timeout_ms: u64::try_from(started.elapsed().as_millis())
                            .unwrap_or(u64::MAX),
                    }
                } else {
                    AcpClientError::Transport(format!("failed flushing ACP frame: {err}"))
                },
                partial_bytes_written: any_written,
            });
        }

        Ok(())
    }
}

impl Drop for WriterLease<'_> {
    fn drop(&mut self) {
        let discard = {
            let mut guard = self.parent.inner.lock().unwrap_or_else(|e| e.into_inner());
            guard.in_use = false;
            if self.retired {
                guard.closed = true;
            }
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
    pub(crate) ambiguous_collision: bool,
    pub(crate) contract_request: PermissionRequest,
    pub(crate) acp_request: AcpPermissionRequest,
}

#[derive(Debug, Clone)]
pub(crate) struct ActivePermissionResponder {
    pub(crate) token: Arc<AtomicU64>,
    pub(crate) rpc_id: RpcId,
    pub(crate) request_id: String,
}

#[derive(Debug, Clone)]
pub(crate) struct TransmittingPermission {
    pub(crate) rpc_id: RpcId,
    pub(crate) tool_call_id: String,
    pub(crate) prompt_rpc_id: Option<RpcId>,
    pub(crate) decision: PermissionDecision,
    pub(crate) cancelled_seq_before: u64,
    pub(crate) published_seq: Arc<AtomicU64>,
    pub(crate) settled_before_write: bool,
    pub(crate) ambiguous_collision: bool,
}

#[derive(Debug, Clone)]
pub(crate) struct InFlightPermissionResponse {
    pub(crate) tool_call_id: String,
    pub(crate) prompt_rpc_id: Option<RpcId>,
    pub(crate) decision: PermissionDecision,
    pub(crate) published_seq: u64,
    pub(crate) confirmed: bool,
    pub(crate) settled_before_write: bool,
    pub(crate) ambiguous_collision: bool,
}

#[derive(Debug, Clone)]
pub(crate) enum PendingConfigRpc {
    SetConfigOption {
        config_rpc_seq: u64,
        notification_mode_version_at_send: u64,
    },
    SetMode {
        requested_mode: String,
        config_rpc_seq: u64,
        notification_mode_version_at_send: u64,
        async_mode_notification_version_at_send: u64,
    },
}

impl PendingConfigRpc {
    fn config_rpc_seq(&self) -> u64 {
        match self {
            Self::SetConfigOption { config_rpc_seq, .. } | Self::SetMode { config_rpc_seq, .. } => {
                *config_rpc_seq
            }
        }
    }
}

#[derive(Debug, Clone)]
pub(crate) enum ConfigRpcApplied {
    ConfigOption(Result<AcpSessionConfig, AcpClientError>),
    Mode {
        effective_mode: Option<String>,
        decode_error: Option<AcpClientError>,
    },
}

/// Latest observed session-level context occupancy and cost from `usage_update` notifications.
/// Persists across turns since context occupancy is a session-wide measurement.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct SessionContextUsage {
    used: Option<u64>,
    size: Option<u64>,
    cost_amount: Option<String>,
    cost_currency: Option<String>,
}

fn turn_usage_has_any_field(usage: &AcpTurnUsage) -> bool {
    usage.input_tokens.is_some()
        || usage.output_tokens.is_some()
        || usage.thought_tokens.is_some()
        || usage.cached_read_tokens.is_some()
        || usage.cached_write_tokens.is_some()
        || usage.total_tokens.is_some()
}

fn merge_turn_usage(existing: Option<AcpTurnUsage>, incoming: &AcpTurnUsage) -> AcpTurnUsage {
    let mut merged = existing.unwrap_or_default();
    if incoming.input_tokens.is_some() {
        merged.input_tokens = incoming.input_tokens;
    }
    if incoming.output_tokens.is_some() {
        merged.output_tokens = incoming.output_tokens;
    }
    if incoming.thought_tokens.is_some() {
        merged.thought_tokens = incoming.thought_tokens;
    }
    if incoming.cached_read_tokens.is_some() {
        merged.cached_read_tokens = incoming.cached_read_tokens;
    }
    if incoming.cached_write_tokens.is_some() {
        merged.cached_write_tokens = incoming.cached_write_tokens;
    }
    if incoming.total_tokens.is_some() {
        merged.total_tokens = incoming.total_tokens;
    }
    merged
}

pub(crate) struct SessionState {
    next_rpc_id: i64,
    pub(crate) binding: Option<AdapterIdentityBinding>,
    pub(crate) tracker: Option<AcpTurnTracker>,
    pub(crate) config: AcpSessionConfig,
    pub(crate) config_version: u64,
    pub(crate) mode_version: u64,
    pub(crate) notification_mode_version: u64,
    pub(crate) async_mode_notification_version: u64,
    last_valid_async_mode_notification_version: Option<u64>,
    next_config_rpc_seq: u64,
    last_applied_config_rpc_seq: u64,
    last_mode_uncertain_seq: u64,
    pub(crate) mode_uncertain: bool,
    pending_rpcs: HashMap<RpcId, Option<RpcReply>>,
    pending_config_rpcs: HashMap<RpcId, PendingConfigRpc>,
    pending_config_rpc_order: VecDeque<RpcId>,
    config_rpc_outcomes: HashMap<RpcId, ConfigRpcApplied>,
    pub(crate) completed_prompts: HashMap<RpcId, PromptCompletion>,
    completed_prompt_order: VecDeque<RpcId>,
    pub(crate) server_settled_prompt_rpcs: HashSet<RpcId>,
    server_settled_prompt_order: VecDeque<RpcId>,
    pub(crate) timed_out_prompt_rpcs: HashSet<RpcId>,
    pub(crate) tracked_permissions: Vec<TrackedPermission>,
    pub(crate) transmitting_permission: Option<TransmittingPermission>,
    pub(crate) in_flight_permissions: HashMap<RpcId, InFlightPermissionResponse>,
    pub(crate) active_permission_responders: Vec<ActivePermissionResponder>,
    pub(crate) seen_public_permission_keys: BTreeSet<(String, String)>,
    rejected_permission_request_ids: BTreeSet<String>,
    all_permission_ids_fenced: bool,
    pub(crate) ambiguous_permission_tools: HashSet<String>,
    pub(crate) all_permission_tools_ambiguous: bool,
    ambiguous_session_permissions: bool,
    pub(crate) turn_cancelled_seq: u64,
    pub(crate) cancel_in_progress: usize,
    pub(crate) active_prompt_saw_evidence: bool,
    pub(crate) protocol_integrity_fence: bool,
    pub(crate) protocol_integrity_reason: Option<String>,
    pre_bind_updates: Vec<AcpSessionUpdate>,
    pre_bind_updates_overflowed: bool,
    pre_bind_corrupt_updates: Vec<(Option<String>, String)>,
    open_rpc_id: Option<RpcId>,
    open_sealed: bool,
    last_context_usage: Option<SessionContextUsage>,
    last_turn_usage: Option<AcpTurnUsage>,
    last_streaming_turn_usage: Option<AcpTurnUsage>,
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
            async_mode_notification_version: 0,
            last_valid_async_mode_notification_version: None,
            next_config_rpc_seq: 0,
            last_applied_config_rpc_seq: 0,
            last_mode_uncertain_seq: 0,
            mode_uncertain: false,
            pending_rpcs: HashMap::new(),
            pending_config_rpcs: HashMap::new(),
            pending_config_rpc_order: VecDeque::new(),
            config_rpc_outcomes: HashMap::new(),
            completed_prompts: HashMap::new(),
            completed_prompt_order: VecDeque::new(),
            server_settled_prompt_rpcs: HashSet::new(),
            server_settled_prompt_order: VecDeque::new(),
            timed_out_prompt_rpcs: HashSet::new(),
            tracked_permissions: Vec::new(),
            transmitting_permission: None,
            in_flight_permissions: HashMap::new(),
            active_permission_responders: Vec::new(),
            seen_public_permission_keys: BTreeSet::new(),
            rejected_permission_request_ids: BTreeSet::new(),
            all_permission_ids_fenced: false,
            ambiguous_permission_tools: HashSet::new(),
            all_permission_tools_ambiguous: false,
            ambiguous_session_permissions: false,
            turn_cancelled_seq: 0,
            cancel_in_progress: 0,
            active_prompt_saw_evidence: false,
            protocol_integrity_fence: false,
            protocol_integrity_reason: None,
            pre_bind_updates: Vec::new(),
            pre_bind_updates_overflowed: false,
            pre_bind_corrupt_updates: Vec::new(),
            open_rpc_id: None,
            open_sealed: false,
            last_context_usage: None,
            last_turn_usage: None,
            last_streaming_turn_usage: None,
            replay_buffer: None,
            replay_error: None,
            reader_closed: false,
            reader_error: None,
        }
    }

    fn allocate_config_rpc_seq(&mut self) -> u64 {
        self.next_config_rpc_seq = self.next_config_rpc_seq.saturating_add(1);
        self.next_config_rpc_seq
    }

    fn latch_mode_uncertain(&mut self, seq: u64) {
        self.mode_uncertain = true;
        self.last_mode_uncertain_seq = self.last_mode_uncertain_seq.max(seq);
        self.last_valid_async_mode_notification_version = None;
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

    fn record_rejected_permission_id(&mut self, request_id: &str) {
        if self.all_permission_ids_fenced
            || self.rejected_permission_request_ids.contains(request_id)
        {
            return;
        }
        if self.rejected_permission_request_ids.len() >= MAX_SEEN_PUBLIC_PERMISSION_KEYS {
            self.all_permission_ids_fenced = true;
        } else {
            self.rejected_permission_request_ids
                .insert(request_id.to_owned());
        }
    }

    fn mark_tool_ambiguous(&mut self, tool_call_id: &str) {
        if !self.ambiguous_permission_tools.contains(tool_call_id) {
            if self.ambiguous_permission_tools.len() >= MAX_SEEN_PUBLIC_PERMISSION_KEYS {
                self.all_permission_tools_ambiguous = true;
            } else {
                self.ambiguous_permission_tools
                    .insert(tool_call_id.to_owned());
            }
        }
    }

    fn record_rejected_permission_ambiguity(
        &mut self,
        rpc_id: &RpcId,
        request_id: &str,
        tool_call_id: &str,
    ) {
        self.record_rejected_permission_id(request_id);
        self.mark_tool_ambiguous(tool_call_id);
        self.ambiguous_session_permissions = true;
        let mut collided_tools = Vec::new();
        for entry in &mut self.tracked_permissions {
            if entry.tool_call_id == tool_call_id
                || entry.rpc_id == *rpc_id
                || entry.contract_request.request_id == request_id
            {
                entry.ambiguous_collision = true;
                collided_tools.push(entry.tool_call_id.clone());
            }
        }
        if let Some(tx) = self.transmitting_permission.as_mut()
            && (tx.tool_call_id == tool_call_id
                || tx.rpc_id == *rpc_id
                || tx.rpc_id.to_string() == request_id)
        {
            tx.ambiguous_collision = true;
            collided_tools.push(tx.tool_call_id.clone());
        }
        for (k, in_flight) in &mut self.in_flight_permissions {
            if !in_flight.confirmed
                && (in_flight.tool_call_id == tool_call_id
                    || *k == *rpc_id
                    || k.to_string() == request_id)
            {
                in_flight.ambiguous_collision = true;
                collided_tools.push(in_flight.tool_call_id.clone());
            }
        }
        for collided_tool in collided_tools {
            self.mark_tool_ambiguous(&collided_tool);
        }
    }

    fn record_corrupt_permission_ambiguity(&mut self, rpc_id: &RpcId) {
        self.record_rejected_permission_id(&rpc_id.to_string());
        self.all_permission_tools_ambiguous = true;
        self.ambiguous_session_permissions = true;
        for entry in &mut self.tracked_permissions {
            entry.ambiguous_collision = true;
        }
        if let Some(tx) = self.transmitting_permission.as_mut() {
            tx.ambiguous_collision = true;
        }
        for in_flight in self.in_flight_permissions.values_mut() {
            if !in_flight.confirmed {
                in_flight.ambiguous_collision = true;
            }
        }
    }

    fn record_server_settled_prompt(&mut self, rpc_id: RpcId, received_at_publish_seq: u64) {
        if let Some(tx) = self.transmitting_permission.as_mut()
            && tx.prompt_rpc_id.as_ref() == Some(&rpc_id)
        {
            tx.settled_before_write = true;
        }
        for in_flight in self.in_flight_permissions.values_mut() {
            if in_flight.prompt_rpc_id.as_ref() == Some(&rpc_id)
                && received_at_publish_seq < in_flight.published_seq
            {
                in_flight.settled_before_write = true;
            }
        }
        if self.server_settled_prompt_rpcs.insert(rpc_id.clone()) {
            while self.server_settled_prompt_order.len() >= MAX_COMPLETED_PROMPTS {
                if let Some(evicted) = self.server_settled_prompt_order.pop_front() {
                    self.server_settled_prompt_rpcs.remove(&evicted);
                }
            }
            self.server_settled_prompt_order.push_back(rpc_id);
        }
    }

    pub(crate) fn promote_transmitting_permission_if_written(
        &mut self,
        max_received_publish_seq: Option<u64>,
    ) {
        let Some(published_seq) = self
            .transmitting_permission
            .as_ref()
            .map(|tx| tx.published_seq.load(Ordering::Acquire))
            .filter(|&pub_seq| {
                pub_seq > 0 && max_received_publish_seq.is_none_or(|seq| seq >= pub_seq)
            })
        else {
            return;
        };
        let Some(tx) = self.transmitting_permission.take() else {
            return;
        };
        if let Some(pos) = self
            .tracked_permissions
            .iter()
            .position(|entry| entry.rpc_id == tx.rpc_id)
        {
            self.tracked_permissions.remove(pos);
        }
        let settled_before_write = tx.settled_before_write
            || tx
                .prompt_rpc_id
                .as_ref()
                .is_some_and(|pid| self.server_settled_prompt_rpcs.contains(pid))
            || self.turn_cancelled_seq != tx.cancelled_seq_before;
        self.in_flight_permissions.insert(
            tx.rpc_id,
            InFlightPermissionResponse {
                tool_call_id: tx.tool_call_id,
                prompt_rpc_id: tx.prompt_rpc_id,
                decision: tx.decision,
                published_seq,
                confirmed: false,
                settled_before_write,
                ambiguous_collision: tx.ambiguous_collision,
            },
        );
    }

    /// Retire any unanswered `tracked_permissions` bound to `prompt_rpc_id`, removing them from
    /// both `tracked_permissions` and `tracker.pending_permissions` so `pending_permissions()`
    /// never exposes unanswerable entries after the prompt's actual terminal response.
    ///
    /// Already-answered permissions (already popped from `tracked_permissions` on transmission,
    /// or currently in `transmitting_permission` with `published_seq > 0` awaiting `after_write`)
    /// are intentionally left untouched in `tracker.pending_permissions` so `OutcomeUnknown`
    /// permission fences stay intact across both writer-wins-lock and reader-wins-lock schedules.
    fn retire_unanswered_permissions_for_prompt(&mut self, prompt_rpc_id: &RpcId) {
        let published_tx_rpc_id = self
            .transmitting_permission
            .as_ref()
            .filter(|tx| tx.published_seq.load(Ordering::Acquire) > 0)
            .map(|tx| tx.rpc_id.clone());
        let mut retired_rpc_ids = Vec::new();
        self.tracked_permissions.retain(|entry| {
            if entry.prompt_rpc_id.as_ref() == Some(prompt_rpc_id) {
                retired_rpc_ids.push(entry.rpc_id.clone());
                false
            } else {
                true
            }
        });
        if let Some(tracker) = self.tracker.as_mut() {
            for rpc_id in &retired_rpc_ids {
                if published_tx_rpc_id.as_ref() == Some(rpc_id) {
                    continue;
                }
                let _ = tracker.on_permission_resolved(rpc_id);
            }
        }
    }

    /// Cancel and retire all tracked and in-flight permissions bound to `prompt_rpc_id` (plus
    /// removing them from `tracker.pending_permissions`) and bump `turn_cancelled_seq`.
    fn cancel_permissions_for_prompt(&mut self, prompt_rpc_id: &RpcId) {
        let mut cancelled_rpc_ids = Vec::new();
        self.tracked_permissions.retain(|entry| {
            if entry.prompt_rpc_id.as_ref() == Some(prompt_rpc_id) {
                cancelled_rpc_ids.push(entry.rpc_id.clone());
                false
            } else {
                true
            }
        });
        self.in_flight_permissions.retain(|rpc_id, in_flight| {
            if in_flight.prompt_rpc_id.as_ref() == Some(prompt_rpc_id) {
                cancelled_rpc_ids.push(rpc_id.clone());
                false
            } else {
                true
            }
        });
        if let Some(tracker) = self.tracker.as_mut() {
            for rpc_id in &cancelled_rpc_ids {
                let _ = tracker.on_permission_resolved(rpc_id);
            }
        }
        self.turn_cancelled_seq = self.turn_cancelled_seq.wrapping_add(1);
    }

    /// Latch confirmation at event time for an in-flight permission whose `tool_call_id`
    /// uniquely matches `tool_call_id` among unresolved permissions, whose response was published
    /// at or before `received_at_publish_seq`, and whose decision accepts `status` as progress
    /// (`AllowOnce` rejects `Pending` and `Cancelled`; `Deny` accepts only terminal statuses).
    fn latch_tool_permission_confirmation(
        &mut self,
        tool_call_id: &str,
        status: AcpToolCallStatus,
        received_at_publish_seq: u64,
    ) {
        if self.all_permission_tools_ambiguous
            || self.ambiguous_permission_tools.contains(tool_call_id)
        {
            return;
        }
        let sole_rpc_id = {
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
            sole_rpc_id.clone()
        };
        if let Some(in_flight) = self.in_flight_permissions.get_mut(&sole_rpc_id)
            && !in_flight.settled_before_write
            && !in_flight.ambiguous_collision
            && received_at_publish_seq >= in_flight.published_seq
            && in_flight.tool_call_id == tool_call_id
            && status_confirms_permission_decision(in_flight.decision, status)
        {
            in_flight.confirmed = true;
        }
    }

    /// Latch confirmation at event time for the sole unresolved permission on a session-level
    /// progress event (non-cancelled `PromptResult`, or post-deny assistant response chunk).
    ///
    /// Strictly requires `!ambiguous_session_permissions`, `tracked_permissions.is_empty()`,
    /// `received_at_publish_seq >= in_flight.published_seq`, and
    /// `tracker.pending_permissions().len() == 1` matching that exact in-flight `rpc_id`
    /// (never `<= 1` or vacuously true `.all()`).
    fn latch_sole_in_flight_permission_confirmation(
        &mut self,
        deny_only: bool,
        received_at_publish_seq: u64,
    ) {
        if self.ambiguous_session_permissions || !self.tracked_permissions.is_empty() {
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
            if !in_flight.settled_before_write
                && !in_flight.ambiguous_collision
                && received_at_publish_seq >= in_flight.published_seq
                && pending.contains_key(rpc_id)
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

    fn apply_non_mode_config_preserving_tier(&mut self, updated: AcpSessionConfig) {
        let preserved_mode = self.config.mode.clone();
        let preserved_tier = updated.tier.or_else(|| self.config.tier.clone());
        self.config = AcpSessionConfig {
            model: updated.model,
            thought_level: updated.thought_level,
            mode: preserved_mode,
            tier: preserved_tier,
        };
        self.config_version = self.config_version.wrapping_add(1);
    }

    fn apply_config_update_notification(&mut self, kind: &AcpSessionUpdateKind) {
        match kind {
            AcpSessionUpdateKind::ConfigOptionUpdate { config } => {
                let prev_mode = self.config.mode.as_ref().map(|m| m.current_value.clone());
                let next_mode = config.mode.as_ref().map(|m| m.current_value.clone());
                self.apply_config_preserving_tier(config.clone());
                if next_mode.is_some() {
                    self.mode_version = self.mode_version.wrapping_add(1);
                    self.notification_mode_version = self.notification_mode_version.wrapping_add(1);
                    self.async_mode_notification_version =
                        self.async_mode_notification_version.wrapping_add(1);
                    self.last_valid_async_mode_notification_version =
                        Some(self.notification_mode_version);
                    if !self.has_pending_set_mode() {
                        self.mode_uncertain = false;
                    }
                } else if prev_mode != next_mode {
                    self.mode_version = self.mode_version.wrapping_add(1);
                }
            }
            AcpSessionUpdateKind::CurrentModeUpdate { mode_id } => {
                self.mode_version = self.mode_version.wrapping_add(1);
                self.notification_mode_version = self.notification_mode_version.wrapping_add(1);
                self.async_mode_notification_version =
                    self.async_mode_notification_version.wrapping_add(1);
                if self.config.apply_current_mode(mode_id).is_ok() {
                    self.config_version = self.config_version.wrapping_add(1);
                    self.last_valid_async_mode_notification_version =
                        Some(self.notification_mode_version);
                    if !self.has_pending_set_mode() {
                        self.mode_uncertain = false;
                    }
                } else {
                    let seq = self.next_config_rpc_seq;
                    self.latch_mode_uncertain(seq);
                }
            }
            _ => {}
        }
    }

    fn begin_turn_usage(&mut self) -> (Option<AcpTurnUsage>, Option<AcpTurnUsage>) {
        (
            self.last_turn_usage.take(),
            self.last_streaming_turn_usage.take(),
        )
    }

    fn clear_turn_usage(&mut self) {
        self.last_turn_usage = None;
        self.last_streaming_turn_usage = None;
    }

    fn restore_turn_usage(
        &mut self,
        prior_turn_usage: Option<AcpTurnUsage>,
        prior_streaming_turn_usage: Option<AcpTurnUsage>,
    ) {
        if self.last_turn_usage.is_none() {
            self.last_turn_usage = prior_turn_usage;
        }
        if self.last_streaming_turn_usage.is_none() {
            self.last_streaming_turn_usage = prior_streaming_turn_usage;
        }
    }

    fn record_usage_update(&mut self, update: &AcpUsageUpdate) {
        let has_context_or_cost = update.used.is_some()
            || update.size.is_some()
            || update.cost_amount.is_some()
            || update.cost_currency.is_some();
        if has_context_or_cost {
            let ctx = self.last_context_usage.get_or_insert_with(Default::default);
            if update.used.is_some() {
                ctx.used = update.used;
            }
            if update.size.is_some() {
                ctx.size = update.size;
            }
            if update.cost_amount.is_some() {
                ctx.cost_amount = update.cost_amount.clone();
            }
            if update.cost_currency.is_some() {
                ctx.cost_currency = update.cost_currency.clone();
            }
        }
        if let Some(turn_usage) = &update.turn_usage
            && turn_usage_has_any_field(turn_usage)
        {
            self.last_turn_usage = Some(merge_turn_usage(self.last_turn_usage.take(), turn_usage));
            self.last_streaming_turn_usage = Some(merge_turn_usage(
                self.last_streaming_turn_usage.take(),
                turn_usage,
            ));
        }
    }

    fn record_prompt_result_usage(&mut self, usage: &AcpTurnUsage) {
        if turn_usage_has_any_field(usage) {
            self.last_turn_usage = Some(merge_turn_usage(self.last_turn_usage.take(), usage));
        }
    }

    fn record_replayed_usage_update(&mut self, kind: &AcpSessionUpdateKind) {
        match kind {
            AcpSessionUpdateKind::UserMessageChunk { .. } => {
                self.clear_turn_usage();
            }
            AcpSessionUpdateKind::UsageUpdate(usage_update) => {
                self.record_usage_update(usage_update);
            }
            _ => {}
        }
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
    pub(crate) permission_publish_seq: Arc<AtomicU64>,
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
        let permission_publish_seq = Arc::new(AtomicU64::new(0));
        let reader_publish_seq = Arc::clone(&permission_publish_seq);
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
                reader_loop(
                    conn_id,
                    &mut *reader,
                    &reader_state,
                    &reader_shutting_down,
                    &reader_publish_seq,
                );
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
            permission_publish_seq,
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

    /// Shared liveness predicate determining whether a tracked permission entry is still
    /// actionable (i.e. `PermissionResponder::respond()` would accept transmitting a decision
    /// for it). Used identically by `PermissionResponder::respond()`,
    /// `AcpSession::pending_permissions()`, `AcpSession::pending_interactive_permissions()`, and
    /// `AcpSession::wait_for_pending_permission()`.
    pub(crate) fn is_permission_entry_actionable(
        &self,
        state: &SessionState,
        entry: &TrackedPermission,
    ) -> bool {
        self.is_alive(state)
            && !entry.ambiguous_collision
            && !state.all_permission_tools_ambiguous
            && !state
                .ambiguous_permission_tools
                .contains(&entry.tool_call_id)
            && entry.turn_cancelled_seq == state.turn_cancelled_seq
            && match &entry.prompt_rpc_id {
                Some(expected_prompt_rpc) => {
                    state
                        .tracker
                        .as_ref()
                        .and_then(|t| t.active_prompt())
                        .is_some_and(|a| &a.rpc_id == expected_prompt_rpc)
                        || state.timed_out_prompt_rpcs.contains(expected_prompt_rpc)
                }
                None => true,
            }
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

        self.wait_for_rpc_reply(rpc_id, false, None, stage, started, deadline)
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
        let (rpc_id, frame, config_rpc_seq) = {
            let (lock, _) = &*self.state;
            let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
            if !self.is_alive(&guard) {
                return Err(self.exited_error(&guard));
            }
            let (rpc_id, frame, cfg_kind) = prepare(&mut guard)?;
            let config_rpc_seq = cfg_kind.config_rpc_seq();
            guard.pending_rpcs.insert(rpc_id.clone(), None);
            guard.register_pending_config_rpc(rpc_id.clone(), cfg_kind);
            (rpc_id, frame, config_rpc_seq)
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
                        guard.latch_mode_uncertain(config_rpc_seq);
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

        self.wait_for_rpc_reply(
            rpc_id,
            is_set_mode,
            Some(config_rpc_seq),
            stage,
            started,
            deadline,
        )
    }

    fn wait_for_rpc_reply(
        &self,
        rpc_id: RpcId,
        is_set_mode: bool,
        config_rpc_seq: Option<u64>,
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
                    let seq = config_rpc_seq.unwrap_or(guard.next_config_rpc_seq);
                    guard.latch_mode_uncertain(seq);
                }
                return Err(self.exited_error(&guard));
            }
            let now = Instant::now();
            if now >= deadline {
                guard.pending_rpcs.remove(&rpc_id);
                guard.config_rpc_outcomes.remove(&rpc_id);
                if is_set_mode {
                    let seq = config_rpc_seq.unwrap_or(guard.next_config_rpc_seq);
                    guard.latch_mode_uncertain(seq);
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

    fn begin_session_open(&self, rpc_id: RpcId, buffer_replay: bool) -> SessionOpenGuard<'_> {
        let (lock, _) = &*self.state;
        let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
        guard.open_rpc_id = Some(rpc_id);
        guard.open_sealed = false;
        guard.replay_buffer = buffer_replay.then(Vec::new);
        guard.replay_error = None;
        guard.pre_bind_updates.clear();
        guard.pre_bind_updates_overflowed = false;
        guard.pre_bind_corrupt_updates.clear();
        SessionOpenGuard {
            conn: self,
            active: true,
        }
    }

    fn clear_session_open(&self) {
        let (lock, _) = &*self.state;
        let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
        guard.open_rpc_id = None;
        guard.open_sealed = false;
        guard.replay_buffer = None;
        guard.replay_error = None;
        guard.pre_bind_updates.clear();
        guard.pre_bind_updates_overflowed = false;
        guard.pre_bind_corrupt_updates.clear();
    }

    fn take_replayed_updates(&self) -> Result<Vec<AcpSessionUpdate>, AcpClientError> {
        let (lock, _) = &*self.state;
        let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
        let buf = guard.replay_buffer.take().unwrap_or_default();
        if let Some(err) = guard.replay_error.take() {
            guard.open_rpc_id = None;
            guard.open_sealed = false;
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
    ) -> Result<(), AcpClientError> {
        let (lock, cvar) = &*self.state;
        let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
        guard.open_rpc_id = None;
        guard.open_sealed = false;
        guard.replay_buffer = None;
        guard.replay_error = None;
        if std::mem::take(&mut guard.pre_bind_updates_overflowed) {
            guard.pre_bind_updates.clear();
            guard.pre_bind_corrupt_updates.clear();
            let seq = guard.next_config_rpc_seq;
            guard.latch_mode_uncertain(seq);
            let reason =
                "ACP pre-bind session/update buffer exceeded capacity before session binding; lifecycle evidence lost"
                    .to_owned();
            guard.latch_protocol_integrity_fence(reason.clone());
            cvar.notify_all();
            return Err(AcpClientError::Protocol(AcpProtocolError::InvalidJsonRpc(
                reason,
            )));
        }
        let mut tracker = AcpTurnTracker::new(session_id.clone());
        guard.last_context_usage = None;
        guard.clear_turn_usage();
        if let Some(updates) = replayed {
            tracker.seed_from_replay(updates);
            for update in updates {
                if update.session_id == *tracker.session_id() {
                    guard.record_replayed_usage_update(&update.kind);
                }
            }
        }
        guard.binding = Some(binding);
        guard.tracker = Some(tracker);

        // Apply any config updates present in `session/load` replay first (chronologically
        // prior to the `session/load` response), then overlay the `session/new`/`resume`/`load`
        // response snapshot when it supplies dynamic axes.
        guard.config = AcpSessionConfig::default();
        guard.mode_uncertain = false;
        guard.last_valid_async_mode_notification_version = None;
        if let Some(updates) = replayed {
            for update in updates {
                if update.session_id == session_id {
                    guard.apply_config_update_notification(&update.kind);
                }
            }
        }
        let response_has_axes =
            config.model.is_some() || config.thought_level.is_some() || config.mode.is_some();
        if response_has_axes {
            guard.apply_config_preserving_tier(config);
            guard.mode_uncertain = false;
        } else if config.tier.is_some() {
            guard.config.tier = config.tier;
        }

        guard.config_version = guard.config_version.wrapping_add(1);
        guard.mode_version = guard.mode_version.wrapping_add(1);
        guard.notification_mode_version = guard.notification_mode_version.wrapping_add(1);
        guard.async_mode_notification_version =
            guard.async_mode_notification_version.wrapping_add(1);
        guard.last_valid_async_mode_notification_version = None;

        // Drain any `session/update` notifications that arrived after the open/resume/load
        // response and before `bind_session`, applying them in receive order so
        // `apply_launch_posture` observes the latest server mode.
        let pre_bind = std::mem::take(&mut guard.pre_bind_updates);
        for update in &pre_bind {
            if update.session_id == session_id {
                if let Some(tracker) = guard.tracker.as_mut() {
                    let _ = tracker.on_session_update(update);
                }
                guard.apply_config_update_notification(&update.kind);
                guard.record_replayed_usage_update(&update.kind);
            }
        }
        let pre_bind_corrupt = std::mem::take(&mut guard.pre_bind_corrupt_updates);
        for (raw_sid, reason) in pre_bind_corrupt {
            let relevant = match raw_sid {
                Some(raw) => AcpSessionId::parse(&raw).map_or(true, |parsed| parsed == session_id),
                None => true,
            };
            if relevant {
                let seq = guard.next_config_rpc_seq;
                guard.latch_mode_uncertain(seq);
                guard.latch_protocol_integrity_fence(reason);
            }
        }

        cvar.notify_all();
        Ok(())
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

struct SessionOpenGuard<'a> {
    conn: &'a RawConnection,
    active: bool,
}

impl SessionOpenGuard<'_> {
    fn disarm(mut self) {
        self.active = false;
    }
}

impl Drop for SessionOpenGuard<'_> {
    fn drop(&mut self) {
        if self.active {
            self.conn.clear_session_open();
        }
    }
}

/// Tracks the first observable post-`inner.fill_buf()` `permission_publish_seq` load for newly
/// exposed bytes, preserving original byte-run sequences for already-observed unread bytes across
/// growing or temporarily shrinking `BufRead::fill_buf()` views (only `consume()` / `read()`
/// drain tracked runs).
///
/// Unresolved blocking `std::io::BufRead` limitation (`#3B` / `acp-receive-ordering`): if
/// `inner.fill_buf()` returns a pre-LF frame and the reader thread is preempted before loading
/// `permission_publish_seq` while `\n` publishes, the sampled sequence matches an immediate
/// post-publication reply and is NOT causal proof of peer acknowledgment.
struct PublishSeqReader<'a> {
    inner: &'a mut dyn std::io::BufRead,
    publish_seq: &'a AtomicU64,
    buffered_runs: VecDeque<(usize, u64)>,
    last_observed_seq: u64,
    line_first_fill_seq: Option<u64>,
}

impl<'a> PublishSeqReader<'a> {
    fn new(inner: &'a mut dyn std::io::BufRead, publish_seq: &'a AtomicU64) -> Self {
        Self {
            inner,
            publish_seq,
            buffered_runs: VecDeque::new(),
            last_observed_seq: publish_seq.load(Ordering::Acquire),
            line_first_fill_seq: None,
        }
    }

    fn begin_line(&mut self) {
        self.line_first_fill_seq = None;
    }

    fn finish_line_seq(&self) -> u64 {
        self.line_first_fill_seq.unwrap_or(self.last_observed_seq)
    }

    fn drain_front(&mut self, mut amt: usize) -> (usize, Option<u64>) {
        let mut drained = 0usize;
        let mut first_seq = None;
        while amt > 0 {
            let Some((run_len, run_seq)) = self.buffered_runs.front_mut() else {
                break;
            };
            if first_seq.is_none() {
                first_seq = Some(*run_seq);
            }
            if amt < *run_len {
                *run_len -= amt;
                drained += amt;
                amt = 0;
            } else {
                let taken = *run_len;
                amt -= taken;
                drained += taken;
                self.buffered_runs.pop_front();
            }
        }
        (drained, first_seq)
    }
}

impl io::Read for PublishSeqReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        if n > 0 {
            let (drained, first_drained_seq) = self.drain_front(n);
            let line_seq = if drained < n {
                let seq = self.publish_seq.load(Ordering::Acquire);
                self.last_observed_seq = seq;
                first_drained_seq.unwrap_or(seq)
            } else {
                first_drained_seq.unwrap_or(self.last_observed_seq)
            };
            self.line_first_fill_seq.get_or_insert(line_seq);
        }
        Ok(n)
    }
}

impl io::BufRead for PublishSeqReader<'_> {
    fn fill_buf(&mut self) -> io::Result<&[u8]> {
        let buf = self.inner.fill_buf()?;
        if !buf.is_empty() {
            let total_tracked: usize = self.buffered_runs.iter().map(|(len, _)| *len).sum();
            if buf.len() > total_tracked {
                let extra = buf.len() - total_tracked;
                let seq = self.publish_seq.load(Ordering::Acquire);
                self.last_observed_seq = seq;
                if let Some((last_len, last_seq)) = self.buffered_runs.back_mut()
                    && *last_seq == seq
                {
                    *last_len += extra;
                } else {
                    self.buffered_runs.push_back((extra, seq));
                }
            }
            let front_seq = self
                .buffered_runs
                .front()
                .map_or(self.last_observed_seq, |(_, seq)| *seq);
            self.line_first_fill_seq.get_or_insert(front_seq);
        }
        Ok(buf)
    }

    fn consume(&mut self, amt: usize) {
        self.drain_front(amt);
        self.inner.consume(amt);
    }
}

fn reader_loop(
    conn_id: u64,
    reader: &mut dyn std::io::BufRead,
    state_pair: &(Mutex<SessionState>, Condvar),
    shutting_down: &AtomicBool,
    permission_publish_seq: &AtomicU64,
) {
    #[cfg(not(test))]
    let _ = conn_id;
    let (lock, cvar) = state_pair;
    let mut seq_reader = PublishSeqReader::new(reader, permission_publish_seq);
    loop {
        if shutting_down.load(Ordering::Acquire) {
            mark_reader_closed(lock, cvar, None);
            return;
        }
        seq_reader.begin_line();
        let line = match read_acp_frame_line(&mut seq_reader) {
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
        let received_at_publish_seq = seq_reader.finish_line_seq();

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

        #[cfg(test)]
        test_hooks::maybe_pause_reader_before_state_lock(conn_id);

        let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
        if guard.reader_closed || shutting_down.load(Ordering::Acquire) {
            guard.reader_closed = true;
            cvar.notify_all();
            return;
        }
        handle_incoming_message(&mut guard, msg, received_at_publish_seq);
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
        PendingConfigRpc::SetConfigOption {
            config_rpc_seq,
            notification_mode_version_at_send,
        } => match decode_set_config_option_result(result) {
            Ok(decoded) => {
                let applied_cfg = decoded.config.clone();
                if config_rpc_seq < state.last_applied_config_rpc_seq {
                    // Strictly older than a newer applied config RPC: NEVER overwrite
                    // `state.config`, NEVER overwrite confirmed mode, NEVER bump
                    // `notification_mode_version`, and NEVER clear `state.mode_uncertain`.
                } else {
                    state.last_applied_config_rpc_seq = config_rpc_seq;
                    let prev_mode = state.config.mode.as_ref().map(|m| m.current_value.clone());
                    let next_mode = decoded
                        .config
                        .mode
                        .as_ref()
                        .map(|m| m.current_value.clone());
                    let preserve_mode = state.notification_mode_version
                        != notification_mode_version_at_send
                        || state.has_pending_set_mode()
                        || config_rpc_seq < state.last_mode_uncertain_seq;
                    if preserve_mode {
                        state.apply_non_mode_config_preserving_tier(decoded.config);
                        if next_mode.is_some() && next_mode != prev_mode {
                            state.latch_mode_uncertain(config_rpc_seq);
                        }
                        if state.has_pending_set_mode()
                            && next_mode.is_some()
                            && state.notification_mode_version == notification_mode_version_at_send
                        {
                            // A concurrent `configOptions` snapshot carrying a mode arrived while
                            // a `set_mode` is in flight: bump `notification_mode_version` (not
                            // `async_mode_notification_version`) so a bare `{}` reply for that
                            // in-flight `set_mode` fails closed instead of blindly assuming
                            // ordering over this snapshot.
                            state.notification_mode_version =
                                state.notification_mode_version.wrapping_add(1);
                        }
                    } else {
                        state.apply_config_preserving_tier(decoded.config);
                        if next_mode.is_some() {
                            state.mode_version = state.mode_version.wrapping_add(1);
                            state.notification_mode_version =
                                state.notification_mode_version.wrapping_add(1);
                            state.mode_uncertain = false;
                        } else if prev_mode != next_mode {
                            state.mode_version = state.mode_version.wrapping_add(1);
                        }
                    }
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
            config_rpc_seq,
            notification_mode_version_at_send,
            async_mode_notification_version_at_send,
        } => {
            let Some(obj) = result.as_object() else {
                state.latch_mode_uncertain(config_rpc_seq);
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

            let has_config_options =
                obj.contains_key("configOptions") || obj.contains_key("config_options");
            let is_stale = config_rpc_seq < state.last_applied_config_rpc_seq
                || config_rpc_seq < state.last_mode_uncertain_seq;

            if has_config_options {
                match decode_set_config_option_result(result) {
                    Ok(decoded) => {
                        let effective_mode = decoded
                            .config
                            .mode
                            .as_ref()
                            .map(|m| m.current_value.clone());
                        let current_mode = if state.mode_uncertain {
                            None
                        } else {
                            state.config.mode.as_ref().map(|m| m.current_value.clone())
                        };
                        if is_stale {
                            // Strictly older than a newer applied config RPC or newer mode
                            // uncertainty: NEVER overwrite a newer confirmed mode or clear a
                            // newer `mode_uncertain`.
                            if effective_mode.is_none()
                                || effective_mode != current_mode
                                || state.has_pending_set_mode()
                            {
                                state.latch_mode_uncertain(config_rpc_seq);
                            }
                            if record_outcome {
                                let reported = if state.mode_uncertain {
                                    None
                                } else {
                                    current_mode
                                };
                                state.config_rpc_outcomes.insert(
                                    id.clone(),
                                    ConfigRpcApplied::Mode {
                                        effective_mode: reported,
                                        decode_error: None,
                                    },
                                );
                            }
                        } else if state.async_mode_notification_version
                            != async_mode_notification_version_at_send
                        {
                            // A server notification arrived AFTER this `SetMode` was sent: do NOT
                            // overwrite the newer notification's mode with a potentially stale reply.
                            // If this was the sole pending `SetMode`, the latest mode event was a
                            // valid async notification, and its cached mode matches the reply's
                            // `effective_mode`, clear `mode_uncertain` so recovery from
                            // `mode_uncertain == true` succeeds when servers emit
                            // `current_mode_update` / `config_option_update` immediately before
                            // replying.
                            let cached_mode =
                                state.config.mode.as_ref().map(|m| m.current_value.clone());
                            if !state.has_pending_set_mode()
                                && state.last_valid_async_mode_notification_version
                                    == Some(state.notification_mode_version)
                                && effective_mode.is_some()
                                && effective_mode == cached_mode
                            {
                                state.mode_uncertain = false;
                                state.last_applied_config_rpc_seq = config_rpc_seq;
                                if record_outcome {
                                    state.config_rpc_outcomes.insert(
                                        id.clone(),
                                        ConfigRpcApplied::Mode {
                                            effective_mode,
                                            decode_error: None,
                                        },
                                    );
                                }
                            } else {
                                state.last_applied_config_rpc_seq = config_rpc_seq;
                                if effective_mode.is_none()
                                    || effective_mode != current_mode
                                    || state.has_pending_set_mode()
                                {
                                    state.latch_mode_uncertain(config_rpc_seq);
                                }
                                if record_outcome {
                                    let reported = if state.mode_uncertain {
                                        None
                                    } else {
                                        current_mode
                                    };
                                    state.config_rpc_outcomes.insert(
                                        id.clone(),
                                        ConfigRpcApplied::Mode {
                                            effective_mode: reported,
                                            decode_error: None,
                                        },
                                    );
                                }
                            }
                        } else {
                            state.apply_config_preserving_tier(decoded.config);
                            state.last_applied_config_rpc_seq = config_rpc_seq;
                            state.mode_version = state.mode_version.wrapping_add(1);
                            if effective_mode.is_some() {
                                state.notification_mode_version =
                                    state.notification_mode_version.wrapping_add(1);
                            }
                            if effective_mode.is_none() || state.has_pending_set_mode() {
                                state.latch_mode_uncertain(config_rpc_seq);
                            } else {
                                state.mode_uncertain = false;
                            }
                            if record_outcome {
                                state.config_rpc_outcomes.insert(
                                    id.clone(),
                                    ConfigRpcApplied::Mode {
                                        effective_mode: if state.mode_uncertain {
                                            None
                                        } else {
                                            effective_mode
                                        },
                                        decode_error: None,
                                    },
                                );
                            }
                        }
                    }
                    Err(err) => {
                        state.latch_mode_uncertain(config_rpc_seq);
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
            } else if !is_stale
                && state.notification_mode_version == notification_mode_version_at_send
            {
                // Server confirmed `requested_mode` via `{}` in order and no intervening
                // server notification or explicit config snapshot superseded it. Do NOT bump
                // `notification_mode_version` here so a late timed-out `{}` reply cannot
                // suppress a subsequent in-order `set_mode` `{}` reply.
                match state.config.apply_current_mode(&requested_mode) {
                    Ok(()) => {
                        state.config_version = state.config_version.wrapping_add(1);
                        state.mode_version = state.mode_version.wrapping_add(1);
                        state.last_applied_config_rpc_seq = config_rpc_seq;
                        if state.has_pending_set_mode() {
                            state.latch_mode_uncertain(config_rpc_seq);
                        } else {
                            state.mode_uncertain = false;
                        }
                        if record_outcome {
                            state.config_rpc_outcomes.insert(
                                id.clone(),
                                ConfigRpcApplied::Mode {
                                    effective_mode: if state.mode_uncertain {
                                        None
                                    } else {
                                        Some(requested_mode)
                                    },
                                    decode_error: None,
                                },
                            );
                        }
                    }
                    Err(err) => {
                        state.latch_mode_uncertain(config_rpc_seq);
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
                // Stale (`config_rpc_seq < last_applied_config_rpc_seq` or
                // `config_rpc_seq < last_mode_uncertain_seq`) OR an intervening server
                // notification (`current_mode_update` / `config_option_update`) or explicit config
                // snapshot arrived before this bare `{}` reply. Never overwrite a newer confirmed
                // mode or clear a newer `mode_uncertain`; however, if this was the sole pending
                // `SetMode`, the latest mode event was a valid async mode notification since send,
                // and its cached mode matches `requested_mode`, clear `mode_uncertain` and confirm
                // the mode. Otherwise, if the current authoritative effective mode does not match
                // `requested_mode` or another `SetMode` is still pending, fail closed with
                // `mode_uncertain = true`.
                let cached_mode = state.config.mode.as_ref().map(|m| m.current_value.clone());
                if !is_stale
                    && !state.has_pending_set_mode()
                    && state.async_mode_notification_version
                        != async_mode_notification_version_at_send
                    && state.last_valid_async_mode_notification_version
                        == Some(state.notification_mode_version)
                    && cached_mode.as_deref() == Some(requested_mode.as_str())
                {
                    state.mode_uncertain = false;
                    state.last_applied_config_rpc_seq = config_rpc_seq;
                    if record_outcome {
                        state.config_rpc_outcomes.insert(
                            id.clone(),
                            ConfigRpcApplied::Mode {
                                effective_mode: Some(requested_mode),
                                decode_error: None,
                            },
                        );
                    }
                } else {
                    let effective_mode = if state.mode_uncertain {
                        None
                    } else {
                        cached_mode
                    };
                    if effective_mode.as_deref() != Some(requested_mode.as_str())
                        || state.has_pending_set_mode()
                    {
                        state.latch_mode_uncertain(config_rpc_seq);
                    }
                    if record_outcome {
                        let reported = if state.mode_uncertain {
                            None
                        } else {
                            effective_mode
                        };
                        state.config_rpc_outcomes.insert(
                            id.clone(),
                            ConfigRpcApplied::Mode {
                                effective_mode: reported,
                                decode_error: None,
                            },
                        );
                    }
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

fn handle_incoming_message(
    state: &mut SessionState,
    msg: IncomingMessage,
    received_at_publish_seq: u64,
) {
    state.promote_transmitting_permission_if_written(Some(received_at_publish_seq));
    match msg {
        IncomingMessage::Response { id, result } => {
            if state.open_rpc_id.as_ref() == Some(&id) {
                state.open_rpc_id = None;
                state.open_sealed = true;
            }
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
                state.record_server_settled_prompt(id.clone(), received_at_publish_seq);
                match decode_prompt_result(&result) {
                    Ok(prompt_result) => {
                        let cancelled = prompt_result.stop_reason == AcpStopReason::Cancelled;
                        if let Some(usage) = prompt_result.usage.as_ref() {
                            state.record_prompt_result_usage(usage);
                        }
                        if let Some(tracker) = state.tracker.as_mut() {
                            let _ = tracker.on_prompt_result(&id, prompt_result.clone());
                        }
                        if cancelled {
                            state.tracked_permissions.clear();
                            state.in_flight_permissions.clear();
                            state.turn_cancelled_seq = state.turn_cancelled_seq.wrapping_add(1);
                        } else {
                            state.latch_sole_in_flight_permission_confirmation(
                                false,
                                received_at_publish_seq,
                            );
                            state.retire_unanswered_permissions_for_prompt(&id);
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
                        state.retire_unanswered_permissions_for_prompt(&id);
                        state.in_flight_permissions.retain(|_, inf| {
                            inf.confirmed || inf.prompt_rpc_id.as_ref() != Some(&id)
                        });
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

            // Process terminal permission lifecycle on late replies to locally timed-out prompts
            // while strictly preserving the unconfirmed delivery fence separately.
            if state.timed_out_prompt_rpcs.remove(&id) {
                state.record_server_settled_prompt(id.clone(), received_at_publish_seq);
                match decode_prompt_result(&result) {
                    Ok(prompt_result) => {
                        if let Some(usage) = prompt_result.usage.as_ref() {
                            state.record_prompt_result_usage(usage);
                        }
                        if prompt_result.stop_reason == AcpStopReason::Cancelled {
                            state.cancel_permissions_for_prompt(&id);
                        } else {
                            state.latch_sole_in_flight_permission_confirmation(
                                false,
                                received_at_publish_seq,
                            );
                            state.retire_unanswered_permissions_for_prompt(&id);
                        }
                    }
                    Err(_) => {
                        state.retire_unanswered_permissions_for_prompt(&id);
                        state.in_flight_permissions.retain(|_, inf| {
                            inf.confirmed || inf.prompt_rpc_id.as_ref() != Some(&id)
                        });
                    }
                }
            }
        }
        IncomingMessage::ErrorResponse { id, error } => {
            if state.open_rpc_id.as_ref() == Some(&id) {
                state.open_rpc_id = None;
                state.open_sealed = true;
            }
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
                state.record_server_settled_prompt(id.clone(), received_at_publish_seq);
                state.retire_unanswered_permissions_for_prompt(&id);
                state
                    .in_flight_permissions
                    .retain(|_, inf| inf.confirmed || inf.prompt_rpc_id.as_ref() != Some(&id));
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

            // Preserve the unconfirmed delivery fence separately while retiring unanswered
            // permissions and clearing unconfirmed in-flight permissions for the failed prompt.
            if state.timed_out_prompt_rpcs.remove(&id) {
                state.record_server_settled_prompt(id.clone(), received_at_publish_seq);
                state.retire_unanswered_permissions_for_prompt(&id);
                state
                    .in_flight_permissions
                    .retain(|_, inf| inf.confirmed || inf.prompt_rpc_id.as_ref() != Some(&id));
            }
        }
        IncomingMessage::Notification { method, params } => {
            if method != "session/update" {
                return;
            }
            match decode_session_update(&params) {
                Ok(update) => {
                    if state.tracker.is_none() {
                        if !state.open_sealed {
                            if let Some(buf) = state.replay_buffer.as_mut() {
                                buf.push(update);
                            }
                        } else if state.pre_bind_updates.len() < MAX_PRE_BIND_UPDATES {
                            state.pre_bind_updates.push(update);
                        } else {
                            state.pre_bind_updates_overflowed = true;
                        }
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
                        AcpSessionUpdateKind::ConfigOptionUpdate { .. }
                        | AcpSessionUpdateKind::CurrentModeUpdate { .. } => {
                            state.apply_config_update_notification(&update.kind);
                        }
                        AcpSessionUpdateKind::ToolCall(tc) => {
                            state.latch_tool_permission_confirmation(
                                &tc.tool_call_id,
                                tc.status,
                                received_at_publish_seq,
                            );
                        }
                        AcpSessionUpdateKind::ToolCallUpdate(tcu) => {
                            if let Some(status) = tcu.status {
                                state.latch_tool_permission_confirmation(
                                    &tcu.tool_call_id,
                                    status,
                                    received_at_publish_seq,
                                );
                            }
                        }
                        AcpSessionUpdateKind::AgentMessageChunk { .. }
                        | AcpSessionUpdateKind::AgentThoughtChunk { .. } => {
                            state.latch_sole_in_flight_permission_confirmation(
                                true,
                                received_at_publish_seq,
                            );
                        }
                        AcpSessionUpdateKind::UsageUpdate(usage_update) => {
                            state.record_usage_update(usage_update);
                        }
                        _ => {}
                    }
                }
                Err(proto_err) => {
                    if !state.open_sealed && state.replay_buffer.is_some() {
                        if state.replay_error.is_none() {
                            state.replay_error = Some(AcpClientError::from(proto_err));
                        }
                    } else if state.tracker.is_none() {
                        if state.open_sealed || state.open_rpc_id.is_some() {
                            if state.pre_bind_corrupt_updates.len() < MAX_PRE_BIND_UPDATES {
                                let raw_sid = extract_raw_session_id(&params).map(str::to_owned);
                                state.pre_bind_corrupt_updates.push((
                                    raw_sid,
                                    format!(
                                        "corrupt session/update before session bind: {proto_err}"
                                    ),
                                ));
                            } else {
                                state.pre_bind_updates_overflowed = true;
                            }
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
                    if (state.open_sealed || state.replay_buffer.is_none())
                        && is_params_relevant_to_bound_session(state, &params)
                    {
                        state.record_corrupt_permission_ambiguity(&id);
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
            let timed_out_sole_rpc = (state.timed_out_prompt_rpcs.len() == 1)
                .then(|| state.timed_out_prompt_rpcs.iter().next().cloned())
                .flatten();
            let (prompt_rpc_id, has_active_prompt, turn_id) = {
                let Some(tracker) = state.tracker.as_ref() else {
                    return;
                };
                if perm_req.session_id != *tracker.session_id() {
                    return;
                }
                let prompt_rpc_id = tracker
                    .active_prompt()
                    .map(|a| a.rpc_id.clone())
                    .or(timed_out_sole_rpc);
                let has_active_prompt = tracker.active_prompt().is_some();
                let turn_id = tracker
                    .active_prompt()
                    .and_then(|a| a.observed_turn_id.clone())
                    .or_else(|| tracker.active_prompt().map(|a| a.request_id.clone()))
                    .or_else(|| {
                        tracker.unconfirmed_fence().map(|f| {
                            f.observed_turn_id
                                .clone()
                                .unwrap_or_else(|| f.request_id.clone())
                        })
                    })
                    .unwrap_or_else(|| perm_req.tool_call.tool_call_id.clone());
                (prompt_rpc_id, has_active_prompt, turn_id)
            };
            let tool_call_id = perm_req.tool_call.tool_call_id.clone();
            let request_id_str = id.to_string();
            if !is_valid_contract_id(&request_id_str)
                || state.all_permission_ids_fenced
                || state
                    .rejected_permission_request_ids
                    .contains(&request_id_str)
                || state.tracker.as_ref().is_some_and(|t| {
                    t.pending_permissions()
                        .keys()
                        .any(|k| *k == id || k.to_string() == request_id_str)
                })
                || state
                    .tracked_permissions
                    .iter()
                    .any(|p| p.rpc_id == id || p.contract_request.request_id == request_id_str)
                || state
                    .transmitting_permission
                    .as_ref()
                    .is_some_and(|tx| tx.rpc_id == id || tx.rpc_id.to_string() == request_id_str)
                || state
                    .in_flight_permissions
                    .keys()
                    .any(|k| *k == id || k.to_string() == request_id_str)
                || state
                    .active_permission_responders
                    .iter()
                    .any(|r| r.rpc_id == id || r.request_id == request_id_str)
            {
                state.record_rejected_permission_ambiguity(&id, &request_id_str, &tool_call_id);
                state.latch_protocol_integrity_fence(format!(
                    "invalid or duplicate session/request_permission id `{request_id_str}`"
                ));
                return;
            }
            if !is_valid_contract_id(&turn_id) {
                state.record_rejected_permission_ambiguity(&id, &request_id_str, &tool_call_id);
                state.latch_protocol_integrity_fence(
                    "invalid turn_id derived for session/request_permission".to_owned(),
                );
                return;
            }
            let public_key = (turn_id.clone(), request_id_str.clone());
            if state.seen_public_permission_keys.contains(&public_key) {
                state.record_rejected_permission_ambiguity(&id, &request_id_str, &tool_call_id);
                state.latch_protocol_integrity_fence(format!(
                    "reused session/request_permission key ({turn_id}, {request_id_str})"
                ));
                return;
            }
            if state.seen_public_permission_keys.len() >= MAX_SEEN_PUBLIC_PERMISSION_KEYS {
                state.record_rejected_permission_ambiguity(&id, &request_id_str, &tool_call_id);
                state.latch_protocol_integrity_fence(format!(
                    "per-binding public session/request_permission key capacity ({MAX_SEEN_PUBLIC_PERMISSION_KEYS}) exhausted without silent eviction"
                ));
                return;
            }
            let record_result = state
                .tracker
                .as_mut()
                .expect("checked tracker presence")
                .on_permission_request(id.clone(), perm_req.clone());
            if record_result.is_ok() {
                if has_active_prompt {
                    state.active_prompt_saw_evidence = true;
                }
                state.seen_public_permission_keys.insert(public_key);
                let turn_cancelled_seq = state.turn_cancelled_seq;
                state.tracked_permissions.push(TrackedPermission {
                    rpc_id: id,
                    tool_call_id,
                    prompt_rpc_id,
                    turn_cancelled_seq,
                    ambiguous_collision: false,
                    contract_request: PermissionRequest {
                        binding,
                        turn_id,
                        request_id: request_id_str,
                    },
                    acp_request: perm_req,
                });
            } else {
                state.record_rejected_permission_ambiguity(&id, &request_id_str, &tool_call_id);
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
        let open_guard = conn.begin_session_open(rpc_id.clone(), false);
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
        open_guard.disarm();
        if let Err(err) = conn.bind_session(
            binding.clone(),
            new_res.session_id.clone(),
            new_res.config,
            None,
        ) {
            conn.shutdown_with_grace(DEFAULT_SHUTDOWN_GRACE);
            return Err(err);
        }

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
            let (current, mode_uncertain) = {
                let (lock, _) = &*self.conn.state;
                let guard = lock.lock().unwrap_or_else(|e| e.into_inner());
                (
                    guard.config.mode.as_ref().map(|m| m.current_value.clone()),
                    guard.mode_uncertain,
                )
            };
            let needs_change = match (self.launch_config.posture, current.as_deref()) {
                (AcpLaunchPosture::Default, None) => mode_uncertain,
                (_, cur) => mode_uncertain || cur != Some(target_mode),
            };
            if needs_change {
                let remaining = deadline
                    .checked_duration_since(Instant::now())
                    .unwrap_or(Duration::ZERO);
                let allow_escalation = self.launch_config.posture == AcpLaunchPosture::AcceptEdits;
                self.set_mode(target_mode, allow_escalation, remaining)?;
            }
            let (effective, effective_uncertain) = {
                let (lock, _) = &*self.conn.state;
                let guard = lock.lock().unwrap_or_else(|e| e.into_inner());
                (
                    guard.config.mode.as_ref().map(|m| m.current_value.clone()),
                    guard.mode_uncertain,
                )
            };
            let mode_matches = !effective_uncertain
                && match (self.launch_config.posture, effective.as_deref()) {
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
        let (session_config, replayed, open_guard) = match mode {
            AcpResumeMode::Resume => {
                let rpc_id = conn.allocate_rpc_id();
                let open_guard = conn.begin_session_open(rpc_id.clone(), false);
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
                (res.config, None, open_guard)
            }
            AcpResumeMode::Load => {
                let rpc_id = conn.allocate_rpc_id();
                let open_guard = conn.begin_session_open(rpc_id.clone(), true);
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
                (res.config, Some(replayed), open_guard)
            }
        };

        let binding = request.binding.clone();
        let operation_support = AcpOperationSupport::from_initialize(&init);
        open_guard.disarm();
        if let Err(err) = conn.bind_session(
            binding.clone(),
            session_id.clone(),
            session_config,
            replayed.as_deref(),
        ) {
            conn.shutdown_with_grace(DEFAULT_SHUTDOWN_GRACE);
            return Err(err);
        }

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
                let notification_mode_version_at_send = guard.notification_mode_version;
                let config_rpc_seq = guard.allocate_config_rpc_seq();
                let rpc_id = guard.allocate_rpc_id();
                let frame =
                    encode_set_config_option(rpc_id.clone(), &self.session_id, &config_id, model)?;
                Ok((
                    rpc_id,
                    frame,
                    PendingConfigRpc::SetConfigOption {
                        config_rpc_seq,
                        notification_mode_version_at_send,
                    },
                ))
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
                let notification_mode_version_at_send = guard.notification_mode_version;
                let config_rpc_seq = guard.allocate_config_rpc_seq();
                let rpc_id = guard.allocate_rpc_id();
                let frame =
                    encode_set_config_option(rpc_id.clone(), &self.session_id, &config_id, level)?;
                Ok((
                    rpc_id,
                    frame,
                    PendingConfigRpc::SetConfigOption {
                        config_rpc_seq,
                        notification_mode_version_at_send,
                    },
                ))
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
                let async_mode_notification_version_at_send = guard.async_mode_notification_version;
                let config_rpc_seq = guard.allocate_config_rpc_seq();
                let rpc_id = guard.allocate_rpc_id();
                let frame = encode_set_mode(rpc_id.clone(), &self.session_id, mode)?;
                Ok((
                    rpc_id,
                    frame,
                    PendingConfigRpc::SetMode {
                        requested_mode: mode.to_owned(),
                        config_rpc_seq,
                        notification_mode_version_at_send,
                        async_mode_notification_version_at_send,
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

        let (rpc_id, frame, prior_turn_usage, prior_streaming_turn_usage) = {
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
            let (prior_turn_usage, prior_streaming_turn_usage) = guard.begin_turn_usage();
            guard.active_prompt_saw_evidence = false;
            (rpc_id, frame, prior_turn_usage, prior_streaming_turn_usage)
        };

        let write_result =
            lease.write_frame_until(&frame, &*self.conn.control, "session/prompt", deadline);
        drop(lease);

        if let Err(err) = write_result {
            if !err.partial_bytes_written {
                let (lock, cvar) = &*self.conn.state;
                let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
                guard.active_prompt_saw_evidence = false;
                if let Some(tracker) = guard.tracker.as_mut() {
                    let _ = tracker.on_prompt_error(&rpc_id);
                }
                guard.restore_turn_usage(prior_turn_usage, prior_streaming_turn_usage);
                cvar.notify_all();
                return Err(TurnDeliveryOutcome::Rejected {
                    reason: err.error.to_string(),
                });
            }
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
            self.conn.shutdown_with_grace(Duration::ZERO);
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

    /// Wait up to `timeout` for at least one actionable pending permission request to arrive from
    /// the server.
    pub fn wait_for_pending_permission(&self, timeout: Duration) -> Option<PermissionRequest> {
        let deadline = Instant::now().checked_add(timeout)?;
        let (lock, cvar) = &*self.conn.state;
        let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
        loop {
            if let Some(first) = guard
                .tracked_permissions
                .iter()
                .find(|entry| self.conn.is_permission_entry_actionable(&guard, entry))
            {
                return Some(first.contract_request.clone());
            }
            if !self.conn.is_alive(&guard) {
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

    /// Currently pending actionable server-initiated permission requests mapped to contract
    /// [`PermissionRequest`] values.
    pub fn pending_permissions(&self) -> Vec<PermissionRequest> {
        let (lock, _) = &*self.conn.state;
        let guard = lock.lock().unwrap_or_else(|e| e.into_inner());
        guard
            .tracked_permissions
            .iter()
            .filter(|entry| self.conn.is_permission_entry_actionable(&guard, entry))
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

    /// Non-blocking snapshot of the active turn's observed server-assigned turn ID, if any.
    pub fn active_turn_id(&self) -> Option<String> {
        let (lock, _) = &*self.conn.state;
        lock.lock()
            .unwrap_or_else(|e| e.into_inner())
            .tracker
            .as_ref()
            .and_then(|t| t.active_prompt())
            .and_then(|a| a.observed_turn_id.clone())
    }

    /// Most recent streaming `usage_update` payload (session context occupancy/cost plus any
    /// streaming per-turn counters from the active or most recent turn), if reported.
    pub fn last_usage_update(&self) -> Option<AcpUsageUpdate> {
        let (lock, _) = &*self.conn.state;
        let guard = lock.lock().unwrap_or_else(|e| e.into_inner());
        if guard.last_context_usage.is_none() && guard.last_streaming_turn_usage.is_none() {
            return None;
        }
        let ctx = guard.last_context_usage.as_ref();
        Some(AcpUsageUpdate {
            used: ctx.and_then(|c| c.used),
            size: ctx.and_then(|c| c.size),
            cost_amount: ctx.and_then(|c| c.cost_amount.clone()),
            cost_currency: ctx.and_then(|c| c.cost_currency.clone()),
            turn_usage: guard.last_streaming_turn_usage.clone(),
        })
    }

    /// Vendor-neutral usage snapshot synthesized strictly from observed context occupancy
    /// (`usage_update`) and current/most-recent turn token usage, returning `None` when all fields
    /// are absent.
    pub fn usage_snapshot(&self) -> Option<InteractiveUsageSnapshot> {
        let (lock, _) = &*self.conn.state;
        let guard = lock.lock().unwrap_or_else(|e| e.into_inner());
        let context = guard.last_context_usage.as_ref();
        let turn_usage = guard.last_turn_usage.as_ref();
        let snapshot = InteractiveUsageSnapshot {
            used_tokens: context.and_then(|u| u.used),
            context_window_tokens: context.and_then(|u| u.size),
            input_tokens: turn_usage.and_then(|u| u.input_tokens),
            output_tokens: turn_usage.and_then(|u| u.output_tokens),
            cached_read_tokens: turn_usage.and_then(|u| u.cached_read_tokens),
            cached_write_tokens: turn_usage.and_then(|u| u.cached_write_tokens),
            thought_tokens: turn_usage.and_then(|u| u.thought_tokens),
            total_tokens: turn_usage.and_then(|u| u.total_tokens),
        };
        if snapshot.used_tokens.is_none()
            && snapshot.context_window_tokens.is_none()
            && snapshot.input_tokens.is_none()
            && snapshot.output_tokens.is_none()
            && snapshot.cached_read_tokens.is_none()
            && snapshot.cached_write_tokens.is_none()
            && snapshot.thought_tokens.is_none()
            && snapshot.total_tokens.is_none()
        {
            return None;
        }
        Some(snapshot)
    }

    /// Currently pending actionable server-initiated permission requests with neutral tool and
    /// option availability metadata.
    pub fn pending_interactive_permissions(&self) -> Vec<InteractivePendingPermission> {
        let (lock, _) = &*self.conn.state;
        let guard = lock.lock().unwrap_or_else(|e| e.into_inner());
        guard
            .tracked_permissions
            .iter()
            .filter(|entry| self.conn.is_permission_entry_actionable(&guard, entry))
            .map(|p| InteractivePendingPermission {
                request: p.contract_request.clone(),
                tool_call_id: p.acp_request.tool_call.tool_call_id.clone(),
                tool_name: p.acp_request.tool_call.kind.clone(),
                title: p.acp_request.tool_call.title.clone(),
                allow_once_available: p.acp_request.select_allow_once_option_id().is_some(),
                deny_available: p.acp_request.select_deny_option_id().is_some(),
            })
            .collect()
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

#[cfg(test)]
pub(crate) mod test_hooks {
    use std::collections::HashMap;
    use std::sync::{Arc, Condvar, Mutex, OnceLock};
    use std::time::Duration;

    use ferrohost_antigravity_acp_protocol::RpcId;

    const MAX_PAUSE_WAIT: Duration = Duration::from_secs(5);

    struct GateState {
        paused: bool,
        released: bool,
    }

    struct GateInner {
        state: Mutex<GateState>,
        cvar: Condvar,
    }

    type GateRegistry = Mutex<HashMap<(u64, RpcId), Arc<GateInner>>>;

    fn registry() -> &'static GateRegistry {
        static REGISTRY: OnceLock<GateRegistry> = OnceLock::new();
        REGISTRY.get_or_init(|| Mutex::new(HashMap::new()))
    }

    pub(crate) struct AfterFullLineBeforeArmGate {
        key: (u64, RpcId),
        inner: Arc<GateInner>,
    }

    impl AfterFullLineBeforeArmGate {
        pub(crate) fn wait_until_paused(&self, timeout: Duration) -> bool {
            let guard = self.inner.state.lock().unwrap_or_else(|e| e.into_inner());
            let (guard, _) = self
                .inner
                .cvar
                .wait_timeout_while(guard, timeout, |st| !st.paused && !st.released)
                .unwrap_or_else(|e| e.into_inner());
            guard.paused
        }

        pub(crate) fn release(&self) {
            {
                let mut reg = registry().lock().unwrap_or_else(|e| e.into_inner());
                if reg
                    .get(&self.key)
                    .is_some_and(|existing| Arc::ptr_eq(existing, &self.inner))
                {
                    reg.remove(&self.key);
                }
            }
            let mut guard = self.inner.state.lock().unwrap_or_else(|e| e.into_inner());
            guard.released = true;
            self.inner.cvar.notify_all();
        }
    }

    impl Drop for AfterFullLineBeforeArmGate {
        fn drop(&mut self) {
            self.release();
        }
    }

    pub(crate) fn arm_after_full_line_before_arm_gate(
        conn_id: u64,
        rpc_id: RpcId,
    ) -> AfterFullLineBeforeArmGate {
        let inner = Arc::new(GateInner {
            state: Mutex::new(GateState {
                paused: false,
                released: false,
            }),
            cvar: Condvar::new(),
        });
        let key = (conn_id, rpc_id);
        registry()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(key.clone(), Arc::clone(&inner));
        AfterFullLineBeforeArmGate { key, inner }
    }

    pub(crate) fn maybe_pause_after_full_line_before_arm(conn_id: u64, rpc_id: &RpcId) {
        let gate = {
            let mut reg = registry().lock().unwrap_or_else(|e| e.into_inner());
            reg.remove(&(conn_id, rpc_id.clone()))
        };
        if let Some(gate) = gate {
            let mut guard = gate.state.lock().unwrap_or_else(|e| e.into_inner());
            guard.paused = true;
            gate.cvar.notify_all();
            let _ = gate
                .cvar
                .wait_timeout_while(guard, MAX_PAUSE_WAIT, |st| !st.released);
        }
    }

    type ReaderGateRegistry = Mutex<HashMap<u64, Arc<GateInner>>>;

    fn reader_registry() -> &'static ReaderGateRegistry {
        static REGISTRY: OnceLock<ReaderGateRegistry> = OnceLock::new();
        REGISTRY.get_or_init(|| Mutex::new(HashMap::new()))
    }

    pub(crate) struct ReaderBeforeStateLockGate {
        conn_id: u64,
        inner: Arc<GateInner>,
    }

    impl ReaderBeforeStateLockGate {
        pub(crate) fn wait_until_paused(&self, timeout: Duration) -> bool {
            let guard = self.inner.state.lock().unwrap_or_else(|e| e.into_inner());
            let (guard, _) = self
                .inner
                .cvar
                .wait_timeout_while(guard, timeout, |st| !st.paused && !st.released)
                .unwrap_or_else(|e| e.into_inner());
            guard.paused
        }

        pub(crate) fn release(&self) {
            {
                let mut reg = reader_registry().lock().unwrap_or_else(|e| e.into_inner());
                if reg
                    .get(&self.conn_id)
                    .is_some_and(|existing| Arc::ptr_eq(existing, &self.inner))
                {
                    reg.remove(&self.conn_id);
                }
            }
            let mut guard = self.inner.state.lock().unwrap_or_else(|e| e.into_inner());
            guard.released = true;
            self.inner.cvar.notify_all();
        }
    }

    impl Drop for ReaderBeforeStateLockGate {
        fn drop(&mut self) {
            self.release();
        }
    }

    pub(crate) fn arm_reader_before_state_lock_gate(conn_id: u64) -> ReaderBeforeStateLockGate {
        let inner = Arc::new(GateInner {
            state: Mutex::new(GateState {
                paused: false,
                released: false,
            }),
            cvar: Condvar::new(),
        });
        reader_registry()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(conn_id, Arc::clone(&inner));
        ReaderBeforeStateLockGate { conn_id, inner }
    }

    pub(crate) fn maybe_pause_reader_before_state_lock(conn_id: u64) {
        let gate = {
            let mut reg = reader_registry().lock().unwrap_or_else(|e| e.into_inner());
            reg.remove(&conn_id)
        };
        if let Some(gate) = gate {
            let mut guard = gate.state.lock().unwrap_or_else(|e| e.into_inner());
            guard.paused = true;
            gate.cvar.notify_all();
            let _ = gate
                .cvar
                .wait_timeout_while(guard, MAX_PAUSE_WAIT, |st| !st.released);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;
    use std::io::{BufReader, Read};
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::*;
    use crate::fake_server::pipe_pair;

    struct ScriptedChunkReader<'a> {
        publish_seq: &'a AtomicU64,
        steps: VecDeque<(Option<u64>, Vec<u8>)>,
    }

    impl Read for ScriptedChunkReader<'_> {
        fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
            let Some((next_seq, chunk)) = self.steps.pop_front() else {
                return Ok(0);
            };
            if let Some(seq) = next_seq {
                self.publish_seq.store(seq, Ordering::Release);
            }
            if chunk.is_empty() {
                return Ok(0);
            }
            let n = out.len().min(chunk.len());
            out[..n].copy_from_slice(&chunk[..n]);
            if n < chunk.len() {
                self.steps.push_front((None, chunk[n..].to_vec()));
            }
            Ok(n)
        }
    }

    #[test]
    fn publish_seq_reader_preserves_seq_across_coalesced_lines_and_refreshes_on_refill() {
        let (pipe_reader, mut pipe_writer) = pipe_pair();
        let mut buffered = BufReader::new(pipe_reader);
        let publish_seq = AtomicU64::new(0);
        let mut seq_reader = PublishSeqReader::new(&mut buffered, &publish_seq);

        // Two coalesced lines arrive while `publish_seq == 0`.
        pipe_writer.write_all(b"line-1\nline-2\n").unwrap();
        pipe_writer.flush().unwrap();

        seq_reader.begin_line();
        let line1 = read_acp_frame_line(&mut seq_reader).unwrap().unwrap();
        assert_eq!(line1, "line-1");
        assert_eq!(seq_reader.finish_line_seq(), 0);

        // Even if `publish_seq` advances before reading line 2, line 2 was already buffered
        // in the pre-publication fill and must keep `finish_line_seq() == 0`.
        publish_seq.store(1, Ordering::Release);

        seq_reader.begin_line();
        let line2 = read_acp_frame_line(&mut seq_reader).unwrap().unwrap();
        assert_eq!(line2, "line-2");
        assert_eq!(seq_reader.finish_line_seq(), 0);

        // Next line triggers an underlying refill and captures `publish_seq == 1`.
        pipe_writer.write_all(b"line-3\n").unwrap();
        pipe_writer.flush().unwrap();

        seq_reader.begin_line();
        let line3 = read_acp_frame_line(&mut seq_reader).unwrap().unwrap();
        assert_eq!(line3, "line-3");
        assert_eq!(seq_reader.finish_line_seq(), 1);

        drop(pipe_writer);
        seq_reader.begin_line();
        assert!(read_acp_frame_line(&mut seq_reader).unwrap().is_none());
    }

    #[test]
    fn publish_seq_reader_preserves_first_fill_seq_on_split_line_and_advances_coalesced_next_line()
    {
        let publish_seq = AtomicU64::new(0);
        let scripted = ScriptedChunkReader {
            publish_seq: &publish_seq,
            steps: VecDeque::from([
                // Fill 1: first half of line 1 arrives while `publish_seq == 0`.
                (None, b"split-part-1-".to_vec()),
                // Fill 2: `publish_seq` advances to 1 before fill 2 delivers line 1's tail plus
                // a coalesced second line.
                (Some(1), b"part-2\ncoalesced-line-2\n".to_vec()),
            ]),
        };
        let mut buffered = BufReader::new(scripted);
        let mut seq_reader = PublishSeqReader::new(&mut buffered, &publish_seq);

        seq_reader.begin_line();
        let line1 = read_acp_frame_line(&mut seq_reader).unwrap().unwrap();
        assert_eq!(line1, "split-part-1-part-2");
        assert_eq!(
            seq_reader.finish_line_seq(),
            0,
            "multi-fill pre-LF line must retain its first-fill publish_seq (0)"
        );

        seq_reader.begin_line();
        let line2 = read_acp_frame_line(&mut seq_reader).unwrap().unwrap();
        assert_eq!(line2, "coalesced-line-2");
        assert_eq!(
            seq_reader.finish_line_seq(),
            1,
            "second line coalesced into fill 2 must observe fill 2's publish_seq (1)"
        );

        seq_reader.begin_line();
        assert!(read_acp_frame_line(&mut seq_reader).unwrap().is_none());
    }

    #[test]
    fn publish_seq_reader_does_not_overwrite_seq_on_eof_after_unterminated_pre_lf_line() {
        let publish_seq = AtomicU64::new(0);
        let scripted = ScriptedChunkReader {
            publish_seq: &publish_seq,
            steps: VecDeque::from([
                // Fill 1: unterminated line arrives while `publish_seq == 0`.
                (None, b"unterminated-pre-lf".to_vec()),
                // Fill 2: `publish_seq` advances to 1 before EOF (`0` bytes).
                (Some(1), Vec::new()),
            ]),
        };
        let mut buffered = BufReader::new(scripted);
        let mut seq_reader = PublishSeqReader::new(&mut buffered, &publish_seq);

        seq_reader.begin_line();
        let line = read_acp_frame_line(&mut seq_reader).unwrap().unwrap();
        assert_eq!(line, "unterminated-pre-lf");
        assert_eq!(
            seq_reader.finish_line_seq(),
            0,
            "EOF refill after publish_seq increment must not overwrite pre-LF line seq"
        );
        assert_eq!(
            seq_reader.last_observed_seq, 0,
            "empty EOF fill_buf must not overwrite last_observed_seq"
        );

        // Also verify `Read::read` does not overwrite `last_observed_seq` on 0-byte EOF.
        let mut scratch = [0u8; 8];
        assert_eq!(seq_reader.read(&mut scratch).unwrap(), 0);
        assert_eq!(seq_reader.last_observed_seq, 0);
    }

    #[test]
    fn jarvis_fill_growing_prefix() {
        struct Growing(usize);
        impl io::Read for Growing {
            fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
                unreachable!()
            }
        }
        impl io::BufRead for Growing {
            fn fill_buf(&mut self) -> io::Result<&[u8]> {
                let len = if self.0 == 0 { 4 } else { 6 };
                Ok(&b"a\nb\nc\n"[self.0..len])
            }
            fn consume(&mut self, n: usize) {
                self.0 += n;
            }
        }
        let seq = AtomicU64::new(0);
        let mut inner = Growing(0);
        let mut reader = PublishSeqReader::new(&mut inner, &seq);
        reader.begin_line();
        assert_eq!(
            read_acp_frame_line(&mut reader).unwrap().as_deref(),
            Some("a")
        );
        assert_eq!(reader.finish_line_seq(), 0);
        seq.store(1, Ordering::Release);
        reader.begin_line();
        assert_eq!(
            read_acp_frame_line(&mut reader).unwrap().as_deref(),
            Some("b")
        );
        assert_eq!(reader.finish_line_seq(), 0, "b was already visible with a");
        reader.begin_line();
        assert_eq!(
            read_acp_frame_line(&mut reader).unwrap().as_deref(),
            Some("c")
        );
        assert_eq!(reader.finish_line_seq(), 1);
    }

    #[test]
    fn jarvis_unread_run_visibility_changes() {
        struct VarReader(usize);
        impl io::Read for VarReader {
            fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
                unreachable!()
            }
        }
        impl io::BufRead for VarReader {
            fn fill_buf(&mut self) -> io::Result<&[u8]> {
                let end = if self.0 == 2 { 4 } else { 8 };
                Ok(&b"a\nb\nc\nd\n"[self.0..end])
            }
            fn consume(&mut self, n: usize) {
                self.0 += n;
            }
        }

        let seq = AtomicU64::new(0);
        let mut inner = VarReader(0);
        let mut reader = PublishSeqReader::new(&mut inner, &seq);
        let mut stamped = Vec::new();
        for name in ["a", "b", "c", "d"] {
            if name == "c" {
                seq.store(1, Ordering::Release);
            }
            reader.begin_line();
            assert_eq!(
                read_acp_frame_line(&mut reader).unwrap().as_deref(),
                Some(name)
            );
            stamped.push(reader.finish_line_seq());
        }
        assert_eq!(
            stamped,
            [0, 0, 0, 0],
            "all bytes previously observed before publication"
        );
    }

    #[test]
    fn jarvis_rejected_capacity() {
        let mut s = SessionState::new();
        for i in 0..4096 {
            s.record_rejected_permission_id(&format!("P{i}"));
        }
        assert!(!s.all_permission_ids_fenced);
        s.record_rejected_permission_id("P0");
        assert!(!s.all_permission_ids_fenced);
        s.record_rejected_permission_id("P4096");
        assert!(s.all_permission_ids_fenced);
        assert_eq!(s.rejected_permission_request_ids.len(), 4096);
        assert!(s.rejected_permission_request_ids.contains("P0"));
    }
}
