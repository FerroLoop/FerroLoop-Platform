//! Offline-only app-server factory for a borrowed or supervised isolated endpoint.

#[cfg(target_os = "linux")]
use std::ops::{Deref, DerefMut};
use std::path::{Path, PathBuf};
use std::sync::atomic::{
    AtomicBool,
    Ordering::{AcqRel, Release},
};
#[cfg(target_os = "linux")]
use std::sync::atomic::{Ordering, fence};
use std::sync::{Arc, LockResult, Mutex, MutexGuard, TryLockError};
use std::time::{Duration, Instant};

use ferrohost_codex_app_server_client::interactive::{
    InteractiveConnection, InteractiveReadError, RpcReply, RpcRequestId, WriteDisposition,
};
use ferrohost_contracts::interactive::{
    ActiveInterruptTarget, InteractiveActivitySnapshot, InteractiveLaunchRequest,
    InteractiveOperationCapability, InteractiveOperationSupport, InteractivePendingPermission,
    InteractiveResumeRequest, InteractiveSessionConfig, InteractiveSessionDriver,
    InteractiveSessionFactory, InteractiveTranscriptSnapshot, InteractiveUsageSnapshot,
    PermissionRespondResult, PermissionResponder, PermissionResponse, PermissionWriteDisposition,
    SessionObserver, TurnDelivery, TurnInterrupt, TurnReconciliation, TurnRequest, exact_resume_id,
};
use ferrohost_contracts::{
    Adapter, AdapterIdentityBinding, AdapterReadiness, Posture, TurnDeliveryOutcome,
    VendorAdapterError, VendorDaemonLaunchEvidence,
};
use ring::rand::{SecureRandom, SystemRandom};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::interactive_transcript::{CodexTranscriptProjection, HistoryCoverage};
use crate::thread_permissions::ThreadPermissions;

mod state;
use state::{SessionState, TurnAttempt, TurnRecord, valid_event_id};

#[cfg(target_os = "linux")]
mod supervision;
#[cfg(target_os = "linux")]
use supervision::{SupervisedLaunch, SupervisedWorker};

#[cfg(test)]
mod tests;

const ATTACH_LIMIT: Duration = Duration::from_secs(10);
const OBSERVE_LIMIT: Duration = Duration::from_secs(2);
const CONTROL_LIMIT: Duration = Duration::from_secs(5);
const START_LIMIT: Duration = Duration::from_secs(30);
const READ_SLICE: Duration = Duration::from_millis(15);
const SNAPSHOT_SLICE: Duration = Duration::from_millis(3);
const WRITE_SLICE: Duration = Duration::from_millis(100);
const LOCK_RETRY: Duration = Duration::from_millis(1);
const MAX_INPUT_BYTES: usize = 256 * 1024;
const MAX_TURN_REQUESTS: usize = 256;
const MAX_HISTORY_PAGES: usize = 8;
const HISTORY_PAGE_SIZE: usize = 32;
const PROJECTION_EPOCH: u64 = 1;

/// Factory for an app-server supplied by the offline conformance caller.
#[derive(Debug)]
pub struct CodexInteractiveSessionFactory {
    endpoint: FactoryEndpoint,
}

#[derive(Debug)]
enum FactoryEndpoint {
    Borrowed(VendorDaemonLaunchEvidence),
    #[cfg(target_os = "linux")]
    Supervised(SupervisedLaunch),
}

impl FactoryEndpoint {
    fn config_home(&self) -> &Path {
        match self {
            Self::Borrowed(endpoint) => &endpoint.config_home,
            #[cfg(target_os = "linux")]
            Self::Supervised(launch) => &launch.config_home,
        }
    }
}

impl CodexInteractiveSessionFactory {
    /// Borrow the supplied endpoint without assuming responsibility for its process or files.
    pub fn with_attested_endpoint(endpoint: VendorDaemonLaunchEvidence) -> Self {
        Self {
            endpoint: FactoryEndpoint::Borrowed(endpoint),
        }
    }

    /// Run an explicit foreground app-server executable for offline conformance on Linux.
    ///
    /// The caller supplies a trusted absolute executable and a canonical, current-user-owned
    /// mode 0700 home with a mode 0700 control directory and an unused control socket pathname.
    /// The caller owns the private home and all of its files, including the socket after close.
    /// Each driver owns only its launched process and its connection.
    #[cfg(target_os = "linux")]
    pub fn with_supervised_endpoint(executable: PathBuf, config_home: PathBuf) -> Self {
        Self {
            endpoint: FactoryEndpoint::Supervised(SupervisedLaunch {
                executable,
                config_home,
            }),
        }
    }

    fn open(
        &self,
        binding: &AdapterIdentityBinding,
        cwd: &Path,
        permissions: ThreadPermissions,
        existing: Option<&str>,
        timeout: Duration,
    ) -> Result<CodexInteractiveSession, VendorAdapterError> {
        if !cwd.is_absolute() || cwd.to_str().is_none() {
            return Err(config_error(
                "the app-server workspace must be an exact absolute path",
            ));
        }
        let deadline = deadline(timeout, ATTACH_LIMIT);
        let mut permission_nonce = [0; 16];
        SystemRandom::new()
            .fill(&mut permission_nonce)
            .map_err(|_| protocol_error("could not establish the interactive permission epoch"))?;
        #[cfg(target_os = "linux")]
        let mut supervised = None;
        let mut conn = match &self.endpoint {
            FactoryEndpoint::Borrowed(endpoint) => {
                InteractiveConnection::connect(endpoint, deadline).map_err(|_| {
                    protocol_error("app-server endpoint or profile was not verified")
                })?
            }
            #[cfg(target_os = "linux")]
            FactoryEndpoint::Supervised(launch) => supervised
                .insert(launch.start(deadline)?)
                .connect(deadline)?,
        };
        let (method, params) = if let Some(id) = existing {
            (
                "thread/resume",
                json!({"threadId": id, "excludeTurns": true}),
            )
        } else {
            let mut params = json!({"cwd": cwd, "historyMode": "paginated"});
            permissions.apply(&mut params);
            ("thread/start", params)
        };
        let result = bootstrap_rpc(&mut conn, method, params, deadline)?;
        let id = crate::app_server::provisioned_thread_id(&result).map_err(protocol_error)?;
        if existing.is_some_and(|expected| expected != id) {
            return Err(protocol_error("resume returned a different native thread"));
        }
        crate::app_server::verify_provisioned_thread_metadata(&result, cwd)
            .map_err(protocol_error)?;
        permissions.verify(&result).map_err(protocol_error)?;
        if result["sandbox"]["type"] == "workspaceWrite"
            && !result["sandbox"]["writableRoots"]
                .as_array()
                .is_some_and(|roots| {
                    roots
                        .iter()
                        .all(|root| root.as_str().map(Path::new) == Some(cwd))
                })
        {
            return Err(protocol_error(
                "app-server sandbox writable roots exceed the bound workspace",
            ));
        }
        let metadata = bootstrap_rpc(&mut conn, "thread/read", read_params(id), deadline)?;
        verify_metadata(&metadata, id, cwd)?;
        let (turns, coverage) = history(&mut conn, id, deadline);
        if !conn.is_open() || Instant::now() >= deadline {
            return Err(protocol_error(
                "app-server connection or attach deadline expired during exact history read",
            ));
        }
        if existing.is_some() && coverage != HistoryCoverage::Complete {
            return Err(protocol_error(
                "cold attachment requires complete history for active-tool evidence",
            ));
        }
        let binding = binding.clone().with_vendor_session_id(id);
        let mut transcript = CodexTranscriptProjection::new(binding.clone(), PROJECTION_EPOCH)
            .ok_or_else(|| protocol_error("invalid transcript binding"))?;
        transcript.apply_history(&binding, PROJECTION_EPOCH, &turns, coverage);
        let mut state = SessionState::new(conn, transcript, permission_nonce);
        state.seed_history(&turns, id);
        state.drain_events(&binding);
        if state.fenced {
            return Err(protocol_error(
                "interactive state was ambiguous during attach",
            ));
        }
        #[cfg(target_os = "linux")]
        if let Some(supervised) = &supervised {
            supervised.verify_endpoint()?;
        }
        Ok(CodexInteractiveSession {
            binding,
            thread_id: id.to_owned(),
            cwd: cwd.to_owned(),
            state: Mutex::new(state),
            display_invalidation_pending: AtomicBool::new(false),
            #[cfg(test)]
            before_thread_read: Mutex::new(None),
            #[cfg(target_os = "linux")]
            supervised: supervised.map(|worker| worker.worker),
        })
    }
}

impl Adapter for CodexInteractiveSessionFactory {
    fn vendor_id(&self) -> &'static str {
        crate::CODEX_BINARY
    }
}

impl InteractiveSessionFactory for CodexInteractiveSessionFactory {
    fn launch(
        &self,
        request: &InteractiveLaunchRequest,
        timeout: Duration,
    ) -> Result<Arc<dyn InteractiveSessionDriver>, VendorAdapterError> {
        if request.binding.vendor_session_id.is_some()
            || [&request.binding.agent_id, &request.binding.host_session]
                .into_iter()
                .any(|id| id.is_empty() || id.trim() != id || id.chars().any(char::is_control))
            || request.binary_override.is_some()
            || request.system_prompt_append.is_some()
            || !request.extra_env.is_empty()
        {
            return Err(config_error(
                "launch binding or overrides cannot be applied to the attested endpoint",
            ));
        }
        let permissions = interactive_permissions(request.posture, request.sandbox)?;
        self.open(&request.binding, &request.cwd, permissions, None, timeout)
            .map(|session| Arc::new(session) as Arc<dyn InteractiveSessionDriver>)
    }

    fn resume(
        &self,
        request: &InteractiveResumeRequest,
        timeout: Duration,
    ) -> Result<Arc<dyn InteractiveSessionDriver>, VendorAdapterError> {
        let attach = &request.request;
        let id = exact_resume_id(attach)
            .map_err(|_| config_error("an exact native thread binding is required"))?;
        if !crate::startup::valid_thread_id(id)
            || request.binary_override.is_some()
            || !request.extra_env.is_empty()
            || !matches!(attach.control_endpoint.as_deref(), None | Some("unix://"))
            || attach.cwd.as_deref().is_some_and(|cwd| cwd != request.cwd)
            || attach
                .home_dir
                .as_deref()
                .is_some_and(|home| home != self.endpoint.config_home())
            || attach.persona.is_some()
            || attach.model.is_some()
            || attach.thinking_effort.is_some()
            || attach.auto_approval.is_some()
            || attach.permission_args.is_some()
        {
            return Err(config_error(
                "resume overrides or thread identity do not match the attested endpoint",
            ));
        }
        let permissions = interactive_permissions(request.posture, request.sandbox)?;
        self.open(
            &attach.binding,
            &request.cwd,
            permissions,
            Some(id),
            timeout,
        )
        .map(|session| Arc::new(session) as Arc<dyn InteractiveSessionDriver>)
    }

    fn operation_support(&self) -> InteractiveOperationSupport {
        operation_support()
    }
}

fn interactive_permissions(
    posture: Posture,
    sandbox: bool,
) -> Result<ThreadPermissions, VendorAdapterError> {
    let mode = match (posture, sandbox) {
        (Posture::Ask | Posture::Auto, true) => "workspace-write",
        (Posture::Plan, true) => "read-only",
        _ => {
            return Err(config_error(
                "the offline app-server profile cannot attest the requested permission posture",
            ));
        }
    };
    let mut args = vec![
        "-a",
        "on-request",
        "-s",
        mode,
        "-c",
        r#"approvals_reviewer="user""#,
    ];
    if mode == "workspace-write" {
        args.extend([
            "-c",
            "sandbox_workspace_write.network_access=false",
            "-c",
            "sandbox_workspace_write.exclude_slash_tmp=true",
            "-c",
            "sandbox_workspace_write.exclude_tmpdir_env_var=true",
        ]);
    }
    ThreadPermissions::from_args(&args.into_iter().map(str::to_owned).collect::<Vec<_>>())
        .map_err(config_error)
}

fn operation_support() -> InteractiveOperationSupport {
    use InteractiveOperationCapability::{Supported, Unproven, Unsupported};
    InteractiveOperationSupport {
        approvals: Unproven,
        interrupt: Supported,
        reset: Unsupported,
        compact: Unproven,
        thread_identity: Supported,
        usage: Unproven,
    }
}

fn protocol_error(reason: &str) -> VendorAdapterError {
    VendorAdapterError::Protocol {
        vendor: crate::CODEX_BINARY.into(),
        reason: reason.into(),
    }
}

fn config_error(reason: &str) -> VendorAdapterError {
    VendorAdapterError::InvalidConfig {
        vendor: crate::CODEX_BINARY.into(),
        reason: reason.into(),
    }
}

fn rejected(reason: &str) -> TurnDeliveryOutcome {
    TurnDeliveryOutcome::Rejected {
        reason: reason.into(),
    }
}

fn unknown(stage: &str, reason: &str) -> TurnDeliveryOutcome {
    TurnDeliveryOutcome::OutcomeUnknown {
        stage: stage.into(),
        message: reason.into(),
    }
}

fn accepted(id: String) -> TurnDeliveryOutcome {
    TurnDeliveryOutcome::Accepted { turn_id: Some(id) }
}

fn unsupported(operation: &str) -> VendorAdapterError {
    VendorAdapterError::Unsupported {
        vendor: crate::CODEX_BINARY.into(),
        operation: operation.into(),
        reason: "the offline interactive app-server profile does not attest this control".into(),
    }
}

fn deadline(timeout: Duration, cap: Duration) -> Instant {
    Instant::now() + timeout.min(cap)
}

fn write_deadline(deadline: Instant) -> Instant {
    deadline.min(Instant::now() + WRITE_SLICE)
}

fn handoff_to_other_operations(deadline: Instant) {
    // Allow a waiting control operation a lock retry while the reply waiter is asleep.
    std::thread::sleep(
        deadline
            .saturating_duration_since(Instant::now())
            .min(LOCK_RETRY * 2),
    );
}

fn read_params(thread: &str) -> Value {
    json!({"threadId":thread, "includeTurns":false})
}

fn bootstrap_rpc(
    conn: &mut InteractiveConnection,
    method: &str,
    params: Value,
    deadline: Instant,
) -> Result<Value, VendorAdapterError> {
    let id = conn
        .begin_request(method, params, deadline)
        .map_err(|_| protocol_error("exact app-server request could not be written"))?;
    match conn.wait_reply(id, deadline) {
        Ok(RpcReply::Success(result)) => Ok(result),
        _ => Err(protocol_error(
            "exact app-server request could not be confirmed",
        )),
    }
}

fn verify_metadata<'a>(
    result: &'a Value,
    thread: &str,
    cwd: &Path,
) -> Result<&'a Value, VendorAdapterError> {
    let meta = &result["thread"];
    if meta["id"].as_str() != Some(thread)
        || meta["cwd"].as_str().map(Path::new) != Some(cwd)
        || meta["historyMode"] != "paginated"
    {
        return Err(protocol_error(
            "app-server thread metadata did not match the bound session",
        ));
    }
    Ok(meta)
}

fn history(
    conn: &mut InteractiveConnection,
    thread: &str,
    deadline: Instant,
) -> (Vec<Value>, HistoryCoverage) {
    let mut pages = Vec::new();
    let mut cursor: Option<String> = None;
    let mut used_cursors = Vec::new();
    let mut coverage = HistoryCoverage::Limited;
    for _ in 0..MAX_HISTORY_PAGES {
        let mut params = json!({"threadId":thread, "itemsView":"full",
            "limit":HISTORY_PAGE_SIZE, "sortDirection":"desc"});
        if let Some(cursor) = &cursor {
            params["cursor"] = json!(cursor);
        }
        let missing_page = if pages.is_empty() {
            HistoryCoverage::Unavailable
        } else {
            HistoryCoverage::Incomplete
        };
        let Ok(mut page) = bootstrap_rpc(conn, "thread/turns/list", params, deadline) else {
            coverage = missing_page;
            break;
        };
        if page
            .get("threadId")
            .is_some_and(|id| id.as_str() != Some(thread))
        {
            coverage = missing_page;
            break;
        }
        let Some(rows) = page.get_mut("data").and_then(Value::as_array_mut) else {
            coverage = missing_page;
            break;
        };
        if rows.len() > HISTORY_PAGE_SIZE {
            coverage = missing_page;
            break;
        }
        pages.push(std::mem::take(rows));
        match page.get("nextCursor") {
            Some(Value::Null) => {
                coverage = HistoryCoverage::Complete;
                break;
            }
            Some(Value::String(next)) if valid_event_id(next) && !used_cursors.contains(next) => {
                used_cursors.push(next.clone());
                cursor = Some(next.clone());
            }
            _ => {
                coverage = HistoryCoverage::Incomplete;
                break;
            }
        }
    }
    let turns = pages
        .into_iter()
        .rev()
        .flat_map(|page| page.into_iter().rev())
        .collect();
    (turns, coverage)
}

/// Live state for one exact native thread on the attested connection.
pub struct CodexInteractiveSession {
    binding: AdapterIdentityBinding,
    thread_id: String,
    cwd: PathBuf,
    state: Mutex<SessionState>,
    display_invalidation_pending: AtomicBool,
    #[cfg(test)]
    before_thread_read: Mutex<Option<ThreadReadSubmissionGate>>,
    #[cfg(target_os = "linux")]
    supervised: Option<SupervisedWorker>,
}

#[cfg(test)]
struct ThreadReadSubmissionGate {
    entered: std::sync::mpsc::Sender<()>,
    resume: std::sync::mpsc::Receiver<()>,
}

#[cfg(target_os = "linux")]
struct StateGuard<'a> {
    inner: Option<MutexGuard<'a, SessionState>>,
    session: &'a CodexInteractiveSession,
}

#[cfg(target_os = "linux")]
impl Deref for StateGuard<'_> {
    type Target = SessionState;

    fn deref(&self) -> &Self::Target {
        self.inner.as_deref().expect("state guard has not dropped")
    }
}

#[cfg(target_os = "linux")]
impl DerefMut for StateGuard<'_> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        self.inner
            .as_deref_mut()
            .expect("state guard has not dropped")
    }
}

#[cfg(target_os = "linux")]
impl Drop for StateGuard<'_> {
    fn drop(&mut self) {
        if self.session.supervised.is_none() {
            return;
        }
        // Pair this store-load barrier with the closer's barrier. One side must see the
        // released state lock or the published close gate, even with a zero close budget.
        drop(self.inner.take());
        fence(Ordering::SeqCst);
        if self.session.owned_close_started() {
            let mut state = match self.session.state.try_lock() {
                Ok(state) => state,
                Err(TryLockError::Poisoned(error)) => error.into_inner(),
                Err(TryLockError::WouldBlock) => return,
            };
            self.session.close_locked(&mut state, Instant::now());
        }
    }
}

#[cfg(not(target_os = "linux"))]
type StateGuard<'a> = MutexGuard<'a, SessionState>;

impl std::fmt::Debug for CodexInteractiveSession {
    fn fmt(&self, output: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        output
            .debug_struct("CodexInteractiveSession")
            .finish_non_exhaustive()
    }
}

impl CodexInteractiveSession {
    fn snapshot_state(&self) -> Option<StateGuard<'_>> {
        let mut state = self.try_state_guard()?;
        #[cfg(target_os = "linux")]
        if self.owned_close_started() {
            self.close_locked(&mut state, Instant::now());
        }
        if !state.fenced {
            let result = state.conn.poll_available(Instant::now() + SNAPSHOT_SLICE);
            state.fence_on_protocol_error(&result);
            state.drain_events(&self.binding);
        }
        Some(state)
    }

    fn try_state_guard(&self) -> Option<StateGuard<'_>> {
        match self.state.try_lock() {
            Ok(state) => self.state_guard(Ok(state)),
            Err(TryLockError::Poisoned(error)) => self.state_guard(Err(error)),
            Err(TryLockError::WouldBlock) => None,
        }
    }

    fn state_guard<'a>(
        &'a self,
        state: LockResult<MutexGuard<'a, SessionState>>,
    ) -> Option<StateGuard<'a>> {
        let poisoned = state.is_err();
        let state = state.unwrap_or_else(std::sync::PoisonError::into_inner);
        #[cfg(target_os = "linux")]
        let state = StateGuard {
            inner: Some(state),
            session: self,
        };
        // Even a refused poisoned guard must release state through the close handoff.
        (!poisoned).then_some(state)
    }

    fn has_supervised_worker(&self) -> bool {
        #[cfg(target_os = "linux")]
        {
            self.supervised.is_some()
        }
        #[cfg(not(target_os = "linux"))]
        {
            false
        }
    }

    fn owned_close_started(&self) -> bool {
        #[cfg(target_os = "linux")]
        {
            self.supervised
                .as_ref()
                .is_some_and(SupervisedWorker::closing)
        }
        #[cfg(not(target_os = "linux"))]
        {
            false
        }
    }

    fn lock(&self, deadline: Instant) -> Result<StateGuard<'_>, VendorAdapterError> {
        if self.owned_close_started() {
            return Err(protocol_error("the supervised app-server is closing"));
        }
        let state = self.lock_local(deadline)?;
        if self.owned_close_started() {
            return Err(protocol_error("the supervised app-server is closing"));
        }
        Ok(state)
    }

    // Retained receipts stay readable after owned close. This lock alone grants no wire access.
    fn lock_local(&self, deadline: Instant) -> Result<StateGuard<'_>, VendorAdapterError> {
        self.state_guard(self.lock_state(deadline)?)
            .ok_or_else(|| protocol_error("interactive state is unavailable"))
    }

    fn lock_state(
        &self,
        deadline: Instant,
    ) -> Result<LockResult<MutexGuard<'_, SessionState>>, VendorAdapterError> {
        loop {
            if Instant::now() >= deadline {
                return Err(protocol_error("interactive operation deadline expired"));
            }
            match self.state.try_lock() {
                Ok(state) => return Ok(Ok(state)),
                Err(TryLockError::Poisoned(error)) => return Ok(Err(error)),
                Err(TryLockError::WouldBlock) => std::thread::sleep(
                    deadline
                        .saturating_duration_since(Instant::now())
                        .min(LOCK_RETRY),
                ),
            }
        }
    }

    fn close_locked(&self, state: &mut SessionState, deadline: Instant) {
        if state.explicitly_closed && !state.conn.is_open() {
            return;
        }
        state.conn.close(deadline);
        state.drain_events(&self.binding);
        state.explicitly_closed = true;
        state.fenced = true;
        state.change();
    }

    fn read_rpc(
        &self,
        method: &str,
        params: Value,
        deadline: Instant,
    ) -> Result<Value, VendorAdapterError> {
        let id = {
            let mut state = self.lock(deadline)?;
            self.submit_read_rpc(&mut state, method, params, deadline)?
        };
        self.await_read_rpc(id, deadline)
    }

    fn submit_read_rpc(
        &self,
        state: &mut SessionState,
        method: &str,
        params: Value,
        deadline: Instant,
    ) -> Result<RpcRequestId, VendorAdapterError> {
        state.drain_events(&self.binding);
        state
            .begin_transient_request(method, params, deadline)
            .map_err(|_| protocol_error("interactive read could not be written"))
    }

    fn await_read_rpc(
        &self,
        id: RpcRequestId,
        deadline: Instant,
    ) -> Result<Value, VendorAdapterError> {
        match self.await_rpc(id, deadline) {
            Ok(RpcReply::Success(result)) => Ok(result),
            _ => Err(protocol_error("interactive read could not be confirmed")),
        }
    }

    fn await_rpc(
        &self,
        id: RpcRequestId,
        deadline: Instant,
    ) -> Result<RpcReply, InteractiveReadError> {
        while Instant::now() < deadline {
            let mut state = self
                .lock(deadline)
                .map_err(|_| InteractiveReadError::Timeout)?;
            let result = state
                .conn
                .wait_reply(id, deadline.min(Instant::now() + READ_SLICE));
            state.fence_on_protocol_error(&result);
            if !matches!(result, Err(InteractiveReadError::Timeout)) {
                state.finish_transient_request(id);
                state.drain_events(&self.binding);
                return result;
            }
            state.drain_events(&self.binding);
            drop(state);
            handoff_to_other_operations(deadline);
        }
        Err(InteractiveReadError::Timeout)
    }

    fn invalidate_display_readiness(&self) {
        // An expired or contended operation can invalidate display evidence
        // without waiting beyond its deadline to acquire the session state.
        self.display_invalidation_pending.store(true, Release);
        if let Some(mut state) = self.try_state_guard() {
            self.apply_pending_display_invalidation(&mut state);
        }
    }

    fn apply_pending_display_invalidation(&self, state: &mut SessionState) {
        if self.display_invalidation_pending.swap(false, AcqRel) {
            state.invalidate_display_readiness();
        }
    }

    fn inspect(&self, deadline: Instant) -> Result<Observation, VendorAdapterError> {
        #[cfg(test)]
        {
            let gate = self.before_thread_read.lock().unwrap().take();
            if let Some(gate) = gate {
                gate.entered.send(()).unwrap();
                gate.resume
                    .recv_timeout(deadline.saturating_duration_since(Instant::now()))
                    .unwrap();
            }
        }
        let (id, revision, display_sequence) = {
            let mut state = self.lock(deadline)?;
            self.apply_pending_display_invalidation(&mut state);
            if state.fenced || !state.conn.is_open() {
                return Err(protocol_error(
                    "interactive transport or observed state is unavailable",
                ));
            }
            let revision = state.revision;
            let id = self.submit_read_rpc(
                &mut state,
                "thread/read",
                read_params(&self.thread_id),
                deadline,
            )?;
            // The same guard serializes the wire writes and their display sequence.
            (id, revision, state.begin_display_read())
        };
        let result = self.await_read_rpc(id, deadline)?;
        let thread = verify_metadata(&result, &self.thread_id, &self.cwd)?;
        let latest = self.read_rpc(
            "thread/turns/list",
            json!({
                "threadId":self.thread_id,"itemsView":"notLoaded","limit":1,"sortDirection":"desc"
            }),
            deadline,
        )?;
        if latest
            .get("threadId")
            .is_some_and(|id| id.as_str() != Some(&self.thread_id))
        {
            return Err(protocol_error(
                "latest turn response names a different thread",
            ));
        }
        let has_more = match latest.get("nextCursor") {
            None | Some(Value::Null) => false,
            Some(Value::String(cursor)) if valid_event_id(cursor) => true,
            _ => return Err(protocol_error("latest turn cursor is invalid")),
        };
        let turn = match latest["data"].as_array().map(Vec::as_slice) {
            Some([]) if !has_more => None,
            Some([turn]) => Some(
                TurnState::parse(turn, &self.thread_id)
                    .ok_or_else(|| protocol_error("latest turn response is ambiguous"))?,
            ),
            _ => return Err(protocol_error("latest turn response is ambiguous")),
        };
        let direct = thread["canAcceptDirectInput"].as_bool() == Some(true);
        let readiness = match (thread["status"]["type"].as_str(), turn.as_ref(), direct) {
            (Some("idle"), None | Some(TurnState { active: false, .. }), true) => {
                AdapterReadiness::ReadyIdle
            }
            (Some("active"), Some(TurnState { active: true, .. }), _) => AdapterReadiness::Busy,
            (Some("notLoaded"), _, _) => AdapterReadiness::Starting,
            (Some("systemError"), _, _) => AdapterReadiness::Exited,
            _ => AdapterReadiness::Unknown,
        };
        Ok(Observation {
            revision,
            display_sequence,
            readiness,
            turn,
        })
    }

    fn reconcile_retained_turn(
        &self,
        state: StateGuard<'_>,
        key: &str,
        deadline: Instant,
    ) -> TurnDeliveryOutcome {
        let Some(record) = state.turns.get(key) else {
            return unknown("turn/start", "no exact local attempt receipt exists");
        };
        match &record.attempt {
            // The state lock still shows preflight, and the close gate bars submission.
            TurnAttempt::Preparing(_) if self.owned_close_started() => {
                rejected("turn preflight aborted by close")
            }
            TurnAttempt::Waiting { .. } if self.owned_close_started() => unknown(
                "turn/start",
                "app-server write has no exact turn acknowledgement",
            ),
            TurnAttempt::Waiting { id, .. } => {
                let id = *id;
                drop(state);
                self.confirm_turn(key, id, deadline)
            }
            attempt => attempt.outcome().unwrap_or_else(|| {
                unknown("turn/start", "exact turn preflight remains in progress")
            }),
        }
    }

    fn inspect_for_control(&self, deadline: Instant) -> Result<Observation, VendorAdapterError> {
        let observation = self.inspect(deadline);
        // Control preflights can contradict display evidence even when they refuse
        // the write. Invalidate after the read so concurrent observations cannot
        // make evidence from before the preflight completed current again.
        self.invalidate_display_readiness();
        observation
    }

    fn confirm_turn(&self, key: &str, id: RpcRequestId, deadline: Instant) -> TurnDeliveryOutcome {
        while Instant::now() < deadline {
            let Ok(mut state) = self.lock(deadline) else {
                break;
            };
            let Some(record) = state.turns.get(key) else {
                return unknown("turn/start", "turn attempt record is unavailable");
            };
            if let Some(outcome) = record.attempt.outcome() {
                return outcome;
            }
            let TurnAttempt::Waiting {
                submitted_revision, ..
            } = record.attempt
            else {
                return unknown("turn/start", "turn attempt was not written");
            };
            let reply = state
                .conn
                .wait_reply(id, deadline.min(Instant::now() + READ_SLICE));
            state.fence_on_protocol_error(&reply);
            state.drain_events(&self.binding);
            let attempt = match reply {
                Ok(RpcReply::Success(response))
                    if response
                        .get("threadId")
                        .is_none_or(|id| id.as_str() == Some(&self.thread_id)) =>
                {
                    if let Some(turn) = TurnState::parse(&response["turn"], &self.thread_id)
                        && !state.fenced
                        && state
                            .active_turn
                            .as_ref()
                            .is_none_or(|active| active == &turn.id)
                        && state.is_new_turn_receipt(&turn.id, submitted_revision)
                    {
                        if turn.active && !state.finished.contains(&turn.id) {
                            state.set_active_turn(turn.id.clone());
                        }
                        TurnAttempt::Accepted(turn.id)
                    } else {
                        TurnAttempt::Unknown
                    }
                }
                Ok(RpcReply::Error { code: -32601, .. }) => {
                    TurnAttempt::Rejected("app-server did not implement turn/start")
                }
                Err(InteractiveReadError::Timeout) => {
                    drop(state);
                    handoff_to_other_operations(deadline);
                    continue;
                }
                _ => TurnAttempt::Unknown,
            };
            let outcome = attempt
                .outcome()
                .expect("final attempt state has an outcome");
            if let TurnAttempt::Accepted(turn_id) = &attempt {
                state.transcript.confirm_operator(turn_id);
            } else {
                state
                    .transcript
                    .discard_operator(matches!(attempt, TurnAttempt::Unknown));
            }
            state.turns.get_mut(key).expect("record retained").attempt = attempt;
            state.change();
            return outcome;
        }
        unknown(
            "turn/start",
            "app-server write has no exact turn acknowledgement",
        )
    }

    fn interrupt_exact(
        &self,
        binding: &AdapterIdentityBinding,
        turn: &str,
        request: Option<&str>,
        timeout: Duration,
    ) -> TurnDeliveryOutcome {
        if binding != &self.binding || !valid_event_id(turn) {
            return rejected("interrupt does not name the exact interactive session and turn");
        }
        let deadline = deadline(timeout, CONTROL_LIMIT);
        let Ok(observation) = self.inspect_for_control(deadline) else {
            return rejected("could not reverify the active native turn");
        };
        let Ok(mut state) = self.lock(deadline) else {
            return rejected("interrupt deadline expired before writing");
        };
        if !state.flush_buffered_events(&self.binding, deadline)
            || state.fenced
            || state.revision != observation.revision
            || !matches!(observation.readiness, AdapterReadiness::Busy)
            || !observation
                .turn
                .is_some_and(|observed| observed.active && observed.id == turn)
            || state.finished.contains(turn)
            || request.is_some_and(|key| {
                !state
                    .turns
                    .get(key)
                    .is_some_and(|record| record.attempt.accepted_turn() == Some(turn))
            })
            || state.interrupted.len() >= MAX_TURN_REQUESTS
            || !state.interrupted.insert(turn.to_owned())
        {
            return rejected("interrupt is stale, in flight, or lacks exact active-turn evidence");
        }
        state.change();
        let id = state.begin_transient_request(
            "turn/interrupt",
            json!({
                "threadId": self.thread_id, "turnId":turn
            }),
            deadline,
        );
        drop(state);
        match id {
            Ok(id) => match self.await_rpc(id, deadline) {
                Ok(RpcReply::Success(result))
                    if result.as_object().is_some_and(|fields| fields.is_empty()) =>
                {
                    accepted(turn.into())
                }
                _ => unknown(
                    "turn/interrupt",
                    "exact interrupt acknowledgement was not confirmed",
                ),
            },
            Err(error) if error.disposition == WriteDisposition::ProvedZeroBytesWritten => {
                rejected(error.reason)
            }
            Err(error) => unknown("turn/interrupt", error.reason),
        }
    }
}

struct Observation {
    revision: u64,
    display_sequence: Option<u64>,
    readiness: AdapterReadiness,
    turn: Option<TurnState>,
}

struct TurnState {
    id: String,
    active: bool,
}

impl TurnState {
    fn parse(value: &Value, thread: &str) -> Option<Self> {
        let id = value["id"].as_str().filter(|id| valid_event_id(id))?;
        if value
            .get("threadId")
            .is_some_and(|id| id.as_str() != Some(thread))
        {
            return None;
        }
        let active = match value["status"].as_str()? {
            "inProgress" => true,
            "completed" | "interrupted" | "failed" => false,
            _ => return None,
        };
        Some(Self {
            id: id.into(),
            active,
        })
    }
}

impl Adapter for CodexInteractiveSession {
    fn vendor_id(&self) -> &'static str {
        crate::CODEX_BINARY
    }
}

impl SessionObserver for CodexInteractiveSession {
    fn observe(
        &self,
        binding: &AdapterIdentityBinding,
        timeout: Duration,
    ) -> Result<AdapterReadiness, VendorAdapterError> {
        if binding != &self.binding {
            return Err(config_error(
                "observer does not name the exact interactive session",
            ));
        }
        let deadline = deadline(timeout, OBSERVE_LIMIT);
        let observation = self.inspect(deadline).inspect_err(|_| {
            self.invalidate_display_readiness();
        })?;
        let mut state = self.lock(deadline).inspect_err(|_| {
            self.invalidate_display_readiness();
        })?;
        if !state.flush_buffered_events(&self.binding, deadline) {
            state.invalidate_display_readiness();
            return Ok(AdapterReadiness::Unknown);
        }
        self.apply_pending_display_invalidation(&mut state);
        Ok(state.apply_session_observation(observation))
    }
}

impl TurnDelivery for CodexInteractiveSession {
    fn deliver(
        &self,
        request: TurnRequest<'_>,
        text: &str,
        timeout: Duration,
    ) -> TurnDeliveryOutcome {
        if request.binding() != &self.binding
            || !valid_event_id(request.request_id())
            || text.is_empty()
            || text.len() > MAX_INPUT_BYTES
        {
            return rejected("turn request is invalid or names a different interactive session");
        }
        let deadline = deadline(timeout, START_LIMIT);
        let key = request.request_id();
        let digest: [u8; 32] = Sha256::digest(text.as_bytes()).into();
        let Ok(mut state) = self.lock_local(deadline) else {
            if self.has_supervised_worker() {
                return unknown(
                    "turn/start",
                    "could not check for an exact local attempt receipt",
                );
            }
            return rejected("turn deadline expired before writing");
        };
        if let Some(record) = state.turns.get(key) {
            if record.digest != digest {
                return rejected("the turn request id already names different input");
            }
            return self.reconcile_retained_turn(state, key, deadline);
        }
        if self.owned_close_started()
            || state.fenced
            || !state.conn.is_open()
            || state.has_unresolved_turn(None)
            || state.turns.len() >= MAX_TURN_REQUESTS
        {
            return rejected("interactive session cannot accept a new turn");
        }
        state.turns.insert(
            key.into(),
            TurnRecord {
                digest,
                attempt: TurnAttempt::Preparing(deadline),
            },
        );
        state.change();
        drop(state);

        // Retain the reservation even if preflight expires. The later submit boundary checks
        // the same reservation and the observed revision before writing.
        let observation = self.inspect(deadline);
        let Ok(mut state) = self.lock(deadline) else {
            self.invalidate_display_readiness();
            return rejected("turn preflight did not finish before its deadline");
        };
        let idle = state.flush_buffered_events(&self.binding, deadline)
            && observation.is_ok_and(|observed| {
                state.apply_observation(observed, Some(key)) == AdapterReadiness::ReadyIdle
            });
        if !idle || Instant::now() >= deadline {
            state.invalidate_display_readiness();
            state.turns.get_mut(key).expect("record retained").attempt =
                TurnAttempt::Rejected("exact interactive thread is not ready");
            return rejected("exact interactive thread is not ready");
        }
        let submitted_revision = state.revision;
        let client_message_id = state.prepare_operator(key, text, digest);
        let write = state.conn.begin_request(
            "turn/start",
            json!({
                "threadId":self.thread_id, "clientUserMessageId":client_message_id,
                "input":[{"type":"text","text":text}]
            }),
            write_deadline(deadline),
        );
        let attempt = match write {
            Ok(id) => TurnAttempt::Waiting {
                id,
                submitted_revision,
            },
            Err(error) if error.disposition == WriteDisposition::ProvedZeroBytesWritten => {
                TurnAttempt::Rejected(error.reason)
            }
            Err(_) => TurnAttempt::Unknown,
        };
        let outcome = attempt.outcome();
        if write.is_err() {
            state
                .transcript
                .discard_operator(matches!(attempt, TurnAttempt::Unknown));
        }
        state.turns.get_mut(key).expect("record retained").attempt = attempt;
        state.change();
        drop(state);
        match write {
            Ok(id) => self.confirm_turn(key, id, deadline),
            Err(_) => outcome.expect("failed write has a decided outcome"),
        }
    }
}

impl TurnReconciliation for CodexInteractiveSession {
    fn reconcile(&self, request: TurnRequest<'_>, timeout: Duration) -> TurnDeliveryOutcome {
        if request.binding() != &self.binding {
            return unknown(
                "turn/start",
                "reconciliation does not name the exact interactive session",
            );
        }
        let deadline = deadline(timeout, START_LIMIT);
        let Ok(state) = self.lock_local(deadline) else {
            return unknown("turn/start", "turn state is unavailable");
        };
        self.reconcile_retained_turn(state, request.request_id(), deadline)
    }
}

impl TurnInterrupt for CodexInteractiveSession {
    fn interrupt(
        &self,
        binding: &AdapterIdentityBinding,
        turn_id: &str,
        timeout: Duration,
    ) -> TurnDeliveryOutcome {
        self.interrupt_exact(binding, turn_id, None, timeout)
    }

    fn interrupt_target(
        &self,
        binding: &AdapterIdentityBinding,
        target: &ActiveInterruptTarget,
        timeout: Duration,
    ) -> TurnDeliveryOutcome {
        match target {
            ActiveInterruptTarget::VendorTurnId {
                turn_id,
                request_id,
            } => self.interrupt_exact(binding, turn_id, request_id.as_deref(), timeout),
            ActiveInterruptTarget::InFlightRequestId(_) => {
                rejected("offline Codex interrupt requires an exact native turn id")
            }
        }
    }
}

impl PermissionResponder for CodexInteractiveSession {
    fn respond(&self, response: PermissionResponse, timeout: Duration) -> TurnDeliveryOutcome {
        self.respond_with_disposition(response, timeout).outcome
    }

    fn respond_with_disposition(
        &self,
        response: PermissionResponse,
        timeout: Duration,
    ) -> PermissionRespondResult {
        let deadline = deadline(timeout, CONTROL_LIMIT);
        let request = response.request();
        let refuse = |reason| PermissionRespondResult {
            outcome: rejected(reason),
            write_disposition: PermissionWriteDisposition::ProvedZeroBytesWritten,
        };
        let uncertain = |reason| PermissionRespondResult {
            outcome: unknown("permission/response", reason),
            write_disposition: PermissionWriteDisposition::WrittenOrUnknown,
        };
        let already_written = || uncertain("a possible response was already written");
        let receipt_unavailable =
            || uncertain("could not check for an exact local permission receipt");
        if request.binding != self.binding {
            return refuse("permission response names a different interactive session");
        }
        let Ok(state) = self.lock_local(deadline) else {
            return if self.has_supervised_worker() {
                receipt_unavailable()
            } else {
                refuse("permission deadline expired before writing")
            };
        };
        if state.permission_may_have_written(request) {
            return already_written();
        }
        if self.owned_close_started() {
            return refuse("the supervised app-server is closing");
        }
        drop(state);
        // Another responder can write after the first lookup. A failed preflight is not
        // evidence of a zero-byte write if the matching retained receipt cannot be excluded.
        let refuse_after_preflight = |reason| {
            if self.has_supervised_worker() {
                match self.lock_local(deadline) {
                    Ok(state) if state.permission_may_have_written(request) => {
                        return already_written();
                    }
                    Err(_) => return receipt_unavailable(),
                    Ok(_) => {}
                }
            }
            refuse(reason)
        };
        let Ok(observed) = self.inspect_for_control(deadline) else {
            return refuse_after_preflight(
                "could not reverify the permission's active native turn",
            );
        };
        let Ok(mut state) = self.lock(deadline) else {
            return refuse_after_preflight("permission deadline expired before writing");
        };
        if self.has_supervised_worker() && state.permission_may_have_written(request) {
            return already_written();
        }
        if !state.flush_buffered_events(&self.binding, deadline)
            || state.fenced
            || state.revision != observed.revision
            || !matches!(observed.readiness, AdapterReadiness::Busy)
            || !observed
                .turn
                .is_some_and(|turn| turn.active && turn.id == request.turn_id)
            || state.finished.contains(&request.turn_id)
        {
            return refuse("permission response is stale or lacks current turn evidence");
        }
        state.write_permission(response, write_deadline(deadline))
    }
}

impl InteractiveSessionDriver for CodexInteractiveSession {
    fn binding(&self) -> AdapterIdentityBinding {
        self.binding.clone()
    }

    fn vendor_session_id(&self) -> String {
        self.thread_id.clone()
    }

    fn active_turn_id(&self) -> Option<String> {
        let state = self.snapshot_state()?;
        (!state.fenced && state.conn.is_open())
            .then(|| state.active_turn.clone())
            .flatten()
    }

    fn active_interrupt_target(&self) -> Option<ActiveInterruptTarget> {
        let state = self.snapshot_state()?;
        if state.fenced || !state.conn.is_open() {
            return None;
        }
        let turn_id = state.active_turn.clone()?;
        let request_id = state.turns.iter().find_map(|(key, record)| {
            (record.attempt.accepted_turn() == Some(&turn_id)).then(|| key.clone())
        });
        Some(ActiveInterruptTarget::VendorTurnId {
            turn_id,
            request_id,
        })
    }

    fn observe_activity(
        &self,
        binding: &AdapterIdentityBinding,
        _timeout: Duration,
    ) -> Result<InteractiveActivitySnapshot, VendorAdapterError> {
        if binding != &self.binding {
            return Err(config_error(
                "observer does not name the exact interactive session",
            ));
        }
        let Some(mut state) = self.snapshot_state() else {
            return Ok(InteractiveActivitySnapshot {
                readiness: AdapterReadiness::Unknown,
                active_work: None,
            });
        };
        self.apply_pending_display_invalidation(&mut state);
        Ok(state.display_activity())
    }

    fn config(&self) -> InteractiveSessionConfig {
        InteractiveSessionConfig {
            model: None,
            thought_level: None,
            mode: None,
            tier_name: None,
        }
    }

    fn set_model(
        &self,
        _: &str,
        _: Duration,
    ) -> Result<InteractiveSessionConfig, VendorAdapterError> {
        Err(unsupported("set_model"))
    }

    fn set_thought_level(
        &self,
        _: &str,
        _: Duration,
    ) -> Result<InteractiveSessionConfig, VendorAdapterError> {
        Err(unsupported("set_thought_level"))
    }

    fn set_mode(
        &self,
        _: &str,
        _: bool,
        _: Duration,
    ) -> Result<InteractiveSessionConfig, VendorAdapterError> {
        Err(unsupported("set_mode"))
    }

    fn pending_permissions(&self) -> Vec<InteractivePendingPermission> {
        let Some(state) = self.snapshot_state() else {
            return Vec::new();
        };
        state.pending_permissions()
    }

    fn usage_snapshot(&self) -> Option<InteractiveUsageSnapshot> {
        let state = self.snapshot_state()?;
        if state.fenced || !state.conn.is_open() {
            return None;
        }
        state.usage.clone()
    }

    fn transcript_snapshot(&self) -> InteractiveTranscriptSnapshot {
        let Some(state) = self.snapshot_state() else {
            return InteractiveTranscriptSnapshot::unavailable("unstable_or_unreadable")
                .with_binding(self.binding.clone());
        };
        if state.fenced {
            let reason = if state.explicitly_closed {
                "source_not_available"
            } else {
                "protocol_integrity_fenced"
            };
            return InteractiveTranscriptSnapshot::unavailable(reason)
                .with_binding(self.binding.clone());
        }
        state.transcript.snapshot().into()
    }

    fn operation_support(&self) -> InteractiveOperationSupport {
        operation_support()
    }

    fn close_session(&self, timeout: Duration) -> Result<(), VendorAdapterError> {
        let deadline = deadline(timeout, CONTROL_LIMIT);
        #[cfg(target_os = "linux")]
        if let Some(worker) = &self.supervised {
            // Terminate the exact worker even when an operation has the connection locked.
            let stopped = worker.stop(deadline);
            fence(Ordering::SeqCst);
            let state = match self.state.try_lock() {
                Ok(state) => Ok(Ok(state)),
                Err(TryLockError::Poisoned(error)) => Ok(Err(error)),
                Err(TryLockError::WouldBlock) => self.lock_state(deadline),
            };
            if let Ok(state) = state {
                let mut state = state.unwrap_or_else(std::sync::PoisonError::into_inner);
                self.close_locked(&mut state, Instant::now());
                return stopped;
            }
            return stopped.and(Err(protocol_error("the app-server connection is closing")));
        }
        let mut state = self.lock(deadline)?;
        self.close_locked(&mut state, write_deadline(deadline));
        Ok(())
    }
}
