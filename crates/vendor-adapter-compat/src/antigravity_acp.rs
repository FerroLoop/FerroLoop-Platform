//! Antigravity ACP implementation of the vendor-neutral interactive session driver and factory
//! contracts ([`InteractiveSessionDriver`] / [`InteractiveSessionFactory`]).

use std::sync::Arc;
use std::time::Duration;

use ferrohost_antigravity_acp_client::{AcpLaunchConfig, AcpResumeMode, AcpSession, VENDOR_ID};
use ferrohost_antigravity_acp_protocol::{
    AcpConfigAxis, AcpLaunchPosture, AcpOperationStatus, AcpOperationSupport, AcpSessionConfig,
};
use fl_core::permissions::Posture;
use fl_core::vendor_adapter::{
    ActiveInterruptTarget, Adapter, AdapterIdentityBinding, AdapterReadiness,
    InteractiveActivitySnapshot, InteractiveConfigAxis, InteractiveConfigOption,
    InteractiveLaunchRequest, InteractiveOperationCapability, InteractiveOperationSupport,
    InteractivePendingPermission, InteractiveResumeMode, InteractiveResumeRequest,
    InteractiveSessionConfig, InteractiveSessionDriver, InteractiveSessionFactory,
    InteractiveTranscriptSnapshot, InteractiveUsageSnapshot, PermissionRespondResult,
    PermissionResponder, PermissionResponse, SessionObserver, TurnDelivery, TurnDeliveryOutcome,
    TurnInterrupt, TurnReconciliation, TurnRequest, VendorAdapterError,
};

/// Map a FerroLoop permission [`Posture`] to an [`AcpLaunchPosture`] with ZERO silent privilege
/// escalation.
///
/// Crucially, [`Posture::Auto`] maps to [`AcpLaunchPosture::Default`] so ACP never silently
/// escalates `Auto` to `AcceptEdits` or `Bypass`.
pub(crate) fn map_posture_to_acp(posture: Posture) -> AcpLaunchPosture {
    match posture {
        Posture::Plan => AcpLaunchPosture::Plan,
        Posture::Ask => AcpLaunchPosture::Default,
        Posture::Auto => AcpLaunchPosture::Default,
        Posture::AcceptEdits => AcpLaunchPosture::AcceptEdits,
        Posture::Bypass => AcpLaunchPosture::Bypass,
    }
}

fn map_resume_mode(mode: InteractiveResumeMode) -> AcpResumeMode {
    match mode {
        InteractiveResumeMode::Resume => AcpResumeMode::Resume,
        InteractiveResumeMode::Load => AcpResumeMode::Load,
    }
}

fn map_operation_status(status: AcpOperationStatus) -> InteractiveOperationCapability {
    match status {
        AcpOperationStatus::Supported => InteractiveOperationCapability::Supported,
        AcpOperationStatus::Unsupported => InteractiveOperationCapability::Unsupported,
        AcpOperationStatus::Unproven => InteractiveOperationCapability::Unproven,
    }
}

fn map_operation_support(support: &AcpOperationSupport) -> InteractiveOperationSupport {
    InteractiveOperationSupport {
        approvals: map_operation_status(support.approvals),
        interrupt: map_operation_status(support.interrupt),
        reset: map_operation_status(support.reset),
        compact: map_operation_status(support.compact),
        thread_identity: map_operation_status(support.thread_identity),
        usage: map_operation_status(support.usage),
    }
}

fn map_config_axis(axis: &AcpConfigAxis, default_name: &str) -> InteractiveConfigAxis {
    InteractiveConfigAxis {
        id: axis.id.clone(),
        name: default_name.to_owned(),
        current_value: axis.current_value.clone(),
        options: axis
            .options
            .iter()
            .map(|opt| InteractiveConfigOption {
                value: opt.value.clone(),
                name: opt.name.clone(),
                description: opt.description.clone(),
            })
            .collect(),
    }
}

fn map_session_config(config: &AcpSessionConfig) -> InteractiveSessionConfig {
    InteractiveSessionConfig {
        model: config.model.as_ref().map(|a| map_config_axis(a, "Model")),
        thought_level: config
            .thought_level
            .as_ref()
            .map(|a| map_config_axis(a, "Thought Level")),
        mode: config.mode.as_ref().map(|a| map_config_axis(a, "Mode")),
        tier_name: config.tier.as_ref().map(|t| t.name.clone()),
    }
}

pub(crate) fn launch_config_from_launch_request(
    request: &InteractiveLaunchRequest,
) -> AcpLaunchConfig {
    let mut cfg = AcpLaunchConfig::new(request.cwd.clone());
    if let Some(binary) = &request.binary_override {
        cfg.binary = binary.clone();
    }
    cfg.posture = map_posture_to_acp(request.posture);
    cfg.sandbox = request.sandbox;
    cfg.system_prompt_append = request.system_prompt_append.clone();
    cfg.extra_env = request.extra_env.clone();
    cfg
}

pub(crate) fn launch_config_from_resume_request(
    request: &InteractiveResumeRequest,
) -> AcpLaunchConfig {
    let mut cfg = AcpLaunchConfig::new(request.cwd.clone());
    if let Some(binary) = &request.binary_override {
        cfg.binary = binary.clone();
    }
    cfg.posture = map_posture_to_acp(request.posture);
    cfg.sandbox = request.sandbox;
    cfg.extra_env = request.extra_env.clone();
    cfg
}

/// Neutral [`InteractiveSessionDriver`] wrapper over a live supervised Antigravity [`AcpSession`].
#[derive(Debug)]
pub struct AntigravityAcpSessionDriver {
    session: Arc<AcpSession>,
}

impl AntigravityAcpSessionDriver {
    pub fn new(session: Arc<AcpSession>) -> Self {
        Self { session }
    }

    pub fn session(&self) -> &Arc<AcpSession> {
        &self.session
    }
}

impl Adapter for AntigravityAcpSessionDriver {
    fn vendor_id(&self) -> &'static str {
        self.session.vendor_id()
    }
}

impl SessionObserver for AntigravityAcpSessionDriver {
    fn observe(
        &self,
        binding: &AdapterIdentityBinding,
        timeout: Duration,
    ) -> Result<AdapterReadiness, VendorAdapterError> {
        self.session.observe(binding, timeout)
    }
}

impl TurnDelivery for AntigravityAcpSessionDriver {
    fn deliver(
        &self,
        request: TurnRequest<'_>,
        text: &str,
        timeout: Duration,
    ) -> TurnDeliveryOutcome {
        self.session.deliver(request, text, timeout)
    }
}

impl TurnReconciliation for AntigravityAcpSessionDriver {
    fn reconcile(&self, request: TurnRequest<'_>, timeout: Duration) -> TurnDeliveryOutcome {
        self.session.reconcile(request, timeout)
    }
}

impl TurnInterrupt for AntigravityAcpSessionDriver {
    fn interrupt(
        &self,
        binding: &AdapterIdentityBinding,
        turn_id: &str,
        timeout: Duration,
    ) -> TurnDeliveryOutcome {
        self.session.interrupt(binding, turn_id, timeout)
    }

    fn interrupt_target(
        &self,
        binding: &AdapterIdentityBinding,
        target: &ActiveInterruptTarget,
        timeout: Duration,
    ) -> TurnDeliveryOutcome {
        self.session.interrupt_target(binding, target, timeout)
    }
}

impl PermissionResponder for AntigravityAcpSessionDriver {
    fn respond(&self, response: PermissionResponse, timeout: Duration) -> TurnDeliveryOutcome {
        self.session.respond(response, timeout)
    }

    fn respond_with_disposition(
        &self,
        response: PermissionResponse,
        timeout: Duration,
    ) -> PermissionRespondResult {
        self.session.respond_with_disposition(response, timeout)
    }
}

impl InteractiveSessionDriver for AntigravityAcpSessionDriver {
    fn binding(&self) -> AdapterIdentityBinding {
        self.session.binding().clone()
    }

    fn vendor_session_id(&self) -> String {
        self.session.session_id().as_str().to_owned()
    }

    fn active_turn_id(&self) -> Option<String> {
        self.session.active_turn_id()
    }

    fn active_interrupt_target(&self) -> Option<ActiveInterruptTarget> {
        self.session.active_interrupt_target()
    }

    fn config(&self) -> InteractiveSessionConfig {
        map_session_config(&self.session.config())
    }

    fn set_model(
        &self,
        model: &str,
        timeout: Duration,
    ) -> Result<InteractiveSessionConfig, VendorAdapterError> {
        self.session
            .set_model(model, timeout)
            .map(|cfg| map_session_config(&cfg))
            .map_err(VendorAdapterError::from)
    }

    fn set_thought_level(
        &self,
        level: &str,
        timeout: Duration,
    ) -> Result<InteractiveSessionConfig, VendorAdapterError> {
        self.session
            .set_thought_level(level, timeout)
            .map(|cfg| map_session_config(&cfg))
            .map_err(VendorAdapterError::from)
    }

    fn set_mode(
        &self,
        mode: &str,
        allow_escalation: bool,
        timeout: Duration,
    ) -> Result<InteractiveSessionConfig, VendorAdapterError> {
        self.session
            .set_mode(mode, allow_escalation, timeout)
            .map(|cfg| map_session_config(&cfg))
            .map_err(VendorAdapterError::from)
    }

    fn pending_permissions(&self) -> Vec<InteractivePendingPermission> {
        self.session.pending_interactive_permissions()
    }

    fn usage_snapshot(&self) -> Option<InteractiveUsageSnapshot> {
        self.session.usage_snapshot()
    }

    fn transcript_snapshot(&self) -> InteractiveTranscriptSnapshot {
        self.session.transcript_snapshot()
    }

    fn operation_support(&self) -> InteractiveOperationSupport {
        map_operation_support(self.session.operation_support())
    }

    fn observe_activity(
        &self,
        binding: &AdapterIdentityBinding,
        timeout: Duration,
    ) -> Result<InteractiveActivitySnapshot, VendorAdapterError> {
        self.session.observe_activity(binding, timeout)
    }

    fn close_session(&self, timeout: Duration) -> Result<(), VendorAdapterError> {
        self.session
            .close_session(timeout)
            .map_err(VendorAdapterError::from)
    }
}

/// [`InteractiveSessionFactory`] launching or resuming supervised Antigravity ACP sessions.
#[derive(Debug, Default, Clone, Copy)]
pub struct AntigravityInteractiveSessionFactory;

impl AntigravityInteractiveSessionFactory {
    pub fn new() -> Self {
        Self
    }
}

impl Adapter for AntigravityInteractiveSessionFactory {
    fn vendor_id(&self) -> &'static str {
        VENDOR_ID
    }
}

impl InteractiveSessionFactory for AntigravityInteractiveSessionFactory {
    fn launch(
        &self,
        request: &InteractiveLaunchRequest,
        timeout: Duration,
    ) -> Result<Arc<dyn InteractiveSessionDriver>, VendorAdapterError> {
        let config = launch_config_from_launch_request(request);
        let session = AcpSession::launch(config, request.binding.clone(), timeout)?;
        Ok(Arc::new(AntigravityAcpSessionDriver::new(Arc::new(
            session,
        ))))
    }

    fn resume(
        &self,
        request: &InteractiveResumeRequest,
        timeout: Duration,
    ) -> Result<Arc<dyn InteractiveSessionDriver>, VendorAdapterError> {
        let config = launch_config_from_resume_request(request);
        let session = AcpSession::resume(
            config,
            &request.request,
            map_resume_mode(request.mode),
            timeout,
        )?;
        Ok(Arc::new(AntigravityAcpSessionDriver::new(Arc::new(
            session,
        ))))
    }

    fn operation_support(&self) -> InteractiveOperationSupport {
        InteractiveOperationSupport {
            approvals: InteractiveOperationCapability::Supported,
            interrupt: InteractiveOperationCapability::Supported,
            reset: InteractiveOperationCapability::Unsupported,
            compact: InteractiveOperationCapability::Unsupported,
            thread_identity: InteractiveOperationCapability::Supported,
            usage: InteractiveOperationCapability::Unproven,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;
    use std::io::{self, BufRead, BufReader, Read, Write};
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Condvar, Mutex};
    use std::thread;
    use std::time::{Duration, Instant};

    use ferrohost_antigravity_acp_client::{
        AcpProcessControl, AcpReadWaiter, AcpTransport, NonBlockingAcpReader, TryReadStatus,
    };
    use fl_core::vendor_adapter::{
        AttachOrResumeRequest, InteractiveSessionProtocol, PendingPermission, PermissionDecision,
        PermissionWriteDisposition, TurnRequest,
    };
    use serde_json::{Value, json};

    use super::*;
    use crate::default_interactive_session_registry;

    const TEST_SESSION_ID: &str = "550e8400-e29b-41d4-a716-446655440000";

    fn test_abs_path(leaf: &str) -> PathBuf {
        #[cfg(windows)]
        {
            PathBuf::from(r"C:\work").join(leaf)
        }
        #[cfg(not(windows))]
        {
            PathBuf::from("/").join(leaf)
        }
    }

    #[derive(Default)]
    struct PipeState {
        buf: VecDeque<u8>,
        closed: bool,
        wake_pending: bool,
    }

    #[derive(Clone, Default)]
    struct MemPipe {
        inner: Arc<(Mutex<PipeState>, Condvar)>,
    }

    struct MemReader(MemPipe);
    struct MemWriter {
        pipe: MemPipe,
        pending: Vec<u8>,
    }

    fn mem_pipe() -> (MemReader, MemWriter) {
        let pipe = MemPipe::default();
        (
            MemReader(pipe.clone()),
            MemWriter {
                pipe,
                pending: Vec::new(),
            },
        )
    }

    fn mem_pipe_with_waiter() -> (MemReader, Arc<MemPipe>, MemWriter) {
        let pipe = MemPipe::default();
        (
            MemReader(pipe.clone()),
            Arc::new(pipe.clone()),
            MemWriter {
                pipe,
                pending: Vec::new(),
            },
        )
    }

    impl NonBlockingAcpReader for MemReader {
        fn try_read(&mut self, out: &mut [u8]) -> io::Result<TryReadStatus> {
            if out.is_empty() {
                return Ok(TryReadStatus::Bytes(0));
            }
            let (lock, _) = &*self.0.inner;
            let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
            if !guard.buf.is_empty() {
                let n = out.len().min(guard.buf.len());
                for slot in &mut out[..n] {
                    *slot = guard.buf.pop_front().unwrap();
                }
                return Ok(TryReadStatus::Bytes(n));
            }
            if guard.closed {
                Ok(TryReadStatus::Eof)
            } else {
                Ok(TryReadStatus::WouldBlock)
            }
        }

        fn is_readable_nonblocking(&self) -> io::Result<bool> {
            let (lock, _) = &*self.0.inner;
            let guard = lock.lock().unwrap_or_else(|e| e.into_inner());
            Ok(!guard.buf.is_empty() || guard.closed)
        }
    }

    impl AcpReadWaiter for MemPipe {
        fn wait_readable(&self) -> io::Result<()> {
            let (lock, cvar) = &*self.inner;
            let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
            while guard.buf.is_empty() && !guard.closed && !guard.wake_pending {
                guard = cvar.wait(guard).unwrap_or_else(|e| e.into_inner());
            }
            guard.wake_pending = false;
            Ok(())
        }

        fn wake(&self) {
            let (lock, cvar) = &*self.inner;
            let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
            guard.wake_pending = true;
            cvar.notify_all();
        }
    }

    impl Read for MemReader {
        fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
            let (lock, cvar) = &*self.0.inner;
            let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
            while guard.buf.is_empty() && !guard.closed {
                guard = cvar.wait(guard).unwrap_or_else(|e| e.into_inner());
            }
            let mut n = 0;
            while n < out.len() {
                let Some(byte) = guard.buf.pop_front() else {
                    break;
                };
                out[n] = byte;
                n += 1;
            }
            Ok(n)
        }
    }

    impl Write for MemWriter {
        fn write(&mut self, data: &[u8]) -> io::Result<usize> {
            let (lock, _) = &*self.pipe.inner;
            let guard = lock.lock().unwrap_or_else(|e| e.into_inner());
            if guard.closed {
                return Err(io::Error::new(io::ErrorKind::BrokenPipe, "pipe closed"));
            }
            drop(guard);
            self.pending.extend_from_slice(data);
            Ok(data.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            let (lock, cvar) = &*self.pipe.inner;
            let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
            if guard.closed {
                return Err(io::Error::new(io::ErrorKind::BrokenPipe, "pipe closed"));
            }
            if !self.pending.is_empty() {
                guard.buf.extend(self.pending.drain(..));
                cvar.notify_all();
            }
            Ok(())
        }
    }

    impl Drop for MemWriter {
        fn drop(&mut self) {
            let (lock, cvar) = &*self.pipe.inner;
            let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
            guard.closed = true;
            cvar.notify_all();
        }
    }

    #[derive(Debug)]
    struct MockControl {
        alive: AtomicBool,
    }

    impl MockControl {
        fn new() -> Self {
            Self {
                alive: AtomicBool::new(true),
            }
        }
    }

    impl AcpProcessControl for MockControl {
        fn is_alive(&self) -> bool {
            self.alive.load(Ordering::Acquire)
        }

        fn shutdown(&self, _grace: Duration) {
            self.alive.store(false, Ordering::Release);
        }
    }

    fn send_json(writer: &mut MemWriter, value: &Value) {
        writeln!(writer, "{value}").unwrap();
        writer.flush().unwrap();
    }

    fn read_json(reader: &mut BufReader<MemReader>) -> Option<Value> {
        let mut line = String::new();
        let n = reader.read_line(&mut line).ok()?;
        if n == 0 {
            return None;
        }
        Some(serde_json::from_str(line.trim()).unwrap())
    }

    fn sample_config_options(model: &str, thought_level: &str, mode: &str) -> Value {
        json!([
            {
                "id": "model",
                "name": "Model",
                "category": "model",
                "type": "select",
                "currentValue": model,
                "options": [
                    { "value": "gemini-4-carbon", "name": "Gemini 4 Carbon" },
                    { "value": "gemini-4-neon", "name": "Gemini 4 Neon" }
                ]
            },
            {
                "id": "thought_level",
                "name": "Thought Level",
                "category": "thought_level",
                "type": "select",
                "currentValue": thought_level,
                "options": [
                    { "value": "low", "name": "Low" },
                    { "value": "medium", "name": "Medium" },
                    { "value": "high", "name": "High" }
                ]
            },
            {
                "id": "mode",
                "name": "Mode",
                "category": "mode",
                "type": "select",
                "currentValue": mode,
                "options": [
                    { "value": "plan", "name": "Plan" },
                    { "value": "default", "name": "Default" },
                    { "value": "accept-edits", "name": "Accept Edits" },
                    { "value": "auto", "name": "Auto" }
                ]
            }
        ])
    }

    fn sample_initialize_result(turn_usage: bool) -> Value {
        json!({
            "protocolVersion": 1,
            "agentInfo": {
                "name": "Antigravity ACP Server",
                "version": "1.6.5"
            },
            "agentCapabilities": {
                "loadSession": true,
                "sessionCapabilities": {
                    "list": {},
                    "load": {},
                    "resume": {},
                    "close": {}
                },
                "_meta": {
                    "antigravity": {
                        "tier": true,
                        "systemPrompt": { "append": true },
                        "turnUsage": turn_usage
                    }
                }
            },
            "authMethods": []
        })
    }

    #[test]
    fn posture_mapping_never_silently_escalates() {
        assert_eq!(map_posture_to_acp(Posture::Plan), AcpLaunchPosture::Plan);
        assert_eq!(map_posture_to_acp(Posture::Ask), AcpLaunchPosture::Default);
        assert_eq!(map_posture_to_acp(Posture::Auto), AcpLaunchPosture::Default);
        assert_eq!(
            map_posture_to_acp(Posture::AcceptEdits),
            AcpLaunchPosture::AcceptEdits
        );
        assert_eq!(
            map_posture_to_acp(Posture::Bypass),
            AcpLaunchPosture::Bypass
        );

        let launch_auto = InteractiveLaunchRequest {
            binding: AdapterIdentityBinding::new("test:ferris", 1, "Ferris.test", None),
            cwd: test_abs_path("workspace"),
            posture: Posture::Auto,
            sandbox: false,
            binary_override: None,
            system_prompt_append: None,
            extra_env: Vec::new(),
        };
        let cfg = launch_config_from_launch_request(&launch_auto);
        let args = cfg.render_cli_args().unwrap();
        assert_eq!(cfg.posture, AcpLaunchPosture::Default);
        assert!(
            !args.iter().any(|a| a == "--dangerously-skip-permissions"),
            "Posture::Auto must never pass --dangerously-skip-permissions: {args:?}"
        );

        let launch_bypass = InteractiveLaunchRequest {
            posture: Posture::Bypass,
            sandbox: true,
            ..launch_auto.clone()
        };
        let bypass_cfg = launch_config_from_launch_request(&launch_bypass);
        let bypass_args = bypass_cfg.render_cli_args().unwrap();
        assert_eq!(bypass_cfg.posture, AcpLaunchPosture::Bypass);
        assert!(bypass_args.iter().any(|a| a == "--sandbox"));
        assert!(
            bypass_args
                .iter()
                .any(|a| a == "--dangerously-skip-permissions")
        );

        let custom_binary = test_abs_path("opt/bin/agy");
        let resume_plan = InteractiveResumeRequest {
            request: AttachOrResumeRequest::new(
                AdapterIdentityBinding::new("test:ferris", 1, "Ferris.test", None)
                    .with_vendor_session_id(TEST_SESSION_ID),
                TEST_SESSION_ID,
            ),
            cwd: test_abs_path("workspace"),
            posture: Posture::Plan,
            sandbox: false,
            binary_override: Some(custom_binary.clone()),
            extra_env: Vec::new(),
            mode: InteractiveResumeMode::Load,
        };
        let resume_cfg = launch_config_from_resume_request(&resume_plan);
        assert_eq!(resume_cfg.posture, AcpLaunchPosture::Plan);
        assert_eq!(resume_cfg.binary, custom_binary);
        assert_eq!(map_resume_mode(resume_plan.mode), AcpResumeMode::Load);
        assert_eq!(
            map_resume_mode(InteractiveResumeMode::Resume),
            AcpResumeMode::Resume
        );
    }

    #[test]
    fn resume_request_propagates_extra_env_to_launch_config() {
        let extra_env = vec![
            (
                "HOME".into(),
                test_abs_path("isolated/home").display().to_string(),
            ),
            (
                "XDG_CONFIG_HOME".into(),
                test_abs_path("isolated/xdg").display().to_string(),
            ),
            ("HTTPS_PROXY".into(), "http://127.0.0.1:8080".into()),
        ];
        let resume = InteractiveResumeRequest {
            request: AttachOrResumeRequest::new(
                AdapterIdentityBinding::new("test:ferris", 1, "Ferris.test", None)
                    .with_vendor_session_id(TEST_SESSION_ID),
                TEST_SESSION_ID,
            ),
            cwd: test_abs_path("workspace"),
            posture: Posture::Auto,
            sandbox: true,
            binary_override: None,
            extra_env: extra_env.clone(),
            mode: InteractiveResumeMode::Resume,
        };

        let cfg = launch_config_from_resume_request(&resume);
        assert_eq!(cfg.extra_env, extra_env);
        assert!(cfg.sandbox);
        assert_eq!(cfg.posture, AcpLaunchPosture::Default);
        let args = cfg.render_cli_args().unwrap();
        assert!(args.iter().any(|a| a == "--sandbox"));
    }

    #[test]
    fn default_interactive_session_registry_registers_antigravity_with_unsupported_reset_compact() {
        let registry = default_interactive_session_registry();
        assert_eq!(registry.vendors(), vec!["antigravity"]);

        let factory = registry
            .lookup("ANTIGRAVITY", InteractiveSessionProtocol::AcpV1Stdio)
            .expect("antigravity interactive session factory");
        assert_eq!(factory.vendor_id(), "antigravity");
        assert!(
            registry
                .lookup("antigravity", InteractiveSessionProtocol::CodexAppServer)
                .is_none()
        );
        assert!(
            registry
                .lookup("codex", InteractiveSessionProtocol::AcpV1Stdio)
                .is_none()
        );
        assert!(
            registry
                .lookup("codex", InteractiveSessionProtocol::CodexAppServer)
                .is_none()
        );

        let support = factory.operation_support();
        assert_eq!(support.approvals, InteractiveOperationCapability::Supported);
        assert_eq!(support.interrupt, InteractiveOperationCapability::Supported);
        assert_eq!(support.reset, InteractiveOperationCapability::Unsupported);
        assert_eq!(support.compact, InteractiveOperationCapability::Unsupported);
        assert_eq!(
            support.thread_identity,
            InteractiveOperationCapability::Supported
        );
        assert_eq!(support.usage, InteractiveOperationCapability::Unproven);
    }

    #[test]
    fn driver_delegates_config_usage_permissions_delivery_interrupt_reconcile_and_close() {
        let (c2s_reader, c2s_writer) = mem_pipe();
        let (s2c_reader, s2c_waiter, mut s2c_writer) = mem_pipe_with_waiter();
        let control = Arc::new(MockControl::new());

        let server_thread = thread::spawn(move || {
            let mut reader = BufReader::new(c2s_reader);

            let init_req = read_json(&mut reader).expect("initialize");
            assert_eq!(init_req["method"], "initialize");
            send_json(
                &mut s2c_writer,
                &json!({
                    "jsonrpc": "2.0",
                    "id": init_req["id"],
                    "result": sample_initialize_result(true)
                }),
            );

            let new_req = read_json(&mut reader).expect("session/new");
            assert_eq!(new_req["method"], "session/new");
            send_json(
                &mut s2c_writer,
                &json!({
                    "jsonrpc": "2.0",
                    "id": new_req["id"],
                    "result": {
                        "sessionId": TEST_SESSION_ID,
                        "configOptions": sample_config_options("gemini-4-carbon", "medium", "default"),
                        "_meta": {
                            "antigravity": {
                                "tier": { "id": "ultra", "name": "Google AI Ultra" }
                            }
                        }
                    }
                }),
            );

            // set_model -> gemini-4-neon
            let model_req = read_json(&mut reader).expect("set model");
            assert_eq!(model_req["method"], "session/set_config_option");
            assert_eq!(model_req["params"]["configId"], "model");
            assert_eq!(model_req["params"]["value"], "gemini-4-neon");
            send_json(
                &mut s2c_writer,
                &json!({
                    "jsonrpc": "2.0",
                    "id": model_req["id"],
                    "result": {
                        "configOptions": sample_config_options("gemini-4-neon", "medium", "default")
                    }
                }),
            );

            // set_thought_level -> high
            let thought_req = read_json(&mut reader).expect("set thought_level");
            assert_eq!(thought_req["method"], "session/set_config_option");
            assert_eq!(thought_req["params"]["configId"], "thought_level");
            assert_eq!(thought_req["params"]["value"], "high");
            send_json(
                &mut s2c_writer,
                &json!({
                    "jsonrpc": "2.0",
                    "id": thought_req["id"],
                    "result": {
                        "configOptions": sample_config_options("gemini-4-neon", "high", "default")
                    }
                }),
            );

            // set_mode -> plan (de-escalation allowed)
            let mode_req = read_json(&mut reader).expect("set mode");
            assert_eq!(mode_req["method"], "session/set_mode");
            assert_eq!(mode_req["params"]["modeId"], "plan");
            send_json(
                &mut s2c_writer,
                &json!({
                    "jsonrpc": "2.0",
                    "id": mode_req["id"],
                    "result": {
                        "configOptions": sample_config_options("gemini-4-neon", "high", "plan")
                    }
                }),
            );

            // Turn 1: emits message chunk, permission request, usage_update, then completes.
            let prompt1 = read_json(&mut reader).expect("prompt 1");
            assert_eq!(prompt1["method"], "session/prompt");
            send_json(
                &mut s2c_writer,
                &json!({
                    "jsonrpc": "2.0",
                    "method": "session/update",
                    "params": {
                        "sessionId": TEST_SESSION_ID,
                        "update": {
                            "sessionUpdate": "agent_message_chunk",
                            "messageId": "msg-turn-1",
                            "content": { "type": "text", "text": "Checking..." }
                        }
                    }
                }),
            );
            send_json(
                &mut s2c_writer,
                &json!({
                    "jsonrpc": "2.0",
                    "id": 900,
                    "method": "session/request_permission",
                    "params": {
                        "sessionId": TEST_SESSION_ID,
                        "toolCall": {
                            "toolCallId": "tc-1",
                            "title": "Run tests",
                            "kind": "execute",
                            "status": "pending"
                        },
                        "options": [
                            { "optionId": "allow-once", "name": "Allow once", "kind": "allow_once" },
                            { "optionId": "deny-once", "name": "Reject once", "kind": "reject_once" }
                        ]
                    }
                }),
            );

            let perm_reply = read_json(&mut reader).expect("permission reply");
            assert_eq!(perm_reply["id"], 900);
            assert_eq!(perm_reply["result"]["outcome"]["optionId"], "allow-once");

            send_json(
                &mut s2c_writer,
                &json!({
                    "jsonrpc": "2.0",
                    "method": "session/update",
                    "params": {
                        "sessionId": TEST_SESSION_ID,
                        "update": {
                            "sessionUpdate": "tool_call_update",
                            "toolCallId": "tc-1",
                            "status": "completed"
                        }
                    }
                }),
            );
            send_json(
                &mut s2c_writer,
                &json!({
                    "jsonrpc": "2.0",
                    "method": "session/update",
                    "params": {
                        "sessionId": TEST_SESSION_ID,
                        "update": {
                            "sessionUpdate": "usage_update",
                            "used": 4200,
                            "size": 1000000
                        }
                    }
                }),
            );
            send_json(
                &mut s2c_writer,
                &json!({
                    "jsonrpc": "2.0",
                    "id": prompt1["id"],
                    "result": {
                        "stopReason": "end_turn",
                        "usage": {
                            "inputTokens": 3000,
                            "outputTokens": 1200,
                            "cachedReadTokens": 500,
                            "cachedWriteTokens": 125,
                            "thoughtTokens": 250,
                            "totalTokens": 4200
                        }
                    }
                }),
            );

            // Turn 2: interrupted via driver.interrupt(...)
            let prompt2 = read_json(&mut reader).expect("prompt 2");
            assert_eq!(prompt2["method"], "session/prompt");
            send_json(
                &mut s2c_writer,
                &json!({
                    "jsonrpc": "2.0",
                    "method": "session/update",
                    "params": {
                        "sessionId": TEST_SESSION_ID,
                        "update": {
                            "sessionUpdate": "agent_message_chunk",
                            "messageId": "msg-turn-2",
                            "content": { "type": "text", "text": "Working..." }
                        }
                    }
                }),
            );
            let cancel_note = read_json(&mut reader).expect("session/cancel");
            assert_eq!(cancel_note["method"], "session/cancel");
            send_json(
                &mut s2c_writer,
                &json!({
                    "jsonrpc": "2.0",
                    "id": prompt2["id"],
                    "result": {
                        "stopReason": "cancelled"
                    }
                }),
            );

            // close_session
            let close_req = read_json(&mut reader).expect("session/close");
            assert_eq!(close_req["method"], "session/close");
            send_json(
                &mut s2c_writer,
                &json!({
                    "jsonrpc": "2.0",
                    "id": close_req["id"],
                    "result": {}
                }),
            );
        });

        let transport = AcpTransport::new_nonblocking(
            Box::new(s2c_reader),
            s2c_waiter,
            Box::new(c2s_writer),
            control,
        );
        assert!(transport.is_nonblocking());
        let seed = AdapterIdentityBinding::new("test:ferris", 7, "Ferris.test", Some((42, 99)));
        let session = AcpSession::launch_with_transport(
            AcpLaunchConfig::new(test_abs_path("workspace")),
            seed.clone(),
            transport,
            None,
            Duration::from_secs(5),
        )
        .unwrap();
        let driver: Arc<dyn InteractiveSessionDriver> =
            Arc::new(AntigravityAcpSessionDriver::new(Arc::new(session)));

        assert_eq!(driver.vendor_id(), "antigravity");
        assert_eq!(driver.vendor_session_id(), TEST_SESSION_ID);
        let bound = driver.binding();
        assert_eq!(bound, seed.with_vendor_session_id(TEST_SESSION_ID));
        assert_eq!(driver.active_turn_id(), None);
        assert_eq!(driver.usage_snapshot(), None);
        assert!(driver.pending_permissions().is_empty());

        assert_eq!(
            driver.observe(&bound, Duration::from_secs(1)).unwrap(),
            AdapterReadiness::ReadyIdle
        );
        assert_eq!(
            driver
                .observe_activity(&bound, Duration::from_secs(1))
                .unwrap(),
            InteractiveActivitySnapshot {
                readiness: AdapterReadiness::ReadyIdle,
                active_work: Some(false),
            }
        );

        let support = driver.operation_support();
        assert_eq!(support.approvals, InteractiveOperationCapability::Supported);
        assert_eq!(support.interrupt, InteractiveOperationCapability::Supported);
        assert_eq!(support.reset, InteractiveOperationCapability::Unsupported);
        assert_eq!(support.compact, InteractiveOperationCapability::Unsupported);
        assert_eq!(
            support.thread_identity,
            InteractiveOperationCapability::Supported
        );
        assert_eq!(support.usage, InteractiveOperationCapability::Supported);

        let cfg = driver.config();
        assert_eq!(cfg.tier_name.as_deref(), Some("Google AI Ultra"));
        assert_eq!(
            cfg.model.as_ref().map(|a| a.current_value.as_str()),
            Some("gemini-4-carbon")
        );

        let cfg = driver
            .set_model("gemini-4-neon", Duration::from_secs(2))
            .unwrap();
        assert_eq!(
            cfg.model.as_ref().map(|a| a.current_value.as_str()),
            Some("gemini-4-neon")
        );

        let cfg = driver
            .set_thought_level("high", Duration::from_secs(2))
            .unwrap();
        assert_eq!(
            cfg.thought_level.as_ref().map(|a| a.current_value.as_str()),
            Some("high")
        );

        // Escalation from `default` -> `auto` without `allow_escalation` is refused pre-write.
        assert!(matches!(
            driver.set_mode("auto", false, Duration::from_secs(2)),
            Err(VendorAdapterError::PermissionRefused { .. })
        ));

        let cfg = driver
            .set_mode("plan", false, Duration::from_secs(2))
            .unwrap();
        assert_eq!(
            cfg.mode.as_ref().map(|a| a.current_value.as_str()),
            Some("plan")
        );

        // Turn 1: deliver on worker thread while answering permission via driver trait.
        let driver_t1 = Arc::clone(&driver);
        let bound_t1 = bound.clone();
        let deliver_thread = thread::spawn(move || {
            let req = TurnRequest::new(&bound_t1, "req-1").unwrap();
            driver_t1.deliver(req, "run tests", Duration::from_secs(5))
        });

        // Wait until the permission appears in `driver.pending_permissions()`.
        let perm_deadline = Instant::now() + Duration::from_secs(5);
        let pending = loop {
            let list = driver.pending_permissions();
            if let Some(first) = list.into_iter().next() {
                break first;
            }
            assert!(
                Instant::now() < perm_deadline,
                "timed out after 5s waiting for pending permission in driver.pending_permissions()"
            );
            thread::sleep(Duration::from_millis(5));
        };
        assert_eq!(pending.tool_call_id, "tc-1");
        assert_eq!(pending.tool_name.as_deref(), Some("execute"));
        assert_eq!(pending.title.as_deref(), Some("Run tests"));
        assert!(pending.allow_once_available);
        assert!(pending.deny_available);
        assert_eq!(driver.active_turn_id().as_deref(), Some("msg-turn-1"));

        let mut gate = PendingPermission::new(pending.request.clone()).unwrap();
        let response = gate
            .decide(&pending.request, PermissionDecision::AllowOnce)
            .unwrap();
        assert!(
            driver
                .respond(response, Duration::from_secs(2))
                .is_accepted()
        );

        let outcome1 = deliver_thread.join().unwrap();
        assert_eq!(
            outcome1,
            TurnDeliveryOutcome::Accepted {
                turn_id: Some("msg-turn-1".into()),
            }
        );

        let usage = driver
            .usage_snapshot()
            .expect("usage snapshot after usage_update + prompt result");
        assert_eq!(usage.used_tokens, Some(4200));
        assert_eq!(usage.context_window_tokens, Some(1_000_000));
        assert_eq!(usage.input_tokens, Some(3000));
        assert_eq!(usage.output_tokens, Some(1200));
        assert_eq!(usage.cached_read_tokens, Some(500));
        assert_eq!(usage.cached_write_tokens, Some(125));
        assert_eq!(usage.thought_tokens, Some(250));
        assert_eq!(usage.total_tokens, Some(4200));

        // Turn 2: deliver and interrupt via driver.interrupt(...)
        let driver_t2 = Arc::clone(&driver);
        let bound_t2 = bound.clone();
        let deliver2_thread = thread::spawn(move || {
            let req = TurnRequest::new(&bound_t2, "req-2").unwrap();
            driver_t2.deliver(req, "long task", Duration::from_secs(5))
        });

        let turn2_deadline = Instant::now() + Duration::from_secs(5);
        let turn2_id = loop {
            if let Some(id) = driver.active_turn_id() {
                break id;
            }
            assert!(
                Instant::now() < turn2_deadline,
                "timed out after 5s waiting for active turn ID in driver.active_turn_id()"
            );
            thread::sleep(Duration::from_millis(5));
        };
        assert_eq!(turn2_id, "msg-turn-2");
        assert_eq!(
            driver.interrupt(&bound, &turn2_id, Duration::from_secs(2)),
            TurnDeliveryOutcome::Accepted {
                turn_id: Some("msg-turn-2".into()),
            }
        );
        let _ = deliver2_thread.join().unwrap();

        // Reconcile without an active fence stays fail-closed OutcomeUnknown.
        let reconcile_req = TurnRequest::new(&bound, "req-untracked").unwrap();
        assert!(
            driver
                .reconcile(reconcile_req, Duration::from_secs(1))
                .is_outcome_unknown()
        );

        driver.close_session(Duration::from_secs(2)).unwrap();
        server_thread.join().unwrap();
    }

    #[test]
    fn driver_pending_permissions_hides_finished_turn_and_keeps_timed_out_permission_actionable() {
        // (a) Ordinary `end_turn` removes/hides pending permissions from `driver.pending_permissions()`.
        {
            let (c2s_reader, c2s_writer) = mem_pipe();
            let (s2c_reader, s2c_waiter, mut s2c_writer) = mem_pipe_with_waiter();
            let control = Arc::new(MockControl::new());

            let server_thread = thread::spawn(move || {
                let mut reader = BufReader::new(c2s_reader);

                let init_req = read_json(&mut reader).expect("initialize");
                send_json(
                    &mut s2c_writer,
                    &json!({
                        "jsonrpc": "2.0",
                        "id": init_req["id"],
                        "result": sample_initialize_result(true)
                    }),
                );

                let new_req = read_json(&mut reader).expect("session/new");
                send_json(
                    &mut s2c_writer,
                    &json!({
                        "jsonrpc": "2.0",
                        "id": new_req["id"],
                        "result": {
                            "sessionId": TEST_SESSION_ID,
                            "configOptions": sample_config_options("gemini-4-carbon", "medium", "default")
                        }
                    }),
                );

                let prompt = read_json(&mut reader).expect("prompt");
                send_json(
                    &mut s2c_writer,
                    &json!({
                        "jsonrpc": "2.0",
                        "id": 901,
                        "method": "session/request_permission",
                        "params": {
                            "sessionId": TEST_SESSION_ID,
                            "toolCall": {
                                "toolCallId": "tc-ended",
                                "title": "Check status",
                                "kind": "execute",
                                "status": "pending"
                            },
                            "options": [
                                { "optionId": "allow-once", "name": "Allow once", "kind": "allow_once" },
                                { "optionId": "deny-once", "name": "Reject once", "kind": "reject_once" }
                            ]
                        }
                    }),
                );
                send_json(
                    &mut s2c_writer,
                    &json!({
                        "jsonrpc": "2.0",
                        "id": prompt["id"],
                        "result": { "stopReason": "end_turn" }
                    }),
                );
                while read_json(&mut reader).is_some() {}
            });

            let transport = AcpTransport::new_nonblocking(
                Box::new(s2c_reader),
                s2c_waiter,
                Box::new(c2s_writer),
                control,
            );
            assert!(transport.is_nonblocking());
            let seed =
                AdapterIdentityBinding::new("test:ferris", 8, "Ferris.test", Some((43, 100)));
            let session = AcpSession::launch_with_transport(
                AcpLaunchConfig::new(test_abs_path("workspace")),
                seed,
                transport,
                None,
                Duration::from_secs(5),
            )
            .unwrap();
            let driver: Arc<dyn InteractiveSessionDriver> =
                Arc::new(AntigravityAcpSessionDriver::new(Arc::new(session)));
            let bound = driver.binding();

            let outcome = driver.deliver(
                TurnRequest::new(&bound, "req-end-turn").unwrap(),
                "check status",
                Duration::from_secs(5),
            );
            assert!(outcome.is_accepted(), "expected Accepted, got {outcome:?}");
            assert!(
                driver.pending_permissions().is_empty(),
                "finished turn must not advertise stale pending permissions"
            );

            drop(driver);
            server_thread.join().unwrap();
        }

        // (b) Local wait timeout keeps a still-live permission actionable in
        // `driver.pending_permissions()`, and `driver.respond(...)` succeeds (`Accepted`).
        {
            let (c2s_reader, c2s_writer) = mem_pipe();
            let (s2c_reader, s2c_waiter, mut s2c_writer) = mem_pipe_with_waiter();
            let control = Arc::new(MockControl::new());

            let server_thread = thread::spawn(move || {
                let mut reader = BufReader::new(c2s_reader);

                let init_req = read_json(&mut reader).expect("initialize");
                send_json(
                    &mut s2c_writer,
                    &json!({
                        "jsonrpc": "2.0",
                        "id": init_req["id"],
                        "result": sample_initialize_result(true)
                    }),
                );

                let new_req = read_json(&mut reader).expect("session/new");
                send_json(
                    &mut s2c_writer,
                    &json!({
                        "jsonrpc": "2.0",
                        "id": new_req["id"],
                        "result": {
                            "sessionId": TEST_SESSION_ID,
                            "configOptions": sample_config_options("gemini-4-carbon", "medium", "default")
                        }
                    }),
                );

                let prompt = read_json(&mut reader).expect("prompt");
                send_json(
                    &mut s2c_writer,
                    &json!({
                        "jsonrpc": "2.0",
                        "id": 902,
                        "method": "session/request_permission",
                        "params": {
                            "sessionId": TEST_SESSION_ID,
                            "toolCall": {
                                "toolCallId": "tc-timeout",
                                "title": "Run build",
                                "kind": "execute",
                                "status": "pending"
                            },
                            "options": [
                                { "optionId": "allow-once", "name": "Allow once", "kind": "allow_once" },
                                { "optionId": "deny-once", "name": "Reject once", "kind": "reject_once" }
                            ]
                        }
                    }),
                );

                let perm_reply = read_json(&mut reader).expect("permission reply after timeout");
                assert_eq!(perm_reply["id"], 902);
                assert_eq!(perm_reply["result"]["outcome"]["optionId"], "deny-once");

                send_json(
                    &mut s2c_writer,
                    &json!({
                        "jsonrpc": "2.0",
                        "method": "session/update",
                        "params": {
                            "sessionId": TEST_SESSION_ID,
                            "update": {
                                "sessionUpdate": "tool_call_update",
                                "toolCallId": "tc-timeout",
                                "status": "failed"
                            }
                        }
                    }),
                );
                send_json(
                    &mut s2c_writer,
                    &json!({
                        "jsonrpc": "2.0",
                        "id": prompt["id"],
                        "result": { "stopReason": "end_turn" }
                    }),
                );
                while read_json(&mut reader).is_some() {}
            });

            let transport = AcpTransport::new_nonblocking(
                Box::new(s2c_reader),
                s2c_waiter,
                Box::new(c2s_writer),
                control,
            );
            assert!(transport.is_nonblocking());
            let seed =
                AdapterIdentityBinding::new("test:ferris", 9, "Ferris.test", Some((44, 101)));
            let session = Arc::new(
                AcpSession::launch_with_transport(
                    AcpLaunchConfig::new(test_abs_path("workspace")),
                    seed,
                    transport,
                    None,
                    Duration::from_secs(5),
                )
                .unwrap(),
            );
            let driver: Arc<dyn InteractiveSessionDriver> =
                Arc::new(AntigravityAcpSessionDriver::new(Arc::clone(&session)));
            let bound = driver.binding();

            let handle = session
                .start_turn(
                    TurnRequest::new(&bound, "req-timeout").unwrap(),
                    "run build",
                )
                .unwrap();

            // Wait until the permission arrives, then expire the local turn wait.
            let perm_deadline = Instant::now() + Duration::from_secs(5);
            loop {
                if !driver.pending_permissions().is_empty() {
                    break;
                }
                assert!(
                    Instant::now() < perm_deadline,
                    "timed out waiting for permission before local wait timeout"
                );
                thread::sleep(Duration::from_millis(5));
            }
            let wait_outcome = session.wait_for_turn(&handle, Duration::from_millis(5));
            assert!(
                wait_outcome.is_outcome_unknown(),
                "expected OutcomeUnknown on local wait timeout, got {wait_outcome:?}"
            );

            // Permission MUST remain actionable in `driver.pending_permissions()` after local timeout.
            let live_pending = driver.pending_permissions();
            assert_eq!(live_pending.len(), 1);
            let pending = &live_pending[0];
            assert_eq!(pending.tool_call_id, "tc-timeout");
            assert!(pending.allow_once_available);
            assert!(pending.deny_available);

            let mut gate = PendingPermission::new(pending.request.clone()).unwrap();
            let response = gate
                .decide(&pending.request, PermissionDecision::Deny)
                .unwrap();
            let respond_outcome = driver.respond(response, Duration::from_secs(5));
            assert!(
                respond_outcome.is_accepted(),
                "live permission after local wait timeout must be accepted, got {respond_outcome:?}"
            );
            assert!(driver.pending_permissions().is_empty());

            drop(driver);
            drop(session);
            server_thread.join().unwrap();
        }
    }

    #[test]
    fn driver_trait_forwards_respond_with_disposition_faithfully() {
        // (a) Pre-flight rejection and proved zero-byte write failure both forward
        // `ProvedZeroBytesWritten` through `&dyn InteractiveSessionDriver`, whereas retry
        // acceptance forwards `Accepted` + `WrittenOrUnknown`.
        {
            struct FailFirstPermissionWriteZeroBytes {
                inner: MemWriter,
                failed_once: bool,
            }

            impl Write for FailFirstPermissionWriteZeroBytes {
                fn write(&mut self, data: &[u8]) -> io::Result<usize> {
                    if !self.failed_once && String::from_utf8_lossy(data).contains("allow-once") {
                        self.failed_once = true;
                        return Err(io::Error::new(
                            io::ErrorKind::TimedOut,
                            "simulated zero-byte write timeout",
                        ));
                    }
                    self.inner.write(data)
                }

                fn flush(&mut self) -> io::Result<()> {
                    self.inner.flush()
                }
            }

            let (c2s_reader, c2s_writer) = mem_pipe();
            let (s2c_reader, s2c_waiter, mut s2c_writer) = mem_pipe_with_waiter();
            let control = Arc::new(MockControl::new());

            let server_thread = thread::spawn(move || {
                let mut reader = BufReader::new(c2s_reader);

                let init_req = read_json(&mut reader).expect("initialize");
                send_json(
                    &mut s2c_writer,
                    &json!({
                        "jsonrpc": "2.0",
                        "id": init_req["id"],
                        "result": sample_initialize_result(true)
                    }),
                );

                let new_req = read_json(&mut reader).expect("session/new");
                send_json(
                    &mut s2c_writer,
                    &json!({
                        "jsonrpc": "2.0",
                        "id": new_req["id"],
                        "result": {
                            "sessionId": TEST_SESSION_ID,
                            "configOptions": sample_config_options("gemini-4-carbon", "medium", "default")
                        }
                    }),
                );

                let prompt = read_json(&mut reader).expect("prompt");
                send_json(
                    &mut s2c_writer,
                    &json!({
                        "jsonrpc": "2.0",
                        "id": 910,
                        "method": "session/request_permission",
                        "params": {
                            "sessionId": TEST_SESSION_ID,
                            "toolCall": {
                                "toolCallId": "tc-zero-fwd",
                                "title": "Run check",
                                "kind": "execute",
                                "status": "pending"
                            },
                            "options": [
                                { "optionId": "allow-once", "name": "Allow once", "kind": "allow_once" },
                                { "optionId": "deny-once", "name": "Reject once", "kind": "reject_once" }
                            ]
                        }
                    }),
                );

                let perm_reply = read_json(&mut reader).expect("retry permission reply");
                assert_eq!(perm_reply["id"], 910);
                assert_eq!(perm_reply["result"]["outcome"]["optionId"], "allow-once");

                send_json(
                    &mut s2c_writer,
                    &json!({
                        "jsonrpc": "2.0",
                        "method": "session/update",
                        "params": {
                            "sessionId": TEST_SESSION_ID,
                            "update": {
                                "sessionUpdate": "tool_call_update",
                                "toolCallId": "tc-zero-fwd",
                                "status": "completed"
                            }
                        }
                    }),
                );
                send_json(
                    &mut s2c_writer,
                    &json!({
                        "jsonrpc": "2.0",
                        "id": prompt["id"],
                        "result": { "stopReason": "end_turn" }
                    }),
                );
                while read_json(&mut reader).is_some() {}
            });

            let transport = AcpTransport::new_nonblocking(
                Box::new(s2c_reader),
                s2c_waiter,
                Box::new(FailFirstPermissionWriteZeroBytes {
                    inner: c2s_writer,
                    failed_once: false,
                }),
                control,
            );
            let seed =
                AdapterIdentityBinding::new("test:ferris", 10, "Ferris.test", Some((45, 102)));
            let session = Arc::new(
                AcpSession::launch_with_transport(
                    AcpLaunchConfig::new(test_abs_path("workspace")),
                    seed,
                    transport,
                    None,
                    Duration::from_secs(5),
                )
                .unwrap(),
            );
            let concrete = AntigravityAcpSessionDriver::new(Arc::clone(&session));
            let driver: &dyn InteractiveSessionDriver = &concrete;
            let bound = driver.binding();

            let handle = session
                .start_turn(
                    TurnRequest::new(&bound, "req-zero-fwd").unwrap(),
                    "run check",
                )
                .unwrap();
            let req = session
                .wait_for_pending_permission(Duration::from_secs(5))
                .expect("pending permission");

            // Pre-flight zero-timeout rejection -> Rejected + ProvedZeroBytesWritten.
            let zero_timeout_resp = PendingPermission::new(req.clone())
                .unwrap()
                .decide(&req, PermissionDecision::AllowOnce)
                .unwrap();
            let preflight_res = driver.respond_with_disposition(zero_timeout_resp, Duration::ZERO);
            assert!(preflight_res.outcome.is_rejected());
            assert_eq!(
                preflight_res.write_disposition,
                PermissionWriteDisposition::ProvedZeroBytesWritten
            );

            // Proved zero-byte write failure -> OutcomeUnknown + ProvedZeroBytesWritten
            // (MUST NOT be collapsed to WrittenOrUnknown by the trait default!).
            let first_resp = PendingPermission::new(req.clone())
                .unwrap()
                .decide(&req, PermissionDecision::AllowOnce)
                .unwrap();
            let zero_byte_res = driver.respond_with_disposition(first_resp, Duration::from_secs(5));
            assert!(
                zero_byte_res.outcome.is_outcome_unknown(),
                "expected OutcomeUnknown on zero-byte write error, got {zero_byte_res:?}"
            );
            assert_eq!(
                zero_byte_res.write_disposition,
                PermissionWriteDisposition::ProvedZeroBytesWritten,
                "&dyn InteractiveSessionDriver must forward ProvedZeroBytesWritten without collapsing to trait default"
            );

            // Retry succeeds cleanly -> Accepted + WrittenOrUnknown.
            let retry_resp = PendingPermission::new(req.clone())
                .unwrap()
                .decide(&req, PermissionDecision::AllowOnce)
                .unwrap();
            let retry_res = driver.respond_with_disposition(retry_resp, Duration::from_secs(5));
            assert_eq!(
                retry_res,
                PermissionRespondResult {
                    outcome: TurnDeliveryOutcome::Accepted {
                        turn_id: Some("req-zero-fwd".to_owned()),
                    },
                    write_disposition: PermissionWriteDisposition::WrittenOrUnknown,
                }
            );
            assert!(
                session
                    .wait_for_turn(&handle, Duration::from_secs(5))
                    .is_accepted()
            );

            drop(concrete);
            drop(session);
            server_thread.join().unwrap();
        }

        // (b) Post-write confirmed cancel -> OutcomeUnknown + WrittenOrUnknown even when
        // `observe() == ReadyIdle` and `pending_permissions() == []`.
        {
            let (c2s_reader, c2s_writer) = mem_pipe();
            let (s2c_reader, s2c_waiter, mut s2c_writer) = mem_pipe_with_waiter();
            let control = Arc::new(MockControl::new());
            let (perm_written_tx, perm_written_rx) = std::sync::mpsc::channel();

            let server_thread = thread::spawn(move || {
                let mut reader = BufReader::new(c2s_reader);

                let init_req = read_json(&mut reader).expect("initialize");
                send_json(
                    &mut s2c_writer,
                    &json!({
                        "jsonrpc": "2.0",
                        "id": init_req["id"],
                        "result": sample_initialize_result(true)
                    }),
                );

                let new_req = read_json(&mut reader).expect("session/new");
                send_json(
                    &mut s2c_writer,
                    &json!({
                        "jsonrpc": "2.0",
                        "id": new_req["id"],
                        "result": {
                            "sessionId": TEST_SESSION_ID,
                            "configOptions": sample_config_options("gemini-4-carbon", "medium", "default")
                        }
                    }),
                );

                let prompt = read_json(&mut reader).expect("prompt");
                send_json(
                    &mut s2c_writer,
                    &json!({
                        "jsonrpc": "2.0",
                        "method": "session/update",
                        "params": {
                            "sessionId": TEST_SESSION_ID,
                            "update": {
                                "sessionUpdate": "agent_message_chunk",
                                "messageId": "msg-turn-cancel-fwd",
                                "content": { "type": "text", "text": "Waiting for approval..." }
                            }
                        }
                    }),
                );
                send_json(
                    &mut s2c_writer,
                    &json!({
                        "jsonrpc": "2.0",
                        "id": 911,
                        "method": "session/request_permission",
                        "params": {
                            "sessionId": TEST_SESSION_ID,
                            "toolCall": {
                                "toolCallId": "tc-cancel-fwd",
                                "title": "Run command",
                                "kind": "execute",
                                "status": "pending"
                            },
                            "options": [
                                { "optionId": "allow-once", "name": "Allow once", "kind": "allow_once" },
                                { "optionId": "deny-once", "name": "Reject once", "kind": "reject_once" }
                            ]
                        }
                    }),
                );

                let perm_reply = read_json(&mut reader).expect("permission reply");
                assert_eq!(perm_reply["id"], 911);
                perm_written_tx.send(()).unwrap();

                let cancel_note = read_json(&mut reader).expect("session/cancel");
                assert_eq!(cancel_note["method"], "session/cancel");
                send_json(
                    &mut s2c_writer,
                    &json!({
                        "jsonrpc": "2.0",
                        "id": prompt["id"],
                        "result": { "stopReason": "cancelled" }
                    }),
                );
                while read_json(&mut reader).is_some() {}
            });

            let transport = AcpTransport::new_nonblocking(
                Box::new(s2c_reader),
                s2c_waiter,
                Box::new(c2s_writer),
                control,
            );
            let seed =
                AdapterIdentityBinding::new("test:ferris", 11, "Ferris.test", Some((46, 103)));
            let session = Arc::new(
                AcpSession::launch_with_transport(
                    AcpLaunchConfig::new(test_abs_path("workspace")),
                    seed,
                    transport,
                    None,
                    Duration::from_secs(5),
                )
                .unwrap(),
            );
            let driver: Arc<dyn InteractiveSessionDriver> =
                Arc::new(AntigravityAcpSessionDriver::new(Arc::clone(&session)));
            let bound = driver.binding();

            let handle = session
                .start_turn(
                    TurnRequest::new(&bound, "req-cancel-fwd").unwrap(),
                    "run command",
                )
                .unwrap();
            let req = session
                .wait_for_pending_permission(Duration::from_secs(5))
                .expect("pending permission");
            let response = PendingPermission::new(req.clone())
                .unwrap()
                .decide(&req, PermissionDecision::AllowOnce)
                .unwrap();

            let (perm_res, interrupt_outcome) = thread::scope(|scope| {
                let d_resp = Arc::clone(&driver);
                let replied = scope.spawn(move || {
                    d_resp.respond_with_disposition(response, Duration::from_secs(5))
                });
                perm_written_rx
                    .recv_timeout(Duration::from_secs(5))
                    .unwrap();
                let int_res =
                    driver.interrupt(&bound, "msg-turn-cancel-fwd", Duration::from_secs(5));
                (replied.join().unwrap(), int_res)
            });

            assert_eq!(
                interrupt_outcome,
                TurnDeliveryOutcome::Accepted {
                    turn_id: Some("msg-turn-cancel-fwd".to_owned()),
                }
            );
            assert!(
                perm_res.outcome.is_outcome_unknown(),
                "expected OutcomeUnknown on post-write cancel, got {perm_res:?}"
            );
            assert_eq!(
                perm_res.write_disposition,
                PermissionWriteDisposition::WrittenOrUnknown
            );
            assert!(
                session
                    .wait_for_turn(&handle, Duration::from_secs(5))
                    .is_accepted()
            );
            assert_eq!(
                driver.observe(&bound, Duration::from_secs(1)).unwrap(),
                AdapterReadiness::ReadyIdle
            );
            assert!(driver.pending_permissions().is_empty());

            drop(driver);
            drop(session);
            server_thread.join().unwrap();
        }
    }

    #[test]
    fn driver_forwards_active_interrupt_target_and_interrupt_target_pre_and_post_ttft() {
        let (c2s_reader, c2s_writer) = mem_pipe();
        let (s2c_reader, s2c_waiter, mut s2c_writer) = mem_pipe_with_waiter();
        let control = Arc::new(MockControl::new());

        let server_thread = thread::spawn(move || {
            let mut reader = BufReader::new(c2s_reader);

            let init_req = read_json(&mut reader).expect("initialize");
            send_json(
                &mut s2c_writer,
                &json!({
                    "jsonrpc": "2.0",
                    "id": init_req["id"],
                    "result": sample_initialize_result(true)
                }),
            );

            let new_req = read_json(&mut reader).expect("session/new");
            send_json(
                &mut s2c_writer,
                &json!({
                    "jsonrpc": "2.0",
                    "id": new_req["id"],
                    "result": {
                        "sessionId": TEST_SESSION_ID,
                        "configOptions": sample_config_options("gemini-4-carbon", "medium", "default")
                    }
                }),
            );

            // Turn 1: pre-TTFT cancellation (zero chunks emitted before session/cancel).
            let p1 = read_json(&mut reader).expect("prompt 1");
            assert_eq!(p1["method"], "session/prompt");
            assert_eq!(
                p1["params"]["_meta"]["clientRequestId"],
                "req-driver-pre-ttft"
            );
            let cancel1 = read_json(&mut reader).expect("cancel 1");
            assert_eq!(cancel1["method"], "session/cancel");
            send_json(
                &mut s2c_writer,
                &json!({
                    "jsonrpc": "2.0",
                    "id": p1["id"],
                    "result": { "stopReason": "cancelled" }
                }),
            );

            // Turn 2: post-TTFT cancellation with observed vendor turn_id + request_id.
            let p2 = read_json(&mut reader).expect("prompt 2");
            assert_eq!(p2["method"], "session/prompt");
            send_json(
                &mut s2c_writer,
                &json!({
                    "jsonrpc": "2.0",
                    "method": "session/update",
                    "params": {
                        "sessionId": TEST_SESSION_ID,
                        "update": {
                            "sessionUpdate": "agent_message_chunk",
                            "messageId": "msg-driver-post-ttft",
                            "content": { "type": "text", "text": "working..." }
                        }
                    }
                }),
            );
            let cancel2 = read_json(&mut reader).expect("cancel 2");
            assert_eq!(cancel2["method"], "session/cancel");
            send_json(
                &mut s2c_writer,
                &json!({
                    "jsonrpc": "2.0",
                    "id": p2["id"],
                    "result": { "stopReason": "cancelled" }
                }),
            );
            assert!(read_json(&mut reader).is_none());
        });

        let transport = AcpTransport::new_nonblocking(
            Box::new(s2c_reader),
            s2c_waiter,
            Box::new(c2s_writer),
            control,
        );
        let seed = AdapterIdentityBinding::new("test:ferris", 12, "Ferris.test", Some((47, 104)));
        let session = Arc::new(
            AcpSession::launch_with_transport(
                AcpLaunchConfig::new(test_abs_path("workspace")),
                seed,
                transport,
                None,
                Duration::from_secs(5),
            )
            .unwrap(),
        );
        let concrete = AntigravityAcpSessionDriver::new(Arc::clone(&session));
        let driver: &dyn InteractiveSessionDriver = &concrete;
        let bound = driver.binding();

        assert_eq!(driver.active_interrupt_target(), None);

        // Turn 1: pre-TTFT interrupt_target forwards cleanly; legacy interrupt stays strict.
        let h1 = session
            .start_turn(
                TurnRequest::new(&bound, "req-driver-pre-ttft").unwrap(),
                "pre-ttft cancel",
            )
            .unwrap();
        let pre_target = fl_core::vendor_adapter::ActiveInterruptTarget::InFlightRequestId(
            "req-driver-pre-ttft".to_owned(),
        );
        assert_eq!(driver.active_turn_id(), None);
        assert_eq!(driver.active_interrupt_target(), Some(pre_target.clone()));
        assert!(
            driver
                .interrupt(&bound, "req-driver-pre-ttft", Duration::from_secs(2))
                .is_rejected()
        );
        assert_eq!(
            driver.interrupt_target(&bound, &pre_target, Duration::from_secs(5)),
            TurnDeliveryOutcome::Accepted { turn_id: None }
        );
        assert_eq!(
            session.wait_for_turn(&h1, Duration::from_secs(5)),
            TurnDeliveryOutcome::Accepted { turn_id: None }
        );
        assert_eq!(driver.active_interrupt_target(), None);
        assert_eq!(
            driver.observe(&bound, Duration::from_secs(1)).unwrap(),
            AdapterReadiness::ReadyIdle
        );
        assert_eq!(
            driver
                .observe_activity(&bound, Duration::from_secs(1))
                .unwrap(),
            InteractiveActivitySnapshot {
                readiness: AdapterReadiness::ReadyIdle,
                active_work: Some(false),
            }
        );

        // Turn 2: post-TTFT active_interrupt_target forwards VendorTurnId with request_id.
        let h2 = session
            .start_turn(
                TurnRequest::new(&bound, "req-driver-post-ttft").unwrap(),
                "post-ttft cancel",
            )
            .unwrap();
        assert_eq!(
            session
                .wait_for_active_turn_id(Duration::from_secs(5))
                .as_deref(),
            Some("msg-driver-post-ttft")
        );
        let post_target = fl_core::vendor_adapter::ActiveInterruptTarget::VendorTurnId {
            turn_id: "msg-driver-post-ttft".to_owned(),
            request_id: Some("req-driver-post-ttft".to_owned()),
        };
        assert_eq!(driver.active_interrupt_target(), Some(post_target.clone()));
        assert_eq!(
            driver.interrupt_target(&bound, &post_target, Duration::from_secs(5)),
            TurnDeliveryOutcome::Accepted {
                turn_id: Some("msg-driver-post-ttft".to_owned()),
            }
        );
        assert_eq!(
            session.wait_for_turn(&h2, Duration::from_secs(5)),
            TurnDeliveryOutcome::Accepted {
                turn_id: Some("msg-driver-post-ttft".to_owned()),
            }
        );
        assert_eq!(driver.active_interrupt_target(), None);

        drop(concrete);
        drop(session);
        server_thread.join().unwrap();
    }

    #[test]
    fn driver_delegates_transcript_snapshot_for_empty_streaming_settled_and_closed_session() {
        use fl_core::vendor_adapter::{
            InteractiveTranscriptAvailability, InteractiveTranscriptRole,
        };
        use std::sync::mpsc::channel;

        let (chunk_sent_tx, chunk_sent_rx) = channel();
        let (finish_turn_tx, finish_turn_rx) = channel();
        let (c2s_reader, c2s_writer) = mem_pipe();
        let (s2c_reader, s2c_waiter, mut s2c_writer) = mem_pipe_with_waiter();
        let control = Arc::new(MockControl::new());

        let server_thread = thread::spawn(move || {
            let mut reader = BufReader::new(c2s_reader);

            let init_req = read_json(&mut reader).expect("initialize");
            send_json(
                &mut s2c_writer,
                &json!({
                    "jsonrpc": "2.0",
                    "id": init_req["id"],
                    "result": sample_initialize_result(true)
                }),
            );

            let new_req = read_json(&mut reader).expect("session/new");
            send_json(
                &mut s2c_writer,
                &json!({
                    "jsonrpc": "2.0",
                    "id": new_req["id"],
                    "result": {
                        "sessionId": TEST_SESSION_ID,
                        "configOptions": sample_config_options("gemini-4-carbon", "medium", "default")
                    }
                }),
            );

            let p1 = read_json(&mut reader).expect("prompt 1");
            assert_eq!(p1["method"], "session/prompt");
            // Private reasoning chunk must NEVER appear in the driver's transcript snapshot.
            send_json(
                &mut s2c_writer,
                &json!({
                    "jsonrpc": "2.0",
                    "method": "session/update",
                    "params": {
                        "sessionId": TEST_SESSION_ID,
                        "update": {
                            "sessionUpdate": "agent_thought_chunk",
                            "content": { "type": "text", "text": "PRIVATE_DRIVER_THOUGHT" }
                        }
                    }
                }),
            );
            send_json(
                &mut s2c_writer,
                &json!({
                    "jsonrpc": "2.0",
                    "method": "session/update",
                    "params": {
                        "sessionId": TEST_SESSION_ID,
                        "update": {
                            "sessionUpdate": "agent_message_chunk",
                            "messageId": "msg-driver-transcript-1",
                            "content": { "type": "text", "text": "Streaming " }
                        }
                    }
                }),
            );
            chunk_sent_tx.send(()).unwrap();

            finish_turn_rx.recv_timeout(Duration::from_secs(5)).unwrap();
            send_json(
                &mut s2c_writer,
                &json!({
                    "jsonrpc": "2.0",
                    "method": "session/update",
                    "params": {
                        "sessionId": TEST_SESSION_ID,
                        "update": {
                            "sessionUpdate": "agent_message_chunk",
                            "messageId": "msg-driver-transcript-1",
                            "content": { "type": "text", "text": "reply!" }
                        }
                    }
                }),
            );
            send_json(
                &mut s2c_writer,
                &json!({
                    "jsonrpc": "2.0",
                    "id": p1["id"],
                    "result": { "stopReason": "end_turn" }
                }),
            );

            let close_req = read_json(&mut reader).expect("session/close");
            assert_eq!(close_req["method"], "session/close");
            send_json(
                &mut s2c_writer,
                &json!({
                    "jsonrpc": "2.0",
                    "id": close_req["id"],
                    "result": {}
                }),
            );
            assert!(read_json(&mut reader).is_none());
        });

        let transport = AcpTransport::new_nonblocking(
            Box::new(s2c_reader),
            s2c_waiter,
            Box::new(c2s_writer),
            control,
        );
        let seed = AdapterIdentityBinding::new("test:ferris", 13, "Ferris.test", Some((48, 105)));
        let session = Arc::new(
            AcpSession::launch_with_transport(
                AcpLaunchConfig::new(test_abs_path("workspace")),
                seed,
                transport,
                None,
                Duration::from_secs(5),
            )
            .unwrap(),
        );
        let concrete = AntigravityAcpSessionDriver::new(Arc::clone(&session));
        let driver: &dyn InteractiveSessionDriver = &concrete;
        let bound = driver.binding();

        // Verified empty `Available([])` right after `session/new`.
        let empty = driver.transcript_snapshot();
        assert_eq!(
            empty.availability,
            InteractiveTranscriptAvailability::Available
        );
        assert_eq!(empty.binding.as_ref(), Some(&bound));
        assert!(empty.entries.is_empty());
        assert_eq!(empty.revision, 0);

        // Start turn and verify mid-turn streaming projection via `&dyn InteractiveSessionDriver`.
        let handle = session
            .start_turn(
                TurnRequest::new(&bound, "req-driver-transcript").unwrap(),
                "hello driver",
            )
            .unwrap();
        chunk_sent_rx.recv_timeout(Duration::from_secs(5)).unwrap();
        assert_eq!(
            session
                .wait_for_active_turn_id(Duration::from_secs(5))
                .as_deref(),
            Some("msg-driver-transcript-1")
        );

        let mid = driver.transcript_snapshot();
        assert_eq!(
            mid.availability,
            InteractiveTranscriptAvailability::Available
        );
        assert_eq!(mid.entries.len(), 2);
        assert_eq!(mid.entries[0].role, InteractiveTranscriptRole::User);
        assert_eq!(mid.entries[0].content, "hello driver");
        assert_eq!(mid.entries[1].role, InteractiveTranscriptRole::Assistant);
        assert_eq!(mid.entries[1].content, "Streaming ");
        assert!(mid.entries[1].streaming);

        // Finish turn and verify settled non-streaming projection + zero thought leakage.
        finish_turn_tx.send(()).unwrap();
        assert!(
            session
                .wait_for_turn(&handle, Duration::from_secs(5))
                .is_accepted()
        );
        let settled = driver.transcript_snapshot();
        assert_eq!(settled.entries.len(), 2);
        assert_eq!(settled.entries[1].content, "Streaming reply!");
        assert!(!settled.entries[1].streaming);
        assert!(settled.revision > mid.revision);
        assert!(
            !serde_json::to_string(&settled)
                .unwrap()
                .contains("PRIVATE_DRIVER_THOUGHT")
        );

        // Closing session transitions driver snapshot to Unavailable("source_not_available").
        driver.close_session(Duration::from_secs(5)).unwrap();
        let closed = driver.transcript_snapshot();
        assert_eq!(
            closed.availability,
            InteractiveTranscriptAvailability::Unavailable
        );
        assert_eq!(
            closed.unavailable_reason.as_deref(),
            Some("source_not_available")
        );
        assert_eq!(closed.binding.as_ref(), Some(&bound));
        assert!(closed.entries.is_empty());

        drop(concrete);
        drop(session);
        server_thread.join().unwrap();
    }
}
