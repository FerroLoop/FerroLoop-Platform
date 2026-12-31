//! Deterministic in-process bidirectional pipe transport and scripted fake ACP server for
//! offline conformance and fault-injection tests.

use std::collections::VecDeque;
use std::io::{self, BufReader, Read, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use ferrohost_antigravity_acp_protocol::{
    AcpSessionId, AcpSessionUpdate, MAX_FRAME_BYTES, parse_unique_json_frame,
};
use ferrohost_contracts::interactive::PermissionDecision;
use serde_json::{Value, json};

use crate::error::AcpClientError;
use crate::process::{
    AcpLaunchConfig, AcpProcessControl, AcpReadWaiter, AcpTransport, NonBlockingAcpReader,
    TryReadStatus, read_bounded_line,
};
use crate::session::{ReconcileReplayLoader, load_replay_over_transport};

pub const TEST_SESSION_ID: &str = "550e8400-e29b-41d4-a716-446655440000";
pub const OTHER_SESSION_ID: &str = "660e8400-e29b-41d4-a716-446655440000";

// ---------------------------------------------------------------------------
// In-process bidirectional byte pipe
// ---------------------------------------------------------------------------

struct PipeInner {
    buf: VecDeque<u8>,
    writer_closed: bool,
    reader_closed: bool,
    fail_writes: bool,
    wake_pending: bool,
}

#[derive(Clone)]
struct SharedPipe(Arc<(Mutex<PipeInner>, Condvar)>);

pub struct PipeReader {
    pipe: SharedPipe,
}

pub struct PipeReadWaiter {
    pipe: SharedPipe,
}

pub struct PipeWriter {
    pipe: SharedPipe,
}

pub fn pipe_pair_with_waiter() -> (PipeReader, Arc<PipeReadWaiter>, PipeWriter) {
    let shared = SharedPipe(Arc::new((
        Mutex::new(PipeInner {
            buf: VecDeque::new(),
            writer_closed: false,
            reader_closed: false,
            fail_writes: false,
            wake_pending: false,
        }),
        Condvar::new(),
    )));
    (
        PipeReader {
            pipe: shared.clone(),
        },
        Arc::new(PipeReadWaiter {
            pipe: shared.clone(),
        }),
        PipeWriter { pipe: shared },
    )
}

pub fn pipe_pair() -> (PipeReader, PipeWriter) {
    let (reader, _waiter, writer) = pipe_pair_with_waiter();
    (reader, writer)
}

fn drain_deque_into(buf: &mut VecDeque<u8>, out: &mut [u8]) -> usize {
    let n = out.len().min(buf.len());
    if n == 0 {
        return 0;
    }
    let (first, second) = buf.as_slices();
    let take_first = n.min(first.len());
    out[..take_first].copy_from_slice(&first[..take_first]);
    let take_second = n - take_first;
    if take_second > 0 {
        out[take_first..n].copy_from_slice(&second[..take_second]);
    }
    buf.drain(..n);
    n
}

impl NonBlockingAcpReader for PipeReader {
    fn try_read(&mut self, out: &mut [u8]) -> io::Result<TryReadStatus> {
        if out.is_empty() {
            return Ok(TryReadStatus::Bytes(0));
        }
        let (lock, _) = &*self.pipe.0;
        let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
        if !guard.buf.is_empty() {
            let n = drain_deque_into(&mut guard.buf, out);
            return Ok(TryReadStatus::Bytes(n));
        }
        if guard.writer_closed {
            Ok(TryReadStatus::Eof)
        } else {
            Ok(TryReadStatus::WouldBlock)
        }
    }

    fn is_readable_nonblocking(&self) -> io::Result<bool> {
        let (lock, _) = &*self.pipe.0;
        let guard = lock.lock().unwrap_or_else(|e| e.into_inner());
        Ok(!guard.buf.is_empty() || guard.writer_closed)
    }
}

impl AcpReadWaiter for PipeReadWaiter {
    fn wait_readable(&self) -> io::Result<()> {
        let (lock, cvar) = &*self.pipe.0;
        let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
        while guard.buf.is_empty()
            && !guard.writer_closed
            && !guard.wake_pending
            && !guard.reader_closed
        {
            guard = cvar.wait(guard).unwrap_or_else(|e| e.into_inner());
        }
        guard.wake_pending = false;
        Ok(())
    }

    fn wake(&self) {
        let (lock, cvar) = &*self.pipe.0;
        let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
        guard.wake_pending = true;
        cvar.notify_all();
    }

    fn retire(&self) {
        let (lock, cvar) = &*self.pipe.0;
        let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
        guard.reader_closed = true;
        guard.wake_pending = true;
        cvar.notify_all();
    }
}

impl Read for PipeReader {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        let (lock, cvar) = &*self.pipe.0;
        let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
        while guard.buf.is_empty() && !guard.writer_closed {
            guard = cvar.wait(guard).unwrap_or_else(|e| e.into_inner());
        }
        if guard.buf.is_empty() {
            return Ok(0);
        }
        Ok(drain_deque_into(&mut guard.buf, out))
    }
}

impl Drop for PipeReader {
    fn drop(&mut self) {
        let (lock, cvar) = &*self.pipe.0;
        let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
        guard.reader_closed = true;
        cvar.notify_all();
    }
}

impl Write for PipeWriter {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        let (lock, cvar) = &*self.pipe.0;
        let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
        if guard.reader_closed || guard.fail_writes {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "in-process pipe closed",
            ));
        }
        guard.buf.extend(data.iter().copied());
        cvar.notify_all();
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        let (lock, _) = &*self.pipe.0;
        let guard = lock.lock().unwrap_or_else(|e| e.into_inner());
        if guard.reader_closed || guard.fail_writes {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "in-process pipe closed",
            ));
        }
        Ok(())
    }
}

impl Drop for PipeWriter {
    fn drop(&mut self) {
        let (lock, cvar) = &*self.pipe.0;
        let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
        guard.writer_closed = true;
        cvar.notify_all();
    }
}

// ---------------------------------------------------------------------------
// Fake process control + recorded traffic
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PublishWaitOutcome {
    Published,
    ShutDown,
    TimedOut,
}

#[derive(Debug)]
pub struct FakeProcessControl {
    alive: AtomicBool,
    shutdown_called: AtomicBool,
    stderr_tail: Mutex<String>,
    published_permission_lines: Arc<(Mutex<(u64, bool)>, Condvar)>,
}

impl FakeProcessControl {
    pub fn new() -> Self {
        Self {
            alive: AtomicBool::new(true),
            shutdown_called: AtomicBool::new(false),
            stderr_tail: Mutex::new(String::new()),
            published_permission_lines: Arc::new((Mutex::new((0, false)), Condvar::new())),
        }
    }

    pub fn mark_exited(&self) {
        self.alive.store(false, Ordering::Release);
        let (lock, cvar) = &*self.published_permission_lines;
        let _guard = lock.lock().unwrap_or_else(|e| e.into_inner());
        cvar.notify_all();
    }

    pub fn was_shutdown(&self) -> bool {
        self.shutdown_called.load(Ordering::Acquire)
    }

    pub(crate) fn wait_for_permission_line_published(
        &self,
        target: u64,
        timeout: Duration,
    ) -> PublishWaitOutcome {
        let (lock, cvar) = &*self.published_permission_lines;
        let guard = lock.lock().unwrap_or_else(|e| e.into_inner());
        let (guard, _) = cvar
            .wait_timeout_while(guard, timeout, |state| {
                state.0 < target && !state.1 && self.is_alive()
            })
            .unwrap_or_else(|e| e.into_inner());
        if guard.0 >= target {
            PublishWaitOutcome::Published
        } else if guard.1 || !self.is_alive() {
            PublishWaitOutcome::ShutDown
        } else {
            PublishWaitOutcome::TimedOut
        }
    }
}

impl AcpProcessControl for FakeProcessControl {
    fn is_alive(&self) -> bool {
        self.alive.load(Ordering::Acquire)
    }

    fn stderr_tail(&self) -> String {
        self.stderr_tail
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    fn on_permission_full_line_published(&self) {
        let (lock, cvar) = &*self.published_permission_lines;
        let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
        guard.0 = guard.0.saturating_add(1);
        cvar.notify_all();
    }

    fn shutdown(&self, _grace: Duration) {
        self.shutdown_called.store(true, Ordering::Release);
        self.alive.store(false, Ordering::Release);
        let (lock, cvar) = &*self.published_permission_lines;
        let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
        guard.1 = true;
        cvar.notify_all();
    }
}

#[derive(Debug, Default, Clone)]
pub struct RecordedTraffic {
    pub frames: Vec<Value>,
    pub methods: Vec<String>,
    pub prompt_frames: Vec<Value>,
    pub session_new_count: usize,
    pub cancel_count: usize,
    pub permission_responses: Vec<Value>,
    pub permission_decisions: Vec<PermissionDecision>,
}

#[derive(Clone, Debug)]
pub struct TrafficRecorder {
    inner: Arc<Mutex<RecordedTraffic>>,
}

impl TrafficRecorder {
    pub fn new() -> Self {
        Self {
            inner: Arc::new(Mutex::new(RecordedTraffic::default())),
        }
    }

    pub fn snapshot(&self) -> RecordedTraffic {
        self.inner.lock().unwrap().clone()
    }

    pub fn prompt_count(&self) -> usize {
        self.inner.lock().unwrap().prompt_frames.len()
    }

    pub fn session_new_count(&self) -> usize {
        self.inner.lock().unwrap().session_new_count
    }

    pub fn cancel_count(&self) -> usize {
        self.inner.lock().unwrap().cancel_count
    }

    pub fn permission_decisions(&self) -> Vec<PermissionDecision> {
        self.inner.lock().unwrap().permission_decisions.clone()
    }

    pub fn permission_responses(&self) -> Vec<Value> {
        self.inner.lock().unwrap().permission_responses.clone()
    }
}

pub struct ServerConn {
    reader: BufReader<PipeReader>,
    writer: Option<PipeWriter>,
    control: Arc<FakeProcessControl>,
    recorder: TrafficRecorder,
    allow_option_ids: Vec<String>,
    deny_option_ids: Vec<String>,
    sync_permission_publish: bool,
    seen_selected_permission_responses: u64,
}

impl ServerConn {
    pub fn disable_permission_publish_sync(&mut self) {
        self.sync_permission_publish = false;
    }

    pub fn read_frame(&mut self) -> Option<Value> {
        let line = match read_bounded_line(&mut self.reader, MAX_FRAME_BYTES) {
            Ok(Some(line)) => line,
            Ok(None) => return None,
            Err(err) => panic!("fake server failed reading client frame: {err}"),
        };
        let value = parse_unique_json_frame(&line).expect("client emitted invalid JSON frame");
        {
            let mut rec = self.recorder.inner.lock().unwrap();
            rec.frames.push(value.clone());
            if let Some(method) = value.get("method").and_then(Value::as_str) {
                rec.methods.push(method.to_owned());
                match method {
                    "session/prompt" => rec.prompt_frames.push(value.clone()),
                    "session/new" => rec.session_new_count += 1,
                    "session/cancel" => rec.cancel_count += 1,
                    _ => {}
                }
            } else if value.get("result").is_some() {
                // Client JSON-RPC response (e.g., reply to `session/request_permission`).
                rec.permission_responses.push(value.clone());
                if let Some(opt_id) = value
                    .pointer("/result/outcome/optionId")
                    .and_then(Value::as_str)
                {
                    if self.allow_option_ids.iter().any(|id| id == opt_id) {
                        rec.permission_decisions.push(PermissionDecision::AllowOnce);
                    } else if self.deny_option_ids.iter().any(|id| id == opt_id) {
                        rec.permission_decisions.push(PermissionDecision::Deny);
                    }
                }
            }
        }
        if self.sync_permission_publish
            && value
                .pointer("/result/outcome/outcome")
                .and_then(Value::as_str)
                == Some("selected")
        {
            self.seen_selected_permission_responses =
                self.seen_selected_permission_responses.saturating_add(1);
            match self.control.wait_for_permission_line_published(
                self.seen_selected_permission_responses,
                Duration::from_secs(2),
            ) {
                PublishWaitOutcome::Published | PublishWaitOutcome::ShutDown => {}
                PublishWaitOutcome::TimedOut => {
                    panic!(
                        "fake ACP server timed out waiting for permission response #{} to be \
                         published by WriterLease (call `disable_permission_publish_sync()` when \
                         testing ungated transports or held outer Write::write returns)",
                        self.seen_selected_permission_responses
                    );
                }
            }
        }
        Some(value)
    }

    pub fn expect_method(&mut self, expected: &str) -> Value {
        let msg = self
            .read_frame()
            .unwrap_or_else(|| panic!("expected `{expected}`, got EOF"));
        assert_eq!(
            msg.get("method").and_then(Value::as_str),
            Some(expected),
            "unexpected frame: {msg}"
        );
        msg
    }

    pub fn send_json(&mut self, value: &Value) {
        let line = serde_json::to_string(value).unwrap();
        self.send_raw(&line);
    }

    pub fn send_raw(&mut self, raw: &str) {
        if let Some(writer) = self.writer.as_mut() {
            let _ = writer.write_all(raw.as_bytes());
            let _ = writer.write_all(b"\n");
            let _ = writer.flush();
        }
    }

    pub fn send_raw_bytes(&mut self, raw: &[u8]) {
        if let Some(writer) = self.writer.as_mut() {
            let _ = writer.write_all(raw);
            let _ = writer.flush();
        }
    }

    pub fn send_burst(&mut self, values: &[Value]) {
        for value in values {
            if value.get("method").and_then(Value::as_str) == Some("session/request_permission")
                && let Some(arr) = value.pointer("/params/options").and_then(Value::as_array)
            {
                for opt in arr {
                    if let (Some(opt_id), Some(kind)) = (
                        opt.get("optionId").and_then(Value::as_str),
                        opt.get("kind").and_then(Value::as_str),
                    ) {
                        if kind == "allow_once" {
                            self.allow_option_ids.push(opt_id.to_owned());
                        } else if kind == "reject_once" {
                            self.deny_option_ids.push(opt_id.to_owned());
                        }
                    }
                }
            }
        }
        let mut payload = String::new();
        for value in values {
            payload.push_str(&serde_json::to_string(value).unwrap());
            payload.push('\n');
        }
        if let Some(writer) = self.writer.as_mut() {
            let _ = writer.write_all(payload.as_bytes());
            let _ = writer.flush();
        }
    }

    pub fn send_result(&mut self, id: &Value, result: Value) {
        self.send_json(&json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": result,
        }));
    }

    pub fn send_error(&mut self, id: &Value, code: i64, message: &str) {
        self.send_json(&json!({
            "jsonrpc": "2.0",
            "id": id,
            "error": {
                "code": code,
                "message": message,
            },
        }));
    }

    pub fn send_update(&mut self, session_id: &str, update: Value, meta: Option<Value>) {
        let mut params = json!({
            "sessionId": session_id,
            "update": update,
        });
        if let Some(meta_val) = meta {
            params["_meta"] = meta_val;
        }
        self.send_json(&json!({
            "jsonrpc": "2.0",
            "method": "session/update",
            "params": params,
        }));
    }

    pub fn send_permission_request(
        &mut self,
        id: Value,
        session_id: &str,
        tool_call_id: &str,
        options: Value,
    ) {
        if let Some(arr) = options.as_array() {
            for opt in arr {
                if let (Some(opt_id), Some(kind)) = (
                    opt.get("optionId").and_then(Value::as_str),
                    opt.get("kind").and_then(Value::as_str),
                ) {
                    if kind == "allow_once" {
                        self.allow_option_ids.push(opt_id.to_owned());
                    } else if kind == "reject_once" {
                        self.deny_option_ids.push(opt_id.to_owned());
                    }
                }
            }
        }
        self.send_json(&json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": "session/request_permission",
            "params": {
                "sessionId": session_id,
                "toolCall": {
                    "toolCallId": tool_call_id,
                    "title": "Run tool",
                    "kind": "execute",
                    "status": "pending",
                },
                "options": options,
            },
        }));
    }

    pub fn handle_standard_initialize(&mut self) {
        let req = self.expect_method("initialize");
        self.send_result(&req["id"], standard_initialize_result());
    }

    pub fn handle_standard_session_new(&mut self, session_id: &str) {
        let req = self.expect_method("session/new");
        self.send_result(
            &req["id"],
            json!({
                "sessionId": session_id,
                "configOptions": carbon_config_options(),
                "_meta": {
                    "antigravity": {
                        "tier": {
                            "id": "g1-ultra-tier",
                            "name": "Google AI Ultra"
                        }
                    }
                }
            }),
        );
    }

    pub fn close_stdout(&mut self) {
        self.writer = None;
    }

    pub fn kill(&mut self) {
        self.control.mark_exited();
        self.writer = None;
    }
}

pub struct FakeServerHandle {
    pub recorder: TrafficRecorder,
    pub control: Arc<FakeProcessControl>,
    join: Option<JoinHandle<()>>,
}

impl FakeServerHandle {
    pub fn join(mut self) {
        if let Some(handle) = self.join.take() {
            handle.join().expect("fake ACP server thread panicked");
        }
    }
}

impl Drop for FakeServerHandle {
    fn drop(&mut self) {
        if let Some(handle) = self.join.take() {
            let _ = handle.join();
        }
    }
}

struct FlushGateState {
    arm_next_flush: bool,
    paused: bool,
    released: bool,
}

/// Test-only client-writer gate that pauses immediately AFTER flushing one armed outbound frame
/// into the server pipe so deterministic burst tests can guarantee `reader_loop` processes an
/// entire multi-frame server burst before the caller enters its post-write wait loop.
#[derive(Clone)]
pub struct FlushGate {
    inner: Arc<(Mutex<FlushGateState>, Condvar)>,
}

pub struct FlushGateReleaseGuard<'a>(&'a FlushGate);

impl Drop for FlushGateReleaseGuard<'_> {
    fn drop(&mut self) {
        self.0.release();
    }
}

impl FlushGate {
    pub fn new() -> Self {
        Self {
            inner: Arc::new((
                Mutex::new(FlushGateState {
                    arm_next_flush: false,
                    paused: false,
                    released: false,
                }),
                Condvar::new(),
            )),
        }
    }

    pub fn arm_next_flush(&self) {
        let (lock, _) = &*self.inner;
        let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
        guard.arm_next_flush = true;
        guard.paused = false;
        guard.released = false;
    }

    pub fn wait_until_paused(&self) {
        let (lock, cvar) = &*self.inner;
        let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
        while !guard.paused && !guard.released {
            guard = cvar.wait(guard).unwrap_or_else(|e| e.into_inner());
        }
    }

    pub fn release(&self) {
        let (lock, cvar) = &*self.inner;
        let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
        guard.arm_next_flush = false;
        guard.released = true;
        cvar.notify_all();
    }

    pub fn release_on_drop(&self) -> FlushGateReleaseGuard<'_> {
        FlushGateReleaseGuard(self)
    }

    fn wait_if_armed(&self) {
        let (lock, cvar) = &*self.inner;
        let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
        if !guard.arm_next_flush {
            return;
        }
        guard.arm_next_flush = false;
        guard.paused = true;
        cvar.notify_all();
        while !guard.released {
            guard = cvar.wait(guard).unwrap_or_else(|e| e.into_inner());
        }
    }
}

struct GatedPipeWriter {
    inner: PipeWriter,
    gate: FlushGate,
}

impl Write for GatedPipeWriter {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        self.inner.write(data)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()?;
        self.gate.wait_if_armed();
        Ok(())
    }
}

/// Spawn a deterministic scripted fake ACP server connected via in-process pipes.
pub fn spawn_fake_server(
    script: impl FnOnce(&mut ServerConn) + Send + 'static,
) -> (AcpTransport, FakeServerHandle) {
    let (transport, handle, _gate) = spawn_fake_server_with_flush_gate(script);
    (transport, handle)
}

/// Spawn a deterministic scripted fake ACP server with an exposed [`FlushGate`] on the client
/// writer for deterministic burst-interleaving tests.
pub fn spawn_fake_server_with_flush_gate(
    script: impl FnOnce(&mut ServerConn) + Send + 'static,
) -> (AcpTransport, FakeServerHandle, FlushGate) {
    let (c2s_reader, c2s_writer) = pipe_pair();
    let (s2c_reader, s2c_waiter, s2c_writer) = pipe_pair_with_waiter();
    let control = Arc::new(FakeProcessControl::new());
    let recorder = TrafficRecorder::new();
    let gate = FlushGate::new();

    let mut conn = ServerConn {
        reader: BufReader::new(c2s_reader),
        writer: Some(s2c_writer),
        control: Arc::clone(&control),
        recorder: recorder.clone(),
        allow_option_ids: Vec::new(),
        deny_option_ids: Vec::new(),
        sync_permission_publish: true,
        seen_selected_permission_responses: 0,
    };

    let join = thread::Builder::new()
        .name("fake-acp-server".to_owned())
        .spawn(move || {
            script(&mut conn);
            conn.close_stdout();
        })
        .expect("spawn fake-acp-server");

    let transport = AcpTransport::new_nonblocking(
        Box::new(s2c_reader),
        s2c_waiter,
        Box::new(GatedPipeWriter {
            inner: c2s_writer,
            gate: gate.clone(),
        }),
        Arc::clone(&control) as Arc<dyn AcpProcessControl>,
    );

    let handle = FakeServerHandle {
        recorder,
        control,
        join: Some(join),
    };

    (transport, handle, gate)
}

/// Spawn a deterministic scripted fake ACP server over an explicit blocking `BufRead` transport.
///
/// Strictly reserved for deliberate custom `BufRead` tests (`Visible`, `ChunkedTargetLineBufRead`).
pub fn spawn_fake_server_blocking(
    script: impl FnOnce(&mut ServerConn) + Send + 'static,
) -> (AcpTransport, FakeServerHandle) {
    let (c2s_reader, c2s_writer) = pipe_pair();
    let (s2c_reader, s2c_writer) = pipe_pair();
    let control = Arc::new(FakeProcessControl::new());
    let recorder = TrafficRecorder::new();

    let mut conn = ServerConn {
        reader: BufReader::new(c2s_reader),
        writer: Some(s2c_writer),
        control: Arc::clone(&control),
        recorder: recorder.clone(),
        allow_option_ids: Vec::new(),
        deny_option_ids: Vec::new(),
        sync_permission_publish: true,
        seen_selected_permission_responses: 0,
    };

    let join = thread::Builder::new()
        .name("fake-acp-server-blocking".to_owned())
        .spawn(move || {
            script(&mut conn);
            conn.close_stdout();
        })
        .expect("spawn fake-acp-server-blocking");

    let transport = AcpTransport::from_blocking_reader(
        Box::new(BufReader::new(s2c_reader)),
        Box::new(c2s_writer),
        Arc::clone(&control) as Arc<dyn AcpProcessControl>,
    );

    let handle = FakeServerHandle {
        recorder,
        control,
        join: Some(join),
    };

    (transport, handle)
}

// ---------------------------------------------------------------------------
// Fixture ReconcileReplayLoader implementations
// ---------------------------------------------------------------------------

#[derive(Debug)]
pub struct StaticReplayLoader {
    response: Mutex<Result<Vec<AcpSessionUpdate>, AcpClientError>>,
    calls: Mutex<usize>,
}

impl StaticReplayLoader {
    pub fn ok(updates: Vec<AcpSessionUpdate>) -> Arc<Self> {
        Arc::new(Self {
            response: Mutex::new(Ok(updates)),
            calls: Mutex::new(0),
        })
    }

    pub fn err(error: AcpClientError) -> Arc<Self> {
        Arc::new(Self {
            response: Mutex::new(Err(error)),
            calls: Mutex::new(0),
        })
    }

    pub fn call_count(&self) -> usize {
        *self.calls.lock().unwrap()
    }
}

impl ReconcileReplayLoader for StaticReplayLoader {
    fn load_replay(
        &self,
        _config: &AcpLaunchConfig,
        _session_id: &AcpSessionId,
        _timeout: Duration,
    ) -> Result<Vec<AcpSessionUpdate>, AcpClientError> {
        *self.calls.lock().unwrap() += 1;
        self.response.lock().unwrap().clone()
    }
}

type ServerScript = Box<dyn FnOnce(&mut ServerConn) + Send>;

/// Replay loader backed by a scripted fake ACP server speaking real `initialize` +
/// `session/load` frames over an in-process pipe, recording all wire traffic.
pub struct WireReplayLoader {
    script: Mutex<Option<ServerScript>>,
    last_recorder: Mutex<Option<TrafficRecorder>>,
}

impl std::fmt::Debug for WireReplayLoader {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WireReplayLoader").finish_non_exhaustive()
    }
}

impl WireReplayLoader {
    pub fn new(script: impl FnOnce(&mut ServerConn) + Send + 'static) -> Arc<Self> {
        Arc::new(Self {
            script: Mutex::new(Some(Box::new(script))),
            last_recorder: Mutex::new(None),
        })
    }

    pub fn last_traffic(&self) -> Option<RecordedTraffic> {
        self.last_recorder
            .lock()
            .unwrap()
            .as_ref()
            .map(TrafficRecorder::snapshot)
    }
}

impl ReconcileReplayLoader for WireReplayLoader {
    fn load_replay(
        &self,
        config: &AcpLaunchConfig,
        session_id: &AcpSessionId,
        timeout: Duration,
    ) -> Result<Vec<AcpSessionUpdate>, AcpClientError> {
        let Some(script) = self.script.lock().unwrap().take() else {
            return Err(AcpClientError::Transport(
                "wire replay loader script already consumed".to_owned(),
            ));
        };
        let (transport, handle) = spawn_fake_server(script);
        *self.last_recorder.lock().unwrap() = Some(handle.recorder.clone());
        let result = load_replay_over_transport(transport, config, session_id, timeout);
        handle.join();
        result
    }
}

// ---------------------------------------------------------------------------
// Standard wire fixtures
// ---------------------------------------------------------------------------

pub fn standard_initialize_result() -> Value {
    json!({
        "protocolVersion": 1,
        "agentInfo": {
            "name": "Antigravity ACP Server",
            "version": "1.6.5"
        },
        "agentCapabilities": {
            "loadSession": true,
            "load_session": true,
            "promptCapabilities": {
                "image": true,
                "audio": true,
                "embeddedContext": true
            },
            "sessionCapabilities": {
                "list": {},
                "load": {},
                "resume": {},
                "close": {},
                "fork": {},
                "additionalDirectories": {}
            },
            "mcpCapabilities": {
                "http": true
            },
            "_meta": {
                "antigravity": {
                    "tier": true,
                    "systemPrompt": { "append": true },
                    "autoReview": true,
                    "turnUsage": true
                }
            }
        },
        "authMethods": [
            {
                "id": "oauth-personal",
                "name": "Continue with Google"
            }
        ]
    })
}

pub fn carbon_config_options() -> Value {
    json!([
        {
            "id": "model",
            "name": "Model",
            "category": "model",
            "type": "select",
            "currentValue": "gemini-4-carbon",
            "options": [
                { "value": "gemini-4-carbon", "name": "Gemini 4 Carbon" },
                { "value": "gemini-pro-orchestrator-neon", "name": "Orchestrator (Neon)" }
            ]
        },
        {
            "id": "thought_level",
            "name": "Thought Level",
            "category": "thought_level",
            "type": "select",
            "currentValue": "medium",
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
            "currentValue": "default",
            "options": [
                { "value": "plan", "name": "Plan" },
                { "value": "default", "name": "Default" },
                { "value": "accept-edits", "name": "Accept Edits" },
                { "value": "auto", "name": "Auto" }
            ]
        }
    ])
}

pub fn orchestrator_config_options() -> Value {
    json!([
        {
            "id": "model",
            "name": "Model",
            "category": "model",
            "type": "select",
            "currentValue": "gemini-pro-orchestrator-neon",
            "options": [
                { "value": "gemini-4-carbon", "name": "Gemini 4 Carbon" },
                { "value": "gemini-pro-orchestrator-neon", "name": "Orchestrator (Neon)" }
            ]
        },
        {
            "id": "mode",
            "name": "Mode",
            "category": "mode",
            "type": "select",
            "currentValue": "default",
            "options": [
                { "value": "plan", "name": "Plan" },
                { "value": "default", "name": "Default" },
                { "value": "accept-edits", "name": "Accept Edits" },
                { "value": "auto", "name": "Auto" }
            ]
        }
    ])
}

pub fn standard_permission_options() -> Value {
    json!([
        { "optionId": "opt-allow-always", "name": "Allow always", "kind": "allow_always" },
        { "optionId": "opt-allow-once", "name": "Allow once", "kind": "allow_once" },
        { "optionId": "opt-deny-once", "name": "Reject once", "kind": "reject_once" },
        { "optionId": "opt-deny-always", "name": "Reject always", "kind": "reject_always" }
    ])
}

pub fn always_only_permission_options() -> Value {
    json!([
        { "optionId": "opt-allow-always", "name": "Allow always", "kind": "allow_always" },
        { "optionId": "opt-deny-always", "name": "Reject always", "kind": "reject_always" }
    ])
}

mod tests {
    use super::*;

    #[test]
    fn wait_for_permission_line_published_reports_published_shutdown_and_timeout() {
        let published = FakeProcessControl::new();
        published.on_permission_full_line_published();
        assert_eq!(
            published.wait_for_permission_line_published(1, Duration::from_millis(50)),
            PublishWaitOutcome::Published
        );

        let timed_out = FakeProcessControl::new();
        assert_eq!(
            timed_out.wait_for_permission_line_published(1, Duration::ZERO),
            PublishWaitOutcome::TimedOut
        );

        let shut_down = FakeProcessControl::new();
        shut_down.shutdown(Duration::ZERO);
        assert_eq!(
            shut_down.wait_for_permission_line_published(1, Duration::from_millis(50)),
            PublishWaitOutcome::ShutDown
        );

        let exited = FakeProcessControl::new();
        exited.mark_exited();
        assert_eq!(
            exited.wait_for_permission_line_published(1, Duration::from_millis(50)),
            PublishWaitOutcome::ShutDown
        );
    }

    #[test]
    fn pipe_read_waiter_latches_notify_before_wait_and_spawn_fake_server_is_nonblocking() {
        let (mut reader, waiter, mut writer) = pipe_pair_with_waiter();
        assert!(!reader.is_readable_nonblocking().unwrap());
        let mut buf = [0u8; 16];
        assert_eq!(
            reader.try_read(&mut buf).unwrap(),
            TryReadStatus::WouldBlock
        );

        // Notify-before-wait MUST be latched via `wake_pending` so `wait_readable` returns
        // immediately on an empty pipe without losing the wake.
        waiter.wake();
        waiter.wait_readable().unwrap();
        assert_eq!(
            reader.try_read(&mut buf).unwrap(),
            TryReadStatus::WouldBlock
        );

        // Concurrent wake wakes a parked waiter cleanly.
        let waiter_clone = Arc::clone(&waiter);
        let (entered_tx, entered_rx) = std::sync::mpsc::channel();
        let (woke_tx, woke_rx) = std::sync::mpsc::channel();
        let t = thread::spawn(move || {
            entered_tx.send(()).unwrap();
            waiter_clone.wait_readable().unwrap();
            woke_tx.send(()).unwrap();
        });
        entered_rx.recv_timeout(Duration::from_secs(2)).unwrap();
        waiter.wake();
        woke_rx.recv_timeout(Duration::from_secs(2)).unwrap();
        t.join().unwrap();

        writer.write_all(b"ok\n").unwrap();
        assert!(reader.is_readable_nonblocking().unwrap());
        assert_eq!(reader.try_read(&mut buf).unwrap(), TryReadStatus::Bytes(3));
        assert_eq!(&buf[..3], b"ok\n");
        // Retiring the waiter marks the pipe reader closed immediately even while `PipeReader`
        // hasn't been dropped yet, causing peer writes to return `BrokenPipe`.
        waiter.retire();
        let err = writer.write(b"x").unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::BrokenPipe);
        drop(writer);
        assert!(reader.is_readable_nonblocking().unwrap());
        assert_eq!(reader.try_read(&mut buf).unwrap(), TryReadStatus::Eof);

        let (transport, handle) = spawn_fake_server(|_s| {});
        assert!(
            transport.is_nonblocking(),
            "spawn_fake_server must default to non-blocking transport"
        );
        drop(transport);
        handle.join();

        let (blocking_transport, blocking_handle) = spawn_fake_server_blocking(|_s| {});
        assert!(
            !blocking_transport.is_nonblocking(),
            "spawn_fake_server_blocking must explicitly construct a blocking transport"
        );
        drop(blocking_transport);
        blocking_handle.join();
    }
}
