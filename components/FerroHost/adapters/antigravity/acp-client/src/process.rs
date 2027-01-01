//! Supervised 1:1 stdio child process management, bounded NDJSON line reading, bounded stderr
//! draining, and pluggable transport abstraction for deterministic offline tests.

use std::collections::VecDeque;
use std::ffi::{OsStr, OsString};
use std::fmt;
#[cfg(any(unix, test))]
use std::io::Read;
use std::io::{self, BufRead, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ExitStatus};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use ferrohost_antigravity_acp_protocol::{AcpLaunchPosture, AcpProtocolError, MAX_FRAME_BYTES};
use serde_json::Value;

use crate::error::AcpClientError;

/// Environment variable always set on spawned Antigravity ACP processes to prevent background
/// auto-update mutations.
pub const ACP_AUTO_UPDATE_DISABLE_ENV: (&str, &str) = ("AGY_CLI_DISABLE_AUTO_UPDATE", "true");

/// Maximum stderr bytes retained in the background drainer's ring buffer (64 KiB).
pub const STDERR_RING_CAPACITY: usize = 64 * 1024;

/// Default grace period given to a child process after closing stdin before signaling.
pub const DEFAULT_SHUTDOWN_GRACE: Duration = Duration::from_millis(150);

/// Bounded grace period waited for stdout/stderr helper threads after the supervised child exits,
/// preventing detached grandchildren that inherited pipe FDs from stalling shutdown indefinitely.
pub(crate) const PIPE_DRAIN_JOIN_GRACE: Duration = Duration::from_millis(50);

/// Default grace period after `SIGTERM` before escalating to `SIGKILL` on Unix.
#[cfg(unix)]
const SIGTERM_ESCALATION_GRACE: Duration = Duration::from_millis(250);

/// RAII guard signaling a `(Mutex<bool>, Condvar)` completion pair when a background thread exits.
pub(crate) struct ThreadDoneGuard(Arc<(Mutex<bool>, Condvar)>);

impl ThreadDoneGuard {
    pub(crate) fn new(done: Arc<(Mutex<bool>, Condvar)>) -> Self {
        Self(done)
    }
}

impl Drop for ThreadDoneGuard {
    fn drop(&mut self) {
        let (lock, cvar) = &*self.0;
        let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
        *guard = true;
        cvar.notify_all();
    }
}

/// Wait at most `grace` for `done` to be signaled, joining `handle` if the thread exited in time
/// and detaching it otherwise so inherited pipe FDs cannot wedge shutdown.
pub(crate) fn join_thread_bounded(
    handle: JoinHandle<()>,
    done: &(Mutex<bool>, Condvar),
    grace: Duration,
) {
    let deadline = Instant::now().checked_add(grace);
    let (lock, cvar) = done;
    let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
    let finished = loop {
        if *guard {
            break true;
        }
        let Some(end) = deadline else {
            break false;
        };
        let now = Instant::now();
        if now >= end {
            break false;
        }
        let (new_guard, _) = cvar
            .wait_timeout(guard, end - now)
            .unwrap_or_else(|e| e.into_inner());
        guard = new_guard;
    };
    drop(guard);
    if finished {
        let _ = handle.join();
    }
}

/// Configuration for launching a supervised 1:1 `agy acp` stdio process.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AcpLaunchConfig {
    pub binary: PathBuf,
    pub cwd: PathBuf,
    pub posture: AcpLaunchPosture,
    pub sandbox: bool,
    pub disable_telemetry: bool,
    pub include_default_customizations: bool,
    pub gemini_dir: Option<PathBuf>,
    pub app_data_dir: Option<PathBuf>,
    pub log_file: Option<PathBuf>,
    pub add_dirs: Vec<PathBuf>,
    pub mcp_servers: Vec<Value>,
    pub system_prompt_append: Option<String>,
    pub strip_ferro_env: bool,
    pub extra_env: Vec<(String, String)>,
}

impl AcpLaunchConfig {
    /// Construct a launch configuration with safe defaults for the given absolute workspace
    /// directory (`agy`, `AcpLaunchPosture::Default`, `sandbox = false`,
    /// `disable_telemetry = true`, `include_default_customizations = false`,
    /// `strip_ferro_env = true`).
    pub fn new(cwd: impl Into<PathBuf>) -> Self {
        Self {
            binary: PathBuf::from("agy"),
            cwd: cwd.into(),
            posture: AcpLaunchPosture::Default,
            sandbox: false,
            disable_telemetry: true,
            include_default_customizations: false,
            gemini_dir: None,
            app_data_dir: None,
            log_file: None,
            add_dirs: Vec::new(),
            mcp_servers: Vec::new(),
            system_prompt_append: None,
            strip_ferro_env: true,
            extra_env: Vec::new(),
        }
    }

    /// Validate all launch invariants before spawning any child process or sending protocol
    /// frames.
    pub fn validate(&self) -> Result<(), AcpClientError> {
        if self.binary.as_os_str().is_empty() {
            return Err(AcpClientError::InvalidConfig(
                "ACP binary path must not be empty".to_owned(),
            ));
        }
        if self.binary.as_os_str().as_encoded_bytes().contains(&b'\0') {
            return Err(AcpClientError::InvalidConfig(
                "ACP binary path must not contain NUL bytes".to_owned(),
            ));
        }

        let _ = self.cwd_str()?;

        for dir in &self.add_dirs {
            validate_absolute_utf8_path("add_dirs[]", dir)?;
        }
        if let Some(dir) = &self.gemini_dir {
            validate_nonempty_utf8_path("gemini_dir", dir)?;
        }
        if let Some(dir) = &self.app_data_dir {
            validate_nonempty_utf8_path("app_data_dir", dir)?;
        }
        if let Some(file) = &self.log_file {
            validate_nonempty_utf8_path("log_file", file)?;
        }

        if !self.mcp_servers.iter().all(Value::is_object) {
            return Err(AcpClientError::InvalidConfig(
                "`mcp_servers` entries must all be JSON objects".to_owned(),
            ));
        }

        for (key, value) in &self.extra_env {
            if key.is_empty()
                || key.contains('=')
                || key.contains('\0')
                || key.chars().any(char::is_control)
            {
                return Err(AcpClientError::InvalidConfig(format!(
                    "invalid environment variable key `{key}`"
                )));
            }
            if value.contains('\0') {
                return Err(AcpClientError::InvalidConfig(format!(
                    "environment variable `{key}` value must not contain NUL bytes"
                )));
            }
        }

        Ok(())
    }

    /// Borrow `cwd` as a validated, absolute, control-character-free UTF-8 string.
    pub fn cwd_str(&self) -> Result<&str, AcpClientError> {
        validate_absolute_utf8_path("cwd", &self.cwd)
    }

    /// Return a sanitized read-only clone suitable for isolated `session/load` replay probes.
    ///
    /// Resets `posture` to [`AcpLaunchPosture::Default`] (never propagating
    /// `--dangerously-skip-permissions`) and clears `mcp_servers`, `log_file`, and
    /// `system_prompt_append`.
    pub fn sanitized_for_read_only_replay(&self) -> Self {
        let mut sanitized = self.clone();
        sanitized.posture = AcpLaunchPosture::Default;
        sanitized.mcp_servers.clear();
        sanitized.log_file = None;
        sanitized.system_prompt_append = None;
        sanitized
    }

    /// Render the complete CLI argument vector passed to `self.binary`.
    ///
    /// Always starts with `posture.acp_cli_args(sandbox)` (`["acp", "--stdio", ...]`) and NEVER
    /// emits `--dangerously-skip-permissions` unless `self.posture == AcpLaunchPosture::Bypass`.
    pub fn render_cli_args(&self) -> Result<Vec<String>, AcpClientError> {
        self.validate()?;
        let mut args = self.posture.acp_cli_args(self.sandbox);
        if self.disable_telemetry {
            args.push("--disable-telemetry".to_owned());
        }
        if !self.include_default_customizations {
            args.push("--include-default-customizations=false".to_owned());
        }
        if let Some(dir) = &self.gemini_dir {
            args.push("--gemini-dir".to_owned());
            args.push(validate_nonempty_utf8_path("gemini_dir", dir)?.to_owned());
        }
        if let Some(dir) = &self.app_data_dir {
            args.push("--app-data-dir".to_owned());
            args.push(validate_nonempty_utf8_path("app_data_dir", dir)?.to_owned());
        }
        if let Some(file) = &self.log_file {
            args.push("--log-file".to_owned());
            args.push(validate_nonempty_utf8_path("log_file", file)?.to_owned());
        }
        for dir in &self.add_dirs {
            args.push("--add-dir".to_owned());
            args.push(validate_absolute_utf8_path("add_dirs[]", dir)?.to_owned());
        }
        Ok(args)
    }

    /// Construct the child environment from `inherited`, optionally stripping FerroLoop
    /// environment variables (`AGENT_*`, `FL_*`, `FERRO*`), applying `extra_env`, and
    /// unconditionally setting `AGY_CLI_DISABLE_AUTO_UPDATE=true`.
    pub fn build_child_env<I>(
        &self,
        inherited: I,
    ) -> Result<Vec<(OsString, OsString)>, AcpClientError>
    where
        I: IntoIterator<Item = (OsString, OsString)>,
    {
        self.validate()?;
        let mut env: Vec<(OsString, OsString)> = Vec::new();
        for (key, value) in inherited {
            if self.strip_ferro_env && is_ferro_env_os_key(&key) {
                continue;
            }
            if key == OsStr::new(ACP_AUTO_UPDATE_DISABLE_ENV.0) {
                continue;
            }
            env.push((key, value));
        }

        for (key, value) in &self.extra_env {
            let os_key = OsString::from(key);
            env.retain(|(existing, _)| existing != &os_key);
            env.push((os_key, OsString::from(value)));
        }

        let auto_key = OsString::from(ACP_AUTO_UPDATE_DISABLE_ENV.0);
        env.retain(|(existing, _)| existing != &auto_key);
        env.push((auto_key, OsString::from(ACP_AUTO_UPDATE_DISABLE_ENV.1)));
        Ok(env)
    }
}

/// Returns `true` for FerroLoop environment variable keys stripped when `strip_ferro_env == true`.
pub fn is_ferro_env_key(key: &str) -> bool {
    key.starts_with("AGENT_") || key.starts_with("FL_") || key.starts_with("FERRO")
}

fn is_ferro_env_os_key(key: &OsStr) -> bool {
    let bytes = key.as_encoded_bytes();
    bytes.starts_with(b"AGENT_") || bytes.starts_with(b"FL_") || bytes.starts_with(b"FERRO")
}

fn validate_absolute_utf8_path<'a>(
    field: &'static str,
    path: &'a Path,
) -> Result<&'a str, AcpClientError> {
    if !path.is_absolute() {
        return Err(AcpClientError::InvalidConfig(format!(
            "`{field}` must be an absolute path: `{}`",
            path.display()
        )));
    }
    validate_nonempty_utf8_path(field, path)
}

fn validate_nonempty_utf8_path<'a>(
    field: &'static str,
    path: &'a Path,
) -> Result<&'a str, AcpClientError> {
    let s = path
        .to_str()
        .ok_or_else(|| AcpClientError::InvalidConfig(format!("`{field}` must be valid UTF-8")))?;
    if s.trim().is_empty() || s.chars().any(char::is_control) {
        return Err(AcpClientError::InvalidConfig(format!(
            "`{field}` must be non-empty without control characters"
        )));
    }
    Ok(s)
}

/// Read one NDJSON line while enforcing `max_bytes` **before** unbounded memory allocation.
///
/// Unlike [`BufRead::read_line`], this never reads an unbounded line into memory: if a frame
/// exceeds `max_bytes` (excluding the trailing `\n` or `\r\n`), it returns
/// [`AcpProtocolError::FrameTooLarge`] immediately without buffering the oversize payload.
pub fn read_bounded_line<R: BufRead + ?Sized>(
    reader: &mut R,
    max_bytes: usize,
) -> Result<Option<String>, AcpClientError> {
    // Allow up to `max_bytes + 1` bytes in `buf` while streaming so a `max_bytes` payload
    // split right before `\r\n` can still be recognized without false rejection.
    let soft_limit = max_bytes.saturating_add(1);
    let mut buf = Vec::new();

    loop {
        let chunk = match reader.fill_buf() {
            Ok(c) => c,
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => {
                return Err(AcpClientError::Transport(format!(
                    "failed reading ACP frame: {err}"
                )));
            }
        };

        if chunk.is_empty() {
            if buf.is_empty() {
                return Ok(None);
            }
            if buf.last() == Some(&b'\r') {
                buf.pop();
            }
            if buf.len() > max_bytes {
                return Err(AcpClientError::Protocol(AcpProtocolError::FrameTooLarge {
                    bytes: buf.len(),
                    max_bytes,
                }));
            }
            let line = String::from_utf8(buf).map_err(|_| {
                AcpClientError::Protocol(AcpProtocolError::InvalidFrame(
                    "ACP frame is not valid UTF-8".to_owned(),
                ))
            })?;
            return Ok(Some(line));
        }

        if let Some(newline_pos) = chunk.iter().position(|&b| b == b'\n') {
            let segment = &chunk[..newline_pos];
            let ends_with_cr = if let Some(&last) = segment.last() {
                last == b'\r'
            } else {
                buf.last() == Some(&b'\r')
            };
            let effective_len = buf
                .len()
                .saturating_add(segment.len())
                .saturating_sub(usize::from(ends_with_cr));

            if effective_len > max_bytes {
                reader.consume(newline_pos + 1);
                return Err(AcpClientError::Protocol(AcpProtocolError::FrameTooLarge {
                    bytes: effective_len,
                    max_bytes,
                }));
            }

            buf.extend_from_slice(segment);
            reader.consume(newline_pos + 1);
            if buf.last() == Some(&b'\r') {
                buf.pop();
            }

            let line = String::from_utf8(buf).map_err(|_| {
                AcpClientError::Protocol(AcpProtocolError::InvalidFrame(
                    "ACP frame is not valid UTF-8".to_owned(),
                ))
            })?;
            return Ok(Some(line));
        }

        let projected = buf.len().saturating_add(chunk.len());
        if projected > soft_limit || (projected == soft_limit && chunk.last() != Some(&b'\r')) {
            let chunk_len = chunk.len();
            reader.consume(chunk_len);
            return Err(AcpClientError::Protocol(AcpProtocolError::FrameTooLarge {
                bytes: projected,
                max_bytes,
            }));
        }

        buf.extend_from_slice(chunk);
        let chunk_len = chunk.len();
        reader.consume(chunk_len);
    }
}

/// Process lifecycle and liveness handle behind an [`AcpTransport`].
pub trait AcpProcessControl: fmt::Debug + Send + Sync {
    /// Returns `true` while the underlying ACP server process/endpoint is still alive.
    fn is_alive(&self) -> bool;

    /// Non-blocking check returning `true` once the supervised process is known to have exited.
    ///
    /// Must NEVER block on teardown locks so `SessionObserver::observe` stays non-blocking during
    /// shutdown.
    fn is_exited_nonblocking(&self) -> bool {
        !self.is_alive()
    }

    /// OS PID of the supervised child process, when backed by a real subprocess.
    fn pid(&self) -> Option<u32> {
        None
    }

    /// Snapshot of the bounded stderr ring buffer (up to 64 KiB) for diagnostics.
    fn stderr_tail(&self) -> String {
        String::new()
    }

    /// Optional write-deadline hint honored by non-blocking stdio transports.
    fn set_write_deadline(&self, _deadline: Option<Instant>) {}

    /// Signal any in-progress non-blocking write on this transport to abort promptly.
    fn abort_writes(&self) {}

    /// Test-only one-way notification fired after `WriterLease` publishes `full_line_written`
    /// for a complete permission response line (strictly before `after_write`).
    #[cfg(test)]
    fn on_permission_full_line_published(&self) {}

    /// Gracefully shut down and reap the underlying process (idempotent).
    fn shutdown(&self, grace: Duration);
}

/// Non-blocking read outcome returned by [`NonBlockingAcpReader::try_read`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TryReadStatus {
    /// Successfully read `n > 0` bytes into the caller's buffer without blocking.
    Bytes(usize),
    /// Reached clean end-of-stream (`0` bytes from underlying pipe/stream).
    Eof,
    /// No bytes are currently available without blocking (`EAGAIN` / `EWOULDBLOCK`).
    WouldBlock,
}

/// Platform-independent non-blocking byte reader for an ACP stdout stream.
pub trait NonBlockingAcpReader: Send {
    /// Attempt to read currently available bytes into `buf` without blocking.
    ///
    /// Implementations must retry on `EINTR` and map `EAGAIN`/`EWOULDBLOCK` to
    /// [`TryReadStatus::WouldBlock`].
    fn try_read(&mut self, buf: &mut [u8]) -> io::Result<TryReadStatus>;

    /// Non-blocking readiness check returning `true` when at least one byte, EOF, or a pipe error
    /// is immediately readable without consuming any bytes.
    fn is_readable_nonblocking(&self) -> io::Result<bool>;
}

/// Independent wakeup/readiness waiter paired with a [`NonBlockingAcpReader`].
///
/// Implementations MUST use a latched wake predicate so notify-before-wait is NEVER lost, and
/// MUST NEVER acquire `io_epoch` or `SessionState`.
pub trait AcpReadWaiter: Send + Sync {
    /// Block until the paired reader becomes readable (bytes, EOF, or error) OR [`Self::wake`]
    /// has been called since the previous wake consumption.
    ///
    /// Must latch pending wakes so notify-before-wait is never lost, and must never acquire
    /// `io_epoch` or `SessionState`.
    fn wait_readable(&self) -> io::Result<()>;

    /// Idempotently, non-blockingly wake a thread currently parked in (or about to enter)
    /// [`Self::wait_readable`]. Safe to call from `shutdown()` and after publication drains;
    /// must never acquire `io_epoch` or `SessionState`.
    fn wake(&self);

    /// Idempotently release any underlying OS descriptors or wake handles once the paired reader
    /// loop has exited permanently. Must never acquire `io_epoch` or `SessionState`.
    fn retire(&self) {}
}

/// Single-owner typed reader backing an [`AcpTransport`].
pub enum AcpTransportReader {
    /// Non-blocking transport supporting atomic `io_epoch` receive-vs-publish ordering.
    NonBlocking {
        reader: Box<dyn NonBlockingAcpReader>,
        waiter: Arc<dyn AcpReadWaiter>,
    },
    /// Deliberate blocking `BufRead` transport for custom `BufRead` test/compat coverage ONLY.
    ///
    /// Cannot enforce non-blocking receive-vs-publish ordering and is NEVER used as an implicit
    /// live fallback.
    Blocking(Box<dyn BufRead + Send>),
}

/// Bidirectional NDJSON transport paired with a process supervisor handle.
///
/// Works identically for real [`SupervisedStdioChild`] subprocesses and deterministic in-process
/// pipes in tests.
pub struct AcpTransport {
    reader: AcpTransportReader,
    pub writer: Box<dyn Write + Send>,
    pub control: Arc<dyn AcpProcessControl>,
    #[cfg(test)]
    handled_frame_observers: Vec<(usize, std::sync::mpsc::Sender<()>)>,
    #[cfg(test)]
    epoch_limits: Option<(usize, usize)>,
    #[cfg(test)]
    transcript_limits: Option<(usize, usize, usize)>,
}

impl AcpTransport {
    /// Construct a non-blocking [`AcpTransport`] supporting atomic `io_epoch` receive-vs-publish
    /// ordering.
    pub fn new_nonblocking(
        reader: Box<dyn NonBlockingAcpReader>,
        waiter: Arc<dyn AcpReadWaiter>,
        writer: Box<dyn Write + Send>,
        control: Arc<dyn AcpProcessControl>,
    ) -> Self {
        Self {
            reader: AcpTransportReader::NonBlocking { reader, waiter },
            writer,
            control,
            #[cfg(test)]
            handled_frame_observers: Vec::new(),
            #[cfg(test)]
            epoch_limits: None,
            #[cfg(test)]
            transcript_limits: None,
        }
    }

    /// Construct a blocking-`BufRead` [`AcpTransport`] strictly for deliberate custom `BufRead`
    /// test/compat coverage.
    ///
    /// Blocking `BufRead` transports CANNOT enforce non-blocking receive-vs-publish ordering
    /// (they are vulnerable to preemption between `fill_buf()` and sequence observation) and MUST
    /// NEVER be used as an implicit live transport fallback.
    pub fn from_blocking_reader(
        reader: Box<dyn BufRead + Send>,
        writer: Box<dyn Write + Send>,
        control: Arc<dyn AcpProcessControl>,
    ) -> Self {
        Self {
            reader: AcpTransportReader::Blocking(reader),
            writer,
            control,
            #[cfg(test)]
            handled_frame_observers: Vec::new(),
            #[cfg(test)]
            epoch_limits: None,
            #[cfg(test)]
            transcript_limits: None,
        }
    }

    /// Returns `true` when this transport uses the non-blocking `io_epoch` reader architecture.
    pub fn is_nonblocking(&self) -> bool {
        matches!(self.reader, AcpTransportReader::NonBlocking { .. })
    }

    pub(crate) fn into_parts(
        self,
    ) -> (
        AcpTransportReader,
        Box<dyn Write + Send>,
        Arc<dyn AcpProcessControl>,
    ) {
        (self.reader, self.writer, self.control)
    }

    #[cfg(test)]
    pub(crate) fn notify_after_handled_frames(
        &mut self,
        target_frames: usize,
        tx: std::sync::mpsc::Sender<()>,
    ) {
        self.handled_frame_observers.push((target_frames, tx));
    }

    #[cfg(test)]
    pub(crate) fn take_handled_frame_observers(
        &mut self,
    ) -> Vec<(usize, std::sync::mpsc::Sender<()>)> {
        std::mem::take(&mut self.handled_frame_observers)
    }

    #[cfg(test)]
    pub(crate) fn set_epoch_limits_for_test(
        &mut self,
        max_pre_publish_drain_bytes: usize,
        max_epoch_queue_bytes: usize,
    ) {
        self.epoch_limits = Some((max_pre_publish_drain_bytes, max_epoch_queue_bytes));
    }

    #[cfg(test)]
    pub(crate) fn take_epoch_limits_for_test(&mut self) -> Option<(usize, usize)> {
        self.epoch_limits.take()
    }

    #[cfg(test)]
    pub(crate) fn set_transcript_limits_for_test(
        &mut self,
        max_entries: usize,
        max_entry_bytes: usize,
        max_total_bytes: usize,
    ) {
        self.transcript_limits = Some((max_entries, max_entry_bytes, max_total_bytes));
    }

    #[cfg(test)]
    pub(crate) fn take_transcript_limits_for_test(&mut self) -> Option<(usize, usize, usize)> {
        self.transcript_limits.take()
    }

    #[cfg(test)]
    pub(crate) fn map_blocking_reader(
        &mut self,
        f: impl FnOnce(Box<dyn BufRead + Send>) -> Box<dyn BufRead + Send>,
    ) {
        let placeholder: Box<dyn BufRead + Send> = Box::new(io::Cursor::new(Vec::<u8>::new()));
        let current =
            std::mem::replace(&mut self.reader, AcpTransportReader::Blocking(placeholder));
        match current {
            AcpTransportReader::Blocking(inner) => {
                self.reader = AcpTransportReader::Blocking(f(inner));
            }
            nonblocking => {
                self.reader = nonblocking;
                panic!("map_blocking_reader called on a non-blocking AcpTransport");
            }
        }
    }
}

impl fmt::Debug for AcpTransport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AcpTransport")
            .field("nonblocking", &self.is_nonblocking())
            .field("control", &self.control)
            .finish_non_exhaustive()
    }
}

#[cfg(unix)]
fn set_fd_nonblocking(fd: std::os::unix::io::RawFd, label: &str) -> Result<(), AcpClientError> {
    // SAFETY: `fcntl(F_GETFL/F_SETFL)` on our own valid owned pipe FD enables `O_NONBLOCK`.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags < 0 {
        return Err(AcpClientError::Transport(format!(
            "failed reading {label} flags: {}",
            io::Error::last_os_error()
        )));
    }
    if unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
        return Err(AcpClientError::Transport(format!(
            "failed setting O_NONBLOCK on {label}: {}",
            io::Error::last_os_error()
        )));
    }
    Ok(())
}

#[cfg(all(
    unix,
    not(any(
        target_os = "linux",
        target_os = "android",
        target_os = "freebsd",
        target_os = "dragonfly",
        target_os = "netbsd",
        target_os = "openbsd"
    ))
))]
fn unix_cloexec_spawn_lock() -> &'static std::sync::RwLock<()> {
    static UNIX_CLOEXEC_SPAWN_LOCK: std::sync::OnceLock<std::sync::RwLock<()>> =
        std::sync::OnceLock::new();
    UNIX_CLOEXEC_SPAWN_LOCK.get_or_init(|| std::sync::RwLock::new(()))
}

#[cfg(unix)]
fn create_cloexec_pipe(
    nonblocking: bool,
    label: &str,
) -> Result<(std::os::unix::io::OwnedFd, std::os::unix::io::OwnedFd), AcpClientError> {
    use std::os::unix::io::{FromRawFd, OwnedFd};

    let mut fds = [-1 as libc::c_int; 2];

    #[cfg(any(
        target_os = "linux",
        target_os = "android",
        target_os = "freebsd",
        target_os = "dragonfly",
        target_os = "netbsd",
        target_os = "openbsd"
    ))]
    {
        let flags = if nonblocking {
            libc::O_CLOEXEC | libc::O_NONBLOCK
        } else {
            libc::O_CLOEXEC
        };
        // SAFETY: `fds` points to a 2-element `c_int` array for `libc::pipe2`, setting
        // `O_CLOEXEC` (and optionally `O_NONBLOCK`) atomically so concurrent spawns cannot
        // inherit the pipe FDs.
        if unsafe { libc::pipe2(fds.as_mut_ptr(), flags) } != 0 {
            return Err(AcpClientError::Transport(format!(
                "failed creating {label}: {}",
                io::Error::last_os_error()
            )));
        }
        // SAFETY: `libc::pipe2` succeeded and returned two newly opened, unique FDs.
        let read_fd = unsafe { OwnedFd::from_raw_fd(fds[0]) };
        let write_fd = unsafe { OwnedFd::from_raw_fd(fds[1]) };
        Ok((read_fd, write_fd))
    }

    #[cfg(not(any(
        target_os = "linux",
        target_os = "android",
        target_os = "freebsd",
        target_os = "dragonfly",
        target_os = "netbsd",
        target_os = "openbsd"
    )))]
    {
        use std::os::unix::io::AsRawFd;

        let (read_fd, write_fd) = {
            // Serialize `pipe()` + `fcntl(FD_CLOEXEC)` against concurrent ACP `cmd.spawn()`
            // calls on Unix targets without atomic `pipe2(O_CLOEXEC)`.
            let _cloexec_guard = unix_cloexec_spawn_lock()
                .write()
                .unwrap_or_else(|e| e.into_inner());
            // SAFETY: `fds` points to a 2-element `c_int` array for `libc::pipe`.
            if unsafe { libc::pipe(fds.as_mut_ptr()) } != 0 {
                return Err(AcpClientError::Transport(format!(
                    "failed creating {label}: {}",
                    io::Error::last_os_error()
                )));
            }
            // Wrap immediately in `OwnedFd` for RAII drop so any `fcntl` error closes both FDs
            // cleanly while still holding `_cloexec_guard`.
            // SAFETY: `libc::pipe` succeeded and returned two newly opened, unique FDs.
            let read_fd = unsafe { OwnedFd::from_raw_fd(fds[0]) };
            let write_fd = unsafe { OwnedFd::from_raw_fd(fds[1]) };
            set_fd_cloexec(read_fd.as_raw_fd(), label)?;
            set_fd_cloexec(write_fd.as_raw_fd(), label)?;
            (read_fd, write_fd)
        };
        if nonblocking {
            set_fd_nonblocking(read_fd.as_raw_fd(), label)?;
            set_fd_nonblocking(write_fd.as_raw_fd(), label)?;
        }
        Ok((read_fd, write_fd))
    }
}

#[cfg(all(
    unix,
    not(any(
        target_os = "linux",
        target_os = "android",
        target_os = "freebsd",
        target_os = "dragonfly",
        target_os = "netbsd",
        target_os = "openbsd"
    ))
))]
fn set_fd_cloexec(fd: std::os::unix::io::RawFd, label: &str) -> Result<(), AcpClientError> {
    // SAFETY: `fcntl(F_GETFD/F_SETFD)` on our own valid owned pipe FD sets `FD_CLOEXEC`.
    let fd_flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
    if fd_flags < 0 {
        return Err(AcpClientError::Transport(format!(
            "failed reading {label} descriptor flags: {}",
            io::Error::last_os_error()
        )));
    }
    if unsafe { libc::fcntl(fd, libc::F_SETFD, fd_flags | libc::FD_CLOEXEC) } < 0 {
        return Err(AcpClientError::Transport(format!(
            "failed setting FD_CLOEXEC on {label}: {}",
            io::Error::last_os_error()
        )));
    }
    Ok(())
}

#[cfg(unix)]
fn drain_nonblocking_fd(fd: std::os::unix::io::RawFd) {
    let mut scratch = [0u8; 64];
    loop {
        // SAFETY: `fd` is our valid owned non-blocking self-wake read pipe FD.
        let rc = unsafe { libc::read(fd, scratch.as_mut_ptr().cast(), scratch.len()) };
        if rc > 0 {
            continue;
        }
        if rc == 0 {
            return;
        }
        let err = io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::EINTR) {
            continue;
        }
        return;
    }
}

#[cfg(unix)]
pub(crate) struct UnixNonBlockingStdout {
    stdout: Arc<std::os::unix::io::OwnedFd>,
}

#[cfg(unix)]
impl NonBlockingAcpReader for UnixNonBlockingStdout {
    fn try_read(&mut self, buf: &mut [u8]) -> io::Result<TryReadStatus> {
        use std::os::unix::io::AsRawFd;

        if buf.is_empty() {
            return Ok(TryReadStatus::Bytes(0));
        }
        loop {
            // SAFETY: `self.stdout` is a valid owned non-blocking FD and `buf` is valid writable
            // memory for `buf.len()` bytes.
            let rc =
                unsafe { libc::read(self.stdout.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len()) };
            if rc > 0 {
                return Ok(TryReadStatus::Bytes(rc as usize));
            }
            if rc == 0 {
                return Ok(TryReadStatus::Eof);
            }
            let err = io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            if err.kind() == io::ErrorKind::WouldBlock
                || err.raw_os_error() == Some(libc::EAGAIN)
                || err.raw_os_error() == Some(libc::EWOULDBLOCK)
            {
                return Ok(TryReadStatus::WouldBlock);
            }
            return Err(err);
        }
    }

    fn is_readable_nonblocking(&self) -> io::Result<bool> {
        use std::os::unix::io::AsRawFd;

        loop {
            let mut pfd = libc::pollfd {
                fd: self.stdout.as_raw_fd(),
                events: libc::POLLIN | libc::POLLHUP,
                revents: 0,
            };
            // SAFETY: `pfd` points to one valid `pollfd` for our shared `Arc<OwnedFd>`.
            let rc = unsafe { libc::poll(&mut pfd, 1, 0) };
            if rc < 0 {
                let err = io::Error::last_os_error();
                if err.raw_os_error() == Some(libc::EINTR) {
                    continue;
                }
                return Err(err);
            }
            if (pfd.revents & libc::POLLNVAL) != 0 {
                return Err(io::Error::from_raw_os_error(libc::EBADF));
            }
            return Ok((pfd.revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR)) != 0);
        }
    }
}

#[cfg(unix)]
struct UnixWaiterFds {
    stdout: Arc<std::os::unix::io::OwnedFd>,
    wake_read: std::os::unix::io::OwnedFd,
    wake_write: std::os::unix::io::OwnedFd,
}

#[cfg(unix)]
pub(crate) struct UnixPipeReadWaiter {
    fds: Mutex<Option<Arc<UnixWaiterFds>>>,
}

#[cfg(unix)]
impl UnixPipeReadWaiter {
    fn write_wake_byte(fds: &UnixWaiterFds) {
        use std::os::unix::io::AsRawFd;

        let byte = [1u8; 1];
        loop {
            // SAFETY: `fds.wake_write` is a valid owned non-blocking pipe FD for the lifetime of
            // `fds`. The kernel pipe buffer inherently latches notify-before-wait;
            // `EAGAIN`/`EWOULDBLOCK` means unread wake bytes are already queued.
            let rc = unsafe {
                libc::write(fds.wake_write.as_raw_fd(), byte.as_ptr().cast(), byte.len())
            };
            if rc >= 0 {
                return;
            }
            let err = io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            return;
        }
    }
}

#[cfg(unix)]
impl AcpReadWaiter for UnixPipeReadWaiter {
    fn wait_readable(&self) -> io::Result<()> {
        use std::os::unix::io::AsRawFd;

        let Some(fds) = self.fds.lock().unwrap_or_else(|e| e.into_inner()).clone() else {
            return Err(io::Error::from_raw_os_error(libc::EBADF));
        };

        loop {
            let mut pfds = [
                libc::pollfd {
                    fd: fds.stdout.as_raw_fd(),
                    events: libc::POLLIN | libc::POLLHUP,
                    revents: 0,
                },
                libc::pollfd {
                    fd: fds.wake_read.as_raw_fd(),
                    events: libc::POLLIN,
                    revents: 0,
                },
            ];
            // SAFETY: `pfds` points to 2 valid `pollfd` entries whose FDs remain owned and open
            // for the entire lifetime of `fds`. Never locks `self.fds`, `io_epoch`, or
            // `SessionState` across `poll()`.
            let rc = unsafe { libc::poll(pfds.as_mut_ptr(), pfds.len() as libc::nfds_t, -1) };
            if rc < 0 {
                let err = io::Error::last_os_error();
                if err.raw_os_error() == Some(libc::EINTR) {
                    continue;
                }
                return Err(err);
            }
            if (pfds[1].revents & libc::POLLIN) != 0 {
                drain_nonblocking_fd(fds.wake_read.as_raw_fd());
            }
            if (pfds[0].revents & libc::POLLNVAL) != 0
                || (pfds[1].revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL)) != 0
            {
                return Err(io::Error::from_raw_os_error(libc::EBADF));
            }
            return Ok(());
        }
    }

    fn wake(&self) {
        let Some(fds) = self.fds.lock().unwrap_or_else(|e| e.into_inner()).clone() else {
            return;
        };
        Self::write_wake_byte(&fds);
    }

    fn retire(&self) {
        let taken = self.fds.lock().unwrap_or_else(|e| e.into_inner()).take();
        if let Some(fds) = taken {
            Self::write_wake_byte(&fds);
            drop(fds);
        }
    }
}

#[cfg(unix)]
fn unix_nonblocking_fd_reader_with_wake_pipe(
    fd: std::os::unix::io::OwnedFd,
    wake_read: std::os::unix::io::OwnedFd,
    wake_write: std::os::unix::io::OwnedFd,
) -> Result<(UnixNonBlockingStdout, Arc<UnixPipeReadWaiter>), AcpClientError> {
    use std::os::unix::io::AsRawFd;

    set_fd_nonblocking(fd.as_raw_fd(), "ACP stdout")?;

    let stdout = Arc::new(fd);
    let reader = UnixNonBlockingStdout {
        stdout: Arc::clone(&stdout),
    };
    let waiter = Arc::new(UnixPipeReadWaiter {
        fds: Mutex::new(Some(Arc::new(UnixWaiterFds {
            stdout,
            wake_read,
            wake_write,
        }))),
    });
    Ok((reader, waiter))
}

/// Wrap an owned Unix pipe/stdout FD in a non-blocking reader + self-wake `poll()` waiter.
#[cfg(all(unix, test))]
pub(crate) fn unix_nonblocking_fd_reader(
    fd: std::os::unix::io::OwnedFd,
) -> Result<(UnixNonBlockingStdout, Arc<UnixPipeReadWaiter>), AcpClientError> {
    let (wake_read, wake_write) = create_cloexec_pipe(true, "ACP stdout wake pipe")?;
    unix_nonblocking_fd_reader_with_wake_pipe(fd, wake_read, wake_write)
}

#[cfg(all(unix, test))]
pub(crate) fn test_unix_cloexec_pipe() -> (std::os::unix::io::OwnedFd, std::os::unix::io::OwnedFd) {
    create_cloexec_pipe(false, "test pipe").expect("create test cloexec pipe")
}

/// Test-only lock preventing concurrent subprocess `fork()..exec()` windows in sibling unit tests
/// from transiently duplicating `O_CLOEXEC` pipe FDs across tests that assert immediate
/// `BrokenPipe` / `POLLHUP` upon local FD close.
#[cfg(all(unix, test))]
fn unix_test_fork_lock() -> &'static std::sync::RwLock<()> {
    static UNIX_TEST_FORK_LOCK: std::sync::OnceLock<std::sync::RwLock<()>> =
        std::sync::OnceLock::new();
    UNIX_TEST_FORK_LOCK.get_or_init(|| std::sync::RwLock::new(()))
}

/// Hold a shared read guard across Unix pipe-close tests so sibling tests' `Command::spawn()`
/// (`fork()..exec()`) cannot transiently retain an `O_CLOEXEC` FD reference past local `close()`.
#[cfg(all(unix, test))]
pub(crate) fn test_unix_pipe_no_fork_guard() -> std::sync::RwLockReadGuard<'static, ()> {
    unix_test_fork_lock()
        .read()
        .unwrap_or_else(|e| e.into_inner())
}

#[cfg(unix)]
struct NonBlockingChildStdin {
    inner: std::process::ChildStdin,
    deadline: Arc<Mutex<Option<Instant>>>,
    aborted: Arc<AtomicBool>,
}

#[cfg(unix)]
impl NonBlockingChildStdin {
    fn new(
        inner: std::process::ChildStdin,
        deadline: Arc<Mutex<Option<Instant>>>,
        aborted: Arc<AtomicBool>,
    ) -> Result<Self, AcpClientError> {
        use std::os::unix::io::AsRawFd;
        let fd = inner.as_raw_fd();
        // SAFETY: `fcntl(F_GETFL/F_SETFL)` on our own valid owned pipe FD enables non-blocking
        // writes so `poll(POLLOUT)` can enforce strict operation deadlines on wedged pipes.
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
        if flags < 0 {
            return Err(AcpClientError::Transport(format!(
                "failed reading ACP stdin flags: {}",
                io::Error::last_os_error()
            )));
        }
        if unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
            return Err(AcpClientError::Transport(format!(
                "failed setting O_NONBLOCK on ACP stdin: {}",
                io::Error::last_os_error()
            )));
        }
        Ok(Self {
            inner,
            deadline,
            aborted,
        })
    }
}

#[cfg(unix)]
impl Write for NonBlockingChildStdin {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        use std::os::unix::io::AsRawFd;

        if buf.is_empty() {
            return Ok(0);
        }
        loop {
            if self.aborted.load(Ordering::Acquire) {
                return Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "ACP stdin closed for shutdown",
                ));
            }
            match self.inner.write(buf) {
                Ok(n) => return Ok(n),
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                    if self.aborted.load(Ordering::Acquire) {
                        return Err(io::Error::new(
                            io::ErrorKind::BrokenPipe,
                            "ACP stdin closed for shutdown",
                        ));
                    }
                    let deadline = *self.deadline.lock().unwrap_or_else(|e| e.into_inner());
                    let timeout_ms: libc::c_int = match deadline {
                        Some(dl) => {
                            let now = Instant::now();
                            if now >= dl {
                                return Err(io::Error::new(
                                    io::ErrorKind::TimedOut,
                                    "timed out waiting for ACP stdin pipe writability",
                                ));
                            }
                            let slice = (dl - now).min(Duration::from_millis(25));
                            slice.as_millis().clamp(1, 25) as libc::c_int
                        }
                        None => 25,
                    };
                    let mut pfd = libc::pollfd {
                        fd: self.inner.as_raw_fd(),
                        events: libc::POLLOUT,
                        revents: 0,
                    };
                    // SAFETY: `pfd` points to a valid single `pollfd` for our owned stdin FD.
                    let rc = unsafe { libc::poll(&mut pfd, 1, timeout_ms) };
                    if rc < 0 {
                        let poll_err = io::Error::last_os_error();
                        if poll_err.kind() == io::ErrorKind::Interrupted {
                            continue;
                        }
                        return Err(poll_err);
                    }
                    if rc > 0
                        && (pfd.revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL)) != 0
                    {
                        return Err(io::Error::new(
                            io::ErrorKind::BrokenPipe,
                            "ACP stdin pipe closed or errored",
                        ));
                    }
                }
                Err(err) => return Err(err),
            }
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        if self.aborted.load(Ordering::Acquire) {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "ACP stdin closed for shutdown",
            ));
        }
        self.inner.flush()
    }
}

/// Supervised 1:1 stdio child process with Unix process-group isolation, bounded 64 KiB stderr
/// draining, non-blocking write deadlines, and kill-on-drop reaping.
pub struct SupervisedStdioChild {
    pid: u32,
    child: Mutex<Option<Child>>,
    shutdown_lock: Mutex<()>,
    exited: AtomicBool,
    exit_status: Mutex<Option<ExitStatus>>,
    write_deadline: Arc<Mutex<Option<Instant>>>,
    write_aborted: Arc<AtomicBool>,
    stderr_ring: Arc<Mutex<VecDeque<u8>>>,
    stderr_thread: Mutex<Option<JoinHandle<()>>>,
    stderr_done: Arc<(Mutex<bool>, Condvar)>,
}

impl fmt::Debug for SupervisedStdioChild {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SupervisedStdioChild")
            .field("pid", &self.pid)
            .field("exited", &self.exited.load(Ordering::Acquire))
            .finish_non_exhaustive()
    }
}

#[cfg(any(not(unix), test))]
const LIVE_STDIO_TRANSPORT_OP: &str = "live_stdio_transport";
#[cfg(any(not(unix), test))]
const UNQUALIFIED_WINDOWS_STDIO_REASON: &str = "bounded live ACP stdio writes require Unix non-blocking pipes; live Windows stdio is not yet qualified";

#[cfg(any(not(unix), test))]
pub(crate) fn unsupported_live_stdio_error() -> AcpClientError {
    AcpClientError::Unsupported {
        operation: LIVE_STDIO_TRANSPORT_OP.to_owned(),
        reason: UNQUALIFIED_WINDOWS_STDIO_REASON.to_owned(),
    }
}

impl SupervisedStdioChild {
    /// Spawn a supervised 1:1 ACP stdio subprocess according to `config`.
    pub fn spawn(config: &AcpLaunchConfig) -> Result<AcpTransport, AcpClientError> {
        config.validate()?;
        #[cfg(not(unix))]
        {
            Err(unsupported_live_stdio_error())
        }
        #[cfg(unix)]
        {
            Self::spawn_unix(config)
        }
    }

    #[cfg(unix)]
    fn spawn_unix(config: &AcpLaunchConfig) -> Result<AcpTransport, AcpClientError> {
        use std::os::unix::io::OwnedFd;
        use std::os::unix::process::CommandExt;
        use std::process::{Command, Stdio};

        let args = config.render_cli_args()?;
        let env = config.build_child_env(std::env::vars_os())?;
        // Create the fallible self-wake pipe strictly BEFORE spawning the subprocess so FD
        // exhaustion never spawns an orphan child.
        let (wake_read, wake_write) = create_cloexec_pipe(true, "ACP stdout wake pipe")?;

        let mut cmd = Command::new(&config.binary);
        cmd.args(&args)
            .current_dir(&config.cwd)
            .env_clear()
            .envs(env)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        // SAFETY: `setpgid(0, 0)` is async-signal-safe and places the spawned child into its
        // own process group so graceful shutdown and Drop can signal and reap the entire
        // subtree cleanly without affecting the parent's process group.
        unsafe {
            cmd.pre_exec(|| {
                if libc::setpgid(0, 0) != 0 {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            });
        }

        let mut child = {
            #[cfg(test)]
            let _test_fork_guard = unix_test_fork_lock()
                .write()
                .unwrap_or_else(|e| e.into_inner());
            #[cfg(not(any(
                target_os = "linux",
                target_os = "android",
                target_os = "freebsd",
                target_os = "dragonfly",
                target_os = "netbsd",
                target_os = "openbsd"
            )))]
            let _spawn_guard = unix_cloexec_spawn_lock()
                .read()
                .unwrap_or_else(|e| e.into_inner());
            cmd.spawn().map_err(|err| {
                AcpClientError::Transport(format!(
                    "failed to spawn ACP binary `{}`: {err}",
                    config.binary.display()
                ))
            })?
        };

        let pid = child.id();
        let Some(stdin) = child.stdin.take() else {
            kill_unreaped_process_group_and_reap(&mut child);
            return Err(AcpClientError::Transport(
                "spawned ACP process did not expose stdin pipe".to_owned(),
            ));
        };
        let Some(stdout) = child.stdout.take() else {
            kill_unreaped_process_group_and_reap(&mut child);
            return Err(AcpClientError::Transport(
                "spawned ACP process did not expose stdout pipe".to_owned(),
            ));
        };
        let Some(stderr) = child.stderr.take() else {
            kill_unreaped_process_group_and_reap(&mut child);
            return Err(AcpClientError::Transport(
                "spawned ACP process did not expose stderr pipe".to_owned(),
            ));
        };

        let write_deadline = Arc::new(Mutex::new(None));
        let write_aborted = Arc::new(AtomicBool::new(false));
        let writer: Box<dyn Write + Send> = match NonBlockingChildStdin::new(
            stdin,
            Arc::clone(&write_deadline),
            Arc::clone(&write_aborted),
        ) {
            Ok(w) => Box::new(w),
            Err(err) => {
                kill_unreaped_process_group_and_reap(&mut child);
                return Err(err);
            }
        };

        let (stdout_reader, stdout_waiter) = match unix_nonblocking_fd_reader_with_wake_pipe(
            OwnedFd::from(stdout),
            wake_read,
            wake_write,
        ) {
            Ok(pair) => pair,
            Err(err) => {
                kill_unreaped_process_group_and_reap(&mut child);
                return Err(err);
            }
        };

        let stderr_ring = Arc::new(Mutex::new(VecDeque::with_capacity(
            STDERR_RING_CAPACITY.min(4096),
        )));
        let ring_clone = Arc::clone(&stderr_ring);
        let stderr_done = Arc::new((Mutex::new(false), Condvar::new()));
        let stderr_done_clone = Arc::clone(&stderr_done);
        let stderr_thread = thread::Builder::new()
            .name(format!("acp-stderr-{pid}"))
            .spawn(move || {
                let _done_guard = ThreadDoneGuard::new(stderr_done_clone);
                drain_stderr_bounded(stderr, ring_clone, STDERR_RING_CAPACITY);
            })
            .map_err(|err| {
                kill_unreaped_process_group_and_reap(&mut child);
                AcpClientError::Transport(format!("failed to spawn stderr drainer thread: {err}"))
            })?;

        let supervisor = Arc::new(Self {
            pid,
            child: Mutex::new(Some(child)),
            shutdown_lock: Mutex::new(()),
            exited: AtomicBool::new(false),
            exit_status: Mutex::new(None),
            write_deadline,
            write_aborted,
            stderr_ring,
            stderr_thread: Mutex::new(Some(stderr_thread)),
            stderr_done,
        });

        Ok(AcpTransport::new_nonblocking(
            Box::new(stdout_reader),
            stdout_waiter,
            writer,
            supervisor,
        ))
    }

    fn poll_exit_locked(&self, child_slot: &mut Option<Child>) -> Option<ExitStatus> {
        let Some(child) = child_slot.as_mut() else {
            self.exited.store(true, Ordering::Release);
            return *self.exit_status.lock().unwrap_or_else(|e| e.into_inner());
        };
        #[cfg(unix)]
        {
            // Check exit status with WNOWAIT so we can kill any abandoned grandchildren in the
            // child's process group BEFORE reaping the leader (preventing PID/PGID recycling).
            if let Some(exited) = check_exited_unreaped(self.pid) {
                if !exited {
                    return None;
                }
                signal_process_group(self.pid, libc::SIGKILL);
            }
        }
        match child.try_wait() {
            Ok(Some(status)) => {
                *child_slot = None;
                self.exited.store(true, Ordering::Release);
                *self.exit_status.lock().unwrap_or_else(|e| e.into_inner()) = Some(status);
                Some(status)
            }
            Ok(None) => None,
            Err(err) if err.kind() == io::ErrorKind::Interrupted => None,
            Err(_) => {
                *child_slot = None;
                self.exited.store(true, Ordering::Release);
                None
            }
        }
    }

    fn wait_until_exit(&self, grace: Duration) -> bool {
        let deadline = Instant::now().checked_add(grace);
        loop {
            {
                let mut guard = self.child.lock().unwrap_or_else(|e| e.into_inner());
                if self.poll_exit_locked(&mut guard).is_some() || guard.is_none() {
                    return true;
                }
            }
            let Some(end) = deadline else {
                return false;
            };
            let now = Instant::now();
            if now >= end {
                return false;
            }
            let sleep_for = (end - now).min(Duration::from_millis(5));
            thread::sleep(sleep_for);
        }
    }

    fn terminate_and_reap(&self, grace: Duration) {
        self.write_aborted.store(true, Ordering::Release);
        let _sd_guard = self.shutdown_lock.lock().unwrap_or_else(|e| e.into_inner());

        if !self.wait_until_exit(grace) {
            #[cfg(unix)]
            {
                {
                    let guard = self.child.lock().unwrap_or_else(|e| e.into_inner());
                    if guard.is_some() {
                        signal_process_group(self.pid, libc::SIGTERM);
                    }
                }
                if !self.wait_until_exit(SIGTERM_ESCALATION_GRACE) {
                    let mut guard = self.child.lock().unwrap_or_else(|e| e.into_inner());
                    if guard.is_some() {
                        signal_process_group(self.pid, libc::SIGKILL);
                        if let Some(mut child) = guard.take() {
                            let _ = child.kill();
                            let status = child.wait().ok();
                            *self.exit_status.lock().unwrap_or_else(|e| e.into_inner()) = status;
                        }
                        self.exited.store(true, Ordering::Release);
                    }
                }
            }
            #[cfg(not(unix))]
            {
                let mut guard = self.child.lock().unwrap_or_else(|e| e.into_inner());
                if let Some(mut child) = guard.take() {
                    let _ = child.kill();
                    let status = child.wait().ok();
                    *self.exit_status.lock().unwrap_or_else(|e| e.into_inner()) = status;
                }
                self.exited.store(true, Ordering::Release);
            }
        }

        // Wait boundedly for the stderr drainer once the supervised child is reaped; detach if an
        // out-of-pgid descendant (e.g. `setsid`) kept the inherited pipe open.
        if let Some(handle) = self
            .stderr_thread
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
        {
            join_thread_bounded(handle, &self.stderr_done, PIPE_DRAIN_JOIN_GRACE);
        }
    }
}

impl AcpProcessControl for SupervisedStdioChild {
    fn is_alive(&self) -> bool {
        if self.exited.load(Ordering::Acquire) {
            return false;
        }
        match self.child.try_lock() {
            Ok(mut guard) => self.poll_exit_locked(&mut guard).is_none() && guard.is_some(),
            Err(_) => !self.exited.load(Ordering::Acquire),
        }
    }

    fn is_exited_nonblocking(&self) -> bool {
        self.exited.load(Ordering::Acquire)
    }

    fn pid(&self) -> Option<u32> {
        Some(self.pid)
    }

    fn stderr_tail(&self) -> String {
        let ring = self.stderr_ring.lock().unwrap_or_else(|e| e.into_inner());
        let bytes: Vec<u8> = ring.iter().copied().collect();
        String::from_utf8_lossy(&bytes).into_owned()
    }

    fn set_write_deadline(&self, deadline: Option<Instant>) {
        *self
            .write_deadline
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = deadline;
    }

    fn abort_writes(&self) {
        self.write_aborted.store(true, Ordering::Release);
    }

    fn shutdown(&self, grace: Duration) {
        self.terminate_and_reap(grace);
    }
}

impl Drop for SupervisedStdioChild {
    fn drop(&mut self) {
        self.terminate_and_reap(DEFAULT_SHUTDOWN_GRACE);
    }
}

#[cfg(any(unix, test))]
fn drain_stderr_bounded<R: Read>(mut reader: R, ring: Arc<Mutex<VecDeque<u8>>>, capacity: usize) {
    let mut chunk = [0u8; 4096];
    loop {
        match reader.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => push_bounded_bytes(&ring, &chunk[..n], capacity),
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }
}

#[cfg(any(unix, test))]
fn push_bounded_bytes(ring: &Mutex<VecDeque<u8>>, data: &[u8], capacity: usize) {
    if capacity == 0 || data.is_empty() {
        return;
    }
    let mut guard = ring.lock().unwrap_or_else(|e| e.into_inner());
    let slice = if data.len() > capacity {
        guard.clear();
        &data[data.len() - capacity..]
    } else {
        let overflow = guard
            .len()
            .saturating_add(data.len())
            .saturating_sub(capacity);
        if overflow > 0 {
            guard.drain(..overflow);
        }
        data
    };
    guard.extend(slice.iter().copied());
}

/// Convenience wrapper reading a frame bounded by the ACP protocol's [`MAX_FRAME_BYTES`].
pub fn read_acp_frame_line<R: BufRead + ?Sized>(
    reader: &mut R,
) -> Result<Option<String>, AcpClientError> {
    read_bounded_line(reader, MAX_FRAME_BYTES)
}

#[cfg(unix)]
fn signal_process_group(pid: u32, sig: libc::c_int) {
    if let Ok(pgid) = libc::pid_t::try_from(pid)
        && pgid > 0
    {
        // SAFETY: callers only invoke this while the process-group leader (`Child`) is held
        // unreaped under `self.child` or owned exclusively, so `pgid` cannot have been recycled
        // by the OS.
        unsafe {
            let _ = libc::kill(-pgid, sig);
        }
    }
}

#[cfg(unix)]
fn kill_unreaped_process_group_and_reap(child: &mut Child) {
    signal_process_group(child.id(), libc::SIGKILL);
    let _ = child.kill();
    let _ = child.wait();
}

#[cfg(unix)]
fn check_exited_unreaped(pid: u32) -> Option<bool> {
    let id = libc::id_t::try_from(pid).ok()?;
    let mut info: libc::siginfo_t;
    loop {
        info = unsafe { std::mem::zeroed() };
        // SAFETY: `info` is valid zero-initialized memory and `WNOWAIT | WNOHANG` queries our
        // unreaped child without reaping it.
        let rc = unsafe {
            libc::waitid(
                libc::P_PID,
                id,
                &mut info,
                libc::WEXITED | libc::WNOHANG | libc::WNOWAIT,
            )
        };
        if rc == 0 {
            break;
        }
        if io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
            continue;
        }
        return None;
    }
    #[cfg(any(
        target_os = "linux",
        target_os = "android",
        target_os = "netbsd",
        target_os = "openbsd"
    ))]
    // SAFETY: `waitid` sets `si_pid` to 0 when WNOHANG finds no state change and to the child's
    // PID when the child has exited.
    let si_pid = unsafe { info.si_pid() };
    #[cfg(not(any(
        target_os = "linux",
        target_os = "android",
        target_os = "netbsd",
        target_os = "openbsd"
    )))]
    let si_pid = info.si_pid;
    Some(si_pid != 0)
}

#[cfg(test)]
pub(crate) fn test_abs_path(subpath: &str) -> String {
    let trimmed = subpath.trim_start_matches('/');
    #[cfg(windows)]
    {
        format!("C:\\{}", trimmed.replace('/', "\\"))
    }
    #[cfg(not(windows))]
    {
        format!("/{trimmed}")
    }
}

#[cfg(test)]
mod tests {
    use std::io::{BufReader, Cursor};

    use ferrohost_contracts::VendorAdapterError;
    use serde_json::json;

    use super::*;

    struct TinyChunkReader {
        data: Vec<u8>,
        pos: usize,
        chunk_size: usize,
    }

    impl Read for TinyChunkReader {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            let remaining = self.data.len().saturating_sub(self.pos);
            let n = remaining.min(self.chunk_size).min(buf.len());
            buf[..n].copy_from_slice(&self.data[self.pos..self.pos + n]);
            self.pos += n;
            Ok(n)
        }
    }

    struct SingleShotThenPanicReader {
        payload: Option<Vec<u8>>,
    }

    impl Read for SingleShotThenPanicReader {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            let chunk = self
                .payload
                .take()
                .expect("read_bounded_line must reject non-CR max_bytes+1 immediately without a second read");
            let n = chunk.len().min(buf.len());
            buf[..n].copy_from_slice(&chunk[..n]);
            Ok(n)
        }
    }

    #[test]
    fn launch_config_validates_paths_renders_safe_args_and_strips_ferro_env() {
        let repo = test_abs_path("work/repo");
        let extra = test_abs_path("work/extra");
        let gemini = test_abs_path("tmp/gemini");
        let appdata = test_abs_path("tmp/appdata");
        let log_file = test_abs_path("tmp/acp.log");

        let mut cfg = AcpLaunchConfig::new(&repo);
        assert_eq!(cfg.binary, PathBuf::from("agy"));
        assert_eq!(cfg.posture, AcpLaunchPosture::Default);
        assert!(!cfg.sandbox);
        assert!(cfg.disable_telemetry);
        assert!(!cfg.include_default_customizations);
        assert!(cfg.strip_ferro_env);

        let args = cfg.render_cli_args().unwrap();
        assert_eq!(
            args,
            vec![
                "acp",
                "--stdio",
                "--disable-telemetry",
                "--include-default-customizations=false",
            ]
        );
        assert!(!args.iter().any(|a| a == "--dangerously-skip-permissions"));
        assert!(!args.iter().any(|a| a == "--sandbox"));

        // Non-bypass postures NEVER emit `--dangerously-skip-permissions`.
        for posture in [
            AcpLaunchPosture::Plan,
            AcpLaunchPosture::Default,
            AcpLaunchPosture::AcceptEdits,
        ] {
            cfg.posture = posture;
            let a = cfg.render_cli_args().unwrap();
            assert!(!a.iter().any(|arg| arg == "--dangerously-skip-permissions"));
        }

        // Bypass + sandbox + optional flags render cleanly.
        cfg.posture = AcpLaunchPosture::Bypass;
        cfg.sandbox = true;
        cfg.gemini_dir = Some(PathBuf::from(&gemini));
        cfg.app_data_dir = Some(PathBuf::from(&appdata));
        cfg.log_file = Some(PathBuf::from(&log_file));
        cfg.add_dirs = vec![PathBuf::from(&extra)];
        let full_args = cfg.render_cli_args().unwrap();
        assert!(full_args.contains(&"--sandbox".to_owned()));
        assert!(full_args.contains(&"--dangerously-skip-permissions".to_owned()));
        assert!(
            full_args
                .windows(2)
                .any(|w| w == ["--gemini-dir", gemini.as_str()])
        );
        assert!(
            full_args
                .windows(2)
                .any(|w| w == ["--app-data-dir", appdata.as_str()])
        );
        assert!(
            full_args
                .windows(2)
                .any(|w| w == ["--log-file", log_file.as_str()])
        );
        assert!(
            full_args
                .windows(2)
                .any(|w| w == ["--add-dir", extra.as_str()])
        );

        // Relative cwd and non-object mcp_servers are rejected.
        let rel = AcpLaunchConfig::new("relative/path");
        assert!(matches!(
            rel.validate(),
            Err(AcpClientError::InvalidConfig(_))
        ));
        let mut bad_mcp = AcpLaunchConfig::new(&repo);
        bad_mcp.mcp_servers = vec![json!("not-an-object")];
        assert!(matches!(
            bad_mcp.validate(),
            Err(AcpClientError::InvalidConfig(_))
        ));

        // Env stripping strips AGENT_*, FL_*, FERRO*, preserves PATH/HOME, and injects
        // AGY_CLI_DISABLE_AUTO_UPDATE=true even if extra_env tries to override it.
        let mut env_cfg = AcpLaunchConfig::new(&repo);
        env_cfg.extra_env = vec![
            ("CUSTOM_FLAG".into(), "1".into()),
            ("AGY_CLI_DISABLE_AUTO_UPDATE".into(), "false".into()),
        ];
        let inherited = vec![
            (OsString::from("PATH"), OsString::from("/usr/bin")),
            (OsString::from("HOME"), OsString::from("/home/tester")),
            (OsString::from("AGENT_ID"), OsString::from("ferris")),
            (OsString::from("FL_HUB_TOKEN"), OsString::from("secret")),
            (OsString::from("FERROLOOP_SOCK"), OsString::from("/tmp/s")),
            (OsString::from("FERROHOST_PID"), OsString::from("99")),
        ];
        let built = env_cfg.build_child_env(inherited).unwrap();
        let has = |k: &str| {
            built
                .iter()
                .find(|(key, _)| key == OsStr::new(k))
                .map(|(_, v)| v.to_str().unwrap())
        };
        assert_eq!(has("PATH"), Some("/usr/bin"));
        assert_eq!(has("HOME"), Some("/home/tester"));
        assert_eq!(has("CUSTOM_FLAG"), Some("1"));
        assert_eq!(has("AGY_CLI_DISABLE_AUTO_UPDATE"), Some("true"));
        assert_eq!(has("AGENT_ID"), None);
        assert_eq!(has("FL_HUB_TOKEN"), None);
        assert_eq!(has("FERROLOOP_SOCK"), None);
        assert_eq!(has("FERROHOST_PID"), None);
    }

    #[test]
    fn read_bounded_line_enforces_exact_cap_without_unbounded_allocation() {
        // Exact boundary with `\n` and `\r\n` succeeds even across tiny 3-byte chunks.
        let exact_lf = format!("{}\n", "a".repeat(16));
        let mut r1 = BufReader::with_capacity(
            3,
            TinyChunkReader {
                data: exact_lf.into_bytes(),
                pos: 0,
                chunk_size: 3,
            },
        );
        assert_eq!(
            read_bounded_line(&mut r1, 16).unwrap(),
            Some("a".repeat(16))
        );
        assert_eq!(read_bounded_line(&mut r1, 16).unwrap(), None);

        let exact_crlf = format!("{}\r\n", "b".repeat(16));
        let mut r2 = BufReader::with_capacity(
            3,
            TinyChunkReader {
                data: exact_crlf.into_bytes(),
                pos: 0,
                chunk_size: 3,
            },
        );
        assert_eq!(
            read_bounded_line(&mut r2, 16).unwrap(),
            Some("b".repeat(16))
        );

        // `max_bytes + 1` fails with FrameTooLarge.
        let over_lf = format!("{}\n", "c".repeat(17));
        let mut r3 = Cursor::new(over_lf.into_bytes());
        assert!(matches!(
            read_bounded_line(&mut r3, 16),
            Err(AcpClientError::Protocol(AcpProtocolError::FrameTooLarge {
                bytes: 17,
                max_bytes: 16,
            }))
        ));

        // Unterminated oversize stream fails early without reading the whole stream.
        let huge = vec![b'x'; 10_000];
        let mut r4 = BufReader::with_capacity(
            8,
            TinyChunkReader {
                data: huge,
                pos: 0,
                chunk_size: 8,
            },
        );
        assert!(matches!(
            read_bounded_line(&mut r4, 16),
            Err(AcpClientError::Protocol(
                AcpProtocolError::FrameTooLarge { .. }
            ))
        ));
        assert!(
            r4.get_ref().pos < 100,
            "stopped reading early at {}",
            r4.get_ref().pos
        );

        // Unterminated `max_bytes + 1` buffer whose last byte is NOT `\r` fails immediately
        // without waiting for another read!
        let mut r_immediate = BufReader::with_capacity(
            32,
            SingleShotThenPanicReader {
                payload: Some(vec![b'z'; 17]),
            },
        );
        assert!(matches!(
            read_bounded_line(&mut r_immediate, 16),
            Err(AcpClientError::Protocol(AcpProtocolError::FrameTooLarge {
                bytes: 17,
                max_bytes: 16,
            }))
        ));

        // Invalid UTF-8 is rejected cleanly.
        let mut bad_utf8 = Cursor::new(vec![0xff, 0xfe, b'\n']);
        assert!(matches!(
            read_bounded_line(&mut bad_utf8, 16),
            Err(AcpClientError::Protocol(AcpProtocolError::InvalidFrame(_)))
        ));
    }

    #[test]
    fn stderr_ring_buffer_retains_only_most_recent_capacity_bytes() {
        let ring = Arc::new(Mutex::new(VecDeque::new()));
        let mut data = Vec::new();
        data.extend(std::iter::repeat_n(b'A', 100));
        data.extend(std::iter::repeat_n(b'B', 30));
        drain_stderr_bounded(Cursor::new(data), Arc::clone(&ring), 64);

        let retained: Vec<u8> = ring.lock().unwrap().iter().copied().collect();
        assert_eq!(retained.len(), 64);
        assert_eq!(&retained[..34], &vec![b'A'; 34][..]);
        assert_eq!(&retained[34..], &vec![b'B'; 30][..]);
    }

    #[test]
    fn sanitized_for_read_only_replay_strips_privileged_and_mutating_fields() {
        let repo = test_abs_path("work/repo");
        let binary = test_abs_path("usr/local/bin/agy");
        let gemini = test_abs_path("tmp/gemini");
        let appdata = test_abs_path("tmp/appdata");
        let log_file = test_abs_path("tmp/live-session.log");
        let extra = test_abs_path("work/extra");

        let mut cfg = AcpLaunchConfig::new(&repo);
        cfg.binary = PathBuf::from(&binary);
        cfg.posture = AcpLaunchPosture::Bypass;
        cfg.sandbox = true;
        cfg.gemini_dir = Some(PathBuf::from(&gemini));
        cfg.app_data_dir = Some(PathBuf::from(&appdata));
        cfg.log_file = Some(PathBuf::from(&log_file));
        cfg.add_dirs = vec![PathBuf::from(&extra)];
        cfg.mcp_servers = vec![json!({ "name": "fs", "command": "mcp-fs" })];
        cfg.system_prompt_append = Some("Custom instructions".to_owned());
        cfg.extra_env = vec![("PROFILE".to_owned(), "work".to_owned())];

        let sanitized = cfg.sanitized_for_read_only_replay();
        assert_eq!(sanitized.posture, AcpLaunchPosture::Default);
        assert!(sanitized.mcp_servers.is_empty());
        assert_eq!(sanitized.log_file, None);
        assert_eq!(sanitized.system_prompt_append, None);

        // Storage/workspace discovery fields are preserved so `session/load` finds the session.
        assert_eq!(sanitized.binary, cfg.binary);
        assert_eq!(sanitized.cwd, cfg.cwd);
        assert_eq!(sanitized.sandbox, cfg.sandbox);
        assert_eq!(sanitized.gemini_dir, cfg.gemini_dir);
        assert_eq!(sanitized.app_data_dir, cfg.app_data_dir);
        assert_eq!(sanitized.add_dirs, cfg.add_dirs);
        assert_eq!(sanitized.extra_env, cfg.extra_env);

        let args = sanitized.render_cli_args().unwrap();
        assert!(!args.iter().any(|a| a == "--dangerously-skip-permissions"));
        assert!(!args.iter().any(|a| a == "--log-file"));
        assert!(args.iter().any(|a| a == "--sandbox"));
        assert!(
            args.windows(2)
                .any(|w| w == ["--gemini-dir", gemini.as_str()])
        );
        assert!(
            args.windows(2)
                .any(|w| w == ["--app-data-dir", appdata.as_str()])
        );
    }

    #[test]
    fn non_unix_live_stdio_refusal_contract_is_explicit_and_typed() {
        let err = unsupported_live_stdio_error();
        assert_eq!(
            err,
            AcpClientError::Unsupported {
                operation: "live_stdio_transport".to_owned(),
                reason: "bounded live ACP stdio writes require Unix non-blocking pipes; live Windows stdio is not yet qualified".to_owned(),
            }
        );
        assert!(matches!(
            VendorAdapterError::from(err),
            VendorAdapterError::Unsupported {
                ref vendor,
                ref operation,
                ref reason,
            } if vendor == "antigravity"
                && operation == "live_stdio_transport"
                && reason.contains("Unix non-blocking pipes")
        ));

        #[cfg(not(unix))]
        {
            let cfg = AcpLaunchConfig::new(test_abs_path("work/repo"));
            let spawn_err = SupervisedStdioChild::spawn(&cfg).unwrap_err();
            assert_eq!(spawn_err, unsupported_live_stdio_error());
        }
    }

    #[cfg(unix)]
    #[test]
    fn unix_nonblocking_stdout_and_waiter_latch_notify_before_wait_and_read_nonblockingly() {
        let _no_fork = test_unix_pipe_no_fork_guard();
        let (read_fd, write_fd) = test_unix_cloexec_pipe();
        let mut writer = std::fs::File::from(write_fd);

        let (mut reader, waiter) = unix_nonblocking_fd_reader(read_fd).unwrap();

        // Empty pipe is non-blocking (`WouldBlock`) and not readable.
        assert!(!reader.is_readable_nonblocking().unwrap());
        let mut buf = [0u8; 32];
        assert_eq!(
            reader.try_read(&mut buf).unwrap(),
            TryReadStatus::WouldBlock
        );

        // Notify-before-wait MUST be latched by the self-wake pipe (never lost).
        waiter.wake();
        waiter.wake();
        waiter.wait_readable().unwrap();
        assert!(!reader.is_readable_nonblocking().unwrap());

        // Concurrent wake unblocks a thread parked inside `poll()`.
        let waiter_for_thread = Arc::clone(&waiter);
        let (entered_tx, entered_rx) = std::sync::mpsc::channel();
        let (woke_tx, woke_rx) = std::sync::mpsc::channel();
        let handle = thread::spawn(move || {
            entered_tx.send(()).unwrap();
            waiter_for_thread.wait_readable().unwrap();
            woke_tx.send(()).unwrap();
        });
        entered_rx.recv_timeout(Duration::from_secs(2)).unwrap();
        waiter.wake();
        woke_rx.recv_timeout(Duration::from_secs(2)).unwrap();
        handle.join().unwrap();

        // Writing bytes makes stdout readable and readable via `try_read`.
        writer.write_all(b"hello\n").unwrap();
        writer.flush().unwrap();
        assert!(reader.is_readable_nonblocking().unwrap());
        waiter.wait_readable().unwrap();
        assert_eq!(reader.try_read(&mut buf).unwrap(), TryReadStatus::Bytes(6));
        assert_eq!(&buf[..6], b"hello\n");
        assert_eq!(
            reader.try_read(&mut buf).unwrap(),
            TryReadStatus::WouldBlock
        );
        assert!(!reader.is_readable_nonblocking().unwrap());

        // Closing write end wakes `wait_readable()` via `POLLHUP` (even if a concurrent test's
        // `fork()` briefly duplicated the `O_CLOEXEC` write FD prior to `exec()`), then reports
        // `is_readable_nonblocking() == true` and `TryReadStatus::Eof`.
        drop(writer);
        waiter.wait_readable().unwrap();
        assert!(reader.is_readable_nonblocking().unwrap());
        assert_eq!(reader.try_read(&mut buf).unwrap(), TryReadStatus::Eof);

        // Retiring the waiter drops its stdout and self-wake FDs idempotently, makes subsequent
        // `wait_readable()` fail with `EBADF`, and keeps `wake()` a clean no-op.
        waiter.retire();
        waiter.retire();
        waiter.wake();
        let err = waiter.wait_readable().unwrap_err();
        assert_eq!(err.raw_os_error(), Some(libc::EBADF));
    }

    #[cfg(unix)]
    #[test]
    fn kill_unreaped_process_group_and_reap_kills_same_group_descendants() {
        use std::os::unix::io::{AsRawFd, OwnedFd};
        use std::os::unix::process::CommandExt;
        use std::process::{Command, Stdio};

        struct UnreapedChildGuard(Option<Child>);
        impl Drop for UnreapedChildGuard {
            fn drop(&mut self) {
                if let Some(mut child) = self.0.take() {
                    kill_unreaped_process_group_and_reap(&mut child);
                }
            }
        }

        let mut cmd = Command::new("/bin/sh");
        cmd.args([
            "-c",
            "exec 3<&0; (printf 'ready\\n'; exec cat <&3) & exec >/dev/null; exec cat <&3",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
        // SAFETY: `setpgid(0, 0)` is async-signal-safe and isolates the spawned shell and its
        // background worker in a fresh process group whose PGID equals `child.id()`.
        unsafe {
            cmd.pre_exec(|| {
                if libc::setpgid(0, 0) != 0 {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            });
        }

        let mut child = {
            let _test_fork_guard = unix_test_fork_lock()
                .write()
                .unwrap_or_else(|e| e.into_inner());
            cmd.spawn().expect("spawn isolated process group")
        };
        let stdin_keepalive = child.stdin.take().expect("stdin pipe");
        let stdout = child.stdout.take().expect("stdout pipe");
        let mut child_guard = UnreapedChildGuard(Some(child));
        let stdout_fd = OwnedFd::from(stdout);
        set_fd_nonblocking(stdout_fd.as_raw_fd(), "test stdout")
            .expect("set test stdout nonblocking");

        // Wait with a bounded byte buffer and strict deadline for `"ready\n"`, proving the
        // background same-group worker started and owns the stdout pipe write end.
        let startup_deadline = Instant::now() + Duration::from_secs(2);
        let mut ready_buf = [0u8; 64];
        let mut ready_len = 0usize;
        while &ready_buf[..ready_len] != b"ready\n" {
            let now = Instant::now();
            assert!(
                now < startup_deadline,
                "timed out waiting for background worker ready marker (read {:?})",
                String::from_utf8_lossy(&ready_buf[..ready_len])
            );
            let remaining = startup_deadline - now;
            let timeout_ms =
                remaining.as_millis().clamp(1, libc::c_int::MAX as u128) as libc::c_int;
            let mut pfd = libc::pollfd {
                fd: stdout_fd.as_raw_fd(),
                events: libc::POLLIN | libc::POLLHUP,
                revents: 0,
            };
            // SAFETY: `pfd` points to one valid `pollfd` for our owned `stdout_fd`.
            let poll_rc = unsafe { libc::poll(&mut pfd, 1, timeout_ms) };
            if poll_rc < 0 {
                let err = io::Error::last_os_error();
                if err.raw_os_error() == Some(libc::EINTR) {
                    continue;
                }
                panic!("poll waiting for worker ready marker failed: {err}");
            }
            if poll_rc == 0 {
                continue;
            }
            assert_eq!(
                pfd.revents & (libc::POLLERR | libc::POLLNVAL),
                0,
                "unexpected poll error revents={:#x} while waiting for worker startup",
                pfd.revents
            );
            loop {
                let dst = &mut ready_buf[ready_len..];
                if dst.is_empty() {
                    panic!(
                        "worker startup output exceeded {} bytes: {:?}",
                        ready_buf.len(),
                        String::from_utf8_lossy(&ready_buf[..ready_len])
                    );
                }
                // SAFETY: `stdout_fd` is a valid owned non-blocking FD and `dst` is valid
                // writable memory.
                let read_rc = unsafe {
                    libc::read(stdout_fd.as_raw_fd(), dst.as_mut_ptr().cast(), dst.len())
                };
                if read_rc > 0 {
                    ready_len += read_rc as usize;
                    assert!(
                        b"ready\n".starts_with(&ready_buf[..ready_len]),
                        "unexpected worker startup output: {:?}",
                        String::from_utf8_lossy(&ready_buf[..ready_len])
                    );
                    if ready_len == b"ready\n".len() {
                        break;
                    }
                    continue;
                }
                if read_rc == 0 {
                    panic!(
                        "stdout reached unexpected EOF during worker startup after {:?}",
                        String::from_utf8_lossy(&ready_buf[..ready_len])
                    );
                }
                let err = io::Error::last_os_error();
                if err.raw_os_error() == Some(libc::EINTR) {
                    continue;
                }
                if err.kind() == io::ErrorKind::WouldBlock
                    || err.raw_os_error() == Some(libc::EAGAIN)
                    || err.raw_os_error() == Some(libc::EWOULDBLOCK)
                {
                    break;
                }
                panic!("non-blocking read during worker startup failed: {err}");
            }
        }
        assert_eq!(&ready_buf[..ready_len], b"ready\n");

        // Confirm stdout is not yet at EOF while the background worker is alive holding it open.
        let mut probe = [0u8; 16];
        loop {
            // SAFETY: `stdout_fd` is a valid owned non-blocking FD and `probe` is valid writable
            // memory.
            let rc = unsafe {
                libc::read(
                    stdout_fd.as_raw_fd(),
                    probe.as_mut_ptr().cast(),
                    probe.len(),
                )
            };
            if rc < 0 {
                let err = io::Error::last_os_error();
                if err.raw_os_error() == Some(libc::EINTR) {
                    continue;
                }
                assert!(
                    err.kind() == io::ErrorKind::WouldBlock
                        || err.raw_os_error() == Some(libc::EAGAIN)
                        || err.raw_os_error() == Some(libc::EWOULDBLOCK),
                    "expected WouldBlock on live worker stdout, got {err}"
                );
                break;
            }
            panic!("expected worker stdout to remain open and idle before teardown, got rc={rc}");
        }

        // Disarm `UnreapedChildGuard` permanently BEFORE reaping so a subsequent assertion failure
        // can never signal a recycled PID or PGID; any surviving worker exits via stdin EOF when
        // `stdin_keepalive` drops on unwind.
        let mut child = child_guard
            .0
            .take()
            .expect("unreaped child must still be present before teardown");
        kill_unreaped_process_group_and_reap(&mut child);

        // Wait with a strict bounded deadline for stdout EOF while `stdin_keepalive` is STILL open.
        // Because the leader closed stdout (`exec >/dev/null`) and is reaped, EOF proves the
        // same-group worker exited and closed its FDs even under deferred PID 1 / subreaper
        // zombie reaping.
        let deadline = Instant::now() + Duration::from_secs(2);
        let mut sink = [0u8; 64];
        let mut saw_eof = false;
        while !saw_eof {
            let now = Instant::now();
            assert!(
                now < deadline,
                "same-group descendant kept stdout open past deadline after kill_unreaped_process_group_and_reap"
            );
            let remaining = deadline - now;
            let timeout_ms =
                remaining.as_millis().clamp(1, libc::c_int::MAX as u128) as libc::c_int;
            let mut pfd = libc::pollfd {
                fd: stdout_fd.as_raw_fd(),
                events: libc::POLLIN | libc::POLLHUP,
                revents: 0,
            };
            // SAFETY: `pfd` points to one valid `pollfd` for our owned `stdout_fd`.
            let poll_rc = unsafe { libc::poll(&mut pfd, 1, timeout_ms) };
            if poll_rc < 0 {
                let err = io::Error::last_os_error();
                if err.raw_os_error() == Some(libc::EINTR) {
                    continue;
                }
                panic!("poll waiting for worker stdout EOF failed: {err}");
            }
            if poll_rc == 0 {
                continue;
            }
            assert_eq!(
                pfd.revents & (libc::POLLERR | libc::POLLNVAL),
                0,
                "unexpected poll error revents={:#x} while waiting for worker stdout EOF",
                pfd.revents
            );
            loop {
                // SAFETY: `stdout_fd` is a valid owned non-blocking FD and `sink` is valid
                // writable memory.
                let read_rc = unsafe {
                    libc::read(stdout_fd.as_raw_fd(), sink.as_mut_ptr().cast(), sink.len())
                };
                if read_rc == 0 {
                    saw_eof = true;
                    break;
                }
                if read_rc > 0 {
                    panic!(
                        "unexpected trailing bytes on worker stdout during teardown: {:?}",
                        String::from_utf8_lossy(&sink[..read_rc as usize])
                    );
                }
                let err = io::Error::last_os_error();
                if err.raw_os_error() == Some(libc::EINTR) {
                    continue;
                }
                if err.kind() == io::ErrorKind::WouldBlock
                    || err.raw_os_error() == Some(libc::EAGAIN)
                    || err.raw_os_error() == Some(libc::EWOULDBLOCK)
                {
                    break;
                }
                panic!("non-blocking read waiting for worker stdout EOF failed: {err}");
            }
        }
        assert!(
            Instant::now() < deadline,
            "worker stdout EOF arrived after deadline"
        );

        drop(stdin_keepalive);
    }

    #[cfg(unix)]
    #[test]
    fn supervised_stdio_child_spawn_constructs_nonblocking_transport() {
        let mut cfg = AcpLaunchConfig::new("/tmp");
        cfg.binary = ["/usr/bin/true", "/bin/true"]
            .into_iter()
            .map(PathBuf::from)
            .find(|p| p.exists())
            .unwrap_or_else(|| PathBuf::from("true"));
        let transport = SupervisedStdioChild::spawn(&cfg).unwrap();
        assert!(
            transport.is_nonblocking(),
            "Unix SupervisedStdioChild::spawn must always return a non-blocking AcpTransport"
        );
        transport.control.shutdown(Duration::from_millis(50));
    }
}
