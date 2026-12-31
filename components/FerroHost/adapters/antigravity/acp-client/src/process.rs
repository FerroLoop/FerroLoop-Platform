//! Supervised 1:1 stdio child process management, bounded NDJSON line reading, bounded stderr
//! draining, and pluggable transport abstraction for deterministic offline tests.

use std::collections::VecDeque;
use std::ffi::{OsStr, OsString};
use std::fmt;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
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

/// Default grace period after `SIGTERM` before escalating to `SIGKILL` on Unix.
#[cfg(unix)]
const SIGTERM_ESCALATION_GRACE: Duration = Duration::from_millis(250);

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
        if projected > soft_limit {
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

    /// OS PID of the supervised child process, when backed by a real subprocess.
    fn pid(&self) -> Option<u32> {
        None
    }

    /// Snapshot of the bounded stderr ring buffer (up to 64 KiB) for diagnostics.
    fn stderr_tail(&self) -> String {
        String::new()
    }

    /// Gracefully shut down and reap the underlying process (idempotent).
    fn shutdown(&self, grace: Duration);
}

/// Bidirectional NDJSON transport paired with a process supervisor handle.
///
/// Works identically for real [`SupervisedStdioChild`] subprocesses and deterministic in-process
/// pipes in tests.
pub struct AcpTransport {
    pub reader: Box<dyn BufRead + Send>,
    pub writer: Box<dyn Write + Send>,
    pub control: Arc<dyn AcpProcessControl>,
}

impl fmt::Debug for AcpTransport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AcpTransport")
            .field("control", &self.control)
            .finish_non_exhaustive()
    }
}

/// Supervised 1:1 stdio child process with Unix process-group isolation, bounded 64 KiB stderr
/// draining, and kill-on-drop reaping.
pub struct SupervisedStdioChild {
    pid: u32,
    child: Mutex<Option<Child>>,
    exited: AtomicBool,
    exit_status: Mutex<Option<ExitStatus>>,
    stderr_ring: Arc<Mutex<VecDeque<u8>>>,
    stderr_thread: Mutex<Option<JoinHandle<()>>>,
}

impl fmt::Debug for SupervisedStdioChild {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SupervisedStdioChild")
            .field("pid", &self.pid)
            .field("exited", &self.exited.load(Ordering::Acquire))
            .finish_non_exhaustive()
    }
}

impl SupervisedStdioChild {
    /// Spawn a supervised 1:1 ACP stdio subprocess according to `config`.
    pub fn spawn(config: &AcpLaunchConfig) -> Result<AcpTransport, AcpClientError> {
        let args = config.render_cli_args()?;
        let env = config.build_child_env(std::env::vars_os())?;

        let mut cmd = Command::new(&config.binary);
        cmd.args(&args)
            .current_dir(&config.cwd)
            .env_clear()
            .envs(env)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;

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
        }

        let mut child = cmd.spawn().map_err(|err| {
            AcpClientError::Transport(format!(
                "failed to spawn ACP binary `{}`: {err}",
                config.binary.display()
            ))
        })?;

        let pid = child.id();
        let stdin = child.stdin.take().ok_or_else(|| {
            AcpClientError::Transport("spawned ACP process did not expose stdin pipe".to_owned())
        })?;
        let stdout = child.stdout.take().ok_or_else(|| {
            AcpClientError::Transport("spawned ACP process did not expose stdout pipe".to_owned())
        })?;
        let stderr = child.stderr.take().ok_or_else(|| {
            AcpClientError::Transport("spawned ACP process did not expose stderr pipe".to_owned())
        })?;

        let stderr_ring = Arc::new(Mutex::new(VecDeque::with_capacity(
            STDERR_RING_CAPACITY.min(4096),
        )));
        let ring_clone = Arc::clone(&stderr_ring);
        let stderr_thread = thread::Builder::new()
            .name(format!("acp-stderr-{pid}"))
            .spawn(move || drain_stderr_bounded(stderr, ring_clone, STDERR_RING_CAPACITY))
            .map_err(|err| {
                // Best-effort reap if spawning the helper thread fails.
                let _ = child.kill();
                let _ = child.wait();
                AcpClientError::Transport(format!("failed to spawn stderr drainer thread: {err}"))
            })?;

        let supervisor = Arc::new(Self {
            pid,
            child: Mutex::new(Some(child)),
            exited: AtomicBool::new(false),
            exit_status: Mutex::new(None),
            stderr_ring,
            stderr_thread: Mutex::new(Some(stderr_thread)),
        });

        Ok(AcpTransport {
            reader: Box::new(BufReader::with_capacity(16 * 1024, stdout)),
            writer: Box::new(stdin),
            control: supervisor,
        })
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

    fn wait_until_exit_locked(&self, child_slot: &mut Option<Child>, grace: Duration) -> bool {
        let deadline = Instant::now().checked_add(grace);
        loop {
            if self.poll_exit_locked(child_slot).is_some() || child_slot.is_none() {
                return true;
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
        {
            let mut guard = self.child.lock().unwrap_or_else(|e| e.into_inner());
            if guard.is_some() && !self.wait_until_exit_locked(&mut guard, grace) {
                #[cfg(unix)]
                {
                    signal_process_group(self.pid, libc::SIGTERM);
                    if !self.wait_until_exit_locked(&mut guard, SIGTERM_ESCALATION_GRACE) {
                        signal_process_group(self.pid, libc::SIGKILL);
                        if let Some(mut child) = guard.take() {
                            let _ = child.kill();
                            let status = child.wait().ok();
                            *self.exit_status.lock().unwrap_or_else(|e| e.into_inner()) = status;
                        }
                        self.exited.store(true, Ordering::Release);
                    }
                }
                #[cfg(not(unix))]
                {
                    if let Some(mut child) = guard.take() {
                        let _ = child.kill();
                        let status = child.wait().ok();
                        *self.exit_status.lock().unwrap_or_else(|e| e.into_inner()) = status;
                    }
                    self.exited.store(true, Ordering::Release);
                }
            }
        }

        // Also send a final SIGKILL to any straggling process-group members on Unix only if
        // needed? No: never signal a PGID after reaping the leader! Wait: what if the leader
        // exited early on stdin EOF while a grandchild in the same PGID stayed alive?
        // Actually, before calling `wait()` when `grace` elapsed we already signaled `-pgid`.
        // Join the stderr drainer once the child is gone.
        if let Some(handle) = self
            .stderr_thread
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
        {
            let _ = handle.join();
        }
    }
}

impl AcpProcessControl for SupervisedStdioChild {
    fn is_alive(&self) -> bool {
        if self.exited.load(Ordering::Acquire) {
            return false;
        }
        let mut guard = self.child.lock().unwrap_or_else(|e| e.into_inner());
        self.poll_exit_locked(&mut guard).is_none() && guard.is_some()
    }

    fn pid(&self) -> Option<u32> {
        Some(self.pid)
    }

    fn stderr_tail(&self) -> String {
        let ring = self.stderr_ring.lock().unwrap_or_else(|e| e.into_inner());
        let bytes: Vec<u8> = ring.iter().copied().collect();
        String::from_utf8_lossy(&bytes).into_owned()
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
        // unreaped under `self.child`, so `pgid` cannot have been recycled by the OS.
        unsafe {
            let _ = libc::kill(-pgid, sig);
        }
    }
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
    #[cfg(any(target_os = "linux", target_os = "android"))]
    // SAFETY: on Linux, `waitid` sets `si_pid` to 0 when WNOHANG finds no state change and to
    // the child's PID when the child has exited.
    let si_pid = unsafe { info.si_pid() };
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    let si_pid = info.si_pid;
    Some(si_pid != 0)
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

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

    #[test]
    fn launch_config_validates_paths_renders_safe_args_and_strips_ferro_env() {
        let mut cfg = AcpLaunchConfig::new("/work/repo");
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
        cfg.gemini_dir = Some(PathBuf::from("/tmp/gemini"));
        cfg.app_data_dir = Some(PathBuf::from("/tmp/appdata"));
        cfg.log_file = Some(PathBuf::from("/tmp/acp.log"));
        cfg.add_dirs = vec![PathBuf::from("/work/extra")];
        let full_args = cfg.render_cli_args().unwrap();
        assert!(full_args.contains(&"--sandbox".to_owned()));
        assert!(full_args.contains(&"--dangerously-skip-permissions".to_owned()));
        assert!(
            full_args
                .windows(2)
                .any(|w| w == ["--gemini-dir", "/tmp/gemini"])
        );
        assert!(
            full_args
                .windows(2)
                .any(|w| w == ["--app-data-dir", "/tmp/appdata"])
        );
        assert!(
            full_args
                .windows(2)
                .any(|w| w == ["--log-file", "/tmp/acp.log"])
        );
        assert!(
            full_args
                .windows(2)
                .any(|w| w == ["--add-dir", "/work/extra"])
        );

        // Relative cwd and non-object mcp_servers are rejected.
        let rel = AcpLaunchConfig::new("relative/path");
        assert!(matches!(
            rel.validate(),
            Err(AcpClientError::InvalidConfig(_))
        ));
        let mut bad_mcp = AcpLaunchConfig::new("/work/repo");
        bad_mcp.mcp_servers = vec![json!("not-an-object")];
        assert!(matches!(
            bad_mcp.validate(),
            Err(AcpClientError::InvalidConfig(_))
        ));

        // Env stripping strips AGENT_*, FL_*, FERRO*, preserves PATH/HOME, and injects
        // AGY_CLI_DISABLE_AUTO_UPDATE=true even if extra_env tries to override it.
        let mut env_cfg = AcpLaunchConfig::new("/work/repo");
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
        let mut cfg = AcpLaunchConfig::new("/work/repo");
        cfg.binary = PathBuf::from("/usr/local/bin/agy");
        cfg.posture = AcpLaunchPosture::Bypass;
        cfg.sandbox = true;
        cfg.gemini_dir = Some(PathBuf::from("/tmp/gemini"));
        cfg.app_data_dir = Some(PathBuf::from("/tmp/appdata"));
        cfg.log_file = Some(PathBuf::from("/tmp/live-session.log"));
        cfg.add_dirs = vec![PathBuf::from("/work/extra")];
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
                .any(|w| w == ["--gemini-dir", "/tmp/gemini"])
        );
        assert!(
            args.windows(2)
                .any(|w| w == ["--app-data-dir", "/tmp/appdata"])
        );
    }
}
