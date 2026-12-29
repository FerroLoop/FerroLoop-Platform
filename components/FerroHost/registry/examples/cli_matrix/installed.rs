//! Opt-in Linux sampler. Only fixed help/version arguments can reach a vendor binary.

use std::env;
use std::fs::{self, DirBuilder};
use std::io::{ErrorKind, Read};
use std::os::fd::OwnedFd;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use ferrohost_contracts::Doctor;

type Observation = Result<String, &'static str>;

pub fn resolve(binary: &str) -> Option<PathBuf> {
    env::split_paths(&env::var_os("PATH")?)
        .filter(|dir| dir.is_absolute())
        .map(|dir| dir.join(binary))
        .find(|path| {
            path.metadata()
                .is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
        })?
        .canonicalize()
        .ok()
}

pub fn sample(doctor: &dyn Doctor, image: &Path, args: &[&str]) -> Observation {
    sample_with_timeout(doctor, image, args, Duration::from_secs(5))
}

pub fn sample_with_timeout(
    doctor: &dyn Doctor,
    image: &Path,
    args: &[&str],
    timeout: Duration,
) -> Observation {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let home = env::temp_dir()
        .canonicalize()
        .map_err(|_| "workspace_error")?
        .join(format!(
            "ferrohost-cli-matrix-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
    DirBuilder::new()
        .mode(0o700)
        .create(&home)
        .map_err(|_| "workspace_error")?;
    let result = capture(doctor, image, args, &home, timeout);
    fs::remove_dir_all(home).map_err(|_| "cleanup_error")?;
    result
}

fn capture(
    doctor: &dyn Doctor,
    image: &Path,
    args: &[&str],
    home: &Path,
    timeout: Duration,
) -> Observation {
    let tmp = home.join("tmp");
    fs::create_dir(&tmp).map_err(|_| "workspace_error")?;
    let mut argv = vec![doctor.cli_binary_name().to_owned()];
    argv.extend(args.iter().map(|s| s.to_string()));
    let mut policy = Vec::new();
    doctor.apply_cli_update_policy(&mut argv, &mut policy);

    let (read, write) = UnixStream::pair().map_err(|_| "io_error")?;
    let stream = Stdio::from(OwnedFd::from(write));
    // agy writes both help screens to stderr. Discard diagnostics from every other probe.
    let (stdout, stderr) = if doctor.vendor_id() == "antigravity" && args != ["--version"] {
        (Stdio::null(), stream)
    } else {
        (stream, Stdio::null())
    };
    let deadline = Instant::now() + timeout;
    let mut child = Command::new(image)
        .process_group(0)
        .args(&argv[1..])
        .current_dir(home)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", home)
        .env("TMPDIR", tmp)
        .env("NO_COLOR", "1")
        .envs(policy)
        .stdin(Stdio::null())
        .stdout(stdout)
        .stderr(stderr)
        .spawn()
        .map_err(|_| "spawn_failed")?;
    // Drop the reader before cleanup, including when a launcher exits and a
    // descendant inherits the stream. EOF alone does not imply process exit.
    let output = read_output(read, deadline);
    if output.is_ok() {
        while Instant::now() < deadline {
            if let Some(status) = child.try_wait().map_err(|_| "wait_failed")? {
                return if status.success() {
                    output
                } else {
                    Err("nonzero_exit")
                };
            }
            std::thread::sleep(
                deadline
                    .saturating_duration_since(Instant::now())
                    .min(Duration::from_millis(2)),
            );
        }
    }
    // SAFETY: process_group(0) made this child the group leader. We have
    // not reaped it, so its id cannot yet refer to another process group.
    unsafe { libc::killpg(child.id() as libc::pid_t, libc::SIGKILL) };
    child.wait().map_err(|_| "wait_failed")?;
    output.and(Err("timeout"))
}

fn read_output(mut stream: UnixStream, deadline: Instant) -> Observation {
    const LIMIT: usize = 128 * 1024;
    let mut bytes = Vec::new();
    let mut buf = [0; 8192];
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err("timeout");
        }
        stream
            .set_read_timeout(Some(remaining))
            .map_err(|_| "io_error")?;
        match stream.read(&mut buf) {
            Ok(0) => return String::from_utf8(bytes).map_err(|_| "malformed_output"),
            Ok(n) if bytes.len() + n > LIMIT => return Err("output_limit"),
            Ok(n) => bytes.extend_from_slice(&buf[..n]),
            Err(e)
                if matches!(
                    e.kind(),
                    ErrorKind::Interrupted | ErrorKind::TimedOut | ErrorKind::WouldBlock
                ) =>
            {
                continue;
            }
            Err(_) => return Err("io_error"),
        }
    }
}
