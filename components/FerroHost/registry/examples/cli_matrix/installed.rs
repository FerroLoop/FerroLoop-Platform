//! Opt-in Linux sampler. Only fixed help/version arguments can reach a vendor binary.

use std::env;
use std::fs::{self, DirBuilder};
use std::io::Read;
use std::os::fd::OwnedFd;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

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
    let result = capture(doctor, image, args, &home);
    fs::remove_dir_all(home).map_err(|_| "cleanup_error")?;
    result
}

fn capture(doctor: &dyn Doctor, image: &Path, args: &[&str], home: &Path) -> Observation {
    const LIMIT: u64 = 128 * 1024;
    let tmp = home.join("tmp");
    fs::create_dir(&tmp).map_err(|_| "workspace_error")?;
    let mut argv = vec![doctor.cli_binary_name().to_owned()];
    argv.extend(args.iter().map(|s| s.to_string()));
    let mut policy = Vec::new();
    doctor.apply_cli_update_policy(&mut argv, &mut policy);

    let (read, write) = UnixStream::pair().map_err(|_| "io_error")?;
    read.set_read_timeout(Some(Duration::from_secs(6)))
        .map_err(|_| "io_error")?;
    let stream = Stdio::from(OwnedFd::from(write));
    // agy writes both help screens to stderr. Discard diagnostics from every other probe.
    let (stdout, stderr) = if doctor.vendor_id() == "antigravity" && args != ["--version"] {
        (Stdio::null(), stream)
    } else {
        (stream, Stdio::null())
    };
    let mut child = Command::new("/usr/bin/timeout")
        .args(["--signal=KILL", "5s"])
        .arg(image)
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
    let mut bytes = Vec::new();
    let read = read.take(LIMIT + 1).read_to_end(&mut bytes);
    let status = child.wait().map_err(|_| "wait_failed")?;
    if bytes.len() > LIMIT as usize {
        return Err("output_limit");
    }
    if matches!(status.code(), None | Some(124 | 137)) {
        return Err("timeout");
    }
    if !status.success() {
        return Err("nonzero_exit");
    }
    read.map_err(|_| "io_error")?;
    String::from_utf8(bytes).map_err(|_| "malformed_output")
}
