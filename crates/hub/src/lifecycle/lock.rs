//! Nonblocking, process-shared lifecycle ownership. Lock contents are diagnostics only.
//! Order: native file, optional tmux file, local mutex, store guard. Never unlink a lock.
use super::{LifecycleEnv, LifecycleError};
use fl_host_proto::HostEndpoint;
#[cfg(unix)]
use sha2::{Digest, Sha256};
use std::cell::RefCell;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

#[derive(Clone, Debug)]
struct RuntimePin {
    endpoint: HostEndpoint,
    tmux: Option<PathBuf>,
}
thread_local! {
    static RUNTIME_PIN: RefCell<Option<RuntimePin>> = const { RefCell::new(None) };
}

/// A thread-bound proof of ownership, borrowed by nested remodel operations.
#[derive(Debug)]
pub(crate) struct LifecycleFence {
    personas: Vec<String>,
    runtime: RuntimePin,
    files: Vec<File>,
    #[cfg(test)]
    paths: Vec<PathBuf>,
    // A scoped runtime pin must be dropped on its originating thread.
    _thread_bound: std::marker::PhantomData<std::rc::Rc<()>>,
}

pub(super) struct PinScope(Option<RuntimePin>, fl_wire::runtime_context::RuntimeScope);
impl Drop for PinScope {
    fn drop(&mut self) {
        let _ = &self.1;
        RUNTIME_PIN.with(|slot| *slot.borrow_mut() = self.0.take());
    }
}

pub(super) fn pinned_endpoint() -> Option<HostEndpoint> {
    RUNTIME_PIN.with_borrow(|pin| pin.as_ref().map(|p| p.endpoint.clone()))
}

impl LifecycleFence {
    #[cfg(test)]
    pub(super) fn acquire(
        env: &LifecycleEnv<'_>,
        persona: &str,
        operation: &str,
    ) -> Result<Self, LifecycleError> {
        Self::acquire_many(env, &[persona.to_string()], operation)
    }

    pub(super) fn acquire_many(
        env: &LifecycleEnv<'_>,
        personas: &[String],
        operation: &str,
    ) -> Result<Self, LifecycleError> {
        let endpoint = resolve_endpoint(env)?;
        let tmux = if (!env.isolate_lifecycle_runtime
            && std::env::var_os("FL_WIRE_TMUX_BIN").is_some())
            || env.runtime.requires_tmux_fence()
        {
            Some(resolve_tmux_socket(env)?)
        } else {
            None
        };
        Self::acquire_endpoints(
            endpoint,
            tmux,
            personas,
            operation,
            #[cfg(test)]
            |_| {},
        )
    }

    #[cfg(test)]
    pub(super) fn acquire_endpoint(
        endpoint: HostEndpoint,
        tmux: Option<PathBuf>,
        persona: &str,
        operation: &str,
    ) -> Result<Self, LifecycleError> {
        Self::acquire_endpoints(endpoint, tmux, &[persona.to_string()], operation, |_| {})
    }

    fn acquire_endpoints(
        endpoint: HostEndpoint,
        tmux: Option<PathBuf>,
        personas: &[String],
        operation: &str,
        #[cfg(test)] mut after_lock: impl FnMut(&File),
    ) -> Result<Self, LifecycleError> {
        let mut personas: Vec<String> = personas
            .iter()
            .map(|p| p.trim().to_ascii_lowercase())
            .collect();
        personas.sort();
        personas.dedup();
        for persona in &personas {
            fl_core::state::validate_slug(persona)
                .map_err(|e| LifecycleError::Invalid(format!("lifecycle persona: {e}")))?;
        }
        let endpoint = match &endpoint {
            HostEndpoint::Unix(path) => {
                #[cfg(unix)]
                if path.parent().is_some_and(|parent| {
                    parent
                        .symlink_metadata()
                        .is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound)
                }) {
                    // External-only operations can reach a fresh runtime before Host.
                    endpoint
                        .prepare_unix_socket_parent()
                        .map_err(|e| failure("endpoint parent", e))?;
                }
                HostEndpoint::unix(canonical_socket(path)?).map_err(|e| failure("endpoint", e))?
            }
            HostEndpoint::Windows { .. } => {
                return Err(failure(
                    "endpoint",
                    format!(
                        "secure lifecycle fencing is unsupported on platform {}",
                        std::env::consts::OS
                    ),
                ));
            }
        };
        let tmux = tmux.map(|p| canonical_socket(&p)).transpose()?;
        // Same-rank personas sort identically in every process: all native, then all tmux.
        let mut paths = Vec::new();
        if let HostEndpoint::Unix(socket) = &endpoint {
            for persona in &personas {
                paths.push(lock_path(socket, persona, "host")?);
            }
        }
        if let Some(socket) = &tmux {
            for persona in &personas {
                paths.push(lock_path(socket, persona, "tmux")?);
            }
        }
        // Arm rollback before acquiring any file. Closing a descriptor alone can
        // leave its lock in place if a concurrent fork still shares the description.
        let mut fence = Self {
            personas,
            runtime: RuntimePin { endpoint, tmux },
            files: Vec::with_capacity(paths.len()),
            #[cfg(test)]
            paths: Vec::new(),
            _thread_bound: std::marker::PhantomData,
        };
        for (index, path) in paths.iter().enumerate() {
            let mut file = safe_open(path)?;
            match file.try_lock() {
                Ok(()) => {}
                Err(std::fs::TryLockError::WouldBlock) => {
                    let mut detail = String::new();
                    let _ = (&mut file).take(512).read_to_string(&mut detail);
                    let detail = holder_diagnostic(&detail);
                    return Err(LifecycleError::Conflict(format!(
                        "lifecycle operation for `{}` is in progress; holder {}",
                        fence.personas[index % fence.personas.len()],
                        detail
                    )));
                }
                Err(std::fs::TryLockError::Error(e)) => return Err(failure("lock", e)),
            }
            // Contents are bounded and never inspected for authority, liveness or stealing.
            let metadata = serde_json::json!({
                "pid": std::process::id(),
                "operation": operation.chars().filter(|c| c.is_ascii_alphanumeric() || *c == '-').take(48).collect::<String>(),
                "started_at_ms": super::now_ms(),
            });
            // Diagnostics cannot turn acquired ownership into a refusal.
            let _ = file
                .set_len(0)
                .and_then(|()| file.seek(SeekFrom::Start(0)))
                .and_then(|_| file.write_all(metadata.to_string().as_bytes()));
            #[cfg(test)]
            after_lock(&file);
            fence.files.push(file);
        }
        #[cfg(test)]
        {
            fence.paths = paths;
        }
        Ok(fence)
    }

    pub(crate) fn covers(&self, persona: &str) -> bool {
        self.personas
            .iter()
            .any(|p| p.eq_ignore_ascii_case(persona.trim()))
    }
    pub(super) fn pin(&self) -> PinScope {
        PinScope(
            RUNTIME_PIN.with(|slot| slot.replace(Some(self.runtime.clone()))),
            fl_wire::runtime_context::pin(self.runtime.endpoint.clone(), self.runtime.tmux.clone()),
        )
    }
    #[cfg(all(test, unix))]
    pub(super) fn descriptors_are_cloexec(&self) -> bool {
        use std::os::fd::AsRawFd;
        self.files.iter().all(|file| {
            // SAFETY: this fence owns the descriptor throughout the call.
            let flags = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETFD) };
            flags >= 0 && flags & libc::FD_CLOEXEC != 0
        })
    }
    #[cfg(test)]
    pub(super) fn paths(&self) -> &[PathBuf] {
        &self.paths
    }
}
impl Drop for LifecycleFence {
    fn drop(&mut self) {
        // Keep files and diagnostic contents in place: replacing an inode splits ownership.
        for file in self.files.iter().rev() {
            let _ = file.unlock();
        }
    }
}

// Only bounded, typed diagnostic fields may enter a response. Never expose raw file text.
fn holder_diagnostic(raw: &str) -> String {
    #[derive(serde::Deserialize)]
    struct Holder {
        pid: u32,
        operation: String,
        started_at_ms: u64,
    }
    match serde_json::from_str::<Holder>(raw) {
        Ok(holder)
            if holder.operation.len() <= 48
                && holder
                    .operation
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '-') =>
        {
            format!(
                "pid {}, operation {}, started_at_ms {}",
                holder.pid, holder.operation, holder.started_at_ms
            )
        }
        _ => "metadata unavailable".into(),
    }
}

fn failure(action: &str, error: impl std::fmt::Display) -> LifecycleError {
    LifecycleError::Store(format!("lifecycle fence {action}: {error}"))
}
fn resolve_endpoint(env: &LifecycleEnv<'_>) -> Result<HostEndpoint, LifecycleError> {
    #[cfg(unix)]
    if env.isolate_lifecycle_runtime {
        let home = env.home_override.ok_or_else(|| {
            failure(
                "discovery",
                "isolated lifecycle runtime requires home_override",
            )
        })?;
        return HostEndpoint::unix(home.join("test-lifecycle-host.sock"))
            .map_err(|e| failure("discovery", e));
    }
    // Unit fixtures with an isolated home keep their own fence even when another
    // parallel test has registered its mock host for process-wide discovery.
    #[cfg(all(test, unix))]
    if let Some(home) = env.home_override {
        return HostEndpoint::unix(home.join("test-lifecycle-host.sock"))
            .map_err(|e| failure("discovery", e));
    }
    #[cfg(not(unix))]
    let _ = env;
    HostEndpoint::discover().map_err(|e| failure("discovery", e))
}

fn canonical_socket(path: &Path) -> Result<PathBuf, LifecycleError> {
    if !path.is_absolute()
        || path
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return Err(failure("endpoint", "requires an absolute path without .."));
    }
    if let Ok(canonical) = path.canonicalize() {
        return Ok(canonical);
    }
    if std::fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_symlink()) {
        return Err(failure("endpoint", "cannot resolve socket symlink"));
    }
    let parent = path
        .parent()
        .ok_or_else(|| failure("endpoint", "missing parent"))?;
    let name = path
        .file_name()
        .ok_or_else(|| failure("endpoint", "missing socket name"))?;
    let parent = parent
        .canonicalize()
        .map_err(|e| failure("endpoint parent", e))?;
    Ok(parent.join(name))
}

fn lock_path(socket: &Path, persona: &str, kind: &str) -> Result<PathBuf, LifecycleError> {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        use std::os::unix::fs::{DirBuilderExt, MetadataExt};
        let uid = unsafe { libc::geteuid() };
        let directory = socket
            .parent()
            .ok_or_else(|| failure("directory", "missing parent"))?
            .join(format!(".fl-lifecycle-{uid}"));
        match std::fs::DirBuilder::new().mode(0o700).create(&directory) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(failure("directory", e)),
        }
        let metadata =
            std::fs::symlink_metadata(&directory).map_err(|e| failure("directory", e))?;
        if !metadata.is_dir() || metadata.uid() != uid || metadata.mode() & 0o777 != 0o700 {
            return Err(failure(
                "directory",
                "requires a user-owned 0700 directory without symlinks",
            ));
        }
        let mut hash = Sha256::new();
        hash.update(kind.as_bytes());
        hash.update([0]);
        hash.update(socket.as_os_str().as_bytes());
        hash.update([0]);
        hash.update(persona.as_bytes());
        Ok(directory.join(format!("{:x}.lock", hash.finalize())))
    }
    #[cfg(not(unix))]
    {
        let _ = (socket, persona, kind);
        Err(failure(
            "directory",
            format!(
                "secure lifecycle fencing is unsupported on platform {}",
                std::env::consts::OS
            ),
        ))
    }
}

/// Serializes Hub sampling passes, including optional active probes.
pub(super) fn try_version_observer(store_file: &Path) -> Result<Option<File>, LifecycleError> {
    try_version_lock(store_file, "vendor-version-observer", Duration::ZERO)
}

/// Serializes receipt settlement across Hub and direct CLI observers. Sampling is separate.
pub(super) fn try_version_commit(
    store_file: &Path,
    wait: Duration,
) -> Result<Option<File>, LifecycleError> {
    try_version_lock(store_file, "vendor-version-commit", wait)
}

fn try_version_lock(
    store_file: &Path,
    kind: &str,
    wait: Duration,
) -> Result<Option<File>, LifecycleError> {
    let path = lock_path(store_file, "", kind)?;
    let file = safe_open(&path)?;
    let start = Instant::now();
    loop {
        match file.try_lock() {
            Ok(()) => return Ok(Some(file)),
            Err(std::fs::TryLockError::WouldBlock) => {
                let remaining = wait.saturating_sub(start.elapsed());
                if remaining.is_zero() {
                    return Ok(None);
                }
                std::thread::sleep(remaining.min(Duration::from_millis(5)));
            }
            Err(std::fs::TryLockError::Error(err)) => return Err(failure("lock", err)),
        }
    }
}

fn safe_open(path: &Path) -> Result<File, LifecycleError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
            .open(path)
            .map_err(|e| failure("open", e))?;
        let metadata = file.metadata().map_err(|e| failure("file", e))?;
        let named = std::fs::symlink_metadata(path).map_err(|e| failure("file identity", e))?;
        if !metadata.is_file()
            || metadata.uid() != unsafe { libc::geteuid() }
            || metadata.mode() & 0o777 != 0o600
            || metadata.nlink() != 1
            || metadata.dev() != named.dev()
            || metadata.ino() != named.ino()
        {
            return Err(failure(
                "file",
                "requires one user-owned regular 0600 inode without symlinks",
            ));
        }
        Ok(file)
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        Err(failure(
            "open",
            format!(
                "secure lifecycle fencing is unsupported on platform {}",
                std::env::consts::OS
            ),
        ))
    }
}

fn resolve_tmux_socket(env: &LifecycleEnv<'_>) -> Result<PathBuf, LifecycleError> {
    #[cfg(unix)]
    if env.isolate_lifecycle_runtime {
        let home = env
            .home_override
            .ok_or_else(|| failure("tmux", "isolated lifecycle runtime requires home_override"))?;
        return Ok(home.join("test-lifecycle-tmux.sock"));
    }
    #[cfg(all(test, unix))]
    if let Some(home) = env.home_override {
        return Ok(home.join("test-lifecycle-tmux.sock"));
    }
    #[cfg(not(unix))]
    let _ = env;
    tmux_socket()
}

fn tmux_socket() -> Result<PathBuf, LifecycleError> {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::{OsStrExt, OsStringExt};
        if let Some(tmux) = std::env::var_os("TMUX").filter(|v| !v.is_empty()) {
            let mut fields = tmux.as_bytes().split(|b| *b == b',');
            let raw = fields.next().unwrap_or_default();
            if raw.is_empty() || fields.next().is_none() || fields.next().is_none() {
                return Err(failure(
                    "tmux",
                    "cannot resolve malformed TMUX socket identity",
                ));
            }
            return Ok(PathBuf::from(std::ffi::OsString::from_vec(raw.to_vec())));
        }
        let root = std::env::var_os("TMUX_TMPDIR")
            .filter(|v| !v.is_empty())
            .map_or_else(|| PathBuf::from("/tmp"), PathBuf::from);
        Ok(root.join(format!("tmux-{}/default", unsafe { libc::getuid() })))
    }
    #[cfg(not(unix))]
    {
        Err(failure(
            "tmux",
            format!(
                "tmux fencing is unsupported on platform {}",
                std::env::consts::OS
            ),
        ))
    }
}

#[cfg(all(test, not(unix)))]
#[test]
fn unsupported_platform_fails_closed_before_runtime_effects() {
    let endpoint = HostEndpoint::windows("fixture", "S-1-5-21-1").unwrap();
    let error = LifecycleFence::acquire_endpoint(endpoint, None, "fiona", "restart").unwrap_err();
    assert!(error.to_string().contains(std::env::consts::OS));
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn fresh_xdg_runtime_shares_the_host_fence_without_a_host_socket() {
        check_fresh_runtime(false);
    }

    #[test]
    fn fresh_explicit_runtime_shares_the_host_fence_without_a_host_socket() {
        check_fresh_runtime(true);
    }

    fn check_fresh_runtime(explicit: bool) {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};

        let runtime = tempfile::Builder::new()
            .permissions(std::fs::Permissions::from_mode(0o700))
            .tempdir()
            .unwrap();
        let xdg_path = runtime.path().join("ferroloop/fl-host.sock");
        let override_path = runtime.path().join("explicit/host.sock");
        let euid = unsafe { libc::geteuid() };
        let path = HostEndpoint::discover_unix_path_with(
            explicit.then_some(override_path.as_os_str()),
            Some(runtime.path().as_os_str()),
            None,
            None,
            euid,
        );
        assert_eq!(path, if explicit { override_path } else { xdg_path });
        let parent = path.parent().unwrap();
        assert!(!parent.exists());

        let endpoint = HostEndpoint::unix(&path).unwrap();
        let prompt =
            LifecycleFence::acquire_endpoint(endpoint.clone(), None, "seat", "prompt").unwrap();
        let metadata = parent.metadata().unwrap();
        assert!(metadata.is_dir());
        assert_eq!(metadata.uid(), euid);
        assert_eq!(metadata.permissions().mode() & 0o777, 0o700);
        endpoint.prepare_unix_socket_parent().unwrap();
        let canonical_endpoint = HostEndpoint::unix(
            parent
                .canonicalize()
                .unwrap()
                .join(path.file_name().unwrap()),
        )
        .unwrap();
        assert!(!path.exists());
        assert!(matches!(
            LifecycleFence::acquire_endpoint(canonical_endpoint, None, "seat", "prepare"),
            Err(LifecycleError::Conflict(_))
        ));
        drop(prompt);
        LifecycleFence::acquire_endpoint(endpoint, None, "seat", "prepare").unwrap();
    }

    #[test]
    fn partial_acquisition_unlocks_with_shared_file_description() {
        let root = tempfile::TempDir::new().unwrap();
        let endpoint = HostEndpoint::unix(root.path().join("host.sock")).unwrap();
        let tmux = root.path().join("tmux.sock");
        let canonical_tmux = canonical_socket(&tmux).unwrap();
        let tmux_lock = safe_open(&lock_path(&canonical_tmux, "fiona", "tmux").unwrap()).unwrap();
        tmux_lock.try_lock().unwrap();

        // A fork can retain the same open description until exec despite FD_CLOEXEC.
        // Duplicating the descriptor reproduces that retention without racing a fork.
        let mut alias = None;
        let error = LifecycleFence::acquire_endpoints(
            endpoint.clone(),
            Some(tmux),
            &["fiona".into()],
            "restart",
            |file| {
                assert!(alias.is_none());
                alias = Some(file.try_clone().unwrap());
            },
        )
        .unwrap_err();
        assert_eq!(error.status(), 409);
        let _retained_alias = alias.expect("the native lock was acquired before tmux contention");

        LifecycleFence::acquire_endpoint(endpoint, None, "fiona", "restart").unwrap();
    }

    #[test]
    fn isolated_lifecycle_runtime_isolates_locks_inside_home_override_and_fails_closed_without_it()
    {
        const CHILD: &str = "FL_TEST_ISOLATED_LIFECYCLE_RUNTIME_CHILD";
        if let Some(ambient_raw) = std::env::var_os(CHILD) {
            let ambient = PathBuf::from(ambient_raw);
            let home = tempfile::TempDir::new().unwrap();
            let canonical_home = home.path().canonicalize().unwrap();

            assert!(!crate::HubServerConfig::default().isolate_lifecycle_runtime);
            assert!(!LifecycleEnv::new(Some(home.path())).isolate_lifecycle_runtime);

            let isolated_state = crate::HubState::new(crate::HubServerConfig {
                store_path: home.path().join("store.redb"),
                repo_root: home.path().to_path_buf(),
                home_override: Some(home.path().to_path_buf()),
                isolate_lifecycle_runtime: true,
                ..Default::default()
            });
            let propagated = crate::api::lifecycle_env(&isolated_state);
            assert!(propagated.isolate_lifecycle_runtime);

            assert_eq!(
                resolve_endpoint(&propagated).unwrap(),
                HostEndpoint::unix(home.path().join("test-lifecycle-host.sock")).unwrap()
            );
            assert_eq!(
                resolve_tmux_socket(&propagated).unwrap(),
                home.path().join("test-lifecycle-tmux.sock")
            );

            // With HostRuntime (requires_tmux_fence == false), ambient FL_WIRE_TMUX_BIN must not
            // trigger tmux fencing when isolate_lifecycle_runtime is true.
            let host_only = LifecycleFence::acquire(&propagated, "ada", "restart").unwrap();
            let expected_host_lock = lock_path(
                &canonical_home.join("test-lifecycle-host.sock"),
                "ada",
                "host",
            )
            .unwrap();
            assert_eq!(host_only.paths(), std::slice::from_ref(&expected_host_lock));
            assert!(host_only.paths()[0].starts_with(&canonical_home));
            drop(host_only);

            // With TmuxRuntime (requires_tmux_fence == true), both host and tmux locks live
            // strictly inside home_override regardless of ambient FL_HOST_SOCK/TMUX/TMUX_TMPDIR.
            let mut tmux_env = propagated;
            tmux_env.runtime = &crate::lifecycle::TmuxRuntime;
            let host_and_tmux = LifecycleFence::acquire(&tmux_env, "ada", "restart").unwrap();
            let expected_tmux_lock = lock_path(
                &canonical_home.join("test-lifecycle-tmux.sock"),
                "ada",
                "tmux",
            )
            .unwrap();
            assert_eq!(
                host_and_tmux.paths(),
                &[expected_host_lock, expected_tmux_lock]
            );
            assert!(
                host_and_tmux
                    .paths()
                    .iter()
                    .all(|path| path.starts_with(&canonical_home))
            );
            drop(host_and_tmux);

            assert!(
                std::fs::read_dir(&ambient).unwrap().next().is_none(),
                "isolated lifecycle runtime leaked files into ambient runtime dir"
            );

            // Fail closed when isolate_lifecycle_runtime is true and home_override is None.
            let mut missing_home = LifecycleEnv::new(None);
            missing_home.isolate_lifecycle_runtime = true;
            let endpoint_err = resolve_endpoint(&missing_home).unwrap_err();
            assert!(
                matches!(
                    endpoint_err,
                    LifecycleError::Store(ref msg)
                        if msg.contains("isolated lifecycle runtime requires home_override")
                ),
                "unexpected endpoint error: {endpoint_err:?}"
            );
            let tmux_err = resolve_tmux_socket(&missing_home).unwrap_err();
            assert!(
                matches!(
                    tmux_err,
                    LifecycleError::Store(ref msg)
                        if msg.contains("isolated lifecycle runtime requires home_override")
                ),
                "unexpected tmux error: {tmux_err:?}"
            );
            let acquire_err = LifecycleFence::acquire(&missing_home, "ada", "restart").unwrap_err();
            assert!(
                matches!(
                    acquire_err,
                    LifecycleError::Store(ref msg)
                        if msg.contains("isolated lifecycle runtime requires home_override")
                ),
                "unexpected acquire error: {acquire_err:?}"
            );
            return;
        }

        let ambient = tempfile::TempDir::new().unwrap();
        let ambient_host = ambient.path().join("ambient-host.sock");
        let ambient_tmux = ambient.path().join("ambient-tmux.sock");
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "lifecycle::lock::tests::isolated_lifecycle_runtime_isolates_locks_inside_home_override_and_fails_closed_without_it",
            ])
            .env(CHILD, ambient.path())
            .env("FL_HOST_SOCK", &ambient_host)
            .env("FL_WIRE_TMUX_BIN", "/bin/true")
            .env("TMUX", format!("{},1234,0", ambient_tmux.display()))
            .env("TMUX_TMPDIR", ambient.path())
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "isolated lifecycle runtime child failed:\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }
}
