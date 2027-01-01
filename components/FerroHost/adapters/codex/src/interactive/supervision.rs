//! Offline Linux supervision for an explicitly supplied foreground app-server executable.

use std::fs::{self, File, Metadata, OpenOptions};
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{
    Arc, Condvar, Mutex,
    atomic::{AtomicBool, Ordering},
    mpsc,
};
use std::thread;
use std::time::{Duration, Instant};

use ferrohost_codex_app_server_client::interactive::{
    InteractiveConnection, SocketIdentity, SupervisedConnectError, direct_socket_identity,
};
use ferrohost_contracts::{VendorAdapterError, VendorDaemonLaunchEvidence};

use super::{config_error, protocol_error};

const POLL_INTERVAL: Duration = Duration::from_millis(2);
const REAP_LIMIT: Duration = Duration::from_millis(250);

#[derive(Debug)]
pub(super) struct SupervisedLaunch {
    pub executable: PathBuf,
    pub config_home: PathBuf,
}

pub(super) struct StartedWorker {
    endpoint: VendorDaemonLaunchEvidence,
    // Keep the sampled inode allocated while permitting a metadata-only refresh.
    _socket: File,
    pub worker: SupervisedWorker,
}

pub(super) struct SupervisedWorker {
    state: Mutex<WorkerState>,
    closing: AtomicBool,
}

enum WorkerState {
    Running(Invocation),
    Stopped,
    Reaping(Arc<ReapStatus>),
}

struct Invocation {
    child: Child,
    home: PrivateHome,
    reaper: mpsc::Sender<ReapRequest>,
}

struct ReapRequest {
    child: Child,
    home: PrivateHome,
    status: Arc<ReapStatus>,
}

#[derive(Default)]
struct ReapStatus {
    finished: Mutex<Option<bool>>,
    ready: Condvar,
}

struct PrivateHome {
    _lease: File,
    config: DirectorySeal,
    control: DirectorySeal,
}

struct DirectorySeal {
    path: PathBuf,
    device: u64,
    inode: u64,
}

impl SupervisedLaunch {
    pub(super) fn start(&self, deadline: Instant) -> Result<StartedWorker, VendorAdapterError> {
        if !self.executable.is_absolute() || !self.executable.is_file() {
            return Err(config_error(
                "supervision requires an explicit absolute app-server executable",
            ));
        }
        let socket = self.config_home.join(crate::CODEX_CONTROL_SOCKET_REL);
        let control = socket
            .parent()
            .ok_or_else(|| config_error("the supervised control directory is missing"))?;
        let home = PrivateHome::verify(&self.config_home, control)?;
        if !matches!(direct_socket_identity(&socket), Ok(None)) {
            return Err(config_error(
                "supervision requires a previously unused control socket path",
            ));
        }
        if Instant::now() >= deadline {
            return Err(protocol_error("supervised startup deadline expired"));
        }

        let reaper = start_reaper()?;
        let mut command = Command::new(&self.executable);
        command
            .args(["app-server", "--listen", "unix://"])
            .current_dir(&self.config_home)
            .env_clear()
            .env("HOME", &self.config_home)
            .env("CODEX_HOME", &self.config_home)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        // SAFETY: the child hook uses Linux syscalls and performs no allocations.
        // Retain the exec error pipe until exec, and prevent the executable from gaining privileges.
        unsafe {
            command.pre_exec(|| {
                if libc::prctl(
                    libc::PR_SET_NO_NEW_PRIVS,
                    1 as libc::c_ulong,
                    0 as libc::c_ulong,
                    0 as libc::c_ulong,
                    0 as libc::c_ulong,
                ) != 0
                {
                    return Err(io::Error::last_os_error());
                }
                let result = libc::syscall(
                    libc::SYS_close_range,
                    3 as libc::c_ulong,
                    u32::MAX as libc::c_ulong,
                    libc::CLOSE_RANGE_CLOEXEC as libc::c_ulong,
                );
                if result == 0 {
                    Ok(())
                } else {
                    Err(io::Error::last_os_error())
                }
            });
        }
        home.check()?;
        if !matches!(direct_socket_identity(&socket), Ok(None)) || Instant::now() >= deadline {
            return Err(protocol_error("the supervised startup preflight changed"));
        }
        let child = command
            .spawn()
            .map_err(|_| protocol_error("could not start the isolated app-server executable"))?;
        let pid = child.id();
        let worker = SupervisedWorker {
            state: Mutex::new(WorkerState::Running(Invocation {
                child,
                home,
                reaper,
            })),
            closing: AtomicBool::new(false),
        };
        let socket_anchor = loop {
            if Instant::now() >= deadline {
                return Err(protocol_error("supervised startup deadline expired"));
            }
            worker.verify_running()?;
            match OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_PATH | libc::O_NOFOLLOW)
                .open(&socket)
            {
                Ok(file) => break file,
                Err(error) if error.kind() == io::ErrorKind::NotFound => pause_until(deadline),
                Err(_) => {
                    return Err(protocol_error(
                        "could not pin the supervised control socket",
                    ));
                }
            }
        };
        let anchor = socket_anchor
            .metadata()
            .map_err(|_| protocol_error("could not inspect the supervised control socket"))?;
        let identity = worker
            .sample_endpoint(&socket)?
            .filter(|identity| {
                anchor.file_type().is_socket()
                    && (identity.0, identity.1) == (anchor.dev(), anchor.ino())
            })
            .ok_or_else(|| protocol_error("the supervised control socket changed before attach"))?;
        Ok(StartedWorker {
            endpoint: VendorDaemonLaunchEvidence {
                config_home: self.config_home.clone(),
                peer_pid: Some(pid),
                socket,
                socket_identity: Some(identity),
            },
            _socket: socket_anchor,
            worker,
        })
    }
}

impl StartedWorker {
    pub(super) fn connect(
        &mut self,
        deadline: Instant,
    ) -> Result<InteractiveConnection, VendorAdapterError> {
        let initial = self
            .endpoint
            .socket_identity
            .expect("pinned socket identity");
        loop {
            if Instant::now() >= deadline {
                return Err(protocol_error("supervised startup deadline expired"));
            }
            let sampled = self
                .worker
                .sample_endpoint(&self.endpoint.socket)?
                .filter(|identity| (identity.0, identity.1) == (initial.0, initial.1))
                .ok_or_else(|| {
                    protocol_error("the supervised control socket changed before attach")
                })?;
            self.endpoint.socket_identity = Some(sampled);
            match InteractiveConnection::connect_supervised(&self.endpoint, deadline) {
                Ok(conn) => {
                    self.verify_endpoint()?;
                    return Ok(conn);
                }
                Err(
                    SupervisedConnectError::ConnectionRefused
                    | SupervisedConnectError::SocketMetadataChanged,
                ) => {
                    pause_until(deadline);
                }
                Err(SupervisedConnectError::Failed(_)) => {
                    return Err(protocol_error(
                        "app-server endpoint or profile was not verified",
                    ));
                }
            }
        }
    }

    pub(super) fn verify_endpoint(&self) -> Result<(), VendorAdapterError> {
        if self.worker.sample_endpoint(&self.endpoint.socket)? != self.endpoint.socket_identity {
            return Err(protocol_error(
                "the supervised control socket changed during attach",
            ));
        }
        Ok(())
    }
}

impl SupervisedWorker {
    fn sample_endpoint(&self, socket: &Path) -> Result<Option<SocketIdentity>, VendorAdapterError> {
        self.verify_running()?;
        direct_socket_identity(socket)
            .map_err(|_| protocol_error("the supervised control socket is not a private socket"))
    }

    fn verify_running(&self) -> Result<(), VendorAdapterError> {
        let mut state = self
            .state
            .lock()
            .map_err(|_| protocol_error("owned app-server process state is unavailable"))?;
        let WorkerState::Running(invocation) = &mut *state else {
            return Err(protocol_error("the owned app-server exited during startup"));
        };
        let status = invocation
            .child
            .try_wait()
            .map_err(|_| protocol_error("could not verify the owned app-server process"))?;
        if status.is_some() {
            *state = WorkerState::Stopped;
            return Err(protocol_error("the owned app-server exited during startup"));
        }
        invocation.home.check()
    }

    pub(super) fn closing(&self) -> bool {
        self.closing.load(Ordering::SeqCst)
    }

    pub(super) fn stop(&self, deadline: Instant) -> Result<(), VendorAdapterError> {
        self.closing.store(true, Ordering::SeqCst);
        let status = {
            let mut state = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            match std::mem::replace(&mut *state, WorkerState::Stopped) {
                WorkerState::Running(invocation) => {
                    let status = invocation.stop()?;
                    *state = WorkerState::Reaping(status.clone());
                    status
                }
                WorkerState::Reaping(status) => {
                    *state = WorkerState::Reaping(status.clone());
                    status
                }
                WorkerState::Stopped => return Ok(()),
            }
        };
        status.wait(deadline)
    }
}

impl Drop for SupervisedWorker {
    fn drop(&mut self) {
        // Failure and Drop have no remaining caller deadline. Give the reaper a bounded
        // cleanup window; it retains the private home lease if the kernel delays the reap.
        let _ = self.stop(Instant::now() + REAP_LIMIT);
    }
}

impl Invocation {
    fn stop(mut self) -> Result<Arc<ReapStatus>, VendorAdapterError> {
        // Child retains the unreaped PID. Kill is directed only at that child process.
        match self.child.try_wait() {
            Ok(None) => {
                let _ = self.child.kill();
            }
            Ok(Some(_)) => {}
            Err(error) if error.raw_os_error() == Some(libc::ECHILD) => {}
            Err(_) => {
                let _ = self.child.kill();
            }
        }
        let status = Arc::new(ReapStatus::default());
        self.reaper
            .send(ReapRequest {
                child: self.child,
                home: self.home,
                status: status.clone(),
            })
            .map_err(|_| protocol_error("could not pass the owned app-server to its reaper"))?;
        Ok(status)
    }
}

impl ReapStatus {
    fn wait(&self, deadline: Instant) -> Result<(), VendorAdapterError> {
        let finished = self
            .finished
            .lock()
            .map_err(|_| protocol_error("owned app-server cleanup state is unavailable"))?;
        let (finished, _) = self
            .ready
            .wait_timeout_while(
                finished,
                deadline.saturating_duration_since(Instant::now()),
                |finished| finished.is_none(),
            )
            .map_err(|_| protocol_error("owned app-server cleanup state is unavailable"))?;
        match *finished {
            Some(true) => Ok(()),
            Some(false) => Err(protocol_error("could not reap the owned app-server")),
            None => Err(protocol_error(
                "owned app-server reaping is still in progress",
            )),
        }
    }
}

fn start_reaper() -> Result<mpsc::Sender<ReapRequest>, VendorAdapterError> {
    let (sender, receiver) = mpsc::channel::<ReapRequest>();
    thread::Builder::new()
        .name("codex-owned-child-reaper".into())
        .spawn(move || {
            if let Ok(ReapRequest {
                mut child,
                home,
                status,
            }) = receiver.recv()
            {
                let reaped = match child.wait() {
                    Ok(_) => true,
                    Err(error) => error.raw_os_error() == Some(libc::ECHILD),
                };
                drop(home);
                let mut finished = status
                    .finished
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                *finished = Some(reaped);
                status.ready.notify_all();
            }
        })
        .map_err(|_| protocol_error("could not prepare app-server cleanup"))?;
    Ok(sender)
}

impl PrivateHome {
    fn verify(config: &Path, control: &Path) -> Result<Self, VendorAdapterError> {
        if !config.is_absolute() || fs::canonicalize(config).ok().as_deref() != Some(config) {
            return Err(config_error(
                "the supervised home must be a canonical absolute path",
            ));
        }
        let lease = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_DIRECTORY)
            .open(config)
            .map_err(|_| config_error("could not open the supervised home directory"))?;
        let config = DirectorySeal::new(
            config,
            lease
                .metadata()
                .map_err(|_| config_error("could not inspect the supervised home directory"))?,
        )?;
        // SAFETY: flock takes a valid open descriptor and does not read or mutate memory.
        if unsafe { libc::flock(lease.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            return Err(config_error("the supervised home is already in use"));
        }
        let control = DirectorySeal::new(
            control,
            fs::symlink_metadata(control)
                .map_err(|_| config_error("the supervised control directory must already exist"))?,
        )?;
        let home = Self {
            _lease: lease,
            config,
            control,
        };
        home.check()?;
        Ok(home)
    }

    fn check(&self) -> Result<(), VendorAdapterError> {
        if !self.config.matches() || !self.control.matches() {
            return Err(protocol_error("a supervised app-server directory changed"));
        }
        Ok(())
    }
}

impl DirectorySeal {
    fn new(path: &Path, metadata: Metadata) -> Result<Self, VendorAdapterError> {
        if !private_directory(&metadata) {
            return Err(config_error(
                "supervision requires current-user-owned mode 0700 directories",
            ));
        }
        Ok(Self {
            path: path.into(),
            device: metadata.dev(),
            inode: metadata.ino(),
        })
    }

    fn matches(&self) -> bool {
        fs::symlink_metadata(&self.path).is_ok_and(|metadata| {
            private_directory(&metadata)
                && metadata.dev() == self.device
                && metadata.ino() == self.inode
        })
    }
}

fn private_directory(metadata: &Metadata) -> bool {
    // SAFETY: geteuid takes no arguments and has no side effects.
    let uid = unsafe { libc::geteuid() };
    metadata.is_dir() && metadata.uid() == uid && metadata.mode() & 0o7777 == 0o700
}

fn pause_until(deadline: Instant) {
    thread::sleep(
        deadline
            .saturating_duration_since(Instant::now())
            .min(POLL_INTERVAL),
    );
}
