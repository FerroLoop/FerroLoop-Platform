//! Bind the Antigravity conversation's presence lock to its own loopback listener.

use std::{io, net::SocketAddr, path::Path};

use ferrohost_antigravity_route_evidence::control::checked_endpoint;

#[cfg(target_os = "linux")]
use {
    super::{
        agy_exe_is_usable, pid_is_nearest_vendor_ancestor, proc_alive_matching_start,
        proc_start_time_ticks,
    },
    ferrohost_antigravity_route_evidence::{
        CONVERSATION_ID_ENV, control::presence_lock_path, process_route_evidence,
    },
    std::{collections::BTreeSet, fs, os::unix::fs::MetadataExt, path::PathBuf},
};

/// Verify the exact native owner immediately before sending, resetting or interrupting.
pub fn checked_agy_writable_endpoint<'a>(
    conversation_id: &str,
    address: Option<&str>,
    token: Option<&'a str>,
    operation: &str,
) -> Result<(u16, &'a str), String> {
    let endpoint = admit_agy_writable_endpoint(conversation_id, address, token, operation, None)?;
    Ok((endpoint.port(), endpoint.token()))
}

/// A registered endpoint bound to the observed native owner for one operation.
pub struct AgyWritableEndpoint<'a> {
    port: u16,
    token: &'a str,
    owner: EndpointOwner,
}

enum EndpointOwner {
    #[cfg(target_os = "linux")]
    Native {
        home: PathBuf,
        conversation_id: String,
        proof: ListenerOwner,
    },
    #[cfg(feature = "wire-test-isolation")]
    Isolated,
}

impl<'a> AgyWritableEndpoint<'a> {
    pub fn port(&self) -> u16 {
        self.port
    }

    pub fn token(&self) -> &'a str {
        self.token
    }

    /// Revalidate the original listener, lock, and process incarnation before dialing or writing.
    pub fn check_target(&self, target: &SocketAddr) -> io::Result<()> {
        if *target != SocketAddr::from(([127, 0, 0, 1], self.port)) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "antigravity language-server destination changed",
            ));
        }
        match &self.owner {
            #[cfg(target_os = "linux")]
            EndpointOwner::Native {
                home,
                conversation_id,
                proof,
            } => {
                if listener_owner(home, conversation_id, self.port).as_ref() == Some(proof) {
                    Ok(())
                } else {
                    Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "antigravity could not revalidate the original conversation's language-server owner",
                    ))
                }
            }
            #[cfg(feature = "wire-test-isolation")]
            EndpointOwner::Isolated => crate::test_isolation::ensure_tcp(target),
            #[cfg(not(any(target_os = "linux", feature = "wire-test-isolation")))]
            _ => unreachable!("Antigravity endpoint admission requires owner evidence"),
        }
    }
}

/// Capture the exact native owner in the caller's vendor home.
pub fn admit_agy_writable_endpoint<'a>(
    conversation_id: &str,
    address: Option<&str>,
    token: Option<&'a str>,
    operation: &str,
    home_override: Option<&Path>,
) -> Result<AgyWritableEndpoint<'a>, String> {
    let (port, token) = checked_endpoint(address, token, operation)?;
    let owner = native_endpoint_owner(conversation_id, port, home_override);
    #[cfg(feature = "wire-test-isolation")]
    let owner = owner.or_else(|| {
        crate::test_isolation::is_enabled()
            .then(|| {
                crate::test_isolation::ensure_tcp(&SocketAddr::from(([127, 0, 0, 1], port)))
                    .ok()
                    .map(|()| EndpointOwner::Isolated)
            })
            .flatten()
    });
    let owner = owner.ok_or_else(|| {
        format!(
            "antigravity {operation} could not verify the exact conversation's language-server owner"
        )
    })?;
    Ok(AgyWritableEndpoint { port, token, owner })
}

fn native_endpoint_owner(
    conversation_id: &str,
    port: u16,
    home_override: Option<&Path>,
) -> Option<EndpointOwner> {
    #[cfg(target_os = "linux")]
    {
        let home = home_override
            .map(Path::to_path_buf)
            .or_else(|| std::env::var_os("HOME").map(PathBuf::from))?;
        let proof = listener_owner(&home, conversation_id, port)?;
        Some(EndpointOwner::Native {
            home,
            conversation_id: conversation_id.to_owned(),
            proof,
        })
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (conversation_id, port, home_override);
        None
    }
}

pub(super) fn live_owner(home: &Path, conversation_id: &str, port: u16) -> Option<u32> {
    #[cfg(target_os = "linux")]
    {
        Some(listener_owner(home, conversation_id, port)?.presence.pid)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (home, conversation_id, port);
        None
    }
}

#[cfg(target_os = "linux")]
#[derive(PartialEq, Eq)]
struct ListenerOwner {
    presence: PresenceOwner,
    listener_inodes: BTreeSet<u64>,
}

#[cfg(target_os = "linux")]
fn listener_owner(home: &Path, conversation_id: &str, port: u16) -> Option<ListenerOwner> {
    let presence = PresenceOwner::read(home, conversation_id)?;
    let listener_inodes = presence.listener_inodes(port)?;
    (PresenceOwner::read(home, conversation_id)? == presence).then_some(ListenerOwner {
        presence,
        listener_inodes,
    })
}

/// Return an address and token from a process in the exact live conversation's tree.
#[cfg(target_os = "linux")]
pub(super) fn recover_endpoint(
    home: &Path,
    conversation_id: &str,
) -> Option<(u32, String, String, Option<PathBuf>)> {
    let owner = PresenceOwner::read(home, conversation_id)?;
    let proc_dir = fs::read_dir("/proc").ok()?;
    for entry in proc_dir.flatten() {
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|name| name.parse().ok())
        else {
            continue;
        };
        if !pid_is_nearest_vendor_ancestor(pid, owner.pid, Some(owner.start_time)) {
            continue;
        }
        let Ok(environment) = fs::read(entry.path().join("environ")) else {
            continue;
        };
        let exact_conversation = environment.split(|byte| *byte == 0).any(|entry| {
            std::str::from_utf8(entry)
                .ok()
                .and_then(|raw| raw.split_once('='))
                == Some((CONVERSATION_ID_ENV, conversation_id))
        });
        if !exact_conversation {
            continue;
        }
        let evidence = process_route_evidence(&environment, |_| true, agy_exe_is_usable);
        let Ok((port, token)) =
            checked_endpoint(evidence.ls_address, evidence.csrf_token, "discover")
        else {
            continue;
        };
        if live_owner(home, conversation_id, port) == Some(owner.pid)
            && proc_alive_matching_start(owner.pid, Some(owner.start_time))
        {
            return Some((
                owner.pid,
                evidence.ls_address?.trim().to_owned(),
                token.to_owned(),
                evidence.agentapi_exe.map(Path::to_owned),
            ));
        }
    }
    None
}

#[cfg(target_os = "linux")]
#[derive(PartialEq, Eq)]
struct PresenceOwner {
    pid: u32,
    start_time: u64,
    lock_device: u64,
    lock_inode: u64,
}

#[cfg(target_os = "linux")]
impl PresenceOwner {
    fn read(home: &Path, conversation_id: &str) -> Option<Self> {
        let path = presence_lock_path(home, conversation_id)?;
        let metadata = fs::symlink_metadata(&path).ok()?;
        if !metadata.is_file() {
            return None;
        }
        let device = (libc::major(metadata.dev()), libc::minor(metadata.dev()));
        let locks = fs::read_to_string("/proc/locks").ok()?;
        let pid = flock_owner(&locks, device, metadata.ino())?;
        let start_time = proc_start_time_ticks(pid)?;
        // A replaced path does not identify the lock we just observed.
        let current = fs::symlink_metadata(path).ok()?;
        (current.is_file() && current.ino() == metadata.ino() && current.dev() == metadata.dev())
            .then_some(Self {
                pid,
                start_time,
                lock_device: metadata.dev(),
                lock_inode: metadata.ino(),
            })
    }

    fn listener_inodes(&self, port: u16) -> Option<BTreeSet<u64>> {
        // /proc/net/tcp is in the network namespace where the request will dial.
        let tcp = fs::read_to_string("/proc/net/tcp").ok()?;
        let inodes = loopback_listener_inodes(&tcp, port);
        if inodes.is_empty() || !proc_alive_matching_start(self.pid, Some(self.start_time)) {
            return None;
        }
        let fds = fs::read_dir(format!("/proc/{}/fd", self.pid)).ok()?;
        let owned_inodes: BTreeSet<_> = fds
            .flatten()
            .filter_map(|fd| {
                let link = fs::read_link(fd.path()).ok()?;
                link.to_str()?
                    .strip_prefix("socket:[")?
                    .strip_suffix(']')?
                    .parse::<u64>()
                    .ok()
            })
            .collect();
        // Even when a port is shared, no connection may land on a different owner.
        (inodes.is_subset(&owned_inodes)
            && proc_alive_matching_start(self.pid, Some(self.start_time)))
        .then_some(inodes)
    }
}

#[cfg(target_os = "linux")]
fn flock_owner(locks: &str, device: (u32, u32), ino: u64) -> Option<u32> {
    locks.lines().find_map(|line| {
        let mut fields = line.split_whitespace();
        fields.next()?;
        if (fields.next()?, fields.next()?, fields.next()?) != ("FLOCK", "ADVISORY", "WRITE") {
            return None;
        }
        let pid = fields.next()?.parse::<u32>().ok().filter(|pid| *pid > 0)?;
        let mut identity = fields.next()?.split(':');
        let major = u32::from_str_radix(identity.next()?, 16).ok()?;
        let minor = u32::from_str_radix(identity.next()?, 16).ok()?;
        let locked_ino = identity.next()?.parse::<u64>().ok()?;
        ((major, minor) == device && locked_ino == ino).then_some(pid)
    })
}

#[cfg(target_os = "linux")]
fn loopback_listener_inodes(tcp: &str, port: u16) -> BTreeSet<u64> {
    let loopback = u32::from_ne_bytes(std::net::Ipv4Addr::LOCALHOST.octets());
    let exact_address = format!("{loopback:08X}:{port:04X}");
    tcp.lines()
        .filter_map(|line| {
            let mut fields = line.split_whitespace();
            fields.next()?;
            if fields.next()? != exact_address {
                return None;
            }
            fields.next()?;
            if fields.next()? != "0A" {
                return None;
            }
            fields.nth(5)?.parse().ok()
        })
        .collect()
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use std::{
        io::{BufRead, BufReader},
        net::TcpListener,
        os::fd::AsRawFd,
        process::{Command, Stdio},
    };

    use ferrohost_antigravity_route_evidence::{CSRF_TOKEN_ENV, LS_ADDRESS_ENV};
    use tempfile::TempDir;

    use super::*;

    fn hold_conversation(home: &Path, conversation_id: &str) -> fs::File {
        let path = presence_lock_path(home, conversation_id).unwrap();
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        let file = fs::File::create(path).unwrap();
        // SAFETY: file owns this live descriptor. Its drop releases the fixture lock.
        assert_eq!(unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) }, 0);
        file
    }

    #[test]
    fn legacy_route_accepts_only_a_listener_held_by_the_exact_current_owner() {
        let home = TempDir::new().unwrap();
        let lock = hold_conversation(home.path(), "own-conversation");
        let own = TcpListener::bind("127.0.0.1:0").unwrap();
        let own_port = own.local_addr().unwrap().port();
        assert_eq!(
            live_owner(home.path(), "own-conversation", own_port),
            Some(std::process::id())
        );
        assert_eq!(
            live_owner(home.path(), "different-conversation", own_port),
            None
        );

        let mut foreign = Command::new("/usr/bin/python3")
            .args([
                "-c",
                "import socket, sys; s = socket.socket(); s.bind(('127.0.0.1', 0)); s.listen(); print(s.getsockname()[1], flush=True); sys.stdin.read()",
            ])
            .env_clear()
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut line = String::new();
        let mut output = BufReader::new(foreign.stdout.take().unwrap());
        output.read_line(&mut line).unwrap();
        let foreign_port = line.trim().parse().unwrap();
        let owner_of_foreign = live_owner(home.path(), "own-conversation", foreign_port);
        drop(foreign.stdin.take());
        assert!(foreign.wait().unwrap().success());
        assert_eq!(owner_of_foreign, None);

        drop(lock);
        assert_eq!(live_owner(home.path(), "own-conversation", own_port), None);
    }

    #[test]
    fn revert_refuses_retry_after_the_exact_presence_lock_is_replaced() {
        use std::io::{Read, Write};
        use std::time::{Duration, Instant};

        let home = TempDir::new().unwrap();
        let conversation_id = "revert-lock-fixture";
        let lock = hold_conversation(home.path(), conversation_id);
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let evidence = native_endpoint_owner(conversation_id, address.port(), Some(home.path()))
            .expect("real Linux listener and lock proof");
        let endpoint = AgyWritableEndpoint {
            port: address.port(),
            token: "fixture-token",
            owner: evidence,
        };

        let server = listener.try_clone().unwrap();
        server.set_nonblocking(true).unwrap();
        let worker = std::thread::spawn(move || {
            for (method, status, body) in [
                ("RevertToCascadeStep", 400, "plan model not specified"),
                ("GetCascadeModelConfigData", 200, "alternate"),
            ] {
                let deadline = Instant::now() + Duration::from_secs(2);
                let mut stream = loop {
                    match server.accept() {
                        Ok((stream, _)) => break stream,
                        Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                            assert!(Instant::now() < deadline, "missing native request");
                            std::thread::sleep(Duration::from_millis(5));
                        }
                        Err(err) => panic!("cannot accept native request: {err}"),
                    }
                };
                stream
                    .set_read_timeout(Some(Duration::from_secs(2)))
                    .unwrap();
                let mut reader = BufReader::new(&mut stream);
                let mut line = String::new();
                reader.read_line(&mut line).unwrap();
                assert!(line.contains(method), "{line:?}");
                let mut length = 0;
                loop {
                    line.clear();
                    assert_ne!(reader.read_line(&mut line).unwrap(), 0);
                    if line == "\r\n" {
                        break;
                    }
                    if let Some(value) = line.strip_prefix("Content-Length: ") {
                        length = value.trim().parse().unwrap();
                    }
                }
                reader.read_exact(&mut vec![0; length]).unwrap();
                write!(
                    stream,
                    "HTTP/1.1 {status} Fixture\r\nContent-Length: {}\r\n\r\n{body}",
                    body.len()
                )
                .unwrap();
            }
        });
        let mut replacement_lock = None;
        let result = ferrohost_antigravity_connect_rpc::control::revert_to_start(
            endpoint.port(),
            endpoint.token(),
            conversation_id,
            |body| {
                assert_eq!(body, "alternate");
                // Unlink while still holding the original inode so its replacement must differ.
                fs::remove_file(presence_lock_path(home.path(), conversation_id).unwrap()).unwrap();
                replacement_lock = Some(hold_conversation(home.path(), conversation_id));
                drop(lock);
                assert!(
                    native_endpoint_owner(conversation_id, address.port(), Some(home.path()))
                        .is_some()
                );
                Some(body.to_owned())
            },
            |target| endpoint.check_target(target),
        );
        worker.join().unwrap();
        assert!(matches!(
            result,
            Err(ferrohost_antigravity_connect_rpc::control::RequestFailure::NotSubmitted(reason))
                if reason.contains("revalidate the original")
        ));
        assert!(replacement_lock.is_some());
        listener.set_nonblocking(true).unwrap();
        assert_eq!(
            listener.accept().unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
    }

    #[test]
    fn recover_pair_from_a_tool_child_of_the_exact_native_owner() {
        let home = TempDir::new().unwrap();
        let _lock = hold_conversation(home.path(), "own-conversation");
        let own = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = own.local_addr().unwrap().to_string();
        let child_with_evidence = |id| {
            let mut child = Command::new("/bin/sh")
                .args(["-c", "printf '%s\\n' ready; read -r line || :"])
                .env_clear()
                .env(CONVERSATION_ID_ENV, id)
                .env(LS_ADDRESS_ENV, &address)
                .env(CSRF_TOKEN_ENV, "fixture-token")
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .spawn()
                .unwrap();
            let mut line = String::new();
            BufReader::new(child.stdout.take().unwrap())
                .read_line(&mut line)
                .unwrap();
            assert_eq!(line.trim(), "ready");
            child
        };
        let mut other = child_with_evidence("another-conversation");
        let foreign = recover_endpoint(home.path(), "own-conversation");
        drop(other.stdin.take());
        assert!(other.wait().unwrap().success());
        assert!(foreign.is_none());

        let mut own_child = child_with_evidence("own-conversation");
        let exact = recover_endpoint(home.path(), "own-conversation");
        drop(own_child.stdin.take());
        assert!(own_child.wait().unwrap().success());
        assert_eq!(
            exact,
            Some((std::process::id(), address, "fixture-token".into(), None))
        );
    }
}
