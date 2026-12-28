//! Bind the Antigravity conversation's presence lock to its own loopback listener.

use std::path::Path;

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
    checked_agy_writable_endpoint_for_home(conversation_id, address, token, operation, None)
}

/// Verify a writable route in the specified vendor home, when the caller uses one.
pub fn checked_agy_writable_endpoint_for_home<'a>(
    conversation_id: &str,
    address: Option<&str>,
    token: Option<&'a str>,
    operation: &str,
    home_override: Option<&Path>,
) -> Result<(u16, &'a str), String> {
    let (port, token) = checked_endpoint(address, token, operation)?;
    #[cfg(feature = "wire-test-isolation")]
    if crate::test_isolation::is_enabled() {
        crate::test_isolation::ensure_tcp(&std::net::SocketAddr::from(([127, 0, 0, 1], port)))
            .map_err(|err| err.to_string())?;
        return Ok((port, token));
    }
    let home = home_override
        .map(Path::to_path_buf)
        .or_else(|| std::env::var_os("HOME").map(std::path::PathBuf::from));
    let owner = home.and_then(|home| live_owner(&home, conversation_id, port));
    if owner.is_none() {
        return Err(format!(
            "antigravity {operation} could not verify the exact conversation's language-server owner"
        ));
    }
    Ok((port, token))
}

pub(super) fn live_owner(home: &Path, conversation_id: &str, port: u16) -> Option<u32> {
    #[cfg(target_os = "linux")]
    {
        let owner = PresenceOwner::read(home, conversation_id)?;
        if !owner.owns_listener(port) {
            return None;
        }
        (PresenceOwner::read(home, conversation_id)? == owner).then_some(owner.pid)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (home, conversation_id, port);
        None
    }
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
            .then_some(Self { pid, start_time })
    }

    fn owns_listener(&self, port: u16) -> bool {
        // /proc/net/tcp is in the network namespace where the request will dial.
        let Ok(tcp) = fs::read_to_string("/proc/net/tcp") else {
            return false;
        };
        let inodes = loopback_listener_inodes(&tcp, port);
        if inodes.is_empty() || !proc_alive_matching_start(self.pid, Some(self.start_time)) {
            return false;
        }
        let Ok(fds) = fs::read_dir(format!("/proc/{}/fd", self.pid)) else {
            return false;
        };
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
        inodes.is_subset(&owned_inodes)
            && proc_alive_matching_start(self.pid, Some(self.start_time))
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
