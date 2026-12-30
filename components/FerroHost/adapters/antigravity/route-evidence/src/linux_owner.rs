//! Linux process, presence-lock, and listener evidence for native Antigravity.

use std::{
    collections::BTreeSet,
    fs,
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
};

use crate::{
    CONVERSATION_ID_ENV,
    agentapi::agy_exe_is_usable,
    control::{checked_endpoint, presence_lock_path},
    process_route_evidence,
};

/// The exact lock and listener observed when one native operation was admitted.
pub struct NativeEndpointOwner {
    home: PathBuf,
    conversation_id: String,
    port: u16,
    proof: ListenerOwner,
}

impl NativeEndpointOwner {
    /// Read the owner from the configured vendor home and the local listener table.
    pub fn capture(home: &Path, conversation_id: &str, port: u16) -> Option<Self> {
        let proof = listener_owner(home, conversation_id, port)?;
        Some(Self {
            home: home.to_owned(),
            conversation_id: conversation_id.to_owned(),
            port,
            proof,
        })
    }

    /// A replacement lock, process incarnation or listener invalidates this operation.
    pub fn is_current(&self) -> bool {
        listener_owner(&self.home, &self.conversation_id, self.port).as_ref() == Some(&self.proof)
    }
}

pub(crate) fn live_owner(home: &Path, conversation_id: &str, port: u16) -> Option<u32> {
    Some(listener_owner(home, conversation_id, port)?.presence.pid)
}

#[derive(PartialEq, Eq)]
struct ListenerOwner {
    presence: PresenceOwner,
    listener_inodes: BTreeSet<u64>,
}

fn listener_owner(home: &Path, conversation_id: &str, port: u16) -> Option<ListenerOwner> {
    let presence = PresenceOwner::read(home, conversation_id)?;
    let listener_inodes = presence.listener_inodes(port)?;
    (PresenceOwner::read(home, conversation_id)? == presence).then_some(ListenerOwner {
        presence,
        listener_inodes,
    })
}

/// Return an address and token from a process in the exact live conversation's tree.
/// The caller supplies process ancestry policy for excluding nested vendor CLIs.
pub fn recover_endpoint(
    home: &Path,
    conversation_id: &str,
    mut owns_process: impl FnMut(u32, u32, u64) -> bool,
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
        if !owns_process(pid, owner.pid, owner.start_time) {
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
        if listener_owner(home, conversation_id, port).is_some_and(|proof| proof.presence == owner)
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

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(crate) struct PresenceOwner {
    pid: u32,
    start_time: u64,
    lock_device: u64,
    lock_inode: u64,
}

impl PresenceOwner {
    pub(crate) fn unique(home: &Path, conversation_id: &str, pid: u32, birth: u64) -> Option<Self> {
        let expected = presence_lock_path(home, conversation_id)?;
        let owner = Self::read(home, conversation_id)?;
        if (owner.pid, owner.start_time) != (pid, birth) {
            return None;
        }
        // A single CLI can have several conversations. Never pick one just
        // because its transcript happened to be discovered most recently.
        let locks = fs::read_to_string("/proc/locks").ok()?;
        let held: BTreeSet<_> = exclusive_flocks(&locks)
            .filter_map(|(holder, file)| (holder == pid).then_some(file))
            .collect();
        let mut found = false;
        for entry in fs::read_dir(expected.parent()?).ok()? {
            let path = entry.ok()?.path();
            if path.extension().is_none_or(|ext| ext != "lock") {
                continue;
            }
            let meta = fs::symlink_metadata(&path).ok()?;
            if !held.contains(&(linux_device_numbers(meta.dev()), meta.ino())) {
                continue;
            }
            if path != expected
                || !meta.is_file()
                || meta.nlink() != 1
                || (meta.dev(), meta.ino()) != (owner.lock_device, owner.lock_inode)
            {
                return None;
            }
            found = true;
        }
        (found && live_start_time(pid) == Some(birth)).then_some(owner)
    }

    fn read(home: &Path, conversation_id: &str) -> Option<Self> {
        let path = presence_lock_path(home, conversation_id)?;
        let metadata = fs::symlink_metadata(&path).ok()?;
        if !metadata.is_file() {
            return None;
        }
        let device = linux_device_numbers(metadata.dev());
        let locks = fs::read_to_string("/proc/locks").ok()?;
        let pid = exclusive_flocks(&locks)
            .find_map(|(pid, file)| (file == (device, metadata.ino())).then_some(pid))?;
        let start_time = live_start_time(pid)?;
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
        if inodes.is_empty() || live_start_time(self.pid) != Some(self.start_time) {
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
        (inodes.is_subset(&owned_inodes) && live_start_time(self.pid) == Some(self.start_time))
            .then_some(inodes)
    }
}

fn live_start_time(pid: u32) -> Option<u64> {
    let stat = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let (_, fields) = stat.rsplit_once(')')?;
    let mut fields = fields.split_whitespace();
    // Field 3 is the process state and field 22 is the start time.
    if fields.next()? == "Z" {
        return None;
    }
    fields.nth(18)?.parse().ok()
}

fn linux_device_numbers(device: u64) -> (u32, u32) {
    // Linux dev_t stores the low major bits at 8..20 and the low minor bits at
    // 0..8. The high minor and major bits occupy 20..44 and 44..64 respectively.
    let major = ((device >> 8) & 0xfff) | ((device >> 32) & 0xffff_f000);
    let minor = (device & 0xff) | ((device >> 12) & 0xffff_ff00);
    (major as u32, minor as u32)
}

type LockFile = ((u32, u32), u64);

fn exclusive_flocks(locks: &str) -> impl Iterator<Item = (u32, LockFile)> {
    locks.lines().filter_map(|line| {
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
        Some((pid, ((major, minor), locked_ino)))
    })
}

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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn device_numbers_preserve_all_linux_major_and_minor_bits() {
        assert_eq!(linux_device_numbers(0x0000_0000_0000_0801), (8, 1));
        assert_eq!(
            linux_device_numbers(0x1234_5678_9abc_def0),
            (0x1234_5cde, 0x6789_abf0)
        );
    }
}
