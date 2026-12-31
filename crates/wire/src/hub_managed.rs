//! Authenticated local handoff from Wire to the Hub's durable prompt queue.

use std::io::{self, Read, Write};
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::{Duration, Instant};

use fl_core::SessionProtocolKind;
use fl_core::state::{StateConcern, StatePayload, StateScope, validate_slug};
use fl_core::store::{StateStore, StoreError};

use crate::identity::{
    PERSONA_DERIVED_VENDORS, VendorRoute, canonical_vendor_id, normalize_persona,
};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use socket2::{Domain, SockAddr, Socket, Type};

const TIMEOUT: Duration = Duration::from_secs(3);
const MAX_REQUEST_BYTES: usize = 2 * 1024 * 1024;
const MAX_RESPONSE_BYTES: usize = 1024;

/// One Wire delivery to a particular Hub-bound session generation.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HubEnqueueRequest {
    pub vendor: String,
    pub hosted_id: String,
    pub session_protocol: SessionProtocolKind,
    pub native_session_id: String,
    pub generation: u64,
    pub wire_message_id: String,
    pub body: String,
}

/// A positive response means the Hub has already durably admitted the message.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HubEnqueueResponse {
    pub accepted: bool,
}

/// A published route already fences native discovery. The persisted reservation also
/// fences a native route observed before Hub publishes its socket or while it is stopped.
pub fn native_route_reserved(
    store: &(impl StateStore + ?Sized),
    persona: &str,
    route: &VendorRoute,
) -> Result<bool, StoreError> {
    if route.is_hub_managed() {
        return Ok(false);
    }
    let Some(persona) = normalize_persona(persona) else {
        return Ok(false);
    };
    let selected_vendor = route.canonical_vendor();
    let other_vendors = PERSONA_DERIVED_VENDORS
        .into_iter()
        .filter(|vendor| *vendor != selected_vendor && *vendor == canonical_vendor_id(vendor));
    for vendor in std::iter::once(selected_vendor).chain(other_vendors) {
        // A long persona or a generic CLI vendor can yield a key no state row can use.
        let Ok(slug) = validate_slug(&format!("hosted-session-{vendor}-{persona}")) else {
            continue;
        };
        let Some(row) =
            store.get_state_by_key(&StateScope::Workspace, StateConcern::Runtime, &slug)?
        else {
            continue;
        };
        let StatePayload::Runtime(runtime) = row.payload else {
            continue;
        };
        let value = runtime.value;
        if value["session_id"].as_str() == Some(&format!("{vendor}:{persona}"))
            && value["session_protocol"].as_str() == Some("acp_v1_stdio")
            && value["status"].as_str() != Some("decommissioned")
        {
            return Ok(true);
        }
    }
    Ok(false)
}

pub(crate) type NativeRouteReservation<'a> =
    dyn Fn(&str, &VendorRoute) -> Result<bool, StoreError> + 'a;

/// Read a single request from a same-user Wire client.
pub fn read_enqueue_request(stream: &UnixStream) -> io::Result<HubEnqueueRequest> {
    authenticate_peer(stream)?;
    read_frame(stream, MAX_REQUEST_BYTES)
}

/// Reply after the Hub has decided whether admission succeeded.
pub fn write_enqueue_response(
    stream: &UnixStream,
    response: &HubEnqueueResponse,
) -> io::Result<()> {
    write_frame(stream, response, MAX_RESPONSE_BYTES)
}

pub(crate) fn enqueue(path: &Path, request: &HubEnqueueRequest) -> io::Result<()> {
    if request.session_protocol != SessionProtocolKind::AcpV1Stdio {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid Hub session protocol",
        ));
    }
    verify_socket(path)?;
    let socket = Socket::new(Domain::UNIX, Type::STREAM, None)?;
    socket.connect_timeout(&SockAddr::unix(path)?, TIMEOUT)?;
    let stream = UnixStream::from(socket);
    authenticate_peer(&stream)?;
    write_frame(&stream, request, MAX_REQUEST_BYTES)?;
    let response = read_frame::<HubEnqueueResponse>(&stream, MAX_RESPONSE_BYTES)?;
    if !response.accepted {
        return Err(io::Error::other("Hub did not admit the Wire message"));
    }
    Ok(())
}

/// Prove that the predecessor's local endpoint has no listener before reattaching.
pub(crate) fn endpoint_is_vacant(path: &Path) -> io::Result<bool> {
    let probe = || {
        verify_socket(path)?;
        let socket = Socket::new(Domain::UNIX, Type::STREAM, None)?;
        socket.connect_timeout(&SockAddr::unix(path)?, Duration::from_millis(250))
    };
    match probe() {
        Ok(()) => Ok(false),
        Err(error)
            if matches!(
                error.kind(),
                io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused
            ) =>
        {
            Ok(true)
        }
        Err(error) => Err(error),
    }
}

fn verify_socket(path: &Path) -> io::Result<()> {
    let permit_error = || io::Error::new(io::ErrorKind::PermissionDenied, "untrusted Hub endpoint");
    let dir = path
        .parent()
        .filter(|dir| dir.is_absolute())
        .ok_or_else(permit_error)?;
    if dir.canonicalize()? != dir {
        return Err(permit_error());
    }
    let dir = dir.symlink_metadata()?;
    let endpoint = path.symlink_metadata()?;
    let uid = unsafe { libc::geteuid() };
    if !dir.is_dir()
        || dir.uid() != uid
        || dir.mode() & 0o077 != 0
        || !endpoint.file_type().is_socket()
        || endpoint.uid() != uid
        || endpoint.mode() & 0o077 != 0
    {
        return Err(permit_error());
    }
    Ok(())
}

fn authenticate_peer(stream: &UnixStream) -> io::Result<()> {
    if peer_uid(stream)? != unsafe { libc::geteuid() } {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "unexpected Hub handoff peer",
        ));
    }
    Ok(())
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn peer_uid(stream: &UnixStream) -> io::Result<u32> {
    use std::os::fd::AsRawFd;

    let mut credentials = libc::ucred {
        pid: 0,
        uid: 0,
        gid: 0,
    };
    let mut size = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    let result = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&raw mut credentials).cast(),
            &raw mut size,
        )
    };
    if result != 0 {
        return Err(io::Error::last_os_error());
    }
    if size as usize != std::mem::size_of::<libc::ucred>() {
        return Err(io::Error::other("incomplete Hub handoff peer credentials"));
    }
    Ok(credentials.uid)
}

#[cfg(any(
    target_vendor = "apple",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd",
    target_os = "dragonfly"
))]
fn peer_uid(stream: &UnixStream) -> io::Result<u32> {
    use std::os::fd::AsRawFd;

    let mut uid = 0;
    let mut gid = 0;
    if unsafe { libc::getpeereid(stream.as_raw_fd(), &raw mut uid, &raw mut gid) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(uid)
}

#[cfg(not(any(
    target_os = "linux",
    target_os = "android",
    target_vendor = "apple",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd",
    target_os = "dragonfly"
)))]
fn peer_uid(_stream: &UnixStream) -> io::Result<u32> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "Hub handoff requires peer credentials",
    ))
}

fn remaining(deadline: Instant) -> io::Result<Duration> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|time| !time.is_zero())
        .ok_or_else(|| io::Error::new(io::ErrorKind::TimedOut, "Hub handoff timed out"))
}

fn read_frame<T: DeserializeOwned>(mut stream: &UnixStream, limit: usize) -> io::Result<T> {
    let deadline = Instant::now() + TIMEOUT;
    let mut frame = Vec::new();
    let mut bytes = [0; 8192];
    loop {
        stream.set_read_timeout(Some(remaining(deadline)?))?;
        let read = stream.read(&mut bytes)?;
        if read == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "incomplete Hub handoff",
            ));
        }
        if frame.len() + read > limit {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "oversize Hub handoff",
            ));
        }
        frame.extend_from_slice(&bytes[..read]);
        if let Some(newline) = bytes[..read].iter().position(|byte| *byte == b'\n') {
            if newline + 1 != read {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "extra Hub handoff data",
                ));
            }
            return serde_json::from_slice(&frame).map_err(io::Error::from);
        }
    }
}

fn write_frame(mut stream: &UnixStream, value: &impl Serialize, limit: usize) -> io::Result<()> {
    let mut frame = serde_json::to_vec(value)?;
    frame.push(b'\n');
    if frame.len() > limit {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "oversize Hub handoff",
        ));
    }
    let deadline = Instant::now() + TIMEOUT;
    let mut bytes = frame.as_slice();
    while !bytes.is_empty() {
        stream.set_write_timeout(Some(remaining(deadline)?))?;
        let written = stream.write(bytes)?;
        if written == 0 {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "incomplete Hub handoff",
            ));
        }
        bytes = &bytes[written..];
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use fl_core::MemStore;
    use fl_core::at::At;
    use fl_core::state::{MergeMode, RuntimeEntry, SensitivityPatch, UpsertStateArgs};

    use super::*;

    #[test]
    fn native_reservation_accepts_a_valid_persona_with_unrepresentable_hosted_keys() {
        let store = MemStore::default();
        let persona = "p".repeat(40);
        let route = VendorRoute::codex("native-thread".into(), None);

        assert_eq!(
            normalize_persona(&persona).as_deref(),
            Some(persona.as_str())
        );
        assert!(!native_route_reserved(&store, &persona, &route).unwrap());
    }

    #[test]
    fn native_reservation_checks_valid_alternates_for_a_non_slug_host_cli_vendor() {
        let store = MemStore::default();
        let route = VendorRoute::HostCli {
            vendor: "third.party/cli".into(),
            session_id: "native-session".into(),
            cwd: None,
            tmux_target: None,
            tmux_pane: None,
        };

        assert!(!native_route_reserved(&store, "ada", &route).unwrap());
        store
            .upsert_state(UpsertStateArgs {
                scope: StateScope::Workspace,
                slug: "hosted-session-claude-ada".into(),
                sensitivity: SensitivityPatch::Inherit,
                payload: StatePayload::Runtime(RuntimeEntry {
                    value: serde_json::json!({
                        "session_id": "claude:ada",
                        "session_protocol": "acp_v1_stdio",
                        "status": "running",
                    }),
                    merge_mode: MergeMode::LastWriter,
                }),
                at: At::from_unix_millis(10),
                by: "fixture".into(),
            })
            .unwrap();
        assert!(native_route_reserved(&store, "ada", &route).unwrap());
    }
}
