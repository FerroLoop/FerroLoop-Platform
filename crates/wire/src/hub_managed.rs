//! Authenticated local handoff from Wire to the Hub's durable prompt queue.

use std::collections::BTreeSet;
use std::io::{self, Read, Write};
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::{Duration, Instant};

use ferrohost_codex_route_evidence as codex_route;
use fl_core::SessionProtocolKind;
use fl_core::state::{StateConcern, StatePayload, StateScope, hosted_respawn_state_slug};
use fl_core::store::{StateStore, StoreError};
use fl_core::vendor::VendorRegistry;

use crate::identity::{
    PERSONA_DERIVED_VENDORS, VendorRoute, normalize_persona, parse_hosted_identity,
};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use socket2::{Domain, SockAddr, Socket, Type};

const TIMEOUT: Duration = Duration::from_secs(3);
const MAX_REQUEST_BYTES: usize = 2 * 1024 * 1024;
const MAX_RESPONSE_BYTES: usize = 1024;
const HOSTED_SESSION_SLUG_PREFIX: &str = "hosted-session-";
const STATUS_DECOMMISSIONING: &str = "decommissioning";
const STATUS_DECOMMISSIONED: &str = "decommissioned";

#[derive(Deserialize)]
struct HostedHandbackFence {
    generation: String,
    #[serde(default)]
    prior_generations: BTreeSet<String>,
    #[allow(dead_code)]
    predecessor: uuid::Uuid,
    #[allow(dead_code)]
    successor: uuid::Uuid,
    #[allow(dead_code)]
    successor_route: VendorRoute,
    #[allow(dead_code)]
    assignment: fl_core::AgentId,
    #[allow(dead_code)]
    predecessor_route: VendorRoute,
    #[allow(dead_code)]
    primary: std::path::PathBuf,
    #[allow(dead_code)]
    fallback: Option<std::path::PathBuf>,
    #[serde(default)]
    #[allow(dead_code)]
    prior_external_fallback: Option<crate::identity::RouteEntry>,
    #[serde(default)]
    #[allow(dead_code)]
    stop_boot_id: Option<uuid::Uuid>,
    #[serde(default)]
    #[allow(dead_code)]
    runtime_released: bool,
    #[serde(default)]
    #[allow(dead_code)]
    published: bool,
}

impl HostedHandbackFence {
    fn fences_generation(&self, generation: &str) -> bool {
        self.generation == generation || self.prior_generations.contains(generation)
    }
}

#[derive(Deserialize)]
struct HostedSessionFenceRow {
    persona: String,
    status: String,
    #[serde(default)]
    hydration_generation: Option<String>,
}

/// `true` when `s` is a valid 36-character lowercase hex UUIDv7 generation token.
pub fn is_valid_hydration_generation(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() != 36 {
        return false;
    }
    for (i, &ch) in b.iter().enumerate() {
        match i {
            8 | 13 | 18 | 23 => {
                if ch != b'-' {
                    return false;
                }
            }
            14 => {
                if ch != b'7' {
                    return false;
                }
            }
            19 => {
                if !matches!(ch, b'8' | b'9' | b'a' | b'b') {
                    return false;
                }
            }
            _ => {
                if !matches!(ch, b'0'..=b'9' | b'a'..=b'f') {
                    return false;
                }
            }
        }
    }
    true
}

/// Refuse workspace registration when `caller_generation` is a valid UUIDv7 token
/// that has been handed back, superseded by a newer hosted launch, or matches only
/// decommissioning/decommissioned hosted sessions for `persona`.
pub fn fence_hydration_register(
    store: &(impl StateStore + ?Sized),
    persona: &str,
    caller_generation: Option<&str>,
) -> Result<(), String> {
    let Some(g_caller) = caller_generation.map(str::trim).filter(|g| !g.is_empty()) else {
        return Ok(());
    };
    if !is_valid_hydration_generation(g_caller) {
        return Ok(());
    }
    let persona_lower = persona.trim().to_ascii_lowercase();
    let handback_slug =
        hosted_respawn_state_slug(&format!("{}:{persona_lower}", codex_route::VENDOR_ID));
    if let Some(entry) = store
        .get_state_by_key(
            &StateScope::Workspace,
            StateConcern::Runtime,
            &handback_slug,
        )
        .map_err(|error| error.to_string())?
        && let StatePayload::Runtime(mut runtime) = entry.payload
        && let Some(raw_handback) = runtime
            .value
            .as_object_mut()
            .and_then(|fields| fields.remove("handback"))
    {
        let handback: HostedHandbackFence = serde_json::from_value(raw_handback)
            .map_err(|_| "cannot verify hosted handback intent".to_owned())?;
        if handback.fences_generation(g_caller) {
            return Err(format!(
                "registration refused for `{persona_lower}`: launch generation `{g_caller}` was handed back"
            ));
        }
    }
    let entries = store
        .list_state(Some(&StateScope::Workspace), Some(StateConcern::Runtime))
        .map_err(|error| error.to_string())?;
    let matching: Vec<HostedSessionFenceRow> = entries
        .into_iter()
        .filter(|entry| entry.slug.starts_with(HOSTED_SESSION_SLUG_PREFIX))
        .filter_map(|entry| {
            let StatePayload::Runtime(runtime) = entry.payload else {
                return None;
            };
            serde_json::from_value::<HostedSessionFenceRow>(runtime.value).ok()
        })
        .filter(|row| row.persona.eq_ignore_ascii_case(&persona_lower))
        .collect();
    if matching.is_empty() {
        return Ok(());
    }
    let superseded_by_newer = matching.iter().any(|row| {
        row.hydration_generation
            .as_deref()
            .is_some_and(|g_rec| g_caller < g_rec)
    });
    let has_matching_live = matching.iter().any(|row| {
        !matches!(
            row.status.as_str(),
            STATUS_DECOMMISSIONING | STATUS_DECOMMISSIONED
        ) && row.hydration_generation.as_deref() == Some(g_caller)
    });
    let all_matching_decommissioned = !has_matching_live
        && matching.iter().any(|row| {
            matches!(
                row.status.as_str(),
                STATUS_DECOMMISSIONING | STATUS_DECOMMISSIONED
            )
        })
        && !matching.iter().any(|row| {
            !matches!(
                row.status.as_str(),
                STATUS_DECOMMISSIONING | STATUS_DECOMMISSIONED
            )
        });
    if !has_matching_live && (superseded_by_newer || all_matching_decommissioned) {
        return Err(format!(
            "registration refused for `{persona_lower}`: session launch generation `{g_caller}` was superseded by a newer launch; this process should exit"
        ));
    }
    Ok(())
}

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
    let Some(persona) = normalize_persona(persona) else {
        return Ok(false);
    };
    for row in store.list_state(Some(&StateScope::Workspace), Some(StateConcern::Runtime))? {
        let Some(stem) = row.slug.strip_prefix(HOSTED_SESSION_SLUG_PREFIX) else {
            continue;
        };
        let StatePayload::Runtime(runtime) = row.payload else {
            continue;
        };
        let value = runtime.value;
        if value["status"].as_str() == Some(STATUS_DECOMMISSIONED) {
            continue;
        }
        // Missing is legacy Native. Present null or malformed labels still reserve the seat.
        let reserved = match value.get("session_protocol") {
            None => false,
            Some(protocol) => match protocol.as_str() {
                Some("native") => false,
                Some("acp_v1_stdio") => !route.is_hub_managed(),
                _ => true,
            },
        };
        if reserved && hosted_row_matches_persona(stem, &value, &persona, route.canonical_vendor())
        {
            return Ok(true);
        }
    }
    Ok(false)
}

fn hosted_row_matches_persona(
    stem: &str,
    value: &serde_json::Value,
    requested: &str,
    selected_vendor: &str,
) -> bool {
    let persona = value["persona"].as_str();
    let session = value["session_id"].as_str();
    if persona.is_some() || session.is_some() {
        return persona.and_then(normalize_persona).as_deref() == Some(requested)
            || session.is_some_and(|id| {
                if let Some((_, suffix)) = id.rsplit_once(':') {
                    normalize_persona(suffix).as_deref() == Some(requested)
                } else {
                    parse_hosted_identity(id).is_ok_and(|(_, persona)| persona == requested)
                }
            });
    }

    // Shorter vendor prefixes must not mistake a hyphenated vendor for part of the persona.
    let registry = VendorRegistry::global().list();
    value["vendor"]
        .as_str()
        .into_iter()
        .chain(std::iter::once(selected_vendor))
        .chain(PERSONA_DERIVED_VENDORS)
        .chain(registry.iter().map(|vendor| vendor.id.as_str()))
        .filter_map(|vendor| {
            let vendor = vendor.trim();
            let (prefix, suffix) = stem.split_at_checked(vendor.len())?;
            let suffix = suffix.strip_prefix('-')?;
            (!vendor.is_empty() && prefix.eq_ignore_ascii_case(vendor))
                .then_some((vendor.len(), suffix))
        })
        .max_by_key(|(prefix_len, _)| *prefix_len)
        .and_then(|(_, suffix)| normalize_persona(suffix))
        .as_deref()
        == Some(requested)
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
    fn native_reservation_distinguishes_absent_protocol_from_present_unsupported_values() {
        use serde_json::{Value, json};

        let store = MemStore::default();
        let route = VendorRoute::codex("native-thread".into(), None);
        let variants = [
            (None, false),
            (Some(json!("native")), false),
            (Some(json!("acp_v1_stdio")), true),
            (Some(json!("codex_app_server_v1")), true),
            (Some(json!("future_v2")), true),
            (Some(json!("")), true),
            (Some(Value::Null), true),
            (Some(json!(2)), true),
            (Some(json!(true)), true),
            (Some(json!(["native"])), true),
            (Some(json!({"kind": "native"})), true),
            (Some(json!(" native ")), true),
            (Some(json!("Native")), true),
        ];
        let mut tick = 0;
        for (protocol, reserves) in variants {
            for status in [
                None,
                Some(Value::Null),
                Some(json!("spinning_up")),
                Some(json!("stopped")),
                Some(json!("Decommissioned")),
                Some(json!("decommissioned")),
            ] {
                let mut row = json!({"session_id": "antigravity:ada"});
                if let Some(protocol) = &protocol {
                    row["session_protocol"] = protocol.clone();
                }
                if let Some(status) = &status {
                    row["status"] = status.clone();
                }
                let expected =
                    reserves && status.as_ref().and_then(Value::as_str) != Some("decommissioned");
                let context = format!("{row}");
                tick += 1;
                store
                    .upsert_state(UpsertStateArgs {
                        scope: StateScope::Workspace,
                        slug: "hosted-session-antigravity-ada".into(),
                        sensitivity: SensitivityPatch::Inherit,
                        payload: StatePayload::Runtime(RuntimeEntry {
                            value: row,
                            merge_mode: MergeMode::LastWriter,
                        }),
                        at: At::from_unix_millis(tick),
                        by: "fixture".into(),
                    })
                    .unwrap();
                assert_eq!(
                    native_route_reserved(&store, "ADA", &route).unwrap(),
                    expected,
                    "{context}"
                );
                assert!(
                    !native_route_reserved(&store, "bea", &route).unwrap(),
                    "{context}"
                );
            }
        }
    }

    #[test]
    fn r1_protocol_reservation_matches_cross_vendor_aliases_and_longest_slug_prefix() {
        use serde_json::json;

        let native = VendorRoute::HostCli {
            vendor: "CuStOm".into(),
            session_id: "control".into(),
            cwd: None,
            tmux_target: None,
            tmux_pane: None,
        };
        let tmp = tempfile::tempdir().unwrap();
        let managed = VendorRoute::HubManaged {
            vendor: "antigravity".into(),
            hosted_id: "antigravity:ada".into(),
            session_protocol: SessionProtocolKind::AcpV1Stdio,
            hub_socket_path: tmp.path().join("queue.sock"),
            native_session_id: "acp-thread".into(),
            generation: 1,
        };
        for (slug, field, wrong_persona) in [
            (
                "openai-api-ada",
                json!({"session_id": " OPENAI-API:AdA "}),
                "api-ada",
            ),
            (
                "custom-tools-ada",
                json!({"persona": " Ada ", "session_id": null}),
                "tools-ada",
            ),
            (
                "custom-tools-ada",
                json!({"session_id": " Custom-Tools:AdA "}),
                "tools-ada",
            ),
            (
                "custom-tools-ada",
                json!({"vendor": "CUSTOM-TOOLS", "persona": 17}),
                "tools-ada",
            ),
            ("openai-api-ada", json!({"session_id": null}), "api-ada"),
            ("claude-ada", json!({"session_id": "AdA.Claude"}), "bea"),
        ] {
            for (protocol, native_blocked, managed_blocked) in [
                ("future_v2", true, true),
                ("acp_v1_stdio", true, false),
                ("native", false, false),
            ] {
                let store = MemStore::default();
                let mut value = field.clone();
                value["session_protocol"] = json!(protocol);
                value["status"] = json!("stopped");
                store
                    .upsert_state(UpsertStateArgs {
                        scope: StateScope::Workspace,
                        slug: format!("hosted-session-{slug}"),
                        sensitivity: SensitivityPatch::Inherit,
                        payload: StatePayload::Runtime(RuntimeEntry {
                            value,
                            merge_mode: MergeMode::LastWriter,
                        }),
                        at: At::from_unix_millis(1),
                        by: "fixture".into(),
                    })
                    .unwrap();
                assert_eq!(
                    native_route_reserved(&store, " ADA ", &native).unwrap(),
                    native_blocked,
                    "{slug} {field} {protocol}"
                );
                assert_eq!(
                    native_route_reserved(&store, "ada", &managed).unwrap(),
                    managed_blocked
                );
                assert!(!native_route_reserved(&store, wrong_persona, &native).unwrap());
            }
        }

        // A real stored persona wins over a coincidental slug suffix.
        let store = MemStore::default();
        store
            .upsert_state(UpsertStateArgs {
                scope: StateScope::Workspace,
                slug: "hosted-session-custom-ada".into(),
                sensitivity: SensitivityPatch::Inherit,
                payload: StatePayload::Runtime(RuntimeEntry {
                    value: json!({"persona": "bea", "session_protocol": "future_v2"}),
                    merge_mode: MergeMode::LastWriter,
                }),
                at: At::from_unix_millis(1),
                by: "fixture".into(),
            })
            .unwrap();
        assert!(!native_route_reserved(&store, "ada", &native).unwrap());
        assert!(native_route_reserved(&store, "bea", &native).unwrap());
    }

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

    #[test]
    fn fence_hydration_register_enforces_superseded_decommissioned_handback_and_multivendor() {
        const G1: &str = "01950000-0000-7000-8000-000000000001";
        const G2: &str = "01950000-0000-7000-8000-000000000002";
        const G3: &str = "01950000-0000-7000-8000-000000000003";

        assert!(is_valid_hydration_generation(G1));
        assert!(!is_valid_hydration_generation("not-a-uuidv7"));
        assert!(!is_valid_hydration_generation(
            "01950000-0000-4000-8000-000000000001"
        ));

        let put = |store: &MemStore, slug: &str, value: serde_json::Value| {
            store
                .upsert_state(UpsertStateArgs {
                    scope: StateScope::Workspace,
                    slug: slug.into(),
                    sensitivity: SensitivityPatch::Inherit,
                    payload: StatePayload::Runtime(RuntimeEntry {
                        value,
                        merge_mode: MergeMode::LastWriter,
                    }),
                    at: At::from_unix_millis(10),
                    by: "fixture".into(),
                })
                .unwrap();
        };

        let store = MemStore::default();
        assert!(fence_hydration_register(&store, "ada", Some(G1)).is_ok());
        assert!(fence_hydration_register(&store, "ada", None).is_ok());
        assert!(fence_hydration_register(&store, "ada", Some("non-uuid")).is_ok());

        // Superseded generation is refused; live matching generation is allowed.
        put(
            &store,
            "hosted-session-codex-ada",
            serde_json::json!({
                "session_id": "codex:ada",
                "persona": "Ada",
                "status": "running",
                "hydration_generation": G2,
            }),
        );
        assert!(
            fence_hydration_register(&store, "ada", Some(G1))
                .unwrap_err()
                .contains("was superseded by a newer launch")
        );
        assert!(fence_hydration_register(&store, "ada", Some(G2)).is_ok());

        // Multi-vendor: a second live session on G1 keeps G1 admissible even while G2 > G1 exists.
        put(
            &store,
            "hosted-session-claude-ada",
            serde_json::json!({
                "session_id": "claude:ada",
                "persona": "ada",
                "status": "running",
                "hydration_generation": G1,
            }),
        );
        assert!(fence_hydration_register(&store, "ada", Some(G1)).is_ok());

        // All matching sessions decommissioning/decommissioned refuses any valid generation.
        put(
            &store,
            "hosted-session-codex-ada",
            serde_json::json!({
                "session_id": "codex:ada",
                "persona": "ada",
                "status": "decommissioned",
            }),
        );
        put(
            &store,
            "hosted-session-claude-ada",
            serde_json::json!({
                "session_id": "claude:ada",
                "persona": "ada",
                "status": "decommissioning",
            }),
        );
        assert!(
            fence_hydration_register(&store, "ada", Some(G3))
                .unwrap_err()
                .contains("was superseded by a newer launch")
        );

        // Handback fences both `generation` and `prior_generations`, even if a live row exists.
        put(
            &store,
            "hosted-session-codex-ada",
            serde_json::json!({
                "session_id": "codex:ada",
                "persona": "ada",
                "status": "running",
                "hydration_generation": G2,
            }),
        );
        let handback_slug = hosted_respawn_state_slug("codex:ada");
        let assignment = fl_core::AgentId(fl_core::ids::seq_iri(1));
        let predecessor = uuid::Uuid::parse_str("01950000-0000-7000-8000-000000000010").unwrap();
        let successor = uuid::Uuid::parse_str("01950000-0000-7000-8000-000000000020").unwrap();
        put(
            &store,
            &handback_slug,
            serde_json::json!({
                "handback": {
                    "generation": G2,
                    "prior_generations": [G1],
                    "predecessor": predecessor,
                    "successor": successor,
                    "successor_route": VendorRoute::codex(successor.to_string(), None),
                    "assignment": assignment,
                    "predecessor_route": VendorRoute::codex(predecessor.to_string(), None),
                    "primary": "/tmp/routes.json",
                    "fallback": null,
                    "published": true,
                }
            }),
        );
        assert!(
            fence_hydration_register(&store, "ada", Some(G2))
                .unwrap_err()
                .contains("was handed back")
        );
        assert!(
            fence_hydration_register(&store, "ada", Some(G1))
                .unwrap_err()
                .contains("was handed back")
        );
        assert!(fence_hydration_register(&store, "ada", Some(G3)).is_ok());

        // Partial handback missing required Hub fields fails closed.
        put(
            &store,
            &handback_slug,
            serde_json::json!({
                "handback": {
                    "generation": G2,
                    "prior_generations": [G1],
                    "published": true,
                }
            }),
        );
        assert!(
            fence_hydration_register(&store, "ada", Some(G3))
                .unwrap_err()
                .contains("cannot verify hosted handback intent")
        );

        // Malformed handback fails closed.
        put(
            &store,
            &handback_slug,
            serde_json::json!({ "handback": 42 }),
        );
        assert!(
            fence_hydration_register(&store, "ada", Some(G3))
                .unwrap_err()
                .contains("cannot verify hosted handback intent")
        );
    }
}
