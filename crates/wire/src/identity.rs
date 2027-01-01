//! Sender persona resolution, live vendor route table, and passive route discovery (spec §3.1).

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{self, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

pub use ferrohost_antigravity_route_evidence::agentapi::{agy_exe_is_usable, resolve_agy_exe};
#[cfg(test)]
use ferrohost_antigravity_route_evidence::cli_log_candidates as agy_log_candidates;
use ferrohost_antigravity_route_evidence::{self as antigravity_route, control as agy_control};
use ferrohost_antigravity_transcript_evidence::{IdentityRecordKind, identity_record_kind};
use ferrohost_claude_route_evidence as claude_route;
use ferrohost_claude_route_evidence::project_transcript_candidates;
pub use ferrohost_claude_route_evidence::resolve_claude_key_path;
use ferrohost_claude_terminal::{CLAUDE_BINARY, session_id_candidates_from_cmdline};
use ferrohost_claude_transcript_evidence as claude_transcript;
use ferrohost_codex_route_evidence::{
    self as codex_route, DirectRouteBinding, rollout_files as codex_rollout_files,
};
use ferrohost_codex_terminal::CODEX_BINARY;
use ferrohost_codex_transcript_evidence::{ResponseItem, is_tool_output_kind};
use ferrohost_contracts::RouteEnvelope;
use ferrohost_grok_route_evidence as grok_route;
use ferrohost_lemonade_terminal as lemonade_terminal;
use ferrohost_muse_route_evidence::{self as muse_route, transcripts as muse_transcripts};
use ferrohost_muse_transcript_evidence::{identity_model_messages_text, is_accepted_user_intent};
use ferrohost_ollama_terminal as ollama_terminal;
use fl_core::agent::{
    AgentRecord, AgentRegistrationPolicy, AgentRole, AgentStatus, RegisterAgentArgs,
};
use fl_core::at::At;
use fl_core::ferrowire::{WireDeliveryRuntime, hosted_codex_runtime_slug};
use fl_core::ids::RevisionId;
use fl_core::state::{StateConcern, StatePayload, StateScope, validate_slug};
use fl_core::store::{AgentRegistry, StateStore, StoreError};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::dispatch_diagnostics::{
    MAX_REGISTRATION_DIAGNOSTICS, RegistrationConflictReason, RegistrationDiagnosticOutcome,
    RouteAdapter, RouteRegistrationDiagnostic, sanitize_generation_token,
};

pub(crate) mod persisted;
pub mod refusal_observation;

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
    Native(agy_control::NativeEndpointOwner),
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
            EndpointOwner::Native(owner) => {
                if owner.is_current() {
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
    let (port, token) = agy_control::checked_endpoint(address, token, operation)?;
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
        let process_home = std::env::var_os("HOME");
        let home = home_override.or_else(|| process_home.as_deref().map(Path::new))?;
        agy_control::NativeEndpointOwner::capture(home, conversation_id, port)
            .map(EndpointOwner::Native)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (conversation_id, port, home_override);
        None
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum VendorRoute {
    Claude {
        pid: u32,
        session_id: String,
        socket_path: PathBuf,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        key_path: Option<PathBuf>,
    },
    Agy {
        conversation_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        ls_pid: Option<u32>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        ls_address: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        csrf_token: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        agentapi_exe: Option<PathBuf>,
    },
    Codex {
        thread_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        cwd: Option<PathBuf>,
    },
    Muse {
        session_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        cwd: Option<PathBuf>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        tmux_target: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        tmux_pane: Option<String>,
    },
    Grok {
        session_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        cwd: Option<PathBuf>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        tmux_target: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        tmux_pane: Option<String>,
    },
    HostCli {
        vendor: String,
        session_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        cwd: Option<PathBuf>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        tmux_target: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        tmux_pane: Option<String>,
    },
    /// Exact hosted session binding whose durable prompt queue is owned by the Hub.
    HubManaged {
        vendor: String,
        hosted_id: String,
        session_protocol: fl_core::SessionProtocolKind,
        hub_socket_path: PathBuf,
        native_session_id: String,
        generation: u64,
    },
    /// Used by deterministic integration tests to capture pushed deliveries without vendor binaries.
    Webhook { socket_path: PathBuf },
}

pub fn canonical_vendor_id(raw: &str) -> &str {
    let trimmed = raw.trim();
    if trimmed.eq_ignore_ascii_case(antigravity_route::LEGACY_ROUTE_ID)
        || trimmed.eq_ignore_ascii_case(antigravity_route::VENDOR_ID)
    {
        antigravity_route::VENDOR_ID
    } else if trimmed.eq_ignore_ascii_case(claude_route::VENDOR_ID) {
        claude_route::VENDOR_ID
    } else if trimmed.eq_ignore_ascii_case(codex_route::VENDOR_ID) {
        codex_route::VENDOR_ID
    } else if trimmed.eq_ignore_ascii_case(muse_route::VENDOR_ID) {
        muse_route::VENDOR_ID
    } else if trimmed.eq_ignore_ascii_case(grok_route::VENDOR_ID) {
        grok_route::VENDOR_ID
    } else if trimmed.eq_ignore_ascii_case(lemonade_terminal::ENGINE) {
        lemonade_terminal::ENGINE
    } else if trimmed.eq_ignore_ascii_case(ollama_terminal::ENGINE) {
        ollama_terminal::ENGINE
    } else if trimmed.eq_ignore_ascii_case("host_cli") {
        "host_cli"
    } else if trimmed.eq_ignore_ascii_case("webhook") {
        "webhook"
    } else {
        trimmed
    }
}

fn is_known_hosted_vendor(vendor_lower: &str) -> bool {
    PERSONA_DERIVED_VENDORS.contains(&vendor_lower)
        || fl_core::lookup_vendor(vendor_lower).is_some()
}

/// Parse a `FL_HOSTED_ID` or hosted session identifier into `(canonical_vendor, normalized_persona)`.
///
/// Accepts `<vendor>:<persona>` (`"antigravity:feira"`, `"agy:feira"`, `"codex:fiona"`) as well as
/// `<Persona>.<vendor>` (`"Feira.antigravity"`) and `"muse.<persona>"` (`"muse.ada"`). Fails closed
/// (`Err`) on empty or malformed values.
pub fn parse_hosted_identity(raw: &str) -> Result<(String, String), &'static str> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("hosted identity is empty");
    }
    if trimmed.contains(':') && trimmed.contains('.') {
        return Err("hosted identity cannot mix ':' and '.' separators");
    }
    if let Some((vendor_raw, persona_raw)) = trimmed.split_once(':') {
        if persona_raw.contains(':') {
            return Err("malformed hosted identity");
        }
        let vendor_lower = vendor_raw.trim().to_ascii_lowercase();
        if vendor_lower.is_empty() || !is_known_hosted_vendor(&vendor_lower) {
            return Err("unknown vendor in hosted identity");
        }
        let persona = normalize_persona(persona_raw).ok_or("invalid persona in hosted identity")?;
        return Ok((canonical_vendor_id(&vendor_lower).to_string(), persona));
    }
    if let Some((first_raw, second_raw)) = trimmed.split_once('.') {
        if second_raw.contains('.') {
            return Err("malformed hosted identity");
        }
        if first_raw.trim().eq_ignore_ascii_case(muse_route::VENDOR_ID) {
            let persona =
                normalize_persona(second_raw).ok_or("invalid persona in hosted identity")?;
            if persona == muse_route::VENDOR_ID {
                return Err("invalid Muse persona in hosted identity");
            }
            return Ok((muse_route::VENDOR_ID.to_string(), persona));
        }
        let vendor_lower = second_raw.trim().to_ascii_lowercase();
        if vendor_lower.is_empty() || !is_known_hosted_vendor(&vendor_lower) {
            return Err("unknown vendor in hosted identity");
        }
        let persona = normalize_persona(first_raw).ok_or("invalid persona in hosted identity")?;
        return Ok((canonical_vendor_id(&vendor_lower).to_string(), persona));
    }
    Err("malformed hosted identity")
}

impl VendorRoute {
    /// Construct a native Codex route with the original thread ID and working directory.
    pub fn codex(thread_id: String, cwd: Option<PathBuf>) -> Self {
        Self::Codex { thread_id, cwd }
    }

    pub(crate) fn claude_binding(&self) -> Option<claude_route::DirectRouteBinding<'_>> {
        let Self::Claude {
            pid,
            session_id,
            socket_path,
            key_path,
        } = self
        else {
            return None;
        };
        Some(claude_route::DirectRouteBinding::new(
            *pid,
            session_id,
            socket_path,
            key_path.as_deref(),
        ))
    }

    /// Borrow native Codex route fields without normalizing the stored ID or path.
    pub fn codex_binding(&self) -> Option<DirectRouteBinding<'_>> {
        let Self::Codex { thread_id, cwd } = self else {
            return None;
        };
        Some(DirectRouteBinding::new(thread_id, cwd.as_deref()))
    }

    /// Adapt the old typed route without changing the route API or its persisted representation.
    pub(crate) fn terminal_prompt_binding(&self) -> Option<(RouteEnvelope<Value>, Option<&Path>)> {
        let (binding, cwd) = match self {
            Self::Grok {
                session_id,
                cwd,
                tmux_target,
                tmux_pane,
            } => (
                grok_route::terminal_prompt_envelope(
                    session_id,
                    tmux_target.as_deref(),
                    tmux_pane.as_deref(),
                ),
                cwd,
            ),
            Self::Muse {
                session_id,
                cwd,
                tmux_target,
                tmux_pane,
            } => (
                muse_route::terminal_prompt_envelope(
                    session_id,
                    tmux_target.as_deref(),
                    tmux_pane.as_deref(),
                ),
                cwd,
            ),
            _ => return None,
        };
        Some((binding, cwd.as_deref()))
    }

    pub fn canonical_vendor(&self) -> &str {
        match self {
            Self::HostCli { vendor, .. } | Self::HubManaged { vendor, .. } => {
                canonical_vendor_id(vendor)
            }
            _ => self.hosted_vendor_id().unwrap_or("webhook"),
        }
    }

    /// Vendor identity recorded for hosted lifecycle decisions. Generic CLI routes retain their
    /// original vendor spelling, including aliases and whitespace. Webhooks have no hosted vendor.
    pub fn hosted_vendor_id(&self) -> Option<&str> {
        match self {
            Self::Claude { .. } => Some(claude_route::VENDOR_ID),
            Self::Agy { .. } => Some(antigravity_route::VENDOR_ID),
            Self::Codex { .. } => Some(codex_route::VENDOR_ID),
            Self::Muse { .. } => Some(muse_route::VENDOR_ID),
            Self::Grok { .. } => Some(grok_route::VENDOR_ID),
            Self::HostCli { vendor, .. } | Self::HubManaged { vendor, .. } => Some(vendor),
            Self::Webhook { .. } => None,
        }
    }

    /// Match a hosted record's vendor. Only generic CLI routes compare ASCII case-insensitively.
    pub fn matches_hosted_vendor(&self, vendor: &str) -> bool {
        match self {
            Self::HostCli {
                vendor: route_vendor,
                ..
            } => route_vendor.eq_ignore_ascii_case(vendor),
            _ => self.hosted_vendor_id() == Some(vendor),
        }
    }

    /// Match a requested session ID or its legacy prefixed form. Only the request is trimmed.
    pub fn matches_session_id(&self, raw_id: &str) -> bool {
        let requested = raw_id.trim();
        let matches = |session_id: &str, legacy_prefix: &str| {
            requested == session_id || requested.strip_prefix(legacy_prefix) == Some(session_id)
        };
        match self {
            Self::Claude { session_id, .. } => {
                matches(session_id, claude_route::LEGACY_SESSION_ID_PREFIX)
            }
            Self::Agy {
                conversation_id, ..
            } => matches(conversation_id, antigravity_route::LEGACY_SESSION_ID_PREFIX),
            Self::Codex { .. } => self.codex_binding().is_some_and(|binding| {
                matches(
                    binding.raw_thread_id(),
                    codex_route::LEGACY_SESSION_ID_PREFIX,
                )
            }),
            // Terminal discovery can find these routes before there is a transcript ID.
            Self::Muse { session_id, .. } => {
                !session_id.is_empty() && matches(session_id, muse_route::LEGACY_SESSION_ID_PREFIX)
            }
            Self::Grok { session_id, .. } => {
                !session_id.is_empty() && matches(session_id, grok_route::LEGACY_SESSION_ID_PREFIX)
            }
            Self::HostCli {
                vendor, session_id, ..
            } => {
                !session_id.is_empty()
                    && (requested == session_id
                        || requested.strip_prefix(&format!("{vendor}-"))
                            == Some(session_id.as_str())
                        || requested.strip_prefix("host_cli-") == Some(session_id.as_str()))
            }
            Self::HubManaged {
                hosted_id,
                native_session_id,
                ..
            } => requested == hosted_id || requested == native_session_id,
            Self::Webhook { .. } => false,
        }
    }

    pub fn session_identity(&self) -> Option<(&'static str, &str)> {
        let (kind, raw_id) = match self {
            Self::Claude { .. } => return self.claude_binding()?.session_identity(),
            Self::Agy {
                conversation_id, ..
            } => (antigravity_route::LEGACY_ROUTE_ID, conversation_id.as_str()),
            Self::Codex { .. } => return self.codex_binding()?.session_identity(),
            Self::Muse { session_id, .. } => (muse_route::VENDOR_ID, session_id.as_str()),
            Self::Grok { session_id, .. } => (grok_route::VENDOR_ID, session_id.as_str()),
            Self::HostCli { session_id, .. } => ("host_cli", session_id.as_str()),
            Self::HubManaged {
                native_session_id, ..
            } => ("hub_managed", native_session_id.as_str()),
            Self::Webhook { .. } => return None,
        };
        let id = raw_id.trim();
        (!id.is_empty()).then_some((kind, id))
    }

    pub fn is_hub_managed(&self) -> bool {
        matches!(self, Self::HubManaged { .. })
    }

    fn hub_managed_matches_persona(&self, persona: &str) -> bool {
        let Self::HubManaged {
            vendor,
            hosted_id,
            session_protocol,
            hub_socket_path,
            native_session_id,
            generation,
        } = self
        else {
            return false;
        };
        *session_protocol == fl_core::SessionProtocolKind::AcpV1Stdio
            && *generation != 0
            && !native_session_id.trim().is_empty()
            && hub_socket_path.is_absolute()
            && vendor == canonical_vendor_id(vendor)
            && parse_hosted_identity(hosted_id).is_ok_and(|(parsed_vendor, parsed_persona)| {
                parsed_vendor == *vendor
                    && parsed_persona == persona
                    && *hosted_id == format!("{vendor}:{persona}")
            })
    }

    pub fn route_pid(&self) -> Option<u32> {
        match self {
            Self::Claude { .. } => self.claude_binding()?.route_pid(),
            Self::Agy {
                ls_pid: Some(pid), ..
            } if *pid > 0 => Some(*pid),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(from = "RouteEntryInput<VendorRoute>")]
pub struct RouteEntry {
    pub persona: String,
    pub route: VendorRoute,
    pub updated_at: At,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identity_at: Option<At>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub explicit: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hosted_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hydration_generation: Option<String>,
    /// Native session ID that was explicitly registered with both hosted provenance fields.
    /// Lifecycle fencing keeps those fields across route refreshes, including some that change
    /// the native session. Transcript attribution requires this additional exact binding.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub registered_hosted_native_id: Option<String>,
    /// Predecessor of an Owner-authorized external Codex rebind. This pins the
    /// whole route against passive discovery until an explicit change replaces it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub external_rebind_from: Option<uuid::Uuid>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pid_start_time: Option<u64>,
}

/// Both disk formats and the local protocol share row metadata. Only the
/// versioned disk reader supplies a different decoder for the route field.
#[derive(Deserialize)]
#[serde(rename = "RouteEntry")]
struct RouteEntryInput<R> {
    persona: String,
    route: R,
    updated_at: At,
    #[serde(default)]
    identity_at: Option<At>,
    #[serde(default)]
    explicit: bool,
    #[serde(default)]
    hosted_id: Option<String>,
    #[serde(default)]
    hydration_generation: Option<String>,
    #[serde(default)]
    registered_hosted_native_id: Option<String>,
    #[serde(default)]
    external_rebind_from: Option<uuid::Uuid>,
    #[serde(default)]
    pid_start_time: Option<u64>,
}

impl<R> RouteEntryInput<R> {
    fn into_entry(self, decode_route: impl FnOnce(R) -> VendorRoute) -> RouteEntry {
        RouteEntry {
            persona: self.persona,
            route: decode_route(self.route),
            updated_at: self.updated_at,
            identity_at: self.identity_at,
            explicit: self.explicit,
            hosted_id: self.hosted_id,
            hydration_generation: self.hydration_generation,
            registered_hosted_native_id: self.registered_hosted_native_id,
            external_rebind_from: self.external_rebind_from,
            pid_start_time: self.pid_start_time,
        }
    }
}

impl From<RouteEntryInput<VendorRoute>> for RouteEntry {
    fn from(input: RouteEntryInput<VendorRoute>) -> Self {
        input.into_entry(std::convert::identity)
    }
}

impl RouteEntry {
    /// Nonzero source identity-evidence timestamp, or `None` when unknown (`None` or epoch `0`).
    pub fn identity_evidence_at(&self) -> Option<&At> {
        self.identity_at.as_ref().filter(|at| at.unix_millis() > 0)
    }

    /// True when two route entries represent the same registration identity
    /// (route and registration provenance),
    /// ignoring timestamp restamps (`updated_at`, `identity_at`).
    pub fn same_registration_identity(&self, other: &Self) -> bool {
        self.route == other.route
            && self.explicit == other.explicit
            && self.hosted_id == other.hosted_id
            && self.hydration_generation == other.hydration_generation
            && self.registered_hosted_native_id == other.registered_hosted_native_id
            && self.external_rebind_from == other.external_rebind_from
            && self.pid_start_time == other.pid_start_time
    }

    /// The exact native ID of an explicit Codex route without hosted provenance.
    pub fn external_codex_thread_id(&self) -> Option<&str> {
        if !self.explicit
            || self.hosted_id.is_some()
            || self.hydration_generation.is_some()
            || self.registered_hosted_native_id.is_some()
        {
            return None;
        }
        self.route
            .codex_binding()
            .map(|binding| binding.raw_thread_id())
    }

    fn is_external_rebind(&self) -> bool {
        self.external_rebind_from.is_some() && self.external_codex_thread_id().is_some()
    }

    fn pins_session(&self, route: &VendorRoute) -> bool {
        if !self.is_external_rebind() {
            return false;
        }
        let thread_uuid = |route: &VendorRoute| {
            uuid::Uuid::parse_str(route.codex_binding()?.normalized_thread_id()?).ok()
        };
        thread_uuid(&self.route).is_some_and(|id| thread_uuid(route) == Some(id))
    }

    /// Hosted launch explicitly bound to this exact native session and persona.
    pub fn registered_hosted_launch(&self, persona: &str) -> Option<(&str, &str)> {
        let registered_native_id = self.registered_hosted_native_id.as_deref()?;
        let hosted_id = self.hosted_id.as_deref()?;
        let generation = self.hydration_generation.as_deref()?;
        let (vendor, owner) = parse_hosted_identity(hosted_id).ok()?;
        let (_, native_id) = self.route.session_identity()?;
        (self.explicit
            && !generation.is_empty()
            && owner == persona
            && self.persona == persona
            && vendor == self.route.canonical_vendor()
            && registered_native_id == native_id)
            .then_some((hosted_id, generation))
    }

    fn rejects_codex_hosted_update(&self, route: &VendorRoute, generation: Option<&str>) -> bool {
        let Some(incumbent_generation) = self.registered_codex_generation() else {
            return false;
        };
        let same_thread = self.route.session_identity() == route.session_identity();
        match generation {
            None => !same_thread,
            Some(generation) if generation == incumbent_generation => !same_thread,
            Some(generation) => compare_hydration_generations(generation, incumbent_generation)
                .is_some_and(|order| order.is_le()),
        }
    }

    fn registered_codex_generation(&self) -> Option<&str> {
        if !matches!(self.route, VendorRoute::Codex { .. }) {
            return None;
        }
        self.registered_hosted_launch(&self.persona)
            .map(|(_, generation)| generation)
    }

    fn inherit_hosted_metadata(&mut self, prior: &Self) {
        if matches!(self.route, VendorRoute::Codex { .. })
            && matches!(prior.route, VendorRoute::Codex { .. })
        {
            if self.route.session_identity() != prior.route.session_identity() {
                return;
            }
            // A weak same-thread refresh may update the route details, but it
            // cannot modify the hosted launch already bound to this thread.
            if self.registered_hosted_launch(&self.persona).is_none()
                && prior.registered_hosted_launch(&self.persona).is_some()
            {
                self.hosted_id.clone_from(&prior.hosted_id);
                self.hydration_generation
                    .clone_from(&prior.hydration_generation);
                self.registered_hosted_native_id
                    .clone_from(&prior.registered_hosted_native_id);
                return;
            }
        }
        if self.hosted_id.is_none() {
            self.hosted_id = prior.hosted_id.clone();
        }
        if self.hydration_generation.is_none() {
            self.hydration_generation = prior.hydration_generation.clone();
        }
        if self.registered_hosted_native_id.is_none()
            && let Some((hosted_id, generation)) = prior.registered_hosted_launch(&self.persona)
            && self.hosted_id.as_deref() == Some(hosted_id)
            && self.hydration_generation.as_deref() == Some(generation)
            && self.route.canonical_vendor() == prior.route.canonical_vendor()
            && self.route.session_identity() == prior.route.session_identity()
            // A passive refresh of the same conversation in a new process is
            // not an explicit hook registration for that process.
            && self.route.route_pid() == prior.route.route_pid()
            && (self.route.route_pid().is_none()
                || self.pid_start_time.is_some() && self.pid_start_time == prior.pid_start_time)
        {
            self.registered_hosted_native_id = prior.registered_hosted_native_id.clone();
        }
    }
}

/// The workspace-owned destination for a running or recovering hosted Codex assistant.
pub struct HostedCodexAssistantBinding {
    session_id: String,
    generation: Option<String>,
    generation_is_untrimmed: bool,
    observed_head_revision: Option<RevisionId>,
    native_thread: Option<String>,
}

impl HostedCodexAssistantBinding {
    pub(crate) fn canonical_observed_generation(&self) -> Option<uuid::Uuid> {
        let raw = self.generation.as_deref()?;
        let generation = uuid::Uuid::parse_str(raw).ok()?;
        (self.generation_is_untrimmed
            && generation.get_version_num() == 7
            && generation.get_variant() == uuid::Variant::RFC4122
            && generation.hyphenated().to_string() == raw)
            .then_some(generation)
    }

    pub(crate) fn matches_observed_runtime(
        &self,
        generation: uuid::Uuid,
        runtime: &WireDeliveryRuntime,
    ) -> bool {
        self.observed_head_revision == runtime.head_revision
            && self.canonical_observed_generation() == Some(generation)
    }

    pub fn allows_route(&self, persona: &str, entry: Option<&RouteEntry>) -> bool {
        entry.is_some_and(|entry| {
            entry
                .registered_hosted_launch(persona)
                .is_some_and(|(hosted_id, generation)| {
                    self.allows_registration(&entry.route, Some(hosted_id), Some(generation))
                })
        })
    }

    /// Admission for an explicit registration that already passed caller verification.
    pub fn allows_registration(
        &self,
        route: &VendorRoute,
        hosted_id: Option<&str>,
        generation: Option<&str>,
    ) -> bool {
        hosted_id == Some(self.session_id.as_str())
            && generation.is_some()
            && generation == self.generation.as_deref()
            && route.session_identity().is_some_and(|(vendor, thread)| {
                vendor == codex_route::VENDOR_ID
                    && self.native_thread.as_deref().is_none_or(|id| id == thread)
            })
    }
}

pub fn hosted_codex_assistant_binding<S: StateStore>(
    store: &S,
    persona: &str,
) -> Result<Option<HostedCodexAssistantBinding>, StoreError> {
    hosted_codex_delivery_binding(store, persona).map(|(binding, _)| binding)
}

/// Observe the local runtime together with the head used to claim first delivery.
pub fn hosted_codex_delivery_binding<S: StateStore>(
    store: &S,
    persona: &str,
) -> Result<
    (
        Option<HostedCodexAssistantBinding>,
        Option<WireDeliveryRuntime>,
    ),
    StoreError,
> {
    let Some(persona) = normalize_persona(persona) else {
        return Ok((None, None));
    };
    let slug = hosted_codex_runtime_slug(&persona);
    let state = store.get_state_by_key(&StateScope::Workspace, StateConcern::Runtime, &slug)?;
    let head_revision = state.as_ref().map(|row| row.head_revision.clone());
    let observed = Some(WireDeliveryRuntime {
        slug,
        head_revision: head_revision.clone(),
    });
    let Some(StatePayload::Runtime(runtime)) = state.map(|row| row.payload) else {
        return Ok((None, observed));
    };
    let value = runtime.value;
    let session_id = format!("codex:{persona}");
    let running = value["status"].as_str() == Some("running");
    let recovering = value["status"].as_str() == Some("stopped")
        && value["restart_policy"].as_str() == Some("on-failure")
        && matches!(
            value["stop_reason"].as_str(),
            Some("runtime_gone" | "crash_loop" | "prerequisite_unavailable")
        );
    if value["hosted"].as_bool() != Some(true)
        || !(running || recovering)
        || value["role"].as_str() != Some("assistant")
        || value["session_id"]
            .as_str()
            .and_then(|raw| parse_hosted_identity(raw).ok())
            .is_none_or(|(vendor, owner)| vendor != codex_route::VENDOR_ID || owner != persona)
        || value["persona"]
            .as_str()
            .is_none_or(|name| !name.eq_ignore_ascii_case(&persona))
        || value["vendor"].as_str().map(canonical_vendor_id) != Some(codex_route::VENDOR_ID)
    {
        return Ok((None, observed));
    }
    let raw_generation = running
        .then(|| value["hydration_generation"].as_str())
        .flatten();
    let generation = sanitize_generation_token(raw_generation);
    Ok((
        Some(HostedCodexAssistantBinding {
            session_id,
            // Backoff still owns the persona, but the departed launch cannot deliver
            // or register even if its native thread remains reachable.
            generation_is_untrimmed: generation.as_deref() == raw_generation,
            generation,
            observed_head_revision: head_revision,
            native_thread: value["vendor_session_id"]
                .as_str()
                .filter(|thread| !thread.is_empty())
                .map(str::to_owned),
        }),
        observed,
    ))
}

pub fn same_opt_registration_identity(a: Option<&RouteEntry>, b: Option<&RouteEntry>) -> bool {
    match (a, b) {
        (None, None) => true,
        (Some(left), Some(right)) => left.same_registration_identity(right),
        _ => false,
    }
}

fn passive_identity_beats(challenger: &RouteEntry, incumbent: &RouteEntry) -> bool {
    challenger.identity_evidence_at() > incumbent.identity_evidence_at()
}

fn compare_hydration_generations(left: &str, right: &str) -> Option<std::cmp::Ordering> {
    let left = uuid::Uuid::parse_str(left).ok()?;
    let right = uuid::Uuid::parse_str(right).ok()?;
    // Only the UUIDv7 generation format has a defined launch order.
    (left.get_version_num() == 7 && right.get_version_num() == 7).then(|| left.cmp(&right))
}

fn incoming_beats_incumbent(
    challenger: &RouteEntry,
    incumbent: &RouteEntry,
    same_persona: bool,
) -> bool {
    if same_persona && (challenger.route.is_hub_managed() || incumbent.route.is_hub_managed()) {
        return match (&challenger.route, &incumbent.route) {
            (
                VendorRoute::HubManaged {
                    generation: challenger_generation,
                    ..
                },
                VendorRoute::HubManaged {
                    generation: incumbent_generation,
                    ..
                },
            ) => {
                (challenger_generation, &challenger.updated_at)
                    > (incumbent_generation, &incumbent.updated_at)
            }
            (VendorRoute::HubManaged { .. }, _) => true,
            _ => false,
        };
    }
    let challenger_generation = challenger.registered_codex_generation();
    let incumbent_generation = incumbent.registered_codex_generation();
    if challenger_generation.is_some() != incumbent_generation.is_some()
        && (!same_persona
            || challenger.route.session_identity() != incumbent.route.session_identity())
    {
        return challenger_generation.is_some();
    }
    if same_persona
        && let (Some(challenger_generation), Some(incumbent_generation)) =
            (challenger_generation, incumbent_generation)
        && let Some(order) =
            compare_hydration_generations(challenger_generation, incumbent_generation)
        && !order.is_eq()
    {
        return order.is_gt();
    }
    if challenger.explicit || incumbent.explicit {
        challenger.updated_at.unix_millis() > incumbent.updated_at.unix_millis()
    } else if same_persona
        && challenger.route.session_identity().is_some()
        && challenger.route.session_identity() == incumbent.route.session_identity()
    {
        (
            challenger.identity_evidence_at().is_some(),
            challenger.updated_at.unix_millis(),
        ) > (
            incumbent.identity_evidence_at().is_some(),
            incumbent.updated_at.unix_millis(),
        )
    } else if challenger.route.session_identity().is_none()
        && incumbent.route.session_identity().is_none()
    {
        challenger.updated_at.unix_millis() > incumbent.updated_at.unix_millis()
    } else {
        passive_identity_beats(challenger, incumbent)
    }
}

fn is_false(value: &bool) -> bool {
    !value
}

#[cfg(test)]
thread_local! {
    /// [`RouteTable::discover_routes`] calls made on this thread.
    pub(crate) static DISCOVERIES: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

/// In-memory result for the latest passive Agy source check remembered for one persona.
/// `None` rejects the exact `entry`; `Some(file_at)` records its validated transcript age
/// so snapshot merges normalize pre-revalidation copies without clobbering newer reloads.
#[derive(Debug, Clone)]
struct PassiveAgyRevalidation {
    entry: RouteEntry,
    validated_identity_at: Option<At>,
    /// Orders only in-process validation results, never competing route identities.
    observed_at: Instant,
}

impl PassiveAgyRevalidation {
    fn normalize_or_reject(&self, entry: &mut RouteEntry) -> bool {
        if self.entry != *entry {
            return true;
        }
        let Some(file_at) = &self.validated_identity_at else {
            return false;
        };
        entry.identity_at = Some(file_at.clone());
        true
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RouteTable {
    pub entries: BTreeMap<String, RouteEntry>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub registration_diagnostics: Vec<RouteRegistrationDiagnostic>,
    /// Identities whose persisted route uses an unrecognized or incompatible protocol.
    /// Kept in memory so discovery and older snapshots cannot revive prior routes.
    #[serde(skip)]
    blocked_protocols: BlockedRouteProtocols,
    /// When [`RouteTable::discover_routes`] last scanned this host; `None` until it has. Kept in
    /// memory only (never in the routes file), so a fresh process starts due for a scan.
    #[serde(skip)]
    last_discovery: Option<Instant>,
    /// Latest exact passive Agy revalidation result per persona. Kept only in memory so a scan's
    /// invalidation or identity-age normalization survives snapshot reconciliation.
    #[serde(skip)]
    passive_agy_revalidation: BTreeMap<String, PassiveAgyRevalidation>,
    /// Exact external registrations observed in this process. A reused UUID after a route
    /// replacement needs new explicit evidence, and routes loaded from disk have none.
    #[serde(skip)]
    external_codex_registrations: BTreeMap<String, Arc<str>>,
}

/// A private, complete route snapshot staged on the target filesystem and ready for
/// atomic publication via [`StagedRouteSave::commit`]. Dropping without committing
/// unlinks the staged temporary file.
pub struct StagedRouteSave {
    target: PathBuf,
    temporary: PathBuf,
    committed: bool,
}

impl StagedRouteSave {
    fn new(target: PathBuf, bytes: &[u8]) -> io::Result<Self> {
        if let Some(parent) = target.parent().filter(|p| !p.as_os_str().is_empty()) {
            fs::create_dir_all(parent)?;
        }
        if fs::symlink_metadata(&target).is_ok_and(|meta| meta.is_dir()) {
            return Err(io::Error::new(
                io::ErrorKind::IsADirectory,
                format!("route table path `{}` is a directory", target.display()),
            ));
        }
        // A name of our own per call: no two writers can share a half-written file.
        static SAVE_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let seq = SAVE_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let temporary = target.with_extension(format!("json.tmp.{}.{seq}", std::process::id()));
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create_new(true);
        // The table holds CSRF tokens. Create the file private.
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts.open(&temporary)?;
        let staged = Self {
            target,
            temporary,
            committed: false,
        };
        file.write_all(bytes)?;
        file.sync_all()?;
        Ok(staged)
    }

    pub fn commit(mut self) -> io::Result<()> {
        fs::rename(&self.temporary, &self.target)?;
        self.committed = true;
        Ok(())
    }
}

impl Drop for StagedRouteSave {
    fn drop(&mut self) {
        if !self.committed {
            let _ = fs::remove_file(&self.temporary);
        }
    }
}

/// Roll back a just-committed `MemberOnly` registration when the accompanying route
/// publication fails after staging. The caller must still hold exclusive workspace
/// registry authority.
pub fn rollback_member_assignment(
    store: &(impl AgentRegistry + ?Sized),
    expected_agent: Option<&AgentRecord>,
    committed: &AgentRecord,
    at: &At,
) -> Result<(), StoreError> {
    match expected_agent {
        Some(prior) => {
            store.register_agent_with_policy(
                RegisterAgentArgs {
                    display_name: prior.display_name.clone(),
                    email: Some(prior.email.clone()),
                    project: prior.project.clone(),
                    role: prior.role.clone(),
                    extra_areas: prior.extra_areas.clone(),
                    create_area: true,
                    replace: true,
                    at: at.clone(),
                    by: prior.by.clone(),
                },
                AgentRegistrationPolicy::MemberOnly,
            )?;
            if prior.status == AgentStatus::Retired {
                store.retire_agent_with_policy(
                    &committed.id,
                    at.clone(),
                    &prior.by,
                    AgentRegistrationPolicy::MemberOnly,
                )?;
            }
            Ok(())
        }
        None => {
            store.retire_agent_with_policy(
                &committed.id,
                at.clone(),
                &committed.by,
                AgentRegistrationPolicy::MemberOnly,
            )?;
            Ok(())
        }
    }
}

/// A private, complete route snapshot ready for an atomic rename on its own filesystem.
struct PreparedRouteSave<'a> {
    target: &'a Path,
    staged: StagedRouteSave,
}

impl<'a> PreparedRouteSave<'a> {
    fn new(target: &'a Path, bytes: &[u8]) -> io::Result<Self> {
        Ok(Self {
            target,
            staged: StagedRouteSave::new(target.to_path_buf(), bytes)?,
        })
    }

    fn publish(self) -> io::Result<()> {
        self.staged.commit()
    }
}

/// Both outcomes have already changed the effective route.
#[derive(Debug)]
#[must_use]
pub enum ExternalRebindOutcome {
    Published,
    PublishedDurabilityUncertain(io::Error),
}

/// A staged fallback that will become effective at rename. The caller retains both route writer locks.
pub struct ExternalRebindFallbackPublication<'a> {
    fallback: PreparedRouteSave<'a>,
    directory: fs::File,
}

impl ExternalRebindFallbackPublication<'_> {
    pub fn publish(self) -> io::Result<ExternalRebindOutcome> {
        self.publish_with_sync(fs::File::sync_all)
    }

    fn publish_with_sync(
        self,
        sync: impl FnOnce(&fs::File) -> io::Result<()>,
    ) -> io::Result<ExternalRebindOutcome> {
        // Lock-free readers see this rename immediately. Never restore the predecessor.
        self.fallback.publish()?;
        Ok(match sync(&self.directory) {
            Ok(()) => ExternalRebindOutcome::Published,
            Err(error) => ExternalRebindOutcome::PublishedDurabilityUncertain(error),
        })
    }
}

/// Staged route images for one rebind. The caller retains both route writer locks.
pub struct ExternalRebindPublication<'a> {
    primary: PreparedRouteSave<'a>,
    fallback: Option<(PreparedRouteSave<'a>, Option<PreparedRouteSave<'a>>)>,
}

impl ExternalRebindPublication<'_> {
    /// Publish the fallback first. Readers prefer the primary until this transaction commits,
    /// and a primary lost after the commit cannot expose the predecessor from the fallback.
    pub fn publish(self) -> io::Result<()> {
        self.publish_with_check(|| Ok(()))
    }

    /// Run the final check immediately before the primary rename, after syncing any
    /// fallback. A failed check restores the fallback just like a failed primary rename.
    pub fn publish_with_check(self, check: impl FnOnce() -> io::Result<()>) -> io::Result<()> {
        let Some((fallback, rollback)) = self.fallback else {
            check()?;
            return self.primary.publish();
        };
        let path = fallback.target;
        // The legacy file can outlive a reboot that clears the runtime directory.
        let directory = fs::File::open(path.parent().unwrap_or_else(|| Path::new(".")))?;
        fallback.publish()?;
        if let Err(error) = directory
            .sync_all()
            .and_then(|()| check())
            .and_then(|()| self.primary.publish())
        {
            let restored = match rollback {
                Some(previous) => previous.publish(),
                None => fs::remove_file(path),
            };
            if let Err(rollback_error) = restored.and_then(|()| directory.sync_all()) {
                return Err(io::Error::other(format!(
                    "route publication failed ({error}); legacy route rollback failed ({rollback_error})"
                )));
            }
            return Err(error);
        }
        Ok(())
    }
}

/// Holds the route writer locks needed to keep an authoritative snapshot current.
pub struct LockedRouteSnapshot {
    _primary: fs::File,
    _legacy: Option<fs::File>,
}

pub(crate) fn validate_typed_route_entries(
    entries: &serde_json::Map<String, Value>,
) -> Result<(), &'static str> {
    let mut aliases = BTreeSet::new();
    let mut personas = BTreeSet::new();
    for (key, entry) in entries {
        let alias = normalize_persona(key)
            .ok_or("invalid registration source; re-register and resubmit")?;
        if !aliases.insert(alias) {
            return Err("ambiguous registration source; re-register and resubmit");
        }
        // Modern typed entries only; never reconstruct explicit identity from legacy defaults.
        if !entry.is_object() || entry.get("route").is_none() {
            return Err("incomplete registration source; re-register and resubmit");
        }
        let persona = entry
            .get("persona")
            .and_then(Value::as_str)
            .and_then(normalize_persona)
            .ok_or("invalid registration source; re-register and resubmit")?;
        if !personas.insert(persona) {
            return Err("ambiguous registration source; re-register and resubmit");
        }
    }
    Ok(())
}

fn remove_route_protocol_fields(entry: &mut Value, versioned: bool) {
    let Some(fields) = entry.as_object_mut() else {
        return;
    };
    fields.remove("session_protocol");
    if let Some(route) = fields.get_mut("route").and_then(Value::as_object_mut) {
        route.remove("session_protocol");
        if versioned && let Some(payload) = route.get_mut("payload").and_then(Value::as_object_mut)
        {
            payload.remove("session_protocol");
        }
    }
}

fn quarantined_native_ids(route: &Value, versioned: bool) -> impl Iterator<Item = &str> {
    let fields: &[&str] = if versioned {
        &["native_id"]
    } else {
        &[
            "session_id",
            "sessionId",
            "thread_id",
            "conversation_id",
            "native_session_id",
        ]
    };
    fields
        .iter()
        .filter_map(|field| route[*field].as_str())
        .map(str::trim)
        .filter(|id| !id.is_empty())
}

fn quarantined_route_vendor(route: &Value, versioned: bool) -> Option<String> {
    let vendor = route.get("vendor").and_then(Value::as_str);
    let kind = if versioned {
        vendor?
    } else {
        route.get("kind").and_then(Value::as_str).or(vendor)?
    };
    let canonical_kind = canonical_vendor_id(kind);
    let vendor = match (versioned, canonical_kind) {
        (true, "host_cli") => route["payload"]["vendor"].as_str()?,
        (false, "host_cli" | "hub_managed") => vendor?,
        (_, known) if is_known_hosted_vendor(known) => {
            if !versioned && vendor.is_some_and(|declared| canonical_vendor_id(declared) != known) {
                return None;
            }
            known
        }
        _ => return None,
    };
    let vendor = canonical_vendor_id(vendor).to_ascii_lowercase();
    (!matches!(vendor.as_str(), "host_cli" | "hub_managed") && is_known_hosted_vendor(&vendor))
        .then_some(vendor)
}

#[derive(Debug, Clone, Default)]
pub(crate) struct BlockedRouteProtocols {
    personas: BTreeSet<String>,
    // An unknown vendor reserves the same exact opaque identity across vendors.
    native_ids: BTreeMap<String, BTreeSet<Option<String>>>,
}

impl BlockedRouteProtocols {
    fn is_empty(&self) -> bool {
        self.personas.is_empty() && self.native_ids.is_empty()
    }

    fn blocks_native_session(&self, vendor: &str, native_id: &str) -> bool {
        self.native_ids
            .get(native_id.trim())
            .is_some_and(|vendors| {
                vendors.iter().any(|reserved| {
                    reserved
                        .as_deref()
                        .is_none_or(|reserved| reserved.eq_ignore_ascii_case(vendor))
                })
            })
    }

    fn blocks_route(&self, route: &VendorRoute) -> bool {
        route.session_identity().is_some_and(|(_, native_id)| {
            self.blocks_native_session(route.canonical_vendor(), native_id)
        })
    }

    fn merge(&mut self, other: Self) {
        self.personas.extend(other.personas);
        for (native_id, vendors) in other.native_ids {
            self.native_ids
                .entry(native_id)
                .or_default()
                .extend(vendors);
        }
    }
}

/// Quarantine raw rows before serde can either reject the entire table or ignore a
/// protocol field on a Native route. The retained entries still go through their
/// original decoder. Validate identities before removing a row so quarantine cannot
/// hide a duplicate alias or a mismatched embedded identity. On failure,
/// return only the normalized reservations observed in the rejected snapshot.
pub(crate) fn extract_unsupported_route_protocols(
    value: &mut Value,
    versioned: bool,
    read_projection: bool,
) -> Result<BlockedRouteProtocols, BlockedRouteProtocols> {
    let wrapped = versioned
        || value
            .get("entries")
            .is_some_and(persisted::is_wrapped_entries);
    let entries = if wrapped {
        value.get_mut("entries").and_then(Value::as_object_mut)
    } else {
        value.as_object_mut()
    };
    let Some(entries) = entries else {
        return Ok(BlockedRouteProtocols::default());
    };
    let mut blocked = BlockedRouteProtocols::default();
    let mut valid_quarantine = true;
    for (key, entry) in entries.iter_mut() {
        let route = entry.get("route").unwrap_or(entry);
        let protocol = |object: &Value, supported: &str| {
            object
                .get("session_protocol")
                .is_some_and(|value| value.as_str() != Some(supported))
        };
        let managed =
            !versioned && route.get("kind").and_then(Value::as_str) == Some("hub_managed");
        let supported = if managed { "acp_v1_stdio" } else { "native" };
        let unsupported = (managed && route.get("session_protocol").is_none())
            || protocol(route, supported)
            || (entry.get("route").is_some() && protocol(entry, supported))
            || (versioned
                && route
                    .get("payload")
                    .is_some_and(|payload| protocol(payload, supported)));
        if unsupported {
            if let Some(persona) = normalize_persona(key) {
                blocked.personas.insert(persona);
            } else {
                valid_quarantine = false;
            }
            let vendor = quarantined_route_vendor(route, versioned);
            for native_id in quarantined_native_ids(route, versioned) {
                blocked
                    .native_ids
                    .entry(native_id.to_owned())
                    .or_default()
                    .insert(vendor.clone());
            }
            if versioned || wrapped || entry.get("route").is_some() {
                remove_route_protocol_fields(entry, versioned);
                valid_quarantine &= if versioned {
                    persisted::validate_quarantined_entry(entry).is_some()
                } else {
                    entry.as_object().is_some_and(writer_entry_fields_known)
                        && RouteEntryInput::<Value>::deserialize(&*entry)
                            .is_ok_and(|metadata| metadata.route.is_object())
                };
            }
        } else if read_projection && !managed {
            // Exact Native labels are redundant in a passive projection. Do
            // not remove them from the strict writer's input.
            remove_route_protocol_fields(entry, versioned);
        }
    }
    if !valid_quarantine {
        return Err(blocked);
    }
    if blocked.is_empty() {
        return Ok(blocked);
    }
    let mut seen = BTreeSet::new();
    for (key, entry) in entries.iter() {
        let Some(name) = normalize_persona(key) else {
            return Err(blocked);
        };
        if !seen.insert(name.clone()) {
            return Err(blocked);
        }
        if let Some(persona) = entry.get("persona")
            && persona.as_str().and_then(normalize_persona).as_deref() != Some(&name)
        {
            return Err(blocked);
        }
    }
    entries
        .retain(|key, _| normalize_persona(key).is_none_or(|key| !blocked.personas.contains(&key)));
    Ok(blocked)
}

fn legacy_writer_route_fields_known(source: &Value, route: &VendorRoute) -> bool {
    let Some(route_object) = source.as_object() else {
        return false;
    };
    let route_fields: &[&str] = match route {
        VendorRoute::Claude { .. } => claude_route::LEGACY_TYPED_FIELDS,
        VendorRoute::Agy { .. } => antigravity_route::LEGACY_TYPED_FIELDS,
        VendorRoute::Codex { .. } => codex_route::LEGACY_TYPED_FIELDS,
        VendorRoute::Muse { .. } => muse_route::LEGACY_TYPED_FIELDS,
        VendorRoute::Grok { .. } => grok_route::LEGACY_TYPED_FIELDS,
        VendorRoute::HostCli { .. } => &["vendor", "session_id", "cwd", "tmux_target", "tmux_pane"],
        VendorRoute::HubManaged { .. } => &[
            "vendor",
            "hosted_id",
            "session_protocol",
            "hub_socket_path",
            "native_session_id",
            "generation",
        ],
        VendorRoute::Webhook { .. } => &["socket_path"],
    };
    route_object
        .keys()
        .all(|key| key == "kind" || route_fields.contains(&key.as_str()))
}

fn writer_entry_fields_known(entry: &serde_json::Map<String, Value>) -> bool {
    entry.keys().all(|key| {
        matches!(
            key.as_str(),
            "persona"
                | "route"
                | "updated_at"
                | "identity_at"
                | "explicit"
                | "hosted_id"
                | "hydration_generation"
                | "registered_hosted_native_id"
                | "external_rebind_from"
                | "pid_start_time"
        )
    })
}

#[derive(Debug, Clone)]
pub struct RegisterRouteCheckArgs {
    pub persona: String,
    pub route: VendorRoute,
    pub explicit: bool,
    pub replace: bool,
    pub hosted_id: Option<String>,
    pub hydration_generation: Option<String>,
    pub hosted_session_verified: bool,
    pub unverified_process: bool,
    pub allow_host_probes: bool,
    pub incumbent_dead_override: Option<bool>,
    pub at: At,
}

#[derive(Debug, Clone)]
pub struct RegisterRouteRefusal {
    pub message: String,
    pub diagnostic: Option<Box<RouteRegistrationDiagnostic>>,
}

/// Sidecar next to the route table. Rebuilt from hosted records that are still
/// `decommissioned`, so a re-spin of the same session stops suppressing it.
pub const DECOMMISSIONED_SESSIONS_FILE: &str = "decommissioned-sessions.json";

/// Where discovery reads ids of decommissioned sessions. A home override uses
/// `<home>/.cache/agent-bus/`; otherwise the file sits beside [`default_routes_path`].
pub fn decommissioned_sessions_path(home_override: Option<&Path>) -> PathBuf {
    match home_override {
        Some(home) => home
            .join(".cache")
            .join("agent-bus")
            .join(DECOMMISSIONED_SESSIONS_FILE),
        None => std::env::var_os("FL_WIRE_ROUTES")
            .map(PathBuf::from)
            .filter(|p| p.is_absolute())
            .or_else(|| Some(default_routes_path()))
            .and_then(|p| p.parent().map(|dir| dir.join(DECOMMISSIONED_SESSIONS_FILE)))
            .unwrap_or_else(|| PathBuf::from("/tmp").join(DECOMMISSIONED_SESSIONS_FILE)),
    }
}

fn persistent_decommissioned_sessions_path() -> Option<PathBuf> {
    if std::env::var_os("FL_WIRE_ROUTES")
        .map(PathBuf::from)
        .is_some_and(|p| p.is_absolute())
        || std::env::var("FL_WIRE_DISABLE_HOST_DISCOVERY").as_deref() == Ok("1")
    {
        return None;
    }
    legacy_routes_path().and_then(|p| p.parent().map(|dir| dir.join(DECOMMISSIONED_SESSIONS_FILE)))
}

/// Discovery and every writer use the same sidecar paths, independent of Store routing.
fn decommissioned_sessions_paths(home_override: Option<&Path>) -> (PathBuf, Option<PathBuf>) {
    let primary = decommissioned_sessions_path(home_override);
    let fallback = home_override
        .is_none()
        .then(persistent_decommissioned_sessions_path)
        .flatten()
        .filter(|path| *path != primary);
    (primary, fallback)
}

fn decommissioned_sidecar_dir(path: &Path) -> &Path {
    path.parent()
        .filter(|dir| !dir.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
}

#[cfg(unix)]
type SidecarLockId = (u64, u64);
#[cfg(windows)]
type SidecarLockId = (u64, [u8; 16]);
#[cfg(not(any(unix, windows)))]
type SidecarLockId = PathBuf;

#[cfg(windows)]
fn windows_sidecar_lock_id(lock: &fs::File) -> io::Result<SidecarLockId> {
    use std::os::windows::io::{AsRawHandle, RawHandle};

    #[repr(C)]
    struct FileIdInfo {
        volume: u64,
        id: [u8; 16],
    }

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetFileInformationByHandleEx(
            file: RawHandle,
            class: i32,
            info: *mut FileIdInfo,
            size: u32,
        ) -> i32;
    }

    const FILE_ID_INFO_CLASS: i32 = 18;
    let mut info = FileIdInfo {
        volume: 0,
        id: [0; 16],
    };
    // The handle is live and the writable buffer has the layout and size of FILE_ID_INFO.
    let ok = unsafe {
        GetFileInformationByHandleEx(
            lock.as_raw_handle(),
            FILE_ID_INFO_CLASS,
            &mut info,
            std::mem::size_of::<FileIdInfo>() as u32,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok((info.volume, info.id))
}

fn open_decommissioned_sidecar_lock(path: &Path) -> io::Result<(SidecarLockId, fs::File)> {
    if path.file_name().is_none() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "missing decommission sidecar filename",
        ));
    }
    fs::create_dir_all(decommissioned_sidecar_dir(path))?;
    let lock_path = path.with_added_extension("lock");
    let lock = fl_store::private::open_private_lock(&lock_path)?;
    #[cfg(unix)]
    let id = {
        use std::os::unix::fs::MetadataExt;
        let metadata = lock.metadata()?;
        (metadata.dev(), metadata.ino())
    };
    #[cfg(windows)]
    let id = windows_sidecar_lock_id(&lock)?;
    #[cfg(not(any(unix, windows)))]
    let id = lock_path.canonicalize()?;
    Ok((id, lock))
}

fn lock_decommissioned_sidecars<'a>(
    primary: &Path,
    fallback: Option<&'a Path>,
    strict: bool,
) -> io::Result<(Vec<fs::File>, Option<&'a Path>)> {
    let (primary_id, primary_lock) = open_decommissioned_sidecar_lock(primary)?;
    // Order by the open file's identity so callers with different path aliases agree.
    let mut plan = BTreeMap::new();
    let mut locked_fallback = None;
    if let Some(path) = fallback {
        match open_decommissioned_sidecar_lock(path) {
            // Bind mount aliases can name the same lock inode at distinct canonical paths.
            Ok((id, _)) if id == primary_id => locked_fallback = Some(path),
            Ok((id, lock)) => {
                plan.insert(id, (lock, Some(path)));
            }
            Err(error) if strict => return Err(error),
            Err(_) => {}
        }
    }
    plan.insert(primary_id, (primary_lock, None));
    let mut locks = Vec::with_capacity(plan.len());
    for (_, (lock, fallback_path)) in plan {
        match lock.lock() {
            Ok(()) => {
                locks.push(lock);
                locked_fallback = locked_fallback.or(fallback_path);
            }
            Err(error) if strict || fallback_path.is_none() => return Err(error),
            Err(_) => {}
        }
    }
    Ok((locks, locked_fallback))
}

fn write_decommissioned_session_bytes(path: &Path, bytes: &[u8]) -> io::Result<()> {
    PreparedRouteSave::new(path, bytes)?.publish()
}

/// Add a native session tombstone and make it durable in every effective sidecar.
///
/// Handback calls this under its lifecycle and route writer locks. A failed
/// publication can leave the persistent copy updated; retry syncs both again.
pub fn ensure_decommissioned_session_id(
    home_override: Option<&Path>,
    session_id: &str,
) -> io::Result<()> {
    let (primary, persistent) = decommissioned_sessions_paths(home_override);
    ensure_decommissioned_session_id_at(&primary, persistent.as_deref(), session_id)
}

fn ensure_decommissioned_session_id_at(
    primary: &Path,
    persistent: Option<&Path>,
    session_id: &str,
) -> io::Result<()> {
    let session_id = session_id.trim();
    if session_id.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "empty session id",
        ));
    }
    let (_locks, persistent) = lock_decommissioned_sidecars(primary, persistent, true)?;
    let primary_payload = read_decommissioned_tombstones_strict(primary)?;
    let persistent_payload = persistent
        .map(read_decommissioned_tombstones_strict)
        .transpose()?
        .flatten();

    // Seed a missing sidecar from its peer so the new file retains tombstones
    // discovery could see before this update. Existing copies keep their own data.
    if let Some(path) = persistent {
        let payload = persistent_payload
            .as_ref()
            .or(primary_payload.as_ref())
            .cloned()
            .unwrap_or_default();
        publish_decommissioned_session_id(path, payload, session_id)?;
    }
    publish_decommissioned_session_id(
        primary,
        primary_payload.or(persistent_payload).unwrap_or_default(),
        session_id,
    )
}

fn read_decommissioned_tombstones_strict(
    path: &Path,
) -> io::Result<Option<serde_json::Map<String, Value>>> {
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    // Follow an existing link for the read. A dangling link fails this check.
    let metadata = if metadata.is_symlink() {
        fs::metadata(path)?
    } else {
        metadata
    };
    if !metadata.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("{} is not a regular decommission sidecar", path.display()),
        ));
    }
    let raw = fs::read(path)?;
    let payload: serde_json::Map<String, Value> =
        serde_json::from_slice(&raw).map_err(|error| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("{}: {error}", path.display()),
            )
        })?;
    for field in ["session_ids", "retired_personas"] {
        if let Some(value) = payload.get(field)
            && !value
                .as_array()
                .is_some_and(|items| items.iter().all(Value::is_string))
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("{}: {field} must be an array of strings", path.display()),
            ));
        }
    }
    Ok(Some(payload))
}

fn publish_decommissioned_session_id(
    path: &Path,
    mut payload: serde_json::Map<String, Value>,
    session_id: &str,
) -> io::Result<()> {
    let ids = payload
        .entry("session_ids")
        .or_insert_with(|| Value::Array(Vec::new()))
        .as_array_mut()
        .expect("strictly read session ids are an array");
    if !ids
        .iter()
        .any(|id| id.as_str().map(str::trim) == Some(session_id))
    {
        ids.push(Value::String(session_id.to_owned()));
    }
    let bytes = serde_json::to_vec_pretty(&payload).map_err(io::Error::other)?;
    let dir = decommissioned_sidecar_dir(path);
    let directory = fs::File::open(dir)?;
    write_decommissioned_session_bytes(path, &bytes)?;
    directory.sync_all()?;
    sync_decommissioned_sidecar_ancestors(dir, &directory)
}

#[cfg(target_os = "linux")]
fn sync_decommissioned_sidecar_ancestors(_dir: &Path, directory: &fs::File) -> io::Result<()> {
    use std::os::fd::AsRawFd;

    // An existing directory can still have an unsynced link from a raced mkdir or
    // a failed publication. Flush the sidecar filesystem on every strict write.
    // The open leaf covers those links within the mounted filesystem without
    // needing to open any of its search-only ancestors.
    // SAFETY: directory keeps this descriptor open for the duration of the call.
    if unsafe { libc::syncfs(directory.as_raw_fd()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn sync_decommissioned_sidecar_ancestors(dir: &Path, _directory: &fs::File) -> io::Result<()> {
    // Without syncfs, explicitly flush each directory that names an ancestor.
    // A directory we cannot open or sync prevents a strict durability claim.
    let dir = dir.canonicalize()?;
    for parent in dir.ancestors().skip(1) {
        fs::File::open(parent)?.sync_all()?;
    }
    Ok(())
}

fn read_decommissioned_sessions_value_from(
    primary: &Path,
    fallback: Option<&Path>,
) -> Option<serde_json::Value> {
    if let Ok(raw) = fs::read_to_string(primary)
        && let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw)
    {
        return Some(val);
    }
    if let Some(fallback) = fallback
        && let Ok(raw) = fs::read_to_string(fallback)
        && let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw)
    {
        return Some(val);
    }
    None
}

fn read_decommissioned_sessions_value(home_override: Option<&Path>) -> Option<serde_json::Value> {
    let (primary, fallback) = decommissioned_sessions_paths(home_override);
    read_decommissioned_sessions_value_from(&primary, fallback.as_deref())
}

/// Ids in the decommission sidecar. An empty or unreadable file is an empty set.
/// Empty strings are ignored.
pub fn load_decommissioned_session_ids(home_override: Option<&Path>) -> BTreeSet<String> {
    decommissioned_session_ids_from(read_decommissioned_sessions_value(home_override))
}

/// Read exact dispatch tombstones without treating corrupt or inaccessible files as empty.
pub fn checked_decommissioned_session_ids(
    home_override: Option<&Path>,
) -> io::Result<BTreeSet<String>> {
    let (primary, fallback) = decommissioned_sessions_paths(home_override);
    let payload = match read_decommissioned_tombstones_strict(&primary)? {
        Some(payload) => Some(payload),
        None => fallback
            .as_deref()
            .map(read_decommissioned_tombstones_strict)
            .transpose()?
            .flatten(),
    };
    Ok(decommissioned_session_ids_from(payload.map(Value::Object)))
}

fn decommissioned_session_ids_from(value: Option<Value>) -> BTreeSet<String> {
    let Some(value) = value else {
        return BTreeSet::new();
    };
    value
        .get("session_ids")
        .and_then(|ids| ids.as_array())
        .into_iter()
        .flatten()
        .filter_map(|id| id.as_str())
        .map(str::trim)
        .filter(|id| !id.is_empty())
        .map(str::to_string)
        .collect()
}

/// Lowercase persona names marked retired in the decommission sidecar.
pub fn load_retired_personas(home_override: Option<&Path>) -> BTreeSet<String> {
    retired_personas_from(read_decommissioned_sessions_value(home_override))
}

fn retired_personas_from(value: Option<Value>) -> BTreeSet<String> {
    let Some(value) = value else {
        return BTreeSet::new();
    };
    value
        .get("retired_personas")
        .and_then(|names| names.as_array())
        .into_iter()
        .flatten()
        .filter_map(|name| name.as_str())
        .map(str::trim)
        .filter(|name| !name.is_empty())
        .map(|name| name.to_ascii_lowercase())
        .collect()
}

/// Replace the decommission sidecar with `ids` (preserving any existing `retired_personas`).
pub fn save_decommissioned_session_ids(
    home_override: Option<&Path>,
    ids: &BTreeSet<String>,
) -> io::Result<()> {
    let (primary, fallback) = decommissioned_sessions_paths(home_override);
    let (_locks, locked_fallback) =
        lock_decommissioned_sidecars(&primary, fallback.as_deref(), false)?;
    let retired = retired_personas_from(read_decommissioned_sessions_value_from(
        &primary,
        fallback.as_deref(),
    ));
    write_decommissioned_tombstones(&primary, locked_fallback, ids, &retired)
}

/// Replace the decommission sidecar with `ids` and `retired_personas`.
pub fn save_decommissioned_tombstones(
    home_override: Option<&Path>,
    ids: &BTreeSet<String>,
    retired_personas: &BTreeSet<String>,
) -> io::Result<()> {
    let (primary, fallback) = decommissioned_sessions_paths(home_override);
    let (_locks, locked_fallback) =
        lock_decommissioned_sidecars(&primary, fallback.as_deref(), false)?;
    write_decommissioned_tombstones(&primary, locked_fallback, ids, retired_personas)
}

fn write_decommissioned_tombstones(
    primary: &Path,
    fallback: Option<&Path>,
    ids: &BTreeSet<String>,
    retired_personas: &BTreeSet<String>,
) -> io::Result<()> {
    let retired_lower: BTreeSet<String> = retired_personas
        .iter()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect();
    let payload = if retired_lower.is_empty() {
        serde_json::json!({ "session_ids": ids })
    } else {
        serde_json::json!({
            "session_ids": ids,
            "retired_personas": retired_lower,
        })
    };
    let bytes = serde_json::to_vec_pretty(&payload).map_err(io::Error::other)?;
    write_decommissioned_session_bytes(primary, &bytes)?;
    if let Some(persistent) = fallback {
        let _ = write_decommissioned_session_bytes(persistent, &bytes);
    }
    Ok(())
}

/// Update `retired_personas` in the decommission sidecar while preserving existing `session_ids`.
pub fn sync_retired_personas_in_tombstones(
    home_override: Option<&Path>,
    retired_personas: &BTreeSet<String>,
) -> io::Result<()> {
    update_decommissioned_session_ids(home_override, retired_personas, |_| {})
}

/// Update the current session IDs and replace the retired personas under the sidecar locks.
/// Collect external state before calling this function so the closure only edits the IDs.
pub fn update_decommissioned_session_ids(
    home_override: Option<&Path>,
    retired_personas: &BTreeSet<String>,
    update: impl FnOnce(&mut BTreeSet<String>),
) -> io::Result<()> {
    let (primary, fallback) = decommissioned_sessions_paths(home_override);
    update_decommissioned_session_ids_at(&primary, fallback.as_deref(), retired_personas, update)
}

fn update_decommissioned_session_ids_at(
    primary: &Path,
    fallback: Option<&Path>,
    retired_personas: &BTreeSet<String>,
    update: impl FnOnce(&mut BTreeSet<String>),
) -> io::Result<()> {
    let (_locks, locked_fallback) = lock_decommissioned_sidecars(primary, fallback, false)?;
    // A fallback that cannot be locked can still seed a missing primary.
    let mut ids =
        decommissioned_session_ids_from(read_decommissioned_sessions_value_from(primary, fallback));
    update(&mut ids);
    write_decommissioned_tombstones(primary, locked_fallback, &ids, retired_personas)
}

/// Vendors whose `vendor:persona` slug is a hosted session name, not a native id.
pub(crate) const PERSONA_DERIVED_VENDORS: [&str; 9] = [
    claude_route::VENDOR_ID,
    antigravity_route::VENDOR_ID,
    antigravity_route::LEGACY_ROUTE_ID,
    codex_route::VENDOR_ID,
    muse_route::VENDOR_ID,
    grok_route::VENDOR_ID,
    lemonade_terminal::ENGINE,
    ollama_terminal::ENGINE,
    "host_cli",
];

/// Discovery placeholders `{prefix}-{persona}` when a route has no native id yet.
const PERSONA_DERIVED_PREFIXES: [&str; 8] = [
    grok_route::VENDOR_ID,
    muse_route::VENDOR_ID,
    "webhook",
    antigravity_route::LEGACY_ROUTE_ID,
    codex_route::VENDOR_ID,
    lemonade_terminal::ENGINE,
    ollama_terminal::ENGINE,
    "host_cli",
];

/// `true` for a hosted slug (`claude:ada`, `agy:ada`, `Ada.claude`, `muse.ada`) or a discovery
/// placeholder (`grok-ada`, `codex-ada`, `claude-ada-1234`). Those name the persona, not one
/// vendor conversation, so a tombstone of them would ban the name.
pub fn is_persona_derived_id(id: &str) -> bool {
    let id = id.trim();
    if id.is_empty() {
        return false;
    }
    if let Some((vendor, persona)) = id.split_once(':') {
        return PERSONA_DERIVED_VENDORS.contains(&vendor.to_ascii_lowercase().as_str())
            && validate_slug(persona).is_ok();
    }
    if let Some((first, second)) = id.split_once('.') {
        let first_lower = first.to_ascii_lowercase();
        let second_lower = second.to_ascii_lowercase();
        if first_lower == muse_route::VENDOR_ID && validate_slug(&second_lower).is_ok() {
            return true;
        }
        if PERSONA_DERIVED_VENDORS.contains(&second_lower.as_str())
            && validate_slug(&first_lower).is_ok()
        {
            return true;
        }
    }
    let lower = id.to_ascii_lowercase();
    if let Some(rest) = lower.strip_prefix("claude-")
        && let Some((persona, pid)) = rest.rsplit_once('-')
        && !pid.is_empty()
        && pid.bytes().all(|b| b.is_ascii_digit())
        && validate_slug(persona).is_ok()
    {
        return true;
    }
    PERSONA_DERIVED_PREFIXES.iter().any(|prefix| {
        lower
            .strip_prefix(prefix)
            .and_then(|rest| rest.strip_prefix('-'))
            .is_some_and(|persona| validate_slug(persona).is_ok())
    })
}

/// A non-empty id that is a vendor's own session id, not a persona name.
pub fn is_native_session_id(id: &str) -> bool {
    let id = id.trim();
    !id.is_empty() && !is_persona_derived_id(id)
}

#[cfg(unix)]
pub use fl_host_proto::{probe_explicit_run_user_dir, probe_run_user_dir};

#[cfg(unix)]
pub fn runtime_dir_path_with_uid(
    xdg_runtime_dir: Option<&std::ffi::OsStr>,
    run_user_dir: Option<&Path>,
    expected_uid: u32,
) -> Option<PathBuf> {
    if let Some(rt) = xdg_runtime_dir.filter(|s| !s.is_empty()) {
        let p = PathBuf::from(rt);
        if p.is_absolute() {
            return Some(p);
        }
    }
    run_user_dir.and_then(|dir| probe_explicit_run_user_dir(dir, expected_uid))
}

#[cfg(unix)]
pub fn runtime_dir_path_for_root(
    xdg_runtime_dir: Option<&std::ffi::OsStr>,
    run_user_root: &Path,
    expected_uid: u32,
) -> Option<PathBuf> {
    let probed = probe_run_user_dir(run_user_root, expected_uid);
    runtime_dir_path_with_uid(xdg_runtime_dir, probed.as_deref(), expected_uid)
}

pub fn runtime_dir_path_with(
    xdg_runtime_dir: Option<&std::ffi::OsStr>,
    run_user_dir: Option<&Path>,
) -> Option<PathBuf> {
    #[cfg(unix)]
    {
        let uid = unsafe { libc::geteuid() };
        runtime_dir_path_with_uid(xdg_runtime_dir, run_user_dir, uid)
    }
    #[cfg(not(unix))]
    {
        if let Some(rt) = xdg_runtime_dir.filter(|s| !s.is_empty()) {
            let p = PathBuf::from(rt);
            if p.is_absolute() {
                return Some(p);
            }
        }
        if let Some(dir) = run_user_dir
            && dir.is_absolute()
            && dir.is_dir()
        {
            return Some(dir.to_path_buf());
        }
        None
    }
}

pub fn runtime_dir_path() -> Option<PathBuf> {
    if let Some(rt) = std::env::var_os("XDG_RUNTIME_DIR")
        && let Some(p) = runtime_dir_path_with(Some(&rt), None)
    {
        return Some(p);
    }
    #[cfg(unix)]
    {
        let uid = unsafe { libc::geteuid() };
        if let Some(raw) = std::env::var_os("FL_TEST_RUN_USER_DIR") {
            let p = PathBuf::from(raw);
            return probe_explicit_run_user_dir(&p, uid);
        } else if !cfg!(test) {
            return probe_run_user_dir(Path::new("/run/user"), uid);
        }
    }
    None
}

#[cfg(unix)]
pub fn default_routes_path_for_root(
    xdg_runtime_dir: Option<&std::ffi::OsStr>,
    run_user_root: &Path,
    home: Option<&std::ffi::OsStr>,
    expected_uid: u32,
) -> PathBuf {
    let probed = probe_run_user_dir(run_user_root, expected_uid);
    default_routes_path_with(xdg_runtime_dir, probed.as_deref(), home)
}

pub fn default_routes_path_with(
    xdg_runtime_dir: Option<&std::ffi::OsStr>,
    run_user_dir: Option<&Path>,
    home: Option<&std::ffi::OsStr>,
) -> PathBuf {
    if let Some(rt) = runtime_dir_path_with(xdg_runtime_dir, run_user_dir) {
        return rt.join("fl-wire-routes.json");
    }
    if let Some(home) = home.filter(|s| !s.is_empty()) {
        let p = PathBuf::from(home);
        if p.is_absolute() {
            return p.join(".cache").join("fl").join("wire-routes.json");
        }
    }
    PathBuf::from("/tmp/fl-wire-routes.json")
}

pub fn default_routes_path() -> PathBuf {
    if let Some(rt) = runtime_dir_path() {
        return rt.join("fl-wire-routes.json");
    }
    default_routes_path_with(None, None, std::env::var_os("HOME").as_deref())
}

pub fn resolve_routes_path(
    explicit_routes: Option<&Path>,
    env_routes: Option<&std::ffi::OsStr>,
    explicit_db: Option<&Path>,
) -> PathBuf {
    if let Some(p) = explicit_routes.filter(|p| !p.as_os_str().is_empty()) {
        return p.to_path_buf();
    }
    if let Some(raw) = env_routes.filter(|s| !s.is_empty()) {
        let p = PathBuf::from(raw);
        if p.is_absolute() {
            return p;
        }
    }
    if let Some(dir) = explicit_db
        .and_then(|p| p.parent())
        .filter(|d| !d.as_os_str().is_empty())
    {
        return dir.join("fl-wire-routes.json");
    }
    default_routes_path()
}

pub fn legacy_routes_path() -> Option<PathBuf> {
    let home = std::env::var_os("HOME")?;
    let p = PathBuf::from(home);
    if p.is_absolute() {
        Some(p.join(".cache").join("agent-bus").join("routes.json"))
    } else {
        None
    }
}

fn select_legacy_fallback(
    primary: &Path,
    default_primary: &Path,
    legacy: Option<PathBuf>,
    discovery_enabled: bool,
) -> Option<PathBuf> {
    legacy.filter(|path| discovery_enabled && primary == default_primary && path != primary)
}

fn preserve_muse_tmux_fields(target_route: &mut VendorRoute, fallback_route: &VendorRoute) {
    match (target_route, fallback_route) {
        (
            VendorRoute::Claude {
                pid: dst_pid,
                session_id: dst_sid,
                socket_path: dst_sock,
                key_path: dst_key,
            },
            VendorRoute::Claude {
                pid: src_pid,
                session_id: src_sid,
                socket_path: src_sock,
                key_path: src_key,
            },
        ) if (*dst_pid > 0 && *dst_pid == *src_pid)
            || (!dst_sock.as_os_str().is_empty() && dst_sock == src_sock) =>
        {
            if dst_sid.trim().is_empty() && !src_sid.trim().is_empty() {
                *dst_sid = src_sid.clone();
            }
            if dst_key.as_ref().is_none_or(|p| !p.is_file())
                && src_key.as_ref().is_some_and(|p| p.is_file())
            {
                *dst_key = src_key.clone();
            }
        }
        (
            VendorRoute::Agy {
                conversation_id: dst_conv,
                ls_pid: dst_pid,
                ls_address: dst_addr,
                csrf_token: dst_csrf,
                agentapi_exe: dst_exe,
            },
            VendorRoute::Agy {
                conversation_id: src_conv,
                ls_pid: src_pid,
                ls_address: src_addr,
                csrf_token: src_csrf,
                agentapi_exe: src_exe,
            },
        ) => {
            // Never borrow a listener or a process from a placeholder or another native ID.
            if dst_conv == src_conv
                && is_native_session_id(dst_conv)
                && dst_pid.is_none()
                && dst_addr == src_addr
                && dst_csrf == src_csrf
            {
                *dst_pid = *src_pid;
            }
            if dst_exe.as_ref().is_none_or(|path| !agy_exe_is_usable(path))
                && src_exe.as_ref().is_some_and(|path| agy_exe_is_usable(path))
            {
                *dst_exe = src_exe.clone();
            }
        }
        (
            VendorRoute::Muse {
                tmux_target: dst_target,
                tmux_pane: dst_pane,
                ..
            },
            VendorRoute::Muse {
                tmux_target: src_target,
                tmux_pane: src_pane,
                ..
            },
        )
        | (
            VendorRoute::Grok {
                tmux_target: dst_target,
                tmux_pane: dst_pane,
                ..
            },
            VendorRoute::Grok {
                tmux_target: src_target,
                tmux_pane: src_pane,
                ..
            },
        ) => {
            if dst_target.is_none() {
                *dst_target = src_target.clone();
            }
            if dst_pane.is_none() {
                *dst_pane = src_pane.clone();
            }
        }
        (
            VendorRoute::HostCli {
                cwd: dst_cwd,
                tmux_target: dst_target,
                tmux_pane: dst_pane,
                ..
            },
            VendorRoute::HostCli {
                cwd: src_cwd,
                tmux_target: src_target,
                tmux_pane: src_pane,
                ..
            },
        ) => {
            if dst_cwd.is_none() {
                *dst_cwd = src_cwd.clone();
            }
            if dst_target.is_none() {
                *dst_target = src_target.clone();
            }
            if dst_pane.is_none() {
                *dst_pane = src_pane.clone();
            }
        }
        _ => {}
    }
}

/// Port of a language-server address (`host:port`, `[v6]:port`, or a bare port).
///
/// Every dial goes to `127.0.0.1`, so only an address that names this machine is usable:
/// an empty host, `127.0.0.1`, `localhost` or `[::1]`. Any other host is `None`, and the
/// route's CSRF token never goes to whatever listens on that port locally.
pub use antigravity_route::loopback_ls_port as agy_ls_port;

/// True when `addr`'s TCP port accepts a connection on `127.0.0.1` within 50ms.
pub fn agy_ls_address_listening(addr: &str) -> bool {
    let Some(port) = agy_ls_port(addr) else {
        return false;
    };
    let target = SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, port));
    #[cfg(feature = "wire-test-isolation")]
    if crate::test_isolation::ensure_tcp(&target).is_err() {
        return false;
    }
    TcpStream::connect_timeout(&target, Duration::from_millis(50)).is_ok()
}

#[cfg(all(unix, any(test, not(target_os = "linux"))))]
fn unix_kill0_proc_alive(pid: u32) -> bool {
    pid > 0
        && i32::try_from(pid).is_ok_and(|p| {
            // SAFETY: signal 0 sends nothing; it only checks whether `p` exists.
            if unsafe { libc::kill(p, 0) } == 0 {
                return true;
            }
            std::io::Error::last_os_error().raw_os_error() != Some(libc::ESRCH)
        })
}

/// True when `pid` refers to a live process (`/proc/{pid}` non-zombie on Linux, `kill(pid, 0)`
/// on other Unix targets, and a conservative `pid > 0` fail-safe on non-Unix targets).
pub fn proc_alive(pid: u32) -> bool {
    #[cfg(target_os = "linux")]
    {
        if pid == 0 {
            return false;
        }
        let proc_dir = Path::new("/proc").join(pid.to_string());
        if !proc_dir.exists() {
            return false;
        }
        if let Ok(stat) = fs::read_to_string(proc_dir.join("stat"))
            && let Some(rparen) = stat.rfind(')')
            && let Some(state) = stat[rparen + 1..].split_whitespace().next()
        {
            return state != "Z";
        }
        true
    }
    #[cfg(all(unix, not(target_os = "linux")))]
    {
        unix_kill0_proc_alive(pid)
    }
    #[cfg(not(unix))]
    {
        pid > 0
    }
}

pub fn host_probes_allowed(home_override: Option<&Path>) -> bool {
    home_override.is_none()
        && std::env::var("FL_WIRE_DISABLE_HOST_DISCOVERY").as_deref() != Ok("1")
        && crate::dispatcher::host_discovery_allowed()
}

fn agy_host_session_running(persona: Option<&str>) -> bool {
    let Some(norm) = persona.and_then(normalize_persona) else {
        return false;
    };
    let Ok(endpoint) = crate::runtime_context::host_endpoint() else {
        return false;
    };
    let Ok(mut client) = fl_host_proto::BlockingHostClient::connect(&endpoint) else {
        return false;
    };
    let Ok(sessions) = client.list_sessions() else {
        return false;
    };
    let mut cap = norm.clone();
    if let Some(first) = cap.get_mut(0..1) {
        first.make_ascii_uppercase();
    }
    for target in [
        format!("{cap}:antigravity"),
        format!("{cap}:agy"),
        format!("antigravity:{norm}"),
        format!("agy:{norm}"),
    ] {
        if !crate::vendor_adapter::matching_live_host_sessions(&sessions, &target).is_empty() {
            return true;
        }
    }
    false
}

/// Parse `/proc/{pid}/stat` on Linux into `(ppid, starttime_ticks)`.
pub fn proc_ppid_and_start_time(pid: u32) -> Option<(u32, u64)> {
    #[cfg(target_os = "linux")]
    {
        if pid == 0 {
            return None;
        }
        let stat =
            fs::read_to_string(Path::new("/proc").join(pid.to_string()).join("stat")).ok()?;
        let rparen = stat.rfind(')')?;
        let mut fields = stat[rparen + 1..].split_whitespace();
        let _state = fields.next()?; // field 3: state
        let ppid = fields.next()?.parse::<u32>().ok()?; // field 4: ppid
        // Advance from field 4 to field 22 (`starttime`): 17 fields in between (fields 5..=21),
        // so field 22 is index 17 of the remaining iterator.
        let starttime = fields.nth(17)?.parse::<u64>().ok()?;
        Some((ppid, starttime))
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = pid;
        None
    }
}

/// Process start time in clock ticks since boot (field 22 of `/proc/{pid}/stat` on Linux).
pub fn proc_start_time_ticks(pid: u32) -> Option<u64> {
    proc_ppid_and_start_time(pid).map(|(_, st)| st)
}

/// True when `pid` is alive and, if `expected_start_time` is `Some`, its `/proc/{pid}/stat`
/// start time matches `expected_start_time` (guarding against OS PID reuse).
pub fn proc_alive_matching_start(pid: u32, expected_start_time: Option<u64>) -> bool {
    if !proc_alive(pid) {
        return false;
    }
    if let Some(expected) = expected_start_time
        && let Some(actual) = proc_start_time_ticks(pid)
        && actual != expected
    {
        return false;
    }
    true
}

/// True ONLY when `pid` is `Some(p)` (`p > 0`), `expected_start_time` is `Some(expected_st)`,
/// `proc_alive(p)` is `true` (not a zombie), and `proc_start_time_ticks(p) == Some(expected_st)`.
/// Never trusts a bare PID without `expected_start_time` because OS PIDs get reused.
pub fn pid_proven_live(pid: Option<u32>, expected_start_time: Option<u64>) -> bool {
    let (Some(p), Some(expected_st)) = (pid, expected_start_time) else {
        return false;
    };
    p > 0 && proc_alive(p) && proc_start_time_ticks(p) == Some(expected_st)
}

/// True when `entry` (together with any recorded `(record_pid, record_pid_start_time)`) is
/// proven live by a live process whose `/proc/{pid}/stat` start time matches its recorded
/// start time.
pub fn route_entry_proven_live(
    entry: &RouteEntry,
    record_pid: Option<u32>,
    record_pid_start_time: Option<u64>,
) -> bool {
    if let Some(rpid) = record_pid.filter(|&p| p > 0)
        && !pid_proven_live(Some(rpid), record_pid_start_time)
    {
        return false;
    }
    if let Some(route_pid) = entry.route.route_pid() {
        pid_proven_live(Some(route_pid), entry.pid_start_time)
    } else {
        pid_proven_live(record_pid, record_pid_start_time)
    }
}

/// True when `name` (either a bare binary name or a path) has a native vendor CLI basename.
pub fn is_vendor_cli_binary_name(name: &str) -> bool {
    let trimmed = name.trim().trim_start_matches('-');
    let Some(base) = Path::new(trimmed).file_name().and_then(|s| s.to_str()) else {
        return false;
    };
    matches!(
        base,
        CLAUDE_BINARY | grok_route::VENDOR_ID | muse_route::VENDOR_ID | CODEX_BINARY
    ) || antigravity_route::is_cli_basename(base)
        || muse_route::is_versioned_cli_basename(base)
        || grok_route::is_cli_variant_basename(base)
}

/// Inspect parsed `/proc/{pid}/cmdline` tokens to determine whether the command is a vendor CLI.
///
/// - Direct vendor binary or `arg0` override (`argv[0]` basename is a vendor CLI name): `true`.
/// - JS runtime or `env` wrapper (`node`, `nodejs`, `bun`, `deno`, `env`): inspects the first
///   positional script path argument after flags / `KEY=VALUE` assignments.
/// - Shell wrapper (`sh`, `bash`, `dash`, `zsh`): returns `false` when `-c` is present (an
///   intermediate command shell like `sh -c "..."` is not itself a vendor CLI), and otherwise
///   checks the first positional script path argument (e.g. `bash /path/to/muse`).
pub fn cmdline_tokens_is_vendor_cli(tokens: &[&str]) -> bool {
    let Some(&argv0) = tokens.first() else {
        return false;
    };
    if is_vendor_cli_binary_name(argv0) {
        return true;
    }
    let Some(base0) = Path::new(argv0.trim().trim_start_matches('-'))
        .file_name()
        .and_then(|s| s.to_str())
    else {
        return false;
    };
    if base0 == "env" {
        let mut idx = 1;
        while idx < tokens.len() {
            let tok = tokens[idx].trim();
            if matches!(
                tok,
                "-u" | "--unset" | "-C" | "--chdir" | "-S" | "--split-string"
            ) {
                idx += 2;
                continue;
            }
            if tok.is_empty() || tok.starts_with('-') || tok.contains('=') {
                idx += 1;
                continue;
            }
            return cmdline_tokens_is_vendor_cli(&tokens[idx..]);
        }
        return false;
    }
    if matches!(base0, "node" | "nodejs" | "bun" | "deno") {
        let mut idx = 1;
        while idx < tokens.len() {
            let tok = tokens[idx].trim();
            if tok.is_empty() {
                idx += 1;
                continue;
            }
            if matches!(tok, "-e" | "--eval" | "-p" | "--print") {
                return false;
            }
            if matches!(tok, "-r" | "--require" | "--import" | "-C" | "--conditions") {
                idx += 2;
                continue;
            }
            if tok.starts_with('-') {
                idx += 1;
                continue;
            }
            return is_vendor_cli_binary_name(tok);
        }
        return false;
    }
    if matches!(base0, "sh" | "bash" | "dash" | "zsh") {
        for &tok in &tokens[1..] {
            let tok = tok.trim();
            if tok.is_empty() {
                continue;
            }
            if tok == "-c"
                || (tok.starts_with('-') && !tok.starts_with("--") && tok[1..].contains('c'))
            {
                return false;
            }
            if tok.starts_with('-') {
                continue;
            }
            return is_vendor_cli_binary_name(tok);
        }
        return false;
    }
    false
}

/// True when `/proc/{pid}/stat` (`comm`) or `/proc/{pid}/cmdline` identifies `pid` as a vendor CLI
/// process (`claude`, `grok`, `muse`, `codex`, `agy`, `antigravity`).
pub fn proc_is_vendor_cli(pid: u32) -> bool {
    #[cfg(target_os = "linux")]
    {
        if pid == 0 {
            return false;
        }
        let proc_dir = Path::new("/proc").join(pid.to_string());
        if let Ok(stat) = fs::read_to_string(proc_dir.join("stat"))
            && let (Some(lparen), Some(rparen)) = (stat.find('('), stat.rfind(')'))
            && lparen < rparen
            && is_vendor_cli_binary_name(&stat[lparen + 1..rparen])
        {
            return true;
        }
        if let Ok(raw) = fs::read(proc_dir.join("cmdline")) {
            let parts: Vec<String> = raw
                .split(|&b| b == 0)
                .filter(|s| !s.is_empty())
                .map(|s| String::from_utf8_lossy(s).into_owned())
                .collect();
            let refs: Vec<&str> = parts.iter().map(String::as_str).collect();
            if cmdline_tokens_is_vendor_cli(&refs) {
                return true;
            }
        }
        false
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = pid;
        false
    }
}

/// True when `pid` is a shell or launcher wrapper process (`sh`, `bash`, `dash`, `zsh`, `fish`,
/// `ksh`, `csh`, `tcsh`, `tmux`, `env`) and not itself a vendor CLI.
pub fn proc_is_shell_wrapper(pid: u32) -> bool {
    #[cfg(target_os = "linux")]
    {
        if pid == 0 || proc_is_vendor_cli(pid) {
            return false;
        }
        let is_shell_name = |raw: &str| -> bool {
            let trimmed = raw.trim().trim_start_matches('-');
            let Some(base) = Path::new(trimmed).file_name().and_then(|s| s.to_str()) else {
                return false;
            };
            matches!(
                base,
                "sh" | "bash" | "dash" | "zsh" | "fish" | "ksh" | "csh" | "tcsh" | "tmux" | "env"
            )
        };
        let proc_dir = Path::new("/proc").join(pid.to_string());
        if let Ok(stat) = fs::read_to_string(proc_dir.join("stat"))
            && let (Some(lparen), Some(rparen)) = (stat.find('('), stat.rfind(')'))
            && lparen < rparen
            && is_shell_name(&stat[lparen + 1..rparen])
        {
            return true;
        }
        if let Ok(raw) = fs::read(proc_dir.join("cmdline"))
            && let Some(first) = raw.split(|&b| b == 0).find(|s| !s.is_empty())
            && is_shell_name(&String::from_utf8_lossy(first))
        {
            return true;
        }
        false
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = pid;
        false
    }
}

/// Walk `/proc/<pid>/stat` parent pointers (up to 16 hops) from `start_pid` and return the PID of
/// `start_pid` itself or its nearest ancestor that [`proc_is_vendor_cli`] recognizes as a vendor
/// CLI process.
pub fn find_nearest_vendor_cli_ancestor_pid(start_pid: u32) -> Option<u32> {
    if start_pid == 0 {
        return None;
    }
    let mut cur = start_pid;
    for _ in 0..=16 {
        if proc_is_vendor_cli(cur) {
            return Some(cur);
        }
        #[cfg(target_os = "linux")]
        {
            let (ppid, _) = proc_ppid_and_start_time(cur)?;
            if ppid <= 1 || ppid == cur {
                return proc_is_vendor_cli(ppid).then_some(ppid);
            }
            cur = ppid;
        }
        #[cfg(not(target_os = "linux"))]
        {
            return None;
        }
    }
    None
}

#[cfg(target_os = "linux")]
fn proc_direct_children(parent_pid: u32) -> Vec<u32> {
    if parent_pid == 0 {
        return Vec::new();
    }
    let mut out = Vec::new();
    let children_path = Path::new("/proc")
        .join(parent_pid.to_string())
        .join("task")
        .join(parent_pid.to_string())
        .join("children");
    if let Ok(children) = fs::read_to_string(children_path) {
        for tok in children.split_whitespace() {
            if let Ok(child_pid) = tok.parse::<u32>()
                && child_pid > 0
                && child_pid != parent_pid
                && !out.contains(&child_pid)
            {
                out.push(child_pid);
            }
        }
    }
    if let Ok(entries) = fs::read_dir("/proc") {
        for entry in entries.flatten() {
            let Some(child_pid) = entry
                .file_name()
                .to_str()
                .and_then(|s| s.parse::<u32>().ok())
                .filter(|&p| p > 0 && p != parent_pid)
            else {
                continue;
            };
            if !out.contains(&child_pid)
                && proc_ppid_and_start_time(child_pid).is_some_and(|(ppid, _)| ppid == parent_pid)
            {
                out.push(child_pid);
            }
        }
    }
    out
}

/// Resolve the vendor CLI PID for a runtime or tmux pane root PID:
/// - Returns `None` when `root_pid == 0`.
/// - Returns `Some(root_pid)` when `proc_is_vendor_cli(root_pid)` is `true`.
/// - Scans `/proc` children of `root_pid` (up to depth 2 through shell wrappers
///   [`proc_is_shell_wrapper`], e.g. `pane shell -> vendor CLI` or
///   `pane shell -> sh -c -> vendor CLI`) for a descendant with `proc_is_vendor_cli(child_pid)`.
/// - Otherwise falls back to `Some(root_pid)`.
pub fn resolve_vendor_cli_pid(root_pid: u32) -> Option<u32> {
    if root_pid == 0 {
        return None;
    }
    if proc_is_vendor_cli(root_pid) {
        return Some(root_pid);
    }
    #[cfg(target_os = "linux")]
    {
        let direct = proc_direct_children(root_pid);
        for &child_pid in &direct {
            if proc_is_vendor_cli(child_pid) {
                return Some(child_pid);
            }
        }
        for &child_pid in &direct {
            if proc_is_shell_wrapper(child_pid) {
                for grandchild_pid in proc_direct_children(child_pid) {
                    if proc_is_vendor_cli(grandchild_pid) {
                        return Some(grandchild_pid);
                    }
                }
            }
        }
    }
    Some(root_pid)
}

/// Walk `/proc/<pid>/stat` parent pointers (up to 16 hops) from `start_pid` to check whether
/// `target_ancestor_pid` is `start_pid` itself or an ancestor of `start_pid`.
/// If `expected_ancestor_start_time` is `Some(ticks)`, also verifies that `target_ancestor_pid`
/// has that exact start time.
pub fn pid_is_self_or_ancestor(
    start_pid: u32,
    target_ancestor_pid: u32,
    expected_ancestor_start_time: Option<u64>,
) -> bool {
    if start_pid == 0 || target_ancestor_pid == 0 {
        return false;
    }
    if !proc_alive_matching_start(target_ancestor_pid, expected_ancestor_start_time) {
        return false;
    }
    let mut cur = start_pid;
    for _ in 0..=16 {
        if cur == target_ancestor_pid {
            return true;
        }
        #[cfg(target_os = "linux")]
        {
            let Some((ppid, _)) = proc_ppid_and_start_time(cur) else {
                return false;
            };
            if ppid <= 1 || ppid == cur {
                return target_ancestor_pid == ppid;
            }
            cur = ppid;
        }
        #[cfg(not(target_os = "linux"))]
        {
            return false;
        }
    }
    false
}

/// Walk `/proc/<pid>/stat` parent pointers (up to 16 hops) from `start_pid` to check whether
/// `target_ancestor_pid` is `start_pid` itself or the *nearest* vendor CLI ancestor of `start_pid`.
///
/// Intermediate non-vendor processes (such as `sh -c`, `bash -c`, or `fl`) are traversed cleanly,
/// whereas any intermediate vendor CLI process (`cur != target_ancestor_pid && proc_is_vendor_cli(cur)`)
/// stops the walk and returns `false` so a child CLI spawned inside a hosted session cannot pass
/// as the hosted parent session.
pub fn pid_is_nearest_vendor_ancestor(
    start_pid: u32,
    target_ancestor_pid: u32,
    expected_ancestor_start_time: Option<u64>,
) -> bool {
    if start_pid == 0 || target_ancestor_pid == 0 {
        return false;
    }
    if !proc_alive_matching_start(target_ancestor_pid, expected_ancestor_start_time) {
        return false;
    }
    let mut cur = start_pid;
    for _ in 0..=16 {
        if cur == target_ancestor_pid {
            return true;
        }
        #[cfg(target_os = "linux")]
        {
            if proc_is_vendor_cli(cur) {
                return false;
            }
            let Some((ppid, _)) = proc_ppid_and_start_time(cur) else {
                return false;
            };
            if ppid <= 1 || ppid == cur {
                return target_ancestor_pid == ppid;
            }
            cur = ppid;
        }
        #[cfg(not(target_os = "linux"))]
        {
            return false;
        }
    }
    false
}

#[cfg(target_os = "linux")]
fn unix_socket_has_listener(socket_path: &Path) -> bool {
    let Ok(raw) = fs::read_to_string("/proc/net/unix") else {
        return true;
    };
    let canonical = socket_path.canonicalize().ok();
    let target_str = socket_path.to_string_lossy();
    let canonical_str = canonical.as_deref().map(|p| p.to_string_lossy());
    let target_file_name = socket_path.file_name();
    for line in raw.lines().skip(1) {
        let mut fields = line.split_whitespace();
        let _num = fields.next();
        let _refcount = fields.next();
        let _proto = fields.next();
        let Some(flags_hex) = fields.next() else {
            continue;
        };
        let _type = fields.next();
        let Some(st_hex) = fields.next() else {
            continue;
        };
        let _inode = fields.next();
        let rest = fields.collect::<Vec<_>>().join(" ");
        if rest.is_empty() {
            continue;
        }
        let flags = u64::from_str_radix(flags_hex, 16).unwrap_or(0);
        let is_listening = (flags & 0x10000) != 0 || st_hex == "01";
        if !is_listening {
            continue;
        }
        if rest == target_str.as_ref() || canonical_str.as_deref() == Some(rest.as_str()) {
            return true;
        }
        if canonical.is_some()
            && Path::new(&rest).file_name() == target_file_name
            && Path::new(&rest).canonicalize().ok().as_deref() == canonical.as_deref()
        {
            return true;
        }
    }
    false
}

/// Passive liveness check for an explicit [`RouteEntry`], including PID start-time reuse detection.
pub fn explicit_route_entry_is_dead(
    entry: &RouteEntry,
    persona: Option<&str>,
    allow_host_probes: bool,
) -> bool {
    explicit_route_is_dead_with_start_time(
        &entry.route,
        entry.pid_start_time,
        persona,
        allow_host_probes,
    )
}

/// Passive liveness check for an explicit route.
///
/// Never connects to Unix sockets (`Webhook` / `Claude` sockets are only checked via
/// `symlink_metadata()` and `/proc/net/unix`), and skips host TCP / `fl-host` / `tmux` probes
/// whenever `allow_host_probes` is `false`.
pub fn explicit_route_is_dead(
    route: &VendorRoute,
    persona: Option<&str>,
    allow_host_probes: bool,
) -> bool {
    explicit_route_is_dead_with_start_time(route, None, persona, allow_host_probes)
}

pub fn explicit_route_is_dead_with_start_time(
    route: &VendorRoute,
    pid_start_time: Option<u64>,
    persona: Option<&str>,
    allow_host_probes: bool,
) -> bool {
    match route {
        VendorRoute::Claude {
            pid, socket_path, ..
        } => {
            if *pid > 0 {
                !proc_alive_matching_start(*pid, pid_start_time)
            } else {
                !socket_path.as_os_str().is_empty() && socket_path.symlink_metadata().is_err()
            }
        }
        VendorRoute::Agy {
            ls_pid, ls_address, ..
        } => {
            if let Some(pid) = *ls_pid
                && pid > 0
            {
                !proc_alive_matching_start(pid, pid_start_time)
                    && (!allow_host_probes
                        || ls_address
                            .as_deref()
                            .filter(|a| !a.trim().is_empty())
                            .is_none_or(|addr| !agy_ls_address_listening(addr)))
            } else if allow_host_probes {
                let addr_dead = ls_address
                    .as_deref()
                    .map(str::trim)
                    .filter(|a| !a.is_empty())
                    .is_some_and(|addr| !agy_ls_address_listening(addr));
                addr_dead && !agy_host_session_running(persona)
            } else {
                false
            }
        }
        VendorRoute::Webhook { socket_path } => {
            if socket_path.as_os_str().is_empty() {
                return false;
            }
            let Ok(meta) = socket_path.symlink_metadata() else {
                return true;
            };
            #[cfg(unix)]
            {
                use std::os::unix::fs::FileTypeExt;
                if !meta.file_type().is_socket() {
                    return true;
                }
            }
            #[cfg(target_os = "linux")]
            {
                if !unix_socket_has_listener(socket_path) {
                    return true;
                }
            }
            false
        }
        VendorRoute::Muse {
            tmux_target,
            tmux_pane,
            ..
        }
        | VendorRoute::Grok {
            tmux_target,
            tmux_pane,
            ..
        }
        | VendorRoute::HostCli {
            tmux_target,
            tmux_pane,
            ..
        } => {
            if !allow_host_probes {
                return false;
            }
            let mut targets = [tmux_target.as_deref(), tmux_pane.as_deref()]
                .into_iter()
                .flatten()
                .map(str::trim)
                .filter(|t| !t.is_empty())
                .peekable();
            if targets.peek().is_none() {
                return false;
            }
            !targets.any(crate::dispatcher::tmux_target_alive_passive)
        }
        // A restart can temporarily leave the exact Hub endpoint unavailable. Native
        // discovery cannot take ownership of the session during that time.
        VendorRoute::Codex { .. } | VendorRoute::HubManaged { .. } => false,
    }
}

/// Evaluate whether an explicit `incumbent` route entry has a registration conflict with a
/// challenger, returning `None` when the registration is a compatible same-vendor refresh
/// (including `claude --resume` of the same native session ID or a Codex session refresh).
pub fn incumbent_conflict_reason(
    incumbent: &RouteEntry,
    challenger_vendor: &str,
    challenger_session_identity: Option<(&str, &str)>,
    challenger_pid: Option<u32>,
    challenger_hosted_id: Option<&str>,
    challenger_generation: Option<&str>,
) -> Option<RegistrationConflictReason> {
    if !incumbent.explicit {
        return None;
    }
    let inc_vendor = incumbent.route.canonical_vendor();
    let chal_vendor = canonical_vendor_id(challenger_vendor);
    let inc_hosted_id = incumbent
        .hosted_id
        .as_deref()
        .and_then(|raw| parse_hosted_identity(raw).ok())
        .map(|(v, p)| format!("{v}:{p}"));
    let new_hosted_id = challenger_hosted_id
        .and_then(|raw| parse_hosted_identity(raw).ok())
        .map(|(v, p)| format!("{v}:{p}"));
    let inc_generation = sanitize_generation_token(incumbent.hydration_generation.as_deref());
    let new_generation = sanitize_generation_token(challenger_generation);

    let is_codex_same_vendor =
        inc_vendor == codex_route::VENDOR_ID && chal_vendor == codex_route::VENDOR_ID;
    let is_same_native_session =
        incumbent
            .route
            .session_identity()
            .is_some_and(|(inc_kind, inc_id)| {
                is_native_session_id(inc_id)
                    && challenger_session_identity == Some((inc_kind, inc_id))
            });

    if inc_vendor != chal_vendor {
        Some(RegistrationConflictReason::VendorMismatch)
    } else if inc_generation.is_some()
        && new_generation.is_some()
        && inc_generation != new_generation
    {
        Some(RegistrationConflictReason::HydrationGenerationMismatch)
    } else if (inc_hosted_id.is_some() && new_hosted_id.is_some() && inc_hosted_id != new_hosted_id)
        || (inc_hosted_id.is_some()
            && new_hosted_id.is_none()
            && !is_codex_same_vendor
            && !is_same_native_session)
    {
        Some(RegistrationConflictReason::HostedIdentityMismatch)
    } else if let VendorRoute::Claude { pid: old_pid, .. } = incumbent.route
        && old_pid > 0
        && challenger_pid.is_some_and(|new_pid| new_pid > 0 && new_pid != old_pid)
        && !is_same_native_session
        && proc_alive_matching_start(old_pid, incumbent.pid_start_time)
    {
        Some(RegistrationConflictReason::HostedIdentityMismatch)
    } else {
        None
    }
}

/// Test code must never touch the machine's real route table: `RouteTable::load(None)` reads
/// the default path and, unless host discovery is disabled, `~/.cache/agent-bus/routes.json`
/// (what live agent sessions registered), and `RouteTable::save(None)` overwrites the default
/// path. A test that reaches either would pass or fail depending on which agents run on the
/// machine, and could dispatch to a real session. When fl-wire's own unit tests are built
/// (`cfg(test)` on this crate) a `None` path therefore panics, so those tests must hand the
/// table a path in their own temp directory. The guard does not cover other crates' tests:
/// fl-hub and fl-cli tests compile fl-wire without `cfg(test)`, so there a `None` path still
/// reaches the real route table.
#[cfg(test)]
fn refuse_default_route_path(custom_path: Option<&Path>, operation: &str) {
    assert!(
        custom_path.is_some(),
        "fl-wire test code called RouteTable::{operation}(None): pass an explicit route table path \
         in a temp directory, never the machine's real route table"
    );
}

impl RouteTable {
    pub fn load(custom_path: Option<&Path>) -> Self {
        #[cfg(test)]
        refuse_default_route_path(custom_path, "load");
        let primary = resolve_routes_path(
            custom_path,
            std::env::var_os("FL_WIRE_ROUTES").as_deref(),
            None,
        );
        let legacy = (!primary.exists())
            .then(|| Self::durable_fallback_path(&primary))
            .flatten();
        Self::load_with_legacy(&primary, legacy.as_deref())
    }

    /// Legacy storage is a fallback for the resolved default table only.
    /// Writers that maintain a durable copy use the same policy as readers.
    pub fn durable_fallback_path(primary: &Path) -> Option<PathBuf> {
        select_legacy_fallback(
            primary,
            &default_routes_path(),
            legacy_routes_path(),
            !cfg!(test) && std::env::var("FL_WIRE_DISABLE_HOST_DISCOVERY").as_deref() != Ok("1"),
        )
    }

    /// Read a checked writer snapshot. Missing files can start a new table, but an existing
    /// file must decode in full before a writer can replace it. Re-read under the route
    /// writer lock before using the snapshot to publish a change.
    pub fn load_for_write(custom_path: Option<&Path>) -> io::Result<Self> {
        #[cfg(test)]
        refuse_default_route_path(custom_path, "load_for_write");
        Self::load_checked_snapshot(custom_path, Self::read_writer_file)
    }

    /// Select a checked read-only snapshot for delivery. A known route can still be
    /// used when a different persona's protocol is unavailable in this version.
    pub fn load_for_dispatch(custom_path: Option<&Path>) -> io::Result<Self> {
        #[cfg(test)]
        refuse_default_route_path(custom_path, "load_for_dispatch");
        Self::load_checked_snapshot(custom_path, Self::read_dispatch_file)
    }

    fn load_checked_snapshot(
        custom_path: Option<&Path>,
        read: impl Fn(&Path) -> io::Result<Option<Self>>,
    ) -> io::Result<Self> {
        let primary = resolve_routes_path(
            custom_path,
            std::env::var_os("FL_WIRE_ROUTES").as_deref(),
            None,
        );
        if let Some(table) = read(&primary)? {
            return Ok(table);
        }
        let legacy = Self::durable_fallback_path(&primary);
        Ok(legacy
            .as_deref()
            .map(read)
            .transpose()?
            .flatten()
            .unwrap_or_default())
    }

    /// Keep the selected snapshot locked through deferred admission. Missing primary
    /// files need both locks so a new primary cannot supersede the legacy snapshot.
    pub(crate) fn lock_snapshot_for_deferred_admission(
        custom_path: Option<&Path>,
        #[cfg(test)] legacy_override: Option<&Path>,
        deadline: Instant,
    ) -> io::Result<(LockedRouteSnapshot, Self)> {
        #[cfg(test)]
        refuse_default_route_path(custom_path, "lock_snapshot_for_deferred_admission");
        let primary = resolve_routes_path(
            custom_path,
            std::env::var_os("FL_WIRE_ROUTES").as_deref(),
            None,
        );
        let legacy = Self::durable_fallback_path(&primary);
        #[cfg(test)]
        let legacy = legacy_override.map(Path::to_path_buf).or(legacy);
        Self::lock_dispatch_snapshot(&primary, legacy.as_deref(), deadline)
    }

    /// Hold the route writer locks that protect the selected snapshot.
    /// A writer must validate every stored route, including its protocol.
    pub fn lock_authoritative_snapshot(
        primary: &Path,
        legacy: Option<&Path>,
        deadline: Instant,
    ) -> io::Result<(LockedRouteSnapshot, Self)> {
        Self::lock_deferred_route_files(primary, legacy, Self::read_writer_file, |path| {
            Self::lock_registration_file_until(path, deadline)
        })
    }

    /// Hold the route writer locks through verification or admission of a known route.
    /// The snapshot reserves unsupported entries and cannot be used to publish a change.
    pub fn lock_dispatch_snapshot(
        primary: &Path,
        legacy: Option<&Path>,
        deadline: Instant,
    ) -> io::Result<(LockedRouteSnapshot, Self)> {
        Self::lock_deferred_route_files(primary, legacy, Self::read_dispatch_file, |path| {
            Self::lock_registration_file_until(path, deadline)
        })
    }

    fn lock_deferred_route_files(
        primary: &Path,
        legacy: Option<&Path>,
        read: impl Fn(&Path) -> io::Result<Option<Self>>,
        mut lock: impl FnMut(&Path) -> io::Result<fs::File>,
    ) -> io::Result<(LockedRouteSnapshot, Self)> {
        let mut guards = LockedRouteSnapshot {
            _primary: lock(primary)?,
            _legacy: None,
        };
        if let Some(table) = read(primary)? {
            return Ok((guards, table));
        }
        let Some(legacy) = legacy.filter(|path| *path != primary) else {
            return Ok((guards, Self::default()));
        };
        if legacy < primary {
            // Hub supervisor transfer locks paths in sorted order. Release the
            // primary before contending on the earlier legacy path, then recheck
            // whether another writer published a primary during that gap.
            drop(guards);
            let legacy_guard = lock(legacy)?;
            guards = LockedRouteSnapshot {
                _primary: lock(primary)?,
                _legacy: Some(legacy_guard),
            };
            if let Some(table) = read(primary)? {
                guards._legacy = None;
                return Ok((guards, table));
            }
        } else {
            guards._legacy = Some(lock(legacy)?);
        }
        let table = read(legacy)?.unwrap_or_default();
        Ok((guards, table))
    }

    /// Read this file for dispatch. Unsupported protocols reserve only their identities.
    /// Missing files never select a fallback here.
    pub fn read_dispatch_file(path: &Path) -> io::Result<Option<Self>> {
        Self::read_checked_file(path, None, true, |_| ())
            .map(|snapshot| snapshot.map(|(table, ())| table))
    }

    /// Read exactly this snapshot. Missing files never select a fallback here.
    pub fn read_writer_file(path: &Path) -> io::Result<Option<Self>> {
        Self::read_checked_file(path, None, false, |_| ())
            .map(|snapshot| snapshot.map(|(table, ())| table))
    }

    fn read_checked_file<T>(
        path: &Path,
        max_bytes: Option<u64>,
        allow_unsupported_protocols: bool,
        observe: impl FnOnce(&Value) -> T,
    ) -> io::Result<Option<(Self, T)>> {
        let read_error = |error: io::Error| {
            io::Error::new(
                error.kind(),
                format!(
                    "cannot read route snapshot at {}: {error}; restore access and retry",
                    path.display()
                ),
            )
        };
        let metadata = match path.symlink_metadata() {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(read_error(error)),
        };
        let metadata = if metadata.is_symlink() {
            path.metadata().map_err(read_error)?
        } else {
            metadata
        };
        if !metadata.is_file() {
            return Err(read_error(io::Error::new(
                io::ErrorKind::InvalidData,
                "expected a regular file",
            )));
        }
        let raw = if let Some(limit) = max_bytes {
            use std::io::Read as _;
            use std::os::unix::fs::OpenOptionsExt as _;

            let file = fs::OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NONBLOCK)
                .open(path)
                .map_err(read_error)?;
            let current = file.metadata().map_err(read_error)?;
            let over_budget = || {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "route snapshot exceeds the observation byte budget",
                )
            };
            if !current.is_file() || current.len() > limit {
                return Err(read_error(over_budget()));
            }
            let mut bytes = Vec::new();
            file.take(limit.saturating_add(1))
                .read_to_end(&mut bytes)
                .map_err(read_error)?;
            if bytes.len() as u64 > limit {
                return Err(read_error(over_budget()));
            }
            bytes
        } else {
            fs::read(path).map_err(read_error)?
        };
        let snapshot = crate::unique_json::from_slice(&raw)
            .ok()
            .and_then(|mut value| {
                let evidence = observe(&value);
                let versioned = persisted::is_versioned_route_snapshot(&value);
                let protocol_blocked = extract_unsupported_route_protocols(
                    &mut value,
                    versioned,
                    allow_unsupported_protocols,
                )
                .ok()?;
                if !allow_unsupported_protocols && !protocol_blocked.is_empty() {
                    return None;
                }
                let table = if versioned {
                    persisted::decode_versioned_route_snapshot(value)
                } else {
                    Self::decode_writer_table(&value)
                }?;
                Some((table.with_protocol_blocks(protocol_blocked), evidence))
            })
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "invalid route snapshot at {}; restore a valid route file and retry",
                        path.display()
                    ),
                )
            })?;
        Ok(Some(snapshot))
    }

    fn decode_writer_table(value: &Value) -> Option<Self> {
        let object = value.as_object()?;
        if let Ok(table) = Self::deserialize(value) {
            return Self::check_wrapped_writer_table(
                object,
                table,
                legacy_writer_route_fields_known,
            );
        }
        if let Ok(entries) = BTreeMap::<String, RouteEntry>::deserialize(value) {
            return Some(Self {
                entries: Self::checked_writer_entries(
                    object,
                    entries,
                    legacy_writer_route_fields_known,
                )?,
                ..Self::default()
            });
        }
        let mut entries = BTreeMap::new();
        for (key, item) in object {
            let alias = normalize_persona(key)?;
            let (persona, route) = checked_legacy_route_item(&alias, item)?;
            let entry = Self::legacy_entry_from_route(persona, route, item);
            if entries.insert(alias, entry).is_some() {
                return None;
            }
        }
        Some(Self {
            entries,
            ..Self::default()
        })
    }

    fn check_wrapped_writer_table(
        source: &serde_json::Map<String, Value>,
        mut table: Self,
        route_fields_known: impl Fn(&Value, &VendorRoute) -> bool,
    ) -> Option<Self> {
        if source
            .keys()
            .any(|key| !matches!(key.as_str(), "entries" | "registration_diagnostics"))
        {
            return None;
        }
        table.entries = Self::checked_writer_entries(
            source.get("entries")?.as_object()?,
            table.entries,
            route_fields_known,
        )?;
        table.sanitize_loaded_diagnostics();
        Some(table)
    }

    fn checked_writer_entries(
        source: &serde_json::Map<String, Value>,
        entries: BTreeMap<String, RouteEntry>,
        route_fields_known: impl Fn(&Value, &VendorRoute) -> bool,
    ) -> Option<BTreeMap<String, RouteEntry>> {
        validate_typed_route_entries(source).ok()?;
        entries
            .into_iter()
            .map(|(key, entry)| {
                let alias = normalize_persona(&key)?;
                let raw = source.get(&key)?.as_object()?;
                // Canonical keys let later upserts find a mixed-case legacy row.
                // A different persona would make the row claim two identities.
                if normalize_persona(&entry.persona)? != alias
                    || !writer_entry_fields_known(raw)
                    || !route_fields_known(raw.get("route")?, &entry.route)
                    || (entry.route.is_hub_managed()
                        && (!entry.explicit || !entry.route.hub_managed_matches_persona(&alias)))
                {
                    return None;
                }
                Some((alias, entry))
            })
            .collect()
    }

    /// Try a legacy fallback only if the primary is missing or fails ordinary legacy
    /// recovery. A marked but invalid primary never supplies registration evidence
    /// and never falls through to another file.
    fn load_with_legacy(primary: &Path, legacy: Option<&Path>) -> Self {
        match Self::load_file(primary) {
            Ok(Some(table)) => table,
            Ok(None) => legacy
                .and_then(|path| Self::load_file(path).ok().flatten())
                .unwrap_or_default(),
            Err(()) => Self::default(),
        }
    }

    pub fn merge_newer(&mut self, other: Self) {
        if !other.blocked_protocols.is_empty() {
            self.blocked_protocols.merge(other.blocked_protocols);
            self.remove_protocol_blocked_routes();
        }
        // Apply source revalidation before freshness comparisons. Matching the whole pre-scan
        // entry preserves concurrent registrations, changed valid routes, and newer disk reloads.
        for (key, result) in other.passive_agy_revalidation {
            let current = self.passive_agy_revalidation.get(&key);
            // Keep confirmations even when this receiver missed the rejection, so replaying
            // that older rejection cannot revoke the successfully revalidated claim.
            if current.is_none_or(|old| result.observed_at > old.observed_at)
                && (result.validated_identity_at.is_none()
                    || current.is_none_or(|old| {
                        old.entry == result.entry
                            || old.validated_identity_at.is_some()
                            || self.entries.get(&key) == Some(&result.entry)
                    }))
            {
                self.passive_agy_revalidation.insert(key, result);
            }
        }
        self.entries.retain(|key, entry| {
            self.passive_agy_revalidation
                .get(key)
                .is_none_or(|result| result.normalize_or_reject(entry))
        });
        for (k, mut v) in other.entries {
            if self.is_protocol_blocked(&k)
                || self.is_route_protocol_blocked(&v.route)
                || self
                    .entries
                    .get(&k)
                    .is_some_and(RouteEntry::is_external_rebind)
                || self
                    .entries
                    .iter()
                    .any(|(key, entry)| key != &k && entry.pins_session(&v.route))
            {
                continue;
            }
            if self.entries.get(&k).is_some_and(|existing| {
                existing.rejects_codex_hosted_update(
                    &v.route,
                    v.registered_hosted_launch(&k)
                        .map(|(_, generation)| generation),
                )
            }) {
                continue;
            }
            if self
                .passive_agy_revalidation
                .get(&k)
                .is_some_and(|result| !result.normalize_or_reject(&mut v))
            {
                continue;
            }
            if !v.explicit
                && v.route.session_identity().is_some_and(|identity| {
                    self.entries.iter().any(|(name, entry)| {
                        name != &k
                            && entry.explicit
                            && entry.route.session_identity() == Some(identity)
                    })
                })
            {
                continue;
            }
            if let Some(existing) = self.entries.get(&k)
                && existing.explicit
                && !v.explicit
            {
                if std::mem::discriminant(&existing.route) != std::mem::discriminant(&v.route) {
                    continue;
                }
                v.explicit = true;
                v.identity_at = None;
                v.inherit_hosted_metadata(existing);
            }
            if let Some((target_kind, target_id)) = v
                .route
                .session_identity()
                .map(|(kind, id)| (kind, id.to_string()))
            {
                let target_sid = (target_kind, target_id.as_str());
                let mut beaten_by_same_sid = false;
                for (name, existing) in &mut self.entries {
                    if existing.route.session_identity() == Some(target_sid)
                        && !incoming_beats_incumbent(&v, existing, name == &k)
                    {
                        preserve_muse_tmux_fields(&mut existing.route, &v.route);
                        if name == &k
                            && existing.explicit
                            && v.explicit
                            && std::mem::discriminant(&existing.route)
                                == std::mem::discriminant(&v.route)
                        {
                            existing.inherit_hosted_metadata(&v);
                        }
                        if name == &k && !existing.explicit && !v.explicit {
                            existing.identity_at = existing
                                .identity_evidence_at()
                                .max(v.identity_evidence_at())
                                .cloned();
                            restamp_if_newer(&mut existing.updated_at, &v.updated_at);
                        }
                        beaten_by_same_sid = true;
                    }
                }
                if beaten_by_same_sid {
                    continue;
                }
                if let Some(existing) = self.entries.get_mut(&k) {
                    if !incoming_beats_incumbent(&v, existing, true) {
                        preserve_muse_tmux_fields(&mut existing.route, &v.route);
                        if existing.explicit
                            && v.explicit
                            && std::mem::discriminant(&existing.route)
                                == std::mem::discriminant(&v.route)
                        {
                            existing.inherit_hosted_metadata(&v);
                        }
                        continue;
                    }
                    preserve_muse_tmux_fields(&mut v.route, &existing.route);
                    if existing.explicit
                        && v.explicit
                        && std::mem::discriminant(&existing.route)
                            == std::mem::discriminant(&v.route)
                    {
                        v.inherit_hosted_metadata(existing);
                    }
                    if !existing.explicit
                        && !v.explicit
                        && existing.route.session_identity() == Some(target_sid)
                    {
                        v.identity_at = existing
                            .identity_evidence_at()
                            .max(v.identity_evidence_at())
                            .cloned();
                        restamp_if_newer(&mut v.updated_at, &existing.updated_at);
                    }
                }
                self.entries.retain(|existing_k, old| {
                    if old.route.session_identity() == Some(target_sid) {
                        preserve_muse_tmux_fields(&mut v.route, &old.route);
                        existing_k == &k
                    } else {
                        true
                    }
                });
                self.insert_route_entry(k, v);
            } else {
                match self.entries.get_mut(&k) {
                    Some(existing) if !incoming_beats_incumbent(&v, existing, true) => {
                        preserve_muse_tmux_fields(&mut existing.route, &v.route);
                        if existing.explicit
                            && v.explicit
                            && std::mem::discriminant(&existing.route)
                                == std::mem::discriminant(&v.route)
                        {
                            existing.inherit_hosted_metadata(&v);
                        }
                        if !existing.explicit && !v.explicit && existing.route == v.route {
                            if existing.identity_evidence_at().is_none() {
                                existing.identity_at = v.identity_evidence_at().cloned();
                            }
                            restamp_if_newer(&mut existing.updated_at, &v.updated_at);
                        }
                    }
                    Some(existing) => {
                        preserve_muse_tmux_fields(&mut v.route, &existing.route);
                        if existing.explicit
                            && v.explicit
                            && std::mem::discriminant(&existing.route)
                                == std::mem::discriminant(&v.route)
                        {
                            v.inherit_hosted_metadata(existing);
                        }
                        self.insert_route_entry(k, v);
                    }
                    None => {
                        self.insert_route_entry(k, v);
                    }
                }
            }
        }
        self.retain_current_external_codex_registrations();
        for diag in other.registration_diagnostics {
            let diag = diag.sanitized();
            if let Some(existing) = self
                .registration_diagnostics
                .iter_mut()
                .find(|existing| existing.same_dedup_key(&diag))
            {
                if existing.at == diag.at
                    && existing.last_seen_at == diag.last_seen_at
                    && existing.count >= diag.count
                {
                    existing.unverified_process |= diag.unverified_process;
                    continue;
                }
                if existing.at == diag.at && diag.count > existing.count {
                    existing.count = diag.count;
                    if let Some(other_last) = diag.last_seen_at {
                        existing.last_seen_at = Some(
                            existing
                                .last_seen_at
                                .as_ref()
                                .filter(|cur| cur.unix_millis() >= other_last.unix_millis())
                                .cloned()
                                .unwrap_or(other_last),
                        );
                    }
                    existing.unverified_process |= diag.unverified_process;
                    continue;
                }
            }
            self.push_registration_diagnostic(diag);
        }
    }

    /// Fold the result of a dispatch back into the live table. `working` started as a clone of
    /// `base` and went through `discover_routes`, which both adds routes and prunes dead ones.
    /// A route that `base` held but `working` dropped is removed here too, unless the live table
    /// changed it meanwhile (a concurrent `RegisterRoute`), in which case the live entry wins.
    /// A concurrent change involving an exact hosted or explicit external Codex registration wins over
    /// scanned candidates for that persona or either session. Other routes merge as in
    /// [`RouteTable::merge_newer`].
    pub fn merge_dispatch_result(&mut self, base: &Self, mut working: Self) {
        self.last_discovery = self.last_discovery.max(working.last_discovery);
        // Determine actual scan prunes before suppressing any stale candidates.
        let pruned: Vec<_> = base
            .entries
            .iter()
            .filter(|(key, entry)| {
                !working.entries.contains_key(*key) && self.entries.get(*key) == Some(*entry)
            })
            .map(|(key, _)| key)
            .collect();
        let mut protected_personas = BTreeSet::new();
        let mut protected_sessions = BTreeSet::new();
        for key in base.entries.keys().chain(self.entries.keys()) {
            let before = base.entries.get(key);
            let after = self.entries.get(key);
            let entries = [before, after];
            if !same_opt_registration_identity(before, after)
                && entries.iter().flatten().any(|entry| {
                    entry.route.is_hub_managed()
                        || entry.registered_codex_generation().is_some()
                        || entry.external_codex_thread_id().is_some()
                })
            {
                protected_personas.insert(key);
                protected_sessions.extend(
                    entries
                        .into_iter()
                        .flatten()
                        .filter_map(|entry| entry.route.session_identity()),
                );
            }
        }
        working.entries.retain(|key, entry| {
            !protected_personas.contains(key)
                && !entry
                    .route
                    .session_identity()
                    .is_some_and(|identity| protected_sessions.contains(&identity))
        });
        for key in pruned {
            self.entries.remove(key);
        }
        self.merge_external_codex_registration_revocations(base, &working);
        self.merge_newer(working);
    }

    /// Merge a daemon dispatch snapshot without restoring a route concurrently unregistered
    /// from the daemon. Hub scan reconciliation retains its existing merge semantics above.
    pub fn merge_daemon_dispatch_result(&mut self, base: &Self, working: Self) {
        self.merge_scan_preserving_concurrent_edits(base, working, |route| {
            route
                .session_identity()
                .map(|(kind, id)| (kind, id.to_owned()))
        });
    }

    /// Reconcile discovery before exact dispatch, treating different UUID spellings of a
    /// Codex thread as the same native session for concurrent edit protection.
    pub fn merge_exact_dispatch_scan(&mut self, base: &Self, scanned: Self) {
        self.merge_scan_preserving_concurrent_edits(base, scanned, |route| {
            let (kind, id) = route.session_identity()?;
            let id = if let VendorRoute::Codex { .. } = route
                && let Ok(thread) = uuid::Uuid::parse_str(id)
            {
                thread.to_string()
            } else {
                id.to_owned()
            };
            Some((kind, id))
        });
    }

    fn merge_scan_preserving_concurrent_edits(
        &mut self,
        base: &Self,
        mut working: Self,
        session_key: impl Fn(&VendorRoute) -> Option<(&'static str, String)>,
    ) {
        // A scan made on the working copy counts for the live table too.
        self.last_discovery = self.last_discovery.max(working.last_discovery);
        // A concurrently changed persona can own either its old or new session. Protect both
        // identities against stale aliases as well as the changed persona key itself.
        let changed_sessions: BTreeSet<(&str, String)> = base
            .entries
            .iter()
            .chain(self.entries.iter())
            .filter(|(key, _)| base.entries.get(*key) != self.entries.get(*key))
            .filter_map(|(_, entry)| session_key(&entry.route))
            .collect();
        for (key, base_entry) in &base.entries {
            if !working.entries.contains_key(key) && self.entries.get(key) == Some(base_entry) {
                self.entries.remove(key);
            }
        }
        working.entries.retain(|key, entry| {
            self.entries.get(key) == base.entries.get(key)
                && !session_key(&entry.route)
                    .is_some_and(|identity| changed_sessions.contains(&identity))
        });
        self.merge_external_codex_registration_revocations(base, &working);
        self.merge_newer(working);
    }

    fn load_file(path: &Path) -> Result<Option<Self>, ()> {
        let raw = match fs::read(path) {
            Ok(raw) => raw,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(_) => return Err(()),
        };
        let versioned = persisted::has_format_marker(&raw);
        let mut value = match crate::unique_json::from_slice(&raw) {
            Ok(value) => value,
            Err(error) if !versioned && (error.is_syntax() || error.is_eof()) => return Ok(None),
            Err(_) => return Err(()),
        };
        let (table, protocol_blocked) =
            match extract_unsupported_route_protocols(&mut value, versioned, true) {
                Ok(blocked) if versioned => {
                    (persisted::decode_versioned_route_snapshot(value), blocked)
                }
                Ok(blocked) => (Self::decode_legacy_route_file(&value), blocked),
                Err(blocked) if !blocked.is_empty() => (None, blocked),
                Err(_) => return Err(()),
            };
        if protocol_blocked.is_empty() {
            return if versioned {
                table.map(Some).ok_or(())
            } else {
                Ok(table)
            };
        }
        // Keep reservations even if the snapshot failed structural validation.
        // Neither legacy fallback nor discovery may revive those routes.
        Ok(Some(
            table
                .unwrap_or_default()
                .with_protocol_blocks(protocol_blocked),
        ))
    }

    fn decode_legacy_route_file(value: &Value) -> Option<Self> {
        if let Ok(mut table) = Self::deserialize(value) {
            table.sanitize_loaded_diagnostics();
            return Some(table);
        }
        // Also support flat map `{ "<persona>": RouteEntry }` or legacy agent-bus route map.
        if let Ok(entries) = BTreeMap::<String, RouteEntry>::deserialize(value) {
            return Some(Self {
                entries,
                ..Self::default()
            });
        }
        let entries: BTreeMap<_, _> = value
            .as_object()?
            .iter()
            .filter_map(|(persona, item)| Self::legacy_entry(persona, item))
            .collect();
        if entries.is_empty() {
            return None;
        }
        Some(Self {
            entries,
            ..Self::default()
        })
    }

    fn sanitize_loaded_diagnostics(&mut self) {
        self.registration_diagnostics = std::mem::take(&mut self.registration_diagnostics)
            .into_iter()
            .map(RouteRegistrationDiagnostic::sanitized)
            .collect();
        if self.registration_diagnostics.len() > MAX_REGISTRATION_DIAGNOSTICS {
            let excess = self.registration_diagnostics.len() - MAX_REGISTRATION_DIAGNOSTICS;
            self.registration_diagnostics.drain(0..excess);
        }
    }

    fn legacy_entry(persona: &str, item: &Value) -> Option<(String, RouteEntry)> {
        let persona = normalize_persona(persona)?;
        let route = parse_legacy_route_item(item)?;
        Some((
            persona.clone(),
            Self::legacy_entry_from_route(persona, route, item),
        ))
    }

    fn legacy_entry_from_route(persona: String, route: VendorRoute, item: &Value) -> RouteEntry {
        let updated_at = item
            .get("updated_at")
            .and_then(|v| v.as_str())
            .and_then(parse_flexible_at)
            .unwrap_or_else(|| At::from_unix_millis(0));
        RouteEntry {
            persona,
            pid_start_time: route.route_pid().and_then(proc_start_time_ticks),
            route,
            updated_at,
            identity_at: None,
            explicit: false,
            hosted_id: None,
            hydration_generation: None,
            registered_hosted_native_id: None,
            external_rebind_from: None,
        }
    }

    pub fn push_registration_diagnostic(&mut self, diagnostic: RouteRegistrationDiagnostic) {
        let diagnostic = diagnostic.sanitized();
        if let Some(pos) = self
            .registration_diagnostics
            .iter()
            .position(|existing| existing.same_dedup_key(&diagnostic))
        {
            let mut existing = self.registration_diagnostics.remove(pos);
            let incoming_latest = diagnostic
                .last_seen_at
                .as_ref()
                .filter(|t| t.unix_millis() >= diagnostic.at.unix_millis())
                .cloned()
                .unwrap_or_else(|| diagnostic.at.clone());
            let prev_latest = existing
                .last_seen_at
                .as_ref()
                .filter(|t| t.unix_millis() >= existing.at.unix_millis())
                .cloned()
                .unwrap_or_else(|| existing.at.clone());
            let latest = if incoming_latest.unix_millis() >= prev_latest.unix_millis() {
                incoming_latest
            } else {
                prev_latest
            };
            existing.count = existing.count.saturating_add(diagnostic.count.max(1));
            existing.last_seen_at = Some(latest);
            existing.unverified_process |= diagnostic.unverified_process;
            if diagnostic.at.unix_millis() < existing.at.unix_millis() {
                existing.at = diagnostic.at;
            }
            self.registration_diagnostics.push(existing);
        } else {
            self.registration_diagnostics.push(diagnostic);
        }
        if self.registration_diagnostics.len() > MAX_REGISTRATION_DIAGNOSTICS {
            let excess = self.registration_diagnostics.len() - MAX_REGISTRATION_DIAGNOSTICS;
            self.registration_diagnostics.drain(0..excess);
        }
    }

    /// Check route ownership with the canonical workspace assignment guard held. An exact
    /// observation of an installed supervisor route succeeds without changing the route table.
    pub fn workspace_registration_needs_write(
        &self,
        registry: &impl AgentRegistry,
        persona: &str,
        route: &VendorRoute,
        assignment_checked: bool,
    ) -> Result<bool, String> {
        let persona = normalize_persona(persona).ok_or_else(|| "invalid persona".to_owned())?;
        if self.is_protocol_blocked(&persona) || self.is_route_protocol_blocked(route) {
            return Err(format!(
                "route for `{persona}` has an unsupported session protocol"
            ));
        }
        if route.is_hub_managed()
            || self
                .get(&persona)
                .is_some_and(|entry| entry.route.is_hub_managed())
        {
            return Err(format!("route for `{persona}` is controlled by the Hub"));
        }
        if !assignment_checked
            && let Some(agent) = registry
                .agent_by_name(&persona)
                .map_err(|e| e.to_string())?
            && agent.role.has_review_authority()
        {
            if agent.status == AgentStatus::Active
                && self
                    .get(&persona)
                    .is_some_and(|entry| entry.explicit && &entry.route == route)
            {
                return Ok(false);
            }
            return Err(format!(
                "workspace route for supervisor `{persona}` must match the verified hosted assignment"
            ));
        }
        if let Some(identity) = route.session_identity() {
            for (name, entry) in &self.entries {
                if name != &persona
                    && entry.route.session_identity() == Some(identity)
                    && registry
                        .agent_by_name(name)
                        .map_err(|error| error.to_string())?
                        .is_some_and(|agent| agent.role.has_review_authority())
                {
                    return Err(format!(
                        "session route belongs to workspace supervisor `{name}`"
                    ));
                }
            }
        }
        Ok(true)
    }

    /// Apply an explicit registration under the current workspace ownership check.
    pub fn register_workspace_hosted_route_checked(
        &mut self,
        args: RegisterRouteCheckArgs,
        lookup: impl Fn(&str) -> Result<Option<HostedCodexAssistantBinding>, StoreError>,
    ) -> Result<Option<RouteRegistrationDiagnostic>, RegisterRouteRefusal> {
        let refuse = |message| RegisterRouteRefusal {
            message,
            diagnostic: None,
        };
        let norm = normalize_persona(&args.persona)
            .ok_or_else(|| refuse(format!("invalid persona name `{}`", args.persona)))?;
        if let Some(identity) = args.route.session_identity() {
            for (owner, incumbent) in &self.entries {
                if owner != &norm
                    && incumbent.route.session_identity() == Some(identity)
                    && incumbent.registered_codex_generation().is_some()
                    && lookup(owner)
                        .map_err(|error| refuse(error.to_string()))?
                        .is_some()
                {
                    return Err(refuse(format!(
                        "session route belongs to hosted Codex assistant `{owner}`"
                    )));
                }
            }
        }
        let binding = lookup(&norm).map_err(|error| refuse(error.to_string()))?;
        let no_metadata = args.hosted_id.is_none() && args.hydration_generation.is_none();
        let incumbent = self.get(&norm);
        let allow_guarded_update = if let Some(binding) = &binding {
            if no_metadata
                && binding.allows_route(&norm, incumbent)
                && incumbent.is_some_and(|entry| {
                    entry.route.session_identity() == args.route.session_identity()
                })
            {
                // An ambient observation of the exact thread has no new registration proof.
                return Ok(None);
            }
            if !(args.hosted_session_verified
                && binding.allows_registration(
                    &args.route,
                    args.hosted_id.as_deref(),
                    args.hydration_generation.as_deref(),
                ))
            {
                return Err(refuse(format!(
                    "refused route registration for `{norm}`: hosted Codex launch does not match the current native binding"
                )));
            }
            // Hub can disambiguate conflicting registrations for the same generation
            // once it publishes the exact native thread.
            binding.native_thread.is_some() && !binding.allows_route(&norm, incumbent)
        } else {
            !matches!(args.route, VendorRoute::Codex { .. }) || (args.replace && no_metadata)
        };
        self.register_route_checked_inner(args, allow_guarded_update)
    }

    pub fn register_route_checked(
        &mut self,
        args: RegisterRouteCheckArgs,
    ) -> Result<Option<RouteRegistrationDiagnostic>, RegisterRouteRefusal> {
        self.register_route_checked_inner(args, false)
    }

    fn register_route_checked_inner(
        &mut self,
        args: RegisterRouteCheckArgs,
        allow_guarded_update: bool,
    ) -> Result<Option<RouteRegistrationDiagnostic>, RegisterRouteRefusal> {
        let Some(norm) = normalize_persona(&args.persona) else {
            return Err(RegisterRouteRefusal {
                message: format!("invalid persona name `{}`", args.persona),
                diagnostic: None,
            });
        };
        if self.is_protocol_blocked(&norm) || self.is_route_protocol_blocked(&args.route) {
            return Err(RegisterRouteRefusal {
                message: format!("route for `{norm}` has an unsupported session protocol"),
                diagnostic: None,
            });
        }
        if matches!(args.route, VendorRoute::HubManaged { .. })
            || self
                .get(&norm)
                .is_some_and(|entry| matches!(entry.route, VendorRoute::HubManaged { .. }))
        {
            return Err(RegisterRouteRefusal {
                message: format!("route for `{norm}` is controlled by the Hub"),
                diagnostic: None,
            });
        }
        if !args.explicit {
            self.upsert(&norm, args.route, args.at);
            return Ok(None);
        }
        let new_hosted_id = args
            .hosted_id
            .as_deref()
            .and_then(|raw| parse_hosted_identity(raw).ok())
            .map(|(v, p)| format!("{v}:{p}"));
        let new_generation = sanitize_generation_token(args.hydration_generation.as_deref());

        let verified_hosted_codex = args.hosted_session_verified
            && new_hosted_id
                .as_deref()
                .is_some_and(|id| id.strip_prefix("codex:") == Some(norm.as_str()))
            && new_generation.is_some();
        let verified_generation = new_generation.as_deref().filter(|_| verified_hosted_codex);
        let guarded_update = self.entries.get(&norm).is_some_and(|incumbent| {
            incumbent.rejects_codex_hosted_update(&args.route, verified_generation)
        });
        if guarded_update && !allow_guarded_update {
            return Err(RegisterRouteRefusal {
                message: format!(
                    "refused route registration for `{norm}`: hosted Codex launch is bound to a different native thread"
                ),
                diagnostic: None,
            });
        }

        let mut clear_existing_meta = false;
        let mut recorded_diag: Option<RouteRegistrationDiagnostic> = None;

        if let Some(incumbent) = self.entries.get(&norm)
            && incumbent.explicit
        {
            let inc_hosted_id = incumbent
                .hosted_id
                .as_deref()
                .and_then(|raw| parse_hosted_identity(raw).ok())
                .map(|(v, p)| format!("{v}:{p}"));
            let inc_generation =
                sanitize_generation_token(incumbent.hydration_generation.as_deref());
            let conflict_reason = incumbent_conflict_reason(
                incumbent,
                args.route.canonical_vendor(),
                args.route.session_identity(),
                args.route.route_pid(),
                new_hosted_id.as_deref(),
                new_generation.as_deref(),
            );

            if let Some(reason) = conflict_reason {
                clear_existing_meta = true;
                let inc_dead = args.incumbent_dead_override.unwrap_or_else(|| {
                    explicit_route_entry_is_dead(incumbent, Some(&norm), args.allow_host_probes)
                });
                if !inc_dead {
                    let inc_vendor = incumbent.route.canonical_vendor().to_string();
                    let inc_adapter = RouteAdapter::from_route(&incumbent.route);
                    let chal_adapter = RouteAdapter::from_route(&args.route);
                    let outcome = if args.hosted_session_verified || args.replace {
                        RegistrationDiagnosticOutcome::Replaced
                    } else {
                        RegistrationDiagnosticOutcome::Refused
                    };
                    let diag = RouteRegistrationDiagnostic {
                        at: args.at.clone(),
                        last_seen_at: None,
                        count: 1,
                        persona: norm.clone(),
                        outcome,
                        reason,
                        incumbent_adapter: Some(inc_adapter),
                        challenger_adapter: chal_adapter,
                        incumbent_hosted_id: inc_hosted_id,
                        challenger_hosted_id: new_hosted_id.clone(),
                        incumbent_generation: inc_generation,
                        challenger_generation: new_generation.clone(),
                        replace: args.replace,
                        unverified_process: args.unverified_process,
                    }
                    .sanitized();
                    self.push_registration_diagnostic(diag.clone());
                    if outcome == RegistrationDiagnosticOutcome::Refused {
                        return Err(RegisterRouteRefusal {
                            message: format!(
                                "refused route registration for `{norm}` ({reason:?}): live explicit `{inc_vendor}` route is owned by incumbent session; pass --replace to override"
                            ),
                            diagnostic: Some(Box::new(diag)),
                        });
                    }
                    recorded_diag = Some(diag);
                }
            }
        }

        let bind_hosted = !matches!(args.route, VendorRoute::Codex { .. }) || verified_hosted_codex;
        if guarded_update {
            // The workspace authorized changing the exact launch. Do not inherit
            // the former hosted registration.
            self.entries.remove(&norm);
        }
        let explicit_external_thread =
            if args.hosted_id.is_none() && args.hydration_generation.is_none() {
                args.route
                    .codex_binding()
                    .map(|binding| Arc::<str>::from(binding.raw_thread_id()))
            } else {
                None
            };
        self.upsert_inner_with_meta(
            &norm,
            args.route,
            args.at,
            None,
            true,
            new_hosted_id,
            new_generation,
            clear_existing_meta,
            bind_hosted,
        );
        if let Some(thread_id) = explicit_external_thread
            && self
                .entries
                .get(&norm)
                .and_then(RouteEntry::external_codex_thread_id)
                == Some(thread_id.as_ref())
        {
            self.external_codex_registrations.insert(norm, thread_id);
        } else {
            self.external_codex_registrations.remove(&norm);
        }
        Ok(recorded_diag)
    }

    /// Serialize file-backed route read/modify/write operations.
    pub fn lock_registration_file(path: &Path) -> std::io::Result<fs::File> {
        Self::lock_registration_file_until(path, Instant::now() + Duration::from_secs(2))
    }

    pub fn lock_registration_file_until(
        path: &Path,
        deadline: Instant,
    ) -> std::io::Result<fs::File> {
        if let Some(parent) = path.parent().filter(|dir| !dir.as_os_str().is_empty()) {
            fl_store::private::create_private_dir_all(parent)?;
        }
        let mut name = path.as_os_str().to_owned();
        name.push(".registration.lock");
        let guard = fl_store::private::open_private_lock(Path::new(&name))?;
        loop {
            if Instant::now() >= deadline {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "route table writer is busy; retry",
                ));
            }
            match guard.try_lock() {
                Ok(()) if Instant::now() < deadline => return Ok(guard),
                Ok(()) => {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "route table writer is busy; retry",
                    ));
                }
                Err(fs::TryLockError::WouldBlock) => std::thread::sleep(
                    Duration::from_millis(25)
                        .min(deadline.saturating_duration_since(Instant::now())),
                ),
                Err(fs::TryLockError::Error(error)) => return Err(error),
            }
        }
    }

    /// Apply just the durable changes made between two snapshots. Preserve
    /// all unrelated routes and the receiver's local discovery state.
    pub(crate) fn apply_persisted_delta(
        &mut self,
        before: &Self,
        after: &Self,
        lookup: impl Fn(&str) -> Result<Option<HostedCodexAssistantBinding>, StoreError>,
    ) {
        let owned = |key: &str| !matches!(lookup(key), Ok(None));
        let takes_session = |incumbent: &RouteEntry, challenger: &RouteEntry| {
            incumbent.persona != challenger.persona
                && incumbent.registered_codex_generation().is_some()
                && incumbent.route.session_identity() == challenger.route.session_identity()
                && owned(&incumbent.persona)
        };
        for key in before.entries.keys() {
            if !after.entries.contains_key(key)
                && !self.entries.get(key).is_some_and(|incumbent| {
                    after
                        .entries
                        .values()
                        .any(|entry| takes_session(incumbent, entry))
                })
            {
                self.unregister_route(key);
            }
        }
        for (key, entry) in &after.entries {
            if self.is_protocol_blocked(key)
                || self.is_route_protocol_blocked(&entry.route)
                || before.entries.get(key) == Some(entry)
                || (entry.route.session_identity().is_some()
                    && self
                        .entries
                        .values()
                        .any(|incumbent| takes_session(incumbent, entry)))
            {
                continue;
            }
            let mut entry = entry.clone();
            if let Some(existing) = self.entries.get(key) {
                if existing.rejects_codex_hosted_update(
                    &entry.route,
                    entry
                        .registered_hosted_launch(key)
                        .map(|(_, generation)| generation),
                ) && !lookup(key).is_ok_and(|binding| match binding {
                    Some(binding) => {
                        binding.native_thread.is_some() && binding.allows_route(key, Some(&entry))
                    }
                    None => {
                        entry.explicit
                            && (!matches!(entry.route, VendorRoute::Codex { .. })
                                || (entry.hosted_id.is_none()
                                    && entry.hydration_generation.is_none()))
                    }
                }) {
                    continue;
                }
                if matches!(entry.route, VendorRoute::Codex { .. })
                    && entry.route.session_identity() == existing.route.session_identity()
                {
                    entry.explicit |= existing.explicit;
                    entry.inherit_hosted_metadata(existing);
                }
            }
            // A changed disk row cannot establish continuity for this process's registration.
            // Another process could have passively replaced the route and returned to this UUID.
            self.external_codex_registrations.remove(key);
            self.entries.insert(key.clone(), entry);
        }
        self.retain_current_external_codex_registrations();
        if before.registration_diagnostics != after.registration_diagnostics {
            self.registration_diagnostics
                .clone_from(&after.registration_diagnostics);
        }
    }

    /// Stage a private, synced route snapshot on the target filesystem without replacing
    /// the target file yet. Call [`StagedRouteSave::commit`] to atomically publish it;
    /// dropping the returned handle cleans up the temporary file.
    pub fn stage_save(&self, custom_path: Option<&Path>) -> std::io::Result<StagedRouteSave> {
        #[cfg(test)]
        refuse_default_route_path(custom_path, "stage_save");
        let target = resolve_routes_path(
            custom_path,
            std::env::var_os("FL_WIRE_ROUTES").as_deref(),
            None,
        );
        StagedRouteSave::new(target, &self.serialized()?)
    }

    pub fn save(&self, custom_path: Option<&Path>) -> std::io::Result<()> {
        #[cfg(test)]
        refuse_default_route_path(custom_path, "save");
        let target = resolve_routes_path(
            custom_path,
            std::env::var_os("FL_WIRE_ROUTES").as_deref(),
            None,
        );
        StagedRouteSave::new(target, &self.serialized()?)?.commit()
    }

    fn serialized(&self) -> io::Result<Vec<u8>> {
        if self.has_protocol_blocks() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "cannot save a route snapshot with unsupported protocols",
            ));
        }
        serde_json::to_vec_pretty(self).map_err(io::Error::other)
    }

    /// With both writer locks held and no primary, replace only the effective table.
    pub fn publish_external_rebind_fallback(
        &self,
        path: &Path,
    ) -> io::Result<ExternalRebindOutcome> {
        self.prepare_external_rebind_fallback(path)?.publish()
    }

    /// With both writer locks held and no primary, stage the replacement for the effective table.
    pub fn prepare_external_rebind_fallback<'a>(
        &self,
        path: &'a Path,
    ) -> io::Result<ExternalRebindFallbackPublication<'a>> {
        let fallback = PreparedRouteSave::new(path, &self.serialized()?)?;
        let directory = fs::File::open(path.parent().unwrap_or_else(|| Path::new(".")))?;
        Ok(ExternalRebindFallbackPublication {
            fallback,
            directory,
        })
    }

    /// With a primary incumbent, stage both images and exact fallback rollback bytes.
    pub fn prepare_external_rebind<'a>(
        &self,
        primary: &'a Path,
        fallback: Option<(&'a Path, &Self)>,
    ) -> io::Result<ExternalRebindPublication<'a>> {
        let primary = PreparedRouteSave::new(primary, &self.serialized()?)?;
        let fallback = fallback
            .map(|(path, table)| {
                let rollback = match fs::read(path) {
                    Ok(bytes) => Some(PreparedRouteSave::new(path, &bytes)?),
                    Err(error) if error.kind() == io::ErrorKind::NotFound => None,
                    Err(error) => return Err(error),
                };
                Ok((
                    PreparedRouteSave::new(path, &table.serialized()?)?,
                    rollback,
                ))
            })
            .transpose()?;
        Ok(ExternalRebindPublication { primary, fallback })
    }

    pub fn upsert(&mut self, persona: &str, route: VendorRoute, at: At) {
        let identity_at = (at.unix_millis() > 0).then(|| at.clone());
        self.upsert_inner(persona, route, at, identity_at, false);
    }

    /// Register a route selected by the caller rather than discovered by a passive scan.
    pub fn upsert_explicit(&mut self, persona: &str, route: VendorRoute, at: At) {
        self.upsert_inner_with_meta(persona, route, at, None, true, None, None, false, false);
    }

    /// Record an Owner-authorized rebind after native proof and revalidation of
    /// the incumbent and conflicting claims under the route writer locks.
    pub fn upsert_external_rebind(
        &mut self,
        persona: &str,
        predecessor: uuid::Uuid,
        successor: uuid::Uuid,
        cwd: PathBuf,
        at: At,
    ) {
        let successor = successor.to_string();
        let route = VendorRoute::codex(successor.clone(), Some(cwd));
        self.upsert_explicit(persona, route, at);
        if let Some(entry) = normalize_persona(persona).and_then(|key| self.entries.get_mut(&key))
            && entry.external_codex_thread_id() == Some(successor.as_str())
        {
            entry.external_rebind_from = Some(predecessor);
        }
    }

    /// Check the owning route before a factory call. An existing Hub endpoint must
    /// belong to the exact persisted conversation, and either be the caller's already-bound
    /// endpoint or have no live listener.
    pub fn check_hub_managed_attach(
        &self,
        persona: &str,
        hosted_id: &str,
        native_session_id: Option<&str>,
        local_socket_path: &Path,
    ) -> io::Result<()> {
        if self.is_protocol_blocked(persona)
            || native_session_id.is_some_and(|native| {
                parse_hosted_identity(hosted_id).is_ok_and(|(vendor, _)| {
                    self.is_native_session_protocol_blocked(&vendor, native)
                })
            })
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Hub attach conflicts with an unsupported session protocol",
            ));
        }
        let Some(incumbent) = self.get(persona).filter(|entry| entry.explicit) else {
            return Ok(());
        };
        if let VendorRoute::HubManaged {
            hosted_id: current_hosted_id,
            native_session_id: current_native_id,
            hub_socket_path,
            ..
        } = &incumbent.route
            && current_hosted_id == hosted_id
            && native_session_id == Some(current_native_id)
            && (hub_socket_path == local_socket_path
                || crate::hub_managed::endpoint_is_vacant(hub_socket_path)?)
        {
            return Ok(());
        }
        Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "Hub attach conflicts with an incumbent registration",
        ))
    }

    /// Install an exact Hub route while holding the route-file writer lock. Only the
    /// owning lifecycle may install or advance Hub-managed bindings.
    pub fn install_hub_managed_route(
        &mut self,
        persona: &str,
        route: VendorRoute,
        at: At,
    ) -> io::Result<()> {
        let Some(persona) = normalize_persona(persona) else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid Hub route persona",
            ));
        };
        let VendorRoute::HubManaged {
            hosted_id,
            native_session_id,
            hub_socket_path,
            generation,
            ..
        } = &route
        else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "expected Hub-managed route",
            ));
        };
        if !route.hub_managed_matches_persona(&persona) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid Hub route binding",
            ));
        }
        if self.is_protocol_blocked(&persona) || self.is_route_protocol_blocked(&route) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Hub route conflicts with an unsupported session protocol",
            ));
        }
        if let Some(incumbent) = self.entries.get(&persona) {
            if incumbent.route == route {
                return Ok(());
            }
            if let VendorRoute::HubManaged {
                generation: current_generation,
                ..
            } = &incumbent.route
                && current_generation > generation
            {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    "Hub route generation regressed",
                ));
            }
            self.check_hub_managed_attach(
                &persona,
                hosted_id,
                Some(native_session_id),
                hub_socket_path,
            )?;
        }
        self.insert_route_entry(
            persona.clone(),
            RouteEntry {
                persona,
                route,
                updated_at: at,
                identity_at: None,
                explicit: true,
                hosted_id: None,
                hydration_generation: None,
                registered_hosted_native_id: None,
                external_rebind_from: None,
                pid_start_time: None,
            },
        );
        Ok(())
    }

    /// Remove only the exact Hub binding selected by the owning lifecycle.
    pub fn remove_hub_managed_route(&mut self, persona: &str, expected: &VendorRoute) -> bool {
        if expected.is_hub_managed()
            && self
                .get(persona)
                .is_some_and(|entry| &entry.route == expected)
        {
            self.unregister_route(persona);
            true
        } else {
            false
        }
    }

    pub fn upsert_explicit_with_meta(
        &mut self,
        persona: &str,
        route: VendorRoute,
        at: At,
        hosted_id: Option<String>,
        hydration_generation: Option<String>,
        clear_existing_meta: bool,
    ) {
        self.upsert_inner_with_meta(
            persona,
            route,
            at,
            None,
            true,
            hosted_id,
            hydration_generation,
            clear_existing_meta,
            true,
        );
    }

    fn upsert_passive(&mut self, persona: &str, route: VendorRoute, at: At) {
        let identity_at = (at.unix_millis() > 0).then(|| at.clone());
        self.upsert_inner(persona, route, at, identity_at, false);
    }

    fn upsert_passive_without_identity(&mut self, persona: &str, route: VendorRoute, at: At) {
        self.upsert_inner(persona, route, at, None, false);
    }

    fn upsert_inner(
        &mut self,
        persona: &str,
        route: VendorRoute,
        at: At,
        identity_at: Option<At>,
        requested_explicit: bool,
    ) {
        self.upsert_inner_with_meta(
            persona,
            route,
            at,
            identity_at,
            requested_explicit,
            None,
            None,
            false,
            false,
        );
    }

    #[allow(clippy::too_many_arguments)]
    fn upsert_inner_with_meta(
        &mut self,
        persona: &str,
        mut route: VendorRoute,
        at: At,
        identity_at: Option<At>,
        requested_explicit: bool,
        hosted_id: Option<String>,
        hydration_generation: Option<String>,
        clear_existing_meta: bool,
        bind_hosted: bool,
    ) {
        if route.is_hub_managed() {
            return;
        }
        if let Some(norm) = normalize_persona(persona) {
            if self.is_protocol_blocked(&norm) || self.is_route_protocol_blocked(&route) {
                return;
            }
            if !requested_explicit
                && route.session_identity().is_some_and(|identity| {
                    self.entries.iter().any(|(name, entry)| {
                        name != &norm
                            && entry.explicit
                            && (entry.route.session_identity() == Some(identity)
                                || entry.pins_session(&route))
                    })
                })
            {
                return;
            }
            let explicit = if let Some(existing) = self.entries.get(&norm) {
                if matches!(existing.route, VendorRoute::HubManaged { .. }) {
                    return;
                }
                if !requested_explicit
                    && existing.explicit
                    && (existing.is_external_rebind()
                        || std::mem::discriminant(&existing.route)
                            != std::mem::discriminant(&route))
                {
                    return;
                }
                requested_explicit || existing.explicit
            } else {
                requested_explicit
            };
            let normalized_hosted_id = hosted_id
                .as_deref()
                .and_then(|raw| parse_hosted_identity(raw).ok())
                .map(|(v, p)| format!("{v}:{p}"));
            let normalized_generation = sanitize_generation_token(hydration_generation.as_deref());
            let registered_hosted_native_id = if requested_explicit
                && bind_hosted
                && normalized_hosted_id.is_some()
                && normalized_generation.is_some()
            {
                route.session_identity().map(|(_, id)| id.to_owned())
            } else {
                None
            };
            let mut preserved_pid_start = None;
            if let Some(existing) = self.entries.get(&norm) {
                if existing.rejects_codex_hosted_update(
                    &route,
                    normalized_generation.as_deref().filter(|_| {
                        registered_hosted_native_id.is_some()
                            && normalized_hosted_id
                                .as_deref()
                                .is_some_and(|id| id.strip_prefix("codex:") == Some(norm.as_str()))
                    }),
                ) {
                    return;
                }
                preserve_muse_tmux_fields(&mut route, &existing.route);
                if route.route_pid().is_some() && route.route_pid() == existing.route.route_pid() {
                    preserved_pid_start = existing.pid_start_time;
                }
            }
            if let Some((target_kind, target_id)) = route
                .session_identity()
                .map(|(kind, id)| (kind, id.to_string()))
            {
                let target_sid = (target_kind, target_id.as_str());
                self.entries.retain(|k, existing| {
                    if existing.route.session_identity() == Some(target_sid) {
                        preserve_muse_tmux_fields(&mut route, &existing.route);
                        if k != &norm {
                            self.external_codex_registrations.remove(k);
                        }
                        k == &norm
                    } else {
                        true
                    }
                });
            }
            let identity_at = if explicit {
                None
            } else {
                identity_at.filter(|stamp| stamp.unix_millis() > 0)
            };
            let pid_start_time = route
                .route_pid()
                .and_then(proc_start_time_ticks)
                .or(preserved_pid_start);
            let mut entry = RouteEntry {
                persona: norm.clone(),
                route,
                updated_at: at,
                identity_at,
                explicit,
                hosted_id: normalized_hosted_id.filter(|_| explicit),
                hydration_generation: normalized_generation.filter(|_| explicit),
                registered_hosted_native_id,
                external_rebind_from: None,
                pid_start_time,
            };
            if !clear_existing_meta
                && explicit
                && let Some(existing) = self.entries.get(&norm)
                && existing.explicit
                && std::mem::discriminant(&existing.route) == std::mem::discriminant(&entry.route)
            {
                entry.inherit_hosted_metadata(existing);
            }
            if entry.external_codex_thread_id().is_some()
                && let Some(existing) = self.entries.get(&norm)
                && entry.route == existing.route
            {
                entry.external_rebind_from = existing.external_rebind_from;
            }
            self.insert_route_entry(norm, entry);
        }
    }

    pub(crate) fn has_registered_external_codex_thread(&self, entry: &RouteEntry) -> bool {
        self.external_codex_registrations
            .get(&entry.persona)
            .is_some_and(|thread_id| entry.external_codex_thread_id() == Some(thread_id.as_ref()))
    }

    fn insert_route_entry(&mut self, key: String, entry: RouteEntry) {
        if self.is_protocol_blocked(&key) || self.is_route_protocol_blocked(&entry.route) {
            return;
        }
        if self.external_codex_registrations.contains_key(&key)
            && (entry.external_codex_thread_id().is_none()
                || self
                    .entries
                    .get(&key)
                    .and_then(RouteEntry::external_codex_thread_id)
                    != entry.external_codex_thread_id())
        {
            self.external_codex_registrations.remove(&key);
        }
        self.entries.insert(key, entry);
    }

    fn retain_current_external_codex_registrations(&mut self) {
        self.external_codex_registrations.retain(|key, thread_id| {
            self.entries
                .get(key)
                .and_then(RouteEntry::external_codex_thread_id)
                == Some(thread_id.as_ref())
        });
    }

    fn merge_external_codex_registration_revocations(&mut self, base: &Self, working: &Self) {
        // A scan can remove the registration and then passively rediscover the same UUID.
        // Carry that loss back to the live table without revoking a concurrent registration.
        self.external_codex_registrations.retain(|key, current| {
            let previously_present = base
                .external_codex_registrations
                .get(key)
                .is_some_and(|prior| Arc::ptr_eq(prior, current));
            !previously_present
                || working
                    .external_codex_registrations
                    .get(key)
                    .is_some_and(|survived| Arc::ptr_eq(survived, current))
        });
    }

    pub(crate) fn unregister_route(&mut self, persona: &str) {
        self.external_codex_registrations.remove(persona);
        self.entries.remove(persona);
    }

    /// Record a file-discovered route at its own mtime.
    ///
    /// Passive sessions compete by [`RouteEntry::identity_evidence_at`]: newer known evidence
    /// wins, incumbent wins ties, and known evidence outranks unknown (`None`). `updated_ms == 0`
    /// stays unknown (`identity_at: None`) for passive routes and is never promoted to scan time.
    /// Explicit non-Antigravity incumbents retain `updated_at` ordering (`updated_ms == 0`
    /// falling back to `now`), while explicit Antigravity routes are never replaced passively.
    fn upsert_discovered(&mut self, persona: &str, route: VendorRoute, updated_ms: u64, now: &At) {
        let Some(norm) = normalize_persona(persona) else {
            return;
        };
        if let Some(incumbent) = self.entries.get(&norm)
            && incumbent.explicit
        {
            if incumbent.is_external_rebind()
                || matches!(incumbent.route, VendorRoute::Agy { .. })
                || std::mem::discriminant(&incumbent.route) != std::mem::discriminant(&route)
            {
                return;
            }
            let file_at = if updated_ms > 0 {
                At::from_unix_millis(updated_ms)
            } else {
                now.clone()
            };
            if incumbent.updated_at.unix_millis() > file_at.unix_millis() {
                return;
            }
            if let Some(target_sid) = route.session_identity() {
                let beaten_by_other = self.entries.iter().any(|(name, existing)| {
                    name != &norm
                        && existing.route.session_identity() == Some(target_sid)
                        && (existing.explicit
                            || existing.updated_at.unix_millis() > file_at.unix_millis())
                });
                if beaten_by_other {
                    return;
                }
            }
            self.upsert_inner(&norm, route, file_at, None, false);
            return;
        }
        let cand_identity = (updated_ms > 0).then(|| At::from_unix_millis(updated_ms));
        let cand_updated = cand_identity
            .clone()
            .unwrap_or_else(|| At::from_unix_millis(0));
        let target_sid = route.session_identity();
        if let Some(target_sid) = target_sid
            && self.entries.iter().any(|(name, existing)| {
                name != &norm
                    && existing.route.session_identity() == Some(target_sid)
                    && (existing.explicit
                        || cand_identity.as_ref() <= existing.identity_evidence_at())
            })
        {
            return;
        }
        if let Some(existing) = self.entries.get(&norm) {
            if target_sid.is_some() && existing.route.session_identity() == target_sid {
                if cand_identity.as_ref() < existing.identity_evidence_at() {
                    return;
                }
                let updated_at = existing.updated_at.clone().max(cand_updated);
                let identity_at = cand_identity.or_else(|| existing.identity_at.clone());
                self.upsert_inner(&norm, route, updated_at, identity_at, false);
                return;
            }
            if cand_identity.as_ref() <= existing.identity_evidence_at() {
                return;
            }
        }
        self.upsert_inner(&norm, route, cand_updated, cand_identity, false);
    }

    /// A persisted binding for this persona is reserved by an unsupported protocol.
    pub fn is_protocol_blocked(&self, persona: &str) -> bool {
        normalize_persona(persona)
            .is_some_and(|persona| self.blocked_protocols.personas.contains(&persona))
    }

    /// Match a quarantined persona or hosted selector across all vendors.
    pub(crate) fn is_protocol_blocked_persona_selector(&self, selector: &str) -> bool {
        self.is_protocol_blocked(selector)
            || parse_hosted_identity(selector)
                .is_ok_and(|(_, persona)| self.is_protocol_blocked(&persona))
    }

    /// Match a quarantined persona, hosted selector, or opaque native session ID.
    pub fn is_protocol_blocked_selector(&self, selector: &str) -> bool {
        self.is_protocol_blocked_persona_selector(selector)
            || self
                .blocked_protocols
                .native_ids
                .contains_key(selector.trim())
    }

    /// Check a native identity with its vendor known.
    pub fn is_native_session_protocol_blocked(&self, vendor: &str, native_id: &str) -> bool {
        self.blocked_protocols
            .blocks_native_session(canonical_vendor_id(vendor), native_id)
    }

    /// A different persona can name the same quarantined conversation.
    pub fn is_route_protocol_blocked(&self, route: &VendorRoute) -> bool {
        self.blocked_protocols.blocks_route(route)
    }

    /// Whether a checked read-only projection contains any protocol reservations.
    pub fn has_protocol_blocks(&self) -> bool {
        !self.blocked_protocols.is_empty()
    }

    pub(crate) fn with_protocol_blocks(mut self, mut blocked: BlockedRouteProtocols) -> Self {
        // Remember aliases in this snapshot for callers who only have a selector.
        // Do not extend these reservations from stale cached or discovered aliases.
        for (key, entry) in &self.entries {
            if blocked.blocks_route(&entry.route)
                && let Some(persona) = normalize_persona(key)
            {
                blocked.personas.insert(persona);
            }
        }
        self.blocked_protocols = blocked;
        self.remove_protocol_blocked_routes();
        self
    }

    pub(crate) fn refresh_protocol_blocks(&mut self, authoritative: &Self) {
        self.blocked_protocols
            .clone_from(&authoritative.blocked_protocols);
        self.remove_protocol_blocked_routes();
    }

    fn remove_protocol_blocked_routes(&mut self) {
        let blocked = &self.blocked_protocols;
        self.entries.retain(|key, entry| {
            normalize_persona(key).is_none_or(|key| !blocked.personas.contains(&key))
                && !blocked.blocks_route(&entry.route)
        });
        self.retain_current_external_codex_registrations();
    }

    pub fn get(&self, persona: &str) -> Option<&RouteEntry> {
        let norm = normalize_persona(persona)?;
        if self.blocked_protocols.personas.contains(&norm) {
            return None;
        }
        self.entries
            .get(&norm)
            .filter(|entry| !self.is_route_protocol_blocked(&entry.route))
    }

    /// `true` when `other` holds the same personas with the same routes, ignoring `updated_at`
    /// and `identity_at` (discovery restamps every live Claude route and refreshes active
    /// transcript mtimes in memory on each scan).
    pub fn same_routes(&self, other: &Self) -> bool {
        self.entries.len() == other.entries.len()
            && self
                .entries
                .iter()
                .all(|(k, e)| other.entries.get(k).is_some_and(|o| o.route == e.route))
    }

    /// Keep the pre-scan route and registration evidence for reserved personas.
    pub fn preserve_reserved_routes(
        &mut self,
        base: &Self,
        permitted: impl Fn(&str, &VendorRoute) -> bool,
    ) {
        let reserved: Vec<_> = self
            .entries
            .keys()
            .chain(base.entries.keys())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .filter(|key| {
                let before = base.entries.get(*key);
                let after = self.entries.get(*key);
                !before.is_none_or(|entry| permitted(key, &entry.route))
                    || (before.map(|entry| &entry.route) != after.map(|entry| &entry.route)
                        && !after.is_none_or(|entry| permitted(key, &entry.route)))
            })
            .cloned()
            .collect();
        for key in reserved {
            self.unregister_route(&key);
            self.passive_agy_revalidation.remove(&key);
            if let Some(entry) = base.entries.get(&key) {
                self.insert_route_entry(key.clone(), entry.clone());
            }
            if let Some(registration) = base.external_codex_registrations.get(&key) {
                self.external_codex_registrations
                    .insert(key.clone(), registration.clone());
            }
            if let Some(revalidation) = base.passive_agy_revalidation.get(&key) {
                self.passive_agy_revalidation
                    .insert(key, revalidation.clone());
            }
        }
    }

    pub(crate) fn discover_routes_for_dispatch(
        &mut self,
        home_override: Option<&Path>,
        at: At,
        reservation: Option<&crate::hub_managed::NativeRouteReservation<'_>>,
    ) {
        let base = reservation.map(|_| self.clone());
        self.discover_routes(home_override, at);
        if let Some((base, check)) = base.as_ref().zip(reservation) {
            self.preserve_reserved_routes(base, |persona, route| {
                matches!(check(persona, route), Ok(false))
            });
        }
    }

    /// Rescan the host's session files and report whether the route held for `persona` changed
    /// (appeared, vanished, or differs). A push that failed uses it to learn that the session was
    /// replaced since the last scan.
    pub fn refresh_persona(&mut self, persona: &str, home_override: Option<&Path>, at: At) -> bool {
        let before = self.get(persona).map(|e| e.route.clone());
        self.discover_routes(home_override, at);
        self.get(persona).map(|e| e.route.clone()) != before
    }

    /// `true` when no discovery has run yet, or the last one was more than `interval` ago.
    pub fn discovery_due(&self, interval: Duration) -> bool {
        self.last_discovery
            .is_none_or(|last| last.elapsed() > interval)
    }

    /// Test seam: pretend the last discovery ran at `at`.
    #[cfg(test)]
    pub(crate) fn set_last_discovery(&mut self, at: Option<Instant>) {
        self.last_discovery = at;
    }

    /// Passively discover Claude, Antigravity, Codex, Meta Muse, and xAI Grok routes from vendor session files.
    pub fn discover_routes(&mut self, home_override: Option<&Path>, at: At) {
        self.last_discovery = Some(Instant::now());
        #[cfg(test)]
        {
            DISCOVERIES.with(|n| n.set(n.get() + 1));
            // A unit test never scans the real home.
            if home_override.is_none() {
                return;
            }
        }
        if home_override.is_none()
            && std::env::var("FL_WIRE_DISABLE_HOST_DISCOVERY").as_deref() == Ok("1")
        {
            return;
        }
        let home = home_override
            .map(Path::to_path_buf)
            .or_else(|| std::env::var_os("HOME").map(PathBuf::from));
        let Some(home) = home else {
            return;
        };
        let host_discovery_enabled =
            std::env::var("FL_WIRE_DISABLE_HOST_DISCOVERY").as_deref() != Ok("1");
        let check_proc = home_override.is_none() && host_discovery_enabled;
        self.drop_decommissioned_routes(home_override);
        let pre_existing: BTreeSet<String> = self
            .entries
            .keys()
            .map(|k| k.to_ascii_lowercase())
            .collect();
        let agy_candidates = self.revalidate_passive_agy_entries(&home);
        self.discover_claude_routes(&home, check_proc, &at);
        // Antigravity checks the conversation's own lock inside this home
        // before recovering process evidence, including for an explicit home.
        self.discover_agy_routes_with_candidates(
            &home,
            host_discovery_enabled,
            &at,
            agy_candidates,
        );
        self.discover_codex_routes(&home, &at);
        self.discover_muse_routes(&home, home_override.is_some(), &at);
        self.discover_grok_routes(&home, check_proc, &at);
        self.discover_scanner_routes(&home, &at);
        // Last, so a placeholder route for a live window cannot shadow a route a transcript
        // scan above found for the same persona. Muse keeps a persona that has both a Muse
        // window and a Grok window and no transcript route; Grok fills only what is left.
        self.discover_muse_windows(&home, home_override.is_some(), &at);
        if muse_tmux_discovery_enabled(&home, home_override.is_some()) {
            if let Some(windows) = list_tmux_windows() {
                self.attach_grok_tmux_placeholders(&windows, &at);
            }
            if crate::dispatcher::host_discovery_allowed() {
                self.discover_host_cli_sessions(&at);
            }
        }
        self.drop_decommissioned_and_retired_routes(home_override, &pre_existing);
    }

    /// Drop routes whose native session id was decommissioned.
    /// A webhook, an empty session id, and a persona-derived id are kept. A later
    /// route for the same persona with a different native id stays.
    fn drop_decommissioned_routes(&mut self, home_override: Option<&Path>) {
        let banned = load_decommissioned_session_ids(home_override);
        if banned.is_empty() {
            return;
        }
        self.entries
            .retain(|_persona, entry| !route_is_decommissioned(&entry.route, &banned));
        self.retain_current_external_codex_registrations();
    }

    /// Drop routes whose native session id was decommissioned, plus any passive route
    /// newly discovered during this scan for a retired persona that had no route before
    /// the scan.
    fn drop_decommissioned_and_retired_routes(
        &mut self,
        home_override: Option<&Path>,
        pre_existing: &BTreeSet<String>,
    ) {
        self.drop_decommissioned_routes(home_override);
        let retired = load_retired_personas(home_override);
        if retired.is_empty() {
            return;
        }
        self.entries.retain(|persona, entry| {
            entry.explicit
                || pre_existing.contains(&persona.to_ascii_lowercase())
                || !retired.contains(&persona.to_ascii_lowercase())
        });
    }

    /// Merge the routes of every scanner registered with
    /// [`register_wire_scanner`](crate::scanner::register_wire_scanner), after the built-in scans.
    ///
    /// A scanner writes a route only for a name the table does not hold, or to replace the very
    /// route that same scanner last produced for the name (see
    /// [`scanner_may_write`](crate::scanner::scanner_may_write)). It never replaces a route an
    /// agent registered, a built-in scan found or another scanner produced, and an earlier
    /// scanner's route wins over a later scanner's for the same name. A route already in the
    /// table that is newer than this pass is kept, as for the built-in scans. A scanner that
    /// panics is skipped for this pass.
    fn discover_scanner_routes(&mut self, home: &Path, at: &At) {
        let mut claimed: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
        for (vendor_id, scanner) in crate::scanner::registered_scanners() {
            let found =
                std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| scanner.discover(home)));
            let Ok(found) = found else {
                eprintln!("fl-wire: route scanner `{vendor_id}` panicked; skipped for this pass");
                continue;
            };
            for (agent, route) in found {
                let Some(name) = normalize_persona(&agent) else {
                    continue;
                };
                if !crate::scanner::scanner_route_is_valid(&route) || claimed.contains(&name) {
                    continue;
                }
                let existing = self.entries.get(&name).map(|e| e.route.clone());
                if !crate::scanner::scanner_may_write(&vendor_id, &name, existing.as_ref()) {
                    continue;
                }
                claimed.insert(name.clone());
                if existing.as_ref() == Some(&route) {
                    continue;
                }
                if self
                    .entries
                    .get(&name)
                    .is_some_and(|existing| existing.updated_at > *at)
                {
                    continue;
                }
                self.upsert_passive_without_identity(&name, route.clone(), at.clone());
                if self.entries.get(&name).is_some_and(|e| e.route == route) {
                    crate::scanner::record_produced(&vendor_id, &name, &route);
                }
            }
        }
    }

    fn discover_claude_routes(&mut self, home: &Path, check_proc: bool, at: &At) {
        if check_proc {
            self.entries.retain(|_, entry| {
                entry.explicit
                    || match &entry.route {
                        VendorRoute::Claude { pid, .. } if *pid > 0 => {
                            Path::new(&format!("/proc/{pid}")).exists()
                        }
                        _ => true,
                    }
            });
        }
        let sessions_dir = claude_route::sessions_root(home);
        let Ok(read_dir) = fs::read_dir(&sessions_dir) else {
            return;
        };
        for entry in read_dir.flatten() {
            let path = entry.path();
            let Some(pid) = claude_route::session_record_pid(&path) else {
                continue;
            };
            if check_proc && !Path::new(&format!("/proc/{pid}")).exists() {
                continue;
            }
            let Some(record) = claude_route::read_session_record(&path) else {
                continue;
            };
            if claude_route::session_name_is_derived(&record)
                && let Some(derived_key) =
                    claude_route::session_name(&record).and_then(normalize_persona)
                && self.entries.get(&derived_key).is_some_and(|entry| {
                    !entry.explicit && matches!(entry.route, VendorRoute::Claude { .. })
                })
            {
                self.entries.remove(&derived_key);
            }
            let known = |persona: &str| self.entries.contains_key(persona);
            let Some(persona) =
                resolve_claude_session_persona(home, &record, Some(&self.entries), &known)
            else {
                continue;
            };
            let Some(sock_str) = claude_route::messaging_socket_path(&record) else {
                continue;
            };
            let socket_path = PathBuf::from(sock_str);
            let session_id = claude_route::session_id(&record).unwrap_or("").to_string();
            let key_path = resolve_claude_key_path(&sessions_dir, pid, &socket_path);
            self.upsert_passive(
                &persona,
                VendorRoute::Claude {
                    pid,
                    session_id,
                    socket_path,
                    key_path,
                },
                at.clone(),
            );
        }
    }

    fn revalidate_passive_agy_entries(&mut self, home: &Path) -> Vec<(u64, String, String)> {
        // Revalidate passive identity claims before endpoint repair or any early return.
        // A cached conversation ID is not evidence by itself: its bounded transcript head
        // must still identify that persona, with a known nonzero source timestamp.
        let mut candidates: Vec<(u64, String, String)> = Vec::new();
        let mut rejected_sources = BTreeMap::new();
        let mut absent_reason = "source missing";
        match antigravity_route::passive_brain_candidates(home) {
            Ok(entries) => {
                for entry in entries {
                    let Ok(candidate) = entry else {
                        absent_reason = "conversation directory unreadable";
                        continue;
                    };
                    match passive_agy_source(&candidate.transcript_path) {
                        Ok((file_ms, persona)) => {
                            candidates.push((file_ms, candidate.conversation_id, persona))
                        }
                        Err(reason) => {
                            rejected_sources.insert(candidate.conversation_id, reason);
                        }
                    }
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => absent_reason = "source directory unreadable",
        }
        let validated: BTreeMap<&str, (u64, &str)> = candidates
            .iter()
            .map(|(file_ms, conversation_id, persona)| {
                (conversation_id.as_str(), (*file_ms, persona.as_str()))
            })
            .collect();
        let validation_at = Instant::now();
        // A later bounded scan can validate a previously rejected conversation again. Do not
        // let old in-memory rejection evidence suppress that now-valid identity.
        for (persona, result) in &mut self.passive_agy_revalidation {
            result.validated_identity_at = match &result.entry.route {
                VendorRoute::Agy {
                    conversation_id, ..
                } => validated
                    .get(conversation_id.as_str())
                    .filter(|&&(_, p)| p == persona.as_str())
                    .map(|&(file_ms, _)| At::from_unix_millis(file_ms)),
                _ => None,
            };
            result.observed_at = validation_at;
        }
        self.entries.retain(|persona, entry| {
            let keep = if entry.explicit {
                true
            } else {
                match &entry.route {
                    VendorRoute::Agy {
                        conversation_id, ..
                    } => {
                        if let Some(&(file_ms, valid_persona)) =
                            validated.get(conversation_id.as_str())
                            && valid_persona == persona.as_str()
                        {
                            let file_at = At::from_unix_millis(file_ms);
                            if entry.identity_at.as_ref() != Some(&file_at) {
                                self.passive_agy_revalidation.insert(
                                    persona.clone(),
                                    PassiveAgyRevalidation {
                                        entry: entry.clone(),
                                        validated_identity_at: Some(file_at.clone()),
                                        observed_at: validation_at,
                                    },
                                );
                                entry.identity_at = Some(file_at);
                            }
                            true
                        } else {
                            false
                        }
                    }
                    _ => true,
                }
            };
            if !keep {
                if let VendorRoute::Agy { conversation_id, .. } = &entry.route {
                    let reason = if validated.contains_key(conversation_id.as_str()) {
                        "persona mismatch"
                    } else {
                        rejected_sources.get(conversation_id).copied().unwrap_or(absent_reason)
                    };
                    // JSON escaping keeps untrusted IDs on one line. Never format the route:
                    // it contains endpoint and credential material unrelated to rejection.
                    let diagnostic = format!("fl-wire: rejected passive Antigravity claim {}", serde_json::json!({
                        "persona": persona, "conversation_id": conversation_id, "reason": reason,
                    }));
                    eprintln!("{diagnostic}");
                    #[cfg(test)]
                    tests::AGY_REJECTION_DIAGNOSTICS.with(|lines| lines.borrow_mut().push(diagnostic));
                }
                self.passive_agy_revalidation.insert(
                    persona.clone(),
                    PassiveAgyRevalidation {
                        entry: entry.clone(),
                        validated_identity_at: None,
                        observed_at: validation_at,
                    },
                );
            }
            keep
        });
        candidates
    }

    #[cfg(test)]
    fn discover_agy_routes(&mut self, home: &Path, check_proc: bool, at: &At) {
        let candidates = self.revalidate_passive_agy_entries(home);
        self.discover_agy_routes_with_candidates(home, check_proc, at, candidates);
    }

    fn discover_agy_routes_with_candidates(
        &mut self,
        home: &Path,
        check_proc: bool,
        at: &At,
        mut candidates: Vec<(u64, String, String)>,
    ) {
        let fallback_exe = resolve_agy_exe(None, None, Some(home));
        for entry in self.entries.values_mut() {
            if let VendorRoute::Agy {
                conversation_id,
                ls_pid,
                ls_address,
                csrf_token,
                agentapi_exe,
            } = &mut entry.route
            {
                let before = (*ls_pid, ls_address.clone(), csrf_token.clone());
                let replaced_exe = agentapi_exe
                    .as_ref()
                    .is_some_and(|path| !agy_exe_is_usable(path));
                if check_proc && is_native_session_id(conversation_id) {
                    let pair = antigravity_route::control::checked_endpoint(
                        ls_address.as_deref(),
                        csrf_token.as_deref(),
                        "discover",
                    )
                    .ok();
                    if let Some(owner) = pair
                        .and_then(|(port, _)| agy_control::live_owner(home, conversation_id, port))
                    {
                        *ls_pid = Some(owner);
                        entry.pid_start_time = proc_start_time_ticks(owner);
                    } else {
                        // An unavailable observation does not invalidate a complete saved pair.
                        // Native writes still require fresh owner evidence.
                        if pair.is_none() {
                            *ls_pid = None;
                            *ls_address = None;
                            *csrf_token = None;
                            entry.pid_start_time = None;
                        }
                        #[cfg(target_os = "linux")]
                        if let Some((owner, addr, token, exe)) = agy_control::recover_endpoint(
                            home,
                            conversation_id,
                            |pid, owner, start| {
                                pid_is_nearest_vendor_ancestor(pid, owner, Some(start))
                            },
                        ) {
                            *ls_pid = Some(owner);
                            *ls_address = Some(addr);
                            *csrf_token = Some(token);
                            entry.pid_start_time = proc_start_time_ticks(owner);
                            if agentapi_exe
                                .as_ref()
                                .is_none_or(|path| !agy_exe_is_usable(path))
                            {
                                *agentapi_exe = exe;
                            }
                        }
                    }
                }
                if agentapi_exe
                    .as_ref()
                    .is_none_or(|path| !agy_exe_is_usable(path))
                {
                    *agentapi_exe = Some(fallback_exe.clone());
                }
                if is_native_session_id(conversation_id)
                    && (before != (*ls_pid, ls_address.clone(), csrf_token.clone()) || replaced_exe)
                {
                    restamp_if_newer(&mut entry.updated_at, at);
                }
            }
        }

        // Reuse the validated transcript claims, newest mtime first. Unknown timestamps
        // were excluded above so neither new claims nor placeholder upgrades use scan time.
        candidates.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
        for (file_ms, conv_id, persona) in candidates {
            if self.is_protocol_blocked(&persona)
                || self.is_native_session_protocol_blocked(antigravity_route::VENDOR_ID, &conv_id)
            {
                continue;
            }
            if !self.entries.values().any(|existing| {
                matches!(
                    &existing.route,
                    VendorRoute::Agy {
                        conversation_id: existing_id,
                        ..
                    } if existing_id == &conv_id
                )
            }) {
                let placeholder = match self.entries.get(&persona) {
                    Some(entry) => match &entry.route {
                        VendorRoute::Agy {
                            conversation_id,
                            agentapi_exe,
                            ..
                        } if !is_native_session_id(conversation_id) => {
                            let placeholder_ms = if entry.explicit {
                                entry.updated_at.unix_millis()
                            } else {
                                entry
                                    .identity_evidence_at()
                                    .map_or(entry.updated_at.unix_millis(), At::unix_millis)
                            };
                            if file_ms < placeholder_ms {
                                continue;
                            }
                            Some((
                                agentapi_exe.clone(),
                                entry.updated_at.clone(),
                                entry.explicit,
                            ))
                        }
                        _ if entry.explicit => continue,
                        _ => None,
                    },
                    None => None,
                };
                #[cfg(target_os = "linux")]
                let owned = check_proc
                    .then(|| {
                        agy_control::recover_endpoint(home, &conv_id, |pid, owner, start| {
                            pid_is_nearest_vendor_ancestor(pid, owner, Some(start))
                        })
                    })
                    .flatten();
                #[cfg(not(target_os = "linux"))]
                let owned: Option<(u32, String, String, Option<PathBuf>)> = None;
                let (pid, address, token, exe) = owned
                    .map(|(pid, address, token, exe)| (Some(pid), Some(address), Some(token), exe))
                    .unwrap_or_default();
                let preferred_exe = placeholder.as_ref().and_then(|(exe, _, _)| exe.clone());
                let route = VendorRoute::Agy {
                    conversation_id: conv_id,
                    ls_pid: pid,
                    ls_address: address,
                    csrf_token: token,
                    agentapi_exe: preferred_exe.or(exe).or_else(|| Some(fallback_exe.clone())),
                };
                if let Some((_, mut upgraded_at, explicit_placeholder)) = placeholder {
                    let file_at = At::from_unix_millis(file_ms);
                    restamp_if_newer(&mut upgraded_at, &file_at);
                    self.upsert_inner(
                        &persona,
                        route,
                        upgraded_at,
                        Some(file_at),
                        explicit_placeholder,
                    );
                } else {
                    self.upsert_discovered(&persona, route, file_ms, at);
                }
            }
        }
    }

    fn discover_codex_routes(&mut self, home: &Path, at: &At) {
        let rollout_files = codex_rollout_files(home);
        // Index `updated_at` and the index file mtime move when the index is rewritten.
        // The rollout file mtime is the session age the later pass also uses.
        let mut rollout_mtime_by_thread: BTreeMap<String, u64> = BTreeMap::new();
        for path in &rollout_files {
            let (thread_id, _) = extract_codex_rollout_meta(path);
            if thread_id.is_empty() {
                continue;
            }
            let file_ms = mtime_ms(path);
            if file_ms == 0 {
                continue;
            }
            rollout_mtime_by_thread
                .entry(thread_id)
                .and_modify(|prev| {
                    if file_ms > *prev {
                        *prev = file_ms;
                    }
                })
                .or_insert(file_ms);
        }

        if let Some(index) = codex_route::read_session_index(home) {
            let index_ms = mtime_ms(index.path());
            for record in index.records() {
                let Some(persona) = normalize_persona(&record.persona) else {
                    continue;
                };
                if matches!(
                    persona.as_str(),
                    "exit"
                        | "quit"
                        | "help"
                        | "clear"
                        | "status"
                        | "compact"
                        | "unknown"
                        | "default"
                ) {
                    continue;
                }
                let line_updated_ms = record
                    .updated_at
                    .as_deref()
                    .and_then(parse_flexible_at)
                    .map(|stamp| stamp.unix_millis())
                    .filter(|ms| *ms > 0);
                // Prefer the matching rollout mtime. Fall back to the line's `updated_at`,
                // then the index mtime.
                let updated_ms = rollout_mtime_by_thread
                    .get(&record.thread_id)
                    .copied()
                    .filter(|ms| *ms > 0)
                    .or(line_updated_ms)
                    .unwrap_or(index_ms);
                self.upsert_discovered(
                    &persona,
                    VendorRoute::codex(record.thread_id, record.cwd),
                    updated_ms,
                    at,
                );
            }
        }
        let mut candidates: Vec<(u64, String, String, Option<PathBuf>)> = Vec::new();
        for path in rollout_files {
            let Some(persona) = scan_transcript_for_persona(&path, 120) else {
                continue;
            };
            let (thread_id, cwd) = extract_codex_rollout_meta(&path);
            if thread_id.is_empty() {
                continue;
            }
            let updated_ms = fs::metadata(&path)
                .and_then(|m| m.modified())
                .ok()
                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                .map(|d| d.as_millis() as u64)
                .unwrap_or(0);
            candidates.push((updated_ms, persona, thread_id, cwd));
        }
        candidates.sort_by_key(|c| c.0);
        for (updated_ms, persona, thread_id, cwd) in candidates {
            self.upsert_discovered(&persona, VendorRoute::codex(thread_id, cwd), updated_ms, at);
        }
    }

    fn discover_muse_routes(&mut self, home: &Path, has_home_override: bool, at: &At) {
        let dirs = muse_session_roots(home, !has_home_override);
        self.discover_muse_routes_in(&dirs, None, at);
    }

    /// Ties Muse routes to the live tmux windows (see
    /// [`attach_muse_tmux_windows`](Self::attach_muse_tmux_windows)). Does nothing when tmux
    /// discovery is off or tmux's answer cannot be trusted.
    fn discover_muse_windows(&mut self, home: &Path, has_home_override: bool, at: &At) {
        if !muse_tmux_discovery_enabled(home, has_home_override) {
            return;
        }
        if let Some(windows) = list_tmux_windows() {
            self.attach_muse_tmux_windows(&windows, at);
        }
    }

    /// Muse routes from the transcripts under each of `sessions_dirs`, then (when `windows` is
    /// `Some`: the live tmux `session:window` pairs) the tmux targets of those routes.
    fn discover_muse_routes_in(
        &mut self,
        sessions_dirs: &[PathBuf],
        windows: Option<&[TmuxWindow]>,
        at: &At,
    ) {
        for sessions_dir in sessions_dirs {
            for transcript in muse_transcripts(sessions_dir) {
                let path = &transcript.path;
                let Some(persona) = scan_muse_transcript_for_persona(path, 50) else {
                    continue;
                };
                let (session_id, cwd) = match &transcript.dir_session_id {
                    // The session directory's name is the id; a row's own `id` is not.
                    Some(id) => (id.clone(), read_muse_transcript_route_metadata(path, id).1),
                    None => read_muse_transcript_route_metadata(path, &transcript.stem),
                };
                let (existing_target, existing_pane) = match self.entries.get(&persona) {
                    Some(RouteEntry {
                        route:
                            VendorRoute::Muse {
                                tmux_target,
                                tmux_pane,
                                ..
                            },
                        ..
                    }) => (tmux_target.clone(), tmux_pane.clone()),
                    _ => (None, None),
                };
                // A transcript replaces the placeholder route a live tmux window made before
                // the session had one, whatever the two timestamps say.
                let explicit_placeholder = self.entries.get(&persona).is_some_and(|entry| {
                    entry.explicit && matches!(&entry.route, VendorRoute::Muse { session_id, .. } if session_id.is_empty())
                });
                if !explicit_placeholder
                    && matches!(
                        self.entries.get(&persona),
                        Some(RouteEntry {
                            route: VendorRoute::Muse { session_id, .. },
                            ..
                        }) if session_id.is_empty()
                    )
                {
                    self.entries.remove(&persona);
                }
                let route = VendorRoute::Muse {
                    session_id,
                    cwd,
                    tmux_target: existing_target,
                    tmux_pane: existing_pane,
                };
                if explicit_placeholder {
                    let updated = mtime_ms(path);
                    let file_at = if updated > 0 {
                        At::from_unix_millis(updated)
                    } else {
                        at.clone()
                    };
                    self.upsert_passive(&persona, route, file_at);
                } else {
                    self.upsert_discovered(&persona, route, mtime_ms(path), at);
                }
            }
        }
        if let Some(windows) = windows {
            self.attach_muse_tmux_windows(windows, at);
        }
    }

    /// Tie Muse routes to the live tmux windows a Muse agent runs in. Two forms are recognised:
    /// `muse:<persona>` (a window of the shared `muse` session, the form `muse-sessions` and the
    /// lifecycle use) and `<Session>:muse` (a session named by the capitalised persona). When a
    /// persona has both, `muse:<persona>` is preferred. A window of the shared session whose name
    /// is not a valid persona (a window literally named `muse` included) is skipped, as is a
    /// `<Session>:muse` whose session is not.
    ///
    /// - A route's tmux target is kept exactly when that window is live (any listed
    ///   `session:window`); otherwise it is replaced by the persona's live window, or cleared
    ///   when there is none. So `muse:<persona>` is a legitimate stored target, and a stale one
    ///   goes when its window does. The caller passes a window list only when tmux answered, so
    ///   a tmux failure never reaches here and leaves every target alone.
    /// - A live window whose persona has no route at all gets a placeholder Muse route with an
    ///   empty session id and no cwd, so a prompt can reach Muse before its first transcript
    ///   exists. The route is only a tmux address: it never matches a session id, and a
    ///   delivery on it fails unless a terminal target is live.
    /// - A placeholder with no live window is dropped.
    fn attach_muse_tmux_windows(&mut self, windows: &[TmuxWindow], at: &At) {
        let mut shared: BTreeMap<String, String> = BTreeMap::new();
        let mut per_persona: BTreeMap<String, String> = BTreeMap::new();
        let mut live_targets: BTreeSet<String> = BTreeSet::new();
        for (session, window) in windows {
            live_targets.insert(format!("{session}:{window}"));
            let (name, found) = match muse_route::tmux_persona_candidate(session, window) {
                Some(muse_route::TmuxPersonaCandidate::Shared(name)) => (name, &mut shared),
                Some(muse_route::TmuxPersonaCandidate::PerPersona(name)) => {
                    (name, &mut per_persona)
                }
                None => continue,
            };
            let Some(persona) =
                normalize_claude_session_name(name).filter(|p| p != muse_route::VENDOR_ID)
            else {
                continue;
            };
            found
                .entry(persona)
                .or_insert_with(|| format!("{session}:{window}"));
        }
        let mut live: BTreeMap<String, String> = per_persona;
        live.extend(shared);
        let mut gone = Vec::new();
        for (persona, entry) in &mut self.entries {
            let VendorRoute::Muse {
                session_id,
                tmux_target,
                ..
            } = &mut entry.route
            else {
                continue;
            };
            if tmux_target
                .as_deref()
                .is_some_and(|t| live_targets.contains(t))
            {
                continue;
            }
            match live.get(persona) {
                Some(target) => *tmux_target = Some(target.clone()),
                None if session_id.is_empty() && !entry.explicit => gone.push(persona.clone()),
                None => *tmux_target = None,
            }
        }
        for persona in gone {
            self.entries.remove(&persona);
        }
        for (persona, target) in live {
            if !self.entries.contains_key(&persona) {
                self.upsert_passive_without_identity(
                    &persona,
                    VendorRoute::Muse {
                        session_id: String::new(),
                        cwd: None,
                        tmux_target: Some(target),
                        tmux_pane: None,
                    },
                    at.clone(),
                );
            }
        }
    }

    fn discover_grok_routes(&mut self, home: &Path, check_proc: bool, at: &At) {
        let sessions_dir = grok_route::default_sessions_root(home);

        let mut active_sessions: BTreeMap<String, GrokActiveSession> = BTreeMap::new();
        if let Some(records) = grok_route::read_active_sessions(home) {
            for record in records {
                let Some(sid) = record.session_id() else {
                    continue;
                };
                let pid = record.pid();
                if check_proc && pid > 0 && !Path::new(&format!("/proc/{pid}")).exists() {
                    continue;
                }
                let cwd = record.cwd().map(Path::to_path_buf);
                let (env_persona, tmux_pane) = if check_proc && pid > 0 {
                    read_grok_proc_env(pid)
                } else {
                    (None, None)
                };
                active_sessions.insert(
                    sid.to_string(),
                    GrokActiveSession {
                        cwd,
                        env_persona,
                        tmux_pane,
                    },
                );
            }
        }

        let mut nested_dirs: Vec<PathBuf> = Vec::new();
        for candidate in grok_route::route_candidates(&sessions_dir) {
            let (path, stem) = match candidate {
                grok_route::RouteCandidate::FlatTranscript { path, stem } => (path, stem),
                grok_route::RouteCandidate::SessionDirectory(dir) => {
                    nested_dirs.push(dir);
                    continue;
                }
            };
            if transcript_is_grok_build_subagent(&path) || grok_route::flat_file_is_headless(&path)
            {
                continue;
            }
            let Some(persona) = scan_transcript_for_persona(&path, 50) else {
                continue;
            };
            let head = read_head_lines(&path, LEGACY_ROUTE_METADATA_HEAD_LINES);
            let (session_id, cwd) =
                grok_route::transcript_route_metadata(head.as_deref().unwrap_or_default(), &stem);
            let (existing_target, existing_pane) = match self.entries.get(&persona) {
                Some(RouteEntry {
                    route:
                        VendorRoute::Grok {
                            tmux_target,
                            tmux_pane,
                            ..
                        },
                    ..
                }) => (tmux_target.clone(), tmux_pane.clone()),
                _ => (None, None),
            };
            self.upsert_discovered(
                &persona,
                VendorRoute::Grok {
                    session_id,
                    cwd,
                    tmux_target: existing_target,
                    tmux_pane: existing_pane,
                },
                mtime_ms(&path),
                at,
            );
        }

        let mut candidates: Vec<GrokCandidate> = Vec::new();

        for dir in nested_dirs {
            let Some(dir_sid) = grok_route::route_directory_id(&dir) else {
                continue;
            };
            let chat_path = grok_route::session_history_path(&dir);
            let summary_path = grok_route::session_summary_path(&dir);
            if chat_path.is_file() && transcript_is_grok_build_subagent(&chat_path) {
                continue;
            }
            // A `grok -p` one-shot is a command, never an agent session.
            if grok_summary_is_headless(&summary_path) {
                continue;
            }
            let (summary_sid, summary_cwd, summary_updated_ms, summary_persona) =
                read_grok_summary_metadata(&summary_path);
            let session_id = summary_sid.unwrap_or_else(|| dir_sid.to_string());
            let active_meta = active_sessions.get(&session_id);
            let is_active = active_meta.is_some();
            let cwd = active_meta.and_then(|m| m.cwd.clone()).or(summary_cwd);
            let tmux_pane = active_meta.and_then(|m| m.tmux_pane.clone());
            // Active sessions upsert at wall-clock `at`. Inactive ones must not use
            // summary.json `updated_at` / `last_active_at` / `created_at`: a rewrite of
            // that file is not the chat transcript's age.
            let updated_ms = if is_active {
                summary_updated_ms.unwrap_or_else(|| mtime_ms(&chat_path))
            } else if chat_path.is_file() {
                mtime_ms(&chat_path)
            } else {
                mtime_ms(&summary_path)
            };

            let persona = active_meta
                .and_then(|m| m.env_persona.clone())
                .or_else(|| {
                    chat_path
                        .is_file()
                        .then(|| scan_transcript_for_persona(&chat_path, 120))
                        .flatten()
                })
                .or(summary_persona)
                .or_else(|| {
                    self.entries.values().find_map(|e| match &e.route {
                        VendorRoute::Grok {
                            session_id: existing_sid,
                            ..
                        } if existing_sid == &session_id => Some(e.persona.clone()),
                        _ => None,
                    })
                });
            let Some(persona) = persona else {
                continue;
            };
            candidates.push(GrokCandidate {
                is_active,
                updated_ms,
                persona,
                session_id,
                cwd,
                tmux_pane,
            });
        }

        // Sort ascending by `(is_active, updated_ms)` so active and newer sessions overwrite older ones.
        candidates.sort_by(|a, b| {
            a.is_active
                .cmp(&b.is_active)
                .then_with(|| a.updated_ms.cmp(&b.updated_ms))
        });
        for cand in candidates {
            let (existing_target, existing_pane) = match self.entries.get(&cand.persona) {
                Some(RouteEntry {
                    route:
                        VendorRoute::Grok {
                            tmux_target,
                            tmux_pane,
                            ..
                        },
                    ..
                }) => (tmux_target.clone(), tmux_pane.clone()),
                _ => (None, None),
            };
            let route = VendorRoute::Grok {
                session_id: cand.session_id,
                cwd: cand.cwd,
                tmux_target: existing_target,
                tmux_pane: cand.tmux_pane.or(existing_pane),
            };
            if cand.is_active {
                self.upsert_passive(&cand.persona, route, at.clone());
            } else {
                self.upsert_discovered(&cand.persona, route, cand.updated_ms, at);
            }
        }

        if check_proc {
            for (persona, entry) in &mut self.entries {
                if let VendorRoute::Grok { tmux_target, .. } = &mut entry.route
                    && tmux_target.is_none()
                {
                    *tmux_target = Some(grok_route::default_tmux_target(persona));
                }
            }
        }
    }

    fn attach_grok_tmux_placeholders(&mut self, windows: &[TmuxWindow], at: &At) {
        for (session, window) in windows {
            let Some(persona) = grok_route::tmux_persona_candidate(session, window)
                .and_then(normalize_claude_session_name)
            else {
                continue;
            };
            if persona == grok_route::VENDOR_ID || self.entries.contains_key(&persona) {
                continue;
            }
            self.upsert_passive_without_identity(
                &persona,
                VendorRoute::Grok {
                    session_id: String::new(),
                    cwd: None,
                    tmux_target: Some(format!("{session}:{window}")),
                    tmux_pane: None,
                },
                at.clone(),
            );
        }
    }

    fn discover_host_cli_sessions(&mut self, at: &At) {
        let Ok(endpoint) = crate::runtime_context::host_endpoint() else {
            return;
        };
        let Ok(mut client) = fl_host_proto::BlockingHostClient::connect(&endpoint) else {
            return;
        };
        let Ok(sessions) = client.list_sessions() else {
            return;
        };
        for s in sessions {
            let fl_host_proto::ChildState::Running(rec) = &s.state else {
                continue;
            };
            let target = crate::vendor_adapter::host_session_id_to_unit(&s.stream.session);
            let pane = s.stream.session.as_str().to_string();
            let Some((session, window)) = target.split_once(':') else {
                continue;
            };
            let (persona, vendor) = if session.eq_ignore_ascii_case("muse") {
                (
                    normalize_persona(window).filter(|p| p != "muse"),
                    muse_route::VENDOR_ID.to_string(),
                )
            } else {
                (
                    normalize_claude_session_name(session),
                    window.trim().to_ascii_lowercase(),
                )
            };
            let Some(persona) = persona else {
                continue;
            };
            if vendor.is_empty() {
                continue;
            }
            if let Some(existing) = self.entries.get_mut(&persona) {
                match (&mut existing.route, vendor.as_str()) {
                    (
                        VendorRoute::Muse {
                            tmux_target,
                            tmux_pane,
                            ..
                        },
                        muse_route::VENDOR_ID,
                    )
                    | (
                        VendorRoute::Grok {
                            tmux_target,
                            tmux_pane,
                            ..
                        },
                        grok_route::VENDOR_ID,
                    ) => {
                        if tmux_target.is_none() {
                            *tmux_target = Some(target);
                        }
                        if tmux_pane.is_none() {
                            *tmux_pane = Some(pane);
                        }
                    }
                    (
                        VendorRoute::Agy {
                            conversation_id,
                            ls_pid,
                            ..
                        },
                        antigravity_route::VENDOR_ID | antigravity_route::LEGACY_ROUTE_ID,
                    ) if !is_native_session_id(conversation_id) && ls_pid.is_none() => {
                        *ls_pid = Some(rec.pid);
                    }
                    _ => {}
                }
                continue;
            }
            let route = match vendor.as_str() {
                muse_route::VENDOR_ID => VendorRoute::Muse {
                    session_id: String::new(),
                    cwd: None,
                    tmux_target: Some(target),
                    tmux_pane: Some(pane),
                },
                grok_route::VENDOR_ID => VendorRoute::Grok {
                    session_id: String::new(),
                    cwd: None,
                    tmux_target: Some(target),
                    tmux_pane: Some(pane),
                },
                antigravity_route::VENDOR_ID | antigravity_route::LEGACY_ROUTE_ID => {
                    VendorRoute::Agy {
                        conversation_id: pane,
                        ls_pid: Some(rec.pid),
                        ls_address: None,
                        csrf_token: None,
                        agentapi_exe: None,
                    }
                }
                claude_route::VENDOR_ID => VendorRoute::Claude {
                    pid: rec.pid,
                    session_id: pane,
                    socket_path: PathBuf::new(),
                    key_path: None,
                },
                codex_route::VENDOR_ID => VendorRoute::codex(pane, None),
                _ => VendorRoute::HostCli {
                    vendor,
                    session_id: pane.clone(),
                    cwd: None,
                    tmux_target: Some(target),
                    tmux_pane: Some(pane),
                },
            };
            self.upsert_passive_without_identity(&persona, route, at.clone());
        }
    }
}

/// `true` when `route` names a decommissioned native session id.
/// Webhook routes are not vendor sessions. An empty id and a persona-derived id
/// (`vendor:persona`, `grok-ada`, `claude-ada-1234`) match nothing.
fn route_is_decommissioned(route: &VendorRoute, banned: &BTreeSet<String>) -> bool {
    matches!(
        route.session_identity(),
        Some((_, id)) if is_native_session_id(id) && banned.contains(id)
    )
}

struct GrokActiveSession {
    cwd: Option<PathBuf>,
    env_persona: Option<String>,
    tmux_pane: Option<String>,
}

struct GrokCandidate {
    is_active: bool,
    updated_ms: u64,
    persona: String,
    session_id: String,
    cwd: Option<PathBuf>,
    tmux_pane: Option<String>,
}

fn read_grok_proc_env(pid: u32) -> (Option<String>, Option<String>) {
    let Ok(bytes) = fs::read(format!("/proc/{pid}/environ")) else {
        return (None, None);
    };
    let mut env_persona = None;
    let mut tmux_pane = None;
    for entry in bytes.split(|&b| b == 0) {
        let Ok(kv) = std::str::from_utf8(entry) else {
            continue;
        };
        if let Some(val) = kv
            .strip_prefix("AGENT_PERSONA=")
            .or_else(|| kv.strip_prefix("AGENT_NAME="))
        {
            if let Some(norm) = normalize_persona(val) {
                env_persona = Some(norm);
            }
        } else if let Some(pane) = kv.strip_prefix("TMUX_PANE=") {
            let trimmed = pane.trim();
            if !trimmed.is_empty() {
                tmux_pane = Some(trimmed.to_string());
            }
        }
    }
    (env_persona, tmux_pane)
}

/// True when the Grok `summary.json` at `summary_path` says the session is headless
/// (`grok -p`). A missing or unreadable file is not headless: the summary may not exist yet at
/// `session_start`.
pub fn grok_summary_is_headless(summary_path: &Path) -> bool {
    grok_route::summary_is_headless(summary_path)
}

/// True when the Grok session `session_id` is headless. The summary is looked up next to
/// `transcript_path` when given, then under `~/.grok/sessions/<id>/` and
/// `~/.grok/sessions/*/<id>/`.
pub fn grok_session_is_headless(
    home: &Path,
    session_id: &str,
    transcript_path: Option<&Path>,
) -> bool {
    let sessions_dir = grok_route::default_sessions_root(home);
    grok_route::session_is_headless(&sessions_dir, session_id, transcript_path)
}

fn read_grok_summary_metadata(
    summary_path: &Path,
) -> (Option<String>, Option<PathBuf>, Option<u64>, Option<String>) {
    let Some(val) = grok_route::read_session_summary(summary_path) else {
        return (None, None, None, None);
    };
    let metadata = grok_route::summary_metadata(&val);
    let updated_ms = metadata
        .updated_at
        .and_then(parse_flexible_at)
        .map(|a| a.unix_millis());
    let persona =
        grok_route::summary_persona_candidates(&val).find_map(normalize_claude_session_name);
    (
        metadata.session_id.map(ToOwned::to_owned),
        metadata.cwd.map(PathBuf::from),
        updated_ms,
        persona,
    )
}

fn extract_codex_rollout_meta(path: &Path) -> (String, Option<PathBuf>) {
    let head = read_head_lines(path, codex_route::ROLLOUT_METADATA_MAX_LINES);
    codex_route::rollout_route_metadata(path, head.as_deref().unwrap_or_default())
}

/// A live tmux window: `(session name, window name)`.
type TmuxWindow = (String, String);

/// `true` when Muse discovery may ask tmux which windows are live: host discovery is on, and the
/// scan covers the host (no home override). A scan of the home override `home` asks only when a
/// test opts in with `FL_WIRE_TMUX_DISCOVERY=<home>` (so other homes scanned meanwhile are not
/// affected) and names a fake tmux in `FL_WIRE_TMUX_BIN`; it never reaches the real one.
fn muse_tmux_discovery_enabled(home: &Path, has_home_override: bool) -> bool {
    if std::env::var("FL_WIRE_DISABLE_HOST_DISCOVERY").as_deref() == Ok("1") {
        return false;
    }
    !has_home_override
        || (std::env::var_os("FL_WIRE_TMUX_DISCOVERY").is_some_and(|h| Path::new(&h) == home)
            && (std::env::var_os("FL_WIRE_TMUX_BIN").is_some()
                || std::env::var_os("FL_HOST_SOCK").is_some()))
}

/// How long [`list_tmux_windows`] waits for tmux.
const TMUX_LIST_TIMEOUT: Duration = Duration::from_secs(3);

/// Every live tmux window (`tmux list-windows -a`), or `None` when tmux's answer is not
/// trustworthy: it cannot be started, exits non-zero (no server running included) or takes more
/// than a few seconds. A caller must then leave what it knows about windows untouched; an empty
/// list means tmux answered that there are no windows. Uses the tmux binary the dispatcher uses.
fn list_tmux_windows() -> Option<Vec<TmuxWindow>> {
    list_tmux_windows_within(TMUX_LIST_TIMEOUT)
}

fn list_tmux_windows_within(timeout: Duration) -> Option<Vec<TmuxWindow>> {
    if crate::dispatcher::host_discovery_allowed()
        && let Ok(endpoint) = crate::runtime_context::host_endpoint()
        && let Ok(mut client) = fl_host_proto::BlockingHostClient::connect(&endpoint)
        && let Ok(sessions) = client.list_sessions()
    {
        let lines: String = sessions
            .iter()
            .filter(|s| matches!(s.state, fl_host_proto::ChildState::Running(_)))
            .map(|s| crate::vendor_adapter::host_session_id_to_unit(&s.stream.session))
            .collect::<Vec<_>>()
            .join("\n");
        let windows = parse_tmux_windows(&lines);
        return Some(windows);
    }
    if std::env::var_os("FL_WIRE_TMUX_BIN").is_some() {
        return run_tmux_list_windows(timeout);
    }
    None
}

fn run_tmux_list_windows(timeout: Duration) -> Option<Vec<TmuxWindow>> {
    use std::io::Read;
    use std::process::Stdio;

    let Ok(mut command) = crate::runtime_context::tmux_command(&crate::dispatcher::tmux_bin())
    else {
        return None;
    };
    let mut child = command
        .args(["list-windows", "-a", "-F", "#{session_name}:#{window_name}"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    // Drain stdout on its own thread, so a full pipe cannot hold tmux until the timeout.
    let mut stdout = child.stdout.take()?;
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut bytes = Vec::new();
        let _ = stdout.read_to_end(&mut bytes);
        let _ = tx.send(bytes);
    });
    let deadline = Instant::now() + timeout;
    loop {
        match child.try_wait() {
            Ok(Some(status)) if status.success() => break,
            Ok(Some(_)) => return None,
            Ok(None) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(5)),
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return None;
            }
        }
    }
    let bytes = rx
        .recv_timeout(deadline.saturating_duration_since(Instant::now()))
        .ok()?;
    Some(parse_tmux_windows(&String::from_utf8_lossy(&bytes)))
}

/// `session:window` lines; tmux session names hold no `:`, so the first one splits the line.
fn parse_tmux_windows(text: &str) -> Vec<TmuxWindow> {
    text.lines()
        .filter_map(|line| line.trim().split_once(':'))
        .filter(|(session, window)| !session.is_empty() && !window.is_empty())
        .map(|(session, window)| (session.to_string(), window.to_string()))
        .collect()
}

fn muse_session_roots(home: &Path, allow_xdg: bool) -> Vec<PathBuf> {
    let xdg = if allow_xdg {
        std::env::var_os("XDG_DATA_HOME")
    } else {
        None
    };
    muse_route::route_session_roots(home, xdg.as_deref().map(Path::new))
}

/// Locate the transcript file on disk for a Muse session by explicit `session_id` or `persona`.
///
/// When a non-empty `session_id` is supplied, only an exact session-id match is returned; it does
/// not fall back to the newest transcript for `persona`, which may belong to another session. The
/// `persona` mtime fallback is used only when `session_id` is `None` or empty.
pub(crate) fn find_muse_transcript_path(
    home: &Path,
    session_id: Option<&str>,
    persona: Option<&str>,
) -> Option<PathBuf> {
    let dirs = muse_session_roots(
        home,
        std::env::var_os("HOME").is_some_and(|h| Path::new(&h) == home),
    );
    let mut transcripts: Vec<_> = dirs.iter().flat_map(|dir| muse_transcripts(dir)).collect();
    if transcripts.is_empty() {
        return None;
    }
    if let Some(sid) = session_id.and_then(muse_route::transcript_lookup_id) {
        return muse_route::find_transcript_by_session_id(&transcripts, sid, |path, stem| {
            read_muse_transcript_route_metadata(path, stem).0
        })
        .map(Path::to_path_buf);
    }
    if let Some(norm_persona) = persona.and_then(normalize_persona) {
        transcripts.sort_by_key(|t| std::cmp::Reverse(mtime_ms(&t.path)));
        if let Some(found) = transcripts.iter().find(|t| {
            t.dir_session_id
                .as_deref()
                .and_then(normalize_persona)
                .as_deref()
                == Some(norm_persona.as_str())
                || normalize_persona(&t.stem).as_deref() == Some(norm_persona.as_str())
                || scan_muse_transcript_for_persona(&t.path, 50).as_deref()
                    == Some(norm_persona.as_str())
        }) {
            return Some(found.path.clone());
        }
    }
    None
}

/// Resolve a Muse session from the filesystem by exact `session_id` without consulting
/// `FL_HOSTED_ID` or any persona environment variable (which a child Claude session launched inside
/// a Muse terminal inherits).
///
/// Returns `Some(path)` when `session_id` matches a Muse transcript (`<id>/session.jsonl` or flat
/// `<id>.jsonl`) or an existing Muse session directory (`~/.local/share/muse/sessions/.../<id>`) on
/// disk; returns `None` otherwise. When `session.jsonl` exists inside the matched session
/// directory, its path is returned so callers can also populate `transcript_path`.
pub fn resolve_muse_session_from_fs(home: &Path, session_id: &str) -> Option<PathBuf> {
    let sid = muse_route::filesystem_lookup_id(session_id)?;
    if let Some(transcript) = find_muse_transcript_path(home, Some(sid), None) {
        return Some(transcript);
    }
    let dirs = muse_session_roots(
        home,
        std::env::var_os("HOME").is_some_and(|h| Path::new(&h) == home),
    );
    muse_route::resolve_session_directory(&dirs, sid)
}

const LEGACY_ROUTE_METADATA_HEAD_LINES: usize = 20;

fn read_muse_transcript_route_metadata(
    path: &Path,
    fallback_stem: &str,
) -> (String, Option<PathBuf>) {
    let head = read_head_lines(path, LEGACY_ROUTE_METADATA_HEAD_LINES);
    muse_route::transcript_route_metadata(head.as_deref().unwrap_or_default(), fallback_stem)
}

fn parse_flexible_at(raw: &str) -> Option<At> {
    let trimmed = raw.trim();
    if let Ok(at) = At::parse(trimmed) {
        return Some(at);
    }
    let without_tz = trimmed
        .strip_suffix('Z')
        .or_else(|| trimmed.strip_suffix('z'))
        .or_else(|| trimmed.strip_suffix("+00:00"))
        .or_else(|| trimmed.strip_suffix("-00:00"))
        .unwrap_or(trimmed);
    if without_tz.len() < 19 {
        return None;
    }
    let date_time = &without_tz[..19];
    let rest = &without_tz[19..];
    let millis_str = if rest.is_empty() {
        "000".to_string()
    } else {
        let frac = rest.strip_prefix('.')?;
        let digits: String = frac.chars().take_while(|c| c.is_ascii_digit()).collect();
        match digits.len() {
            0 => "000".to_string(),
            1 => format!("{digits}00"),
            2 => format!("{digits}0"),
            _ => digits[..3].to_string(),
        }
    };
    At::parse(&format!("{date_time}.{millis_str}Z")).ok()
}

// Checked publication upgrades a loose Agent Bus row to RouteEntry. The
// recovery reader is intentionally tolerant, so only use its projection
// after checking the identity aliases and every field in the original row.
fn checked_legacy_route_item(alias: &str, item: &Value) -> Option<(String, VendorRoute)> {
    let fields = item.as_object()?;
    let persona = match fields.get("persona") {
        Some(value) => {
            let persona = value.as_str()?;
            // Historical writers use the map key as the delivery identity.
            // A different embedded identity makes the row ambiguous even
            // when the file has no other row with that name.
            if normalize_persona(persona)?.as_str() != alias {
                return None;
            }
            persona.to_owned()
        }
        None => alias.to_owned(),
    };
    let route = parse_legacy_route_item(item)?;
    if let (Some(kind), Some(vendor)) = (fields.get("kind"), fields.get("vendor")) {
        let kind = canonical_vendor_id(kind.as_str()?);
        let vendor = canonical_vendor_id(vendor.as_str()?);
        // An older generic host row could carry both its family and concrete adapter.
        let generic_host = kind == "host_cli"
            && matches!(&route, VendorRoute::HostCli { vendor: selected, .. } if selected == vendor);
        if kind != vendor && !generic_host {
            return None;
        }
    }

    // In addition to fields consumed by the route, historical discovery
    // emitted observation hints which carry no registration authority.
    // The old inline Claude credential is also accepted for migration only.
    // Wire reads that credential from its separate native key source.
    let (text, pid_field, legacy_id_fields): (&[&str], Option<&str>, Option<[&str; 2]>) =
        match &route {
            VendorRoute::Claude { .. } => (
                claude_route::LEGACY_TEXT_FIELDS,
                Some(claude_route::LEGACY_PID_FIELD),
                None,
            ),
            VendorRoute::Agy { .. } => (
                antigravity_route::LEGACY_TEXT_FIELDS,
                Some(antigravity_route::LEGACY_PID_FIELD),
                None,
            ),
            VendorRoute::Codex { .. } => (
                codex_route::LEGACY_TEXT_FIELDS,
                Some(codex_route::LEGACY_PID_FIELD),
                Some(codex_route::LEGACY_ID_FIELDS),
            ),
            VendorRoute::Muse { .. } => (
                muse_route::LEGACY_TEXT_FIELDS,
                Some(muse_route::LEGACY_PID_FIELD),
                Some(muse_route::LEGACY_ID_FIELDS),
            ),
            VendorRoute::Grok { .. } => (
                grok_route::LEGACY_TEXT_FIELDS,
                Some(grok_route::LEGACY_PID_FIELD),
                Some(grok_route::LEGACY_ID_FIELDS),
            ),
            VendorRoute::HostCli { .. } => (
                &["session_id", "sessionId", "cwd", "tmux_target", "tmux_pane"],
                None,
                Some(["sessionId", "session_id"]),
            ),
            // Hub-managed bindings are available only as complete typed rows.
            VendorRoute::HubManaged { .. } => return None,
            VendorRoute::Webhook { .. } => (&["socket_path"], None, None),
        };
    let valid_pid = |value: &Value| {
        value.is_null() || value.as_u64().is_some_and(|pid| u32::try_from(pid).is_ok())
    };
    if !fields.iter().all(|(field, value)| match field.as_str() {
        "persona" => true,
        "kind" | "vendor" => value.is_string(),
        "updated_at" => value.as_str().is_some_and(is_legacy_route_timestamp),
        codex_route::LEGACY_THREAD_NAME_FIELD if matches!(route, VendorRoute::Codex { .. }) => {
            value.is_string()
        }
        field if Some(field) == pid_field => valid_pid(value),
        field => text.contains(&field) && (value.is_string() || value.is_null()),
    }) {
        return None;
    }

    if let Some([primary, alias]) = legacy_id_fields
        && let (Some(primary), Some(alias)) = (fields.get(primary), fields.get(alias))
        && primary != alias
    {
        return None;
    }
    Some((persona, route))
}

fn is_legacy_route_timestamp(raw: &str) -> bool {
    let raw = raw.trim();
    let utc = raw
        .strip_suffix(['Z', 'z'])
        .or_else(|| raw.strip_suffix("+00:00"))
        .or_else(|| raw.strip_suffix("-00:00"))
        .unwrap_or(raw);
    let valid_suffix = utc.get(19..).is_some_and(|rest| {
        rest.is_empty()
            || rest.strip_prefix('.').is_some_and(|fraction| {
                !fraction.is_empty() && fraction.bytes().all(|digit| digit.is_ascii_digit())
            })
    });
    valid_suffix && parse_flexible_at(raw).is_some()
}

fn parse_legacy_route_item(item: &serde_json::Value) -> Option<VendorRoute> {
    let vendor = item
        .get("vendor")
        .or_else(|| item.get("kind"))
        .and_then(|v| v.as_str())?;
    match vendor {
        claude_route::VENDOR_ID => {
            let binding = claude_route::DirectRouteBinding::from_legacy(item)?;
            Some(VendorRoute::Claude {
                pid: binding.raw_pid(),
                session_id: binding.raw_session_id().to_owned(),
                socket_path: binding.socket_path().to_path_buf(),
                key_path: binding.key_path().map(Path::to_path_buf),
            })
        }
        antigravity_route::LEGACY_ROUTE_ID | antigravity_route::VENDOR_ID => {
            let (
                conversation_id,
                antigravity_route::PersistedRoutePayload {
                    ls_pid,
                    ls_address,
                    csrf_token,
                    agentapi_exe,
                },
            ) = antigravity_route::PersistedRoutePayload::from_legacy(item)?;
            Some(VendorRoute::Agy {
                conversation_id: conversation_id.to_owned(),
                ls_pid,
                ls_address,
                csrf_token,
                agentapi_exe,
            })
        }
        codex_route::VENDOR_ID => {
            let binding = DirectRouteBinding::from_legacy(item)?;
            Some(VendorRoute::codex(
                binding.raw_thread_id().to_owned(),
                binding.cwd().map(Path::to_path_buf),
            ))
        }
        muse_route::VENDOR_ID => {
            let (
                session_id,
                muse_route::PersistedRoutePayload {
                    cwd,
                    tmux_target,
                    tmux_pane,
                },
            ) = muse_route::PersistedRoutePayload::from_legacy(item)?;
            Some(VendorRoute::Muse {
                session_id: session_id.to_owned(),
                cwd,
                tmux_target,
                tmux_pane,
            })
        }
        grok_route::VENDOR_ID => {
            let (
                session_id,
                grok_route::PersistedRoutePayload {
                    cwd,
                    tmux_target,
                    tmux_pane,
                },
            ) = grok_route::PersistedRoutePayload::from_legacy(item)?;
            Some(VendorRoute::Grok {
                session_id: session_id.to_owned(),
                cwd,
                tmux_target,
                tmux_pane,
            })
        }
        "host_cli" | lemonade_terminal::ENGINE | ollama_terminal::ENGINE => {
            let vendor = item
                .get("vendor")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or(vendor)
                .to_ascii_lowercase();
            let session_id = item
                .get("session_id")
                .or_else(|| item.get("sessionId"))?
                .as_str()?
                .to_string();
            let cwd = item.get("cwd").and_then(|v| v.as_str()).map(PathBuf::from);
            let tmux_target = item
                .get("tmux_target")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToOwned::to_owned);
            let tmux_pane = item
                .get("tmux_pane")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToOwned::to_owned);
            Some(VendorRoute::HostCli {
                vendor,
                session_id,
                cwd,
                tmux_target,
                tmux_pane,
            })
        }
        "webhook" => {
            let socket_path = PathBuf::from(item.get("socket_path")?.as_str()?);
            Some(VendorRoute::Webhook { socket_path })
        }
        _ => None,
    }
}

pub fn normalize_persona(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    validate_slug(trimmed).ok()
}

pub fn normalize_claude_session_name(raw: &str) -> Option<String> {
    let norm = normalize_persona(raw)?;
    if norm.starts_with("artificial-humanity-") {
        return None;
    }
    Some(norm)
}

fn extract_text_from_json_content(val: &serde_json::Value) -> Option<String> {
    if let Some(s) = val.as_str() {
        return Some(s.to_string());
    }
    if let Some(arr) = val.as_array() {
        let mut parts = Vec::new();
        for item in arr {
            if let Some(s) = item.as_str() {
                if !s.is_empty() {
                    parts.push(s.to_string());
                }
            } else if let Some(obj) = item.as_object() {
                let item_type = obj.get("type").and_then(|v| v.as_str());
                if matches!(item_type, None | Some("text" | "input_text"))
                    && let Some(t) = obj
                        .get("text")
                        .or_else(|| obj.get("content"))
                        .and_then(|v| v.as_str())
                    && !t.is_empty()
                {
                    parts.push(t.to_string());
                }
            }
        }
        if !parts.is_empty() {
            return Some(parts.join("\n"));
        }
    }
    None
}

fn mtime_ms(path: &Path) -> u64 {
    fs::metadata(path)
        .and_then(|meta| meta.modified())
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn transcript_is_grok_build_subagent(path: &Path) -> bool {
    let Ok(text) = fs::read_to_string(path) else {
        return false;
    };
    first_system_message_is_grok_subagent(&text)
}

/// The first `system` row of a Grok Build subagent session.
fn first_system_message_is_grok_subagent(text: &str) -> bool {
    grok_route::first_system_message_is_subagent(text.lines().take(200), row_text)
}

fn row_text(val: &serde_json::Value) -> Option<String> {
    val.get("content")
        .and_then(extract_text_from_json_content)
        .or_else(|| {
            val.pointer("/message/content")
                .and_then(extract_text_from_json_content)
        })
        .or_else(|| {
            val.pointer("/payload/content")
                .and_then(extract_text_from_json_content)
        })
        .or_else(|| {
            val.pointer("/payload/body")
                .and_then(extract_text_from_json_content)
        })
        .or_else(|| identity_model_messages_text(val, extract_text_from_json_content))
        .or_else(|| val.get("text").and_then(extract_text_from_json_content))
        .or_else(|| val.get("output").and_then(extract_text_from_json_content))
}

fn push_json_text(parts: &mut Vec<String>, val: &serde_json::Value) {
    match val {
        serde_json::Value::String(text) => {
            if !text.is_empty() {
                parts.push(text.clone());
            }
        }
        serde_json::Value::Array(items) => {
            for item in items {
                push_json_text(parts, item);
            }
        }
        serde_json::Value::Object(map) => {
            for child in map.values() {
                push_json_text(parts, child);
            }
        }
        _ => {}
    }
}

fn tool_call_argument_text(val: &serde_json::Value) -> String {
    let mut parts = Vec::new();
    for calls in [
        val.get("tool_calls"),
        val.get("toolCalls"),
        val.pointer("/message/tool_calls"),
        val.pointer("/payload/tool_calls"),
    ]
    .into_iter()
    .flatten()
    .filter_map(|v| v.as_array())
    {
        for call in calls {
            for key in ["arguments", "args", "input", "command"] {
                if let Some(arg) = call.get(key) {
                    push_json_text(&mut parts, arg);
                }
                if let Some(arg) = call.pointer(&format!("/function/{key}")) {
                    push_json_text(&mut parts, arg);
                }
            }
        }
    }
    parts.join("\n")
}

fn is_tool_output_type(kind: Option<&str>) -> bool {
    kind.is_some_and(|kind| {
        kind == "tool_result"
            || identity_record_kind(kind) == Some(IdentityRecordKind::ToolOutput)
            || is_tool_output_kind(kind)
    })
}

/// Retain the bounded scan's rejection reason without reading the source a second time.
fn passive_agy_source(path: &Path) -> Result<(u64, String), &'static str> {
    let metadata = fs::metadata(path).map_err(|error| {
        if error.kind() == std::io::ErrorKind::NotFound {
            "source missing"
        } else {
            "source unreadable"
        }
    })?;
    if !metadata.is_file() {
        return Err("source unreadable (not a regular file)");
    }
    let file_ms = metadata
        .modified()
        .ok()
        .and_then(|time| time.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|duration| duration.as_millis() as u64)
        .unwrap_or(0);
    if file_ms == 0 {
        return Err("source mtime is zero or unknown");
    }
    let text = read_head_lines(path, 50).ok_or("source unreadable")?;
    let persona =
        scan_text_for_persona(&text, 50).ok_or("no supported identity in bounded source head")?;
    Ok((file_ms, persona))
}

pub fn scan_transcript_for_persona(path: &Path, max_lines: usize) -> Option<String> {
    // Head only for every non-Muse caller: recent tool arguments or wire payloads in the
    // tail must never override the identity declared at the head (#498 B2).
    let (head_text, _) = read_head_lines_with_eof(path, max_lines)?;
    scan_text_for_persona(&head_text, max_lines)
}

/// The most bytes [`read_head_lines`] reads for a transcript head.
const TRANSCRIPT_HEAD_MAX_BYTES: u64 = 1 << 20;

/// The most bytes [`read_tail_lines`] reads for a transcript tail.
const TRANSCRIPT_TAIL_MAX_BYTES: u64 = 1 << 20;

/// Minimum line window read from the tail of a long transcript when scanning for a persona.
const TRANSCRIPT_TAIL_MIN_LINES: usize = 200;

/// The first `max_lines` lines of `path` (at most [`TRANSCRIPT_HEAD_MAX_BYTES`] of it), without
/// reading the rest of a transcript that may be many megabytes.
fn read_head_lines(path: &Path, max_lines: usize) -> Option<String> {
    read_head_lines_with_eof(path, max_lines).map(|(text, _)| text)
}

fn read_head_lines_with_eof(path: &Path, max_lines: usize) -> Option<(String, bool)> {
    use std::io::{BufRead, Read};

    let file = fs::File::open(path).ok()?;
    let mut reader = std::io::BufReader::new(file.take(TRANSCRIPT_HEAD_MAX_BYTES));
    let mut text = String::new();
    let mut line = Vec::new();
    let mut hit_eof = false;
    for _ in 0..max_lines {
        line.clear();
        if reader.read_until(b'\n', &mut line).ok()? == 0 {
            hit_eof = reader.get_ref().limit() > 0;
            break;
        }
        text.push_str(&String::from_utf8_lossy(&line));
    }
    if !hit_eof {
        line.clear();
        if reader.read_until(b'\n', &mut line).ok()? == 0 && reader.get_ref().limit() > 0 {
            hit_eof = true;
        }
    }
    Some((text, hit_eof))
}

/// The last `max_lines` lines of `path` (at most [`TRANSCRIPT_TAIL_MAX_BYTES`] from the end),
/// dropping any partial leading line when seeking into the middle of the file.
fn read_tail_lines(path: &Path, max_lines: usize) -> Option<String> {
    use std::io::{Read, Seek, SeekFrom};

    if max_lines == 0 {
        return Some(String::new());
    }
    let mut file = fs::File::open(path).ok()?;
    let len = file.metadata().ok()?.len();
    if len == 0 {
        return Some(String::new());
    }
    let start = len.saturating_sub(TRANSCRIPT_TAIL_MAX_BYTES);
    file.seek(SeekFrom::Start(start)).ok()?;
    let mut buf = Vec::new();
    file.take(TRANSCRIPT_TAIL_MAX_BYTES)
        .read_to_end(&mut buf)
        .ok()?;
    let slice = if start > 0 {
        let idx = buf.iter().position(|&b| b == b'\n')?;
        &buf[idx + 1..]
    } else {
        &buf[..]
    };
    let text = String::from_utf8_lossy(slice);
    let lines: Vec<&str> = text.lines().filter(|l| !l.trim().is_empty()).collect();
    let keep_from = lines.len().saturating_sub(max_lines);
    Some(lines[keep_from..].join("\n"))
}

/// Muse only: head scan, plus a tail scan restricted to Muse hydration rows
/// (`runtime.user_intent.accepted`) so tool arguments/payloads in the tail never count.
fn scan_muse_transcript_for_persona(path: &Path, max_lines: usize) -> Option<String> {
    if let Some(persona) = scan_transcript_for_persona(path, max_lines) {
        return Some(persona);
    }
    let tail_lines = max_lines.max(TRANSCRIPT_TAIL_MIN_LINES);
    let tail_text = read_tail_lines(path, tail_lines)?;
    let hydration_lines: Vec<&str> = tail_text
        .lines()
        .filter(|line| {
            serde_json::from_str::<Value>(line)
                .as_ref()
                .is_ok_and(is_accepted_user_intent)
        })
        .collect();
    if hydration_lines.is_empty() {
        return None;
    }
    scan_text_for_persona(&hydration_lines.join("\n"), hydration_lines.len())
}

fn scan_text_for_persona(text: &str, max_lines: usize) -> Option<String> {
    if first_system_message_is_grok_subagent(text)
        || antigravity_route::first_message_is_subagent(text.lines().take(50), row_text)
    {
        return None;
    }
    let mut latest_field: Option<String> = None;
    let mut latest_registered: Option<String> = None;
    let mut first_prompt: Option<String> = None;
    for line in text.lines().take(max_lines) {
        if line.trim().is_empty() {
            continue;
        }
        let candidate_text = if let Ok(val) = serde_json::from_str::<Value>(line) {
            if claude_transcript::is_meta(&val)
                || claude_transcript::is_sidechain(&val)
                || claude_transcript::display::has_synthetic_reason(&val)
            {
                continue;
            }
            let t = val.get("type").and_then(|v| v.as_str());
            let response_item = ResponseItem::from_row(&val);
            // Tool output includes repository source and test fixtures that name
            // other personas. Reject the whole row before reading even identity fields.
            if is_tool_output_type(t)
                || is_tool_output_type(response_item.as_ref().and_then(ResponseItem::kind))
            {
                continue;
            }
            for name in claude_transcript::recorded_agent_names(&val)
                .into_iter()
                .chain([val.get("persona").and_then(Value::as_str)])
                .flatten()
            {
                if let Some(norm) = normalize_claude_session_name(name) {
                    latest_field = Some(norm);
                }
            }
            if let Some(item) = response_item {
                let Some(text) = item.identity_text(extract_text_from_json_content, push_json_text)
                else {
                    continue;
                };
                text
            } else if t == Some("assistant")
                || t.and_then(identity_record_kind) == Some(IdentityRecordKind::PlannerResponse)
            {
                let mut parts = Vec::new();
                if let Some(s) = row_text(&val) {
                    parts.push(s);
                }
                let args = tool_call_argument_text(&val);
                if !args.is_empty() {
                    parts.push(args);
                }
                if parts.is_empty() {
                    continue;
                }
                parts.join("\n")
            } else {
                if !matches!(t, None | Some("user" | "human"))
                    && t.and_then(identity_record_kind) != Some(IdentityRecordKind::UserInput)
                {
                    continue;
                }
                let Some(s) = row_text(&val) else {
                    continue;
                };
                s
            }
        } else {
            line.to_string()
        };
        let lower = candidate_text.to_ascii_lowercase();
        for marker in [
            "agent-msg register ",
            "fl wire register ",
            "fl agent register ",
            "take the name of ",
            "you will be ",
            "you are ",
        ] {
            let is_reg = matches!(
                marker,
                "agent-msg register " | "fl wire register " | "fl agent register "
            );
            if !is_reg && first_prompt.is_some() {
                continue;
            }
            if let Some(idx) = lower.find(marker) {
                let after = &candidate_text[idx + marker.len()..];
                let token: String = after
                    .trim_start_matches(['"', '\'', '`', ' ', '\\'])
                    .chars()
                    .take_while(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
                    .collect();
                if matches!(marker, "you will be " | "you are ")
                    && !token.chars().next().is_some_and(|c| c.is_ascii_uppercase())
                {
                    continue;
                }
                let token_lower = token.to_ascii_lowercase();
                if matches!(
                    token_lower.as_str(),
                    "a" | "an"
                        | "the"
                        | "and"
                        | "or"
                        | "to"
                        | "with"
                        | "for"
                        | "by"
                        | "from"
                        | "of"
                        | "as"
                        | "highly"
                        | "now"
                        | "in"
                        | "on"
                        | "at"
                        | "our"
                        | "my"
                        | "notified"
                        | "interactive"
                        | "antigravity"
                        | "claude"
                        | "codex"
                        | "muse"
                        | "grok"
                        | "working"
                        | "running"
                        | "powered"
                        | "taking"
                        | "hearing"
                        | "assistant"
                        | "lead"
                        | "scribe"
                        | "resident"
                        | "login"
                        | "pair"
                        | "connected"
                        | "not"
                        | "replacing"
                ) {
                    continue;
                }
                if let Some(norm) = normalize_claude_session_name(&token) {
                    if is_reg {
                        latest_registered = Some(norm);
                    } else {
                        first_prompt = Some(norm);
                    }
                }
            }
        }
    }
    latest_field.or(latest_registered).or(first_prompt)
}

/// The Grok route for the environment's `GROK_SESSION_ID`, or `None` when that session is a
/// headless `grok -p` one-shot (its id must never reach the route table).
fn grok_env_route(home: Option<&Path>, session_id: String) -> Option<VendorRoute> {
    if home.is_some_and(|h| grok_session_is_headless(h, &session_id, None)) {
        return None;
    }
    Some(VendorRoute::Grok {
        session_id,
        cwd: std::env::current_dir().ok(),
        tmux_target: None,
        tmux_pane: std::env::var("TMUX_PANE")
            .ok()
            .filter(|s| !s.trim().is_empty()),
    })
}

/// Capture the current process's vendor environment route so `fl wire` / `agent-msg`
/// can register it in the route table automatically.
pub fn capture_current_env_route() -> Option<VendorRoute> {
    let mut route = capture_env_route_from(&|k| std::env::var_os(k))?;
    if let VendorRoute::Agy {
        conversation_id,
        ls_pid,
        ls_address,
        csrf_token,
        ..
    } = &mut route
        && let Some(home) = std::env::var_os("HOME")
        && let Ok((port, _)) = antigravity_route::control::checked_endpoint(
            ls_address.as_deref(),
            csrf_token.as_deref(),
            "register",
        )
    {
        *ls_pid = agy_control::live_owner(Path::new(&home), conversation_id, port);
    }
    Some(route)
}

/// [`capture_current_env_route`] over an injected environment.
///
/// `ANTIGRAVITY_CONVERSATION_ID` is inherited by every subshell an Antigravity session starts,
/// so a caller there that registers a Codex, Muse or Grok agent names that session through its
/// own variable (`CODEX_THREAD_ID`, `MUSE_SESSION_ID`, `GROK_SESSION_ID`). Those explicit
/// session ids come before the inherited Antigravity one, so a real Agy session whose shell
/// also exports one of them resolves as that vendor. A `CLAUDE_SESSION_ID` without a
/// Claude messaging socket yields no Claude route, and it must not become an Antigravity one.
fn capture_env_route_from(
    get_env: &dyn Fn(&str) -> Option<std::ffi::OsString>,
) -> Option<VendorRoute> {
    let get_str = |k: &str| get_env(k).and_then(|v| v.into_string().ok());
    let set = |k: &str| get_str(k).filter(|v| !v.trim().is_empty());
    let tmux_pane = || get_str("TMUX_PANE").filter(|s| !s.trim().is_empty());
    if let Some(sock) = get_env(claude_route::MESSAGING_SOCKET_ENV) {
        let socket_path = PathBuf::from(sock);
        let pid = claude_route::messaging_socket_pid(&socket_path).unwrap_or_else(std::process::id);
        let home = get_env("HOME").map(PathBuf::from);
        let session_id = set(claude_route::SESSION_ID_ENV)
            .or_else(|| {
                let sessions_dir = claude_route::sessions_root(home.as_deref()?);
                let record = claude_route::read_pid_session_record(&sessions_dir, pid)?;
                if claude_route::messaging_socket_path(&record).map(Path::new)
                    != Some(socket_path.as_path())
                {
                    return None;
                }
                claude_route::session_id(&record)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
            })
            .unwrap_or_default();
        let key_path = home.and_then(|h| {
            resolve_claude_key_path(&claude_route::sessions_root(&h), pid, &socket_path)
        });
        return Some(VendorRoute::Claude {
            pid,
            session_id,
            socket_path,
            key_path,
        });
    }
    if let Some(thread_id) = set(codex_route::THREAD_ID_ENV) {
        return Some(VendorRoute::codex(thread_id, std::env::current_dir().ok()));
    }
    if let Some(session_id) = set(muse_route::SESSION_ID_ENV) {
        return Some(VendorRoute::Muse {
            session_id,
            cwd: std::env::current_dir().ok(),
            tmux_target: None,
            tmux_pane: tmux_pane(),
        });
    }
    if let Some(session_id) = set(grok_route::SESSION_ID_ENV) {
        let home = get_env("HOME").map(PathBuf::from);
        // A headless `grok -p` session is not a route: fall through to the other probes.
        if let Some(route) = grok_env_route(home.as_deref(), session_id) {
            return Some(route);
        }
    }
    if set(claude_route::SESSION_ID_ENV).is_none()
        && let Some(conv_id) = set(antigravity_route::CONVERSATION_ID_ENV)
    {
        return Some(VendorRoute::Agy {
            conversation_id: conv_id,
            ls_pid: None,
            ls_address: get_str(antigravity_route::LS_ADDRESS_ENV),
            csrf_token: get_str(antigravity_route::CSRF_TOKEN_ENV),
            agentapi_exe: get_env(antigravity_route::AGENTAPI_EXE_ENV).map(PathBuf::from),
        });
    }
    if get_str("FL_WIRE_DISABLE_HOST_DISCOVERY").as_deref() != Some("1")
        && let Some(home) = get_env("HOME").map(PathBuf::from)
        && let Some((session_id, cwd, tmux_pane_found)) =
            resolve_grok_pid_session(&home, std::process::id())
    {
        return Some(VendorRoute::Grok {
            session_id,
            cwd: cwd.or_else(|| std::env::current_dir().ok()),
            tmux_target: None,
            tmux_pane: tmux_pane_found.or_else(tmux_pane),
        });
    }
    None
}

pub fn detect_current_route() -> Option<VendorRoute> {
    capture_current_env_route()
}

/// Resolve the caller's persona name in strict priority order (spec §3.1):
/// 1. Explicit flag/argument (`explicit`)
/// 2. `AGENT_PERSONA` or `AGENT_NAME` environment variable
/// 3. Vendor transcript / session inspection, then `FL_HOSTED_ID` (`<vendor>:<persona>`),
///    then route-cache inspection
/// 4. CWD ancestor project lead lookup in `AgentRegistry`
/// 5. `"unknown"`
pub fn resolve_persona(
    explicit: Option<&str>,
    transcript_path: Option<&Path>,
    cwd: &Path,
    registry: Option<&dyn AgentRegistry>,
    custom_routes_path: Option<&Path>,
) -> String {
    resolve_persona_with_sources(
        explicit,
        transcript_path,
        cwd,
        registry,
        || RouteTable::load(custom_routes_path),
        &|k| std::env::var_os(k),
    )
}

/// [`resolve_persona`] with its ambient sources injected: `load_routes`
/// loads the route table (invoked only at the vendor route-matching
/// stage, so earlier hits never touch disk) and `get_env` supplies every
/// environment lookup (`AGENT_PERSONA`, `FL_HOSTED_ID`, vendor session ids, and the
/// `HOME` + socket pair behind the Claude pid/process-tree probe). Tests
/// pass a loader returning an empty table and a `get_env` that answers
/// `None`, so a live agent session on the host can never leak into the
/// result.
fn resolve_persona_with_sources(
    explicit: Option<&str>,
    transcript_path: Option<&Path>,
    cwd: &Path,
    registry: Option<&dyn AgentRegistry>,
    load_routes: impl FnOnce() -> RouteTable,
    get_env: &dyn Fn(&str) -> Option<std::ffi::OsString>,
) -> String {
    resolve_persona_traced(
        explicit,
        transcript_path,
        cwd,
        registry,
        load_routes,
        get_env,
    )
    .0
}

/// Where a resolved persona came from. A persona the caller named (flag, `AGENT_PERSONA`,
/// `FL_HOSTED_ID`) or that the hook session's own transcript declares is trusted to replace a
/// route of another vendor. Everything else is inferred from the surroundings: the parent-process
/// tree, inherited vendor session ids, the cwd.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PersonaSource {
    Explicit,
    Env,
    Transcript,
    Inferred,
}

impl PersonaSource {
    /// True when the persona is named by the caller or by the session's own transcript.
    pub fn is_trusted(self) -> bool {
        !matches!(self, PersonaSource::Inferred)
    }
}

/// [`resolve_persona`] that also reports which source produced the persona.
pub fn resolve_persona_with_source(
    explicit: Option<&str>,
    transcript_path: Option<&Path>,
    cwd: &Path,
    registry: Option<&dyn AgentRegistry>,
    custom_routes_path: Option<&Path>,
) -> (String, PersonaSource) {
    resolve_persona_traced(
        explicit,
        transcript_path,
        cwd,
        registry,
        || RouteTable::load(custom_routes_path),
        &|k| std::env::var_os(k),
    )
}

fn persona_from_hosted_id(raw: &str) -> Option<String> {
    if let Ok((_, persona)) = parse_hosted_identity(raw) {
        return Some(persona);
    }
    let (vendor, persona) = raw.trim().split_once(':')?;
    let vendor = vendor.trim();
    if vendor.is_empty()
        || !vendor
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        || !is_known_hosted_vendor(&vendor.to_ascii_lowercase())
    {
        return None;
    }
    let persona = persona.trim();
    if persona.contains(':') {
        return None;
    }
    normalize_persona(persona)
}

fn resolve_persona_traced(
    explicit: Option<&str>,
    transcript_path: Option<&Path>,
    cwd: &Path,
    registry: Option<&dyn AgentRegistry>,
    load_routes: impl FnOnce() -> RouteTable,
    get_env: &dyn Fn(&str) -> Option<std::ffi::OsString>,
) -> (String, PersonaSource) {
    let get_str = |k: &str| get_env(k).and_then(|v| v.into_string().ok());
    if let Some(exp) = explicit
        && let Some(norm) = normalize_persona(exp)
    {
        return (norm, PersonaSource::Explicit);
    }

    for var in ["AGENT_PERSONA", "AGENT_NAME"] {
        if let Some(val) = get_str(var)
            && let Some(norm) = normalize_persona(&val)
        {
            return (norm, PersonaSource::Env);
        }
    }

    if let Some(tp) = transcript_path
        && let Some(norm) = scan_muse_transcript_for_persona(tp, 50)
    {
        return (norm, PersonaSource::Transcript);
    }

    // After the transcript: an inherited FL_HOSTED_ID must not sign for every vendor when
    // the session's own transcript declares a different persona (#498 finding 6).
    if let Some(hosted_id) = get_str("FL_HOSTED_ID")
        && let Some(norm) = persona_from_hosted_id(&hosted_id)
    {
        return (norm, PersonaSource::Env);
    }

    // Past this point the persona is inferred from the process tree, inherited session
    // ids or the cwd, never named by the caller.
    let inferred = |persona: String| (persona, PersonaSource::Inferred);

    if let Some(home) = get_env("HOME").map(PathBuf::from) {
        if let Some(sock) = get_env(claude_route::MESSAGING_SOCKET_ENV)
            && let Some(pid) = claude_route::messaging_socket_pid(Path::new(&sock))
            && let Some(norm) = resolve_claude_pid_persona(&home, pid, &|persona| {
                registry.is_some_and(|reg| {
                    reg.list_agents(None, false).ok().is_some_and(|agents| {
                        agents.iter().any(|a| {
                            a.status == AgentStatus::Active
                                && a.name_key.eq_ignore_ascii_case(persona)
                        })
                    })
                })
            })
        {
            return inferred(norm);
        }
        if let Some(norm) = resolve_grok_pid_persona(&home, std::process::id()) {
            return inferred(norm);
        }
    }

    let routes = load_routes();
    for (env_var, kind) in [
        (claude_route::SESSION_ID_ENV, claude_route::VENDOR_ID),
        (codex_route::THREAD_ID_ENV, codex_route::VENDOR_ID),
        (muse_route::SESSION_ID_ENV, muse_route::VENDOR_ID),
        (grok_route::SESSION_ID_ENV, grok_route::VENDOR_ID),
        // Last: every subshell of an Antigravity session inherits this id, so an explicit
        // CLAUDE_SESSION_ID, CODEX_THREAD_ID, MUSE_SESSION_ID or GROK_SESSION_ID takes
        // precedence over it (same rule as `capture_env_route_from`).
        (
            antigravity_route::CONVERSATION_ID_ENV,
            antigravity_route::LEGACY_ROUTE_ID,
        ),
    ] {
        if let Some(sid) = get_str(env_var)
            && !sid.trim().is_empty()
        {
            let target = (kind, sid.trim());
            let registered_active: BTreeSet<String> = registry
                .and_then(|reg| reg.list_agents(None, false).ok())
                .map(|agents| {
                    agents
                        .into_iter()
                        .filter(|a| a.status == AgentStatus::Active)
                        .map(|a| a.name_key.to_ascii_lowercase())
                        .collect()
                })
                .unwrap_or_default();
            if let Some(entry) = routes
                .entries
                .values()
                .filter(|entry| entry.route.session_identity() == Some(target))
                .max_by_key(|entry| {
                    (
                        registered_active.contains(&entry.persona.to_ascii_lowercase()),
                        entry.updated_at.unix_millis(),
                    )
                })
            {
                return inferred(entry.persona.clone());
            }
        }
    }

    if let Some(reg) = registry
        && let Some(lead) = resolve_cwd_lead(cwd, reg)
    {
        return inferred(lead);
    }

    if let Some(persona) = resolve_cwd_persona_md(cwd) {
        return inferred(persona);
    }

    inferred("unknown".to_string())
}

/// Move `stamp` forward to `at`; a stamp never moves back.
fn restamp_if_newer(stamp: &mut At, at: &At) {
    if at.unix_millis() > stamp.unix_millis() {
        *stamp = at.clone();
    }
}

/// The persona a Claude `sessions/<pid>.json` belongs to. `known_personas` says whether a name is
/// a persona the caller already knows (a route-table key, a registered agent).
fn resolve_claude_session_persona(
    home: &Path,
    record: &serde_json::Value,
    existing_entries: Option<&BTreeMap<String, RouteEntry>>,
    known_personas: &dyn Fn(&str) -> bool,
) -> Option<String> {
    let name_is_derived = claude_route::session_name_is_derived(record);
    let derived_name = if name_is_derived {
        claude_route::session_name(record).and_then(normalize_persona)
    } else {
        None
    };
    if !name_is_derived
        && let Some(name) = claude_route::session_name(record)
        && let Some(persona) = normalize_claude_session_name(name)
    {
        return Some(persona);
    }

    // A derived name (`felix-ui-86`, from the worktree directory) names no persona. The tmux
    // session the agent runs in does when it is one: `"tmux": "Felix:@5.%5"` is
    // `<session>:<window>.<pane>`.
    if name_is_derived
        && let Some(persona) =
            claude_route::reported_tmux_session(record).and_then(normalize_claude_session_name)
        && known_personas(&persona)
    {
        return Some(persona);
    }

    let sid = claude_route::session_id(record)
        .map(str::trim)
        .filter(|s| !s.is_empty())?;

    if let Some(entries) = existing_entries {
        for entry in entries.values() {
            if Some(&entry.persona) == derived_name.as_ref() {
                continue;
            }
            if let VendorRoute::Claude { session_id, .. } = &entry.route
                && session_id == sid
            {
                return Some(entry.persona.clone());
            }
        }
    }

    project_transcript_candidates(home, sid)
        .filter(|candidate| candidate.exists())
        .find_map(|candidate| scan_transcript_for_persona(&candidate, 100))
}

fn resolve_claude_pid_persona(
    home: &Path,
    start_pid: u32,
    known_personas: &dyn Fn(&str) -> bool,
) -> Option<String> {
    let sessions_dir = claude_route::sessions_root(home);
    let mut pid = start_pid;
    for _ in 0..8 {
        if pid <= 1 {
            break;
        }
        if let Some(record) = claude_route::read_pid_session_record(&sessions_dir, pid)
            && let Some(norm) = resolve_claude_session_persona(home, &record, None, known_personas)
        {
            return Some(norm);
        }
        if let Ok(cmdline_bytes) = fs::read(format!("/proc/{pid}/cmdline"))
            && let Some(norm) = resolve_claude_cmdline_persona(home, &cmdline_bytes)
        {
            return Some(norm);
        }
        pid = parent_pid_of(pid)?;
    }
    None
}

fn resolve_claude_cmdline_persona(home: &Path, cmdline_bytes: &[u8]) -> Option<String> {
    session_id_candidates_from_cmdline(cmdline_bytes).find_map(|session_id| {
        project_transcript_candidates(home, session_id)
            .filter(|candidate| candidate.exists())
            .find_map(|candidate| scan_transcript_for_persona(&candidate, 50))
    })
}

fn resolve_grok_pid_session(
    home: &Path,
    start_pid: u32,
) -> Option<(String, Option<PathBuf>, Option<String>)> {
    let records = grok_route::read_active_sessions(home)?;
    let mut pid = start_pid;
    for _ in 0..8 {
        if pid <= 1 {
            break;
        }
        for record in &records {
            if record.pid() == pid {
                let sid = record.session_id()?;
                if grok_session_is_headless(home, sid, None) {
                    return None;
                }
                let cwd = record.cwd().map(Path::to_path_buf);
                let (_env_persona, tmux_pane) = read_grok_proc_env(pid);
                return Some((sid.to_string(), cwd, tmux_pane));
            }
        }
        pid = parent_pid_of(pid)?;
    }
    None
}

fn resolve_grok_pid_persona(home: &Path, start_pid: u32) -> Option<String> {
    let (sid, _cwd, _pane) = resolve_grok_pid_session(home, start_pid)?;
    let sessions_dir = grok_route::default_sessions_root(home);
    for dir in grok_route::session_directories(&sessions_dir, &sid) {
        let chat_path = grok_route::session_history_path(&dir);
        let summary_path = grok_route::session_summary_path(&dir);
        if chat_path.is_file() && transcript_is_grok_build_subagent(&chat_path) {
            return None;
        }
        if grok_summary_is_headless(&summary_path) {
            return None;
        }
        if chat_path.is_file()
            && let Some(norm) = scan_transcript_for_persona(&chat_path, 120)
        {
            return Some(norm);
        }
        let (_s, _c, _u, summary_persona) = read_grok_summary_metadata(&summary_path);
        if summary_persona.is_some() {
            return summary_persona;
        }
    }
    None
}

fn resolve_cwd_persona_md(cwd: &Path) -> Option<String> {
    for ancestor in cwd.ancestors() {
        let p = ancestor.join("PERSONA.md");
        let Ok(text) = fs::read_to_string(&p) else {
            continue;
        };
        for line in text.lines() {
            let trimmed = line.trim();
            if let Some(rest) = trimmed.strip_prefix("You are ") {
                let candidate: String = rest
                    .chars()
                    .take_while(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
                    .collect();
                if !candidate
                    .chars()
                    .next()
                    .is_some_and(|c| c.is_ascii_uppercase())
                {
                    continue;
                }
                let lower = candidate.to_ascii_lowercase();
                if matches!(
                    lower.as_str(),
                    "the"
                        | "a"
                        | "an"
                        | "highly"
                        | "resident"
                        | "senior"
                        | "working"
                        | "running"
                        | "interactive"
                ) {
                    continue;
                }
                if let Some(norm) = normalize_persona(&candidate) {
                    return Some(norm);
                }
            }
        }
    }
    None
}

fn parent_pid_of(pid: u32) -> Option<u32> {
    let stat = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let rparen = stat.rfind(')')?;
    let after = stat.get(rparen + 2..)?;
    let mut parts = after.split_whitespace();
    let _state = parts.next()?;
    let ppid = parts.next()?.parse::<u32>().ok()?;
    Some(ppid)
}

fn resolve_cwd_lead(cwd: &Path, registry: &dyn AgentRegistry) -> Option<String> {
    let areas = registry.list_areas().ok()?;
    let agents = registry.list_agents(None, false).ok()?;
    for ancestor in cwd.ancestors() {
        let Some(base) = ancestor.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        let norm_base = base.to_ascii_lowercase();
        // A virtual group (an area with no path) is not a directory: no cwd is "in" it.
        for area in areas.iter().filter(|a| !a.is_virtual()) {
            let repo_match = area.path.as_ref().is_some_and(|rp| {
                let trimmed = rp.trim_end_matches('/');
                trimmed.eq_ignore_ascii_case(base)
            });
            if (area.area_key == norm_base || repo_match)
                && let Some(lead) = agents.iter().find(|a| {
                    a.status == AgentStatus::Active
                        && a.role == AgentRole::Lead
                        && a.project.eq_ignore_ascii_case(&area.area_key)
                })
            {
                return Some(lead.name_key.clone());
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use fl_core::agent::{AreaRecord, RegisterAgentArgs};
    use fl_core::mem::MemStore;
    use std::path::PathBuf;
    use std::sync::Arc;
    use tempfile::TempDir;

    #[test]
    fn quarantined_native_thread_blocks_same_vendor_aliases_in_route_projections() {
        let tmp = TempDir::new().unwrap();
        let path = tmp.path().join("routes.json");
        let legacy = tmp.path().join("legacy.json");
        let at = At::from_unix_millis(1);
        let same_thread = VendorRoute::codex("blocked-thread".into(), None);
        let mut legacy_routes = RouteTable::default();
        legacy_routes.upsert_explicit("cached", same_thread.clone(), at.clone());
        legacy_routes.save(Some(&legacy)).unwrap();
        let typed = serde_json::json!({
            "entries": {
                "ada": {"persona": "ada", "route": {"kind": "codex", "thread_id": "blocked-thread", "session_protocol": "future_v2"}, "updated_at": at},
                "alias": {"persona": "alias", "route": {"kind": "codex", "thread_id": "blocked-thread"}, "updated_at": at},
                "bea": {"persona": "bea", "route": {"kind": "codex", "thread_id": "healthy"}, "updated_at": at},
                "chi": {"persona": "chi", "route": {"kind": "agy", "conversation_id": "blocked-thread"}, "updated_at": at}
            }
        });
        let mut versioned = typed.clone();
        versioned["route_format"] = serde_json::json!("ferrowire-route-envelope-v1");
        for (name, vendor, id) in [
            ("ada", "codex", "blocked-thread"),
            ("alias", "codex", "blocked-thread"),
            ("bea", "codex", "healthy"),
            ("chi", "antigravity", "blocked-thread"),
        ] {
            versioned["entries"][name]["route"] =
                serde_json::json!({"vendor":vendor,"native_id":id,"payload":{}});
        }
        versioned["entries"]["ada"]["route"]["payload"]["session_protocol"] =
            serde_json::json!("future_v2");
        let mut unverified_vendor = typed.clone();
        unverified_vendor["entries"]["ada"]["route"]["kind"] = serde_json::json!("future_kind");
        for (raw, known_vendor) in [(typed, true), (versioned, true), (unverified_vendor, false)] {
            let bytes = serde_json::to_vec(&raw).unwrap();
            fs::write(&path, &bytes).unwrap();

            for mut routes in [
                RouteTable::load_with_legacy(&path, Some(&legacy)),
                RouteTable::load_for_dispatch(Some(&path)).unwrap(),
            ] {
                assert!(routes.is_protocol_blocked("alias"));
                assert!(!routes.entries.contains_key("alias"));
                assert!(routes.get("bea").is_some());
                assert_eq!(routes.get("chi").is_some(), known_vendor);
                routes.merge_newer(legacy_routes.clone());
                assert!(routes.get("cached").is_none());
                routes.upsert_passive("discovered", same_thread.clone(), at.clone());
                assert!(routes.get("discovered").is_none());
            }
            let mut cached = legacy_routes.clone();
            cached.refresh_protocol_blocks(&RouteTable::load(Some(&path)));
            assert!(!cached.entries.contains_key("cached"));
            assert_eq!(
                RouteTable::read_writer_file(&path).unwrap_err().kind(),
                io::ErrorKind::InvalidData
            );
            assert_eq!(fs::read(&path).unwrap(), bytes);
        }
    }

    #[test]
    fn r1_protocol_checked_snapshot_locks_supported_siblings_and_rejects_writers() {
        let tmp = TempDir::new().unwrap();
        let primary = tmp.path().join("routes.json");
        let legacy = tmp.path().join("fallback.json");
        let time = At::from_unix_millis(1);
        let mut table = RouteTable::default();
        for (name, route) in [
            ("ada", VendorRoute::codex("predecessor".into(), None)),
            ("bea", VendorRoute::codex("healthy".into(), None)),
            (
                "chi",
                VendorRoute::Claude {
                    pid: 0,
                    session_id: "healthy-claude".into(),
                    socket_path: tmp.path().join("claude.sock"),
                    key_path: None,
                },
            ),
            (
                "dee",
                VendorRoute::Agy {
                    conversation_id: "healthy-agy".into(),
                    ls_pid: None,
                    ls_address: None,
                    csrf_token: None,
                    agentapi_exe: None,
                },
            ),
        ] {
            table.upsert_explicit(name, route, time.clone());
        }
        table
            .install_hub_managed_route(
                "eli",
                VendorRoute::HubManaged {
                    vendor: "antigravity".into(),
                    hosted_id: "antigravity:eli".into(),
                    session_protocol: fl_core::SessionProtocolKind::AcpV1Stdio,
                    hub_socket_path: tmp.path().join("queue.sock"),
                    native_session_id: "healthy-acp".into(),
                    generation: 1,
                },
                time,
            )
            .unwrap();
        table.save(Some(&legacy)).unwrap();
        let (lock, from_legacy) = RouteTable::lock_dispatch_snapshot(
            &primary,
            Some(&legacy),
            Instant::now() + Duration::from_secs(1),
        )
        .unwrap();
        assert!(from_legacy.get("ada").is_some());
        assert!(lock._legacy.is_some());
        drop(lock);

        let mut snapshot = serde_json::to_value(&table).unwrap();
        snapshot["entries"]["ada"]["route"]["session_protocol"] = serde_json::json!("future_v2");
        let bytes = serde_json::to_vec(&snapshot).unwrap();
        fs::write(&primary, &bytes).unwrap();
        let projected = RouteTable::read_dispatch_file(&primary).unwrap().unwrap();
        assert!(projected.has_protocol_blocks());
        let (lock, checked) = RouteTable::lock_dispatch_snapshot(
            &primary,
            Some(&legacy),
            Instant::now() + Duration::from_secs(1),
        )
        .unwrap();
        for table in [projected, checked] {
            assert!(table.is_protocol_blocked("ada"));
            assert!(table.is_protocol_blocked_selector("codex:ADA"));
            assert!(table.is_protocol_blocked_selector("predecessor"));
            assert!(!table.is_protocol_blocked_selector("healthy"));
            let mut merged = RouteTable::default();
            merged.merge_newer(table.clone());
            assert!(merged.is_protocol_blocked_selector("predecessor"));
            merged.refresh_protocol_blocks(&RouteTable::default());
            assert!(!merged.is_protocol_blocked_selector("predecessor"));
            assert!(table.get("ada").is_none());
            for healthy in ["bea", "chi", "dee", "eli"] {
                assert!(table.get(healthy).is_some(), "{healthy}");
            }
        }
        assert!(lock._legacy.is_none());
        drop(lock);
        let strict = RouteTable::lock_authoritative_snapshot(
            &primary,
            Some(&legacy),
            Instant::now() + Duration::from_secs(1),
        );
        assert!(matches!(strict, Err(error) if error.kind() == io::ErrorKind::InvalidData));
        assert_eq!(
            RouteTable::read_writer_file(&primary).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        assert_eq!(fs::read(&primary).unwrap(), bytes);
    }

    #[test]
    fn r1_protocol_quarantine_cannot_hide_malformed_legacy_row_metadata() {
        let tmp = TempDir::new().unwrap();
        let path = tmp.path().join("routes.json");
        let time = At::from_unix_millis(1);
        let entries = serde_json::json!({
            "ada": {"persona": "ada", "updated_at": time, "route": {
                "kind": "claude", "pid": 0, "session_id": "blocked", "socket_path": "",
                "session_protocol": "future_v2"
            }},
            "bea": {"persona": "bea", "updated_at": time, "route": {
                "kind": "codex", "thread_id": "healthy"
            }}
        });
        for wrapped in [false, true] {
            for invalid in [
                "unknown_field",
                "updated_at",
                "pid_start_time",
                "route_shape",
            ] {
                let mut entries = entries.clone();
                match invalid {
                    "unknown_field" => entries["ada"]["unknown_field"] = serde_json::json!(null),
                    "updated_at" => {
                        entries["ada"].as_object_mut().unwrap().remove("updated_at");
                    }
                    "pid_start_time" => entries["ada"]["pid_start_time"] = serde_json::json!("bad"),
                    // An outer protocol claim cannot shelter a nonobject typed route.
                    _ => {
                        entries["ada"]["session_protocol"] = serde_json::json!("future_v2");
                        entries["ada"]["route"] = serde_json::json!(17);
                    }
                }
                let snapshot = if wrapped {
                    serde_json::json!({"entries": entries})
                } else {
                    entries
                };
                let bytes = serde_json::to_vec(&snapshot).unwrap();
                fs::write(&path, &bytes).unwrap();
                let error = RouteTable::load_for_dispatch(Some(&path)).unwrap_err();
                assert_eq!(
                    error.kind(),
                    io::ErrorKind::InvalidData,
                    "{wrapped}: {invalid}"
                );
                let diagnostic = RouteTable::load(Some(&path));
                assert!(diagnostic.is_protocol_blocked("ada"));
                if invalid != "route_shape" {
                    assert!(diagnostic.is_protocol_blocked_selector("blocked"));
                }
                assert!(diagnostic.get("bea").is_none());
                assert_eq!(fs::read(&path).unwrap(), bytes);
            }
        }
    }

    #[test]
    fn unsupported_route_protocol_preserves_unrelated_routes_and_fences_legacy_and_discovery() {
        let tmp = TempDir::new().unwrap();
        let primary = tmp.path().join("routes.json");
        let legacy = tmp.path().join("legacy.json");
        let now = At::from_unix_millis(5);
        let mut stale = RouteTable::default();
        stale.upsert_explicit(
            "ada",
            VendorRoute::codex("old-thread".into(), None),
            now.clone(),
        );
        stale.save(Some(&legacy)).unwrap();
        assert!(
            RouteTable::load_with_legacy(&primary, Some(&legacy))
                .get("ada")
                .is_some()
        );

        let fixtures = [
            ("wrapped", "hub_managed"),
            ("flat", "hub_managed"),
            ("wrapped", "codex"),
            ("flat", "codex"),
            ("agent-bus", "codex"),
        ];
        let unsupported = [
            serde_json::json!("codex_app_server_v1"),
            serde_json::json!("future_v2"),
            serde_json::json!(""),
            Value::Null,
            serde_json::json!(17),
            serde_json::json!(true),
            serde_json::json!(["acp_v1_stdio"]),
            serde_json::json!({"kind": "acp_v1_stdio"}),
            serde_json::json!(" acp_v1_stdio "),
            serde_json::json!("NATIVE"),
        ];
        for (shape, kind) in fixtures {
            for protocol in &unsupported {
                let mut route = if kind == "hub_managed" {
                    serde_json::json!({
                        "kind": kind, "vendor": "antigravity", "hosted_id": "antigravity:ada",
                        "native_session_id": "native-thread", "hub_socket_path": tmp.path().join("fixture.sock"),
                        "generation": 3,
                    })
                } else {
                    serde_json::json!({"kind": kind, "thread_id": "old-thread"})
                };
                route["session_protocol"] = protocol.clone();
                let mut entries = serde_json::json!({
                    "ada": {"persona": "ada", "explicit": true, "route": route, "updated_at": now},
                    "bea": {"persona": "bea", "route": {"kind": "codex", "thread_id": "healthy"}, "updated_at": now},
                });
                let snapshot = match shape {
                    "wrapped" => serde_json::json!({"entries": entries}),
                    "agent-bus" => {
                        entries["ada"] = route;
                        entries["bea"] =
                            serde_json::json!({"kind": "codex", "thread_id": "healthy"});
                        entries
                    }
                    _ => entries,
                };
                let bytes = serde_json::to_vec(&snapshot).unwrap();
                fs::write(&primary, &bytes).unwrap();

                let context = format!("{shape} {kind} {protocol}");
                let public = RouteTable::load(Some(&primary));
                assert!(
                    public.get("bea").is_some(),
                    "{context}: unrelated route lost"
                );
                assert!(
                    public.get("ada").is_none() && public.is_protocol_blocked(" ADA "),
                    "{context}: unsupported route loaded"
                );
                let native_id = if kind == "hub_managed" {
                    "native-thread"
                } else {
                    "old-thread"
                };
                assert!(public.is_protocol_blocked_selector(native_id), "{context}");
                assert!(!public.is_protocol_blocked_selector("healthy"), "{context}");
                let mut diagnostic = RouteTable::load_with_legacy(&primary, Some(&legacy));
                assert!(
                    diagnostic.get("bea").is_some(),
                    "{context}: primary lost to fallback"
                );
                assert!(
                    diagnostic.get("ada").is_none(),
                    "{context}: legacy route resurrected"
                );
                assert_eq!(
                    RouteTable::read_writer_file(&primary).unwrap_err().kind(),
                    io::ErrorKind::InvalidData,
                    "{context}"
                );
                assert_eq!(
                    RouteTable::load_for_write(Some(&primary))
                        .unwrap_err()
                        .kind(),
                    io::ErrorKind::InvalidData,
                    "{context}"
                );

                let mut cached = stale.clone();
                cached.merge_newer(diagnostic.clone());
                assert!(
                    cached.get("ada").is_none(),
                    "{context}: cached route resurrected"
                );
                diagnostic.merge_newer(stale.clone());
                assert!(
                    diagnostic.get("ada").is_none(),
                    "{context}: merged route resurrected"
                );
                assert_eq!(
                    diagnostic.save(Some(&primary)).unwrap_err().kind(),
                    io::ErrorKind::InvalidData,
                    "{context}"
                );
                assert_eq!(
                    fs::read(&primary).unwrap(),
                    bytes,
                    "{context}: source changed"
                );
            }
        }

        let thread = "018fad03-5d92-73bd-a0e6-36125a5458fd";
        codex_rollout_fixture(tmp.path(), thread, "ada", 1_700_000_000_001);
        let mut clean = RouteTable::default();
        clean.discover_routes(Some(tmp.path()), now.clone());
        assert!(
            clean.get("ada").is_some(),
            "discovery fixture must be usable"
        );
        let mut blocked = RouteTable::load(Some(&primary));
        blocked.discover_routes(Some(tmp.path()), now.clone());
        assert!(blocked.get("ada").is_none(), "discovery resurrected ada");
        assert!(blocked.get("bea").is_some());
        assert!(
            blocked
                .register_route_checked(RegisterRouteCheckArgs {
                    persona: "ada".into(),
                    route: VendorRoute::codex(thread.into(), None),
                    explicit: true,
                    replace: true,
                    hosted_id: None,
                    hydration_generation: None,
                    hosted_session_verified: false,
                    unverified_process: false,
                    allow_host_probes: false,
                    incumbent_dead_override: None,
                    at: now,
                })
                .is_err()
        );

        let mut native = serde_json::to_value(&stale).unwrap();
        native["entries"]["ada"]["route"]["session_protocol"] = serde_json::json!("native");
        fs::write(&primary, native.to_string()).unwrap();
        let explicit_native = RouteTable::load(Some(&primary));
        assert!(!explicit_native.is_protocol_blocked("ada"));
        assert!(explicit_native.get("ada").is_some());
    }

    #[test]
    fn durable_fallback_follows_the_effective_primary_and_discovery_policy() {
        let default = Path::new("/runtime/fl-wire-routes.json");
        let legacy = PathBuf::from("/home/fixture/.cache/agent-bus/routes.json");
        let custom = resolve_routes_path(
            None,
            Some(Path::new("/custom/routes.json").as_os_str()),
            None,
        );
        assert_eq!(
            select_legacy_fallback(default, default, Some(legacy.clone()), true),
            Some(legacy.clone())
        );
        assert_eq!(
            select_legacy_fallback(&custom, default, Some(legacy.clone()), true),
            None
        );
        assert_eq!(
            select_legacy_fallback(default, default, Some(legacy), false),
            None
        );
    }

    #[test]
    fn claude_cmdline_uses_the_first_selector_with_transcript_persona_evidence() {
        let tmp = TempDir::new().unwrap();
        let project = tmp.path().join(".claude/projects/project");
        fs::create_dir_all(&project).unwrap();
        fs::write(project.join("without-persona.jsonl"), "{}\n").unwrap();
        for (file, persona) in [("matched session", "Wendy"), ("later", "Felix")] {
            let row = serde_json::json!({
                "type": "user",
                "message": {
                    "role": "user",
                    "content": format!("You are {persona} and you are an assistant on the Website project."),
                },
            });
            fs::write(project.join(format!("{file}.jsonl")), format!("{row}\n")).unwrap();
        }

        let cmdline =
            b"claude\0--session-id\0missing\0--resume\0without-persona\0--session-id\0\xff\0matched session\0--resume\0later";
        assert_eq!(
            resolve_claude_cmdline_persona(tmp.path(), cmdline).as_deref(),
            Some("wendy")
        );
    }

    #[test]
    fn hosted_session_id_match_keeps_the_stored_id_verbatim() {
        let route = VendorRoute::Codex {
            thread_id: " Thread".into(),
            cwd: None,
        };
        assert_eq!(route.session_identity(), Some(("codex", "Thread")));
        assert!(!route.matches_session_id("Thread"));
        assert!(!route.matches_session_id("codex-Thread"));
        assert!(route.matches_session_id("  codex- Thread  "));

        let empty = VendorRoute::Codex {
            thread_id: String::new(),
            cwd: None,
        };
        assert_eq!(empty.session_identity(), None);
        assert!(empty.matches_session_id(" codex- "));
    }

    #[test]
    #[should_panic(expected = "never the machine's real route table")]
    fn test_code_cannot_load_the_default_route_table() {
        let _ = RouteTable::load(None);
    }

    #[test]
    #[should_panic(expected = "never the machine's real route table")]
    fn test_code_cannot_save_to_the_default_route_table() {
        let _ = RouteTable::default().save(None);
    }

    #[test]
    fn a_virtual_group_is_not_a_directory_so_its_lead_is_not_a_cwd_lead() {
        let store = MemStore::default();
        for (area, lead, project) in [
            ("council", "Cora", None),
            ("alpha", "Alma", Some("/work/alpha".to_string())),
        ] {
            store
                .upsert_area(AreaRecord {
                    area_key: area.into(),
                    name: area.into(),
                    path: project,
                    parent: None,
                    purpose: "p".into(),
                    updated_at: At::from_unix_millis(10),
                    by: "owner".into(),
                })
                .unwrap();
            store
                .register_agent(RegisterAgentArgs {
                    display_name: lead.into(),
                    email: None,
                    project: area.into(),
                    role: AgentRole::Lead,
                    extra_areas: vec![],
                    create_area: false,
                    replace: false,
                    at: At::from_unix_millis(11),
                    by: "owner".into(),
                })
                .unwrap();
        }
        // A directory that happens to be named like the group is not in it.
        assert_eq!(
            resolve_cwd_lead(Path::new("/elsewhere/council/src"), &store),
            None
        );
        // A directory-backed area is matched by name, as before.
        assert_eq!(
            resolve_cwd_lead(Path::new("/elsewhere/alpha/src"), &store).as_deref(),
            Some("alma")
        );
    }

    #[test]
    fn resolve_persona_respects_priority_and_cwd_lead_fallback() {
        let tmp = TempDir::new().unwrap();
        let store = MemStore::default();
        store
            .upsert_area(
                AreaRecord::new(
                    "FerroLoop",
                    Some("FerroLoop/".into()),
                    "Agent orchestration",
                    At::from_unix_millis(10),
                    "owner",
                )
                .unwrap(),
            )
            .unwrap();
        store
            .register_agent(RegisterAgentArgs {
                display_name: "Ferris".into(),
                email: None,
                project: "ferroloop".into(),
                role: AgentRole::Lead,
                extra_areas: vec![],
                create_area: false,
                replace: false,
                at: At::from_unix_millis(11),
                by: "owner".into(),
            })
            .unwrap();

        let proj_dir = tmp.path().join("FerroLoop").join("crates");
        fs::create_dir_all(&proj_dir).unwrap();

        // Isolated sources: no env, no host `HOME`/process probe, no routes.
        // A live agent session on the test host (its `AGENT_PERSONA`, vendor
        // session ids, or route cache) must never change these results.
        let no_env = |_: &str| -> Option<std::ffi::OsString> { None };

        // 1. Explicit flag wins
        assert_eq!(
            resolve_persona_with_sources(
                Some("Jarvis"),
                None,
                &proj_dir,
                Some(&store),
                RouteTable::default,
                &no_env,
            ),
            "jarvis"
        );

        // 2. An injected `AGENT_PERSONA` outranks the transcript and CWD lead
        let persona_env = |k: &str| -> Option<std::ffi::OsString> {
            (k == "AGENT_PERSONA").then(|| "Felix".into())
        };
        assert_eq!(
            resolve_persona_with_sources(
                None,
                None,
                &proj_dir,
                Some(&store),
                RouteTable::default,
                &persona_env,
            ),
            "felix"
        );

        // 3. Transcript scan works when explicit is None
        let transcript = tmp.path().join("transcript.jsonl");
        fs::write(&transcript, "{\"type\":\"meta\",\"agentName\":\"Kayla\"}\n").unwrap();
        assert_eq!(
            resolve_persona_with_sources(
                None,
                Some(&transcript),
                &proj_dir,
                Some(&store),
                RouteTable::default,
                &no_env,
            ),
            "kayla"
        );

        // 4. CWD project lead fallback works when neither explicit nor transcript matches
        assert_eq!(
            resolve_persona_with_sources(
                None,
                None,
                &proj_dir,
                Some(&store),
                RouteTable::default,
                &no_env,
            ),
            "ferris"
        );
    }

    #[test]
    fn route_table_discovers_claude_agy_and_codex_sessions() {
        let tmp = TempDir::new().unwrap();
        let home = tmp.path();

        // Create mock Claude session + key file
        let claude_sessions = home.join(".claude").join("sessions");
        fs::create_dir_all(&claude_sessions).unwrap();
        let sock_path = home.join("cc.sock");
        fs::write(&sock_path, "").unwrap();
        fs::write(
            claude_sessions.join("4242.json"),
            serde_json::json!({
                "name": "Sonya",
                "sessionId": "sess-123",
                "messagingSocketPath": sock_path,
            })
            .to_string(),
        )
        .unwrap();
        fs::write(
            claude_sessions.join("4242.anyhash.key"),
            "{\"peerToken\":\"secret-tok\"}",
        )
        .unwrap();
        // Auto-generated default session name should be ignored
        fs::write(
            claude_sessions.join("4243.json"),
            serde_json::json!({
                "name": "artificial-humanity-1234",
                "sessionId": "sess-ignored",
                "messagingSocketPath": sock_path,
            })
            .to_string(),
        )
        .unwrap();

        // Create mock Antigravity cli.log + brain transcript
        let agy_dir = home.join(".gemini").join("antigravity-cli");
        let conv_logs = agy_dir
            .join("brain")
            .join("conv-abc")
            .join(".system_generated")
            .join("logs");
        fs::create_dir_all(&conv_logs).unwrap();
        fs::write(
            agy_dir.join("cli.log"),
            "2026-10-24 Language server listening on random port at 54321 for HTTP\n",
        )
        .unwrap();
        fs::write(
            conv_logs.join("transcript.jsonl"),
            "{\"type\":\"USER_INPUT\",\"content\":\"You will take up residence in ArtificialHumanity.io. You will take the name of Kacey.\"}\n",
        )
        .unwrap();

        // Create mock Codex session_index.jsonl
        let codex_dir = home.join(".codex");
        fs::create_dir_all(&codex_dir).unwrap();
        fs::write(
            codex_dir.join("session_index.jsonl"),
            "{\"id\":\"thread-99\",\"agentName\":\"Kage\",\"cwd\":\"/tmp\"}\n",
        )
        .unwrap();

        // Create mock Meta Muse session file
        let muse_dir = home
            .join(".local")
            .join("share")
            .join("muse")
            .join("sessions");
        fs::create_dir_all(&muse_dir).unwrap();
        fs::write(
            muse_dir.join("muse-sess-1.jsonl"),
            "{\"session_id\":\"muse-sess-1\",\"agentName\":\"Mira\",\"cwd\":\"/tmp\"}\n",
        )
        .unwrap();

        // Create mock xAI Grok session file
        let grok_dir = home.join(".grok").join("sessions");
        fs::create_dir_all(&grok_dir).unwrap();
        fs::write(
            grok_dir.join("grok-sess-1.jsonl"),
            "{\"sessionId\":\"grok-sess-1\",\"agentName\":\"Gideon\",\"cwd\":\"/tmp\"}\n",
        )
        .unwrap();

        let mut table = RouteTable::default();
        table.discover_routes(Some(home), At::from_unix_millis(100));

        assert!(matches!(
            table.get("sonya").map(|e| &e.route),
            Some(VendorRoute::Claude {
                pid: 4242,
                key_path: Some(_),
                ..
            })
        ));
        assert!(table.get("artificial-humanity-1234").is_none());
        assert!(matches!(
            table.get("kacey").map(|e| &e.route),
            Some(VendorRoute::Agy {
                conversation_id,
                ls_address: None,
                csrf_token: None,
                ..
            }) if conversation_id == "conv-abc"
        ));
        assert!(matches!(
            table.get("kage").map(|e| &e.route),
            Some(VendorRoute::Codex { thread_id, .. }) if thread_id == "thread-99"
        ));
        assert!(matches!(
            table.get("mira").map(|e| &e.route),
            Some(VendorRoute::Muse { session_id, .. }) if session_id == "muse-sess-1"
        ));
        assert!(matches!(
            table.get("gideon").map(|e| &e.route),
            Some(VendorRoute::Grok { session_id, .. }) if session_id == "grok-sess-1"
        ));
    }

    #[test]
    fn claude_binding_uses_the_nominal_route_and_preserves_raw_fields() {
        let socket = Path::new("../run/./42.sock");
        let key = Path::new("../keys/./42.key");
        let route = VendorRoute::Claude {
            pid: 42,
            session_id: " session-42 ".into(),
            socket_path: socket.into(),
            key_path: Some(key.into()),
        };
        let binding = route.claude_binding().unwrap();
        assert_eq!(binding.raw_session_id(), " session-42 ");
        assert_eq!(binding.socket_path().as_os_str(), socket.as_os_str());
        assert_eq!(binding.key_path().unwrap().as_os_str(), key.as_os_str());
        assert_eq!(route.session_identity(), Some(("claude", "session-42")));
        assert_eq!(route.route_pid(), Some(42));

        let lookalike = VendorRoute::HostCli {
            vendor: "claude".into(),
            session_id: " session-42 ".into(),
            cwd: None,
            tmux_target: None,
            tmux_pane: None,
        };
        assert_eq!(lookalike.canonical_vendor(), route.canonical_vendor());
        assert_eq!(
            lookalike.session_identity(),
            Some(("host_cli", "session-42"))
        );
        assert_eq!(lookalike.route_pid(), None);
        assert!(lookalike.claude_binding().is_none());
    }

    #[test]
    fn claude_flat_recovery_and_checked_writer_keep_legacy_and_tagged_shapes() {
        let tmp = TempDir::new().unwrap();
        let path = tmp.path().join("routes.json");
        let at = "2026-12-03T12:00:00.000Z";
        // A positive PID above Linux's PID limit has no process record to restamp.
        let pid = 4_200_042_u32;
        let mut flat = serde_json::json!({
            "ada": {
                "vendor":"claude", "pid":pid, "session_id":" session-42 ",
                "socket_path":"../run/./42.sock", "key_path":null, "cwd":null,
                "peer_token":"discard this legacy credential", "updated_at":at,
            },
            "bea": {
                "kind":"claude", "pid":null, "session_id":null,
                "socket_path":"", "key_path":"../keys/./bea.key", "updated_at":at,
            },
        });
        let expected = serde_json::json!({
            "entries": {
                "ada": {
                    "persona":"ada", "updated_at":at,
                    "route": {
                        "kind":"claude", "pid":pid, "session_id":" session-42 ",
                        "socket_path":"../run/./42.sock",
                    },
                },
                "bea": {
                    "persona":"bea", "updated_at":at,
                    "route": {
                        "kind":"claude", "pid":0, "session_id":"",
                        "socket_path":"", "key_path":"../keys/./bea.key",
                    },
                },
            },
        });
        fs::write(&path, flat.to_string()).unwrap();
        let recovery = RouteTable::load(Some(&path));
        let checked = RouteTable::load_for_write(Some(&path)).unwrap();
        assert_eq!(serde_json::to_value(recovery).unwrap(), expected);
        assert_eq!(checked.get("bea").unwrap().route.route_pid(), None);
        assert_eq!(checked.get("bea").unwrap().route.session_identity(), None);
        checked.save(Some(&path)).unwrap();
        let persisted = serde_json::from_slice::<Value>(&fs::read(&path).unwrap()).unwrap();
        assert_eq!(persisted, expected);
        assert_eq!(
            RouteTable::load_for_write(Some(&path)).unwrap().entries,
            checked.entries,
        );

        flat["ada"]["pid"] = serde_json::json!(u64::from(u32::MAX) + 1 + u64::from(pid));
        fs::write(&path, flat.to_string()).unwrap();
        let recovery = RouteTable::load(Some(&path));
        assert_eq!(serde_json::to_value(recovery).unwrap(), expected);
        assert!(RouteTable::load_for_write(Some(&path)).is_err());

        flat["ada"]["pid"] = serde_json::json!(pid);
        flat["ada"]["socket_path"] = Value::Null;
        fs::write(&path, flat.to_string()).unwrap();
        let recovery = RouteTable::load(Some(&path));
        assert!(recovery.get("ada").is_none());
        assert!(recovery.get("bea").is_some());
        assert!(RouteTable::load_for_write(Some(&path)).is_err());
    }

    #[test]
    fn codex_binding_uses_the_nominal_route_and_preserves_raw_fields() {
        let cwd = PathBuf::from("../work/./repo");
        let route = VendorRoute::Codex {
            thread_id: " thread-9 ".into(),
            cwd: Some(cwd.clone()),
        };
        assert_eq!(
            route,
            VendorRoute::codex(" thread-9 ".into(), Some(cwd.clone()))
        );
        let binding = route.codex_binding().unwrap();
        assert_eq!(binding.raw_thread_id(), " thread-9 ");
        assert_eq!(binding.cwd().unwrap().as_os_str(), cwd.as_os_str());
        assert_eq!(route.session_identity(), Some(("codex", "thread-9")));

        let lookalike = VendorRoute::HostCli {
            vendor: "codex".into(),
            session_id: " thread-9 ".into(),
            cwd: Some(cwd),
            tmux_target: None,
            tmux_pane: None,
        };
        assert_eq!(lookalike.canonical_vendor(), route.canonical_vendor());
        assert_eq!(lookalike.session_identity(), Some(("host_cli", "thread-9")));
        assert!(lookalike.codex_binding().is_none());
    }

    #[test]
    fn codex_flat_agent_bus_row_and_tagged_route_table_keep_their_disk_shapes() {
        let tmp = TempDir::new().unwrap();
        let path = tmp.path().join("routes.json");
        let at = "2026-12-03T12:00:00.000Z";
        let mut flat = serde_json::json!({
            "ada": {
                "vendor": "codex",
                "session_id": " thread-9 ",
                "cwd": "../work/./repo",
                "updated_at": at,
                "thread_name": "human title",
                "pid": null,
                "transcript_path": null,
            },
            "bea": {"kind":"codex", "thread_id":"thread-10", "updated_at": at},
        });
        let expected = serde_json::json!({
            "entries": {
                "ada": {
                    "persona": "ada",
                    "route": {"kind":"codex", "thread_id":" thread-9 ", "cwd":"../work/./repo"},
                    "updated_at": at,
                },
                "bea": {
                    "persona": "bea",
                    "route": {"kind":"codex", "thread_id":"thread-10"},
                    "updated_at": at,
                },
            },
        });
        fs::write(&path, flat.to_string()).unwrap();
        let recovery = RouteTable::load(Some(&path));
        let checked = RouteTable::load_for_write(Some(&path)).unwrap();
        assert_eq!(serde_json::to_value(recovery).unwrap(), expected);
        checked.save(Some(&path)).unwrap();
        let persisted = serde_json::from_slice::<Value>(&fs::read(&path).unwrap()).unwrap();
        assert_eq!(persisted, expected);
        assert_eq!(
            RouteTable::load_for_write(Some(&path)).unwrap().entries,
            checked.entries
        );

        flat["ada"]["thread_id"] = serde_json::json!("different");
        fs::write(&path, flat.to_string()).unwrap();
        let recovery = RouteTable::load(Some(&path));
        assert_eq!(
            recovery.get("ada").unwrap().route.session_identity(),
            Some(("codex", "different"))
        );
        assert!(RouteTable::load_for_write(Some(&path)).is_err());

        flat["ada"]["thread_id"] = Value::Null;
        fs::write(&path, flat.to_string()).unwrap();
        let recovery = RouteTable::load(Some(&path));
        assert!(recovery.get("ada").is_none());
        assert!(recovery.get("bea").is_some());
        assert!(RouteTable::load_for_write(Some(&path)).is_err());
    }

    #[test]
    fn legacy_routes_json_preserves_updated_at_and_newer_legacy_wins_over_older_primary() {
        let tmp = TempDir::new().unwrap();
        let legacy_path = tmp.path().join("legacy-routes.json");
        fs::write(
            &legacy_path,
            serde_json::json!({
                "ferris": {
                    "vendor": "agy",
                    "conversation_id": "conv-live-new",
                    "updated_at": "2026-10-27T16:00:00Z"
                },
                "sonya": {
                    "vendor": "claude",
                    "pid": 1234,
                    "session_id": "sess-old",
                    "socket_path": "/tmp/sonya-old.sock",
                    "updated_at": "2026-10-20T00:00:00Z"
                }
            })
            .to_string(),
        )
        .unwrap();

        let mut legacy_table = RouteTable::load(Some(&legacy_path));
        let ferris_legacy = legacy_table.get("ferris").unwrap();
        let ferris_legacy_at = At::parse("2026-10-27T16:00:00.000Z").unwrap();
        assert_eq!(ferris_legacy.updated_at, ferris_legacy_at);
        assert_eq!(ferris_legacy.identity_at, None);

        let mut primary = RouteTable::default();
        primary.upsert(
            "ferris",
            VendorRoute::Agy {
                conversation_id: "conv-stale-subagent".into(),
                ls_pid: None,
                ls_address: None,
                csrf_token: None,
                agentapi_exe: None,
            },
            At::parse("2026-10-25T12:00:00.000Z").unwrap(),
        );
        primary.upsert(
            "sonya",
            VendorRoute::Claude {
                pid: 5678,
                session_id: "sess-newer".into(),
                socket_path: PathBuf::from("/tmp/sonya-newer.sock"),
                key_path: None,
            },
            At::parse("2026-10-27T15:00:00.000Z").unwrap(),
        );

        // Before revalidation, a legacy passive entry without `identity_at` cannot outrank
        // a route with known identity evidence merely via `updated_at`.
        primary.merge_newer(legacy_table.clone());
        assert!(matches!(
            primary.get("ferris").map(|e| &e.route),
            Some(VendorRoute::Agy { conversation_id, .. }) if conversation_id == "conv-stale-subagent"
        ));

        agy_registration_fixture(
            tmp.path(),
            "conv-live-new",
            "Ferris",
            ferris_legacy_at.unix_millis(),
        );
        legacy_table.discover_agy_routes(
            tmp.path(),
            false,
            &At::parse("2026-10-27T16:05:00.000Z").unwrap(),
        );
        primary.merge_newer(legacy_table);

        assert!(matches!(
            primary.get("ferris").map(|e| &e.route),
            Some(VendorRoute::Agy { conversation_id, .. }) if conversation_id == "conv-live-new"
        ));
        assert!(matches!(
            primary.get("sonya").map(|e| &e.route),
            Some(VendorRoute::Claude { session_id, .. }) if session_id == "sess-newer"
        ));
    }

    #[test]
    fn deferred_route_snapshot_yields_to_earlier_legacy_writer_and_rechecks_primary() {
        for publish_primary in [false, true] {
            let tmp = TempDir::new().unwrap();
            let legacy = tmp.path().join("a-legacy.json");
            let primary = tmp.path().join("z-primary.json");
            fs::write(
                &legacy,
                r#"{"ada":{"vendor":"codex","session_id":"legacy"}}"#,
            )
            .unwrap();
            let mut hub_legacy = Some(RouteTable::lock_registration_file(&legacy).unwrap());

            let (guards, table) = RouteTable::lock_deferred_route_files(
                &primary,
                Some(&legacy),
                RouteTable::read_writer_file,
                |path| {
                    if path == legacy.as_path() {
                        // Reproduce Hub holding the first sorted lock. Wire must
                        // yield primary before it can wait for the held legacy lock.
                        let hub_primary = fs::File::options()
                            .read(true)
                            .write(true)
                            .open(tmp.path().join("z-primary.json.registration.lock"))
                            .unwrap();
                        assert!(hub_primary.try_lock().is_ok(), "Wire kept primary locked");
                        if publish_primary {
                            fs::write(
                                &primary,
                                r#"{"ada":{"vendor":"codex","session_id":"primary"}}"#,
                            )
                            .unwrap();
                        }
                        drop(hub_primary);
                        drop(hub_legacy.take().unwrap());
                    }
                    RouteTable::lock_registration_file(path)
                },
            )
            .unwrap();

            assert!(hub_legacy.is_none());
            let expected = if publish_primary { "primary" } else { "legacy" };
            assert_eq!(
                table.get("ada").unwrap().route.session_identity(),
                Some(("codex", expected))
            );
            assert_eq!(guards._legacy.is_none(), publish_primary);
        }
    }

    #[test]
    fn writer_snapshot_accepts_complete_route_formats_and_refuses_partial_data() {
        let tmp = TempDir::new().unwrap();
        let path = tmp.path().join("routes.json");
        assert!(
            RouteTable::load_for_write(Some(&path))
                .unwrap()
                .entries
                .is_empty()
        );
        for empty in ["{}", r#"{"entries":{}}"#] {
            fs::write(&path, empty).unwrap();
            assert!(
                RouteTable::load_for_write(Some(&path))
                    .unwrap()
                    .entries
                    .is_empty()
            );
        }

        let mut typed = RouteTable::default();
        typed.upsert_explicit(
            "ada",
            VendorRoute::Codex {
                thread_id: "native-id".into(),
                cwd: None,
            },
            At::from_unix_millis(100),
        );
        for bytes in [
            serde_json::to_vec(&typed).unwrap(),
            serde_json::to_vec(&typed.entries).unwrap(),
        ] {
            fs::write(&path, bytes).unwrap();
            assert_eq!(
                RouteTable::load_for_write(Some(&path)).unwrap().entries,
                typed.entries
            );
        }
        fs::write(
            &path,
            r#"{"Ada":{"vendor":"codex","session_id":"native-id"}}"#,
        )
        .unwrap();
        let legacy = RouteTable::load_for_write(Some(&path)).unwrap();
        assert_eq!(
            legacy.get("ada").unwrap().route,
            typed.get("ada").unwrap().route
        );

        for damaged in [
            "",
            "[]",
            r#"{"entries":{"ada":null}}"#,
            r#"{"ada":{"vendor":"codex","session_id":"id"},"other":{"vendor":"unknown"}}"#,
            r#"{"ada":{"vendor":"codex","session_id":"id"},"Ada":{"vendor":"codex","session_id":"other"}}"#,
            r#"{"entries":{},"entries":{}}"#,
        ] {
            fs::write(&path, damaged).unwrap();
            let error = RouteTable::load_for_write(Some(&path)).unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::InvalidData, "{damaged}");
            assert_eq!(fs::read_to_string(&path).unwrap(), damaged);
        }

        fs::remove_file(&path).unwrap();
        fs::create_dir(&path).unwrap();
        assert_eq!(
            RouteTable::load_for_write(Some(&path)).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
    }

    #[test]
    fn writer_snapshot_preserves_flat_entries_persona_and_canonicalizes_aliases() {
        let tmp = TempDir::new().unwrap();
        let path = tmp.path().join("routes.json");
        let mut typed_entry = serde_json::json!({
            "persona": "Entries",
            "route": {"kind": "codex", "thread_id": "native-id", "cwd": null},
            "updated_at": At::from_unix_millis(100),
            "identity_at": null,
            "explicit": true,
            "hosted_id": "codex:entries",
            "hydration_generation": "hydration-1",
            "registered_hosted_native_id": "native-id",
            "pid_start_time": null,
        });
        let expected: RouteEntry = serde_json::from_value(typed_entry.clone()).unwrap();
        for snapshot in [
            serde_json::json!({"entries": typed_entry}),
            serde_json::json!({"entries": {"Entries": typed_entry}}),
        ] {
            fs::write(&path, serde_json::to_vec(&snapshot).unwrap()).unwrap();
            let mut table = RouteTable::load_for_write(Some(&path)).unwrap();
            assert_eq!(table.get("entries"), Some(&expected));
            table.upsert_explicit(
                "ENTRIES",
                VendorRoute::Codex {
                    thread_id: "new-native-id".into(),
                    cwd: None,
                },
                At::from_unix_millis(200),
            );
            table.save(Some(&path)).unwrap();
            let saved = RouteTable::load_for_write(Some(&path)).unwrap();
            assert_eq!(saved.entries.len(), 1);
            assert!(matches!(
                &saved.get("entries").unwrap().route,
                VendorRoute::Codex { thread_id, .. } if thread_id == "new-native-id"
            ));
        }

        fs::write(
            &path,
            br#"{"entries":{"vendor":"codex","session_id":"native-id","cwd":null}}"#,
        )
        .unwrap();
        let legacy = RouteTable::load_for_write(Some(&path)).unwrap();
        assert_eq!(legacy.get("entries").unwrap().route, expected.route);
        assert!(!legacy.get("entries").unwrap().explicit);

        typed_entry["explicit"] = Value::Bool(false);
        fs::write(
            &path,
            serde_json::to_vec(&serde_json::json!({"Entries": typed_entry})).unwrap(),
        )
        .unwrap();
        let typed_flat = RouteTable::load_for_write(Some(&path)).unwrap();
        assert!(!typed_flat.get("entries").unwrap().explicit);
    }

    #[test]
    fn legacy_flat_native_routes_preserve_fields_and_reject_ambiguous_writes() {
        let tmp = TempDir::new().unwrap();
        let path = tmp.path().join("routes.json");
        let valid = serde_json::json!({
            "ada": {
                "vendor": "agy", "conversation_id": " live-id ", "ls_pid": 0,
                "ls_address": " localhost:8080 ", "csrf_token": " fixture token ",
                "agentapi_exe": "../bin/./agentapi", "cwd": "unused",
            },
            "bea": {
                "vendor": "grok", "session_id": " grok-id ", "sessionId": " grok-id ",
                "cwd": "../work/./grok", "tmux_target": " bea:grok ", "tmux_pane": "\t%1 ",
                "pid": 0, "grok_exe": "unused", "transcript_path": null, "tmux_session": "unused",
            },
            "cy": {
                "vendor": "muse", "sessionId": " muse-id ", "cwd": "../work/./muse",
                "tmux_target": " muse:cy ", "tmux_pane": " \t ", "pid": 0,
                "muse_exe": "unused", "transcript_path": null, "tmux_session": "unused",
                "tmux_window": null, "socket_path": null,
            },
        });
        let expected = serde_json::json!({
            "ada": {
                "kind": "agy", "conversation_id": " live-id ", "ls_pid": 0,
                "ls_address": " localhost:8080 ", "csrf_token": " fixture token ",
                "agentapi_exe": "../bin/./agentapi",
            },
            "bea": {
                "kind": "grok", "session_id": " grok-id ", "cwd": "../work/./grok",
                "tmux_target": "bea:grok", "tmux_pane": "%1",
            },
            "cy": {
                "kind": "muse", "session_id": " muse-id ", "cwd": "../work/./muse",
                "tmux_target": "muse:cy",
            },
        });
        let bytes = valid.to_string();
        fs::write(&path, &bytes).unwrap();
        let recovered =
            RouteTable::decode_legacy_route_file(&serde_json::from_str(&bytes).unwrap()).unwrap();
        let checked = RouteTable::read_writer_file(&path)
            .unwrap()
            .expect("the fixture wrote the route file");
        assert_eq!(recovered.entries, checked.entries);
        for (persona, route) in expected.as_object().unwrap() {
            assert_eq!(
                serde_json::to_value(&checked.get(persona).unwrap().route).unwrap(),
                *route
            );
        }

        for (persona, field, value, survives_recovery) in [
            (
                "ada",
                "ls_pid",
                serde_json::json!(u64::from(u32::MAX) + 1),
                true,
            ),
            (
                "bea",
                "sessionId",
                serde_json::json!("conflicting alias"),
                true,
            ),
            ("bea", "session_id", Value::Null, false),
            ("cy", "session_id", serde_json::json!(42), false),
            (
                "cy",
                "pid",
                serde_json::json!(u64::from(u32::MAX) + 1),
                true,
            ),
        ] {
            let mut malformed = valid.clone();
            malformed[persona][field] = value;
            let bytes = malformed.to_string();
            let recovered =
                RouteTable::decode_legacy_route_file(&serde_json::from_str(&bytes).unwrap())
                    .unwrap();
            if survives_recovery {
                let route = &recovered.get(persona).unwrap().route;
                assert_eq!(serde_json::to_value(route).unwrap(), expected[persona]);
            } else {
                assert!(recovered.get(persona).is_none());
            }
            fs::write(&path, &bytes).unwrap();
            assert_eq!(
                RouteTable::read_writer_file(&path).unwrap_err().kind(),
                io::ErrorKind::InvalidData,
            );
            assert_eq!(fs::read_to_string(&path).unwrap(), bytes);
        }
    }

    #[test]
    fn writer_snapshot_refuses_unsupported_formats_and_ambiguous_typed_rows() {
        let tmp = TempDir::new().unwrap();
        let path = tmp.path().join("routes.json");
        let ada = serde_json::json!({
            "persona": "ada",
            "route": {"kind": "codex", "thread_id": "ada-thread"},
            "updated_at": At::from_unix_millis(100),
        });
        let mut grace = ada.clone();
        grace["persona"] = Value::String("grace".into());
        let mut same_persona = grace.clone();
        same_persona["persona"] = Value::String("ADA".into());
        let mut extra_entry_field = ada.clone();
        extra_entry_field["new_registration_field"] = Value::Null;
        let mut extra_route_field = ada.clone();
        extra_route_field["route"]["new_route_field"] = Value::Bool(true);
        let mut incomplete_typed = ada.clone();
        incomplete_typed["route"] = Value::Null;
        incomplete_typed["vendor"] = Value::String("codex".into());
        incomplete_typed["thread_id"] = Value::String("legacy-thread".into());

        for snapshot in [
            serde_json::json!({
                "entries": {"ada": ada},
                "grace": {"vendor": "codex", "thread_id": "saved"},
            }),
            serde_json::json!({"entries": {"ada": ada}, "format_version": 2}),
            serde_json::json!({"entries": {"ada": ada, "ADA": grace}}),
            serde_json::json!({"ada": ada, "ADA": grace}),
            serde_json::json!({"entries": {"ada": ada, "grace": same_persona}}),
            serde_json::json!({"ada": ada, "grace": same_persona}),
            serde_json::json!({"entries": {"other": ada}}),
            serde_json::json!({"entries": {"ada": extra_entry_field}}),
            serde_json::json!({"ada": extra_route_field}),
            serde_json::json!({"ada": incomplete_typed}),
        ] {
            let bytes = serde_json::to_vec_pretty(&snapshot).unwrap();
            fs::write(&path, &bytes).unwrap();
            let error = RouteTable::load_for_write(Some(&path)).unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::InvalidData, "{snapshot}");
            assert_eq!(fs::read(&path).unwrap(), bytes);
        }
    }

    #[test]
    fn discover_agy_routes_keeps_unverified_saved_pairs_separate() {
        let tmp = TempDir::new().unwrap();
        let home = tmp.path();
        agy_registration_fixture(home, "conv-kayla", "Kayla", 100);
        agy_registration_fixture(home, "conv-ferris", "Ferris", 100);
        let agy_dir = home.join(".gemini").join("antigravity-cli");
        fs::create_dir_all(agy_dir.join("brain")).unwrap();
        fs::write(
            agy_dir.join("cli.log"),
            "I1028 17:44:33.477185 107 server.go:766] Language server listening on random port at 45143 for HTTPS (gRPC)\n\
             I1028 17:44:33.477218 107 server.go:774] Language server listening on random port at 41547 for HTTP\n",
        )
        .unwrap();

        let mut table = RouteTable::default();
        // Pre-reboot stale entry for kayla (alphabetically earlier or older timestamp)
        table.upsert(
            "kayla",
            VendorRoute::Agy {
                conversation_id: "conv-kayla".into(),
                ls_pid: None,
                ls_address: Some("localhost:36313".into()),
                csrf_token: Some("stale-csrf-pre-reboot".into()),
                agentapi_exe: None,
            },
            At::parse("2026-10-28T15:00:00.000Z").unwrap(),
        );
        // Post-reboot refreshed entry for ferris with newer updated_at and new csrf_token
        table.upsert(
            "ferris",
            VendorRoute::Agy {
                conversation_id: "conv-ferris".into(),
                ls_pid: None,
                ls_address: Some("localhost:41547".into()),
                csrf_token: Some("fresh-csrf-post-reboot".into()),
                agentapi_exe: None,
            },
            At::parse("2026-10-28T17:50:00.000Z").unwrap(),
        );

        table.discover_agy_routes(home, true, &At::parse("2026-10-28T17:55:00.000Z").unwrap());

        for (persona, address, token) in [
            ("kayla", "localhost:36313", "stale-csrf-pre-reboot"),
            ("ferris", "localhost:41547", "fresh-csrf-post-reboot"),
        ] {
            assert!(matches!(
                table.get(persona).map(|entry| &entry.route),
                Some(VendorRoute::Agy {
                    ls_pid: None,
                    ls_address: Some(saved_address),
                    csrf_token: Some(saved_token),
                    ..
                }) if saved_address == address && saved_token == token
            ));
        }
    }

    #[test]
    fn a_passive_claude_scan_does_not_replace_an_explicit_codex_binding() {
        let home = TempDir::new().unwrap();
        let sessions = home.path().join(".claude/sessions");
        fs::create_dir_all(&sessions).unwrap();
        fs::write(sessions.join("4242.json"), serde_json::json!({
            "name":"ada", "sessionId":"old-claude", "messagingSocketPath":home.path().join("old.sock")
        }).to_string()).unwrap();
        let route = VendorRoute::Codex {
            thread_id: "new-codex".into(),
            cwd: None,
        };
        let mut table = RouteTable::default();
        table.upsert_explicit("ada", route.clone(), At::from_unix_millis(1));
        table.discover_routes(Some(home.path()), At::from_unix_millis(2));
        assert_eq!(table.get("ada").map(|entry| &entry.route), Some(&route));
    }

    #[test]
    fn same_vendor_discovery_refreshes_and_preserves_explicit_binding() {
        let mut table = RouteTable::default();
        table.upsert_explicit(
            "ada",
            VendorRoute::Codex {
                thread_id: "old".into(),
                cwd: None,
            },
            At::from_unix_millis(1),
        );
        table.upsert_discovered(
            "ada",
            VendorRoute::Codex {
                thread_id: "new".into(),
                cwd: None,
            },
            2,
            &At::from_unix_millis(2),
        );
        let entry = table.get("ada").unwrap();
        assert!(entry.explicit);
        assert!(matches!(&entry.route, VendorRoute::Codex { thread_id, .. } if thread_id == "new"));
        let encoded = serde_json::to_string(&table).unwrap();
        let restored: RouteTable = serde_json::from_str(&encoded).unwrap();
        assert!(restored.get("ada").unwrap().explicit);
    }

    #[test]
    fn legacy_route_without_explicit_marker_still_loads() {
        let raw = serde_json::json!({"entries":{"ada":{"persona":"ada","route":{"kind":"codex","thread_id":"old"},"updated_at":At::from_unix_millis(1)}}});
        let table: RouteTable = serde_json::from_value(raw).unwrap();
        assert!(!table.get("ada").unwrap().explicit);
    }

    #[test]
    fn claude_session_name_source_and_tmux_evidence_preserve_persona_selection() {
        let home = TempDir::new().unwrap();
        let known = |name: &str| name == "riley";
        let resolve = |source: Value, tmux: Value| {
            let record = serde_json::json!({
                "name": "Taylor",
                "nameSource": source,
                "tmux": tmux,
            });
            resolve_claude_session_persona(home.path(), &record, None, &known)
        };
        for source in [
            Value::Null,
            serde_json::json!(42),
            serde_json::json!(""),
            serde_json::json!("Derived"),
            serde_json::json!("derived "),
            serde_json::json!("other"),
        ] {
            assert_eq!(
                resolve(source, serde_json::json!("Riley:@1.%2")).as_deref(),
                Some("taylor")
            );
        }
        for (tmux, expected) in [
            (serde_json::json!("Riley:@1.%2:extra"), Some("riley")),
            (serde_json::json!("Riley"), Some("riley")),
            (serde_json::json!(":Riley"), None),
            (serde_json::json!("Unknown:Riley"), None),
            (Value::Null, None),
        ] {
            assert_eq!(
                resolve(serde_json::json!("derived"), tmux).as_deref(),
                expected
            );
        }
    }

    #[test]
    fn discover_claude_routes_ignores_derived_name_and_resolves_from_project_transcript() {
        let tmp = TempDir::new().unwrap();
        let home = tmp.path();

        let claude_sessions = home.join(".claude").join("sessions");
        fs::create_dir_all(&claude_sessions).unwrap();
        let sock_path = home.join("cc.sock");
        fs::write(&sock_path, "").unwrap();
        let key_path = claude_sessions.join("1419565.deadbeef.key");
        fs::write(&key_path, r#"{"peerToken":"tok-login"}"#).unwrap();

        // 1. Derived session from `claude login` with no agent transcript should be ignored
        fs::write(
            claude_sessions.join("1419565.json"),
            serde_json::json!({
                "pid": 1419565,
                "name": "lmcfarlin-e6",
                "nameSource": "derived",
                "sessionId": "2d86ba53-a2a1-41e0-8ee9-88dc0acbb997",
                "messagingSocketPath": sock_path,
            })
            .to_string(),
        )
        .unwrap();

        // 2. Derived session with a matching ~/.claude/projects/<proj>/<sessionId>.jsonl transcript resolves persona
        let key_path_wendy = claude_sessions.join("1419566.deadbeef.key");
        fs::write(&key_path_wendy, r#"{"peerToken":"tok-wendy"}"#).unwrap();
        fs::write(
            claude_sessions.join("1419566.json"),
            serde_json::json!({
                "pid": 1419566,
                "name": "artificialhumanity-a1",
                "nameSource": "derived",
                "sessionId": "wendy-session-uuid",
                "messagingSocketPath": sock_path,
            })
            .to_string(),
        )
        .unwrap();
        let proj_dir = home
            .join(".claude")
            .join("projects")
            .join("-home-lmcfarlin-Projects-Artificial-Humanity-ArtificialHumanity-io");
        fs::create_dir_all(&proj_dir).unwrap();
        // Login transcript with Claude Code attachment containing "You will be notified when it exits"
        fs::write(
            proj_dir.join("2d86ba53-a2a1-41e0-8ee9-88dc0acbb997.jsonl"),
            r#"{"type":"attachment","attachment":{"type":"prompt_snapshot","systemPrompt":["You will be notified when it exits — do not poll its output file while waiting."]}}"#,
        )
        .unwrap();
        fs::write(
            proj_dir.join("wendy-session-uuid.jsonl"),
            concat!(
                r#"{"type":"attachment","attachment":{"type":"prompt_snapshot","systemPrompt":["You will be notified when it exits."]}}"#,
                "\n",
                r#"{"type":"user","message":{"role":"user","content":"You are Wendy and you are an assistant on the Website project."}}"#
            ),
        )
        .unwrap();

        let mut table = RouteTable::default();
        // Pre-populate stale derived route key to verify it is evicted and not reused
        table.upsert(
            "lmcfarlin-e6",
            VendorRoute::Claude {
                pid: 1419565,
                session_id: "2d86ba53-a2a1-41e0-8ee9-88dc0acbb997".into(),
                socket_path: sock_path.clone(),
                key_path: Some(key_path.clone()),
            },
            At::parse("2026-10-29T00:48:00.000Z").unwrap(),
        );
        table.discover_routes(Some(home), At::parse("2026-10-29T00:50:00.000Z").unwrap());

        assert!(
            table.get("lmcfarlin-e6").is_none(),
            "derived session without transcript must not register as a persona"
        );
        assert!(
            table.get("notified").is_none(),
            "attachment prompt_snapshot 'You will be notified' must not resolve as a persona"
        );
        assert!(matches!(
            table.get("wendy").map(|e| &e.route),
            Some(VendorRoute::Claude {
                pid: 1419566,
                session_id,
                ..
            }) if session_id == "wendy-session-uuid"
        ));
    }

    #[cfg(unix)]
    #[test]
    fn claude_route_identity_continues_after_an_existing_transcript_without_persona() {
        use std::os::unix::fs::symlink;

        const RAW_ID: &str = "  legacy-session-id  ";
        let tmp = TempDir::new().unwrap();
        let home = tmp.path();
        let sessions = home.join(".claude/sessions");
        let projects = home.join(".claude/projects");
        fs::create_dir_all(&sessions).unwrap();
        for name in ["first", "second"] {
            fs::create_dir_all(projects.join(name)).unwrap();
        }
        let candidates: Vec<_> = fs::read_dir(&projects)
            .unwrap()
            .map(|entry| {
                entry
                    .unwrap()
                    .path()
                    .join(format!("{}.jsonl", RAW_ID.trim()))
            })
            .collect();
        fs::write(&candidates[0], "{}\n").unwrap();
        let transcript = home.join("transcript.jsonl");
        symlink(&transcript, &candidates[1]).unwrap();
        fs::write(
            sessions.join("004242.json"),
            serde_json::json!({
                "pid": 1,
                "name": "derived",
                "nameSource": "derived",
                "sessionId": RAW_ID,
                "messagingSocketPath": home.join("unused.sock"),
            })
            .to_string(),
        )
        .unwrap();
        let declaration = r#"{"type":"user","message":{"role":"user","content":"You are Riley and you are an assistant on the Website project."}}"#;
        let discover = |prefix_lines| {
            fs::write(
                &transcript,
                format!("{}{declaration}\n", "{}\n".repeat(prefix_lines)),
            )
            .unwrap();
            let mut table = RouteTable::default();
            table.discover_claude_routes(home, false, &At::from_unix_millis(100));
            table
        };
        assert!(
            discover(100).get("riley").is_none(),
            "line 101 is out of bounds"
        );
        assert!(matches!(
            discover(99).get("riley").map(|entry| &entry.route),
            Some(VendorRoute::Claude { pid: 4242, session_id, .. }) if session_id == RAW_ID
        ));
    }

    #[test]
    fn refresh_persona_reports_a_new_or_replaced_session_only_when_the_route_changed() {
        let tmp = TempDir::new().unwrap();
        let home = tmp.path();
        let sessions = home.join(".claude").join("sessions");
        fs::create_dir_all(&sessions).unwrap();
        let write_session = |pid: u32| {
            fs::write(
                sessions.join(format!("{pid}.json")),
                serde_json::json!({
                    "name": "Wendy",
                    "nameSource": "user",
                    "sessionId": format!("sess-{pid}"),
                    "messagingSocketPath": home.join(format!("{pid}.sock")),
                })
                .to_string(),
            )
            .unwrap();
        };
        let at = |ms| At::from_unix_millis(ms);
        let mut table = RouteTable::default();

        assert!(
            !table.refresh_persona("wendy", Some(home), at(10)),
            "nothing to find yet"
        );
        write_session(111);
        assert!(
            table.refresh_persona("wendy", Some(home), at(20)),
            "a new session appears"
        );
        assert!(
            !table.refresh_persona("wendy", Some(home), at(30)),
            "same route: unchanged"
        );
        fs::remove_file(sessions.join("111.json")).unwrap();
        write_session(222);
        assert!(
            table.refresh_persona("wendy", Some(home), at(40)),
            "a replaced session"
        );
        assert!(matches!(
            table.get("wendy").map(|e| &e.route),
            Some(VendorRoute::Claude { pid: 222, .. })
        ));
    }

    #[test]
    fn discover_grok_routes_resolves_nested_session_dir_and_active_sessions_json() {
        let tmp = TempDir::new().unwrap();
        let home = tmp.path();

        let grok_dir = home.join(".grok");
        let nested_session_dir = grok_dir
            .join("sessions")
            .join("%2Fhome%2Flmcfarlin%2FProjects%2FArtificial-Humanity")
            .join("01a18538-6f1a-79c2-99d2-8e8540366c72");
        fs::create_dir_all(&nested_session_dir).unwrap();

        fs::write(
            grok_dir.join("active_sessions.json"),
            serde_json::json!([
                {
                    "session_id": "01a18538-6f1a-79c2-99d2-8e8540366c72",
                    "pid": 1535066,
                    "cwd": "/home/lmcfarlin/Projects/Artificial-Humanity",
                    "opened_at": "2026-10-29T01:13:50.916892837Z"
                }
            ])
            .to_string(),
        )
        .unwrap();

        fs::write(
            nested_session_dir.join("chat_history.jsonl"),
            [
                serde_json::json!({
                    "type": "system",
                    "content": "You are Grok 4.7 released by xAI."
                })
                .to_string(),
                serde_json::json!({
                    "type": "user",
                    "synthetic_reason": "system_reminder",
                    "content": [{"type": "text", "text": "<system-reminder>\nYou are interactive.\n</system-reminder>"}]
                })
                .to_string(),
                serde_json::json!({
                    "type": "user",
                    "prompt_index": 0,
                    "content": [{"type": "text", "text": "<user_query>\nYou are Wendy. Please read agent instruction files in front of you.\n</user_query>"}]
                })
                .to_string(),
            ]
            .join("\n"),
        )
        .unwrap();

        fs::write(
            nested_session_dir.join("summary.json"),
            serde_json::json!({
                "info": {
                    "id": "01a18538-6f1a-79c2-99d2-8e8540366c72",
                    "cwd": "/home/lmcfarlin/Projects/Artificial-Humanity"
                },
                "session_summary": "Wendy registers as Website assistant to Wesley",
                "updated_at": "2026-10-29T01:18:31.323100755Z",
                "current_model_id": "grok-4.7",
                "context_window": 500000
            })
            .to_string(),
        )
        .unwrap();

        let mut table = RouteTable::default();
        table.discover_routes(Some(home), At::parse("2026-10-29T01:20:00.000Z").unwrap());

        assert!(matches!(
            table.get("wendy").map(|e| &e.route),
            Some(VendorRoute::Grok {
                session_id,
                cwd: Some(cwd),
                ..
            }) if session_id == "01a18538-6f1a-79c2-99d2-8e8540366c72"
                && cwd == Path::new("/home/lmcfarlin/Projects/Artificial-Humanity")
        ));
    }

    #[test]
    fn discover_codex_routes_resolves_nested_rollout_transcript() {
        let tmp = TempDir::new().unwrap();
        let home = tmp.path();

        let codex_dir = home.join(".codex");
        let day_dir = codex_dir
            .join("sessions")
            .join("2026")
            .join("10")
            .join("29");
        fs::create_dir_all(&day_dir).unwrap();

        fs::write(
            codex_dir.join("session_index.jsonl"),
            r#"{"id":"01a18550-1b11-7882-82b6-ea40058ed587","thread_name":"Report to Kayla","updated_at":"2026-10-29T01:40:39.621480658Z"}"#,
        )
        .unwrap();

        let rollout_path =
            day_dir.join("rollout-2026-10-29T01-39-41-01a18550-1b11-7882-82b6-ea40058ed587.jsonl");
        fs::write(
            &rollout_path,
            [
                serde_json::json!({
                    "timestamp": "2026-10-29T01:39:41.000Z",
                    "type": "session_meta",
                    "payload": {
                        "id": "01a18550-1b11-7882-82b6-ea40058ed587",
                        "cwd": "/home/lmcfarlin/Projects/Artificial-Humanity"
                    }
                })
                .to_string(),
                serde_json::json!({
                    "timestamp": "2026-10-29T01:39:41.100Z",
                    "type": "response_item",
                    "payload": {
                        "type": "message",
                        "role": "user",
                        "content": [{"type": "input_text", "text": "# AGENTS.md instructions for /home/lmcfarlin/Projects/Artificial-Humanity\n\nTake the name of <Name>"}]
                    }
                })
                .to_string(),
                serde_json::json!({
                    "timestamp": "2026-10-29T01:40:14.794Z",
                    "type": "response_item",
                    "payload": {
                        "type": "message",
                        "role": "user",
                        "content": [{"type": "input_text", "text": "You are Katie. Please review the agent instructions in front of you and note the agent registration process."}]
                    }
                })
                .to_string(),
            ]
            .join("\n"),
        )
        .unwrap();

        let mut table = RouteTable::default();
        table.discover_routes(Some(home), At::parse("2026-10-29T01:45:00.000Z").unwrap());

        assert!(matches!(
            table.get("katie").map(|e| &e.route),
            Some(VendorRoute::Codex {
                thread_id,
                cwd: Some(cwd),
            }) if thread_id == "01a18550-1b11-7882-82b6-ea40058ed587"
                && cwd == Path::new("/home/lmcfarlin/Projects/Artificial-Humanity")
        ));
    }

    fn set_mtime(path: &Path, ms: u64) {
        let file = fs::OpenOptions::new().write(true).open(path).unwrap();
        let when = std::time::SystemTime::UNIX_EPOCH + std::time::Duration::from_millis(ms);
        file.set_modified(when).unwrap();
    }

    #[test]
    fn mixed_identity_model_messages_keep_content_precedence_and_legacy_roles() {
        use serde_json::json;

        for (row, expected) in [
            (
                json!({"content":"", "message":{"content":"message"}, "payload":{
                    "content":"payload", "body":"body", "model_messages":[{"content":"model"}]
                }, "text":"text", "output":"output"}),
                "",
            ),
            (
                json!({"message":{"content":"message"}, "payload":{
                    "content":"payload", "body":"body", "model_messages":[{"content":"model"}]
                }}),
                "message",
            ),
            (
                json!({"payload":{"content":"payload", "body":"body",
                    "model_messages":[{"content":"model"}]}}),
                "payload",
            ),
            (
                json!({"payload":{"body":"body", "model_messages":[{"content":"model"}]},
                    "text":"text", "output":"output"}),
                "body",
            ),
            (
                json!({"payload_type":"other.native.event", "payload":{"model_messages":[
                    {"role":"USER", "content":["one", {"type":"input_text", "content":"two"},
                        {"type":"text", "text":"three"}, {"kind":"image", "text":"four"},
                        {"type":"text", "text":false, "content":"masked"},
                        {"type":"image", "text":"ignored block"}]},
                    {"role":"assistant", "content":"ignored role"},
                    {"role":"", "content":"ignored empty role"},
                    {"content":"five"}, {"role":4, "content":"six"}
                ]}, "text":"text", "output":"output"}),
                "one\ntwo\nthree\nfour\nfive\nsix",
            ),
            (
                json!({"payload":{"model_messages":[{"content":""}]}, "text":"text"}),
                "",
            ),
            (
                json!({"payload":{"model_messages":[{"role":"assistant", "content":"ignored"},
                    {"content":[]}]}, "text":"text", "output":"output"}),
                "text",
            ),
            (
                json!({"payload":{"model_messages":{"content":"not an array"}}, "output":"output"}),
                "output",
            ),
        ] {
            assert_eq!(row_text(&row).as_deref(), Some(expected), "{row}");
        }
    }

    #[test]
    fn scan_rejects_generic_output_identity_text() {
        for kind in ["GENERIC", "generic"] {
            for content in [
                "agent-msg register Kayla",
                "diff --git a/example b/example\n+fl wire register Kayla --replace\n",
                "Showing lines 1-20 of example\nYou are Kayla",
                "Command output:\n\"Take the name of Kayla\"\n",
            ] {
                let row = serde_json::json!({"type": kind, "content": content});
                assert_eq!(scan_text_for_persona(&row.to_string(), 50), None);
            }
        }
    }

    #[test]
    fn scan_rejects_tool_output_identity_fields_before_reading_them() {
        for kind in [
            "GENERIC",
            "generic",
            "tool_result",
            "TOOL_RESULT",
            "custom_tool_call_output",
            "function_call_output",
        ] {
            for field in ["agentName", "customTitle", "persona"] {
                let mut output = serde_json::json!({"type": kind, "content": "completed"});
                output[field] = serde_json::json!("Kayla");
                assert_eq!(scan_text_for_persona(&output.to_string(), 50), None);

                let mut wrapped = serde_json::json!({
                    "type": "response_item",
                    "payload": output,
                });
                wrapped[field] = serde_json::json!("Kayla");
                assert_eq!(scan_text_for_persona(&wrapped.to_string(), 50), None);
            }
        }
    }

    #[test]
    fn scan_preserves_codex_rollout_identity_evidence_order_and_trust() {
        use serde_json::json;

        let named = |content: &str| json!({"type": "user", "content": content});
        let response = |payload: Value| json!({"type": "response_item", "payload": payload});
        let scan = |rows: &[Value], limit| {
            let text = rows.iter().map(Value::to_string).collect::<Vec<_>>();
            scan_text_for_persona(&text.join("\n"), limit)
        };

        for kind in ["custom_tool_call", "function_call"] {
            let keys = ["input", "arguments", "args", "command"];
            let names = ["Fiona", "Feira", "Kayla", "Jarvis"];
            for (position, name) in names.into_iter().enumerate() {
                let expected = name.to_ascii_lowercase();
                let mut payload = json!({"type": kind});
                for (key, candidate) in keys.into_iter().zip(names).skip(position) {
                    payload[key] =
                        json!([false, {"nested": [null, format!("fl wire register {candidate}")]}]);
                }
                assert_eq!(
                    scan(&[response(payload.clone())], 50).as_deref(),
                    Some(expected.as_str()),
                    "{kind} registration from {}",
                    keys[position]
                );
                if position > 0 {
                    for key in &keys[..position] {
                        payload[*key] = json!([false, {"nested": [null, "pwd"]}]);
                    }
                    assert_eq!(
                        scan(&[response(payload)], 50).as_deref(),
                        Some(expected.as_str()),
                        "{kind} registration from {} after non-registration fields",
                        keys[position]
                    );
                }
            }
        }

        let first = response(json!({
            "type": "message", "role": "user", "content": [{"type": "input_text", "text": "You are Fiona"}]
        }));
        for preamble in [
            "# AGENTS.md instructions for fixture",
            "<environment_context>",
            "<INSTRUCTIONS>",
            "<permissions instructions>",
            "<user_shell_command>",
        ] {
            let row = response(json!({
                "type": "message", "role": "user", "content": format!(" {preamble}\nfl wire register Kayla")
            }));
            assert_eq!(scan(&[first.clone(), row], 50).as_deref(), Some("fiona"));
        }

        for content in [
            "\t<instructions>\nfl wire register Kayla",
            "quoted <INSTRUCTIONS>\nfl wire register Kayla",
            "# AGENTS.md instructions for\nfl wire register Kayla",
        ] {
            let row = response(json!({"type": "message", "role": "user", "content": content}));
            assert_eq!(scan(&[first.clone(), row], 50).as_deref(), Some("kayla"));
        }

        for kind in [
            "custom_tool_call_output",
            "function_call_output",
            "tool_result",
            "TOOL_RESULT",
            "GENERIC",
            "generic",
        ] {
            let top =
                json!({"type": kind, "agentName": "Kayla", "content": "fl wire register Kayla"});
            let nested = json!({
                "type": "response_item", "persona": "Kayla", "content": "fl wire register Kayla",
                "payload": {"type": kind, "input": "fl wire register Kayla"}
            });
            assert_eq!(
                scan(&[first.clone(), top, nested], 50).as_deref(),
                Some("fiona")
            );
        }

        for payload in [
            json!(null),
            json!(true),
            json!({"type": 42, "role": "user", "content": "fl wire register Kayla"}),
            json!({"type": "message", "role": "User", "content": "fl wire register Kayla"}),
            json!({"type": "message", "role": true, "content": "fl wire register Kayla"}),
            json!({"type": "message", "role": "user", "content": [null, 7]}),
            json!({"type": "function_call", "input": [false, {"nested": null}], "function": {"arguments": "fl wire register Kayla"}}),
        ] {
            let mut row = response(payload);
            row["content"] = json!("fl wire register Kayla");
            assert_eq!(scan(&[first.clone(), row], 50).as_deref(), Some("fiona"));
        }

        let valid = response(json!({"type": "function_call", "command": "fl wire register Feira"}));
        let missing_payload = json!({"type": "response_item", "content": "fl wire register Kayla"});
        let ignored = json!({"type": "response_item", "agentName": "Jarvis"});
        let synthetic =
            json!({"type": "response_item", "synthetic_reason": null, "persona": "Kayla"});
        assert_eq!(
            scan(&[first.clone(), valid.clone()], 1).as_deref(),
            Some("fiona")
        );
        assert_eq!(
            scan(&[first.clone(), valid.clone()], 2).as_deref(),
            Some("feira")
        );
        assert_eq!(
            scan(&[first.clone(), missing_payload], 50).as_deref(),
            Some("fiona")
        );
        assert_eq!(
            scan(&[first.clone(), valid, ignored, synthetic], 50).as_deref(),
            Some("jarvis")
        );

        let generic = json!({"type": ["response_item"], "content": "fl wire register Kayla"});
        let non_envelope = json!({
            "content": "fl wire register Feira", "payload": {"type": "function_call_output"}
        });
        assert_eq!(
            scan(&[first.clone(), generic], 50).as_deref(),
            Some("kayla")
        );
        assert_eq!(
            scan(&[first, non_envelope, named("You are Jarvis")], 50).as_deref(),
            Some("feira")
        );
    }

    #[test]
    fn scan_preserves_agy_bootstrap_and_command_input_despite_output_identity() {
        for legitimate in [
            serde_json::json!({
                "type": "USER_INPUT",
                "content": "Take the name of Fiona and take up residence as the assistant.",
            }),
            serde_json::json!({
                "type": "PLANNER_RESPONSE",
                "tool_calls": [{
                    "name": "run_command",
                    "args": {"CommandLine": "fl wire register Fiona --project ferroloop --role assistant --replace"},
                }],
            }),
        ] {
            let text = [
                legitimate.to_string(),
                serde_json::json!({
                    "type": "GENERIC",
                    "content": "diff --git a/example b/example\n+agent-msg register Kayla\n",
                    "persona": "Kayla",
                })
                .to_string(),
                serde_json::json!({
                    "type": "response_item",
                    "agentName": "Kayla",
                    "payload": {"type": "generic", "content": "You are Kayla"},
                })
                .to_string(),
            ]
            .join("\n");
            assert_eq!(scan_text_for_persona(&text, 50).as_deref(), Some("fiona"));
        }
    }

    #[test]
    fn scan_ignores_tool_output_subagents_and_read_file_dumps() {
        let tmp = TempDir::new().unwrap();
        let sub = tmp.path().join("sub.jsonl");
        fs::write(
            &sub,
            [
                serde_json::json!({
                    "type": "system",
                    "content": "You are a Grok Build subagent. Read the file and report."
                })
                .to_string(),
                serde_json::json!({
                    "type": "tool_result",
                    "content": "AGENT_PERSONA=katie\nYou are Katie"
                })
                .to_string(),
            ]
            .join("\n"),
        )
        .unwrap();
        assert!(scan_transcript_for_persona(&sub, 50).is_none());

        let tools = tmp.path().join("tools.jsonl");
        fs::write(
            &tools,
            [
                serde_json::json!({
                    "type": "tool_result",
                    "content": "agent-msg register Katie <katie@example.com>"
                })
                .to_string(),
                serde_json::json!({
                    "type": "custom_tool_call_output",
                    "output": "You are Penelope"
                })
                .to_string(),
                serde_json::json!({
                    "type": "GENERIC",
                    "content": "Showing lines 1-20 of discovery.rs\nAGENT_PERSONA=katie"
                })
                .to_string(),
            ]
            .join("\n"),
        )
        .unwrap();
        assert!(scan_transcript_for_persona(&tools, 50).is_none());

        let generic = tmp.path().join("generic.jsonl");
        fs::write(
            &generic,
            serde_json::json!({
                "type": "GENERIC",
                "content": "agent-msg register Wesley"
            })
            .to_string(),
        )
        .unwrap();
        assert_eq!(scan_transcript_for_persona(&generic, 20), None);

        let assistant = tmp.path().join("assistant.jsonl");
        fs::write(
            &assistant,
            serde_json::json!({
                "type": "assistant",
                "tool_calls": [{
                    "function": {"arguments": "agent-msg register Penelope"}
                }]
            })
            .to_string(),
        )
        .unwrap();
        assert_eq!(
            scan_transcript_for_persona(&assistant, 20).as_deref(),
            Some("penelope")
        );

        let planner = tmp.path().join("planner.jsonl");
        fs::write(
            &planner,
            serde_json::json!({
                "type": "PLANNER_RESPONSE",
                "content": "You are Sonya. Continue the review."
            })
            .to_string(),
        )
        .unwrap();
        assert_eq!(
            scan_transcript_for_persona(&planner, 20).as_deref(),
            Some("sonya")
        );

        let planner_cmd = tmp.path().join("planner-cmd.jsonl");
        fs::write(
            &planner_cmd,
            serde_json::json!({
                "type": "PLANNER_RESPONSE",
                "tool_calls": [{
                    "name": "run_command",
                    "arguments": {"cmd": "agent-msg register Katie"}
                }]
            })
            .to_string(),
        )
        .unwrap();
        assert_eq!(
            scan_transcript_for_persona(&planner_cmd, 20).as_deref(),
            Some("katie")
        );

        let codex_call = tmp.path().join("codex-call.jsonl");
        fs::write(
            &codex_call,
            serde_json::json!({
                "type": "response_item",
                "payload": {
                    "type": "custom_tool_call",
                    "name": "exec",
                    "input": "agent-msg register Wesley"
                }
            })
            .to_string(),
        )
        .unwrap();
        assert_eq!(
            scan_transcript_for_persona(&codex_call, 20).as_deref(),
            Some("wesley")
        );

        let codex_fn = tmp.path().join("codex-fn.jsonl");
        fs::write(
            &codex_fn,
            serde_json::json!({
                "type": "response_item",
                "payload": {
                    "type": "function_call",
                    "name": "shell",
                    "input": "agent-msg register Penelope"
                }
            })
            .to_string(),
        )
        .unwrap();
        assert_eq!(
            scan_transcript_for_persona(&codex_fn, 20).as_deref(),
            Some("penelope")
        );

        let codex_out = tmp.path().join("codex-out.jsonl");
        fs::write(
            &codex_out,
            serde_json::json!({
                "type": "response_item",
                "payload": {
                    "type": "custom_tool_call_output",
                    "output": "agent-msg register Katie"
                }
            })
            .to_string(),
        )
        .unwrap();
        assert!(scan_transcript_for_persona(&codex_out, 20).is_none());
    }

    #[test]
    fn scan_tail_tool_args_and_mail_never_override_head_persona() {
        let tmp = TempDir::new().unwrap();
        // Codex rollout headed Cassandra + tail tool call searching for a register command.
        let codex = tmp.path().join("codex-tail.jsonl");
        let mut lines = vec![
            serde_json::json!({"type":"response_item","payload":{"type":"message","role":"user","content":"You are Cassandra, the reviewer."}}).to_string(),
        ];
        for i in 0..60 {
            lines.push(format!("filler line {i}"));
        }
        lines.push(
            serde_json::json!({"type":"response_item","payload":{"type":"custom_tool_call","name":"exec","input":"rg -n 'fl wire register ' crates/wire"}}).to_string(),
        );
        fs::write(&codex, lines.join("\n")).unwrap();
        assert_eq!(
            scan_transcript_for_persona(&codex, 50).as_deref(),
            Some("cassandra")
        );
        // Felix headed transcript + tail mail quoting another persona's register command.
        let felix = tmp.path().join("felix-tail.jsonl");
        let mut lines = vec!["You are Felix, the builder.".to_string()];
        for i in 0..60 {
            lines.push(format!("activity line {i}"));
        }
        lines.push(
            serde_json::json!({"type":"user","content":"[fl-wire mail] quoted: fl wire register melisandre --project x"}).to_string(),
        );
        fs::write(&felix, lines.join("\n")).unwrap();
        assert_eq!(
            scan_transcript_for_persona(&felix, 50).as_deref(),
            Some("felix")
        );
        // Muse tail scan only counts hydration rows, never tool arguments.
        let muse = tmp.path().join("muse-tail.jsonl");
        let mut lines: Vec<String> = (0..60).map(|i| format!("session line {i}")).collect();
        lines.push(
            serde_json::json!({"payload_type":"runtime.tool","payload":{"input":"fl wire register melisandre"}}).to_string(),
        );
        fs::write(&muse, lines.join("\n")).unwrap();
        assert_eq!(scan_muse_transcript_for_persona(&muse, 50), None);
    }

    #[test]
    fn grok_build_subagent_session_is_not_a_route() {
        let tmp = TempDir::new().unwrap();
        let home = tmp.path();
        let session = home
            .join(".grok")
            .join("sessions")
            .join("proj")
            .join("01a18599-c714-7700-85bb-e276825a98b2");
        fs::create_dir_all(&session).unwrap();
        fs::write(
            session.join("chat_history.jsonl"),
            [
                serde_json::json!({
                    "type": "system",
                    "content": "You are a Grok Build subagent. Inspect the diff."
                })
                .to_string(),
                serde_json::json!({
                    "type": "tool_result",
                    "content": "fn test(){ let _ = \"AGENT_PERSONA=katie\"; }"
                })
                .to_string(),
            ]
            .join("\n"),
        )
        .unwrap();
        fs::write(
            session.join("summary.json"),
            serde_json::json!({
                "info": {"id": "01a18599-c714-7700-85bb-e276825a98b2"},
                "session_summary": "Katie registers from a tool result",
                "updated_at": "2026-10-29T03:00:00.000Z"
            })
            .to_string(),
        )
        .unwrap();
        let mut table = RouteTable::default();
        table.discover_routes(Some(home), At::parse("2026-10-29T04:00:00.000Z").unwrap());
        assert!(table.get("katie").is_none());
    }

    fn write_grok_summary(dir: &Path, sid: &str, extra: serde_json::Value) {
        fs::create_dir_all(dir).unwrap();
        let mut val = serde_json::json!({
            "info": {"id": sid, "cwd": "/tmp"},
            "session_summary": "Wendy registers as lead",
            "updated_at": "2026-10-29T03:00:00.000Z"
        });
        if let (Some(base), Some(add)) = (val.as_object_mut(), extra.as_object()) {
            for (k, v) in add {
                base.insert(k.clone(), v.clone());
            }
        }
        fs::write(dir.join("summary.json"), val.to_string()).unwrap();
    }

    fn grok_route_session(table: &RouteTable, persona: &str) -> Option<String> {
        match table.get(persona).map(|e| &e.route) {
            Some(VendorRoute::Grok { session_id, .. }) => Some(session_id.clone()),
            _ => None,
        }
    }

    #[test]
    fn grok_discovery_keeps_the_native_directory_and_flat_candidate_order() {
        let tmp = TempDir::new().unwrap();
        let home = tmp.path();
        let root = home.join(".grok").join("sessions");
        let write_summary = |relative_path: &str, id: &str, persona: &str| {
            write_grok_summary(
                &root.join(relative_path),
                id,
                serde_json::json!({"session_summary": format!("{persona} registers as lead")}),
            );
        };
        write_summary("top", "top-summary", "Wendy");
        write_summary("top/shadowed", "shadowed", "Wesley");
        write_summary("project/nested", "nested", "Katie");
        write_summary("project/container/deeper", "deeper", "Kate");
        write_summary("corrupt/shadowed", "also-shadowed", "Kacey");
        fs::write(root.join("corrupt/summary.json"), "invalid json").unwrap();
        fs::write(
            root.join("flat.jsonl"),
            "{\"sessionId\":\"flat-session\",\"agentName\":\"Gideon\"}\n",
        )
        .unwrap();
        fs::write(
            root.join("project/ignored.jsonl"),
            "{\"sessionId\":\"nested-file\",\"agentName\":\"Hector\"}\n",
        )
        .unwrap();

        let at = At::parse("2026-10-29T04:00:00.000Z").unwrap();
        let mut table = RouteTable::default();
        table.discover_grok_routes(home, false, &at);
        for (persona, session) in [
            ("wendy", Some("top-summary")),
            ("katie", Some("nested")),
            ("gideon", Some("flat-session")),
            ("wesley", None),
            ("kate", None),
            ("kacey", None),
            ("hector", None),
        ] {
            assert_eq!(grok_route_session(&table, persona).as_deref(), session);
        }
    }

    #[test]
    fn grok_native_candidates_follow_the_observed_read_dir_order() {
        let tmp = TempDir::new().unwrap();
        let root = tmp.path();
        for name in ["one.jsonl", "two.json", "ignored.txt"] {
            fs::write(root.join(name), "").unwrap();
        }
        for relative_path in [
            "project/first",
            "project/second",
            "session",
            "session/shadowed",
        ] {
            write_grok_summary(&root.join(relative_path), "sid", serde_json::json!({}));
        }

        let mut expected = Vec::new();
        for entry in fs::read_dir(root).unwrap() {
            let entry = entry.unwrap();
            match entry.file_name().to_str().unwrap() {
                "one.jsonl" => expected.push((entry.path(), Some("one".to_string()))),
                "two.json" => expected.push((entry.path(), Some("two".to_string()))),
                "session" => expected.push((entry.path(), None)),
                "project" => expected.extend(
                    fs::read_dir(entry.path())
                        .unwrap()
                        .map(|child| (child.unwrap().path(), None)),
                ),
                "ignored.txt" => {}
                name => panic!("unexpected fixture entry {name}"),
            }
        }
        let actual: Vec<_> = grok_route::route_candidates(root)
            .map(|candidate| match candidate {
                grok_route::RouteCandidate::FlatTranscript { path, stem } => (path, Some(stem)),
                grok_route::RouteCandidate::SessionDirectory(dir) => (dir, None),
            })
            .collect();
        assert_eq!(actual, expected);
    }

    #[test]
    fn grok_exact_session_lookup_checks_nested_directories_after_empty_top_level() {
        let tmp = TempDir::new().unwrap();
        let home = tmp.path();
        let root = home.join(".grok").join("sessions");
        let sid = "exact-session";
        let top = root.join(sid);
        let nested = root.join("project").join(sid);
        fs::create_dir_all(&top).unwrap();
        write_grok_summary(&nested, sid, serde_json::json!({}));
        fs::write(
            home.join(".grok").join("active_sessions.json"),
            serde_json::json!([{"session_id": sid, "pid": std::process::id()}]).to_string(),
        )
        .unwrap();

        assert_eq!(
            resolve_grok_pid_persona(home, std::process::id()).as_deref(),
            Some("wendy")
        );
        write_grok_summary(&top, sid, serde_json::json!({"session_kind": "headless"}));
        assert!(resolve_grok_pid_persona(home, std::process::id()).is_none());
        let transcript = top.join("chat_history.jsonl");
        assert!(grok_session_is_headless(
            home,
            "../ignored",
            Some(&transcript)
        ));
    }

    #[cfg(unix)]
    #[test]
    fn grok_route_discovery_follows_session_directory_and_file_symlinks() {
        use std::os::unix::fs::symlink;

        let tmp = TempDir::new().unwrap();
        let home = tmp.path();
        let root = home.join(".grok").join("sessions");
        let outside = home.join("elsewhere");
        fs::create_dir_all(root.join("project/linked-summary")).unwrap();
        write_grok_summary(&outside, "summary-id", serde_json::json!({}));
        symlink(&outside, root.join("linked-directory")).unwrap();
        write_grok_summary(
            &outside.join("nested"),
            "linked-summary-id",
            serde_json::json!({"session_summary": "Katie registers as lead"}),
        );
        symlink(
            outside.join("nested/summary.json"),
            root.join("project/linked-summary/summary.json"),
        )
        .unwrap();
        symlink(outside.join("missing"), root.join("dangling.jsonl")).unwrap();

        let at = At::parse("2026-10-29T04:00:00.000Z").unwrap();
        let mut table = RouteTable::default();
        table.discover_grok_routes(home, false, &at);
        assert_eq!(
            grok_route_session(&table, "wendy").as_deref(),
            Some("summary-id")
        );
        assert_eq!(
            grok_route_session(&table, "katie").as_deref(),
            Some("linked-summary-id")
        );
    }

    #[test]
    fn grok_active_sessions_keep_pid_and_discovery_selection_order() {
        let tmp = TempDir::new().unwrap();
        let home = tmp.path();
        let grok = home.join(".grok");
        let sid = "sid-active-order";
        write_grok_summary(&grok.join("sessions").join(sid), sid, serde_json::json!({}));
        let active_file = grok.join("active_sessions.json");
        let pid = std::process::id();
        let wrapped_pid = u64::from(pid) + u64::from(u32::MAX) + 1;
        let records = [
            serde_json::json!({"pid": wrapped_pid, "session_id": null, "sessionId": sid}),
            serde_json::json!({"pid": pid, "sessionId": format!(" {sid} "), "cwd": " first/./cwd "}),
            serde_json::json!({"pid": pid, "session_id": sid, "cwd": " last//cwd/../target "}),
            serde_json::json!({"pid": pid, "session_id": 42, "sessionId": sid, "cwd": "ignored"}),
        ];
        fs::write(&active_file, serde_json::to_vec(&records).unwrap()).unwrap();

        assert!(resolve_grok_pid_session(home, pid).is_none());

        let mut table = RouteTable::default();
        let at = At::parse("2026-10-29T04:00:00.000Z").unwrap();
        table.discover_grok_routes(home, false, &at);
        let VendorRoute::Grok {
            session_id, cwd, ..
        } = &table.get("wendy").unwrap().route
        else {
            panic!("expected Grok route");
        };
        assert_eq!(session_id, sid);
        assert_eq!(
            cwd.as_deref().and_then(Path::to_str),
            Some("last//cwd/../target")
        );

        fs::write(&active_file, serde_json::to_vec(&records[1..]).unwrap()).unwrap();
        let (session_id, cwd, _) = resolve_grok_pid_session(home, pid).unwrap();
        assert_eq!(session_id, sid);
        assert_eq!(cwd.as_deref().and_then(Path::to_str), Some("first/./cwd"));
    }

    #[test]
    fn headless_grok_summary_is_not_a_route_but_interactive_is() {
        let at = At::parse("2026-10-29T04:00:00.000Z").unwrap();
        // Nested (`sessions/<proj>/<sid>`), top-level and `/info/` spellings.
        for (layout, extra) in [
            ("nested", serde_json::json!({"session_kind": "headless"})),
            ("flat-dir", serde_json::json!({"session_kind": "Headless"})),
            (
                "info",
                serde_json::json!({"info": {"id": "sid-h", "cwd": "/tmp", "session_kind": "headless"}}),
            ),
        ] {
            let tmp = TempDir::new().unwrap();
            let home = tmp.path();
            let root = home.join(".grok").join("sessions");
            let dir = if layout == "flat-dir" {
                root.join("sid-h")
            } else {
                root.join("proj").join("sid-h")
            };
            write_grok_summary(&dir, "sid-h", extra);
            let mut table = RouteTable::default();
            table.discover_routes(Some(home), at.clone());
            assert!(
                table.get("wendy").is_none(),
                "{layout}: headless was routed"
            );

            // The same layout without `session_kind` is an interactive session.
            let tmp = TempDir::new().unwrap();
            let home = tmp.path();
            let root = home.join(".grok").join("sessions");
            let dir = if layout == "flat-dir" {
                root.join("sid-i")
            } else {
                root.join("proj").join("sid-i")
            };
            write_grok_summary(&dir, "sid-i", serde_json::json!({}));
            let mut table = RouteTable::default();
            table.discover_routes(Some(home), at.clone());
            assert_eq!(
                grok_route_session(&table, "wendy").as_deref(),
                Some("sid-i"),
                "{layout}: interactive session lost its route"
            );
        }
    }

    #[test]
    fn headless_grok_flat_files_are_not_routes() {
        let at = At::parse("2026-10-29T04:00:00.000Z").unwrap();
        let tmp = TempDir::new().unwrap();
        let home = tmp.path();
        let root = home.join(".grok").join("sessions");
        fs::create_dir_all(&root).unwrap();
        fs::write(
            root.join("headless-1.jsonl"),
            "{\"sessionId\":\"headless-1\",\"agentName\":\"Gideon\",\"session_kind\":\"headless\"}\n",
        )
        .unwrap();
        fs::write(
            root.join("headless-2.json"),
            serde_json::to_string_pretty(&serde_json::json!({
                "sessionId": "headless-2", "agentName": "Hector", "session_kind": "headless"
            }))
            .unwrap(),
        )
        .unwrap();
        fs::write(
            root.join("live-1.jsonl"),
            "{\"sessionId\":\"live-1\",\"agentName\":\"Iris\"}\n",
        )
        .unwrap();
        let mut table = RouteTable::default();
        table.discover_routes(Some(home), at);
        assert!(table.get("gideon").is_none());
        assert!(table.get("hector").is_none());
        assert_eq!(
            grok_route_session(&table, "iris").as_deref(),
            Some("live-1")
        );
    }

    #[test]
    fn grok_session_is_headless_finds_the_summary_by_id_or_transcript() {
        let tmp = TempDir::new().unwrap();
        let home = tmp.path();
        let root = home.join(".grok").join("sessions");
        write_grok_summary(
            &root.join("proj").join("sid-h"),
            "sid-h",
            serde_json::json!({"session_kind": "headless"}),
        );
        write_grok_summary(
            &root.join("proj").join("sid-i"),
            "sid-i",
            serde_json::json!({}),
        );
        write_grok_summary(
            &root.join("sid-top"),
            "sid-top",
            serde_json::json!({"session_kind": "headless"}),
        );
        write_grok_summary(
            &root.join("proj").join("sid-sub"),
            "sid-sub",
            serde_json::json!({"session_kind": "subagent"}),
        );
        assert!(grok_session_is_headless(home, "sid-h", None));
        assert!(grok_session_is_headless(home, "sid-top", None));
        assert!(!grok_session_is_headless(home, "sid-i", None));
        assert!(!grok_session_is_headless(home, "sid-sub", None));
        assert!(!grok_session_is_headless(home, "missing", None));
        assert!(!grok_session_is_headless(home, "", None));
        assert!(!grok_session_is_headless(home, "../proj/sid-h", None));
        // Via the directory of the transcript path, even with an unknown id.
        let chat = root.join("proj").join("sid-h").join("chat_history.jsonl");
        assert!(grok_session_is_headless(home, "other", Some(&chat)));
        let chat = root.join("proj").join("sid-i").join("chat_history.jsonl");
        assert!(!grok_session_is_headless(home, "sid-i", Some(&chat)));
    }

    #[test]
    fn headless_grok_session_does_not_resolve_a_persona_from_the_process_tree() {
        let tmp = TempDir::new().unwrap();
        let home = tmp.path();
        let sid = "01a18599-c714-7700-85bb-e276825a98b3";
        let session = home.join(".grok").join("sessions").join("proj").join(sid);
        write_grok_summary(
            &session,
            sid,
            serde_json::json!({"session_kind": "headless"}),
        );
        fs::write(
            home.join(".grok").join("active_sessions.json"),
            serde_json::json!([{"session_id": sid, "pid": std::process::id(), "cwd": "/tmp"}])
                .to_string(),
        )
        .unwrap();
        assert!(resolve_grok_pid_persona(home, std::process::id()).is_none());
        // The same session without the marker resolves.
        write_grok_summary(&session, sid, serde_json::json!({}));
        assert_eq!(
            resolve_grok_pid_persona(home, std::process::id()).as_deref(),
            Some("wendy")
        );
    }

    #[test]
    fn headless_grok_session_is_not_resolved_or_captured_as_a_route() {
        let tmp = TempDir::new().unwrap();
        let home = tmp.path();
        let sid = "01a18599-c714-7700-85bb-e276825a98b3";
        let session = home.join(".grok").join("sessions").join("proj").join(sid);
        write_grok_summary(
            &session,
            sid,
            serde_json::json!({"session_kind": "headless"}),
        );
        fs::write(
            home.join(".grok").join("active_sessions.json"),
            serde_json::json!([{"session_id": sid, "pid": std::process::id(), "cwd": "/tmp"}])
                .to_string(),
        )
        .unwrap();
        // Process-tree path.
        assert!(resolve_grok_pid_session(home, std::process::id()).is_none());
        // `GROK_SESSION_ID` path.
        assert!(grok_env_route(Some(home), sid.to_string()).is_none());
        // The same session without the marker still resolves and is captured.
        write_grok_summary(&session, sid, serde_json::json!({}));
        let (got, _, _) = resolve_grok_pid_session(home, std::process::id()).unwrap();
        assert_eq!(got, sid);
        assert!(matches!(
            grok_env_route(Some(home), sid.to_string()),
            Some(VendorRoute::Grok { session_id, .. }) if session_id == sid
        ));
        // Without a home there is nothing to consult: the session is kept.
        assert!(grok_env_route(None, sid.to_string()).is_some());
    }

    #[test]
    fn flat_json_headless_check_reads_at_most_the_cap() {
        let tmp = TempDir::new().unwrap();
        let small = tmp.path().join("small.json");
        fs::write(
            &small,
            "{\n  \"id\": \"s\",\n  \"session_kind\": \"headless\"\n}\n",
        )
        .unwrap();
        assert!(grok_route::flat_file_is_headless(&small));
        // `session_kind` sits past the cap, so it is never seen.
        let big = tmp.path().join("big.json");
        let filler = "x".repeat((1 << 20) + 1024);
        fs::write(
            &big,
            format!("{{\n  \"pad\": \"{filler}\",\n  \"session_kind\": \"headless\"\n}}\n"),
        )
        .unwrap();
        assert!(!grok_route::flat_file_is_headless(&big));
    }

    #[test]
    fn persona_source_distinguishes_named_from_inferred() {
        let tmp = TempDir::new().unwrap();
        let cwd = tmp.path();
        let none_env = |_: &str| None;
        let r = resolve_persona_traced(
            Some("Wendy"),
            None,
            cwd,
            None,
            RouteTable::default,
            &none_env,
        );
        assert_eq!(r, ("wendy".to_string(), PersonaSource::Explicit));
        let env = |k: &str| (k == "AGENT_PERSONA").then(|| std::ffi::OsString::from("Wesley"));
        let r = resolve_persona_traced(None, None, cwd, None, RouteTable::default, &env);
        assert_eq!(r, ("wesley".to_string(), PersonaSource::Env));
        let tp = cwd.join("t.jsonl");
        fs::write(
            &tp,
            "{\"type\":\"user\",\"content\":\"agent-msg register Katie\"}\n",
        )
        .unwrap();
        let r = resolve_persona_traced(None, Some(&tp), cwd, None, RouteTable::default, &none_env);
        assert_eq!(r, ("katie".to_string(), PersonaSource::Transcript));
        // Inherited vendor session id: inferred, not trusted.
        let mut routes = RouteTable::default();
        routes.upsert(
            "jarvis",
            VendorRoute::Agy {
                conversation_id: "conv-1".into(),
                ls_pid: None,
                ls_address: None,
                csrf_token: None,
                agentapi_exe: None,
            },
            At::from_unix_millis(1),
        );
        let env = |k: &str| {
            (k == "ANTIGRAVITY_CONVERSATION_ID").then(|| std::ffi::OsString::from("conv-1"))
        };
        let r = resolve_persona_traced(None, None, cwd, None, || routes, &env);
        assert_eq!(r, ("jarvis".to_string(), PersonaSource::Inferred));
        assert!(!r.1.is_trusted());
        assert!(PersonaSource::Transcript.is_trusted());
    }

    #[test]
    fn stale_historical_sessions_do_not_overwrite_a_newer_route() {
        let tmp = TempDir::new().unwrap();
        let home = tmp.path();
        let old_ms = At::parse("2026-09-16T10:40:52.000Z").unwrap().unix_millis();
        let live_at = At::parse("2026-10-29T01:42:59.000Z").unwrap();
        let agy_transcript =
            agy_registration_fixture(home, "conv-wesley", "Wesley", live_at.unix_millis());

        let day = home
            .join(".codex")
            .join("sessions")
            .join("2026")
            .join("09")
            .join("16");
        fs::create_dir_all(&day).unwrap();
        let rollout = day.join("rollout-2026-09-16T10-40-52-01a0a9ce-old.jsonl");
        fs::write(
            &rollout,
            serde_json::json!({
                "type": "response_item",
                "payload": {
                    "type": "message",
                    "role": "user",
                    "content": [{"type": "input_text", "text": "You are Wesley. Old Codex session."}]
                }
            })
            .to_string(),
        )
        .unwrap();
        set_mtime(&rollout, old_ms);

        let muse_dir = home
            .join(".local")
            .join("share")
            .join("muse")
            .join("sessions");
        fs::create_dir_all(&muse_dir).unwrap();
        let muse = muse_dir.join("old-muse.jsonl");
        fs::write(
            &muse,
            serde_json::json!({
                "type": "user",
                "content": "You are Wesley. Old Muse session."
            })
            .to_string(),
        )
        .unwrap();
        set_mtime(&muse, old_ms);

        let grok = home
            .join(".grok")
            .join("sessions")
            .join("proj")
            .join("old-grok-session");
        fs::create_dir_all(&grok).unwrap();
        let chat = grok.join("chat_history.jsonl");
        fs::write(
            &chat,
            [
                serde_json::json!({"type":"system","content":"You are Grok 4.7 released by xAI."})
                    .to_string(),
                serde_json::json!({"type":"user","content":"You are Wesley. Old Grok session."})
                    .to_string(),
            ]
            .join("\n"),
        )
        .unwrap();
        set_mtime(&chat, old_ms);

        let mut table = RouteTable::default();
        table.upsert(
            "wesley",
            VendorRoute::Agy {
                conversation_id: "conv-wesley".into(),
                ls_pid: None,
                ls_address: None,
                csrf_token: None,
                agentapi_exe: None,
            },
            live_at.clone(),
        );
        table.discover_routes(Some(home), At::parse("2026-10-29T04:00:00.000Z").unwrap());

        assert!(
            matches!(
                table.get("wesley").map(|e| &e.route),
                Some(VendorRoute::Agy { conversation_id, .. }) if conversation_id == "conv-wesley"
            ),
            "stale codex, muse, and grok files must not replace the newer route"
        );

        // An explicit Agy registration at `live_at` also survives even if its transcript mtime is 100.
        set_mtime(&agy_transcript, 100);
        let mut explicit_table = RouteTable::default();
        explicit_table.upsert_explicit("wesley", agy_route("conv-wesley"), live_at);
        explicit_table.discover_routes(Some(home), At::parse("2026-10-29T04:00:00.000Z").unwrap());
        assert!(matches!(
            explicit_table.get("wesley").map(|e| &e.route),
            Some(VendorRoute::Agy { conversation_id, .. }) if conversation_id == "conv-wesley"
        ));
    }

    #[test]
    fn inactive_grok_summary_updated_at_does_not_replace_newer_route() {
        let tmp = TempDir::new().unwrap();
        let home = tmp.path();
        let old_ms = At::parse("2026-09-16T10:40:52.000Z").unwrap().unix_millis();
        let live_at = At::parse("2026-10-29T01:42:59.000Z").unwrap();
        let agy_transcript =
            agy_registration_fixture(home, "conv-wesley", "Wesley", live_at.unix_millis());
        let summary_ms = At::parse("2026-10-29T05:00:00.000Z").unwrap().unix_millis();

        let grok = home
            .join(".grok")
            .join("sessions")
            .join("proj")
            .join("old-grok-session");
        fs::create_dir_all(&grok).unwrap();
        let chat = grok.join("chat_history.jsonl");
        fs::write(
            &chat,
            [
                serde_json::json!({"type":"system","content":"You are Grok 4.7 released by xAI."})
                    .to_string(),
                serde_json::json!({"type":"user","content":"You are Wesley. Old Grok session."})
                    .to_string(),
            ]
            .join("\n"),
        )
        .unwrap();
        let summary = grok.join("summary.json");
        fs::write(
            &summary,
            serde_json::json!({
                "info": {"id": "old-grok-session"},
                "session_summary": "Wesley registers from a rewritten summary",
                "updated_at": "2026-10-29T05:00:00.000Z"
            })
            .to_string(),
        )
        .unwrap();
        set_mtime(&summary, summary_ms);
        set_mtime(&chat, old_ms);

        let mut table = RouteTable::default();
        table.upsert(
            "wesley",
            VendorRoute::Agy {
                conversation_id: "conv-wesley".into(),
                ls_pid: None,
                ls_address: None,
                csrf_token: None,
                agentapi_exe: None,
            },
            live_at.clone(),
        );
        table.discover_routes(Some(home), At::parse("2026-10-29T06:00:00.000Z").unwrap());

        let entry = table.get("wesley").expect("existing route");
        assert!(
            matches!(
                &entry.route,
                VendorRoute::Agy { conversation_id, .. } if conversation_id == "conv-wesley"
            ),
            "inactive grok chat mtime must not lose to summary.json updated_at"
        );
        assert_eq!(entry.updated_at, live_at);

        set_mtime(&agy_transcript, 100);
        let mut explicit_table = RouteTable::default();
        explicit_table.upsert_explicit("wesley", agy_route("conv-wesley"), live_at);
        explicit_table.discover_routes(Some(home), At::parse("2026-10-29T06:00:00.000Z").unwrap());
        assert!(matches!(
            explicit_table.get("wesley").map(|e| &e.route),
            Some(VendorRoute::Agy { conversation_id, .. }) if conversation_id == "conv-wesley"
        ));
    }

    #[test]
    fn codex_index_updated_at_does_not_outstamp_older_rollout() {
        let tmp = TempDir::new().unwrap();
        let home = tmp.path();
        let old_ms = At::parse("2026-09-16T10:40:52.000Z").unwrap().unix_millis();
        let live_at = At::parse("2026-10-29T01:42:59.000Z").unwrap();
        let agy_transcript =
            agy_registration_fixture(home, "conv-wesley", "Wesley", live_at.unix_millis());
        let thread_id = "01a0a9ce-1111-7222-8333-ea40058ed587";

        let day = home
            .join(".codex")
            .join("sessions")
            .join("2026")
            .join("09")
            .join("16");
        fs::create_dir_all(&day).unwrap();
        let rollout = day.join(format!("rollout-2026-09-16T10-40-52-{thread_id}.jsonl"));
        fs::write(
            &rollout,
            [
                serde_json::json!({
                    "type": "session_meta",
                    "payload": {
                        "id": thread_id,
                        "cwd": "/tmp/old-codex"
                    }
                })
                .to_string(),
                serde_json::json!({
                    "type": "response_item",
                    "payload": {
                        "type": "message",
                        "role": "user",
                        "content": [{"type": "input_text", "text": "You are Wesley. Old Codex session."}]
                    }
                })
                .to_string(),
            ]
            .join("\n"),
        )
        .unwrap();
        set_mtime(&rollout, old_ms);

        let index = home.join(".codex").join("session_index.jsonl");
        fs::write(
            &index,
            serde_json::json!({
                "id": thread_id,
                "agentName": "Wesley",
                "updated_at": "2026-10-29T05:00:00.000Z",
                "cwd": "/tmp/fresh-index"
            })
            .to_string()
                + "\n",
        )
        .unwrap();
        set_mtime(
            &index,
            At::parse("2026-10-29T05:00:01.000Z").unwrap().unix_millis(),
        );

        let mut table = RouteTable::default();
        table.upsert(
            "wesley",
            VendorRoute::Agy {
                conversation_id: "conv-wesley".into(),
                ls_pid: None,
                ls_address: None,
                csrf_token: None,
                agentapi_exe: None,
            },
            live_at.clone(),
        );
        table.discover_routes(Some(home), At::parse("2026-10-29T06:00:00.000Z").unwrap());

        let entry = table.get("wesley").expect("existing route");
        assert!(
            matches!(
                &entry.route,
                VendorRoute::Agy { conversation_id, .. } if conversation_id == "conv-wesley"
            ),
            "index updated_at newer than the route must not beat an older rollout mtime"
        );
        assert_eq!(entry.updated_at, live_at);

        set_mtime(&agy_transcript, 100);
        let mut explicit_table = RouteTable::default();
        explicit_table.upsert_explicit("wesley", agy_route("conv-wesley"), live_at);
        explicit_table.discover_routes(Some(home), At::parse("2026-10-29T06:00:00.000Z").unwrap());
        assert!(matches!(
            explicit_table.get("wesley").map(|e| &e.route),
            Some(VendorRoute::Agy { conversation_id, .. }) if conversation_id == "conv-wesley"
        ));
    }

    #[test]
    fn resolve_grok_pid_persona_skips_subagent_summary() {
        let tmp = TempDir::new().unwrap();
        let home = tmp.path();
        let sid = "01a18599-c714-7700-85bb-e276825a98b2";
        let fake_pid = 4_000_000_001_u32;
        let session = home.join(".grok").join("sessions").join("proj").join(sid);
        fs::create_dir_all(&session).unwrap();
        fs::write(
            home.join(".grok").join("active_sessions.json"),
            serde_json::json!([{
                "session_id": sid,
                "pid": fake_pid,
                "cwd": "/tmp/proj"
            }])
            .to_string(),
        )
        .unwrap();
        fs::write(
            session.join("chat_history.jsonl"),
            serde_json::json!({
                "type": "system",
                "content": "You are a Grok Build subagent. Inspect the diff."
            })
            .to_string(),
        )
        .unwrap();
        fs::write(
            session.join("summary.json"),
            serde_json::json!({
                "info": {"id": sid},
                "session_summary": "Katie registers from a subagent summary",
                "updated_at": "2026-10-29T03:00:00.000Z"
            })
            .to_string(),
        )
        .unwrap();

        assert!(resolve_grok_pid_persona(home, fake_pid).is_none());
    }

    #[test]
    fn resolve_agy_exe_rejects_old_and_missing_paths() {
        let tmp = TempDir::new().unwrap();
        let home = tmp.path();
        let bin_dir = home.join(".local").join("bin");
        fs::create_dir_all(&bin_dir).unwrap();
        let local = bin_dir.join("agy");
        fs::write(&local, b"#!/bin/sh\n").unwrap();
        let old = bin_dir.join("agy.1710000000.old");
        fs::write(&old, b"#!/bin/sh\n").unwrap();
        let good = bin_dir.join("agy-good");
        fs::write(&good, b"#!/bin/sh\n").unwrap();
        let missing = bin_dir.join("agy-missing");

        assert_eq!(resolve_agy_exe(Some(&old), Some(&old), Some(home)), local);
        assert_eq!(resolve_agy_exe(Some(&missing), None, Some(home)), local);
        assert_eq!(resolve_agy_exe(Some(&good), Some(&old), Some(home)), good);
        assert_eq!(
            resolve_agy_exe(Some(&old), Some(&old), None),
            PathBuf::from("agy")
        );
        assert!(!agy_exe_is_usable(&old));
        assert!(!agy_exe_is_usable(&missing));
        assert!(agy_exe_is_usable(&good));
    }

    #[cfg(unix)]
    #[test]
    fn resolve_agy_exe_preserves_precedence_and_native_paths() {
        use std::os::unix::fs::{PermissionsExt, symlink};

        let tmp = TempDir::new().unwrap();
        let home = tmp.path().join(".");
        let bin = home.join(".local").join("bin");
        fs::create_dir_all(&bin).unwrap();

        let configured = bin.join("configured.OLD");
        fs::write(&configured, b"").unwrap();
        fs::set_permissions(&configured, fs::Permissions::from_mode(0o644)).unwrap();
        let env_exe = bin.join("env-agy");
        fs::write(&env_exe, b"").unwrap();
        let old = bin.join("retired.old");
        symlink(&configured, &old).unwrap();
        let dangling = bin.join("dangling");
        symlink(bin.join("missing"), &dangling).unwrap();
        let local = bin.join("agy");
        symlink(&old, &local).unwrap();

        for (configured, env_exe, expected) in [
            (
                Some(configured.as_path()),
                Some(env_exe.as_path()),
                configured.as_path(),
            ),
            (
                Some(old.as_path()),
                Some(env_exe.as_path()),
                env_exe.as_path(),
            ),
            (
                Some(bin.as_path()),
                Some(dangling.as_path()),
                local.as_path(),
            ),
        ] {
            assert_eq!(
                resolve_agy_exe(configured, env_exe, Some(&home)).as_os_str(),
                expected.as_os_str()
            );
        }

        #[cfg(target_os = "linux")]
        {
            use std::ffi::OsStr;
            use std::os::unix::ffi::OsStrExt;

            let non_utf8 = bin.join(OsStr::from_bytes(b"env-\xff.old"));
            fs::write(&non_utf8, b"").unwrap();
            assert_eq!(
                resolve_agy_exe(Some(&old), Some(&non_utf8), Some(&home)).as_os_str(),
                non_utf8.as_os_str()
            );
        }

        fs::remove_file(&local).unwrap();
        fs::create_dir(&local).unwrap();
        assert_eq!(resolve_agy_exe(None, None, Some(&home)), Path::new("agy"));
    }

    #[test]
    fn agy_ls_address_listening_requires_an_open_port() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let _listener_fixture = crate::test_isolation::register_tcp_listener(&listener).unwrap();
        let port = listener.local_addr().unwrap().port();
        assert!(agy_ls_address_listening(&format!("127.0.0.1:{port}")));
        assert!(agy_ls_address_listening(&format!("localhost:{port}")));
        // Port 1 is not an ephemeral bind target, so a parallel test cannot steal it.
        assert!(!agy_ls_address_listening("127.0.0.1:1"));
        assert!(!agy_ls_address_listening("not-a-port"));
        drop(listener);
    }

    #[test]
    fn agy_ls_port_accepts_only_addresses_that_name_this_machine() {
        for (addr, port) in [
            ("127.0.0.1:8080", 8080),
            ("localhost:8080", 8080),
            ("LOCALHOST:8080", 8080),
            ("[::1]:8080", 8080),
            (":8080", 8080),
            ("8080", 8080),
            ("  127.0.0.1:41234 ", 41234),
        ] {
            assert_eq!(agy_ls_port(addr), Some(port), "{addr}");
        }
        for addr in [
            "10.0.0.5:8080",
            "example.com:8080",
            "0.0.0.0:8080",
            "127.0.0.2:8080",
            "[fe80::1]:8080",
            "[2001:db8::1]:8080",
            "::1:8080",
            "http://localhost:8080",
            "evil.localhost:8080",
            "",
            "localhost",
            "127.0.0.1:",
            "not-a-port",
        ] {
            assert_eq!(agy_ls_port(addr), None, "{addr}");
        }
    }

    #[test]
    fn agy_ls_address_listening_ignores_a_remote_host_on_a_local_open_port() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let _listener_fixture = crate::test_isolation::register_tcp_listener(&listener).unwrap();
        let port = listener.local_addr().unwrap().port();
        assert!(agy_ls_address_listening(&format!("127.0.0.1:{port}")));
        assert!(!agy_ls_address_listening(&format!("10.0.0.5:{port}")));
        assert!(!agy_ls_address_listening(&format!("example.com:{port}")));
        drop(listener);
    }

    #[test]
    fn offline_agy_discovery_keeps_stored_pairs_separate() {
        let tmp = TempDir::new().unwrap();
        let home = tmp.path();
        let agy_dir = home.join(".gemini").join("antigravity-cli");
        fs::create_dir_all(agy_dir.join("brain")).unwrap();

        let daemon_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();

        let _daemon_listener_fixture =
            crate::test_isolation::register_tcp_listener(&daemon_listener).unwrap();
        let daemon_port = daemon_listener.local_addr().unwrap().port();
        let feira_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let _feira_listener_fixture =
            crate::test_isolation::register_tcp_listener(&feira_listener).unwrap();
        let feira_port = feira_listener.local_addr().unwrap().port();

        fs::write(
            agy_dir.join("cli.log"),
            format!("Language server listening on random port at {daemon_port} for HTTP\n"),
        )
        .unwrap();

        let feira_addr = format!("127.0.0.1:{feira_port}");
        let mut table = RouteTable::default();
        // Feira has her own standalone live language server and CSRF token.
        table.upsert_explicit(
            "feira",
            VendorRoute::Agy {
                conversation_id: "conv-feira".into(),
                ls_pid: Some(4242),
                ls_address: Some(feira_addr.clone()),
                csrf_token: Some("csrf-feira-live".into()),
                agentapi_exe: None,
            },
            At::from_unix_millis(200),
        );
        // Kayla has a dead port and stale CSRF token.
        table.upsert_explicit(
            "kayla",
            VendorRoute::Agy {
                conversation_id: "conv-kayla".into(),
                ls_pid: None,
                ls_address: Some("127.0.0.1:1".into()),
                csrf_token: Some("csrf-kayla-dead".into()),
                agentapi_exe: None,
            },
            At::from_unix_millis(100),
        );

        table.discover_agy_routes(home, false, &At::from_unix_millis(300));

        // Feira's live listening (ls_address, csrf_token) pair is preserved untouched.
        match &table.get("feira").expect("feira route").route {
            VendorRoute::Agy {
                ls_address,
                csrf_token,
                ..
            } => {
                assert_eq!(ls_address.as_deref(), Some(feira_addr.as_str()));
                assert_eq!(csrf_token.as_deref(), Some("csrf-feira-live"));
            }
            other => panic!("expected Agy route for feira, got {other:?}"),
        }

        // An offline scan has no ownership evidence and leaves the stored pair intact.
        assert!(matches!(
            table.get("kayla").map(|entry| &entry.route),
            Some(VendorRoute::Agy {
                ls_address: Some(address),
                csrf_token: Some(token),
                ..
            }) if address == "127.0.0.1:1" && token == "csrf-kayla-dead"
        ));
    }

    #[test]
    fn spinning_up_second_agy_session_does_not_rewrite_existing_agy_route_ls_address_or_csrf() {
        let tmp = TempDir::new().unwrap();
        let home = tmp.path();
        let agy_dir = home.join(".gemini").join("antigravity-cli");
        let brain_dir = agy_dir.join("brain");
        fs::create_dir_all(&brain_dir).unwrap();

        // Bind three independent local listeners:
        // 1. Remote-control daemon (33047 in live repro) with csrf `f5174f82`
        // 2. Feira's agy session (39643 in live repro) with csrf `6f09f521`
        // 3. Felix's newly spun-up agy session (42959 in live repro) with csrf `felix-csrf-42959`
        let daemon_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let _daemon_listener_fixture =
            crate::test_isolation::register_tcp_listener(&daemon_listener).unwrap();
        let daemon_port = daemon_listener.local_addr().unwrap().port();
        let daemon_addr = format!("127.0.0.1:{daemon_port}");

        let feira_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();

        let _feira_listener_fixture =
            crate::test_isolation::register_tcp_listener(&feira_listener).unwrap();
        let feira_port = feira_listener.local_addr().unwrap().port();
        let feira_addr = format!("127.0.0.1:{feira_port}");

        let felix_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();

        let _felix_listener_fixture =
            crate::test_isolation::register_tcp_listener(&felix_listener).unwrap();
        let felix_port = felix_listener.local_addr().unwrap().port();
        let felix_addr = format!("127.0.0.1:{felix_port}");

        let mut table = RouteTable::default();
        table.upsert_explicit(
            "jarvis",
            VendorRoute::Agy {
                conversation_id: "conv-jarvis-daemon".into(),
                ls_pid: Some(7701),
                ls_address: Some(daemon_addr.clone()),
                csrf_token: Some("f5174f82".into()),
                agentapi_exe: None,
            },
            At::from_unix_millis(100),
        );
        table.upsert_explicit(
            "feira",
            VendorRoute::Agy {
                conversation_id: "05729f07-2e25-43d9-a1af-90d5a5907788".into(),
                ls_pid: Some(2270049),
                ls_address: Some(feira_addr.clone()),
                csrf_token: Some("6f09f521".into()),
                agentapi_exe: None,
            },
            At::from_unix_millis(200),
        );

        // `fl agent spin-up --vendor antigravity --session Felix` registers an explicit
        // placeholder route for felix, and Felix's new agy process rotates `cli.log` to its
        // own port (42959) and creates its brain transcript.
        table.upsert_explicit(
            "felix",
            VendorRoute::Agy {
                conversation_id: "antigravity:felix".into(),
                ls_pid: Some(2667475),
                ls_address: None,
                csrf_token: None,
                agentapi_exe: None,
            },
            At::from_unix_millis(300),
        );
        fs::write(
            agy_dir.join("cli.log"),
            format!("Language server listening on random port at {felix_port} for HTTP\n"),
        )
        .unwrap();
        let felix_transcript = brain_dir
            .join("conv-felix-new")
            .join(".system_generated")
            .join("logs")
            .join("transcript.jsonl");
        fs::create_dir_all(felix_transcript.parent().unwrap()).unwrap();
        fs::write(
            &felix_transcript,
            "{\"type\":\"USER_INPUT\",\"content\":\"Take the name of Felix and take up residence in ferroloop/ as the web-developer.\"}\n",
        )
        .unwrap();
        set_mtime(&felix_transcript, 350);

        // Discovery runs before Felix executes `agent-msg register Felix`.
        table.discover_agy_routes(home, false, &At::from_unix_millis(400));

        // 1. Feira's ls_address and csrf_token must NOT be overwritten by Felix's cli.log port
        // or Jarvis's daemon csrf_token.
        match &table.get("feira").expect("feira route").route {
            VendorRoute::Agy {
                conversation_id,
                ls_pid,
                ls_address,
                csrf_token,
                ..
            } => {
                assert_eq!(conversation_id, "05729f07-2e25-43d9-a1af-90d5a5907788");
                assert_eq!(*ls_pid, Some(2270049));
                assert_eq!(ls_address.as_deref(), Some(feira_addr.as_str()));
                assert_eq!(csrf_token.as_deref(), Some("6f09f521"));
            }
            other => panic!("expected Agy route for feira, got {other:?}"),
        }

        // 2. Jarvis's daemon route must also remain untouched.
        match &table.get("jarvis").expect("jarvis route").route {
            VendorRoute::Agy {
                ls_address,
                csrf_token,
                ..
            } => {
                assert_eq!(ls_address.as_deref(), Some(daemon_addr.as_str()));
                assert_eq!(csrf_token.as_deref(), Some("f5174f82"));
            }
            other => panic!("expected Agy route for jarvis, got {other:?}"),
        }

        // 3. The transcript upgrades Felix's native ID. Endpoint and PID require
        // independent evidence for the exact conversation.
        match &table.get("felix").expect("felix route").route {
            VendorRoute::Agy {
                conversation_id,
                ls_pid,
                ls_address,
                csrf_token,
                ..
            } => {
                assert_eq!(conversation_id, "conv-felix-new");
                assert_eq!(*ls_pid, None);
                assert!(
                    ls_address.is_none(),
                    "felix must not inherit an unverified shared ls_address, got {ls_address:?}"
                );
                assert!(
                    csrf_token.is_none(),
                    "felix must not inherit jarvis's daemon csrf f5174f82 on a different port, got {csrf_token:?}"
                );
            }
            other => panic!("expected Agy route for felix, got {other:?}"),
        }

        // 4. Felix then runs `agent-msg register Felix`, recording his own paired endpoint,
        // and a subsequent discovery pass preserves all three sessions' distinct pairs.
        table.upsert_explicit(
            "felix",
            VendorRoute::Agy {
                conversation_id: "conv-felix-new".into(),
                ls_pid: None,
                ls_address: Some(felix_addr.clone()),
                csrf_token: Some("felix-csrf-42959".into()),
                agentapi_exe: None,
            },
            At::from_unix_millis(450),
        );
        table.discover_agy_routes(home, false, &At::from_unix_millis(500));

        for (persona, expected_addr, expected_csrf, expected_pid) in [
            ("jarvis", daemon_addr.as_str(), "f5174f82", Some(7701)),
            ("feira", feira_addr.as_str(), "6f09f521", Some(2270049)),
            ("felix", felix_addr.as_str(), "felix-csrf-42959", None),
        ] {
            match &table.get(persona).expect(persona).route {
                VendorRoute::Agy {
                    ls_address,
                    csrf_token,
                    ls_pid,
                    ..
                } => {
                    assert_eq!(ls_address.as_deref(), Some(expected_addr), "{persona}");
                    assert_eq!(csrf_token.as_deref(), Some(expected_csrf), "{persona}");
                    assert_eq!(*ls_pid, expected_pid, "{persona}");
                }
                other => panic!("expected Agy route for {persona}, got {other:?}"),
            }
        }
    }

    #[test]
    fn discover_agy_routes_replaces_old_or_missing_agentapi_exe() {
        let tmp = TempDir::new().unwrap();
        let home = tmp.path();
        agy_registration_fixture(home, "conv-old", "Oldie", 100);
        agy_registration_fixture(home, "conv-gone", "Gone", 100);
        agy_registration_fixture(home, "conv-kept", "Kept", 100);
        let agy_dir = home.join(".gemini").join("antigravity-cli");
        fs::create_dir_all(agy_dir.join("brain")).unwrap();
        let bin_dir = home.join(".local").join("bin");
        fs::create_dir_all(&bin_dir).unwrap();
        let local = bin_dir.join("agy");
        fs::write(&local, b"#!/bin/sh\n").unwrap();
        let old = bin_dir.join("agy.42.old");
        fs::write(&old, b"#!/bin/sh\n").unwrap();
        let missing = bin_dir.join("agy-missing");
        let good = bin_dir.join("agy-good");
        fs::write(&good, b"#!/bin/sh\n").unwrap();

        let at = At::parse("2026-10-29T12:00:00.000Z").unwrap();
        let mut stale = RouteTable::default();
        stale.upsert(
            "oldie",
            VendorRoute::Agy {
                conversation_id: "conv-old".into(),
                ls_pid: None,
                ls_address: None,
                csrf_token: None,
                agentapi_exe: Some(old),
            },
            at.clone(),
        );
        stale.upsert(
            "gone",
            VendorRoute::Agy {
                conversation_id: "conv-gone".into(),
                ls_pid: None,
                ls_address: None,
                csrf_token: None,
                agentapi_exe: Some(missing),
            },
            at.clone(),
        );
        stale.discover_routes(Some(home), At::parse("2026-10-29T12:05:00.000Z").unwrap());
        let exe_of = |table: &RouteTable, persona: &str| match &table.get(persona).unwrap().route {
            VendorRoute::Agy { agentapi_exe, .. } => agentapi_exe.clone(),
            other => panic!("expected agy route, got {other:?}"),
        };
        assert_eq!(exe_of(&stale, "oldie"), Some(local.clone()));
        assert_eq!(exe_of(&stale, "gone"), Some(local));

        let mut kept = RouteTable::default();
        kept.upsert(
            "kept",
            VendorRoute::Agy {
                conversation_id: "conv-kept".into(),
                ls_pid: None,
                ls_address: None,
                csrf_token: None,
                agentapi_exe: Some(good.clone()),
            },
            at,
        );
        kept.discover_routes(Some(home), At::parse("2026-10-29T12:05:00.000Z").unwrap());
        assert_eq!(exe_of(&kept, "kept"), Some(good));
    }

    #[test]
    fn discover_agy_routes_repairs_old_exe_when_brain_missing() {
        let tmp = TempDir::new().unwrap();
        let home = tmp.path();
        assert!(
            !home
                .join(".gemini")
                .join("antigravity-cli")
                .join("brain")
                .exists()
        );
        let bin_dir = home.join(".local").join("bin");
        fs::create_dir_all(&bin_dir).unwrap();
        let local = bin_dir.join("agy");
        fs::write(&local, b"#!/bin/sh\n").unwrap();
        let old = bin_dir.join("agy.1710000000.old");
        fs::write(&old, b"#!/bin/sh\n").unwrap();

        let mut table = RouteTable::default();
        table.upsert_explicit(
            "felicia",
            VendorRoute::Agy {
                conversation_id: "conv-felicia".into(),
                ls_pid: None,
                ls_address: None,
                csrf_token: None,
                agentapi_exe: Some(old),
            },
            At::parse("2026-10-29T12:00:00.000Z").unwrap(),
        );
        table.discover_routes(Some(home), At::parse("2026-10-29T12:05:00.000Z").unwrap());

        match &table.get("felicia").unwrap().route {
            VendorRoute::Agy { agentapi_exe, .. } => {
                assert_eq!(agentapi_exe.as_deref(), Some(local.as_path()));
            }
            other => panic!("expected agy route, got {other:?}"),
        }
    }

    #[test]
    fn discover_agy_routes_ignores_live_and_dead_unbound_cli_log_ports() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let _listener_fixture = crate::test_isolation::register_tcp_listener(&listener).unwrap();
        let live_port = listener.local_addr().unwrap().port();
        let tmp = TempDir::new().unwrap();
        let home = tmp.path();
        agy_registration_fixture(home, "conv-felicia", "Felicia", 100);
        let agy_dir = home.join(".gemini").join("antigravity-cli");
        fs::create_dir_all(agy_dir.join("brain")).unwrap();
        // Neither the bound listener nor the dead endpoint proves conversation ownership.
        fs::write(
            agy_dir.join("cli.log"),
            format!(
                "Language server listening on random port at {live_port} for HTTP\n\
                 Language server listening on random port at {live_port} for HTTPS\n\
                 Language server listening on random port at 1 for HTTP\n"
            ),
        )
        .unwrap();

        let at = At::parse("2026-10-29T18:00:00.000Z").unwrap();
        let mut table = RouteTable::default();
        table.upsert(
            "felicia",
            VendorRoute::Agy {
                conversation_id: "conv-felicia".into(),
                ls_pid: None,
                ls_address: Some("localhost:35867".into()),
                csrf_token: None,
                agentapi_exe: None,
            },
            at.clone(),
        );
        table.discover_agy_routes(home, true, &at);

        match &table.get("felicia").unwrap().route {
            VendorRoute::Agy { ls_address, .. } => assert!(ls_address.is_none()),
            other => panic!("expected agy route, got {other:?}"),
        }
        drop(listener);
    }

    fn stale_agy_route(conversation_id: &str, ls_address: &str, csrf: &str) -> VendorRoute {
        VendorRoute::Agy {
            conversation_id: conversation_id.into(),
            ls_pid: None,
            ls_address: Some(ls_address.into()),
            csrf_token: Some(csrf.into()),
            agentapi_exe: Some(PathBuf::from("/bin/sh")),
        }
    }

    fn agy_ls_address_of(table: &RouteTable, persona: &str) -> Option<String> {
        match &table.get(persona)?.route {
            VendorRoute::Agy { ls_address, .. } => ls_address.clone(),
            other => panic!("expected agy route, got {other:?}"),
        }
    }

    #[test]
    fn agy_discovery_preserves_saved_pair_and_stamp_when_owner_unavailable() {
        let tmp = TempDir::new().unwrap();
        let home = tmp.path().join("home");
        agy_registration_fixture(&home, "conv-kayla", "Kayla", 100);
        let agy_dir = home.join(".gemini").join("antigravity-cli");
        fs::create_dir_all(agy_dir.join("brain")).unwrap();
        fs::write(
            agy_dir.join("cli.log"),
            "Language server listening on random port at 41547 for HTTP\n",
        )
        .unwrap();
        let primary = tmp.path().join("fl-wire-routes.json");
        let legacy = tmp.path().join("routes.json");
        let stale = "localhost:36313";
        let save_stale = |path: &Path, stamp_ms: u64| {
            let mut table = RouteTable::default();
            table.upsert(
                "kayla",
                stale_agy_route("conv-kayla", stale, "csrf"),
                At::from_unix_millis(stamp_ms),
            );
            table.save(Some(path)).unwrap();
        };
        // The legacy agent-bus copy carries a later stamp than the primary's, with the stale
        // pre-reboot endpoint.
        save_stale(&primary, 100);
        save_stale(&legacy, 999);
        {
            let mut leg = RouteTable::load(Some(&legacy));
            leg.upsert(
                "stale-legacy-only",
                stale_agy_route("conv-stale", stale, "csrf"),
                At::from_unix_millis(999),
            );
            leg.save(Some(&legacy)).unwrap();
        }

        let mut table = RouteTable::load_with_legacy(&primary, None);
        table.discover_agy_routes(&home, true, &At::from_unix_millis(300));
        assert_eq!(agy_ls_address_of(&table, "kayla").as_deref(), Some(stale));
        assert_eq!(table.get("kayla").unwrap().updated_at.unix_millis(), 100);
        table.save(Some(&primary)).unwrap();

        let reloaded = RouteTable::load_with_legacy(&primary, Some(&legacy));
        assert_eq!(
            agy_ls_address_of(&reloaded, "kayla").as_deref(),
            Some(stale),
            "the legacy file must not win when primary exists"
        );
        assert!(
            reloaded.get("stale-legacy-only").is_none(),
            "stale entries from legacy routes.json must not merge on top of an existing primary"
        );

        let missing_primary = tmp.path().join("missing-fl-wire-routes.json");
        let fallback = RouteTable::load_with_legacy(&missing_primary, Some(&legacy));
        assert!(
            fallback.get("stale-legacy-only").is_some(),
            "missing primary must still fall back to legacy routes.json"
        );

        // A scan that changes nothing leaves the stamp alone.
        table.discover_routes(Some(&home), At::from_unix_millis(400));
        assert_eq!(table.get("kayla").unwrap().updated_at.unix_millis(), 100);
    }

    #[test]
    fn agy_discovery_restamps_a_replaced_exe_but_not_a_filled_one() {
        let tmp = TempDir::new().unwrap();
        let home = tmp.path();
        agy_registration_fixture(home, "c1", "Stale", 1);
        agy_registration_fixture(home, "c2", "Unset", 1);
        fs::create_dir_all(home.join(".gemini").join("antigravity-cli").join("brain")).unwrap();
        let route = |conv: &str, exe: Option<&str>| VendorRoute::Agy {
            conversation_id: conv.into(),
            ls_pid: None,
            ls_address: None,
            csrf_token: None,
            agentapi_exe: exe.map(PathBuf::from),
        };
        let mut table = RouteTable::default();
        table.upsert(
            "stale",
            route("c1", Some("/gone/agy.old")),
            At::from_unix_millis(1),
        );
        table.upsert("unset", route("c2", None), At::from_unix_millis(1));
        table.discover_agy_routes(home, false, &At::from_unix_millis(5));
        assert_eq!(table.get("stale").unwrap().updated_at.unix_millis(), 5);
        assert_eq!(table.get("unset").unwrap().updated_at.unix_millis(), 1);
    }

    #[test]
    fn agy_discovery_does_not_fall_back_to_daemon_log_after_one_shot_exit() {
        let tmp = TempDir::new().unwrap();
        let home = tmp.path();
        agy_registration_fixture(home, "conv-kayla", "Kayla", 1);
        let agy_dir = home.join(".gemini").join("antigravity-cli");
        let log_dir = agy_dir.join("log");
        fs::create_dir_all(agy_dir.join("brain")).unwrap();
        fs::create_dir_all(&log_dir).unwrap();
        // The persistent `agy remote-control serve` daemon's log.
        fs::write(
            log_dir.join("cli-daemon.log"),
            "Language server listening on random port at 44271 for HTTPS (gRPC)\n\
             Language server listening on random port at 41699 for HTTP\n",
        )
        .unwrap();
        // An `agy models` run: a listener that shuts down within a second. `cli.log` follows it.
        fs::write(
            log_dir.join("cli-oneshot.log"),
            "Language server listening on random port at 38000 for HTTP\n\
             Language server shutting down\n",
        )
        .unwrap();
        std::os::unix::fs::symlink(log_dir.join("cli-oneshot.log"), agy_dir.join("cli.log"))
            .unwrap();

        let at = At::from_unix_millis(10);
        let mut table = RouteTable::default();
        table.upsert(
            "kayla",
            stale_agy_route("conv-kayla", "localhost:36313", "csrf"),
            At::from_unix_millis(1),
        );
        table.discover_agy_routes(home, true, &at);
        assert_eq!(
            agy_ls_address_of(&table, "kayla").as_deref(),
            Some("localhost:36313")
        );
    }

    #[cfg(unix)]
    #[test]
    fn agy_log_candidates_keep_raw_order_and_cap_after_current_log_dedup() {
        use std::os::unix::fs::symlink;
        use std::time::UNIX_EPOCH;

        let tmp = TempDir::new().unwrap();
        fs::create_dir(tmp.path().join("side")).unwrap();
        let agy_dir = tmp.path().join("side/../antigravity-cli");
        let log_dir = agy_dir.join("log");
        fs::create_dir_all(&log_dir).unwrap();

        let create_log = |name: &str, millis| {
            let path = log_dir.join(name);
            fs::write(&path, "").unwrap();
            set_mtime(&path, millis);
            path
        };
        let current_target = create_log("cli-current.log", 5_000);
        let fresh = create_log("cli-fresh.log", 4_000);
        create_log("cli-old.log", 1_000);
        create_log("cli-.log", 0);
        create_log("cli-invalid.LOG", 9_000);
        create_log("cli-extra.log.old", 9_000);
        create_log("other.log", 9_000);
        for (name, modified) in [
            ("cli-a.log", UNIX_EPOCH + Duration::from_nanos(900)),
            ("cli-z.log", UNIX_EPOCH + Duration::from_nanos(100)),
            ("cli-negative.log", UNIX_EPOCH - Duration::from_millis(1)),
        ] {
            fs::File::create(log_dir.join(name))
                .unwrap()
                .set_times(fs::FileTimes::new().set_modified(modified))
                .unwrap();
        }
        let current = agy_dir.join("cli.log");
        symlink(&current_target, &current).unwrap();
        symlink(&current_target, log_dir.join("cli-current-alias.log")).unwrap();
        fs::hard_link(&current_target, log_dir.join("cli-hardlink.log")).unwrap();
        symlink(&fresh, log_dir.join("cli-peer.log")).unwrap();
        symlink(agy_dir.join("absent"), log_dir.join("cli-dangling.log")).unwrap();

        let expected = |rotated: &[&str]| {
            std::iter::once(current.clone())
                .chain(rotated.iter().map(|name| log_dir.join(name)))
                .map(PathBuf::into_os_string)
                .collect::<Vec<_>>()
        };
        let observed = || {
            agy_log_candidates(&agy_dir)
                .into_iter()
                .map(PathBuf::into_os_string)
                .collect::<Vec<_>>()
        };
        assert_eq!(
            observed(),
            expected(&[
                "cli-hardlink.log",
                "cli-peer.log",
                "cli-fresh.log",
                "cli-old.log",
                "cli-z.log",
                "cli-negative.log",
                "cli-dangling.log",
                "cli-a.log",
            ]),
        );

        fs::remove_file(&current).unwrap();
        assert_eq!(
            observed(),
            expected(&[
                "cli-hardlink.log",
                "cli-current.log",
                "cli-current-alias.log",
                "cli-peer.log",
                "cli-fresh.log",
                "cli-old.log",
                "cli-z.log",
                "cli-negative.log",
            ]),
        );
    }

    #[test]
    fn agy_discovery_does_not_adopt_rotated_cli_log_addresses() {
        let tmp = TempDir::new().unwrap();
        let home = tmp.path();
        agy_registration_fixture(home, "conv-kayla", "Kayla", 1);
        let agy_dir = home.join(".gemini").join("antigravity-cli");
        let log_dir = agy_dir.join("log");
        fs::create_dir_all(&log_dir).unwrap();
        fs::write(
            agy_dir.join("cli.log"),
            b"Language server listening on random port at 44888 for HTTP\n\xff\n",
        )
        .unwrap();
        fs::write(
            log_dir.join("cli-previous.log"),
            "Language server listening on random port at 44999 for HTTPS (gRPC)\n\
             Language server listening on random port at 44998 for HTTP\n",
        )
        .unwrap();

        let mut table = RouteTable::default();
        table.discover_agy_routes(home, false, &At::from_unix_millis(10));
        assert_eq!(agy_ls_address_of(&table, "kayla"), None);
    }

    #[test]
    fn agy_live_http_ports_ends_at_the_last_shutdown() {
        let log = "Language server listening on random port at 1 for HTTP\n\
                   Language server shutting down\n\
                   Language server listening on random port at 2 for HTTP\n\
                   Language server listening on random port at 3 for HTTPS (gRPC)\n\
                   Language server listening on random port at 4 for HTTP\n";
        assert_eq!(antigravity_route::live_http_ports(log), ["4", "2"]);
        let shut = format!("{log}Language server shutting down\n");
        assert!(antigravity_route::live_http_ports(&shut).is_empty());
    }

    fn env_of<'a>(
        pairs: &'a [(&'a str, &'a str)],
    ) -> impl Fn(&str) -> Option<std::ffi::OsString> + 'a {
        move |k| {
            pairs
                .iter()
                .find(|(name, _)| *name == k)
                .map(|(_, v)| std::ffi::OsString::from(*v))
        }
    }

    #[test]
    fn an_inherited_antigravity_id_does_not_preempt_an_explicit_session_id() {
        let off = ("FL_WIRE_DISABLE_HOST_DISCOVERY", "1");
        let agy = ("ANTIGRAVITY_CONVERSATION_ID", "conv-inherited");
        // Alone, the Antigravity id is the caller's route.
        assert!(matches!(
            capture_env_route_from(&env_of(&[off, agy])),
            Some(VendorRoute::Agy { conversation_id, .. }) if conversation_id == "conv-inherited"
        ));
        assert!(matches!(
            capture_env_route_from(&env_of(&[off, agy, ("CODEX_THREAD_ID", "thread-7")])),
            Some(VendorRoute::Codex { thread_id, .. }) if thread_id == "thread-7"
        ));
        assert!(matches!(
            capture_env_route_from(&env_of(&[off, agy, ("MUSE_SESSION_ID", "muse-7")])),
            Some(VendorRoute::Muse { session_id, .. }) if session_id == "muse-7"
        ));
        assert!(matches!(
            capture_env_route_from(&env_of(&[off, agy, ("GROK_SESSION_ID", "grok-7")])),
            Some(VendorRoute::Grok { session_id, .. }) if session_id == "grok-7"
        ));
        // A Claude session id has no route without its socket, and is not an Antigravity one.
        assert!(
            capture_env_route_from(&env_of(&[off, agy, ("CLAUDE_SESSION_ID", "claude-7")]))
                .is_none()
        );
    }

    #[test]
    fn capture_env_route_keeps_native_field_values_and_order() {
        let env = [
            ("FL_WIRE_DISABLE_HOST_DISCOVERY", "1"),
            ("ANTIGRAVITY_CONVERSATION_ID", " conversation "),
            ("ANTIGRAVITY_LS_ADDRESS", " localhost:1824 "),
            ("ANTIGRAVITY_CSRF_TOKEN", ""),
            ("ANTIGRAVITY_AGENTAPI_EXE", " native executable "),
            ("GROK_SESSION_ID", " gr "),
            ("MUSE_SESSION_ID", " mu "),
            ("CODEX_THREAD_ID", " cd "),
            ("CLAUDE_SESSION_ID", " cl "),
            ("CLAUDE_CODE_MESSAGING_SOCKET", "9876.sock"),
        ];
        assert_eq!(
            capture_env_route_from(&env_of(&env[..5])),
            Some(VendorRoute::Agy {
                conversation_id: " conversation ".into(),
                ls_pid: None,
                ls_address: Some(" localhost:1824 ".into()),
                csrf_token: Some(String::new()),
                agentapi_exe: Some(PathBuf::from(" native executable ")),
            }),
        );
        assert!(matches!(
            capture_env_route_from(&env_of(&env[..6])),
            Some(VendorRoute::Grok { session_id, .. }) if session_id == " gr "
        ));
        assert!(matches!(
            capture_env_route_from(&env_of(&env[..7])),
            Some(VendorRoute::Muse { session_id, .. }) if session_id == " mu "
        ));
        assert!(matches!(
            capture_env_route_from(&env_of(&env[..8])),
            Some(VendorRoute::Codex { thread_id, .. }) if thread_id == " cd "
        ));
        assert!(matches!(
            capture_env_route_from(&env_of(&env)),
            Some(VendorRoute::Claude { pid: 9876, session_id, socket_path, key_path: None })
                if session_id == " cl " && socket_path == Path::new("9876.sock")
        ));
    }

    #[cfg(unix)]
    #[test]
    fn capture_env_route_skips_non_utf8_ids_but_keeps_native_path_bytes() {
        use std::ffi::OsString;
        use std::os::unix::ffi::OsStringExt;

        let path = OsString::from_vec(b"agentapi-\xff".to_vec());
        let get = |key: &str| match key {
            "CODEX_THREAD_ID" => Some(OsString::from_vec(vec![0xff])),
            "ANTIGRAVITY_CONVERSATION_ID" => Some("conversation".into()),
            "ANTIGRAVITY_AGENTAPI_EXE" => Some(path.clone()),
            "ANTIGRAVITY_LS_ADDRESS" => Some(OsString::from_vec(vec![0xff])),
            _ => None,
        };
        assert_eq!(
            capture_env_route_from(&get),
            Some(VendorRoute::Agy {
                conversation_id: "conversation".into(),
                ls_pid: None,
                ls_address: None,
                csrf_token: None,
                agentapi_exe: Some(PathBuf::from(path)),
            }),
        );
    }

    #[test]
    fn an_inherited_antigravity_id_does_not_preempt_an_explicit_session_id_for_the_persona() {
        let route = |route: VendorRoute| {
            let mut routes = RouteTable::default();
            routes.upsert(
                "jarvis",
                stale_agy_route("conv-1", "x:1", "c"),
                At::from_unix_millis(9),
            );
            routes.upsert("ada", route, At::from_unix_millis(1));
            routes
        };
        let routes = route(VendorRoute::Codex {
            thread_id: "thread-7".into(),
            cwd: None,
        });
        let env = env_of(&[
            ("ANTIGRAVITY_CONVERSATION_ID", "conv-1"),
            ("CODEX_THREAD_ID", " thread-7 "),
        ]);
        let cwd = TempDir::new().unwrap();
        let r = resolve_persona_traced(None, None, cwd.path(), None, || routes, &env);
        assert_eq!(r, ("ada".to_string(), PersonaSource::Inferred));
    }

    #[test]
    fn a_derived_claude_session_name_resolves_through_its_tmux_session() {
        let tmp = TempDir::new().unwrap();
        let home = tmp.path();
        let sessions = home.join(".claude").join("sessions");
        fs::create_dir_all(&sessions).unwrap();
        let sock = home.join("cc.sock");
        fs::write(&sock, "").unwrap();
        let session = |tmux: &str| {
            serde_json::json!({
                "pid": 1419570,
                "name": "felix-ui-86",
                "nameSource": "derived",
                "tmux": tmux,
                "sessionId": "felix-new-session",
                "messagingSocketPath": sock,
            })
        };
        let claude = |pid: u32, session_id: &str| VendorRoute::Claude {
            pid,
            session_id: session_id.into(),
            socket_path: sock.clone(),
            key_path: None,
        };
        let known = |persona: &str| persona == "felix";
        assert_eq!(
            resolve_claude_session_persona(home, &session("Felix:@5.%5"), None, &known).as_deref(),
            Some("felix")
        );
        // A tmux session that is no known persona names nothing, and a named session wins.
        assert_eq!(
            resolve_claude_session_persona(home, &session("main:@1.%1"), None, &known),
            None
        );
        let mut named = session("Felix:@5.%5");
        named["nameSource"] = "user".into();
        named["name"] = "ada".into();
        assert_eq!(
            resolve_claude_session_persona(home, &named, None, &known).as_deref(),
            Some("ada")
        );

        // Through discovery: the felix route follows the new session.
        fs::write(
            sessions.join("1419570.json"),
            session("Felix:@5.%5").to_string(),
        )
        .unwrap();
        let mut table = RouteTable::default();
        table.upsert(
            "felix",
            claude(1, "felix-old-session"),
            At::from_unix_millis(1),
        );
        table.discover_routes(Some(home), At::from_unix_millis(2));
        assert!(matches!(
            table.get("felix").map(|e| &e.route),
            Some(VendorRoute::Claude { pid: 1419570, session_id, .. }) if session_id == "felix-new-session"
        ));
        assert!(table.get("felix-ui-86").is_none());
    }

    #[test]
    fn saved_route_table_is_private_round_trips_and_leaves_no_temp_files() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = TempDir::new().unwrap();
        let path = tmp.path().join("routes.json");
        let mut table = RouteTable::default();
        table.upsert(
            "Kayla",
            VendorRoute::Agy {
                conversation_id: "c1".into(),
                ls_pid: None,
                ls_address: Some("127.0.0.1:1".into()),
                csrf_token: Some("super-secret-csrf".into()),
                agentapi_exe: None,
            },
            At::from_unix_millis(5),
        );
        table.save(Some(&path)).unwrap();
        let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "the table holds CSRF tokens");
        let back = RouteTable::load(Some(&path));
        assert!(back.get("kayla").is_some());
        let leftovers: Vec<_> = fs::read_dir(tmp.path())
            .unwrap()
            .flatten()
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|n| n != "routes.json")
            .collect();
        assert!(
            leftovers.is_empty(),
            "temp files left behind: {leftovers:?}"
        );
    }

    /// Audit I-1: every save used the same `routes.json.tmp`, so concurrent savers truncated each
    /// other's file and could rename a half-written one into place.
    #[test]
    fn concurrent_saves_never_leave_a_corrupt_route_table() {
        let tmp = TempDir::new().unwrap();
        let path = Arc::new(tmp.path().join("routes.json"));
        let handles: Vec<_> = (0..8)
            .map(|t| {
                let path = Arc::clone(&path);
                std::thread::spawn(move || {
                    let mut table = RouteTable::default();
                    for i in 0..20 {
                        table.upsert(
                            &format!("agent-{t}-{i}"),
                            VendorRoute::Codex {
                                thread_id: format!("thread-{t}-{i}"),
                                cwd: None,
                            },
                            At::from_unix_millis(1 + i),
                        );
                    }
                    for _ in 0..40 {
                        table.save(Some(&path)).unwrap();
                        let raw = fs::read_to_string(&*path).unwrap();
                        serde_json::from_str::<RouteTable>(&raw)
                            .expect("a reader saw a torn route table");
                    }
                })
            })
            .collect();
        for h in handles {
            h.join().unwrap();
        }
    }

    #[test]
    fn route_table_load_survives_garbage_and_missing_files() {
        let tmp = TempDir::new().unwrap();
        let path = tmp.path().join("routes.json");
        assert!(RouteTable::load(Some(&path)).entries.is_empty());
        for junk in [
            "",
            "{",
            "[]",
            "null",
            "{\"entries\": 5}",
            "\u{feff}{}",
            "{\"x\": {}}",
        ] {
            fs::write(&path, junk).unwrap();
            assert!(
                RouteTable::load(Some(&path)).entries.is_empty(),
                "{junk:?} produced routes"
            );
        }
    }

    #[test]
    fn hub_managed_route_survives_native_discovery_and_requires_vacant_predecessor() {
        use fl_core::SessionProtocolKind;
        use std::os::unix::fs::PermissionsExt;
        use std::os::unix::net::UnixListener;

        let dir = tempfile::tempdir().unwrap();
        let dir = dir
            .path()
            .canonicalize()
            .unwrap_or_else(|error| panic!("test directory: {error}"));
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        let old_path = dir.join("old.sock");
        let new_path = dir.join("new.sock");
        let listener = UnixListener::bind(&old_path).unwrap();
        fs::set_permissions(&old_path, fs::Permissions::from_mode(0o600)).unwrap();
        let hosted = format!("{}:ada", antigravity_route::VENDOR_ID);
        let managed = |path, native: &str| VendorRoute::HubManaged {
            vendor: antigravity_route::VENDOR_ID.into(),
            hosted_id: hosted.clone(),
            session_protocol: SessionProtocolKind::AcpV1Stdio,
            hub_socket_path: path,
            native_session_id: native.into(),
            generation: 4,
        };
        let old = managed(old_path.clone(), "conversation-id");
        let successor = managed(new_path.clone(), "conversation-id");
        let now = At::from_unix_millis(5);
        let mut table = RouteTable::default();
        table
            .install_hub_managed_route("ada", old.clone(), now.clone())
            .unwrap();
        let file = dir.join("routes.json");
        table.save(Some(&file)).unwrap();
        let mut table = RouteTable::load_for_write(Some(&file)).unwrap();
        assert_eq!(table.get("ada").unwrap().route, old);

        let native = VendorRoute::codex("competing-native".into(), None);
        let mut stale_discovery = RouteTable::default();
        stale_discovery.upsert_explicit("ada", native.clone(), At::from_unix_millis(100));
        table.merge_newer(stale_discovery);
        assert_eq!(table.get("ada").unwrap().route, old);
        assert!(
            table
                .register_route_checked(RegisterRouteCheckArgs {
                    persona: "ada".into(),
                    route: native,
                    explicit: true,
                    replace: true,
                    hosted_id: None,
                    hydration_generation: None,
                    hosted_session_verified: false,
                    unverified_process: false,
                    allow_host_probes: false,
                    incumbent_dead_override: Some(true),
                    at: now.clone(),
                })
                .is_err()
        );
        assert!(
            table
                .check_hub_managed_attach("ada", &hosted, Some("conversation-id"), &old_path)
                .is_ok()
        );
        assert!(
            table
                .check_hub_managed_attach("ada", &hosted, Some("conversation-id"), &new_path)
                .is_err()
        );
        assert!(
            table
                .install_hub_managed_route("ada", successor.clone(), now.clone())
                .is_err()
        );
        drop(listener);
        assert!(
            table
                .check_hub_managed_attach("ada", &hosted, Some("another-conversation"), &new_path)
                .is_err()
        );
        table
            .install_hub_managed_route("ada", successor.clone(), now)
            .unwrap();
        assert!(!table.remove_hub_managed_route("ada", &old));
        assert!(table.remove_hub_managed_route("ada", &successor));
    }

    #[test]
    fn upsert_ignores_names_that_are_not_valid_personas() {
        let mut table = RouteTable::default();
        let route = |id: &str| VendorRoute::Codex {
            thread_id: id.into(),
            cwd: None,
        };
        for bad in [
            "",
            "   ",
            "1abc",
            "has space",
            "a/b",
            "../etc",
            "x".repeat(65).as_str(),
        ] {
            table.upsert(bad, route("t"), At::from_unix_millis(1));
        }
        assert!(table.entries.is_empty());
        table.upsert("  Mixed_Case-9  ", route("t1"), At::from_unix_millis(1));
        table.upsert(&"a".repeat(64), route("t2"), At::from_unix_millis(1));
        assert!(table.get("mixed_case-9").is_some());
        assert!(table.get("MIXED_CASE-9").is_some());
        assert_eq!(table.entries.len(), 2);
        assert!(table.get("nobody").is_none());
        assert!(table.get("").is_none());
    }

    #[test]
    fn external_rebind_survives_fallback_and_allows_explicit_managed_override() {
        let tmp = TempDir::new().unwrap();
        let primary = tmp.path().join("primary.json");
        let legacy = tmp.path().join("legacy.json");
        let at = At::from_unix_millis(100);
        let old = uuid::Uuid::from_u128(1);
        let new = uuid::Uuid::from_u128(2);
        let new_route = VendorRoute::codex(new.to_string(), Some(tmp.path().into()));
        let mut table = RouteTable::default();
        table.upsert_external_rebind("ada", old, new, tmp.path().into(), at.clone());
        table
            .prepare_external_rebind(&primary, Some((&legacy, &table)))
            .unwrap()
            .publish()
            .unwrap();
        fs::remove_file(&primary).unwrap();
        let mut table = RouteTable::load_with_legacy(&primary, Some(&legacy));
        assert_eq!(table.get("ada").unwrap().external_rebind_from, Some(old));
        table.upsert_explicit("ada", new_route.clone(), at.clone());
        assert_eq!(table.get("ada").unwrap().external_rebind_from, Some(old));
        table.upsert_discovered("ada", VendorRoute::codex(new.to_string(), None), 200, &at);
        table.upsert_discovered(
            "alias",
            VendorRoute::codex(new.simple().to_string(), None),
            200,
            &at,
        );
        assert_eq!(table.get("ada").unwrap().route, new_route);
        assert!(table.get("alias").is_none());
        let managed = VendorRoute::codex(uuid::Uuid::from_u128(3).to_string(), None);
        table.upsert_explicit_with_meta(
            "ada",
            managed.clone(),
            at,
            Some("codex:ada".into()),
            Some("new-generation".into()),
            true,
        );
        let held = table.get("ada").unwrap();
        assert_eq!(held.route, managed);
        assert_eq!(held.external_rebind_from, None);
        assert_eq!(
            held.registered_hosted_launch("ada"),
            Some(("codex:ada", "new-generation"))
        );
    }

    #[test]
    fn external_rebind_fallback_rename_commits_even_if_directory_sync_fails() {
        let tmp = TempDir::new().unwrap();
        let primary = tmp.path().join("primary.json");
        let legacy = tmp.path().join("legacy.json");
        let old = uuid::Uuid::from_u128(1);
        let new = uuid::Uuid::from_u128(2);
        let at = At::from_unix_millis(100);
        let mut table = RouteTable::default();
        table.upsert_explicit(
            "ada",
            VendorRoute::codex(old.to_string(), Some(tmp.path().into())),
            at.clone(),
        );
        table.save(Some(&legacy)).unwrap();
        let before = fs::read(&legacy).unwrap();
        table.upsert_external_rebind("ada", old, new, tmp.path().into(), at);
        let stage = || table.prepare_external_rebind_fallback(&legacy).unwrap();
        let failed = stage();
        assert_eq!(fs::read(&legacy).unwrap(), before);
        fs::remove_file(&failed.fallback.staged.temporary).unwrap();
        assert!(failed.publish().is_err());
        assert_eq!(fs::read(&legacy).unwrap(), before);

        let observe = || {
            assert!(!primary.exists());
            let live = RouteTable::load_with_legacy(&primary, Some(&legacy));
            assert_eq!(
                live.get("ada").unwrap().route,
                VendorRoute::codex(new.to_string(), Some(tmp.path().into()))
            );
            assert_eq!(live.get("ada").unwrap().external_rebind_from, Some(old));
        };
        let outcome = stage()
            .publish_with_sync(|_| {
                observe();
                Err(io::Error::other("injected directory sync failure"))
            })
            .unwrap();
        assert!(matches!(
            outcome,
            ExternalRebindOutcome::PublishedDurabilityUncertain(_)
        ));
        observe();
    }

    #[test]
    fn external_rebind_restores_exact_legacy_bytes_if_primary_publication_fails() {
        let tmp = TempDir::new().unwrap();
        let primary = tmp.path().join("primary.json");
        let legacy = tmp.path().join("legacy.json");
        let old = b"{  }
";
        let table = RouteTable::default();
        for existing in [true, false] {
            if existing {
                fs::write(&legacy, old).unwrap();
            } else {
                fs::remove_file(&legacy).unwrap();
            }
            let staged = table
                .prepare_external_rebind(&primary, Some((&legacy, &table)))
                .unwrap();
            fs::create_dir(&primary).unwrap();
            assert!(staged.publish().is_err());
            fs::remove_dir(&primary).unwrap();
            if existing {
                assert_eq!(fs::read(&legacy).unwrap(), old);
            } else {
                assert!(!legacy.exists());
            }
        }
    }

    #[test]
    fn external_rebind_checks_before_primary_rename_and_rolls_back_fallback() {
        let tmp = TempDir::new().unwrap();
        let primary = tmp.path().join("primary.json");
        let legacy = tmp.path().join("legacy.json");
        let primary_before = b"{}\n";
        let legacy_before = b"{  }\n";
        let table = RouteTable::default();
        let replacement = table.serialized().unwrap();
        fs::write(&primary, primary_before).unwrap();

        for (with_fallback, existing_fallback) in [(false, false), (true, false), (true, true)] {
            if existing_fallback {
                fs::write(&legacy, legacy_before).unwrap();
            }
            let error = table
                .prepare_external_rebind(
                    &primary,
                    with_fallback.then_some((legacy.as_path(), &table)),
                )
                .unwrap()
                .publish_with_check(|| {
                    assert_eq!(fs::read(&primary).unwrap(), primary_before);
                    if with_fallback {
                        assert_eq!(fs::read(&legacy).unwrap(), replacement);
                    } else {
                        assert!(!legacy.exists());
                    }
                    Err(io::Error::other("injected root conflict"))
                })
                .unwrap_err();
            assert_eq!(error.to_string(), "injected root conflict");
            assert_eq!(fs::read(&primary).unwrap(), primary_before);
            if existing_fallback {
                assert_eq!(fs::read(&legacy).unwrap(), legacy_before);
            } else {
                assert!(!legacy.exists());
            }
        }
    }

    #[test]
    fn merge_newer_keeps_the_newer_entry_and_ties_keep_the_existing_one() {
        let codex = |t: &str| VendorRoute::Codex {
            thread_id: t.into(),
            cwd: None,
        };
        let mut a = RouteTable::default();
        a.upsert("old", codex("a-old"), At::from_unix_millis(10));
        a.upsert("newer-in-a", codex("a-new"), At::from_unix_millis(50));
        a.upsert("tie", codex("a-tie"), At::from_unix_millis(30));
        let mut b = RouteTable::default();
        b.upsert("old", codex("b-old"), At::from_unix_millis(20));
        b.upsert("newer-in-a", codex("b-new"), At::from_unix_millis(40));
        b.upsert("tie", codex("b-tie"), At::from_unix_millis(30));
        b.upsert("only-b", codex("b-only"), At::from_unix_millis(1));
        a.merge_newer(b);
        let thread = |t: &RouteTable, k: &str| match &t.get(k).unwrap().route {
            VendorRoute::Codex { thread_id, .. } => thread_id.clone(),
            other => panic!("{other:?}"),
        };
        assert_eq!(thread(&a, "old"), "b-old");
        assert_eq!(thread(&a, "newer-in-a"), "a-new");
        assert_eq!(thread(&a, "tie"), "a-tie");
        assert_eq!(thread(&a, "only-b"), "b-only");
    }

    #[test]
    fn merge_dispatch_result_carries_pruned_routes_back_unless_changed_meanwhile() {
        let codex = |t: &str| VendorRoute::Codex {
            thread_id: t.into(),
            cwd: None,
        };
        let mut live = RouteTable::default();
        live.upsert("dead", codex("d"), At::from_unix_millis(10));
        live.upsert("changed", codex("c1"), At::from_unix_millis(10));
        live.upsert("kept", codex("k"), At::from_unix_millis(10));
        let base = live.clone();
        // The dispatch pruned "dead" and "changed" and discovered "found".
        let mut working = base.clone();
        working.entries.remove("dead");
        working.entries.remove("changed");
        working.upsert("found", codex("f"), At::from_unix_millis(20));
        // Meanwhile a RegisterRoute rewrote "changed" in the live table.
        live.upsert("changed", codex("c2"), At::from_unix_millis(15));
        live.merge_dispatch_result(&base, working);
        assert!(live.get("dead").is_none(), "pruned route must be removed");
        assert!(live.get("kept").is_some());
        assert!(live.get("found").is_some());
        assert!(
            live.get("changed").is_some(),
            "a route re-registered during the dispatch survives"
        );
    }

    #[test]
    fn dispatch_scan_does_not_restore_concurrently_unregistered_route() {
        let mut base = RouteTable::default();
        base.upsert_explicit(
            "ada",
            VendorRoute::Codex {
                thread_id: "old".into(),
                cwd: None,
            },
            At::from_unix_millis(1),
        );
        let mut scanned = base.clone();
        scanned.upsert(
            "ada",
            VendorRoute::Codex {
                thread_id: "old".into(),
                cwd: None,
            },
            At::from_unix_millis(3),
        );
        let mut live = base.clone();
        live.entries.remove("ada");
        live.merge_daemon_dispatch_result(&base, scanned);
        assert!(live.get("ada").is_none());
    }

    #[test]
    fn hub_scan_can_merge_a_changed_route_after_its_prior_entry_was_removed() {
        let mut base = RouteTable::default();
        base.upsert(
            "ada",
            VendorRoute::Codex {
                thread_id: "old".into(),
                cwd: None,
            },
            At::from_unix_millis(1),
        );
        let mut scanned = base.clone();
        scanned.upsert(
            "ada",
            VendorRoute::Codex {
                thread_id: "new".into(),
                cwd: None,
            },
            At::from_unix_millis(3),
        );
        let mut live = base.clone();
        live.entries.remove("ada");
        live.merge_dispatch_result(&base, scanned);
        assert!(
            matches!(&live.get("ada").unwrap().route, VendorRoute::Codex { thread_id, .. } if thread_id == "new")
        );
    }

    #[test]
    fn dispatch_scan_does_not_replace_concurrent_explicit_registration() {
        let mut base = RouteTable::default();
        base.upsert_explicit(
            "ada",
            VendorRoute::Codex {
                thread_id: "old".into(),
                cwd: None,
            },
            At::from_unix_millis(1),
        );
        let mut scanned = base.clone();
        scanned.upsert(
            "ada",
            VendorRoute::Codex {
                thread_id: "old".into(),
                cwd: None,
            },
            At::from_unix_millis(3),
        );
        let mut live = base.clone();
        live.upsert_explicit(
            "ada",
            VendorRoute::Codex {
                thread_id: "new".into(),
                cwd: None,
            },
            At::from_unix_millis(2),
        );
        live.merge_daemon_dispatch_result(&base, scanned);
        assert!(
            matches!(&live.get("ada").unwrap().route, VendorRoute::Codex { thread_id, .. } if thread_id == "new")
        );
    }

    #[test]
    fn dispatch_scan_alias_cannot_evict_concurrent_registered_session() {
        let base = RouteTable::default();
        let mut scanned = base.clone();
        scanned.upsert(
            "old-alias",
            VendorRoute::Codex {
                thread_id: "same".into(),
                cwd: None,
            },
            At::from_unix_millis(3),
        );
        let mut live = base.clone();
        live.upsert_explicit(
            "ada",
            VendorRoute::Codex {
                thread_id: "same".into(),
                cwd: None,
            },
            At::from_unix_millis(2),
        );
        live.merge_daemon_dispatch_result(&base, scanned);
        assert!(live.get("ada").is_some());
        assert!(live.get("old-alias").is_none());
    }

    #[test]
    fn dispatch_scan_alias_does_not_restore_a_concurrently_removed_session() {
        let mut base = RouteTable::default();
        base.upsert(
            "ada",
            VendorRoute::Codex {
                thread_id: "old".into(),
                cwd: None,
            },
            At::from_unix_millis(1),
        );
        let mut scanned = base.clone();
        scanned.upsert(
            "old-alias",
            VendorRoute::Codex {
                thread_id: "old".into(),
                cwd: None,
            },
            At::from_unix_millis(3),
        );
        let mut live = base.clone();
        live.entries.remove("ada");
        live.merge_daemon_dispatch_result(&base, scanned);
        assert!(live.get("ada").is_none());
        assert!(live.get("old-alias").is_none());
    }

    /// The daemon dispatches on a copy of its table: a scan made on that copy must reach the live
    /// table, or every dispatch would find the live table due and rescan.
    #[test]
    fn merge_dispatch_result_carries_the_working_copys_discovery_time_back() {
        let interval = Duration::from_secs(60);
        let mut live = RouteTable::default();
        let base = live.clone();
        let mut working = base.clone();
        working.discover_routes(None, At::from_unix_millis(10));
        assert!(live.discovery_due(interval));
        live.merge_dispatch_result(&base, working);
        assert!(
            !live.discovery_due(interval),
            "the scan was not carried back"
        );
        // An older scan on the working copy does not move the live time back.
        let stale = Instant::now()
            .checked_sub(interval * 2)
            .expect("clock older than the interval");
        let mut old = live.clone();
        old.set_last_discovery(Some(stale));
        live.merge_dispatch_result(&base, old);
        assert!(!live.discovery_due(interval));
        // The time is never written to the routes file.
        let json = serde_json::to_string(&live).unwrap();
        assert!(!json.contains("last_discovery"), "{json}");
    }

    #[test]
    fn a_newer_muse_route_keeps_the_tmux_target_the_older_one_knew() {
        let muse = |tmux: Option<&str>| VendorRoute::Muse {
            session_id: "s".into(),
            cwd: None,
            tmux_target: tmux.map(str::to_string),
            tmux_pane: tmux.map(|t| format!("{t}.%1")),
        };
        let mut table = RouteTable::default();
        table.upsert("muse-a", muse(Some("sess:1")), At::from_unix_millis(10));
        table.upsert("muse-a", muse(None), At::from_unix_millis(20));
        match &table.get("muse-a").unwrap().route {
            VendorRoute::Muse {
                tmux_target,
                tmux_pane,
                ..
            } => {
                assert_eq!(tmux_target.as_deref(), Some("sess:1"));
                assert_eq!(tmux_pane.as_deref(), Some("sess:1.%1"));
            }
            other => panic!("{other:?}"),
        }
        // Different vendors never share fields.
        table.upsert(
            "muse-a",
            VendorRoute::Codex {
                thread_id: "t".into(),
                cwd: None,
            },
            At::from_unix_millis(30),
        );
        assert!(matches!(
            table.get("muse-a").unwrap().route,
            VendorRoute::Codex { .. }
        ));
    }

    #[test]
    fn claude_key_lookup_matches_the_exact_pid_prefix_and_is_deterministic() {
        let tmp = TempDir::new().unwrap();
        let sock = tmp.path().join("claude.sock");
        // `12.` must not match pid 123's file, and the lexicographically first match wins.
        for name in [
            "123.aaa.key",
            "12.zzz.key",
            "12.bbb.key",
            "12.bbb.txt",
            "x12.q.key",
        ] {
            fs::write(tmp.path().join(name), "{}").unwrap();
        }
        for _ in 0..5 {
            let found = resolve_claude_key_path(tmp.path(), 12, &sock).unwrap();
            assert_eq!(found.file_name().unwrap(), "12.bbb.key");
        }
        assert!(resolve_claude_key_path(tmp.path(), 1, &sock).is_none());
        assert!(resolve_claude_key_path(&tmp.path().join("missing"), 12, &sock).is_none());
    }

    #[test]
    fn claude_key_lookup_prefers_canonical_then_lexical_socket_hashes_to_pid_fallback() {
        use sha2::{Digest, Sha256};

        let tmp = TempDir::new().unwrap();
        fs::write(tmp.path().join("12.!.key"), "{}").unwrap();
        let socket = tmp.path().join("./12.sock");
        fs::write(&socket, "").unwrap();
        let canonical = fs::canonicalize(&socket).unwrap();
        let missing = tmp.path().join("absent/../missing.sock");
        assert!(fs::canonicalize(&missing).is_err());

        for (path, hash_input) in [(&socket, &canonical), (&missing, &missing)] {
            let digest = Sha256::digest(hash_input.to_string_lossy().as_bytes());
            let hex: String = digest.iter().map(|byte| format!("{byte:02x}")).collect();
            let exact = tmp.path().join(format!("12.{hex}.key"));
            fs::write(&exact, "{}").unwrap();
            assert_eq!(resolve_claude_key_path(tmp.path(), 12, path), Some(exact));
        }
    }

    #[test]
    fn normalize_claude_session_name_rejects_the_artificial_humanity_prefix() {
        assert_eq!(
            normalize_claude_session_name(" Felicia "),
            Some("felicia".into())
        );
        assert_eq!(normalize_claude_session_name("artificial-humanity-x"), None);
        assert_eq!(normalize_claude_session_name("Artificial-Humanity-X"), None);
        assert_eq!(normalize_claude_session_name(""), None);
    }

    // ---- Muse discovery: nested transcripts, tmux windows, placeholder routes ------------------

    const MUSE_SESSION_A: &str = "01a17d5b-482d-7ec0-a974-eaa56ef667a7";
    const MUSE_SESSION_B: &str = "01a17d5b-482d-7ec0-a974-eaa56ef667b8";

    /// The hydration prompt a lifecycle hands a Muse session (see `canonical_reforge_prompt`).
    fn muse_hydration_prompt(display: &str) -> String {
        format!(
            "Take the name of {display} and take up residence in ArtificialHumanity.io/ as the \
             assistant."
        )
    }

    /// A Muse transcript: the first row records the prompt Muse was started with.
    fn muse_transcript_rows(prompt: &str) -> String {
        [
            serde_json::json!({
                "schema_version": 1,
                "recorded_at": 1_793_104_670_899_152_i64,
                "payload_type": "runtime.user_intent.accepted",
                "payload": { "model_messages": [{ "role": "user", "content": prompt }] }
            }),
            serde_json::json!({
                "schema_version": 1,
                "recorded_at": 1_793_104_889_531_568_i64,
                "payload_type": "runtime.session",
                "payload": {
                    "kind": "run",
                    "event": { "kind": "assistant_message_committed", "text": "Residence taken." }
                }
            }),
        ]
        .map(|row| row.to_string())
        .join("\n")
    }

    fn muse_sessions_dir(home: &Path) -> PathBuf {
        home.join(".local/share/muse/sessions")
    }

    fn write_muse_transcript(dir: &Path, text: &str) -> PathBuf {
        fs::create_dir_all(dir).unwrap();
        let path = dir.join("session.jsonl");
        fs::write(&path, text).unwrap();
        path
    }

    fn muse_route_of(table: &RouteTable, persona: &str) -> Option<VendorRoute> {
        table.get(persona).map(|e| e.route.clone())
    }

    fn muse_parts(route: &VendorRoute) -> (String, Option<String>, Option<PathBuf>) {
        match route {
            VendorRoute::Muse {
                session_id,
                tmux_target,
                cwd,
                ..
            } => (session_id.clone(), tmux_target.clone(), cwd.clone()),
            other => panic!("not a Muse route: {other:?}"),
        }
    }

    /// Serialises the tests that set or rely on `FL_WIRE_TMUX_BIN`; restores it on drop.
    struct TmuxEnv {
        _lock: std::sync::MutexGuard<'static, ()>,
        prev_bin: Option<std::ffi::OsString>,
        prev_disable: Option<std::ffi::OsString>,
        prev_opt_in: Option<std::ffi::OsString>,
    }

    impl TmuxEnv {
        /// Holds the lock with `FL_WIRE_TMUX_BIN`, `FL_WIRE_TMUX_DISCOVERY` and
        /// `FL_WIRE_DISABLE_HOST_DISCOVERY` unset.
        fn unset() -> Self {
            let lock = crate::dispatcher::TMUX_ENV_LOCK
                .lock()
                .unwrap_or_else(|err| err.into_inner());
            let this = Self {
                _lock: lock,
                prev_bin: std::env::var_os("FL_WIRE_TMUX_BIN"),
                prev_disable: std::env::var_os("FL_WIRE_DISABLE_HOST_DISCOVERY"),
                prev_opt_in: std::env::var_os("FL_WIRE_TMUX_DISCOVERY"),
            };
            // SAFETY: the lock is held for the guard's life; drop restores both variables.
            unsafe {
                std::env::remove_var("FL_WIRE_TMUX_BIN");
                std::env::remove_var("FL_WIRE_TMUX_DISCOVERY");
                std::env::remove_var("FL_WIRE_DISABLE_HOST_DISCOVERY");
            }
            this
        }

        /// As [`TmuxEnv::unset`], then points `FL_WIRE_TMUX_BIN` at a fake `tmux` in `dir` whose
        /// `list-windows` prints `windows` (one `session:window` per line), for scans of `home`.
        fn fake(dir: &Path, home: &Path, windows: &[&str]) -> Self {
            let list = windows
                .iter()
                .map(|w| format!("echo '{w}'\n"))
                .collect::<String>();
            Self::fake_script(dir, home, &list)
        }

        /// As [`TmuxEnv::fake`], but `list-windows` runs the shell `list_body`.
        fn fake_script(dir: &Path, home: &Path, list_body: &str) -> Self {
            use std::os::unix::fs::PermissionsExt;

            let this = Self::unset();
            let bin = dir.join("fake-tmux.sh");
            fs::write(
                &bin,
                format!(
                    "#!/bin/sh\necho \"$*\" >> \"{}\"\nif [ \"$1\" = \"list-windows\" ]; then\n{list_body}fi\n",
                    dir.join("tmux.out").display()
                ),
            )
            .unwrap();
            fs::set_permissions(&bin, fs::Permissions::from_mode(0o755)).unwrap();
            // SAFETY: as in `unset`.
            unsafe {
                std::env::set_var("FL_WIRE_TMUX_BIN", &bin);
                std::env::set_var("FL_WIRE_TMUX_DISCOVERY", home);
            }
            this
        }
    }

    impl Drop for TmuxEnv {
        fn drop(&mut self) {
            // SAFETY: the lock is still held (fields drop after this).
            unsafe {
                match self.prev_bin.take() {
                    Some(v) => std::env::set_var("FL_WIRE_TMUX_BIN", v),
                    None => std::env::remove_var("FL_WIRE_TMUX_BIN"),
                }
                match self.prev_disable.take() {
                    Some(v) => std::env::set_var("FL_WIRE_DISABLE_HOST_DISCOVERY", v),
                    None => std::env::remove_var("FL_WIRE_DISABLE_HOST_DISCOVERY"),
                }
                match self.prev_opt_in.take() {
                    Some(v) => std::env::set_var("FL_WIRE_TMUX_DISCOVERY", v),
                    None => std::env::remove_var("FL_WIRE_TMUX_DISCOVERY"),
                }
            }
        }
    }

    fn windows(pairs: &[(&str, &str)]) -> Vec<TmuxWindow> {
        pairs
            .iter()
            .map(|(s, w)| (s.to_string(), w.to_string()))
            .collect()
    }

    #[test]
    fn muse_discovery_finds_a_nested_session_and_names_the_persona_from_the_hydration_prompt() {
        let tmp = TempDir::new().unwrap();
        let dir = muse_sessions_dir(tmp.path())
            .join("2026/10/27")
            .join(MUSE_SESSION_A);
        write_muse_transcript(&dir, &muse_transcript_rows(&muse_hydration_prompt("Kacey")));

        let mut table = RouteTable::default();
        table.discover_routes(Some(tmp.path()), At::from_unix_millis(5));

        let route = muse_route_of(&table, "kacey").expect("the nested transcript names kacey");
        let (session_id, tmux_target, _) = muse_parts(&route);
        assert_eq!(session_id, MUSE_SESSION_A, "the id is the directory name");
        assert_eq!(tmux_target, None, "a home override never asks tmux");
    }

    #[test]
    fn legacy_flat_routes_use_bounded_lexical_session_metadata() {
        let tmp = TempDir::new().unwrap();
        let home = tmp.path();
        let muse_dir = muse_sessions_dir(home);
        let grok_dir = home.join(".grok/sessions");
        fs::create_dir_all(&muse_dir).unwrap();
        fs::create_dir_all(&grok_dir).unwrap();

        let fixture = |identity: &str, twentieth_row: &str| {
            let mut rows = identity.as_bytes().to_vec();
            rows.extend_from_slice(b"\n{\"session_id\":\"earlier\",\"cwd\":\" ./work//\xff \"}\n");
            rows.extend_from_slice(
                b"{\"sessionId\":\"last-valid-id\",\"id\":\"secondary\",\"cwd\":\"/later\"}\n",
            );
            rows.extend_from_slice(&b"not json\n".repeat(16));
            rows.extend_from_slice(twentieth_row.as_bytes());
            rows.extend_from_slice(b"\n{\"session_id\":\"past-window\",\"cwd\":\"/line-21\"}\n");
            rows
        };
        let muse_path = muse_dir.join("muse-flat.jsonl");
        let muse_rows = muse_transcript_rows(&muse_hydration_prompt("Kacey"));
        fs::write(
            &muse_path,
            fixture(
                muse_rows.lines().next().unwrap(),
                r#"{"session_id":false,"sessionId":"same-row-alias"}"#,
            ),
        )
        .unwrap();
        fs::write(
            grok_dir.join("grok-flat.jsonl"),
            fixture(
                r#"{"agentName":"Gideon"}"#,
                r#"{"session_id":"line-20","cwd":"/line-20"}"#,
            ),
        )
        .unwrap();

        let mut table = RouteTable::default();
        table.discover_routes(Some(home), At::from_unix_millis(5));
        let (session_id, _, cwd) = muse_parts(&muse_route_of(&table, "kacey").unwrap());
        assert_eq!(session_id, "last-valid-id");
        assert_eq!(cwd.unwrap().as_os_str(), " ./work//\u{fffd} ");
        let VendorRoute::Grok {
            session_id, cwd, ..
        } = &table.get("gideon").unwrap().route
        else {
            panic!("expected a Grok route")
        };
        assert_eq!(session_id, "line-20");
        assert_eq!(cwd.as_ref().unwrap().as_os_str(), " ./work//\u{fffd} ");

        assert_eq!(
            find_muse_transcript_path(home, Some("last-valid-id"), None),
            Some(muse_path)
        );
        for id in ["earlier", "secondary", "same-row-alias", "past-window"] {
            assert_eq!(find_muse_transcript_path(home, Some(id), None), None);
        }
    }

    #[test]
    fn a_nested_muse_session_id_is_the_directory_not_a_row_id() {
        let tmp = TempDir::new().unwrap();
        let rows = format!(
            "{}\n{}",
            serde_json::json!({ "id": "evt-9", "session_id": "row-sid", "cwd": "/work/here" }),
            muse_transcript_rows(&muse_hydration_prompt("Kacey"))
        );
        write_muse_transcript(
            &muse_sessions_dir(tmp.path())
                .join("2026/10/27")
                .join(MUSE_SESSION_A),
            &rows,
        );
        let mut table = RouteTable::default();
        table.discover_routes(Some(tmp.path()), At::from_unix_millis(5));
        let (session_id, _, cwd) = muse_parts(&muse_route_of(&table, "kacey").unwrap());
        assert_eq!(session_id, MUSE_SESSION_A);
        assert_eq!(cwd, Some(PathBuf::from("/work/here")));
    }

    #[test]
    fn muse_discovery_ignores_subagent_dot_dir_symlink_and_too_deep_transcripts() {
        let tmp = TempDir::new().unwrap();
        let sessions = muse_sessions_dir(tmp.path());
        let day = sessions.join("2026/10/27");
        let other = |name: &str| muse_transcript_rows(&muse_hydration_prompt(name));
        write_muse_transcript(&day.join(MUSE_SESSION_A), &other("Kacey"));
        // Under a `subagent` directory, within the depth bound (so only its name excludes it).
        write_muse_transcript(&day.join("subagent").join(MUSE_SESSION_B), &other("Sub"));
        write_muse_transcript(
            &sessions.join("subagents").join(MUSE_SESSION_B),
            &other("Subs"),
        );
        // Under dot-directories, at the top and in the middle.
        write_muse_transcript(&sessions.join(".msp-view-1"), &other("Dotty"));
        write_muse_transcript(
            &day.join(".msp-view-2").join(MUSE_SESSION_B),
            &other("Hidden"),
        );
        // Too deep: six components below `sessions`.
        write_muse_transcript(
            &sessions.join("a/b/c/d/e").join(MUSE_SESSION_B),
            &other("Deep"),
        );
        // A linked directory is not followed.
        let outside = tmp.path().join("outside");
        write_muse_transcript(&outside.join(MUSE_SESSION_B), &other("Linky"));
        std::os::unix::fs::symlink(&outside, sessions.join("2026/10/28")).unwrap();
        // A transcript that is not `session.jsonl` is not one.
        fs::write(
            day.join(MUSE_SESSION_A).join("events.jsonl"),
            other("Events"),
        )
        .unwrap();

        let mut table = RouteTable::default();
        table.discover_routes(Some(tmp.path()), At::from_unix_millis(5));

        assert_eq!(
            table.entries.keys().cloned().collect::<Vec<_>>(),
            vec!["kacey".to_string()],
            "{:?}",
            table.entries
        );
    }

    #[test]
    fn muse_transcript_scan_is_bounded() {
        let tmp = TempDir::new().unwrap();
        let day = tmp.path().join("2026/10/27");
        for i in 0..2005 {
            write_muse_transcript(&day.join(format!("id-{i:05}")), "{}");
        }
        let found = muse_transcripts(tmp.path());
        assert_eq!(found.len(), 2000);
        // Newest names first: the cut drops the oldest.
        assert_eq!(found[0].dir_session_id.as_deref(), Some("id-02004"));
        assert!(
            found
                .iter()
                .all(|t| t.dir_session_id.as_deref() != Some("id-00004"))
        );
    }

    #[cfg(unix)]
    #[test]
    fn muse_transcript_scan_keeps_raw_paths_and_flat_first_order() {
        use std::ffi::OsStr;
        use std::os::unix::ffi::OsStrExt;

        let tmp = TempDir::new().unwrap();
        let root = tmp.path().join("sessions");
        fs::create_dir(&root).unwrap();
        let flat_newer = root.join("z-flat.jsonl");
        let flat_older = root.join("a-flat.jsonl");
        for path in [
            flat_newer.clone(),
            flat_older.clone(),
            root.join(OsStr::from_bytes(b"rejected-\xff.jsonl")),
            root.join("rejected.JSONL"),
        ] {
            fs::write(path, "{}").unwrap();
        }
        let nested_newer = write_muse_transcript(&root.join("z/child"), "{}");
        let raw_parent = root.join(OsStr::from_bytes(b"middle-\xff"));
        write_muse_transcript(&raw_parent, "{}");
        let raw_path = write_muse_transcript(&raw_parent.join("child "), "{}");
        let nested_older = write_muse_transcript(&root.join("a/last"), "{}");

        let found: Vec<_> = muse_transcripts(&root)
            .into_iter()
            .map(|entry| (entry.path, entry.stem, entry.dir_session_id))
            .collect();
        assert_eq!(
            found,
            vec![
                (flat_newer, "z-flat".into(), None),
                (flat_older, "a-flat".into(), None),
                (nested_newer, "session".into(), Some("child".into())),
                (raw_path, "session".into(), Some("child ".into())),
                (nested_older, "session".into(), Some("last".into())),
            ]
        );
    }

    #[test]
    fn muse_discovery_still_reads_the_flat_form() {
        let tmp = TempDir::new().unwrap();
        let sessions = muse_sessions_dir(tmp.path());
        fs::create_dir_all(&sessions).unwrap();
        fs::write(
            sessions.join("flat-sess.jsonl"),
            "{\"session_id\":\"flat-sess\",\"agentName\":\"Mira\",\"cwd\":\"/tmp\"}\n",
        )
        .unwrap();
        let mut table = RouteTable::default();
        table.discover_routes(Some(tmp.path()), At::from_unix_millis(5));
        let (session_id, _, cwd) = muse_parts(&muse_route_of(&table, "mira").unwrap());
        assert_eq!(session_id, "flat-sess");
        assert_eq!(cwd, Some(PathBuf::from("/tmp")));
    }

    #[test]
    fn muse_tmux_target_is_set_only_when_the_window_is_live() {
        let tmp = TempDir::new().unwrap();
        let sessions = vec![muse_sessions_dir(tmp.path())];
        write_muse_transcript(
            &sessions[0].join("2026/10/27").join(MUSE_SESSION_A),
            &muse_transcript_rows(&muse_hydration_prompt("Kacey")),
        );
        let at = At::from_unix_millis(5);
        let target_for = |windows: Option<&[TmuxWindow]>| {
            let mut table = RouteTable::default();
            table.discover_muse_routes_in(&sessions, windows, &at);
            muse_parts(&muse_route_of(&table, "kacey").unwrap()).1
        };

        assert_eq!(target_for(None), None, "no tmux consulted");
        assert_eq!(target_for(Some(&windows(&[]))), None);
        assert_eq!(
            target_for(Some(&windows(&[("Kacey", "zsh"), ("Other", "muse")]))),
            None,
            "another window, or another session's muse window, is not hers"
        );
        assert_eq!(
            target_for(Some(&windows(&[("Kacey", "muse")]))).as_deref(),
            Some("Kacey:muse")
        );
        // A window of the shared `muse` session named by the persona is hers.
        assert_eq!(
            target_for(Some(&windows(&[("muse", "kacey")]))).as_deref(),
            Some("muse:kacey")
        );
        // Another persona's window of the shared session, a window literally named `muse` and
        // a name that is no persona are not hers.
        assert_eq!(
            target_for(Some(&windows(&[
                ("muse", "mira"),
                ("muse", "muse"),
                ("muse", "Bad Name"),
                ("muse", "artificial-humanity-kacey"),
            ]))),
            None
        );
        // With both forms live the shared session's window is preferred, whatever the order.
        for pairs in [
            [("Kacey", "muse"), ("muse", "kacey")],
            [("muse", "kacey"), ("Kacey", "muse")],
        ] {
            assert_eq!(
                target_for(Some(&windows(&pairs))).as_deref(),
                Some("muse:kacey"),
                "{pairs:?}"
            );
        }
    }

    #[test]
    fn a_muse_route_keeps_its_tmux_target_exactly_while_that_window_is_live() {
        let route = || {
            let mut table = RouteTable::default();
            table.upsert(
                "kacey",
                VendorRoute::Muse {
                    session_id: "s".into(),
                    cwd: None,
                    tmux_target: Some("Elsewhere:1".into()),
                    tmux_pane: None,
                },
                At::from_unix_millis(1),
            );
            table
        };
        let target_after = |pairs: &[(&str, &str)]| {
            let mut table = route();
            table.attach_muse_tmux_windows(&windows(pairs), &At::from_unix_millis(2));
            muse_parts(&muse_route_of(&table, "kacey").unwrap()).1
        };
        // Its window is live: kept, even though the persona has live windows of the two forms.
        assert_eq!(
            target_after(&[("Elsewhere", "1"), ("Kacey", "muse"), ("muse", "kacey")]).as_deref(),
            Some("Elsewhere:1")
        );
        // Its window is gone: replaced by the persona's live window (shared form first) ...
        assert_eq!(
            target_after(&[("Kacey", "muse")]).as_deref(),
            Some("Kacey:muse")
        );
        assert_eq!(
            target_after(&[("Kacey", "muse"), ("muse", "kacey")]).as_deref(),
            Some("muse:kacey")
        );
        // ... or cleared when she has none.
        assert_eq!(target_after(&[("Other", "muse"), ("muse", "mira")]), None);
        assert_eq!(target_after(&[]), None);
    }

    #[test]
    fn muse_tmux_discovery_needs_host_discovery_or_a_test_opt_in_for_that_home_with_a_fake_tmux() {
        let _env = TmuxEnv::unset();
        let home = Path::new("/scan/home");
        assert!(muse_tmux_discovery_enabled(home, false), "host scan");
        assert!(!muse_tmux_discovery_enabled(home, true), "home override");
        // SAFETY: TmuxEnv holds the lock and restores the variables.
        unsafe { std::env::set_var("FL_WIRE_TMUX_BIN", "/nonexistent/fake-tmux") };
        assert!(
            !muse_tmux_discovery_enabled(home, true),
            "a named tmux alone is no opt-in"
        );
        unsafe { std::env::set_var("FL_WIRE_TMUX_DISCOVERY", home) };
        assert!(muse_tmux_discovery_enabled(home, true), "opt-in");
        assert!(
            !muse_tmux_discovery_enabled(Path::new("/other/home"), true),
            "the opt-in names one home"
        );
        unsafe { std::env::remove_var("FL_WIRE_TMUX_BIN") };
        assert!(
            !muse_tmux_discovery_enabled(home, true),
            "opt-in needs a fake tmux"
        );
        unsafe { std::env::set_var("FL_WIRE_TMUX_BIN", "/nonexistent/fake-tmux") };
        unsafe { std::env::set_var("FL_WIRE_DISABLE_HOST_DISCOVERY", "1") };
        assert!(
            !muse_tmux_discovery_enabled(home, false),
            "host discovery off"
        );
        assert!(
            !muse_tmux_discovery_enabled(home, true),
            "host discovery off"
        );
    }

    #[test]
    fn a_home_override_scan_never_runs_tmux() {
        let tmp = TempDir::new().unwrap();
        let env = TmuxEnv::unset();
        // A tmux that would report a live window, reachable only through PATH: not used.
        let bin_dir = tmp.path().join("bin");
        fs::create_dir_all(&bin_dir).unwrap();
        let marker = tmp.path().join("tmux-ran");
        let tmux = bin_dir.join("tmux");
        fs::write(
            &tmux,
            format!(
                "#!/bin/sh\ntouch \"{}\"\necho 'Kacey:muse'\n",
                marker.display()
            ),
        )
        .unwrap();
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&tmux, fs::Permissions::from_mode(0o755)).unwrap();
        }
        let prev_path = std::env::var_os("PATH").unwrap_or_default();
        let mut path = std::ffi::OsString::from(&bin_dir);
        path.push(":");
        path.push(&prev_path);
        // SAFETY: `env` holds the tmux env lock; PATH is restored below.
        unsafe { std::env::set_var("PATH", &path) };
        let home = tmp.path().join("home");
        let mut table = RouteTable::default();
        table.discover_routes(Some(&home), At::from_unix_millis(5));
        unsafe { std::env::set_var("PATH", prev_path) };
        drop(env);

        assert!(!marker.exists(), "tmux ran under a home override");
        assert!(table.entries.is_empty(), "{:?}", table.entries);
    }

    #[test]
    fn a_live_muse_window_makes_a_route_before_the_first_transcript() {
        let tmp = TempDir::new().unwrap();
        let home = tmp.path().join("home");
        let _env = TmuxEnv::fake(
            tmp.path(),
            &home,
            &[
                "Kacey:muse",
                "Kacey:logs",
                "Felix:zsh",
                "muse:muse",
                "Bad Name:muse",
                "artificial-humanity-x:muse",
                "0:zsh",
            ],
        );
        let mut table = RouteTable::default();
        table.discover_routes(Some(&home), At::from_unix_millis(5));

        assert_eq!(
            table.entries.keys().cloned().collect::<Vec<_>>(),
            vec!["kacey".to_string()],
            "{:?}",
            table.entries
        );
        let (session_id, target, cwd) = muse_parts(&muse_route_of(&table, "kacey").unwrap());
        assert_eq!(session_id, "", "no transcript yet");
        assert_eq!(target.as_deref(), Some("Kacey:muse"));
        assert_eq!(cwd, None);
        let log = fs::read_to_string(tmp.path().join("tmux.out")).unwrap();
        assert!(
            log.contains("list-windows -a -F #{session_name}:#{window_name}"),
            "{log}"
        );
    }

    #[test]
    fn a_live_window_of_the_shared_muse_session_makes_a_route_through_discovery() {
        let tmp = TempDir::new().unwrap();
        let home = tmp.path().join("home");
        let _env = TmuxEnv::fake(
            tmp.path(),
            &home,
            &[
                "muse:mira",
                "muse:muse",
                "muse:Bad Name",
                "Kacey:muse",
                "muse:kacey",
            ],
        );
        let mut table = RouteTable::default();
        table.discover_routes(Some(&home), At::from_unix_millis(5));
        let targets: Vec<(String, Option<String>)> = table
            .entries
            .keys()
            .map(|p| (p.clone(), muse_parts(&muse_route_of(&table, p).unwrap()).1))
            .collect();
        assert_eq!(
            targets,
            [
                ("kacey".to_string(), Some("muse:kacey".to_string())),
                ("mira".to_string(), Some("muse:mira".to_string())),
            ]
        );
    }

    #[test]
    fn a_muse_window_does_not_replace_a_route_the_persona_already_has() {
        let at = At::from_unix_millis(5);
        let mut table = RouteTable::default();
        table.upsert(
            "kacey",
            VendorRoute::Codex {
                thread_id: "t".into(),
                cwd: None,
            },
            At::from_unix_millis(1),
        );
        table.attach_muse_tmux_windows(&windows(&[("Kacey", "muse")]), &at);
        assert!(matches!(
            muse_route_of(&table, "kacey"),
            Some(VendorRoute::Codex { .. })
        ));
    }

    #[test]
    fn a_placeholder_muse_route_goes_with_its_window_and_gives_way_to_the_transcript() {
        let tmp = TempDir::new().unwrap();
        let sessions = vec![muse_sessions_dir(tmp.path())];
        let early = At::from_unix_millis(5);
        let mut table = RouteTable::default();
        table.discover_muse_routes_in(&sessions, Some(&windows(&[("Kacey", "muse")])), &early);
        assert_eq!(muse_parts(&muse_route_of(&table, "kacey").unwrap()).0, "");

        // The transcript appears. Its mtime (1) is older than the placeholder (5): still wins.
        let transcript = write_muse_transcript(
            &sessions[0].join("2026/10/27").join(MUSE_SESSION_A),
            &muse_transcript_rows(&muse_hydration_prompt("Kacey")),
        );
        set_mtime(&transcript, 1);
        table.discover_muse_routes_in(&sessions, Some(&windows(&[("Kacey", "muse")])), &early);
        let (session_id, target, _) = muse_parts(&muse_route_of(&table, "kacey").unwrap());
        assert_eq!(session_id, MUSE_SESSION_A);
        assert_eq!(
            target.as_deref(),
            Some("Kacey:muse"),
            "the window's target carries over"
        );

        // A placeholder whose window is gone is dropped; a route with a session id is kept.
        let mut table = RouteTable::default();
        table.discover_muse_routes_in(&[], Some(&windows(&[("Kacey", "muse")])), &early);
        table.discover_muse_routes_in(&[], Some(&windows(&[])), &early);
        assert!(table.entries.is_empty(), "{:?}", table.entries);
        let mut table = RouteTable::default();
        table.discover_muse_routes_in(&sessions, Some(&windows(&[])), &early);
        assert!(table.get("kacey").is_some());
    }

    #[test]
    fn explicit_muse_placeholder_remains_explicit_when_transcript_appears() {
        let tmp = TempDir::new().unwrap();
        let sessions = vec![muse_sessions_dir(tmp.path())];
        let at = At::from_unix_millis(5);
        let mut table = RouteTable::default();
        table.upsert_explicit(
            "kacey",
            VendorRoute::Muse {
                session_id: String::new(),
                cwd: None,
                tmux_target: Some("Kacey:muse".into()),
                tmux_pane: None,
            },
            at.clone(),
        );
        let transcript = write_muse_transcript(
            &sessions[0].join("2026/10/27").join(MUSE_SESSION_A),
            &muse_transcript_rows(&muse_hydration_prompt("Kacey")),
        );
        set_mtime(&transcript, 1);
        table.discover_muse_routes_in(&sessions, Some(&windows(&[("Kacey", "muse")])), &at);
        let entry = table.get("kacey").unwrap();
        assert!(entry.explicit);
        assert!(
            matches!(&entry.route, VendorRoute::Muse { session_id, .. } if session_id == MUSE_SESSION_A)
        );
    }

    #[test]
    fn passive_alias_cannot_evict_an_explicit_session() {
        let route = VendorRoute::Codex {
            thread_id: "same".into(),
            cwd: None,
        };
        let mut table = RouteTable::default();
        table.upsert_explicit("ada", route.clone(), At::from_unix_millis(1));
        table.upsert_discovered("old-alias", route.clone(), 2, &At::from_unix_millis(2));
        assert_eq!(table.get("ada").map(|entry| &entry.route), Some(&route));
        assert!(table.get("old-alias").is_none());

        let mut observed = RouteTable::default();
        observed.upsert("old-alias", route.clone(), At::from_unix_millis(3));
        table.merge_newer(observed);
        assert_eq!(table.get("ada").map(|entry| &entry.route), Some(&route));
        assert!(table.get("old-alias").is_none());
    }

    fn muse_route_with(session_id: &str, target: Option<&str>) -> VendorRoute {
        VendorRoute::Muse {
            session_id: session_id.into(),
            cwd: None,
            tmux_target: target.map(str::to_string),
            tmux_pane: Some("%3".into()),
        }
    }

    #[test]
    fn a_stored_shared_session_target_is_kept_while_its_window_is_live_and_cleared_when_not() {
        let table_with = |target: &str| {
            let mut table = RouteTable::default();
            table.upsert(
                "kacey",
                muse_route_with("s", Some(target)),
                At::from_unix_millis(1),
            );
            table
        };
        let target_after = |stored: &str, pairs: &[(&str, &str)]| {
            let mut table = table_with(stored);
            table.attach_muse_tmux_windows(&windows(pairs), &At::from_unix_millis(2));
            let route = muse_route_of(&table, "kacey").unwrap();
            assert!(
                matches!(&route, VendorRoute::Muse { tmux_pane: Some(p), .. } if p == "%3"),
                "the pane stays: {route:?}"
            );
            muse_parts(&route).1
        };
        // Live: kept (it is a legitimate target now, not a guess).
        assert_eq!(
            target_after("muse:kacey", &[("muse", "kacey")]).as_deref(),
            Some("muse:kacey")
        );
        // Neither form live: cleared.
        assert_eq!(target_after("muse:kacey", &[("Other", "muse")]), None);
        assert_eq!(target_after("muse:kacey", &[("muse", "mira")]), None);
        assert_eq!(target_after("muse:kacey", &[]), None);
        // Its own window is gone but the other form is live: moves to it.
        assert_eq!(
            target_after("muse:kacey", &[("Kacey", "muse")]).as_deref(),
            Some("Kacey:muse")
        );
        // The same holds for the per-persona form.
        assert_eq!(
            target_after("Kacey:muse", &[("Kacey", "muse")]).as_deref(),
            Some("Kacey:muse")
        );
        assert_eq!(target_after("Kacey:muse", &[("Other", "muse")]), None);
        assert_eq!(
            target_after("Kacey:muse", &[("muse", "kacey")]).as_deref(),
            Some("muse:kacey")
        );
    }

    #[test]
    fn a_live_window_of_either_form_makes_a_placeholder_route_preferring_the_shared_one() {
        let at = At::from_unix_millis(5);
        let mut table = RouteTable::default();
        table.attach_muse_tmux_windows(
            &windows(&[
                ("Kacey", "muse"),
                ("muse", "kacey"),
                ("Felix", "muse"),
                ("muse", "mira"),
                // Not personas, or not Muse windows.
                ("muse", "muse"),
                ("muse", "Bad Name"),
                ("muse", "artificial-humanity-x"),
                ("Bad Name", "muse"),
                ("Other", "zsh"),
            ]),
            &at,
        );
        let targets: Vec<(String, Option<String>)> = table
            .entries
            .keys()
            .map(|p| (p.clone(), muse_parts(&muse_route_of(&table, p).unwrap()).1))
            .collect();
        assert_eq!(
            targets,
            [
                ("felix".to_string(), Some("Felix:muse".to_string())),
                ("kacey".to_string(), Some("muse:kacey".to_string())),
                ("mira".to_string(), Some("muse:mira".to_string())),
            ]
        );
        for persona in ["felix", "kacey", "mira"] {
            let (session_id, _, cwd) = muse_parts(&muse_route_of(&table, persona).unwrap());
            assert_eq!((session_id.as_str(), cwd), ("", None), "{persona}");
        }
    }

    #[test]
    fn a_placeholder_for_a_shared_session_window_goes_with_its_window() {
        let at = At::from_unix_millis(5);
        let mut table = RouteTable::default();
        table.attach_muse_tmux_windows(&windows(&[("muse", "kacey")]), &at);
        assert!(table.get("kacey").is_some());
        table.attach_muse_tmux_windows(&windows(&[("muse", "mira")]), &at);
        assert!(table.get("kacey").is_none(), "{:?}", table.entries);
        assert!(table.get("mira").is_some());
    }

    #[test]
    fn muse_tmux_names_keep_exact_targets_and_first_alias_in_each_form() {
        let at = At::from_unix_millis(5);
        let mut table = RouteTable::default();
        table.upsert(
            "retained",
            muse_route_with("retained-session", Some("muse:muse")),
            at.clone(),
        );
        table.upsert(
            "stale",
            muse_route_with("stale-session", Some("Muse:muse")),
            at.clone(),
        );
        table.attach_muse_tmux_windows(
            &windows(&[
                ("MIXED", "muse"),
                ("muse", "  MiXeD  "),
                ("muse", "mixed"),
                ("CI-Alias", "muse"),
                ("ci-alias", "muse"),
                ("Muse", "upper-session"),
                ("upper-window", "Muse"),
                ("muse-copy", "near-session"),
                ("near-window", "muse-copy"),
                ("muse", "muse"),
                ("muse", " MUSE "),
                (" Muse ", "muse"),
                ("muse", "ArtIFICIAL-Humanity-one"),
                ("Artificial-Humanity-two", "muse"),
            ]),
            &at,
        );
        let actual: Vec<_> = table
            .entries
            .keys()
            .map(|persona| {
                let route = muse_route_of(&table, persona).unwrap();
                (persona.as_str(), muse_parts(&route).1)
            })
            .collect();
        assert_eq!(
            actual,
            [
                ("ci-alias", Some("CI-Alias:muse".into())),
                ("mixed", Some("muse:  MiXeD  ".into())),
                ("retained", Some("muse:muse".into())),
                ("stale", None),
            ]
        );
    }

    #[test]
    fn grok_tmux_names_keep_raw_target_spelling_and_existing_personas() {
        let at = At::from_unix_millis(5);
        let mut table = RouteTable::default();
        let retained = muse_route_with("s", Some("Kept:muse"));
        table.upsert("kept", retained.clone(), at.clone());
        table.attach_grok_tmux_placeholders(
            &windows(&[
                ("  MiXeD  ", "grok"),
                ("mixed", "grok"),
                ("Kept", "grok"),
                (" gRoK ", "grok"),
                ("case", "Grok"),
                ("space", "grok "),
                ("near", "grok-copy"),
                ("Artificial-Humanity-near", "grok"),
                ("Bad Name", "grok"),
            ]),
            &at,
        );
        assert_eq!(
            table.entries.keys().map(String::as_str).collect::<Vec<_>>(),
            ["kept", "mixed"]
        );
        assert_eq!(table.get("kept").unwrap().route, retained);
        assert_eq!(
            table.get("mixed").unwrap().route,
            VendorRoute::Grok {
                session_id: String::new(),
                cwd: None,
                tmux_target: Some("  MiXeD  :grok".into()),
                tmux_pane: None,
            }
        );

        let home = TempDir::new().unwrap();
        let without_target = VendorRoute::Grok {
            session_id: "session".into(),
            cwd: None,
            tmux_target: None,
            tmux_pane: None,
        };
        table.upsert("felicia", without_target.clone(), at.clone());
        table.discover_grok_routes(home.path(), false, &at);
        assert_eq!(table.get("felicia").unwrap().route, without_target);

        table.discover_grok_routes(home.path(), true, &at);
        assert!(matches!(
            &table.get("felicia").unwrap().route,
            VendorRoute::Grok { tmux_target, .. } if tmux_target.as_deref() == Some("Felicia:grok")
        ));
        assert!(matches!(
            &table.get("mixed").unwrap().route,
            VendorRoute::Grok { tmux_target, .. } if tmux_target.as_deref() == Some("  MiXeD  :grok")
        ));
    }

    #[test]
    fn a_live_grok_window_without_a_route_becomes_a_placeholder() {
        let at = At::from_unix_millis(5);
        let mut table = RouteTable::default();
        table.attach_grok_tmux_placeholders(
            &windows(&[("Felicia", "grok"), ("grok", "grok"), ("Ada", "claude")]),
            &at,
        );
        match &table.get("felicia").unwrap().route {
            VendorRoute::Grok {
                session_id,
                tmux_target,
                cwd,
                tmux_pane,
            } => {
                assert!(session_id.is_empty());
                assert_eq!(tmux_target.as_deref(), Some("Felicia:grok"));
                assert!(cwd.is_none());
                assert!(tmux_pane.is_none());
            }
            other => panic!("{other:?}"),
        }
        assert!(table.get("grok").is_none());
        assert!(table.get("ada").is_none());
        table.upsert(
            "felicia",
            VendorRoute::Grok {
                session_id: "gs-1".into(),
                cwd: None,
                tmux_target: Some("Felicia:grok".into()),
                tmux_pane: None,
            },
            at.clone(),
        );
        table.attach_grok_tmux_placeholders(&windows(&[("Felicia", "grok")]), &at);
        match &table.get("felicia").unwrap().route {
            VendorRoute::Grok { session_id, .. } => assert_eq!(session_id, "gs-1"),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn a_live_muse_window_keeps_the_persona_when_a_grok_window_is_also_live() {
        let tmp = TempDir::new().unwrap();
        let home = tmp.path().join("home");
        fs::create_dir_all(&home).unwrap();
        let _tmux = TmuxEnv::fake(tmp.path(), &home, &["muse:felicia", "Felicia:grok"]);
        let mut table = RouteTable::default();
        table.discover_routes(Some(&home), At::from_unix_millis(9));
        assert!(
            matches!(
                table.get("felicia").map(|entry| &entry.route),
                Some(VendorRoute::Muse { .. })
            ),
            "{:?}",
            table.entries
        );
    }

    #[test]
    fn discover_routes_inserts_a_grok_placeholder_for_a_live_window() {
        let tmp = TempDir::new().unwrap();
        let home = tmp.path().join("home");
        fs::create_dir_all(&home).unwrap();
        let _tmux = TmuxEnv::fake(tmp.path(), &home, &["Felicia:grok"]);
        let mut table = RouteTable::default();
        table.discover_routes(Some(&home), At::from_unix_millis(9));
        match &table.get("felicia").unwrap().route {
            VendorRoute::Grok {
                session_id,
                tmux_target,
                ..
            } => {
                assert!(session_id.is_empty());
                assert_eq!(tmux_target.as_deref(), Some("Felicia:grok"));
            }
            other => panic!("{other:?}"),
        }
    }

    fn agy_route(conversation_id: &str) -> VendorRoute {
        VendorRoute::Agy {
            conversation_id: conversation_id.into(),
            ls_pid: None,
            ls_address: None,
            csrf_token: None,
            agentapi_exe: None,
        }
    }

    fn codex_route(thread_id: &str) -> VendorRoute {
        VendorRoute::Codex {
            thread_id: thread_id.into(),
            cwd: None,
        }
    }

    #[test]
    fn decommissioned_session_ids_are_dropped_on_discovery() {
        let tmp = TempDir::new().unwrap();
        let home = tmp.path();
        let at = At::from_unix_millis(1);
        let ids = std::collections::BTreeSet::from([
            "conv-1".to_string(),
            "antigravity:ada".to_string(),
            "codex:bob".to_string(),
            "grok:dee".to_string(),
        ]);
        save_decommissioned_session_ids(Some(home), &ids).unwrap();
        let mut table = RouteTable::default();
        table.upsert("ada", agy_route("conv-1"), at.clone());
        table.upsert("bob", codex_route("thread-bob"), at.clone());
        table.upsert(
            "cara",
            VendorRoute::Webhook {
                socket_path: home.join("c.sock"),
            },
            at.clone(),
        );
        table.upsert(
            "dee",
            VendorRoute::Grok {
                session_id: String::new(),
                cwd: None,
                tmux_target: Some("Dee:grok".into()),
                tmux_pane: None,
            },
            at.clone(),
        );
        table.drop_decommissioned_routes(Some(home));
        assert!(table.get("ada").is_none(), "native conversation id");
        assert!(
            table.get("bob").is_some(),
            "thread-bob is not banned by codex:bob"
        );
        assert!(table.get("cara").is_some(), "a webhook route stays");
        assert!(
            table.get("dee").is_some(),
            "an empty grok placeholder is not banned by grok:dee"
        );

        let ids = std::collections::BTreeSet::from(["thread-bob".to_string()]);
        save_decommissioned_session_ids(Some(home), &ids).unwrap();
        let mut table = RouteTable::default();
        table.upsert("bob", codex_route("thread-bob"), at.clone());
        table.upsert("eve", codex_route("thread-eve"), at.clone());
        table.drop_decommissioned_routes(Some(home));
        assert!(table.get("bob").is_none(), "thread-bob is banned");
        assert!(table.get("eve").is_some(), "a different thread stays");

        let mut table = RouteTable::default();
        table.upsert("bob", codex_route("thread-bob-2"), at);
        table.drop_decommissioned_routes(Some(home));
        assert!(
            table.get("bob").is_some(),
            "a different thread id for bob stays"
        );
    }

    #[test]
    fn passive_rediscovery_cannot_restore_revoked_external_codex_registration() {
        let mut base = RouteTable::default();
        let register = |table: &mut RouteTable, registered_at| {
            table
                .register_route_checked(RegisterRouteCheckArgs {
                    persona: "feira".into(),
                    route: codex_route("019b5a11-bc52-7000-8000-0000000000ee"),
                    explicit: true,
                    replace: false,
                    hosted_id: None,
                    hydration_generation: None,
                    hosted_session_verified: false,
                    unverified_process: false,
                    allow_host_probes: false,
                    incumbent_dead_override: None,
                    at: At::from_unix_millis(registered_at),
                })
                .unwrap();
        };
        register(&mut base, 100);
        let original = base.get("feira").unwrap();
        assert!(base.has_registered_external_codex_thread(original));

        let mut working = base.clone();
        working.upsert_discovered(
            "feira",
            codex_route("019b5a11-bc52-7000-8000-0000000000ff"),
            200,
            &At::from_unix_millis(200),
        );
        working.upsert_discovered(
            "feira",
            original.route.clone(),
            300,
            &At::from_unix_millis(300),
        );
        assert!(working.get("feira").unwrap().explicit);
        assert!(!working.has_registered_external_codex_thread(working.get("feira").unwrap()));

        let mut live = base.clone();
        live.merge_daemon_dispatch_result(&base, working.clone());
        assert_eq!(live.get("feira").unwrap().route, original.route);
        assert!(!live.has_registered_external_codex_thread(live.get("feira").unwrap()));

        let mut concurrent = base.clone();
        register(&mut concurrent, 350);
        concurrent.merge_daemon_dispatch_result(&base, working.clone());
        assert!(concurrent.has_registered_external_codex_thread(concurrent.get("feira").unwrap()));

        // A disk reader can miss the intermediate replacement and receive only the
        // changed row with the original UUID. Verify that it cannot inherit proof.
        let disk_snapshot = |table: &RouteTable| {
            serde_json::from_value(serde_json::to_value(table).unwrap()).unwrap()
        };
        let before = disk_snapshot(&base);
        let after = disk_snapshot(&working);
        let mut live = base.clone();
        live.apply_persisted_delta(&before, &before, |_| Ok(None));
        assert!(live.has_registered_external_codex_thread(live.get("feira").unwrap()));
        live.apply_persisted_delta(&before, &after, |_| Ok(None));
        let selected = live.get("feira").unwrap();
        assert_eq!(selected.route, original.route);
        assert_eq!(selected.updated_at, At::from_unix_millis(300));
        assert!(!live.has_registered_external_codex_thread(selected));

        let mut live = base.clone();
        let empty = RouteTable::default();
        live.apply_persisted_delta(&before, &empty, |_| Ok(None));
        assert!(live.get("feira").is_none());
        assert!(!live.has_registered_external_codex_thread(original));
        live.apply_persisted_delta(&empty, &before, |_| Ok(None));
        assert!(!live.has_registered_external_codex_thread(live.get("feira").unwrap()));
    }

    #[test]
    fn a_reregistered_route_survives_discover_routes_and_the_old_native_id_does_not() {
        let tmp = TempDir::new().unwrap();
        let home = tmp.path();
        let transcript = agy_registration_fixture(home, "conv-new", "Ada", 5);
        fs::create_dir_all(home).unwrap();
        let banned = std::collections::BTreeSet::from([
            "conv-old".to_string(),
            "gs-old".to_string(),
            "antigravity:ada".to_string(),
            "grok:ada".to_string(),
        ]);
        save_decommissioned_session_ids(Some(home), &banned).unwrap();
        let at = At::from_unix_millis(5);
        let mut table = RouteTable::default();
        table.upsert("ada", agy_route("conv-new"), at.clone());
        table.discover_routes(Some(home), at.clone());
        match table.get("ada").map(|entry| &entry.route) {
            Some(VendorRoute::Agy {
                conversation_id, ..
            }) => assert_eq!(conversation_id, "conv-new"),
            other => panic!("new native id must stay deliverable: {other:?}"),
        }
        // The later Grok-only cases must not rediscover this Antigravity session.
        fs::remove_file(transcript).unwrap();

        table.upsert(
            "ada",
            VendorRoute::Grok {
                session_id: String::new(),
                cwd: None,
                tmux_target: Some("Ada:grok".into()),
                tmux_pane: None,
            },
            at.clone(),
        );
        table.discover_routes(Some(home), at.clone());
        assert!(
            matches!(
                table.get("ada").map(|entry| &entry.route),
                Some(VendorRoute::Grok { session_id, .. }) if session_id.is_empty()
            ),
            "an empty grok id is not banned by grok:ada"
        );

        table.upsert(
            "ada",
            VendorRoute::Grok {
                session_id: "gs-old".into(),
                cwd: None,
                tmux_target: Some("Ada:grok".into()),
                tmux_pane: None,
            },
            at.clone(),
        );
        table.discover_routes(Some(home), at.clone());
        assert!(table.get("ada").is_none(), "the old grok id stays banned");

        table.upsert("ada", agy_route("conv-old"), at.clone());
        table.discover_routes(Some(home), at);
        assert!(
            table.get("ada").is_none(),
            "the old conversation id stays banned"
        );
    }

    #[test]
    fn list_tmux_windows_answers_none_when_tmux_cannot_be_trusted() {
        let tmp = TempDir::new().unwrap();
        let home = tmp.path().join("home");
        {
            let _env = TmuxEnv::fake_script(tmp.path(), &home, "echo 'Kacey:muse'\nexit 1\n");
            assert_eq!(
                list_tmux_windows_within(Duration::from_secs(5)),
                None,
                "a non-zero exit (no server running) is not an empty list"
            );
        }
        {
            let _env = TmuxEnv::fake_script(tmp.path(), &home, "exec sleep 5\n");
            let started = Instant::now();
            assert_eq!(list_tmux_windows_within(Duration::from_millis(200)), None);
            assert!(started.elapsed() < Duration::from_secs(3));
        }
        {
            let _env = TmuxEnv::unset();
            // SAFETY: `_env` holds the tmux env lock and restores the variable.
            unsafe { std::env::set_var("FL_WIRE_TMUX_BIN", tmp.path().join("missing-tmux")) };
            assert_eq!(list_tmux_windows_within(Duration::from_secs(1)), None);
        }
        {
            let _env = TmuxEnv::fake_script(tmp.path(), &home, "echo 'Kacey:muse'\n");
            assert_eq!(
                list_tmux_windows_within(Duration::from_secs(5)),
                Some(windows(&[("Kacey", "muse")]))
            );
        }
        {
            let _env = TmuxEnv::fake_script(tmp.path(), &home, ":\n");
            assert_eq!(
                list_tmux_windows_within(Duration::from_secs(5)),
                Some(Vec::new()),
                "an answer with no windows is trustworthy"
            );
        }
    }

    #[test]
    fn list_tmux_windows_reads_output_larger_than_a_pipe_without_waiting_for_the_timeout() {
        let tmp = TempDir::new().unwrap();
        let home = tmp.path().join("home");
        // ~190 KB of output, far above a 64 KB pipe buffer.
        let body =
            "i=0\nwhile [ $i -lt 8000 ]; do echo \"Session$i:window-name-$i\"; i=$((i+1)); done\n";
        let _env = TmuxEnv::fake_script(tmp.path(), &home, body);
        let started = Instant::now();
        let found = list_tmux_windows_within(Duration::from_secs(3)).expect("tmux answered");
        assert_eq!(found.len(), 8000);
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "stalled on a full pipe: {:?}",
            started.elapsed()
        );
    }

    #[test]
    fn an_untrustworthy_tmux_answer_leaves_muse_routes_untouched() {
        for body in ["exit 1\n", "exec sleep 10\n"] {
            let tmp = TempDir::new().unwrap();
            let home = tmp.path().join("home");
            fs::create_dir_all(&home).unwrap();
            let _env = TmuxEnv::fake_script(tmp.path(), &home, body);
            let mut table = RouteTable::default();
            table.upsert(
                "kacey",
                muse_route_with("", Some("Kacey:muse")),
                At::from_unix_millis(1),
            );
            table.upsert(
                "mira",
                muse_route_with("s", Some("muse:mira")),
                At::from_unix_millis(1),
            );
            let before = table.entries.clone();
            table.discover_routes(Some(&home), At::from_unix_millis(5));
            assert_eq!(
                table.entries, before,
                "placeholder dropped or target changed ({body:?})"
            );
        }
    }

    #[test]
    fn a_placeholder_muse_route_does_not_shadow_a_grok_transcript_route() {
        let tmp = TempDir::new().unwrap();
        let home = tmp.path().join("home");
        let grok_dir = home.join(".grok/sessions");
        fs::create_dir_all(&grok_dir).unwrap();
        let transcript = grok_dir.join("g1.jsonl");
        fs::write(
            &transcript,
            "{\"session_id\":\"g1\",\"agentName\":\"Kacey\",\"cwd\":\"/tmp\"}\n",
        )
        .unwrap();
        // Older than the scan, so a placeholder stamped at the scan time would beat it.
        set_mtime(&transcript, 1);
        let _env = TmuxEnv::fake(tmp.path(), &home, &["Kacey:muse", "Felix:muse"]);
        let mut table = RouteTable::default();
        table.discover_routes(Some(&home), At::from_unix_millis(5));
        assert!(
            matches!(
                muse_route_of(&table, "kacey"),
                Some(VendorRoute::Grok { .. })
            ),
            "{:?}",
            table.get("kacey")
        );
        // A persona with no route of its own still gets the placeholder.
        assert_eq!(muse_parts(&muse_route_of(&table, "felix").unwrap()).0, "");
    }

    #[test]
    fn muse_discovery_reads_only_the_head_of_a_transcript() {
        let tmp = TempDir::new().unwrap();
        let dir = muse_sessions_dir(tmp.path())
            .join("2026/10/27")
            .join(MUSE_SESSION_A);
        let path =
            write_muse_transcript(&dir, &muse_transcript_rows(&muse_hydration_prompt("Kacey")));
        {
            use std::io::Write;
            let mut file = fs::OpenOptions::new().append(true).open(&path).unwrap();
            // Past the head: 4 MB of rows, then bytes that are not UTF-8 (a whole-file
            // `read_to_string` would refuse the file).
            let row = format!("\n{{\"pad\":\"{}\"}}", "x".repeat(990));
            for _ in 0..4000 {
                file.write_all(row.as_bytes()).unwrap();
            }
            file.write_all(b"\n\xff\xfe\n").unwrap();
        }
        assert!(fs::metadata(&path).unwrap().len() > 3_000_000);
        assert!(fs::read_to_string(&path).is_err());
        let mut table = RouteTable::default();
        table.discover_routes(Some(tmp.path()), At::from_unix_millis(5));
        let (session_id, _, _) = muse_parts(&muse_route_of(&table, "kacey").unwrap());
        assert_eq!(session_id, MUSE_SESSION_A);
    }

    #[test]
    fn a_codex_subagent_rollout_has_no_thread_id_and_a_scan_reads_only_the_head() {
        let tmp = TempDir::new().unwrap();
        let day = tmp.path().join(".codex/sessions/2026/11/05");
        fs::create_dir_all(&day).unwrap();
        let thread_id = "01a0a9ce-1111-7222-8333-ea40058ed587";
        let sub = day.join(format!("rollout-2026-11-05T00-00-00-{thread_id}.jsonl"));
        fs::write(
            &sub,
            serde_json::json!({
                "type": "session_meta",
                "payload": {
                    "id": thread_id,
                    "cwd": "/tmp/sub",
                    "thread_source": "subagent",
                    "parent_thread_id": "parent-thread",
                    "source": { "subagent": { "id": "child" } }
                }
            })
            .to_string()
                + "\n",
        )
        .unwrap();
        assert_eq!(extract_codex_rollout_meta(&sub).0, "");

        let source_only = day.join("source-only.jsonl");
        fs::write(
            &source_only,
            "{\"type\":\"session_meta\",\"payload\":{\"id\":\"other\",\"source\":{\"subagent\":{}}}}\n",
        )
        .unwrap();
        assert_eq!(extract_codex_rollout_meta(&source_only).0, "");

        let parent_only = day.join("parent-only.jsonl");
        fs::write(
            &parent_only,
            "{\"type\":\"session_meta\",\"payload\":{\"id\":\"parented\",\"parent_thread_id\":\"parent-thread\"}}\n",
        )
        .unwrap();
        assert_eq!(extract_codex_rollout_meta(&parent_only).0, "");

        let source_kind = day.join("thread-source-only.jsonl");
        fs::write(
            &source_kind,
            "{\"type\":\"session_meta\",\"payload\":{\"id\":\"sourced\",\"thread_source\":\"subagent\"}}\n",
        )
        .unwrap();
        assert_eq!(extract_codex_rollout_meta(&source_kind).0, "");

        let head = day.join("head.jsonl");
        {
            use std::io::Write;
            let mut file = fs::File::create(&head).unwrap();
            writeln!(
                file,
                "{}",
                serde_json::json!({
                    "type": "user",
                    "content": "agent-msg register Freya"
                })
            )
            .unwrap();
            file.write_all(&vec![0xff; 2_000_000]).unwrap();
        }
        assert!(fs::read_to_string(&head).is_err());
        assert_eq!(
            scan_transcript_for_persona(&head, 50).as_deref(),
            Some("freya")
        );
    }

    #[test]
    fn codex_rollout_metadata_preserves_legacy_scan_and_fallback() {
        let tmp = TempDir::new().unwrap();
        let path = tmp.path().join("ordinary.jsonl");
        fs::write(
            &path,
            concat!(
                "malformed\n",
                "{\"type\":\"response_item\",\"payload\":{\"id\":\"item\",\"cwd\":\" ./raw/../cwd \"},\"cwd\":\"other\"}\n",
                "{\"payload\":{\"session_id\":null,\"id\":\"masked\"},\"id\":\"also-masked\"}\n",
                "{\"payload\":{\"session_id\":\" raw-id \",\"id\":\"other\"},\"cwd\":\"later\"}\n",
                "{\"payload\":{\"parent_thread_id\":null}}\n",
            ),
        )
        .unwrap();
        assert_eq!(
            extract_codex_rollout_meta(&path),
            (" raw-id ".into(), Some(PathBuf::from(" ./raw/../cwd ")))
        );

        fs::write(
            &path,
            "{\"id\":\"incomplete\"}\n{\"type\":\"response_item\",\"payload\":{\"parent_thread_id\":null}}\n",
        )
        .unwrap();
        assert_eq!(extract_codex_rollout_meta(&path), (String::new(), None));

        let mut head = "malformed\n".repeat(19);
        head.push_str("{\"id\":\"twentieth\"}\n{\"payload\":{\"parent_thread_id\":null}}\n");
        fs::write(&path, head).unwrap();
        assert_eq!(
            extract_codex_rollout_meta(&path),
            ("twentieth".into(), None)
        );

        let tail = "x".repeat(36);
        let tail_path = tmp.path().join(format!("rollout-prefix-{tail}.jsonl"));
        assert_eq!(extract_codex_rollout_meta(&tail_path), (tail, None));

        // The attempted 36-byte suffix starts inside `é` and must use the full stem.
        let stem = format!("rollout-prefix-é{}", "x".repeat(35));
        let unicode_path = tmp.path().join(format!("{stem}.jsonl"));
        let mut oversized_head = vec![b'x'; TRANSCRIPT_HEAD_MAX_BYTES as usize];
        oversized_head.extend_from_slice(b"\n{\"id\":\"past-byte-limit\"}\n");
        fs::write(&unicode_path, oversized_head).unwrap();
        assert_eq!(extract_codex_rollout_meta(&unicode_path), (stem, None));
    }

    #[test]
    fn parse_tmux_windows_splits_at_the_first_colon() {
        assert_eq!(
            parse_tmux_windows("Kacey:muse\nFelix:a:b\n\nnocolon\n:x\ny:\n"),
            windows(&[("Kacey", "muse"), ("Felix", "a:b")])
        );
    }

    #[test]
    fn resolve_cwd_persona_md_ignores_name_agnostic_prose_and_accepts_proper_names() {
        let tmp = TempDir::new().unwrap();
        let competitive_dir = tmp.path().join("kaggle-gemma4");
        fs::create_dir_all(&competitive_dir).unwrap();
        fs::write(
            competitive_dir.join("PERSONA.md"),
            "# Kaggle Persona\n\nYou are highly competitive and rigorous.\nYou are a resident engineer.\n",
        )
        .unwrap();
        assert_eq!(resolve_cwd_persona_md(&competitive_dir), None);

        let named_dir = tmp.path().join("ai-lab");
        fs::create_dir_all(&named_dir).unwrap();
        fs::write(
            named_dir.join("PERSONA.md"),
            "# Lab Manager\n\nYou are Jarvis, the lab manager for AI-Lab-0.\n",
        )
        .unwrap();
        assert_eq!(
            resolve_cwd_persona_md(&named_dir).as_deref(),
            Some("jarvis")
        );
    }

    #[test]
    fn scan_text_for_persona_prefers_later_registration_and_latest_field_over_early_typo() {
        let prompt_then_reg = [
            serde_json::json!({
                "type": "USER_INPUT",
                "content": "You are Kayce, take up residence in Kaggle-Gemma4."
            })
            .to_string(),
            serde_json::json!({
                "type": "PLANNER_RESPONSE",
                "tool_calls": [{
                    "name": "run_command",
                    "arguments": {"cmd": "agent-msg register Kacey --project Kaggle-Gemma4 --role journalist"}
                }]
            })
            .to_string(),
        ]
        .join("\n");
        assert_eq!(
            scan_text_for_persona(&prompt_then_reg, 50).as_deref(),
            Some("kacey")
        );

        let typo_then_rename = [
            serde_json::json!({"type": "custom-title", "customTitle": "Ferrisd"}).to_string(),
            serde_json::json!({"type": "user", "message": {"role": "user", "content": "You are Ferrisd"}}).to_string(),
            serde_json::json!({"type": "agent-name", "agentName": "Ferris"}).to_string(),
        ]
        .join("\n");
        assert_eq!(
            scan_text_for_persona(&typo_then_rename, 50).as_deref(),
            Some("ferris")
        );

        let prose_register_conjunction = serde_json::json!({
            "type": "USER_INPUT",
            "content": "Please take the name of Fenris and take up residence in FerroLoop. Register with fl agent register and agent-msg register, and check in with Ferris."
        })
        .to_string();
        assert_eq!(
            scan_text_for_persona(&prose_register_conjunction, 50).as_deref(),
            Some("fenris")
        );
    }

    #[test]
    fn scan_text_for_persona_keeps_native_flags_and_generic_field_precedence() {
        let scan = |rows: &[Value]| {
            let text = rows
                .iter()
                .map(Value::to_string)
                .collect::<Vec<_>>()
                .join("\n");
            scan_text_for_persona(&text, 50)
        };
        let accepted = serde_json::json!({
            "agentName": "FromName", "customTitle": "FromTitle", "persona": "FromPersona",
            "isMeta": "true", "isSidechain": false
        });
        let rejected = [
            serde_json::json!({"persona": "WrongMeta", "isMeta": true}),
            serde_json::json!({"persona": "WrongSidechain", "isSidechain": true}),
            serde_json::json!({"persona": "WrongSynthetic", "synthetic_reason": null}),
            serde_json::json!({"persona": "WrongTool", "type": "generic"}),
            serde_json::json!({"persona": "WrongNestedTool", "type": "response_item",
                "payload": {"type": "TOOL_RESULT"}}),
        ];
        let rows = [std::slice::from_ref(&accepted), &rejected].concat();
        assert_eq!(scan(&rows).as_deref(), Some("frompersona"));
        assert_eq!(
            scan(&[serde_json::json!({
                "agentName": "FromName", "customTitle": "FromTitle", "persona": "!!!"
            })])
            .as_deref(),
            Some("fromtitle")
        );
    }

    #[cfg(unix)]
    #[test]
    fn codex_rollout_files_preserve_physical_order_and_candidates() {
        use std::os::unix::fs::symlink;
        use std::os::unix::net::UnixListener;

        let tmp = TempDir::new().unwrap();
        let home = tmp.path();
        assert!(codex_rollout_files(home).is_empty());

        let root = home.join(".codex").join("sessions");
        let branch = root.join("inside");
        let level_four = branch.join("level2/level3/level4");
        fs::create_dir_all(level_four.join("level5")).unwrap();
        let deepest = level_four.join("boundary.jsonl");
        fs::write(&deepest, "{}").unwrap();
        fs::write(level_four.join("level5/ignored.jsonl"), "{}").unwrap();

        let flat = root.join("arbitrary.jsonl");
        fs::write(&flat, "{}").unwrap();
        fs::write(root.join("ignored.JSONL"), "{}").unwrap();
        let outside = home.join("outside");
        fs::create_dir(&outside).unwrap();
        fs::write(outside.join("linked.jsonl"), "{}").unwrap();
        let linked_dir = root.join("linked-dir.jsonl");
        symlink(&outside, &linked_dir).unwrap();
        let linked_file = root.join("linked-file.jsonl");
        symlink(&flat, &linked_file).unwrap();
        let dangling = root.join("dangling.jsonl");
        symlink(home.join("absent"), &dangling).unwrap();
        let socket = root.join("socket.jsonl");
        let _socket = UnixListener::bind(&socket).unwrap();

        let mut expected = Vec::new();
        for entry in fs::read_dir(&root).unwrap() {
            let path = entry.unwrap().path();
            if path == branch {
                expected.push(deepest.clone());
            } else if path == linked_dir {
                expected.push(linked_dir.join("linked.jsonl"));
            } else if [&flat, &linked_file, &dangling, &socket].contains(&&path) {
                expected.push(path);
            }
        }

        assert_eq!(expected.len(), 6);
        assert_eq!(codex_rollout_files(home), expected);
    }

    #[cfg(unix)]
    #[test]
    fn discover_codex_routes_skips_invalid_index_and_keeps_tie_order() {
        use std::os::unix::fs::symlink;

        let tmp = TempDir::new().unwrap();
        let home = tmp.path();
        codex_rollout_fixture(home, "rollout-thread", "Freya", 2_000);
        let index = home.join(".codex").join("session_index.jsonl");
        let first_row = r#"{"id":"first","agentName":"Fiona","cwd":" ./raw "}"#;
        let scan = || {
            let mut table = RouteTable::default();
            table.discover_codex_routes(home, &At::from_unix_millis(9_000));
            assert!(matches!(
                table.get("freya").map(|entry| &entry.route),
                Some(VendorRoute::Codex { thread_id, .. }) if thread_id == "rollout-thread"
            ));
            table
        };

        assert!(scan().get("fiona").is_none());
        fs::create_dir(&index).unwrap();
        assert!(scan().get("fiona").is_none());
        fs::remove_dir(&index).unwrap();
        let mut invalid = first_row.as_bytes().to_vec();
        invalid.extend_from_slice(b"\n\xff\n");
        fs::write(&index, invalid).unwrap();
        assert!(scan().get("fiona").is_none());
        fs::remove_file(&index).unwrap();

        let source = home.join("index-target");
        fs::write(
            &source,
            format!("{first_row}\nnot-json\n{{\"id\":\"second\",\"agentName\":\"Fiona\"}}\n"),
        )
        .unwrap();
        set_mtime(&source, 3_000);
        symlink(&source, &index).unwrap();

        let table = scan();
        let first = table.get("fiona").unwrap();
        assert_eq!(
            first.route,
            VendorRoute::Codex {
                thread_id: "first".into(),
                cwd: Some(PathBuf::from(" ./raw ")),
            }
        );
        assert_eq!(first.updated_at.unix_millis(), 3_000);
    }

    #[test]
    fn discover_codex_routes_ignores_thread_name_and_title_in_session_index() {
        let tmp = TempDir::new().unwrap();
        let home = tmp.path();
        let codex_dir = home.join(".codex");
        fs::create_dir_all(&codex_dir).unwrap();
        fs::write(
            codex_dir.join("session_index.jsonl"),
            [
                serde_json::json!({
                    "id": "thread-update",
                    "thread_name": "Update",
                    "title": "Update",
                    "cwd": "/tmp"
                })
                .to_string(),
                serde_json::json!({
                    "id": "thread-kage",
                    "agentName": "Kage",
                    "thread_name": "Update",
                    "cwd": "/tmp"
                })
                .to_string(),
            ]
            .join("\n"),
        )
        .unwrap();

        let mut table = RouteTable::default();
        table.discover_routes(Some(home), At::from_unix_millis(100));
        assert!(table.get("update").is_none(), "{:?}", table.entries);
        assert!(matches!(
            table.get("kage").map(|e| &e.route),
            Some(VendorRoute::Codex { thread_id, .. }) if thread_id == "thread-kage"
        ));
    }

    #[test]
    fn discover_codex_routes_keeps_session_index_aliases_and_recency_order() {
        let tmp = TempDir::new().unwrap();
        let home = tmp.path();
        let codex = home.join(".codex");
        let sessions = codex.join("sessions");
        fs::create_dir_all(&sessions).unwrap();
        let rollout = sessions.join("rollout-matching.jsonl");
        fs::write(&rollout, r#"{"id":"matching","cwd":"rollout-cwd"}"#).unwrap();
        set_mtime(&rollout, 2_000);

        let index = codex.join("session_index.jsonl");
        fs::write(
            &index,
            [
                r#"{"id":" primary ","thread_id":"fallback","agentName":" Primary ","persona":"fallback","cwd":" ./raw ","updated_at":"1970-01-01T00:00:03.500Z"}"#,
                r#"{"thread_id":"","persona":"legacy","cwd":"","updated_at":"1970-01-01T00:00:00Z"}"#,
                r#"{"id":"matching","agentName":"recent","cwd":7,"updated_at":"1970-01-01T00:00:04Z"}"#,
                r#"{"id":null,"thread_id":"ignored","agentName":"null-id"}"#,
                r#"{"id":7,"thread_id":"ignored","agentName":"numeric-id"}"#,
                r#"{"id":"ignored","agentName":null,"persona":"null-persona"}"#,
                r#"{"id":"ignored","agentName":7,"persona":"numeric-persona"}"#,
                r#"{"id":"ignored","agentName":" ","persona":"blank-persona"}"#,
                r#"{"id":"ignored","agentName":" Status "}"#,
                r#"{"id":"ignored","agentName":"broken"#,
            ]
            .join("\n"),
        )
        .unwrap();
        set_mtime(&index, 1_000);

        let mut table = RouteTable::default();
        table.discover_codex_routes(home, &At::from_unix_millis(5_000));
        assert_eq!(table.entries.len(), 3, "{:?}", table.entries);
        for (persona, thread_id, cwd, millis) in [
            ("primary", " primary ", Some(" ./raw "), 3_500),
            ("legacy", "", Some(""), 1_000),
            ("recent", "matching", None, 2_000),
        ] {
            let entry = table.get(persona).unwrap();
            assert_eq!(
                entry.route,
                VendorRoute::Codex {
                    thread_id: thread_id.into(),
                    cwd: cwd.map(PathBuf::from),
                },
                "{persona}",
            );
            assert_eq!(entry.updated_at.unix_millis(), millis, "{persona}");
        }
    }

    #[test]
    fn route_table_deduplicates_session_ids_and_resolve_persona_prefers_registered_newest() {
        let agy = |cid: &str| VendorRoute::Agy {
            conversation_id: cid.into(),
            ls_pid: None,
            ls_address: None,
            csrf_token: None,
            agentapi_exe: None,
        };
        let mut table = RouteTable::default();
        table.upsert("highly", agy("conv-kayla"), At::from_unix_millis(100));
        table.upsert("kayla", agy("conv-kayla"), At::from_unix_millis(200));
        assert!(table.get("highly").is_none(), "stale alias must be evicted");
        assert!(table.get("kayla").is_some());

        // Merging an older alias with the same conversation_id must be ignored;
        // merging a newer canonical persona must evict the older alias.
        let mut stale_other = RouteTable::default();
        stale_other.upsert("highly", agy("conv-kayla"), At::from_unix_millis(150));
        stale_other.upsert("sonya", agy("conv-sonya"), At::from_unix_millis(300));
        table.upsert("github-44", agy("conv-sonya"), At::from_unix_millis(100));
        table.merge_newer(stale_other);
        assert!(table.get("highly").is_none());
        assert!(table.get("kayla").is_some());
        assert!(table.get("github-44").is_none());
        assert!(table.get("sonya").is_some());

        // When routes loaded from disk contain both an alphabetically earlier alias and the
        // canonical persona for the same session ID, resolve_persona_traced prefers the
        // registered active agent (and newest timestamp when neither is registered).
        let mut raw_routes = RouteTable::default();
        raw_routes.entries.insert(
            "highly".into(),
            RouteEntry {
                persona: "highly".into(),
                route: agy("conv-shared"),
                updated_at: At::from_unix_millis(500),
                identity_at: None,
                explicit: false,
                hosted_id: None,
                hydration_generation: None,
                registered_hosted_native_id: None,
                external_rebind_from: None,
                pid_start_time: None,
            },
        );
        raw_routes.entries.insert(
            "kayla".into(),
            RouteEntry {
                persona: "kayla".into(),
                route: agy("conv-shared"),
                updated_at: At::from_unix_millis(200),
                identity_at: None,
                explicit: false,
                hosted_id: None,
                hydration_generation: None,
                registered_hosted_native_id: None,
                external_rebind_from: None,
                pid_start_time: None,
            },
        );
        let store = MemStore::default();
        store
            .register_agent(RegisterAgentArgs {
                display_name: "Kayla".into(),
                email: None,
                project: "kaggle-gemma4".into(),
                role: AgentRole::Lead,
                extra_areas: vec![],
                create_area: true,
                replace: false,
                at: At::from_unix_millis(10),
                by: "owner".into(),
            })
            .unwrap();
        let env = |k: &str| {
            (k == "ANTIGRAVITY_CONVERSATION_ID").then(|| std::ffi::OsString::from("conv-shared"))
        };
        let tmp = TempDir::new().unwrap();
        let (resolved_reg, _) = resolve_persona_traced(
            None,
            None,
            tmp.path(),
            Some(&store),
            || raw_routes.clone(),
            &env,
        );
        assert_eq!(resolved_reg, "kayla");

        // Without registry, the newer updated_at wins over alphabetical order.
        raw_routes.entries.get_mut("kayla").unwrap().updated_at = At::from_unix_millis(600);
        let (resolved_newer, _) =
            resolve_persona_traced(None, None, tmp.path(), None, || raw_routes, &env);
        assert_eq!(resolved_newer, "kayla");
    }

    #[test]
    fn agy_subagent_transcript_starting_with_system_message_is_ignored() {
        let tmp = TempDir::new().unwrap();
        let transcript = tmp.path().join("transcript.jsonl");
        fs::write(
            &transcript,
            concat!(
                "{\"step_index\":0,\"type\":\"SYSTEM_MESSAGE\",\"content\":\"The following is a <SYSTEM_MESSAGE> not actually sent by the user.\\n\\n<SYSTEM_MESSAGE>\\nYou are a subagent.\\n</SYSTEM_MESSAGE>\"}\n",
                "{\"step_index\":1,\"type\":\"PLANNER_RESPONSE\",\"content\":\"agent-msg register Felicity\"}\n",
            ),
        )
        .unwrap();
        assert_eq!(scan_transcript_for_persona(&transcript, 50), None);
    }

    #[test]
    fn agy_subagent_marker_scan_uses_fifty_physical_lines() {
        let marker = r#"{"type":"SYSTEM_MESSAGE","payload":{"body":[{"text":"before <SYSTEM_MESSAGE> after"}]}}"#;
        let identity = r#"{"type":"USER_INPUT","content":"fl wire register Kayla"}"#;
        let transcript =
            |blank_lines: usize| format!("{}{marker}\n{identity}", " \n".repeat(blank_lines));
        assert_eq!(scan_text_for_persona(&transcript(49), 52), None);
        assert_eq!(
            scan_text_for_persona(&transcript(50), 52).as_deref(),
            Some("kayla"),
        );
    }

    fn agy_registration_fixture(
        home: &Path,
        conversation_id: &str,
        persona: &str,
        ms: u64,
    ) -> PathBuf {
        let text = serde_json::json!({"type": "USER_INPUT", "content": format!("fl wire register {persona}")});
        agy_transcript_fixture(home, conversation_id, &text.to_string(), ms)
    }

    fn agy_transcript_fixture(home: &Path, conversation_id: &str, text: &str, ms: u64) -> PathBuf {
        let transcript = home
            .join(".gemini/antigravity-cli/brain")
            .join(conversation_id)
            .join(".system_generated/logs/transcript.jsonl");
        fs::create_dir_all(transcript.parent().unwrap()).unwrap();
        fs::write(&transcript, text).unwrap();
        set_mtime(&transcript, ms);
        transcript
    }

    thread_local! {
        pub(super) static AGY_REJECTION_DIAGNOSTICS: std::cell::RefCell<Vec<String>> = const { std::cell::RefCell::new(Vec::new()) };
    }

    #[cfg(unix)]
    #[test]
    fn passive_agy_brain_preserves_candidate_order_and_source_reasons() {
        use std::ffi::OsStr;
        use std::os::unix::ffi::OsStrExt;
        use std::os::unix::fs::symlink;

        let tmp = TempDir::new().unwrap();
        let home = tmp.path();
        let brain = home.join(".gemini").join("antigravity-cli").join("brain");
        let scan_rejected_claim = |conversation_id: &str| {
            let mut table = RouteTable::default();
            table.upsert(
                "fiona",
                agy_route(conversation_id),
                At::from_unix_millis(100),
            );
            AGY_REJECTION_DIAGNOSTICS.with(|lines| lines.borrow_mut().clear());
            let candidates = table.revalidate_passive_agy_entries(home);
            assert!(table.get("fiona").is_none());
            let errors =
                AGY_REJECTION_DIAGNOSTICS.with(|lines| std::mem::take(&mut *lines.borrow_mut()));
            assert_eq!(errors.len(), 1);
            let fields: serde_json::Value = serde_json::from_str(
                errors[0]
                    .strip_prefix("fl-wire: rejected passive Antigravity claim ")
                    .unwrap(),
            )
            .unwrap();
            assert_eq!(fields["conversation_id"], conversation_id);
            (candidates, fields["reason"].as_str().unwrap().to_owned())
        };

        let (candidates, reason) = scan_rejected_claim("absent");
        assert!(candidates.is_empty());
        assert_eq!(reason, "source missing");

        fs::create_dir_all(brain.parent().unwrap()).unwrap();
        fs::write(&brain, "").unwrap();
        let (candidates, reason) = scan_rejected_claim("absent");
        assert!(candidates.is_empty());
        assert_eq!(reason, "source directory unreadable");

        fs::remove_file(&brain).unwrap();
        fs::create_dir_all(brain.join("no-transcript")).unwrap();
        fs::write(brain.join("file-shadow"), "").unwrap();

        let raw_id = " .raw id ";
        let raw = agy_registration_fixture(home, raw_id, "Kayla", 10);
        let outside_home = home.join("outside");
        agy_registration_fixture(&outside_home, "linked-target", "Kacey", 20);
        symlink(
            outside_home.join(".gemini/antigravity-cli/brain/linked-target"),
            brain.join("linked"),
        )
        .unwrap();

        let non_utf8 = brain
            .join(OsStr::from_bytes(b"non-utf8-\xff"))
            .join(".system_generated/logs/transcript.jsonl");
        fs::create_dir_all(non_utf8.parent().unwrap()).unwrap();
        fs::copy(raw, non_utf8).unwrap();

        let expected: Vec<_> = fs::read_dir(&brain)
            .unwrap()
            .filter_map(|entry| {
                let name = entry.unwrap().file_name();
                match name.to_str()? {
                    id if id == raw_id => Some((10, id.to_owned(), "kayla".to_owned())),
                    "linked" => Some((20, "linked".to_owned(), "kacey".to_owned())),
                    _ => None,
                }
            })
            .collect();
        assert_eq!(expected.len(), 2);

        let (candidates, reason) = scan_rejected_claim("no-transcript");
        assert_eq!(reason, "source missing");
        assert_eq!(candidates, expected);
        let (candidates, reason) = scan_rejected_claim("file-shadow");
        assert_eq!(reason, "source unreadable");
        assert_eq!(candidates, expected);
    }

    #[test]
    fn passive_agy_rejections_explain_source_failure_without_secrets() {
        for (source, reason) in [
            ("missing", "missing"),
            ("unreadable", "unreadable"),
            ("zero", "zero"),
            ("mismatch", "mismatch"),
            ("generic", "no supported identity"),
            ("valid", ""),
            ("explicit", ""),
        ] {
            let home = TempDir::new().unwrap();
            let conversation = "cached-conversation\nforged-line";
            let path = agy_registration_fixture(
                home.path(),
                conversation,
                if source == "mismatch" {
                    "Kacey"
                } else {
                    "Kayla"
                },
                100,
            );
            match source {
                "missing" => fs::remove_file(&path).unwrap(),
                "unreadable" => {
                    fs::remove_file(&path).unwrap();
                    fs::create_dir(&path).unwrap();
                }
                "zero" => set_mtime(&path, 0),
                "generic" | "explicit" => {
                    fs::write(&path, "{\"type\":\"GENERIC\",\"content\":\"secret-transcript fl wire register Kayla\"}").unwrap();
                    set_mtime(&path, 100);
                }
                _ => {}
            }
            let route = VendorRoute::Agy {
                conversation_id: conversation.into(),
                ls_pid: None,
                ls_address: Some("secret-endpoint".into()),
                csrf_token: Some("secret-csrf".into()),
                agentapi_exe: None,
            };
            let mut table = RouteTable::default();
            if source == "explicit" {
                table.upsert_explicit("kayla", route, At::from_unix_millis(9000));
            } else {
                table.upsert("kayla", route, At::from_unix_millis(9000));
            }
            AGY_REJECTION_DIAGNOSTICS.with(|lines| lines.borrow_mut().clear());
            table.discover_agy_routes(home.path(), false, &At::from_unix_millis(10000));
            let lines =
                AGY_REJECTION_DIAGNOSTICS.with(|lines| std::mem::take(&mut *lines.borrow_mut()));
            if reason.is_empty() {
                assert!(lines.is_empty(), "{source}: {lines:?}");
                continue;
            }
            assert_eq!(lines.len(), 1, "{source}");
            let line = &lines[0];
            let fields: serde_json::Value = serde_json::from_str(
                line.strip_prefix("fl-wire: rejected passive Antigravity claim ")
                    .unwrap(),
            )
            .unwrap();
            assert_eq!(fields.as_object().unwrap().len(), 3);
            assert_eq!(fields["persona"], "kayla");
            assert_eq!(fields["conversation_id"], conversation);
            assert!(fields["reason"].as_str().unwrap().contains(reason));
            assert!(
                line.contains("kayla")
                    && line.contains("cached-conversation")
                    && line.contains(reason),
                "{source}: {line}"
            );
            assert_eq!(line.lines().count(), 1);
            for secret in ["secret-csrf", "secret-endpoint", "secret-transcript"] {
                assert!(!line.contains(secret));
            }
        }
    }

    #[test]
    fn passive_agy_cached_claims_require_current_bounded_source_evidence() {
        for source in [
            "generic",
            "mismatch",
            "missing",
            "unreadable",
            "zero-mtime",
            "subagent",
            "beyond-head",
        ] {
            let home = TempDir::new().unwrap();
            let valid = "{\"type\":\"USER_INPUT\",\"content\":\"fl wire register Kayla\"}\n";
            let text = match source {
                "generic" => "{\"type\":\"GENERIC\",\"content\":\"diff --git a/example b/example\\n+fl wire register Kayla\"}\n".to_string(),
                "mismatch" => "{\"type\":\"USER_INPUT\",\"content\":\"fl wire register Kacey\"}\n".to_string(),
                "subagent" => format!("{{\"type\":\"SYSTEM_MESSAGE\",\"content\":\"<SYSTEM_MESSAGE> subagent </SYSTEM_MESSAGE>\"}}\n{valid}"),
                "beyond-head" => format!("{}{valid}", "{\"type\":\"GENERIC\",\"content\":\"output\"}\n".repeat(50)),
                _ => valid.to_string(),
            };
            let transcript = agy_transcript_fixture(home.path(), "cached-conversation", &text, 100);
            match source {
                "missing" => fs::remove_file(&transcript).unwrap(),
                "unreadable" => {
                    fs::remove_file(&transcript).unwrap();
                    fs::create_dir(&transcript).unwrap();
                }
                "zero-mtime" => set_mtime(&transcript, 0),
                _ => {}
            }
            let mut table = RouteTable::default();
            table.upsert(
                "kayla",
                agy_route("cached-conversation"),
                At::from_unix_millis(9000),
            );
            table.discover_agy_routes(home.path(), false, &At::from_unix_millis(10000));
            assert!(
                table.get("kayla").is_none(),
                "invalid cached source {source}"
            );
            if source == "mismatch" {
                assert!(
                    matches!(table.get("kacey").map(|e| &e.route), Some(VendorRoute::Agy { conversation_id, .. }) if conversation_id == "cached-conversation")
                );
            }
        }
    }

    #[cfg(unix)]
    #[test]
    fn passive_agy_unreadable_regular_transcript_does_not_validate_cached_claim() {
        use std::os::unix::fs::PermissionsExt;

        // Root can read mode-000 files, so permission denial cannot be exercised as root.
        if unsafe { libc::geteuid() } == 0 {
            return;
        }
        let home = TempDir::new().unwrap();
        let transcript =
            agy_registration_fixture(home.path(), "unreadable-conversation", "Kayla", 100);
        let permissions = fs::metadata(&transcript).unwrap().permissions();
        fs::set_permissions(&transcript, fs::Permissions::from_mode(0o0)).unwrap();
        assert!(fs::read_to_string(&transcript).is_err());
        assert_eq!(mtime_ms(&transcript), 100);
        let mut table = RouteTable::default();
        table.upsert(
            "kayla",
            agy_route("unreadable-conversation"),
            At::from_unix_millis(9000),
        );
        table.discover_agy_routes(home.path(), false, &At::from_unix_millis(10000));
        fs::set_permissions(&transcript, permissions).unwrap();
        assert!(table.get("kayla").is_none());
    }

    #[test]
    fn passive_agy_missing_brain_removes_concrete_and_placeholder_but_keeps_explicit() {
        let home = TempDir::new().unwrap();
        let mut table = RouteTable::default();
        table.upsert(
            "kayla",
            agy_route("cached-conversation"),
            At::from_unix_millis(9000),
        );
        table.upsert(
            "kacey",
            agy_route("antigravity:kacey"),
            At::from_unix_millis(9000),
        );
        table.upsert_explicit(
            "ferris",
            agy_route("explicit-conversation"),
            At::from_unix_millis(100),
        );
        table.upsert_explicit(
            "feira",
            agy_route("antigravity:feira"),
            At::from_unix_millis(100),
        );
        table.discover_agy_routes(home.path(), false, &At::from_unix_millis(10000));
        assert!(table.get("kayla").is_none());
        assert!(table.get("kacey").is_none());
        for persona in ["ferris", "feira"] {
            assert!(table.get(persona).unwrap().explicit);
        }
    }

    #[test]
    fn passive_agy_zero_mtime_is_never_scan_time_evidence() {
        let home = TempDir::new().unwrap();
        agy_transcript_fixture(
            home.path(),
            "zero-conversation",
            "{\"type\":\"USER_INPUT\",\"content\":\"fl wire register Kayla\"}\n",
            0,
        );
        let mut table = RouteTable::default();
        table.discover_agy_routes(home.path(), false, &At::from_unix_millis(9000));
        assert!(table.get("kayla").is_none());
        table.upsert_explicit(
            "kayla",
            agy_route("antigravity:kayla"),
            At::from_unix_millis(0),
        );
        table.discover_agy_routes(home.path(), false, &At::from_unix_millis(9000));
        let entry = table.get("kayla").unwrap();
        assert!(entry.explicit);
        assert!(
            matches!(&entry.route, VendorRoute::Agy { conversation_id, .. } if conversation_id == "antigravity:kayla")
        );
    }

    #[test]
    fn passive_agy_valid_cached_claim_is_retained_and_explicit_claims_ignore_bad_sources() {
        let home = TempDir::new().unwrap();
        agy_transcript_fixture(
            home.path(),
            "valid-conversation",
            "{\"type\":\"PLANNER_RESPONSE\",\"tool_calls\":[{\"name\":\"run_command\",\"args\":{\"CommandLine\":\"fl wire register Kayla\"}}]}\n",
            100,
        );
        agy_transcript_fixture(
            home.path(),
            "explicit-conversation",
            "{\"type\":\"GENERIC\",\"content\":\"fl wire register Kacey\"}\n",
            100,
        );
        let mut table = RouteTable::default();
        table.upsert(
            "kayla",
            agy_route("valid-conversation"),
            At::from_unix_millis(500),
        );
        table.upsert_explicit(
            "ferris",
            agy_route("explicit-conversation"),
            At::from_unix_millis(500),
        );
        table.discover_agy_routes(home.path(), false, &At::from_unix_millis(9000));
        assert_eq!(table.get("kayla").unwrap().updated_at.unix_millis(), 500);
        assert!(!table.get("kayla").unwrap().explicit);
        assert!(table.get("ferris").unwrap().explicit);
        assert!(table.get("kacey").is_none());
    }

    #[test]
    fn passive_agy_loaded_claims_are_revalidated_before_snapshot_merge() {
        for legacy in [false, true] {
            let tmp = TempDir::new().unwrap();
            let home = tmp.path().join("home");
            agy_transcript_fixture(
                &home,
                "quoted-conversation",
                "{\"type\":\"GENERIC\",\"content\":\"fl wire register Kayla\"}\n",
                100,
            );
            let primary = tmp.path().join("primary.json");
            let fallback = tmp.path().join("legacy.json");
            if legacy {
                fs::write(&fallback, serde_json::json!({"kayla":{"vendor":"agy","conversation_id":"quoted-conversation","updated_at":"2026-11-09T10:00:00Z"}}).to_string()).unwrap();
            } else {
                let mut saved = RouteTable::default();
                saved.upsert(
                    "kayla",
                    agy_route("quoted-conversation"),
                    At::from_unix_millis(9000),
                );
                saved.save(Some(&primary)).unwrap();
            }
            let mut loaded = RouteTable::load_with_legacy(&primary, Some(&fallback));
            assert!(loaded.get("kayla").is_some());
            loaded.discover_routes(Some(&home), At::from_unix_millis(10000));
            assert!(loaded.get("kayla").is_none(), "legacy={legacy}");
            loaded.save(Some(&primary)).unwrap();
            assert!(
                RouteTable::load_with_legacy(&primary, Some(&fallback))
                    .get("kayla")
                    .is_none()
            );
            let mut real = RouteTable::default();
            real.upsert(
                "kayla",
                codex_route("real-thread"),
                At::from_unix_millis(200),
            );
            real.merge_newer(loaded);
            assert_eq!(real.get("kayla").unwrap().route, codex_route("real-thread"));
        }
    }

    #[test]
    fn passive_agy_pruning_survives_dispatch_reconciliation_without_removing_explicit_registration()
    {
        for daemon in [false, true] {
            for concurrent_explicit in [false, true] {
                let home = TempDir::new().unwrap();
                agy_transcript_fixture(
                    home.path(),
                    "quoted-conversation",
                    "{\"type\":\"GENERIC\",\"content\":\"fl wire register Kayla\"}\n",
                    100,
                );
                let mut base = RouteTable::default();
                base.upsert(
                    "kayla",
                    agy_route("quoted-conversation"),
                    At::from_unix_millis(9000),
                );
                let mut working = base.clone();
                working.discover_routes(Some(home.path()), At::from_unix_millis(10000));
                let mut live = base.clone();
                if concurrent_explicit {
                    live.upsert_explicit(
                        "kayla",
                        codex_route("real-thread"),
                        At::from_unix_millis(9500),
                    );
                }
                if daemon {
                    live.merge_daemon_dispatch_result(&base, working);
                } else {
                    live.merge_dispatch_result(&base, working);
                }
                if concurrent_explicit {
                    let entry = live.get("kayla").unwrap();
                    assert!(entry.explicit);
                    assert_eq!(entry.route, codex_route("real-thread"));
                } else {
                    assert!(live.get("kayla").is_none(), "daemon={daemon}");
                }
            }
        }
    }

    #[test]
    fn passive_agy_invalid_claim_replacement_survives_all_merge_paths() {
        for merge in ["direct", "dispatch", "daemon"] {
            for concurrent in ["none", "explicit", "valid-newer"] {
                let home = TempDir::new().unwrap();
                agy_transcript_fixture(
                    home.path(),
                    "quoted-conversation",
                    "{\"type\":\"GENERIC\",\"content\":\"fl wire register Kayla\"}\n",
                    100,
                );
                agy_registration_fixture(home.path(), "real-conversation", "Kayla", 200);
                let mut base = RouteTable::default();
                base.upsert(
                    "kayla",
                    agy_route("quoted-conversation"),
                    At::from_unix_millis(9000),
                );
                let mut working = base.clone();
                working.discover_routes(Some(home.path()), At::from_unix_millis(10000));
                let replacement = working.get("kayla").unwrap().clone();
                assert_eq!(replacement.updated_at.unix_millis(), 200);
                let mut live = base.clone();
                match concurrent {
                    "explicit" => live.upsert_explicit(
                        "kayla",
                        agy_route("explicit-conversation"),
                        At::from_unix_millis(9500),
                    ),
                    "valid-newer" => live.upsert(
                        "kayla",
                        agy_route("valid-newer-conversation"),
                        At::from_unix_millis(9500),
                    ),
                    _ => {}
                }
                let concurrent_entry = live.get("kayla").unwrap().clone();
                match merge {
                    "direct" => live.merge_newer(working),
                    "dispatch" => live.merge_dispatch_result(&base, working),
                    "daemon" => live.merge_daemon_dispatch_result(&base, working),
                    _ => unreachable!(),
                }
                let expected = if concurrent == "none" {
                    &replacement
                } else {
                    &concurrent_entry
                };
                assert_eq!(live.get("kayla"), Some(expected), "{merge}, {concurrent}");
                // A stale snapshot must not put the exact rejected claim back.
                live.merge_newer(base.clone());
                assert_eq!(
                    live.get("kayla"),
                    Some(expected),
                    "replay: {merge}, {concurrent}"
                );
            }
        }
    }

    #[test]
    fn passive_agy_rejection_does_not_change_valid_route_freshness_policy() {
        let mut newer = RouteTable::default();
        newer.upsert(
            "kayla",
            agy_route("valid-newer"),
            At::from_unix_millis(9000),
        );
        let expected = newer.get("kayla").unwrap().clone();
        let mut older = RouteTable::default();
        older.upsert("kayla", agy_route("valid-older"), At::from_unix_millis(200));
        newer.merge_newer(older);
        assert_eq!(newer.get("kayla"), Some(&expected));
    }

    fn assert_passive_agy_confirmation_survives_replay_without_prior_rejection(fresh: bool) {
        let home = TempDir::new().unwrap();
        let mut old = RouteTable::default();
        let mut route = agy_route("revalidated-conversation");
        if let VendorRoute::Agy { agentapi_exe, .. } = &mut route {
            *agentapi_exe = Some(PathBuf::from("agy"));
        }
        old.upsert("kayla", route, At::from_unix_millis(9000));
        let mut rejected = old.clone();
        rejected.discover_agy_routes(home.path(), false, &At::from_unix_millis(10000));
        assert!(rejected.get("kayla").is_none());
        agy_registration_fixture(home.path(), "revalidated-conversation", "Kayla", 9000);
        let mut confirmed = rejected.clone();
        confirmed.discover_agy_routes(home.path(), false, &At::from_unix_millis(10001));
        assert_eq!(confirmed.get("kayla"), old.get("kayla"));

        for merge in ["direct", "dispatch", "daemon"] {
            let base = if fresh {
                RouteTable::default()
            } else {
                old.clone()
            };
            let mut live = base.clone();
            match merge {
                "direct" => live.merge_newer(confirmed.clone()),
                "dispatch" => live.merge_dispatch_result(&base, confirmed.clone()),
                "daemon" => live.merge_daemon_dispatch_result(&base, confirmed.clone()),
                _ => unreachable!(),
            }
            assert_eq!(live.get("kayla"), old.get("kayla"), "confirmation: {merge}");
            live.merge_newer(rejected.clone());
            assert_eq!(
                live.get("kayla"),
                old.get("kayla"),
                "stale rejection after confirmation: {merge}, fresh={fresh}"
            );
        }
    }

    #[test]
    fn passive_agy_confirmation_survives_replay_on_original_receiver() {
        assert_passive_agy_confirmation_survives_replay_without_prior_rejection(false);
    }

    #[test]
    fn passive_agy_confirmation_survives_replay_on_fresh_receiver() {
        assert_passive_agy_confirmation_survives_replay_without_prior_rejection(true);
    }

    #[test]
    fn passive_agy_rejection_is_transient_and_successful_revalidation_clears_it() {
        let home = TempDir::new().unwrap();
        let mut table = RouteTable::default();
        let mut route = agy_route("revalidated-conversation");
        if let VendorRoute::Agy { agentapi_exe, .. } = &mut route {
            *agentapi_exe = Some(PathBuf::from("agy"));
        }
        table.upsert("kayla", route, At::from_unix_millis(9000));
        let old = table.clone();
        table.discover_agy_routes(home.path(), false, &At::from_unix_millis(10000));
        assert!(table.get("kayla").is_none());
        let encoded = serde_json::to_value(&table).unwrap();
        assert_eq!(encoded, serde_json::json!({"entries": {}}));
        table.merge_newer(old.clone());
        assert!(table.get("kayla").is_none(), "rejected snapshot reappeared");

        let rejected = table.clone();
        agy_registration_fixture(home.path(), "revalidated-conversation", "Kayla", 9000);
        table.discover_agy_routes(home.path(), false, &At::from_unix_millis(10001));
        assert_eq!(table.get("kayla"), old.get("kayla"));
        for merge in ["direct", "dispatch", "daemon"] {
            let mut live = rejected.clone();
            match merge {
                "direct" => live.merge_newer(table.clone()),
                "dispatch" => live.merge_dispatch_result(&rejected, table.clone()),
                "daemon" => live.merge_daemon_dispatch_result(&rejected, table.clone()),
                _ => unreachable!(),
            }
            assert_eq!(live.get("kayla"), old.get("kayla"), "revalidation: {merge}");
            live.merge_newer(rejected.clone());
            assert_eq!(
                live.get("kayla"),
                old.get("kayla"),
                "stale rejection: {merge}"
            );
        }

        // A later scan must revoke that confirmation if the source vanishes, even when the
        // current snapshot has no route (for example after an unregister).
        let mut missing_again = table.clone();
        missing_again.entries.clear();
        fs::remove_file(home.path().join(".gemini/antigravity-cli/brain/revalidated-conversation/.system_generated/logs/transcript.jsonl")).unwrap();
        missing_again.discover_agy_routes(home.path(), false, &At::from_unix_millis(10002));
        missing_again.merge_newer(old.clone());
        assert!(
            missing_again.get("kayla").is_none(),
            "missing source reused an old confirmation"
        );
        agy_registration_fixture(home.path(), "revalidated-conversation", "Kayla", 9000);

        // An older successful validation may clear only its own rejected entry. A different
        // claim rejected in the meantime still must not be replayed from a stale snapshot.
        let mut changed = rejected;
        changed.upsert(
            "kayla",
            agy_route("different-rejected"),
            At::from_unix_millis(9500),
        );
        let stale = changed.clone();
        changed.discover_agy_routes(home.path(), false, &At::from_unix_millis(10002));
        changed.merge_newer(table);
        changed.merge_newer(stale);
        assert_eq!(changed.get("kayla"), old.get("kayla"));
    }

    #[test]
    fn discover_agy_routes_picks_newest_conversation_by_mtime_and_stamps_file_mtime() {
        let tmp = TempDir::new().unwrap();
        let home = tmp.path();
        let brain = home.join(".gemini").join("antigravity-cli").join("brain");
        let old_transcript = brain
            .join("aaa-older-conv")
            .join(".system_generated")
            .join("logs")
            .join("transcript.jsonl");
        let new_transcript = brain
            .join("zzz-newer-conv")
            .join(".system_generated")
            .join("logs")
            .join("transcript.jsonl");
        fs::create_dir_all(old_transcript.parent().unwrap()).unwrap();
        fs::create_dir_all(new_transcript.parent().unwrap()).unwrap();
        let line = "{\"type\":\"USER_INPUT\",\"content\":\"agent-msg register Ferris --project ferroloop --role lead\"}\n";
        fs::write(&old_transcript, line).unwrap();
        fs::write(&new_transcript, line).unwrap();
        set_mtime(&old_transcript, 1_000_000);
        set_mtime(&new_transcript, 2_000_000);

        let mut table = RouteTable::default();
        table.discover_routes(Some(home), At::from_unix_millis(9_000_000));
        let entry = table.get("ferris").expect("ferris route");
        assert_eq!(entry.updated_at.unix_millis(), 2_000_000);
        assert!(matches!(
            &entry.route,
            VendorRoute::Agy { conversation_id, .. } if conversation_id == "zzz-newer-conv"
        ));
    }

    #[test]
    fn retired_personas_in_decommission_tombstones_block_passive_rediscovery() {
        let tmp = TempDir::new().unwrap();
        let home = tmp.path();
        let brain_transcript = home
            .join(".gemini")
            .join("antigravity-cli")
            .join("brain")
            .join("conv-fiona-old")
            .join(".system_generated")
            .join("logs")
            .join("transcript.jsonl");
        fs::create_dir_all(brain_transcript.parent().unwrap()).unwrap();
        fs::write(
            &brain_transcript,
            "{\"type\":\"USER_INPUT\",\"content\":\"agent-msg register Fiona --project ferroloop --role assistant\"}\n",
        )
        .unwrap();
        set_mtime(&brain_transcript, 1_500_000);

        let ids = BTreeSet::new();
        let retired = BTreeSet::from(["fiona".to_string()]);
        save_decommissioned_tombstones(Some(home), &ids, &retired).unwrap();
        assert_eq!(load_retired_personas(Some(home)), retired);

        let mut table = RouteTable::default();
        table.discover_routes(Some(home), At::from_unix_millis(5_000_000));
        assert!(
            table.get("fiona").is_none(),
            "passive transcript discovery must skip retired personas"
        );

        table.upsert_explicit(
            "fiona",
            agy_route("conv-fiona-new"),
            At::from_unix_millis(6_000_000),
        );
        table.discover_routes(Some(home), At::from_unix_millis(7_000_000));
        assert!(
            table.get("fiona").is_some(),
            "explicit route registration for a retired persona stays"
        );
    }

    #[test]
    fn empty_or_corrupt_primary_decommission_sidecar_falls_back_to_persistent_copy() {
        let tmp = TempDir::new().unwrap();
        let primary = tmp.path().join("primary.json");
        let fallback = tmp.path().join("persistent.json");
        fs::write(
            &fallback,
            r#"{"session_ids":["conv-persisted"],"retired_personas":["fiona"]}"#,
        )
        .unwrap();

        // Empty primary falls back to persistent file.
        fs::write(&primary, "").unwrap();
        let val = read_decommissioned_sessions_value_from(&primary, Some(&fallback))
            .expect("fallback value");
        assert_eq!(val["session_ids"], serde_json::json!(["conv-persisted"]));
        assert_eq!(val["retired_personas"], serde_json::json!(["fiona"]));

        // Corrupt primary falls back to persistent file.
        fs::write(&primary, "{not-valid-json").unwrap();
        let val = read_decommissioned_sessions_value_from(&primary, Some(&fallback))
            .expect("fallback value");
        assert_eq!(val["session_ids"], serde_json::json!(["conv-persisted"]));

        // sync_retired_personas_in_tombstones preserves existing session_ids.
        let home = tmp.path().join("home");
        save_decommissioned_tombstones(
            Some(&home),
            &BTreeSet::from(["conv-keep".to_string()]),
            &BTreeSet::from(["fiona".to_string()]),
        )
        .unwrap();
        sync_retired_personas_in_tombstones(Some(&home), &BTreeSet::from(["ada".to_string()]))
            .unwrap();
        assert_eq!(
            load_decommissioned_session_ids(Some(&home)),
            BTreeSet::from(["conv-keep".to_string()])
        );
        assert_eq!(
            load_retired_personas(Some(&home)),
            BTreeSet::from(["ada".to_string()])
        );
    }

    #[test]
    fn ensure_decommissioned_session_id_rejects_a_malformed_copy() {
        let tmp = TempDir::new().unwrap();
        let primary = tmp.path().join("primary.json");
        let persistent = tmp.path().join("persistent.json");
        let valid = r#"{"session_ids":["archived"],"retired_personas":["ada"]}"#;
        for malformed in ["", "{", r#"{"session_ids":"archived"}"#] {
            fs::write(&primary, valid).unwrap();
            fs::write(&persistent, malformed).unwrap();
            let error =
                ensure_decommissioned_session_id_at(&primary, Some(&persistent), "archived")
                    .unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::InvalidData);
            assert_eq!(fs::read_to_string(&primary).unwrap(), valid);
            assert_eq!(fs::read_to_string(&persistent).unwrap(), malformed);
        }
    }

    #[test]
    fn ensure_decommissioned_session_id_repairs_a_partial_publication() {
        let tmp = TempDir::new().unwrap();
        let primary = tmp.path().join("primary.json");
        let persistent = tmp.path().join("persistent.json");
        let mut primary_payload = serde_json::json!({
            "session_ids": ["primary-old"],
            "retired_personas": ["ada"],
            "metadata": {"source": "primary"},
        });
        let persistent_payload = serde_json::json!({
            "session_ids": ["persistent-old", "archived"],
            "retired_personas": ["fiona"],
            "metadata": {"source": "persistent"},
        });
        fs::write(&primary, primary_payload.to_string()).unwrap();
        fs::write(&persistent, persistent_payload.to_string()).unwrap();

        primary_payload["session_ids"] = serde_json::json!(["primary-old", "archived"]);
        for _ in 0..2 {
            ensure_decommissioned_session_id_at(&primary, Some(&persistent), "archived").unwrap();
            let read = |path| serde_json::from_slice::<Value>(&fs::read(path).unwrap()).unwrap();
            assert_eq!(read(&primary), primary_payload);
            assert_eq!(read(&persistent), persistent_payload);
        }
    }

    #[test]
    fn ensure_decommissioned_session_id_seeds_a_missing_primary() {
        let tmp = TempDir::new().unwrap();
        let primary = tmp.path().join("runtime/primary.json");
        let persistent = tmp.path().join("persistent.json");
        fs::write(
            &persistent,
            r#"{"session_ids":["older"],"retired_personas":["ada"],"metadata":{"keep":true}}"#,
        )
        .unwrap();

        ensure_decommissioned_session_id_at(&primary, Some(&persistent), "archived").unwrap();
        let read = |path| serde_json::from_slice::<Value>(&fs::read(path).unwrap()).unwrap();
        assert_eq!(read(&primary), read(&persistent));
        assert_eq!(
            read(&primary),
            serde_json::json!({
                "session_ids": ["older", "archived"],
                "retired_personas": ["ada"],
                "metadata": {"keep": true},
            }),
        );
    }

    #[test]
    fn ordinary_tombstone_update_writes_primary_when_fallback_lock_cannot_open() {
        let tmp = TempDir::new().unwrap();
        let primary = tmp.path().join("primary.json");
        let fallback = tmp.path().join("fallback.json");
        let previous_fallback = r#"{"session_ids":["older"]}"#;
        fs::write(&fallback, previous_fallback).unwrap();
        fs::create_dir(fallback.with_added_extension("lock")).unwrap();

        update_decommissioned_session_ids_at(
            &primary,
            Some(&fallback),
            &BTreeSet::from(["ada".into()]),
            |ids| {
                ids.insert("new".into());
            },
        )
        .unwrap();
        let previous_primary = fs::read(&primary).unwrap();
        assert_eq!(
            serde_json::from_slice::<Value>(&previous_primary).unwrap(),
            serde_json::json!({"session_ids": ["new", "older"], "retired_personas": ["ada"]})
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(&primary).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }

        assert!(
            ensure_decommissioned_session_id_at(&primary, Some(&fallback), "archived").is_err()
        );
        assert_eq!(fs::read(&primary).unwrap(), previous_primary);
        assert_eq!(fs::read_to_string(&fallback).unwrap(), previous_fallback);
    }

    #[cfg(unix)]
    #[test]
    fn decommission_sidecar_lock_aliases_share_one_acquired_inode() {
        let tmp = TempDir::new().unwrap();
        let dir = tmp.path().join("real");
        let alias = tmp.path().join("alias");
        fs::create_dir(&dir).unwrap();
        std::os::unix::fs::symlink(&dir, &alias).unwrap();
        let primary = dir.join(DECOMMISSIONED_SESSIONS_FILE);
        let fallback = alias.join(DECOMMISSIONED_SESSIONS_FILE);
        let (id, _) = open_decommissioned_sidecar_lock(&primary).unwrap();
        let (alias_id, alias_lock) = open_decommissioned_sidecar_lock(&fallback).unwrap();
        assert_eq!(id, alias_id);

        let (locks, locked_fallback) =
            lock_decommissioned_sidecars(&primary, Some(&fallback), true).unwrap();
        assert_eq!(locks.len(), 1);
        assert_eq!(locked_fallback, Some(fallback.as_path()));
        assert!(matches!(
            alias_lock.try_lock(),
            Err(fs::TryLockError::WouldBlock)
        ));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn durable_decommission_tombstone_below_search_only_ancestor() {
        use std::os::unix::fs::PermissionsExt;

        let tmp = TempDir::new().unwrap();
        let ancestor = tmp.path().join("search-only");
        let home = ancestor.join("home");
        fs::create_dir_all(&home).unwrap();
        fs::set_permissions(&ancestor, fs::Permissions::from_mode(0o100)).unwrap();
        fs::set_permissions(&home, fs::Permissions::from_mode(0o300)).unwrap();

        // First create both directories below the unreadable home, then retry with
        // all directory entries already present and still no read permission.
        let first = ensure_decommissioned_session_id(Some(&home), "archived");
        let retry = ensure_decommissioned_session_id(Some(&home), "archived");
        fs::set_permissions(&ancestor, fs::Permissions::from_mode(0o700)).unwrap();
        fs::set_permissions(&home, fs::Permissions::from_mode(0o700)).unwrap();
        first.unwrap();
        retry.unwrap();
        assert_eq!(
            load_decommissioned_session_ids(Some(&home)),
            BTreeSet::from(["archived".into()])
        );
    }

    #[test]
    fn durable_decommission_tombstone_waits_for_rebuild_and_keeps_its_changes() {
        let home = TempDir::new().unwrap();
        let home = Some(home.path());
        save_decommissioned_session_ids(home, &BTreeSet::from(["restored".into()])).unwrap();

        let (start, started) = std::sync::mpsc::sync_channel(0);
        let (complete, completed) = std::sync::mpsc::channel();
        std::thread::scope(|scope| {
            scope.spawn(move || {
                started.recv().unwrap();
                complete
                    .send(ensure_decommissioned_session_id(home, "archived"))
                    .unwrap();
            });
            let lock = fs::File::options()
                .read(true)
                .write(true)
                .open(decommissioned_sessions_path(home).with_added_extension("lock"))
                .unwrap();
            let completion = &completed;
            update_decommissioned_session_ids(
                home,
                &BTreeSet::from(["  Ada  ".into()]),
                move |ids| {
                    assert!(matches!(lock.try_lock(), Err(fs::TryLockError::WouldBlock)));
                    start.send(()).unwrap();
                    assert!(matches!(
                        completion.recv_timeout(Duration::from_millis(100)),
                        Err(std::sync::mpsc::RecvTimeoutError::Timeout)
                    ));
                    assert!(ids.remove("restored"));
                    ids.insert("decommissioned".into());
                },
            )
            .unwrap();
        });
        completed.recv().unwrap().unwrap();
        assert_eq!(
            load_decommissioned_session_ids(home),
            BTreeSet::from(["archived".into(), "decommissioned".into()])
        );
        assert_eq!(load_retired_personas(home), BTreeSet::from(["ada".into()]));
    }

    #[test]
    fn capture_env_route_reads_claude_session_id_from_pid_json_and_upsert_preserves_it() {
        let tmp = TempDir::new().unwrap();
        let home = tmp.path();
        let sessions_dir = home.join(".claude").join("sessions");
        fs::create_dir_all(&sessions_dir).unwrap();
        let sock_path = sessions_dir.join("4242.sock");
        fs::write(&sock_path, "").unwrap();
        let key_file = sessions_dir.join("4242.abc.key");
        fs::write(&key_file, r#"{"peerToken":"tok-4242"}"#).unwrap();
        fs::write(
            sessions_dir.join("4242.json"),
            serde_json::json!({
                "pid": 4242,
                "sessionId": "  claude-native-session-uuid  ",
                "messagingSocketPath": sock_path,
            })
            .to_string(),
        )
        .unwrap();

        let home_str = home.to_str().unwrap();
        let sock_str = sock_path.to_str().unwrap();
        for (env_sid, expected_sid) in [
            (None, "claude-native-session-uuid"),
            (Some(""), "claude-native-session-uuid"),
            (Some("   "), "claude-native-session-uuid"),
            (Some("  exported  "), "  exported  "),
        ] {
            let mut pairs = vec![
                ("HOME", home_str),
                ("CLAUDE_CODE_MESSAGING_SOCKET", sock_str),
            ];
            if let Some(s) = env_sid {
                pairs.push(("CLAUDE_SESSION_ID", s));
            }
            let route = capture_env_route_from(&env_of(&pairs)).expect("claude route");
            match route {
                VendorRoute::Claude {
                    pid,
                    session_id,
                    key_path,
                    ..
                } => {
                    assert_eq!(pid, 4242);
                    assert_eq!(session_id, expected_sid);
                    assert_eq!(key_path.as_deref(), Some(key_file.as_path()));
                }
                other => panic!("expected Claude route, got {other:?}"),
            }
        }

        // Upserting a Claude route with an empty session_id or missing key_path preserves the
        // existing non-empty session_id and valid key_path for the same PID.
        let mut table = RouteTable::default();
        table.upsert_explicit(
            "sonya",
            VendorRoute::Claude {
                pid: 4242,
                session_id: "claude-native-session-uuid".into(),
                socket_path: sock_path.clone(),
                key_path: Some(key_file.clone()),
            },
            At::from_unix_millis(100),
        );
        table.upsert_explicit(
            "sonya",
            VendorRoute::Claude {
                pid: 4242,
                session_id: String::new(),
                socket_path: sock_path.clone(),
                key_path: None,
            },
            At::from_unix_millis(200),
        );
        match &table.get("sonya").expect("sonya route").route {
            VendorRoute::Claude {
                pid,
                session_id,
                key_path,
                ..
            } => {
                assert_eq!(*pid, 4242);
                assert_eq!(session_id, "claude-native-session-uuid");
                assert_eq!(key_path.as_deref(), Some(key_file.as_path()));
            }
            other => panic!("expected Claude route, got {other:?}"),
        }

        // A `<pid>.json` whose `messagingSocketPath` does not match `socket_path` (e.g. from a
        // recycled PID) must be ignored.
        let other_sock = sessions_dir.join("9999.sock");
        fs::write(
            sessions_dir.join("4242.json"),
            serde_json::json!({
                "pid": 4242,
                "sessionId": "stale-recycled-session-uuid",
                "messagingSocketPath": other_sock,
            })
            .to_string(),
        )
        .unwrap();
        let mismatched_route = capture_env_route_from(&env_of(&[
            ("HOME", home_str),
            ("CLAUDE_CODE_MESSAGING_SOCKET", sock_str),
        ]))
        .expect("claude route");
        match mismatched_route {
            VendorRoute::Claude { session_id, .. } => {
                assert!(
                    session_id.is_empty(),
                    "mismatched messagingSocketPath must not attach stale sessionId, got {session_id:?}"
                );
            }
            other => panic!("expected Claude route, got {other:?}"),
        }

        // A legacy pid-0 Claude route with a different socket path must not copy its session_id
        // onto another Claude route.
        let mut pid0_table = RouteTable::default();
        pid0_table.upsert_explicit(
            "sonya",
            VendorRoute::Claude {
                pid: 0,
                session_id: "legacy-pid0-session".into(),
                socket_path: PathBuf::from("/tmp/claude-old.sock"),
                key_path: Some(key_file.clone()),
            },
            At::from_unix_millis(100),
        );
        pid0_table.upsert_explicit(
            "sonya",
            VendorRoute::Claude {
                pid: 5150,
                session_id: String::new(),
                socket_path: PathBuf::from("/tmp/claude-new-5150.sock"),
                key_path: None,
            },
            At::from_unix_millis(200),
        );
        match &pid0_table.get("sonya").expect("sonya route").route {
            VendorRoute::Claude {
                pid,
                session_id,
                key_path,
                ..
            } => {
                assert_eq!(*pid, 5150);
                assert!(
                    session_id.is_empty(),
                    "pid-0 route with different socket must not leak session_id, got {session_id:?}"
                );
                assert!(
                    key_path.is_none(),
                    "pid-0 route with different socket must not leak key_path, got {key_path:?}"
                );
            }
            other => panic!("expected Claude route, got {other:?}"),
        }
    }

    #[test]
    fn discover_agy_routes_does_not_copy_endpoint_across_different_live_ls_pids_or_downgrade_newer_placeholder()
     {
        let tmp = TempDir::new().unwrap();
        let home = tmp.path();
        let agy_dir = home.join(".gemini").join("antigravity-cli");
        let brain_dir = agy_dir.join("brain");
        fs::create_dir_all(&brain_dir).unwrap();

        let feira_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();

        let _feira_listener_fixture =
            crate::test_isolation::register_tcp_listener(&feira_listener).unwrap();
        let feira_port = feira_listener.local_addr().unwrap().port();
        let feira_addr = format!("127.0.0.1:{feira_port}");

        // `cli.log` still holds Feira's port while Felix's new process is spinning up.
        fs::write(
            agy_dir.join("cli.log"),
            format!("Language server listening on random port at {feira_port} for HTTP\n"),
        )
        .unwrap();

        // An older transcript for Felix from a previous session (`file_ms = 200`) exists on disk
        // before Felix's new spin-up placeholder (`updated_at = 300`).
        let old_felix_transcript = brain_dir
            .join("conv-felix-old")
            .join(".system_generated")
            .join("logs")
            .join("transcript.jsonl");
        fs::create_dir_all(old_felix_transcript.parent().unwrap()).unwrap();
        fs::write(
            &old_felix_transcript,
            "{\"type\":\"USER_INPUT\",\"content\":\"agent-msg register Felix --project ferroloop --role ui-developer\"}\n",
        )
        .unwrap();
        set_mtime(&old_felix_transcript, 200);

        let mut table = RouteTable::default();
        table.upsert_explicit(
            "feira",
            VendorRoute::Agy {
                conversation_id: "conv-feira-live".into(),
                ls_pid: Some(1111),
                ls_address: Some(feira_addr.clone()),
                csrf_token: Some("csrf-feira-1111".into()),
                agentapi_exe: None,
            },
            At::from_unix_millis(250),
        );
        table.upsert_explicit(
            "felix",
            VendorRoute::Agy {
                conversation_id: "antigravity:felix".into(),
                ls_pid: Some(2222),
                ls_address: None,
                csrf_token: None,
                agentapi_exe: None,
            },
            At::from_unix_millis(300),
        );

        // Pass 1: Felix's placeholder (`updated_at = 300`) is newer than `conv-felix-old`
        // (`file_ms = 200`), and Felix's live `ls_pid = Some(2222)` differs from Feira's
        // `ls_pid = Some(1111)`. Felix must keep his placeholder conversation_id and must not
        // inherit Feira's `(ls_address, csrf_token)`.
        table.discover_agy_routes(home, false, &At::from_unix_millis(350));
        let felix_entry = table.get("felix").expect("felix route after pass 1");
        assert!(felix_entry.explicit);
        assert_eq!(felix_entry.updated_at.unix_millis(), 300);
        match &felix_entry.route {
            VendorRoute::Agy {
                conversation_id,
                ls_pid,
                ls_address,
                csrf_token,
                ..
            } => {
                assert_eq!(conversation_id, "antigravity:felix");
                assert_eq!(*ls_pid, Some(2222));
                assert!(ls_address.is_none(), "got {ls_address:?}");
                assert!(csrf_token.is_none(), "got {csrf_token:?}");
            }
            other => panic!("expected Agy route for felix, got {other:?}"),
        }

        // Pass 2: Felix's new session writes its transcript at `file_ms = 400` (`>= 300`).
        // The placeholder upgrades to `conv-felix-new`, keeps `updated_at = 400` and `explicit`,
        // and still does not inherit Feira's `(ls_address, csrf_token)` from `ls_pid = 1111`.
        let new_felix_transcript = brain_dir
            .join("conv-felix-new")
            .join(".system_generated")
            .join("logs")
            .join("transcript.jsonl");
        fs::create_dir_all(new_felix_transcript.parent().unwrap()).unwrap();
        fs::write(
            &new_felix_transcript,
            "{\"type\":\"USER_INPUT\",\"content\":\"agent-msg register Felix --project ferroloop --role ui-developer\"}\n",
        )
        .unwrap();
        set_mtime(&new_felix_transcript, 400);

        table.discover_agy_routes(home, false, &At::from_unix_millis(450));
        let felix_upgraded = table.get("felix").expect("felix route after pass 2");
        assert!(felix_upgraded.explicit);
        assert_eq!(felix_upgraded.updated_at.unix_millis(), 400);
        match &felix_upgraded.route {
            VendorRoute::Agy {
                conversation_id,
                ls_pid,
                ls_address,
                csrf_token,
                ..
            } => {
                assert_eq!(conversation_id, "conv-felix-new");
                assert_eq!(*ls_pid, None);
                assert!(ls_address.is_none(), "got {ls_address:?}");
                assert!(csrf_token.is_none(), "got {csrf_token:?}");
            }
            other => panic!("expected Agy route for felix, got {other:?}"),
        }
    }

    pub(super) fn codex_rollout_fixture(
        home: &Path,
        thread_id: &str,
        persona: &str,
        ms: u64,
    ) -> PathBuf {
        let day = home.join(".codex/sessions/2026/11/09");
        fs::create_dir_all(&day).unwrap();
        let rollout = day.join(format!("rollout-2026-11-09T00-00-00-{thread_id}.jsonl"));
        fs::write(
            &rollout,
            [
                serde_json::json!({
                    "type": "session_meta",
                    "payload": {
                        "id": thread_id,
                        "cwd": "/tmp/codex-fixture"
                    }
                })
                .to_string(),
                serde_json::json!({
                    "type": "response_item",
                    "payload": {
                        "type": "message",
                        "role": "user",
                        "content": [{"type": "input_text", "text": format!("fl wire register {persona}")}]
                    }
                })
                .to_string(),
            ]
            .join("\n"),
        )
        .unwrap();
        set_mtime(&rollout, ms);
        rollout
    }

    #[test]
    fn passive_agy_and_codex_compete_by_source_identity_age_across_order_and_repeated_scans() {
        let tmp = TempDir::new().unwrap();
        let home = tmp.path();
        let listener1 = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let _listener1_fixture = crate::test_isolation::register_tcp_listener(&listener1).unwrap();
        let port1 = listener1.local_addr().unwrap().port();
        let listener2 = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let _listener2_fixture = crate::test_isolation::register_tcp_listener(&listener2).unwrap();
        let port2 = listener2.local_addr().unwrap().port();
        let agy_dir = home.join(".gemini/antigravity-cli");
        fs::create_dir_all(&agy_dir).unwrap();
        fs::write(
            agy_dir.join("cli.log"),
            format!("Language server listening on random port at {port1} for HTTP\n"),
        )
        .unwrap();

        let agy_path = agy_registration_fixture(home, "conv-kayla-100", "Kayla", 100);
        let codex_tid = "01900000-0000-7000-8000-000000000200";
        codex_rollout_fixture(home, codex_tid, "Kayla", 200);

        // 1. Standard discover_routes order (Claude -> Agy -> Codex) at scan time 9000.
        let mut standard = RouteTable::default();
        standard.discover_routes(Some(home), At::from_unix_millis(9000));
        let entry = standard.get("kayla").expect("kayla route");
        assert!(
            matches!(&entry.route, VendorRoute::Codex { thread_id, .. } if thread_id == codex_tid),
            "expected Codex(200) to beat Agy(100), got {entry:?}"
        );
        assert_eq!(entry.identity_at, Some(At::from_unix_millis(200)));
        assert_eq!(entry.updated_at, At::from_unix_millis(200));

        // 2. Reversed discovery order (Codex -> Agy) at scan time 9000.
        let mut reversed = RouteTable::default();
        reversed.discover_codex_routes(home, &At::from_unix_millis(9000));
        reversed.discover_agy_routes(home, false, &At::from_unix_millis(9000));
        let rev_entry = reversed.get("kayla").expect("kayla route reversed");
        assert!(
            matches!(&rev_entry.route, VendorRoute::Codex { thread_id, .. } if thread_id == codex_tid),
            "expected Codex(200) to beat Agy(100) regardless of vendor scan order, got {rev_entry:?}"
        );
        assert_eq!(rev_entry.identity_at, Some(At::from_unix_millis(200)));

        // 3. Repeated scans at 9500 and 10000 (including cli.log endpoint rotation) never promote
        // Agy(100) over Codex(200).
        fs::write(
            agy_dir.join("cli.log"),
            format!("Language server listening on random port at {port2} for HTTP\n"),
        )
        .unwrap();
        for scan_ms in [9500_u64, 10000] {
            standard.discover_routes(Some(home), At::from_unix_millis(scan_ms));
            let after = standard.get("kayla").expect("kayla route after rescan");
            assert!(
                matches!(&after.route, VendorRoute::Codex { thread_id, .. } if thread_id == codex_tid),
                "scan at {scan_ms} must keep Codex(200), got {after:?}"
            );
            assert_eq!(after.identity_at, Some(At::from_unix_millis(200)));
        }

        // 4. Symmetric opposite: when Agy transcript is genuinely newer (300 > 200), Agy wins in
        // both standard and reversed discovery orders, with identity_at = 300.
        set_mtime(&agy_path, 300);
        let mut agy_newer_std = RouteTable::default();
        agy_newer_std.discover_routes(Some(home), At::from_unix_millis(11000));
        let std_winner = agy_newer_std.get("kayla").expect("std winner");
        assert!(
            matches!(&std_winner.route, VendorRoute::Agy { conversation_id, .. } if conversation_id == "conv-kayla-100")
        );
        assert_eq!(std_winner.identity_at, Some(At::from_unix_millis(300)));

        let mut agy_newer_rev = RouteTable::default();
        agy_newer_rev.discover_codex_routes(home, &At::from_unix_millis(11000));
        agy_newer_rev.discover_agy_routes(home, false, &At::from_unix_millis(11000));
        let rev_winner = agy_newer_rev.get("kayla").expect("rev winner");
        assert!(
            matches!(&rev_winner.route, VendorRoute::Agy { conversation_id, .. } if conversation_id == "conv-kayla-100")
        );
        assert_eq!(rev_winner.identity_at, Some(At::from_unix_millis(300)));
    }

    #[test]
    fn persisted_scan_stamped_passive_agy_revalidates_identity_age_and_loses_to_newer_codex() {
        for disk_shape in [
            "legacy-no-identity-at",
            "scan-stamped-identity-at",
            "legacy-agent-bus",
        ] {
            let tmp = TempDir::new().unwrap();
            let home = tmp.path().join("home");
            let agy_dir = home.join(".gemini/antigravity-cli");
            fs::create_dir_all(&agy_dir).unwrap();
            let bin_dir = home.join(".local/bin");
            fs::create_dir_all(&bin_dir).unwrap();
            let local_agy = bin_dir.join("agy");
            fs::write(&local_agy, b"#!/bin/sh\n").unwrap();
            let old_agy = bin_dir.join("agy.1700.old");
            fs::write(&old_agy, b"#!/bin/sh\n").unwrap();

            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();

            let _listener_fixture =
                crate::test_isolation::register_tcp_listener(&listener).unwrap();
            let live_port = listener.local_addr().unwrap().port();
            fs::write(
                agy_dir.join("cli.log"),
                format!("Language server listening on random port at {live_port} for HTTP\n"),
            )
            .unwrap();
            agy_registration_fixture(&home, "conv-kayla-100", "Kayla", 100);

            let primary = tmp.path().join("fl-wire-routes.json");
            let fallback = tmp.path().join("legacy-routes.json");
            let write_persisted = || match disk_shape {
                "legacy-no-identity-at" => {
                    fs::write(
                        &primary,
                        serde_json::json!({
                            "entries": {
                                "kayla": {
                                    "persona": "kayla",
                                    "route": {
                                        "kind": "agy",
                                        "conversation_id": "conv-kayla-100",
                                        "ls_address": "127.0.0.1:1",
                                        "csrf_token": "stale-csrf",
                                        "agentapi_exe": old_agy,
                                    },
                                    "updated_at": At::from_unix_millis(9000),
                                }
                            }
                        })
                        .to_string(),
                    )
                    .unwrap();
                }
                "scan-stamped-identity-at" => {
                    fs::write(
                        &primary,
                        serde_json::json!({
                            "entries": {
                                "kayla": {
                                    "persona": "kayla",
                                    "route": {
                                        "kind": "agy",
                                        "conversation_id": "conv-kayla-100",
                                        "ls_address": "127.0.0.1:1",
                                        "csrf_token": "stale-csrf",
                                        "agentapi_exe": old_agy,
                                    },
                                    "updated_at": At::from_unix_millis(9000),
                                    "identity_at": At::from_unix_millis(9000),
                                }
                            }
                        })
                        .to_string(),
                    )
                    .unwrap();
                }
                "legacy-agent-bus" => {
                    let _ = fs::remove_file(&primary);
                    fs::write(
                        &fallback,
                        serde_json::json!({
                            "kayla": {
                                "vendor": "agy",
                                "conversation_id": "conv-kayla-100",
                                "ls_address": "127.0.0.1:1",
                                "csrf_token": "stale-csrf",
                                "agentapi_exe": old_agy,
                                "updated_at": At::from_unix_millis(9000),
                            }
                        })
                        .to_string(),
                    )
                    .unwrap();
                }
                _ => unreachable!(),
            };

            // Phase A (Agy alone): reload, repair endpoint + .old exe at scan 9500, verify
            // updated_at advances to 9500 while identity_at revalidates to 100 (never 9000/9500).
            write_persisted();
            let mut agy_only = RouteTable::load_with_legacy(&primary, Some(&fallback));
            agy_only.discover_agy_routes(&home, true, &At::from_unix_millis(9500));
            let repaired = agy_only.get("kayla").expect("repaired agy route");
            assert_eq!(
                repaired.updated_at,
                At::from_unix_millis(9500),
                "{disk_shape}"
            );
            assert_eq!(
                repaired.identity_at,
                Some(At::from_unix_millis(100)),
                "{disk_shape}"
            );
            match &repaired.route {
                VendorRoute::Agy {
                    ls_address,
                    csrf_token,
                    agentapi_exe,
                    ..
                } => {
                    assert_eq!(ls_address.as_deref(), Some("127.0.0.1:1"), "{disk_shape}");
                    assert_eq!(csrf_token.as_deref(), Some("stale-csrf"), "{disk_shape}");
                    assert_eq!(
                        agentapi_exe.as_deref(),
                        Some(local_agy.as_path()),
                        "{disk_shape}"
                    );
                }
                other => panic!("{disk_shape}: expected Agy, got {other:?}"),
            }

            // Phase B (Agy 100 + Codex 200): reload the scan-stamped 9000 Agy entry and scan at
            // 9500; endpoint/exe repair does not promote identity_at, so Codex(200) wins.
            let codex_tid = "01900000-0000-7000-8000-000000000202";
            codex_rollout_fixture(&home, codex_tid, "Kayla", 200);
            write_persisted();
            let mut competing = RouteTable::load_with_legacy(&primary, Some(&fallback));
            competing.discover_routes(Some(&home), At::from_unix_millis(9500));
            let winner = competing.get("kayla").expect("competing winner");
            assert!(
                matches!(&winner.route, VendorRoute::Codex { thread_id, .. } if thread_id == codex_tid),
                "{disk_shape}: expected Codex(200) to beat persisted Agy(9000 -> 100), got {winner:?}"
            );
            assert_eq!(winner.identity_at, Some(At::from_unix_millis(200)));
        }
    }

    #[test]
    fn same_session_passive_agy_endpoint_repair_propagates_without_promoting_identity_age() {
        for initial_identity in [None, Some(100_u64), Some(8000_u64)] {
            for merge_mode in ["direct", "dispatch", "daemon"] {
                let tmp = TempDir::new().unwrap();
                let home = tmp.path();
                let agy_dir = home.join(".gemini/antigravity-cli");
                fs::create_dir_all(&agy_dir).unwrap();
                let bin_dir = home.join(".local/bin");
                fs::create_dir_all(&bin_dir).unwrap();
                let local_agy = bin_dir.join("agy");
                fs::write(&local_agy, b"#!/bin/sh\n").unwrap();
                let old_agy = bin_dir.join("agy.99.old");
                fs::write(&old_agy, b"#!/bin/sh\n").unwrap();

                let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();

                let _listener_fixture =
                    crate::test_isolation::register_tcp_listener(&listener).unwrap();
                let port = listener.local_addr().unwrap().port();
                let live_addr = format!("127.0.0.1:{port}");
                fs::write(
                    agy_dir.join("cli.log"),
                    format!("Language server listening on random port at {port} for HTTP\n"),
                )
                .unwrap();
                agy_registration_fixture(home, "conv-kayla-1", "Kayla", 100);
                agy_registration_fixture(home, "conv-donor", "Ferris", 300);

                let mut base = RouteTable::default();
                base.entries.insert(
                    "kayla".into(),
                    RouteEntry {
                        persona: "kayla".into(),
                        route: VendorRoute::Agy {
                            conversation_id: "conv-kayla-1".into(),
                            ls_pid: None,
                            ls_address: Some("127.0.0.1:1".into()),
                            csrf_token: Some("stale-csrf".into()),
                            agentapi_exe: Some(old_agy),
                        },
                        updated_at: At::from_unix_millis(500),
                        identity_at: initial_identity.map(At::from_unix_millis),
                        explicit: false,
                        hosted_id: None,
                        hydration_generation: None,
                        registered_hosted_native_id: None,
                        external_rebind_from: None,
                        pid_start_time: None,
                    },
                );
                base.upsert_explicit(
                    "ferris",
                    VendorRoute::Agy {
                        conversation_id: "conv-donor".into(),
                        ls_pid: None,
                        ls_address: Some(live_addr.clone()),
                        csrf_token: Some("fresh-csrf".into()),
                        agentapi_exe: Some(local_agy.clone()),
                    },
                    At::from_unix_millis(600),
                );

                let mut working = base.clone();
                working.discover_agy_routes(home, true, &At::from_unix_millis(9000));
                let mut live = base.clone();
                match merge_mode {
                    "direct" => live.merge_newer(working),
                    "dispatch" => live.merge_dispatch_result(&base, working),
                    "daemon" => live.merge_daemon_dispatch_result(&base, working),
                    _ => unreachable!(),
                }

                let kayla = live.get("kayla").expect("kayla in live");
                assert_eq!(
                    kayla.updated_at,
                    At::from_unix_millis(9000),
                    "{merge_mode}, init={initial_identity:?}"
                );
                assert_eq!(
                    kayla.identity_at,
                    Some(At::from_unix_millis(100)),
                    "{merge_mode}, init={initial_identity:?}"
                );
                match &kayla.route {
                    VendorRoute::Agy {
                        conversation_id,
                        ls_address,
                        csrf_token,
                        agentapi_exe,
                        ..
                    } => {
                        assert_eq!(conversation_id, "conv-kayla-1");
                        assert_eq!(ls_address.as_deref(), Some("127.0.0.1:1"));
                        assert_eq!(csrf_token.as_deref(), Some("stale-csrf"));
                        assert_eq!(agentapi_exe.as_deref(), Some(local_agy.as_path()));
                    }
                    other => panic!("expected Agy route, got {other:?}"),
                }
            }
        }
    }

    #[test]
    fn dispatch_reconciliation_replaces_scan_stamped_passive_agy_with_newer_codex_and_keeps_concurrent_explicit()
     {
        for initial_identity in [None, Some(9000_u64)] {
            for merge_mode in ["direct", "dispatch", "daemon"] {
                for concurrent_explicit in [false, true] {
                    let tmp = TempDir::new().unwrap();
                    let home = tmp.path();
                    agy_registration_fixture(home, "conv-kayla-100", "Kayla", 100);
                    let codex_tid = "01900000-0000-7000-8000-000000000205";
                    codex_rollout_fixture(home, codex_tid, "Kayla", 200);

                    let mut base = RouteTable::default();
                    base.entries.insert(
                        "kayla".into(),
                        RouteEntry {
                            persona: "kayla".into(),
                            route: agy_route("conv-kayla-100"),
                            updated_at: At::from_unix_millis(9000),
                            identity_at: initial_identity.map(At::from_unix_millis),
                            explicit: false,
                            hosted_id: None,
                            hydration_generation: None,
                            registered_hosted_native_id: None,
                            external_rebind_from: None,
                            pid_start_time: None,
                        },
                    );
                    let mut working = base.clone();
                    working.discover_routes(Some(home), At::from_unix_millis(9500));
                    assert!(matches!(
                        working.get("kayla").map(|e| &e.route),
                        Some(VendorRoute::Codex { thread_id, .. }) if thread_id == codex_tid
                    ));

                    let mut live = base.clone();
                    if concurrent_explicit {
                        live.upsert_explicit(
                            "kayla",
                            agy_route("conv-explicit-concurrent"),
                            At::from_unix_millis(9200),
                        );
                    }
                    match merge_mode {
                        "direct" => live.merge_newer(working),
                        "dispatch" => live.merge_dispatch_result(&base, working),
                        "daemon" => live.merge_daemon_dispatch_result(&base, working),
                        _ => unreachable!(),
                    }

                    if concurrent_explicit {
                        let kept = live.get("kayla").expect("concurrent explicit kept");
                        assert!(kept.explicit);
                        assert_eq!(kept.route, agy_route("conv-explicit-concurrent"));
                    } else {
                        let replaced = live.get("kayla").expect("codex won in live");
                        assert!(!replaced.explicit);
                        assert!(
                            matches!(&replaced.route, VendorRoute::Codex { thread_id, .. } if thread_id == codex_tid),
                            "init={initial_identity:?}, mode={merge_mode}: got {replaced:?}"
                        );
                        assert_eq!(replaced.identity_at, Some(At::from_unix_millis(200)));

                        // Replaying the pre-scan snapshot must not resurrect the 9000 Agy entry.
                        live.merge_newer(base.clone());
                        let after_replay = live.get("kayla").expect("codex after replay");
                        assert!(
                            matches!(&after_replay.route, VendorRoute::Codex { thread_id, .. } if thread_id == codex_tid),
                            "replay init={initial_identity:?}, mode={merge_mode}: got {after_replay:?}"
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn identity_evidence_tie_breaking_and_unknown_mtime_rules() {
        // 1. Equal known evidence (100 vs 100 across different sessions): incumbent wins ties in
        // both upsert_discovered and merge_newer (same-vendor, cross-vendor, and cross-persona).
        let mut up_tie = RouteTable::default();
        up_tie.upsert_discovered(
            "kayla",
            agy_route("conv-incumbent-100"),
            100,
            &At::from_unix_millis(9000),
        );
        up_tie.upsert_discovered(
            "kayla",
            codex_route("codex-challenger-100"),
            100,
            &At::from_unix_millis(9500),
        );
        assert_eq!(
            up_tie.get("kayla").unwrap().route,
            agy_route("conv-incumbent-100")
        );
        up_tie.upsert_discovered(
            "alias-kayla",
            agy_route("conv-incumbent-100"),
            100,
            &At::from_unix_millis(9500),
        );
        assert!(up_tie.get("alias-kayla").is_none());

        let mut merge_incumbent = RouteTable::default();
        merge_incumbent.entries.insert(
            "kayla".into(),
            RouteEntry {
                persona: "kayla".into(),
                route: agy_route("conv-incumbent-100"),
                updated_at: At::from_unix_millis(9000),
                identity_at: Some(At::from_unix_millis(100)),
                explicit: false,
                hosted_id: None,
                hydration_generation: None,
                registered_hosted_native_id: None,
                external_rebind_from: None,
                pid_start_time: None,
            },
        );
        merge_incumbent.entries.insert(
            "bystander".into(),
            RouteEntry {
                persona: "bystander".into(),
                route: codex_route("codex-challenger-100"),
                updated_at: At::from_unix_millis(50),
                identity_at: Some(At::from_unix_millis(50)),
                explicit: false,
                hosted_id: None,
                hydration_generation: None,
                registered_hosted_native_id: None,
                external_rebind_from: None,
                pid_start_time: None,
            },
        );
        let mut merge_challenger = RouteTable::default();
        merge_challenger.entries.insert(
            "kayla".into(),
            RouteEntry {
                persona: "kayla".into(),
                route: codex_route("codex-challenger-100"),
                updated_at: At::from_unix_millis(9500),
                identity_at: Some(At::from_unix_millis(100)),
                explicit: false,
                hosted_id: None,
                hydration_generation: None,
                registered_hosted_native_id: None,
                external_rebind_from: None,
                pid_start_time: None,
            },
        );
        merge_challenger.upsert(
            "alias-kayla",
            agy_route("conv-incumbent-100"),
            At::from_unix_millis(100),
        );
        merge_incumbent.merge_newer(merge_challenger);
        assert_eq!(
            merge_incumbent.get("kayla").unwrap().route,
            agy_route("conv-incumbent-100"),
            "same-persona passive tie must keep incumbent even when challenger has higher updated_at"
        );
        assert_eq!(
            merge_incumbent.get("bystander").unwrap().route,
            codex_route("codex-challenger-100"),
            "losing same-persona challenger must not evict bystander owning challenger's session"
        );
        assert!(merge_incumbent.get("alias-kayla").is_none());

        // `session_identity() == None` routes (e.g. scanner Webhook socket move): newer
        // `updated_at` (9500 > 9000) replaces the old socket across all merge paths, while an
        // equal-`updated_at` tie (9000 vs 9000) keeps the incumbent.
        for hook_identity in [None, Some(At::from_unix_millis(100))] {
            let hook_a_route = VendorRoute::Webhook {
                socket_path: PathBuf::from("/tmp/hook-a.sock"),
            };
            let hook_b_route = VendorRoute::Webhook {
                socket_path: PathBuf::from("/tmp/hook-b.sock"),
            };
            let mut base = RouteTable::default();
            base.entries.insert(
                "kayla".into(),
                RouteEntry {
                    persona: "kayla".into(),
                    route: hook_a_route.clone(),
                    updated_at: At::from_unix_millis(9000),
                    identity_at: hook_identity.clone(),
                    explicit: false,
                    hosted_id: None,
                    hydration_generation: None,
                    registered_hosted_native_id: None,
                    external_rebind_from: None,
                    pid_start_time: None,
                },
            );
            let mut newer_hook = RouteTable::default();
            newer_hook.entries.insert(
                "kayla".into(),
                RouteEntry {
                    persona: "kayla".into(),
                    route: hook_b_route.clone(),
                    updated_at: At::from_unix_millis(9500),
                    identity_at: hook_identity.clone(),
                    explicit: false,
                    hosted_id: None,
                    hydration_generation: None,
                    registered_hosted_native_id: None,
                    external_rebind_from: None,
                    pid_start_time: None,
                },
            );
            for merge_mode in ["direct", "dispatch", "daemon"] {
                let mut live = base.clone();
                match merge_mode {
                    "direct" => live.merge_newer(newer_hook.clone()),
                    "dispatch" => live.merge_dispatch_result(&base, newer_hook.clone()),
                    "daemon" => live.merge_daemon_dispatch_result(&base, newer_hook.clone()),
                    _ => unreachable!(),
                }
                assert_eq!(
                    live.get("kayla").unwrap().route,
                    hook_b_route,
                    "newer Webhook must win: mode={merge_mode}, hook_identity={hook_identity:?}"
                );
                assert_eq!(
                    live.get("kayla").unwrap().updated_at,
                    At::from_unix_millis(9500)
                );
            }

            let mut equal_hook = RouteTable::default();
            equal_hook.entries.insert(
                "kayla".into(),
                RouteEntry {
                    persona: "kayla".into(),
                    route: hook_b_route,
                    updated_at: At::from_unix_millis(9000),
                    identity_at: hook_identity.clone(),
                    explicit: false,
                    hosted_id: None,
                    hydration_generation: None,
                    registered_hosted_native_id: None,
                    external_rebind_from: None,
                    pid_start_time: None,
                },
            );
            let mut tie_live = base.clone();
            tie_live.merge_newer(equal_hook);
            assert_eq!(
                tie_live.get("kayla").unwrap().route,
                hook_a_route,
                "equal-updated_at Webhook tie must keep incumbent: hook_identity={hook_identity:?}"
            );
        }

        // End-to-end scanner Webhook socket move (`sock1` at 9000 -> `sock2` at 9500) across
        // direct scan and hub/daemon reconciliation.
        {
            struct MovingWebhookScanner {
                expected_home: PathBuf,
                current_sock: std::sync::Mutex<PathBuf>,
            }
            impl crate::scanner::WireVendorScanner for MovingWebhookScanner {
                fn vendor_id(&self) -> &str {
                    "wscan-445-webhook-move"
                }
                fn discover(&self, home: &Path) -> BTreeMap<String, VendorRoute> {
                    if home == self.expected_home {
                        let sock = self.current_sock.lock().unwrap().clone();
                        BTreeMap::from([(
                            "kayla".to_string(),
                            VendorRoute::Webhook { socket_path: sock },
                        )])
                    } else {
                        BTreeMap::new()
                    }
                }
            }

            let tmp = TempDir::new().unwrap();
            let sock1 = tmp.path().join("sock1.sock");
            let sock2 = tmp.path().join("sock2.sock");
            let scanner = std::sync::Arc::new(MovingWebhookScanner {
                expected_home: tmp.path().to_path_buf(),
                current_sock: std::sync::Mutex::new(sock1.clone()),
            });
            crate::scanner::register_wire_scanner(scanner.clone()).unwrap();

            let mut base = RouteTable::default();
            base.discover_routes(Some(tmp.path()), At::from_unix_millis(9000));
            assert_eq!(
                base.get("kayla").map(|e| &e.route),
                Some(&VendorRoute::Webhook { socket_path: sock1 })
            );

            *scanner.current_sock.lock().unwrap() = sock2.clone();
            let mut working = base.clone();
            working.discover_routes(Some(tmp.path()), At::from_unix_millis(9500));
            let expected_sock2 = VendorRoute::Webhook { socket_path: sock2 };
            assert_eq!(
                working.get("kayla").map(|e| &e.route),
                Some(&expected_sock2)
            );

            for merge_mode in ["direct", "dispatch", "daemon"] {
                let mut live = base.clone();
                match merge_mode {
                    "direct" => live.merge_newer(working.clone()),
                    "dispatch" => live.merge_dispatch_result(&base, working.clone()),
                    "daemon" => live.merge_daemon_dispatch_result(&base, working.clone()),
                    _ => unreachable!(),
                }
                assert_eq!(
                    live.get("kayla").map(|e| &e.route),
                    Some(&expected_sock2),
                    "scanner Webhook socket move must propagate in mode={merge_mode}"
                );
            }
        }

        // 2. Unknown (0 mtime) is NEVER promoted to "now", and known (Some(100)) outranks unknown
        // (None / 0 mtime) in BOTH directions across upsert_discovered and merge_newer.
        let mut zero_first = RouteTable::default();
        zero_first.upsert_discovered(
            "kayla",
            codex_route("codex-zero"),
            0,
            &At::from_unix_millis(9000),
        );
        let zero_entry = zero_first.get("kayla").expect("zero-mtime route");
        assert_eq!(zero_entry.identity_at, None);
        assert_eq!(zero_entry.identity_evidence_at(), None);
        assert_eq!(
            zero_entry.updated_at,
            At::from_unix_millis(0),
            "zero mtime must never be promoted to scan time"
        );
        // Known challenger (100) beats unknown incumbent (None).
        zero_first.upsert_discovered(
            "kayla",
            codex_route("codex-known-100"),
            100,
            &At::from_unix_millis(9000),
        );
        assert_eq!(
            zero_first.get("kayla").unwrap().route,
            codex_route("codex-known-100")
        );
        assert_eq!(
            zero_first.get("kayla").unwrap().identity_at,
            Some(At::from_unix_millis(100))
        );
        // Unknown challenger (0 mtime) loses to known incumbent (100).
        zero_first.upsert_discovered(
            "kayla",
            codex_route("codex-zero-again"),
            0,
            &At::from_unix_millis(9500),
        );
        assert_eq!(
            zero_first.get("kayla").unwrap().route,
            codex_route("codex-known-100")
        );

        // Same known-vs-unknown symmetry in merge_newer (even when unknown has huge updated_at).
        let unknown_route_entry = |conv: &str| RouteEntry {
            persona: "kayla".into(),
            route: codex_route(conv),
            updated_at: At::from_unix_millis(99_000),
            identity_at: None,
            explicit: false,
            hosted_id: None,
            hydration_generation: None,
            registered_hosted_native_id: None,
            external_rebind_from: None,
            pid_start_time: None,
        };
        let mut merge_unknown_inc = RouteTable::default();
        merge_unknown_inc
            .entries
            .insert("kayla".into(), unknown_route_entry("unknown-inc"));
        let mut merge_known_chal = RouteTable::default();
        merge_known_chal.upsert("kayla", codex_route("known-100"), At::from_unix_millis(100));
        merge_unknown_inc.merge_newer(merge_known_chal.clone());
        assert_eq!(
            merge_unknown_inc.get("kayla").unwrap().route,
            codex_route("known-100")
        );

        let mut merge_unknown_chal = RouteTable::default();
        merge_unknown_chal
            .entries
            .insert("kayla".into(), unknown_route_entry("unknown-chal"));
        merge_known_chal.merge_newer(merge_unknown_chal);
        assert_eq!(
            merge_known_chal.get("kayla").unwrap().route,
            codex_route("known-100")
        );

        // 3. Equal unknown (None vs None across different sessions): incumbent wins ties in both
        // upsert_discovered and merge_newer.
        let mut unknown_tie = RouteTable::default();
        unknown_tie.upsert_discovered(
            "kayla",
            codex_route("unknown-first"),
            0,
            &At::from_unix_millis(9000),
        );
        unknown_tie.upsert_discovered(
            "kayla",
            codex_route("unknown-second"),
            0,
            &At::from_unix_millis(9500),
        );
        assert_eq!(
            unknown_tie.get("kayla").unwrap().route,
            codex_route("unknown-first")
        );

        let mut merge_none_a = RouteTable::default();
        merge_none_a
            .entries
            .insert("kayla".into(), unknown_route_entry("none-incumbent"));
        let mut merge_none_b = RouteTable::default();
        merge_none_b.entries.insert(
            "kayla".into(),
            RouteEntry {
                persona: "kayla".into(),
                route: codex_route("none-challenger"),
                updated_at: At::from_unix_millis(200_000),
                identity_at: None,
                explicit: false,
                hosted_id: None,
                hydration_generation: None,
                registered_hosted_native_id: None,
                external_rebind_from: None,
                pid_start_time: None,
            },
        );
        merge_none_a.merge_newer(merge_none_b);
        assert_eq!(
            merge_none_a.get("kayla").unwrap().route,
            codex_route("none-incumbent")
        );
    }

    #[test]
    fn explicit_routes_are_never_replaced_by_passive_agy_discovery_or_aliases() {
        let tmp = TempDir::new().unwrap();
        let home = tmp.path();
        agy_registration_fixture(home, "conv-passive-500", "Ada", 500);

        // 1. Explicit cross-vendor route (updated_at: 100) is protected against newer passive
        // cross-vendor discovery and merge_newer.
        let mut cross = RouteTable::default();
        cross.upsert_explicit(
            "ada",
            codex_route("explicit-codex"),
            At::from_unix_millis(100),
        );
        cross.discover_routes(Some(home), At::from_unix_millis(9000));
        assert_eq!(
            cross.get("ada").unwrap().route,
            codex_route("explicit-codex")
        );
        assert!(cross.get("ada").unwrap().explicit);

        let mut passive_other = RouteTable::default();
        passive_other.upsert(
            "ada",
            agy_route("conv-passive-500"),
            At::from_unix_millis(500),
        );
        cross.merge_newer(passive_other);
        assert_eq!(
            cross.get("ada").unwrap().route,
            codex_route("explicit-codex")
        );

        // 2. Explicit Agy route is NEVER replaced or re-pointed by passive Agy discovery, even
        // when another Agy transcript for the same persona has a newer mtime than registration.
        let mut same = RouteTable::default();
        same.upsert_explicit(
            "ada",
            agy_route("explicit-agy-200"),
            At::from_unix_millis(200),
        );
        same.upsert_discovered(
            "ada",
            agy_route("conv-passive-500"),
            500,
            &At::from_unix_millis(9000),
        );
        assert_eq!(
            same.get("ada").unwrap().route,
            agy_route("explicit-agy-200")
        );
        same.discover_routes(Some(home), At::from_unix_millis(9000));
        assert!(
            matches!(
                &same.get("ada").unwrap().route,
                VendorRoute::Agy { conversation_id, .. } if conversation_id == "explicit-agy-200"
            ),
            "passive Agy discovery must never replace an explicit Agy route: got {:?}",
            same.get("ada")
        );
        assert!(same.get("ada").unwrap().explicit);
        assert_eq!(same.get("ada").unwrap().identity_at, None);

        // 3. Hosted reproduction: `upsert_explicit("feira", conv-hosted, 1000)` with `conv-hosted`
        // transcript at mtime 5000 and another `feira` Agy chat at mtime 3000 stays on `conv-hosted`.
        let hosted_tmp = TempDir::new().unwrap();
        let hosted_home = hosted_tmp.path();
        agy_registration_fixture(hosted_home, "conv-hosted", "Feira", 5000);
        agy_registration_fixture(hosted_home, "conv-other-chat", "Feira", 3000);
        let mut hosted = RouteTable::default();
        hosted.upsert_explicit(
            "feira",
            agy_route("conv-hosted"),
            At::from_unix_millis(1000),
        );
        hosted.discover_routes(Some(hosted_home), At::from_unix_millis(9000));
        let feira = hosted.get("feira").expect("feira explicit route");
        assert!(feira.explicit);
        assert!(
            matches!(
                &feira.route,
                VendorRoute::Agy { conversation_id, .. } if conversation_id == "conv-hosted"
            ),
            "got {feira:?}"
        );

        // 4. Explicit alias protection: passive discovery or merge for another persona with the
        // same session ID never evicts the explicit owner.
        hosted.upsert_discovered(
            "alias-feira",
            agy_route("conv-hosted"),
            9000,
            &At::from_unix_millis(9500),
        );
        assert!(hosted.get("alias-feira").is_none());
        let mut alias_table = RouteTable::default();
        alias_table.upsert(
            "alias-feira",
            agy_route("conv-hosted"),
            At::from_unix_millis(9000),
        );
        hosted.merge_newer(alias_table);
        assert!(hosted.get("alias-feira").is_none());
        assert!(hosted.get("feira").unwrap().explicit);
    }

    #[test]
    fn same_routes_ignores_same_session_identity_and_endpoint_timestamp_refreshes() {
        let tmp = TempDir::new().unwrap();
        let home = tmp.path();
        let agy_transcript = agy_registration_fixture(home, "conv-kayla", "Kayla", 100);
        let codex_tid = "01900000-0000-7000-8000-000000000301";
        let codex_rollout = codex_rollout_fixture(home, codex_tid, "Ferris", 100);

        let mut base = RouteTable::default();
        base.discover_routes(Some(home), At::from_unix_millis(1000));
        assert_eq!(
            base.get("kayla").unwrap().identity_at,
            Some(At::from_unix_millis(100))
        );
        assert_eq!(
            base.get("ferris").unwrap().identity_at,
            Some(At::from_unix_millis(100))
        );

        // Advancing active transcript mtimes on the same winning sessions refreshes `identity_at`
        // in memory while `same_routes` stays `true` (zero persistence churn).
        let mut working = base.clone();
        for (i, mtime) in [200_u64, 300, 400, 500, 600].into_iter().enumerate() {
            set_mtime(&agy_transcript, mtime);
            set_mtime(&codex_rollout, mtime);
            working.discover_routes(Some(home), At::from_unix_millis(2000 + i as u64 * 100));
            assert_eq!(
                working.get("kayla").unwrap().identity_at,
                Some(At::from_unix_millis(mtime))
            );
            assert_eq!(
                working.get("ferris").unwrap().identity_at,
                Some(At::from_unix_millis(mtime))
            );
            assert!(
                working.same_routes(&base),
                "same-session mtime={mtime} refresh must not look like a route change"
            );
        }

        // Changing the winning session for `kayla` (newer Codex rollout at 700 > 600) IS a route change.
        let kayla_codex = "01900000-0000-7000-8000-000000000302";
        codex_rollout_fixture(home, kayla_codex, "Kayla", 700);
        working.discover_routes(Some(home), At::from_unix_millis(3000));
        assert!(!working.same_routes(&base));
    }

    #[test]
    fn passive_agy_in_memory_validation_never_downgrades_newer_disk_reload_in_either_direction() {
        for table1_repaired_at in [None, Some(9500_u64)] {
            for table2_updated_ms in [500_u64, 9600_u64] {
                let tmp = TempDir::new().unwrap();
                let home = tmp.path().join("home");
                let routes_path = tmp.path().join("fl-wire-routes.json");
                let agy_dir = home.join(".gemini/antigravity-cli");
                fs::create_dir_all(&agy_dir).unwrap();
                let bin_dir = home.join(".local/bin");
                fs::create_dir_all(&bin_dir).unwrap();
                let local_agy = bin_dir.join("agy");
                fs::write(&local_agy, b"#!/bin/sh\n").unwrap();
                let old_agy = bin_dir.join("agy.1.old");
                fs::write(&old_agy, b"#!/bin/sh\n").unwrap();

                let transcript = agy_registration_fixture(&home, "conv-kayla", "Kayla", 100);

                // `table1` scans `conv-kayla` at t1 while mtime = 100.
                let mut table1 = RouteTable::default();
                if let Some(repaired_ms) = table1_repaired_at {
                    table1.entries.insert(
                        "kayla".into(),
                        RouteEntry {
                            persona: "kayla".into(),
                            route: VendorRoute::Agy {
                                conversation_id: "conv-kayla".into(),
                                ls_pid: None,
                                ls_address: None,
                                csrf_token: None,
                                agentapi_exe: Some(old_agy),
                            },
                            updated_at: At::from_unix_millis(9000),
                            identity_at: Some(At::from_unix_millis(9000)),
                            explicit: false,
                            hosted_id: None,
                            hydration_generation: None,
                            registered_hosted_native_id: None,
                            external_rebind_from: None,
                            pid_start_time: None,
                        },
                    );
                    table1.discover_routes(Some(&home), At::from_unix_millis(repaired_ms));
                } else {
                    table1.discover_routes(Some(&home), At::from_unix_millis(9000));
                }
                assert_eq!(
                    table1.get("kayla").unwrap().identity_at,
                    Some(At::from_unix_millis(100))
                );

                // Later on disk, `conv-kayla` advances to mtime = 500 and is persisted to routes.json.
                // `table2` is loaded from disk, so `table2.passive_agy_revalidation` is empty.
                set_mtime(&transcript, 500);
                let mut writer = RouteTable::default();
                writer.discover_routes(Some(&home), At::from_unix_millis(9600));
                writer.get("kayla").expect("writer kayla");
                if let Some(entry) = writer.entries.get_mut("kayla") {
                    entry.updated_at = At::from_unix_millis(table2_updated_ms);
                }
                writer.save(Some(&routes_path)).unwrap();
                let table2 = RouteTable::load(Some(&routes_path));
                assert_eq!(
                    table2.get("kayla").unwrap().identity_at,
                    Some(At::from_unix_millis(500))
                );

                // Merge in both directions (and replay): `Some(500)` must always win over `Some(100)`.
                let mut forward = table1.clone();
                forward.merge_newer(table2.clone());
                assert_eq!(
                    forward.get("kayla").unwrap().identity_at,
                    Some(At::from_unix_millis(500)),
                    "table1.merge_newer(table2): repaired={table1_repaired_at:?}, t2_up={table2_updated_ms}"
                );

                let mut reverse = table2.clone();
                reverse.merge_newer(table1.clone());
                assert_eq!(
                    reverse.get("kayla").unwrap().identity_at,
                    Some(At::from_unix_millis(500)),
                    "table2.merge_newer(table1): repaired={table1_repaired_at:?}, t2_up={table2_updated_ms}"
                );
                reverse.merge_newer(table1.clone());
                assert_eq!(
                    reverse.get("kayla").unwrap().identity_at,
                    Some(At::from_unix_millis(500)),
                    "repeated table2.merge_newer(table1) must not downgrade Some(500)"
                );
            }
        }
    }

    #[test]
    fn passive_agy_revalidation_handles_claude_first_and_reversed_codex_order_across_reconciliation()
     {
        for initial_identity in [None, Some(9000_u64)] {
            for merge_mode in ["direct", "dispatch", "daemon"] {
                // 1. Claude-first during `discover_routes` (`8500 < 9000`): top-of-scan revalidation
                // normalizes `kayla` before `discover_claude_routes` replaces it, so `live`
                // reconciliation also downgrades `live`'s scan-stamped 9000 Agy to 100 and Claude(8500) wins.
                {
                    let tmp = TempDir::new().unwrap();
                    let home = tmp.path();
                    agy_registration_fixture(home, "conv-kayla-100", "Kayla", 100);
                    let claude_sessions = home.join(".claude/sessions");
                    fs::create_dir_all(&claude_sessions).unwrap();
                    let claude_sock = home.join("claude-kayla.sock");
                    fs::write(
                        claude_sessions.join("4242.json"),
                        serde_json::json!({
                            "name": "kayla",
                            "sessionId": "claude-kayla-8500",
                            "messagingSocketPath": claude_sock,
                        })
                        .to_string(),
                    )
                    .unwrap();

                    let mut base = RouteTable::default();
                    base.entries.insert(
                        "kayla".into(),
                        RouteEntry {
                            persona: "kayla".into(),
                            route: agy_route("conv-kayla-100"),
                            updated_at: At::from_unix_millis(9000),
                            identity_at: initial_identity.map(At::from_unix_millis),
                            explicit: false,
                            hosted_id: None,
                            hydration_generation: None,
                            registered_hosted_native_id: None,
                            external_rebind_from: None,
                            pid_start_time: None,
                        },
                    );
                    let mut working = base.clone();
                    working.discover_routes(Some(home), At::from_unix_millis(8500));
                    assert!(matches!(
                        working.get("kayla").map(|e| &e.route),
                        Some(VendorRoute::Claude { session_id, .. }) if session_id == "claude-kayla-8500"
                    ));

                    let mut live = base.clone();
                    match merge_mode {
                        "direct" => live.merge_newer(working),
                        "dispatch" => live.merge_dispatch_result(&base, working),
                        "daemon" => live.merge_daemon_dispatch_result(&base, working),
                        _ => unreachable!(),
                    }
                    let winner = live.get("kayla").expect("claude winner");
                    assert!(
                        matches!(
                            &winner.route,
                            VendorRoute::Claude { session_id, .. } if session_id == "claude-kayla-8500"
                        ),
                        "claude-first init={initial_identity:?}, mode={merge_mode}: got {winner:?}"
                    );
                    assert_eq!(winner.identity_at, Some(At::from_unix_millis(8500)));

                    live.merge_newer(base.clone());
                    assert!(matches!(
                        live.get("kayla").map(|e| &e.route),
                        Some(VendorRoute::Claude { session_id, .. }) if session_id == "claude-kayla-8500"
                    ));
                }

                // 2. Reversed Codex -> Agy (`200 < 9000`) after the single top-of-scan revalidation
                // pass: Codex(200) beats Agy(100) in both `working` and `live`.
                {
                    let tmp = TempDir::new().unwrap();
                    let home = tmp.path();
                    agy_registration_fixture(home, "conv-kayla-100", "Kayla", 100);
                    let codex_tid = "01900000-0000-7000-8000-000000000208";
                    codex_rollout_fixture(home, codex_tid, "Kayla", 200);

                    let mut base = RouteTable::default();
                    base.entries.insert(
                        "kayla".into(),
                        RouteEntry {
                            persona: "kayla".into(),
                            route: agy_route("conv-kayla-100"),
                            updated_at: At::from_unix_millis(9000),
                            identity_at: initial_identity.map(At::from_unix_millis),
                            explicit: false,
                            hosted_id: None,
                            hydration_generation: None,
                            registered_hosted_native_id: None,
                            external_rebind_from: None,
                            pid_start_time: None,
                        },
                    );
                    let mut working = base.clone();
                    let agy_candidates = working.revalidate_passive_agy_entries(home);
                    working.discover_codex_routes(home, &At::from_unix_millis(8500));
                    working.discover_agy_routes_with_candidates(
                        home,
                        false,
                        &At::from_unix_millis(8500),
                        agy_candidates,
                    );
                    assert!(
                        matches!(
                            working.get("kayla").map(|e| &e.route),
                            Some(VendorRoute::Codex { thread_id, .. }) if thread_id == codex_tid
                        ),
                        "reversed working init={initial_identity:?}: got {:?}",
                        working.get("kayla")
                    );

                    let mut live = base.clone();
                    match merge_mode {
                        "direct" => live.merge_newer(working),
                        "dispatch" => live.merge_dispatch_result(&base, working),
                        "daemon" => live.merge_daemon_dispatch_result(&base, working),
                        _ => unreachable!(),
                    }
                    let winner = live.get("kayla").expect("codex winner");
                    assert!(
                        matches!(
                            &winner.route,
                            VendorRoute::Codex { thread_id, .. } if thread_id == codex_tid
                        ),
                        "reversed live init={initial_identity:?}, mode={merge_mode}: got {winner:?}"
                    );
                    assert_eq!(winner.identity_at, Some(At::from_unix_millis(200)));

                    live.merge_newer(base.clone());
                    assert!(matches!(
                        live.get("kayla").map(|e| &e.route),
                        Some(VendorRoute::Codex { thread_id, .. }) if thread_id == codex_tid
                    ));
                }
            }
        }
    }

    #[test]
    fn same_session_passive_merge_preserves_repaired_endpoint_and_newest_identity_in_both_directions()
     {
        let repaired_route = VendorRoute::Agy {
            conversation_id: "conv-kayla".into(),
            ls_pid: Some(7777),
            ls_address: Some("127.0.0.1:42100".into()),
            csrf_token: Some("fresh-csrf".into()),
            agentapi_exe: Some(PathBuf::from("/tmp/agy")),
        };
        let stale_route = VendorRoute::Agy {
            conversation_id: "conv-kayla".into(),
            ls_pid: None,
            ls_address: Some("127.0.0.1:1".into()),
            csrf_token: Some("stale-csrf".into()),
            agentapi_exe: None,
        };

        let mut passive_repaired = RouteTable::default();
        passive_repaired.entries.insert(
            "kayla".into(),
            RouteEntry {
                persona: "kayla".into(),
                route: repaired_route.clone(),
                updated_at: At::from_unix_millis(9500),
                identity_at: Some(At::from_unix_millis(100)),
                explicit: false,
                hosted_id: None,
                hydration_generation: None,
                registered_hosted_native_id: None,
                external_rebind_from: None,
                pid_start_time: None,
            },
        );
        let mut newer_transcript = RouteTable::default();
        newer_transcript.entries.insert(
            "kayla".into(),
            RouteEntry {
                persona: "kayla".into(),
                route: stale_route,
                updated_at: At::from_unix_millis(500),
                identity_at: Some(At::from_unix_millis(500)),
                explicit: false,
                hosted_id: None,
                hydration_generation: None,
                registered_hosted_native_id: None,
                external_rebind_from: None,
                pid_start_time: None,
            },
        );

        let mut repaired_then_transcript = passive_repaired.clone();
        repaired_then_transcript.merge_newer(newer_transcript.clone());
        let a = repaired_then_transcript.get("kayla").expect("kayla a");
        assert_eq!(a.route, repaired_route);
        assert!(!a.explicit);
        assert_eq!(a.updated_at, At::from_unix_millis(9500));
        assert_eq!(a.identity_at, Some(At::from_unix_millis(500)));

        let mut transcript_then_repaired = newer_transcript;
        transcript_then_repaired.merge_newer(passive_repaired);
        let b = transcript_then_repaired.get("kayla").expect("kayla b");
        assert_eq!(b.route, repaired_route);
        assert!(!b.explicit);
        assert_eq!(b.updated_at, At::from_unix_millis(9500));
        assert_eq!(b.identity_at, Some(At::from_unix_millis(500)));
    }

    #[test]
    fn explicit_agy_endpoint_repair_never_repoints_to_another_agy_conversation() {
        for with_newer_transcript in [false, true] {
            let tmp = TempDir::new().unwrap();
            let home = tmp.path();
            let agy_dir = home.join(".gemini/antigravity-cli");
            fs::create_dir_all(&agy_dir).unwrap();
            let bin_dir = home.join(".local/bin");
            fs::create_dir_all(&bin_dir).unwrap();
            let local_agy = bin_dir.join("agy");
            fs::write(&local_agy, b"#!/bin/sh\n").unwrap();
            let old_agy = bin_dir.join("agy.15.old");
            fs::write(&old_agy, b"#!/bin/sh\n").unwrap();

            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();

            let _listener_fixture =
                crate::test_isolation::register_tcp_listener(&listener).unwrap();
            let live_port = listener.local_addr().unwrap().port();
            fs::write(
                agy_dir.join("cli.log"),
                format!("Language server listening on random port at {live_port} for HTTP\n"),
            )
            .unwrap();
            agy_registration_fixture(home, "conv-old", "Ada", 150);
            if with_newer_transcript {
                agy_registration_fixture(home, "conv-new", "Ada", 500);
            }

            let mut table = RouteTable::default();
            table.entries.insert(
                "ada".into(),
                RouteEntry {
                    persona: "ada".into(),
                    route: VendorRoute::Agy {
                        conversation_id: "conv-old".into(),
                        ls_pid: None,
                        ls_address: Some("127.0.0.1:1".into()),
                        csrf_token: Some("stale-csrf".into()),
                        agentapi_exe: Some(old_agy),
                    },
                    updated_at: At::from_unix_millis(200),
                    identity_at: None,
                    explicit: true,
                    hosted_id: None,
                    hydration_generation: None,
                    registered_hosted_native_id: None,
                    external_rebind_from: None,
                    pid_start_time: None,
                },
            );
            table.discover_routes(Some(home), At::from_unix_millis(9000));
            let ada = table.get("ada").expect("ada route");
            assert!(ada.explicit);
            assert_eq!(ada.updated_at, At::from_unix_millis(9000));
            assert_eq!(ada.identity_at, None);
            match &ada.route {
                VendorRoute::Agy {
                    conversation_id,
                    ls_address,
                    csrf_token,
                    agentapi_exe,
                    ..
                } => {
                    assert_eq!(
                        conversation_id, "conv-old",
                        "explicit Agy route must stay on conv-old (with_newer={with_newer_transcript})"
                    );
                    assert_eq!(ls_address.as_deref(), Some("127.0.0.1:1"));
                    assert_eq!(csrf_token.as_deref(), Some("stale-csrf"));
                    assert_eq!(agentapi_exe.as_deref(), Some(local_agy.as_path()));
                }
                other => panic!("expected Agy route, got {other:?}"),
            }
        }
    }

    #[test]
    fn explicit_non_agy_incumbent_repoints_on_zero_mtime_rollout_at_scan_time() {
        let t1 = "01900000-0000-7000-8000-000000000401";
        let t2 = "01900000-0000-7000-8000-000000000402";
        let now = At::from_unix_millis(9000);

        // 1. Direct `upsert_discovered` with `updated_ms == 0` falls back to `now` (9000) for an
        // explicit Codex incumbent, re-pointing `P` from `T1` (1000) to `T2` (9000).
        let mut direct = RouteTable::default();
        direct.upsert_explicit("parker", codex_route(t1), At::from_unix_millis(1000));
        direct.upsert_discovered("parker", codex_route(t2), 0, &now);
        let direct_entry = direct.get("parker").expect("parker route");
        assert!(direct_entry.explicit);
        assert_eq!(direct_entry.route, codex_route(t2));
        assert_eq!(direct_entry.updated_at, now);
        assert_eq!(direct_entry.identity_at, None);

        // 2. Full `discover_routes` (both zero-mtime rollout file and zero-mtime session_index)
        // plus reconciliation (`merge_newer`, `merge_dispatch_result`, `merge_daemon_dispatch_result`).
        for use_session_index in [false, true] {
            let tmp = TempDir::new().unwrap();
            let home = tmp.path();
            if use_session_index {
                let codex_dir = home.join(".codex");
                fs::create_dir_all(&codex_dir).unwrap();
                let index_path = codex_dir.join("session_index.jsonl");
                fs::write(
                    &index_path,
                    serde_json::json!({
                        "id": t2,
                        "agentName": "Parker",
                        "cwd": "/tmp"
                    })
                    .to_string(),
                )
                .unwrap();
                set_mtime(&index_path, 0);
            } else {
                codex_rollout_fixture(home, t2, "Parker", 0);
            }

            let mut base = RouteTable::default();
            base.upsert_explicit("parker", codex_route(t1), At::from_unix_millis(1000));
            let mut working = base.clone();
            working.discover_routes(Some(home), now.clone());

            let scanned = working.get("parker").expect("scanned parker");
            assert!(
                scanned.explicit,
                "use_session_index={use_session_index}: got {scanned:?}"
            );
            assert!(
                matches!(&scanned.route, VendorRoute::Codex { thread_id, .. } if thread_id == t2),
                "use_session_index={use_session_index}: got {scanned:?}"
            );
            assert_eq!(scanned.updated_at, now);
            assert_eq!(scanned.identity_at, None);

            for merge_mode in ["direct", "dispatch", "daemon"] {
                let mut live = base.clone();
                match merge_mode {
                    "direct" => live.merge_newer(working.clone()),
                    "dispatch" => live.merge_dispatch_result(&base, working.clone()),
                    "daemon" => live.merge_daemon_dispatch_result(&base, working.clone()),
                    _ => unreachable!(),
                }
                let merged = live.get("parker").expect("merged parker");
                assert!(merged.explicit, "mode={merge_mode}");
                assert!(
                    matches!(&merged.route, VendorRoute::Codex { thread_id, .. } if thread_id == t2),
                    "use_session_index={use_session_index}, mode={merge_mode}: got {merged:?}"
                );
                assert_eq!(merged.updated_at, now);
                assert_eq!(merged.identity_at, None);
            }
        }
    }

    #[test]
    fn explicit_non_agy_incumbent_respects_newer_passive_session_owner_across_scan_and_merge() {
        let t1 = "01900000-0000-7000-8000-000000000411";
        let t2 = "01900000-0000-7000-8000-000000000412";
        let tmp = TempDir::new().unwrap();
        let home = tmp.path();
        codex_rollout_fixture(home, t2, "Parker", 5000);

        let mut base = RouteTable::default();
        base.upsert_explicit("parker", codex_route(t1), At::from_unix_millis(1000));
        base.entries.insert(
            "quinn".into(),
            RouteEntry {
                persona: "quinn".into(),
                route: codex_route(t2),
                updated_at: At::from_unix_millis(8000),
                identity_at: None,
                explicit: false,
                hosted_id: None,
                hydration_generation: None,
                registered_hosted_native_id: None,
                external_rebind_from: None,
                pid_start_time: None,
            },
        );

        let assert_unchanged = |table: &RouteTable, label: &str| {
            let p = table.get("parker").expect("parker present");
            assert!(p.explicit, "{label}: {p:?}");
            assert_eq!(p.route, codex_route(t1), "{label}: {p:?}");
            assert_eq!(p.updated_at, At::from_unix_millis(1000), "{label}: {p:?}");
            assert_eq!(p.identity_at, None, "{label}: {p:?}");

            let q = table.get("quinn").expect("quinn present");
            assert!(!q.explicit, "{label}: {q:?}");
            assert!(
                matches!(&q.route, VendorRoute::Codex { thread_id, .. } if thread_id == t2),
                "{label}: {q:?}"
            );
            assert_eq!(q.updated_at, At::from_unix_millis(8000), "{label}: {q:?}");
        };

        // 1. Direct `upsert_discovered`.
        let mut direct_upsert = base.clone();
        direct_upsert.upsert_discovered(
            "parker",
            codex_route(t2),
            5000,
            &At::from_unix_millis(9000),
        );
        assert_unchanged(&direct_upsert, "direct upsert_discovered");

        // 2. Direct `discover_routes` on `base`.
        let mut working = base.clone();
        working.discover_agy_routes(home, true, &At::from_unix_millis(9000));
        assert_unchanged(&working, "direct discover_routes");

        // 3. Reconciling `working` into `live` across all merge entry points.
        for merge_mode in ["direct", "dispatch", "daemon"] {
            let mut live = base.clone();
            match merge_mode {
                "direct" => live.merge_newer(working.clone()),
                "dispatch" => live.merge_dispatch_result(&base, working.clone()),
                "daemon" => live.merge_daemon_dispatch_result(&base, working.clone()),
                _ => unreachable!(),
            }
            assert_unchanged(&live, merge_mode);
        }

        // 4. Merging an empty-base scan (`Parker -> T2` passive at 5000) into `base` also agrees.
        let mut fresh_scan = RouteTable::default();
        fresh_scan.discover_routes(Some(home), At::from_unix_millis(9000));
        let mut merged_from_fresh = base.clone();
        merged_from_fresh.merge_newer(fresh_scan);
        assert_unchanged(&merged_from_fresh, "merge_newer(fresh_scan)");
    }

    #[test]
    fn merge_newer_explicit_challenger_beats_passive_incumbent_with_identity_evidence() {
        // (a) Cross-persona on the same session `T1`: passive `Q` at 5000 (`identity_at: Some(5000)`)
        // loses `T1` to explicit `P` at 6000 (`identity_at: None`).
        let mut cross_persona = RouteTable::default();
        cross_persona.upsert("quinn", codex_route("t1"), At::from_unix_millis(5000));
        assert_eq!(
            cross_persona.get("quinn").unwrap().identity_at,
            Some(At::from_unix_millis(5000))
        );
        let mut other_a = RouteTable::default();
        other_a.upsert_explicit("parker", codex_route("t1"), At::from_unix_millis(6000));
        assert_eq!(other_a.get("parker").unwrap().identity_at, None);

        cross_persona.merge_newer(other_a);
        assert!(
            cross_persona.get("quinn").is_none(),
            "passive incumbent must be evicted by newer explicit owner"
        );
        let winner_a = cross_persona.get("parker").expect("parker won t1");
        assert!(winner_a.explicit);
        assert_eq!(winner_a.route, codex_route("t1"));
        assert_eq!(winner_a.updated_at, At::from_unix_millis(6000));
        assert_eq!(winner_a.identity_at, None);

        // (b) Same-persona across different sessions (`T1` -> `T2`, both same-vendor and cross-vendor):
        // passive `P` on `T1` at 5000 (`identity_at: Some(5000)`) moves to explicit `P` on `T2` at 6000.
        for challenger_route in [
            codex_route("t2"),
            agy_route("conv-t2"),
            VendorRoute::Webhook {
                socket_path: PathBuf::from("/tmp/explicit-t2.sock"),
            },
        ] {
            let mut same_persona = RouteTable::default();
            same_persona.upsert("parker", codex_route("t1"), At::from_unix_millis(5000));
            assert_eq!(
                same_persona.get("parker").unwrap().identity_at,
                Some(At::from_unix_millis(5000))
            );
            let mut other_b = RouteTable::default();
            other_b.upsert_explicit(
                "parker",
                challenger_route.clone(),
                At::from_unix_millis(6000),
            );
            assert_eq!(other_b.get("parker").unwrap().identity_at, None);

            same_persona.merge_newer(other_b);
            let winner_b = same_persona.get("parker").expect("parker moved to t2");
            assert!(winner_b.explicit);
            assert_eq!(winner_b.route, challenger_route);
            assert_eq!(winner_b.updated_at, At::from_unix_millis(6000));
            assert_eq!(winner_b.identity_at, None);
        }
    }

    #[test]
    fn canonical_vendor_and_parse_hosted_identity_normalize_and_fail_closed() {
        assert_eq!(agy_route("c1").canonical_vendor(), "antigravity");
        assert_eq!(codex_route("t1").canonical_vendor(), "codex");
        assert_eq!(
            VendorRoute::Claude {
                pid: 1,
                session_id: "s1".into(),
                socket_path: PathBuf::from("/tmp/c.sock"),
                key_path: None,
            }
            .canonical_vendor(),
            "claude"
        );
        assert_eq!(
            VendorRoute::Muse {
                session_id: "m1".into(),
                cwd: None,
                tmux_target: None,
                tmux_pane: None,
            }
            .canonical_vendor(),
            "muse"
        );
        assert_eq!(
            VendorRoute::Grok {
                session_id: "g1".into(),
                cwd: None,
                tmux_target: None,
                tmux_pane: None,
            }
            .canonical_vendor(),
            "grok"
        );
        assert_eq!(
            VendorRoute::HostCli {
                vendor: "AGY".into(),
                session_id: "h1".into(),
                cwd: None,
                tmux_target: None,
                tmux_pane: None,
            }
            .canonical_vendor(),
            "antigravity"
        );
        assert_eq!(
            VendorRoute::Webhook {
                socket_path: PathBuf::from("/tmp/w.sock"),
            }
            .canonical_vendor(),
            "webhook"
        );

        assert_eq!(
            parse_hosted_identity("antigravity:feira"),
            Ok(("antigravity".into(), "feira".into()))
        );
        assert_eq!(
            parse_hosted_identity("agy:Feira"),
            Ok(("antigravity".into(), "feira".into()))
        );
        assert_eq!(
            parse_hosted_identity("codex:fiona"),
            Ok(("codex".into(), "fiona".into()))
        );
        assert_eq!(
            parse_hosted_identity("Feira.antigravity"),
            Ok(("antigravity".into(), "feira".into()))
        );
        assert_eq!(
            parse_hosted_identity("Feira.agy"),
            Ok(("antigravity".into(), "feira".into()))
        );
        assert_eq!(
            parse_hosted_identity("muse.Ada"),
            Ok(("muse".into(), "ada".into()))
        );

        for invalid in [
            "",
            "   ",
            "feira",
            "unknown:feira",
            "feira.unknown",
            "claude:",
            ":feira",
            "claude:bad slug",
            "claude:a:b",
            "Feira.antigravity.extra",
            "claude:feira.agy",
            "muse.muse",
        ] {
            assert!(
                parse_hosted_identity(invalid).is_err(),
                "expected Err for malformed hosted identity `{invalid}`"
            );
        }
    }

    #[test]
    fn explicit_route_is_dead_passive_checks_and_zero_io_codex() {
        let mut child = std::process::Command::new("sh")
            .args(["-c", "exit 0"])
            .spawn()
            .unwrap();
        let dead_pid = child.id();
        let _ = child.wait();

        let tmp = TempDir::new().unwrap();
        let regular_file_sock = tmp.path().join("regular-file.sock");
        fs::write(&regular_file_sock, b"").unwrap();
        let missing_sock = tmp.path().join("missing.sock");
        let live_webhook_sock = tmp.path().join("live-webhook.sock");
        let live_listener = std::os::unix::net::UnixListener::bind(&live_webhook_sock).unwrap();

        let dead_claude = VendorRoute::Claude {
            pid: dead_pid,
            session_id: "s-dead".into(),
            socket_path: regular_file_sock.clone(),
            key_path: None,
        };
        assert!(explicit_route_is_dead(&dead_claude, Some("feira"), false));

        let live_claude = VendorRoute::Claude {
            pid: std::process::id(),
            session_id: "s-live".into(),
            socket_path: missing_sock.clone(),
            key_path: None,
        };
        assert!(!explicit_route_is_dead(&live_claude, Some("feira"), false));

        // PID start-time check: matching start_time is alive (`false`), mismatched start_time
        // (PID reuse) is treated as dead (`true`).
        #[cfg(target_os = "linux")]
        {
            let actual_ticks = proc_start_time_ticks(std::process::id()).expect("self start_time");
            assert!(actual_ticks > 0);
            assert!(!explicit_route_is_dead_with_start_time(
                &live_claude,
                Some(actual_ticks),
                Some("feira"),
                false,
            ));
            assert!(explicit_route_is_dead_with_start_time(
                &live_claude,
                Some(actual_ticks.wrapping_add(1)),
                Some("feira"),
                false,
            ));
        }

        let dead_webhook = VendorRoute::Webhook {
            socket_path: missing_sock,
        };
        assert!(explicit_route_is_dead(&dead_webhook, Some("feira"), false));

        // Regular file at socket_path is not a socket -> dead (`true`).
        let regular_file_webhook = VendorRoute::Webhook {
            socket_path: regular_file_sock,
        };
        assert!(explicit_route_is_dead(
            &regular_file_webhook,
            Some("feira"),
            false
        ));

        // Bound UnixListener at socket_path -> alive (`false`).
        let present_webhook = VendorRoute::Webhook {
            socket_path: live_webhook_sock.clone(),
        };
        assert!(!explicit_route_is_dead(
            &present_webhook,
            Some("feira"),
            false
        ));

        // Dropped UnixListener without unlinking socket_path -> dead (`true`).
        drop(live_listener);
        assert!(live_webhook_sock.symlink_metadata().is_ok());
        #[cfg(target_os = "linux")]
        assert!(
            explicit_route_is_dead(&present_webhook, Some("feira"), false),
            "un-unlinked socket file with no listening socket in /proc/net/unix must be dead"
        );

        let dead_agy = VendorRoute::Agy {
            conversation_id: "conv-dead".into(),
            ls_pid: Some(dead_pid),
            ls_address: None,
            csrf_token: None,
            agentapi_exe: None,
        };
        assert!(explicit_route_is_dead(&dead_agy, Some("feira"), false));

        let hermetic_agy = agy_route("conv-hermetic");
        assert!(!explicit_route_is_dead(&hermetic_agy, Some("feira"), false));

        assert!(!explicit_route_is_dead(
            &codex_route("SESSION_SECRET"),
            Some("held"),
            false
        ));
    }

    #[test]
    fn explicit_route_is_dead_bounds_hung_tmux_probe_and_treats_timeout_as_alive() {
        use std::os::unix::fs::PermissionsExt;
        let _tmux_lock = crate::dispatcher::TMUX_ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let tmp = TempDir::new().unwrap();
        let hung_tmux = tmp.path().join("hung-tmux.sh");
        fs::write(&hung_tmux, "#!/bin/sh\nsleep 5\n").unwrap();
        fs::set_permissions(&hung_tmux, fs::Permissions::from_mode(0o755)).unwrap();

        let prev = std::env::var_os("FL_WIRE_TMUX_BIN");
        unsafe {
            std::env::set_var("FL_WIRE_TMUX_BIN", &hung_tmux);
        }
        let route = VendorRoute::Grok {
            session_id: "grok-hung-probe".into(),
            cwd: None,
            tmux_target: Some("Feira:grok".into()),
            tmux_pane: None,
        };
        let started = Instant::now();
        let is_dead = explicit_route_is_dead(&route, Some("feira"), true);
        let elapsed = started.elapsed();
        unsafe {
            match prev {
                Some(v) => std::env::set_var("FL_WIRE_TMUX_BIN", v),
                None => std::env::remove_var("FL_WIRE_TMUX_BIN"),
            }
        }
        assert!(
            !is_dead,
            "timed-out tmux probe must treat explicit route as alive (not dead)"
        );
        assert!(
            elapsed < Duration::from_millis(600),
            "hung tmux probe took {elapsed:?}, expected < 600ms"
        );
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn discovery_of_a_new_process_cannot_reuse_a_prior_hook() {
        let current = std::process::id();
        let (parent, _) = proc_ppid_and_start_time(current).unwrap();
        let route = |pid| VendorRoute::Claude {
            pid,
            session_id: "019b5a11-bc52-7000-8000-000000000001".into(),
            socket_path: "/tmp/ada.sock".into(),
            key_path: None,
        };
        let mut table = RouteTable::default();
        table.upsert_explicit_with_meta(
            "ada",
            route(parent),
            At::from_unix_millis(1),
            Some("claude:ada".into()),
            Some("019b5a11-bc52-7000-8000-000000000002".into()),
            false,
        );
        let registered = |table: &RouteTable| {
            table
                .get("ada")
                .unwrap()
                .registered_hosted_launch("ada")
                .is_some()
        };
        table.upsert_discovered("ada", route(parent), 2, &At::from_unix_millis(2));
        assert!(registered(&table), "same process can refresh its route");
        table.upsert_discovered("ada", route(current), 3, &At::from_unix_millis(3));
        let entry = table.get("ada").unwrap();
        assert_eq!(entry.route.route_pid(), Some(current));
        assert_eq!(entry.pid_start_time, proc_start_time_ticks(current));
        assert_eq!(entry.updated_at.unix_millis(), 3);
        assert!(!registered(&table));
    }

    #[test]
    fn registered_hosted_launch_stays_with_exact_native_session() {
        let route = |thread: &str| VendorRoute::Codex {
            thread_id: thread.into(),
            cwd: None,
        };
        let first_generation = "019b5a11-bc52-7000-8000-000000000001";
        let next_generation = "019b5a11-bc52-7000-8000-000000000002";
        let mut table = RouteTable::default();
        table
            .register_route_checked(RegisterRouteCheckArgs {
                persona: "ada".into(),
                route: route("native-hosted"),
                at: At::from_unix_millis(1),
                explicit: true,
                replace: true,
                hosted_id: Some("codex:ada".into()),
                hydration_generation: Some(first_generation.into()),
                hosted_session_verified: true,
                unverified_process: false,
                allow_host_probes: false,
                incumbent_dead_override: None,
            })
            .unwrap();
        let registered = Some(("codex:ada", first_generation));
        let raw = serde_json::to_vec(&table).unwrap();
        let mut table: RouteTable = serde_json::from_slice(&raw).unwrap();
        assert_eq!(
            table.get("ada").unwrap().registered_hosted_launch("ada"),
            registered
        );

        table.upsert_discovered("ada", route("native-hosted"), 2, &At::from_unix_millis(2));
        assert_eq!(
            table.get("ada").unwrap().registered_hosted_launch("ada"),
            registered
        );

        let assert_bound = |table: &RouteTable| {
            let entry = table.get("ada").unwrap();
            assert_eq!(
                entry.route.session_identity(),
                Some(("codex", "native-hosted"))
            );
            assert_eq!(entry.registered_hosted_launch("ada"), registered);
        };
        table.upsert_discovered("ada", route("native-external"), 3, &At::from_unix_millis(3));
        assert_bound(&table);

        assert!(
            table
                .register_route_checked(RegisterRouteCheckArgs {
                    persona: "ada".into(),
                    route: route("native-external"),
                    at: At::from_unix_millis(4),
                    explicit: true,
                    replace: true,
                    hosted_id: None,
                    hydration_generation: None,
                    hosted_session_verified: false,
                    unverified_process: false,
                    allow_host_probes: false,
                    incumbent_dead_override: None,
                })
                .is_err()
        );
        assert_bound(&table);

        let empty = RouteTable::default();
        let active_binding = |_: &str| {
            Ok(Some(HostedCodexAssistantBinding {
                session_id: "codex:ada".into(),
                generation: Some(first_generation.into()),
                generation_is_untrimmed: true,
                observed_head_revision: None,
                native_thread: Some("native-hosted".into()),
            }))
        };
        let mut alias = empty.clone();
        alias.upsert_explicit(
            "contender",
            route("native-hosted"),
            At::from_unix_millis(10),
        );
        let before = table.clone();
        table.apply_persisted_delta(&before, &alias, active_binding);
        assert_bound(&table);
        assert!(table.get("contender").is_none());
        table.merge_newer(alias);
        assert_bound(&table);
        assert!(table.get("contender").is_none());

        let mut independently_scanned = empty.clone();
        independently_scanned.upsert_discovered(
            "ada",
            route("native-external"),
            5,
            &At::from_unix_millis(5),
        );
        let mut scan_first = independently_scanned.clone();
        scan_first.merge_newer(table.clone());
        assert_bound(&scan_first);

        table.merge_newer(independently_scanned.clone());
        assert_bound(&table);
        table.apply_persisted_delta(&empty, &independently_scanned, active_binding);
        assert_bound(&table);

        let incumbent = table.clone();
        let mut replacement = table.clone();
        replacement
            .register_route_checked(RegisterRouteCheckArgs {
                persona: "ada".into(),
                route: route("native-replacement"),
                at: At::from_unix_millis(6),
                explicit: true,
                replace: true,
                hosted_id: Some("codex:ada".into()),
                hydration_generation: Some(next_generation.into()),
                hosted_session_verified: true,
                unverified_process: false,
                allow_host_probes: false,
                incumbent_dead_override: None,
            })
            .unwrap();
        table.merge_newer(replacement);
        let assert_replacement = |table: &RouteTable| {
            let entry = table.get("ada").unwrap();
            assert_eq!(
                entry.route.session_identity(),
                Some(("codex", "native-replacement"))
            );
            assert_eq!(
                entry.registered_hosted_launch("ada"),
                Some(("codex:ada", next_generation))
            );
        };
        assert_replacement(&table);

        let mut stale = incumbent;
        stale.entries.get_mut("ada").unwrap().updated_at = At::from_unix_millis(100);
        table.merge_newer(stale.clone());
        let replacement_binding = |_: &str| {
            Ok(Some(HostedCodexAssistantBinding {
                session_id: "codex:ada".into(),
                generation: Some(next_generation.into()),
                generation_is_untrimmed: true,
                observed_head_revision: None,
                native_thread: Some("native-replacement".into()),
            }))
        };
        table.apply_persisted_delta(&empty, &stale, replacement_binding);
        assert_replacement(&table);

        let mut different_same_generation = RouteTable::default();
        different_same_generation.upsert_explicit_with_meta(
            "ada",
            route("native-contender"),
            At::from_unix_millis(101),
            Some("codex:ada".into()),
            Some(next_generation.into()),
            true,
        );
        table.merge_newer(different_same_generation.clone());
        table.apply_persisted_delta(&empty, &different_same_generation, replacement_binding);
        assert_replacement(&table);
    }

    #[test]
    fn registration_guard_preserves_metadata_caps_diagnostics_and_guards_incumbent() {
        let mut table = RouteTable::default();
        let live_agy = VendorRoute::Agy {
            conversation_id: "conv-live".into(),
            ls_pid: Some(std::process::id()),
            ls_address: None,
            csrf_token: Some("SECRET_CSRF".into()),
            agentapi_exe: None,
        };
        table
            .register_route_checked(RegisterRouteCheckArgs {
                persona: "Feira".into(),
                route: live_agy.clone(),
                explicit: true,
                replace: true,
                hosted_id: Some("Feira.agy".into()),
                hydration_generation: Some("gen-1".into()),
                hosted_session_verified: true,
                unverified_process: false,
                allow_host_probes: false,
                incumbent_dead_override: None,
                at: At::from_unix_millis(1000),
            })
            .unwrap();
        let entry = table.get("feira").unwrap();
        assert_eq!(entry.hosted_id.as_deref(), Some("antigravity:feira"));
        assert_eq!(entry.hydration_generation.as_deref(), Some("gen-1"));
        #[cfg(target_os = "linux")]
        assert!(entry.pid_start_time.is_some());

        // Same-vendor explicit refresh without metadata preserves hosted_id + hydration_generation.
        table.upsert_explicit(
            "feira",
            agy_route("conv-refreshed"),
            At::from_unix_millis(1100),
        );
        let refreshed = table.get("feira").unwrap();
        assert_eq!(refreshed.hosted_id.as_deref(), Some("antigravity:feira"));
        assert_eq!(refreshed.hydration_generation.as_deref(), Some("gen-1"));

        // Put back live_agy with live ls_pid so liveness check sees a live incumbent.
        table
            .register_route_checked(RegisterRouteCheckArgs {
                persona: "feira".into(),
                route: live_agy.clone(),
                explicit: true,
                replace: true,
                hosted_id: Some("antigravity:feira".into()),
                hydration_generation: Some("gen-1".into()),
                hosted_session_verified: true,
                unverified_process: false,
                allow_host_probes: false,
                incumbent_dead_override: None,
                at: At::from_unix_millis(1200),
            })
            .unwrap();

        // Cross-vendor unverified challenger without --replace is refused and recorded.
        let refusal = table
            .register_route_checked(RegisterRouteCheckArgs {
                persona: "feira".into(),
                route: VendorRoute::Claude {
                    pid: std::process::id(),
                    session_id: "spike-1".into(),
                    socket_path: PathBuf::from("/tmp/SECRET_SOCK.sock"),
                    key_path: Some(PathBuf::from("/tmp/SECRET_KEY")),
                },
                explicit: true,
                replace: false,
                hosted_id: None,
                hydration_generation: None,
                hosted_session_verified: false,
                unverified_process: false,
                allow_host_probes: false,
                incumbent_dead_override: None,
                at: At::from_unix_millis(1300),
            })
            .unwrap_err();
        assert_eq!(
            refusal.diagnostic.as_ref().map(|d| (d.outcome, d.reason)),
            Some((
                RegistrationDiagnosticOutcome::Refused,
                RegistrationConflictReason::VendorMismatch
            ))
        );
        assert_eq!(table.get("feira").unwrap().route, live_agy);

        // Secret-free serialization and same_routes invariance.
        let baseline = {
            let mut b = RouteTable::default();
            b.upsert_explicit("feira", live_agy.clone(), At::from_unix_millis(1200));
            b
        };
        assert!(table.same_routes(&baseline));

        // Repeated identical refusals deduplicate into 1 entry with incremented `count` and
        // updated `last_seen_at` instead of filling the 64-entry ring.
        table.registration_diagnostics.clear();
        for idx in 0..70_u64 {
            table.push_registration_diagnostic(RouteRegistrationDiagnostic {
                at: At::from_unix_millis(2000 + idx),
                last_seen_at: None,
                count: 1,
                persona: "Feira".into(),
                outcome: RegistrationDiagnosticOutcome::Refused,
                reason: RegistrationConflictReason::ForeignHostedEnv,
                incumbent_adapter: Some(RouteAdapter::Agy),
                challenger_adapter: RouteAdapter::Claude,
                incumbent_hosted_id: Some("antigravity:feira".into()),
                challenger_hosted_id: Some("/tmp/not-a-hosted-id".into()),
                incumbent_generation: Some("gen-1".into()),
                challenger_generation: Some("bad token with spaces".into()),
                replace: false,
                unverified_process: false,
            });
        }
        assert_eq!(
            table.registration_diagnostics.len(),
            1,
            "70 identical refusals must deduplicate into 1 entry"
        );
        let deduped = &table.registration_diagnostics[0];
        assert_eq!(deduped.count, 70);
        assert_eq!(deduped.at, At::from_unix_millis(2000));
        assert_eq!(deduped.last_seen_at, Some(At::from_unix_millis(2069)));

        // 70 distinct diagnostics still enforce the 64-entry FIFO cap.
        table.registration_diagnostics.clear();
        for idx in 0..70_u64 {
            table.push_registration_diagnostic(RouteRegistrationDiagnostic {
                at: At::from_unix_millis(3000 + idx),
                last_seen_at: None,
                count: 1,
                persona: format!("feira-{idx}"),
                outcome: RegistrationDiagnosticOutcome::Refused,
                reason: RegistrationConflictReason::ForeignHostedEnv,
                incumbent_adapter: Some(RouteAdapter::Agy),
                challenger_adapter: RouteAdapter::Claude,
                incumbent_hosted_id: Some("antigravity:feira".into()),
                challenger_hosted_id: Some("/tmp/not-a-hosted-id".into()),
                incumbent_generation: Some("gen-1".into()),
                challenger_generation: Some("bad token with spaces".into()),
                replace: false,
                unverified_process: false,
            });
        }
        assert_eq!(
            table.registration_diagnostics.len(),
            MAX_REGISTRATION_DIAGNOSTICS
        );
        assert_eq!(
            table.registration_diagnostics.first().unwrap().at,
            At::from_unix_millis(3000 + 6)
        );
        let diag_json = serde_json::to_string(&table.registration_diagnostics).unwrap();
        assert!(!diag_json.contains("SECRET_SOCK"));
        assert!(!diag_json.contains("SECRET_KEY"));
        assert!(!diag_json.contains("SECRET_CSRF"));
        assert!(!diag_json.contains("/tmp/not-a-hosted-id"));
        assert!(!diag_json.contains("bad token"));
    }

    #[test]
    fn proc_alive_and_unix_kill0_handle_zero_live_dead_and_overflow_pids() {
        let mut child = std::process::Command::new("sh")
            .args(["-c", "exit 0"])
            .spawn()
            .unwrap();
        let dead_pid = child.id();
        let _ = child.wait();

        assert!(!proc_alive(0));
        assert!(proc_alive(std::process::id()));
        assert!(!proc_alive(dead_pid));

        #[cfg(unix)]
        {
            assert!(!unix_kill0_proc_alive(0));
            assert!(!unix_kill0_proc_alive(u32::MAX));
            assert!(unix_kill0_proc_alive(std::process::id()));
            assert!(!unix_kill0_proc_alive(dead_pid));
        }
    }

    #[test]
    fn default_routes_path_with_and_resolve_routes_path_precedence() {
        use std::ffi::OsStr;
        let tmp = tempfile::tempdir().unwrap();
        let run_user = tmp.path().join("run-user-1000");
        fs::create_dir_all(&run_user).unwrap();
        let home = tmp.path().join("home");

        assert_eq!(
            default_routes_path_with(
                Some(OsStr::new("/xdg/rt")),
                Some(&run_user),
                Some(home.as_os_str()),
            ),
            PathBuf::from("/xdg/rt/fl-wire-routes.json")
        );
        assert_eq!(
            default_routes_path_with(None, Some(&run_user), Some(home.as_os_str())),
            run_user.join("fl-wire-routes.json")
        );
        assert_eq!(
            default_routes_path_with(
                None,
                Some(&tmp.path().join("nonexistent")),
                Some(home.as_os_str()),
            ),
            home.join(".cache/fl/wire-routes.json")
        );
        assert_eq!(
            default_routes_path_with(None, None, None),
            PathBuf::from("/tmp/fl-wire-routes.json")
        );

        let explicit = tmp.path().join("explicit-routes.json");
        let env_routes = tmp.path().join("env-routes.json");
        let db_path = tmp.path().join("dbdir").join("store.fls");
        assert_eq!(
            resolve_routes_path(
                Some(&explicit),
                Some(env_routes.as_os_str()),
                Some(&db_path),
            ),
            explicit
        );
        assert_eq!(
            resolve_routes_path(None, Some(env_routes.as_os_str()), Some(&db_path)),
            env_routes
        );
        assert_eq!(
            resolve_routes_path(
                None,
                Some(OsStr::new("relative/routes.json")),
                Some(&db_path)
            ),
            tmp.path().join("dbdir").join("fl-wire-routes.json")
        );

        #[cfg(unix)]
        {
            let uid = unsafe { libc::geteuid() };
            let other_uid = uid.wrapping_add(1);
            let run_root = tmp.path().join("run/user");
            fs::create_dir_all(&run_root).unwrap();

            // Missing `<root>/<uid>` falls back to HOME/.cache
            assert_eq!(
                default_routes_path_for_root(None, &run_root, Some(home.as_os_str()), uid),
                home.join(".cache/fl/wire-routes.json")
            );

            // Real `<root>/<uid>` owned by `uid` succeeds
            let my_dir = run_root.join(uid.to_string());
            fs::create_dir_all(&my_dir).unwrap();
            assert_eq!(
                default_routes_path_for_root(None, &run_root, Some(home.as_os_str()), uid),
                my_dir.join("fl-wire-routes.json")
            );

            // Wrong owner (`<root>/<other_uid>` owned by `uid` != `other_uid`) is rejected
            let other_dir = run_root.join(other_uid.to_string());
            fs::create_dir_all(&other_dir).unwrap();
            assert_eq!(
                default_routes_path_for_root(None, &run_root, Some(home.as_os_str()), other_uid),
                home.join(".cache/fl/wire-routes.json")
            );

            // Symlinked `<root>/<uid>` is rejected
            fs::remove_dir(&my_dir).unwrap();
            let real_target = tmp.path().join("real-target");
            fs::create_dir_all(&real_target).unwrap();
            std::os::unix::fs::symlink(&real_target, &my_dir).unwrap();
            assert_eq!(
                default_routes_path_for_root(None, &run_root, Some(home.as_os_str()), uid),
                home.join(".cache/fl/wire-routes.json")
            );
        }
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn pid_proven_live_and_route_entry_proven_live_enforce_start_time_and_liveness() {
        let self_pid = std::process::id();
        let self_st = proc_start_time_ticks(self_pid).expect("proc_start_time_ticks on linux");

        // Live PID + matching start_time -> true
        assert!(pid_proven_live(Some(self_pid), Some(self_st)));
        // Bare PID without start_time -> false (never trust bare PID)
        assert!(!pid_proven_live(Some(self_pid), None));
        // Live PID with mismatched start_time (PID reuse) -> false
        assert!(!pid_proven_live(
            Some(self_pid),
            Some(self_st.wrapping_add(1))
        ));
        // Dead PID -> false
        assert!(!pid_proven_live(Some(u32::MAX - 1), Some(self_st)));
        assert!(!pid_proven_live(Some(0), Some(self_st)));
        assert!(!pid_proven_live(None, Some(self_st)));

        let claude_entry = RouteEntry {
            persona: "fiona".to_string(),
            route: VendorRoute::Claude {
                pid: self_pid,
                session_id: "sid-1".to_string(),
                socket_path: PathBuf::from("/tmp/fake.sock"),
                key_path: None,
            },
            updated_at: At::from_unix_millis(1_000),
            identity_at: None,
            explicit: true,
            hosted_id: Some("claude:fiona".to_string()),
            hydration_generation: None,
            registered_hosted_native_id: None,
            external_rebind_from: None,
            pid_start_time: Some(self_st),
        };
        assert!(route_entry_proven_live(&claude_entry, None, None));
        assert!(route_entry_proven_live(
            &claude_entry,
            Some(self_pid),
            Some(self_st)
        ));
        // If record_pid is dead or has wrong start_time, fails even if route_pid is live
        assert!(!route_entry_proven_live(
            &claude_entry,
            Some(self_pid),
            None
        ));
        assert!(!route_entry_proven_live(
            &claude_entry,
            Some(self_pid),
            Some(self_st.wrapping_add(1))
        ));

        let mut bare_claude_entry = claude_entry.clone();
        bare_claude_entry.pid_start_time = None;
        assert!(!route_entry_proven_live(
            &bare_claude_entry,
            Some(self_pid),
            Some(self_st)
        ));

        // Route without route_pid() (e.g. Codex) relies on record_pid + record_pid_start_time
        let codex_entry = RouteEntry {
            persona: "fiona".to_string(),
            route: VendorRoute::Codex {
                thread_id: "tid-1".to_string(),
                cwd: None,
            },
            updated_at: At::from_unix_millis(1_000),
            identity_at: None,
            explicit: true,
            hosted_id: Some("codex:fiona".to_string()),
            hydration_generation: None,
            registered_hosted_native_id: None,
            external_rebind_from: None,
            pid_start_time: None,
        };
        assert!(!route_entry_proven_live(&codex_entry, None, None));
        assert!(!route_entry_proven_live(&codex_entry, Some(self_pid), None));
        assert!(!route_entry_proven_live(
            &codex_entry,
            Some(self_pid),
            Some(self_st.wrapping_add(1))
        ));
        assert!(route_entry_proven_live(
            &codex_entry,
            Some(self_pid),
            Some(self_st)
        ));
    }

    #[test]
    fn vendor_cli_detection_and_nearest_vendor_ancestor_distinguish_sh_from_child_cli() {
        for name in [
            "claude",
            "-claude",
            "/usr/local/bin/claude",
            " \t--/usr/local/bin/claude  ",
            "grok",
            "/home/user/.npm-global/bin/grok",
            "grok-",
            "grok-cli",
            "muse",
            "muse-bin-",
            "muse-bin-20260",
            "/home/user/.local/bin/muse-bin-20260405",
            "codex",
            "agy",
            "antigravity",
        ] {
            assert!(
                is_vendor_cli_binary_name(name),
                "expected {name} to be recognized as vendor CLI"
            );
        }
        for non_vendor in [
            "",
            "/",
            "claude-code",
            "CODEX",
            "/bin/codex.js",
            "agy.123456",
            "antigravity-helper",
            "Grok-cli",
            "grok_cli",
            "muse-bin",
            "muse-other",
            "sh",
            "bash",
            "dash",
            "zsh",
            "fl",
            "sleep",
            "node",
            "cargo",
        ] {
            assert!(
                !is_vendor_cli_binary_name(non_vendor),
                "expected {non_vendor} not to be recognized as vendor CLI"
            );
        }

        assert!(cmdline_tokens_is_vendor_cli(&[" -/opt/agy ", "--version"]));
        assert!(cmdline_tokens_is_vendor_cli(&[
            "node",
            "/home/user/.npm-global/bin/grok",
            "--version"
        ]));
        assert!(cmdline_tokens_is_vendor_cli(&[
            "/usr/bin/env",
            "FOO=1",
            "node",
            "--no-warnings",
            "/usr/local/bin/claude"
        ]));
        assert!(cmdline_tokens_is_vendor_cli(&[
            "env",
            "-u",
            "CLAUDECODE",
            "/usr/local/bin/claude"
        ]));
        assert!(cmdline_tokens_is_vendor_cli(&[
            "bash",
            "/home/user/.local/bin/muse"
        ]));
        assert!(!cmdline_tokens_is_vendor_cli(&[
            "sh",
            "-c",
            "fl wire hook grok"
        ]));
        assert!(!cmdline_tokens_is_vendor_cli(&[
            "bash",
            "-lc",
            "claude --version"
        ]));
        assert!(!cmdline_tokens_is_vendor_cli(&[
            "node",
            "-e",
            "console.log('claude')"
        ]));
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn self_updated_agy_deleted_executable_is_nearest_vendor_ancestor() {
        use std::io::{BufRead, BufReader};
        use std::os::unix::process::CommandExt;
        let temp = tempfile::tempdir().unwrap();
        let updated = temp.path().join("agy.123456");
        std::fs::copy("/bin/sh", &updated).unwrap();
        let mut agent = std::process::Command::new(&updated)
            .arg0("/opt/vendor/bin/agy")
            .args(["-c", "sh -c 'echo HOOK:$$; sleep 60; :' & wait"])
            .stdout(std::process::Stdio::piped())
            .process_group(0)
            .spawn()
            .unwrap();
        let pid = agent.id();
        let hook = BufReader::new(agent.stdout.take().unwrap())
            .lines()
            .next()
            .unwrap()
            .unwrap();
        let hook_pid: u32 = hook.strip_prefix("HOOK:").unwrap().parse().unwrap();
        std::fs::remove_file(&updated).unwrap();
        let exe = std::fs::read_link(format!("/proc/{pid}/exe")).unwrap();
        let comm = std::fs::read_to_string(format!("/proc/{pid}/comm")).unwrap();
        let argv = std::fs::read(format!("/proc/{pid}/cmdline")).unwrap();
        let recognised = proc_is_vendor_cli(pid);
        let nearest = find_nearest_vendor_cli_ancestor_pid(hook_pid);
        unsafe {
            libc::kill(-(pid as i32), libc::SIGKILL);
        }
        let _ = agent.wait();
        assert!(exe.to_string_lossy().ends_with(" (deleted)"));
        assert_eq!(comm.trim(), "agy.123456");
        assert_eq!(
            argv.split(|&b| b == 0).next().unwrap(),
            b"/opt/vendor/bin/agy"
        );
        assert!(recognised);
        assert_eq!(nearest, Some(pid));
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn resolve_vendor_cli_pid_and_find_nearest_vendor_ancestor_traverse_shell_wrappers() {
        use std::io::{BufRead, BufReader};
        use std::os::unix::process::CommandExt;
        use std::process::{Command, Stdio};

        assert_eq!(resolve_vendor_cli_pid(0), None);
        // Synthetic non-zero PID with no vendor children falls back to `Some(root_pid)`.
        assert_eq!(resolve_vendor_cli_pid(424_242), Some(424_242));

        let tmp = tempfile::tempdir().unwrap();
        let vendor_bin = tmp.path().join("grok");
        std::os::unix::fs::symlink("/bin/sh", &vendor_bin).unwrap();

        // Spawn: `sh (pane wrapper) -> sh -c (launcher wrapper) -> grok (vendor CLI) -> sh -c (hook shell)`
        let script = r#"
            sh -c '"$1" -c '\''echo "VENDOR_PID=$$"; sh -c "echo HOOK_SH_PID=\$\$; sleep 60; :" & wait'\''; :' _ "$1" &
            wait
        "#;
        let mut pane_shell = Command::new("sh")
            .args(["-c", script, "_", vendor_bin.to_str().unwrap()])
            .stdout(Stdio::piped())
            .process_group(0)
            .spawn()
            .expect("spawn pane wrapper tree");
        let pane_pid = pane_shell.id();
        let stdout = pane_shell.stdout.take().expect("stdout piped");
        let mut reader = BufReader::new(stdout);
        let mut vendor_pid: Option<u32> = None;
        let mut hook_sh_pid: Option<u32> = None;
        let mut line = String::new();
        while vendor_pid.is_none() || hook_sh_pid.is_none() {
            line.clear();
            let n = reader.read_line(&mut line).expect("read stdout line");
            assert!(n > 0, "unexpected EOF waiting for child PIDs");
            let trimmed = line.trim();
            if let Some(rest) = trimmed.strip_prefix("VENDOR_PID=") {
                vendor_pid = Some(rest.parse().expect("parse VENDOR_PID"));
            } else if let Some(rest) = trimmed.strip_prefix("HOOK_SH_PID=") {
                hook_sh_pid = Some(rest.parse().expect("parse HOOK_SH_PID"));
            }
        }
        let vendor_pid = vendor_pid.unwrap();
        let hook_sh_pid = hook_sh_pid.unwrap();

        assert!(proc_is_shell_wrapper(pane_pid));
        assert!(proc_is_vendor_cli(vendor_pid));
        assert!(!proc_is_shell_wrapper(vendor_pid));
        assert!(proc_is_shell_wrapper(hook_sh_pid));

        // `resolve_vendor_cli_pid` resolves `pane_pid` (depth-2 through `sh -c`) to `vendor_pid`,
        // and returns `Some(vendor_pid)` when given `vendor_pid` directly.
        assert_eq!(resolve_vendor_cli_pid(pane_pid), Some(vendor_pid));
        assert_eq!(resolve_vendor_cli_pid(vendor_pid), Some(vendor_pid));

        // `find_nearest_vendor_cli_ancestor_pid` walks up from `hook_sh_pid` to `vendor_pid`.
        assert_eq!(
            find_nearest_vendor_cli_ancestor_pid(hook_sh_pid),
            Some(vendor_pid)
        );
        assert_eq!(
            find_nearest_vendor_cli_ancestor_pid(vendor_pid),
            Some(vendor_pid)
        );

        unsafe {
            libc::kill(-(pane_pid as i32), libc::SIGKILL);
        }
        let _ = pane_shell.wait();
    }

    #[test]
    fn resolve_persona_traced_resolves_fl_hosted_id_after_transcript_and_after_agent_persona() {
        assert_eq!(
            persona_from_hosted_id("muse:Melisandre"),
            Some("melisandre".to_string())
        );
        assert_eq!(
            persona_from_hosted_id("claude:ferris"),
            Some("ferris".to_string())
        );
        assert_eq!(persona_from_hosted_id("inherited"), None);
        assert_eq!(persona_from_hosted_id(":melisandre"), None);
        assert_eq!(persona_from_hosted_id("muse:"), None);
        assert_eq!(persona_from_hosted_id("muse:a:b"), None);
        assert_eq!(persona_from_hosted_id("unknownvendor:kacey"), None);
        assert_eq!(
            persona_from_hosted_id("agy:Kacey"),
            Some("kacey".to_string()),
            "agy alias must keep resolving via the canonical vendor check"
        );
        assert_eq!(
            persona_from_hosted_id("antigravity:Kacey"),
            Some("kacey".to_string())
        );

        let tmp = TempDir::new().unwrap();
        let cwd = tmp.path();
        let tp = cwd.join("session.jsonl");
        fs::write(
            &tp,
            "{\"type\":\"user\",\"content\":\"fl wire register Katie\"}\n",
        )
        .unwrap();

        // Transcript beats an inherited FL_HOSTED_ID (#498 finding 6).
        let hosted_env =
            |k: &str| (k == "FL_HOSTED_ID").then(|| std::ffi::OsString::from("muse:Melisandre"));
        let r =
            resolve_persona_traced(None, Some(&tp), cwd, None, RouteTable::default, &hosted_env);
        assert_eq!(r, ("katie".to_string(), PersonaSource::Transcript));
        // With no transcript, FL_HOSTED_ID still resolves.
        let r = resolve_persona_traced(None, None, cwd, None, RouteTable::default, &hosted_env);
        assert_eq!(r, ("melisandre".to_string(), PersonaSource::Env));

        let both_env = |k: &str| match k {
            "AGENT_PERSONA" => Some(std::ffi::OsString::from("Wesley")),
            "FL_HOSTED_ID" => Some(std::ffi::OsString::from("muse:Melisandre")),
            _ => None,
        };
        let r = resolve_persona_traced(None, Some(&tp), cwd, None, RouteTable::default, &both_env);
        assert_eq!(r, ("wesley".to_string(), PersonaSource::Env));

        let r = resolve_persona_traced(
            Some("Wendy"),
            Some(&tp),
            cwd,
            None,
            RouteTable::default,
            &both_env,
        );
        assert_eq!(r, ("wendy".to_string(), PersonaSource::Explicit));
    }

    #[test]
    fn muse_tail_identity_uses_the_decoded_event_kind_without_requiring_a_payload() {
        let tmp = TempDir::new().unwrap();
        let mut lines = vec![r#"{"payload_type":"runtime.session"}"#; 2];
        lines.extend([
            r#"{"payload_type":"\u0072untime.user_intent.accepted","persona":"Melisandre"}"#,
            r#"{"payload_type":"runtime.tool.completed","persona":"Wrong"}"#,
        ]);
        let session = write_muse_transcript(tmp.path(), &lines.join("\n"));
        assert_eq!(scan_transcript_for_persona(&session, 2), None);
        assert_eq!(
            scan_muse_transcript_for_persona(&session, 2).as_deref(),
            Some("melisandre")
        );
    }

    #[test]
    fn muse_transcript_over_50_lines_resolves_persona_from_bounded_tail_and_head() {
        let tmp = TempDir::new().unwrap();
        let dir = muse_sessions_dir(tmp.path())
            .join("2026/10/27")
            .join(MUSE_SESSION_A);
        let mut lines: Vec<String> = (0..65)
            .map(|i| {
                serde_json::json!({
                    "schema_version": 1,
                    "recorded_at": 1_793_104_000_000_000_i64 + i,
                    "payload_type": "runtime.session",
                    "payload": {
                        "kind": "run",
                        "event": { "kind": "step_completed", "step": i }
                    }
                })
                .to_string()
            })
            .collect();
        lines.push(muse_transcript_rows(&muse_hydration_prompt("Melisandre")));
        for i in 0..15 {
            lines.push(
                serde_json::json!({
                    "schema_version": 1,
                    "recorded_at": 1_793_105_000_000_000_i64 + i,
                    "payload_type": "runtime.session",
                    "payload": {
                        "kind": "run",
                        "event": { "kind": "tool_completed", "seq": i }
                    }
                })
                .to_string(),
            );
        }
        let session_path = write_muse_transcript(&dir, &lines.join("\n"));

        assert_eq!(
            scan_muse_transcript_for_persona(&session_path, 50).as_deref(),
            Some("melisandre")
        );
        // Generic scan is head-only; only the Muse scan reads tail hydration rows.
        assert_eq!(scan_transcript_for_persona(&session_path, 50), None);
        let none_env = |_: &str| None;
        assert_eq!(
            resolve_persona_traced(
                None,
                Some(&session_path),
                tmp.path(),
                None,
                RouteTable::default,
                &none_env,
            ),
            ("melisandre".to_string(), PersonaSource::Transcript)
        );

        let mut table = RouteTable::default();
        table.discover_routes(Some(tmp.path()), At::from_unix_millis(5));
        let route =
            muse_route_of(&table, "melisandre").expect("long muse transcript resolves melisandre");
        let (session_id, _, _) = muse_parts(&route);
        assert_eq!(session_id, MUSE_SESSION_A);

        // Early hydration prompt in head + 250 lines of activity still resolves from head.
        let mut head_lines = vec![muse_transcript_rows(&muse_hydration_prompt("Kacey"))];
        for i in 0..250 {
            head_lines.push(
                serde_json::json!({
                    "schema_version": 1,
                    "recorded_at": 1_793_106_000_000_000_i64 + i,
                    "payload_type": "runtime.session",
                    "payload": {
                        "kind": "run",
                        "event": { "kind": "tool_completed", "seq": i }
                    }
                })
                .to_string(),
            );
        }
        let head_session = write_muse_transcript(
            &muse_sessions_dir(tmp.path())
                .join("2026/10/27")
                .join(MUSE_SESSION_B),
            &head_lines.join("\n"),
        );
        assert_eq!(
            scan_transcript_for_persona(&head_session, 50).as_deref(),
            Some("kacey")
        );
    }

    #[cfg(unix)]
    #[test]
    fn muse_session_resolution_keeps_transcript_precedence_and_fallback_order() {
        use std::ffi::OsStr;
        use std::os::unix::ffi::OsStrExt;
        use std::os::unix::fs::symlink;

        let tmp = TempDir::new().unwrap();
        let home = tmp.path();
        let root = muse_sessions_dir(home);
        let immediate = root.join("target");
        let newest = root.join("z/target");
        let older = root.join("a/target");
        for path in [&immediate, &newest, &older] {
            fs::create_dir_all(path).unwrap();
        }
        assert_eq!(
            resolve_muse_session_from_fs(home, "  target "),
            Some(immediate.clone())
        );

        let regular_transcript = write_muse_transcript(&older, "{}");
        assert_eq!(
            resolve_muse_session_from_fs(home, "target"),
            Some(regular_transcript.clone())
        );
        fs::remove_file(regular_transcript).unwrap();

        let outside = tmp.path().join("outside.jsonl");
        fs::write(&outside, "{}").unwrap();
        let linked_transcript = immediate.join("session.jsonl");
        symlink(outside, &linked_transcript).unwrap();
        assert_eq!(
            resolve_muse_session_from_fs(home, "target"),
            Some(linked_transcript.clone())
        );
        fs::remove_file(linked_transcript).unwrap();
        fs::remove_dir(immediate).unwrap();
        assert_eq!(resolve_muse_session_from_fs(home, "target"), Some(newest));

        let raw_dir = root.join(OsStr::from_bytes(b"raw-\xff"));
        fs::create_dir(&raw_dir).unwrap();
        assert_eq!(
            resolve_muse_session_from_fs(home, "raw-\u{fffd}"),
            Some(raw_dir)
        );
    }

    #[test]
    fn resolve_muse_session_from_fs_matches_session_dir_and_transcript_only() {
        let tmp = TempDir::new().unwrap();
        let home = tmp.path();
        let muse_sid = "20261110_140000_00000000-0000-0000-0000-000000000471";
        let claude_sid = "11111111-2222-3333-4444-555555555555";
        let session_dir = home
            .join(".local/share/muse/sessions/2026/11/10")
            .join(muse_sid);
        fs::create_dir_all(&session_dir).unwrap();

        // Directory exists before `session.jsonl` is flushed -> returns the directory path.
        assert_eq!(
            resolve_muse_session_from_fs(home, muse_sid),
            Some(session_dir.clone())
        );

        // Once `session.jsonl` exists -> returns the transcript file path.
        let transcript = session_dir.join("session.jsonl");
        fs::write(&transcript, "{\"type\":\"session.started\"}\n").unwrap();
        assert_eq!(
            resolve_muse_session_from_fs(home, muse_sid),
            Some(transcript)
        );

        // Unrelated Claude session_id returns None.
        assert_eq!(resolve_muse_session_from_fs(home, claude_sid), None);
        assert_eq!(resolve_muse_session_from_fs(home, ""), None);
        assert_eq!(resolve_muse_session_from_fs(home, "../escape"), None);
    }

    #[test]
    fn muse_explicit_transcript_lookup_preserves_candidate_order_and_path_admission() {
        let tmp = TempDir::new().unwrap();
        let home = tmp.path();
        let root = muse_sessions_dir(home);
        fs::create_dir_all(&root).unwrap();
        let row_match = root.join("z-row.jsonl");
        let stem_match = root.join("target.jsonl");
        fs::write(&row_match, r#"{"sessionId":"target"}"#).unwrap();
        fs::write(&stem_match, "{}").unwrap();

        assert_eq!(
            find_muse_transcript_path(home, Some("  target  "), None),
            Some(row_match.clone())
        );
        assert_eq!(
            resolve_muse_session_from_fs(home, "  target  "),
            Some(row_match.clone())
        );

        for id in [".hidden", "relative/id", r"relative\id"] {
            fs::write(&row_match, serde_json::json!({"sessionId": id}).to_string()).unwrap();
            assert_eq!(
                find_muse_transcript_path(home, Some(id), None),
                Some(row_match.clone())
            );
            assert_eq!(resolve_muse_session_from_fs(home, id), None);
        }
    }
}

#[cfg(all(test, target_os = "linux"))]
mod endpoint_ownership_tests {
    use std::{
        io::{BufRead, BufReader},
        net::TcpListener,
        os::fd::AsRawFd,
        process::{Command, Stdio},
    };

    use agy_control::{live_owner, presence_lock_path};
    use ferrohost_antigravity_route_evidence::{
        CONVERSATION_ID_ENV, CSRF_TOKEN_ENV, LS_ADDRESS_ENV,
    };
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
        let endpoint = admit_agy_writable_endpoint(
            conversation_id,
            Some(&address.to_string()),
            Some("fixture-token"),
            "reset",
            Some(home.path()),
        )
        .expect("real Linux listener and lock proof");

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
        let recover = || {
            agy_control::recover_endpoint(home.path(), "own-conversation", |pid, owner, start| {
                pid_is_nearest_vendor_ancestor(pid, owner, Some(start))
            })
        };
        let mut other = child_with_evidence("another-conversation");
        let foreign = recover();
        drop(other.stdin.take());
        assert!(other.wait().unwrap().success());
        assert!(foreign.is_none());

        let mut own_child = child_with_evidence("own-conversation");
        let exact = recover();
        drop(own_child.stdin.take());
        assert!(own_child.wait().unwrap().success());
        assert_eq!(
            exact,
            Some((std::process::id(), address, "fixture-token".into(), None))
        );
    }
}
