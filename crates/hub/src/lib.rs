//! `fl-hub`: FerroLoop Hub HTTP/1.1 & WebSocket daemon, two-tier authentication
//! (`HubAuthority::Owner` vs. `HubAuthority::Peer`), host session/worktree/architecture
//! discovery, static `FerroDeck` serving, and `/api/v1/*` REST API (spec §2–§4).

mod agents;
pub mod api;
mod artifact_dirs;
mod artifacts;
mod attachment_policy;
mod attachments;
pub mod auth;
mod balance_api;
mod boot_reconcile;
pub mod cloud_adapters;
pub mod commands;
mod context_window;
mod direct_quota;
mod director_api;
mod director_pr_target_api;
pub mod discovery;
mod doctor_api;
mod doctor_vendors;
mod effort_check;
pub mod github_pr;
mod hydration;
pub mod lifecycle;
mod mcp_api;
pub mod nodes;
mod operators;
#[cfg(target_os = "linux")]
mod owner_git_registry;
mod owner_git_registry_api;
#[cfg(target_os = "linux")]
mod owner_git_registry_checkpoint;
#[cfg(target_os = "linux")]
mod owner_git_registry_config;
mod permissions_api;
mod pr_feedback;
mod project_config_edit;
mod project_config_lock;
pub mod project_delete;
mod project_hierarchy;
pub mod project_init;
pub mod project_list;
mod projects_api;
mod prompt_completion;
mod records;
pub mod restore_source;
pub mod runtime_matrix;
pub mod runtime_update;
pub mod session_actions;
mod settings;
pub mod terminal;
pub mod usage;
mod usage_api;
#[cfg(test)]
mod usage_api_tests;
mod vault_consumers_api;
mod vendors_api;
mod version_api;
mod warrants;
mod watch_api;
mod workspace_journal;
pub mod ws;
mod ws_accept;

use api::prompt_delivery;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::ops::Deref;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use ferrohost_antigravity_route_evidence as antigravity_route;
use ferrohost_claude_route_evidence as claude_route;
use ferrohost_codex_route_evidence as codex_route;
use ferrohost_muse_route_evidence as muse_route;
use fl_core::pr_policy::{DEFAULT_OWNER_LOGIN, ReviewerApps};
use fl_core::store::StoreError;
use fl_exec::stamp;
use fl_store::AnyStore;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::sync::broadcast;

pub use api::{
    HttpRequest, HttpResponse, HubDispatchDiagnostics, HubFenceDiagnostic,
    HubRecipientPendingSummary, HubRouteDispatchObservation, HubRouteRegistrationDiagnostic,
    HubWireStatusResponse, WireDaemonState, drain_ready_session_queues, handle_http_request,
    parse_http_request, percent_decode,
};
pub use auth::{
    AuthManager, DEFAULT_PAIRING_TTL_SECS, DEFAULT_SESSION_TTL_SECS, HubAuthority, PairingInfo,
    SESSION_COOKIE_NAME, constant_time_eq, extract_bearer_token, extract_session_cookie,
    format_logout_set_cookie, format_session_set_cookie, generate_hex_token,
    mint_pairing_code_in_store, pairing_state_slug, resolve_owner_token, resolve_peer_token,
    session_state_slug, sha256_hex, try_generate_hex_token,
};
pub use discovery::{
    ContextWindowSource, DiscoveredHostedLaunch, DiscoveredSessionSummary, QuotaWindowUsage,
    SessionContextUsage, SessionQuotaUsage, TranscriptToolCall, TranscriptTurn, WorkspaceArchScan,
    WorktreeDiff, WorktreeFileStatus, WorktreeSummary, discover_sessions,
    discover_sessions_with_home, is_transcript_busy, list_git_worktrees, parse_jsonl_transcript,
    read_session_context_usage_with_home, read_session_quota_usage_with_home,
    read_session_transcript, read_session_transcript_with_home, read_worktree_diff,
    scan_cargo_architecture_conformance, scan_workspace_for_arch,
};
pub use doctor_vendors::with_vendor_doctor_checks;
pub use nodes::{
    DispatchTask, FederatedTask, TaskFail, TaskResult, dispatch_task, list_node_tasks,
    record_task_result,
};
pub use nodes::{
    EnrollFail, EnrollTokenInfo, EnrollWorker, EnrolledWorker, EnsureHubArgs, HeartbeatFail,
    HeartbeatUpdate, NodeRecord, NodeView, RevokeFail, canonical_node_id, detect_capabilities,
    enroll_worker, ensure_hub_node, find_hub_node, list_visible_nodes, local_hostname,
    mint_enroll_token, node_id_from_hostname, node_status, node_token_matches, revoke_node,
    touch_node,
};
pub use terminal::{TerminalManager, TerminalSession};
pub use vault_consumers_api::{GithubAppKeys, VaultConsumerConfig};
pub use vendors_api::set_global_catalog_adapters;
pub use workspace_journal::{CodexJournalAction, CodexJournalStatus, codex_journal};
pub use ws::{ConnectionLimits, HubServer, HubWsClient, compute_accept_key, try_parse_ws_frame};

/// Default listen address for `fl hub serve` (`127.0.0.1:8420`, spec §2.1).
pub const DEFAULT_HUB_LISTEN: &str = "127.0.0.1:8420";

/// Saved file/image attachment metadata associated with an operator prompt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SavedPromptAttachment {
    pub name: String,
    pub media_type: String,
    pub path: String,
    pub url: String,
}

/// The gate that caused an ordinary prompt to queue at admission time.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PromptAdmissionWaitReason {
    AwaitingConfirmedIdle,
}

/// A queued operator chat prompt waiting for a busy session to become idle (or for "Send Now").
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QueuedOperatorPrompt {
    pub id: String,
    #[serde(skip)]
    admission_seq: u64,
    /// Restart-only negative evidence. These aliases never authorize delivery.
    #[serde(skip)]
    recovery_aliases: BTreeSet<String>,
    pub session_id: String,
    /// Captured at admission; persona rediscovery must never retarget an explicit Codex send.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub intended_codex_thread_id: Option<String>,
    #[serde(skip)]
    pub(crate) codex_registration: Option<Arc<fl_wire::identity::RouteEntry>>,
    #[serde(skip)]
    pub(crate) antigravity_target: Option<PromptQueueTarget>,
    /// Persisted intent only; it never authorizes delivery after deserialization.
    #[serde(default)]
    pub(crate) claude_terminal: bool,
    #[serde(skip)]
    pub(crate) claude_binding: Option<fl_wire::vendor_adapter::ClaudeRegistrationBinding>,
    /// The exact Host epoch that returned a proven zero-key hold.
    #[serde(skip)]
    pub(crate) claude_stream: Option<fl_host_proto::StreamId>,
    /// A lifecycle replacement raced with a dispatch whose outcome was still unknown.
    #[serde(skip)]
    claude_invalidated: bool,
    /// Process-local admission evidence; a deserialized item must not manufacture it.
    #[serde(skip)]
    pub(crate) admitted_current: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) intended_vendor: Option<String>,
    /// `true` only when this prompt was admitted against a live empty-id Grok, Muse, or
    /// HostCli route whose discovery ID is `{vendor}-{persona}`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub(crate) empty_id_placeholder: bool,
    /// `true` when this prompt was admitted against a concrete native session ID (even if
    /// the native ID happens to equal the persona or `{vendor}-{persona}`).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub(crate) pinned_native_session: bool,
    /// Concrete native session ID pinned after an empty-id placeholder first observed
    /// a live concrete route. Kept separate from `session_id` (the physical queue key)
    /// so queue lookups remain stable across drains and restarts.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) pinned_native_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub persona: Option<String>,
    pub prompt: String,
    pub effective_body: String,
    pub by: String,
    #[serde(default)]
    pub attachments: Vec<SavedPromptAttachment>,
    pub created_at: String,
    /// An admission observation, independent of later delivery state and native activity.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub admission_wait_reason: Option<PromptAdmissionWaitReason>,
    #[serde(default)]
    pub delivery_state: QueuedDeliveryState,
    #[serde(skip)]
    unconfirmed_since: Option<Instant>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delivery_error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hold_reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refusal_reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failure_stage: Option<QueuedPromptFailureStage>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub codex_thread_unavailable: Option<fl_wire::CodexThreadUnavailable>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub retained_as_draft: bool,
    #[serde(default)]
    pub retries_exhausted: bool,
}

pub(crate) struct CodexQueueView {
    pub(crate) queue: Vec<QueuedOperatorPrompt>,
    pub(crate) is_busy: bool,
    pub(crate) in_flight_unconfirmed: bool,
}

/// Sending and unconfirmed items stay visible and cannot be drained automatically.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QueuedDeliveryState {
    #[default]
    Pending,
    Sending,
    Unconfirmed,
    /// A known nonmutating refusal; held until the owner removes it.
    Refused,
}

/// The delivery phase of a known queue launch failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum QueuedPromptFailureStage {
    QueueSpawn,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum FlightOrigin {
    /// Dispatched for a concrete native session (never a placeholder).
    Concrete { owner_persona: Option<String> },
    /// Dispatched for an empty-ID placeholder before a concrete native session existed.
    Placeholder {
        owner_persona: Option<String>,
        first_native: Option<String>,
    },
    /// Legacy / direct unit-test helper call where dispatch origin was not supplied.
    Unspecified { first_native: Option<String> },
}

impl FlightOrigin {
    pub(crate) fn concrete(owner_persona: Option<String>) -> Self {
        Self::Concrete {
            owner_persona: owner_persona
                .map(|p| p.trim().to_owned())
                .filter(|p| !p.is_empty()),
        }
    }

    pub(crate) fn placeholder(owner_persona: Option<String>) -> Self {
        Self::Placeholder {
            owner_persona: owner_persona
                .map(|p| p.trim().to_owned())
                .filter(|p| !p.is_empty()),
            first_native: None,
        }
    }

    pub(crate) fn unspecified() -> Self {
        Self::Unspecified { first_native: None }
    }

    pub(crate) fn owner_persona(&self) -> Option<&str> {
        match self {
            Self::Concrete { owner_persona } | Self::Placeholder { owner_persona, .. } => {
                owner_persona.as_deref()
            }
            Self::Unspecified { .. } => None,
        }
    }

    pub(crate) fn is_concrete(&self) -> bool {
        matches!(self, Self::Concrete { .. })
    }

    #[cfg(test)]
    pub(crate) fn is_placeholder(&self) -> bool {
        matches!(self, Self::Placeholder { .. })
    }

    pub(crate) fn placeholder_first_native(&self) -> Option<&str> {
        match self {
            Self::Placeholder { first_native, .. } | Self::Unspecified { first_native } => {
                first_native.as_deref()
            }
            Self::Concrete { .. } => None,
        }
    }

    pub(crate) fn matches_placeholder_owner(&self, persona: &str) -> bool {
        match self {
            Self::Placeholder { owner_persona, .. } => owner_persona
                .as_deref()
                .is_none_or(|p| p.eq_ignore_ascii_case(persona)),
            Self::Unspecified { .. } => true,
            Self::Concrete { .. } => false,
        }
    }

    pub(crate) fn pin_first_native(&mut self, native_id: &str) -> bool {
        let native_id = native_id.trim();
        if native_id.is_empty() {
            return false;
        }
        match self {
            Self::Placeholder { first_native, .. } | Self::Unspecified { first_native } => {
                if first_native.is_none() {
                    *first_native = Some(native_id.to_owned());
                    true
                } else {
                    false
                }
            }
            Self::Concrete { .. } => false,
        }
    }

    fn unpin_first_native(&mut self) {
        match self {
            Self::Placeholder { first_native, .. } | Self::Unspecified { first_native } => {
                *first_native = None;
            }
            Self::Concrete { .. } => {}
        }
    }

    pub(crate) fn merge_overlapping(&self, incoming: &Self) -> Self {
        match (self, incoming) {
            (
                Self::Concrete {
                    owner_persona: existing,
                },
                Self::Concrete { owner_persona: inc },
            ) => Self::Concrete {
                owner_persona: existing.clone().or_else(|| inc.clone()),
            },
            (
                Self::Concrete {
                    owner_persona: existing,
                },
                _,
            ) => Self::Concrete {
                owner_persona: existing
                    .clone()
                    .or_else(|| incoming.owner_persona().map(str::to_owned)),
            },
            (_, Self::Concrete { owner_persona: inc }) => Self::Concrete {
                owner_persona: inc
                    .clone()
                    .or_else(|| self.owner_persona().map(str::to_owned)),
            },
            (
                Self::Placeholder {
                    owner_persona: eo,
                    first_native: ef,
                },
                Self::Placeholder {
                    owner_persona: io,
                    first_native: ifn,
                },
            ) => Self::Placeholder {
                owner_persona: eo.clone().or_else(|| io.clone()),
                first_native: ef.clone().or_else(|| ifn.clone()),
            },
            (
                Self::Placeholder {
                    owner_persona: eo,
                    first_native: ef,
                },
                Self::Unspecified { first_native: ifn },
            ) => Self::Placeholder {
                owner_persona: eo.clone(),
                first_native: ef.clone().or_else(|| ifn.clone()),
            },
            (
                Self::Unspecified { first_native: ef },
                Self::Placeholder {
                    owner_persona: io,
                    first_native: ifn,
                },
            ) => Self::Placeholder {
                owner_persona: io.clone(),
                first_native: ef.clone().or_else(|| ifn.clone()),
            },
            (Self::Unspecified { first_native: ef }, Self::Unspecified { first_native: ifn }) => {
                Self::Unspecified {
                    first_native: ef.clone().or_else(|| ifn.clone()),
                }
            }
        }
    }
}

#[derive(Debug, Clone)]
struct InFlightPrompt {
    baseline_turn_count: Option<usize>,
    baseline_busy: bool,
    codex_completion: Option<Arc<prompt_completion::Completion>>,
    require_observed_completion: bool,
    dispatch: ObservedPromptDispatch,
    /// Later acknowledged work makes transcript count changes ambiguous for an unknown write.
    unknown_overridden: bool,
    /// Queue aliases associated with this specific unwound dispatch, if any.
    unwind_queue_keys: Option<(String, String)>,
    /// Explicit dispatch provenance (concrete vs empty-ID placeholder vs legacy helper),
    /// owning persona, and first concrete native session ID pinned for placeholder flights.
    origin: FlightOrigin,
    dispatched_at_ms: i64,
    /// Transcript samples started before this evidence existed cannot reconcile it.
    evidence_updated_at: Instant,
    /// Doctor evidence carried by the fence. Queued sends have their own rows.
    direct_unconfirmed: Option<DirectUnconfirmedObservation>,
}

impl InFlightPrompt {
    // An unavailable transcript can hold even a confirmed dispatch.
    fn has_dispatch_uncertainty(&self) -> bool {
        self.dispatch == ObservedPromptDispatch::ClaudeUnconfirmed
            || self.direct_unconfirmed.is_some()
            || self.unwind_queue_keys.is_some()
    }

    fn record_overlapping_dispatch(
        &mut self,
        dispatch: ObservedPromptDispatch,
        unconfirmed_origin: Option<UnconfirmedOrigin>,
    ) {
        // Neither transcript growth nor removal of one queue row can account for both dispatches.
        self.require_observed_completion = true;
        if dispatch == ObservedPromptDispatch::ClaudeUnconfirmed
            && matches!(
                self.dispatch,
                ObservedPromptDispatch::Generic | ObservedPromptDispatch::ClaudeAccepted
            )
        {
            self.dispatch = dispatch;
        }
        self.unknown_overridden = true;
        self.unwind_queue_keys = None;
        self.evidence_updated_at = Instant::now();
        if unconfirmed_origin == Some(UnconfirmedOrigin::Direct) {
            self.direct_unconfirmed
                .get_or_insert_with(DirectUnconfirmedObservation::new);
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct DirectUnconfirmedObservation {
    id: uuid::Uuid,
    started_at: Instant,
}

impl DirectUnconfirmedObservation {
    fn new() -> Self {
        Self {
            id: uuid::Uuid::now_v7(),
            started_at: Instant::now(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum UnconfirmedOrigin {
    Direct,
    Queued,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ObservedPromptDispatch {
    Generic,
    ClaudeAccepted,
    ClaudeUnconfirmed,
    CodexAccepted,
    CodexUnconfirmed,
}

/// Dispatch ownership only: this does not restore a route or establish discovery identity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PromptQueueTarget {
    pub(crate) session_id: String,
    pub(crate) persona: Option<String>,
    adapter: String,
    aliases: std::collections::BTreeSet<String>,
    pub(crate) registration: Option<Arc<fl_wire::identity::RouteEntry>>,
}

impl PromptQueueTarget {
    pub(crate) fn adapter(&self) -> &str {
        &self.adapter
    }

    pub(crate) fn observed(session: &DiscoveredSessionSummary, raw: &str) -> Option<Self> {
        // Only passive Antigravity invalidation needs this retained ownership binding.
        if session.adapter != "antigravity" {
            return None;
        }
        let mut aliases = std::collections::BTreeSet::from([raw.to_owned()]);
        aliases.extend(session.persona.iter().cloned());
        Some(Self {
            session_id: session.id.clone(),
            persona: session.persona.clone(),
            adapter: session.adapter.clone(),
            aliases,
            registration: None,
        })
    }

    pub(crate) fn with_registration(mut self, routes: &fl_wire::identity::RouteTable) -> Self {
        self.registration = self
            .persona
            .as_deref()
            .and_then(|persona| routes.get(persona))
            .filter(|entry| self.accepts(&entry.route))
            .cloned()
            .map(Arc::new);
        self
    }

    pub(crate) fn accepts(&self, route: &fl_wire::identity::VendorRoute) -> bool {
        use fl_wire::identity::VendorRoute;
        let adapter = match route {
            VendorRoute::Agy { .. } => "antigravity",
            VendorRoute::Claude { .. } => "claude",
            VendorRoute::Codex { .. } => "codex",
            VendorRoute::Muse { .. } => "muse",
            VendorRoute::Grok { .. } => "grok",
            _ => return false,
        };
        adapter == self.adapter && route.matches_session_id(&self.session_id)
    }
}

/// Bounded re-probe budget for a prompt held by an occupied composer: first probe is
/// immediate, then 10s doubling to 120s (10, 20, 40, 80, 120, ...). A known busy
/// session keeps probing; an obstructed or unlocated composer, or a Claude inline
/// suggestion that refused a pre-paste flush, gets 16 probes.
pub(crate) const COMPOSER_HELD_MAX_PROBES: u32 = 16;
pub(crate) const COMPOSER_HELD_INITIAL_BACKOFF_MS: i64 = 10_000;
pub(crate) const COMPOSER_HELD_MAX_BACKOFF_MS: i64 = 120_000;

fn is_composer_occupied_error(error: &str) -> bool {
    // Only the zero-keys wire error may auto-retry; every other Failed stays Unconfirmed.
    fl_wire::is_composer_occupied_zero_keys_error(error)
}

/// Hold reason stored on a queue item for a zero-keys wire hold (#545-3): exactly
/// `composer_occupied`, `composer_unlocated`, `composer_suggestion`, or `session_busy`.
/// A generic zero-keys hold (including the legacy generic text) is an occupied composer.
pub(crate) fn composer_hold_reason(error: &str) -> &'static str {
    if error.contains("composer_unlocated") {
        "composer_unlocated"
    } else if error.contains("composer_suggestion") {
        "composer_suggestion"
    } else if error.contains("session_busy") {
        "session_busy"
    } else {
        "composer_occupied"
    }
}

const MAX_SESSION_QUEUED_PROMPTS: usize = 16;
const MAX_HUB_QUEUED_PROMPTS: usize = 128;
const MAX_QUEUED_PROMPT_BYTES: usize = 256 * 1024;
const REFUSED_PROMPT_RETENTION: Duration = Duration::from_secs(24 * 60 * 60);
pub(crate) struct QueuedPromptTooLarge;
pub(crate) const PARKED_PROMPT_REPLACED: &str =
    "The original conversation changed. Review the retained draft before resubmitting.";

#[derive(Debug)]
struct DirectParkReservation {
    persona: String,
    admission_seq: u64,
    invalidated: bool,
}

enum QueuedPromptCompletion {
    Delivered,
    NotConnected(String),
    Held(String),
    DeferredBusy {
        error: String,
        hold_reason: &'static str,
    },
    Unconfirmed(String),
}

const TRANSIENT_BUSY_AUTO_RETRY_BACKOFFS: &[Duration] = &[
    Duration::from_millis(250),
    Duration::from_millis(500),
    Duration::from_millis(1_000),
    Duration::from_millis(2_000),
];

/// Visible hold fields captured before a queued prompt transitions to `Sending`,
/// so an unchanged transient busy hold can be recognized when settling.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PreClaimHoldState {
    pub(crate) was_pending: bool,
    pub(crate) hold_reason: Option<String>,
    pub(crate) delivery_error: Option<String>,
    pub(crate) refusal_reason: Option<String>,
    pub(crate) failure_stage: Option<QueuedPromptFailureStage>,
    pub(crate) retries_exhausted: bool,
}

impl PreClaimHoldState {
    pub(crate) fn from_item(item: &QueuedOperatorPrompt) -> Self {
        Self {
            was_pending: item.delivery_state == QueuedDeliveryState::Pending,
            hold_reason: item.hold_reason.clone(),
            delivery_error: item.delivery_error.clone(),
            refusal_reason: item.refusal_reason.clone(),
            failure_stage: item.failure_stage,
            retries_exhausted: item.retries_exhausted,
        }
    }

    fn matches_settled(&self, item: &QueuedOperatorPrompt) -> bool {
        self.was_pending
            && item.delivery_state == QueuedDeliveryState::Pending
            && self.hold_reason == item.hold_reason
            && self.delivery_error == item.delivery_error
            && self.refusal_reason == item.refusal_reason
            && self.failure_stage == item.failure_stage
            && self.retries_exhausted == item.retries_exhausted
    }
}

fn canonical_adapter_scope(adapter: Option<&str>) -> Option<String> {
    adapter
        .map(fl_wire::identity::canonical_vendor_id)
        .filter(|vendor| !vendor.is_empty())
        .map(str::to_ascii_lowercase)
}

fn adapter_scope_matches(stored: Option<&str>, expected: Option<&str>) -> bool {
    match (stored, expected) {
        (Some(actual), Some(expected)) => actual.eq_ignore_ascii_case(expected),
        _ => true,
    }
}

/// Completion/clearing matching is stricter than read/busy matching: a flight recorded
/// for a specific adapter (`Some(actual)`) can ONLY be completed or baseline-updated by
/// an observation explicitly attributed to that same adapter — never by an unscoped
/// observation (`None`, e.g. when the route disappeared) or by a different adapter.
fn adapter_scope_can_complete(
    stored: Option<&str>,
    expected: Option<&str>,
    allow_clear_unscoped: bool,
) -> bool {
    match (stored, expected) {
        (Some(actual), Some(expected)) => actual.eq_ignore_ascii_case(expected),
        (Some(_), None) => false,
        (None, _) => allow_clear_unscoped,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) enum FlightLane {
    Concrete,
    Placeholder,
}

impl FlightLane {
    pub(crate) fn from_origin(origin: &FlightOrigin) -> Self {
        if matches!(origin, FlightOrigin::Placeholder { .. }) {
            Self::Placeholder
        } else {
            Self::Concrete
        }
    }

    pub(crate) fn for_placeholder(is_placeholder: bool) -> Self {
        if is_placeholder {
            Self::Placeholder
        } else {
            Self::Concrete
        }
    }
}

type FlightEntryKey = (String, Option<String>, FlightLane);

fn flight_matches_target_lane(
    flight: &InFlightPrompt,
    stored_lane: FlightLane,
    target_lane: FlightLane,
    owner_persona: Option<&str>,
) -> bool {
    match target_lane {
        FlightLane::Concrete => stored_lane == FlightLane::Concrete,
        FlightLane::Placeholder => match stored_lane {
            FlightLane::Placeholder => {
                flight.origin.placeholder_first_native().is_none()
                    && owner_persona.is_none_or(|want| {
                        flight
                            .origin
                            .owner_persona()
                            .is_none_or(|actual| want.eq_ignore_ascii_case(actual))
                    })
            }
            FlightLane::Concrete => {
                matches!(flight.origin, FlightOrigin::Unspecified { .. })
                    && flight.origin.placeholder_first_native().is_none()
                    && owner_persona
                        .is_none_or(|want| flight.origin.matches_placeholder_owner(want))
            }
        },
    }
}

fn placeholder_flight_matches_concrete_target(
    key: &str,
    stored_adapter: Option<&str>,
    flight: &InFlightPrompt,
    canonical_native_id: &str,
    expected_adapter: &str,
    target_persona: Option<&str>,
    foreign_queue: bool,
) -> bool {
    if flight.origin.is_concrete() {
        return false;
    }
    if !stored_adapter.is_some_and(|actual| actual.eq_ignore_ascii_case(expected_adapter)) {
        return false;
    }
    if let Some(first_native) = flight.origin.placeholder_first_native() {
        return first_native == canonical_native_id;
    }
    let Some(persona) = target_persona.map(str::trim).filter(|p| !p.is_empty()) else {
        return false;
    };
    crate::lifecycle::matches_route_placeholder(expected_adapter, Some(persona), key)
        && flight.origin.matches_placeholder_owner(persona)
        && (!matches!(flight.origin, FlightOrigin::Unspecified { .. }) || !foreign_queue)
}

fn flight_matches_queued_item_lane_and_persona(
    flight: &InFlightPrompt,
    flight_lane: FlightLane,
    queued_item: &QueuedOperatorPrompt,
) -> bool {
    let item_lane = FlightLane::for_placeholder(queued_item.empty_id_placeholder);
    match item_lane {
        FlightLane::Concrete => match flight_lane {
            FlightLane::Concrete => true,
            FlightLane::Placeholder => queued_item
                .explicit_pinned_destination()
                .is_some_and(|dest| flight.origin.placeholder_first_native() == Some(dest)),
        },
        FlightLane::Placeholder => {
            let lane_matches = (flight_lane == FlightLane::Placeholder
                || matches!(flight.origin, FlightOrigin::Unspecified { .. }))
                && flight.origin.placeholder_first_native().is_none();
            if !lane_matches {
                return false;
            }
            match (
                flight.origin.owner_persona(),
                queued_item.item_owner_persona(),
            ) {
                (Some(fp), Some(ip)) => fp.eq_ignore_ascii_case(ip),
                _ => true,
            }
        }
    }
}

fn merge_promoted_flight_into(dest: &mut InFlightPrompt, promoted: InFlightPrompt) {
    let uncertain_overlap = dest.has_dispatch_uncertainty()
        || promoted.has_dispatch_uncertainty()
        || dest.dispatch == ObservedPromptDispatch::CodexUnconfirmed
        || promoted.dispatch == ObservedPromptDispatch::CodexUnconfirmed
        || dest.unwind_queue_keys.is_some()
        || promoted.unwind_queue_keys.is_some()
        || (dest.codex_completion.is_some()
            && promoted.require_observed_completion
            && promoted.codex_completion.is_none())
        || (promoted.codex_completion.is_some()
            && dest.require_observed_completion
            && dest.codex_completion.is_none());
    let (merged_baseline, merged_busy) =
        match (dest.baseline_turn_count, promoted.baseline_turn_count) {
            (Some(existing), Some(incoming)) => match existing.cmp(&incoming) {
                std::cmp::Ordering::Equal => {
                    (Some(existing), dest.baseline_busy && promoted.baseline_busy)
                }
                std::cmp::Ordering::Greater => (Some(existing), dest.baseline_busy),
                std::cmp::Ordering::Less => (Some(incoming), promoted.baseline_busy),
            },
            _ => (None, false),
        };
    dest.baseline_turn_count = merged_baseline;
    dest.baseline_busy = merged_busy;
    dest.origin = dest.origin.merge_overlapping(&promoted.origin);
    dest.require_observed_completion |= promoted.require_observed_completion;
    dest.unknown_overridden |= promoted.unknown_overridden;
    if (promoted.dispatch == ObservedPromptDispatch::ClaudeUnconfirmed
        && matches!(
            dest.dispatch,
            ObservedPromptDispatch::Generic | ObservedPromptDispatch::ClaudeAccepted
        ))
        || (promoted.dispatch == ObservedPromptDispatch::CodexUnconfirmed
            && matches!(
                dest.dispatch,
                ObservedPromptDispatch::Generic | ObservedPromptDispatch::CodexAccepted
            ))
    {
        dest.dispatch = promoted.dispatch;
    }
    dest.direct_unconfirmed = dest.direct_unconfirmed.or(promoted.direct_unconfirmed);
    if uncertain_overlap {
        dest.require_observed_completion = true;
        dest.unknown_overridden = true;
        dest.unwind_queue_keys = None;
        dest.codex_completion = None;
        dest.evidence_updated_at = Instant::now();
    } else {
        if !dest.unknown_overridden && dest.codex_completion.is_none() {
            dest.codex_completion = promoted.codex_completion;
        }
        dest.evidence_updated_at = dest.evidence_updated_at.max(promoted.evidence_updated_at);
    }
    dest.dispatched_at_ms = dest.dispatched_at_ms.max(promoted.dispatched_at_ms);
}

/// Adapter-scoped in-flight map split into Concrete and Placeholder lanes, each keyed by
/// `(session_key, canonical_adapter)`.
/// `concrete` holds `FlightOrigin::Concrete` and legacy test-only `FlightOrigin::Unspecified`;
/// `placeholders` holds `FlightOrigin::Placeholder`.
/// `None` adapter entries represent legacy/unscoped flights and remain readable by
/// single-adapter callers while never colliding across distinct named adapters or lanes.
#[derive(Debug, Default)]
struct ScopedInFlightMap {
    concrete: BTreeMap<(String, Option<String>), InFlightPrompt>,
    placeholders: BTreeMap<(String, Option<String>), InFlightPrompt>,
}

impl ScopedInFlightMap {
    fn lane_map(&self, lane: FlightLane) -> &BTreeMap<(String, Option<String>), InFlightPrompt> {
        match lane {
            FlightLane::Concrete => &self.concrete,
            FlightLane::Placeholder => &self.placeholders,
        }
    }

    fn lane_map_mut(
        &mut self,
        lane: FlightLane,
    ) -> &mut BTreeMap<(String, Option<String>), InFlightPrompt> {
        match lane {
            FlightLane::Concrete => &mut self.concrete,
            FlightLane::Placeholder => &mut self.placeholders,
        }
    }

    fn count_for_session_in_lane(&self, session_key: &str, lane: FlightLane) -> usize {
        self.lane_map(lane)
            .keys()
            .filter(|(key, _)| key == session_key)
            .count()
    }

    fn contains_any(&self, session_key: &str) -> bool {
        self.concrete
            .keys()
            .chain(self.placeholders.keys())
            .any(|(key, _)| key == session_key)
    }

    fn has_matching_in_lane(
        &self,
        session_key: &str,
        expected_adapter: Option<&str>,
        lane: FlightLane,
    ) -> bool {
        let expected = canonical_adapter_scope(expected_adapter);
        self.lane_map(lane).keys().any(|(key, stored)| {
            key == session_key && adapter_scope_matches(stored.as_deref(), expected.as_deref())
        })
    }

    fn has_matching_for_target(
        &self,
        session_key: &str,
        expected_adapter: Option<&str>,
        target_lane: FlightLane,
        owner_persona: Option<&str>,
    ) -> bool {
        self.matching_for_target(session_key, expected_adapter, target_lane, owner_persona)
            .next()
            .is_some()
    }

    fn matching<'a>(
        &'a self,
        session_key: &'a str,
        expected_adapter: Option<&str>,
    ) -> impl Iterator<Item = &'a InFlightPrompt> + 'a {
        let expected = canonical_adapter_scope(expected_adapter);
        self.iter().filter_map(move |((key, stored), flight)| {
            (key == session_key && adapter_scope_matches(stored.as_deref(), expected.as_deref()))
                .then_some(flight)
        })
    }

    fn matching_in_lane<'a>(
        &'a self,
        session_key: &'a str,
        expected_adapter: Option<&str>,
        lane: FlightLane,
    ) -> impl Iterator<Item = &'a InFlightPrompt> + 'a {
        let expected = canonical_adapter_scope(expected_adapter);
        self.lane_map(lane)
            .iter()
            .filter_map(move |((key, stored), flight)| {
                (key == session_key
                    && adapter_scope_matches(stored.as_deref(), expected.as_deref()))
                .then_some(flight)
            })
    }

    fn matching_for_target<'a>(
        &'a self,
        session_key: &'a str,
        expected_adapter: Option<&str>,
        target_lane: FlightLane,
        owner_persona: Option<&'a str>,
    ) -> impl Iterator<Item = &'a InFlightPrompt> + 'a {
        let expected = canonical_adapter_scope(expected_adapter);
        self.iter_with_lane()
            .filter_map(move |((key, stored), stored_lane, flight)| {
                (key == session_key
                    && adapter_scope_matches(stored.as_deref(), expected.as_deref())
                    && flight_matches_target_lane(flight, stored_lane, target_lane, owner_persona))
                .then_some(flight)
            })
    }

    fn matching_for_admission_with_lane<'a>(
        &'a self,
        session_key: &'a str,
        expected_adapter: Option<&str>,
        include_unconfirmed_claude: bool,
    ) -> impl Iterator<Item = (FlightLane, &'a InFlightPrompt)> + 'a {
        let expected = canonical_adapter_scope(expected_adapter);
        self.iter_with_lane()
            .filter_map(move |((key, stored), stored_lane, flight)| {
                (key == session_key
                    && (adapter_scope_matches(stored.as_deref(), expected.as_deref())
                        || (include_unconfirmed_claude
                            && flight.dispatch == ObservedPromptDispatch::ClaudeUnconfirmed)))
                    .then_some((stored_lane, flight))
            })
    }

    fn matching_keys_in_lane(
        &self,
        session_key: &str,
        expected_adapter: Option<&str>,
        lane: FlightLane,
    ) -> Vec<FlightEntryKey> {
        let expected = canonical_adapter_scope(expected_adapter);
        self.lane_map(lane)
            .keys()
            .filter(|(key, stored)| {
                key == session_key && adapter_scope_matches(stored.as_deref(), expected.as_deref())
            })
            .map(|(key, stored)| (key.clone(), stored.clone(), lane))
            .collect()
    }

    fn matching_keys_for_target(
        &self,
        session_key: &str,
        expected_adapter: Option<&str>,
        target_lane: FlightLane,
        owner_persona: Option<&str>,
    ) -> Vec<FlightEntryKey> {
        let expected = canonical_adapter_scope(expected_adapter);
        self.iter_with_lane()
            .filter(|((key, stored), stored_lane, flight)| {
                key == session_key
                    && adapter_scope_matches(stored.as_deref(), expected.as_deref())
                    && flight_matches_target_lane(flight, *stored_lane, target_lane, owner_persona)
            })
            .map(|((key, stored), stored_lane, _)| (key.clone(), stored.clone(), stored_lane))
            .collect()
    }

    fn get_exact_key(&self, key: &FlightEntryKey) -> Option<&InFlightPrompt> {
        self.lane_map(key.2).get(&(key.0.clone(), key.1.clone()))
    }

    fn get_exact_key_mut(&mut self, key: &FlightEntryKey) -> Option<&mut InFlightPrompt> {
        self.lane_map_mut(key.2)
            .get_mut(&(key.0.clone(), key.1.clone()))
    }

    fn insert_exact_in_lane(
        &mut self,
        session_key: String,
        adapter: Option<String>,
        lane: FlightLane,
        flight: InFlightPrompt,
    ) {
        let scope = canonical_adapter_scope(adapter.as_deref());
        self.lane_map_mut(lane).insert((session_key, scope), flight);
    }

    fn remove_exact_key(&mut self, key: &FlightEntryKey) -> Option<InFlightPrompt> {
        self.lane_map_mut(key.2)
            .remove(&(key.0.clone(), key.1.clone()))
    }

    fn remove_for(&mut self, session_key: &str, expected_adapter: Option<&str>) {
        if let Some(scope) = canonical_adapter_scope(expected_adapter) {
            let key = (session_key.to_owned(), Some(scope));
            self.concrete.remove(&key);
            self.placeholders.remove(&key);
        } else {
            self.concrete.retain(|(key, _), _| key != session_key);
            self.placeholders.retain(|(key, _), _| key != session_key);
        }
    }

    fn remove_for_target(
        &mut self,
        session_key: &str,
        expected_adapter: Option<&str>,
        target_lane: FlightLane,
        owner_persona: Option<&str>,
        allow_clear_unscoped: bool,
    ) {
        let scope = canonical_adapter_scope(expected_adapter);
        let owner_persona = owner_persona.map(str::trim).filter(|p| !p.is_empty());
        let adapter_matches = |stored: Option<&str>| match (stored, scope.as_deref()) {
            (Some(actual), Some(want)) => actual.eq_ignore_ascii_case(want),
            (None, Some(_)) => allow_clear_unscoped,
            (_, None) => true,
        };
        match target_lane {
            FlightLane::Placeholder => {
                self.placeholders.retain(|(key, stored), flight| {
                    !(key == session_key
                        && adapter_matches(stored.as_deref())
                        && flight.origin.placeholder_first_native().is_none()
                        && owner_persona
                            .is_none_or(|want| flight.origin.matches_placeholder_owner(want)))
                });
                self.concrete.retain(|(key, stored), flight| {
                    !(key == session_key
                        && adapter_matches(stored.as_deref())
                        && matches!(flight.origin, FlightOrigin::Unspecified { .. })
                        && flight.origin.placeholder_first_native().is_none()
                        && allow_clear_unscoped)
                });
            }
            FlightLane::Concrete => {
                self.concrete.retain(|(key, stored), _| {
                    !(key == session_key && adapter_matches(stored.as_deref()))
                });
                if let Some(adapter) = scope.as_deref() {
                    self.placeholders.retain(|(key, stored), flight| {
                        !placeholder_flight_matches_concrete_target(
                            key,
                            stored.as_deref(),
                            flight,
                            session_key,
                            adapter,
                            owner_persona,
                            false,
                        )
                    });
                }
            }
        }
    }

    fn retain_for_session_with_adapter(
        &mut self,
        session_key: &str,
        mut keep: impl FnMut(Option<&str>, &InFlightPrompt) -> bool,
    ) {
        self.concrete
            .retain(|(key, stored), flight| key != session_key || keep(stored.as_deref(), flight));
        self.placeholders
            .retain(|(key, stored), flight| key != session_key || keep(stored.as_deref(), flight));
    }

    fn resolve_mutable_key_in_lane(
        &self,
        session_key: &str,
        adapter: Option<&str>,
        lane: FlightLane,
    ) -> Option<FlightEntryKey> {
        let map = self.lane_map(lane);
        let scope = canonical_adapter_scope(adapter);
        if let Some(want) = scope {
            let exact = (session_key.to_owned(), Some(want));
            if map.contains_key(&exact) {
                return Some((exact.0, exact.1, lane));
            }
            let unscoped = (session_key.to_owned(), None);
            if map.contains_key(&unscoped) && self.count_for_session_in_lane(session_key, lane) == 1
            {
                return Some((unscoped.0, unscoped.1, lane));
            }
            None
        } else {
            let unscoped = (session_key.to_owned(), None);
            if map.contains_key(&unscoped) {
                return Some((unscoped.0, unscoped.1, lane));
            }
            let mut iter = map.keys().filter(|(k, _)| k == session_key);
            let first = iter.next()?.clone();
            iter.next().is_none().then_some((first.0, first.1, lane))
        }
    }

    pub(crate) fn iter(
        &self,
    ) -> impl Iterator<Item = (&(String, Option<String>), &InFlightPrompt)> {
        self.concrete.iter().chain(self.placeholders.iter())
    }

    fn iter_with_lane(
        &self,
    ) -> impl Iterator<Item = (&(String, Option<String>), FlightLane, &InFlightPrompt)> {
        self.concrete
            .iter()
            .map(|(k, v)| (k, FlightLane::Concrete, v))
            .chain(
                self.placeholders
                    .iter()
                    .map(|(k, v)| (k, FlightLane::Placeholder, v)),
            )
    }

    fn iter_mut_with_lane(
        &mut self,
    ) -> impl Iterator<Item = (&(String, Option<String>), FlightLane, &mut InFlightPrompt)> {
        self.concrete
            .iter_mut()
            .map(|(k, v)| (k, FlightLane::Concrete, v))
            .chain(
                self.placeholders
                    .iter_mut()
                    .map(|(k, v)| (k, FlightLane::Placeholder, v)),
            )
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.concrete.len() + self.placeholders.len()
    }

    #[cfg(test)]
    pub(crate) fn is_empty(&self) -> bool {
        self.concrete.is_empty() && self.placeholders.is_empty()
    }

    #[cfg(test)]
    pub(crate) fn contains_key(&self, session_key: &str) -> bool {
        self.contains_any(session_key)
    }

    #[cfg(test)]
    pub(crate) fn get(&self, session_key: &str) -> Option<&InFlightPrompt> {
        let unscoped = (session_key.to_owned(), None);
        if let Some(flight) = self.concrete.get(&unscoped) {
            return Some(flight);
        }
        if let Some(flight) = self
            .concrete
            .iter()
            .find_map(|((key, _), flight)| (key == session_key).then_some(flight))
        {
            return Some(flight);
        }
        if let Some(flight) = self.placeholders.get(&unscoped) {
            return Some(flight);
        }
        self.placeholders
            .iter()
            .find_map(|((key, _), flight)| (key == session_key).then_some(flight))
    }

    #[cfg(test)]
    pub(crate) fn get_mut(&mut self, session_key: &str) -> Option<&mut InFlightPrompt> {
        let unscoped = (session_key.to_owned(), None);
        if self.concrete.contains_key(&unscoped) {
            return self.concrete.get_mut(&unscoped);
        }
        if let Some(key) = self
            .concrete
            .keys()
            .find(|(key, _)| key == session_key)
            .cloned()
        {
            return self.concrete.get_mut(&key);
        }
        if self.placeholders.contains_key(&unscoped) {
            return self.placeholders.get_mut(&unscoped);
        }
        let key = self
            .placeholders
            .keys()
            .find(|(key, _)| key == session_key)?
            .clone();
        self.placeholders.get_mut(&key)
    }

    #[cfg(test)]
    pub(crate) fn get_exact(&self, key: &(String, Option<String>)) -> Option<&InFlightPrompt> {
        self.concrete
            .get(key)
            .or_else(|| self.placeholders.get(key))
    }

    #[cfg(test)]
    pub(crate) fn get_exact_mut(
        &mut self,
        key: &(String, Option<String>),
    ) -> Option<&mut InFlightPrompt> {
        if self.concrete.contains_key(key) {
            self.concrete.get_mut(key)
        } else {
            self.placeholders.get_mut(key)
        }
    }

    #[cfg(test)]
    pub(crate) fn get_for_adapter(
        &self,
        session_key: &str,
        adapter: Option<&str>,
    ) -> Option<&InFlightPrompt> {
        let scope = canonical_adapter_scope(adapter);
        let key = (session_key.to_owned(), scope);
        self.concrete
            .get(&key)
            .or_else(|| self.placeholders.get(&key))
    }

    #[cfg(test)]
    pub(crate) fn get_in_lane(
        &self,
        session_key: &str,
        adapter: Option<&str>,
        lane: FlightLane,
    ) -> Option<&InFlightPrompt> {
        let scope = canonical_adapter_scope(adapter);
        self.lane_map(lane).get(&(session_key.to_owned(), scope))
    }
}

#[cfg(test)]
impl std::ops::Index<&str> for ScopedInFlightMap {
    type Output = InFlightPrompt;

    fn index(&self, key: &str) -> &Self::Output {
        self.get(key)
            .unwrap_or_else(|| panic!("no in-flight entry for session `{key}`"))
    }
}

#[cfg(test)]
impl std::ops::Index<&String> for ScopedInFlightMap {
    type Output = InFlightPrompt;

    fn index(&self, key: &String) -> &Self::Output {
        self.get(key.as_str())
            .unwrap_or_else(|| panic!("no in-flight entry for session `{key}`"))
    }
}

/// Adapter-scoped active send claims keyed by `(session_key, canonical_adapter)`.
#[derive(Debug, Default)]
struct ScopedActiveSends(BTreeSet<(String, Option<String>)>);

impl ScopedActiveSends {
    fn insert(&mut self, session_key: String, adapter: Option<String>) -> bool {
        let scope = canonical_adapter_scope(adapter.as_deref());
        self.0.insert((session_key, scope))
    }

    fn remove(&mut self, session_key: &str, adapter: Option<&str>) {
        let scope = canonical_adapter_scope(adapter);
        self.0.remove(&(session_key.to_owned(), scope));
    }

    #[cfg(test)]
    fn remove_all_for_session(&mut self, session_key: &str) {
        self.0.retain(|(key, _)| key != session_key);
    }

    fn contains_any(&self, session_key: &str) -> bool {
        self.0.iter().any(|(key, _)| key == session_key)
    }

    fn blocks(&self, session_key: &str, expected_adapter: Option<&str>) -> bool {
        let expected = canonical_adapter_scope(expected_adapter);
        self.0.iter().any(|(key, active)| {
            key == session_key && adapter_scope_matches(active.as_deref(), expected.as_deref())
        })
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.0.len()
    }

    #[cfg(test)]
    pub(crate) fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    #[cfg(test)]
    pub(crate) fn contains(&self, session_key: &str) -> bool {
        self.contains_any(session_key)
    }
}

#[derive(Debug, Default)]
struct PromptQueueState {
    journal: workspace_journal::prompt_queue::QueueJournal,
    queues: BTreeMap<String, Vec<QueuedOperatorPrompt>>,
    /// Owner-only recovery drafts, separate from the queue and its delivery fences.
    refused_claude_drafts: BTreeMap<String, (QueuedOperatorPrompt, Instant)>,
    in_flight: ScopedInFlightMap,
    active_queue_sends: ScopedActiveSends,
    active_claude_clears: std::collections::BTreeSet<String>,
    active_antigravity_resets: BTreeSet<String>,
    antigravity_reset_holds: BTreeMap<String, AntigravityResetHold>,
    // An ordinary direct Claude dispatch may turn into a zero-key hold.
    // Reserve room and admission order up front, before the wire call can hold.
    direct_park_reservations: BTreeMap<String, DirectParkReservation>,
    next_seq: u64,
    targets: BTreeMap<String, PromptQueueTarget>,
    /// Per-prompt `(probes_run, next_probe_at_ms, session_busy)` for zero-key holds.
    composer_hold_probes: BTreeMap<String, (u32, i64, bool)>,
    /// Per-prompt `(unchanged_retries, next_retry_at)` pacing repeated unchanged
    /// transient busy holds during automatic drains.
    transient_busy_auto_retries: BTreeMap<String, (u32, Instant)>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum AntigravityResetHold {
    Unconfirmed,
    TranscriptRepair,
    ReforgeUnconfirmed,
}

impl AntigravityResetHold {
    pub(crate) fn code(self) -> &'static str {
        match self {
            Self::Unconfirmed => "reset_unconfirmed",
            Self::TranscriptRepair => "reset_transcript_repair_required",
            Self::ReforgeUnconfirmed => "reforge_delivery_unconfirmed",
        }
    }

    pub(crate) fn message(self) -> &'static str {
        match self {
            Self::Unconfirmed => {
                "The earlier Antigravity reset is unconfirmed. Inspect that conversation before further work."
            }
            Self::TranscriptRepair => {
                "Antigravity reset succeeded, but the local transcript needs repair before further work."
            }
            Self::ReforgeUnconfirmed => {
                "Antigravity reset succeeded, but Reforge guidance delivery is unconfirmed."
            }
        }
    }
}

pub(crate) enum AntigravityResetRefusal {
    Busy,
    Held(AntigravityResetHold),
}

/// Fence the exact Antigravity conversation and its aliases while reset and cleanup are running.
/// A possibly executed reset keeps a hold on the old conversation rather than on its persona.
pub(crate) struct AntigravityResetGuard<'a> {
    state: &'a HubState,
    native: &'a str,
    keys: BTreeSet<&'a str>,
    hold: Option<AntigravityResetHold>,
}

impl AntigravityResetGuard<'_> {
    pub(crate) fn finish(mut self, hold: Option<AntigravityResetHold>) {
        self.hold = hold;
    }
}

impl Drop for AntigravityResetGuard<'_> {
    fn drop(&mut self) {
        let mut queues = self
            .state
            .prompt_queues
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(hold) = self.hold {
            queues
                .antigravity_reset_holds
                .insert(self.native.to_owned(), hold);
        }
        for key in &self.keys {
            queues.active_antigravity_resets.remove(*key);
            queues
                .active_queue_sends
                .remove(key, Some(antigravity_route::VENDOR_ID));
        }
    }
}

/// A logical dispatch claim, held across I/O without holding the queue mutex.
/// Drop releases it even if the dispatch path unwinds.
pub(crate) struct SessionDispatchGuard<'a> {
    state: &'a HubState,
    canonical: String,
    raw: String,
    codex_peer: Option<String>,
    adapter: Option<String>,
    origin: FlightOrigin,
    lane: FlightLane,
    prompt_id: Option<String>,
    pre_claim_hold: Option<PreClaimHoldState>,
    require_idle: bool,
    direct_admission_seq: Option<u64>,
    claude_dispatch: bool,
    owns_direct_park_reservation: bool,
    owns_claude_clear: bool,
    completed: bool,
}

impl SessionDispatchGuard<'_> {
    pub(crate) fn pre_claim_hold(&self) -> Option<&PreClaimHoldState> {
        self.pre_claim_hold.as_ref()
    }

    pub(crate) fn codex_queue_pair(&self) -> Option<(&str, &str)> {
        let peer = self.codex_peer.as_deref()?;
        let canonical = self.canonical.as_str();
        let prefix = codex_route::LEGACY_SESSION_ID_PREFIX;
        if peer.strip_prefix(prefix) == Some(canonical) {
            return Some((canonical, peer));
        }
        (canonical.strip_prefix(prefix) == Some(peer)).then_some((peer, canonical))
    }

    pub(crate) fn covers_session(&self, session: &str) -> bool {
        self.canonical == session || self.raw == session
    }

    pub(crate) fn covers_codex_peer(&self, peer: &str) -> bool {
        self.covers_session(peer) || self.codex_peer.as_deref() == Some(peer)
    }

    /// Discovery can supply an exact native route after the initial claim was taken.
    /// Extend the same claim under the controller lock before the first vendor write.
    pub(crate) fn claim_codex_peer(&mut self, native: &str, legacy: &str, peer: String) -> bool {
        let mut queues = self
            .state
            .prompt_queues
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let prompt_id = self.prompt_id.as_deref();
        let older_head = || {
            queues
                .oldest_codex_queue_head(native, legacy)
                .is_some_and(|head| {
                    if let Some(id) = prompt_id {
                        head.id != id
                    } else {
                        self.direct_admission_seq
                            .is_none_or(|seq| head.admission_seq < seq)
                    }
                })
        };
        let codex_scope = Some(codex_route::VENDOR_ID);
        if queues.active_queue_sends.blocks(&peer, codex_scope)
            || (self.require_idle
                && ([native, legacy].iter().any(|key| {
                    queues
                        .in_flight
                        .has_matching_in_lane(key, codex_scope, FlightLane::Concrete)
                }) || queues.codex_queue_has_unconfirmed(native, legacy, prompt_id)
                    || older_head()))
        {
            return false;
        }
        queues
            .active_queue_sends
            .insert(peer.clone(), self.adapter.clone());
        self.codex_peer = Some(peer);
        true
    }

    pub(crate) fn defer_codex_prompt(
        &self,
        native: &str,
        mut input: DirectPromptInput,
    ) -> Result<(QueuedOperatorPrompt, Vec<QueuedOperatorPrompt>), DirectQueueRefusal> {
        input.intended_codex_thread_id = Some(native.to_owned());
        let observed = input
            .codex_registration
            .as_deref()
            .ok_or(DirectQueueRefusal::Codex(prompt_delivery::Refusal::Route))?;
        let _route =
            prompt_delivery::lock_queue_registration(self.state.route_files(), native, observed)
                .map_err(DirectQueueRefusal::Codex)?;
        self.state
            .prompt_queues
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .enqueue_direct_prompt(native, input, self.direct_admission_seq, None)
    }

    pub(crate) fn park_claude_prompt(
        &mut self,
        input: DirectPromptInput,
        reason: String,
        stream: fl_host_proto::StreamId,
    ) -> Result<(QueuedOperatorPrompt, Vec<QueuedOperatorPrompt>), DirectQueueRefusal> {
        let mut queues = self
            .state
            .prompt_queues
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let reservation = self
            .owns_direct_park_reservation
            .then(|| {
                self.owns_direct_park_reservation = false;
                queues.direct_park_reservations.remove(&self.canonical)
            })
            .flatten()
            .expect("direct Claude park has reserved capacity");
        let mut item = queues.make_item(&self.canonical, input, reservation.admission_seq);
        item.claude_stream = Some(stream);
        if reservation.invalidated {
            item.refuse(PARKED_PROMPT_REPLACED.into(), Some("session_replaced"));
        } else {
            item.hold(reason);
        }
        let queue = queues.queues.entry(self.canonical.clone()).or_default();
        // Other submissions may have queued while this first dispatch was in progress.
        queue.insert(0, item.clone());
        let snapshot = queue.clone();
        queues.archive_refused_claude_drafts(&self.canonical);
        queues.commit_admission((item, snapshot))
    }

    pub(crate) fn begin_claude_dispatch(&mut self) {
        self.claude_dispatch = true;
    }

    pub(crate) fn claude_dispatch_started(&self) -> bool {
        self.claude_dispatch
    }

    /// The caller has recorded an in-flight observation or proved no delivery occurred.
    pub(crate) fn finish(mut self) {
        self.completed = true;
    }
}

impl Drop for SessionDispatchGuard<'_> {
    fn drop(&mut self) {
        let mut queues = self
            .state
            .prompt_queues
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if !self.completed {
            let mut has_queue_evidence = false;
            if let Some(prompt_id) = &self.prompt_id {
                for key in [&self.canonical, &self.raw] {
                    if let Some(queue) = queues.queues.get_mut(key) {
                        for item in queue.iter_mut().filter(|item| {
                            item.id == *prompt_id
                                && item.delivery_state == QueuedDeliveryState::Sending
                        }) {
                            item.mark_unconfirmed();
                            has_queue_evidence = true;
                            item.delivery_error = Some("Delivery is unconfirmed after dispatch was interrupted; inspect the session before taking action".into());
                        }
                    }
                }
            }
            let effective_adapter = if self.claude_dispatch {
                Some(claude_route::VENDOR_ID.to_owned())
            } else {
                self.adapter.clone()
            };
            let lane = if self.claude_dispatch {
                FlightLane::Concrete
            } else {
                self.lane
            };
            let existing_key = queues
                .in_flight
                .resolve_mutable_key_in_lane(&self.canonical, effective_adapter.as_deref(), lane)
                .filter(|(_, existing_adapter, _)| {
                    !(existing_adapter.is_none()
                        && effective_adapter.is_some()
                        && queues
                            .queue_has_other_adapter(&self.canonical, effective_adapter.as_deref()))
                });
            let mut merged_origin = self.origin.clone();
            let mut overlapping_claude = false;
            let mut insert_adapter = effective_adapter.clone();
            if let Some(flight_key) = existing_key.as_ref()
                && let Some(flight) = queues.in_flight.get_exact_key_mut(flight_key)
            {
                merged_origin = flight.origin.merge_overlapping(&self.origin);
                if flight.dispatch == ObservedPromptDispatch::ClaudeUnconfirmed
                    || (self.claude_dispatch
                        && flight.dispatch == ObservedPromptDispatch::ClaudeAccepted)
                {
                    flight.origin = merged_origin.clone();
                    flight.record_overlapping_dispatch(
                        ObservedPromptDispatch::ClaudeUnconfirmed,
                        self.prompt_id
                            .is_none()
                            .then_some(UnconfirmedOrigin::Direct),
                    );
                    overlapping_claude = true;
                } else if insert_adapter.is_none() {
                    insert_adapter = flight_key.1.clone();
                }
            }
            if !overlapping_claude {
                if let Some(old_key) = existing_key
                    && old_key.1 != insert_adapter
                {
                    queues.in_flight.remove_exact_key(&old_key);
                }
                queues.in_flight.insert_exact_in_lane(
                    self.canonical.clone(),
                    insert_adapter,
                    lane,
                    InFlightPrompt {
                        baseline_turn_count: None,
                        baseline_busy: false,
                        codex_completion: None,
                        require_observed_completion: true,
                        dispatch: if self.claude_dispatch {
                            ObservedPromptDispatch::ClaudeUnconfirmed
                        } else {
                            ObservedPromptDispatch::Generic
                        },
                        unknown_overridden: false,
                        unwind_queue_keys: has_queue_evidence
                            .then(|| (self.canonical.clone(), self.raw.clone())),
                        origin: merged_origin,
                        dispatched_at_ms: stamp::now().unix_millis() as i64,
                        evidence_updated_at: Instant::now(),
                        direct_unconfirmed: self
                            .prompt_id
                            .is_none()
                            .then(DirectUnconfirmedObservation::new),
                    },
                );
            }
        }
        if self.owns_direct_park_reservation {
            queues.direct_park_reservations.remove(&self.canonical);
        }
        queues
            .active_queue_sends
            .remove(&self.canonical, self.adapter.as_deref());
        queues
            .active_queue_sends
            .remove(&self.raw, self.adapter.as_deref());
        if let Some(key) = &self.codex_peer {
            queues
                .active_queue_sends
                .remove(key, self.adapter.as_deref());
        }
        if self.owns_claude_clear {
            queues.active_claude_clears.remove(&self.canonical);
        }
    }
}

#[derive(Clone)]
pub(crate) struct DirectPromptInput {
    pub queue_target: Option<PromptQueueTarget>,
    pub claude_terminal: bool,
    pub claude_binding: Option<fl_wire::vendor_adapter::ClaudeRegistrationBinding>,
    pub intended_vendor: Option<String>,
    pub empty_id_placeholder: bool,
    pub pinned_native_session: bool,
    pub intended_codex_thread_id: Option<String>,
    pub codex_registration: Option<Arc<fl_wire::identity::RouteEntry>>,
    pub persona: Option<String>,
    pub prompt: String,
    pub effective_body: String,
    pub by: String,
    pub attachments: Vec<SavedPromptAttachment>,
}

impl DirectPromptInput {
    pub(crate) fn fits_queue(&self) -> bool {
        self.effective_body.len() <= MAX_QUEUED_PROMPT_BYTES
    }

    pub(crate) fn owner_persona(&self) -> Option<&str> {
        self.persona
            .as_deref()
            .map(str::trim)
            .filter(|persona| !persona.is_empty())
            .or_else(|| {
                self.claude_binding
                    .as_ref()
                    .map(|binding| binding.persona_name())
            })
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum DirectPromptActivity {
    Idle,
    ObservedBusy,
    UnobservedBusy,
}

pub(crate) enum DirectPromptDecision<'a> {
    Dispatch(Box<SessionDispatchGuard<'a>>),
    Queued(Box<QueuedOperatorPrompt>, Vec<QueuedOperatorPrompt>),
    DispatchBusy,
    QueueRefused(DirectQueueRefusal),
    FencedAlias(String),
}

pub(crate) enum DirectQueueRefusal {
    Unavailable,
    Full { refused_drafts_hold_room: bool },
    PromptTooLarge,
    Codex(prompt_delivery::Refusal),
}

impl QueuedOperatorPrompt {
    pub(crate) fn admission_seq(&self) -> u64 {
        self.admission_seq
    }

    pub(crate) fn pinned_target_session_id(&self) -> &str {
        self.pinned_native_id
            .as_deref()
            .unwrap_or(self.session_id.as_str())
    }

    pub(crate) fn explicit_pinned_destination(&self) -> Option<&str> {
        self.claude_binding
            .as_ref()
            .map(|binding| binding.native_session())
            .or(self.intended_codex_thread_id.as_deref())
            .or(self
                .antigravity_target
                .as_ref()
                .map(|target| target.session_id.as_str()))
            .or(self.pinned_native_id.as_deref())
            .or_else(|| {
                self.pinned_native_session
                    .then(|| self.pinned_target_session_id())
            })
    }

    pub(crate) fn item_owner_persona(&self) -> Option<&str> {
        self.persona
            .as_deref()
            .map(str::trim)
            .filter(|persona| !persona.is_empty())
            .or_else(|| {
                self.claude_binding
                    .as_ref()
                    .map(|binding| binding.persona_name())
            })
    }

    pub(crate) fn item_adapter(&self) -> Option<&str> {
        if self.claude_terminal || self.claude_binding.is_some() {
            return Some(claude_route::VENDOR_ID);
        }
        if self.codex_registration.is_some() || self.intended_codex_thread_id.is_some() {
            return Some(codex_route::VENDOR_ID);
        }
        if self.antigravity_target.is_some() {
            return Some(antigravity_route::VENDOR_ID);
        }
        if let Some(vendor) = self.intended_vendor.as_deref() {
            let canonical = fl_wire::identity::canonical_vendor_id(vendor);
            if !canonical.is_empty() {
                return Some(canonical);
            }
        }
        if fl_wire::identity::parse_hosted_identity(&self.session_id).is_ok() {
            let trimmed = self.session_id.trim();
            if let Some((vendor_raw, _)) = trimmed.split_once(':') {
                return Some(fl_wire::identity::canonical_vendor_id(vendor_raw));
            }
            if let Some((first_raw, second_raw)) = trimmed.split_once('.') {
                if first_raw.trim().eq_ignore_ascii_case(muse_route::VENDOR_ID) {
                    return Some(muse_route::VENDOR_ID);
                }
                return Some(fl_wire::identity::canonical_vendor_id(second_raw));
            }
        }
        None
    }

    fn is_recovered(&self) -> bool {
        !self.admitted_current
            && matches!(
                self.delivery_state,
                QueuedDeliveryState::Refused | QueuedDeliveryState::Unconfirmed
            )
    }

    fn mark_unconfirmed(&mut self) {
        self.delivery_state = QueuedDeliveryState::Unconfirmed;
        self.unconfirmed_since = Some(Instant::now());
    }

    fn hold(&mut self, reason: String) {
        self.delivery_state = QueuedDeliveryState::Pending;
        self.hold_reason = Some(composer_hold_reason(&reason).into());
        self.refusal_reason = None;
        self.failure_stage = None;
        self.codex_thread_unavailable = None;
        self.delivery_error = Some(reason);
        self.retries_exhausted = self.claude_terminal && self.claude_stream.is_none();
    }

    fn is_busy_hold(&self) -> bool {
        self.hold_reason.as_deref() == Some("session_busy")
    }

    fn refuse(&mut self, error: String, reason: Option<&str>) {
        self.delivery_state = QueuedDeliveryState::Refused;
        self.hold_reason = None;
        self.refusal_reason = reason.map(str::to_owned);
        self.failure_stage = None;
        self.codex_thread_unavailable = None;
        self.retained_as_draft = self.claude_binding.is_some();
        self.delivery_error = Some(error);
        self.retries_exhausted = false;
    }

    fn invalidate_claude_target(&mut self) -> bool {
        match self.delivery_state {
            QueuedDeliveryState::Pending => {
                self.refuse(PARKED_PROMPT_REPLACED.into(), Some("session_replaced"));
                api::operator_prompt_delivery_log(
                    self.persona.as_deref().unwrap_or(&self.session_id),
                    &self.id,
                    "refused",
                    "session_replaced",
                );
                true
            }
            QueuedDeliveryState::Sending => {
                self.claude_invalidated = true;
                false
            }
            QueuedDeliveryState::Unconfirmed | QueuedDeliveryState::Refused => false,
        }
    }
}

fn target_canonical_for_key<'a>(
    key: &str,
    target_canonical: Option<&'a str>,
    target_is_placeholder: bool,
) -> Option<&'a str> {
    target_canonical.filter(|&canonical| !target_is_placeholder || key != canonical)
}

impl PromptQueueState {
    fn item_applies_to_target_with_foreign_pins(
        item: &QueuedOperatorPrompt,
        expected_adapter: Option<&str>,
        target_canonical: Option<&str>,
        target_persona: Option<&str>,
        target_is_empty_id_placeholder: bool,
        foreign_pinned_native_ids: Option<&BTreeSet<String>>,
    ) -> bool {
        if !item_matches_adapter(item, expected_adapter) {
            return false;
        }
        let target_persona = target_persona.map(str::trim).filter(|p| !p.is_empty());
        let item_persona = item.item_owner_persona();
        if (target_is_empty_id_placeholder || item.empty_id_placeholder)
            && let (Some(ip), Some(tp)) = (item_persona, target_persona)
            && !ip.eq_ignore_ascii_case(tp)
        {
            return false;
        }
        if !target_is_empty_id_placeholder && item.empty_id_placeholder {
            let same_persona = matches!(
                (item_persona, target_persona),
                (Some(ip), Some(tp)) if ip.eq_ignore_ascii_case(tp)
            );
            if !same_persona {
                return false;
            }
        }
        if target_is_empty_id_placeholder && !item.empty_id_placeholder {
            if let Some(pinned_native_id) = item.pinned_native_id.as_deref() {
                let same_persona = matches!(
                    (item_persona, target_persona),
                    (Some(ip), Some(tp)) if ip.eq_ignore_ascii_case(tp)
                );
                if !same_persona {
                    return false;
                }
                if foreign_pinned_native_ids
                    .is_some_and(|foreign| foreign.contains(pinned_native_id))
                {
                    return false;
                }
            } else if item.explicit_pinned_destination().is_some() {
                return false;
            }
        }
        target_canonical.is_none_or(|canonical| {
            item.explicit_pinned_destination().is_none_or(|dest| {
                dest == canonical
                    || (item.intended_codex_thread_id.as_deref() == Some(dest)
                        && canonical.strip_prefix(codex_route::LEGACY_SESSION_ID_PREFIX)
                            == Some(dest))
            })
        })
    }

    fn queue_head_for_adapter_and_target_with_foreign_pins(
        &self,
        key: &str,
        expected_adapter: Option<&str>,
        target_canonical: Option<&str>,
        target_is_placeholder: bool,
        target_persona: Option<&str>,
        foreign_pinned_native_ids: Option<&BTreeSet<String>>,
    ) -> Option<&QueuedOperatorPrompt> {
        let target = target_canonical_for_key(key, target_canonical, target_is_placeholder);
        self.queues.get(key)?.iter().find(|item| {
            Self::item_applies_to_target_with_foreign_pins(
                item,
                expected_adapter,
                target,
                target_persona,
                target_is_placeholder,
                foreign_pinned_native_ids,
            )
        })
    }

    fn pin_matching_placeholders_in_memory(
        &mut self,
        adapter: Option<&str>,
        persona: Option<&str>,
        native_id: &str,
    ) -> Vec<(String, String, QueuedOperatorPrompt)> {
        let native_id = native_id.trim();
        let (Some(adapter), Some(persona)) = (
            canonical_adapter_scope(adapter),
            persona.map(str::trim).filter(|p| !p.is_empty()),
        ) else {
            return Vec::new();
        };
        if native_id.is_empty() {
            return Vec::new();
        }
        let mut previous = Vec::new();
        for (key, queue) in &mut self.queues {
            for item in queue.iter_mut() {
                if item_matches_placeholder_owner(item, &adapter, persona) {
                    previous.push((key.clone(), item.id.clone(), item.clone()));
                    item.empty_id_placeholder = false;
                    item.pinned_native_session = true;
                    item.pinned_native_id = Some(native_id.to_owned());
                }
            }
        }
        previous
    }

    fn pin_matching_placeholder_flights_in_memory(
        &mut self,
        adapter: Option<&str>,
        persona: Option<&str>,
        native_id: &str,
    ) -> Vec<FlightEntryKey> {
        let native_id = native_id.trim();
        let (Some(adapter), Some(persona)) = (
            canonical_adapter_scope(adapter),
            persona.map(str::trim).filter(|p| !p.is_empty()),
        ) else {
            return Vec::new();
        };
        if native_id.is_empty() {
            return Vec::new();
        }
        let queues = &self.queues;
        let mut pinned = Vec::new();
        for ((key, stored), lane, flight) in self.in_flight.iter_mut_with_lane() {
            if lane == FlightLane::Concrete
                && !matches!(flight.origin, FlightOrigin::Unspecified { .. })
            {
                continue;
            }
            if key == native_id && lane != FlightLane::Placeholder {
                continue;
            }
            if stored
                .as_deref()
                .is_some_and(|actual| actual.eq_ignore_ascii_case(&adapter))
                && crate::lifecycle::matches_route_placeholder(&adapter, Some(persona), key)
                && flight.origin.matches_placeholder_owner(persona)
                && (!matches!(flight.origin, FlightOrigin::Unspecified { .. })
                    || !queue_has_foreign_same_adapter_item_for_persona(
                        queues, key, &adapter, persona,
                    ))
                && flight.origin.placeholder_first_native().is_none()
                && flight.origin.pin_first_native(native_id)
            {
                pinned.push((key.clone(), stored.clone(), lane));
            }
        }
        pinned
    }

    fn rollback_pinned_placeholder_flights(&mut self, pinned: Vec<FlightEntryKey>) {
        for key in pinned {
            if let Some(flight) = self.in_flight.get_exact_key_mut(&key) {
                flight.origin.unpin_first_native();
            }
        }
    }

    fn rollback_pinned_placeholders(
        &mut self,
        previous: Vec<(String, String, QueuedOperatorPrompt)>,
    ) {
        for (key, id, old) in previous {
            if let Some(row) = self
                .queues
                .get_mut(&key)
                .and_then(|queue| queue.iter_mut().find(|q| q.id == id))
            {
                *row = old;
            }
        }
    }

    fn queue_has_other_adapter(&self, key: &str, expected_adapter: Option<&str>) -> bool {
        let Some(expected) = canonical_adapter_scope(expected_adapter) else {
            return false;
        };
        self.queues.get(key).is_some_and(|queue| {
            queue.iter().any(|item| {
                item.item_adapter()
                    .is_some_and(|actual| !actual.eq_ignore_ascii_case(&expected))
            })
        })
    }

    fn has_unresolved_dispatch_for_adapter(
        &self,
        key: &str,
        expected_adapter: Option<&str>,
    ) -> bool {
        self.in_flight
            .matching(key, expected_adapter)
            .any(InFlightPrompt::has_dispatch_uncertainty)
            || self.queues.get(key).is_some_and(|queue| {
                queue.iter().any(|item| {
                    item_matches_adapter(item, expected_adapter)
                        && matches!(
                            item.delivery_state,
                            QueuedDeliveryState::Sending | QueuedDeliveryState::Unconfirmed
                        )
                })
            })
    }

    fn oldest_codex_queue_head(
        &self,
        canonical: &str,
        legacy: &str,
    ) -> Option<&QueuedOperatorPrompt> {
        self.oldest_queue_head_among_for_adapter(&[canonical, legacy], Some(codex_route::VENDOR_ID))
    }

    fn oldest_queue_head_among_for_adapter_and_target(
        &self,
        keys: &[&str],
        expected_adapter: Option<&str>,
        target_canonical: Option<&str>,
        target_is_placeholder: bool,
        target_persona: Option<&str>,
    ) -> Option<&QueuedOperatorPrompt> {
        self.oldest_queue_head_among_for_adapter_and_target_with_foreign_pins(
            keys,
            expected_adapter,
            target_canonical,
            target_is_placeholder,
            target_persona,
            None,
        )
    }

    fn oldest_queue_head_among_for_adapter_and_target_with_foreign_pins(
        &self,
        keys: &[&str],
        expected_adapter: Option<&str>,
        target_canonical: Option<&str>,
        target_is_placeholder: bool,
        target_persona: Option<&str>,
        foreign_pinned_native_ids: Option<&BTreeSet<String>>,
    ) -> Option<&QueuedOperatorPrompt> {
        keys.iter()
            .filter_map(|key| {
                self.queue_head_for_adapter_and_target_with_foreign_pins(
                    key,
                    expected_adapter,
                    target_canonical,
                    target_is_placeholder,
                    target_persona,
                    foreign_pinned_native_ids,
                )
            })
            .min_by_key(|item| item.admission_seq)
    }

    fn oldest_queue_head_among_for_adapter(
        &self,
        keys: &[&str],
        expected_adapter: Option<&str>,
    ) -> Option<&QueuedOperatorPrompt> {
        self.oldest_queue_head_among_for_adapter_and_target(
            keys,
            expected_adapter,
            None,
            false,
            None,
        )
    }

    fn clear_transient_busy_retries_for_session(&mut self, session_key: &str) {
        let ids: Vec<String> = self
            .queues
            .iter()
            .flat_map(|(key, queue)| {
                queue
                    .iter()
                    .filter(move |item| {
                        key == session_key
                            || item.session_id == session_key
                            || item.intended_codex_thread_id.as_deref() == Some(session_key)
                    })
                    .map(|item| item.id.clone())
            })
            .collect();
        for id in ids {
            self.transient_busy_auto_retries.remove(&id);
        }
    }

    fn codex_queue_has_unconfirmed(
        &self,
        canonical: &str,
        legacy: &str,
        owned_prompt_id: Option<&str>,
    ) -> bool {
        [canonical, legacy].into_iter().any(|key| {
            self.queues.get(key).is_some_and(|queue| {
                queue.iter().any(|item| {
                    item_matches_adapter(item, Some(codex_route::VENDOR_ID))
                        && (item.delivery_state == QueuedDeliveryState::Unconfirmed
                            || (item.delivery_state == QueuedDeliveryState::Sending
                                && owned_prompt_id != Some(item.id.as_str())))
                })
            })
        })
    }

    fn next_admission_seq(&mut self) -> u64 {
        self.next_seq += 1;
        self.next_seq
    }

    fn expire_refused_claude_drafts(&mut self, now: Instant) {
        self.refused_claude_drafts.retain(|_, (_, archived_at)| {
            now.duration_since(*archived_at) < REFUSED_PROMPT_RETENTION
        });
    }

    fn archive_refused_claude_drafts(&mut self, session_key: &str) -> bool {
        self.archive_refused_claude_drafts_for_persona(session_key, None)
    }

    fn archive_refused_claude_drafts_for_persona(
        &mut self,
        session_key: &str,
        persona: Option<&str>,
    ) -> bool {
        let Some(queue) = self.queues.get_mut(session_key) else {
            return false;
        };
        let mut changed = false;
        queue.retain(|item| {
            if let Some(binding) = item.claude_binding.as_ref()
                && item.retained_as_draft
                && persona.is_none_or(|p| binding.persona_name().eq_ignore_ascii_case(p))
            {
                self.composer_hold_probes.remove(&item.id);
                self.transient_busy_auto_retries.remove(&item.id);
                self.refused_claude_drafts
                    .insert(item.id.clone(), (item.clone(), Instant::now()));
                changed = true;
                return false;
            }
            true
        });
        if queue.is_empty() {
            self.queues.remove(session_key);
        }
        changed
    }

    fn session_full(&self, session_key: &str) -> bool {
        self.queues.get(session_key).map_or(0, Vec::len)
            + usize::from(self.direct_park_reservations.contains_key(session_key))
            >= MAX_SESSION_QUEUED_PROMPTS
    }

    fn has_room(&mut self, session_key: &str) -> bool {
        self.expire_refused_claude_drafts(Instant::now());
        !self.session_full(session_key)
            && self.queues.values().map(Vec::len).sum::<usize>()
                + self.refused_claude_drafts.len()
                + self.direct_park_reservations.len()
                < MAX_HUB_QUEUED_PROMPTS
    }

    /// After `has_room` refuses: true when retained refused drafts count toward the
    /// hub-wide limit that blocks this session, so dismissing them frees room.
    fn refused_drafts_hold_room(&self, session_key: &str) -> bool {
        !self.refused_claude_drafts.is_empty() && !self.session_full(session_key)
    }

    fn remember_target(&mut self, target: Option<PromptQueueTarget>) {
        if let Some(target) = target {
            self.targets
                .entry(target.session_id.clone())
                .and_modify(|saved| saved.aliases.extend(target.aliases.iter().cloned()))
                .or_insert(target);
        }
    }

    fn enqueue(
        &mut self,
        session_key: &str,
        input: DirectPromptInput,
    ) -> (QueuedOperatorPrompt, Vec<QueuedOperatorPrompt>) {
        let admission_seq = self.next_admission_seq();
        self.enqueue_at(session_key, input, admission_seq, None)
    }

    fn enqueue_direct_prompt(
        &mut self,
        session_key: &str,
        input: DirectPromptInput,
        admission_seq: Option<u64>,
        wait_reason: Option<PromptAdmissionWaitReason>,
    ) -> Result<(QueuedOperatorPrompt, Vec<QueuedOperatorPrompt>), DirectQueueRefusal> {
        // A queued Codex prompt must carry its admission-time registration.
        if input.intended_codex_thread_id.is_some() && input.codex_registration.is_none() {
            return Err(DirectQueueRefusal::Codex(prompt_delivery::Refusal::Route));
        }
        if !self.has_room(session_key) {
            return Err(DirectQueueRefusal::Full {
                refused_drafts_hold_room: self.refused_drafts_hold_room(session_key),
            });
        }
        if !input.fits_queue() {
            return Err(DirectQueueRefusal::PromptTooLarge);
        }
        let admission_seq = admission_seq.unwrap_or_else(|| self.next_admission_seq());
        let admission = self.enqueue_at(session_key, input, admission_seq, wait_reason);
        self.commit_admission(admission)
    }

    fn commit_admission(
        &mut self,
        admission: (QueuedOperatorPrompt, Vec<QueuedOperatorPrompt>),
    ) -> Result<(QueuedOperatorPrompt, Vec<QueuedOperatorPrompt>), DirectQueueRefusal> {
        if self.checkpoint() {
            return Ok(admission);
        }
        let item = &admission.0;
        if let Some(queue) = self.queues.get_mut(&item.session_id) {
            queue.retain(|entry| entry.id != item.id);
        }
        self.refused_claude_drafts.remove(&item.id);
        Err(DirectQueueRefusal::Unavailable)
    }

    fn enqueue_at(
        &mut self,
        session_key: &str,
        input: DirectPromptInput,
        admission_seq: u64,
        wait_reason: Option<PromptAdmissionWaitReason>,
    ) -> (QueuedOperatorPrompt, Vec<QueuedOperatorPrompt>) {
        let mut item = self.make_item(session_key, input, admission_seq);
        item.admission_wait_reason = wait_reason;
        self.clear_transient_busy_retries_for_session(session_key);
        let queue = self.queues.entry(session_key.to_string()).or_default();
        let index = queue.partition_point(|pending| pending.admission_seq < admission_seq);
        queue.insert(index, item.clone());
        (item, queue.clone())
    }

    fn make_item(
        &mut self,
        session_key: &str,
        input: DirectPromptInput,
        admission_seq: u64,
    ) -> QueuedOperatorPrompt {
        self.remember_target(input.queue_target.clone());
        let now = stamp::now();
        let mut recovery_aliases = input
            .queue_target
            .as_ref()
            .map(|target| target.aliases.clone())
            .unwrap_or_default();
        if let (Some(vendor), Some(persona)) = (&input.intended_vendor, &input.persona) {
            recovery_aliases.insert(format!("{vendor}:{persona}"));
        }
        if let Some(route) = input.codex_registration.as_ref().or_else(|| {
            input
                .queue_target
                .as_ref()
                .and_then(|target| target.registration.as_ref())
        }) {
            recovery_aliases.extend(route.hosted_id.iter().cloned());
        }
        QueuedOperatorPrompt {
            id: format!("qp-{}-{admission_seq}", now.unix_millis()),
            admission_seq,
            recovery_aliases,
            session_id: session_key.to_string(),
            intended_codex_thread_id: input.intended_codex_thread_id,
            codex_registration: input.codex_registration,
            antigravity_target: input.queue_target,
            claude_terminal: input.claude_terminal,
            claude_binding: input.claude_binding,
            claude_stream: None,
            claude_invalidated: false,
            admitted_current: true,
            intended_vendor: input.intended_vendor,
            empty_id_placeholder: input.empty_id_placeholder,
            pinned_native_session: input.pinned_native_session,
            pinned_native_id: None,
            persona: input.persona,
            prompt: input.prompt,
            effective_body: input.effective_body,
            by: input.by,
            attachments: input.attachments,
            created_at: now.to_string(),
            admission_wait_reason: None,
            delivery_state: QueuedDeliveryState::Pending,
            unconfirmed_since: None,
            delivery_error: None,
            hold_reason: None,
            refusal_reason: None,
            failure_stage: None,
            codex_thread_unavailable: None,
            retained_as_draft: false,
            retries_exhausted: false,
        }
    }
}

/// Explicit ownership scope for queue, in-flight, reservation, and model-override clearing.
/// Replacing unscoped bare-persona clearing with an explicit owner prevents teardown/remodel
/// or reset of persona `P` from wiping a surviving foreign route (even on the same vendor)
/// whose native session ID or bare persona collides with a cleared key.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct QueueClearOwner<'a> {
    pub(crate) adapter: Option<&'a str>,
    pub(crate) owner_persona: Option<&'a str>,
    pub(crate) allow_same_persona_webhook: bool,
}

impl<'a> QueueClearOwner<'a> {
    #[cfg(test)]
    pub(crate) fn adapter(adapter: Option<&'a str>) -> Self {
        Self {
            adapter,
            owner_persona: None,
            allow_same_persona_webhook: false,
        }
    }

    pub(crate) fn adapter_for_persona(
        adapter: Option<&'a str>,
        owner_persona: Option<&'a str>,
    ) -> Self {
        Self {
            adapter,
            owner_persona,
            allow_same_persona_webhook: false,
        }
    }

    fn canonical(self) -> Self {
        let owner_persona = self
            .owner_persona
            .map(str::trim)
            .filter(|persona| !persona.is_empty());
        Self {
            adapter: self
                .adapter
                .map(fl_wire::identity::canonical_vendor_id)
                .filter(|adapter| !adapter.is_empty()),
            owner_persona,
            allow_same_persona_webhook: self.allow_same_persona_webhook && owner_persona.is_some(),
        }
    }

    fn is_scoped(self) -> bool {
        self.adapter.is_some() || self.owner_persona.is_some()
    }
}

fn route_is_foreign_to_owner(
    route: &fl_wire::identity::VendorRoute,
    route_persona: &str,
    owner: QueueClearOwner<'_>,
) -> bool {
    let owner = owner.canonical();
    if let Some(owner_persona) = owner.owner_persona
        && !route_persona.eq_ignore_ascii_case(owner_persona)
    {
        return true;
    }
    if let Some(owner_adapter) = owner.adapter {
        let route_adapter = fl_wire::identity::canonical_vendor_id(route.canonical_vendor());
        if route_adapter.eq_ignore_ascii_case(owner_adapter) {
            false
        } else {
            !(owner.allow_same_persona_webhook
                && owner
                    .owner_persona
                    .is_some_and(|persona| route_persona.eq_ignore_ascii_case(persona))
                && route_adapter.eq_ignore_ascii_case("webhook"))
        }
    } else {
        false
    }
}

pub(crate) fn key_has_foreign_route(
    saved_routes: &fl_wire::identity::RouteTable,
    key: &str,
    owner: QueueClearOwner<'_>,
) -> bool {
    let owner = owner.canonical();
    if !owner.is_scoped() {
        return false;
    }
    let trimmed = key.trim();
    if trimmed.is_empty() {
        return false;
    }
    saved_routes.entries.iter().any(|(route_persona, entry)| {
        (entry.route.matches_session_id(trimmed)
            || route_persona.eq_ignore_ascii_case(trimmed)
            || entry
                .hosted_id
                .as_deref()
                .is_some_and(|id| id.eq_ignore_ascii_case(trimmed)))
            && route_is_foreign_to_owner(&entry.route, route_persona, owner)
    })
}

fn key_has_foreign_same_adapter_route(
    saved_routes: &fl_wire::identity::RouteTable,
    key: &str,
    owner: QueueClearOwner<'_>,
) -> bool {
    let owner = owner.canonical();
    let (Some(owner_adapter), Some(owner_persona)) = (owner.adapter, owner.owner_persona) else {
        return false;
    };
    let trimmed = key.trim();
    if trimmed.is_empty() {
        return false;
    }
    saved_routes.entries.iter().any(|(route_persona, entry)| {
        (entry.route.matches_session_id(trimmed)
            || route_persona.eq_ignore_ascii_case(trimmed)
            || entry
                .hosted_id
                .as_deref()
                .is_some_and(|id| id.eq_ignore_ascii_case(trimmed)))
            && !route_persona.eq_ignore_ascii_case(owner_persona)
            && fl_wire::identity::canonical_vendor_id(entry.route.canonical_vendor())
                .eq_ignore_ascii_case(owner_adapter)
    })
}

fn queue_has_foreign_same_adapter_item_for_persona(
    queues: &BTreeMap<String, Vec<QueuedOperatorPrompt>>,
    key: &str,
    owner_adapter: &str,
    owner_persona: &str,
) -> bool {
    queues.get(key).is_some_and(|queue| {
        queue.iter().any(|item| {
            item.item_adapter()
                .is_some_and(|actual| actual.eq_ignore_ascii_case(owner_adapter))
                && item
                    .item_owner_persona()
                    .is_some_and(|persona| !persona.eq_ignore_ascii_case(owner_persona))
        })
    })
}

fn queue_has_foreign_same_adapter_item(
    guard: &PromptQueueState,
    key: &str,
    owner: QueueClearOwner<'_>,
) -> bool {
    let owner = owner.canonical();
    let (Some(owner_adapter), Some(owner_persona)) = (owner.adapter, owner.owner_persona) else {
        return false;
    };
    queue_has_foreign_same_adapter_item_for_persona(
        &guard.queues,
        key,
        owner_adapter,
        owner_persona,
    )
}

fn flight_has_foreign_same_adapter_persona(
    guard: &PromptQueueState,
    key: &str,
    owner: QueueClearOwner<'_>,
) -> bool {
    let owner = owner.canonical();
    let (Some(owner_adapter), Some(owner_persona)) = (owner.adapter, owner.owner_persona) else {
        return false;
    };
    guard
        .in_flight
        .iter()
        .any(|((flight_key, stored), flight)| {
            flight_key == key
                && stored
                    .as_deref()
                    .is_some_and(|actual| actual.eq_ignore_ascii_case(owner_adapter))
                && flight
                    .origin
                    .owner_persona()
                    .is_some_and(|persona| !persona.eq_ignore_ascii_case(owner_persona))
        })
}

fn queue_has_foreign_item_in_state(
    guard: &PromptQueueState,
    key: &str,
    owner: QueueClearOwner<'_>,
) -> bool {
    let owner = owner.canonical();
    guard.queues.get(key).is_some_and(|queue| {
        queue.iter().any(|item| {
            owner.owner_persona.is_some_and(|persona| {
                item.item_owner_persona()
                    .is_some_and(|ip| !ip.eq_ignore_ascii_case(persona))
            }) || owner.adapter.is_some_and(|owner_adapter| {
                item.item_adapter().is_some_and(|actual| {
                    !actual.eq_ignore_ascii_case(owner_adapter)
                        && !(owner.allow_same_persona_webhook
                            && owner.owner_persona.is_some_and(|persona| {
                                item.item_owner_persona()
                                    .is_some_and(|ip| ip.eq_ignore_ascii_case(persona))
                            })
                            && actual.eq_ignore_ascii_case("webhook"))
                })
            })
        })
    })
}

pub(crate) fn queued_item_applies_to_target_with_foreign_pins(
    item: &QueuedOperatorPrompt,
    expected_adapter: Option<&str>,
    target_canonical: Option<&str>,
    target_persona: Option<&str>,
    target_is_empty_id_placeholder: bool,
    foreign_pinned_native_ids: Option<&BTreeSet<String>>,
) -> bool {
    PromptQueueState::item_applies_to_target_with_foreign_pins(
        item,
        expected_adapter,
        target_canonical,
        target_persona,
        target_is_empty_id_placeholder,
        foreign_pinned_native_ids,
    )
}

fn owner_matches_item(
    item: &QueuedOperatorPrompt,
    owner: QueueClearOwner<'_>,
    collides: bool,
    foreign_route_owns_key: bool,
    foreign_same_adapter: bool,
    placeholder_sweep_only: bool,
) -> bool {
    let owner = owner.canonical();
    let item_persona = item.item_owner_persona();
    if let Some(persona) = owner.owner_persona {
        if item_persona.is_some_and(|p| !p.eq_ignore_ascii_case(persona)) {
            return false;
        }
        if item_persona.is_none() && (foreign_route_owns_key || foreign_same_adapter) {
            return false;
        }
    }
    if placeholder_sweep_only
        && item.pinned_native_session
        && !item_persona.is_some_and(|p| {
            owner
                .owner_persona
                .is_some_and(|op| p.eq_ignore_ascii_case(op))
        })
    {
        return false;
    }
    if let Some(owner_adapter) = owner.adapter {
        match item.item_adapter() {
            Some(actual) if actual.eq_ignore_ascii_case(owner_adapter) => true,
            Some(actual)
                if !placeholder_sweep_only
                    && owner.allow_same_persona_webhook
                    && actual.eq_ignore_ascii_case("webhook")
                    && (item_persona.is_some() || !collides) =>
            {
                true
            }
            Some(_) => false,
            None => !collides,
        }
    } else if owner.owner_persona.is_some() {
        item_persona.is_some() || !collides
    } else {
        true
    }
}

fn owner_matches_flight(
    flight_adapter: Option<&str>,
    flight: &InFlightPrompt,
    owner: QueueClearOwner<'_>,
    collides: bool,
    foreign_route_owns_key: bool,
    foreign_same_adapter_owns_key: bool,
    placeholder_sweep_only: bool,
) -> bool {
    let owner = owner.canonical();
    if let (Some(owner_persona), Some(flight_persona)) =
        (owner.owner_persona, flight.origin.owner_persona())
        && !flight_persona.eq_ignore_ascii_case(owner_persona)
    {
        return false;
    }
    if placeholder_sweep_only {
        if flight.origin.is_concrete() {
            return false;
        }
        if let Some(owner_persona) = owner.owner_persona
            && !flight.origin.matches_placeholder_owner(owner_persona)
        {
            return false;
        }
    }
    if let Some(owner_adapter) = owner.adapter {
        match flight_adapter {
            Some(actual) if actual.eq_ignore_ascii_case(owner_adapter) => {
                let explicit_owner_match = owner.owner_persona.is_some_and(|op| {
                    flight
                        .origin
                        .owner_persona()
                        .is_some_and(|fp| fp.eq_ignore_ascii_case(op))
                });
                explicit_owner_match
                    || !(owner.owner_persona.is_some() && foreign_same_adapter_owns_key)
            }
            Some(actual)
                if !placeholder_sweep_only
                    && owner.allow_same_persona_webhook
                    && !foreign_route_owns_key
                    && actual.eq_ignore_ascii_case("webhook") =>
            {
                true
            }
            Some(_) => false,
            None => !placeholder_sweep_only && !collides && !foreign_route_owns_key,
        }
    } else if owner.owner_persona.is_some() {
        !collides && !foreign_route_owns_key
    } else {
        true
    }
}

fn item_matches_placeholder_owner(
    item: &QueuedOperatorPrompt,
    adapter: &str,
    persona: &str,
) -> bool {
    if !item.empty_id_placeholder {
        return false;
    }
    if !item
        .item_adapter()
        .is_some_and(|actual| actual.eq_ignore_ascii_case(adapter))
    {
        return false;
    }
    match item
        .persona
        .as_deref()
        .map(str::trim)
        .filter(|p| !p.is_empty())
    {
        Some(item_persona) => item_persona.eq_ignore_ascii_case(persona),
        None => {
            crate::lifecycle::matches_route_placeholder(adapter, Some(persona), &item.session_id)
        }
    }
}

/// `true` when `session_id` names a concrete native session target rather than an empty string,
/// a hosted `{vendor}:{persona}` alias, an unconfirmed bare persona name, or an empty-id
/// `{vendor}-{persona}` discovery placeholder.
///
/// When `confirmed_concrete_route` is `true` (the caller already proved `session_id` came from a
/// live concrete non-empty-ID route where `route.session_identity().is_some()`), a concrete
/// native session ID that literally equals `persona` or `{vendor}-{persona}` is accepted.
pub(crate) fn is_concrete_native_target_with_route_proof(
    adapter: Option<&str>,
    persona: Option<&str>,
    session_id: &str,
    confirmed_concrete_route: bool,
) -> bool {
    let trimmed = session_id.trim();
    !trimmed.is_empty()
        && fl_wire::identity::parse_hosted_identity(trimmed).is_err()
        && (confirmed_concrete_route
            || (!persona.is_some_and(|p| p.eq_ignore_ascii_case(trimmed))
                && !adapter.is_some_and(|adapter| {
                    crate::lifecycle::matches_route_placeholder(adapter, persona, trimmed)
                })))
}

pub(crate) fn explicit_requested_adapter(requested: &str) -> Option<String> {
    if let Ok((vendor, _)) = fl_wire::identity::parse_hosted_identity(requested) {
        return Some(vendor);
    }
    let trimmed = requested.trim();
    if trimmed
        .strip_prefix(codex_route::LEGACY_SESSION_ID_PREFIX)
        .is_some_and(|native| uuid::Uuid::parse_str(native).is_ok())
    {
        return Some(codex_route::VENDOR_ID.to_owned());
    }
    None
}

pub(crate) fn item_matches_adapter(
    item: &QueuedOperatorPrompt,
    expected_adapter: Option<&str>,
) -> bool {
    item_matches_adapter_with_unscoped(item, expected_adapter, true)
}

pub(crate) fn item_matches_adapter_with_unscoped(
    item: &QueuedOperatorPrompt,
    expected_adapter: Option<&str>,
    allow_unscoped: bool,
) -> bool {
    let Some(expected) = expected_adapter.map(fl_wire::identity::canonical_vendor_id) else {
        return true;
    };
    match item.item_adapter() {
        Some(actual) => actual.eq_ignore_ascii_case(expected),
        None => allow_unscoped,
    }
}

#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct QueueDestinationScope<'a> {
    pub canonical_id: Option<&'a str>,
    pub owner_persona: Option<&'a str>,
    pub is_empty_id_placeholder: bool,
    pub confirmed_concrete_route: bool,
    pub foreign_pinned_native_ids: Option<&'a BTreeSet<String>>,
}

#[derive(Debug, Clone, Copy)]
pub(crate) enum ClaimConcretePersona<'a> {
    FallbackToItem,
    Resolved(Option<&'a str>),
}

pub(crate) fn item_matches_queue_request(
    item: &QueuedOperatorPrompt,
    requested: &str,
    resolved_adapter: Option<&str>,
    requested_is_persona: bool,
    has_collision: bool,
    is_ambiguous: bool,
    scope: QueueDestinationScope<'_>,
) -> bool {
    if is_ambiguous {
        return !requested_is_persona && !item.retained_as_draft;
    }
    let allow_unscoped = !has_collision;
    let parsed_hosted = fl_wire::identity::parse_hosted_identity(requested).ok();
    let trimmed = requested.trim();
    let canonical = scope
        .canonical_id
        .map(str::trim)
        .filter(|id| !id.is_empty());
    let bare_old_native_key = parsed_hosted.is_none()
        && item.session_id == trimmed
        && canonical.is_some_and(|c| c != trimmed);
    let explicit_adapter = explicit_requested_adapter(requested);
    let item_persona = item
        .claude_binding
        .as_ref()
        .map(|binding| binding.persona_name())
        .or(item.persona.as_deref());
    let base_matches = if let Some((vendor, req_persona)) = parsed_hosted.as_ref() {
        if !item_matches_adapter_with_unscoped(item, Some(vendor), allow_unscoped) {
            false
        } else if item.retained_as_draft
            && let Some(binding) = item.claude_binding.as_ref()
        {
            binding.persona_name().eq_ignore_ascii_case(req_persona)
        } else {
            true
        }
    } else if requested_is_persona {
        if item.retained_as_draft {
            if !item_matches_adapter_with_unscoped(item, resolved_adapter, allow_unscoped) {
                false
            } else if let Some(item_persona) = item_persona {
                item_persona.eq_ignore_ascii_case(trimmed)
            } else {
                true
            }
        } else if has_collision {
            item_matches_adapter_with_unscoped(item, resolved_adapter, false)
        } else if scope.confirmed_concrete_route
            && !item.empty_id_placeholder
            && !bare_old_native_key
        {
            item_matches_adapter_with_unscoped(item, resolved_adapter, allow_unscoped)
        } else if let Some(item_persona) = item_persona {
            if item_persona.eq_ignore_ascii_case(trimmed) {
                true
            } else if !item_persona.eq_ignore_ascii_case(&item.session_id) {
                false
            } else {
                item_matches_adapter_with_unscoped(item, resolved_adapter, allow_unscoped)
            }
        } else {
            item_matches_adapter_with_unscoped(item, resolved_adapter, allow_unscoped)
        }
    } else if trimmed
        .strip_prefix(codex_route::LEGACY_SESSION_ID_PREFIX)
        .is_some_and(|native| uuid::Uuid::parse_str(native).is_ok())
    {
        item_matches_adapter_with_unscoped(item, Some(codex_route::VENDOR_ID), allow_unscoped)
    } else if item.retained_as_draft || has_collision {
        item_matches_adapter_with_unscoped(item, resolved_adapter, allow_unscoped)
    } else {
        true
    };
    if !base_matches || item.retained_as_draft {
        return base_matches;
    }
    let enforce_resolved_adapter = parsed_hosted.is_some()
        || explicit_adapter.is_some()
        || has_collision
        || (requested_is_persona
            && !item_persona.is_some_and(|persona| persona.eq_ignore_ascii_case(trimmed)));
    let scope_adapter = if enforce_resolved_adapter {
        resolved_adapter.or(explicit_adapter.as_deref())
    } else {
        None
    };
    let target_persona = parsed_hosted
        .as_ref()
        .map(|(_, persona)| persona.as_str())
        .or(scope.owner_persona)
        .map(str::trim)
        .filter(|p| !p.is_empty());
    let bare_exact_concrete_pin = parsed_hosted.is_none()
        && !requested_is_persona
        && !item.empty_id_placeholder
        && item.explicit_pinned_destination() == Some(trimmed);
    if bare_exact_concrete_pin {
        return item_matches_adapter(item, scope_adapter);
    }
    if scope.is_empty_id_placeholder || scope.confirmed_concrete_route || target_persona.is_some() {
        let target_canonical = (scope.confirmed_concrete_route && !bare_old_native_key)
            .then_some(canonical)
            .flatten();
        if !PromptQueueState::item_applies_to_target_with_foreign_pins(
            item,
            scope_adapter,
            target_canonical,
            target_persona,
            scope.is_empty_id_placeholder,
            scope.foreign_pinned_native_ids,
        ) {
            return false;
        }
    }
    true
}

/// Multiplexed WebSocket frame envelope on `/ws/v1` and `/api/v1/stream` (spec §4.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HubWsFrame {
    pub channel: String,
    pub event: String,
    #[serde(default)]
    pub data: Value,
}

/// Configuration for [`HubState`] and the `fl hub serve` daemon (spec §2.1).
#[derive(Debug, Clone)]
pub struct HubServerConfig {
    pub listen: String,
    pub store_path: PathBuf,
    pub repo_root: PathBuf,
    pub ui_dir: Option<PathBuf>,
    pub owner_login: String,
    /// The GitHub accounts whose reviews may carry an agent marker when
    /// `POST /api/v1/prs/:n/merge` checks the reviews it reads from GitHub (`[github] reviewer_ids`
    /// and `reviewer_logins`; the Reviewer App's user id by default).
    pub reviewer_apps: ReviewerApps,
    /// The GitHub repositories and credentials the Hub reads pull requests from and merges
    /// through. Empty: the Hub refuses to merge (see [`github_pr`]).
    pub github: github_pr::HubGithub,
    pub owner_token: Option<String>,
    pub peer_token: Option<String>,
    pub trust_tailscale_headers: bool,
    pub enable_terminal: bool,
    pub session_ttl_secs: u64,
    pub home_override: Option<PathBuf>,
}

impl Default for HubServerConfig {
    fn default() -> Self {
        Self {
            listen: DEFAULT_HUB_LISTEN.to_string(),
            store_path: PathBuf::from(".fl/store.redb"),
            repo_root: std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")),
            ui_dir: None,
            owner_login: DEFAULT_OWNER_LOGIN.to_string(),
            reviewer_apps: ReviewerApps::default(),
            github: github_pr::HubGithub::default(),
            owner_token: None,
            peer_token: None,
            trust_tailscale_headers: false,
            enable_terminal: true,
            session_ttl_secs: DEFAULT_SESSION_TTL_SECS,
            home_override: None,
        }
    }
}

/// Shared Hub server state holding configuration, [`AuthManager`], on-demand `AnyStore`
/// access (so CLI commands like `fl hub pair` can concurrently access the `.redb` file),
/// and the live [`HubWsFrame`] broadcast channel.
#[derive(Debug, Clone)]
pub struct HubState {
    pub config: HubServerConfig,
    pub auth: AuthManager,
    pub ws_tx: broadcast::Sender<HubWsFrame>,
    store_lock: Arc<Mutex<()>>,
    balance_apply_lock: Arc<Mutex<()>>,
    /// One lock per per-project store file (see [`HubState::open_project_store_at`]).
    path_locks: Arc<Mutex<HashMap<PathBuf, Arc<PathLock>>>>,
    prompt_queues: Arc<Mutex<PromptQueueState>>,
    pub(crate) queue_epoch: uuid::Uuid,
    model_overrides: Arc<Mutex<BTreeMap<String, session_actions::ModelOverride>>>,
    /// Login throttling and passkey challenges, in memory only.
    login_guard: Arc<operators::LoginGuard>,
    /// One runtime probe at a time, and the last result (see [`runtime_matrix::ProbeGate`]).
    probe_gate: Arc<runtime_matrix::ProbeGate>,
    /// One CLI update at a time (see [`runtime_update::UpdateGate`]).
    update_gate: Arc<runtime_update::UpdateGate>,
    /// Recent vendor quota readings (see [`runtime_matrix::QuotaCache`]).
    quota_cache: Arc<runtime_matrix::QuotaCache>,
    /// The engine every store this hub opens uses. `None` (always, outside tests) lets the path and
    /// `FL_STORE_BACKEND` choose; a test sets it instead of changing the process environment.
    pub(crate) store_backend: Option<fl_store::BackendKind>,
    /// A few read-only handles on the code vector sidecar, so a code search does not open the
    /// sidecar again every time. They never create or write it.
    pub(crate) code_sidecars: Arc<fl_store::CodeSidecarCache>,
    /// Set while an attachment sweep runs, so only one runs at a time (see [`attachments`]).
    pub(crate) attachment_sweep_running: Arc<AtomicBool>,
    /// Notices already sent for a pull request commit (see [`pr_feedback`]).
    pub(crate) pr_feedback: Arc<Mutex<fl_github::PrFeedbackPoller>>,
    /// Set while a pull-request feedback poll runs, so two ticks do not double-send.
    pub(crate) pr_feedback_running: Arc<AtomicBool>,
    /// The discovery store snapshot (agent names and every attempt row) the read-only discovery
    /// endpoints share for [`DISCOVERY_SNAPSHOT_TTL`], keyed by the store path. Any request
    /// other than a `GET` or `HEAD` drops it (see [`api::handle_http_request`]).
    pub(crate) discovery_snapshots:
        Arc<discovery::TtlCache<PathBuf, discovery::DiscoveryStoreSnapshot>>,
    /// The `/api/v1/watch/*` store reads, shared for [`watch_api::WATCH_SNAPSHOT_TTL`] and
    /// dropped with [`HubState::discovery_snapshots`] (see [`watch_api`]).
    pub(crate) watch_caches: Arc<watch_api::WatchCaches>,
    /// The MCP catalog endpoints' sync gate and settings (see [`mcp_api`]).
    pub(crate) mcp: Arc<mcp_api::McpHub>,
    /// What `fl hub serve` told the hub about its credential sources (see [`vault_consumers_api`]).
    pub(crate) vault_consumers: Arc<Mutex<Option<Arc<VaultConsumerConfig>>>>,
    /// Configured wire daemon socket path (from `fl hub serve`), if any.
    pub(crate) wire_socket: Arc<Mutex<Option<PathBuf>>>,
    /// Route table selected by the Wire CLI's daemon path policy.
    pub(crate) wire_routes_path: Option<PathBuf>,
    /// The ONE persistent gate-governor store shared by every hub governed
    /// gate path, built lazily on first use (see [`GateGovernorStoreCache`]).
    pub(crate) gate_governor_store: GateGovernorStoreCache,
    pub(crate) hosted_blocker_evidence: Arc<lifecycle::blockers::PromptExitEvidence>,
    native_menu_views: Arc<api::native_menu::Views>,
    /// The last vendor catalog answers and the running adapter calls (see [`vendors_api`]).
    pub(crate) vendor_catalogs: Arc<vendors_api::CatalogCache>,
}

/// Lazily-built single [`fl_store::PersistentGovernorStore`] shared by all
/// hub governed gate paths. A failed build is not cached, so a later
/// request retries; a successful build is reused for the hub's lifetime.
#[derive(Clone, Default)]
pub(crate) struct GateGovernorStoreCache {
    inner: Arc<Mutex<Option<Arc<fl_store::PersistentGovernorStore>>>>,
}

impl std::fmt::Debug for GateGovernorStoreCache {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("GateGovernorStoreCache(..)")
    }
}

impl GateGovernorStoreCache {
    pub(crate) fn get_or_try_init(
        &self,
        init: impl FnOnce() -> Result<Arc<fl_store::PersistentGovernorStore>, ()>,
    ) -> Result<Arc<fl_store::PersistentGovernorStore>, ()> {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(store) = &*guard {
            return Ok(Arc::clone(store));
        }
        let store = init()?;
        *guard = Some(Arc::clone(&store));
        Ok(store)
    }
}

/// How long the read-only discovery endpoints reuse one store snapshot. A snapshot costs
/// `2 + projects` store reads, each an RPC on a remote store, and FerroDeck polls several of
/// these endpoints together.
pub(crate) const DISCOVERY_SNAPSHOT_TTL: Duration = Duration::from_secs(2);

/// How long a per-project open may take in all: the wait for the file's in-process lock plus
/// the wait for another process (the CLI) that holds the `.redb` file.
const PROJECT_OPEN_BUDGET: Duration = Duration::from_secs(2);
/// Pause between tries on a file another process holds; the same as the store's own (`fl_store::StoreOptions::retries`).
const PROJECT_OPEN_RETRY: Duration = Duration::from_millis(15);

/// Retry budget for external redb contention during a Hub-wide open. A single
/// backend open may still have to connect to a server or migrate a legacy store.
const HUB_STORE_OPEN_BUDGET: Duration = Duration::from_secs(3);
const HUB_STORE_OPEN_RETRY: Duration = Duration::from_millis(15);

#[cfg(test)]
thread_local! {
    static HUB_STORE_RETRY_OBSERVER: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
        const { std::cell::RefCell::new(None) };
}

fn pause_hub_store_retry(duration: Duration) {
    #[cfg(test)]
    HUB_STORE_RETRY_OBSERVER.with(|observer| {
        let observe = observer.take();
        if let Some(observe) = observe {
            observe();
        }
    });
    std::thread::sleep(duration);
}

/// An in-process lock for one store file that a waiter can give up on: redb opens a file
/// exclusively within a process, so two requests for one project must take turns, and a request
/// must not wait forever behind a long one.
#[derive(Debug, Default)]
struct PathLock {
    held: Mutex<bool>,
    freed: Condvar,
}

/// Why a per-project store could not be opened in time.
#[derive(Debug)]
pub enum ProjectOpenError {
    /// Another request on this project, or another process, held the file for the whole wait.
    Busy,
    /// The open failed for another reason.
    Store(StoreError),
}

/// A per-project [`AnyStore`] together with that file's [`PathLock`]. Holding it blocks other
/// requests for the same file and nothing else.
pub struct ProjectStoreGuard {
    store: Option<AnyStore>,
    lock: Arc<PathLock>,
}

impl Deref for ProjectStoreGuard {
    type Target = AnyStore;

    fn deref(&self) -> &AnyStore {
        self.store
            .as_ref()
            .expect("store present while guard is alive")
    }
}

impl Drop for ProjectStoreGuard {
    fn drop(&mut self) {
        // Release the redb file lock before the path lock lets the next request in.
        self.store.take();
        *self.lock.held.lock().unwrap_or_else(|e| e.into_inner()) = false;
        self.lock.freed.notify_one();
    }
}

/// Whether `err` is redb saying another holder has the file, the case the store open
/// retries. (FerroStore is multi-process safe and never reports it.)
fn is_file_busy(err: &StoreError) -> bool {
    let StoreError::Unreachable { cause, .. } = err else {
        return false;
    };
    cause.contains("Database already open") || cause.contains("Cannot acquire lock")
}

/// RAII guard holding a [`AnyStore`] together with the `store_lock` mutex for
/// the store's whole lifetime, so concurrent in-process opens are serialized.
pub struct HubStoreGuard<'a> {
    store: Option<AnyStore>,
    _guard: Option<std::sync::MutexGuard<'a, ()>>,
}

impl Deref for HubStoreGuard<'_> {
    type Target = AnyStore;

    fn deref(&self) -> &AnyStore {
        self.store
            .as_ref()
            .expect("store present while guard is alive")
    }
}

impl Drop for HubStoreGuard<'_> {
    fn drop(&mut self) {
        // Release the redb file lock before the mutex guard unlocks.
        self.store.take();
    }
}

/// Serialize each open attempt and the lifetime of a successfully opened store.
/// Between attempts, another Hub operation may use the store lock.
fn open_with_hub_store_lock<'a, OpenError, Error>(
    lock: impl Fn() -> Result<std::sync::MutexGuard<'a, ()>, Error>,
    open: impl Fn() -> Result<AnyStore, OpenError>,
    is_busy: impl Fn(&OpenError) -> bool,
) -> Result<HubStoreGuard<'a>, Error>
where
    Error: From<OpenError>,
{
    let mut guard = lock()?;
    let deadline = Instant::now() + HUB_STORE_OPEN_BUDGET;
    loop {
        let error = match open() {
            Ok(store) => {
                return Ok(HubStoreGuard {
                    store: Some(store),
                    _guard: Some(guard),
                });
            }
            Err(error) => error,
        };
        drop(guard);
        let remaining = deadline.saturating_duration_since(Instant::now());
        if !is_busy(&error) || remaining.is_zero() {
            return Err(error.into());
        }
        pause_hub_store_retry(HUB_STORE_OPEN_RETRY.min(remaining));
        if Instant::now() >= deadline {
            return Err(error.into());
        }
        guard = lock()?;
        // The in-process lock can wait behind an operation that already has a store.
        if Instant::now() >= deadline {
            return Err(error.into());
        }
    }
}

impl HubState {
    pub fn new(config: HubServerConfig) -> Self {
        let auth = AuthManager::new(
            config.owner_login.clone(),
            config.owner_token.clone(),
            config.peer_token.clone(),
            config.trust_tailscale_headers,
            config.session_ttl_secs,
        );
        let (ws_tx, _rx) = broadcast::channel(256);
        let prompt_queues = Arc::new(Mutex::new(PromptQueueState::recover(&config.store_path)));
        Self {
            config,
            auth,
            ws_tx,
            store_lock: Arc::new(Mutex::new(())),
            balance_apply_lock: Arc::new(Mutex::new(())),
            path_locks: Arc::new(Mutex::new(HashMap::new())),
            prompt_queues,
            queue_epoch: uuid::Uuid::now_v7(),
            model_overrides: Arc::new(Mutex::new(BTreeMap::new())),
            login_guard: Arc::new(operators::LoginGuard::default()),
            probe_gate: Arc::new(runtime_matrix::ProbeGate::default()),
            update_gate: Arc::new(runtime_update::UpdateGate::default()),
            quota_cache: Arc::default(),
            store_backend: None,
            code_sidecars: Arc::new(fl_store::CodeSidecarCache::default()),
            attachment_sweep_running: Arc::new(AtomicBool::new(false)),
            pr_feedback: Arc::new(Mutex::new(fl_github::PrFeedbackPoller::default())),
            pr_feedback_running: Arc::new(AtomicBool::new(false)),
            discovery_snapshots: Arc::new(discovery::TtlCache::new(DISCOVERY_SNAPSHOT_TTL)),
            watch_caches: Arc::new(watch_api::WatchCaches::default()),
            mcp: Arc::default(),
            vault_consumers: Arc::default(),
            wire_socket: Arc::new(Mutex::new(None)),
            wire_routes_path: None,
            gate_governor_store: GateGovernorStoreCache::default(),
            hosted_blocker_evidence: Arc::default(),
            native_menu_views: Arc::default(),
            vendor_catalogs: Arc::default(),
        }
    }

    pub(crate) fn route_files(&self) -> discovery::RouteFiles<'_> {
        discovery::RouteFiles {
            home_override: self.config.home_override.as_deref(),
            primary_override: self.wire_routes_path.as_deref(),
            socket: Some(&self.wire_socket),
        }
    }

    pub fn set_wire_socket(&self, socket: Option<PathBuf>) {
        *self.wire_socket.lock().unwrap_or_else(|e| e.into_inner()) = socket;
    }

    pub fn resolve_wire_socket_path(&self) -> PathBuf {
        let configured = self
            .wire_socket
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let explicit_db = (cfg!(test) || self.config.home_override.is_some())
            .then_some(self.config.store_path.as_path());
        fl_wire::daemon::resolve_socket_path(None, configured.as_deref(), explicit_db)
    }

    /// Sets how the MCP endpoints find this machine's `[[mcp]]` switches for a project
    /// directory (see [`mcp_api`]). Without it the catalog's team defaults apply.
    pub fn set_mcp_switches<F>(&self, resolver: F)
    where
        F: Fn(&Path) -> Result<fl_mcp::sync::Switches, String> + Send + Sync + 'static,
    {
        self.mcp.set_switches(Arc::new(resolver));
    }

    /// Tells the hub which sources its credentials are configured to come from, for
    /// `GET /api/v1/gate/vault-consumers` (see [`vault_consumers_api`]). Without it the
    /// configuration-derived consumers report `unknown`.
    pub fn set_vault_consumer_config(&self, config: VaultConsumerConfig) {
        *self
            .vault_consumers
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = Some(Arc::new(config));
    }

    /// The discovery snapshot for a read-only endpoint: shared for [`DISCOVERY_SNAPSHOT_TTL`],
    /// so it can lag a write made outside the hub (the CLI) by that long. A request that acts
    /// on a session (prompt, queue drain, busy check) uses a fresh snapshot instead.
    pub fn cached_discovery_snapshot(
        &self,
    ) -> Result<discovery::DiscoveryStoreSnapshot, StoreError> {
        self.discovery_snapshots
            .get_or_load(self.config.store_path.clone(), Instant::now, || {
                self.open_store()
                    .map(|store| discovery::snapshot_discovery_store(&store))
            })
    }

    /// Remember the model an operator chose. `key` is the discovered session id when discovery
    /// lists the session, else the lowercased persona: [`session_actions::apply_model_overrides`]
    /// matches a summary on its id first and its persona second, so either key applies. The map
    /// is in memory only: it is lost when the hub restarts, after which discovery reports what
    /// the vendor session itself says, and an override is dropped by
    /// [`HubState::clear_session_model_override`] when its session is cleared, reforged,
    /// spun up again or torn down. `GET /api/v1/sessions` overlays it on every summary.
    pub fn set_session_model_override(
        &self,
        session_id: &str,
        model_override: session_actions::ModelOverride,
    ) {
        let mut guard = self
            .model_overrides
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        guard.insert(session_id.to_string(), model_override);
    }

    /// Drop the override recorded under `key`, or under its lowercased form (the persona key).
    /// A session that is cleared, reforged, spun up or torn down no longer runs the model the
    /// operator chose for its previous run, so the override must not mask what it reports now.
    pub fn clear_session_model_override(&self, key: &str) {
        let mut guard = self
            .model_overrides
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        guard.remove(key);
        guard.remove(&key.to_ascii_lowercase());
    }

    pub fn session_model_override(
        &self,
        session_id: &str,
    ) -> Option<session_actions::ModelOverride> {
        let guard = self
            .model_overrides
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        guard.get(session_id).cloned()
    }

    /// Session summaries with the in-memory model overrides applied. An override the vendor has
    /// superseded (see [`session_actions::apply_model_overrides`]) is removed on the way.
    pub fn with_model_overrides(
        &self,
        mut sessions: Vec<DiscoveredSessionSummary>,
    ) -> Vec<DiscoveredSessionSummary> {
        let mut guard = self
            .model_overrides
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        session_actions::apply_model_overrides(&mut sessions, &mut guard);
        sessions
    }

    /// Resolve only queue ownership. Ambiguous aliases must never bypass a retained fence.
    pub(crate) fn prompt_queue_target(&self, raw: &str) -> Result<Option<PromptQueueTarget>, ()> {
        let mut guard = self.prompt_queues.lock().unwrap_or_else(|e| e.into_inner());
        let PromptQueueState {
            targets,
            queues,
            in_flight,
            active_queue_sends,
            ..
        } = &mut *guard;
        targets.retain(|key, _| {
            in_flight.contains_any(key)
                || active_queue_sends.contains_any(key)
                || queues.get(key).is_some_and(|q| !q.is_empty())
        });
        if let Some(target) = targets.get(raw) {
            return Ok(Some(target.clone()));
        }
        let mut found = targets
            .values()
            .filter(|target| target.aliases.contains(raw));
        let first = found.next().cloned();
        if found.next().is_some() {
            return Err(());
        }
        Ok(first)
    }

    /// Forget the in-flight marker for `session_key`, so the session no longer reads as busy
    /// because of a prompt the operator just interrupted. Queued prompts stay queued.
    pub fn clear_session_in_flight(&self, session_key: &str) {
        self.clear_session_in_flight_for_adapter(session_key, None);
    }

    pub(crate) fn clear_session_in_flight_for_adapter(
        &self,
        session_key: &str,
        expected_adapter: Option<&str>,
    ) {
        let mut guard = self.prompt_queues.lock().unwrap_or_else(|e| e.into_inner());
        guard.in_flight.remove_for(session_key, expected_adapter);
        guard.clear_transient_busy_retries_for_session(session_key);
    }

    pub(crate) fn clear_session_in_flight_for_adapter_in_lane(
        &self,
        session_key: &str,
        expected_adapter: Option<&str>,
        target_lane: FlightLane,
        owner_persona: Option<&str>,
        allow_clear_unscoped: bool,
    ) {
        let mut guard = self.prompt_queues.lock().unwrap_or_else(|e| e.into_inner());
        guard.in_flight.remove_for_target(
            session_key,
            expected_adapter,
            target_lane,
            owner_persona,
            allow_clear_unscoped,
        );
        guard.clear_transient_busy_retries_for_session(session_key);
    }

    pub(crate) fn queue_available(&self) -> bool {
        self.prompt_queues
            .lock()
            .is_ok_and(|queue| queue.queue_available())
    }

    pub fn session_queue(&self, session_key: &str) -> Vec<QueuedOperatorPrompt> {
        let Ok(guard) = self.prompt_queues.lock() else {
            return Vec::new();
        };
        guard.queues.get(session_key).cloned().unwrap_or_default()
    }

    #[cfg(test)]
    pub(crate) fn codex_queue_view(&self, canonical: &str, legacy: &str) -> CodexQueueView {
        self.codex_queue_projection(canonical, legacy, false, false, None, None)
    }

    pub(crate) fn codex_queue_view_for_collision(
        &self,
        canonical: &str,
        legacy: &str,
        has_collision: bool,
    ) -> CodexQueueView {
        self.codex_queue_projection(canonical, legacy, has_collision, false, None, None)
    }

    pub(crate) fn codex_queue_view_with_drafts(
        &self,
        canonical: &str,
        legacy: &str,
        has_collision: bool,
        draft_persona: Option<&str>,
        draft_adapter: Option<&str>,
    ) -> CodexQueueView {
        self.codex_queue_projection(
            canonical,
            legacy,
            has_collision,
            true,
            draft_persona,
            draft_adapter,
        )
    }

    fn codex_queue_projection(
        &self,
        canonical: &str,
        legacy: &str,
        has_collision: bool,
        include_refused_drafts: bool,
        draft_persona: Option<&str>,
        draft_adapter: Option<&str>,
    ) -> CodexQueueView {
        let mut guard = self.prompt_queues.lock().unwrap_or_else(|e| e.into_inner());
        let keys = [canonical, legacy];
        let codex_scope = Some(codex_route::VENDOR_ID);
        let multi_adapter_queue = keys.into_iter().any(|key| {
            guard.queues.get(key).is_some_and(|items| {
                let mut first_adapter: Option<&str> = None;
                for item in items {
                    if let Some(adapter) = item.item_adapter() {
                        match first_adapter {
                            None => first_adapter = Some(adapter),
                            Some(first) if !first.eq_ignore_ascii_case(adapter) => return true,
                            _ => {}
                        }
                    }
                }
                first_adapter
                    .is_some_and(|first| !first.eq_ignore_ascii_case(codex_route::VENDOR_ID))
            })
        });
        let allow_unscoped = !has_collision && !multi_adapter_queue;
        let mut queue: Vec<_> = keys
            .into_iter()
            .filter_map(|key| guard.queues.get(key))
            .flatten()
            .filter(|item| item_matches_adapter_with_unscoped(item, codex_scope, allow_unscoped))
            .cloned()
            .collect();
        queue.sort_by_key(|item| item.admission_seq);

        let in_flight_unconfirmed = keys.into_iter().any(|key| {
            guard
                .in_flight
                .matching_in_lane(key, codex_scope, FlightLane::Concrete)
                .any(|flight| {
                    flight.require_observed_completion && flight.codex_completion.is_none()
                })
        }) || queue
            .iter()
            .any(|item| item.delivery_state == QueuedDeliveryState::Unconfirmed);
        let is_busy = in_flight_unconfirmed
            || keys.into_iter().any(|key| {
                guard
                    .in_flight
                    .has_matching_in_lane(key, codex_scope, FlightLane::Concrete)
                    || guard.active_queue_sends.blocks(key, codex_scope)
            })
            || queue
                .iter()
                .any(|item| item.delivery_state == QueuedDeliveryState::Sending);
        if include_refused_drafts {
            guard.expire_refused_claude_drafts(Instant::now());
            queue.extend(Self::matching_refused_claude_drafts(
                &guard,
                canonical,
                draft_persona,
                draft_adapter,
            ));
        }
        CodexQueueView {
            queue,
            is_busy,
            in_flight_unconfirmed,
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn find_queued_prompt(
        &self,
        canonical: &str,
        requested: &str,
        codex_legacy: Option<&str>,
        resolved_adapter: Option<&str>,
        requested_is_persona: bool,
        has_collision: bool,
        scope: QueueDestinationScope<'_>,
        prompt_id: &str,
    ) -> Option<QueuedOperatorPrompt> {
        let guard = self.prompt_queues.lock().unwrap_or_else(|e| e.into_inner());
        let direct = [Some(canonical), Some(requested), codex_legacy]
            .into_iter()
            .flatten()
            .filter_map(|key| guard.queues.get(key))
            .flatten()
            .find(|item| {
                item.id == prompt_id
                    && item_matches_queue_request(
                        item,
                        requested,
                        resolved_adapter,
                        requested_is_persona,
                        has_collision,
                        false,
                        scope,
                    )
            });
        if let Some(item) = direct {
            return Some(item.clone());
        }
        if scope.is_empty_id_placeholder {
            return None;
        }
        guard
            .queues
            .iter()
            .filter(|(key, _)| {
                let key = key.as_str();
                key != canonical && key != requested && codex_legacy != Some(key)
            })
            .flat_map(|(_, items)| items.iter())
            .find(|item| {
                item.id == prompt_id
                    && item.pinned_native_id.as_deref() == Some(canonical)
                    && item_matches_queue_request(
                        item,
                        requested,
                        resolved_adapter,
                        requested_is_persona,
                        has_collision,
                        false,
                        scope,
                    )
            })
            .cloned()
    }

    pub(crate) fn has_unscoped_queued_prompt(
        &self,
        canonical: &str,
        requested: &str,
        codex_legacy: Option<&str>,
        prompt_id: &str,
    ) -> bool {
        let guard = self.prompt_queues.lock().unwrap_or_else(|e| e.into_inner());
        [Some(canonical), Some(requested), codex_legacy]
            .into_iter()
            .flatten()
            .filter_map(|key| guard.queues.get(key))
            .flatten()
            .any(|item| item.id == prompt_id && item.item_adapter().is_none())
    }

    pub(crate) fn find_unscoped_queued_prompt(
        &self,
        canonical: &str,
        prompt_id: &str,
    ) -> Option<QueuedOperatorPrompt> {
        let guard = self.prompt_queues.lock().unwrap_or_else(|e| e.into_inner());
        guard
            .queues
            .get(canonical)?
            .iter()
            .find(|item| {
                item.session_id == canonical
                    && item.id == prompt_id
                    && item.item_adapter().is_none()
            })
            .cloned()
    }

    #[cfg(test)]
    pub(crate) fn session_prompt_queue_view(
        &self,
        session_key: &str,
        persona: Option<&str>,
        include_refused_drafts: bool,
    ) -> Vec<QueuedOperatorPrompt> {
        self.session_prompt_queue_view_for_request(
            session_key,
            session_key,
            persona,
            include_refused_drafts,
            None,
            false,
            false,
            false,
            QueueDestinationScope::default(),
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn session_prompt_queue_view_for_request(
        &self,
        session_key: &str,
        requested: &str,
        persona: Option<&str>,
        include_refused_drafts: bool,
        resolved_adapter: Option<&str>,
        requested_is_persona: bool,
        has_collision: bool,
        is_ambiguous: bool,
        scope: QueueDestinationScope<'_>,
    ) -> Vec<QueuedOperatorPrompt> {
        let mut guard = self.prompt_queues.lock().unwrap_or_else(|e| e.into_inner());
        guard.expire_refused_claude_drafts(Instant::now());
        let mut queue: Vec<_> = guard
            .queues
            .get(session_key)
            .into_iter()
            .flatten()
            .filter(|item| {
                item_matches_queue_request(
                    item,
                    requested,
                    resolved_adapter,
                    requested_is_persona,
                    has_collision,
                    is_ambiguous,
                    scope,
                )
            })
            .cloned()
            .collect();
        if !is_ambiguous && !scope.is_empty_id_placeholder {
            let pinned_target = scope.canonical_id.unwrap_or(session_key);
            let mut cross_bucket: Vec<_> = guard
                .queues
                .iter()
                .filter(|(key, _)| key.as_str() != session_key)
                .flat_map(|(_, items)| items.iter())
                .filter(|item| {
                    item.pinned_native_id.as_deref() == Some(pinned_target)
                        && item_matches_queue_request(
                            item,
                            requested,
                            resolved_adapter,
                            requested_is_persona,
                            has_collision,
                            false,
                            scope,
                        )
                })
                .cloned()
                .collect();
            if !cross_bucket.is_empty() {
                queue.append(&mut cross_bucket);
                queue.sort_by(|a, b| {
                    (a.admission_seq(), &a.created_at, &a.id).cmp(&(
                        b.admission_seq(),
                        &b.created_at,
                        &b.id,
                    ))
                });
            }
        }
        if include_refused_drafts && !is_ambiguous {
            let explicit_adapter = explicit_requested_adapter(requested);
            let draft_adapter = resolved_adapter.or(explicit_adapter.as_deref());
            queue.extend(Self::matching_refused_claude_drafts(
                &guard,
                session_key,
                persona,
                draft_adapter,
            ));
        }
        queue
    }

    pub(crate) fn cross_bucket_pinned_items(
        &self,
        canonical: &str,
        exclude_buckets: &[&str],
    ) -> Vec<QueuedOperatorPrompt> {
        let guard = self.prompt_queues.lock().unwrap_or_else(|e| e.into_inner());
        guard
            .queues
            .iter()
            .filter(|(key, _)| !exclude_buckets.contains(&key.as_str()))
            .flat_map(|(_, items)| items.iter())
            .filter(|item| item.pinned_native_id.as_deref() == Some(canonical))
            .cloned()
            .collect()
    }

    fn matching_refused_claude_drafts(
        queues: &PromptQueueState,
        session_key: &str,
        persona: Option<&str>,
        expected_adapter: Option<&str>,
    ) -> Vec<QueuedOperatorPrompt> {
        if !expected_adapter.is_none_or(|adapter| {
            fl_wire::identity::canonical_vendor_id(adapter)
                .eq_ignore_ascii_case(claude_route::VENDOR_ID)
        }) {
            return Vec::new();
        }
        let mut drafts: Vec<_> = queues
            .refused_claude_drafts
            .values()
            .map(|(item, _)| item)
            .filter(|item| Self::matches_refused_claude_draft(item, session_key, persona))
            .cloned()
            .collect();
        drafts.sort_by_key(|item| item.admission_seq);
        drafts
    }

    fn matches_refused_claude_draft(
        item: &QueuedOperatorPrompt,
        session_key: &str,
        persona: Option<&str>,
    ) -> bool {
        if let Some(name) = persona {
            item.claude_binding
                .as_ref()
                .map(|binding| binding.persona_name())
                .or_else(|| {
                    item.is_recovered()
                        .then_some(item.persona.as_deref())
                        .flatten()
                })
                .is_some_and(|persona| persona.eq_ignore_ascii_case(name))
        } else {
            item.session_id == session_key
        }
    }

    pub(crate) fn dismiss_refused_claude_draft(
        &self,
        session_key: &str,
        persona: Option<&str>,
        expected_adapter: Option<&str>,
        prompt_id: &str,
    ) -> Option<QueuedOperatorPrompt> {
        if !expected_adapter.is_none_or(|adapter| {
            fl_wire::identity::canonical_vendor_id(adapter)
                .eq_ignore_ascii_case(claude_route::VENDOR_ID)
        }) {
            return None;
        }
        let mut guard = self.prompt_queues.lock().unwrap_or_else(|e| e.into_inner());
        guard.expire_refused_claude_drafts(Instant::now());
        let (item, _) = guard.refused_claude_drafts.get(prompt_id)?;
        if !Self::matches_refused_claude_draft(item, session_key, persona) {
            return None;
        }
        let draft = guard.refused_claude_drafts.remove(prompt_id)?;
        if !guard.checkpoint() {
            guard
                .refused_claude_drafts
                .insert(prompt_id.to_owned(), draft);
            return None;
        }
        Some(draft.0)
    }

    /// Account quota for `session_id`, including the 60-second direct vendor probe cache.
    pub fn session_quota_usage(&self, session_id: &str) -> Option<SessionQuotaUsage> {
        discovery::read_session_quota_usage_with_reads(
            session_id,
            self.route_files(),
            &mut discovery::TranscriptReads::default(),
        )
    }

    pub fn queued_session_keys(&self) -> Vec<String> {
        let Ok(mut guard) = self.prompt_queues.lock() else {
            return Vec::new();
        };
        guard.expire_refused_claude_drafts(Instant::now());
        guard
            .queues
            .iter()
            .filter_map(|(k, v)| (!v.is_empty()).then_some(k.clone()))
            .collect()
    }

    #[cfg(test)]
    pub fn enqueue_session_prompt(
        &self,
        session_key: &str,
        persona: Option<String>,
        prompt: String,
        effective_body: String,
        by: String,
        attachments: Vec<SavedPromptAttachment>,
    ) -> (QueuedOperatorPrompt, Vec<QueuedOperatorPrompt>) {
        self.try_enqueue_session_prompt(
            session_key,
            persona,
            prompt,
            effective_body,
            by,
            attachments,
        )
        .expect("fixture should fit the prompt queue")
    }

    pub(crate) fn try_enqueue_session_prompt(
        &self,
        session_key: &str,
        persona: Option<String>,
        prompt: String,
        effective_body: String,
        by: String,
        attachments: Vec<SavedPromptAttachment>,
    ) -> Option<(QueuedOperatorPrompt, Vec<QueuedOperatorPrompt>)> {
        let Ok(observed_route) = discovery::lookup_one_route_session_for_persona_with_routes(
            &discovery::DiscoveryStoreSnapshot::default(),
            self.route_files(),
            session_key,
            persona.as_deref(),
        ) else {
            return None;
        };
        let observed = observed_route.as_ref().map(|(session, _)| session);
        let intended_codex_thread_id = match observed {
            Some(session) if session.adapter == codex_route::VENDOR_ID => Some(session.id.clone()),
            Some(_) => None,
            None => session_key
                .strip_prefix(codex_route::LEGACY_SESSION_ID_PREFIX)
                .map(str::to_string),
        };
        let codex_registration =
            prompt_delivery::capture(self.route_files(), intended_codex_thread_id.as_deref())
                .ok()
                .flatten()
                .map(Arc::new);
        let mut guard = self.prompt_queues.lock().unwrap_or_else(|e| e.into_inner());
        if !guard.has_room(session_key) || effective_body.len() > MAX_QUEUED_PROMPT_BYTES {
            return None;
        }
        let selected_route_entry = observed_route
            .as_ref()
            .and_then(|(session, routes)| routes.get(session.persona.as_deref()?));
        let exact_observed_id = observed.is_some_and(|session| session.id == session_key.trim());
        let empty_id_placeholder = selected_route_entry
            .is_some_and(|entry| lifecycle::is_empty_id_placeholder_route(&entry.route));
        let pinned_native_session = exact_observed_id
            && !empty_id_placeholder
            && selected_route_entry.is_some_and(|entry| entry.route.session_identity().is_some());
        let intended_vendor = observed
            .map(|session| fl_wire::identity::canonical_vendor_id(&session.adapter).to_owned());
        let admission = guard.enqueue(
            session_key,
            DirectPromptInput {
                queue_target: observed_route.as_ref().and_then(|(session, routes)| {
                    PromptQueueTarget::observed(session, session_key)
                        .map(|target| target.with_registration(routes))
                }),
                intended_codex_thread_id,
                codex_registration,
                claude_terminal: observed.is_some_and(|s| s.adapter == "claude")
                    && fl_wire::dispatcher::is_owner_sender(&by),
                claude_binding: None,
                intended_vendor,
                empty_id_placeholder,
                pinned_native_session,
                persona,
                prompt,
                effective_body,
                by,
                attachments,
            },
        );
        guard.commit_admission(admission).ok()
    }

    /// Claim against both names under one lock so an alias cannot bypass the send fence.
    #[cfg(test)]
    fn claim_queued_prompt_aliases(
        &self,
        canonical: &str,
        raw: &str,
        prompt_id: &str,
    ) -> Option<QueuedOperatorPrompt> {
        self.claim_queued_prompt_aliases_inner(
            canonical,
            raw,
            None,
            &[],
            None,
            prompt_id,
            false,
            ClaimConcretePersona::FallbackToItem,
            None,
        )
        .map(|(item, _, _)| item)
    }

    #[allow(clippy::too_many_arguments)]
    fn claim_queued_prompt_aliases_inner(
        &self,
        canonical: &str,
        raw: &str,
        codex_legacy: Option<&str>,
        sibling_keys: &[&str],
        expected_adapter: Option<&str>,
        prompt_id: &str,
        require_idle: bool,
        concrete_target_persona: ClaimConcretePersona<'_>,
        foreign_pinned_native_ids: Option<&BTreeSet<String>>,
    ) -> Option<(QueuedOperatorPrompt, PreClaimHoldState, Option<String>)> {
        let mut guard = self.prompt_queues.lock().unwrap_or_else(|e| e.into_inner());
        let queue_key = if guard
            .queues
            .get(canonical)
            .is_some_and(|q| q.iter().any(|item| item.id == prompt_id))
        {
            canonical
        } else {
            raw
        };
        let (item_adapter, item_persona, item_empty_id_placeholder) = guard
            .queues
            .get(queue_key)
            .and_then(|q| q.iter().find(|item| item.id == prompt_id))
            .map(|item| {
                (
                    item.item_adapter().map(str::to_owned),
                    item.item_owner_persona().map(str::to_owned),
                    item.empty_id_placeholder,
                )
            })
            .unwrap_or((None, None, false));
        let target_persona = if item_empty_id_placeholder {
            item_persona.as_deref()
        } else {
            match concrete_target_persona {
                ClaimConcretePersona::Resolved(live) => live,
                ClaimConcretePersona::FallbackToItem => item_persona.as_deref(),
            }
        };
        let foreign_pins = item_empty_id_placeholder
            .then_some(foreign_pinned_native_ids)
            .flatten();
        let effective_adapter =
            canonical_adapter_scope(expected_adapter.or(item_adapter.as_deref()));
        let effective_adapter_ref = effective_adapter.as_deref();
        let keys = [Some(canonical), Some(raw), codex_legacy];
        let mut all_keys: Vec<&str> = keys.into_iter().flatten().collect();
        for key in sibling_keys {
            if !all_keys.contains(key) {
                all_keys.push(key);
            }
        }
        let is_agy_scope = effective_adapter_ref
            .is_none_or(|adapter| adapter.eq_ignore_ascii_case(antigravity_route::VENDOR_ID));
        if !guard.queue_available()
            || all_keys.iter().any(|key| {
                let target_for_key =
                    target_canonical_for_key(key, Some(canonical), item_empty_id_placeholder);
                guard.active_queue_sends.blocks(key, effective_adapter_ref)
                    || guard.queues.get(*key).is_some_and(|queue| {
                        queue.iter().any(|item| {
                            item.is_recovered()
                                && PromptQueueState::item_applies_to_target_with_foreign_pins(
                                    item,
                                    effective_adapter_ref,
                                    target_for_key,
                                    target_persona,
                                    item_empty_id_placeholder,
                                    foreign_pins,
                                )
                        })
                    })
                    || (is_agy_scope && guard.antigravity_reset_holds.contains_key(*key))
            })
        {
            return None;
        }
        let canonical_lane = FlightLane::for_placeholder(item_empty_id_placeholder);
        if require_idle
            && (all_keys.iter().any(|key| {
                if *key == canonical {
                    guard.in_flight.has_matching_for_target(
                        key,
                        effective_adapter_ref,
                        canonical_lane,
                        target_persona,
                    ) || (canonical_lane == FlightLane::Concrete
                        && effective_adapter_ref.is_some_and(|adapter| {
                            guard.in_flight.iter_with_lane().any(
                                |((pkey, stored), lane, flight)| {
                                    (lane == FlightLane::Placeholder
                                        || (pkey != canonical
                                            && matches!(
                                                flight.origin,
                                                FlightOrigin::Unspecified { .. }
                                            )))
                                        && {
                                            let foreign_queue =
                                                target_persona.is_some_and(|persona| {
                                                    queue_has_foreign_same_adapter_item_for_persona(
                                                        &guard.queues,
                                                        pkey,
                                                        adapter,
                                                        persona,
                                                    )
                                                });
                                            placeholder_flight_matches_concrete_target(
                                                pkey,
                                                stored.as_deref(),
                                                flight,
                                                canonical,
                                                adapter,
                                                target_persona,
                                                foreign_queue,
                                            )
                                        }
                                },
                            )
                        }))
                } else {
                    (codex_legacy == Some(*key)
                        && guard
                            .in_flight
                            .matching_in_lane(key, effective_adapter_ref, FlightLane::Concrete)
                            .any(|flight| flight.origin.is_concrete()))
                        || guard
                            .in_flight
                            .matching_for_target(
                                key,
                                effective_adapter_ref,
                                FlightLane::Placeholder,
                                target_persona,
                            )
                            .any(|flight| {
                                (canonical_lane == FlightLane::Placeholder
                                    || effective_adapter_ref.is_none()
                                    || flight.origin.owner_persona().is_none())
                                    && flight
                                        .origin
                                        .placeholder_first_native()
                                        .is_none_or(|first| first == canonical)
                            })
                }
            }) || (!sibling_keys.is_empty()
                && (guard
                    .oldest_queue_head_among_for_adapter_and_target_with_foreign_pins(
                        &all_keys,
                        effective_adapter_ref,
                        Some(canonical),
                        item_empty_id_placeholder,
                        target_persona,
                        foreign_pins,
                    )
                    .is_none_or(|item| item.id != prompt_id)
                    || all_keys.iter().any(|key| {
                        let target_for_key = target_canonical_for_key(
                            key,
                            Some(canonical),
                            item_empty_id_placeholder,
                        );
                        guard.queues.get(*key).is_some_and(|queue| {
                            queue.iter().any(|item| {
                                PromptQueueState::item_applies_to_target_with_foreign_pins(
                                    item,
                                    effective_adapter_ref,
                                    target_for_key,
                                    target_persona,
                                    item_empty_id_placeholder,
                                    foreign_pins,
                                ) && matches!(
                                    item.delivery_state,
                                    QueuedDeliveryState::Sending | QueuedDeliveryState::Unconfirmed
                                )
                            })
                        })
                    })))
                || codex_legacy.is_some_and(|legacy| {
                    ((raw == canonical || raw == legacy)
                        && guard
                            .oldest_codex_queue_head(canonical, legacy)
                            .is_none_or(|item| item.id != prompt_id))
                        || guard.codex_queue_has_unconfirmed(canonical, legacy, None)
                }))
        {
            return None;
        }
        let (previous, pre_claim, item) = {
            let target_for_key =
                target_canonical_for_key(queue_key, Some(canonical), item_empty_id_placeholder);
            let queue = guard.queues.get_mut(queue_key)?;
            if require_idle
                && queue
                    .iter()
                    .find(|item| {
                        PromptQueueState::item_applies_to_target_with_foreign_pins(
                            item,
                            effective_adapter_ref,
                            target_for_key,
                            target_persona,
                            item_empty_id_placeholder,
                            foreign_pins,
                        )
                    })
                    .is_none_or(|item| item.id != prompt_id)
            {
                return None;
            }
            let item = queue.iter_mut().find(|item| item.id == prompt_id)?;
            if item.delivery_state != QueuedDeliveryState::Pending {
                return None;
            }
            let previous = item.clone();
            let pre_claim = PreClaimHoldState::from_item(&previous);
            item.delivery_state = QueuedDeliveryState::Sending;
            item.delivery_error = None;
            item.hold_reason = None;
            (previous, pre_claim, item.clone())
        };
        // Never start transport until the exact claim is durable.
        if !guard.checkpoint() {
            if let Some(row) = guard
                .queues
                .get_mut(&item.session_id)
                .and_then(|queue| queue.iter_mut().find(|row| row.id == item.id))
            {
                *row = previous;
            }
            return None;
        }
        for key in keys.into_iter().flatten() {
            guard
                .active_queue_sends
                .insert(key.to_owned(), effective_adapter.clone());
        }
        Some((item, pre_claim, effective_adapter))
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn is_oldest_queue_head_among_for_adapter_with_foreign_pins(
        &self,
        keys: &[&str],
        expected_adapter: Option<&str>,
        target_canonical: Option<&str>,
        target_is_placeholder: bool,
        target_persona: Option<&str>,
        foreign_pinned_native_ids: Option<&BTreeSet<String>>,
        prompt_id: &str,
    ) -> bool {
        self.prompt_queues
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .oldest_queue_head_among_for_adapter_and_target_with_foreign_pins(
                keys,
                expected_adapter,
                target_canonical,
                target_is_placeholder,
                target_persona,
                foreign_pinned_native_ids,
            )
            .is_some_and(|item| item.id == prompt_id)
    }

    pub(crate) fn is_transient_busy_auto_retry_deferred(&self, prompt_id: &str) -> bool {
        self.prompt_queues
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .transient_busy_auto_retries
            .get(prompt_id)
            .is_some_and(|(_, next_retry_at)| Instant::now() < *next_retry_at)
    }

    pub(crate) fn clear_transient_busy_auto_retry(&self, prompt_id: &str) {
        self.prompt_queues
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .transient_busy_auto_retries
            .remove(prompt_id);
    }

    /// Claim a queued item and keep its session fenced until the returned guard drops.
    #[cfg(test)]
    pub(crate) fn claim_queued_for_dispatch<'a>(
        &'a self,
        canonical: &str,
        raw: &str,
        prompt_id: &str,
        require_idle: bool,
    ) -> Option<(QueuedOperatorPrompt, SessionDispatchGuard<'a>)> {
        self.claim_queued_for_dispatch_with_codex_alias(
            canonical,
            raw,
            None,
            None,
            prompt_id,
            require_idle,
        )
    }

    pub(crate) fn claim_queued_for_dispatch_with_codex_alias<'a>(
        &'a self,
        canonical: &str,
        raw: &str,
        codex_legacy: Option<&str>,
        expected_adapter: Option<&str>,
        prompt_id: &str,
        require_idle: bool,
    ) -> Option<(QueuedOperatorPrompt, SessionDispatchGuard<'a>)> {
        self.claim_queued_for_dispatch_with_siblings(
            canonical,
            raw,
            codex_legacy,
            &[],
            expected_adapter,
            prompt_id,
            require_idle,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn claim_queued_for_dispatch_with_siblings<'a>(
        &'a self,
        canonical: &str,
        raw: &str,
        codex_legacy: Option<&str>,
        sibling_keys: &[&str],
        expected_adapter: Option<&str>,
        prompt_id: &str,
        require_idle: bool,
    ) -> Option<(QueuedOperatorPrompt, SessionDispatchGuard<'a>)> {
        self.claim_queued_for_dispatch_with_siblings_for_persona(
            canonical,
            raw,
            codex_legacy,
            sibling_keys,
            expected_adapter,
            prompt_id,
            require_idle,
            ClaimConcretePersona::FallbackToItem,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn claim_queued_for_dispatch_with_siblings_for_persona<'a>(
        &'a self,
        canonical: &str,
        raw: &str,
        codex_legacy: Option<&str>,
        sibling_keys: &[&str],
        expected_adapter: Option<&str>,
        prompt_id: &str,
        require_idle: bool,
        concrete_target_persona: ClaimConcretePersona<'_>,
        foreign_pinned_native_ids: Option<&BTreeSet<String>>,
    ) -> Option<(QueuedOperatorPrompt, SessionDispatchGuard<'a>)> {
        let (item, pre_claim, adapter) = self.claim_queued_prompt_aliases_inner(
            canonical,
            raw,
            codex_legacy,
            sibling_keys,
            expected_adapter,
            prompt_id,
            require_idle,
            concrete_target_persona,
            foreign_pinned_native_ids,
        )?;
        let owner_persona = if item.empty_id_placeholder {
            item.item_owner_persona().map(str::to_owned)
        } else {
            match concrete_target_persona {
                ClaimConcretePersona::Resolved(live) => live.map(str::to_owned),
                ClaimConcretePersona::FallbackToItem => {
                    item.item_owner_persona().map(str::to_owned)
                }
            }
        };
        let lane = FlightLane::for_placeholder(item.empty_id_placeholder);
        let origin = if item.empty_id_placeholder {
            FlightOrigin::placeholder(owner_persona)
        } else {
            FlightOrigin::concrete(owner_persona)
        };
        Some((
            item,
            SessionDispatchGuard {
                state: self,
                canonical: canonical.into(),
                raw: raw.into(),
                codex_peer: codex_legacy.map(str::to_owned),
                adapter,
                origin,
                lane,
                prompt_id: Some(prompt_id.to_owned()),
                pre_claim_hold: Some(pre_claim),
                require_idle,
                direct_admission_seq: None,
                claude_dispatch: false,
                owns_direct_park_reservation: false,
                owns_claude_clear: false,
                completed: false,
            },
        ))
    }

    pub(crate) fn claim_antigravity_reset<'a>(
        &'a self,
        native: &'a str,
        aliases: impl IntoIterator<Item = &'a str>,
    ) -> Result<AntigravityResetGuard<'a>, AntigravityResetRefusal> {
        let keys: BTreeSet<_> = std::iter::once(native).chain(aliases).collect();
        let agy_scope = Some(antigravity_route::VENDOR_ID);
        let mut queues = self.prompt_queues.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(hold) = queues.antigravity_reset_holds.get(native) {
            return Err(AntigravityResetRefusal::Held(*hold));
        }
        if keys.iter().any(|key| {
            queues.active_queue_sends.blocks(key, agy_scope)
                || queues.has_unresolved_dispatch_for_adapter(key, agy_scope)
        }) {
            return Err(AntigravityResetRefusal::Busy);
        }
        queues
            .active_antigravity_resets
            .extend(keys.iter().map(|key| (*key).to_owned()));
        for key in &keys {
            queues.active_queue_sends.insert(
                (*key).to_owned(),
                Some(antigravity_route::VENDOR_ID.to_owned()),
            );
        }
        Ok(AntigravityResetGuard {
            state: self,
            native,
            keys,
            hold: Some(AntigravityResetHold::Unconfirmed),
        })
    }

    /// A bridge or bulk action has no queue item but must own the same dispatch slot.
    pub(crate) fn claim_unqueued_antigravity_prompt(
        &self,
        native: &str,
    ) -> Option<SessionDispatchGuard<'_>> {
        let agy_scope = Some(antigravity_route::VENDOR_ID);
        let mut queues = self.prompt_queues.lock().unwrap_or_else(|e| e.into_inner());
        if !queues.queue_available()
            || queues.antigravity_reset_holds.contains_key(native)
            || queues.has_unresolved_dispatch_for_adapter(native, agy_scope)
            || queues.active_queue_sends.blocks(native, agy_scope)
        {
            return None;
        }
        let adapter = Some(antigravity_route::VENDOR_ID.to_owned());
        queues
            .active_queue_sends
            .insert(native.to_owned(), adapter.clone());
        Some(SessionDispatchGuard {
            state: self,
            canonical: native.into(),
            raw: native.into(),
            codex_peer: None,
            adapter,
            origin: FlightOrigin::concrete(None),
            lane: FlightLane::Concrete,
            prompt_id: None,
            pre_claim_hold: None,
            require_idle: false,
            direct_admission_seq: None,
            claude_dispatch: false,
            owns_direct_park_reservation: false,
            owns_claude_clear: false,
            completed: false,
        })
    }

    /// Hold the same claim used by prompt dispatch while a Claude clear changes its conversation.
    pub(crate) fn claim_claude_clear<'a>(
        &'a self,
        native: &str,
        requested: &str,
    ) -> Option<SessionDispatchGuard<'a>> {
        let claude_scope = Some(claude_route::VENDOR_ID);
        let mut guard = self.prompt_queues.lock().unwrap_or_else(|e| e.into_inner());
        if guard.active_queue_sends.blocks(native, claude_scope)
            || guard.active_queue_sends.blocks(requested, claude_scope)
        {
            return None;
        }
        let adapter = Some(claude_route::VENDOR_ID.to_owned());
        guard
            .active_queue_sends
            .insert(native.to_owned(), adapter.clone());
        guard
            .active_queue_sends
            .insert(requested.to_owned(), adapter.clone());
        guard.active_claude_clears.insert(native.to_owned());
        Some(SessionDispatchGuard {
            state: self,
            canonical: native.into(),
            raw: requested.into(),
            codex_peer: None,
            adapter,
            origin: FlightOrigin::concrete(None),
            lane: FlightLane::Concrete,
            prompt_id: None,
            pre_claim_hold: None,
            require_idle: false,
            direct_admission_seq: None,
            claude_dispatch: false,
            owns_direct_park_reservation: false,
            owns_claude_clear: true,
            completed: false,
        })
    }

    /// Atomically check queue/flight state and claim the same gate used by queued sends.
    /// An explicit send-now may bypass an existing queue/flight, but never another dispatch.
    #[cfg(test)]
    pub(crate) fn admit_direct_prompt<'a>(
        &'a self,
        canonical: &str,
        raw: &str,
        force: bool,
        observed_busy: bool,
        input: DirectPromptInput,
    ) -> DirectPromptDecision<'a> {
        let activity = if observed_busy {
            DirectPromptActivity::ObservedBusy
        } else {
            DirectPromptActivity::Idle
        };
        let adapter = input.intended_vendor.clone();
        self.admit_direct_prompt_with_codex_alias(
            canonical,
            raw,
            None,
            &[],
            adapter.as_deref(),
            false,
            false,
            force,
            activity,
            input,
        )
    }

    #[cfg(test)]
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn admit_direct_prompt_with_codex_alias<'a>(
        &'a self,
        canonical: &str,
        raw: &str,
        codex_legacy: Option<&str>,
        sibling_keys: &[&str],
        expected_adapter: Option<&str>,
        has_collision: bool,
        confirmed_concrete_route: bool,
        force: bool,
        activity: DirectPromptActivity,
        input: DirectPromptInput,
    ) -> DirectPromptDecision<'a> {
        self.admit_direct_prompt_with_codex_alias_and_foreign_pins(
            canonical,
            raw,
            codex_legacy,
            sibling_keys,
            expected_adapter,
            has_collision,
            confirmed_concrete_route,
            force,
            activity,
            input,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn admit_direct_prompt_with_codex_alias_and_foreign_pins<'a>(
        &'a self,
        canonical: &str,
        raw: &str,
        codex_legacy: Option<&str>,
        sibling_keys: &[&str],
        expected_adapter: Option<&str>,
        has_collision: bool,
        confirmed_concrete_route: bool,
        force: bool,
        activity: DirectPromptActivity,
        input: DirectPromptInput,
        foreign_pinned_native_ids: Option<&BTreeSet<String>>,
    ) -> DirectPromptDecision<'a> {
        if let Some(decision) = self.try_admit_direct_prompt(
            canonical,
            raw,
            codex_legacy,
            sibling_keys,
            expected_adapter,
            has_collision,
            confirmed_concrete_route,
            force,
            activity,
            &input,
            false,
            foreign_pinned_native_ids,
        ) {
            return decision;
        }

        // Recheck queue state in route -> queue order. The first attempt released
        // the queue mutex before waiting for the route writer.
        let _route = match prompt_delivery::lock_queue_registration(
            self.route_files(),
            input
                .intended_codex_thread_id
                .as_deref()
                .expect("Codex queue thread"),
            input
                .codex_registration
                .as_deref()
                .expect("captured Codex registration"),
        ) {
            Ok(route) => route,
            Err(error) => {
                return DirectPromptDecision::QueueRefused(DirectQueueRefusal::Codex(error));
            }
        };
        self.try_admit_direct_prompt(
            canonical,
            raw,
            codex_legacy,
            sibling_keys,
            expected_adapter,
            has_collision,
            confirmed_concrete_route,
            force,
            activity,
            &input,
            true,
            foreign_pinned_native_ids,
        )
        .expect("route checked for Codex queue admission")
    }

    /// Return None when queue insertion needs an authoritative route snapshot.
    #[allow(clippy::too_many_arguments)]
    fn try_admit_direct_prompt<'a>(
        &'a self,
        canonical: &str,
        raw: &str,
        codex_legacy: Option<&str>,
        sibling_keys: &[&str],
        expected_adapter: Option<&str>,
        has_collision: bool,
        confirmed_concrete_route: bool,
        force: bool,
        activity: DirectPromptActivity,
        input: &DirectPromptInput,
        codex_queue_verified: bool,
        foreign_pinned_native_ids: Option<&BTreeSet<String>>,
    ) -> Option<DirectPromptDecision<'a>> {
        let mut guard = self.prompt_queues.lock().unwrap_or_else(|e| e.into_inner());
        if !guard.queue_available() {
            return Some(DirectPromptDecision::QueueRefused(
                DirectQueueRefusal::Unavailable,
            ));
        }
        let effective_adapter = canonical_adapter_scope(
            expected_adapter
                .or(input.intended_vendor.as_deref())
                .or_else(|| {
                    (input.claude_terminal || input.claude_binding.is_some())
                        .then_some(claude_route::VENDOR_ID)
                })
                .or_else(|| {
                    (input.codex_registration.is_some() || input.intended_codex_thread_id.is_some())
                        .then_some(codex_route::VENDOR_ID)
                })
                .or_else(|| input.queue_target.as_ref().map(PromptQueueTarget::adapter)),
        );
        let effective_adapter_ref = effective_adapter.as_deref();
        // Recovery knows enough to refuse a retargeted alias, never enough to route it.
        let direct_target_canonical = (!input.empty_id_placeholder).then_some(canonical);
        let foreign_pins = input
            .empty_id_placeholder
            .then_some(foreign_pinned_native_ids)
            .flatten();
        if let Some(item) = guard.queues.values().flatten().find(|item| {
            item.is_recovered()
                && item_matches_adapter(item, effective_adapter_ref)
                && (item
                    .recovery_aliases
                    .iter()
                    .any(|alias| alias.eq_ignore_ascii_case(raw.trim()))
                    || item
                        .persona
                        .as_deref()
                        .is_some_and(|name| name.eq_ignore_ascii_case(raw.trim()))
                    || (PromptQueueState::item_applies_to_target_with_foreign_pins(
                        item,
                        effective_adapter_ref,
                        direct_target_canonical,
                        input.owner_persona(),
                        input.empty_id_placeholder,
                        foreign_pins,
                    ) && (item.session_id == raw
                        || item.session_id == canonical
                        || item.pinned_target_session_id() == canonical
                        || codex_legacy == Some(item.session_id.as_str()))))
        }) {
            return Some(DirectPromptDecision::FencedAlias(item.session_id.clone()));
        }
        // Discovery can change while a prompt is being admitted. Check retained ownership
        // under the same lock as enqueue/claim so a persona cannot overtake its old queue.
        // An exact native session ID is an intentional, independent destination.
        if raw.trim() != canonical
            && let Some(target) = guard.targets.values().find(|target| {
                target.session_id != canonical
                    && effective_adapter_ref.is_none_or(|adapter| {
                        fl_wire::identity::canonical_vendor_id(target.adapter())
                            .eq_ignore_ascii_case(adapter)
                    })
                    && target.aliases.contains(raw.trim())
                    && guard
                        .queues
                        .get(&target.session_id)
                        .is_some_and(|q| !q.is_empty())
            })
        {
            return Some(DirectPromptDecision::FencedAlias(target.session_id.clone()));
        }
        let keys = [Some(canonical), Some(raw), codex_legacy];
        let mut all_keys: Vec<&str> = keys.into_iter().flatten().collect();
        for key in sibling_keys {
            if !all_keys.contains(key) {
                all_keys.push(key);
            }
        }
        let active = all_keys
            .iter()
            .any(|key| guard.active_queue_sends.blocks(key, effective_adapter_ref));
        let is_claude_scope = effective_adapter_ref
            .is_none_or(|adapter| adapter.eq_ignore_ascii_case(claude_route::VENDOR_ID));
        let is_agy_scope = effective_adapter_ref
            .is_none_or(|adapter| adapter.eq_ignore_ascii_case(antigravity_route::VENDOR_ID));
        if (force && active)
            || (is_claude_scope && guard.active_claude_clears.contains(canonical))
            || (is_agy_scope
                && all_keys.iter().any(|key| {
                    guard.active_antigravity_resets.contains(*key)
                        || guard.antigravity_reset_holds.contains_key(*key)
                }))
        {
            return Some(DirectPromptDecision::DispatchBusy);
        }
        let input_persona = input.owner_persona();
        if !force {
            let prior_queue_or_claim = active
                || all_keys.iter().any(|key| {
                    guard
                        .queue_head_for_adapter_and_target_with_foreign_pins(
                            key,
                            effective_adapter_ref,
                            Some(canonical),
                            input.empty_id_placeholder,
                            input_persona,
                            foreign_pins,
                        )
                        .is_some()
                });
            let canonical_lane = FlightLane::for_placeholder(input.empty_id_placeholder);
            let mut flights: Vec<_> = all_keys
                .iter()
                .flat_map(|key| {
                    let is_canonical = *key == canonical;
                    let is_codex_legacy = codex_legacy == Some(*key);
                    guard
                        .in_flight
                        .matching_for_admission_with_lane(
                            key,
                            effective_adapter_ref,
                            !has_collision,
                        )
                        .filter_map(move |(stored_lane, flight)| {
                            let matches = if is_canonical {
                                flight_matches_target_lane(
                                    flight,
                                    stored_lane,
                                    canonical_lane,
                                    input_persona,
                                )
                            } else {
                                (is_codex_legacy
                                    && stored_lane == FlightLane::Concrete
                                    && flight.origin.is_concrete())
                                    || ((canonical_lane == FlightLane::Placeholder
                                        || effective_adapter_ref.is_none()
                                        || flight.origin.owner_persona().is_none())
                                        && flight_matches_target_lane(
                                            flight,
                                            stored_lane,
                                            FlightLane::Placeholder,
                                            input_persona,
                                        )
                                        && flight
                                            .origin
                                            .placeholder_first_native()
                                            .is_none_or(|first| first == canonical))
                            };
                            matches.then_some(flight)
                        })
                })
                .collect();
            if !input.empty_id_placeholder
                && let Some(adapter) = effective_adapter_ref
            {
                let canonical_trimmed = canonical.trim();
                let is_concrete_target = is_concrete_native_target_with_route_proof(
                    Some(adapter),
                    input_persona,
                    canonical_trimmed,
                    confirmed_concrete_route,
                );
                for ((key, stored), stored_lane, flight) in guard.in_flight.iter_with_lane() {
                    if key == canonical && stored_lane != FlightLane::Placeholder {
                        continue;
                    }
                    if stored_lane == FlightLane::Concrete
                        && !matches!(flight.origin, FlightOrigin::Unspecified { .. })
                    {
                        continue;
                    }
                    if !is_concrete_target
                        && flight.origin.placeholder_first_native() != Some(canonical_trimmed)
                    {
                        continue;
                    }
                    let foreign_queue = input_persona.is_some_and(|persona| {
                        queue_has_foreign_same_adapter_item_for_persona(
                            &guard.queues,
                            key,
                            adapter,
                            persona,
                        )
                    });
                    if placeholder_flight_matches_concrete_target(
                        key,
                        stored.as_deref(),
                        flight,
                        canonical_trimmed,
                        adapter,
                        input_persona,
                        foreign_queue,
                    ) {
                        flights.push(flight);
                    }
                }
            }
            if prior_queue_or_claim || activity != DirectPromptActivity::Idle || !flights.is_empty()
            {
                let uncertain_flight = flights.into_iter().any(|flight| {
                    flight.unknown_overridden
                        || (flight.require_observed_completion && flight.codex_completion.is_none())
                });
                let wait_reason = (activity == DirectPromptActivity::ObservedBusy
                    && !prior_queue_or_claim
                    && !uncertain_flight)
                    .then_some(PromptAdmissionWaitReason::AwaitingConfirmedIdle);
                if !codex_queue_verified
                    && input.intended_codex_thread_id.is_some()
                    && input.codex_registration.is_some()
                {
                    return None;
                }
                let canonical_trimmed = canonical.trim();
                let (pinned_siblings, pinned_flights) = if !input.empty_id_placeholder
                    && is_concrete_native_target_with_route_proof(
                        effective_adapter_ref,
                        input.persona.as_deref(),
                        canonical_trimmed,
                        confirmed_concrete_route,
                    ) {
                    (
                        guard.pin_matching_placeholders_in_memory(
                            effective_adapter_ref,
                            input.persona.as_deref(),
                            canonical_trimmed,
                        ),
                        guard.pin_matching_placeholder_flights_in_memory(
                            effective_adapter_ref,
                            input.persona.as_deref(),
                            canonical_trimmed,
                        ),
                    )
                } else {
                    (Vec::new(), Vec::new())
                };
                return Some(
                    match guard.enqueue_direct_prompt(canonical, input.clone(), None, wait_reason) {
                        Ok((item, queue)) => DirectPromptDecision::Queued(Box::new(item), queue),
                        Err(error) => {
                            guard.rollback_pinned_placeholders(pinned_siblings);
                            guard.rollback_pinned_placeholder_flights(pinned_flights);
                            DirectPromptDecision::QueueRefused(error)
                        }
                    },
                );
            }
        }
        if !force && input.claude_binding.is_some() && !guard.has_room(canonical) {
            return Some(DirectPromptDecision::QueueRefused(
                DirectQueueRefusal::Full {
                    refused_drafts_hold_room: guard.refused_drafts_hold_room(canonical),
                },
            ));
        }
        let canonical_trimmed = canonical.trim();
        if !input.empty_id_placeholder
            && is_concrete_native_target_with_route_proof(
                effective_adapter_ref,
                input.persona.as_deref(),
                canonical_trimmed,
                confirmed_concrete_route,
            )
        {
            let pinned = guard.pin_matching_placeholders_in_memory(
                effective_adapter_ref,
                input.persona.as_deref(),
                canonical_trimmed,
            );
            let pinned_flights = guard.pin_matching_placeholder_flights_in_memory(
                effective_adapter_ref,
                input.persona.as_deref(),
                canonical_trimmed,
            );
            if !pinned.is_empty() && !guard.checkpoint() {
                guard.rollback_pinned_placeholders(pinned);
                guard.rollback_pinned_placeholder_flights(pinned_flights);
                return Some(DirectPromptDecision::QueueRefused(
                    DirectQueueRefusal::Unavailable,
                ));
            }
        }
        let mut owns_direct_park_reservation = false;
        if !force && let Some(binding) = &input.claude_binding {
            let admission_seq = guard.next_admission_seq();
            guard.direct_park_reservations.insert(
                canonical.into(),
                DirectParkReservation {
                    persona: binding.persona_name().to_owned(),
                    admission_seq,
                    invalidated: false,
                },
            );
            owns_direct_park_reservation = true;
        }
        let direct_admission_seq = (!force
            && codex_legacy.is_none()
            && uuid::Uuid::parse_str(
                canonical
                    .strip_prefix(codex_route::LEGACY_SESSION_ID_PREFIX)
                    .unwrap_or(canonical),
            )
            .is_ok())
        .then(|| guard.next_admission_seq());
        guard.remember_target(input.queue_target.clone());
        for key in keys.into_iter().flatten() {
            guard
                .active_queue_sends
                .insert(key.to_owned(), effective_adapter.clone());
        }
        let origin_persona = input.owner_persona().map(str::to_owned);
        let lane = FlightLane::for_placeholder(input.empty_id_placeholder);
        let origin = if input.empty_id_placeholder {
            FlightOrigin::placeholder(origin_persona)
        } else {
            FlightOrigin::concrete(origin_persona)
        };
        Some(DirectPromptDecision::Dispatch(Box::new(
            SessionDispatchGuard {
                state: self,
                canonical: canonical.into(),
                raw: raw.into(),
                codex_peer: codex_legacy.map(str::to_owned),
                adapter: effective_adapter,
                origin,
                lane,
                prompt_id: None,
                pre_claim_hold: None,
                require_idle: !force,
                direct_admission_seq,
                claude_dispatch: false,
                owns_direct_park_reservation,
                owns_claude_clear: false,
                completed: false,
            },
        )))
    }

    #[cfg(test)]
    fn release_queued_send_aliases(&self, canonical: &str, raw: &str) {
        let mut guard = self.prompt_queues.lock().unwrap_or_else(|e| e.into_inner());
        guard.active_queue_sends.remove_all_for_session(canonical);
        guard.active_queue_sends.remove_all_for_session(raw);
    }

    /// Explain an automatic drain refusal without claiming or changing pending deliveries.
    pub(crate) fn note_pending_queue_error(
        &self,
        session_key: &str,
        error: &str,
    ) -> Vec<QueuedOperatorPrompt> {
        let mut guard = self.prompt_queues.lock().unwrap_or_else(|e| e.into_inner());
        let Some(queue) = guard.queues.get_mut(session_key) else {
            return Vec::new();
        };
        for item in queue
            .iter_mut()
            .filter(|item| item.delivery_state == QueuedDeliveryState::Pending)
        {
            item.delivery_error = Some(error.to_owned());
        }
        queue.clone()
    }

    /// Complete the exact claim. Failed unknown deliveries are retained as evidence and fenced.
    pub fn finish_queued_prompt(
        &self,
        session_key: &str,
        prompt_id: &str,
        result: Result<(), fl_wire::dispatcher::PushError>,
    ) -> Vec<QueuedOperatorPrompt> {
        let completion = match result {
            Ok(()) => QueuedPromptCompletion::Delivered,
            Err(fl_wire::dispatcher::PushError::NotConnected(error)) => {
                QueuedPromptCompletion::NotConnected(error)
            }
            Err(fl_wire::dispatcher::PushError::Failed(error))
                if is_composer_occupied_error(&error) =>
            {
                QueuedPromptCompletion::Held(error)
            }
            Err(fl_wire::dispatcher::PushError::Failed(error)) => {
                QueuedPromptCompletion::Unconfirmed(error)
            }
        };
        self.complete_queued_prompt(session_key, prompt_id, completion)
    }

    pub(crate) fn finish_unconfirmed_queued_prompt(
        &self,
        session_key: &str,
        prompt_id: &str,
        error: String,
    ) -> Vec<QueuedOperatorPrompt> {
        self.complete_queued_prompt(
            session_key,
            prompt_id,
            QueuedPromptCompletion::Unconfirmed(error),
        )
    }

    pub(crate) fn finish_transient_busy_queued_prompt(
        &self,
        session_key: &str,
        prompt_id: &str,
        error: String,
        hold_reason: &'static str,
        auto_drain: bool,
        pre_claim: Option<&PreClaimHoldState>,
    ) -> (Vec<QueuedOperatorPrompt>, bool) {
        self.complete_queued_prompt_with_change(
            session_key,
            prompt_id,
            QueuedPromptCompletion::DeferredBusy { error, hold_reason },
            auto_drain,
            pre_claim,
        )
    }

    fn complete_queued_prompt(
        &self,
        session_key: &str,
        prompt_id: &str,
        completion: QueuedPromptCompletion,
    ) -> Vec<QueuedOperatorPrompt> {
        self.complete_queued_prompt_with_change(session_key, prompt_id, completion, false, None)
            .0
    }

    fn complete_queued_prompt_with_change(
        &self,
        session_key: &str,
        prompt_id: &str,
        completion: QueuedPromptCompletion,
        auto_drain: bool,
        pre_claim: Option<&PreClaimHoldState>,
    ) -> (Vec<QueuedOperatorPrompt>, bool) {
        let mut guard = self.prompt_queues.lock().unwrap_or_else(|e| e.into_inner());
        let Some(queue) = guard.queues.get_mut(session_key) else {
            return (Vec::new(), false);
        };
        let is_deferred_busy = matches!(completion, QueuedPromptCompletion::DeferredBusy { .. });
        let mut finished_ok = false;
        let mut state_changed = true;
        let mut original = None;
        if let Some(pos) = queue
            .iter()
            .position(|q| q.id == prompt_id && q.delivery_state == QueuedDeliveryState::Sending)
        {
            original = Some((pos, queue[pos].clone()));
            match completion {
                QueuedPromptCompletion::Delivered => {
                    queue.remove(pos);
                    finished_ok = true;
                }
                QueuedPromptCompletion::NotConnected(error) => {
                    queue[pos].delivery_state = QueuedDeliveryState::Pending;
                    queue[pos].delivery_error = Some(error);
                }
                QueuedPromptCompletion::Held(error) => {
                    queue[pos].hold(error);
                }
                QueuedPromptCompletion::DeferredBusy { error, hold_reason } => {
                    let item = &mut queue[pos];
                    item.delivery_state = QueuedDeliveryState::Pending;
                    item.delivery_error = Some(error);
                    item.hold_reason = Some(hold_reason.to_owned());
                    item.refusal_reason = None;
                    item.failure_stage = None;
                    item.codex_thread_unavailable = None;
                    item.retries_exhausted = false;
                    state_changed = pre_claim.is_none_or(|before| !before.matches_settled(item));
                }
                QueuedPromptCompletion::Unconfirmed(error) => {
                    queue[pos].mark_unconfirmed();
                    queue[pos].delivery_error = Some(error);
                    queue[pos].hold_reason = None;
                }
            }
        }
        let composer_held = (!is_deferred_busy)
            .then(|| {
                queue.iter().find(|q| {
                    q.id == prompt_id
                        && q.delivery_state == QueuedDeliveryState::Pending
                        && q.delivery_error
                            .as_deref()
                            .is_some_and(is_composer_occupied_error)
                })
            })
            .flatten();
        let busy_hold = composer_held.map(QueuedOperatorPrompt::is_busy_hold);
        let out = queue.clone();
        if is_deferred_busy {
            if auto_drain && !state_changed {
                let count = guard
                    .transient_busy_auto_retries
                    .get(prompt_id)
                    .map_or(0, |(retries, _)| *retries)
                    .saturating_add(1);
                let idx = (count as usize - 1).min(TRANSIENT_BUSY_AUTO_RETRY_BACKOFFS.len() - 1);
                let next_retry_at = Instant::now() + TRANSIENT_BUSY_AUTO_RETRY_BACKOFFS[idx];
                guard
                    .transient_busy_auto_retries
                    .insert(prompt_id.to_owned(), (count, next_retry_at));
            } else {
                // Leave the initial transition into transient hold and explicit Send Now unthrottled
                // so recovery is immediate as soon as contention clears.
                guard.transient_busy_auto_retries.remove(prompt_id);
            }
        } else {
            guard.transient_busy_auto_retries.remove(prompt_id);
        }
        if finished_ok {
            guard.composer_hold_probes.remove(prompt_id);
            guard.clear_transient_busy_retries_for_session(session_key);
            if out.is_empty() {
                guard.queues.remove(session_key);
            }
        }
        if let Some(busy) = busy_hold {
            // A changed hold reason starts a fresh probe budget, as in
            // `update_bound_hold_reason`.
            let fresh = (0, stamp::now().unix_millis() as i64, busy);
            guard
                .composer_hold_probes
                .entry(prompt_id.to_string())
                .and_modify(|probe| {
                    if probe.2 != busy {
                        *probe = fresh;
                    }
                })
                .or_insert(fresh);
        }
        if let Some((pos, mut row)) = original
            && !guard.checkpoint()
        {
            // The transport may have accepted the write. Keep that uncertainty
            // visible until the owner checks the conversation and journal.
            row.mark_unconfirmed();
            row.delivery_error = Some(
                "Queue settlement unavailable. Verify the original conversation before retrying."
                    .into(),
            );
            let queue = guard.queues.entry(session_key.to_owned()).or_default();
            if finished_ok {
                queue.insert(pos, row);
            } else {
                queue[pos] = row;
            }
            return (queue.clone(), true);
        }
        (out, state_changed)
    }

    pub(crate) fn finish_bound_claude_hold(
        &self,
        session_key: &str,
        prompt_id: &str,
        reason: String,
        stream: fl_host_proto::StreamId,
    ) -> Vec<QueuedOperatorPrompt> {
        let mut queues = self.prompt_queues.lock().unwrap_or_else(|e| e.into_inner());
        let mut probe = queues.composer_hold_probes.get(prompt_id).copied();
        let Some(queue) = queues.queues.get_mut(session_key) else {
            return Vec::new();
        };
        if let Some(item) = queue.iter_mut().find(|item| {
            item.id == prompt_id && item.delivery_state == QueuedDeliveryState::Sending
        }) {
            if item.claude_invalidated {
                item.refuse(PARKED_PROMPT_REPLACED.into(), Some("session_replaced"));
                probe = None;
            } else {
                item.claude_stream = Some(stream);
                item.hold(reason);
                let busy = item.is_busy_hold();
                if probe.is_some_and(|(_, _, was_busy)| busy != was_busy) {
                    probe = None;
                }
                item.retries_exhausted =
                    !busy && probe.is_some_and(|(count, _, _)| count >= COMPOSER_HELD_MAX_PROBES);
            }
        }
        let snapshot = queue.clone();
        if probe.is_none() {
            queues.composer_hold_probes.remove(prompt_id);
        }
        queues.transient_busy_auto_retries.remove(prompt_id);
        queues.archive_refused_claude_drafts(session_key);
        queues.checkpoint();
        snapshot
    }

    /// An owner action re-arms a bounded composer hold without changing its reason.
    pub(crate) fn reset_composer_hold_probe(&self, prompt_id: &str, now_ms: i64) {
        let mut guard = self.prompt_queues.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(item) = guard
            .queues
            .values_mut()
            .flatten()
            .find(|item| item.id == prompt_id)
        {
            item.retries_exhausted = false;
            let busy = item.is_busy_hold();
            guard
                .composer_hold_probes
                .insert(prompt_id.to_string(), (0, now_ms, busy));
        }
    }

    /// Record a new observation from an exact bound-Host probe. Busy probes do not
    /// spend the budget for a composer obstruction, and vice versa.
    pub(crate) fn update_bound_hold_reason(
        &self,
        session_key: &str,
        prompt_id: &str,
        reason: String,
    ) -> bool {
        let mut guard = self.prompt_queues.lock().unwrap_or_else(|e| e.into_inner());
        let Some(item) = guard.queues.get_mut(session_key).and_then(|queue| {
            queue.iter_mut().find(|item| {
                item.id == prompt_id
                    && item.delivery_state == QueuedDeliveryState::Pending
                    && item.hold_reason.is_some()
            })
        }) else {
            return false;
        };
        let was_busy = item.is_busy_hold();
        let new_reason = composer_hold_reason(&reason);
        if item.hold_reason.as_deref() == Some(new_reason) {
            return false;
        }
        item.hold(reason);
        let busy = item.is_busy_hold();
        if busy != was_busy
            && let Some(probe) = guard.composer_hold_probes.get_mut(prompt_id)
        {
            // Keep the current backoff deadline, but count the current observation
            // as the first probe of the newly observed kind.
            probe.0 = 1;
            probe.2 = busy;
        }
        true
    }

    pub(crate) fn mark_hold_retries_exhausted(&self, session_key: &str, prompt_id: &str) -> bool {
        let mut guard = self.prompt_queues.lock().unwrap_or_else(|e| e.into_inner());
        if guard
            .composer_hold_probes
            .get(prompt_id)
            .is_none_or(|(count, _, busy)| *busy || *count < COMPOSER_HELD_MAX_PROBES)
        {
            return false;
        }
        let Some(item) = guard.queues.get_mut(session_key).and_then(|queue| {
            queue.iter_mut().find(|item| {
                item.id == prompt_id
                    && item.delivery_state == QueuedDeliveryState::Pending
                    && item.hold_reason.is_some()
                    && !item.is_busy_hold()
            })
        }) else {
            return false;
        };
        item.retries_exhausted = true;
        true
    }

    /// Whether `prompt_id` in `session_key`'s queue is a retryable composer-occupied hold.
    pub(crate) fn is_composer_held_prompt(&self, session_key: &str, prompt_id: &str) -> bool {
        let guard = self.prompt_queues.lock().unwrap_or_else(|e| e.into_inner());
        guard.queues.get(session_key).is_some_and(|q| {
            q.iter().any(|item| {
                item.id == prompt_id
                    && item.delivery_state == QueuedDeliveryState::Pending
                    && item
                        .delivery_error
                        .as_deref()
                        .is_some_and(is_composer_occupied_error)
            })
        })
    }

    /// Whether the bounded re-probe for a composer-held prompt is due at `now_ms`.
    #[cfg(test)]
    pub(crate) fn composer_hold_probe_due(&self, prompt_id: &str, now_ms: i64) -> bool {
        let guard = self.prompt_queues.lock().unwrap_or_else(|e| e.into_inner());
        match guard.composer_hold_probes.get(prompt_id) {
            Some((probes, _, false)) if *probes >= COMPOSER_HELD_MAX_PROBES => false,
            Some((_, next_at, _)) => now_ms >= *next_at,
            None => true,
        }
    }

    /// Schedule the next zero-key probe. Known busy holds continue at the maximum
    /// interval, with a saturating count to keep the bookkeeping bounded.
    pub(crate) fn note_composer_hold_probe(&self, prompt_id: &str, now_ms: i64) -> Option<u32> {
        let mut guard = self.prompt_queues.lock().unwrap_or_else(|e| e.into_inner());
        let busy = guard
            .queues
            .values()
            .flatten()
            .find(|item| item.id == prompt_id && item.hold_reason.is_some())?
            .is_busy_hold();
        let entry = guard
            .composer_hold_probes
            .entry(prompt_id.to_string())
            .or_insert((0, now_ms, busy));
        if (!entry.2 && entry.0 >= COMPOSER_HELD_MAX_PROBES) || now_ms < entry.1 {
            return None;
        }
        entry.0 = entry.0.saturating_add(1);
        let backoff = (COMPOSER_HELD_INITIAL_BACKOFF_MS << (entry.0 - 1).min(4))
            .min(COMPOSER_HELD_MAX_BACKOFF_MS);
        entry.1 = now_ms.saturating_add(backoff);
        Some(entry.0)
    }

    /// Release a composer-held prompt for redelivery only when a passive probe positively
    /// observed a clean composer (`Some(true)`). `Some(false)` (non-wire input or a dialog
    /// still present) and `None` (composer not observable) keep the hold; no keys are ever
    /// sent by the probe itself.
    pub(crate) fn release_composer_held_prompt(
        &self,
        session_key: &str,
        prompt_id: &str,
        ready: Option<bool>,
    ) -> bool {
        if ready != Some(true) {
            return false;
        }
        let mut guard = self.prompt_queues.lock().unwrap_or_else(|e| e.into_inner());
        let Some(queue) = guard.queues.get_mut(session_key) else {
            return false;
        };
        let Some(item) = queue.iter_mut().find(|q| {
            q.id == prompt_id
                && q.delivery_state == QueuedDeliveryState::Pending
                && q.delivery_error
                    .as_deref()
                    .is_some_and(is_composer_occupied_error)
        }) else {
            return false;
        };
        item.delivery_error = None;
        item.hold_reason = None;
        item.retries_exhausted = false;
        if item.claude_stream.is_none() {
            guard.composer_hold_probes.remove(prompt_id);
        }
        true
    }

    /// Hold a known refusal without allowing a later automatic drain to change its intent.
    pub(crate) fn hold_refused_queued_prompt(
        &self,
        session_key: &str,
        prompt_id: &str,
        error: String,
        reason: Option<&str>,
        failure_stage: Option<QueuedPromptFailureStage>,
        codex_thread_unavailable: Option<fl_wire::CodexThreadUnavailable>,
    ) -> Vec<QueuedOperatorPrompt> {
        let mut guard = self.prompt_queues.lock().unwrap_or_else(|e| e.into_inner());
        let Some(queue) = guard.queues.get_mut(session_key) else {
            return Vec::new();
        };
        if let Some(item) = queue
            .iter_mut()
            .find(|q| q.id == prompt_id && q.delivery_state == QueuedDeliveryState::Sending)
        {
            item.refuse(error, reason);
            item.failure_stage = failure_stage;
            item.codex_thread_unavailable = codex_thread_unavailable;
        }
        let remaining = queue.clone();
        guard.composer_hold_probes.remove(prompt_id);
        guard.transient_busy_auto_retries.remove(prompt_id);
        guard.archive_refused_claude_drafts(session_key);
        guard.checkpoint();
        remaining
    }

    /// Capture the queue admission boundary before starting a session replacement.
    pub(crate) fn queued_prompt_admission_watermark(&self) -> u64 {
        self.prompt_queues
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .next_seq
    }

    /// A session replacement invalidates the old registration's queued drafts. A newer
    /// registration may reuse the same native ID, so leave later admissions alone.
    pub(crate) fn invalidate_restarted_claude_prompts(&self, persona: &str, watermark: u64) {
        let mut guard = self.prompt_queues.lock().unwrap_or_else(|e| e.into_inner());
        for reservation in guard.direct_park_reservations.values_mut() {
            if reservation.admission_seq <= watermark
                && reservation.persona.eq_ignore_ascii_case(persona)
            {
                reservation.invalidated = true;
            }
        }
        let mut invalidated = std::collections::BTreeSet::new();
        for (key, queue) in &mut guard.queues {
            for item in queue {
                if item.admission_seq <= watermark
                    && item
                        .claude_binding
                        .as_ref()
                        .is_some_and(|binding| binding.persona_name().eq_ignore_ascii_case(persona))
                    && item.invalidate_claude_target()
                {
                    invalidated.insert(key.clone());
                }
            }
        }
        if !invalidated.is_empty() {
            for key in &invalidated {
                guard.archive_refused_claude_drafts(key);
            }
            guard.checkpoint();
            for key in invalidated {
                self.broadcast_queue_invalidation(&key, Some(persona));
            }
        }
    }

    fn broadcast_queue_invalidation(&self, session_key: &str, persona: Option<&str>) {
        self.broadcast(
            "session",
            "queue_updated",
            serde_json::json!({
                "session_id": session_key,
                "persona": persona,
            }),
        );
    }

    /// Durably pin all matching empty-id placeholder items across every queue and
    /// matching placeholder in-flight markers for `(adapter, persona)` to `native_id`
    /// under one lock acquisition and one checkpoint, rolling back every mutated row
    /// and flight pin if checkpointing fails.
    pub(crate) fn pin_matching_placeholders_to_native_session(
        &self,
        adapter: Option<&str>,
        persona: Option<&str>,
        native_id: &str,
    ) -> bool {
        let mut guard = self.prompt_queues.lock().unwrap_or_else(|e| e.into_inner());
        let previous = guard.pin_matching_placeholders_in_memory(adapter, persona, native_id);
        let pinned_flights =
            guard.pin_matching_placeholder_flights_in_memory(adapter, persona, native_id);
        if previous.is_empty() {
            return !pinned_flights.is_empty();
        }
        if !guard.checkpoint() {
            guard.rollback_pinned_placeholders(previous);
            guard.rollback_pinned_placeholder_flights(pinned_flights);
            return false;
        }
        true
    }

    pub(crate) fn queue_has_foreign_persona_item_for_owner(
        &self,
        key: &str,
        owner: QueueClearOwner<'_>,
    ) -> bool {
        let owner = owner.canonical();
        let Some(owner_persona) = owner.owner_persona else {
            return false;
        };
        let guard = self.prompt_queues.lock().unwrap_or_else(|e| e.into_inner());
        guard.queues.get(key).is_some_and(|queue| {
            queue.iter().any(|item| {
                item.item_owner_persona()
                    .is_some_and(|persona| !persona.eq_ignore_ascii_case(owner_persona))
            })
        })
    }

    pub(crate) fn in_flight_has_foreign_persona_for_owner(
        &self,
        key: &str,
        owner: QueueClearOwner<'_>,
    ) -> bool {
        let owner = owner.canonical();
        if !owner.is_scoped() {
            return false;
        }
        let key_lower = key.to_ascii_lowercase();
        let key_is_owners_hosted_id =
            fl_wire::identity::parse_hosted_identity(key).is_ok_and(|(vendor, persona)| {
                owner
                    .adapter
                    .is_some_and(|oa| vendor.eq_ignore_ascii_case(oa))
                    && owner
                        .owner_persona
                        .is_some_and(|op| persona.eq_ignore_ascii_case(op))
            });
        let guard = self.prompt_queues.lock().unwrap_or_else(|e| e.into_inner());
        guard
            .in_flight
            .iter()
            .any(|((flight_key, stored_adapter), flight)| {
                if flight_key != key && *flight_key != key_lower {
                    return false;
                }
                let foreign_persona = owner.owner_persona.is_some_and(|owner_persona| {
                    flight
                        .origin
                        .owner_persona()
                        .is_some_and(|fp| !fp.eq_ignore_ascii_case(owner_persona))
                });
                let foreign_adapter = !key_is_owners_hosted_id
                    && owner.adapter.is_some_and(|owner_adapter| {
                        stored_adapter.as_deref().is_some_and(|actual| {
                            !actual.eq_ignore_ascii_case(owner_adapter)
                                && !(owner.allow_same_persona_webhook
                                    && owner.owner_persona.is_some_and(|owner_persona| {
                                        flight
                                            .origin
                                            .owner_persona()
                                            .is_none_or(|fp| fp.eq_ignore_ascii_case(owner_persona))
                                    })
                                    && actual.eq_ignore_ascii_case("webhook"))
                        })
                    });
                foreign_persona || foreign_adapter
            })
    }

    /// Clear any empty-id placeholder queues and in-flight markers matching `(vendor, persona)`
    /// (case-insensitively across `guard.queues` and `guard.in_flight`), scoped strictly to
    /// `(vendor, persona)` so co-resident foreign vendors and foreign personas are untouched.
    pub(crate) fn clear_placeholder_prompt_queues_for_owner(
        &self,
        vendor: &str,
        persona: &str,
        include_bound_claude: bool,
    ) {
        let canonical_vendor = fl_wire::identity::canonical_vendor_id(vendor.trim());
        let persona = persona.trim();
        if canonical_vendor.is_empty() || persona.is_empty() {
            return;
        }
        let matching_keys: Vec<String> = {
            let guard = self.prompt_queues.lock().unwrap_or_else(|e| e.into_inner());
            let mut keys = BTreeSet::new();
            for key in guard.queues.keys() {
                if crate::lifecycle::matches_route_placeholder(canonical_vendor, Some(persona), key)
                {
                    keys.insert(key.clone());
                }
            }
            for ((key, _), lane, flight) in guard.in_flight.iter_with_lane() {
                if (lane == FlightLane::Placeholder
                    || matches!(flight.origin, FlightOrigin::Unspecified { .. }))
                    && !flight.origin.is_concrete()
                    && flight.origin.matches_placeholder_owner(persona)
                    && crate::lifecycle::matches_route_placeholder(
                        canonical_vendor,
                        Some(persona),
                        key,
                    )
                {
                    keys.insert(key.clone());
                }
            }
            keys.into_iter().collect()
        };
        if matching_keys.is_empty() {
            return;
        }
        let key_refs: BTreeSet<&str> = matching_keys.iter().map(String::as_str).collect();
        let owner = QueueClearOwner {
            adapter: Some(canonical_vendor),
            owner_persona: Some(persona),
            allow_same_persona_webhook: false,
        };
        self.clear_session_prompt_queue_entries_for_owner_with_scope(
            &key_refs,
            include_bound_claude,
            owner,
            true,
        );
    }

    /// Clearing a session cannot erase an in-progress or uncertain delivery.
    pub fn clear_session_prompt_queue(&self, session_key: &str) {
        self.clear_session_prompt_queue_entries_for_owner(
            &BTreeSet::from([session_key]),
            true,
            QueueClearOwner::default(),
        );
    }

    pub(crate) fn clear_session_prompt_queue_for_owner(
        &self,
        session_key: &str,
        owner: QueueClearOwner<'_>,
    ) {
        self.clear_session_prompt_queue_entries_for_owner(
            &BTreeSet::from([session_key]),
            true,
            owner,
        );
    }

    /// Remodel invalidates bound Claude drafts by original persona and admission.
    pub(crate) fn clear_legacy_session_prompt_queue_for_owner(
        &self,
        session_key: &str,
        owner: QueueClearOwner<'_>,
    ) {
        self.clear_session_prompt_queue_entries_for_owner(
            &BTreeSet::from([session_key]),
            false,
            owner,
        );
    }

    /// Native rewind must retain pending prompts until it succeeds. Before the
    /// call, prove we can still write the unchanged image under the reset claim.
    fn preflight_queue_clear(&self, keys: &BTreeSet<&str>) -> bool {
        let Ok(mut guard) = self.prompt_queues.lock() else {
            return false;
        };
        guard.queue_available()
            && (!keys.iter().any(|key| guard.queues.contains_key(*key)) || guard.checkpoint())
    }

    /// A reset can address the same session by several names. Commit all affected
    /// queues together before invalidating any process-local state or notifying Deck.
    ///
    /// When `scoped_adapter` is `Some(adapter)`, clearing is restricted strictly to
    /// that adapter (leaving foreign adapters untouched, and leaving unscoped rows/flights
    /// untouched on colliding keys). Saved routes are loaded before locking so there is
    /// no lock-drop TOCTOU.
    #[cfg(test)]
    pub(crate) fn clear_session_prompt_queue_entries_for_adapter(
        &self,
        keys: &BTreeSet<&str>,
        include_bound_claude: bool,
        scoped_adapter: Option<&str>,
    ) -> bool {
        self.clear_session_prompt_queue_entries_for_owner(
            keys,
            include_bound_claude,
            QueueClearOwner::adapter(scoped_adapter),
        )
    }

    /// Commit all affected queues together under an explicit [`QueueClearOwner`].
    /// Saved routes are loaded before acquiring `self.prompt_queues` so there is
    /// no lock-drop TOCTOU.
    pub(crate) fn clear_session_prompt_queue_entries_for_owner(
        &self,
        keys: &BTreeSet<&str>,
        include_bound_claude: bool,
        owner: QueueClearOwner<'_>,
    ) -> bool {
        self.clear_session_prompt_queue_entries_for_owner_with_scope(
            keys,
            include_bound_claude,
            owner,
            false,
        )
    }

    pub(crate) fn clear_session_prompt_queue_entries_for_owner_with_scope(
        &self,
        keys: &BTreeSet<&str>,
        include_bound_claude: bool,
        owner: QueueClearOwner<'_>,
        placeholder_sweep_only: bool,
    ) -> bool {
        let canonical_owner = owner.canonical();
        let saved_routes = canonical_owner
            .is_scoped()
            .then(|| self.route_files().load());
        self.clear_session_prompt_queue_entries_inner(
            keys,
            include_bound_claude,
            saved_routes.as_ref(),
            placeholder_sweep_only,
            |_, _| canonical_owner,
        )
    }

    /// Compatibility wrapper retaining the 2-arg signature for Antigravity reset tests:
    /// loads `saved_routes` once before acquiring the lock (zero lock-drop TOCTOU) and
    /// scopes to Antigravity only for keys owned by `active_antigravity_resets`.
    #[cfg(test)]
    fn clear_session_prompt_queue_entries(
        &self,
        keys: &BTreeSet<&str>,
        include_bound_claude: bool,
    ) -> bool {
        let saved_routes = self.route_files().load();
        self.clear_session_prompt_queue_entries_inner(
            keys,
            include_bound_claude,
            Some(&saved_routes),
            false,
            |guard, key| {
                QueueClearOwner::adapter(
                    guard
                        .active_antigravity_resets
                        .contains(key)
                        .then_some(antigravity_route::VENDOR_ID),
                )
            },
        )
    }

    fn clear_session_prompt_queue_entries_inner<'a>(
        &self,
        keys: &BTreeSet<&str>,
        include_bound_claude: bool,
        saved_routes: Option<&fl_wire::identity::RouteTable>,
        placeholder_sweep_only: bool,
        resolve_owner: impl Fn(&PromptQueueState, &str) -> QueueClearOwner<'a>,
    ) -> bool {
        let empty_snap = discovery::DiscoveryStoreSnapshot::default();
        let Ok(mut guard) = self.prompt_queues.lock() else {
            return false;
        };
        if !guard.queue_available() {
            return false;
        }
        let originals: Vec<_> = keys
            .iter()
            .filter_map(|&key| guard.queues.get(key).map(|items| (key, items.clone())))
            .collect();
        if !originals.is_empty() && !guard.begin_clear() {
            return false;
        }
        let key_collides_for_owner =
            |guard: &PromptQueueState,
             key: &str,
             owner: QueueClearOwner<'_>,
             foreign_route_owns_key: bool| {
                if !owner.is_scoped() {
                    return false;
                }
                foreign_route_owns_key
                    || saved_routes.is_some_and(|routes| {
                        discovery::routes_have_multi_adapter_id_collision(routes, &empty_snap, key)
                    })
                    || queue_has_foreign_item_in_state(guard, key, owner)
                    || guard
                        .in_flight
                        .iter()
                        .any(|((flight_key, stored), flight)| {
                            flight_key == key
                                && (owner.owner_persona.is_some_and(|persona| {
                                    flight
                                        .origin
                                        .owner_persona()
                                        .is_some_and(|fp| !fp.eq_ignore_ascii_case(persona))
                                }) || owner.adapter.is_some_and(|owner_adapter| {
                                    stored.as_deref().is_some_and(|actual| {
                                        !actual.eq_ignore_ascii_case(owner_adapter)
                                            && !(owner.allow_same_persona_webhook
                                                && actual.eq_ignore_ascii_case("webhook"))
                                    })
                                }))
                        })
                    || (owner.adapter.is_some_and(|adapter| {
                        !adapter.eq_ignore_ascii_case(antigravity_route::VENDOR_ID)
                    }) && guard.active_antigravity_resets.contains(key))
            };
        let key_owners: BTreeMap<&str, (QueueClearOwner<'a>, bool, bool, bool)> = keys
            .iter()
            .map(|&key| {
                let owner = resolve_owner(&guard, key).canonical();
                let foreign_route =
                    saved_routes.is_some_and(|routes| key_has_foreign_route(routes, key, owner));
                let foreign_same_adapter = saved_routes
                    .is_some_and(|routes| key_has_foreign_same_adapter_route(routes, key, owner))
                    || queue_has_foreign_same_adapter_item(&guard, key, owner)
                    || flight_has_foreign_same_adapter_persona(&guard, key, owner);
                let collides = key_collides_for_owner(&guard, key, owner, foreign_route);
                (key, (owner, collides, foreign_route, foreign_same_adapter))
            })
            .collect();
        let mut archived = Vec::new();
        let mut invalidated = Vec::new();
        let probes = guard.composer_hold_probes.clone();
        for &(key, _) in &originals {
            let (owner, collides, foreign_route, foreign_same_adapter) = key_owners[key];
            let protect_active_agy =
                owner.adapter.is_none() && guard.active_antigravity_resets.contains(key);
            if let Some(queue) = guard.queues.get_mut(key) {
                queue.retain_mut(|item| {
                    if protect_active_agy
                        && item.item_adapter().is_some_and(|actual| {
                            actual.eq_ignore_ascii_case(antigravity_route::VENDOR_ID)
                        })
                    {
                        return true;
                    }
                    if !owner_matches_item(
                        item,
                        owner,
                        collides,
                        foreign_route,
                        foreign_same_adapter,
                        placeholder_sweep_only,
                    ) {
                        return true;
                    }
                    if item.claude_binding.is_some() {
                        if include_bound_claude && item.invalidate_claude_target() {
                            invalidated.push(item.id.clone());
                        }
                        return true;
                    }
                    if item.delivery_state == QueuedDeliveryState::Pending {
                        invalidated.push(item.id.clone());
                        return false;
                    }
                    true
                });
            }
            if owner
                .adapter
                .is_none_or(|adapter| adapter.eq_ignore_ascii_case(claude_route::VENDOR_ID))
            {
                if guard.archive_refused_claude_drafts_for_persona(key, owner.owner_persona) {
                    archived.push(key);
                }
            } else if guard.queues.get(key).is_some_and(Vec::is_empty) {
                guard.queues.remove(key);
            }
        }
        if !originals.is_empty() && !guard.finish_clear() {
            for (key, items) in originals {
                for item in &items {
                    guard.refused_claude_drafts.remove(&item.id);
                }
                guard.queues.insert(key.to_owned(), items);
            }
            guard.composer_hold_probes = probes;
            return false;
        }
        for id in invalidated {
            guard.composer_hold_probes.remove(&id);
        }
        for &key in keys {
            let (owner, collides, foreign_route, foreign_same_adapter) = key_owners[key];
            if include_bound_claude
                && owner
                    .adapter
                    .is_none_or(|adapter| adapter.eq_ignore_ascii_case(claude_route::VENDOR_ID))
                && let Some(reservation) = guard.direct_park_reservations.get_mut(key)
                && owner
                    .owner_persona
                    .is_none_or(|persona| reservation.persona.eq_ignore_ascii_case(persona))
            {
                reservation.invalidated = true;
            }
            let protect_active_agy =
                owner.adapter.is_none() && guard.active_antigravity_resets.contains(key);
            guard
                .in_flight
                .retain_for_session_with_adapter(key, |stored, flight| {
                    if protect_active_agy
                        && stored.is_some_and(|actual| {
                            actual.eq_ignore_ascii_case(antigravity_route::VENDOR_ID)
                        })
                    {
                        return true;
                    }
                    if !owner_matches_flight(
                        stored,
                        flight,
                        owner,
                        collides,
                        foreign_route,
                        foreign_same_adapter,
                        placeholder_sweep_only,
                    ) {
                        return true;
                    }
                    !include_bound_claude && flight.require_observed_completion
                });
        }
        drop(guard);
        for key in archived {
            self.broadcast_queue_invalidation(key, None);
        }
        true
    }

    pub fn remove_queued_prompt(
        &self,
        session_key: &str,
        prompt_id: &str,
    ) -> Option<(QueuedOperatorPrompt, Vec<QueuedOperatorPrompt>)> {
        let mut guard = self.prompt_queues.lock().unwrap_or_else(|e| e.into_inner());
        let target_adapter = guard
            .queues
            .get(session_key)
            .and_then(|queue| queue.iter().find(|item| item.id == prompt_id))
            .and_then(|item| item.item_adapter().map(str::to_owned));
        // A dispatch remains in progress until its in-flight marker is recorded.
        if guard
            .active_queue_sends
            .blocks(session_key, target_adapter.as_deref())
        {
            return None;
        }
        let queue = guard.queues.get_mut(session_key)?;
        let pos = queue.iter().position(|item| {
            item.id == prompt_id && item.delivery_state != QueuedDeliveryState::Sending
        })?;
        let item = queue.remove(pos);
        let remaining = queue.clone();
        if !guard.checkpoint() {
            guard.queues.get_mut(session_key)?.insert(pos, item);
            return None;
        }
        if remaining.is_empty() {
            guard.queues.remove(session_key);
        }
        guard.composer_hold_probes.remove(prompt_id);
        guard.transient_busy_auto_retries.remove(prompt_id);
        guard.clear_transient_busy_retries_for_session(session_key);
        if item.delivery_state == QueuedDeliveryState::Unconfirmed {
            // Only unwind-owned fences carry queue aliases. Do not clear a later direct
            // dispatch's unrelated unknown fence, or another alias's unresolved item.
            let item_adapter = canonical_adapter_scope(item.item_adapter());
            let clear: Vec<FlightEntryKey> =
                guard
                    .in_flight
                    .iter_with_lane()
                    .filter_map(|((key, flight_adapter), lane, flight)| {
                        let (canonical, raw) = flight.unwind_queue_keys.as_ref()?;
                        let adapter_matches =
                            match (flight_adapter.as_deref(), item_adapter.as_deref()) {
                                (Some(f), Some(i)) => fl_wire::identity::canonical_vendor_id(f)
                                    .eq_ignore_ascii_case(i),
                                (None, None) => true,
                                (None, Some(_)) => !guard
                                    .queue_has_other_adapter(session_key, item_adapter.as_deref()),
                                (Some(_), None) => false,
                            };
                        if !flight.require_observed_completion
                            || (session_key != canonical && session_key != raw)
                            || !adapter_matches
                            || !flight_matches_queued_item_lane_and_persona(flight, lane, &item)
                        {
                            return None;
                        }
                        let unresolved = [canonical, raw].into_iter().any(|alias| {
                            guard.queues.get(alias).is_some_and(|q| {
                                q.iter().any(|other| {
                                    item_matches_adapter(other, flight_adapter.as_deref())
                                        && flight_matches_queued_item_lane_and_persona(
                                            flight, lane, other,
                                        )
                                        && matches!(
                                            other.delivery_state,
                                            QueuedDeliveryState::Sending
                                                | QueuedDeliveryState::Unconfirmed
                                        )
                                })
                            })
                        });
                        (!unresolved).then(|| (key.clone(), flight_adapter.clone(), lane))
                    })
                    .collect();
            for key in clear {
                guard.in_flight.remove_exact_key(&key);
            }
        }
        Some((item, remaining))
    }

    pub(crate) fn update_queued_prompt(
        &self,
        session_key: &str,
        prompt_id: &str,
        new_prompt: String,
    ) -> Result<Option<(QueuedOperatorPrompt, Vec<QueuedOperatorPrompt>)>, QueuedPromptTooLarge>
    {
        let mut guard = self.prompt_queues.lock().unwrap_or_else(|e| e.into_inner());
        let Some(queue) = guard.queues.get_mut(session_key) else {
            return Ok(None);
        };
        let Some(item) = queue.iter_mut().find(|item| {
            item.id == prompt_id && item.delivery_state == QueuedDeliveryState::Pending
        }) else {
            return Ok(None);
        };
        let mut effective_body = new_prompt.clone();
        for saved in &item.attachments {
            effective_body.push_str(&format!(
                "\n\n[Attached file: {} ({})]",
                saved.path, saved.url
            ));
        }
        if effective_body.len() > MAX_QUEUED_PROMPT_BYTES {
            return Err(QueuedPromptTooLarge);
        }
        let previous = item.clone();
        item.prompt = new_prompt;
        item.effective_body = effective_body;
        let updated = item.clone();
        let snapshot = queue.clone();
        if !guard.checkpoint() {
            if let Some(row) = guard
                .queues
                .get_mut(session_key)
                .and_then(|queue| queue.iter_mut().find(|row| row.id == prompt_id))
            {
                *row = previous;
            }
            return Ok(None);
        }
        guard.transient_busy_auto_retries.remove(prompt_id);
        guard.clear_transient_busy_retries_for_session(session_key);
        Ok(Some((updated, snapshot)))
    }

    pub fn is_session_busy(&self, store: &AnyStore, session_id: &str) -> bool {
        let snap = discovery::snapshot_discovery_store(store);
        self.is_session_busy_from_snapshot(session_id, &snap)
    }

    /// Whether a send's completion cannot yet be established from a reliable baseline.
    #[cfg(test)]
    pub(crate) fn session_in_flight_unconfirmed(&self, session_id: &str) -> bool {
        self.session_in_flight_unconfirmed_for_adapter(session_id, None)
    }

    pub(crate) fn session_in_flight_unconfirmed_for_adapter(
        &self,
        session_id: &str,
        expected_adapter: Option<&str>,
    ) -> bool {
        self.session_in_flight_unconfirmed_for_adapter_in_lane(
            session_id,
            expected_adapter,
            FlightLane::Concrete,
            None,
        )
    }

    pub(crate) fn session_in_flight_unconfirmed_for_adapter_in_lane(
        &self,
        session_id: &str,
        expected_adapter: Option<&str>,
        target_lane: FlightLane,
        owner_persona: Option<&str>,
    ) -> bool {
        let owner_persona = owner_persona.map(str::trim).filter(|p| !p.is_empty());
        let queues = self.prompt_queues.lock().unwrap_or_else(|e| e.into_inner());
        queues.queues.get(session_id).is_some_and(|queue| {
            queue.iter().any(|item| {
                if item.delivery_state != QueuedDeliveryState::Unconfirmed
                    || !item.is_recovered()
                    || !item_matches_adapter(item, expected_adapter)
                {
                    return false;
                }
                let item_lane = FlightLane::for_placeholder(item.empty_id_placeholder);
                match target_lane {
                    FlightLane::Concrete => {
                        item_lane == FlightLane::Concrete
                            && item.explicit_pinned_destination().is_none_or(|dest| {
                                dest == session_id
                                    || (item.intended_codex_thread_id.as_deref() == Some(dest)
                                        && session_id
                                            .strip_prefix(codex_route::LEGACY_SESSION_ID_PREFIX)
                                            == Some(dest))
                            })
                    }
                    FlightLane::Placeholder => {
                        let legacy_non_pinned = !item.empty_id_placeholder
                            && item.explicit_pinned_destination().is_none();
                        let lane_matches =
                            item_lane == FlightLane::Placeholder || legacy_non_pinned;
                        let persona_matches = match (owner_persona, item.item_owner_persona()) {
                            (Some(want), Some(actual)) => want.eq_ignore_ascii_case(actual),
                            _ => true,
                        };
                        lane_matches && persona_matches
                    }
                }
            })
        }) || queues
            .in_flight
            .matching_for_target(session_id, expected_adapter, target_lane, owner_persona)
            .any(|flight| flight.require_observed_completion && flight.codex_completion.is_none())
            || (target_lane == FlightLane::Concrete
                && canonical_adapter_scope(expected_adapter).is_some_and(|adapter| {
                    queues
                        .in_flight
                        .iter_with_lane()
                        .any(|((key, stored), lane, flight)| {
                            (lane == FlightLane::Placeholder
                                || (key != session_id
                                    && matches!(flight.origin, FlightOrigin::Unspecified { .. })))
                                && flight.require_observed_completion
                                && flight.codex_completion.is_none()
                                && {
                                    let foreign_queue = owner_persona.is_some_and(|persona| {
                                        queue_has_foreign_same_adapter_item_for_persona(
                                            &queues.queues,
                                            key,
                                            &adapter,
                                            persona,
                                        )
                                    });
                                    placeholder_flight_matches_concrete_target(
                                        key,
                                        stored.as_deref(),
                                        flight,
                                        session_id,
                                        &adapter,
                                        owner_persona,
                                        foreign_queue,
                                    )
                                }
                        })
                }))
    }

    pub(crate) fn has_any_in_flight_or_active_send(&self, session_id: &str) -> bool {
        let queues = self.prompt_queues.lock().unwrap_or_else(|e| e.into_inner());
        queues.in_flight.contains_any(session_id)
            || queues.active_queue_sends.contains_any(session_id)
    }

    pub(crate) fn has_unconfirmed_claude_dispatch(&self, session_id: &str) -> bool {
        self.prompt_queues
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .in_flight
            .matching(session_id, Some(claude_route::VENDOR_ID))
            .any(|flight| flight.dispatch == ObservedPromptDispatch::ClaudeUnconfirmed)
    }

    /// Busy check from turns already read. Does not open the store or the transcript file.
    pub fn is_session_busy_from_turns(&self, session_id: &str, turns: &[TranscriptTurn]) -> bool {
        self.is_session_busy_from_observation(session_id, Some(turns))
    }

    /// An unreadable or changing transcript is not evidence that a session is idle.
    pub(crate) fn is_session_busy_from_observation(
        &self,
        session_id: &str,
        observation: Option<&[TranscriptTurn]>,
    ) -> bool {
        self.is_session_busy_from_transcript(session_id, observation, None)
    }

    pub(crate) fn is_session_busy_from_transcript(
        &self,
        session_id: &str,
        observation: Option<&[TranscriptTurn]>,
        codex_rollout: Option<&str>,
    ) -> bool {
        self.is_session_busy_for_prompt(session_id, observation, codex_rollout, None)
    }

    /// Order the start of the read against flight changes, then release the queue before I/O.
    pub(crate) fn begin_qualified_antigravity_observation(&self) -> Instant {
        let _queues = self.prompt_queues.lock().unwrap_or_else(|e| e.into_inner());
        Instant::now()
    }

    pub(crate) fn is_qualified_antigravity_session_busy(
        &self,
        session_id: &str,
        observation: Option<&[TranscriptTurn]>,
        observation_started_at: Instant,
        allow_clear_unscoped: bool,
    ) -> bool {
        self.is_canonical_session_busy_for_adapter(
            session_id,
            observation,
            None,
            Some(observation_started_at),
            Some(antigravity_route::VENDOR_ID),
            allow_clear_unscoped,
            FlightLane::Concrete,
            None,
            || None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn is_canonical_session_busy_for_adapter(
        &self,
        session_id: &str,
        observation: Option<&[TranscriptTurn]>,
        codex_rollout: Option<&str>,
        observation_started_at: Option<Instant>,
        expected_adapter: Option<&str>,
        allow_clear_unscoped: bool,
        target_lane: FlightLane,
        owner_persona: Option<&str>,
        native_queue_busy: impl FnOnce() -> Option<bool>,
    ) -> bool {
        let Some(turns) = observation else {
            return true;
        };
        let transcript_busy = is_transcript_busy(turns);
        let now_ms = stamp::now().unix_millis() as i64;
        let mut guard = self.prompt_queues.lock().unwrap_or_else(|e| e.into_inner());
        let dispatching = guard
            .active_queue_sends
            .blocks(session_id, expected_adapter);
        let keys = guard.in_flight.matching_keys_for_target(
            session_id,
            expected_adapter,
            target_lane,
            owner_persona,
        );
        if observation_started_at.is_some_and(|started_at| {
            dispatching
                || keys.iter().any(|key| {
                    guard
                        .in_flight
                        .get_exact_key(key)
                        .is_some_and(|flight| started_at <= flight.evidence_updated_at)
                })
        }) {
            return true;
        }
        let codex_completions: Vec<_> = keys
            .iter()
            .filter_map(|key| {
                let flight = guard.in_flight.get_exact_key(key)?;
                let completion = flight.codex_completion.clone()?;
                let allow_legacy = !transcript_busy
                    && !turns.is_empty()
                    && now_ms - flight.dispatched_at_ms > 300_000;
                Some((key.clone(), completion, allow_legacy))
            })
            .collect();
        if !codex_completions.is_empty() {
            // Read outside the queue lock, then clear only the same send we observed.
            drop(guard);
            let mut still_active = false;
            let mut observed_keys = Vec::new();
            let effective_codex =
                expected_adapter.or_else(|| codex_rollout.map(|_| codex_route::VENDOR_ID));
            for (key, completion, allow_legacy) in codex_completions {
                let can_clear = adapter_scope_can_complete(
                    key.1.as_deref(),
                    effective_codex,
                    allow_clear_unscoped,
                );
                if can_clear
                    && codex_rollout
                        .is_some_and(|path| completion.observed(path, session_id, allow_legacy))
                {
                    observed_keys.push((key, completion));
                } else {
                    still_active = true;
                }
            }
            let mut guard = self.prompt_queues.lock().unwrap_or_else(|e| e.into_inner());
            for (key, completion) in observed_keys {
                if guard
                    .in_flight
                    .get_exact_key(&key)
                    .and_then(|flight| flight.codex_completion.as_ref())
                    .is_some_and(|current| Arc::ptr_eq(current, &completion))
                {
                    guard.in_flight.remove_exact_key(&key);
                }
            }
            if still_active {
                return true;
            }
            return guard.in_flight.has_matching_for_target(
                session_id,
                expected_adapter,
                target_lane,
                owner_persona,
            );
        }
        let mut in_flight_active = false;
        for key in keys {
            let can_clear = adapter_scope_can_complete(
                key.1.as_deref(),
                expected_adapter,
                allow_clear_unscoped,
            );
            let Some(in_flight) = guard.in_flight.get_exact_key_mut(&key) else {
                continue;
            };
            if dispatching || in_flight.unknown_overridden {
                // Transcript changes while another dispatch is underway cannot prove
                // completion of the earlier prompt.
                in_flight_active = true;
            } else if let Some(baseline) = in_flight.baseline_turn_count {
                let expired = !in_flight.require_observed_completion
                    && now_ms - in_flight.dispatched_at_ms > 300_000;
                let completed = !turns.is_empty()
                    && (turns.len() > baseline || in_flight.baseline_busy)
                    && !transcript_busy;
                if (expired || completed) && can_clear {
                    guard.in_flight.remove_exact_key(&key);
                } else {
                    in_flight_active = true;
                }
            } else if turns.is_empty() {
                // Discovery may temporarily lose a previously observed file during rotation.
                // Empty observations cannot establish a safe baseline for an unknown send.
                in_flight_active = true;
            } else if can_clear {
                // The first reliable observation after an unstable read establishes a baseline;
                // its existing idle turns do not prove completion of the just-sent prompt.
                in_flight.baseline_turn_count = Some(turns.len());
                in_flight.baseline_busy = transcript_busy;
                in_flight.dispatched_at_ms = now_ms;
                in_flight.evidence_updated_at = Instant::now();
                in_flight_active = true;
            } else {
                in_flight_active = true;
            }
        }
        if in_flight_active {
            return true;
        }
        drop(guard);
        native_queue_busy().unwrap_or(transcript_busy)
            || self
                .prompt_queues
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .in_flight
                .has_matching_for_target(session_id, expected_adapter, target_lane, owner_persona)
    }

    /// Reconcile an exact adapter-scoped placeholder-keyed in-flight marker (e.g., `"muse-lyra"`)
    /// against an authoritative transcript observation on the first concrete native session ID
    /// observed for that route. Once pinned to that first native ID, replacement native sessions
    /// never clear the earlier flight.
    #[cfg(test)]
    pub(crate) fn reconcile_placeholder_flight_for_adapter(
        &self,
        placeholder_key: &str,
        canonical_native_id: &str,
        observation: Option<&[TranscriptTurn]>,
        expected_adapter: Option<&str>,
    ) -> bool {
        self.reconcile_placeholder_flight_for_adapter_for_persona(
            placeholder_key,
            canonical_native_id,
            observation,
            expected_adapter,
            None,
        )
    }

    pub(crate) fn reconcile_placeholder_flight_for_adapter_for_persona(
        &self,
        placeholder_key: &str,
        canonical_native_id: &str,
        observation: Option<&[TranscriptTurn]>,
        expected_adapter: Option<&str>,
        owner_persona: Option<&str>,
    ) -> bool {
        let placeholder_key = placeholder_key.trim();
        let canonical_native_id = canonical_native_id.trim();
        if placeholder_key.is_empty() || canonical_native_id.is_empty() {
            return false;
        }
        let Some(adapter) = canonical_adapter_scope(expected_adapter) else {
            return false;
        };
        let owner_persona = owner_persona.map(str::trim).filter(|p| !p.is_empty());
        let mut guard = self.prompt_queues.lock().unwrap_or_else(|e| e.into_inner());
        let dispatching = guard
            .active_queue_sends
            .blocks(placeholder_key, Some(adapter.as_str()))
            || guard
                .active_queue_sends
                .blocks(canonical_native_id, Some(adapter.as_str()));
        let foreign_queue = owner_persona.is_some_and(|persona| {
            queue_has_foreign_same_adapter_item_for_persona(
                &guard.queues,
                placeholder_key,
                &adapter,
                persona,
            )
        });
        let exact_key = {
            let pkey = (
                placeholder_key.to_owned(),
                Some(adapter.clone()),
                FlightLane::Placeholder,
            );
            if guard.in_flight.get_exact_key(&pkey).is_some() {
                Some(pkey)
            } else if placeholder_key != canonical_native_id {
                let ckey = (
                    placeholder_key.to_owned(),
                    Some(adapter.clone()),
                    FlightLane::Concrete,
                );
                guard
                    .in_flight
                    .get_exact_key(&ckey)
                    .is_some_and(|f| matches!(f.origin, FlightOrigin::Unspecified { .. }))
                    .then_some(ckey)
            } else {
                None
            }
        };
        let Some(exact_key) = exact_key else {
            return false;
        };
        let Some(flight) = guard.in_flight.get_exact_key_mut(&exact_key) else {
            return false;
        };
        if flight.origin.is_concrete() {
            return false;
        }
        let already_pinned_to_canonical =
            flight.origin.placeholder_first_native() == Some(canonical_native_id);
        if !already_pinned_to_canonical {
            match owner_persona {
                Some(persona) => {
                    if !flight.origin.matches_placeholder_owner(persona)
                        || (matches!(flight.origin, FlightOrigin::Unspecified { .. })
                            && foreign_queue)
                    {
                        return false;
                    }
                }
                None => {
                    if flight.origin.owner_persona().is_some() {
                        return false;
                    }
                }
            }
        }
        if flight.origin.placeholder_first_native().is_none() {
            flight.origin.pin_first_native(canonical_native_id);
        }
        if flight.origin.placeholder_first_native() != Some(canonical_native_id) {
            return false;
        }
        let Some(turns) = observation else {
            return true;
        };
        if flight.codex_completion.is_some() || dispatching || flight.unknown_overridden {
            return true;
        }
        let transcript_busy = is_transcript_busy(turns);
        let now_ms = stamp::now().unix_millis() as i64;
        if let Some(baseline) = flight.baseline_turn_count {
            let expired =
                !flight.require_observed_completion && now_ms - flight.dispatched_at_ms > 300_000;
            let completed = !turns.is_empty()
                && (turns.len() > baseline || flight.baseline_busy)
                && !transcript_busy;
            if expired || completed {
                guard.in_flight.remove_exact_key(&exact_key);
                return false;
            }
            true
        } else if turns.is_empty() {
            true
        } else {
            flight.baseline_turn_count = Some(turns.len());
            flight.baseline_busy = transcript_busy;
            flight.dispatched_at_ms = now_ms;
            flight.evidence_updated_at = Instant::now();
            true
        }
    }

    #[cfg(test)]
    pub(crate) fn has_persona_placeholder_flight_for_adapter(
        &self,
        persona: Option<&str>,
        expected_adapter: Option<&str>,
    ) -> bool {
        let (Some(adapter), Some(persona)) = (
            canonical_adapter_scope(expected_adapter),
            persona.map(str::trim).filter(|p| !p.is_empty()),
        ) else {
            return false;
        };
        let guard = self.prompt_queues.lock().unwrap_or_else(|e| e.into_inner());
        guard
            .in_flight
            .iter_with_lane()
            .any(|((key, stored), lane, flight)| {
                (lane == FlightLane::Placeholder
                    || matches!(flight.origin, FlightOrigin::Unspecified { .. }))
                    && stored
                        .as_deref()
                        .is_some_and(|actual| actual.eq_ignore_ascii_case(&adapter))
                    && crate::lifecycle::matches_route_placeholder(&adapter, Some(persona), key)
                    && flight.origin.matches_placeholder_owner(persona)
                    && (!matches!(flight.origin, FlightOrigin::Unspecified { .. })
                        || !queue_has_foreign_same_adapter_item_for_persona(
                            &guard.queues,
                            key,
                            &adapter,
                            persona,
                        ))
            })
    }

    pub(crate) fn has_placeholder_flight_for_concrete_target(
        &self,
        canonical_native_id: &str,
        persona: Option<&str>,
        expected_adapter: Option<&str>,
    ) -> bool {
        let canonical_native_id = canonical_native_id.trim();
        let Some(adapter) = canonical_adapter_scope(expected_adapter) else {
            return false;
        };
        if canonical_native_id.is_empty() {
            return false;
        }
        let persona = persona.map(str::trim).filter(|p| !p.is_empty());
        let guard = self.prompt_queues.lock().unwrap_or_else(|e| e.into_inner());
        guard
            .in_flight
            .iter_with_lane()
            .any(|((key, stored), lane, flight)| {
                (lane == FlightLane::Placeholder
                    || matches!(flight.origin, FlightOrigin::Unspecified { .. }))
                    && {
                        let foreign_queue = persona.is_some_and(|p| {
                            queue_has_foreign_same_adapter_item_for_persona(
                                &guard.queues,
                                key,
                                &adapter,
                                p,
                            )
                        });
                        placeholder_flight_matches_concrete_target(
                            key,
                            stored.as_deref(),
                            flight,
                            canonical_native_id,
                            &adapter,
                            persona,
                            foreign_queue,
                        )
                    }
            })
    }

    pub(crate) fn reconcile_persona_placeholder_flights_for_adapter(
        &self,
        persona: Option<&str>,
        canonical_native_id: &str,
        observation: Option<&[TranscriptTurn]>,
        expected_adapter: Option<&str>,
        confirmed_concrete_route: bool,
    ) -> bool {
        let canonical_native_id = canonical_native_id.trim();
        let Some(adapter) = canonical_adapter_scope(expected_adapter) else {
            return false;
        };
        if canonical_native_id.is_empty() {
            return false;
        }
        let persona = persona.map(str::trim).filter(|p| !p.is_empty());
        let is_concrete_target = is_concrete_native_target_with_route_proof(
            Some(adapter.as_str()),
            persona,
            canonical_native_id,
            confirmed_concrete_route,
        );
        let keys: BTreeSet<String> = {
            let guard = self.prompt_queues.lock().unwrap_or_else(|e| e.into_inner());
            guard
                .in_flight
                .iter_with_lane()
                .filter(|((key, stored), lane, flight)| {
                    (*lane == FlightLane::Placeholder
                        || matches!(flight.origin, FlightOrigin::Unspecified { .. }))
                        && (is_concrete_target
                            || flight.origin.placeholder_first_native()
                                == Some(canonical_native_id))
                        && {
                            let foreign_queue = persona.is_some_and(|p| {
                                queue_has_foreign_same_adapter_item_for_persona(
                                    &guard.queues,
                                    key,
                                    &adapter,
                                    p,
                                )
                            });
                            placeholder_flight_matches_concrete_target(
                                key,
                                stored.as_deref(),
                                flight,
                                canonical_native_id,
                                &adapter,
                                persona,
                                foreign_queue,
                            )
                        }
                })
                .map(|((key, _), _, _)| key.clone())
                .collect()
        };
        let mut busy = false;
        for key in keys {
            if self.reconcile_placeholder_flight_for_adapter_for_persona(
                &key,
                canonical_native_id,
                observation,
                Some(adapter.as_str()),
                persona,
            ) {
                busy = true;
            }
        }
        busy
    }

    pub(crate) fn is_session_busy_for_prompt(
        &self,
        session_id: &str,
        observation: Option<&[TranscriptTurn]>,
        codex_rollout: Option<&str>,
        codex_legacy: Option<&str>,
    ) -> bool {
        self.is_session_busy_for_prompt_for_adapter(
            session_id,
            observation,
            codex_rollout,
            codex_legacy,
            None,
            true,
        )
    }

    pub(crate) fn is_session_busy_for_prompt_for_adapter(
        &self,
        session_id: &str,
        observation: Option<&[TranscriptTurn]>,
        codex_rollout: Option<&str>,
        codex_legacy: Option<&str>,
        expected_adapter: Option<&str>,
        allow_clear_unscoped: bool,
    ) -> bool {
        self.is_session_busy_for_prompt_for_adapter_in_lane(
            session_id,
            observation,
            codex_rollout,
            codex_legacy,
            expected_adapter,
            allow_clear_unscoped,
            FlightLane::Concrete,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn is_session_busy_for_prompt_for_adapter_in_lane(
        &self,
        session_id: &str,
        observation: Option<&[TranscriptTurn]>,
        codex_rollout: Option<&str>,
        codex_legacy: Option<&str>,
        expected_adapter: Option<&str>,
        allow_clear_unscoped: bool,
        target_lane: FlightLane,
        owner_persona: Option<&str>,
    ) -> bool {
        self.is_session_busy_for_prompt_with_native_activity(
            session_id,
            observation,
            codex_rollout,
            codex_legacy,
            None,
            expected_adapter,
            allow_clear_unscoped,
            target_lane,
            owner_persona,
            || codex_rollout.and_then(|path| prompt_completion::queue_busy(path, session_id)),
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn observe_direct_prompt_activity_for_adapter(
        &self,
        session_id: &str,
        observation: &discovery::TranscriptObservation,
        codex_rollout: Option<&str>,
        codex_legacy: Option<&str>,
        observation_started_at: Option<Instant>,
        expected_adapter: Option<&str>,
        allow_clear_unscoped: bool,
        target_lane: FlightLane,
        owner_persona: Option<&str>,
    ) -> DirectPromptActivity {
        use discovery::TranscriptObservation;

        let turns = match observation {
            TranscriptObservation::Observed(turns) => Some(turns.as_slice()),
            TranscriptObservation::Unavailable => None,
            TranscriptObservation::NoSource => Some(&[][..]),
        };
        let native_sample = std::cell::OnceCell::new();
        let native_queue_busy = || {
            *native_sample.get_or_init(|| {
                codex_rollout.and_then(|path| prompt_completion::queue_busy(path, session_id))
            })
        };
        if !self.is_session_busy_for_prompt_with_native_activity(
            session_id,
            turns,
            codex_rollout,
            codex_legacy,
            observation_started_at,
            expected_adapter,
            allow_clear_unscoped,
            target_lane,
            owner_persona,
            native_queue_busy,
        ) {
            return DirectPromptActivity::Idle;
        }

        // A previous send or an unavailable observation can hold admission without
        // any evidence that the session is working.
        if let TranscriptObservation::Observed(turns) = observation
            && native_queue_busy().unwrap_or_else(|| is_transcript_busy(turns))
        {
            DirectPromptActivity::ObservedBusy
        } else {
            DirectPromptActivity::UnobservedBusy
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn is_session_busy_for_prompt_with_native_activity(
        &self,
        session_id: &str,
        observation: Option<&[TranscriptTurn]>,
        codex_rollout: Option<&str>,
        codex_legacy: Option<&str>,
        observation_started_at: Option<Instant>,
        expected_adapter: Option<&str>,
        allow_clear_unscoped: bool,
        target_lane: FlightLane,
        owner_persona: Option<&str>,
        native_queue_busy: impl FnOnce() -> Option<bool>,
    ) -> bool {
        if self.is_canonical_session_busy_for_adapter(
            session_id,
            observation,
            codex_rollout,
            observation_started_at,
            expected_adapter,
            allow_clear_unscoped,
            target_lane,
            owner_persona,
            native_queue_busy,
        ) {
            return true;
        }
        let Some(legacy) = codex_legacy else {
            return false;
        };
        let mut guard = self.prompt_queues.lock().unwrap_or_else(|e| e.into_inner());
        let codex_scope = Some(codex_route::VENDOR_ID);
        let legacy_keys =
            guard
                .in_flight
                .matching_keys_in_lane(legacy, codex_scope, FlightLane::Concrete);
        for key in legacy_keys {
            let can_clear =
                adapter_scope_can_complete(key.1.as_deref(), codex_scope, allow_clear_unscoped);
            if can_clear
                && let Some(flight) = guard.in_flight.get_exact_key(&key)
                && flight.dispatch == ObservedPromptDispatch::CodexAccepted
                && !flight.unknown_overridden
                && observation.is_some_and(|turns| !turns.is_empty())
                && stamp::now().unix_millis() as i64 - flight.dispatched_at_ms > 300_000
            {
                // Keep the finite fallback for known legacy acceptance. A canonical
                // turn count cannot resolve an uncertain write recorded under the alias.
                guard.in_flight.remove_exact_key(&key);
            }
        }
        guard
            .in_flight
            .has_matching_in_lane(legacy, codex_scope, FlightLane::Concrete)
    }

    /// Open the store, snapshot attempt rows, drop the guard, then read the transcript.
    /// A failed open still reads vendor files against an empty attempt snapshot.
    pub fn is_session_busy_released(&self, session_id: &str) -> bool {
        self.is_session_busy_released_for_adapter(session_id, None)
    }

    pub(crate) fn is_session_busy_released_for_adapter(
        &self,
        session_id: &str,
        expected_adapter: Option<&str>,
    ) -> bool {
        self.is_session_busy_released_for_adapter_in_lane(
            session_id,
            expected_adapter,
            FlightLane::Concrete,
            None,
        )
    }

    pub(crate) fn is_session_busy_released_for_adapter_in_lane(
        &self,
        session_id: &str,
        expected_adapter: Option<&str>,
        target_lane: FlightLane,
        owner_persona: Option<&str>,
    ) -> bool {
        let snap = match self.open_store() {
            Ok(store) => discovery::snapshot_discovery_store(&store),
            Err(_) => discovery::DiscoveryStoreSnapshot::default(),
        };
        self.is_session_busy_from_snapshot_for_adapter_in_lane(
            session_id,
            expected_adapter,
            &snap,
            target_lane,
            owner_persona,
        )
    }

    fn is_session_busy_from_snapshot(
        &self,
        session_id: &str,
        snap: &discovery::DiscoveryStoreSnapshot,
    ) -> bool {
        self.is_session_busy_from_snapshot_for_adapter_in_lane(
            session_id,
            None,
            snap,
            FlightLane::Concrete,
            None,
        )
    }

    fn is_session_busy_from_snapshot_for_adapter_in_lane(
        &self,
        session_id: &str,
        expected_adapter: Option<&str>,
        snap: &discovery::DiscoveryStoreSnapshot,
        target_lane: FlightLane,
        owner_persona: Option<&str>,
    ) -> bool {
        let sessions = discovery::lookup_sessions(snap, self.route_files());
        self.is_session_busy_from_sessions_for_adapter_in_lane(
            session_id,
            expected_adapter,
            &sessions,
            snap,
            target_lane,
            owner_persona,
        )
    }

    pub(crate) fn is_session_busy_from_sessions_for_adapter_in_lane(
        &self,
        session_id: &str,
        expected_adapter: Option<&str>,
        sessions: &[DiscoveredSessionSummary],
        snap: &discovery::DiscoveryStoreSnapshot,
        target_lane: FlightLane,
        owner_persona: Option<&str>,
    ) -> bool {
        let home = self.config.home_override.as_deref();
        let resolved = match expected_adapter {
            Some(adapter) => api::ResolvedSessionAdapter::Exact(
                fl_wire::identity::canonical_vendor_id(adapter).to_owned(),
            ),
            None => api::resolved_session_adapter(sessions, session_id, session_id),
        };
        if resolved.is_ambiguous() {
            return self.has_any_in_flight_or_active_send(session_id)
                || sessions.iter().any(|session| {
                    session.id == session_id
                        && discovery::transcript_observation_for_adapter_from_sessions(
                            session_id,
                            Some(fl_wire::identity::canonical_vendor_id(&session.adapter)),
                            sessions,
                            snap,
                            home,
                            &mut discovery::TranscriptReads::default(),
                        )
                        .as_deref()
                        .is_none_or(is_transcript_busy)
                });
        }
        let effective_adapter = resolved.exact();
        let has_collision = api::has_multi_adapter_id_collision(sessions, session_id);
        let turns = if target_lane == FlightLane::Placeholder {
            // An empty-ID placeholder key is not a concrete transcript name; never read
            // a colliding concrete session's disk transcript under that name.
            Some(Vec::new())
        } else {
            discovery::transcript_observation_for_adapter_from_sessions(
                session_id,
                effective_adapter,
                sessions,
                snap,
                home,
                &mut discovery::TranscriptReads::default(),
            )
        };
        let codex_rollout = (target_lane == FlightLane::Concrete
            && effective_adapter.is_none_or(|adapter| {
                fl_wire::identity::canonical_vendor_id(adapter)
                    .eq_ignore_ascii_case(codex_route::VENDOR_ID)
            }))
        .then(|| discovery::codex_rollout_path(session_id, sessions))
        .flatten();
        self.is_session_busy_for_prompt_for_adapter_in_lane(
            session_id,
            turns.as_deref(),
            codex_rollout,
            None,
            effective_adapter,
            !has_collision,
            target_lane,
            owner_persona,
        )
    }

    pub fn mark_session_in_flight(&self, store: &AnyStore, session_key: &str) {
        let snap = discovery::snapshot_discovery_store(store);
        let turns = discovery::read_session_transcript_observation_from_snapshot(
            session_key,
            &snap,
            self.route_files(),
        );
        self.mark_session_in_flight_from_observation(session_key, turns.as_deref());
    }

    /// Record an in-flight prompt from turns already read. Does not touch the store.
    pub fn mark_session_in_flight_from_turns(&self, session_key: &str, turns: &[TranscriptTurn]) {
        self.mark_session_in_flight_from_observation(session_key, Some(turns));
    }

    #[cfg(test)]
    pub(crate) fn mark_session_in_flight_from_turns_for_adapter(
        &self,
        session_key: &str,
        turns: &[TranscriptTurn],
        expected_adapter: Option<&str>,
    ) {
        self.mark_session_in_flight_from_observation_for_adapter(
            session_key,
            Some(turns),
            expected_adapter,
        );
    }

    pub(crate) fn mark_session_in_flight_from_observation(
        &self,
        session_key: &str,
        observation: Option<&[TranscriptTurn]>,
    ) {
        self.mark_session_in_flight_from_observation_for_adapter(session_key, observation, None);
    }

    pub(crate) fn mark_session_in_flight_from_observation_for_adapter(
        &self,
        session_key: &str,
        observation: Option<&[TranscriptTurn]>,
        expected_adapter: Option<&str>,
    ) {
        self.mark_session_in_flight_from_observation_for_adapter_with_origin(
            session_key,
            observation,
            expected_adapter,
            FlightOrigin::unspecified(),
        );
    }

    pub(crate) fn mark_session_in_flight_from_observation_for_adapter_with_origin(
        &self,
        session_key: &str,
        observation: Option<&[TranscriptTurn]>,
        expected_adapter: Option<&str>,
        flight_origin: FlightOrigin,
    ) {
        self.mark_observed_prompt_dispatch(
            session_key,
            expected_adapter,
            observation,
            ObservedPromptDispatch::Generic,
            None,
            flight_origin,
        );
    }

    #[cfg(test)]
    pub(crate) fn mark_claude_prompt_accepted(
        &self,
        session_key: &str,
        observation: Option<&[TranscriptTurn]>,
    ) {
        self.mark_claude_prompt_accepted_with_origin(
            session_key,
            observation,
            FlightOrigin::unspecified(),
        );
    }

    pub(crate) fn mark_claude_prompt_accepted_with_origin(
        &self,
        session_key: &str,
        observation: Option<&[TranscriptTurn]>,
        flight_origin: FlightOrigin,
    ) {
        self.mark_observed_prompt_dispatch(
            session_key,
            Some(claude_route::VENDOR_ID),
            observation,
            ObservedPromptDispatch::ClaudeAccepted,
            None,
            flight_origin,
        );
    }

    #[cfg(test)]
    pub(crate) fn mark_claude_delivery_unconfirmed(
        &self,
        session_key: &str,
        origin: UnconfirmedOrigin,
    ) {
        self.mark_claude_delivery_unconfirmed_with_origin(
            session_key,
            origin,
            FlightOrigin::unspecified(),
        );
    }

    pub(crate) fn mark_claude_delivery_unconfirmed_with_origin(
        &self,
        session_key: &str,
        origin: UnconfirmedOrigin,
        flight_origin: FlightOrigin,
    ) {
        self.mark_observed_prompt_dispatch(
            session_key,
            Some(claude_route::VENDOR_ID),
            None,
            ObservedPromptDispatch::ClaudeUnconfirmed,
            Some(origin),
            flight_origin,
        );
    }

    #[cfg(test)]
    pub(crate) fn mark_codex_accepted_without_submission(&self, session_key: &str) {
        self.mark_codex_accepted_without_submission_with_origin(
            session_key,
            FlightOrigin::unspecified(),
        );
    }

    pub(crate) fn mark_codex_accepted_without_submission_with_origin(
        &self,
        session_key: &str,
        flight_origin: FlightOrigin,
    ) {
        // The first reliable read supplies the legacy baseline when no exact cursor exists.
        self.mark_observed_prompt_dispatch(
            session_key,
            Some(codex_route::VENDOR_ID),
            None,
            ObservedPromptDispatch::CodexAccepted,
            None,
            flight_origin,
        );
    }

    #[cfg(test)]
    pub(crate) fn mark_antigravity_delivery_unconfirmed(
        &self,
        session_key: &str,
        origin: UnconfirmedOrigin,
    ) {
        self.mark_antigravity_delivery_unconfirmed_with_origin(
            session_key,
            origin,
            FlightOrigin::unspecified(),
        );
    }

    pub(crate) fn mark_antigravity_delivery_unconfirmed_with_origin(
        &self,
        session_key: &str,
        origin: UnconfirmedOrigin,
        flight_origin: FlightOrigin,
    ) {
        self.mark_observed_prompt_dispatch(
            session_key,
            Some(antigravity_route::VENDOR_ID),
            None,
            ObservedPromptDispatch::Generic,
            Some(origin),
            flight_origin,
        );
    }

    #[cfg(test)]
    pub(crate) fn mark_codex_dispatch_unconfirmed(
        &self,
        session_key: &str,
        origin: UnconfirmedOrigin,
    ) {
        self.mark_codex_dispatch_unconfirmed_with_origin(
            session_key,
            origin,
            FlightOrigin::unspecified(),
        );
    }

    pub(crate) fn mark_codex_dispatch_unconfirmed_with_origin(
        &self,
        session_key: &str,
        origin: UnconfirmedOrigin,
        flight_origin: FlightOrigin,
    ) {
        self.mark_observed_prompt_dispatch(
            session_key,
            Some(codex_route::VENDOR_ID),
            None,
            ObservedPromptDispatch::CodexUnconfirmed,
            Some(origin),
            flight_origin,
        );
    }

    fn mark_observed_prompt_dispatch(
        &self,
        session_key: &str,
        expected_adapter: Option<&str>,
        observation: Option<&[TranscriptTurn]>,
        dispatch: ObservedPromptDispatch,
        unconfirmed_origin: Option<UnconfirmedOrigin>,
        flight_origin: FlightOrigin,
    ) {
        let now_ms = stamp::now().unix_millis() as i64;
        let adapter_scope = canonical_adapter_scope(expected_adapter);
        let mut guard = self.prompt_queues.lock().unwrap_or_else(|e| e.into_inner());
        let codex_dispatch_unconfirmed = dispatch == ObservedPromptDispatch::CodexUnconfirmed;
        let mut unknown_overridden = false;
        let mut direct_unconfirmed = None;
        let resolve_in_lane = |guard: &PromptQueueState, target_lane: FlightLane| {
            guard
                .in_flight
                .resolve_mutable_key_in_lane(session_key, adapter_scope.as_deref(), target_lane)
                .filter(|(_, existing_adapter, _)| {
                    !(existing_adapter.is_none()
                        && adapter_scope.is_some()
                        && guard.queue_has_other_adapter(session_key, adapter_scope.as_deref()))
                })
        };
        let (lane, mut existing_key) = if matches!(flight_origin, FlightOrigin::Unspecified { .. })
        {
            if let Some(key) = resolve_in_lane(&guard, FlightLane::Concrete) {
                (FlightLane::Concrete, Some(key))
            } else if let Some(key) = resolve_in_lane(&guard, FlightLane::Placeholder) {
                (FlightLane::Placeholder, Some(key))
            } else {
                (FlightLane::Concrete, None)
            }
        } else {
            let lane = FlightLane::from_origin(&flight_origin);
            let key = resolve_in_lane(&guard, lane);
            (lane, key)
        };
        // When a fresh unpinned placeholder dispatch reuses a placeholder key that already
        // pinned an earlier native session A, promote A's flight onto `(A, adapter)` in the
        // Concrete lane BEFORE the overlap/uncertainty early returns so A keeps its independent
        // completion and uncertainty fence without colliding with any Placeholder flight on A,
        // while the reused placeholder tracks the new dispatch independently for B.
        if !codex_dispatch_unconfirmed
            && lane == FlightLane::Placeholder
            && matches!(
                flight_origin,
                FlightOrigin::Placeholder {
                    first_native: None,
                    ..
                }
            )
            && let Some(old_key) = existing_key.clone()
            && let Some(pinned_native) = guard
                .in_flight
                .get_exact_key(&old_key)
                .and_then(|flight| flight.origin.placeholder_first_native())
                .filter(|pinned| old_key.2 == FlightLane::Placeholder || *pinned != session_key)
                .map(str::to_owned)
        {
            let mut promoted = guard
                .in_flight
                .remove_exact_key(&old_key)
                .expect("pinned placeholder flight must exist");
            promoted.origin =
                FlightOrigin::concrete(promoted.origin.owner_persona().map(str::to_owned));
            let promoted_adapter = old_key.1.clone().or_else(|| adapter_scope.clone());
            let dest_key = (
                pinned_native.clone(),
                promoted_adapter.clone(),
                FlightLane::Concrete,
            );
            let merge_existing_concrete =
                guard
                    .in_flight
                    .get_exact_key(&dest_key)
                    .is_some_and(|dest| {
                        dest.origin.is_concrete()
                            || dest
                                .origin
                                .placeholder_first_native()
                                .is_none_or(|p| p == pinned_native)
                    });
            if merge_existing_concrete
                && let Some(dest) = guard.in_flight.get_exact_key_mut(&dest_key)
            {
                merge_promoted_flight_into(dest, promoted);
            } else {
                if let Some(mut displaced) = guard.in_flight.remove_exact_key(&dest_key) {
                    let placeholder_dest = (
                        pinned_native.clone(),
                        promoted_adapter.clone(),
                        FlightLane::Placeholder,
                    );
                    if guard.in_flight.get_exact_key(&placeholder_dest).is_none() {
                        if let FlightOrigin::Unspecified { first_native } = displaced.origin {
                            displaced.origin = FlightOrigin::Placeholder {
                                owner_persona: None,
                                first_native,
                            };
                        }
                        guard.in_flight.insert_exact_in_lane(
                            pinned_native.clone(),
                            promoted_adapter.clone(),
                            FlightLane::Placeholder,
                            displaced,
                        );
                    }
                }
                guard.in_flight.insert_exact_in_lane(
                    pinned_native,
                    promoted_adapter,
                    FlightLane::Concrete,
                    promoted,
                );
            }
            existing_key = None;
        }
        // When a concrete dispatch records on `(session_key, adapter, Concrete)`, promote and
        // merge matching Placeholder flights into the Concrete lane:
        // - Always promote on the exact same key (`k == session_key`) so no orphaned placeholder
        //   lingers on the same key.
        // - For other keys (`k != session_key`) matched via `placeholder_flight_matches_concrete_target`,
        //   promote & merge whenever the concrete dispatch belongs to a different persona (e.g.
        //   after rename `ada` -> `beta` on `OTHER`) or whenever the placeholder carries dispatch
        //   uncertainty / unwind keys that must merge into the overlapping Concrete flight.
        let promoted_placeholders: Vec<InFlightPrompt> = if lane == FlightLane::Concrete
            && flight_origin.is_concrete()
            && let Some(adapter) = adapter_scope.as_deref()
        {
            let concrete_persona = flight_origin.owner_persona();
            let matched_keys: Vec<FlightEntryKey> = guard
                .in_flight
                .lane_map(FlightLane::Placeholder)
                .iter()
                .filter_map(|((k, stored), flight)| {
                    let foreign_queue = concrete_persona.is_some_and(|persona| {
                        queue_has_foreign_same_adapter_item_for_persona(
                            &guard.queues,
                            k,
                            adapter,
                            persona,
                        )
                    });
                    if !placeholder_flight_matches_concrete_target(
                        k,
                        stored.as_deref(),
                        flight,
                        session_key,
                        adapter,
                        concrete_persona,
                        foreign_queue,
                    ) {
                        return None;
                    }
                    let same_key = k == session_key;
                    let same_owner_persona = matches!(
                        (concrete_persona, flight.origin.owner_persona()),
                        (Some(cp), Some(fp)) if cp.eq_ignore_ascii_case(fp)
                    );
                    let carries_uncertainty = flight.has_dispatch_uncertainty()
                        || flight.dispatch == ObservedPromptDispatch::CodexUnconfirmed
                        || flight.unwind_queue_keys.is_some();
                    (same_key || !same_owner_persona || carries_uncertainty)
                        .then(|| (k.clone(), stored.clone(), FlightLane::Placeholder))
                })
                .collect();
            matched_keys
                .into_iter()
                .filter_map(|pkey| {
                    let mut promoted = guard.in_flight.remove_exact_key(&pkey)?;
                    promoted.origin = FlightOrigin::concrete(
                        concrete_persona
                            .map(str::to_owned)
                            .or_else(|| promoted.origin.owner_persona().map(str::to_owned)),
                    );
                    Some(promoted)
                })
                .collect()
        } else {
            Vec::new()
        };
        let mut insert_adapter = adapter_scope.clone();
        let mut merged_origin = flight_origin.clone();
        let mut updated_existing_key: Option<FlightEntryKey> = None;
        if let Some(flight_key) = existing_key.as_ref()
            && let Some(flight) = guard.in_flight.get_exact_key_mut(flight_key)
        {
            merged_origin = flight.origin.merge_overlapping(&flight_origin);
            if codex_dispatch_unconfirmed {
                // Two unresolved dispatches cannot be attributed by transcript growth.
                unknown_overridden =
                    flight.require_observed_completion || flight.codex_completion.is_some();
                if unknown_overridden && unconfirmed_origin == Some(UnconfirmedOrigin::Queued) {
                    // The fence survives queue discard, so retain its original direct evidence.
                    direct_unconfirmed = flight.direct_unconfirmed;
                }
            } else if flight.codex_completion.is_some() {
                flight.origin = merged_origin.clone();
                updated_existing_key = Some(flight_key.clone());
            } else if dispatch == ObservedPromptDispatch::ClaudeUnconfirmed
                || (dispatch == ObservedPromptDispatch::ClaudeAccepted
                    && flight.has_dispatch_uncertainty())
                || (dispatch == ObservedPromptDispatch::Generic
                    && (flight.has_dispatch_uncertainty() || unconfirmed_origin.is_some()))
            {
                flight.origin = merged_origin.clone();
                flight.record_overlapping_dispatch(dispatch, unconfirmed_origin);
                updated_existing_key = Some(flight_key.clone());
            } else if flight.unknown_overridden {
                flight.origin = merged_origin.clone();
                updated_existing_key = Some(flight_key.clone());
            } else if flight.dispatch == ObservedPromptDispatch::CodexUnconfirmed
                || (dispatch == ObservedPromptDispatch::CodexAccepted
                    && flight.require_observed_completion)
            {
                flight.origin = merged_origin.clone();
                flight.unknown_overridden = true;
                flight.evidence_updated_at = Instant::now();
                updated_existing_key = Some(flight_key.clone());
            }
            if updated_existing_key.is_none() && insert_adapter.is_none() {
                insert_adapter = flight_key.1.clone();
            }
        }
        let final_key = updated_existing_key.unwrap_or_else(|| {
            if let Some(old_key) = existing_key
                && old_key.1 != insert_adapter
            {
                guard.in_flight.remove_exact_key(&old_key);
            }
            let normalized_adapter = canonical_adapter_scope(insert_adapter.as_deref());
            let key = (session_key.to_string(), normalized_adapter.clone(), lane);
            guard.in_flight.insert_exact_in_lane(
                session_key.to_string(),
                normalized_adapter,
                lane,
                InFlightPrompt {
                    baseline_turn_count: observation.map(<[TranscriptTurn]>::len),
                    baseline_busy: observation.is_some_and(is_transcript_busy),
                    codex_completion: None,
                    require_observed_completion: observation.is_none()
                        && dispatch != ObservedPromptDispatch::CodexAccepted,
                    dispatch,
                    unknown_overridden,
                    unwind_queue_keys: None,
                    origin: merged_origin,
                    dispatched_at_ms: now_ms,
                    evidence_updated_at: Instant::now(),
                    direct_unconfirmed: direct_unconfirmed.or_else(|| {
                        (unconfirmed_origin == Some(UnconfirmedOrigin::Direct))
                            .then(DirectUnconfirmedObservation::new)
                    }),
                },
            );
            key
        });
        if !promoted_placeholders.is_empty()
            && let Some(dest) = guard.in_flight.get_exact_key_mut(&final_key)
        {
            for promoted in promoted_placeholders {
                merge_promoted_flight_into(dest, promoted);
            }
        }
    }

    #[cfg(test)]
    pub(crate) fn has_in_flight_session(&self, session_key: &str) -> bool {
        self.prompt_queues
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .in_flight
            .contains_any(session_key)
    }

    #[cfg(test)]
    pub(crate) fn codex_in_flight_completion(
        &self,
        session_key: &str,
    ) -> Option<Arc<prompt_completion::Completion>> {
        self.prompt_queues
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .in_flight
            .matching_in_lane(
                session_key,
                Some(codex_route::VENDOR_ID),
                FlightLane::Concrete,
            )
            .find_map(|flight| flight.codex_completion.clone())
    }

    #[cfg(test)]
    pub(crate) fn mark_codex_prompt_in_flight(
        &self,
        session_key: &str,
        completion: prompt_completion::Completion,
    ) {
        self.mark_codex_prompt_in_flight_with_origin(
            session_key,
            completion,
            FlightOrigin::concrete(None),
        );
    }

    pub(crate) fn mark_codex_prompt_in_flight_with_origin(
        &self,
        session_key: &str,
        mut completion: prompt_completion::Completion,
        flight_origin: FlightOrigin,
    ) {
        let codex_scope = Some(codex_route::VENDOR_ID);
        let mut guard = self.prompt_queues.lock().unwrap_or_else(|e| e.into_inner());
        let existing_key = guard
            .in_flight
            .resolve_mutable_key_in_lane(session_key, codex_scope, FlightLane::Concrete)
            .filter(|(_, existing_adapter, _)| {
                !(existing_adapter.is_none()
                    && guard.queue_has_other_adapter(session_key, codex_scope))
            });
        let normalized_origin = if matches!(flight_origin, FlightOrigin::Placeholder { .. }) {
            FlightOrigin::concrete(flight_origin.owner_persona().map(str::to_owned))
        } else {
            flight_origin
        };
        let mut merged_origin = normalized_origin.clone();
        if let Some(flight_key) = existing_key.as_ref()
            && let Some(flight) = guard.in_flight.get_exact_key_mut(flight_key)
        {
            merged_origin = flight.origin.merge_overlapping(&normalized_origin);
            if flight.require_observed_completion && flight.codex_completion.is_none() {
                // An explicit override may be accepted while a previous write remains unknown.
                flight.origin = merged_origin;
                flight.unknown_overridden = true;
                flight.evidence_updated_at = Instant::now();
                return;
            }
            if let Some(earlier) = flight.codex_completion.as_ref() {
                if !completion.is_queued() && earlier.is_queued() {
                    // A steer acknowledges an active turn and says nothing about the vendor queue.
                    flight.origin = merged_origin;
                    return;
                }
                completion.retain_earlier_queue(earlier);
            }
        }
        if let Some(old_key) = existing_key
            && old_key.1.is_none()
        {
            guard.in_flight.remove_exact_key(&old_key);
        }
        guard.in_flight.insert_exact_in_lane(
            session_key.to_owned(),
            Some(codex_route::VENDOR_ID.to_owned()),
            FlightLane::Concrete,
            InFlightPrompt {
                baseline_turn_count: None,
                baseline_busy: false,
                codex_completion: Some(Arc::new(completion)),
                require_observed_completion: true,
                dispatch: ObservedPromptDispatch::Generic,
                unknown_overridden: false,
                unwind_queue_keys: None,
                origin: merged_origin,
                dispatched_at_ms: stamp::now().unix_millis() as i64,
                evidence_updated_at: Instant::now(),
                direct_unconfirmed: None,
            },
        );
    }

    /// Bind a queued failure's unknown fence to the queue aliases that own its evidence.
    #[cfg(test)]
    pub(crate) fn associate_unconfirmed_queue(&self, canonical: &str, raw: &str, prompt_id: &str) {
        self.associate_unconfirmed_queue_for_adapter(canonical, raw, prompt_id, None);
    }

    #[cfg(test)]
    pub(crate) fn associate_unconfirmed_queue_for_adapter(
        &self,
        canonical: &str,
        raw: &str,
        prompt_id: &str,
        expected_adapter: Option<&str>,
    ) {
        self.associate_unconfirmed_queue_inner(
            canonical,
            raw,
            prompt_id,
            expected_adapter,
            None,
            None,
        );
    }

    pub(crate) fn associate_unconfirmed_queue_for_adapter_in_lane(
        &self,
        canonical: &str,
        raw: &str,
        prompt_id: &str,
        expected_adapter: Option<&str>,
        lane: FlightLane,
        owner_persona: Option<&str>,
    ) {
        self.associate_unconfirmed_queue_inner(
            canonical,
            raw,
            prompt_id,
            expected_adapter,
            Some(lane),
            owner_persona,
        );
    }

    fn associate_unconfirmed_queue_inner(
        &self,
        canonical: &str,
        raw: &str,
        prompt_id: &str,
        expected_adapter: Option<&str>,
        explicit_lane: Option<FlightLane>,
        explicit_owner_persona: Option<&str>,
    ) {
        let mut guard = self.prompt_queues.lock().unwrap_or_else(|e| e.into_inner());
        let found_item = [canonical, raw]
            .into_iter()
            .filter_map(|key| guard.queues.get(key))
            .flatten()
            .find(|item| {
                item.id == prompt_id && item.delivery_state == QueuedDeliveryState::Unconfirmed
            })
            .map(|item| {
                (
                    item.item_adapter().map(str::to_owned),
                    item.empty_id_placeholder,
                    item.item_owner_persona().map(str::to_owned),
                )
            });
        let Some((found_adapter, empty_id_placeholder, found_persona)) = found_item else {
            return;
        };
        let adapter = expected_adapter.or(found_adapter.as_deref());
        let preferred_lane =
            explicit_lane.unwrap_or_else(|| FlightLane::for_placeholder(empty_id_placeholder));
        let owner_persona = explicit_owner_persona
            .map(str::trim)
            .filter(|p| !p.is_empty())
            .or(found_persona.as_deref());
        let fallback_lane = match preferred_lane {
            FlightLane::Concrete => FlightLane::Placeholder,
            FlightLane::Placeholder => FlightLane::Concrete,
        };
        let flight_key = guard
            .in_flight
            .resolve_mutable_key_in_lane(canonical, adapter, preferred_lane)
            .or_else(|| {
                guard
                    .in_flight
                    .resolve_mutable_key_in_lane(canonical, adapter, fallback_lane)
                    .filter(|key| {
                        guard.in_flight.get_exact_key(key).is_some_and(|flight| {
                            matches!(flight.origin, FlightOrigin::Unspecified { .. })
                        })
                    })
            });
        if let Some(flight_key) = flight_key
            && let Some(flight) = guard.in_flight.get_exact_key_mut(&flight_key)
            && flight.require_observed_completion
            && flight.codex_completion.is_none()
            && !flight.unknown_overridden
            && flight.direct_unconfirmed.is_none()
            && (flight_key.2 == FlightLane::Concrete
                || match (owner_persona, flight.origin.owner_persona()) {
                    (Some(want), Some(actual)) => want.eq_ignore_ascii_case(actual),
                    _ => true,
                })
        {
            flight.unwind_queue_keys = Some((canonical.to_string(), raw.to_string()));
            flight.evidence_updated_at = Instant::now();
        }
    }

    /// Open the store, snapshot, drop the guard, then read the transcript and mark in-flight.
    /// A failed open still reads vendor files and records in-flight.
    pub fn mark_session_in_flight_released(&self, session_key: &str) {
        self.mark_session_in_flight_released_for_adapter(session_key, None);
    }

    pub(crate) fn mark_session_in_flight_released_for_adapter(
        &self,
        session_key: &str,
        expected_adapter: Option<&str>,
    ) {
        self.mark_session_in_flight_released_for_adapter_with_origin(
            session_key,
            expected_adapter,
            FlightOrigin::unspecified(),
        );
    }

    pub(crate) fn mark_session_in_flight_released_for_adapter_with_origin(
        &self,
        session_key: &str,
        expected_adapter: Option<&str>,
        flight_origin: FlightOrigin,
    ) {
        if matches!(flight_origin, FlightOrigin::Placeholder { .. }) {
            // An empty-ID placeholder key is not a concrete transcript name.
            self.mark_session_in_flight_from_observation_for_adapter_with_origin(
                session_key,
                Some(&[]),
                expected_adapter,
                flight_origin,
            );
            return;
        }
        let snap = match self.open_store() {
            Ok(store) => discovery::snapshot_discovery_store(&store),
            Err(_) => discovery::DiscoveryStoreSnapshot::default(),
        };
        let turns = discovery::read_session_transcript_observation_for_adapter_from_snapshot(
            session_key,
            expected_adapter,
            &snap,
            self.route_files(),
        );
        self.mark_session_in_flight_from_observation_for_adapter_with_origin(
            session_key,
            turns.as_deref(),
            expected_adapter,
            flight_origin,
        );
    }

    /// Open the workspace `AnyStore` for the duration of a single operation, retrying
    /// briefly if an external CLI process holds a transient lock on the `.redb` file.
    /// The returned [`HubStoreGuard`] holds `store_lock` for the store's whole
    /// lifetime, serializing concurrent in-process opens.
    pub fn open_store(&self) -> Result<HubStoreGuard<'_>, StoreError> {
        self.open_store_at(&self.config.store_path)
    }

    pub(crate) fn reopen_registry_store(
        &self,
        assignments: &lifecycle::RegistryAuthorityGuard,
    ) -> Result<HubStoreGuard<'_>, lifecycle::LifecycleError> {
        use fl_store::registry_authority::RegistryAuthorityError;

        #[cfg(test)]
        discovery::cost_counters::bump(&discovery::cost_counters::STORE_OPENS);
        open_with_hub_store_lock(
            || Ok(self.store_lock.lock().unwrap_or_else(|e| e.into_inner())),
            || assignments.try_reopen_store(),
            |error| matches!(error, RegistryAuthorityError::Store(store) if fl_store::is_redb_busy(store)),
        )
    }

    /// Open another store with the same serialization and redb retry policy as
    /// [`HubState::open_store`].
    pub fn open_store_at(&self, path: &Path) -> Result<HubStoreGuard<'_>, StoreError> {
        #[cfg(test)]
        discovery::cost_counters::bump(&discovery::cost_counters::STORE_OPENS);
        open_with_hub_store_lock(
            || Ok(self.store_lock.lock().unwrap_or_else(|e| e.into_inner())),
            || self.open_store_once(path),
            fl_store::is_redb_busy,
        )
    }

    /// Pre-fence candidate selection may refuse a busy local guard. Owned operations use
    /// `open_store` so polling and post-watch reopen contention wait in rank order.
    pub(crate) fn try_open_lifecycle_store(
        &self,
    ) -> Result<HubStoreGuard<'_>, lifecycle::LifecycleError> {
        open_with_hub_store_lock(
            || self.try_lock_lifecycle_store(),
            || self.open_store_once(&self.config.store_path),
            fl_store::is_redb_busy,
        )
    }

    fn try_lock_lifecycle_store(
        &self,
    ) -> Result<std::sync::MutexGuard<'_, ()>, lifecycle::LifecycleError> {
        match self.store_lock.try_lock() {
            Ok(guard) => Ok(guard),
            Err(std::sync::TryLockError::Poisoned(error)) => Ok(error.into_inner()),
            Err(std::sync::TryLockError::WouldBlock) => Err(lifecycle::LifecycleError::Conflict(
                "workspace store is busy with another operation; retry".into(),
            )),
        }
    }

    fn open_store_once(&self, path: &Path) -> Result<AnyStore, StoreError> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            let _ = fl_store::private::create_private_dir_all(parent);
        }
        fl_store::open_store_with(
            path,
            &fl_store::StoreOptions {
                backend: self.store_backend,
                retries: 0,
                ..fl_store::StoreOptions::default()
            },
        )
    }

    /// Open a per-project store (`<slug>.redb`) for one operation, waiting at most
    /// [`PROJECT_OPEN_BUDGET`] (about 2 s) in all, and failing with [`ProjectOpenError::Busy`]
    /// when the file stays held. Unlike [`HubState::open_store_at`] it does not take the
    /// hub-wide `store_lock`: requests for one file take turns on that file's own lock, so a
    /// long operation on one project (a move runs gate commands) blocks that project only, and
    /// a CLI process that holds the file stalls that project's requests for the budget, not
    /// every store the hub reads.
    pub fn open_project_store_at(
        &self,
        path: &Path,
    ) -> Result<ProjectStoreGuard, ProjectOpenError> {
        let deadline = Instant::now() + PROJECT_OPEN_BUDGET;
        let lock = {
            let mut locks = self.path_locks.lock().unwrap_or_else(|e| e.into_inner());
            Arc::clone(locks.entry(path.to_path_buf()).or_default())
        };
        let held = lock.held.lock().unwrap_or_else(|e| e.into_inner());
        let (mut held, timeout) = lock
            .freed
            .wait_timeout_while(held, PROJECT_OPEN_BUDGET, |held| *held)
            .unwrap_or_else(|e| e.into_inner());
        if timeout.timed_out() && *held {
            return Err(ProjectOpenError::Busy);
        }
        *held = true;
        drop(held);
        // From here the guard owns the path lock: any early return releases it on drop.
        let mut guard = ProjectStoreGuard { store: None, lock };
        let retries = (deadline
            .saturating_duration_since(Instant::now())
            .as_millis()
            / PROJECT_OPEN_RETRY.as_millis()) as u32;
        match fl_store::open_store_with(
            path,
            &fl_store::StoreOptions {
                backend: self.store_backend,
                retries,
                ..fl_store::StoreOptions::default()
            },
        ) {
            Ok(store) => {
                guard.store = Some(store);
                Ok(guard)
            }
            Err(e) if is_file_busy(&e) => Err(ProjectOpenError::Busy),
            Err(e) => Err(ProjectOpenError::Store(e)),
        }
    }

    /// Broadcast a [`HubWsFrame`] to all connected `/ws/v1` clients.
    pub fn broadcast(&self, channel: &str, event: &str, data: Value) {
        let _ = self.ws_tx.send(HubWsFrame {
            channel: channel.to_string(),
            event: event.to_string(),
            data,
        });
    }

    /// Subscribe to live [`HubWsFrame`] events.
    pub fn subscribe(&self) -> broadcast::Receiver<HubWsFrame> {
        self.ws_tx.subscribe()
    }
}

#[cfg(test)]
mod boot_reconcile_tests;

#[cfg(test)]
mod latency_tests;

#[cfg(test)]
mod balance_api_tests;

#[cfg(test)]
mod director_api_tests;

#[cfg(test)]
mod runtime_update_tests;

#[cfg(test)]
mod artifact_dirs_tests;

#[cfg(test)]
mod project_delete_tests;

#[cfg(test)]
mod project_init_tests;

#[cfg(test)]
mod artifact_consolidate_tests;

#[cfg(test)]
mod remodel_api_tests;

#[cfg(test)]
mod context_window_api_tests;

#[cfg(test)]
mod spin_up_permission_api_tests;

#[cfg(test)]
mod conn_and_auth_cache_tests;

#[cfg(test)]
mod probe_env_tests;

/// A test that sets a secret-named variable (`FL_VAULT_MASTER_KEY`, `FL_HUB_OWNER_TOKEN`, ...)
/// in this process holds this lock while it is set, as the doctor tests do while they clear them.
#[cfg(test)]
pub(crate) static SECRET_ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// `FL_WIRE_TMUX_BIN` is process-global. A test that points it at a fake tmux holds this lock
/// while it is set.
#[cfg(test)]
pub(crate) static TMUX_ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

// Libtest runs dependency code without propagating cfg(test). Turn on the
// dependency's host guard before any test starts, even if this binary is renamed.
// No production hub or other executable links this test-only constructor.
#[cfg(all(
    test,
    not(any(
        target_os = "linux",
        target_os = "android",
        target_vendor = "apple",
        windows
    ))
))]
compile_error!("fl-hub tests require a pre-main host isolation constructor on this platform");

#[cfg(all(
    test,
    any(
        target_os = "linux",
        target_os = "android",
        target_vendor = "apple",
        windows
    )
))]
mod isolate_host_before_tests {
    #[cfg(target_os = "linux")]
    pub(crate) const CLAUDE_PEER_WIRE_GUARD_CHILD: &str = "FL_TEST_CLAUDE_PEER_WIRE_GUARD";

    extern "C" fn enable() {
        #[cfg(target_os = "linux")]
        if std::env::var_os(CLAUDE_PEER_WIRE_GUARD_CHILD).is_some() {
            fl_wire::test_isolation::enable();
            return;
        }
        fl_host_proto::enable_hub_test_isolation();
    }

    #[used]
    #[cfg_attr(
        target_vendor = "apple",
        unsafe(link_section = "__DATA,__mod_init_func")
    )]
    #[cfg_attr(
        all(unix, not(target_vendor = "apple")),
        unsafe(link_section = ".init_array")
    )]
    #[cfg_attr(windows, unsafe(link_section = ".CRT$XCU"))]
    static INITIALIZE: extern "C" fn() = enable;
}

#[cfg(test)]
mod attachment_policy_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use fl_core::model::State;
    use fl_core::store::{Catalog, WorkflowStore};
    use fl_core::workflow::{
        ApprovalTier, AssigneeRule, END_STEP, EdgeCondition, EdgeDef, JoinPolicy, StepCompletion,
        StepDef, WorkflowDef, WorkflowRun,
    };
    use fl_exec::stamp;
    use serde_json::{Value, json};
    use std::collections::BTreeMap;
    use std::fs;
    use tempfile::TempDir;

    // Subprocesses exercise the real dependency configuration without mutating the
    // environment shared by unrelated parallel tests.
    #[cfg(unix)]
    #[test]
    fn hub_test_binary_allows_only_registered_host_fixtures() {
        const CHILD: &str = "FL_HUB_TEST_ISOLATION_CHILD";
        if let Ok(mode) = std::env::var(CHILD) {
            if mode == "fixture" || mode == "symlink" {
                let path = std::path::PathBuf::from(std::env::var_os("FL_HOST_SOCK").unwrap());
                let guard = fl_host_proto::register_hub_test_host_fixture(&path).unwrap();
                assert_eq!(
                    fl_host_proto::HostEndpoint::discover().is_ok(),
                    mode == "fixture"
                );
                drop(guard);
                assert!(fl_host_proto::HostEndpoint::discover().is_err());
            } else {
                assert!(fl_host_proto::HostEndpoint::discover().is_err());
            }
            return;
        }
        let tmp = TempDir::new().unwrap();
        let fixture = tmp.path().join("fixture.sock");
        let symlink = tmp.path().join("escape.sock");
        std::os::unix::fs::symlink("/run/user/1000/ferroloop/fl-host.sock", &symlink).unwrap();
        let renamed_dir =
            TempDir::new_in(std::env::current_exe().unwrap().parent().unwrap()).unwrap();
        let renamed = renamed_dir.path().join("renamed-hub-test");
        fs::hard_link(std::env::current_exe().unwrap(), &renamed).unwrap();
        for mode in [
            "implicit",
            "renamed",
            "live",
            "unregistered",
            "fixture",
            "symlink",
        ] {
            let executable = if mode == "renamed" {
                renamed.clone()
            } else {
                std::env::current_exe().unwrap()
            };
            let mut child = std::process::Command::new(executable);
            child
                .args([
                    "--exact",
                    "tests::hub_test_binary_allows_only_registered_host_fixtures",
                ])
                .env(CHILD, mode)
                .env("TMPDIR", "/run/user/1000/ferroloop")
                .env_remove("FL_HOST_SOCK");
            match mode {
                "live" => {
                    child.env("FL_HOST_SOCK", "/run/user/1000/ferroloop/fl-host.sock");
                }
                "unregistered" | "fixture" => {
                    child.env("FL_HOST_SOCK", &fixture);
                }
                "symlink" => {
                    child.env("FL_HOST_SOCK", &symlink);
                }
                _ => {}
            }
            let output = child.output().unwrap();
            assert!(
                output.status.success(),
                "{mode}: {}",
                String::from_utf8_lossy(&output.stderr)
            );
        }
    }

    #[test]
    fn failed_queued_send_retains_prompt_in_original_order() {
        let tmp = TempDir::new().unwrap();
        let state = test_hub_state(&tmp);
        let (first, _) = state.enqueue_session_prompt(
            "absent",
            None,
            "first".into(),
            "first".into(),
            "owner".into(),
            vec![],
        );
        let (second, _) = state.enqueue_session_prompt(
            "absent",
            None,
            "second".into(),
            "second".into(),
            "owner".into(),
            vec![],
        );
        state.mark_session_in_flight_from_observation("absent", None);
        let response = handle_http_request(
            &state,
            &HttpRequest::new(
                "POST",
                format!("/api/v1/sessions/absent/queue/{}/send-now", first.id),
            )
            .with_header("Authorization", "Bearer owner-tok-secret"),
        );
        let body = response.json_value().unwrap();
        assert_eq!(body["delivered"], false);
        let queue = state.session_queue("absent");
        assert_eq!(
            queue.iter().map(|q| q.id.as_str()).collect::<Vec<_>>(),
            [first.id.as_str(), second.id.as_str()]
        );
        assert!(state.session_in_flight_unconfirmed("absent"));
    }

    #[test]
    fn interrupted_dispatch_claim_fences_session_as_unconfirmed() {
        let tmp = TempDir::new().unwrap();
        let state = test_hub_state(&tmp);
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let decision = state.admit_direct_prompt(
                "canonical",
                "raw",
                false,
                false,
                DirectPromptInput {
                    claude_terminal: false,
                    claude_binding: None,
                    intended_vendor: None,
                    empty_id_placeholder: false,
                    pinned_native_session: false,
                    queue_target: None,
                    intended_codex_thread_id: None,
                    codex_registration: None,
                    persona: None,
                    prompt: "one".into(),
                    effective_body: "one".into(),
                    by: "owner".into(),
                    attachments: vec![],
                },
            );
            let DirectPromptDecision::Dispatch(_claim) = decision else {
                panic!("expected claim")
            };
            panic!("simulated dispatch unwind");
        }));
        assert!(result.is_err());
        assert!(state.session_in_flight_unconfirmed("canonical"));
        let decision = state.admit_direct_prompt(
            "canonical",
            "raw",
            false,
            false,
            DirectPromptInput {
                claude_terminal: false,
                claude_binding: None,
                intended_vendor: None,
                empty_id_placeholder: false,
                pinned_native_session: false,
                queue_target: None,
                intended_codex_thread_id: None,
                codex_registration: None,
                persona: None,
                prompt: "two".into(),
                effective_body: "two".into(),
                by: "owner".into(),
                attachments: vec![],
            },
        );
        assert!(matches!(decision, DirectPromptDecision::Queued(_, _)));
    }

    #[test]
    fn queued_unwind_is_inspectable_and_cancellation_recovers_alias_queue() {
        let tmp = TempDir::new().unwrap();
        let state = test_hub_state(&tmp);
        let (first, _) = state.enqueue_session_prompt(
            "raw",
            None,
            "first".into(),
            "first".into(),
            "owner".into(),
            vec![],
        );
        let (second, _) = state.enqueue_session_prompt(
            "raw",
            None,
            "second".into(),
            "second".into(),
            "owner".into(),
            vec![],
        );
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let (_item, _claim) = state
                .claim_queued_for_dispatch("canonical", "raw", &first.id, false)
                .unwrap();
            panic!("simulated queued dispatch unwind");
        }));
        assert!(result.is_err());
        let queue = state.session_queue("raw");
        assert_eq!(queue[0].delivery_state, QueuedDeliveryState::Unconfirmed);
        assert!(
            queue[0]
                .delivery_error
                .as_ref()
                .is_some_and(|s| s.contains("unconfirmed"))
        );
        assert!(state.session_in_flight_unconfirmed("canonical"));
        let (_, remaining) = state.remove_queued_prompt("raw", &first.id).unwrap();
        assert_eq!(remaining.len(), 1);
        assert_eq!(remaining[0].id, second.id);
        assert!(!state.session_in_flight_unconfirmed("canonical"));
    }

    #[test]
    fn queued_unwind_keeps_older_direct_claude_uncertainty_after_discard() {
        assert_queued_unwind_keeps_claude_uncertainty_after_discard(false);
    }

    #[test]
    fn queued_unwind_keeps_claude_uncertainty_aggregated_with_a_known_receipt() {
        assert_queued_unwind_keeps_claude_uncertainty_after_discard(true);
    }

    fn assert_queued_unwind_keeps_claude_uncertainty_after_discard(prior_acceptance: bool) {
        let tmp = TempDir::new().unwrap();
        let state = test_hub_state(&tmp);
        if prior_acceptance {
            state.mark_claude_prompt_accepted("canonical", Some(&[]));
        }
        state.mark_claude_delivery_unconfirmed("canonical", UnconfirmedOrigin::Direct);
        let older = state.prompt_queues.lock().unwrap().in_flight["canonical"]
            .direct_unconfirmed
            .unwrap();
        let (item, _) = state.enqueue_session_prompt(
            "raw",
            None,
            "second prompt".into(),
            "second prompt".into(),
            "peer".into(),
            vec![],
        );

        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let (_item, _claim) = state
                .claim_queued_for_dispatch("canonical", "raw", &item.id, false)
                .unwrap();
            panic!("simulated queued dispatch unwind");
        }));
        assert!(result.is_err());
        assert_eq!(
            state.session_queue("raw")[0].delivery_state,
            QueuedDeliveryState::Unconfirmed
        );
        state.remove_queued_prompt("raw", &item.id).unwrap();
        assert!(state.session_in_flight_unconfirmed("canonical"));
        let guard = state.prompt_queues.lock().unwrap();
        let flight = &guard.in_flight["canonical"];
        assert!(flight.unknown_overridden);
        assert_eq!(flight.direct_unconfirmed.unwrap().id, older.id);
    }

    #[test]
    fn claude_acceptance_can_replace_a_known_generic_receipt_without_an_observation() {
        let tmp = TempDir::new().unwrap();
        let state = test_hub_state(&tmp);
        let idle = TranscriptTurn {
            index: 0,
            role: "assistant".into(),
            content: "ready".into(),
            thinking: None,
            tool_calls: vec![],
            created_at: None,
        };
        state.mark_session_in_flight_from_observation("canonical", None);
        assert!(state.is_session_busy_from_turns("canonical", std::slice::from_ref(&idle)));

        state.mark_claude_prompt_accepted("canonical", Some(std::slice::from_ref(&idle)));
        assert!(state.is_session_busy_from_turns("canonical", std::slice::from_ref(&idle)));
        let reply = TranscriptTurn {
            index: 1,
            content: "done".into(),
            ..idle.clone()
        };
        assert!(!state.is_session_busy_for_prompt_for_adapter(
            "canonical",
            Some(&[idle, reply]),
            None,
            None,
            Some(claude_route::VENDOR_ID),
            true,
        ));
    }

    #[test]
    fn ambiguous_generic_queue_receipt_keeps_older_claude_uncertainty_after_discard() {
        let tmp = TempDir::new().unwrap();
        let state = test_hub_state(&tmp);
        state.mark_claude_delivery_unconfirmed("canonical", UnconfirmedOrigin::Direct);
        let (item, _) = state.enqueue_session_prompt(
            "raw",
            None,
            "second prompt".into(),
            "second prompt".into(),
            "peer".into(),
            vec![],
        );
        let (_item, claim) = state
            .claim_queued_for_dispatch("canonical", "raw", &item.id, false)
            .unwrap();
        state.finish_queued_prompt(
            "raw",
            &item.id,
            Err(fl_wire::dispatcher::PushError::Failed("unknown".into())),
        );
        state.mark_session_in_flight_from_observation("canonical", None);
        state.associate_unconfirmed_queue("canonical", "raw", &item.id);
        claim.finish();

        state.remove_queued_prompt("raw", &item.id).unwrap();
        assert!(state.session_in_flight_unconfirmed("canonical"));
        let turns = [TranscriptTurn {
            index: 0,
            role: "assistant".into(),
            content: "a response".into(),
            thinking: None,
            tool_calls: vec![],
            created_at: None,
        }];
        assert!(state.is_session_busy_from_observation("canonical", Some(&turns)));
        assert!(state.prompt_queues.lock().unwrap().in_flight["canonical"].unknown_overridden);
    }

    #[test]
    fn exact_antigravity_queue_uncertainty_blocks_unqueued_dispatch_without_an_active_claim() {
        let tmp = TempDir::new().unwrap();
        let state = test_hub_state(&tmp);
        let native = "native-conversation";
        state.enqueue_session_prompt(
            native,
            None,
            "queued prompt".into(),
            "queued prompt".into(),
            "owner".into(),
            vec![],
        );

        for delivery_state in [
            QueuedDeliveryState::Sending,
            QueuedDeliveryState::Unconfirmed,
        ] {
            state
                .prompt_queues
                .lock()
                .unwrap()
                .queues
                .get_mut(native)
                .unwrap()[0]
                .delivery_state = delivery_state;
            assert!(state.claim_unqueued_antigravity_prompt(native).is_none());
            state
                .claim_unqueued_antigravity_prompt("another-conversation")
                .unwrap()
                .finish();
        }
    }

    #[test]
    fn successful_owner_override_keeps_direct_and_queued_antigravity_uncertainty() {
        for origin in [UnconfirmedOrigin::Direct, UnconfirmedOrigin::Queued] {
            let tmp = TempDir::new().unwrap();
            let state = test_hub_state(&tmp);
            let queue_item = if origin == UnconfirmedOrigin::Queued {
                let (item, _) = state.enqueue_session_prompt(
                    "raw",
                    None,
                    "unconfirmed".into(),
                    "unconfirmed".into(),
                    "owner".into(),
                    vec![],
                );
                let (_, claim) = state
                    .claim_queued_for_dispatch("canonical", "raw", &item.id, false)
                    .unwrap();
                state.finish_queued_prompt(
                    "raw",
                    &item.id,
                    Err(fl_wire::dispatcher::PushError::Failed("unknown".into())),
                );
                state.mark_antigravity_delivery_unconfirmed("canonical", origin);
                state.associate_unconfirmed_queue("canonical", "raw", &item.id);
                claim.finish();
                Some(item)
            } else {
                state.mark_antigravity_delivery_unconfirmed("canonical", origin);
                None
            };
            let older = state.prompt_queues.lock().unwrap().in_flight["canonical"].clone();
            assert!(older.has_dispatch_uncertainty());

            // A successful Send Now goes through the ordinary Generic observation path.
            state.mark_session_in_flight_from_observation("canonical", Some(&[]));
            let flight = state.prompt_queues.lock().unwrap().in_flight["canonical"].clone();
            assert!(flight.unknown_overridden);
            assert_eq!(
                flight.direct_unconfirmed.map(|evidence| evidence.id),
                older.direct_unconfirmed.map(|evidence| evidence.id)
            );
            if let Some(item) = queue_item {
                assert_eq!(
                    state.session_queue("raw")[0].delivery_state,
                    QueuedDeliveryState::Unconfirmed
                );
                state.remove_queued_prompt("raw", &item.id).unwrap();
            }
            let reply = TranscriptTurn {
                index: 0,
                role: "assistant".into(),
                content: "reply to the later prompt".into(),
                thinking: None,
                tool_calls: vec![],
                created_at: None,
            };
            assert!(state.is_session_busy_from_observation("canonical", Some(&[reply])));
            assert!(state.session_in_flight_unconfirmed("canonical"));
        }
    }

    #[test]
    fn cancelling_unconfirmed_never_clears_other_uncertain_or_known_flights() {
        let tmp = TempDir::new().unwrap();
        let state = test_hub_state(&tmp);
        let (first, _) = state.enqueue_session_prompt(
            "raw",
            None,
            "first".into(),
            "first".into(),
            "owner".into(),
            vec![],
        );
        let (other, _) = state.enqueue_session_prompt(
            "canonical",
            None,
            "other".into(),
            "other".into(),
            "owner".into(),
            vec![],
        );
        {
            let mut g = state.prompt_queues.lock().unwrap();
            g.queues.get_mut("canonical").unwrap()[0].delivery_state =
                QueuedDeliveryState::Unconfirmed;
        }
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let (_item, _claim) = state
                .claim_queued_for_dispatch("canonical", "raw", &first.id, false)
                .unwrap();
            panic!("queued unwind");
        }));
        state.remove_queued_prompt("raw", &first.id).unwrap();
        assert!(state.session_in_flight_unconfirmed("canonical"));
        state.remove_queued_prompt("canonical", &other.id).unwrap();
        assert!(!state.session_in_flight_unconfirmed("canonical"));

        let (item, _) = state.enqueue_session_prompt(
            "canonical",
            None,
            "x".into(),
            "x".into(),
            "owner".into(),
            vec![],
        );
        {
            let mut g = state.prompt_queues.lock().unwrap();
            g.queues.get_mut("canonical").unwrap()[0].delivery_state =
                QueuedDeliveryState::Unconfirmed;
        }
        state.mark_session_in_flight_from_observation("canonical", Some(&[]));
        state.remove_queued_prompt("canonical", &item.id).unwrap();
        assert!(state.is_session_busy_from_observation("canonical", Some(&[])));
    }

    #[test]
    fn cancelling_ambiguous_queue_failure_recovers_only_its_own_unknown_fence() {
        let tmp = TempDir::new().unwrap();
        let state = test_hub_state(&tmp);
        let (item, _) = state.enqueue_session_prompt(
            "raw",
            None,
            "x".into(),
            "x".into(),
            "owner".into(),
            vec![],
        );
        let (_claimed, claim) = state
            .claim_queued_for_dispatch("canonical", "raw", &item.id, false)
            .unwrap();
        state.finish_queued_prompt(
            "raw",
            &item.id,
            Err(fl_wire::dispatcher::PushError::Failed("unknown".into())),
        );
        state.mark_session_in_flight_from_observation("canonical", None);
        state.associate_unconfirmed_queue("canonical", "raw", &item.id);
        claim.finish();
        assert!(state.session_in_flight_unconfirmed("canonical"));
        state.remove_queued_prompt("raw", &item.id).unwrap();
        assert!(!state.session_in_flight_unconfirmed("canonical"));
    }

    #[test]
    fn composer_occupied_hold_retries_only_on_clean_probe() {
        let tmp = TempDir::new().unwrap();
        let state = test_hub_state(&tmp);
        let (item, _) = state.enqueue_session_prompt(
            "ada",
            None,
            "hello".into(),
            "hello".into(),
            "owner".into(),
            vec![],
        );
        let (_claimed, claim) = state
            .claim_queued_for_dispatch("ada", "ada", &item.id, false)
            .unwrap();
        let queue = state.finish_queued_prompt(
            "ada",
            &item.id,
            Err(fl_wire::dispatcher::PushError::Failed(
                "composer_occupied_by_non_wire_input: composer holds non-wire input or active dialog; holding delivery without sending keys".into(),
            )),
        );
        claim.finish();
        // Zero-key hold stays retryable, not fenced as Unconfirmed.
        assert_eq!(queue[0].delivery_state, QueuedDeliveryState::Pending);
        assert!(state.is_composer_held_prompt("ada", &item.id));
        // Probe that is not positively clean keeps the hold.
        assert!(!state.release_composer_held_prompt("ada", &item.id, Some(false)));
        assert!(!state.release_composer_held_prompt("ada", &item.id, None));
        assert!(state.is_composer_held_prompt("ada", &item.id));
        // Bounded probe budget.
        let now_ms = stamp::now().unix_millis() as i64;
        assert!(state.composer_hold_probe_due(&item.id, now_ms));
        for index in 0..COMPOSER_HELD_MAX_PROBES {
            let next_at = now_ms + i64::from(index) * COMPOSER_HELD_MAX_BACKOFF_MS;
            assert!(state.note_composer_hold_probe(&item.id, next_at).is_some());
        }
        assert!(state.note_composer_hold_probe(&item.id, now_ms).is_none());
        assert!(!state.composer_hold_probe_due(&item.id, now_ms + 1_000_000));
        // A clean probe releases it for the normal drain dispatch path.
        assert!(state.release_composer_held_prompt("ada", &item.id, Some(true)));
        assert!(!state.is_composer_held_prompt("ada", &item.id));
        let (claimed, claim2) = state
            .claim_queued_for_dispatch("ada", "ada", &item.id, true)
            .unwrap();
        assert_eq!(claimed.id, item.id);
        let queue = state.finish_queued_prompt("ada", &item.id, Ok(()));
        claim2.finish();
        assert!(queue.is_empty());
    }

    #[test]
    fn composer_suggestion_hold_is_retryable_and_bounded_like_an_occupied_composer() {
        let tmp = TempDir::new().unwrap();
        let state = test_hub_state(&tmp);
        let (item, _) = state.enqueue_session_prompt(
            "ada",
            None,
            "hello".into(),
            "hello".into(),
            "owner".into(),
            vec![],
        );
        let (_c, claim) = state
            .claim_queued_for_dispatch("ada", "ada", &item.id, false)
            .unwrap();
        let queue = state.finish_queued_prompt(
            "ada",
            &item.id,
            Err(fl_wire::dispatcher::PushError::Failed(
                "composer_occupied_by_non_wire_input: composer_suggestion: Claude shows an inline suggestion; holding delivery without sending keys and retrying later".into(),
            )),
        );
        claim.finish();
        assert_eq!(queue[0].delivery_state, QueuedDeliveryState::Pending);
        assert_eq!(queue[0].hold_reason.as_deref(), Some("composer_suggestion"));
        assert!(state.is_composer_held_prompt("ada", &item.id));
        // Not a busy hold: the probe budget is spent and then exhausts.
        let (count, _, busy) = state.prompt_queues.lock().unwrap().composer_hold_probes[&item.id];
        assert_eq!((count, busy), (0, false));
        let now_ms = stamp::now().unix_millis() as i64;
        for index in 0..COMPOSER_HELD_MAX_PROBES {
            let next_at = now_ms + i64::from(index) * COMPOSER_HELD_MAX_BACKOFF_MS;
            assert!(state.note_composer_hold_probe(&item.id, next_at).is_some());
        }
        assert!(state.note_composer_hold_probe(&item.id, now_ms).is_none());
        assert!(state.mark_hold_retries_exhausted("ada", &item.id));
        assert!(state.session_queue("ada")[0].retries_exhausted);
    }

    #[test]
    fn composer_hold_probes_cleaned_on_remove_and_reset_on_owner_rearm() {
        let tmp = TempDir::new().unwrap();
        let state = test_hub_state(&tmp);
        let (item, _) = state.enqueue_session_prompt(
            "ada",
            None,
            "hello".into(),
            "hello".into(),
            "owner".into(),
            vec![],
        );
        let (_c, claim) = state
            .claim_queued_for_dispatch("ada", "ada", &item.id, false)
            .unwrap();
        state.finish_queued_prompt(
            "ada",
            &item.id,
            Err(fl_wire::dispatcher::PushError::Failed(
                "composer_occupied_by_non_wire_input: composer holds non-wire input or active dialog; holding delivery without sending keys".into(),
            )),
        );
        claim.finish();
        let now_ms = stamp::now().unix_millis() as i64;
        for index in 0..COMPOSER_HELD_MAX_PROBES {
            let next_at = now_ms + i64::from(index) * COMPOSER_HELD_MAX_BACKOFF_MS;
            assert!(state.note_composer_hold_probe(&item.id, next_at).is_some());
        }
        assert!(state.note_composer_hold_probe(&item.id, now_ms).is_none());
        // Owner re-arm resets the exhausted budget.
        state.reset_composer_hold_probe(&item.id, now_ms);
        assert!(state.composer_hold_probe_due(&item.id, now_ms));
        assert!(state.note_composer_hold_probe(&item.id, now_ms).is_some());
        // Removing the prompt drops its probe entry (due again as a fresh prompt).
        state.remove_queued_prompt("ada", &item.id).unwrap();
        {
            let guard = state.prompt_queues.lock().unwrap();
            assert!(!guard.composer_hold_probes.contains_key(&item.id));
        }
    }

    #[test]
    fn completion_with_changed_hold_kind_resets_the_composer_probe_budget() {
        let tmp = TempDir::new().unwrap();
        let state = test_hub_state(&tmp);
        let (item, _) = state.enqueue_session_prompt(
            "ada",
            None,
            "hello".into(),
            "hello".into(),
            "owner".into(),
            vec![],
        );
        // An earlier busy hold left a spent, busy probe entry behind.
        state
            .prompt_queues
            .lock()
            .unwrap()
            .composer_hold_probes
            .insert(item.id.clone(), (COMPOSER_HELD_MAX_PROBES + 4, 0, true));
        let (_c, claim) = state
            .claim_queued_for_dispatch("ada", "ada", &item.id, false)
            .unwrap();
        state.finish_queued_prompt(
            "ada",
            &item.id,
            Err(fl_wire::dispatcher::PushError::Failed(
                "composer_occupied_by_non_wire_input: composer holds non-wire input or active dialog; holding delivery without sending keys".into(),
            )),
        );
        claim.finish();
        let (count, _, busy) = state.prompt_queues.lock().unwrap().composer_hold_probes[&item.id];
        assert_eq!((count, busy), (0, false));
        // The non-busy hold is bounded by the probe limit again.
        let now_ms = stamp::now().unix_millis() as i64;
        for index in 0..COMPOSER_HELD_MAX_PROBES {
            let next_at = now_ms + i64::from(index) * COMPOSER_HELD_MAX_BACKOFF_MS;
            assert!(state.note_composer_hold_probe(&item.id, next_at).is_some());
        }
        assert!(!state.composer_hold_probe_due(&item.id, now_ms + 1_000_000));
    }

    #[test]
    fn cancelling_unconfirmed_item_does_not_clear_unrelated_unknown_direct_send() {
        let tmp = TempDir::new().unwrap();
        let state = test_hub_state(&tmp);
        let (item, _) = state.enqueue_session_prompt(
            "ada",
            None,
            "x".into(),
            "x".into(),
            "owner".into(),
            vec![],
        );
        {
            let mut g = state.prompt_queues.lock().unwrap();
            g.queues.get_mut("ada").unwrap()[0].delivery_state = QueuedDeliveryState::Unconfirmed;
        }
        state.mark_session_in_flight_from_observation("ada", None);
        state.remove_queued_prompt("ada", &item.id).unwrap();
        assert!(state.session_in_flight_unconfirmed("ada"));
    }

    #[test]
    fn queued_claim_blocks_concurrent_cancel_drain_and_preserves_uncertain_evidence() {
        let tmp = TempDir::new().unwrap();
        let state = test_hub_state(&tmp);
        let (first, _) = state.enqueue_session_prompt(
            "ada",
            None,
            "first".into(),
            "first".into(),
            "owner".into(),
            vec![],
        );
        let (second, _) = state.enqueue_session_prompt(
            "ada",
            None,
            "second".into(),
            "second".into(),
            "owner".into(),
            vec![],
        );
        assert_eq!(
            state
                .claim_queued_prompt_aliases("ada", "ada", &first.id)
                .unwrap()
                .id,
            first.id
        );
        assert!(
            state
                .claim_queued_prompt_aliases("ada", "ada", &second.id)
                .is_none()
        );
        assert!(state.remove_queued_prompt("ada", &first.id).is_none());
        state.clear_session_prompt_queue("ada");
        let kept = state.finish_queued_prompt(
            "ada",
            &first.id,
            Err(fl_wire::dispatcher::PushError::Failed(
                "partial write".into(),
            )),
        );
        assert_eq!(kept.len(), 1);
        assert_eq!(kept[0].delivery_state, QueuedDeliveryState::Unconfirmed);
        assert!(
            state
                .claim_queued_prompt_aliases("ada", "ada", &first.id)
                .is_none()
        );
        assert!(
            state
                .claim_queued_prompt_aliases("ada", "ada", &first.id)
                .is_none()
        );
        assert!(state.remove_queued_prompt("ada", &first.id).is_none());
        state.release_queued_send_aliases("ada", "ada");
        assert_eq!(
            state.remove_queued_prompt("ada", &first.id).unwrap().0.id,
            first.id
        );
    }

    #[test]
    fn successful_queue_claim_remains_exclusive_until_inflight_is_marked() {
        let tmp = TempDir::new().unwrap();
        let state = test_hub_state(&tmp);
        let (first, _) = state.enqueue_session_prompt(
            "ada",
            None,
            "first".into(),
            "first".into(),
            "owner".into(),
            vec![],
        );
        let (second, _) = state.enqueue_session_prompt(
            "ada",
            None,
            "second".into(),
            "second".into(),
            "owner".into(),
            vec![],
        );
        state
            .claim_queued_prompt_aliases("ada", "ada", &first.id)
            .unwrap();
        state.finish_queued_prompt("ada", &first.id, Ok(()));
        assert!(
            state
                .claim_queued_prompt_aliases("ada", "ada", &second.id)
                .is_none()
        );
        state.mark_session_in_flight_from_observation("ada", None);
        state.release_queued_send_aliases("ada", "ada");
        assert!(state.session_in_flight_unconfirmed("ada"));
    }

    #[test]
    fn queued_send_claim_fences_raw_and_canonical_session_aliases() {
        let tmp = TempDir::new().unwrap();
        let state = test_hub_state(&tmp);
        let (first, _) = state.enqueue_session_prompt(
            "raw",
            None,
            "first".into(),
            "first".into(),
            "owner".into(),
            vec![],
        );
        let (second, _) = state.enqueue_session_prompt(
            "canonical",
            None,
            "second".into(),
            "second".into(),
            "owner".into(),
            vec![],
        );
        assert!(
            state
                .claim_queued_prompt_aliases("canonical", "raw", &first.id)
                .is_some()
        );
        assert!(
            state
                .claim_queued_prompt_aliases("canonical", "canonical", &second.id)
                .is_none()
        );
        assert!(
            state
                .claim_queued_prompt_aliases("raw", "raw", &first.id)
                .is_none()
        );
        assert!(
            state
                .claim_queued_prompt_aliases("canonical", "raw", &second.id)
                .is_none()
        );
        state.finish_queued_prompt(
            "raw",
            &first.id,
            Err(fl_wire::dispatcher::PushError::NotConnected(
                "offline".into(),
            )),
        );
        state.release_queued_send_aliases("canonical", "raw");
        assert!(
            state
                .claim_queued_prompt_aliases("canonical", "canonical", &second.id)
                .is_some()
        );
    }

    #[test]
    fn concurrent_queue_claims_cannot_send_or_cancel_the_same_item() {
        use std::sync::{Arc, Barrier};
        let tmp = TempDir::new().unwrap();
        let state = Arc::new(test_hub_state(&tmp));
        let (item, _) = state.enqueue_session_prompt(
            "ada",
            None,
            "one".into(),
            "one".into(),
            "owner".into(),
            vec![],
        );
        let barrier = Arc::new(Barrier::new(3));
        let threads: Vec<_> = (0..2)
            .map(|_| {
                let (state, barrier, id) = (state.clone(), barrier.clone(), item.id.clone());
                std::thread::spawn(move || {
                    barrier.wait();
                    state
                        .claim_queued_prompt_aliases("ada", "ada", &id)
                        .is_some()
                })
            })
            .collect();
        barrier.wait();
        let wins = threads
            .into_iter()
            .map(|t| t.join().unwrap())
            .filter(|won| *won)
            .count();
        assert_eq!(wins, 1);
        assert!(state.remove_queued_prompt("ada", &item.id).is_none());
        assert_eq!(
            state.session_queue("ada")[0].delivery_state,
            QueuedDeliveryState::Sending
        );
    }

    #[cfg(unix)]
    #[test]
    fn partial_queued_webhook_send_is_unconfirmed_and_never_auto_retried() {
        use std::io::Read;
        use std::os::unix::net::UnixListener;
        let tmp = TempDir::new().unwrap();
        let state = test_hub_state(&tmp);
        let path = tmp.path().join("ada.sock");
        let listener = UnixListener::bind(&path).unwrap();
        install_webhook_route(tmp.path(), "ada", &path);
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut byte = [0];
            stream.read_exact(&mut byte).unwrap();
            drop(stream);
        });
        // Inject a payload larger than a socket's send buffer to force a partial write.
        let (item, _) = state.prompt_queues.lock().unwrap().enqueue(
            "ada",
            DirectPromptInput {
                queue_target: None,
                claude_terminal: false,
                claude_binding: None,
                intended_codex_thread_id: None,
                codex_registration: None,
                intended_vendor: None,
                empty_id_placeholder: false,
                pinned_native_session: false,
                persona: Some("ada".into()),
                prompt: "message".into(),
                effective_body: "x".repeat(4 * 1024 * 1024),
                by: "owner".into(),
                attachments: vec![],
            },
        );
        state.mark_session_in_flight_from_observation("ada", None);
        let response = handle_http_request(
            &state,
            &HttpRequest::new(
                "POST",
                format!("/api/v1/sessions/ada/queue/{}/send-now", item.id),
            )
            .with_header("Authorization", "Bearer owner-tok-secret"),
        );
        server.join().unwrap();
        let body = response.json_value().unwrap();
        assert_eq!(body["delivered"], false);
        assert_eq!(body["queue"][0]["delivery_state"], "unconfirmed");
        assert_eq!(
            state.session_queue("ada")[0].delivery_state,
            QueuedDeliveryState::Unconfirmed
        );
        api::drain_ready_session_queues(&state);
        assert_eq!(
            state.session_queue("ada")[0].delivery_state,
            QueuedDeliveryState::Unconfirmed
        );
        assert!(
            state
                .claim_queued_prompt_aliases("ada", "ada", &item.id)
                .is_none()
        );
    }

    #[test]
    fn gate_secret_request_refuses_unknown_policy_fields() {
        let tmp = TempDir::new().unwrap();
        let state = test_hub_state(&tmp);
        for field in ["usage", "bundle_required", "app_binding"] {
            let mut payload = serde_json::json!({"name":"SECRET", "value":"secret", "allowed_hosts":["example.com"]});
            payload[field] = serde_json::json!(true);
            let response = handle_http_request(
                &state,
                &HttpRequest::new("POST", "/api/v1/gate/secrets")
                    .with_header("Authorization", "Bearer owner-tok-secret")
                    .with_json_body(&payload),
            );
            assert_eq!(response.status, 400, "{field}");
        }
    }

    /// Prompt journals require a private workspace, independent of the host umask.
    pub(crate) fn private_workspace(tmp: &TempDir) {
        std::fs::set_permissions(
            tmp.path(),
            std::os::unix::fs::PermissionsExt::from_mode(0o700),
        )
        .unwrap();
    }

    fn test_hub_state(tmp: &TempDir) -> HubState {
        test_hub_state_at(tmp, tmp.path(), tmp.path())
    }

    /// A state whose repository root is the temp dir and whose home is another directory in
    /// it: code search scans the root (it does not scan a root that IS the home directory).
    fn test_hub_state_away_from_home(tmp: &TempDir) -> HubState {
        let home = tmp.path().join("home");
        fs::create_dir_all(&home).unwrap();
        test_hub_state_at(tmp, tmp.path(), &home)
    }

    pub(crate) fn test_hub_state_at(
        tmp: &TempDir,
        repo_root: &std::path::Path,
        home: &std::path::Path,
    ) -> HubState {
        crate::tests::private_workspace(tmp);
        let ui_dir = tmp.path().join("ui_dist");
        fs::create_dir_all(&ui_dir).unwrap();
        fs::write(
            ui_dir.join("index.html"),
            "<!doctype html><html><body>FerroDeck SPA Root</body></html>",
        )
        .unwrap();
        fs::write(ui_dir.join("app.js"), "console.log('ferrodeck');").unwrap();
        // Most prompt fixtures use a bare persona. Supply a valid primary source;
        // tests of source failure construct or remove it explicitly.
        let routes = crate::discovery::route_table_path(Some(home)).unwrap();
        fs::create_dir_all(routes.parent().unwrap()).unwrap();
        if !routes.exists() {
            fs::write(routes, br#"{"entries":{}}"#).unwrap();
        }

        HubState::new(HubServerConfig {
            listen: "127.0.0.1:0".into(),
            store_path: tmp.path().join("store.redb"),
            repo_root: repo_root.to_path_buf(),
            ui_dir: Some(ui_dir),
            owner_login: "lmcfarlin".into(),
            reviewer_apps: ReviewerApps::default(),
            github: github_pr::HubGithub::default(),
            owner_token: Some("owner-tok-secret".into()),
            peer_token: Some("peer-tok-secret".into()),
            trust_tailscale_headers: true,
            enable_terminal: true,
            session_ttl_secs: 3600,
            home_override: Some(home.to_path_buf()),
        })
    }

    #[test]
    fn rest_auth_pairing_session_and_authority_tiers_enforced() {
        let tmp = TempDir::new().unwrap();
        let state = test_hub_state(&tmp);

        // 1. Health is unauthenticated.
        let health_resp = handle_http_request(&state, &HttpRequest::new("GET", "/api/v1/health"));
        assert_eq!(health_resp.status, 200);
        assert_eq!(health_resp.json_value().unwrap()["status"], "ok");

        // 2. Unauthenticated /api/v1/agents is rejected with 401.
        let unauth = handle_http_request(&state, &HttpRequest::new("GET", "/api/v1/agents"));
        assert_eq!(unauth.status, 401);

        // 3. Mint a pairing code in the store (simulating `fl hub pair` in a separate CLI process)
        // while `HubState` is alive!
        let pair_info = {
            let store = state.open_store().unwrap();
            mint_pairing_code_in_store(&store, "http://127.0.0.1:8420", 600).unwrap()
        };

        // 4. Exchange pairing code at POST /api/v1/auth/pair.
        let pair_req = HttpRequest::new("POST", "/api/v1/auth/pair")
            .with_json_body(&json!({ "code": pair_info.code }));
        let pair_resp = handle_http_request(&state, &pair_req);
        assert_eq!(pair_resp.status, 200);
        let pair_json = pair_resp.json_value().unwrap();
        assert_eq!(pair_json["authenticated"], true);
        assert_eq!(pair_json["authority"]["tier"], "owner");
        let set_cookie = pair_resp
            .headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("set-cookie"))
            .map(|(_, v)| v.clone())
            .unwrap();
        assert!(set_cookie.contains("fl_hub_session="));
        assert!(set_cookie.contains("HttpOnly"));
        assert!(set_cookie.contains("SameSite=Strict"));

        let cookie_pair = set_cookie.split(';').next().unwrap().to_string();

        // 5. Authenticate GET /api/v1/auth/session with the session cookie.
        let sess_req =
            HttpRequest::new("GET", "/api/v1/auth/session").with_header("Cookie", &cookie_pair);
        let sess_resp = handle_http_request(&state, &sess_req);
        assert_eq!(sess_resp.status, 200);
        assert_eq!(
            sess_resp.json_value().unwrap()["authority"]["tier"],
            "owner"
        );

        // 6. Peer token can write non-sensitive state and send wire messages,
        // but is refused (403) on sensitive state writes and Owner-tier workflow sign-off!
        let peer_sensitive_write = HttpRequest::new("POST", "/api/v1/state")
            .with_header("Authorization", "Bearer peer-tok-secret")
            .with_header("X-Fl-Agent", "ferris")
            .with_json_body(&json!({
                "scope": "workspace",
                "slug": "api-secret",
                "sensitive": true,
                "value": { "token": "top-secret-value" }
            }));
        assert_eq!(
            handle_http_request(&state, &peer_sensitive_write).status,
            403
        );

        // Peer cannot forge internal `hub-pairing-*`, `hub-session-*`, or `hub-node-*` entries.
        for forged_slug in [
            "hub-pairing-forgedcode",
            "HUB-PAIRING-forgedcode",
            "hub-session-forgedhash",
            "  hub-session-forgedhash  ",
            "hub-node-forgedid",
            "HUB-NODE-forgedid",
            "  hub-node-forgedid  ",
        ] {
            let forged_write = HttpRequest::new("POST", "/api/v1/state")
                .with_header("Authorization", "Bearer peer-tok-secret")
                .with_header("X-Fl-Agent", "ferris")
                .with_json_body(&json!({
                    "scope": "workspace",
                    "slug": forged_slug,
                    "value": {
                        "kind": "hub/pairing",
                        "key": "hub/pairing/forgedcode",
                        "code": "forgedcode",
                        "expires_at_ms": u64::MAX,
                        "used": false
                    }
                }));
            assert_eq!(
                handle_http_request(&state, &forged_write).status,
                403,
                "expected 403 for reserved slug {forged_slug:?}"
            );
        }

        // Owner can write sensitive state:
        let owner_sensitive_write = HttpRequest::new("POST", "/api/v1/state")
            .with_header("Cookie", &cookie_pair)
            .with_json_body(&json!({
                "scope": "workspace",
                "slug": "api-secret",
                "sensitive": true,
                "value": { "token": "top-secret-value" }
            }));
        assert_eq!(
            handle_http_request(&state, &owner_sensitive_write).status,
            200
        );

        // Peer reading GET /api/v1/state sees redacted payload for sensitive entry:
        let peer_state_read = HttpRequest::new("GET", "/api/v1/state")
            .with_header("Authorization", "Bearer peer-tok-secret");
        let peer_state_resp = handle_http_request(&state, &peer_state_read);
        assert_eq!(peer_state_resp.status, 200);
        let peer_state_str = String::from_utf8_lossy(&peer_state_resp.body);
        assert!(!peer_state_str.contains("top-secret-value"));
        assert!(peer_state_str.contains("[REDACTED]"));

        // Seed an Owner-tier NeedsHuman workflow run and verify Peer gets 403 while Owner succeeds (200).
        let run_id = {
            let store = state.open_store().unwrap();
            let proj = store
                .add_project(&tmp.path().display().to_string())
                .unwrap();
            let def = WorkflowDef {
                id: fl_core::ids::WorkflowId(stamp::entry_id()),
                project: proj,
                slug: "deploy-flow".into(),
                title: "Deploy Flow".into(),
                start_step: "gate-owner".into(),
                steps: vec![StepDef {
                    step_id: "gate-owner".into(),
                    title: "Owner Gate".into(),
                    prompt: "Await owner".into(),
                    assignee: AssigneeRule::Manual,
                    reviews_step: None,
                    require_different_vendor: false,
                    completion: StepCompletion::HumanSignOff {
                        approval_tier: ApprovalTier::Owner,
                    },
                    join_policy: JoinPolicy::All,
                    max_attempts: 3,
                    max_visits: 3,
                    budget_usd_micros: None,
                    max_tokens: None,
                    isolate_worktree: false,
                }],
                edges: vec![EdgeDef {
                    from_step: "gate-owner".into(),
                    to_step: END_STEP.into(),
                    on: EdgeCondition::Pass,
                }],
                max_total_steps: 10,
                budget_usd_micros: None,
                max_tokens: None,
                declared_keys: BTreeMap::new(),
                authored_at_commit: "0000000".into(),
                authored_by: "ferris".into(),
            };
            store.upsert_workflow_def(def.clone()).unwrap();
            let mut run = WorkflowRun::new(
                fl_core::ids::WorkflowRunId(stamp::entry_id()),
                &def,
                "Run 1",
                stamp::now(),
                "ferris",
            )
            .unwrap();
            run.status = fl_core::workflow::WorkflowRunStatus::NeedsHuman;
            run.steps.get_mut("gate-owner").unwrap().state = State::NeedsHuman;
            let saved = store.create_workflow_run(run).unwrap();
            saved.id
        };

        let approve_path = format!("/api/v1/workflow-runs/{run_id}/approve");
        let peer_approve = HttpRequest::new("POST", &approve_path)
            .with_header("Authorization", "Bearer peer-tok-secret")
            .with_header("X-Fl-Agent", "ferris")
            .with_json_body(&json!({ "step_id": "gate-owner" }));
        assert_eq!(handle_http_request(&state, &peer_approve).status, 403);

        let owner_approve = HttpRequest::new("POST", &approve_path)
            .with_header("Cookie", &cookie_pair)
            .with_json_body(&json!({ "step_id": "gate-owner", "note": "Ship it" }));
        let owner_approve_resp = handle_http_request(&state, &owner_approve);
        assert_eq!(owner_approve_resp.status, 200);
        assert_eq!(
            owner_approve_resp.json_value().unwrap()["run"]["status"],
            "completed"
        );
    }

    #[test]
    fn state_search_route_ranks_redacts_and_validates() {
        use fl_core::state::{
            MemoryBasis, MemoryCategory, MemoryEntry, MemoryLifecycle, SensitivityPatch,
            StatePayload, StateScope, UpsertStateArgs,
        };
        use fl_core::store::StateStore;

        let tmp = TempDir::new().unwrap();
        let state = test_hub_state(&tmp);
        {
            let store = state.open_store().unwrap();
            for (slug, body, sensitive) in [
                ("weak-note", "zephyr appears once", false),
                ("secret-note", "zephyr secretbodytoken zephyr zephyr", true),
            ] {
                store
                    .upsert_state(UpsertStateArgs {
                        scope: StateScope::Workspace,
                        slug: slug.into(),
                        sensitivity: if sensitive {
                            SensitivityPatch::SetSensitive
                        } else {
                            SensitivityPatch::Inherit
                        },
                        payload: StatePayload::Memory(MemoryEntry {
                            category: MemoryCategory::Note,
                            basis: MemoryBasis::Inference,
                            lifecycle: MemoryLifecycle::Active,
                            superseded_by: None,
                            pinned: false,
                            summary: format!("{slug} summary"),
                            body: body.into(),
                        }),
                        at: stamp::now(),
                        by: "test".into(),
                    })
                    .unwrap();
            }
        }

        // Peer: ranked shape, sensitive snippet/entry redacted.
        let peer_resp = handle_http_request(
            &state,
            &HttpRequest::new("GET", "/api/v1/state/search?q=zephyr")
                .with_header("Authorization", "Bearer peer-tok-secret"),
        );
        assert_eq!(peer_resp.status, 200);
        let peer_json = peer_resp.json_value().unwrap();
        assert_eq!(peer_json["query"], "zephyr");
        assert_eq!(peer_json["total_hits"], 2);
        assert_eq!(peer_json["hits"].as_array().unwrap().len(), 2);
        let peer_str = String::from_utf8_lossy(&peer_resp.body);
        assert!(!peer_str.contains("secretbodytoken"), "{peer_str}");
        assert!(peer_str.contains("[REDACTED]"), "{peer_str}");

        // Owner sees the full sensitive hit.
        let owner_resp = handle_http_request(
            &state,
            &HttpRequest::new("GET", "/api/v1/state/search?q=zephyr")
                .with_header("Authorization", "Bearer owner-tok-secret"),
        );
        assert_eq!(owner_resp.status, 200);
        assert!(
            String::from_utf8_lossy(&owner_resp.body).contains("secretbodytoken"),
            "owner must see full sensitive hit"
        );

        // limit=0 keeps total_hits; missing q is an empty 200, not a 500.
        let zero_resp = handle_http_request(
            &state,
            &HttpRequest::new("GET", "/api/v1/state/search?q=zephyr&limit=0")
                .with_header("Authorization", "Bearer peer-tok-secret"),
        );
        assert_eq!(zero_resp.status, 200);
        let zero_json = zero_resp.json_value().unwrap();
        assert_eq!(zero_json["total_hits"], 2);
        assert_eq!(zero_json["hits"].as_array().unwrap().len(), 0);

        let blank_resp = handle_http_request(
            &state,
            &HttpRequest::new("GET", "/api/v1/state/search")
                .with_header("Authorization", "Bearer peer-tok-secret"),
        );
        assert_eq!(blank_resp.status, 200);
        assert_eq!(blank_resp.json_value().unwrap()["total_hits"], 0);

        // Bad scope/concern/limit are 400s.
        for target in [
            "/api/v1/state/search?q=zephyr&scope=bogus%3A1",
            "/api/v1/state/search?q=zephyr&concern=bogus",
            "/api/v1/state/search?q=zephyr&limit=abc",
            "/api/v1/state/search?q=zephyr&limit=-1",
        ] {
            let resp = handle_http_request(
                &state,
                &HttpRequest::new("GET", target)
                    .with_header("Authorization", "Bearer peer-tok-secret"),
            );
            assert_eq!(resp.status, 400, "{target}");
            assert!(resp.json_value().unwrap()["error"].is_string(), "{target}");
        }
    }

    #[test]
    fn hosted_internal_state_is_private_to_the_hub() {
        use fl_core::state::{
            HOSTED_NATIVE_CONTROL_SLUG_PREFIX, HOSTED_NATIVE_STATE_SLUG_PREFIX,
            HOSTED_VERSION_STATE_SLUG_PREFIXES, MergeMode, RuntimeEntry, SensitivityPatch,
            StateConcern, StatePayload, StateScope, UpsertStateArgs,
        };
        use fl_core::store::StateStore;

        let tmp = TempDir::new().unwrap();
        let state = test_hub_state(&tmp);
        let keys: Vec<_> = HOSTED_VERSION_STATE_SLUG_PREFIXES
            .into_iter()
            .chain([
                HOSTED_NATIVE_STATE_SLUG_PREFIX,
                HOSTED_NATIVE_CONTROL_SLUG_PREFIX,
            ])
            .map(|prefix| format!("{prefix}fixture"))
            .collect();
        let request = |method: &str, path: &str, token: &str| {
            HttpRequest::new(method, path).with_header("Authorization", format!("Bearer {token}"))
        };
        for key in &keys {
            for token in ["owner-tok-secret", "peer-tok-secret"] {
                let write = request("POST", "/api/v1/state", token).with_json_body(&json!({
                    "scope": "workspace",
                    "concern": "runtime",
                    "slug": key.to_ascii_uppercase(),
                    "value": "fixture",
                }));
                let response = handle_http_request(&state, &write);
                assert_eq!(response.status, 403, "{key} with {token}");
                assert_eq!(
                    response.json_value().unwrap()["error"],
                    "reserved internal hub slug prefix"
                );
            }
        }
        {
            let store = state.open_store().unwrap();
            for key in keys.iter().map(String::as_str).chain(["visible-runtime"]) {
                assert!(
                    store
                        .get_state_by_key(&StateScope::Workspace, StateConcern::Runtime, key)
                        .unwrap()
                        .is_none(),
                    "generic write persisted {key}"
                );
                store
                    .upsert_state(UpsertStateArgs {
                        scope: StateScope::Workspace,
                        slug: key.into(),
                        sensitivity: SensitivityPatch::Inherit,
                        payload: StatePayload::Runtime(RuntimeEntry {
                            value: json!("zephyr"),
                            merge_mode: MergeMode::LastWriter,
                        }),
                        at: stamp::now(),
                        by: "test".into(),
                    })
                    .unwrap();
            }
        }
        for token in ["owner-tok-secret", "peer-tok-secret"] {
            let list = handle_http_request(&state, &request("GET", "/api/v1/state", token));
            assert_eq!(list.status, 200);
            let list = list.json_value().unwrap();
            assert_eq!(list["entries"].as_array().unwrap().len(), 1);
            assert_eq!(list["entries"][0]["slug"], "visible-runtime");

            let search = handle_http_request(
                &state,
                &request("GET", "/api/v1/state/search?q=zephyr", token),
            );
            assert_eq!(search.status, 200);
            let search = search.json_value().unwrap();
            assert_eq!(search["total_hits"], 1);
            assert_eq!(search["hits"][0]["entry"]["slug"], "visible-runtime");
        }
    }

    #[test]
    fn hosted_session_state_is_visible_but_generic_runtime_writes_are_refused() {
        use fl_core::state::{
            MergeMode, RuntimeEntry, SensitivityPatch, StateConcern, StatePayload, StateScope,
            UpsertStateArgs,
        };
        use fl_core::store::StateStore;

        let tmp = TempDir::new().unwrap();
        let state = test_hub_state(&tmp);
        let slug = crate::lifecycle::hosted_session_slug("claude:fixture");
        let runtime = |value| {
            StatePayload::Runtime(RuntimeEntry {
                value,
                merge_mode: MergeMode::LastWriter,
            })
        };
        let original = state
            .open_store()
            .unwrap()
            .upsert_state(UpsertStateArgs {
                scope: StateScope::Workspace,
                slug: slug.clone(),
                sensitivity: SensitivityPatch::Inherit,
                payload: runtime(json!("hosted fixture")),
                at: stamp::now(),
                by: "test".into(),
            })
            .unwrap();

        for token in ["peer-tok-secret", "owner-tok-secret"] {
            let request = |method, path| {
                HttpRequest::new(method, path)
                    .with_header("Authorization", format!("Bearer {token}"))
            };
            let response = handle_http_request(
                &state,
                &request("POST", "/api/v1/state").with_json_body(&json!({
                    "key": slug.to_ascii_uppercase(),
                    "value": "replacement",
                })),
            );
            assert_eq!(response.status, 403, "{token}");
            let new_slug = crate::lifecycle::hosted_session_slug("claude:new-fixture");
            let response = handle_http_request(
                &state,
                &request("POST", "/api/v1/state").with_json_body(&json!({
                    "scope": "workspace",
                    "slug": new_slug,
                    "payload": runtime(json!("new fixture")),
                })),
            );
            assert_eq!(response.status, 403, "{token}");

            let list = handle_http_request(
                &state,
                &request("GET", "/api/v1/state?scope=workspace&concern=runtime"),
            );
            assert_eq!(list.status, 200);
            let entries = list.json_value().unwrap();
            assert!(
                entries["entries"]
                    .as_array()
                    .unwrap()
                    .contains(&json!(original))
            );
            let store = state.open_store().unwrap();
            assert!(
                store
                    .get_state_by_key(&StateScope::Workspace, StateConcern::Runtime, &new_slug)
                    .unwrap()
                    .is_none()
            );
        }
    }

    #[test]
    fn state_import_workspace_is_owner_only_with_exact_three_field_shape() {
        use fl_core::state::{StateConcern, StateScope};
        use fl_core::store::StateStore;

        let tmp = TempDir::new().unwrap();
        let state = test_hub_state(&tmp);
        let root = tmp.path();
        let slug = crate::lifecycle::hosted_session_slug("claude:fixture");
        let mem = root.join(".agents/memory").join(format!("{slug}.md"));
        fs::create_dir_all(mem.parent().unwrap()).unwrap();
        fs::write(
            &mem,
            "---\ndescription: Keep this rule\nmetadata:\n  type: feedback\n---\nBody text.\n",
        )
        .unwrap();
        let state_md = root.join("Notes/Demo.io/STATE.md");
        fs::create_dir_all(state_md.parent().unwrap()).unwrap();
        fs::write(
            &state_md,
            "# Demo State\n\n## Shipped\n\n- Did a thing\n\n## Next steps\n\n- Do the next thing\n",
        )
        .unwrap();

        // Peer is refused before anything is written.
        let peer_resp = handle_http_request(
            &state,
            &HttpRequest::new("POST", "/api/v1/state/import-workspace")
                .with_header("Authorization", ["Bearer ", "peer", "-tok-secret"].concat())
                .with_json_body(&json!({ "workspace_root": root.to_string_lossy() })),
        );
        assert_eq!(peer_resp.status, 403);

        // Owner import returns exactly the three documented fields.
        let owner_resp = handle_http_request(
            &state,
            &HttpRequest::new("POST", "/api/v1/state/import-workspace")
                .with_header(
                    "Authorization",
                    ["Bearer ", "owner", "-tok-secret"].concat(),
                )
                .with_json_body(
                    &json!({ "workspace_root": root.to_string_lossy(), "by": "tester" }),
                ),
        );
        assert_eq!(
            owner_resp.status,
            200,
            "{}",
            String::from_utf8_lossy(&owner_resp.body)
        );
        let body = owner_resp.json_value().unwrap();
        let obj = body.as_object().unwrap();
        assert_eq!(obj.len(), 3, "{body}");
        assert_eq!(obj["imported_memories"], 1);
        assert_eq!(obj["imported_handoffs"], 1);
        assert_eq!(obj["scopes"], json!(["project:demo-io", "workspace"]));
        assert!(!obj.contains_key("skipped"));
        {
            let store = state.open_store().unwrap();
            assert!(
                store
                    .get_state_by_key(&StateScope::Workspace, StateConcern::Memory, &slug)
                    .unwrap()
                    .is_some()
            );
            assert!(
                store
                    .get_state_by_key(&StateScope::Workspace, StateConcern::Runtime, &slug)
                    .unwrap()
                    .is_none()
            );
        }

        // Wrong-typed fields and non-object bodies are 400s (owner).
        for bad in [
            json!({ "workspace_root": 42 }),
            json!({ "by": true }),
            json!(["nope"]),
        ] {
            let resp = handle_http_request(
                &state,
                &HttpRequest::new("POST", "/api/v1/state/import-workspace")
                    .with_header(
                        "Authorization",
                        ["Bearer ", "owner", "-tok-secret"].concat(),
                    )
                    .with_json_body(&bad),
            );
            assert_eq!(resp.status, 400, "{bad}");
        }
    }

    #[test]
    fn state_checkpoint_route_reports_git_state_and_enforces_protections() {
        use fl_core::state::{
            HandoffEntry, SensitivityPatch, StatePayload, StateScope, UpsertStateArgs,
        };
        use fl_core::store::StateStore;

        fn hub_git(repo: &std::path::Path, args: &[&str]) {
            let out = std::process::Command::new("git")
                .arg("-C")
                .arg(repo)
                .args(args)
                .output()
                .unwrap();
            assert!(
                out.status.success(),
                "git {args:?}: {}",
                String::from_utf8_lossy(&out.stderr)
            );
        }

        let tmp = TempDir::new().unwrap();
        // Isolated repo subdir: hub store/ui files live outside it, so the
        // dirty count is exact and the derived scope is deterministic.
        let repo = tmp.path().join("hubproj");
        fs::create_dir_all(&repo).unwrap();
        let repo = repo.as_path();
        hub_git(repo, &["init", "-b", "main"]);
        hub_git(repo, &["config", "user.name", "Checkpoint Tester"]);
        hub_git(repo, &["config", "user.email", "tester@example.invalid"]);
        fs::write(repo.join("tracked.txt"), "initial\n").unwrap();
        hub_git(repo, &["add", "tracked.txt"]);
        hub_git(repo, &["commit", "-m", "hub checkpoint subject"]);
        fs::write(repo.join("tracked.txt"), "modified\n").unwrap();

        let mut state = test_hub_state(&tmp);
        state.config.repo_root = repo.to_path_buf();
        let owner = ["Bearer ", "owner", "-tok-secret"].concat();
        let peer = ["Bearer ", "peer", "-tok-secret"].concat();

        // Success: exactly the shared report shape.
        let resp = handle_http_request(
            &state,
            &HttpRequest::new("POST", "/api/v1/state/checkpoint")
                .with_header("Authorization", &owner)
                .with_json_body(&json!({ "scope": "workspace", "by": "tester" })),
        );
        assert_eq!(resp.status, 200, "{}", String::from_utf8_lossy(&resp.body));
        let body = resp.json_value().unwrap();
        let obj = body.as_object().unwrap();
        assert_eq!(obj.len(), 4, "{body}");
        assert_eq!(body["branch"], "main");
        assert_eq!(body["head_sha"].as_str().unwrap().len(), 40);
        assert_eq!(body["dirty_files"], 1, "{body}");
        assert_eq!(body["entry"]["slug"], "checkpoint-tester");
        assert_eq!(body["entry"]["scope"], "workspace");
        assert_eq!(body["entry"]["concern"], "handoff");

        // Empty body works and defaults `by` to the caller's actor name.
        let empty_resp = handle_http_request(
            &state,
            &HttpRequest::new("POST", "/api/v1/state/checkpoint")
                .with_header("Authorization", &owner),
        );
        assert_eq!(empty_resp.status, 200);
        let empty_body = empty_resp.json_value().unwrap();
        assert_eq!(empty_body["entry"]["by"], "lmcfarlin");
        // Default scope derives from the probed repo top-level name.
        assert_eq!(
            empty_body["entry"]["scope"], "project:hubproj",
            "{empty_body}"
        );
        assert_eq!(empty_body["dirty_files"], 1, "{empty_body}");

        // Wrong-typed fields and non-object bodies are 400s.
        for bad in [
            json!({ "slug": 42 }),
            json!({ "scope": "bogus:1" }),
            json!(["x"]),
        ] {
            let resp = handle_http_request(
                &state,
                &HttpRequest::new("POST", "/api/v1/state/checkpoint")
                    .with_header("Authorization", &owner)
                    .with_json_body(&bad),
            );
            assert_eq!(resp.status, 400, "{bad}");
        }

        // Reserved hub slugs are 403 for owner and peer alike.
        for slug in [
            "hub-pairing-forged",
            "hub-session-forged",
            "hub-node-forged",
        ] {
            for auth in [&owner, &peer] {
                let resp = handle_http_request(
                    &state,
                    &HttpRequest::new("POST", "/api/v1/state/checkpoint")
                        .with_header("Authorization", auth)
                        .with_json_body(&json!({ "slug": slug })),
                );
                assert_eq!(resp.status, 403, "{slug}");
            }
        }

        // A peer cannot overwrite an existing sensitive checkpoint.
        {
            let store = state.open_store().unwrap();
            store
                .upsert_state(UpsertStateArgs {
                    scope: StateScope::Workspace,
                    slug: "checkpoint-sensitive".into(),
                    sensitivity: SensitivityPatch::SetSensitive,
                    payload: StatePayload::Handoff(HandoffEntry {
                        summary: "secret checkpoint".into(),
                        shipped: Vec::new(),
                        in_flight: Vec::new(),
                        blockers: Vec::new(),
                        next_steps: Vec::new(),
                        notes: None,
                    }),
                    at: stamp::now(),
                    by: "owner".into(),
                })
                .unwrap();
        }
        let peer_resp = handle_http_request(
            &state,
            &HttpRequest::new("POST", "/api/v1/state/checkpoint")
                .with_header("Authorization", &peer)
                .with_header("X-Fl-Agent", "ferris")
                .with_json_body(&json!({ "scope": "workspace", "slug": "checkpoint-sensitive" })),
        );
        assert_eq!(peer_resp.status, 403);
        // The owner still can.
        let owner_resp = handle_http_request(
            &state,
            &HttpRequest::new("POST", "/api/v1/state/checkpoint")
                .with_header("Authorization", &owner)
                .with_json_body(&json!({ "scope": "workspace", "slug": "checkpoint-sensitive" })),
        );
        assert_eq!(owner_resp.status, 200);
    }

    #[test]
    fn state_checkpoint_route_non_repo_is_500() {
        let tmp = TempDir::new().unwrap();
        let state = test_hub_state(&tmp);
        let owner = ["Bearer ", "owner", "-tok-secret"].concat();
        // Invalid explicit scope/slug validate before the git probe: 400
        // (reserved slug 403) even though `repo_root` is not a repository.
        for (bad, expected) in [
            (json!({ "scope": "bogus:1" }), 400),
            (json!({ "slug": "1bad slug!" }), 400),
            (json!({ "slug": "hub-pairing-forged" }), 403),
            (json!({ "slug": "hub-session-forged" }), 403),
            (json!({ "slug": "hub-node-forged" }), 403),
            (json!({ "slug": " HOSTED-NATIVE-forged " }), 403),
        ] {
            let resp = handle_http_request(
                &state,
                &HttpRequest::new("POST", "/api/v1/state/checkpoint")
                    .with_header("Authorization", &owner)
                    .with_json_body(&bad),
            );
            assert_eq!(resp.status, expected, "{bad}");
        }
        let resp = handle_http_request(
            &state,
            &HttpRequest::new("POST", "/api/v1/state/checkpoint")
                .with_header("Authorization", &owner)
                .with_json_body(&json!({})),
        );
        assert_eq!(resp.status, 500);
        assert!(resp.json_value().unwrap()["error"].is_string());
    }

    #[test]
    fn static_ferrodeck_serving_spa_fallback_and_traversal_rejection() {
        let tmp = TempDir::new().unwrap();
        let state = test_hub_state(&tmp);

        // Exact static asset
        let js_resp = handle_http_request(&state, &HttpRequest::new("GET", "/app.js"));
        assert_eq!(js_resp.status, 200);
        assert!(js_resp.content_type.starts_with("application/javascript"));
        assert_eq!(js_resp.body, b"console.log('ferrodeck');");

        // SPA fallback to index.html
        let spa_resp = handle_http_request(&state, &HttpRequest::new("GET", "/workflows/runs"));
        assert_eq!(spa_resp.status, 200);
        assert!(spa_resp.content_type.starts_with("text/html"));
        assert!(String::from_utf8_lossy(&spa_resp.body).contains("FerroDeck SPA Root"));

        // Path traversal rejected with 400 Bad Request
        for bad_target in [
            "/../secret",
            "/..%2fsecret",
            "/%2e%2e/etc/passwd",
            "/a\\..\\b",
        ] {
            let bad_resp = handle_http_request(&state, &HttpRequest::new("GET", bad_target));
            assert_eq!(bad_resp.status, 400, "expected 400 for {bad_target}");
        }
    }

    #[test]
    fn rest_agents_wire_arch_and_sessions_endpoints_round_trip() {
        use fl_core::agent::{AgentRole, RegisterAgentArgs};
        use fl_core::store::AgentRegistry;

        let tmp = TempDir::new().unwrap();
        let state = test_hub_state(&tmp);

        // Register two agents in the store and verify GET /api/v1/agents
        {
            let store = state.open_store().unwrap();
            for (name, role) in [
                ("Ferris", AgentRole::Lead),
                ("Felicia", AgentRole::Assistant),
            ] {
                store
                    .register_agent(RegisterAgentArgs {
                        display_name: name.into(),
                        email: None,
                        project: "ferroloop".into(),
                        role,
                        extra_areas: vec![],
                        create_area: true,
                        replace: true,
                        at: stamp::now(),
                        by: "owner".into(),
                    })
                    .unwrap();
            }
        }

        let agents_resp = handle_http_request(
            &state,
            &HttpRequest::new("GET", "/api/v1/agents")
                .with_header("Authorization", "Bearer owner-tok-secret"),
        );
        assert_eq!(agents_resp.status, 200);
        assert_eq!(
            agents_resp.json_value().unwrap()["agents"]
                .as_array()
                .unwrap()
                .len(),
            2
        );

        // Send a wire message from Ferris to Felicia and verify /api/v1/wire/messages + /api/v1/wire/ack
        let send_req = HttpRequest::new("POST", "/api/v1/wire/send")
            .with_header("Authorization", "Bearer peer-tok-secret")
            .with_header("X-Fl-Agent", "ferris")
            .with_json_body(&json!({
                "from": "ferris",
                "to": ["felicia"],
                "subject": "Task 2 ready",
                "body": "Please review crates/hub"
            }));
        let send_resp = handle_http_request(&state, &send_req);
        assert_eq!(send_resp.status, 200);
        let msg_id = send_resp.json_value().unwrap()["message"]["id"]
            .as_str()
            .unwrap()
            .to_string();

        let mut inbox_req = HttpRequest::new("GET", "/api/v1/wire/messages")
            .with_header("Authorization", "Bearer peer-tok-secret");
        inbox_req.query.insert("to".into(), "felicia".into());
        inbox_req.query.insert("unread".into(), "true".into());
        let inbox_resp = handle_http_request(&state, &inbox_req);
        assert_eq!(inbox_resp.status, 200);
        assert_eq!(
            inbox_resp.json_value().unwrap()["messages"]
                .as_array()
                .unwrap()
                .len(),
            1
        );

        let ack_req = HttpRequest::new("POST", "/api/v1/wire/ack")
            .with_header("Authorization", "Bearer peer-tok-secret")
            .with_header("X-Fl-Agent", "felicia")
            .with_json_body(&json!({ "id": msg_id, "recipient": "felicia" }));
        assert_eq!(handle_http_request(&state, &ack_req).status, 200);

        // Write `.fl/architecture.toml` and verify GET /api/v1/architecture
        let fl_dir = tmp.path().join(".fl");
        fs::create_dir_all(&fl_dir).unwrap();
        fs::write(
            fl_dir.join("architecture.toml"),
            "system_id = \"ferroloop\"\ntitle = \"FerroLoop\"\n\n[[components]]\nid = \"fl_core\"\ntitle = \"fl-core\"\nkind = \"crate\"\npackage = \"fl-core\"\npaths = [\"crates/core/**\"]\n",
        )
        .unwrap();

        let arch_resp = handle_http_request(
            &state,
            &HttpRequest::new("GET", "/api/v1/architecture")
                .with_header("Authorization", "Bearer owner-tok-secret"),
        );
        assert_eq!(arch_resp.status, 200);
        assert!(
            arch_resp.json_value().unwrap()["likec4_dsl"]
                .as_str()
                .unwrap()
                .contains("specification")
        );

        // GET /api/v1/architecture?path=... rejects path traversal and absolute paths with 400 Bad Request
        for bad_arch_path in [
            "../Cargo.toml",
            "/etc/passwd",
            "./.fl/architecture.toml",
            "a\\..\\b",
        ] {
            let mut bad_arch_req = HttpRequest::new("GET", "/api/v1/architecture")
                .with_header("Authorization", "Bearer owner-tok-secret");
            bad_arch_req
                .query
                .insert("path".into(), bad_arch_path.into());
            let bad_arch_resp = handle_http_request(&state, &bad_arch_req);
            assert_eq!(
                bad_arch_resp.status, 400,
                "expected 400 for architecture path {bad_arch_path}"
            );
        }
    }

    fn send_http_over_tcp(addr: std::net::SocketAddr, req: &HttpRequest) -> HttpResponse {
        use std::io::{Read, Write};
        use std::net::TcpStream;

        let mut tcp = TcpStream::connect_timeout(&addr, Duration::from_secs(3)).unwrap();
        tcp.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        tcp.set_write_timeout(Some(Duration::from_secs(3))).unwrap();

        let mut raw = format!(
            "{} {} HTTP/1.1\r\nHost: {}\r\nContent-Length: {}\r\nConnection: close\r\n",
            req.method,
            req.raw_target,
            addr,
            req.body.len()
        );
        for (k, v) in &req.headers {
            raw.push_str(&format!("{k}: {v}\r\n"));
        }
        raw.push_str("\r\n");

        tcp.write_all(raw.as_bytes()).unwrap();
        if !req.body.is_empty() {
            tcp.write_all(&req.body).unwrap();
        }
        tcp.flush().unwrap();

        let mut resp_bytes = Vec::new();
        tcp.read_to_end(&mut resp_bytes).unwrap();
        let header_end = resp_bytes
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .expect("HTTP response header terminator");
        let head_str = String::from_utf8_lossy(&resp_bytes[..header_end]);
        let mut lines = head_str.lines();
        let status_line = lines.next().unwrap();
        let status: u16 = status_line
            .split_whitespace()
            .nth(1)
            .unwrap()
            .parse()
            .unwrap();
        let mut headers = Vec::new();
        let mut content_type = String::new();
        for line in lines {
            if let Some((k, v)) = line.split_once(':') {
                let k_trim = k.trim().to_string();
                let v_trim = v.trim().to_string();
                if k_trim.eq_ignore_ascii_case("content-type") {
                    content_type = v_trim.clone();
                }
                headers.push((k_trim, v_trim));
            }
        }
        let body = resp_bytes[header_end + 4..].to_vec();
        HttpResponse {
            status,
            status_text: "OK",
            content_type,
            headers,
            body,
        }
    }

    #[test]
    fn pairing_cookie_tailscale_and_peer_authority_boundaries() {
        rest_auth_pairing_session_and_authority_tiers_enforced();

        let tmp = TempDir::new().unwrap();
        let state = test_hub_state(&tmp);

        // Trusted Tailscale-User-Login grants Owner authority when trust_tailscale_headers == true:
        let ts_req = HttpRequest::new("GET", "/api/v1/auth/session")
            .with_header("Tailscale-User-Login", "lmcfarlin@tailnet.ts.net");
        let ts_resp = handle_http_request(&state, &ts_req);
        assert_eq!(ts_resp.status, 200);
        let ts_json = ts_resp.json_value().unwrap();
        assert_eq!(ts_json["authority"]["tier"], "owner");
        assert_eq!(ts_json["authority"]["login"], "lmcfarlin@tailnet.ts.net");

        // When trust_tailscale_headers == false, Tailscale-User-Login alone is rejected with 401:
        let mut untrusted_cfg = state.config.clone();
        untrusted_cfg.trust_tailscale_headers = false;
        let untrusted_state = HubState::new(untrusted_cfg);
        assert_eq!(handle_http_request(&untrusted_state, &ts_req).status, 401);
    }

    #[test]
    fn static_ferrodeck_serving_spa_fallback_and_traversal_refusal() {
        static_ferrodeck_serving_spa_fallback_and_traversal_rejection();

        let tmp = TempDir::new().unwrap();
        let state = test_hub_state(&tmp);

        let rooms_resp = handle_http_request(&state, &HttpRequest::new("GET", "/rooms/main"));
        assert_eq!(rooms_resp.status, 200);
        assert!(String::from_utf8_lossy(&rooms_resp.body).contains("FerroDeck SPA Root"));

        let trav_resp = handle_http_request(&state, &HttpRequest::new("GET", "/..%2fsecret"));
        assert_eq!(trav_resp.status, 400);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn websocket_broadcast_and_owner_only_terminal_session() {
        let tmp = TempDir::new().unwrap();
        let state = test_hub_state(&tmp);
        let server = HubServer::bind(state.config.clone()).await.unwrap();
        let addr = server.local_addr();
        let shutdown = server.shutdown_handle();
        let server_task = tokio::spawn(server.serve());

        let timeout = Duration::from_secs(3);

        // 1. Unauthenticated WebSocket connection on /ws/v1 is rejected with 401 Unauthorized.
        let unauth_err = HubWsClient::connect(&format!("ws://{addr}/ws/v1"), &[], timeout)
            .err()
            .expect("unauthenticated ws upgrade should fail");
        assert!(
            unauth_err.to_string().contains("401"),
            "expected 401 on unauthenticated ws upgrade, got: {unauth_err}"
        );

        // 2. Exchange a pairing code over TCP HTTP and connect Owner WebSocket using `Cookie: fl_hub_session=...`.
        let pair_info = {
            let store = state.open_store().unwrap();
            mint_pairing_code_in_store(&store, &format!("http://{addr}"), 600).unwrap()
        };
        let pair_http = HttpRequest::new("POST", "/api/v1/auth/pair")
            .with_json_body(&json!({ "code": pair_info.code }));
        let pair_resp = send_http_over_tcp(addr, &pair_http);
        assert_eq!(pair_resp.status, 200);
        let cookie_hdr = pair_resp
            .headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("set-cookie"))
            .unwrap()
            .1
            .split(';')
            .next()
            .unwrap()
            .to_string();

        let mut owner_ws = HubWsClient::connect(
            &format!("ws://{addr}/ws/v1"),
            &[("Cookie", &cookie_hdr)],
            timeout,
        )
        .unwrap();
        let owner_connected = owner_ws.recv_frame().unwrap();
        assert_eq!(owner_connected.channel, "system");
        assert_eq!(owner_connected.event, "connected");
        assert_eq!(owner_connected.data["authority"]["tier"], "owner");

        // 3. Connect Peer WebSocket on `/api/v1/stream` using Peer token.
        let mut peer_ws = HubWsClient::connect(
            &format!("ws://{addr}/api/v1/stream?agent=ferris"),
            &[("Authorization", "Bearer peer-tok-secret")],
            timeout,
        )
        .unwrap();
        let peer_connected = peer_ws.recv_frame().unwrap();
        assert_eq!(peer_connected.channel, "system");
        assert_eq!(peer_connected.event, "connected");
        assert_eq!(peer_connected.data["authority"]["tier"], "peer");
        assert_eq!(peer_connected.data["authority"]["agent"], "ferris");

        // 4. Verify `system:ping` -> `system:pong`.
        owner_ws
            .send_frame(&HubWsFrame {
                channel: "system".into(),
                event: "ping".into(),
                data: json!({ "seq": 42 }),
            })
            .unwrap();
        let pong = owner_ws.recv_frame().unwrap();
        assert_eq!(pong.channel, "system");
        assert_eq!(pong.event, "pong");
        assert_eq!(pong.data["seq"], 42);

        // 5. Verify `POST /api/v1/wire/send` over TCP broadcasts `wire:message_sent` to both WebSocket clients.
        let wire_req = HttpRequest::new("POST", "/api/v1/wire/send")
            .with_header("Authorization", "Bearer peer-tok-secret")
            .with_header("X-Fl-Agent", "ferris")
            .with_json_body(&json!({
                "from": "ferris",
                "to": ["felicia"],
                "subject": "WS broadcast check",
                "body": "Hello over /ws/v1"
            }));
        let wire_resp = send_http_over_tcp(addr, &wire_req);
        assert_eq!(wire_resp.status, 200);

        let owner_bcast = owner_ws.recv_frame().unwrap();
        assert_eq!(owner_bcast.channel, "wire");
        assert_eq!(owner_bcast.event, "message_sent");
        assert_eq!(owner_bcast.data["message"]["subject"], "WS broadcast check");

        let peer_bcast = peer_ws.recv_frame().unwrap();
        assert_eq!(peer_bcast.channel, "wire");
        assert_eq!(peer_bcast.event, "message_sent");

        // 6. Verify `Peer` receives 403 error frame on `terminal:open`.
        peer_ws
            .send_frame(&HubWsFrame {
                channel: "terminal".into(),
                event: "open".into(),
                data: json!({ "session_id": "peer-term" }),
            })
            .unwrap();
        let peer_term_err = peer_ws.recv_frame().unwrap();
        assert_eq!(peer_term_err.channel, "terminal");
        assert_eq!(peer_term_err.event, "error");
        assert_eq!(peer_term_err.data["status"], 403);
        assert!(
            peer_term_err.data["message"]
                .as_str()
                .unwrap()
                .contains("owner authority required")
        );

        // 7. Verify `Owner` can open a terminal, resize it, send `echo hello_ferrodeck\n`,
        // receive `hello_ferrodeck` in `terminal:output`, and close it.
        owner_ws
            .send_frame(&HubWsFrame {
                channel: "terminal".into(),
                event: "open".into(),
                data: json!({
                    "session_id": "term-1",
                    "cols": 80,
                    "rows": 24,
                }),
            })
            .unwrap();
        let opened = owner_ws.recv_frame().unwrap();
        assert_eq!(opened.channel, "terminal");
        assert_eq!(opened.event, "opened");
        assert_eq!(opened.data["session_id"], "term-1");
        assert!(opened.data["pid"].as_u64().unwrap() > 0);

        owner_ws
            .send_frame(&HubWsFrame {
                channel: "terminal".into(),
                event: "resize".into(),
                data: json!({
                    "session_id": "term-1",
                    "cols": 132,
                    "rows": 42,
                }),
            })
            .unwrap();
        let resized = owner_ws.recv_frame().unwrap();
        assert_eq!(resized.channel, "terminal");
        assert_eq!(resized.event, "resized");
        assert_eq!(resized.data["cols"], 132);
        assert_eq!(resized.data["rows"], 42);

        owner_ws
            .send_frame(&HubWsFrame {
                channel: "terminal".into(),
                event: "input".into(),
                data: json!({
                    "session_id": "term-1",
                    "data": "echo hello_ferrodeck\n",
                }),
            })
            .unwrap();

        let mut collected_output = String::new();
        for _ in 0..16 {
            let frame = owner_ws.recv_frame().unwrap();
            assert_eq!(frame.channel, "terminal");
            if frame.event == "output" {
                collected_output.push_str(frame.data["data"].as_str().unwrap_or_default());
                if collected_output.contains("hello_ferrodeck") {
                    break;
                }
            }
        }
        assert!(
            collected_output.contains("hello_ferrodeck"),
            "expected terminal output to contain hello_ferrodeck, got: {collected_output:?}"
        );

        owner_ws
            .send_frame(&HubWsFrame {
                channel: "terminal".into(),
                event: "close".into(),
                data: json!({ "session_id": "term-1" }),
            })
            .unwrap();
        let mut saw_exited = false;
        for _ in 0..8 {
            let frame = owner_ws.recv_frame().unwrap();
            if frame.channel == "terminal" && frame.event == "exited" {
                assert_eq!(frame.data["session_id"], "term-1");
                saw_exited = true;
                break;
            }
        }
        assert!(saw_exited, "expected terminal:exited after terminal:close");

        // 8. Verify that disconnecting a WebSocket with an active terminal kills the spawned child process.
        owner_ws
            .send_frame(&HubWsFrame {
                channel: "terminal".into(),
                event: "open".into(),
                data: json!({
                    "session_id": "term-disconnect",
                    "command": ["sleep", "60"],
                }),
            })
            .unwrap();
        let sleep_opened = owner_ws.recv_frame().unwrap();
        assert_eq!(sleep_opened.channel, "terminal");
        assert_eq!(sleep_opened.event, "opened");
        let sleep_pid = sleep_opened.data["pid"].as_u64().unwrap();
        let _ = owner_ws.close();
        drop(owner_ws);

        // Wait briefly for server disconnect cleanup to reap the sleep process.
        let mut reaped = false;
        for _ in 0..40 {
            let status_path = format!("/proc/{sleep_pid}/status");
            match fs::read_to_string(&status_path) {
                Err(_) => {
                    reaped = true;
                    break;
                }
                Ok(content) if content.contains("State:\tZ") => {
                    reaped = true;
                    break;
                }
                Ok(_) => tokio::time::sleep(Duration::from_millis(10)).await,
            }
        }
        assert!(
            reaped,
            "expected terminal child process {sleep_pid} to be killed on WebSocket disconnect"
        );

        let _ = peer_ws.close();
        let _ = shutdown.send(true);
        let _ = server_task.await;

        // 9. Verify `enable_terminal == false` rejects terminal frames even for Owner with 403.
        let mut no_term_cfg = state.config.clone();
        no_term_cfg.enable_terminal = false;
        let no_term_srv = HubServer::bind(no_term_cfg).await.unwrap();
        let no_term_addr = no_term_srv.local_addr();
        let no_term_shutdown = no_term_srv.shutdown_handle();
        let no_term_task = tokio::spawn(no_term_srv.serve());

        let mut owner_no_term_ws = HubWsClient::connect(
            &format!("ws://{no_term_addr}/ws/v1"),
            &[("Authorization", "Bearer owner-tok-secret")],
            timeout,
        )
        .unwrap();
        let _ = owner_no_term_ws.recv_frame().unwrap(); // system:connected
        owner_no_term_ws
            .send_frame(&HubWsFrame {
                channel: "terminal".into(),
                event: "open".into(),
                data: json!({ "session_id": "disabled-term" }),
            })
            .unwrap();
        let disabled_err = owner_no_term_ws.recv_frame().unwrap();
        assert_eq!(disabled_err.channel, "terminal");
        assert_eq!(disabled_err.event, "error");
        assert_eq!(disabled_err.data["status"], 403);
        let _ = owner_no_term_ws.close();
        let _ = no_term_shutdown.send(true);
        let _ = no_term_task.await;
    }

    #[test]
    fn session_prompt_saves_base64_attachments_and_serves_them_over_http() {
        use base64::Engine;

        let tmp = TempDir::new().unwrap();
        let state = test_hub_state(&tmp);

        let png_bytes: &[u8] = &[0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a, 1, 2, 3, 4];
        let b64 = format!(
            "data:image/png;base64,{}",
            base64::engine::general_purpose::STANDARD.encode(png_bytes)
        );

        let prompt_req = HttpRequest::new("POST", "/api/v1/sessions/ferris/prompt")
            .with_header("Authorization", "Bearer owner-tok-secret")
            .with_json_body(&json!({
                "prompt": "Check this screenshot",
                "attachments": [
                    {
                        "name": "ipad screenshot.png",
                        "media_type": "image/png",
                        "data_base64": b64
                    }
                ]
            }));
        let prompt_resp = handle_http_request(&state, &prompt_req);
        assert_eq!(prompt_resp.status, 200);
        let body_json = prompt_resp.json_value().unwrap();

        let attachments = body_json["attachments"].as_array().unwrap();
        assert_eq!(attachments.len(), 1);
        let att_url = attachments[0]["url"].as_str().unwrap();
        assert!(att_url.starts_with("/api/v1/attachments/"));
        assert!(att_url.ends_with("-ipad_screenshot.png"));

        let effective_body = body_json["effective_body"].as_str().unwrap();
        assert!(effective_body.contains("Check this screenshot"));
        assert!(effective_body.contains(&format!("({att_url})]")));
        assert_eq!(body_json["status"], "sent");
        assert_eq!(body_json["queued"], false);

        // Verify that operator prompts do NOT create FerroWire messages in GET /api/v1/wire/messages
        let wire_resp = handle_http_request(
            &state,
            &HttpRequest::new("GET", "/api/v1/wire/messages")
                .with_header("Authorization", "Bearer owner-tok-secret"),
        );
        assert_eq!(wire_resp.status, 200);
        assert!(
            wire_resp.json_value().unwrap()["messages"]
                .as_array()
                .unwrap()
                .is_empty(),
            "operator prompt should not pollute FerroWire mail inbox"
        );

        let get_att_req = HttpRequest::new("GET", att_url)
            .with_header("Authorization", "Bearer owner-tok-secret");
        let get_att_resp = handle_http_request(&state, &get_att_req);
        assert_eq!(get_att_resp.status, 200);
        assert_eq!(get_att_resp.content_type, "image/png");
        assert_eq!(get_att_resp.body, png_bytes);
    }

    #[test]
    fn an_unreliable_post_dispatch_read_does_not_release_on_old_idle_turns() {
        let tmp = TempDir::new().unwrap();
        let state = test_hub_state(&tmp);
        let old = discovery::parse_jsonl_transcript(
            "{\"type\":\"assistant\",\"message\":{\"role\":\"assistant\",\"content\":\"old\"}}\n",
        );
        let new = discovery::parse_jsonl_transcript(concat!(
            "{\"type\":\"assistant\",\"message\":{\"role\":\"assistant\",\"content\":\"old\"}}\n",
            "{\"type\":\"user\",\"message\":{\"role\":\"user\",\"content\":\"new prompt\"}}\n",
            "{\"type\":\"assistant\",\"message\":{\"role\":\"assistant\",\"content\":\"new reply\"}}\n",
        ));
        state.mark_session_in_flight_from_observation("test", None);
        assert!(state.session_in_flight_unconfirmed("test"));
        // Unreliable observations cannot time out a fence before any reliable baseline.
        state
            .prompt_queues
            .lock()
            .unwrap()
            .in_flight
            .get_mut("test")
            .unwrap()
            .dispatched_at_ms = 0;
        assert!(state.is_session_busy_from_observation("test", None));
        assert!(state.is_session_busy_from_turns("test", &[]));
        assert!(state.is_session_busy_from_turns("test", &old));
        state
            .prompt_queues
            .lock()
            .unwrap()
            .in_flight
            .get_mut("test")
            .unwrap()
            .dispatched_at_ms = 0;
        assert!(state.is_session_busy_from_turns("test", &old));
        assert!(!state.is_session_busy_from_turns("test", &new));
        assert!(!state.session_in_flight_unconfirmed("test"));
    }

    #[test]
    fn a_genuinely_missing_transcript_allows_first_reply_to_finish() {
        let tmp = TempDir::new().unwrap();
        let state = test_hub_state(&tmp);
        state.mark_session_in_flight_from_observation("test", Some(&[]));
        let reply = discovery::parse_jsonl_transcript(
            "{\"type\":\"assistant\",\"message\":{\"role\":\"assistant\",\"content\":\"reply\"}}\n",
        );
        assert!(!state.is_session_busy_from_turns("test", &reply));
    }

    #[test]
    fn ordinary_prompt_wait_reason_requires_stable_transcript_evidence() {
        for mutation in [None, Some("append"), Some("remove")] {
            let tmp = TempDir::new().unwrap();
            let state = test_hub_state(&tmp);
            let logs_dir = tmp
                .path()
                .join(".gemini/antigravity-cli/brain/conv-ferris-1/.system_generated/logs");
            fs::create_dir_all(&logs_dir).unwrap();
            let transcript = logs_dir.join("transcript.jsonl");
            let turn = json!({
                "step_index": 0,
                "type": "USER_INPUT",
                "content": "You will take the name of Ferris. Run cargo test.",
                "created_at": "2026-10-27T16:00:00Z"
            });
            fs::write(&transcript, format!("{turn}\n")).unwrap();
            if let Some(mutation) = mutation {
                discovery::after_next_transcript_read(move || {
                    if mutation == "remove" {
                        fs::remove_file(transcript).unwrap();
                    } else {
                        fs::write(transcript, format!("{turn}\n{turn}\n")).unwrap();
                    }
                });
            }

            let body = post_prompt(
                &state,
                "ferris",
                OWNER,
                None,
                &json!({"prompt": "Ordinary queued prompt"}),
            );
            assert_eq!(body["queued"], true, "{mutation:?}: {body}");
            assert_eq!(body["is_busy"], true, "{mutation:?}: {body}");
            let reason = body["queued_prompt"].get("admission_wait_reason");
            if mutation.is_some() {
                assert!(reason.is_none(), "{mutation:?}: {body}");
            } else {
                assert_eq!(reason, Some(&json!("awaiting_confirmed_idle")), "{body}");
            }
        }
    }

    #[test]
    fn operator_prompt_wait_reason_distinguishes_activity_from_acceptance_and_uncertainty() {
        use crate::prompt_completion::{Completion, Submission, test_turn};

        #[derive(Clone, Copy, Debug)]
        enum PreviousSend {
            Tracked,
            LegacyAccepted,
            Unconfirmed,
        }

        let thread = "73000000-0000-4000-8000-000000000015";
        let alias = format!("codex-{thread}");
        for (previous, native_active) in [
            (PreviousSend::Tracked, false),
            (PreviousSend::LegacyAccepted, false),
            (PreviousSend::Tracked, true),
            (PreviousSend::Unconfirmed, true),
        ] {
            let tmp = TempDir::new().unwrap();
            let state = test_hub_state(&tmp);
            install_route(
                tmp.path(),
                "seat",
                fl_wire::identity::VendorRoute::Codex {
                    thread_id: thread.into(),
                    cwd: Some(tmp.path().into()),
                },
            );
            let sessions = tmp.path().join(".codex/sessions/2026/12/07");
            fs::create_dir_all(&sessions).unwrap();
            let rollout = sessions.join(format!("rollout-2026-12-07T01-00-00-{thread}.jsonl"));
            let path = rollout.to_str().unwrap();
            let header = json!({"type":"session_meta","payload":{"id":thread,"cwd":tmp.path()}});
            let mut rows = test_turn(&stamp::now().to_string(), "other-turn", "earlier work");
            let display_rows = if native_active {
                rows[2]["payload"]["phase"] = json!("commentary");
                &rows[..3]
            } else {
                &rows[..]
            };
            let contents = std::iter::once(&header)
                .chain(display_rows)
                .map(|row| format!("{row}\n"))
                .collect::<String>();
            fs::write(&rollout, &contents).unwrap();
            let turns = discovery::parse_jsonl_transcript(&contents);
            assert!(!turns.is_empty());
            assert!(!is_transcript_busy(&turns));
            assert_eq!(
                crate::prompt_completion::queue_busy(path, thread),
                Some(native_active)
            );

            match previous {
                PreviousSend::Tracked => {
                    let submission = Submission::capture(Some(path), thread);
                    let completion =
                        Completion::queued(Some(submission), "prior accepted prompt", None);
                    assert!(completion.has_pre_submit_cursor());
                    state.mark_codex_prompt_in_flight(thread, completion);
                }
                PreviousSend::LegacyAccepted => {
                    state.mark_codex_accepted_without_submission(&alias)
                }
                PreviousSend::Unconfirmed => {
                    state.mark_codex_dispatch_unconfirmed(thread, crate::UnconfirmedOrigin::Direct)
                }
            }
            let body = post_prompt(&state, thread, OWNER, None, &json!({"prompt":"next"}));
            assert_eq!(body["queued"], true, "{body}");
            assert_eq!(body["is_busy"], true, "{body}");
            let unconfirmed = matches!(previous, PreviousSend::Unconfirmed);
            assert_eq!(body["in_flight_unconfirmed"], unconfirmed, "{body}");
            assert_eq!(body["prompt_id"], body["queued_prompt"]["id"], "{body}");
            let reason = body["queued_prompt"].get("admission_wait_reason");
            if native_active && !unconfirmed {
                assert_eq!(reason, Some(&json!("awaiting_confirmed_idle")), "{body}");
            } else {
                assert!(reason.is_none(), "{previous:?}: {body}");
            }
        }
    }

    #[test]
    fn operator_prompt_queue_send_now_cancel_and_auto_drain_lifecycle() {
        let _queued_delivery = crate::api::stub_queued_delivery_success();
        let tmp = TempDir::new().unwrap();
        let state = test_hub_state(&tmp);

        // Create a mock Antigravity session transcript for `ferris` (`conv-ferris-1`)
        let conv_id = "conv-ferris-1";
        let logs_dir = tmp
            .path()
            .join(".gemini")
            .join("antigravity-cli")
            .join("brain")
            .join(conv_id)
            .join(".system_generated")
            .join("logs");
        fs::create_dir_all(&logs_dir).unwrap();
        let transcript_path = logs_dir.join("transcript.jsonl");

        // Start with a busy transcript (ends with a USER_INPUT turn)
        let turn0 = json!({
            "step_index": 0,
            "type": "USER_INPUT",
            "content": "You will take the name of Ferris. Run cargo test.",
            "created_at": "2026-10-27T16:00:00Z"
        })
        .to_string();
        fs::write(&transcript_path, format!("{turn0}\n")).unwrap();

        // 1. Sending a prompt with send_now=false when session is busy queues it
        let mut frames = state.subscribe();
        let q1_resp = handle_http_request(
            &state,
            &HttpRequest::new("POST", "/api/v1/sessions/ferris/prompt")
                .with_header("Authorization", "Bearer owner-tok-secret")
                .with_json_body(&json!({
                    "prompt": "First queued prompt",
                    "send_now": false
                })),
        );
        assert_eq!(q1_resp.status, 200);
        let q1_json = q1_resp.json_value().unwrap();
        assert_eq!(q1_json["status"], "queued");
        assert_eq!(q1_json["queued"], true);
        assert_eq!(q1_json["is_busy"], true);
        let qp1_id = q1_json["queued_prompt"]["id"].as_str().unwrap().to_string();
        assert_eq!(q1_json["prompt_id"], qp1_id);
        assert_eq!(
            q1_json["queued_prompt"]["admission_wait_reason"],
            "awaiting_confirmed_idle"
        );
        assert_eq!(q1_json["queue"].as_array().unwrap().len(), 1);
        let frame = frames.try_recv().unwrap();
        assert_eq!(frame.event, "queue_updated");
        assert_eq!(frame.data["queue"][0]["id"], qp1_id);
        assert_eq!(
            frame.data["queue"][0]["created_at"],
            q1_json["queued_prompt"]["created_at"]
        );

        // 2. Enqueue two more prompts (qp2 and qp3)
        let q2_resp = handle_http_request(
            &state,
            &HttpRequest::new("POST", "/api/v1/sessions/ferris/prompt")
                .with_header("Authorization", "Bearer owner-tok-secret")
                .with_json_body(&json!({
                    "prompt": "Second queued prompt"
                })),
        );
        let q2_json = q2_resp.json_value().unwrap();
        let qp2_id = q2_json["queued_prompt"]["id"].as_str().unwrap().to_string();
        assert_eq!(q2_json["prompt_id"], qp2_id);
        assert!(
            q2_json["queued_prompt"]
                .get("admission_wait_reason")
                .is_none()
        );

        let q3_resp = handle_http_request(
            &state,
            &HttpRequest::new("POST", "/api/v1/sessions/ferris/prompt")
                .with_header("Authorization", "Bearer owner-tok-secret")
                .with_json_body(&json!({
                    "prompt": "Third queued prompt"
                })),
        );
        let q3_json = q3_resp.json_value().unwrap();
        let qp3_id = q3_json["queued_prompt"]["id"].as_str().unwrap().to_string();

        // Verify GET /api/v1/sessions/ferris/queue returns all 3 items
        let get_q_resp = handle_http_request(
            &state,
            &HttpRequest::new("GET", "/api/v1/sessions/ferris/queue")
                .with_header("Authorization", "Bearer owner-tok-secret"),
        );
        assert_eq!(get_q_resp.status, 200);
        assert_eq!(
            get_q_resp.json_value().unwrap()["queue"]
                .as_array()
                .unwrap()
                .len(),
            3
        );

        // 3. Cancel qp2 via DELETE /api/v1/sessions/ferris/queue/:prompt_id
        let del_resp = handle_http_request(
            &state,
            &HttpRequest::new("DELETE", format!("/api/v1/sessions/ferris/queue/{qp2_id}"))
                .with_header("Authorization", "Bearer owner-tok-secret"),
        );
        assert_eq!(del_resp.status, 200);
        let del_json = del_resp.json_value().unwrap();
        assert_eq!(del_json["status"], "cancelled");
        assert_eq!(del_json["queue"].as_array().unwrap().len(), 2);

        // 3b. Edit qp3 in-place via PATCH /api/v1/sessions/ferris/queue/:prompt_id
        let patch_resp = handle_http_request(
            &state,
            &HttpRequest::new("PATCH", format!("/api/v1/sessions/ferris/queue/{qp3_id}"))
                .with_header("Authorization", "Bearer owner-tok-secret")
                .with_json_body(&json!({
                    "prompt": "Third queued prompt (edited)"
                })),
        );
        assert_eq!(patch_resp.status, 200);
        let patch_json = patch_resp.json_value().unwrap();
        assert_eq!(patch_json["status"], "updated");
        assert_eq!(
            patch_json["queued_prompt"]["prompt"],
            "Third queued prompt (edited)"
        );
        assert_eq!(patch_json["queue"].as_array().unwrap().len(), 2);
        assert_eq!(patch_json["queued_prompt"]["id"], qp3_id);
        assert_eq!(
            patch_json["queued_prompt"]["created_at"],
            q3_json["queued_prompt"]["created_at"]
        );

        // 4. Send qp1 now via POST /api/v1/sessions/ferris/queue/:prompt_id/send-now
        let send_now_resp = handle_http_request(
            &state,
            &HttpRequest::new(
                "POST",
                format!("/api/v1/sessions/ferris/queue/{qp1_id}/send-now"),
            )
            .with_header("Authorization", "Bearer owner-tok-secret"),
        );
        assert_eq!(send_now_resp.status, 200);
        let sn_json = send_now_resp.json_value().unwrap();
        assert_eq!(sn_json["status"], "sent");
        assert_eq!(sn_json["prompt_id"], qp1_id);
        assert_eq!(sn_json["queued_at"], q1_json["queued_prompt"]["created_at"]);
        assert_eq!(sn_json["queue"].as_array().unwrap().len(), 1);
        assert_eq!(sn_json["queue"][0]["id"], qp3_id);

        // 5. Direct POST with send_now=true bypasses the queue even while busy
        let bypass_resp = handle_http_request(
            &state,
            &HttpRequest::new("POST", "/api/v1/sessions/ferris/prompt")
                .with_header("Authorization", "Bearer owner-tok-secret")
                .with_json_body(&json!({
                    "prompt": "Urgent immediate override",
                    "send_now": true
                })),
        );
        assert_eq!(bypass_resp.status, 200);
        let bypass_json = bypass_resp.json_value().unwrap();
        assert_eq!(bypass_json["status"], "sent");
        assert_eq!(bypass_json["queued"], false);
        assert_eq!(bypass_json["queue"].as_array().unwrap().len(), 1);

        // 6. Update transcript on disk to end with an assistant turn (no tool calls)
        // and verify GET /api/v1/sessions/ferris/transcript auto-drains qp3!
        let mut drain_frames = state.subscribe();
        let turn1 = json!({
            "step_index": 1,
            "type": "PLANNER_RESPONSE",
            "content": "Completed initial task.",
            "created_at": "2026-10-27T16:01:00Z"
        })
        .to_string();
        fs::write(&transcript_path, format!("{turn0}\n{turn1}\n")).unwrap();

        let tr_resp = handle_http_request(
            &state,
            &HttpRequest::new("GET", "/api/v1/sessions/ferris/transcript")
                .with_header("Authorization", "Bearer owner-tok-secret"),
        );
        assert_eq!(tr_resp.status, 200);
        let tr_json = tr_resp.json_value().unwrap();
        assert!(
            tr_json["queue"].as_array().unwrap().is_empty(),
            "expected qp3 to be automatically drained when session finished its turn"
        );
        assert_eq!(
            tr_json["is_busy"], true,
            "session should now be marked in_flight after draining qp3"
        );
        assert_eq!(tr_json["total_turns"], 2);
        let drained = std::iter::from_fn(|| drain_frames.try_recv().ok())
            .find(|frame| frame.event == "prompt_sent")
            .unwrap();
        assert_eq!(drained.data["prompt_id"], qp3_id);
        assert_eq!(
            drained.data["queued_at"],
            q3_json["queued_prompt"]["created_at"]
        );

        // 7. Verify ?limit=<N> and ?limit=all tail slicing on GET /api/v1/sessions/ferris/transcript
        let tr_limit_1 = handle_http_request(
            &state,
            &HttpRequest::new("GET", "/api/v1/sessions/ferris/transcript?limit=1")
                .with_header("Authorization", "Bearer owner-tok-secret"),
        )
        .json_value()
        .unwrap();
        assert_eq!(tr_limit_1["total_turns"], 2);
        assert_eq!(tr_limit_1["turns"].as_array().unwrap().len(), 1);
        assert_eq!(tr_limit_1["turns"][0]["content"], "Completed initial task.");

        let tr_limit_all = handle_http_request(
            &state,
            &HttpRequest::new("GET", "/api/v1/sessions/ferris/transcript?limit=all")
                .with_header("Authorization", "Bearer owner-tok-secret"),
        )
        .json_value()
        .unwrap();
        assert_eq!(tr_limit_all["total_turns"], 2);
        assert_eq!(tr_limit_all["turns"].as_array().unwrap().len(), 2);

        // 8. Verify FerroGate `/api/v1/gate/*` endpoints (secrets ACL, connectors, registry v0.1, and caller_agent spoofing guard)
        let peer_set_resp = handle_http_request(
            &state,
            &HttpRequest::new("POST", "/api/v1/gate/secrets")
                .with_header("Authorization", "Bearer peer-tok-secret")
                .with_json_body(&json!({
                    "name": "DISCORD_BOT_TOKEN",
                    "value": "secret-val",
                    "allowed_hosts": ["discord.com"]
                })),
        );
        assert_eq!(
            peer_set_resp.status, 403,
            "Peer authority must not be allowed to write vault secrets"
        );

        let owner_set_resp = handle_http_request(
            &state,
            &HttpRequest::new("POST", "/api/v1/gate/secrets")
                .with_header("Authorization", "Bearer owner-tok-secret")
                .with_json_body(&json!({
                    "name": "DISCORD_BOT_TOKEN",
                    "value": "secret-discord-value-12345",
                    "allowed_hosts": ["discord.com"],
                    "allowed_methods": ["POST"],
                    "allowed_agents": ["ferris"]
                })),
        );
        assert_eq!(owner_set_resp.status, 200);

        let list_secrets_resp = handle_http_request(
            &state,
            &HttpRequest::new("GET", "/api/v1/gate/secrets")
                .with_header("Authorization", "Bearer peer-tok-secret"),
        );
        assert_eq!(list_secrets_resp.status, 200);
        let secrets_body = String::from_utf8_lossy(&list_secrets_resp.body);
        assert!(secrets_body.contains("DISCORD_BOT_TOKEN"));
        assert!(!secrets_body.contains("secret-discord-value-12345"));

        // Peer attempts to spoof `caller_agent: "ferris"` on `/api/v1/gate/call` -> rejected because Peer actor is `"peer"`
        let spoof_call_resp = handle_http_request(
            &state,
            &HttpRequest::new("POST", "/api/v1/gate/call")
                .with_header("Authorization", "Bearer peer-tok-secret")
                .with_json_body(&json!({
                    "method": "POST",
                    "url": "https://discord.com/api/v10/channels/1/messages",
                    "headers": {
                        "Authorization": "Bot {{FERROGATE:DISCORD_BOT_TOKEN}}"
                    },
                    "caller_agent": "ferris"
                })),
        );
        assert_eq!(
            spoof_call_resp.status, 403,
            "Peer must not be able to spoof caller_agent=ferris to bypass allowed_agents"
        );

        let del_secret_resp = handle_http_request(
            &state,
            &HttpRequest::new("DELETE", "/api/v1/gate/secrets/DISCORD_BOT_TOKEN")
                .with_header("Authorization", "Bearer owner-tok-secret"),
        );
        assert_eq!(del_secret_resp.status, 200);
    }

    #[test]
    fn queued_prompt_mutation_and_send_now_require_owner_or_queuing_peer() {
        let _queued_delivery = crate::api::stub_queued_delivery_success();
        let tmp = TempDir::new().unwrap();
        let state = test_hub_state(&tmp);
        let conv_id = "conv-ferris-1";
        let logs_dir = tmp
            .path()
            .join(".gemini")
            .join("antigravity-cli")
            .join("brain")
            .join(conv_id)
            .join(".system_generated")
            .join("logs");
        fs::create_dir_all(&logs_dir).unwrap();
        let turn0 = json!({
            "step_index": 0,
            "type": "USER_INPUT",
            "content": "You will take the name of Ferris. Run cargo test.",
            "created_at": "2026-10-27T16:00:00Z"
        })
        .to_string();
        fs::write(logs_dir.join("transcript.jsonl"), format!("{turn0}\n")).unwrap();

        fn queue_prompt(
            state: &HubState,
            token: &str,
            agent: Option<&str>,
            prompt: &str,
        ) -> String {
            let mut req = HttpRequest::new("POST", "/api/v1/sessions/ferris/prompt")
                .with_header("Authorization", format!("Bearer {token}"))
                .with_json_body(&json!({ "prompt": prompt, "send_now": false }));
            if let Some(agent) = agent {
                req = req.with_header("X-Fl-Agent", agent);
            }
            let resp = handle_http_request(state, &req);
            assert_eq!(resp.status, 200, "queue resp: {:?}", resp.body);
            let value = resp.json_value().unwrap();
            assert_eq!(value["status"], "queued", "expected busy queue: {value}");
            value["queued_prompt"]["id"].as_str().unwrap().to_string()
        }
        fn call(
            state: &HubState,
            method: &str,
            path: String,
            token: &str,
            agent: Option<&str>,
            body: Option<serde_json::Value>,
        ) -> crate::api::HttpResponse {
            let mut req = HttpRequest::new(method, path)
                .with_header("Authorization", format!("Bearer {token}"));
            if let Some(agent) = agent {
                req = req.with_header("X-Fl-Agent", agent);
            }
            if let Some(body) = body {
                req = req.with_json_body(&body);
            }
            handle_http_request(state, &req)
        }
        fn queued_prompt_text(state: &HubState, prompt_id: &str) -> Option<String> {
            let resp = call(
                state,
                "GET",
                "/api/v1/sessions/ferris/queue".to_string(),
                "owner-tok-secret",
                None,
                None,
            );
            assert_eq!(resp.status, 200);
            resp.json_value().unwrap()["queue"]
                .as_array()
                .unwrap()
                .iter()
                .find(|item| item["id"] == prompt_id)
                .map(|item| item["prompt"].as_str().unwrap().to_string())
        }

        // Owner-queued item: a non-queuing peer is refused on every verb, changing nothing.
        let owner_item = queue_prompt(&state, "owner-tok-secret", None, "Owner queued prompt");
        let peer_patch = call(
            &state,
            "PATCH",
            format!("/api/v1/sessions/ferris/queue/{owner_item}"),
            "peer-tok-secret",
            Some("mallory"),
            Some(json!({ "prompt": "peer edit" })),
        );
        assert_eq!(peer_patch.status, 403, "peer PATCH owner item");
        assert_eq!(
            queued_prompt_text(&state, &owner_item).as_deref(),
            Some("Owner queued prompt")
        );
        // Authorization precedes body validation: an unauthorized empty PATCH is 403, not 400.
        let peer_empty_patch = call(
            &state,
            "PATCH",
            format!("/api/v1/sessions/ferris/queue/{owner_item}"),
            "peer-tok-secret",
            Some("mallory"),
            Some(json!({ "prompt": "" })),
        );
        assert_eq!(peer_empty_patch.status, 403, "peer empty PATCH owner item");
        assert_eq!(
            queued_prompt_text(&state, &owner_item).as_deref(),
            Some("Owner queued prompt")
        );
        let peer_delete = call(
            &state,
            "DELETE",
            format!("/api/v1/sessions/ferris/queue/{owner_item}"),
            "peer-tok-secret",
            Some("mallory"),
            None,
        );
        assert_eq!(peer_delete.status, 403, "peer DELETE owner item");
        assert!(queued_prompt_text(&state, &owner_item).is_some());
        crate::api::reset_queued_delivery_calls();
        let peer_send = call(
            &state,
            "POST",
            format!("/api/v1/sessions/ferris/queue/{owner_item}/send-now"),
            "peer-tok-secret",
            Some("mallory"),
            None,
        );
        assert_eq!(peer_send.status, 403, "peer send-now owner item");
        assert_eq!(crate::api::queued_delivery_calls(), 0);
        assert!(queued_prompt_text(&state, &owner_item).is_some());

        // Owner PATCH and send-now still work on the owner's item.
        let owner_patch = call(
            &state,
            "PATCH",
            format!("/api/v1/sessions/ferris/queue/{owner_item}"),
            "owner-tok-secret",
            None,
            Some(json!({ "prompt": "Owner queued prompt (edited)" })),
        );
        assert_eq!(
            owner_patch.status, 200,
            "owner PATCH: {:?}",
            owner_patch.body
        );
        let owner_send = call(
            &state,
            "POST",
            format!("/api/v1/sessions/ferris/queue/{owner_item}/send-now"),
            "owner-tok-secret",
            None,
            None,
        );
        assert_eq!(
            owner_send.status, 200,
            "owner send-now: {:?}",
            owner_send.body
        );
        assert!(queued_prompt_text(&state, &owner_item).is_none());

        // Owner DELETE still works.
        let owner_item2 = queue_prompt(&state, "owner-tok-secret", None, "Owner second prompt");
        let owner_delete = call(
            &state,
            "DELETE",
            format!("/api/v1/sessions/ferris/queue/{owner_item2}"),
            "owner-tok-secret",
            None,
            None,
        );
        assert_eq!(owner_delete.status, 200);
        assert!(queued_prompt_text(&state, &owner_item2).is_none());

        // Peer-queued item: peers can queue; only that peer (and the owner) may act on it.
        let peer_item = queue_prompt(
            &state,
            "peer-tok-secret",
            Some("felicia"),
            "Peer queued prompt",
        );
        let owner_patch_peer = call(
            &state,
            "PATCH",
            format!("/api/v1/sessions/ferris/queue/{peer_item}"),
            "owner-tok-secret",
            None,
            Some(json!({ "prompt": "Peer queued prompt (owner edit)" })),
        );
        assert_eq!(owner_patch_peer.status, 200, "owner PATCH peer item");
        for (method, path, body) in [
            (
                "PATCH",
                format!("/api/v1/sessions/ferris/queue/{peer_item}"),
                Some(json!({ "prompt": "mallory edit" })),
            ),
            (
                "DELETE",
                format!("/api/v1/sessions/ferris/queue/{peer_item}"),
                None,
            ),
            (
                "POST",
                format!("/api/v1/sessions/ferris/queue/{peer_item}/send-now"),
                None,
            ),
        ] {
            crate::api::reset_queued_delivery_calls();
            let refused = call(
                &state,
                method,
                path,
                "peer-tok-secret",
                Some("mallory"),
                body,
            );
            assert_eq!(refused.status, 403, "non-queuing peer {method} peer item");
            assert_eq!(crate::api::queued_delivery_calls(), 0);
            assert_eq!(
                queued_prompt_text(&state, &peer_item).as_deref(),
                Some("Peer queued prompt (owner edit)")
            );
        }
        let queuing_patch = call(
            &state,
            "PATCH",
            format!("/api/v1/sessions/ferris/queue/{peer_item}"),
            "peer-tok-secret",
            Some("felicia"),
            Some(json!({ "prompt": "Peer queued prompt (edited)" })),
        );
        assert_eq!(queuing_patch.status, 200, "queuing peer PATCH");
        let queuing_send = call(
            &state,
            "POST",
            format!("/api/v1/sessions/ferris/queue/{peer_item}/send-now"),
            "peer-tok-secret",
            Some("felicia"),
            None,
        );
        assert_eq!(
            queuing_send.status, 200,
            "queuing peer send-now: {:?}",
            queuing_send.body
        );
        assert!(queued_prompt_text(&state, &peer_item).is_none());

        let peer_item2 = queue_prompt(
            &state,
            "peer-tok-secret",
            Some("felicia"),
            "Peer second prompt",
        );
        let queuing_delete = call(
            &state,
            "DELETE",
            format!("/api/v1/sessions/ferris/queue/{peer_item2}"),
            "peer-tok-secret",
            Some("felicia"),
            None,
        );
        assert_eq!(queuing_delete.status, 200, "queuing peer DELETE");
        assert!(queued_prompt_text(&state, &peer_item2).is_none());
    }

    #[test]
    fn store_open_failure_keeps_vendor_busy_and_sessions_returns_500() {
        let tmp = TempDir::new().unwrap();
        let mut state = test_hub_state(&tmp);
        let conv_id = "conv-store-open-fail";
        let logs_dir = tmp
            .path()
            .join(".gemini")
            .join("antigravity-cli")
            .join("brain")
            .join(conv_id)
            .join(".system_generated")
            .join("logs");
        fs::create_dir_all(&logs_dir).unwrap();
        let turn = json!({
            "step_index": 0,
            "type": "USER_INPUT",
            "content": "still working",
            "created_at": "2026-10-29T16:00:00Z"
        })
        .to_string();
        fs::write(logs_dir.join("transcript.jsonl"), format!("{turn}\n")).unwrap();

        let store_dir = tmp.path().join("store-is-a-directory");
        fs::create_dir_all(&store_dir).unwrap();
        state.config.store_path = store_dir;

        assert!(
            state.is_session_busy_released(conv_id),
            "a failed store open must not treat a busy vendor transcript as idle"
        );
        state.mark_session_in_flight_released(conv_id);
        assert!(
            state.is_session_busy_from_turns(conv_id, &[]),
            "in-flight must stay set when the follow-up turn slice is empty"
        );

        let resp = handle_http_request(
            &state,
            &HttpRequest::new("GET", "/api/v1/sessions")
                .with_header("Authorization", "Bearer owner-tok-secret"),
        );
        assert_eq!(resp.status, 500);
        let body = String::from_utf8_lossy(&resp.body);
        assert!(
            body.contains("failed to open store"),
            "error body was {body}"
        );
    }

    #[test]
    fn worktrees_request_does_not_take_store_lock() {
        let tmp = TempDir::new().unwrap();
        let state = test_hub_state(&tmp);
        let _guard = state.open_store().expect("hold store lock");
        let state2 = state.clone();
        let (tx, rx) = std::sync::mpsc::channel();
        let handle = std::thread::spawn(move || {
            let started = std::time::Instant::now();
            let resp = handle_http_request(
                &state2,
                &HttpRequest::new("GET", "/api/v1/worktrees")
                    .with_header("Authorization", "Bearer owner-tok-secret"),
            );
            let _ = tx.send((started.elapsed(), resp.status));
        });
        let (elapsed, status) = rx
            .recv_timeout(Duration::from_secs(10))
            .expect("GET /api/v1/worktrees blocked on HubStoreGuard");
        assert!(
            elapsed < Duration::from_secs(10),
            "worktrees handler waited {elapsed:?}"
        );
        assert!(status == 200 || status == 500, "status {status}");
        drop(_guard);
        handle.join().expect("worktrees thread");
    }

    #[test]
    fn empty_prompt_queue_does_not_open_the_store() {
        let tmp = TempDir::new().unwrap();
        let state = test_hub_state(&tmp);
        let _guard = state.open_store().expect("hold store lock");
        let state2 = state.clone();
        let (tx, rx) = std::sync::mpsc::channel();
        let handle = std::thread::spawn(move || {
            let started = std::time::Instant::now();
            drain_ready_session_queues(&state2);
            let _ = tx.send(started.elapsed());
        });
        let elapsed = rx
            .recv_timeout(Duration::from_secs(10))
            .expect("drain with an empty queue blocked on HubStoreGuard");
        assert!(
            elapsed < Duration::from_secs(10),
            "empty drain waited {elapsed:?}"
        );
        drop(_guard);
        handle.join().expect("drain thread");
    }

    #[cfg(unix)]
    #[test]
    fn a_store_the_hub_creates_is_private_and_an_existing_one_keeps_its_mode() {
        use std::os::unix::fs::PermissionsExt;
        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o7777;
        let tmp = TempDir::new().unwrap();
        let state = test_hub_state(&tmp);

        // A new per-project store in a directory the hub creates: 0600 in 0700.
        // (The default engine keeps a logical `.redb` name's store at the sibling `.fls`.)
        let physical = |p: &Path| fl_store::physical_path(p, fl_store::DEFAULT_BACKEND);
        let path = tmp.path().join("projects").join("demo.redb");
        drop(state.open_store_at(&path).expect("open a new store"));
        assert_eq!(mode(&physical(&path)), 0o600);
        assert_eq!(mode(path.parent().unwrap()), 0o700);
        // The hub-wide store the same way.
        let hub_store = tmp.path().join("hub").join("store.redb");
        drop(state.open_store_at(&hub_store).expect("open the hub store"));
        assert_eq!(mode(&physical(&hub_store)), 0o600);
        assert_eq!(mode(hub_store.parent().unwrap()), 0o700);

        // The per-project open path: `open_with_retries` creates the missing file itself, with
        // the same private mode.
        let second = tmp.path().join("projects").join("two.redb");
        drop(
            state
                .open_project_store_at(&second)
                .unwrap_or_else(|_| panic!("open a new project store")),
        );
        assert_eq!(mode(&physical(&second)), 0o600);

        // An existing loose store keeps its mode: it is warned about, never changed.
        let old_dir = tmp.path().join("old");
        fs::create_dir(&old_dir).unwrap();
        fs::set_permissions(&old_dir, fs::Permissions::from_mode(0o755)).unwrap();
        let old = old_dir.join("legacy-ferro.fls");
        drop(fl_store::open_store(&old).unwrap());
        fs::set_permissions(&old, fs::Permissions::from_mode(0o644)).unwrap();
        drop(state.open_store_at(&old).expect("open an existing store"));
        assert_eq!(mode(&old), 0o644);
        assert_eq!(mode(&old_dir), 0o755);
        // The same on the redb engine (the rollback), named explicitly.
        let mut redb_state = test_hub_state(&tmp);
        redb_state.store_backend = Some(fl_store::BackendKind::Redb);
        let old_redb = old_dir.join("legacy.redb");
        fs::write(&old_redb, b"").unwrap();
        fs::set_permissions(&old_redb, fs::Permissions::from_mode(0o644)).unwrap();
        drop(
            redb_state
                .open_store_at(&old_redb)
                .expect("open an existing redb store"),
        );
        assert_eq!(mode(&old_redb), 0o644);
        assert_eq!(mode(&old_dir), 0o755);
    }

    #[test]
    fn hub_store_open_releases_global_lock_before_retrying_busy_redb() {
        for pre_fence in [false, true] {
            let tmp = TempDir::new().unwrap();
            let mut state = test_hub_state(&tmp);
            state.store_backend = Some(fl_store::BackendKind::Redb);
            let writer = fl_store::RedbStore::open(&state.config.store_path).unwrap();

            let probe_state = state.clone();
            let other_path = tmp.path().join("other.redb");
            HUB_STORE_RETRY_OBSERVER.with(|observer| {
                observer.replace(Some(Box::new(move || {
                    assert!(
                        probe_state.store_lock.try_lock().is_ok(),
                        "a busy redb open held the Hub lock between attempts"
                    );
                    drop(
                        probe_state
                            .open_store_at(&other_path)
                            .expect("open unrelated store"),
                    );
                    drop(writer);
                })));
            });
            let store = if pre_fence {
                state
                    .try_open_lifecycle_store()
                    .expect("retry pre-fence open")
            } else {
                state.open_store().expect("retry workspace open")
            };
            assert!(
                state.store_lock.try_lock().is_err(),
                "the successful retry must return a serialized store guard"
            );
            drop(store);
        }
    }

    #[test]
    fn hub_store_open_returns_permanent_errors_without_retrying() {
        let tmp = TempDir::new().unwrap();
        let mut state = test_hub_state(&tmp);
        state.store_backend = Some(fl_store::BackendKind::Redb);
        // The configured database path is a directory, which redb cannot open.
        fs::create_dir(&state.config.store_path).unwrap();

        for pre_fence in [false, true] {
            HUB_STORE_RETRY_OBSERVER.with(|observer| {
                observer.replace(Some(Box::new(|| panic!("retried a permanent open error"))));
            });
            let failed = if pre_fence {
                state.try_open_lifecycle_store().is_err()
            } else {
                state.open_store().is_err()
            };
            HUB_STORE_RETRY_OBSERVER.with(|observer| drop(observer.take()));
            assert!(failed, "a directory cannot be opened as a redb store");
        }
    }

    #[test]
    fn open_store_serializes_concurrent_holders() {
        use std::sync::Barrier;
        use std::sync::atomic::{AtomicUsize, Ordering};

        let tmp = TempDir::new().unwrap();
        let state = Arc::new(test_hub_state(&tmp));
        let current = Arc::new(AtomicUsize::new(0));
        let max_concurrent = Arc::new(AtomicUsize::new(0));
        let barrier = Arc::new(Barrier::new(4));

        // White-box: the guard must actually hold store_lock for its lifetime.
        // This fails if open_store drops the lock early, unlike holder counts alone.
        let guard = state.open_store().expect("open_store for lock probe");
        assert!(
            state.store_lock.try_lock().is_err(),
            "store_lock must be held while HubStoreGuard is alive"
        );
        drop(guard);
        assert!(
            state.store_lock.try_lock().is_ok(),
            "store_lock must be released after HubStoreGuard is dropped"
        );

        let handles: Vec<_> = (0..4)
            .map(|_| {
                let state = Arc::clone(&state);
                let current = Arc::clone(&current);
                let max_concurrent = Arc::clone(&max_concurrent);
                let barrier = Arc::clone(&barrier);
                std::thread::spawn(move || {
                    barrier.wait();
                    let store = state
                        .open_store()
                        .expect("serialized open_store must not collide");
                    let holders = current.fetch_add(1, Ordering::SeqCst) + 1;
                    max_concurrent.fetch_max(holders, Ordering::SeqCst);
                    std::thread::sleep(Duration::from_millis(50));
                    let _ = store.list_workflow_defs(None);
                    current.fetch_sub(1, Ordering::SeqCst);
                    drop(store);
                })
            })
            .collect();

        for handle in handles {
            handle.join().expect("open_store thread panicked");
        }
        assert_eq!(
            max_concurrent.load(Ordering::SeqCst),
            1,
            "HubStoreGuard must serialize AnyStore holders"
        );
    }

    #[test]
    fn code_search_route_records_token_gain_and_stats_exposes_it() {
        let tmp = TempDir::new().unwrap();
        let state = test_hub_state_away_from_home(&tmp);
        fs::create_dir_all(tmp.path().join("src")).unwrap();
        let mut code = String::from("pub fn hub_widget() {}\n");
        for i in 0..40 {
            code.push_str(&format!("// filler line {i} padding the file out\n"));
        }
        fs::write(tmp.path().join("src/widget.rs"), code).unwrap();

        let hit = handle_http_request(
            &state,
            &HttpRequest::new("GET", "/api/v1/state/code-search?q=hub_widget&kind=def")
                .with_header("Authorization", "Bearer owner-tok-secret"),
        );
        assert_eq!(hit.status, 200);
        let hit_json = hit.json_value().unwrap();
        assert_eq!(hit_json["query"], "hub_widget", "{hit_json}");
        assert_eq!(hit_json["kind"], "def", "{hit_json}");
        assert_eq!(hit_json["symbols"][0]["name"], "hub_widget", "{hit_json}");
        assert!(
            hit_json["tokens_saved_this_query"].as_u64().unwrap() > 0,
            "{hit_json}"
        );
        assert_eq!(hit_json["token_gain"]["queries_count"], 1, "{hit_json}");

        let stats = handle_http_request(
            &state,
            &HttpRequest::new("GET", "/api/v1/stats")
                .with_header("Authorization", "Bearer owner-tok-secret"),
        );
        assert_eq!(stats.status, 200);
        let stats_json = stats.json_value().unwrap();
        assert_eq!(stats_json["token_gain"]["queries_count"], 1, "{stats_json}");
        assert!(
            stats_json["token_gain"]["files_indexed"].as_u64().unwrap() >= 1,
            "{stats_json}"
        );

        let bad_kind = handle_http_request(
            &state,
            &HttpRequest::new("GET", "/api/v1/state/code-search?q=hub_widget&kind=bogus")
                .with_header("Authorization", "Bearer owner-tok-secret"),
        );
        assert_eq!(bad_kind.status, 400);

        let blank = handle_http_request(
            &state,
            &HttpRequest::new("GET", "/api/v1/state/code-search?kind=def")
                .with_header("Authorization", "Bearer owner-tok-secret"),
        );
        assert_eq!(blank.status, 200);
        let blank_json = blank.json_value().unwrap();
        assert_eq!(blank_json["symbols"].as_array().unwrap().len(), 0);
        assert_eq!(blank_json["tokens_saved_this_query"], 0);
        assert_eq!(blank_json["token_gain"]["queries_count"], 1, "{blank_json}");
        assert_no_hit_body_keeps_the_search_shape(&blank_json);
    }

    /// Seed one store, on the engine named, with a fixed ledger; the store is closed on return.
    fn seed_stats_store(path: &std::path::Path, kind: fl_store::BackendKind) {
        use fl_core::ids::{RecordId, seq_iri};
        use fl_core::log::{Attempt, AttemptStatus, GateRun, PathsTouched};
        use fl_core::model::{CommandSpec, GateKind, PopulationDelivery, Selector};
        use fl_core::store::Ledger;
        use fl_core::verdict::Verdict;

        let store = fl_store::open_store_with(
            path,
            &fl_store::StoreOptions {
                backend: Some(kind),
                ..fl_store::StoreOptions::default()
            },
        )
        .unwrap();
        assert_eq!(store.kind(), kind);
        let p1 = store.add_project("one").unwrap();
        let p2 = store.add_project("two").unwrap();
        for (project, status, cost, ms) in [
            (&p1, AttemptStatus::Completed, 1_000, 100),
            (&p1, AttemptStatus::Refused, 0, 0),
            (&p2, AttemptStatus::Crashed, 25, 40),
        ] {
            store
                .append_attempt(Attempt {
                    id: None,
                    at: None,
                    project: project.clone(),
                    record: RecordId(seq_iri(9)),
                    adapter: "claude".into(),
                    status,
                    duration_ms: ms,
                    tokens_in: 10,
                    tokens_out: 4,
                    cost_usd_micros: cost,
                    paths_touched: PathsTouched::Counted(0),
                    output_excerpt: None,
                })
                .unwrap();
        }
        let gate = store
            .add_gate(
                &p2,
                "fmt",
                GateKind::Command(CommandSpec {
                    program: "true".into(),
                    args: vec![],
                    delivery: PopulationDelivery::Args,
                    timeout_secs: 5,
                    pass_codes: vec![0],
                }),
                Selector::Glob {
                    pattern: "**/*.rs".into(),
                },
                1,
                "c1",
                "o",
            )
            .unwrap();
        for verdict in [
            Verdict::from_predicate(true, 1),
            Verdict::from_predicate(false, 1),
            Verdict::error("boom"),
            Verdict::error("again"),
        ] {
            store
                .append_gate_run(GateRun {
                    id: None,
                    at: None,
                    gate: gate.clone(),
                    record: None,
                    commit: "c1".into(),
                    verdict,
                    population: 1,
                    output_excerpt: None,
                    duration_ms: 3,
                    cost_usd_micros: 1,
                })
                .unwrap();
        }
    }

    fn stats_body(state: &HubState, target: &str) -> Value {
        let resp = handle_http_request(
            state,
            &HttpRequest::new("GET", target)
                .with_header("Authorization", "Bearer owner-tok-secret"),
        );
        assert_eq!(resp.status, 200, "{target}");
        resp.json_value().unwrap()
    }

    #[test]
    fn stats_summary_gives_equal_totals_on_both_engines_and_leaves_the_default_alone() {
        use fl_store::BackendKind;

        let mut summaries = Vec::new();
        let mut defaults = Vec::new();
        for (kind, file, source) in [
            (BackendKind::Redb, "store.redb", "rows"),
            (BackendKind::Ferro, "store.fls", "columnar"),
        ] {
            let tmp = TempDir::new().unwrap();
            let mut state = test_hub_state(&tmp);
            state.config.store_path = tmp.path().join(file);
            // Name the engine: neither leg depends on `FL_STORE_BACKEND` or the default.
            state.store_backend = Some(kind);
            seed_stats_store(&state.config.store_path, kind);

            let mut summary = stats_body(&state, "/api/v1/stats?summary=1");
            assert_eq!(summary["source"], source, "{kind:?}");
            summary.as_object_mut().unwrap().remove("source");
            summaries.push(summary);

            let default = stats_body(&state, "/api/v1/stats");
            for key in ["source", "gate_runs"] {
                assert!(default.get(key).is_none(), "{key} leaked: {default}");
            }
            assert!(default.get("by_adapter").is_some(), "{default}");
            // `summary=0` and any other value are the default response too.
            assert_eq!(stats_body(&state, "/api/v1/stats?summary=0"), default);
            defaults.push(default);
        }
        assert_eq!(
            summaries[0],
            json!({
                "attempts": 3,
                "wall_clock_ms": 140,
                "tokens_in": 30,
                "tokens_out": 12,
                "cost_usd_micros": 1025,
                "gate_runs": {"pass": 1, "fail": 1, "error": 2},
            })
        );
        // Both legs ran.
        assert_eq!(summaries.len(), 2);
        assert_eq!(summaries[0], summaries[1]);
        assert_eq!(defaults[0]["attempts"], defaults[1]["attempts"]);
        assert_eq!(defaults[0]["by_status"], defaults[1]["by_status"]);
    }

    #[test]
    fn stats_summary_keeps_the_auth_of_the_stats_route() {
        let tmp = TempDir::new().unwrap();
        let state = test_hub_state(&tmp);
        let resp = handle_http_request(&state, &HttpRequest::new("GET", "/api/v1/stats?summary=1"));
        assert_eq!(resp.status, 401);
    }

    #[test]
    fn code_search_does_not_scan_a_root_that_is_the_home_directory() {
        let tmp = TempDir::new().unwrap();
        // repo_root == the effective home (`home_override`), as a hub with no WorkingDirectory
        let state = test_hub_state(&tmp);
        fs::create_dir_all(tmp.path().join("src")).unwrap();
        fs::write(tmp.path().join("src/widget.rs"), "pub fn hub_widget() {}\n").unwrap();
        let resp = handle_http_request(
            &state,
            &HttpRequest::new("GET", "/api/v1/state/code-search?q=hub_widget&kind=def")
                .with_header("Authorization", "Bearer owner-tok-secret"),
        );
        assert_eq!(resp.status, 200);
        let body = resp.json_value().unwrap();
        assert_eq!(body["symbols"].as_array().unwrap().len(), 0, "{body}");
        assert_eq!(body["tokens_saved_this_query"], 0, "{body}");
        assert!(
            body["note"].as_str().unwrap().contains("home directory"),
            "{body}"
        );
        // nothing was scanned or recorded
        assert_eq!(body["token_gain"]["queries_count"], 0, "{body}");
        assert_no_hit_body_keeps_the_search_shape(&body);
    }

    /// An early no-hit code-search answer carries the counted keys of a search body: the
    /// counted saving is 0 in this build's unit, or both are null without a counter.
    fn assert_no_hit_body_keeps_the_search_shape(body: &Value) {
        let unit = fl_core::token_count::count_unit();
        assert_eq!(
            body.get("tokens_saved_this_query_counted"),
            Some(&json!(unit.map(|_| 0u64))),
            "{body}"
        );
        assert_eq!(body.get("count_unit"), Some(&json!(unit)), "{body}");
    }

    #[test]
    fn the_configured_repo_root_not_the_process_directory_feeds_the_repo_views() {
        let tmp = TempDir::new().unwrap();
        let repo = tmp.path().join("configured-repo");
        fs::create_dir_all(&repo).unwrap();
        let hub_git = |repo: &std::path::Path, args: &[&str]| {
            let out = std::process::Command::new("git")
                .arg("-C")
                .arg(repo)
                .args(args)
                .output()
                .unwrap();
            assert!(out.status.success(), "git {args:?}");
        };
        hub_git(&repo, &["init", "-q", "-b", "main"]);
        hub_git(&repo, &["config", "user.name", "Root Tester"]);
        hub_git(&repo, &["config", "user.email", "tester@example.invalid"]);
        fs::write(repo.join("tracked.txt"), "x\n").unwrap();
        hub_git(&repo, &["add", "tracked.txt"]);
        hub_git(&repo, &["commit", "-qm", "init"]);
        // the process directory (this crate) is a different repository from `repo`
        assert_ne!(
            fs::canonicalize(std::env::current_dir().unwrap()).unwrap(),
            fs::canonicalize(&repo).unwrap()
        );
        let home = tmp.path().join("home");
        fs::create_dir_all(&home).unwrap();
        let state = test_hub_state_at(&tmp, &repo, &home);
        let resp = handle_http_request(
            &state,
            &HttpRequest::new("GET", "/api/v1/worktrees")
                .with_header("Authorization", "Bearer owner-tok-secret"),
        );
        assert_eq!(resp.status, 200, "{}", String::from_utf8_lossy(&resp.body));
        let body = resp.json_value().unwrap();
        let paths: Vec<_> = body["worktrees"]
            .as_array()
            .unwrap()
            .iter()
            .map(|w| fs::canonicalize(w["path"].as_str().unwrap()).unwrap())
            .collect();
        assert_eq!(paths, vec![fs::canonicalize(&repo).unwrap()], "{body}");
    }

    #[test]
    fn code_search_scans_a_root_that_is_not_the_home_directory() {
        let tmp = TempDir::new().unwrap();
        let state = test_hub_state_away_from_home(&tmp);
        fs::create_dir_all(tmp.path().join("src")).unwrap();
        fs::write(tmp.path().join("src/widget.rs"), "pub fn hub_widget() {}\n").unwrap();
        let resp = handle_http_request(
            &state,
            &HttpRequest::new("GET", "/api/v1/state/code-search?q=hub_widget&kind=def")
                .with_header("Authorization", "Bearer owner-tok-secret"),
        );
        assert_eq!(resp.status, 200);
        let body = resp.json_value().unwrap();
        assert_eq!(body["symbols"][0]["name"], "hub_widget", "{body}");
        assert!(body.get("note").is_none(), "{body}");
    }

    #[test]
    fn code_search_route_on_ferro_never_writes_the_code_vector_index() {
        let tmp = TempDir::new().unwrap();
        let mut state = test_hub_state_away_from_home(&tmp);
        // A `.fls` path selects FerroStore without touching the environment.
        let store_path = tmp.path().join("hub.fls");
        state.config.store_path = store_path.clone();
        let sidecar = tmp.path().join("hub.code.fls");
        fs::create_dir_all(tmp.path().join("src")).unwrap();
        fs::write(
            tmp.path().join("src/widget.rs"),
            "pub fn hub_widget_builder() {}\npub fn other_thing() {}\n",
        )
        .unwrap();
        let get = |q: &str, kind: &str| {
            let resp = handle_http_request(
                &state,
                &HttpRequest::new(
                    "GET",
                    format!("/api/v1/state/code-search?q={q}&kind={kind}"),
                )
                .with_header("Authorization", "Bearer owner-tok-secret"),
            );
            assert_eq!(resp.status, 200);
            resp.json_value().unwrap()
        };

        // No sidecar: the hybrid answers from the exact leg alone and makes none.
        let first = get("hub_widget_builder", "search");
        assert_eq!(first["mode"], "knowledge", "{first}");
        assert_eq!(first["symbols"][0]["name"], "hub_widget_builder", "{first}");
        assert!(first.get("note").is_none(), "{first}");
        assert!(!sidecar.exists(), "a read request created the sidecar");

        // A CLI search builds it; the route then uses it and leaves it as it was.
        {
            let store = fl_store::open_store(&store_path).unwrap();
            let index = fl_core::scan_code_index(tmp.path());
            let ranked = fl_store::search_code(
                &store,
                &index,
                fl_core::CodeSearchKind::Search,
                "hub_widget_builder",
                10,
                fl_store::IndexPolicy::Sync { budget: 100 },
            );
            assert_eq!(ranked.mode, fl_store::SearchMode::Knowledge);
        }
        let before = (
            fs::read(&sidecar).unwrap(),
            fs::metadata(&sidecar).unwrap().modified().unwrap(),
        );
        let typo = get("hub%20widgt%20bilder", "search");
        assert_eq!(typo["mode"], "knowledge", "{typo}");
        assert_eq!(typo["symbols"][0]["name"], "hub_widget_builder", "{typo}");
        let after = (
            fs::read(&sidecar).unwrap(),
            fs::metadata(&sidecar).unwrap().modified().unwrap(),
        );
        assert_eq!(before, after, "the route wrote to the sidecar");

        // Def and outline are unchanged: no mode, no note.
        let def = get("hub_widget_builder", "def");
        assert!(
            def.get("mode").is_none() && def.get("note").is_none(),
            "{def}"
        );
        assert_eq!(def["symbols"][0]["name"], "hub_widget_builder", "{def}");

        // A corrupt sidecar costs the vector leg, never the answer.
        fs::write(&sidecar, vec![0xA5u8; 8192]).unwrap();
        let broken = get("hub_widget_builder", "search");
        assert!(broken.get("mode").is_none(), "{broken}");
        assert_eq!(
            broken["note"], "code index unavailable; searched without vectors",
            "{broken}"
        );
        assert_eq!(
            broken["symbols"][0]["name"], "hub_widget_builder",
            "{broken}"
        );
        // The engine's own error for this file is the `cause` a direct search
        // reports; none of its text may reach the body.
        let direct = fl_store::search_code(
            &fl_store::open_store(&store_path).unwrap(),
            &fl_core::scan_code_index(tmp.path()),
            fl_core::CodeSearchKind::Search,
            "hub_widget_builder",
            10,
            fl_store::IndexPolicy::ReadOnly,
        );
        let cause = direct.cause.expect("the corrupt sidecar has a cause");
        assert!(!cause.is_empty());
        assert!(
            !broken.to_string().contains(&cause),
            "engine text leaked: {cause}"
        );
    }

    #[test]
    fn code_search_route_holds_a_read_only_sidecar_handle() {
        let tmp = TempDir::new().unwrap();
        let mut state = test_hub_state_away_from_home(&tmp);
        let store_path = tmp.path().join("hub.fls");
        state.config.store_path = store_path.clone();
        let sidecar = tmp.path().join("hub.code.fls");
        fs::create_dir_all(tmp.path().join("src")).unwrap();
        fs::write(
            tmp.path().join("src/widget.rs"),
            "pub fn hub_widget_builder() {}\npub fn other_thing() {}\n",
        )
        .unwrap();
        let get = |q: &str| {
            let resp = handle_http_request(
                &state,
                &HttpRequest::new(
                    "GET",
                    format!("/api/v1/state/code-search?q={q}&kind=search"),
                )
                .with_header("Authorization", "Bearer owner-tok-secret"),
            );
            assert_eq!(resp.status, 200);
            resp.json_value().unwrap()
        };
        let cli_search = |q: &str| {
            let store = fl_store::open_store(&store_path).unwrap();
            let index = fl_core::scan_code_index(tmp.path());
            let ranked = fl_store::search_code(
                &store,
                &index,
                fl_core::CodeSearchKind::Search,
                q,
                10,
                fl_store::IndexPolicy::Sync { budget: 100 },
            );
            assert_eq!(ranked.mode, fl_store::SearchMode::Knowledge);
        };
        let names = |body: &Value| -> Vec<String> {
            body["symbols"]
                .as_array()
                .unwrap()
                .iter()
                .map(|s| s["name"].as_str().unwrap().to_string())
                .collect()
        };

        // No sidecar: nothing is opened and nothing is made.
        get("hub_widget_builder");
        assert_eq!(state.code_sidecars.opens(), 0);
        assert!(!sidecar.exists());

        // A CLI search builds it. The first request opens it, the next ones reuse it.
        cli_search("hub_widget_builder");
        let before = (
            fs::read(&sidecar).unwrap(),
            fs::metadata(&sidecar).unwrap().modified().unwrap(),
        );
        for _ in 0..3 {
            let body = get("hub%20widgt%20bilder");
            assert_eq!(names(&body)[0], "hub_widget_builder", "{body}");
        }
        assert_eq!(state.code_sidecars.opens(), 1, "a request reopened");
        assert_eq!(state.code_sidecars.len(), 1);

        // A CLI search adds a symbol meanwhile: the held handle finds it by a typo.
        assert!(names(&get("zebrra%20quokka%20handlr")).is_empty());
        fs::write(
            tmp.path().join("src/zebra.rs"),
            "pub fn zebra_quokka_handler() {}\n",
        )
        .unwrap();
        cli_search("zebra");
        let fresh = get("zebrra%20quokka%20handlr");
        assert_eq!(names(&fresh), ["zebra_quokka_handler"], "{fresh}");
        assert_eq!(state.code_sidecars.opens(), 1, "freshness needed a reopen");

        // Once the CLI is done, further requests leave the file's bytes and mtime alone.
        let quiet = (
            fs::read(&sidecar).unwrap(),
            fs::metadata(&sidecar).unwrap().modified().unwrap(),
        );
        for _ in 0..2 {
            get("hub_widget_builder");
        }
        assert_eq!(
            quiet,
            (
                fs::read(&sidecar).unwrap(),
                fs::metadata(&sidecar).unwrap().modified().unwrap()
            ),
            "the route wrote to the sidecar"
        );
        assert_ne!(before.0, quiet.0, "the CLI search should have synced");

        // Deleted while held: the answer stays right and the route makes no file.
        fs::remove_file(&sidecar).unwrap();
        let gone = get("hub_widget_builder");
        assert_eq!(names(&gone)[0], "hub_widget_builder", "{gone}");
        assert!(gone.get("note").is_none(), "{gone}");
        assert!(!sidecar.exists(), "a read request created the sidecar");

        // Rebuilt, then corrupted in place while held: the exact leg answers with
        // the fixed note and no engine text.
        cli_search("hub_widget_builder");
        assert_eq!(names(&get("hub_widget_builder"))[0], "hub_widget_builder");
        fs::write(&sidecar, vec![0xA5u8; 8192]).unwrap();
        let broken = get("hub_widget_builder");
        assert_eq!(
            broken["note"], "code index unavailable; searched without vectors",
            "{broken}"
        );
        assert_eq!(names(&broken)[0], "hub_widget_builder", "{broken}");
        // The engine's own error for this file is the `cause` a direct search
        // reports; none of its text may reach the body.
        let direct = fl_store::search_code(
            &fl_store::open_store(&store_path).unwrap(),
            &fl_core::scan_code_index(tmp.path()),
            fl_core::CodeSearchKind::Search,
            "hub_widget_builder",
            10,
            fl_store::IndexPolicy::ReadOnly,
        );
        let cause = direct.cause.expect("the corrupt sidecar has a cause");
        assert!(!cause.is_empty());
        assert!(
            !broken.to_string().contains(&cause),
            "engine text leaked: {cause}"
        );
    }

    fn install_webhook_route(home: &std::path::Path, persona: &str, socket: &std::path::Path) {
        use fl_core::at::At;
        use fl_wire::identity::{RouteTable, VendorRoute};

        let mut routes = RouteTable::default();
        routes.upsert(
            persona,
            VendorRoute::Webhook {
                socket_path: socket.to_path_buf(),
            },
            At::from_unix_millis(1),
        );
        let path = home.join(".cache").join("agent-bus").join("routes.json");
        routes.save(Some(&path)).unwrap();
    }

    fn collect_webhook_lines(
        socket: std::path::PathBuf,
        count: usize,
    ) -> std::thread::JoinHandle<Vec<String>> {
        use std::io::{BufRead, BufReader};
        use std::os::unix::net::UnixListener;

        let listener = UnixListener::bind(&socket).unwrap();
        std::thread::spawn(move || {
            let mut lines = Vec::new();
            while lines.len() < count {
                let (stream, _) = listener.accept().unwrap();
                let mut reader = BufReader::new(stream);
                let mut line = String::new();
                // fl-wire's webhook contract: one connection per JSON line. An empty
                // connection (a probe) would break a one-shot or per-connection receiver.
                assert!(
                    reader.read_line(&mut line).unwrap() > 0,
                    "a webhook connection that carried no line"
                );
                lines.push(line);
            }
            lines
        })
    }

    #[test]
    fn session_clear_drops_queue_and_sends_clear() {
        let tmp = TempDir::new().unwrap();
        let state = test_hub_state(&tmp);
        state.enqueue_session_prompt(
            "felicia",
            Some("felicia".into()),
            "stale queued prompt".into(),
            "stale queued prompt".into(),
            "owner".into(),
            Vec::new(),
        );
        state.mark_session_in_flight_from_turns("felicia", &[]);

        let unauth = handle_http_request(
            &state,
            &HttpRequest::new("POST", "/api/v1/sessions/felicia/clear")
                .with_json_body(&json!({ "mode": "clear" })),
        );
        assert_eq!(unauth.status, 401);
        assert_eq!(state.session_queue("felicia").len(), 1);

        let bad_mode = handle_http_request(
            &state,
            &HttpRequest::new("POST", "/api/v1/sessions/felicia/clear")
                .with_header("Authorization", "Bearer owner-tok-secret")
                .with_json_body(&json!({ "mode": "wipe" })),
        );
        assert_eq!(bad_mode.status, 400);
        assert_eq!(state.session_queue("felicia").len(), 1);

        let missing_route = handle_http_request(
            &state,
            &HttpRequest::new("POST", "/api/v1/sessions/felicia/clear")
                .with_header("Authorization", "Bearer owner-tok-secret")
                .with_json_body(&json!({ "mode": "clear" })),
        );
        assert_eq!(missing_route.status, 404);
        assert_eq!(state.session_queue("felicia").len(), 1);
        assert!(state.is_session_busy_from_turns("felicia", &[]));

        state.enqueue_session_prompt(
            "felicia",
            Some("felicia".into()),
            "second stale prompt".into(),
            "second stale prompt".into(),
            "owner".into(),
            Vec::new(),
        );
        let socket = tmp.path().join("felicia.sock");
        install_webhook_route(tmp.path(), "felicia", &socket);
        let lines = collect_webhook_lines(socket, 2);
        let mut frames = state.subscribe();

        let cleared = handle_http_request(
            &state,
            &HttpRequest::new("POST", "/api/v1/sessions/felicia/clear")
                .with_header("Authorization", "Bearer owner-tok-secret")
                .with_json_body(&json!({ "mode": "clear" })),
        );
        assert_eq!(
            cleared.status,
            200,
            "{}",
            String::from_utf8_lossy(&cleared.body)
        );
        let body = cleared.json_value().unwrap();
        assert_eq!(body["ok"], true);
        assert_eq!(body["session_id"], "webhook-felicia");
        assert_eq!(body["persona"], "felicia");
        assert_eq!(body["mode"], "clear");
        assert!(body["prompt"].is_null());
        assert!(state.session_queue("felicia").is_empty());

        let frame = frames.try_recv().unwrap();
        assert_eq!(frame.channel, "sessions");
        assert_eq!(frame.event, "session.cleared");
        assert_eq!(frame.data["mode"], "clear");

        let alias = handle_http_request(
            &state,
            &HttpRequest::new("POST", "/api/v1/sessions/felicia/clear")
                .with_header("Authorization", "Bearer owner-tok-secret")
                .with_json_body(&json!({ "mode": "clear_only" })),
        );
        assert_eq!(alias.status, 200);
        assert_eq!(alias.json_value().unwrap()["mode"], "clear");

        let delivered = lines.join().unwrap();
        for line in &delivered {
            let value: Value = serde_json::from_str(line).unwrap();
            assert_eq!(value["kind"], "operator_prompt");
            assert_eq!(value["body"], "/clear");
        }
    }

    fn authed(method: &str, path: &str, token: &str, body: &Value) -> HttpRequest {
        HttpRequest::new(method, path)
            .with_header("Authorization", format!("Bearer {token}"))
            .with_json_body(body)
    }

    fn spin_up_body(persona: &str) -> Value {
        json!({
            "persona": persona,
            "project": "FerroLoop",
            "role": "assistant",
            "vendor": "claude",
        })
    }

    fn spin_up(state: &HubState, body: &Value) -> HttpResponse {
        handle_http_request(
            state,
            &authed("POST", "/api/v1/sessions/spin-up", "owner-tok-secret", body),
        )
    }

    #[test]
    fn spin_up_validates_registers_agent_and_persists_hosted_record() {
        use fl_core::agent::{AgentRole, AgentStatus};
        use fl_core::store::AgentRegistry;

        let tmp = TempDir::new().unwrap();
        let state = test_hub_state(&tmp);
        let body = spin_up_body("felicity");

        let unauth = handle_http_request(
            &state,
            &HttpRequest::new("POST", "/api/v1/sessions/spin-up").with_json_body(&body),
        );
        assert_eq!(unauth.status, 401);

        let mut bad_cases: Vec<(&str, Value)> = Vec::new();
        for (field, value) in [
            ("persona", json!("")),
            ("persona", json!("   ")),
            ("persona", json!("-invalid")),
            ("persona", json!("a".repeat(37))),
            ("persona", json!("Felicity")),
            ("persona", json!("fel icity")),
            ("project", json!("  ")),
            ("role", json!("owner")),
            ("role", json!("")),
            ("vendor", json!("gemini")),
            ("vendor", json!("")),
            ("node_id", json!("bad node")),
        ] {
            let mut bad = body.clone();
            bad[field] = value;
            bad_cases.push((field, bad));
        }
        for (field, bad) in bad_cases {
            let resp = spin_up(&state, &bad);
            assert_eq!(resp.status, 400, "{field}: {bad}");
            assert!(
                resp.json_value().unwrap()["error"]
                    .as_str()
                    .unwrap()
                    .starts_with(field),
                "{field}"
            );
        }
        let not_json = handle_http_request(
            &state,
            &HttpRequest::new("POST", "/api/v1/sessions/spin-up")
                .with_header("Authorization", "Bearer owner-tok-secret")
                .with_body(b"{nope".to_vec()),
        );
        assert_eq!(not_json.status, 400);
        // Nothing from the rejected requests reached the registry or the record list.
        assert!(
            state
                .open_store()
                .unwrap()
                .list_agents(None, true)
                .unwrap()
                .is_empty()
        );

        let ok = spin_up(&state, &body);
        assert_eq!(ok.status, 200, "{}", String::from_utf8_lossy(&ok.body));
        let out = ok.json_value().unwrap();
        assert_eq!(out["session_id"], "claude:felicity");
        assert_eq!(out["persona"], "felicity");
        assert_eq!(out["project"], "FerroLoop");
        assert_eq!(out["role"], "assistant");
        assert_eq!(out["vendor"], "claude");
        assert!(out["model"].is_null());
        assert_eq!(out["node_id"], "ai-lab-0");
        assert_eq!(out["hosted"], true);
        assert_eq!(out["status"], "running");
        assert_eq!(out["tmux_target"], "Felicity:claude");
        // No live route exists, so nothing took the hydration prompt.
        assert_eq!(out["hydration_dispatched"], false);
        assert!(out["prompt"].as_str().unwrap().starts_with(
            "Take the name of Felicity and take up residence in the unresolved project context as the assistant."
        ));

        {
            let store = state.open_store().unwrap();
            let agent = store.agent_by_name("felicity").unwrap().unwrap();
            assert_eq!(agent.status, AgentStatus::Active);
            assert_eq!(agent.role, AgentRole::Assistant);
            assert_eq!(agent.project, "ferroloop");
            assert!(store.get_area("ferroloop").unwrap().is_some());
        }

        // A Peer may spin up a hosted session (spin-up has its own gate); the override fields stick.
        let peer = handle_http_request(
            &state,
            &authed(
                "POST",
                "/api/v1/sessions/spin-up",
                "peer-tok-secret",
                &json!({
                    "persona": "ada-2", "project": "FerroLoop", "role": "ui-developer",
                    "vendor": "muse", "model": "muse-spark", "node_id": "ai-lab-1",
                    "hosted": false, "cwd": tmp.path().display().to_string(),
                }),
            ),
        );
        assert_eq!(peer.status, 200, "{}", String::from_utf8_lossy(&peer.body));
        let peer_out = peer.json_value().unwrap();
        assert_eq!(peer_out["session_id"], "muse:ada-2");
        assert_eq!(peer_out["model"], "muse-spark");
        assert_eq!(peer_out["node_id"], "ai-lab-1");
        assert_eq!(peer_out["hosted"], false);

        let listed = handle_http_request(
            &state,
            &authed(
                "GET",
                "/api/v1/hosted-sessions",
                "peer-tok-secret",
                &json!({}),
            ),
        )
        .json_value()
        .unwrap();
        let rec = &listed["sessions"][1];
        assert_eq!(rec["session_id"], "muse:ada-2");
        assert_eq!(rec["role"], "ui-developer");
        assert_eq!(rec["status"], "running");
        assert_eq!(rec["restart_policy"], "on-failure");
        assert_eq!(rec["restart_count"], 0);
        assert_eq!(rec["tmux_target"], "muse:ada-2");
        assert_eq!(rec["hydration_dispatched"], false);
        assert!(rec["decommission_prepared_at_ms"].is_null());
        assert!(rec["created_at_ms"].as_u64().unwrap() > 0);
    }

    #[test]
    fn decommission_prepare_then_teardown_cleans_every_trace() {
        use fl_core::agent::AgentStatus;
        use fl_core::store::AgentRegistry;
        use fl_wire::identity::RouteTable;

        let tmp = TempDir::new().unwrap();
        let state = test_hub_state(&tmp);
        assert_eq!(spin_up(&state, &spin_up_body("felicity")).status, 200);
        assert_eq!(spin_up(&state, &spin_up_body("ada")).status, 200);
        let decommission = |token: Option<&str>, id: &str, body: Value| {
            let req = HttpRequest::new("POST", format!("/api/v1/sessions/{id}/decommission"))
                .with_json_body(&body);
            let req = match token {
                Some(t) => req.with_header("Authorization", format!("Bearer {t}")),
                None => req,
            };
            handle_http_request(&state, &req)
        };

        assert_eq!(
            decommission(None, "claude:felicity", json!({ "mode": "prepare" })).status,
            401
        );
        for bad in [json!({ "mode": "wipe" }), json!({ "mode": "" }), json!({})] {
            let resp = decommission(Some("owner-tok-secret"), "claude:felicity", bad);
            assert_eq!(resp.status, 400);
        }
        // Rejected requests changed nothing.
        let store_status = |name: &str| {
            state
                .open_store()
                .unwrap()
                .agent_by_name(name)
                .unwrap()
                .unwrap()
                .status
        };
        assert_eq!(store_status("felicity"), AgentStatus::Active);

        // Prepare with a live route: the handshake is delivered to it, not queued.
        let socket = tmp.path().join("felicity.sock");
        install_webhook_route(tmp.path(), "felicity", &socket);
        let lines = collect_webhook_lines(socket, 1);
        let prepared = decommission(
            Some("owner-tok-secret"),
            "claude%3Afelicity",
            json!({ "mode": "prepare" }),
        );
        assert_eq!(
            prepared.status,
            200,
            "{}",
            String::from_utf8_lossy(&prepared.body)
        );
        let out = prepared.json_value().unwrap();
        assert_eq!(out["session_id"], "claude:felicity");
        assert_eq!(out["persona"], "felicity");
        assert_eq!(out["mode"], "prepare");
        assert_eq!(out["status"], "decommissioning");
        assert_eq!(out["handshake_dispatched"], true);
        assert_eq!(out["unregistered"], false);
        assert_eq!(out["runtime_stopped"], false);
        let prompt = out["prompt"].as_str().unwrap();
        assert!(prompt.contains("fl state handoff set") && prompt.contains("fl wire read --ack"));
        let delivered: Value = serde_json::from_str(&lines.join().unwrap()[0]).unwrap();
        assert_eq!(delivered["kind"], "operator_prompt");
        assert_eq!(delivered["body"], prompt);
        assert!(state.session_queue("claude:felicity").is_empty());
        assert_eq!(store_status("felicity"), AgentStatus::Active);

        let record = |id: &str| {
            let listed = handle_http_request(
                &state,
                &authed(
                    "GET",
                    "/api/v1/hosted-sessions",
                    "owner-tok-secret",
                    &json!({}),
                ),
            )
            .json_value()
            .unwrap();
            listed["sessions"]
                .as_array()
                .unwrap()
                .iter()
                .find(|r| r["session_id"] == id)
                .cloned()
                .unwrap()
        };
        let rec = record("claude:felicity");
        assert_eq!(rec["status"], "decommissioning");
        assert!(rec["decommission_prepared_at_ms"].as_u64().unwrap() > 0);

        // Prepare without a route falls back to the session prompt queue.
        let queued = decommission(
            Some("owner-tok-secret"),
            "claude:ada",
            json!({ "mode": "prepare" }),
        )
        .json_value()
        .unwrap();
        assert_eq!(queued["handshake_dispatched"], false);
        assert_eq!(state.session_queue("claude:ada").len(), 1);
        assert_eq!(
            state.session_queue("claude:ada")[0].prompt,
            queued["prompt"].as_str().unwrap()
        );

        // Teardown: queue cleared, route gone, agent retired, record decommissioned.
        state.enqueue_session_prompt(
            "claude:felicity",
            Some("felicity".into()),
            "stale".into(),
            "stale".into(),
            "owner".into(),
            Vec::new(),
        );
        state.enqueue_session_prompt(
            "felicity",
            Some("felicity".into()),
            "stale too".into(),
            "stale too".into(),
            "owner".into(),
            Vec::new(),
        );
        let torn = decommission(
            Some("owner-tok-secret"),
            "claude:felicity",
            json!({ "mode": "teardown" }),
        );
        assert_eq!(torn.status, 200, "{}", String::from_utf8_lossy(&torn.body));
        let out = torn.json_value().unwrap();
        assert_eq!(out["session_id"], "claude:felicity");
        assert_eq!(out["mode"], "teardown");
        assert_eq!(out["status"], "decommissioned");
        assert_eq!(out["handshake_dispatched"], false);
        assert_eq!(out["unregistered"], true);
        // Runtime calls are off in tests: no runtime was started, so none is reported stopped.
        assert_eq!(out["runtime_stopped"], false);
        assert!(out["prompt"].is_null());

        assert!(state.session_queue("claude:felicity").is_empty());
        assert!(state.session_queue("felicity").is_empty());
        let routes_path = tmp.path().join(".cache/agent-bus/routes.json");
        assert!(
            RouteTable::load(Some(&routes_path))
                .get("felicity")
                .is_none()
        );
        assert_eq!(store_status("felicity"), AgentStatus::Retired);
        let rec = record("claude:felicity");
        assert_eq!(rec["status"], "decommissioned");
        assert!(
            rec["updated_at_ms"].as_u64().unwrap()
                >= rec["decommission_prepared_at_ms"].as_u64().unwrap()
        );
        // The other session is untouched.
        assert_eq!(store_status("ada"), AgentStatus::Active);
        assert_eq!(record("claude:ada")["status"], "decommissioning");
        assert_eq!(state.session_queue("claude:ada").len(), 1);
    }

    #[test]
    fn decommission_of_an_unknown_session_prepare_404_teardown_ok() {
        let tmp = TempDir::new().unwrap();
        let state = test_hub_state(&tmp);
        let call = |mode: &str| {
            handle_http_request(
                &state,
                &authed(
                    "POST",
                    "/api/v1/sessions/ghost/decommission",
                    "owner-tok-secret",
                    &json!({ "mode": mode }),
                ),
            )
        };
        assert_eq!(call("prepare").status, 404);
        let torn = call("teardown");
        assert_eq!(torn.status, 200);
        assert_eq!(torn.json_value().unwrap()["session_id"], "ghost");
    }

    fn register_resident(
        state: &HubState,
        persona: &str,
        role: fl_core::agent::AgentRole,
        project: &str,
    ) {
        use fl_core::agent::RegisterAgentArgs;
        use fl_core::store::AgentRegistry;
        state
            .open_store()
            .unwrap()
            .register_agent(RegisterAgentArgs {
                display_name: persona[..1].to_ascii_uppercase() + &persona[1..],
                email: Some(format!("{persona}@example.org")),
                project: project.into(),
                role,
                extra_areas: vec!["notes".into()],
                create_area: true,
                replace: false,
                at: stamp::now(),
                by: "owner".into(),
            })
            .unwrap();
    }

    fn decommission_as(state: &HubState, token: &str, id: &str, mode: &str) -> HttpResponse {
        handle_http_request(
            state,
            &authed(
                "POST",
                &format!("/api/v1/sessions/{id}/decommission"),
                token,
                &json!({ "mode": mode }),
            ),
        )
    }

    #[test]
    fn spin_up_never_re_homes_a_resident_but_keeps_its_email_on_a_repeat() {
        use fl_core::agent::{AgentRole, AgentStatus};
        use fl_core::store::AgentRegistry;

        let tmp = TempDir::new().unwrap();
        let state = test_hub_state(&tmp);
        register_resident(&state, "jarvis", AgentRole::LabManager, "ferroloop");
        register_resident(&state, "ada", AgentRole::Assistant, "ferroloop");
        let agent = |name: &str| {
            state
                .open_store()
                .unwrap()
                .agent_by_name(name)
                .unwrap()
                .unwrap()
        };
        let jarvis = agent("jarvis");

        // Nobody can spin up a resident's persona in another role or project: the Owner gets the
        // 409 (a Peer is refused earlier, with 403; see the peer_spin_up_* test).
        for (role, project) in [("assistant", "FerroLoop"), ("lab-manager", "Elsewhere")] {
            let resp = handle_http_request(
                &state,
                &authed(
                    "POST",
                    "/api/v1/sessions/spin-up",
                    "owner-tok-secret",
                    &json!({
                        "persona": "jarvis", "project": project, "role": role, "vendor": "claude",
                    }),
                ),
            );
            assert_eq!(resp.status, 409, "{role} {project}");
        }
        assert_eq!(agent("jarvis"), jarvis);
        assert_eq!(agent("jarvis").status, AgentStatus::Active);
        let listed = handle_http_request(
            &state,
            &authed(
                "GET",
                "/api/v1/hosted-sessions",
                "owner-tok-secret",
                &json!({}),
            ),
        )
        .json_value()
        .unwrap();
        assert!(listed["sessions"].as_array().unwrap().is_empty());

        // The same project and role is an idempotent re-spin that keeps email and extra areas.
        assert_eq!(spin_up(&state, &spin_up_body("ada")).status, 200);
        let ada = agent("ada");
        assert_eq!(ada.email, "ada@example.org");
        assert_eq!(ada.extra_areas, ["notes"]);
    }

    #[test]
    fn peer_spin_up_of_an_unmanaged_agent_is_403_and_cannot_unlock_teardown() {
        use fl_core::agent::{AgentRole, AgentStatus};
        use fl_core::store::AgentRegistry;

        let tmp = TempDir::new().unwrap();
        let state = test_hub_state(&tmp);
        register_resident(&state, "jarvis", AgentRole::LabManager, "ferroloop");
        let jarvis = state
            .open_store()
            .unwrap()
            .agent_by_name("jarvis")
            .unwrap()
            .unwrap();
        let hosted_count = || {
            handle_http_request(
                &state,
                &authed(
                    "GET",
                    "/api/v1/hosted-sessions",
                    "owner-tok-secret",
                    &json!({}),
                ),
            )
            .json_value()
            .unwrap()["sessions"]
                .as_array()
                .unwrap()
                .len()
        };
        let body = json!({
            "persona": "jarvis", "project": "ferroloop", "role": "lab-manager", "vendor": "claude",
        });
        let spin_up_as = |token: &str| {
            handle_http_request(
                &state,
                &authed("POST", "/api/v1/sessions/spin-up", token, &body),
            )
        };

        let resp = spin_up_as("peer-tok-secret");
        assert_eq!(resp.status, 403, "{}", String::from_utf8_lossy(&resp.body));
        assert_eq!(hosted_count(), 0);

        // The refused spin-up did not make it hosted, and a Peer cannot decommission at all:
        // the API's Owner gate answers first; the lifecycle gate itself is covered by the
        // `Caller::Peer` unit tests in lifecycle.rs.
        for mode in ["prepare", "teardown"] {
            let resp = decommission_as(&state, "peer-tok-secret", "claude%3Ajarvis", mode);
            assert_eq!(
                resp.status,
                403,
                "{mode}: {}",
                String::from_utf8_lossy(&resp.body)
            );
        }
        assert_eq!(hosted_count(), 0);
        let after = state
            .open_store()
            .unwrap()
            .agent_by_name("jarvis")
            .unwrap()
            .unwrap();
        assert_eq!(after, jarvis);
        assert_eq!(after.status, AgentStatus::Active);

        // The Owner may host it; email and extra areas survive.
        let resp = spin_up_as("owner-tok-secret");
        assert_eq!(resp.status, 200, "{}", String::from_utf8_lossy(&resp.body));
        assert_eq!(hosted_count(), 1);
        let hosted = state
            .open_store()
            .unwrap()
            .agent_by_name("jarvis")
            .unwrap()
            .unwrap();
        assert_eq!(hosted.email, "jarvis@example.org");
        assert_eq!(hosted.extra_areas, ["notes"]);
    }

    #[test]
    fn peer_cannot_reach_a_reregistered_agent_through_its_stale_decommissioned_record() {
        // The spin-up half asserts the lifecycle's spin-up gate. The decommission half asserts the
        // API's Owner 403 and no side effect; the lifecycle gate itself is covered by the
        // `Caller::Peer` unit tests in lifecycle.rs.
        use fl_core::agent::{AgentRole, AgentStatus, RegisterAgentArgs};
        use fl_core::store::AgentRegistry;

        let tmp = TempDir::new().unwrap();
        let state = test_hub_state(&tmp);
        assert_eq!(spin_up(&state, &spin_up_body("ada")).status, 200);
        let torn = decommission_as(&state, "owner-tok-secret", "claude%3Aada", "teardown");
        assert_eq!(torn.status, 200, "{}", String::from_utf8_lossy(&torn.body));
        // The resident restarts and registers itself again, outside the lifecycle.
        state
            .open_store()
            .unwrap()
            .register_agent(RegisterAgentArgs {
                display_name: "Ada".into(),
                email: Some("ada@example.org".into()),
                project: "FerroLoop".into(),
                role: AgentRole::Assistant,
                extra_areas: Vec::new(),
                create_area: true,
                replace: true,
                at: stamp::now(),
                by: "ada".into(),
            })
            .unwrap();
        let agent = || {
            state
                .open_store()
                .unwrap()
                .agent_by_name("ada")
                .unwrap()
                .unwrap()
        };
        let hosted = || {
            handle_http_request(
                &state,
                &authed(
                    "GET",
                    "/api/v1/hosted-sessions",
                    "owner-tok-secret",
                    &json!({}),
                ),
            )
            .json_value()
            .unwrap()["sessions"]
                .clone()
        };
        let agent_before = agent();
        let hosted_before = hosted();
        assert_eq!(agent_before.status, AgentStatus::Active);
        assert_eq!(hosted_before[0]["status"], "decommissioned");

        let resp = handle_http_request(
            &state,
            &authed(
                "POST",
                "/api/v1/sessions/spin-up",
                "peer-tok-secret",
                &spin_up_body("ada"),
            ),
        );
        assert_eq!(resp.status, 403, "{}", String::from_utf8_lossy(&resp.body));
        for mode in ["prepare", "teardown"] {
            let resp = decommission_as(&state, "peer-tok-secret", "claude%3Aada", mode);
            assert_eq!(
                resp.status,
                403,
                "{mode}: {}",
                String::from_utf8_lossy(&resp.body)
            );
        }
        assert_eq!(agent(), agent_before);
        assert_eq!(hosted(), hosted_before);

        // The Owner may still spin it up again.
        let resp = spin_up(&state, &spin_up_body("ada"));
        assert_eq!(resp.status, 200, "{}", String::from_utf8_lossy(&resp.body));
        assert_eq!(hosted()[0]["status"], "running");
    }

    #[test]
    fn peer_decommission_is_403_and_malformed_ids_are_400_without_side_effects() {
        use fl_core::agent::{AgentRole, AgentStatus};
        use fl_core::store::AgentRegistry;

        let tmp = TempDir::new().unwrap();
        let state = test_hub_state(&tmp);
        register_resident(&state, "jarvis", AgentRole::LabManager, "ferroloop");
        state.enqueue_session_prompt(
            "jarvis",
            Some("jarvis".into()),
            "queued".into(),
            "queued".into(),
            "owner".into(),
            Vec::new(),
        );
        let socket = tmp.path().join("jarvis.sock");
        install_webhook_route(tmp.path(), "jarvis", &socket);
        let routes_path = tmp.path().join(".cache/agent-bus/routes.json");
        let jarvis_is_untouched = || {
            assert_eq!(state.session_queue("jarvis").len(), 1);
            assert!(
                fl_wire::identity::RouteTable::load(Some(&routes_path))
                    .get("jarvis")
                    .is_some()
            );
            let store = state.open_store().unwrap();
            assert_eq!(
                store.agent_by_name("jarvis").unwrap().unwrap().status,
                AgentStatus::Active
            );
            drop(store);
            let listed = handle_http_request(
                &state,
                &authed(
                    "GET",
                    "/api/v1/hosted-sessions",
                    "owner-tok-secret",
                    &json!({}),
                ),
            )
            .json_value()
            .unwrap();
            assert!(listed["sessions"].as_array().unwrap().is_empty());
        };

        // A Peer cannot adopt-and-retire a registered agent through an unmanaged id. This asserts
        // the API's Owner 403 and no side effect; the lifecycle gate is covered by the
        // `Caller::Peer` unit tests in lifecycle.rs.
        let resp = decommission_as(&state, "peer-tok-secret", "claude%3Ajarvis", "teardown");
        assert_eq!(resp.status, 403, "{}", String::from_utf8_lossy(&resp.body));
        jarvis_is_untouched();

        // Malformed persona ids are 400 for both phases, before any side effect.
        state.enqueue_session_prompt(
            "claude:Foo Bar",
            None,
            "queued".into(),
            "queued".into(),
            "owner".into(),
            Vec::new(),
        );
        for mode in ["prepare", "teardown"] {
            let resp = decommission_as(&state, "owner-tok-secret", "claude%3AFoo%20Bar", mode);
            assert_eq!(resp.status, 400, "{mode}");
        }
        assert_eq!(state.session_queue("claude:Foo Bar").len(), 1);
        jarvis_is_untouched();

        // A Peer cannot tear down a hosted session either (even with an unparsable body); the
        // Owner can, and may adopt an unmanaged one.
        assert_eq!(spin_up(&state, &spin_up_body("ada")).status, 200);
        assert_eq!(
            decommission_as(&state, "peer-tok-secret", "claude:ada", "teardown").status,
            403
        );
        let raw = handle_http_request(
            &state,
            &HttpRequest::new("POST", "/api/v1/sessions/claude:ada/decommission")
                .with_header("Authorization", "Bearer peer-tok-secret")
                .with_body(b"{nope".to_vec()),
        );
        assert_eq!(raw.status, 403);
        assert_eq!(
            decommission_as(&state, "owner-tok-secret", "claude:ada", "teardown").status,
            200
        );
        assert_eq!(
            decommission_as(&state, "owner-tok-secret", "claude:jarvis", "teardown").status,
            200
        );
        let store = state.open_store().unwrap();
        assert_eq!(
            store.agent_by_name("jarvis").unwrap().unwrap().status,
            AgentStatus::Retired
        );
    }

    #[test]
    fn a_peer_cannot_decommission_a_hosted_session_and_nothing_changes() {
        use fl_core::agent::AgentStatus;
        use fl_core::store::AgentRegistry;
        use fl_wire::identity::RouteTable;

        let tmp = TempDir::new().unwrap();
        let state = test_hub_state(&tmp);
        assert_eq!(spin_up(&state, &spin_up_body("ada")).status, 200);
        let socket = tmp.path().join("ada.sock");
        install_webhook_route(tmp.path(), "ada", &socket);
        let routes_path = tmp.path().join(".cache/agent-bus/routes.json");
        state.enqueue_session_prompt(
            "claude:ada",
            Some("ada".into()),
            "queued".into(),
            "queued".into(),
            "owner".into(),
            Vec::new(),
        );
        let hosted = || {
            handle_http_request(
                &state,
                &authed(
                    "GET",
                    "/api/v1/hosted-sessions",
                    "owner-tok-secret",
                    &json!({}),
                ),
            )
            .json_value()
            .unwrap()["sessions"]
                .clone()
        };
        let before = hosted();
        let mut frames = state.subscribe();

        for mode in ["prepare", "teardown"] {
            let resp = decommission_as(&state, "peer-tok-secret", "claude%3Aada", mode);
            assert_eq!(resp.status, 403, "{mode}: {}", error_text(&resp));
            assert!(error_text(&resp).contains("Owner"), "{mode}");
        }
        let raw = handle_http_request(
            &state,
            &HttpRequest::new("POST", "/api/v1/sessions/claude%3Aada/decommission")
                .with_header("Authorization", "Bearer peer-tok-secret")
                .with_body(b"{nope".to_vec()),
        );
        assert_eq!(raw.status, 403);

        assert_eq!(hosted(), before);
        assert_eq!(state.session_queue("claude:ada").len(), 1);
        assert!(RouteTable::load(Some(&routes_path)).get("ada").is_some());
        assert_eq!(
            state
                .open_store()
                .unwrap()
                .agent_by_name("ada")
                .unwrap()
                .unwrap()
                .status,
            AgentStatus::Active
        );
        assert!(
            frames.try_recv().is_err(),
            "a refused call must broadcast nothing"
        );
    }

    #[test]
    fn peer_prepare_of_an_unmanaged_session_is_403_and_cannot_unlock_teardown() {
        // Asserts the API's Owner 403 and no side effect; the lifecycle gate is covered by the
        // `Caller::Peer` unit tests in lifecycle.rs.
        use fl_core::agent::{AgentRole, AgentStatus};
        use fl_core::store::AgentRegistry;

        let tmp = TempDir::new().unwrap();
        let state = test_hub_state(&tmp);
        register_resident(&state, "jarvis", AgentRole::LabManager, "ferroloop");
        let hosted_count = || {
            handle_http_request(
                &state,
                &authed(
                    "GET",
                    "/api/v1/hosted-sessions",
                    "owner-tok-secret",
                    &json!({}),
                ),
            )
            .json_value()
            .unwrap()["sessions"]
                .as_array()
                .unwrap()
                .len()
        };
        let jarvis_status = || {
            state
                .open_store()
                .unwrap()
                .agent_by_name("jarvis")
                .unwrap()
                .unwrap()
                .status
        };

        for mode in ["prepare", "teardown"] {
            let resp = decommission_as(&state, "peer-tok-secret", "claude%3Ajarvis", mode);
            assert_eq!(
                resp.status,
                403,
                "{mode}: {}",
                String::from_utf8_lossy(&resp.body)
            );
            assert_eq!(hosted_count(), 0, "{mode}");
            assert_eq!(jarvis_status(), AgentStatus::Active, "{mode}");
        }
        assert!(state.session_queue("claude:jarvis").is_empty());

        // The Owner may prepare (adopting the session); the Peer still cannot retire it.
        let resp = decommission_as(&state, "owner-tok-secret", "claude%3Ajarvis", "prepare");
        assert_eq!(resp.status, 200, "{}", String::from_utf8_lossy(&resp.body));
        assert_eq!(hosted_count(), 1);
        assert_eq!(jarvis_status(), AgentStatus::Active);
    }

    #[test]
    fn a_decommissioned_session_cannot_be_prepared_or_restarted() {
        let tmp = TempDir::new().unwrap();
        let state = test_hub_state(&tmp);
        assert_eq!(spin_up(&state, &spin_up_body("ada")).status, 200);
        assert_eq!(
            decommission_as(&state, "owner-tok-secret", "claude:ada", "teardown").status,
            200
        );
        assert_eq!(
            decommission_as(&state, "owner-tok-secret", "claude:ada", "prepare").status,
            409
        );
        let restart = handle_http_request(
            &state,
            &authed(
                "POST",
                "/api/v1/hosted-sessions/claude:ada/restart",
                "owner-tok-secret",
                &json!({}),
            ),
        );
        assert_eq!(restart.status, 409);
        assert!(state.session_queue("claude:ada").is_empty());
        let listed = handle_http_request(
            &state,
            &authed(
                "GET",
                "/api/v1/hosted-sessions",
                "owner-tok-secret",
                &json!({}),
            ),
        )
        .json_value()
        .unwrap();
        assert_eq!(listed["sessions"][0]["status"], "decommissioned");
        assert_eq!(listed["sessions"][0]["restart_count"], 0);
        // Teardown stays repeatable.
        assert_eq!(
            decommission_as(&state, "owner-tok-secret", "claude:ada", "teardown").status,
            200
        );
    }

    #[test]
    fn hosted_sessions_list_sorted_and_restart_increments_count() {
        let tmp = TempDir::new().unwrap();
        let state = test_hub_state(&tmp);
        for (persona, vendor) in [("zed", "codex"), ("ada", "muse"), ("bob", "claude")] {
            let mut body = spin_up_body(persona);
            body["vendor"] = json!(vendor);
            assert_eq!(spin_up(&state, &body).status, 200);
        }
        let get = |token: Option<&str>| {
            let req = HttpRequest::new("GET", "/api/v1/hosted-sessions");
            let req = match token {
                Some(t) => req.with_header("Authorization", format!("Bearer {t}")),
                None => req,
            };
            handle_http_request(&state, &req)
        };
        assert_eq!(get(None).status, 401);
        for token in ["owner-tok-secret", "peer-tok-secret"] {
            let listed = get(Some(token)).json_value().unwrap();
            let ids: Vec<&str> = listed["sessions"]
                .as_array()
                .unwrap()
                .iter()
                .map(|r| r["session_id"].as_str().unwrap())
                .collect();
            assert_eq!(ids, ["claude:bob", "codex:zed", "muse:ada"]);
        }

        let restart = |token: Option<&str>, id: &str| {
            let req = HttpRequest::new("POST", format!("/api/v1/hosted-sessions/{id}/restart"));
            let req = match token {
                Some(t) => req.with_header("Authorization", format!("Bearer {t}")),
                None => req,
            };
            handle_http_request(&state, &req)
        };
        assert_eq!(restart(None, "claude:bob").status, 401);
        assert_eq!(restart(Some("peer-tok-secret"), "claude:bob").status, 403);
        assert_eq!(
            restart(Some("owner-tok-secret"), "claude:nobody").status,
            404
        );

        let first = restart(Some("owner-tok-secret"), "claude%3Abob");
        assert_eq!(
            first.status,
            200,
            "{}",
            String::from_utf8_lossy(&first.body)
        );
        let out = first.json_value().unwrap();
        assert_eq!(out["session_id"], "claude:bob");
        assert_eq!(out["restart_count"], 1);
        assert_eq!(out["status"], "running");
        assert!(
            out["prompt"]
                .as_str()
                .unwrap()
                .contains("--project FerroLoop")
        );
        let second = restart(Some("owner-tok-secret"), "claude:bob")
            .json_value()
            .unwrap();
        assert_eq!(second["restart_count"], 2);

        let listed = get(Some("owner-tok-secret")).json_value().unwrap();
        assert_eq!(listed["sessions"][0]["restart_count"], 2);
        assert_eq!(listed["sessions"][1]["restart_count"], 0);
    }

    #[test]
    fn session_reforge_sends_canonical_prompt() {
        use fl_core::agent::{AgentRole, RegisterAgentArgs};
        use fl_core::store::AgentRegistry;

        let tmp = TempDir::new().unwrap();
        let state = test_hub_state(&tmp);
        {
            let store = state.open_store().unwrap();
            store
                .register_agent(RegisterAgentArgs {
                    display_name: "Felicia".into(),
                    email: None,
                    project: "ferroloop".into(),
                    role: AgentRole::Assistant,
                    extra_areas: vec![],
                    create_area: true,
                    replace: true,
                    at: stamp::now(),
                    by: "owner".into(),
                })
                .unwrap();
            store
                .register_agent(RegisterAgentArgs {
                    display_name: "Journalist".into(),
                    email: None,
                    project: "ferroloop".into(),
                    role: AgentRole::Journalist,
                    extra_areas: vec![],
                    create_area: false,
                    replace: true,
                    at: stamp::now(),
                    by: "owner".into(),
                })
                .unwrap();
        }
        assert_eq!(
            api::reforge_role_label(&AgentRole::Journalist),
            "journalist"
        );
        assert_eq!(
            api::reforge_role_label(&AgentRole::UiDeveloper),
            "ui-developer"
        );
        assert_eq!(
            api::reforge_role_label(&AgentRole::Custom("reviewer".into())),
            "reviewer"
        );
        let expected = api::canonical_reforge_prompt("Felicia", "ferroloop", "assistant");
        assert!(expected.contains("AGENT_PERSONA=felicia fl wire register Felicia --project ferroloop --role assistant --replace"));
        assert!(expected.contains("Co-authored-by: Felicia <felicia@artificialhumanity.io>"));
        assert!(
            api::canonical_reforge_prompt("Journalist", "ferroloop", "journalist")
                .contains("Missing guidance: role file not found")
        );

        state.enqueue_session_prompt(
            "felicia",
            Some("felicia".into()),
            "do not send after reforge".into(),
            "do not send after reforge".into(),
            "owner".into(),
            Vec::new(),
        );
        let socket = tmp.path().join("reforge.sock");
        install_webhook_route(tmp.path(), "felicia", &socket);
        let lines = collect_webhook_lines(socket, 2);
        let mut frames = state.subscribe();

        let resp = api::with_hydrate_lock(|| {
            handle_http_request(
                &state,
                &HttpRequest::new("POST", "/api/v1/sessions/felicia/clear")
                    .with_header("Authorization", "Bearer owner-tok-secret")
                    .with_json_body(&json!({ "mode": "reforge" })),
            )
        });
        assert_eq!(resp.status, 200, "{}", String::from_utf8_lossy(&resp.body));
        let body = resp.json_value().unwrap();
        assert_eq!(body["ok"], true);
        assert_eq!(body["mode"], "reforge");
        assert_eq!(body["persona"], "felicia");
        assert_eq!(body["prompt"], expected);
        assert!(state.session_queue("felicia").is_empty());

        let frame = frames.try_recv().unwrap();
        assert_eq!(frame.event, "session.cleared");
        assert_eq!(frame.channel, "sessions");
        assert_eq!(frame.data["prompt"], expected);

        let delivered = lines.join().unwrap();
        let first: Value = serde_json::from_str(&delivered[0]).unwrap();
        let second: Value = serde_json::from_str(&delivered[1]).unwrap();
        assert_eq!(first["body"], "/clear");
        assert_eq!(second["body"], expected);

        let alias = handle_http_request(
            &state,
            &HttpRequest::new("POST", "/api/v1/sessions/nobody/clear")
                .with_header("Authorization", "Bearer owner-tok-secret")
                .with_json_body(&json!({ "mode": "rehydrate" })),
        );
        assert_eq!(alias.status, 404);
    }

    #[test]
    fn session_reforge_uses_agent_hydrate_bin_when_set() {
        use fl_core::agent::{AgentRole, RegisterAgentArgs};
        use fl_core::store::AgentRegistry;
        use std::os::unix::fs::PermissionsExt;

        let tmp = TempDir::new().unwrap();
        let state = test_hub_state(&tmp);
        {
            let store = state.open_store().unwrap();
            store
                .register_agent(RegisterAgentArgs {
                    display_name: "Felicia".into(),
                    email: None,
                    project: "ferroloop".into(),
                    role: AgentRole::Assistant,
                    extra_areas: vec![],
                    create_area: true,
                    replace: true,
                    at: stamp::now(),
                    by: "owner".into(),
                })
                .unwrap();
        }
        let script = tmp.path().join("agent-hydrate");
        fs::write(
            &script,
            "#!/bin/sh\nprintf '%s\\n' '{\"Felicia\":\"HYDRATE FROM BIN\"}'\n",
        )
        .unwrap();
        fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
        let socket = tmp.path().join("hydrate.sock");
        install_webhook_route(tmp.path(), "felicia", &socket);
        let lines = collect_webhook_lines(socket, 2);

        let resp = api::with_hydrate_lock(|| {
            // SAFETY: the hydrate lock serializes writers of FL_HUB_AGENT_HYDRATE_BIN.
            let previous = std::env::var_os("FL_HUB_AGENT_HYDRATE_BIN");
            unsafe {
                std::env::set_var("FL_HUB_AGENT_HYDRATE_BIN", &script);
            }
            let resp = handle_http_request(
                &state,
                &HttpRequest::new("POST", "/api/v1/sessions/felicia/clear")
                    .with_header("Authorization", "Bearer owner-tok-secret")
                    .with_json_body(&json!({ "mode": "rehydrate" })),
            );
            unsafe {
                match previous {
                    Some(value) => std::env::set_var("FL_HUB_AGENT_HYDRATE_BIN", value),
                    None => std::env::remove_var("FL_HUB_AGENT_HYDRATE_BIN"),
                }
            }
            resp
        });
        assert_eq!(resp.status, 200, "{}", String::from_utf8_lossy(&resp.body));
        let body = resp.json_value().unwrap();
        assert_eq!(body["mode"], "reforge");
        assert_eq!(body["prompt"], "HYDRATE FROM BIN");
        let delivered = lines.join().unwrap();
        let second: Value = serde_json::from_str(&delivered[1]).unwrap();
        assert_eq!(second["body"], "HYDRATE FROM BIN");
    }

    #[test]
    fn session_reforge_ignores_hydrate_prompt_for_other_persona() {
        use fl_core::agent::{AgentRole, RegisterAgentArgs};
        use fl_core::store::AgentRegistry;
        use std::os::unix::fs::PermissionsExt;

        let tmp = TempDir::new().unwrap();
        let state = test_hub_state(&tmp);
        {
            let store = state.open_store().unwrap();
            store
                .register_agent(RegisterAgentArgs {
                    display_name: "Felicia".into(),
                    email: None,
                    project: "ferroloop".into(),
                    role: AgentRole::Assistant,
                    extra_areas: vec![],
                    create_area: true,
                    replace: true,
                    at: stamp::now(),
                    by: "owner".into(),
                })
                .unwrap();
        }
        let expected = api::canonical_reforge_prompt("Felicia", "ferroloop", "assistant");
        let script = tmp.path().join("agent-hydrate");
        fs::write(
            &script,
            "#!/bin/sh\nprintf '%s\\n' '{\"Other\":\"WRONG\"}'\n",
        )
        .unwrap();
        fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
        let socket = tmp.path().join("hydrate-other.sock");
        install_webhook_route(tmp.path(), "felicia", &socket);
        let lines = collect_webhook_lines(socket, 2);

        let resp = api::with_hydrate_lock(|| {
            // SAFETY: the hydrate lock serializes writers of FL_HUB_AGENT_HYDRATE_BIN.
            let previous = std::env::var_os("FL_HUB_AGENT_HYDRATE_BIN");
            unsafe {
                std::env::set_var("FL_HUB_AGENT_HYDRATE_BIN", &script);
            }
            let resp = handle_http_request(
                &state,
                &HttpRequest::new("POST", "/api/v1/sessions/felicia/clear")
                    .with_header("Authorization", "Bearer owner-tok-secret")
                    .with_json_body(&json!({ "mode": "reforge" })),
            );
            unsafe {
                match previous {
                    Some(value) => std::env::set_var("FL_HUB_AGENT_HYDRATE_BIN", value),
                    None => std::env::remove_var("FL_HUB_AGENT_HYDRATE_BIN"),
                }
            }
            resp
        });
        assert_eq!(resp.status, 200, "{}", String::from_utf8_lossy(&resp.body));
        let body = resp.json_value().unwrap();
        assert_eq!(body["prompt"], expected);
        assert!(!body["prompt"].as_str().unwrap().contains("WRONG"));
        let delivered = lines.join().unwrap();
        let second: Value = serde_json::from_str(&delivered[1]).unwrap();
        assert_eq!(second["body"], expected);
    }

    #[test]
    fn session_reforge_hydrate_returns_canonical_when_stdout_stays_open() {
        use fl_core::agent::{AgentRole, RegisterAgentArgs};
        use fl_core::store::AgentRegistry;
        use std::os::unix::fs::PermissionsExt;

        let tmp = TempDir::new().unwrap();
        let state = test_hub_state(&tmp);
        {
            let store = state.open_store().unwrap();
            store
                .register_agent(RegisterAgentArgs {
                    display_name: "Felicia".into(),
                    email: None,
                    project: "ferroloop".into(),
                    role: AgentRole::Assistant,
                    extra_areas: vec![],
                    create_area: true,
                    replace: true,
                    at: stamp::now(),
                    by: "owner".into(),
                })
                .unwrap();
        }
        let expected = api::canonical_reforge_prompt("Felicia", "ferroloop", "assistant");
        let script = tmp.path().join("agent-hydrate");
        fs::write(&script, "#!/bin/sh\nsleep 30 &\nexit 0\n").unwrap();
        fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
        let socket = tmp.path().join("hydrate-hang.sock");
        install_webhook_route(tmp.path(), "felicia", &socket);
        let lines = collect_webhook_lines(socket, 2);

        let started = std::time::Instant::now();
        let resp = api::with_hydrate_lock(|| {
            // SAFETY: the hydrate lock serializes writers of FL_HUB_AGENT_HYDRATE_BIN.
            let previous = std::env::var_os("FL_HUB_AGENT_HYDRATE_BIN");
            unsafe {
                std::env::set_var("FL_HUB_AGENT_HYDRATE_BIN", &script);
            }
            let resp = handle_http_request(
                &state,
                &HttpRequest::new("POST", "/api/v1/sessions/felicia/clear")
                    .with_header("Authorization", "Bearer owner-tok-secret")
                    .with_json_body(&json!({ "mode": "reforge" })),
            );
            unsafe {
                match previous {
                    Some(value) => std::env::set_var("FL_HUB_AGENT_HYDRATE_BIN", value),
                    None => std::env::remove_var("FL_HUB_AGENT_HYDRATE_BIN"),
                }
            }
            resp
        });
        let elapsed = started.elapsed();
        assert!(
            elapsed < std::time::Duration::from_secs(15),
            "reforge waited {elapsed:?} for a descendant holding hydrate stdout"
        );
        assert_eq!(resp.status, 200, "{}", String::from_utf8_lossy(&resp.body));
        let body = resp.json_value().unwrap();
        assert_eq!(body["prompt"], expected);
        let delivered = lines.join().unwrap();
        let second: Value = serde_json::from_str(&delivered[1]).unwrap();
        assert_eq!(second["body"], expected);
    }

    fn http_call(
        state: &HubState,
        method: &str,
        path: &str,
        bearer: Option<&str>,
        body: Option<&Value>,
    ) -> HttpResponse {
        let mut req = HttpRequest::new(method, path);
        if let Some(token) = bearer {
            req = req.with_header("Authorization", format!("Bearer {token}"));
        }
        if let Some(body) = body {
            req = req.with_json_body(body);
        }
        handle_http_request(state, &req)
    }

    fn response_text(resp: &HttpResponse) -> String {
        String::from_utf8_lossy(&resp.body).into_owned()
    }

    #[test]
    fn http_federation_profile_heartbeat_and_task_queue() {
        let tmp = TempDir::new().unwrap();
        let state = test_hub_state(&tmp);
        let owner = Some("owner-tok-secret");
        let peer = Some("peer-tok-secret");

        let mint = |label: &str| -> String {
            let resp = http_call(
                &state,
                "POST",
                "/api/v1/nodes/enroll-token",
                owner,
                Some(&json!({ "label": label })),
            );
            resp.json_value().unwrap()["code"]
                .as_str()
                .unwrap()
                .to_string()
        };
        let enroll =
            |body: Value| http_call(&state, "POST", "/api/v1/nodes/enroll", None, Some(&body));

        let bad_kind = enroll(json!({
            "code": mint("bad"), "node_id": "bad-kind", "display_name": "Bad",
            "hostname": "h", "os": "linux", "arch": "x86_64", "environment_kind": "toaster"
        }));
        assert_eq!(bad_kind.status, 400, "{}", response_text(&bad_kind));

        let enrolled = enroll(json!({
            "code": mint("fed"), "node_id": "fed-a", "display_name": "Fed A",
            "hostname": "h", "os": "linux", "arch": "x86_64",
            "environment_kind": "cloud-worker",
            "federated_subsystems": ["ferrowire", "FerroState", "ferrowire"]
        }));
        assert_eq!(enrolled.status, 200, "{}", response_text(&enrolled));
        let token = enrolled.json_value().unwrap()["node_token"]
            .as_str()
            .unwrap()
            .to_string();
        let token = Some(token.as_str());

        let listed = http_call(&state, "GET", "/api/v1/nodes", owner, None);
        let nodes = listed.json_value().unwrap()["nodes"]
            .as_array()
            .unwrap()
            .clone();
        let worker = nodes.iter().find(|n| n["node_id"] == "fed-a").unwrap();
        assert_eq!(worker["environment_kind"], "cloud-worker");
        assert_eq!(
            worker["federated_subsystems"],
            json!(["ferrowire", "ferrostate"])
        );
        let hub = nodes.iter().find(|n| n["role"] == "hub").unwrap();
        assert_eq!(
            hub["federated_subsystems"],
            json!([
                "ferrowire",
                "ferrostate",
                "ferrogate",
                "ferroloop",
                "ferrodeck"
            ])
        );

        // Heartbeat telemetry.
        let beat = http_call(
            &state,
            "POST",
            "/api/v1/nodes/fed-a/heartbeat",
            token,
            Some(
                &json!({ "status": "busy", "active_tasks": 2, "load_avg": 1.5, "capabilities": ["git"] }),
            ),
        );
        assert_eq!(beat.status, 200, "{}", response_text(&beat));
        let beat = beat.json_value().unwrap();
        assert_eq!(beat["status"], "online");
        assert_eq!(beat["reported_status"], "busy");
        assert_eq!(beat["active_tasks"], 2);
        assert_eq!(beat["load_avg"], 1.5);
        for bad in [
            json!({ "status": "sleeping" }),
            json!({ "load_avg": -1 }),
            json!({ "active_tasks": -3 }),
            json!({ "environment_kind": "toaster" }),
        ] {
            let resp = http_call(
                &state,
                "POST",
                "/api/v1/nodes/fed-a/heartbeat",
                token,
                Some(&bad),
            );
            assert_eq!(resp.status, 400, "{bad}: {}", response_text(&resp));
        }

        // Dispatch is owner only.
        let task_body = json!({ "kind": "shell", "command": "cargo test", "project": "ferroloop" });
        let dispatch = |bearer: Option<&str>, node: &str, body: &Value| {
            http_call(
                &state,
                "POST",
                &format!("/api/v1/nodes/{node}/dispatch"),
                bearer,
                Some(body),
            )
        };
        assert_eq!(dispatch(None, "fed-a", &task_body).status, 401);
        assert_eq!(dispatch(token, "fed-a", &task_body).status, 401);
        assert_eq!(dispatch(peer, "fed-a", &task_body).status, 403);
        assert_eq!(dispatch(owner, "nobody", &task_body).status, 404);
        assert_eq!(
            dispatch(owner, "fed-a", &json!({ "command": "  " })).status,
            400
        );
        assert_eq!(
            dispatch(owner, "fed-a", &json!({ "command": 5 })).status,
            400
        );
        let hub_id = hub["node_id"].as_str().unwrap();
        assert_eq!(dispatch(owner, hub_id, &task_body).status, 400);
        let queued = dispatch(owner, "fed-a", &task_body);
        assert_eq!(queued.status, 201, "{}", response_text(&queued));
        let task = queued.json_value().unwrap()["task"].clone();
        assert_eq!(task["status"], "queued");
        assert_eq!(task["command"], "cargo test");
        let task_id = task["task_id"].as_str().unwrap().to_string();

        // Listing: owner and the node's own token only.
        let list = |bearer: Option<&str>, node: &str| {
            http_call(
                &state,
                "GET",
                &format!("/api/v1/nodes/{node}/tasks"),
                bearer,
                None,
            )
        };
        assert_eq!(list(owner, "fed-a").status, 200);
        let own = list(token, "fed-a");
        assert_eq!(
            own.json_value().unwrap()["tasks"][0]["task_id"],
            task_id.as_str()
        );
        assert_eq!(list(peer, "fed-a").status, 403);
        assert_eq!(list(None, "fed-a").status, 401);
        assert_eq!(list(owner, "nobody").status, 404);

        // A different worker's token cannot touch this node's queue.
        let other = enroll(json!({
            "code": mint("other"), "node_id": "fed-b", "display_name": "Fed B",
            "hostname": "h", "os": "linux", "arch": "x86_64"
        }));
        let other_token = other.json_value().unwrap()["node_token"]
            .as_str()
            .unwrap()
            .to_string();
        assert_eq!(list(Some(other_token.as_str()), "fed-a").status, 401);

        // Results.
        let result_path = format!("/api/v1/nodes/fed-a/tasks/{task_id}/result");
        let post_result = |bearer: Option<&str>, path: &str, body: Value| {
            http_call(&state, "POST", path, bearer, Some(&body))
        };
        assert_eq!(
            post_result(
                Some(other_token.as_str()),
                &result_path,
                json!({ "status": "running" })
            )
            .status,
            401
        );
        assert_eq!(
            post_result(token, &result_path, json!({ "status": "queued" })).status,
            400
        );
        assert_eq!(
            post_result(
                token,
                "/api/v1/nodes/fed-a/tasks/t-nope/result",
                json!({ "status": "running" })
            )
            .status,
            404
        );
        let running = post_result(
            token,
            &result_path,
            json!({ "status": "running", "output": "start" }),
        );
        assert_eq!(running.status, 200, "{}", response_text(&running));
        let done = post_result(
            token,
            &result_path,
            json!({ "status": "completed", "output": "ok", "exit_code": 0 }),
        );
        assert_eq!(done.status, 200, "{}", response_text(&done));
        let done = done.json_value().unwrap()["task"].clone();
        assert_eq!(
            (done["status"].as_str(), done["output"].as_str()),
            (Some("completed"), Some("ok"))
        );
        assert_eq!(done["exit_code"], 0);
        assert_eq!(
            post_result(owner, &result_path, json!({ "status": "failed" })).status,
            409
        );

        // A revoked node's token loses the queue.
        assert_eq!(
            http_call(&state, "DELETE", "/api/v1/nodes/fed-a", owner, None).status,
            200
        );
        assert_eq!(list(token, "fed-a").status, 401);
        assert_eq!(dispatch(owner, "fed-a", &task_body).status, 403);
    }

    #[test]
    fn http_heartbeat_telemetry_is_only_taken_from_the_owner_or_the_node_itself() {
        let tmp = TempDir::new().unwrap();
        let state = test_hub_state(&tmp);
        let owner = Some("owner-tok-secret");
        let peer = Some("peer-tok-secret");
        let code = http_call(
            &state,
            "POST",
            "/api/v1/nodes/enroll-token",
            owner,
            Some(&json!({ "label": "hb" })),
        )
        .json_value()
        .unwrap()["code"]
            .as_str()
            .unwrap()
            .to_string();
        let enrolled = http_call(
            &state,
            "POST",
            "/api/v1/nodes/enroll",
            None,
            Some(&json!({
                "code": code, "node_id": "hb-a", "display_name": "HB A",
                "hostname": "h", "os": "linux", "arch": "x86_64",
                "environment_kind": "cloud-worker", "federated_subsystems": ["ferrowire"]
            })),
        );
        assert_eq!(enrolled.status, 200, "{}", response_text(&enrolled));
        let token = enrolled.json_value().unwrap()["node_token"]
            .as_str()
            .unwrap()
            .to_string();
        let beat = |bearer: Option<&str>, body: Value| {
            let resp = http_call(
                &state,
                "POST",
                "/api/v1/nodes/hb-a/heartbeat",
                bearer,
                Some(&body),
            );
            assert_eq!(resp.status, 200, "{}", response_text(&resp));
            resp.json_value().unwrap()
        };
        let node_row = || {
            let listed = http_call(&state, "GET", "/api/v1/nodes", owner, None);
            let nodes = listed.json_value().unwrap()["nodes"].clone();
            nodes
                .as_array()
                .unwrap()
                .iter()
                .find(|n| n["node_id"] == "hb-a")
                .unwrap()
                .clone()
        };
        let telemetry = json!({
            "status": "busy", "active_tasks": 2, "load_avg": 1.5,
            "environment_kind": "linux-worker", "federated_subsystems": ["ferrostate"],
            "capabilities": ["gpu"], "labels": ["rack-1"]
        });
        let own = beat(Some(token.as_str()), telemetry.clone());
        assert_eq!(own["reported_status"], "busy");
        let before = node_row();
        assert_eq!(before["environment_kind"], "linux-worker");
        assert_eq!(before["federated_subsystems"], json!(["ferrostate"]));
        assert_eq!(before["capabilities"], json!(["gpu"]));
        assert_eq!(before["labels"], json!(["rack-1"]));

        // A peer's heartbeat keeps the node alive and changes nothing it reports.
        std::thread::sleep(Duration::from_millis(20));
        let forged = json!({
            "status": "draining", "active_tasks": 9, "load_avg": 8.0,
            "environment_kind": "ai-lab", "federated_subsystems": ["ferrodeck"],
            "capabilities": ["forged"], "labels": ["forged"]
        });
        let by_peer = beat(peer, forged.clone());
        assert!(
            by_peer["last_seen_at_ms"].as_u64() > before["last_seen_at_ms"].as_u64(),
            "a peer heartbeat must still count as liveness"
        );
        let after = node_row();
        for field in [
            "reported_status",
            "active_tasks",
            "load_avg",
            "environment_kind",
            "federated_subsystems",
            "capabilities",
            "labels",
        ] {
            assert_eq!(after[field], before[field], "{field}");
        }

        // The owner may set them.
        let by_owner = beat(owner, forged);
        assert_eq!(by_owner["reported_status"], "draining");
        let after = node_row();
        assert_eq!(
            (after["active_tasks"].clone(), after["load_avg"].clone()),
            (json!(9), json!(8.0))
        );
        assert_eq!(after["environment_kind"], "ai-lab");
        assert_eq!(after["federated_subsystems"], json!(["ferrodeck"]));
        assert_eq!(after["capabilities"], json!(["forged"]));
        assert_eq!(after["labels"], json!(["forged"]));

        // The node's own bearer sets them too.
        beat(
            Some(token.as_str()),
            json!({ "capabilities": ["gpu", "cpu"], "labels": ["rack-2"] }),
        );
        let after = node_row();
        assert_eq!(after["capabilities"], json!(["gpu", "cpu"]));
        assert_eq!(after["labels"], json!(["rack-2"]));
    }

    #[test]
    fn http_runtime_matrix_and_probe() {
        let tmp = TempDir::new().unwrap();
        let state = test_hub_state(&tmp);
        let owner = Some("owner-tok-secret");
        let peer = Some("peer-tok-secret");

        assert_eq!(
            http_call(&state, "GET", "/api/v1/runtimes/matrix", None, None).status,
            401
        );
        // Probing spawns CLIs, so it is owner only for GET as well as POST.
        assert_eq!(
            http_call(&state, "GET", "/api/v1/runtimes/matrix", peer, None).status,
            403
        );
        let matrix = http_call(&state, "GET", "/api/v1/runtimes/matrix", owner, None);
        assert_eq!(matrix.status, 200, "{}", response_text(&matrix));
        let matrix = matrix.json_value().unwrap();
        let names: Vec<_> = matrix["cli_runtimes"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| r["name"].as_str().unwrap().to_string())
            .collect();
        assert_eq!(names, ["claude", "codex", "grok", "agy", "muse"]);
        assert_eq!(matrix["vault_providers"].as_array().unwrap().len(), 6);
        // The registered vendor catalog rides along, sorted by id.
        let vendors: Vec<_> = matrix["vendors"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v["id"].as_str().unwrap().to_string())
            .collect();
        assert!(vendors.windows(2).all(|w| w[0] < w[1]), "{vendors:?}");
        assert!(vendors.iter().any(|v| v == "kimi-api"), "{vendors:?}");
        assert!(
            matrix["vault_providers"]
                .as_array()
                .unwrap()
                .iter()
                .all(|p| p["status"] == "missing")
        );
        let engines: Vec<_> = matrix["local_engines"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| e["name"].as_str().unwrap().to_string())
            .collect();
        assert_eq!(
            engines,
            ["ollama", "lemonade-8000", "lemonade-8097", "lemonade-13305"]
        );

        // Provision one secret; the matrix reports it and never the value.
        let set = http_call(
            &state,
            "POST",
            "/api/v1/gate/secrets",
            owner,
            Some(&json!({ "name": "OPENAI_API_KEY", "value": "sk-matrix-secret-value" })),
        );
        assert_eq!(set.status, 200, "{}", response_text(&set));
        let probe = http_call(
            &state,
            "POST",
            "/api/v1/runtimes/probe",
            owner,
            Some(&json!({ "target": "vault" })),
        );
        assert_eq!(probe.status, 200, "{}", response_text(&probe));
        assert!(!response_text(&probe).contains("sk-matrix-secret-value"));
        let probe = probe.json_value().unwrap();
        assert!(probe["cli_runtimes"].as_array().unwrap().is_empty());
        assert!(probe["local_engines"].as_array().unwrap().is_empty());
        let openai = probe["vault_providers"]
            .as_array()
            .unwrap()
            .iter()
            .find(|p| p["provider"] == "openai")
            .unwrap();
        assert_eq!(openai["status"], "ready");

        assert_eq!(
            http_call(&state, "POST", "/api/v1/runtimes/probe", peer, None).status,
            403
        );
        assert_eq!(
            http_call(&state, "POST", "/api/v1/runtimes/probe", None, None).status,
            401
        );
        for bad in [json!({ "target": "bogus" }), json!({ "target": 5 })] {
            let resp = http_call(&state, "POST", "/api/v1/runtimes/probe", owner, Some(&bad));
            assert_eq!(resp.status, 400, "{}", response_text(&resp));
        }
    }

    #[test]
    fn a_hub_with_a_home_override_never_searches_the_host_path_for_cli_runtimes() {
        let tmp = TempDir::new().unwrap();
        let state = test_hub_state(&tmp);
        let Ok(inputs) = runtime_matrix::gather_inputs(&state) else {
            panic!("the probe inputs of a fresh hub");
        };
        assert_eq!(inputs.path_env, "");
        assert_eq!(inputs.home.as_deref(), Some(tmp.path()));
    }

    #[test]
    fn http_runtime_matrix_get_does_not_create_the_vault_key() {
        let tmp = TempDir::new().unwrap();
        let state = test_hub_state(&tmp);
        let key = fl_gate::resolve_master_key_path(Some(tmp.path()));
        assert!(!key.exists());
        let matrix = http_call(
            &state,
            "GET",
            "/api/v1/runtimes/matrix",
            Some("owner-tok-secret"),
            None,
        );
        assert_eq!(matrix.status, 200, "{}", response_text(&matrix));
        assert!(!key.exists(), "a read created the vault master key");
    }

    #[test]
    fn http_nodes_enrollment_heartbeat_and_revoke() {
        let tmp = TempDir::new().unwrap();
        let state = test_hub_state(&tmp);
        let owner = Some("owner-tok-secret");
        let peer = Some("peer-tok-secret");

        let unauth = http_call(&state, "GET", "/api/v1/nodes", None, None);
        assert_eq!(unauth.status, 401, "{}", response_text(&unauth));

        let owner_list = http_call(&state, "GET", "/api/v1/nodes", owner, None);
        assert_eq!(owner_list.status, 200, "{}", response_text(&owner_list));
        let owner_raw = response_text(&owner_list);
        assert!(!owner_raw.contains("token_hash"), "{owner_raw}");
        let owner_json = owner_list.json_value().unwrap();
        let hub = owner_json["nodes"]
            .as_array()
            .unwrap()
            .iter()
            .find(|node| node["role"].as_str() == Some("hub"))
            .expect("hub node");
        assert_eq!(hub["status"], "online");
        assert_eq!(
            hub["listen_addr"].as_str(),
            Some(state.config.listen.as_str())
        );
        assert_eq!(hub["hostname"], local_hostname());
        assert_eq!(hub["os"], std::env::consts::OS);
        assert_eq!(hub["arch"], std::env::consts::ARCH);
        assert!(hub["capabilities"].is_array());
        let hub_id = hub["node_id"].as_str().unwrap().to_string();
        assert_eq!(owner_json["nodes"].as_array().unwrap().len(), 1);

        let hub_code_resp = http_call(&state, "POST", "/api/v1/nodes/enroll-token", owner, None);
        assert_eq!(
            hub_code_resp.status,
            200,
            "{}",
            response_text(&hub_code_resp)
        );
        let hub_code = hub_code_resp.json_value().unwrap()["code"]
            .as_str()
            .unwrap()
            .to_string();
        let over_hub = http_call(
            &state,
            "POST",
            "/api/v1/nodes/enroll",
            None,
            Some(&json!({
                "code": hub_code,
                "node_id": hub_id,
                "display_name": "Not the hub",
                "hostname": "worker-host",
                "os": "linux",
                "arch": "x86_64"
            })),
        );
        assert_eq!(over_hub.status, 400, "{}", response_text(&over_hub));
        let spare_after_hub = http_call(
            &state,
            "POST",
            "/api/v1/nodes/enroll",
            None,
            Some(&json!({
                "code": hub_code,
                "node_id": "worker-after-hub",
                "display_name": "After Hub",
                "hostname": "worker-host",
                "os": "linux",
                "arch": "x86_64"
            })),
        );
        assert_eq!(
            spare_after_hub.status,
            200,
            "{}",
            response_text(&spare_after_hub)
        );

        let peer_list = http_call(&state, "GET", "/api/v1/nodes", peer, None);
        assert_eq!(peer_list.status, 200, "{}", response_text(&peer_list));

        let peer_mint = http_call(
            &state,
            "POST",
            "/api/v1/nodes/enroll-token",
            peer,
            Some(&json!({ "label": "mac", "ttl_secs": 600 })),
        );
        assert_eq!(peer_mint.status, 403, "{}", response_text(&peer_mint));
        assert!(response_text(&peer_mint).contains("owner authority required"));

        let labeled = http_call(
            &state,
            "POST",
            "/api/v1/nodes/enroll-token",
            owner,
            Some(&json!({ "label": "mac", "ttl_secs": 600 })),
        );
        assert_eq!(labeled.status, 200, "{}", response_text(&labeled));
        let labeled_json = labeled.json_value().unwrap();
        let labeled_code = labeled_json["code"].as_str().unwrap().to_string();
        let join_command = labeled_json["join_command"].as_str().unwrap();
        assert!(join_command.contains("fl hub join"), "{join_command}");
        assert!(join_command.contains("--token"), "{join_command}");
        assert!(join_command.contains(&labeled_code), "{join_command}");
        assert!(join_command.contains("--label"), "{join_command}");

        let blank = http_call(&state, "POST", "/api/v1/nodes/enroll-token", owner, None);
        assert_eq!(blank.status, 200, "{}", response_text(&blank));
        let blank_json = blank.json_value().unwrap();
        assert_eq!(blank_json["ttl_secs"], 600);
        let blank_code = blank_json["code"].as_str().unwrap().to_string();

        let worker_body = json!({
            "code": blank_code,
            "node_id": "worker-a",
            "display_name": "Worker A",
            "hostname": "worker-host",
            "os": "linux",
            "arch": "x86_64",
            "listen_addr": null,
            "capabilities": ["git", "tmux"],
            "labels": ["bench"]
        });
        let enrolled = http_call(
            &state,
            "POST",
            "/api/v1/nodes/enroll",
            None,
            Some(&worker_body),
        );
        assert_eq!(enrolled.status, 200, "{}", response_text(&enrolled));
        let enrolled_json = enrolled.json_value().unwrap();
        assert_eq!(enrolled_json["node_id"], "worker-a");
        assert_eq!(
            enrolled_json["hub_url"],
            format!("http://{}", state.config.listen)
        );
        let node_token = enrolled_json["node_token"].as_str().unwrap().to_string();
        assert!(!node_token.is_empty());

        let again = http_call(
            &state,
            "POST",
            "/api/v1/nodes/enroll",
            None,
            Some(&worker_body),
        );
        assert_eq!(again.status, 409, "{}", response_text(&again));
        assert!(response_text(&again).contains("already used"));

        let listed = http_call(&state, "GET", "/api/v1/nodes", owner, None);
        assert_eq!(listed.status, 200, "{}", response_text(&listed));
        assert!(!response_text(&listed).contains("token_hash"));
        let listed_nodes = listed.json_value().unwrap()["nodes"]
            .as_array()
            .unwrap()
            .clone();
        assert!(listed_nodes.iter().any(|node| node["node_id"] == hub_id));
        let worker = listed_nodes
            .iter()
            .find(|node| node["node_id"] == "worker-a")
            .expect("enrolled worker");
        assert_eq!(worker["capabilities"], json!(["git", "tmux"]));

        let node_get = http_call(
            &state,
            "GET",
            "/api/v1/nodes",
            Some(node_token.as_str()),
            None,
        );
        assert_eq!(node_get.status, 401, "{}", response_text(&node_get));

        let beat = http_call(
            &state,
            "POST",
            "/api/v1/nodes/worker-a/heartbeat",
            Some(node_token.as_str()),
            Some(&json!({ "capabilities": ["muse"] })),
        );
        assert_eq!(beat.status, 200, "{}", response_text(&beat));
        let beat_json = beat.json_value().unwrap();
        assert_eq!(beat_json["node_id"], "worker-a");
        assert_eq!(beat_json["status"], "online");
        assert!(beat_json["last_seen_at_ms"].as_u64().unwrap() > 0);

        let owner_beat = http_call(
            &state,
            "POST",
            "/api/v1/nodes/worker-a/heartbeat",
            owner,
            None,
        );
        assert_eq!(owner_beat.status, 200, "{}", response_text(&owner_beat));
        let peer_beat = http_call(
            &state,
            "POST",
            "/api/v1/nodes/worker-a/heartbeat",
            peer,
            None,
        );
        assert_eq!(peer_beat.status, 200, "{}", response_text(&peer_beat));

        let missing_beat = http_call(
            &state,
            "POST",
            "/api/v1/nodes/missing-node/heartbeat",
            owner,
            None,
        );
        assert_eq!(missing_beat.status, 404, "{}", response_text(&missing_beat));

        let after_beat = http_call(&state, "GET", "/api/v1/nodes", owner, None);
        let after_nodes = after_beat.json_value().unwrap()["nodes"]
            .as_array()
            .unwrap()
            .clone();
        let worker = after_nodes
            .iter()
            .find(|node| node["node_id"] == "worker-a")
            .expect("worker after heartbeat");
        assert_eq!(worker["capabilities"], json!(["muse"]));

        let wrong = http_call(
            &state,
            "POST",
            "/api/v1/nodes/worker-a/heartbeat",
            Some("not-the-token"),
            None,
        );
        assert_eq!(wrong.status, 401, "{}", response_text(&wrong));

        let deny_hub = http_call(
            &state,
            "DELETE",
            &format!("/api/v1/nodes/{hub_id}"),
            owner,
            None,
        );
        assert_eq!(deny_hub.status, 400, "{}", response_text(&deny_hub));
        assert!(response_text(&deny_hub).contains("hub"));
        let still = http_call(&state, "GET", "/api/v1/nodes", owner, None);
        let still_nodes = still.json_value().unwrap()["nodes"]
            .as_array()
            .unwrap()
            .clone();
        assert!(still_nodes.iter().any(|node| node["node_id"] == hub_id));

        let removed = http_call(&state, "DELETE", "/api/v1/nodes/worker-a", owner, None);
        assert_eq!(removed.status, 200, "{}", response_text(&removed));
        let removed_json = removed.json_value().unwrap();
        assert_eq!(removed_json["revoked"], true);
        assert_eq!(removed_json["node_id"], "worker-a");
        let hidden = http_call(&state, "GET", "/api/v1/nodes", owner, None);
        let hidden_nodes = hidden.json_value().unwrap()["nodes"]
            .as_array()
            .unwrap()
            .clone();
        assert!(
            hidden_nodes
                .iter()
                .all(|node| node["node_id"] != "worker-a")
        );
        assert!(hidden_nodes.iter().any(|node| node["node_id"] == hub_id));

        let revoked_beat = http_call(
            &state,
            "POST",
            "/api/v1/nodes/worker-a/heartbeat",
            Some(node_token.as_str()),
            None,
        );
        assert_eq!(revoked_beat.status, 403, "{}", response_text(&revoked_beat));
        assert!(response_text(&revoked_beat).contains("revoked"));

        let second_body = json!({
            "code": labeled_code,
            "node_id": "worker-b",
            "display_name": "Worker B",
            "hostname": "other-host",
            "os": "linux",
            "arch": "aarch64",
            "capabilities": ["git"],
            "labels": ["edge"]
        });
        let second = http_call(
            &state,
            "POST",
            "/api/v1/nodes/enroll",
            None,
            Some(&second_body),
        );
        assert_eq!(second.status, 200, "{}", response_text(&second));
        let peer_delete = http_call(&state, "DELETE", "/api/v1/nodes/worker-b", peer, None);
        assert_eq!(peer_delete.status, 403, "{}", response_text(&peer_delete));
        assert!(response_text(&peer_delete).contains("owner authority required"));
        let kept = http_call(&state, "GET", "/api/v1/nodes", owner, None);
        let kept_nodes = kept.json_value().unwrap()["nodes"]
            .as_array()
            .unwrap()
            .clone();
        assert!(kept_nodes.iter().any(|node| node["node_id"] == "worker-b"));

        let expired_code = {
            let store = state.open_store().unwrap();
            mint_enroll_token(&store, None, 60, "http://127.0.0.1:9", 0)
                .unwrap()
                .code
        };
        let expired_body = json!({
            "code": expired_code,
            "node_id": "worker-expired",
            "display_name": "Expired",
            "hostname": "old-host",
            "os": "linux",
            "arch": "x86_64"
        });
        let expired = http_call(
            &state,
            "POST",
            "/api/v1/nodes/enroll",
            None,
            Some(&expired_body),
        );
        assert_eq!(expired.status, 401, "{}", response_text(&expired));
        assert!(response_text(&expired).contains("expired"));

        let wrong_code = http_call(
            &state,
            "POST",
            "/api/v1/nodes/enroll",
            None,
            Some(&json!({
                "code": "not-a-real-code",
                "node_id": "worker-bad-code",
                "display_name": "Bad Code",
                "hostname": "worker-host",
                "os": "linux",
                "arch": "x86_64"
            })),
        );
        assert_eq!(wrong_code.status, 401, "{}", response_text(&wrong_code));
        assert!(response_text(&wrong_code).contains("invalid"));
    }

    #[test]
    fn http_enroll_local_hostname_before_get_rejects_and_keeps_code() {
        let tmp = TempDir::new().unwrap();
        let state = test_hub_state(&tmp);
        let owner = Some("owner-tok-secret");
        let minted = http_call(&state, "POST", "/api/v1/nodes/enroll-token", owner, None);
        assert_eq!(minted.status, 200, "{}", response_text(&minted));
        let code = minted.json_value().unwrap()["code"]
            .as_str()
            .unwrap()
            .to_string();
        let host_id = local_hostname();
        let rejected = http_call(
            &state,
            "POST",
            "/api/v1/nodes/enroll",
            None,
            Some(&json!({
                "code": code,
                "node_id": host_id,
                "display_name": "Taken Host",
                "hostname": "worker-host",
                "os": "linux",
                "arch": "x86_64"
            })),
        );
        assert_eq!(rejected.status, 400, "{}", response_text(&rejected));

        let spare_id = if host_id.eq_ignore_ascii_case("worker-after-host") {
            "worker-after-host-b"
        } else {
            "worker-after-host"
        };
        let enrolled = http_call(
            &state,
            "POST",
            "/api/v1/nodes/enroll",
            None,
            Some(&json!({
                "code": code,
                "node_id": spare_id,
                "display_name": "Spare Worker",
                "hostname": "worker-host",
                "os": "linux",
                "arch": "x86_64"
            })),
        );
        assert_eq!(enrolled.status, 200, "{}", response_text(&enrolled));

        let listed = http_call(&state, "GET", "/api/v1/nodes", owner, None);
        assert_eq!(listed.status, 200, "{}", response_text(&listed));
        let nodes = listed.json_value().unwrap()["nodes"]
            .as_array()
            .unwrap()
            .clone();
        assert!(nodes.iter().any(|node| node["role"] == "hub"));
    }

    // ---- Track 1 session control: interrupt, model, bulk-action, commands -----------------

    /// Add `route` for `persona` to the route table under `home` (keeps earlier entries).
    fn install_route(home: &std::path::Path, persona: &str, route: fl_wire::identity::VendorRoute) {
        use fl_core::at::At;
        use fl_wire::identity::RouteTable;

        if let fl_wire::identity::VendorRoute::Agy {
            conversation_id, ..
        } = &route
        {
            crate::latency_tests::write_agy_identity(home, conversation_id, persona);
        }
        let path = home.join(".cache").join("agent-bus").join("routes.json");
        let mut routes = RouteTable::load(Some(&path));
        routes.upsert(persona, route, At::from_unix_millis(1));
        routes.save(Some(&path)).unwrap();
    }

    fn muse_route(session_id: &str, tmux_target: Option<&str>) -> fl_wire::identity::VendorRoute {
        fl_wire::identity::VendorRoute::Muse {
            session_id: session_id.into(),
            cwd: None,
            tmux_target: tmux_target.map(str::to_string),
            tmux_pane: None,
        }
    }

    fn webhook_route(socket: &std::path::Path) -> fl_wire::identity::VendorRoute {
        fl_wire::identity::VendorRoute::Webhook {
            socket_path: socket.to_path_buf(),
        }
    }

    fn call(state: &HubState, method: &str, path: &str, token: &str, body: &Value) -> HttpResponse {
        handle_http_request(state, &authed(method, path, token, body))
    }

    const OWNER: &str = "owner-tok-secret";
    const PEER: &str = "peer-tok-secret";

    fn error_text(resp: &HttpResponse) -> String {
        resp.json_value().unwrap()["error"]
            .as_str()
            .unwrap_or_default()
            .to_string()
    }

    #[test]
    fn interrupt_endpoint_gates_resolves_and_reports_the_method() {
        // The route names a tmux pane; holding the fake keeps any pane call out of other tests.
        let _lock = TMUX_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let tmp = TempDir::new().unwrap();
        let state = test_hub_state(&tmp);
        let tmux = FakeTmux::install(tmp.path());
        install_route(tmp.path(), "ada", muse_route("ms-ada", Some("muse:ada")));
        let url = "/api/v1/sessions/ada/interrupt";

        let unauth = handle_http_request(
            &state,
            &HttpRequest::new("POST", url).with_json_body(&json!({})),
        );
        assert_eq!(unauth.status, 401);

        let unknown = call(
            &state,
            "POST",
            "/api/v1/sessions/nobody/interrupt",
            OWNER,
            &json!({}),
        );
        assert_eq!(unknown.status, 404, "{}", error_text(&unknown));

        // Mark the session busy, so the interrupt has a flag to clear.
        state.mark_session_in_flight_from_turns("ms-ada", &[]);
        assert!(state.is_session_busy_from_turns("ms-ada", &[]));
        let mut frames = state.subscribe();

        let ok = call(&state, "POST", url, OWNER, &json!({ "reason": "stuck" }));
        assert_eq!(ok.status, 200, "{}", error_text(&ok));
        assert_eq!(
            ok.json_value().unwrap(),
            json!({
                "session_id": "ms-ada",
                "interrupted": true,
                "vendor": "muse",
                "method": "noop-test",
            })
        );
        assert!(!state.is_session_busy_from_turns("ms-ada", &[]));
        let frame = frames.try_recv().unwrap();
        assert_eq!(
            (frame.channel.as_str(), frame.event.as_str()),
            ("sessions", "session.interrupted")
        );
        assert_eq!(frame.data["reason"], "stuck");
        assert_eq!(frame.data["persona"], "ada");

        // `{}`, an empty body, a null reason and the canonical id all work.
        for (token, target, req_body) in [
            (OWNER, "ada", Some(json!({}))),
            (OWNER, "ms-ada", None),
            (OWNER, "ada", Some(json!({ "reason": null }))),
        ] {
            let mut req = HttpRequest::new("POST", format!("/api/v1/sessions/{target}/interrupt"))
                .with_header("Authorization", format!("Bearer {token}"));
            if let Some(b) = &req_body {
                req = req.with_json_body(b);
            }
            let resp = handle_http_request(&state, &req);
            assert_eq!(resp.status, 200, "{target}: {}", error_text(&resp));
            assert_eq!(resp.json_value().unwrap()["session_id"], "ms-ada");
        }

        let bad_reason = call(&state, "POST", url, OWNER, &json!({ "reason": 7 }));
        assert_eq!(bad_reason.status, 400);
        let bad_body = handle_http_request(
            &state,
            &HttpRequest::new("POST", url)
                .with_header("Authorization", "Bearer owner-tok-secret")
                .with_body(b"{nope".to_vec()),
        );
        assert_eq!(bad_body.status, 400);
        // The pre-delivery check asks tmux whether the route's pane exists (`display-message`,
        // or `list-panes`, a read); nothing is typed into it.
        let log = tmux.log();
        assert!(
            log.lines()
                .all(|l| l.starts_with("display-message ") || l.starts_with("list-panes ")),
            "an interrupt types nothing into the pane: {log}"
        );
    }

    #[test]
    fn interrupt_and_model_are_owner_only_and_a_peer_changes_nothing() {
        // The Owner's `/model` call is typed into the route's pane, so this test owns the
        // process-wide fake tmux for its whole run.
        let _lock = TMUX_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let tmp = TempDir::new().unwrap();
        let state = test_hub_state(&tmp);
        let tmux = FakeTmux::install(tmp.path());
        install_route(tmp.path(), "ada", muse_route("ms-ada", Some("muse:ada")));
        // A busy session, so an accepted interrupt would visibly clear the flag.
        state.mark_session_in_flight_from_turns("ms-ada", &[]);
        let mut frames = state.subscribe();

        // The gate runs before the body is parsed: a malformed or empty body is still a 403.
        for (path, body) in [
            ("/api/v1/sessions/ada/interrupt", json!({})),
            ("/api/v1/sessions/ada/interrupt", json!({ "reason": 7 })),
            ("/api/v1/sessions/ms-ada/interrupt", json!({})),
            (
                "/api/v1/sessions/ada/model",
                json!({ "model": "gpt-6-sol" }),
            ),
            ("/api/v1/sessions/ada/model", json!({})),
            ("/api/v1/sessions/nobody/model", json!({ "model": "x" })),
            ("/api/v1/sessions/nobody/interrupt", json!({})),
        ] {
            let resp = call(&state, "POST", path, PEER, &body);
            assert_eq!(resp.status, 403, "{path}: {}", resp.json_value().unwrap());
            assert!(error_text(&resp).contains("Owner"), "{path}");
        }
        let raw = handle_http_request(
            &state,
            &HttpRequest::new("POST", "/api/v1/sessions/ada/model")
                .with_header("Authorization", format!("Bearer {PEER}"))
                .with_body(b"{nope".to_vec()),
        );
        assert_eq!(raw.status, 403);

        // No side effect: the session is still busy, nothing was broadcast, no model stored.
        assert!(state.is_session_busy_from_turns("ms-ada", &[]));
        assert!(
            frames.try_recv().is_err(),
            "a rejected call must broadcast nothing"
        );
        for key in ["ms-ada", "ada", "nobody"] {
            assert!(state.session_model_override(key).is_none(), "{key}");
        }
        assert_eq!(
            tmux.log(),
            "",
            "a rejected call must not reach the pane: {}",
            tmux.log()
        );

        // The Owner still can.
        let ok = call(
            &state,
            "POST",
            "/api/v1/sessions/ada/interrupt",
            OWNER,
            &json!({}),
        );
        assert_eq!(ok.status, 200, "{}", error_text(&ok));
        assert!(!state.is_session_busy_from_turns("ms-ada", &[]));
        assert_eq!(tmux.log(), "", "an interrupt types nothing into the pane");
        let ok = call(
            &state,
            "POST",
            "/api/v1/sessions/ada/model",
            OWNER,
            &json!({ "model": "gpt-6-sol" }),
        );
        assert_eq!(ok.status, 200, "{}", error_text(&ok));
        assert!(state.session_model_override("ms-ada").is_none());
        // Muse's route is deferred without a proven terminal-only switch.
        assert_eq!(ok.json_value().unwrap()["live"]["status"], "deferred");
        assert_eq!(tmux.log(), "");
    }

    #[test]
    fn prompt_stays_callable_by_a_peer() {
        let tmp = TempDir::new().unwrap();
        let state = test_hub_state(&tmp);
        let resp = call(
            &state,
            "POST",
            "/api/v1/sessions/nobody/prompt",
            PEER,
            &json!({ "prompt": "hello" }),
        );
        assert_ne!(resp.status, 403, "{}", resp.json_value().unwrap());
        assert_ne!(resp.status, 401);
    }

    #[test]
    fn clear_and_reforge_are_owner_only_and_a_peer_changes_nothing() {
        use fl_core::agent::{AgentRole, RegisterAgentArgs};
        use fl_core::store::AgentRegistry;

        let tmp = TempDir::new().unwrap();
        let state = test_hub_state(&tmp);
        {
            let store = state.open_store().unwrap();
            store
                .register_agent(RegisterAgentArgs {
                    display_name: "Felicia".into(),
                    email: None,
                    project: "ferroloop".into(),
                    role: AgentRole::Assistant,
                    extra_areas: vec![],
                    create_area: true,
                    replace: true,
                    at: stamp::now(),
                    by: "owner".into(),
                })
                .unwrap();
        }
        let socket = tmp.path().join("felicia.sock");
        install_webhook_route(tmp.path(), "felicia", &socket);
        // The Owner's `clear` is one webhook line; its `reforge` is a reset line and a prompt.
        let lines = collect_webhook_lines(socket, 3);
        state.enqueue_session_prompt(
            "felicia",
            Some("felicia".into()),
            "queued prompt".into(),
            "queued prompt".into(),
            "owner".into(),
            Vec::new(),
        );
        state.set_session_model_override(
            "webhook-felicia",
            session_actions::ModelOverride::new("model-a".into(), None),
        );
        let mut frames = state.subscribe();

        // A Peer is refused in both modes, and with an unparsable body too: the gate comes
        // before the body is read.
        for body in [
            json!({ "mode": "clear" }),
            json!({ "mode": "clear_only" }),
            json!({ "mode": "reforge" }),
            json!({ "mode": "rehydrate" }),
            json!({ "mode": "wipe" }),
        ] {
            let resp = call(
                &state,
                "POST",
                "/api/v1/sessions/felicia/clear",
                PEER,
                &body,
            );
            assert_eq!(resp.status, 403, "{body}: {}", error_text(&resp));
            assert!(error_text(&resp).contains("Owner"), "{body}");
        }
        let raw = handle_http_request(
            &state,
            &HttpRequest::new("POST", "/api/v1/sessions/felicia/clear")
                .with_header("Authorization", format!("Bearer {PEER}"))
                .with_body(b"{nope".to_vec()),
        );
        assert_eq!(raw.status, 403);

        // Nothing changed: the queue and the model override are intact and nothing was broadcast.
        assert_eq!(state.session_queue("felicia").len(), 1);
        assert_eq!(
            state
                .session_model_override("webhook-felicia")
                .unwrap()
                .model,
            "model-a"
        );
        assert!(
            frames.try_recv().is_err(),
            "a rejected call must broadcast nothing"
        );

        // The Owner still can, in both modes.
        let cleared = call(
            &state,
            "POST",
            "/api/v1/sessions/felicia/clear",
            OWNER,
            &json!({ "mode": "clear" }),
        );
        assert_eq!(cleared.status, 200, "{}", error_text(&cleared));
        assert!(state.session_queue("felicia").is_empty());
        assert!(state.session_model_override("webhook-felicia").is_none());
        let reforged = api::with_hydrate_lock(|| {
            call(
                &state,
                "POST",
                "/api/v1/sessions/felicia/clear",
                OWNER,
                &json!({ "mode": "reforge" }),
            )
        });
        assert_eq!(reforged.status, 200, "{}", error_text(&reforged));
        assert_eq!(reforged.json_value().unwrap()["mode"], "reforge");

        // Only the Owner's two calls reached the route.
        let delivered = lines.join().unwrap();
        assert_eq!(delivered.len(), 3);
    }

    #[test]
    fn interrupt_accepts_a_single_explicit_native_route_without_a_pane() {
        use fl_wire::identity::{RouteTable, VendorRoute};
        let tmp = TempDir::new().unwrap();
        let state = test_hub_state(&tmp);
        let thread = "019df4e5-99d9-727b-926d-5b4c819270b7";
        let path = state.route_files().primary();
        let mut routes = RouteTable::load(Some(&path));
        routes.upsert_explicit(
            "ada",
            VendorRoute::codex(thread.into(), None),
            fl_core::at::At::from_unix_millis(1),
        );
        routes.save(Some(&path)).unwrap();
        let response = call(
            &state,
            "POST",
            &format!("/api/v1/sessions/{thread}/interrupt"),
            OWNER,
            &json!({}),
        );
        assert_eq!(response.status, 200, "{}", error_text(&response));
        assert_eq!(response.json_value().unwrap()["method"], "noop-test");
    }

    #[test]
    fn interrupt_cannot_follow_a_persona_to_another_thread_or_vendor() {
        use fl_wire::identity::{RouteTable, VendorRoute};
        let thread = "019df4e5-99d9-727b-926d-5b4c819270b7";
        for replacement in [
            VendorRoute::codex("019df4e5-99d9-727b-926d-5b4c819270b8".into(), None),
            VendorRoute::Agy {
                conversation_id: "conv-next".into(),
                ls_pid: None,
                ls_address: None,
                csrf_token: None,
                agentapi_exe: None,
            },
        ] {
            let tmp = TempDir::new().unwrap();
            let state = test_hub_state(&tmp);
            let path = state.route_files().primary();
            let mut routes = RouteTable::load(Some(&path));
            routes.upsert_explicit(
                "ada",
                VendorRoute::codex(thread.into(), None),
                fl_core::at::At::from_unix_millis(1),
            );
            routes.save(Some(&path)).unwrap();
            api::BEFORE_INTERRUPT_DISPATCH.with(|hook| {
                *hook.borrow_mut() = Some(Box::new(move || {
                    routes.upsert_explicit(
                        "ada",
                        replacement,
                        fl_core::at::At::from_unix_millis(2),
                    );
                    routes.save(Some(&path)).unwrap();
                }));
            });
            state.mark_session_in_flight_from_turns(thread, &[]);
            let mut frames = state.subscribe();
            let response = call(
                &state,
                "POST",
                "/api/v1/sessions/ada/interrupt",
                OWNER,
                &json!({}),
            );
            assert_eq!(response.status, 502, "{}", error_text(&response));
            assert!(state.is_session_busy_from_turns(thread, &[]));
            assert!(frames.try_recv().is_err());
        }
    }

    #[test]
    fn interrupt_must_not_downgrade_a_selected_generation_to_an_external_route() {
        use fl_wire::identity::{RouteTable, VendorRoute};
        let tmp = TempDir::new().unwrap();
        let state = test_hub_state(&tmp);
        let path = state.route_files().primary();
        let thread = "019df4e5-99d9-727b-926d-5b4c819270b7";
        let mut routes = RouteTable::default();
        let route = VendorRoute::codex(thread.into(), None);
        routes.upsert_explicit_with_meta(
            "ada",
            route.clone(),
            fl_core::at::At::from_unix_millis(1),
            Some(format!("{}:ada", route.canonical_vendor())),
            Some(uuid::Uuid::now_v7().to_string()),
            false,
        );
        assert!(
            routes
                .get("ada")
                .unwrap()
                .registered_hosted_launch("ada")
                .is_some()
        );
        routes.save(Some(&path)).unwrap();
        api::BEFORE_INTERRUPT_DISPATCH.with(|hook| {
            *hook.borrow_mut() = Some(Box::new(move || {
                let mut replacement = RouteTable::default();
                replacement.upsert_explicit("ada", route, fl_core::at::At::from_unix_millis(2));
                replacement.save(Some(&path)).unwrap();
            }));
        });
        let response = call(
            &state,
            "POST",
            &format!("/api/v1/sessions/{thread}/interrupt"),
            OWNER,
            &json!({}),
        );
        assert_eq!(response.status, 502, "{}", error_text(&response));
    }

    #[test]
    fn interrupt_rejects_a_hosted_registration_without_live_launch_proof() {
        use fl_wire::identity::{RouteTable, VendorRoute};
        let tmp = TempDir::new().unwrap();
        let state = test_hub_state(&tmp);
        let mut body = spin_up_body("ada");
        body["vendor"] = json!(ferrohost_codex_route_evidence::VENDOR_ID);
        let response = spin_up(&state, &body);
        assert_eq!(response.status, 200);
        let hosted = response.json_value().unwrap()["session_id"]
            .as_str()
            .unwrap()
            .to_owned();
        let thread = "019df4e5-99d9-727b-926d-5b4c819270b7";
        let generation = uuid::Uuid::now_v7().to_string();
        {
            let store = state.open_store().unwrap();
            let mut record = lifecycle::get_hosted_session_record(&*store, &hosted)
                .unwrap()
                .unwrap();
            record.hydration_generation = Some(generation.clone());
            record.vendor_session_id = Some(thread.into());
            record.runtime_spawned = true;
            lifecycle::persist_hosted_session(&*store, &record, "owner").unwrap();
        }
        let path = state.route_files().primary();
        let mut routes = RouteTable::load(Some(&path));
        routes.upsert_explicit_with_meta(
            "ada",
            VendorRoute::codex(thread.into(), None),
            fl_core::at::At::from_unix_millis(1),
            Some(hosted),
            Some(generation),
            false,
        );
        assert!(
            routes
                .get("ada")
                .unwrap()
                .registered_hosted_launch("ada")
                .is_some()
        );
        routes.save(Some(&path)).unwrap();
        let response = call(
            &state,
            "POST",
            "/api/v1/sessions/ada/interrupt",
            OWNER,
            &json!({}),
        );
        assert_eq!(response.status, 502, "{}", error_text(&response));
    }

    #[test]
    fn interrupt_requires_the_registered_native_launch_and_preserves_unresolved_work() {
        use fl_wire::identity::VendorRoute;
        let tmp = TempDir::new().unwrap();
        let state = test_hub_state(&tmp);
        let mut body = spin_up_body("ada");
        body["vendor"] = json!(ferrohost_codex_route_evidence::VENDOR_ID);
        assert_eq!(spin_up(&state, &body).status, 200);
        let thread = "019df4e5-99d9-727b-926d-5b4c819270b7";
        install_route(tmp.path(), "ada", VendorRoute::codex(thread.into(), None));
        state.mark_session_in_flight_from_turns(thread, &[]);
        let response = call(
            &state,
            "POST",
            &format!("/api/v1/sessions/{thread}/interrupt"),
            OWNER,
            &json!({}),
        );
        assert_eq!(response.status, 502, "{}", error_text(&response));
        assert!(state.is_session_busy_from_turns(thread, &[]));
    }

    #[test]
    fn interrupt_endpoint_is_502_when_the_route_cannot_be_interrupted() {
        use fl_wire::identity::VendorRoute;

        let tmp = TempDir::new().unwrap();
        let state = test_hub_state(&tmp);
        // A webhook route, a tmux vendor with no target, and a Claude route with no hosted pane.
        install_route(
            tmp.path(),
            "hook",
            webhook_route(&tmp.path().join("hook.sock")),
        );
        install_route(tmp.path(), "blind", muse_route("ms-blind", None));
        install_route(
            tmp.path(),
            "grace",
            VendorRoute::Claude {
                pid: 0,
                session_id: "cs-grace".into(),
                socket_path: tmp.path().join("grace.sock"),
                key_path: Some(tmp.path().join("grace.key")),
            },
        );
        for persona in ["hook", "blind", "grace"] {
            let resp = call(
                &state,
                "POST",
                &format!("/api/v1/sessions/{persona}/interrupt"),
                OWNER,
                &json!({}),
            );
            assert_eq!(resp.status, 502, "{persona}: {}", error_text(&resp));
            assert!(!error_text(&resp).is_empty(), "{persona}");
        }
    }

    #[test]
    fn interrupt_endpoint_uses_the_key_file_pane_of_a_claude_session_the_hub_does_not_host() {
        let _lock = TMUX_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let tmp = TempDir::new().unwrap();
        let state = test_hub_state(&tmp);
        let tmux = FakeTmux::install(tmp.path());
        let _listener = install_claude_tmux_route(tmp.path(), "felicity");
        let post = |persona: &str| {
            call(
                &state,
                "POST",
                &format!("/api/v1/sessions/{persona}/interrupt"),
                OWNER,
                &json!({}),
            )
        };

        // No hosted record, but the key file names a live pane: the interrupt has a target.
        let resp = post("felicity");
        assert_eq!(resp.status, 200, "{}", error_text(&resp));
        let data = resp.json_value().unwrap();
        assert_eq!(data["vendor"], "claude");
        assert_eq!(data["method"], "noop-test");
        assert!(
            tmux.log().contains("display-message -p -t %12"),
            "{}",
            tmux.log()
        );

        // A key file whose pane is a session name (not a `%n` pane id) or that is missing is
        // still a 502.
        fs::write(
            tmp.path().join("felicity.key"),
            json!({ "peerToken": "t", "tmux": "Felicity:@12" }).to_string(),
        )
        .unwrap();
        assert_eq!(post("felicity").status, 502);
        fs::remove_file(tmp.path().join("felicity.key")).unwrap();
        assert_eq!(post("felicity").status, 502);
    }

    #[test]
    fn interrupt_endpoint_finds_a_claude_pane_in_the_hosted_record_and_handles_antigravity() {
        use fl_wire::identity::VendorRoute;

        let tmp = TempDir::new().unwrap();
        let state = test_hub_state(&tmp);
        assert_eq!(spin_up(&state, &spin_up_body("felicity")).status, 200);
        install_route(
            tmp.path(),
            "felicity",
            VendorRoute::Claude {
                pid: 0,
                session_id: "cs-felicity".into(),
                socket_path: tmp.path().join("felicity.sock"),
                key_path: Some(tmp.path().join("felicity.key")),
            },
        );
        install_route(
            tmp.path(),
            "agy-1",
            VendorRoute::Agy {
                conversation_id: "conv-1".into(),
                ls_pid: None,
                ls_address: None,
                csrf_token: None,
                agentapi_exe: None,
            },
        );
        let claude = call(
            &state,
            "POST",
            "/api/v1/sessions/felicity/interrupt",
            OWNER,
            &json!({}),
        );
        assert_eq!(claude.status, 200, "{}", error_text(&claude));
        let claude = claude.json_value().unwrap();
        assert_eq!(claude["vendor"], "claude");
        assert_eq!(claude["method"], "noop-test");
        assert_eq!(claude["session_id"], "cs-felicity");

        let agy = call(
            &state,
            "POST",
            "/api/v1/sessions/agy-1/interrupt",
            OWNER,
            &json!({}),
        );
        assert_eq!(agy.status, 200, "{}", error_text(&agy));
        let agy = agy.json_value().unwrap();
        assert_eq!(agy["vendor"], "antigravity");
        assert_eq!(agy["method"], "noop-test");
        assert_eq!(agy["session_id"], "conv-1");
    }

    #[test]
    fn model_endpoint_validates_and_defers_unproven_webhook_delivery() {
        let tmp = TempDir::new().unwrap();
        let state = test_hub_state(&tmp);
        let socket = tmp.path().join("felicia.sock");
        install_route(tmp.path(), "felicia", webhook_route(&socket));
        let url = "/api/v1/sessions/felicia/model";

        let unauth = handle_http_request(
            &state,
            &HttpRequest::new("POST", url).with_json_body(&json!({ "model": "m" })),
        );
        assert_eq!(unauth.status, 401);

        let too_long = "m".repeat(129);
        for bad in [
            json!({}),
            json!({ "model": "" }),
            json!({ "model": "   " }),
            json!({ "model": "two\nlines" }),
            json!({ "model": "tab\there" }),
            json!({ "model": "esc\u{1b}[0m" }),
            json!({ "model": too_long }),
            json!({ "model": 5 }),
            json!({ "model": "ok", "thinking_level": "extreme" }),
            json!({ "model": "ok", "thinking_level": "" }),
            json!({ "model": "ok", "thinking_level": 3 }),
        ] {
            let resp = call(&state, "POST", url, OWNER, &bad);
            assert_eq!(resp.status, 400, "{bad}");
        }
        let unknown = call(
            &state,
            "POST",
            "/api/v1/sessions/nobody/model",
            OWNER,
            &json!({ "model": "gpt-6-sol" }),
        );
        assert_eq!(unknown.status, 404);
        // Nothing from the rejected requests was recorded.
        assert!(state.session_model_override("webhook-felicia").is_none());
        assert!(state.session_model_override("nobody").is_none());

        let mut frames = state.subscribe();
        let ok = call(
            &state,
            "POST",
            url,
            OWNER,
            &json!({ "model": "  claude-opus-5-5 ", "thinking_level": "HIGH" }),
        );
        assert_eq!(ok.status, 200, "{}", error_text(&ok));
        assert_eq!(
            ok.json_value().unwrap(),
            json!({
                "ok": true,
                "session_id": "webhook-felicia",
                "vendor": "webhook",
                "model": "claude-opus-5-5",
                "thinking_level": "high",
                "switched": false,
                "method": "override-only",
                "persisted": false,
                "record_id": null,
                "restart_applies": false,
                "live": {"status": "deferred", "mechanism": "override-only", "queued": false, "model_applied": false},
            })
        );
        assert!(frames.try_recv().is_err(), "no change was applied or saved");

        // A deferred, recordless choice must not show as selected after a refresh.
        let listed = call(&state, "GET", "/api/v1/sessions", OWNER, &json!({}));
        let sessions = listed.json_value().unwrap()["sessions"]
            .as_array()
            .unwrap()
            .clone();
        let felicia = sessions
            .iter()
            .find(|s| s["id"] == "webhook-felicia")
            .unwrap();
        assert_ne!(felicia["model"], "claude-opus-5-5");
        assert_ne!(felicia["thinking_level"], "high");
        assert!(state.session_model_override("webhook-felicia").is_none());

        // No thinking level is `null`, and the earlier level is not carried over. A Peer can
        // still read the list.
        let again = call(&state, "POST", url, OWNER, &json!({ "model": "gpt-6-sol" }));
        assert_eq!(again.status, 200);
        assert!(again.json_value().unwrap()["thinking_level"].is_null());
        let listed = call(&state, "GET", "/api/v1/sessions", PEER, &json!({}));
        let sessions = listed.json_value().unwrap()["sessions"]
            .as_array()
            .unwrap()
            .clone();
        let felicia = sessions
            .iter()
            .find(|s| s["id"] == "webhook-felicia")
            .unwrap();
        assert_ne!(felicia["model"], "gpt-6-sol");
    }

    #[test]
    fn model_store_open_failure_has_no_override_or_delivery() {
        let tmp = TempDir::new().unwrap();
        let mut state = test_hub_state(&tmp);
        install_route(
            tmp.path(),
            "ada",
            webhook_route(&tmp.path().join("ada.sock")),
        );
        let bad_store = tmp.path().join("store-is-a-directory");
        fs::create_dir_all(&bad_store).unwrap();
        state.config.store_path = bad_store;
        let result = call(
            &state,
            "POST",
            "/api/v1/sessions/ada/model",
            OWNER,
            &json!({"model":"new"}),
        );
        assert_eq!(result.status, 500);
        assert!(state.session_model_override("webhook-ada").is_none());
        assert!(state.session_model_override("ada").is_none());
    }

    #[test]
    fn model_write_failure_after_read_has_no_override_or_delivery() {
        use fl_wire::identity::VendorRoute;
        use std::os::unix::net::UnixListener;
        let tmp = TempDir::new().unwrap();
        let state = test_hub_state(&tmp);
        assert_eq!(spin_up(&state, &spin_up_body("ada")).status, 200);
        let socket = tmp.path().join("claude.sock");
        let listener = UnixListener::bind(&socket).unwrap();
        listener.set_nonblocking(true).unwrap();
        install_route(
            tmp.path(),
            "ada",
            VendorRoute::Claude {
                pid: 0,
                session_id: "cs-ada".into(),
                socket_path: socket,
                key_path: Some(tmp.path().join("missing")),
            },
        );
        let mut events = state.subscribe();
        let req = HttpRequest::new("POST", "/api/v1/sessions/ada/model")
            .with_json_body(&json!({"model":"new"}));
        let authority = auth::HubAuthority::Owner {
            login: "owner".into(),
        };
        let response = crate::api::handle_post_session_model_with(
            &state,
            &authority,
            "ada",
            &req,
            |store, keys, _, _, _| {
                assert!(
                    lifecycle::find_hosted_session(store, keys)
                        .unwrap()
                        .is_some()
                );
                Err(lifecycle::LifecycleError::Store(
                    "injected write failure".into(),
                ))
            },
            |_, _| panic!("must not dispatch after write failure"),
        );
        assert_eq!(response.status, 500);
        assert!(error_text(&response).contains("injected write failure"));
        assert!(state.session_model_override("ada").is_none());
        assert!(state.session_model_override("cs-ada").is_none());
        assert!(events.try_recv().is_err());
        assert_eq!(
            listener.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
        let list = call(&state, "GET", "/api/v1/hosted-sessions", OWNER, &json!({}));
        assert!(list.json_value().unwrap()["sessions"][0]["model"].is_null());
    }

    #[test]
    fn recordless_partial_model_delivery_does_not_claim_effort() {
        use fl_wire::identity::VendorRoute;
        let tmp = TempDir::new().unwrap();
        let state = test_hub_state(&tmp);
        install_route(
            tmp.path(),
            "ada",
            VendorRoute::Claude {
                pid: 0,
                session_id: "cs-ada".into(),
                socket_path: tmp.path().join("missing"),
                key_path: Some(tmp.path().join("missing")),
            },
        );
        let req = HttpRequest::new("POST", "/api/v1/sessions/ada/model")
            .with_json_body(&json!({"model":"sonnet", "thinking_level":"high"}));
        let authority = auth::HubAuthority::Owner {
            login: "owner".into(),
        };
        let mut commands = Vec::new();
        let response = crate::api::handle_post_session_model_with(
            &state,
            &authority,
            "ada",
            &req,
            lifecycle::set_hosted_session_model,
            |_, command| {
                commands.push(command.to_string());
                if commands.len() == 1 {
                    Ok(())
                } else {
                    Err("composer_occupied_by_non_wire_input: without sending keys".into())
                }
            },
        );
        assert_eq!(response.status, 200);
        let result = response.json_value().unwrap();
        assert_eq!(result["persisted"], false);
        assert_eq!(result["live"]["status"], "held");
        assert_eq!(result["live"]["queued"], false);
        assert_eq!(result["live"]["model_applied"], true);
        assert_eq!(commands, ["/model sonnet", "/effort high"]);
        let selected = state.session_model_override("cs-ada").unwrap();
        assert_eq!(selected.model, "sonnet");
        assert_eq!(selected.thinking_level, None);
        let listed = call(&state, "GET", "/api/v1/sessions", OWNER, &json!({}));
        let sessions = listed.json_value().unwrap()["sessions"]
            .as_array()
            .unwrap()
            .clone();
        let ada = sessions
            .iter()
            .find(|session| session["id"] == "cs-ada")
            .unwrap();
        assert_eq!(ada["model"], "sonnet");
        assert_ne!(ada["thinking_level"], "high");
    }

    // ---- #635 P5: the live switch takes catalog efforts that the CLI adapter accepts ------

    /// A catalog adapter for the live-switch effort tests: `built_in()` returns `built_in` (or
    /// panics), and `catalog()` only counts its calls (the check must never make one).
    struct EffortCatalog {
        id: &'static str,
        built_in: Option<fl_core::vendor_adapter::VendorCatalog>,
        calls: std::sync::atomic::AtomicUsize,
    }

    impl std::fmt::Debug for EffortCatalog {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str(self.id)
        }
    }

    impl fl_core::vendor_adapter::Adapter for EffortCatalog {
        fn vendor_id(&self) -> &'static str {
            self.id
        }
    }

    impl fl_core::vendor_adapter::Catalog for EffortCatalog {
        fn descriptor(&self) -> fl_core::vendor_adapter::AdapterDescriptor {
            fl_core::vendor_adapter::AdapterDescriptor {
                label: "Fake".into(),
                colour: fl_core::vendor_adapter::ColourToken::Teal,
            }
        }

        fn built_in(&self) -> fl_core::vendor_adapter::VendorCatalog {
            self.built_in.clone().expect("fake built_in panic")
        }

        fn catalog(
            &self,
            _cx: &fl_core::vendor_adapter::CatalogContext<'_>,
        ) -> Result<fl_core::vendor_adapter::VendorCatalog, fl_core::VendorAdapterError> {
            self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Ok(self.built_in.clone().unwrap())
        }
    }

    impl EffortCatalog {
        fn calls(&self) -> usize {
            self.calls.load(std::sync::atomic::Ordering::SeqCst)
        }
    }

    /// A fake catalog adapter for `id` whose built-in catalog lists `models` (`None`: panics).
    fn effort_catalog(id: &'static str, models: Option<&[(&str, &[&str])]>) -> Arc<EffortCatalog> {
        Arc::new(EffortCatalog {
            id,
            built_in: models.map(crate::effort_check::test_catalog),
            calls: std::sync::atomic::AtomicUsize::new(0),
        })
    }

    /// Puts `adapter` in this thread's catalog registry until dropped.
    struct EffortRegistry;

    fn install_effort_catalog(adapter: &Arc<EffortCatalog>) -> EffortRegistry {
        let mut registry = fl_core::vendor_adapter::CatalogRegistry::default();
        registry.register(Arc::clone(adapter) as Arc<dyn fl_core::vendor_adapter::Catalog>);
        crate::vendors_api::TEST_CATALOG_REGISTRY.with(|slot| *slot.borrow_mut() = Some(registry));
        EffortRegistry
    }

    impl Drop for EffortRegistry {
        fn drop(&mut self) {
            crate::vendors_api::TEST_CATALOG_REGISTRY.with(|slot| *slot.borrow_mut() = None);
        }
    }

    /// Spin up `persona` on `vendor` (a hosted record the live switch finds by `vendor:persona`).
    fn spun_on(state: &HubState, vendor: &str, persona: &str) {
        let mut body = spin_up_body(persona);
        body["vendor"] = json!(vendor);
        let resp = spin_up(state, &body);
        assert_eq!(resp.status, 200, "{vendor}: {}", error_text(&resp));
    }

    /// `POST /api/v1/sessions/{session}/model` through the real handler: the status, and the
    /// stored effort (200) or the error text.
    fn switch_effort(state: &HubState, session: &str, model: &str, effort: &str) -> (u16, String) {
        let resp = call(
            state,
            "POST",
            &format!("/api/v1/sessions/{session}/model"),
            OWNER,
            &json!({"model": model, "thinking_level": effort}),
        );
        if resp.status == 200 {
            let body = resp.json_value().unwrap();
            let level = body["thinking_level"].as_str().unwrap_or_default();
            (200, level.to_string())
        } else {
            (resp.status, error_text(&resp))
        }
    }

    const OLD_EFFORT_REFUSAL: &str = "thinking_level must be one of low, medium, high";

    #[test]
    fn live_switch_takes_an_effort_the_cached_catalog_lists_and_the_cli_adapter_accepts() {
        let tmp = TempDir::new().unwrap();
        let state = test_hub_state(&tmp);
        spun_on(&state, "claude", "test-635-cached");
        let session = "claude:test-635-cached";
        // The built-in catalog lists another model: a cached answer decides alone.
        let fake = effort_catalog("claude", Some(&[("built-in-model", &["xhigh"])]));
        let _registry = install_effort_catalog(&fake);
        state.vendor_catalogs.seed(
            "claude",
            crate::effort_check::test_catalog(&[(
                "cached-model",
                &["low", "medium", "high", "XHigh"],
            )]),
            crate::vendors_api::At::now(),
        );
        for model in ["cached-model", "Cached-Model[1m]"] {
            for effort in ["xhigh", " XHIGH "] {
                assert_eq!(
                    switch_effort(&state, session, model, effort),
                    (200, "xhigh".to_string()),
                    "{model} {effort:?}"
                );
            }
        }
        assert_eq!(
            switch_effort(&state, session, "cached-model", "max"),
            (
                400,
                "thinking_level `max` is not an effort of model `cached-model`; allowed: low, medium, high, xhigh"
                    .to_string()
            )
        );
        // Not listed in the cached answer (only in the built-in one), or not listed at all.
        for model in ["built-in-model", "custom-model"] {
            assert_eq!(
                switch_effort(&state, session, model, "xhigh"),
                (400, OLD_EFFORT_REFUSAL.to_string()),
                "{model}"
            );
        }
        assert_eq!(fake.calls(), 0);
    }

    #[test]
    fn live_switch_uses_the_built_in_catalog_while_nothing_is_cached() {
        let tmp = TempDir::new().unwrap();
        let state = test_hub_state(&tmp);
        spun_on(&state, "claude", "test-635-builtin");
        let fake = effort_catalog(
            "claude",
            Some(&[("built-in-model", &["low", "medium", "high", "xhigh"])]),
        );
        let _registry = install_effort_catalog(&fake);
        let session = "claude:test-635-builtin";
        assert_eq!(
            switch_effort(&state, session, "built-in-model", "xhigh"),
            (200, "xhigh".to_string())
        );
        // A token that main refused is still refused, short or long.
        assert_eq!(
            switch_effort(&state, session, "built-in-model", "banana"),
            (
                400,
                "thinking_level `banana` is not an effort of model `built-in-model`; allowed: low, medium, high, xhigh"
                    .to_string()
            )
        );
        for effort in [
            "banana",
            "x".repeat(40).as_str(),
            "x".repeat(65).as_str(),
            "-x",
        ] {
            assert_eq!(
                switch_effort(&state, session, "custom-model", effort),
                (400, OLD_EFFORT_REFUSAL.to_string()),
                "{effort}"
            );
        }
        // The built-in catalog does not fill the cache, and no adapter call ran.
        assert!(state.vendor_catalogs.peek("claude", |_| ()).is_none());
        assert_eq!(fake.calls(), 0);
    }

    #[test]
    fn live_switch_refuses_a_catalog_effort_that_the_cli_adapter_refuses() {
        let tmp = TempDir::new().unwrap();
        let state = test_hub_state(&tmp);
        spun_on(&state, "muse", "test-635-muse");
        let session = "muse:test-635-muse";
        // The catalog keeps a tier that the CLI adapter (and so the launch) does not apply.
        let fake = effort_catalog(
            "muse",
            Some(&[(
                "muse-model",
                &["low", "medium", "high", "xhigh", "experimental"],
            )]),
        );
        let _registry = install_effort_catalog(&fake);
        assert_eq!(
            switch_effort(&state, session, "muse-model", "experimental"),
            (
                400,
                "thinking_level `experimental` is not an effort of model `muse-model`; allowed: low, medium, high, xhigh"
                    .to_string()
            )
        );
        assert_eq!(
            switch_effort(&state, session, "muse-model", "xhigh"),
            (200, "xhigh".to_string())
        );
        // The same with the catalog cached.
        state.vendor_catalogs.seed(
            "muse",
            crate::effort_check::test_catalog(&[("muse-model", &["experimental"])]),
            crate::vendors_api::At::now(),
        );
        let (status, _) = switch_effort(&state, session, "muse-model", "experimental");
        assert_eq!(status, 400);
        assert_eq!(fake.calls(), 0);
    }

    #[test]
    fn live_switch_takes_low_medium_high_for_every_vendor_as_before() {
        let tmp = TempDir::new().unwrap();
        let state = test_hub_state(&tmp);
        let vendors = [
            "claude",
            "codex",
            "muse",
            "grok",
            "lemonade",
            "ollama",
            "antigravity",
        ];
        for vendor in vendors {
            spun_on(&state, vendor, &format!("test-635-{vendor}"));
            // A catalog that lists the model with no effort refuses none of the three.
            state.vendor_catalogs.seed(
                vendor,
                crate::effort_check::test_catalog(&[("flat", &[])]),
                crate::vendors_api::At::now(),
            );
            for model in ["flat", "custom-model"] {
                for effort in ["low", "Medium", " HIGH "] {
                    assert_eq!(
                        switch_effort(
                            &state,
                            &format!("{vendor}:test-635-{vendor}"),
                            model,
                            effort
                        ),
                        (200, effort.trim().to_ascii_lowercase()),
                        "{vendor} {model} {effort}"
                    );
                }
            }
        }
        // An unknown session: the three are a 404, anything else the 400 from before.
        let (status, _) = switch_effort(&state, "nobody", "flat", "high");
        assert_eq!(status, 404);
        for effort in ["xhigh", "banana", "x y"] {
            assert_eq!(
                switch_effort(&state, "nobody", "flat", effort),
                (400, OLD_EFFORT_REFUSAL.to_string()),
                "{effort}"
            );
        }
    }

    #[test]
    fn live_switch_on_a_webhook_route_keeps_the_old_list() {
        let tmp = TempDir::new().unwrap();
        let state = test_hub_state(&tmp);
        install_route(
            tmp.path(),
            "felicia",
            webhook_route(&tmp.path().join("felicia.sock")),
        );
        // Even a catalog for the route's vendor id that lists the effort does not widen it.
        let fake = effort_catalog("webhook", Some(&[("m", &["low", "xhigh"])]));
        let _registry = install_effort_catalog(&fake);
        state.vendor_catalogs.seed(
            "webhook",
            crate::effort_check::test_catalog(&[("m", &["low", "xhigh"])]),
            crate::vendors_api::At::now(),
        );
        assert_eq!(
            switch_effort(&state, "felicia", "m", "XHIGH"),
            (400, OLD_EFFORT_REFUSAL.to_string())
        );
        assert_eq!(switch_effort(&state, "felicia", "m", "High").0, 200);
        assert_eq!(fake.calls(), 0);
    }

    #[test]
    fn live_switch_with_a_panicking_built_in_catalog_keeps_the_old_list() {
        let tmp = TempDir::new().unwrap();
        let state = test_hub_state(&tmp);
        spun_on(&state, "claude", "test-635-panic");
        let session = "claude:test-635-panic";
        let fake = effort_catalog("claude", None);
        let _registry = install_effort_catalog(&fake);
        assert_eq!(
            switch_effort(&state, session, "any-model", "xhigh"),
            (400, OLD_EFFORT_REFUSAL.to_string())
        );
        assert_eq!(
            switch_effort(&state, session, "any-model", "high"),
            (200, "high".to_string())
        );
        assert_eq!(fake.calls(), 0);
    }

    #[test]
    fn model_switch_by_codex_thread_id_persists_against_persona_without_dispatch() {
        use fl_wire::identity::VendorRoute;
        let tmp = TempDir::new().unwrap();
        let state = test_hub_state(&tmp);
        let mut body = spin_up_body("ada");
        body["vendor"] = json!("codex");
        assert_eq!(spin_up(&state, &body).status, 200);
        install_route(
            tmp.path(),
            "ada",
            VendorRoute::Codex {
                thread_id: "thread-uuid-1".into(),
                cwd: None,
            },
        );
        let resp = call(
            &state,
            "POST",
            "/api/v1/sessions/thread-uuid-1/model",
            OWNER,
            &json!({"model": "gpt-6-sol", "thinking_level": "high"}),
        );
        assert_eq!(resp.status, 200, "{}", error_text(&resp));
        let result = resp.json_value().unwrap();
        assert_eq!(result["persisted"], true);
        assert_eq!(result["record_id"], "codex:ada");
        assert_eq!(result["restart_applies"], true);
        assert_eq!(result["live"]["status"], "deferred");
        let list = call(&state, "GET", "/api/v1/hosted-sessions", OWNER, &json!({}));
        let rec = &list.json_value().unwrap()["sessions"][0];
        assert_eq!(rec["model"], "gpt-6-sol");
        assert_eq!(rec["thinking_level"], "high");
    }

    #[test]
    fn model_route_vendor_cannot_write_another_vendors_hosted_record() {
        use fl_wire::identity::VendorRoute;
        let tmp = TempDir::new().unwrap();
        let state = test_hub_state(&tmp);
        let persona = "test-536-crossvendor";
        assert_eq!(spin_up(&state, &spin_up_body(persona)).status, 200);
        install_route(
            tmp.path(),
            persona,
            VendorRoute::Codex {
                thread_id: "6a145d3a-3bee-4e26-a77e-3aceb7cdbd8c".into(),
                cwd: None,
            },
        );
        let mut events = state.subscribe();
        let resp = call(
            &state,
            "POST",
            "/api/v1/sessions/6a145d3a-3bee-4e26-a77e-3aceb7cdbd8c/model",
            OWNER,
            &json!({"model":"gpt-6-sol", "thinking_level":"high"}),
        );
        assert_eq!(resp.status, 200, "{}", error_text(&resp));
        let result = resp.json_value().unwrap();
        assert_eq!(result["vendor"], "codex");
        assert_eq!(result["persisted"], false);
        assert_eq!(result["restart_applies"], false);
        assert!(events.try_recv().is_err());
        let list = call(&state, "GET", "/api/v1/hosted-sessions", OWNER, &json!({}));
        assert!(list.json_value().unwrap()["sessions"][0]["model"].is_null());
    }

    #[test]
    fn claude_host_cli_route_saves_to_claude_record_but_defers_delivery() {
        use fl_wire::identity::VendorRoute;
        let tmp = TempDir::new().unwrap();
        let state = test_hub_state(&tmp);
        let persona = "test-536-hostcli";
        assert_eq!(spin_up(&state, &spin_up_body(persona)).status, 200);
        install_route(
            tmp.path(),
            persona,
            VendorRoute::HostCli {
                vendor: "claude".into(),
                session_id: "fixture-536-hostcli".into(),
                cwd: None,
                tmux_target: None,
                tmux_pane: None,
            },
        );
        let resp = call(
            &state,
            "POST",
            &format!("/api/v1/sessions/{persona}/model"),
            OWNER,
            &json!({"model":"sonnet", "thinking_level":"high"}),
        );
        assert_eq!(resp.status, 200, "{}", error_text(&resp));
        let result = resp.json_value().unwrap();
        assert_eq!(result["vendor"], "claude");
        assert_eq!(result["record_id"], format!("claude:{persona}"));
        assert_eq!(result["persisted"], true);
        assert_eq!(result["live"]["status"], "deferred");
    }

    #[test]
    fn model_decommissioned_record_does_not_promise_restart() {
        let tmp = TempDir::new().unwrap();
        let state = test_hub_state(&tmp);
        let persona = "test-536-decommissioned";
        assert_eq!(spin_up(&state, &spin_up_body(persona)).status, 200);
        let id = format!("claude:{persona}");
        let teardown = call(
            &state,
            "POST",
            &format!("/api/v1/sessions/{id}/decommission"),
            OWNER,
            &json!({"mode":"teardown"}),
        );
        assert_eq!(teardown.status, 200, "{}", error_text(&teardown));
        let resp = call(
            &state,
            "POST",
            &format!("/api/v1/sessions/{id}/model"),
            OWNER,
            &json!({"model":"sonnet"}),
        );
        assert_eq!(resp.status, 200, "{}", error_text(&resp));
        assert_eq!(resp.json_value().unwrap()["restart_applies"], false);
    }

    #[test]
    fn busy_claude_endpoint_holds_before_any_delivery() {
        use fl_wire::identity::VendorRoute;
        let tmp = TempDir::new().unwrap();
        let state = test_hub_state(&tmp);
        let persona = "test-536-busy";
        let id = "933a9966-68e0-4be5-9816-a648c1924e26";
        install_route(
            tmp.path(),
            persona,
            VendorRoute::Claude {
                pid: 0,
                session_id: id.into(),
                socket_path: tmp.path().join("missing.sock"),
                key_path: Some(tmp.path().join("missing.key")),
            },
        );
        state.mark_session_in_flight_from_turns(id, &[]);
        let req = HttpRequest::new("POST", format!("/api/v1/sessions/{persona}/model"))
            .with_json_body(&json!({"model":"sonnet"}));
        let authority = auth::HubAuthority::Owner {
            login: "owner".into(),
        };
        let result = crate::api::handle_post_session_model_with(
            &state,
            &authority,
            persona,
            &req,
            lifecycle::set_hosted_session_model,
            |_, _| panic!("busy endpoint sent a command"),
        );
        assert_eq!(result.json_value().unwrap()["live"]["status"], "held");
    }

    #[test]
    fn busy_claude_record_holds_without_touching_host_or_terminal() {
        use fl_wire::identity::VendorRoute;
        let tmp = TempDir::new().unwrap();
        let state = test_hub_state(&tmp);
        let persona = "test-536-record-busy";
        fs::write(
            tmp.path().join("0.json"),
            json!({"status":"busy"}).to_string(),
        )
        .unwrap();
        // An empty native ID forbids host lookup even if the idle guard regresses;
        // an explicit key without a pane likewise cannot fall back to a live terminal.
        fs::write(tmp.path().join("missing.key"), "{}").unwrap();
        install_route(
            tmp.path(),
            persona,
            VendorRoute::Claude {
                pid: 0,
                session_id: String::new(),
                socket_path: tmp.path().join("missing.sock"),
                key_path: Some(tmp.path().join("missing.key")),
            },
        );
        let result = call(
            &state,
            "POST",
            &format!("/api/v1/sessions/{persona}/model"),
            OWNER,
            &json!({"model":"sonnet"}),
        );
        assert_eq!(result.status, 200);
        assert_eq!(result.json_value().unwrap()["live"]["status"], "held");
    }

    #[test]
    fn other_vendor_hosted_choices_never_promise_restart() {
        let tmp = TempDir::new().unwrap();
        let state = test_hub_state(&tmp);
        for (vendor, persona) in [
            ("antigravity", "test-536-agy"),
            ("grok", "test-536-grok"),
            ("muse", "test-536-muse"),
        ] {
            let mut body = spin_up_body(persona);
            body["vendor"] = json!(vendor);
            assert_eq!(spin_up(&state, &body).status, 200, "{vendor}");
            let resp = call(
                &state,
                "POST",
                &format!("/api/v1/sessions/{vendor}:{persona}/model"),
                OWNER,
                &json!({"model":"gemini-4-argon", "thinking_level":"high"}),
            );
            assert_eq!(resp.status, 200, "{vendor}: {}", error_text(&resp));
            let result = resp.json_value().unwrap();
            assert_eq!(result["persisted"], true, "{vendor}");
            assert_eq!(result["restart_applies"], false, "{vendor}");
        }
    }

    #[test]
    fn model_save_survives_failed_claude_terminal_delivery() {
        use fl_wire::identity::VendorRoute;
        let tmp = TempDir::new().unwrap();
        let state = test_hub_state(&tmp);
        assert_eq!(spin_up(&state, &spin_up_body("ada")).status, 200);
        install_route(
            tmp.path(),
            "ada",
            VendorRoute::Claude {
                pid: 0,
                session_id: "cs-ada".into(),
                socket_path: tmp.path().join("does-not-exist"),
                key_path: Some(tmp.path().join("missing")),
            },
        );
        let req = HttpRequest::new("POST", "/api/v1/sessions/ada/model")
            .with_json_body(&json!({"model":"sonnet"}));
        let authority = auth::HubAuthority::Owner {
            login: "owner".into(),
        };
        let resp = crate::api::handle_post_session_model_with(
            &state,
            &authority,
            "ada",
            &req,
            lifecycle::set_hosted_session_model,
            |_, _| Err("fixture terminal delivery failure".into()),
        );
        assert_eq!(resp.status, 200, "{}", error_text(&resp));
        let result = resp.json_value().unwrap();
        assert_eq!(result["persisted"], true);
        assert_eq!(result["live"]["status"], "failed");
        let list = call(&state, "GET", "/api/v1/hosted-sessions", OWNER, &json!({}));
        assert_eq!(list.json_value().unwrap()["sessions"][0]["model"], "sonnet");
    }

    fn set_model(state: &HubState, target: &str, model: &str) {
        let resp = call(
            state,
            "POST",
            &format!("/api/v1/sessions/{target}/model"),
            OWNER,
            &json!({ "model": model }),
        );
        assert_eq!(resp.status, 200, "{target}: {}", error_text(&resp));
    }

    fn listed_model(state: &HubState, id: &str) -> Value {
        let listed = call(state, "GET", "/api/v1/sessions", OWNER, &json!({}));
        let sessions = listed.json_value().unwrap()["sessions"]
            .as_array()
            .unwrap()
            .clone();
        sessions.iter().find(|s| s["id"] == id).unwrap()["model"].clone()
    }

    #[test]
    fn model_override_applies_when_the_session_matches_by_persona_only() {
        let tmp = TempDir::new().unwrap();
        let state = test_hub_state(&tmp);
        install_route(
            tmp.path(),
            "felicia",
            webhook_route(&tmp.path().join("felicia.sock")),
        );

        // A recordless deferred request must not create an override, even by persona.
        set_model(&state, "Felicia", "model-a");
        assert!(state.session_model_override("felicia").is_none());
        assert_ne!(listed_model(&state, "webhook-felicia"), "model-a");

        // A hosted session with no route yet: the override waits under its persona, and shows
        // as soon as discovery lists the session.
        assert_eq!(spin_up(&state, &spin_up_body("ada")).status, 200);
        set_model(&state, "claude:ada", "model-b");
        assert_eq!(
            state.session_model_override("ada").unwrap().model,
            "model-b"
        );
        install_route(
            tmp.path(),
            "ada",
            webhook_route(&tmp.path().join("ada.sock")),
        );
        assert_eq!(listed_model(&state, "webhook-ada"), "model-b");
        // A session id match wins over a persona key.
        state.set_session_model_override(
            "webhook-ada",
            session_actions::ModelOverride::new("model-c".into(), None),
        );
        assert_eq!(listed_model(&state, "webhook-ada"), "model-c");
    }

    #[test]
    fn a_live_model_report_supersedes_the_operator_override() {
        let tmp = TempDir::new().unwrap();
        let state = test_hub_state(&tmp);
        let live = |model: &str| {
            vec![discovery::DiscoveredSessionSummary {
                id: "claude:ada".to_string(),
                source: "route".to_string(),
                adapter: "claude".to_string(),
                persona: Some("Ada".to_string()),
                hosted_launch: None,
                status: "active".to_string(),
                updated_at: None,
                cwd: None,
                record_id: None,
                transcript_path: None,
                quota_usage: None,
                model: Some(model.to_string()),
                thinking_level: None,
                available_models: Vec::new(),
                context_usage: None,
                execution_mode: None,
                model_is_default: false,
                empty_id_placeholder: false,
            }]
        };
        assert_eq!(spin_up(&state, &spin_up_body("ada")).status, 200);
        set_model(&state, "claude:ada", "model-b");
        // The vendor still reports the old model: the choice stays and shows.
        let shown = state.with_model_overrides(live("model-a"));
        assert_eq!(shown[0].model.as_deref(), Some("model-b"));
        assert!(state.session_model_override("ada").is_some());
        let shown = state.with_model_overrides(live("model-a"));
        assert_eq!(shown[0].model.as_deref(), Some("model-b"));
        // The operator switched inside the vendor UI: the override is dropped.
        let shown = state.with_model_overrides(live("model-c"));
        assert_eq!(shown[0].model.as_deref(), Some("model-c"));
        assert!(state.session_model_override("ada").is_none());
        let shown = state.with_model_overrides(live("model-c"));
        assert_eq!(shown[0].model.as_deref(), Some("model-c"));
    }

    #[test]
    fn a_default_model_guess_is_not_a_live_report_for_the_operator_override() {
        let tmp = TempDir::new().unwrap();
        let state = test_hub_state(&tmp);
        // `guess` marks a model that discovery filled in from a default, not the vendor.
        let poll = |model: &str, guess: bool| {
            vec![discovery::DiscoveredSessionSummary {
                id: "claude:ada".to_string(),
                source: "route".to_string(),
                adapter: "claude".to_string(),
                persona: Some("Ada".to_string()),
                hosted_launch: None,
                status: "active".to_string(),
                updated_at: None,
                cwd: None,
                record_id: None,
                transcript_path: None,
                quota_usage: None,
                model: Some(model.to_string()),
                thinking_level: None,
                available_models: Vec::new(),
                context_usage: None,
                execution_mode: None,
                model_is_default: guess,
                empty_id_placeholder: false,
            }]
        };
        assert_eq!(spin_up(&state, &spin_up_body("ada")).status, 200);
        set_model(&state, "claude:ada", "model-b");
        // One bad poll names a default: the choice shows, and nothing is decided.
        let shown = state.with_model_overrides(poll("default-model", true));
        assert_eq!(shown[0].model.as_deref(), Some("model-b"));
        assert!(state.session_model_override("ada").is_some());
        assert!(
            !serde_json::to_string(&shown)
                .unwrap()
                .contains("model_is_default")
        );
        // The real report records the baseline; the choice still shows.
        let shown = state.with_model_overrides(poll("model-a", false));
        assert_eq!(shown[0].model.as_deref(), Some("model-b"));
        assert!(state.session_model_override("ada").is_some());
        // Another bad poll leaves it alone as well.
        let shown = state.with_model_overrides(poll("default-model", true));
        assert_eq!(shown[0].model.as_deref(), Some("model-b"));
        assert!(state.session_model_override("ada").is_some());
        // A real report of something else supersedes the choice, as before.
        let shown = state.with_model_overrides(poll("model-c", false));
        assert_eq!(shown[0].model.as_deref(), Some("model-c"));
        assert!(state.session_model_override("ada").is_none());
        // With no override a flagged model still shows.
        let shown = state.with_model_overrides(poll("default-model", true));
        assert_eq!(shown[0].model.as_deref(), Some("default-model"));
    }

    #[test]
    fn a_muse_session_without_a_metadata_record_does_not_decide_the_operator_override() {
        let tmp = TempDir::new().unwrap();
        let state = test_hub_state(&tmp);
        install_route(tmp.path(), "mira", muse_route("ms-mira", None));
        let transcript = tmp
            .path()
            .join(".local/share/muse/sessions/2026/10/27/ms-mira/session.jsonl");
        let report = |model: &str| {
            let line = json!({
                "payload_type": "runtime.session.metadata",
                "payload": { "record": { "model_id": model } },
            });
            fs::create_dir_all(transcript.parent().unwrap()).unwrap();
            fs::write(&transcript, line.to_string()).unwrap();
        };
        let listed = || {
            let listed = call(&state, "GET", "/api/v1/sessions", OWNER, &json!({}));
            let sessions = listed.json_value().unwrap()["sessions"].clone();
            let muse = sessions
                .as_array()
                .unwrap()
                .iter()
                .find(|s| s["adapter"] == "muse")
                .expect("the muse session is listed")
                .clone();
            assert!(muse.get("model_is_default").is_none(), "{muse}");
            muse
        };

        // No metadata record yet: Muse shows its default.
        assert_eq!(listed()["model"], "muse-wonder-full-1.0");
        let id = listed()["id"].as_str().unwrap().to_string();
        // A recordless Muse change is deferred and does not create an override. Seed an
        // existing override to test whether discovery treats default metadata as evidence.
        set_model(&state, &id, "muse-spark-1.3");
        assert!(state.session_model_override(&id).is_none());
        state.set_session_model_override(
            &id,
            session_actions::ModelOverride::new("muse-spark-1.3".into(), None),
        );
        // The default is no report: the choice shows and stays.
        assert_eq!(listed()["model"], "muse-spark-1.3");
        assert!(state.session_model_override(&id).is_some());

        // A real report of another model is the baseline; the choice still shows. Had the default
        // become the baseline, this report would differ from it and drop the override.
        report("muse-wonder-1.0");
        assert_eq!(listed()["model"], "muse-spark-1.3");
        assert!(state.session_model_override(&id).is_some());
        // A real report of something else supersedes the choice, as before.
        report("muse-wonder-full-1.0");
        assert_eq!(listed()["model"], "muse-wonder-full-1.0");
        assert!(state.session_model_override(&id).is_none());
    }

    #[test]
    fn the_claude_settings_model_is_never_a_live_report_for_any_operator_override() {
        use fl_wire::identity::VendorRoute;

        let tmp = TempDir::new().unwrap();
        let state = test_hub_state(&tmp);
        let project = tmp.path().join(".claude/projects/p");
        fs::create_dir_all(&project).unwrap();
        let settings = tmp.path().join(".claude/settings.json");
        let set_mtime = |path: &std::path::Path, secs: u64| {
            let file = fs::OpenOptions::new().write(true).open(path).unwrap();
            file.set_modified(std::time::UNIX_EPOCH + Duration::from_secs(secs))
                .unwrap();
        };
        // Each session's own transcript names the model it runs.
        let write_transcript = |persona: &str, model: &str, secs: u64| {
            let path = project.join(format!("cs-{persona}.jsonl"));
            let line = json!({
                "type": "assistant",
                "message": { "role": "assistant", "model": model },
            });
            fs::write(&path, line.to_string()).unwrap();
            set_mtime(&path, secs);
        };
        // ~/.claude/settings.json is one global file shared by every Claude session.
        let write_settings = |body: Value, secs: u64| {
            fs::write(&settings, body.to_string()).unwrap();
            set_mtime(&settings, secs);
        };
        for persona in ["ada", "bea"] {
            write_transcript(persona, "claude-opus-5-5", 1_000);
            install_route(
                tmp.path(),
                persona,
                VendorRoute::Claude {
                    pid: 0,
                    session_id: format!("cs-{persona}"),
                    socket_path: tmp.path().join(format!("{persona}.sock")),
                    key_path: None,
                },
            );
        }
        write_settings(json!({ "model": "claude-opus-4-1" }), 500);
        let listed = |id: &str| {
            let listed = call(&state, "GET", "/api/v1/sessions", OWNER, &json!({}));
            let sessions = listed.json_value().unwrap()["sessions"].clone();
            let session = sessions
                .as_array()
                .unwrap()
                .iter()
                .find(|s| s["id"] == id)
                .unwrap_or_else(|| panic!("session {id} is listed"))
                .clone();
            assert!(session.get("model_is_default").is_none(), "{session}");
            session
        };
        let assert_both_overrides_hold = |step: &str| {
            let ada = listed("cs-ada");
            assert_eq!(ada["model"], "claude-sonnet-5-5", "{step}");
            assert_eq!(ada["thinking_level"], "low", "{step}");
            let bea = listed("cs-bea");
            assert_eq!(bea["model"], "claude-haiku-4-5", "{step}");
            assert_eq!(bea["thinking_level"], "high", "{step}");
            assert!(state.session_model_override("cs-ada").is_some(), "{step}");
            assert!(state.session_model_override("cs-bea").is_some(), "{step}");
        };

        for (persona, model, effort) in [
            ("ada", "claude-sonnet-5-5", "low"),
            ("bea", "claude-haiku-4-5", "high"),
        ] {
            state.set_session_model_override(
                &format!("cs-{persona}"),
                session_actions::ModelOverride::new(model.into(), Some(effort.into())),
            );
        }
        // The transcripts are newer than settings.json: each session's own report is the
        // baseline, and the choices show.
        assert_both_overrides_hold("transcripts newer than settings.json");

        // An unrelated settings write (the model is unchanged) makes settings.json newer than
        // both transcripts. It says nothing about either session.
        write_settings(
            json!({
                "model": "claude-opus-4-1",
                "permissions": { "allow": ["Bash(ls)"] },
            }),
            2_000,
        );
        assert_both_overrides_hold("an unrelated settings.json key");
        // A new `model` in settings.json (a `/model` switch in some other session or terminal)
        // is the global default, not a report about these two sessions.
        write_settings(json!({ "model": "claude-opus-4-0" }), 3_000);
        assert_both_overrides_hold("a different settings.json model");
        write_settings(
            json!({ "model": "claude-opus-4-1", "effortLevel": "max" }),
            4_000,
        );
        assert_both_overrides_hold("a different settings.json model and effort");

        // One session's own transcript later names another model: that is a real report. Its
        // override goes, and the other session keeps its choice.
        write_transcript("ada", "claude-sonnet-4-5", 5_000);
        let ada = listed("cs-ada");
        assert_eq!(ada["model"], "claude-sonnet-4-5");
        assert!(state.session_model_override("cs-ada").is_none());
        let bea = listed("cs-bea");
        assert_eq!(bea["model"], "claude-haiku-4-5");
        assert_eq!(bea["thinking_level"], "high");
        assert!(state.session_model_override("cs-bea").is_some());
    }

    #[test]
    fn model_override_is_dropped_on_reset_spin_up_and_teardown() {
        let tmp = TempDir::new().unwrap();
        let state = test_hub_state(&tmp);

        // Clear: the override of the discovered session id goes.
        let socket = tmp.path().join("felicia.sock");
        install_route(tmp.path(), "felicia", webhook_route(&socket));
        // Only `/clear` is dispatched to the webhook.
        let lines = collect_webhook_lines(socket, 1);
        state.set_session_model_override(
            "webhook-felicia",
            session_actions::ModelOverride::new("model-a".into(), None),
        );
        assert!(state.session_model_override("webhook-felicia").is_some());
        let cleared = call(
            &state,
            "POST",
            "/api/v1/sessions/felicia/clear",
            OWNER,
            &json!({ "mode": "clear" }),
        );
        assert_eq!(cleared.status, 200, "{}", error_text(&cleared));
        lines.join().unwrap();
        assert!(state.session_model_override("webhook-felicia").is_none());
        assert_eq!(listed_model(&state, "webhook-felicia"), Value::Null);

        // Spin-up again of a persona with an override waiting.
        assert_eq!(spin_up(&state, &spin_up_body("ada")).status, 200);
        set_model(&state, "claude:ada", "model-b");
        assert!(state.session_model_override("ada").is_some());
        assert_eq!(spin_up(&state, &spin_up_body("ada")).status, 200);
        assert!(state.session_model_override("ada").is_none());

        // Teardown.
        set_model(&state, "claude:ada", "model-c");
        assert!(state.session_model_override("ada").is_some());
        let torn = call(
            &state,
            "POST",
            "/api/v1/sessions/claude:ada/decommission",
            OWNER,
            &json!({ "mode": "teardown" }),
        );
        assert_eq!(torn.status, 200, "{}", error_text(&torn));
        assert!(state.session_model_override("ada").is_none());
        assert!(state.session_model_override("claude:ada").is_none());
    }

    #[test]
    fn model_endpoint_is_override_only_without_a_deliverable_route_and_updates_the_hosted_record() {
        use fl_wire::identity::VendorRoute;

        let tmp = TempDir::new().unwrap();
        let state = test_hub_state(&tmp);

        // Antigravity is never sent a command; a dead webhook socket is a failed dispatch.
        install_route(
            tmp.path(),
            "agy-1",
            VendorRoute::Agy {
                conversation_id: "conv-1".into(),
                ls_pid: None,
                ls_address: None,
                csrf_token: None,
                agentapi_exe: None,
            },
        );
        install_route(
            tmp.path(),
            "dead",
            webhook_route(&tmp.path().join("dead.sock")),
        );
        for (target, session, vendor) in [
            ("agy-1", "conv-1", "antigravity"),
            ("dead", "webhook-dead", "webhook"),
        ] {
            let resp = call(
                &state,
                "POST",
                &format!("/api/v1/sessions/{target}/model"),
                OWNER,
                &json!({ "model": "gemini-4-argon", "thinking_level": "high" }),
            );
            assert_eq!(resp.status, 200, "{target}: {}", error_text(&resp));
            let body = resp.json_value().unwrap();
            assert_eq!(body["method"], "override-only", "{target}");
            assert_eq!(body["session_id"], session);
            assert_eq!(body["vendor"], vendor);
            assert_eq!(body["switched"], false);
            assert_eq!(body["live"]["status"], "deferred");
            assert_eq!(body["persisted"], false);
            assert!(state.session_model_override(session).is_none());
        }

        // A hosted session with no live route: the record takes the model.
        assert_eq!(spin_up(&state, &spin_up_body("ada")).status, 200);
        let before = call(&state, "GET", "/api/v1/hosted-sessions", OWNER, &json!({}));
        assert!(before.json_value().unwrap()["sessions"][0]["model"].is_null());
        let resp = call(
            &state,
            "POST",
            "/api/v1/sessions/claude:ada/model",
            OWNER,
            &json!({ "model": "claude-sonnet-5-5" }),
        );
        assert_eq!(resp.status, 200, "{}", error_text(&resp));
        let body = resp.json_value().unwrap();
        assert_eq!(body["vendor"], "claude");
        assert_eq!(body["method"], "override-only");
        assert_eq!(body["session_id"], "claude:ada");
        let after = call(&state, "GET", "/api/v1/hosted-sessions", OWNER, &json!({}));
        let hosted = after.json_value().unwrap()["sessions"][0].clone();
        assert_eq!(hosted["session_id"], "claude:ada");
        assert_eq!(hosted["model"], "claude-sonnet-5-5");
    }

    #[test]
    fn model_endpoint_stores_the_effort_suffixed_id_for_an_antigravity_hosted_session() {
        let tmp = TempDir::new().unwrap();
        let state = test_hub_state(&tmp);
        let hosted_model = |state: &HubState, session_id: &str| {
            let list = call(state, "GET", "/api/v1/hosted-sessions", OWNER, &json!({}));
            list.json_value().unwrap()["sessions"]
                .as_array()
                .unwrap()
                .iter()
                .find(|s| s["session_id"] == session_id)
                .unwrap_or_else(|| panic!("no hosted session {session_id}"))["model"]
                .clone()
        };

        let mut agy_body = spin_up_body("grace");
        agy_body["vendor"] = json!("antigravity");
        assert_eq!(spin_up(&state, &agy_body).status, 200);
        assert_eq!(spin_up(&state, &spin_up_body("ada")).status, 200);

        let resp = call(
            &state,
            "POST",
            "/api/v1/sessions/antigravity:grace/model",
            OWNER,
            &json!({ "model": "claude-sonnet-5-5", "thinking_level": "high" }),
        );
        assert_eq!(resp.status, 200, "{}", error_text(&resp));
        let body = resp.json_value().unwrap();
        assert_eq!(body["vendor"], "antigravity");
        assert_eq!(body["method"], "override-only");
        assert_eq!(body["model"], "claude-sonnet-5-5");
        assert_eq!(body["thinking_level"], "high");
        assert_eq!(body["cli_model"], "claude-sonnet-5-5-high");
        // The record holds the CLI id; the override stays as the operator chose it.
        assert_eq!(
            hosted_model(&state, "antigravity:grace"),
            "claude-sonnet-5-5-high"
        );
        let held = state
            .session_model_override("grace")
            .or_else(|| state.session_model_override("antigravity:grace"))
            .expect("override kept");
        assert_eq!(held.model, "claude-sonnet-5-5");
        assert_eq!(held.thinking_level.as_deref(), Some("high"));

        // No effort given: `medium`.
        let resp = call(
            &state,
            "POST",
            "/api/v1/sessions/antigravity:grace/model",
            OWNER,
            &json!({ "model": "gpt-oss-120b" }),
        );
        assert_eq!(resp.status, 200, "{}", error_text(&resp));
        assert_eq!(
            resp.json_value().unwrap()["cli_model"],
            "gpt-oss-120b-medium"
        );
        assert_eq!(
            hosted_model(&state, "antigravity:grace"),
            "gpt-oss-120b-medium"
        );

        // A Claude session: no `cli_model`, and the stored model is the raw one.
        let resp = call(
            &state,
            "POST",
            "/api/v1/sessions/claude:ada/model",
            OWNER,
            &json!({ "model": "claude-sonnet-5-5", "thinking_level": "high" }),
        );
        assert_eq!(resp.status, 200, "{}", error_text(&resp));
        let body = resp.json_value().unwrap();
        assert_eq!(body["vendor"], "claude");
        assert!(body.get("cli_model").is_none(), "{body}");
        assert_eq!(hosted_model(&state, "claude:ada"), "claude-sonnet-5-5");
    }

    #[test]
    fn model_endpoint_refuses_bare_multi_effort_antigravity_model_without_thinking_level_and_accepts_suffixed_id()
     {
        let tmp = TempDir::new().unwrap();
        let state = test_hub_state(&tmp);
        let hosted_model = |state: &HubState, session_id: &str| {
            let list = call(state, "GET", "/api/v1/hosted-sessions", OWNER, &json!({}));
            list.json_value().unwrap()["sessions"]
                .as_array()
                .unwrap()
                .iter()
                .find(|s| s["session_id"] == session_id)
                .unwrap_or_else(|| panic!("no hosted session {session_id}"))["model"]
                .clone()
        };

        let mut agy_body = spin_up_body("grace");
        agy_body["vendor"] = json!("antigravity");
        assert_eq!(spin_up(&state, &agy_body).status, 200);

        // Bare multi-effort model (`gemini-4-argon`) without `thinking_level`: refused with 400.
        let resp = call(
            &state,
            "POST",
            "/api/v1/sessions/antigravity:grace/model",
            OWNER,
            &json!({ "model": "gemini-4-argon" }),
        );
        assert_eq!(resp.status, 400);
        assert_eq!(
            error_text(&resp),
            "choose a thinking level for this Antigravity model"
        );
        assert!(state.session_model_override("grace").is_none());
        assert!(state.session_model_override("antigravity:grace").is_none());
        assert!(hosted_model(&state, "antigravity:grace").is_null());

        // Effort-suffixed model id (`claude-sonnet-5-5-low`) without `thinking_level`: accepted.
        let resp = call(
            &state,
            "POST",
            "/api/v1/sessions/antigravity:grace/model",
            OWNER,
            &json!({ "model": "claude-sonnet-5-5-low" }),
        );
        assert_eq!(resp.status, 200, "{}", error_text(&resp));
        let body = resp.json_value().unwrap();
        assert_eq!(body["vendor"], "antigravity");
        assert_eq!(body["cli_model"], "claude-sonnet-5-5-low");
        assert_eq!(
            hosted_model(&state, "antigravity:grace"),
            "claude-sonnet-5-5-low"
        );
    }

    #[test]
    fn bulk_action_is_owner_only_validated_and_reports_each_session() {
        use fl_core::agent::{AgentRole, RegisterAgentArgs};
        use fl_core::store::AgentRegistry;

        let tmp = TempDir::new().unwrap();
        let state = test_hub_state(&tmp);
        let url = "/api/v1/sessions/bulk-action";

        let unauth = handle_http_request(
            &state,
            &HttpRequest::new("POST", url).with_json_body(&json!({ "action": "clear" })),
        );
        assert_eq!(unauth.status, 401);
        let peer = call(&state, "POST", url, PEER, &json!({ "action": "clear" }));
        assert_eq!(peer.status, 403, "{}", error_text(&peer));
        // Peer is refused before the body is read.
        assert_eq!(
            call(&state, "POST", url, PEER, &json!({ "action": "nope" })).status,
            403
        );
        for bad in [
            json!({ "action": "wipe" }),
            json!({ "action": "" }),
            json!({}),
            json!({ "action": 4 }),
        ] {
            let resp = call(&state, "POST", url, OWNER, &bad);
            assert_eq!(resp.status, 400, "{bad}");
            // Reached the bulk handler, not a session-id route.
            assert!(
                !error_text(&resp).contains("session"),
                "{}",
                error_text(&resp)
            );
        }
        let empty = call(&state, "POST", url, OWNER, &json!({ "action": "compact" }));
        assert_eq!(
            empty.json_value().unwrap(),
            json!({ "action": "compact", "total": 0, "succeeded": 0, "results": [] })
        );

        // felicia has a listener; ada's socket does not exist, so every action fails for it.
        let socket = tmp.path().join("felicia.sock");
        install_route(tmp.path(), "felicia", webhook_route(&socket));
        install_route(
            tmp.path(),
            "ada",
            webhook_route(&tmp.path().join("ada.sock")),
        );
        {
            let store = state.open_store().unwrap();
            store
                .register_agent(RegisterAgentArgs {
                    display_name: "Felicia".into(),
                    email: None,
                    project: "ferroloop".into(),
                    role: AgentRole::Assistant,
                    extra_areas: vec![],
                    create_area: true,
                    replace: true,
                    at: stamp::now(),
                    by: "owner".into(),
                })
                .unwrap();
        }
        state.enqueue_session_prompt(
            "webhook-felicia",
            Some("felicia".into()),
            "stale".into(),
            "stale".into(),
            "owner".into(),
            Vec::new(),
        );
        let lines = collect_webhook_lines(socket, 4);

        let check = |action: &str, ada_error_has: &str| {
            let resp = call(&state, "POST", url, OWNER, &json!({ "action": action }));
            assert_eq!(resp.status, 200, "{action}: {}", error_text(&resp));
            let body = resp.json_value().unwrap();
            assert_eq!(body["action"], action);
            assert_eq!(body["total"], 2, "{body}");
            assert_eq!(body["succeeded"], 1, "{body}");
            let results = body["results"].as_array().unwrap();
            assert_eq!(results.len(), 2);
            let ok = results
                .iter()
                .find(|r| r["session_id"] == "webhook-felicia")
                .unwrap();
            assert_eq!(*ok, json!({ "session_id": "webhook-felicia", "ok": true }));
            let failed = results
                .iter()
                .find(|r| r["session_id"] == "webhook-ada")
                .unwrap();
            assert_eq!(failed["ok"], false);
            assert!(
                failed["error"].as_str().unwrap().contains(ada_error_has),
                "{action}: {failed}"
            );
        };
        check("clear", "webhook socket");
        // The clear dropped felicia's queue like the single-session endpoint does.
        assert!(state.session_queue("webhook-felicia").is_empty());
        check("compact", "webhook socket");
        // Reforge needs an agent record: felicia has one, ada does not. (The hydrate lock
        // keeps another test's FL_HUB_AGENT_HYDRATE_BIN out of this call.)
        api::with_hydrate_lock(|| check("reforge", "no agent record"));

        let delivered = lines.join().unwrap();
        let bodies: Vec<String> = delivered
            .iter()
            .map(|l| {
                serde_json::from_str::<Value>(l).unwrap()["body"]
                    .as_str()
                    .unwrap()
                    .to_string()
            })
            .collect();
        assert_eq!(bodies[0], "/clear");
        assert_eq!(bodies[1], "/compact");
        assert_eq!(bodies[2], "/clear");
        assert_eq!(
            bodies[3],
            api::canonical_reforge_prompt("Felicia", "ferroloop", "assistant")
        );
    }

    #[test]
    fn commands_endpoint_lists_builtins_and_workspace_skills_and_flows() {
        use std::os::unix::fs::symlink;

        let tmp = TempDir::new().unwrap();
        // Nested, so the workspace-parent scan stays inside the tempdir and never reaches the
        // shared temp dir. The home is a separate dir with its own skill.
        let root = tmp.path().join("ws/root");
        let home = tmp.path().join("home");
        fs::create_dir_all(&root).unwrap();
        fs::create_dir_all(home.join(".claude/skills/homeskill")).unwrap();
        fs::write(
            home.join(".claude/skills/homeskill/SKILL.md"),
            "---\nname: homeskill\ndescription: From the home dir\n---\n",
        )
        .unwrap();
        let state = test_hub_state_at(&tmp, &root, &home);
        let root = root.as_path();
        let skills = root.join(".agents/skills");
        fs::create_dir_all(skills.join("alpha")).unwrap();
        fs::write(
            skills.join("alpha/SKILL.md"),
            "---\nname: alpha\ndescription: Alpha does a thing\n---\n# Alpha\n",
        )
        .unwrap();
        fs::create_dir_all(skills.join("broken")).unwrap();
        fs::write(skills.join("broken/SKILL.md"), "no frontmatter here").unwrap();
        fs::create_dir_all(skills.join("unfenced")).unwrap();
        fs::write(
            skills.join("unfenced/SKILL.md"),
            "intro\nname: unfenced\ndescription: x\n---\n",
        )
        .unwrap();
        // A skill whose directory is a symlink to outside the workspace.
        let outside = TempDir::new().unwrap();
        fs::create_dir_all(outside.path().join("evil")).unwrap();
        fs::write(
            outside.path().join("evil/SKILL.md"),
            "---\nname: evil\ndescription: escaped\n---\n",
        )
        .unwrap();
        symlink(outside.path().join("evil"), skills.join("evil")).unwrap();
        fs::create_dir_all(root.join(".fl/flows")).unwrap();
        fs::write(
            root.join(".fl/flows/ship.toml"),
            "title = \"Ship a change\"\nstart_step = \"a\"\n",
        )
        .unwrap();
        fs::write(outside.path().join("leak.toml"), "title = \"leak\"\n").unwrap();
        symlink(
            outside.path().join("leak.toml"),
            root.join(".fl/flows/leak.toml"),
        )
        .unwrap();

        let unauth = handle_http_request(&state, &HttpRequest::new("GET", "/api/v1/commands"));
        assert_eq!(unauth.status, 401);

        for token in [OWNER, PEER] {
            let resp = call(&state, "GET", "/api/v1/commands", token, &json!({}));
            assert_eq!(resp.status, 200, "{}", error_text(&resp));
            let commands = resp.json_value().unwrap()["commands"]
                .as_array()
                .unwrap()
                .clone();
            let find = |kind: &str, name: &str| {
                commands
                    .iter()
                    .find(|c| c["kind"] == kind && c["name"] == name)
                    .cloned()
            };
            for name in ["compact", "clear", "model", "goal", "plan", "boost"] {
                assert!(find("command", name).is_some(), "{name}");
            }
            for name in ["ultrareview", "code-review", "subagent-dev", "ste"] {
                assert!(find("skill", name).is_some(), "{name}");
            }
            assert_eq!(
                find("skill", "alpha").unwrap(),
                json!({ "name": "alpha", "kind": "skill", "description": "Alpha does a thing" })
            );
            assert_eq!(
                find("workflow", "ship").unwrap(),
                json!({ "name": "ship", "kind": "workflow", "description": "Ship a change" })
            );
            assert_eq!(
                find("skill", "homeskill").unwrap(),
                json!({ "name": "homeskill", "kind": "skill", "description": "From the home dir" })
            );
            assert!(find("skill", "broken").is_none());
            assert!(find("skill", "unfenced").is_none());
            assert!(find("skill", "evil").is_none());
            assert!(find("workflow", "leak").is_none());
            for c in &commands {
                assert_eq!(c.as_object().unwrap().len(), 3, "{c}");
                assert!(c["description"].is_string());
            }
            let keys: Vec<(String, String)> = commands
                .iter()
                .map(|c| {
                    (
                        c["kind"].as_str().unwrap().to_string(),
                        c["name"].as_str().unwrap().to_string(),
                    )
                })
                .collect();
            let mut sorted = keys.clone();
            sorted.sort();
            assert_eq!(keys, sorted);
        }
    }

    // ---- Operator prompts reach a terminal as direct input for the owner only -----------

    /// Points `FL_WIRE_TMUX_BIN` at a fake tmux that records its arguments in `<dir>/tmux.out`
    /// and reports every pane alive, then restores the variable on drop. Hold `TMUX_ENV_LOCK`.
    struct FakeTmux {
        out: std::path::PathBuf,
        prev: Option<std::ffi::OsString>,
    }

    impl FakeTmux {
        fn install(dir: &std::path::Path) -> Self {
            use std::os::unix::fs::PermissionsExt;

            let out = dir.join("tmux.out");
            let bin = dir.join("fake-tmux.sh");
            fs::write(
                &bin,
                format!(
                    "#!/bin/sh\necho \"$*\" >> \"{}\"\nif [ \"$1\" = \"display-message\" ] || [ \"$1\" = \"list-panes\" ]; then\n  echo \"%12\"\nelif [ \"$1\" = \"load-buffer\" ]; then\n  cat > /dev/null\nfi\n",
                    out.display()
                ),
            )
            .unwrap();
            fs::set_permissions(&bin, fs::Permissions::from_mode(0o755)).unwrap();
            let prev = std::env::var_os("FL_WIRE_TMUX_BIN");
            // SAFETY: callers hold TMUX_ENV_LOCK; the previous value is restored on drop.
            unsafe { std::env::set_var("FL_WIRE_TMUX_BIN", &bin) };
            Self { out, prev }
        }

        fn log(&self) -> String {
            fs::read_to_string(&self.out).unwrap_or_default()
        }

        fn forget(&self) {
            let _ = fs::remove_file(&self.out);
        }
    }

    impl Drop for FakeTmux {
        fn drop(&mut self) {
            // SAFETY: see `install`.
            unsafe {
                match self.prev.take() {
                    Some(v) => std::env::set_var("FL_WIRE_TMUX_BIN", v),
                    None => std::env::remove_var("FL_WIRE_TMUX_BIN"),
                }
            }
        }
    }

    /// A Claude route for `persona` whose key file names a tmux pane. The mock socket is
    /// returned so a test can see whether the peer-session path was used.
    fn install_claude_tmux_route(
        home: &std::path::Path,
        persona: &str,
    ) -> std::os::unix::net::UnixListener {
        use std::os::unix::net::UnixListener;

        let sock = home.join(format!("{persona}.sock"));
        let key = home.join(format!("{persona}.key"));
        fs::write(
            &key,
            json!({ "peerToken": "tok-hub", "tmux": "Felicity:@12.%12" }).to_string(),
        )
        .unwrap();
        let listener = UnixListener::bind(&sock).unwrap();
        listener.set_nonblocking(true).unwrap();
        install_route(
            home,
            persona,
            fl_wire::identity::VendorRoute::Claude {
                pid: 0,
                session_id: format!("cs-{persona}"),
                socket_path: sock,
                key_path: Some(key),
            },
        );
        listener
    }

    /// The `from` of the peer-session user frame the socket received, if it received one.
    fn socket_from(listener: &std::os::unix::net::UnixListener) -> Option<String> {
        use std::io::{BufRead, BufReader};

        let (stream, _) = listener.accept().ok()?;
        stream.set_nonblocking(false).unwrap();
        let lines: Vec<String> = BufReader::new(stream)
            .lines()
            .take(2)
            .map(|l| l.unwrap())
            .collect();
        let user: Value = serde_json::from_str(&lines[1]).unwrap();
        Some(user["from"].as_str().unwrap().to_string())
    }

    fn post_prompt(
        state: &HubState,
        persona: &str,
        token: &str,
        agent: Option<&str>,
        body: &Value,
    ) -> Value {
        let mut req = authed(
            "POST",
            &format!("/api/v1/sessions/{persona}/prompt"),
            token,
            body,
        );
        if let Some(agent) = agent {
            req = req.with_header("X-Fl-Agent", agent);
        }
        let resp = handle_http_request(state, &req);
        assert_eq!(resp.status, 200, "{}", error_text(&resp));
        resp.json_value().unwrap()
    }

    #[test]
    fn codex_prompt_completion_exact_steer_releases_generic_busy_tail() {
        use crate::prompt_completion::{Completion, Submission, test_turn};
        use std::io::Write;

        let tmp = TempDir::new().unwrap();
        let state = test_hub_state(&tmp);
        let thread = "thread";
        let rollout = tmp.path().join("rollout.jsonl");
        let path = rollout.to_str().unwrap();
        let time = stamp::now().to_string();
        let rows = test_turn(&time, "turn", "prompt");
        let header = json!({"type":"session_meta","payload":{"id":thread}});
        fs::write(&rollout, format!("{header}\n{}\n{}\n", rows[0], rows[1])).unwrap();
        let observation = discovery::parse_jsonl_transcript(&format!("{}\n", rows[1]));
        assert!(is_transcript_busy(&observation));
        let submission = Submission::capture(Some(path), thread);
        state.mark_codex_prompt_in_flight(
            thread,
            Completion::steered(Some(submission), "turn".into()),
        );
        assert!(state.is_session_busy_from_transcript(thread, Some(&observation), Some(path)));
        assert!(!state.session_in_flight_unconfirmed(thread));

        let mut terminal = rows[3].clone();
        terminal["payload"]["last_agent_message"] = Value::Null;
        terminal["timestamp"] = json!(stamp::now().to_string());
        let mut file = fs::OpenOptions::new().append(true).open(&rollout).unwrap();
        writeln!(file, "{terminal}").unwrap();
        assert!(state.is_session_busy_from_transcript(thread, None, Some(path)));
        assert!(!state.is_session_busy_from_transcript(thread, Some(&observation), Some(path)));
        assert!(!state.is_session_busy_from_transcript(thread, Some(&observation), Some(path)));

        let next = test_turn(&stamp::now().to_string(), "next", "new work");
        writeln!(file, "{}", next[0]).unwrap();
        assert!(state.is_session_busy_from_transcript(thread, Some(&observation), Some(path)));
    }

    #[test]
    fn codex_prompt_completion_no_flight_vetoes_only_fresh_active_commentary() {
        use crate::prompt_completion::test_turn;

        let tmp = TempDir::new().unwrap();
        let state = test_hub_state(&tmp);
        let path = tmp.path().join("rollout.jsonl");
        let path_str = path.to_str().unwrap();
        let header = json!({"type":"session_meta","payload":{"id":"thread"}});
        for (time, busy) in [
            (stamp::now().to_string(), true),
            ("2000-01-01T00:00:00Z".to_owned(), false),
        ] {
            let mut rows = test_turn(&time, "turn", "prompt");
            rows[2]["payload"]["phase"] = json!("commentary");
            let commentary = format!("{}\n{}\n{}\n", rows[0], rows[1], rows[2]);
            fs::write(&path, format!("{header}\n{commentary}")).unwrap();
            let observed = discovery::parse_jsonl_transcript(&commentary);
            assert!(!observed.is_empty());
            assert!(!is_transcript_busy(&observed));
            assert_eq!(
                state.is_session_busy_from_transcript("thread", Some(&observed), Some(path_str)),
                busy
            );
        }
        assert!(!state.session_in_flight_unconfirmed("thread"));
        assert!(state.prompt_queues.lock().unwrap().in_flight.is_empty());
    }

    #[test]
    fn codex_prompt_completion_does_not_clear_an_earlier_unknown_override() {
        use crate::prompt_completion::Completion;

        let tmp = TempDir::new().unwrap();
        let state = test_hub_state(&tmp);
        let session = "thread";
        let old = discovery::parse_jsonl_transcript(
            "{\"type\":\"assistant\",\"message\":{\"role\":\"assistant\",\"content\":\"old\"}}\n",
        );
        let new = discovery::parse_jsonl_transcript(concat!(
            "{\"type\":\"assistant\",\"message\":{\"role\":\"assistant\",\"content\":\"old\"}}\n",
            "{\"type\":\"user\",\"message\":{\"role\":\"user\",\"content\":\"later override\"}}\n",
            "{\"type\":\"assistant\",\"message\":{\"role\":\"assistant\",\"content\":\"new reply\"}}\n",
        ));
        state.mark_session_in_flight_from_observation(session, None);
        assert!(state.is_session_busy_from_turns(session, &old));
        state.mark_codex_prompt_in_flight(session, Completion::steered(None, "turn".into()));
        assert!(state.session_in_flight_unconfirmed(session));
        assert!(state.is_session_busy_from_turns(session, &new));
        assert!(state.session_in_flight_unconfirmed(session));
    }

    #[test]
    fn codex_prompt_completion_steer_does_not_replace_prior_vendor_queue() {
        use crate::prompt_completion::Completion;

        let tmp = TempDir::new().unwrap();
        let state = test_hub_state(&tmp);
        let session = "thread";
        state.mark_codex_prompt_in_flight(session, Completion::queued(None, "queued", None));
        state.mark_codex_prompt_in_flight(session, Completion::steered(None, "turn".into()));
        let guard = state.prompt_queues.lock().unwrap();
        assert!(
            guard.in_flight[session]
                .codex_completion
                .as_ref()
                .unwrap()
                .is_queued()
        );
    }

    #[test]
    fn codex_prompt_completion_compaction_preserves_prior_fences() {
        use crate::prompt_completion::{Completion, Submission};

        const CONTROL_SOCKET: &str = "FL_WIRE_CODEX_CONTROL_SOCK";
        struct RestoreSocket(Option<std::ffi::OsString>);
        impl Drop for RestoreSocket {
            fn drop(&mut self) {
                unsafe {
                    match self.0.take() {
                        Some(value) => std::env::set_var(CONTROL_SOCKET, value),
                        None => std::env::remove_var(CONTROL_SOCKET),
                    }
                }
            }
        }
        let _lock = TMUX_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let _control = RestoreSocket(std::env::var_os(CONTROL_SOCKET));
        for origin in [
            None,
            Some(UnconfirmedOrigin::Direct),
            Some(UnconfirmedOrigin::Queued),
        ] {
            let tmp = private_codex_fixture();
            let state = test_hub_state(&tmp);
            let thread = "thread-fixture";
            install_route(
                tmp.path(),
                "seat",
                fl_wire::identity::VendorRoute::Codex {
                    thread_id: thread.into(),
                    cwd: Some(tmp.path().into()),
                },
            );
            if let Some(origin) = origin {
                let socket = tmp.path().join("steer.sock");
                let server = mock_codex_control(&socket, "unconfirmed");
                unsafe { std::env::set_var(CONTROL_SOCKET, &socket) };
                let response = match origin {
                    UnconfirmedOrigin::Direct => post_prompt(
                        &state,
                        thread,
                        OWNER,
                        None,
                        &json!({"prompt":"uncertain steer","send_now":true}),
                    ),
                    UnconfirmedOrigin::Queued => {
                        let (item, _) = state.enqueue_session_prompt(
                            thread,
                            Some("seat".into()),
                            "uncertain steer".into(),
                            "uncertain steer".into(),
                            "owner".into(),
                            vec![],
                        );
                        call(
                            &state,
                            "POST",
                            &format!("/api/v1/sessions/{thread}/queue/{}/send-now", item.id),
                            OWNER,
                            &json!({}),
                        )
                        .json_value()
                        .unwrap()
                    }
                };
                assert_eq!(response["delivery_stage"], "unconfirmed", "{response}");
                assert_eq!(server.join().unwrap().last().unwrap(), "turn/steer");
            } else {
                state.mark_codex_prompt_in_flight(
                    thread,
                    Completion::queued(
                        Some(Submission::capture(None, thread)),
                        "previous queue admission",
                        None,
                    ),
                );
            }
            let old = discovery::parse_jsonl_transcript(
                "{\"type\":\"assistant\",\"message\":{\"role\":\"assistant\",\"content\":\"old\"}}\n",
            );
            assert!(state.is_session_busy_for_prompt_for_adapter(
                thread,
                Some(&old),
                None,
                None,
                Some(codex_route::VENDOR_ID),
                true,
            ));
            let flight = || state.prompt_queues.lock().unwrap().in_flight[thread].clone();
            let before_flight = flight();
            assert!(!before_flight.unknown_overridden);
            assert_eq!(before_flight.baseline_turn_count, origin.map(|_| old.len()));
            assert_eq!(
                before_flight.direct_unconfirmed.is_some(),
                origin == Some(UnconfirmedOrigin::Direct)
            );
            assert_eq!(
                before_flight.unwind_queue_keys.is_some(),
                origin == Some(UnconfirmedOrigin::Queued)
            );

            let send_compact = |rpc_error| {
                let socket = tmp.path().join(if rpc_error {
                    "rejected.sock"
                } else {
                    "compact.sock"
                });
                let listener = std::os::unix::net::UnixListener::bind(&socket).unwrap();
                let server = std::thread::spawn(move || {
                    let (stream, _) = listener.accept().unwrap();
                    serve_mock_codex_control_raw(stream, |request| {
                        let id = &request["id"];
                        let reply = match request["method"].as_str().unwrap() {
                            "initialize" => json!({"id":id, "result":{}}),
                            "thread/compact/start" => {
                                assert_eq!(request["params"]["threadId"], thread);
                                if rpc_error {
                                    json!({"id":id, "error":{"code":-32000, "message":"fixture compact refusal"}})
                                } else {
                                    json!({"id":id, "result":{}})
                                }
                            }
                            other => panic!("unexpected compaction method: {other}"),
                        };
                        Some(serde_json::to_vec(&reply).unwrap())
                    })
                });
                unsafe { std::env::set_var(CONTROL_SOCKET, &socket) };
                let compact = post_prompt(
                    &state,
                    thread,
                    OWNER,
                    None,
                    &json!({"prompt":"/compact","send_now":true}),
                );
                assert_eq!(
                    server.join().unwrap(),
                    ["initialize", "initialized", "thread/compact/start"]
                );
                compact
            };
            let visibility = || {
                let mut view = handle_http_request(
                    &state,
                    &HttpRequest::new("GET", "/api/v1/doctor/prompt-queue")
                        .with_header("Authorization", format!("Bearer {OWNER}")),
                )
                .json_value()
                .unwrap();
                for row in view["unconfirmed_dispatches"].as_array_mut().unwrap() {
                    row.as_object_mut().unwrap().remove("age_ms");
                }
                for row in view["queue"].as_array_mut().unwrap() {
                    row.as_object_mut().unwrap().remove("unconfirmed_age_ms");
                }
                view
            };
            let before = visibility();
            let flight_fields = |flight: &InFlightPrompt| {
                (
                    flight.baseline_turn_count,
                    flight.baseline_busy,
                    flight.require_observed_completion,
                    flight.dispatch,
                    flight.unknown_overridden,
                    flight.unwind_queue_keys.clone(),
                    flight.dispatched_at_ms,
                    flight
                        .direct_unconfirmed
                        .map(|row| (row.id, row.started_at)),
                )
            };
            for rpc_error in [false, true] {
                let compact = send_compact(rpc_error);
                if rpc_error {
                    assert_eq!(compact["delivery_stage"], "unconfirmed", "{compact}");
                    assert_eq!(compact["delivered"], false, "{compact}");
                    assert!(
                        compact["delivery_error"]
                            .as_str()
                            .unwrap()
                            .contains("fixture compact refusal"),
                        "{compact}"
                    );
                } else {
                    assert_eq!(
                        compact["delivery_stage"], "compaction_accepted",
                        "{compact}"
                    );
                    assert_eq!(compact["delivered"], true, "{compact}");
                }
                assert_eq!(
                    compact["in_flight_unconfirmed"],
                    origin.is_some(),
                    "{compact}"
                );
                let mut after = visibility();
                if before["codex_direct_journal"].is_null() {
                    // First-use Compact may establish authority with an empty journal.
                    assert_eq!(after["codex_direct_journal"]["pending"], json!([]));
                    after["codex_direct_journal"] = Value::Null;
                }
                assert_eq!(after, before);

                let after_flight = flight();
                assert_eq!(flight_fields(&after_flight), flight_fields(&before_flight));
                match (
                    &before_flight.codex_completion,
                    &after_flight.codex_completion,
                ) {
                    (Some(before), Some(after)) => assert!(Arc::ptr_eq(before, after)),
                    (None, None) => {}
                    _ => panic!("compaction changed the prior Codex completion"),
                }
            }

            let later = discovery::parse_jsonl_transcript(concat!(
                "{\"type\":\"assistant\",\"message\":{\"role\":\"assistant\",\"content\":\"old\"}}\n",
                "{\"type\":\"user\",\"message\":{\"role\":\"user\",\"content\":\"later\"}}\n",
                "{\"type\":\"assistant\",\"message\":{\"role\":\"assistant\",\"content\":\"new reply\"}}\n",
            ));
            assert!(!is_transcript_busy(&later));
            assert_eq!(
                state.is_session_busy_for_prompt_for_adapter(
                    thread,
                    Some(&later),
                    None,
                    None,
                    Some(codex_route::VENDOR_ID),
                    true,
                ),
                origin.is_none()
            );
        }
    }

    #[test]
    fn codex_prompt_completion_unsupported_acceptance_uses_legacy_baseline() {
        let tmp = TempDir::new().unwrap();
        let state = test_hub_state(&tmp);
        let session = "thread";
        state.mark_codex_accepted_without_submission(session);
        assert!(state.is_session_busy_from_observation(session, None));
        assert!(!state.session_in_flight_unconfirmed(session));
        let idle = discovery::parse_jsonl_transcript(
            "{\"type\":\"assistant\",\"message\":{\"role\":\"assistant\",\"content\":\"old\"}}\n",
        );
        assert!(state.is_session_busy_for_prompt_for_adapter(
            session,
            Some(&idle),
            None,
            None,
            Some(codex_route::VENDOR_ID),
            true,
        ));
        state
            .prompt_queues
            .lock()
            .unwrap()
            .in_flight
            .get_mut(session)
            .unwrap()
            .dispatched_at_ms -= 300_001;
        assert!(!state.is_session_busy_for_prompt_for_adapter(
            session,
            Some(&idle),
            None,
            None,
            Some(codex_route::VENDOR_ID),
            true,
        ));
    }

    #[test]
    fn codex_prompt_completion_drains_fifo_after_fast_send_and_changing_read() {
        codex_completion_drains_fifo(CodexFirstDispatch::Prefixed);
    }

    #[test]
    fn codex_prompt_completion_orders_raw_and_native_queue_heads() {
        let thread = "73000000-0000-4000-8000-000000000002";
        let alias = format!("codex-{thread}");
        for request_target in [thread, alias.as_str()] {
            let tmp = TempDir::new().unwrap();
            let state = test_hub_state(&tmp);
            let (older, _) = state.enqueue_session_prompt(
                &alias,
                None,
                "older raw".into(),
                "older raw".into(),
                "ferris".into(),
                vec![],
            );
            install_route(
                tmp.path(),
                "seat",
                fl_wire::identity::VendorRoute::Codex {
                    thread_id: thread.into(),
                    cwd: Some(tmp.path().into()),
                },
            );
            let accepted = post_prompt(
                &state,
                request_target,
                OWNER,
                None,
                &json!({"prompt":"newer native"}),
            );
            assert_eq!(accepted["queued"], true, "{accepted}");
            assert_eq!(accepted["session_id"], thread);
            assert_eq!(state.session_queue(&alias), [older]);
            let newer = state.session_queue(thread);
            assert_eq!(newer.len(), 1);

            let _delivery = crate::api::stub_queued_delivery_success();
            crate::api::reset_queued_delivery_calls();
            drain_ready_session_queues(&state);
            assert_eq!(crate::api::queued_delivery_calls(), 1);
            assert!(state.session_queue(&alias).is_empty());
            assert_eq!(state.session_queue(thread), newer);

            state.clear_session_in_flight(thread);
            drain_ready_session_queues(&state);
            assert_eq!(crate::api::queued_delivery_calls(), 2);
            assert!(state.session_queue(thread).is_empty());
        }
    }

    #[test]
    fn codex_prompt_completion_paired_reads_and_exact_actions_preserve_raw_evidence() {
        let tmp = TempDir::new().unwrap();
        let state = test_hub_state(&tmp);
        let thread = "73000000-0000-4000-8000-000000000007";
        let alias = format!("codex-{thread}");
        let (older, _) = state.enqueue_session_prompt(
            &alias,
            None,
            "older raw".into(),
            "older raw".into(),
            "ferris".into(),
            vec![],
        );
        install_route(
            tmp.path(),
            "seat",
            fl_wire::identity::VendorRoute::Codex {
                thread_id: thread.into(),
                cwd: Some(tmp.path().into()),
            },
        );
        let sessions = tmp.path().join(".codex/sessions/2026/12/07");
        fs::create_dir_all(&sessions).unwrap();
        let rollout = sessions.join(format!("rollout-2026-12-07T01-00-00-{thread}.jsonl"));
        let header = json!({"type":"session_meta","payload":{"id":thread,"cwd":tmp.path()}});
        let completed = crate::prompt_completion::test_turn(
            &stamp::now().to_string(),
            "native-turn",
            "completed message",
        );
        fs::write(
            rollout,
            std::iter::once(header)
                .chain(completed)
                .map(|row| format!("{row}\n"))
                .collect::<String>(),
        )
        .unwrap();

        let item_path = format!("queue/{}", older.id);
        let send_path = format!("{item_path}/send-now");
        let for_session = |session: &str, method: &str, path: &str, token: &str, body: &Value| {
            let req = authed(
                method,
                &format!("/api/v1/sessions/{session}/{path}"),
                token,
                body,
            )
            .with_header("X-Fl-Agent", "mallory");
            handle_http_request(&state, &req)
        };
        let call = |method: &str, path: &str, token: &str, body: &Value| {
            for_session(thread, method, path, token, body)
        };
        let edited = call("PATCH", &item_path, OWNER, &json!({"prompt":"edited raw"}));
        assert_eq!(edited.status, 200, "{}", error_text(&edited));
        assert_eq!(
            edited.json_value().unwrap()["queued_prompt"]["session_id"],
            alias
        );

        let (_, claim) = state
            .claim_queued_for_dispatch(&alias, &alias, &older.id, false)
            .unwrap();
        drop(claim);
        let mut events = state.subscribe();
        let receipt = post_prompt(
            &state,
            "seat",
            OWNER,
            None,
            &json!({"prompt":"newer native"}),
        );
        let newer = &receipt["queued_prompt"];
        assert_eq!(receipt["session_id"], thread);
        assert_eq!(receipt["in_flight_unconfirmed"], true);
        assert_eq!(receipt["queue"][0]["id"], older.id);
        assert_eq!(&receipt["queue"][1], newer);
        let admitted = events.try_recv().unwrap();
        assert_eq!(admitted.event, "queue_updated");
        assert_eq!(admitted.data["in_flight_unconfirmed"], true);
        assert_eq!(admitted.data["queue"], receipt["queue"]);
        let _delivery = crate::api::stub_queued_delivery_success();
        crate::api::reset_queued_delivery_calls();

        for session in [thread, alias.as_str(), "seat"] {
            for path in ["transcript", "queue"] {
                let response = for_session(session, "GET", path, OWNER, &Value::Null);
                assert_eq!(
                    response.status,
                    200,
                    "{session}/{path}: {}",
                    error_text(&response)
                );
                let body = response.json_value().unwrap();
                assert_eq!(body["is_busy"], true, "{session}/{path}: {body}");
                assert_eq!(
                    body["in_flight_unconfirmed"], true,
                    "{session}/{path}: {body}"
                );
                assert_eq!(body["is_working"], false, "{session}/{path}: {body}");
                if path == "transcript" {
                    assert_eq!(body["resolved_session_id"], thread);
                    assert!(body["total_turns"].as_u64().unwrap() > 0);
                }
                let queue = body["queue"].as_array().unwrap();
                assert_eq!(queue.len(), 2);
                assert_eq!(queue[0]["id"], older.id);
                assert_eq!(queue[0]["session_id"], alias);
                assert_eq!(queue[0]["by"], "ferris");
                assert_eq!(queue[0]["prompt"], "edited raw");
                assert_eq!(&queue[1], newer);
            }
        }
        assert_eq!(
            for_session("seat", "DELETE", &item_path, OWNER, &Value::Null).status,
            404
        );
        assert_eq!(call("POST", &send_path, OWNER, &Value::Null).status, 409);
        assert_eq!(call("DELETE", &item_path, PEER, &Value::Null).status, 403);
        assert_eq!(crate::api::queued_delivery_calls(), 0);

        let removed = call("DELETE", &item_path, OWNER, &Value::Null);
        assert_eq!(removed.status, 200, "{}", error_text(&removed));
        assert_eq!(removed.json_value().unwrap()["queue"], json!([newer]));
        assert!(!state.session_in_flight_unconfirmed(&alias));
        let (later_raw, _) = state.enqueue_session_prompt(
            &alias,
            None,
            "later raw".into(),
            "later raw".into(),
            "ferris".into(),
            vec![],
        );
        let mut events = state.subscribe();
        drain_ready_session_queues(&state);
        assert_eq!(crate::api::queued_delivery_calls(), 1);
        assert!(state.session_queue(thread).is_empty());
        for event in ["prompt_sent", "queue_updated"] {
            let frame = events.try_recv().unwrap();
            assert_eq!(frame.event, event);
            assert_eq!(frame.data["session_id"], thread);
            assert_eq!(frame.data["in_flight_unconfirmed"], false);
            assert_eq!(frame.data["queue"], json!([later_raw]));
        }
        assert_eq!(
            call(
                "DELETE",
                &format!("queue/{}", later_raw.id),
                OWNER,
                &Value::Null
            )
            .status,
            200
        );

        let (ready, _) = state.enqueue_session_prompt(
            &alias,
            None,
            "ready raw".into(),
            "ready raw".into(),
            "ferris".into(),
            vec![],
        );
        let sent = call(
            "POST",
            &format!("queue/{}/send-now", ready.id),
            OWNER,
            &Value::Null,
        );
        assert_eq!(sent.status, 200, "{}", error_text(&sent));
        assert_eq!(crate::api::queued_delivery_calls(), 2);
        assert!(state.session_queue(&alias).is_empty());

        state.mark_codex_dispatch_unconfirmed(&alias, crate::UnconfirmedOrigin::Direct);
        let (unrelated, _) = state.enqueue_session_prompt(
            &alias,
            None,
            "draft".into(),
            "draft".into(),
            "ferris".into(),
            vec![],
        );
        let removed = call(
            "DELETE",
            &format!("queue/{}", unrelated.id),
            OWNER,
            &Value::Null,
        );
        assert_eq!(removed.status, 200, "{}", error_text(&removed));
        assert_eq!(removed.json_value().unwrap()["is_busy"], true);
        assert!(state.session_in_flight_unconfirmed(&alias));
    }

    #[test]
    fn codex_prompt_completion_keeps_unresolved_raw_flight_after_discovery() {
        let tmp = TempDir::new().unwrap();
        let state = test_hub_state(&tmp);
        let thread = "73000000-0000-4000-8000-000000000003";
        let alias = format!("codex-{thread}");
        state.mark_codex_dispatch_unconfirmed(&alias, crate::UnconfirmedOrigin::Direct);
        install_route(
            tmp.path(),
            "seat",
            fl_wire::identity::VendorRoute::Codex {
                thread_id: thread.into(),
                cwd: Some(tmp.path().into()),
            },
        );

        let accepted = post_prompt(&state, thread, OWNER, None, &json!({"prompt":"next"}));
        assert_eq!(accepted["queued"], true, "{accepted}");
        let _delivery = crate::api::stub_queued_delivery_success();
        crate::api::reset_queued_delivery_calls();
        let idle = discovery::parse_jsonl_transcript(
            "{\"type\":\"assistant\",\"message\":{\"role\":\"assistant\",\"content\":\"later reply\"}}\n",
        );
        assert!(state.is_session_busy_for_prompt(thread, Some(&idle), None, Some(&alias)));
        drain_ready_session_queues(&state);
        assert_eq!(crate::api::queued_delivery_calls(), 0);
        assert_eq!(state.session_queue(thread).len(), 1);
        assert!(state.session_queue(&alias).is_empty());
        assert!(state.session_in_flight_unconfirmed(&alias));
        assert_eq!(
            state.prompt_queues.lock().unwrap().in_flight[&alias].baseline_turn_count,
            None,
        );
    }

    fn reveal_codex_route_before_prompt_delivery(home: &Path, thread: &'static str) {
        let home = home.to_path_buf();
        crate::api::before_next_prompt_dispatch(move || {
            install_route(
                &home,
                "seat",
                fl_wire::identity::VendorRoute::Codex {
                    thread_id: thread.into(),
                    cwd: Some(home.clone()),
                },
            );
            discovery::note_route_file_scan(
                crate::discovery::RouteFiles::for_home(Some(&home)),
                Instant::now(),
            );
        });
    }

    #[test]
    fn codex_prompt_completion_late_route_defers_direct_behind_other_key() {
        let thread = "73000000-0000-4000-8000-000000000007";
        let legacy = format!("codex-{thread}");
        for (request, other) in [(thread, legacy.as_str()), (legacy.as_str(), thread)] {
            let tmp = TempDir::new().unwrap();
            let state = test_hub_state(&tmp);
            state.mark_codex_dispatch_unconfirmed(other, crate::UnconfirmedOrigin::Direct);
            reveal_codex_route_before_prompt_delivery(tmp.path(), thread);

            let accepted = post_prompt(&state, request, OWNER, None, &json!({"prompt":"next"}));
            assert_eq!(accepted["queued"], true, "{accepted}");
            assert_eq!(accepted["session_id"], thread, "{accepted}");
            let deferred = state.session_queue(thread);
            assert_eq!(deferred.len(), 1);
            assert_eq!(deferred[0].prompt, "next");
            assert_eq!(deferred[0].delivery_state, QueuedDeliveryState::Pending);
            assert_eq!(
                deferred[0].intended_codex_thread_id.as_deref(),
                Some(thread)
            );
            let queues = state.prompt_queues.lock().unwrap();
            assert_eq!(queues.in_flight.len(), 1);
            assert!(queues.in_flight.contains_key(other));
            assert!(queues.active_queue_sends.is_empty());
        }
    }

    #[test]
    fn codex_prompt_completion_late_direct_deferral_keeps_admission_order() {
        let tmp = TempDir::new().unwrap();
        let state = Arc::new(test_hub_state(&tmp));
        let thread = "73000000-0000-4000-8000-000000000010";
        let legacy = format!("codex-{thread}");
        let (previous, _) = state.enqueue_session_prompt(
            &legacy,
            None,
            "previous raw".into(),
            "previous raw".into(),
            "ferris".into(),
            vec![],
        );
        let during_dispatch = Arc::clone(&state);
        let home = tmp.path().to_owned();
        crate::api::before_next_prompt_dispatch(move || {
            let accepted = post_prompt(
                &during_dispatch,
                thread,
                OWNER,
                None,
                &json!({"prompt":"concurrent"}),
            );
            assert_eq!(accepted["queued"], true, "{accepted}");
            install_route(
                &home,
                "seat",
                fl_wire::identity::VendorRoute::Codex {
                    thread_id: thread.into(),
                    cwd: Some(home.clone()),
                },
            );
            discovery::note_route_file_scan(
                crate::discovery::RouteFiles::for_home(Some(&home)),
                Instant::now(),
            );
        });

        let accepted = post_prompt(
            &state,
            thread,
            OWNER,
            None,
            &json!({"prompt":"first native"}),
        );
        assert_eq!(accepted["queued"], true, "{accepted}");
        assert_eq!(
            state.session_queue(&legacy).as_slice(),
            std::slice::from_ref(&previous)
        );
        let queued = state.session_queue(thread);
        assert_eq!(queued.len(), 2);
        assert_eq!(queued[0].prompt, "first native");
        assert_eq!(queued[1].prompt, "concurrent");
        assert!(previous.admission_seq < queued[0].admission_seq);
        assert!(queued[0].admission_seq < queued[1].admission_seq);
    }

    #[test]
    fn codex_prompt_completion_late_route_keeps_ordinary_queue_item_pending() {
        let tmp = TempDir::new().unwrap();
        let state = test_hub_state(&tmp);
        let thread = "73000000-0000-4000-8000-000000000008";
        let legacy = format!("codex-{thread}");
        state.mark_codex_dispatch_unconfirmed(thread, crate::UnconfirmedOrigin::Direct);
        let (queued, _) = state.enqueue_session_prompt(
            &legacy,
            None,
            "ordinary queued".into(),
            "ordinary queued".into(),
            "ferris".into(),
            vec![],
        );
        reveal_codex_route_before_prompt_delivery(tmp.path(), thread);
        let _delivery = crate::api::stub_queued_delivery_success();
        crate::api::reset_queued_delivery_calls();

        drain_ready_session_queues(&state);
        assert_eq!(crate::api::queued_delivery_calls(), 0);
        let retained = state.session_queue(&legacy);
        assert_eq!(retained.len(), 1);
        assert_eq!(retained[0].id, queued.id);
        assert_eq!(retained[0].delivery_state, QueuedDeliveryState::Pending);
        let queues = state.prompt_queues.lock().unwrap();
        assert_eq!(queues.in_flight.len(), 1);
        assert!(queues.in_flight.contains_key(thread));
        assert!(queues.active_queue_sends.is_empty());
    }

    #[test]
    fn codex_send_now_late_route_cannot_bypass_other_active_claim() {
        let tmp = TempDir::new().unwrap();
        let state = test_hub_state(&tmp);
        let thread = "73000000-0000-4000-8000-000000000009";
        let legacy = format!("codex-{thread}");
        let (older, _) = state.enqueue_session_prompt(
            &legacy,
            None,
            "legacy active".into(),
            "legacy active".into(),
            "ferris".into(),
            vec![],
        );
        let (_, active) = state
            .claim_queued_for_dispatch(&legacy, &legacy, &older.id, false)
            .unwrap();
        reveal_codex_route_before_prompt_delivery(tmp.path(), thread);

        let request = authed(
            "POST",
            &format!("/api/v1/sessions/{thread}/prompt"),
            OWNER,
            &json!({"prompt":"explicit override", "send_now":true}),
        );
        let response = handle_http_request(&state, &request);
        assert_eq!(response.status, 409, "{}", error_text(&response));
        let body = response.json_value().unwrap();
        assert_eq!(body["refusal_reason"], "dispatch_busy", "{body}");
        assert_eq!(
            state.session_queue(&legacy)[0].delivery_state,
            QueuedDeliveryState::Sending
        );
        assert!(state.session_queue(thread).is_empty());
        let queues = state.prompt_queues.lock().unwrap();
        assert_eq!(queues.active_queue_sends.len(), 1);
        assert!(queues.active_queue_sends.contains(&legacy));
        assert!(queues.in_flight.is_empty());
        drop(queues);
        active.finish();
    }

    #[test]
    fn codex_prompt_completion_ages_only_known_legacy_raw_acceptance() {
        let tmp = TempDir::new().unwrap();
        let state = test_hub_state(&tmp);
        let thread = "73000000-0000-4000-8000-000000000005";
        let alias = format!("codex-{thread}");
        let idle = discovery::parse_jsonl_transcript(
            "{\"type\":\"assistant\",\"message\":{\"role\":\"assistant\",\"content\":\"older reply\"}}\n",
        );
        state.mark_codex_accepted_without_submission(&alias);
        assert!(state.is_session_busy_for_prompt(thread, Some(&idle), None, Some(&alias)));
        state
            .prompt_queues
            .lock()
            .unwrap()
            .in_flight
            .get_mut(&alias)
            .unwrap()
            .dispatched_at_ms -= 300_001;
        assert!(state.is_session_busy_for_prompt(thread, None, None, Some(&alias)));
        assert!(state.is_session_busy_for_prompt(thread, Some(&[]), None, Some(&alias)));
        assert!(!state.is_session_busy_for_prompt(thread, Some(&idle), None, Some(&alias)));
    }

    #[test]
    fn codex_prompt_completion_does_not_pair_other_vendors_prefixed_persona() {
        let tmp = TempDir::new().unwrap();
        let state = test_hub_state(&tmp);
        let thread = "73000000-0000-4000-8000-000000000006";
        let alias = format!("codex-{thread}");
        state.mark_session_in_flight_from_observation(&alias, None);
        install_route(
            tmp.path(),
            "seat",
            fl_wire::identity::VendorRoute::Codex {
                thread_id: thread.into(),
                cwd: Some(tmp.path().into()),
            },
        );
        install_route(
            tmp.path(),
            &alias,
            webhook_route(&tmp.path().join("unused")),
        );
        crate::api::refuse_next_prompt_push(|| {});

        let response = post_prompt(&state, thread, OWNER, None, &json!({"prompt":"native"}));
        assert_eq!(response["queued"], false, "{response}");
        assert_eq!(response["session_id"], thread);
        assert!(state.session_queue(thread).is_empty());
        assert!(state.session_in_flight_unconfirmed(&alias));
    }

    #[test]
    fn codex_prompt_completion_retains_newer_raw_claim_and_uncertain_item() {
        let tmp = TempDir::new().unwrap();
        let state = test_hub_state(&tmp);
        let thread = "73000000-0000-4000-8000-000000000004";
        let alias = format!("codex-{thread}");
        let (older, _) = state.enqueue_session_prompt(
            thread,
            None,
            "older native".into(),
            "older native".into(),
            "ferris".into(),
            vec![],
        );
        let (newer, _) = state.enqueue_session_prompt(
            &alias,
            None,
            "newer raw".into(),
            "newer raw".into(),
            "ferris".into(),
            vec![],
        );
        let (_, raw_claim) = state
            .claim_queued_for_dispatch(&alias, &alias, &newer.id, false)
            .unwrap();
        install_route(
            tmp.path(),
            "seat",
            fl_wire::identity::VendorRoute::Codex {
                thread_id: thread.into(),
                cwd: Some(tmp.path().into()),
            },
        );
        let _delivery = crate::api::stub_queued_delivery_success();
        crate::api::reset_queued_delivery_calls();
        drain_ready_session_queues(&state);
        assert_eq!(crate::api::queued_delivery_calls(), 0);
        assert_eq!(
            state.session_queue(thread).as_slice(),
            std::slice::from_ref(&older)
        );
        assert_eq!(
            state.session_queue(&alias)[0].delivery_state,
            QueuedDeliveryState::Sending
        );

        // Retained queue evidence still fences ordinary sends if a separate flight
        // has already reconciled or an explicit override could not register one.
        state.finish_queued_prompt(
            &alias,
            &newer.id,
            Err(fl_wire::dispatcher::PushError::Failed("uncertain".into())),
        );
        raw_claim.finish();
        drain_ready_session_queues(&state);
        assert_eq!(crate::api::queued_delivery_calls(), 0);
        assert_eq!(state.session_queue(thread), [older]);
        assert_eq!(
            state.session_queue(&alias)[0].delivery_state,
            QueuedDeliveryState::Unconfirmed
        );
        state.remove_queued_prompt(&alias, &newer.id).unwrap();
        drain_ready_session_queues(&state);
        assert_eq!(crate::api::queued_delivery_calls(), 1);
        assert!(state.session_queue(thread).is_empty());
    }

    #[test]
    fn codex_send_now_prefixed_legacy_queue_adopts_exact_completion() {
        codex_completion_drains_fifo(CodexFirstDispatch::QueuedSendNow);
    }

    #[test]
    fn codex_prompt_completion_late_native_and_prefixed_route_drain_fifo() {
        codex_completion_drains_fifo(CodexFirstDispatch::LateNative);
        codex_completion_drains_fifo(CodexFirstDispatch::LatePrefixed);
    }

    #[test]
    fn codex_prompt_completion_late_active_route_defers_until_native_terminal() {
        codex_completion_drains_fifo(CodexFirstDispatch::LateActiveNative);
        codex_completion_drains_fifo(CodexFirstDispatch::LateActivePrefixed);
    }

    #[test]
    fn codex_prompt_completion_late_first_rollout_drains_fifo() {
        codex_completion_drains_fifo(CodexFirstDispatch::LateFirstRollout);
    }

    #[test]
    fn codex_prompt_completion_long_pre_cursor_turn_drains_fifo() {
        codex_completion_drains_fifo(CodexFirstDispatch::LongNative);
    }

    enum CodexFirstDispatch {
        Prefixed,
        QueuedSendNow,
        LongNative,
        LateNative,
        LatePrefixed,
        LateActiveNative,
        LateActivePrefixed,
        LateFirstRollout,
    }

    fn private_codex_fixture() -> TempDir {
        use std::os::unix::fs::PermissionsExt;
        tempfile::Builder::new()
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir()
            .unwrap()
    }

    fn codex_completion_drains_fifo(first_dispatch: CodexFirstDispatch) {
        use std::io::Write;

        let queued_send_now = matches!(first_dispatch, CodexFirstDispatch::QueuedSendNow);
        let long_native = matches!(first_dispatch, CodexFirstDispatch::LongNative);
        let late = !matches!(
            first_dispatch,
            CodexFirstDispatch::Prefixed
                | CodexFirstDispatch::QueuedSendNow
                | CodexFirstDispatch::LongNative
        );
        let late_active = matches!(
            first_dispatch,
            CodexFirstDispatch::LateActiveNative | CodexFirstDispatch::LateActivePrefixed
        );
        let late_first_rollout = matches!(first_dispatch, CodexFirstDispatch::LateFirstRollout);
        let _lock = TMUX_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let tmp = private_codex_fixture();
        let state = test_hub_state(&tmp);
        let calls = std::sync::Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        struct RestoreEnv(&'static str, Option<std::ffi::OsString>);
        impl Drop for RestoreEnv {
            fn drop(&mut self) {
                unsafe {
                    match self.1.take() {
                        Some(value) => std::env::set_var(self.0, value),
                        None => std::env::remove_var(self.0),
                    }
                }
            }
        }
        let _restore = ["CODEX_HOME", "FL_WIRE_CODEX_CONTROL_SOCK"]
            .map(|key| RestoreEnv(key, std::env::var_os(key)));
        let codex_home = tmp.path().join(".codex");
        unsafe {
            std::env::set_var("CODEX_HOME", &codex_home);
        };

        let thread = "73000000-0000-4000-8000-000000000001";
        let alias = format!("codex-{thread}");
        let target = if matches!(
            first_dispatch,
            CodexFirstDispatch::LateNative
                | CodexFirstDispatch::LateActiveNative
                | CodexFirstDispatch::LongNative
        ) {
            thread
        } else {
            &alias
        };
        let install = move |home: &Path| {
            install_route(
                home,
                "seat",
                fl_wire::identity::VendorRoute::Codex {
                    thread_id: thread.into(),
                    cwd: Some(home.into()),
                },
            );
        };
        if !late {
            install(tmp.path());
        }
        let sessions = codex_home.join("sessions/2026/12/07");
        fs::create_dir_all(&sessions).unwrap();
        let rollout = sessions.join(format!("rollout-2026-12-07T01-00-00-{thread}.jsonl"));
        let header = json!({"type":"session_meta","payload":{"id":thread,"cwd":tmp.path()}});
        let time = stamp::now().to_string();
        let old = crate::prompt_completion::test_turn(&time, "old-turn", "old message");
        let initial_rollout = std::iter::once(header.clone())
            .chain(old)
            .map(|row| format!("{row}\n"))
            .collect::<String>();
        if !late {
            fs::write(&rollout, &initial_rollout).unwrap();
        }

        let socket = codex_home.join("app-server-control/app-server-control.sock");
        fs::create_dir_all(socket.parent().unwrap()).unwrap();
        let listener = std::os::unix::net::UnixListener::bind(&socket).unwrap();
        unsafe {
            std::env::set_var("FL_WIRE_CODEX_CONTROL_SOCK", &socket);
        }
        let expected_rollout = rollout.clone();
        let recorded = calls.clone();
        let inspection = std::thread::spawn(move || {
            listener.set_nonblocking(true).unwrap();
            let mut inspections =
                [(true, false), (false, true), (false, false), (false, false)].into_iter();
            for _ in 0..7 {
                let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
                let stream = loop {
                    match listener.accept() {
                        Ok((stream, _)) => break stream,
                        Err(error)
                            if error.kind() == std::io::ErrorKind::WouldBlock
                                && std::time::Instant::now() < deadline =>
                        {
                            std::thread::sleep(std::time::Duration::from_millis(5));
                        }
                        Err(error) => panic!("expected a native Codex connection: {error}"),
                    }
                };
                let mut probe = None;
                let methods = serve_mock_codex_control(stream, |request| {
                    match request["method"].as_str().unwrap() {
                        "initialize" => {
                            assert_eq!(request["params"]["capabilities"]["experimentalApi"], true);
                            Some(json!({"userAgent":"codex-cli/0.177.1"}))
                        }
                        "thread/read" => {
                            assert_eq!(
                                request["params"],
                                json!({"threadId":thread,"includeTurns":false})
                            );
                            // The Hub runs three adds and four read-only occupancy probes.
                            let adds = recorded.lock().unwrap().len();
                            let wrong_rollout = adds == 1 && inspections.len() == 3;
                            let path = if wrong_rollout {
                                "/wrong.jsonl"
                            } else {
                                expected_rollout.to_str().unwrap()
                            };
                            Some(
                                json!({"thread":{"id":thread,"path":path,"status":{"type":"idle"},"canAcceptDirectInput":true}}),
                            )
                        }
                        "thread/queue/list" => {
                            assert_eq!(request["params"], json!({"threadId":thread,"limit":1}));
                            let (occupied, wrong_rollout) = inspections.next().unwrap();
                            assert!(!wrong_rollout);
                            probe = Some(occupied);
                            Some(if occupied {
                                json!({"data":[{"id":"still-pending","text":"first"}],"nextCursor":null})
                            } else {
                                json!({"data":[],"nextCursor":null})
                            })
                        }
                        "thread/queue/add" => {
                            let params = &request["params"];
                            assert_eq!(params["threadId"], thread);
                            recorded
                                .lock()
                                .unwrap()
                                .push(params["input"][0]["text"].as_str().unwrap().into());
                            Some(codex_queue_add_ack(params))
                        }
                        other => panic!("unexpected native control method: {other}"),
                    }
                });
                let mut expected = vec!["initialize", "initialized", "thread/read"];
                if methods
                    .last()
                    .is_some_and(|method| method == "thread/queue/add")
                {
                    expected.push("thread/queue/add");
                } else if let Some(occupied) = probe {
                    expected.push("thread/queue/list");
                    if !occupied {
                        expected.push("thread/read");
                    }
                } else {
                    assert_eq!(inspections.next(), Some((false, true)));
                }
                assert_eq!(methods, expected);
            }
        });

        let mut prior_turn = crate::prompt_completion::test_turn(
            &stamp::now().to_string(),
            "before-late",
            "an earlier native input",
        );
        prior_turn[2]["payload"]["phase"] = json!("commentary");
        if long_native {
            prior_turn[0]["payload"]["turn_attribution"]["turn_trigger"] = json!("user");
            let mut file = fs::OpenOptions::new().append(true).open(&rollout).unwrap();
            let mut long_comment = prior_turn[2].clone();
            long_comment["payload"]["content"][0]["text"] = json!("x".repeat(300 * 1024));
            // The native start falls outside the activity sample, while its
            // latest complete commentary still identifies the exact turn.
            for row in [
                &prior_turn[0],
                &prior_turn[1],
                &long_comment,
                &prior_turn[2],
            ] {
                writeln!(file, "{row}").unwrap();
            }
        }
        if late {
            let home = tmp.path().to_path_buf();
            let path = rollout.clone();
            let active_rows = prior_turn[..3].to_vec();
            crate::api::before_next_prompt_dispatch(move || {
                if !late_first_rollout {
                    fs::write(&path, initial_rollout).unwrap();
                }
                if late_active {
                    let mut file = fs::OpenOptions::new().append(true).open(path).unwrap();
                    for row in active_rows {
                        writeln!(file, "{row}").unwrap();
                    }
                }
                install(&home);
                discovery::note_route_file_scan(
                    crate::discovery::RouteFiles::for_home(Some(&home)),
                    Instant::now(),
                );
            });
        }
        if late_active {
            let held = post_prompt(&state, target, OWNER, None, &json!({"prompt":"first"}));
            assert_eq!(held["queued"], true, "{held}");
            assert_eq!(held["session_id"], thread, "{held}");
            let held = state.session_queue(thread);
            assert_eq!(held.len(), 1);
            assert_eq!(held[0].prompt, "first");
            assert_eq!(held[0].delivery_state, QueuedDeliveryState::Pending);
            assert!(state.prompt_queues.lock().unwrap().in_flight.is_empty());
            drain_ready_session_queues(&state);
            assert_eq!(state.session_queue(thread), held);
            assert!(calls.lock().unwrap().is_empty());

            let mut file = fs::OpenOptions::new().append(true).open(&rollout).unwrap();
            writeln!(file, "{}", prior_turn[3]).unwrap();
        }
        if late_first_rollout {
            assert!(!rollout.exists());
        }
        let path = rollout.clone();
        let preceding_terminal = long_native.then(|| prior_turn[3].clone());
        crate::api::after_next_prompt_dispatch(move || {
            if late_first_rollout {
                fs::write(&path, format!("{header}\n")).unwrap();
                // A first rollout must have evidence strictly after submission.
                std::thread::sleep(std::time::Duration::from_millis(2));
            }
            let mut file = fs::OpenOptions::new().append(true).open(path).unwrap();
            let time = stamp::now().to_string();
            if let Some(mut terminal) = preceding_terminal {
                terminal["timestamp"] = json!(&time);
                writeln!(file, "{terminal}").unwrap();
            }
            for row in crate::prompt_completion::test_turn(&time, "fast-turn", "first") {
                writeln!(file, "{row}").unwrap();
            }
        });
        if late_active {
            drain_ready_session_queues(&state);
            assert!(state.session_queue(thread).is_empty());
        } else if queued_send_now {
            let (legacy, _) = state.enqueue_session_prompt(
                &alias,
                Some("seat".into()),
                "first".into(),
                "first".into(),
                "ferris".into(),
                vec![],
            );
            let first = call(
                &state,
                "POST",
                &format!("/api/v1/sessions/{alias}/queue/{}/send-now", legacy.id),
                OWNER,
                &json!({}),
            )
            .json_value()
            .unwrap();
            assert_eq!(first["delivery_stage"], "vendor_queued", "{first}");
            assert_eq!(first["session_id"], thread, "{first}");
        } else {
            let mut frames = state.subscribe();
            let first = post_prompt(&state, target, OWNER, None, &json!({"prompt":"first"}));
            assert_eq!(first["delivery_stage"], "vendor_queued", "{first}");
            let id = first["prompt_id"].as_str().unwrap();
            assert!(uuid::Uuid::parse_str(id).is_ok());
            let frame = std::iter::from_fn(|| frames.try_recv().ok())
                .find(|frame| frame.event == "prompt_sent")
                .unwrap();
            assert_eq!(frame.data["prompt_id"], id);
            assert_eq!(frame.data["accepted_at"], first["accepted_at"]);
            if !late {
                assert_eq!(first["session_id"], thread, "{first}");
            }
        }
        if late {
            let queues = state.prompt_queues.lock().unwrap();
            let completion = queues.in_flight[thread].codex_completion.as_ref().unwrap();
            assert_eq!(completion.has_pre_submit_cursor(), !late_first_rollout);
            assert!(!queues.in_flight.contains_key(&alias));
        }
        assert!(!state.session_in_flight_unconfirmed(thread));
        assert!(state.session_queue(&alias).is_empty());

        let mut next = crate::prompt_completion::test_turn(
            &stamp::now().to_string(),
            "later",
            "another native prompt",
        );
        next[2]["payload"]["phase"] = json!("commentary");
        {
            let mut file = fs::OpenOptions::new().append(true).open(&rollout).unwrap();
            for row in &next[..3] {
                writeln!(file, "{row}").unwrap();
            }
        }
        let observed = handle_http_request(
            &state,
            &authed(
                "GET",
                &format!("/api/v1/sessions/{thread}/transcript"),
                OWNER,
                &json!({}),
            ),
        )
        .json_value()
        .unwrap();
        assert_eq!(observed["is_working"], true, "{observed}");
        assert_eq!(observed["is_busy"], true, "{observed}");
        assert_eq!(observed["in_flight_unconfirmed"], false, "{observed}");
        writeln!(
            fs::OpenOptions::new().append(true).open(&rollout).unwrap(),
            "{}",
            next[3]
        )
        .unwrap();

        let path = rollout.clone();
        discovery::after_next_transcript_read(move || {
            let mut file = fs::OpenOptions::new().append(true).open(path).unwrap();
            writeln!(
                file,
                "{}",
                json!({"type":"event_msg","payload":{"type":"token_count"}})
            )
            .unwrap();
        });
        let second = post_prompt(&state, &alias, OWNER, None, &json!({"prompt":"second"}));
        assert_eq!(second["queued"], true, "{second}");
        assert_eq!(second["session_id"], thread);
        assert!(
            second["queued_prompt"]
                .get("admission_wait_reason")
                .is_none(),
            "a changing transcript held admission without proving activity: {second}"
        );
        let third = post_prompt(&state, thread, OWNER, None, &json!({"prompt":"third"}));
        assert_eq!(third["queued"], true, "{third}");
        assert!(
            third["queued_prompt"]
                .get("admission_wait_reason")
                .is_none()
        );
        assert_eq!(state.session_queue(thread).len(), 2);
        assert!(!calls.lock().unwrap().iter().any(|line| line == "second"));
        // The first exact-looking completion could belong to an independent
        // same-text native input. The receipt's pending item vetoed release.
        drain_ready_session_queues(&state);
        assert_eq!(
            state.session_queue(thread).len(),
            2,
            "different rollout cannot release the guard"
        );

        // The second send starts with a torn capture and is interrupted before Hub observes
        // it. The exact stable abort and empty native queue let the third prompt drain.
        let path = rollout.clone();
        crate::api::before_next_prompt_dispatch(move || {
            let mut file = fs::OpenOptions::new().append(true).open(path).unwrap();
            write!(
                file,
                "{}",
                json!({"type":"event_msg","payload":{"type":"token_count"}})
            )
            .unwrap();
        });
        let path = rollout.clone();
        crate::api::after_next_prompt_dispatch(move || {
            let mut file = fs::OpenOptions::new().append(true).open(path).unwrap();
            writeln!(file).unwrap();
            // Recovery from a torn capture requires a timestamp strictly after dispatch.
            std::thread::sleep(std::time::Duration::from_millis(1));
            let time = stamp::now().to_string();
            for row in crate::prompt_completion::test_turn(
                &time,
                "previous-native-input",
                "previously accepted native input",
            ) {
                writeln!(file, "{row}").unwrap();
            }
            let rows = crate::prompt_completion::test_turn(&time, "second-turn", "second");
            let abort = json!({"timestamp":time,"type":"event_msg","payload":{
                "type":"turn_aborted","turn_id":"second-turn","reason":"interrupted"
            }});
            for row in [&rows[0], &rows[1], &abort] {
                writeln!(file, "{row}").unwrap();
            }
        });
        drain_ready_session_queues(&state);
        assert_eq!(state.session_queue(thread)[0].prompt, "third");
        drain_ready_session_queues(&state);
        assert!(state.session_queue(thread).is_empty());
        assert_eq!(*calls.lock().unwrap(), ["first", "second", "third"]);
        inspection.join().unwrap();

        // A previously proven endpoint that disappears is unavailable, even
        // after the known-send compatibility deadline.
        fs::remove_file(socket).unwrap();
        let mut file = fs::OpenOptions::new().append(true).open(&rollout).unwrap();
        for row in
            crate::prompt_completion::test_turn(&stamp::now().to_string(), "third-turn", "third")
        {
            writeln!(file, "{row}").unwrap();
        }
        state
            .prompt_queues
            .lock()
            .unwrap()
            .in_flight
            .get_mut(thread)
            .unwrap()
            .dispatched_at_ms = 0;
        assert!(state.is_session_busy_released(thread));
        assert!(!state.session_in_flight_unconfirmed(thread));

        // A newer known delivery without a native receipt cannot discard the
        // occupancy check for the earlier independently accepted queue input.
        let submission = crate::prompt_completion::Submission::capture(rollout.to_str(), thread);
        let mut fallback = crate::prompt_completion::test_turn(
            &stamp::now().to_string(),
            "fallback-turn",
            "terminal fallback",
        );
        fallback[0]["payload"]["turn_attribution"]["turn_trigger"] = json!("user");
        for row in fallback {
            writeln!(file, "{row}").unwrap();
        }
        state.mark_codex_prompt_in_flight(
            thread,
            crate::prompt_completion::Completion::queued(
                Some(submission),
                "terminal fallback",
                None,
            ),
        );
        state
            .prompt_queues
            .lock()
            .unwrap()
            .in_flight
            .get_mut(thread)
            .unwrap()
            .dispatched_at_ms = 0;
        assert!(state.is_session_busy_released(thread));
        assert!(!state.session_in_flight_unconfirmed(thread));
    }

    #[test]
    fn hosted_session_id_codex_fallback_preserves_queue_entry_point_trimming() {
        let tmp = TempDir::new().unwrap();
        let state = test_hub_state(&tmp);
        let routes = tmp.path().join(".cache/agent-bus/routes.json");
        fl_wire::identity::RouteTable::default()
            .save(Some(&routes))
            .unwrap();

        let total_queued = || {
            state
                .prompt_queues
                .lock()
                .unwrap()
                .queues
                .values()
                .map(Vec::len)
                .sum::<usize>()
        };

        for (raw, path_segment, expected_queue, expects_codex_pin, expects_unresolved_hosted) in [
            ("codex-Native", "codex-Native", Some("Native"), true, false),
            ("codex-", "codex-", Some(""), true, false),
            (" codex-Native ", "%20codex-Native%20", None, true, false),
            (
                "codex-Native ",
                "codex-Native%20",
                Some("Native "),
                true,
                false,
            ),
            ("Codex-Native", "Codex-Native", None, false, false),
            ("codex:Native", "codex%3ANative", None, false, true),
        ] {
            let (queued, _) = state.enqueue_session_prompt(
                raw,
                None,
                "fixture".into(),
                "fixture".into(),
                "owner".into(),
                Vec::new(),
            );
            assert_eq!(
                queued.intended_codex_thread_id.as_deref(),
                expected_queue,
                "{raw:?}"
            );

            let session = raw.trim();
            state.mark_session_in_flight_from_turns(session, &[]);
            let queue_len = total_queued();
            let req = authed(
                "POST",
                &format!("/api/v1/sessions/{path_segment}/prompt"),
                OWNER,
                &json!({"prompt": "fixture"}),
            );
            let response = handle_http_request(&state, &req);
            let body = response.json_value().unwrap();
            if expects_codex_pin {
                assert_eq!(response.status, 409, "{path_segment:?}: {body}");
                assert_eq!(body["delivery_stage"], "refused", "{path_segment:?}");
                assert_eq!(
                    body["refusal_reason"], "target_unverified",
                    "{path_segment:?}"
                );
                assert_eq!(total_queued(), queue_len, "{path_segment:?}");
            } else if expects_unresolved_hosted {
                assert_eq!(response.status, 200, "{path_segment:?}: {body}");
                assert_eq!(
                    body["status"], "delivery_failed",
                    "{path_segment:?}: {body}"
                );
                assert_eq!(
                    body["delivery_stage"], "not_connected",
                    "{path_segment:?}: {body}"
                );
                assert_eq!(body["queued"], false, "{path_segment:?}: {body}");
                assert_eq!(total_queued(), queue_len, "{path_segment:?}");
            } else {
                assert_eq!(response.status, 200, "{path_segment:?}: {body}");
                assert_eq!(body["queued"], true, "{path_segment:?}: {body}");
                assert!(
                    body["queued_prompt"]["intended_codex_thread_id"].is_null(),
                    "{path_segment:?}: {body}"
                );
            }
        }
    }

    #[test]
    fn hosted_session_id_codex_http_fallback_pins_trimmed_thread() {
        let tmp = TempDir::new().unwrap();
        let state = test_hub_state(&tmp);
        // A non-UUID thread and a different persona keep the legacy URL out of
        // discovered-session matching while allowing exact registration capture.
        install_route(
            tmp.path(),
            "trim-fixture",
            fl_wire::identity::VendorRoute::Codex {
                thread_id: "Native".into(),
                cwd: Some(tmp.path().into()),
            },
        );
        state.mark_session_in_flight_from_turns("codex-Native", &[]);

        let response = call(
            &state,
            "POST",
            "/api/v1/sessions/codex-Native%20/prompt",
            OWNER,
            &json!({"prompt": "fixture"}),
        );
        let body = response.json_value().unwrap();
        assert_eq!(response.status, 200, "{body}");
        assert_eq!(body["queued"], true, "{body}");
        assert_eq!(
            body["queued_prompt"]["intended_codex_thread_id"], "Native",
            "{body}"
        );
    }

    /// Scripted Codex control transport on a temporary Unix socket, with no vendor process.
    fn mock_codex_control(
        socket: &std::path::Path,
        outcome: &'static str,
    ) -> std::thread::JoinHandle<Vec<String>> {
        let listener = std::os::unix::net::UnixListener::bind(socket).unwrap();
        std::thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            serve_mock_codex_control(stream, |request| {
                let params = &request["params"];
                let result = match request["method"].as_str().unwrap() {
                    "initialize" => json!({"userAgent":"codex-cli/0.177.1"}),
                    "thread/read" => {
                        assert_eq!(params["threadId"], "thread-fixture");
                        json!({"thread":{"id":"thread-fixture", "sessionId":"session-fixture", "cliVersion":"0.166.0",
                            "createdAt":1,"updatedAt":2,"cwd":"/tmp/mock-project","ephemeral":false,"modelProvider":"openai",
                            "preview":"fixture","projectId":null,"source":"cli", "status":{"type":if matches!(outcome, "idle" | "queue_unconfirmed") {"idle"} else {"active"},"activeFlags":[]},
                            "canAcceptDirectInput":true,"turns":[]}})
                    }
                    "thread/turns/list" => {
                        json!({"data":[{"id":"turn-fixture","status":"inProgress","items":[],"itemsView":"notLoaded"}],"nextCursor":null,"backwardsCursor":null})
                    }
                    "thread/queue/add" => {
                        assert_eq!(params["threadId"], "thread-fixture");
                        if outcome == "queue_unconfirmed" {
                            return None;
                        }
                        codex_queue_add_ack(params)
                    }
                    "turn/steer" => {
                        assert_eq!(params["threadId"], "thread-fixture");
                        assert_eq!(params["expectedTurnId"], "turn-fixture");
                        if outcome == "unconfirmed" {
                            return None;
                        }
                        json!({"turnId":"turn-fixture"})
                    }
                    other => panic!("forbidden Codex method {other}"),
                };
                Some(result)
            })
        })
    }

    pub(crate) fn codex_queue_add_ack(params: &Value) -> Value {
        let message_id = params["clientUserMessageId"].as_str().unwrap();
        assert!(uuid::Uuid::parse_str(message_id).is_ok());
        json!({"queuedSubmission": {
            "id": uuid::Uuid::now_v7().to_string(),
            "clientUserMessageId": message_id,
            "input": params["input"],
        }})
    }

    pub(crate) fn serve_mock_codex_control(
        stream: std::os::unix::net::UnixStream,
        mut response: impl FnMut(&Value) -> Option<Value>,
    ) -> Vec<String> {
        serve_mock_codex_control_raw(stream, |request| {
            let result = response(request)?;
            Some(serde_json::to_vec(&json!({"id":request["id"], "result":result})).unwrap())
        })
    }

    fn serve_mock_codex_control_raw(
        mut stream: std::os::unix::net::UnixStream,
        mut response: impl FnMut(&Value) -> Option<Vec<u8>>,
    ) -> Vec<String> {
        use std::io::{Read, Write};
        stream
            .set_read_timeout(Some(std::time::Duration::from_secs(5)))
            .unwrap();
        let mut header = Vec::new();
        while !header.ends_with(b"\r\n\r\n") {
            let mut byte = [0];
            if let Err(error) = stream.read_exact(&mut byte) {
                if header.is_empty() && error.kind() == std::io::ErrorKind::UnexpectedEof {
                    return Vec::new(); // A peer identity probe does not upgrade.
                }
                panic!("mock Codex WebSocket request: {error}");
            }
            header.push(byte[0]);
        }
        let header = String::from_utf8(header).unwrap();
        let key = header
            .lines()
            .find_map(|line| {
                let (name, value) = line.split_once(':')?;
                name.eq_ignore_ascii_case("Sec-WebSocket-Key")
                    .then(|| value.trim())
            })
            .unwrap();
        write!(stream, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {}\r\n\r\n", crate::ws::compute_accept_key(key)).unwrap();
        let mut buffered = Vec::new();
        let mut methods = Vec::new();
        loop {
            if let Some(frame) = crate::ws::try_parse_ws_frame(&mut buffered).unwrap() {
                if frame.opcode == fl_wire::ws::WsOpcode::Close {
                    break;
                }
                let request: Value = serde_json::from_slice(&frame.payload).unwrap();
                let method = request["method"].as_str().unwrap();
                methods.push(method.to_string());
                if method == "initialized" {
                    continue;
                }
                let Some(bytes) = response(&request) else {
                    break;
                };
                let mut encoded = vec![0x81];
                if bytes.len() < 126 {
                    encoded.push(bytes.len() as u8);
                } else {
                    encoded.push(126);
                    encoded.extend_from_slice(&(bytes.len() as u16).to_be_bytes());
                }
                encoded.extend_from_slice(&bytes);
                stream.write_all(&encoded).unwrap();
            } else {
                let mut chunk = [0; 4096];
                let read = stream.read(&mut chunk).unwrap();
                if read == 0 {
                    break;
                }
                buffered.extend_from_slice(&chunk[..read]);
            }
        }
        methods
    }

    #[test]
    fn codex_send_now_preserves_non_codex_personas_with_a_codex_prefix() {
        use std::io::{BufRead, BufReader};
        use std::os::unix::net::UnixListener;
        let thread = "73000000-0000-4000-8000-000000000001";
        let alias = format!("codex-{thread}");
        for queued in [false, true] {
            let tmp = TempDir::new().unwrap();
            let state = test_hub_state(&tmp);
            let socket = tmp.path().join("webhook.sock");
            let listener = UnixListener::bind(&socket).unwrap();
            listener.set_nonblocking(true).unwrap();
            install_route(
                tmp.path(),
                "native-codex",
                fl_wire::identity::VendorRoute::Codex {
                    thread_id: thread.into(),
                    cwd: Some(tmp.path().into()),
                },
            );
            install_route(tmp.path(), &alias, webhook_route(&socket));
            let response = if queued {
                let (item, _) = state.enqueue_session_prompt(
                    &alias,
                    Some(alias.clone()),
                    "non-Codex".into(),
                    "non-Codex".into(),
                    "ferris".into(),
                    vec![],
                );
                call(
                    &state,
                    "POST",
                    &format!("/api/v1/sessions/{alias}/queue/{}/send-now", item.id),
                    OWNER,
                    &json!({}),
                )
                .json_value()
                .unwrap()
            } else {
                post_prompt(
                    &state,
                    &alias,
                    OWNER,
                    None,
                    &json!({"prompt":"non-Codex", "send_now":true}),
                )
            };
            assert_eq!(
                response["delivery_stage"], "transport_accepted",
                "{response}"
            );
            assert_eq!(response["delivered"], true);
            let (stream, _) = listener
                .accept()
                .expect("original non-Codex endpoint should receive the prompt");
            let mut line = String::new();
            BufReader::new(stream).read_line(&mut line).unwrap();
            assert!(line.contains("non-Codex"));
        }
    }

    #[test]
    fn codex_send_now_refuses_replacement_routes_for_direct_and_queued_targets() {
        use std::os::unix::net::UnixListener;
        let _lock = TMUX_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        struct Env(Vec<(&'static str, Option<std::ffi::OsString>)>);
        impl Drop for Env {
            fn drop(&mut self) {
                for (key, old) in self.0.drain(..) {
                    unsafe {
                        match old {
                            Some(v) => std::env::set_var(key, v),
                            None => std::env::remove_var(key),
                        }
                    }
                }
            }
        }
        let _env = Env(["FL_WIRE_CODEX_BIN", "FL_WIRE_CODEX_CONTROL_SOCK"]
            .into_iter()
            .map(|key| (key, std::env::var_os(key)))
            .collect());
        for original in ["thread-original", "codex-thread-fixture"] {
            for mode in ["direct", "queued-thread", "queued-persona"] {
                for replacement in ["webhook", "claude", "codex"] {
                    let tmp = private_codex_fixture();
                    let state = test_hub_state(&tmp);
                    let tmux = FakeTmux::install(tmp.path());
                    install_route(
                        tmp.path(),
                        "freya",
                        fl_wire::identity::VendorRoute::Codex {
                            thread_id: original.into(),
                            cwd: None,
                        },
                    );
                    let socket = tmp.path().join("replacement.sock");
                    let listener = UnixListener::bind(&socket).unwrap();
                    listener.set_nonblocking(true).unwrap();
                    // Even a broken guard may only reach these temporary mock endpoints.
                    let bin = tmp.path().join("no-codex");
                    fs::write(&bin, "#!/bin/sh\nexit 1\n").unwrap();
                    unsafe {
                        std::env::set_var("FL_WIRE_CODEX_BIN", &bin);
                        std::env::set_var("FL_WIRE_CODEX_CONTROL_SOCK", &socket);
                    }
                    let route = match replacement {
                        "claude" => {
                            let key = tmp.path().join("replacement.key");
                            fs::write(
                                &key,
                                json!({"peerToken":"fake", "tmux":"Fake:@12.%12"}).to_string(),
                            )
                            .unwrap();
                            fl_wire::identity::VendorRoute::Claude {
                                pid: 0,
                                session_id: "replacement".into(),
                                socket_path: socket,
                                key_path: Some(key),
                            }
                        }
                        "codex" => fl_wire::identity::VendorRoute::Codex {
                            thread_id: "thread-fixture".into(),
                            cwd: None,
                        },
                        _ => webhook_route(&socket),
                    };
                    let queued = mode != "direct";
                    let response = if queued {
                        // Capture the original native Codex thread through normal admission.
                        state.mark_session_in_flight_from_turns(original, &[]);
                        let (target, id) = if mode == "queued-persona" {
                            let (item, _) = state.enqueue_session_prompt(
                                "freya",
                                Some("freya".into()),
                                "queued original".into(),
                                "queued original".into(),
                                "ferris".into(),
                                vec![],
                            );
                            ("freya", item.id)
                        } else {
                            let admitted = post_prompt(
                                &state,
                                "freya",
                                OWNER,
                                None,
                                &json!({"prompt":"queued original"}),
                            );
                            assert_eq!(
                                admitted["queued_prompt"]["intended_codex_thread_id"],
                                original
                            );
                            (
                                original,
                                admitted["queued_prompt"]["id"]
                                    .as_str()
                                    .unwrap()
                                    .to_string(),
                            )
                        };
                        install_route(tmp.path(), "freya", route);
                        call(
                            &state,
                            "POST",
                            &format!("/api/v1/sessions/{target}/queue/{id}/send-now"),
                            OWNER,
                            &json!({}),
                        )
                        .json_value()
                        .unwrap()
                    } else {
                        // Move the persona only after this request has observed the original thread.
                        let home = tmp.path().to_path_buf();
                        crate::api::before_next_prompt_dispatch(move || {
                            install_route(&home, "freya", route)
                        });
                        post_prompt(
                            &state,
                            original,
                            OWNER,
                            None,
                            &json!({"prompt":"direct original", "send_now":true}),
                        )
                    };
                    assert_eq!(
                        response["delivery_stage"], "refused",
                        "mode={mode}, replacement={replacement}: {response}"
                    );
                    assert_eq!(response["delivered"], false);
                    assert_eq!(response["failure_stage"], "Route");
                    assert!(
                        listener.accept().is_err(),
                        "a replacement endpoint received a connection"
                    );
                    assert!(
                        !tmux.log().contains("paste-buffer"),
                        "replacement Claude pane received input"
                    );
                    if queued {
                        assert_eq!(
                            response["queue"][0]["session_id"],
                            if mode == "queued-persona" {
                                "freya"
                            } else {
                                original
                            }
                        );
                        assert_eq!(response["queue"][0]["delivery_state"], "refused");
                        crate::api::drain_ready_session_queues(&state);
                        assert!(
                            listener.accept().is_err(),
                            "background drain retried a refusal"
                        );
                        assert!(!tmux.log().contains("paste-buffer"));
                    }
                }
            }
        }
    }

    #[test]
    fn codex_send_now_holds_pinned_queued_intent_when_route_disappears() {
        use std::os::unix::{fs::PermissionsExt, net::UnixListener};
        let _lock = TMUX_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        struct Env(Vec<(&'static str, Option<std::ffi::OsString>)>);
        impl Drop for Env {
            fn drop(&mut self) {
                for (key, old) in self.0.drain(..) {
                    unsafe {
                        match old {
                            Some(v) => std::env::set_var(key, v),
                            None => std::env::remove_var(key),
                        }
                    }
                }
            }
        }
        let _env = Env(["FL_WIRE_CODEX_BIN", "FL_WIRE_CODEX_CONTROL_SOCK"]
            .into_iter()
            .map(|key| (key, std::env::var_os(key)))
            .collect());
        for target in ["thread-fixture", "freya"] {
            let tmp = private_codex_fixture();
            let state = test_hub_state(&tmp);
            let bin = tmp.path().join("fake-codex");
            let log = tmp.path().join("codex.log");
            fs::write(
                &bin,
                format!("#!/bin/sh\nprintf '%s\\n' \"$@\" >> '{}'\n", log.display()),
            )
            .unwrap();
            fs::set_permissions(&bin, fs::Permissions::from_mode(0o755)).unwrap();
            let socket = tmp.path().join("control.sock");
            let listener = UnixListener::bind(&socket).unwrap();
            listener.set_nonblocking(true).unwrap();
            unsafe {
                std::env::set_var("FL_WIRE_CODEX_BIN", &bin);
                std::env::set_var("FL_WIRE_CODEX_CONTROL_SOCK", &socket);
            }
            let route = fl_wire::identity::VendorRoute::Codex {
                thread_id: "thread-fixture".into(),
                cwd: Some(tmp.path().into()),
            };
            install_route(tmp.path(), "freya", route.clone());
            let (item, _) = state.enqueue_session_prompt(
                target,
                Some("freya".into()),
                "held original".into(),
                "held original".into(),
                "owner".into(),
                vec![],
            );
            assert_eq!(
                item.intended_codex_thread_id.as_deref(),
                Some("thread-fixture")
            );
            fs::remove_file(tmp.path().join(".cache/agent-bus/routes.json")).unwrap();
            let response = call(
                &state,
                "POST",
                &format!("/api/v1/sessions/{target}/queue/{}/send-now", item.id),
                OWNER,
                &json!({}),
            )
            .json_value()
            .unwrap();
            assert_eq!(response["delivery_stage"], "refused", "{response}");
            assert_eq!(response["failure_stage"], "Route");
            assert_eq!(response["delivered"], false);
            assert_eq!(response["queue"][0]["delivery_state"], "refused");

            // A restored route with a reliable idle transcript must not reinterpret Send now.
            install_route(tmp.path(), "freya", route);
            let sessions = tmp.path().join(".codex/sessions/2026/11/06");
            fs::create_dir_all(&sessions).unwrap();
            fs::write(
                sessions.join("rollout-2026-11-06T01-02-03-thread-fixture.jsonl"),
                [
                    json!({"type":"session_meta","payload":{"id":"thread-fixture","cwd":tmp.path()}}),
                    json!({"type":"response_item","payload":{"type":"message","role":"assistant","content":[{"type":"output_text","text":"Completed."}]}}),
                ]
                .iter()
                .map(Value::to_string)
                .collect::<Vec<_>>()
                .join("\n"),
            )
            .unwrap();
            {
                let store = state.open_store().unwrap();
                assert!(!state.is_session_busy(&store, "thread-fixture"));
            }
            crate::api::drain_ready_session_queues(&state);
            let held = state.session_queue(target);
            assert_eq!(held.len(), 1);
            assert_eq!(held[0].delivery_state, QueuedDeliveryState::Refused);
            assert!(
                !log.exists(),
                "background drain queued the held prompt in Codex"
            );
            assert!(
                listener.accept().is_err(),
                "held prompt reached Codex control"
            );
            let cancelled = call(
                &state,
                "DELETE",
                &format!("/api/v1/sessions/{target}/queue/{}", item.id),
                OWNER,
                &json!({}),
            );
            assert_eq!(cancelled.status, 200);
            assert!(state.session_queue(target).is_empty());
        }
    }

    #[test]
    fn codex_send_now_direct_and_queued_report_ack_idle_and_unknown_without_retry() {
        use std::os::unix::fs::PermissionsExt;
        let _lock = TMUX_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        struct Env(Vec<(&'static str, Option<std::ffi::OsString>)>);
        impl Drop for Env {
            fn drop(&mut self) {
                for (key, old) in self.0.drain(..) {
                    unsafe {
                        match old {
                            Some(v) => std::env::set_var(key, v),
                            None => std::env::remove_var(key),
                        }
                    }
                }
            }
        }
        let _env = Env([
            "FL_WIRE_CODEX_BIN",
            "FL_WIRE_CODEX_CONTROL_SOCK",
            "CODEX_HOME",
        ]
        .into_iter()
        .map(|k| (k, std::env::var_os(k)))
        .collect());
        for queued in [false, true] {
            for outcome in ["accepted", "idle", "unconfirmed", "queue_unconfirmed"] {
                let tmp = private_codex_fixture();
                let state = test_hub_state(&tmp);
                let bin = tmp.path().join("fake-codex");
                let log = tmp.path().join("queue.log");
                let queue_unconfirmed = outcome == "queue_unconfirmed";
                let exits = if queue_unconfirmed { "exit 9\n" } else { "" };
                fs::write(
                    &bin,
                    format!(
                        "#!/bin/sh\nprintf '%s\\n' \"$@\" >> '{}'\n{exits}",
                        log.display()
                    ),
                )
                .unwrap();
                fs::set_permissions(&bin, fs::Permissions::from_mode(0o755)).unwrap();
                let codex_home = tmp.path().join("codex");
                let control_dir = codex_home.join("app-server-control");
                fs::create_dir_all(&control_dir).unwrap();
                let socket = control_dir.join("app-server-control.sock");
                let queues = outcome == "idle" || queue_unconfirmed;
                let server = mock_codex_control(&socket, outcome);
                unsafe {
                    std::env::set_var("CODEX_HOME", &codex_home);
                    std::env::set_var("FL_WIRE_CODEX_BIN", &bin);
                    std::env::set_var("FL_WIRE_CODEX_CONTROL_SOCK", &socket);
                }
                install_route(
                    tmp.path(),
                    "freya",
                    fl_wire::identity::VendorRoute::Codex {
                        thread_id: "thread-fixture".into(),
                        cwd: Some(tmp.path().into()),
                    },
                );
                let (body, queue_origin) = if queued {
                    let (item, _) = state.enqueue_session_prompt(
                        "codex-thread-fixture",
                        Some("freya".into()),
                        "fixture".into(),
                        "fixture".into(),
                        "ferris".into(),
                        vec![],
                    );
                    if outcome == "unconfirmed" {
                        state.mark_codex_prompt_in_flight(
                            "codex-thread-fixture",
                            prompt_completion::Completion::steered(None, "unfinished".into()),
                        );
                    }
                    let body = call(
                        &state,
                        "POST",
                        &format!(
                            "/api/v1/sessions/codex-thread-fixture/queue/{}/send-now",
                            item.id
                        ),
                        OWNER,
                        &json!({}),
                    )
                    .json_value()
                    .unwrap();
                    (body, Some((item.id, item.created_at)))
                } else {
                    let body = post_prompt(
                        &state,
                        "codex-thread-fixture",
                        OWNER,
                        None,
                        &json!({"prompt":"fixture","send_now":true,"by":"ferris"}),
                    );
                    (body, None)
                };
                if let Some((id, queued_at)) = queue_origin {
                    assert_eq!(body["prompt_id"], id, "{body}");
                    assert_eq!(body["queued_at"], queued_at, "{body}");
                } else {
                    let id = body["prompt_id"].as_str().unwrap();
                    assert!(uuid::Uuid::parse_str(id).is_ok(), "{body}");
                    assert!(body.get("queued_at").is_none(), "{body}");
                }
                assert_eq!(
                    body["delivery_stage"],
                    match outcome {
                        "accepted" => "app_server_accepted",
                        "idle" => "vendor_queued",
                        _ => "unconfirmed",
                    },
                    "{body}"
                );
                let delivery_unconfirmed = outcome == "unconfirmed" || queue_unconfirmed;
                assert_eq!(body["delivered"], !delivery_unconfirmed);
                assert!(!log.exists());
                if delivery_unconfirmed {
                    assert!(state.session_in_flight_unconfirmed("codex-thread-fixture"));
                }
                let before_probe = fs::read(&log).ok();
                let probe = call(
                    &state,
                    "GET",
                    "/api/v1/doctor/prompt-queue",
                    OWNER,
                    &json!({}),
                );
                assert_eq!(probe.status, 200);
                let observed = probe.json_value().unwrap();
                assert!(!observed.to_string().contains(r#""fixture""#));
                assert_eq!(fs::read(&log).ok(), before_probe);
                assert_eq!(
                    observed["unconfirmed_dispatches"].as_array().unwrap().len(),
                    usize::from(!queued && delivery_unconfirmed),
                    "{observed}",
                );
                if queued && outcome == "unconfirmed" {
                    let guard = state.prompt_queues.lock().unwrap();
                    let flight = &guard.in_flight["codex-thread-fixture"];
                    assert!(flight.unknown_overridden);
                    assert!(flight.unwind_queue_keys.is_none());
                }
                if queued && delivery_unconfirmed {
                    assert_eq!(observed["queue"][0]["state"], "unconfirmed");
                    assert!(observed["queue"][0]["unconfirmed_age_ms"].is_u64());
                }
                if outcome == "accepted" {
                    assert_eq!(body["turn_id"], "turn-fixture");
                }
                if queued {
                    if delivery_unconfirmed {
                        assert_eq!(body["queue"][0]["delivery_state"], "unconfirmed");
                        let before = fs::read(&log).ok();
                        crate::api::drain_ready_session_queues(&state);
                        assert_eq!(fs::read(&log).ok(), before);
                    } else {
                        assert!(body["queue"].as_array().unwrap().is_empty());
                    }
                }
                let methods = server.join().unwrap();
                if queues {
                    assert_eq!(
                        methods,
                        [
                            "initialize",
                            "initialized",
                            "thread/read",
                            "thread/queue/add"
                        ]
                    );
                }
                assert_eq!(
                    methods.iter().filter(|m| *m == "turn/steer").count(),
                    usize::from(!queues)
                );
            }
        }
    }

    #[test]
    fn codex_send_now_keeps_direct_doctor_evidence_after_queued_discards() {
        let _lock = TMUX_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        struct RestoreEnv(&'static str, Option<std::ffi::OsString>);
        impl Drop for RestoreEnv {
            fn drop(&mut self) {
                unsafe {
                    match &self.1 {
                        Some(value) => std::env::set_var(self.0, value),
                        None => std::env::remove_var(self.0),
                    }
                }
            }
        }
        let _restore = ["FL_WIRE_CODEX_BIN", "FL_WIRE_CODEX_CONTROL_SOCK"]
            .map(|key| RestoreEnv(key, std::env::var_os(key)));
        let tmp = private_codex_fixture();
        let state = test_hub_state(&tmp);
        let target = "codex-thread-fixture";
        install_route(
            tmp.path(),
            "freya",
            fl_wire::identity::VendorRoute::Codex {
                thread_id: "thread-fixture".into(),
                cwd: Some(tmp.path().into()),
            },
        );
        unsafe { std::env::set_var("FL_WIRE_CODEX_BIN", tmp.path().join("missing-codex")) };
        let mock_unconfirmed = |name: &str| {
            let socket = tmp.path().join(name);
            let server = mock_codex_control(&socket, "unconfirmed");
            unsafe { std::env::set_var("FL_WIRE_CODEX_CONTROL_SOCK", &socket) };
            server
        };
        let send_direct = |socket_name| {
            let server = mock_unconfirmed(socket_name);
            let response = post_prompt(
                &state,
                target,
                OWNER,
                None,
                &json!({"prompt":"direct fixture","send_now":true}),
            );
            assert_eq!(response["delivery_stage"], "unconfirmed", "{response}");
            assert_eq!(server.join().unwrap().last().unwrap(), "turn/steer");
        };
        let doctor = || {
            let response = call(
                &state,
                "GET",
                "/api/v1/doctor/prompt-queue",
                OWNER,
                &Value::Null,
            );
            assert_eq!(response.status, 200);
            response.json_value().unwrap()
        };

        send_direct("direct.sock");
        let observed = doctor();
        let original_id = &observed["codex_direct_journal"]["pending"][0]["attempt_id"];
        assert_eq!(observed["unconfirmed_dispatches"][0]["id"], *original_id);
        let assert_evidence = || {
            let snapshot = doctor();
            let dispatches = snapshot["unconfirmed_dispatches"].as_array().unwrap();
            assert_eq!(dispatches.len(), 1, "{snapshot}");
            assert_eq!(dispatches[0]["session_id"], "thread-fixture");
            assert_eq!(dispatches[0]["id"], *original_id);
        };

        let socket = tmp.path().join("must-not-connect.sock");
        let listener = std::os::unix::net::UnixListener::bind(&socket).unwrap();
        listener.set_nonblocking(true).unwrap();
        unsafe { std::env::set_var("FL_WIRE_CODEX_CONTROL_SOCK", &socket) };
        let (item, _) = state.enqueue_session_prompt(
            target,
            Some("freya".into()),
            "queued fixture".into(),
            "queued fixture".into(),
            "ferris".into(),
            vec![],
        );
        let row = format!("/api/v1/sessions/{target}/queue/{}", item.id);
        let response = call(
            &state,
            "POST",
            &format!("{row}/send-now"),
            OWNER,
            &Value::Null,
        );
        assert_eq!(response.status, 200);
        let receipt = response.json_value().unwrap();
        assert_eq!(receipt["delivery_stage"], "refused", "{receipt}");
        assert_eq!(receipt["refusal_reason"], "codex_delivery_pending");
        assert!(listener.accept().is_err());

        let cancelled = call(&state, "DELETE", &row, OWNER, &Value::Null);
        assert_eq!(cancelled.status, 200);
        assert!(state.session_in_flight_unconfirmed(target));
        assert_evidence();
        state.clear_session_in_flight(target);
        assert_evidence();
    }

    #[test]
    fn codex_prompt_refusals_report_only_exact_native_archive_evidence() {
        use std::os::unix::net::UnixListener;
        use std::time::{Duration, Instant};

        let _lock = TMUX_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        struct RestoreEnv(&'static str, Option<std::ffi::OsString>);
        impl Drop for RestoreEnv {
            fn drop(&mut self) {
                unsafe {
                    match self.1.take() {
                        Some(value) => std::env::set_var(self.0, value),
                        None => std::env::remove_var(self.0),
                    }
                }
            }
        }
        let _restore = RestoreEnv(
            "FL_WIRE_CODEX_CONTROL_SOCK",
            std::env::var_os("FL_WIRE_CODEX_CONTROL_SOCK"),
        );
        let thread = "73000000-0000-4000-8000-000000000001";
        let other_thread = "73000000-0000-4000-8000-000000000002";
        let target = format!("codex-{thread}");
        let prompt = "keep this draft";
        let archived_error = "The target Codex chat is archived.";
        let unloaded_error = "The target Codex chat is currently unloaded or unavailable.";

        for (queued, proof, expected) in [
            (false, "archived", Some("archived")),
            (true, "archived", Some("archived")),
            (true, "unloaded", Some("unloaded")),
            (false, "unknown", Some("unloaded")),
            (false, "cursor_cycle", Some("unloaded")),
            (false, "duplicate_list_cwd", Some("unloaded")),
            (false, "duplicate_list_id", Some("unloaded")),
            (false, "duplicate_result", Some("unloaded")),
            (false, "duplicate_rpc_id", Some("unloaded")),
            (false, "archive_timeout", Some("unloaded")),
            (false, "missing_cursor", Some("unloaded")),
            (false, "wrong_thread", None),
            (true, "duplicate_read_cwd", None),
        ] {
            let tmp = private_codex_fixture();
            let state = test_hub_state(&tmp);
            let cwd = tmp.path().join("private-project");
            fs::create_dir(&cwd).unwrap();
            install_route(
                tmp.path(),
                "freya",
                fl_wire::identity::VendorRoute::codex(thread.into(), Some(cwd.clone())),
            );
            let socket = tmp.path().join("control.sock");
            let listener = UnixListener::bind(&socket).unwrap();
            listener.set_nonblocking(true).unwrap();
            unsafe { std::env::set_var("FL_WIRE_CODEX_CONTROL_SOCK", &socket) };
            let (probe_finished, wait_for_probe) = std::sync::mpsc::channel();
            let steer_listener = listener.try_clone().unwrap();
            let server = std::thread::spawn(move || {
                let accept = |listener: &UnixListener| {
                    let deadline = Instant::now() + Duration::from_secs(5);
                    loop {
                        match listener.accept() {
                            Ok((stream, _)) => break stream,
                            Err(error)
                                if error.kind() == std::io::ErrorKind::WouldBlock
                                    && Instant::now() < deadline =>
                            {
                                std::thread::sleep(Duration::from_millis(5));
                            }
                            Err(error) => {
                                panic!("expected a fixture connection ({proof}): {error}")
                            }
                        }
                    }
                };
                let read_params = json!({"threadId":thread,"includeTurns":false});
                let unloaded = json!({"thread":{
                    "id":thread,"cwd":cwd,"status":{"type":"notLoaded"}
                }});
                let methods = serve_mock_codex_control(accept(&steer_listener), |request| {
                    Some(match request["method"].as_str().unwrap() {
                        "initialize" => json!({}),
                        "thread/read" => {
                            assert_eq!(request["params"], read_params);
                            unloaded.clone()
                        }
                        other => panic!("unexpected Codex method {other}"),
                    })
                });
                assert_eq!(methods, ["initialize", "initialized", "thread/read"]);
                let methods = serve_mock_codex_control_raw(accept(&steer_listener), |request| {
                    let id = &request["id"];
                    let matching_list = json!({"data":[{"id":thread,"cwd":cwd}],"nextCursor":null});
                    let result = match request["method"].as_str().unwrap() {
                        "initialize" => json!({}),
                        "thread/read" => {
                            assert_eq!(request["params"], read_params);
                            match proof {
                                "wrong_thread" => json!({"thread":{
                                    "id":other_thread,"cwd":cwd,"status":{"type":"notLoaded"}
                                }}),
                                "duplicate_read_cwd" => {
                                    let cwd = json!(cwd);
                                    return Some(format!(
                                            r#"{{"id":{id},"result":{{"thread":{{"id":"{thread}","cwd":"/private/conflict","cwd":{cwd},"status":{{"type":"notLoaded"}}}}}}}}"#
                                        ).into_bytes());
                                }
                                _ => unloaded.clone(),
                            }
                        }
                        "thread/list" => {
                            let params = &request["params"];
                            assert_eq!(params["archived"], true);
                            assert_eq!(params["limit"], 100);
                            assert_eq!(params["cwd"], json!(cwd));
                            match (proof, params["cursor"].as_str()) {
                                    ("archived", None) => json!({"data":[],"nextCursor":"page-two"}),
                                    ("archived", Some("page-two")) => matching_list,
                                    ("cursor_cycle", None) => json!({"data":[],"nextCursor":"A"}),
                                    ("cursor_cycle", Some("A")) => json!({"data":[],"nextCursor":"B"}),
                                    ("cursor_cycle", Some("B")) => {
                                        let mut page = matching_list;
                                        page["nextCursor"] = json!("A");
                                        page
                                    }
                                    ("unloaded", None) => json!({"data":[],"nextCursor":null}),
                                    ("missing_cursor", None) => json!({"data":[{"id":thread,"cwd":cwd}]}),
                                    ("archive_timeout", None) => {
                                        // Keep the connection open until the client times out.
                                        wait_for_probe.recv_timeout(Duration::from_secs(3)).unwrap();
                                        return None;
                                    }
                                    ("unknown", None) => json!({
                                        "data":[
                                            {"id":thread,"cwd":"/private/unrelated-cwd"},
                                            {"id":other_thread,"cwd":cwd}
                                        ],
                                        "nextCursor":"page-two"
                                    }),
                                    ("unknown", Some("page-two")) => json!({"data":"private malformed response"}),
                                    ("duplicate_list_cwd", None) => {
                                        let cwd = json!(cwd);
                                        return Some(format!(
                                            r#"{{"id":{id},"result":{{"data":[{{"id":"{thread}","cwd":"/private/conflict","cwd":{cwd}}}],"nextCursor":null}}}}"#
                                        ).into_bytes());
                                    }
                                    ("duplicate_list_id", None) => {
                                        let cwd = json!(cwd);
                                        return Some(format!(
                                            r#"{{"id":{id},"result":{{"data":[{{"id":"{other_thread}","id":"{thread}","cwd":{cwd}}}],"nextCursor":null}}}}"#
                                        ).into_bytes());
                                    }
                                    ("duplicate_result", None) => return Some(format!(
                                        r#"{{"id":{id},"result":{{"data":[]}},"result":{matching_list}}}"#
                                    ).into_bytes()),
                                    ("duplicate_rpc_id", None) => return Some(format!(
                                        r#"{{"id":0,"id":{id},"result":{matching_list}}}"#
                                    ).into_bytes()),
                                    _ => panic!("unexpected archive lookup for {proof}"),
                                }
                        }
                        other => panic!("unexpected Codex method {other}"),
                    };
                    Some(serde_json::to_vec(&json!({"id":id,"result":result})).unwrap())
                });
                let mut expected_methods = vec!["initialize", "initialized", "thread/read"];
                if expected.is_some() {
                    expected_methods.push("thread/list");
                }
                if matches!(proof, "archived" | "unknown") {
                    expected_methods.push("thread/list");
                }
                if proof == "cursor_cycle" {
                    expected_methods.extend(["thread/list", "thread/list"]);
                }
                assert_eq!(methods, expected_methods, "{proof}");
            });

            let response = if queued {
                let (item, _) = state.enqueue_session_prompt(
                    &target,
                    Some("freya".into()),
                    prompt.into(),
                    prompt.into(),
                    "owner".into(),
                    vec![],
                );
                assert_eq!(item.intended_codex_thread_id.as_deref(), Some(thread));
                call(
                    &state,
                    "POST",
                    &format!("/api/v1/sessions/{target}/queue/{}/send-now", item.id),
                    OWNER,
                    &json!({}),
                )
                .json_value()
                .unwrap()
            } else {
                post_prompt(
                    &state,
                    &target,
                    OWNER,
                    None,
                    &json!({"prompt":prompt,"send_now":true}),
                )
            };
            if proof == "archive_timeout" {
                probe_finished.send(()).unwrap();
            }
            server.join().unwrap();
            let refusal = match expected {
                Some("archived") => archived_error,
                Some("unloaded") => unloaded_error,
                _ => {
                    "Codex steering refused at ThreadRead: thread/read did not prove an eligible Codex thread"
                }
            };
            assert_eq!(response["status"], "delivery_failed", "{proof}: {response}");
            assert_eq!(response["delivery_stage"], "refused", "{response}");
            assert_eq!(response["failure_stage"], "ThreadRead");
            assert_eq!(response["refusal_reason"], "NotLoaded");
            assert_eq!(
                response
                    .get("codex_thread_unavailable")
                    .and_then(Value::as_str),
                expected
            );
            assert_eq!(response["delivered"], false);
            assert_eq!(response["delivery_error"], refusal);
            assert!(!state.session_in_flight_unconfirmed(&target));
            if queued {
                let snapshot = call(
                    &state,
                    "GET",
                    &format!("/api/v1/sessions/{target}/queue"),
                    OWNER,
                    &json!({}),
                )
                .json_value()
                .unwrap();
                let rows = snapshot["queue"].as_array().unwrap();
                assert_eq!(rows.len(), 1, "{proof}: {snapshot}");
                let held: QueuedOperatorPrompt = serde_json::from_value(rows[0].clone()).unwrap();
                assert_eq!(held.prompt, prompt);
                assert_eq!(held.delivery_state, QueuedDeliveryState::Refused);
                assert_eq!(
                    rows[0]
                        .get("codex_thread_unavailable")
                        .and_then(Value::as_str),
                    expected
                );
                assert_eq!(held.delivery_error.as_deref(), Some(refusal));
                crate::api::drain_ready_session_queues(&state);
            } else {
                assert!(state.session_queue(&target).is_empty());
            }
            assert_eq!(
                listener.accept().unwrap_err().kind(),
                std::io::ErrorKind::WouldBlock,
                "{proof}"
            );
        }
    }

    #[test]
    fn codex_send_now_requires_owner_authority_and_holds_failed_queued_intent() {
        use std::os::unix::fs::PermissionsExt;
        let _lock = TMUX_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let tmp = private_codex_fixture();
        let state = test_hub_state(&tmp);
        let bin = tmp.path().join("fake-codex");
        let log = tmp.path().join("codex.log");
        fs::write(
            &bin,
            format!("#!/bin/sh\nprintf '%s\\n' \"$@\" >> '{}'\n", log.display()),
        )
        .unwrap();
        fs::set_permissions(&bin, fs::Permissions::from_mode(0o755)).unwrap();
        struct Env(Vec<(&'static str, Option<std::ffi::OsString>)>);
        impl Drop for Env {
            fn drop(&mut self) {
                for (key, old) in self.0.drain(..) {
                    unsafe {
                        match old {
                            Some(v) => std::env::set_var(key, v),
                            None => std::env::remove_var(key),
                        }
                    }
                }
            }
        }
        let _env = Env(["FL_WIRE_CODEX_BIN", "FL_WIRE_CODEX_CONTROL_SOCK"]
            .into_iter()
            .map(|k| (k, std::env::var_os(k)))
            .collect());
        unsafe {
            std::env::set_var("FL_WIRE_CODEX_BIN", &bin);
            std::env::set_var(
                "FL_WIRE_CODEX_CONTROL_SOCK",
                tmp.path().join("missing.sock"),
            );
        }
        install_route(
            tmp.path(),
            "freya",
            fl_wire::identity::VendorRoute::Codex {
                thread_id: "thread-fixture".into(),
                cwd: Some(tmp.path().into()),
            },
        );
        // The authenticated Owner's arbitrary label must not disable explicit steering.
        let sent = post_prompt(
            &state,
            "codex-thread-fixture",
            OWNER,
            None,
            &json!({"prompt":"direct", "send_now":true, "by":"ferris"}),
        );
        assert_eq!(sent["delivery_stage"], "refused", "{sent}");
        assert_eq!(sent["delivered"], false);
        assert!(
            !log.exists(),
            "failed steering must never fall back to queue"
        );
        let allow_peer_queue = |name: &str, text: &'static str| {
            let socket = tmp.path().join(name);
            let listener = std::os::unix::net::UnixListener::bind(&socket).unwrap();
            unsafe { std::env::set_var("FL_WIRE_CODEX_CONTROL_SOCK", &socket) };
            std::thread::spawn(move || {
                let (stream, _) = listener.accept().unwrap();
                let methods = serve_mock_codex_control(stream, |request| {
                    Some(match request["method"].as_str().unwrap() {
                        "initialize" => json!({"userAgent": "codex-cli/0.177.1"}),
                        "thread/read" => json!({"thread": {
                            "id": "thread-fixture", "status": {"type": "active"}, "canAcceptDirectInput": true,
                        }}),
                        "thread/queue/add" => {
                            let params = &request["params"];
                            assert_eq!(params["input"][0]["text"], text);
                            codex_queue_add_ack(params)
                        }
                        method => panic!("unexpected ordinary Codex method: {method}"),
                    })
                });
                assert_eq!(
                    methods,
                    [
                        "initialize",
                        "initialized",
                        "thread/read",
                        "thread/queue/add"
                    ]
                );
            })
        };
        // A peer claiming Owner only gets ordinary vendor queue behavior.
        let server = allow_peer_queue("peer-direct.sock", "peer");
        let peer = post_prompt(
            &state,
            "codex-thread-fixture",
            PEER,
            Some("owner"),
            &json!({"prompt":"peer", "send_now":true, "by":"owner"}),
        );
        assert_eq!(peer["delivery_stage"], "vendor_queued", "{peer}");
        assert_eq!(peer["delivered"], true);
        server.join().unwrap();
        assert!(!log.exists());
        unsafe {
            std::env::set_var(
                "FL_WIRE_CODEX_CONTROL_SOCK",
                tmp.path().join("missing.sock"),
            );
        }
        let (item, _) = state.enqueue_session_prompt(
            "codex-thread-fixture",
            Some("freya".into()),
            "queued".into(),
            "queued".into(),
            "ferris".into(),
            vec![],
        );
        let response = call(
            &state,
            "POST",
            &format!(
                "/api/v1/sessions/codex-thread-fixture/queue/{}/send-now",
                item.id
            ),
            OWNER,
            &json!({}),
        );
        let body = response.json_value().unwrap();
        assert_eq!(body["delivery_stage"], "refused", "{body}");
        assert_eq!(body["queue"][0]["delivery_state"], "refused");
        assert!(!log.exists());
        // Held failed explicit intent cannot be silently retried by the background queue drain.
        crate::api::drain_ready_session_queues(&state);
        assert!(!log.exists());
        assert!(
            state
                .remove_queued_prompt("codex-thread-fixture", &item.id)
                .is_some()
        );
        // The queuing peer's authenticated name (no `X-Fl-Agent` in this helper): only it
        // or the Owner may send this item now, and as Ordinary intent, never steering.
        let (peer_item, _) = state.enqueue_session_prompt(
            "codex-thread-fixture",
            Some("freya".into()),
            "peer queued".into(),
            "peer queued".into(),
            "peer".into(),
            vec![],
        );
        let server = allow_peer_queue("peer-queued.sock", "peer queued");
        let peer_queued = call(
            &state,
            "POST",
            &format!(
                "/api/v1/sessions/codex-thread-fixture/queue/{}/send-now",
                peer_item.id
            ),
            PEER,
            &json!({}),
        )
        .json_value()
        .unwrap();
        assert_eq!(
            peer_queued["delivery_stage"], "vendor_queued",
            "{peer_queued}"
        );
        server.join().unwrap();
        assert!(!log.exists());
    }

    #[test]
    fn unbound_owner_prompt_is_refused_but_peer_uses_claude_socket() {
        let _lock = TMUX_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let tmp = TempDir::new().unwrap();
        let state = test_hub_state(&tmp);
        let tmux = FakeTmux::install(tmp.path());
        let listener = install_claude_tmux_route(tmp.path(), "felicity");

        // This legacy tmux-only registration cannot establish hosted terminal authority.
        let refused = call(
            &state,
            "POST",
            "/api/v1/sessions/felicity/prompt",
            OWNER,
            &json!({ "prompt": "hello from the owner", "send_now": true }),
        );
        assert_eq!(refused.status, 409);
        assert!(tmux.log().is_empty());
        assert_eq!(
            socket_from(&listener),
            None,
            "refused owner prompt used the socket"
        );

        // A Peer token that claims to be the owner, however it spells the claim, takes the
        // peer-session socket and never the pane.
        let claims: [(Option<&str>, Value); 6] = [
            (
                None,
                json!({ "send_now": true, "prompt": "p1", "by": "owner" }),
            ),
            (
                None,
                json!({ "send_now": true, "prompt": "p2", "by": "OWNER" }),
            ),
            (
                None,
                json!({ "send_now": true, "prompt": "p3", "by": " lmcfarlin " }),
            ),
            (
                None,
                json!({ "send_now": true, "prompt": "p4", "by": "not a slug!" }),
            ),
            (Some("owner"), json!({ "send_now": true, "prompt": "p5" })),
            (
                Some("lmcfarlin"),
                json!({ "send_now": true, "prompt": "p6", "by": "owner" }),
            ),
        ];
        for (agent, body) in claims {
            tmux.forget();
            let sent = post_prompt(&state, "felicity", PEER, agent, &body);
            assert_eq!(sent["delivered"], true, "{body}: {sent}");
            let by = sent["by"].as_str().unwrap().to_string();
            assert!(
                !fl_wire::dispatcher::is_owner_sender(&by),
                "{body}: sender `{by}` is an owner name"
            );
            assert!(
                !tmux.log().contains("paste-buffer"),
                "{body}: a peer prompt was pasted into the pane: {}",
                tmux.log()
            );
            assert_eq!(
                socket_from(&listener).as_deref(),
                Some(by.as_str()),
                "{body}"
            );
        }

        // A Peer with an honest name keeps its own label.
        tmux.forget();
        let sent = post_prompt(
            &state,
            "felicity",
            PEER,
            Some("ferris"),
            &json!({ "send_now": true, "prompt": "p7" }),
        );
        assert_eq!(sent["by"], "ferris");
        assert!(!tmux.log().contains("paste-buffer"));
        assert_eq!(socket_from(&listener).as_deref(), Some("ferris"));
    }

    #[test]
    fn peer_authority_never_resolves_to_an_owner_name() {
        use crate::auth::HubAuthority;

        for agent in ["owner", "OWNER", "lmcfarlin", " Owner "] {
            let peer = HubAuthority::Peer {
                agent: Some(agent.to_string()),
            };
            assert_eq!(peer.actor_name(), "peer", "{agent:?}");
        }
        let named = HubAuthority::Peer {
            agent: Some("ferris".into()),
        };
        assert_eq!(named.actor_name(), "ferris");
        assert_eq!(HubAuthority::Peer { agent: None }.actor_name(), "peer");
        let owner = HubAuthority::Owner {
            login: "lmcfarlin".into(),
        };
        assert_eq!(owner.actor_name(), "lmcfarlin");
    }

    #[test]
    fn peer_spin_up_hydration_is_never_pasted_into_a_pane_even_as_owner_named_agent() {
        let _lock = TMUX_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let tmp = TempDir::new().unwrap();
        let state = test_hub_state(&tmp);
        let tmux = FakeTmux::install(tmp.path());
        let listener = install_claude_tmux_route(tmp.path(), "felicity");

        let mut req = authed(
            "POST",
            "/api/v1/sessions/spin-up",
            PEER,
            &spin_up_body("felicity"),
        );
        req = req.with_header("X-Fl-Agent", "owner");
        let resp = handle_http_request(&state, &req);
        assert_eq!(resp.status, 200, "{}", error_text(&resp));
        assert_eq!(resp.json_value().unwrap()["hydration_dispatched"], true);
        assert!(
            !tmux.log().contains("paste-buffer"),
            "peer hydration was pasted: {}",
            tmux.log()
        );
        assert_eq!(socket_from(&listener).as_deref(), Some("peer"));
    }

    /// A bridge `bridge-hook` that admits any sender id and routes to `wire:felicity`.
    fn install_wire_bridge(home: &std::path::Path) {
        install_wire_bridge_with(home, "");
    }

    /// [`install_wire_bridge`] with `extra` TOML lines added to the `[[bridges]]` table.
    fn install_wire_bridge_with(home: &std::path::Path, extra: &str) {
        let dir = home.join(".config").join("fl").join("gate");
        fs::create_dir_all(&dir).unwrap();
        fs::write(
            dir.join("bridge-hook.toml"),
            format!(
                r#"
id = "bridge-hook"
title = "Bridge hook"
base_url = "http://127.0.0.1:1"
allowed_hosts = ["127.0.0.1"]

[[bridges]]
id = "bridge-hook"
kind = "webhook"
allowed_user_ids = ["*"]
default_target = "wire:felicity"
{extra}
"#
            ),
        )
        .unwrap();
    }

    #[test]
    fn bridge_webhook_label_is_never_an_owner_name_so_it_is_never_pasted_into_a_pane() {
        let _lock = TMUX_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let tmp = TempDir::new().unwrap();
        let state = test_hub_state(&tmp);
        let tmux = FakeTmux::install(tmp.path());
        let listener = install_claude_tmux_route(tmp.path(), "felicity");
        install_wire_bridge(tmp.path());

        // The webhook body is third-party text. Whatever name it claims, the prompt takes the
        // peer-session socket under a non-owner label and never the pane.
        let claims: [(&str, Option<&str>, &str); 6] = [
            ("u1", Some("owner"), "bridge"),
            ("u1", Some("OWNER"), "bridge"),
            ("u1", Some("lmcfarlin"), "bridge"),
            ("u1", Some("not a slug!"), "bridge"),
            ("owner", None, "bridge"),
            ("u1", Some("alice"), "alice"),
        ];
        for (sender_id, sender_name, expect) in claims {
            tmux.forget();
            let body = json!({
                "bridge_id": "ignored",
                "sender_id": sender_id,
                "sender_name": sender_name,
                "channel_id": "chan",
                "content": "do the thing",
            });
            let resp = call(
                &state,
                "POST",
                "/api/v1/gate/bridges/bridge-hook/webhook",
                OWNER,
                &body,
            );
            assert_eq!(resp.status, 200, "{body}: {}", error_text(&resp));
            assert_eq!(resp.json_value().unwrap()["delivered"], true, "{body}");
            assert!(
                !tmux.log().contains("paste-buffer"),
                "{body}: a webhook prompt was pasted into the pane: {}",
                tmux.log()
            );
            assert_eq!(socket_from(&listener).as_deref(), Some(expect), "{body}");
        }
    }

    #[test]
    fn bridge_webhook_refuses_an_owner_when_verify_secret_is_unprovisioned() {
        let _lock = TMUX_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let tmp = TempDir::new().unwrap();
        let state = test_hub_state(&tmp);
        let tmux = FakeTmux::install(tmp.path());
        let listener = install_claude_tmux_route(tmp.path(), "felicity");
        // The vault has no `HOOK_SECRTE`: a misspelt name must not switch verification off.
        install_wire_bridge_with(tmp.path(), r#"verify_secret = "HOOK_SECRTE""#);

        let body = json!({
            "bridge_id": "ignored",
            "sender_id": "u1",
            "channel_id": "chan",
            "content": "do the thing",
        });
        for token in [OWNER, PEER] {
            let resp = call(
                &state,
                "POST",
                "/api/v1/gate/bridges/bridge-hook/webhook",
                token,
                &body,
            );
            let err = error_text(&resp);
            assert_eq!(resp.status, 403, "{err}");
            assert!(err.contains("HOOK_SECRTE"), "{err}");
            assert!(err.contains("fl vault set HOOK_SECRTE"), "{err}");
            let value = resp.json_value().unwrap();
            assert!(value.get("plan").is_none() && value.get("status").is_none());
            assert!(
                tmux.log().is_empty(),
                "a refused webhook touched tmux: {}",
                tmux.log()
            );
            assert_eq!(socket_from(&listener), None, "a refused webhook was sent");
        }
    }

    #[test]
    fn bridge_webhook_refuses_inline_connector_and_tool_choices() {
        let _lock = TMUX_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let tmp = TempDir::new().unwrap();
        let state = test_hub_state(&tmp);
        let tmux = FakeTmux::install(tmp.path());
        let listener = install_claude_tmux_route(tmp.path(), "felicity");
        install_wire_bridge_with(tmp.path(), r#"allowed_inline_connectors = ["gitlab"]"#);

        for content in [
            "/model github:delete_repo drop it",
            "/model gitlab:delete_repo drop it",
            "/model github hello",
        ] {
            let body = json!({
                "bridge_id": "ignored",
                "sender_id": "u1",
                "channel_id": "chan",
                "content": content,
            });
            let resp = call(
                &state,
                "POST",
                "/api/v1/gate/bridges/bridge-hook/webhook",
                OWNER,
                &body,
            );
            assert_eq!(resp.status, 403, "{content}: {}", error_text(&resp));
            assert!(tmux.log().is_empty(), "{content}: {}", tmux.log());
            assert_eq!(socket_from(&listener), None, "{content}");
        }
    }

    #[test]
    fn cli_mcp_hub_public_result_parity() {
        use fl_gate::{
            GateGovernor, ResponseContract, ResponseSchema, SetSecretArgs, ToolOutcome, Vault,
            evaluate_tool_response, handle_mcp_jsonrpc_request_with_governor,
        };
        use std::io::{Read as _, Write as _};
        use std::sync::{Arc, Mutex};
        let tmp = TempDir::new().unwrap();
        let state = test_hub_state(&tmp);
        // Upstream serving the queued fixtures, one per live call.
        let fixtures: Arc<Mutex<std::collections::VecDeque<String>>> = Arc::new(Mutex::new(
            [
                r#"{"id":"x1"}"#.to_string(),
                r#"{"id":"x1"}"#.to_string(),
                r#"{"id":42,"marker":"PARITY_SENTINEL"}"#.to_string(),
                r#"{"id":42,"marker":"PARITY_SENTINEL"}"#.to_string(),
            ]
            .into_iter()
            .collect(),
        ));
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let queue = Arc::clone(&fixtures);
        let server = std::thread::spawn(move || {
            for _ in 0..4 {
                let (mut stream, _) = listener.accept().unwrap();
                let mut buf = [0u8; 8192];
                let _ = stream.read(&mut buf);
                let body = queue.lock().unwrap().pop_front().unwrap_or_default();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = stream.write_all(resp.as_bytes());
            }
        });
        // Vault + contracted connector with a bridge targeting it.
        let mut vault = Vault::open_default(Some(tmp.path())).unwrap();
        vault
            .set(SetSecretArgs {
                name: "PARITY_TOKEN".into(),
                value: "tok-value".into(),
                description: None,
                allowed_hosts: vec!["127.0.0.1".into()],
                allowed_methods: vec!["GET".into()],
                allowed_agents: vec![],
                allow_private_network: true,
                lease_ttl_secs: None,
                ..Default::default()
            })
            .unwrap();
        drop(vault);
        let dir = tmp.path().join(".config").join("fl").join("gate");
        fs::create_dir_all(&dir).unwrap();
        fs::write(
            dir.join("parity.toml"),
            format!(
                r#"
id = "parity"
title = "Parity"
base_url = "http://127.0.0.1:{port}"
allowed_hosts = ["127.0.0.1"]
default_headers = {{ Authorization = "Bearer {{{{FERROGATE:PARITY_TOKEN}}}}" }}
[[tools]]
name = "get_thing"
description = "Get"
method = "GET"
path = "/thing"
[tools.response_contract]
max_response_bytes = 100000
max_depth = 32
max_array_len = 100
max_string_len = 10000
[tools.response_contract.schema]
type = "object"
additionalProperties = false
required = ["id"]
[tools.response_contract.schema.properties]
id = {{ type = "string" }}
[[bridges]]
id = "parity-bridge"
kind = "webhook"
allowed_user_ids = ["*"]
default_target = "connector:parity:get_thing"
"#
            ),
        )
        .unwrap();
        let contract = ResponseContract {
            schema: ResponseSchema::from_value(json!({"type":"object","additionalProperties":false,"required":["id"],"properties":{"id":{"type":"string"}}})).unwrap(),
            max_response_bytes: 100000,
            max_response_tokens: None,
            max_depth: 32,
            max_array_len: 100,
            max_string_len: 10000,
        };
        let connectors = fl_gate::discover_connectors(Some(tmp.path()), Some(tmp.path())).unwrap();
        let vault = Vault::open_default(Some(tmp.path())).unwrap();
        // OK fixture: gate evaluate, gate MCP tools/call, hub bridge agree.
        let ok_body = r#"{"id":"x1"}"#;
        let gate_ok = evaluate_tool_response(Some(&contract), ok_body, &[]);
        assert_eq!(gate_ok.value(), Some(&json!({"id": "x1"})));
        let gov = GateGovernor::new(Arc::new(fl_core::governor::MemGovernorStore::new(
            fl_core::governor::GovernorPolicy::default(),
        )));
        let mcp_ok = handle_mcp_jsonrpc_request_with_governor(
            &json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"get_thing","arguments":{}}}),
            &vault,
            &connectors,
            None,
            None,
            Some(&gov),
            &fl_core::governor::Principal::Owner,
            "",
        )
        .unwrap();
        assert_eq!(mcp_ok["result"]["structuredContent"], json!({"id": "x1"}));
        assert_eq!(mcp_ok["result"]["_meta"]["outcome"], json!("contract_ok"));
        let hub_ok = call(
            &state,
            "POST",
            "/api/v1/gate/bridges/parity-bridge/webhook",
            OWNER,
            &json!({"bridge_id":"parity-bridge","sender_id":"u1","channel_id":"chan","content":"go"}),
        );
        assert_eq!(hub_ok.status, 200, "{}", error_text(&hub_ok));
        let hub_ok_json = hub_ok.json_value().unwrap();
        assert_eq!(hub_ok_json["result"], json!({"id": "x1"}));
        assert_eq!(hub_ok_json["outcome"], json!("contract_ok"));
        // Bad fixture: all three refuse body-free.
        let bad_body = r#"{"id":42,"marker":"PARITY_SENTINEL"}"#;
        let gate_bad = evaluate_tool_response(Some(&contract), bad_body, &[]);
        assert!(matches!(
            gate_bad,
            ToolOutcome::ContractFailedAfterExecution { .. }
        ));
        let mcp_bad = handle_mcp_jsonrpc_request_with_governor(
            &json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"get_thing","arguments":{}}}),
            &vault,
            &connectors,
            None,
            None,
            Some(&gov),
            &fl_core::governor::Principal::Owner,
            "",
        )
        .unwrap();
        assert_eq!(mcp_bad["result"]["isError"], json!(true));
        assert!(!mcp_bad.to_string().contains("PARITY_SENTINEL"));
        let hub_bad = call(
            &state,
            "POST",
            "/api/v1/gate/bridges/parity-bridge/webhook",
            OWNER,
            &json!({"bridge_id":"parity-bridge","sender_id":"u1","channel_id":"chan","content":"go"}),
        );
        assert_eq!(hub_bad.status, 502, "{}", error_text(&hub_bad));
        let hub_bad_json = hub_bad.json_value().unwrap();
        assert_eq!(hub_bad_json["error"], json!("executed_result_withheld"));
        assert!(!hub_bad_json.to_string().contains("PARITY_SENTINEL"));
        server.join().unwrap();
    }

    #[test]
    fn wire_send_leaves_guarded_direct_and_group_receipts_pending_without_transport() {
        use fl_core::agent::{AgentRole, RegisterAgentArgs};
        use fl_core::ferrowire::{DeliveryReceipt, DeliveryStatus, WireQueueGuardArm};
        use fl_core::store::{AgentRegistry, MessageStore};

        let tmp = TempDir::new().unwrap();
        let state = test_hub_state(&tmp);
        let socket = tmp.path().join("guarded-wire.sock");
        let listener = std::os::unix::net::UnixListener::bind(&socket).unwrap();
        let _socket_fixture = fl_wire::test_isolation::register_unix_socket(&socket).unwrap();
        listener.set_nonblocking(true).unwrap();
        install_webhook_route(tmp.path(), "recipient", &socket);
        state
            .open_store()
            .unwrap()
            .register_agent(RegisterAgentArgs {
                display_name: "recipient".into(),
                email: None,
                project: "fixture".into(),
                role: AgentRole::Assistant,
                extra_areas: vec![],
                create_area: true,
                replace: false,
                at: stamp::now(),
                by: "owner".into(),
            })
            .unwrap();
        for to in ["recipient", "@all"] {
            crate::api::BEFORE_WIRE_DELIVERY_PUSH.with(|hook| {
                hook.replace(Some(Box::new(|state, receipt| {
                    assert_eq!(
                        state
                            .open_store()
                            .unwrap()
                            .arm_wire_queue_guard(receipt, true)
                            .unwrap(),
                        WireQueueGuardArm::Armed,
                    );
                })));
            });
            let response = handle_http_request(
                &state,
                &authed(
                    "POST",
                    "/api/v1/wire/send",
                    OWNER,
                    &json!({
                        "to": to, "subject": "guarded", "body": "no transport",
                    }),
                ),
            );
            assert_eq!(response.status, 200, "{}: {}", to, error_text(&response));
            let result = response.json_value().unwrap();
            let [receipt] = result["receipts"].as_array().unwrap().as_slice() else {
                panic!("expected one fixture receipt");
            };
            let receipt: DeliveryReceipt = serde_json::from_value(receipt.clone()).unwrap();
            let store = state.open_store().unwrap();
            assert_eq!(
                store
                    .list_wire_receipts(&receipt.message_id)
                    .unwrap()
                    .as_slice(),
                std::slice::from_ref(&receipt)
            );
            assert_eq!(
                (receipt.status, receipt.attempts),
                (DeliveryStatus::Pending, 0)
            );
            assert!(store.wire_queue_guarded(&receipt).unwrap());
            assert_eq!(
                listener.accept().unwrap_err().kind(),
                std::io::ErrorKind::WouldBlock
            );
        }
    }

    #[test]
    fn wire_send_never_lets_a_peer_send_as_the_owner() {
        let tmp = TempDir::new().unwrap();
        let state = test_hub_state(&tmp);
        let send = |token: &str, agent: Option<&str>, body: Value| -> String {
            let mut req = authed("POST", "/api/v1/wire/send", token, &body);
            if let Some(agent) = agent {
                req = req.with_header("X-Fl-Agent", agent);
            }
            let resp = handle_http_request(&state, &req);
            assert_eq!(resp.status, 200, "{body}: {}", error_text(&resp));
            resp.json_value().unwrap()["message"]["sender_name"]
                .as_str()
                .unwrap()
                .to_string()
        };
        let msg = |extra: Value| {
            let mut body = json!({ "to": ["felicity"], "subject": "s", "body": "b" });
            body.as_object_mut()
                .unwrap()
                .extend(extra.as_object().unwrap().clone());
            body
        };

        // A Peer claiming an owner name, or sending an unusable one, never becomes the owner.
        for claim in ["owner", "OWNER", " lmcfarlin ", "not a slug!"] {
            for key in ["sender_name", "from"] {
                let got = send(PEER, None, msg(json!({ key: claim })));
                assert_eq!(got, "peer", "{key}={claim:?}");
                let got = send(PEER, Some("ferris"), msg(json!({ key: claim })));
                assert_eq!(got, "ferris", "{key}={claim:?} as ferris");
            }
        }
        assert_eq!(send(PEER, Some("owner"), msg(json!({}))), "peer");
        // An honest Peer name is kept.
        assert_eq!(send(PEER, None, msg(json!({ "from": "ferris" }))), "ferris");
        // The Owner keeps its own label, and an unusable one falls back to `owner`.
        assert_eq!(send(OWNER, None, msg(json!({}))), "lmcfarlin");
        assert_eq!(
            send(OWNER, None, msg(json!({ "sender_name": "owner" }))),
            "owner"
        );
        assert_eq!(
            send(OWNER, None, msg(json!({ "sender_name": "not a slug!" }))),
            "owner"
        );
    }

    #[test]
    fn spin_up_refuses_the_owner_names_as_a_persona() {
        let tmp = TempDir::new().unwrap();
        let state = test_hub_state(&tmp);
        for persona in ["owner", "lmcfarlin"] {
            for token in [OWNER, PEER] {
                let resp = call(
                    &state,
                    "POST",
                    "/api/v1/sessions/spin-up",
                    token,
                    &spin_up_body(persona),
                );
                assert_eq!(resp.status, 400, "{persona}: {}", error_text(&resp));
                assert!(
                    error_text(&resp).contains("persona"),
                    "{}",
                    error_text(&resp)
                );
            }
        }
    }

    // --- Record 29: artifact registry, archived copies, pruning -------------------------------

    /// The system artifacts directory: `artifacts/` beside the store file, which every test hub
    /// here puts directly under the temp dir (or the `home` given to `artifacts_root_of_home`).
    fn artifacts_root_of(tmp: &TempDir) -> std::path::PathBuf {
        tmp.path().join("artifacts")
    }

    fn artifacts_root_of_home(home: &std::path::Path) -> std::path::PathBuf {
        home.join("artifacts")
    }

    fn managed_files(tmp: &TempDir) -> Vec<String> {
        let dir = crate::artifacts::managed_dir(&artifacts_root_of(tmp));
        let mut names: Vec<String> = fs::read_dir(dir)
            .map(|rd| {
                rd.flatten()
                    .map(|e| e.file_name().to_string_lossy().to_string())
                    .collect()
            })
            .unwrap_or_default();
        names.sort();
        names
    }

    fn list_artifacts(state: &HubState) -> Value {
        let resp = call(state, "GET", "/api/v1/artifacts/list", OWNER, &json!({}));
        assert_eq!(resp.status, 200, "{}", error_text(&resp));
        resp.json_value().unwrap()
    }

    fn prune(state: &HubState, token: &str, body: &Value) -> HttpResponse {
        call(state, "POST", "/api/v1/artifacts/prune", token, body)
    }

    #[test]
    fn artifact_list_reports_live_then_archived_then_drops_what_is_gone() {
        let tmp = TempDir::new().unwrap();
        let state = test_hub_state(&tmp);
        let att = tmp.path().join("attachments");
        fs::create_dir_all(&att).unwrap();
        let file = att.join("plan.md");
        fs::write(&file, "# plan").unwrap();
        let file_str = fs::canonicalize(&file).unwrap().display().to_string();

        let live = list_artifacts(&state);
        assert_eq!(live["pruned_count"], 0);
        assert_eq!(live["artifacts"].as_array().unwrap().len(), 1);
        assert_eq!(live["artifacts"][0]["status"], "live");
        assert_eq!(live["artifacts"][0]["path"], file_str.as_str());
        let reg = crate::artifacts::Registry::load(&artifacts_root_of(&tmp));
        assert_eq!(reg.entries.len(), 1);
        assert_eq!(reg.entries[0].canonical_path, file_str);
        assert!(reg.entries[0].managed_path.is_none());

        // Archive it, then lose the original: the managed copy is served in its place.
        let resp = prune(&state, OWNER, &json!({ "paths": [file_str] }));
        assert_eq!(resp.status, 200, "{}", error_text(&resp));
        assert_eq!(managed_files(&tmp).len(), 1);
        fs::remove_file(&file).unwrap();
        let archived = list_artifacts(&state);
        assert_eq!(archived["pruned_count"], 0);
        let item = &archived["artifacts"][0];
        assert_eq!(item["status"], "archived");
        assert_eq!(item["original_path"], file_str.as_str());
        let managed_dir = crate::artifacts::managed_dir(&artifacts_root_of(&tmp));
        let served = item["path"].as_str().unwrap();
        assert!(
            std::path::Path::new(served).starts_with(fs::canonicalize(&managed_dir).unwrap()),
            "{served}"
        );
        assert_eq!(item["name"], "plan.md");
        assert_eq!(item["kind"], "markdown");

        // The archived file previews even though its worktree-side original is gone.
        let preview = call(
            &state,
            "GET",
            &format!("/api/v1/artifacts/preview?path={served}"),
            OWNER,
            &json!({}),
        );
        assert_eq!(preview.status, 200, "{}", error_text(&preview));
        assert_eq!(preview.json_value().unwrap()["content"], "# plan");

        // Original and copy both gone: dropped from the response and the registry.
        for name in managed_files(&tmp) {
            fs::remove_file(managed_dir.join(name)).unwrap();
        }
        let gone = list_artifacts(&state);
        assert_eq!(gone["artifacts"], json!([]));
        assert_eq!(gone["pruned_count"], 1);
        assert!(
            crate::artifacts::Registry::load(&artifacts_root_of(&tmp))
                .entries
                .is_empty()
        );
        assert_eq!(list_artifacts(&state)["pruned_count"], 0);
    }

    #[test]
    fn archived_artifacts_preview_when_home_is_apart_from_the_repo() {
        let tmp = TempDir::new().unwrap();
        let repo = tmp.path().join("repo");
        let home = tmp.path().join("home");
        fs::create_dir_all(&repo).unwrap();
        fs::create_dir_all(home.join("attachments")).unwrap();
        let state = HubState::new(HubServerConfig {
            store_path: home.join("store.redb"),
            repo_root: repo.clone(),
            owner_token: Some(OWNER.to_string()),
            home_override: Some(home.clone()),
            ..HubServerConfig::default()
        });
        let file = home.join("attachments/keep.md");
        fs::write(&file, "# kept").unwrap();
        let named = file.display().to_string();
        assert_eq!(
            prune(&state, OWNER, &json!({ "paths": [named] })).status,
            200
        );
        fs::remove_file(&file).unwrap();
        let listed = list_artifacts(&state);
        let item = &listed["artifacts"][0];
        assert_eq!(item["status"], "archived", "{listed}");
        let served = item["path"].as_str().unwrap().to_string();
        let managed = crate::artifacts::managed_dir(&artifacts_root_of_home(&home));
        assert!(
            std::path::Path::new(&served).starts_with(&managed),
            "{served} is not under {}",
            managed.display()
        );
        let preview = call(
            &state,
            "GET",
            &format!("/api/v1/artifacts/preview?path={served}"),
            OWNER,
            &json!({}),
        );
        assert_eq!(preview.status, 200, "{}", error_text(&preview));
        assert_eq!(preview.json_value().unwrap()["content"], "# kept");
        // Anything else under the managed root's parent stays out of reach.
        let registry = artifacts_root_of_home(&home).join("registry.json");
        let enc = registry.display().to_string();
        let denied = call(
            &state,
            "GET",
            &format!("/api/v1/artifacts/preview?path={enc}"),
            OWNER,
            &json!({}),
        );
        assert_eq!(denied.status, 403);
    }

    #[test]
    fn artifact_registry_ignores_a_managed_path_outside_the_managed_dir() {
        let tmp = TempDir::new().unwrap();
        let state = test_hub_state(&tmp);
        let secret = tmp.path().join("notes.md");
        fs::write(&secret, "private").unwrap();
        let gone = tmp.path().join("gone.md");
        let canon = fs::canonicalize(&secret).unwrap();
        crate::artifacts::with_registry(&artifacts_root_of(&tmp), |reg| {
            reg.entries.push(crate::artifacts::ArtifactEntry {
                path: gone.display().to_string(),
                canonical_path: gone.display().to_string(),
                managed_path: Some(canon.display().to_string()),
                name: "gone.md".into(),
                ext: "md".into(),
                kind: "markdown".into(),
                size_bytes: 7,
                session_id: None,
                status: "live".into(),
                updated_at_ms: 1,
                versions: Vec::new(),
            });
        });
        let listed = list_artifacts(&state);
        assert_eq!(listed["artifacts"], json!([]));
        assert_eq!(listed["pruned_count"], 1);
    }

    #[test]
    fn artifact_prune_is_owner_only_and_validates_its_body() {
        let tmp = TempDir::new().unwrap();
        let state = test_hub_state(&tmp);
        let url = "/api/v1/artifacts/prune";
        let unauth = handle_http_request(
            &state,
            &HttpRequest::new("POST", url).with_json_body(&json!({})),
        );
        assert_eq!(unauth.status, 401);
        let peer = prune(&state, PEER, &json!({}));
        assert_eq!(peer.status, 403, "{}", error_text(&peer));

        let owner_req = |body: &[u8]| {
            HttpRequest::new("POST", url)
                .with_header("Authorization", format!("Bearer {OWNER}"))
                .with_body(body.to_vec())
        };
        let malformed = handle_http_request(&state, &owner_req(b"{ nope"));
        assert_eq!(malformed.status, 400);
        let not_object = handle_http_request(&state, &owner_req(b"[1]"));
        assert_eq!(not_object.status, 400);
        for bad in [
            json!({ "paths": "a.md" }),
            json!({ "paths": [3] }),
            json!({ "worktree_path": 4 }),
            json!({ "session_id": [] }),
        ] {
            assert_eq!(prune(&state, OWNER, &bad).status, 400, "{bad}");
        }
        let empty = handle_http_request(&state, &owner_req(b""));
        assert_eq!(empty.status, 200);
        let body = empty.json_value().unwrap();
        assert_eq!(
            body,
            json!({
                "ok": true, "pruned_count": 0, "archived_count": 0, "active_count": 0,
                "dry_run": false, "removed_entries": 0, "removed_versions": 0, "bytes_freed": 0,
                "failed_deletes": 0,
                "storage": {
                    "root_dir": artifacts_root_of(&tmp).display().to_string(),
                    "managed_files": 0, "managed_bytes": 0, "version_files": 0,
                    "version_bytes": 0, "registry_entries": 0, "truncated": false,
                },
            })
        );
        assert!(managed_files(&tmp).is_empty());
    }

    /// Seed `(name, kind, status, updated_at_ms, versions)` rows; originals live in `tmp/orig`.
    fn seed_cleanup(
        tmp: &TempDir,
        rows: &[(&str, &str, &str, u64, u32)],
    ) -> Vec<crate::artifacts::ArtifactEntry> {
        let root = artifacts_root_of(tmp);
        rows.iter()
            .map(|(name, kind, status, at, versions)| {
                crate::artifacts::seed_test_entry(
                    &root,
                    &tmp.path().join("orig"),
                    name,
                    kind,
                    status,
                    *at,
                    *versions,
                )
            })
            .collect()
    }

    fn registry_names_of(tmp: &TempDir) -> Vec<String> {
        let mut names: Vec<String> = crate::artifacts::Registry::load(&artifacts_root_of(tmp))
            .entries
            .into_iter()
            .map(|e| e.name)
            .collect();
        names.sort();
        names
    }

    fn prune_ok(state: &HubState, body: &Value) -> Value {
        let resp = prune(state, OWNER, body);
        assert_eq!(resp.status, 200, "{body}: {}", error_text(&resp));
        resp.json_value().unwrap()
    }

    #[test]
    fn artifact_prune_legacy_bodies_keep_their_fields_and_remove_nothing_new() {
        let tmp = TempDir::new().unwrap();
        let state = test_hub_state(&tmp);
        let seeded = seed_cleanup(
            &tmp,
            &[
                ("a.md", "markdown", "live", 1, 2),
                ("b.pdf", "pdf", "archived", 1, 1),
            ],
        );
        let wt = tmp.path().join("wt");
        fs::create_dir_all(&wt).unwrap();
        for body in [
            json!({}),
            json!({ "paths": [] }),
            json!({ "worktree_path": wt.display().to_string() }),
            json!({ "session_id": "nope" }),
            json!({ "kinds": [], "dry_run": false }),
            json!({ "status": null, "max_age_days": null, "prune_versions_keep": null }),
        ] {
            let out = prune_ok(&state, &body);
            assert_eq!(out["ok"], true, "{body}");
            assert_eq!(out["pruned_count"], 0, "{body}");
            assert_eq!(out["archived_count"], 1, "{body}");
            assert_eq!(out["active_count"], 1, "{body}");
            assert_eq!(out["dry_run"], false, "{body}");
            assert_eq!(out["removed_entries"], 0, "{body}");
            assert_eq!(out["removed_versions"], 0, "{body}");
            assert_eq!(out["bytes_freed"], 0, "{body}");
            assert_eq!(out["storage"]["registry_entries"], 2, "{body}");
            assert_eq!(out["storage"]["managed_files"], 2, "{body}");
            assert_eq!(out["storage"]["managed_bytes"], 200, "{body}");
            assert_eq!(out["storage"]["version_files"], 3, "{body}");
            assert_eq!(out["storage"]["version_bytes"], 10 + 20 + 10, "{body}");
            assert!(out.get("live_count").is_none() && out.get("archived").is_none());
        }
        assert_eq!(registry_names_of(&tmp), ["a.md", "b.pdf"]);
        assert!(
            seeded
                .iter()
                .all(|e| std::path::Path::new(e.managed_path.as_deref().unwrap()).exists())
        );
    }

    #[test]
    fn artifact_prune_filters_select_with_and_logic_and_never_touch_originals() {
        let tmp = TempDir::new().unwrap();
        let state = test_hub_state(&tmp);
        let now = crate::artifacts::now_ms();
        let seeded = seed_cleanup(
            &tmp,
            &[
                ("live-old.md", "markdown", "live", 1, 2),
                ("arch-old.md", "markdown", "archived", 1, 2),
                ("arch-old.pdf", "pdf", "archived", 1, 1),
                ("arch-new.md", "markdown", "archived", now, 1),
            ],
        );
        let managed = |i: usize| std::path::PathBuf::from(seeded[i].managed_path.clone().unwrap());

        // Combined: archived AND markdown AND older than 30 days -> exactly one entry.
        let out = prune_ok(
            &state,
            &json!({ "status": "archived", "kinds": ["Markdown"], "max_age_days": 30 }),
        );
        assert_eq!(out["removed_entries"], 1);
        assert_eq!(out["removed_versions"], 2);
        assert_eq!(out["bytes_freed"], 100 + 10 + 20);
        assert_eq!(out["pruned_count"], 0);
        assert_eq!(out["storage"]["registry_entries"], 3);
        assert_eq!(out["storage"]["managed_files"], 3);
        assert_eq!(
            registry_names_of(&tmp),
            ["arch-new.md", "arch-old.pdf", "live-old.md"]
        );
        assert!(!managed(1).exists());

        // Age alone: only the old ones (the live one and the pdf).
        let out = prune_ok(&state, &json!({ "max_age_days": 1 }));
        assert_eq!(out["removed_entries"], 2);
        assert_eq!(registry_names_of(&tmp), ["arch-new.md"]);
        // `live` removed hub storage only: the original is still there.
        assert!(std::path::Path::new(&seeded[0].canonical_path).exists());
        assert!(!managed(0).exists() && !managed(2).exists());

        // `status: all` is a filter: everything goes.
        let out = prune_ok(&state, &json!({ "status": "all" }));
        assert_eq!(out["removed_entries"], 1);
        assert!(registry_names_of(&tmp).is_empty());
        assert_eq!(out["storage"]["managed_files"], 0);
        assert_eq!(out["storage"]["version_files"], 0);
    }

    #[test]
    fn artifact_prune_filters_by_kind_and_status_live() {
        let tmp = TempDir::new().unwrap();
        let state = test_hub_state(&tmp);
        seed_cleanup(
            &tmp,
            &[
                ("a.md", "markdown", "live", 1, 0),
                ("b.svg", "svg", "live", 1, 0),
                ("c.md", "markdown", "archived", 1, 0),
            ],
        );
        let out = prune_ok(&state, &json!({ "kinds": ["svg", "pdf"] }));
        assert_eq!(out["removed_entries"], 1);
        assert_eq!(registry_names_of(&tmp), ["a.md", "c.md"]);
        let out = prune_ok(&state, &json!({ "status": "live" }));
        assert_eq!(out["removed_entries"], 1);
        assert_eq!(registry_names_of(&tmp), ["c.md"]);
    }

    #[test]
    fn artifact_prune_trim_mode_keeps_the_newest_versions_and_all_entries() {
        let tmp = TempDir::new().unwrap();
        let state = test_hub_state(&tmp);
        let seeded = seed_cleanup(
            &tmp,
            &[
                ("a.md", "markdown", "live", 1, 4),
                ("b.pdf", "pdf", "archived", 1, 3),
            ],
        );
        let snap = |e: usize, v: usize| {
            std::path::PathBuf::from(seeded[e].versions[v].snapshot_path.clone().unwrap())
        };
        // Only the archived entry is trimmed, even though a status filter would otherwise remove.
        let out = prune_ok(
            &state,
            &json!({ "status": "archived", "prune_versions_keep": 1 }),
        );
        assert_eq!(out["removed_entries"], 0);
        assert_eq!(out["removed_versions"], 2);
        assert_eq!(out["bytes_freed"], 10 + 20);
        assert!(!snap(1, 0).exists() && !snap(1, 1).exists() && snap(1, 2).exists());
        assert!((0..4).all(|v| snap(0, v).exists()));
        assert_eq!(registry_names_of(&tmp), ["a.md", "b.pdf"]);

        // No other filter: every entry; 1 keeps each entry's newest row.
        let out = prune_ok(&state, &json!({ "prune_versions_keep": 1 }));
        assert_eq!(out["removed_versions"], 3);
        assert_eq!(out["removed_entries"], 0);
        assert_eq!(out["failed_deletes"], 0);
        assert_eq!(out["storage"]["version_files"], 2);
        assert_eq!(out["storage"]["registry_entries"], 2);
        assert_eq!(out["storage"]["managed_files"], 2);
        let reg = crate::artifacts::Registry::load(&artifacts_root_of(&tmp));
        assert!(reg.entries.iter().all(|e| e.versions.len() == 1));
    }

    #[test]
    fn artifact_prune_rejects_zero_versions_to_keep() {
        let tmp = TempDir::new().unwrap();
        let state = test_hub_state(&tmp);
        seed_cleanup(&tmp, &[("a.md", "markdown", "live", 1, 3)]);
        let before = fs::read(artifacts_root_of(&tmp).join("registry.json")).unwrap();
        for body in [
            json!({ "prune_versions_keep": 0 }),
            json!({ "prune_versions_keep": 0, "status": "archived" }),
            json!({ "prune_versions_keep": 0, "dry_run": true }),
        ] {
            let resp = prune(&state, OWNER, &body);
            assert_eq!(resp.status, 400, "{body}");
            let msg = error_text(&resp);
            assert!(msg.contains(">= 1") && msg.contains("filter"), "{msg}");
            assert_eq!(
                fs::read(artifacts_root_of(&tmp).join("registry.json")).unwrap(),
                before,
                "{body}"
            );
        }
        let versions = crate::artifacts::Registry::load(&artifacts_root_of(&tmp)).entries[0]
            .versions
            .len();
        assert_eq!(versions, 3);
        assert_eq!(
            prune(&state, OWNER, &json!({ "prune_versions_keep": 1 })).status,
            200
        );
    }

    #[test]
    fn artifact_prune_dry_run_cannot_be_combined_with_archiving_inputs() {
        let tmp = TempDir::new().unwrap();
        let state = test_hub_state(&tmp);
        seed_cleanup(&tmp, &[("a.md", "markdown", "archived", 1, 2)]);
        let root = artifacts_root_of(&tmp);
        let wt = tmp.path().join("wt");
        fs::create_dir_all(&wt).unwrap();
        fs::write(wt.join("new.md"), "# new").unwrap();
        let tree = |dir: &std::path::Path| -> Vec<String> {
            let mut out = Vec::new();
            let mut stack = vec![dir.to_path_buf()];
            while let Some(d) = stack.pop() {
                for e in fs::read_dir(d).unwrap().flatten() {
                    if e.path().is_dir() {
                        stack.push(e.path());
                    } else {
                        out.push(e.path().display().to_string());
                    }
                }
            }
            out.sort();
            out
        };
        let files_before = tree(&root);
        let registry_before = fs::read(root.join("registry.json")).unwrap();
        for extra in [
            json!({ "paths": [wt.join("new.md").display().to_string()] }),
            json!({ "worktree_path": wt.display().to_string() }),
            json!({ "session_id": "some-session" }),
        ] {
            let mut body = json!({ "dry_run": true, "status": "archived" });
            for (k, v) in extra.as_object().unwrap() {
                body[k] = v.clone();
            }
            let resp = prune(&state, OWNER, &body);
            assert_eq!(resp.status, 400, "{body}");
            let msg = error_text(&resp);
            assert!(
                msg.contains("dry run") && msg.contains("paths, worktree_path or session_id"),
                "{msg}"
            );
            assert_eq!(tree(&root), files_before, "{body}");
            assert_eq!(
                fs::read(root.join("registry.json")).unwrap(),
                registry_before
            );
            assert_eq!(registry_names_of(&tmp), ["a.md"], "{body}");
        }
        // Empty values do not count, and the same inputs are fine in a real run.
        let out = prune_ok(
            &state,
            &json!({ "dry_run": true, "status": "archived", "paths": [], "worktree_path": "",
                     "session_id": "  " }),
        );
        assert_eq!(out["removed_entries"], 1);
        assert_eq!(
            prune(
                &state,
                OWNER,
                &json!({ "worktree_path": wt.display().to_string() })
            )
            .status,
            200
        );
    }

    #[test]
    fn artifact_prune_rejects_bad_filter_values() {
        let tmp = TempDir::new().unwrap();
        let state = test_hub_state(&tmp);
        seed_cleanup(&tmp, &[("a.md", "markdown", "live", 1, 1)]);
        for bad in [
            json!({ "dry_run": "yes" }),
            json!({ "dry_run": 1 }),
            json!({ "status": "gone" }),
            json!({ "status": "Live" }),
            json!({ "status": 3 }),
            json!({ "status": ["live"] }),
            json!({ "kinds": ["docx"] }),
            json!({ "kinds": ["markdown", "nope"] }),
            json!({ "kinds": "markdown" }),
            json!({ "kinds": [1] }),
            json!({ "kinds": {} }),
            json!({ "max_age_days": -1 }),
            json!({ "max_age_days": 1.5 }),
            json!({ "max_age_days": "3" }),
            json!({ "prune_versions_keep": -1 }),
            json!({ "prune_versions_keep": 2.0 }),
            json!({ "prune_versions_keep": "1" }),
            json!({ "prune_versions_keep": true }),
        ] {
            let resp = prune(&state, OWNER, &bad);
            assert_eq!(resp.status, 400, "{bad}");
            // A bad request does nothing.
            assert_eq!(registry_names_of(&tmp), ["a.md"], "{bad}");
        }
        let resp = prune(&state, OWNER, &json!({ "kinds": ["docx"] }));
        let msg = error_text(&resp);
        for kind in [
            "markdown", "mermaid", "svg", "image", "pdf", "code", "binary",
        ] {
            assert!(msg.contains(kind), "{msg}");
        }
        assert_eq!(prune(&state, PEER, &json!({ "status": "all" })).status, 403);
        assert_eq!(registry_names_of(&tmp), ["a.md"]);
    }

    #[test]
    fn artifact_prune_dry_run_changes_nothing_and_matches_the_real_run() {
        let tmp = TempDir::new().unwrap();
        let state = test_hub_state(&tmp);
        let seeded = seed_cleanup(
            &tmp,
            &[
                ("a.md", "markdown", "archived", 1, 2),
                ("b.md", "markdown", "live", 1, 2),
                ("gone.md", "markdown", "archived", 1, 3),
            ],
        );
        // Neither original nor copy: reconcile will drop it.
        fs::remove_file(seeded[2].managed_path.as_deref().unwrap()).unwrap();
        let root = artifacts_root_of(&tmp);
        let registry_file = root.join("registry.json");
        let before = fs::read(&registry_file).unwrap();
        let tree = |dir: &std::path::Path| -> Vec<String> {
            let mut out = Vec::new();
            let mut stack = vec![dir.to_path_buf()];
            while let Some(d) = stack.pop() {
                for e in fs::read_dir(d).unwrap().flatten() {
                    if e.path().is_dir() {
                        stack.push(e.path());
                    } else {
                        out.push(e.path().display().to_string());
                    }
                }
            }
            out.sort();
            out
        };
        let files_before = tree(&root);
        let body = json!({ "status": "archived", "kinds": ["markdown"] });
        let mut dry_body = body.clone();
        dry_body["dry_run"] = json!(true);

        let dry = prune_ok(&state, &dry_body);
        assert_eq!(dry["dry_run"], true);
        assert_eq!(fs::read(&registry_file).unwrap(), before);
        assert_eq!(tree(&root), files_before);
        assert!(managed_files(&tmp).iter().all(|n| n.starts_with("seed-")));
        // The storage summary of a dry run is the current state.
        assert_eq!(dry["storage"]["registry_entries"], 1);
        assert_eq!(dry["storage"]["managed_files"], 2);

        // The same call, real: the same numbers, and the files really go.
        let real = prune_ok(&state, &body);
        assert_eq!(real["dry_run"], false);
        for key in [
            "pruned_count",
            "removed_entries",
            "removed_versions",
            "bytes_freed",
        ] {
            assert_eq!(dry[key], real[key], "{key}");
        }
        assert_eq!(real["removed_entries"], 2);
        assert_eq!(real["removed_versions"], 5);
        assert_eq!(real["bytes_freed"], 100 + 10 + 20 + 10 + 20 + 30);
        assert_eq!(registry_names_of(&tmp), ["b.md"]);
        assert_ne!(tree(&root), files_before);
    }

    #[test]
    fn artifact_prune_dry_run_does_not_create_the_artifacts_dir() {
        let tmp = TempDir::new().unwrap();
        let state = test_hub_state(&tmp);
        let out = prune_ok(&state, &json!({ "dry_run": true, "status": "all" }));
        assert_eq!(out["removed_entries"], 0);
        assert_eq!(out["storage"]["managed_files"], 0);
        assert!(!artifacts_root_of(&tmp).exists());
    }

    #[test]
    fn artifact_prune_filters_never_delete_outside_hub_storage() {
        let tmp = TempDir::new().unwrap();
        let state = test_hub_state(&tmp);
        let root = artifacts_root_of(&tmp);
        let outside = tmp.path().join("outside");
        fs::create_dir_all(&outside).unwrap();
        for n in ["copy.md", "snap.md", "dotdot.md", "link-target.md"] {
            fs::write(outside.join(n), "precious").unwrap();
        }
        let vdir = root.join("versions");
        fs::create_dir_all(vdir.join("x")).unwrap();
        std::os::unix::fs::symlink(outside.join("link-target.md"), vdir.join("x/v-link")).unwrap();
        let original = tmp.path().join("original.md");
        fs::write(&original, "mine").unwrap();
        let version = |n: u32, path: String| crate::artifacts::ArtifactVersion {
            version: n,
            sha256: "s".into(),
            size_bytes: 8,
            recorded_at_ms: 1,
            source_mtime_ms: 0,
            snapshot_path: Some(path),
        };
        crate::artifacts::with_registry(&root, |reg| {
            reg.entries.push(crate::artifacts::ArtifactEntry {
                path: original.display().to_string(),
                canonical_path: original.display().to_string(),
                managed_path: Some(outside.join("copy.md").display().to_string()),
                name: "original.md".into(),
                ext: "md".into(),
                kind: "markdown".into(),
                size_bytes: 4,
                session_id: None,
                status: "live".into(),
                updated_at_ms: 1,
                versions: vec![
                    version(1, outside.join("snap.md").display().to_string()),
                    version(2, format!("{}/x/../../outside/dotdot.md", vdir.display())),
                    version(3, vdir.join("x/v-link").display().to_string()),
                ],
            });
        });
        for body in [
            json!({ "status": "live", "dry_run": true }),
            json!({ "status": "live" }),
        ] {
            let out = prune_ok(&state, &body);
            assert_eq!(out["removed_entries"], 1, "{body}");
            assert_eq!(out["removed_versions"], 3, "{body}");
            assert_eq!(out["bytes_freed"], 0, "{body}");
        }
        assert!(registry_names_of(&tmp).is_empty());
        for n in ["copy.md", "snap.md", "dotdot.md", "link-target.md"] {
            assert!(outside.join(n).exists(), "{n}");
        }
        assert!(original.exists());
    }

    #[test]
    fn artifact_list_reports_storage_and_keeps_its_fields() {
        let tmp = TempDir::new().unwrap();
        let state = test_hub_state(&tmp);
        let empty = list_artifacts(&state);
        assert_eq!(empty["artifacts"], json!([]));
        assert_eq!(empty["pruned_count"], 0);
        assert_eq!(empty["storage"]["registry_entries"], 0);
        assert_eq!(empty["storage"]["managed_files"], 0);
        assert_eq!(
            empty["storage"]["root_dir"],
            artifacts_root_of(&tmp).display().to_string().as_str()
        );

        // A live file gets registered (and its snapshot stored); a gone one is pruned from the
        // count of this very call.
        let att = tmp.path().join("attachments");
        fs::create_dir_all(&att).unwrap();
        fs::write(att.join("plan.md"), "# plan").unwrap();
        seed_cleanup(&tmp, &[("gone.md", "markdown", "archived", 1, 1)]);
        let listed = list_artifacts(&state);
        assert_eq!(listed["artifacts"].as_array().unwrap().len(), 2);
        assert_eq!(listed["storage"]["registry_entries"], 2);
        assert_eq!(listed["storage"]["managed_files"], 1);
        assert_eq!(listed["storage"]["managed_bytes"], 100);
        assert_eq!(listed["storage"]["version_files"], 2);
        assert_eq!(listed["storage"]["truncated"], false);
        fs::remove_file(
            crate::artifacts::managed_dir(&artifacts_root_of(&tmp)).join("seed-gone.md"),
        )
        .unwrap();
        let after = list_artifacts(&state);
        assert_eq!(after["pruned_count"], 1);
        assert_eq!(after["storage"]["registry_entries"], 1);
        assert_eq!(after["storage"]["version_files"], 1);
    }

    #[test]
    fn artifact_prune_treats_dotdot_worktrees_the_same_whether_or_not_they_exist() {
        let tmp = TempDir::new().unwrap();
        let state = test_hub_state(&tmp);
        let root = tmp.path().display().to_string();
        let status = |wt: &str| prune(&state, OWNER, &json!({ "worktree_path": wt })).status;
        // A missing path inside the root is "nothing to archive"; the prune still runs.
        assert_eq!(status(&format!("{root}/not-created-yet")), 200);
        // Climbing out answers the same whether the target exists or not: refused (a `..`
        // is forbidden before any existence check, so nothing outside the roots is revealed).
        let sibling_missing = format!("{root}/../fl-audit-no-such-dir-1f3a");
        let sibling_exists = format!("{root}/..");
        assert_eq!(status(&sibling_missing), 403);
        assert_eq!(status(&sibling_exists), 403);
        assert_eq!(status("../fl-audit-no-such-dir-1f3a"), 403);
        assert_eq!(
            status(&format!("{root}/a/../../fl-audit-no-such-dir-1f3a")),
            403
        );
    }

    #[test]
    fn artifact_prune_copies_only_small_user_facing_files_inside_the_worktree() {
        let tmp = TempDir::new().unwrap();
        let state = test_hub_state(&tmp);
        let wt = tmp.path().join("wt");
        fs::create_dir_all(wt.join("docs")).unwrap();
        fs::write(wt.join("docs/notes.md"), "# notes").unwrap();
        fs::write(wt.join("diagram.mmd"), "graph TD;A-->B").unwrap();
        fs::write(wt.join("big.png"), vec![0u8; 5 * 1024 * 1024 + 1]).unwrap();
        fs::write(wt.join("main.rs"), "fn main() {}").unwrap();
        // Same file name elsewhere in the repo: named, but outside the worktree.
        fs::write(tmp.path().join("notes.md"), "# other notes").unwrap();
        let named: Vec<String> = ["docs/notes.md", "diagram.mmd", "big.png", "main.rs"]
            .iter()
            .map(|p| wt.join(p).display().to_string())
            .chain([tmp.path().join("notes.md").display().to_string()])
            .collect();

        let resp = prune(
            &state,
            OWNER,
            &json!({ "worktree_path": wt.display().to_string(), "paths": named }),
        );
        assert_eq!(resp.status, 200, "{}", error_text(&resp));
        let out = resp.json_value().unwrap();
        assert_eq!(out["ok"], true);
        assert_eq!(out["pruned_count"], 0);
        assert_eq!(out["active_count"], 2, "{out}");
        let managed = managed_files(&tmp);
        assert_eq!(managed.len(), 2, "{managed:?}");
        assert!(managed.iter().any(|n| n.ends_with("-notes.md")));
        assert!(managed.iter().any(|n| n.ends_with("-diagram.mmd")));
        assert!(managed.iter().all(|n| !n.contains('/')));
        let reg = crate::artifacts::Registry::load(&artifacts_root_of(&tmp));
        assert_eq!(reg.entries.len(), 2);
        assert!(reg.entries.iter().all(|e| e.managed_path.is_some()));
        assert!(reg.entries.iter().all(|e| e.status == "live"));

        // Pruning again re-copies in place: no duplicates.
        let again = prune(
            &state,
            OWNER,
            &json!({ "worktree_path": wt.display().to_string(), "paths": [wt.join("diagram.mmd").display().to_string()] }),
        );
        assert_eq!(again.status, 200);
        assert_eq!(managed_files(&tmp), managed);
    }

    #[test]
    fn artifact_prune_refuses_worktrees_and_paths_outside_the_allowed_roots() {
        let tmp = TempDir::new().unwrap();
        let state = test_hub_state(&tmp);
        let outside = TempDir::new().unwrap();
        fs::write(outside.path().join("leak.md"), "# leak").unwrap();

        let resp = prune(
            &state,
            OWNER,
            &json!({ "worktree_path": outside.path().display().to_string() }),
        );
        assert_eq!(resp.status, 403, "{}", error_text(&resp));
        let resp = prune(
            &state,
            OWNER,
            &json!({ "paths": [outside.path().join("leak.md").display().to_string()] }),
        );
        assert_eq!(resp.status, 403, "{}", error_text(&resp));
        // A missing path outside the roots is refused the same way: no existence oracle.
        let resp = prune(
            &state,
            OWNER,
            &json!({ "worktree_path": outside.path().join("nope").display().to_string() }),
        );
        assert_eq!(resp.status, 403);
        // Forbidden names inside the roots.
        fs::create_dir_all(tmp.path().join("repo/.git")).unwrap();
        for forbidden in ["repo/.git", "repo/../repo"] {
            let resp = prune(
                &state,
                OWNER,
                &json!({ "worktree_path": tmp.path().join(forbidden).display().to_string() }),
            );
            assert_eq!(resp.status, 403, "{forbidden}");
        }
        let env_file = tmp.path().join(".env");
        fs::write(&env_file, "TOKEN=1").unwrap();
        let resp = prune(
            &state,
            OWNER,
            &json!({ "paths": [env_file.display().to_string()] }),
        );
        assert_eq!(resp.status, 403);
        // A symlink in the worktree that leads outside the roots is refused, not followed.
        let wt = tmp.path().join("wt");
        fs::create_dir_all(&wt).unwrap();
        std::os::unix::fs::symlink(outside.path().join("leak.md"), wt.join("link.md")).unwrap();
        let resp = prune(
            &state,
            OWNER,
            &json!({ "worktree_path": wt.display().to_string(),
                     "paths": [wt.join("link.md").display().to_string()] }),
        );
        assert_eq!(resp.status, 403);
        assert!(managed_files(&tmp).is_empty());
    }

    #[test]
    fn artifact_prune_skips_tampered_registry_entries() {
        let tmp = TempDir::new().unwrap();
        let state = test_hub_state(&tmp);
        let wt = tmp.path().join("wt");
        let other = tmp.path().join("other");
        fs::create_dir_all(&wt).unwrap();
        fs::create_dir_all(other.join(".git")).unwrap();
        fs::write(wt.join("ok.md"), "# ok").unwrap();
        fs::write(other.join("elsewhere.md"), "# elsewhere").unwrap();
        fs::write(other.join(".git/hidden.md"), "# hidden").unwrap();
        let outside = TempDir::new().unwrap();
        fs::write(outside.path().join("leak.md"), "# leak").unwrap();
        std::os::unix::fs::symlink(outside.path().join("leak.md"), wt.join("link.md")).unwrap();
        let entry = |p: &std::path::Path| crate::artifacts::ArtifactEntry {
            path: p.display().to_string(),
            canonical_path: p.display().to_string(),
            managed_path: None,
            name: "x.md".into(),
            ext: "md".into(),
            kind: "markdown".into(),
            size_bytes: 1,
            session_id: None,
            status: "live".into(),
            updated_at_ms: 1,
            versions: Vec::new(),
        };
        let canon_wt = fs::canonicalize(&wt).unwrap();
        crate::artifacts::with_registry(&artifacts_root_of(&tmp), |reg| {
            for p in [
                canon_wt.join("ok.md"),
                fs::canonicalize(&other).unwrap().join("elsewhere.md"),
                fs::canonicalize(&other).unwrap().join(".git/hidden.md"),
                canon_wt.join("link.md"),
            ] {
                reg.entries.push(entry(&p));
            }
        });
        let resp = prune(
            &state,
            OWNER,
            &json!({ "worktree_path": wt.display().to_string() }),
        );
        assert_eq!(resp.status, 200, "{}", error_text(&resp));
        let managed = managed_files(&tmp);
        assert_eq!(managed.len(), 1, "{managed:?}");
        assert!(managed[0].ends_with("-ok.md"));
    }

    #[test]
    fn a_later_session_id_cannot_retag_a_listed_artifact_and_attachments_stay_untagged() {
        let tmp = TempDir::new().unwrap();
        let state = test_hub_state(&tmp);
        let brain = tmp.path().join(".gemini/antigravity-cli/brain");
        fs::create_dir_all(brain.join("sess-a")).unwrap();
        fs::create_dir_all(brain.join("sess-b")).unwrap();
        fs::write(brain.join("sess-a/plan.md"), "# plan").unwrap();
        // sess-b can reach the same file (a link inside the allowed brain root).
        std::os::unix::fs::symlink("../sess-a/plan.md", brain.join("sess-b/plan.md")).unwrap();
        fs::create_dir_all(tmp.path().join("attachments")).unwrap();
        fs::write(tmp.path().join("attachments/shared.md"), "# shared").unwrap();

        let list_as = |sid: &str| {
            let resp = call(
                &state,
                "GET",
                &format!("/api/v1/artifacts/list?session_id={sid}"),
                PEER,
                &json!({}),
            );
            assert_eq!(resp.status, 200, "{}", error_text(&resp));
        };
        let session_of = |name: &str| {
            crate::artifacts::Registry::load(&artifacts_root_of(&tmp))
                .entries
                .into_iter()
                .find(|e| e.name == name)
                .unwrap_or_else(|| panic!("no entry for {name}"))
                .session_id
        };
        list_as("sess-a");
        let first = session_of("plan.md");
        assert!(
            first.as_deref().is_some_and(|s| s.contains("sess-a")),
            "{first:?}"
        );
        assert_eq!(
            session_of("shared.md"),
            None,
            "attachments belong to no session"
        );
        list_as("sess-b");
        assert_eq!(session_of("plan.md"), first, "first owner is kept");
        assert_eq!(session_of("shared.md"), None);
    }

    #[test]
    fn prune_with_a_missing_worktree_archives_nothing_from_paths() {
        let tmp = TempDir::new().unwrap();
        let state = test_hub_state(&tmp);
        let elsewhere = tmp.path().join("elsewhere.md");
        fs::write(&elsewhere, "# elsewhere").unwrap();
        let named = elsewhere.display().to_string();
        let gone = tmp.path().join("wt-gone").display().to_string();

        let resp = prune(
            &state,
            OWNER,
            &json!({ "worktree_path": gone, "paths": [named] }),
        );
        assert_eq!(resp.status, 200, "{}", error_text(&resp));
        let out = resp.json_value().unwrap();
        assert_eq!(out["archived_count"], 0, "{out}");
        assert!(managed_files(&tmp).is_empty());
        assert!(
            crate::artifacts::Registry::load(&artifacts_root_of(&tmp))
                .entries
                .is_empty()
        );

        // With no worktree named, the same path is archived.
        assert_eq!(
            prune(&state, OWNER, &json!({ "paths": [named] })).status,
            200
        );
        assert_eq!(managed_files(&tmp).len(), 1);
    }

    #[test]
    fn prune_skips_a_current_copy_and_caps_the_files_per_call() {
        let tmp = TempDir::new().unwrap();
        let state = test_hub_state(&tmp);
        let wt = tmp.path().join("wt");
        fs::create_dir_all(&wt).unwrap();
        fs::write(wt.join("keep.md"), "# keep").unwrap();
        let wt_arg = wt.display().to_string();
        let body =
            json!({ "worktree_path": wt_arg, "paths": [wt.join("keep.md").display().to_string()] });
        assert_eq!(prune(&state, OWNER, &body).status, 200);
        let dir = crate::artifacts::managed_dir(&artifacts_root_of(&tmp));
        let copy = dir.join(&managed_files(&tmp)[0]);
        let first = fs::metadata(&copy).unwrap().modified().unwrap();
        std::thread::sleep(std::time::Duration::from_millis(20));
        assert_eq!(prune(&state, OWNER, &body).status, 200);
        assert_eq!(
            fs::metadata(&copy).unwrap().modified().unwrap(),
            first,
            "not copied again"
        );
        // The registry still records the copy.
        let reg = crate::artifacts::Registry::load(&artifacts_root_of(&tmp));
        assert!(reg.entries[0].managed_path.is_some());

        let many = tmp.path().join("many");
        fs::create_dir_all(&many).unwrap();
        let paths: Vec<String> = (0..205)
            .map(|i| {
                let f = many.join(format!("n{i}.md"));
                fs::write(&f, format!("# {i}")).unwrap();
                f.display().to_string()
            })
            .collect();
        let resp = prune(
            &state,
            OWNER,
            &json!({ "worktree_path": many.display().to_string(), "paths": paths }),
        );
        assert_eq!(resp.status, 200, "{}", error_text(&resp));
        // 1 from the first call plus at most 200 more.
        assert_eq!(
            managed_files(&tmp).len(),
            201,
            "{}",
            managed_files(&tmp).len()
        );
    }

    fn teardown_body(body: &mut Value, cwd: &std::path::Path) {
        body["cwd"] = json!(cwd.display().to_string());
    }

    fn seed_artifact(tmp: &TempDir, file: &std::path::Path, session: &str) {
        let canon = fs::canonicalize(file).unwrap();
        crate::artifacts::with_registry(&artifacts_root_of(tmp), |reg| {
            reg.entries.push(crate::artifacts::ArtifactEntry {
                path: canon.display().to_string(),
                canonical_path: canon.display().to_string(),
                managed_path: None,
                name: "report.md".into(),
                ext: "md".into(),
                kind: "markdown".into(),
                size_bytes: 8,
                session_id: Some(session.into()),
                status: "live".into(),
                updated_at_ms: 1,
                versions: Vec::new(),
            });
        });
    }

    #[test]
    fn teardown_archives_the_sessions_artifacts_and_survives_an_archive_failure() {
        let tmp = TempDir::new().unwrap();
        let state = test_hub_state(&tmp);
        let wt = tmp.path().join("wt-felicity");
        fs::create_dir_all(&wt).unwrap();
        fs::write(wt.join("report.md"), "# report").unwrap();
        let mut body = spin_up_body("felicity");
        teardown_body(&mut body, &wt);
        assert_eq!(spin_up(&state, &body).status, 200);
        seed_artifact(&tmp, &wt.join("report.md"), "claude:felicity");

        // Prepare never archives.
        let prepared = decommission_as(&state, OWNER, "claude%3Afelicity", "prepare");
        assert_eq!(prepared.status, 200, "{}", error_text(&prepared));
        assert!(managed_files(&tmp).is_empty());

        let torn = decommission_as(&state, OWNER, "claude%3Afelicity", "teardown");
        assert_eq!(torn.status, 200, "{}", error_text(&torn));
        assert_eq!(torn.json_value().unwrap()["status"], "decommissioned");
        let managed = managed_files(&tmp);
        assert_eq!(managed.len(), 1, "{managed:?}");
        let reg = crate::artifacts::Registry::load(&artifacts_root_of(&tmp));
        assert!(reg.entries[0].managed_path.is_some());

        // The worktree goes; its report is still listed, from the archive.
        fs::remove_dir_all(&wt).unwrap();
        let listed = list_artifacts(&state);
        assert_eq!(listed["artifacts"][0]["status"], "archived");
        assert_eq!(listed["artifacts"][0]["name"], "report.md");

        // An archive that cannot be written never blocks a teardown or changes its status.
        let wt2 = tmp.path().join("wt-ada");
        fs::create_dir_all(&wt2).unwrap();
        fs::write(wt2.join("report.md"), "# report").unwrap();
        let mut body = spin_up_body("ada");
        teardown_body(&mut body, &wt2);
        assert_eq!(spin_up(&state, &body).status, 200);
        seed_artifact(&tmp, &wt2.join("report.md"), "claude:ada");
        let root = artifacts_root_of(&tmp);
        fs::remove_dir_all(&root).unwrap();
        fs::create_dir_all(root.parent().unwrap()).unwrap();
        fs::write(&root, "not a directory").unwrap();
        let torn = decommission_as(&state, OWNER, "claude%3Aada", "teardown");
        assert_eq!(torn.status, 200, "{}", error_text(&torn));
        assert_eq!(torn.json_value().unwrap()["status"], "decommissioned");
    }

    #[test]
    fn failed_teardown_keeps_artifacts_private_until_retry() {
        let tmp = TempDir::new().unwrap();
        let state = test_hub_state(&tmp);
        let wt = tmp.path().join("wt-ada");
        fs::create_dir_all(&wt).unwrap();
        let report = wt.join("report.md");
        fs::write(&report, "original").unwrap();
        let mut body = spin_up_body("ada");
        teardown_body(&mut body, &wt);
        assert_eq!(spin_up(&state, &body).status, 200);
        seed_artifact(&tmp, &report, "claude:ada");
        // A failed route read occurs after authorization and candidate discovery.
        let route = tmp.path().join(".cache/agent-bus/routes.json");
        fs::create_dir_all(route.parent().unwrap()).unwrap();
        fs::write(&route, "{").unwrap();
        let torn = decommission_as(&state, OWNER, "claude%3Aada", "teardown");
        assert!(torn.status >= 400, "unexpected status {}", torn.status);
        assert!(managed_files(&tmp).is_empty());
        assert_eq!(fs::read_to_string(&report).unwrap(), "original");
        fs::remove_file(&route).unwrap();
        let torn = decommission_as(&state, OWNER, "claude%3Aada", "teardown");
        assert_eq!(torn.status, 200, "{}", error_text(&torn));
        assert_eq!(managed_files(&tmp).len(), 1);
    }

    #[test]
    fn a_refused_peer_teardown_archives_nothing() {
        use fl_core::agent::{AgentRole, RegisterAgentArgs};
        use fl_core::store::AgentRegistry;

        let tmp = TempDir::new().unwrap();
        let state = test_hub_state(&tmp);
        let wt = tmp.path().join("wt-ada");
        fs::create_dir_all(&wt).unwrap();
        fs::write(wt.join("report.md"), "# report").unwrap();
        let mut body = spin_up_body("ada");
        teardown_body(&mut body, &wt);
        assert_eq!(spin_up(&state, &body).status, 200);
        assert_eq!(
            decommission_as(&state, OWNER, "claude%3Aada", "teardown").status,
            200
        );
        // The persona registers again outside the lifecycle: the API's Owner gate refuses a Peer,
        // and the stale record still names the worktree.
        state
            .open_store()
            .unwrap()
            .register_agent(RegisterAgentArgs {
                display_name: "Ada".into(),
                email: Some("ada@example.org".into()),
                project: "FerroLoop".into(),
                role: AgentRole::Assistant,
                extra_areas: Vec::new(),
                create_area: true,
                replace: true,
                at: stamp::now(),
                by: "ada".into(),
            })
            .unwrap();
        let root = artifacts_root_of(&tmp);
        let _ = fs::remove_dir_all(&root);
        seed_artifact(&tmp, &wt.join("report.md"), "claude:ada");

        let resp = decommission_as(&state, PEER, "claude%3Aada", "teardown");
        assert_eq!(resp.status, 403, "{}", error_text(&resp));
        assert!(managed_files(&tmp).is_empty());
        let reg = crate::artifacts::Registry::load(&root);
        assert!(reg.entries[0].managed_path.is_none());

        // The Owner is let through, and then it does archive.
        let resp = decommission_as(&state, OWNER, "claude%3Aada", "teardown");
        assert_eq!(resp.status, 200, "{}", error_text(&resp));
        assert_eq!(managed_files(&tmp).len(), 1);
    }

    // --- Record 4: unified settings ----------------------------------------------------------

    /// What `GET /api/v1/settings` returns with nothing saved, for a hub whose store is
    /// `<tmp>/store.redb` (so `[home]` is the temp dir).
    fn default_settings_json(tmp: &TempDir) -> Value {
        json!({
            "theme_preference": "dark",
            "timezone": "UTC",
            "subsystems": {
                "ferrogate_enabled": true,
                "ferrostate_enabled": true,
                "fl_flow_enabled": true,
            },
            "notifications": {
                "notify_on_pr_review": true,
                "notify_on_session_error": true,
                "notify_on_wire_urgent": true,
                "sound_enabled": false,
            },
            "hub_connection": { "auto_reconnect_ws": true, "poll_interval_secs": 10 },
            "attachment_retention_days": 7,
            "artifacts_dir": null,
            "project_artifacts_dirs": {},
            "home_dir": tmp.path().display().to_string(),
            "default_artifacts_dir": tmp.path().join("artifacts").display().to_string(),
            "effective_artifacts_dir": tmp.path().join("artifacts").display().to_string(),
            "auto_approval": {
                "claude": "native",
                "antigravity": "native",
                "codex": "vendor-reviewer",
                "grok": "native",
                "muse": "vendor-reviewer",
            },
            "auto_approval_capabilities": {
                "claude": {
                    "supported": ["native"],
                    "default": "native",
                    "configurable": false,
                },
                "antigravity": {
                    "supported": ["native"],
                    "default": "native",
                    "configurable": false,
                },
                "codex": {
                    "supported": ["vendor-reviewer", "ask-human"],
                    "default": "vendor-reviewer",
                    "configurable": true,
                },
                "grok": {
                    "supported": ["native"],
                    "default": "native",
                    "configurable": false,
                },
                "muse": {
                    "supported": ["vendor-reviewer", "ask-human"],
                    "default": "vendor-reviewer",
                    "configurable": true,
                },
            },
        })
    }

    #[test]
    fn settings_get_returns_defaults_for_any_authenticated_caller() {
        let tmp = TempDir::new().unwrap();
        let state = test_hub_state(&tmp);
        let unauth = handle_http_request(&state, &HttpRequest::new("GET", "/api/v1/settings"));
        assert_eq!(unauth.status, 401);
        for token in [OWNER, PEER] {
            let resp = call(&state, "GET", "/api/v1/settings", token, &json!({}));
            assert_eq!(resp.status, 200, "{}", error_text(&resp));
            assert_eq!(resp.json_value().unwrap(), default_settings_json(&tmp));
        }
        // Reading never writes the file.
        assert!(
            !tmp.path()
                .join(".config/fl/ferrodeck-settings.json")
                .exists()
        );
    }

    #[test]
    fn settings_put_is_owner_only_merges_partials_and_persists() {
        let tmp = TempDir::new().unwrap();
        let state = test_hub_state(&tmp);
        let url = "/api/v1/settings";
        let peer = call(
            &state,
            "PUT",
            url,
            PEER,
            &json!({ "theme_preference": "light" }),
        );
        assert_eq!(peer.status, 403, "{}", error_text(&peer));
        assert_eq!(
            call(&state, "GET", url, PEER, &json!({}))
                .json_value()
                .unwrap(),
            default_settings_json(&tmp)
        );

        let resp = call(
            &state,
            "PUT",
            url,
            OWNER,
            &json!({
                "theme_preference": "system",
                "notifications": { "sound_enabled": true },
                "hub_connection": { "poll_interval_secs": 30 },
            }),
        );
        assert_eq!(resp.status, 200, "{}", error_text(&resp));
        let mut expected = default_settings_json(&tmp);
        expected["theme_preference"] = json!("system");
        expected["notifications"]["sound_enabled"] = json!(true);
        expected["hub_connection"]["poll_interval_secs"] = json!(30);
        assert_eq!(resp.json_value().unwrap(), expected);

        // A second partial keeps the first one's changes.
        let resp = call(
            &state,
            "PUT",
            url,
            OWNER,
            &json!({ "subsystems": { "fl_flow_enabled": false } }),
        );
        assert_eq!(resp.status, 200);
        expected["subsystems"]["fl_flow_enabled"] = json!(false);
        assert_eq!(resp.json_value().unwrap(), expected);

        // Persisted: a fresh hub over the same home reads them back.
        let reloaded = test_hub_state(&tmp);
        let resp = call(&reloaded, "GET", url, PEER, &json!({}));
        assert_eq!(resp.json_value().unwrap(), expected);
        let on_disk: Value = serde_json::from_slice(
            &fs::read(tmp.path().join(".config/fl/ferrodeck-settings.json")).unwrap(),
        )
        .unwrap();
        // The file holds the stored settings only; the directories and effective auto_approval
        // views are computed on the way out when no non-default auto_approval override is stored.
        let mut stored = expected.clone();
        for computed in [
            "home_dir",
            "default_artifacts_dir",
            "effective_artifacts_dir",
            "auto_approval",
            "auto_approval_capabilities",
        ] {
            stored.as_object_mut().unwrap().remove(computed);
        }
        assert_eq!(on_disk, stored);
    }

    #[test]
    fn settings_put_rejects_bad_values_without_changing_anything() {
        let tmp = TempDir::new().unwrap();
        let state = test_hub_state(&tmp);
        let url = "/api/v1/settings";
        for bad in [
            json!({ "hub_connection": { "poll_interval_secs": 1 } }),
            json!({ "hub_connection": { "poll_interval_secs": 301 } }),
            json!({ "hub_connection": { "poll_interval_secs": -5 } }),
            json!({ "hub_connection": { "poll_interval_secs": "10" } }),
            json!({ "theme_preference": "purple" }),
            json!({ "theme_preference": 3 }),
            json!({ "colour": "red" }),
            json!({ "subsystems": { "ferrobogus_enabled": true } }),
            json!({ "notifications": { "sound_enabled": "loud" } }),
            // Valid fields beside an invalid one are not applied.
            json!({ "theme_preference": "light", "hub_connection": { "poll_interval_secs": 1 } }),
        ] {
            let resp = call(&state, "PUT", url, OWNER, &bad);
            assert_eq!(resp.status, 400, "{bad}: {}", error_text(&resp));
        }
        let ok = call(
            &state,
            "PUT",
            url,
            OWNER,
            &json!({ "hub_connection": { "poll_interval_secs": 2 } }),
        );
        assert_eq!(ok.status, 200);
        let ok = call(
            &state,
            "PUT",
            url,
            OWNER,
            &json!({ "hub_connection": { "poll_interval_secs": 300 } }),
        );
        assert_eq!(ok.status, 200);
        let bad_json = handle_http_request(
            &state,
            &HttpRequest::new("PUT", url)
                .with_header("Authorization", format!("Bearer {OWNER}"))
                .with_body(b"{ nope".to_vec()),
        );
        assert_eq!(bad_json.status, 400);
        // Nothing but the two valid interval changes ever reached the file.
        let mut expected = default_settings_json(&tmp);
        expected["hub_connection"]["poll_interval_secs"] = json!(300);
        assert_eq!(
            call(&state, "GET", url, OWNER, &json!({}))
                .json_value()
                .unwrap(),
            expected
        );
    }

    #[test]
    fn settings_load_survives_a_damaged_file() {
        let tmp = TempDir::new().unwrap();
        let state = test_hub_state(&tmp);
        let path = tmp.path().join(".config/fl/ferrodeck-settings.json");
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(
            &path,
            r#"{"theme_preference":"light","hub_connection":{"poll_interval_secs":"x"}}"#,
        )
        .unwrap();
        let resp = call(&state, "GET", "/api/v1/settings", OWNER, &json!({}));
        assert_eq!(resp.status, 200);
        let mut expected = default_settings_json(&tmp);
        expected["theme_preference"] = json!("light");
        assert_eq!(resp.json_value().unwrap(), expected);
        fs::write(&path, "\u{0}garbage").unwrap();
        let resp = call(&state, "GET", "/api/v1/settings", OWNER, &json!({}));
        assert_eq!(resp.json_value().unwrap(), default_settings_json(&tmp));
    }

    #[test]
    fn settings_put_refuses_a_damaged_file_unless_retention_is_set_explicitly() {
        let url = "/api/v1/settings";
        for stored in [
            &b"\x00garbage"[..],
            b"[7]",
            br#"{"attachment_retention_days":1000}"#,
            br#"{"attachment_retention_days":"0"}"#,
        ] {
            let tmp = TempDir::new().unwrap();
            let state = test_hub_state(&tmp);
            let path = settings::settings_path(tmp.path());
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(&path, stored).unwrap();

            let resp = call(
                &state,
                "PUT",
                url,
                OWNER,
                &json!({ "timezone": "Europe/Paris" }),
            );
            assert_eq!(resp.status, 409, "{stored:?}");
            let msg = error_text(&resp);
            assert!(
                msg.contains("the stored settings file is damaged")
                    && msg.contains("include attachment_retention_days explicitly to repair it"),
                "{msg}"
            );
            assert_eq!(fs::read(&path).unwrap(), stored, "file must be unchanged");

            let resp = call(
                &state,
                "PUT",
                url,
                OWNER,
                &json!({ "attachment_retention_days": 0 }),
            );
            assert_eq!(resp.status, 200, "{}", error_text(&resp));
            let on_disk: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
            assert_eq!(on_disk["attachment_retention_days"], 0);
            let resp = call(
                &state,
                "PUT",
                url,
                OWNER,
                &json!({ "timezone": "Europe/Paris" }),
            );
            assert_eq!(resp.status, 200);
            assert_eq!(resp.json_value().unwrap()["attachment_retention_days"], 0);
        }

        // No file at all: unchanged behaviour, retention 7.
        let tmp = TempDir::new().unwrap();
        let state = test_hub_state(&tmp);
        let resp = call(
            &state,
            "PUT",
            url,
            OWNER,
            &json!({ "timezone": "Europe/Paris" }),
        );
        assert_eq!(resp.status, 200);
        assert_eq!(resp.json_value().unwrap()["attachment_retention_days"], 7);
    }

    #[test]
    fn settings_put_broadcasts_settings_updated_and_a_refused_one_does_not() {
        let tmp = TempDir::new().unwrap();
        let state = test_hub_state(&tmp);
        let mut rx = state.subscribe();
        assert_eq!(
            call(
                &state,
                "PUT",
                "/api/v1/settings",
                PEER,
                &json!({ "theme_preference": "light" })
            )
            .status,
            403
        );
        assert_eq!(
            call(
                &state,
                "PUT",
                "/api/v1/settings",
                OWNER,
                &json!({ "theme_preference": "bad" })
            )
            .status,
            400
        );
        assert!(rx.try_recv().is_err(), "a refused PUT must not broadcast");

        let resp = call(
            &state,
            "PUT",
            "/api/v1/settings",
            OWNER,
            &json!({ "theme_preference": "light" }),
        );
        assert_eq!(resp.status, 200);
        let frame = rx.try_recv().expect("settings.updated frame");
        assert_eq!(frame.channel, "settings");
        assert_eq!(frame.event, "settings.updated");
        assert_eq!(frame.data, resp.json_value().unwrap());
        assert_eq!(frame.data["theme_preference"], "light");
    }

    // --- Attachment retention ----------------------------------------------------------------

    const ATTACH_PRUNE_URL: &str = "/api/v1/attachments/prune";
    const DAY_SECS: u64 = 24 * 60 * 60;

    /// An upload-shaped (`<epoch_ms>-<n>-<name>`) file in the attachments dir, `age_days` old.
    fn seed_aged_attachment(tmp: &TempDir, name: &str, bytes: &[u8], age_days: u64) -> PathBuf {
        seed_aged_file(tmp, &format!("1700000000000-0-{name}"), bytes, age_days)
    }

    /// A file named exactly `name` in the attachments dir, `age_days` old.
    fn seed_aged_file(tmp: &TempDir, name: &str, bytes: &[u8], age_days: u64) -> PathBuf {
        let dir = tmp.path().join("attachments");
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join(name);
        fs::write(&path, bytes).unwrap();
        let when = std::time::SystemTime::now() - Duration::from_secs(age_days * DAY_SECS);
        fs::File::options()
            .write(true)
            .open(&path)
            .unwrap()
            .set_times(fs::FileTimes::new().set_modified(when))
            .unwrap();
        path
    }

    fn prune_attachments(state: &HubState, token: &str, body: &[u8]) -> HttpResponse {
        handle_http_request(
            state,
            &HttpRequest::new("POST", ATTACH_PRUNE_URL)
                .with_header("Authorization", format!("Bearer {token}"))
                .with_body(body.to_vec()),
        )
    }

    fn upload_attachment(state: &HubState, name: &str) -> String {
        use base64::Engine;
        let b64 = base64::engine::general_purpose::STANDARD.encode(b"\x89PNG new upload");
        let resp = handle_http_request(
            state,
            &HttpRequest::new("POST", "/api/v1/sessions/ferris/prompt")
                .with_header("Authorization", format!("Bearer {OWNER}"))
                .with_json_body(&json!({
                    "prompt": "see attached",
                    "attachments": [{ "name": name, "media_type": "image/png", "data_base64": b64 }],
                })),
        );
        assert_eq!(resp.status, 200, "{}", error_text(&resp));
        resp.json_value().unwrap()["attachments"][0]["path"]
            .as_str()
            .unwrap()
            .to_string()
    }

    #[test]
    fn attachments_prune_is_owner_only_and_validates_its_body() {
        let tmp = TempDir::new().unwrap();
        let state = test_hub_state(&tmp);
        let old = seed_aged_attachment(&tmp, "old.png", b"old", 30);

        let peer = prune_attachments(&state, PEER, br#"{"older_than_days":0}"#);
        assert_eq!(peer.status, 403);
        assert_eq!(
            error_text(&peer),
            "only Owner authority may prune attachments"
        );
        let unauth = handle_http_request(&state, &HttpRequest::new("POST", ATTACH_PRUNE_URL));
        assert_eq!(unauth.status, 401);

        for bad in [
            &br#"{"older_than_days":366}"#[..],
            br#"{"older_than_days":-1}"#,
            br#"{"older_than_days":"7"}"#,
            br#"{"older_than":7}"#,
            br#"{"older_than_days":1,"extra":true}"#,
            br#"[1]"#,
            b"{ nope",
        ] {
            let resp = prune_attachments(&state, OWNER, bad);
            assert_eq!(
                resp.status,
                400,
                "{}: {}",
                String::from_utf8_lossy(bad),
                error_text(&resp)
            );
        }
        assert!(old.exists(), "a refused prune deletes nothing");
    }

    #[test]
    fn attachments_prune_uses_explicit_days_the_setting_and_purges_all_on_zero() {
        let tmp = TempDir::new().unwrap();
        let state = test_hub_state(&tmp);
        let ten = seed_aged_attachment(&tmp, "ten.png", b"1234567890", 10);
        let five = seed_aged_attachment(&tmp, "five.png", b"12345", 5);
        let one = seed_aged_attachment(&tmp, "one.png", b"1", 1);
        let mut rx = state.subscribe();

        // Explicit days: nothing is older than 30.
        let resp = prune_attachments(&state, OWNER, br#"{"older_than_days":30}"#);
        assert_eq!(resp.status, 200, "{}", error_text(&resp));
        let body = resp.json_value().unwrap();
        assert_eq!(
            body,
            json!({
                "deleted_count": 0,
                "deleted_bytes": 0,
                "kept_count": 3,
                "older_than_days": 30,
                "retention_disabled": false,
            })
        );
        let frame = rx.try_recv().expect("attachments.pruned frame");
        assert_eq!(frame.channel, "attachments");
        assert_eq!(frame.event, "attachments.pruned");
        assert_eq!(frame.data, body);

        // Omitted: the saved setting (default 7) applies. An empty body is the same as `{}`.
        for empty in [&b""[..], b"{}"] {
            let resp = prune_attachments(&state, OWNER, empty);
            assert_eq!(resp.status, 200, "{}", error_text(&resp));
            assert_eq!(resp.json_value().unwrap()["older_than_days"], 7);
        }
        assert!(!ten.exists());
        assert!(five.exists() && one.exists());

        // Retention 0 and no explicit days: nothing is deleted and the response says so.
        let put = call(
            &state,
            "PUT",
            "/api/v1/settings",
            OWNER,
            &json!({ "attachment_retention_days": 0 }),
        );
        assert_eq!(put.status, 200, "{}", error_text(&put));
        assert_eq!(put.json_value().unwrap()["attachment_retention_days"], 0);
        let resp = prune_attachments(&state, OWNER, b"");
        assert_eq!(
            resp.json_value().unwrap(),
            json!({
                "deleted_count": 0,
                "deleted_bytes": 0,
                "kept_count": 2,
                "older_than_days": null,
                "retention_disabled": true,
            })
        );
        assert!(five.exists() && one.exists());

        let resp = prune_attachments(&state, OWNER, br#"{"older_than_days":3}"#);
        let body = resp.json_value().unwrap();
        assert_eq!(
            (
                body["deleted_count"].clone(),
                body["deleted_bytes"].clone(),
                body["kept_count"].clone()
            ),
            (json!(1), json!(5), json!(1))
        );
        assert!(body.get("report").is_none());
        assert!(!five.exists() && one.exists());

        // 0 purges everything, however young.
        upload_attachment(&state, "fresh.png");
        let resp = prune_attachments(&state, OWNER, br#"{"older_than_days":0}"#);
        let body = resp.json_value().unwrap();
        assert_eq!(body["older_than_days"], 0);
        assert_eq!(body["deleted_count"], 2);
        assert_eq!(body["kept_count"], 0);
        assert_eq!(
            fs::read_dir(tmp.path().join("attachments"))
                .unwrap()
                .count(),
            0
        );
    }

    #[test]
    fn settings_put_refuses_attachment_retention_above_365() {
        let tmp = TempDir::new().unwrap();
        let state = test_hub_state(&tmp);
        let resp = call(
            &state,
            "PUT",
            "/api/v1/settings",
            OWNER,
            &json!({ "attachment_retention_days": 366 }),
        );
        assert_eq!(resp.status, 400);
        assert!(error_text(&resp).contains("attachment_retention_days"));
        let resp = call(
            &state,
            "PUT",
            "/api/v1/settings",
            OWNER,
            &json!({ "attachment_retention_days": 365 }),
        );
        assert_eq!(resp.status, 200);
        let got = call(&state, "GET", "/api/v1/settings", PEER, &json!({}));
        assert_eq!(got.json_value().unwrap()["attachment_retention_days"], 365);
    }

    #[test]
    fn an_upload_sweeps_expired_attachments_in_the_background_but_keeps_the_new_one() {
        let tmp = TempDir::new().unwrap();
        let state = test_hub_state(&tmp);
        let old = seed_aged_attachment(&tmp, "old.png", b"old", 10);
        let young = seed_aged_attachment(&tmp, "young.png", b"young", 2);

        let new_path = upload_attachment(&state, "new.png");

        // Bounded wait for the background sweep: it deletes `old` and then clears its flag.
        let deadline = Instant::now() + Duration::from_secs(10);
        while (old.exists()
            || state
                .attachment_sweep_running
                .load(std::sync::atomic::Ordering::Acquire))
            && Instant::now() < deadline
        {
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(!old.exists(), "the upload's sweep removes the expired file");
        assert!(young.exists());
        assert!(
            Path::new(&new_path).exists(),
            "the new upload is never swept"
        );
    }

    #[test]
    fn no_automatic_sweep_runs_when_retention_is_zero_or_a_sweep_is_running() {
        let tmp = TempDir::new().unwrap();
        let state = test_hub_state(&tmp);
        let old = seed_aged_attachment(&tmp, "old.png", b"old", 30);

        // A sweep already running: neither entry point starts another.
        state
            .attachment_sweep_running
            .store(true, std::sync::atomic::Ordering::Release);
        assert!(attachments::spawn_attachment_sweep(&state).is_none());
        assert!(attachments::run_attachment_sweep(&state).is_none());
        state
            .attachment_sweep_running
            .store(false, std::sync::atomic::Ordering::Release);
        assert!(old.exists());

        // Retention 0: no sweep thread, and an upload leaves the old file alone.
        let put = call(
            &state,
            "PUT",
            "/api/v1/settings",
            OWNER,
            &json!({ "attachment_retention_days": 0 }),
        );
        assert_eq!(put.status, 200);
        assert!(attachments::spawn_attachment_sweep(&state).is_none());
        assert!(attachments::run_attachment_sweep(&state).is_none());
        upload_attachment(&state, "new.png");
        assert!(
            !state
                .attachment_sweep_running
                .load(std::sync::atomic::Ordering::Acquire),
            "no sweep was started"
        );
        assert!(old.exists());

        // Back on: a direct sweep (the hourly and start-up path) removes it.
        let put = call(
            &state,
            "PUT",
            "/api/v1/settings",
            OWNER,
            &json!({ "attachment_retention_days": 7 }),
        );
        assert_eq!(put.status, 200);
        let report = attachments::run_attachment_sweep(&state).expect("sweep ran");
        assert_eq!(report.deleted_count, 1);
        assert_eq!(report.kept_count, 1);
        assert!(!old.exists());
        let handle = attachments::spawn_attachment_sweep(&state).expect("sweep thread");
        assert_eq!(handle.join().unwrap().deleted_count, 0);
    }

    fn write_settings_file(tmp: &TempDir, bytes: &[u8]) {
        let path = settings::settings_path(tmp.path());
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, bytes).unwrap();
    }

    #[test]
    fn a_missing_settings_file_or_field_sweeps_with_the_seven_day_default() {
        // No settings file at all.
        let tmp = TempDir::new().unwrap();
        let state = test_hub_state(&tmp);
        let old = seed_aged_attachment(&tmp, "old.png", b"old", 10);
        let young = seed_aged_attachment(&tmp, "young.png", b"young", 5);
        let report = attachments::run_attachment_sweep(&state).expect("sweep ran");
        assert_eq!((report.deleted_count, report.kept_count), (1, 1));
        assert!(!old.exists() && young.exists());

        // A settings file written before the field existed.
        let tmp = TempDir::new().unwrap();
        let state = test_hub_state(&tmp);
        write_settings_file(&tmp, br#"{"theme_preference":"light"}"#);
        let old = seed_aged_attachment(&tmp, "old.png", b"old", 10);
        let young = seed_aged_attachment(&tmp, "young.png", b"young", 5);
        let report = attachments::run_attachment_sweep(&state).expect("sweep ran");
        assert_eq!((report.deleted_count, report.kept_count), (1, 1));
        assert!(!old.exists() && young.exists());
        let resp = prune_attachments(&state, OWNER, b"");
        assert_eq!(resp.status, 200, "{}", error_text(&resp));
        assert_eq!(resp.json_value().unwrap()["older_than_days"], 7);
    }

    #[test]
    fn an_unreadable_retention_setting_never_deletes_by_default() {
        for (label, stored) in [
            ("unparseable file", &b"{ not json"[..]),
            ("not an object", b"[7]"),
            ("out of range", br#"{"attachment_retention_days":1000}"#),
            ("wrong type", br#"{"attachment_retention_days":"0"}"#),
        ] {
            let tmp = TempDir::new().unwrap();
            let state = test_hub_state(&tmp);
            write_settings_file(&tmp, stored);
            let old = seed_aged_attachment(&tmp, "old.png", b"old", 30);

            // No automatic sweep: not on the timer path, not after an upload.
            assert!(
                attachments::run_attachment_sweep(&state).is_none(),
                "{label}"
            );
            assert!(
                attachments::spawn_attachment_sweep(&state).is_none(),
                "{label}"
            );
            upload_attachment(&state, "new.png");
            assert!(
                !state
                    .attachment_sweep_running
                    .load(std::sync::atomic::Ordering::Acquire),
                "{label}: no sweep was started"
            );
            assert!(old.exists(), "{label}");

            // A manual prune that relies on the setting is refused and deletes nothing.
            for body in [&b""[..], b"{}"] {
                let resp = prune_attachments(&state, OWNER, body);
                assert_eq!(resp.status, 409, "{label}: {}", error_text(&resp));
                assert!(
                    error_text(&resp).starts_with("retention setting could not be read: "),
                    "{label}: {}",
                    error_text(&resp)
                );
            }
            assert!(old.exists(), "{label}");

            // An explicit age still works.
            let resp = prune_attachments(&state, OWNER, br#"{"older_than_days":7}"#);
            assert_eq!(resp.status, 200, "{label}: {}", error_text(&resp));
            assert_eq!(resp.json_value().unwrap()["deleted_count"], 1);
            assert!(!old.exists(), "{label}");
        }
    }

    #[test]
    fn a_stored_zero_never_sweeps() {
        let tmp = TempDir::new().unwrap();
        let state = test_hub_state(&tmp);
        write_settings_file(&tmp, br#"{"attachment_retention_days":0}"#);
        let old = seed_aged_attachment(&tmp, "old.png", b"old", 300);
        assert!(attachments::run_attachment_sweep(&state).is_none());
        assert!(attachments::spawn_attachment_sweep(&state).is_none());
        upload_attachment(&state, "new.png");
        let resp = prune_attachments(&state, OWNER, b"");
        assert_eq!(resp.status, 200, "{}", error_text(&resp));
        assert_eq!(resp.json_value().unwrap()["retention_disabled"], true);
        assert!(old.exists());
    }

    #[test]
    fn non_upload_files_in_the_attachments_dir_survive_sweeps_and_purges() {
        let tmp = TempDir::new().unwrap();
        let state = test_hub_state(&tmp);
        let notes = seed_aged_file(&tmp, "notes.md", b"notes", 400);
        let readme = seed_aged_file(&tmp, "README", b"readme", 400);
        let upload = seed_aged_attachment(&tmp, "old.png", b"old", 400);

        let report = attachments::run_attachment_sweep(&state).expect("sweep ran");
        assert_eq!((report.deleted_count, report.kept_count), (1, 2));
        assert!(!upload.exists());

        let resp = prune_attachments(&state, OWNER, br#"{"older_than_days":0}"#);
        assert_eq!(resp.status, 200, "{}", error_text(&resp));
        let body = resp.json_value().unwrap();
        assert_eq!(
            (
                body["deleted_count"].clone(),
                body["deleted_bytes"].clone(),
                body["kept_count"].clone()
            ),
            (json!(0), json!(0), json!(2))
        );
        assert_eq!(fs::read(&notes).unwrap(), b"notes");
        assert_eq!(fs::read(&readme).unwrap(), b"readme");
    }

    #[test]
    fn a_manual_prune_returns_409_while_another_sweep_holds_the_guard() {
        let tmp = TempDir::new().unwrap();
        let state = test_hub_state(&tmp);
        let old = seed_aged_attachment(&tmp, "old.png", b"old", 30);
        let owner = auth::HubAuthority::Owner {
            login: "lmcfarlin".into(),
        };
        let req = HttpRequest::new("POST", ATTACH_PRUNE_URL)
            .with_body(br#"{"older_than_days":0}"#.to_vec());

        let guard = attachments::SweepGuard::try_acquire(&state.attachment_sweep_running)
            .expect("free flag");
        let resp = attachments::prune_attachments_waiting(&state, &owner, &req, Duration::ZERO);
        assert_eq!(resp.status, 409, "{}", error_text(&resp));
        assert_eq!(
            error_text(&resp),
            "an attachment sweep is already running; try again"
        );
        assert!(old.exists(), "a refused prune deletes nothing");

        drop(guard);
        let resp = attachments::prune_attachments_waiting(&state, &owner, &req, Duration::ZERO);
        assert_eq!(resp.status, 200, "{}", error_text(&resp));
        assert!(!old.exists());
    }

    #[test]
    fn a_relative_store_path_gives_an_absolute_attachments_dir() {
        let tmp = TempDir::new().unwrap();
        let mut state = test_hub_state(&tmp);
        state.config.store_path = PathBuf::from("fl.redb");
        let dir = attachments::attachments_dir(&state);
        assert!(dir.is_absolute(), "{}", dir.display());
        assert_eq!(dir, std::env::current_dir().unwrap().join("attachments"));

        state.config.store_path = PathBuf::from("sub/dir/fl.redb");
        assert_eq!(
            attachments::attachments_dir(&state),
            std::env::current_dir().unwrap().join("sub/dir/attachments")
        );

        // An absolute store path is unchanged.
        state.config.store_path = tmp.path().join("store.redb");
        assert_eq!(
            attachments::attachments_dir(&state),
            tmp.path().join("attachments")
        );
    }

    // --- Records 52 and 53: cloud adapter settings -------------------------------------------

    const CLOUD_URL: &str = "/api/v1/cloud/adapters";

    fn cloud_file(tmp: &TempDir) -> std::path::PathBuf {
        tmp.path().join(".config/fl/cloud-adapters.json")
    }

    fn default_cloud_json() -> Value {
        json!({
            "store_sync": {
                "provider": "none",
                "sync_mode": "local_cache",
                "endpoint_url": "",
                "enabled": false,
            },
            "gate_cloud": {
                "registry_provider": "none",
                "relay_endpoint_url": "",
                "secret_manager_enabled": false,
                "model_armor_enabled": false,
                "endpoint_url": "",
                "enabled": false,
            },
        })
    }

    #[test]
    fn cloud_adapters_get_returns_defaults_for_any_authenticated_caller() {
        let tmp = TempDir::new().unwrap();
        let state = test_hub_state(&tmp);
        let unauth = handle_http_request(&state, &HttpRequest::new("GET", CLOUD_URL));
        assert_eq!(unauth.status, 401);
        for token in [OWNER, PEER] {
            let resp = call(&state, "GET", CLOUD_URL, token, &json!({}));
            assert_eq!(resp.status, 200, "{}", error_text(&resp));
            assert_eq!(resp.json_value().unwrap(), default_cloud_json());
        }
        assert!(!cloud_file(&tmp).exists(), "reading never writes the file");
    }

    #[test]
    fn cloud_adapters_put_is_owner_only_and_a_peer_touches_no_file() {
        let tmp = TempDir::new().unwrap();
        let state = test_hub_state(&tmp);
        let peer = call(
            &state,
            "PUT",
            CLOUD_URL,
            PEER,
            &json!({ "store_sync": { "enabled": true } }),
        );
        assert_eq!(peer.status, 403, "{}", error_text(&peer));
        // The gate runs before anything else: a Peer's malformed body is a 403, not a 400, and
        // neither the file nor its directory appears.
        let peer_bad = handle_http_request(
            &state,
            &HttpRequest::new("PUT", CLOUD_URL)
                .with_header("Authorization", format!("Bearer {PEER}"))
                .with_body(b"{ nope".to_vec()),
        );
        assert_eq!(peer_bad.status, 403);
        assert!(!cloud_file(&tmp).exists());
        assert!(!tmp.path().join(".config/fl").exists());
        // And it never reaches a damaged file either.
        fs::create_dir_all(cloud_file(&tmp).parent().unwrap()).unwrap();
        fs::write(cloud_file(&tmp), "{ damaged").unwrap();
        let again = call(&state, "PUT", CLOUD_URL, PEER, &json!({}));
        assert_eq!(again.status, 403);
        assert_eq!(fs::read(cloud_file(&tmp)).unwrap(), b"{ damaged");
    }

    #[test]
    fn cloud_adapters_put_merges_partials_persists_and_honours_the_alias() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = TempDir::new().unwrap();
        let state = test_hub_state(&tmp);
        let resp = call(
            &state,
            "PUT",
            CLOUD_URL,
            OWNER,
            &json!({ "store_sync": { "provider": "gcp", "endpoint_url": "https://sync.example.com/v1" } }),
        );
        assert_eq!(resp.status, 200, "{}", error_text(&resp));
        let mut expected = default_cloud_json();
        expected["store_sync"]["provider"] = json!("gcp");
        expected["store_sync"]["endpoint_url"] = json!("https://sync.example.com/v1");
        assert_eq!(resp.json_value().unwrap(), expected);

        // The `gate_registry` alias is read; the answer and the file say `gate_cloud`.
        let resp = call(
            &state,
            "PUT",
            CLOUD_URL,
            OWNER,
            &json!({
                "gate_registry": { "registry_provider": "aws", "relay_endpoint_url": "http://127.0.0.1:8099/r" },
                "store_sync": { "sync_mode": "cloud_pre_cache", "enabled": true },
            }),
        );
        assert_eq!(resp.status, 200, "{}", error_text(&resp));
        expected["gate_cloud"]["registry_provider"] = json!("aws");
        expected["gate_cloud"]["relay_endpoint_url"] = json!("http://127.0.0.1:8099/r");
        expected["store_sync"]["sync_mode"] = json!("cloud_pre_cache");
        expected["store_sync"]["enabled"] = json!(true);
        assert_eq!(resp.json_value().unwrap(), expected);
        let resp = call(
            &state,
            "PUT",
            CLOUD_URL,
            OWNER,
            &json!({ "gate_cloud": { "model_armor_enabled": true, "endpoint_url": "https://registry.example.com", "enabled": true } }),
        );
        assert_eq!(resp.status, 200, "{}", error_text(&resp));
        expected["gate_cloud"]["model_armor_enabled"] = json!(true);
        expected["gate_cloud"]["endpoint_url"] = json!("https://registry.example.com");
        expected["gate_cloud"]["enabled"] = json!(true);
        assert_eq!(resp.json_value().unwrap(), expected);
        // An empty body changes nothing.
        let resp = call(&state, "PUT", CLOUD_URL, OWNER, &json!({}));
        assert_eq!(resp.json_value().unwrap(), expected);

        // Persisted across a fresh hub, readable by a Peer, 0600 on disk, `gate_cloud` only.
        let reloaded = test_hub_state(&tmp);
        let resp = call(&reloaded, "GET", CLOUD_URL, PEER, &json!({}));
        assert_eq!(resp.json_value().unwrap(), expected);
        let on_disk: Value = serde_json::from_slice(&fs::read(cloud_file(&tmp)).unwrap()).unwrap();
        assert_eq!(on_disk, expected);
        let mode = fs::metadata(cloud_file(&tmp)).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }

    #[test]
    fn cloud_adapters_put_rejects_bad_bodies_without_changing_anything() {
        let tmp = TempDir::new().unwrap();
        let state = test_hub_state(&tmp);
        let seed = call(
            &state,
            "PUT",
            CLOUD_URL,
            OWNER,
            &json!({ "store_sync": { "provider": "azure" } }),
        );
        assert_eq!(seed.status, 200);
        let before = fs::read(cloud_file(&tmp)).unwrap();
        for bad in [
            json!({ "colour": "red" }),
            json!({ "store_sync": { "bogus": true } }),
            json!({ "gate_cloud": { "bogus": true } }),
            json!({ "gate_cloud": {}, "gate_registry": {} }),
            json!({ "store_sync": { "provider": "ibm" } }),
            json!({ "store_sync": { "provider": 3 } }),
            json!({ "store_sync": { "sync_mode": "write_sometimes" } }),
            json!({ "gate_cloud": { "registry_provider": "GCP" } }),
            json!({ "store_sync": { "enabled": "yes" } }),
            json!({ "store_sync": { "endpoint_url": "http://example.com" } }),
            json!({ "store_sync": { "endpoint_url": "https://169.254.169.254/latest" } }),
            json!({ "store_sync": { "endpoint_url": "https://user:pw@example.com" } }),
            json!({ "gate_cloud": { "relay_endpoint_url": "https://10.0.0.5" } }),
            json!({ "gate_cloud": { "endpoint_url": "https://0x7f000001" } }),
            json!({ "gate_cloud": { "endpoint_url": "https://example.com/#x" } }),
            // A valid field beside an invalid one is not applied.
            json!({ "store_sync": { "enabled": true }, "gate_cloud": { "endpoint_url": "ftp://x" } }),
        ] {
            let resp = call(&state, "PUT", CLOUD_URL, OWNER, &bad);
            assert_eq!(resp.status, 400, "{bad}: {}", error_text(&resp));
            assert!(!error_text(&resp).is_empty(), "{bad}");
            assert_eq!(fs::read(cloud_file(&tmp)).unwrap(), before, "{bad}");
        }
        let bad_json = handle_http_request(
            &state,
            &HttpRequest::new("PUT", CLOUD_URL)
                .with_header("Authorization", format!("Bearer {OWNER}"))
                .with_body(b"{ nope".to_vec()),
        );
        assert_eq!(bad_json.status, 400);
        let not_object = handle_http_request(
            &state,
            &HttpRequest::new("PUT", CLOUD_URL)
                .with_header("Authorization", format!("Bearer {OWNER}"))
                .with_body(b"[1]".to_vec()),
        );
        assert_eq!(not_object.status, 400);
        assert_eq!(fs::read(cloud_file(&tmp)).unwrap(), before);
        // Clearing a URL, and a loopback http URL, are fine.
        for ok in [
            json!({ "store_sync": { "endpoint_url": "" } }),
            json!({ "store_sync": { "endpoint_url": "http://localhost:8080" } }),
            json!({ "store_sync": { "endpoint_url": "http://[::1]:8080/x" } }),
        ] {
            assert_eq!(
                call(&state, "PUT", CLOUD_URL, OWNER, &ok).status,
                200,
                "{ok}"
            );
        }
    }

    #[test]
    fn cloud_adapters_a_damaged_file_is_a_500_and_stays_untouched() {
        let tmp = TempDir::new().unwrap();
        let state = test_hub_state(&tmp);
        let path = cloud_file(&tmp);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        for damaged in [
            &b"{ not json"[..],
            br#"{"store_sync":{"enabled":"yes"}}"#,
            br#"{"store_sync":{"endpoint_url":"https://10.0.0.5"}}"#,
        ] {
            fs::write(&path, damaged).unwrap();
            for token in [OWNER, PEER] {
                let resp = call(&state, "GET", CLOUD_URL, token, &json!({}));
                assert_eq!(resp.status, 500);
                let msg = error_text(&resp);
                assert_eq!(msg, cloud_adapters::UNREADABLE_MESSAGE);
                assert!(
                    !msg.contains(tmp.path().to_str().unwrap()),
                    "no path in the message"
                );
            }
            let put = call(
                &state,
                "PUT",
                CLOUD_URL,
                OWNER,
                &json!({ "store_sync": { "enabled": true } }),
            );
            assert_eq!(put.status, 500);
            assert_eq!(error_text(&put), cloud_adapters::UNREADABLE_MESSAGE);
            assert_eq!(
                fs::read(&path).unwrap(),
                damaged,
                "never reset or overwritten"
            );
        }
        // A body that does not parse is a 400 whatever the file holds.
        let put = call(&state, "PUT", CLOUD_URL, OWNER, &json!({ "colour": 1 }));
        assert_eq!(put.status, 400);
    }

    #[test]
    fn cloud_adapters_put_broadcasts_and_a_refused_one_does_not() {
        let tmp = TempDir::new().unwrap();
        let state = test_hub_state(&tmp);
        let mut rx = state.subscribe();
        let refused = [
            (PEER, json!({ "store_sync": { "enabled": true } })),
            (OWNER, json!({ "store_sync": { "provider": "bad" } })),
        ];
        for (token, body) in refused {
            let resp = call(&state, "PUT", CLOUD_URL, token, &body);
            assert!(resp.status == 403 || resp.status == 400);
        }
        assert!(rx.try_recv().is_err(), "a refused PUT must not broadcast");
        let resp = call(
            &state,
            "PUT",
            CLOUD_URL,
            OWNER,
            &json!({ "gate_cloud": { "secret_manager_enabled": true } }),
        );
        assert_eq!(resp.status, 200);
        let frame = rx.try_recv().expect("cloud_adapters.updated frame");
        assert_eq!(frame.channel, "cloud_adapters");
        assert_eq!(frame.event, "cloud_adapters.updated");
        assert_eq!(frame.data, resp.json_value().unwrap());
        assert_eq!(frame.data["gate_cloud"]["secret_manager_enabled"], true);
    }
}
