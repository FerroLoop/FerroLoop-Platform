//! Versioned `/api/v1/*` JSON REST API and static `FerroDeck` asset / SPA serving (spec §2.3, §3).

pub(crate) mod native_menu;
pub(crate) mod prompt_delivery;

use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Mutex;
use std::thread;
use std::time::{Duration, Instant};

use base64::Engine;
use ferrohost_antigravity_route_evidence::{
    VENDOR_ID as ANTIGRAVITY_VENDOR, brain_root as antigravity_brain_root,
};
use ferrohost_claude_route_evidence as claude_route;
use ferrohost_codex_route_evidence as codex_route;

use fl_core::agent::{AgentRecord, AgentRole, AgentStatus, RoleError, RoleRecord};
use fl_core::arch::{
    ArchitectureModel, DEFAULT_ARCH_MANIFEST_PATH, export_likec4_dsl, validate_architecture_model,
};
use fl_core::code_index::{
    CodeSearchKind, load_token_gain, record_token_gain_query, scan_code_index,
};
use fl_core::ferrostate::{
    apply_workspace_import, create_state_checkpoint_from_probe, derive_import_slug, probe_git_repo,
    resolve_checkpoint_slug, resolve_workspace_root, scan_workspace_import,
};
use fl_core::ferrowire::{
    DeliveryReceipt, DeliveryStatus, MessageKind, MessageUrgency, SendWireArgs, ThreadId,
    WireAddress, WireDeliveryClaim, WireFilter, validate_sender_name,
};
use fl_core::governor::Principal;
use fl_core::ids::{GateId, Kind, MessageId, WorkflowId, WorkflowRunId};
use fl_core::iri::Iri;
use fl_core::log::{AttemptStatus, GateRun};
use fl_core::state::{
    HandoffEntry, MemoryBasis, MemoryCategory, MemoryEntry, MemoryLifecycle, MergeMode,
    RuntimeEntry, SensitivityPatch, StateConcern, StateEntry, StatePayload, StateScope,
    StateSearchHit, UpsertStateArgs, hosted_native_control_slug, hosted_native_control_state,
    is_internal_hosted_runtime_key,
};
use fl_core::store::{
    AgentRegistry, Catalog, Handles, Ledger, MessageStore, StateStore, StoreError, WorkflowStore,
};
use fl_core::telemetry::{
    AttemptHeartbeat, DEFAULT_STALE_AFTER_MS, audit_transition_regret, evaluate_liveness,
    liveness_agent_slug,
};
use fl_core::token_count::count_unit;
use fl_core::workflow::{ApprovalTier, StepCompletion};
use fl_exec::stamp;
use fl_exec::workflow::{
    StepExecutionOptions, WorkflowEnv, abort_workflow_run, approve_workflow_step,
    execute_workflow_step, list_workflow_facts, list_workflow_handoffs, record_step_handoff,
    reject_workflow_step, start_workflow_run,
};
use fl_gate::{
    BridgeTarget, GateGovernor, GovernedOutcome, InboundBridgeEvent, ProxyRequest, SetSecretArgs,
    ToolOutcome, Vault, admission_refusal_text, discover_connectors, evaluate_inbound_bridge_event,
    execute_proxied_request_with_provider_and_contract_phased_with_deadline,
    handle_mcp_jsonrpc_request_with_governor_and_secret_provider, handle_registry_v01_get,
    verify_inbound_bridge_webhook,
};
use fl_store::AnyStore;
use fl_store::registry_authority::RegistryAuthorityIdentity;
use fl_wire::CodexThreadUnavailable;
use fl_wire::daemon::WorkspaceReceiptAck;
use fl_wire::dispatcher::{
    ClaudeBoundError, CodexNativeQueueReceipt, CodexSteerError, MAX_DELIVER,
    OperatorPromptError as WireOperatorPromptError, OperatorPromptIntent, OperatorPromptOutcome,
    PushError, SessionResetError, SessionResetMode, deliver_to_live_grok_pane,
    preflight_session_reset, push_operator_prompt_to_route, push_operator_prompt_with_intent,
    push_operator_prompt_with_receipt, push_to_route_for_receipt, reset_session_with_evidence,
};
use fl_wire::identity::{
    RouteEntry, RouteTable, hosted_codex_assistant_binding, hosted_codex_delivery_binding,
    normalize_persona,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::HubStoreGuard;
use crate::QueuedPromptFailureStage;
use crate::artifacts::{self, ArtifactEntry};
use crate::auth::{
    HubAuthority, constant_time_eq, extract_bearer_token, extract_session_cookie,
    format_logout_set_cookie, format_session_set_cookie, sha256_hex,
};
use crate::cloud_adapters;
use crate::discovery::{
    DiscoveredSessionSummary, DiscoveryStoreSnapshot, RouteFiles, TranscriptObservation,
    TranscriptReads, context_usage_for_adapter_from_sessions, discover_sessions_impl,
    list_git_worktrees, lookup_one_route_session, lookup_one_route_session_with_routes,
    lookup_one_saved_persona_route, lookup_sessions, lookup_sessions_with_routes,
    observe_transcript_for_adapter_from_sessions, read_session_quota_usage_with_reads,
    read_session_transcript_observation_for_adapter_from_snapshot,
    read_transcript_from_route_files, read_worktree_diff, scan_cargo_architecture_conformance,
    snapshot_discovery_names, snapshot_discovery_store,
    transcript_observation_for_adapter_from_sessions,
};
use crate::github_pr;
use crate::lifecycle::{
    self, DecommissionMode, LifecycleEnv, LifecycleError, RemodelMode, RemodelRequest,
    SessionTarget, SpinUpRequest,
};
use crate::nodes::{
    DispatchTask, EnrollFail, EnrollWorker, EnsureHubArgs, HeartbeatFail, HeartbeatUpdate,
    NodeRecord, NodeView, RevokeFail, TaskFail, TaskResult, detect_capabilities, dispatch_task,
    enroll_worker, ensure_hub_node, find_hub_node, list_node_tasks, list_visible_nodes,
    local_hostname, mint_enroll_token, node_id_from_hostname, node_state_slug, node_token_matches,
    record_task_result, revoke_node, touch_node,
};
use crate::operators;
use crate::records;
use crate::session_actions::{
    self, METHOD_OPERATOR_PROMPT, METHOD_OVERRIDE_ONLY, METHOD_STORED, ModelOverride, route_vendor,
};
use crate::settings;
pub use crate::{HubState, QueuedOperatorPrompt, SavedPromptAttachment};

/// Parsed HTTP/1.1 request passed to [`handle_http_request`].
#[derive(Debug, Clone)]
pub struct HttpRequest {
    pub method: String,
    pub path: String,
    pub raw_target: String,
    pub query: BTreeMap<String, String>,
    pub headers: BTreeMap<String, String>,
    pub body: Vec<u8>,
}

impl HttpRequest {
    pub fn new(method: impl Into<String>, target: impl Into<String>) -> Self {
        let raw_target = target.into();
        let (raw_path, query) = split_target_and_query(&raw_target);
        Self {
            method: method.into().to_ascii_uppercase(),
            path: raw_path,
            raw_target,
            query,
            headers: BTreeMap::new(),
            body: Vec::new(),
        }
    }

    pub fn with_header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.headers
            .insert(name.into().trim().to_ascii_lowercase(), value.into());
        self
    }

    pub fn with_body(mut self, body: impl Into<Vec<u8>>) -> Self {
        self.body = body.into();
        self
    }

    pub fn with_json_body<T: Serialize>(mut self, value: &T) -> Self {
        self.body = serde_json::to_vec(value).unwrap_or_default();
        self.headers
            .insert("content-type".to_string(), "application/json".to_string());
        self
    }

    pub fn json<T: serde::de::DeserializeOwned>(&self) -> Result<T, String> {
        if self.body.is_empty() {
            return serde_json::from_str("{}").map_err(|e| format!("invalid empty JSON body: {e}"));
        }
        serde_json::from_slice(&self.body).map_err(|e| format!("invalid JSON body: {e}"))
    }
}

/// HTTP/1.1 response returned by [`handle_http_request`].
#[derive(Debug, Clone)]
pub struct HttpResponse {
    pub status: u16,
    pub status_text: &'static str,
    pub content_type: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl HttpResponse {
    pub fn json(status: u16, body: Value) -> Self {
        let bytes = serde_json::to_vec(&body).unwrap_or_else(|_| b"{}".to_vec());
        Self {
            status,
            status_text: status_reason(status),
            content_type: "application/json".to_string(),
            headers: Vec::new(),
            body: bytes,
        }
    }

    pub fn html(status: u16, html: impl Into<String>) -> Self {
        Self {
            status,
            status_text: status_reason(status),
            content_type: "text/html; charset=utf-8".to_string(),
            headers: Vec::new(),
            body: html.into().into_bytes(),
        }
    }

    pub fn bytes(status: u16, content_type: impl Into<String>, body: Vec<u8>) -> Self {
        Self {
            status,
            status_text: status_reason(status),
            content_type: content_type.into(),
            headers: Vec::new(),
            body,
        }
    }

    pub fn with_header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.headers.push((name.into(), value.into()));
        self
    }

    pub fn json_value(&self) -> Result<Value, serde_json::Error> {
        serde_json::from_slice(&self.body)
    }

    pub fn to_http_bytes(&self, is_head: bool) -> Vec<u8> {
        let mut head = format!(
            "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\n",
            self.status,
            self.status_text,
            self.content_type,
            self.body.len()
        );
        for (k, v) in &self.headers {
            head.push_str(&format!("{k}: {v}\r\n"));
        }
        head.push_str("\r\n");
        let mut out = head.into_bytes();
        if !is_head {
            out.extend_from_slice(&self.body);
        }
        out
    }
}

fn status_reason(status: u16) -> &'static str {
    match status {
        200 => "OK",
        201 => "Created",
        204 => "No Content",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        409 => "Conflict",
        413 => "Payload Too Large",
        422 => "Unprocessable Entity",
        429 => "Too Many Requests",
        500 => "Internal Server Error",
        503 => "Service Unavailable",
        _ => "OK",
    }
}

pub fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) =
                (from_hex_digit(bytes[i + 1]), from_hex_digit(bytes[i + 2]))
            {
                out.push((hi << 4) | lo);
                i += 3;
                continue;
            }
        } else if bytes[i] == b'+' {
            out.push(b' ');
            i += 1;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).to_string()
}

fn from_hex_digit(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn split_target_and_query(raw_target: &str) -> (String, BTreeMap<String, String>) {
    let (path_part, query_part) = match raw_target.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (raw_target, None),
    };
    let mut query = BTreeMap::new();
    if let Some(q) = query_part {
        for pair in q.split('&') {
            if pair.is_empty() {
                continue;
            }
            let (k, v) = match pair.split_once('=') {
                Some((k, v)) => (percent_decode(k), percent_decode(v)),
                None => (percent_decode(pair), String::new()),
            };
            query.insert(k, v);
        }
    }
    (path_part.to_string(), query)
}

/// Parse a complete HTTP/1.1 request from `buf`, returning `Ok(None)` if more bytes are needed.
pub fn parse_http_request(buf: &[u8]) -> Result<Option<(HttpRequest, usize)>, String> {
    let Some(header_end) = buf.windows(4).position(|w| w == b"\r\n\r\n") else {
        return Ok(None);
    };
    let body_start = header_end + 4;
    let header_str = std::str::from_utf8(&buf[..header_end])
        .map_err(|e| format!("invalid UTF-8 in HTTP headers: {e}"))?;
    let mut lines = header_str.lines();
    let request_line = lines
        .next()
        .ok_or_else(|| "empty HTTP request".to_string())?;
    let mut parts = request_line.split_whitespace();
    let method = parts
        .next()
        .ok_or_else(|| "missing HTTP method".to_string())?;
    let target = parts
        .next()
        .ok_or_else(|| "missing HTTP request target".to_string())?;

    let mut req = HttpRequest::new(method, target);
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            req.headers
                .insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }

    let content_length = req
        .headers
        .get("content-length")
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(0);
    if buf.len() < body_start + content_length {
        return Ok(None);
    }
    req.body = buf[body_start..body_start + content_length].to_vec();
    Ok(Some((req, body_start + content_length)))
}

/// Handle an incoming HTTP/1.1 request against [`HubState`] (spec §2.3, §3).
pub fn handle_http_request(state: &HubState, req: &HttpRequest) -> HttpResponse {
    // The Owner's advisory POST authenticates without opening the store and leaves
    // mutation-driven caches intact even when the request is refused.
    if let Some(resp) = crate::director_pr_target_api::route(state, req) {
        return resp;
    }
    let resp = route_http_request(state, req);
    if req.method != "GET" && req.method != "HEAD" {
        // A request that may have written the store: the next discovery or watch read takes a
        // fresh snapshot, so the caller sees its own change.
        state.discovery_snapshots.invalidate();
        state.watch_caches.invalidate();
    }
    resp
}

fn route_http_request(state: &HubState, req: &HttpRequest) -> HttpResponse {
    let method = req.method.as_str();
    let path = req.path.as_str();

    // 1. Unauthenticated health check (`GET /api/v1/health`).
    if (method == "GET" || method == "HEAD") && path == "/api/v1/health" {
        return HttpResponse::json(
            200,
            json!({
                "status": "ok",
                "service": "fl-hub",
            }),
        );
    }

    // 2. Unauthenticated pairing exchange (`POST /api/v1/auth/pair`).
    if method == "POST" && path == "/api/v1/auth/pair" {
        return handle_auth_pair(state, req);
    }

    // Operator login (`token`, `password` or `passkey` mode) and the public passkey challenge.
    // Both throttle themselves; neither needs a session.
    if method == "POST" && path == "/api/v1/auth/login" {
        return operators::handle_post_login(state, req);
    }
    if method == "POST" && path == "/api/v1/auth/passkey/challenge" {
        return operators::handle_post_passkey_challenge(state, req);
    }

    // Public worker enrollment. A one-time code is the credential.
    if method == "POST" && path == "/api/v1/nodes/enroll" {
        return handle_post_node_enroll(state, req);
    }

    // Node-scoped federation routes (heartbeat, dispatch, task queue) stay outside the general
    // gate. A node bearer is not an owner token: it opens only its own node's routes, and each
    // handler decides whether the owner alone may call it.
    if let Some(route) = node_scoped_route(method, path) {
        return handle_node_scoped(state, req, route);
    }

    // 2b. Unauthenticated local MCP Registry v0.1 (`GET /api/v1/gate/registry/v0.1/...`).
    if (method == "GET" || method == "HEAD") && path.starts_with("/api/v1/gate/registry/") {
        let subpath = path.trim_start_matches("/api/v1/gate/registry");
        let connectors = discover_connectors(
            Some(&state.config.repo_root),
            state.config.home_override.as_deref(),
        )
        .unwrap_or_default();
        let hub_base = format!("http://{}", state.config.listen);
        let (status, body) = handle_registry_v01_get(subpath, &req.query, &connectors, &hub_base);
        return HttpResponse::json(status, body);
    }

    // 3. Static `FerroDeck` asset & SPA serving outside `/api/*` and `/ws/*`.
    if !path.starts_with("/api/") && path != "/api" && !path.starts_with("/ws/") && path != "/ws" {
        return handle_static_request(state, req);
    }

    // 4. Authenticate `/api/v1/*`. Owner and peer bearer tokens compare in memory.
    // Session tokens open the store only for that lookup, then the guard drops.
    if let Some(resp) = crate::owner_git_registry_api::route(state, req) {
        return resp;
    }
    let authority = match authenticate_api_request(state, req) {
        Ok(authority) => authority,
        Err(resp) => return resp,
    };

    if let Some(resp) = crate::warrants::route(state, &authority, req) {
        return resp;
    }
    if let Some(resp) = crate::usage_api::route(state, &authority, req) {
        return resp;
    }
    if let Some(resp) = crate::watch_api::route(state, &authority, req) {
        return resp;
    }
    if let Some(resp) = crate::balance_api::route(state, &authority, req) {
        return resp;
    }
    if let Some(resp) = crate::director_api::route(state, &authority, req) {
        return resp;
    }
    if let Some(resp) = crate::mcp_api::route(state, &authority, req) {
        return resp;
    }
    if let Some(resp) = crate::vault_consumers_api::route(state, &authority, req) {
        return resp;
    }
    if let Some(resp) = crate::vendors_api::route(state, &authority, req) {
        return resp;
    }
    if let Some(resp) = crate::permissions_api::route(req) {
        return resp;
    }

    match (method, path) {
        ("GET", "/api/v1/auth/session") => HttpResponse::json(
            200,
            json!({
                "authenticated": true,
                "authority": authority,
            }),
        ),
        ("POST", "/api/v1/auth/logout") => handle_auth_logout(state, req),
        ("GET", "/api/v1/auth/operators") => operators::handle_get_operators(state),
        ("POST", "/api/v1/auth/operators") => {
            operators::handle_post_operator(state, &authority, req)
        }
        ("POST", "/api/v1/auth/totp/enroll") => {
            operators::handle_post_totp_enroll(state, &authority, req)
        }
        ("POST", "/api/v1/auth/totp/verify") => {
            operators::handle_post_totp_verify(state, &authority, req)
        }
        ("POST", "/api/v1/auth/passkey/register") => {
            operators::handle_post_passkey_register(state, &authority, req)
        }
        ("GET", "/api/v1/agents") => handle_get_agents(state, req),
        ("GET", "/api/v1/agents/liveness") => handle_get_agents_liveness(state, req),
        ("GET", "/api/v1/sessions") => handle_get_sessions(state),
        ("GET", "/api/v1/worktrees") => match list_git_worktrees(&state.config.repo_root) {
            Ok(worktrees) => HttpResponse::json(200, json!({ "worktrees": worktrees })),
            Err(e) => HttpResponse::json(500, json!({ "error": e })),
        },
        ("GET", "/api/v1/prs") => {
            let Ok(store) = open_store_response(state) else {
                return store_open_failure();
            };
            handle_get_prs(&store)
        }
        ("GET", "/api/v1/wire/status") => handle_get_wire_status(state),
        ("GET", "/api/v1/wire/messages") => {
            let Ok(store) = open_store_response(state) else {
                return store_open_failure();
            };
            handle_get_wire_messages(&store, req)
        }
        ("POST", "/api/v1/wire/send") => handle_post_wire_send(state, &authority, req),
        ("POST", "/api/v1/wire/ack") => handle_post_wire_ack(state, &authority, req),
        ("GET", "/api/v1/workflows") => {
            let Ok(store) = open_store_response(state) else {
                return store_open_failure();
            };
            match store.list_workflow_defs(None) {
                Ok(workflows) => HttpResponse::json(200, json!({ "workflows": workflows })),
                Err(e) => HttpResponse::json(500, json!({ "error": e.to_string() })),
            }
        }
        ("GET", "/api/v1/workflow-runs") => {
            let Ok(store) = open_store_response(state) else {
                return store_open_failure();
            };
            match store.list_workflow_runs(None, None) {
                Ok(runs) => HttpResponse::json(200, json!({ "runs": runs })),
                Err(e) => HttpResponse::json(500, json!({ "error": e.to_string() })),
            }
        }
        ("POST", "/api/v1/workflow-runs") => {
            let Ok(store) = open_store_response(state) else {
                return store_open_failure();
            };
            handle_post_workflow_run_start(state, &store, &authority, req)
        }
        ("GET", "/api/v1/state") => {
            let Ok(store) = open_store_response(state) else {
                return store_open_failure();
            };
            handle_get_state(&store, &authority, req)
        }
        ("GET", "/api/v1/state/search") => {
            let Ok(store) = open_store_response(state) else {
                return store_open_failure();
            };
            handle_get_state_search(&store, &authority, req)
        }
        ("GET", "/api/v1/state/code-search") => handle_get_code_search(state, req),
        ("POST", "/api/v1/state") => {
            let Ok(store) = open_store_response(state) else {
                return store_open_failure();
            };
            handle_post_state(&store, &authority, req)
        }
        ("POST", "/api/v1/sessions/spin-up") => handle_post_session_spin_up(state, &authority, req),
        // Exact match, so `bulk-action` is never read as a session id by the dynamic routes.
        ("POST", "/api/v1/sessions/bulk-action") => {
            handle_post_session_bulk_action(state, &authority, req)
        }
        ("GET", "/api/v1/commands") => handle_get_commands(state),
        ("GET", "/api/v1/hosted-sessions") => handle_get_hosted_sessions(state, &authority),
        ("POST", "/api/v1/state/checkpoint") => {
            handle_post_state_checkpoint(state, &authority, req)
        }
        ("POST", "/api/v1/state/import-workspace") => {
            handle_post_state_import_workspace(state, &authority, req)
        }
        ("GET", "/api/v1/stats") => {
            let Ok(store) = open_store_response(state) else {
                return store_open_failure();
            };
            handle_get_stats(&store, req)
        }
        ("GET", "/api/v1/architecture") => handle_get_architecture(state, req),
        ("GET" | "HEAD", "/api/v1/artifacts/preview") => handle_get_artifact_preview(state, req),
        ("GET", "/api/v1/artifacts/list") => handle_get_artifacts_list(state, req),
        ("GET", "/api/v1/artifacts/versions") => handle_get_artifact_versions(state, req),
        ("GET", "/api/v1/artifacts/version-raw") => handle_get_artifact_version_raw(state, req),
        ("GET", "/api/v1/artifacts/office-preview") => {
            handle_get_artifact_office_preview(state, req)
        }
        ("GET", "/api/v1/artifacts/consolidate") => handle_get_artifacts_consolidate(state),
        ("POST", "/api/v1/artifacts/consolidate") => {
            handle_post_artifacts_consolidate(state, &authority, req)
        }
        ("POST", "/api/v1/artifacts/prune") => handle_post_artifacts_prune(state, &authority, req),
        ("POST", "/api/v1/attachments/prune") => {
            crate::attachments::handle_post_attachments_prune(state, &authority, req)
        }
        ("GET", "/api/v1/records") => records::handle_get_records(state, req),
        ("POST", "/api/v1/records") => records::handle_post_record(state, &authority, req),
        ("GET", "/api/v1/roles") => handle_get_roles(state),
        ("POST", "/api/v1/roles") => handle_post_role(state, &authority, req),
        ("GET", "/api/v1/cloud-sessions") => handle_get_cloud_sessions(state),
        ("GET", "/api/v1/providers/local") => handle_get_local_providers(state),
        ("POST", "/api/v1/providers/local") => handle_post_local_provider(state, &authority, req),
        ("GET", "/api/v1/notifications/subscribe") => handle_get_notifications_subscribe(state),
        ("POST", "/api/v1/notifications/subscribe") => {
            handle_post_notifications_subscribe(state, &authority, req)
        }
        ("POST", "/api/v1/notifications/test") => {
            handle_post_notifications_test(state, &authority, req)
        }
        ("GET", "/api/v1/notifications/events") => handle_get_notifications_events(state),
        ("GET", "/api/v1/settings") => handle_get_settings(state),
        ("GET", "/api/v1/version") => crate::version_api::handle_get(state),
        ("GET", "/api/v1/doctor") => crate::doctor_api::handle_get(state, &authority),
        ("GET", "/api/v1/doctor/prompt-queue") => {
            crate::doctor_api::handle_prompt_queue(state, &authority)
        }
        ("PUT", "/api/v1/settings") => handle_put_settings(state, &authority, req),
        ("POST", "/api/v1/settings/artifacts-dir") => {
            crate::artifact_dirs::handle_post_system_dir(state, &authority, req)
        }
        ("GET", "/api/v1/projects") => crate::projects_api::handle_get_projects(state, req),
        ("POST", "/api/v1/projects") => {
            crate::projects_api::handle_post_projects(state, &authority, req)
        }
        ("GET", "/api/v1/cloud/adapters") => handle_get_cloud_adapters(state),
        ("PUT", "/api/v1/cloud/adapters") => handle_put_cloud_adapters(state, &authority, req),
        ("GET", "/api/v1/gate/secrets") => handle_get_gate_secrets(state),
        ("POST", "/api/v1/gate/secrets") => handle_post_gate_secret(state, &authority, req),
        ("GET", "/api/v1/gate/connectors") => handle_get_gate_connectors(state),
        ("POST", "/api/v1/gate/call") => handle_post_gate_call(state, &authority, req),
        ("POST", "/api/v1/gate/mcp") => handle_post_gate_mcp(state, &authority, None, req),
        ("GET", "/api/v1/runtimes/matrix") => {
            crate::runtime_matrix::handle_get_matrix(state, &authority)
        }
        ("POST", "/api/v1/runtimes/probe") => {
            crate::runtime_matrix::handle_post_probe(state, &authority, req)
        }
        ("POST", "/api/v1/runtimes/update") => {
            crate::runtime_update::handle_post_update(state, &authority, req)
        }
        ("GET", "/api/v1/nodes") => handle_get_nodes(state),
        ("POST", "/api/v1/nodes/enroll-token") => handle_post_enroll_token(state, &authority, req),
        _ => handle_dynamic_api_routes(state, &authority, req),
    }
}

pub(crate) fn store_open_failure() -> HttpResponse {
    HttpResponse::json(
        500,
        json!({ "error": "failed to open store: store unavailable" }),
    )
}

fn open_store_response(state: &HubState) -> Result<HubStoreGuard<'_>, ()> {
    state.open_store().map_err(|_| ())
}

fn hub_url_for_request(state: &HubState, req: &HttpRequest) -> String {
    if let Some(host) = req.headers.get("host").map(|host| host.trim())
        && !host.is_empty()
        && !host.contains(' ')
        && !host.contains('/')
    {
        if host.starts_with("http://") || host.starts_with("https://") {
            return host.to_string();
        }
        return format!("http://{host}");
    }
    let listen = state.config.listen.trim_end_matches('/');
    format!("http://{listen}")
}

pub(crate) fn json_object_body(req: &HttpRequest) -> Result<Value, HttpResponse> {
    if req.body.iter().all(|byte| byte.is_ascii_whitespace()) {
        return Ok(json!({}));
    }
    let value: Value = serde_json::from_slice(&req.body).map_err(|err| {
        HttpResponse::json(400, json!({ "error": format!("invalid JSON body: {err}") }))
    })?;
    if !value.is_object() {
        return Err(HttpResponse::json(
            400,
            json!({ "error": "JSON body must be an object" }),
        ));
    }
    Ok(value)
}

fn json_string(body: &Value, key: &str) -> Result<String, String> {
    match body.get(key) {
        None | Some(Value::Null) => Ok(String::new()),
        Some(Value::String(value)) => Ok(value.clone()),
        Some(_) => Err(format!("`{key}` must be a string")),
    }
}

fn json_string_items(key: &str, items: &[Value]) -> Result<Vec<String>, String> {
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        let Some(value) = item.as_str() else {
            return Err(format!("`{key}` must be an array of strings"));
        };
        out.push(value.to_string());
    }
    Ok(out)
}

fn json_string_array(body: &Value, key: &str) -> Result<Vec<String>, String> {
    match body.get(key) {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::Array(items)) => json_string_items(key, items),
        Some(_) => Err(format!("`{key}` must be an array of strings")),
    }
}

fn json_optional_string_array(body: &Value, key: &str) -> Result<Option<Vec<String>>, String> {
    match body.get(key) {
        None => Ok(None),
        Some(Value::Array(items)) => Ok(Some(json_string_items(key, items)?)),
        Some(_) => Err(format!("`{key}` must be an array of strings")),
    }
}

fn json_listen_addr(body: &Value) -> Result<Option<String>, String> {
    match body.get("listen_addr") {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(value)) => Ok(Some(value.clone())),
        Some(_) => Err("`listen_addr` must be a string or null".to_string()),
    }
}

fn json_optional_string(body: &Value, key: &str) -> Result<Option<String>, String> {
    match body.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(value)) => Ok(Some(value.clone())),
        Some(_) => Err(format!("`{key}` must be a string")),
    }
}

fn json_u64_or(body: &Value, key: &str, default: u64) -> Result<u64, String> {
    match body.get(key) {
        None | Some(Value::Null) => Ok(default),
        Some(value) => value
            .as_u64()
            .ok_or_else(|| format!("`{key}` must be a number")),
    }
}

fn node_view_json(view: &NodeView) -> Value {
    json!({
        "node_id": view.node_id,
        "display_name": view.display_name,
        "role": view.role,
        "hostname": view.hostname,
        "os": view.os,
        "arch": view.arch,
        "listen_addr": view.listen_addr,
        "capabilities": view.capabilities,
        "labels": view.labels,
        "status": view.status,
        "enrolled_at_ms": view.enrolled_at_ms,
        "last_seen_at_ms": view.last_seen_at_ms,
        "environment_kind": view.environment_kind,
        "federated_subsystems": view.federated_subsystems,
        "active_tasks": view.active_tasks,
        "load_avg": view.load_avg,
        "reported_status": view.reported_status,
    })
}

fn decode_node_id(raw_id: &str) -> Result<String, HttpResponse> {
    let decoded = percent_decode(raw_id);
    if raw_id.is_empty()
        || raw_id == "."
        || raw_id == ".."
        || raw_id.contains('/')
        || raw_id.contains('\\')
        || decoded.is_empty()
        || decoded == "."
        || decoded == ".."
        || decoded.contains('/')
        || decoded.contains('\\')
    {
        return Err(HttpResponse::json(
            400,
            json!({ "error": "invalid node id" }),
        ));
    }
    Ok(decoded)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NodeRoute<'a> {
    Heartbeat(&'a str),
    Dispatch(&'a str),
    ListTasks(&'a str),
    TaskResult(&'a str, &'a str),
}

fn node_scoped_route<'a>(method: &str, path: &'a str) -> Option<NodeRoute<'a>> {
    let rest = path.strip_prefix("/api/v1/nodes/")?;
    let segments: Vec<&str> = rest.split('/').collect();
    match (method, segments.as_slice()) {
        ("POST", [id, "heartbeat"]) => Some(NodeRoute::Heartbeat(id)),
        ("POST", [id, "dispatch"]) => Some(NodeRoute::Dispatch(id)),
        ("GET", [id, "tasks"]) => Some(NodeRoute::ListTasks(id)),
        ("POST", [id, "tasks", task_id, "result"]) => Some(NodeRoute::TaskResult(id, task_id)),
        _ => None,
    }
}

fn handle_node_scoped(state: &HubState, req: &HttpRequest, route: NodeRoute<'_>) -> HttpResponse {
    match route {
        NodeRoute::Heartbeat(raw_id) => handle_post_node_heartbeat(state, req, raw_id),
        NodeRoute::Dispatch(raw_id) => handle_post_node_dispatch(state, req, raw_id),
        NodeRoute::ListTasks(raw_id) => handle_get_node_tasks(state, req, raw_id),
        NodeRoute::TaskResult(raw_id, task_id) => {
            handle_post_node_task_result(state, req, raw_id, task_id)
        }
    }
}

/// Same slug as `nodes::node_state_slug`. Heartbeat reads the row after
/// `node_token_matches` returns false for a revoked worker.
fn stored_node_slug(node_id: &str) -> Option<String> {
    node_state_slug(node_id).ok()
}

fn revoked_node_bearer_matches(
    store: &AnyStore,
    node_id: &str,
    bearer: &str,
) -> Result<bool, String> {
    let Some(slug) = stored_node_slug(node_id) else {
        return Ok(false);
    };
    let Some(entry) = store
        .get_state_by_key(&StateScope::Workspace, StateConcern::Runtime, &slug)
        .map_err(|err| err.to_string())?
    else {
        return Ok(false);
    };
    if !entry.sensitive {
        return Ok(false);
    }
    let StatePayload::Runtime(runtime) = entry.payload else {
        return Ok(false);
    };
    let Ok(record) = serde_json::from_value::<NodeRecord>(runtime.value) else {
        return Ok(false);
    };
    if !record.revoked {
        return Ok(false);
    }
    let Some(token_hash) = record.token_hash.as_deref() else {
        return Ok(false);
    };
    Ok(constant_time_eq(&sha256_hex(bearer), token_hash))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NodeAccess {
    /// The owner session only.
    Owner,
    /// The owner, or the node's own bearer token.
    OwnerOrNode,
    /// Heartbeat: any authenticated caller (existing behavior), or the node's own bearer even
    /// when revoked, so a revoked worker is told so (403) instead of seeing a generic 401.
    Heartbeat,
}

/// Who `authorize_node_caller` let in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NodeCaller {
    Owner,
    /// The node's own bearer token (revoked too, for a heartbeat).
    Node,
    /// Any other authenticated caller; only `NodeAccess::Heartbeat` admits one.
    Other,
}

fn authorize_node_caller<'a>(
    state: &'a HubState,
    req: &HttpRequest,
    node_id: &str,
    access: NodeAccess,
) -> Result<(HubStoreGuard<'a>, NodeCaller), HttpResponse> {
    let owner_only = access == NodeAccess::Owner;
    let accept_revoked = access == NodeAccess::Heartbeat;
    let authority = authenticate_api_request(state, req).ok();
    let store = match open_store_response(state) {
        Ok(store) => store,
        Err(()) => return Err(store_open_failure()),
    };
    match authority {
        Some(authority) if authority.is_owner() => return Ok((store, NodeCaller::Owner)),
        Some(_) if access == NodeAccess::Heartbeat => return Ok((store, NodeCaller::Other)),
        Some(_) => {
            return Err(HttpResponse::json(
                403,
                json!({ "error": "owner authority or the node token is required" }),
            ));
        }
        None if owner_only => {
            return Err(HttpResponse::json(401, json!({ "error": "unauthorized" })));
        }
        None => {}
    }
    let bearer = req
        .headers
        .get("authorization")
        .and_then(|header| extract_bearer_token(header))
        .unwrap_or_default();
    match node_token_matches(&store, node_id, &bearer) {
        Ok(true) => Ok((store, NodeCaller::Node)),
        Ok(false) if !accept_revoked => {
            Err(HttpResponse::json(401, json!({ "error": "unauthorized" })))
        }
        Ok(false) => match revoked_node_bearer_matches(&store, node_id, &bearer) {
            Ok(true) => Ok((store, NodeCaller::Node)),
            Ok(false) => Err(HttpResponse::json(401, json!({ "error": "unauthorized" }))),
            Err(err) => Err(HttpResponse::json(500, json!({ "error": err }))),
        },
        Err(err) => Err(HttpResponse::json(500, json!({ "error": err }))),
    }
}

fn ensure_primary_hub(state: &HubState, store: &AnyStore, now_ms: u64) -> Result<(), String> {
    let hostname = local_hostname();
    let (node_id, display_name) = match find_hub_node(store)? {
        Some(hub) => (hub.node_id, hub.display_name),
        None => (node_id_from_hostname(&hostname), hostname.clone()),
    };
    let path_env = std::env::var("PATH").unwrap_or_default();
    let listen_addr = (!state.config.listen.is_empty()).then(|| state.config.listen.clone());
    ensure_hub_node(
        store,
        EnsureHubArgs {
            node_id,
            display_name,
            hostname,
            os: std::env::consts::OS.to_string(),
            arch: std::env::consts::ARCH.to_string(),
            listen_addr,
            capabilities: detect_capabilities(&path_env),
            now_ms,
        },
    )?;
    Ok(())
}

fn handle_post_node_enroll(state: &HubState, req: &HttpRequest) -> HttpResponse {
    let body = match json_object_body(req) {
        Ok(body) => body,
        Err(resp) => return resp,
    };
    let worker = match enroll_request_from_body(&body) {
        Ok(worker) => worker,
        Err(error) => return HttpResponse::json(400, json!({ "error": error })),
    };
    let Ok(store) = open_store_response(state) else {
        return store_open_failure();
    };
    if let Err(err) = ensure_primary_hub(state, &store, stamp::now().unix_millis()) {
        return HttpResponse::json(500, json!({ "error": err }));
    }
    match enroll_worker(&store, worker) {
        Ok(enrolled) => HttpResponse::json(
            200,
            json!({
                "node_id": enrolled.node_id,
                "node_token": enrolled.node_token,
                "hub_url": hub_url_for_request(state, req),
            }),
        ),
        Err(EnrollFail::Invalid) => {
            HttpResponse::json(401, json!({ "error": "invalid enrollment code" }))
        }
        Err(EnrollFail::Expired) => {
            HttpResponse::json(401, json!({ "error": "enrollment code expired" }))
        }
        Err(EnrollFail::Used) => {
            HttpResponse::json(409, json!({ "error": "enrollment code already used" }))
        }
        Err(EnrollFail::Rejected(msg)) => HttpResponse::json(400, json!({ "error": msg })),
        Err(EnrollFail::Store(err)) => HttpResponse::json(500, json!({ "error": err })),
    }
}

fn enroll_request_from_body(body: &Value) -> Result<EnrollWorker, String> {
    Ok(EnrollWorker {
        code: json_string(body, "code")?,
        node_id: json_string(body, "node_id")?,
        display_name: json_string(body, "display_name")?,
        hostname: json_string(body, "hostname")?,
        os: json_string(body, "os")?,
        arch: json_string(body, "arch")?,
        listen_addr: json_listen_addr(body)?,
        capabilities: json_string_array(body, "capabilities")?,
        labels: json_string_array(body, "labels")?,
        environment_kind: json_optional_string(body, "environment_kind")?,
        federated_subsystems: json_string_array(body, "federated_subsystems")?,
        now_ms: stamp::now().unix_millis(),
    })
}

fn handle_post_node_heartbeat(state: &HubState, req: &HttpRequest, raw_id: &str) -> HttpResponse {
    let node_id = match decode_node_id(raw_id) {
        Ok(node_id) => node_id,
        Err(resp) => return resp,
    };
    let (store, caller) = match authorize_node_caller(state, req, &node_id, NodeAccess::Heartbeat) {
        Ok(authorized) => authorized,
        Err(resp) => return resp,
    };
    let body = match json_object_body(req) {
        Ok(body) => body,
        Err(resp) => return resp,
    };
    let mut capabilities = match json_optional_string_array(&body, "capabilities") {
        Ok(capabilities) => capabilities,
        Err(error) => return HttpResponse::json(400, json!({ "error": error })),
    };
    let mut labels = match json_optional_string_array(&body, "labels") {
        Ok(labels) => labels,
        Err(error) => return HttpResponse::json(400, json!({ "error": error })),
    };
    let mut fields = match heartbeat_fields(&body) {
        Ok(fields) => fields,
        Err(error) => return HttpResponse::json(400, json!({ "error": error })),
    };
    // Any authenticated caller keeps a node alive (`last_seen`), but only the owner and the
    // node itself may set what the fleet view shows: status, load, capabilities, labels and the
    // rest of the profile. Otherwise a peer could mark another node draining or rewrite what it
    // advertises or federates.
    if caller == NodeCaller::Other {
        fields = HeartbeatFields::default();
        capabilities = None;
        labels = None;
    }
    match touch_node(
        &store,
        HeartbeatUpdate {
            node_id,
            capabilities,
            labels,
            environment_kind: fields.environment_kind,
            federated_subsystems: fields.federated_subsystems,
            active_tasks: fields.active_tasks,
            load_avg: fields.load_avg,
            reported_status: fields.reported_status,
            now_ms: stamp::now().unix_millis(),
        },
    ) {
        Ok(view) => HttpResponse::json(
            200,
            json!({
                "node_id": view.node_id,
                "status": view.status,
                "reported_status": view.reported_status,
                "last_seen_at_ms": view.last_seen_at_ms,
                "active_tasks": view.active_tasks,
                "load_avg": view.load_avg,
                "capabilities": view.capabilities,
                "environment_kind": view.environment_kind,
            }),
        ),
        Err(HeartbeatFail::Invalid(error)) => HttpResponse::json(400, json!({ "error": error })),
        Err(HeartbeatFail::NotFound) => {
            HttpResponse::json(404, json!({ "error": "node not found" }))
        }
        Err(HeartbeatFail::Revoked) => HttpResponse::json(403, json!({ "error": "node revoked" })),
        Err(HeartbeatFail::Store(err)) => HttpResponse::json(500, json!({ "error": err })),
    }
}

#[derive(Default)]
struct HeartbeatFields {
    environment_kind: Option<String>,
    federated_subsystems: Option<Vec<String>>,
    active_tasks: Option<u32>,
    load_avg: Option<f64>,
    reported_status: Option<String>,
}

fn heartbeat_fields(body: &Value) -> Result<HeartbeatFields, String> {
    let active_tasks = match body.get("active_tasks") {
        None | Some(Value::Null) => None,
        Some(value) => Some(
            value
                .as_u64()
                .and_then(|n| u32::try_from(n).ok())
                .ok_or_else(|| "`active_tasks` must be a non-negative integer".to_string())?,
        ),
    };
    let load_avg = match body.get("load_avg") {
        None | Some(Value::Null) => None,
        Some(value) => Some(
            value
                .as_f64()
                .ok_or_else(|| "`load_avg` must be a number".to_string())?,
        ),
    };
    Ok(HeartbeatFields {
        environment_kind: json_optional_string(body, "environment_kind")?,
        federated_subsystems: json_optional_string_array(body, "federated_subsystems")?,
        active_tasks,
        load_avg,
        reported_status: json_optional_string(body, "status")?,
    })
}

fn node_task_failure(fail: TaskFail) -> HttpResponse {
    match fail {
        TaskFail::NodeNotFound => HttpResponse::json(404, json!({ "error": "node not found" })),
        TaskFail::TaskNotFound => HttpResponse::json(404, json!({ "error": "task not found" })),
        TaskFail::NodeRevoked => HttpResponse::json(403, json!({ "error": "node revoked" })),
        TaskFail::NotWorker => HttpResponse::json(
            400,
            json!({ "error": "tasks can only be dispatched to worker nodes" }),
        ),
        TaskFail::Invalid(error) => HttpResponse::json(400, json!({ "error": error })),
        TaskFail::Conflict(error) => HttpResponse::json(409, json!({ "error": error })),
        TaskFail::Store(error) => HttpResponse::json(500, json!({ "error": error })),
    }
}

fn handle_post_node_dispatch(state: &HubState, req: &HttpRequest, raw_id: &str) -> HttpResponse {
    let node_id = match decode_node_id(raw_id) {
        Ok(node_id) => node_id,
        Err(resp) => return resp,
    };
    let store = match authorize_node_caller(state, req, &node_id, NodeAccess::Owner) {
        Ok((store, _)) => store,
        Err(resp) => return resp,
    };
    let body = match json_object_body(req) {
        Ok(body) => body,
        Err(resp) => return resp,
    };
    let parsed = (|| -> Result<DispatchTask, String> {
        let kind = json_optional_string(&body, "kind")?.unwrap_or_else(|| "shell".to_string());
        Ok(DispatchTask {
            kind,
            command: json_string(&body, "command")?,
            project: json_string(&body, "project")?,
            now_ms: stamp::now().unix_millis(),
        })
    })();
    let args = match parsed {
        Ok(args) => args,
        Err(error) => return HttpResponse::json(400, json!({ "error": error })),
    };
    match dispatch_task(&store, &node_id, args) {
        Ok(task) => HttpResponse::json(201, json!({ "task": task })),
        Err(fail) => node_task_failure(fail),
    }
}

fn handle_get_node_tasks(state: &HubState, req: &HttpRequest, raw_id: &str) -> HttpResponse {
    let node_id = match decode_node_id(raw_id) {
        Ok(node_id) => node_id,
        Err(resp) => return resp,
    };
    let store = match authorize_node_caller(state, req, &node_id, NodeAccess::OwnerOrNode) {
        Ok((store, _)) => store,
        Err(resp) => return resp,
    };
    match list_node_tasks(&store, &node_id) {
        Ok(tasks) => HttpResponse::json(200, json!({ "node_id": node_id, "tasks": tasks })),
        Err(fail) => node_task_failure(fail),
    }
}

fn handle_post_node_task_result(
    state: &HubState,
    req: &HttpRequest,
    raw_id: &str,
    raw_task_id: &str,
) -> HttpResponse {
    let node_id = match decode_node_id(raw_id) {
        Ok(node_id) => node_id,
        Err(resp) => return resp,
    };
    let task_id = percent_decode(raw_task_id);
    let store = match authorize_node_caller(state, req, &node_id, NodeAccess::OwnerOrNode) {
        Ok((store, _)) => store,
        Err(resp) => return resp,
    };
    let body = match json_object_body(req) {
        Ok(body) => body,
        Err(resp) => return resp,
    };
    let parsed = (|| -> Result<TaskResult, String> {
        let exit_code = match body.get("exit_code") {
            None | Some(Value::Null) => None,
            Some(value) => Some(
                value
                    .as_i64()
                    .and_then(|n| i32::try_from(n).ok())
                    .ok_or_else(|| "`exit_code` must be an integer".to_string())?,
            ),
        };
        Ok(TaskResult {
            status: json_string(&body, "status")?,
            output: json_string(&body, "output")?,
            exit_code,
            now_ms: stamp::now().unix_millis(),
        })
    })();
    let result = match parsed {
        Ok(result) => result,
        Err(error) => return HttpResponse::json(400, json!({ "error": error })),
    };
    match record_task_result(&store, &node_id, &task_id, result) {
        Ok(task) => HttpResponse::json(200, json!({ "task": task })),
        Err(fail) => node_task_failure(fail),
    }
}

fn handle_get_nodes(state: &HubState) -> HttpResponse {
    let Ok(store) = open_store_response(state) else {
        return store_open_failure();
    };
    let now_ms = stamp::now().unix_millis();
    if let Err(err) = ensure_primary_hub(state, &store, now_ms) {
        return HttpResponse::json(500, json!({ "error": err }));
    }
    match list_visible_nodes(&store, now_ms) {
        Ok(nodes) => {
            let nodes: Vec<Value> = nodes.iter().map(node_view_json).collect();
            HttpResponse::json(200, json!({ "nodes": nodes }))
        }
        Err(err) => HttpResponse::json(500, json!({ "error": err })),
    }
}

fn handle_post_enroll_token(
    state: &HubState,
    authority: &HubAuthority,
    req: &HttpRequest,
) -> HttpResponse {
    if !authority.is_owner() {
        return HttpResponse::json(403, json!({ "error": "owner authority required" }));
    }
    let body = match json_object_body(req) {
        Ok(body) => body,
        Err(resp) => return resp,
    };
    let label = match json_optional_string(&body, "label") {
        Ok(label) => label,
        Err(error) => return HttpResponse::json(400, json!({ "error": error })),
    };
    let ttl_secs = match json_u64_or(&body, "ttl_secs", 600) {
        Ok(ttl_secs) => ttl_secs,
        Err(error) => return HttpResponse::json(400, json!({ "error": error })),
    };
    let Ok(store) = open_store_response(state) else {
        return store_open_failure();
    };
    match mint_enroll_token(
        &store,
        label,
        ttl_secs,
        &hub_url_for_request(state, req),
        stamp::now().unix_millis(),
    ) {
        Ok(info) => HttpResponse::json(
            200,
            json!({
                "code": info.code,
                "expires_at_ms": info.expires_at_ms,
                "ttl_secs": info.ttl_secs,
                "join_command": info.join_command,
            }),
        ),
        Err(err) => HttpResponse::json(500, json!({ "error": err })),
    }
}

fn handle_delete_node(state: &HubState, authority: &HubAuthority, raw_id: &str) -> HttpResponse {
    if !authority.is_owner() {
        return HttpResponse::json(403, json!({ "error": "owner authority required" }));
    }
    let node_id = match decode_node_id(raw_id) {
        Ok(node_id) => node_id,
        Err(resp) => return resp,
    };
    let Ok(store) = open_store_response(state) else {
        return store_open_failure();
    };
    match revoke_node(&store, &node_id) {
        Ok(record) => HttpResponse::json(
            200,
            json!({
                "revoked": true,
                "node_id": record.node_id,
            }),
        ),
        Err(RevokeFail::NotFound) => HttpResponse::json(404, json!({ "error": "node not found" })),
        Err(RevokeFail::IsHub) => HttpResponse::json(
            400,
            json!({ "error": "cannot revoke the primary hub node" }),
        ),
        Err(RevokeFail::Store(err)) => HttpResponse::json(500, json!({ "error": err })),
    }
}

/// The outcome of [`authenticate_headers`].
pub(crate) enum AuthLookup {
    Authorized(HubAuthority),
    Rejected,
    /// A session lookup was needed and the store would not open.
    StoreUnavailable,
}

/// Authenticate a request's headers. Owner, peer and Tailscale credentials and the sessions in
/// memory are decided without the store. Only a cookie or bearer token that is not in memory
/// opens it, behind the global store lock, and a token the store has already rejected is not
/// looked up again for a while (see `auth::SessionMissCache`). A request with no session
/// credential at all never opens the store.
pub(crate) fn authenticate_headers(
    state: &HubState,
    headers: &BTreeMap<String, String>,
    query: &BTreeMap<String, String>,
) -> AuthLookup {
    if let Some(authority) = state.auth.authenticate_request(None, headers, query) {
        return AuthLookup::Authorized(authority);
    }
    if !state.auth.session_store_lookup_needed(headers, query) {
        return AuthLookup::Rejected;
    }
    let Ok(store) = open_store_response(state) else {
        return AuthLookup::StoreUnavailable;
    };
    match state
        .auth
        .authenticate_request(Some(&*store), headers, query)
    {
        Some(authority) => AuthLookup::Authorized(authority),
        None => AuthLookup::Rejected,
    }
}

fn authenticate_api_request(
    state: &HubState,
    req: &HttpRequest,
) -> Result<HubAuthority, HttpResponse> {
    match authenticate_headers(state, &req.headers, &req.query) {
        AuthLookup::Authorized(authority) => Ok(authority),
        // The same body whether the store was read or the rejection was remembered.
        AuthLookup::Rejected => Err(HttpResponse::json(401, json!({ "error": "unauthorized" }))),
        AuthLookup::StoreUnavailable => Err(HttpResponse::json(
            500,
            json!({ "error": "failed to open store: store unavailable" }),
        )),
    }
}

fn handle_auth_logout(state: &HubState, req: &HttpRequest) -> HttpResponse {
    if let Some(tok) = req
        .headers
        .get("cookie")
        .and_then(|c| extract_session_cookie(c))
        .or_else(|| {
            req.headers
                .get("authorization")
                .and_then(|a| extract_bearer_token(a))
        })
        && let Ok(store) = state.open_store()
    {
        state.auth.revoke_session_token(Some(&*store), &tok);
    }
    HttpResponse::json(200, json!({ "authenticated": false }))
        .with_header("Set-Cookie", format_logout_set_cookie())
}

pub(crate) fn load_discovery_snapshot(state: &HubState) -> DiscoveryStoreSnapshot {
    match state.open_store() {
        Ok(store) => snapshot_discovery_store(&store),
        Err(_) => DiscoveryStoreSnapshot::default(),
    }
}

fn handle_get_sessions(state: &HubState) -> HttpResponse {
    drain_ready_session_queues(state);
    // A store error here must not hide the session list.
    let _ = lifecycle::reconcile_dead_hosted_sessions_in_hub(state, "hub");
    let Ok(snap) = state.cached_discovery_snapshot() else {
        return store_open_failure();
    };
    let sessions =
        state.with_model_overrides(discover_sessions_impl(&snap, state.route_files(), true));
    HttpResponse::json(200, json!({ "sessions": sessions }))
}

fn handle_auth_pair(state: &HubState, req: &HttpRequest) -> HttpResponse {
    #[derive(Deserialize, Default)]
    struct PairReq {
        code: Option<String>,
        token: Option<String>,
    }
    let parsed: PairReq = match req.json() {
        Ok(p) => p,
        Err(e) => return HttpResponse::json(400, json!({ "error": e })),
    };
    let store = state.open_store().ok();
    match state.auth.exchange_pairing_or_token(
        store.as_deref(),
        parsed.code.as_deref(),
        parsed.token.as_deref(),
    ) {
        Ok((session_token, authority, ttl_secs)) => HttpResponse::json(
            200,
            json!({
                "authenticated": true,
                "authority": authority,
                "session_token": session_token,
            }),
        )
        .with_header(
            "Set-Cookie",
            format_session_set_cookie(&session_token, ttl_secs),
        ),
        Err(reason) => HttpResponse::json(
            401,
            json!({
                "error": "unauthorized",
                "detail": reason,
            }),
        ),
    }
}

fn has_path_traversal(raw_path: &str, decoded_path: &str) -> bool {
    for candidate in [raw_path, decoded_path] {
        if candidate.contains('\0') || candidate.contains('\\') || candidate.contains("..") {
            return true;
        }
        for seg in candidate.split('/') {
            if seg == ".." || seg == "." {
                return true;
            }
        }
    }
    false
}

fn mime_type_for_path(path: &Path) -> &'static str {
    match path
        .extension()
        .and_then(|s| s.to_str())
        .map(|s| s.to_ascii_lowercase())
        .as_deref()
    {
        Some("html" | "htm") => "text/html; charset=utf-8",
        Some("js" | "mjs") => "application/javascript; charset=utf-8",
        Some("css") => "text/css; charset=utf-8",
        Some("json" | "map") => "application/json",
        Some("svg") => "image/svg+xml",
        Some("png") => "image/png",
        Some("jpg" | "jpeg") => "image/jpeg",
        Some("webp") => "image/webp",
        Some("gif") => "image/gif",
        Some("pdf") => "application/pdf",
        Some("ico") => "image/x-icon",
        Some("woff2") => "font/woff2",
        Some("woff") => "font/woff",
        Some("ttf") => "font/ttf",
        Some("wasm") => "application/wasm",
        Some("txt" | "c4" | "md" | "log") => "text/plain; charset=utf-8",
        _ => "application/octet-stream",
    }
}

fn handle_static_request(state: &HubState, req: &HttpRequest) -> HttpResponse {
    if req.method != "GET" && req.method != "HEAD" {
        return HttpResponse::json(405, json!({ "error": "method not allowed" }));
    }

    let decoded = percent_decode(&req.path);
    if has_path_traversal(&req.path, &decoded) {
        return HttpResponse::json(400, json!({ "error": "invalid path" }));
    }

    if let Some(ref ui_dir) = state.config.ui_dir
        && ui_dir.is_dir()
    {
        let rel = decoded.trim_start_matches('/');
        let target_rel = if rel.is_empty() { "index.html" } else { rel };
        let candidate = ui_dir.join(target_rel);
        match crate::attachment_policy::read_static_file(ui_dir, &candidate) {
            Ok(Some(bytes)) => {
                return HttpResponse::bytes(200, mime_type_for_path(&candidate), bytes);
            }
            Ok(None) => {}
            Err(refusal) => return refusal,
        }

        match crate::attachment_policy::read_static_file(ui_dir, &ui_dir.join("index.html")) {
            Ok(Some(bytes)) => return HttpResponse::bytes(200, "text/html; charset=utf-8", bytes),
            Ok(None) => {}
            Err(refusal) => return refusal,
        }

        return HttpResponse::json(404, json!({ "error": "not found" }));
    }

    HttpResponse::html(
        200,
        "<!doctype html><html><head><meta charset=\"utf-8\"><title>FerroDeck Hub</title></head>\
         <body><h1>FerroDeck Hub Online</h1><p>Static UI bundle not mounted; API is active at <code>/api/v1/health</code>.</p></body></html>",
    )
}

fn handle_get_agents(state: &HubState, req: &HttpRequest) -> HttpResponse {
    let project_filter = req.query.get("project").map(String::as_str);
    let include_retired = req
        .query
        .get("include_retired")
        .is_some_and(|v| v == "true" || v == "1");
    let Ok(store) = open_store_response(state) else {
        return store_open_failure();
    };
    let agents = match store.list_agents(project_filter, include_retired) {
        Ok(a) => a,
        Err(e) => return HttpResponse::json(500, json!({ "error": e.to_string() })),
    };
    let areas = match store.list_areas() {
        Ok(a) => a,
        Err(e) => return HttpResponse::json(500, json!({ "error": e.to_string() })),
    };
    drop(store);
    let Ok(snap) = state.cached_discovery_snapshot() else {
        return store_open_failure();
    };
    let routes =
        state.with_model_overrides(discover_sessions_impl(&snap, state.route_files(), true));
    HttpResponse::json(
        200,
        json!({
            "agents": agents,
            "areas": crate::project_hierarchy::roster_areas(
                areas,
                crate::project_hierarchy::HierarchyProjection::from_request(req),
            ),
            "routes": routes,
        }),
    )
}

fn handle_get_agents_liveness(state: &HubState, req: &HttpRequest) -> HttpResponse {
    let stale_after_ms = req
        .query
        .get("stale_after_ms")
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(DEFAULT_STALE_AFTER_MS);
    let now = stamp::now();
    let local_host = std::env::var("HOSTNAME")
        .ok()
        .or_else(|| {
            fs::read_to_string("/etc/hostname")
                .ok()
                .map(|s| s.trim().to_string())
        })
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "localhost".to_string());

    let Ok(store) = open_store_response(state) else {
        return store_open_failure();
    };
    let agents = store.list_agents(None, false).unwrap_or_default();
    let mut heartbeats = Vec::with_capacity(agents.len());
    for ag in &agents {
        let slug = liveness_agent_slug(&ag.name_key);
        let hb: Option<AttemptHeartbeat> = store
            .get_state_by_key(&StateScope::Workspace, StateConcern::Runtime, &slug)
            .ok()
            .flatten()
            .and_then(|entry| match entry.payload {
                StatePayload::Runtime(rt) => serde_json::from_value(rt.value).ok(),
                _ => None,
            });
        heartbeats.push(hb);
    }
    drop(store);
    let Ok(snap) = state.cached_discovery_snapshot() else {
        return store_open_failure();
    };
    // Liveness reads only `source`, `persona` and `adapter`: no model discovery.
    let sessions = lookup_sessions(&snap, state.route_files());

    let mut items = Vec::with_capacity(agents.len());
    for (ag, hb) in agents.iter().zip(heartbeats.iter()) {
        let verdict = evaluate_liveness(hb.as_ref(), &now, stale_after_ms, &local_host, |pid| {
            Path::new(&format!("/proc/{pid}")).exists()
        });
        let active_route = sessions
            .iter()
            .find(|s| s.source == "route" && s.persona.as_deref() == Some(ag.name_key.as_str()));
        items.push(json!({
            "agent": ag.name_key,
            "project": ag.project,
            "role": ag.role,
            "has_route": active_route.is_some(),
            "adapter": active_route.map(|r| r.adapter.as_str()).or_else(|| hb.as_ref().map(|h| h.adapter.as_str())),
            "verdict": verdict,
        }));
    }

    HttpResponse::json(200, json!({ "liveness": items }))
}

fn handle_get_prs(store: &AnyStore) -> HttpResponse {
    let mut prs = Vec::new();
    if let Ok(entries) = store.list_state(Some(&StateScope::Workspace), Some(StateConcern::Runtime))
    {
        for entry in entries {
            if entry.slug.starts_with("pr-")
                && let StatePayload::Runtime(rt) = entry.payload
            {
                prs.push(rt.value);
            }
        }
    }
    HttpResponse::json(200, json!({ "prs": prs }))
}

fn handle_get_wire_messages(store: &AnyStore, req: &HttpRequest) -> HttpResponse {
    let unread_only = req
        .query
        .get("unread")
        .is_some_and(|v| v == "true" || v == "1");
    let thread_id = match req.query.get("thread") {
        Some(raw) if !raw.trim().is_empty() => match Iri::parse(raw.trim()) {
            Ok(iri) => Some(MessageId(iri)),
            Err(e) => return HttpResponse::json(400, json!({ "error": e.to_string() })),
        },
        _ => None,
    };

    if let Some(recipient) = req
        .query
        .get("to")
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
    {
        let filter = WireFilter {
            recipient: Some(recipient.to_string()),
            unread_only,
            thread_id,
            correlation_id: None,
            limit: None,
        };
        return match store.list_wire_inbox(&filter) {
            Ok(items) => HttpResponse::json(200, json!({ "messages": items })),
            Err(e) => HttpResponse::json(500, json!({ "error": e.to_string() })),
        };
    }

    if let Some(ref tid) = thread_id {
        return match store.list_wire_thread(tid) {
            Ok(msgs) => HttpResponse::json(200, json!({ "messages": msgs })),
            Err(e) => HttpResponse::json(500, json!({ "error": e.to_string() })),
        };
    }

    match store.wire_messages_after(0) {
        Ok(seq_msgs) => {
            let mut receipts_by_message = all_wire_receipts_by_message(store);
            let mut out = Vec::with_capacity(seq_msgs.len());
            for (_seq, msg) in seq_msgs {
                let receipts = receipts_by_message.remove(&msg.id).unwrap_or_default();
                if unread_only && receipts.iter().all(|r| r.status == DeliveryStatus::Acked) {
                    continue;
                }
                out.push(json!({
                    "message": msg,
                    "receipts": receipts,
                }));
            }
            HttpResponse::json(200, json!({ "messages": out }))
        }
        Err(e) => HttpResponse::json(500, json!({ "error": e.to_string() })),
    }
}

/// Every delivery receipt in one store read, grouped by message, each group in the order
/// [`MessageStore::list_wire_receipts`] returns it (by `recipient_id`, ties as stored).
///
/// An unfiltered `list_wire_inbox` returns every receipt: no status, `limit`, recipient or
/// thread filter applies, and every backend (mem, redb, ferro local and remote) drops only a
/// receipt whose message is gone, which no listed message can own. It sorts by message id, then
/// `recipient_id`, stably, so each message's receipts keep their per-message order. A failed
/// read lists no receipts, as a failed per-message read did.
fn all_wire_receipts_by_message(store: &AnyStore) -> BTreeMap<MessageId, Vec<DeliveryReceipt>> {
    let mut grouped: BTreeMap<MessageId, Vec<DeliveryReceipt>> = BTreeMap::new();
    for item in store
        .list_wire_inbox(&WireFilter::default())
        .unwrap_or_default()
    {
        grouped
            .entry(item.message.id)
            .or_default()
            .push(item.receipt);
    }
    grouped
}

#[cfg(test)]
const WIRE_STATUS_RPC_TIMEOUT: Duration = Duration::from_millis(250);
#[cfg(not(test))]
const WIRE_STATUS_RPC_TIMEOUT: Duration = Duration::from_millis(1250);

/// Observed local `fl-wire` daemon status for `GET /api/v1/wire/status`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WireDaemonState {
    Active,
    Inactive,
    Unreachable,
}

/// Allowlist response DTO for `GET /api/v1/wire/status`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HubWireStatusResponse {
    pub daemon: WireDaemonState,
    pub dispatch_diagnostics: Option<HubDispatchDiagnostics>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub registration_diagnostics: Vec<HubRouteRegistrationDiagnostic>,
    pub pending_recipients_available: bool,
    pub pending_recipients: Vec<HubRecipientPendingSummary>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub delivery_observations: Vec<HubWireDeliveryObservation>,
    /// Whether Wire supplied all supported observations in this snapshot.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delivery_observations_complete: Option<bool>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub codex_queues: Vec<HubCodexRouteQueueStatus>,
}

/// Allowlist projection of [`fl_wire::dispatch_diagnostics::RouteRegistrationDiagnostic`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HubRouteRegistrationDiagnostic {
    pub at: fl_core::at::At,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_seen_at: Option<fl_core::at::At>,
    #[serde(default = "default_hub_diag_count")]
    pub count: u64,
    pub persona: String,
    pub outcome: fl_wire::dispatch_diagnostics::RegistrationDiagnosticOutcome,
    pub reason: fl_wire::dispatch_diagnostics::RegistrationConflictReason,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub incumbent_adapter: Option<fl_wire::dispatch_diagnostics::RouteAdapter>,
    pub challenger_adapter: fl_wire::dispatch_diagnostics::RouteAdapter,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub incumbent_hosted_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub challenger_hosted_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub incumbent_generation: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub challenger_generation: Option<String>,
    pub replace: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub unverified_process: bool,
}

fn default_hub_diag_count() -> u64 {
    1
}

impl HubRouteRegistrationDiagnostic {
    fn from_wire(diag: fl_wire::dispatch_diagnostics::RouteRegistrationDiagnostic) -> Self {
        let fl_wire::dispatch_diagnostics::RouteRegistrationDiagnostic {
            at,
            last_seen_at,
            count,
            persona,
            outcome,
            reason,
            incumbent_adapter,
            challenger_adapter,
            incumbent_hosted_id,
            challenger_hosted_id,
            incumbent_generation,
            challenger_generation,
            replace,
            unverified_process,
        } = diag.sanitized();
        Self {
            at,
            last_seen_at,
            count,
            persona,
            outcome,
            reason,
            incumbent_adapter,
            challenger_adapter,
            incumbent_hosted_id,
            challenger_hosted_id,
            incumbent_generation,
            challenger_generation,
            replace,
            unverified_process,
        }
    }
}

/// Allowlist projection of [`fl_wire::daemon::CodexRouteQueueStatus`] (omits raw `thread_id`
/// and redacts any `thread_id` or filesystem path fragments from `Unknown.reason`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HubCodexRouteQueueStatus {
    pub persona: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project: Option<String>,
    pub queue: fl_wire::daemon::CodexQueueInspection,
}

fn redact_literal_case_insensitive(text: &str, needle: &str) -> String {
    let needle = needle.trim();
    if needle.is_empty() || needle == "/" {
        return text.to_string();
    }
    let needle_chars: Vec<char> = needle.chars().collect();
    let text_indices: Vec<(usize, char)> = text.char_indices().collect();
    if needle_chars.is_empty() || text_indices.len() < needle_chars.len() {
        return text.to_string();
    }
    let mut out = String::with_capacity(text.len());
    let mut i = 0usize;
    while i < text_indices.len() {
        if i + needle_chars.len() <= text_indices.len() {
            let matched = text_indices[i..i + needle_chars.len()]
                .iter()
                .zip(&needle_chars)
                .all(|(&(_, tc), &nc)| tc == nc || tc.to_lowercase().eq(nc.to_lowercase()));
            if matched {
                out.push_str("[redacted]");
                i += needle_chars.len();
                continue;
            }
        }
        out.push(text_indices[i].1);
        i += 1;
    }
    out
}

fn is_windows_drive_path_prefix(s: &str) -> bool {
    let bytes = s.as_bytes();
    bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && matches!(bytes[2], b'\\' | b'/')
}

fn is_filesystem_path_fragment(candidate: &str) -> bool {
    let trimmed = candidate.trim_end_matches(['.', ':']);
    if trimmed.is_empty() || trimmed == "[redacted]" {
        return false;
    }
    if (trimmed.starts_with('/') && trimmed.len() > 1)
        || (trimmed.starts_with("~/") && trimmed.len() > 2)
        || (trimmed.starts_with("./") && trimmed.len() > 2)
        || (trimmed.starts_with("../") && trimmed.len() > 3)
        || is_windows_drive_path_prefix(trimmed)
        || trimmed.contains('\\')
    {
        return true;
    }
    if trimmed.contains('/') {
        let lower = trimmed.to_ascii_lowercase();
        if lower.starts_with('.')
            || lower.contains("/.")
            || lower.contains("app-server-control")
            || [
                ".sock", ".socket", ".pipe", ".json", ".toml", ".log", ".db", ".fls", ".redb",
                ".key", ".pem",
            ]
            .iter()
            .any(|ext| lower.ends_with(ext))
        {
            return true;
        }
    }
    false
}

fn redact_filesystem_path_fragments(text: &str) -> String {
    // Pass 1: redact quoted path spans (preserving contractions like `can't` and RPC names
    // like `` `thread/queue/list` ``).
    let mut after_quotes = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(ch) = rest.chars().next() {
        if matches!(ch, '"' | '\'' | '`') {
            let after_open = &rest[ch.len_utf8()..];
            if let Some(close_rel) = after_open.find(ch) {
                let inner = &after_open[..close_rel];
                if !inner.contains('\n') && is_filesystem_path_fragment(inner.trim()) {
                    after_quotes.push(ch);
                    after_quotes.push_str("[redacted]");
                    after_quotes.push(ch);
                    rest = &after_open[close_rel + ch.len_utf8()..];
                    continue;
                }
            }
        }
        after_quotes.push(ch);
        rest = &rest[ch.len_utf8()..];
    }

    // Pass 2: redact unquoted Unix/Windows path tokens.
    let is_delim = |c: char| -> bool {
        c.is_whitespace()
            || matches!(
                c,
                '"' | '\'' | '`' | '(' | ')' | '[' | ']' | '{' | '}' | ',' | ';' | '='
            )
    };
    let bytes = after_quotes.as_bytes();
    let mut out = String::with_capacity(after_quotes.len());
    let mut cursor = 0usize;
    while cursor < after_quotes.len() {
        let ch = after_quotes[cursor..].chars().next().unwrap();
        if is_delim(ch) || ch == ':' {
            out.push(ch);
            cursor += ch.len_utf8();
            continue;
        }
        let start = cursor;
        while cursor < after_quotes.len() {
            let c = after_quotes[cursor..].chars().next().unwrap();
            if is_delim(c) {
                break;
            }
            if c == ':' {
                let is_drive_colon = cursor == start + 1
                    && bytes[start].is_ascii_alphabetic()
                    && bytes
                        .get(cursor + 1)
                        .is_some_and(|b| matches!(b, b'\\' | b'/'));
                if !is_drive_colon {
                    break;
                }
            }
            cursor += c.len_utf8();
        }
        let token = &after_quotes[start..cursor];
        let core = token.trim_end_matches('.');
        let trailing_dots = &token[core.len()..];
        if is_filesystem_path_fragment(core) {
            out.push_str("[redacted]");
            out.push_str(trailing_dots);
        } else {
            out.push_str(token);
        }
    }
    out
}

fn sanitize_codex_queue_reason(
    reason: &str,
    thread_id: Option<&str>,
    local_socket: Option<&Path>,
) -> String {
    let mut sanitized = reason.to_string();
    if let Some(tid) = thread_id {
        sanitized = redact_literal_case_insensitive(&sanitized, tid);
    }
    if let Some(sock) = local_socket {
        let sock_str = sock.to_string_lossy();
        sanitized = redact_literal_case_insensitive(&sanitized, &sock_str);
    }
    redact_filesystem_path_fragments(&sanitized)
}

impl HubCodexRouteQueueStatus {
    fn from_wire(row: fl_wire::daemon::CodexRouteQueueStatus, local_socket: Option<&Path>) -> Self {
        let fl_wire::daemon::CodexRouteQueueStatus {
            persona,
            project,
            thread_id,
            queue,
        } = row;
        let queue = match queue {
            fl_wire::daemon::CodexQueueInspection::Known {
                depth,
                has_more,
                estimated_oldest_age_secs,
                verified_codex_version,
            } => fl_wire::daemon::CodexQueueInspection::Known {
                depth,
                has_more,
                estimated_oldest_age_secs,
                verified_codex_version,
            },
            fl_wire::daemon::CodexQueueInspection::Unknown {
                reason,
                verified_codex_version,
                detected_codex_version,
            } => fl_wire::daemon::CodexQueueInspection::Unknown {
                reason: sanitize_codex_queue_reason(&reason, thread_id.as_deref(), local_socket),
                verified_codex_version,
                detected_codex_version,
            },
            fl_wire::daemon::CodexQueueInspection::Unsupported => {
                fl_wire::daemon::CodexQueueInspection::Unsupported
            }
        };
        Self {
            persona,
            project,
            queue,
        }
    }
}

/// Allowlist projection of [`fl_wire::dispatch_diagnostics::DispatchDiagnostics`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HubDispatchDiagnostics {
    pub schema_version: u8,
    pub instance_nonce: Option<String>,
    pub instance_started_at: fl_core::at::At,
    pub scope: fl_wire::dispatch_diagnostics::DiagnosticsScope,
    pub records: Vec<HubFenceDiagnostic>,
    pub global_capacity_exhausted: bool,
    pub diagnostics_partial: bool,
    pub omitted_evidence_total: u64,
    pub omitted_evidence_total_saturated: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fence_recovery_attempts: Vec<HubFenceRecoveryAttempt>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fence_recovery_attention: Vec<HubFenceRecoveryAttention>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HubFenceRecoveryAttempt {
    pub recipient: String,
    pub attempt: u32,
    pub limit: u32,
    pub at: fl_core::at::At,
    pub outcome: fl_wire::dispatch_diagnostics::FenceRecoveryOutcome,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub busy_probe_count: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HubFenceRecoveryAttention {
    pub recipient: String,
    pub outcome: fl_wire::dispatch_diagnostics::FenceRecoveryOutcome,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub reason_label: String,
    pub exhausted: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub busy_since: Option<fl_core::at::At>,
}

/// Allowlist projection of [`fl_wire::dispatch_diagnostics::FenceDiagnostic`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HubFenceDiagnostic {
    pub recipient: Option<String>,
    pub recipient_digest: Option<String>,
    pub recipient_invalid: bool,
    pub trigger_message_id: Option<String>,
    pub trigger_message_id_digest: Option<String>,
    pub trigger_message_id_omitted: bool,
    pub hold_observed_at: fl_core::at::At,
    pub phase: fl_wire::dispatch_diagnostics::SuppressionPhase,
    pub first_reason: fl_wire::dispatch_diagnostics::FenceReason,
    pub decisive_reason: fl_wire::dispatch_diagnostics::FenceReason,
    pub failure_stages: Vec<fl_wire::dispatch_diagnostics::FailureStage>,
    pub omitted_failure_stages: u64,
    pub omitted_failure_stages_saturated: bool,
    pub route_observations: Vec<HubRouteDispatchObservation>,
    pub omitted_route_observations: u64,
    pub omitted_route_observations_saturated: bool,
    pub route_dispatch_calls: u64,
    pub route_dispatch_calls_saturated: bool,
    pub registration_generation: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recognised_composer_payload: Option<String>,
}

/// Allowlist projection of [`fl_wire::dispatch_diagnostics::RouteDispatchObservation`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HubRouteDispatchObservation {
    pub adapter: fl_wire::dispatch_diagnostics::RouteAdapter,
    pub identity_digest: Option<String>,
    pub route_updated_at: Option<fl_core::at::At>,
    pub explicit: bool,
    pub outcome: fl_wire::dispatch_diagnostics::DispatchCallOutcome,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub native_refusal: Option<fl_wire::dispatch_diagnostics::DispatchNativeRefusal>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub paste_settle_ms: Option<u64>,
}

fn is_zero_usize(n: &usize) -> bool {
    *n == 0
}

/// Redacted evidence for one receipt. The inbox receipt and message provide state and age.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HubWireDeliveryObservation {
    pub message_id: MessageId,
    pub recipient_id: fl_core::iri::Iri,
    pub observed_at: fl_core::at::At,
    pub reason: fl_wire::daemon::WireDeliveryObservationReason,
}

impl HubWireDeliveryObservation {
    fn from_wire(observation: fl_wire::daemon::WireDeliveryObservation) -> Option<Self> {
        if !observation.has_opaque_identity()
            || observation.reason == fl_wire::daemon::WireDeliveryObservationReason::Unsupported
        {
            return None;
        }
        let fl_wire::daemon::WireDeliveryObservation {
            message_id,
            recipient_id,
            observed_at,
            reason,
        } = observation;
        Some(Self {
            message_id,
            recipient_id,
            observed_at,
            reason,
        })
    }
}

/// Allowlist projection of [`fl_wire::daemon::RecipientPendingSummary`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HubRecipientPendingSummary {
    pub recipient: String,
    pub pending_count: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oldest_pending_at: Option<fl_core::at::At>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oldest_pending_age_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hold_reason: Option<fl_wire::daemon::PendingHoldReason>,
    #[serde(default, skip_serializing_if = "is_zero_usize")]
    pub awaiting_daemon_count: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oldest_awaiting_daemon_at: Option<fl_core::at::At>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oldest_awaiting_daemon_age_ms: Option<u64>,
}

impl HubRecipientPendingSummary {
    fn from_wire(summary: fl_wire::daemon::RecipientPendingSummary) -> Self {
        let fl_wire::daemon::RecipientPendingSummary {
            recipient,
            pending_count,
            oldest_pending_at,
            oldest_pending_age_ms,
            hold_reason,
            awaiting_daemon_count,
            oldest_awaiting_daemon_at,
            oldest_awaiting_daemon_age_ms,
        } = summary;
        Self {
            recipient,
            pending_count,
            oldest_pending_at,
            oldest_pending_age_ms,
            hold_reason,
            awaiting_daemon_count,
            oldest_awaiting_daemon_at,
            oldest_awaiting_daemon_age_ms,
        }
    }
}

impl HubRouteDispatchObservation {
    fn from_wire(obs: fl_wire::dispatch_diagnostics::RouteDispatchObservation) -> Self {
        let fl_wire::dispatch_diagnostics::RouteDispatchObservation {
            adapter,
            identity_digest,
            route_updated_at,
            explicit,
            outcome,
            native_refusal,
            paste_settle_ms,
        } = obs;
        Self {
            adapter,
            identity_digest,
            route_updated_at,
            explicit,
            outcome,
            native_refusal,
            paste_settle_ms,
        }
    }
}

/// Clamp a wire recognised payload to the two named values; anything else is dropped.
fn clamp_recognised_composer_payload(payload: Option<String>) -> Option<String> {
    payload.filter(|p| p == "/clear" || p == "/new")
}

impl HubFenceDiagnostic {
    fn from_wire(record: fl_wire::dispatch_diagnostics::FenceDiagnostic) -> Self {
        let fl_wire::dispatch_diagnostics::FenceDiagnostic {
            recipient,
            recipient_digest,
            recipient_invalid,
            trigger_message_id,
            trigger_message_id_digest,
            trigger_message_id_omitted,
            hold_observed_at,
            phase,
            first_reason,
            decisive_reason,
            failure_stages,
            omitted_failure_stages,
            omitted_failure_stages_saturated,
            route_observations,
            omitted_route_observations,
            omitted_route_observations_saturated,
            route_dispatch_calls,
            route_dispatch_calls_saturated,
            registration_generation,
            recognised_composer_payload,
        } = record;
        Self {
            recipient,
            recipient_digest,
            recipient_invalid,
            trigger_message_id,
            trigger_message_id_digest,
            trigger_message_id_omitted,
            hold_observed_at,
            phase,
            first_reason,
            decisive_reason,
            failure_stages,
            omitted_failure_stages,
            omitted_failure_stages_saturated,
            route_observations: route_observations
                .into_iter()
                .map(HubRouteDispatchObservation::from_wire)
                .collect(),
            omitted_route_observations,
            omitted_route_observations_saturated,
            route_dispatch_calls,
            route_dispatch_calls_saturated,
            registration_generation,
            recognised_composer_payload: clamp_recognised_composer_payload(
                recognised_composer_payload,
            ),
        }
    }
}

impl HubDispatchDiagnostics {
    fn from_wire(diag: fl_wire::dispatch_diagnostics::DispatchDiagnostics) -> Self {
        let fl_wire::dispatch_diagnostics::DispatchDiagnostics {
            schema_version,
            instance_nonce,
            instance_started_at,
            scope,
            records,
            global_capacity_exhausted,
            diagnostics_partial,
            omitted_evidence_total,
            omitted_evidence_total_saturated,
            fence_recovery_attempts,
            fence_recovery_attention,
        } = diag;
        Self {
            schema_version,
            instance_nonce,
            instance_started_at,
            scope,
            records: records
                .into_iter()
                .map(HubFenceDiagnostic::from_wire)
                .collect(),
            global_capacity_exhausted,
            diagnostics_partial,
            omitted_evidence_total,
            omitted_evidence_total_saturated,
            fence_recovery_attempts: fence_recovery_attempts
                .into_iter()
                .filter_map(|row| {
                    Some(HubFenceRecoveryAttempt {
                        recipient: normalize_persona(&row.recipient)?,
                        attempt: row.attempt,
                        limit: row.limit,
                        at: row.at,
                        outcome: row.outcome,
                        busy_probe_count: row.busy_probe_count,
                    })
                })
                .collect(),
            fence_recovery_attention: fence_recovery_attention
                .into_iter()
                .filter_map(|row| {
                    Some(HubFenceRecoveryAttention {
                        recipient: normalize_persona(&row.recipient)?,
                        outcome: row.outcome,
                        reason_label: row.reason_label().into_owned(),
                        exhausted: row.exhausted,
                        busy_since: row.busy_since,
                    })
                })
                .collect(),
        }
    }
}

impl HubWireStatusResponse {
    fn from_daemon_status(status: fl_wire::daemon::DaemonStatus) -> Self {
        let fl_wire::daemon::DaemonStatus {
            node_id: _,
            host: _,
            socket_path,
            listen_addr: _,
            connected_peers: _,
            routes: _,
            dispatch_diagnostics,
            registration_diagnostics,
            pending_recipients,
            delivery_observations,
            delivery_observations_complete,
            codex_queues,
        } = status;
        let delivery_observations_complete = delivery_observations_complete.map(|complete| {
            complete
                && delivery_observations.len() <= fl_wire::daemon::MAX_WIRE_DELIVERY_OBSERVATIONS
        });
        Self {
            daemon: WireDaemonState::Active,
            dispatch_diagnostics: dispatch_diagnostics.map(HubDispatchDiagnostics::from_wire),
            registration_diagnostics: registration_diagnostics
                .into_iter()
                .map(HubRouteRegistrationDiagnostic::from_wire)
                .collect(),
            pending_recipients_available: true,
            pending_recipients: pending_recipients
                .into_iter()
                .map(HubRecipientPendingSummary::from_wire)
                .collect(),
            delivery_observations: delivery_observations
                .into_iter()
                .take(fl_wire::daemon::MAX_WIRE_DELIVERY_OBSERVATIONS)
                .filter_map(HubWireDeliveryObservation::from_wire)
                .collect(),
            delivery_observations_complete,
            codex_queues: codex_queues
                .into_iter()
                .map(|row| HubCodexRouteQueueStatus::from_wire(row, Some(&socket_path)))
                .collect(),
        }
    }
}

enum WireDaemonProbe {
    Active(Box<fl_wire::daemon::DaemonStatus>),
    Inactive,
    Unreachable,
}

fn probe_wire_daemon(socket_path: PathBuf, timeout: Duration) -> WireDaemonProbe {
    let (tx, rx) = std::sync::mpsc::channel();
    thread::spawn(move || {
        let outcome = match fl_wire::daemon::LocalClient::connect(&socket_path, timeout) {
            Ok(mut client) => match client.request(&fl_wire::daemon::LocalRequest::Status {
                include_codex_queues: true,
            }) {
                Ok(fl_wire::daemon::LocalResponse::Status(status)) => {
                    WireDaemonProbe::Active(Box::new(status))
                }
                Ok(_) | Err(_) => WireDaemonProbe::Unreachable,
            },
            Err(err)
                if matches!(
                    err.kind(),
                    std::io::ErrorKind::NotFound | std::io::ErrorKind::ConnectionRefused
                ) =>
            {
                WireDaemonProbe::Inactive
            }
            Err(_) => WireDaemonProbe::Unreachable,
        };
        let _ = tx.send(outcome);
    });
    rx.recv_timeout(timeout + Duration::from_millis(50))
        .unwrap_or(WireDaemonProbe::Unreachable)
}

fn load_hub_wire_route_table(state: &HubState) -> RouteTable {
    if cfg!(test)
        && state.wire_routes_path.is_none()
        && crate::discovery::route_table_path(state.config.home_override.as_deref()).is_none()
    {
        RouteTable::default()
    } else {
        state.route_files().load()
    }
}

fn store_pending_recipients_and_registration_diagnostics(
    state: &HubState,
) -> (
    Option<Vec<HubRecipientPendingSummary>>,
    Vec<HubRouteRegistrationDiagnostic>,
) {
    let now = stamp::now();
    let routes_table = load_hub_wire_route_table(state);
    let allow_probes =
        fl_wire::identity::host_probes_allowed(state.config.home_override.as_deref());
    let pending = state.open_store().ok().map(|store| {
        let mut list = fl_wire::daemon::collect_pending_recipient_summaries(&*store, &now);
        fl_wire::daemon::annotate_dead_explicit_pending_holds(
            &mut list,
            &routes_table,
            allow_probes,
        );
        list.into_iter()
            .map(HubRecipientPendingSummary::from_wire)
            .collect()
    });
    let registration_diagnostics = routes_table
        .registration_diagnostics
        .into_iter()
        .map(HubRouteRegistrationDiagnostic::from_wire)
        .collect();
    (pending, registration_diagnostics)
}

fn handle_get_wire_status(state: &HubState) -> HttpResponse {
    let socket_path = state.resolve_wire_socket_path();
    let response = match probe_wire_daemon(socket_path, WIRE_STATUS_RPC_TIMEOUT) {
        WireDaemonProbe::Active(status) => HubWireStatusResponse::from_daemon_status(*status),
        WireDaemonProbe::Inactive => {
            let (pending_opt, registration_diagnostics) =
                store_pending_recipients_and_registration_diagnostics(state);
            let (pending_recipients_available, pending_recipients) = match pending_opt {
                Some(list) => (true, list),
                None => (false, Vec::new()),
            };
            HubWireStatusResponse {
                daemon: WireDaemonState::Inactive,
                dispatch_diagnostics: None,
                registration_diagnostics,
                pending_recipients_available,
                pending_recipients,
                delivery_observations: Vec::new(),
                delivery_observations_complete: None,
                codex_queues: Vec::new(),
            }
        }
        WireDaemonProbe::Unreachable => {
            let (pending_opt, registration_diagnostics) =
                store_pending_recipients_and_registration_diagnostics(state);
            let (pending_recipients_available, pending_recipients) = match pending_opt {
                Some(list) => (true, list),
                None => (false, Vec::new()),
            };
            HubWireStatusResponse {
                daemon: WireDaemonState::Unreachable,
                dispatch_diagnostics: None,
                registration_diagnostics,
                pending_recipients_available,
                pending_recipients,
                delivery_observations: Vec::new(),
                delivery_observations_complete: None,
                codex_queues: Vec::new(),
            }
        }
    };
    HttpResponse::json(
        200,
        serde_json::to_value(response).unwrap_or_else(|_| json!({})),
    )
}

/// Scan the host into `routes` unless this request already did; `started` records when.
fn scan_routes_once(
    routes: &mut RouteTable,
    home_override: Option<&Path>,
    started: &mut Option<Instant>,
) {
    if started.is_none() {
        *started = Some(Instant::now());
        crate::discovery::discover_routes_into(routes, home_override);
    }
}

#[cfg(test)]
type BeforeWireDeliveryClaim = Box<dyn FnOnce(&AnyStore, &fl_core::ferrowire::WireMessage)>;

#[cfg(test)]
type BeforeWireDeliveryPush = Box<dyn FnOnce(&HubState, &DeliveryReceipt)>;

#[cfg(test)]
thread_local! {
    pub(crate) static BEFORE_WIRE_DELIVERY_PUSH: std::cell::RefCell<Option<BeforeWireDeliveryPush>> =
        const { std::cell::RefCell::new(None) };
    pub(crate) static BEFORE_WIRE_DELIVERY_CLAIM: std::cell::RefCell<Option<BeforeWireDeliveryClaim>> =
        const { std::cell::RefCell::new(None) };
}

fn handle_post_wire_send(
    state: &HubState,
    authority: &HubAuthority,
    req: &HttpRequest,
) -> HttpResponse {
    #[derive(Deserialize)]
    struct SendPayload {
        to: Value,
        subject: String,
        body: String,
        #[serde(default)]
        from: Option<String>,
        #[serde(default)]
        sender_name: Option<String>,
        #[serde(default)]
        kind: Option<MessageKind>,
        #[serde(default)]
        urgency: Option<MessageUrgency>,
        #[serde(default)]
        durable: Option<bool>,
        #[serde(default)]
        reply_to: Option<MessageId>,
        #[serde(default)]
        thread_id: Option<ThreadId>,
    }

    let payload: SendPayload = match req.json() {
        Ok(p) => p,
        Err(e) => return HttpResponse::json(400, json!({ "error": e })),
    };

    let to: WireAddress = match &payload.to {
        Value::String(s) => match WireAddress::parse(s) {
            Ok(addr) => addr,
            Err(e) => return HttpResponse::json(400, json!({ "error": e.to_string() })),
        },
        Value::Array(arr) if arr.len() == 1 && arr[0].is_string() => {
            match WireAddress::parse(arr[0].as_str().unwrap_or_default()) {
                Ok(addr) => addr,
                Err(e) => return HttpResponse::json(400, json!({ "error": e.to_string() })),
            }
        }
        other => match serde_json::from_value(other.clone()) {
            Ok(addr) => addr,
            Err(e) => return HttpResponse::json(400, json!({ "error": e.to_string() })),
        },
    };

    // A Peer can never send as the owner: `resolve_prompt_sender` rewrites an owner or unusable
    // claim to the Peer's own authenticated name (or `peer`). An Owner keeps its claimed label.
    let sender_name = resolve_prompt_sender(
        authority,
        payload.sender_name.as_deref().or(payload.from.as_deref()),
    );
    let now = stamp::now();
    let Ok(store) = open_store_response(state) else {
        return store_open_failure();
    };
    let sender_id = store
        .agent_by_name(&sender_name)
        .ok()
        .flatten()
        .map(|a| a.id);

    let args = SendWireArgs {
        id: None,
        sender_id,
        sender_name,
        sender_host: None,
        to,
        kind: payload.kind.unwrap_or(MessageKind::Mail),
        urgency: payload.urgency.unwrap_or(MessageUrgency::Normal),
        durable: payload.durable.unwrap_or(true),
        subject: payload.subject,
        body: payload.body,
        reply_to: payload.reply_to,
        thread_id: payload.thread_id,
        deadline_at: None,
        at: now.clone(),
    };

    let recipient = match &args.to {
        WireAddress::AgentName(name) => Ok(Some(name.clone())),
        WireAddress::AgentId(id) => store.get_agent(id).map(|agent| agent.map(|a| a.name_key)),
        _ => Ok(None),
    };
    let Ok(recipient) = recipient else {
        return store_open_failure();
    };
    let queue_for_daemon = if let Some(persona) = recipient {
        let Ok(binding) = hosted_codex_assistant_binding(&*store, &persona) else {
            return store_open_failure();
        };
        binding.is_some()
    } else {
        false
    };
    // Wire revalidates the launch before transport. Commit the message and its
    // marker together so delivery can continue after a service restart.
    let stored = if queue_for_daemon {
        store.send_wire_awaiting_daemon(args)
    } else if args.to.is_direct() {
        store.send_wire_recover_hosted(args, now.clone())
    } else {
        store.send_wire(args)
    };
    let (msg, mut receipts) = match stored {
        Ok(res) => res,
        Err(e) => return HttpResponse::json(400, json!({ "error": e.to_string() })),
    };
    drop(store);
    let respond = |message, receipts| {
        let event_data = json!({ "message": message, "receipts": receipts });
        state.broadcast("wire", "message_sent", event_data.clone());
        HttpResponse::json(200, event_data)
    };
    if queue_for_daemon {
        return respond(msg, receipts);
    }

    // The saved route table first, as fl-wire's dispatcher does. The host is scanned at most once
    // per send, and the scan saved, only when a recipient is still to deliver (fl-wire's rule:
    // not acked or expired, under `MAX_DELIVER` attempts, a valid persona) and the saved table is
    // older than fl-wire's `ROUTE_REDISCOVERY_INTERVAL`, a recipient has no route there, or a
    // saved route fails the pre-delivery check or never reaches its receiver. Each recipient is
    // delivered at most once: a push that fails stays `Pending` and is never repeated here,
    // since part of it may have landed. The one exception is a push to a saved route that never
    // reached its receiver (`PushError::NotConnected`): nothing was delivered, so it goes to the
    // route a scan finds instead, when that route is different.
    let home = state.config.home_override.as_deref();
    let _home_scope = home.map(fl_wire::runtime_context::pin_vendor_home);
    let files = state.route_files();
    let saved = files.load();
    let mut routes = saved.clone();
    let mut scan_started: Option<Instant> = None;
    let deliverable = |rcpt: &DeliveryReceipt| {
        rcpt.status == DeliveryStatus::Pending && rcpt.attempts < MAX_DELIVER
    };
    let to_deliver: Vec<&DeliveryReceipt> = receipts
        .iter()
        .filter(|rcpt| deliverable(rcpt) && normalize_persona(&rcpt.recipient_name).is_some())
        .collect();
    let missing_route = to_deliver
        .iter()
        .any(|rcpt| routes.get(&rcpt.recipient_name).is_none());
    if !to_deliver.is_empty()
        && (missing_route || !crate::discovery::saved_routes_fresh(files, Instant::now()))
    {
        scan_routes_once(&mut routes, home, &mut scan_started);
    }
    let external_at_delivery = |store: &AnyStore, receipt: &DeliveryReceipt| {
        matches!(
            hosted_codex_assistant_binding(store, &receipt.recipient_name),
            Ok(None)
        )
    };
    let mut any_updated = false;
    for rcpt in &receipts {
        if !deliverable(rcpt) {
            continue;
        }
        let Some(mut entry) = routes.get(&rcpt.recipient_name).cloned() else {
            continue;
        };
        if scan_started.is_none() && crate::lifecycle::undeliverable(&entry.route).is_some() {
            // Nothing was sent on the saved route: the session may have been replaced since it
            // was saved, so scan once and push on the route the scan found, if any.
            scan_routes_once(&mut routes, home, &mut scan_started);
            if let Some(fresh) = routes.get(&rcpt.recipient_name).cloned() {
                entry = fresh;
            }
        }
        if msg.to.is_direct() {
            let Ok(store) = state.open_store() else {
                continue;
            };
            let claim_external = || {
                let Ok((None, runtime)) =
                    hosted_codex_delivery_binding(&*store, &rcpt.recipient_name)
                else {
                    return None;
                };
                #[cfg(test)]
                if let Some(change_ownership) = BEFORE_WIRE_DELIVERY_CLAIM.take() {
                    change_ownership(&store, &msg);
                }
                store
                    .claim_wire_delivery_if_runtime(rcpt, runtime.as_ref())
                    .ok()
            };
            let claim = match claim_external() {
                Some(WireDeliveryClaim::RuntimeChanged) => claim_external(),
                result => result,
            };
            if claim != Some(WireDeliveryClaim::Claimed) {
                continue;
            }
        }
        #[cfg(test)]
        if let Some(before_push) = BEFORE_WIRE_DELIVERY_PUSH.take() {
            before_push(state, rcpt);
        }
        let Some(mut pushed) =
            push_to_route_for_receipt(|| state.open_store(), &entry.route, rcpt, &msg)
        else {
            continue;
        };
        if scan_started.is_none() && matches!(pushed, Err(PushError::NotConnected(_))) {
            // The saved route's receiver was never reached, so nothing was delivered: scan once
            // and push on the route the scan found, when it is a different one.
            scan_routes_once(&mut routes, home, &mut scan_started);
            if let Some(fresh) = routes
                .get(&rcpt.recipient_name)
                .filter(|fresh| fresh.route != entry.route)
                && (!msg.to.is_direct()
                    || state
                        .open_store()
                        .is_ok_and(|store| external_at_delivery(&store, rcpt)))
            {
                let Some(retried) =
                    push_to_route_for_receipt(|| state.open_store(), &fresh.route, rcpt, &msg)
                else {
                    continue;
                };
                pushed = retried;
            }
        }
        let target_status = pushed.unwrap_or(DeliveryStatus::Pending);
        if let Ok(store) = state.open_store()
            && store
                .update_wire_receipt_for_recipient_id(
                    &msg.id,
                    &rcpt.recipient_id,
                    target_status,
                    true,
                    now.clone(),
                )
                .ok()
                .flatten()
                .is_some()
        {
            any_updated = true;
        }
    }
    if let Some(started) = scan_started {
        crate::discovery::save_route_scan(files, &saved, &routes, started);
    }
    if any_updated
        && let Ok(store) = state.open_store()
        && let Ok(fresh) = store.list_wire_receipts(&msg.id)
    {
        receipts = fresh;
    }

    respond(msg, receipts)
}

fn resolve_message_id(state: &HubState, raw: &str) -> Result<MessageId, HttpResponse> {
    let bad_id = |error| HttpResponse::json(400, json!({ "error": error }));
    let trimmed = raw.trim();
    if trimmed.starts_with("urn:uuid:") {
        let iri = Iri::parse(trimmed).map_err(|e| bad_id(e.to_string()))?;
        return Ok(MessageId(iri));
    }
    if let Ok(handle) = trimmed.parse::<u64>() {
        let store = open_store_response(state).map_err(|()| store_open_failure())?;
        let iri = store
            .resolve_handle(Kind::Message, handle)
            .map_err(|e| bad_id(e.to_string()))?
            .ok_or_else(|| bad_id(format!("no wire message with handle {handle}")))?;
        return Ok(MessageId(iri));
    }
    Err(bad_id(format!("invalid message identifier `{raw}`")))
}

fn acknowledge_wire_in_daemon(
    socket_path: PathBuf,
    registry: RegistryAuthorityIdentity,
    message_id: MessageId,
    recipient: String,
) -> Option<WorkspaceReceiptAck> {
    use fl_wire::daemon::LocalClient;
    use std::io::ErrorKind::{ConnectionRefused, NotFound};

    const TIMEOUT: Duration = Duration::from_secs(2);
    let (tx, rx) = std::sync::mpsc::channel();
    let deadline = Instant::now() + TIMEOUT;
    thread::spawn(move || {
        let outcome = match LocalClient::connect(&socket_path, TIMEOUT) {
            Ok(mut client) if Instant::now() < deadline => client
                .acknowledge_workspace_receipt(registry, message_id, recipient)
                .unwrap_or(Some(WorkspaceReceiptAck::Unconfirmed)),
            Err(err)
                if matches!(err.kind(), NotFound | ConnectionRefused)
                    || fs::symlink_metadata(socket_path).is_err_and(|e| e.kind() == NotFound) =>
            {
                None
            }
            _ => Some(WorkspaceReceiptAck::Unconfirmed),
        };
        let _ = tx.send(outcome);
    });
    rx.recv_timeout(deadline.saturating_duration_since(Instant::now()))
        .unwrap_or(Some(WorkspaceReceiptAck::Unconfirmed))
}

fn acknowledge_wire_from_hub(
    state: &HubState,
    message_id: &MessageId,
    recipient: &str,
) -> Result<Option<DeliveryReceipt>, HttpResponse> {
    let bad_ack = |error| HttpResponse::json(400, json!({ "error": error }));
    let unconfirmed = || {
        HttpResponse::json(
            503,
            json!({ "error": "could not confirm Wire daemon acknowledgement" }),
        )
    };
    let mut store = open_store_response(state).map_err(|()| store_open_failure())?;
    // A Redb handle stays on its original inode if its pathname is replaced.
    if store.kind() == fl_store::BackendKind::Ferro
        && let Ok(registry) = RegistryAuthorityIdentity::from_store(&store)
    {
        // The daemon can persist the ACK and observe it before a concurrent
        // prune. Drop the Hub's handle before asking the daemon to mutate.
        drop(store);
        match acknowledge_wire_in_daemon(
            state.resolve_wire_socket_path(),
            registry.clone(),
            message_id.clone(),
            recipient.to_owned(),
        ) {
            Some(WorkspaceReceiptAck::Applied { receipt }) => return Ok(receipt.map(|r| *r)),
            Some(WorkspaceReceiptAck::MessageNotFound) => {
                return Err(bad_ack(
                    StoreError::MessageNotFound(message_id.clone()).to_string(),
                ));
            }
            Some(WorkspaceReceiptAck::Unconfirmed) => return Err(unconfirmed()),
            Some(WorkspaceReceiptAck::StoreMismatch) | None => {
                store = open_store_response(state).map_err(|()| store_open_failure())?;
                if RegistryAuthorityIdentity::from_store(&store).as_ref().ok() != Some(&registry) {
                    return Err(unconfirmed());
                }
            }
        }
    }

    store
        .update_wire_receipt(
            message_id,
            recipient,
            DeliveryStatus::Acked,
            false,
            stamp::now(),
        )
        .map_err(|error| bad_ack(error.to_string()))
}

fn handle_post_wire_ack(
    state: &HubState,
    authority: &HubAuthority,
    req: &HttpRequest,
) -> HttpResponse {
    #[derive(Deserialize)]
    struct AckPayload {
        #[serde(alias = "message_id")]
        id: String,
        #[serde(default, alias = "recipient")]
        by: Option<String>,
    }

    let payload: AckPayload = match req.json() {
        Ok(p) => p,
        Err(e) => return HttpResponse::json(400, json!({ "error": e })),
    };

    let msg_id = match resolve_message_id(state, &payload.id) {
        Ok(id) => id,
        Err(response) => return response,
    };

    let by = payload
        .by
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| authority.actor_name())
        .to_ascii_lowercase();

    let receipt = match acknowledge_wire_from_hub(state, &msg_id, &by) {
        Ok(receipt) => receipt,
        Err(response) => return response,
    };
    let data = json!({ "message_id": msg_id, "by": by, "receipt": receipt });
    state.broadcast("wire", "message_acked", data.clone());
    HttpResponse::json(200, data)
}

fn resolve_workflow_def_in_store(
    store: &AnyStore,
    raw: &str,
) -> Result<fl_core::workflow::WorkflowDef, String> {
    let trimmed = raw.trim();
    if trimmed.starts_with("urn:uuid:") {
        let iri = Iri::parse(trimmed).map_err(|e| e.to_string())?;
        return store
            .get_workflow_def(&WorkflowId(iri))
            .map_err(|e| e.to_string())?
            .ok_or_else(|| format!("no workflow definition `{trimmed}`"));
    }
    if let Ok(handle) = trimmed.parse::<u64>() {
        let iri = store
            .resolve_handle(Kind::Workflow, handle)
            .map_err(|e| e.to_string())?
            .ok_or_else(|| format!("no workflow definition with handle {handle}"))?;
        return store
            .get_workflow_def(&WorkflowId(iri))
            .map_err(|e| e.to_string())?
            .ok_or_else(|| format!("no workflow definition `{trimmed}`"));
    }
    let defs = store.list_workflow_defs(None).map_err(|e| e.to_string())?;
    defs.into_iter()
        .find(|d| d.slug == trimmed)
        .ok_or_else(|| format!("no workflow definition matching `{trimmed}`"))
}

fn resolve_workflow_run_id(store: &AnyStore, raw: &str) -> Result<WorkflowRunId, String> {
    let trimmed = raw.trim();
    if trimmed.starts_with("urn:uuid:") {
        let iri = Iri::parse(trimmed).map_err(|e| e.to_string())?;
        return Ok(WorkflowRunId(iri));
    }
    if let Ok(handle) = trimmed.parse::<u64>() {
        let iri = store
            .resolve_handle(Kind::WorkflowRun, handle)
            .map_err(|e| e.to_string())?
            .ok_or_else(|| format!("no workflow run with handle {handle}"))?;
        return Ok(WorkflowRunId(iri));
    }
    Err(format!("invalid workflow run identifier `{raw}`"))
}

fn handle_post_workflow_run_start(
    state: &HubState,
    store: &AnyStore,
    authority: &HubAuthority,
    req: &HttpRequest,
) -> HttpResponse {
    #[derive(Deserialize)]
    struct StartRunPayload {
        #[serde(alias = "workflow_id")]
        workflow: String,
        #[serde(default)]
        title: Option<String>,
        #[serde(default)]
        by: Option<String>,
    }

    let payload: StartRunPayload = match req.json() {
        Ok(p) => p,
        Err(e) => return HttpResponse::json(400, json!({ "error": e })),
    };

    let def = match resolve_workflow_def_in_store(store, &payload.workflow) {
        Ok(d) => d,
        Err(e) => return HttpResponse::json(404, json!({ "error": e })),
    };

    let title = payload
        .title
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| def.title.clone());
    let by = payload
        .by
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| authority.actor_name().to_string());

    match start_workflow_run(store, &def, title, stamp::now(), by) {
        Ok(run) => {
            let data = json!({ "run": run });
            state.broadcast("workflow", "run_updated", data.clone());
            HttpResponse::json(200, data)
        }
        Err(e) => HttpResponse::json(400, json!({ "error": e.to_string() })),
    }
}

fn redact_sensitive_entry(mut entry: StateEntry) -> StateEntry {
    if !entry.sensitive {
        return entry;
    }
    entry.payload = match entry.payload {
        StatePayload::Memory(mut m) => {
            m.summary = "[REDACTED]".to_string();
            m.body = "[REDACTED]".to_string();
            StatePayload::Memory(m)
        }
        StatePayload::Handoff(mut h) => {
            h.summary = "[REDACTED]".to_string();
            h.notes = Some("[REDACTED]".to_string());
            h.shipped.clear();
            h.in_flight.clear();
            h.blockers.clear();
            h.next_steps.clear();
            StatePayload::Handoff(h)
        }
        StatePayload::Runtime(mut r) => {
            r.value = json!("[REDACTED]");
            StatePayload::Runtime(r)
        }
    };
    entry
}

fn handle_get_state(store: &AnyStore, authority: &HubAuthority, req: &HttpRequest) -> HttpResponse {
    let scope = match req.query.get("scope") {
        Some(s) if !s.trim().is_empty() => match StateScope::from_wire(s.trim()) {
            Ok(sc) => Some(sc),
            Err(e) => return HttpResponse::json(400, json!({ "error": e.to_string() })),
        },
        _ => None,
    };
    let concern = match req.query.get("concern") {
        Some(c) if !c.trim().is_empty() => match StateConcern::from_wire(c.trim()) {
            Some(cn) => Some(cn),
            None => {
                return HttpResponse::json(
                    400,
                    json!({ "error": format!("unknown state concern `{c}`") }),
                );
            }
        },
        _ => None,
    };

    let entries = match store.list_state(scope.as_ref(), concern) {
        Ok(list) => list,
        Err(e) => return HttpResponse::json(500, json!({ "error": e.to_string() })),
    };

    let filtered: Vec<StateEntry> = entries
        .into_iter()
        .filter(|e| !(e.scope == StateScope::Workspace && is_reserved_hub_slug(&e.slug)))
        .map(|e| {
            if authority.is_owner() {
                e
            } else {
                redact_sensitive_entry(e)
            }
        })
        .collect();

    HttpResponse::json(200, json!({ "entries": filtered }))
}

fn is_reserved_hub_slug(slug: &str) -> bool {
    slug.starts_with("hub-pairing-")
        || slug.starts_with("hub-session-")
        || slug.starts_with("hub-node-")
        || is_internal_hosted_runtime_key(&StateScope::Workspace, StateConcern::Runtime, slug)
}

fn is_internal_hub_entry(entry: &StateEntry) -> bool {
    entry.scope == StateScope::Workspace && is_reserved_hub_slug(&entry.slug)
}

fn redact_search_hit(mut hit: StateSearchHit, is_owner: bool) -> StateSearchHit {
    if !is_owner && hit.entry.sensitive {
        hit.entry = redact_sensitive_entry(hit.entry);
        hit.snippet = "[REDACTED]".to_string();
    }
    hit
}

/// Rank hub search candidates: internal hub entries excluded before ranking,
/// full ranked count returned before `limit` truncation, sensitive hits
/// redacted for non-owners (entry and snippet) after ranking. The ranker
/// follows the store's engine: BM25 on redb, knowledge search on FerroStore.
/// A search is a read request: it never writes to the vector index, so on
/// FerroStore the vector leg covers what an earlier CLI or MCP search indexed.
fn search_state_for_hub(
    store: &AnyStore,
    entries: &[StateEntry],
    query: &str,
    scope: Option<&StateScope>,
    concern: Option<StateConcern>,
    limit: usize,
    is_owner: bool,
) -> (Vec<StateSearchHit>, usize) {
    let candidates: Vec<StateEntry> = entries
        .iter()
        .filter(|e| !is_internal_hub_entry(e))
        .cloned()
        .collect();
    let ranked =
        fl_store::rank_state_entries_read_only(store, &candidates, query, scope, concern, limit);
    let hits: Vec<StateSearchHit> = ranked
        .hits
        .into_iter()
        .map(|hit| redact_search_hit(hit, is_owner))
        .collect();
    (hits, ranked.total_hits)
}

fn handle_get_state_search(
    store: &AnyStore,
    authority: &HubAuthority,
    req: &HttpRequest,
) -> HttpResponse {
    let scope = match req.query.get("scope") {
        Some(s) if !s.trim().is_empty() => match StateScope::from_wire(s.trim()) {
            Ok(sc) => Some(sc),
            Err(e) => return HttpResponse::json(400, json!({ "error": e.to_string() })),
        },
        _ => None,
    };
    let concern = match req.query.get("concern") {
        Some(c) if !c.trim().is_empty() => match StateConcern::from_wire(c.trim()) {
            Some(cn) => Some(cn),
            None => {
                return HttpResponse::json(
                    400,
                    json!({ "error": format!("unknown state concern `{c}`") }),
                );
            }
        },
        _ => None,
    };
    let limit = match req.query.get("limit") {
        Some(s) if !s.trim().is_empty() => match s.trim().parse::<usize>() {
            Ok(n) => n.min(100),
            Err(_) => {
                return HttpResponse::json(
                    400,
                    json!({ "error": format!("invalid `limit` `{s}`; expected a non-negative integer") }),
                );
            }
        },
        _ => 10,
    };

    let query = req.query.get("q").cloned().unwrap_or_default();
    if query.trim().is_empty() {
        return HttpResponse::json(200, json!({ "query": query, "hits": [], "total_hits": 0 }));
    }

    let entries = match store.list_state(scope.as_ref(), concern) {
        Ok(list) => list,
        Err(e) => return HttpResponse::json(500, json!({ "error": e.to_string() })),
    };

    let (hits, total_hits) = search_state_for_hub(
        store,
        &entries,
        &query,
        scope.as_ref(),
        concern,
        limit,
        authority.is_owner(),
    );

    HttpResponse::json(
        200,
        json!({ "query": query, "hits": hits, "total_hits": total_hits }),
    )
}

/// Whether `root` is the directory `home` names (both resolved; a path that cannot be
/// resolved is not).
fn is_same_dir(root: &Path, home: &Path) -> bool {
    matches!(
        (fs::canonicalize(root), fs::canonicalize(home)),
        (Ok(a), Ok(b)) if a == b
    )
}

/// Whether the hub runs in the user's home directory: its `repo_root` is the effective home
/// (`home_override`, else `$HOME`; see [`crate::commands::resolve_home`]).
fn repo_root_is_home(state: &HubState) -> bool {
    crate::commands::resolve_home(state.config.home_override.as_deref())
        .is_some_and(|home| is_same_dir(&state.config.repo_root, &home))
}

fn handle_get_code_search(state: &HubState, req: &HttpRequest) -> HttpResponse {
    let kind = match req.query.get("kind") {
        Some(raw) if !raw.trim().is_empty() => match CodeSearchKind::from_wire(raw.trim()) {
            Some(k) => k,
            None => {
                return HttpResponse::json(
                    400,
                    json!({
                        "error": format!(
                            "unknown code search kind `{raw}`; expected one of: {}",
                            CodeSearchKind::wire_values()
                        )
                    }),
                );
            }
        },
        _ => CodeSearchKind::Search,
    };
    // Per-kind defaults mirror the CLI/MCP surfaces: 50 def/search,
    // 500 outline, capped at 1000; an explicit 0 stays 0.
    let default_limit = match kind {
        CodeSearchKind::Outline => 500,
        CodeSearchKind::Def | CodeSearchKind::Search => 50,
    };
    let limit = match req.query.get("limit") {
        Some(raw) if !raw.trim().is_empty() => match raw.trim().parse::<usize>() {
            Ok(n) => n.min(1000),
            Err(_) => {
                return HttpResponse::json(
                    400,
                    json!({ "error": format!("invalid `limit` `{raw}`; expected a non-negative integer") }),
                );
            }
        },
        _ => default_limit,
    };

    let query = req.query.get("q").cloned().unwrap_or_default();
    // The early answers below return no symbols but keep the shape of a search
    // body: the counted saving is 0 when this build counts, else null.
    let no_hits_counted = count_unit().map(|_| 0u64);
    // Missing/blank `q`, and an explicit `limit` of 0, return no symbols
    // and record nothing; `token_gain` is the stored ledger unchanged.
    if query.trim().is_empty() || limit == 0 {
        let Ok(store) = open_store_response(state) else {
            return store_open_failure();
        };
        return HttpResponse::json(
            200,
            json!({
                "query": query,
                "kind": kind.as_wire(),
                "symbols": [],
                "tokens_saved_this_query": 0,
                "tokens_saved_this_query_counted": no_hits_counted,
                "count_unit": count_unit(),
                "token_gain": load_token_gain(&*store),
            }),
        );
    }

    // A hub started in the home directory (a user service with no `WorkingDirectory`) has no
    // repository: the scan would walk the whole home directory on every request.
    if repo_root_is_home(state) {
        let Ok(store) = open_store_response(state) else {
            return store_open_failure();
        };
        return HttpResponse::json(
            200,
            json!({
                "query": query,
                "kind": kind.as_wire(),
                "symbols": [],
                "tokens_saved_this_query": 0,
                "tokens_saved_this_query_counted": no_hits_counted,
                "count_unit": count_unit(),
                "token_gain": load_token_gain(&*store),
                "note": "the hub runs in the home directory, which is not searched; name the repository with `[hub] repo_root` or `fl hub serve --repo-root`",
            }),
        );
    }

    let index = scan_code_index(&state.config.repo_root);
    let Ok(store) = open_store_response(state) else {
        return store_open_failure();
    };
    // A request that reads never writes the code vector index: it answers from
    // whatever a CLI or MCP search has already indexed. It searches through a
    // cached read-only handle on the sidecar (opening one costs more than the
    // search); the handle reads what a CLI search syncs afterwards.
    let (ranked, cache_cause) = state
        .code_sidecars
        .search_read_only(&store, &index, kind, &query, limit);
    if let Some(cause) = cache_cause {
        eprintln!("fl: code sidecar cache unavailable: {cause}");
    }
    // The engine's error behind a fallback goes to the operator's stderr, never
    // into the JSON body.
    if let Some(line) = ranked.unavailable_line() {
        eprintln!("{line}");
    }
    let token_gain = match record_token_gain_query(
        &*store,
        ranked.outcome.tokens_saved_this_query,
        ranked.outcome.tokens_saved_this_query_counted,
        ranked.outcome.files_indexed,
        ranked.outcome.symbols_indexed,
        stamp::now(),
        "fl",
    ) {
        Ok(gain) => gain,
        Err(e) => return HttpResponse::json(500, json!({ "error": e.to_string() })),
    };
    let mut body = json!({
        "query": query,
        "kind": kind.as_wire(),
        "symbols": ranked.outcome.symbols,
        "tokens_saved_this_query": ranked.outcome.tokens_saved_this_query,
        "tokens_saved_this_query_counted": ranked.outcome.tokens_saved_this_query_counted,
        "count_unit": ranked.outcome.count_unit(),
        "token_gain": token_gain,
    });
    ranked.annotate_json(&mut body);
    HttpResponse::json(200, body)
}

fn handle_post_state(
    store: &AnyStore,
    authority: &HubAuthority,
    req: &HttpRequest,
) -> HttpResponse {
    let raw: Value = match req.json() {
        Ok(v) => v,
        Err(e) => return HttpResponse::json(400, json!({ "error": e })),
    };
    let Some(obj) = raw.as_object() else {
        return HttpResponse::json(400, json!({ "error": "expected JSON object" }));
    };

    let scope_str = obj
        .get("scope")
        .and_then(Value::as_str)
        .unwrap_or("workspace");
    let scope = match StateScope::from_wire(scope_str) {
        Ok(s) => s,
        Err(e) => return HttpResponse::json(400, json!({ "error": e.to_string() })),
    };

    let Some(slug) = obj
        .get("slug")
        .or_else(|| obj.get("key"))
        .and_then(Value::as_str)
    else {
        return HttpResponse::json(400, json!({ "error": "missing `slug` or `key`" }));
    };

    let normalized_slug = slug.trim().to_ascii_lowercase();
    if is_reserved_hub_slug(&normalized_slug) {
        return HttpResponse::json(403, json!({ "error": "reserved internal hub slug prefix" }));
    }

    let sensitive_flag = obj.get("sensitive").and_then(Value::as_bool);
    if sensitive_flag == Some(true) && !authority.is_owner() {
        return HttpResponse::json(
            403,
            json!({ "error": "owner authority required to write sensitive state entries" }),
        );
    }

    let payload: StatePayload = if let Some(p_val) = obj.get("payload") {
        match serde_json::from_value(p_val.clone()) {
            Ok(p) => p,
            Err(e) => return HttpResponse::json(400, json!({ "error": e.to_string() })),
        }
    } else {
        let concern_str = obj
            .get("concern")
            .and_then(Value::as_str)
            .unwrap_or("runtime");
        match concern_str {
            "memory" => {
                let category = obj
                    .get("category")
                    .and_then(Value::as_str)
                    .and_then(MemoryCategory::from_wire)
                    .unwrap_or(MemoryCategory::Note);
                let basis = obj
                    .get("basis")
                    .and_then(Value::as_str)
                    .and_then(MemoryBasis::from_wire)
                    .unwrap_or(MemoryBasis::Inference);
                let summary = obj
                    .get("summary")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string();
                let body = obj
                    .get("body")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string();
                let pinned = obj.get("pinned").and_then(Value::as_bool).unwrap_or(false);
                StatePayload::Memory(MemoryEntry {
                    category,
                    basis,
                    lifecycle: MemoryLifecycle::Active,
                    superseded_by: None,
                    pinned,
                    summary,
                    body,
                })
            }
            "handoff" => {
                let summary = obj
                    .get("summary")
                    .and_then(Value::as_str)
                    .unwrap_or("Handoff")
                    .to_string();
                StatePayload::Handoff(HandoffEntry {
                    summary,
                    shipped: Vec::new(),
                    in_flight: Vec::new(),
                    blockers: Vec::new(),
                    next_steps: Vec::new(),
                    notes: obj
                        .get("notes")
                        .and_then(Value::as_str)
                        .map(ToOwned::to_owned),
                })
            }
            _ => {
                let value = obj.get("value").cloned().unwrap_or(Value::Null);
                let merge_mode = obj
                    .get("merge_mode")
                    .and_then(Value::as_str)
                    .and_then(MergeMode::from_wire)
                    .unwrap_or(MergeMode::LastWriter);
                StatePayload::Runtime(RuntimeEntry { value, merge_mode })
            }
        }
    };

    // Hosted session records feed lifecycle and durable usage history. Reserve writes to their
    // workspace runtime keys while keeping generic reads and other state concerns available.
    if scope == StateScope::Workspace
        && payload.concern() == StateConcern::Runtime
        && normalized_slug.starts_with("hosted-session-")
    {
        return HttpResponse::json(403, json!({ "error": "reserved internal hub slug prefix" }));
    }

    // Also block Peer from overwriting an already-sensitive entry.
    if !authority.is_owner()
        && let Ok(Some(existing)) = store.get_state_by_key(&scope, payload.concern(), slug)
        && (existing.sensitive || existing.ever_sensitive)
    {
        return HttpResponse::json(
            403,
            json!({ "error": "owner authority required to modify sensitive state entries" }),
        );
    }

    let sensitivity = match sensitive_flag {
        Some(true) => SensitivityPatch::SetSensitive,
        Some(false) => SensitivityPatch::ClearSensitive,
        None => SensitivityPatch::Inherit,
    };
    if fl_core::state::is_reserved_hosted_runtime_key(&scope, payload.concern(), &normalized_slug) {
        return HttpResponse::json(403, json!({ "error": "reserved internal hub slug prefix" }));
    }

    let by = obj
        .get("by")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| authority.actor_name())
        .to_string();

    match store.upsert_state(UpsertStateArgs {
        scope,
        slug: slug.to_string(),
        sensitivity,
        payload,
        at: stamp::now(),
        by,
    }) {
        Ok(entry) => HttpResponse::json(200, json!({ "entry": entry })),
        Err(e) => HttpResponse::json(400, json!({ "error": e.to_string() })),
    }
}

fn handle_post_state_checkpoint(
    state: &HubState,
    authority: &HubAuthority,
    req: &HttpRequest,
) -> HttpResponse {
    let raw: Value = if req.body.iter().all(u8::is_ascii_whitespace) {
        json!({})
    } else {
        match req.json() {
            Ok(v) => v,
            Err(e) => return HttpResponse::json(400, json!({ "error": e })),
        }
    };
    let Some(obj) = raw.as_object() else {
        return HttpResponse::json(400, json!({ "error": "expected JSON object" }));
    };
    let optional_str = |key: &str| -> Result<Option<String>, HttpResponse> {
        match obj.get(key) {
            None | Some(Value::Null) => Ok(None),
            Some(Value::String(s)) => Ok(Some(s.clone())),
            Some(_) => Err(HttpResponse::json(
                400,
                json!({ "error": format!("`{key}` must be a string") }),
            )),
        }
    };
    let scope_field = match optional_str("scope") {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let slug_field = match optional_str("slug") {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let summary_field = match optional_str("summary") {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let by_field = match optional_str("by") {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let by = by_field
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| authority.actor_name().to_string());

    // Reserved internal hub slugs, mirroring `handle_post_state` (checked
    // on the trimmed, lowercased input before slug validation).
    if let Some(raw_slug) = slug_field.as_deref() {
        let normalized = raw_slug.trim().to_ascii_lowercase();
        if is_reserved_hub_slug(&normalized) {
            return HttpResponse::json(
                403,
                json!({ "error": "reserved internal hub slug prefix" }),
            );
        }
    }

    // Validate explicit scope and slug before probing git so invalid
    // input is a 400 even when `repo_root` is not a repository. Only the
    // default scope derivation waits for the probe's top level.
    let explicit_scope = match scope_field.as_deref().filter(|s| !s.trim().is_empty()) {
        Some(raw) => match StateScope::from_wire(raw.trim()) {
            Ok(s) => Some(s),
            Err(e) => return HttpResponse::json(400, json!({ "error": e.to_string() })),
        },
        None => None,
    };

    let slug = match resolve_checkpoint_slug(slug_field.as_deref(), &by) {
        Ok(s) => s,
        Err(e) => return HttpResponse::json(400, json!({ "error": e })),
    };

    let probe = match probe_git_repo(&state.config.repo_root) {
        Ok(p) => p,
        Err(e) => return HttpResponse::json(500, json!({ "error": e })),
    };

    let scope = explicit_scope.unwrap_or_else(|| {
        probe
            .top_level
            .file_name()
            .and_then(|n| n.to_str())
            .and_then(derive_import_slug)
            .map(StateScope::Project)
            .unwrap_or(StateScope::Workspace)
    });

    let Ok(store) = open_store_response(state) else {
        return store_open_failure();
    };

    // Non-owners cannot overwrite an already-sensitive checkpoint entry.
    if !authority.is_owner()
        && let Ok(Some(existing)) = store.get_state_by_key(&scope, StateConcern::Handoff, &slug)
        && (existing.sensitive || existing.ever_sensitive)
    {
        return HttpResponse::json(
            403,
            json!({ "error": "owner authority required to modify sensitive state entries" }),
        );
    }

    match create_state_checkpoint_from_probe(
        &*store,
        &probe,
        scope,
        Some(slug.as_str()),
        summary_field.as_deref(),
        &by,
        stamp::now(),
    ) {
        Ok(report) => HttpResponse::json(
            200,
            serde_json::to_value(&report).unwrap_or_else(|_| json!({})),
        ),
        Err(e) => HttpResponse::json(500, json!({ "error": e })),
    }
}

fn handle_post_state_import_workspace(
    state: &HubState,
    authority: &HubAuthority,
    req: &HttpRequest,
) -> HttpResponse {
    if !authority.is_owner() {
        return HttpResponse::json(
            403,
            json!({ "error": "owner authority required to import workspace state" }),
        );
    }
    let raw: Value = if req.body.iter().all(u8::is_ascii_whitespace) {
        json!({})
    } else {
        match req.json() {
            Ok(v) => v,
            Err(e) => return HttpResponse::json(400, json!({ "error": e })),
        }
    };
    let Some(obj) = raw.as_object() else {
        return HttpResponse::json(400, json!({ "error": "expected JSON object" }));
    };
    let optional_str = |key: &str| -> Result<Option<String>, HttpResponse> {
        match obj.get(key) {
            None | Some(Value::Null) => Ok(None),
            Some(Value::String(s)) => Ok(Some(s.clone())),
            Some(_) => Err(HttpResponse::json(
                400,
                json!({ "error": format!("`{key}` must be a string") }),
            )),
        }
    };
    let workspace_root = match optional_str("workspace_root") {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let by_field = match optional_str("by") {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let root = workspace_root
        .filter(|s| !s.trim().is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| resolve_workspace_root(&state.config.repo_root));
    let by = by_field
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| authority.actor_name().to_string());
    let scan = scan_workspace_import(&root, &by, stamp::now());
    let Ok(store) = open_store_response(state) else {
        return store_open_failure();
    };
    let report = apply_workspace_import(&*store, scan.upserts, scan.skipped);
    HttpResponse::json(
        200,
        json!({
            "imported_memories": report.imported_memories,
            "imported_handoffs": report.imported_handoffs,
            "scopes": report.scopes,
        }),
    )
}

/// `GET /api/v1/stats?summary=1`: totals across every project; on the ferro engine no row is
/// handed to the hub, though the engine still scans the tables. `source` is `columnar` only when every figure came from the engine's columnar scan.
fn handle_get_stats_summary(store: &AnyStore) -> HttpResponse {
    let totals = fl_store::attempt_totals(store, None)
        .and_then(|(a, sa)| fl_store::gate_run_totals(store, None).map(|(g, sg)| (a, sa, g, sg)));
    let (attempts, attempts_source, runs, runs_source) = match totals {
        Ok(t) => t,
        Err(e) => return HttpResponse::json(500, json!({ "error": e.to_string() })),
    };
    let source = if attempts_source == fl_store::TotalsSource::Columnar
        && runs_source == fl_store::TotalsSource::Columnar
    {
        fl_store::TotalsSource::Columnar
    } else {
        fl_store::TotalsSource::Rows
    };
    HttpResponse::json(
        200,
        json!({
            "attempts": attempts.count,
            "wall_clock_ms": attempts.duration_ms,
            "tokens_in": attempts.tokens_in,
            "tokens_out": attempts.tokens_out,
            "cost_usd_micros": attempts.cost_usd_micros,
            "gate_runs": {
                "pass": runs.pass,
                "fail": runs.fail,
                "error": runs.error,
            },
            "source": source.as_str(),
        }),
    )
}

/// `GET /api/v1/stats`: the full report. Only the literal `summary=1` selects the totals-only
/// response of [`handle_get_stats_summary`]; any other value, `summary=0` included, gives this
/// default response.
fn handle_get_stats(store: &AnyStore, req: &HttpRequest) -> HttpResponse {
    if matches!(req.query.get("summary").map(String::as_str), Some("1")) {
        return handle_get_stats_summary(store);
    }
    let projects = match store.list_projects() {
        Ok(p) => p,
        Err(e) => return HttpResponse::json(500, json!({ "error": e.to_string() })),
    };

    let mut all_attempts = Vec::new();
    let mut all_transitions = Vec::new();
    let mut all_gate_runs: Vec<GateRun> = Vec::new();

    for proj in &projects {
        if let Ok(att) = store.attempts(&proj.id) {
            all_attempts.extend(att);
        }
        if let Ok(tr) = store.list_transitions(&proj.id) {
            let mut gate_ids: BTreeSet<GateId> = BTreeSet::new();
            for t in &tr {
                for g in &t.gates {
                    gate_ids.insert(g.clone());
                }
            }
            for gid in gate_ids {
                if let Ok(runs) = store.gate_runs(&gid) {
                    all_gate_runs.extend(runs);
                }
            }
            all_transitions.extend(tr);
        }
    }

    let mut by_status: BTreeMap<String, u64> = BTreeMap::new();
    let mut by_adapter: BTreeMap<String, Value> = BTreeMap::new();
    let mut wall_clock_ms = 0u64;
    let mut tokens_in = 0u64;
    let mut tokens_out = 0u64;
    let mut cost_usd_micros = 0u64;
    let mut zero_cost_attempts = 0u64;

    #[derive(Default)]
    struct AdapterAcc {
        attempts: u64,
        completed: u64,
        duration_ms: u64,
        tokens_in: u64,
        tokens_out: u64,
        cost_usd_micros: u64,
    }
    let mut adapter_map: BTreeMap<String, AdapterAcc> = BTreeMap::new();

    for a in &all_attempts {
        *by_status.entry(a.status.as_wire().to_string()).or_default() += 1;
        wall_clock_ms = wall_clock_ms.saturating_add(a.duration_ms);
        tokens_in = tokens_in.saturating_add(a.tokens_in);
        tokens_out = tokens_out.saturating_add(a.tokens_out);
        cost_usd_micros = cost_usd_micros.saturating_add(a.cost_usd_micros);
        if a.status != AttemptStatus::Refused && a.cost_usd_micros == 0 {
            zero_cost_attempts += 1;
        }
        let acc = adapter_map.entry(a.adapter.clone()).or_default();
        acc.attempts += 1;
        if a.status == AttemptStatus::Completed {
            acc.completed += 1;
        }
        acc.duration_ms = acc.duration_ms.saturating_add(a.duration_ms);
        acc.tokens_in = acc.tokens_in.saturating_add(a.tokens_in);
        acc.tokens_out = acc.tokens_out.saturating_add(a.tokens_out);
        acc.cost_usd_micros = acc.cost_usd_micros.saturating_add(a.cost_usd_micros);
    }

    for (k, v) in adapter_map {
        by_adapter.insert(
            k,
            json!({
                "attempts": v.attempts,
                "completed": v.completed,
                "duration_ms": v.duration_ms,
                "tokens_in": v.tokens_in,
                "tokens_out": v.tokens_out,
                "cost_usd_micros": v.cost_usd_micros,
            }),
        );
    }

    let regret_audit = audit_transition_regret(&all_transitions, &all_gate_runs);

    HttpResponse::json(
        200,
        json!({
            "attempts": all_attempts.len(),
            "by_status": by_status,
            "wall_clock_ms": wall_clock_ms,
            "tokens_in": tokens_in,
            "tokens_out": tokens_out,
            "cost_usd_micros": cost_usd_micros,
            "zero_cost_attempts": zero_cost_attempts,
            "by_adapter": by_adapter,
            "regret_audit": regret_audit,
            "token_gain": load_token_gain(store),
        }),
    )
}

fn handle_get_architecture(state: &HubState, req: &HttpRequest) -> HttpResponse {
    let rel_path = req
        .query
        .get("path")
        .map(String::as_str)
        .unwrap_or(DEFAULT_ARCH_MANIFEST_PATH);
    if Path::new(rel_path).is_absolute() || has_path_traversal(rel_path, rel_path) {
        return HttpResponse::json(
            400,
            json!({ "error": "invalid architecture manifest path" }),
        );
    }
    let manifest_path = state.config.repo_root.join(rel_path);
    if !manifest_path.is_file() {
        return HttpResponse::json(
            200,
            json!({
                "model": null,
                "likec4_dsl": null,
                "conformance": null,
            }),
        );
    }

    let raw = match fs::read_to_string(&manifest_path) {
        Ok(r) => r,
        Err(e) => return HttpResponse::json(500, json!({ "error": e.to_string() })),
    };

    let model: ArchitectureModel = if raw.trim_start().starts_with('{') {
        match serde_json::from_str(&raw) {
            Ok(m) => m,
            Err(e) => return HttpResponse::json(400, json!({ "error": e.to_string() })),
        }
    } else {
        match toml::from_str(&raw) {
            Ok(m) => m,
            Err(e) => return HttpResponse::json(400, json!({ "error": e.to_string() })),
        }
    };

    if let Err(e) = validate_architecture_model(&model) {
        return HttpResponse::json(400, json!({ "error": e.to_string() }));
    }

    let likec4_dsl = export_likec4_dsl(&model).ok();
    let conformance = scan_cargo_architecture_conformance(&state.config.repo_root, &model).ok();

    HttpResponse::json(
        200,
        json!({
            "model": model,
            "likec4_dsl": likec4_dsl,
            "conformance": conformance,
        }),
    )
}

fn attachments_dir(state: &HubState) -> PathBuf {
    crate::attachments::attachments_dir(state)
}

const MAX_ARTIFACT_PREVIEW_BYTES: u64 = 16 * 1024 * 1024;

pub(crate) fn percent_encode_query_value(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 16);
    for b in input.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~' | b'/') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn classify_artifact_kind(path: &Path) -> &'static str {
    match path
        .extension()
        .and_then(|s| s.to_str())
        .map(|s| s.to_ascii_lowercase())
        .as_deref()
    {
        Some("md" | "markdown" | "mdx") => "markdown",
        Some("mmd" | "mermaid") => "mermaid",
        Some("svg") => "svg",
        Some("png" | "jpg" | "jpeg" | "webp" | "gif" | "bmp" | "ico") => "image",
        Some("pdf") => "pdf",
        Some(
            "rs" | "ts" | "tsx" | "js" | "jsx" | "mjs" | "cjs" | "py" | "toml" | "json" | "jsonl"
            | "yaml" | "yml" | "css" | "html" | "htm" | "sh" | "bash" | "zsh" | "sql" | "c" | "cc"
            | "cpp" | "h" | "hpp" | "go" | "java" | "kt" | "swift" | "txt" | "log" | "c4" | "xml"
            | "csv" | "lock",
        ) => "code",
        _ => "binary",
    }
}

pub(crate) fn is_forbidden_artifact_path(path: &Path) -> bool {
    let comps: Vec<std::path::Component<'_>> = path.components().collect();
    if comps
        .iter()
        .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return true;
    }
    let mut in_fl_attachments = false;
    for (idx, comp) in comps.iter().enumerate() {
        if let std::path::Component::Normal(os) = comp {
            let seg = os.to_string_lossy().to_ascii_lowercase();
            let next_is_attachments = comps
                .get(idx + 1)
                .and_then(|next| match next {
                    std::path::Component::Normal(n) => {
                        Some(n.to_string_lossy().to_ascii_lowercase())
                    }
                    _ => None,
                })
                .is_some_and(|n| n == "attachments");
            if seg == ".fl" && next_is_attachments {
                in_fl_attachments = true;
                continue;
            }
            if seg == ".git"
                || seg == ".fl"
                || seg == "secrets"
                || seg == ".env"
                || seg.starts_with(".env.")
                || seg == "vault.age"
                || seg == "vault.enc"
                || seg == "vault.json"
                || seg == "vault.key"
                || seg == "gate-audit.jsonl"
                || seg.ends_with(".redb")
                // Denied whatever the selected engine: a `.fls` is a store file.
                || seg.ends_with(".fls")
                // The empty lock file an automatic migration leaves beside a store.
                || seg.ends_with(".migrate.lock")
            {
                return true;
            }
        }
    }
    let normalized = path
        .to_string_lossy()
        .replace('\\', "/")
        .to_ascii_lowercase();
    normalized.contains("/.fl/gate/vault")
        || normalized.ends_with("/.fl/gate")
        || (normalized.contains("/.fl/") && !in_fl_attachments)
        || normalized.contains("/.git/")
        || normalized.contains("/secrets/")
}

fn allowed_artifact_roots(state: &HubState) -> Vec<PathBuf> {
    let mut candidates = Vec::new();
    candidates.push(state.config.repo_root.clone());
    candidates.push(resolve_workspace_root(&state.config.repo_root));
    candidates.push(attachments_dir(state));

    if let Ok(worktrees) = list_git_worktrees(&state.config.repo_root) {
        for wt in worktrees {
            candidates.push(PathBuf::from(wt.path));
        }
    }

    if let Some(home) = hub_home_dir(state) {
        candidates.push(antigravity_brain_root(&home));
        candidates.push(home.join(".local/share/fl/attachments"));
        if state.config.home_override.is_none() {
            candidates.push(home.join("Projects/Artificial-Humanity"));
        }
    }

    // Archived artifact copies, so previews of files whose worktree is gone still work, and the
    // artifact directories the settings name.
    candidates.extend(crate::artifact_dirs::serving_roots(state));

    let mut canonical_roots = Vec::new();
    for root in candidates {
        if let Ok(canon) = fs::canonicalize(&root)
            && !canonical_roots.contains(&canon)
        {
            canonical_roots.push(canon);
        }
    }
    canonical_roots
}

fn resolve_artifact_candidate_path(
    state: &HubState,
    raw_query_path: &str,
) -> Result<PathBuf, (u16, &'static str)> {
    let trimmed = raw_query_path.trim();
    if trimmed.is_empty() {
        return Err((400, "missing required query parameter `path`"));
    }
    if trimmed.contains('\0') {
        return Err((400, "invalid artifact path"));
    }
    let without_scheme = trimmed.strip_prefix("file://").unwrap_or(trimmed);
    let without_fragment = without_scheme
        .split('#')
        .next()
        .unwrap_or(without_scheme)
        .trim();
    if without_fragment.is_empty() {
        return Err((400, "empty artifact path"));
    }

    let candidate = if let Some(att_rel) = without_fragment.strip_prefix("/api/v1/attachments/") {
        let filename = percent_decode(att_rel.split('?').next().unwrap_or(att_rel));
        if filename.is_empty()
            || has_path_traversal(att_rel, &filename)
            || filename.contains('/')
            || filename.contains('\\')
        {
            return Err((400, "invalid attachment filename"));
        }
        attachments_dir(state).join(filename)
    } else {
        let p = Path::new(without_fragment);
        if p.is_absolute() {
            p.to_path_buf()
        } else {
            state.config.repo_root.join(p)
        }
    };

    if is_forbidden_artifact_path(&candidate) {
        return Err((403, "access to sensitive or internal path is forbidden"));
    }

    let allowed_roots = allowed_artifact_roots(state);
    let canonical = match fs::canonicalize(&candidate) {
        Ok(c) => c,
        Err(_) => {
            // Check whether the non-existent path was attempting to escape allowed roots.
            let within_raw_root = allowed_roots.iter().any(|r| candidate.starts_with(r))
                || candidate.starts_with(&state.config.repo_root)
                || candidate.starts_with(attachments_dir(state));
            if !within_raw_root || has_path_traversal(without_fragment, without_fragment) {
                return Err((403, "artifact path outside allowed workspace roots"));
            }
            return Err((404, "artifact file not found"));
        }
    };

    if is_forbidden_artifact_path(&canonical) {
        return Err((403, "access to sensitive or internal path is forbidden"));
    }

    if !allowed_roots.iter().any(|root| canonical.starts_with(root)) {
        return Err((403, "artifact path outside allowed workspace roots"));
    }

    Ok(canonical)
}

fn handle_get_artifact_preview(state: &HubState, req: &HttpRequest) -> HttpResponse {
    let raw_path = req.query.get("path").map(String::as_str).unwrap_or("");
    let canonical = match resolve_artifact_candidate_path(state, raw_path) {
        Ok(p) => p,
        Err((status, msg)) => return HttpResponse::json(status, json!({ "error": msg })),
    };

    let meta = match fs::metadata(&canonical) {
        Ok(m) => m,
        Err(_) => return HttpResponse::json(404, json!({ "error": "artifact file not found" })),
    };
    if !meta.is_file() {
        return HttpResponse::json(404, json!({ "error": "artifact is not a regular file" }));
    }
    let size_bytes = meta.len();
    if size_bytes > MAX_ARTIFACT_PREVIEW_BYTES {
        return HttpResponse::json(
            413,
            json!({
                "error": "artifact exceeds 16 MiB preview limit",
                "size_bytes": size_bytes,
                "max_bytes": MAX_ARTIFACT_PREVIEW_BYTES,
            }),
        );
    }

    let download = req
        .query
        .get("download")
        .is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("true"));
    let mode = req
        .query
        .get("mode")
        .map(|s| s.trim().to_ascii_lowercase())
        .unwrap_or_else(|| "json".to_string());

    let filename = canonical
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("artifact")
        .to_string();
    let safe_header_name: String = filename
        .chars()
        .filter(|c| *c != '"' && *c != '\r' && *c != '\n' && *c != '\\')
        .collect();
    let kind = classify_artifact_kind(&canonical);
    let mime_type = if matches!(kind, "markdown" | "mermaid" | "code") {
        "text/plain; charset=utf-8"
    } else {
        mime_type_for_path(&canonical)
    };

    if download || mode == "raw" {
        let bytes = match fs::read(&canonical) {
            Ok(b) => b,
            Err(e) => return HttpResponse::json(500, json!({ "error": e.to_string() })),
        };
        let disposition = if download {
            format!("attachment; filename=\"{safe_header_name}\"")
        } else {
            format!("inline; filename=\"{safe_header_name}\"")
        };
        return HttpResponse::bytes(200, mime_type, bytes)
            .with_header("Content-Disposition", disposition)
            .with_header("X-Content-Type-Options", "nosniff")
            .with_header(
                "Content-Security-Policy",
                "script-src 'none'; object-src 'none'",
            );
    }

    let ext = canonical
        .extension()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    let content = if matches!(kind, "markdown" | "mermaid" | "svg" | "code") {
        fs::read(&canonical)
            .ok()
            .map(|b| String::from_utf8_lossy(&b).to_string())
    } else {
        None
    };

    let canonical_str = canonical.display().to_string();
    let encoded_path = percent_encode_query_value(&canonical_str);
    let raw_url = format!("/api/v1/artifacts/preview?path={encoded_path}&mode=raw");
    let download_url = format!("/api/v1/artifacts/preview?path={encoded_path}&download=1");

    HttpResponse::json(
        200,
        json!({
            "path": canonical_str,
            "name": filename,
            "ext": ext,
            "mime_type": mime_type,
            "size_bytes": size_bytes,
            "kind": kind,
            "content": content,
            "raw_url": raw_url,
            "download_url": download_url,
        }),
    )
}

/// Most artifacts one list call returns.
const MAX_ARTIFACT_LIST_ITEMS: usize = 50;

/// The hub's home directory: the configured override, else `$HOME`.
pub(crate) fn hub_home_dir(state: &HubState) -> Option<PathBuf> {
    state
        .config
        .home_override
        .clone()
        .or_else(|| std::env::var_os("HOME").map(PathBuf::from))
}

/// Data root of the artifact registry and its managed copies: the system artifacts directory.
fn artifacts_root(state: &HubState) -> PathBuf {
    crate::artifact_dirs::effective_system_dir(state)
}

/// Files a session's brain dir and transcript point at. Not yet vetted against the allowed roots.
fn discover_session_artifact_candidates(
    state: &HubState,
    session_id: &str,
    canonical_session_id: &str,
) -> Vec<PathBuf> {
    let snap = load_discovery_snapshot(state);
    discover_session_artifact_candidates_from_snapshot(
        state,
        &snap,
        session_id,
        canonical_session_id,
    )
}

fn discover_session_artifact_candidates_from_snapshot(
    state: &HubState,
    snap: &DiscoveryStoreSnapshot,
    session_id: &str,
    canonical_session_id: &str,
) -> Vec<PathBuf> {
    let mut candidate_paths: Vec<PathBuf> = Vec::new();
    if let Some(home) = hub_home_dir(state) {
        for candidate_id in [session_id, canonical_session_id] {
            if candidate_id.is_empty()
                || candidate_id.contains('/')
                || candidate_id.contains('\\')
                || candidate_id.contains("..")
                || candidate_id.contains('\0')
            {
                continue;
            }
            let brain_dir = antigravity_brain_root(&home).join(candidate_id);
            if brain_dir.is_dir()
                && let Ok(entries) = fs::read_dir(&brain_dir)
            {
                for entry in entries.flatten() {
                    let p = entry.path();
                    if p.is_file() {
                        candidate_paths.push(p);
                    }
                }
            }
        }
    }

    let turns = read_transcript_from_route_files(session_id, snap, state.route_files());
    for turn in turns.iter().rev().take(60) {
        let mut remainder = turn.content.as_str();
        while let Some(pos) = remainder.find("file:///") {
            let valid_prefix = pos == 0
                || remainder[..pos].chars().next_back().is_some_and(|c| {
                    c.is_whitespace() || matches!(c, '(' | '<' | '"' | '\'' | '`')
                });
            let after = &remainder[pos + "file:///".len()..];
            let end = after
                .find(|c: char| {
                    c.is_whitespace() || matches!(c, ')' | ']' | '>' | '"' | '\'' | '`')
                })
                .unwrap_or(after.len());
            if valid_prefix {
                let raw_target = &after[..end];
                let clean = raw_target
                    .trim_end_matches(['.', ',', ';'])
                    .split('#')
                    .next()
                    .unwrap_or(raw_target);
                if !clean.is_empty() {
                    candidate_paths.push(PathBuf::from(format!("/{clean}")));
                }
            }
            remainder = &after[end..];
        }
    }
    candidate_paths
}

fn discover_attachment_candidates(state: &HubState) -> Vec<PathBuf> {
    let mut candidate_paths = Vec::new();
    let att_dir = attachments_dir(state);
    if att_dir.is_dir()
        && let Ok(entries) = fs::read_dir(&att_dir)
    {
        for entry in entries.flatten() {
            let p = entry.path();
            if p.is_file() {
                candidate_paths.push(p);
            }
        }
    }
    candidate_paths
}

/// The canonical path and metadata of `cand`, when it is a regular file the hub may serve as an
/// artifact: not forbidden, inside an allowed root, within the preview size cap.
fn vet_artifact_file(allowed_roots: &[PathBuf], cand: &Path) -> Option<(PathBuf, fs::Metadata)> {
    if is_forbidden_artifact_path(cand) {
        return None;
    }
    let canon = fs::canonicalize(cand).ok()?;
    if is_forbidden_artifact_path(&canon) || !allowed_roots.iter().any(|r| canon.starts_with(r)) {
        return None;
    }
    let meta = fs::metadata(&canon).ok()?;
    (meta.is_file() && meta.len() <= MAX_ARTIFACT_PREVIEW_BYTES).then_some((canon, meta))
}

fn artifact_name_and_ext(canon: &Path) -> (String, String) {
    let name = canon
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("artifact")
        .to_string();
    let ext = canon
        .extension()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    (name, ext)
}

fn artifact_entry(canon: &Path, size_bytes: u64, session_id: Option<&str>) -> ArtifactEntry {
    let (name, ext) = artifact_name_and_ext(canon);
    let path = canon.display().to_string();
    ArtifactEntry {
        path: path.clone(),
        canonical_path: path,
        managed_path: None,
        name,
        ext,
        kind: classify_artifact_kind(canon).to_string(),
        size_bytes,
        session_id: session_id.map(str::to_string),
        status: artifacts::STATUS_LIVE.to_string(),
        updated_at_ms: artifacts::now_ms(),
        versions: Vec::new(),
    }
}

fn live_artifact_item(canon: &Path, size_bytes: u64) -> Value {
    let (name, ext) = artifact_name_and_ext(canon);
    json!({
        "path": canon.display().to_string(),
        "name": name,
        "ext": ext,
        "kind": classify_artifact_kind(canon),
        "size_bytes": size_bytes,
        "status": artifacts::STATUS_LIVE,
    })
}

/// An entry whose original is gone, served from its managed copy.
fn archived_artifact_item(entry: &ArtifactEntry) -> Option<Value> {
    let managed = entry.managed_path.as_deref()?;
    let size_bytes = fs::metadata(managed)
        .map(|m| m.len())
        .unwrap_or(entry.size_bytes);
    Some(json!({
        "path": managed,
        "original_path": entry.canonical_path,
        "name": entry.name,
        "ext": entry.ext,
        "kind": entry.kind,
        "size_bytes": size_bytes,
        "status": artifacts::STATUS_ARCHIVED,
    }))
}

fn handle_get_artifacts_list(state: &HubState, req: &HttpRequest) -> HttpResponse {
    let session_id = req
        .query
        .get("session_id")
        .map(|s| s.trim())
        .filter(|s| !s.is_empty());
    let canonical_session_id = session_id.map(|raw| resolve_session_target(state, raw).0);

    let mut candidate_paths: Vec<PathBuf> = Vec::new();
    if let (Some(raw), Some(canonical)) = (session_id, canonical_session_id.as_deref()) {
        candidate_paths.extend(discover_session_artifact_candidates(state, raw, canonical));
    }
    candidate_paths.extend(discover_attachment_candidates(state));

    let allowed_roots = allowed_artifact_roots(state);
    let mut live: Vec<(PathBuf, u64)> = Vec::new();
    let mut seen = BTreeSet::new();
    for cand in candidate_paths {
        let Some((canon, meta)) = vet_artifact_file(&allowed_roots, &cand) else {
            continue;
        };
        if !seen.insert(canon.clone()) {
            continue;
        }
        live.push((canon, meta.len()));
        if live.len() >= MAX_ARTIFACT_LIST_ITEMS {
            break;
        }
    }
    let mut items: Vec<Value> = live
        .iter()
        .map(|(canon, size)| live_artifact_item(canon, *size))
        .collect();

    let root = artifacts_root(state);
    let session_ids: Option<Vec<&str>> = session_id.map(|raw| {
        let mut ids = vec![raw];
        if let Some(canonical) = canonical_session_id.as_deref()
            && canonical != raw
        {
            ids.push(canonical);
        }
        ids
    });
    // Files in the shared attachments dir belong to no session.
    let attachments = fs::canonicalize(attachments_dir(state)).ok();
    let (outcome, registry_entries) = artifacts::with_registry(&root, |registry| {
        for (canon, size) in &live {
            let shared = attachments.as_ref().is_some_and(|a| canon.starts_with(a));
            let tag = if shared {
                None
            } else {
                canonical_session_id.as_deref()
            };
            registry.upsert(artifact_entry(canon, *size, tag));
        }
        let outcome = registry.reconcile(&artifacts::managed_dir(&root), session_ids.as_deref());
        (outcome, registry.entries.len())
    });
    let live_paths: Vec<PathBuf> = live.iter().map(|(p, _)| p.clone()).collect();
    let pruned_count = outcome.pruned;
    record_artifact_versions(state, &root, &live_paths);
    for entry in &outcome.archived {
        if items.len() >= MAX_ARTIFACT_LIST_ITEMS {
            break;
        }
        items.extend(archived_artifact_item(entry));
    }

    // Measured last, after the snapshots this call recorded.
    let storage = artifacts::storage_summary(&artifacts_root(state), registry_entries);
    HttpResponse::json(
        200,
        json!({ "artifacts": items, "pruned_count": pruned_count, "storage": storage }),
    )
}

/// Record the current content of each live artifact as a revision when it changed. Failures
/// (a file that vanished, grew past the cap, or no longer passes vetting) are skipped.
fn record_artifact_versions(state: &HubState, root: &Path, files: &[PathBuf]) {
    let still_vetted = artifact_still_vetted(state);
    for canon in files {
        let _ = artifacts::record_version(root, canon, &still_vetted);
    }
}

/// The vetting `record_version` runs again on the path it opened.
fn artifact_still_vetted(state: &HubState) -> impl Fn(&Path) -> bool {
    let allowed_roots = allowed_artifact_roots(state);
    move |resolved: &Path| {
        vet_artifact_file(&allowed_roots, resolved).is_some_and(|(canon, _)| canon == resolved)
    }
}

/// `GET /api/v1/artifacts/versions?path=` (Track E): the recorded revisions of one artifact,
/// oldest first. A live file of a type the artifact store keeps is registered and its current
/// content recorded first, so history exists even when the artifact was never listed. The
/// registration happens only once the file passes vetting, and the registry and the stored
/// snapshots are capped (see `artifacts::MAX_REGISTRY_ENTRIES`): past the cap the route answers
/// 507 instead of registering.
fn handle_get_artifact_versions(state: &HubState, req: &HttpRequest) -> HttpResponse {
    let raw_path = req.query.get("path").map(String::as_str).unwrap_or("");
    let canonical = match resolve_artifact_candidate_path(state, raw_path) {
        Ok(p) => p,
        Err((status, msg)) => return HttpResponse::json(status, json!({ "error": msg })),
    };
    let meta = match fs::metadata(&canonical) {
        Ok(m) if m.is_file() => m,
        _ => return HttpResponse::json(404, json!({ "error": "artifact file not found" })),
    };
    let root = artifacts_root(state);
    let canon_str = canonical.display().to_string();
    let managed_copy =
        fs::canonicalize(artifacts::managed_dir(&root)).is_ok_and(|dir| canonical.starts_with(dir));
    if !managed_copy {
        let registered = artifacts::with_registry(&root, |reg| {
            reg.entries.iter().any(|e| e.canonical_path == canon_str)
        });
        let still_vetted = artifact_still_vetted(state);
        if registered {
            let _ = artifacts::record_version(&root, &canonical, &still_vetted);
        } else if !artifacts::has_archive_ext(&canonical) {
            return HttpResponse::json(
                415,
                json!({ "error": "artifacts of this type have no version history" }),
            );
        } else if let Err(err) = artifacts::register_and_record_version(
            &root,
            &canonical,
            artifact_entry(&canonical, meta.len(), None),
            &still_vetted,
        ) && err.kind() == std::io::ErrorKind::QuotaExceeded
        {
            return HttpResponse::json(507, json!({ "error": err.to_string() }));
        }
    }
    let versions = artifacts::with_registry(&root, |reg| {
        reg.find_for_path(&canonical)
            .map(|e| e.versions.clone())
            .unwrap_or_default()
    });
    let latest = versions.last().map(|v| v.version);
    let rows: Vec<Value> = versions
        .iter()
        .map(|v| {
            json!({
                "version": v.version,
                "sha256": v.sha256,
                "size_bytes": v.size_bytes,
                "recorded_at_ms": v.recorded_at_ms,
                "is_current": Some(v.version) == latest,
                "has_content": v.snapshot_path.is_some(),
            })
        })
        .collect();
    HttpResponse::json(
        200,
        json!({ "ok": true, "path": canon_str, "versions": rows }),
    )
}

/// `GET /api/v1/artifacts/version-raw?path=&version=` (Track E): the stored bytes of one
/// revision. The path is vetted like every artifact path; the snapshot is read only from the
/// hub's versions directory and within the archive size cap.
fn handle_get_artifact_version_raw(state: &HubState, req: &HttpRequest) -> HttpResponse {
    let raw_path = req.query.get("path").map(String::as_str).unwrap_or("");
    let canonical = match resolve_artifact_candidate_path(state, raw_path) {
        Ok(p) => p,
        Err((status, msg)) => return HttpResponse::json(status, json!({ "error": msg })),
    };
    let version = match req
        .query
        .get("version")
        .and_then(|v| v.trim().parse::<u32>().ok())
        .filter(|v| *v >= 1)
    {
        Some(v) => v,
        None => {
            return HttpResponse::json(
                400,
                json!({ "error": "missing or invalid query parameter `version`" }),
            );
        }
    };
    let root = artifacts_root(state);
    let entry = artifacts::with_registry(&root, |reg| reg.find_for_path(&canonical).cloned());
    let Some(entry) = entry else {
        return HttpResponse::json(404, json!({ "error": "version not found" }));
    };
    match artifacts::read_version_bytes(&root, &entry, version) {
        Ok(bytes) => {
            let mime = match mime_type_for_path(&canonical) {
                // Never serve a recorded revision as active content.
                "text/html; charset=utf-8" | "application/javascript; charset=utf-8" => {
                    "text/plain; charset=utf-8"
                }
                other => other,
            };
            HttpResponse::bytes(200, mime, bytes)
                .with_header("X-Content-Type-Options", "nosniff")
                .with_header(
                    "Content-Security-Policy",
                    "script-src 'none'; object-src 'none'",
                )
        }
        Err(msg) => {
            let status = if msg.contains("exceeds") { 413 } else { 404 };
            HttpResponse::json(status, json!({ "error": msg }))
        }
    }
}

/// `GET /api/v1/artifacts/office-preview?path=` (Track E): a structured preview of a `.docx`,
/// `.xlsx` or `.pptx`, read by the bounded in-process ZIP/XML reader in `artifacts.rs`.
fn handle_get_artifact_office_preview(state: &HubState, req: &HttpRequest) -> HttpResponse {
    let raw_path = req.query.get("path").map(String::as_str).unwrap_or("");
    let canonical = match resolve_artifact_candidate_path(state, raw_path) {
        Ok(p) => p,
        Err((status, msg)) => return HttpResponse::json(status, json!({ "error": msg })),
    };
    let ext = canonical
        .extension()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    if !matches!(ext.as_str(), "docx" | "xlsx" | "pptx") {
        return HttpResponse::json(
            400,
            json!({ "error": "office preview supports only .docx, .xlsx and .pptx files" }),
        );
    }
    let meta = match fs::metadata(&canonical) {
        Ok(m) if m.is_file() => m,
        _ => return HttpResponse::json(404, json!({ "error": "artifact file not found" })),
    };
    if meta.len() > MAX_ARTIFACT_PREVIEW_BYTES {
        return HttpResponse::json(
            413,
            json!({
                "error": "artifact exceeds 16 MiB preview limit",
                "size_bytes": meta.len(),
                "max_bytes": MAX_ARTIFACT_PREVIEW_BYTES,
            }),
        );
    }
    let bytes = match fs::read(&canonical) {
        Ok(b) => b,
        Err(e) => return HttpResponse::json(500, json!({ "error": e.to_string() })),
    };
    match artifacts::office_preview(&ext, &bytes) {
        Ok(preview) => HttpResponse::json(
            200,
            json!({
                "ok": true,
                "path": canonical.display().to_string(),
                "name": canonical.file_name().and_then(|n| n.to_str()).unwrap_or("artifact"),
                "ext": ext,
                "size_bytes": meta.len(),
                "preview": preview,
            }),
        ),
        Err(err) => HttpResponse::json(422, json!({ "error": err.to_string() })),
    }
}

/// What `preserve_artifacts` archives.
struct ArtifactPreservation {
    /// Files to register and archive (each still vetted).
    candidates: Vec<PathBuf>,
    /// Canonical dirs the files must sit in. Empty means no location limit.
    scope: Vec<PathBuf>,
    /// Session recorded on newly registered files.
    session_tag: Option<String>,
    /// Session ids whose tracked registry entries are archived too (all when empty). Tracked
    /// entries are archived only when `scope` is set.
    session_ids: Vec<String>,
}

/// Most files one `preserve_artifacts` call copies.
const MAX_PRESERVE_TARGETS: usize = 200;

/// Copy the plan's user-facing files into the managed dir and record the copies in the registry.
/// Every file, tracked or named, is vetted again here (the registry file is only a hint), so
/// nothing forbidden, symlinked out of its scope, or outside the allowed roots is copied; the
/// copy itself refuses a symlink and vets the path it opened (see `archive_file`). The copies are
/// made outside the registry lock, which is taken once at the end. A copy that is already
/// current is not made again, and one call handles at most `MAX_PRESERVE_TARGETS` files.
/// Returns how many files now have a managed copy; failures are logged and skipped.
fn preserve_artifacts(state: &HubState, root: &Path, plan: &ArtifactPreservation) -> usize {
    let allowed_roots = allowed_artifact_roots(state);
    let wanted = |canon: &Path, size: u64| {
        (plan.scope.is_empty() || plan.scope.iter().any(|r| canon.starts_with(r)))
            && artifacts::is_archivable(canon, size)
    };

    let mut fresh: Vec<(PathBuf, u64)> = Vec::new();
    for cand in &plan.candidates {
        if fresh.len() >= MAX_PRESERVE_TARGETS {
            break;
        }
        if let Some((canon, meta)) = vet_artifact_file(&allowed_roots, cand)
            && wanted(&canon, meta.len())
            && !fresh.iter().any(|(p, _)| *p == canon)
        {
            fresh.push((canon, meta.len()));
        }
    }

    let mut targets: Vec<PathBuf> = fresh.iter().map(|(p, _)| p.clone()).collect();
    if !plan.scope.is_empty() {
        let tracked: Vec<String> = artifacts::with_registry(root, |registry| {
            registry
                .entries
                .iter()
                .filter(|e| {
                    plan.session_ids.is_empty()
                        || e.session_id
                            .as_deref()
                            .is_some_and(|sid| plan.session_ids.iter().any(|id| id == sid))
                })
                .map(|e| e.canonical_path.clone())
                .collect()
        });
        for path in tracked {
            if targets.len() >= MAX_PRESERVE_TARGETS {
                break;
            }
            if let Some((canon, meta)) = vet_artifact_file(&allowed_roots, Path::new(&path))
                && canon == Path::new(&path)
                && wanted(&canon, meta.len())
                && !targets.contains(&canon)
            {
                targets.push(canon);
            }
        }
    }

    // The vetting again, on the path the opened file resolves to.
    let still_vetted = |resolved: &Path| {
        vet_artifact_file(&allowed_roots, resolved)
            .is_some_and(|(canon, meta)| canon == resolved && wanted(&canon, meta.len()))
    };
    let mut copies: Vec<(PathBuf, PathBuf)> = Vec::new();
    for canon in targets {
        if let Some(dest) = artifacts::current_managed_copy(root, &canon) {
            copies.push((canon, dest));
            continue;
        }
        match artifacts::archive_file(root, &canon, &still_vetted) {
            Ok(dest) => copies.push((canon, dest)),
            Err(err) => eprintln!(
                "fl-hub: could not archive artifact {}: {err}",
                canon.display()
            ),
        }
    }

    artifacts::with_registry(root, |registry| {
        for (canon, size) in &fresh {
            registry.upsert(artifact_entry(canon, *size, plan.session_tag.as_deref()));
        }
        for (canon, dest) in &copies {
            let canon_str = canon.display().to_string();
            if let Some(entry) = registry
                .entries
                .iter_mut()
                .find(|e| e.canonical_path == canon_str)
            {
                let dest_str = dest.display().to_string();
                if entry.managed_path.as_deref() != Some(dest_str.as_str()) {
                    entry.managed_path = Some(dest_str);
                    entry.updated_at_ms = artifacts::now_ms();
                }
            }
        }
    });
    let archived: Vec<PathBuf> = copies.iter().map(|(canon, _)| canon.clone()).collect();
    record_artifact_versions(state, root, &archived);
    copies.len()
}

/// Canonical dirs a session's artifacts live in: its recorded cwd (none when that is gone), else
/// every git worktree other than the primary checkout.
fn session_worktree_scope(state: &HubState, cwd: Option<&str>) -> Vec<PathBuf> {
    if let Some(cwd) = cwd.map(str::trim).filter(|c| !c.is_empty()) {
        return fs::canonicalize(cwd)
            .ok()
            .filter(|c| c.is_dir())
            .into_iter()
            .collect();
    }
    let primary = fs::canonicalize(&state.config.repo_root).ok();
    list_git_worktrees(&state.config.repo_root)
        .ok()
        .into_iter()
        .flatten()
        .filter_map(|wt| fs::canonicalize(wt.path).ok())
        .filter(|p| p.is_dir() && Some(p) != primary.as_ref())
        .collect()
}

/// Copy session artifacts after lifecycle cleanup succeeds. This path leaves the source
/// worktree in place. Failures are logged and do not change the teardown result.
fn archive_session_artifacts(
    state: &HubState,
    target: &SessionTarget,
    discovered_id: &str,
    candidates: Vec<PathBuf>,
) {
    let root = artifacts_root(state);
    let scope =
        session_worktree_scope(state, target.hosted.as_ref().and_then(|h| h.cwd.as_deref()));
    if scope.is_empty() {
        return;
    }
    let mut session_ids: Vec<String> = Vec::new();
    for id in [
        target.raw_id.as_str(),
        discovered_id,
        target.session_id.as_str(),
    ] {
        if !session_ids.iter().any(|s| s == id) {
            session_ids.push(id.to_string());
        }
    }
    preserve_artifacts(
        state,
        &root,
        &ArtifactPreservation {
            candidates,
            scope,
            session_tag: Some(discovered_id.to_string()),
            session_ids,
        },
    );
}

/// The worktree a prune request names, canonical. `Ok(None)` when it does not exist (nothing to
/// copy); an error response when it is forbidden, outside the allowed roots, or not a directory.
fn resolve_prune_worktree(
    state: &HubState,
    allowed_roots: &[PathBuf],
    raw: &str,
) -> Result<Option<PathBuf>, HttpResponse> {
    let deny = |status, msg: &str| Err(HttpResponse::json(status, json!({ "error": msg })));
    if raw.contains('\0') {
        return deny(400, "invalid worktree_path");
    }
    let given = Path::new(raw);
    let candidate = if given.is_absolute() {
        given.to_path_buf()
    } else {
        state.config.repo_root.join(given)
    };
    if is_forbidden_artifact_path(&candidate) {
        return deny(403, "access to sensitive or internal path is forbidden");
    }
    let Ok(canonical) = fs::canonicalize(&candidate) else {
        // Same containment check as an existing path, so a missing path leaks nothing.
        if allowed_roots.iter().any(|r| candidate.starts_with(r))
            || candidate.starts_with(&state.config.repo_root)
        {
            return Ok(None);
        }
        return deny(403, "worktree_path outside allowed workspace roots");
    };
    if is_forbidden_artifact_path(&canonical) {
        return deny(403, "access to sensitive or internal path is forbidden");
    }
    if !allowed_roots.iter().any(|r| canonical.starts_with(r)) {
        return deny(403, "worktree_path outside allowed workspace roots");
    }
    if !canonical.is_dir() {
        return deny(400, "worktree_path is not a directory");
    }
    Ok(Some(canonical))
}

/// `POST /api/v1/artifacts/prune` (Record 29): archive the user-facing artifacts of a worktree
/// before it goes, then drop registry entries that have neither an original nor a copy. Owner
/// only. Body (all optional): `paths`, `worktree_path`, `session_id`, and the cleanup filters
/// `dry_run`, `max_age_days`, `status` (`archived` | `live` | `all`), `kinds` and
/// `prune_versions_keep`; their semantics are on [`artifacts::CleanupFilter`]. A filter that
/// removes entries or version rows runs after the archive and reconcile steps, in the same
/// registry transaction. `dry_run: true` changes nothing (no deletion, no registry write) and
/// answers with what the same call would remove. A real call archives `paths`, `worktree_path`
/// and `session_id` artifacts first, which changes what the filter removes, so a dry run cannot
/// be combined with any of them: that is a 400. `prune_versions_keep` must be at least 1 (0 is
/// a 400), because an entry with no version row would number its next revision 1 again.
///
/// Answers `ok`, `pruned_count` (entries reconcile dropped), `archived_count` and `active_count`
/// (reconcile's counts, before any filter removal), plus `dry_run`, `removed_entries` (reconcile
/// plus filter), `removed_versions` (rows), `bytes_freed` (regular files removed),
/// `failed_deletes` (files that could not be deleted: their rows are gone anyway, so each one
/// is an orphan file left in `managed/` or `versions/`; 0 in a dry run) and `storage` (see
/// [`artifacts::StorageSummary`], measured after the action).
/// Apply the `canonical_root` rule for consolidate responses.
///
/// Rule (placeholder rule): if `layout.canonical_root` is the
/// `DedicatedArtifactLayoutState::default()` placeholder
/// (`~/.local/share/fl/artifacts/`), it is not a real persisted choice, so
/// it is replaced with `artifact_dirs::effective_system_dir(state)`. A
/// stored state explicitly persisted with any other root keeps that root.
/// This needs no core existence check and is deterministic for tests.
///
/// The rule only applies pre-persist: a real consolidation persists the
/// resolved root via `fl_core::consolidate_artifact_layout`, so after a
/// POST the stored root is the (non-placeholder) resolved root and a later
/// GET returns it unchanged even if the settings (and therefore the
/// effective system dir) have since changed.
fn artifact_layout_for_response(
    state: &HubState,
    mut layout: fl_core::DedicatedArtifactLayoutState,
) -> fl_core::DedicatedArtifactLayoutState {
    if layout.canonical_root == fl_core::DedicatedArtifactLayoutState::default().canonical_root {
        layout.canonical_root = crate::artifact_dirs::effective_system_dir(state)
            .display()
            .to_string();
    }
    layout
}

/// `GET /api/v1/artifacts/consolidate` (Records #77/#186/#207): current
/// dedicated artifact layout. Any authenticated authority may read it.
/// `canonical_root` follows the placeholder rule documented on
/// [`artifact_layout_for_response`].
fn handle_get_artifacts_consolidate(state: &HubState) -> HttpResponse {
    let Ok(store) = open_store_response(state) else {
        return store_open_failure();
    };
    match fl_core::get_artifact_layout(&*store) {
        Ok(layout) => HttpResponse::json(
            200,
            serde_json::to_value(artifact_layout_for_response(state, layout)).unwrap_or(json!({})),
        ),
        Err(e) => HttpResponse::json(500, json!({ "error": e.to_string() })),
    }
}

/// `POST /api/v1/artifacts/consolidate` (Records #77/#186/#207): Owner only.
///
/// Body: `{ dry_run?: bool, retention_policy?: ArtifactRetentionPolicyConfig }`.
/// A missing `dry_run` defaults to `false`; a non-bool `dry_run` is a 400.
/// A present `retention_policy` is deserialized and validated; invalid
/// values are a 400. `dry_run: true` mutates nothing and reports the
/// scattered totals over unconsolidated origins; its response `layout`
/// reflects the supplied `retention_policy` in memory only (a later GET
/// still shows the persisted policy). `dry_run: true` reads strictly, so
/// corrupt stored state is a 500 rather than a false preview.
/// `dry_run: false` resolves `canonical_root` (the effective system dir
/// when the stored root is the `Default` placeholder, else the stored
/// root) and calls `fl_core::consolidate_artifact_layout`, which persists
/// that resolved root.
///
/// NOTE: consolidation marks the stored layout state only (every origin's
/// `consolidated` flag, plus the retention policy). Physical file migration
/// into the canonical root is a follow-up; this handler does not move files.
fn handle_post_artifacts_consolidate(
    state: &HubState,
    authority: &HubAuthority,
    req: &HttpRequest,
) -> HttpResponse {
    if !authority.is_owner() {
        return HttpResponse::json(
            403,
            json!({ "error": "only Owner authority may consolidate artifacts" }),
        );
    }
    let body = match json_object_body(req) {
        Ok(body) => body,
        Err(resp) => return resp,
    };
    let dry_run = match body.get("dry_run") {
        None | Some(Value::Null) => false,
        Some(Value::Bool(b)) => *b,
        Some(_) => {
            return HttpResponse::json(400, json!({ "error": "`dry_run` must be a boolean" }));
        }
    };
    let retention = match body.get("retention_policy") {
        None | Some(Value::Null) => None,
        Some(value) => {
            let parsed: fl_core::ArtifactRetentionPolicyConfig =
                match serde_json::from_value(value.clone()) {
                    Ok(p) => p,
                    Err(e) => {
                        return HttpResponse::json(
                            400,
                            json!({ "error": format!("invalid `retention_policy`: {e}") }),
                        );
                    }
                };
            if let Err(e) = parsed.validate() {
                return HttpResponse::json(400, json!({ "error": e.to_string() }));
            }
            Some(parsed)
        }
    };
    let Ok(store) = open_store_response(state) else {
        return store_open_failure();
    };
    if dry_run {
        let mut layout = match fl_core::get_artifact_layout_strict(&*store) {
            Ok(l) => l,
            Err(e) => return HttpResponse::json(500, json!({ "error": e.to_string() })),
        };
        let (files, bytes) = fl_core::scattered_totals(&layout);
        // In-memory only: preview the supplied retention, never persist it.
        if let Some(r) = retention {
            layout.retention_policy = r;
        }
        return HttpResponse::json(
            200,
            json!({
                "dry_run": true,
                "consolidated_files": files,
                "consolidated_bytes": bytes,
                "layout": artifact_layout_for_response(state, layout),
            }),
        );
    }
    let stored = match fl_core::get_artifact_layout_strict(&*store) {
        Ok(s) => s,
        Err(e) => return HttpResponse::json(500, json!({ "error": e.to_string() })),
    };
    let resolved_root = if stored.canonical_root
        == fl_core::DedicatedArtifactLayoutState::default().canonical_root
    {
        crate::artifact_dirs::effective_system_dir(state)
            .display()
            .to_string()
    } else {
        stored.canonical_root
    };
    match fl_core::consolidate_artifact_layout(&*store, retention, Some(resolved_root)) {
        Ok((layout, files, bytes)) => HttpResponse::json(
            200,
            json!({
                "dry_run": false,
                "consolidated_files": files,
                "consolidated_bytes": bytes,
                "layout": artifact_layout_for_response(state, layout),
            }),
        ),
        Err(e) => HttpResponse::json(500, json!({ "error": e.to_string() })),
    }
}

fn handle_post_artifacts_prune(
    state: &HubState,
    authority: &HubAuthority,
    req: &HttpRequest,
) -> HttpResponse {
    if !authority.is_owner() {
        return HttpResponse::json(
            403,
            json!({ "error": "only Owner authority may prune artifacts" }),
        );
    }
    let body = match json_object_body(req) {
        Ok(body) => body,
        Err(resp) => return resp,
    };
    let paths: Vec<String> = match body.get("paths") {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::Array(items)) => match json_string_items("paths", items) {
            Ok(paths) => paths,
            Err(e) => return HttpResponse::json(400, json!({ "error": e })),
        },
        Some(_) => {
            return HttpResponse::json(
                400,
                json!({ "error": "`paths` must be an array of strings" }),
            );
        }
    };
    let worktree_raw = match json_string(&body, "worktree_path") {
        Ok(v) => v.trim().to_string(),
        Err(e) => return HttpResponse::json(400, json!({ "error": e })),
    };
    let session_raw = match json_string(&body, "session_id") {
        Ok(v) => v.trim().to_string(),
        Err(e) => return HttpResponse::json(400, json!({ "error": e })),
    };
    let (filter, dry_run) = match parse_cleanup_filter(&body) {
        Ok(parsed) => parsed,
        Err(e) => return HttpResponse::json(400, json!({ "error": e })),
    };
    if dry_run && (!paths.is_empty() || !worktree_raw.is_empty() || !session_raw.is_empty()) {
        return HttpResponse::json(
            400,
            json!({ "error": "a dry run cannot be combined with paths, worktree_path or \
                session_id, because archiving them changes what a real run removes" }),
        );
    }
    let root = artifacts_root(state);

    let allowed_roots = allowed_artifact_roots(state);
    let mut scope: Vec<PathBuf> = Vec::new();
    // A worktree that was named but is gone gives no scope, and an empty scope would let `paths`
    // be archived from anywhere, so nothing is archived then (the prune below still runs).
    let mut worktree_missing = false;
    if !worktree_raw.is_empty() {
        match resolve_prune_worktree(state, &allowed_roots, &worktree_raw) {
            Ok(Some(found)) => scope.push(found),
            Ok(None) => worktree_missing = true,
            Err(resp) => return resp,
        }
    }

    // Named paths take the same checks as a preview. A missing file is skipped: it is what the
    // prune below is for.
    let mut candidates: Vec<PathBuf> = Vec::new();
    for raw in &paths {
        match resolve_artifact_candidate_path(state, raw) {
            Ok(canon) => candidates.push(canon),
            Err((404, _)) => {}
            Err((status, msg)) => return HttpResponse::json(status, json!({ "error": msg })),
        }
    }

    // Resolve before taking the store guard: discovery opens the store itself.
    let mut session_ids: Vec<String> = Vec::new();
    let mut session_tag = None;
    if !session_raw.is_empty() {
        let (canonical, _) = resolve_session_target(state, &session_raw);
        let mut cwd: Option<String> = None;
        if scope.is_empty()
            && let Ok(store) = open_store_response(state)
        {
            cwd = lifecycle::find_hosted_session(&*store, &[&session_raw, &canonical])
                .ok()
                .flatten()
                .and_then(|rec| rec.cwd);
        }
        // A cwd the Owner did not name is used only when it passes the same checks.
        if let Some(cwd) = cwd
            && let Ok(Some(found)) = resolve_prune_worktree(state, &allowed_roots, cwd.trim())
        {
            scope.push(found);
        }
        if !scope.is_empty() {
            candidates.extend(discover_session_artifact_candidates(
                state,
                &session_raw,
                &canonical,
            ));
        }
        session_ids.push(session_raw.clone());
        if canonical != session_raw {
            session_ids.push(canonical.clone());
        }
        session_tag = Some(canonical);
    }

    if !worktree_missing && !dry_run {
        preserve_artifacts(
            state,
            &root,
            &ArtifactPreservation {
                candidates,
                scope,
                session_tag,
                session_ids,
            },
        );
    }
    let report = artifacts::run_cleanup(&root, &filter, dry_run);
    let outcome = &report.reconciled;
    let storage = artifacts::storage_summary(&root, report.registry_entries);
    HttpResponse::json(
        200,
        json!({
            "ok": true,
            "pruned_count": outcome.pruned,
            "archived_count": outcome.archived.len(),
            "active_count": outcome.live,
            "dry_run": dry_run,
            "removed_entries": report.totals.removed_entries,
            "removed_versions": report.totals.removed_versions,
            "bytes_freed": report.totals.bytes_freed,
            "failed_deletes": report.totals.failed_deletes,
            "storage": storage,
        }),
    )
}

/// An optional non-negative integer field; `null` is the same as absent.
fn json_optional_u64(body: &Value, key: &str) -> Result<Option<u64>, String> {
    match body.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(v) => v
            .as_u64()
            .map(Some)
            .ok_or_else(|| format!("`{key}` must be a non-negative integer")),
    }
}

/// The cleanup filters of a prune body, and `dry_run`. Any wrong type or unknown value is an
/// error message for a 400.
fn parse_cleanup_filter(body: &Value) -> Result<(artifacts::CleanupFilter, bool), String> {
    let dry_run = match body.get("dry_run") {
        None | Some(Value::Null) => false,
        Some(Value::Bool(b)) => *b,
        Some(_) => return Err("`dry_run` must be a boolean".to_string()),
    };
    let status = match body.get("status") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => Some(match s.as_str() {
            "archived" => artifacts::StatusFilter::Archived,
            "live" => artifacts::StatusFilter::Live,
            "all" => artifacts::StatusFilter::All,
            _ => return Err("`status` must be one of: archived, live, all".to_string()),
        }),
        Some(_) => return Err("`status` must be a string".to_string()),
    };
    let kinds = match body.get("kinds") {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::Array(items)) => {
            let mut kinds = Vec::with_capacity(items.len());
            for kind in json_string_items("kinds", items)? {
                let kind = kind.to_lowercase();
                if !artifacts::ARTIFACT_KINDS.contains(&kind.as_str()) {
                    return Err(format!(
                        "unknown kind `{kind}`; valid kinds: {}",
                        artifacts::ARTIFACT_KINDS.join(", ")
                    ));
                }
                kinds.push(kind);
            }
            kinds
        }
        Some(_) => return Err("`kinds` must be an array of strings".to_string()),
    };
    let prune_versions_keep = json_optional_u64(body, "prune_versions_keep")?
        .map(|n| match usize::try_from(n) {
            Ok(0) => Err(
                "`prune_versions_keep` must be >= 1 (an entry that kept no version \
                would renumber its next revision 1; remove entries with a status, kinds or \
                max_age_days filter instead)"
                    .to_string(),
            ),
            Ok(n) => Ok(n),
            Err(_) => Err("`prune_versions_keep` must be a non-negative integer".to_string()),
        })
        .transpose()?;
    Ok((
        artifacts::CleanupFilter {
            max_age_days: json_optional_u64(body, "max_age_days")?,
            status,
            kinds,
            prune_versions_keep,
        },
        dry_run,
    ))
}

/// `GET /api/v1/settings` (Record 4): the saved settings, or the defaults.
fn handle_get_settings(state: &HubState) -> HttpResponse {
    let stored =
        hub_home_dir(state).map_or_else(settings::Settings::default, |home| settings::load(&home));
    HttpResponse::json(200, crate::artifact_dirs::settings_view(state, &stored))
}

/// `PUT /api/v1/settings` (Record 4): merge a full or partial body into the saved settings.
/// Owner only. Broadcasts `settings.updated` on the `settings` channel.
fn handle_put_settings(
    state: &HubState,
    authority: &HubAuthority,
    req: &HttpRequest,
) -> HttpResponse {
    if !authority.is_owner() {
        return HttpResponse::json(
            403,
            json!({ "error": "only Owner authority may change settings" }),
        );
    }
    let body = match json_object_body(req) {
        Ok(body) => body,
        Err(resp) => return resp,
    };
    let patch: settings::SettingsPatch = match serde_json::from_value(body) {
        Ok(patch) => patch,
        Err(e) => {
            return HttpResponse::json(400, json!({ "error": format!("invalid settings: {e}") }));
        }
    };
    let Some(home) = hub_home_dir(state) else {
        return HttpResponse::json(500, json!({ "error": "home directory unavailable" }));
    };
    match settings::update(&home, patch) {
        Ok(updated) => {
            let data = crate::artifact_dirs::settings_view(state, &updated);
            state.broadcast("settings", "settings.updated", data.clone());
            HttpResponse::json(200, data)
        }
        Err(settings::UpdateError::Invalid(msg)) => {
            HttpResponse::json(400, json!({ "error": msg }))
        }
        Err(settings::UpdateError::Damaged(why)) => HttpResponse::json(
            409,
            json!({
                "error": format!(
                    "the stored settings file is damaged ({why}); include \
                     attachment_retention_days explicitly to repair it"
                )
            }),
        ),
        Err(settings::UpdateError::Io(e)) => HttpResponse::json(
            500,
            json!({ "error": format!("could not save settings: {e}") }),
        ),
    }
}

fn role_error_response(err: &RoleError) -> HttpResponse {
    let status = match err {
        RoleError::BuiltinRole(_) => 400,
        RoleError::NotFound(_) => 404,
        RoleError::InvalidReviewPolicy(_) | RoleError::InvalidSlug(_) | RoleError::EmptyLabel => {
            400
        }
        RoleError::Store(_) => 500,
    };
    HttpResponse::json(status, json!({ "error": err.to_string() }))
}

/// `GET /api/v1/roles` (Record #74): all roles. Any authenticated caller.
fn handle_get_roles(state: &HubState) -> HttpResponse {
    let Ok(store) = open_store_response(state) else {
        return store_open_failure();
    };
    match fl_core::agent::list_roles(&*store) {
        Ok(roles) => HttpResponse::json(200, serde_json::to_value(&roles).unwrap_or(json!([]))),
        Err(e) => HttpResponse::json(500, json!({ "error": e.to_string() })),
    }
}

/// `POST /api/v1/roles` (Record #74): validate and persist a role. Owner only,
/// like `PUT /api/v1/settings`. 201 for a new slug, 200 for an override.
fn handle_post_role(state: &HubState, authority: &HubAuthority, req: &HttpRequest) -> HttpResponse {
    if !authority.is_owner() {
        return HttpResponse::json(
            403,
            json!({ "error": "only Owner authority may change roles" }),
        );
    }
    let record: RoleRecord = match serde_json::from_slice(&req.body) {
        Ok(record) => record,
        Err(e) => {
            return HttpResponse::json(400, json!({ "error": format!("invalid role: {e}") }));
        }
    };
    let Ok(store) = open_store_response(state) else {
        return store_open_failure();
    };
    let existed = matches!(fl_core::agent::get_role(&*store, &record.slug), Ok(Some(_)));
    match fl_core::agent::upsert_role(&*store, record) {
        Ok(saved) => HttpResponse::json(
            if existed { 200 } else { 201 },
            serde_json::to_value(&saved).unwrap_or(json!({})),
        ),
        Err(e) => role_error_response(&e),
    }
}

/// `DELETE /api/v1/roles/{slug}` (Record #74): delete a custom role. Owner only.
fn handle_delete_role(state: &HubState, authority: &HubAuthority, raw_slug: &str) -> HttpResponse {
    if !authority.is_owner() {
        return HttpResponse::json(
            403,
            json!({ "error": "only Owner authority may change roles" }),
        );
    }
    let slug = percent_decode(raw_slug);
    let Ok(store) = open_store_response(state) else {
        return store_open_failure();
    };
    match fl_core::agent::delete_role(&*store, &slug) {
        Ok(()) => {
            let normalized = fl_core::agent::normalize_role_slug(&slug).unwrap_or(slug);
            HttpResponse::json(200, json!({ "deleted": true, "slug": normalized }))
        }
        Err(e) => role_error_response(&e),
    }
}

/// `GET /api/v1/cloud-sessions` (Record #71): all vendor cloud sessions.
/// Any authenticated caller.
fn handle_get_cloud_sessions(state: &HubState) -> HttpResponse {
    let Ok(store) = open_store_response(state) else {
        return store_open_failure();
    };
    match fl_core::list_cloud_sessions(&*store) {
        Ok(sessions) => {
            HttpResponse::json(200, serde_json::to_value(&sessions).unwrap_or(json!([])))
        }
        Err(e) => HttpResponse::json(500, json!({ "error": e.to_string() })),
    }
}

fn cloud_session_not_found() -> HttpResponse {
    HttpResponse::json(404, json!({ "error": "cloud session not found" }))
}

/// `POST /api/v1/cloud-sessions/{id}/attach` (Record #71): mark mirrored. Owner only.
fn handle_post_cloud_session_attach(
    state: &HubState,
    authority: &HubAuthority,
    raw_id: &str,
) -> HttpResponse {
    if !authority.is_owner() {
        return HttpResponse::json(
            403,
            json!({ "error": "only Owner authority may change cloud sessions" }),
        );
    }
    let session_id = percent_decode(raw_id);
    let Ok(store) = open_store_response(state) else {
        return store_open_failure();
    };
    match fl_core::attach_cloud_session(&*store, &session_id) {
        Ok(Some(entry)) => {
            HttpResponse::json(200, serde_json::to_value(&entry).unwrap_or(json!({})))
        }
        Ok(None) => cloud_session_not_found(),
        Err(e) => HttpResponse::json(500, json!({ "error": e.to_string() })),
    }
}

/// `POST /api/v1/cloud-sessions/{id}/handoff` (Record #71): record a handoff. Owner only.
fn handle_post_cloud_session_handoff(
    state: &HubState,
    authority: &HubAuthority,
    raw_id: &str,
) -> HttpResponse {
    if !authority.is_owner() {
        return HttpResponse::json(
            403,
            json!({ "error": "only Owner authority may change cloud sessions" }),
        );
    }
    let session_id = percent_decode(raw_id);
    let Ok(store) = open_store_response(state) else {
        return store_open_failure();
    };
    let synced_at = stamp::now().as_str().to_string();
    match fl_core::record_cloud_session_handoff(&*store, &session_id, synced_at.clone()) {
        Ok(Some(entry)) => HttpResponse::json(
            200,
            json!({
                "session_id": entry.session_id,
                "repo_branch": entry.repo_branch,
                "handoff_synced": true,
                "synced_at": synced_at,
            }),
        ),
        Ok(None) => cloud_session_not_found(),
        Err(e) => HttpResponse::json(500, json!({ "error": e.to_string() })),
    }
}

#[derive(Debug, Deserialize)]
struct CloudSessionStatusBody {
    status: fl_core::VendorCloudSessionStatus,
}

/// `POST /api/v1/cloud-sessions/{id}/status` (Record #71): set status. Owner only.
fn handle_post_cloud_session_status(
    state: &HubState,
    authority: &HubAuthority,
    raw_id: &str,
    req: &HttpRequest,
) -> HttpResponse {
    if !authority.is_owner() {
        return HttpResponse::json(
            403,
            json!({ "error": "only Owner authority may change cloud sessions" }),
        );
    }
    let body: CloudSessionStatusBody = match serde_json::from_slice(&req.body) {
        Ok(body) => body,
        Err(e) => {
            return HttpResponse::json(
                400,
                json!({ "error": format!("invalid cloud session status: {e}") }),
            );
        }
    };
    let session_id = percent_decode(raw_id);
    let Ok(store) = open_store_response(state) else {
        return store_open_failure();
    };
    match fl_core::set_cloud_session_status(&*store, &session_id, body.status) {
        Ok(Some(entry)) => {
            HttpResponse::json(200, serde_json::to_value(&entry).unwrap_or(json!({})))
        }
        Ok(None) => cloud_session_not_found(),
        Err(e) => HttpResponse::json(500, json!({ "error": e.to_string() })),
    }
}

/// `GET /api/v1/providers/local` (Record #72): all local model providers.
/// Any authenticated caller.
fn handle_get_local_providers(state: &HubState) -> HttpResponse {
    let Ok(store) = open_store_response(state) else {
        return store_open_failure();
    };
    match fl_core::list_local_model_providers(&*store) {
        Ok(presets) => HttpResponse::json(200, serde_json::to_value(&presets).unwrap_or(json!([]))),
        Err(e) => HttpResponse::json(500, json!({ "error": e.to_string() })),
    }
}

/// `POST /api/v1/providers/local` (Record #72): update a provider by kind. Owner only.
fn handle_post_local_provider(
    state: &HubState,
    authority: &HubAuthority,
    req: &HttpRequest,
) -> HttpResponse {
    if !authority.is_owner() {
        return HttpResponse::json(
            403,
            json!({ "error": "only Owner authority may change local providers" }),
        );
    }
    let update: fl_core::LocalProviderUpdate = match serde_json::from_slice(&req.body) {
        Ok(update) => update,
        Err(e) => {
            return HttpResponse::json(
                400,
                json!({ "error": format!("invalid local provider: {e}") }),
            );
        }
    };
    let Ok(store) = open_store_response(state) else {
        return store_open_failure();
    };
    match fl_core::update_local_model_provider_by_kind(&*store, update) {
        Ok(preset) => HttpResponse::json(200, serde_json::to_value(&preset).unwrap_or(json!({}))),
        Err(e @ fl_core::StoreError::ProviderValidation(_)) => {
            HttpResponse::json(400, json!({ "error": e.to_string() }))
        }
        Err(e) => HttpResponse::json(500, json!({ "error": e.to_string() })),
    }
}

/// `GET /api/v1/notifications/subscribe` (Record #67): current operator push
/// state (defaults when unset). Any authenticated caller.
fn handle_get_notifications_subscribe(state: &HubState) -> HttpResponse {
    let Ok(store) = open_store_response(state) else {
        return store_open_failure();
    };
    match fl_core::get_operator_push_state(&*store) {
        Ok(saved) => HttpResponse::json(200, serde_json::to_value(&saved).unwrap_or(json!({}))),
        Err(e) => HttpResponse::json(500, json!({ "error": e.to_string() })),
    }
}

/// `POST /api/v1/notifications/subscribe` (Record #67): validate and persist
/// the operator push state. Owner only, like `POST /api/v1/roles`.
fn handle_post_notifications_subscribe(
    state: &HubState,
    authority: &HubAuthority,
    req: &HttpRequest,
) -> HttpResponse {
    if !authority.is_owner() {
        return HttpResponse::json(
            403,
            json!({ "error": "only Owner authority may change notifications" }),
        );
    }
    let parsed: fl_core::OperatorPushSubscriptionState = match serde_json::from_slice(&req.body) {
        Ok(parsed) => parsed,
        Err(e) => {
            return HttpResponse::json(
                400,
                json!({ "error": format!("invalid notification subscription: {e}") }),
            );
        }
    };
    if let Err(e) = parsed.validate() {
        return HttpResponse::json(400, json!({ "error": e.to_string() }));
    }
    let Ok(store) = open_store_response(state) else {
        return store_open_failure();
    };
    match fl_core::set_operator_push_state(&*store, parsed) {
        Ok(saved) => HttpResponse::json(200, serde_json::to_value(&saved).unwrap_or(json!({}))),
        Err(e) => HttpResponse::json(500, json!({ "error": e.to_string() })),
    }
}

#[derive(Debug, Deserialize)]
struct TestPushBody {
    deep_link: String,
    #[serde(default)]
    project_scope: Option<String>,
}

/// Same-origin path only: starts with a single `/` (not `//`, which a
/// browser treats as protocol-relative) and has no backslash, whitespace,
/// or control characters.
fn is_valid_deep_link(deep_link: &str) -> bool {
    deep_link.starts_with('/')
        && !deep_link.starts_with("//")
        && !deep_link
            .chars()
            .any(|c| c == '\\' || c.is_whitespace() || c.is_control())
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct TestPushEvaluation {
    dispatched: bool,
    deep_link: String,
    project_scope: Option<String>,
    channels: Vec<String>,
    quiet_hours_active: bool,
    receipt: fl_core::PushDispatchReceipt,
}

/// Pure test-push evaluation: quiet/channel decision and the receipt to
/// record, for an explicit UTC `current_hh_mm` and `at_ms`.
fn evaluate_test_push(
    state: &fl_core::OperatorPushSubscriptionState,
    deep_link: String,
    project_scope: Option<String>,
    current_hh_mm: &str,
    at_ms: u64,
) -> TestPushEvaluation {
    let quiet_hours_active = state.quiet_hours.is_quiet_at(current_hh_mm);
    let channels: Vec<String> = fl_core::active_channels(state)
        .into_iter()
        .map(str::to_string)
        .collect();
    let dispatched = !channels.is_empty() && !quiet_hours_active;
    let receipt = fl_core::PushDispatchReceipt {
        deep_link: deep_link.clone(),
        project_scope: project_scope.clone(),
        channels: channels.clone(),
        quiet_hours_active,
        dispatched,
        at_ms,
    };
    TestPushEvaluation {
        dispatched,
        deep_link,
        project_scope,
        channels,
        quiet_hours_active,
        receipt,
    }
}

/// `POST /api/v1/notifications/test` (Record #67): record a test dispatch.
/// Owner only. The hub has no injected clock here, so the current time comes
/// from `fl_exec::stamp::now()` (an `fl_core::At` UTC timestamp); its
/// `HH:MM` slice (chars 11..16) is the UTC wall-clock time quiet hours are
/// checked against.
fn handle_post_notifications_test(
    state: &HubState,
    authority: &HubAuthority,
    req: &HttpRequest,
) -> HttpResponse {
    if !authority.is_owner() {
        return HttpResponse::json(
            403,
            json!({ "error": "only Owner authority may send test notifications" }),
        );
    }
    let body: TestPushBody = match serde_json::from_slice(&req.body) {
        Ok(body) => body,
        Err(e) => {
            return HttpResponse::json(
                400,
                json!({ "error": format!("invalid test notification: {e}") }),
            );
        }
    };
    if !is_valid_deep_link(&body.deep_link) {
        return HttpResponse::json(
            400,
            json!({ "error": "deep_link must be a same-origin path starting with '/'" }),
        );
    }
    let Ok(store) = open_store_response(state) else {
        return store_open_failure();
    };
    let push_state = match fl_core::get_operator_push_state(&*store) {
        Ok(push_state) => push_state,
        Err(e) => return HttpResponse::json(500, json!({ "error": e.to_string() })),
    };
    let now = stamp::now();
    let evaluation = evaluate_test_push(
        &push_state,
        body.deep_link,
        body.project_scope,
        &now.as_str()[11..16],
        now.unix_millis(),
    );
    if let Err(e) = fl_core::append_push_receipt(&*store, evaluation.receipt.clone()) {
        return HttpResponse::json(500, json!({ "error": e.to_string() }));
    }
    HttpResponse::json(
        200,
        json!({
            "dispatched": evaluation.dispatched,
            "deep_link": evaluation.deep_link,
            "project_scope": evaluation.project_scope,
            "channels": evaluation.channels,
            "quiet_hours_active": evaluation.quiet_hours_active,
        }),
    )
}

/// `GET /api/v1/notifications/events` (Record #67): stored dispatch receipts.
/// Any authenticated caller.
fn handle_get_notifications_events(state: &HubState) -> HttpResponse {
    let Ok(store) = open_store_response(state) else {
        return store_open_failure();
    };
    let receipts = fl_core::list_push_receipts(&*store);
    HttpResponse::json(200, serde_json::to_value(&receipts).unwrap_or(json!([])))
}

/// `GET /api/v1/cloud/adapters` (Records 52 and 53): the saved cloud adapter config, or the
/// defaults. A saved file that cannot be used is a 500, never a silent reset.
fn handle_get_cloud_adapters(state: &HubState) -> HttpResponse {
    let Some(home) = hub_home_dir(state) else {
        return HttpResponse::json(200, json!(cloud_adapters::CloudAdaptersConfig::default()));
    };
    match cloud_adapters::load(&home) {
        Ok(config) => HttpResponse::json(200, json!(config)),
        Err(cloud_adapters::Unreadable) => {
            HttpResponse::json(500, json!({ "error": cloud_adapters::UNREADABLE_MESSAGE }))
        }
    }
}

/// `PUT /api/v1/cloud/adapters`: merge a full or partial body into the saved config and
/// validate the merged result. Owner only, checked before any file access. Broadcasts
/// `cloud_adapters.updated` on the `cloud_adapters` channel.
fn handle_put_cloud_adapters(
    state: &HubState,
    authority: &HubAuthority,
    req: &HttpRequest,
) -> HttpResponse {
    if !authority.is_owner() {
        return HttpResponse::json(
            403,
            json!({ "error": "only Owner authority may change cloud adapter settings" }),
        );
    }
    let body = match json_object_body(req) {
        Ok(body) => body,
        Err(resp) => return resp,
    };
    let patch: cloud_adapters::CloudAdaptersPatch = match serde_json::from_value(body) {
        Ok(patch) => patch,
        Err(e) => {
            return HttpResponse::json(
                400,
                json!({ "error": format!("invalid cloud adapter settings: {e}") }),
            );
        }
    };
    let Some(home) = hub_home_dir(state) else {
        return HttpResponse::json(500, json!({ "error": "home directory unavailable" }));
    };
    match cloud_adapters::update(&home, patch) {
        Ok(updated) => {
            let data = json!(updated);
            state.broadcast("cloud_adapters", "cloud_adapters.updated", data.clone());
            HttpResponse::json(200, data)
        }
        Err(cloud_adapters::UpdateError::Invalid(msg)) => {
            HttpResponse::json(400, json!({ "error": msg }))
        }
        Err(cloud_adapters::UpdateError::Unreadable) => {
            HttpResponse::json(500, json!({ "error": cloud_adapters::UNREADABLE_MESSAGE }))
        }
        Err(cloud_adapters::UpdateError::Io(_)) => HttpResponse::json(
            500,
            json!({ "error": "could not save cloud adapter settings" }),
        ),
    }
}

fn handle_dynamic_api_routes(
    state: &HubState,
    authority: &HubAuthority,
    req: &HttpRequest,
) -> HttpResponse {
    let method = req.method.as_str();
    let segments: Vec<&str> = req
        .path
        .trim_start_matches('/')
        .split('/')
        .filter(|s| !s.is_empty())
        .collect();

    // /api/v1/attachments/:filename
    if segments.len() == 4
        && segments[0] == "api"
        && segments[1] == "v1"
        && segments[2] == "attachments"
        && (method == "GET" || method == "HEAD")
    {
        let filename = percent_decode(segments[3]);
        if filename.is_empty()
            || has_path_traversal(segments[3], &filename)
            || filename.contains('/')
            || filename.contains('\\')
        {
            return HttpResponse::json(400, json!({ "error": "invalid attachment filename" }));
        }
        return crate::attachment_policy::serve_attachment(&attachments_dir(state), &filename);
    }

    // /api/v1/auth/operators/:id
    if method == "DELETE"
        && segments.len() == 5
        && segments[0] == "api"
        && segments[1] == "v1"
        && segments[2] == "auth"
        && segments[3] == "operators"
    {
        return operators::handle_delete_operator(state, authority, segments[4]);
    }

    // /api/v1/agents/:name/recast
    if method == "POST"
        && segments.len() == 5
        && segments[0] == "api"
        && segments[1] == "v1"
        && segments[2] == "agents"
        && segments[4] == "recast"
    {
        return crate::agents::handle_post_agent_recast(state, authority, req, segments[3]);
    }

    if method == "POST"
        && segments.len() == 5
        && segments[..3] == ["api", "v1", "agents"]
        && segments[4] == "rebind-external-codex"
    {
        if !authority.is_owner() {
            return HttpResponse::json(
                403,
                json!({ "error": "only Owner authority may rebind an external Codex supervisor" }),
            );
        }
        let payload = match req.json() {
            Ok(payload) => payload,
            Err(error) => return HttpResponse::json(400, json!({ "error": error })),
        };
        return match lifecycle::external_rebind::rebind(state, segments[3], payload) {
            Ok(result) => HttpResponse::json(200, result),
            Err(error) => lifecycle_error_response(&error),
        };
    }

    // /api/v1/records/:id/move
    if method == "POST"
        && segments.len() == 5
        && segments[0] == "api"
        && segments[1] == "v1"
        && segments[2] == "records"
        && segments[4] == "move"
    {
        return records::handle_post_record_move(state, authority, req, segments[3]);
    }

    // /api/v1/sessions/:id/transcript, /prompt, /clear, /decommission, /remodel, or /queue
    if segments.len() == 5
        && segments[0] == "api"
        && segments[1] == "v1"
        && segments[2] == "sessions"
    {
        let session_id = percent_decode(segments[3]);
        match (method, segments[4]) {
            ("GET", "transcript") => {
                drain_ready_session_queues(state);
                let snap = state.cached_discovery_snapshot().unwrap_or_default();
                let home = state.config.home_override.as_deref();
                // One route lookup and one read and parse per transcript file serve every step.
                let sessions = lookup_sessions(&snap, state.route_files());
                let mut files = TranscriptReads::default();
                let (canonical_id, persona) = resolve_session_target_in(&sessions, &session_id);
                let requested_is_persona =
                    is_requested_session_persona(&sessions, &session_id, persona.as_deref());
                let resolved_adapter =
                    resolved_session_adapter(&sessions, &session_id, &canonical_id);
                let expected_adapter = resolved_adapter.exact();
                let is_codex_adapter = resolved_adapter.is_codex_compatible();
                let has_collision = resolved_adapter.is_ambiguous()
                    || has_multi_adapter_id_collision(&sessions, &canonical_id);
                let legacy = is_codex_adapter
                    .then(|| exact_codex_legacy_queue_key(state, &sessions, &canonical_id))
                    .flatten();
                let hosted_resolved = fl_wire::identity::parse_hosted_identity(&session_id)
                    .is_ok_and(|(vendor, _)| vendor != ANTIGRAVITY_VENDOR)
                    && canonical_id != session_id.trim();
                let transcript_target = if legacy.is_some() || hosted_resolved {
                    canonical_id.as_str()
                } else {
                    session_id.as_str()
                };
                let resolved_session_id = if legacy.is_some() {
                    Some(canonical_id.as_str())
                } else {
                    discovered_session_target(&sessions, session_id.trim())
                        .map(|session| session.id.as_str())
                };
                let all_observation = observe_transcript_for_adapter_from_sessions(
                    transcript_target,
                    expected_adapter,
                    &sessions,
                    &snap,
                    home,
                    &mut files,
                );
                let canonical_observation = if canonical_id != transcript_target.trim() {
                    transcript_observation_for_adapter_from_sessions(
                        &canonical_id,
                        expected_adapter,
                        &sessions,
                        &snap,
                        home,
                        &mut files,
                    )
                } else {
                    match &all_observation {
                        TranscriptObservation::Observed(turns) => Some(turns.clone()),
                        TranscriptObservation::Unavailable => None,
                        TranscriptObservation::NoSource => Some(Vec::new()),
                    }
                };
                let codex_rollout = is_codex_adapter
                    .then(|| crate::discovery::codex_rollout_path(&canonical_id, &sessions))
                    .flatten();
                let is_busy = if resolved_adapter.is_ambiguous() {
                    state.has_any_in_flight_or_active_send(&canonical_id)
                        || canonical_observation
                            .as_deref()
                            .is_some_and(crate::is_transcript_busy)
                } else {
                    state.is_session_busy_for_prompt_for_adapter(
                        &canonical_id,
                        canonical_observation.as_deref(),
                        codex_rollout,
                        legacy.as_deref(),
                        expected_adapter,
                        !has_collision,
                    )
                };
                let draft_persona = queue_view_persona(&session_id, persona.as_deref());
                let draft_adapter = crate::explicit_requested_adapter(&session_id);
                let (queue, is_busy, in_flight_unconfirmed) = if let Some(legacy) = legacy {
                    let view = codex_queue_read_view(
                        state,
                        authority,
                        &canonical_id,
                        &legacy,
                        draft_persona.as_deref(),
                        draft_adapter.as_deref(),
                    );
                    (
                        view.queue,
                        is_busy || view.is_busy,
                        view.in_flight_unconfirmed,
                    )
                } else {
                    (
                        state.session_prompt_queue_view_for_request(
                            &canonical_id,
                            &session_id,
                            draft_persona.as_deref(),
                            authority.is_owner(),
                            expected_adapter,
                            requested_is_persona,
                        ),
                        is_busy,
                        state.session_in_flight_unconfirmed_for_adapter(
                            &canonical_id,
                            expected_adapter,
                        ),
                    )
                };
                // A stale Hub can still serve transcript text, but cannot
                // attest to an empty FIFO or a completed submission.
                let attach_queue = |body: &mut Value| {
                    if state.queue_available() {
                        body["is_busy"] = json!(is_busy);
                        body["in_flight_unconfirmed"] = json!(in_flight_unconfirmed);
                        body["queue"] = json!(queue);
                        body["queue_epoch"] = json!(state.queue_epoch);
                    } else {
                        body["queue_unavailable"] = json!(true);
                    }
                };
                let all_turns = match all_observation {
                    TranscriptObservation::Observed(turns) => turns,
                    unavailable => {
                        let reason = match unavailable {
                            TranscriptObservation::Unavailable => "unstable_or_unreadable",
                            TranscriptObservation::NoSource => "source_not_available",
                            TranscriptObservation::Observed(_) => unreachable!(),
                        };
                        let mut body = json!({
                            "code": "transcript_unavailable",
                            "reason": reason,
                        });
                        attach_queue(&mut body);
                        return HttpResponse::json(503, body);
                    }
                };
                let total_turns = all_turns.len();
                let limit_opt = match req.query.get("limit").map(|s| s.trim()) {
                    Some("all" | "0") => None,
                    Some(raw) => raw.parse::<usize>().ok().or(Some(250)),
                    None => Some(250),
                };
                let turns = match limit_opt {
                    Some(limit) if total_turns > limit => &all_turns[total_turns - limit..],
                    _ => &all_turns[..],
                };
                let context_usage = context_usage_for_adapter_from_sessions(
                    transcript_target,
                    expected_adapter,
                    &sessions,
                    home,
                    &mut files,
                );
                let quota_usage = read_session_quota_usage_with_reads(
                    &canonical_id,
                    state.route_files(),
                    &mut files,
                )
                .or_else(|| {
                    if canonical_id == session_id {
                        None
                    } else {
                        read_session_quota_usage_with_reads(
                            &session_id,
                            state.route_files(),
                            &mut files,
                        )
                    }
                });
                let mut body = json!({
                    "session_id": session_id,
                    "turns": turns,
                    "total_turns": total_turns,
                    "context_usage": context_usage,
                    "quota_usage": quota_usage,
                });
                attach_queue(&mut body);
                if let Some(resolved_session_id) = resolved_session_id {
                    body["resolved_session_id"] = json!(resolved_session_id);
                }
                if is_codex_adapter
                    && sessions.iter().any(|session| {
                        session.id == canonical_id && session.adapter == codex_route::VENDOR_ID
                    })
                {
                    body["is_working"] = json!(codex_rollout.is_some_and(|path| {
                        canonical_observation.is_some()
                            && crate::prompt_completion::is_working(path, &canonical_id)
                    }));
                }
                return HttpResponse::json(200, body);
            }
            ("GET", "queue") => {
                if !state.queue_available() {
                    return queue_unavailable(&session_id);
                }
                if let Ok((vendor, persona)) = fl_wire::identity::parse_hosted_identity(&session_id)
                    && vendor == ANTIGRAVITY_VENDOR
                {
                    return antigravity_hosted_queue(state, &session_id, &persona);
                }
                drain_ready_session_queues(state);
                let snap = load_discovery_snapshot(state);
                let home = state.config.home_override.as_deref();
                let sessions = lookup_sessions(&snap, state.route_files());
                let (resolved_id, persona) = resolve_session_target_in(&sessions, &session_id);
                let requested_is_persona =
                    is_requested_session_persona(&sessions, &session_id, persona.as_deref());
                let draft_persona = queue_view_persona(&session_id, persona.as_deref());
                let draft_adapter = crate::explicit_requested_adapter(&session_id);
                let resolved_adapter =
                    resolved_session_adapter(&sessions, &session_id, &resolved_id);
                let expected_adapter = resolved_adapter.exact();
                let is_codex_adapter = resolved_adapter.is_codex_compatible();
                let has_collision = resolved_adapter.is_ambiguous()
                    || has_multi_adapter_id_collision(&sessions, &resolved_id);
                if is_codex_adapter
                    && let Some(legacy) =
                        exact_codex_legacy_queue_key(state, &sessions, &resolved_id)
                    && (is_exact_codex_queue_request(&resolved_id, &legacy, &session_id)
                        || state.session_queue(&session_id).is_empty())
                {
                    let turns = transcript_observation_for_adapter_from_sessions(
                        &resolved_id,
                        Some(codex_route::VENDOR_ID),
                        &sessions,
                        &snap,
                        home,
                        &mut TranscriptReads::default(),
                    );
                    let codex_rollout =
                        crate::discovery::codex_rollout_path(&resolved_id, &sessions);
                    let is_busy = state.is_session_busy_for_prompt_for_adapter(
                        &resolved_id,
                        turns.as_deref(),
                        codex_rollout,
                        Some(&legacy),
                        Some(codex_route::VENDOR_ID),
                        !has_collision,
                    );
                    let view = codex_queue_read_view(
                        state,
                        authority,
                        &resolved_id,
                        &legacy,
                        draft_persona.as_deref(),
                        draft_adapter.as_deref(),
                    );
                    if !state.queue_available() {
                        return queue_unavailable(&session_id);
                    }
                    return HttpResponse::json(
                        200,
                        json!({
                            "session_id": resolved_id,
                            "is_busy": is_busy || view.is_busy,
                            "in_flight_unconfirmed": view.in_flight_unconfirmed,
                            "is_working": turns.is_some() && codex_rollout.is_some_and(|path| {
                                crate::prompt_completion::is_working(path, &resolved_id)
                            }),
                            "queue": view.queue,
                            "queue_epoch": state.queue_epoch,
                        }),
                    );
                }
                let canonical_id = if state.session_queue(&session_id).is_empty() {
                    resolved_id
                } else {
                    session_id.clone()
                };
                let queue = state.session_prompt_queue_view_for_request(
                    &canonical_id,
                    &session_id,
                    draft_persona.as_deref(),
                    authority.is_owner(),
                    expected_adapter,
                    requested_is_persona,
                );
                let is_busy = if resolved_adapter.is_ambiguous() {
                    state.has_any_in_flight_or_active_send(&canonical_id)
                        || sessions.iter().any(|session| {
                            session.id == canonical_id
                                && transcript_observation_for_adapter_from_sessions(
                                    &canonical_id,
                                    Some(fl_wire::identity::canonical_vendor_id(&session.adapter)),
                                    &sessions,
                                    &snap,
                                    home,
                                    &mut TranscriptReads::default(),
                                )
                                .as_deref()
                                .is_none_or(crate::is_transcript_busy)
                        })
                } else {
                    state.is_session_busy_from_sessions_for_adapter(
                        &canonical_id,
                        expected_adapter,
                        &sessions,
                        &snap,
                    )
                };
                if !state.queue_available() {
                    return queue_unavailable(&session_id);
                }
                return HttpResponse::json(
                    200,
                    json!({
                        "session_id": canonical_id,
                        "is_busy": is_busy,
                        "in_flight_unconfirmed": state.session_in_flight_unconfirmed_for_adapter(
                            &canonical_id,
                            expected_adapter,
                        ),
                        "queue": queue,
                        "queue_epoch": state.queue_epoch,
                    }),
                );
            }
            ("POST", "prompt") => {
                return handle_post_session_prompt(state, authority, &session_id, req);
            }
            ("POST", "clear") => {
                return handle_post_session_clear(state, authority, &session_id, req);
            }
            ("POST", "interrupt") => {
                return handle_post_session_interrupt(state, authority, &session_id, req);
            }
            ("POST", "model") => {
                return handle_post_session_model(state, authority, &session_id, req);
            }
            ("POST", "context-window") => {
                return handle_post_session_context_window(state, authority, &session_id, req);
            }
            ("POST", "decommission") => {
                return handle_post_session_decommission(state, authority, &session_id, req);
            }
            ("POST", "remodel") => {
                return handle_post_session_remodel(state, authority, &session_id, req);
            }
            _ => {}
        }
    }

    // /api/v1/hosted-sessions/:id/{restart,recovery-evidence}
    if let ["api", "v1", "hosted-sessions", id, action] = segments.as_slice() {
        if *action == "native-menu" && matches!(method, "GET" | "POST") {
            return native_menu::handle(state, authority, &percent_decode(id), req)
                .with_header("Cache-Control", "no-store");
        }
        match (method, *action) {
            ("POST", "restart") => {
                return handle_post_hosted_session_restart(state, authority, &percent_decode(id));
            }
            ("GET", "recovery-evidence") => {
                return handle_get_hosted_recovery_evidence(state, authority, &percent_decode(id))
                    .with_header("Cache-Control", "no-store");
            }
            _ => {}
        }
    }

    // /api/v1/sessions/:id/queue/:prompt_id or /api/v1/sessions/:id/queue/:prompt_id/send-now
    if (segments.len() == 6 || segments.len() == 7)
        && segments[0] == "api"
        && segments[1] == "v1"
        && segments[2] == "sessions"
        && segments[4] == "queue"
    {
        let send_now = segments.len() == 7 && segments[6] == "send-now" && method == "POST";
        let edit = segments.len() == 6 && matches!(method, "PATCH" | "PUT");
        let delete = segments.len() == 6 && method == "DELETE";
        let session_id = percent_decode(segments[3]);
        // A hosted alias can resolve to a successor between reads. Editing and
        // dispatch use the native ID. Deletion can also cancel an exact raw item.
        if (send_now || edit)
            && fl_wire::identity::parse_hosted_identity(&session_id)
                .is_ok_and(|(vendor, _)| vendor == ANTIGRAVITY_VENDOR)
        {
            return antigravity_queue_address_refusal(&session_id);
        }
        let prompt_id = percent_decode(segments[5]);
        if send_now {
            return handle_post_queued_prompt_send_now(state, authority, &session_id, &prompt_id);
        }
        if edit {
            return handle_patch_queued_prompt(state, authority, &session_id, &prompt_id, req);
        }
        if delete {
            return handle_delete_queued_prompt(state, authority, &session_id, &prompt_id);
        }
    }

    // /api/v1/worktrees/:id/diff
    if segments.len() == 5
        && segments[0] == "api"
        && segments[1] == "v1"
        && segments[2] == "worktrees"
        && segments[4] == "diff"
        && method == "GET"
    {
        let wt_id = percent_decode(segments[3]);
        return match read_worktree_diff(&state.config.repo_root, &wt_id) {
            Ok(Some(diff)) => {
                HttpResponse::json(200, serde_json::to_value(diff).unwrap_or_default())
            }
            Ok(None) => HttpResponse::json(404, json!({ "error": "worktree not found" })),
            Err(e) => HttpResponse::json(500, json!({ "error": e })),
        };
    }

    // /api/v1/prs/:number/review or /api/v1/prs/:number/merge, and the project-scoped merge
    // /api/v1/projects/:project/prs/:number/merge and /api/v1/projects/:project/pr/merge.
    // The Hub reads the pull request from GitHub; see `github_pr`.
    if segments.len() == 5 && segments[0] == "api" && segments[1] == "v1" && segments[2] == "prs" {
        let Ok(number) = segments[3].parse::<u64>() else {
            return HttpResponse::json(400, json!({ "error": "invalid PR number" }));
        };
        let Ok(store) = open_store_response(state) else {
            return store_open_failure();
        };
        match (method, segments[4]) {
            ("POST", "review") => {
                return github_pr::handle_post_pr_review(state, &store, authority, number, req);
            }
            ("POST", "merge") => {
                return github_pr::handle_post_pr_merge(
                    state,
                    &store,
                    authority,
                    Some(number),
                    None,
                    req,
                );
            }
            _ => {}
        }
    }
    // /api/v1/projects/:slug
    if segments.len() == 4
        && segments[0] == "api"
        && segments[1] == "v1"
        && segments[2] == "projects"
        && matches!(method, "PATCH" | "DELETE")
    {
        return if method == "PATCH" {
            crate::projects_api::handle_patch_project(state, authority, segments[3], req)
        } else {
            crate::projects_api::handle_delete_project(state, authority, segments[3], req)
        };
    }
    // /api/v1/projects/:id/artifacts-dir. The merge routes below have six or more segments.
    if segments.len() == 5
        && segments[0] == "api"
        && segments[1] == "v1"
        && segments[2] == "projects"
        && segments[4] == "artifacts-dir"
    {
        match method {
            "GET" => return crate::artifact_dirs::handle_get_project_dir(state, segments[3]),
            "POST" => {
                return crate::artifact_dirs::handle_post_project_dir(
                    state,
                    authority,
                    segments[3],
                    req,
                );
            }
            _ => {}
        }
    }
    if method == "POST"
        && segments.len() >= 6
        && segments[0] == "api"
        && segments[1] == "v1"
        && segments[2] == "projects"
    {
        let project = percent_decode(segments[3]);
        let target = match (segments.len(), segments[4], segments[5]) {
            (6, "pr", "merge") => Some(None),
            (7, "prs", number) if segments[6] == "merge" => number.parse::<u64>().ok().map(Some),
            _ => None,
        };
        if let Some(number) = target {
            let Ok(store) = open_store_response(state) else {
                return store_open_failure();
            };
            return github_pr::handle_post_pr_merge(
                state,
                &store,
                authority,
                number,
                Some(&project),
                req,
            );
        }
    }

    // /api/v1/workflow-runs/:id and /api/v1/workflow-runs/:id/<action>
    if segments.len() >= 4
        && segments[0] == "api"
        && segments[1] == "v1"
        && segments[2] == "workflow-runs"
    {
        let Ok(store) = open_store_response(state) else {
            return store_open_failure();
        };
        let raw_run_id = percent_decode(segments[3]);
        let run_id = match resolve_workflow_run_id(&store, &raw_run_id) {
            Ok(id) => id,
            Err(e) => return HttpResponse::json(404, json!({ "error": e })),
        };

        if segments.len() == 4 && method == "GET" {
            return match store.get_workflow_run(&run_id) {
                Ok(Some(run)) => {
                    let handoffs = list_workflow_handoffs(&*store, &run_id).unwrap_or_default();
                    let facts = list_workflow_facts(&*store, &run_id).unwrap_or_default();
                    HttpResponse::json(
                        200,
                        json!({
                            "run": run,
                            "handoffs": handoffs,
                            "facts": facts,
                        }),
                    )
                }
                Ok(None) => HttpResponse::json(404, json!({ "error": "workflow run not found" })),
                Err(e) => HttpResponse::json(500, json!({ "error": e.to_string() })),
            };
        }

        if segments.len() == 5 && method == "POST" {
            match segments[4] {
                "step" => {
                    return handle_post_workflow_step(state, &store, authority, &run_id, req);
                }
                "handoff" => {
                    return handle_post_workflow_handoff(state, &store, authority, &run_id, req);
                }
                "approve" => {
                    return handle_post_workflow_sign_off(
                        state, &store, authority, &run_id, true, req,
                    );
                }
                "reject" => {
                    return handle_post_workflow_sign_off(
                        state, &store, authority, &run_id, false, req,
                    );
                }
                "abort" => {
                    return handle_post_workflow_abort(state, &store, authority, &run_id, req);
                }
                _ => {}
            }
        }
    }

    // /api/v1/gate/secrets/:name, /api/v1/gate/mcp/:connector, or /api/v1/gate/bridges/:bridge_id/webhook
    if segments.len() >= 4 && segments[0] == "api" && segments[1] == "v1" && segments[2] == "gate" {
        if segments.len() == 5 && segments[3] == "secrets" && method == "DELETE" {
            let secret_name = percent_decode(segments[4]);
            return handle_delete_gate_secret(state, authority, &secret_name);
        }
        if segments.len() == 5 && segments[3] == "mcp" && method == "POST" {
            let connector_id = percent_decode(segments[4]);
            return handle_post_gate_mcp(state, authority, Some(&connector_id), req);
        }
        if segments.len() == 6
            && segments[3] == "bridges"
            && segments[5] == "webhook"
            && method == "POST"
        {
            let bridge_id = percent_decode(segments[4]);
            return handle_post_gate_bridge_webhook(state, authority, &bridge_id, req);
        }
    }

    // /api/v1/cloud-sessions/:id/attach|handoff|status
    if segments.len() == 5
        && segments[0] == "api"
        && segments[1] == "v1"
        && segments[2] == "cloud-sessions"
        && method == "POST"
    {
        match segments[4] {
            "attach" => return handle_post_cloud_session_attach(state, authority, segments[3]),
            "handoff" => return handle_post_cloud_session_handoff(state, authority, segments[3]),
            "status" => {
                return handle_post_cloud_session_status(state, authority, segments[3], req);
            }
            _ => {}
        }
    }

    // /api/v1/roles/:slug
    if segments.len() == 4
        && segments[0] == "api"
        && segments[1] == "v1"
        && segments[2] == "roles"
        && method == "DELETE"
    {
        return handle_delete_role(state, authority, segments[3]);
    }

    // /api/v1/nodes/:id — after sessions and attachments so those prefixes win.
    if segments.len() == 4
        && segments[0] == "api"
        && segments[1] == "v1"
        && segments[2] == "nodes"
        && method == "DELETE"
    {
        return handle_delete_node(state, authority, segments[3]);
    }

    HttpResponse::json(404, json!({ "error": "not found" }))
}

fn resolve_session_target(state: &HubState, raw_session_id: &str) -> (String, Option<String>) {
    let snap = load_discovery_snapshot(state);
    resolve_session_target_from_snapshot(state, &snap, raw_session_id)
}

fn resolve_session_target_from_snapshot(
    state: &HubState,
    snap: &DiscoveryStoreSnapshot,
    raw_session_id: &str,
) -> (String, Option<String>) {
    // Only `id` and `persona` are read, so skip model discovery.
    let sessions = lookup_sessions(snap, state.route_files());
    resolve_session_target_in(&sessions, raw_session_id)
}

/// The canonical session id and persona for `raw_session_id` among `sessions`.
pub(crate) fn resolve_session_target_in(
    sessions: &[DiscoveredSessionSummary],
    raw_session_id: &str,
) -> (String, Option<String>) {
    let trimmed = raw_session_id.trim();
    if let Some(matched) = discovered_session_target(sessions, trimmed) {
        return (matched.id.clone(), matched.persona.clone());
    }
    (trimmed.to_string(), Some(trimmed.to_ascii_lowercase()))
}

fn discovered_session_target<'a>(
    sessions: &'a [DiscoveredSessionSummary],
    trimmed: &str,
) -> Option<&'a DiscoveredSessionSummary> {
    if let Some(matched) = sessions
        .iter()
        .find(|s| s.id == trimmed || s.persona.as_deref() == Some(trimmed))
    {
        return Some(matched);
    }
    if let Ok((vendor, persona)) = fl_wire::identity::parse_hosted_identity(trimmed)
        && vendor != ANTIGRAVITY_VENDOR
        && let Some(matched) = sessions.iter().find(|session| {
            fl_wire::identity::canonical_vendor_id(&session.adapter).eq_ignore_ascii_case(&vendor)
                && session
                    .persona
                    .as_deref()
                    .is_some_and(|name| name.eq_ignore_ascii_case(&persona))
        })
    {
        return Some(matched);
    }
    let native = trimmed.strip_prefix(codex_route::LEGACY_SESSION_ID_PREFIX)?;
    uuid::Uuid::parse_str(native).ok()?;
    sessions
        .iter()
        .find(|session| session.id == native && session.adapter == codex_route::VENDOR_ID)
}

fn has_other_vendor_session_for_persona(
    sessions: &[DiscoveredSessionSummary],
    routes: Option<&RouteTable>,
    snap: &DiscoveryStoreSnapshot,
    home: Option<&Path>,
    persona: &str,
    vendor: &str,
) -> bool {
    sessions.iter().any(|session| {
        session
            .persona
            .as_deref()
            .is_some_and(|name| name.eq_ignore_ascii_case(persona))
            && !fl_wire::identity::canonical_vendor_id(&session.adapter)
                .eq_ignore_ascii_case(vendor)
    }) || routes.is_some_and(|routes| {
        crate::discovery::routes_have_other_vendor_persona(routes, snap, home, persona, vendor)
    })
}

fn exact_codex_legacy_queue_key(
    state: &HubState,
    sessions: &[DiscoveredSessionSummary],
    canonical: &str,
) -> Option<String> {
    uuid::Uuid::parse_str(canonical).ok()?;
    let legacy = format!("{}{canonical}", codex_route::LEGACY_SESSION_ID_PREFIX);
    (discovered_session_target(sessions, &legacy).is_some_and(|session| {
        session.id == canonical
            && session.adapter == codex_route::VENDOR_ID
            && session.source == "route"
    }) && matches!(state.prompt_queue_target(&legacy), Ok(None)))
    .then_some(legacy)
}

fn codex_queue_read_view(
    state: &HubState,
    authority: &HubAuthority,
    canonical: &str,
    legacy: &str,
    draft_persona: Option<&str>,
    draft_adapter: Option<&str>,
) -> crate::CodexQueueView {
    if authority.is_owner() {
        state.codex_queue_view_with_drafts(canonical, legacy, draft_persona, draft_adapter)
    } else {
        state.codex_queue_view(canonical, legacy)
    }
}

fn is_exact_codex_queue_request(canonical: &str, legacy: &str, requested: &str) -> bool {
    let requested = requested.trim();
    requested == canonical || requested == legacy
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ResolvedSessionAdapter {
    Exact(String),
    Ambiguous,
    None,
}

impl ResolvedSessionAdapter {
    fn exact(&self) -> Option<&str> {
        match self {
            Self::Exact(adapter) => Some(adapter.as_str()),
            Self::Ambiguous | Self::None => None,
        }
    }

    fn is_ambiguous(&self) -> bool {
        matches!(self, Self::Ambiguous)
    }

    fn is_codex_compatible(&self) -> bool {
        match self {
            Self::Exact(adapter) => adapter.eq_ignore_ascii_case(codex_route::VENDOR_ID),
            Self::None => true,
            Self::Ambiguous => false,
        }
    }
}

fn ambiguous_session_queue_refusal() -> HttpResponse {
    HttpResponse::json(
        409,
        json!({
            "error": "ambiguous session id across multiple adapters; address the session as <vendor>:<persona>"
        }),
    )
}

fn ambiguous_session_prompt_refusal(session_id: &str) -> HttpResponse {
    operator_prompt_refusal(
        session_id,
        409,
        "ambiguous_session",
        "ambiguous session id across multiple adapters; address the session as <vendor>:<persona>",
    )
}

pub(crate) fn has_multi_adapter_id_collision(
    sessions: &[DiscoveredSessionSummary],
    session_id: &str,
) -> bool {
    let trimmed = session_id.trim();
    if trimmed.is_empty() {
        return false;
    }
    let mut first_adapter: Option<&str> = None;
    for session in sessions {
        if session.id != trimmed {
            continue;
        }
        let adapter = fl_wire::identity::canonical_vendor_id(&session.adapter);
        match first_adapter {
            None => first_adapter = Some(adapter),
            Some(first) if !first.eq_ignore_ascii_case(adapter) => return true,
            Some(_) => {}
        }
    }
    false
}

fn queue_has_multi_adapter_items(queue: &[crate::QueuedOperatorPrompt]) -> bool {
    let mut first_adapter: Option<&str> = None;
    for item in queue {
        let Some(adapter) = item.item_adapter() else {
            continue;
        };
        match first_adapter {
            None => first_adapter = Some(adapter),
            Some(first) if !first.eq_ignore_ascii_case(adapter) => return true,
            Some(_) => {}
        }
    }
    false
}

fn broadcast_queue_session_id(
    event_session: &str,
    adapter: Option<&str>,
    persona: Option<&str>,
    has_collision: bool,
) -> String {
    if has_collision
        && fl_wire::identity::parse_hosted_identity(event_session).is_err()
        && let (Some(adapter), Some(persona)) = (adapter, persona)
    {
        let vendor = fl_wire::identity::canonical_vendor_id(adapter);
        let persona = persona.trim();
        if !vendor.is_empty() && !persona.is_empty() {
            return format!("{vendor}:{}", persona.to_ascii_lowercase());
        }
    }
    event_session.to_owned()
}

fn distinct_adapter_queue_heads(
    queue: &[crate::QueuedOperatorPrompt],
) -> Vec<crate::QueuedOperatorPrompt> {
    let mut seen_adapters: BTreeSet<Option<String>> = BTreeSet::new();
    let mut heads = Vec::new();
    for item in queue {
        let adapter = item
            .item_adapter()
            .map(|a| fl_wire::identity::canonical_vendor_id(a).to_ascii_lowercase());
        if seen_adapters.insert(adapter) {
            heads.push(item.clone());
        }
    }
    heads
}

fn item_keeps_verbatim_session_id(item: &crate::QueuedOperatorPrompt) -> bool {
    (item.pinned_native_session || item.empty_id_placeholder)
        && fl_wire::identity::parse_hosted_identity(&item.session_id).is_err()
}

fn queued_item_canonical_id(
    state: &HubState,
    sessions: &[DiscoveredSessionSummary],
    item: &crate::QueuedOperatorPrompt,
) -> Result<String, ()> {
    if let Some(binding) = item.claude_binding.as_ref() {
        return Ok(binding.native_session().to_string());
    }
    if item.codex_registration.is_some()
        && let Some(thread) = item.intended_codex_thread_id.as_deref()
    {
        return Ok(thread.to_string());
    }
    if item_keeps_verbatim_session_id(item)
        || item.is_recovered()
        || item.claude_terminal
        || legacy_owner_unclassified(item)
    {
        return Ok(item.session_id.clone());
    }
    match state.prompt_queue_target(&item.session_id) {
        Ok(Some(target)) => Ok(target.session_id),
        Ok(None) => Ok(item
            .antigravity_target
            .as_ref()
            .map(|target| target.session_id.clone())
            .unwrap_or_else(|| resolve_session_target_in(sessions, &item.session_id).0)),
        Err(()) => Err(()),
    }
}

struct ResolvedQueuedTarget {
    canonical_id: String,
    persona: Option<String>,
    codex_legacy: Option<String>,
    expected_adapter: ResolvedSessionAdapter,
    requested_is_persona: bool,
    has_multi_adapter_collision: bool,
}

fn is_requested_session_persona(
    sessions: &[DiscoveredSessionSummary],
    requested: &str,
    resolved_persona: Option<&str>,
) -> bool {
    let trimmed = requested.trim();
    fl_wire::identity::parse_hosted_identity(trimmed).is_err()
        && (sessions
            .iter()
            .any(|session| session.persona.as_deref() == Some(trimmed))
            || resolved_persona.is_some_and(|persona| persona.eq_ignore_ascii_case(trimmed)))
}

fn resolve_queued_prompt_target(state: &HubState, requested: &str) -> ResolvedQueuedTarget {
    let snap = load_discovery_snapshot(state);
    let sessions = lookup_sessions(&snap, state.route_files());
    let (canonical_id, persona) = resolve_session_target_in(&sessions, requested);
    let requested_is_persona =
        is_requested_session_persona(&sessions, requested, persona.as_deref());
    let expected_adapter = resolved_session_adapter(&sessions, requested, &canonical_id);
    let has_multi_adapter_collision =
        expected_adapter.is_ambiguous() || has_multi_adapter_id_collision(&sessions, &canonical_id);
    let codex_legacy = expected_adapter
        .is_codex_compatible()
        .then(|| exact_codex_legacy_queue_key(state, &sessions, &canonical_id))
        .flatten();
    ResolvedQueuedTarget {
        canonical_id,
        persona,
        codex_legacy,
        expected_adapter,
        requested_is_persona,
        has_multi_adapter_collision,
    }
}

fn queue_view_persona(raw: &str, resolved: Option<&str>) -> Option<String> {
    fl_wire::identity::parse_hosted_identity(raw)
        .ok()
        .map(|(_, persona)| persona)
        .or_else(|| {
            resolved
                .filter(|name| !name.eq_ignore_ascii_case(raw))
                .map(str::to_owned)
        })
        // An unresolved bare request can still name a persona (e.g. after teardown).
        // Recognize native ids separately so old-native reads can recover their own draft.
        .or_else(|| {
            uuid::Uuid::parse_str(raw.trim())
                .is_err()
                .then(|| raw.trim().to_ascii_lowercase())
        })
}

fn resolved_session_adapter(
    sessions: &[DiscoveredSessionSummary],
    requested: &str,
    canonical_id: &str,
) -> ResolvedSessionAdapter {
    if let Ok((vendor, _)) = fl_wire::identity::parse_hosted_identity(requested) {
        return ResolvedSessionAdapter::Exact(vendor);
    }
    let trimmed = requested.trim();
    if let Some(session) = sessions
        .iter()
        .find(|session| session.persona.as_deref() == Some(trimmed))
    {
        return ResolvedSessionAdapter::Exact(
            fl_wire::identity::canonical_vendor_id(&session.adapter).to_owned(),
        );
    }
    if let Some(native) = trimmed.strip_prefix(codex_route::LEGACY_SESSION_ID_PREFIX)
        && uuid::Uuid::parse_str(native).is_ok()
    {
        return ResolvedSessionAdapter::Exact(codex_route::VENDOR_ID.to_owned());
    }
    let mut matching_adapters = sessions
        .iter()
        .filter(|session| session.id == trimmed || session.id == canonical_id)
        .map(|session| fl_wire::identity::canonical_vendor_id(&session.adapter));
    let Some(first) = matching_adapters.next() else {
        return ResolvedSessionAdapter::None;
    };
    if matching_adapters.all(|adapter| adapter.eq_ignore_ascii_case(first)) {
        ResolvedSessionAdapter::Exact(first.to_owned())
    } else {
        ResolvedSessionAdapter::Ambiguous
    }
}

fn adapters_compatible(expected: Option<&str>, actual: Option<&str>) -> bool {
    match (expected, actual) {
        (Some(expected), Some(actual)) => fl_wire::identity::canonical_vendor_id(expected)
            .eq_ignore_ascii_case(fl_wire::identity::canonical_vendor_id(actual)),
        _ => true,
    }
}

fn filter_queue_for_request(
    queue: &[crate::QueuedOperatorPrompt],
    requested: &str,
    resolved_adapter: Option<&str>,
    requested_is_persona: bool,
) -> Vec<crate::QueuedOperatorPrompt> {
    let draft_adapter = crate::explicit_requested_adapter(requested);
    queue
        .iter()
        .filter(|item| {
            (item.retained_as_draft
                && draft_adapter.as_deref().is_none_or(|adapter| {
                    fl_wire::identity::canonical_vendor_id(adapter)
                        .eq_ignore_ascii_case(claude_route::VENDOR_ID)
                }))
                || crate::item_matches_queue_request(
                    item,
                    requested,
                    resolved_adapter,
                    requested_is_persona,
                )
        })
        .cloned()
        .collect()
}

fn filter_queue_for_adapter(
    queue: &[crate::QueuedOperatorPrompt],
    expected_adapter: Option<&str>,
) -> Vec<crate::QueuedOperatorPrompt> {
    queue
        .iter()
        .filter(|item| {
            (item.retained_as_draft
                && expected_adapter.is_none_or(|adapter| {
                    fl_wire::identity::canonical_vendor_id(adapter)
                        .eq_ignore_ascii_case(claude_route::VENDOR_ID)
                }))
                || crate::item_matches_adapter(item, expected_adapter)
        })
        .cloned()
        .collect()
}

fn matching_sibling_queued_keys(
    state: &HubState,
    sessions: &[DiscoveredSessionSummary],
    canonical_session_id: &str,
    raw_session_id: &str,
    codex_legacy: Option<&str>,
    expected_adapter: Option<&str>,
) -> Vec<String> {
    let mut siblings = Vec::new();
    for key in state.queued_session_keys() {
        if key == canonical_session_id
            || key == raw_session_id
            || codex_legacy == Some(key.as_str())
        {
            continue;
        }
        let queue = state.session_queue(&key);
        let matches = distinct_adapter_queue_heads(&queue)
            .into_iter()
            .any(|head| {
                let Ok(key_canonical) = queued_item_canonical_id(state, sessions, &head) else {
                    return false;
                };
                if key_canonical != canonical_session_id {
                    return false;
                }
                let key_adapter = head.item_adapter().map(str::to_owned).or_else(|| {
                    resolved_session_adapter(sessions, &key, &key_canonical)
                        .exact()
                        .map(str::to_owned)
                });
                adapters_compatible(expected_adapter, key_adapter.as_deref())
            });
        if matches {
            siblings.push(key);
        }
    }
    siblings
}

fn is_bare_persona_session_id(persona: Option<&str>, session_id: &str) -> bool {
    let trimmed = session_id.trim();
    persona.is_some_and(|p| p.eq_ignore_ascii_case(trimmed))
}

pub(crate) fn concrete_non_alias_session_id(persona: Option<&str>, session_id: &str) -> bool {
    let trimmed = session_id.trim();
    !trimmed.is_empty()
        && !is_bare_persona_session_id(persona, trimmed)
        && fl_wire::identity::parse_hosted_identity(trimmed).is_err()
}

/// The route lookup for a session a request resolved: `canonical_id` is the id discovery gave
/// the session (or the raw id when discovery found none), so a saved route that names another
/// vendor session is stale and the host is scanned again.
pub(crate) fn session_route_query<'a>(
    persona: Option<&'a str>,
    canonical_id: &'a str,
) -> crate::lifecycle::RouteQuery<'a> {
    prompt_session_route_query(persona, canonical_id, false, false)
}

pub(crate) fn prompt_session_route_query<'a>(
    persona: Option<&'a str>,
    canonical_id: &'a str,
    pinned_native_session: bool,
    allow_empty_id_placeholder: bool,
) -> crate::lifecycle::RouteQuery<'a> {
    crate::lifecycle::RouteQuery {
        persona,
        fallback_session_id: canonical_id,
        session_id: (pinned_native_session
            || allow_empty_id_placeholder
            || !is_bare_persona_session_id(persona, canonical_id))
        .then_some(canonical_id),
        allow_empty_id_placeholder,
        preferred_vendor: None,
    }
}

fn saved_route_allows_empty_id_placeholder(files: RouteFiles<'_>, persona: Option<&str>) -> bool {
    persona
        .and_then(|name| files.load().get(name).cloned())
        .is_some_and(|entry| crate::lifecycle::is_empty_id_placeholder_route(&entry.route))
}

fn session_route_query_for_saved_route<'a>(
    files: RouteFiles<'_>,
    persona: Option<&'a str>,
    canonical_id: &'a str,
) -> crate::lifecycle::RouteQuery<'a> {
    let allow_empty_id_placeholder = saved_route_allows_empty_id_placeholder(files, persona);
    prompt_session_route_query(persona, canonical_id, false, allow_empty_id_placeholder)
}

fn vendor_route_for_session(
    state: &HubState,
    persona: Option<&str>,
    canonical_id: &str,
) -> Result<fl_wire::identity::VendorRoute, String> {
    crate::lifecycle::find_route(
        state.route_files(),
        session_route_query_for_saved_route(state.route_files(), persona, canonical_id),
    )
    .ok_or_else(|| no_route_error(persona, canonical_id))
}

fn no_route_error(persona: Option<&str>, fallback_session_id: &str) -> String {
    format!(
        "no active vendor route for `{}`",
        persona.unwrap_or(fallback_session_id)
    )
}

/// Send on the session's route; a saved route that fails the pre-delivery check, or whose
/// receiver could not be reached at all, is swapped for the one a rescan finds (see
/// [`crate::lifecycle::dispatch_with_rediscovery`]). The outer `Err` is the no-route error.
fn dispatch_to_session_route<T>(
    state: &HubState,
    persona: Option<&str>,
    canonical_id: &str,
    send: impl FnMut(&fl_wire::identity::VendorRoute) -> Result<T, PushError>,
) -> Result<Result<T, String>, String> {
    crate::lifecycle::dispatch_with_rediscovery(
        state.route_files(),
        session_route_query_for_saved_route(state.route_files(), persona, canonical_id),
        send,
    )
    .ok_or_else(|| no_route_error(persona, canonical_id))
}

#[cfg(test)]
thread_local! {
    pub(crate) static BEFORE_INTERRUPT_DISPATCH: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
        std::cell::RefCell::new(None);
    static BEFORE_PROMPT_CODEX_CAPTURE: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
        std::cell::RefCell::new(None);
    static BEFORE_PROMPT_ADMISSION: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
        std::cell::RefCell::new(None);
    static BEFORE_PROMPT_DISPATCH: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
        std::cell::RefCell::new(None);
    static BEFORE_TRANSIENT_BUSY_RETRY: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
        std::cell::RefCell::new(None);
    static AFTER_PROMPT_DISPATCH: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
        std::cell::RefCell::new(None);
    static REFUSE_PROMPT_PUSH: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
        std::cell::RefCell::new(None);
    static AFTER_QUEUE_FINISH: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
        std::cell::RefCell::new(None);
}

#[cfg(test)]
pub(crate) fn refuse_next_prompt_push(f: impl FnOnce() + 'static) {
    REFUSE_PROMPT_PUSH.with(|hook| *hook.borrow_mut() = Some(Box::new(f)));
}

#[cfg(test)]
pub(crate) fn after_next_queue_finish(f: impl FnOnce() + 'static) {
    AFTER_QUEUE_FINISH.with(|hook| *hook.borrow_mut() = Some(Box::new(f)));
}

#[cfg(test)]
thread_local! {
    static QUEUED_TEST_DELIVERY: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}
#[cfg(test)]
pub(crate) struct StubQueuedDelivery;
#[cfg(test)]
impl Drop for StubQueuedDelivery {
    fn drop(&mut self) {
        QUEUED_TEST_DELIVERY.with(|flag| flag.set(false));
    }
}
#[cfg(test)]
pub(crate) fn stub_queued_delivery_success() -> StubQueuedDelivery {
    QUEUED_TEST_DELIVERY.with(|flag| flag.set(true));
    StubQueuedDelivery
}
#[cfg(test)]
thread_local! {
    static DIRECT_TEST_DELIVERY: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    static DIRECT_DELIVERY_CALLS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}
#[cfg(test)]
pub(crate) struct StubDirectDelivery;
#[cfg(test)]
impl Drop for StubDirectDelivery {
    fn drop(&mut self) {
        DIRECT_TEST_DELIVERY.with(|flag| flag.set(false));
    }
}
#[cfg(test)]
pub(crate) fn stub_direct_delivery_success() -> StubDirectDelivery {
    DIRECT_TEST_DELIVERY.with(|flag| flag.set(true));
    DIRECT_DELIVERY_CALLS.with(|c| c.set(0));
    StubDirectDelivery
}
#[cfg(test)]
pub(crate) fn direct_delivery_calls() -> usize {
    DIRECT_DELIVERY_CALLS.with(|c| c.get())
}
#[cfg(test)]
pub(crate) fn reset_direct_delivery_calls() {
    DIRECT_DELIVERY_CALLS.with(|c| c.set(0));
}
#[cfg(test)]
thread_local! {
    static QUEUED_TEST_ERROR: std::cell::RefCell<Option<String>> = const { std::cell::RefCell::new(None) };
}
#[cfg(test)]
pub(crate) struct StubQueuedError;
#[cfg(test)]
impl Drop for StubQueuedError {
    fn drop(&mut self) {
        QUEUED_TEST_ERROR.with(|e| *e.borrow_mut() = None);
    }
}
#[cfg(test)]
pub(crate) fn stub_queued_delivery_error(msg: &str) -> StubQueuedError {
    QUEUED_TEST_ERROR.with(|e| *e.borrow_mut() = Some(msg.to_string()));
    StubQueuedError
}

#[cfg(test)]
thread_local! {
    static COMPOSER_PROBE_STUB: std::cell::RefCell<Option<std::collections::VecDeque<Option<bool>>>> =
        const { std::cell::RefCell::new(None) };
    static CLAUDE_DISPATCH_STUB: std::cell::RefCell<Option<Box<StubClaudeDispatch>>> =
        const { std::cell::RefCell::new(None) };
    static COMPOSER_PROBE_CALLS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static QUEUED_DELIVERY_CALLS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static TRANSIENT_BUSY_ATTEMPTS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
pub(crate) fn reset_transient_busy_attempts() {
    TRANSIENT_BUSY_ATTEMPTS.with(|c| c.set(0));
}

#[cfg(test)]
pub(crate) fn transient_busy_attempts() -> usize {
    TRANSIENT_BUSY_ATTEMPTS.with(std::cell::Cell::get)
}
#[cfg(test)]
type StubClaudeDispatch =
    dyn FnMut(Option<&fl_host_proto::StreamId>, &str) -> Result<(), ClaudeBoundError>;

#[cfg(test)]
pub(crate) struct StubComposerProbes;
#[cfg(test)]
impl Drop for StubComposerProbes {
    fn drop(&mut self) {
        COMPOSER_PROBE_STUB.with(|s| *s.borrow_mut() = None);
    }
}
#[cfg(test)]
pub(crate) fn stub_composer_probes(results: Vec<Option<bool>>) -> StubComposerProbes {
    COMPOSER_PROBE_STUB.with(|s| *s.borrow_mut() = Some(results.into_iter().collect()));
    COMPOSER_PROBE_CALLS.with(|c| c.set(0));
    StubComposerProbes
}
#[cfg(test)]
pub(crate) fn composer_probe_calls() -> usize {
    COMPOSER_PROBE_CALLS.with(|c| c.get())
}
#[cfg(test)]
pub(crate) fn queued_delivery_calls() -> usize {
    QUEUED_DELIVERY_CALLS.with(|c| c.get())
}
#[cfg(test)]
pub(crate) fn reset_queued_delivery_calls() {
    QUEUED_DELIVERY_CALLS.with(|c| c.set(0));
}

// Retained non-Claude classification is only a routing restriction; every
// actual route must still pass the vendor fence. Serialized strings never grant
// Claude terminal authority.
fn queued_non_claude_vendor(item: &crate::QueuedOperatorPrompt) -> Option<&str> {
    item.intended_vendor
        .as_deref()
        .map(fl_wire::identity::canonical_vendor_id)
        .filter(|vendor| *vendor != "claude" && fl_core::lookup_vendor(vendor).is_some())
        .or_else(|| item.intended_codex_thread_id.as_ref().map(|_| "codex"))
}

fn legacy_owner_unclassified(item: &crate::QueuedOperatorPrompt) -> bool {
    !item.admitted_current && queued_non_claude_vendor(item).is_none()
}

fn drain_composer_probe(
    files: RouteFiles<'_>,
    item: &crate::QueuedOperatorPrompt,
    canonical_id: &str,
) -> Option<bool> {
    #[cfg(test)]
    {
        let stubbed: Option<Option<bool>> =
            COMPOSER_PROBE_STUB.with(|s| s.borrow_mut().as_mut().and_then(|q| q.pop_front()));
        if let Some(ready) = stubbed {
            COMPOSER_PROBE_CALLS.with(|c| c.set(c.get() + 1));
            return ready;
        }
    }
    if item.claude_terminal {
        return None;
    }
    crate::lifecycle::find_route(
        files,
        prompt_session_route_query(
            item.persona.as_deref(),
            canonical_id,
            item.pinned_native_session,
            item.empty_id_placeholder,
        ),
    )
    .and_then(|route| fl_wire::dispatcher::probe_route_composer_ready(&route))
}

fn drain_bound_composer_probe(
    binding: &fl_wire::vendor_adapter::ClaudeRegistrationBinding,
    stream: &fl_host_proto::StreamId,
) -> Result<(), ClaudeBoundError> {
    #[cfg(test)]
    if let Some(ready) =
        COMPOSER_PROBE_STUB.with(|s| s.borrow_mut().as_mut().and_then(|q| q.pop_front()))
    {
        COMPOSER_PROBE_CALLS.with(|c| c.set(c.get() + 1));
        return if ready == Some(true) {
            Ok(())
        } else {
            Err(ClaudeBoundError::Delivery("synthetic not ready".into()))
        };
    }
    fl_wire::dispatcher::probe_bound_claude_composer_ready(binding, stream)
}

#[cfg(test)]
pub(crate) fn before_next_prompt_codex_capture(f: impl FnOnce() + 'static) {
    BEFORE_PROMPT_CODEX_CAPTURE.with(|hook| *hook.borrow_mut() = Some(Box::new(f)));
}

#[cfg(test)]
pub(crate) fn before_next_prompt_admission(f: impl FnOnce() + 'static) {
    BEFORE_PROMPT_ADMISSION.with(|hook| *hook.borrow_mut() = Some(Box::new(f)));
}

#[cfg(test)]
pub(crate) fn before_next_prompt_dispatch(f: impl FnOnce() + 'static) {
    BEFORE_PROMPT_DISPATCH.with(|hook| *hook.borrow_mut() = Some(Box::new(f)));
}

#[cfg(test)]
pub(crate) fn before_next_transient_busy_retry(f: impl FnOnce() + 'static) {
    BEFORE_TRANSIENT_BUSY_RETRY.with(|hook| *hook.borrow_mut() = Some(Box::new(f)));
}

#[cfg(test)]
pub(crate) fn after_next_prompt_dispatch(f: impl FnOnce() + 'static) {
    AFTER_PROMPT_DISPATCH.with(|hook| *hook.borrow_mut() = Some(Box::new(f)));
}

/// Select capability from authenticated authority, never a display label or the queued author.
fn operator_prompt_intent(authority: &HubAuthority, send_now: bool) -> OperatorPromptIntent {
    if authority.is_owner() && send_now {
        OperatorPromptIntent::OwnerSendNow
    } else {
        OperatorPromptIntent::Ordinary
    }
}

fn require_intended_vendor(
    route: &fl_wire::identity::VendorRoute,
    intended: Option<&str>,
) -> Result<(), OperatorPromptError> {
    if intended.is_some_and(|vendor| route.canonical_vendor() != vendor) {
        Err(OperatorPromptError::VendorMismatch)
    } else {
        Ok(())
    }
}

#[derive(Debug, Clone, thiserror::Error)]
enum OperatorPromptError {
    #[error("{0}")]
    Push(PushError),
    #[error("resolved route does not match the requested vendor")]
    VendorMismatch,
    #[error("resolved route does not serve the requested session")]
    SessionReplaced,
    #[error("{0}")]
    Steer(CodexSteerError),
    #[error("{}", diagnosis.map(|detail| detail.to_string()).unwrap_or_else(|| refusal.to_string()))]
    CodexSteerNotLoaded {
        refusal: CodexSteerError,
        diagnosis: Option<CodexThreadUnavailable>,
    },
    #[error("{message}")]
    CodexQueueNotSpawned {
        message: String,
        diagnosis: Option<CodexThreadUnavailable>,
    },
    #[error("{0}")]
    CodexQueueUnconfirmed(String),
    #[error("Antigravity delivery is unconfirmed. Check the session before resending. {0}")]
    AntigravityUnconfirmed(String),
    #[error("{0}")]
    CodexJournal(prompt_delivery::Refusal),
    #[error("{message}")]
    AntigravityResetRefused {
        code: &'static str,
        message: &'static str,
    },
    #[error("Claude terminal delivery refused: {}; re-register and resubmit", .0.trim_end_matches("; re-register and resubmit"))]
    ClaudeRefused(String),
    #[error("{0}")]
    ClaudePeerRefused(String),
    #[error("Claude delivery is unconfirmed. Check the session before resending.")]
    ClaudeUnconfirmed,
    #[error("Another prompt is waiting or being dispatched to this Codex session.")]
    CodexClaimDeferred { thread: String },
    #[error("{reason}")]
    Held {
        reason: String,
        stream: fl_host_proto::StreamId,
    },
}

struct CodexDispatchEvidence<'a> {
    thread: &'a str,
    selected_registration: Option<&'a RouteEntry>,
    registration: Option<std::sync::Arc<RouteEntry>>,
    from_queue: bool,
    native_control_failed: bool,
    rollout: Option<&'a str>,
    rediscovered_peer: Option<(String, Option<String>)>,
    rediscovered_thread: Option<String>,
    submission: Option<crate::prompt_completion::Submission>,
    receipt: Option<CodexNativeQueueReceipt>,
}

impl<'a> CodexDispatchEvidence<'a> {
    fn new(thread: &'a str, rollout: Option<&'a str>) -> Self {
        Self {
            thread,
            selected_registration: None,
            registration: None,
            from_queue: false,
            native_control_failed: false,
            rollout,
            rediscovered_peer: None,
            rediscovered_thread: None,
            submission: None,
            receipt: None,
        }
    }

    /// Clear per-attempt delivery outputs before retrying after transient busy
    /// contention while preserving the selected registration and any expanded
    /// peer/rollout discovery owned by the active dispatch claim.
    fn reset_attempt(&mut self) {
        self.submission = None;
        self.receipt = None;
        self.rediscovered_thread = None;
        self.native_control_failed = false;
    }

    /// Return true when the caller can skip generic in-flight bookkeeping.
    fn handle_prompt_flight(
        self,
        state: &HubState,
        session: &str,
        body: &str,
        result: &Result<OperatorPromptOutcome, OperatorPromptError>,
    ) -> bool {
        use crate::prompt_completion::Completion;
        // Native compaction is independent of prompt delivery, even if the RPC fails.
        if self.native_control_failed
            || matches!(result, Ok(OperatorPromptOutcome::CompactionAccepted))
        {
            return true;
        }
        let session = self.rediscovered_thread.as_deref().unwrap_or(session);
        if self.submission.is_none()
            && matches!(
                result,
                Ok(OperatorPromptOutcome::VendorQueued
                    | OperatorPromptOutcome::AppServerAccepted { .. })
            )
        {
            state.mark_codex_accepted_without_submission(session);
            return true;
        }
        let completion = match result {
            Ok(OperatorPromptOutcome::VendorQueued) => {
                Completion::queued(self.submission, body, self.receipt)
            }
            Ok(OperatorPromptOutcome::AppServerAccepted { turn_id }) => {
                Completion::steered(self.submission, turn_id.clone())
            }
            _ => return false,
        };
        state.mark_codex_prompt_in_flight(session, completion);
        true
    }
}

pub(crate) fn operator_prompt_log(session_id: &str, stage: &str, reason: &str) {
    // The session id and reason are encoded so control characters cannot inject log lines.
    // Callers only pass known reason codes or reason strings from a closed set.
    eprintln!("hub: operator prompt session={session_id:?} stage={stage} reason={reason:?}");
}

fn operator_prompt_refusal(
    session_id: &str,
    status: u16,
    reason: &str,
    message: &str,
) -> HttpResponse {
    operator_prompt_log(session_id, "refused", reason);
    HttpResponse::json(
        status,
        json!({
            "error": message,
            "delivered": false,
            "delivery_stage": "refused",
            "refusal_reason": reason,
        }),
    )
}

enum CodexPeerClaim {
    Unchanged,
    Expanded { rollout: Option<String> },
    Blocked,
}

fn claim_rediscovered_codex_peer(
    state: &HubState,
    claim: &mut crate::SessionDispatchGuard<'_>,
    session_id: &str,
    thread: &str,
) -> CodexPeerClaim {
    if uuid::Uuid::parse_str(thread).is_err() {
        return CodexPeerClaim::Unchanged;
    }
    let legacy = format!("{}{thread}", codex_route::LEGACY_SESSION_ID_PREFIX);
    let peer = if session_id.trim() == thread {
        legacy.as_str()
    } else if session_id.trim() == legacy {
        thread
    } else {
        return CodexPeerClaim::Unchanged;
    };
    if claim.covers_codex_peer(peer) || !matches!(state.prompt_queue_target(&legacy), Ok(None)) {
        return CodexPeerClaim::Unchanged;
    }
    let names = state
        .open_store()
        .map(|store| snapshot_discovery_names(&store))
        .unwrap_or_default();
    let home = state.config.home_override.as_deref();
    if lookup_one_route_session(&names, state.route_files(), &legacy)
        .is_some_and(|session| session.id != thread || session.adapter != codex_route::VENDOR_ID)
    {
        return CodexPeerClaim::Unchanged;
    }
    if !claim.claim_codex_peer(thread, &legacy, peer.to_owned()) {
        return CodexPeerClaim::Blocked;
    }
    let rollout = crate::discovery::codex_rollout_path_for_bound_thread(home, thread);
    CodexPeerClaim::Expanded { rollout }
}

fn dispatch_codex_queue_pair(
    claim: &crate::SessionDispatchGuard<'_>,
    delivery: &Result<OperatorPromptOutcome, OperatorPromptError>,
) -> Option<(String, String)> {
    if let Err(OperatorPromptError::CodexClaimDeferred { thread }) = delivery {
        let legacy = format!("{}{thread}", codex_route::LEGACY_SESSION_ID_PREFIX);
        return Some((thread.clone(), legacy));
    }
    claim
        .codex_queue_pair()
        .map(|(native, legacy)| (native.to_owned(), legacy.to_owned()))
}

fn claude_transport_accepted(
    claim: &crate::SessionDispatchGuard<'_>,
    delivery: &Result<OperatorPromptOutcome, OperatorPromptError>,
) -> bool {
    claim.claude_dispatch_started()
        && matches!(delivery, Ok(OperatorPromptOutcome::TransportAccepted))
}

fn record_paired_queue_uncertainty(data: &mut Value, paired: Option<&crate::CodexQueueView>) {
    if let Some(view) = paired {
        data["in_flight_unconfirmed"] = json!(view.in_flight_unconfirmed);
    }
}

fn dispatch_claude_peer_operator_prompt(
    pid: u32,
    socket_path: &Path,
    key_path: Option<&Path>,
    sender_name: &str,
    body: &str,
    claim: Option<&mut crate::SessionDispatchGuard<'_>>,
) -> Result<OperatorPromptOutcome, OperatorPromptError> {
    use ferrohost_claude_route_evidence::{
        PeerSocketError, peer_token, read_claude_key, send_peer_prompt,
    };

    let home = std::env::var_os("HOME").map(PathBuf::from);
    let (_, key) = read_claude_key(pid, socket_path, key_path, home.as_deref())
        .map_err(OperatorPromptError::ClaudePeerRefused)?;
    let token = peer_token(&key).ok_or_else(|| {
        OperatorPromptError::ClaudePeerRefused("Claude peer token unavailable".into())
    })?;
    fl_store::validate_unix_socket(socket_path)
        .map_err(|error| OperatorPromptError::ClaudePeerRefused(error.to_string()))?;
    if let Some(claim) = claim {
        claim.begin_claude_dispatch();
    }
    send_peer_prompt(socket_path, token, sender_name, body)
        .map(|()| OperatorPromptOutcome::TransportAccepted)
        .map_err(|error| match error {
            PeerSocketError::Connect(error) => OperatorPromptError::ClaudePeerRefused(format!(
                "failed to connect to Claude peer socket: {error}"
            )),
            PeerSocketError::Write(_) => OperatorPromptError::ClaudeUnconfirmed,
        })
}

fn capture_codex_prompt_registration(
    files: RouteFiles<'_>,
    thread: Option<&str>,
    selected: Option<&RouteEntry>,
) -> Result<Option<std::sync::Arc<RouteEntry>>, prompt_delivery::Refusal> {
    use prompt_delivery::{Refusal, capture};

    let current = capture(files, thread)?;
    let Some(selected) = selected else {
        return Ok(current.map(std::sync::Arc::new));
    };
    match current {
        Some(current)
            if selected.persona == current.persona
                && selected.same_registration_identity(&current) =>
        {
            Ok(Some(std::sync::Arc::new(selected.clone())))
        }
        // An absent exact Codex row can be passive discovery or a different
        // vendor winning the saved route. Keep the selection pinned and let
        // dispatch classify the route and check exact rediscovery.
        None => Ok(None),
        _ => Err(Refusal::Route),
    }
}

fn dispatch_operator_prompt_route<T>(
    state: &HubState,
    query: lifecycle::RouteQuery<'_>,
    antigravity_target: Option<&crate::PromptQueueTarget>,
    claim_owned: bool,
    mut send: impl FnMut(&fl_wire::identity::VendorRoute) -> Result<T, PushError>,
) -> Result<Option<Result<T, PushError>>, OperatorPromptError> {
    if let Some(target) = antigravity_target {
        let observed = target
            .registration
            .as_deref()
            .ok_or_else(antigravity_prompt_target_refused)?;
        if target.session_id != query.fallback_session_id {
            return Err(antigravity_prompt_target_refused());
        }
        let (attempted, result) = with_antigravity_prompt(
            state,
            observed,
            &target.session_id,
            claim_owned,
            false,
            |route| (route.clone(), send(route)),
        )?;
        let Err(error @ PushError::NotConnected(_)) = result else {
            return Ok(Some(result));
        };
        // Rediscovery can only refresh the endpoint of the same pinned target,
        // and only when the first attempt proved that it reached no receiver.
        with_antigravity_prompt(
            state,
            observed,
            &target.session_id,
            claim_owned,
            true,
            |route| {
                if *route == attempted {
                    Err(error)
                } else {
                    send(route)
                }
            },
        )
        .map(Some)
    } else {
        Ok(lifecycle::dispatch_with_rediscovery_typed(
            state.route_files(),
            query,
            send,
        ))
    }
}

#[allow(clippy::too_many_arguments)]
fn dispatch_operator_prompt_with_intent_for_session(
    state: &HubState,
    persona: Option<&str>,
    session_id: &str,
    sender_name: &str,
    body: &str,
    intent: OperatorPromptIntent,
    authenticated_peer: bool,
    intended_codex_thread_id: Option<&str>,
    claude_terminal: bool,
    claude_binding: Option<&fl_wire::vendor_adapter::ClaudeRegistrationBinding>,
    claude_stream: Option<&fl_host_proto::StreamId>,
    intended_vendor: Option<&str>,
    pinned_native_session: bool,
    allow_empty_id_placeholder: bool,
    antigravity_target: Option<&crate::PromptQueueTarget>,
    codex_evidence: &mut CodexDispatchEvidence<'_>,
    mut claim: Option<&mut crate::SessionDispatchGuard<'_>>,
    #[cfg(test)] queued: bool,
) -> Result<OperatorPromptOutcome, OperatorPromptError> {
    use prompt_delivery::{DispatchError, Refusal};
    let mut observed_codex = if claude_terminal
        || codex_evidence.from_queue
        || codex_evidence.registration.is_some()
        || codex_evidence.selected_registration.is_some()
    {
        Ok(codex_evidence.registration.clone())
    } else {
        let captured =
            capture_codex_prompt_registration(state.route_files(), intended_codex_thread_id, None);
        if let Ok(Some(registration)) = &captured {
            codex_evidence.registration = Some(registration.clone());
        }
        captured
    };
    let codex_route_refusal = || {
        OperatorPromptError::Steer(CodexSteerError::Refused {
            stage: fl_wire::dispatcher::CodexSteerStage::Route,
            reason: fl_wire::dispatcher::CodexSteerRefusalReason::InvalidResponse,
            message: Refusal::Route.to_string(),
        })
    };
    #[cfg(test)]
    BEFORE_PROMPT_DISPATCH.with(|hook| {
        if let Some(f) = hook.borrow_mut().take() {
            f();
        }
    });
    if claude_terminal {
        let binding = claude_binding.ok_or_else(|| {
            OperatorPromptError::ClaudeRefused("Claude registration is unbound".into())
        })?;
        if let Some(claim) = claim {
            claim.begin_claude_dispatch();
        }
        let dispatch = || {
            if let Some(stream) = claude_stream {
                fl_wire::dispatcher::dispatch_parked_claude_operator_prompt(
                    binding,
                    stream,
                    sender_name,
                    body,
                    intent,
                )
            } else {
                fl_wire::dispatcher::dispatch_bound_claude_operator_prompt(
                    binding,
                    sender_name,
                    body,
                )
            }
        };
        #[cfg(not(test))]
        let result = dispatch();
        #[cfg(test)]
        let result = CLAUDE_DISPATCH_STUB
            .with(|stub| {
                stub.borrow_mut()
                    .as_mut()
                    .map(|dispatch| dispatch(claude_stream, body))
            })
            .unwrap_or_else(dispatch);
        return result
            .map(|()| OperatorPromptOutcome::TransportAccepted)
            .map_err(|error| match error {
                ClaudeBoundError::Refused(message) => OperatorPromptError::ClaudeRefused(message),
                ClaudeBoundError::Delivery(_) => OperatorPromptError::ClaudeUnconfirmed,
                ClaudeBoundError::Held { reason, stream } => {
                    OperatorPromptError::Held { reason, stream }
                }
            });
    }
    // Preserve typed refusals across rediscovery. The Failed wrapper prevents a retry.
    let mut terminal_error = None;
    let mut deferred_vendor_mismatch = false;
    let mut session_query = prompt_session_route_query(
        persona,
        session_id,
        pinned_native_session,
        allow_empty_id_placeholder,
    );
    session_query.preferred_vendor = intended_vendor;
    let can_retry_codex_mismatch =
        intended_codex_thread_id.is_some_and(|id| uuid::Uuid::parse_str(id).is_ok());
    // The persona row can establish a pre-write refusal. Keep it out of exact
    // dispatch so it cannot mask a Codex route found by native ID on the scan.
    let saved_mismatch = intended_codex_thread_id
        .zip(persona)
        .and_then(|(thread, _)| {
            let route = crate::lifecycle::lookup_saved_route(state.route_files(), session_query)?;
            let actual_thread = route.codex_binding().map(|binding| binding.raw_thread_id());
            if actual_thread == Some(thread) {
                None
            } else if intent == OperatorPromptIntent::OwnerSendNow {
                Some(codex_route_refusal())
            } else {
                require_intended_vendor(&route, intended_vendor).err()
            }
        });
    if let Some(error) = saved_mismatch.as_ref()
        && (intent == OperatorPromptIntent::OwnerSendNow
            || authenticated_peer
            || !can_retry_codex_mismatch)
    {
        return Err(error.clone());
    }
    let route_query = intended_codex_thread_id.map_or_else(
        || session_query,
        |thread| {
            let mut query = session_route_query(None, thread);
            query.preferred_vendor = Some(codex_route::VENDOR_ID);
            query
        },
    );
    if antigravity_target.is_some()
        && claim
            .as_deref()
            .is_some_and(|guard| !guard.covers_session(session_id))
    {
        return Err(antigravity_prompt_target_refused());
    }
    let result = dispatch_operator_prompt_route(
        state,
        route_query,
        antigravity_target,
        claim.is_some(),
        |route| {
            // A second attempt reports its own route and transport evidence.
            deferred_vendor_mismatch = false;
            if route.canonical_vendor() == ANTIGRAVITY_VENDOR && antigravity_target.is_none() {
                let error = antigravity_prompt_target_refused();
                let message = error.to_string();
                terminal_error = Some(error);
                return Err(PushError::Failed(message));
            }
            if antigravity_target.is_none() {
                match state.prompt_queue_target(session_id) {
                    Ok(Some(target)) => {
                        if !target.accepts(route) {
                            return Err(PushError::NotConnected(
                                "resolved route does not serve the queued Antigravity session"
                                    .into(),
                            ));
                        }
                        // A retained queue can outlive passive identity evidence. Revalidate
                        // at the push boundary, including each rediscovery retry.
                        if !state.session_queue(session_id).is_empty()
                            && crate::lifecycle::rescan_route(state.route_files(), session_query)
                                .as_ref()
                                != Some(route)
                        {
                            return Err(PushError::NotConnected(
                                "queued session route is no longer current".into(),
                            ));
                        }
                    }
                    Err(()) => {
                        return Err(PushError::NotConnected(
                            "ambiguous queued session alias".into(),
                        ));
                    }
                    _ => {}
                }
            }
            #[cfg(test)]
            if REFUSE_PROMPT_PUSH.with(|hook| {
                if let Some(f) = hook.borrow_mut().take() {
                    f();
                    true
                } else {
                    false
                }
            }) {
                return Err(PushError::NotConnected("synthetic connect refusal".into()));
            }
            let actual_thread = route.codex_binding().map(|binding| binding.raw_thread_id());
            let codex_mismatch = match intended_codex_thread_id {
                Some(intended) => actual_thread != Some(intended),
                None => actual_thread.is_some() && !route.matches_session_id(session_id),
            };
            if intent == OperatorPromptIntent::OwnerSendNow && codex_mismatch {
                let error = codex_route_refusal();
                let message = error.to_string();
                terminal_error = Some(error);
                return Err(PushError::Failed(message));
            }
            let vendor_check = require_intended_vendor(route, intended_vendor);
            // Owners and the observer can rescan for the exact thread before
            // applying the vendor fence. An authenticated peer request must
            // refuse a different vendor immediately.
            if codex_mismatch
                && can_retry_codex_mismatch
                && (!authenticated_peer || vendor_check.is_ok())
            {
                deferred_vendor_mismatch = vendor_check.is_err();
                return Err(PushError::NotConnected(
                    "resolved route does not serve the intended Codex thread".into(),
                ));
            }
            if let Err(error) = vendor_check {
                let message = error.to_string();
                terminal_error = Some(error);
                return Err(PushError::Failed(message));
            }
            if codex_mismatch {
                let error = codex_route_refusal();
                let message = error.to_string();
                terminal_error = Some(error);
                return Err(PushError::Failed(message));
            }
            if actual_thread.is_none()
                && (pinned_native_session || concrete_non_alias_session_id(persona, session_id))
                && !crate::lifecycle::route_serves_session(
                    route,
                    persona,
                    session_id,
                    allow_empty_id_placeholder,
                )
            {
                let error = OperatorPromptError::SessionReplaced;
                let message = error.to_string();
                terminal_error = Some(error);
                return Err(PushError::Failed(message));
            }
            if let Some(thread) = actual_thread
                && !codex_evidence.from_queue
                && matches!(observed_codex, Ok(None))
            {
                // A newly found route may now be saved. Keep any registration
                // already selected, including if this request parks later.
                observed_codex = capture_codex_prompt_registration(
                    state.route_files(),
                    Some(thread),
                    codex_evidence.selected_registration,
                );
                if let Ok(Some(registration)) = &observed_codex {
                    codex_evidence.registration = Some(registration.clone());
                }
            }
            if let (Some(thread), Some(claim)) = (actual_thread, claim.as_deref_mut()) {
                let blocked = match claim_rediscovered_codex_peer(state, claim, session_id, thread)
                {
                    CodexPeerClaim::Unchanged => false,
                    CodexPeerClaim::Expanded { rollout } => {
                        codex_evidence.rediscovered_peer = Some((thread.to_owned(), rollout));
                        false
                    }
                    CodexPeerClaim::Blocked => true,
                };
                // The ordinary admission check did not have this exact source.
                // Honor native activity before a write, including on retries.
                let late_rollout = codex_evidence
                    .rediscovered_peer
                    .as_ref()
                    .filter(|(expanded, _)| expanded == thread)
                    .and_then(|(_, path)| path.as_deref());
                if blocked
                    || (intent == OperatorPromptIntent::Ordinary
                        && late_rollout.is_some_and(|path| {
                            crate::prompt_completion::queue_busy(path, thread) == Some(true)
                        }))
                {
                    let error = OperatorPromptError::CodexClaimDeferred {
                        thread: thread.to_owned(),
                    };
                    let message = error.to_string();
                    terminal_error = Some(error);
                    return Err(PushError::Failed(message));
                }
            }
            #[cfg(test)]
            if queued && QUEUED_TEST_DELIVERY.with(|flag| flag.get()) {
                QUEUED_DELIVERY_CALLS.with(|c| c.set(c.get() + 1));
                return Ok(OperatorPromptOutcome::TransportAccepted);
            }
            // An unbound owner prompt must never obtain Claude terminal authority by
            // rediscovery. Independently established peer delivery stays peer-only.
            if let fl_wire::identity::VendorRoute::Claude {
                pid,
                socket_path,
                key_path,
                ..
            } = route
            {
                if fl_wire::dispatcher::is_owner_sender(sender_name) {
                    return Err(PushError::Failed(
                        "Claude registration is unbound; re-register and resubmit".into(),
                    ));
                }
                return dispatch_claude_peer_operator_prompt(
                    *pid,
                    socket_path,
                    key_path.as_deref(),
                    sender_name,
                    body,
                    claim.as_deref_mut(),
                )
                .map_err(|error| {
                    let message = error.to_string();
                    terminal_error = Some(error);
                    PushError::Failed(message)
                });
            }
            // Use the exact source discovered with the expanded claim, even on a
            // pre-write retry for the same thread. Capture a new cursor for each attempt.
            use crate::prompt_completion::Submission;
            let expanded = codex_evidence
                .rediscovered_peer
                .as_ref()
                .filter(|(thread, _)| actual_thread == Some(thread.as_str()));
            codex_evidence.rediscovered_thread = expanded.map(|(thread, _)| thread.clone());
            codex_evidence.submission = match expanded {
                Some((thread, rollout)) => Some(Submission::capture(rollout.as_deref(), thread)),
                None => actual_thread
                    .filter(|thread| *thread == codex_evidence.thread)
                    .map(|thread| Submission::capture(codex_evidence.rollout, thread)),
            };
            let delivery = if actual_thread.is_some() {
                let delivery = match &observed_codex {
                    Ok(None) => Err(DispatchError::Refused(Refusal::Route)),
                    Ok(Some(observed)) => {
                        prompt_delivery::dispatch(state, observed, route, body, intent)
                    }
                    Err(refusal) => Err(DispatchError::Refused(refusal.clone())),
                };
                match delivery {
                    Ok(value) => Ok(value),
                    Err(DispatchError::Delivery(error)) => Err(error),
                    Err(DispatchError::Control(error)) => {
                        codex_evidence.native_control_failed = true;
                        Err(error)
                    }
                    Err(DispatchError::Refused(refusal)) => {
                        let error = match refusal {
                            Refusal::Route => codex_route_refusal(),
                            _ => OperatorPromptError::CodexJournal(refusal),
                        };
                        let message = error.to_string();
                        terminal_error = Some(error);
                        return Err(PushError::Failed(message));
                    }
                }
            } else {
                #[cfg(test)]
                if !queued && DIRECT_TEST_DELIVERY.with(|flag| flag.get()) {
                    DIRECT_DELIVERY_CALLS.with(|c| c.set(c.get() + 1));
                    Ok((OperatorPromptOutcome::TransportAccepted, None))
                } else {
                    push_operator_prompt_with_receipt(route, sender_name, body, intent)
                }
                #[cfg(not(test))]
                push_operator_prompt_with_receipt(route, sender_name, body, intent)
            };
            delivery
                .map(|(outcome, receipt)| {
                    codex_evidence.receipt =
                        receipt.filter(|_| codex_evidence.submission.is_some());
                    outcome
                })
                .map_err(|error| {
                    let error = match error {
                        WireOperatorPromptError::Push(error) => return error,
                        WireOperatorPromptError::CodexQueueNotSpawned { message, diagnosis } => {
                            OperatorPromptError::CodexQueueNotSpawned { message, diagnosis }
                        }
                        WireOperatorPromptError::CodexQueueUnconfirmed(message) => {
                            OperatorPromptError::CodexQueueUnconfirmed(message)
                        }
                        WireOperatorPromptError::AntigravityUnconfirmed(message) => {
                            OperatorPromptError::AntigravityUnconfirmed(message)
                        }
                        WireOperatorPromptError::CodexSteerNotLoaded { refusal, diagnosis } => {
                            OperatorPromptError::CodexSteerNotLoaded { refusal, diagnosis }
                        }
                        WireOperatorPromptError::Steer(error) => OperatorPromptError::Steer(error),
                    };
                    let message = error.to_string();
                    terminal_error = Some(error);
                    PushError::Failed(message)
                })
        },
    )?
    .ok_or_else(|| {
        if let Some(error) = saved_mismatch {
            error
        } else if intended_codex_thread_id.is_some() {
            codex_route_refusal()
        } else if (pinned_native_session || concrete_non_alias_session_id(persona, session_id))
            && let Some(entry) =
                persona.and_then(|name| state.route_files().load().get(name).cloned())
        {
            if entry.route.codex_binding().is_some()
                && !entry.route.matches_session_id(session_id)
                && (intent == OperatorPromptIntent::OwnerSendNow
                    || require_intended_vendor(&entry.route, intended_vendor).is_ok())
            {
                codex_route_refusal()
            } else if let Err(error) = require_intended_vendor(&entry.route, intended_vendor) {
                error
            } else if entry.route.session_identity().is_some()
                && !crate::lifecycle::route_serves_session(
                    &entry.route,
                    persona,
                    session_id,
                    allow_empty_id_placeholder,
                )
            {
                OperatorPromptError::SessionReplaced
            } else {
                OperatorPromptError::Push(PushError::NotConnected(no_route_error(
                    persona, session_id,
                )))
            }
        } else {
            OperatorPromptError::Push(PushError::NotConnected(no_route_error(persona, session_id)))
        }
    })?;
    #[cfg(test)]
    AFTER_PROMPT_DISPATCH.with(|hook| {
        if let Some(f) = hook.borrow_mut().take() {
            f();
        }
    });
    match terminal_error {
        Some(error) => Err(error),
        None => result.map_err(|error| match error {
            PushError::NotConnected(_) if deferred_vendor_mismatch => {
                OperatorPromptError::VendorMismatch
            }
            error => OperatorPromptError::Push(error),
        }),
    }
}

#[allow(clippy::too_many_arguments)]
fn dispatch_queued_operator_prompt_with_intent_for_session(
    state: &HubState,
    persona: Option<&str>,
    session_id: &str,
    sender_name: &str,
    body: &str,
    intent: OperatorPromptIntent,
    authenticated_peer: bool,
    intended_codex_thread_id: Option<&str>,
    claude_terminal: bool,
    claude_binding: Option<&fl_wire::vendor_adapter::ClaudeRegistrationBinding>,
    claude_stream: Option<&fl_host_proto::StreamId>,
    intended_vendor: Option<&str>,
    pinned_native_session: bool,
    allow_empty_id_placeholder: bool,
    antigravity_target: Option<&crate::PromptQueueTarget>,
    codex_evidence: &mut CodexDispatchEvidence<'_>,
    claim: Option<&mut crate::SessionDispatchGuard<'_>>,
) -> Result<OperatorPromptOutcome, OperatorPromptError> {
    #[cfg(test)]
    if let Some(err) = QUEUED_TEST_ERROR.with(|e| e.borrow().clone()) {
        QUEUED_DELIVERY_CALLS.with(|c| c.set(c.get() + 1));
        return Err(OperatorPromptError::Push(PushError::Failed(err)));
    }
    #[cfg(test)]
    if !claude_terminal
        && !pinned_native_session
        && intent != OperatorPromptIntent::OwnerSendNow
        && intended_codex_thread_id.is_none()
        && intended_vendor.is_none()
        && QUEUED_TEST_DELIVERY.with(|flag| flag.get())
        && matches!(state.prompt_queue_target(session_id), Ok(None))
    {
        QUEUED_DELIVERY_CALLS.with(|c| c.set(c.get() + 1));
        AFTER_PROMPT_DISPATCH.with(|hook| {
            if let Some(f) = hook.borrow_mut().take() {
                f();
            }
        });
        return Ok(OperatorPromptOutcome::TransportAccepted);
    }
    codex_evidence.from_queue = true;
    dispatch_operator_prompt_with_intent_for_session(
        state,
        persona,
        session_id,
        sender_name,
        body,
        intent,
        authenticated_peer,
        intended_codex_thread_id,
        claude_terminal,
        claude_binding,
        claude_stream,
        intended_vendor,
        pinned_native_session,
        allow_empty_id_placeholder,
        antigravity_target,
        codex_evidence,
        claim,
        #[cfg(test)]
        true,
    )
}

/// `delivered` remains transport compatibility only. The explicit stage identifies what
/// accepted input; even an app-server acknowledgment does not prove model consumption.
fn with_operator_delivery(
    mut data: Value,
    result: &Result<OperatorPromptOutcome, OperatorPromptError>,
) -> Value {
    let fields = match result {
        Ok(outcome) => {
            let mut fields = serde_json::to_value(outcome).unwrap();
            fields["delivered"] = json!(true);
            fields["delivery_error"] = Value::Null;
            fields
        }
        Err(error) => {
            let stage = match error {
                OperatorPromptError::Steer(CodexSteerError::Refused { .. })
                | OperatorPromptError::CodexSteerNotLoaded { .. }
                | OperatorPromptError::CodexQueueNotSpawned { .. }
                | OperatorPromptError::ClaudeRefused(_)
                | OperatorPromptError::ClaudePeerRefused(_)
                | OperatorPromptError::VendorMismatch
                | OperatorPromptError::SessionReplaced
                | OperatorPromptError::CodexJournal(_)
                | OperatorPromptError::AntigravityResetRefused { .. } => "refused",
                OperatorPromptError::Push(PushError::NotConnected(message))
                    if message.contains("re-register and resubmit") =>
                {
                    "refused"
                }
                OperatorPromptError::Push(PushError::NotConnected(_)) => "not_connected",
                OperatorPromptError::Held { .. }
                | OperatorPromptError::CodexClaimDeferred { .. } => "held",
                OperatorPromptError::Push(PushError::Failed(e))
                    if fl_wire::is_composer_occupied_zero_keys_error(e) =>
                {
                    "held"
                }
                _ => "unconfirmed",
            };
            let mut fields = json!({"delivery_stage":stage, "delivered":false, "delivery_error":error.to_string()});
            if stage == "held" {
                let reason = match error {
                    OperatorPromptError::CodexClaimDeferred { .. } => "session_busy",
                    _ => crate::composer_hold_reason(&error.to_string()),
                };
                fields["hold_reason"] = json!(reason);
            } else if stage == "refused" && matches!(error, OperatorPromptError::SessionReplaced) {
                fields["refusal_reason"] = json!("session_replaced");
            } else if stage == "refused"
                && matches!(
                    error,
                    OperatorPromptError::Push(_)
                        | OperatorPromptError::ClaudeRefused(_)
                        | OperatorPromptError::ClaudePeerRefused(_)
                        | OperatorPromptError::VendorMismatch
                )
            {
                fields["refusal_reason"] = json!("target_unverified");
            }
            match error {
                OperatorPromptError::Steer(refusal)
                | OperatorPromptError::CodexSteerNotLoaded { refusal, .. } => {
                    fields["failure_stage"] = json!(format!("{:?}", refusal.stage()));
                    fields["refusal_reason"] = refusal
                        .refusal_reason()
                        .map(|r| json!(format!("{r:?}")))
                        .unwrap_or(Value::Null);
                    if let OperatorPromptError::CodexSteerNotLoaded {
                        diagnosis: Some(diagnosis),
                        ..
                    } = error
                    {
                        fields["codex_thread_unavailable"] = json!(diagnosis);
                    }
                }
                OperatorPromptError::CodexJournal(refusal) => {
                    fields["refusal_reason"] = json!(refusal.code());
                }
                OperatorPromptError::AntigravityResetRefused { code, .. } => {
                    fields["refusal_reason"] = json!(code);
                }
                OperatorPromptError::CodexQueueNotSpawned { diagnosis, .. } => {
                    fields["failure_stage"] = json!(QueuedPromptFailureStage::QueueSpawn);
                    if let Some(diagnosis) = diagnosis {
                        fields["codex_thread_unavailable"] = json!(diagnosis);
                    }
                }
                _ => {}
            }
            fields
        }
    };
    data.as_object_mut()
        .unwrap()
        .extend(fields.as_object().unwrap().clone());
    data
}

const TRANSIENT_BUSY_RETRY_BUDGET: Duration = Duration::from_millis(250);
const TRANSIENT_BUSY_RETRY_INTERVAL: Duration = Duration::from_millis(15);

fn is_in_request_retryable_busy(error: &OperatorPromptError) -> bool {
    match error {
        OperatorPromptError::CodexJournal(refusal) => refusal.should_retry_in_request(),
        OperatorPromptError::AntigravityResetRefused {
            code: ROUTE_REGISTRATION_BUSY,
            ..
        } => true,
        _ => false,
    }
}

fn transient_queue_hold_reason(error: &OperatorPromptError) -> Option<&'static str> {
    match error {
        OperatorPromptError::CodexJournal(refusal) => refusal.hold_reason(),
        OperatorPromptError::AntigravityResetRefused {
            code: ROUTE_REGISTRATION_BUSY,
            ..
        } => Some(ROUTE_REGISTRATION_BUSY),
        _ => None,
    }
}

fn retry_on_transient_busy<T>(
    mut op: impl FnMut() -> Result<T, OperatorPromptError>,
) -> Result<T, OperatorPromptError> {
    let mut retry_deadline: Option<Instant> = None;
    loop {
        let attempt_started = Instant::now();
        #[cfg(test)]
        TRANSIENT_BUSY_ATTEMPTS.with(|c| c.set(c.get() + 1));
        match op() {
            Err(err) if is_in_request_retryable_busy(&err) => {
                let attempt_elapsed = attempt_started.elapsed();
                #[cfg(test)]
                let hook_ran = BEFORE_TRANSIENT_BUSY_RETRY.with(|hook| {
                    if let Some(f) = hook.borrow_mut().take() {
                        f();
                        true
                    } else {
                        false
                    }
                });
                #[cfg(not(test))]
                let hook_ran = false;
                let now = Instant::now();
                let deadline = match retry_deadline {
                    Some(deadline) => deadline,
                    None if !hook_ran && attempt_elapsed >= TRANSIENT_BUSY_RETRY_BUDGET => {
                        return Err(err);
                    }
                    None => *retry_deadline.insert(now + TRANSIENT_BUSY_RETRY_BUDGET),
                };
                let remaining = deadline.saturating_duration_since(now);
                if remaining.is_zero() {
                    return Err(err);
                }
                std::thread::sleep(TRANSIENT_BUSY_RETRY_INTERVAL.min(remaining));
            }
            result => return result,
        }
    }
}

fn log_operator_prompt_delivery(data: &Value, fallback_stage: &str) {
    let Some(prompt_id) = data["prompt_id"].as_str() else {
        return;
    };
    let target = data["persona"]
        .as_str()
        .filter(|value| !value.is_empty())
        .or_else(|| {
            data["session_id"]
                .as_str()
                .filter(|value| !value.is_empty())
        })
        .unwrap_or("unknown");
    let stage = data["delivery_stage"].as_str().unwrap_or(fallback_stage);
    let reason = data["hold_reason"]
        .as_str()
        .or_else(|| data["refusal_reason"].as_str())
        .or_else(|| data["queued_prompt"]["admission_wait_reason"].as_str())
        .unwrap_or(stage);
    operator_prompt_delivery_log(target, prompt_id, stage, reason);
}

pub(crate) fn operator_prompt_delivery_log(
    target: &str,
    prompt_id: &str,
    stage: &str,
    reason: &str,
) {
    // Callers pass server-issued IDs, target identifiers, and closed stage/reason codes.
    eprintln!(
        "hub: operator prompt prompt_id={prompt_id:?} session={target:?} stage={stage:?} reason={reason:?}"
    );
}

fn operator_prompt_rejected(data: &Value) -> bool {
    matches!(
        data["delivery_stage"].as_str(),
        Some("held" | "refused" | "not_connected")
    )
}

fn apply_queued_transient_hold(data: &mut Value, hold_reason: &str) {
    data["delivery_stage"] = json!("held");
    data["hold_reason"] = json!(hold_reason);
    if let Some(fields) = data.as_object_mut() {
        fields.remove("refusal_reason");
    }
}

fn apply_queued_refusal(data: &mut Value, queue: &[crate::QueuedOperatorPrompt], prompt_id: &str) {
    if let Some(item) = queue.iter().find(|item| item.id == prompt_id)
        && let Some(reason) = item.refusal_reason.as_deref()
    {
        data["delivery_stage"] = json!("refused");
        data["refusal_reason"] = json!(reason);
        data["delivery_error"] = json!(item.delivery_error);
        if let Some(fields) = data.as_object_mut() {
            fields.remove("hold_reason");
        }
    }
}

fn complete_operator_queue_item(
    state: &HubState,
    item: &crate::QueuedOperatorPrompt,
    result: &Result<OperatorPromptOutcome, OperatorPromptError>,
    auto_drain: bool,
    pre_claim: Option<&crate::PreClaimHoldState>,
) -> (Vec<crate::QueuedOperatorPrompt>, bool) {
    let (key, id) = (item.session_id.as_str(), item.id.as_str());
    match result {
        Err(OperatorPromptError::Held { reason, stream }) => (
            state.finish_bound_claude_hold(key, id, reason.clone(), stream.clone()),
            true,
        ),
        Err(error @ OperatorPromptError::SessionReplaced) => (
            state.hold_refused_queued_prompt(
                key,
                id,
                error.to_string(),
                Some("session_replaced"),
                None,
                None,
            ),
            true,
        ),
        Err(
            error @ (OperatorPromptError::ClaudeRefused(_)
            | OperatorPromptError::ClaudePeerRefused(_)
            | OperatorPromptError::VendorMismatch),
        ) => (
            state.hold_refused_queued_prompt(
                key,
                id,
                error.to_string(),
                Some("target_unverified"),
                None,
                None,
            ),
            true,
        ),
        Err(
            error @ (OperatorPromptError::ClaudeUnconfirmed
            | OperatorPromptError::CodexQueueUnconfirmed(_)
            | OperatorPromptError::AntigravityUnconfirmed(_)),
        ) => (
            state.finish_unconfirmed_queued_prompt(key, id, error.to_string()),
            true,
        ),
        Err(OperatorPromptError::Push(
            PushError::NotConnected(message) | PushError::Failed(message),
        )) if message.contains("re-register and resubmit") => (
            state.hold_refused_queued_prompt(
                key,
                id,
                message.clone(),
                Some("target_unverified"),
                None,
                None,
            ),
            true,
        ),
        Err(error) if transient_queue_hold_reason(error).is_some() => {
            let hold_reason = transient_queue_hold_reason(error).unwrap();
            state.finish_transient_busy_queued_prompt(
                key,
                id,
                error.to_string(),
                hold_reason,
                auto_drain,
                pre_claim,
            )
        }
        Err(OperatorPromptError::AntigravityResetRefused {
            code: ANTIGRAVITY_REGISTRATION_UNVERIFIED | ANTIGRAVITY_ROUTE_MISSING,
            message,
        }) if auto_drain => (
            state.finish_queued_prompt(key, id, Err(PushError::NotConnected((*message).into()))),
            true,
        ),
        Err(OperatorPromptError::AntigravityResetRefused { code, message }) => (
            state.hold_refused_queued_prompt(key, id, (*message).into(), Some(code), None, None),
            true,
        ),
        Err(OperatorPromptError::CodexJournal(refusal)) => (
            state.hold_refused_queued_prompt(
                key,
                id,
                refusal.to_string(),
                Some(refusal.code()),
                None,
                None,
            ),
            true,
        ),
        Err(error @ OperatorPromptError::CodexSteerNotLoaded { diagnosis, .. }) => (
            state.hold_refused_queued_prompt(key, id, error.to_string(), None, None, *diagnosis),
            true,
        ),
        Err(error @ OperatorPromptError::CodexQueueNotSpawned { diagnosis, .. }) => (
            state.hold_refused_queued_prompt(
                key,
                id,
                error.to_string(),
                None,
                Some(QueuedPromptFailureStage::QueueSpawn),
                *diagnosis,
            ),
            true,
        ),
        Err(OperatorPromptError::Steer(error @ CodexSteerError::Refused { .. })) => (
            state.hold_refused_queued_prompt(key, id, error.to_string(), None, None, None),
            true,
        ),
        _ => (
            state.finish_queued_prompt(
                key,
                id,
                result.clone().map(|_| ()).map_err(|error| match error {
                    OperatorPromptError::Push(error) => error,
                    error @ OperatorPromptError::CodexClaimDeferred { .. } => {
                        PushError::NotConnected(error.to_string())
                    }
                    other => PushError::Failed(other.to_string()),
                }),
            ),
            true,
        ),
    }
}

fn dispatch_unpinned_bridge_prompt(
    state: &HubState,
    persona: Option<&str>,
    session_id: &str,
    sender_name: &str,
    body: &str,
) -> bool {
    let mut generic_attempt = false;
    let result = dispatch_to_session_route(state, persona, session_id, |route| {
        generic_attempt = route.canonical_vendor() != ANTIGRAVITY_VENDOR;
        if !generic_attempt {
            return Err(PushError::Failed(
                antigravity_prompt_target_refused().to_string(),
            ));
        }
        if route.codex_binding().is_some()
            && ferrohost_codex_terminal::delivery::is_compact_command(body)
        {
            let _workspace = prompt_delivery::admit_control(state)
                .map_err(|refusal| PushError::Failed(refusal.to_string()))?;
            return push_operator_prompt_to_route(route, sender_name, body);
        }
        push_operator_prompt_to_route(route, sender_name, body)
    });
    let Ok(result) = result else {
        return false;
    };
    #[cfg(test)]
    AFTER_PROMPT_DISPATCH.with(|hook| {
        if let Some(f) = hook.borrow_mut().take() {
            f();
        }
    });
    // An unpinned Antigravity refusal or absent route reached no receiver and
    // must leave any previous dispatch baseline in place.
    if generic_attempt {
        state.mark_session_in_flight_released(session_id);
    }
    result.is_ok()
}

/// Automatically drain and dispatch the next queued operator prompt for any session whose
/// transcript/in-flight state has transitioned from busy to idle.
pub fn drain_ready_session_queues(state: &HubState) {
    drain_ready_session_queues_at(state, stamp::now().unix_millis() as i64);
}

fn drain_ready_session_queues_at(state: &HubState, now_ms: i64) {
    if !state.queue_available() {
        return;
    }
    let keys = state.queued_session_keys();
    if keys.is_empty() {
        return;
    }
    let snap = {
        let Ok(store) = state.open_store() else {
            return;
        };
        snapshot_discovery_store(&store)
    };
    let home = state.config.home_override.as_deref();
    let mut raw_candidates: Vec<(String, crate::QueuedOperatorPrompt)> = Vec::new();
    for key in &keys {
        let queue = state.session_queue(key);
        for head in distinct_adapter_queue_heads(&queue) {
            raw_candidates.push((key.clone(), head));
        }
    }
    let needs_initial_sessions = raw_candidates.iter().any(|(key, head)| {
        if head.is_recovered()
            || head.claude_binding.is_some()
            || head.claude_terminal
            || legacy_owner_unclassified(head)
            || head.antigravity_target.is_some()
            || (head.codex_registration.is_some() && head.intended_codex_thread_id.is_some())
            || item_keeps_verbatim_session_id(head)
        {
            return false;
        }
        matches!(state.prompt_queue_target(key), Ok(None))
    });
    let initial_sessions =
        needs_initial_sessions.then(|| lookup_sessions(&snap, state.route_files()));
    let mut keys_by_canonical: BTreeMap<String, Vec<(String, Option<String>)>> = BTreeMap::new();
    let mut ordered_candidates: Vec<(u64, String, crate::QueuedOperatorPrompt)> =
        Vec::with_capacity(raw_candidates.len());
    for (key, head) in raw_candidates {
        let canonical =
            queued_item_canonical_id(state, initial_sessions.as_deref().unwrap_or(&[]), &head)
                .unwrap_or_else(|()| key.clone());
        let key_adapter = head.item_adapter().map(str::to_owned).or_else(|| {
            resolved_session_adapter(initial_sessions.as_deref().unwrap_or(&[]), &key, &canonical)
                .exact()
                .map(str::to_owned)
        });
        keys_by_canonical
            .entry(canonical)
            .or_default()
            .push((key.clone(), key_adapter));
        let seq = head.admission_seq();
        ordered_candidates.push((seq, key, head));
    }
    ordered_candidates.sort_by(|(seq_a, key_a, item_a), (seq_b, key_b, item_b)| {
        seq_a
            .cmp(seq_b)
            .then_with(|| key_a.cmp(key_b))
            .then_with(|| item_a.id.cmp(&item_b.id))
    });

    for (_, session_id, candidate) in ordered_candidates {
        // Keep the discovered path across the dispatch: if the file disappears before
        // the post-send observation, it is unknown rather than a new empty transcript.
        let candidate_adapter = candidate.item_adapter().map(str::to_owned);
        let current_queue = state.session_queue(&session_id);
        let Some(head) = current_queue
            .iter()
            .find(|item| crate::item_matches_adapter(item, candidate_adapter.as_deref()))
            .filter(|item| item.id == candidate.id)
            .cloned()
        else {
            continue;
        };
        if head.is_recovered() {
            continue;
        }
        if head
            .intended_codex_thread_id
            .as_deref()
            .is_some_and(|id| fl_wire::identity::load_decommissioned_session_ids(home).contains(id))
        {
            // Keep the original queue and its admission evidence available to the owner.
            continue;
        }
        if (head.claude_terminal && head.claude_binding.is_none())
            || legacy_owner_unclassified(&head)
        {
            if let Some((claimed, claim)) = state.claim_queued_for_dispatch_with_codex_alias(
                &session_id,
                &session_id,
                None,
                candidate_adapter.as_deref(),
                &head.id,
                false,
            ) {
                let queue = state.hold_refused_queued_prompt(
                    &session_id,
                    &head.id,
                    "Queue destination is unverified; re-register and resubmit".into(),
                    Some("target_unverified"),
                    None,
                    None,
                );
                operator_prompt_delivery_log(
                    claimed.persona.as_deref().unwrap_or(&claimed.session_id),
                    &head.id,
                    "refused",
                    "target_unverified",
                );
                claim.finish();
                let has_collision = queue_has_multi_adapter_items(&current_queue)
                    || queue_has_multi_adapter_items(&queue);
                let filtered = filter_queue_for_adapter(&queue, claimed.item_adapter());
                let broadcast_session = broadcast_queue_session_id(
                    &claimed.session_id,
                    claimed.item_adapter(),
                    claimed.persona.as_deref(),
                    has_collision,
                );
                state.broadcast(
                    "session",
                    "queue_updated",
                    json!({
                        "session_id": broadcast_session, "persona": claimed.persona,
                        "is_busy": true, "queue": filtered,
                    }),
                );
            }
            continue;
        }
        let pinned = head.claude_binding.as_ref();
        let (sessions, saved_routes) = if pinned.is_some() {
            (Vec::new(), state.route_files().load())
        } else {
            lookup_sessions_with_routes(&snap, state.route_files())
        };
        let canonical_id = match queued_item_canonical_id(state, &sessions, &head) {
            Ok(id) => id,
            Err(()) => {
                let queue = state.note_pending_queue_error(&session_id, "ambiguous queued session alias; use the original session ID to resolve or discard its queue");
                state.broadcast(
                    "session",
                    "queue_updated",
                    json!({
                        "session_id": session_id,
                        "persona": queue.first().and_then(|item| item.persona.as_deref()),
                        "is_busy": true,
                        "queue": queue,
                    }),
                );
                continue;
            }
        };
        let resolved_adapter = if let Some(adapter) = head.item_adapter() {
            ResolvedSessionAdapter::Exact(adapter.to_owned())
        } else {
            resolved_session_adapter(&sessions, &session_id, &canonical_id)
        };
        if resolved_adapter.is_ambiguous() {
            continue;
        }
        let expected_adapter = resolved_adapter.exact().map(str::to_owned);
        let is_codex_adapter = resolved_adapter.is_codex_compatible();
        let has_collision = has_multi_adapter_id_collision(&sessions, &canonical_id)
            || crate::discovery::routes_have_multi_adapter_id_collision(
                &saved_routes,
                &snap,
                &canonical_id,
            )
            || queue_has_multi_adapter_items(&current_queue);
        let codex_legacy_key = is_codex_adapter
            .then(|| exact_codex_legacy_queue_key(state, &sessions, &canonical_id))
            .flatten();
        let codex_legacy = codex_legacy_key.as_deref();
        let mut sibling_keys: Vec<&str> = keys_by_canonical
            .get(&canonical_id)
            .map(|group| {
                group
                    .iter()
                    .filter(|(_, adapter)| {
                        adapters_compatible(expected_adapter.as_deref(), adapter.as_deref())
                    })
                    .map(|(key, _)| key.as_str())
                    .collect()
            })
            .unwrap_or_else(|| vec![session_id.as_str()]);
        if !sibling_keys.contains(&session_id.as_str()) {
            sibling_keys.push(&session_id);
        }
        if !sibling_keys.contains(&canonical_id.as_str()) {
            sibling_keys.push(&canonical_id);
        }
        if let Some(legacy) = codex_legacy
            && !sibling_keys.contains(&legacy)
        {
            sibling_keys.push(legacy);
        }
        let mut files = TranscriptReads::default();
        let prompt_id = head.id.clone();
        if !state.is_oldest_queue_head_among_for_adapter(
            &sibling_keys,
            expected_adapter.as_deref(),
            &prompt_id,
        ) {
            continue;
        }
        let exact_id_sessions: Vec<DiscoveredSessionSummary> =
            if item_keeps_verbatim_session_id(&head) {
                sessions
                    .iter()
                    .filter(|session| session.id == canonical_id)
                    .cloned()
                    .collect()
            } else {
                Vec::new()
            };
        let transcript_sessions = if item_keeps_verbatim_session_id(&head) {
            exact_id_sessions.as_slice()
        } else {
            sessions.as_slice()
        };
        let turns = transcript_observation_for_adapter_from_sessions(
            &canonical_id,
            expected_adapter.as_deref(),
            transcript_sessions,
            &snap,
            home,
            &mut files,
        );
        // Old or deserialized Claude items do not carry registration authority.
        // Keep them visible; never auto-bind them from the current route.
        let old_unbound_claude = head.claude_binding.is_none()
            && fl_wire::dispatcher::is_owner_sender(&head.by)
            && head
                .item_adapter()
                .is_none_or(|adapter| adapter.eq_ignore_ascii_case(claude_route::VENDOR_ID))
            && (head.claude_terminal
                || session_id.to_ascii_lowercase().starts_with("claude:")
                || sessions
                    .iter()
                    .any(|session| session.id == canonical_id && session.adapter == "claude"));
        if old_unbound_claude {
            if let Some((item, claim)) = state.claim_queued_for_dispatch_with_codex_alias(
                &canonical_id,
                &session_id,
                None,
                expected_adapter.as_deref(),
                &prompt_id,
                false,
            ) {
                let queue = state.hold_refused_queued_prompt(
                    &session_id,
                    &prompt_id,
                    "Claude registration is unbound; re-register and resubmit".into(),
                    Some("target_unverified"),
                    None,
                    None,
                );
                operator_prompt_delivery_log(
                    item.persona.as_deref().unwrap_or(&item.session_id),
                    &prompt_id,
                    "refused",
                    "target_unverified",
                );
                claim.finish();
                let item_adapter = item.item_adapter().or(expected_adapter.as_deref());
                let filtered = filter_queue_for_adapter(&queue, item_adapter);
                let broadcast_session = broadcast_queue_session_id(
                    &item.session_id,
                    item_adapter,
                    item.persona.as_deref(),
                    has_collision || queue_has_multi_adapter_items(&queue),
                );
                state.broadcast(
                    "session",
                    "queue_updated",
                    json!({
                        "session_id": broadcast_session, "persona": item.persona,
                        "is_busy": true, "queue": filtered,
                    }),
                );
            }
            continue;
        }
        // A composer-occupied hold is retried only when a passive, key-free probe
        // positively observes a clean composer (`Some(true)`) on the backoff
        // schedule in `HubState`.
        if state.is_composer_held_prompt(&session_id, &prompt_id) {
            let held = &head;
            if held.claude_terminal && held.claude_stream.is_none() {
                // Legacy Claude holds lack a stream pin and cannot auto-retry.
                continue;
            }
            if state.note_composer_hold_probe(&prompt_id, now_ms).is_none() {
                continue;
            }
            let mut reason_changed = false;
            let ready = if let Some((binding, stream)) = held
                .claude_binding
                .as_ref()
                .zip(held.claude_stream.as_ref())
            {
                match drain_bound_composer_probe(binding, stream) {
                    Ok(()) => Some(true),
                    Err(ClaudeBoundError::Refused(_)) => {
                        if let Some((_, claim)) = state.claim_queued_for_dispatch_with_codex_alias(
                            &canonical_id,
                            &session_id,
                            None,
                            expected_adapter.as_deref(),
                            &prompt_id,
                            false,
                        ) {
                            state.hold_refused_queued_prompt(
                                &session_id,
                                &prompt_id,
                                crate::PARKED_PROMPT_REPLACED.into(),
                                Some("session_replaced"),
                                None,
                                None,
                            );
                            claim.finish();
                            operator_prompt_delivery_log(
                                held.persona.as_deref().unwrap_or(&session_id),
                                &prompt_id,
                                "refused",
                                "session_replaced",
                            );
                            let broadcast_session = broadcast_queue_session_id(
                                &session_id,
                                held.item_adapter().or(expected_adapter.as_deref()),
                                held.persona.as_deref(),
                                has_collision,
                            );
                            state.broadcast(
                                "session",
                                "queue_updated",
                                json!({
                                    "session_id": broadcast_session, "persona": held.persona,
                                }),
                            );
                        }
                        continue;
                    }
                    Err(ClaudeBoundError::Held { reason, .. }) => {
                        let hold_reason = crate::composer_hold_reason(&reason);
                        reason_changed =
                            state.update_bound_hold_reason(&session_id, &prompt_id, reason);
                        if reason_changed {
                            operator_prompt_delivery_log(
                                held.persona.as_deref().unwrap_or(&session_id),
                                &prompt_id,
                                "held",
                                hold_reason,
                            );
                        }
                        None
                    }
                    Err(ClaudeBoundError::Delivery(_)) => None,
                }
            } else {
                drain_composer_probe(state.route_files(), held, &canonical_id)
            };
            let exhausted =
                ready != Some(true) && state.mark_hold_retries_exhausted(&session_id, &prompt_id);
            if exhausted {
                operator_prompt_delivery_log(
                    held.persona.as_deref().unwrap_or(&session_id),
                    &prompt_id,
                    "held",
                    "retries_exhausted",
                );
            }
            if reason_changed || exhausted {
                let paired =
                    codex_legacy.map(|legacy| state.codex_queue_view(&canonical_id, legacy));
                let item_adapter = held.item_adapter().or(expected_adapter.as_deref());
                let mut event = json!({"persona": held.persona, "is_busy": true});
                if let Some(view) = &paired {
                    let broadcast_session = broadcast_queue_session_id(
                        &canonical_id,
                        item_adapter,
                        held.persona.as_deref(),
                        has_collision,
                    );
                    event["session_id"] = json!(broadcast_session);
                    event["queue"] = json!(view.queue);
                } else {
                    let raw_queue = state.session_queue(&session_id);
                    let filtered = filter_queue_for_adapter(&raw_queue, item_adapter);
                    let broadcast_session = broadcast_queue_session_id(
                        &session_id,
                        item_adapter,
                        held.persona.as_deref(),
                        has_collision || queue_has_multi_adapter_items(&raw_queue),
                    );
                    event["session_id"] = json!(broadcast_session);
                    event["queue"] = json!(filtered);
                }
                record_paired_queue_uncertainty(&mut event, paired.as_ref());
                state.broadcast("session", "queue_updated", event);
            }
            if !state.release_composer_held_prompt(&session_id, &prompt_id, ready) {
                continue;
            }
        }
        let codex_rollout = is_codex_adapter
            .then(|| crate::discovery::codex_rollout_path(&canonical_id, &sessions))
            .flatten();
        if state.is_transient_busy_auto_retry_deferred(&prompt_id) {
            continue;
        }
        let session_busy = state.is_session_busy_for_prompt_for_adapter(
            &canonical_id,
            turns.as_deref(),
            codex_rollout,
            codex_legacy,
            expected_adapter.as_deref(),
            !has_collision,
        );
        if !session_busy
            && let Some((item, mut claim)) = state.claim_queued_for_dispatch_with_siblings(
                &canonical_id,
                &session_id,
                codex_legacy,
                &sibling_keys,
                expected_adapter.as_deref(),
                &prompt_id,
                true,
            )
        {
            let accepted_at = stamp::now().to_string();
            let mut codex_evidence = CodexDispatchEvidence::new(&canonical_id, codex_rollout);
            codex_evidence.registration = item.codex_registration.clone();
            let delivery_res = dispatch_queued_operator_prompt_with_intent_for_session(
                state,
                item.persona.as_deref(),
                &canonical_id,
                &item.by,
                &item.effective_body,
                OperatorPromptIntent::Ordinary,
                false,
                item.intended_codex_thread_id.as_deref(),
                item.claude_terminal,
                item.claude_binding.as_ref(),
                item.claude_stream.as_ref(),
                queued_non_claude_vendor(&item).or(item.intended_vendor.as_deref()),
                item.pinned_native_session,
                item.empty_id_placeholder,
                item.antigravity_target.as_ref(),
                &mut codex_evidence,
                Some(&mut claim),
            );
            let (completed_queue, queue_state_changed) = complete_operator_queue_item(
                state,
                &item,
                &delivery_res,
                true,
                claim.pre_claim_hold(),
            );
            if !state.queue_available() {
                // Drop the unfinished claim with its uncertainty intact.
                state.broadcast(
                    "session",
                    "queue_updated",
                    json!({"session_id": item.session_id}),
                );
                return;
            }
            #[cfg(test)]
            AFTER_QUEUE_FINISH.with(|hook| {
                if let Some(f) = hook.borrow_mut().take() {
                    f();
                }
            });
            let zero_key_hold = matches!(
                delivery_res,
                Err(OperatorPromptError::Held { .. }
                    | OperatorPromptError::CodexClaimDeferred { .. })
            ) || state.is_composer_held_prompt(&session_id, &item.id);
            if !codex_evidence.handle_prompt_flight(
                state,
                &canonical_id,
                &item.effective_body,
                &delivery_res,
            ) && !zero_key_hold
                && !matches!(
                    delivery_res,
                    Err(OperatorPromptError::ClaudeRefused(_)
                        | OperatorPromptError::ClaudePeerRefused(_)
                        | OperatorPromptError::VendorMismatch
                        | OperatorPromptError::SessionReplaced
                        | OperatorPromptError::CodexJournal(_)
                        | OperatorPromptError::AntigravityResetRefused { .. }
                        | OperatorPromptError::Steer(CodexSteerError::Refused { .. })
                        | OperatorPromptError::CodexSteerNotLoaded { .. }
                        | OperatorPromptError::CodexQueueNotSpawned { .. }
                        | OperatorPromptError::Push(PushError::NotConnected(_)))
                )
            {
                match delivery_res {
                    Err(OperatorPromptError::CodexQueueUnconfirmed(_)) => {
                        state.mark_codex_dispatch_unconfirmed(
                            &canonical_id,
                            crate::UnconfirmedOrigin::Queued,
                        );
                    }
                    Err(OperatorPromptError::ClaudeUnconfirmed) => {
                        state.mark_claude_delivery_unconfirmed(
                            &canonical_id,
                            crate::UnconfirmedOrigin::Queued,
                        );
                    }
                    Err(OperatorPromptError::AntigravityUnconfirmed(_)) => {
                        state.mark_antigravity_delivery_unconfirmed(
                            &canonical_id,
                            crate::UnconfirmedOrigin::Queued,
                        );
                    }
                    _ => {
                        let item_adapter = item.item_adapter().or(expected_adapter.as_deref());
                        let after = transcript_observation_for_adapter_from_sessions(
                            &canonical_id,
                            item_adapter,
                            transcript_sessions,
                            &snap,
                            home,
                            &mut files,
                        );
                        if claude_transport_accepted(&claim, &delivery_res) {
                            state.mark_claude_prompt_accepted(&canonical_id, after.as_deref());
                        } else {
                            state.mark_session_in_flight_from_observation_for_adapter(
                                &canonical_id,
                                after.as_deref(),
                                item_adapter,
                            );
                        }
                    }
                }
                if matches!(
                    delivery_res,
                    Err(OperatorPromptError::ClaudeUnconfirmed
                        | OperatorPromptError::CodexQueueUnconfirmed(_)
                        | OperatorPromptError::AntigravityUnconfirmed(_)
                        | OperatorPromptError::Push(PushError::Failed(_)))
                ) {
                    state.associate_unconfirmed_queue_for_adapter(
                        &canonical_id,
                        &session_id,
                        &item.id,
                        item.item_adapter().or(expected_adapter.as_deref()),
                    );
                }
            }
            let pair =
                dispatch_codex_queue_pair(&claim, &delivery_res).filter(|(native, legacy)| {
                    item.session_id == *native || item.session_id == *legacy
                });
            claim.finish();
            let paired = pair
                .as_ref()
                .map(|(native, legacy)| state.codex_queue_view(native, legacy));
            let item_adapter = item.item_adapter().or(expected_adapter.as_deref());
            let filtered_queue = filter_queue_for_adapter(
                paired
                    .as_ref()
                    .map_or(completed_queue.as_slice(), |view| view.queue.as_slice()),
                item_adapter,
            );
            let queue = filtered_queue.as_slice();
            let event_session = pair
                .as_ref()
                .map_or(item.session_id.as_str(), |(native, _)| native);
            let event_persona = item.persona.as_deref().or_else(|| {
                sessions
                    .iter()
                    .find(|session| {
                        session.id == event_session
                            && adapters_compatible(item_adapter, Some(&session.adapter))
                    })
                    .and_then(|session| session.persona.as_deref())
            });
            let broadcast_session = broadcast_queue_session_id(
                event_session,
                item_adapter,
                event_persona,
                has_collision || queue_has_multi_adapter_items(&completed_queue),
            );
            let mut sent_data = with_operator_delivery(
                json!({
                    "session_id": event_session,
                    "persona": item.persona,
                    "status": if delivery_res.is_ok() { "sent" } else { "delivery_failed" },
                    "queued": delivery_res.is_err(),
                    "is_busy": true,
                    "accepted_at": accepted_at,
                    "queued_at": item.created_at,
                    "prompt_id": item.id,
                    "prompt": item.prompt,
                    "effective_body": item.effective_body,
                    "by": item.by,
                    "queue": queue,
                    "attachments": item.attachments,
                }),
                &delivery_res,
            );
            record_paired_queue_uncertainty(&mut sent_data, paired.as_ref());
            if let Some(hold_reason) = delivery_res
                .as_ref()
                .err()
                .and_then(transient_queue_hold_reason)
            {
                apply_queued_transient_hold(&mut sent_data, hold_reason);
            }
            apply_queued_refusal(&mut sent_data, &completed_queue, &item.id);
            log_operator_prompt_delivery(&sent_data, "unknown");
            if !operator_prompt_rejected(&sent_data) {
                state.broadcast("session", "prompt_sent", sent_data);
            }
            if queue_state_changed {
                let mut event = json!({
                    "session_id": broadcast_session,
                    "persona": item.persona,
                    "is_busy": true,
                    "queue": queue.iter().filter(|item| !item.retained_as_draft).collect::<Vec<_>>(),
                });
                record_paired_queue_uncertainty(&mut event, paired.as_ref());
                state.broadcast("session", "queue_updated", event);
            }
        }
    }
}

/// Refusal for a queued-prompt verb (send-now, PATCH, DELETE) when the caller neither owns
/// the hub nor queued this item. Peers can queue operator prompts; the item's `by` records
/// its sender, so a peer may act only when that is its own authenticated, non-owner name.
/// `None` also when the item is absent: the caller's normal 404/409 path then applies.
fn queued_prompt_refusal(
    authority: &HubAuthority,
    item: Option<&crate::QueuedOperatorPrompt>,
) -> Option<HttpResponse> {
    let item = item?;
    if authority.is_owner()
        || (!item.claude_terminal
            && !fl_wire::dispatcher::is_owner_sender(&item.by)
            && authority.actor_name() == item.by)
    {
        return None;
    }
    Some(HttpResponse::json(
        403,
        json!({ "error": "only the owner or the peer that queued this prompt may change it" }),
    ))
}

fn handle_post_queued_prompt_send_now(
    state: &HubState,
    authority: &HubAuthority,
    raw_session_id: &str,
    prompt_id: &str,
) -> HttpResponse {
    // Locate a retained binding by the exact queue id and one of its own aliases,
    // without consulting discovery or re-resolving its destination.
    let pinned = state
        .queued_session_keys()
        .into_iter()
        .flat_map(|key| state.session_queue(&key))
        .find(|item| {
            item.id == prompt_id && (item.claude_terminal || legacy_owner_unclassified(item)) && {
                let persona = item
                    .claude_binding
                    .as_ref()
                    .map(|binding| binding.persona_name())
                    .or(item.persona.as_deref());
                raw_session_id == item.session_id
                    || persona.is_some_and(|name| raw_session_id.eq_ignore_ascii_case(name))
                    || fl_wire::identity::parse_hosted_identity(raw_session_id)
                        .ok()
                        .is_some_and(|(vendor, name)| {
                            vendor == "claude" && persona == Some(name.as_str())
                        })
            }
        });
    let ResolvedQueuedTarget {
        mut canonical_id,
        persona: target_persona,
        codex_legacy,
        expected_adapter,
        requested_is_persona,
        has_multi_adapter_collision,
    } = if let Some(item) = pinned.as_ref() {
        let pinned_canonical = item
            .claude_binding
            .as_ref()
            .map(|binding| binding.native_session().to_string())
            .unwrap_or_else(|| item.session_id.clone());
        let bare_id_request = fl_wire::identity::parse_hosted_identity(raw_session_id).is_err()
            && item
                .persona
                .as_deref()
                .is_none_or(|p| !raw_session_id.trim().eq_ignore_ascii_case(p));
        // Inspect only the saved route table (zero host scan) so pinned Claude Send Now
        // keeps its no-discovery guarantee while still detecting bare-ID adapter collisions.
        let saved_routes = state.route_files().load();
        let collision = crate::discovery::routes_have_multi_adapter_id_collision(
            &saved_routes,
            &DiscoveryStoreSnapshot::default(),
            &pinned_canonical,
        );
        let adapter = if bare_id_request
            && collision
            && !saved_routes.entries.contains_key(raw_session_id.trim())
        {
            ResolvedSessionAdapter::Ambiguous
        } else {
            item.item_adapter()
                .map(|adapter| ResolvedSessionAdapter::Exact(adapter.to_owned()))
                .unwrap_or(ResolvedSessionAdapter::None)
        };
        ResolvedQueuedTarget {
            canonical_id: pinned_canonical,
            persona: item.persona.clone(),
            codex_legacy: None,
            expected_adapter: adapter,
            requested_is_persona: item
                .persona
                .as_deref()
                .is_some_and(|p| p.eq_ignore_ascii_case(raw_session_id.trim())),
            has_multi_adapter_collision: collision,
        }
    } else {
        match state.prompt_queue_target(raw_session_id) {
            Ok(Some(target)) => {
                let requested_is_persona = target
                    .persona
                    .as_deref()
                    .is_some_and(|p| p.eq_ignore_ascii_case(raw_session_id.trim()));
                let bare_id_request = fl_wire::identity::parse_hosted_identity(raw_session_id)
                    .is_err()
                    && !requested_is_persona;
                let saved_routes = state.route_files().load();
                let has_collision = crate::discovery::routes_have_multi_adapter_id_collision(
                    &saved_routes,
                    &DiscoveryStoreSnapshot::default(),
                    &target.session_id,
                );
                let expected_adapter = if bare_id_request
                    && has_collision
                    && !saved_routes.entries.contains_key(raw_session_id.trim())
                {
                    ResolvedSessionAdapter::Ambiguous
                } else {
                    ResolvedSessionAdapter::Exact(
                        fl_wire::identity::canonical_vendor_id(target.adapter()).to_owned(),
                    )
                };
                ResolvedQueuedTarget {
                    canonical_id: target.session_id.clone(),
                    persona: target.persona.clone(),
                    codex_legacy: None,
                    expected_adapter,
                    requested_is_persona,
                    has_multi_adapter_collision: has_collision,
                }
            }
            Ok(None) => resolve_queued_prompt_target(state, raw_session_id),
            Err(()) => {
                return HttpResponse::json(409, json!({"error": "ambiguous queued session alias"}));
            }
        }
    };
    if expected_adapter.is_ambiguous() {
        return ambiguous_session_queue_refusal();
    }
    let expected_adapter_ref = expected_adapter.exact();
    let address_legacy = codex_legacy
        .as_deref()
        .filter(|legacy| is_exact_codex_queue_request(&canonical_id, legacy, raw_session_id));
    let queued_item = state.find_queued_prompt(
        &canonical_id,
        raw_session_id,
        address_legacy,
        expected_adapter_ref,
        requested_is_persona,
        prompt_id,
    );
    if let Some(refusal) = queued_prompt_refusal(authority, queued_item.as_ref()) {
        return refusal;
    }
    if queued_item.is_none() {
        if !state.queue_available() {
            return queue_unavailable(&canonical_id);
        }
        let draft_persona = queue_view_persona(raw_session_id, target_persona.as_deref());
        if authority.is_owner()
            && state
                .session_prompt_queue_view_for_request(
                    &canonical_id,
                    raw_session_id,
                    draft_persona.as_deref(),
                    true,
                    expected_adapter_ref,
                    requested_is_persona,
                )
                .iter()
                .any(|item| item.id == prompt_id && item.retained_as_draft)
        {
            return HttpResponse::json(
                409,
                json!({ "error": "This prompt was refused. Restore its draft to submit it again." }),
            );
        }
        return HttpResponse::json(404, json!({ "error": "queued prompt not found" }));
    }
    if let Some(found) = queued_item.as_ref()
        && found.claude_binding.is_none()
        && found.antigravity_target.is_none()
        && found.codex_registration.is_none()
        && item_keeps_verbatim_session_id(found)
    {
        canonical_id = found.session_id.clone();
    }
    // Explicit Send Now bypasses any automatic transient-busy backoff immediately.
    state.clear_transient_busy_auto_retry(prompt_id);
    // The claim must remember the physical row key so unwind and cancellation
    // preserve evidence for a legacy item selected through the native URL.
    let claim_raw = address_legacy
        .filter(|legacy| {
            queued_item
                .as_ref()
                .is_some_and(|item| item.session_id == *legacy)
        })
        .unwrap_or(raw_session_id);
    let claimed = state.claim_queued_for_dispatch_with_codex_alias(
        &canonical_id,
        claim_raw,
        codex_legacy.as_deref(),
        queued_item
            .as_ref()
            .and_then(|item| item.item_adapter())
            .or(expected_adapter_ref),
        prompt_id,
        false,
    );
    let Some((item, mut claim)) = claimed else {
        if !state.queue_available() {
            return queue_unavailable(&canonical_id);
        }
        let draft_persona = queue_view_persona(raw_session_id, target_persona.as_deref());
        if authority.is_owner()
            && state
                .session_prompt_queue_view_for_request(
                    &canonical_id,
                    raw_session_id,
                    draft_persona.as_deref(),
                    true,
                    expected_adapter_ref,
                    requested_is_persona,
                )
                .iter()
                .any(|item| item.id == prompt_id && item.retained_as_draft)
        {
            return HttpResponse::json(
                409,
                json!({ "error": "This prompt was refused. Restore its draft to submit it again." }),
            );
        }
        return HttpResponse::json(
            if queued_item.is_some() { 409 } else { 404 },
            json!({ "error": "queued prompt is missing, already sending, or has unconfirmed delivery" }),
        );
    };
    let queue_key = item.session_id.clone();
    let intended_codex_thread_id = item.intended_codex_thread_id.as_deref();
    let dispatch_session_id = if (authority.is_owner() && intended_codex_thread_id.is_some())
        || item_keeps_verbatim_session_id(&item)
    {
        item.session_id.as_str()
    } else {
        canonical_id.as_str()
    };
    let accepted_at = stamp::now().to_string();
    let codex_session = intended_codex_thread_id.and_then(|thread| {
        lookup_one_route_session(
            &DiscoveryStoreSnapshot::default(),
            state.route_files(),
            thread,
        )
    });
    let mut codex_evidence = CodexDispatchEvidence::new(
        &canonical_id,
        crate::discovery::codex_rollout_path(&canonical_id, codex_session.as_slice()),
    );
    codex_evidence.registration = item.codex_registration.clone();
    let delivery_res = if legacy_owner_unclassified(&item) {
        Err(OperatorPromptError::Push(PushError::NotConnected(
            "Queue destination is unverified; re-register and resubmit".into(),
        )))
    } else {
        retry_on_transient_busy(|| {
            codex_evidence.reset_attempt();
            dispatch_queued_operator_prompt_with_intent_for_session(
                state,
                item.persona.as_deref().or(target_persona.as_deref()),
                dispatch_session_id,
                &item.by,
                &item.effective_body,
                operator_prompt_intent(authority, true),
                !authority.is_owner(),
                intended_codex_thread_id,
                item.claude_terminal,
                item.claude_binding.as_ref(),
                item.claude_stream.as_ref(),
                queued_non_claude_vendor(&item).or(item.intended_vendor.as_deref()),
                item.pinned_native_session,
                item.empty_id_placeholder,
                item.antigravity_target.as_ref(),
                &mut codex_evidence,
                Some(&mut claim),
            )
        })
    };
    let transient_hold = delivery_res
        .as_ref()
        .err()
        .and_then(transient_queue_hold_reason);
    let refused = transient_hold.is_none()
        && (matches!(
            delivery_res,
            Err(OperatorPromptError::ClaudeRefused(_)
                | OperatorPromptError::ClaudePeerRefused(_)
                | OperatorPromptError::VendorMismatch
                | OperatorPromptError::SessionReplaced
                | OperatorPromptError::CodexJournal(_)
                | OperatorPromptError::AntigravityResetRefused { .. }
                | OperatorPromptError::CodexSteerNotLoaded { .. }
                | OperatorPromptError::CodexQueueNotSpawned { .. }
                | OperatorPromptError::Steer(CodexSteerError::Refused { .. }))
        ) || matches!(&delivery_res, Err(OperatorPromptError::Push(PushError::NotConnected(message) | PushError::Failed(message))) if message.contains("re-register and resubmit")));
    let (completed_queue, queue_state_changed) =
        complete_operator_queue_item(state, &item, &delivery_res, false, claim.pre_claim_hold());
    if !state.queue_available() {
        return HttpResponse::json(
            503,
            json!({
                "session_id": canonical_id,
                "prompt_id": item.id,
                "error": "Queue settlement failed. Check the original conversation before taking action.",
                "code": "queue_settlement_unconfirmed",
                "delivery_unconfirmed": true,
            }),
        );
    }
    // Owner Send Now can renew the bounded retry budget of an exact held target.
    if !refused && transient_hold.is_none() && state.is_composer_held_prompt(&queue_key, prompt_id)
    {
        state.reset_composer_hold_probe(prompt_id, stamp::now().unix_millis() as i64);
    }
    if !codex_evidence.handle_prompt_flight(
        state,
        &canonical_id,
        &item.effective_body,
        &delivery_res,
    ) && !refused
        && transient_hold.is_none()
        && !state.is_composer_held_prompt(&queue_key, prompt_id)
        && !matches!(
            delivery_res,
            Err(OperatorPromptError::Held { .. }
                | OperatorPromptError::CodexClaimDeferred { .. }
                | OperatorPromptError::Push(PushError::NotConnected(_)))
        )
    {
        match delivery_res {
            Err(
                OperatorPromptError::Steer(CodexSteerError::Unconfirmed { .. })
                | OperatorPromptError::CodexQueueUnconfirmed(_),
            ) => {
                state.mark_codex_dispatch_unconfirmed(
                    &canonical_id,
                    crate::UnconfirmedOrigin::Queued,
                );
            }
            Err(OperatorPromptError::ClaudeUnconfirmed) => {
                state.mark_claude_delivery_unconfirmed(
                    &canonical_id,
                    crate::UnconfirmedOrigin::Queued,
                );
            }
            Err(OperatorPromptError::AntigravityUnconfirmed(_)) => {
                state.mark_antigravity_delivery_unconfirmed(
                    &canonical_id,
                    crate::UnconfirmedOrigin::Queued,
                );
            }
            _ if claude_transport_accepted(&claim, &delivery_res) => {
                let snap = load_discovery_snapshot(state);
                let turns = read_session_transcript_observation_for_adapter_from_snapshot(
                    &canonical_id,
                    Some(claude_route::VENDOR_ID),
                    &snap,
                    state.route_files(),
                );
                state.mark_claude_prompt_accepted(&canonical_id, turns.as_deref());
            }
            _ => state.mark_session_in_flight_released_for_adapter(
                &canonical_id,
                item.item_adapter().or(expected_adapter_ref),
            ),
        }
        if delivery_res.is_err() {
            state.associate_unconfirmed_queue_for_adapter(
                &canonical_id,
                &queue_key,
                prompt_id,
                item.item_adapter().or(expected_adapter_ref),
            );
        }
    }
    let pair = dispatch_codex_queue_pair(&claim, &delivery_res)
        .filter(|(native, legacy)| item.session_id == *native || item.session_id == *legacy);
    claim.finish();
    let paired = pair
        .as_ref()
        .map(|(native, legacy)| state.codex_queue_view(native, legacy));
    let item_adapter = item.item_adapter().or(expected_adapter_ref);
    let filtered_queue = filter_queue_for_request(
        paired
            .as_ref()
            .map_or(completed_queue.as_slice(), |view| view.queue.as_slice()),
        raw_session_id,
        expected_adapter_ref.or_else(|| item.item_adapter()),
        requested_is_persona,
    );
    let queue = filtered_queue.as_slice();
    let raw_codex_alias = codex_legacy
        .as_deref()
        .is_some_and(|legacy| item.session_id != canonical_id && item.session_id != legacy);
    let event_session = pair.as_ref().map_or_else(
        || {
            if raw_codex_alias {
                item.session_id.as_str()
            } else {
                canonical_id.as_str()
            }
        },
        |(native, _)| native.as_str(),
    );
    let broadcast_session = broadcast_queue_session_id(
        event_session,
        item_adapter,
        item.persona.as_deref().or(target_persona.as_deref()),
        has_multi_adapter_collision || queue_has_multi_adapter_items(&completed_queue),
    );
    let in_flight_unconfirmed =
        state.session_in_flight_unconfirmed_for_adapter(&canonical_id, item_adapter);

    let mut data = with_operator_delivery(
        json!({
            "session_id": event_session,
            "persona": item.persona.clone().or(target_persona.clone()),
            "status": if delivery_res.is_ok() { "sent" } else { "delivery_failed" },
            "queued": delivery_res.is_err(),
            "is_busy": true,
            "in_flight_unconfirmed": in_flight_unconfirmed,
            "accepted_at": accepted_at,
            "queued_at": item.created_at,
            "prompt_id": prompt_id,
            "prompt": item.prompt,
            "effective_body": item.effective_body,
            "by": item.by,
            "queue": queue,
            "attachments": item.attachments,
        }),
        &delivery_res,
    );
    record_paired_queue_uncertainty(&mut data, paired.as_ref());
    if let Some(hold_reason) = transient_hold {
        apply_queued_transient_hold(&mut data, hold_reason);
    }
    apply_queued_refusal(&mut data, &completed_queue, prompt_id);
    log_operator_prompt_delivery(&data, "unknown");
    if !operator_prompt_rejected(&data) {
        state.broadcast("session", "prompt_sent", data.clone());
    }
    if queue_state_changed {
        let mut event = json!({
            "session_id": broadcast_session,
            "persona": item.persona.or(target_persona),
            "is_busy": true,
            "in_flight_unconfirmed": in_flight_unconfirmed,
            "queue": queue.iter().filter(|item| !item.retained_as_draft).collect::<Vec<_>>(),
        });
        record_paired_queue_uncertainty(&mut event, paired.as_ref());
        state.broadcast("session", "queue_updated", event);
    }
    HttpResponse::json(200, data)
}

fn handle_patch_queued_prompt(
    state: &HubState,
    authority: &HubAuthority,
    raw_session_id: &str,
    prompt_id: &str,
    req: &HttpRequest,
) -> HttpResponse {
    #[derive(Deserialize, Default)]
    struct PatchQueuedPromptPayload {
        #[serde(default)]
        prompt: String,
    }

    let ResolvedQueuedTarget {
        canonical_id,
        persona: target_persona,
        codex_legacy,
        expected_adapter,
        requested_is_persona,
        has_multi_adapter_collision,
    } = resolve_queued_prompt_target(state, raw_session_id);
    if expected_adapter.is_ambiguous() {
        return ambiguous_session_queue_refusal();
    }
    let expected_adapter_ref = expected_adapter.exact();
    let address_legacy = codex_legacy
        .as_deref()
        .filter(|legacy| is_exact_codex_queue_request(&canonical_id, legacy, raw_session_id));
    let queued_item = state.find_queued_prompt(
        &canonical_id,
        raw_session_id,
        address_legacy,
        expected_adapter_ref,
        requested_is_persona,
        prompt_id,
    );
    if let Some(refusal) = queued_prompt_refusal(authority, queued_item.as_ref()) {
        return refusal;
    }

    let payload: PatchQueuedPromptPayload = match req.json() {
        Ok(p) => p,
        Err(e) => return HttpResponse::json(400, json!({ "error": e })),
    };
    let trimmed = payload.prompt.trim().to_string();
    if trimmed.is_empty() {
        return HttpResponse::json(400, json!({ "error": "prompt must not be empty" }));
    }
    let updated = queued_item.map_or(Ok(None), |item| {
        state.update_queued_prompt(&item.session_id, prompt_id, trimmed)
    });
    let Ok(updated) = updated else {
        return oversized_queued_prompt_refusal(&canonical_id);
    };
    let Some((item, queue)) = updated else {
        if !state.queue_available() {
            return queue_unavailable(&canonical_id);
        }
        return HttpResponse::json(404, json!({ "error": "queued prompt not found" }));
    };

    let is_busy = state.is_session_busy_released_for_adapter(&canonical_id, expected_adapter_ref);
    let paired = codex_legacy
        .as_deref()
        .filter(|legacy| item.session_id == canonical_id || item.session_id == *legacy)
        .map(|legacy| state.codex_queue_view(&canonical_id, legacy));
    let is_busy = is_busy || paired.as_ref().is_some_and(|view| view.is_busy);
    let response_session_id = if paired.is_some() {
        canonical_id.as_str()
    } else {
        item.session_id.as_str()
    };
    let broadcast_session = broadcast_queue_session_id(
        response_session_id,
        item.item_adapter().or(expected_adapter_ref),
        item.persona.as_deref().or(target_persona.as_deref()),
        has_multi_adapter_collision || queue_has_multi_adapter_items(&queue),
    );
    let filtered_queue = filter_queue_for_request(
        paired
            .as_ref()
            .map_or(queue.as_slice(), |view| view.queue.as_slice()),
        raw_session_id,
        expected_adapter_ref,
        requested_is_persona,
    );
    let queue = filtered_queue.as_slice();
    let mut event = json!({
        "session_id": broadcast_session,
        "persona": item.persona.clone().or(target_persona),
        "is_busy": is_busy,
        "queue": queue,
    });
    record_paired_queue_uncertainty(&mut event, paired.as_ref());
    state.broadcast("session", "queue_updated", event);
    let mut response = json!({
        "session_id": response_session_id,
        "status": "updated",
        "prompt_id": prompt_id,
        "queued_prompt": item,
        "is_busy": is_busy,
        "queue": queue,
    });
    record_paired_queue_uncertainty(&mut response, paired.as_ref());
    HttpResponse::json(200, response)
}

fn handle_delete_queued_prompt(
    state: &HubState,
    authority: &HubAuthority,
    raw_session_id: &str,
    prompt_id: &str,
) -> HttpResponse {
    let raw_antigravity = fl_wire::identity::parse_hosted_identity(raw_session_id)
        .is_ok_and(|(vendor, _)| vendor == ANTIGRAVITY_VENDOR);
    let ResolvedQueuedTarget {
        canonical_id,
        persona: target_persona,
        codex_legacy,
        expected_adapter,
        requested_is_persona,
        has_multi_adapter_collision,
    } = if raw_antigravity {
        ResolvedQueuedTarget {
            canonical_id: raw_session_id.to_owned(),
            persona: None,
            codex_legacy: None,
            expected_adapter: ResolvedSessionAdapter::Exact(ANTIGRAVITY_VENDOR.to_owned()),
            requested_is_persona: false,
            has_multi_adapter_collision: false,
        }
    } else {
        resolve_queued_prompt_target(state, raw_session_id)
    };
    if expected_adapter.is_ambiguous() {
        return ambiguous_session_queue_refusal();
    }
    let expected_adapter_ref = expected_adapter.exact();
    let address_legacy = codex_legacy
        .as_deref()
        .filter(|legacy| is_exact_codex_queue_request(&canonical_id, legacy, raw_session_id));
    let queued_item = state.find_queued_prompt(
        &canonical_id,
        raw_session_id,
        address_legacy,
        expected_adapter_ref,
        requested_is_persona,
        prompt_id,
    );
    if raw_antigravity && queued_item.is_none() {
        return antigravity_queue_address_refusal(raw_session_id);
    }
    if let Some(refusal) = queued_prompt_refusal(authority, queued_item.as_ref()) {
        return refusal;
    }
    let draft_persona = queue_view_persona(raw_session_id, target_persona.as_deref());
    let draft_adapter = crate::explicit_requested_adapter(raw_session_id);
    let archived = (authority.is_owner() && !raw_antigravity)
        .then(|| {
            state.dismiss_refused_claude_draft(
                &canonical_id,
                draft_persona.as_deref(),
                draft_adapter.as_deref(),
                prompt_id,
            )
        })
        .flatten();
    // A dismissed draft leaves the live queue unchanged, so its broadcast carries no
    // `queue` and clients refetch rather than adopt an empty list.
    let mut raw_queue_multi_adapter = false;
    let removed = archived.map(|item| (item, None)).or_else(|| {
        queued_item
            .and_then(|item| state.remove_queued_prompt(&item.session_id, prompt_id))
            .map(|(item, queue)| {
                raw_queue_multi_adapter = queue_has_multi_adapter_items(&queue);
                (
                    item,
                    Some(filter_queue_for_request(
                        &queue,
                        raw_session_id,
                        expected_adapter_ref,
                        requested_is_persona,
                    )),
                )
            })
    });
    let Some((item, queue)) = removed else {
        if !state.queue_available() {
            return queue_unavailable(&canonical_id);
        }
        return HttpResponse::json(404, json!({ "error": "queued prompt not found" }));
    };

    let is_busy = if raw_antigravity {
        state.is_session_busy_from_turns(&canonical_id, &[])
    } else {
        state.is_session_busy_released_for_adapter(&canonical_id, expected_adapter_ref)
    };
    let paired = codex_legacy
        .as_deref()
        .filter(|legacy| item.session_id == canonical_id || item.session_id == *legacy)
        .map(|legacy| {
            codex_queue_read_view(
                state,
                authority,
                &canonical_id,
                legacy,
                draft_persona.as_deref(),
                draft_adapter.as_deref(),
            )
        });
    let is_busy = is_busy || paired.as_ref().is_some_and(|view| view.is_busy);
    let response_session_id = if paired.is_some() || item.retained_as_draft {
        canonical_id.as_str()
    } else {
        item.session_id.as_str()
    };
    let broadcast_session = broadcast_queue_session_id(
        response_session_id,
        item.item_adapter().or(expected_adapter_ref),
        item.persona.as_deref().or(target_persona.as_deref()),
        has_multi_adapter_collision || raw_queue_multi_adapter,
    );
    let archived_queue =
        (paired.is_none() && authority.is_owner() && !raw_antigravity).then(|| {
            let key = if item.retained_as_draft {
                &canonical_id
            } else {
                &item.session_id
            };
            state.session_prompt_queue_view_for_request(
                key,
                raw_session_id,
                draft_persona.as_deref(),
                true,
                expected_adapter_ref,
                requested_is_persona,
            )
        });
    let mut event = json!({
        "session_id": broadcast_session,
        "persona": item.persona.or(target_persona),
        "is_busy": is_busy,
    });
    if let Some(queue) = &queue {
        event["queue"] = paired.as_ref().map_or_else(
            || json!(queue),
            |view| {
                json!(
                    view.queue
                        .iter()
                        .filter(|item| !item.retained_as_draft)
                        .collect::<Vec<_>>()
                )
            },
        );
    }
    record_paired_queue_uncertainty(&mut event, paired.as_ref());
    state.broadcast("session", "queue_updated", event);
    let mut response = json!({
        "session_id": response_session_id,
        "status": "cancelled",
        "prompt_id": prompt_id,
        "is_busy": is_busy,
        "queue_epoch": state.queue_epoch,
    });
    record_paired_queue_uncertainty(&mut response, paired.as_ref());
    response["queue"] = json!(
        paired
            .map(|view| view.queue)
            .or(archived_queue)
            .or(queue)
            .unwrap_or_default()
    );
    HttpResponse::json(200, response)
}

fn queue_unavailable(session: &str) -> HttpResponse {
    operator_prompt_refusal(
        session,
        503,
        "queue_unavailable",
        "Prompt queue storage is unavailable. Check the original conversation and restore the queue before retrying.",
    )
}

fn direct_prompt_queue_refusal(session: &str, error: crate::DirectQueueRefusal) -> HttpResponse {
    match error {
        crate::DirectQueueRefusal::Unavailable => queue_unavailable(session),
        crate::DirectQueueRefusal::PromptTooLarge => oversized_queued_prompt_refusal(session),
        crate::DirectQueueRefusal::Codex(refusal) => {
            operator_prompt_refusal(session, 409, refusal.code(), &refusal.to_string())
        }
        crate::DirectQueueRefusal::Full {
            refused_drafts_hold_room,
        } => {
            let message = if refused_drafts_hold_room {
                "The prompt queue is full. Refused drafts still count toward the limit; dismiss refused drafts to free room, or wait for the queue to drain."
            } else {
                "The prompt queue is full. Wait for it to drain or remove an item before resubmitting."
            };
            operator_prompt_refusal(session, 409, "queue_full", message)
        }
    }
}

fn oversized_queued_prompt_refusal(session_id: &str) -> HttpResponse {
    operator_prompt_refusal(
        session_id,
        413,
        "queued_prompt_too_large",
        "This prompt is too large to queue. Shorten the prompt or wait until the session is idle.",
    )
}

fn operator_prompt_queued(
    state: &HubState,
    item: &crate::QueuedOperatorPrompt,
    queue: &[crate::QueuedOperatorPrompt],
    codex_legacy: Option<&str>,
    has_collision: bool,
) -> HttpResponse {
    let paired = codex_legacy.map(|legacy| state.codex_queue_view(&item.session_id, legacy));
    let raw_multi_adapter = queue_has_multi_adapter_items(queue);
    let filtered_queue = filter_queue_for_adapter(
        paired.as_ref().map_or(queue, |view| view.queue.as_slice()),
        item.item_adapter(),
    );
    let queue = filtered_queue.as_slice();
    let unconfirmed =
        state.session_in_flight_unconfirmed_for_adapter(&item.session_id, item.item_adapter());
    let broadcast_session = broadcast_queue_session_id(
        &item.session_id,
        item.item_adapter(),
        item.persona.as_deref(),
        has_collision || raw_multi_adapter,
    );
    let mut data = json!({
        "session_id": item.session_id, "persona": item.persona, "status": "queued",
        "queued": true, "is_busy": true, "prompt_id": item.id, "queued_prompt": item, "queue": queue,
        "queue_epoch": state.queue_epoch, "attachments": item.attachments,
    });
    if unconfirmed {
        data["in_flight_unconfirmed"] = json!(true);
    }
    record_paired_queue_uncertainty(&mut data, paired.as_ref());
    if let Some(reason) = item.hold_reason.as_deref() {
        data["delivery_stage"] = json!("held");
        data["delivered"] = json!(false);
        data["hold_reason"] = json!(reason);
    } else if let Some(reason) = item.refusal_reason.as_deref() {
        data["delivery_stage"] = json!("refused");
        data["delivered"] = json!(false);
        data["refusal_reason"] = json!(reason);
        data["delivery_error"] = json!(item.delivery_error);
    }
    log_operator_prompt_delivery(&data, "queued");
    let mut event = json!({
        "session_id": broadcast_session, "persona": item.persona, "is_busy": true,
        "queue": queue.iter().filter(|item| !item.retained_as_draft).collect::<Vec<_>>(),
    });
    if unconfirmed {
        event["in_flight_unconfirmed"] = json!(true);
    }
    record_paired_queue_uncertainty(&mut event, paired.as_ref());
    state.broadcast("session", "queue_updated", event);
    HttpResponse::json(200, data)
}

fn legacy_codex_rebind_persona(
    files: RouteFiles<'_>,
    primary: &Path,
    intent: &str,
) -> Option<String> {
    let intent = intent.trim();
    let successor = uuid::Uuid::parse_str(intent).ok()?;
    let legacy = files.durable_fallback(primary)?;
    let primary_missing = || matches!(primary.symlink_metadata(), Err(error) if error.kind() == std::io::ErrorKind::NotFound);
    if !primary_missing() || !legacy.symlink_metadata().ok()?.is_file() {
        return None;
    }
    let table = RouteTable::read_writer_file(&legacy).ok()??;
    let names_successor = |id: &str| uuid::Uuid::parse_str(id.trim()).ok() == Some(successor);
    let mut matches = table.entries.iter().filter(|(persona, entry)| {
        persona.eq_ignore_ascii_case(intent)
            || entry
                .route
                .session_identity()
                .is_some_and(|(_, id)| names_successor(id))
            || entry
                .registered_hosted_native_id
                .as_deref()
                .is_some_and(names_successor)
    });
    let (persona, entry) = matches.next()?;
    (matches.next().is_none()
        && entry.external_codex_thread_id() == Some(intent)
        && entry
            .external_rebind_from
            .is_some_and(|old| old != successor)
        && primary_missing())
    .then(|| persona.clone())
}

fn handle_post_session_prompt(
    state: &HubState,
    authority: &HubAuthority,
    session_id: &str,
    req: &HttpRequest,
) -> HttpResponse {
    #[derive(Deserialize)]
    struct PromptAttachmentInput {
        name: String,
        /// Accepted so existing clients still parse; the hub does not store it (see
        /// `attachment_policy::stored_media_type`).
        #[serde(default, rename = "media_type", alias = "mime_type")]
        _client_media_type: String,
        data_base64: String,
    }

    #[derive(Deserialize)]
    struct PromptPayload {
        #[serde(default)]
        prompt: String,
        #[serde(default)]
        by: Option<String>,
        #[serde(default)]
        send_now: bool,
        #[serde(default)]
        attachments: Vec<PromptAttachmentInput>,
    }

    let payload: PromptPayload = match req.json() {
        Ok(p) => p,
        Err(e) => return operator_prompt_refusal(session_id.trim(), 400, "invalid_request", &e),
    };

    if payload.prompt.trim().is_empty() && payload.attachments.is_empty() {
        return operator_prompt_refusal(
            session_id.trim(),
            400,
            "empty_prompt",
            "Enter a prompt or add an attachment.",
        );
    }

    // Classify before discovery or attachment writes. Claude requires the primary;
    // only an exact published Codex successor can be classified from the effective fallback.
    let home = state.config.home_override.as_deref();
    let hosted_identity = fl_wire::identity::parse_hosted_identity(session_id).ok();
    let qualified_antigravity_persona = hosted_identity
        .as_ref()
        .filter(|(vendor, _)| vendor == ANTIGRAVITY_VENDOR)
        .map(|(_, persona)| persona.as_str());
    let intended_vendor = hosted_identity.as_ref().map(|(vendor, _)| vendor.clone());
    let files = state.route_files();
    let source = files.primary();
    use fl_wire::vendor_adapter::{ClaudeRegistrationBinding, ClaudeRegistrationError};
    let refuse = |error: &dyn std::fmt::Display| {
        operator_prompt_refusal(
            session_id.trim(),
            409,
            "registration_unverified",
            &error.to_string(),
        )
    };
    let mut legacy_codex_persona = None;
    let claude_binding = if authority.is_owner() {
        let binding = match ClaudeRegistrationBinding::from_intent(source.clone(), session_id) {
            Ok(binding) => binding,
            Err(ClaudeRegistrationError::Source(_))
                if intended_vendor
                    .as_deref()
                    .is_some_and(|vendor| vendor != "claude") =>
            {
                None
            }
            Err(error @ ClaudeRegistrationError::Source(_)) if intended_vendor.is_none() => {
                legacy_codex_persona = legacy_codex_rebind_persona(files, &source, session_id);
                if legacy_codex_persona.is_none() {
                    return refuse(&error);
                }
                None
            }
            Err(error) => {
                if intended_vendor.is_none()
                    && RouteTable::read_writer_file(&source)
                        .ok()
                        .flatten()
                        .is_some_and(|table| {
                            !table.entries.contains_key(session_id.trim())
                                && crate::discovery::routes_have_multi_adapter_id_collision(
                                    &table,
                                    &DiscoveryStoreSnapshot::default(),
                                    session_id,
                                )
                        })
                {
                    return ambiguous_session_prompt_refusal(session_id.trim());
                }
                return refuse(&error);
            }
        };
        if intended_vendor.as_deref() == Some("claude") && binding.is_none() {
            return refuse(&"Claude registration is unbound; re-register and resubmit");
        }
        binding
    } else {
        // Peer delivery is authorized separately and never uses terminal paste. A
        // bare or opaque target nevertheless requires a valid primary before discovery.
        if intended_vendor.is_none()
            && let Err(error) = ClaudeRegistrationBinding::validate_source(&source)
        {
            return refuse(&error);
        }
        None
    };
    let intended_vendor = legacy_codex_persona
        .as_ref()
        .map(|_| codex_route::VENDOR_ID.to_owned())
        .or(intended_vendor);

    let request_target = claude_binding
        .as_ref()
        .map(ClaudeRegistrationBinding::native_session)
        .unwrap_or_else(|| session_id.trim());
    let attachment_refused = |refusal: crate::attachment_policy::AttachmentRefusal| {
        operator_prompt_log(request_target, "refused", "attachment_policy");
        refusal.into_response()
    };
    let mut saved_attachments: Vec<SavedPromptAttachment> =
        Vec::with_capacity(payload.attachments.len());
    if !payload.attachments.is_empty() {
        use crate::attachment_policy as policy;

        // Everything is checked and decoded before the first byte is written, so a refused
        // prompt leaves nothing in the attachments directory.
        if let Err(refusal) =
            policy::check_attachment_names(payload.attachments.iter().map(|att| att.name.as_str()))
        {
            return attachment_refused(refusal);
        }
        let mut total_bytes = 0usize;
        let mut decoded_files = Vec::with_capacity(payload.attachments.len());
        for att in &payload.attachments {
            let raw_b64 = match att.data_base64.find(";base64,") {
                Some(pos) if att.data_base64.trim_start().starts_with("data:") => {
                    &att.data_base64[pos + ";base64,".len()..]
                }
                _ => att.data_base64.as_str(),
            }
            .trim();
            if raw_b64.len() > policy::MAX_ATTACHMENT_BASE64_CHARS {
                return attachment_refused(policy::AttachmentRefusal::FileTooLarge {
                    name: att.name.clone(),
                });
            }
            let decoded = match base64::engine::general_purpose::STANDARD.decode(raw_b64) {
                Ok(b) => b,
                Err(e) => {
                    return operator_prompt_refusal(
                        request_target,
                        400,
                        "attachment_encoding",
                        &format!(
                            "Attach the file again. Invalid base64 in attachment `{}`: {e}",
                            att.name
                        ),
                    );
                }
            };
            if let Err(refusal) =
                policy::check_attachment_size(&att.name, decoded.len(), &mut total_bytes)
            {
                return attachment_refused(refusal);
            }
            decoded_files.push(decoded);
        }

        let dir = attachments_dir(state);
        if let Err(e) = fs::create_dir_all(&dir) {
            return HttpResponse::json(
                500,
                json!({ "error": format!("failed to create attachments dir: {e}") }),
            );
        }
        let now_ms = stamp::now().unix_millis();
        let names: Vec<String> = payload
            .attachments
            .iter()
            .map(|att| policy::sanitize_upload_name(&att.name))
            .collect();
        let files: Vec<(&str, &[u8])> = names
            .iter()
            .zip(&decoded_files)
            .map(|(name, decoded)| (name.as_str(), decoded.as_slice()))
            .collect();
        let stored = match policy::save_attachment_files(&dir, now_ms, &files) {
            Ok(stored) => stored,
            Err(e) => {
                return HttpResponse::json(
                    500,
                    json!({ "error": format!("failed to write attachment: {e}") }),
                );
            }
        };
        for ((name, decoded), file) in names.into_iter().zip(&decoded_files).zip(stored) {
            // The client's `media_type` is not stored: the hub derives it from the file.
            let media_type = policy::stored_media_type(&name, decoded);
            saved_attachments.push(SavedPromptAttachment {
                name,
                media_type,
                path: file.path.display().to_string(),
                url: format!("/api/v1/attachments/{}", file.saved_name),
            });
        }
        // Expire old attachments in the background; the files just saved are younger than any
        // retention window, so the sweep never takes them.
        let _ = crate::attachments::spawn_attachment_sweep(state);
    }

    let prompt_text = if payload.prompt.trim().is_empty() {
        "Attached file(s).".to_string()
    } else {
        payload.prompt.trim().to_string()
    };
    let mut effective_body = prompt_text.clone();
    for saved in &saved_attachments {
        effective_body.push_str(&format!(
            "\n\n[Attached file: {} ({})]",
            saved.path, saved.url
        ));
    }

    let cleanup_undelivered_attachments = || {
        for saved in &saved_attachments {
            let _ = fs::remove_file(&saved.path);
        }
    };

    let sender_name = resolve_prompt_sender(authority, payload.by.as_deref());

    // Most prompts target a live route. Its identity needs agent ordering but not the
    // project's entire attempt history. Preserve the full lookup for unknown targets.
    let names = state
        .open_store()
        .map(|store| snapshot_discovery_names(&store))
        .unwrap_or_default();
    // Match hosted `<vendor>:<persona>` identities with strict vendor isolation;
    // Antigravity keeps its dedicated verified lookup path below.
    let lookup_target = qualified_antigravity_persona.unwrap_or(session_id);
    let (snap, sessions, one_route, routes) = if claude_binding.is_some() {
        // Transcript lookup can use the pinned native UUID directly. Do not merge
        // passive/legacy route discoveries into this authority path.
        (names, Vec::new(), false, None)
    } else if let Some(persona) = qualified_antigravity_persona {
        let Some((session, routes)) =
            lookup_qualified_antigravity_session(&names, files, persona, !authority.is_owner())
        else {
            cleanup_undelivered_attachments();
            return antigravity_hosted_missing_or_unverified_refusal(
                state, files, session_id, persona,
            );
        };
        (names, vec![session], true, Some(routes))
    } else if let Some((session, routes)) =
        lookup_one_route_session_with_routes(&names, files, lookup_target)
    {
        (names, vec![session], true, Some(routes))
    } else {
        let snap = load_discovery_snapshot(state);
        let (sessions, routes) = lookup_sessions_with_routes(&snap, files);
        (snap, sessions, false, Some(routes))
    };
    let bare_target_ambiguous = claude_binding.is_none()
        && hosted_identity.is_none()
        && qualified_antigravity_persona.is_none()
        && legacy_codex_persona.is_none()
        && (routes.as_ref().is_some_and(|table| {
            !table.entries.contains_key(lookup_target.trim())
                && crate::discovery::routes_have_multi_adapter_id_collision(
                    table,
                    &snap,
                    lookup_target,
                )
        }) || resolved_session_adapter(&sessions, lookup_target, lookup_target.trim())
            .is_ambiguous());
    if bare_target_ambiguous {
        cleanup_undelivered_attachments();
        return ambiguous_session_prompt_refusal(request_target);
    }
    let observed_target = discovered_session_target(&sessions, lookup_target.trim());
    let antigravity_target = observed_target
        .and_then(|session| crate::PromptQueueTarget::observed(session, session_id))
        .map(|target| match &routes {
            Some(routes) => target.with_registration(routes),
            None => target,
        })
        .or_else(|| {
            if observed_target.is_some() || qualified_antigravity_persona.is_some() {
                return None;
            }
            // Keep the earlier exact selection when a queued alias briefly
            // disappears from discovery. Dispatch must prove it is current.
            state.prompt_queue_target(session_id).ok().flatten()
        });
    let qualified_antigravity_binding = if qualified_antigravity_persona.is_some() {
        let Some(binding) = antigravity_target
            .as_ref()
            .and_then(|target| target.registration.as_deref())
        else {
            cleanup_undelivered_attachments();
            return antigravity_hosted_prompt_refusal(session_id);
        };
        Some(binding)
    } else {
        None
    };
    // Match the selected summary to its row in the same discovery snapshot.
    let selected_route_entry = observed_target
        .filter(|session| session.source == "route")
        .and_then(|session| {
            routes
                .as_ref()?
                .entries
                .get(session.persona.as_deref()?)
                .cloned()
        });
    let target_empty_id_placeholder = selected_route_entry
        .as_ref()
        .is_some_and(|entry| crate::lifecycle::is_empty_id_placeholder_route(&entry.route));
    let target_pinned_native_session = !target_empty_id_placeholder
        && selected_route_entry.as_ref().map_or_else(
            || observed_target.is_some(),
            |entry| entry.route.session_identity().is_some(),
        );
    let selected_codex_registration = selected_route_entry
        .as_ref()
        .filter(|entry| entry.route.codex_binding().is_some());
    if let Some(persona) = legacy_codex_persona.as_deref()
        && !observed_target.is_some_and(|session| {
            session.id == request_target
                && session.adapter == codex_route::VENDOR_ID
                && session.persona.as_deref() == Some(persona)
        })
    {
        cleanup_undelivered_attachments();
        return refuse(&"Codex registration changed; re-register and resubmit");
    }
    if authority.is_owner()
        && claude_binding.is_none()
        && observed_target.is_some_and(|s| s.adapter == "claude")
    {
        cleanup_undelivered_attachments();
        return operator_prompt_refusal(
            &observed_target.unwrap().id,
            409,
            "registration_unverified",
            "Claude registration is unbound; re-register and resubmit",
        );
    }
    let retained_target = if observed_target.is_none() && claude_binding.is_none() {
        match state.prompt_queue_target(session_id.trim()) {
            Ok(target) => target,
            Err(()) => {
                cleanup_undelivered_attachments();
                return operator_prompt_refusal(
                    request_target,
                    409,
                    "ambiguous_queue",
                    "Queued session alias is ambiguous. Open the original session and try again.",
                );
            }
        }
    } else {
        None
    };
    if payload.send_now && retained_target.is_some() {
        cleanup_undelivered_attachments();
        return operator_prompt_refusal(
            request_target,
            409,
            "no_active_route",
            "No active vendor route for the queued session. Reconnect the session and try again.",
        );
    }
    if let Some((vendor, persona)) = hosted_identity.as_ref()
        && qualified_antigravity_persona.is_none()
        && claude_binding.is_none()
        && observed_target.is_none()
        && retained_target.is_none()
    {
        let wrong_vendor = has_other_vendor_session_for_persona(
            &sessions,
            routes.as_ref(),
            &snap,
            home,
            persona,
            vendor,
        );
        cleanup_undelivered_attachments();
        let accepted_at = stamp::now().to_string();
        let delivery_res: Result<OperatorPromptOutcome, OperatorPromptError> = if wrong_vendor {
            Err(OperatorPromptError::VendorMismatch)
        } else {
            Err(OperatorPromptError::Push(PushError::NotConnected(
                no_route_error(Some(persona), session_id.trim()),
            )))
        };
        let data = with_operator_delivery(
            json!({
                "session_id": session_id.trim(),
                "persona": Some(persona.clone()),
                "status": "delivery_failed",
                "queued": false,
                "is_busy": false,
                "accepted_at": accepted_at,
                "prompt_id": uuid::Uuid::now_v7().to_string(),
                "in_flight_unconfirmed": false,
                "prompt": prompt_text,
                "effective_body": effective_body,
                "by": sender_name,
                "queue": Vec::<crate::QueuedOperatorPrompt>::new(),
                "attachments": Vec::<SavedPromptAttachment>::new(),
            }),
            &delivery_res,
        );
        log_operator_prompt_delivery(&data, "unknown");
        return HttpResponse::json(200, data);
    }
    let (canonical_session_id, target_persona) = claude_binding
        .as_ref()
        .map(|binding| {
            (
                binding.native_session().to_string(),
                Some(binding.persona_name().to_string()),
            )
        })
        .or_else(|| {
            retained_target
                .as_ref()
                .map(|target| (target.session_id.clone(), target.persona.clone()))
        })
        .or_else(|| observed_target.map(|session| (session.id.clone(), session.persona.clone())))
        .unwrap_or_else(|| resolve_session_target_in(&sessions, lookup_target));
    let intended_codex_thread_id = match observed_target.or_else(|| {
        sessions
            .iter()
            .find(|session| session.id == canonical_session_id)
    }) {
        Some(session) if session.adapter == codex_route::VENDOR_ID => Some(session.id.clone()),
        Some(_) => None,
        None if claude_binding.is_none() => session_id
            .trim()
            .strip_prefix(codex_route::LEGACY_SESSION_ID_PREFIX)
            .map(str::to_string),
        None => None,
    };
    let intent = operator_prompt_intent(authority, payload.send_now);
    let intended_vendor = intended_vendor.or_else(|| {
        observed_target
            .map(|session| fl_wire::identity::canonical_vendor_id(&session.adapter).to_owned())
    });
    #[cfg(test)]
    if let Some(hook) = BEFORE_PROMPT_CODEX_CAPTURE.with(|hook| hook.borrow_mut().take()) {
        hook();
    }
    let codex_registration = match capture_codex_prompt_registration(
        files,
        intended_codex_thread_id.as_deref(),
        selected_codex_registration,
    ) {
        Ok(route) => route,
        Err(error) => {
            cleanup_undelivered_attachments();
            return refuse(&error);
        }
    };
    let mut files = TranscriptReads::default();
    let resolved_adapter = if claude_binding.is_some() {
        ResolvedSessionAdapter::Exact(claude_route::VENDOR_ID.to_owned())
    } else if qualified_antigravity_binding.is_some() || antigravity_target.is_some() {
        ResolvedSessionAdapter::Exact(ANTIGRAVITY_VENDOR.to_owned())
    } else if let Some(vendor) = intended_vendor.as_deref() {
        ResolvedSessionAdapter::Exact(fl_wire::identity::canonical_vendor_id(vendor).to_owned())
    } else {
        resolved_session_adapter(&sessions, lookup_target, &canonical_session_id)
    };
    if resolved_adapter.is_ambiguous() {
        cleanup_undelivered_attachments();
        return ambiguous_session_prompt_refusal(&canonical_session_id);
    }
    let expected_adapter = resolved_adapter.exact().map(str::to_owned);
    let is_codex_adapter = resolved_adapter.is_codex_compatible();
    let has_collision = has_multi_adapter_id_collision(&sessions, &canonical_session_id)
        || match routes.as_ref() {
            Some(table) => crate::discovery::routes_have_multi_adapter_id_collision(
                table,
                &snap,
                &canonical_session_id,
            ),
            None => crate::discovery::routes_have_multi_adapter_id_collision(
                &state.route_files().load(),
                &snap,
                &canonical_session_id,
            ),
        };
    let codex_rollout = is_codex_adapter
        .then(|| crate::discovery::codex_rollout_path(&canonical_session_id, &sessions))
        .flatten();
    let codex_legacy_key = is_codex_adapter
        .then(|| exact_codex_legacy_queue_key(state, &sessions, &canonical_session_id))
        .flatten()
        .filter(|legacy| {
            // The single-route fast path has not seen a real session or persona
            // that might own the prefixed key.
            !one_route
                || lookup_target.trim() == legacy.as_str()
                || lookup_one_route_session(&snap, state.route_files(), legacy).is_none_or(
                    |session| {
                        session.id == canonical_session_id
                            && session.adapter == codex_route::VENDOR_ID
                    },
                )
        });
    let codex_legacy = codex_legacy_key.as_deref();
    // `send_now` bypasses the transcript busy gate. Its dispatch can still take a Codex cursor.
    let observation_started_at = (qualified_antigravity_binding.is_some() && !payload.send_now)
        .then(|| state.begin_qualified_antigravity_observation());
    let transcript = (!payload.send_now).then(|| {
        if retained_target.is_some() {
            TranscriptObservation::Unavailable
        } else {
            observe_transcript_for_adapter_from_sessions(
                &canonical_session_id,
                expected_adapter.as_deref(),
                &sessions,
                &snap,
                home,
                &mut files,
            )
        }
    });
    let activity = || {
        transcript
            .as_ref()
            .map_or(crate::DirectPromptActivity::Idle, |transcript| {
                state.observe_direct_prompt_activity_for_adapter(
                    &canonical_session_id,
                    transcript,
                    codex_rollout,
                    codex_legacy,
                    observation_started_at,
                    expected_adapter.as_deref(),
                    !has_collision,
                )
            })
    };
    let unqualified_activity = qualified_antigravity_binding.is_none().then(activity);

    let input = crate::DirectPromptInput {
        claude_terminal: claude_binding.is_some(),
        claude_binding: claude_binding.clone(),
        intended_vendor: intended_vendor.clone(),
        empty_id_placeholder: target_empty_id_placeholder,
        pinned_native_session: target_pinned_native_session,
        queue_target: antigravity_target.clone(),
        intended_codex_thread_id: intended_codex_thread_id.clone(),
        codex_registration: codex_registration.clone(),
        persona: target_persona.clone(),
        prompt: prompt_text.clone(),
        effective_body: effective_body.clone(),
        by: sender_name.clone(),
        attachments: saved_attachments.clone(),
    };
    #[cfg(test)]
    if let Some(hook) = BEFORE_PROMPT_ADMISSION.with(|hook| hook.borrow_mut().take()) {
        hook();
    }
    let admit = |activity| {
        let raw_key = qualified_antigravity_persona.unwrap_or(session_id);
        let sibling_keys = matching_sibling_queued_keys(
            state,
            &sessions,
            &canonical_session_id,
            raw_key,
            codex_legacy,
            expected_adapter.as_deref(),
        );
        let sibling_refs: Vec<&str> = sibling_keys.iter().map(String::as_str).collect();
        state.admit_direct_prompt_with_codex_alias(
            &canonical_session_id,
            raw_key,
            codex_legacy,
            &sibling_refs,
            expected_adapter.as_deref(),
            has_collision,
            payload.send_now,
            activity,
            input.clone(),
        )
    };
    // A busy qualified prompt may only enqueue while its registration is current.
    let decision = if let Some(binding) = qualified_antigravity_binding {
        match retry_on_transient_busy(|| {
            with_current_antigravity_prompt_route(
                state,
                binding,
                &canonical_session_id,
                AntigravityRouteCheck::ExactSaved,
                |_| Ok(admit(activity())),
            )
        }) {
            Ok(decision) => decision,
            Err(error) => {
                cleanup_undelivered_attachments();
                return antigravity_hosted_error_response(session_id, &error);
            }
        }
    } else {
        admit(unqualified_activity.unwrap_or_else(activity))
    };
    let mut claim = match decision {
        crate::DirectPromptDecision::Dispatch(claim) => claim,
        crate::DirectPromptDecision::FencedAlias(original) => {
            cleanup_undelivered_attachments();
            return operator_prompt_refusal(
                &canonical_session_id,
                409,
                "queue_fenced",
                &format!(
                    "{} has fenced queued prompts on {original}; resolve or discard that queue",
                    session_id.trim()
                ),
            );
        }
        crate::DirectPromptDecision::DispatchBusy => {
            cleanup_undelivered_attachments();
            return operator_prompt_refusal(
                &canonical_session_id,
                409,
                "dispatch_busy",
                "Another prompt is being dispatched to this session. Wait and try again.",
            );
        }
        crate::DirectPromptDecision::QueueRefused(error) => {
            cleanup_undelivered_attachments();
            return direct_prompt_queue_refusal(&canonical_session_id, error);
        }
        crate::DirectPromptDecision::Queued(item, queue) => {
            return operator_prompt_queued(state, &item, &queue, codex_legacy, has_collision);
        }
    };

    let accepted_at = stamp::now().to_string();
    let mut codex_evidence = CodexDispatchEvidence::new(&canonical_session_id, codex_rollout);
    codex_evidence.selected_registration = selected_codex_registration;
    codex_evidence.registration = codex_registration;
    let delivery_res = retry_on_transient_busy(|| {
        codex_evidence.reset_attempt();
        dispatch_operator_prompt_with_intent_for_session(
            state,
            target_persona.as_deref(),
            &canonical_session_id,
            &sender_name,
            &effective_body,
            intent,
            !authority.is_owner(),
            intended_codex_thread_id.as_deref(),
            claude_binding.is_some(),
            claude_binding.as_ref(),
            None,
            intended_vendor.as_deref(),
            target_pinned_native_session,
            target_empty_id_placeholder,
            antigravity_target.as_ref(),
            &mut codex_evidence,
            Some(&mut claim),
            #[cfg(test)]
            false,
        )
    });
    if let Err(OperatorPromptError::CodexClaimDeferred { thread }) = &delivery_res {
        if payload.send_now {
            claim.finish();
            cleanup_undelivered_attachments();
            return operator_prompt_refusal(
                thread,
                409,
                "dispatch_busy",
                "Another prompt is being dispatched to this session. Wait and try again.",
            );
        }
        let input = crate::DirectPromptInput {
            codex_registration: codex_evidence.registration,
            ..input
        };
        let deferred = claim.defer_codex_prompt(thread, input);
        claim.finish();
        return match deferred {
            Ok((item, queue)) => {
                let legacy = format!("{}{thread}", codex_route::LEGACY_SESSION_ID_PREFIX);
                operator_prompt_queued(state, &item, &queue, Some(&legacy), has_collision)
            }
            Err(error) => {
                cleanup_undelivered_attachments();
                direct_prompt_queue_refusal(thread, error)
            }
        };
    }
    if !payload.send_now
        && let Err(OperatorPromptError::Held { reason, stream }) = &delivery_res
    {
        if !input.fits_queue() {
            claim.finish();
            cleanup_undelivered_attachments();
            return oversized_queued_prompt_refusal(&canonical_session_id);
        }
        let parked = claim.park_claude_prompt(input, reason.clone(), stream.clone());
        claim.finish();
        return match parked {
            Ok((item, queue)) => operator_prompt_queued(state, &item, &queue, None, has_collision),
            Err(error) => {
                cleanup_undelivered_attachments();
                direct_prompt_queue_refusal(&canonical_session_id, error)
            }
        };
    }
    let codex_tracked = codex_evidence.handle_prompt_flight(
        state,
        &canonical_session_id,
        &effective_body,
        &delivery_res,
    );
    match &delivery_res {
        Err(
            OperatorPromptError::Held { .. }
            | OperatorPromptError::ClaudeRefused(_)
            | OperatorPromptError::ClaudePeerRefused(_)
            | OperatorPromptError::VendorMismatch
            | OperatorPromptError::SessionReplaced
            | OperatorPromptError::CodexJournal(_)
            | OperatorPromptError::AntigravityResetRefused { .. }
            | OperatorPromptError::CodexSteerNotLoaded { .. }
            | OperatorPromptError::CodexQueueNotSpawned { .. }
            | OperatorPromptError::Steer(CodexSteerError::Refused { .. }),
        ) => {
            cleanup_undelivered_attachments();
        }
        Err(OperatorPromptError::Push(PushError::Failed(message)))
            if fl_wire::is_composer_occupied_zero_keys_error(message)
                || message.contains("re-register and resubmit") =>
        {
            cleanup_undelivered_attachments();
        }
        Err(OperatorPromptError::Push(PushError::NotConnected(_)))
            if claude_binding.is_some()
                || qualified_antigravity_binding.is_some()
                || hosted_identity.is_some() =>
        {
            cleanup_undelivered_attachments();
        }
        Err(OperatorPromptError::Push(PushError::NotConnected(_)))
            if retained_target.is_some()
                || state.has_unconfirmed_claude_dispatch(&canonical_session_id) => {}
        Err(
            OperatorPromptError::Steer(CodexSteerError::Unconfirmed { .. })
            | OperatorPromptError::CodexQueueUnconfirmed(_),
        ) => {
            state.mark_codex_dispatch_unconfirmed(
                &canonical_session_id,
                crate::UnconfirmedOrigin::Direct,
            );
        }
        Err(OperatorPromptError::ClaudeUnconfirmed) => {
            // A post-dispatch transcript cannot establish completion of an uncertain write.
            state.mark_claude_delivery_unconfirmed(
                &canonical_session_id,
                crate::UnconfirmedOrigin::Direct,
            );
        }
        Err(OperatorPromptError::AntigravityUnconfirmed(_)) => {
            state.mark_antigravity_delivery_unconfirmed(
                &canonical_session_id,
                crate::UnconfirmedOrigin::Direct,
            );
        }
        _ if !codex_tracked => {
            let after = transcript_observation_for_adapter_from_sessions(
                &canonical_session_id,
                expected_adapter.as_deref(),
                &sessions,
                &snap,
                home,
                &mut files,
            );
            if claude_transport_accepted(&claim, &delivery_res) {
                state.mark_claude_prompt_accepted(&canonical_session_id, after.as_deref());
            } else {
                state.mark_session_in_flight_from_observation_for_adapter(
                    &canonical_session_id,
                    after.as_deref(),
                    expected_adapter.as_deref(),
                );
            }
        }
        _ => {}
    }
    let pair = dispatch_codex_queue_pair(&claim, &delivery_res);
    claim.finish();
    let (queue, in_flight_unconfirmed) = if let Some((native, legacy)) = &pair {
        let view = state.codex_queue_view(native, legacy);
        (view.queue, view.in_flight_unconfirmed)
    } else {
        (
            filter_queue_for_adapter(
                &state.session_queue(&canonical_session_id),
                expected_adapter.as_deref(),
            ),
            state.session_in_flight_unconfirmed_for_adapter(
                &canonical_session_id,
                expected_adapter.as_deref(),
            ),
        )
    };
    let event_session = pair
        .as_ref()
        .map_or(canonical_session_id.as_str(), |(native, _)| native);
    let is_busy = if qualified_antigravity_binding.is_some() && delivery_res.is_err() {
        let observation_started_at = state.begin_qualified_antigravity_observation();
        let observation = transcript_observation_for_adapter_from_sessions(
            event_session,
            Some(ANTIGRAVITY_VENDOR),
            &sessions,
            &snap,
            home,
            &mut TranscriptReads::default(),
        );
        state.is_qualified_antigravity_session_busy(
            event_session,
            observation.as_deref(),
            observation_started_at,
        )
    } else {
        true
    };

    let mut data = with_operator_delivery(
        json!({
            "session_id": event_session,
            "persona": target_persona,
            "status": "sent",
            "queued": false,
            "is_busy": is_busy,
            "accepted_at": accepted_at,
            "prompt_id": uuid::Uuid::now_v7().to_string(),
            "in_flight_unconfirmed": in_flight_unconfirmed,
            "prompt": prompt_text,
            "effective_body": effective_body,
            "by": sender_name,
            "queue": queue,
            "attachments": saved_attachments,
        }),
        &delivery_res,
    );
    log_operator_prompt_delivery(&data, "unknown");
    let rejected = operator_prompt_rejected(&data);
    let legacy_not_connected = claude_binding.is_none()
        && hosted_identity.is_none()
        && data["delivery_stage"] == "not_connected";
    if (qualified_antigravity_binding.is_some() && delivery_res.is_err())
        || (rejected && !legacy_not_connected)
        || matches!(
            delivery_res,
            Err(OperatorPromptError::Steer(_)
                | OperatorPromptError::ClaudeUnconfirmed
                | OperatorPromptError::CodexQueueUnconfirmed(_)
                | OperatorPromptError::AntigravityUnconfirmed(_))
        )
    {
        data["status"] = json!("delivery_failed");
    } else {
        state.broadcast("session", "prompt_sent", data.clone());
    }
    HttpResponse::json(200, data)
}

/// The sender name of an operator prompt. `claimed_by` is client-supplied text: it labels the
/// prompt, and it must never decide who the sender is.
///
/// An Owner keeps the label it asked for (an unusable one becomes `owner`). Anyone else is a
/// peer: a claim of the owner's name, or no usable claim, falls back to the peer's own
/// authenticated name, which [`HubAuthority::actor_name`] never makes the owner's. The result
/// is the only thing that decides whether the prompt may arrive as direct terminal input (see
/// `fl_wire::dispatcher::is_owner_sender`), so a peer cannot produce an owner name.
fn resolve_prompt_sender(authority: &HubAuthority, claimed_by: Option<&str>) -> String {
    let own = authority.actor_name();
    let claimed = claimed_by.unwrap_or(own);
    if authority.is_owner() {
        return validate_sender_name(claimed).unwrap_or_else(|_| "owner".to_string());
    }
    match validate_sender_name(claimed) {
        Ok(name) if !fl_wire::dispatcher::is_owner_sender(&name) => name,
        _ => match validate_sender_name(own) {
            Ok(name) if !fl_wire::dispatcher::is_owner_sender(&name) => name,
            _ => "peer".to_string(),
        },
    }
}

/// The sender label of a prompt that arrives through an inbound bridge webhook. The webhook
/// body is third-party text: the secret (or Owner auth) that admits the call says nothing about
/// who wrote the message, so the label is never an owner name. An unusable label, or one that
/// names the owner, becomes `bridge`.
fn bridge_prompt_sender(claimed: &str) -> String {
    match validate_sender_name(claimed) {
        Ok(name) if !fl_wire::dispatcher::is_owner_sender(&name) => name,
        _ => "bridge".to_string(),
    }
}

thread_local! {
    static HYDRATE_LOCK_DEPTH: Cell<u32> = const { Cell::new(0) };
}

static HYDRATE_LOCK: Mutex<()> = Mutex::new(());

/// Serialize `FL_HUB_AGENT_HYDRATE_BIN` reads with tests that set it.
/// Re-entrant on the same thread so a test can hold the lock across the handler.
pub(crate) fn with_hydrate_lock<T>(body: impl FnOnce() -> T) -> T {
    struct DepthGuard;
    impl Drop for DepthGuard {
        fn drop(&mut self) {
            HYDRATE_LOCK_DEPTH.with(|depth| depth.set(depth.get().saturating_sub(1)));
        }
    }

    let outer = HYDRATE_LOCK_DEPTH.with(|depth| depth.get()) == 0;
    let _guard = if outer {
        Some(HYDRATE_LOCK.lock().unwrap_or_else(|err| err.into_inner()))
    } else {
        None
    };
    HYDRATE_LOCK_DEPTH.with(|depth| depth.set(depth.get() + 1));
    let _depth = DepthGuard;
    body()
}

#[cfg(test)]
thread_local! {
    static SESSION_CLEAR_LOGS: std::cell::RefCell<Vec<String>> =
        const { std::cell::RefCell::new(Vec::new()) };
}

#[cfg(test)]
fn take_session_clear_logs() -> Vec<String> {
    SESSION_CLEAR_LOGS.with(|logs| std::mem::take(&mut *logs.borrow_mut()))
}

fn sanitise_log_field(value: &str) -> String {
    if value.is_empty() {
        return "unknown".to_string();
    }
    let sanitised: String = value
        .chars()
        .take(64)
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | ':' | '-') {
                c
            } else {
                '_'
            }
        })
        .collect();
    if sanitised.is_empty() {
        "unknown".to_string()
    } else {
        sanitised
    }
}

/// One hub log line per session-clear request (#575). No composer or prompt content.
/// Actor/persona (and the other fields) are sanitised so crafted ids containing
/// whitespace or control characters cannot forge additional log lines.
fn session_clear_log_line(
    actor: &str,
    persona: Option<&str>,
    vendor: &str,
    mode: &str,
    outcome: &str,
) -> String {
    format!(
        "hub: session clear actor={} persona={} vendor={} mode={} outcome={}",
        sanitise_log_field(actor),
        persona
            .map(sanitise_log_field)
            .unwrap_or_else(|| "-".to_string()),
        sanitise_log_field(vendor),
        sanitise_log_field(mode),
        sanitise_log_field(outcome)
    )
}

fn log_session_clear(actor: &str, persona: Option<&str>, vendor: &str, mode: &str, outcome: &str) {
    let line = session_clear_log_line(actor, persona, vendor, mode, outcome);
    #[cfg(test)]
    SESSION_CLEAR_LOGS.with(|logs| logs.borrow_mut().push(line.clone()));
    eprintln!("{line}");
}

/// `POST /api/v1/sessions/:id/clear` (mode `clear` or `reforge`): drop the session's queued
/// prompts and model override and reset its live route; `reforge` then sends the synthesized
/// startup prompt. Owner only (403 for a Peer, checked before the body is read and before any
/// side effect), for both modes: it erases another actor's queue and injects a prompt into a
/// live vendor conversation.
fn handle_post_session_clear(
    state: &HubState,
    authority: &HubAuthority,
    session_id: &str,
    req: &HttpRequest,
) -> HttpResponse {
    #[derive(Deserialize)]
    struct ClearPayload {
        mode: String,
    }

    if !authority.is_owner() {
        return HttpResponse::json(
            403,
            json!({ "error": "only Owner authority may clear or reforge a session" }),
        );
    }

    let payload: ClearPayload = match req.json() {
        Ok(payload) => payload,
        Err(e) => return HttpResponse::json(400, json!({ "error": e })),
    };
    let mode = match payload.mode.trim().to_ascii_lowercase().as_str() {
        "clear" | "clear_only" => "clear",
        "reforge" | "rehydrate" => "reforge",
        _ => {
            return HttpResponse::json(
                400,
                json!({ "error": "mode must be \"clear\" or \"reforge\"" }),
            );
        }
    };

    // Reset target resolution reads saved metadata only. General discovery can probe
    // terminals, including an unsupported route that is about to refuse the request.
    let snap = load_discovery_snapshot(state);
    let targets = crate::discovery::saved_reset_targets(&snap, state.route_files());
    let requested = session_id.trim();
    let Some((canonical_id, persona, route)) = targets.iter().find(|(id, persona, route)| {
        id == requested
            || persona.eq_ignore_ascii_case(requested)
            || route.matches_session_id(requested)
    }) else {
        log_session_clear(authority.actor_name(), Some(requested), "-", mode, "failed");
        return HttpResponse::json(
            404,
            json!({
                "error": "no saved route for this session; refresh or register the session, then try again"
            }),
        );
    };
    if let Err(refusal) = preflight_session_reset(route) {
        log_session_clear(
            authority.actor_name(),
            Some(persona.as_str()),
            route.canonical_vendor(),
            mode,
            "refused",
        );
        return HttpResponse::json(409, json!(refusal));
    }
    match reset_session(
        state,
        authority.actor_name(),
        session_id,
        canonical_id,
        Some(persona.as_str()),
        mode,
    ) {
        Ok(data) => HttpResponse::json(200, data),
        Err((status, error)) => HttpResponse::json(status, error),
    }
}

/// Clear or reforge one session: select and preflight its route, prepare guidance, and
/// dispatch the reset. Antigravity commits queue cleanup only after a confirmed native rewind.
/// `mode` is `"clear"` or `"reforge"`. `raw_session_id` is the caller's queue alias;
/// `canonical_id` and `persona` come from
/// the saved reset target metadata. Returns the response body, or `(status, error)`: 404 when there
/// is no agent record (reforge) or no live route, 409 for an unsupported reset, and 502
/// when the dispatch itself fails. Error bodies retain structured refusal fields.
/// Shared by the single-session clear handler and the bulk action.
fn reset_session(
    state: &HubState,
    actor: &str,
    raw_session_id: &str,
    canonical_id: &str,
    persona: Option<&str>,
    mode: &str,
) -> Result<Value, (u16, Value)> {
    reset_session_with_prompt(
        state,
        actor,
        raw_session_id,
        canonical_id,
        persona,
        mode,
        || build_reforge_prompt(state, persona.unwrap_or(canonical_id)),
    )
}

#[cfg(test)]
type ResetDispatchStub = Box<dyn FnOnce() -> Result<(), SessionResetError>>;

#[cfg(test)]
thread_local! {
    static RESET_DISPATCH_STUB: std::cell::RefCell<Option<ResetDispatchStub>> =
        const { std::cell::RefCell::new(None) };
}

fn dispatch_reset(
    route: &fl_wire::identity::VendorRoute,
    mode: SessionResetMode,
    actor: &str,
    prompt: Option<&str>,
) -> Result<(), SessionResetError> {
    #[cfg(test)]
    if let Some(run) = RESET_DISPATCH_STUB.with_borrow_mut(Option::take) {
        return run();
    }
    reset_session_with_evidence(route, mode, actor, prompt)
}

fn exact_antigravity_route<'a>(
    table: &'a RouteTable,
    native: &str,
    persona: Option<&str>,
) -> Option<&'a RouteEntry> {
    use fl_wire::identity::VendorRoute;
    let mut matching = table.entries.values().filter(|entry| {
        matches!(&entry.route, VendorRoute::Agy { conversation_id, .. } if conversation_id == native)
    });
    let entry = matching.next()?;
    if matching.next().is_some()
        || persona.is_some_and(|name| !entry.persona.eq_ignore_ascii_case(name))
        || !fl_wire::identity::is_native_session_id(native)
        || ((entry.hosted_id.is_some()
            || entry.hydration_generation.is_some()
            || entry.registered_hosted_native_id.is_some())
            && entry.registered_hosted_launch(&entry.persona).is_none())
    {
        return None;
    }
    Some(entry)
}

fn antigravity_lifecycle_authorizes(
    store: &impl StateStore,
    observed: &RouteEntry,
    native: &str,
) -> Result<bool, LifecycleError> {
    if let Some((hosted_id, generation)) = observed.registered_hosted_launch(&observed.persona) {
        return Ok(
            lifecycle::get_hosted_session_record(store, hosted_id)?.is_some_and(|record| {
                record.hosted
                    && record.persona == observed.persona
                    && record.vendor == ANTIGRAVITY_VENDOR
                    && record.status == "running"
                    && record.hydration_generation.as_deref() == Some(generation)
                    && record
                        .vendor_session_id
                        .as_deref()
                        .is_none_or(|id| id == native)
            }),
        );
    }

    if observed.hosted_id.is_some()
        || observed.hydration_generation.is_some()
        || observed.registered_hosted_native_id.is_some()
    {
        return Ok(false);
    }
    let hosted_id = format!("{ANTIGRAVITY_VENDOR}:{}", observed.persona);
    let slug = lifecycle::hosted_session_slug(&hosted_id);
    if let Some(record) = lifecycle::get_hosted_session_record(store, &hosted_id)? {
        return Ok(!(record.hosted && lifecycle::is_live_hosted(&record))
            && record.status != "decommissioning"
            && !record.tombstone_ids.iter().any(|id| id == native)
            && !(record.hosted && record.vendor_session_id.as_deref() == Some(native)));
    }
    // A malformed canonical slot is still occupied. Older external records can
    // share a persona name with another vendor, so never use persona as a lookup key.
    Ok(store
        .get_state_by_key(&StateScope::Workspace, StateConcern::Runtime, &slug)?
        .is_none())
}

fn reset_target_refused() -> (u16, Value) {
    (
        409,
        json!({
            "code": "reset_target_unverified",
            "error": "The exact Antigravity conversation or launch changed. Refresh the session before resetting."
        }),
    )
}

fn reset_queue_unavailable() -> (u16, Value) {
    (
        503,
        json!({
            "code": "queue_unavailable",
            "error": "Restore the operator queue before resetting this session.",
        }),
    )
}

fn clear_reset_queue_state(state: &HubState, keys: &BTreeSet<&str>) -> Result<(), (u16, Value)> {
    if !state.clear_session_prompt_queue_entries(keys, true) {
        return Err(reset_queue_unavailable());
    }
    for &key in keys {
        state.clear_session_model_override(key);
    }
    Ok(())
}

fn persisted_antigravity_reset_hold(
    store: &impl StateStore,
    native: &str,
) -> Result<Option<crate::AntigravityResetHold>, StoreError> {
    use crate::AntigravityResetHold;
    let Some(entry) = hosted_native_control_state(store, native)? else {
        return Ok(None);
    };
    let StatePayload::Runtime(runtime) = entry.payload else {
        return Ok(Some(AntigravityResetHold::Unconfirmed));
    };
    if runtime.value["native"].as_str() != Some(native) {
        return Ok(Some(AntigravityResetHold::Unconfirmed));
    }
    Ok(Some(match runtime.value["hold"].as_str() {
        Some("reset_transcript_repair_required") => AntigravityResetHold::TranscriptRepair,
        Some("reforge_delivery_unconfirmed") => AntigravityResetHold::ReforgeUnconfirmed,
        _ => AntigravityResetHold::Unconfirmed,
    }))
}

fn set_antigravity_reset_hold(
    store: &impl StateStore,
    native: &str,
    hold: Option<crate::AntigravityResetHold>,
) -> Result<(), StoreError> {
    let slug = hosted_native_control_slug(native);
    if let Some(hold) = hold {
        store.upsert_state(UpsertStateArgs {
            scope: StateScope::Workspace,
            slug,
            sensitivity: SensitivityPatch::Inherit,
            payload: StatePayload::Runtime(RuntimeEntry {
                value: json!({ "native": native, "hold": hold.code() }),
                merge_mode: MergeMode::LastWriter,
            }),
            at: stamp::now(),
            by: "hub".into(),
        })?;
    } else {
        store.delete_state_by_key(&StateScope::Workspace, StateConcern::Runtime, &slug)?;
    }
    Ok(())
}

fn refuse_held_antigravity_prompt(
    state: &HubState,
    route: &fl_wire::identity::VendorRoute,
) -> Result<(), OperatorPromptError> {
    if let fl_wire::identity::VendorRoute::Agy {
        conversation_id, ..
    } = route
    {
        let hold = state
            .try_open_lifecycle_store()
            .and_then(|store| persisted_antigravity_reset_hold(&*store, conversation_id).map_err(Into::into))
            .map_err(|error| match error {
                LifecycleError::Conflict(_) => antigravity_prompt_target_busy(),
                _ => OperatorPromptError::AntigravityResetRefused {
                    code: "reset_evidence_unavailable",
                    message: "Antigravity reset evidence is unavailable. Retry after the Store recovers.",
                },
            })?;
        if let Some(hold) = hold {
            return Err(OperatorPromptError::AntigravityResetRefused {
                code: hold.code(),
                message: hold.message(),
            });
        }
    }
    Ok(())
}

const ANTIGRAVITY_REGISTRATION_UNVERIFIED: &str = "antigravity_registration_unverified";
const ROUTE_REGISTRATION_BUSY: &str = "route_registration_busy";
const ANTIGRAVITY_ROUTE_MISSING: &str = "antigravity_route_missing";

fn has_running_hosted_antigravity_record(store: &impl StateStore, persona: &str) -> bool {
    let Some(persona) = normalize_persona(persona) else {
        return false;
    };
    let hosted_id = format!("{ANTIGRAVITY_VENDOR}:{persona}");
    lifecycle::get_hosted_session_record(store, &hosted_id)
        .ok()
        .flatten()
        .is_some_and(|record| {
            record.hosted
                && record.persona.eq_ignore_ascii_case(&persona)
                && record.vendor == ANTIGRAVITY_VENDOR
                && record.status == lifecycle::STATUS_RUNNING
        })
}

fn saved_route_table_missing_persona(files: RouteFiles<'_>, persona: &str) -> bool {
    let primary = files.primary();
    let saved = match RouteTable::read_writer_file(&primary) {
        Ok(Some(table)) => Some(table),
        Ok(None) => match files.durable_fallback(&primary) {
            Some(fallback) => match RouteTable::read_writer_file(&fallback) {
                Ok(table) => table,
                Err(_) => return false,
            },
            None => None,
        },
        Err(_) => return false,
    };
    saved.is_none_or(|table| table.get(persona).is_none())
}

fn antigravity_hosted_error_response(
    session_id: &str,
    error: &OperatorPromptError,
) -> HttpResponse {
    match error {
        OperatorPromptError::AntigravityResetRefused { code, .. } => {
            operator_prompt_refusal(session_id.trim(), 409, code, &error.to_string())
        }
        _ => antigravity_hosted_prompt_refusal(session_id),
    }
}

fn antigravity_hosted_missing_or_unverified_refusal(
    state: &HubState,
    files: RouteFiles<'_>,
    session_id: &str,
    persona: &str,
) -> HttpResponse {
    enum MissingRouteProbe {
        Missing,
        Unverified,
        Busy,
    }
    let env = lifecycle_env(state);
    let mut saw_conflict = false;
    let check = retry_on_transient_busy(|| {
        lifecycle::with_lifecycle_fence(&env, persona, "antigravity-operator-prompt", |_| {
            Ok((|| {
                if !saved_route_table_missing_persona(files, persona) {
                    return Ok(if saw_conflict {
                        MissingRouteProbe::Busy
                    } else {
                        MissingRouteProbe::Unverified
                    });
                }
                let store = state
                    .try_open_lifecycle_store()
                    .map_err(|error| match error {
                        LifecycleError::Conflict(_) => {
                            saw_conflict = true;
                            antigravity_prompt_target_busy()
                        }
                        _ => antigravity_prompt_target_refused(),
                    })?;
                Ok(if has_running_hosted_antigravity_record(&*store, persona) {
                    MissingRouteProbe::Missing
                } else {
                    MissingRouteProbe::Unverified
                })
            })())
        })
        .map_err(|error| match error {
            LifecycleError::Conflict(_) => {
                saw_conflict = true;
                antigravity_prompt_target_busy()
            }
            _ => antigravity_prompt_target_refused(),
        })?
    });
    match check {
        Ok(MissingRouteProbe::Missing) => {
            antigravity_hosted_error_response(session_id, &antigravity_prompt_route_missing())
        }
        Ok(MissingRouteProbe::Busy) => {
            antigravity_hosted_error_response(session_id, &antigravity_prompt_target_busy())
        }
        Err(
            error @ OperatorPromptError::AntigravityResetRefused {
                code: ROUTE_REGISTRATION_BUSY,
                ..
            },
        ) => antigravity_hosted_error_response(session_id, &error),
        _ => antigravity_hosted_prompt_refusal(session_id),
    }
}

fn lookup_qualified_antigravity_session(
    snap: &DiscoveryStoreSnapshot,
    files: RouteFiles<'_>,
    persona: &str,
    allow_external: bool,
) -> Option<(DiscoveredSessionSummary, RouteTable)> {
    let (session, routes) = lookup_one_saved_persona_route(snap, files, persona)?;
    let entry = routes.get(persona)?;
    let hosted = entry
        .registered_hosted_launch(persona)
        .is_some_and(|(id, _)| id == format!("{ANTIGRAVITY_VENDOR}:{persona}"));
    let external = allow_external
        && entry.explicit
        && entry.hosted_id.is_none()
        && entry.hydration_generation.is_none()
        && entry.registered_hosted_native_id.is_none();
    ((hosted || external)
        && session.adapter == ANTIGRAVITY_VENDOR
        && session.persona.as_deref() == Some(persona)
        && exact_antigravity_route(&routes, &session.id, Some(persona)).is_some())
    .then_some((session, routes))
}

fn antigravity_hosted_prompt_refusal(session_id: &str) -> HttpResponse {
    operator_prompt_refusal(
        session_id.trim(),
        409,
        ANTIGRAVITY_REGISTRATION_UNVERIFIED,
        &antigravity_prompt_target_refused().to_string(),
    )
}

fn antigravity_queue_address_refusal(session_id: &str) -> HttpResponse {
    operator_prompt_refusal(
        session_id,
        409,
        "antigravity_queue_native_id_required",
        "Use the native session_id returned by the prompt or queue response to change this item.",
    )
}

fn antigravity_hosted_queue(state: &HubState, session_id: &str, persona: &str) -> HttpResponse {
    // Prepare can leave a pending handshake under the raw alias with no running
    // registration. Show that exact queue for cancellation without draining it.
    let raw_queue = state.session_queue(session_id);
    if !raw_queue.is_empty() {
        let observation_started_at = state.begin_qualified_antigravity_observation();
        return antigravity_queue_response(
            state,
            session_id,
            raw_queue,
            state.is_qualified_antigravity_session_busy(
                session_id,
                Some(&[]),
                observation_started_at,
            ),
            state.session_in_flight_unconfirmed(session_id),
        );
    }

    let snap = load_discovery_snapshot(state);
    let files = state.route_files();
    let Some((session, routes)) =
        lookup_qualified_antigravity_session(&snap, files, persona, false)
    else {
        return antigravity_hosted_missing_or_unverified_refusal(state, files, session_id, persona);
    };
    let Some(observed) = routes.get(persona) else {
        return antigravity_hosted_missing_or_unverified_refusal(state, files, session_id, persona);
    };
    let native = &session.id;
    // Load the exact transcript outside the route writer lock. Lifecycle
    // teardown takes that lock while already holding the workspace Store guard.
    let observation_started_at = state.begin_qualified_antigravity_observation();
    let observation = transcript_observation_for_adapter_from_sessions(
        native,
        Some(ANTIGRAVITY_VENDOR),
        std::slice::from_ref(&session),
        &snap,
        files.home_override,
        &mut TranscriptReads::default(),
    );
    let queue = retry_on_transient_busy(|| {
        with_current_antigravity_prompt_route(
            state,
            observed,
            native,
            AntigravityRouteCheck::ExactSaved,
            |_| {
                Ok((
                    state.session_queue(native),
                    state.is_qualified_antigravity_session_busy(
                        native,
                        observation.as_deref(),
                        observation_started_at,
                    ),
                    state.session_in_flight_unconfirmed(native),
                ))
            },
        )
    });
    let (queue, is_busy, in_flight_unconfirmed) = match queue {
        Ok(values) => values,
        Err(error) => return antigravity_hosted_error_response(session_id, &error),
    };
    antigravity_queue_response(state, native, queue, is_busy, in_flight_unconfirmed)
}

fn antigravity_queue_response(
    state: &HubState,
    session_id: &str,
    queue: Vec<QueuedOperatorPrompt>,
    is_busy: bool,
    in_flight_unconfirmed: bool,
) -> HttpResponse {
    if !state.queue_available() {
        return queue_unavailable(session_id);
    }
    HttpResponse::json(
        200,
        json!({
            "session_id": session_id,
            "is_busy": is_busy,
            "in_flight_unconfirmed": in_flight_unconfirmed,
            "queue": queue,
            "queue_epoch": state.queue_epoch,
        }),
    )
}

fn antigravity_prompt_target_refused() -> OperatorPromptError {
    OperatorPromptError::AntigravityResetRefused {
        code: ANTIGRAVITY_REGISTRATION_UNVERIFIED,
        message: "The saved route does not serve this exact Antigravity target. Its conversation or launch changed. Refresh the session before sending.",
    }
}

fn antigravity_prompt_target_busy() -> OperatorPromptError {
    OperatorPromptError::AntigravityResetRefused {
        code: ROUTE_REGISTRATION_BUSY,
        message: "Session registration is busy. Wait for the current operation to finish, or try Send Now again.",
    }
}

fn antigravity_prompt_route_missing() -> OperatorPromptError {
    OperatorPromptError::AntigravityResetRefused {
        code: ANTIGRAVITY_ROUTE_MISSING,
        message: "No active Wire route is registered for this running launch yet. Confirm startup registration or refresh the session before sending.",
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum AntigravityRouteCheck {
    ExactSaved,
    Discovered,
    RefreshTransport,
}

fn with_current_antigravity_prompt_route<T>(
    state: &HubState,
    observed: &RouteEntry,
    native: &str,
    check: AntigravityRouteCheck,
    use_route: impl FnOnce(&fl_wire::identity::VendorRoute) -> Result<T, OperatorPromptError>,
) -> Result<T, OperatorPromptError> {
    use fl_wire::identity::VendorRoute;

    let refuse = antigravity_prompt_target_refused;
    let busy = antigravity_prompt_target_busy;
    let refresh_transport = check == AntigravityRouteCheck::RefreshTransport;
    let VendorRoute::Agy {
        conversation_id,
        agentapi_exe,
        ..
    } = &observed.route
    else {
        return Err(refuse());
    };
    if conversation_id != native {
        return Err(refuse());
    }
    let env = lifecycle_env(state);
    lifecycle::with_lifecycle_fence(&env, &observed.persona, "antigravity-operator-prompt", |_| {
        Ok((|| {
            let files = state.route_files();
            let primary = files.primary();
            let fallback = files.durable_fallback(&primary);
            let store = state.try_open_lifecycle_store().map_err(|error| match error {
                LifecycleError::Conflict(_) => busy(),
                _ => refuse(),
            })?;
            let has_running_hosted_launch =
                has_running_hosted_antigravity_record(&*store, &observed.persona);
            if !antigravity_lifecycle_authorizes(&*store, observed, native).map_err(|_| refuse())? {
                return Err(refuse());
            }
            drop(store);

            let (_route_locks, mut table) = RouteTable::lock_authoritative_snapshot(
                &primary,
                fallback.as_deref(),
                Instant::now() + Duration::from_secs(2),
            )
            .map_err(|error| {
                if error.kind() == std::io::ErrorKind::TimedOut {
                    busy()
                } else {
                    refuse()
                }
            })?;
            // The registration authorizes a conversation, while discovery may
            // repair its endpoint, executable or other process evidence.
            let same_registration = |current: &&RouteEntry| {
                current.persona == observed.persona
                    && current.explicit == observed.explicit
                    && current.hosted_id == observed.hosted_id
                    && current.hydration_generation == observed.hydration_generation
                    && current.registered_hosted_native_id == observed.registered_hosted_native_id
                    && current.external_rebind_from == observed.external_rebind_from
            };
            let rediscover = if observed.explicit {
                if table.get(&observed.persona).is_none() && has_running_hosted_launch {
                    return Err(antigravity_prompt_route_missing());
                }
                let saved = exact_antigravity_route(&table, native, Some(&observed.persona))
                    .filter(same_registration)
                    .ok_or_else(refuse)?;
                if check == AntigravityRouteCheck::ExactSaved {
                    if !saved.same_registration_identity(observed) {
                        return Err(refuse());
                    }
                    false
                } else {
                    refresh_transport || !saved.same_registration_identity(observed)
                }
            } else {
                // Exact passive sessions still need fresh identity evidence. A
                // different saved persona binding cannot authorize rediscovery.
                if check == AntigravityRouteCheck::ExactSaved || table.get(&observed.persona).is_some_and(|entry| {
                    entry.explicit || !entry.route.matches_session_id(native)
                }) {
                    return Err(refuse());
                }
                true
            };
            if refresh_transport {
                // The initial send admitted this route. Re-probe from that
                // transport, without adopting fields published after selection.
                let persona = normalize_persona(&observed.persona).ok_or_else(refuse)?;
                table.entries.insert(persona, observed.clone());
            }
            if rediscover {
                crate::discovery::discover_routes_into(&mut table, files.home_override);
            }
            let current = exact_antigravity_route(&table, native, Some(&observed.persona))
                .filter(same_registration)
                .ok_or_else(refuse)?;
            let transport_admitted = if refresh_transport {
                // Only the endpoint can be repaired after proven non-submission.
                matches!(&current.route, VendorRoute::Agy { agentapi_exe: refreshed, .. } if refreshed == agentapi_exe)
            } else {
                // A deterministic read-only repair must reproduce our selection.
                current.same_registration_identity(observed)
            };
            if !transport_admitted {
                return Err(refuse());
            }
            let tombstones = fl_wire::identity::checked_decommissioned_session_ids(files.home_override)
                .map_err(|_| refuse())?;
            if tombstones.contains(native) {
                return Err(refuse());
            }

            use_route(&current.route)
        })())
    })
    .map_err(|error| match error {
        LifecycleError::Conflict(_) => busy(),
        _ => refuse(),
    })?
}

fn with_antigravity_prompt<T>(
    state: &HubState,
    observed: &RouteEntry,
    native: &str,
    claim_owned: bool,
    refresh_transport: bool,
    send: impl FnOnce(&fl_wire::identity::VendorRoute) -> T,
) -> Result<T, OperatorPromptError> {
    let check = if refresh_transport {
        AntigravityRouteCheck::RefreshTransport
    } else {
        AntigravityRouteCheck::Discovered
    };
    with_current_antigravity_prompt_route(state, observed, native, check, |route| {
        // Hold the same exact-native claim as reset and queue dispatch. The
        // lifecycle fence stays held even for bridge and bulk callers.
        refuse_held_antigravity_prompt(state, route)?;
        let direct_claim = if claim_owned {
            None
        } else {
            Some(state.claim_unqueued_antigravity_prompt(native).ok_or(
                OperatorPromptError::AntigravityResetRefused {
                    code: "reset_dispatch_busy",
                    message: "A prompt, unresolved delivery, or reset is blocking this Antigravity conversation.",
                },
            )?)
        };
        let outcome = send(route);
        if let Some(claim) = direct_claim {
            claim.finish();
        }
        Ok(outcome)
    })
}

/// Record the outcome while the bridge or bulk callback still owns the exact dispatch slot.
fn dispatch_bound_antigravity_prompt(
    state: &HubState,
    observed: &RouteEntry,
    session_id: &str,
    actor: &str,
    body: &str,
) -> Result<(), OperatorPromptError> {
    with_antigravity_prompt(state, observed, session_id, false, false, |route| {
        match push_operator_prompt_with_intent(route, actor, body, OperatorPromptIntent::Ordinary) {
            Ok(_) => {
                state.mark_session_in_flight_released_for_adapter(
                    session_id,
                    Some(ANTIGRAVITY_VENDOR),
                );
                Ok(())
            }
            Err(WireOperatorPromptError::AntigravityUnconfirmed(message)) => {
                state.mark_antigravity_delivery_unconfirmed(
                    session_id,
                    crate::UnconfirmedOrigin::Direct,
                );
                Err(OperatorPromptError::AntigravityUnconfirmed(message))
            }
            Err(WireOperatorPromptError::Push(error)) => Err(OperatorPromptError::Push(error)),
            Err(error) => Err(OperatorPromptError::Push(PushError::Failed(
                error.to_string(),
            ))),
        }
    })?
}

#[derive(Debug, thiserror::Error)]
enum HubResetError {
    #[error("{0}")]
    Wire(#[from] SessionResetError),
    #[error(
        "Antigravity reset evidence could not be finalized. Further work requires reconciliation."
    )]
    EvidenceUnconfirmed { reset_confirmed: bool },
}

fn dispatch_antigravity_reset(
    state: &HubState,
    observed: &RouteEntry,
    native: &str,
    requested: &str,
    dispatch: impl FnOnce() -> Result<(), SessionResetError>,
) -> Result<Result<(), HubResetError>, (u16, Value)> {
    use crate::{AntigravityResetHold, AntigravityResetRefusal};

    let reset_busy = || {
        (
            409,
            json!({
                "code": "reset_dispatch_busy",
                "error": "This Antigravity conversation has an active or unconfirmed prompt dispatch."
            }),
        )
    };
    let env = lifecycle_env(state);
    lifecycle::with_lifecycle_fence(&env, &observed.persona, "reset", |_| {
        Ok((|| {
            let _native_control = fl_wire::runtime_context::try_acquire_native_control(native)
                .map_err(|error| match error.kind() {
                    std::io::ErrorKind::WouldBlock => reset_busy(),
                    _ => (
                        503,
                        json!({
                            "code": "reset_evidence_unavailable",
                            "error": error.to_string(),
                        }),
                    ),
                })?;
            let store = state
                .try_open_lifecycle_store()
                .map_err(|error| (error.status(), json!({ "error": error.to_string() })))?;
            let authorized = antigravity_lifecycle_authorizes(&*store, observed, native)
                .map_err(|error| (error.status(), json!({ "error": error.to_string() })))?;
            let hold = persisted_antigravity_reset_hold(&*store, native)
                .map_err(|error| (503, json!({ "error": error.to_string() })))?;
            drop(store);
            if let Some(hold) = hold {
                return Err((409, json!({ "code": hold.code(), "error": hold.message() })));
            }
            if !authorized {
                return Err(reset_target_refused());
            }
            let files = state.route_files();
            let primary = files.primary();
            let fallback = files.durable_fallback(&primary);
            let (_route_locks, table) = RouteTable::lock_authoritative_snapshot(
                &primary,
                fallback.as_deref(),
                Instant::now() + Duration::from_secs(2),
            )
            .map_err(|_| reset_target_refused())?;
            let current = exact_antigravity_route(&table, native, Some(&observed.persona))
                .filter(|current| current.same_registration_identity(observed))
                .ok_or_else(reset_target_refused)?;
            let tombstones =
                fl_wire::identity::checked_decommissioned_session_ids(files.home_override)
                    .map_err(|_| reset_target_refused())?;
            if tombstones.contains(native) {
                return Err(reset_target_refused());
            }
            let keys = [native, requested, current.persona.as_str()];
            let claim =
                state
                    .claim_antigravity_reset(native, keys)
                    .map_err(|error| match error {
                        AntigravityResetRefusal::Busy => reset_busy(),
                        AntigravityResetRefusal::Held(hold) => (
                            409,
                            json!({
                                "code": hold.code(), "error": hold.message()
                            }),
                        ),
                    })?;
            let keys = BTreeSet::from(keys);
            if !state.preflight_queue_clear(&keys) {
                claim.finish(None);
                return Err(reset_queue_unavailable());
            }
            // The route lock fences registration while the write-ahead hold commits.
            // A process exit at any later boundary leaves a conservative hold.
            let persisted = state.try_open_lifecycle_store().and_then(|store| {
                set_antigravity_reset_hold(&*store, native, Some(AntigravityResetHold::Unconfirmed))
                    .map_err(Into::into)
            });
            if let Err(error) = persisted {
                claim.finish(None);
                return Err((
                    503,
                    json!({
                        "code": "reset_evidence_unavailable",
                        "error": error.to_string(),
                    }),
                ));
            }
            let result = dispatch();
            drop(_route_locks);
            let hold = match &result {
                Err(SessionResetError::Unconfirmed(_)) => Some(AntigravityResetHold::Unconfirmed),
                Err(SessionResetError::TranscriptRepair(_)) => {
                    Some(AntigravityResetHold::TranscriptRepair)
                }
                Err(SessionResetError::ReforgeAfterReset(_)) => {
                    Some(AntigravityResetHold::ReforgeUnconfirmed)
                }
                _ => None,
            };
            if matches!(
                &result,
                Ok(())
                    | Err(SessionResetError::TranscriptRepair(_)
                        | SessionResetError::ReforgeAfterReset(_))
            ) && clear_reset_queue_state(state, &keys).is_err()
            {
                // Native rewind has already committed. Retain the durable
                // write-ahead hold until the queue can be reconciled.
                claim.finish(Some(AntigravityResetHold::Unconfirmed));
                return Ok(Err(HubResetError::EvidenceUnconfirmed {
                    reset_confirmed: true,
                }));
            }
            let finalized = state
                .open_store()
                .and_then(|store| set_antigravity_reset_hold(&*store, native, hold));
            if let Err(error) = finalized {
                eprintln!(
                    "fl-hub: failed to finalize Antigravity reset evidence for {native}: {error}"
                );
                let reset_confirmed = matches!(
                    &result,
                    Ok(())
                        | Err(SessionResetError::TranscriptRepair(_)
                            | SessionResetError::ReforgeAfterReset(_))
                );
                claim.finish(hold.or(Some(AntigravityResetHold::Unconfirmed)));
                return Ok(Err(HubResetError::EvidenceUnconfirmed { reset_confirmed }));
            }
            claim.finish(hold);
            Ok(result.map_err(Into::into))
        })())
    })
    .map_err(|error| (error.status(), json!({ "error": error.to_string() })))?
}

/// Prepare guidance only after the selected route passes the pure reset policy. Retain that
/// route through dispatch: re-resolving it could send a reset to a different conversation.
fn reset_session_with_prompt(
    state: &HubState,
    actor: &str,
    raw_session_id: &str,
    canonical_id: &str,
    persona: Option<&str>,
    mode: &str,
    prepare_prompt: impl FnOnce() -> Result<String, LifecycleError>,
) -> Result<Value, (u16, Value)> {
    let files = state.route_files();
    let saved = files.load();
    let exact_registration = exact_antigravity_route(&saved, canonical_id, persona);
    let allow_empty_id_placeholder = persona
        .and_then(|name| saved.get(name))
        .is_some_and(|entry| crate::lifecycle::is_empty_id_placeholder_route(&entry.route));
    let route = match exact_registration
        .map(|entry| entry.route.clone())
        .or_else(|| {
            crate::lifecycle::lookup_reset_route_read_only(
                files,
                prompt_session_route_query(
                    persona,
                    canonical_id,
                    false,
                    allow_empty_id_placeholder,
                ),
            )
        }) {
        Some(route) => route,
        None => {
            log_session_clear(actor, persona.or(Some(canonical_id)), "-", mode, "failed");
            return Err((
                404,
                json!({ "error": no_route_error(persona, canonical_id) }),
            ));
        }
    };
    let vendor = route.canonical_vendor().to_string();
    if let Err(refusal) = preflight_session_reset(&route) {
        log_session_clear(
            actor,
            persona.or(Some(canonical_id)),
            &vendor,
            mode,
            "refused",
        );
        return Err((409, json!(refusal)));
    }
    let antigravity_registration = if matches!(&route, fl_wire::identity::VendorRoute::Agy { .. }) {
        Some(
            exact_registration
                .cloned()
                .ok_or_else(reset_target_refused)?,
        )
    } else {
        None
    };
    // Fallible guidance preparation must not erase queues or model choices on refusal.
    let prompt = if mode == "reforge" {
        match prepare_prompt() {
            Ok(prompt) => Some(prompt),
            Err(error) => {
                log_session_clear(
                    actor,
                    persona.or(Some(canonical_id)),
                    &vendor,
                    mode,
                    "failed",
                );
                return Err((error.status(), json!({ "error": error.to_string() })));
            }
        }
    } else {
        None
    };

    let reset_mode = if mode == "reforge" {
        SessionResetMode::Reforge
    } else {
        SessionResetMode::Clear
    };
    let dispatch = || dispatch_reset(&route, reset_mode, actor, prompt.as_deref());
    let reset = if let Some(observed) = &antigravity_registration {
        dispatch_antigravity_reset(state, observed, canonical_id, raw_session_id, dispatch)?
    } else {
        let mut keys = BTreeSet::from_iter(
            [Some(canonical_id), Some(raw_session_id), persona]
                .into_iter()
                .flatten(),
        );
        let reset_claim = if let fl_wire::identity::VendorRoute::Claude { session_id, .. } = &route
        {
            let Some(claim) = state.claim_claude_clear(session_id, raw_session_id) else {
                return Err((
                    409,
                    json!({
                        "error": "A prompt is being sent to this Claude session. Wait, then try clearing it again."
                    }),
                ));
            };
            keys.insert(session_id.as_str());
            Some(claim)
        } else {
            None
        };
        if let Err(error) = clear_reset_queue_state(state, &keys) {
            if let Some(claim) = reset_claim {
                claim.finish();
            }
            return Err(error);
        }
        let result = dispatch();
        if let Some(claim) = reset_claim {
            claim.finish();
        }
        result.map_err(Into::into)
    };
    // The original exact target was dispatched once. Never resolve a second route to retry reset.
    crate::discovery::invalidate_route_discovery_cache();
    if let Err(error) = reset {
        log_session_clear(
            actor,
            persona.or(Some(canonical_id)),
            &vendor,
            mode,
            "failed",
        );
        let (code, reset_confirmed) = match &error {
            HubResetError::Wire(SessionResetError::NotSubmitted(_))
                if antigravity_registration.is_some() =>
            {
                (Some("reset_not_submitted"), false)
            }
            HubResetError::Wire(SessionResetError::Unconfirmed(_)) => {
                (Some("reset_unconfirmed"), false)
            }
            HubResetError::Wire(SessionResetError::TranscriptRepair(_)) => {
                (Some("reset_transcript_repair_required"), true)
            }
            HubResetError::Wire(SessionResetError::ReforgeAfterReset(_)) => {
                (Some("reforge_delivery_unconfirmed"), true)
            }
            HubResetError::EvidenceUnconfirmed { reset_confirmed } => {
                (Some("reset_evidence_unconfirmed"), *reset_confirmed)
            }
            _ => (None, false),
        };
        let mut failure = json!({ "error": error.to_string() });
        if let Some(code) = code {
            failure["code"] = json!(code);
            failure["reset_confirmed"] = json!(reset_confirmed);
        }
        if reset_confirmed {
            state.broadcast(
                "sessions",
                "session.cleared",
                json!({
                    "ok": false,
                    "session_id": canonical_id,
                    "persona": persona,
                    "mode": mode,
                    "prompt": null,
                    "code": code,
                    "reset_confirmed": true,
                }),
            );
        }
        return Err((502, failure));
    }
    log_session_clear(
        actor,
        persona.or(Some(canonical_id)),
        &vendor,
        mode,
        "dispatched",
    );

    let data = json!({
        "ok": true,
        "session_id": canonical_id,
        "persona": persona,
        "mode": mode,
        "prompt": prompt,
    });
    state.broadcast("sessions", "session.cleared", data.clone());
    Ok(data)
}

/// `{ "reason"?: string }`: an optional body. An empty body or `{}` is fine.
fn optional_reason(req: &HttpRequest) -> Result<Option<String>, HttpResponse> {
    let body = json_object_body(req)?;
    match body.get("reason") {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(reason)) => Ok(Some(reason.chars().take(500).collect())),
        Some(_) => Err(HttpResponse::json(
            400,
            json!({ "error": "`reason` must be a string" }),
        )),
    }
}

/// `POST /api/v1/sessions/:id/interrupt` (Record 47): stop the turn the session is running.
/// Owner only (403 for a Peer, checked before anything else): it cancels another actor's
/// work. 404 when the session has no live route; 502 when the
/// interrupt cannot be delivered. See [`session_actions::interrupt_route`] for the per-vendor
/// mechanism and the test-mode no-op.
fn handle_post_session_interrupt(
    state: &HubState,
    authority: &HubAuthority,
    session_id: &str,
    req: &HttpRequest,
) -> HttpResponse {
    if !authority.is_owner() {
        return HttpResponse::json(
            403,
            json!({ "error": "only Owner authority may interrupt a session" }),
        );
    }
    let reason = match optional_reason(req) {
        Ok(reason) => reason,
        Err(resp) => return resp,
    };
    // Resolve the native ID and the registration from one snapshot. A second
    // persona lookup may already name a successor in the same Host slot.
    let snapshot = load_discovery_snapshot(state);
    let (sessions, routes) = lookup_sessions_with_routes(&snapshot, state.route_files());
    let selected = discovered_session_target(&sessions, session_id.trim());
    let (canonical_id, persona) = resolve_session_target_in(&sessions, session_id);
    let selected_route_entry = selected
        .filter(|s| s.source == "route")
        .and_then(|s| routes.get(s.persona.as_deref()?));
    let allow_empty_id_placeholder = selected_route_entry
        .is_some_and(|entry| crate::lifecycle::is_empty_id_placeholder_route(&entry.route));
    let pinned_native_session = !allow_empty_id_placeholder
        && selected_route_entry.is_some_and(|entry| entry.route.session_identity().is_some());
    #[cfg(test)]
    if let Some(hook) = BEFORE_INTERRUPT_DISPATCH.with(|hook| hook.borrow_mut().take()) {
        hook();
    }
    let interrupted = if selected.is_some_and(|s| s.adapter == codex_route::VENDOR_ID) {
        let Some(registration) = selected
            .filter(|s| s.source == "route")
            .and_then(|s| routes.get(s.persona.as_deref()?))
        else {
            return HttpResponse::json(
                502,
                json!({"error": "native interrupt registration unavailable"}),
            );
        };
        Ok(
            prompt_delivery::interrupt(state, registration, &canonical_id)
                .map(|method| (method, route_vendor(&registration.route))),
        )
    } else {
        // Claude routes carry no tmux target; a hosted session's record names its pane.
        // A Claude session the hub does not host falls back to the live pane its key file names.
        let hosted_pane =
            hosted_record_for(state, &[session_id, &canonical_id], persona.as_deref())
                .and_then(|record| record.tmux_target);
        let env = lifecycle_env(state);
        crate::lifecycle::dispatch_with_rediscovery(
            state.route_files(),
            prompt_session_route_query(
                persona.as_deref(),
                &canonical_id,
                pinned_native_session,
                allow_empty_id_placeholder,
            ),
            |route| {
                if route.codex_binding().is_some() {
                    return Err(PushError::Failed(
                        "native interrupt registration changed".into(),
                    ));
                }
                let pane = hosted_pane
                    .clone()
                    .or_else(|| fl_wire::dispatcher::claude_route_live_pane(route));
                session_actions::interrupt_route(&env, route, pane.as_deref())
                    .map(|method| (method, route_vendor(route)))
                    .map_err(PushError::Failed)
            },
        )
        .ok_or_else(|| no_route_error(persona.as_deref(), &canonical_id))
    };
    let (method, vendor) = match interrupted {
        Ok(Ok(done)) => done,
        Ok(Err(e)) => return HttpResponse::json(502, json!({ "error": e })),
        Err(e) => return HttpResponse::json(404, json!({ "error": e })),
    };
    // The app-server acknowledges the interrupt request before the turn finishes.
    // Keep its queue fenced until the normal completion observer proves idle.
    if method != fl_wire::dispatcher::INTERRUPT_METHOD_NATIVE_TURN {
        state.clear_session_in_flight(&canonical_id);
        if session_id != canonical_id {
            state.clear_session_in_flight(session_id);
        }
    }
    let data = json!({
        "session_id": canonical_id,
        "interrupted": true,
        "vendor": vendor,
        "method": method,
    });
    let mut event = data.clone();
    event["persona"] = json!(persona);
    event["reason"] = json!(reason);
    event["by"] = json!(authority.actor_name());
    state.broadcast("sessions", "session.interrupted", event);
    HttpResponse::json(200, data)
}

/// The hosted-session record for one of `keys` (or the persona), if the store has one.
fn hosted_record_for(
    state: &HubState,
    keys: &[&str],
    persona: Option<&str>,
) -> Option<lifecycle::HostedSessionRecord> {
    let mut all: Vec<&str> = keys.to_vec();
    if let Some(persona) = persona {
        all.push(persona);
    }
    let store = state.open_store().ok()?;
    lifecycle::find_hosted_session(&*store, &all).ok().flatten()
}

/// `POST /api/v1/sessions/:id/model`: persist before any live delivery or override.
/// Codex and unsupported routes defer; Claude uses terminal input only.
// Only Claude has a terminal path proven to submit a slash command safely. The closure is
// injected so tests can establish that other route kinds never dispatch to a vendor.
fn model_delivery_outcome(
    vendor: &str,
    busy: bool,
    route: Option<&fl_wire::identity::VendorRoute>,
    model: &str,
    effort: Option<&str>,
    mut send: impl FnMut(&str) -> Result<(), String>,
) -> (&'static str, &'static str, bool) {
    if vendor != "claude" || !matches!(route, Some(fl_wire::identity::VendorRoute::Claude { .. })) {
        return ("deferred", "override-only", false);
    }
    if busy {
        return ("held", "terminal-paste", false);
    }
    let classify = |err: &str| {
        if fl_wire::is_composer_occupied_zero_keys_error(err) {
            "held"
        } else {
            "failed"
        }
    };
    if let Err(err) = send(&session_actions::model_command(model)) {
        return (classify(&err), "terminal-paste", false);
    }
    if let Some(effort) = effort
        && let Err(err) = send(&session_actions::effort_command(effort))
    {
        return (classify(&err), "terminal-paste", true);
    }
    ("applied", "terminal-paste", true)
}

#[cfg(test)]
mod model_delivery_tests {
    use super::*;

    #[test]
    fn model_delivery_does_not_dispatch_non_claude_routes() {
        use fl_wire::identity::VendorRoute;
        let routes = [
            (
                "codex",
                VendorRoute::Codex {
                    thread_id: "id".into(),
                    cwd: None,
                },
            ),
            (
                "antigravity",
                VendorRoute::Agy {
                    conversation_id: "id".into(),
                    ls_pid: None,
                    ls_address: None,
                    csrf_token: None,
                    agentapi_exe: None,
                },
            ),
            (
                "grok",
                VendorRoute::Grok {
                    session_id: "id".into(),
                    cwd: None,
                    tmux_target: None,
                    tmux_pane: None,
                },
            ),
            (
                "muse",
                VendorRoute::Muse {
                    session_id: "id".into(),
                    cwd: None,
                    tmux_target: None,
                    tmux_pane: None,
                },
            ),
            (
                "claude",
                VendorRoute::HostCli {
                    vendor: "claude".into(),
                    session_id: "id".into(),
                    cwd: None,
                    tmux_target: None,
                    tmux_pane: None,
                },
            ),
            (
                "webhook",
                VendorRoute::Webhook {
                    socket_path: std::path::PathBuf::new(),
                },
            ),
        ];
        for (vendor, route) in routes {
            let outcome = model_delivery_outcome(vendor, false, Some(&route), "new", None, |_| {
                panic!("unexpected dispatch")
            });
            assert_eq!(outcome, ("deferred", "override-only", false), "{vendor}");
        }
    }

    #[test]
    fn model_delivery_reports_busy_occupied_and_failure() {
        let route = fl_wire::identity::VendorRoute::Claude {
            pid: 0,
            session_id: "test".into(),
            socket_path: std::path::PathBuf::new(),
            key_path: None,
        };
        let busy = model_delivery_outcome("claude", true, Some(&route), "new", None, |_| {
            panic!("busy dispatched")
        });
        assert_eq!(busy.0, "held");
        let failed = model_delivery_outcome("claude", false, Some(&route), "new", None, |_| {
            Err("delivery failed".into())
        });
        assert_eq!(failed.0, "failed");
        let occupied = model_delivery_outcome("claude", false, Some(&route), "new", None, |_| {
            Err("composer_occupied_by_non_wire_input: holding delivery without sending keys".into())
        });
        assert_eq!(occupied.0, "held");
        let mut commands = Vec::new();
        let applied = model_delivery_outcome(
            "claude",
            false,
            Some(&route),
            "opus[1m]",
            Some("high"),
            |command| {
                commands.push(command.to_string());
                Ok(())
            },
        );
        assert_eq!(applied, ("applied", "terminal-paste", true));
        assert_eq!(commands, ["/model opus[1m]", "/effort high"]);
        for error in [
            "delivery failed",
            "composer_occupied_by_non_wire_input: without sending keys",
        ] {
            let mut calls = 0;
            let partial =
                model_delivery_outcome("claude", false, Some(&route), "new", Some("high"), |_| {
                    calls += 1;
                    if calls == 1 {
                        Ok(())
                    } else {
                        Err(error.into())
                    }
                });
            assert!(partial.2, "model was delivered before effort failed");
            assert_eq!(
                partial.0,
                if error.starts_with("composer") {
                    "held"
                } else {
                    "failed"
                }
            );
        }
    }
}

fn handle_post_session_model(
    state: &HubState,
    authority: &HubAuthority,
    session_id: &str,
    req: &HttpRequest,
) -> HttpResponse {
    handle_post_session_model_with(
        state,
        authority,
        session_id,
        req,
        lifecycle::set_hosted_session_model,
        fl_wire::dispatcher::deliver_to_live_claude_pane,
    )
}

pub(crate) fn handle_post_session_model_with(
    state: &HubState,
    authority: &HubAuthority,
    session_id: &str,
    req: &HttpRequest,
    save: impl FnOnce(
        &AnyStore,
        &[&str],
        &str,
        Option<&str>,
        &str,
    ) -> Result<Option<lifecycle::HostedSessionRecord>, lifecycle::LifecycleError>,
    mut deliver: impl FnMut(&fl_wire::identity::VendorRoute, &str) -> Result<(), String>,
) -> HttpResponse {
    if !authority.is_owner() {
        return HttpResponse::json(
            403,
            json!({ "error": "only Owner authority may change a session's model" }),
        );
    }
    let body = match json_object_body(req) {
        Ok(body) => body,
        Err(resp) => return resp,
    };
    let model_raw = match json_string(&body, "model") {
        Ok(model) => model,
        Err(e) => return HttpResponse::json(400, json!({ "error": e })),
    };
    let model = match session_actions::validate_model(&model_raw) {
        Ok(model) => model,
        Err(e) => return HttpResponse::json(400, json!({ "error": e })),
    };
    // `low`, `medium` and `high` pass here; another plain token waits for the vendor (see
    // [`crate::effort_check`]); anything else is the 400 from before.
    let thinking_level = match body.get("thinking_level") {
        None | Some(Value::Null) => None,
        Some(Value::String(raw)) => match crate::effort_check::normalize_live_effort(raw) {
            Ok(level) => Some(level),
            Err(e) => return HttpResponse::json(400, json!({ "error": e })),
        },
        Some(_) => {
            return HttpResponse::json(
                400,
                json!({ "error": "`thinking_level` must be a string" }),
            );
        }
    };

    // An effort beyond `low`, `medium` and `high` is checked once the vendor is known. A
    // request that fails before then answers as before: that effort was a 400 first.
    let effort_refused_before_vendor = || {
        thinking_level
            .as_deref()
            .filter(|level| !crate::effort_check::is_fixed_effort(level))
            .map(|_| {
                HttpResponse::json(
                    400,
                    json!({ "error": crate::effort_check::fixed_refusal() }),
                )
            })
    };

    let snap = load_discovery_snapshot(state);
    // Only `id`, `persona` and `adapter` are read, so skip model discovery.
    let sessions = lookup_sessions(&snap, state.route_files());
    let trimmed = session_id.trim();
    let matched = sessions
        .iter()
        .find(|s| s.id == trimmed || s.persona.as_deref() == Some(trimmed));
    let (canonical_id, persona) = match matched {
        Some(s) => (s.id.clone(), s.persona.clone()),
        None => (trimmed.to_string(), Some(trimmed.to_ascii_lowercase())),
    };
    let route = vendor_route_for_session(state, persona.as_deref(), &canonical_id).ok();
    // Do not turn a store error into a recordless success: persistence must precede all effects.
    let store = match open_store_response(state) {
        Ok(store) => store,
        Err(()) => return effort_refused_before_vendor().unwrap_or_else(store_open_failure),
    };
    // When the live route supplies a vendor, never fall back to an unqualified persona:
    // that could select another vendor's record and persist an incompatible model.
    let route_vendor_hint = route
        .as_ref()
        .map(|route| match route {
            fl_wire::identity::VendorRoute::HostCli { vendor, .. } => vendor.as_str(),
            _ => route_vendor(route),
        })
        .or_else(|| matched.map(|session| session.adapter.as_str()));
    let qualified_key = route_vendor_hint.and_then(|vendor| {
        persona
            .as_ref()
            .map(|name| format!("{}:{}", vendor, name.to_ascii_lowercase()))
    });
    let keys = if let Some(ref qualified) = qualified_key {
        vec![qualified.as_str()]
    } else {
        vec![trimmed, canonical_id.as_str()]
    };
    let hosted = match lifecycle::find_hosted_session(&*store, &keys) {
        Ok(hosted) => hosted,
        Err(err) => {
            if let Some(refused) = effort_refused_before_vendor() {
                return refused;
            }
            return HttpResponse::json(
                500,
                json!({"error": format!("failed to find hosted session: {err}")}),
            );
        }
    };
    // A native session id without a discoverable persona must also never claim a record
    // belonging to a different adapter.
    let hosted = hosted.filter(|record| {
        route_vendor_hint.is_none_or(|vendor| record.vendor.eq_ignore_ascii_case(vendor))
    });
    if matched.is_none() && route.is_none() && hosted.is_none() {
        if let Some(refused) = effort_refused_before_vendor() {
            return refused;
        }
        return HttpResponse::json(
            404,
            json!({ "error": format!("unknown session `{trimmed}`") }),
        );
    }
    let vendor = match (&route, matched, &hosted) {
        (Some(fl_wire::identity::VendorRoute::HostCli { vendor, .. }), _, _) => vendor.clone(),
        (Some(route), _, _) => route_vendor(route).to_string(),
        (None, Some(s), _) => s.adapter.clone(),
        (None, None, Some(record)) => record.vendor.clone(),
        (None, None, None) => "unknown".to_string(),
    };
    // Beyond `low`, `medium` and `high`: the vendor's catalog must list the effort for the
    // model and its CLI adapter must accept it (see [`crate::effort_check`]). Reads the cache or
    // the built-in catalog only; never waits for a catalog adapter call. Checked before anything
    // is saved or sent.
    if let Some(level) = thinking_level.as_deref()
        && let Err(e) =
            crate::effort_check::check_live_effort(&state.vendor_catalogs, &vendor, &model, level)
    {
        return HttpResponse::json(400, json!({ "error": e }));
    }

    if vendor == "antigravity" && thinking_level.is_none() {
        let normalized_model = model.trim().to_ascii_lowercase();
        let has_effort_suffix =
            fl_wire::vendor_adapter::split_agy_thinking_suffix(&normalized_model)
                .1
                .is_some();
        let has_fixed_effort = lifecycle::agy_cli_model_id(&model, Some("low"))
            == lifecycle::agy_cli_model_id(&model, Some("high"));
        if !has_effort_suffix && !has_fixed_effort {
            return HttpResponse::json(
                400,
                json!({ "error": "choose a thinking level for this Antigravity model" }),
            );
        }
    }

    // Persist first, including the persona in the lookup for discovery UUIDs.
    let cli_model = (vendor == "antigravity")
        .then(|| lifecycle::agy_cli_model_id(&model, thinking_level.as_deref()));
    let persisted_record = if hosted.is_some() {
        match save(
            &store,
            &keys,
            cli_model.as_deref().unwrap_or(&model),
            thinking_level.as_deref(),
            authority.actor_name(),
        ) {
            Ok(Some(record)) => Some(record),
            Ok(None) => {
                return HttpResponse::json(
                    500,
                    json!({"error":"hosted session disappeared before saving model"}),
                );
            }
            Err(err) => {
                return HttpResponse::json(
                    500,
                    json!({"error":format!("failed to save hosted model: {err}")}),
                );
            }
        }
    } else {
        None
    };
    drop(store);
    let override_key = match matched {
        Some(s) => s.id.clone(),
        None => hosted
            .as_ref()
            .map(|record| record.persona.as_str())
            .or(persona.as_deref())
            .unwrap_or(&canonical_id)
            .to_ascii_lowercase(),
    };
    let busy = matches!(route, Some(fl_wire::identity::VendorRoute::Claude { .. }))
        && state.is_session_busy_released_for_adapter(&canonical_id, Some(claude_route::VENDOR_ID));
    let (live_status, mechanism, model_applied) = model_delivery_outcome(
        &vendor,
        busy,
        route.as_ref(),
        &model,
        thinking_level.as_deref(),
        |command| deliver(route.as_ref().expect("Claude route"), command),
    );
    let method = if live_status == "applied" {
        "terminal-paste"
    } else {
        METHOD_OVERRIDE_ONLY
    };
    let persisted = persisted_record.is_some();
    // A recordless choice exists only if the model command actually reached the CLI.
    // A failed effort command must not be shown as an applied effort.
    if persisted || model_applied {
        let override_effort = if persisted || live_status == "applied" {
            thinking_level.clone()
        } else {
            None
        };
        state.set_session_model_override(
            &override_key,
            ModelOverride::new(model.clone(), override_effort),
        );
    }
    // These launch adapters pass both the stored model and effort on restart.
    let restart_applies = persisted_record
        .as_ref()
        .is_some_and(lifecycle::is_live_hosted)
        && matches!(vendor.as_str(), "codex" | "claude");
    let mut data = json!({
        "ok": true,
        "session_id": canonical_id,
        "vendor": vendor,
        "model": model,
        "thinking_level": thinking_level,
        "switched": live_status == "applied",
        "method": method,
        "persisted": persisted,
        "record_id": persisted_record.as_ref().map(|record| &record.session_id),
        "restart_applies": restart_applies,
        "live": { "status": live_status, "mechanism": mechanism, "queued": false, "model_applied": model_applied },
    });
    if let Some(cli_model) = cli_model {
        data["cli_model"] = json!(cli_model);
    }
    if persisted || model_applied {
        state.broadcast("sessions", "session.model_changed", data.clone());
    }
    HttpResponse::json(200, data)
}

/// The 409 text when a window reached neither the record nor the pane: `had_record` tells a
/// session with no record to keep it on from a record whose write did not land.
pub(crate) fn context_window_not_applied(had_record: bool) -> &'static str {
    if had_record {
        "the context window was not applied: writing it to the session's hosted record failed and its Grok pane is not live"
    } else {
        "the context window was not applied: the session has no hosted record to keep it on and its Grok pane is not live"
    }
}

/// `POST /api/v1/sessions/:id/context-window` (Local Record #134): choose a session's context
/// window, `{ "context_window": <positive integer> | null }`. Owner only (403 for a Peer,
/// checked before the body is read). `null` clears the choice.
///
/// A number is checked with [`crate::context_window::validate_context_window`] against the
/// session's vendor and model; only Grok is selectable, and a refusal is a 400 that names the
/// sizes on offer. The model is the session's own live model (read from its Grok session file,
/// ignoring a config default), else the operator's latest choice, else the hosted record's;
/// with none the answer is a 400 "name a model". The value is stored on the session's live
/// hosted record of the same vendor when it has one (a session without one stores nothing and
/// the response says `persisted: false`). A Grok route whose tmux pane is live is also pasted
/// `/context-window <tokens>` (`method: operator-prompt`); a pane that is not live is never
/// reached through a headless `grok -p` (a separate process that is not the running TUI), so the
/// window is only stored. `null` sends nothing, because Grok has no reset. Any other route, or a
/// failed send, reports `method: stored`: the window is saved on the record. Applying a stored
/// window at launch is separate work.
///
/// The response reports what was REQUESTED. The effective window is what the vendor reports
/// (`context_usage` on the session), which can differ if the vendor ignored the command.
fn handle_post_session_context_window(
    state: &HubState,
    authority: &HubAuthority,
    session_id: &str,
    req: &HttpRequest,
) -> HttpResponse {
    if !authority.is_owner() {
        return HttpResponse::json(
            403,
            json!({ "error": "only Owner authority may change a session's context window" }),
        );
    }
    let body = match json_object_body(req) {
        Ok(body) => body,
        Err(resp) => return resp,
    };
    let requested: Option<u64> = match body.get("context_window") {
        Some(Value::Null) => None,
        Some(value) => match value.as_u64().filter(|&n| n > 0) {
            Some(tokens) => Some(tokens),
            None => {
                return HttpResponse::json(
                    400,
                    json!({
                        "error": "`context_window` must be a positive integer number of tokens, or null"
                    }),
                );
            }
        },
        None => {
            return HttpResponse::json(
                400,
                json!({
                    "error": "`context_window` is required: a positive integer number of tokens, or null"
                }),
            );
        }
    };

    let snap = load_discovery_snapshot(state);
    // Only `id`, `persona` and `adapter` are read, so skip model discovery.
    let sessions = lookup_sessions(&snap, state.route_files());
    let trimmed = session_id.trim();
    let matched = sessions
        .iter()
        .find(|s| s.id == trimmed || s.persona.as_deref() == Some(trimmed));
    let (canonical_id, persona) = match matched {
        Some(s) => (s.id.clone(), s.persona.clone()),
        None => (trimmed.to_string(), Some(trimmed.to_ascii_lowercase())),
    };
    let route = vendor_route_for_session(state, persona.as_deref(), &canonical_id).ok();
    let any_record = hosted_record_for(state, &[trimmed, &canonical_id], persona.as_deref());
    if matched.is_none() && route.is_none() && any_record.is_none() {
        return HttpResponse::json(
            404,
            json!({ "error": format!("unknown session `{trimmed}`") }),
        );
    }
    let vendor = match (&route, matched, &any_record) {
        (Some(route), _, _) => route_vendor(route).to_string(),
        (None, Some(s), _) => s.adapter.clone(),
        (None, None, Some(record)) => record.vendor.clone(),
        (None, None, None) => "unknown".to_string(),
    };
    // Only a live record of the session's own vendor takes (or informs) a window: a persona can
    // hold records of other vendors, and a decommissioned record is history.
    let hosted = any_record.filter(|record| {
        record.vendor == vendor && record.status != lifecycle::STATUS_DECOMMISSIONED
    });

    if let Some(tokens) = requested {
        // The model whose sizes decide, most trustworthy first: what the session itself reports
        // (Grok only, the only vendor whose sizes are checked; a config default does not count),
        // the operator's latest choice, then the hosted record's. The override and the record can
        // be older than an in-CLI `/model`, so they only fill in when the session reports none.
        let override_key = match matched {
            Some(s) => s.id.clone(),
            None => persona.clone().unwrap_or_else(|| canonical_id.clone()),
        };
        let live_model = (vendor == "grok")
            .then(|| {
                crate::discovery::grok_live_model(
                    matched.and_then(|s| s.transcript_path.as_deref()),
                    state.config.home_override.as_deref(),
                )
            })
            .flatten();
        let model = live_model
            .or_else(|| state.session_model_override(&override_key).map(|o| o.model))
            .or_else(|| hosted.as_ref().and_then(|r| r.model.clone()));
        if let Err(why) = crate::context_window::validate_context_window(
            &vendor,
            model.as_deref(),
            tokens,
            state.config.home_override.as_deref(),
        ) {
            return HttpResponse::json(400, json!({ "error": why }));
        }
    }

    let mut persisted = false;
    if let Some(record) = &hosted {
        match open_store_response(state) {
            Ok(store) => {
                // Best effort, like the model: a failed write reports `persisted: false`. The
                // record found above is written by its own id, so a request that named the
                // session by its vendor id (not its persona) still reaches it.
                persisted = matches!(
                    lifecycle::set_hosted_session_context_window(
                        &*store,
                        &[record.session_id.as_str()],
                        requested,
                        authority.actor_name(),
                    ),
                    Ok(Some(_))
                );
            }
            Err(()) => return store_open_failure(),
        }
    }

    // Only a live pane takes the command: the dispatcher's own Grok path would fall back to a
    // headless `grok -p` for a dead pane, which is not the running TUI.
    let live = match (&route, requested) {
        (Some(route @ fl_wire::identity::VendorRoute::Grok { .. }), Some(tokens)) => {
            deliver_to_live_grok_pane(route, &session_actions::context_window_command(tokens))
                .is_ok()
        }
        _ => false,
    };
    let method = if live {
        METHOD_OPERATOR_PROMPT
    } else {
        METHOD_STORED
    };
    if requested.is_some() && !live && !persisted {
        return HttpResponse::json(
            409,
            json!({ "error": context_window_not_applied(hosted.is_some()) }),
        );
    }

    let data = json!({
        "ok": true,
        "session_id": canonical_id,
        "vendor": vendor,
        "context_window": requested,
        "persisted": persisted,
        "method": method,
    });
    state.broadcast("sessions", "session.context_window_changed", data.clone());
    HttpResponse::json(200, data)
}

#[cfg(test)]
thread_local! {
    static AFTER_BULK_COMPACT_SELECTION: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
        std::cell::RefCell::new(None);
}

#[cfg(test)]
pub(crate) fn after_next_bulk_compact_selection(f: impl FnOnce() + 'static) {
    AFTER_BULK_COMPACT_SELECTION.with_borrow_mut(|hook| *hook = Some(Box::new(f)));
}

/// `POST /api/v1/sessions/bulk-action` (Record 44): run `compact`, `clear` or `reforge` on
/// sessions with saved routes (Clear/Reforge), or discovered live routes (Compact). Owner only. One failure never stops the
/// batch; each session reports its own result.
fn handle_post_session_bulk_action(
    state: &HubState,
    authority: &HubAuthority,
    req: &HttpRequest,
) -> HttpResponse {
    if !authority.is_owner() {
        return HttpResponse::json(
            403,
            json!({ "error": "only Owner authority may run a bulk session action" }),
        );
    }
    let body = match json_object_body(req) {
        Ok(body) => body,
        Err(resp) => return resp,
    };
    let action = match json_string(&body, "action") {
        Ok(action) => action.trim().to_ascii_lowercase(),
        Err(e) => return HttpResponse::json(400, json!({ "error": e })),
    };
    if !matches!(action.as_str(), "compact" | "clear" | "reforge") {
        return HttpResponse::json(
            400,
            json!({ "error": "action must be \"compact\", \"clear\" or \"reforge\"" }),
        );
    }

    let snap = load_discovery_snapshot(state);
    let targets = if action == "compact" {
        crate::discovery::bulk_compact_targets(&snap, state.route_files())
    } else {
        // Clear/Reforge enumerate saved routes only; do not probe unsupported sessions
        // merely to discover that their reset cannot be confirmed.
        crate::discovery::saved_reset_targets(&snap, state.route_files())
            .into_iter()
            .map(|(id, persona, _)| (id, Some(persona), None))
            .collect()
    };
    #[cfg(test)]
    if action == "compact"
        && let Some(hook) = AFTER_BULK_COMPACT_SELECTION.with_borrow_mut(Option::take)
    {
        hook();
    }
    let actor = authority.actor_name();
    let mut results = Vec::with_capacity(targets.len());
    for (id, persona, registration) in &targets {
        let outcome = match action.as_str() {
            "compact" => {
                compact_session(state, actor, id, persona.as_deref(), registration.as_ref())
                    .map_err(|error| (502, json!({ "error": error })))
            }
            mode => reset_session(state, actor, id, id, persona.as_deref(), mode).map(|_| ()),
        };
        results.push(match outcome {
            Ok(()) => json!({ "session_id": id, "ok": true }),
            Err((status, mut error)) => {
                // Compact and legacy reset errors keep their original per-item shape.
                if error["code"] == "reset_unsupported" {
                    error["status"] = json!(status);
                }
                error["session_id"] = json!(id);
                error["ok"] = json!(false);
                error
            }
        });
    }
    let succeeded = results.iter().filter(|r| r["ok"] == true).count();
    let data = json!({
        "action": action,
        "total": results.len(),
        "succeeded": succeeded,
        "results": results,
    });
    state.broadcast("sessions", "session.bulk_action", data.clone());
    HttpResponse::json(200, data)
}

/// Send `/compact` to one selected session.
fn compact_session(
    state: &HubState,
    actor: &str,
    session_id: &str,
    persona: Option<&str>,
    registration: Option<&RouteEntry>,
) -> Result<(), String> {
    if let Some(observed) = registration {
        if observed.route.canonical_vendor() == ANTIGRAVITY_VENDOR {
            return dispatch_bound_antigravity_prompt(
                state, observed, session_id, actor, "/compact",
            )
            .map_err(|error| error.to_string());
        }
        use prompt_delivery::DispatchError;
        // Direct Compact validates the registration and holds its writer guard
        // through workspace admission and the native RPC.
        return prompt_delivery::dispatch(
            state,
            observed,
            &observed.route,
            "/compact",
            OperatorPromptIntent::Ordinary,
        )
        .map(|_| ())
        .map_err(|error| match error {
            DispatchError::Refused(refusal) => refusal.to_string(),
            DispatchError::Delivery(error) | DispatchError::Control(error) => error.to_string(),
        });
    }

    // Bulk selection already saved discovery. Generic fallback must leave the
    // registrations selected for other targets alone.
    crate::lifecycle::dispatch_with_route_scan(
        state.route_files(),
        session_route_query_for_saved_route(state.route_files(), persona, session_id),
        crate::lifecycle::RouteScan::ReadOnly,
        |route| {
            if route.codex_binding().is_some() {
                // A newly discovered Codex route has no registration pinned by bulk selection.
                return Err(PushError::Failed(
                    prompt_delivery::Refusal::Route.to_string(),
                ));
            }
            if route.canonical_vendor() == ANTIGRAVITY_VENDOR {
                return Err(PushError::Failed(
                    antigravity_prompt_target_refused().to_string(),
                ));
            }
            push_operator_prompt_to_route(route, actor, "/compact")
        },
    )
    .ok_or_else(|| {
        if let Some(entry) = persona.and_then(|name| state.route_files().load().get(name).cloned())
        {
            if entry.route.codex_binding().is_some() {
                return prompt_delivery::Refusal::Route.to_string();
            }
            if entry.route.canonical_vendor() == ANTIGRAVITY_VENDOR {
                return antigravity_prompt_target_refused().to_string();
            }
        }
        no_route_error(persona, session_id)
    })?
    .map_err(String::from)?;
    state.mark_session_in_flight_released(session_id);
    Ok(())
}

/// `GET /api/v1/commands` (Record 30): built-in slash commands plus the workspace's skills
/// and workflows. The workspace is the hub's `repo_root`; skills also come from the workspace
/// parent and the user's home (`home_override`, else `HOME`).
fn handle_get_commands(state: &HubState) -> HttpResponse {
    let home = crate::commands::resolve_home(state.config.home_override.as_deref());
    let commands =
        crate::commands::list_commands_with_home(&state.config.repo_root, home.as_deref());
    HttpResponse::json(200, json!({ "commands": commands }))
}

fn lifecycle_error_response(err: &LifecycleError) -> HttpResponse {
    if let LifecycleError::PrerequisiteUnavailable { code, detail } = err {
        return HttpResponse::json(
            err.status(),
            json!({ "error": err.to_string(), "code": code, "detail": detail }),
        );
    }
    HttpResponse::json(err.status(), json!({ "error": err.to_string() }))
}

pub(crate) fn lifecycle_env(state: &HubState) -> LifecycleEnv<'_> {
    let mut env = LifecycleEnv::new(state.config.home_override.as_deref());
    env.workspace_root = state.config.repo_root.parent();
    env.hub_route_files = Some(state.route_files());
    env.hydration_start = Some(&state.config.repo_root);
    env.blocker_evidence = Some(&state.hosted_blocker_evidence);
    env.vendor_catalogs = Some(&state.vendor_catalogs);
    env
}

fn caller_of(authority: &HubAuthority) -> lifecycle::Caller {
    if authority.is_owner() {
        lifecycle::Caller::Owner
    } else {
        lifecycle::Caller::Peer
    }
}

fn handle_post_session_spin_up(
    state: &HubState,
    authority: &HubAuthority,
    req: &HttpRequest,
) -> HttpResponse {
    let mut payload: SpinUpRequest = match req.json() {
        Ok(payload) => payload,
        Err(e) => return HttpResponse::json(400, json!({ "error": e })),
    };
    // Choosing a window is an Owner decision, like the hub-wide defaults.
    if payload.context_window.is_some() && !authority.is_owner() {
        return HttpResponse::json(
            403,
            json!({ "error": "only Owner authority may choose a session's context window" }),
        );
    }
    let env = lifecycle_env(state);
    // A permission that widens past what the catalog offers without confirmation is an Owner
    // decision too (#683 review), and so is a plain `posture: bypass` (#684). The check stays
    // here, not in `lifecycle::spin_up`: in-process relaunches (remodel, balance switch,
    // restore, restart) carry the stored record's permission and must not be refused by it.
    if !authority.is_owner()
        && let Some(what) = payload.permission_only_the_owner_may_choose(&env)
    {
        return HttpResponse::json(
            403,
            json!({ "error": format!("only Owner authority may choose {what}") }),
        );
    }
    if let Err(error) = payload.validate_request() {
        return lifecycle_error_response(&error);
    }
    let persona = payload.persona.clone();
    match lifecycle::with_lifecycle_fence(&env, &persona, "spin-up", |env| {
        let store = state.open_store().map_err(LifecycleError::from)?;
        let caller = caller_of(authority);
        let assignments = lifecycle::protect_hosted_launch(&store)?;
        let scope_root = resolve_workspace_root(&state.config.repo_root);
        let mut env = *env;
        env.spin_up_scope_root = Some(&scope_root);
        if payload.context_window.is_none() {
            payload.context_window = default_context_window_for(state, &payload);
        }
        lifecycle::spin_up_http_fenced(
            store,
            || state.reopen_registry_store(&assignments),
            &env,
            &payload,
            authority.actor_name(),
            caller,
        )
    }) {
        Ok(out) => {
            // A new run has its own model: drop what the operator chose for an earlier one.
            state.clear_session_model_override(&out.session_id);
            state.clear_session_model_override(&out.persona);
            // Show the chosen model and level before the first transcript turn reports them.
            // The override needs a model: a level alone has nothing to overlay.
            if let Some(model) = &out.model {
                for key in [out.persona.to_ascii_lowercase(), out.session_id.clone()] {
                    state.set_session_model_override(
                        &key,
                        session_actions::ModelOverride::new(
                            model.clone(),
                            out.thinking_level.clone(),
                        ),
                    );
                }
            }
            let data = serde_json::to_value(&out).unwrap_or_default();
            state.broadcast("sessions", "session.spun_up", data.clone());
            HttpResponse::json(200, data)
        }
        Err(e) => lifecycle_error_response(&e),
    }
}

/// The hub-wide context window default for the vendor of `req`, when it suits the requested
/// model; `None` when there is no default or it is stale (never an error).
fn default_context_window_for(state: &HubState, req: &SpinUpRequest) -> Option<u64> {
    let home = hub_home_dir(state)?;
    let defaults = settings::load(&home).context_window_defaults;
    let vendor = req.vendor.trim().to_ascii_lowercase();
    let model = req
        .model
        .as_deref()
        .map(str::trim)
        .filter(|m| !m.is_empty());
    crate::context_window::applicable_default(&defaults, &vendor, model, Some(&home))
}

#[cfg(test)]
thread_local! {
    static AFTER_LIFECYCLE_CANDIDATE_READ: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
        std::cell::RefCell::new(None);
    static BEFORE_LIFECYCLE_ARTIFACT_READ: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
        std::cell::RefCell::new(None);
    pub(crate) static BEFORE_REMODEL_STORE_READ: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
        std::cell::RefCell::new(None);
}

// A saved record locates its persona without probing a runtime before ownership. Discovery
// remains necessary only for an unmanaged/native target with no matching hosted record.
fn lifecycle_candidate(
    state: &HubState,
    session_id: &str,
) -> Result<SessionTarget, LifecycleError> {
    let snap = {
        let store = state.try_open_lifecycle_store()?;
        if let Some(record) = lifecycle::find_hosted_session(&*store, &[session_id])? {
            // Capture the stream while the selected record is still under the same guard.
            return SessionTarget::from_hosted(
                &*store,
                session_id,
                record.session_id.clone(),
                record,
            );
        }
        // Unmanaged discovery must reuse this nonblocking read, never reopen through
        // the generic blocking discovery helper after another operation can take the store.
        snapshot_discovery_store(&store)
    };
    #[cfg(test)]
    AFTER_LIFECYCLE_CANDIDATE_READ.with_borrow_mut(|hook| {
        if let Some(f) = hook.take() {
            f();
        }
    });
    let discovered = resolve_session_target_from_snapshot(state, &snap, session_id);
    let store = state.try_open_lifecycle_store()?;
    SessionTarget::resolve(&*store, session_id, Some(discovered))
}

pub(crate) fn owned_lifecycle_target<'a>(
    state: &'a HubState,
    store: HubStoreGuard<'a>,
    assignments: &lifecycle::RegistryAuthorityGuard,
    session_id: &str,
    persona: &str,
) -> Result<(crate::HubStoreGuard<'a>, SessionTarget), LifecycleError> {
    let saved = lifecycle::find_hosted_session(&*store, &[session_id])?;
    let discovered = if let Some(record) = saved {
        (record.session_id, Some(record.persona))
    } else {
        let snap = snapshot_discovery_store(&store);
        drop(store);
        let discovered = resolve_session_target_from_snapshot(state, &snap, session_id);
        let store = state.reopen_registry_store(assignments)?;
        return checked_owned_target(store, session_id, persona, discovered);
    };
    checked_owned_target(store, session_id, persona, discovered)
}

fn checked_owned_target<'a>(
    store: crate::HubStoreGuard<'a>,
    session_id: &str,
    persona: &str,
    discovered: (String, Option<String>),
) -> Result<(crate::HubStoreGuard<'a>, SessionTarget), LifecycleError> {
    let target = SessionTarget::resolve(&*store, session_id, Some(discovered))?;
    if !target.persona.eq_ignore_ascii_case(persona) {
        return Err(LifecycleError::Conflict(
            "lifecycle target changed during selection".into(),
        ));
    }
    Ok((store, target))
}

fn note_handshake_queue_refusal(data: &mut Value, session_id: &str) {
    operator_prompt_log(session_id, "refused", "handshake_queue_limit");
    const ERROR: &str = "The session is marked as decommissioning, but the handshake could not be queued. The queue is full or the prompt exceeds its size limit.";
    data["handshake_queue_error"] = json!(ERROR);
    data["error"] = json!(ERROR);
}

/// `POST /api/v1/sessions/:id/decommission` (`prepare` or `teardown`, see
/// [`lifecycle::prepare_decommission`] and [`lifecycle::teardown_session`]). Owner only: 403 for
/// a Peer, checked before the body is read and before any discovery, store access or side effect.
fn handle_post_session_decommission(
    state: &HubState,
    authority: &HubAuthority,
    session_id: &str,
    req: &HttpRequest,
) -> HttpResponse {
    #[derive(Deserialize)]
    struct DecommissionPayload {
        #[serde(default)]
        mode: String,
    }

    if !authority.is_owner() {
        return HttpResponse::json(
            403,
            json!({ "error": "only Owner authority may decommission a session" }),
        );
    }
    let payload: DecommissionPayload = match req.json() {
        Ok(payload) => payload,
        Err(e) => return HttpResponse::json(400, json!({ "error": e })),
    };
    let mode = match DecommissionMode::parse(&payload.mode) {
        Ok(mode) => mode,
        Err(e) => return lifecycle_error_response(&e),
    };

    let target = match lifecycle_candidate(state, session_id) {
        Ok(target) => target,
        Err(e) => return lifecycle_error_response(&e),
    };
    let persona = target.persona.clone();
    let selected = target;
    let by = authority.actor_name();
    let env = lifecycle_env(state);
    match lifecycle::with_lifecycle_fence(&env, &persona, "decommission", |env| {
        #[cfg(test)]
        BEFORE_LIFECYCLE_ARTIFACT_READ.with_borrow_mut(|hook| {
            if let Some(f) = hook.take() {
                f();
            }
        });
        let store = state.open_store().map_err(LifecycleError::from)?;
        let caller = caller_of(authority);
        let assignments = lifecycle::protect_hosted_launch(&store)?;
        let (store, target) =
            owned_lifecycle_target(state, store, &assignments, session_id, &persona)?;
        let discovered_id = target.discovered_id.clone();
        let (store, target, artifact_candidates) = if mode == DecommissionMode::Teardown {
            let snap = snapshot_discovery_store(&store);
            drop(store);
            let artifacts = discover_session_artifact_candidates_from_snapshot(
                state,
                &snap,
                session_id,
                &discovered_id,
            );
            let store = state.reopen_registry_store(&assignments)?;
            let (store, target) =
                owned_lifecycle_target(state, store, &assignments, session_id, &persona)?;
            if target.discovered_id != discovered_id {
                return Err(LifecycleError::Conflict(
                    "lifecycle discovery changed during selection".into(),
                ));
            }
            (store, target, artifacts)
        } else {
            (store, target, Vec::new())
        };
        let target = lifecycle::reload_lifecycle_target_policy(
            &*store,
            &target,
            mode == DecommissionMode::Teardown,
        )?;
        if mode == DecommissionMode::Teardown
            && env.spawn_runtime
            && env.runtime.separate_vendor_units()
        {
            lifecycle::ensure_teardown_selection(&*store, &selected, &target)?;
        }
        Ok((|| {
            let result = match mode {
                DecommissionMode::Prepare => {
                    lifecycle::prepare_decommission(&*store, env, &target, by, caller)
                }
                DecommissionMode::Teardown => {
                    let watermark = state.queued_prompt_admission_watermark();
                    lifecycle::teardown_session_with_queue_cleanup(
                        &*store,
                        env,
                        &target,
                        by,
                        caller,
                        |cleanup| match cleanup {
                            lifecycle::TeardownQueueCleanup::Started {
                                vendor: "claude",
                                persona,
                            } => {
                                state.invalidate_restarted_claude_prompts(persona, watermark);
                            }
                            lifecycle::TeardownQueueCleanup::Started { .. } => {}
                            lifecycle::TeardownQueueCleanup::Key(key) => {
                                state.clear_session_prompt_queue(key);
                                state.clear_session_model_override(key);
                            }
                        },
                    )
                }
            };
            let out = match result {
                Ok(out) => out,
                Err(e) => return lifecycle_error_response(&e),
            };
            // Discovery captured the candidates before cleanup. Publish copies only
            // after teardown has verified and released the selected launch.
            if mode == DecommissionMode::Teardown {
                archive_session_artifacts(state, &target, &discovered_id, artifact_candidates);
            }
            let mut data = serde_json::to_value(&out).unwrap_or_default();
            if let (DecommissionMode::Prepare, false, Some(prompt)) =
                (mode, out.handshake_dispatched, out.prompt.as_ref())
            {
                // No live route took the handshake: leave it on the session queue for the next idle turn.
                if let Some((_, queue)) = state.try_enqueue_session_prompt(
                    &target.session_id,
                    Some(target.persona.clone()),
                    prompt.clone(),
                    prompt.clone(),
                    by.to_string(),
                    Vec::new(),
                ) {
                    state.broadcast(
                        "session",
                        "queue_updated",
                        json!({
                            "session_id": target.session_id, "persona": target.persona,
                            "is_busy": true, "queue": queue,
                        }),
                    );
                } else {
                    note_handshake_queue_refusal(&mut data, &target.session_id);
                }
            }
            state.broadcast("sessions", "session.decommission", data.clone());
            HttpResponse::json(
                if data["handshake_queue_error"].is_string() {
                    409
                } else {
                    200
                },
                data,
            )
        })())
    }) {
        Ok(response) => response,
        Err(e) => lifecycle_error_response(&e),
    }
}

/// `POST /api/v1/sessions/:id/remodel` (Local Record 59): move a session to another vendor,
/// keeping its persona, project, role and worktree (see [`lifecycle::remodel_session`]).
/// `prepare` asks the session to hand off (queued when no live route takes it); `execute`
/// replaces it. The initial store guard is released before acquiring the process-shared
/// persona fence, then reopened. That fence remains held through rollback, queue, override
/// and broadcast writes.
///
/// A failed `execute` answers 502 and broadcasts `session.remodel_failed` with its outcome
/// (`restored` or `down`). When the old session was restored, the operator's model override
/// (and thinking level) the teardown cleared is put back as it was (see [`run_remodel`]).
///
/// Owner only: 403 for a Peer, checked before the body is read and before any discovery, store
/// access or side effect.
fn handle_post_session_remodel(
    state: &HubState,
    authority: &HubAuthority,
    session_id: &str,
    req: &HttpRequest,
) -> HttpResponse {
    handle_post_session_remodel_with_env(state, authority, session_id, req, &lifecycle_env(state))
}

pub(crate) fn handle_post_session_remodel_with_env(
    state: &HubState,
    authority: &HubAuthority,
    session_id: &str,
    req: &HttpRequest,
    env: &LifecycleEnv<'_>,
) -> HttpResponse {
    if !authority.is_owner() {
        return HttpResponse::json(
            403,
            json!({ "error": "only Owner authority may remodel a session" }),
        );
    }
    let payload: RemodelRequest = match req.json() {
        Ok(payload) => payload,
        Err(e) => return HttpResponse::json(400, json!({ "error": e })),
    };
    let target = match lifecycle_candidate(state, session_id) {
        Ok(target) => target,
        Err(e) => return lifecycle_error_response(&e),
    };
    let by = authority.actor_name();
    let persona = target.persona.clone();
    match lifecycle::with_lifecycle_fence(env, &persona, "remodel", |env| {
        #[cfg(test)]
        BEFORE_REMODEL_STORE_READ.with_borrow_mut(|hook| {
            if let Some(f) = hook.take() {
                f();
            }
        });
        let store = state.open_store().map_err(LifecycleError::from)?;
        let caller = caller_of(authority);
        let assignments = lifecycle::protect_hosted_launch(&store)?;
        let (store, target) =
            owned_lifecycle_target(state, store, &assignments, session_id, &persona)?;
        let mut observations = lifecycle::LaunchAuthObservations::new();
        let (store, target) = if let Some(auth_target) =
            lifecycle::remodel_auth_target(&*store, env, &target, &payload, caller)?
        {
            drop(store);
            let issue = auth_target.probe(env);
            observations.insert(auth_target, issue);
            let store = state.reopen_registry_store(&assignments)?;
            owned_lifecycle_target(state, store, &assignments, session_id, &persona)?
        } else {
            (store, target)
        };
        Ok(
            match run_remodel(
                state,
                &store,
                env,
                &target,
                &payload,
                by,
                caller,
                &observations,
            ) {
                RemodelRun::Done { data, .. } => HttpResponse::json(
                    if data["handshake_queue_error"].is_string() {
                        409
                    } else {
                        200
                    },
                    data,
                ),
                RemodelRun::Failed { data, .. } => HttpResponse::json(502, data),
                RemodelRun::Refused(e) => lifecycle_error_response(&e),
            },
        )
    }) {
        Ok(response) => response,
        Err(e) => lifecycle_error_response(&e),
    }
}

/// How [`run_remodel`] ended.
pub(crate) enum RemodelRun {
    /// The remodel ran; `data` is its response, broadcast as `session.remodeled`.
    Done {
        out: Box<lifecycle::RemodelResponse>,
        data: Value,
    },
    /// It failed after touching the session (502); `data` was broadcast as
    /// `session.remodel_failed`. `restored_session_id` is `None` when the persona is down.
    Failed {
        data: Value,
        message: String,
        restored_session_id: Option<String>,
    },
    /// Refused before touching anything.
    Refused(LifecycleError),
}

/// Run one remodel of `target` with every hub-side effect the remodel endpoint has: the
/// teardown's queue and model-override clearing (and putting the overrides back when a failed
/// remodel restored the old session), the route-scan drop, the new model override, the
/// handshake queueing for `prepare`, and the `session.remodeled` / `session.remodel_failed`
/// broadcast. The caller acquires the persona fence before reopening `store` and passes
/// its borrowed proof in `env`; both remain held until this returns.
#[allow(clippy::too_many_arguments)]
pub(crate) fn run_remodel(
    state: &HubState,
    store: &AnyStore,
    env: &LifecycleEnv<'_>,
    target: &SessionTarget,
    payload: &RemodelRequest,
    by: &str,
    caller: lifecycle::Caller,
    observations: &lifecycle::LaunchAuthObservations,
) -> RemodelRun {
    // The overrides the teardown clears, as they were, so a restore can put them back.
    let mut cleared_overrides: Vec<(String, ModelOverride)> = Vec::new();
    let queue_watermark = state.queued_prompt_admission_watermark();
    let result = lifecycle::remodel_session_with_auth(
        store,
        env,
        target,
        payload,
        by,
        caller,
        observations,
        |cleanup| match cleanup {
            lifecycle::TeardownQueueCleanup::Started { vendor, persona } => {
                if vendor == "claude" {
                    state.invalidate_restarted_claude_prompts(persona, queue_watermark);
                }
            }
            lifecycle::TeardownQueueCleanup::Key(key) => {
                for k in [key.to_string(), key.to_ascii_lowercase()] {
                    if let Some(o) = state.session_model_override(&k)
                        && !cleared_overrides.iter().any(|(seen, _)| *seen == k)
                    {
                        cleared_overrides.push((k, o));
                    }
                }
                state.clear_legacy_session_prompt_queue(key);
                state.clear_session_model_override(key);
            }
        },
    );
    // Teardown and spin-up dropped the route scan; the store snapshot is dropped for every
    // write request. Drop the scan here too, so a failed remodel's restore shows at once.
    crate::discovery::invalidate_route_discovery_cache();
    let out = match result {
        Ok(out) => out,
        Err(LifecycleError::Partial {
            message,
            restored_session_id,
        }) => {
            if restored_session_id.is_some() {
                for (key, o) in cleared_overrides {
                    state.set_session_model_override(&key, o);
                }
            }
            let data = json!({
                "session_id": target.session_id,
                "persona": target.persona,
                "vendor": payload.vendor.trim().to_ascii_lowercase(),
                "outcome": if restored_session_id.is_some() { "restored" } else { "down" },
                "restored_session_id": restored_session_id,
                "error": message,
            });
            state.broadcast("sessions", "session.remodel_failed", data.clone());
            return RemodelRun::Failed {
                data,
                message,
                restored_session_id,
            };
        }
        Err(e) => return RemodelRun::Refused(e),
    };
    let mut data = serde_json::to_value(&out).unwrap_or_default();
    match out.mode {
        RemodelMode::Prepare => {
            if let (false, Some(prompt)) = (out.handshake_dispatched, out.prompt.as_ref()) {
                // No live route took the handshake: leave it on the queue for the next idle turn.
                if let Some((_, queue)) = state.try_enqueue_session_prompt(
                    &out.session_id,
                    Some(out.persona.clone()),
                    prompt.clone(),
                    prompt.clone(),
                    by.to_string(),
                    Vec::new(),
                ) {
                    state.broadcast(
                        "session",
                        "queue_updated",
                        json!({
                            "session_id": out.session_id, "persona": out.persona,
                            "is_busy": true, "queue": queue,
                        }),
                    );
                } else {
                    note_handshake_queue_refusal(&mut data, &out.session_id);
                }
            }
        }
        RemodelMode::Execute => {
            // Nothing queued for, or chosen for, the old run applies to the new one: the old
            // vendor's model override must never mask the new vendor's model.
            for key in [&out.previous_session_id, &out.session_id, &out.persona] {
                state.clear_legacy_session_prompt_queue(key);
                state.clear_session_model_override(key);
            }
            if let Some(model) = &out.model {
                // Keyed by the persona (and the hosted id): discovery does not know the new
                // vendor session's id yet, and `apply_model_overrides` matches the persona.
                for key in [out.persona.to_ascii_lowercase(), out.session_id.clone()] {
                    state.set_session_model_override(
                        &key,
                        ModelOverride::new(model.clone(), out.thinking_level.clone()),
                    );
                }
            }
        }
    }
    state.broadcast("sessions", "session.remodeled", data.clone());
    RemodelRun::Done {
        out: Box::new(out),
        data,
    }
}

fn handle_get_hosted_sessions(state: &HubState, authority: &HubAuthority) -> HttpResponse {
    #[derive(Serialize)]
    struct HostedSessionView {
        #[serde(flatten)]
        record: lifecycle::HostedSessionRecord,
        #[serde(skip_serializing_if = "Option::is_none")]
        recovery_attention: Option<lifecycle::HostedRecoveryAttention>,
        #[serde(skip_serializing_if = "Option::is_none")]
        vendor_versions: Option<lifecycle::HostedVendorVersions>,
    }

    let Ok(store) = open_store_response(state) else {
        return store_open_failure();
    };
    let sessions = match lifecycle::list_hosted_sessions(&*store) {
        Ok(sessions) => sessions,
        Err(e) => return lifecycle_error_response(&e),
    };
    let owner = authority.is_owner();
    let sessions: Vec<_> = sessions
        .into_iter()
        .map(|record| {
            let recovery_attention = if owner
                && record.hosted
                && !matches!(
                    record.status.as_str(),
                    lifecycle::STATUS_DECOMMISSIONING | lifecycle::STATUS_DECOMMISSIONED
                ) {
                lifecycle::load_hosted_respawn_state(&*store, &record.session_id)
                    .ok()
                    .and_then(|state| state.recovery_attention)
            } else {
                None
            };
            let vendor_versions =
                lifecycle::launch_versions::hosted_vendor_versions_for_record(&*store, &record);
            HostedSessionView {
                record,
                recovery_attention,
                vendor_versions,
            }
        })
        .collect();
    HttpResponse::json(200, json!({ "sessions": sessions }))
}

fn handle_get_hosted_recovery_evidence(
    state: &HubState,
    authority: &HubAuthority,
    id: &str,
) -> HttpResponse {
    if !authority.is_owner() {
        return HttpResponse::json(
            403,
            json!({ "error": "only Owner authority may read hosted recovery evidence" }),
        );
    }
    let Ok(store) = open_store_response(state) else {
        return store_open_failure();
    };
    let evidence = match lifecycle::hosted_recovery_evidence(&*store, id) {
        Ok(evidence) => evidence,
        Err(err) => return lifecycle_error_response(&err),
    };
    let evidence = evidence.map(|exit| {
        json!({
            "exit_code": exit.exit.code,
            "signal": exit.exit.signal,
            "started_at_ms": exit.started_at_ms,
            "captured_at_ms": exit.captured_at_ms,
            "terminal_tail": exit.terminal_tail,
        })
    });
    HttpResponse::json(200, json!({ "session_id": id, "evidence": evidence }))
}

fn handle_post_hosted_session_restart(
    state: &HubState,
    authority: &HubAuthority,
    id: &str,
) -> HttpResponse {
    if !authority.is_owner() {
        return HttpResponse::json(
            403,
            json!({ "error": "only Owner authority may restart a hosted session" }),
        );
    }
    let selected = (|| {
        let store = state.try_open_lifecycle_store()?;
        lifecycle::find_hosted_session(&*store, &[id])?
            .ok_or_else(|| LifecycleError::NotFound(format!("no hosted session `{id}`")))
    })();
    let selected = match selected {
        Ok(record) => record,
        Err(e) => return lifecycle_error_response(&e),
    };
    let env = lifecycle_env(state);
    let result = lifecycle::with_lifecycle_fence(&env, &selected.persona, "restart", |env| {
        let store = state.open_store().map_err(LifecycleError::from)?;
        let assignments = lifecycle::protect_hosted_launch(&store)?;
        let current = lifecycle::find_hosted_session(&*store, &[id])?
            .ok_or_else(|| LifecycleError::NotFound(format!("no hosted session `{id}`")))?;
        if current.session_id != selected.session_id
            || !current.persona.eq_ignore_ascii_case(&selected.persona)
        {
            return Err(LifecycleError::Conflict(
                "restart target changed during selection".into(),
            ));
        }
        let queue_watermark =
            (current.vendor == "claude").then(|| state.queued_prompt_admission_watermark());
        let out = lifecycle::restart_hosted_session_with_store(
            store,
            || state.reopen_registry_store(&assignments),
            env,
            &current.session_id,
            authority.actor_name(),
        )?;
        if let Some(watermark) = queue_watermark {
            state.invalidate_restarted_claude_prompts(&current.persona, watermark);
        }
        Ok(out)
    });
    match result {
        Ok(out) => {
            let data = serde_json::to_value(&out).unwrap_or_default();
            state.broadcast("sessions", "session.restarted", data.clone());
            HttpResponse::json(200, data)
        }
        Err(e) => lifecycle_error_response(&e),
    }
}

fn build_reforge_prompt(state: &HubState, persona: &str) -> Result<String, LifecycleError> {
    build_reforge_prompt_with_hydrate(state, persona, || {
        reforge_prompt_from_hydrate(state, persona)
    })
}

fn build_reforge_prompt_with_hydrate(
    state: &HubState,
    persona: &str,
    hydrate: impl FnOnce() -> Option<String>,
) -> Result<String, LifecycleError> {
    let snapshot = {
        let store = state
            .open_store()
            .map_err(|e| LifecycleError::Store(e.to_string()))?;
        let authority = read_reforge_authority(&*store, persona)?;
        // Recast, catalog roles, and linked projects can need guidance the helper
        // cannot supply. Keep the helper as the first choice for flat projects.
        authority.and_then(|authority| {
            let ancestors = crate::hydration::ancestor_areas(&*store, &authority.agent.project);
            let linked = ancestors.as_ref().is_ok_and(|areas| !areas.is_empty());
            (authority.current_guidance_required || linked)
                .then(|| snapshot_reforge_prompt(&*store, authority, ancestors))
        })
    };
    if let Some(snapshot) = snapshot
        && let Some(prompt) = contextual_reforge_prompt(state, snapshot, true)
    {
        return Ok(prompt);
    }
    if let Some(prompt) = hydrate()
        && !prompt.trim().is_empty()
    {
        return Ok(prompt);
    }
    let snapshot = {
        let store = state
            .open_store()
            .map_err(|e| LifecycleError::Store(e.to_string()))?;
        // The helper may have changed registration or guidance. Validate authority
        // and capture optional context from this same fresh, locked store view.
        let authority = read_reforge_authority(&*store, persona)?.ok_or_else(|| {
            LifecycleError::NotFound(format!("no agent record for reforge of `{persona}`"))
        })?;
        let ancestors = crate::hydration::ancestor_areas(&*store, &authority.agent.project);
        snapshot_reforge_prompt(&*store, authority, ancestors)
    };
    // Both the external helper and filesystem rendering run outside the store lock.
    Ok(contextual_reforge_prompt(state, snapshot, false).expect("fallback uses local guidance"))
}

struct ReforgeAuthority {
    agent: AgentRecord,
    guidance: lifecycle::RegisteredRoleGuidance,
    current_guidance_required: bool,
}

fn read_reforge_authority<S: fl_core::store::AgentRegistry + fl_core::store::StateStore>(
    store: &S,
    persona: &str,
) -> Result<Option<ReforgeAuthority>, LifecycleError> {
    let mut agents: Vec<AgentRecord> = store
        .list_agents(None, true)?
        .into_iter()
        .filter(|agent| {
            agent.name_key.eq_ignore_ascii_case(persona.trim())
                || agent.display_name.eq_ignore_ascii_case(persona.trim())
        })
        .collect();
    agents.sort_by_key(|agent| agent.status != AgentStatus::Active);
    agents
        .into_iter()
        .next()
        .map(|agent| prepare_reforge_authority(store, agent))
        .transpose()
}

fn prepare_reforge_authority<S: fl_core::store::StateStore>(
    store: &S,
    agent: AgentRecord,
) -> Result<ReforgeAuthority, LifecycleError> {
    let recast_required = lifecycle::recast_guidance_required(store, &agent)?;
    let catalog_custom = match &agent.role {
        AgentRole::Custom(slug) => lifecycle::has_catalog_guidance(store, slug)?,
        _ => false,
    };
    let guidance = lifecycle::prepare_registered_role_guidance(store, &agent.role)?;
    Ok(ReforgeAuthority {
        agent,
        guidance,
        current_guidance_required: recast_required || catalog_custom,
    })
}

struct ReforgePromptSnapshot {
    authority: ReforgeAuthority,
    projects: crate::hydration::ProjectRoots,
    ancestors: crate::hydration::AncestorAreas,
    hosted: Option<lifecycle::HostedSessionRecord>,
    warnings: Vec<String>,
}

#[cfg(test)]
thread_local! {
    static REFORGE_CONTEXT_READ_HOOK: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
        const { std::cell::RefCell::new(None) };
}

fn snapshot_reforge_prompt<S: fl_core::store::StateStore + fl_core::store::Catalog>(
    store: &S,
    authority: ReforgeAuthority,
    ancestors: crate::hydration::AncestorAreas,
) -> ReforgePromptSnapshot {
    let persona = authority.agent.name_key.clone();
    snapshot_reforge_context(store, authority, ancestors, || {
        lifecycle::find_hosted_session(store, &[&persona])
    })
}

fn snapshot_reforge_context<S: fl_core::store::Catalog>(
    store: &S,
    authority: ReforgeAuthority,
    ancestors: crate::hydration::AncestorAreas,
    hosted: impl FnOnce() -> Result<Option<lifecycle::HostedSessionRecord>, LifecycleError>,
) -> ReforgePromptSnapshot {
    #[cfg(test)]
    if let Some(hook) = REFORGE_CONTEXT_READ_HOOK.with_borrow_mut(Option::take) {
        hook();
    }
    let (hosted, warnings) = match hosted() {
        Ok(record) => (record, Vec::new()),
        Err(_) => (
            None,
            vec!["hosted-session context unavailable; continuing with registered guidance".into()],
        ),
    };
    ReforgePromptSnapshot {
        authority,
        projects: crate::hydration::project_roots(store),
        ancestors,
        hosted,
        warnings,
    }
}

fn contextual_reforge_prompt(
    state: &HubState,
    snapshot: ReforgePromptSnapshot,
    only_required: bool,
) -> Option<String> {
    let ReforgePromptSnapshot {
        authority:
            ReforgeAuthority {
                agent,
                guidance,
                current_guidance_required,
            },
        projects,
        ancestors,
        hosted,
        warnings,
    } = snapshot;
    let env = lifecycle_env(state);
    let workspace = env.hydration_workspace();
    let cwd = hosted
        .as_ref()
        .filter(|record| record.hosted)
        .and_then(|record| record.cwd.as_deref())
        .map(Path::new);
    let context = crate::hydration::Context::resolve_with_snapshot(
        projects,
        ancestors,
        env.home_override,
        workspace.as_deref(),
        cwd,
        &agent.project,
    );
    let mut guidance = guidance.render(context, &agent.display_name, &agent.project);
    if only_required && !current_guidance_required && !guidance.has_ancestor_instructions() {
        return None;
    }
    guidance.warnings.extend(warnings);
    let session_id = hosted
        .as_ref()
        .map(|record| record.session_id.as_str())
        .unwrap_or(&agent.name_key);
    crate::hydration::log_warnings(&agent.name_key, session_id, &guidance.warnings);
    Some(guidance.text)
}

pub(crate) fn reforge_role_label(role: &AgentRole) -> String {
    match role {
        AgentRole::Director => "director".to_string(),
        AgentRole::Lead => "lead".to_string(),
        AgentRole::Assistant => "assistant".to_string(),
        AgentRole::LabManager => "lab_manager".to_string(),
        AgentRole::UiDeveloper => "ui-developer".to_string(),
        AgentRole::WebDeveloper => "web-developer".to_string(),
        AgentRole::MobileDeveloper => "mobile-developer".to_string(),
        AgentRole::SystemDeveloper => "system-developer".to_string(),
        AgentRole::DataEngineer => "data-engineer".to_string(),
        AgentRole::Tester => "tester".to_string(),
        AgentRole::Strategist => "strategist".to_string(),
        AgentRole::Journalist => "journalist".to_string(),
        // A custom slug that spells a reserved built-in keeps its `custom:` prefix, so
        // `agent_role_from_label` does not read the label back as the built-in role.
        AgentRole::Custom(slug) => match slug.as_str() {
            "lead" | "assistant" | "lab_manager" | "lab-manager" => format!("custom:{slug}"),
            _ => slug.clone(),
        },
    }
}

/// The FerroState scope token (`project:<slug>`) that names `project`, for the `--scope` flag of
/// `fl state`. The slug comes from [`derive_import_slug`], the same slugger the checkpoint scope
/// uses. A project name that cannot be slugged falls back to `workspace`, which always parses.
pub(crate) fn project_state_scope(project: &str) -> String {
    derive_import_slug(project)
        .map(|slug| format!("project:{slug}"))
        .filter(|token| StateScope::from_wire(token).is_ok())
        .unwrap_or_else(|| "workspace".to_string())
}

#[cfg(test)]
pub(crate) fn canonical_reforge_prompt(name: &str, project: &str, role: &str) -> String {
    crate::hydration::render(
        crate::hydration::Context::default(),
        name,
        project,
        role,
        crate::hydration::RoleGuidance::File,
    )
    .text
}

/// Prompt that tells an agent it is being prepared for decommission and must save and hand off
/// its work. `role` is a [`reforge_role_label`] value; a Lead hands off to `jarvis`.
pub(crate) fn synthesize_decommission_prompt(name: &str, project: &str, role: &str) -> String {
    let name_lower = name.to_ascii_lowercase();
    // The handoff key is the lowercase persona. It relies on the upstream persona validators
    // (`is_valid_persona` / `validate_agent_identity`), which always yield a valid state slug.
    // Known limitation: a persona named `current` or `checkpoint-<x>` would collide with the shared
    // handoff key or the checkpoint entries; those names are not reserved here.
    let scope = project_state_scope(project);
    let recipient = match role {
        "lead" => "`jarvis`".to_string(),
        "lab_manager" => "the owner".to_string(),
        _ => format!(
            "the {project} Lead (`fl agent roster --project {project}` names it; use that lowercase name below)"
        ),
    };
    let to = if role == "lead" { "jarvis" } else { "<lead>" };
    format!(
        "{name}, you are being prepared for decommission. This session will be shut down after you finish; do not start new work. Complete these steps now:\n\
         1. Save unsaved progress, findings and your handoff in FerroState, the primary state source: `fl state handoff set --scope {scope} --key {name_lower} --summary \"<one line, at most 240 characters>\" --by {name_lower}` for the handoff (`--key {name_lower}` keeps it apart from other agents' handoffs in the project; the summary must be ONE line of at most 240 characters; put the detail in repeatable `--shipped`, `--in-flight`, `--blocker`, `--next` flags or in `--notes`), then `fl state checkpoint --scope {scope} --by {name_lower}` for the git checkpoint. `Notes/{project}/STATE.md` is an optional legacy note; update it only if it exists.\n\
         2. Commit and push your work, or clean up your temp worktrees and branches (`git worktree remove`, `git branch -d`). Leave nothing only on this session's disk.\n\
         3. Send your final handoff to {recipient} once:\n\
            ```bash\n\
            fl wire send {to} \"{name} decommission handoff\" \"<what is done, open, and where it lives>\" --from {name_lower}\n\
            ```\n\
         4. Acknowledge the remaining inbox messages:\n\
            ```bash\n\
            AGENT_PERSONA={name_lower} fl wire read --ack\n\
            ```\n\
         \n\
         Reply `decommission-ready` when all four steps are done. Identity summary: `{name}` | Project: `{project}` | Role: `{role}`"
    )
}

fn reforge_prompt_from_hydrate(state: &HubState, persona: &str) -> Option<String> {
    with_hydrate_lock(|| {
        let bin = hydrate_bin(state.config.home_override.as_deref())?;
        let stdout = read_command_stdout(
            &bin,
            &[persona, "--print", "--json"],
            Duration::from_secs(3),
        )?;
        let value = serde_json::from_str::<Value>(stdout.trim()).ok()?;
        let obj = value.as_object()?;
        // Only a case-insensitive display-name or persona key. Any other
        // entry must not replace the canonical template.
        for (key, item) in obj {
            if key.eq_ignore_ascii_case(persona) {
                return item.as_str().map(ToOwned::to_owned);
            }
        }
        None
    })
}

fn hydrate_bin(home_override: Option<&Path>) -> Option<PathBuf> {
    if let Some(raw) = std::env::var_os("FL_HUB_AGENT_HYDRATE_BIN") {
        let path = PathBuf::from(raw);
        if !path.as_os_str().is_empty() {
            return Some(path);
        }
    }
    if home_override.is_some() {
        return None;
    }
    if let Some(path) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path) {
            let candidate = dir.join("agent-hydrate");
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    let home = std::env::var_os("HOME")?;
    let local = PathBuf::from(home)
        .join(".local")
        .join("bin")
        .join("agent-hydrate");
    local.is_file().then_some(local)
}

/// Variables `agent-hydrate` (a `uv run` script) reads beyond the baseline: where `uv` keeps its
/// cache, its interpreters and its project environment. Paths, not secrets.
const HYDRATE_ENV_PASS: [&str; 4] = [
    "UV_CACHE_DIR",
    "UV_PYTHON_INSTALL_DIR",
    "UV_PYTHON",
    "UV_PROJECT_ENVIRONMENT",
];

/// The environment of the hydrate helper: the baseline (`PATH`, `HOME`, `XDG_*`, `AGENT_PERSONA`)
/// and [`HYDRATE_ENV_PASS`], with no vendor credential, no `FL_*` and no GitHub token.
fn hydrate_env() -> Vec<(std::ffi::OsString, std::ffi::OsString)> {
    let pass: Vec<String> = HYDRATE_ENV_PASS.iter().map(|n| n.to_string()).collect();
    fl_exec::child_env::helper_env(&pass, &[])
}

pub(crate) fn read_command_stdout(bin: &Path, args: &[&str], timeout: Duration) -> Option<String> {
    let mut child = Command::new(bin)
        .args(args)
        .env_clear()
        .envs(hydrate_env())
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let mut stdout = child.stdout.take()?;
    let (tx, rx) = std::sync::mpsc::channel();
    let reader = thread::spawn(move || {
        let mut buf = String::new();
        let _ = stdout.read_to_string(&mut buf);
        let _ = tx.send(buf);
    });
    let started = Instant::now();
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if started.elapsed() >= timeout => {
                let _ = child.kill();
                let _ = child.wait();
                drop(reader);
                return None;
            }
            Ok(None) => thread::sleep(Duration::from_millis(20)),
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                drop(reader);
                return None;
            }
        }
    };
    // A descendant can keep stdout open after the child exits. Wait only
    // until the original deadline, then drop the reader. Do not kill the group.
    let remaining = timeout.saturating_sub(started.elapsed());
    let output = match rx.recv_timeout(remaining) {
        Ok(output) => output,
        Err(_) => {
            drop(reader);
            return None;
        }
    };
    reader.join().ok()?;
    status.success().then_some(output)
}

fn handle_post_workflow_step(
    state: &HubState,
    store: &AnyStore,
    authority: &HubAuthority,
    run_id: &WorkflowRunId,
    req: &HttpRequest,
) -> HttpResponse {
    #[derive(Deserialize, Default)]
    struct StepPayload {
        step_id: Option<String>,
        adapter: Option<String>,
        binary: Option<String>,
        #[serde(default)]
        offer_only: bool,
        timeout_secs: Option<u64>,
        by: Option<String>,
    }

    let payload: StepPayload = match req.json() {
        Ok(p) => p,
        Err(e) => return HttpResponse::json(400, json!({ "error": e })),
    };

    let opts = StepExecutionOptions {
        step_id: payload.step_id,
        adapter_override: payload.adapter,
        binary_override: payload.binary,
        env_pass: Vec::new(),
        rate_card: None,
        timeout_secs: payload.timeout_secs.unwrap_or(900),
        budget_usd_micros: 1_000_000,
        offer_only: payload.offer_only,
        owner_login: state.config.owner_login.clone(),
        by: payload
            .by
            .unwrap_or_else(|| authority.actor_name().to_string()),
    };

    match execute_workflow_step(WorkflowEnv::single(store), run_id, &opts) {
        Ok(report) => {
            let data = json!({
                "step_id": report.step_id,
                "action": report.action,
                "run": report.run,
            });
            state.broadcast("workflow", "run_updated", json!({ "run": report.run }));
            HttpResponse::json(200, data)
        }
        Err(e) => {
            let status = if e.is_policy_refusal() { 403 } else { 400 };
            HttpResponse::json(status, json!({ "error": e.to_string() }))
        }
    }
}

fn handle_post_workflow_handoff(
    state: &HubState,
    store: &AnyStore,
    authority: &HubAuthority,
    run_id: &WorkflowRunId,
    req: &HttpRequest,
) -> HttpResponse {
    #[derive(Deserialize)]
    struct HandoffPayload {
        step_id: String,
        #[serde(default)]
        visit_count: Option<u32>,
        summary: String,
        #[serde(default)]
        shipped: Vec<String>,
        #[serde(default)]
        in_flight: Vec<String>,
        #[serde(default)]
        blockers: Vec<String>,
        #[serde(default)]
        next_steps: Vec<String>,
        #[serde(default)]
        notes: Option<String>,
        #[serde(default)]
        by: Option<String>,
    }

    let payload: HandoffPayload = match req.json() {
        Ok(p) => p,
        Err(e) => return HttpResponse::json(400, json!({ "error": e })),
    };

    let visit_count = payload.visit_count.unwrap_or(1).max(1);
    let by = payload
        .by
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| authority.actor_name().to_string());

    let handoff = HandoffEntry {
        summary: payload.summary,
        shipped: payload.shipped,
        in_flight: payload.in_flight,
        blockers: payload.blockers,
        next_steps: payload.next_steps,
        notes: payload.notes,
    };

    match record_step_handoff(
        store,
        run_id,
        &payload.step_id,
        visit_count,
        handoff,
        stamp::now(),
        &by,
    ) {
        Ok(entry) => {
            let data = json!({
                "run_id": run_id,
                "handoff": entry,
            });
            state.broadcast("workflow", "run_updated", data.clone());
            HttpResponse::json(200, data)
        }
        Err(e) => HttpResponse::json(400, json!({ "error": e.to_string() })),
    }
}

fn handle_post_workflow_sign_off(
    state: &HubState,
    store: &AnyStore,
    authority: &HubAuthority,
    run_id: &WorkflowRunId,
    approve: bool,
    req: &HttpRequest,
) -> HttpResponse {
    #[derive(Deserialize, Default)]
    struct SignOffPayload {
        step_id: Option<String>,
        by: Option<String>,
        note: Option<String>,
        reason: Option<String>,
    }

    let payload: SignOffPayload = match req.json() {
        Ok(p) => p,
        Err(e) => return HttpResponse::json(400, json!({ "error": e })),
    };

    let run = match store.get_workflow_run(run_id) {
        Ok(Some(r)) => r,
        Ok(None) => return HttpResponse::json(404, json!({ "error": "workflow run not found" })),
        Err(e) => return HttpResponse::json(500, json!({ "error": e.to_string() })),
    };
    let def = match store.get_workflow_def(&run.workflow_id) {
        Ok(Some(d)) => d,
        Ok(None) => return HttpResponse::json(404, json!({ "error": "workflow def not found" })),
        Err(e) => return HttpResponse::json(500, json!({ "error": e.to_string() })),
    };

    let step_id = match payload.step_id {
        Some(s) if !s.trim().is_empty() => s,
        _ => match run.active_steps.first() {
            Some(s) => s.clone(),
            None => {
                return HttpResponse::json(
                    400,
                    json!({ "error": "workflow run has no active steps" }),
                );
            }
        },
    };

    let Some(step_def) = def.steps.iter().find(|s| s.step_id == step_id) else {
        return HttpResponse::json(400, json!({ "error": format!("unknown step `{step_id}`") }));
    };

    // Enforce two-tier HubAuthority boundary: a Peer token cannot approve/reject an Owner-tier step
    // or impersonate the Owner login (spec §2.2, §3.5).
    if let StepCompletion::HumanSignOff {
        approval_tier: ApprovalTier::Owner,
    } = step_def.completion
        && !authority.is_owner()
    {
        return HttpResponse::json(
            403,
            json!({ "error": "owner authority required for Owner-tier workflow sign-off" }),
        );
    }

    let by = match authority {
        HubAuthority::Owner { login } => payload
            .by
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| login.clone()),
        HubAuthority::Peer { agent } => {
            let candidate = payload
                .by
                .as_deref()
                .or(agent.as_deref())
                .unwrap_or("peer")
                .trim();
            if candidate.eq_ignore_ascii_case("owner")
                || candidate.eq_ignore_ascii_case(&state.config.owner_login)
            {
                return HttpResponse::json(
                    403,
                    json!({ "error": "peer authority cannot sign off as owner" }),
                );
            }
            candidate.to_string()
        }
    };

    // Ensure a backing record exists on the step so `approve_workflow_step` / `reject_workflow_step`
    // works even when a step was transitioned into `NeedsHuman` directly in unit tests.
    if store.get_project(&run.project).ok().flatten().is_none() {
        // If the run's project was created in-memory or without a catalog entry, ensure we still
        // check `authorize_step_sign_off` and advance the workflow run cleanly.
        let step_inst = match run.steps.get(&step_id) {
            Some(s) => s.clone(),
            None => {
                return HttpResponse::json(
                    400,
                    json!({ "error": format!("unknown step `{step_id}`") }),
                );
            }
        };
        let agents = store.list_agents(None, false).unwrap_or_default();
        if let Err(e) = fl_core::workflow::authorize_step_sign_off(
            &def.slug,
            step_def,
            &step_inst,
            &by,
            &agents,
            &state.config.owner_login,
        ) {
            return HttpResponse::json(403, json!({ "error": e.to_string() }));
        }
        let mut updated_run = run;
        if let Some(st) = updated_run.steps.get_mut(&step_id) {
            st.state = fl_core::model::State::NeedsHuman;
            st.attempt_count = st.attempt_count.max(1);
        }
        let outcome = if approve {
            fl_core::workflow::StepOutcome::Pass
        } else {
            fl_core::workflow::StepOutcome::Fail
        };
        if let Err(e) = fl_core::workflow::advance_workflow(
            &def,
            &mut updated_run,
            fl_core::workflow::StepAttemptReport {
                step_id,
                outcome,
                attempt_iri: None,
                tokens_used: 0,
                cost_usd_micros: 0,
                reason: payload.reason.or(payload.note),
            },
            stamp::now(),
        ) {
            return HttpResponse::json(400, json!({ "error": e.to_string() }));
        }
        updated_run.by = by;
        return match store.update_workflow_run(updated_run) {
            Ok(saved) => {
                let data = json!({ "run": saved });
                state.broadcast("workflow", "run_updated", data.clone());
                HttpResponse::json(200, data)
            }
            Err(e) => HttpResponse::json(500, json!({ "error": e.to_string() })),
        };
    }

    let env = WorkflowEnv::single(store);
    let res = if approve {
        approve_workflow_step(
            env,
            run_id,
            &step_id,
            &by,
            payload.note.as_deref(),
            &state.config.owner_login,
        )
    } else {
        let reason = payload
            .reason
            .as_deref()
            .or(payload.note.as_deref())
            .unwrap_or("rejected");
        reject_workflow_step(
            env,
            run_id,
            &step_id,
            &by,
            reason,
            &state.config.owner_login,
        )
    };

    match res {
        Ok(updated) => {
            let data = json!({ "run": updated });
            state.broadcast("workflow", "run_updated", data.clone());
            HttpResponse::json(200, data)
        }
        Err(e) => {
            let status = if e.is_policy_refusal() { 403 } else { 400 };
            HttpResponse::json(status, json!({ "error": e.to_string() }))
        }
    }
}

fn handle_post_workflow_abort(
    state: &HubState,
    store: &AnyStore,
    authority: &HubAuthority,
    run_id: &WorkflowRunId,
    req: &HttpRequest,
) -> HttpResponse {
    #[derive(Deserialize, Default)]
    struct AbortPayload {
        by: Option<String>,
    }

    let payload: AbortPayload = req.json().unwrap_or_default();
    let by = payload
        .by
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| authority.actor_name().to_string());

    match abort_workflow_run(store, run_id, stamp::now(), &by) {
        Ok(updated) => {
            let data = json!({ "run": updated });
            state.broadcast("workflow", "run_updated", data.clone());
            HttpResponse::json(200, data)
        }
        Err(e) => HttpResponse::json(400, json!({ "error": e.to_string() })),
    }
}

fn handle_get_gate_secrets(state: &HubState) -> HttpResponse {
    match Vault::open_default(state.config.home_override.as_deref()) {
        Ok(vault) => HttpResponse::json(200, json!({ "secrets": vault.list() })),
        Err(e) => HttpResponse::json(500, json!({ "error": e.to_string() })),
    }
}

fn handle_post_gate_secret(
    state: &HubState,
    authority: &HubAuthority,
    req: &HttpRequest,
) -> HttpResponse {
    if !authority.is_owner() {
        return HttpResponse::json(
            403,
            json!({ "error": "only Owner authority may write secrets to the FerroGate vault" }),
        );
    }

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct SetSecretPayload {
        name: String,
        value: String,
        #[serde(default)]
        description: Option<String>,
        #[serde(default)]
        allowed_hosts: Vec<String>,
        #[serde(default)]
        allowed_methods: Vec<String>,
        #[serde(default)]
        allowed_agents: Vec<String>,
        #[serde(default)]
        allow_private_network: bool,
        #[serde(default)]
        lease_ttl_secs: Option<u64>,
    }

    let payload: SetSecretPayload = match req.json() {
        Ok(p) => p,
        Err(e) => return HttpResponse::json(400, json!({ "error": e })),
    };

    let mut vault = match Vault::open_default(state.config.home_override.as_deref()) {
        Ok(v) => v,
        Err(e) => return HttpResponse::json(500, json!({ "error": e.to_string() })),
    };

    match vault.set(SetSecretArgs {
        name: payload.name,
        value: payload.value,
        description: payload.description,
        allowed_hosts: payload.allowed_hosts,
        allowed_methods: payload.allowed_methods,
        allowed_agents: payload.allowed_agents,
        allow_private_network: payload.allow_private_network,
        lease_ttl_secs: payload.lease_ttl_secs,
        ..Default::default()
    }) {
        Ok(meta) => HttpResponse::json(200, json!({ "secret": meta })),
        Err(e) => HttpResponse::json(400, json!({ "error": e.to_string() })),
    }
}

fn handle_delete_gate_secret(
    state: &HubState,
    authority: &HubAuthority,
    secret_name: &str,
) -> HttpResponse {
    if !authority.is_owner() {
        return HttpResponse::json(
            403,
            json!({ "error": "only Owner authority may delete secrets from the FerroGate vault" }),
        );
    }

    let mut vault = match Vault::open_default(state.config.home_override.as_deref()) {
        Ok(v) => v,
        Err(e) => return HttpResponse::json(500, json!({ "error": e.to_string() })),
    };

    match vault.remove(secret_name) {
        Ok(true) => HttpResponse::json(200, json!({ "removed": true, "name": secret_name })),
        Ok(false) => HttpResponse::json(404, json!({ "error": "secret not found" })),
        Err(e) => HttpResponse::json(400, json!({ "error": e.to_string() })),
    }
}

fn handle_get_gate_connectors(state: &HubState) -> HttpResponse {
    match discover_connectors(
        Some(&state.config.repo_root),
        state.config.home_override.as_deref(),
    ) {
        Ok(connectors) => HttpResponse::json(200, json!({ "connectors": connectors })),
        Err(e) => HttpResponse::json(500, json!({ "error": e.to_string() })),
    }
}

fn handle_post_gate_call(
    state: &HubState,
    authority: &HubAuthority,
    req: &HttpRequest,
) -> HttpResponse {
    let mut proxy_req: ProxyRequest = match req.json() {
        Ok(r) => r,
        Err(e) => return HttpResponse::json(400, json!({ "error": e })),
    };
    if !authority.is_owner() || proxy_req.caller_agent.is_none() {
        proxy_req.caller_agent = Some(authority.actor_name().to_string());
    }

    let vault = match Vault::open_default(state.config.home_override.as_deref()) {
        Ok(v) => v,
        Err(e) => return HttpResponse::json(500, json!({ "error": e.to_string() })),
    };

    // Raw proxy: no connector tool is named, so no response contract
    // applies — Uncontracted by definition (Record #96). It is still a
    // governed dispatch: admit first, reserving the worst-case
    // `LEGACY_MAX_RESPONSE_BYTES` (settlement is capped at the reserve),
    // settle on execution.
    // Project binding: `project` is not a ProxyRequest field, so the raw
    // surface binds the endpoint host as its project scope label.
    let governor = match hub_gate_governor(state) {
        Ok(g) => g,
        Err(()) => return hub_admission_unavailable(),
    };
    let (host, path) = match fl_gate::parse_url_scheme_host_port(&proxy_req.url) {
        Ok((_, h, _)) => {
            let after = proxy_req
                .url
                .split_once("://")
                .map(|(_, rest)| rest)
                .unwrap_or("");
            let p = after
                .find('/')
                .map(|i| {
                    after[i..]
                        .split(['?', '#'])
                        .next()
                        .unwrap_or("/")
                        .to_string()
                })
                .unwrap_or_else(|| "/".to_string());
            (h, p)
        }
        Err(_) => (String::new(), proxy_req.url.clone()),
    };
    // Canonicalise against discovered connector aliases so a raw call to
    // a connector endpoint shares that endpoint's budget scopes.
    let connectors = discover_connectors(
        Some(&state.config.repo_root),
        state.config.home_override.as_deref(),
    )
    .unwrap_or_default();
    let aliases = fl_gate::connector_endpoint_aliases(&connectors);
    let endpoint =
        fl_core::governor::resolve_canonical_endpoint(&aliases, None, None, &host, &path);
    let reserved = fl_gate::LEGACY_MAX_RESPONSE_BYTES;
    let mut adm_req = fl_core::governor::AdmissionRequest::new(
        hub_principal(authority),
        &host,
        &endpoint,
        reserved,
    );
    adm_req.caller_agent = proxy_req.caller_agent.clone().unwrap_or_default();
    let vault_ref = &vault;
    let proxy_ref = &proxy_req;
    let dispatch_now = hub_now_ms();
    match governor.governed_dispatch(&adm_req, dispatch_now, |permit| {
        // Shared helper re-checks the deadline with a fresh now after prepare.
        match execute_proxied_request_with_provider_and_contract_phased_with_deadline(
            vault_ref,
            proxy_ref,
            None,
            None,
            Some(permit.deadline_mono_ms),
            &hub_now_ms,
        ) {
            Ok(resp) => {
                let actual = resp.body.len() as u64;
                fl_gate::DispatchResult::Executed(resp, actual)
            }
            Err(fl_gate::DispatchPhaseError::BeforeSend(e)) => {
                fl_gate::DispatchResult::RefusedBeforeDispatch(e)
            }
            Err(fl_gate::DispatchPhaseError::AfterSend(e)) => {
                fl_gate::DispatchResult::FailedAfterSend(e)
            }
        }
    }) {
        Ok((resp, _permit)) => {
            HttpResponse::json(200, json!({ "response": resp, "outcome": "uncontracted" }))
        }
        Err(fl_gate::GovernedOrGateError::Refused(
            fl_core::governor::AdmissionOutcome::AdmissionUnavailable,
        )) => hub_admission_unavailable(),
        Err(fl_gate::GovernedOrGateError::Refused(
            fl_core::governor::AdmissionOutcome::Deferred {
                reason,
                retry_after_ms,
            },
        )) => HttpResponse::json(
            429,
            json!({ "error": "deferred", "reason": reason, "retry_after_ms": retry_after_ms }),
        ),
        Err(fl_gate::GovernedOrGateError::Refused(
            fl_core::governor::AdmissionOutcome::Denied { reason },
        )) => HttpResponse::json(403, json!({ "error": "denied", "reason": reason })),
        Err(fl_gate::GovernedOrGateError::Refused(_)) => hub_admission_unavailable(),
        Err(fl_gate::GovernedOrGateError::Gate(e)) => {
            HttpResponse::json(403, json!({ "error": e.to_string() }))
        }
    }
}

/// Build a GateGovernor over the hub's ONE shared persistent governor
/// store (lazily built once on `HubState`, then reused by every governed
/// hub path). Failure is an error, never a legacy ungoverned fallback:
/// governed surfaces answer 503 `admission_unavailable`. Uses
/// `GovernorPolicy::default()` (finite `DEFAULT_BUDGET_UNITS` budget)
/// rather than a locally inflated cap.
fn hub_gate_governor(state: &HubState) -> Result<std::sync::Arc<GateGovernor>, ()> {
    let persistent = state.gate_governor_store.get_or_try_init(|| {
        let store = fl_store::open_store(&state.config.store_path).map_err(|_| ())?;
        Ok(std::sync::Arc::new(
            fl_store::PersistentGovernorStore::with_policy(
                store,
                fl_core::governor::GovernorPolicy::default(),
            ),
        ))
    })?;
    // Owner policy channel: FL_GATE_APPROVED_POLICY_DIGESTS (empty = no failover).
    Ok(std::sync::Arc::new(
        GateGovernor::new(persistent)
            .with_approved_policy_digests(fl_gate::approved_policy_digests_from_env()),
    ))
}

fn hub_admission_unavailable() -> HttpResponse {
    HttpResponse::json(503, json!({ "error": fl_gate::ADMISSION_UNAVAILABLE }))
}

/// Principal for a hub authority: Owner authority is `Principal::Owner`;
/// a peer acts under a bundle named for its actor.
fn hub_principal(authority: &HubAuthority) -> Principal {
    if authority.is_owner() {
        Principal::Owner
    } else {
        Principal::Bundle(authority.actor_name().to_string())
    }
}

fn hub_now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn handle_post_gate_mcp(
    state: &HubState,
    authority: &HubAuthority,
    connector_filter: Option<&str>,
    req: &HttpRequest,
) -> HttpResponse {
    let rpc_req: Value = match req.json() {
        Ok(v) => v,
        Err(e) => return HttpResponse::json(400, json!({ "error": e })),
    };

    let vault = match Vault::open_default(state.config.home_override.as_deref()) {
        Ok(v) => v,
        Err(e) => return HttpResponse::json(500, json!({ "error": e.to_string() })),
    };

    let connectors = discover_connectors(
        Some(&state.config.repo_root),
        state.config.home_override.as_deref(),
    )
    .unwrap_or_default();

    let governor = match hub_gate_governor(state) {
        Ok(g) => g,
        Err(()) => return hub_admission_unavailable(),
    };
    // Project binding: the request's `project` field when present, else ""
    // (the MCP layer then binds the matched connector id).
    let request_project = rpc_req
        .get("project")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let principal = hub_principal(authority);
    match handle_mcp_jsonrpc_request_with_governor_and_secret_provider(
        &rpc_req,
        &vault,
        &connectors,
        connector_filter,
        Some(authority.actor_name().to_string()),
        Some(&governor),
        &principal,
        &request_project,
        None,
    ) {
        Some(reply) => HttpResponse::json(200, reply),
        None => HttpResponse::json(202, json!({ "accepted": true })),
    }
}

/// Bridge connector dispatch through the governor. Governor construction
/// failure is a typed `admission_unavailable` refusal, never a legacy
/// direct invoke. Project binding is the connector id.
fn bridge_governed_execute(
    state: &HubState,
    authority: &HubAuthority,
    conn: &fl_gate::ConnectorManifest,
    vault: &Vault,
    tool: &str,
    args: &Value,
) -> Result<(fl_gate::ProxyResponse, ToolOutcome), fl_gate::GateError> {
    let gov = hub_gate_governor(state).map_err(|()| fl_gate::GateError::PolicyDenied {
        secret: "gate-governor".into(),
        reason: fl_gate::ADMISSION_UNAVAILABLE.to_string(),
    })?;
    let now = hub_now_ms();
    let project = conn.id.clone();
    match gov.governed_invoke(
        conn,
        vault,
        tool,
        args,
        Some("bridge".to_string()),
        hub_principal(authority),
        &project,
        now,
        // No real quota observation exists on this path.
        None,
    ) {
        Ok(GovernedOutcome::Completed {
            response, outcome, ..
        }) => Ok((response, outcome)),
        Ok(GovernedOutcome::Refused(outcome)) => Err(fl_gate::GateError::PolicyDenied {
            secret: "gate-governor".into(),
            reason: admission_refusal_text(&outcome),
        }),
        Err(e) => Err(e),
    }
}

fn handle_post_gate_bridge_webhook(
    state: &HubState,
    authority: &HubAuthority,
    bridge_id: &str,
    req: &HttpRequest,
) -> HttpResponse {
    let mut event: InboundBridgeEvent = match req.json() {
        Ok(ev) => ev,
        Err(e) => return HttpResponse::json(400, json!({ "error": e })),
    };
    event.bridge_id = bridge_id.to_string();

    let connectors = match discover_connectors(
        Some(&state.config.repo_root),
        state.config.home_override.as_deref(),
    ) {
        Ok(c) => c,
        Err(e) => return HttpResponse::json(500, json!({ "error": e.to_string() })),
    };

    let Some(bridge_cfg) = connectors
        .iter()
        .flat_map(|c| c.bridges.iter())
        .find(|b| b.id == bridge_id)
    else {
        return HttpResponse::json(
            404,
            json!({ "error": format!("bridge `{bridge_id}` not found") }),
        );
    };

    let vault = match Vault::open_default(state.config.home_override.as_deref()) {
        Ok(v) => v,
        Err(e) => return HttpResponse::json(500, json!({ "error": e.to_string() })),
    };

    let provided_secret = req
        .headers
        .get("x-ferrogate-secret")
        .or_else(|| req.headers.get("x-webhook-secret"))
        .map(String::as_str);
    if let Err(e) =
        verify_inbound_bridge_webhook(bridge_cfg, &vault, authority.is_owner(), provided_secret)
    {
        return HttpResponse::json(403, json!({ "error": e.to_string() }));
    }

    let plan = match evaluate_inbound_bridge_event(bridge_cfg, &event) {
        Ok(p) => p,
        Err(e) => return HttpResponse::json(403, json!({ "error": e.to_string() })),
    };

    match &plan.target {
        BridgeTarget::WireAgent { persona } => {
            let snapshot = load_discovery_snapshot(state);
            let (sessions, routes) = lookup_sessions_with_routes(&snapshot, state.route_files());
            let (canonical_id, target_persona) = resolve_session_target_in(&sessions, persona);
            let target = discovered_session_target(&sessions, persona.trim())
                .and_then(|session| crate::PromptQueueTarget::observed(session, persona))
                .map(|target| target.with_registration(&routes));
            let sender_label =
                bridge_prompt_sender(event.sender_name.as_deref().unwrap_or(&event.sender_id));
            #[cfg(test)]
            BEFORE_PROMPT_DISPATCH.with(|hook| {
                if let Some(f) = hook.borrow_mut().take() {
                    f();
                }
            });
            let (delivered, unconfirmed) = match target {
                Some(target) => match target.registration.as_deref() {
                    Some(observed) => match dispatch_bound_antigravity_prompt(
                        state,
                        observed,
                        &canonical_id,
                        &sender_label,
                        &plan.prompt_body,
                    ) {
                        Ok(()) => (true, false),
                        Err(OperatorPromptError::AntigravityUnconfirmed(_)) => (false, true),
                        Err(_) => (false, false),
                    },
                    None => (false, false),
                },
                None => (
                    dispatch_unpinned_bridge_prompt(
                        state,
                        target_persona.as_deref(),
                        &canonical_id,
                        &sender_label,
                        &plan.prompt_body,
                    ),
                    false,
                ),
            };
            let mut data = json!({
                "status": "dispatched",
                "delivered": delivered,
                "session_id": canonical_id,
                "plan": plan,
            });
            if unconfirmed {
                data["delivery_unconfirmed"] = json!(true);
            }
            HttpResponse::json(200, data)
        }
        BridgeTarget::Connector {
            connector_id,
            tool_name,
        } => {
            let Some(conn) = connectors.iter().find(|c| c.id == *connector_id) else {
                return HttpResponse::json(
                    404,
                    json!({ "error": format!("target connector `{connector_id}` not found") }),
                );
            };
            let resolved_tool = tool_name
                .clone()
                .or_else(|| conn.tools.first().map(|t| t.name.clone()))
                .unwrap_or_default();
            let vault = match Vault::open_default(state.config.home_override.as_deref()) {
                Ok(v) => v,
                Err(e) => return HttpResponse::json(500, json!({ "error": e.to_string() })),
            };
            let args = json!({
                "prompt": plan.prompt_body,
                "content": plan.prompt_body,
                "channel_id": plan.channel_id,
            });
            match bridge_governed_execute(state, authority, conn, &vault, &resolved_tool, &args) {
                Ok((
                    _resp,
                    ToolOutcome::ContractFailedAfterExecution {
                        body_sha256,
                        body_bytes,
                        violation,
                    },
                )) => HttpResponse::json(
                    502,
                    json!({ "error": "executed_result_withheld", "outcome": "executed_result_withheld", "body_sha256": body_sha256, "body_bytes": body_bytes, "violation": violation, "plan": plan }),
                ),
                Ok((
                    resp,
                    ToolOutcome::ContractOk {
                        value: projected,
                        token_count,
                        count_unit,
                    },
                )) => {
                    let mut body = json!({
                        "status": "executed",
                        "outcome": "contract_ok",
                        "plan": plan,
                        "upstream_status": resp.status,
                        "result": projected,
                    });
                    if let Some(tc) = token_count {
                        body["token_count"] = json!(tc);
                        body["count_unit"] = json!(count_unit);
                    }
                    HttpResponse::json(200, body)
                }
                Ok((resp, ToolOutcome::Uncontracted(projected))) => HttpResponse::json(
                    200,
                    json!({
                        "status": "executed",
                        "outcome": "uncontracted",
                        "plan": plan,
                        "upstream_status": resp.status,
                        "result": projected,
                    }),
                ),
                Err(e) if e.to_string().contains(fl_gate::ADMISSION_UNAVAILABLE) => {
                    hub_admission_unavailable()
                }
                Err(e) => HttpResponse::json(502, json!({ "error": e.to_string(), "plan": plan })),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use fl_core::at::At;
    use fl_core::ids::{RevisionId, StateId, seq_iri};

    #[test]
    fn deck_prompt_classifies_only_the_exact_effective_legacy_codex_rebind() {
        const CHILD: &str = "FL_TEST_DECK_LEGACY_CODEX_REBIND";
        const OLD: &str = "10000000-0000-4000-8000-000000000001";
        const NEW: &str = "10000000-0000-4000-8000-00000000000a";
        let tmp = tempfile::tempdir().unwrap();
        if std::env::var_os(CHILD).is_none() {
            let runtime = tmp.path().join("runtime");
            fs::create_dir(&runtime).unwrap();
            #[cfg(unix)]
            fs::set_permissions(
                &runtime,
                std::os::unix::fs::PermissionsExt::from_mode(0o700),
            )
            .unwrap();
            let output = Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "api::tests::deck_prompt_classifies_only_the_exact_effective_legacy_codex_rebind",
                    "--nocapture",
                ])
                .env_clear()
                .env(CHILD, "1")
                .env("HOME", tmp.path())
                .env("XDG_RUNTIME_DIR", &runtime)
                .output()
                .unwrap();
            assert!(
                output.status.success()
                    && String::from_utf8_lossy(&output.stdout).contains("1 passed"),
                "{}{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            return;
        }

        let home = PathBuf::from(std::env::var_os("HOME").unwrap());
        let mut state = crate::tests::test_hub_state_at(&tmp, tmp.path(), &home);
        state.config.home_override = None;
        let primary = state.route_files().primary();
        let legacy = state.route_files().durable_fallback(&primary).unwrap();
        assert!(!primary.exists());
        let mut table = RouteTable::default();
        table.upsert_external_rebind(
            "ada",
            OLD.parse().unwrap(),
            NEW.parse().unwrap(),
            tmp.path().to_path_buf(),
            stamp::now(),
        );
        assert!(matches!(
            table.publish_external_rebind_fallback(&legacy).unwrap(),
            fl_wire::identity::ExternalRebindOutcome::Published
        ));
        let rebind_bytes = fs::read(&legacy).unwrap();

        let post = |state: &HubState, target: &str, body: Value| {
            handle_http_request(
                state,
                &HttpRequest::new("POST", format!("/api/v1/sessions/{target}/prompt"))
                    .with_header("authorization", "Bearer owner-tok-secret")
                    .with_json_body(&body),
            )
        };
        before_next_prompt_dispatch(|| panic!("classification test must not dispatch"));
        let refused = |state: &HubState, target: &str| {
            let response = post(
                state,
                target,
                json!({"prompt": "hello", "attachments": [{"name": "note.txt", "data_base64": "YQ=="}]}),
            );
            assert_eq!(
                response.status,
                409,
                "{target}: {:?}",
                response.json_value()
            );
            assert_eq!(
                response.json_value().unwrap()["refusal_reason"],
                "registration_unverified"
            );
            assert!(!attachments_dir(state).exists());
        };

        for target in [OLD, "ada", "claude:ada", &NEW.to_uppercase()] {
            refused(&state, target);
        }
        fs::write(&primary, b"malformed").unwrap();
        refused(&state, NEW);
        fs::remove_file(&primary).unwrap();
        state.wire_routes_path = Some(tmp.path().join("custom-routes.json"));
        refused(&state, NEW);
        state.wire_routes_path = None;

        let save = |table: &RouteTable| table.save(Some(&legacy)).unwrap();
        let mut unproved = table.clone();
        unproved
            .entries
            .get_mut("ada")
            .unwrap()
            .external_rebind_from = None;
        save(&unproved);
        refused(&state, NEW);
        let mut hosted = table.clone();
        hosted.entries.get_mut("ada").unwrap().hosted_id = Some("codex:ada".into());
        save(&hosted);
        refused(&state, NEW);
        let mut ambiguous = table;
        ambiguous.upsert_explicit(
            "other",
            fl_wire::identity::VendorRoute::Claude {
                pid: 0,
                session_id: NEW.into(),
                socket_path: tmp.path().join("claude.sock"),
                key_path: None,
            },
            stamp::now(),
        );
        save(&ambiguous);
        refused(&state, NEW);
        fs::write(&legacy, b"malformed").unwrap();
        refused(&state, NEW);
        fs::write(&legacy, &rebind_bytes).unwrap();

        // Exercise ordinary Deck admission without calling a vendor transport.
        state.mark_codex_dispatch_unconfirmed(NEW, crate::UnconfirmedOrigin::Direct);
        let response = post(&state, NEW, json!({"prompt": "hello"}));
        assert_eq!(response.status, 200, "{:?}", response.json_value());
        let body = response.json_value().unwrap();
        assert_eq!(body["status"], "queued");
        assert_eq!(body["session_id"], NEW);
        assert_eq!(body["persona"], "ada");
        let queued = state.session_queue(NEW);
        assert_eq!(queued[0].intended_vendor.as_deref(), Some("codex"));
        assert_eq!(queued[0].intended_codex_thread_id.as_deref(), Some(NEW));
        assert!(!primary.exists());
        assert_eq!(fs::read(&legacy).unwrap(), rebind_bytes);
    }

    #[test]
    fn store_files_are_forbidden_artifact_paths_whatever_the_engine() {
        assert!(is_forbidden_artifact_path(Path::new("/w/data/foo.fls")));
        assert!(is_forbidden_artifact_path(Path::new("/w/data/foo.redb")));
        assert!(is_forbidden_artifact_path(Path::new(
            "/w/data/foo.fls.migrate.lock"
        )));
        assert!(!is_forbidden_artifact_path(Path::new("/w/data/notes.md")));
    }

    #[test]
    fn a_root_that_is_the_home_directory_is_recognised_through_a_link_and_a_dot() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().join("home");
        let repo = tmp.path().join("repo");
        fs::create_dir_all(&home).unwrap();
        fs::create_dir_all(&repo).unwrap();
        let link = tmp.path().join("home-link");
        std::os::unix::fs::symlink(&home, &link).unwrap();
        assert!(is_same_dir(&home, &home));
        assert!(is_same_dir(&link, &home));
        assert!(is_same_dir(&home.join("."), &home));
        assert!(!is_same_dir(&repo, &home));
        // a repository inside the home directory is a repository, not the home directory
        fs::create_dir_all(home.join("proj")).unwrap();
        assert!(!is_same_dir(&home.join("proj"), &home));
        assert!(!is_same_dir(&tmp.path().join("missing"), &home));
    }

    fn memory_entry(n: u64, slug: &str, body: &str, sensitive: bool) -> StateEntry {
        StateEntry {
            id: StateId(seq_iri(n)),
            scope: StateScope::Workspace,
            concern: StateConcern::Memory,
            slug: slug.to_string(),
            sensitive,
            ever_sensitive: sensitive,
            payload: StatePayload::Memory(MemoryEntry {
                category: MemoryCategory::Note,
                basis: MemoryBasis::Inference,
                lifecycle: MemoryLifecycle::Active,
                superseded_by: None,
                pinned: false,
                summary: format!("{slug} summary"),
                body: body.to_string(),
            }),
            head_revision: RevisionId(seq_iri(1000 + n)),
            updated_at: At::from_unix_millis(1_000 + n),
            by: "test".to_string(),
        }
    }

    /// A throwaway store on the given engine, engine passed explicitly.
    fn test_store(kind: fl_store::BackendKind) -> (tempfile::TempDir, AnyStore) {
        let dir = tempfile::TempDir::new().unwrap();
        let store = fl_store::open_store_with(
            &dir.path().join("hub.store"),
            &fl_store::StoreOptions {
                backend: Some(kind),
                ..fl_store::StoreOptions::default()
            },
        )
        .unwrap();
        (dir, store)
    }

    fn roles_test_state() -> (tempfile::TempDir, HubState) {
        let tmp = tempfile::tempdir().unwrap();
        let cfg = crate::HubServerConfig {
            store_path: tmp.path().join("store.redb"),
            repo_root: tmp.path().join("repo"),
            owner_token: Some("owner-test-tok".to_string()),
            peer_token: Some("peer-test-tok".to_string()),
            home_override: Some(tmp.path().join("home")),
            ..crate::HubServerConfig::default()
        };
        fs::create_dir_all(&cfg.repo_root).unwrap();
        (tmp, HubState::new(cfg))
    }

    fn roles_call(
        state: &HubState,
        method: &str,
        target: &str,
        token: &str,
        body: Option<Vec<u8>>,
    ) -> (u16, Value) {
        let mut req = HttpRequest::new(method, target);
        req.headers
            .insert("authorization".to_string(), format!("Bearer {token}"));
        if let Some(body) = body {
            req.body = body;
        }
        let resp = handle_http_request(state, &req);
        let value = serde_json::from_slice(&resp.body).unwrap_or(json!(null));
        (resp.status, value)
    }

    #[test]
    fn named_binding_cwd_api_uses_home_override_before_workspace_defaulting() {
        let (tmp, mut state) = roles_test_state();
        let workspace = tmp.path().join("workspace");
        let umbrella = workspace.join("Sonora");
        let root = umbrella.join("github");
        let home = state.config.home_override.clone().unwrap();
        for dir in [
            root.join(".git"),
            workspace.join("audio-suite"),
            workspace.join("Notes"),
            workspace.join(".agents/roles"),
            workspace.join("FerroLoop"),
            home.join(".config/fl"),
        ] {
            fs::create_dir_all(dir).unwrap();
        }
        state.config.repo_root = workspace.join("FerroLoop");
        for file in ["AGENTS.md", "WORKFLOW.md", "PERSONA.md"] {
            fs::write(root.join(file), "registered project").unwrap();
        }
        fs::write(workspace.join(".agents/AGENTS.md"), "workspace").unwrap();
        fs::write(workspace.join(".agents/roles/assistant.md"), "role").unwrap();
        fs::write(
            home.join(".config/fl/config.toml"),
            format!(
                "[[project]]\nname = 'Audio-Suite'\nroot = {:?}\n",
                root.to_str().unwrap()
            ),
        )
        .unwrap();
        let body = serde_json::to_vec(&json!({
            "persona": "ada", "project": "audio-suite", "role": "assistant", "vendor": "claude"
        }))
        .unwrap();
        let (status, response) = roles_call(
            &state,
            "POST",
            "/api/v1/sessions/spin-up",
            "owner-test-tok",
            Some(body),
        );
        assert_eq!(status, 200, "{response}");
        assert_eq!(response["warnings"], json!([]), "{response}");
        let store = state.open_store().unwrap();
        let record = lifecycle::find_hosted_session(&*store, &["claude:ada"])
            .unwrap()
            .unwrap();
        assert_eq!(record.cwd.as_deref(), umbrella.to_str());
    }

    #[test]
    fn virtual_spin_up_uses_the_api_workspace_when_the_hub_repo_is_nested() {
        for marked_workspace in [false, true] {
            let (tmp, mut state) = roles_test_state();
            let workspace = tmp.path().join("workspace");
            let repo = workspace.join("portfolio/hub");
            fs::create_dir_all(&repo).unwrap();
            fs::create_dir_all(state.config.home_override.as_deref().unwrap()).unwrap();
            if marked_workspace {
                fs::create_dir(workspace.join("Notes")).unwrap();
            }
            // The lifecycle's immediate parent hint must not take over the API's
            // discovered workspace default via a same-name child directory.
            fs::create_dir(repo.parent().unwrap().join("council")).unwrap();
            state.config.repo_root = repo.clone();
            let (status, response) = roles_call(
                &state,
                "POST",
                "/api/v1/sessions/spin-up",
                "owner-test-tok",
                Some(
                    serde_json::to_vec(&json!({
                        "persona": "ada", "project": "council", "role": "assistant",
                        "vendor": "claude"
                    }))
                    .unwrap(),
                ),
            );
            assert_eq!(status, 200, "{response}");
            let store = state.open_store().unwrap();
            let record = lifecycle::find_hosted_session(&*store, &["claude:ada"])
                .unwrap()
                .unwrap();
            let expected = if marked_workspace { &workspace } else { &repo };
            assert_eq!(record.cwd.as_deref(), expected.to_str());
        }
    }

    #[test]
    fn supervisor_lifecycle_registry_writes_require_authenticated_owner() {
        let (_tmp, state) = roles_test_state();
        fs::create_dir_all(state.config.home_override.as_deref().unwrap()).unwrap();
        let spin = "/api/v1/sessions/spin-up";
        let request = |persona| {
            serde_json::to_vec(&json!({
                "persona": persona, "project": "ferroloop", "role": "lead", "vendor": "claude"
            }))
            .unwrap()
        };
        let (status, response) = roles_call(
            &state,
            "POST",
            spin,
            "peer-test-tok",
            Some(request("ferris")),
        );
        assert_eq!(status, 403, "{response}");
        {
            let store = state.open_store().unwrap();
            assert!(store.agent_by_name("ferris").unwrap().is_none());
            assert!(lifecycle::list_hosted_sessions(&*store).unwrap().is_empty());
            assert!(store.get_area("ferroloop").unwrap().is_none());
        }
        let (status, response) = roles_call(
            &state,
            "POST",
            spin,
            "owner-test-tok",
            Some(request("ferris")),
        );
        assert_eq!(status, 200, "{response}");
        let (status, response) = roles_call(
            &state,
            "POST",
            spin,
            "owner-test-tok",
            Some(request("another")),
        );
        assert_eq!(status, 409, "{response}");

        let decommission = "/api/v1/sessions/claude%3Aferris/decommission";
        let teardown = || serde_json::to_vec(&json!({"mode": "teardown"})).unwrap();
        let (status, response) = roles_call(
            &state,
            "POST",
            decommission,
            "peer-test-tok",
            Some(teardown()),
        );
        assert_eq!(status, 403, "{response}");
        {
            let store = state.open_store().unwrap();
            assert_eq!(
                store.agent_by_name("ferris").unwrap().unwrap().status,
                fl_core::agent::AgentStatus::Active
            );
            assert_eq!(
                lifecycle::list_hosted_sessions(&*store).unwrap()[0].status,
                "running"
            );
        }
        let (status, response) = roles_call(
            &state,
            "POST",
            decommission,
            "owner-test-tok",
            Some(teardown()),
        );
        assert_eq!(status, 200, "{response}");
        assert_eq!(response["unregistered"], true);
    }

    #[cfg(unix)]
    #[test]
    fn owner_recast_cannot_promote_during_an_authorized_local_teardown() {
        let (_tmp, mut state) = roles_test_state();
        state.store_backend = Some(fl_store::BackendKind::Ferro);
        fs::create_dir_all(state.config.home_override.as_deref().unwrap()).unwrap();
        let file = fl_store::physical_path(&state.config.store_path, fl_store::BackendKind::Ferro);
        let alias = file.with_file_name("alias.fls");
        let other = file.with_file_name("other.fls");
        drop(fl_store::FerroStore::open(&file).unwrap());
        drop(fl_store::FerroStore::open(&other).unwrap());
        std::os::unix::fs::symlink(&file, &alias).unwrap();
        let _server = fl_store::FerroStoreServer::bind_unix(
            fl_store::default_socket_path_for_store(&alias),
            fl_store::FerroStore::open(&alias).unwrap(),
        )
        .unwrap();
        let (status, response) = roles_call(
            &state,
            "POST",
            "/api/v1/sessions/spin-up",
            "owner-test-tok",
            Some(
                serde_json::to_vec(&json!({
                    "persona": "ada", "project": "ferroloop",
                    "role": "assistant", "vendor": "claude"
                }))
                .unwrap(),
            ),
        );
        assert_eq!(status, 200, "{response}");

        // The CLI connects to the server while the Hub opens the same store directly. Changing
        // the alias cannot change the store already served over this connection.
        let local_store = fl_store::open_store(&alias).unwrap();
        assert!(local_store.is_remote());
        fs::remove_file(&alias).unwrap();
        std::os::unix::fs::symlink(&other, &alias).unwrap();
        let assignments =
            lifecycle::protect_registry_assignments(&local_store, lifecycle::Caller::Local)
                .unwrap();
        let target = lifecycle::SessionTarget::resolve(&local_store, "claude:ada", None).unwrap();
        let mut tried_recast = false;
        let out = lifecycle::teardown_session_with_queue_cleanup(
            &local_store,
            &lifecycle_env(&state),
            &target,
            "local",
            lifecycle::Caller::Local,
            |cleanup| {
                if matches!(cleanup, lifecycle::TeardownQueueCleanup::Started { .. }) {
                    // The membership check has already passed. Without a cross-process fence,
                    // recast would succeed here and leave an active Lead with its runtime stopped.
                    tried_recast = true;
                    let (status, response) = roles_call(
                        &state,
                        "POST",
                        "/api/v1/agents/ada/recast",
                        "owner-test-tok",
                        Some(
                            serde_json::to_vec(&json!({"project": "ferroloop", "role": "lead"}))
                                .unwrap(),
                        ),
                    );
                    assert_eq!(status, 409, "{response}");
                    assert!(
                        response["error"]
                            .as_str()
                            .unwrap()
                            .contains("registry assignment or lifecycle operation"),
                        "{response}"
                    );
                }
            },
        )
        .unwrap();
        assert!(tried_recast);
        assert_eq!(out.status, "decommissioned");
        let agent = local_store.agent_by_name("ada").unwrap().unwrap();
        assert_eq!(agent.status, fl_core::agent::AgentStatus::Retired);
        assert_eq!(agent.role, AgentRole::Assistant);
        drop(assignments);
        // The Owner Git reader opens the backing file directly. Its guard must agree with the
        // guards used by the remote lifecycle and Recast clients of this same store.
        let file_store = fl_store::open_store_file(&file, fl_store::BackendKind::Ferro).unwrap();
        let shared =
            lifecycle::protect_registry_assignments(&local_store, lifecycle::Caller::Local)
                .unwrap();
        assert!(matches!(
            lifecycle::protect_registry_assignments(&file_store, lifecycle::Caller::Owner),
            Err(LifecycleError::Conflict(_))
        ));
        drop(shared);
        assert!(
            lifecycle::protect_registry_assignments(&file_store, lifecycle::Caller::Owner).is_ok()
        );
    }

    fn role_body(slug: &str, label: &str, builtin: bool) -> Vec<u8> {
        serde_json::to_vec(&json!({
            "slug": slug, "label": label, "description": "d", "builtin": builtin,
            "review_policy": "lead-review", "prompt_template": "p"
        }))
        .unwrap()
    }

    #[test]
    fn gate_governor_unavailable_is_503_not_legacy_success() {
        let (tmp, mut state) = roles_test_state();
        // A directory where the store file should be: opening it fails.
        let bad = tmp.path().join("store-as-dir");
        fs::create_dir_all(&bad).unwrap();
        state.config.store_path = bad;
        let body = serde_json::to_vec(&json!({
            "jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {"name": "get_thing", "arguments": {}}
        }))
        .unwrap();
        let (status, value) = roles_call(
            &state,
            "POST",
            "/api/v1/gate/mcp",
            "owner-test-tok",
            Some(body),
        );
        assert_eq!(status, 503, "{value}");
        assert_eq!(value["error"], "admission_unavailable");
        // Raw gate call is governed too: same 503, not a legacy proxy attempt.
        let body = serde_json::to_vec(&json!({
            "method": "GET", "url": "https://example.com/x", "headers": {}, "body": null
        }))
        .unwrap();
        let (status, value) = roles_call(
            &state,
            "POST",
            "/api/v1/gate/call",
            "owner-test-tok",
            Some(body),
        );
        assert_eq!(status, 503, "{value}");
        assert_eq!(value["error"], "admission_unavailable");
    }

    #[test]
    fn roles_endpoints_list_create_override_and_delete() {
        let (_tmp, state) = roles_test_state();
        let owner = "owner-test-tok";
        let (status, list) = roles_call(&state, "GET", "/api/v1/roles", owner, None);
        assert_eq!(status, 200);
        let list = list.as_array().unwrap();
        assert_eq!(list.len(), 13);
        assert_eq!(list.iter().filter(|r| r["builtin"] == true).count(), 12);
        assert!(
            list.iter()
                .any(|r| r["slug"] == "director" && r["label"] == "Project Director")
        );

        // Custom create -> 201, builtin=false; then listed.
        let (status, saved) = roles_call(
            &state,
            "POST",
            "/api/v1/roles",
            owner,
            Some(role_body("reviewer", "Reviewer", false)),
        );
        assert_eq!(status, 201, "{saved}");
        assert_eq!(saved["slug"], "reviewer");
        assert_eq!(saved["builtin"], false);
        let (_, list) = roles_call(&state, "GET", "/api/v1/roles", owner, None);
        assert_eq!(list.as_array().unwrap().len(), 14);
        assert!(
            list.as_array()
                .unwrap()
                .iter()
                .any(|r| r["slug"] == "reviewer" && r["builtin"] == false)
        );

        // Spoofed builtin:true on a custom slug is corrected to false.
        let (status, saved) = roles_call(
            &state,
            "POST",
            "/api/v1/roles",
            owner,
            Some(role_body("spoof", "Spoof", true)),
        );
        assert_eq!(status, 201, "{saved}");
        assert_eq!(saved["builtin"], false);

        // Builtin override keeps builtin=true (and existed -> 200).
        let (status, saved) = roles_call(
            &state,
            "POST",
            "/api/v1/roles",
            owner,
            Some(role_body("lead", "Boss", false)),
        );
        assert_eq!(status, 200, "{saved}");
        assert_eq!(saved["builtin"], true);
        assert_eq!(saved["label"], "Boss");

        // lab_manager normalizes to the builtin lab-manager.
        let (status, saved) = roles_call(
            &state,
            "POST",
            "/api/v1/roles",
            owner,
            Some(role_body("lab_manager", "Lab Boss", false)),
        );
        assert_eq!(status, 200, "{saved}");
        assert_eq!(saved["slug"], "lab-manager");
        assert_eq!(saved["builtin"], true);

        // Deletes: builtin 400 (also via lab_manager alias), unknown 404, custom 200 then absent.
        let (status, err) = roles_call(&state, "DELETE", "/api/v1/roles/lead", owner, None);
        assert_eq!(status, 400, "{err}");
        assert!(err["error"].as_str().unwrap().contains("built-in"));
        let (status, _) = roles_call(&state, "DELETE", "/api/v1/roles/lab_manager", owner, None);
        assert_eq!(status, 400);
        let (status, err) = roles_call(&state, "DELETE", "/api/v1/roles/nope", owner, None);
        assert_eq!(status, 404, "{err}");
        assert!(err.get("error").is_some());
        let (status, _) = roles_call(&state, "DELETE", "/api/v1/roles/reviewer", owner, None);
        assert_eq!(status, 200);
        let (_, list) = roles_call(&state, "GET", "/api/v1/roles", owner, None);
        assert!(
            !list
                .as_array()
                .unwrap()
                .iter()
                .any(|r| r["slug"] == "reviewer")
        );
    }

    #[test]
    fn roles_endpoints_reject_invalid_and_require_owner_for_writes() {
        let (_tmp, state) = roles_test_state();
        let owner = "owner-test-tok";
        let (status, err) = roles_call(
            &state,
            "POST",
            "/api/v1/roles",
            owner,
            Some(b"{not json".to_vec()),
        );
        assert_eq!(status, 400, "{err}");
        assert!(err.get("error").is_some());
        let bad_policy = serde_json::to_vec(&json!({
            "slug": "x", "label": "X", "description": "", "builtin": false,
            "review_policy": "bogus", "prompt_template": ""
        }))
        .unwrap();
        let (status, _) = roles_call(&state, "POST", "/api/v1/roles", owner, Some(bad_policy));
        assert_eq!(status, 400);
        let (status, _) = roles_call(
            &state,
            "POST",
            "/api/v1/roles",
            owner,
            Some(role_body("x", "  ", false)),
        );
        assert_eq!(status, 400);
        // Peer may read but not write.
        let (status, _) = roles_call(&state, "GET", "/api/v1/roles", "peer-test-tok", None);
        assert_eq!(status, 200);
        let (status, _) = roles_call(
            &state,
            "POST",
            "/api/v1/roles",
            "peer-test-tok",
            Some(role_body("y", "Y", false)),
        );
        assert_eq!(status, 403);
        let (status, _) = roles_call(&state, "DELETE", "/api/v1/roles/y", "peer-test-tok", None);
        assert_eq!(status, 403);
    }

    #[test]
    fn cloud_sessions_list_defaults() {
        let (_tmp, state) = roles_test_state();
        let (status, list) = roles_call(
            &state,
            "GET",
            "/api/v1/cloud-sessions",
            "owner-test-tok",
            None,
        );
        assert_eq!(status, 200, "{list}");
        let list = list.as_array().unwrap();
        assert_eq!(list.len(), 4);
        assert_eq!(list[0]["session_id"], "cs-claude-web-901");
    }

    #[test]
    fn cloud_session_attach_flips_mirrored_and_persists() {
        let (_tmp, state) = roles_test_state();
        let owner = "owner-test-tok";
        let (status, entry) = roles_call(
            &state,
            "POST",
            "/api/v1/cloud-sessions/cs-codex-cloud-412/attach",
            owner,
            None,
        );
        assert_eq!(status, 200, "{entry}");
        assert_eq!(entry["session_id"], "cs-codex-cloud-412");
        assert_eq!(entry["mirrored"], true);
        let (status, list) = roles_call(&state, "GET", "/api/v1/cloud-sessions", owner, None);
        assert_eq!(status, 200);
        let found = list
            .as_array()
            .unwrap()
            .iter()
            .find(|s| s["session_id"] == "cs-codex-cloud-412")
            .unwrap();
        assert_eq!(found["mirrored"], true);
    }

    #[test]
    fn cloud_session_attach_unknown_404_and_peer_403() {
        let (_tmp, state) = roles_test_state();
        let (status, err) = roles_call(
            &state,
            "POST",
            "/api/v1/cloud-sessions/nope/attach",
            "owner-test-tok",
            None,
        );
        assert_eq!(status, 404, "{err}");
        assert!(err.get("error").is_some());
        let (status, err) = roles_call(
            &state,
            "POST",
            "/api/v1/cloud-sessions/cs-codex-cloud-412/attach",
            "peer-test-tok",
            None,
        );
        assert_eq!(status, 403, "{err}");
        assert!(err.get("error").is_some());
    }

    #[test]
    fn cloud_session_handoff_returns_branch_and_synced() {
        let (_tmp, state) = roles_test_state();
        let (status, resp) = roles_call(
            &state,
            "POST",
            "/api/v1/cloud-sessions/cs-claude-web-901/handoff",
            "owner-test-tok",
            None,
        );
        assert_eq!(status, 200, "{resp}");
        assert_eq!(resp["session_id"], "cs-claude-web-901");
        assert_eq!(
            resp["repo_branch"],
            "Artificial-Humanity/FerroLoop@feat/cloud-handoff"
        );
        assert_eq!(resp["handoff_synced"], true);
        assert!(!resp["synced_at"].as_str().unwrap().is_empty());
        let (status, err) = roles_call(
            &state,
            "POST",
            "/api/v1/cloud-sessions/nope/handoff",
            "owner-test-tok",
            None,
        );
        assert_eq!(status, 404, "{err}");
        assert!(err.get("error").is_some());
    }

    #[test]
    fn cloud_session_status_persists_and_bad_status_400() {
        let (_tmp, state) = roles_test_state();
        let owner = "owner-test-tok";
        let body = serde_json::to_vec(&json!({ "status": "paused" })).unwrap();
        let (status, entry) = roles_call(
            &state,
            "POST",
            "/api/v1/cloud-sessions/cs-claude-web-901/status",
            owner,
            Some(body),
        );
        assert_eq!(status, 200, "{entry}");
        assert_eq!(entry["status"], "paused");
        let (_, list) = roles_call(&state, "GET", "/api/v1/cloud-sessions", owner, None);
        let found = list
            .as_array()
            .unwrap()
            .iter()
            .find(|s| s["session_id"] == "cs-claude-web-901")
            .unwrap();
        assert_eq!(found["status"], "paused");
        let bad = serde_json::to_vec(&json!({ "status": "bogus" })).unwrap();
        let (status, err) = roles_call(
            &state,
            "POST",
            "/api/v1/cloud-sessions/cs-claude-web-901/status",
            owner,
            Some(bad),
        );
        assert_eq!(status, 400, "{err}");
        assert!(err.get("error").is_some());
        let body = serde_json::to_vec(&json!({ "status": "paused" })).unwrap();
        let (status, _) = roles_call(
            &state,
            "POST",
            "/api/v1/cloud-sessions/nope/status",
            owner,
            Some(body),
        );
        assert_eq!(status, 404);
    }

    #[test]
    fn local_providers_list_defaults() {
        let (_tmp, state) = roles_test_state();
        let (status, list) = roles_call(
            &state,
            "GET",
            "/api/v1/providers/local",
            "owner-test-tok",
            None,
        );
        assert_eq!(status, 200, "{list}");
        assert_eq!(list.as_array().unwrap().len(), 3);
    }

    #[test]
    fn local_providers_update_ollama_keeps_id_and_persists() {
        let (_tmp, state) = roles_test_state();
        let owner = "owner-test-tok";
        let body = serde_json::to_vec(&json!({
            "kind": "ollama",
            "endpoint_url": "http://127.0.0.1:9999/v1",
            "vault_credential_ref": "keyless (loopback)",
            "context_window_tokens": 131072,
            "max_output_tokens": 16384
        }))
        .unwrap();
        let (status, preset) =
            roles_call(&state, "POST", "/api/v1/providers/local", owner, Some(body));
        assert_eq!(status, 200, "{preset}");
        assert_eq!(preset["id"], "ollama-local");
        assert_eq!(preset["endpoint_url"], "http://127.0.0.1:9999/v1");
        let (_, list) = roles_call(&state, "GET", "/api/v1/providers/local", owner, None);
        let found = list
            .as_array()
            .unwrap()
            .iter()
            .find(|p| p["id"] == "ollama-local")
            .unwrap();
        assert_eq!(found["endpoint_url"], "http://127.0.0.1:9999/v1");
    }

    #[test]
    fn local_providers_raw_key_400_and_peer_403() {
        let (_tmp, state) = roles_test_state();
        let body = serde_json::to_vec(&json!({
            "kind": "ollama",
            "endpoint_url": "http://127.0.0.1:9999/v1",
            "vault_credential_ref": "sk-rawkey123",
            "context_window_tokens": 131072,
            "max_output_tokens": 16384
        }))
        .unwrap();
        let (status, err) = roles_call(
            &state,
            "POST",
            "/api/v1/providers/local",
            "owner-test-tok",
            Some(body.clone()),
        );
        assert_eq!(status, 400, "{err}");
        assert!(err.get("error").is_some());
        let (status, _) = roles_call(
            &state,
            "POST",
            "/api/v1/providers/local",
            "peer-test-tok",
            Some(body),
        );
        assert_eq!(status, 403);
    }

    #[test]
    fn notifications_subscribe_defaults_persist_and_owner_gate() {
        let (_tmp, state) = roles_test_state();
        let owner = "owner-test-tok";
        let (status, got) = roles_call(
            &state,
            "GET",
            "/api/v1/notifications/subscribe",
            owner,
            None,
        );
        assert_eq!(status, 200, "{got}");
        assert_eq!(got["project_scope"], "all");
        assert_eq!(got["web_push_permission"], "granted");
        assert_eq!(got["quiet_hours"]["enabled"], true);
        assert_eq!(got["quiet_hours"]["start_time"], "22:00");
        // Any authenticated caller may read.
        let (status, _) = roles_call(
            &state,
            "GET",
            "/api/v1/notifications/subscribe",
            "peer-test-tok",
            None,
        );
        assert_eq!(status, 200);

        // Persist with quiet disabled, then GET reflects it.
        let mut body = got.clone();
        body["quiet_hours"]["enabled"] = json!(false);
        body["project_scope"] = json!("ferroloop");
        let (status, saved) = roles_call(
            &state,
            "POST",
            "/api/v1/notifications/subscribe",
            owner,
            Some(serde_json::to_vec(&body).unwrap()),
        );
        assert_eq!(status, 200, "{saved}");
        assert_eq!(saved["project_scope"], "ferroloop");
        let (status, got) = roles_call(
            &state,
            "GET",
            "/api/v1/notifications/subscribe",
            owner,
            None,
        );
        assert_eq!(status, 200);
        assert_eq!(got["project_scope"], "ferroloop");
        assert_eq!(got["quiet_hours"]["enabled"], false);

        // Non-owner write -> 403 and no change; invalid quiet time -> 400.
        let (status, err) = roles_call(
            &state,
            "POST",
            "/api/v1/notifications/subscribe",
            "peer-test-tok",
            Some(serde_json::to_vec(&body).unwrap()),
        );
        assert_eq!(status, 403, "{err}");
        assert!(
            err["error"]
                .as_str()
                .unwrap()
                .contains("only Owner authority")
        );
        let mut bad = body.clone();
        bad["quiet_hours"]["enabled"] = json!(true);
        bad["quiet_hours"]["start_time"] = json!("25:00");
        let (status, err) = roles_call(
            &state,
            "POST",
            "/api/v1/notifications/subscribe",
            owner,
            Some(serde_json::to_vec(&bad).unwrap()),
        );
        assert_eq!(status, 400, "{err}");
        assert!(err.get("error").is_some());
    }

    #[test]
    fn notifications_test_dispatch_validates_and_records_receipt() {
        let (_tmp, state) = roles_test_state();
        let owner = "owner-test-tok";
        // Deterministic: disable quiet hours first.
        let (_, got) = roles_call(
            &state,
            "GET",
            "/api/v1/notifications/subscribe",
            owner,
            None,
        );
        let mut body = got;
        body["quiet_hours"]["enabled"] = json!(false);
        let (status, _) = roles_call(
            &state,
            "POST",
            "/api/v1/notifications/subscribe",
            owner,
            Some(serde_json::to_vec(&body).unwrap()),
        );
        assert_eq!(status, 200);

        let test_body = serde_json::to_vec(&json!({
            "deep_link": "/sessions/abc", "project_scope": "ferroloop"
        }))
        .unwrap();
        let (status, resp) = roles_call(
            &state,
            "POST",
            "/api/v1/notifications/test",
            owner,
            Some(test_body),
        );
        assert_eq!(status, 200, "{resp}");
        assert_eq!(resp["dispatched"], true);
        assert_eq!(resp["deep_link"], "/sessions/abc");
        assert_eq!(resp["project_scope"], "ferroloop");
        assert_eq!(resp["channels"], json!(["vapid", "apns", "fcm"]));
        assert_eq!(resp["quiet_hours_active"], false);

        for bad_link in [
            "https://evil",
            "//evil",
            "/a\nb",
            "relative",
            "/a\\b",
            "/a b",
            "/a\tb",
            "/a\u{1}b",
        ] {
            let bad = serde_json::to_vec(&json!({ "deep_link": bad_link })).unwrap();
            let (status, err) = roles_call(
                &state,
                "POST",
                "/api/v1/notifications/test",
                owner,
                Some(bad),
            );
            assert_eq!(status, 400, "{bad_link}: {err}");
            assert!(err.get("error").is_some());
        }
        let (status, _) = roles_call(
            &state,
            "POST",
            "/api/v1/notifications/test",
            "peer-test-tok",
            Some(serde_json::to_vec(&json!({ "deep_link": "/x" })).unwrap()),
        );
        assert_eq!(status, 403);

        let (status, events) =
            roles_call(&state, "GET", "/api/v1/notifications/events", owner, None);
        assert_eq!(status, 200, "{events}");
        let events = events.as_array().unwrap();
        assert_eq!(events.len(), 1, "{events:?}");
        assert_eq!(events[0]["deep_link"], "/sessions/abc");
        assert_eq!(events[0]["dispatched"], true);
        assert_eq!(events[0]["channels"], json!(["vapid", "apns", "fcm"]));
        assert!(events[0]["at_ms"].as_u64().unwrap() > 0);
    }

    #[test]
    fn notifications_test_push_quiet_window_records_undispatched_receipt() {
        let (_tmp, state) = roles_test_state();
        // Default state: quiet 22:00-07:00 UTC, enabled.
        let push_state = fl_core::OperatorPushSubscriptionState::default();
        let evaluation = evaluate_test_push(
            &push_state,
            "/sessions/abc".to_string(),
            Some("ferroloop".to_string()),
            "23:00",
            1_700_000_000_000,
        );
        assert!(evaluation.quiet_hours_active);
        assert!(!evaluation.dispatched);
        assert!(evaluation.receipt.quiet_hours_active);
        assert!(!evaluation.receipt.dispatched);
        assert_eq!(evaluation.receipt.at_ms, 1_700_000_000_000);
        let store = state.open_store().unwrap();
        fl_core::append_push_receipt(&*store, evaluation.receipt).unwrap();
        drop(store);
        let (status, events) = roles_call(
            &state,
            "GET",
            "/api/v1/notifications/events",
            "owner-test-tok",
            None,
        );
        assert_eq!(status, 200, "{events}");
        let events = events.as_array().unwrap();
        assert_eq!(events.len(), 1, "{events:?}");
        assert_eq!(events[0]["quiet_hours_active"], true);
        assert_eq!(events[0]["dispatched"], false);
    }

    fn put_memory(
        store: &AnyStore,
        slug: &str,
        summary: &str,
        body: &str,
        sensitive: bool,
        at: u64,
    ) {
        store
            .upsert_state(UpsertStateArgs {
                scope: StateScope::Workspace,
                slug: slug.to_string(),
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
                    summary: summary.to_string(),
                    body: body.to_string(),
                }),
                at: At::from_unix_millis(at),
                by: "test".to_string(),
            })
            .unwrap();
    }

    #[test]
    fn hub_search_on_ferro_is_read_only_and_keeps_redaction() {
        let (_dir, store) = test_store(fl_store::BackendKind::Ferro);
        put_memory(
            &store,
            "build-cache",
            "checkpoint the build cache",
            "Nightly job writes a checkpoint of the build cache to disk.",
            false,
            1_001,
        );
        put_memory(
            &store,
            "secret-cache",
            "checkpoint the build cache",
            "Nightly job writes a checkpoint, secretbodytoken, to disk.",
            true,
            1_002,
        );
        put_memory(
            &store,
            "hub-session-abc123",
            "checkpoint the internal session",
            "Internal checkpoint state of the hub session.",
            false,
            1_003,
        );
        put_memory(
            &store,
            "lunch-notes",
            "meeting notes about lunch",
            "The team agreed on sandwiches for the offsite.",
            false,
            1_004,
        );
        let entries = store.list_state(None, None).unwrap();
        assert!(entries.iter().any(|e| e.slug == "hub-session-abc123"));

        // A hub search never creates the vector index: a stem query finds
        // nothing before a CLI-style search has indexed the entries.
        let (hits, _) =
            search_state_for_hub(&store, &entries, "checkpointing", None, None, 10, true);
        assert!(hits.is_empty(), "read-only search indexed: {hits:?}");

        // A CLI or MCP style search (it may write) indexes the entries.
        let cli = fl_store::rank_state_entries(&store, &entries, "checkpoint", None, None, 10);
        assert!(!cli.hits.is_empty());

        // A stem query and a lone typo, which BM25 cannot match.
        for q in ["checkpointing", "chekpoint"] {
            let (hits, total) = search_state_for_hub(&store, &entries, q, None, None, 10, false);
            let slugs: Vec<&str> = hits.iter().map(|h| h.entry.slug.as_str()).collect();
            assert!(slugs.contains(&"build-cache"), "`{q}` found {slugs:?}");
            assert!(
                !slugs.contains(&"hub-session-abc123"),
                "internal hub entry leaked for `{q}`: {slugs:?}"
            );
            assert!(!slugs.contains(&"lunch-notes"), "`{q}` found {slugs:?}");
            // Sensitive entries are never indexed, so a vector-only query
            // cannot reach them, for anyone.
            assert!(!slugs.contains(&"secret-cache"), "`{q}` found {slugs:?}");
            assert_eq!(total, hits.len(), "`{q}`");
        }

        // A lexical query reaches the sensitive entry: redacted for a
        // non-owner (entry and snippet), real for the owner.
        let (hits, _) = search_state_for_hub(&store, &entries, "checkpoint", None, None, 10, false);
        let slugs: Vec<&str> = hits.iter().map(|h| h.entry.slug.as_str()).collect();
        let secret = hits
            .iter()
            .find(|h| h.entry.slug == "secret-cache")
            .unwrap_or_else(|| panic!("sensitive hit missing: {slugs:?}"));
        assert_eq!(secret.snippet, "[REDACTED]");
        let serialized = serde_json::to_string(secret).unwrap();
        assert!(!serialized.contains("secretbodytoken"), "{serialized}");
        assert!(!slugs.contains(&"hub-session-abc123"), "{slugs:?}");

        let (owner, _) = search_state_for_hub(&store, &entries, "checkpoint", None, None, 10, true);
        let secret = owner
            .iter()
            .find(|h| h.entry.slug == "secret-cache")
            .unwrap();
        assert_ne!(secret.snippet, "[REDACTED]");
        assert!(owner.iter().all(|h| h.entry.slug != "hub-session-abc123"));
    }

    #[test]
    fn private_hosted_exit_evidence_is_excluded_even_from_owner_state_views() {
        let (_dir, store) = test_store(fl_store::BackendKind::Redb);
        let slugs = [
            lifecycle::hosted_respawn_state_slug("claude:fixture"),
            "hosted-recovery-notice-018fcf7c-a219-7777-8888-000000006872".into(),
        ];
        for slug in &slugs {
            store
                .upsert_state(UpsertStateArgs {
                    scope: StateScope::Workspace,
                    slug: slug.clone(),
                    sensitivity: SensitivityPatch::SetSensitive,
                    payload: StatePayload::Runtime(RuntimeEntry {
                        value: json!({"terminal_tail": "privatecapturedoutput"}),
                        merge_mode: MergeMode::LastWriter,
                    }),
                    at: stamp::now(),
                    by: "fixture".into(),
                })
                .unwrap();
        }
        let owner = HubAuthority::Owner {
            login: "owner".into(),
        };
        let state = handle_get_state(&store, &owner, &HttpRequest::new("GET", "/api/v1/state"));
        assert_eq!(state.status, 200);
        assert_eq!(state.json_value().unwrap()["entries"], json!([]));
        let entries = store.list_state(None, None).unwrap();
        let (hits, total) = search_state_for_hub(
            &store,
            &entries,
            "privatecapturedoutput",
            None,
            None,
            10,
            true,
        );
        assert!(hits.is_empty());
        assert_eq!(total, 0);
        for slug in slugs {
            let write = HttpRequest::new("POST", "/api/v1/state").with_json_body(&json!({
                "slug": slug,
                "concern": "runtime",
                "value": "overwrite attempt",
            }));
            assert_eq!(handle_post_state(&store, &owner, &write).status, 403);
        }
    }

    #[test]
    fn hosted_session_runtime_is_readable_but_cannot_be_written_through_state_api() {
        let (_tmp, state) = roles_test_state();
        let slug = "hosted-session-codex-ada";
        let original = state
            .open_store()
            .unwrap()
            .upsert_state(UpsertStateArgs {
                scope: StateScope::Workspace,
                slug: slug.into(),
                sensitivity: SensitivityPatch::Inherit,
                payload: StatePayload::Runtime(RuntimeEntry {
                    value: json!("claimsentinel"),
                    merge_mode: MergeMode::LastWriter,
                }),
                at: stamp::now(),
                by: "lifecycle".into(),
            })
            .unwrap();
        let post = |token, body: Value| {
            roles_call(
                &state,
                "POST",
                "/api/v1/state",
                token,
                Some(body.to_string().into_bytes()),
            )
        };
        for token in ["peer-test-tok", "owner-test-tok"] {
            for body in [
                json!({"key": slug.to_ascii_uppercase(), "value": "replacement"}),
                json!({
                    "scope": "workspace", "slug": slug, "concern": "handoff",
                    "payload": {"runtime": {"value": "replacement", "merge_mode": "last_writer"}},
                }),
            ] {
                let (status, response) = post(token, body);
                assert_eq!(status, 403, "{response}");
                assert_eq!(response["error"], "reserved internal hub slug prefix");
            }
        }
        for body in [
            json!({"scope": "project:demo", "slug": slug, "value": "project runtime"}),
            json!({"scope": "workspace", "slug": slug, "concern": "handoff", "summary": "handoff"}),
        ] {
            let (status, response) = post("peer-test-tok", body);
            assert_eq!(status, 200, "{response}");
        }

        let (status, list) = roles_call(
            &state,
            "GET",
            "/api/v1/state?scope=workspace&concern=runtime",
            "peer-test-tok",
            None,
        );
        assert_eq!(status, 200, "{list}");
        assert_eq!(list["entries"], json!([&original]));
        let (status, search) = roles_call(
            &state,
            "GET",
            "/api/v1/state/search?q=claimsentinel&scope=workspace&concern=runtime",
            "peer-test-tok",
            None,
        );
        assert_eq!(status, 200, "{search}");
        assert_eq!(search["total_hits"], 1);
        assert_eq!(search["hits"][0]["entry"], json!(original));
    }

    fn sensitive_handoff_entry(n: u64) -> StateEntry {
        StateEntry {
            id: StateId(seq_iri(n)),
            scope: StateScope::Workspace,
            concern: StateConcern::Handoff,
            slug: "secret-handoff".to_string(),
            sensitive: true,
            ever_sensitive: true,
            payload: StatePayload::Handoff(HandoffEntry {
                summary: "zephyr handoff summary".to_string(),
                shipped: vec!["zephyr shippedsecrettoken".to_string()],
                in_flight: vec!["zephyr inflightsecrettoken".to_string()],
                blockers: vec!["zephyr blockersecrettoken".to_string()],
                next_steps: vec!["zephyr nextstepsecrettoken".to_string()],
                notes: Some("zephyr notes".to_string()),
            }),
            head_revision: RevisionId(seq_iri(1000 + n)),
            updated_at: At::from_unix_millis(1_000 + n),
            by: "test".to_string(),
        }
    }

    #[test]
    fn hub_search_redacts_sensitive_snippet_for_non_owner_only() {
        let secret = memory_entry(
            1,
            "secret-note",
            "zephyr secretbodytoken zephyr zephyr",
            true,
        );
        let public = memory_entry(2, "public-note", "zephyr public note", false);
        let internal = memory_entry(3, "hub-session-abc123", "zephyr internal", false);
        let entries = vec![public, internal, secret];
        let (_dir, store) = test_store(fl_store::BackendKind::Redb);

        // Non-owner: sensitive entry and snippet redacted, internal excluded.
        let (hits, total) = search_state_for_hub(&store, &entries, "zephyr", None, None, 10, false);
        assert_eq!(total, 2, "internal hub entry must be excluded: {hits:?}");
        let secret_hit = hits
            .iter()
            .find(|h| h.entry.slug == "secret-note")
            .expect("sensitive hit present but redacted");
        assert_eq!(secret_hit.snippet, "[REDACTED]");
        let serialized = serde_json::to_string(&secret_hit).unwrap();
        assert!(!serialized.contains("secretbodytoken"), "{serialized}");
        assert!(serialized.contains("[REDACTED]"), "{serialized}");
        // Public hit is untouched for non-owners.
        let public_hit = hits.iter().find(|h| h.entry.slug == "public-note").unwrap();
        assert_ne!(public_hit.snippet, "[REDACTED]");

        // Owner sees full sensitive hit.
        let (owner_hits, owner_total) =
            search_state_for_hub(&store, &entries, "zephyr", None, None, 10, true);
        assert_eq!(owner_total, 2);
        let owner_secret = owner_hits
            .iter()
            .find(|h| h.entry.slug == "secret-note")
            .unwrap();
        assert_ne!(owner_secret.snippet, "[REDACTED]");
        assert!(
            serde_json::to_string(owner_secret)
                .unwrap()
                .contains("secretbodytoken")
        );

        // Limit 0 returns no hits but keeps the full ranked count.
        let (none, total_zero) =
            search_state_for_hub(&store, &entries, "zephyr", None, None, 0, true);
        assert!(none.is_empty());
        assert_eq!(total_zero, 2);

        // Truncation keeps total before the cap.
        let (one, total_one) =
            search_state_for_hub(&store, &entries, "zephyr", None, None, 1, true);
        assert_eq!(one.len(), 1);
        assert_eq!(total_one, 2);
    }

    #[test]
    fn hub_search_redacts_sensitive_handoff_lists_for_non_owner_only() {
        const SECRET_TOKENS: [&str; 4] = [
            "shippedsecrettoken",
            "inflightsecrettoken",
            "blockersecrettoken",
            "nextstepsecrettoken",
        ];
        let entry = sensitive_handoff_entry(10);
        let entries = vec![entry.clone()];
        let (_dir, store) = test_store(fl_store::BackendKind::Redb);

        // List path: redact_sensitive_entry clears all four handoff lists.
        let redacted = redact_sensitive_entry(entry.clone());
        let StatePayload::Handoff(h) = &redacted.payload else {
            panic!("expected handoff payload");
        };
        assert_eq!(h.summary, "[REDACTED]");
        assert_eq!(h.notes.as_deref(), Some("[REDACTED]"));
        assert!(h.shipped.is_empty() && h.in_flight.is_empty());
        assert!(h.blockers.is_empty() && h.next_steps.is_empty());
        let serialized_entry = serde_json::to_string(&redacted).unwrap();
        for token in SECRET_TOKENS {
            assert!(!serialized_entry.contains(token), "{serialized_entry}");
        }

        // Search path: non-owner hit leaks no list-only token.
        let (hits, total) = search_state_for_hub(&store, &entries, "zephyr", None, None, 10, false);
        assert_eq!(total, 1);
        let hit = &hits[0];
        assert_eq!(hit.snippet, "[REDACTED]");
        let StatePayload::Handoff(hit_h) = &hit.entry.payload else {
            panic!("expected handoff payload");
        };
        assert!(hit_h.shipped.is_empty() && hit_h.in_flight.is_empty());
        assert!(hit_h.blockers.is_empty() && hit_h.next_steps.is_empty());
        let serialized_hit = serde_json::to_string(hit).unwrap();
        for token in SECRET_TOKENS {
            assert!(!serialized_hit.contains(token), "{serialized_hit}");
        }

        // Owner still sees the list contents.
        let (owner_hits, _) =
            search_state_for_hub(&store, &entries, "zephyr", None, None, 10, true);
        let serialized_owner = serde_json::to_string(&owner_hits[0]).unwrap();
        for token in SECRET_TOKENS {
            assert!(serialized_owner.contains(token), "{serialized_owner}");
        }
    }

    /// A stored (uncompressed) ZIP holding one entry, enough for the office reader.
    fn tiny_zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut central = Vec::new();
        for (name, data) in entries {
            let off = out.len() as u32;
            out.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
            out.extend_from_slice(&[20, 0, 0, 0, 0, 0]);
            out.extend_from_slice(&[0; 8]);
            out.extend_from_slice(&(data.len() as u32).to_le_bytes());
            out.extend_from_slice(&(data.len() as u32).to_le_bytes());
            out.extend_from_slice(&(name.len() as u16).to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(name.as_bytes());
            out.extend_from_slice(data);
            central.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
            central.extend_from_slice(&[20, 0, 20, 0, 0, 0, 0, 0]);
            central.extend_from_slice(&[0; 8]);
            central.extend_from_slice(&(data.len() as u32).to_le_bytes());
            central.extend_from_slice(&(data.len() as u32).to_le_bytes());
            central.extend_from_slice(&(name.len() as u16).to_le_bytes());
            central.extend_from_slice(&[0; 12]);
            central.extend_from_slice(&off.to_le_bytes());
            central.extend_from_slice(name.as_bytes());
        }
        let cd_off = out.len() as u32;
        out.extend_from_slice(&central);
        out.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
        out.extend_from_slice(&[0; 4]);
        out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        out.extend_from_slice(&(central.len() as u32).to_le_bytes());
        out.extend_from_slice(&cd_off.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out
    }

    #[test]
    fn artifact_versions_and_office_preview_endpoints_serve_vetted_paths_only() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let repo_root = tmp.path().join("repo");
        let home_dir = tmp.path().join("home");
        fs::create_dir_all(&repo_root).unwrap();
        fs::create_dir_all(&home_dir).unwrap();
        let cfg = crate::HubServerConfig {
            store_path: tmp.path().join("store.redb"),
            repo_root: repo_root.clone(),
            owner_token: Some("owner-test-tok".to_string()),
            home_override: Some(home_dir),
            ..crate::HubServerConfig::default()
        };
        let state = HubState::new(cfg);
        let get = |target: &str| -> HttpResponse {
            let mut req = HttpRequest::new("GET", target);
            req.headers.insert(
                "authorization".to_string(),
                "Bearer owner-test-tok".to_string(),
            );
            handle_http_request(&state, &req)
        };
        let json_of = |r: &HttpResponse| -> Value { serde_json::from_slice(&r.body).unwrap() };
        let enc = |p: &Path| percent_encode_query_value(&p.display().to_string());

        // Office preview.
        let docx = repo_root.join("brief.docx");
        let body = br#"<w:document><w:body><w:p><w:pPr><w:pStyle w:val="Heading2"/></w:pPr><w:r><w:t>Hi</w:t></w:r></w:p></w:body></w:document>"#;
        fs::write(&docx, tiny_zip(&[("word/document.xml", body)])).unwrap();
        let r = get(&format!(
            "/api/v1/artifacts/office-preview?path={}",
            enc(&docx)
        ));
        assert_eq!(r.status, 200);
        let v = json_of(&r);
        assert_eq!(v["ok"], true);
        assert_eq!(v["ext"], "docx");
        assert_eq!(
            v["preview"]["blocks"][0],
            json!({"type":"heading","level":2,"text":"Hi"})
        );
        // Not an office extension, a corrupt file, a missing file, a forbidden path.
        let md = repo_root.join("note.md");
        fs::write(&md, "# n").unwrap();
        let r = get(&format!(
            "/api/v1/artifacts/office-preview?path={}",
            enc(&md)
        ));
        assert_eq!(r.status, 400);
        let bad = repo_root.join("bad.xlsx");
        fs::write(&bad, "this is not a zip file at all").unwrap();
        let r = get(&format!(
            "/api/v1/artifacts/office-preview?path={}",
            enc(&bad)
        ));
        assert_eq!(r.status, 422);
        let r = get(&format!(
            "/api/v1/artifacts/office-preview?path={}",
            enc(&repo_root.join("nope.docx"))
        ));
        assert_eq!(r.status, 404);
        let env = repo_root.join(".env");
        fs::write(&env, "T=1").unwrap();
        let r = get(&format!(
            "/api/v1/artifacts/office-preview?path={}",
            enc(&env)
        ));
        assert_eq!(r.status, 403);
        assert_eq!(get("/api/v1/artifacts/office-preview").status, 400);

        // Version history: first request registers and records v1.
        let r = get(&format!("/api/v1/artifacts/versions?path={}", enc(&md)));
        assert_eq!(r.status, 200);
        let v = json_of(&r);
        assert_eq!(v["ok"], true);
        assert_eq!(v["versions"].as_array().unwrap().len(), 1);
        assert_eq!(v["versions"][0]["version"], 1);
        assert_eq!(v["versions"][0]["is_current"], true);
        assert_eq!(v["versions"][0]["size_bytes"], 3);
        assert_eq!(v["versions"][0]["sha256"].as_str().unwrap().len(), 64);
        // Unchanged: still one. Changed: two, and only the newest is current.
        let r = get(&format!("/api/v1/artifacts/versions?path={}", enc(&md)));
        assert_eq!(json_of(&r)["versions"].as_array().unwrap().len(), 1);
        fs::write(&md, "# new text").unwrap();
        let r = get(&format!("/api/v1/artifacts/versions?path={}", enc(&md)));
        let v = json_of(&r);
        let rows = v["versions"].as_array().unwrap();
        assert_eq!(rows.len(), 2);
        assert_eq!(
            (rows[0]["is_current"].clone(), rows[1]["is_current"].clone()),
            (json!(false), json!(true))
        );
        assert_ne!(rows[0]["sha256"], rows[1]["sha256"]);

        // Raw content of each revision.
        let raw = |n: &str| {
            get(&format!(
                "/api/v1/artifacts/version-raw?path={}&version={n}",
                enc(&md)
            ))
        };
        let r = raw("1");
        assert_eq!(r.status, 200);
        assert_eq!(r.body, b"# n");
        assert_eq!(raw("2").body, b"# new text");
        assert_eq!(raw("3").status, 404);
        assert_eq!(raw("0").status, 400);
        assert_eq!(raw("abc").status, 400);
        assert_eq!(
            get(&format!("/api/v1/artifacts/version-raw?path={}", enc(&md))).status,
            400
        );
        // Path vetting applies to both endpoints.
        for ep in ["versions", "version-raw"] {
            let r = get(&format!(
                "/api/v1/artifacts/{ep}?path={}&version=1",
                enc(&env)
            ));
            assert_eq!(r.status, 403, "{ep}");
            let r = get(&format!(
                "/api/v1/artifacts/{ep}?path=%2Fetc%2Fpasswd&version=1"
            ));
            assert_eq!(r.status, 403, "{ep}");
        }
        // A listed-but-never-recorded path has no revision to serve.
        let other = repo_root.join("other.md");
        fs::write(&other, "o").unwrap();
        assert_eq!(
            get(&format!(
                "/api/v1/artifacts/version-raw?path={}&version=1",
                enc(&other)
            ))
            .status,
            404
        );
        // Both need authentication.
        let unauth = HttpRequest::new(
            "GET",
            format!("/api/v1/artifacts/versions?path={}", enc(&md)),
        );
        assert_ne!(handle_http_request(&state, &unauth).status, 200);
    }

    #[test]
    fn the_versions_route_registers_only_kept_types_and_stops_at_the_registry_cap() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let repo_root = tmp.path().join("repo");
        let home_dir = tmp.path().join("home");
        fs::create_dir_all(&repo_root).unwrap();
        fs::create_dir_all(&home_dir).unwrap();
        let cfg = crate::HubServerConfig {
            store_path: tmp.path().join("store.redb"),
            repo_root: repo_root.clone(),
            owner_token: Some("owner-test-tok".to_string()),
            home_override: Some(home_dir),
            ..crate::HubServerConfig::default()
        };
        let state = HubState::new(cfg);
        let get = |p: &Path| -> HttpResponse {
            let target = format!(
                "/api/v1/artifacts/versions?path={}",
                percent_encode_query_value(&p.display().to_string())
            );
            let mut req = HttpRequest::new("GET", target);
            req.headers.insert(
                "authorization".to_string(),
                "Bearer owner-test-tok".to_string(),
            );
            handle_http_request(&state, &req)
        };
        let root = artifacts_root(&state);
        let entries = || artifacts::with_registry(&root, |reg| reg.entries.len());

        // A type the store does not keep is refused and leaves no registry entry.
        let code = repo_root.join("main.rs");
        fs::write(&code, "fn main() {}").unwrap();
        assert_eq!(get(&code).status, 415);
        assert_eq!(entries(), 0);

        // A kept type registers.
        let md = repo_root.join("note.md");
        fs::write(&md, "# n").unwrap();
        assert_eq!(get(&md).status, 200);
        assert_eq!(entries(), 1);

        // With the registry full, a new file is refused and nothing is added; a registered one
        // still answers.
        artifacts::with_registry(&root, |reg| {
            for i in 0..artifacts::MAX_REGISTRY_ENTRIES {
                let mut e = artifact_entry(Path::new(&format!("/gone/{i}.md")), 1, None);
                e.status = artifacts::STATUS_ARCHIVED.to_string();
                reg.entries.push(e);
            }
        });
        let full = entries();
        let other = repo_root.join("other.md");
        fs::write(&other, "o").unwrap();
        assert_eq!(get(&other).status, 507);
        assert_eq!(entries(), full);
        assert_eq!(get(&md).status, 200);
    }

    #[test]
    fn artifact_preview_serves_allowed_files_and_rejects_sensitive_or_outside_paths() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let repo_root = tmp.path().join("repo");
        let home_dir = tmp.path().join("home");
        let brain_dir = home_dir.join(".gemini/antigravity-cli/brain/conv-1");
        fs::create_dir_all(&repo_root).unwrap();
        fs::create_dir_all(&brain_dir).unwrap();

        let md_path = repo_root.join("spec.md");
        fs::write(
            &md_path,
            "# Tactical Spec\n\n```mermaid\ngraph TD\n  A-->B\n```\n",
        )
        .unwrap();

        let brain_svg = brain_dir.join("diagram.svg");
        fs::write(&brain_svg, "<svg viewBox=\"0 0 10 10\"></svg>").unwrap();

        let html_code = repo_root.join("page.html");
        fs::write(&html_code, "<html><script>alert(1)</script></html>").unwrap();

        // Sensitive paths inside repo_root that must be rejected with 403.
        let git_config = repo_root.join(".git/config");
        fs::create_dir_all(git_config.parent().unwrap()).unwrap();
        fs::write(&git_config, "[core]\n").unwrap();

        let secrets_file = repo_root.join("secrets/api_key.txt");
        fs::create_dir_all(secrets_file.parent().unwrap()).unwrap();
        fs::write(&secrets_file, "TOP_SECRET").unwrap();

        let env_file = repo_root.join(".env");
        fs::write(&env_file, "TOKEN=123").unwrap();

        let vault_file = repo_root.join(".fl/gate/vault.enc");
        fs::create_dir_all(vault_file.parent().unwrap()).unwrap();
        fs::write(&vault_file, "ENC").unwrap();

        let gate_audit = repo_root.join("gate-audit.jsonl");
        fs::write(&gate_audit, "{}").unwrap();

        let redb_file = repo_root.join("store.redb");
        fs::write(&redb_file, "REDB").unwrap();

        let outside_file = tmp.path().join("outside.txt");
        fs::write(&outside_file, "outside root").unwrap();

        let cfg = crate::HubServerConfig {
            store_path: tmp.path().join("store.redb"),
            repo_root: repo_root.clone(),
            owner_token: Some("owner-test-tok".to_string()),
            home_override: Some(home_dir),
            ..crate::HubServerConfig::default()
        };
        let state = HubState::new(cfg);

        let authed_get = |target: &str| -> HttpResponse {
            let mut req = HttpRequest::new("GET", target);
            req.headers.insert(
                "authorization".to_string(),
                "Bearer owner-test-tok".to_string(),
            );
            handle_http_request(&state, &req)
        };

        // 1. JSON preview of Markdown file inside repo_root.
        let enc_md = percent_encode_query_value(&md_path.display().to_string());
        let resp = authed_get(&format!("/api/v1/artifacts/preview?path={enc_md}"));
        assert_eq!(resp.status, 200);
        let body: Value = serde_json::from_slice(&resp.body).unwrap();
        assert_eq!(body["name"], "spec.md");
        assert_eq!(body["kind"], "markdown");
        assert!(
            body["content"]
                .as_str()
                .unwrap_or_default()
                .contains("# Tactical Spec")
        );
        assert!(
            body["download_url"]
                .as_str()
                .unwrap_or_default()
                .contains("download=1")
        );

        // 2. Download mode sets Content-Disposition: attachment and CSP header.
        let dl_resp = authed_get(&format!(
            "/api/v1/artifacts/preview?path={enc_md}&download=1"
        ));
        assert_eq!(dl_resp.status, 200);
        let disp = dl_resp
            .headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("Content-Disposition"))
            .map(|(_, v)| v.as_str())
            .unwrap_or("");
        assert!(
            disp.starts_with("attachment; filename=\"spec.md\""),
            "{disp}"
        );
        let csp = dl_resp
            .headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("Content-Security-Policy"))
            .map(|(_, v)| v.as_str())
            .unwrap_or("");
        assert_eq!(csp, "script-src 'none'; object-src 'none'");

        // 2b. Code files (.html) serve with text/plain; charset=utf-8 in raw mode.
        let enc_html = percent_encode_query_value(&html_code.display().to_string());
        let html_raw = authed_get(&format!(
            "/api/v1/artifacts/preview?path={enc_html}&mode=raw"
        ));
        assert_eq!(html_raw.status, 200);
        assert_eq!(html_raw.content_type, "text/plain; charset=utf-8");

        // 3. Brain artifact directory file is allowed.
        let enc_svg = percent_encode_query_value(&brain_svg.display().to_string());
        let svg_resp = authed_get(&format!("/api/v1/artifacts/preview?path={enc_svg}"));
        assert_eq!(svg_resp.status, 200);
        let svg_body: Value = serde_json::from_slice(&svg_resp.body).unwrap();
        assert_eq!(svg_body["kind"], "svg");

        let list = authed_get("/api/v1/artifacts/list?session_id=conv-1");
        assert_eq!(list.status, 200);
        let list_body: Value = serde_json::from_slice(&list.body).unwrap();
        let artifacts = list_body["artifacts"].as_array().unwrap();
        let brain_path = fs::canonicalize(&brain_svg).unwrap().display().to_string();
        assert!(artifacts.iter().any(|item| item["path"] == brain_path));

        // 4. Reject sensitive paths (.git, secrets, .env, .fl/gate/vault.enc, gate-audit.jsonl, .redb) and outside files with 403.
        for forbidden in [
            &git_config,
            &secrets_file,
            &env_file,
            &vault_file,
            &gate_audit,
            &redb_file,
            &outside_file,
            Path::new("/etc/passwd"),
        ] {
            let enc = percent_encode_query_value(&forbidden.display().to_string());
            let r = authed_get(&format!("/api/v1/artifacts/preview?path={enc}"));
            assert_eq!(
                r.status,
                403,
                "expected 403 for forbidden path {}, got {}",
                forbidden.display(),
                r.status
            );
        }
    }
    #[test]
    fn prerequisite_refusal_http_response_has_named_code_and_detail() {
        let response = lifecycle_error_response(&LifecycleError::PrerequisiteUnavailable {
            code: "codex_app_server_unavailable".into(),
            detail: "/private/control.sock: NotFound".into(),
        });
        assert_eq!(response.status, 409);
        let body = response.json_value().unwrap();
        assert_eq!(body["code"], "codex_app_server_unavailable");
        assert_eq!(body["detail"], "/private/control.sock: NotFound");
        assert!(
            body["error"]
                .as_str()
                .unwrap()
                .contains("clean systemd user unit")
        );
    }

    // CI only: isolated store response contract consumed by FerroDeck (#577).
    #[test]
    fn hosted_sessions_http_response_preserves_launch_prerequisite_fields() {
        let (_tmp, state) = roles_test_state();
        let record: lifecycle::HostedSessionRecord = serde_json::from_value(json!({
            "session_id":"codex:ada", "persona":"ada", "project":"ferroloop", "role":"assistant",
            "vendor":"codex", "model":null, "node_id":"ai-lab-0", "hosted":true, "status":"stopped",
            "stop_reason":"prerequisite_unavailable", "launch_prerequisite_detail":"/private/control.sock: NotFound",
            "restart_policy":"on-failure", "restart_count":0, "tmux_target":null, "cwd":null,
            "hydration_dispatched":false, "created_at_ms":1, "updated_at_ms":1, "decommission_prepared_at_ms":null
        })).unwrap();
        {
            let store = state.open_store().unwrap();
            lifecycle::persist_hosted_session(&*store, &record, "test").unwrap();
        }
        let target = "/api/v1/hosted-sessions";
        let (status, json) = roles_call(&state, "GET", target, "owner-test-tok", None);
        assert_eq!(status, 200);
        assert!(json["sessions"][0].get("recovery_attention").is_none());
        assert_eq!(
            json["sessions"][0]["stop_reason"],
            "prerequisite_unavailable"
        );
        assert_eq!(
            json["sessions"][0]["launch_prerequisite_detail"],
            "/private/control.sock: NotFound"
        );
    }

    #[test]
    fn discovery_exposes_the_registered_route_for_a_fresh_hosted_launch() {
        use fl_wire::identity::{RegisterRouteCheckArgs, RouteTable, VendorRoute};

        let (_tmp, state) = roles_test_state();
        let generation = lifecycle::next_hydration_generation();
        let record: lifecycle::HostedSessionRecord = serde_json::from_value(json!({
            "session_id":"codex:ada", "persona":"ada", "project":"ferroloop", "role":"assistant",
            "vendor":"codex", "model":null, "node_id":"ai-lab-0", "hosted":true, "status":"running",
            "restart_policy":"on-failure", "restart_count":0, "tmux_target":null, "cwd":null,
            "hydration_dispatched":true, "hydration_generation":generation,
            "created_at_ms":1, "updated_at_ms":1, "decommission_prepared_at_ms":null
        }))
        .unwrap();
        lifecycle::persist_hosted_session(&*state.open_store().unwrap(), &record, "test").unwrap();
        let (_, hosted) = roles_call(
            &state,
            "GET",
            "/api/v1/hosted-sessions",
            "owner-test-tok",
            None,
        );
        assert!(hosted["sessions"][0].get("vendor_session_id").is_none());
        assert_eq!(hosted["sessions"][0]["hydration_generation"], generation);

        let route = |thread: &str| VendorRoute::Codex {
            thread_id: thread.into(),
            cwd: None,
        };
        let mut routes = RouteTable::default();
        routes
            .register_route_checked(RegisterRouteCheckArgs {
                persona: "ada".into(),
                route: route("native-hosted"),
                at: stamp::now(),
                explicit: true,
                replace: true,
                hosted_id: Some(record.session_id.clone()),
                hydration_generation: Some(generation.clone()),
                hosted_session_verified: true,
                unverified_process: false,
                allow_host_probes: false,
                incumbent_dead_override: None,
            })
            .unwrap();
        routes.upsert_explicit("outside", route("native-external"), stamp::now());
        let path = crate::discovery::route_table_path(state.config.home_override.as_deref());
        routes.save(path.as_deref()).unwrap();

        let (status, body) = roles_call(&state, "GET", "/api/v1/sessions", "owner-test-tok", None);
        assert_eq!(status, 200);
        let sessions = body["sessions"].as_array().unwrap();
        let session = |id: &str| sessions.iter().find(|session| session["id"] == id).unwrap();
        assert_eq!(
            session("native-hosted")["hosted_launch"],
            json!({ "session_id": record.session_id, "hydration_generation": generation })
        );
        assert!(session("native-external").get("hosted_launch").is_none());
    }

    #[test]
    fn hosted_sessions_http_recovery_attention_is_owner_only() {
        let (_tmp, state) = roles_test_state();
        let record: lifecycle::HostedSessionRecord = serde_json::from_value(json!({
            "session_id":"codex:ada", "persona":"ada", "project":"ferroloop", "role":"assistant",
            "vendor":"codex", "model":null, "node_id":"ai-lab-0", "hosted":true, "status":"stopped",
            "stop_reason":"crash_loop", "restart_policy":"on-failure", "restart_count":0,
            "tmux_target":null, "cwd":null, "hydration_dispatched":false, "created_at_ms":1,
            "updated_at_ms":1, "decommission_prepared_at_ms":null
        }))
        .unwrap();
        {
            let store = state.open_store().unwrap();
            lifecycle::persist_hosted_session(&*store, &record, "test").unwrap();
            store
                .upsert_state(UpsertStateArgs {
                    scope: StateScope::Workspace,
                    slug: lifecycle::hosted_respawn_state_slug(&record.session_id),
                    sensitivity: SensitivityPatch::SetSensitive,
                    payload: StatePayload::Runtime(RuntimeEntry {
                        value: json!({"recovery_attention": "exhausted", "recovery_attempts": 6}),
                        merge_mode: MergeMode::LastWriter,
                    }),
                    at: stamp::now(),
                    by: "test".into(),
                })
                .unwrap();
        }

        let target = "/api/v1/hosted-sessions";
        let (status, peer) = roles_call(&state, "GET", target, "peer-test-tok", None);
        assert_eq!(status, 200);
        assert_eq!(peer["sessions"], json!([record]));
        let (status, mut owner) = roles_call(&state, "GET", target, "owner-test-tok", None);
        assert_eq!(status, 200);
        let session = owner["sessions"][0].as_object_mut().unwrap();
        assert_eq!(
            session.remove("recovery_attention"),
            Some(json!("exhausted"))
        );
        assert_eq!(owner, peer);
    }

    #[test]
    fn native_menu_requires_owner_and_exact_generation_before_host_access() {
        let (_tmp, state) = roles_test_state();
        let path = "/api/v1/hosted-sessions/codex%3Aada/native-menu";
        for method in ["GET", "POST"] {
            let request = HttpRequest::new(method, path);
            assert_eq!(handle_http_request(&state, &request).status, 401);
            let peer = request
                .clone()
                .with_header("authorization", "Bearer peer-test-tok")
                .with_header("x-fl-agent", "owner");
            let response = handle_http_request(&state, &peer);
            assert_eq!(response.status, 403);
            assert!(
                response
                    .headers
                    .contains(&("Cache-Control".into(), "no-store".into()))
            );
            let owner = request.with_header("authorization", "Bearer owner-test-tok");
            assert_eq!(handle_http_request(&state, &owner).status, 400);
        }
        let generation = lifecycle::next_hydration_generation();
        let read = HttpRequest::new("GET", format!("{path}?generation={generation}"))
            .with_header("authorization", "Bearer owner-test-tok");
        assert_eq!(handle_http_request(&state, &read).status, 409);
        let post =
            HttpRequest::new("POST", path).with_header("authorization", "Bearer owner-test-tok");
        let mut body =
            json!({"generation": generation, "view_id": uuid::Uuid::now_v7(), "action":"confirm"});
        assert_eq!(
            handle_http_request(&state, &post.clone().with_json_body(&body)).status,
            409
        );
        body["action"] = json!("yes_to_all");
        assert_eq!(
            handle_http_request(&state, &post.clone().with_json_body(&body)).status,
            400
        );
        body["action"] = json!("confirm");
        body["bytes"] = json!([13]);
        assert_eq!(
            handle_http_request(&state, &post.with_json_body(&body)).status,
            400
        );
    }

    #[test]
    fn hosted_recovery_evidence_http_requires_owner_and_active_exact_incident() {
        let (_tmp, state) = roles_test_state();
        let mut record: lifecycle::HostedSessionRecord = serde_json::from_value(json!({
            "session_id":"codex:ada", "persona":"ada", "project":"ferroloop", "role":"assistant",
            "vendor":"codex", "model":null, "node_id":"ai-lab-0", "hosted":true, "status":"stopped",
            "stop_reason":"crash_loop", "restart_policy":"on-failure", "restart_count":0,
            "tmux_target":null, "cwd":null, "hydration_dispatched":false, "created_at_ms":1,
            "updated_at_ms":1
        }))
        .unwrap();
        let slug = lifecycle::hosted_respawn_state_slug(&record.session_id);
        let seed = |value| {
            state
                .open_store()
                .unwrap()
                .upsert_state(UpsertStateArgs {
                    scope: StateScope::Workspace,
                    slug: slug.clone(),
                    sensitivity: SensitivityPatch::SetSensitive,
                    payload: StatePayload::Runtime(RuntimeEntry {
                        value,
                        merge_mode: MergeMode::LastWriter,
                    }),
                    at: stamp::now(),
                    by: "test".into(),
                })
                .unwrap();
        };
        lifecycle::persist_hosted_session(&*state.open_store().unwrap(), &record, "test").unwrap();
        let stream = json!({ "host": "00000000000000000000000000000000", "session": "Ada.codex", "epoch": 5 });
        let tail = "private vendor diagnostic\nsecond line";
        let mut respawn = json!({
            "recovery_attention": "exhausted",
            "exit_evidence": { "exits": [{
                "stream": stream,
                "attempt": "Baseline",
                "observed_at_ms": 20,
                "evidence": {
                    "stream": stream,
                    "exit": { "code": 1, "signal": null },
                    "started_at_ms": 10,
                    "captured_at_ms": 20,
                    "terminal_tail": tail,
                },
            }] },
        });
        seed(respawn.clone());

        let target = "/api/v1/hosted-sessions/codex%3Aada/recovery-evidence";
        let request = HttpRequest::new("GET", target);
        assert_eq!(handle_http_request(&state, &request).status, 401);
        let peer = handle_http_request(
            &state,
            &request
                .clone()
                .with_header("authorization", "Bearer peer-test-tok")
                .with_header("x-fl-agent", "owner"),
        );
        assert_eq!(peer.status, 403);
        assert!(!String::from_utf8_lossy(&peer.body).contains("private vendor diagnostic"));

        let owner = request.with_header("authorization", "Bearer owner-test-tok");
        let response = handle_http_request(&state, &owner);
        assert_eq!(response.status, 200);
        assert!(
            response
                .headers
                .contains(&("Cache-Control".into(), "no-store".into()))
        );
        assert_eq!(
            response.json_value().unwrap(),
            json!({
                "session_id": "codex:ada",
                "evidence": {
                    "started_at_ms": 10, "captured_at_ms": 20, "exit_code": 1,
                    "signal": null, "terminal_tail": tail,
                },
            })
        );
        let (status, list) = roles_call(
            &state,
            "GET",
            "/api/v1/hosted-sessions",
            "owner-test-tok",
            None,
        );
        assert_eq!(status, 200);
        assert_eq!(list["sessions"][0]["recovery_attention"], "exhausted");
        assert!(!list.to_string().contains("private vendor diagnostic"));
        for alias in ["ada", "Codex%3Aada", "%20codex%3Aada"] {
            let (status, _) = roles_call(
                &state,
                "GET",
                &format!("/api/v1/hosted-sessions/{alias}/recovery-evidence"),
                "owner-test-tok",
                None,
            );
            assert_eq!(status, 404, "alias {alias} resolved to a private incident");
        }

        respawn["exit_evidence"]["exits"][0]["evidence"]["terminal_tail"] =
            json!("x".repeat(fl_host_proto::MAX_HOSTED_EXIT_TAIL_BYTES + 1));
        seed(respawn);
        assert_eq!(handle_http_request(&state, &owner).status, 500);

        seed(json!({ "recovery_attention": "exhausted" }));
        let response = handle_http_request(&state, &owner);
        assert_eq!(response.status, 200);
        assert_eq!(response.json_value().unwrap()["evidence"], Value::Null);
        record.status = lifecycle::STATUS_DECOMMISSIONED.into();
        lifecycle::persist_hosted_session(&*state.open_store().unwrap(), &record, "test").unwrap();
        assert_eq!(handle_http_request(&state, &owner).status, 404);
    }
}

#[cfg(test)]
mod council_guidance_tests {
    use super::*;
    use crate::HubServerConfig;
    use fl_core::agent::RegisterAgentArgs;
    use std::os::unix::fs::PermissionsExt;
    use std::sync::Arc;
    use tempfile::TempDir;

    #[test]
    fn hydration_provenance_does_not_change_the_runtime_workspace_hint() {
        let tmp = TempDir::new().unwrap();
        let repo = tmp.path().join("checkout");
        std::fs::create_dir(&repo).unwrap();
        std::fs::create_dir(tmp.path().join(".agents")).unwrap();
        std::fs::write(
            tmp.path().join(".agents/AGENTS.md"),
            "not a proven workspace",
        )
        .unwrap();
        let state = HubState::new(HubServerConfig {
            store_path: tmp.path().join("store.redb"),
            repo_root: repo.clone(),
            home_override: Some(tmp.path().into()),
            ..HubServerConfig::default()
        });
        let env = lifecycle_env(&state);
        assert_eq!(
            env.workspace_root,
            Some(tmp.path()),
            "preserve the pre-existing launch hint"
        );
        let result = lifecycle::registered_role_prompt(
            &fl_core::MemStore::default(),
            &env,
            Some(&repo),
            "Ada",
            "ferroloop",
            &AgentRole::Assistant,
        )
        .unwrap();
        assert!(
            result
                .warnings
                .iter()
                .any(|w| w.contains("workspace AGENTS.md unavailable"))
        );
        assert!(!result.text.contains(&format!(
            "Read `{}`",
            tmp.path().join(".agents/AGENTS.md").display()
        )));
    }

    #[test]
    fn hydration_reforge_optional_session_failure_warns_but_authority_failures_remain_errors() {
        use fl_core::store::AgentRegistry;
        let store = fl_core::MemStore::default();
        let agent = store
            .register_agent(RegisterAgentArgs {
                display_name: "Ada".into(),
                email: None,
                project: "ferroloop".into(),
                role: AgentRole::Assistant,
                extra_areas: vec![],
                create_area: true,
                replace: false,
                at: stamp::now(),
                by: "owner".into(),
            })
            .unwrap();
        let authority = prepare_reforge_authority(&store, agent.clone()).unwrap();
        let snapshot = snapshot_reforge_context(&store, authority, Ok(Vec::new()), || {
            Err(LifecycleError::Store("PRIVATE backend details".into()))
        });
        assert!(snapshot.hosted.is_none());
        assert_eq!(snapshot.warnings.len(), 1);
        assert!(snapshot.warnings[0].contains("hosted-session context unavailable"));
        assert!(!snapshot.warnings[0].contains("PRIVATE"));
        let tmp = TempDir::new().unwrap();
        let state = HubState::new(HubServerConfig {
            store_path: tmp.path().join("store.redb"),
            repo_root: tmp.path().into(),
            home_override: Some(tmp.path().into()),
            ..HubServerConfig::default()
        });
        crate::hydration::WARNING_LOG.with_borrow_mut(Vec::clear);
        let prompt = contextual_reforge_prompt(&state, snapshot, false).unwrap();
        assert!(prompt.contains("--project ferroloop --role assistant"));
        let logs = crate::hydration::WARNING_LOG.with_borrow(Clone::clone);
        assert!(logs.iter().any(|line| {
            line.contains("persona=ada session=ada: hosted-session context unavailable")
        }));
        assert!(!logs.iter().any(|line| line.contains("PRIVATE")));
        let mut invalid = agent.clone();
        invalid.role = AgentRole::Custom("../invalid".into());
        assert!(prepare_reforge_authority(&store, invalid).is_err());
        let mut catalog = agent;
        catalog.role = AgentRole::Custom("council-chair".into());
        store
            .upsert_state(UpsertStateArgs {
                scope: StateScope::Workspace,
                slug: "role-council-chair".into(),
                sensitivity: SensitivityPatch::Inherit,
                payload: StatePayload::Runtime(RuntimeEntry {
                    value: json!({"invalid":"guidance"}),
                    merge_mode: fl_core::state::MergeMode::LastWriter,
                }),
                at: stamp::now(),
                by: "owner".into(),
            })
            .unwrap();
        assert!(prepare_reforge_authority(&store, catalog).is_err());
    }

    fn register_reforge_agent(state: &HubState, project: &str, role: AgentRole) {
        state
            .open_store()
            .unwrap()
            .register_agent(RegisterAgentArgs {
                display_name: "Ada".into(),
                email: None,
                project: project.into(),
                role,
                extra_areas: vec![],
                create_area: true,
                replace: true,
                at: stamp::now(),
                by: "owner".into(),
            })
            .unwrap();
    }

    #[test]
    fn hydration_hub_workspace_root_guides_a_pathless_child() {
        use fl_core::agent::AreaRecord;

        let tmp = TempDir::new().unwrap();
        let root = tmp.path().canonicalize().unwrap();
        let parent = root.join(".agents/projects/portfolio");
        std::fs::create_dir_all(&parent).unwrap();
        std::fs::create_dir(root.join("Notes")).unwrap();
        let file = parent.join("AGENTS.md");
        std::fs::write(&file, "private parent contents").unwrap();
        let state = HubState::new(HubServerConfig {
            store_path: root.join("store.redb"),
            repo_root: root.clone(),
            home_override: Some(root.clone()),
            owner_token: Some("owner-test-tok".into()),
            ..HubServerConfig::default()
        });
        {
            let store = state.open_store().unwrap();
            store
                .upsert_area(
                    AreaRecord::new("portfolio", None, "parent", stamp::now(), "owner").unwrap(),
                )
                .unwrap();
            let mut child =
                AreaRecord::new("child-project", None, "child", stamp::now(), "owner").unwrap();
            child.parent = Some("portfolio".into());
            store.upsert_area(child).unwrap();
        }
        let post = |target, body: &Value| {
            let request = HttpRequest::new("POST", target)
                .with_header("Authorization", "Bearer owner-test-tok")
                .with_json_body(body);
            let response = handle_http_request(&state, &request);
            let body = response.json_value().unwrap();
            assert_eq!(response.status, 200, "{body}");
            body
        };
        let started = post(
            "/api/v1/sessions/spin-up",
            &json!({
                "persona": "ada", "project": "child-project", "role": "assistant", "vendor": "claude"
            }),
        );
        let restarted = post("/api/v1/hosted-sessions/claude%3Aada/restart", &json!({}));
        assert_eq!(restarted["cwd"].as_str(), root.to_str());
        assert_eq!(lifecycle_env(&state).workspace_root, root.parent());
        let reforged =
            build_reforge_prompt_with_hydrate(&state, "ada", || Some("EXTERNAL PROMPT".into()))
                .unwrap();
        let read = format!("Read `{}`.", file.display());
        for (operation, prompt) in [
            ("spin-up", started["prompt"].as_str().unwrap()),
            ("restart", restarted["prompt"].as_str().unwrap()),
            ("reforge", reforged.as_str()),
        ] {
            assert!(prompt.contains(&read), "{operation}: {prompt}");
            assert!(!prompt.contains("private parent contents"));
        }
    }

    #[test]
    fn owner_restart_requires_exclusive_registry_authority_before_changing_generation() {
        let tmp = TempDir::new().unwrap();
        let root = tmp.path().canonicalize().unwrap();
        let state = HubState::new(HubServerConfig {
            store_path: root.join("store.redb"),
            repo_root: root.clone(),
            home_override: Some(root),
            owner_token: Some("owner-test-tok".into()),
            ..HubServerConfig::default()
        });
        let post = |target, body: &Value| {
            handle_http_request(
                &state,
                &HttpRequest::new("POST", target)
                    .with_header("Authorization", "Bearer owner-test-tok")
                    .with_json_body(body),
            )
        };
        let started = post(
            "/api/v1/sessions/spin-up",
            &json!({
                "persona": "ada", "project": "ferroloop", "role": "assistant", "vendor": "claude"
            }),
        );
        assert_eq!(started.status, 200);
        let (guard, before) = {
            let store = state.open_store().unwrap();
            let guard =
                lifecycle::protect_registry_assignments(&store, lifecycle::Caller::Local).unwrap();
            let before = lifecycle::find_hosted_session(&*store, &["claude:ada"])
                .unwrap()
                .unwrap();
            (guard, before)
        };
        let restart = "/api/v1/hosted-sessions/claude%3Aada/restart";
        assert_eq!(post(restart, &json!({})).status, 409);
        let after = lifecycle::find_hosted_session(&*state.open_store().unwrap(), &["claude:ada"])
            .unwrap()
            .unwrap();
        assert_eq!(after.hydration_generation, before.hydration_generation);
        assert_eq!(after.restart_count, before.restart_count);
        drop(guard);
        assert_eq!(post(restart, &json!({})).status, 200);
    }

    #[test]
    fn hydration_reforge_success_skips_optional_context_reads() {
        let tmp = TempDir::new().unwrap();
        let state = HubState::new(HubServerConfig {
            store_path: tmp.path().join("store.redb"),
            repo_root: tmp.path().into(),
            home_override: Some(tmp.path().into()),
            ..HubServerConfig::default()
        });
        register_reforge_agent(&state, "ferroloop", AgentRole::Assistant);
        let reads = std::rc::Rc::new(std::cell::Cell::new(0));
        let observed = reads.clone();
        REFORGE_CONTEXT_READ_HOOK.with_borrow_mut(|hook| {
            *hook = Some(Box::new(move || observed.set(observed.get() + 1)));
        });
        let result = build_reforge_prompt_with_hydrate(&state, "ada", || {
            assert!(state.store_lock.try_lock().is_ok());
            Some("CURRENT EXTERNAL PROMPT".into())
        });
        REFORGE_CONTEXT_READ_HOOK.with_borrow_mut(|hook| *hook = None);
        assert_eq!(result.unwrap(), "CURRENT EXTERNAL PROMPT");
        assert_eq!(
            reads.get(),
            0,
            "successful hydrate must skip optional context reads"
        );
    }

    #[test]
    fn hydration_reforge_uses_local_ancestor_guidance_when_available() {
        use fl_core::agent::AreaRecord;
        let tmp = TempDir::new().unwrap();
        let root = tmp.path().canonicalize().unwrap();
        let repo = root.join("checkout");
        let parent = root.join(".agents/projects/kaggle");
        std::fs::create_dir_all(&parent).unwrap();
        std::fs::create_dir_all(root.join("Notes")).unwrap();
        std::fs::create_dir_all(&repo).unwrap();
        let file = parent.join("AGENTS.md");
        std::fs::write(&file, "private parent contents").unwrap();
        let state = HubState::new(HubServerConfig {
            store_path: root.join("store.redb"),
            repo_root: repo,
            home_override: Some(root),
            ..HubServerConfig::default()
        });
        register_reforge_agent(&state, "child-project", AgentRole::Assistant);
        {
            let store = state.open_store().unwrap();
            store
                .upsert_area(
                    AreaRecord::new("kaggle", None, "portfolio", stamp::now(), "owner").unwrap(),
                )
                .unwrap();
            let mut child = store.get_area("child-project").unwrap().unwrap();
            child.parent = Some("kaggle".into());
            store.upsert_area(child).unwrap();
        }
        let prompt = build_reforge_prompt_with_hydrate(&state, "ada", || {
            panic!("the legacy helper cannot supply the current inherited guidance")
        })
        .unwrap();
        assert!(prompt.contains(&format!("Read `{}`.", file.display())));
        assert!(!prompt.contains("private parent contents"));

        std::fs::remove_file(file).unwrap();
        let prompt =
            build_reforge_prompt_with_hydrate(&state, "ada", || Some("EXTERNAL PROMPT".into()))
                .unwrap();
        assert_eq!(prompt, "EXTERNAL PROMPT");
    }

    #[test]
    fn hydration_reforge_failed_or_blank_helper_refreshes_entire_snapshot() {
        use fl_core::store::Catalog;
        for helper_result in [None, Some(" \n\t".to_string())] {
            let tmp = TempDir::new().unwrap();
            let state = HubState::new(HubServerConfig {
                store_path: tmp.path().join("store.redb"),
                repo_root: tmp.path().join("unrelated-hub"),
                home_override: Some(tmp.path().into()),
                ..HubServerConfig::default()
            });
            register_reforge_agent(&state, "old-project", AgentRole::Assistant);
            let fresh_root = tmp.path().join("new-project");
            std::fs::create_dir(&fresh_root).unwrap();
            std::fs::write(fresh_root.join("AGENTS.md"), "fresh project guidance").unwrap();
            let foreign_cwd = tmp.path().join("foreign");
            std::fs::create_dir(&foreign_cwd).unwrap();
            crate::hydration::WARNING_LOG.with_borrow_mut(Vec::clear);
            let prompt = build_reforge_prompt_with_hydrate(&state, "ada", || {
                register_reforge_agent(
                    &state,
                    "new-project",
                    AgentRole::Custom("council-chair".into()),
                );
                let store = state.open_store().unwrap();
                let mut role = fl_core::agent::get_role(&*store, "council-chair")
                    .unwrap()
                    .unwrap();
                role.prompt_template = "FRESH CATALOG ADVICE".into();
                fl_core::agent::upsert_role(&*store, role).unwrap();
                store.add_project(fresh_root.to_str().unwrap()).unwrap();
                let hosted = serde_json::from_value(json!({
                    "session_id": "codex:ada", "persona": "ada", "project": "new-project",
                    "role": "council-chair", "vendor": "codex", "node_id": "test",
                    "hosted": true, "status": "running", "restart_policy": "never",
                    "restart_count": 0, "cwd": foreign_cwd, "hydration_dispatched": false,
                    "created_at_ms": 1, "updated_at_ms": 1
                }))
                .unwrap();
                lifecycle::persist_hosted_session(&*store, &hosted, "owner").unwrap();
                helper_result
            })
            .unwrap();
            assert!(prompt.contains("FRESH CATALOG ADVICE"), "{prompt}");
            assert!(
                prompt.contains("--project new-project --role custom:council-chair"),
                "{prompt}"
            );
            assert!(
                prompt.contains(fresh_root.join("AGENTS.md").to_str().unwrap()),
                "{prompt}"
            );
            assert!(!prompt.contains("old-project"), "{prompt}");
            let logs = crate::hydration::WARNING_LOG.with_borrow(Clone::clone);
            assert!(
                logs.iter().any(|line| line.contains("session=codex:ada")
                    && line.contains("cwd is outside project")),
                "{logs:?}"
            );
        }
    }

    #[test]
    fn hydration_reforge_failed_or_blank_helper_revalidates_current_authority() {
        for helper_result in [None, Some("  ".to_string())] {
            for corruption in ["deleted", "corrupt"] {
                let tmp = TempDir::new().unwrap();
                let state = HubState::new(HubServerConfig {
                    store_path: tmp.path().join("store.redb"),
                    repo_root: tmp.path().into(),
                    home_override: Some(tmp.path().into()),
                    ..HubServerConfig::default()
                });
                register_reforge_agent(&state, "ferroloop", AgentRole::Assistant);
                let result = build_reforge_prompt_with_hydrate(&state, "ada", || {
                    register_reforge_agent(
                        &state,
                        "ferroloop",
                        AgentRole::Custom("council-chair".into()),
                    );
                    let store = state.open_store().unwrap();
                    if corruption == "deleted" {
                        fl_core::agent::delete_role(&*store, "council-chair").unwrap();
                    } else {
                        store
                            .upsert_state(UpsertStateArgs {
                                scope: StateScope::Workspace,
                                slug: "role-council-chair".into(),
                                sensitivity: SensitivityPatch::Inherit,
                                payload: StatePayload::Runtime(RuntimeEntry {
                                    value: json!({"invalid": "guidance"}),
                                    merge_mode: fl_core::state::MergeMode::LastWriter,
                                }),
                                at: stamp::now(),
                                by: "owner".into(),
                            })
                            .unwrap();
                    }
                    helper_result.clone()
                });
                let error = result.unwrap_err();
                assert_eq!(error.status(), 400, "{corruption}: {error}");
                assert!(error.to_string().contains("missing or deleted"));
                let error = build_reforge_prompt_with_hydrate(&state, "ada", || {
                    panic!("invalid authority must fail before the external helper")
                })
                .unwrap_err();
                assert_eq!(error.status(), 400, "{corruption}: {error}");
            }
        }
    }

    #[test]
    fn hydration_reforge_resolves_files_after_releasing_the_store_lock() {
        for role in [
            AgentRole::Assistant,
            AgentRole::Custom("council-chair".into()),
        ] {
            let tmp = TempDir::new().unwrap();
            let state = HubState::new(HubServerConfig {
                store_path: tmp.path().join("store.redb"),
                repo_root: tmp.path().join("unrelated-hub"),
                home_override: Some(tmp.path().into()),
                ..HubServerConfig::default()
            });
            state
                .open_store()
                .unwrap()
                .register_agent(RegisterAgentArgs {
                    display_name: "Ada".into(),
                    email: None,
                    project: "ferroloop".into(),
                    role,
                    extra_areas: vec![],
                    create_area: true,
                    replace: false,
                    at: stamp::now(),
                    by: "owner".into(),
                })
                .unwrap();
            let lock = state.store_lock.clone();
            let called = std::rc::Rc::new(std::cell::Cell::new(false));
            let observed = called.clone();
            crate::hydration::RESOLVE_HOOK.with_borrow_mut(|hook| {
                *hook = Some(Box::new(move || {
                    observed.set(true);
                    assert!(
                        lock.try_lock().is_ok(),
                        "filesystem resolution must not hold the store guard"
                    );
                }))
            });
            build_reforge_prompt_with_hydrate(&state, "ada", || None).unwrap();
            assert!(called.get());
        }
    }

    #[test]
    fn hydration_nonhosted_reforge_does_not_invent_an_unrelated_cwd() {
        let tmp = TempDir::new().unwrap();
        let root = tmp.path().join("registered");
        std::fs::create_dir(&root).unwrap();
        let config = tmp.path().join(".config/fl");
        std::fs::create_dir_all(&config).unwrap();
        std::fs::write(
            config.join("config.toml"),
            format!(
                "[[project]]\nname = 'ferroloop'\nroot = {:?}\n",
                root.to_str().unwrap()
            ),
        )
        .unwrap();
        let state = HubState::new(HubServerConfig {
            store_path: tmp.path().join("store.redb"),
            repo_root: tmp.path().join("unrelated-hub"),
            home_override: Some(tmp.path().into()),
            ..HubServerConfig::default()
        });
        state
            .open_store()
            .unwrap()
            .register_agent(RegisterAgentArgs {
                display_name: "Ada".into(),
                email: None,
                project: "ferroloop".into(),
                role: AgentRole::Assistant,
                extra_areas: vec![],
                create_area: true,
                replace: false,
                at: stamp::now(),
                by: "owner".into(),
            })
            .unwrap();
        crate::hydration::WARNING_LOG.with_borrow_mut(Vec::clear);
        build_reforge_prompt_with_hydrate(&state, "ada", || None).unwrap();
        let logs = crate::hydration::WARNING_LOG.with_borrow(Clone::clone);
        assert!(
            !logs
                .iter()
                .any(|line| line.contains("cwd is outside project")),
            "{logs:?}"
        );
    }

    #[test]
    fn hydration_external_override_runs_without_holding_the_store_lock() {
        let tmp = TempDir::new().unwrap();
        let state = HubState::new(HubServerConfig {
            store_path: tmp.path().join("store.redb"),
            repo_root: tmp.path().into(),
            home_override: Some(tmp.path().into()),
            ..HubServerConfig::default()
        });
        let prompt = build_reforge_prompt_with_hydrate(&state, "ada", || {
            assert!(
                state.store_lock.try_lock().is_ok(),
                "external hydrate must be free to read the store"
            );
            Some("AUTHORED OVERRIDE".into())
        })
        .unwrap();
        assert_eq!(prompt, "AUTHORED OVERRIDE");
    }

    #[test]
    fn catalog_chair_explicit_hydration_reads_edits_and_refuses_deleted_guidance() {
        let tmp = TempDir::new().unwrap();
        let state = HubState::new(HubServerConfig {
            store_path: tmp.path().join("store.redb"),
            repo_root: tmp.path().into(),
            home_override: Some(tmp.path().into()),
            ..HubServerConfig::default()
        });
        {
            let store = state.open_store().unwrap();
            store
                .register_agent(RegisterAgentArgs {
                    display_name: "Ada".into(),
                    email: None,
                    project: "ferroloop".into(),
                    role: AgentRole::Custom("council-chair".into()),
                    extra_areas: vec![],
                    create_area: true,
                    replace: false,
                    at: stamp::now(),
                    by: "owner".into(),
                })
                .unwrap();
            let mut chair = fl_core::agent::get_role(&*store, "council-chair")
                .unwrap()
                .unwrap();
            chair.prompt_template = "CURRENT EDITED CATALOG ADVICE".into();
            fl_core::agent::upsert_role(&*store, chair).unwrap();
        }
        let prompt = build_reforge_prompt(&state, "ada").unwrap();
        assert!(prompt.contains("CURRENT EDITED CATALOG ADVICE"));
        assert!(!prompt.contains("roles/council-chair.md"));
        fl_core::agent::delete_role(&*state.open_store().unwrap(), "council-chair").unwrap();
        let error = build_reforge_prompt(&state, "ada").unwrap_err();
        assert_eq!(error.status(), 400);
        assert!(error.to_string().contains("missing or deleted"));
    }

    #[test]
    fn failed_queue_clear_prevents_reset_and_preserves_aliases_across_restart() {
        use fl_wire::identity::{RouteTable, VendorRoute};
        let tmp = TempDir::new().unwrap();
        let new_hub = || crate::tests::test_hub_state_at(&tmp, tmp.path(), tmp.path());
        let state = new_hub();
        let sock = tmp.path().join("webhook.sock");
        let listener = std::os::unix::net::UnixListener::bind(&sock).unwrap();
        listener.set_nonblocking(true).unwrap();
        let mut routes = RouteTable::default();
        routes.upsert(
            "ada",
            VendorRoute::Webhook { socket_path: sock },
            stamp::now(),
        );
        routes.save(Some(&state.route_files().primary())).unwrap();
        let keys = ["webhook-ada", "raw", "ada"];
        let ids = keys.map(|key| {
            state.set_session_model_override(
                key,
                session_actions::ModelOverride::new("keep".into(), None),
            );
            state
                .enqueue_session_prompt(
                    key,
                    Some("ada".into()),
                    key.into(),
                    key.into(),
                    "owner".into(),
                    vec![],
                )
                .0
                .id
        });
        let blocker = tmp.path().join("store.fls.operator-queue/write.tmp");
        fs::create_dir(&blocker).unwrap();
        let error =
            reset_session(&state, "owner", keys[1], keys[0], Some(keys[2]), "clear").unwrap_err();
        assert_eq!(error.0, 503);
        assert_eq!(error.1["code"], "queue_unavailable");
        assert_eq!(
            listener.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
        for (key, id) in keys.into_iter().zip(&ids) {
            assert_eq!(&state.session_queue(key)[0].id, id);
            assert!(state.session_model_override(key).is_some());
        }
        drop(state);
        fs::remove_dir(&blocker).unwrap();
        let restarted = new_hub();
        for (key, id) in keys.into_iter().zip(&ids) {
            let row = restarted.session_queue(key).pop().unwrap();
            assert_eq!(&row.id, id);
            assert!(row.retained_as_draft);
        }
    }

    #[test]
    fn unsupported_clear_refuses_before_queue_model_or_route_mutation() {
        use fl_wire::identity::{RouteTable, VendorRoute};
        let tmp = TempDir::new().unwrap();
        let state = HubState::new(HubServerConfig {
            store_path: tmp.path().join("store.redb"),
            repo_root: tmp.path().into(),
            home_override: Some(tmp.path().into()),
            ..HubServerConfig::default()
        });
        let mut routes = RouteTable::default();
        routes.upsert(
            "ada",
            VendorRoute::Codex {
                thread_id: "fixture-thread".into(),
                cwd: None,
            },
            stamp::now(),
        );
        let path = tmp.path().join(".cache/agent-bus/routes.json");
        routes.save(Some(&path)).unwrap();
        let keys = ["codex-fixture-thread", "raw-alias", "ada"];
        for key in keys {
            state.prompt_queues.lock().unwrap().enqueue(
                key,
                crate::DirectPromptInput {
                    claude_terminal: false,
                    claude_binding: None,
                    intended_vendor: None,
                    empty_id_placeholder: false,
                    pinned_native_session: false,
                    queue_target: None,
                    intended_codex_thread_id: None,
                    codex_registration: None,
                    persona: Some("ada".into()),
                    prompt: format!("prompt-{key}"),
                    effective_body: format!("body-{key}"),
                    by: "owner".into(),
                    attachments: vec![],
                },
            );
            state.set_session_model_override(
                key,
                session_actions::ModelOverride::new(format!("model-{key}"), None),
            );
        }
        let before: Vec<_> = keys
            .iter()
            .map(|key| (state.session_queue(key), state.session_model_override(key)))
            .collect();
        let route_bytes = fs::read(&path).unwrap();
        let invalidations =
            crate::discovery::cost_counters::ROUTE_CACHE_INVALIDATIONS.with(Cell::get);
        let mut events = state.subscribe();
        let error =
            reset_session(&state, "owner", keys[1], keys[0], Some(keys[2]), "clear").unwrap_err();
        assert_eq!(error.0, 409, "{error:?}");
        for (key, expected) in keys.iter().zip(before) {
            assert_eq!(
                (state.session_queue(key), state.session_model_override(key)),
                expected,
                "{key}"
            );
        }
        assert_eq!(fs::read(path).unwrap(), route_bytes);
        assert_eq!(
            crate::discovery::cost_counters::ROUTE_CACHE_INVALIDATIONS.with(Cell::get),
            invalidations
        );
        assert!(events.try_recv().is_err());
    }

    fn unsupported_reset_routes() -> Vec<fl_wire::identity::VendorRoute> {
        use fl_wire::identity::VendorRoute;
        let mut routes = vec![
            VendorRoute::Codex {
                thread_id: "thread-fixture".into(),
                cwd: None,
            },
            VendorRoute::Muse {
                session_id: "muse-fixture".into(),
                cwd: None,
                tmux_target: Some("unprobed-muse".into()),
                tmux_pane: None,
            },
            VendorRoute::Grok {
                session_id: "grok-fixture".into(),
                cwd: None,
                tmux_target: Some("unprobed-grok".into()),
                tmux_pane: None,
            },
        ];
        for vendor in ["host_cli", " ClAuDe ", " CoDeX "] {
            routes.push(VendorRoute::HostCli {
                vendor: vendor.into(),
                session_id: format!("host-fixture-{}", routes.len()),
                cwd: None,
                tmux_target: Some("unprobed-host".into()),
                tmux_pane: Some("%987654".into()),
            });
        }
        routes
    }

    fn seed_reset_choices(state: &HubState, keys: &[&str]) {
        for key in keys {
            state.prompt_queues.lock().unwrap().enqueue(
                key,
                crate::DirectPromptInput {
                    claude_terminal: false,
                    claude_binding: None,
                    intended_vendor: None,
                    empty_id_placeholder: false,
                    pinned_native_session: false,
                    queue_target: None,
                    intended_codex_thread_id: None,
                    codex_registration: None,
                    persona: Some("ada".into()),
                    prompt: format!("prompt-{key}"),
                    effective_body: format!("body-{key}"),
                    by: "owner".into(),
                    attachments: vec![],
                },
            );
            state.set_session_model_override(
                key,
                session_actions::ModelOverride::new(
                    format!("model-{key}"),
                    Some("thinking-fixture".into()),
                ),
            );
        }
    }

    fn assert_reset_refusal(body: &Value, vendor: &str) {
        assert_eq!(body["code"], "reset_unsupported", "{body}");
        assert_eq!(body["vendor"], vendor, "{body}");
        assert_eq!(body["reason"], "identity_unconfirmable");
        assert_eq!(body["alternative"], "remodel_same_vendor");
        let message = body["error"].as_str().unwrap();
        assert!(message.contains("same vendor"), "{message}");
        assert!(!message.starts_with('{'));
    }

    #[test]
    fn unsupported_resets_preserve_aliases_and_skip_guidance_and_discovery() {
        use fl_wire::identity::RouteTable;
        for route in unsupported_reset_routes() {
            for mode in ["clear", "reforge"] {
                let tmp = TempDir::new().unwrap();
                let state = HubState::new(HubServerConfig {
                    store_path: tmp.path().join("store.redb"),
                    repo_root: tmp.path().into(),
                    home_override: Some(tmp.path().into()),
                    ..HubServerConfig::default()
                });
                let vendor = route.canonical_vendor().to_owned();
                let id = route.session_identity().unwrap().1.to_owned();
                let mut routes = RouteTable::default();
                routes.upsert("ada", route.clone(), stamp::now());
                let path = tmp.path().join(".cache/agent-bus/routes.json");
                routes.save(Some(&path)).unwrap();
                // No scan has ever been saved for this fixture: the saved route is stale.
                assert!(!crate::discovery::saved_routes_fresh(
                    RouteFiles::for_home(Some(tmp.path())),
                    std::time::Instant::now()
                ));
                let keys = [id.as_str(), "raw-alias", "ada"];
                seed_reset_choices(&state, &keys);
                let before: Vec<_> = keys
                    .iter()
                    .map(|key| (state.session_queue(key), state.session_model_override(key)))
                    .collect();
                let route_bytes = fs::read(&path).unwrap();
                let invalidations =
                    crate::discovery::cost_counters::ROUTE_CACHE_INVALIDATIONS.with(Cell::get);
                let mut events = state.subscribe();
                let (error, costs) = crate::discovery::cost_counters::measure(|| {
                    reset_session_with_prompt(
                        &state,
                        "owner",
                        keys[1],
                        keys[0],
                        Some(keys[2]),
                        mode,
                        || panic!("unsupported route must not prepare guidance or run a helper"),
                    )
                    .unwrap_err()
                });
                assert_eq!(error.0, 409);
                assert_reset_refusal(&error.1, &vendor);
                assert_eq!(
                    costs.route_scans, 0,
                    "stale unsupported route must never scan/probe"
                );
                assert_eq!(
                    costs.store_opens, 0,
                    "must refuse before guidance authority lookup"
                );
                for (key, expected) in keys.iter().zip(before) {
                    assert_eq!(
                        (state.session_queue(key), state.session_model_override(key)),
                        expected,
                        "{mode}: {key}"
                    );
                }
                assert_eq!(fs::read(path).unwrap(), route_bytes);
                assert_eq!(
                    crate::discovery::cost_counters::ROUTE_CACHE_INVALIDATIONS.with(Cell::get),
                    invalidations
                );
                assert!(
                    events.try_recv().is_err(),
                    "no cleared event or startup prompt"
                );
            }
        }
    }

    #[test]
    fn single_and_bulk_unsupported_resets_expose_structured_conflicts() {
        use fl_wire::identity::RouteTable;
        for mode in ["clear", "reforge"] {
            let tmp = TempDir::new().unwrap();
            let state = HubState::new(HubServerConfig {
                store_path: tmp.path().join("store.redb"),
                repo_root: tmp.path().into(),
                home_override: Some(tmp.path().into()),
                ..HubServerConfig::default()
            });
            let owner = HubAuthority::Owner {
                login: "owner".into(),
            };
            let peer = HubAuthority::Peer {
                agent: Some("peer".into()),
            };
            let mut routes = RouteTable::default();
            let mut targets = vec![];
            for (n, route) in unsupported_reset_routes().into_iter().enumerate() {
                let persona = format!("fixture-{n}");
                let vendor = route.canonical_vendor().to_owned();
                let id = route.session_identity().unwrap().1.to_owned();
                seed_reset_choices(&state, &[&persona, &id]);
                routes.upsert(&persona, route, stamp::now());
                targets.push((persona, id, vendor));
            }
            let path = tmp.path().join(".cache/agent-bus/routes.json");
            routes.save(Some(&path)).unwrap();
            let route_bytes = fs::read(&path).unwrap();
            let invalidations =
                crate::discovery::cost_counters::ROUTE_CACHE_INVALIDATIONS.with(Cell::get);
            let mut events = state.subscribe();
            for (persona, id, vendor) in &targets {
                let req =
                    HttpRequest::new("POST", "/fixture").with_json_body(&json!({"mode":mode}));
                let denied = handle_post_session_clear(&state, &peer, persona, &req);
                assert_eq!(denied.status, 403);
                for alias in [persona.clone(), id.clone(), persona.to_ascii_uppercase()] {
                    let (response, costs) = crate::discovery::cost_counters::measure(|| {
                        handle_post_session_clear(&state, &owner, &alias, &req)
                    });
                    assert_eq!(
                        costs.route_scans, 0,
                        "unsupported HTTP reset must not discover/probe"
                    );
                    assert_eq!(
                        response.status,
                        409,
                        "{}",
                        String::from_utf8_lossy(&response.body)
                    );
                    assert_reset_refusal(&response.json_value().unwrap(), vendor);
                }
            }
            let (bulk, costs) = crate::discovery::cost_counters::measure(|| {
                handle_post_session_bulk_action(
                    &state,
                    &owner,
                    &HttpRequest::new("POST", "/fixture").with_json_body(&json!({"action":mode})),
                )
            });
            assert_eq!(
                costs.route_scans, 0,
                "unsupported bulk reset must not discover/probe"
            );
            assert_eq!(bulk.status, 200);
            let body = bulk.json_value().unwrap();
            assert_eq!(body["total"], targets.len());
            assert_eq!(body["succeeded"], 0);
            for (persona, id, vendor) in &targets {
                let result = body["results"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .find(|item| item["session_id"] == *id)
                    .unwrap();
                assert_eq!(result["status"], 409);
                assert_eq!(result["ok"], false);
                assert_reset_refusal(result, vendor);
                for key in [persona, id] {
                    assert_eq!(state.session_queue(key).len(), 1);
                    assert!(state.session_model_override(key).is_some());
                }
            }
            assert_eq!(fs::read(path).unwrap(), route_bytes);
            assert_eq!(
                crate::discovery::cost_counters::ROUTE_CACHE_INVALIDATIONS.with(Cell::get),
                invalidations
            );
            let frame = events.try_recv().unwrap();
            assert_eq!(frame.event, "session.bulk_action");
            assert!(
                events.try_recv().is_err(),
                "no cleared event or startup prompt"
            );
        }
    }

    #[test]
    fn unknown_http_reset_refuses_without_discovery_or_choice_mutation() {
        let tmp = TempDir::new().unwrap();
        let state = HubState::new(HubServerConfig {
            store_path: tmp.path().join("store.redb"),
            repo_root: tmp.path().into(),
            home_override: Some(tmp.path().into()),
            ..HubServerConfig::default()
        });
        let owner = HubAuthority::Owner {
            login: "owner".into(),
        };
        seed_reset_choices(&state, &["unsaved-thread"]);
        let mut events = state.subscribe();
        for mode in ["clear", "reforge"] {
            let (response, costs) = crate::discovery::cost_counters::measure(|| {
                handle_post_session_clear(
                    &state,
                    &owner,
                    "unsaved-thread",
                    &HttpRequest::new("POST", "/fixture").with_json_body(&json!({"mode":mode})),
                )
            });
            assert_eq!(response.status, 404);
            assert_eq!(
                costs.route_scans, 0,
                "unknown reset must not discover/probe"
            );
            let body = response.json_value().unwrap();
            assert!(
                body["error"]
                    .as_str()
                    .unwrap()
                    .contains("refresh or register")
            );
            assert_eq!(state.session_queue("unsaved-thread").len(), 1);
            assert!(state.session_model_override("unsaved-thread").is_some());
            assert!(events.try_recv().is_err());
        }
    }

    #[test]
    fn missing_reset_route_preserves_choices_before_prompt_preparation() {
        let tmp = TempDir::new().unwrap();
        let state = HubState::new(HubServerConfig {
            store_path: tmp.path().join("store.redb"),
            repo_root: tmp.path().into(),
            home_override: Some(tmp.path().into()),
            ..HubServerConfig::default()
        });
        seed_reset_choices(&state, &["missing"]);
        for mode in ["clear", "reforge"] {
            let error = reset_session_with_prompt(
                &state,
                "owner",
                "missing",
                "missing",
                Some("missing"),
                mode,
                || panic!("missing route must not prepare a prompt"),
            )
            .unwrap_err();
            assert_eq!(error.0, 404);
            assert_eq!(error.1.as_object().unwrap().len(), 1);
            assert!(
                error.1["error"]
                    .as_str()
                    .unwrap()
                    .contains("no active vendor route")
            );
            assert_eq!(state.session_queue("missing").len(), 1);
            assert!(state.session_model_override("missing").is_some());
        }
    }

    #[test]
    fn antigravity_reset_preserves_drafts_until_confirmed_and_persists_holds() {
        use fl_wire::identity::{RouteTable, VendorRoute};

        let native = "conversation-reset";
        let aliases = [native, "ada", "saved-query-alias"];
        let cases = [
            (
                "reset_not_submitted",
                false,
                None,
                SessionResetError::NotSubmitted("refused".into()),
            ),
            (
                "reset_unconfirmed",
                false,
                Some(crate::AntigravityResetHold::Unconfirmed),
                SessionResetError::Unconfirmed("lost response".into()),
            ),
            (
                "reset_transcript_repair_required",
                true,
                Some(crate::AntigravityResetHold::TranscriptRepair),
                SessionResetError::TranscriptRepair("read failed".into()),
            ),
            (
                "reforge_delivery_unconfirmed",
                true,
                Some(crate::AntigravityResetHold::ReforgeUnconfirmed),
                SessionResetError::ReforgeAfterReset("lost response".into()),
            ),
        ];
        for (code, confirmed, expected_hold, result) in cases {
            let tmp = TempDir::new().unwrap();
            crate::tests::private_workspace(&tmp);
            let config = || HubServerConfig {
                store_path: tmp.path().join("store.redb"),
                repo_root: tmp.path().into(),
                home_override: Some(tmp.path().into()),
                ..HubServerConfig::default()
            };
            let state = HubState::new(config());
            let route = VendorRoute::Agy {
                conversation_id: native.into(),
                ls_pid: None,
                ls_address: None,
                csrf_token: None,
                agentapi_exe: None,
            };
            let mut routes = RouteTable::default();
            routes.upsert_explicit("ada", route.clone(), stamp::now());
            routes.save(Some(&state.route_files().primary())).unwrap();
            seed_reset_choices(&state, &aliases);
            let mut events = state.subscribe();
            let during = state.clone();
            RESET_DISPATCH_STUB.with(|stub| {
                *stub.borrow_mut() = Some(Box::new(move || {
                    for key in aliases {
                        assert_eq!(during.session_queue(key).len(), 1);
                        assert!(during.session_model_override(key).is_some());
                    }
                    let store = during.open_store().unwrap();
                    assert_eq!(
                        persisted_antigravity_reset_hold(&*store, native).unwrap(),
                        Some(crate::AntigravityResetHold::Unconfirmed)
                    );
                    Err(result)
                }));
            });
            let (status, failure) = reset_session_with_prompt(
                &state,
                "owner",
                "saved-query-alias",
                native,
                Some("ada"),
                "clear",
                || panic!("clear must not prepare guidance"),
            )
            .unwrap_err();
            assert_eq!(status, 502, "{failure}");
            assert_eq!(failure["code"], code);
            assert_eq!(failure["reset_confirmed"], confirmed);
            for key in aliases {
                assert_eq!(state.session_queue(key).is_empty(), confirmed);
                assert_eq!(state.session_model_override(key).is_none(), confirmed);
            }
            if confirmed {
                assert_eq!(events.try_recv().unwrap().event, "session.cleared");
            } else {
                assert!(events.try_recv().is_err());
            }

            // A new Hub's queue is empty, so only the Store can protect against
            // resubmitting to the exact affected conversation after a restart.
            let restarted = HubState::new(config());
            let store = restarted.open_store().unwrap();
            assert_eq!(
                persisted_antigravity_reset_hold(&*store, native).unwrap(),
                expected_hold
            );
            assert_eq!(
                persisted_antigravity_reset_hold(&*store, "replacement-conversation").unwrap(),
                None
            );
            drop(store);
            assert_eq!(
                refuse_held_antigravity_prompt(&restarted, &route).is_err(),
                expected_hold.is_some()
            );
            if let Some(hold) = expected_hold {
                let (status, error) = reset_session_with_prompt(
                    &restarted,
                    "owner",
                    "saved-query-alias",
                    native,
                    Some("ada"),
                    "clear",
                    || panic!("clear must not prepare guidance"),
                )
                .unwrap_err();
                assert_eq!(status, 409, "{error}");
                assert_eq!(error["code"], hold.code());
            }
        }
    }

    #[test]
    fn antigravity_bulk_and_bridge_refuse_an_unavailable_queue() {
        let tmp = TempDir::new().unwrap();
        let writer = crate::latency_tests::hub_with_ferris(&tmp, 3);
        let native = "conv-ferris-1";
        let stale = HubState::new(writer.config.clone());
        let (prompt, _) = writer.enqueue_session_prompt(
            native,
            Some("ferris".into()),
            "one".into(),
            "one".into(),
            "owner".into(),
            vec![],
        );
        writer
            .claim_queued_prompt_aliases(native, native, &prompt.id)
            .unwrap();
        // A second reader loses the writer lock during recovery. A reader
        // created before the first write also lacks a trustworthy snapshot.
        let locked = HubState::new(writer.config.clone());
        for state in [&locked, &stale] {
            assert!(!state.queue_available());
            let targets = crate::discovery::bulk_compact_targets(
                &load_discovery_snapshot(state),
                state.route_files(),
            );
            let observed = targets
                .iter()
                .find(|(id, _, _)| id == native)
                .and_then(|(_, _, registration)| registration.as_ref())
                .unwrap();
            let refusal = compact_session(state, "owner", native, Some("ferris"), Some(observed))
                .unwrap_err();
            assert!(refusal.contains("blocking"), "{refusal}");
            let bridge = with_antigravity_prompt(state, observed, native, false, false, |_| {
                panic!("bridge sent without access to the operator queue");
            });
            assert!(matches!(
                bridge,
                Err(OperatorPromptError::AntigravityResetRefused {
                    code: "reset_dispatch_busy",
                    ..
                })
            ));
        }
        assert!(!tmp.path().join(".local/bin/agy.calls").exists());
    }

    #[test]
    fn antigravity_bulk_and_bridge_observe_persisted_reset_and_dispatch_claim() {
        let tmp = TempDir::new().unwrap();
        let state = crate::latency_tests::hub_with_ferris(&tmp, 3);
        let native = "conv-ferris-1";
        let targets = crate::discovery::bulk_compact_targets(
            &load_discovery_snapshot(&state),
            state.route_files(),
        );
        let observed = targets
            .iter()
            .find(|(id, _, _)| id == native)
            .and_then(|(_, _, registration)| registration.as_ref())
            .expect("Bulk Compact selects the exact Antigravity registration");
        set_antigravity_reset_hold(
            &*state.open_store().unwrap(),
            native,
            Some(crate::AntigravityResetHold::Unconfirmed),
        )
        .unwrap();
        let restarted = HubState::new(state.config.clone());
        let refusal = compact_session(&restarted, "owner", native, Some("ferris"), Some(observed))
            .unwrap_err();
        assert!(refusal.contains("earlier Antigravity reset is unconfirmed"));
        let still_held =
            with_antigravity_prompt(&restarted, observed, native, false, false, |_| {
                panic!("bridge send must stay held after Hub restart");
            });
        assert!(matches!(
            still_held,
            Err(OperatorPromptError::AntigravityResetRefused {
                code: "reset_unconfirmed",
                ..
            })
        ));

        set_antigravity_reset_hold(&*restarted.open_store().unwrap(), native, None).unwrap();
        with_antigravity_prompt(&restarted, observed, native, false, false, |_| {
            assert!(matches!(
                restarted.claim_antigravity_reset(native, ["ferris"]),
                Err(crate::AntigravityResetRefusal::Busy)
            ));
        })
        .unwrap();
        let Ok(reset) = restarted.claim_antigravity_reset(native, ["ferris"]) else {
            panic!("the bridge dispatch must release its claim");
        };
        assert!(matches!(
            with_antigravity_prompt(&restarted, observed, native, false, false, |_| panic!(
                "reset owns this conversation"
            )),
            Err(OperatorPromptError::AntigravityResetRefused {
                code: "reset_dispatch_busy",
                ..
            })
        ));
        reset.finish(None);
        assert!(!tmp.path().join(".local/bin/agy.calls").exists());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn antigravity_bulk_and_bridge_keep_uncertain_delivery_on_the_exact_native_lane() {
        crate::direct_quota::with_probe_lock(|| {
            for bridge in [false, true] {
                let tmp = TempDir::new().unwrap();
                let state = crate::latency_tests::hub_with_ferris(&tmp, 3);
                let native = "conv-ferris-1";
                let exe = tmp.path().join(".local/bin/agy");
                fs::write(
                    &exe,
                    "#!/bin/sh\nprintf 'attempt\\n' >> \"$0.calls\"\nexit 1\n",
                )
                .unwrap();
                let _native = crate::latency_tests::AgyNativeFixture::start(tmp.path(), native);

                if bridge {
                    let config = tmp.path().join(".config/fl/gate");
                    fs::create_dir_all(&config).unwrap();
                    fs::write(
                        config.join("bridge-hook.toml"),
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
    default_target = "session:{native}"
    "#
                        ),
                    )
                    .unwrap();
                    let dispatch = || {
                        let response = handle_http_request(
                            &state,
                            &HttpRequest::new("POST", "/api/v1/gate/bridges/bridge-hook/webhook")
                                .with_header("Authorization", "Bearer owner-tok-secret")
                                .with_json_body(&json!({
                                    "bridge_id": "ignored", "channel_id": "channel", "sender_id": "sender",
                                    "content": "record an uncertain native delivery",
                                })),
                        );
                        let body = response.json_value().unwrap();
                        assert_eq!(response.status, 200, "{body}");
                        assert_eq!(body["session_id"], native);
                        assert_eq!(body["delivered"], false);
                        body
                    };
                    assert_eq!(dispatch()["delivery_unconfirmed"], true);
                    assert_ne!(dispatch()["delivery_unconfirmed"], true);
                } else {
                    let targets = crate::discovery::bulk_compact_targets(
                        &load_discovery_snapshot(&state),
                        state.route_files(),
                    );
                    let observed = targets
                        .iter()
                        .find(|(id, _, _)| id == native)
                        .and_then(|(_, _, registration)| registration.as_ref())
                        .expect("Bulk Compact selects the exact Antigravity registration");
                    let dispatch = || {
                        compact_session(&state, "owner", native, Some("ferris"), Some(observed))
                            .unwrap_err()
                    };
                    let error = dispatch();
                    assert!(error.contains("unconfirmed"), "{error}");
                    let error = dispatch();
                    assert!(error.contains("blocking"), "{error}");
                }
                assert_eq!(
                    fs::read_to_string(exe.with_extension("calls")).unwrap(),
                    "attempt\n"
                );
                assert!(state.session_in_flight_unconfirmed(native));
                assert!(!state.session_in_flight_unconfirmed("ferris"));
            }
        });
    }

    #[test]
    fn antigravity_bridge_missing_snapshot_keeps_the_exact_native_lane() {
        use fl_wire::identity::VendorRoute;
        use std::{cell::Cell, rc::Rc};

        for late_route in [false, true] {
            let tmp = TempDir::new().unwrap();
            let state = crate::latency_tests::hub_with_ferris(&tmp, 3);
            let native = "conv-ferris-1";
            fs::remove_dir_all(tmp.path().join(".gemini/antigravity-cli/brain")).unwrap();
            let config = tmp.path().join(".config/fl/gate");
            fs::create_dir_all(&config).unwrap();
            fs::write(
                config.join("bridge-hook.toml"),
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
default_target = "session:{native}"
"#
                ),
            )
            .unwrap();
            let saw_dispatch = Rc::new(Cell::new(false));
            if late_route {
                state.mark_session_in_flight_from_turns(native, &[]);
                let path = state.route_files().primary();
                before_next_prompt_dispatch(move || {
                    let mut routes = RouteTable::default();
                    routes.upsert_explicit(
                        "ferris",
                        VendorRoute::Agy {
                            conversation_id: native.into(),
                            ls_pid: None,
                            ls_address: None,
                            csrf_token: None,
                            agentapi_exe: None,
                        },
                        stamp::now(),
                    );
                    routes.save(Some(&path)).unwrap();
                });
                let saw_dispatch = saw_dispatch.clone();
                after_next_prompt_dispatch(move || saw_dispatch.set(true));
            }
            let response = handle_http_request(
                &state,
                &HttpRequest::new("POST", "/api/v1/gate/bridges/bridge-hook/webhook")
                    .with_header("Authorization", "Bearer owner-tok-secret")
                    .with_json_body(&json!({
                        "bridge_id": "ignored", "channel_id": "channel", "sender_id": "sender",
                        "content": "do not dispatch without pinned registration",
                    })),
            );
            let body = response.json_value().unwrap();
            assert_eq!(response.status, 200, "{body}");
            assert_eq!(body["session_id"], native);
            assert_eq!(body["delivered"], false);
            assert_eq!(saw_dispatch.get(), late_route);
            assert!(!tmp.path().join(".local/bin/agy.calls").exists());

            let queues = state.prompt_queues.lock().unwrap();
            if late_route {
                assert_eq!(queues.in_flight.len(), 1);
                let previous = queues.in_flight.get(native).unwrap();
                assert_eq!(previous.baseline_turn_count, Some(0));
                assert!(!previous.require_observed_completion);
            } else {
                assert!(queues.in_flight.is_empty());
            }
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn antigravity_explicit_prompt_repairs_transport_on_selection_and_retry() {
        // Other tests temporarily disable host discovery through the process environment.
        crate::direct_quota::with_probe_lock(|| {
            use fl_wire::identity::VendorRoute;

            let tmp = TempDir::new().unwrap();
            let state = crate::latency_tests::hub_with_ferris(&tmp, 3);
            let native = "conv-ferris-1";
            let files = state.route_files();
            let old_exe = tmp.path().join(".local/bin/agy.15.old");
            fs::write(
                &old_exe,
                b"#!/bin/sh
    ",
            )
            .unwrap();
            let local_exe = tmp.path().join(".local/bin/agy");
            let mut saved = files.load();
            saved.upsert_explicit(
                "ferris",
                VendorRoute::Agy {
                    conversation_id: native.into(),
                    ls_pid: None,
                    ls_address: Some("127.0.0.1:16000".into()),
                    csrf_token: None,
                    agentapi_exe: Some(old_exe),
                },
                stamp::now(),
            );
            saved.save(Some(&files.primary())).unwrap();
            let mut native_fixture =
                crate::latency_tests::AgyNativeFixture::start(tmp.path(), native);
            let (sessions, routes) =
                lookup_sessions_with_routes(&load_discovery_snapshot(&state), files);
            let session = discovered_session_target(&sessions, native).unwrap();
            let target = crate::PromptQueueTarget::observed(session, native)
                .unwrap()
                .with_registration(&routes);
            let admitted = target.registration.as_ref().unwrap();
            assert_eq!(admitted.route.route_pid(), Some(native_fixture.pid()));
            let query = session_route_query(Some("ferris"), native);
            let mut attempts = 0;
            let result =
                dispatch_operator_prompt_route(&state, query, Some(&target), false, |route| {
                    let VendorRoute::Agy {
                        conversation_id,
                        ls_address,
                        csrf_token,
                        agentapi_exe,
                        ..
                    } = route
                    else {
                        panic!("expected Antigravity route");
                    };
                    attempts += 1;
                    assert_eq!(conversation_id, native);
                    assert_eq!(agentapi_exe.as_deref(), Some(local_exe.as_path()));
                    assert_eq!(ls_address.as_deref(), Some(native_fixture.address.as_str()));
                    fl_wire::identity::admit_agy_writable_endpoint(
                        conversation_id,
                        ls_address.as_deref(),
                        csrf_token.as_deref(),
                        "test prompt",
                        Some(tmp.path()),
                    )
                    .expect("the current listener belongs to the exact conversation");
                    match attempts {
                        1 => {
                            native_fixture.rebind();
                            Err(PushError::NotConnected(
                                "old endpoint failed before writing".into(),
                            ))
                        }
                        2 => Ok(()),
                        _ => panic!("only one pre-write retry is allowed"),
                    }
                });
            assert_eq!(attempts, 2, "{result:?}");
            assert!(matches!(result, Ok(Some(Ok(())))), "{result:?}");
            assert_eq!(
                files.load().get("ferris").unwrap().route,
                saved.get("ferris").unwrap().route,
                "prompt rediscovery and retry must be read-only",
            );
        });
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn antigravity_prompt_rederives_missing_saved_owner_start_time() {
        crate::direct_quota::with_probe_lock(|| {
            use fl_wire::identity::VendorRoute;

            let tmp = TempDir::new().unwrap();
            let state = crate::latency_tests::hub_with_ferris(&tmp, 3);
            let native = "conv-ferris-1";
            let fixture = crate::latency_tests::AgyNativeFixture::start(tmp.path(), native);
            let files = state.route_files();
            let mut saved = files.load();
            saved.upsert_explicit(
                "ferris",
                VendorRoute::Agy {
                    conversation_id: native.into(),
                    ls_pid: Some(fixture.pid()),
                    ls_address: Some(fixture.address.clone()),
                    csrf_token: Some("fixture-token".into()),
                    agentapi_exe: Some(tmp.path().join(".local/bin/agy")),
                },
                stamp::now(),
            );
            let entry = saved.entries.get_mut("ferris").unwrap();
            assert!(entry.pid_start_time.is_some());
            entry.pid_start_time = None;
            let saved = entry.clone();
            let mut table = RouteTable::default();
            table.entries.insert("ferris".into(), saved.clone());
            table.save(Some(&files.primary())).unwrap();

            let mut discovered = files.load();
            crate::discovery::discover_routes_into(&mut discovered, files.home_override);
            let observed = discovered.get("ferris").unwrap();
            assert_eq!(saved.route, observed.route);
            assert!(observed.pid_start_time.is_some());
            assert!(
                with_antigravity_prompt(&state, observed, native, false, false, |route| {
                    assert_eq!(route, &observed.route);
                })
                .is_ok()
            );
            assert!(files.load().get("ferris").unwrap().pid_start_time.is_none());
        });
    }

    #[test]
    fn antigravity_prompt_keeps_executable_bound_across_same_launch_publication() {
        use fl_wire::identity::VendorRoute;

        let tmp = TempDir::new().unwrap();
        let state = crate::latency_tests::hub_with_ferris(&tmp, 3);
        let native = "conv-ferris-1";
        let hosted = "antigravity:ferris";
        let generation = "generation-one";
        let active: lifecycle::HostedSessionRecord = serde_json::from_value(json!({
            "session_id": hosted, "persona": "ferris", "project": "one", "role": "assistant",
            "vendor": ANTIGRAVITY_VENDOR, "node_id": "fixture", "hosted": true,
            "status": lifecycle::STATUS_RUNNING, "restart_policy": "manual", "restart_count": 0,
            "hydration_dispatched": true, "created_at_ms": 1, "updated_at_ms": 1,
            "hydration_generation": generation, "vendor_session_id": native,
        }))
        .unwrap();
        lifecycle::persist_hosted_session(&*state.open_store().unwrap(), &active, "test").unwrap();

        let admitted_exe = tmp.path().join(".local/bin/agy");
        let late_exe = tmp.path().join(".local/bin/late-agentapi");
        fs::copy(&admitted_exe, &late_exe).unwrap();
        let path = state.route_files().primary();
        let route_file = |exe| {
            let mut routes = RouteTable::default();
            routes.upsert_explicit_with_meta(
                "ferris",
                VendorRoute::Agy {
                    conversation_id: native.into(),
                    ls_pid: None,
                    ls_address: None,
                    csrf_token: None,
                    agentapi_exe: Some(exe),
                },
                stamp::now(),
                Some(hosted.into()),
                Some(generation.into()),
                false,
            );
            routes.save(Some(&path)).unwrap();
            routes
        };

        let admitted = route_file(admitted_exe.clone());
        let observed = admitted.get("ferris").unwrap();
        assert_eq!(
            observed.registered_hosted_launch("ferris"),
            Some((hosted, generation))
        );
        let late = route_file(late_exe);
        assert_eq!(
            late.get("ferris")
                .unwrap()
                .registered_hosted_launch("ferris"),
            observed.registered_hosted_launch("ferris")
        );

        assert!(matches!(
            with_antigravity_prompt(&state, observed, native, false, false, |_| {
                panic!("a late executable reached initial prompt dispatch")
            }),
            Err(OperatorPromptError::AntigravityResetRefused {
                code: ANTIGRAVITY_REGISTRATION_UNVERIFIED,
                ..
            })
        ));
        with_antigravity_prompt(&state, observed, native, false, true, |route| {
            let VendorRoute::Agy { agentapi_exe, .. } = route else {
                panic!("expected Antigravity route");
            };
            assert_eq!(agentapi_exe.as_deref(), Some(admitted_exe.as_path()));
        })
        .unwrap();
        assert_eq!(
            RouteTable::load(Some(&path)).get("ferris").unwrap().route,
            late.get("ferris").unwrap().route
        );
    }

    #[test]
    fn antigravity_direct_and_queued_dispatch_refuse_a_same_persona_replacement() {
        use fl_wire::identity::VendorRoute;

        for queued in [false, true] {
            let tmp = TempDir::new().unwrap();
            let state = crate::latency_tests::hub_with_ferris(&tmp, 3);
            let path = state.route_files().primary();
            let native = "conv-ferris-1";
            let item = queued.then(|| {
                state
                    .enqueue_session_prompt(
                        native,
                        Some("ferris".into()),
                        "queued".into(),
                        "queued".into(),
                        "owner".into(),
                        vec![],
                    )
                    .0
            });
            let replace = move || {
                let mut routes = RouteTable::default();
                routes.upsert_explicit(
                    "ferris",
                    VendorRoute::Agy {
                        conversation_id: "conv-ferris-2".into(),
                        ls_pid: None,
                        ls_address: None,
                        csrf_token: None,
                        agentapi_exe: None,
                    },
                    stamp::now(),
                );
                routes.save(Some(&path)).unwrap();
            };
            let request = if let Some(item) = item {
                replace();
                HttpRequest::new(
                    "POST",
                    format!("/api/v1/sessions/{native}/queue/{}/send-now", item.id),
                )
            } else {
                before_next_prompt_dispatch(replace);
                HttpRequest::new("POST", format!("/api/v1/sessions/{native}/prompt"))
                    .with_json_body(&json!({"prompt":"original conversation", "send_now":true}))
            };
            let response = handle_http_request(
                &state,
                &request.with_header("Authorization", "Bearer owner-tok-secret"),
            );
            assert!(!tmp.path().join(".local/bin/agy.calls").exists());
            let body = response.json_value().unwrap();
            assert!(!body["delivered"].as_bool().unwrap_or(false), "{body}");
            assert!(
                body.to_string().contains("conversation or launch changed"),
                "{body}"
            );
        }
    }

    const HOSTED_AGY_ALIAS: &str = "antigravity:ferris";
    const HOSTED_AGY_NATIVE: &str = "conv-ferris-1";
    const HOSTED_AGY_GENERATION: &str = "generation-one";

    fn hosted_agy_prompt_routes(state: &HubState, generation: &str) -> RouteTable {
        use fl_wire::identity::VendorRoute;

        let mut routes = RouteTable::default();
        routes.upsert_explicit_with_meta(
            "ferris",
            VendorRoute::Agy {
                conversation_id: HOSTED_AGY_NATIVE.into(),
                ls_pid: None,
                ls_address: None,
                csrf_token: None,
                agentapi_exe: Some(
                    state
                        .config
                        .home_override
                        .as_ref()
                        .unwrap()
                        .join(".local/bin/agy"),
                ),
            },
            stamp::now(),
            Some(HOSTED_AGY_ALIAS.into()),
            Some(generation.into()),
            false,
        );
        routes.save(Some(&state.route_files().primary())).unwrap();
        routes
    }

    fn hosted_agy_prompt_fixture(tmp: &TempDir) -> HubState {
        let state = crate::latency_tests::hub_with_ferris(tmp, 3);
        hosted_agy_prompt_routes(&state, HOSTED_AGY_GENERATION);
        save_hosted_agy_prompt_record(&state);
        state
    }

    fn save_hosted_agy_prompt_record(state: &HubState) {
        let active: lifecycle::HostedSessionRecord = serde_json::from_value(json!({
            "session_id": HOSTED_AGY_ALIAS, "persona": "ferris", "project": "one",
            "role": "assistant", "vendor": ANTIGRAVITY_VENDOR, "node_id": "fixture",
            "hosted": true, "status": lifecycle::STATUS_RUNNING, "restart_policy": "manual",
            "restart_count": 0, "hydration_dispatched": true, "created_at_ms": 1,
            "updated_at_ms": 1, "hydration_generation": HOSTED_AGY_GENERATION,
            "vendor_session_id": HOSTED_AGY_NATIVE,
        }))
        .unwrap();
        lifecycle::persist_hosted_session(&*state.open_store().unwrap(), &active, "test").unwrap();
    }

    fn post_agy_prompt(state: &HubState, target: &str, prompt: &str, token: &str) -> HttpResponse {
        handle_http_request(
            state,
            &HttpRequest::new("POST", format!("/api/v1/sessions/{target}/prompt"))
                .with_header("Authorization", token)
                .with_header("X-Fl-Agent", "fiona")
                .with_json_body(&json!({"prompt": prompt})),
        )
    }

    fn get_hosted_agy_queue(state: &HubState) -> HttpResponse {
        handle_http_request(
            state,
            &HttpRequest::new("GET", format!("/api/v1/sessions/{HOSTED_AGY_ALIAS}/queue"))
                .with_header("Authorization", "Bearer owner-tok-secret"),
        )
    }

    fn agy_busy_baseline() -> Vec<crate::TranscriptTurn> {
        (0..4)
            .map(|index| crate::TranscriptTurn {
                index,
                role: "user".into(),
                content: "in progress".into(),
                thinking: None,
                tool_calls: Vec::new(),
                created_at: None,
            })
            .collect()
    }

    fn record_test_agy_dispatch(state: &HubState, unconfirmed: bool) {
        if unconfirmed {
            state.mark_antigravity_delivery_unconfirmed(
                HOSTED_AGY_NATIVE,
                crate::UnconfirmedOrigin::Direct,
            );
        } else {
            state.mark_session_in_flight_from_turns(HOSTED_AGY_NATIVE, &agy_busy_baseline());
        }
    }

    #[test]
    fn antigravity_hosted_alias_queue_cannot_reconcile_a_later_dispatch() {
        for unconfirmed in [false, true] {
            let tmp = TempDir::new().unwrap();
            let state = Arc::new(hosted_agy_prompt_fixture(&tmp));
            let concurrent = Arc::clone(&state);
            crate::discovery::after_next_transcript_read(move || {
                record_test_agy_dispatch(&concurrent, unconfirmed);
            });

            let response = get_hosted_agy_queue(&state);
            let body = response.json_value().unwrap();
            assert_eq!(response.status, 200, "{body}");
            assert_eq!(body["is_busy"], true, "{body}");
            assert_eq!(body["in_flight_unconfirmed"], unconfirmed, "{body}");
            {
                let queues = state.prompt_queues.lock().unwrap();
                let flight = &queues.in_flight[HOSTED_AGY_NATIVE];
                assert_eq!(flight.baseline_turn_count, (!unconfirmed).then_some(4));
                assert_eq!(flight.baseline_busy, !unconfirmed);
            }

            if unconfirmed {
                let body = get_hosted_agy_queue(&state).json_value().unwrap();
                assert_eq!(body["is_busy"], true, "{body}");
                assert_eq!(body["in_flight_unconfirmed"], true, "{body}");
                let queues = state.prompt_queues.lock().unwrap();
                assert_eq!(
                    queues.in_flight[HOSTED_AGY_NATIVE].baseline_turn_count,
                    Some(3)
                );
            }
            crate::latency_tests::write_ferris_transcript(tmp.path(), 5);
            let body = get_hosted_agy_queue(&state).json_value().unwrap();
            assert_eq!(body["is_busy"], false, "{body}");
            assert_eq!(body["in_flight_unconfirmed"], false, "{body}");
        }
    }

    #[test]
    fn antigravity_hosted_alias_prompt_cannot_reconcile_a_later_dispatch() {
        for unconfirmed in [false, true] {
            let tmp = TempDir::new().unwrap();
            let state = Arc::new(hosted_agy_prompt_fixture(&tmp));
            let concurrent = Arc::clone(&state);
            before_next_prompt_admission(move || {
                record_test_agy_dispatch(&concurrent, unconfirmed);
            });

            let response = post_agy_prompt(
                &state,
                HOSTED_AGY_ALIAS,
                "wait for the newer dispatch",
                "Bearer owner-tok-secret",
            );
            let body = response.json_value().unwrap();
            assert_eq!(response.status, 200, "{body}");
            assert_eq!(body["queued"], true, "{body}");
            assert_eq!(body["session_id"], HOSTED_AGY_NATIVE, "{body}");
            let queues = state.prompt_queues.lock().unwrap();
            let flight = &queues.in_flight[HOSTED_AGY_NATIVE];
            assert_eq!(flight.baseline_turn_count, (!unconfirmed).then_some(4));
            assert_eq!(flight.baseline_busy, !unconfirmed);
        }
    }

    #[test]
    fn antigravity_hosted_alias_queue_cannot_replace_a_new_baseline_on_the_same_flight() {
        let tmp = TempDir::new().unwrap();
        let state = Arc::new(hosted_agy_prompt_fixture(&tmp));
        record_test_agy_dispatch(&state, true);
        let concurrent = Arc::clone(&state);
        crate::discovery::after_next_transcript_read(move || {
            assert!(concurrent.is_session_busy_from_turns(HOSTED_AGY_NATIVE, &agy_busy_baseline()));
        });

        let response = get_hosted_agy_queue(&state);
        let body = response.json_value().unwrap();
        assert_eq!(response.status, 200, "{body}");
        assert_eq!(body["is_busy"], true, "{body}");
        assert_eq!(body["in_flight_unconfirmed"], true, "{body}");
        let queues = state.prompt_queues.lock().unwrap();
        let flight = &queues.in_flight[HOSTED_AGY_NATIVE];
        assert_eq!(flight.baseline_turn_count, Some(4));
        assert!(flight.baseline_busy);
    }

    #[test]
    fn antigravity_hosted_alias_shares_ordinary_native_fifo() {
        let tmp = TempDir::new().unwrap();
        let state = hosted_agy_prompt_fixture(&tmp);
        state.mark_session_in_flight_released(HOSTED_AGY_NATIVE);
        let mut ids = Vec::new();
        for (target, prompt, token) in [
            (HOSTED_AGY_NATIVE, "first", "Bearer owner-tok-secret"),
            (HOSTED_AGY_ALIAS, "second", "Bearer owner-tok-secret"),
            ("ferris", "third", "Bearer owner-tok-secret"),
            ("agy:ferris", "fourth", "Bearer peer-tok-secret"),
        ] {
            let response = post_agy_prompt(&state, target, prompt, token);
            let body = response.json_value().unwrap();
            assert_eq!(response.status, 200, "{body}");
            assert_eq!(body["queued"], true, "{body}");
            assert_eq!(body["session_id"], HOSTED_AGY_NATIVE, "{body}");
            ids.push(body["prompt_id"].clone());
        }

        let (response, costs) = crate::discovery::cost_counters::measure(|| {
            handle_http_request(
                &state,
                &HttpRequest::new("GET", format!("/api/v1/sessions/{HOSTED_AGY_ALIAS}/queue"))
                    .with_header("Authorization", "Bearer owner-tok-secret"),
            )
        });
        assert_eq!(
            costs.store_opens, 1,
            "one Store snapshot before the route fence"
        );
        assert_eq!(costs.route_scans, 0);
        let body = response.json_value().unwrap();
        assert_eq!(response.status, 200, "{body}");
        assert_eq!(body["session_id"], HOSTED_AGY_NATIVE, "{body}");
        assert_eq!(
            body["queue"]
                .as_array()
                .unwrap()
                .iter()
                .map(|item| &item["id"])
                .collect::<Vec<_>>(),
            ids.iter().collect::<Vec<_>>()
        );
        let queue = state.session_queue(HOSTED_AGY_NATIVE);
        assert_eq!(queue[3].by, "fiona");
        assert_eq!(
            queue[3].intended_vendor.as_deref(),
            Some(ANTIGRAVITY_VENDOR)
        );
        assert!(state.session_queue(HOSTED_AGY_ALIAS).is_empty());
        assert!(!tmp.path().join(".local/bin/agy.calls").exists());
    }

    #[test]
    fn antigravity_hosted_alias_reads_wire_registration_before_discovery_expires() {
        const CHILD: &str = "FL_TEST_AGY_ALIAS_WARM_DISCOVERY";
        let tmp = TempDir::new().unwrap();
        crate::tests::private_workspace(&tmp);
        if std::env::var_os(CHILD).is_none() {
            // Keep the shared cache and default home/runtime isolated from other tests.
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "api::council_guidance_tests::antigravity_hosted_alias_reads_wire_registration_before_discovery_expires",
                    "--nocapture",
                ])
                .env_clear()
                .env(CHILD, "1")
                .env("HOME", tmp.path())
                .env("TMPDIR", tmp.path())
                .env("XDG_RUNTIME_DIR", tmp.path())
                .env("FL_HOST_SOCK", tmp.path().join("host.sock"))
                .env("FL_WIRE_DISABLE_HOST_DISCOVERY", "1")
                .output()
                .unwrap();
            let output_text = String::from_utf8_lossy(&output.stdout);
            assert!(
                output.status.success() && output_text.contains("1 passed"),
                "{output_text}{}",
                String::from_utf8_lossy(&output.stderr)
            );
            return;
        }

        let socket = PathBuf::from(std::env::var_os("FL_HOST_SOCK").unwrap());
        let _host = fl_host_proto::register_hub_test_host_fixture(&socket).unwrap();
        let mut state = hosted_agy_prompt_fixture(&tmp);
        let primary = state.route_files().primary();
        let registered = state.route_files().load();
        state.wire_routes_path = Some(primary.clone());
        state.config.home_override = None;
        RouteTable::default().save(Some(&primary)).unwrap();
        let files = state.route_files();
        let cached_discovery = || crate::discovery::discovered_route_table(files);
        assert!(cached_discovery().get("ferris").is_none());
        let request =
            |prompt| post_agy_prompt(&state, HOSTED_AGY_ALIAS, prompt, "Bearer owner-tok-secret");
        assert_eq!(request("too soon").status, 409);

        // An independent Wire update publishes registration without invalidating Hub.
        registered.save(Some(&primary)).unwrap();
        assert!(
            cached_discovery().get("ferris").is_none(),
            "empty scan is still cached"
        );
        state.mark_session_in_flight_from_turns(HOSTED_AGY_NATIVE, &[]);
        let response = request("registered now");
        let body = response.json_value().unwrap();
        assert_eq!(response.status, 200, "{body}");
        assert_eq!(body["queued"], true, "{body}");
        assert_eq!(body["session_id"], HOSTED_AGY_NATIVE, "{body}");

        let response = handle_http_request(
            &state,
            &HttpRequest::new("GET", format!("/api/v1/sessions/{HOSTED_AGY_ALIAS}/queue"))
                .with_header("Authorization", "Bearer owner-tok-secret"),
        );
        let queue = response.json_value().unwrap();
        assert_eq!(response.status, 200, "{queue}");
        assert_eq!(queue["session_id"], HOSTED_AGY_NATIVE, "{queue}");
        assert_eq!(queue["queue"][0]["id"], body["prompt_id"], "{queue}");
    }

    #[test]
    fn antigravity_qualified_peer_preserves_only_the_exact_external_route() {
        let tmp = TempDir::new().unwrap();
        let state = crate::latency_tests::hub_with_ferris(&tmp, 3);
        let primary = state.route_files().primary();
        let mut routes = hosted_agy_prompt_routes(&state, HOSTED_AGY_GENERATION);
        let entry = routes.entries.get_mut("ferris").unwrap();
        entry.hosted_id = None;
        entry.hydration_generation = None;
        entry.registered_hosted_native_id = None;
        routes.save(Some(&primary)).unwrap();
        state.mark_session_in_flight_released(HOSTED_AGY_NATIVE);
        let owner = post_agy_prompt(
            &state,
            HOSTED_AGY_ALIAS,
            "needs a hosted launch",
            "Bearer owner-tok-secret",
        );
        assert_eq!(owner.status, 409);

        let peer =
            |message| post_agy_prompt(&state, HOSTED_AGY_ALIAS, message, "Bearer peer-tok-secret");
        let queued = peer("external peer");
        let body = queued.json_value().unwrap();
        assert_eq!(queued.status, 200, "{body}");
        assert_eq!(body["queued"], true, "{body}");
        assert_eq!(body["session_id"], HOSTED_AGY_NATIVE, "{body}");
        let queue = state.session_queue(HOSTED_AGY_NATIVE);
        assert_eq!(queue[0].by, "fiona");
        assert_eq!(
            queue[0].intended_vendor.as_deref(),
            Some(ANTIGRAVITY_VENDOR)
        );

        let entry = routes.entries.get_mut("ferris").unwrap();
        entry.explicit = false;
        routes.save(Some(&primary)).unwrap();
        assert_eq!(peer("no inferred route").status, 409);

        let entry = routes.entries.get_mut("ferris").unwrap();
        entry.explicit = true;
        let agy_route = entry.route.clone();
        entry.route = fl_wire::identity::VendorRoute::Codex {
            thread_id: "different-vendor".into(),
            cwd: None,
        };
        routes.save(Some(&primary)).unwrap();
        assert_eq!(peer("no vendor switch").status, 409);

        routes.entries.get_mut("ferris").unwrap().route = agy_route;
        routes.save(Some(&primary)).unwrap();
        save_hosted_agy_prompt_record(&state);
        assert_eq!(peer("no conflicting hosted launch").status, 409);
        assert_eq!(state.session_queue(HOSTED_AGY_NATIVE).len(), 1);
        assert!(state.session_queue(HOSTED_AGY_ALIAS).is_empty());
        assert!(!tmp.path().join(".local/bin/agy.calls").exists());
    }

    #[test]
    fn antigravity_hosted_alias_recovers_exact_prepare_queue_item() {
        let tmp = TempDir::new().unwrap();
        let state = hosted_agy_prompt_fixture(&tmp);
        let owner = "Bearer owner-tok-secret";
        let request = |method, target: &str, token| {
            HttpRequest::new(
                method,
                format!("/api/v1/sessions/{HOSTED_AGY_ALIAS}/{target}"),
            )
            .with_header("Authorization", token)
        };
        let prepare = handle_http_request(
            &state,
            &request("POST", "decommission", owner).with_json_body(&json!({"mode": "prepare"})),
        );
        let body = prepare.json_value().unwrap();
        assert_eq!(prepare.status, 200, "{body}");
        assert_eq!(body["status"], "decommissioning", "{body}");
        assert_eq!(body["handshake_dispatched"], false, "{body}");
        let pending = state.session_queue(HOSTED_AGY_ALIAS);
        assert_eq!(pending.len(), 1);
        assert_eq!(body["prompt"], pending[0].prompt);

        let view = handle_http_request(&state, &request("GET", "queue", owner));
        let body = view.json_value().unwrap();
        assert_eq!(view.status, 200, "{body}");
        assert_eq!(body["session_id"], HOSTED_AGY_ALIAS, "{body}");
        assert_eq!(body["queue"][0]["id"], pending[0].id, "{body}");

        let item = format!("queue/{}", pending[0].id);
        let peer =
            request("DELETE", &item, "Bearer peer-tok-secret").with_header("X-Fl-Agent", "fiona");
        assert_eq!(handle_http_request(&state, &peer).status, 403);
        let send = request("POST", &format!("{item}/send-now"), owner);
        assert_eq!(handle_http_request(&state, &send).status, 409);
        assert_eq!(
            handle_http_request(&state, &request("PATCH", &item, owner)).status,
            409
        );
        assert_eq!(
            post_agy_prompt(&state, HOSTED_AGY_ALIAS, "no new admission", owner).status,
            409
        );

        let cancel = handle_http_request(&state, &request("DELETE", &item, owner));
        let body = cancel.json_value().unwrap();
        assert_eq!(cancel.status, 200, "{body}");
        assert_eq!(body["session_id"], HOSTED_AGY_ALIAS, "{body}");
        assert_eq!(body["status"], "cancelled", "{body}");
        assert_eq!(body["prompt_id"], pending[0].id, "{body}");
        assert!(state.session_queue(HOSTED_AGY_ALIAS).is_empty());
        assert!(!tmp.path().join(".local/bin/agy.calls").exists());
    }

    #[test]
    fn antigravity_hosted_alias_refuses_unbound_and_stale_launches() {
        for (bound, token) in [
            (false, "Bearer owner-tok-secret"),
            (false, "Bearer peer-tok-secret"),
            (true, "Bearer owner-tok-secret"),
        ] {
            let tmp = TempDir::new().unwrap();
            let state = if bound {
                let state = hosted_agy_prompt_fixture(&tmp);
                let primary = state.route_files().primary();
                let mut replacement = state.route_files().load();
                replacement
                    .entries
                    .get_mut("ferris")
                    .unwrap()
                    .hydration_generation = Some("generation-two".into());
                before_next_prompt_admission(move || replacement.save(Some(&primary)).unwrap());
                state
            } else {
                crate::latency_tests::hub_with_ferris(&tmp, 3)
            };
            state.mark_session_in_flight_released(HOSTED_AGY_NATIVE);
            let mut events = state.subscribe();
            let response = post_agy_prompt(&state, HOSTED_AGY_ALIAS, "must refuse", token);
            let body = response.json_value().unwrap();
            assert_eq!(response.status, 409, "{body}");
            assert_eq!(body["delivered"], false, "{body}");
            assert_eq!(body["delivery_stage"], "refused", "{body}");
            assert_eq!(
                body["refusal_reason"], ANTIGRAVITY_REGISTRATION_UNVERIFIED,
                "{body}"
            );
            assert!(state.session_queue(HOSTED_AGY_NATIVE).is_empty());
            assert!(state.session_queue(HOSTED_AGY_ALIAS).is_empty());
            while let Ok(frame) = events.try_recv() {
                assert_ne!(frame.event, "prompt_sent");
            }
            assert!(!tmp.path().join(".local/bin/agy.calls").exists());
        }
    }

    #[test]
    fn antigravity_hosted_alias_queue_actions_require_native_id() {
        let tmp = TempDir::new().unwrap();
        let state = hosted_agy_prompt_fixture(&tmp);
        state.mark_session_in_flight_released(HOSTED_AGY_NATIVE);
        let queue = |prompt| {
            let response =
                post_agy_prompt(&state, HOSTED_AGY_ALIAS, prompt, "Bearer owner-tok-secret");
            let body = response.json_value().unwrap();
            assert_eq!(body["session_id"], HOSTED_AGY_NATIVE, "{body}");
            body["prompt_id"].as_str().unwrap().to_owned()
        };
        let first = queue("original");
        let second = queue("will be deleted");
        let action = |target, method, id, suffix| {
            handle_http_request(
                &state,
                &HttpRequest::new(
                    method,
                    format!("/api/v1/sessions/{target}/queue/{id}{suffix}"),
                )
                .with_header("Authorization", "Bearer owner-tok-secret")
                .with_json_body(&json!({"prompt":"edited"})),
            )
        };
        let original_routes = state.route_files().load();
        let primary = state.route_files().primary();
        for stale in [false, true] {
            if stale {
                hosted_agy_prompt_routes(&state, "generation-two");
                let response = handle_http_request(
                    &state,
                    &HttpRequest::new("GET", format!("/api/v1/sessions/{HOSTED_AGY_ALIAS}/queue"))
                        .with_header("Authorization", "Bearer owner-tok-secret"),
                );
                assert_eq!(response.status, 409);
                assert!(response.json_value().unwrap().get("queue").is_none());
            }
            for (method, suffix) in [("PATCH", ""), ("DELETE", ""), ("POST", "/send-now")] {
                let response = action(HOSTED_AGY_ALIAS, method, &first, suffix);
                let body = response.json_value().unwrap();
                assert_eq!(response.status, 409, "{body}");
                assert_eq!(
                    body["refusal_reason"], "antigravity_queue_native_id_required",
                    "{body}"
                );
            }
            let items = state.session_queue(HOSTED_AGY_NATIVE);
            assert_eq!(items.len(), 2);
            assert_eq!(items[0].prompt, "original");
            assert_eq!(items[0].delivery_state, crate::QueuedDeliveryState::Pending);
        }
        original_routes.save(Some(&primary)).unwrap();

        let edited = action(HOSTED_AGY_NATIVE, "PATCH", &first, "");
        assert_eq!(edited.status, 200);
        assert_eq!(state.session_queue(HOSTED_AGY_NATIVE)[0].prompt, "edited");
        let deleted = action(HOSTED_AGY_NATIVE, "DELETE", &second, "");
        assert_eq!(deleted.status, 200);
        assert_eq!(state.session_queue(HOSTED_AGY_NATIVE).len(), 1);
        let _stub = stub_queued_delivery_success();
        let sent = action(HOSTED_AGY_NATIVE, "POST", &first, "/send-now");
        let body = sent.json_value().unwrap();
        assert_eq!(sent.status, 200, "{body}");
        assert_eq!(body["delivered"], true, "{body}");
        assert!(state.session_queue(HOSTED_AGY_NATIVE).is_empty());
        assert!(!tmp.path().join(".local/bin/agy.calls").exists());
    }

    #[test]
    fn antigravity_hosted_alias_connect_refusal_never_reports_sent() {
        let tmp = TempDir::new().unwrap();
        let state = hosted_agy_prompt_fixture(&tmp);
        let mut events = state.subscribe();
        let response = post_agy_prompt(
            &state,
            HOSTED_AGY_ALIAS,
            "cannot connect",
            "Bearer owner-tok-secret",
        );
        let body = response.json_value().unwrap();
        assert_eq!(response.status, 200, "{body}");
        assert_eq!(body["session_id"], HOSTED_AGY_NATIVE, "{body}");
        assert_eq!(body["status"], "delivery_failed", "{body}");
        assert_eq!(body["delivery_stage"], "not_connected", "{body}");
        assert_eq!(body["delivered"], false, "{body}");
        assert_eq!(body["queued"], false, "{body}");
        assert_eq!(body["is_busy"], false, "{body}");
        assert!(!state.is_session_busy_released(HOSTED_AGY_NATIVE));
        while let Ok(frame) = events.try_recv() {
            assert_ne!(frame.event, "prompt_sent");
        }
        assert!(!tmp.path().join(".local/bin/agy.calls").exists());
    }

    #[test]
    fn antigravity_hosted_aliases_do_not_bypass_verified_lookup_or_transcript() {
        let tmp = TempDir::new().unwrap();
        let state = hosted_agy_prompt_fixture(&tmp);

        let snap = load_discovery_snapshot(&state);
        let sessions = lookup_sessions(&snap, state.route_files());
        assert!(
            discovered_session_target(&sessions, HOSTED_AGY_NATIVE)
                .is_some_and(|session| session.id == HOSTED_AGY_NATIVE)
        );
        assert!(
            discovered_session_target(&sessions, "ferris")
                .is_some_and(|session| session.id == HOSTED_AGY_NATIVE)
        );

        let agy_legacy = format!(
            "{}:ferris",
            ferrohost_antigravity_route_evidence::LEGACY_ROUTE_ID
        );
        let agy_dot = format!("Ferris.{ANTIGRAVITY_VENDOR}");
        let agy_legacy_dot = format!(
            "Ferris.{}",
            ferrohost_antigravity_route_evidence::LEGACY_ROUTE_ID
        );
        for alias in [
            HOSTED_AGY_ALIAS,
            agy_legacy.as_str(),
            agy_dot.as_str(),
            agy_legacy_dot.as_str(),
        ] {
            assert!(
                discovered_session_target(&sessions, alias).is_none(),
                "{alias} must not match through discovered_session_target"
            );
        }

        // Canonical adapter comparison still works for non-Antigravity sessions, while an
        // Antigravity session with legacy adapter spelling remains excluded.
        let mut custom_sessions = sessions.clone();
        let mut legacy_agy_summary = custom_sessions[0].clone();
        legacy_agy_summary.id = "legacy-agy-conv".into();
        legacy_agy_summary.adapter =
            ferrohost_antigravity_route_evidence::LEGACY_ROUTE_ID.to_string();
        legacy_agy_summary.persona = Some("legacy-ferris".into());
        let mut codex_summary = custom_sessions[0].clone();
        codex_summary.id = "73000000-0000-4000-8000-000000000099".into();
        codex_summary.adapter = codex_route::VENDOR_ID.to_ascii_uppercase();
        codex_summary.persona = Some("seat".into());
        custom_sessions.push(legacy_agy_summary);
        custom_sessions.push(codex_summary);
        assert!(
            discovered_session_target(
                &custom_sessions,
                &format!("{ANTIGRAVITY_VENDOR}:legacy-ferris")
            )
            .is_none()
        );
        assert!(
            discovered_session_target(
                &custom_sessions,
                &format!(
                    "{}:legacy-ferris",
                    ferrohost_antigravity_route_evidence::LEGACY_ROUTE_ID
                )
            )
            .is_none()
        );
        assert_eq!(
            discovered_session_target(
                &custom_sessions,
                &format!("{}:seat", codex_route::VENDOR_ID)
            )
            .map(|session| session.id.as_str()),
            Some("73000000-0000-4000-8000-000000000099")
        );

        // Unverified GET /transcript must not resolve antigravity:<persona> or agy:<persona>.
        for alias in [HOSTED_AGY_ALIAS, agy_legacy.as_str()] {
            let resp = handle_http_request(
                &state,
                &HttpRequest::new("GET", format!("/api/v1/sessions/{alias}/transcript"))
                    .with_header("Authorization", "Bearer owner-tok-secret"),
            );
            assert_eq!(resp.status, 503, "{alias}: {:?}", resp.json_value());
            let body = resp.json_value().unwrap();
            assert_eq!(body["code"], "transcript_unavailable", "{alias}: {body}");
            assert!(body.get("resolved_session_id").is_none(), "{alias}: {body}");
        }

        // Native GET /transcript and dedicated verified GET /queue continue to work.
        let native_tx = handle_http_request(
            &state,
            &HttpRequest::new(
                "GET",
                format!("/api/v1/sessions/{HOSTED_AGY_NATIVE}/transcript"),
            )
            .with_header("Authorization", "Bearer owner-tok-secret"),
        );
        assert_eq!(native_tx.status, 200, "{:?}", native_tx.json_value());
        assert_eq!(
            native_tx.json_value().unwrap()["resolved_session_id"],
            HOSTED_AGY_NATIVE
        );

        let verified_queue = get_hosted_agy_queue(&state);
        assert_eq!(
            verified_queue.status,
            200,
            "{:?}",
            verified_queue.json_value()
        );
        assert_eq!(
            verified_queue.json_value().unwrap()["session_id"],
            HOSTED_AGY_NATIVE
        );
    }

    #[test]
    fn antigravity_queued_send_now_under_lock_stays_pending_then_drains_or_refuses_replacement() {
        for (hold_route_lock, replace_after_unlock) in
            [(false, false), (true, false), (false, true)]
        {
            let tmp = TempDir::new().unwrap();
            let state = hosted_agy_prompt_fixture(&tmp);
            state.mark_session_in_flight_released(HOSTED_AGY_NATIVE);

            let queued_resp = handle_http_request(
                &state,
                &HttpRequest::new(
                    "POST",
                    format!("/api/v1/sessions/{HOSTED_AGY_ALIAS}/prompt"),
                )
                .with_header("Authorization", "Bearer owner-tok-secret")
                .with_json_body(&json!({
                    "prompt": "queued with attachment",
                    "attachments": [{"name": "note.txt", "data_base64": "aGVsbG8="}],
                })),
            );
            let queued_body = queued_resp.json_value().unwrap();
            assert_eq!(queued_resp.status, 200, "{queued_body}");
            assert_eq!(queued_body["queued"], true, "{queued_body}");
            let prompt_id = queued_body["prompt_id"].as_str().unwrap().to_owned();
            let before = state.session_queue(HOSTED_AGY_NATIVE);
            assert_eq!(before.len(), 1);
            assert_eq!(before[0].attachments.len(), 1);
            let attachment_path = PathBuf::from(&before[0].attachments[0].path);
            assert!(attachment_path.exists());

            let _stub = stub_queued_delivery_success();
            reset_queued_delivery_calls();
            let mut events = state.subscribe();
            let send_now = || {
                handle_http_request(
                    &state,
                    &HttpRequest::new(
                        "POST",
                        format!("/api/v1/sessions/{HOSTED_AGY_NATIVE}/queue/{prompt_id}/send-now"),
                    )
                    .with_header("Authorization", "Bearer owner-tok-secret")
                    .with_json_body(&json!({})),
                )
            };

            let held_resp = if hold_route_lock {
                let _lock =
                    RouteTable::lock_registration_file(&state.route_files().primary()).unwrap();
                send_now()
            } else {
                let mut env = lifecycle_env(&state);
                env.runtime = &lifecycle::TmuxRuntime;
                lifecycle::with_lifecycle_fence(&env, "ferris", "test-lock", |_| Ok(send_now()))
                    .unwrap()
            };
            let held_body = held_resp.json_value().unwrap();
            assert_eq!(held_resp.status, 200, "{held_body}");
            assert_eq!(held_body["delivery_stage"], "held", "{held_body}");
            assert_eq!(
                held_body["hold_reason"], ROUTE_REGISTRATION_BUSY,
                "{held_body}"
            );
            assert!(held_body.get("refusal_reason").is_none(), "{held_body}");
            assert_eq!(held_body["delivered"], false, "{held_body}");
            assert_eq!(queued_delivery_calls(), 0);
            assert!(!tmp.path().join(".local/bin/agy.calls").exists());

            let mut saw_queue_updated = false;
            while let Ok(frame) = events.try_recv() {
                assert_ne!(frame.event, "prompt_sent");
                if frame.event == "queue_updated" {
                    saw_queue_updated = true;
                }
            }
            assert!(saw_queue_updated);

            let after_hold = state.session_queue(HOSTED_AGY_NATIVE);
            assert_eq!(after_hold.len(), 1);
            assert_eq!(after_hold[0].id, prompt_id);
            assert_eq!(
                after_hold[0].delivery_state,
                crate::QueuedDeliveryState::Pending
            );
            assert_eq!(
                after_hold[0].hold_reason.as_deref(),
                Some(ROUTE_REGISTRATION_BUSY)
            );
            assert_eq!(after_hold[0].refusal_reason, None);
            assert_eq!(after_hold[0].attachments, before[0].attachments);
            assert!(attachment_path.exists());
            assert!(!state.is_composer_held_prompt(HOSTED_AGY_NATIVE, &prompt_id));

            state.clear_session_in_flight(HOSTED_AGY_NATIVE);
            if replace_after_unlock {
                hosted_agy_prompt_routes(&state, "generation-two");
                let replaced: lifecycle::HostedSessionRecord = serde_json::from_value(json!({
                    "session_id": HOSTED_AGY_ALIAS, "persona": "ferris", "project": "one",
                    "role": "assistant", "vendor": ANTIGRAVITY_VENDOR, "node_id": "fixture",
                    "hosted": true, "status": lifecycle::STATUS_RUNNING, "restart_policy": "manual",
                    "restart_count": 0, "hydration_dispatched": true, "created_at_ms": 1,
                    "updated_at_ms": 2, "hydration_generation": "generation-two",
                    "vendor_session_id": HOSTED_AGY_NATIVE,
                }))
                .unwrap();
                lifecycle::persist_hosted_session(&*state.open_store().unwrap(), &replaced, "test")
                    .unwrap();

                drain_ready_session_queues(&state);
                assert_eq!(queued_delivery_calls(), 0);
                assert!(!tmp.path().join(".local/bin/agy.calls").exists());

                let refused = send_now();
                let refused_body = refused.json_value().unwrap();
                assert_eq!(refused.status, 200, "{refused_body}");
                assert_eq!(refused_body["delivery_stage"], "refused", "{refused_body}");
                assert_eq!(
                    refused_body["refusal_reason"], ANTIGRAVITY_REGISTRATION_UNVERIFIED,
                    "{refused_body}"
                );
                let final_queue = state.session_queue(HOSTED_AGY_NATIVE);
                assert_eq!(final_queue.len(), 1);
                assert_eq!(
                    final_queue[0].delivery_state,
                    crate::QueuedDeliveryState::Refused
                );
                assert_eq!(
                    final_queue[0].refusal_reason.as_deref(),
                    Some(ANTIGRAVITY_REGISTRATION_UNVERIFIED)
                );
                assert_eq!(queued_delivery_calls(), 0);
            } else {
                drain_ready_session_queues(&state);
                assert_eq!(queued_delivery_calls(), 1);
                assert!(state.session_queue(HOSTED_AGY_NATIVE).is_empty());
                drain_ready_session_queues(&state);
                assert_eq!(queued_delivery_calls(), 1);
            }
        }
    }

    #[test]
    fn antigravity_transient_store_lock_contention_absorbed_by_bounded_retry() {
        let tmp = TempDir::new().unwrap();
        let state = Arc::new(hosted_agy_prompt_fixture(&tmp));
        state.mark_session_in_flight_released(HOSTED_AGY_NATIVE);

        let holder_handle = Arc::new(std::sync::Mutex::new(None));
        {
            let holder_slot = Arc::clone(&holder_handle);
            let holder_state = Arc::clone(&state);
            before_next_prompt_admission(move || {
                let (tx, rx) = std::sync::mpsc::channel();
                let handle = std::thread::spawn(move || {
                    let store = holder_state.open_store().unwrap();
                    tx.send(()).unwrap();
                    std::thread::sleep(Duration::from_millis(30));
                    drop(store);
                });
                rx.recv().unwrap();
                *holder_slot.lock().unwrap() = Some(handle);
            });
        }
        let queued = post_agy_prompt(
            &state,
            HOSTED_AGY_ALIAS,
            "absorbed brief store lock",
            "Bearer owner-tok-secret",
        );
        if let Some(handle) = holder_handle.lock().unwrap().take() {
            handle.join().unwrap();
        }
        let queued_body = queued.json_value().unwrap();
        assert_eq!(queued.status, 200, "{queued_body}");
        assert_eq!(queued_body["queued"], true, "{queued_body}");
        assert_eq!(
            queued_body["session_id"], HOSTED_AGY_NATIVE,
            "{queued_body}"
        );

        {
            let holder_slot = Arc::clone(&holder_handle);
            let holder_state = Arc::clone(&state);
            crate::discovery::after_next_transcript_read(move || {
                let (tx, rx) = std::sync::mpsc::channel();
                let handle = std::thread::spawn(move || {
                    let store = holder_state.open_store().unwrap();
                    tx.send(()).unwrap();
                    std::thread::sleep(Duration::from_millis(30));
                    drop(store);
                });
                rx.recv().unwrap();
                *holder_slot.lock().unwrap() = Some(handle);
            });
        }
        let queue_resp = get_hosted_agy_queue(&state);
        if let Some(handle) = holder_handle.lock().unwrap().take() {
            handle.join().unwrap();
        }
        let queue_body = queue_resp.json_value().unwrap();
        assert_eq!(queue_resp.status, 200, "{queue_body}");
        assert_eq!(queue_body["session_id"], HOSTED_AGY_NATIVE, "{queue_body}");
        assert_eq!(queue_body["queue"].as_array().unwrap().len(), 1);

        // Sustained fence contention surfaces route_registration_busy (not unverified).
        let mut env = lifecycle_env(&state);
        env.runtime = &lifecycle::TmuxRuntime;
        lifecycle::with_lifecycle_fence(&env, "ferris", "sustained-lock", |_| {
            let prompt_busy = post_agy_prompt(
                &state,
                HOSTED_AGY_ALIAS,
                "still busy",
                "Bearer owner-tok-secret",
            );
            let prompt_body = prompt_busy.json_value().unwrap();
            assert_eq!(prompt_busy.status, 409, "{prompt_body}");
            assert_eq!(
                prompt_body["refusal_reason"], ROUTE_REGISTRATION_BUSY,
                "{prompt_body}"
            );

            let queue_busy = get_hosted_agy_queue(&state);
            let queue_body = queue_busy.json_value().unwrap();
            assert_eq!(queue_busy.status, 409, "{queue_body}");
            assert_eq!(
                queue_body["refusal_reason"], ROUTE_REGISTRATION_BUSY,
                "{queue_body}"
            );
            Ok(())
        })
        .unwrap();
    }

    #[test]
    fn antigravity_running_hosted_record_without_route_reports_route_missing() {
        for remove_file in [false, true] {
            let tmp = TempDir::new().unwrap();
            let state = crate::latency_tests::hub_with_ferris(&tmp, 3);
            save_hosted_agy_prompt_record(&state);
            if remove_file {
                fs::remove_file(state.route_files().primary()).unwrap();
            }

            let prompt_resp = post_agy_prompt(
                &state,
                HOSTED_AGY_ALIAS,
                "missing wire route",
                "Bearer owner-tok-secret",
            );
            let prompt_body = prompt_resp.json_value().unwrap();
            assert_eq!(prompt_resp.status, 409, "{prompt_body}");
            assert_eq!(prompt_body["delivery_stage"], "refused", "{prompt_body}");
            assert_eq!(
                prompt_body["refusal_reason"], ANTIGRAVITY_ROUTE_MISSING,
                "{prompt_body}"
            );
            assert_eq!(
                prompt_body["error"],
                antigravity_prompt_route_missing().to_string(),
                "{prompt_body}"
            );

            let queue_resp = get_hosted_agy_queue(&state);
            let queue_body = queue_resp.json_value().unwrap();
            assert_eq!(queue_resp.status, 409, "{queue_body}");
            assert_eq!(queue_body["delivery_stage"], "refused", "{queue_body}");
            assert_eq!(
                queue_body["refusal_reason"], ANTIGRAVITY_ROUTE_MISSING,
                "{queue_body}"
            );
            assert_eq!(
                queue_body["error"],
                antigravity_prompt_route_missing().to_string(),
                "{queue_body}"
            );
        }

        // Route removed between lookup and fence check while running record stays intact.
        let tmp = TempDir::new().unwrap();
        let state = hosted_agy_prompt_fixture(&tmp);
        state.mark_session_in_flight_released(HOSTED_AGY_NATIVE);
        let primary = state.route_files().primary();
        before_next_prompt_admission(move || {
            RouteTable::default().save(Some(&primary)).unwrap();
        });
        let mid_race = post_agy_prompt(
            &state,
            HOSTED_AGY_ALIAS,
            "route vanished before fence",
            "Bearer owner-tok-secret",
        );
        let mid_body = mid_race.json_value().unwrap();
        assert_eq!(mid_race.status, 409, "{mid_body}");
        assert_eq!(
            mid_body["refusal_reason"], ANTIGRAVITY_ROUTE_MISSING,
            "{mid_body}"
        );
    }

    #[test]
    fn antigravity_missing_route_fallback_reports_busy_while_lifecycle_fence_held() {
        for has_running_record in [false, true] {
            let tmp = TempDir::new().unwrap();
            let state = crate::latency_tests::hub_with_ferris(&tmp, 3);
            if has_running_record {
                save_hosted_agy_prompt_record(&state);
            }
            // Route is absent while spin-up/restart holds the per-persona fence
            // and has already released the store lock.
            let mut env = lifecycle_env(&state);
            env.runtime = &lifecycle::TmuxRuntime;
            lifecycle::with_lifecycle_fence(&env, "ferris", "spin-up", |_| {
                let prompt_resp = post_agy_prompt(
                    &state,
                    HOSTED_AGY_ALIAS,
                    "during spin-up fence",
                    "Bearer owner-tok-secret",
                );
                let prompt_body = prompt_resp.json_value().unwrap();
                assert_eq!(
                    prompt_resp.status, 409,
                    "has_running_record={has_running_record}: {prompt_body}"
                );
                assert_eq!(
                    prompt_body["refusal_reason"], ROUTE_REGISTRATION_BUSY,
                    "has_running_record={has_running_record}: {prompt_body}"
                );

                let queue_resp = get_hosted_agy_queue(&state);
                let queue_body = queue_resp.json_value().unwrap();
                assert_eq!(
                    queue_resp.status, 409,
                    "has_running_record={has_running_record}: {queue_body}"
                );
                assert_eq!(
                    queue_body["refusal_reason"], ROUTE_REGISTRATION_BUSY,
                    "has_running_record={has_running_record}: {queue_body}"
                );
                Ok(())
            })
            .unwrap();

            // Once the fence releases with the route still absent, classify normally.
            let expected = if has_running_record {
                ANTIGRAVITY_ROUTE_MISSING
            } else {
                ANTIGRAVITY_REGISTRATION_UNVERIFIED
            };
            let prompt_after = post_agy_prompt(
                &state,
                HOSTED_AGY_ALIAS,
                "after fence release",
                "Bearer owner-tok-secret",
            );
            let prompt_after_body = prompt_after.json_value().unwrap();
            assert_eq!(prompt_after.status, 409, "{prompt_after_body}");
            assert_eq!(
                prompt_after_body["refusal_reason"], expected,
                "{prompt_after_body}"
            );

            let queue_after = get_hosted_agy_queue(&state);
            let queue_after_body = queue_after.json_value().unwrap();
            assert_eq!(queue_after.status, 409, "{queue_after_body}");
            assert_eq!(
                queue_after_body["refusal_reason"], expected,
                "{queue_after_body}"
            );
        }
    }

    #[test]
    fn antigravity_queued_prompt_missing_route_holds_on_drain_and_refuses_send_now_or_replacement()
    {
        #[derive(Clone, Copy)]
        enum AfterMissing {
            IntactSendNow,
            ReplacedWithoutRoute,
            ReplacedWithNewRoute,
        }

        for mode in [
            AfterMissing::IntactSendNow,
            AfterMissing::ReplacedWithoutRoute,
            AfterMissing::ReplacedWithNewRoute,
        ] {
            let tmp = TempDir::new().unwrap();
            let state = hosted_agy_prompt_fixture(&tmp);
            state.mark_session_in_flight_released(HOSTED_AGY_NATIVE);

            let queued_resp = post_agy_prompt(
                &state,
                HOSTED_AGY_ALIAS,
                "queued before route disappeared",
                "Bearer owner-tok-secret",
            );
            let queued_body = queued_resp.json_value().unwrap();
            assert_eq!(queued_resp.status, 200, "{queued_body}");
            assert_eq!(queued_body["queued"], true, "{queued_body}");
            let prompt_id = queued_body["prompt_id"].as_str().unwrap().to_owned();
            state.clear_session_in_flight(HOSTED_AGY_NATIVE);

            // Drop the Wire route while keeping the running hosted launch intact.
            RouteTable::default()
                .save(Some(&state.route_files().primary()))
                .unwrap();

            let _stub = stub_queued_delivery_success();
            reset_queued_delivery_calls();

            // Automatic drain keeps the item Pending with zero calls.
            drain_ready_session_queues(&state);
            assert_eq!(queued_delivery_calls(), 0);
            assert!(!tmp.path().join(".local/bin/agy.calls").exists());
            let after_drain = state.session_queue(HOSTED_AGY_NATIVE);
            assert_eq!(after_drain.len(), 1);
            assert_eq!(after_drain[0].id, prompt_id);
            assert_eq!(
                after_drain[0].delivery_state,
                crate::QueuedDeliveryState::Pending
            );
            assert_eq!(after_drain[0].refusal_reason, None);
            assert_eq!(
                after_drain[0].delivery_error.as_deref(),
                Some(antigravity_prompt_route_missing().to_string().as_str())
            );

            let expected_reason = match mode {
                AfterMissing::IntactSendNow => ANTIGRAVITY_ROUTE_MISSING,
                AfterMissing::ReplacedWithoutRoute | AfterMissing::ReplacedWithNewRoute => {
                    let replaced: lifecycle::HostedSessionRecord = serde_json::from_value(json!({
                        "session_id": HOSTED_AGY_ALIAS, "persona": "ferris", "project": "one",
                        "role": "assistant", "vendor": ANTIGRAVITY_VENDOR, "node_id": "fixture",
                        "hosted": true, "status": lifecycle::STATUS_RUNNING, "restart_policy": "manual",
                        "restart_count": 0, "hydration_dispatched": true, "created_at_ms": 1,
                        "updated_at_ms": 2, "hydration_generation": "generation-two",
                        "vendor_session_id": HOSTED_AGY_NATIVE,
                    }))
                    .unwrap();
                    lifecycle::persist_hosted_session(
                        &*state.open_store().unwrap(),
                        &replaced,
                        "test",
                    )
                    .unwrap();
                    if matches!(mode, AfterMissing::ReplacedWithNewRoute) {
                        hosted_agy_prompt_routes(&state, "generation-two");
                    }
                    drain_ready_session_queues(&state);
                    assert_eq!(queued_delivery_calls(), 0);
                    assert!(!tmp.path().join(".local/bin/agy.calls").exists());
                    ANTIGRAVITY_REGISTRATION_UNVERIFIED
                }
            };

            let refused_resp = handle_http_request(
                &state,
                &HttpRequest::new(
                    "POST",
                    format!("/api/v1/sessions/{HOSTED_AGY_NATIVE}/queue/{prompt_id}/send-now"),
                )
                .with_header("Authorization", "Bearer owner-tok-secret")
                .with_json_body(&json!({})),
            );
            let refused_body = refused_resp.json_value().unwrap();
            assert_eq!(refused_resp.status, 200, "{refused_body}");
            assert_eq!(refused_body["delivery_stage"], "refused", "{refused_body}");
            assert_eq!(
                refused_body["refusal_reason"], expected_reason,
                "{refused_body}"
            );
            assert_eq!(refused_body["delivered"], false, "{refused_body}");
            assert_eq!(queued_delivery_calls(), 0);
            assert!(!tmp.path().join(".local/bin/agy.calls").exists());

            let final_queue = state.session_queue(HOSTED_AGY_NATIVE);
            assert_eq!(final_queue.len(), 1);
            assert_eq!(final_queue[0].id, prompt_id);
            assert_eq!(
                final_queue[0].delivery_state,
                crate::QueuedDeliveryState::Refused
            );
            assert_eq!(
                final_queue[0].refusal_reason.as_deref(),
                Some(expected_reason)
            );

            // Never replays on subsequent automatic drain ticks.
            drain_ready_session_queues(&state);
            assert_eq!(queued_delivery_calls(), 0);
            assert!(!tmp.path().join(".local/bin/agy.calls").exists());
        }
    }

    #[test]
    fn antigravity_hosted_reset_requires_its_exact_running_record() {
        use fl_wire::identity::VendorRoute;

        let tmp = TempDir::new().unwrap();
        let state = crate::latency_tests::hub_with_ferris(&tmp, 3);
        let native = "conv-ferris-1";
        let hosted = "antigravity:ferris";
        let mut routes = RouteTable::default();
        routes.upsert_explicit_with_meta(
            "ferris",
            VendorRoute::Agy {
                conversation_id: native.into(),
                ls_pid: None,
                ls_address: None,
                csrf_token: None,
                agentapi_exe: None,
            },
            stamp::now(),
            Some(hosted.into()),
            Some("generation-one".into()),
            false,
        );
        routes.save(Some(&state.route_files().primary())).unwrap();
        let observed = routes.get("ferris").unwrap();
        assert_eq!(
            observed.registered_hosted_launch("ferris"),
            Some((hosted, "generation-one"))
        );

        let record = |status, generation| {
            json!({
                "session_id": hosted, "persona": "ferris", "project": "one", "role": "assistant",
                "vendor": ANTIGRAVITY_VENDOR, "node_id": "fixture", "hosted": true,
                "status": status, "restart_policy": "manual", "restart_count": 0,
                "hydration_dispatched": true, "created_at_ms": 1, "updated_at_ms": 1,
                "hydration_generation": generation, "vendor_session_id": native,
            })
        };
        for value in [
            None,
            Some(json!({"malformed":true})),
            Some(record("decommissioned", "generation-one")),
            Some(record(lifecycle::STATUS_RUNNING, "generation-two")),
        ] {
            if let Some(value) = value {
                state
                    .open_store()
                    .unwrap()
                    .upsert_state(UpsertStateArgs {
                        scope: StateScope::Workspace,
                        slug: lifecycle::hosted_session_slug(hosted),
                        sensitivity: SensitivityPatch::Inherit,
                        payload: StatePayload::Runtime(RuntimeEntry {
                            value,
                            merge_mode: MergeMode::LastWriter,
                        }),
                        at: stamp::now(),
                        by: "test".into(),
                    })
                    .unwrap();
            }
            let error = dispatch_antigravity_reset(&state, observed, native, native, || {
                panic!("unverified hosted reset reached the adapter");
            })
            .unwrap_err();
            assert_eq!(error.0, 409, "{error:?}");
            assert_eq!(error.1["code"], "reset_target_unverified");
        }
        let active: lifecycle::HostedSessionRecord =
            serde_json::from_value(record(lifecycle::STATUS_RUNNING, "generation-one")).unwrap();
        lifecycle::persist_hosted_session(&*state.open_store().unwrap(), &active, "test").unwrap();
        let mut replacement = routes.clone();
        replacement.upsert_explicit_with_meta(
            "ferris",
            observed.route.clone(),
            stamp::now(),
            Some(hosted.into()),
            Some("generation-two".into()),
            false,
        );
        replacement
            .save(Some(&state.route_files().primary()))
            .unwrap();
        assert!(matches!(
            with_antigravity_prompt(&state, observed, native, false, true, |_| {
                panic!("a replacement generation must refuse even on retry")
            }),
            Err(OperatorPromptError::AntigravityResetRefused {
                code: ANTIGRAVITY_REGISTRATION_UNVERIFIED,
                ..
            })
        ));
        routes.save(Some(&state.route_files().primary())).unwrap();
        {
            let _home = fl_wire::runtime_context::pin_vendor_home(tmp.path());
            let _wire_submit =
                fl_wire::runtime_context::try_acquire_native_control(native).unwrap();
            let busy = dispatch_antigravity_reset(&state, observed, native, native, || {
                panic!("reset raced an active Wire submission");
            })
            .unwrap_err();
            assert_eq!(busy.0, 409, "{busy:?}");
            assert_eq!(busy.1["code"], "reset_dispatch_busy");
            assert!(
                persisted_antigravity_reset_hold(&*state.open_store().unwrap(), native)
                    .unwrap()
                    .is_none()
            );
        }
        let result = dispatch_antigravity_reset(&state, observed, native, native, || {
            assert_eq!(
                fl_wire::runtime_context::try_acquire_native_control(native)
                    .unwrap_err()
                    .kind(),
                std::io::ErrorKind::WouldBlock,
                "reset must hold the shared lock through native dispatch"
            );
            Err(SessionResetError::NotSubmitted(
                "synthetic native refusal".into(),
            ))
        })
        .unwrap();
        assert!(matches!(
            result,
            Err(HubResetError::Wire(SessionResetError::NotSubmitted(_)))
        ));
    }

    #[test]
    fn antigravity_reset_with_unreachable_endpoint_retains_drafts_and_model() {
        use fl_wire::identity::{RouteTable, VendorRoute};

        let tmp = TempDir::new().unwrap();
        crate::tests::private_workspace(&tmp);
        let state = HubState::new(HubServerConfig {
            store_path: tmp.path().join("store.redb"),
            repo_root: tmp.path().into(),
            home_override: Some(tmp.path().into()),
            ..HubServerConfig::default()
        });
        let native = "conversation-unreachable";
        let mut routes = RouteTable::default();
        routes.upsert_explicit(
            "ada",
            VendorRoute::Agy {
                conversation_id: native.into(),
                ls_pid: None,
                ls_address: Some("invalid-address".into()),
                csrf_token: Some("fixture-only".into()),
                agentapi_exe: None,
            },
            stamp::now(),
        );
        routes.save(Some(&state.route_files().primary())).unwrap();
        seed_reset_choices(&state, &[native]);
        let mut events = state.subscribe();
        let (status, error) = reset_session_with_prompt(
            &state,
            "owner",
            native,
            native,
            Some("ada"),
            "clear",
            || panic!("clear must not prepare guidance"),
        )
        .unwrap_err();
        assert_eq!(status, 502, "{error}");
        assert_eq!(error["code"], "reset_not_submitted");
        assert_eq!(state.session_queue(native).len(), 1);
        assert!(state.session_model_override(native).is_some());
        let store = state.open_store().unwrap();
        assert_eq!(
            persisted_antigravity_reset_hold(&*store, native).unwrap(),
            None
        );
        assert!(events.try_recv().is_err());
    }

    #[test]
    fn supported_reset_dispatch_failure_retains_plain_error() {
        use fl_wire::identity::{RouteTable, VendorRoute};
        let tmp = TempDir::new().unwrap();
        let state = HubState::new(HubServerConfig {
            store_path: tmp.path().join("store.redb"),
            repo_root: tmp.path().into(),
            home_override: Some(tmp.path().into()),
            ..HubServerConfig::default()
        });
        let mut routes = RouteTable::default();
        routes.upsert(
            "ada",
            VendorRoute::Webhook {
                socket_path: tmp.path().join("absent-fixture.sock"),
            },
            stamp::now(),
        );
        routes
            .save(Some(&tmp.path().join(".cache/agent-bus/routes.json")))
            .unwrap();
        let mut events = state.subscribe();
        let error = reset_session_with_prompt(
            &state,
            "owner",
            "ada",
            "webhook-ada",
            Some("ada"),
            "clear",
            || panic!("Clear must not prepare guidance"),
        )
        .unwrap_err();
        assert_eq!(error.0, 502);
        assert_eq!(error.1.as_object().unwrap().len(), 1);
        assert!(error.1["error"].is_string());
        assert!(
            events.try_recv().is_err(),
            "failed dispatch must not report a clear"
        );
    }

    #[test]
    fn session_clear_log_line_names_actor_persona_vendor_mode_outcome() {
        assert_eq!(
            session_clear_log_line("owner", Some("ada"), "codex", "clear", "refused"),
            "hub: session clear actor=owner persona=ada vendor=codex mode=clear outcome=refused"
        );
        assert_eq!(
            session_clear_log_line("owner", None, "webhook", "reforge", "dispatched"),
            "hub: session clear actor=owner persona=- vendor=webhook mode=reforge outcome=dispatched"
        );
        // Exactly the five labelled fields, in order, with no extra field:
        // composer/prompt content has no field to ride in on.
        let line = session_clear_log_line("owner", Some("ada"), "claude", "clear", "failed");
        assert_eq!(
            line,
            "hub: session clear actor=owner persona=ada vendor=claude mode=clear outcome=failed"
        );
        assert_eq!(line.split(' ').count(), 8, "{line}");
        for label in ["actor=", "persona=", "vendor=", "mode=", "outcome="] {
            assert_eq!(line.matches(label).count(), 1, "{line}");
        }
    }

    #[test]
    fn hub_fence_diagnostic_clamps_recognised_payload_and_caps_log_fields() {
        assert_eq!(
            clamp_recognised_composer_payload(Some("/clear".into())),
            Some("/clear".to_string())
        );
        assert_eq!(
            clamp_recognised_composer_payload(Some("/new".into())),
            Some("/new".to_string())
        );
        assert_eq!(
            clamp_recognised_composer_payload(Some("owner secret draft".into())),
            None
        );
        assert_eq!(clamp_recognised_composer_payload(None), None);
        assert_eq!(sanitise_log_field(&"a".repeat(100)), "a".repeat(64));
        assert_eq!(sanitise_log_field(&"é".repeat(100)).chars().count(), 64);
    }

    #[test]
    fn session_clear_log_line_sanitises_crafted_actor_and_persona() {
        for (actor, persona) in [
            ("own\ner", Some("ada\n hub: session clear actor=forged")),
            ("evil actor", Some("a b\tc\rd")),
            ("a\u{1b}[31m", Some("x\u{0}y")),
        ] {
            let line = session_clear_log_line(actor, persona, "codex", "clear", "refused");
            assert!(!line.contains('\n'), "{line:?}");
            assert!(!line.contains('\r'), "{line:?}");
            assert!(!line.contains('\t'), "{line:?}");
            assert_eq!(line.lines().count(), 1, "{line:?}");
            // Exactly the five labelled fields, no forged extra field from spaces.
            assert_eq!(line.matches(" actor=").count(), 1, "{line:?}");
            assert!(!line.contains(" actor=forged"), "{line:?}");
            assert!(line.starts_with("hub: session clear actor="), "{line:?}");
            assert!(
                line.contains(" vendor=codex mode=clear outcome=refused"),
                "{line:?}"
            );
        }
        assert_eq!(
            session_clear_log_line("own\ner", Some("ada lovelace"), "codex", "clear", "refused"),
            "hub: session clear actor=own_er persona=ada_lovelace vendor=codex mode=clear outcome=refused"
        );
        assert_eq!(
            session_clear_log_line("", Some(""), "codex", "clear", "refused"),
            "hub: session clear actor=unknown persona=unknown vendor=codex mode=clear outcome=refused"
        );
        // Allowed punctuation is preserved.
        assert_eq!(
            session_clear_log_line("o.w-n:e_r", Some("a.b-c:d_e"), "codex", "clear", "refused"),
            "hub: session clear actor=o.w-n:e_r persona=a.b-c:d_e vendor=codex mode=clear outcome=refused"
        );
    }

    #[test]
    fn session_clear_logs_refused_and_dispatched_and_failed() {
        use fl_wire::identity::{RouteTable, VendorRoute};
        // Refused: single-session handler with an unsupported route.
        {
            let tmp = TempDir::new().unwrap();
            let state = HubState::new(HubServerConfig {
                store_path: tmp.path().join("store.redb"),
                repo_root: tmp.path().into(),
                home_override: Some(tmp.path().into()),
                ..HubServerConfig::default()
            });
            let owner = HubAuthority::Owner {
                login: "owner".into(),
            };
            let mut routes = RouteTable::default();
            routes.upsert(
                "ada",
                VendorRoute::Codex {
                    thread_id: "thread-fixture".into(),
                    cwd: None,
                },
                stamp::now(),
            );
            routes
                .save(Some(&tmp.path().join(".cache/agent-bus/routes.json")))
                .unwrap();
            let _ = take_session_clear_logs();
            let response = handle_post_session_clear(
                &state,
                &owner,
                "ada",
                &HttpRequest::new("POST", "/fixture").with_json_body(&json!({"mode":"clear"})),
            );
            assert_eq!(response.status, 409);
            let logs = take_session_clear_logs();
            assert_eq!(logs.len(), 1, "{logs:?}");
            assert!(
                logs[0].contains("actor=owner")
                    && logs[0].contains("persona=ada")
                    && logs[0].contains("vendor=codex")
                    && logs[0].contains("mode=clear")
                    && logs[0].contains("outcome=refused"),
                "{logs:?}"
            );
        }
        // Dispatched: webhook route with a live listener accepts the reset.
        {
            let tmp = TempDir::new().unwrap();
            let state = HubState::new(HubServerConfig {
                store_path: tmp.path().join("store.redb"),
                repo_root: tmp.path().into(),
                home_override: Some(tmp.path().into()),
                ..HubServerConfig::default()
            });
            let sock = tmp.path().join("webhook.sock");
            let _listener = std::os::unix::net::UnixListener::bind(&sock).unwrap();
            let mut routes = RouteTable::default();
            routes.upsert(
                "ada",
                VendorRoute::Webhook { socket_path: sock },
                stamp::now(),
            );
            routes
                .save(Some(&tmp.path().join(".cache/agent-bus/routes.json")))
                .unwrap();
            let _ = take_session_clear_logs();
            reset_session(&state, "owner", "ada", "webhook-ada", Some("ada"), "clear").unwrap();
            let logs = take_session_clear_logs();
            assert_eq!(logs.len(), 1, "{logs:?}");
            assert!(
                logs[0].contains("vendor=webhook") && logs[0].contains("outcome=dispatched"),
                "{logs:?}"
            );
        }
        // Failed: supported route whose dispatch fails (absent webhook socket).
        {
            let tmp = TempDir::new().unwrap();
            let state = HubState::new(HubServerConfig {
                store_path: tmp.path().join("store.redb"),
                repo_root: tmp.path().into(),
                home_override: Some(tmp.path().into()),
                ..HubServerConfig::default()
            });
            let mut routes = RouteTable::default();
            routes.upsert(
                "ada",
                VendorRoute::Webhook {
                    socket_path: tmp.path().join("absent.sock"),
                },
                stamp::now(),
            );
            routes
                .save(Some(&tmp.path().join(".cache/agent-bus/routes.json")))
                .unwrap();
            let _ = take_session_clear_logs();
            let error = reset_session(&state, "owner", "ada", "webhook-ada", Some("ada"), "clear")
                .unwrap_err();
            assert_eq!(error.0, 502);
            let logs = take_session_clear_logs();
            assert_eq!(logs.len(), 1, "{logs:?}");
            assert!(logs[0].contains("outcome=failed"), "{logs:?}");
        }
        // Bulk refused items each log one refused line via the shared reset path.
        {
            let tmp = TempDir::new().unwrap();
            let state = HubState::new(HubServerConfig {
                store_path: tmp.path().join("store.redb"),
                repo_root: tmp.path().into(),
                home_override: Some(tmp.path().into()),
                ..HubServerConfig::default()
            });
            let owner = HubAuthority::Owner {
                login: "owner".into(),
            };
            let mut routes = RouteTable::default();
            routes.upsert(
                "ada",
                VendorRoute::Codex {
                    thread_id: "thread-fixture".into(),
                    cwd: None,
                },
                stamp::now(),
            );
            routes.upsert(
                "bob",
                VendorRoute::Codex {
                    thread_id: "thread-fixture-bob".into(),
                    cwd: None,
                },
                stamp::now(),
            );
            routes
                .save(Some(&tmp.path().join(".cache/agent-bus/routes.json")))
                .unwrap();
            let _ = take_session_clear_logs();
            let bulk = handle_post_session_bulk_action(
                &state,
                &owner,
                &HttpRequest::new("POST", "/fixture").with_json_body(&json!({"action":"clear"})),
            );
            assert_eq!(bulk.status, 200);
            // Exactly one log line per bulk target (two targets here).
            let logs = take_session_clear_logs();
            assert_eq!(logs.len(), 2, "{logs:?}");
            for persona in ["ada", "bob"] {
                let count = logs
                    .iter()
                    .filter(|l| {
                        l.contains(&format!("persona={persona}"))
                            && l.contains("vendor=codex")
                            && l.contains("outcome=refused")
                    })
                    .count();
                assert_eq!(count, 1, "persona={persona} logs={logs:?}");
            }
        }
    }

    #[test]
    fn read_only_reset_scan_keeps_supported_session_identity_pinned() {
        use fl_wire::identity::{RouteTable, VendorRoute};
        let tmp = TempDir::new().unwrap();
        let mut routes = RouteTable::default();
        routes.upsert(
            "ada",
            VendorRoute::Claude {
                pid: 0,
                session_id: "other-session".into(),
                socket_path: tmp.path().join("never-connect.sock"),
                key_path: None,
            },
            stamp::now(),
        );
        let path = tmp.path().join(".cache/agent-bus/routes.json");
        routes.save(Some(&path)).unwrap();
        let before = fs::read(&path).unwrap();
        let invalidations =
            crate::discovery::cost_counters::ROUTE_CACHE_INVALIDATIONS.with(Cell::get);
        let route = crate::lifecycle::lookup_reset_route_read_only(
            RouteFiles::for_home(Some(tmp.path())),
            session_route_query(Some("ada"), "wanted-session"),
        );
        assert!(
            route.is_none(),
            "a scanned supported route must not cross the requested native ID"
        );
        assert_eq!(fs::read(path).unwrap(), before);
        assert_eq!(
            crate::discovery::cost_counters::ROUTE_CACHE_INVALIDATIONS.with(Cell::get),
            invalidations
        );
    }

    #[test]
    fn refused_reforge_preflight_preserves_alias_queues_and_model_overrides() {
        use fl_wire::identity::{RouteTable, VendorRoute};
        for corruption in ["deleted", "corrupt"] {
            let tmp = TempDir::new().unwrap();
            let state = HubState::new(HubServerConfig {
                store_path: tmp.path().join("store.redb"),
                repo_root: tmp.path().into(),
                home_override: Some(tmp.path().into()),
                ..HubServerConfig::default()
            });
            let store = state.open_store().unwrap();
            store
                .register_agent(RegisterAgentArgs {
                    display_name: "Ada".into(),
                    email: None,
                    project: "ferroloop".into(),
                    role: AgentRole::Custom("council-chair".into()),
                    extra_areas: vec![],
                    create_area: true,
                    replace: false,
                    at: stamp::now(),
                    by: "owner".into(),
                })
                .unwrap();
            if corruption == "deleted" {
                fl_core::agent::delete_role(&*store, "council-chair").unwrap();
            } else {
                store
                    .upsert_state(UpsertStateArgs {
                        scope: StateScope::Workspace,
                        slug: "role-council-chair".into(),
                        sensitivity: SensitivityPatch::Inherit,
                        payload: StatePayload::Runtime(RuntimeEntry {
                            value: json!({"invalid": "guidance"}),
                            merge_mode: fl_core::state::MergeMode::LastWriter,
                        }),
                        at: stamp::now(),
                        by: "owner".into(),
                    })
                    .unwrap();
            }
            drop(store);
            let socket = tmp.path().join("reset.sock");
            let listener = std::os::unix::net::UnixListener::bind(&socket).unwrap();
            listener.set_nonblocking(true).unwrap();
            let mut routes = RouteTable::default();
            routes.upsert(
                "ada",
                VendorRoute::Webhook {
                    socket_path: socket,
                },
                stamp::now(),
            );
            routes
                .save(Some(&tmp.path().join(".cache/agent-bus/routes.json")))
                .unwrap();
            let keys = ["webhook-ada", "raw-alias", "ada"];
            for key in keys {
                // Seed the queues directly: this fixture must not run discovery or route probes.
                state.prompt_queues.lock().unwrap().enqueue(
                    key,
                    crate::DirectPromptInput {
                        claude_terminal: false,
                        claude_binding: None,
                        intended_vendor: None,
                        empty_id_placeholder: false,
                        pinned_native_session: false,
                        queue_target: None,
                        intended_codex_thread_id: None,
                        codex_registration: None,
                        persona: Some("ada".into()),
                        prompt: format!("prompt-{key}"),
                        effective_body: format!("body-{key}"),
                        by: "owner".into(),
                        attachments: vec![],
                    },
                );
                state.set_session_model_override(
                    key,
                    session_actions::ModelOverride::new(
                        format!("model-{key}"),
                        Some(format!("thinking-{key}")),
                    ),
                );
            }
            let before: Vec<_> = keys
                .iter()
                .map(|key| (state.session_queue(key), state.session_model_override(key)))
                .collect();
            let error = reset_session(&state, "owner", keys[1], keys[0], Some(keys[2]), "reforge")
                .unwrap_err();
            assert_eq!(error.0, 400, "{corruption}: {error:?}");
            assert!(
                error.1["error"]
                    .as_str()
                    .unwrap()
                    .contains("missing or deleted"),
                "{error:?}"
            );
            for (key, expected) in keys.iter().zip(before) {
                assert_eq!(
                    (state.session_queue(key), state.session_model_override(key)),
                    expected,
                    "{corruption}: {key}"
                );
            }
            assert_eq!(
                listener.accept().unwrap_err().kind(),
                std::io::ErrorKind::WouldBlock,
                "preflight refusal must dispatch no reset"
            );
        }
    }

    #[test]
    fn recast_explicit_reforge_uses_current_registration_despite_opaque_hydration() {
        let tmp = TempDir::new().unwrap();
        let state = HubState::new(HubServerConfig {
            store_path: tmp.path().join("store.redb"),
            repo_root: tmp.path().into(),
            home_override: Some(tmp.path().into()),
            owner_token: Some("owner-secret".into()),
            ..HubServerConfig::default()
        });
        state
            .open_store()
            .unwrap()
            .register_agent(RegisterAgentArgs {
                display_name: "Ada".into(),
                email: None,
                project: "old-project".into(),
                role: AgentRole::Assistant,
                extra_areas: vec![],
                create_area: true,
                replace: false,
                at: stamp::now(),
                by: "owner".into(),
            })
            .unwrap();
        let script = tmp.path().join("hydrate-fixture");
        std::fs::write(
            &script,
            "#!/bin/sh\nprintf '%s\\n' '{\"Ada\":\"STALE OPAQUE ASSISTANT\"}'\n",
        )
        .unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
        with_hydrate_lock(|| {
            let previous = std::env::var_os("FL_HUB_AGENT_HYDRATE_BIN");
            unsafe {
                std::env::set_var("FL_HUB_AGENT_HYDRATE_BIN", &script);
            }
            for role in ["custom:council-chair", "assistant"] {
                let response = crate::handle_http_request(
                    &state,
                    &HttpRequest::new("POST", "/api/v1/agents/ada/recast")
                        .with_header("Authorization", "Bearer owner-secret")
                        .with_json_body(
                            &json!({"project":"new-project", "role":role, "create_area":true}),
                        ),
                );
                assert_eq!(response.status, 200);
                let prompt = build_reforge_prompt(&state, "ada").unwrap();
                assert!(prompt.contains("--project new-project"), "{prompt}");
                assert!(!prompt.contains("STALE OPAQUE"), "{prompt}");
                assert!(
                    prompt.contains(&format!("--role {role} --replace")),
                    "{prompt}"
                );
                if role == "custom:council-chair" {
                    assert!(prompt.contains("preferred contact"), "{prompt}");
                    assert!(!prompt.contains("roles/council-chair.md"), "{prompt}");
                }
            }
            unsafe {
                match previous {
                    Some(value) => std::env::set_var("FL_HUB_AGENT_HYDRATE_BIN", value),
                    None => std::env::remove_var("FL_HUB_AGENT_HYDRATE_BIN"),
                }
            }
        });
    }

    fn wire_status_fixture() -> (TempDir, HubState) {
        let tmp = TempDir::new().unwrap();
        let state = HubState::new(HubServerConfig {
            store_path: tmp.path().join("store.redb"),
            repo_root: tmp.path().into(),
            home_override: Some(tmp.path().into()),
            owner_token: Some("owner-secret".into()),
            ..HubServerConfig::default()
        });
        (tmp, state)
    }

    fn get_wire_status(state: &HubState) -> HttpResponse {
        crate::handle_http_request(
            state,
            &HttpRequest::new("GET", "/api/v1/wire/status")
                .with_header("Authorization", "Bearer owner-secret"),
        )
    }

    fn seed_wire_ack_receipt(state: &HubState) -> MessageId {
        use fl_core::ferrowire::WireQueueGuardArm;

        let store = state.open_store().unwrap();
        let (message, receipts) = store
            .send_wire(SendWireArgs {
                id: None,
                sender_id: None,
                sender_name: "sender".into(),
                sender_host: None,
                to: WireAddress::AgentName("recipient".into()),
                kind: MessageKind::Mail,
                urgency: MessageUrgency::Normal,
                durable: true,
                subject: "Held mail".into(),
                body: "Exact ACK".into(),
                reply_to: None,
                thread_id: None,
                deadline_at: None,
                at: stamp::now(),
            })
            .unwrap();
        assert_eq!(
            store.arm_wire_queue_guard(&receipts[0], true).unwrap(),
            WireQueueGuardArm::Armed,
        );
        message.id
    }

    fn wire_ack_fixture() -> (TempDir, HubState) {
        let tmp = TempDir::new().unwrap();
        let mut state = HubState::new(HubServerConfig {
            store_path: tmp.path().join("store.redb"),
            repo_root: tmp.path().into(),
            home_override: Some(tmp.path().into()),
            owner_token: Some("owner-secret".into()),
            peer_token: Some("peer-secret".into()),
            ..HubServerConfig::default()
        });
        state.store_backend = Some(fl_store::BackendKind::Ferro);
        (tmp, state)
    }

    fn workspace_ack_daemon(
        tmp: &TempDir,
        state: &HubState,
        store: std::sync::Arc<AnyStore>,
    ) -> fl_wire::daemon::DaemonHandle {
        let socket_path = tmp.path().join("wire-ack.sock");
        let daemon = fl_wire::daemon::spawn_workspace_daemon(
            store,
            fl_wire::daemon::DaemonConfig {
                node_id: "hub-ack-test".into(),
                host: "hub-ack-test".into(),
                socket_path: socket_path.clone(),
                routes_path: crate::discovery::route_table_path(Some(tmp.path())),
                home_override: Some(tmp.path().into()),
                listen_addr: None,
                peers: vec![],
                psk: vec![],
            },
        )
        .unwrap();
        state.set_wire_socket(Some(socket_path));
        daemon
    }

    fn wire_ack_post(id: impl serde::Serialize) -> HttpRequest {
        HttpRequest::new("POST", "/api/v1/wire/ack")
            .with_json_body(&json!({ "id": id, "recipient": " Recipient " }))
    }

    #[test]
    fn wire_http_ack_reaches_matching_daemon_with_exact_receipt() {
        use fl_wire::daemon::{LocalClient, LocalEvent};

        let (tmp, state) = wire_ack_fixture();
        let owner_id = seed_wire_ack_receipt(&state);
        let peer_id = seed_wire_ack_receipt(&state);
        let store = fl_store::open_store(&tmp.path().join("store.fls")).unwrap();
        let daemon = workspace_ack_daemon(&tmp, &state, std::sync::Arc::new(store));
        let mut subscriber =
            LocalClient::connect(daemon.socket_path(), Duration::from_secs(2)).unwrap();
        subscriber
            .subscribe(Some("recipient".into()), None)
            .unwrap();
        assert_eq!(
            crate::handle_http_request(&state, &wire_ack_post(&owner_id)).status,
            401
        );

        let mut events = state.subscribe();
        for (message_id, token) in [
            (owner_id, "Bearer owner-secret"),
            (peer_id, "Bearer peer-secret"),
        ] {
            let response = crate::handle_http_request(
                &state,
                &wire_ack_post(&message_id)
                    .with_header("Authorization", token)
                    .with_header("X-Fl-Agent", "recipient"),
            );
            assert_eq!(response.status, 200);
            let body = response.json_value().unwrap();
            let Some(LocalEvent::Receipt { receipt }) =
                subscriber.wait_for_event(Duration::from_secs(2)).unwrap()
            else {
                panic!("Wire daemon did not observe the exact Hub acknowledgement");
            };
            assert_eq!(receipt.message_id, message_id);
            assert_eq!(receipt.status, DeliveryStatus::Acked);
            assert_eq!(receipt.attempts, 0);
            assert_eq!(
                body,
                json!({ "message_id": message_id, "by": "recipient", "receipt": receipt })
            );
            let event = events.try_recv().unwrap();
            assert_eq!(
                (event.channel.as_str(), event.event.as_str()),
                ("wire", "message_acked")
            );
            assert_eq!(event.data, body);
        }
    }

    #[test]
    fn wire_http_ack_leaves_same_receipt_in_another_daemon_store_unattempted() {
        let (tmp, state) = wire_ack_fixture();
        let id = seed_wire_ack_receipt(&state);
        let other =
            std::sync::Arc::new(fl_store::open_store(&tmp.path().join("other.fls")).unwrap());
        {
            let store = state.open_store().unwrap();
            let message = store.get_wire_message(&id).unwrap().unwrap();
            let receipts = store.list_wire_receipts(&id).unwrap();
            other.import_wire_batch(&[message], &receipts).unwrap();
            assert_eq!(other.list_wire_receipts(&id).unwrap(), receipts);
        }
        let _daemon = workspace_ack_daemon(&tmp, &state, other.clone());

        let response = crate::handle_http_request(
            &state,
            &wire_ack_post(&id).with_header("Authorization", "Bearer owner-secret"),
        );
        assert_eq!(response.status, 200);
        assert!(other.list_wire_receipts(&id).unwrap()[0].is_unattempted());
        let store = state.open_store().unwrap();
        let receipt = &store.list_wire_receipts(&id).unwrap()[0];
        assert_eq!(receipt.status, DeliveryStatus::Acked);
        assert_eq!(response.json_value().unwrap()["receipt"], json!(receipt));
    }

    #[cfg(unix)]
    #[test]
    fn wire_http_ack_keeps_redb_on_hubs_current_file_after_replacement() {
        use fl_store::BackendKind;
        use fl_wire::daemon::LocalClient;

        let (tmp, mut state) = wire_ack_fixture();
        state.store_backend = Some(BackendKind::Redb);
        let id = seed_wire_ack_receipt(&state);
        let active = &state.config.store_path;
        let replacement = tmp.path().join("replacement.redb");
        fs::copy(active, &replacement).unwrap();

        let detached =
            std::sync::Arc::new(fl_store::open_store_file(active, BackendKind::Redb).unwrap());
        let detached_binding = RegistryAuthorityIdentity::from_store(&detached).unwrap();
        let daemon = workspace_ack_daemon(&tmp, &state, detached.clone());

        fs::rename(active, tmp.path().join("detached.redb")).unwrap();
        fs::rename(replacement, active).unwrap();
        let current_binding = {
            let store = state.open_store().unwrap();
            assert!(store.list_wire_receipts(&id).unwrap()[0].is_unattempted());
            RegistryAuthorityIdentity::from_store(&store).unwrap()
        };
        assert_eq!(current_binding, detached_binding);

        let mut client =
            LocalClient::connect(daemon.socket_path(), Duration::from_secs(2)).unwrap();
        assert!(matches!(
            client
                .acknowledge_workspace_receipt(current_binding, id.clone(), "recipient".into())
                .unwrap(),
            Some(WorkspaceReceiptAck::StoreMismatch)
        ));

        let response = crate::handle_http_request(
            &state,
            &wire_ack_post(&id).with_header("Authorization", "Bearer owner-secret"),
        );
        assert_eq!(response.status, 200);
        let store = state.open_store().unwrap();
        let receipt = store.list_wire_receipts(&id).unwrap().remove(0);
        assert_eq!(receipt.status, DeliveryStatus::Acked);
        assert_eq!(receipt.attempts, 0);
        assert_eq!(response.json_value().unwrap()["receipt"], json!(receipt));
        assert!(detached.list_wire_receipts(&id).unwrap()[0].is_unattempted());
    }

    #[test]
    fn wire_http_ack_preserves_pruned_message_error_on_active_and_inactive_daemon() {
        let (tmp, state) = wire_ack_fixture();
        let id = seed_wire_ack_receipt(&state);
        let store =
            std::sync::Arc::new(fl_store::open_store(&tmp.path().join("store.fls")).unwrap());
        let now = stamp::now();
        store
            .update_wire_receipt(&id, "recipient", DeliveryStatus::Acked, false, now.clone())
            .unwrap();
        let before = fl_core::At::from_unix_millis(
            now.unix_millis() + fl_core::ferrowire::DURABLE_WIRE_RETENTION_MS + 1,
        );
        assert_eq!(store.prune_wire(before).unwrap(), 1);
        let _daemon = workspace_ack_daemon(&tmp, &state, store);

        let req = wire_ack_post(&id).with_header("Authorization", "Bearer owner-secret");
        let expected = json!({ "error": format!("no such wire message: {id}") });
        let active = crate::handle_http_request(&state, &req);
        assert_eq!(active.status, 400);
        assert_eq!(active.json_value().unwrap(), expected);
        state.set_wire_socket(Some(tmp.path().join("absent.sock")));
        let inactive = crate::handle_http_request(&state, &req);
        assert_eq!(inactive.status, 400);
        assert_eq!(inactive.json_value().unwrap(), expected);
    }

    #[test]
    fn wire_http_ack_legacy_rejection_falls_back_but_lost_response_never_writes_twice() {
        use std::io::{BufRead, BufReader, Write};
        use std::os::unix::net::UnixListener;

        for legacy in [true, false] {
            let (tmp, state) = wire_ack_fixture();
            let id = seed_wire_ack_receipt(&state);
            let sock = tmp.path().join("fake-wire.sock");
            let listener = UnixListener::bind(&sock).unwrap();
            let _fixture = fl_wire::test_isolation::register_unix_socket(&sock).unwrap();
            state.set_wire_socket(Some(sock));
            let store = fl_store::open_store(&tmp.path().join("store.fls")).unwrap();
            let before = store.wire_receipts_after(0).unwrap().len();
            let daemon_id = id.clone();
            let fake = std::thread::spawn(move || {
                let (mut stream, _) = listener.accept().unwrap();
                let mut line = String::new();
                BufReader::new(&stream).read_line(&mut line).unwrap();
                assert!(matches!(
                    serde_json::from_str(&line).unwrap(),
                    fl_wire::daemon::LocalRequest::AckWorkspaceReceipt { message_id, .. }
                        if message_id == daemon_id
                ));
                if legacy {
                    stream
                        .write_all(b"{\"status\":\"error\",\"message\":\"unknown operation\"}\n")
                        .unwrap();
                } else {
                    store
                        .update_wire_receipt(
                            &daemon_id,
                            "recipient",
                            DeliveryStatus::Acked,
                            false,
                            stamp::now(),
                        )
                        .unwrap();
                    // Disconnect after persistence, before the Hub receives a reply.
                }
            });
            let response = crate::handle_http_request(
                &state,
                &wire_ack_post(&id).with_header("Authorization", "Bearer owner-secret"),
            );
            fake.join().unwrap();
            assert_eq!(response.status, if legacy { 200 } else { 503 });
            let store = state.open_store().unwrap();
            assert_eq!(
                store.list_wire_receipts(&id).unwrap()[0].status,
                DeliveryStatus::Acked
            );
            assert_eq!(store.wire_receipts_after(0).unwrap().len(), before + 1);
        }
    }

    #[test]
    fn owner_wire_http_ack_falls_back_only_when_the_daemon_is_inactive() {
        use std::os::unix::net::UnixListener;

        let (tmp, state) = wire_ack_fixture();
        let message_id = seed_wire_ack_receipt(&state);
        let req = HttpRequest::new("POST", "/api/v1/wire/ack")
            .with_header("Authorization", "Bearer owner-secret")
            .with_json_body(&json!({ "message_id": message_id, "by": "recipient" }));

        let socket_path = tmp.path().join("unavailable-wire-ack.sock");
        let listener = UnixListener::bind(&socket_path).unwrap();
        let _fixture = fl_wire::test_isolation::register_unix_socket(&socket_path).unwrap();
        state.set_wire_socket(Some(socket_path));
        let response = crate::handle_http_request(&state, &req);
        assert_eq!(response.status, 503);
        let store = state.open_store().unwrap();
        assert!(store.list_wire_receipts(&message_id).unwrap()[0].is_unattempted());
        drop(store);
        drop(listener);

        state.set_wire_socket(Some(tmp.path().join("missing-wire-ack.sock")));
        let response = crate::handle_http_request(&state, &req);
        assert_eq!(response.status, 200);
        let store = state.open_store().unwrap();
        let receipt = store.list_wire_receipts(&message_id).unwrap().remove(0);
        assert_eq!(receipt.status, DeliveryStatus::Acked);
        assert_eq!(receipt.attempts, 0);
        assert_eq!(response.json_value().unwrap()["receipt"], json!(receipt));
    }

    #[test]
    fn wire_status_requires_authentication() {
        let (_tmp, state) = wire_status_fixture();
        let unauth =
            crate::handle_http_request(&state, &HttpRequest::new("GET", "/api/v1/wire/status"));
        assert_eq!(unauth.status, 401);
    }

    #[test]
    fn wire_status_inactive_when_socket_missing_or_refused_with_store_pending_fallback() {
        let (tmp, state) = wire_status_fixture();
        let store = state.open_store().unwrap();
        let created_at = fl_core::at::At::from_unix_millis(1_700_000_000_000);
        store
            .send_wire(SendWireArgs {
                id: None,
                sender_id: None,
                sender_name: "ferris".into(),
                sender_host: None,
                to: WireAddress::AgentName("Felix".into()),
                kind: MessageKind::Mail,
                urgency: MessageUrgency::Normal,
                durable: true,
                subject: "Pending check".into(),
                body: "Body".into(),
                reply_to: None,
                thread_id: None,
                deadline_at: None,
                at: created_at.clone(),
            })
            .unwrap();
        drop(store);

        // 1. Missing socket file (and missing parent directory).
        for sock_path in [
            tmp.path().join("missing-wire.sock"),
            tmp.path().join("missing-dir").join("fl-wire.sock"),
        ] {
            state.set_wire_socket(Some(sock_path));
            let resp = get_wire_status(&state);
            assert_eq!(resp.status, 200);
            let body = resp.json_value().unwrap();
            assert_eq!(body["daemon"], "inactive");
            assert!(body["dispatch_diagnostics"].is_null());
            assert_eq!(body["pending_recipients_available"], json!(true));
            let pending = body["pending_recipients"].as_array().unwrap();
            assert_eq!(pending.len(), 1);
            assert_eq!(pending[0]["recipient"], "felix");
            assert_eq!(pending[0]["pending_count"], 1);
            assert_eq!(
                pending[0]["oldest_pending_at"],
                serde_json::to_value(&created_at).unwrap()
            );
            assert!(pending[0]["oldest_pending_age_ms"].as_u64().is_some());
        }

        // 2. Connection refused (bound and closed UnixListener leaving stale socket file).
        let refused_sock = tmp.path().join("refused-wire.sock");
        let listener = std::os::unix::net::UnixListener::bind(&refused_sock).unwrap();
        #[cfg(target_os = "linux")]
        {
            use std::os::fd::AsRawFd;

            // A concurrent fork can hold the listener open until exec.
            // SAFETY: listener owns the descriptor throughout this call.
            let result = unsafe { libc::shutdown(listener.as_raw_fd(), libc::SHUT_RDWR) };
            assert_eq!(result, 0, "{}", std::io::Error::last_os_error());
        }
        drop(listener);
        assert!(refused_sock.exists());

        state.set_wire_socket(Some(refused_sock));
        let resp = get_wire_status(&state);
        assert_eq!(resp.status, 200);
        let body = resp.json_value().unwrap();
        assert_eq!(body["daemon"], "inactive");
        assert!(body["dispatch_diagnostics"].is_null());
        assert_eq!(body["pending_recipients_available"], json!(true));
        let pending = body["pending_recipients"].as_array().unwrap();
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0]["recipient"], "felix");
        assert_eq!(pending[0]["pending_count"], 1);
    }

    #[test]
    fn wire_status_reports_pending_recipients_unavailable_when_store_fails_to_open() {
        use std::io::{BufRead, BufReader, Write};
        use std::os::unix::net::UnixListener;

        let tmp = TempDir::new().unwrap();
        let parent_file = tmp.path().join("not-a-dir");
        std::fs::write(&parent_file, b"regular file").unwrap();
        let state = HubState::new(HubServerConfig {
            store_path: parent_file.join("store.redb"),
            repo_root: tmp.path().into(),
            home_override: Some(tmp.path().into()),
            owner_token: Some("owner-secret".into()),
            ..HubServerConfig::default()
        });
        assert!(state.open_store().is_err());

        // 1. Inactive socket + broken store -> pending_recipients_available == false.
        state.set_wire_socket(Some(tmp.path().join("missing-wire.sock")));
        let resp = get_wire_status(&state);
        assert_eq!(resp.status, 200);
        let body = resp.json_value().unwrap();
        assert_eq!(body["daemon"], "inactive");
        assert!(body["dispatch_diagnostics"].is_null());
        assert_eq!(body["pending_recipients_available"], json!(false));
        assert_eq!(body["pending_recipients"], json!([]));

        // 2. Unreachable socket + broken store -> pending_recipients_available == false.
        let bad_sock = tmp.path().join("bad-wire.sock");
        let bad_listener = UnixListener::bind(&bad_sock).unwrap();
        let bad_handle = std::thread::spawn(move || {
            let (mut stream, _) = bad_listener.accept().unwrap();
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut line = String::new();
            let _ = reader.read_line(&mut line);
            let _ = stream.write_all(b"{invalid\n");
            let _ = stream.flush();
        });
        state.set_wire_socket(Some(bad_sock));
        let resp = get_wire_status(&state);
        assert_eq!(resp.status, 200);
        let body = resp.json_value().unwrap();
        assert_eq!(body["daemon"], "unreachable");
        assert!(body["dispatch_diagnostics"].is_null());
        assert_eq!(body["pending_recipients_available"], json!(false));
        assert_eq!(body["pending_recipients"], json!([]));
        let _ = bad_handle.join();
    }

    #[test]
    fn wire_status_unreachable_on_timeout_invalid_json_and_eof() {
        use std::io::{BufRead, BufReader, Write};
        use std::os::unix::net::UnixListener;

        let (tmp, state) = wire_status_fixture();
        let store = state.open_store().unwrap();
        store
            .send_wire(SendWireArgs {
                id: None,
                sender_id: None,
                sender_name: "ferris".into(),
                sender_host: None,
                to: WireAddress::AgentName("kacey".into()),
                kind: MessageKind::Mail,
                urgency: MessageUrgency::Normal,
                durable: true,
                subject: "Pending on unreachable".into(),
                body: "Body".into(),
                reply_to: None,
                thread_id: None,
                deadline_at: None,
                at: fl_core::at::At::from_unix_millis(1_700_000_000_500),
            })
            .unwrap();
        drop(store);

        // 1. Stall past timeout -> must report "unreachable", never "inactive".
        let stall_sock = tmp.path().join("stall-wire.sock");
        let stall_listener = UnixListener::bind(&stall_sock).unwrap();
        let stall_handle = std::thread::spawn(move || {
            let (stream, _) = stall_listener.accept().unwrap();
            let mut reader = BufReader::new(stream);
            let mut line = String::new();
            let _ = reader.read_line(&mut line);
            std::thread::sleep(WIRE_STATUS_RPC_TIMEOUT + Duration::from_millis(200));
        });
        state.set_wire_socket(Some(stall_sock));
        let resp = get_wire_status(&state);
        assert_eq!(resp.status, 200);
        let body = resp.json_value().unwrap();
        assert_eq!(body["daemon"], "unreachable");
        assert_ne!(body["daemon"], "inactive");
        assert!(body["dispatch_diagnostics"].is_null());
        assert_eq!(body["pending_recipients_available"], json!(true));
        assert_eq!(body["pending_recipients"][0]["recipient"], "kacey");
        assert_eq!(body["pending_recipients"][0]["pending_count"], 1);
        let _ = stall_handle.join();

        // 2. Immediate EOF after accepting.
        let eof_sock = tmp.path().join("eof-wire.sock");
        let eof_listener = UnixListener::bind(&eof_sock).unwrap();
        let eof_handle = std::thread::spawn(move || {
            let (stream, _) = eof_listener.accept().unwrap();
            drop(stream);
        });
        state.set_wire_socket(Some(eof_sock));
        let resp = get_wire_status(&state);
        assert_eq!(resp.status, 200);
        let body = resp.json_value().unwrap();
        assert_eq!(body["daemon"], "unreachable");
        assert!(body["dispatch_diagnostics"].is_null());
        assert_eq!(body["pending_recipients_available"], json!(true));
        assert_eq!(body["pending_recipients"][0]["recipient"], "kacey");
        let _ = eof_handle.join();

        // 3. Invalid JSON response.
        let bad_sock = tmp.path().join("bad-json-wire.sock");
        let bad_listener = UnixListener::bind(&bad_sock).unwrap();
        let bad_handle = std::thread::spawn(move || {
            let (mut stream, _) = bad_listener.accept().unwrap();
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut line = String::new();
            let _ = reader.read_line(&mut line);
            let _ = stream.write_all(b"{not-valid-json\n");
            let _ = stream.flush();
        });
        state.set_wire_socket(Some(bad_sock));
        let resp = get_wire_status(&state);
        assert_eq!(resp.status, 200);
        let body = resp.json_value().unwrap();
        assert_eq!(body["daemon"], "unreachable");
        assert!(body["dispatch_diagnostics"].is_null());
        assert_eq!(body["pending_recipients_available"], json!(true));
        assert_eq!(body["pending_recipients"][0]["recipient"], "kacey");
        let _ = bad_handle.join();
    }

    #[test]
    fn wire_status_active_supported_empty_and_unsupported_older_daemon() {
        use fl_wire::daemon::{DaemonStatus, LocalResponse, RecipientPendingSummary};
        use fl_wire::dispatch_diagnostics::{DiagnosticsScope, DispatchDiagnostics};
        use std::io::{BufRead, BufReader, Write};
        use std::os::unix::net::UnixListener;

        let (tmp, state) = wire_status_fixture();
        let started_at = fl_core::at::At::from_unix_millis(1_700_000_001_000);

        // 1. Supported-empty state (`records: []`).
        let empty_sock = tmp.path().join("active-empty.sock");
        let empty_listener = UnixListener::bind(&empty_sock).unwrap();
        let empty_sock_for_status = empty_sock.clone();
        let started_for_status = started_at.clone();
        let empty_handle = std::thread::spawn(move || {
            let (mut stream, _) = empty_listener.accept().unwrap();
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut req_line = String::new();
            let _ = reader.read_line(&mut req_line);
            let resp = LocalResponse::Status(DaemonStatus {
                node_id: "node-1".into(),
                host: "host-1".into(),
                socket_path: empty_sock_for_status,
                listen_addr: None,
                connected_peers: vec![],
                routes: vec![],
                dispatch_diagnostics: Some(DispatchDiagnostics {
                    schema_version: 1,
                    instance_nonce: Some("0123456789abcdef0123456789abcdef".into()),
                    instance_started_at: started_for_status,
                    scope: DiagnosticsScope::DaemonLifetime,
                    records: vec![],
                    global_capacity_exhausted: false,
                    diagnostics_partial: false,
                    omitted_evidence_total: 0,
                    omitted_evidence_total_saturated: false,
                    fence_recovery_attempts: Vec::new(),
                    fence_recovery_attention: Vec::new(),
                }),
                registration_diagnostics: vec![],
                pending_recipients: vec![],
                delivery_observations: vec![],
                delivery_observations_complete: Some(true),
                codex_queues: vec![],
            });
            writeln!(stream, "{}", serde_json::to_string(&resp).unwrap()).unwrap();
            stream.flush().unwrap();
        });
        state.set_wire_socket(Some(empty_sock));
        let resp = get_wire_status(&state);
        assert_eq!(resp.status, 200);
        let body = resp.json_value().unwrap();
        assert_eq!(body["daemon"], "active");
        assert_eq!(body["dispatch_diagnostics"]["schema_version"], 1);
        assert_eq!(
            body["dispatch_diagnostics"]["instance_nonce"],
            "0123456789abcdef0123456789abcdef"
        );
        assert_eq!(body["dispatch_diagnostics"]["scope"], "daemon_lifetime");
        assert_eq!(body["dispatch_diagnostics"]["records"], json!([]));
        assert_eq!(body["pending_recipients_available"], json!(true));
        assert_eq!(body["pending_recipients"], json!([]));
        assert!(body.get("delivery_observations").is_none());
        assert_eq!(body["delivery_observations_complete"], true);
        let _ = empty_handle.join();

        // 2. Unsupported state (`dispatch_diagnostics: None` from an older daemon).
        let legacy_sock = tmp.path().join("active-legacy.sock");
        let legacy_listener = UnixListener::bind(&legacy_sock).unwrap();
        let legacy_sock_for_status = legacy_sock.clone();
        let legacy_handle = std::thread::spawn(move || {
            let (mut stream, _) = legacy_listener.accept().unwrap();
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut req_line = String::new();
            let _ = reader.read_line(&mut req_line);
            let resp = LocalResponse::Status(DaemonStatus {
                node_id: "node-legacy".into(),
                host: "host-legacy".into(),
                socket_path: legacy_sock_for_status,
                listen_addr: None,
                connected_peers: vec![],
                routes: vec![],
                dispatch_diagnostics: None,
                registration_diagnostics: vec![],
                pending_recipients: vec![RecipientPendingSummary {
                    recipient: "felix".into(),
                    pending_count: 2,
                    oldest_pending_at: Some(started_at),
                    oldest_pending_age_ms: Some(1500),
                    hold_reason: None,
                    awaiting_daemon_count: 0,
                    oldest_awaiting_daemon_at: None,
                    oldest_awaiting_daemon_age_ms: None,
                }],
                delivery_observations: vec![],
                delivery_observations_complete: None,
                codex_queues: vec![],
            });
            writeln!(stream, "{}", serde_json::to_string(&resp).unwrap()).unwrap();
            stream.flush().unwrap();
        });
        state.set_wire_socket(Some(legacy_sock));
        let resp = get_wire_status(&state);
        assert_eq!(resp.status, 200);
        let body = resp.json_value().unwrap();
        assert_eq!(body["daemon"], "active");
        assert!(body["dispatch_diagnostics"].is_null());
        assert_eq!(body["pending_recipients_available"], json!(true));
        assert_eq!(body["pending_recipients"].as_array().unwrap().len(), 1);
        assert_eq!(body["pending_recipients"][0]["recipient"], "felix");
        assert_eq!(body["pending_recipients"][0]["pending_count"], 2);
        assert_eq!(body["pending_recipients"][0]["oldest_pending_age_ms"], 1500);
        assert!(body.get("delivery_observations").is_none());
        assert!(body.get("delivery_observations_complete").is_none());
        let _ = legacy_handle.join();
    }

    #[test]
    fn wire_status_active_allowlist_strips_secret_bearing_routes_and_socket_paths() {
        use fl_wire::daemon::{
            DaemonStatus, LocalResponse, RecipientPendingSummary, WireDeliveryObservation,
            WireDeliveryObservationReason,
        };
        use fl_wire::dispatch_diagnostics::{
            DiagnosticsScope, DispatchCallOutcome, DispatchDiagnostics, FailureStage,
            FenceDiagnostic, FenceReason, FenceRecoveryAttempt, FenceRecoveryAttention,
            FenceRecoveryOutcome, RouteAdapter, RouteDispatchObservation, SuppressionPhase,
        };
        use fl_wire::identity::{RouteEntry, VendorRoute};
        use std::io::{BufRead, BufReader, Write};
        use std::os::unix::net::UnixListener;

        const SECRET_SOCKET_PATH: &str = "/secret/codex-control.sock";
        let (tmp, state) = wire_status_fixture();
        let sock = tmp.path().join("active-secret-routes.sock");
        let listener = UnixListener::bind(&sock).unwrap();
        let sock_for_status = sock.clone();
        let sock_for_reason = sock.clone();
        let ts = fl_core::at::At::from_unix_millis(1_700_000_002_000);
        let ts_for_status = ts.clone();

        let server_handle = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut req_line = String::new();
            let _ = reader.read_line(&mut req_line);
            let req_val: serde_json::Value = serde_json::from_str(&req_line).unwrap();
            assert_eq!(req_val["op"], "status");
            assert_eq!(req_val["include_codex_queues"], true);
            let resp = LocalResponse::Status(DaemonStatus {
                node_id: "secret-node".into(),
                host: "secret-host".into(),
                socket_path: sock_for_status,
                listen_addr: Some("127.0.0.1:9999".into()),
                connected_peers: vec!["ws://peer.example/wire".into()],
                routes: vec![
                    RouteEntry {
                        persona: "felix".into(),
                        route: VendorRoute::Agy {
                            conversation_id: "cascade-secret".into(),
                            ls_pid: Some(4242),
                            ls_address: Some("127.0.0.1:41111".into()),
                            csrf_token: Some("SECRET_CSRF_TOKEN".into()),
                            agentapi_exe: Some(PathBuf::from("/secret/agentapi")),
                        },
                        updated_at: ts_for_status.clone(),
                        identity_at: None,
                        explicit: true,
                        hosted_id: Some("antigravity:felix".into()),
                        hydration_generation: Some("gen-1".into()),
                        registered_hosted_native_id: None,
                        external_rebind_from: None,
                        pid_start_time: None,
                    },
                    RouteEntry {
                        persona: "ada".into(),
                        route: VendorRoute::Claude {
                            pid: 5252,
                            session_id: "claude-session-1".into(),
                            socket_path: PathBuf::from("/secret/claude.sock"),
                            key_path: Some(PathBuf::from("/secret/key_path")),
                        },
                        updated_at: ts_for_status.clone(),
                        identity_at: None,
                        explicit: false,
                        hosted_id: None,
                        hydration_generation: None,
                        registered_hosted_native_id: None,
                        external_rebind_from: None,
                        pid_start_time: None,
                    },
                ],
                dispatch_diagnostics: Some(DispatchDiagnostics {
                    schema_version: 1,
                    instance_nonce: Some("fedcba9876543210fedcba9876543210".into()),
                    instance_started_at: ts_for_status.clone(),
                    scope: DiagnosticsScope::DaemonLifetime,
                    records: vec![FenceDiagnostic {
                        recipient: Some("felix".into()),
                        recipient_digest: None,
                        recipient_invalid: false,
                        trigger_message_id: Some(
                            "urn:uuid:01900000-0000-7000-8000-000000000099".into(),
                        ),
                        trigger_message_id_digest: None,
                        trigger_message_id_omitted: false,
                        hold_observed_at: ts_for_status.clone(),
                        phase: SuppressionPhase::RetainedFence,
                        first_reason: FenceReason::ReceiptWriteError,
                        decisive_reason: FenceReason::ReceiptWriteError,
                        failure_stages: vec![FailureStage::ReceiptWriteError],
                        omitted_failure_stages: 0,
                        omitted_failure_stages_saturated: false,
                        route_observations: vec![
                            RouteDispatchObservation {
                                adapter: RouteAdapter::Agy,
                                identity_digest: Some("sha256:1122334455667788".into()),
                                route_updated_at: Some(ts_for_status.clone()),
                                explicit: true,
                                outcome: DispatchCallOutcome::ReturnedOk,
                                native_refusal: None,
                                paste_settle_ms: None,
                            },
                            RouteDispatchObservation {
                                adapter: RouteAdapter::Claude,
                                identity_digest: Some("sha256:99aabbccddeeff00".into()),
                                route_updated_at: Some(ts_for_status.clone()),
                                explicit: false,
                                outcome: DispatchCallOutcome::ReturnedError,
                                native_refusal: None,
                                paste_settle_ms: None,
                            },
                        ],
                        omitted_route_observations: 0,
                        omitted_route_observations_saturated: false,
                        route_dispatch_calls: 2,
                        route_dispatch_calls_saturated: false,
                        registration_generation: None,
                        recognised_composer_payload: None,
                    }],
                    global_capacity_exhausted: false,
                    diagnostics_partial: false,
                    omitted_evidence_total: 0,
                    omitted_evidence_total_saturated: false,
                    fence_recovery_attempts: vec![
                        FenceRecoveryAttempt {
                            recipient: "felix".into(),
                            attempt: 3,
                            limit: 3,
                            at: ts_for_status.clone(),
                            outcome: FenceRecoveryOutcome::VendorSignIn,
                            busy_probe_count: None,
                        },
                        FenceRecoveryAttempt {
                            recipient: "ada".into(),
                            attempt: 1,
                            limit: 3,
                            at: ts_for_status.clone(),
                            outcome: FenceRecoveryOutcome::SeatBusy,
                            busy_probe_count: Some(300),
                        },
                        FenceRecoveryAttempt {
                            recipient: "/secret/recovery-diagnostic".into(),
                            attempt: 1,
                            limit: 3,
                            at: ts_for_status.clone(),
                            outcome: FenceRecoveryOutcome::Inconclusive,
                            busy_probe_count: None,
                        },
                    ],
                    fence_recovery_attention: vec![
                        FenceRecoveryAttention {
                            recipient: "felix".into(),
                            outcome: FenceRecoveryOutcome::VendorSignIn,
                            exhausted: true,
                            busy_since: None,
                            busy_elapsed_ms: None,
                        },
                        FenceRecoveryAttention {
                            recipient: "ada".into(),
                            outcome: FenceRecoveryOutcome::SeatBusyProlonged,
                            exhausted: false,
                            busy_since: Some(ts_for_status.clone()),
                            busy_elapsed_ms: Some(341_000),
                        },
                        FenceRecoveryAttention {
                            recipient: "/secret/recovery-diagnostic".into(),
                            outcome: FenceRecoveryOutcome::Inconclusive,
                            exhausted: false,
                            busy_since: None,
                            busy_elapsed_ms: None,
                        },
                    ],
                }),
                registration_diagnostics: vec![
                    fl_wire::dispatch_diagnostics::RouteRegistrationDiagnostic {
                        at: ts_for_status.clone(),
                        last_seen_at: None,
                        count: 1,
                        persona: "felix".into(),
                        outcome:
                            fl_wire::dispatch_diagnostics::RegistrationDiagnosticOutcome::Refused,
                        reason:
                            fl_wire::dispatch_diagnostics::RegistrationConflictReason::ForeignHostedEnv,
                        incumbent_adapter: Some(RouteAdapter::Agy),
                        challenger_adapter: RouteAdapter::Claude,
                        incumbent_hosted_id: Some("antigravity:felix".into()),
                        challenger_hosted_id: Some("/secret/claude.sock".into()),
                        incumbent_generation: Some("gen-1".into()),
                        challenger_generation: Some("bad space SECRET_CSRF_TOKEN".into()),
                        replace: false,
                        unverified_process: false,
                    },
                ],
                pending_recipients: vec![RecipientPendingSummary {
                    recipient: "felix".into(),
                    pending_count: 1,
                    oldest_pending_at: Some(ts_for_status.clone()),
                    oldest_pending_age_ms: Some(250),
                    hold_reason: Some(fl_wire::daemon::PendingHoldReason::DeadExplicitRoute),
                    awaiting_daemon_count: 0,
                    oldest_awaiting_daemon_at: None,
                    oldest_awaiting_daemon_age_ms: None,
                }],
                delivery_observations: vec![
                    WireDeliveryObservation {
                        message_id: MessageId(fl_core::ids::seq_iri(99)),
                        recipient_id: fl_core::ids::seq_iri(42),
                        observed_at: ts_for_status.clone(),
                        reason: WireDeliveryObservationReason::AwaitingHostedRoute,
                    },
                    WireDeliveryObservation {
                        message_id: MessageId(Iri::parse("file:/secret/wire-id").unwrap()),
                        recipient_id: fl_core::ids::seq_iri(42),
                        observed_at: ts_for_status.clone(),
                        reason: WireDeliveryObservationReason::AwaitingHostedRoute,
                    },
                    WireDeliveryObservation {
                        message_id: MessageId(fl_core::ids::seq_iri(101)),
                        recipient_id: Iri::parse("https://secret.example/wire-id").unwrap(),
                        observed_at: ts_for_status.clone(),
                        reason: WireDeliveryObservationReason::DeliveryUncertain,
                    },
                    WireDeliveryObservation {
                        message_id: MessageId(fl_core::ids::seq_iri(102)),
                        recipient_id: fl_core::ids::seq_iri(42),
                        observed_at: ts_for_status,
                        reason: WireDeliveryObservationReason::Unsupported,
                    },
                ],
                delivery_observations_complete: Some(false),
                codex_queues: vec![
                    fl_wire::daemon::CodexRouteQueueStatus {
                        persona: "felix".into(),
                        project: Some("ferroloop".into()),
                        thread_id: Some("SECRET_CODEX_THREAD".into()),
                        queue: fl_wire::daemon::CodexQueueInspection::Known {
                            depth: 3,
                            has_more: false,
                            estimated_oldest_age_secs: Some(9),
                            verified_codex_version:
                                fl_wire::daemon::VERIFIED_CODEX_QUEUE_RPC_VERSION.into(),
                        },
                    },
                    fl_wire::daemon::CodexRouteQueueStatus {
                        persona: "ada".into(),
                        project: Some("ferroloop".into()),
                        thread_id: Some("SECRET_CODEX_THREAD".into()),
                        queue: fl_wire::daemon::CodexQueueInspection::Unknown {
                            reason: format!(
                                "Codex app-server rejected `thread/queue/list`: thread not found: SECRET_CODEX_THREAD / secret_codex_thread via {SECRET_SOCKET_PATH} and {}",
                                sock_for_reason.display()
                            ),
                            verified_codex_version:
                                fl_wire::daemon::VERIFIED_CODEX_QUEUE_RPC_VERSION.into(),
                            detected_codex_version: Some(
                                fl_wire::daemon::VERIFIED_CODEX_QUEUE_RPC_VERSION.into(),
                            ),
                        },
                    },
                ],
            });
            writeln!(stream, "{}", serde_json::to_string(&resp).unwrap()).unwrap();
            stream.flush().unwrap();
        });

        state.set_wire_socket(Some(sock));
        let resp = get_wire_status(&state);
        assert_eq!(resp.status, 200);
        let raw_json = String::from_utf8(resp.body.clone()).unwrap();

        for forbidden in [
            "routes",
            "socket_path",
            "csrf",
            "token",
            "key_path",
            "SECRET_CSRF_TOKEN",
            "SECRET_CODEX_THREAD",
            "secret_codex_thread",
            SECRET_SOCKET_PATH,
            "codex-control.sock",
            "active-secret-routes.sock",
            "/secret/key_path",
            "/secret/claude.sock",
            "/secret/recovery-diagnostic",
            "/secret/wire-id",
            "secret.example",
        ] {
            assert!(
                !raw_json.contains(forbidden),
                "serialized GET /api/v1/wire/status leaked `{forbidden}` in: {raw_json}"
            );
        }

        let body = resp.json_value().unwrap();
        assert_eq!(body["daemon"], "active");
        assert_eq!(body["delivery_observations_complete"], false);
        assert_eq!(
            body["delivery_observations"],
            json!([{
                "message_id": fl_core::ids::seq_iri(99),
                "recipient_id": fl_core::ids::seq_iri(42),
                "observed_at": ts,
                "reason": "awaiting_hosted_route",
            }])
        );
        let rec = &body["dispatch_diagnostics"]["records"][0];
        assert_eq!(rec["recipient"], "felix");
        assert_eq!(rec["phase"], "retained_fence");
        assert_eq!(rec["decisive_reason"], "receipt_write_error");
        assert_eq!(rec["route_dispatch_calls"], 2);
        let attempts = body["dispatch_diagnostics"]["fence_recovery_attempts"]
            .as_array()
            .unwrap();
        assert_eq!(attempts.len(), 2);
        assert_eq!(
            attempts[0],
            json!({
                "recipient": "felix",
                "attempt": 3,
                "limit": 3,
                "at": ts,
                "outcome": "vendor_sign_in",
            })
        );
        assert_eq!(
            attempts[1],
            json!({
                "recipient": "ada",
                "attempt": 1,
                "limit": 3,
                "at": ts,
                "outcome": "seat_busy",
                "busy_probe_count": 300,
            })
        );
        assert_eq!(
            body["dispatch_diagnostics"]["fence_recovery_attention"],
            json!([
                {
                    "recipient": "felix",
                    "outcome": "vendor_sign_in",
                    "reason_label": "vendor sign-in screen",
                    "exhausted": true,
                },
                {
                    "recipient": "ada",
                    "outcome": "seat_busy_prolonged",
                    "reason_label": "seat has been in a turn for 5m 41s",
                    "exhausted": false,
                    "busy_since": ts,
                },
            ])
        );
        let obs = rec["route_observations"].as_array().unwrap();
        assert_eq!(obs.len(), 2);
        assert_eq!(obs[0]["adapter"], "agy");
        assert_eq!(obs[0]["identity_digest"], "sha256:1122334455667788");
        assert_eq!(obs[0]["explicit"], true);
        assert_eq!(obs[0]["outcome"], "returned_ok");
        assert_eq!(obs[1]["adapter"], "claude");
        assert_eq!(obs[1]["identity_digest"], "sha256:99aabbccddeeff00");
        assert_eq!(obs[1]["explicit"], false);
        assert_eq!(obs[1]["outcome"], "returned_error");
        assert_eq!(body["codex_queues"][0]["persona"], "felix");
        assert_eq!(body["codex_queues"][0]["project"], "ferroloop");
        assert!(body["codex_queues"][0].get("thread_id").is_none());
        assert_eq!(body["codex_queues"][0]["queue"]["state"], "known");
        assert_eq!(body["codex_queues"][0]["queue"]["depth"], 3);
        assert_eq!(body["codex_queues"][1]["persona"], "ada");
        assert!(body["codex_queues"][1].get("thread_id").is_none());
        assert_eq!(body["codex_queues"][1]["queue"]["state"], "unknown");
        let unknown_reason = body["codex_queues"][1]["queue"]["reason"].as_str().unwrap();
        assert!(
            unknown_reason.contains("`thread/queue/list`"),
            "{unknown_reason}"
        );
        assert!(unknown_reason.contains("[redacted]"), "{unknown_reason}");
        let _ = server_handle.join();
    }

    #[test]
    fn hub_codex_route_queue_status_redacts_thread_ids_and_paths_in_unknown_reason() {
        let row = fl_wire::daemon::CodexRouteQueueStatus {
            persona: "felix".into(),
            project: Some("ferroloop".into()),
            thread_id: Some("  01960000-ABCD-7000-8000-SECRETTHREAD  ".into()),
            queue: fl_wire::daemon::CodexQueueInspection::Unknown {
                reason: "can't reach `thread/queue/list` for 01960000-abcd-7000-8000-secretthread at '/Users/Secret User/.codex/app-server-control.sock' or C:\\Users\\secret_win\\codex.sock or \\\\.\\pipe\\secret_pipe or local.sock.".into(),
                verified_codex_version: "0.167.0".into(),
                detected_codex_version: Some("0.167.0".into()),
            },
        };
        let projected = HubCodexRouteQueueStatus::from_wire(row, Some(Path::new("local.sock")));
        let fl_wire::daemon::CodexQueueInspection::Unknown { reason, .. } = projected.queue else {
            panic!("expected Unknown");
        };
        for leaked in [
            "01960000",
            "secretthread",
            "Secret User",
            "app-server-control.sock",
            "secret_win",
            "secret_pipe",
            "local.sock",
        ] {
            assert!(
                !reason
                    .to_ascii_lowercase()
                    .contains(&leaked.to_ascii_lowercase()),
                "Unknown.reason leaked `{leaked}` in: {reason}"
            );
        }
        assert!(
            reason.contains("can't reach `thread/queue/list`"),
            "{reason}"
        );
        assert!(reason.ends_with("[redacted]."), "{reason}");

        // Future daemon state with unknown extra fields deserializes cleanly on GET /api/v1/wire/status
        // without degrading to Unreachable and without leaking unknown fields.
        let (tmp, state) = wire_status_fixture();
        let future_sock = tmp.path().join("future-state.sock");
        let future_listener = std::os::unix::net::UnixListener::bind(&future_sock).unwrap();
        let future_sock_for_json = future_sock.clone();
        let future_srv = std::thread::spawn(move || {
            use std::io::{BufRead, BufReader, Write};
            let (mut stream, _) = future_listener.accept().unwrap();
            let mut req_line = String::new();
            let _ = BufReader::new(stream.try_clone().unwrap()).read_line(&mut req_line);
            let req_val: serde_json::Value = serde_json::from_str(&req_line).unwrap();
            assert_eq!(req_val["include_codex_queues"], true);
            let raw_resp = json!({
                "status": "status",
                "node_id": "future-node",
                "host": "future-host",
                "socket_path": future_sock_for_json,
                "listen_addr": null,
                "connected_peers": [],
                "routes": [],
                "dispatch_diagnostics": null,
                "pending_recipients": [],
                "codex_queues": [
                    {
                        "persona": "felix",
                        "project": "ferroloop",
                        "thread_id": "SECRET_FUTURE_THREAD",
                        "queue": {
                            "state": "future_v2",
                            "extra": 42,
                            "secret_path": "/secret/future-codex.sock"
                        }
                    }
                ]
            });
            writeln!(stream, "{raw_resp}").unwrap();
            stream.flush().unwrap();
        });
        state.set_wire_socket(Some(future_sock));
        let resp = get_wire_status(&state);
        future_srv.join().unwrap();
        assert_eq!(resp.status, 200);
        let raw_body = String::from_utf8(resp.body.clone()).unwrap();
        assert!(!raw_body.contains("SECRET_FUTURE_THREAD"), "{raw_body}");
        assert!(!raw_body.contains("future-codex.sock"), "{raw_body}");
        assert!(!raw_body.contains("\"extra\""), "{raw_body}");
        let body = resp.json_value().unwrap();
        assert_eq!(body["daemon"], "active");
        assert_eq!(body["codex_queues"][0]["persona"], "felix");
        assert_eq!(
            body["codex_queues"][0]["queue"],
            json!({"state": "unsupported"})
        );
    }

    #[test]
    fn wire_status_dead_explicit_route_reports_dead_explicit_route_on_active_and_inactive_paths() {
        use fl_core::ferrowire::{MessageKind, MessageUrgency, SendWireArgs, WireAddress};
        use fl_wire::daemon::{DaemonConfig, spawn_daemon};
        use fl_wire::identity::{RouteTable, VendorRoute};

        let mut child = std::process::Command::new("sh")
            .args(["-c", "exit 0"])
            .spawn()
            .unwrap();
        let dead_pid = child.id();
        let _ = child.wait();

        let (tmp, state) = wire_status_fixture();
        let routes_path = crate::discovery::route_table_path(Some(tmp.path())).unwrap();
        let mut table = RouteTable::default();
        table.upsert_explicit_with_meta(
            "feira",
            VendorRoute::Claude {
                pid: dead_pid,
                session_id: "claude-dead-460".into(),
                socket_path: PathBuf::from("/secret/dead-claude.sock"),
                key_path: Some(PathBuf::from("/secret/dead-key")),
            },
            fl_core::at::At::from_unix_millis(1_700_000_000_100),
            Some("claude:feira".into()),
            Some("gen-1".into()),
            false,
        );
        table.save(Some(&routes_path)).unwrap();

        let store = state.open_store().unwrap();
        store
            .send_wire(SendWireArgs {
                id: None,
                sender_id: None,
                sender_name: "felix".into(),
                sender_host: None,
                to: WireAddress::AgentName("feira".into()),
                kind: MessageKind::Mail,
                urgency: MessageUrgency::Normal,
                durable: true,
                subject: "held mail".into(),
                body: "waiting on dead explicit route".into(),
                reply_to: None,
                thread_id: None,
                deadline_at: None,
                at: fl_core::at::At::from_unix_millis(1_700_000_000_500),
            })
            .unwrap();
        drop(store);

        // 1. Inactive daemon fallback annotates `hold_reason: "dead_explicit_route"` without leaking paths.
        state.set_wire_socket(Some(tmp.path().join("inactive-wire.sock")));
        let inactive_resp = get_wire_status(&state);
        assert_eq!(inactive_resp.status, 200);
        let inactive_raw = String::from_utf8(inactive_resp.body.clone()).unwrap();
        assert!(!inactive_raw.contains("dead-claude.sock"), "{inactive_raw}");
        assert!(!inactive_raw.contains("dead-key"), "{inactive_raw}");
        let inactive_body = inactive_resp.json_value().unwrap();
        assert_eq!(inactive_body["daemon"], "inactive");
        assert_eq!(inactive_body["pending_recipients"][0]["recipient"], "feira");
        assert_eq!(
            inactive_body["pending_recipients"][0]["hold_reason"],
            "dead_explicit_route"
        );

        // 2. Active daemon reports `dead_explicit_route` on both `pending_recipients` and `dispatch_diagnostics`.
        let active_sock = tmp.path().join("active-dead-route.sock");
        let store_arc =
            std::sync::Arc::new(fl_store::open_store(&state.config.store_path).unwrap());
        let mut daemon = spawn_daemon(
            store_arc,
            DaemonConfig {
                node_id: "hub-test-node".into(),
                host: "hub-test-host".into(),
                socket_path: active_sock.clone(),
                routes_path: Some(routes_path),
                home_override: Some(tmp.path().to_path_buf()),
                listen_addr: None,
                peers: vec![],
                psk: vec![],
            },
        )
        .unwrap();
        state.set_wire_socket(Some(active_sock));
        let active_resp = get_wire_status(&state);
        daemon.stop();
        assert_eq!(active_resp.status, 200);
        let active_raw = String::from_utf8(active_resp.body.clone()).unwrap();
        assert!(!active_raw.contains("dead-claude.sock"), "{active_raw}");
        assert!(!active_raw.contains("dead-key"), "{active_raw}");
        assert!(!active_raw.contains("\"routes\""), "{active_raw}");
        let active_body = active_resp.json_value().unwrap();
        assert_eq!(active_body["daemon"], "active");
        assert_eq!(active_body["pending_recipients"][0]["recipient"], "feira");
        assert_eq!(
            active_body["pending_recipients"][0]["hold_reason"],
            "dead_explicit_route"
        );
        assert_eq!(
            active_body["dispatch_diagnostics"]["records"][0]["decisive_reason"],
            "dead_explicit_route"
        );
    }

    #[test]
    fn retry_on_transient_busy_retries_after_slow_hooked_first_attempt() {
        let slow = TRANSIENT_BUSY_RETRY_BUDGET + Duration::from_millis(20);
        before_next_transient_busy_retry(move || {
            std::thread::sleep(slow);
        });
        reset_transient_busy_attempts();
        let mut calls = 0usize;
        let result = retry_on_transient_busy(|| {
            calls += 1;
            if calls == 1 {
                std::thread::sleep(slow);
                Err(antigravity_prompt_target_busy())
            } else {
                Ok("retried")
            }
        });
        assert_eq!(result.unwrap(), "retried");
        assert_eq!(calls, 2);
        assert_eq!(transient_busy_attempts(), 2);
    }

    #[test]
    fn retry_on_transient_busy_exits_after_single_slow_unhooked_attempt() {
        BEFORE_TRANSIENT_BUSY_RETRY.with(|hook| *hook.borrow_mut() = None);
        reset_transient_busy_attempts();
        let slow = TRANSIENT_BUSY_RETRY_BUDGET + Duration::from_millis(20);
        let mut calls = 0usize;
        let result: Result<(), OperatorPromptError> = retry_on_transient_busy(|| {
            calls += 1;
            std::thread::sleep(slow);
            Err(antigravity_prompt_target_busy())
        });
        assert!(matches!(
            result,
            Err(OperatorPromptError::AntigravityResetRefused {
                code: ROUTE_REGISTRATION_BUSY,
                ..
            })
        ));
        assert_eq!(calls, 1);
        assert_eq!(transient_busy_attempts(), 1);

        reset_transient_busy_attempts();
        let mut fast_calls = 0usize;
        let recovered = retry_on_transient_busy(|| {
            fast_calls += 1;
            if fast_calls == 1 {
                Err(antigravity_prompt_target_busy())
            } else {
                Ok("recovered")
            }
        });
        assert_eq!(recovered.unwrap(), "recovered");
        assert_eq!(fast_calls, 2);
        assert_eq!(transient_busy_attempts(), 2);
    }
}

#[cfg(all(test, target_os = "linux"))]
mod claude_registration_binding_tests {
    use super::*;
    use fl_core::at::At;
    use fl_wire::identity::{RouteEntry, RouteTable, VendorRoute, proc_start_time_ticks};
    use fl_wire::vendor_adapter::ClaudeRegistrationBinding;

    fn fixture() -> (
        tempfile::TempDir,
        HubState,
        PathBuf,
        RouteEntry,
        ClaudeRegistrationBinding,
    ) {
        let tmp = tempfile::tempdir().unwrap();
        crate::tests::private_workspace(&tmp);
        let path = tmp.path().join("routes.json");
        let pid = std::process::id();
        let entry = RouteEntry {
            persona: "ada".into(),
            route: VendorRoute::Claude {
                pid,
                session_id: "dce797a0-d963-4c1b-a06b-7fa6bffda7fa".into(),
                socket_path: tmp.path().join("peer.sock"),
                key_path: Some(tmp.path().join("fixture.key")),
            },
            updated_at: At::from_unix_millis(1),
            identity_at: None,
            explicit: true,
            hosted_id: Some("claude:ada".into()),
            hydration_generation: Some("one".into()),
            registered_hosted_native_id: None,
            external_rebind_from: None,
            pid_start_time: proc_start_time_ticks(pid),
        };
        write(&path, &entry);
        let binding = ClaudeRegistrationBinding::from_intent(path.clone(), "ada")
            .unwrap()
            .unwrap();
        let config = crate::HubServerConfig {
            home_override: Some(tmp.path().to_path_buf()),
            repo_root: tmp.path().to_path_buf(),
            store_path: tmp.path().join("store.fls"),
            ..Default::default()
        };
        let state = HubState::new(config);
        (tmp, state, path, entry, binding)
    }
    fn write(path: &std::path::Path, entry: &RouteEntry) {
        let mut table = RouteTable::default();
        table.entries.insert(entry.persona.clone(), entry.clone());
        std::fs::write(path, serde_json::to_vec(&table).unwrap()).unwrap();
    }
    fn changed(mut entry: RouteEntry) -> RouteEntry {
        entry.hydration_generation = Some("replacement".into());
        entry
    }
    fn parking_fixture() -> (tempfile::TempDir, HubState, String, fl_host_proto::StreamId) {
        let (tmp, mut state, _source, entry, binding) = fixture();
        state.store_backend = Some(fl_store::BackendKind::Redb);
        let primary = tmp.path().join(".cache/agent-bus/routes.json");
        std::fs::create_dir_all(primary.parent().unwrap()).unwrap();
        write(&primary, &entry);
        let stream = fl_host_proto::StreamId {
            host: fl_host_proto::HostInstance::new([7; 16]),
            session: fl_host_proto::SessionId::new("claude-ada").unwrap(),
            epoch: fl_host_proto::SessionEpoch(1),
        };
        (tmp, state, binding.native_session().into(), stream)
    }

    fn owner_post(state: &HubState, prompt: &str) -> HttpResponse {
        let owner = HubAuthority::Owner {
            login: "owner".into(),
        };
        let request =
            HttpRequest::new("POST", "/unused").with_json_body(&json!({"prompt": prompt}));
        handle_post_session_prompt(state, &owner, "claude:ada", &request)
    }

    struct ClaudeDispatchStub;
    impl Drop for ClaudeDispatchStub {
        fn drop(&mut self) {
            CLAUDE_DISPATCH_STUB.with(|slot| *slot.borrow_mut() = None);
        }
    }
    fn stub_claude_dispatch(
        dispatch: impl FnMut(Option<&fl_host_proto::StreamId>, &str) -> Result<(), ClaudeBoundError>
        + 'static,
    ) -> ClaudeDispatchStub {
        CLAUDE_DISPATCH_STUB.with(|slot| *slot.borrow_mut() = Some(Box::new(dispatch)));
        ClaudeDispatchStub
    }
    fn busy_hold(stream: &fl_host_proto::StreamId) -> ClaudeBoundError {
        ClaudeBoundError::Held {
            reason: "composer_occupied_by_non_wire_input: session_busy: Claude session is not idle; holding delivery without sending keys".into(),
            stream: stream.clone(),
        }
    }

    const CLAUDE_CHANGED_AFTER_KEYS: &str =
        "prompt submission unconfirmed: Claude conversation changed; re-register and resubmit";
    const EXPECTED_CLAUDE_UNCONFIRMED: &str =
        "Claude delivery is unconfirmed. Check the session before resending.";

    fn owner_post_with_attachment(state: &HubState, owner: &HubAuthority) -> HttpResponse {
        let request = HttpRequest::new("POST", "/unused").with_json_body(&json!({
            "prompt": "check this file",
            "attachments": [{"name": "evidence.txt", "data_base64": "aGVsbG8="}]
        }));
        handle_post_session_prompt(state, owner, "claude:ada", &request)
    }

    #[test]
    fn direct_claude_conversation_change_after_keys_keeps_attachment_and_fence() {
        let (_tmp, state, native, _stream) = parking_fixture();
        let owner = HubAuthority::Owner {
            login: "owner".into(),
        };
        let _dispatch = stub_claude_dispatch(|_, body| {
            assert!(body.starts_with("check this file"));
            Err(ClaudeBoundError::Delivery(CLAUDE_CHANGED_AFTER_KEYS.into()))
        });
        let response = owner_post_with_attachment(&state, &owner);
        assert_eq!(response.status, 200);
        let receipt = response.json_value().unwrap();
        assert_eq!(receipt["delivery_stage"], "unconfirmed");
        assert!(receipt["refusal_reason"].is_null());
        assert_eq!(receipt["delivery_error"], EXPECTED_CLAUDE_UNCONFIRMED);
        assert_eq!(receipt["in_flight_unconfirmed"], true);
        assert!(uuid::Uuid::parse_str(receipt["prompt_id"].as_str().unwrap()).is_ok());
        let path = receipt["attachments"][0]["path"].as_str().unwrap();
        assert_eq!(std::fs::read(path).unwrap(), b"hello");
        assert!(state.session_queue(&native).is_empty());
        let evidence = crate::doctor_api::handle_prompt_queue(&state, &owner)
            .json_value()
            .unwrap();
        let dispatches = evidence["unconfirmed_dispatches"].as_array().unwrap();
        assert_eq!(dispatches.len(), 1);
        assert_eq!(dispatches[0]["session_id"], native);
        assert!(dispatches[0]["age_ms"].is_u64());

        let later = owner_post(&state, "later").json_value().unwrap();
        assert_eq!(later["queued"], true);
        assert!(
            later["queued_prompt"]
                .get("admission_wait_reason")
                .is_none()
        );
        drain_ready_session_queues(&state);
        assert_eq!(state.session_queue(&native)[0].prompt, "later");
    }

    #[test]
    fn claude_override_keeps_prior_unconfirmed_dispatch() {
        let owner = HubAuthority::Owner {
            login: "owner".into(),
        };
        let peer = HubAuthority::Peer {
            agent: Some("alice".into()),
        };
        for (queued_override, second_uncertain) in
            [(false, false), (true, false), (false, true), (true, true)]
        {
            let (_tmp, state, native, _stream) = parking_fixture();
            let initial = stub_claude_dispatch(|_, _| {
                Err(ClaudeBoundError::Delivery(CLAUDE_CHANGED_AFTER_KEYS.into()))
            });
            let receipt = owner_post(&state, "first").json_value().unwrap();
            assert_eq!(receipt["delivery_stage"], "unconfirmed");
            let queue_path = format!("/api/v1/sessions/{native}/queue");
            let doctor = || {
                crate::doctor_api::handle_prompt_queue(&state, &owner)
                    .json_value()
                    .unwrap()
            };
            let evidence = doctor()["unconfirmed_dispatches"][0].clone();
            assert_eq!(evidence["session_id"], native);
            assert!(evidence["id"].is_string());
            drop(initial);

            let pending = crate::discovery::TranscriptTurn {
                index: 0,
                role: "user".into(),
                content: "some user input".into(),
                thinking: None,
                tool_calls: Vec::new(),
                created_at: None,
            };
            assert!(state.is_session_busy_from_turns(&native, std::slice::from_ref(&pending)));
            let apparent_completion = [
                pending,
                crate::discovery::TranscriptTurn {
                    index: 1,
                    role: "assistant".into(),
                    content: "some reply".into(),
                    thinking: None,
                    tool_calls: Vec::new(),
                    created_at: None,
                },
            ];
            let observing = state.clone();
            let observing_native = native.clone();
            let during_dispatch = apparent_completion.clone();
            let override_delivery = stub_claude_dispatch(move |_, body| {
                assert_eq!(body, "second");
                assert!(observing.is_session_busy_from_turns(&observing_native, &during_dispatch));
                if second_uncertain {
                    Err(ClaudeBoundError::Delivery(CLAUDE_CHANGED_AFTER_KEYS.into()))
                } else {
                    Ok(())
                }
            });
            let mut overridden_row = None;
            let response = if queued_override {
                let receipt = owner_post(&state, "second").json_value().unwrap();
                let id = receipt["queued_prompt"]["id"].as_str().unwrap();
                assert_eq!(
                    handle_post_queued_prompt_send_now(&state, &peer, &native, id).status,
                    403
                );
                overridden_row = Some(id.to_owned());
                handle_post_queued_prompt_send_now(&state, &owner, &native, id)
            } else {
                let request = HttpRequest::new("POST", "/unused")
                    .with_json_body(&json!({"prompt": "second", "send_now": true}));
                handle_post_session_prompt(&state, &owner, "claude:ada", &request)
            };
            assert_eq!(response.status, 200);
            let receipt = response.json_value().unwrap();
            assert_eq!(receipt["delivered"], !second_uncertain);
            assert_eq!(receipt["in_flight_unconfirmed"], true);
            assert!(state.is_session_busy_from_turns(&native, &apparent_completion));
            if let Some(id) = overridden_row.filter(|_| second_uncertain) {
                assert_eq!(
                    handle_post_queued_prompt_send_now(&state, &owner, &native, &id).status,
                    409
                );
                let (row, _) = state.remove_queued_prompt(&native, &id).unwrap();
                assert_eq!(row.delivery_state, crate::QueuedDeliveryState::Unconfirmed);
            }
            assert_eq!(doctor()["unconfirmed_dispatches"][0]["id"], evidence["id"]);
            assert_eq!(doctor()["unconfirmed_dispatches"][0]["session_id"], native);
            assert_eq!(
                crate::doctor_api::handle_prompt_queue(&state, &peer).status,
                403
            );
            drop(override_delivery);

            let _no_replay = stub_claude_dispatch(|_, _| panic!("fenced prompt dispatched"));
            let later = owner_post(&state, "later").json_value().unwrap();
            assert_eq!(later["queued"], true);
            assert_eq!(later["in_flight_unconfirmed"], true);
            for authority in [&owner, &peer] {
                let response = handle_dynamic_api_routes(
                    &state,
                    authority,
                    &HttpRequest::new("GET", &queue_path),
                );
                assert_eq!(response.status, 200);
                let view = response.json_value().unwrap();
                assert_eq!(view["is_busy"], true);
                assert_eq!(view["in_flight_unconfirmed"], true);
                assert_eq!(view["queue"][0]["id"], later["queued_prompt"]["id"]);
            }
        }
    }

    #[test]
    fn claude_override_with_confirmed_delivery_and_readable_transcript_can_clear() {
        let (tmp, state, native, _stream) = parking_fixture();
        let owner = HubAuthority::Owner {
            login: "owner".into(),
        };
        let project = tmp.path().join(".claude/projects/fixture");
        fs::create_dir_all(&project).unwrap();
        let transcript = project.join(format!("{native}.jsonl"));
        let history =
            json!({"type":"assistant", "message":{"role":"assistant", "content":"ready"}});
        fs::write(&transcript, format!("{history}\n")).unwrap();

        let _dispatch = stub_claude_dispatch(|_, _| Ok(()));
        let first = owner_post(&state, "first").json_value().unwrap();
        assert_eq!(first["delivered"], true);
        assert_eq!(first["in_flight_unconfirmed"], false);

        let request = HttpRequest::new("POST", "/unused")
            .with_json_body(&json!({"prompt": "second", "send_now": true}));
        let second = handle_post_session_prompt(&state, &owner, "claude:ada", &request)
            .json_value()
            .unwrap();
        assert_eq!(second["delivered"], true);
        assert_eq!(second["in_flight_unconfirmed"], false);

        let reply = json!({"type":"assistant", "message":{"role":"assistant", "content":"done"}});
        fs::write(&transcript, format!("{history}\n{reply}\n")).unwrap();
        assert!(!state.is_session_busy_released(&native));
        assert!(!state.session_in_flight_unconfirmed(&native));
    }

    #[test]
    fn claude_interrupted_direct_override_of_accepted_delivery_stays_fenced() {
        assert_interrupted_claude_override_of_accepted_delivery_stays_fenced(false);
    }

    #[test]
    fn claude_interrupted_queued_override_of_accepted_delivery_stays_fenced() {
        assert_interrupted_claude_override_of_accepted_delivery_stays_fenced(true);
    }

    fn assert_interrupted_claude_override_of_accepted_delivery_stays_fenced(queued: bool) {
        let (tmp, state, native, _stream) = parking_fixture();
        let owner = HubAuthority::Owner {
            login: "owner".into(),
        };
        let project = tmp.path().join(".claude/projects/fixture");
        fs::create_dir_all(&project).unwrap();
        let transcript = project.join(format!("{native}.jsonl"));
        let history =
            json!({"type":"assistant", "message":{"role":"assistant", "content":"ready"}});
        fs::write(&transcript, format!("{history}\n")).unwrap();

        let first_dispatch = stub_claude_dispatch(|_, body| {
            assert_eq!(body, "first");
            Ok(())
        });
        let first = owner_post(&state, "first").json_value().unwrap();
        assert_eq!(first["delivered"], true, "{first}");
        assert_eq!(first["in_flight_unconfirmed"], false, "{first}");
        assert!(state.is_session_busy_released(&native));
        let accepted = state.prompt_queues.lock().unwrap().in_flight[&native].clone();
        assert_eq!(
            accepted.dispatch,
            crate::ObservedPromptDispatch::ClaudeAccepted
        );
        assert_eq!(accepted.baseline_turn_count, Some(1));
        drop(first_dispatch);

        let second_id = queued.then(|| {
            let second = owner_post(&state, "second").json_value().unwrap();
            assert_eq!(second["queued"], true, "{second}");
            second["queued_prompt"]["id"].as_str().unwrap().to_owned()
        });
        let second_dispatch = stub_claude_dispatch(|_, body| {
            assert_eq!(body, "second");
            panic!("interrupted Claude override before receipt");
        });
        let interruption = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            if let Some(id) = second_id.as_deref() {
                handle_post_queued_prompt_send_now(&state, &owner, &native, id);
            } else {
                let request = HttpRequest::new("POST", "/unused")
                    .with_json_body(&json!({"prompt":"second", "send_now":true}));
                handle_post_session_prompt(&state, &owner, "claude:ada", &request);
            }
        }))
        .expect_err("second dispatch should be interrupted");
        assert_eq!(
            interruption.downcast_ref::<&str>(),
            Some(&"interrupted Claude override before receipt")
        );
        drop(second_dispatch);
        assert!(state.session_in_flight_unconfirmed(&native));

        let user = json!({"type":"user", "message":{"role":"user", "content":"first"}});
        fs::write(&transcript, format!("{history}\n{user}\n")).unwrap();
        assert!(state.is_session_busy_released(&native));
        let reply =
            json!({"type":"assistant", "message":{"role":"assistant", "content":"first done"}});
        fs::write(&transcript, format!("{history}\n{user}\n{reply}\n")).unwrap();
        assert!(
            state.is_session_busy_released(&native),
            "completion of the first prompt cannot resolve delivery of the second"
        );
        assert!(state.session_in_flight_unconfirmed(&native));
        assert!(state.has_unconfirmed_claude_dispatch(&native));
        {
            let guard = state.prompt_queues.lock().unwrap();
            let flight = &guard.in_flight[&native];
            assert_eq!(flight.baseline_turn_count, accepted.baseline_turn_count);
            assert_eq!(flight.baseline_busy, accepted.baseline_busy);
            assert_eq!(flight.dispatched_at_ms, accepted.dispatched_at_ms);
            assert_eq!(flight.direct_unconfirmed.is_some(), !queued);
        }

        let _no_replay = stub_claude_dispatch(|_, _| panic!("fenced prompt dispatched"));
        if let Some(id) = second_id {
            let queue = state.session_queue(&native);
            assert_eq!(queue.len(), 1);
            assert_eq!(queue[0].id, id);
            assert_eq!(
                queue[0].delivery_state,
                crate::QueuedDeliveryState::Unconfirmed
            );
            assert_eq!(
                handle_post_queued_prompt_send_now(&state, &owner, &native, &id).status,
                409
            );
            drain_ready_session_queues(&state);
            assert_eq!(state.session_queue(&native)[0].id, id);
            state.remove_queued_prompt(&native, &id).unwrap();
        }
        let later = owner_post(&state, "later").json_value().unwrap();
        assert_eq!(later["queued"], true, "{later}");
        assert_eq!(later["in_flight_unconfirmed"], true, "{later}");
        drain_ready_session_queues(&state);
        assert_eq!(state.session_queue(&native)[0].prompt, "later");
    }

    #[test]
    fn claude_override_can_clear_after_an_unavailable_accepted_transcript() {
        let (tmp, state, native, _stream) = parking_fixture();
        let owner = HubAuthority::Owner {
            login: "owner".into(),
        };
        let project = tmp.path().join(".claude/projects/fixture");
        fs::create_dir_all(&project).unwrap();
        let transcript = project.join(format!("{native}.jsonl"));
        let history =
            json!({"type":"assistant", "message":{"role":"assistant", "content":"ready"}});
        fs::write(&transcript, format!("{history}\n")).unwrap();

        let changing_transcript = transcript.clone();
        let first_dispatch = stub_claude_dispatch(move |_, body| {
            assert_eq!(body, "first");
            let path = changing_transcript.clone();
            let original = fs::read_to_string(&path).unwrap();
            // Invalidate the normal POST's cached idle read, then race its post-send read.
            fs::write(&path, format!("{original}\n")).unwrap();
            crate::discovery::after_next_transcript_read(move || {
                fs::write(path, original).unwrap();
            });
            Ok(())
        });
        let first = owner_post(&state, "first").json_value().unwrap();
        assert_eq!(first["delivered"], true);
        assert_eq!(first["in_flight_unconfirmed"], true);
        assert_eq!(
            fs::read_to_string(&transcript).unwrap(),
            format!("{history}\n")
        );
        let evidence = crate::doctor_api::handle_prompt_queue(&state, &owner)
            .json_value()
            .unwrap();
        assert_eq!(evidence["unconfirmed_dispatches"], json!([]));
        drop(first_dispatch);

        let _second_dispatch = stub_claude_dispatch(|_, body| {
            assert_eq!(body, "second");
            Ok(())
        });
        let request = HttpRequest::new("POST", "/unused")
            .with_json_body(&json!({"prompt": "second", "send_now": true}));
        let second = handle_post_session_prompt(&state, &owner, "claude:ada", &request)
            .json_value()
            .unwrap();
        assert_eq!(second["delivered"], true);

        let reply = json!({"type":"assistant", "message":{"role":"assistant", "content":"done"}});
        fs::write(&transcript, format!("{history}\n{reply}\n")).unwrap();
        assert!(!state.is_session_busy_released(&native));
        assert!(!state.session_in_flight_unconfirmed(&native));
    }

    #[test]
    fn parked_claude_conversation_change_after_keys_keeps_queue_evidence() {
        let owner = HubAuthority::Owner {
            login: "owner".into(),
        };
        for send_now in [false, true] {
            let (_tmp, state, native, stream) = parking_fixture();
            let mut first = true;
            let _dispatch = stub_claude_dispatch(move |pinned, _| {
                if std::mem::take(&mut first) {
                    return Err(busy_hold(&stream));
                }
                assert_eq!(pinned, Some(&stream));
                Err(ClaudeBoundError::Delivery(CLAUDE_CHANGED_AFTER_KEYS.into()))
            });
            let receipt = owner_post_with_attachment(&state, &owner)
                .json_value()
                .unwrap();
            assert_eq!(receipt["delivery_stage"], "held");
            let id = receipt["queued_prompt"]["id"].as_str().unwrap();
            if send_now {
                let response = handle_post_queued_prompt_send_now(&state, &owner, &native, id);
                assert_eq!(response.status, 200);
                let result = response.json_value().unwrap();
                assert_eq!(result["delivery_stage"], "unconfirmed");
                assert!(result["refusal_reason"].is_null());
                assert_eq!(result["delivery_error"], EXPECTED_CLAUDE_UNCONFIRMED);
            } else {
                let _probes = stub_composer_probes(vec![Some(true)]);
                drain_ready_session_queues(&state);
            }

            let queue = state.session_queue(&native);
            assert_eq!(queue.len(), 1);
            assert_eq!(queue[0].id, id);
            assert_eq!(
                queue[0].delivery_state,
                crate::QueuedDeliveryState::Unconfirmed
            );
            assert_eq!(
                queue[0].delivery_error.as_deref(),
                Some(EXPECTED_CLAUDE_UNCONFIRMED)
            );
            assert!(queue[0].refusal_reason.is_none());
            assert_eq!(
                std::fs::read(&queue[0].attachments[0].path).unwrap(),
                b"hello"
            );
            assert!(state.session_in_flight_unconfirmed(&native));
            let evidence = crate::doctor_api::handle_prompt_queue(&state, &owner)
                .json_value()
                .unwrap();
            assert_eq!(evidence["queue"][0]["id"], id);
            assert!(evidence["queue"][0]["unconfirmed_age_ms"].is_u64());
            assert_eq!(evidence["unconfirmed_dispatches"], json!([]));
            assert_eq!(
                handle_post_queued_prompt_send_now(&state, &owner, &native, id).status,
                409
            );
            let _no_replay = stub_claude_dispatch(|_, _| panic!("unconfirmed prompt replayed"));
            drain_ready_session_queues(&state);
            assert_eq!(
                state.session_queue(&native)[0].delivery_state,
                crate::QueuedDeliveryState::Unconfirmed
            );
        }
    }

    fn park_exhausted_hosted_claude_prompt(
        state: &HubState,
        owner: &HubAuthority,
        native: &str,
        stream: fl_host_proto::StreamId,
    ) -> String {
        let spin_up = HttpRequest::new("POST", "/unused").with_json_body(&json!({
            "persona": "ada", "project": "FerroLoop", "role": "assistant", "vendor": "claude"
        }));
        let response = handle_post_session_spin_up(state, owner, &spin_up);
        assert_eq!(response.status, 200, "{:?}", response.json_value());
        {
            let store = state.open_store().unwrap();
            let mut hosted = lifecycle::get_hosted_session_by_id(&*store, "claude:ada")
                .unwrap()
                .unwrap();
            hosted.vendor_session_id = Some("fbb4d293-6208-4370-875a-07da136f4f3d".into());
            lifecycle::persist_hosted_session(&*store, &hosted, "owner").unwrap();
        }
        let _dispatch = stub_claude_dispatch(move |_, _| {
            Err(ClaudeBoundError::Held {
            reason: "composer_occupied_by_non_wire_input: composer holds non-wire input; holding delivery without sending keys".into(),
            stream: stream.clone(),
        })
        });
        let response = owner_post_with_attachment(state, owner);
        assert_eq!(response.status, 200, "{:?}", response.json_value());
        let receipt = response.json_value().unwrap();
        let id = receipt["queued_prompt"]["id"].as_str().unwrap();
        let now = stamp::now().unix_millis() as i64;
        for index in 0..crate::COMPOSER_HELD_MAX_PROBES {
            assert_eq!(
                state.note_composer_hold_probe(id, now + i64::from(index) * 120_000),
                Some(index + 1)
            );
        }
        assert!(state.mark_hold_retries_exhausted(native, id));
        drain_ready_session_queues(state);
        assert!(state.session_queue(native)[0].retries_exhausted);
        id.to_owned()
    }

    #[test]
    fn hosted_claude_restart_and_teardown_refuse_exhausted_hold_by_original_native_id() {
        for action in ["restart", "teardown"] {
            let (_tmp, state, native, stream) = parking_fixture();
            let owner = HubAuthority::Owner {
                login: "owner".into(),
            };
            let id = park_exhausted_hosted_claude_prompt(&state, &owner, &native, stream);
            let mut events = state.subscribe();
            let response = match action {
                "restart" => handle_post_hosted_session_restart(&state, &owner, "claude:ada"),
                _ => {
                    let req = HttpRequest::new("POST", "/unused")
                        .with_json_body(&json!({"mode": "teardown"}));
                    handle_post_session_decommission(&state, &owner, "claude:ada", &req)
                }
            };
            assert_eq!(response.status, 200, "{:?}", response.json_value());
            let event = events.try_recv().unwrap();
            assert_eq!(event.event, "queue_updated");
            assert!(event.data.get("queue").is_none());
            assert!(state.session_queue(&native).is_empty());
            let queue = state.session_prompt_queue_view(&native, Some("ada"), true);
            assert_eq!(queue.len(), 1);
            assert_eq!(queue[0].id, id);
            assert_eq!(queue[0].delivery_state, crate::QueuedDeliveryState::Refused);
            assert_eq!(queue[0].refusal_reason.as_deref(), Some("session_replaced"));
            assert_eq!(queue[0].prompt, "check this file");
            assert_eq!(
                std::fs::read(&queue[0].attachments[0].path).unwrap(),
                b"hello"
            );
        }
    }

    #[test]
    fn hosted_claude_remodel_refuses_exhausted_hold_by_original_native_id() {
        for (target, launch_fails) in [("claude:ada", false), ("ada", true)] {
            let (_tmp, state, native, stream) = parking_fixture();
            let owner = HubAuthority::Owner {
                login: "owner".into(),
            };
            let id = park_exhausted_hosted_claude_prompt(&state, &owner, &native, stream);
            assert!(state.session_queue(target).is_empty());
            let remodel = |body| {
                let req = HttpRequest::new("POST", "/unused").with_json_body(&body);
                handle_post_session_remodel(&state, &owner, target, &req)
            };
            for (body, status) in [
                (json!({"vendor": "unknown"}), 400),
                (json!({"vendor": "codex", "mode": "prepare"}), 200),
            ] {
                let response = remodel(body);
                assert_eq!(response.status, status, "{:?}", response.json_value());
                let queue = state.session_queue(&native);
                assert_eq!(queue[0].delivery_state, crate::QueuedDeliveryState::Pending);
                assert!(queue[0].retries_exhausted);
            }

            if launch_fails {
                lifecycle::FAIL_SPIN_UP_VENDORS.with_borrow_mut(|v| v.push("codex".into()));
            }
            let response = remodel(json!({"vendor": "codex"}));
            lifecycle::FAIL_SPIN_UP_VENDORS.with_borrow_mut(Vec::clear);
            let status = if launch_fails { 502 } else { 200 };
            let body = response.json_value().unwrap();
            assert_eq!(response.status, status, "{body}");
            if launch_fails {
                assert_eq!(body["outcome"], "restored");
            }
            assert!(state.session_queue(&native).is_empty());
            let queue = state.session_prompt_queue_view(&native, Some("ada"), true);
            assert_eq!(queue.len(), 1);
            assert_eq!(queue[0].id, id);
            assert_eq!(queue[0].delivery_state, crate::QueuedDeliveryState::Refused);
            assert_eq!(queue[0].refusal_reason.as_deref(), Some("session_replaced"));
            assert_eq!(queue[0].prompt, "check this file");
            assert_eq!(
                std::fs::read(&queue[0].attachments[0].path).unwrap(),
                b"hello"
            );
        }
    }

    #[test]
    fn ordinary_busy_bound_claude_post_queues_for_codex_prefixed_persona() {
        let (tmp, mut state, _, mut entry, binding) = fixture();
        state.store_backend = Some(fl_store::BackendKind::Redb);
        let native = binding.native_session();
        let persona = "codex-ada";
        entry.persona = persona.into();
        entry.hosted_id = Some(format!("claude:{persona}"));
        let primary = state.route_files().primary();
        fs::create_dir_all(primary.parent().unwrap()).unwrap();
        write(&primary, &entry);

        let project = tmp.path().join(".claude/projects/fixture");
        fs::create_dir_all(&project).unwrap();
        let transcript = project.join(format!("{native}.jsonl"));
        let user = json!({"type":"user", "message":{"role":"user", "content":"first"}});
        fs::write(transcript, format!("{user}\n")).unwrap();
        assert!(state.is_session_busy_released(native));
        let _dispatch = stub_claude_dispatch(|_, _| panic!("busy prompt should queue"));

        let owner = HubAuthority::Owner {
            login: "owner".into(),
        };
        let request =
            HttpRequest::new("POST", "/unused").with_json_body(&json!({"prompt": "follow up"}));
        let response = handle_post_session_prompt(&state, &owner, persona, &request);
        let receipt = response.json_value().unwrap();
        assert_eq!(response.status, 200, "{receipt}");
        assert_eq!(receipt["queued"], true);
        assert_eq!(receipt["session_id"], native);
        let queue = state.session_queue(native);
        assert_eq!(queue.len(), 1);
        assert_eq!(queue[0].prompt, "follow up");
        assert!(queue[0].intended_codex_thread_id.is_none());
        assert_eq!(
            queue[0].claude_binding.as_ref().unwrap().persona_name(),
            persona
        );
    }

    #[test]
    fn direct_claude_zero_key_hold_drains_once_when_idle_and_in_admission_order() {
        let (_tmp, state, native, stream) = parking_fixture();
        let successful = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
        let writes = successful.clone();
        let mut direct = true;
        let _dispatch = stub_claude_dispatch(move |pinned, body| {
            if std::mem::take(&mut direct) {
                assert_eq!(pinned, None);
                return Err(busy_hold(&stream));
            }
            if body == "first" {
                assert_eq!(pinned, Some(&stream));
            }
            writes.borrow_mut().push(body.to_owned());
            Ok(())
        });
        let mut events = state.subscribe();
        let admitting = state.clone();
        before_next_prompt_dispatch(move || {
            let response = owner_post(&admitting, "later");
            assert_eq!(response.status, 200);
            assert_eq!(response.json_value().unwrap()["queued"], true);
        });
        let parked = owner_post(&state, "first").json_value().unwrap();
        assert_eq!(parked["status"], "queued");
        assert_eq!(parked["delivery_stage"], "held");
        assert_eq!(parked["hold_reason"], "session_busy");
        assert_eq!(parked["queue_epoch"], json!(state.queue_epoch));
        assert_eq!(parked["session_id"], native);
        assert_eq!(parked["queue"][0]["prompt"], "first");
        assert_eq!(parked["queue"][1]["prompt"], "later");
        assert!(!state.is_session_busy_from_observation(&native, Some(&[])));
        assert_eq!(events.try_recv().unwrap().event, "queue_updated");
        assert_eq!(events.try_recv().unwrap().event, "queue_updated");
        assert!(events.try_recv().is_err());

        // An intentional repeat may queue as a separate item, visible in the same receipt.
        let repeated = owner_post(&state, "first").json_value().unwrap();
        assert_eq!(repeated["queue"][0]["prompt"], "first");
        assert_eq!(repeated["queue"][2]["prompt"], "first");
        assert_ne!(repeated["queue"][0]["id"], repeated["queue"][2]["id"]);

        let busy_probes = crate::COMPOSER_HELD_MAX_PROBES + 4;
        let mut observations = vec![Some(false); busy_probes as usize];
        observations.push(Some(true));
        let _probes = stub_composer_probes(observations);
        let start = stamp::now().unix_millis() as i64;
        for i in 0..busy_probes {
            let now = start + i64::from(i) * crate::COMPOSER_HELD_MAX_BACKOFF_MS;
            drain_ready_session_queues_at(&state, now);
            drain_ready_session_queues_at(&state, now);
            assert_eq!(
                composer_probe_calls(),
                i as usize + 1,
                "busy retry must honor backoff"
            );
            assert!(!state.session_queue(&native)[0].retries_exhausted);
            assert!(successful.borrow().is_empty());
        }
        drain_ready_session_queues_at(
            &state,
            start + i64::from(busy_probes) * crate::COMPOSER_HELD_MAX_BACKOFF_MS,
        );
        assert_eq!(composer_probe_calls(), busy_probes as usize + 1);
        assert_eq!(&*successful.borrow(), &["first"]);
        assert_eq!(state.session_queue(&native)[0].prompt, "later");
        state.clear_session_in_flight(&native);
        drain_ready_session_queues(&state);
        assert_eq!(&*successful.borrow(), &["first", "later"]);
    }

    #[test]
    fn composer_hold_observation_changes_keep_separate_retry_budgets() {
        const OCCUPIED: &str =
            "composer_occupied_by_non_wire_input: occupied; holding delivery without sending keys";
        let (_tmp, state, native, stream) = parking_fixture();
        let busy = match busy_hold(&stream) {
            ClaudeBoundError::Held { reason, .. } => reason,
            _ => unreachable!(),
        };
        let _dispatch = stub_claude_dispatch(move |_, _| {
            Err(ClaudeBoundError::Held {
                reason: OCCUPIED.into(),
                stream: stream.clone(),
            })
        });
        let receipt = owner_post(&state, "hold and retry").json_value().unwrap();
        let id = receipt["queued_prompt"]["id"].as_str().unwrap();
        let mut now = stamp::now().unix_millis() as i64;
        for _ in 0..crate::COMPOSER_HELD_MAX_PROBES {
            assert!(state.note_composer_hold_probe(id, now).is_some());
            now += crate::COMPOSER_HELD_MAX_BACKOFF_MS;
        }
        assert!(state.update_bound_hold_reason(&native, id, busy));
        for _ in 0..crate::COMPOSER_HELD_MAX_PROBES {
            assert!(state.note_composer_hold_probe(id, now).is_some());
            now += crate::COMPOSER_HELD_MAX_BACKOFF_MS;
        }
        assert!(!state.mark_hold_retries_exhausted(&native, id));
        assert!(state.update_bound_hold_reason(&native, id, OCCUPIED.into()));
        assert_eq!(state.note_composer_hold_probe(id, now), Some(2));
        assert!(!state.mark_hold_retries_exhausted(&native, id));
    }

    #[test]
    fn claude_clear_retains_a_sending_row_only_as_a_refusal_after_zero_keys() {
        let (_tmp, state, native, stream) = parking_fixture();
        let first = {
            let _dispatch = stub_claude_dispatch({
                let stream = stream.clone();
                move |_, _| Err(busy_hold(&stream))
            });
            let first = owner_post(&state, "keep this draft").json_value().unwrap();
            first["queued_prompt"]["id"].as_str().unwrap().to_owned()
        };
        let (_, claim) = state
            .claim_queued_for_dispatch(&native, &native, &first, false)
            .unwrap();
        state.clear_session_prompt_queue(&native);
        assert_eq!(
            state.session_queue(&native)[0].delivery_state,
            crate::QueuedDeliveryState::Sending
        );
        let ClaudeBoundError::Held { reason, stream } = busy_hold(&stream) else {
            unreachable!()
        };
        let after = state.finish_bound_claude_hold(&native, &first, reason, stream);
        claim.finish();
        assert_eq!(after[0].delivery_state, crate::QueuedDeliveryState::Refused);
        assert_eq!(after[0].refusal_reason.as_deref(), Some("session_replaced"));
        assert_eq!(after[0].prompt, "keep this draft");
        assert!(state.session_queue(&native).is_empty());
        assert_eq!(
            state.session_prompt_queue_view(&native, Some("ada"), true)[0].id,
            first
        );
        assert!(
            state
                .claim_queued_for_dispatch(&native, &native, &first, false)
                .is_none()
        );
    }

    #[test]
    fn peer_label_does_not_grant_owner_claude_queue_authority() {
        let (_tmp, state, _native, stream) = parking_fixture();
        let _dispatch = stub_claude_dispatch(move |_, _| Err(busy_hold(&stream)));
        let owner = HubAuthority::Owner {
            login: "owner".into(),
        };
        let peer = HubAuthority::Peer {
            agent: Some("alice".into()),
        };
        let request = HttpRequest::new("POST", "/unused")
            .with_json_body(&json!({"prompt": "keep this draft", "by": "alice"}));
        let response = handle_post_session_prompt(&state, &owner, "claude:ada", &request);
        let item = response.json_value().unwrap()["queued_prompt"].clone();
        assert_eq!(item["by"], "alice");
        let queue_id = item["id"].as_str().unwrap();
        let native = item["session_id"].as_str().unwrap();
        assert_eq!(
            handle_post_queued_prompt_send_now(&state, &peer, native, queue_id).status,
            403
        );
        assert_eq!(
            state.session_queue(native)[0].hold_reason.as_deref(),
            Some("session_busy")
        );
    }

    #[test]
    fn claude_queue_limit_includes_the_direct_park_reservation() {
        let (_tmp, state, native, stream) = parking_fixture();
        let _dispatch = stub_claude_dispatch(move |_, _| Err(busy_hold(&stream)));
        let admitting = state.clone();
        before_next_prompt_dispatch(move || {
            for _ in 1..crate::MAX_SESSION_QUEUED_PROMPTS {
                assert_eq!(owner_post(&admitting, "later").status, 200);
            }
            let refusal = owner_post(&admitting, "too many");
            assert_eq!(refusal.status, 409);
            let body = refusal.json_value().unwrap();
            assert_eq!(body["delivery_stage"], "refused");
            assert_eq!(body["refusal_reason"], "queue_full");
        });
        let first = owner_post(&state, "first").json_value().unwrap();
        assert_eq!(first["delivery_stage"], "held");
        let queue = state.session_queue(&native);
        assert_eq!(queue.len(), crate::MAX_SESSION_QUEUED_PROMPTS);
        assert_eq!(queue[0].prompt, "first");
    }

    #[test]
    fn real_probe_refusal_keeps_draft_in_current_seat_and_never_dispatches() {
        let (tmp, state, native, stream) = parking_fixture();
        let owner = HubAuthority::Owner {
            login: "owner".into(),
        };
        let peer = HubAuthority::Peer {
            agent: Some("peer".into()),
        };
        let mut first = true;
        let _dispatch = stub_claude_dispatch(move |_, _| {
            assert!(
                std::mem::take(&mut first),
                "refused probe must not dispatch"
            );
            Err(busy_hold(&stream))
        });
        let receipt = owner_post_with_attachment(&state, &owner)
            .json_value()
            .unwrap();
        let id = receipt["queued_prompt"]["id"].as_str().unwrap();
        let route_file = tmp.path().join(".cache/agent-bus/routes.json");
        let mut entry = RouteTable::load(Some(&route_file))
            .get("ada")
            .unwrap()
            .clone();
        let VendorRoute::Claude { session_id, .. } = &mut entry.route else {
            panic!("expected Claude");
        };
        let current_native = "481b7ceb-372a-437e-b5b6-f4d53f527f20";
        *session_id = current_native.into();
        write(&route_file, &changed(entry));

        // The production probe validates the stored registration and refuses before Host I/O.
        let mut events = state.subscribe();
        drain_ready_session_queues(&state);
        assert!(state.session_queue(&native).is_empty());
        let event = events.try_recv().unwrap();
        assert_eq!(event.event, "queue_updated");
        assert!(event.data.get("queue").is_none());

        let read = |authority, target, view| {
            let req = HttpRequest::new("GET", format!("/api/v1/sessions/{target}/{view}"));
            handle_dynamic_api_routes(&state, authority, &req)
                .json_value()
                .unwrap()
        };
        let queue = read(&owner, "claude:ada", "queue");
        assert_eq!(queue["queue"][0]["id"], id);
        assert_eq!(queue["queue"][0]["session_id"], native);
        assert_eq!(queue["queue"][0]["prompt"], "check this file");
        assert_eq!(queue["queue"][0]["delivery_state"], "refused");
        assert_eq!(queue["queue"][0]["refusal_reason"], "session_replaced");
        assert_eq!(queue["queue"][0]["retained_as_draft"], true);
        assert_eq!(queue["queue"][0]["attachments"][0]["name"], "evidence.txt");
        assert_eq!(
            read(&owner, "claude:ada", "transcript")["queue"][0]["id"],
            id
        );
        assert_eq!(read(&owner, current_native, "queue")["queue"][0]["id"], id);
        assert_eq!(
            read(&owner, current_native, "transcript")["queue"][0]["id"],
            id
        );
        assert_eq!(read(&owner, "claude:bea", "queue")["queue"], json!([]));
        assert_eq!(read(&peer, "claude:ada", "queue")["queue"], json!([]));
        assert_eq!(read(&peer, &native, "queue")["queue"], json!([]));
        assert_eq!(
            handle_delete_queued_prompt(&state, &peer, "claude:ada", id).status,
            404
        );
        assert_eq!(
            handle_delete_queued_prompt(&state, &owner, "claude:bea", id).status,
            404
        );
        assert_eq!(
            handle_delete_queued_prompt(&state, &owner, current_native, id).status,
            200
        );
        assert_eq!(read(&owner, "claude:ada", "queue")["queue"], json!([]));
    }

    #[test]
    fn clear_and_parked_prompt_dispatch_conflict_in_both_directions() {
        let (_tmp, state, native, stream) = parking_fixture();
        let owner = HubAuthority::Owner {
            login: "owner".into(),
        };
        let _dispatch = stub_claude_dispatch(move |_, _| Err(busy_hold(&stream)));
        let receipt = owner_post(&state, "retain this draft")
            .json_value()
            .unwrap();
        let id = receipt["queued_prompt"]["id"].as_str().unwrap();
        let clear = || {
            let req = HttpRequest::new("POST", "/unused").with_json_body(&json!({"mode": "clear"}));
            handle_post_session_clear(&state, &owner, &native, &req)
        };
        let (_, claim) = state
            .claim_queued_for_dispatch(&native, &native, id, false)
            .unwrap();
        assert_eq!(clear().status, 409);
        let ClaudeBoundError::Held { reason, stream } = busy_hold(
            &state.session_queue(&native)[0]
                .claude_stream
                .clone()
                .unwrap(),
        ) else {
            unreachable!()
        };
        state.finish_bound_claude_hold(&native, id, reason, stream);
        claim.finish();

        let mut events = state.subscribe();
        let during_clear = state.clone();
        let during_id = id.to_owned();
        let during_native = native.clone();
        let during_owner = owner.clone();
        RESET_DISPATCH_STUB.with(|slot| {
            *slot.borrow_mut() = Some(Box::new(move || {
                let response = owner_post(&during_clear, "later");
                assert_eq!(response.status, 409);
                assert_eq!(
                    response.json_value().unwrap()["refusal_reason"],
                    "dispatch_busy"
                );
                assert_eq!(
                    handle_post_queued_prompt_send_now(
                        &during_clear,
                        &during_owner,
                        &during_native,
                        &during_id
                    )
                    .status,
                    409
                );
                Ok(())
            }))
        });
        let response = clear();
        assert_eq!(response.status, 200, "{:?}", response.json_value());
        let first = events.try_recv().unwrap();
        assert_eq!(first.event, "queue_updated");
        assert!(first.data.get("queue").is_none());
        let queue = state.session_prompt_queue_view(&native, Some("ada"), true);
        assert_eq!(queue[0].refusal_reason.as_deref(), Some("session_replaced"));
        assert_eq!(queue[0].prompt, "retain this draft");
        assert!(state.session_queue(&native).is_empty());

        // A retained draft cannot fence the active queue even if a native id is reused.
        let response = owner_post(&state, "send this next");
        assert_eq!(
            response.json_value().unwrap()["hold_reason"],
            "session_busy"
        );
        assert_eq!(state.session_queue(&native)[0].prompt, "send this next");
    }

    #[test]
    fn dismissing_a_refused_draft_does_not_broadcast_an_empty_live_queue() {
        let (_tmp, state, native, stream) = parking_fixture();
        let owner = HubAuthority::Owner {
            login: "owner".into(),
        };
        let _dispatch = stub_claude_dispatch(move |_, _| Err(busy_hold(&stream)));
        let receipt = owner_post(&state, "retire this prompt")
            .json_value()
            .unwrap();
        let draft_id = receipt["queued_prompt"]["id"].as_str().unwrap().to_owned();
        state.clear_session_prompt_queue(&native);
        assert_eq!(owner_post(&state, "live row").status, 200);
        assert_eq!(state.session_queue(&native).len(), 1);

        let mut events = state.subscribe();
        let response = handle_delete_queued_prompt(&state, &owner, "claude:ada", &draft_id);
        assert_eq!(response.status, 200, "{:?}", response.json_value());
        let event = events.try_recv().unwrap();
        assert_eq!(event.event, "queue_updated");
        assert!(
            event.data.get("queue").is_none(),
            "dismissed draft must not broadcast a queue: {:?}",
            event.data
        );
        assert_eq!(state.session_queue(&native)[0].prompt, "live row");
    }

    #[test]
    fn codex_prompt_completion_paired_reads_keep_owner_claude_drafts_after_recast() {
        let (tmp, state, claude, stream) = parking_fixture();
        let _dispatch = stub_claude_dispatch(move |_, _| Err(busy_hold(&stream)));
        let mut drafts = Vec::new();
        for prompt in ["earlier draft", "later draft"] {
            let receipt = owner_post(&state, prompt);
            assert_eq!(receipt.status, 200);
            let row = receipt.json_value().unwrap()["queued_prompt"].clone();
            drafts.push(row["id"].as_str().unwrap().to_owned());
            state.clear_session_prompt_queue(&claude);
        }

        let native = "73000000-0000-4000-8000-000000000008";
        let route = RouteEntry {
            persona: "ada".into(),
            route: VendorRoute::Codex {
                thread_id: native.into(),
                cwd: Some(tmp.path().into()),
            },
            updated_at: stamp::now(),
            identity_at: None,
            explicit: true,
            hosted_id: None,
            hydration_generation: None,
            registered_hosted_native_id: None,
            external_rebind_from: None,
            pid_start_time: None,
        };
        write(&tmp.path().join(".cache/agent-bus/routes.json"), &route);
        crate::discovery::note_route_file_scan(
            RouteFiles::for_home(Some(tmp.path())),
            std::time::Instant::now(),
        );
        let sessions = tmp.path().join(".codex/sessions/2026/12/07");
        fs::create_dir_all(&sessions).unwrap();
        let rollout = sessions.join(format!("rollout-2026-12-07T01-00-00-{native}.jsonl"));
        let header = json!({"type":"session_meta","payload":{"id":native,"cwd":tmp.path()}});
        let completed = crate::prompt_completion::test_turn(
            &stamp::now().to_string(),
            "native-turn",
            "completed input",
        );
        fs::write(
            rollout,
            std::iter::once(header)
                .chain(completed)
                .map(|row| format!("{row}\n"))
                .collect::<String>(),
        )
        .unwrap();

        let owner = HubAuthority::Owner {
            login: "owner".into(),
        };
        let peer = HubAuthority::Peer {
            agent: Some("alice".into()),
        };
        let call = |authority: &HubAuthority, method: &str, path: &str| {
            let request = HttpRequest::new(method, format!("/api/v1/sessions/{native}/{path}"));
            handle_dynamic_api_routes(&state, authority, &request)
        };
        for path in ["transcript", "queue"] {
            for authority in [&owner, &peer] {
                let response = call(authority, "GET", path);
                assert_eq!(response.status, 200, "{path}: {:?}", response.json_value());
                let body = response.json_value().unwrap();
                assert_eq!(body["is_busy"], false);
                assert_eq!(body["in_flight_unconfirmed"], false);
                let rows = body["queue"].as_array().unwrap();
                if authority.is_owner() {
                    assert_eq!(rows.len(), drafts.len());
                    for (row, id) in rows.iter().zip(&drafts) {
                        assert_eq!(row["id"], id.as_str());
                        assert_eq!(row["session_id"], claude.as_str());
                        assert_eq!(row["retained_as_draft"], true);
                    }
                } else {
                    assert!(rows.is_empty());
                }
            }
        }

        let draft = format!("queue/{}", drafts[0]);
        let mut events = state.subscribe();
        assert_eq!(call(&peer, "DELETE", &draft).status, 404);
        let removed = call(&owner, "DELETE", &draft);
        assert_eq!(removed.status, 200, "{:?}", removed.json_value());
        let body = removed.json_value().unwrap();
        let rows = body["queue"].as_array().unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0]["id"], drafts[1].as_str());
        let frame = events.try_recv().unwrap();
        assert_eq!(frame.event, "queue_updated");
        assert!(frame.data.get("queue").is_none());
    }

    #[test]
    fn retired_claude_drafts_age_out_and_release_the_hub_queue_limit() {
        let (_tmp, state, native, stream) = parking_fixture();
        let _dispatch = stub_claude_dispatch(move |_, _| Err(busy_hold(&stream)));
        assert_eq!(owner_post(&state, "retire this prompt").status, 200);
        state.clear_session_prompt_queue(&native);
        for i in 0..crate::MAX_HUB_QUEUED_PROMPTS - 1 {
            state.enqueue_session_prompt(
                &format!("seat-{i}"),
                None,
                "queued".into(),
                "queued".into(),
                "owner".into(),
                vec![],
            );
        }
        let response = owner_post(&state, "at capacity");
        assert_eq!(response.status, 409);
        let body = response.json_value().unwrap();
        assert_eq!(body["refusal_reason"], "queue_full");
        assert!(
            body["error"]
                .as_str()
                .unwrap()
                .contains("dismiss refused drafts"),
            "{body:?}"
        );
        state
            .prompt_queues
            .lock()
            .unwrap()
            .expire_refused_claude_drafts(
                std::time::Instant::now() + crate::REFUSED_PROMPT_RETENTION,
            );
        assert!(
            state
                .session_prompt_queue_view(&native, Some("ada"), true)
                .is_empty()
        );
        assert_eq!(owner_post(&state, "room after expiration").status, 200);
    }

    #[test]
    fn parked_claude_rejects_oversize_queued_requests_before_dispatch() {
        let (_tmp, state, native, stream) = parking_fixture();
        let mut first = true;
        let _dispatch = stub_claude_dispatch(move |_, _| {
            assert!(
                std::mem::take(&mut first),
                "oversized prompt cannot dispatch behind a hold"
            );
            Err(busy_hold(&stream))
        });
        assert_eq!(owner_post(&state, "first").status, 200);
        let response = owner_post(&state, &"a".repeat(crate::MAX_QUEUED_PROMPT_BYTES + 1));
        assert_eq!(response.status, 413);
        assert_eq!(
            response.json_value().unwrap()["refusal_reason"],
            "queued_prompt_too_large"
        );
        assert_eq!(state.session_queue(&native).len(), 1);
    }

    #[test]
    fn lifecycle_prepare_surfaces_handshake_queue_limit_after_marking_decommissioning() {
        let (_tmp, state, _native, _stream) = parking_fixture();
        let owner = HubAuthority::Owner {
            login: "owner".into(),
        };
        let spin_up = HttpRequest::new("POST", "/unused").with_json_body(&json!({
            "persona": "ada", "project": "FerroLoop", "role": "assistant", "vendor": "claude"
        }));
        assert_eq!(
            handle_post_session_spin_up(&state, &owner, &spin_up).status,
            200
        );
        for i in 0..crate::MAX_HUB_QUEUED_PROMPTS {
            state.enqueue_session_prompt(
                &format!("seat-{i}"),
                None,
                "queued".into(),
                "queued".into(),
                "owner".into(),
                vec![],
            );
        }
        let decommission =
            HttpRequest::new("POST", "/unused").with_json_body(&json!({"mode": "prepare"}));
        let remodel = HttpRequest::new("POST", "/unused")
            .with_json_body(&json!({"mode": "prepare", "vendor": "codex"}));
        for response in [
            handle_post_session_decommission(&state, &owner, "claude:ada", &decommission),
            handle_post_session_remodel(&state, &owner, "claude:ada", &remodel),
        ] {
            let body = response.json_value().unwrap();
            assert_eq!(response.status, 409, "{body}");
            assert_eq!(body["status"], "decommissioning");
            assert_eq!(body["handshake_dispatched"], false);
            assert!(body["prompt"].is_string());
            assert_eq!(body["error"], body["handshake_queue_error"]);
        }
    }

    #[test]
    fn invalid_primary_refuses_unclassified_before_scans_or_attachment_writes() {
        let (tmp, state, _source, entry, _binding) = fixture();
        let alternate = tmp.path().join("alternate-routes.json");
        let mut stale = RouteTable::default();
        stale.entries.insert("ada".into(), entry.clone());
        let mut other = entry;
        other.persona = "bea".into();
        other.route = VendorRoute::Codex {
            thread_id: "codex-thread".into(),
            cwd: None,
        };
        stale.entries.insert("bea".into(), other);
        std::fs::write(&alternate, serde_json::to_vec(&stale).unwrap()).unwrap();
        let primary = tmp.path().join(".cache/agent-bus/routes.json");
        std::fs::create_dir_all(primary.parent().unwrap()).unwrap();
        let owner = HubAuthority::Owner {
            login: "owner".into(),
        };
        for condition in ["missing", "corrupt", "unreadable", "duplicate"] {
            match condition {
                "corrupt" => std::fs::write(&primary, b"{broken").unwrap(),
                "unreadable" => std::fs::create_dir(&primary).unwrap(),
                "duplicate" => {
                    std::fs::write(&primary, b"{\"entries\":{},\"entries\":{}}").unwrap()
                }
                _ => {}
            }
            let before = std::fs::read(&alternate).unwrap();
            let peer = HubAuthority::Peer {
                agent: Some("fiona".into()),
            };
            for authority in [&owner, &peer] {
                for requested in [
                    "ada",
                    "dce797a0-d963-4c1b-a06b-7fa6bffda7fa",
                    "unknown:syntax",
                ] {
                    let request = HttpRequest::new("POST", "/unused").with_json_body(&json!({
                    "prompt": "hello", "attachments": [{"name":"evidence.txt", "data_base64":"aGVsbG8="}]
                }));
                    let (response, costs) = crate::discovery::cost_counters::measure(|| {
                        handle_post_session_prompt(&state, authority, requested, &request)
                    });
                    assert_eq!(response.status, 409, "{condition}: {requested}");
                    assert_eq!(costs.route_scans, 0);
                    assert_eq!(costs.store_opens, 0);
                    assert_eq!(std::fs::read(&alternate).unwrap(), before);
                    assert!(!tmp.path().join("attachments").exists());
                }
            }
            if primary.is_dir() {
                std::fs::remove_dir(&primary).unwrap();
            } else if primary.exists() {
                std::fs::remove_file(&primary).unwrap();
            }
        }
    }

    #[test]
    fn explicit_non_claude_vendor_cannot_dispatch_a_claude_route() {
        let (_tmp, _state, _path, entry, _binding) = fixture();
        assert!(require_intended_vendor(&entry.route, Some("codex")).is_err());
        let codex = VendorRoute::Codex {
            thread_id: "thread".into(),
            cwd: None,
        };
        assert!(require_intended_vendor(&codex, Some("codex")).is_ok());
    }

    #[test]
    fn queued_success_stub_does_not_bypass_pinned_route_fences() {
        let (tmp, state, _source, entry, binding) = fixture();
        let primary = tmp.path().join(".cache/agent-bus/routes.json");
        std::fs::create_dir_all(primary.parent().unwrap()).unwrap();
        write(&primary, &entry);
        crate::discovery::note_route_file_scan(
            RouteFiles::for_home(Some(tmp.path())),
            std::time::Instant::now(),
        );
        let _stub = stub_queued_delivery_success();
        reset_queued_delivery_calls();

        // The queue has no Antigravity target, so this exercises the wrapper's
        // fast path as well as the synthetic-success hook at the route boundary.
        let codex = dispatch_queued_operator_prompt_with_intent_for_session(
            &state,
            Some("ada"),
            binding.native_session(),
            "owner",
            "hello",
            OperatorPromptIntent::OwnerSendNow,
            false,
            Some("original-codex-thread"),
            false,
            None,
            None,
            Some("codex"),
            false,
            false,
            None,
            &mut CodexDispatchEvidence::new("test", None),
            None,
        );
        assert!(matches!(
            codex,
            Err(OperatorPromptError::Steer(CodexSteerError::Refused {
                stage: fl_wire::dispatcher::CodexSteerStage::Route,
                ..
            }))
        ));
        assert_eq!(queued_delivery_calls(), 0);

        let vendor = dispatch_queued_operator_prompt_with_intent_for_session(
            &state,
            Some("ada"),
            binding.native_session(),
            "owner",
            "hello",
            OperatorPromptIntent::Ordinary,
            false,
            None,
            false,
            None,
            None,
            Some("codex"),
            false,
            false,
            None,
            &mut CodexDispatchEvidence::new("test", None),
            None,
        );
        assert!(matches!(vendor, Err(OperatorPromptError::VendorMismatch)));
        assert_eq!(queued_delivery_calls(), 0);
    }

    #[test]
    fn queued_success_stub_rejects_implicit_codex_thread_replacement() {
        let (tmp, state, _source, mut entry, _binding) = fixture();
        let primary = tmp.path().join(".cache/agent-bus/routes.json");
        std::fs::create_dir_all(primary.parent().unwrap()).unwrap();
        entry.hosted_id = Some("codex:ada".into());
        entry.route = VendorRoute::Codex {
            thread_id: "replacement-thread".into(),
            cwd: None,
        };
        write(&primary, &entry);
        crate::discovery::note_route_file_scan(
            RouteFiles::for_home(Some(tmp.path())),
            std::time::Instant::now(),
        );
        let _stub = stub_queued_delivery_success();
        reset_queued_delivery_calls();

        // No optional thread/vendor metadata is retained. Send Now must still
        // compare the resolved Codex thread to the requested session.
        let result = dispatch_queued_operator_prompt_with_intent_for_session(
            &state,
            Some("ada"),
            "original-thread",
            "owner",
            "hello",
            OperatorPromptIntent::OwnerSendNow,
            false,
            None,
            false,
            None,
            None,
            None,
            false,
            false,
            None,
            &mut CodexDispatchEvidence::new("test", None),
            None,
        );
        assert!(matches!(
            result,
            Err(OperatorPromptError::Steer(CodexSteerError::Refused {
                stage: fl_wire::dispatcher::CodexSteerStage::Route,
                ..
            }))
        ));
        assert_eq!(queued_delivery_calls(), 0);
    }

    #[test]
    fn direct_and_queued_native_record_refusals_precede_host_connection() {
        let (tmp, state, _path, _entry, binding) = fixture();
        let record = tmp.path().join(format!("{}.json", std::process::id()));
        for value in [
            None,
            Some(json!({"status":"idle"})),
            Some(json!({"status":"idle", "sessionId":"another-session"})),
        ] {
            if let Some(value) = value {
                std::fs::write(&record, value.to_string()).unwrap();
            } else if record.exists() {
                std::fs::remove_file(&record).unwrap();
            }
            let direct = dispatch_operator_prompt_with_intent_for_session(
                &state,
                Some("ada"),
                binding.native_session(),
                "owner",
                "hello",
                OperatorPromptIntent::Ordinary,
                false,
                None,
                true,
                Some(&binding),
                None,
                None,
                false,
                false,
                None,
                &mut CodexDispatchEvidence::new("test", None),
                None,
                false,
            );
            assert!(
                matches!(direct, Err(OperatorPromptError::ClaudeRefused(ref error)) if error.contains("session record is unavailable") || error.contains("conversation changed"))
            );
            let queued = dispatch_queued_operator_prompt_with_intent_for_session(
                &state,
                Some("ada"),
                binding.native_session(),
                "owner",
                "hello",
                OperatorPromptIntent::OwnerSendNow,
                false,
                None,
                true,
                Some(&binding),
                None,
                None,
                false,
                false,
                None,
                &mut CodexDispatchEvidence::new("test", None),
                None,
            );
            assert!(
                matches!(queued, Err(OperatorPromptError::ClaudeRefused(ref error)) if error.contains("session record is unavailable") || error.contains("conversation changed"))
            );
        }
    }

    #[cfg(unix)]
    fn legacy_peer_socket_fixture() -> (
        tempfile::TempDir,
        HubState,
        std::os::unix::net::UnixListener,
        String,
    ) {
        let (tmp, state, _path, mut entry, binding) = fixture();
        let native = binding.native_session().to_owned();
        let primary = tmp.path().join(".cache/agent-bus/routes.json");
        std::fs::create_dir_all(primary.parent().unwrap()).unwrap();
        entry.hosted_id = None;
        entry.hydration_generation = None;
        entry.pid_start_time = None;
        write(&primary, &entry);
        let listener = listen_for_claude_peer(tmp.path());
        (tmp, state, listener, native)
    }

    fn listen_for_claude_peer(home: &Path) -> std::os::unix::net::UnixListener {
        std::fs::write(home.join("fixture.key"), r#"{"peerToken":"fixture-token"}"#).unwrap();
        let listener = std::os::unix::net::UnixListener::bind(home.join("peer.sock")).unwrap();
        listener.set_nonblocking(true).unwrap();
        crate::discovery::note_route_file_scan(
            RouteFiles::for_home(Some(home)),
            std::time::Instant::now(),
        );
        listener
    }

    #[test]
    fn claude_peer_dispatch_requires_wire_registered_socket_under_isolation() {
        use crate::isolate_host_before_tests::CLAUDE_PEER_WIRE_GUARD_CHILD;

        if std::env::var_os(CLAUDE_PEER_WIRE_GUARD_CHILD).is_none() {
            let output = Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "api::claude_registration_binding_tests::claude_peer_dispatch_requires_wire_registered_socket_under_isolation",
                ])
                .env(CLAUDE_PEER_WIRE_GUARD_CHILD, "1")
                .output()
                .unwrap();
            assert!(
                output.status.success()
                    && String::from_utf8_lossy(&output.stdout).contains("1 passed"),
                "{}{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            return;
        }

        let tmp = tempfile::tempdir().unwrap();
        let key = tmp.path().join("fixture.key");
        fs::write(&key, r#"{"peerToken":"fixture-token"}"#).unwrap();
        let socket = tmp.path().join("peer.sock");
        let listener = std::os::unix::net::UnixListener::bind(&socket).unwrap();
        listener.set_nonblocking(true).unwrap();

        let dispatch = || {
            dispatch_claude_peer_operator_prompt(
                std::process::id(),
                &socket,
                Some(&key),
                "fiona",
                "hello",
                None,
            )
        };
        assert!(matches!(
            dispatch(),
            Err(OperatorPromptError::ClaudePeerRefused(error))
                if error.contains("unregistered wire test socket")
        ));
        assert!(matches!(listener.accept(), Err(e) if e.kind() == std::io::ErrorKind::WouldBlock));

        let _fixture = fl_wire::test_isolation::register_unix_socket(&socket).unwrap();
        assert!(matches!(
            dispatch(),
            Ok(OperatorPromptOutcome::TransportAccepted)
        ));
        assert!(listener.accept().is_ok());
    }

    #[test]
    fn peer_route_does_not_require_terminal_binding_and_owner_does_not_fallback() {
        use std::io::Read;
        let (_tmp, state, listener, _native) = legacy_peer_socket_fixture();
        let request = HttpRequest::new("POST", "/unused")
            .with_json_body(&json!({"prompt":"hello", "send_now":true}));
        let owner = HubAuthority::Owner {
            login: "owner".into(),
        };
        let refused = handle_post_session_prompt(&state, &owner, "claude:ada", &request);
        assert_eq!(refused.status, 409);
        assert!(matches!(listener.accept(), Err(e) if e.kind() == std::io::ErrorKind::WouldBlock));
        let peer = HubAuthority::Peer {
            agent: Some("fiona".into()),
        };
        let response = handle_post_session_prompt(&state, &peer, "claude:ada", &request);
        let body: serde_json::Value = serde_json::from_slice(&response.body).unwrap();
        assert_eq!(response.status, 200);
        assert_eq!(body["delivered"], true, "{body}");
        let (mut socket, _) = listener.accept().unwrap();
        let mut frames = String::new();
        socket.read_to_string(&mut frames).unwrap();
        assert!(frames.contains("fixture-token"));
        assert!(frames.contains("hello"));
        assert!(frames.contains("fiona"));
    }

    fn close_during_claude_peer_write(
        listener: std::os::unix::net::UnixListener,
    ) -> std::thread::JoinHandle<std::os::unix::net::UnixListener> {
        use std::io::Read;

        std::thread::spawn(move || {
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
            let mut socket = loop {
                match listener.accept() {
                    Ok((socket, _)) => break socket,
                    Err(error)
                        if error.kind() == std::io::ErrorKind::WouldBlock
                            && std::time::Instant::now() < deadline =>
                    {
                        std::thread::sleep(std::time::Duration::from_millis(1));
                    }
                    Err(error) => panic!("peer never connected: {error}"),
                }
            };
            socket
                .set_read_timeout(Some(std::time::Duration::from_secs(5)))
                .unwrap();
            let mut first_byte = [0];
            socket.read_exact(&mut first_byte).unwrap();
            assert_eq!(first_byte[0], b'{');
            drop(socket);
            listener
        })
    }

    fn oversized_peer_frame_prompt() -> String {
        // The wire JSON exceeds the Unix send buffer while the decoded prompt fits the Hub limit.
        "\u{1}".repeat(crate::MAX_QUEUED_PROMPT_BYTES - 1)
    }

    #[test]
    fn peer_write_failure_survives_confirmed_owner_override() {
        let (tmp, state, native, _stream) = parking_fixture();
        let listener = close_during_claude_peer_write(listen_for_claude_peer(tmp.path()));
        let project = tmp.path().join(".claude/projects/fixture");
        fs::create_dir_all(&project).unwrap();
        let transcript = project.join(format!("{native}.jsonl"));
        let history =
            json!({"type":"assistant", "message":{"role":"assistant", "content":"ready"}});
        fs::write(&transcript, format!("{history}\n")).unwrap();

        let peer = HubAuthority::Peer {
            agent: Some("fiona".into()),
        };
        let owner = HubAuthority::Owner {
            login: "owner".into(),
        };
        let request = HttpRequest::new("POST", "/unused")
            .with_json_body(&json!({"prompt": oversized_peer_frame_prompt()}));
        let changing_transcript = transcript.clone();
        after_next_prompt_dispatch(move || {
            let original = fs::read_to_string(&changing_transcript).unwrap();
            fs::write(&changing_transcript, format!("{original}\n")).unwrap();
            crate::discovery::after_next_transcript_read(move || {
                fs::write(changing_transcript, original).unwrap();
            });
        });
        let response = handle_post_session_prompt(&state, &peer, &native, &request);
        crate::discovery::after_next_transcript_read(|| {});
        fs::write(&transcript, format!("{history}\n")).unwrap();
        assert_eq!(response.status, 200);
        let first = response.json_value().unwrap();
        assert_eq!(first["in_flight_unconfirmed"], true);
        let listener = listener.join().unwrap();
        let doctor = || {
            crate::doctor_api::handle_prompt_queue(&state, &owner)
                .json_value()
                .unwrap()
        };
        let first_id = doctor()["unconfirmed_dispatches"][0]["id"].clone();

        let override_dispatch = stub_claude_dispatch(|_, body| {
            assert_eq!(body, "second");
            Ok(())
        });
        let request = HttpRequest::new("POST", "/unused")
            .with_json_body(&json!({"prompt": "second", "send_now": true}));
        let response = handle_post_session_prompt(&state, &owner, "claude:ada", &request);
        assert_eq!(response.status, 200);
        let second = response.json_value().unwrap();
        assert_eq!(second["delivered"], true);
        assert_eq!(
            second["in_flight_unconfirmed"], true,
            "first peer delivery stage: {}",
            first["delivery_stage"]
        );
        assert_eq!(first["delivery_stage"], "unconfirmed");
        assert!(first_id.is_string());
        assert_eq!(doctor()["unconfirmed_dispatches"][0]["id"], first_id);
        drop(override_dispatch);

        let reply = json!({"type":"assistant", "message":{"role":"assistant", "content":"done"}});
        fs::write(&transcript, format!("{history}\n{reply}\n")).unwrap();
        let _no_replay = stub_claude_dispatch(|_, _| panic!("fenced prompt dispatched"));
        let later = owner_post(&state, "later").json_value().unwrap();
        assert_eq!(later["queued"], true);
        drain_ready_session_queues(&state);
        assert_eq!(state.session_queue(&native)[0].prompt, "later");
        assert!(matches!(listener.accept(), Err(e) if e.kind() == std::io::ErrorKind::WouldBlock));
    }

    #[test]
    fn peer_send_now_write_failure_stops_queue_replay() {
        assert_peer_queued_write_failure_stops_replay(false);
    }

    #[test]
    fn peer_observer_write_failure_stops_queue_replay() {
        assert_peer_queued_write_failure_stops_replay(true);
    }

    fn assert_peer_queued_write_failure_stops_replay(observer: bool) {
        let (tmp, mut state, listener, native) = legacy_peer_socket_fixture();
        state.store_backend = Some(fl_store::BackendKind::Redb);
        let project = tmp.path().join(".claude/projects/fixture");
        fs::create_dir_all(&project).unwrap();
        let ready = json!({"type":"assistant", "message":{"role":"assistant", "content":"ready"}});
        fs::write(
            project.join(format!("{native}.jsonl")),
            format!("{ready}\n"),
        )
        .unwrap();
        let peer = HubAuthority::Peer {
            agent: Some("fiona".into()),
        };
        state.mark_session_in_flight_released(&native);
        let request = HttpRequest::new("POST", "/unused")
            .with_json_body(&json!({"prompt": oversized_peer_frame_prompt()}));
        let receipt = handle_post_session_prompt(&state, &peer, &native, &request)
            .json_value()
            .unwrap();
        assert_eq!(receipt["queued"], true);
        let id = receipt["prompt_id"].as_str().unwrap();
        state.clear_session_in_flight(&native);
        let listener = close_during_claude_peer_write(listener);
        if observer {
            drain_ready_session_queues(&state);
        } else {
            let response = handle_post_queued_prompt_send_now(&state, &peer, &native, id);
            assert_eq!(response.status, 200);
            let receipt = response.json_value().unwrap();
            assert_eq!(receipt["delivery_error"], EXPECTED_CLAUDE_UNCONFIRMED);
        }
        let listener = listener.join().unwrap();
        assert!(state.has_unconfirmed_claude_dispatch(&native));
        let queue = state.session_queue(&native);
        assert_eq!(queue[0].id, id);
        assert_eq!(
            queue[0].delivery_state,
            crate::QueuedDeliveryState::Unconfirmed
        );
        assert_eq!(
            queue[0].delivery_error.as_deref(),
            Some(EXPECTED_CLAUDE_UNCONFIRMED)
        );
        drain_ready_session_queues(&state);
        assert!(matches!(listener.accept(), Err(e) if e.kind() == std::io::ErrorKind::WouldBlock));
    }

    #[test]
    fn peer_direct_vendor_refusal_precedes_pinned_codex_fallback() {
        assert_peer_vendor_refusal_precedes_pinned_codex_fallback(false, Some("codex:ada"));
    }

    #[test]
    fn peer_queued_vendor_refusal_precedes_pinned_codex_fallback() {
        assert_peer_vendor_refusal_precedes_pinned_codex_fallback(true, Some("codex:ada"));
    }

    #[test]
    fn peer_bare_direct_vendor_refusal_leaves_no_delivery_evidence() {
        for target in [Some("ada"), None] {
            assert_peer_vendor_refusal_precedes_pinned_codex_fallback(false, target);
        }
    }

    #[test]
    fn peer_bare_queued_vendor_refusal_uses_admitted_codex_evidence() {
        assert_peer_vendor_refusal_precedes_pinned_codex_fallback(true, Some("ada"));
    }

    fn assert_peer_vendor_refusal_precedes_pinned_codex_fallback(
        queued: bool,
        target: Option<&str>,
    ) {
        let (tmp, state, listener, native) = legacy_peer_socket_fixture();
        let primary = tmp.path().join(".cache/agent-bus/routes.json");
        let replacement = serde_json::from_slice::<RouteTable>(&fs::read(&primary).unwrap())
            .unwrap()
            .entries
            .remove("ada")
            .unwrap();
        let mut codex = replacement.clone();
        codex.route = VendorRoute::Codex {
            thread_id: native.clone(),
            cwd: Some(tmp.path().into()),
        };
        codex.updated_at = stamp::now();
        write(&primary, &codex);
        let peer = HubAuthority::Peer {
            agent: Some("fiona".into()),
        };
        let target = target.unwrap_or(&native);
        let mut events = state.subscribe();
        let request = HttpRequest::new("POST", "/unused")
            .with_json_body(&json!({"prompt": "pinned prompt", "send_now": !queued}));
        let response = if queued {
            state.mark_session_in_flight_from_turns(&native, &[]);
            let submitted = handle_post_session_prompt(&state, &peer, target, &request);
            assert_eq!(submitted.status, 200);
            let receipt = submitted.json_value().unwrap();
            assert_eq!(receipt["queued"], true, "{receipt}");
            let id = receipt["prompt_id"].as_str().unwrap();
            let row = &state.session_queue(&native)[0];
            assert_eq!(
                row.intended_codex_thread_id.as_deref(),
                Some(native.as_str())
            );
            assert_eq!(row.intended_vendor.as_deref(), Some("codex"));
            state.clear_session_in_flight(&native);
            before_next_prompt_dispatch(move || write(&primary, &replacement));
            handle_post_queued_prompt_send_now(&state, &peer, &native, id)
        } else {
            before_next_prompt_dispatch(move || write(&primary, &replacement));
            handle_post_session_prompt(&state, &peer, target, &request)
        };
        assert_eq!(response.status, 200, "{:?}", response.json_value());
        let receipt = response.json_value().unwrap();
        assert_eq!(receipt["session_id"], native);
        assert_eq!(receipt["delivered"], false);
        assert_eq!(receipt["delivery_stage"], "refused", "{receipt}");
        assert_eq!(receipt["refusal_reason"], "target_unverified");
        assert_eq!(receipt["status"], "delivery_failed");
        assert!(
            !state
                .prompt_queues
                .lock()
                .unwrap()
                .in_flight
                .contains_key(&native)
        );
        while let Ok(frame) = events.try_recv() {
            assert_ne!(frame.event, "prompt_sent");
        }
        if queued {
            assert_eq!(
                state.session_queue(&native)[0].delivery_state,
                crate::QueuedDeliveryState::Refused
            );
        }
        assert!(matches!(listener.accept(), Err(e) if e.kind() == std::io::ErrorKind::WouldBlock));
    }

    #[test]
    fn owner_ordinary_codex_mismatch_can_rescan() {
        let (tmp, state, _path, mut entry, binding) = fixture();
        let primary = tmp.path().join(".cache/agent-bus/routes.json");
        fs::create_dir_all(primary.parent().unwrap()).unwrap();
        let socket = tmp.path().join("stale.sock");
        let listener = std::os::unix::net::UnixListener::bind(&socket).unwrap();
        listener.set_nonblocking(true).unwrap();
        entry.route = VendorRoute::Webhook {
            socket_path: socket,
        };
        entry.hosted_id = None;
        write(&primary, &entry);
        crate::discovery::note_route_file_scan(state.route_files(), std::time::Instant::now());

        let native = binding.native_session();
        let (result, costs) = crate::discovery::cost_counters::measure(|| {
            dispatch_operator_prompt_with_intent_for_session(
                &state,
                Some("ada"),
                native,
                "fiona",
                "ordinary owner prompt",
                OperatorPromptIntent::Ordinary,
                false,
                Some(native),
                false,
                None,
                None,
                Some("codex"),
                false,
                false,
                None,
                &mut CodexDispatchEvidence::new(native, None),
                None,
                false,
            )
        });
        assert!(matches!(result, Err(OperatorPromptError::VendorMismatch)));
        assert_eq!(costs.route_scans, 1);
        assert!(matches!(listener.accept(), Err(e) if e.kind() == std::io::ErrorKind::WouldBlock));
    }

    #[test]
    fn stale_persona_vendor_mismatch_keeps_exact_codex_rediscovery() {
        let (tmp, state, _path, mut entry, binding) = fixture();
        let primary = tmp.path().join(".cache/agent-bus/routes.json");
        fs::create_dir_all(primary.parent().unwrap()).unwrap();
        let socket = tmp.path().join("stale.sock");
        let listener = std::os::unix::net::UnixListener::bind(&socket).unwrap();
        listener.set_nonblocking(true).unwrap();
        entry.route = VendorRoute::Webhook {
            socket_path: socket,
        };
        entry.hosted_id = None;
        write(&primary, &entry);
        crate::discovery::note_route_file_scan(state.route_files(), std::time::Instant::now());

        let native = binding.native_session();
        let index = tmp.path().join(".codex/session_index.jsonl");
        fs::create_dir_all(index.parent().unwrap()).unwrap();
        let index_row = json!({"id":native, "agentName":"Other", "cwd":tmp.path()});
        fs::write(index, format!("{index_row}\n")).unwrap();

        let _delivery = stub_queued_delivery_success();
        reset_queued_delivery_calls();
        let dispatch = |intent, authenticated_peer| {
            crate::discovery::cost_counters::measure(|| {
                dispatch_operator_prompt_with_intent_for_session(
                    &state,
                    Some("ada"),
                    native,
                    "fiona",
                    "exact Codex prompt",
                    intent,
                    authenticated_peer,
                    Some(native),
                    false,
                    None,
                    None,
                    Some("codex"),
                    false,
                    false,
                    None,
                    &mut CodexDispatchEvidence::new(native, None),
                    None,
                    true,
                )
            })
        };

        let (peer, costs) = dispatch(OperatorPromptIntent::Ordinary, true);
        assert!(matches!(peer, Err(OperatorPromptError::VendorMismatch)));
        assert_eq!(costs.route_scans, 0);
        let (send_now, costs) = dispatch(OperatorPromptIntent::OwnerSendNow, false);
        assert!(matches!(
            send_now,
            Err(OperatorPromptError::Steer(CodexSteerError::Refused {
                stage: fl_wire::dispatcher::CodexSteerStage::Route,
                ..
            }))
        ));
        assert_eq!(costs.route_scans, 0);
        assert_eq!(queued_delivery_calls(), 0);

        let (ordinary, costs) = dispatch(OperatorPromptIntent::Ordinary, false);
        assert!(matches!(
            ordinary,
            Ok(OperatorPromptOutcome::TransportAccepted)
        ));
        assert_eq!(costs.route_scans, 1);
        assert_eq!(queued_delivery_calls(), 1);
        let scanned = RouteTable::load(Some(&primary));
        assert_eq!(scanned.get("ada").unwrap().route, entry.route);
        assert!(
            scanned
                .get("other")
                .unwrap()
                .route
                .matches_session_id(native)
        );
        assert!(matches!(listener.accept(), Err(e) if e.kind() == std::io::ErrorKind::WouldBlock));
    }

    #[test]
    fn owner_ordinary_post_bare_persona_refuses_wrong_vendor_after_exhausted_rescan() {
        assert_owner_ordinary_post_refuses_wrong_vendor_after_exhausted_rescan(Some("ada"));
    }

    #[test]
    fn owner_ordinary_post_native_id_refuses_wrong_vendor_after_exhausted_rescan() {
        assert_owner_ordinary_post_refuses_wrong_vendor_after_exhausted_rescan(None);
    }

    fn assert_owner_ordinary_post_refuses_wrong_vendor_after_exhausted_rescan(
        target: Option<&str>,
    ) {
        let (tmp, state, listener, native) = legacy_peer_socket_fixture();
        let primary = tmp.path().join(".cache/agent-bus/routes.json");
        let replacement = RouteTable::load(Some(&primary)).get("ada").unwrap().clone();
        let mut codex = replacement.clone();
        codex.route = VendorRoute::Codex {
            thread_id: native.clone(),
            cwd: Some(tmp.path().into()),
        };
        codex.updated_at = stamp::now();
        write(&primary, &codex);

        let owner = HubAuthority::Owner {
            login: "owner".into(),
        };
        let mut events = state.subscribe();
        let request = HttpRequest::new("POST", "/unused")
            .with_json_body(&json!({"prompt": "ordinary owner prompt"}));
        before_next_prompt_dispatch(move || write(&primary, &replacement));
        let target = target.unwrap_or(&native);
        let response = handle_post_session_prompt(&state, &owner, target, &request);

        assert_eq!(response.status, 200, "{:?}", response.json_value());
        let receipt = response.json_value().unwrap();
        assert_eq!(receipt["session_id"], native);
        assert_eq!(receipt["delivered"], false);
        assert_eq!(receipt["delivery_stage"], "refused", "{receipt}");
        assert_eq!(receipt["refusal_reason"], "target_unverified");
        assert_eq!(receipt["status"], "delivery_failed");
        assert!(
            !state
                .prompt_queues
                .lock()
                .unwrap()
                .in_flight
                .contains_key(&native)
        );
        while let Ok(frame) = events.try_recv() {
            assert_ne!(frame.event, "prompt_sent");
        }
        assert!(matches!(listener.accept(), Err(e) if e.kind() == std::io::ErrorKind::WouldBlock));
    }

    #[test]
    fn observer_rescans_to_exact_codex_route_for_historical_item() {
        let (tmp, mut state, _path, mut codex, binding) = fixture();
        state.store_backend = Some(fl_store::BackendKind::Redb);
        let primary = tmp.path().join(".cache/agent-bus/routes.json");
        fs::create_dir_all(primary.parent().unwrap()).unwrap();
        let native = binding.native_session();
        codex.route = VendorRoute::Codex {
            thread_id: native.to_owned(),
            cwd: Some(tmp.path().into()),
        };
        codex.hosted_id = None;
        write(&primary, &codex);
        let (item, _) = state.enqueue_session_prompt(
            native,
            Some("ada".into()),
            "queued".into(),
            "queued".into(),
            "fiona".into(),
            vec![],
        );
        let mut historical: crate::QueuedOperatorPrompt =
            serde_json::from_value(serde_json::to_value(&item).unwrap()).unwrap();
        // Simulate a historical journal entry written before `intended_vendor` existed.
        historical.intended_vendor = None;
        assert!(!historical.admitted_current);
        assert_eq!(historical.intended_codex_thread_id.as_deref(), Some(native));
        assert!(historical.intended_vendor.is_none());
        state
            .prompt_queues
            .lock()
            .unwrap()
            .queues
            .insert(native.to_owned(), vec![historical]);

        let socket = tmp.path().join("stale.sock");
        let listener = std::os::unix::net::UnixListener::bind(&socket).unwrap();
        listener.set_nonblocking(true).unwrap();
        let mut stale = codex;
        stale.explicit = false;
        stale.route = VendorRoute::Webhook {
            socket_path: socket,
        };
        let index = tmp.path().join(".codex/session_index.jsonl");
        fs::create_dir_all(index.parent().unwrap()).unwrap();
        let index_row = json!({"id":native, "agentName":"Ada", "cwd":tmp.path()});
        let published = primary.clone();
        before_next_prompt_dispatch(move || {
            write(&primary, &stale);
            fs::write(&index, format!("{index_row}\n")).unwrap();
            let home = index.parent().unwrap().parent().unwrap();
            crate::discovery::note_route_file_scan(
                RouteFiles::for_home(Some(home)),
                std::time::Instant::now(),
            );
        });

        reset_queued_delivery_calls();
        let _delivery = stub_queued_delivery_success();
        drain_ready_session_queues(&state);
        assert_eq!(queued_delivery_calls(), 1);
        assert!(state.session_queue(native).is_empty());
        let scanned = RouteTable::load(Some(&published));
        assert!(scanned.get("ada").unwrap().route.matches_session_id(native));
        assert!(matches!(listener.accept(), Err(e) if e.kind() == std::io::ErrorKind::WouldBlock));
    }

    #[test]
    fn peer_direct_delivery_keeps_older_claude_uncertainty() {
        assert_peer_delivery_keeps_older_claude_uncertainty(false);
    }

    #[test]
    fn peer_queued_delivery_keeps_older_claude_uncertainty() {
        assert_peer_delivery_keeps_older_claude_uncertainty(true);
    }

    fn assert_peer_delivery_keeps_older_claude_uncertainty(queued: bool) {
        use std::io::Read;

        let (_tmp, state, listener, native) = legacy_peer_socket_fixture();
        let peer = HubAuthority::Peer {
            agent: Some("fiona".into()),
        };
        state.mark_claude_delivery_unconfirmed(&native, crate::UnconfirmedOrigin::Direct);
        let older = state.prompt_queues.lock().unwrap().in_flight[&native]
            .direct_unconfirmed
            .unwrap();
        let request = HttpRequest::new("POST", "/unused")
            .with_json_body(&json!({"prompt":"next prompt", "send_now":!queued}));
        let submitted = handle_post_session_prompt(&state, &peer, &native, &request);
        assert_eq!(submitted.status, 200, "{:?}", submitted.json_value());
        let delivered = if queued {
            let body = submitted.json_value().unwrap();
            assert_eq!(body["queued"], true, "{body}");
            handle_post_queued_prompt_send_now(
                &state,
                &peer,
                &native,
                body["prompt_id"].as_str().unwrap(),
            )
        } else {
            submitted
        };
        assert_eq!(delivered.status, 200);
        let body = delivered.json_value().unwrap();
        assert_eq!(body["session_id"], native, "{body}");
        assert_eq!(body["delivered"], true, "{body}");
        let (mut socket, _) = listener.accept().unwrap();
        let mut frames = String::new();
        socket.read_to_string(&mut frames).unwrap();
        assert!(frames.contains("fixture-token"));
        assert!(frames.contains("next prompt"));

        assert_eq!(body["in_flight_unconfirmed"], true, "{body}");
        let guard = state.prompt_queues.lock().unwrap();
        let flight = &guard.in_flight[&native];
        assert!(flight.unknown_overridden);
        assert_eq!(flight.direct_unconfirmed.unwrap().id, older.id);
        assert_eq!(
            flight.direct_unconfirmed.unwrap().started_at,
            older.started_at
        );
    }

    #[test]
    fn direct_peer_vendor_refusal_does_not_overlap_an_older_claude_uncertainty() {
        assert_peer_vendor_refusal_does_not_overlap_claude_uncertainty(false);
    }

    #[test]
    fn queued_peer_vendor_refusal_does_not_overlap_an_older_claude_uncertainty() {
        assert_peer_vendor_refusal_does_not_overlap_claude_uncertainty(true);
    }

    fn assert_peer_vendor_refusal_does_not_overlap_claude_uncertainty(queued: bool) {
        let (tmp, state, native, _stream) = parking_fixture();
        let listener = listen_for_claude_peer(tmp.path());
        let peer = HubAuthority::Peer {
            agent: Some("fiona".into()),
        };
        let first_dispatch = stub_claude_dispatch(|_, body| {
            assert_eq!(body, "first");
            Err(ClaudeBoundError::Delivery(CLAUDE_CHANGED_AFTER_KEYS.into()))
        });
        let first = owner_post(&state, "first").json_value().unwrap();
        assert_eq!(first["delivery_stage"], "unconfirmed");
        drop(first_dispatch);

        let project = tmp.path().join(".claude/projects/fixture");
        fs::create_dir_all(&project).unwrap();
        let transcript = project.join(format!("{native}.jsonl"));
        let user = json!({"type":"user", "message":{"role":"user", "content":"first"}});
        fs::write(&transcript, format!("{user}\n")).unwrap();
        assert!(state.is_session_busy_released(&native));

        let primary = tmp.path().join(".cache/agent-bus/routes.json");
        let claude = RouteTable::load(Some(&primary)).get("ada").unwrap().clone();
        let mut codex = claude.clone();
        codex.route = VendorRoute::Codex {
            thread_id: native.clone(),
            cwd: Some(tmp.path().into()),
        };
        codex.hosted_id = None;
        codex.hydration_generation = None;
        codex.updated_at = stamp::now();
        write(&primary, &codex);

        let request = HttpRequest::new("POST", "/unused")
            .with_json_body(&json!({"prompt":"second", "send_now":!queued}));
        let response = if queued {
            let submitted = handle_post_session_prompt(&state, &peer, "codex:ada", &request);
            assert_eq!(submitted.status, 200, "{:?}", submitted.json_value());
            let body = submitted.json_value().unwrap();
            assert_eq!(body["queued"], true, "{body}");
            write(&primary, &claude);
            handle_post_queued_prompt_send_now(
                &state,
                &peer,
                &native,
                body["prompt_id"].as_str().unwrap(),
            )
        } else {
            before_next_prompt_dispatch(move || write(&primary, &claude));
            handle_post_session_prompt(&state, &peer, "codex:ada", &request)
        };
        assert_eq!(response.status, 200);
        let body = response.json_value().unwrap();
        assert_eq!(body["session_id"], native, "{body}");
        assert!(!body["delivered"].as_bool().unwrap(), "{body}");
        assert!(matches!(listener.accept(), Err(e) if e.kind() == std::io::ErrorKind::WouldBlock));

        let reply = json!({"type":"assistant", "message":{"role":"assistant", "content":"done"}});
        fs::write(&transcript, format!("{user}\n{reply}\n")).unwrap();
        assert!(!state.is_session_busy_released(&native), "{body}");
        assert!(!state.session_in_flight_unconfirmed(&native));
        assert_eq!(body["delivery_stage"], "refused", "{body}");
        assert_eq!(body["refusal_reason"], "target_unverified", "{body}");
        if queued {
            let queue = state.session_queue(&native);
            assert_eq!(queue.len(), 1);
            assert_eq!(queue[0].delivery_state, crate::QueuedDeliveryState::Refused);
        }
    }

    #[test]
    fn direct_peer_hosted_mismatch_refuses_immediately_without_disturbing_claude_uncertainty() {
        assert_direct_peer_hosted_mismatch_preserves_claude_uncertainty(true);
    }

    #[test]
    fn ordinary_peer_hosted_mismatch_refuses_immediately_without_disturbing_claude_uncertainty() {
        assert_direct_peer_hosted_mismatch_preserves_claude_uncertainty(false);
    }

    fn assert_direct_peer_hosted_mismatch_preserves_claude_uncertainty(send_now: bool) {
        let (tmp, state, native, _stream) = parking_fixture();
        let listener = listen_for_claude_peer(tmp.path());
        let peer = HubAuthority::Peer {
            agent: Some("fiona".into()),
        };
        let first_dispatch = stub_claude_dispatch(|_, body| {
            assert_eq!(body, "first");
            Err(ClaudeBoundError::Delivery(CLAUDE_CHANGED_AFTER_KEYS.into()))
        });
        let first = owner_post(&state, "first").json_value().unwrap();
        assert_eq!(first["delivery_stage"], "unconfirmed");
        drop(first_dispatch);

        let project = tmp.path().join(".claude/projects/fixture");
        fs::create_dir_all(&project).unwrap();
        let transcript = project.join(format!("{native}.jsonl"));
        let user = json!({"type":"user", "message":{"role":"user", "content":"first"}});
        fs::write(&transcript, format!("{user}\n")).unwrap();
        assert!(state.is_session_busy_released(&native));

        let older = state.prompt_queues.lock().unwrap().in_flight[&native]
            .direct_unconfirmed
            .unwrap();
        let mut events = state.subscribe();

        // `ada` is already registered on Claude. Posting `codex:ada` directly must refuse
        // immediately before admission on every attempt (including consecutive ordinary POSTs).
        let attempts = if send_now { 1 } else { 2 };
        for attempt in 0..attempts {
            let request = HttpRequest::new("POST", "/unused").with_json_body(&json!({
                "prompt": format!("wrong vendor attempt {attempt}"),
                "send_now": send_now,
                "attachments": [{"name": "leak.txt", "data_base64": "aGVsbG8="}],
            }));
            let response = handle_post_session_prompt(&state, &peer, "codex:ada", &request);
            assert_eq!(response.status, 200, "{:?}", response.json_value());
            let body = response.json_value().unwrap();
            assert_eq!(body["session_id"], "codex:ada", "{body}");
            assert_eq!(body["persona"], "ada", "{body}");
            assert_eq!(body["status"], "delivery_failed", "{body}");
            assert_eq!(body["delivered"], false, "{body}");
            assert_eq!(body["delivery_stage"], "refused", "{body}");
            assert_eq!(body["refusal_reason"], "target_unverified", "{body}");
            assert_eq!(
                body["delivery_error"], "resolved route does not match the requested vendor",
                "{body}"
            );
            assert_eq!(body["queued"], false, "{body}");
            assert_eq!(body["is_busy"], false, "{body}");
            assert_eq!(body["in_flight_unconfirmed"], false, "{body}");
            assert_eq!(body["queue"], json!([]), "{body}");
            assert_eq!(body["attachments"], json!([]), "{body}");
        }

        assert!(state.session_queue("codex:ada").is_empty());
        assert!(state.session_queue(&native).is_empty());
        assert!(!state.is_session_busy_released("codex:ada"));
        let att_dir = crate::attachments::attachments_dir(&state);
        if att_dir.exists() {
            assert_eq!(fs::read_dir(&att_dir).unwrap().count(), 0);
        }
        while let Ok(frame) = events.try_recv() {
            assert_ne!(frame.event, "prompt_sent");
        }
        assert!(matches!(listener.accept(), Err(e) if e.kind() == std::io::ErrorKind::WouldBlock));

        {
            let guard = state.prompt_queues.lock().unwrap();
            assert!(!guard.in_flight.contains_key("codex:ada"));
            let flight = &guard.in_flight[&native];
            assert!(!flight.unknown_overridden);
            assert_eq!(flight.direct_unconfirmed.unwrap().id, older.id);
            assert_eq!(
                flight.direct_unconfirmed.unwrap().started_at,
                older.started_at
            );
        }

        let reply = json!({"type":"assistant", "message":{"role":"assistant", "content":"done"}});
        fs::write(&transcript, format!("{user}\n{reply}\n")).unwrap();
        assert!(!state.is_session_busy_released(&native));
        assert!(!state.session_in_flight_unconfirmed(&native));
    }

    enum PeerAcceptancePath {
        Direct,
        SendNow,
        Observer,
    }

    #[test]
    fn direct_peer_claude_acceptance_stays_fenced_after_owner_interruption() {
        assert_peer_claude_acceptance_stays_fenced(PeerAcceptancePath::Direct);
    }

    #[test]
    fn queued_peer_claude_acceptance_stays_fenced_after_owner_interruption() {
        assert_peer_claude_acceptance_stays_fenced(PeerAcceptancePath::SendNow);
    }

    #[test]
    fn observer_peer_claude_acceptance_stays_fenced_after_owner_interruption() {
        assert_peer_claude_acceptance_stays_fenced(PeerAcceptancePath::Observer);
    }

    fn assert_peer_claude_acceptance_stays_fenced(path: PeerAcceptancePath) {
        use std::io::Read;

        let (tmp, state, native, _stream) = parking_fixture();
        let listener = listen_for_claude_peer(tmp.path());
        let owner = HubAuthority::Owner {
            login: "owner".into(),
        };
        let peer = HubAuthority::Peer {
            agent: Some("fiona".into()),
        };
        let project = tmp.path().join(".claude/projects/fixture");
        fs::create_dir_all(&project).unwrap();
        let transcript = project.join(format!("{native}.jsonl"));
        let history =
            json!({"type":"assistant", "message":{"role":"assistant", "content":"ready"}});
        fs::write(&transcript, format!("{history}\n")).unwrap();

        let direct = matches!(path, PeerAcceptancePath::Direct);
        if !direct {
            state.mark_session_in_flight_released(&native);
        }
        let request = HttpRequest::new("POST", "/unused")
            .with_json_body(&json!({"prompt":"first peer prompt", "send_now":direct}));
        let response = handle_post_session_prompt(&state, &peer, &native, &request);
        assert_eq!(response.status, 200);
        let receipt = response.json_value().unwrap();
        if direct {
            assert_eq!(receipt["delivered"], true, "{receipt}");
        } else {
            assert_eq!(receipt["queued"], true, "{receipt}");
            let id = receipt["prompt_id"].as_str().unwrap();
            state.clear_session_in_flight(&native);
            if matches!(path, PeerAcceptancePath::SendNow) {
                let response = handle_post_queued_prompt_send_now(&state, &peer, &native, id);
                assert_eq!(response.status, 200);
                let receipt = response.json_value().unwrap();
                assert_eq!(receipt["delivered"], true, "{receipt}");
            } else {
                drain_ready_session_queues(&state);
            }
            assert!(state.session_queue(&native).is_empty());
        }
        let (mut socket, _) = listener.accept().unwrap();
        let mut frames = String::new();
        socket.read_to_string(&mut frames).unwrap();
        assert!(frames.contains("fixture-token"), "{frames}");
        assert!(frames.contains("first peer prompt"), "{frames}");
        assert!(state.is_session_busy_released(&native));

        let dispatch = stub_claude_dispatch(|_, body| {
            assert_eq!(body, "second owner prompt");
            panic!("interrupted Claude override before receipt");
        });
        let interruption = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let request = HttpRequest::new("POST", "/unused")
                .with_json_body(&json!({"prompt":"second owner prompt", "send_now":true}));
            handle_post_session_prompt(&state, &owner, "claude:ada", &request);
        }))
        .expect_err("second dispatch should be interrupted");
        assert_eq!(
            interruption.downcast_ref::<&str>(),
            Some(&"interrupted Claude override before receipt")
        );
        drop(dispatch);
        assert!(state.session_in_flight_unconfirmed(&native));

        let user = json!({"type":"user", "message":{"role":"user", "content":"first peer prompt"}});
        fs::write(&transcript, format!("{history}\n{user}\n")).unwrap();
        assert!(state.is_session_busy_released(&native));
        let reply =
            json!({"type":"assistant", "message":{"role":"assistant", "content":"first done"}});
        fs::write(&transcript, format!("{history}\n{user}\n{reply}\n")).unwrap();
        assert!(
            state.is_session_busy_released(&native),
            "completion of the peer prompt cannot resolve delivery of the interrupted owner prompt"
        );
        assert!(state.session_in_flight_unconfirmed(&native));

        let _no_replay = stub_claude_dispatch(|_, _| panic!("fenced prompt dispatched"));
        let later = owner_post(&state, "later").json_value().unwrap();
        assert_eq!(later["queued"], true, "{later}");
        drain_ready_session_queues(&state);
        let queue = state.session_queue(&native);
        assert_eq!(queue.len(), 1);
        assert_eq!(queue[0].prompt, "later");
        assert!(matches!(listener.accept(), Err(e) if e.kind() == std::io::ErrorKind::WouldBlock));
    }

    #[test]
    fn peer_override_keeps_the_original_uncertainty_after_claude_dispatch_unwinds() {
        use std::io::Read;

        let (tmp, state, native, _stream) = parking_fixture();
        let listener = listen_for_claude_peer(tmp.path());
        let peer = HubAuthority::Peer {
            agent: Some("fiona".into()),
        };
        let first_dispatch = stub_claude_dispatch(|_, body| {
            assert_eq!(body, "first");
            panic!("simulated unwind before a Claude receipt");
        });
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            owner_post(&state, "first");
        }));
        assert!(result.is_err());
        drop(first_dispatch);
        let older = state.prompt_queues.lock().unwrap().in_flight[&native]
            .direct_unconfirmed
            .unwrap();

        let request = HttpRequest::new("POST", "/unused")
            .with_json_body(&json!({"prompt":"second", "send_now":true}));
        let response = handle_post_session_prompt(&state, &peer, &native, &request);
        assert_eq!(response.status, 200);
        let body = response.json_value().unwrap();
        assert_eq!(body["session_id"], native, "{body}");
        assert_eq!(body["delivered"], true, "{body}");
        let (mut socket, _) = listener.accept().unwrap();
        let mut frames = String::new();
        socket.read_to_string(&mut frames).unwrap();
        assert!(frames.contains("second"));
        assert!(!frames.contains("first"));

        assert_eq!(body["in_flight_unconfirmed"], true, "{body}");
        {
            let guard = state.prompt_queues.lock().unwrap();
            let flight = &guard.in_flight[&native];
            assert!(flight.unknown_overridden);
            let preserved = flight.direct_unconfirmed.unwrap();
            assert_eq!(preserved.id, older.id);
            assert_eq!(preserved.started_at, older.started_at);
        }
        let project = tmp.path().join(".claude/projects/fixture");
        fs::create_dir_all(&project).unwrap();
        let reply = json!({"type":"assistant", "message":{"role":"assistant", "content":"done"}});
        fs::write(
            project.join(format!("{native}.jsonl")),
            format!("{reply}\n"),
        )
        .unwrap();
        let _no_replay = stub_claude_dispatch(|_, _| panic!("fenced prompt dispatched"));
        let later = owner_post(&state, "later").json_value().unwrap();
        assert_eq!(later["queued"], true, "{later}");
        drain_ready_session_queues(&state);
        assert_eq!(state.session_queue(&native)[0].prompt, "later");
        assert!(matches!(listener.accept(), Err(e) if e.kind() == std::io::ErrorKind::WouldBlock));
    }

    #[test]
    fn peer_pre_write_refusal_does_not_overlap_an_older_claude_uncertainty() {
        let (tmp, state, listener, native) = legacy_peer_socket_fixture();
        let peer = HubAuthority::Peer {
            agent: Some("fiona".into()),
        };
        state.mark_claude_delivery_unconfirmed(&native, crate::UnconfirmedOrigin::Direct);
        let older = state.prompt_queues.lock().unwrap().in_flight[&native]
            .direct_unconfirmed
            .unwrap();
        let request = HttpRequest::new("POST", "/unused")
            .with_json_body(&json!({"prompt":"next prompt", "send_now":true}));
        let check = |expected: &str| {
            let response = handle_post_session_prompt(&state, &peer, &native, &request);
            assert_eq!(response.status, 200);
            let body = response.json_value().unwrap();
            assert_eq!(body["session_id"], native, "{body}");
            assert_eq!(body["delivered"], false, "{body}");
            assert_eq!(body["delivery_stage"], "refused", "{body}");
            assert!(
                body["delivery_error"].as_str().unwrap().contains(expected),
                "{body}"
            );

            let guard = state.prompt_queues.lock().unwrap();
            let flight = &guard.in_flight[&native];
            assert!(!flight.unknown_overridden);
            assert_eq!(flight.direct_unconfirmed.unwrap().id, older.id);
        };
        let key = tmp.path().join("fixture.key");
        fs::write(&key, "invalid JSON").unwrap();
        check("invalid JSON");
        fs::write(&key, "{}").unwrap();
        check("Claude peer token unavailable");
        assert!(matches!(listener.accept(), Err(e) if e.kind() == std::io::ErrorKind::WouldBlock));
        fs::write(&key, r#"{"peerToken":"fixture-token"}"#).unwrap();
        drop(listener);
        check("failed to connect to Claude peer socket");

        let request =
            HttpRequest::new("POST", "/unused").with_json_body(&json!({"prompt":"queued prompt"}));
        let receipt = handle_post_session_prompt(&state, &peer, &native, &request)
            .json_value()
            .unwrap();
        assert_eq!(receipt["queued"], true);
        let id = receipt["prompt_id"].as_str().unwrap();
        let response = handle_post_queued_prompt_send_now(&state, &peer, &native, id);
        assert_eq!(response.status, 200);
        let receipt = response.json_value().unwrap();
        assert_eq!(receipt["delivery_stage"], "refused");
        let row = &state.session_queue(&native)[0];
        assert_eq!(row.id, id);
        assert_eq!(row.delivery_state, crate::QueuedDeliveryState::Refused);

        let guard = state.prompt_queues.lock().unwrap();
        let flight = &guard.in_flight[&native];
        assert!(!flight.unknown_overridden);
        assert_eq!(flight.direct_unconfirmed.unwrap().id, older.id);
    }

    #[test]
    fn direct_route_replacement_refuses_before_any_host_connection() {
        let (_tmp, state, path, entry, binding) = fixture();
        before_next_prompt_dispatch(move || write(&path, &changed(entry)));
        let result = dispatch_operator_prompt_with_intent_for_session(
            &state,
            Some("ada"),
            binding.native_session(),
            "owner",
            "hello",
            OperatorPromptIntent::Ordinary,
            false,
            None,
            true,
            Some(&binding),
            None,
            None,
            false,
            false,
            None,
            &mut CodexDispatchEvidence::new("test", None),
            None,
            false,
        );
        assert!(matches!(result, Err(OperatorPromptError::ClaudeRefused(_))));
    }
    #[test]
    fn queued_and_send_now_revalidate_original_registration() {
        let (_tmp, state, path, entry, binding) = fixture();
        write(&path, &changed(entry));
        for intent in [
            OperatorPromptIntent::Ordinary,
            OperatorPromptIntent::OwnerSendNow,
        ] {
            let result = dispatch_queued_operator_prompt_with_intent_for_session(
                &state,
                Some("ada"),
                binding.native_session(),
                "owner",
                "hello",
                intent,
                false,
                None,
                true,
                Some(&binding),
                None,
                None,
                false,
                false,
                None,
                &mut CodexDispatchEvidence::new("test", None),
                None,
            );
            assert!(matches!(result, Err(OperatorPromptError::ClaudeRefused(_))));
        }
    }
    fn enqueue_bound(
        state: &HubState,
        binding: ClaudeRegistrationBinding,
    ) -> crate::QueuedOperatorPrompt {
        let native = binding.native_session().to_string();
        let input = crate::DirectPromptInput {
            queue_target: None,
            intended_codex_thread_id: None,
            codex_registration: None,
            claude_terminal: true,
            claude_binding: Some(binding),
            intended_vendor: None,
            empty_id_placeholder: false,
            pinned_native_session: false,
            persona: Some("ada".into()),
            prompt: "hello".into(),
            effective_body: "hello".into(),
            by: "owner".into(),
            attachments: vec![],
        };
        state
            .prompt_queues
            .lock()
            .unwrap()
            .enqueue(&native, input)
            .0
    }

    #[test]
    fn send_now_refuses_replaced_registration_without_discovery() {
        let (_tmp, state, path, entry, binding) = fixture();
        let item = enqueue_bound(&state, binding);
        write(&path, &changed(entry));
        let owner = HubAuthority::Owner {
            login: "owner".into(),
        };
        let (_response, costs) = crate::discovery::cost_counters::measure(|| {
            handle_post_queued_prompt_send_now(&state, &owner, &item.session_id, &item.id)
        });
        assert_eq!(costs.route_scans, 0);
        assert!(state.session_queue(&item.session_id).is_empty());
        let queue = state.session_prompt_queue_view(&item.session_id, Some("ada"), true);
        assert_eq!(queue.len(), 1);
        assert_eq!(queue[0].delivery_state, crate::QueuedDeliveryState::Refused);
        let error = queue[0].delivery_error.as_deref().unwrap();
        assert_eq!(error.matches("re-register and resubmit").count(), 1);
    }

    // This fixture uses a store under its private temp home; no host or vendor is started.
    #[test]
    fn queue_drain_refuses_replaced_registration_without_discovery() {
        let (_tmp, mut state, path, entry, binding) = fixture();
        state.store_backend = Some(fl_store::BackendKind::Redb);
        let item = enqueue_bound(&state, binding);
        write(&path, &changed(entry));
        let (_, costs) =
            crate::discovery::cost_counters::measure(|| drain_ready_session_queues(&state));
        assert_eq!(costs.route_scans, 0);
        assert!(state.session_queue(&item.session_id).is_empty());
        let queue = state.session_prompt_queue_view(&item.session_id, Some("ada"), true);
        assert_eq!(queue.len(), 1);
        assert_eq!(queue[0].delivery_state, crate::QueuedDeliveryState::Refused);
    }

    #[test]
    fn legacy_unknown_owner_is_held_and_classified_non_claude_stays_eligible() {
        let (_tmp, mut state, _path, _entry, binding) = fixture();
        state.store_backend = Some(fl_store::BackendKind::Redb);
        let original = enqueue_bound(&state, binding);
        let mut legacy: crate::QueuedOperatorPrompt =
            serde_json::from_value(serde_json::to_value(&original).unwrap()).unwrap();
        legacy.claude_terminal = false;
        legacy.by = "alice".into();
        legacy.persona = None;
        assert!(legacy_owner_unclassified(&legacy));
        let mut classified = legacy.clone();
        classified.intended_codex_thread_id = Some("a-codex-thread".into());
        assert!(!legacy_owner_unclassified(&classified));
        assert_eq!(queued_non_claude_vendor(&classified), Some("codex"));
        assert!(
            require_intended_vendor(
                &VendorRoute::Claude {
                    pid: 0,
                    session_id: "x".into(),
                    socket_path: "unused".into(),
                    key_path: None
                },
                queued_non_claude_vendor(&classified)
            )
            .is_err()
        );
        state
            .prompt_queues
            .lock()
            .unwrap()
            .queues
            .insert(legacy.session_id.clone(), vec![legacy.clone()]);
        reset_queued_delivery_calls();
        let (_, costs) =
            crate::discovery::cost_counters::measure(|| drain_ready_session_queues(&state));
        assert_eq!(costs.route_scans, 0);
        assert_eq!(queued_delivery_calls(), 0);
        let held = &state.session_queue(&legacy.session_id)[0];
        assert_eq!(held.delivery_state, crate::QueuedDeliveryState::Refused);
        assert!(
            held.delivery_error
                .as_deref()
                .unwrap()
                .contains("re-register and resubmit")
        );
        for status in [
            crate::QueuedDeliveryState::Sending,
            crate::QueuedDeliveryState::Unconfirmed,
        ] {
            legacy.delivery_state = status;
            state
                .prompt_queues
                .lock()
                .unwrap()
                .queues
                .insert(legacy.session_id.clone(), vec![legacy.clone()]);
            drain_ready_session_queues(&state);
            assert_eq!(
                state.session_queue(&legacy.session_id)[0].delivery_state,
                status
            );
        }
    }

    #[test]
    fn legacy_unknown_send_now_holds_without_discovery() {
        let (_tmp, state, _path, _entry, binding) = fixture();
        let original = enqueue_bound(&state, binding);
        let mut legacy: crate::QueuedOperatorPrompt =
            serde_json::from_value(serde_json::to_value(&original).unwrap()).unwrap();
        legacy.claude_terminal = false;
        legacy.by = "alice".into();
        state
            .prompt_queues
            .lock()
            .unwrap()
            .queues
            .insert(legacy.session_id.clone(), vec![legacy.clone()]);
        let owner = HubAuthority::Owner {
            login: "owner".into(),
        };
        reset_queued_delivery_calls();
        let (_, costs) = crate::discovery::cost_counters::measure(|| {
            handle_post_queued_prompt_send_now(&state, &owner, &legacy.session_id, &legacy.id)
        });
        assert_eq!(costs.route_scans, 0);
        assert_eq!(queued_delivery_calls(), 0);
        let held = &state.session_queue(&legacy.session_id)[0];
        assert_eq!(held.delivery_state, crate::QueuedDeliveryState::Refused);
        assert!(
            held.delivery_error
                .as_deref()
                .unwrap()
                .contains("re-register and resubmit")
        );
        for status in [
            crate::QueuedDeliveryState::Sending,
            crate::QueuedDeliveryState::Unconfirmed,
        ] {
            legacy.delivery_state = status;
            state
                .prompt_queues
                .lock()
                .unwrap()
                .queues
                .insert(legacy.session_id.clone(), vec![legacy.clone()]);
            let (_, costs) = crate::discovery::cost_counters::measure(|| {
                handle_post_queued_prompt_send_now(&state, &owner, &legacy.session_id, &legacy.id)
            });
            assert_eq!(costs.route_scans, 0);
            assert_eq!(
                state.session_queue(&legacy.session_id)[0].delivery_state,
                status
            );
        }
    }

    #[test]
    fn deserialized_item_cannot_reconstitute_authority() {
        let (_tmp, state, _path, _entry, binding) = fixture();
        let input = crate::DirectPromptInput {
            queue_target: None,
            intended_codex_thread_id: None,
            codex_registration: None,
            claude_terminal: true,
            claude_binding: Some(binding),
            intended_vendor: None,
            empty_id_placeholder: false,
            pinned_native_session: false,
            persona: Some("ada".into()),
            prompt: "hello".into(),
            effective_body: "hello".into(),
            by: "owner".into(),
            attachments: vec![],
        };
        let (item, _) = state
            .prompt_queues
            .lock()
            .unwrap()
            .enqueue("claude:ada", input);
        let restored: crate::QueuedOperatorPrompt =
            serde_json::from_value(serde_json::to_value(item).unwrap()).unwrap();
        assert!(restored.claude_terminal);
        assert!(restored.claude_binding.is_none());
        let result = dispatch_queued_operator_prompt_with_intent_for_session(
            &state,
            restored.persona.as_deref(),
            &restored.session_id,
            &restored.by,
            &restored.effective_body,
            OperatorPromptIntent::OwnerSendNow,
            false,
            None,
            restored.claude_terminal,
            restored.claude_binding.as_ref(),
            None,
            restored.intended_vendor.as_deref(),
            restored.pinned_native_session,
            restored.empty_id_placeholder,
            None,
            &mut CodexDispatchEvidence::new("test", None),
            None,
        );
        assert!(matches!(result, Err(OperatorPromptError::ClaudeRefused(_))));
    }
}

#[cfg(all(test, unix))]
mod lifecycle_discovery_contention_tests {
    use super::*;

    // A bounded holder makes a blocking regression fail instead of hanging the test runner.
    fn contend_after_read(
        state: &HubState,
        artifacts: bool,
    ) -> (std::sync::mpsc::Sender<()>, std::thread::JoinHandle<bool>) {
        let lock = state.store_lock.clone();
        let (release, released) = std::sync::mpsc::channel();
        let (ready, acquired) = std::sync::mpsc::channel();
        let (start, started) = std::sync::mpsc::channel();
        let holder = std::thread::spawn(move || {
            started.recv().unwrap();
            let _guard = lock.lock().unwrap();
            ready.send(()).unwrap();
            released
                .recv_timeout(std::time::Duration::from_secs(3))
                .is_ok()
        });
        let release_owned = release.clone();
        let hook: Box<dyn FnOnce()> = Box::new(move || {
            start.send(()).unwrap();
            acquired.recv().unwrap();
            if artifacts {
                std::thread::spawn(move || {
                    std::thread::sleep(std::time::Duration::from_millis(100));
                    release_owned.send(()).unwrap();
                });
            }
        });
        if artifacts {
            BEFORE_LIFECYCLE_ARTIFACT_READ.with_borrow_mut(|slot| *slot = Some(hook));
        } else {
            AFTER_LIFECYCLE_CANDIDATE_READ.with_borrow_mut(|slot| *slot = Some(hook));
        }
        (release, holder)
    }

    #[test]
    fn lifecycle_discovery_refuses_contention_between_candidate_reads() {
        assert_discovery_contention(false);
    }

    #[test]
    fn lifecycle_discovery_waits_for_contention_after_teardown_fence() {
        assert_discovery_contention(true);
    }

    fn assert_discovery_contention(artifacts: bool) {
        let root = tempfile::tempdir().unwrap();
        let state = HubState::new(crate::HubServerConfig {
            store_path: root.path().join("fixture.fls"),
            repo_root: root.path().into(),
            home_override: Some(root.path().into()),
            ..Default::default()
        });
        drop(state.open_store().unwrap());
        let (release, holder) = contend_after_read(&state, artifacts);
        let owner = HubAuthority::Owner {
            login: "owner".into(),
        };
        let request =
            HttpRequest::new("POST", "/unused").with_json_body(&json!({"mode":"teardown"}));
        let response = handle_post_session_decommission(&state, &owner, "ada", &request);
        let _ = release.send(());
        assert!(
            holder.join().unwrap(),
            "lifecycle discovery waited for the competing store holder"
        );
        if artifacts {
            assert_eq!(
                response.status,
                200,
                "{}",
                String::from_utf8_lossy(&response.body)
            );
            assert_eq!(
                lifecycle::list_hosted_sessions(&*state.open_store().unwrap())
                    .unwrap()
                    .len(),
                1
            );
        } else {
            assert_eq!(response.status, 409);
            assert!(
                response.json_value().unwrap()["error"]
                    .as_str()
                    .unwrap()
                    .contains("store is busy")
            );
            assert!(
                lifecycle::list_hosted_sessions(&*state.open_store().unwrap())
                    .unwrap()
                    .is_empty()
            );
        }
        assert!(state.session_queue("ada").is_empty());
        assert!(!root.path().join("artifacts").exists());
    }
}
