//! Vendor-neutral Hub REST control endpoints for live interactive ACP sessions (Phase 2C).
//!
//! All session driver access goes strictly through `fl_core::vendor_adapter`'s
//! [`InteractiveSessionDriver`] and [`InteractiveSessionRegistry`] contracts. `fl-hub` never
//! depends on concrete vendor ACP client or protocol crates.
//!
//! # REST Contract
//!
//! - `GET  /api/v1/sessions/:id/permissions`
//! - `POST /api/v1/sessions/:id/permissions/:permission_id/respond` (Owner-only; accepts ONLY
//!   `"allow_once"` or `"deny"`, refusing all other values with `400 permission_decision_refused`)
//! - `GET  /api/v1/sessions/:id/acp/config`
//! - `POST /api/v1/sessions/:id/acp/model` (Owner-only; strictly validated against advertised
//!   `driver.config()` options)
//! - `POST /api/v1/sessions/:id/acp/mode` (Owner-only; `confirm_escalation` defaults to `false`,
//!   strictly validated against advertised `driver.config().mode` options, maps
//!   `VendorAdapterError::PermissionRefused` to `409`/`403`)

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::{Arc, PoisonError};
use std::time::Duration;

use fl_core::session_protocol::{
    AcpOptInDecision, AcpProfileProofRecord, SessionProtocolKind, evaluate_acp_opt_in,
};
use fl_core::vendor_adapter::{
    InteractiveConfigAxis, InteractiveOperationCapability, InteractiveOperationSupport,
    InteractiveSessionConfig, InteractiveSessionDriver, InteractiveSessionFactory,
    InteractiveSessionProtocol, PendingPermission, PermissionDecision, PermissionRespondResult,
    PermissionWriteDisposition, TurnDeliveryOutcome, VendorAdapterError,
};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::HubState;
use crate::acp_sessions::{
    AcpFenceMutationError, AcpPermissionResponseOutcome, BeginPermissionResponse, EnsureAnnounced,
};
use crate::api::{
    HttpRequest, HttpResponse, lifecycle_error_response, percent_decode, recheck_prompt_protocol,
};
use crate::auth::HubAuthority;
use crate::lifecycle::AcpPermissionFenceKey;
use crate::ws::{
    AcpPermissionOutcome, broadcast_acp_config_updated, broadcast_acp_permission_resolved,
};

const SESSIONS_PREFIX: &str = "/api/v1/sessions/";
const ACP_CONTROL_TIMEOUT: Duration = Duration::from_secs(15);

/// Dependency-inverted lookup from a Hub session ID to a live [`InteractiveSessionDriver`].
///
/// [`HubState`] resolves live non-retired ACP sessions via `crate::api::acp`, verifying record
/// liveness and binding identity before exposing a driver to control routes.
pub(crate) trait AcpDriverLookup {
    fn lookup_driver(&self, session_id: &str) -> Option<Arc<dyn InteractiveSessionDriver>>;

    /// Resolve a requested session identifier (canonical hosted ID, `acp_session_id`, or persona
    /// alias) to its canonical Hub session ID and live driver handle.
    fn resolve_driver(
        &self,
        session_id: &str,
    ) -> Option<(String, Arc<dyn InteractiveSessionDriver>)> {
        self.lookup_driver(session_id)
            .map(|driver| (session_id.to_string(), driver))
    }

    #[cfg(test)]
    fn is_test_lookup(&self) -> bool {
        true
    }
}

#[cfg(test)]
thread_local! {
    static TEST_ACP_DRIVERS: std::cell::RefCell<
        Option<std::collections::BTreeMap<String, Arc<dyn InteractiveSessionDriver>>>,
    > = const { std::cell::RefCell::new(None) };

    static TEST_INTERACTIVE_SESSION_REGISTRY: std::cell::RefCell<
        Option<fl_core::vendor_adapter::InteractiveSessionRegistry>,
    > = const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
pub(crate) struct TestAcpDrivers(
    Option<std::collections::BTreeMap<String, Arc<dyn InteractiveSessionDriver>>>,
);

#[cfg(test)]
impl TestAcpDrivers {
    pub(crate) fn install(
        drivers: impl IntoIterator<Item = (String, Arc<dyn InteractiveSessionDriver>)>,
    ) -> Self {
        let map = drivers.into_iter().collect();
        Self(TEST_ACP_DRIVERS.replace(Some(map)))
    }
}

#[cfg(test)]
impl Drop for TestAcpDrivers {
    fn drop(&mut self) {
        TEST_ACP_DRIVERS.set(self.0.take());
    }
}

#[cfg(test)]
pub(crate) struct TestInteractiveSessionRegistry(
    Option<fl_core::vendor_adapter::InteractiveSessionRegistry>,
);

#[cfg(test)]
impl TestInteractiveSessionRegistry {
    pub(crate) fn install(registry: fl_core::vendor_adapter::InteractiveSessionRegistry) -> Self {
        Self(TEST_INTERACTIVE_SESSION_REGISTRY.replace(Some(registry)))
    }

    pub(crate) fn install_defaults() -> Self {
        Self::install(fl_vendor_adapter_compat::default_interactive_session_registry())
    }
}

#[cfg(test)]
impl Drop for TestInteractiveSessionRegistry {
    fn drop(&mut self) {
        TEST_INTERACTIVE_SESSION_REGISTRY.set(self.0.take());
    }
}

#[cfg(test)]
pub(crate) fn is_test_acp_driver(
    session_id: &str,
    driver: &Arc<dyn InteractiveSessionDriver>,
) -> bool {
    TEST_ACP_DRIVERS.with(|slot| {
        slot.borrow()
            .as_ref()
            .and_then(|map| map.get(session_id))
            .is_some_and(|registered| Arc::ptr_eq(registered, driver))
    })
}

fn is_test_bypass<L: AcpDriverLookup + ?Sized>(
    lookup: &L,
    session_id: &str,
    driver: &Arc<dyn InteractiveSessionDriver>,
) -> bool {
    #[cfg(test)]
    {
        lookup.is_test_lookup() || is_test_acp_driver(session_id, driver)
    }
    #[cfg(not(test))]
    {
        let _ = (lookup, session_id, driver);
        false
    }
}

impl AcpDriverLookup for HubState {
    fn lookup_driver(&self, session_id: &str) -> Option<Arc<dyn InteractiveSessionDriver>> {
        self.resolve_driver(session_id).map(|(_, driver)| driver)
    }

    fn resolve_driver(
        &self,
        session_id: &str,
    ) -> Option<(String, Arc<dyn InteractiveSessionDriver>)> {
        #[cfg(test)]
        if let Some(driver) = TEST_ACP_DRIVERS.with(|slot| {
            slot.borrow()
                .as_ref()
                .and_then(|map| map.get(session_id).cloned())
        }) {
            return Some((session_id.to_string(), driver));
        }
        let Ok(store) = self.open_store() else {
            return None;
        };
        let names = crate::discovery::snapshot_discovery_names(&store);
        drop(store);
        let record = crate::api::acp::target(&names.acp_records, session_id)?;
        let driver = crate::api::acp::active_driver(self, record)?;
        Some((record.session_id.clone(), driver))
    }

    #[cfg(test)]
    fn is_test_lookup(&self) -> bool {
        false
    }
}

/// Look up the ACP [`InteractiveSessionFactory`] from the Hub's test-scoped or global
/// interactive registry.
pub(crate) fn lookup_acp_session_factory(
    vendor: &str,
) -> Option<Arc<dyn InteractiveSessionFactory>> {
    #[cfg(test)]
    if let Some(found) = TEST_INTERACTIVE_SESSION_REGISTRY.with(|slot| {
        slot.borrow()
            .as_ref()
            .map(|registry| registry.lookup(vendor, InteractiveSessionProtocol::AcpV1Stdio))
    }) {
        return found;
    }
    crate::global_interactive_session_adapters()?
        .lookup(vendor, InteractiveSessionProtocol::AcpV1Stdio)
}

/// Query a vendor's advertised [`InteractiveOperationSupport`] from the registered
/// [`InteractiveSessionFactory`], isolating panics so a misbehaving factory never breaks
/// `/api/v1/vendors` or `/api/v1/runtimes/matrix`.
pub(crate) fn interactive_operation_support(vendor: &str) -> Option<InteractiveOperationSupport> {
    let factory = lookup_acp_session_factory(vendor)?;
    match catch_unwind(AssertUnwindSafe(|| factory.operation_support())) {
        Ok(support) => Some(support),
        Err(_) => {
            eprintln!(
                "fl-hub: interactive session factory for vendor `{}` panicked in operation_support()",
                vendor.trim().to_ascii_lowercase()
            );
            None
        }
    }
}

/// Evaluate whether an interactive ACP profile is production-admitted under
/// [`fl_core::session_protocol::evaluate_acp_opt_in`].
///
/// Even when a proof record is supplied, any operation classified as non-`Supported`
/// (e.g., `Reset` or `Compact` `Unsupported`, or `Usage` `Unproven`) forces production admission
/// to `false`. Without a verified [`AcpProfileProofRecord`], production admission is always
/// `false`.
pub(crate) fn acp_production_admitted(
    support: Option<&InteractiveOperationSupport>,
    proof: Option<&AcpProfileProofRecord>,
) -> bool {
    let Some(support) = support else {
        return false;
    };
    let all_supported = [
        support.approvals,
        support.interrupt,
        support.reset,
        support.compact,
        support.thread_identity,
        support.usage,
    ]
    .into_iter()
    .all(InteractiveOperationCapability::is_supported);
    if !all_supported {
        return false;
    }
    matches!(
        evaluate_acp_opt_in(true, true, SessionProtocolKind::AcpV1Stdio, proof),
        AcpOptInDecision::AllowedExperimentalOptIn {
            production_admitted: true,
        }
    )
}

/// Route interactive ACP control endpoints using [`HubState`]'s [`AcpDriverLookup`].
pub(crate) fn route(
    state: &HubState,
    authority: &HubAuthority,
    req: &HttpRequest,
) -> Option<HttpResponse> {
    route_with_lookup(state, state, authority, req)
}

/// Route interactive ACP control endpoints against an explicit [`AcpDriverLookup`].
pub(crate) fn route_with_lookup<L: AcpDriverLookup + ?Sized>(
    state: &HubState,
    lookup: &L,
    authority: &HubAuthority,
    req: &HttpRequest,
) -> Option<HttpResponse> {
    let rest = req.path.strip_prefix(SESSIONS_PREFIX)?;
    let segments: Vec<&str> = rest.split('/').collect();
    let method = req.method.as_str();

    match segments.as_slice() {
        [raw_session_id, "permissions"] => {
            if method != "GET" {
                return Some(method_not_allowed("GET"));
            }
            let session_id = match decode_non_empty(raw_session_id, "session_id") {
                Ok(id) => id,
                Err(resp) => return Some(resp),
            };
            Some(handle_get_permissions(state, lookup, &session_id))
        }
        [raw_session_id, "permissions", raw_permission_id, "respond"] => {
            if method != "POST" {
                return Some(method_not_allowed("POST"));
            }
            let session_id = match decode_non_empty(raw_session_id, "session_id") {
                Ok(id) => id,
                Err(resp) => return Some(resp),
            };
            let permission_id = match decode_non_empty(raw_permission_id, "permission_id") {
                Ok(id) => id,
                Err(resp) => return Some(resp),
            };
            Some(handle_post_permission_respond(
                state,
                lookup,
                authority,
                &session_id,
                &permission_id,
                req,
            ))
        }
        [raw_session_id, "acp", "config"] => {
            if method != "GET" {
                return Some(method_not_allowed("GET"));
            }
            let session_id = match decode_non_empty(raw_session_id, "session_id") {
                Ok(id) => id,
                Err(resp) => return Some(resp),
            };
            Some(handle_get_acp_config(state, lookup, &session_id))
        }
        [raw_session_id, "acp", "model"] => {
            if method != "POST" {
                return Some(method_not_allowed("POST"));
            }
            let session_id = match decode_non_empty(raw_session_id, "session_id") {
                Ok(id) => id,
                Err(resp) => return Some(resp),
            };
            if !authority.is_owner() {
                return Some(owner_required(
                    "only Owner authority may change live ACP session model or thought level",
                ));
            }
            let (canonical_id, driver) = match resolve_control_driver(state, lookup, &session_id) {
                Ok(resolved) => resolved,
                Err(response) => return Some(response),
            };
            Some(handle_post_acp_model_inner(
                state,
                lookup,
                authority,
                &canonical_id,
                &driver,
                req,
            ))
        }
        [raw_session_id, "acp", "mode"] => {
            if method != "POST" {
                return Some(method_not_allowed("POST"));
            }
            let session_id = match decode_non_empty(raw_session_id, "session_id") {
                Ok(id) => id,
                Err(resp) => return Some(resp),
            };
            Some(handle_post_acp_mode(
                state,
                lookup,
                authority,
                &session_id,
                req,
            ))
        }
        _ => None,
    }
}

fn method_not_allowed(allow: &str) -> HttpResponse {
    HttpResponse::json(
        405,
        json!({ "error": format!("method not allowed; use {allow}") }),
    )
    .with_header("Allow", allow)
}

fn owner_required(message: &str) -> HttpResponse {
    HttpResponse::json(
        403,
        json!({
            "error": message,
            "code": "owner_required",
        }),
    )
}

fn acp_session_not_found(session_id: &str) -> HttpResponse {
    HttpResponse::json(
        404,
        json!({
            "error": format!("no active ACP session `{session_id}`"),
            "code": "acp_session_not_found",
        }),
    )
}

fn decode_non_empty(raw: &str, field: &str) -> Result<String, HttpResponse> {
    let decoded = percent_decode(raw);
    let trimmed = decoded.trim();
    if trimmed.is_empty() {
        return Err(HttpResponse::json(
            400,
            json!({
                "error": format!("`{field}` must not be empty"),
                "code": "invalid_request",
            }),
        ));
    }
    Ok(trimmed.to_string())
}

fn parse_json_object(req: &HttpRequest) -> Result<serde_json::Map<String, Value>, HttpResponse> {
    if req.body.iter().all(|b| b.is_ascii_whitespace()) {
        return Ok(serde_json::Map::new());
    }
    let value: Value = serde_json::from_slice(&req.body).map_err(|err| {
        HttpResponse::json(
            400,
            json!({
                "error": format!("invalid JSON body: {err}"),
                "code": "invalid_json",
            }),
        )
    })?;
    match value {
        Value::Object(map) => Ok(map),
        _ => Err(HttpResponse::json(
            400,
            json!({
                "error": "JSON body must be an object",
                "code": "invalid_json",
            }),
        )),
    }
}

fn resolve_control_driver<L: AcpDriverLookup + ?Sized>(
    state: &HubState,
    lookup: &L,
    session_id: &str,
) -> Result<(String, Arc<dyn InteractiveSessionDriver>), HttpResponse> {
    recheck_prompt_protocol(state, session_id, None, None)
        .map_err(|error| lifecycle_error_response(&error))?;
    let (canonical, driver) = lookup
        .resolve_driver(session_id)
        .ok_or_else(|| acp_session_not_found(session_id))?;
    if canonical != session_id {
        recheck_prompt_protocol(state, &canonical, None, None)
            .map_err(|error| lifecycle_error_response(&error))?;
    }
    Ok((canonical, driver))
}

fn handle_get_permissions<L: AcpDriverLookup + ?Sized>(
    state: &HubState,
    lookup: &L,
    session_id: &str,
) -> HttpResponse {
    let (canonical_id, driver) = match resolve_control_driver(state, lookup, session_id) {
        Ok(resolved) => resolved,
        Err(response) => return response,
    };
    let (permissions, _) = state.sync_acp_driver_events(&canonical_id, &driver);
    HttpResponse::json(
        200,
        json!({
            "session_id": canonical_id,
            "permissions": permissions,
        }),
    )
}

fn permission_decision_refused(message: impl Into<String>) -> HttpResponse {
    HttpResponse::json(
        400,
        json!({
            "error": message.into(),
            "code": "permission_decision_refused",
        }),
    )
}

fn parse_permission_decision(
    body: &serde_json::Map<String, Value>,
) -> Result<PermissionDecision, HttpResponse> {
    for key in body.keys() {
        if key != "decision" {
            return Err(HttpResponse::json(
                400,
                json!({
                    "error": format!("unknown field `{key}` in permission response"),
                    "code": "invalid_request",
                }),
            ));
        }
    }
    let Some(raw) = body.get("decision").and_then(Value::as_str) else {
        return Err(permission_decision_refused(
            "`decision` must be \"allow_once\" or \"deny\"",
        ));
    };
    match raw {
        "allow_once" => Ok(PermissionDecision::AllowOnce),
        "deny" => Ok(PermissionDecision::Deny),
        other => Err(permission_decision_refused(format!(
            "decision `{other}` is refused; only \"allow_once\" and \"deny\" are permitted"
        ))),
    }
}

fn handle_post_permission_respond<L: AcpDriverLookup + ?Sized>(
    state: &HubState,
    lookup: &L,
    authority: &HubAuthority,
    session_id: &str,
    permission_id: &str,
    req: &HttpRequest,
) -> HttpResponse {
    if !authority.is_owner() {
        return owner_required("only Owner authority may respond to session permission requests");
    }
    let body = match parse_json_object(req) {
        Ok(body) => body,
        Err(resp) => return resp,
    };
    let decision = match parse_permission_decision(&body) {
        Ok(decision) => decision,
        Err(resp) => return resp,
    };
    let (canonical_id, driver) = match resolve_control_driver(state, lookup, session_id) {
        Ok(resolved) => resolved,
        Err(response) => return response,
    };

    if is_test_bypass(lookup, &canonical_id, &driver) {
        return execute_permission_respond_test_bypass(
            state,
            &canonical_id,
            &driver,
            permission_id,
            decision,
        );
    }

    crate::api::acp::with_owned_live_driver(state, &canonical_id, &driver, |_, _, authority_guard| {
        let start_epoch = state.acp_permission_state_epoch(&canonical_id, &driver)?;
        #[cfg(test)]
        crate::acp_sessions::test_hooks::maybe_pause_before_permission_lookup();
        let matched = driver
            .pending_permissions()
            .into_iter()
            .find(|perm| perm.request.request_id == permission_id);
        let Some(matched) = matched else {
            state.mark_absent_acp_permission_cancelled(
                &canonical_id,
                &driver,
                permission_id,
                start_epoch,
            );
            return Some(HttpResponse::json(
                200,
                json!({
                    "session_id": canonical_id,
                    "permission_id": permission_id,
                    "outcome": AcpPermissionOutcome::CancelledOrExpired,
                }),
            ));
        };

        let response = match build_permission_response(&matched, decision) {
            Ok(response) => response,
            Err(resp) => return Some(resp),
        };

        let in_flight_guard = match state.begin_acp_permission_response(
            &canonical_id,
            &driver,
            matched.clone(),
            start_epoch,
        ) {
            BeginPermissionResponse::Claimed(guard) => *guard,
            BeginPermissionResponse::DriverUnavailable => return None,
            BeginPermissionResponse::AlreadyResolvedOrSuperseded => {
                return Some(HttpResponse::json(
                    200,
                    json!({
                        "session_id": canonical_id,
                        "permission_id": permission_id,
                        "outcome": AcpPermissionOutcome::CancelledOrExpired,
                    }),
                ));
            }
            BeginPermissionResponse::StalePreviouslyAnnounced => {
                let still_pending = driver.pending_permissions().iter().any(|p| p == &matched);
                if !still_pending {
                    state.reconcile_interrupted_absent_permission(
                        &canonical_id,
                        &driver,
                        matched,
                        start_epoch,
                    );
                    return Some(HttpResponse::json(
                        200,
                        json!({
                            "session_id": canonical_id,
                            "permission_id": permission_id,
                            "outcome": AcpPermissionOutcome::CancelledOrExpired,
                        }),
                    ));
                }
                return Some(HttpResponse::json(
                    409,
                    json!({
                        "error": "permission observation was invalidated by an interrupt while still pending; retry the response",
                        "code": "stale_permission",
                    }),
                ));
            }
            BeginPermissionResponse::InterruptInProgress => {
                let still_pending = driver.pending_permissions().iter().any(|p| p == &matched);
                if !still_pending {
                    state.reconcile_interrupted_absent_permission(
                        &canonical_id,
                        &driver,
                        matched,
                        start_epoch,
                    );
                    return Some(HttpResponse::json(
                        200,
                        json!({
                            "session_id": canonical_id,
                            "permission_id": permission_id,
                            "outcome": AcpPermissionOutcome::CancelledOrExpired,
                        }),
                    ));
                }
                return Some(HttpResponse::json(
                    409,
                    json!({
                        "error": "an interrupt is currently in progress for this session",
                        "code": "interrupt_in_progress",
                    }),
                ));
            }
            BeginPermissionResponse::InFlightConflict => {
                return Some(HttpResponse::json(
                    409,
                    json!({
                        "error": format!(
                            "permission `{permission_id}` already has a response in progress"
                        ),
                        "code": "permission_response_in_progress",
                    }),
                ));
            }
        };

        if !driver.pending_permissions().iter().any(|p| p == &matched) {
            in_flight_guard.finish(AcpPermissionResponseOutcome::StaleNotDispatched);
            return Some(HttpResponse::json(
                200,
                json!({
                    "session_id": canonical_id,
                    "permission_id": permission_id,
                    "outcome": AcpPermissionOutcome::CancelledOrExpired,
                }),
            ));
        }

        match in_flight_guard.ensure_announced() {
            EnsureAnnounced::Ready => {}
            EnsureAnnounced::DriverUnavailable => return None,
            EnsureAnnounced::InterruptedOrSuperseded => {
                let still_pending = driver.pending_permissions().iter().any(|p| p == &matched);
                if !still_pending {
                    in_flight_guard.finish(AcpPermissionResponseOutcome::StaleNotDispatched);
                    return Some(HttpResponse::json(
                        200,
                        json!({
                            "session_id": canonical_id,
                            "permission_id": permission_id,
                            "outcome": AcpPermissionOutcome::CancelledOrExpired,
                        }),
                    ));
                }
                in_flight_guard.finish(AcpPermissionResponseOutcome::StillPending);
                return Some(HttpResponse::json(
                    409,
                    json!({
                        "error": "permission observation was invalidated by an interrupt while still pending; retry the response",
                        "code": "stale_permission",
                    }),
                ));
            }
            EnsureAnnounced::InterruptInProgress => {
                let still_pending = driver.pending_permissions().iter().any(|p| p == &matched);
                if !still_pending {
                    in_flight_guard.finish(AcpPermissionResponseOutcome::StaleNotDispatched);
                    return Some(HttpResponse::json(
                        200,
                        json!({
                            "session_id": canonical_id,
                            "permission_id": permission_id,
                            "outcome": AcpPermissionOutcome::CancelledOrExpired,
                        }),
                    ));
                }
                in_flight_guard.finish(AcpPermissionResponseOutcome::StillPending);
                return Some(HttpResponse::json(
                    409,
                    json!({
                        "error": "an interrupt is currently in progress for this session",
                        "code": "interrupt_in_progress",
                    }),
                ));
            }
        }

        let Some(vendor_session_id) = matched.request.binding.vendor_session_id.clone() else {
            in_flight_guard.finish(AcpPermissionResponseOutcome::StillPending);
            return Some(HttpResponse::json(
                503,
                json!({
                    "error": "ACP permission fence unavailable: missing vendor session identity",
                    "code": "permission_fence_unavailable",
                }),
            ));
        };
        let fence_key = AcpPermissionFenceKey {
            hosted_session_id: matched.request.binding.host_session.clone(),
            vendor_session_id,
            agent_id: matched.request.binding.agent_id.clone(),
            generation: matched.request.binding.generation,
            turn_id: matched.request.turn_id.clone(),
            permission_id: matched.request.request_id.clone(),
            attempt_id: uuid::Uuid::now_v7().to_string(),
        };
        let decision_str = match decision {
            PermissionDecision::AllowOnce => "allow_once",
            PermissionDecision::Deny => "deny",
        };
        let initial_detail = "permission response write in flight; outcome not yet confirmed";
        if let Err(err) = state.latch_acp_uncertain_permission_fence(
            authority_guard,
            &canonical_id,
            &driver,
            fence_key.clone(),
            decision_str,
            initial_detail,
            authority.actor_name(),
        ) {
            in_flight_guard.finish(AcpPermissionResponseOutcome::StillPending);
            return match err {
                AcpFenceMutationError::DriverUnavailable => None,
                AcpFenceMutationError::CapacityExceeded => Some(HttpResponse::json(
                    503,
                    json!({
                        "error": err.to_string(),
                        "code": "permission_fence_capacity_exceeded",
                    }),
                )),
                AcpFenceMutationError::BindingMismatch
                | AcpFenceMutationError::DuplicateAttempt
                | AcpFenceMutationError::StoreUnavailable(_)
                | AcpFenceMutationError::PersistFailed(_) => Some(HttpResponse::json(
                    503,
                    json!({
                        "error": err.to_string(),
                        "code": "permission_fence_unavailable",
                    }),
                )),
            };
        }

        let pre_dispatch_abort = match in_flight_guard.revalidate_before_dispatch() {
            EnsureAnnounced::DriverUnavailable => return None,
            EnsureAnnounced::Ready => {
                let still_pending = driver.pending_permissions().iter().any(|p| p == &matched);
                if !still_pending {
                    Some((EnsureAnnounced::Ready, false))
                } else {
                    match in_flight_guard.revalidate_before_dispatch() {
                        EnsureAnnounced::Ready => None,
                        EnsureAnnounced::DriverUnavailable => return None,
                        status @ (EnsureAnnounced::InterruptedOrSuperseded
                        | EnsureAnnounced::InterruptInProgress) => {
                            let still_pending =
                                driver.pending_permissions().iter().any(|p| p == &matched);
                            Some((status, still_pending))
                        }
                    }
                }
            }
            status @ (EnsureAnnounced::InterruptedOrSuperseded
            | EnsureAnnounced::InterruptInProgress) => {
                let still_pending = driver.pending_permissions().iter().any(|p| p == &matched);
                Some((status, still_pending))
            }
        };

        if let Some((abort_status, still_pending)) = pre_dispatch_abort {
            if let Err(err) = state.clear_acp_uncertain_permission_fence(
                authority_guard,
                &canonical_id,
                &driver,
                &fence_key,
                authority.actor_name(),
            ) {
                if still_pending {
                    in_flight_guard.finish(AcpPermissionResponseOutcome::StillPending);
                } else {
                    in_flight_guard.finish(AcpPermissionResponseOutcome::StaleNotDispatched);
                }
                return Some(HttpResponse::json(
                    503,
                    json!({
                        "error": err.to_string(),
                        "code": "permission_fence_cleanup_failed",
                    }),
                ));
            }
            if !still_pending {
                in_flight_guard.finish(AcpPermissionResponseOutcome::StaleNotDispatched);
                state.schedule_acp_queue_drain(&canonical_id);
                return Some(HttpResponse::json(
                    200,
                    json!({
                        "session_id": canonical_id,
                        "permission_id": permission_id,
                        "outcome": AcpPermissionOutcome::CancelledOrExpired,
                    }),
                ));
            }
            in_flight_guard.finish(AcpPermissionResponseOutcome::StillPending);
            state.schedule_acp_queue_drain(&canonical_id);
            return match abort_status {
                EnsureAnnounced::InterruptedOrSuperseded => Some(HttpResponse::json(
                    409,
                    json!({
                        "error": "permission observation was invalidated by an interrupt while still pending; retry the response",
                        "code": "stale_permission",
                    }),
                )),
                EnsureAnnounced::InterruptInProgress => Some(HttpResponse::json(
                    409,
                    json!({
                        "error": "an interrupt is currently in progress for this session",
                        "code": "interrupt_in_progress",
                    }),
                )),
                EnsureAnnounced::Ready | EnsureAnnounced::DriverUnavailable => {
                    unreachable!("still_pending pre-dispatch abort only occurs on interrupt states")
                }
            };
        }

        let PermissionRespondResult {
            outcome: delivery_outcome,
            write_disposition,
        } = driver.respond_with_disposition(response, ACP_CONTROL_TIMEOUT);

        let (outcome, detail) = match delivery_outcome {
            TurnDeliveryOutcome::Accepted { .. } => {
                if let Err(err) = state.clear_acp_uncertain_permission_fence(
                    authority_guard,
                    &canonical_id,
                    &driver,
                    &fence_key,
                    authority.actor_name(),
                ) {
                    in_flight_guard.finish(AcpPermissionResponseOutcome::Confirmed);
                    return Some(HttpResponse::json(
                        503,
                        json!({
                            "error": err.to_string(),
                            "code": "permission_fence_cleanup_failed",
                        }),
                    ));
                }
                in_flight_guard.finish(AcpPermissionResponseOutcome::Confirmed);
                state.schedule_acp_queue_drain(&canonical_id);
                (AcpPermissionOutcome::Confirmed, None)
            }
            TurnDeliveryOutcome::Rejected { reason } => match write_disposition {
                PermissionWriteDisposition::ProvedZeroBytesWritten => {
                    if let Err(err) = state.clear_acp_uncertain_permission_fence(
                        authority_guard,
                        &canonical_id,
                        &driver,
                        &fence_key,
                        authority.actor_name(),
                    ) {
                        let still_pending =
                            driver.pending_permissions().iter().any(|p| p == &matched);
                        if still_pending {
                            in_flight_guard.finish(AcpPermissionResponseOutcome::StillPending);
                        } else {
                            in_flight_guard
                                .finish(AcpPermissionResponseOutcome::CancelledOrExpired);
                        }
                        return Some(HttpResponse::json(
                            503,
                            json!({
                                "error": err.to_string(),
                                "code": "permission_fence_cleanup_failed",
                            }),
                        ));
                    }
                    let still_pending = driver.pending_permissions().iter().any(|p| p == &matched);
                    if still_pending {
                        in_flight_guard.finish(AcpPermissionResponseOutcome::StillPending);
                        state.schedule_acp_queue_drain(&canonical_id);
                        return Some(HttpResponse::json(
                            503,
                            json!({
                                "error": reason,
                                "code": "driver_unavailable",
                            }),
                        ));
                    }
                    in_flight_guard.finish(AcpPermissionResponseOutcome::CancelledOrExpired);
                    state.schedule_acp_queue_drain(&canonical_id);
                    return Some(HttpResponse::json(
                        200,
                        json!({
                            "session_id": canonical_id,
                            "permission_id": permission_id,
                            "outcome": AcpPermissionOutcome::CancelledOrExpired,
                            "detail": reason,
                        }),
                    ));
                }
                PermissionWriteDisposition::WrittenOrUnknown => {
                    let _ = state.update_acp_uncertain_permission_fence_detail(
                        authority_guard,
                        &canonical_id,
                        &driver,
                        &fence_key,
                        &reason,
                        authority.actor_name(),
                    );
                    in_flight_guard.finish(AcpPermissionResponseOutcome::OutcomeUnknown);
                    (AcpPermissionOutcome::OutcomeUnknown, Some(reason))
                }
            },
            TurnDeliveryOutcome::OutcomeUnknown { stage, message } => {
                let detail_text = format!("{stage}: {message}");
                match write_disposition {
                    PermissionWriteDisposition::ProvedZeroBytesWritten => {
                        if let Err(err) = state.clear_acp_uncertain_permission_fence(
                            authority_guard,
                            &canonical_id,
                            &driver,
                            &fence_key,
                            authority.actor_name(),
                        ) {
                            in_flight_guard.finish(AcpPermissionResponseOutcome::OutcomeUnknown);
                            return Some(HttpResponse::json(
                                503,
                                json!({
                                    "error": err.to_string(),
                                    "code": "permission_fence_cleanup_failed",
                                }),
                            ));
                        }
                        in_flight_guard.finish(AcpPermissionResponseOutcome::OutcomeUnknown);
                        state.schedule_acp_queue_drain(&canonical_id);
                        (AcpPermissionOutcome::OutcomeUnknown, Some(detail_text))
                    }
                    PermissionWriteDisposition::WrittenOrUnknown => {
                        let _ = state.update_acp_uncertain_permission_fence_detail(
                            authority_guard,
                            &canonical_id,
                            &driver,
                            &fence_key,
                            &detail_text,
                            authority.actor_name(),
                        );
                        in_flight_guard.finish(AcpPermissionResponseOutcome::OutcomeUnknown);
                        (AcpPermissionOutcome::OutcomeUnknown, Some(detail_text))
                    }
                }
            }
        };

        let mut payload = serde_json::Map::new();
        payload.insert("session_id".into(), json!(canonical_id));
        payload.insert("permission_id".into(), json!(permission_id));
        payload.insert("outcome".into(), json!(outcome));
        if let Some(detail) = detail {
            payload.insert("detail".into(), json!(detail));
        }
        Some(HttpResponse::json(200, Value::Object(payload)))
    })
    .unwrap_or_else(|| crate::api::acp::unavailable(&canonical_id))
}

fn build_permission_response(
    matched: &fl_core::vendor_adapter::InteractivePendingPermission,
    decision: PermissionDecision,
) -> Result<fl_core::vendor_adapter::PermissionResponse, HttpResponse> {
    match decision {
        PermissionDecision::AllowOnce if !matched.allow_once_available => {
            return Err(permission_decision_refused(
                "\"allow_once\" is not offered for this permission request",
            ));
        }
        PermissionDecision::Deny if !matched.deny_available => {
            return Err(permission_decision_refused(
                "\"deny\" is not offered for this permission request",
            ));
        }
        _ => {}
    }

    let mut slot = PendingPermission::new(matched.request.clone()).map_err(|err| {
        HttpResponse::json(
            409,
            json!({
                "error": format!("permission request identity invalid: {err}"),
                "code": "invalid_permission_request",
            }),
        )
    })?;
    slot.decide(&matched.request, decision).map_err(|err| {
        HttpResponse::json(
            409,
            json!({
                "error": format!("permission request is stale: {err}"),
                "code": "stale_permission",
            }),
        )
    })
}

fn execute_permission_respond_test_bypass(
    state: &HubState,
    canonical_id: &str,
    driver: &Arc<dyn InteractiveSessionDriver>,
    permission_id: &str,
    decision: PermissionDecision,
) -> HttpResponse {
    let matched = driver
        .pending_permissions()
        .into_iter()
        .find(|perm| perm.request.request_id == permission_id);
    let Some(matched) = matched else {
        return HttpResponse::json(
            200,
            json!({
                "session_id": canonical_id,
                "permission_id": permission_id,
                "outcome": AcpPermissionOutcome::CancelledOrExpired,
            }),
        );
    };

    let response = match build_permission_response(&matched, decision) {
        Ok(response) => response,
        Err(resp) => return resp,
    };

    let (outcome, detail) = match driver
        .respond_with_disposition(response, ACP_CONTROL_TIMEOUT)
        .outcome
    {
        TurnDeliveryOutcome::Accepted { .. } => (AcpPermissionOutcome::Confirmed, None),
        TurnDeliveryOutcome::Rejected { reason } => {
            let still_pending = driver.pending_permissions().iter().any(|p| p == &matched);
            if still_pending {
                return HttpResponse::json(
                    503,
                    json!({
                        "error": reason,
                        "code": "driver_unavailable",
                    }),
                );
            }
            return HttpResponse::json(
                200,
                json!({
                    "session_id": canonical_id,
                    "permission_id": permission_id,
                    "outcome": AcpPermissionOutcome::CancelledOrExpired,
                    "detail": reason,
                }),
            );
        }
        TurnDeliveryOutcome::OutcomeUnknown { stage, message } => (
            AcpPermissionOutcome::OutcomeUnknown,
            Some(format!("{stage}: {message}")),
        ),
    };
    broadcast_acp_permission_resolved(state, canonical_id, permission_id, outcome);

    let mut payload = serde_json::Map::new();
    payload.insert("session_id".into(), json!(canonical_id));
    payload.insert("permission_id".into(), json!(permission_id));
    payload.insert("outcome".into(), json!(outcome));
    if let Some(detail) = detail {
        payload.insert("detail".into(), json!(detail));
    }
    HttpResponse::json(200, Value::Object(payload))
}

fn handle_get_acp_config<L: AcpDriverLookup + ?Sized>(
    state: &HubState,
    lookup: &L,
    session_id: &str,
) -> HttpResponse {
    let (canonical_id, driver) = match resolve_control_driver(state, lookup, session_id) {
        Ok(resolved) => resolved,
        Err(response) => return response,
    };
    let (_, usage) = state.sync_acp_driver_events(&canonical_id, &driver);
    let config = driver.config();
    let operation_support = driver.operation_support();
    HttpResponse::json(
        200,
        json!({
            "session_id": canonical_id,
            "config": config,
            "operation_support": operation_support,
            "usage": usage,
        }),
    )
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct AcpModelPatchBody {
    #[serde(default)]
    model: Option<String>,
    #[serde(default)]
    thinking_level: Option<String>,
}

fn validate_advertised_option(
    axis: Option<&InteractiveConfigAxis>,
    axis_name: &str,
    requested: &str,
    code: &str,
) -> Result<(), HttpResponse> {
    let Some(axis) = axis else {
        return Err(HttpResponse::json(
            400,
            json!({
                "error": format!("session does not advertise a `{axis_name}` configuration axis"),
                "code": code,
            }),
        ));
    };
    if axis.options.iter().any(|opt| opt.value == requested) {
        return Ok(());
    }
    let advertised: Vec<&str> = axis.options.iter().map(|opt| opt.value.as_str()).collect();
    Err(HttpResponse::json(
        400,
        json!({
            "error": format!(
                "`{requested}` is not an advertised `{axis_name}` option (advertised: {advertised:?})"
            ),
            "code": code,
        }),
    ))
}

fn map_driver_config_error(err: VendorAdapterError, escalation_promptable: bool) -> HttpResponse {
    match err {
        VendorAdapterError::PermissionRefused { reason, .. } => {
            if escalation_promptable {
                HttpResponse::json(
                    409,
                    json!({
                        "error": reason,
                        "code": "escalation_confirmation_required",
                        "requires_escalation_confirmation": true,
                    }),
                )
            } else {
                HttpResponse::json(
                    403,
                    json!({
                        "error": reason,
                        "code": "permission_refused",
                    }),
                )
            }
        }
        VendorAdapterError::InvalidConfig { reason, .. } => HttpResponse::json(
            400,
            json!({
                "error": reason,
                "code": "invalid_config",
            }),
        ),
        VendorAdapterError::Unsupported { reason, .. } => HttpResponse::json(
            400,
            json!({
                "error": reason,
                "code": "unsupported",
            }),
        ),
        VendorAdapterError::GenerationMismatch { .. }
        | VendorAdapterError::MissingSessionIdentity { .. } => HttpResponse::json(
            409,
            json!({
                "error": err.to_string(),
                "code": "session_identity_conflict",
            }),
        ),
        VendorAdapterError::Transport { .. } | VendorAdapterError::Protocol { .. } => {
            HttpResponse::json(
                503,
                json!({
                    "error": err.to_string(),
                    "code": "driver_unavailable",
                }),
            )
        }
    }
}

enum AcpModelPersistOutcome {
    Persisted,
    PersistFailed(String),
    StaleOwnership,
}

fn persist_acp_model_with_authority(
    state: &HubState,
    authority: &fl_store::registry_authority::RegistryAuthorityGuard,
    session_id: &str,
    driver: &Arc<dyn InteractiveSessionDriver>,
    config: &InteractiveSessionConfig,
    model_mutated: bool,
    by: &str,
) -> AcpModelPersistOutcome {
    let next_model = config
        .model
        .as_ref()
        .map(|axis| axis.current_value.trim())
        .filter(|value| !value.is_empty())
        .map(str::to_string);
    let next_thinking = config
        .thought_level
        .as_ref()
        .map(|axis| axis.current_value.trim())
        .filter(|value| !value.is_empty())
        .map(str::to_string);
    match state.mutate_live_acp_hosted_session_record(authority, session_id, driver, by, |record| {
        let mut changed = false;
        if let Some(model) = next_model.as_deref()
            && record.model.as_deref() != Some(model)
        {
            record.model = Some(model.to_string());
            changed = true;
        }
        if let Some(thinking) = next_thinking.as_deref() {
            if record.thinking_level.as_deref() != Some(thinking) {
                record.thinking_level = Some(thinking.to_string());
                changed = true;
            }
        } else if model_mutated && record.thinking_level.is_some() {
            record.thinking_level = None;
            changed = true;
        }
        Ok((changed, ()))
    }) {
        Ok(()) => AcpModelPersistOutcome::Persisted,
        Err(AcpFenceMutationError::PersistFailed(err)) => {
            AcpModelPersistOutcome::PersistFailed(err)
        }
        Err(
            AcpFenceMutationError::DriverUnavailable
            | AcpFenceMutationError::BindingMismatch
            | AcpFenceMutationError::CapacityExceeded
            | AcpFenceMutationError::DuplicateAttempt
            | AcpFenceMutationError::StoreUnavailable(_),
        ) => AcpModelPersistOutcome::StaleOwnership,
    }
}

fn annotate_partial_persist_failure(mut resp: HttpResponse, persist_err: String) -> HttpResponse {
    if let Ok(Value::Object(mut obj)) = resp.json_value() {
        obj.insert("live_applied".into(), json!(true));
        obj.insert("persisted".into(), json!(false));
        obj.insert("persist_error".into(), json!(persist_err));
        resp.body = serde_json::to_vec(&Value::Object(obj)).unwrap_or(resp.body);
    }
    resp
}

fn publish_config_updated<L: AcpDriverLookup + ?Sized>(
    state: &HubState,
    lookup: &L,
    session_id: &str,
    driver: &Arc<dyn InteractiveSessionDriver>,
    config: InteractiveSessionConfig,
) {
    #[cfg(test)]
    if lookup.is_test_lookup() {
        broadcast_acp_config_updated(state, session_id, config);
        return;
    }
    #[cfg(not(test))]
    let _ = lookup;
    state.publish_acp_events_for_driver(session_id, driver, || {
        broadcast_acp_config_updated(state, session_id, config);
    });
}

/// Handle live ACP model and/or thinking-level updates against a bound [`InteractiveSessionDriver`].
///
/// Exposed `pub(crate)` so `POST /api/v1/sessions/:id/model` can also delegate to it for live ACP
/// sessions.
pub(crate) fn handle_post_acp_model_for_driver(
    state: &HubState,
    authority: &HubAuthority,
    session_id: &str,
    driver: &Arc<dyn InteractiveSessionDriver>,
    req: &HttpRequest,
) -> HttpResponse {
    handle_post_acp_model_inner(state, state, authority, session_id, driver, req)
}

fn handle_post_acp_model_inner<L: AcpDriverLookup + ?Sized>(
    state: &HubState,
    lookup: &L,
    authority: &HubAuthority,
    session_id: &str,
    driver: &Arc<dyn InteractiveSessionDriver>,
    req: &HttpRequest,
) -> HttpResponse {
    if !authority.is_owner() {
        return owner_required(
            "only Owner authority may change live ACP session model or thought level",
        );
    }
    if let Err(error) = recheck_prompt_protocol(state, session_id, None, None) {
        return lifecycle_error_response(&error);
    }
    let body: AcpModelPatchBody = match req.json() {
        Ok(body) => body,
        Err(err) => {
            return HttpResponse::json(
                400,
                json!({
                    "error": err,
                    "code": "invalid_json",
                }),
            );
        }
    };
    let model = match body.model {
        Some(raw) => {
            let trimmed = raw.trim().to_string();
            if trimmed.is_empty() {
                return HttpResponse::json(
                    400,
                    json!({
                        "error": "`model` must not be empty",
                        "code": "invalid_request",
                    }),
                );
            }
            Some(trimmed)
        }
        None => None,
    };
    let thinking_level = match body.thinking_level {
        Some(raw) => {
            let trimmed = raw.trim().to_string();
            if trimmed.is_empty() {
                return HttpResponse::json(
                    400,
                    json!({
                        "error": "`thinking_level` must not be empty",
                        "code": "invalid_request",
                    }),
                );
            }
            Some(trimmed)
        }
        None => None,
    };
    if model.is_none() && thinking_level.is_none() {
        return HttpResponse::json(
            400,
            json!({
                "error": "at least one of `model` or `thinking_level` is required",
                "code": "invalid_request",
            }),
        );
    }

    if is_test_bypass(lookup, session_id, driver) {
        return apply_acp_model_mutation(
            state,
            lookup,
            None,
            session_id,
            driver,
            model.as_deref(),
            thinking_level.as_deref(),
            authority.actor_name(),
        );
    }

    let Some(mutation_lock) = state.acp_control_mutation_lock(session_id, driver) else {
        return crate::api::acp::unavailable(session_id);
    };
    let _mutation_guard = mutation_lock.lock().unwrap_or_else(PoisonError::into_inner);

    crate::api::acp::with_owned_live_driver(state, session_id, driver, |_, _, authority_guard| {
        Some(apply_acp_model_mutation(
            state,
            lookup,
            Some(authority_guard),
            session_id,
            driver,
            model.as_deref(),
            thinking_level.as_deref(),
            authority.actor_name(),
        ))
    })
    .unwrap_or_else(|| crate::api::acp::unavailable(session_id))
}

#[allow(clippy::too_many_arguments)]
fn apply_acp_model_mutation<L: AcpDriverLookup + ?Sized>(
    state: &HubState,
    lookup: &L,
    authority_guard: Option<&fl_store::registry_authority::RegistryAuthorityGuard>,
    session_id: &str,
    driver: &Arc<dyn InteractiveSessionDriver>,
    model: Option<&str>,
    thinking_level: Option<&str>,
    actor: &str,
) -> HttpResponse {
    let persist_and_publish =
        |config: InteractiveSessionConfig, model_mutated: bool| -> AcpModelPersistOutcome {
            let outcome = match authority_guard {
                Some(auth) => persist_acp_model_with_authority(
                    state,
                    auth,
                    session_id,
                    driver,
                    &config,
                    model_mutated,
                    actor,
                ),
                None => AcpModelPersistOutcome::Persisted,
            };
            match &outcome {
                AcpModelPersistOutcome::Persisted | AcpModelPersistOutcome::PersistFailed(_) => {
                    publish_config_updated(state, lookup, session_id, driver, config);
                }
                AcpModelPersistOutcome::StaleOwnership => {}
            }
            outcome
        };

    let current_config = driver.config();
    if let Some(requested_model) = model
        && let Err(resp) = validate_advertised_option(
            current_config.model.as_ref(),
            "model",
            requested_model,
            "unadvertised_model",
        )
    {
        return resp;
    }

    let model_changes = model.is_some_and(|requested| {
        current_config
            .model
            .as_ref()
            .is_none_or(|axis| axis.current_value != requested)
    });
    // When model is absent or unchanged, validate `thinking_level` before invoking any mutation.
    if !model_changes
        && let Some(requested_level) = thinking_level
        && let Err(resp) = validate_advertised_option(
            current_config.thought_level.as_ref(),
            "thinking_level",
            requested_level,
            "unadvertised_thinking_level",
        )
    {
        return resp;
    }

    let mut latest_config = current_config;
    let mut mutated = false;
    let mut model_mutated = false;
    if let Some(requested_model) = model {
        match driver.set_model(requested_model, ACP_CONTROL_TIMEOUT) {
            Ok(updated) => {
                latest_config = updated;
                mutated = true;
                model_mutated = true;
            }
            Err(err) => return map_driver_config_error(err, false),
        }
    }

    if let Some(requested_level) = thinking_level {
        if let Err(resp) = validate_advertised_option(
            latest_config.thought_level.as_ref(),
            "thinking_level",
            requested_level,
            "unadvertised_thinking_level",
        ) {
            if mutated
                && let AcpModelPersistOutcome::PersistFailed(persist_err) =
                    persist_and_publish(latest_config, model_mutated)
            {
                return annotate_partial_persist_failure(resp, persist_err);
            }
            return resp;
        }
        match driver.set_thought_level(requested_level, ACP_CONTROL_TIMEOUT) {
            Ok(updated) => {
                latest_config = updated;
                mutated = true;
            }
            Err(err) => {
                let resp = map_driver_config_error(err, false);
                if mutated
                    && let AcpModelPersistOutcome::PersistFailed(persist_err) =
                        persist_and_publish(latest_config, model_mutated)
                {
                    return annotate_partial_persist_failure(resp, persist_err);
                }
                return resp;
            }
        }
    }

    if mutated {
        match persist_and_publish(latest_config.clone(), model_mutated) {
            AcpModelPersistOutcome::Persisted => {}
            AcpModelPersistOutcome::PersistFailed(err) => {
                return HttpResponse::json(
                    503,
                    json!({
                        "error": format!(
                            "live ACP config updated, but failed to persist hosted session record: {err}"
                        ),
                        "code": "config_persist_failed",
                        "session_id": session_id,
                        "config": latest_config,
                        "live_applied": true,
                        "persisted": false,
                    }),
                );
            }
            AcpModelPersistOutcome::StaleOwnership => {
                return crate::api::acp::unavailable(session_id);
            }
        }
    }
    HttpResponse::json(
        200,
        json!({
            "session_id": session_id,
            "config": latest_config,
        }),
    )
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct AcpModeBody {
    mode: String,
    #[serde(default)]
    confirm_escalation: bool,
}

fn handle_post_acp_mode<L: AcpDriverLookup + ?Sized>(
    state: &HubState,
    lookup: &L,
    authority: &HubAuthority,
    session_id: &str,
    req: &HttpRequest,
) -> HttpResponse {
    if !authority.is_owner() {
        return owner_required(
            "only Owner authority may change ACP session mode or confirm mode escalation",
        );
    }
    let body: AcpModeBody = match req.json() {
        Ok(body) => body,
        Err(err) => {
            return HttpResponse::json(
                400,
                json!({
                    "error": err,
                    "code": "invalid_json",
                }),
            );
        }
    };
    let mode = body.mode.trim();
    if mode.is_empty() {
        return HttpResponse::json(
            400,
            json!({
                "error": "`mode` must not be empty",
                "code": "invalid_request",
            }),
        );
    }
    let (canonical_id, driver) = match resolve_control_driver(state, lookup, session_id) {
        Ok(resolved) => resolved,
        Err(response) => return response,
    };

    let apply_mode = || {
        let current_config = driver.config();
        if let Err(resp) = validate_advertised_option(
            current_config.mode.as_ref(),
            "mode",
            mode,
            "unadvertised_mode",
        ) {
            return resp;
        }
        match driver.set_mode(mode, body.confirm_escalation, ACP_CONTROL_TIMEOUT) {
            Ok(updated) => {
                publish_config_updated(state, lookup, &canonical_id, &driver, updated.clone());
                HttpResponse::json(
                    200,
                    json!({
                        "session_id": canonical_id,
                        "config": updated,
                    }),
                )
            }
            Err(err) => map_driver_config_error(err, !body.confirm_escalation),
        }
    };

    if is_test_bypass(lookup, &canonical_id, &driver) {
        return apply_mode();
    }

    let Some(mutation_lock) = state.acp_control_mutation_lock(&canonical_id, &driver) else {
        return crate::api::acp::unavailable(&canonical_id);
    };
    let _mutation_guard = mutation_lock.lock().unwrap_or_else(PoisonError::into_inner);

    crate::api::acp::with_owned_live_driver(state, &canonical_id, &driver, |_, _, _| {
        Some(apply_mode())
    })
    .unwrap_or_else(|| crate::api::acp::unavailable(&canonical_id))
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use fl_core::pr_policy::ReviewerApps;
    use fl_core::vendor_adapter::{
        Adapter, AdapterIdentityBinding, AdapterReadiness, InteractiveConfigAxis,
        InteractiveConfigOption, InteractivePendingPermission, InteractiveSessionConfig,
        InteractiveUsageSnapshot, PermissionResponder, PermissionResponse, SessionObserver,
        TurnDelivery, TurnInterrupt, TurnReconciliation, TurnRequest,
    };
    use tempfile::TempDir;

    use super::*;
    use crate::{HubServerConfig, handle_http_request};

    const OWNER_TOKEN: &str = "acp-ctrl-owner-tok";
    const PEER_TOKEN: &str = "acp-ctrl-peer-tok";

    #[derive(Debug)]
    struct FakeAcpDriver {
        binding: AdapterIdentityBinding,
        config: Mutex<InteractiveSessionConfig>,
        permissions: Mutex<Vec<InteractivePendingPermission>>,
        usage: Mutex<Option<InteractiveUsageSnapshot>>,
        support: InteractiveOperationSupport,
        respond_outcome: Mutex<TurnDeliveryOutcome>,
        remove_permission_on_reject: Mutex<bool>,
        recorded_decisions: Mutex<Vec<(String, PermissionDecision)>>,
        recorded_mode_calls: Mutex<Vec<(String, bool)>>,
        recorded_model_calls: Mutex<Vec<String>>,
        recorded_thought_calls: Mutex<Vec<String>>,
        refuse_model_reason: Mutex<Option<String>>,
        refuse_thought_reason: Mutex<Option<String>>,
        refuse_mode_always_reason: Mutex<Option<String>>,
    }

    impl FakeAcpDriver {
        fn new(session_id: &str) -> Arc<Self> {
            let binding = AdapterIdentityBinding {
                agent_id: "fiona".into(),
                host_session: session_id.into(),
                vendor_session_id: Some(format!("vendor-{session_id}")),
                pid_birth: None,
                generation: 1,
            };
            let perm = InteractivePendingPermission {
                request: fl_core::vendor_adapter::PermissionRequest {
                    binding: binding.clone(),
                    turn_id: "turn-1".into(),
                    request_id: "perm-1".into(),
                },
                tool_call_id: "tc-1".into(),
                tool_name: Some("shell_exec".into()),
                title: Some("Run cargo test".into()),
                allow_once_available: true,
                deny_available: true,
            };
            Arc::new(Self {
                binding,
                config: Mutex::new(InteractiveSessionConfig {
                    model: Some(InteractiveConfigAxis {
                        id: "model".into(),
                        name: "Model".into(),
                        current_value: "model-alpha".into(),
                        options: vec![
                            InteractiveConfigOption {
                                value: "model-alpha".into(),
                                name: "Model Alpha".into(),
                                description: None,
                            },
                            InteractiveConfigOption {
                                value: "model-beta".into(),
                                name: "Model Beta".into(),
                                description: Some("Faster".into()),
                            },
                        ],
                    }),
                    thought_level: Some(InteractiveConfigAxis {
                        id: "thought_level".into(),
                        name: "Thought Level".into(),
                        current_value: "medium".into(),
                        options: vec![
                            InteractiveConfigOption {
                                value: "low".into(),
                                name: "Low".into(),
                                description: None,
                            },
                            InteractiveConfigOption {
                                value: "medium".into(),
                                name: "Medium".into(),
                                description: None,
                            },
                            InteractiveConfigOption {
                                value: "high".into(),
                                name: "High".into(),
                                description: None,
                            },
                        ],
                    }),
                    mode: Some(InteractiveConfigAxis {
                        id: "mode".into(),
                        name: "Mode".into(),
                        current_value: "default".into(),
                        options: vec![
                            InteractiveConfigOption {
                                value: "plan".into(),
                                name: "Plan".into(),
                                description: None,
                            },
                            InteractiveConfigOption {
                                value: "default".into(),
                                name: "Default".into(),
                                description: None,
                            },
                            InteractiveConfigOption {
                                value: "accept-edits".into(),
                                name: "Accept Edits".into(),
                                description: None,
                            },
                            InteractiveConfigOption {
                                value: "auto".into(),
                                name: "Auto".into(),
                                description: None,
                            },
                        ],
                    }),
                    tier_name: Some("Standard".into()),
                }),
                permissions: Mutex::new(vec![perm]),
                usage: Mutex::new(Some(InteractiveUsageSnapshot {
                    used_tokens: Some(42_000),
                    context_window_tokens: Some(200_000),
                    input_tokens: Some(30_000),
                    output_tokens: Some(12_000),
                    cached_read_tokens: Some(5_000),
                    cached_write_tokens: Some(1_500),
                    thought_tokens: Some(1_000),
                    total_tokens: Some(42_000),
                })),
                support: InteractiveOperationSupport {
                    approvals: InteractiveOperationCapability::Supported,
                    interrupt: InteractiveOperationCapability::Supported,
                    reset: InteractiveOperationCapability::Unsupported,
                    compact: InteractiveOperationCapability::Unsupported,
                    thread_identity: InteractiveOperationCapability::Supported,
                    usage: InteractiveOperationCapability::Unproven,
                },
                respond_outcome: Mutex::new(TurnDeliveryOutcome::Accepted {
                    turn_id: Some("turn-1".into()),
                }),
                remove_permission_on_reject: Mutex::new(true),
                recorded_decisions: Mutex::new(Vec::new()),
                recorded_mode_calls: Mutex::new(Vec::new()),
                recorded_model_calls: Mutex::new(Vec::new()),
                recorded_thought_calls: Mutex::new(Vec::new()),
                refuse_model_reason: Mutex::new(None),
                refuse_thought_reason: Mutex::new(None),
                refuse_mode_always_reason: Mutex::new(None),
            })
        }

        fn mode_rank(mode: &str) -> u8 {
            match mode {
                "plan" => 0,
                "default" => 1,
                "accept-edits" => 2,
                "auto" => 3,
                _ => 4,
            }
        }
    }

    impl Adapter for FakeAcpDriver {
        fn vendor_id(&self) -> &'static str {
            "synthetic-acp"
        }
    }

    impl SessionObserver for FakeAcpDriver {
        fn observe(
            &self,
            _binding: &AdapterIdentityBinding,
            _timeout: Duration,
        ) -> Result<AdapterReadiness, VendorAdapterError> {
            Ok(AdapterReadiness::ReadyIdle)
        }
    }

    impl TurnDelivery for FakeAcpDriver {
        fn deliver(
            &self,
            _request: TurnRequest<'_>,
            _text: &str,
            _timeout: Duration,
        ) -> TurnDeliveryOutcome {
            TurnDeliveryOutcome::Accepted { turn_id: None }
        }
    }

    impl TurnReconciliation for FakeAcpDriver {
        fn reconcile(&self, _request: TurnRequest<'_>, _timeout: Duration) -> TurnDeliveryOutcome {
            TurnDeliveryOutcome::Accepted { turn_id: None }
        }
    }

    impl TurnInterrupt for FakeAcpDriver {
        fn interrupt(
            &self,
            _binding: &AdapterIdentityBinding,
            _turn_id: &str,
            _timeout: Duration,
        ) -> TurnDeliveryOutcome {
            TurnDeliveryOutcome::Accepted { turn_id: None }
        }
    }

    impl PermissionResponder for FakeAcpDriver {
        fn respond(&self, response: PermissionResponse, _timeout: Duration) -> TurnDeliveryOutcome {
            let req_id = response.request().request_id.clone();
            self.recorded_decisions
                .lock()
                .unwrap()
                .push((req_id.clone(), response.decision()));
            let outcome = self.respond_outcome.lock().unwrap().clone();
            let remove = match outcome {
                TurnDeliveryOutcome::Accepted { .. } => true,
                TurnDeliveryOutcome::Rejected { .. } => {
                    *self.remove_permission_on_reject.lock().unwrap()
                }
                TurnDeliveryOutcome::OutcomeUnknown { .. } => false,
            };
            if remove {
                self.permissions
                    .lock()
                    .unwrap()
                    .retain(|p| p.request.request_id != req_id);
            }
            outcome
        }
    }

    impl InteractiveSessionDriver for FakeAcpDriver {
        fn binding(&self) -> AdapterIdentityBinding {
            self.binding.clone()
        }

        fn vendor_session_id(&self) -> String {
            self.binding.vendor_session_id.clone().unwrap_or_default()
        }

        fn active_turn_id(&self) -> Option<String> {
            Some("turn-1".into())
        }

        fn config(&self) -> InteractiveSessionConfig {
            self.config.lock().unwrap().clone()
        }

        fn set_model(
            &self,
            model: &str,
            _timeout: Duration,
        ) -> Result<InteractiveSessionConfig, VendorAdapterError> {
            self.recorded_model_calls
                .lock()
                .unwrap()
                .push(model.to_string());
            if let Some(reason) = self.refuse_model_reason.lock().unwrap().clone() {
                return Err(VendorAdapterError::PermissionRefused {
                    vendor: "synthetic-acp".into(),
                    reason,
                });
            }
            let mut cfg = self.config.lock().unwrap();
            if let Some(axis) = cfg.model.as_mut() {
                axis.current_value = model.to_string();
            }
            Ok(cfg.clone())
        }

        fn set_thought_level(
            &self,
            level: &str,
            _timeout: Duration,
        ) -> Result<InteractiveSessionConfig, VendorAdapterError> {
            self.recorded_thought_calls
                .lock()
                .unwrap()
                .push(level.to_string());
            if let Some(reason) = self.refuse_thought_reason.lock().unwrap().clone() {
                return Err(VendorAdapterError::PermissionRefused {
                    vendor: "synthetic-acp".into(),
                    reason,
                });
            }
            let mut cfg = self.config.lock().unwrap();
            if let Some(axis) = cfg.thought_level.as_mut() {
                axis.current_value = level.to_string();
            }
            Ok(cfg.clone())
        }

        fn set_mode(
            &self,
            mode: &str,
            allow_escalation: bool,
            _timeout: Duration,
        ) -> Result<InteractiveSessionConfig, VendorAdapterError> {
            self.recorded_mode_calls
                .lock()
                .unwrap()
                .push((mode.to_string(), allow_escalation));
            if let Some(reason) = self.refuse_mode_always_reason.lock().unwrap().clone() {
                return Err(VendorAdapterError::PermissionRefused {
                    vendor: "synthetic-acp".into(),
                    reason,
                });
            }
            let mut cfg = self.config.lock().unwrap();
            let current = cfg
                .mode
                .as_ref()
                .map(|m| m.current_value.as_str())
                .unwrap_or("default");
            if Self::mode_rank(mode) > Self::mode_rank(current) && !allow_escalation {
                return Err(VendorAdapterError::PermissionRefused {
                    vendor: "synthetic-acp".into(),
                    reason: format!(
                        "mode escalation from `{current}` to `{mode}` refused without confirmation"
                    ),
                });
            }
            if let Some(axis) = cfg.mode.as_mut() {
                axis.current_value = mode.to_string();
            }
            Ok(cfg.clone())
        }

        fn pending_permissions(&self) -> Vec<InteractivePendingPermission> {
            self.permissions.lock().unwrap().clone()
        }

        fn usage_snapshot(&self) -> Option<InteractiveUsageSnapshot> {
            self.usage.lock().unwrap().clone()
        }

        fn operation_support(&self) -> InteractiveOperationSupport {
            self.support
        }

        fn close_session(&self, _timeout: Duration) -> Result<(), VendorAdapterError> {
            Ok(())
        }
    }

    fn hub(tmp: &TempDir) -> HubState {
        HubState::new(HubServerConfig {
            listen: "127.0.0.1:0".into(),
            store_path: tmp.path().join("store.redb"),
            repo_root: tmp.path().to_path_buf(),
            ui_dir: None,
            owner_login: "owner".into(),
            reviewer_apps: ReviewerApps::default(),
            github: crate::github_pr::HubGithub::default(),
            owner_token: Some(OWNER_TOKEN.into()),
            peer_token: Some(PEER_TOKEN.into()),
            trust_tailscale_headers: false,
            enable_terminal: false,
            session_ttl_secs: 3600,
            home_override: Some(tmp.path().to_path_buf()),
            isolate_lifecycle_runtime: false,
        })
    }

    fn send(
        state: &HubState,
        method: &str,
        path: &str,
        token: &str,
        body: Option<Value>,
    ) -> (u16, Value) {
        let mut req =
            HttpRequest::new(method, path).with_header("authorization", format!("Bearer {token}"));
        if let Some(body) = body {
            req = req.with_json_body(&body);
        }
        let resp = handle_http_request(state, &req);
        (resp.status, resp.json_value().unwrap())
    }

    #[test]
    fn permissions_list_and_allow_once_and_deny_and_refuse_escalation() {
        let tmp = TempDir::new().unwrap();
        let state = hub(&tmp);
        let mut ws_rx = state.subscribe();
        let driver = FakeAcpDriver::new("acp-sess-1");
        let _guard = TestAcpDrivers::install([(
            "acp-sess-1".into(),
            driver.clone() as Arc<dyn InteractiveSessionDriver>,
        )]);

        // Peer and Owner may read pending permissions.
        let (status, body) = send(
            &state,
            "GET",
            "/api/v1/sessions/acp-sess-1/permissions",
            PEER_TOKEN,
            None,
        );
        assert_eq!(status, 200);
        assert_eq!(body["session_id"], "acp-sess-1");
        assert_eq!(body["permissions"].as_array().unwrap().len(), 1);
        assert_eq!(body["permissions"][0]["tool_call_id"], "tc-1");
        assert_eq!(body["permissions"][0]["tool_name"], "shell_exec");

        // Peer cannot respond to permissions (Owner-only).
        let (status, body) = send(
            &state,
            "POST",
            "/api/v1/sessions/acp-sess-1/permissions/perm-1/respond",
            PEER_TOKEN,
            Some(json!({ "decision": "allow_once" })),
        );
        assert_eq!(status, 403);
        assert_eq!(body["code"], "owner_required");
        assert!(driver.recorded_decisions.lock().unwrap().is_empty());

        // Any decision other than allow_once / deny is refused with 400 permission_decision_refused.
        for forbidden in [
            "allow_always",
            "allow_all",
            "approve_session",
            "unknown",
            "",
        ] {
            let (status, body) = send(
                &state,
                "POST",
                "/api/v1/sessions/acp-sess-1/permissions/perm-1/respond",
                OWNER_TOKEN,
                Some(json!({ "decision": forbidden })),
            );
            assert_eq!(status, 400, "decision={forbidden}");
            assert_eq!(
                body["code"], "permission_decision_refused",
                "decision={forbidden}"
            );
        }
        assert!(driver.recorded_decisions.lock().unwrap().is_empty());

        // Owner allow_once succeeds, broadcasts acp.permission_resolved, and consumes the pending item.
        let (status, body) = send(
            &state,
            "POST",
            "/api/v1/sessions/acp-sess-1/permissions/perm-1/respond",
            OWNER_TOKEN,
            Some(json!({ "decision": "allow_once" })),
        );
        assert_eq!(status, 200);
        assert_eq!(body["session_id"], "acp-sess-1");
        assert_eq!(body["permission_id"], "perm-1");
        assert_eq!(body["outcome"], "confirmed");
        assert_eq!(
            *driver.recorded_decisions.lock().unwrap(),
            vec![("perm-1".to_string(), PermissionDecision::AllowOnce)]
        );
        let frame = ws_rx.try_recv().expect("acp.permission_resolved ws frame");
        assert_eq!(frame.channel, crate::ws::ACP_WS_CHANNEL);
        assert_eq!(frame.event, crate::ws::ACP_EVENT_PERMISSION_RESOLVED);
        assert_eq!(frame.data["outcome"], "confirmed");

        // Re-submitting after it has been consumed reports cancelled_or_expired without
        // emitting a WS frame that could overwrite another tab's confirmed status.
        let (status, body) = send(
            &state,
            "POST",
            "/api/v1/sessions/acp-sess-1/permissions/perm-1/respond",
            OWNER_TOKEN,
            Some(json!({ "decision": "deny" })),
        );
        assert_eq!(status, 200);
        assert_eq!(body["session_id"], "acp-sess-1");
        assert_eq!(body["permission_id"], "perm-1");
        assert_eq!(body["outcome"], "cancelled_or_expired");
        assert!(
            ws_rx.try_recv().is_err(),
            "stale/consumed permission_id must not broadcast acp.permission_resolved"
        );

        // Missing permission_id also reports cancelled_or_expired without broadcasting a WS frame.
        let (status, body) = send(
            &state,
            "POST",
            "/api/v1/sessions/acp-sess-1/permissions/perm-never-existed/respond",
            OWNER_TOKEN,
            Some(json!({ "decision": "allow_once" })),
        );
        assert_eq!(status, 200);
        assert_eq!(body["session_id"], "acp-sess-1");
        assert_eq!(body["permission_id"], "perm-never-existed");
        assert_eq!(body["outcome"], "cancelled_or_expired");
        assert!(
            ws_rx.try_recv().is_err(),
            "missing permission_id must not broadcast acp.permission_resolved"
        );
    }

    #[test]
    fn permission_deny_and_outcome_unknown_are_preserved_honestly() {
        let tmp = TempDir::new().unwrap();
        let state = hub(&tmp);
        let mut ws_rx = state.subscribe();
        let driver = FakeAcpDriver::new("acp-sess-2");
        *driver.respond_outcome.lock().unwrap() = TurnDeliveryOutcome::OutcomeUnknown {
            stage: "session/request_permission".into(),
            message: "stdio pipe closed after write".into(),
        };
        let _guard = TestAcpDrivers::install([(
            "acp-sess-2".into(),
            driver.clone() as Arc<dyn InteractiveSessionDriver>,
        )]);

        let (status, body) = send(
            &state,
            "POST",
            "/api/v1/sessions/acp-sess-2/permissions/perm-1/respond",
            OWNER_TOKEN,
            Some(json!({ "decision": "deny" })),
        );
        assert_eq!(status, 200);
        assert_eq!(body["outcome"], "outcome_unknown");
        assert!(
            body["detail"]
                .as_str()
                .unwrap()
                .contains("stdio pipe closed")
        );
        assert_eq!(
            *driver.recorded_decisions.lock().unwrap(),
            vec![("perm-1".to_string(), PermissionDecision::Deny)]
        );
        let frame = ws_rx.try_recv().expect("ws frame");
        assert_eq!(frame.event, crate::ws::ACP_EVENT_PERMISSION_RESOLVED);
        assert_eq!(frame.data["outcome"], "outcome_unknown");

        // Unavailable allow_once option is refused with 400 permission_decision_refused.
        driver.permissions.lock().unwrap()[0].allow_once_available = false;
        let (status, body) = send(
            &state,
            "POST",
            "/api/v1/sessions/acp-sess-2/permissions/perm-1/respond",
            OWNER_TOKEN,
            Some(json!({ "decision": "allow_once" })),
        );
        assert_eq!(status, 400);
        assert_eq!(body["code"], "permission_decision_refused");
    }

    #[test]
    fn acp_config_model_thought_and_mode_enforce_advertised_options_owner_and_non_escalation() {
        let tmp = TempDir::new().unwrap();
        let state = hub(&tmp);
        let mut ws_rx = state.subscribe();
        let driver = FakeAcpDriver::new("acp-sess-3");
        let _guard = TestAcpDrivers::install([(
            "acp-sess-3".into(),
            driver.clone() as Arc<dyn InteractiveSessionDriver>,
        )]);

        // GET /api/v1/sessions/:id/acp/config returns config, operation_support, and usage.
        let (status, body) = send(
            &state,
            "GET",
            "/api/v1/sessions/acp-sess-3/acp/config",
            PEER_TOKEN,
            None,
        );
        assert_eq!(status, 200);
        assert_eq!(body["session_id"], "acp-sess-3");
        assert_eq!(body["config"]["model"]["current_value"], "model-alpha");
        assert_eq!(body["operation_support"]["reset"], "unsupported");
        assert_eq!(body["operation_support"]["compact"], "unsupported");
        assert_eq!(body["usage"]["used_tokens"], 42_000);
        assert_eq!(body["usage"]["context_window_tokens"], 200_000);

        // Peer cannot change model or mode.
        let (status, body) = send(
            &state,
            "POST",
            "/api/v1/sessions/acp-sess-3/acp/model",
            PEER_TOKEN,
            Some(json!({ "model": "model-beta" })),
        );
        assert_eq!(status, 403);
        assert_eq!(body["code"], "owner_required");

        let (status, body) = send(
            &state,
            "POST",
            "/api/v1/sessions/acp-sess-3/acp/mode",
            PEER_TOKEN,
            Some(json!({ "mode": "auto", "confirm_escalation": true })),
        );
        assert_eq!(status, 403);
        assert_eq!(body["code"], "owner_required");

        // Unadvertised model, thinking_level, and mode are rejected with 400 before calling driver.
        let (status, body) = send(
            &state,
            "POST",
            "/api/v1/sessions/acp-sess-3/acp/model",
            OWNER_TOKEN,
            Some(json!({ "model": "retired-unadvertised-model" })),
        );
        assert_eq!(status, 400);
        assert_eq!(body["code"], "unadvertised_model");

        let (status, body) = send(
            &state,
            "POST",
            "/api/v1/sessions/acp-sess-3/acp/model",
            OWNER_TOKEN,
            Some(json!({ "thinking_level": "extreme-unadvertised" })),
        );
        assert_eq!(status, 400);
        assert_eq!(body["code"], "unadvertised_thinking_level");

        let (status, body) = send(
            &state,
            "POST",
            "/api/v1/sessions/acp-sess-3/acp/mode",
            OWNER_TOKEN,
            Some(json!({ "mode": "god-mode" })),
        );
        assert_eq!(status, 400);
        assert_eq!(body["code"], "unadvertised_mode");

        assert!(driver.recorded_model_calls.lock().unwrap().is_empty());
        assert!(driver.recorded_thought_calls.lock().unwrap().is_empty());
        assert!(driver.recorded_mode_calls.lock().unwrap().is_empty());

        // Valid advertised model + thinking_level update succeeds and broadcasts acp.config_updated.
        let (status, body) = send(
            &state,
            "POST",
            "/api/v1/sessions/acp-sess-3/acp/model",
            OWNER_TOKEN,
            Some(json!({ "model": "model-beta", "thinking_level": "high" })),
        );
        assert_eq!(status, 200);
        assert_eq!(body["config"]["model"]["current_value"], "model-beta");
        assert_eq!(body["config"]["thought_level"]["current_value"], "high");
        let frame = ws_rx.try_recv().expect("acp.config_updated ws frame");
        assert_eq!(frame.event, crate::ws::ACP_EVENT_CONFIG_UPDATED);
        assert_eq!(frame.data["config"]["model"]["current_value"], "model-beta");

        // Escalating mode defaults confirm_escalation=false -> driver refuses -> 409 Conflict.
        let (status, body) = send(
            &state,
            "POST",
            "/api/v1/sessions/acp-sess-3/acp/mode",
            OWNER_TOKEN,
            Some(json!({ "mode": "auto" })),
        );
        assert_eq!(status, 409);
        assert_eq!(body["code"], "escalation_confirmation_required");
        assert_eq!(body["requires_escalation_confirmation"], true);
        assert_eq!(
            *driver.recorded_mode_calls.lock().unwrap(),
            vec![("auto".to_string(), false)]
        );

        // Downgrading mode without confirm_escalation succeeds (non-escalating).
        let (status, body) = send(
            &state,
            "POST",
            "/api/v1/sessions/acp-sess-3/acp/mode",
            OWNER_TOKEN,
            Some(json!({ "mode": "plan" })),
        );
        assert_eq!(status, 200);
        assert_eq!(body["config"]["mode"]["current_value"], "plan");
        let _ = ws_rx.try_recv();

        // Owner with explicit confirm_escalation=true succeeds and forwards allow_escalation=true.
        let (status, body) = send(
            &state,
            "POST",
            "/api/v1/sessions/acp-sess-3/acp/mode",
            OWNER_TOKEN,
            Some(json!({ "mode": "auto", "confirm_escalation": true })),
        );
        assert_eq!(status, 200);
        assert_eq!(body["config"]["mode"]["current_value"], "auto");
        assert_eq!(
            driver.recorded_mode_calls.lock().unwrap().last().unwrap(),
            &("auto".to_string(), true)
        );
        let frame = ws_rx.try_recv().expect("mode config_updated ws frame");
        assert_eq!(frame.event, crate::ws::ACP_EVENT_CONFIG_UPDATED);
        assert_eq!(frame.data["config"]["mode"]["current_value"], "auto");
    }

    #[test]
    fn missing_session_returns_404_and_wrong_method_returns_405() {
        let tmp = TempDir::new().unwrap();
        let state = hub(&tmp);
        let (status, body) = send(
            &state,
            "GET",
            "/api/v1/sessions/missing/permissions",
            OWNER_TOKEN,
            None,
        );
        assert_eq!(status, 404);
        assert_eq!(body["code"], "acp_session_not_found");

        let (status, body) = send(
            &state,
            "GET",
            "/api/v1/sessions/missing/acp/config",
            OWNER_TOKEN,
            None,
        );
        assert_eq!(status, 404);
        assert_eq!(body["code"], "acp_session_not_found");

        let (status, _) = send(
            &state,
            "POST",
            "/api/v1/sessions/missing/permissions",
            OWNER_TOKEN,
            Some(json!({})),
        );
        assert_eq!(status, 405);
    }

    #[test]
    fn production_admitted_is_always_false_when_reset_or_compact_unsupported_or_no_proof() {
        let partial = InteractiveOperationSupport {
            approvals: InteractiveOperationCapability::Supported,
            interrupt: InteractiveOperationCapability::Supported,
            reset: InteractiveOperationCapability::Unsupported,
            compact: InteractiveOperationCapability::Unsupported,
            thread_identity: InteractiveOperationCapability::Supported,
            usage: InteractiveOperationCapability::Unproven,
        };
        assert!(!acp_production_admitted(Some(&partial), None));

        let all_supported = InteractiveOperationSupport {
            approvals: InteractiveOperationCapability::Supported,
            interrupt: InteractiveOperationCapability::Supported,
            reset: InteractiveOperationCapability::Supported,
            compact: InteractiveOperationCapability::Supported,
            thread_identity: InteractiveOperationCapability::Supported,
            usage: InteractiveOperationCapability::Supported,
        };
        // Even if all 6 ops are advertised Supported, without a verified AcpProfileProofRecord
        // production admission remains false.
        assert!(!acp_production_admitted(Some(&all_supported), None));
        assert!(!acp_production_admitted(None, None));
    }

    #[test]
    fn model_and_thought_permission_refused_returns_403_not_409() {
        let tmp = TempDir::new().unwrap();
        let state = hub(&tmp);
        let driver = FakeAcpDriver::new("acp-sess-refuse");
        let _guard = TestAcpDrivers::install([(
            "acp-sess-refuse".into(),
            driver.clone() as Arc<dyn InteractiveSessionDriver>,
        )]);

        *driver.refuse_model_reason.lock().unwrap() = Some("model change refused by policy".into());
        let (status, body) = send(
            &state,
            "POST",
            "/api/v1/sessions/acp-sess-refuse/acp/model",
            OWNER_TOKEN,
            Some(json!({ "model": "model-beta" })),
        );
        assert_eq!(status, 403);
        assert_eq!(body["code"], "permission_refused");
        assert!(body.get("requires_escalation_confirmation").is_none());

        *driver.refuse_model_reason.lock().unwrap() = None;
        *driver.refuse_thought_reason.lock().unwrap() =
            Some("thought level change refused by policy".into());
        let (status, body) = send(
            &state,
            "POST",
            "/api/v1/sessions/acp-sess-refuse/acp/model",
            OWNER_TOKEN,
            Some(json!({ "thinking_level": "high" })),
        );
        assert_eq!(status, 403);
        assert_eq!(body["code"], "permission_refused");
        assert!(body.get("requires_escalation_confirmation").is_none());

        // Mode refusal when confirm_escalation is already true also returns 403 permission_refused.
        *driver.refuse_mode_always_reason.lock().unwrap() =
            Some("mode permanently refused by policy".into());
        let (status, body) = send(
            &state,
            "POST",
            "/api/v1/sessions/acp-sess-refuse/acp/mode",
            OWNER_TOKEN,
            Some(json!({ "mode": "auto", "confirm_escalation": true })),
        );
        assert_eq!(status, 403);
        assert_eq!(body["code"], "permission_refused");
    }

    #[test]
    fn permission_rejected_while_still_pending_returns_503_without_ws_broadcast() {
        let tmp = TempDir::new().unwrap();
        let state = hub(&tmp);
        let mut ws_rx = state.subscribe();
        let driver = FakeAcpDriver::new("acp-sess-rej-pending");
        *driver.remove_permission_on_reject.lock().unwrap() = false;
        *driver.respond_outcome.lock().unwrap() = TurnDeliveryOutcome::Rejected {
            reason: "driver bridge temporarily unavailable".into(),
        };
        let _guard = TestAcpDrivers::install([(
            "acp-sess-rej-pending".into(),
            driver.clone() as Arc<dyn InteractiveSessionDriver>,
        )]);

        let (status, body) = send(
            &state,
            "POST",
            "/api/v1/sessions/acp-sess-rej-pending/permissions/perm-1/respond",
            OWNER_TOKEN,
            Some(json!({ "decision": "allow_once" })),
        );
        assert_eq!(status, 503);
        assert_eq!(body["code"], "driver_unavailable");
        assert_eq!(body["error"], "driver bridge temporarily unavailable");
        assert!(
            ws_rx.try_recv().is_err(),
            "rejected respond while permission remains pending must not broadcast acp.permission_resolved"
        );
        assert!(
            driver
                .pending_permissions()
                .iter()
                .any(|p| p.request.request_id == "perm-1"),
            "permission must remain pending for operator retry"
        );
    }

    #[test]
    fn permission_rejected_when_gone_returns_200_cancelled_or_expired_without_ws_broadcast() {
        let tmp = TempDir::new().unwrap();
        let state = hub(&tmp);
        let mut ws_rx = state.subscribe();
        let driver = FakeAcpDriver::new("acp-sess-rej-gone");
        *driver.remove_permission_on_reject.lock().unwrap() = true;
        *driver.respond_outcome.lock().unwrap() = TurnDeliveryOutcome::Rejected {
            reason: "permission prompt already answered".into(),
        };
        let _guard = TestAcpDrivers::install([(
            "acp-sess-rej-gone".into(),
            driver.clone() as Arc<dyn InteractiveSessionDriver>,
        )]);

        let (status, body) = send(
            &state,
            "POST",
            "/api/v1/sessions/acp-sess-rej-gone/permissions/perm-1/respond",
            OWNER_TOKEN,
            Some(json!({ "decision": "deny" })),
        );
        assert_eq!(status, 200);
        assert_eq!(body["session_id"], "acp-sess-rej-gone");
        assert_eq!(body["permission_id"], "perm-1");
        assert_eq!(body["outcome"], "cancelled_or_expired");
        assert_eq!(body["detail"], "permission prompt already answered");
        assert!(
            ws_rx.try_recv().is_err(),
            "rejected respond when permission is gone must not broadcast acp.permission_resolved"
        );
        assert!(driver.pending_permissions().is_empty());
    }

    #[test]
    fn acp_config_preserves_unmeasured_context_distinct_from_zero_and_forwards_cached_write_tokens()
    {
        let tmp = TempDir::new().unwrap();
        let state = hub(&tmp);
        let driver = FakeAcpDriver::new("acp-sess-usage");
        *driver.usage.lock().unwrap() = Some(InteractiveUsageSnapshot {
            used_tokens: None,
            context_window_tokens: None,
            input_tokens: Some(2_000),
            output_tokens: Some(500),
            cached_read_tokens: Some(300),
            cached_write_tokens: Some(900),
            thought_tokens: None,
            total_tokens: Some(2_500),
        });
        let _guard = TestAcpDrivers::install([(
            "acp-sess-usage".into(),
            driver.clone() as Arc<dyn InteractiveSessionDriver>,
        )]);

        let (status, body) = send(
            &state,
            "GET",
            "/api/v1/sessions/acp-sess-usage/acp/config",
            PEER_TOKEN,
            None,
        );
        assert_eq!(status, 200);
        assert!(body["usage"].get("used_tokens").is_none());
        assert!(body["usage"].get("context_window_tokens").is_none());
        assert_eq!(body["usage"]["cached_write_tokens"], 900);
        assert_eq!(body["usage"]["total_tokens"], 2_500);

        *driver.usage.lock().unwrap() = Some(InteractiveUsageSnapshot {
            used_tokens: Some(0),
            context_window_tokens: Some(200_000),
            input_tokens: Some(0),
            output_tokens: Some(0),
            cached_read_tokens: None,
            cached_write_tokens: Some(0),
            thought_tokens: None,
            total_tokens: Some(0),
        });
        let (status, body) = send(
            &state,
            "GET",
            "/api/v1/sessions/acp-sess-usage/acp/config",
            PEER_TOKEN,
            None,
        );
        assert_eq!(status, 200);
        assert_eq!(body["usage"]["used_tokens"], 0);
        assert_eq!(body["usage"]["context_window_tokens"], 200_000);
        assert_eq!(body["usage"]["cached_write_tokens"], 0);
    }

    type LiveFenceGate = (std::sync::mpsc::Sender<()>, std::sync::mpsc::Receiver<()>);

    #[derive(Debug)]
    struct LiveFenceDriver {
        binding: AdapterIdentityBinding,
        permissions: Mutex<Vec<InteractivePendingPermission>>,
        respond_result: Mutex<PermissionRespondResult>,
        respond_results_by_id: Mutex<std::collections::BTreeMap<String, PermissionRespondResult>>,
        respond_gates_by_id: Mutex<std::collections::BTreeMap<String, LiveFenceGate>>,
        remove_permission_on_respond: Mutex<bool>,
        respond_calls: std::sync::atomic::AtomicUsize,
        delivered_prompts: Mutex<Vec<String>>,
    }

    impl LiveFenceDriver {
        fn new(binding: AdapterIdentityBinding) -> Arc<Self> {
            let perm = Self::make_permission(&binding, "turn-1", "perm-1", "tc-1");
            Arc::new(Self {
                binding,
                permissions: Mutex::new(vec![perm]),
                respond_result: Mutex::new(PermissionRespondResult {
                    outcome: TurnDeliveryOutcome::Accepted {
                        turn_id: Some("turn-1".into()),
                    },
                    write_disposition: PermissionWriteDisposition::WrittenOrUnknown,
                }),
                respond_results_by_id: Mutex::new(std::collections::BTreeMap::new()),
                respond_gates_by_id: Mutex::new(std::collections::BTreeMap::new()),
                remove_permission_on_respond: Mutex::new(true),
                respond_calls: std::sync::atomic::AtomicUsize::new(0),
                delivered_prompts: Mutex::new(Vec::new()),
            })
        }

        fn make_permission(
            binding: &AdapterIdentityBinding,
            turn_id: &str,
            request_id: &str,
            tool_call_id: &str,
        ) -> InteractivePendingPermission {
            InteractivePendingPermission {
                request: fl_core::vendor_adapter::PermissionRequest {
                    binding: binding.clone(),
                    turn_id: turn_id.into(),
                    request_id: request_id.into(),
                },
                tool_call_id: tool_call_id.into(),
                tool_name: Some("shell_exec".into()),
                title: Some(format!("Approve {request_id}")),
                allow_once_available: true,
                deny_available: true,
            }
        }
    }

    impl Adapter for LiveFenceDriver {
        fn vendor_id(&self) -> &'static str {
            "claude"
        }
    }

    impl SessionObserver for LiveFenceDriver {
        fn observe(
            &self,
            _binding: &AdapterIdentityBinding,
            _timeout: Duration,
        ) -> Result<AdapterReadiness, VendorAdapterError> {
            Ok(AdapterReadiness::ReadyIdle)
        }
    }

    impl TurnDelivery for LiveFenceDriver {
        fn deliver(
            &self,
            _request: TurnRequest<'_>,
            text: &str,
            _timeout: Duration,
        ) -> TurnDeliveryOutcome {
            self.delivered_prompts.lock().unwrap().push(text.to_owned());
            TurnDeliveryOutcome::Accepted { turn_id: None }
        }
    }

    impl TurnReconciliation for LiveFenceDriver {
        fn reconcile(&self, _request: TurnRequest<'_>, _timeout: Duration) -> TurnDeliveryOutcome {
            TurnDeliveryOutcome::Accepted { turn_id: None }
        }
    }

    impl TurnInterrupt for LiveFenceDriver {
        fn interrupt(
            &self,
            _binding: &AdapterIdentityBinding,
            _turn_id: &str,
            _timeout: Duration,
        ) -> TurnDeliveryOutcome {
            TurnDeliveryOutcome::Accepted { turn_id: None }
        }
    }

    impl PermissionResponder for LiveFenceDriver {
        fn respond(&self, response: PermissionResponse, timeout: Duration) -> TurnDeliveryOutcome {
            self.respond_with_disposition(response, timeout).outcome
        }

        fn respond_with_disposition(
            &self,
            response: PermissionResponse,
            _timeout: Duration,
        ) -> PermissionRespondResult {
            self.respond_calls
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let req_id = response.request().request_id.clone();
            let gate = self.respond_gates_by_id.lock().unwrap().remove(&req_id);
            if let Some((entered_tx, release_rx)) = gate {
                let _ = entered_tx.send(());
                let _ = release_rx.recv_timeout(Duration::from_secs(10));
            }
            let result = self
                .respond_results_by_id
                .lock()
                .unwrap()
                .get(&req_id)
                .cloned()
                .unwrap_or_else(|| self.respond_result.lock().unwrap().clone());
            if *self.remove_permission_on_respond.lock().unwrap() {
                self.permissions
                    .lock()
                    .unwrap()
                    .retain(|p| p.request != *response.request());
            }
            result
        }
    }

    impl InteractiveSessionDriver for LiveFenceDriver {
        fn binding(&self) -> AdapterIdentityBinding {
            self.binding.clone()
        }

        fn vendor_session_id(&self) -> String {
            self.binding.vendor_session_id.clone().unwrap_or_default()
        }

        fn active_turn_id(&self) -> Option<String> {
            Some("turn-1".into())
        }

        fn config(&self) -> InteractiveSessionConfig {
            InteractiveSessionConfig::default()
        }

        fn set_model(
            &self,
            _: &str,
            _: Duration,
        ) -> Result<InteractiveSessionConfig, VendorAdapterError> {
            Ok(InteractiveSessionConfig::default())
        }

        fn set_thought_level(
            &self,
            _: &str,
            _: Duration,
        ) -> Result<InteractiveSessionConfig, VendorAdapterError> {
            Ok(InteractiveSessionConfig::default())
        }

        fn set_mode(
            &self,
            _: &str,
            _: bool,
            _: Duration,
        ) -> Result<InteractiveSessionConfig, VendorAdapterError> {
            Ok(InteractiveSessionConfig::default())
        }

        fn pending_permissions(&self) -> Vec<InteractivePendingPermission> {
            self.permissions.lock().unwrap().clone()
        }

        fn usage_snapshot(&self) -> Option<InteractiveUsageSnapshot> {
            None
        }

        fn operation_support(&self) -> InteractiveOperationSupport {
            InteractiveOperationSupport {
                approvals: InteractiveOperationCapability::Supported,
                interrupt: InteractiveOperationCapability::Supported,
                reset: InteractiveOperationCapability::Unsupported,
                compact: InteractiveOperationCapability::Unsupported,
                thread_identity: InteractiveOperationCapability::Supported,
                usage: InteractiveOperationCapability::Unproven,
            }
        }

        fn close_session(&self, _: Duration) -> Result<(), VendorAdapterError> {
            Ok(())
        }
    }

    #[derive(Debug, Default)]
    struct LiveFenceFactory {
        drivers: Mutex<Vec<Arc<LiveFenceDriver>>>,
    }

    impl Adapter for LiveFenceFactory {
        fn vendor_id(&self) -> &'static str {
            "claude"
        }
    }

    impl InteractiveSessionFactory for LiveFenceFactory {
        fn launch(
            &self,
            request: &fl_core::vendor_adapter::InteractiveLaunchRequest,
            _: Duration,
        ) -> Result<Arc<dyn InteractiveSessionDriver>, VendorAdapterError> {
            let mut drivers = self.drivers.lock().unwrap();
            let binding = request
                .binding
                .clone()
                .with_vendor_session_id(format!("fence-native-{}", drivers.len() + 1));
            let driver = LiveFenceDriver::new(binding);
            drivers.push(driver.clone());
            Ok(driver)
        }

        fn resume(
            &self,
            request: &fl_core::vendor_adapter::InteractiveResumeRequest,
            _: Duration,
        ) -> Result<Arc<dyn InteractiveSessionDriver>, VendorAdapterError> {
            let mut drivers = self.drivers.lock().unwrap();
            let driver = LiveFenceDriver::new(request.request.binding.clone());
            drivers.push(driver.clone());
            Ok(driver)
        }

        fn operation_support(&self) -> InteractiveOperationSupport {
            InteractiveOperationSupport {
                approvals: InteractiveOperationCapability::Supported,
                interrupt: InteractiveOperationCapability::Supported,
                reset: InteractiveOperationCapability::Unsupported,
                compact: InteractiveOperationCapability::Unsupported,
                thread_identity: InteractiveOperationCapability::Supported,
                usage: InteractiveOperationCapability::Unproven,
            }
        }
    }

    struct LiveFenceFixture {
        _tmp: TempDir,
        state: HubState,
        _ingress: crate::api::acp::WireIngress,
        driver: Arc<LiveFenceDriver>,
        hosted_id: String,
    }

    impl LiveFenceFixture {
        fn start() -> Self {
            use std::os::unix::fs::PermissionsExt;
            let tmp = TempDir::new().unwrap();
            std::fs::set_permissions(tmp.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
            let state = hub(&tmp);
            let factory = Arc::new(LiveFenceFactory::default());
            state
                .acp_sessions
                .registry
                .register(InteractiveSessionProtocol::AcpV1Stdio, factory.clone());
            let ingress = crate::api::acp::WireIngress::start(&state).unwrap();
            let (status, _) = send(
                &state,
                "PUT",
                "/api/v1/settings",
                OWNER_TOKEN,
                Some(json!({ "acp_opt_in": true })),
            );
            assert_eq!(status, 200);
            let (status, body) = send(
                &state,
                "POST",
                "/api/v1/sessions/spin-up",
                OWNER_TOKEN,
                Some(json!({
                    "session_protocol": "acp_v1_stdio",
                    "persona": "fence-ctrl",
                    "project": "test-project",
                    "role": "assistant",
                    "vendor": "claude",
                    "cwd": tmp.path().canonicalize().unwrap(),
                    "posture": "auto",
                })),
            );
            assert!(matches!(status, 200 | 201), "{body:?}");
            let driver = factory.drivers.lock().unwrap().last().unwrap().clone();
            Self {
                _tmp: tmp,
                state,
                _ingress: ingress,
                driver,
                hosted_id: "claude:fence-ctrl".into(),
            }
        }

        fn record(&self) -> crate::lifecycle::HostedSessionRecord {
            let store = self.state.open_store().unwrap();
            crate::lifecycle::get_hosted_session_by_id(&*store, &self.hosted_id)
                .unwrap()
                .unwrap()
        }

        fn respond_path(&self, permission_id: &str) -> String {
            format!(
                "/api/v1/sessions/{}/permissions/{permission_id}/respond",
                self.hosted_id
            )
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn live_permission_respond_pre_send_persist_failure_and_cap_exhaustion_fail_closed_before_driver_call()
     {
        let fx = LiveFenceFixture::start();
        let binding = fx.driver.binding();

        // 1. Pre-send persist failure returns 503 permission_fence_unavailable with 0 driver calls.
        {
            let _fail = crate::lifecycle::TestHostedPersistFailure::fail_after(0);
            let (status, body) = send(
                &fx.state,
                "POST",
                &fx.respond_path("perm-1"),
                OWNER_TOKEN,
                Some(json!({ "decision": "allow_once" })),
            );
            assert_eq!(status, 503, "{body:?}");
            assert_eq!(body["code"], "permission_fence_unavailable");
        }
        assert_eq!(
            fx.driver
                .respond_calls
                .load(std::sync::atomic::Ordering::SeqCst),
            0,
            "pre-send persist failure must NOT invoke driver.respond_with_disposition()"
        );
        assert!(fx.record().acp_uncertain_permission_fences.is_empty());
        assert!(
            !fx.state
                .has_acp_uncertain_permission_fence(&fx.hosted_id, &binding)
        );
        assert_eq!(fx.driver.pending_permissions().len(), 1);

        // 2. Cap exhaustion (64 entries) returns 503 permission_fence_capacity_exceeded with 0 driver calls.
        {
            let store = fx.state.open_store().unwrap();
            let auth = fl_store::registry_authority::RegistryAuthorityGuard::acquire(&store, false)
                .unwrap();
            drop(store);
            let dyn_driver: Arc<dyn InteractiveSessionDriver> = fx.driver.clone();
            for idx in 0..crate::lifecycle::MAX_ACP_UNCERTAIN_PERMISSION_FENCES {
                let key = AcpPermissionFenceKey {
                    hosted_session_id: fx.hosted_id.clone(),
                    vendor_session_id: binding.vendor_session_id.clone().unwrap(),
                    agent_id: binding.agent_id.clone(),
                    generation: binding.generation,
                    turn_id: "turn-cap".into(),
                    permission_id: format!("perm-cap-{idx}"),
                    attempt_id: format!("att-cap-{idx}"),
                };
                fx.state
                    .latch_acp_uncertain_permission_fence(
                        &auth,
                        &fx.hosted_id,
                        &dyn_driver,
                        key,
                        "deny",
                        "fill-cap",
                        "owner",
                    )
                    .unwrap();
            }
        }
        let (status, body) = send(
            &fx.state,
            "POST",
            &fx.respond_path("perm-1"),
            OWNER_TOKEN,
            Some(json!({ "decision": "deny" })),
        );
        assert_eq!(status, 503, "{body:?}");
        assert_eq!(body["code"], "permission_fence_capacity_exceeded");
        assert_eq!(
            fx.driver
                .respond_calls
                .load(std::sync::atomic::Ordering::SeqCst),
            0,
            "capacity exhaustion must NOT invoke driver.respond_with_disposition()"
        );
        assert_eq!(
            fx.record().acp_uncertain_permission_fences.len(),
            crate::lifecycle::MAX_ACP_UNCERTAIN_PERMISSION_FENCES
        );
        assert_eq!(fx.driver.pending_permissions().len(), 1);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn live_permission_respond_post_send_cleanup_persist_failure_fails_closed_on_accepted_and_zero_byte()
     {
        let cases = [
            (
                "accepted",
                PermissionRespondResult {
                    outcome: TurnDeliveryOutcome::Accepted {
                        turn_id: Some("turn-1".into()),
                    },
                    write_disposition: PermissionWriteDisposition::WrittenOrUnknown,
                },
                true,
            ),
            (
                "outcome_unknown_zero_bytes",
                PermissionRespondResult {
                    outcome: TurnDeliveryOutcome::OutcomeUnknown {
                        stage: "session/request_permission".into(),
                        message: "proved zero-byte pre-write error".into(),
                    },
                    write_disposition: PermissionWriteDisposition::ProvedZeroBytesWritten,
                },
                true,
            ),
            (
                "rejected_zero_bytes_still_pending",
                PermissionRespondResult {
                    outcome: TurnDeliveryOutcome::Rejected {
                        reason: "bridge temporarily busy".into(),
                    },
                    write_disposition: PermissionWriteDisposition::ProvedZeroBytesWritten,
                },
                false,
            ),
            (
                "rejected_zero_bytes_gone",
                PermissionRespondResult {
                    outcome: TurnDeliveryOutcome::Rejected {
                        reason: "already expired".into(),
                    },
                    write_disposition: PermissionWriteDisposition::ProvedZeroBytesWritten,
                },
                true,
            ),
        ];

        for (label, respond_result, remove_pending) in cases {
            let fx = LiveFenceFixture::start();
            let binding = fx.driver.binding();
            *fx.driver.respond_result.lock().unwrap() = respond_result;
            *fx.driver.remove_permission_on_respond.lock().unwrap() = remove_pending;

            // Enqueue a Pending prompt to confirm fail-closed blocking when cleanup fails.
            let enqueue_input = crate::DirectPromptInput {
                queue_target: None,
                claude_terminal: false,
                claude_binding: None,
                intended_vendor: Some("claude".into()),
                intended_codex_thread_id: None,
                codex_registration: None,
                persona: Some("fence-ctrl".into()),
                prompt: "held-after-cleanup-fail".into(),
                effective_body: "held-after-cleanup-fail".into(),
                by: "owner".into(),
                attachments: Vec::new(),
            };
            fx.state
                .enqueue_acp_prompt(&fx.hosted_id, &binding, enqueue_input, None)
                .ok()
                .flatten()
                .expect("prompt admitted");

            // Fail persist #1 (persist #0 = write-ahead latch succeeds, persist #1 = clear fails).
            {
                let _fail = crate::lifecycle::TestHostedPersistFailure::fail_after(1);
                let (status, body) = send(
                    &fx.state,
                    "POST",
                    &fx.respond_path("perm-1"),
                    OWNER_TOKEN,
                    Some(json!({ "decision": "allow_once" })),
                );
                assert_eq!(status, 503, "case={label}: {body:?}");
                assert_eq!(
                    body["code"], "permission_fence_cleanup_failed",
                    "case={label}"
                );
            }

            // BOTH durable store and live mirror MUST stay latched fail-closed!
            assert_eq!(
                fx.record().acp_uncertain_permission_fences.len(),
                1,
                "case={label}: durable fence must stay latched on cleanup failure"
            );
            assert!(
                fx.state
                    .has_acp_uncertain_permission_fence(&fx.hosted_id, &binding),
                "case={label}: mirror must stay latched on cleanup failure"
            );
            // Queued Pending prompt MUST stay held (0 deliveries).
            crate::drain_ready_session_queues(&fx.state);
            assert!(
                fx.driver.delivered_prompts.lock().unwrap().is_empty(),
                "case={label}: fail-closed fence must block Pending prompt drain"
            );
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn live_permission_respond_defensive_rejected_with_written_or_unknown_keeps_fence_latched()
     {
        let fx = LiveFenceFixture::start();
        let binding = fx.driver.binding();
        *fx.driver.respond_result.lock().unwrap() = PermissionRespondResult {
            outcome: TurnDeliveryOutcome::Rejected {
                reason: "ambiguous reject after possible write".into(),
            },
            write_disposition: PermissionWriteDisposition::WrittenOrUnknown,
        };
        *fx.driver.remove_permission_on_respond.lock().unwrap() = true;

        let (status, body) = send(
            &fx.state,
            "POST",
            &fx.respond_path("perm-1"),
            OWNER_TOKEN,
            Some(json!({ "decision": "deny" })),
        );
        assert_eq!(status, 200, "{body:?}");
        assert_eq!(body["outcome"], "outcome_unknown");
        assert_eq!(body["detail"], "ambiguous reject after possible write");

        let fences = fx.record().acp_uncertain_permission_fences;
        assert_eq!(fences.len(), 1);
        assert_eq!(fences[0].decision, "deny");
        assert_eq!(fences[0].detail, "ambiguous reject after possible write");
        assert!(
            fx.state
                .has_acp_uncertain_permission_fence(&fx.hosted_id, &binding)
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn live_permission_respond_concurrent_ids_and_id_reuse_never_clobber_or_clear_unrelated_fences()
     {
        let fx = LiveFenceFixture::start();
        let binding = fx.driver.binding();
        *fx.driver.permissions.lock().unwrap() = vec![
            LiveFenceDriver::make_permission(&binding, "turn-1", "perm-a", "tc-a1"),
            LiveFenceDriver::make_permission(&binding, "turn-1", "perm-b", "tc-b1"),
        ];

        // 1. perm-a settles OutcomeUnknown + WrittenOrUnknown -> fence A stays latched.
        *fx.driver.respond_result.lock().unwrap() = PermissionRespondResult {
            outcome: TurnDeliveryOutcome::OutcomeUnknown {
                stage: "session/request_permission".into(),
                message: "perm-a post-write uncertainty".into(),
            },
            write_disposition: PermissionWriteDisposition::WrittenOrUnknown,
        };
        let (status, body) = send(
            &fx.state,
            "POST",
            &fx.respond_path("perm-a"),
            OWNER_TOKEN,
            Some(json!({ "decision": "allow_once" })),
        );
        assert_eq!(status, 200, "{body:?}");
        assert_eq!(body["outcome"], "outcome_unknown");
        let fence_a = fx.record().acp_uncertain_permission_fences[0].clone();
        assert_eq!(fence_a.key.permission_id, "perm-a");
        assert_eq!(fence_a.key.turn_id, "turn-1");

        // 2. perm-b settles Accepted -> clears ONLY perm-b's attempt, never fence A!
        *fx.driver.respond_result.lock().unwrap() = PermissionRespondResult {
            outcome: TurnDeliveryOutcome::Accepted {
                turn_id: Some("turn-1".into()),
            },
            write_disposition: PermissionWriteDisposition::WrittenOrUnknown,
        };
        let (status, body) = send(
            &fx.state,
            "POST",
            &fx.respond_path("perm-b"),
            OWNER_TOKEN,
            Some(json!({ "decision": "deny" })),
        );
        assert_eq!(status, 200, "{body:?}");
        assert_eq!(body["outcome"], "confirmed");
        assert_eq!(
            fx.record().acp_uncertain_permission_fences,
            vec![fence_a.clone()]
        );

        // 3. Reused permission_id `perm-a` on turn-2 settles OutcomeUnknown + WrittenOrUnknown:
        //    must append alongside fence A without overwriting fence A!
        fx.driver
            .permissions
            .lock()
            .unwrap()
            .push(LiveFenceDriver::make_permission(
                &binding, "turn-2", "perm-a", "tc-a2",
            ));
        *fx.driver.respond_result.lock().unwrap() = PermissionRespondResult {
            outcome: TurnDeliveryOutcome::OutcomeUnknown {
                stage: "session/request_permission".into(),
                message: "perm-a turn-2 post-write uncertainty".into(),
            },
            write_disposition: PermissionWriteDisposition::WrittenOrUnknown,
        };
        let (status, body) = send(
            &fx.state,
            "POST",
            &fx.respond_path("perm-a"),
            OWNER_TOKEN,
            Some(json!({ "decision": "deny" })),
        );
        assert_eq!(status, 200, "{body:?}");
        assert_eq!(body["outcome"], "outcome_unknown");
        let after_reuse = fx.record().acp_uncertain_permission_fences;
        assert_eq!(after_reuse.len(), 2);
        assert_eq!(after_reuse[0], fence_a);
        assert_eq!(after_reuse[1].key.permission_id, "perm-a");
        assert_eq!(after_reuse[1].key.turn_id, "turn-2");
        assert_ne!(after_reuse[0].key.attempt_id, after_reuse[1].key.attempt_id);

        // 4. Reused permission_id `perm-a` on turn-3 settles OutcomeUnknown + ProvedZeroBytesWritten:
        //    clears ONLY turn-3's exact attempt_id, leaving BOTH turn-1 and turn-2 fences intact!
        fx.driver
            .permissions
            .lock()
            .unwrap()
            .push(LiveFenceDriver::make_permission(
                &binding, "turn-3", "perm-a", "tc-a3",
            ));
        *fx.driver.respond_result.lock().unwrap() = PermissionRespondResult {
            outcome: TurnDeliveryOutcome::OutcomeUnknown {
                stage: "session/request_permission".into(),
                message: "proved zero-byte pre-write error on turn-3".into(),
            },
            write_disposition: PermissionWriteDisposition::ProvedZeroBytesWritten,
        };
        let (status, body) = send(
            &fx.state,
            "POST",
            &fx.respond_path("perm-a"),
            OWNER_TOKEN,
            Some(json!({ "decision": "allow_once" })),
        );
        assert_eq!(status, 200, "{body:?}");
        assert_eq!(body["outcome"], "outcome_unknown");
        assert_eq!(fx.record().acp_uncertain_permission_fences, after_reuse);
        assert_eq!(
            fx.state
                .acp_uncertain_permission_fences_for_binding(&fx.hosted_id, &binding),
            Some(after_reuse)
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn live_permission_respond_mismatched_host_session_refused_fail_closed_with_zero_driver_calls()
     {
        let fx = LiveFenceFixture::start();
        let binding = fx.driver.binding();
        let mut wrong_host_binding = binding.clone();
        wrong_host_binding.host_session = "claude:mismatched-session".into();
        *fx.driver.permissions.lock().unwrap() = vec![LiveFenceDriver::make_permission(
            &wrong_host_binding,
            "turn-1",
            "perm-wrong-host",
            "tc-wrong-host",
        )];

        let (status, body) = send(
            &fx.state,
            "POST",
            &fx.respond_path("perm-wrong-host"),
            OWNER_TOKEN,
            Some(json!({ "decision": "allow_once" })),
        );
        assert_eq!(status, 503, "{body:?}");
        assert_eq!(body["code"], "permission_fence_unavailable");
        assert_eq!(
            fx.driver
                .respond_calls
                .load(std::sync::atomic::Ordering::SeqCst),
            0,
            "mismatched host_session must fail closed before invoking driver.respond_with_disposition()"
        );
        assert!(fx.record().acp_uncertain_permission_fences.is_empty());
        assert!(
            !fx.state
                .has_acp_uncertain_permission_fence(&fx.hosted_id, &binding)
        );
        assert_eq!(fx.driver.pending_permissions().len(), 1);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn live_permission_respond_overlapping_concurrent_two_ids_settle_independently_without_clobber()
     {
        let fx = LiveFenceFixture::start();
        let binding = fx.driver.binding();
        *fx.driver.permissions.lock().unwrap() = vec![
            LiveFenceDriver::make_permission(&binding, "turn-1", "perm-1", "tc-1"),
            LiveFenceDriver::make_permission(&binding, "turn-1", "perm-2", "tc-2"),
        ];

        // Enqueue a Pending prompt so we also verify perm-1's retained fence keeps drains blocked.
        fx.state
            .enqueue_acp_prompt(
                &fx.hosted_id,
                &binding,
                crate::DirectPromptInput {
                    queue_target: None,
                    claude_terminal: false,
                    claude_binding: None,
                    intended_vendor: Some("claude".into()),
                    intended_codex_thread_id: None,
                    codex_registration: None,
                    persona: Some("fence-ctrl".into()),
                    prompt: "held-by-perm-1-fence".into(),
                    effective_body: "held-by-perm-1-fence".into(),
                    by: "owner".into(),
                    attachments: Vec::new(),
                },
                None,
            )
            .ok()
            .flatten()
            .expect("prompt admitted");

        {
            let mut results = fx.driver.respond_results_by_id.lock().unwrap();
            results.insert(
                "perm-1".into(),
                PermissionRespondResult {
                    outcome: TurnDeliveryOutcome::OutcomeUnknown {
                        stage: "session/request_permission".into(),
                        message: "perm-1 post-write uncertainty".into(),
                    },
                    write_disposition: PermissionWriteDisposition::WrittenOrUnknown,
                },
            );
            results.insert(
                "perm-2".into(),
                PermissionRespondResult {
                    outcome: TurnDeliveryOutcome::Accepted {
                        turn_id: Some("turn-1".into()),
                    },
                    write_disposition: PermissionWriteDisposition::WrittenOrUnknown,
                },
            );
        }

        let (p1_entered_tx, p1_entered_rx) = std::sync::mpsc::channel();
        let (p1_release_tx, p1_release_rx) = std::sync::mpsc::channel();
        let (p2_entered_tx, p2_entered_rx) = std::sync::mpsc::channel();
        let (p2_release_tx, p2_release_rx) = std::sync::mpsc::channel();
        {
            let mut gates = fx.driver.respond_gates_by_id.lock().unwrap();
            gates.insert("perm-1".into(), (p1_entered_tx, p1_release_rx));
            gates.insert("perm-2".into(), (p2_entered_tx, p2_release_rx));
        }

        let state1 = fx.state.clone();
        let path1 = fx.respond_path("perm-1");
        let thread1 = std::thread::spawn(move || {
            send(
                &state1,
                "POST",
                &path1,
                OWNER_TOKEN,
                Some(json!({ "decision": "allow_once" })),
            )
        });

        let state2 = fx.state.clone();
        let path2 = fx.respond_path("perm-2");
        let thread2 = std::thread::spawn(move || {
            send(
                &state2,
                "POST",
                &path2,
                OWNER_TOKEN,
                Some(json!({ "decision": "deny" })),
            )
        });

        p1_entered_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("perm-1 entered respond_with_disposition");
        p2_entered_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("perm-2 entered respond_with_disposition");

        // Both write-ahead fences are latched simultaneously in durable store and live mirror.
        let both_latched = fx.record().acp_uncertain_permission_fences;
        assert_eq!(both_latched.len(), 2, "{both_latched:?}");
        let perm1_fence_mid = both_latched
            .iter()
            .find(|f| f.key.permission_id == "perm-1")
            .cloned()
            .expect("perm-1 fence latched");
        let perm2_fence_mid = both_latched
            .iter()
            .find(|f| f.key.permission_id == "perm-2")
            .cloned()
            .expect("perm-2 fence latched");
        assert_ne!(
            perm1_fence_mid.key.attempt_id,
            perm2_fence_mid.key.attempt_id
        );
        assert_eq!(
            fx.state
                .acp_uncertain_permission_fences_for_binding(&fx.hosted_id, &binding),
            Some(both_latched)
        );

        // Settle perm-2 FIRST (Accepted): removes ONLY perm-2's exact attempt fence while
        // perm-1 remains mid-flight and latched in both store and mirror.
        p2_release_tx.send(()).unwrap();
        let (status2, body2) = thread2.join().unwrap();
        assert_eq!(status2, 200, "{body2:?}");
        assert_eq!(body2["outcome"], "confirmed");
        assert_eq!(
            fx.record().acp_uncertain_permission_fences,
            vec![perm1_fence_mid.clone()]
        );
        assert_eq!(
            fx.state
                .acp_uncertain_permission_fences_for_binding(&fx.hosted_id, &binding),
            Some(vec![perm1_fence_mid.clone()])
        );

        // Settle perm-1 SECOND (OutcomeUnknown + WrittenOrUnknown): retains perm-1's exact fence
        // with refined detail in both store and mirror while perm-2 stays cleared.
        p1_release_tx.send(()).unwrap();
        let (status1, body1) = thread1.join().unwrap();
        assert_eq!(status1, 200, "{body1:?}");
        assert_eq!(body1["outcome"], "outcome_unknown");
        assert_eq!(
            body1["detail"],
            "session/request_permission: perm-1 post-write uncertainty"
        );
        assert_eq!(
            fx.driver
                .respond_calls
                .load(std::sync::atomic::Ordering::SeqCst),
            2
        );

        let final_fences = fx.record().acp_uncertain_permission_fences;
        assert_eq!(final_fences.len(), 1, "{final_fences:?}");
        assert_eq!(final_fences[0].key, perm1_fence_mid.key);
        assert_eq!(final_fences[0].decision, "allow_once");
        assert_eq!(
            final_fences[0].detail,
            "session/request_permission: perm-1 post-write uncertainty"
        );
        assert_eq!(
            fx.state
                .acp_uncertain_permission_fences_for_binding(&fx.hosted_id, &binding),
            Some(final_fences)
        );
        crate::drain_ready_session_queues(&fx.state);
        assert!(fx.driver.delivered_prompts.lock().unwrap().is_empty());
    }
}
