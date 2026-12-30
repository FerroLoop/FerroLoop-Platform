//! `GET /api/v1/doctor`: the observational doctor (#205 A3) for this hub process.
//!
//! **Owner only.** The answer names filesystem paths and permissions, so a Peer gets a 403 and an
//! unauthenticated caller a 401. The body is the [`fl_core::doctor::DoctorReport`]:
//! `{ "schema_version", "overall", "summary", "checks": [ { "id", "title", "status", "detail" } ] }`
//! with the seven `G7.*` checks followed by passive vendor checks, and no timestamp.
//!
//! The hub reports on its own context: its build stamp (`fl-hub`), the install receipt under
//! `$FL_INSTALL_ROOT` or the home directory, its configured store (verified read-only through
//! [`fl_store::health`]: never migrated, no write lock, no wait beyond about 300 ms, and not
//! behind the hub's `store_lock`, so other requests never queue behind it), the vault files'
//! modes (contents never read), the UI bundle it serves, and the `After=` / `WantedBy=`
//! lines of installed `ferro*.service` user units. Nothing is written, no key is
//! generated, nothing is started, and no network call is made. A request runs on the HTTP
//! worker thread that already runs blocking handlers; the path hashing is capped at
//! [`PATH_BUDGET`].

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use fl_core::VendorDoctorContext;
use fl_core::doctor::{StoreFact, StoreFacts};
use fl_core::install::resolve_layout;
use fl_install::{Observe, UiDir, observe};
use fl_wire::CodexThreadUnavailable;
use fl_wire::dispatch_diagnostics::{
    RegistrationConflictReason, RegistrationDiagnosticOutcome, RouteAdapter,
};
use fl_wire::identity::refusal_observation::{self, NativeClaimRefusal};
use serde::Serialize;
use serde_json::{Value, json};

use crate::auth::HubAuthority;
use crate::{HttpResponse, HubState, QueuedDeliveryState};

/// The most time the receipt's paths may take to hash.
const PATH_BUDGET: Duration = Duration::from_secs(5);

/// The report for this hub, as JSON.
pub(crate) fn report(state: &HubState) -> Result<Value, String> {
    let home = state.config.home_override.clone().or_else(|| {
        std::env::var_os("HOME")
            .filter(|h| !h.is_empty())
            .map(PathBuf::from)
    });
    let layout =
        resolve_layout(None, std::env::var_os("FL_INSTALL_ROOT")).map_err(|e| e.to_string())?;
    let store = &state.config.store_path;
    let stores = StoreFacts {
        stores: vec![StoreFact {
            path: store.display().to_string(),
            outcome: fl_store::health::verify_read_only(store, state.store_backend),
        }],
        notes: Vec::new(),
    };
    let home_override = state.config.home_override.as_deref();
    // Match runtime discovery: an override Hub observes only its home's installation
    // and settings, without the ambient PATH or vendor configuration overrides.
    let path = if home_override.is_some() {
        None
    } else {
        std::env::var_os("PATH")
    };
    let report = observe(Observe {
        binary: crate::version_api::build_info(),
        binary_name: "fl-hub",
        home: home.clone(),
        layout,
        ui_dir: state
            .config
            .ui_dir
            .clone()
            .map_or(UiDir::NotServed, UiDir::Explicit),
        vault_path: fl_gate::vault::resolve_vault_path(home_override),
        key_path: fl_gate::vault::resolve_master_key_path(home_override),
        key_in_env: std::env::var_os("FL_VAULT_MASTER_KEY").is_some_and(|v| !v.is_empty()),
        stores,
        budget: PATH_BUDGET,
    });
    let report = crate::with_vendor_doctor_checks(
        report,
        crate::lifecycle::launch_versions::vendor_version_adapters(),
        &VendorDoctorContext {
            home: home.as_deref(),
            path: path.as_deref(),
            env: &|key| {
                if home_override.is_some() {
                    None
                } else {
                    std::env::var_os(key)
                }
            },
            system_root: None,
        },
        [store.as_path()],
        state.store_backend,
    );
    serde_json::to_value(&report).map_err(|e| e.to_string())
}

/// `GET /api/v1/doctor`.
pub(crate) fn handle_get(state: &HubState, authority: &HubAuthority) -> HttpResponse {
    if !authority.is_owner() {
        return HttpResponse::json(403, json!({ "error": "owner authority required" }));
    }
    match report(state) {
        Ok(v) => HttpResponse::json(200, v),
        Err(e) => HttpResponse::json(500, json!({ "error": format!("doctor failed: {e}") })),
    }
}

#[derive(Serialize)]
struct QueueObservation<'a> {
    id: &'a str,
    session_id: &'a str,
    intended_codex_thread_id: Option<&'a str>,
    state: QueuedDeliveryState,
    codex_thread_unavailable: Option<CodexThreadUnavailable>,
    unconfirmed_age_ms: Option<u64>,
}

#[derive(Serialize)]
struct UnconfirmedDispatch<'a> {
    session_id: &'a str,
    id: uuid::Uuid,
    age_ms: Option<u64>,
}

#[derive(PartialEq, Eq, Serialize)]
struct RegistrationRefusal {
    challenger: String,
    adapter: RouteAdapter,
    reason: RegistrationConflictReason,
    last_seen_at: fl_core::At,
}

#[derive(Serialize)]
#[serde(rename_all = "snake_case")]
enum RefusalHistory {
    Complete,
    Partial,
    Unavailable,
}

#[derive(Serialize)]
struct RecordedRefusals {
    refusal_history: RefusalHistory,
    native_claim_refusals: Option<Vec<NativeClaimRefusal>>,
    legacy_registration_refusals: Vec<RegistrationRefusal>,
}

fn observe_recorded_refusals(primary: &Path, fallback: Option<&Path>) -> RecordedRefusals {
    let mut failed = false;
    let mut readable = false;
    let mut typed = Vec::new();
    let mut legacy = Vec::new();
    for path in std::iter::once(primary).chain(fallback) {
        let (table, refusals) = match refusal_observation::read_snapshot(path) {
            Ok(Some(snapshot)) => snapshot,
            Ok(None) => continue, // Sidecars are optional.
            Err(_) => {
                failed = true;
                continue;
            }
        };
        readable = true;
        for diagnostic in &table.registration_diagnostics {
            if diagnostic.outcome != RegistrationDiagnosticOutcome::Refused
                || diagnostic.reason == RegistrationConflictReason::Unsupported
            {
                continue;
            }
            let refusal = RegistrationRefusal {
                challenger: diagnostic.persona.clone(),
                adapter: diagnostic.challenger_adapter,
                reason: diagnostic.reason,
                last_seen_at: diagnostic
                    .last_seen_at
                    .as_ref()
                    .unwrap_or(&diagnostic.at)
                    .clone(),
            };
            if !legacy.contains(&refusal) {
                legacy.push(refusal);
            }
        }
        for refusal in refusals {
            if !typed.contains(&refusal) {
                typed.push(refusal);
            }
        }
    }
    RecordedRefusals {
        refusal_history: match (failed, readable) {
            (false, _) => RefusalHistory::Complete,
            (true, true) => RefusalHistory::Partial,
            (true, false) => RefusalHistory::Unavailable,
        },
        native_claim_refusals: (!typed.is_empty()).then_some(typed),
        legacy_registration_refusals: legacy,
    }
}

/// Snapshot queue evidence without discovery, transcript reads, or native status RPCs.
/// Route history failures do not invalidate queue evidence.
pub(crate) fn handle_prompt_queue(state: &HubState, authority: &HubAuthority) -> HttpResponse {
    if !authority.is_owner() {
        return HttpResponse::json(403, json!({ "error": "owner authority required" }));
    }

    let files = state.route_files();
    let primary = files.primary();
    let fallback = files.durable_fallback(&primary);
    let RecordedRefusals {
        refusal_history,
        native_claim_refusals,
        legacy_registration_refusals,
    } = observe_recorded_refusals(&primary, fallback.as_deref());
    let codex_journal = crate::workspace_journal::observe(state);
    let Ok(guard) = state.prompt_queues.lock() else {
        return HttpResponse::json(503, json!({ "error": "prompt queue evidence unavailable" }));
    };
    if !guard.queue_available() {
        return HttpResponse::json(503, json!({ "error": "prompt queue evidence unavailable" }));
    }
    let now = Instant::now();
    let age_ms = |since| u64::try_from(now.checked_duration_since(since)?.as_millis()).ok();
    let queue: Vec<_> = guard
        .queues
        .values()
        .flatten()
        .map(|item| QueueObservation {
            id: &item.id,
            session_id: &item.session_id,
            // Legacy queue keys may contain arbitrary suffixes. Only expose pinned native IDs.
            intended_codex_thread_id: item
                .intended_codex_thread_id
                .as_deref()
                .filter(|id| uuid::Uuid::parse_str(id).is_ok()),
            state: item.delivery_state,
            codex_thread_unavailable: item.codex_thread_unavailable,
            unconfirmed_age_ms: item
                .unconfirmed_since
                .filter(|_| item.delivery_state == QueuedDeliveryState::Unconfirmed)
                .and_then(age_ms),
        })
        .collect();
    let mut unconfirmed_dispatches: Vec<_> = guard
        .in_flight
        .iter()
        .filter_map(|((session_id, _), flight)| {
            let observation = flight.direct_unconfirmed?;
            Some(UnconfirmedDispatch {
                session_id,
                id: observation.id,
                age_ms: age_ms(observation.started_at),
            })
        })
        .collect();
    if let Some(journal) = &codex_journal.snapshot {
        for intent in &journal.pending {
            let legacy = format!("codex-{}", intent.thread_id);
            unconfirmed_dispatches
                .retain(|row| row.session_id != intent.thread_id && row.session_id != legacy);
            let existing = queue.iter().any(|row| {
                row.state == QueuedDeliveryState::Unconfirmed
                    && (row.session_id == intent.thread_id
                        || row.session_id == legacy
                        || row.intended_codex_thread_id == Some(intent.thread_id.as_str()))
            });
            if !existing {
                unconfirmed_dispatches.push(UnconfirmedDispatch {
                    session_id: &intent.thread_id,
                    id: intent.attempt_id,
                    age_ms: crate::stamp::now()
                        .unix_millis()
                        .checked_sub(intent.staged_at_ms),
                });
            }
        }
    }
    let snapshot = json!({
        "queue_epoch": state.queue_epoch,
        "queue": queue,
        "unconfirmed_dispatches": unconfirmed_dispatches,
        "codex_direct_journal_available": codex_journal.available,
        "codex_direct_journal": codex_journal.snapshot,
        "refusal_history": refusal_history,
        "native_claim_refusals": native_claim_refusals,
        "legacy_registration_refusals": legacy_registration_refusals,
    });
    drop(guard);
    HttpResponse::json(200, snapshot).with_header("Cache-Control", "no-store")
}

#[cfg(test)]
#[path = "doctor_api_tests.rs"]
mod tests;
