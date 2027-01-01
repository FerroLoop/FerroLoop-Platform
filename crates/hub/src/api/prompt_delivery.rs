//! Hub planning for exact prompt registration and dispatch.

use std::io;
use std::path::Path;
use std::time::{Duration, Instant};

use fl_core::{StateConcern, StateScope, StateStore, validate_slug};
use fl_store::AnyStore;
use fl_wire::dispatcher::{
    CodexNativeQueueReceipt, CodexSteerError, OperatorPromptError, OperatorPromptIntent,
    OperatorPromptOutcome, push_exact_codex_operator_prompt,
};
use fl_wire::identity::{
    LockedRouteSnapshot, RouteEntry, RouteTable, VendorRoute, normalize_persona,
};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::{
    HubState, api,
    discovery::RouteFiles,
    lifecycle::{self, LifecycleError, STATUS_DECOMMISSIONING, STATUS_RUNNING},
    workspace_journal::{
        self, AuthorizedOwner, StageError, WorkspaceControlGuard, exact_id, thread_key,
    },
};

#[derive(Debug, Clone, thiserror::Error)]
pub(crate) enum Refusal {
    #[error("Codex registration changed or is unverified; re-register and resubmit")]
    Route,
    #[error("{0}")]
    ProtocolConflict(LifecycleError),
    #[error("Codex registration is busy. Resubmit after the current dispatch finishes.")]
    RouteBusy,
    #[error("Codex registration is busy. Resubmit after the current dispatch finishes.")]
    HandbackPending,
    #[error(
        "Codex delivery is already unresolved for this exact thread. Check the owner queue observer."
    )]
    Pending,
    #[error("Codex delivery journal is unavailable. Check the owner queue observer.")]
    Unavailable,
    // Keep the public refusal shape while keeping both Send Now and auto-drain retryable.
    #[error("Codex delivery journal is unavailable. Check the owner queue observer.")]
    WorkspaceBusy,
}

impl Refusal {
    pub(crate) fn code(&self) -> &'static str {
        match self {
            Self::Route => "target_unverified",
            Self::ProtocolConflict(_) => "unknown_session_protocol",
            Self::RouteBusy | Self::HandbackPending => "route_registration_busy",
            Self::Pending => "codex_delivery_pending",
            Self::Unavailable | Self::WorkspaceBusy => "codex_journal_unavailable",
        }
    }

    pub(crate) fn should_retry_in_request(&self) -> bool {
        matches!(self, Self::RouteBusy | Self::WorkspaceBusy)
    }

    pub(crate) fn hold_reason(&self) -> Option<&'static str> {
        match self {
            Self::RouteBusy | Self::HandbackPending => Some("route_registration_busy"),
            Self::WorkspaceBusy => Some("workspace_busy"),
            Self::Route | Self::ProtocolConflict(_) | Self::Pending | Self::Unavailable => None,
        }
    }

    pub(crate) fn from_admission_error(error: io::Error) -> Self {
        if workspace_journal::is_lock_contention(&error) {
            Self::WorkspaceBusy
        } else {
            Self::Unavailable
        }
    }
}

pub(crate) enum DispatchError {
    Refused(Refusal),
    Delivery(OperatorPromptError),
    Control(OperatorPromptError),
}

fn read_effective(primary: &Path, fallback: Option<&Path>) -> io::Result<Option<RouteTable>> {
    match RouteTable::read_dispatch_file(primary)? {
        Some(table) => Ok(Some(table)),
        None => fallback
            .map(RouteTable::read_dispatch_file)
            .transpose()
            .map(Option::flatten),
    }
}

fn exact_entry(table: &RouteTable, thread_id: &str) -> Result<Option<RouteEntry>, Refusal> {
    api::ensure_known_native_prompt_route_protocol(
        table,
        ferrohost_codex_route_evidence::VENDOR_ID,
        thread_id,
    )
    .map_err(Refusal::ProtocolConflict)?;
    let key = thread_key(thread_id);
    let mut matches = table.entries.values().filter(|entry| {
        entry
            .route
            .codex_binding()
            .is_some_and(|binding| thread_key(binding.raw_thread_id()) == key)
    });
    let Some(entry) = matches.next() else {
        return Ok(None);
    };
    if matches.next().is_some()
        || entry
            .route
            .codex_binding()
            .is_none_or(|binding| binding.raw_thread_id() != thread_id)
        || ((entry.hosted_id.is_some()
            || entry.hydration_generation.is_some()
            || entry.registered_hosted_native_id.is_some())
            && (entry.registered_hosted_native_id.as_deref() != Some(thread_id)
                || entry.registered_hosted_launch(&entry.persona).is_none()))
    {
        return Err(Refusal::Route);
    }
    Ok(Some(entry.clone()))
}

#[cfg(test)]
pub(crate) fn capture(
    files: RouteFiles<'_>,
    intended_id: Option<&str>,
) -> Result<Option<RouteEntry>, Refusal> {
    capture_for_persona(files, intended_id, None)
}

pub(crate) fn capture_for_persona(
    files: RouteFiles<'_>,
    intended_id: Option<&str>,
    persona: Option<&str>,
) -> Result<Option<RouteEntry>, Refusal> {
    let Some(thread_id) = intended_id else {
        return Ok(None);
    };
    let primary = files.primary();
    let fallback = files.durable_fallback(&primary);
    match read_effective(&primary, fallback.as_deref()).map_err(|_| Refusal::Route)? {
        Some(table) => {
            if let Some(persona) = persona {
                api::ensure_known_prompt_route_protocol(&table, persona)
                    .map_err(Refusal::ProtocolConflict)?;
            }
            exact_entry(&table, thread_id)
        }
        None => Ok(None),
    }
}

/// Protect the exact captured registration through an in-memory queue insertion.
pub(crate) fn lock_queue_registration(
    files: RouteFiles<'_>,
    thread_id: &str,
    observed: &RouteEntry,
) -> Result<LockedRouteSnapshot, Refusal> {
    let primary = files.primary();
    let fallback = files.durable_fallback(&primary);
    let (locks, table) = RouteTable::lock_dispatch_snapshot(
        &primary,
        fallback.as_deref(),
        Instant::now() + Duration::from_secs(2),
    )
    .map_err(|error| {
        if error.kind() == io::ErrorKind::TimedOut {
            Refusal::RouteBusy
        } else {
            Refusal::Route
        }
    })?;
    api::ensure_known_prompt_route_protocol(&table, &observed.persona)
        .map_err(Refusal::ProtocolConflict)?;
    if !exact_entry(&table, thread_id)?.is_some_and(|current| {
        observed.persona == current.persona && observed.same_registration_identity(&current)
    }) {
        return Err(Refusal::Route);
    }
    Ok(locks)
}

type Delivery = (OperatorPromptOutcome, Option<CodexNativeQueueReceipt>);

fn verify_lifecycle(
    store: &AnyStore,
    entry: &RouteEntry,
    thread_id: &str,
) -> Result<(), DispatchError> {
    let Some(persona) = normalize_persona(&entry.persona) else {
        return Err(DispatchError::Refused(Refusal::Route));
    };
    lifecycle::ensure_known_hosted_protocol(store, &[thread_id], &persona)
        .map_err(lifecycle_refusal)?;
    if let Err(error) = lifecycle::reject_pending_handback(store, &persona) {
        return Err(DispatchError::Refused(match error {
            LifecycleError::Conflict(_) => Refusal::HandbackPending,
            _ => Refusal::Route,
        }));
    }
    if !lifecycle_authorizes_for_persona(store, &persona, entry, thread_id)
        .map_err(lifecycle_refusal)?
    {
        return Err(DispatchError::Refused(Refusal::Route));
    }
    Ok(())
}

pub(crate) fn lifecycle_authorizes(
    store: &AnyStore,
    entry: &RouteEntry,
    thread_id: &str,
) -> Result<bool, LifecycleError> {
    let Some(persona) = normalize_persona(&entry.persona) else {
        return Ok(false);
    };
    lifecycle::ensure_known_hosted_protocol(store, &[thread_id], &persona)?;
    lifecycle::reject_pending_handback(store, &persona)?;
    lifecycle_authorizes_for_persona(store, &persona, entry, thread_id)
}

fn lifecycle_authorizes_for_persona(
    store: &AnyStore,
    persona: &str,
    entry: &RouteEntry,
    thread_id: &str,
) -> Result<bool, LifecycleError> {
    let vendor = ferrohost_codex_route_evidence::VENDOR_ID;
    if let Some((hosted_id, generation)) = entry.registered_hosted_launch(&entry.persona) {
        // Generation-bound registration supplies the native proof when spin-up
        // could not record a Codex thread ID.
        return Ok(
            lifecycle::get_hosted_session_record(store, hosted_id)?.is_some_and(|record| {
                record.hosted
                    && record.session_id == hosted_id
                    && record.persona == persona
                    && record.vendor == vendor
                    && record.status == STATUS_RUNNING
                    && record
                        .vendor_session_id
                        .as_deref()
                        .is_none_or(|id| id == thread_id)
                    && record.hydration_generation.as_deref() == Some(generation)
            }),
        );
    }

    let thread = thread_key(thread_id);
    let session_id = format!("{vendor}:{persona}");
    let slug = lifecycle::hosted_session_slug(&session_id);
    let has_slot = validate_slug(&slug).is_ok();
    let record = if has_slot {
        lifecycle::get_hosted_session_record(store, &session_id)?
    } else {
        None
    };
    if let Some(record) = record {
        if record.persona != persona || record.vendor != vendor {
            return Ok(false);
        }
        let native = record
            .vendor_session_id
            .as_deref()
            .filter(|id| exact_id(id))
            .map(thread_key);
        let preparing = record.status == STATUS_DECOMMISSIONING;
        if record
            .tombstone_ids
            .iter()
            .any(|id| thread_key(id) == thread)
            || ((record.hosted || preparing) && native.as_ref() == Some(&thread))
        {
            return Ok(false);
        }
        if (record.hosted && lifecycle::is_live_hosted(&record)) || preparing {
            // Plain explicit rows can predate hosted provenance. Only a durable
            // external rebind to a distinct native ID can disambiguate this row.
            let external_successor = native.is_some()
                && entry.external_codex_thread_id() == Some(thread_id)
                && entry.external_rebind_from.is_some_and(|predecessor| {
                    Uuid::parse_str(thread_id).is_ok_and(|successor| successor != predecessor)
                });
            if !external_successor {
                return Ok(false);
            }
        }
    } else if has_slot
        && store
            .get_state_by_key(&StateScope::Workspace, StateConcern::Runtime, &slug)?
            .is_some()
    {
        // The keyed reader skips unusable records. An occupied canonical slot
        // with unverifiable contents cannot establish an unmanaged route.
        return Ok(false);
    }

    // Legacy prepare can adopt an external route under the discovered/native
    // ID or the bare CLI persona instead of the canonical hosted slot.
    let legacy_id = format!("{vendor}-{thread_id}");
    for id in [thread_id, legacy_id.as_str(), persona] {
        // Routes may use opaque IDs longer than a persisted State slug.
        if validate_slug(&lifecycle::hosted_session_slug(id)).is_ok()
            && lifecycle::get_hosted_session_record(store, id)?.is_some_and(|record| {
                record.persona == persona
                    && record.vendor == vendor
                    && (record.hosted || record.status == STATUS_DECOMMISSIONING)
                    && lifecycle::is_live_hosted(&record)
            })
        {
            return Ok(false);
        }
    }
    Ok(true)
}

pub(crate) fn admit_control(state: &HubState) -> Result<WorkspaceControlGuard, Refusal> {
    workspace_journal::admit_control(state).map_err(Refusal::from_admission_error)
}

struct HostedInterrupt {
    binding: fl_core::AdapterIdentityBinding,
    stream: fl_host_proto::StreamId,
}

impl HostedInterrupt {
    fn current(&self, owns: impl FnOnce(&fl_host_proto::StreamId, &str) -> bool) -> bool {
        self.binding.pid_birth.is_some_and(|(pid, birth)| {
            fl_wire::identity::proc_start_time_ticks(pid) == Some(birth)
        }) && owns(&self.stream, &self.binding.agent_id)
    }
}

/// Interrupt only the launch that owns the selected native registration. Keep
/// the lifecycle fence and both route writer locks through acknowledgement.
/// Release the Store before taking the route locks, as for prompt submission.
pub(crate) fn interrupt(
    state: &HubState,
    observed: &RouteEntry,
    thread: &str,
) -> Result<&'static str, LifecycleError> {
    use fl_wire::dispatcher::{plan_interrupt, run_interrupt_checked};
    let invalid =
        || LifecycleError::Conflict("native interrupt target is unverified or changed".into());
    let route = &observed.route;
    if !observed.explicit
        || !route
            .codex_binding()
            .is_some_and(|binding| binding.raw_thread_id() == thread)
    {
        return Err(invalid());
    }
    let env = api::lifecycle_env(state);
    lifecycle::with_lifecycle_fence(&env, &observed.persona, "interrupt", |env| {
        let hosted = {
            let store = state.open_store().map_err(|_| invalid())?;
            if !lifecycle_authorizes(&store, observed, thread)? {
                return Err(invalid());
            }
            if let Some((id, generation)) = observed.registered_hosted_launch(&observed.persona) {
                let record = lifecycle::get_hosted_session_record(&*store, id)?
                    .filter(|record| record.hydration_generation.as_deref() == Some(generation))
                    .ok_or_else(invalid)?;
                let recovery = lifecycle::load_hosted_respawn_state(&*store, id)?;
                let stream = recovery
                    .exit_evidence
                    .bound_stream(&record)
                    .filter(|stream| {
                        record.runtime_spawned
                            && record.host_session_id.as_deref() == Some(stream.session.as_str())
                    })
                    .ok_or_else(invalid)?;
                let birth = record.pid.zip(record.pid_start_time).ok_or_else(invalid)?;
                Some(HostedInterrupt {
                    stream: stream.clone(),
                    binding: fl_core::AdapterIdentityBinding::new(
                        id,
                        record.restart_count.into(),
                        stream.session.as_str(),
                        Some(birth),
                    )
                    .with_vendor_session_id(thread),
                })
            } else {
                None
            }
        };
        let _registration = lock_queue_registration(state.route_files(), thread, observed)
            .map_err(|error| match error {
                Refusal::ProtocolConflict(error) => error,
                _ => invalid(),
            })?;
        let tombstones = fl_wire::identity::checked_decommissioned_session_ids(env.home_override)
            .map_err(|_| invalid())?;
        if tombstones
            .iter()
            .any(|id| thread_key(id) == thread_key(thread))
        {
            return Err(invalid());
        }
        let plan = plan_interrupt(route, None).map_err(LifecycleError::Conflict)?;
        if !env.spawn_runtime {
            return Ok(crate::session_actions::METHOD_NOOP_TEST);
        }
        run_interrupt_checked(
            &plan,
            hosted.as_ref().map(|target| &target.binding),
            env.home_override,
            || {
                hosted.as_ref().is_none_or(|target| {
                    target.current(|stream, owner| {
                        env.runtime.owns_writable_host_stream(stream, owner)
                    })
                })
            },
        )
        .map_err(LifecycleError::Conflict)?;
        Ok(plan.method())
    })
}

pub(crate) fn dispatch(
    state: &HubState,
    observed: &RouteEntry,
    route: &VendorRoute,
    body: &str,
    intent: OperatorPromptIntent,
) -> Result<Delivery, DispatchError> {
    let env = api::lifecycle_env(state);
    lifecycle::with_lifecycle_fence(&env, &observed.persona, "codex-operator-prompt", |_| {
        Ok(dispatch_current(state, observed, route, body, intent))
    })
    .map_err(lifecycle_refusal)?
}

fn lifecycle_refusal(error: LifecycleError) -> DispatchError {
    DispatchError::Refused(match error {
        LifecycleError::Conflict(_) => Refusal::RouteBusy,
        error @ LifecycleError::ProtocolConflict { .. } => Refusal::ProtocolConflict(error),
        _ => Refusal::Route,
    })
}

#[cfg(test)]
thread_local! {
    pub(crate) static AFTER_DISPATCH_LIFECYCLE: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
        std::cell::RefCell::new(None);
}

fn dispatch_current(
    state: &HubState,
    observed: &RouteEntry,
    route: &VendorRoute,
    body: &str,
    intent: OperatorPromptIntent,
) -> Result<Delivery, DispatchError> {
    let refuse = DispatchError::Refused;
    let binding = route
        .codex_binding()
        .ok_or_else(|| refuse(Refusal::Route))?;
    let thread_id = binding.raw_thread_id();
    if !exact_id(thread_id) {
        return Err(refuse(Refusal::Route));
    }
    // The lifecycle fence spans the exact reread and send. Release the Hub
    // Store lock and any embedded Store before taking the writer locks.
    let owner = match AuthorizedOwner::authorize(
        state,
        |store| verify_lifecycle(store, observed, thread_id),
        lifecycle_refusal,
        |_| refuse(Refusal::Unavailable),
    ) {
        // Independent route evidence can still diagnose a stale registration.
        result @ (Ok(_) | Err(DispatchError::Refused(Refusal::Unavailable))) => result,
        Err(error) => return Err(error),
    };
    let files = state.route_files();
    let primary = files.primary();
    let fallback = files.durable_fallback(&primary);
    // Serialize registration changes with the native dispatch. A missing primary
    // may become authoritative even when an exact legacy row is currently readable.
    let (_route_locks, table) = RouteTable::lock_dispatch_snapshot(
        &primary,
        fallback.as_deref(),
        Instant::now() + Duration::from_secs(2),
    )
    .map_err(|error| {
        refuse(match error.kind() {
            io::ErrorKind::TimedOut if owner.is_ok() => Refusal::RouteBusy,
            io::ErrorKind::TimedOut => Refusal::Unavailable,
            _ => Refusal::Route,
        })
    })?;
    api::ensure_known_prompt_route_protocol(&table, &observed.persona)
        .map_err(Refusal::ProtocolConflict)
        .map_err(refuse)?;
    let current = exact_entry(&table, thread_id)
        .map_err(refuse)?
        .filter(|current| current.route == *route)
        .filter(|current| {
            observed.persona == current.persona && observed.same_registration_identity(current)
        })
        .ok_or_else(|| refuse(Refusal::Route))?;
    let tombstones = fl_wire::identity::checked_decommissioned_session_ids(files.home_override)
        .map_err(|_| refuse(Refusal::Route))?;
    let key = thread_key(thread_id);
    if tombstones.iter().any(|id| thread_key(id) == key) {
        return Err(refuse(Refusal::Route));
    }
    let owner = owner?;
    #[cfg(test)]
    if let Some(hook) = AFTER_DISPATCH_LIFECYCLE.with_borrow_mut(Option::take) {
        hook();
    }
    let journal = owner
        .open_journal()
        .map_err(Refusal::from_admission_error)
        .map_err(refuse)?;
    if ferrohost_codex_terminal::delivery::is_compact_command(body) {
        owner.recheck().map_err(|_| refuse(Refusal::Unavailable))?;
        // Native compaction is a control operation. It neither creates nor
        // settles an unresolved prompt delivery.
        let _workspace = journal.into_control_guard();
        return push_exact_codex_operator_prompt(binding, body, intent, None)
            .map_err(|error| DispatchError::Control(error.into()));
    }
    // Only opaque registration identity is persisted. Route paths stay in memory.
    let metadata = serde_json::to_vec(&(
        &current.persona,
        current.explicit,
        &current.hosted_id,
        &current.hydration_generation,
        &current.external_rebind_from,
    ))
    .map_err(|_| refuse(Refusal::Route))?;
    let registration_id = format!("{:x}", Sha256::digest(metadata));
    let unavailable = |_| refuse(Refusal::Unavailable);
    let staged = journal.stage(thread_id, registration_id).map_err(|error| {
        refuse(match error {
            StageError::Pending => Refusal::Pending,
            StageError::Unavailable => Refusal::Unavailable,
        })
    })?;
    if owner.recheck().is_err() {
        // The adapter has not seen this attempt. Settle it under the journal lock.
        journal.settle(&staged).map_err(unavailable)?;
        return Err(refuse(Refusal::Unavailable));
    }
    // Keep this directory binding but let other threads use it during the RPC.
    journal.unlock_attempts().map_err(unavailable)?;

    let result = push_exact_codex_operator_prompt(binding, body, intent, Some(staged.attempt_id))
        .map_err(OperatorPromptError::from);
    if can_settle(&result) && journal.settle_after_dispatch(&staged).is_err() {
        // Preserve the vendor receipt independently of journal cleanup.
        // Another submission will still see the unresolved durable claim.
        eprintln!(
            "hub: unable to settle Codex direct intent {}",
            staged.attempt_id
        );
    }
    result.map_err(|error| {
        DispatchError::Delivery(match error {
            OperatorPromptError::Push(_) => OperatorPromptError::CodexQueueUnconfirmed(
                "Codex delivery is unconfirmed. Check the session before resending.".into(),
            ),
            typed => typed,
        })
    })
}

fn can_settle(result: &Result<Delivery, OperatorPromptError>) -> bool {
    matches!(
        result,
        Ok((
            OperatorPromptOutcome::VendorQueued | OperatorPromptOutcome::AppServerAccepted { .. },
            _
        )) | Err(OperatorPromptError::CodexQueueNotSpawned { .. }
            | OperatorPromptError::CodexSteerNotLoaded { .. }
            | OperatorPromptError::Steer(CodexSteerError::Refused { .. }))
    )
}

#[cfg(all(test, target_os = "linux"))]
mod interrupt_tests {
    use super::*;
    use fl_host_proto::{HostInstance, SessionEpoch, SessionId, StreamId};

    #[test]
    fn interrupt_requires_the_original_writable_stream_even_with_a_live_pid() {
        let pid = std::process::id();
        let birth = fl_wire::identity::proc_start_time_ticks(pid).unwrap();
        let stream = StreamId {
            host: HostInstance::new([3; 16]),
            session: SessionId::new("Ada").unwrap(),
            epoch: SessionEpoch(4),
        };
        let mut selected = HostedInterrupt {
            binding: fl_core::AdapterIdentityBinding::new("owner", 1, "Ada", Some((pid, birth))),
            stream: stream.clone(),
        };
        let mut writes = 0;
        for live in [
            StreamId {
                epoch: SessionEpoch(5),
                ..stream.clone()
            },
            StreamId {
                host: HostInstance::new([4; 16]),
                ..stream.clone()
            },
        ] {
            if selected.current(|requested, owner| requested == &live && owner == "owner") {
                writes += 1;
            }
        }
        assert_eq!(writes, 0);
        assert!(selected.current(|requested, owner| requested == &stream && owner == "owner"));
        selected.binding.pid_birth = None;
        assert!(!selected.current(|_, _| true));
        selected.binding.pid_birth = Some((pid, birth + 1));
        assert!(!selected.current(|_, _| true));
    }
}
