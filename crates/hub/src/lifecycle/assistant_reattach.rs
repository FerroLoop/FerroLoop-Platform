//! Repeated requests for an existing native assistant must never start a second
//! conversation. A Wire registration can arrive after Hub records the Host launch.

use super::*;
use fl_wire::vendor_adapter::assistant_route_verifier;

pub(super) fn native(env: &LifecycleEnv<'_>, vendor: &str, role: &str) -> bool {
    role == "assistant"
        && env.runtime.separate_vendor_units()
        && assistant_route_verifier(vendor).is_some()
}

/// A CLI which exited before startup can still use normal launch backoff.
/// Once a native ID or startup has been observed, a fresh launch would lose work.
pub(super) fn needs_recovery(
    env: &LifecycleEnv<'_>,
    record: &HostedSessionRecord,
    state: &HostedRespawnState,
) -> Result<bool, LifecycleError> {
    if !record.hosted
        || is_decommissioned(record)
        || assistant_route_verifier(&record.vendor).is_none()
        || record.role != "assistant"
        || (!env.runtime.separate_vendor_units()
            && record.vendor_session_id.is_none()
            && state.exit_evidence.is_empty())
    {
        return Ok(false);
    }
    let target = hosted_tmux_target(&record.vendor, &record.persona);
    if record.vendor_session_id.is_some()
        || record.hydration_status == HydrationStatus::Confirmed
        || record.hydration_dispatched
        || (record.status == STATUS_RUNNING && record.runtime_spawned)
        || (env.spawn_runtime && env.runtime.exists(env.runtime.unit(&target)))
    {
        return Ok(true);
    }
    let primary = env.route_files().primary();
    let table = RouteTable::load_for_dispatch(Some(&primary))
        .map_err(|err| route_file_error("read", &primary, err))?;
    session_protocol_compat::ensure_known_saved_route_protocol(&table, &record.persona)?;
    let Some(entry) = table
        .get(&record.persona)
        .filter(|entry| entry.hosted_id.as_deref() == Some(&record.session_id))
    else {
        return Ok(false);
    };
    // A recast leaves the predecessor registration in place until its successor
    // registers. Only exact, ordered generation evidence rules out this launch.
    let earlier = entry
        .registered_hosted_launch(&record.persona)
        .zip(record.hydration_generation.as_deref())
        .is_some_and(|((_, registered), current)| {
            is_valid_hydration_generation(registered)
                && is_valid_hydration_generation(current)
                && registered < current
        });
    Ok(!earlier)
}

/// A name lookup alone cannot distinguish vacancy from an unavailable Host.
/// Keep native-only admission through spawn, even if the inventory changes.
pub(super) fn require_vacancy(
    env: &LifecycleEnv<'_>,
    target: &str,
    will_spawn: bool,
) -> Result<(), LifecycleError> {
    if !will_spawn
        || env.runtime.preflight_implicit_spawn(target)? != NativeSpawnAdmission::NativeVacant
    {
        return Err(LifecycleError::Conflict(
            "Assistant reassignment requires a vacant native Host slot".into(),
        ));
    }
    Ok(())
}

/// A refused launch never falls back to the previous assignment's route, even
/// if its still-valid registration is the only one saved for this persona.
pub(super) fn verify_recast<S: StateStore>(
    store: &S,
    env: &LifecycleEnv<'_>,
    record: &mut HostedSessionRecord,
    state: &HostedRespawnState,
    survived: bool,
    by: &str,
) -> Result<(), LifecycleError> {
    if survived
        && state
            .exit_evidence
            .bound_stream(record)
            .is_some_and(|stream| {
                Some(stream.session.as_str()) == record.host_session_id.as_deref()
                    && env
                        .runtime
                        .owns_writable_host_stream(stream, &record.session_id)
            })
    {
        return Ok(());
    }
    // A surviving CLI may already have received guidance in argv. Preserve that
    // uncertainty so the next request cannot replay it.
    record.runtime_spawned = survived;
    record.hydration_dispatched = survived;
    record.hydration_status = HydrationOutcome::from_launch(survived).status;
    if !survived {
        record.status = STATUS_STOPPED.into();
        record.stop_reason = Some(STOP_REASON_RUNTIME_GONE.into());
    }
    record.updated_at_ms = now_ms();
    persist_hosted_session(store, record, by)?;
    Err(LifecycleError::Conflict(
        "Assistant reassignment did not acquire a verified writable Host stream. Check the new launch before retrying".into(),
    ))
}

pub(super) fn hold() -> LifecycleError {
    LifecycleError::Conflict(
        "cannot verify the original writable assistant launch and registration. Recover the original session or explicitly decommission it before a fresh start".into(),
    )
}

/// A repeat spin-up cannot apply different settings to an already running CLI.
pub(super) fn check_request(
    record: &HostedSessionRecord,
    request: &ValidSpinUp,
) -> Result<(), LifecycleError> {
    if !request.hosted
        || request.persona != record.persona
        || request.vendor != record.vendor
        || !request.project.eq_ignore_ascii_case(&record.project)
        || request.role != record.role
        || request.cwd != record.cwd
        || request.node_id != record.node_id
        || request.model != record.model
        || request.thinking_level != record.thinking_level
        || request.context_window != record.context_window
        || request.permission != record.launch_permission()
    {
        return Err(LifecycleError::Conflict(
            "the requested settings differ from the existing assistant launch".into(),
        ));
    }
    Ok(())
}

/// Called under the persona fence, after any Store reopen. Keep the authoritative
/// registration stable through the ownership check and publication. A stopped
/// launch lacks proof that a new CLI would connect to the original daemon.
pub(super) fn reattach<S: StateStore + AgentRegistry>(
    store: &S,
    env: &LifecycleEnv<'_>,
    record: &HostedSessionRecord,
    state: &HostedRespawnState,
    by: &str,
    restart: bool,
) -> Result<HostedSessionRecord, LifecycleError> {
    let session_id = &record.session_id;
    let generation = record
        .hydration_generation
        .as_deref()
        .filter(|g| is_valid_hydration_generation(g))
        .ok_or_else(hold)?;
    let stream = state.exit_evidence.bound_stream(record).ok_or_else(hold)?;
    let target = hosted_tmux_target(&record.vendor, &record.persona);
    if !env.spawn_runtime
        || record.status != STATUS_RUNNING
        || !record.runtime_spawned
        || *session_id != format!("{}:{}", record.vendor, record.persona)
        || record.tmux_target.as_deref() != Some(&target)
        || record.host_session_id.as_deref() != Some(stream.session.as_str())
        || exact_host_unit(&target, session_id).as_ref() != Some(&stream.session)
    {
        return Err(hold());
    }

    let files = env.route_files();
    let primary = files.primary();
    let (_locks, table) = RouteTable::lock_dispatch_snapshot(
        &primary,
        files.durable_fallback(&primary).as_deref(),
        Instant::now() + Duration::from_secs(2),
    )
    .map_err(|err| LifecycleError::Store(err.to_string()))?;
    session_protocol_compat::ensure_known_saved_route_protocol(&table, &record.persona)?;
    let entry = table.get(&record.persona).ok_or_else(hold)?;
    let verify = assistant_route_verifier(&record.vendor).ok_or_else(hold)?;
    let native_id = verify(&entry.route, record.cwd.as_deref().map(Path::new)).ok_or_else(hold)?;
    if entry.registered_hosted_launch(&record.persona) != Some((session_id, generation))
        || record
            .vendor_session_id
            .as_deref()
            .is_some_and(|id| id != native_id)
        || record
            .tombstone_ids
            .iter()
            .any(|id| id.eq_ignore_ascii_case(native_id))
        || !env.runtime.owns_writable_host_stream(stream, session_id)
    {
        return Err(hold());
    }
    let agent = store.agent_by_name(&record.persona)?.ok_or_else(hold)?;
    if agent.status != AgentStatus::Active
        || agent.name_key != record.persona
        || agent.role != AgentRole::Assistant
        || !agent.project.eq_ignore_ascii_case(&record.project)
        || get_hosted_session_by_id(store, session_id)?.as_ref() != Some(record)
        || load_hosted_respawn_state(store, session_id)?
            .exit_evidence
            .bound_stream(record)
            != Some(stream)
    {
        return Err(hold());
    }

    let mut current = record.clone();
    current.vendor_session_id = Some(native_id.into());
    if restart {
        current.restart_count += 1;
    }
    current.updated_at_ms = now_ms();
    persist_hosted_session(store, &current, by)?;
    with_dead_streaks(|streaks| {
        streaks.remove(&(env.home_override.map(Path::to_path_buf), session_id.clone()));
    });
    Ok(current)
}
