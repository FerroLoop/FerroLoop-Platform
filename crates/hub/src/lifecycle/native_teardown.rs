//! Native teardown operates on a single recorded launch, including across Prepare and retries.
use super::*;
use fl_host_proto::StreamId;
use fl_wire::identity::RouteEntry;

/// Capture the exact launch, including a canonical slot selected through a
/// matching adopted record. Prepared launches are never eligible for hydration.
pub(super) fn selected_stream<S: StateStore>(
    store: &S,
    record: &HostedSessionRecord,
) -> Result<Option<StreamId>, LifecycleError> {
    let slot = format!("{}:{}", record.vendor, record.persona);
    let alias_owner = if !record.runtime_spawned && slot != record.session_id {
        get_hosted_session_record(store, &slot)?.filter(|owner| {
            owner.runtime_spawned && is_live_hosted(owner) && is_same_vendor_sibling(record, owner)
        })
    } else {
        None
    };
    let owner = alias_owner.as_ref().unwrap_or(record);
    // Candidate selection also serves explicit cleanup of malformed recovery
    // state. Preflight still requires valid evidence before stopping any child.
    let state = load_hosted_respawn_state_policy(store, &owner.session_id, true)?;
    Ok(state.exit_evidence.teardown_stream(owner).cloned())
}

pub(crate) fn ensure_teardown_selection<S: StateStore>(
    store: &S,
    selected: &SessionTarget,
    current: &SessionTarget,
) -> Result<(), LifecycleError> {
    let changed = || LifecycleError::Conflict("the selected launch changed before teardown".into());
    if selected.session_id != current.session_id
        || selected.selected_stream != current.selected_stream
    {
        return Err(changed());
    }
    match (&selected.hosted, &current.hosted) {
        (None, None) => Ok(()),
        (Some(previous), Some(now))
            if previous.vendor == now.vendor
                && previous.vendor_session_id == now.vendor_session_id
                && previous.created_at_ms == now.created_at_ms =>
        {
            if is_decommissioned(now)
                || (previous.hydration_generation == now.hydration_generation
                    && previous.decommission_prepared_at_ms == now.decommission_prepared_at_ms)
            {
                return Ok(());
            }
            let state = load_hosted_respawn_state(store, &now.session_id)?;
            if previous.hydration_generation.is_some()
                && previous.hydration_generation.as_deref()
                    == state.exit_evidence.prepared_generation(now)
            {
                return Ok(());
            }
            Err(changed())
        }
        _ => Err(changed()),
    }
}

/// A reusable Host slot is not an identity. A previous stop might already have
/// succeeded, but a missing epoch alone cannot prove that the slot is vacant.
pub(super) struct NativeTeardown {
    host: fl_host_proto::HostInstance,
    hosted_id: String,
    stream: Option<StreamId>,
    generation: Option<String>,
}

impl NativeTeardown {
    pub(super) fn preflight<S: StateStore>(
        store: &S,
        env: &LifecycleEnv<'_>,
        record: &mut HostedSessionRecord,
        runtime_owner_id: &str,
        all_hosted: &[HostedSessionRecord],
        shared: bool,
        selected: Option<&StreamId>,
    ) -> Result<Self, LifecycleError> {
        let owner = all_hosted
            .iter()
            .find(|r| r.session_id == runtime_owner_id)
            .unwrap_or(record);
        let mut binding = owner.clone();
        let state = load_hosted_respawn_state(store, runtime_owner_id)?;
        if let Some(generation) = state.exit_evidence.prepared_generation(owner) {
            binding.hydration_generation = Some(generation.into());
            if runtime_owner_id == record.session_id {
                // This local copy also selects the original Wire registration and startup binding.
                record.hydration_generation = binding.hydration_generation.clone();
            }
        }
        let stream = state.exit_evidence.bound_stream(&binding).cloned();
        let unrelated_alias = runtime_owner_id != record.session_id
            && binding.vendor_session_id.as_deref().is_none_or(|id| {
                id != record.session_id && record.vendor_session_id.as_deref() != Some(id)
            });
        if shared
            || unrelated_alias
            || stream.as_ref() != selected
            || (record.runtime_spawned && stream.is_none())
        {
            return Err(LifecycleError::Conflict(format!(
                "cannot identify a unique Host launch for `{runtime_owner_id}`; inspect the session before teardown"
            )));
        }
        // An unmanaged native conversation may be retired only with a vacant
        // vendor slot. Its conversation ID never authorizes stopping a child.
        let slot_owner = format!("{}:{}", record.vendor, record.persona);
        let target = hosted_tmux_target(&record.vendor, &record.persona);
        let slot = exact_host_unit(&target, &slot_owner);
        if slot.is_none()
            || binding
                .host_session_id
                .as_deref()
                .is_some_and(|id| slot.as_ref().map(|s| s.as_str()) != Some(id))
            || stream.as_ref().is_some_and(|s| {
                slot_owner != runtime_owner_id || Some(&s.session) != slot.as_ref()
            })
        {
            return Err(LifecycleError::Conflict(
                "the Host launch belongs to a different session".into(),
            ));
        }
        let host = env.runtime.native_host_instance().ok_or_else(|| {
            LifecycleError::Conflict("cannot confirm native Host inventory; retry teardown".into())
        })?;
        let plan = NativeTeardown {
            host,
            hosted_id: slot_owner,
            stream,
            generation: binding.hydration_generation,
        };
        plan.check(env.runtime)?;
        Ok(plan)
    }

    // The native ID alone may also be registered by an unrelated persona.
    // Use this same scope for verification, history capture and removal.
    pub(super) fn route_for_persona(
        record: &HostedSessionRecord,
        key: &str,
        entry: &RouteEntry,
    ) -> bool {
        key.eq_ignore_ascii_case(&record.persona)
            && entry.persona.eq_ignore_ascii_case(&record.persona)
            && entry.route.matches_hosted_vendor(&record.vendor)
    }

    // While another conversation keeps the persona, only this exact registration
    // can identify a launch whose native ID has not yet reached the hosted record.
    pub(super) fn owns_registration(&self, persona: &str, entry: &RouteEntry) -> bool {
        self.stream.is_some()
            && entry
                .registered_hosted_launch(persona)
                .is_some_and(|(owner, generation)| {
                    owner == self.hosted_id && Some(generation) == self.generation.as_deref()
                })
    }

    pub(super) fn verify_routes(
        &self,
        record: &HostedSessionRecord,
        files: &[LockedRouteFile],
        route_ids: &[&str],
    ) -> Result<(), LifecycleError> {
        let entries = || files.iter().flat_map(|file| &file.table.entries);
        let mut conversation = record_native_id(record);
        for (key, entry) in entries() {
            if !Self::route_for_persona(record, key, entry) {
                continue;
            }
            let owner_changed = entry
                .hosted_id
                .as_deref()
                .is_some_and(|id| id != self.hosted_id)
                || entry
                    .hydration_generation
                    .as_deref()
                    .is_some_and(|generation| Some(generation) != self.generation.as_deref());
            let route_id = entry.route.session_identity().map(|(_, id)| id);
            let conversation_changed = conversation
                .zip(route_id)
                .is_some_and(|(expected, actual)| expected != actual);
            conversation = conversation.or(route_id);
            let unbound_route = self.stream.is_some()
                && record_native_id(record).is_none()
                && route_id.is_some()
                && !self.owns_registration(&record.persona, entry);
            if owner_changed || conversation_changed || unbound_route {
                return Err(LifecycleError::Conflict(
                    "the saved route belongs to a different launch; keep it and retry teardown"
                        .into(),
                ));
            }
        }
        // Both Hub and Wire tombstones apply to a native ID across all personas.
        // Leaving a foreign row in the file would still hide it on the next scan.
        if entries().any(|(key, entry)| {
            !Self::route_for_persona(record, key, entry)
                && entry.route.session_identity().is_some_and(|(_, id)| {
                    is_native_session_id(id)
                        && (Some(id) == conversation
                            || route_ids
                                .iter()
                                .any(|alias| entry.route.matches_session_id(alias)))
                })
        }) {
            return Err(LifecycleError::Conflict(
                "another route shares the selected conversation; keep both routes and retry teardown".into()
            ));
        }
        Ok(())
    }

    fn check(&self, runtime: &dyn SessionRuntime) -> Result<bool, LifecycleError> {
        let refusal = || {
            LifecycleError::Conflict(format!(
                "cannot confirm the exact Host launch for `{}`; inspect the session and retry teardown",
                self.hosted_id
            ))
        };
        if self.stream.as_ref().is_some_and(|s| s.host != self.host) {
            return Err(refusal());
        }
        if runtime
            .stop_transfer_stream(Some(&self.host), None, &self.hosted_id)
            .is_ok()
        {
            return Ok(false);
        }
        let stream = self.stream.as_ref().ok_or_else(refusal)?;
        if !runtime.owns_writable_host_stream(stream, &self.hosted_id) {
            return Err(refusal());
        }
        Ok(true)
    }

    pub(super) fn stop<S: StateStore>(
        &self,
        runtime: &dyn SessionRuntime,
        store: &S,
        owner: &HostedSessionRecord,
        native_id: Option<&str>,
        by: &str,
    ) -> Result<bool, LifecycleError> {
        let running = self.check(runtime)?;
        // A timeout can arrive after Host accepted the stop. Keep the exact binding
        // and inhibit automatic restart until an operator can retry cleanup.
        if !is_decommissioned(owner) {
            let mut pending = owner.clone();
            pending.status = STATUS_DECOMMISSIONING.into();
            if let Some(id) = native_id {
                pending.vendor_session_id = Some(id.into());
            }
            if pending.status != owner.status
                || pending.vendor_session_id != owner.vendor_session_id
            {
                pending.updated_at_ms = now_ms();
                persist_hosted_session(store, &pending, by)?;
            }
        }
        if !running {
            // Revalidate after the durable write, while registration is still locked.
            runtime.stop_transfer_stream(Some(&self.host), None, &self.hosted_id)?;
            return Ok(false);
        }
        let stream = self.stream.as_ref().expect("verified writable stream");
        runtime.stop_transfer_stream(Some(&stream.host), Some(stream), &self.hosted_id)?;
        // An earlier epoch can disappear while its successor takes the slot.
        runtime.stop_transfer_stream(Some(&stream.host), None, &self.hosted_id)?;
        Ok(true)
    }
}
