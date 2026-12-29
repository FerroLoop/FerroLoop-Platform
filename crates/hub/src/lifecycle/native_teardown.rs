//! Native teardown operates on a single recorded launch, including across Prepare and retries.
use super::*;

pub(crate) fn ensure_teardown_selection<S: StateStore>(
    store: &S,
    selected: &SessionTarget,
    current: &SessionTarget,
) -> Result<(), LifecycleError> {
    let changed = || LifecycleError::Conflict("the selected launch changed before teardown".into());
    if selected.session_id != current.session_id {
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
    stream: Option<fl_host_proto::StreamId>,
}

impl NativeTeardown {
    pub(super) fn preflight<S: StateStore>(
        store: &S,
        env: &LifecycleEnv<'_>,
        record: &mut HostedSessionRecord,
        runtime_owner_id: &str,
        all_hosted: &[HostedSessionRecord],
        shared: bool,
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
        if shared || unrelated_alias || (record.runtime_spawned && stream.is_none()) {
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
        };
        plan.check(env.runtime)?;
        Ok(plan)
    }

    pub(super) fn verify_routes(
        &self,
        record: &HostedSessionRecord,
        files: &[LockedRouteFile],
    ) -> Result<(), LifecycleError> {
        for entry in files
            .iter()
            .filter_map(|file| file.table.get(&record.persona))
        {
            if !entry.route.matches_hosted_vendor(&record.vendor) {
                continue;
            }
            let owner_changed = entry
                .hosted_id
                .as_deref()
                .is_some_and(|id| id != self.hosted_id)
                || entry
                    .hydration_generation
                    .as_deref()
                    .is_some_and(|generation| {
                        Some(generation) != record.hydration_generation.as_deref()
                    });
            let conversation_changed = record
                .vendor_session_id
                .as_deref()
                .zip(entry.route.session_identity())
                .is_some_and(|(expected, (_, actual))| expected != actual);
            let unbound_route = self.stream.is_some()
                && record.vendor_session_id.is_none()
                && entry.route.session_identity().is_some()
                && entry.registered_hosted_launch(&record.persona).is_none();
            if owner_changed || conversation_changed || unbound_route {
                return Err(LifecycleError::Conflict(
                    "the saved route belongs to a different launch; keep it and retry teardown"
                        .into(),
                ));
            }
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
        owner: Option<&HostedSessionRecord>,
        native_id: Option<&str>,
        by: &str,
    ) -> Result<bool, LifecycleError> {
        let running = self.check(runtime)?;
        // A timeout can arrive after Host accepted the stop. Keep the exact binding
        // and inhibit automatic restart until an operator can retry cleanup.
        if let Some(owner) = owner.filter(|owner| !is_decommissioned(owner)) {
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
