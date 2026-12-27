//! Agent registry and state store.

use std::collections::BTreeMap;
use std::path::Path;

use super::FerroStore;
use super::doc::{
    self, AGENT_BY_NAME, AGENT_EVENT_IDS, AGENT_EVENTS, AGENTS, AREAS, NEXT_AGENT_EVENT,
    NEXT_STATE_REV, PROJECTS, STATE_CONFLICTS, STATE_ENTRIES, STATE_KEYS, STATE_REVISION_IDS,
    STATE_REVISIONS, STATE_SYNC_CURSORS,
};
use crate::director::{
    DirectorChange, DirectorEdit, DirectorEditError, PROJECT_AREA_RECEIPT_SLUG,
    ProjectAreaBindings, ProjectAreaEdit, ProjectAreaOperation, ProjectAreaResolution,
    RepositoryBindingSnapshot, effective_area_events,
};
use crate::state::retire_memory_if_current;
use crate::{FORMAT_WITH_AREA_DELETE, FORMAT_WITH_AREA_PARENT, FORMAT_WITH_STATE, decode, mint};
use fl_core::agent::{
    AgentRecord, AgentRegistrationPolicy, AgentRole, AgentStatus, AreaRecord, RegisterAgentArgs,
    RegistryEvent, RegistryEventKind, validate_agent_identity,
};
use fl_core::at::At;
use fl_core::authority::pr_target::{REPOSITORY_BINDINGS_SLUG, RepositoryBindings};
use fl_core::authority::{
    AuthorityAudit, DIRECTOR_SETTING_SLUG, authority_audit_args, authority_runtime_args,
    director_setting_from_entry,
};
use fl_core::ids::{AgentId, Kind, RevisionId, StateId};
use fl_core::iri::Iri;
use fl_core::state::{
    MemoryLifecycle, MergeMode, RuntimeEntry, SensitivityPatch, StateConcern, StateConflict,
    StateEntry, StatePayload, StateRevision, StateScope, StateSyncCursor, UpsertStateArgs,
    compute_append_merge, compute_last_writer_merge, is_ancestor_in_dag,
    lowest_common_ancestor_in_dag, sorted_parents, validate_slug,
};
use fl_core::store::{
    AgentRegistry, RegistryImportDeferrals, RegistryImportReport, StateStore, StoreError,
    check_state_revision_key, check_state_revision_relocation_source,
};

fn append_registry_event(txn: &mut super::Txn, ev: &RegistryEvent) -> Result<u64, StoreError> {
    let seq = doc::bump_meta(txn, NEXT_AGENT_EVENT)?;
    doc::put_json(txn, AGENT_EVENTS, &doc::key_u64(seq), ev)?;
    doc::put_json(txn, AGENT_EVENT_IDS, ev.event_id.as_str(), &seq)?;
    Ok(seq)
}

fn area_events_in(
    txn: &super::Txn,
    areas: &[AreaRecord],
) -> Result<BTreeMap<String, Iri>, StoreError> {
    let events = doc::scan_u64::<RegistryEvent>(txn, AGENT_EVENTS)?;
    effective_area_events(areas, events.into_iter().rev().map(|(_, event)| Ok(event)))
}

fn append_state_revision(
    txn: &mut super::Txn,
    rev: &StateRevision,
    importing: bool,
) -> Result<u64, StoreError> {
    let seq = doc::bump_meta(txn, NEXT_STATE_REV)?;
    // An unrelated revision can occupy this numeric slot under a legacy key.
    if importing && doc::import_slot_occupied(txn, seq, None)? {
        return Err(StoreError::InvalidState(format!(
            "State revision sequence `{seq}` is already occupied"
        )));
    }
    doc::put_json(txn, STATE_REVISIONS, &doc::key_u64(seq), rev)?;
    doc::put_json(txn, STATE_REVISION_IDS, rev.revision_id.as_str(), &seq)?;
    Ok(seq)
}

pub(super) fn state_key(
    scope: &StateScope,
    concern: StateConcern,
    slug: &str,
) -> Result<String, StoreError> {
    let slug = validate_slug(slug).map_err(|err| StoreError::InvalidState(err.to_string()))?;
    Ok(doc::triple(&scope.as_wire(), concern.as_wire(), &slug))
}

pub(super) fn state_by_key(
    txn: &super::Txn,
    label: &str,
    key: &str,
) -> Result<Option<StateEntry>, StoreError> {
    let Some(id_str) = doc::get_json::<String>(txn, STATE_KEYS, key)? else {
        return Ok(None);
    };
    let id_iri = Iri::parse(&id_str).map_err(decode)?;
    let (target, kind) = doc::locate(txn, label, &id_iri)?;
    if kind != Kind::State {
        return Ok(None);
    }
    doc::get_json(txn, STATE_ENTRIES, target.as_str())
}

fn revision_at(txn: &super::Txn, rev_id: &RevisionId) -> Result<StateRevision, StoreError> {
    let Some(seq) = doc::get_json::<u64>(txn, STATE_REVISION_IDS, rev_id.as_str())? else {
        return Err(StoreError::InvalidState(format!(
            "unknown revision `{rev_id}`"
        )));
    };
    doc::get_json(txn, STATE_REVISIONS, &doc::key_u64(seq))?
        .ok_or_else(|| decode("state_revision_ids points to missing sequence"))
}

fn apply_imported_state_revision(
    txn: &mut super::Txn,
    label: &str,
    mut rev: StateRevision,
    merge_at: At,
) -> Result<(), StoreError> {
    rev.payload
        .validate(&rev.entry_id)
        .map_err(|err| StoreError::InvalidState(err.to_string()))?;

    for parent in &rev.parent_revisions {
        if doc::get_json::<u64>(txn, STATE_REVISION_IDS, parent.as_str())?.is_none() {
            return Err(StoreError::InvalidState(format!(
                "revision `{}` references unknown parent `{}`",
                rev.revision_id, parent
            )));
        }
    }

    if let StatePayload::Memory(ref memory) = rev.payload
        && let Some(ref target_id) = memory.superseded_by
    {
        let resolved_target = doc::resolve_iri(txn, label, target_id.iri())?;
        match doc::get_json::<StateEntry>(txn, STATE_ENTRIES, resolved_target.as_str())? {
            Some(target) if target.concern == StateConcern::Memory => {}
            _ => {
                return Err(StoreError::InvalidState(format!(
                    "superseded_by target `{target_id}` does not exist as a Memory entry"
                )));
            }
        }
    }

    let resolved_entry_id = StateId(doc::resolve_if_kind(
        txn,
        label,
        rev.entry_id.iri(),
        Kind::State,
    )?);
    rev.entry_id = resolved_entry_id.clone();
    let mut existing_entry =
        doc::get_json::<StateEntry>(txn, STATE_ENTRIES, resolved_entry_id.as_str())?;
    if let Some(existing) = &existing_entry {
        check_state_revision_key(&rev, existing)?;
    }

    let scope_wire = rev.scope.as_wire();
    let concern_wire = rev.concern.as_wire();
    let slug = rev.slug.clone();
    let key = doc::triple(&scope_wire, concern_wire, &slug);

    if let Some(existing_id_str) = doc::get_json::<String>(txn, STATE_KEYS, &key)? {
        let existing_id = StateId(Iri::parse(&existing_id_str).map_err(decode)?);
        if existing_id != rev.entry_id {
            let primary = doc::resolve_if_kind(txn, label, existing_id.iri(), Kind::State)?;
            let mut local_entry = check_state_revision_relocation_source(
                &rev,
                &existing_id,
                &primary,
                doc::get_json(txn, STATE_ENTRIES, existing_id.as_str())?,
            )?;
            doc::alias_unpublished(txn, Kind::State, existing_id.iri(), rev.entry_id.iri())?;
            txn.delete(STATE_ENTRIES, existing_id.as_str());
            local_entry.id = rev.entry_id.clone();
            doc::put_json(txn, STATE_ENTRIES, rev.entry_id.as_str(), &local_entry)?;
            existing_entry = Some(local_entry);
            if let Some(mut conflict) =
                doc::take_json::<StateConflict>(txn, STATE_CONFLICTS, existing_id.as_str())?
            {
                conflict.entry_id = rev.entry_id.clone();
                doc::put_json(txn, STATE_CONFLICTS, rev.entry_id.as_str(), &conflict)?;
            }
            let ids = [existing_id.as_str().to_owned()].into();
            for (seq, source, mut stored) in doc::import_state_history(txn, ids, u64::MAX)? {
                let destination = doc::key_u64(seq);
                if source != destination {
                    let competing_legacy = doc::import_slot_occupied(txn, seq, Some(&source))?;
                    let different_canonical =
                        txn.get(STATE_REVISIONS, &destination).is_some_and(|row| {
                            !serde_json::from_value::<StateRevision>(row).is_ok_and(|mut row| {
                                if row.entry_id == rev.entry_id {
                                    row.entry_id = stored.entry_id.clone();
                                }
                                row == stored
                            })
                        });
                    if competing_legacy || different_canonical {
                        return Err(StoreError::InvalidState(format!(
                            "State revision sequence `{seq}` is already occupied"
                        )));
                    }
                }
                stored.entry_id = rev.entry_id.clone();
                doc::put_json(txn, STATE_REVISIONS, &destination, &stored)?;
            }
            doc::put_json(txn, STATE_KEYS, &key, &rev.entry_id.as_str())?;
        }
    }

    doc::index_imported(txn, Kind::State, rev.entry_id.iri())?;
    append_state_revision(txn, &rev, true)?;

    let Some(existing) = existing_entry else {
        let entry = StateEntry {
            id: resolved_entry_id.clone(),
            scope: rev.scope,
            concern: rev.concern,
            slug: rev.slug,
            sensitive: rev.sensitive,
            ever_sensitive: rev.ever_sensitive || rev.sensitive,
            payload: rev.payload,
            head_revision: rev.revision_id,
            updated_at: rev.at,
            by: rev.by,
        };
        doc::put_json(txn, STATE_ENTRIES, resolved_entry_id.as_str(), &entry)?;
        doc::put_json(txn, STATE_KEYS, &key, &resolved_entry_id.as_str())?;
        return Ok(());
    };

    let ids = [resolved_entry_id.as_str().to_owned()].into();
    let dag: BTreeMap<_, _> = doc::import_state_history(txn, ids, u64::MAX)?
        .into_iter()
        .map(|(_, _, rev)| (rev.revision_id.clone(), rev))
        .collect();
    let local_head = existing.head_revision.clone();
    let remote_head = rev.revision_id.clone();

    if is_ancestor_in_dag(&local_head, &remote_head, &dag) {
        let updated = StateEntry {
            id: resolved_entry_id.clone(),
            scope: existing.scope,
            concern: existing.concern,
            slug: existing.slug,
            sensitive: rev.sensitive,
            ever_sensitive: existing.ever_sensitive || rev.ever_sensitive || rev.sensitive,
            payload: rev.payload,
            head_revision: remote_head.clone(),
            updated_at: rev.at,
            by: rev.by,
        };
        doc::put_json(txn, STATE_ENTRIES, resolved_entry_id.as_str(), &updated)?;
        if let Some(conflict) =
            doc::get_json::<StateConflict>(txn, STATE_CONFLICTS, resolved_entry_id.as_str())?
            && is_ancestor_in_dag(&conflict.local_head, &remote_head, &dag)
            && is_ancestor_in_dag(&conflict.remote_head, &remote_head, &dag)
        {
            txn.delete(STATE_CONFLICTS, resolved_entry_id.as_str());
        }
        return Ok(());
    }

    if is_ancestor_in_dag(&remote_head, &local_head, &dag) {
        return Ok(());
    }

    let local_rev = dag.get(&local_head).cloned().ok_or_else(|| {
        StoreError::InvalidState(format!("missing local head revision `{local_head}`"))
    })?;
    let base_rev = lowest_common_ancestor_in_dag(&local_head, &remote_head, &dag)
        .and_then(|id| dag.get(&id).cloned());

    let auto_merged = match (&local_rev.payload, &rev.payload) {
        (StatePayload::Runtime(local_rt), StatePayload::Runtime(remote_rt))
            if local_rt.merge_mode == remote_rt.merge_mode =>
        {
            match local_rt.merge_mode {
                MergeMode::Conflict => None,
                MergeMode::Append => {
                    let base_arr = match base_rev.as_ref().map(|base| &base.payload) {
                        Some(StatePayload::Runtime(base_rt)) => base_rt.value.as_array().cloned(),
                        _ => Some(Vec::new()),
                    };
                    match (
                        base_arr,
                        local_rt.value.as_array(),
                        remote_rt.value.as_array(),
                    ) {
                        (Some(base), Some(local), Some(remote)) => {
                            Some(StatePayload::Runtime(RuntimeEntry {
                                value: serde_json::Value::Array(compute_append_merge(
                                    base, local, remote,
                                )),
                                merge_mode: MergeMode::Append,
                            }))
                        }
                        _ => None,
                    }
                }
                MergeMode::LastWriter => {
                    Some(compute_last_writer_merge(&local_rev, &rev).payload.clone())
                }
            }
        }
        _ => None,
    };

    if let Some(merged_payload) = auto_merged {
        let merge_rev_id = RevisionId(mint()?);
        let sensitive = local_rev.sensitive || rev.sensitive;
        let ever_sensitive =
            existing.ever_sensitive || local_rev.ever_sensitive || rev.ever_sensitive || sensitive;
        let merge_rev = StateRevision {
            revision_id: merge_rev_id.clone(),
            entry_id: resolved_entry_id.clone(),
            parent_revisions: sorted_parents(local_head, remote_head),
            scope: existing.scope.clone(),
            concern: existing.concern,
            slug: existing.slug.clone(),
            sensitive,
            ever_sensitive,
            payload: merged_payload.clone(),
            at: merge_at.clone(),
            by: "fl".to_string(),
        };
        append_state_revision(txn, &merge_rev, true)?;
        let updated = StateEntry {
            id: resolved_entry_id.clone(),
            scope: existing.scope,
            concern: existing.concern,
            slug: existing.slug,
            sensitive,
            ever_sensitive,
            payload: merged_payload,
            head_revision: merge_rev_id,
            updated_at: merge_at,
            by: "fl".to_string(),
        };
        doc::put_json(txn, STATE_ENTRIES, resolved_entry_id.as_str(), &updated)?;
        return Ok(());
    }

    let conflict = StateConflict {
        entry_id: resolved_entry_id.clone(),
        local_head,
        remote_head,
        detected_at: merge_at,
    };
    doc::put_json(txn, STATE_CONFLICTS, resolved_entry_id.as_str(), &conflict)?;
    Ok(())
}

fn upsert_area_in(txn: &mut super::Txn, normalized: &AreaRecord) -> Result<(), StoreError> {
    let format = if normalized.parent.is_some() {
        FORMAT_WITH_AREA_PARENT
    } else {
        FORMAT_WITH_STATE
    };
    doc::raise_format(txn, format)?;
    let ev = RegistryEvent {
        event_id: mint()?,
        at: normalized.updated_at.clone(),
        by: normalized.by.clone(),
        kind: RegistryEventKind::AreaUpsert(normalized.clone()),
    };
    doc::put_json(txn, AREAS, &normalized.area_key, normalized)?;
    append_registry_event(txn, &ev)?;
    Ok(())
}

fn delete_area_in(txn: &mut super::Txn, key: &str, at: At, by: &str) -> Result<bool, StoreError> {
    if doc::get_json::<AreaRecord>(txn, AREAS, key)?.is_none() {
        return Ok(false);
    }
    // An older fl cannot decode the event below: it refuses the raised store instead.
    doc::raise_format(txn, FORMAT_WITH_AREA_DELETE)?;
    txn.delete(AREAS, key);
    let ev = RegistryEvent {
        event_id: mint()?,
        at,
        by: by.to_string(),
        kind: RegistryEventKind::AreaDelete {
            area_key: key.to_owned(),
        },
    };
    append_registry_event(txn, &ev)?;
    Ok(true)
}

fn repository_bindings_in(txn: &super::Txn, label: &str) -> Result<RepositoryBindings, StoreError> {
    let key = state_key(
        &StateScope::Workspace,
        StateConcern::Runtime,
        REPOSITORY_BINDINGS_SLUG,
    )?;
    RepositoryBindings::from_entry(state_by_key(txn, label, &key)?)
}

impl FerroStore {
    /// Read staged claims from the existing store's published snapshot.
    pub fn read_repository_bindings(path: &Path) -> Result<RepositoryBindings, StoreError> {
        Self::read_existing_snapshot(path, repository_bindings_in)
    }

    /// Read staged bindings and their registry history from one published snapshot.
    pub fn read_repository_binding_snapshot(
        path: &std::path::Path,
    ) -> Result<RepositoryBindingSnapshot, StoreError> {
        Self::read_existing_snapshot(path, |txn, label| {
            let bindings = repository_bindings_in(txn, label)?;
            let areas = doc::scan_json(txn, AREAS)?;
            let area_events = area_events_in(txn, &areas)?;
            Ok(RepositoryBindingSnapshot {
                bindings,
                areas,
                area_events,
            })
        })
    }

    pub(crate) fn edit_director(
        &self,
        edit: &DirectorEdit,
        at: &At,
        by: &str,
    ) -> Result<(DirectorChange, String), DirectorEditError> {
        self.with_write(|txn| {
            let plan = match edit.plan(
                (at, by),
                |slug| self.authority_state_in(txn, slug),
                |key| doc::get_json(txn, AREAS, key),
                || doc::scan_json(txn, AREAS),
                || doc::schema_version(txn),
                |area| Ok(area_events_in(txn, std::slice::from_ref(area))?.remove(&area.area_key)),
            ) {
                Ok(plan) => plan,
                // Domain validation rejected the edit before staging any writes.
                Err(DirectorEditError::Store(error)) => return Err(error),
                Err(error) => return Ok(Err(error)),
            };

            if let Some((slug, value)) = plan.state_write {
                self.upsert_state_in(
                    txn,
                    &authority_runtime_args(slug.to_owned(), value, at.clone(), by),
                    None,
                )?;
            }
            if let DirectorChange::Parent(area) = &plan.change {
                upsert_area_in(txn, area)?;
            }
            let slug = self.append_authority_audit_in(txn, &plan.audit, at.clone())?;
            Ok(Ok((plan.change, slug)))
        })?
    }

    pub(crate) fn edit_project_areas(
        &self,
        edit: &ProjectAreaEdit<'_>,
        apply: bool,
        operation: Option<&ProjectAreaOperation>,
        bindings: ProjectAreaBindings<'_>,
    ) -> Result<(), DirectorEditError> {
        self.with_write(|txn| {
            if let Some(operation) = operation
                && !operation
                    .check_write(self.authority_state_in(txn, PROJECT_AREA_RECEIPT_SLUG)?)?
            {
                return Ok(Ok(()));
            }
            let plan = match edit.plan(
                || doc::scan_json(txn, AREAS),
                || {
                    director_setting_from_entry(
                        self.authority_state_in(txn, DIRECTOR_SETTING_SLUG)?,
                    )
                },
                || doc::schema_version(txn),
                apply.then_some(|| {
                    Ok((doc::scan_json(txn, AGENTS)?, doc::scan_json(txn, PROJECTS)?))
                }),
                bindings,
            ) {
                Ok(plan) => plan,
                Err(DirectorEditError::Store(error)) => return Err(error),
                Err(error) => return Ok(Err(error)),
            };
            if !apply {
                return Ok(Ok(()));
            }
            for id in &plan.remove_projects {
                super::traits_catalog::remove_project_in(txn, id)?;
            }
            for area in &plan.upserts {
                upsert_area_in(txn, area)?;
            }
            if let Some(area) = plan.delete {
                delete_area_in(txn, &area.area_key, area.updated_at, &area.by)?;
            }
            for audit in &plan.audits {
                self.append_authority_audit_in(txn, audit, At::from_unix_millis(audit.at_ms))?;
            }
            if let Some(operation) = operation {
                let (at, by) = edit.actor();
                self.upsert_state_in(
                    txn,
                    &operation.receipt(ProjectAreaResolution::Committed, at.clone(), by)?,
                    None,
                )?;
            }
            Ok(Ok(()))
        })?
    }

    pub(crate) fn resolve_project_area_operation(
        &self,
        operation: &ProjectAreaOperation,
        at: At,
    ) -> Result<ProjectAreaResolution, StoreError> {
        self.with_write(|txn| {
            if let Some(result) =
                operation.resolution(self.authority_state_in(txn, PROJECT_AREA_RECEIPT_SLUG)?)?
            {
                return Ok(result);
            }
            self.upsert_state_in(
                txn,
                &operation.receipt(
                    ProjectAreaResolution::Cancelled,
                    at.clone(),
                    "project-config-recovery",
                )?,
                None,
            )?;
            Ok(ProjectAreaResolution::Cancelled)
        })
    }

    fn authority_state_in(
        &self,
        txn: &super::Txn,
        slug: &str,
    ) -> Result<Option<StateEntry>, StoreError> {
        let key = state_key(&StateScope::Workspace, StateConcern::Runtime, slug)?;
        state_by_key(txn, &self.label, &key)
    }

    fn append_authority_audit_in(
        &self,
        txn: &mut super::Txn,
        audit: &AuthorityAudit,
        at: At,
    ) -> Result<String, StoreError> {
        let args = authority_audit_args(audit, at, |slug| self.authority_state_in(txn, slug))?;
        let slug = args.slug.clone();
        self.upsert_state_in(txn, &args, None)?;
        Ok(slug)
    }
}

impl AgentRegistry for FerroStore {
    fn upsert_area(&self, area: AreaRecord) -> Result<AreaRecord, StoreError> {
        let normalized = area
            .normalized()
            .map_err(|err| StoreError::InvalidState(err.to_string()))?;
        self.with_write(|txn| upsert_area_in(txn, &normalized))?;
        Ok(normalized)
    }

    fn get_area(&self, area_key: &str) -> Result<Option<AreaRecord>, StoreError> {
        let key =
            validate_slug(area_key).map_err(|err| StoreError::InvalidState(err.to_string()))?;
        self.with_read(|txn| doc::get_json(txn, AREAS, &key))
    }

    fn list_areas(&self) -> Result<Vec<AreaRecord>, StoreError> {
        self.with_read(|txn| {
            let mut out: Vec<AreaRecord> = doc::scan_json(txn, AREAS)?;
            out.sort_by(|a, b| a.area_key.cmp(&b.area_key));
            Ok(out)
        })
    }

    fn delete_area(&self, area_key: &str, at: At, by: &str) -> Result<bool, StoreError> {
        let key =
            validate_slug(area_key).map_err(|err| StoreError::InvalidState(err.to_string()))?;
        self.with_write(|txn| delete_area_in(txn, &key, at.clone(), by))
    }

    fn register_agent(&self, args: RegisterAgentArgs) -> Result<AgentRecord, StoreError> {
        self.register_agent_with_policy(args, AgentRegistrationPolicy::Trusted)
    }

    fn register_agent_with_policy(
        &self,
        args: RegisterAgentArgs,
        policy: AgentRegistrationPolicy,
    ) -> Result<AgentRecord, StoreError> {
        let (name_key, display_name, email) =
            validate_agent_identity(&args.display_name, args.email.as_deref())
                .map_err(StoreError::InvalidState)?;
        let project = validate_slug(&args.project)
            .map_err(|err| StoreError::InvalidState(err.to_string()))?;
        let mut extra_areas = Vec::with_capacity(args.extra_areas.len());
        for area in &args.extra_areas {
            extra_areas.push(
                validate_slug(area).map_err(|err| StoreError::InvalidState(err.to_string()))?,
            );
        }
        extra_areas.sort();
        extra_areas.dedup();

        self.with_write(|txn| {
            doc::raise_format(txn, FORMAT_WITH_STATE)?;
            let existing_by_name = match doc::get_json::<String>(txn, AGENT_BY_NAME, &name_key)? {
                Some(id_str) => doc::get_json::<AgentRecord>(txn, AGENTS, &id_str)?,
                None => None,
            };
            policy.check(&args, existing_by_name.as_ref())?;

            let mut pending_area_events = Vec::new();
            for area_key in std::iter::once(&project).chain(extra_areas.iter()) {
                if doc::get_json::<AreaRecord>(txn, AREAS, area_key)?.is_some() {
                    continue;
                }
                if !args.create_area {
                    return Err(StoreError::NoSuchArea(area_key.clone()));
                }
                let area = AreaRecord {
                    area_key: area_key.clone(),
                    name: area_key.clone(),
                    path: None,
                    parent: None,
                    purpose: format!("Registered area {area_key}"),
                    updated_at: args.at.clone(),
                    by: args.by.clone(),
                };
                doc::put_json(txn, AREAS, area_key, &area)?;
                pending_area_events.push(RegistryEvent {
                    event_id: mint()?,
                    at: args.at.clone(),
                    by: args.by.clone(),
                    kind: RegistryEventKind::AreaUpsert(area),
                });
            }
            for ev in &pending_area_events {
                append_registry_event(txn, ev)?;
            }

            if let Some(ref existing) = existing_by_name
                && !args.replace
            {
                return Err(StoreError::AgentCollision {
                    name_key: name_key.clone(),
                    existing_id: existing.id.clone(),
                    status: existing.status,
                });
            }

            if args.role == AgentRole::Lead {
                let conflicting = doc::scan_json::<AgentRecord>(txn, AGENTS)?
                    .into_iter()
                    .find(|agent| {
                        agent.status == AgentStatus::Active
                            && agent.project == project
                            && agent.role == AgentRole::Lead
                            && agent.name_key != name_key
                    });
                if let Some(mut lead) = conflicting {
                    if !args.replace {
                        return Err(StoreError::LeadTaken {
                            project: project.clone(),
                            lead_name: lead.display_name,
                            lead_id: lead.id,
                        });
                    }
                    lead.status = AgentStatus::Retired;
                    lead.updated_at = args.at.clone();
                    lead.by = args.by.clone();
                    doc::put_json(txn, AGENTS, lead.id.as_str(), &lead)?;
                    let retire_ev = RegistryEvent {
                        event_id: mint()?,
                        at: args.at.clone(),
                        by: args.by.clone(),
                        kind: RegistryEventKind::AgentRetire { id: lead.id },
                    };
                    append_registry_event(txn, &retire_ev)?;
                }
            }

            let agent_id = match existing_by_name {
                Some(existing) => existing.id,
                None => {
                    let iri = mint()?;
                    doc::index_new(txn, &iri, Kind::Agent)?;
                    AgentId(iri)
                }
            };
            let record = AgentRecord {
                id: agent_id.clone(),
                name_key: name_key.clone(),
                display_name: display_name.clone(),
                email: email.clone(),
                project: project.clone(),
                role: args.role.clone(),
                extra_areas: extra_areas.clone(),
                status: AgentStatus::Active,
                updated_at: args.at.clone(),
                by: args.by.clone(),
            };
            doc::put_json(txn, AGENT_BY_NAME, &name_key, &agent_id.as_str())?;
            doc::put_json(txn, AGENTS, agent_id.as_str(), &record)?;
            let ev = RegistryEvent {
                event_id: mint()?,
                at: args.at.clone(),
                by: args.by.clone(),
                kind: RegistryEventKind::AgentUpsert(record.clone()),
            };
            append_registry_event(txn, &ev)?;
            Ok(record)
        })
    }

    fn retire_agent(&self, id: &AgentId, at: At, by: &str) -> Result<AgentRecord, StoreError> {
        self.retire_agent_with_policy(id, at, by, AgentRegistrationPolicy::Trusted)
    }

    fn retire_agent_with_policy(
        &self,
        id: &AgentId,
        at: At,
        by: &str,
        policy: AgentRegistrationPolicy,
    ) -> Result<AgentRecord, StoreError> {
        let id = id.clone();
        let at = at.clone();
        let by = by.to_string();
        self.with_write(|txn| {
            doc::raise_format(txn, FORMAT_WITH_STATE)?;
            let (resolved_iri, kind) = doc::locate(txn, &self.label, id.iri())?;
            if kind != Kind::Agent {
                return Err(StoreError::WrongKind {
                    id: id.iri().clone(),
                    expected: Kind::Agent,
                    found: kind,
                });
            }
            let resolved = AgentId(resolved_iri);
            let Some(mut rec) = doc::get_json::<AgentRecord>(txn, AGENTS, resolved.as_str())?
            else {
                return Err(StoreError::NoSuchAgent(resolved.to_string()));
            };
            policy.check_retirement(&rec)?;
            rec.status = AgentStatus::Retired;
            rec.updated_at = at.clone();
            rec.by = by.trim().to_string();
            doc::put_json(txn, AGENTS, resolved.as_str(), &rec)?;
            let ev = RegistryEvent {
                event_id: mint()?,
                at: at.clone(),
                by: rec.by.clone(),
                kind: RegistryEventKind::AgentRetire { id: resolved },
            };
            append_registry_event(txn, &ev)?;
            Ok(rec)
        })
    }

    fn get_agent(&self, id: &AgentId) -> Result<Option<AgentRecord>, StoreError> {
        let id = id.clone();
        self.with_read(|txn| {
            let (target, kind) = doc::locate(txn, &self.label, id.iri())?;
            if kind != Kind::Agent {
                return Ok(None);
            }
            doc::get_json(txn, AGENTS, target.as_str())
        })
    }

    fn agent_by_name(&self, name: &str) -> Result<Option<AgentRecord>, StoreError> {
        let key = validate_slug(name).map_err(|err| StoreError::InvalidState(err.to_string()))?;
        self.with_read(|txn| {
            let Some(id_str) = doc::get_json::<String>(txn, AGENT_BY_NAME, &key)? else {
                return Ok(None);
            };
            let id_iri = Iri::parse(&id_str).map_err(decode)?;
            let (target, kind) = doc::locate(txn, &self.label, &id_iri)?;
            if kind != Kind::Agent {
                return Ok(None);
            }
            doc::get_json(txn, AGENTS, target.as_str())
        })
    }

    fn list_agents(
        &self,
        project: Option<&str>,
        include_retired: bool,
    ) -> Result<Vec<AgentRecord>, StoreError> {
        let project_filter = match project {
            Some(project) => Some(
                validate_slug(project).map_err(|err| StoreError::InvalidState(err.to_string()))?,
            ),
            None => None,
        };
        self.with_read(|txn| {
            let mut out = Vec::new();
            for agent in doc::scan_json::<AgentRecord>(txn, AGENTS)? {
                if !include_retired && agent.status != AgentStatus::Active {
                    continue;
                }
                if let Some(ref project) = project_filter
                    && &agent.project != project
                    && !agent.extra_areas.contains(project)
                {
                    continue;
                }
                out.push(agent);
            }
            out.sort_by(|a, b| a.name_key.cmp(&b.name_key));
            Ok(out)
        })
    }

    fn registry_events_after(&self, seq: u64) -> Result<Vec<(u64, RegistryEvent)>, StoreError> {
        self.with_read(|txn| {
            Ok(doc::scan_u64::<RegistryEvent>(txn, AGENT_EVENTS)?
                .into_iter()
                .filter(|(row, _)| *row > seq)
                .collect())
        })
    }

    fn import_registry_events(&self, events: &[RegistryEvent]) -> Result<(), StoreError> {
        self.import_registry_events_in_transaction(
            events,
            crate::owner_registry::RegistryImportMode::Trusted,
        )
        .map(|_| ())
    }

    fn import_ordinary_registry_events(
        &self,
        events: &[RegistryEvent],
    ) -> Result<RegistryImportReport, StoreError> {
        self.import_registry_events_in_transaction(
            events,
            crate::owner_registry::RegistryImportMode::Ordinary,
        )
        .map(|(report, _)| report)
    }
}

impl FerroStore {
    pub(crate) fn import_owner_git_registry(
        &self,
        import: &crate::OwnerRegistryImport<'_>,
    ) -> Result<usize, StoreError> {
        self.import_registry_events_in_transaction(
            import.events,
            crate::owner_registry::RegistryImportMode::Owner(import),
        )
        .map(|(_, count)| count)
    }

    fn registry_agent_id_by_name_in(
        txn: &super::Txn,
        name: &str,
    ) -> Result<Option<Iri>, StoreError> {
        let raw = doc::get_json::<String>(txn, AGENT_BY_NAME, name)?;
        raw.map(|raw| Iri::parse(&raw).map_err(decode)).transpose()
    }

    fn defer_registry_area_in(
        &self,
        txn: &super::Txn,
        deferrals: &mut RegistryImportDeferrals<'_>,
        event_id: &Iri,
        key: &str,
        next: Option<&AreaRecord>,
    ) -> Result<bool, StoreError> {
        let current: Option<AreaRecord> = doc::get_json(txn, AREAS, key)?;
        deferrals.defer_area(event_id, key, current.as_ref(), next, || {
            let setting =
                director_setting_from_entry(self.authority_state_in(txn, DIRECTOR_SETTING_SLUG)?)?;
            Ok(setting.workspace_node.as_deref() == Some(key)
                || doc::scan_json::<AreaRecord>(txn, AREAS)?
                    .iter()
                    .any(|area| area.parent.as_deref() == Some(key)))
        })
    }

    fn import_registry_events_in_transaction(
        &self,
        events: &[RegistryEvent],
        mode: crate::owner_registry::RegistryImportMode<'_>,
    ) -> Result<(RegistryImportReport, usize), StoreError> {
        use crate::owner_registry::{
            FORMAT_CONSENT_REQUIRED, RegistryImportMode, RegistryReplayOrder,
        };

        // Unix owner clients can bind the verified local file. Other remote clients
        // take the fence on the server at the optimistic commit, without trusting a path
        // on the client. A memory store can never back a file-fenced lifecycle.
        let needs_guard = matches!(mode, RegistryImportMode::Ordinary)
            && crate::registry_authority::imports_agent_assignment(events);
        let mut guard_on_server = false;
        let path = if needs_guard {
            match &self.inner {
                super::Inner::Remote(remote) if remote.local_owner_unix => {
                    remote.optional_registry_path()?
                }
                super::Inner::Remote(_) => {
                    guard_on_server = true;
                    None
                }
                _ => self.bound_disk_path().map(Path::to_path_buf),
            }
        } else {
            None
        };
        let _guard = crate::registry_authority::RegistryAuthorityGuard::for_import(
            path,
            crate::BackendKind::Ferro,
        )?;
        self.with_write(|txn| {
            if guard_on_server {
                txn.commit_mode = super::CommitMode::RegistryImport;
            }
            let allow_authority = mode.allows_authority();
            let owner = mode.owner();
            let legacy = matches!(mode, RegistryImportMode::Trusted);
            if legacy {
                doc::raise_format(txn, FORMAT_WITH_STATE)?;
            }
            let mut accepted = 0;
            let mut topology_changed = false;
            let mut replay_order = RegistryReplayOrder::default();
            let mut deferrals = RegistryImportDeferrals::default();
            let check_order = |order: &mut RegistryReplayOrder, txn: &super::Txn, ev, known| {
                order.event(
                    ev,
                    known,
                    |name| Self::registry_agent_id_by_name_in(txn, name),
                    |id| doc::resolve_iri(txn, &self.label, id),
                )
            };
            for ev in events {
                if let Some(seq) = doc::get_json::<u64>(txn, AGENT_EVENT_IDS, ev.event_id.as_str())?
                {
                    let existing =
                        doc::get_json::<RegistryEvent>(txn, AGENT_EVENTS, &doc::key_u64(seq))?
                            .ok_or_else(|| decode("agent_event_ids points to missing sequence"))?;
                    if &existing != ev {
                        return Err(StoreError::Tampered {
                            id: ev.event_id.clone(),
                            detail: "registry event payload differs from stored copy".into(),
                        });
                    }
                    if owner.is_some() {
                        check_order(&mut replay_order, txn, ev, true)?;
                    }
                    continue;
                }
                if !allow_authority && deferrals.is_pending_replay(ev)? {
                    continue;
                }
                if owner.is_some() {
                    check_order(&mut replay_order, txn, ev, false)?;
                }
                match &ev.kind {
                    RegistryEventKind::AreaUpsert(area) => {
                        let norm = area
                            .normalized()
                            .map_err(|err| StoreError::InvalidState(err.to_string()))?;
                        if !allow_authority
                            && self.defer_registry_area_in(
                                txn,
                                &mut deferrals,
                                &ev.event_id,
                                &norm.area_key,
                                Some(&norm),
                            )?
                        {
                            continue;
                        }
                        if norm.parent.is_some() {
                            if owner.is_some_and(|import| !import.raise_format)
                                && doc::schema_version(txn)?
                                    .is_none_or(|version| version < FORMAT_WITH_AREA_PARENT)
                            {
                                return Err(StoreError::InvalidState(
                                    FORMAT_CONSENT_REQUIRED.into(),
                                ));
                            }
                            doc::raise_format(txn, FORMAT_WITH_AREA_PARENT)?;
                        }
                        if owner.is_some() && !topology_changed {
                            let before = doc::get_json::<AreaRecord>(txn, AREAS, &norm.area_key)?;
                            topology_changed = before.is_none_or(|area| area.parent != norm.parent);
                        }
                        doc::put_json(txn, AREAS, &norm.area_key, &norm)?;
                    }
                    RegistryEventKind::AgentUpsert(rec) => {
                        if !allow_authority
                            && deferrals.defer_agent_upsert(
                                &ev.event_id,
                                rec,
                                |name| Self::registry_agent_id_by_name_in(txn, name),
                                |id| doc::resolve_iri(txn, &self.label, id),
                                |id| {
                                    Ok(doc::get_json::<AgentRecord>(txn, AGENTS, id.as_str())?
                                        .is_some_and(|rec| rec.role.requires_registry_authority()))
                                },
                            )?
                        {
                            continue;
                        }
                        if !allow_authority || owner.is_some() {
                            doc::resolve_if_kind(txn, &self.label, rec.id.iri(), Kind::Agent)?;
                        }
                        if let Some(existing_id) =
                            Self::registry_agent_id_by_name_in(txn, &rec.name_key)?.map(AgentId)
                            && existing_id != rec.id
                        {
                            if !allow_authority || owner.is_some() {
                                doc::resolve_if_kind(
                                    txn,
                                    &self.label,
                                    existing_id.iri(),
                                    Kind::Agent,
                                )?;
                            }
                            doc::alias_unpublished(
                                txn,
                                Kind::Agent,
                                existing_id.iri(),
                                rec.id.iri(),
                            )?;
                            txn.delete(AGENTS, existing_id.as_str());
                        }
                        if rec.role == AgentRole::Lead && rec.status == AgentStatus::Active {
                            let mut to_retire = Vec::new();
                            for agent in doc::scan_json::<AgentRecord>(txn, AGENTS)? {
                                if agent.project == rec.project
                                    && agent.role == AgentRole::Lead
                                    && agent.status == AgentStatus::Active
                                    && agent.id != rec.id
                                {
                                    if owner.is_some() {
                                        replay_order.agent(
                                            &[agent.id.iri()],
                                            &[&agent.name_key],
                                            false,
                                        )?;
                                    }
                                    let mut other = agent;
                                    other.status = AgentStatus::Retired;
                                    to_retire.push(other);
                                }
                            }
                            for other in to_retire {
                                doc::put_json(txn, AGENTS, other.id.as_str(), &other)?;
                            }
                        }
                        doc::index_imported(txn, Kind::Agent, rec.id.iri())?;
                        doc::put_json(txn, AGENT_BY_NAME, &rec.name_key, &rec.id.as_str())?;
                        doc::put_json(txn, AGENTS, rec.id.as_str(), rec)?;
                    }
                    RegistryEventKind::AreaDelete { area_key } => {
                        let normalized;
                        let area_key = if legacy {
                            area_key.as_str()
                        } else {
                            normalized = validate_slug(&area_key.trim().to_ascii_lowercase())
                                .map_err(|e| StoreError::InvalidState(e.to_string()))?;
                            normalized.as_str()
                        };
                        if !allow_authority
                            && self.defer_registry_area_in(
                                txn,
                                &mut deferrals,
                                &ev.event_id,
                                area_key,
                                None,
                            )?
                        {
                            continue;
                        }
                        if owner.is_some() && !topology_changed {
                            topology_changed =
                                doc::get_json::<AreaRecord>(txn, AREAS, area_key)?.is_some();
                        }
                        doc::raise_format(txn, FORMAT_WITH_AREA_DELETE)?;
                        txn.delete(AREAS, area_key);
                    }
                    RegistryEventKind::AgentRetire { id } => {
                        if owner.is_some() {
                            doc::resolve_if_kind(txn, &self.label, id.iri(), Kind::Agent)?;
                        }
                        let resolved = AgentId(doc::resolve_iri(txn, &self.label, id.iri())?);
                        let current = doc::get_json::<AgentRecord>(txn, AGENTS, resolved.as_str())?;
                        if !allow_authority
                            && deferrals.defer_agent_retirement(
                                &ev.event_id,
                                id,
                                &resolved,
                                current.as_ref(),
                            )
                        {
                            continue;
                        }
                        if let Some(mut rec) = current {
                            rec.status = AgentStatus::Retired;
                            rec.updated_at = ev.at.clone();
                            rec.by = ev.by.clone();
                            doc::put_json(txn, AGENTS, resolved.as_str(), &rec)?;
                        }
                    }
                }
                if !legacy && accepted == 0 {
                    doc::raise_format(txn, FORMAT_WITH_STATE)?;
                }
                append_registry_event(txn, ev)?;
                accepted += 1;
            }
            if let Some(owner) = owner.filter(|_| accepted != 0) {
                if topology_changed {
                    let areas = doc::scan_json(txn, AREAS)?;
                    let setting = director_setting_from_entry(
                        self.authority_state_in(txn, DIRECTOR_SETTING_SLUG)?,
                    )?;
                    crate::director::validate_registry_import_tree(areas, &setting)?;
                }
                self.append_authority_audit_in(txn, &owner.audit(accepted), owner.at.clone())?;
            }
            Ok((deferrals.into_report(), accepted))
        })
    }
}

impl FerroStore {
    pub(crate) fn read_state_keys_at(
        path: &Path,
        scope: &StateScope,
        concern: StateConcern,
        slugs: &[String],
    ) -> Result<Vec<Option<StateEntry>>, StoreError> {
        let keys = slugs
            .iter()
            .map(|slug| state_key(scope, concern, slug))
            .collect::<Result<Vec<_>, _>>()?;
        Self::read_existing_snapshot(path, |txn, label| {
            keys.iter()
                .map(|key| state_by_key(txn, label, key))
                .collect()
        })
    }

    /// Delete a state key, when `expected` is set only while its head revision agrees.
    /// The check and the delete run in one write transaction.
    fn delete_state_when(
        &self,
        scope: &StateScope,
        concern: StateConcern,
        slug: &str,
        expected: Option<&RevisionId>,
    ) -> Result<bool, StoreError> {
        let key = state_key(scope, concern, slug)?;
        self.with_write(|txn| {
            if let Some(expected) = expected
                && state_by_key(txn, &self.label, &key)?
                    .as_ref()
                    .map(|entry| &entry.head_revision)
                    != Some(expected)
            {
                return Ok(false);
            }
            doc::raise_format(txn, FORMAT_WITH_STATE)?;
            let Some(id_str) = doc::get_json::<String>(txn, STATE_KEYS, &key)? else {
                return Ok(false);
            };
            txn.delete(STATE_KEYS, &key);
            txn.delete(STATE_ENTRIES, &id_str);
            txn.delete(STATE_CONFLICTS, &id_str);
            if let Ok(id_iri) = Iri::parse(&id_str)
                && let Ok((target, Kind::State)) = doc::locate(txn, &self.label, &id_iri)
            {
                txn.delete(STATE_ENTRIES, target.as_str());
                txn.delete(STATE_CONFLICTS, target.as_str());
            }
            Ok(true)
        })
    }

    fn upsert_state_when(
        &self,
        args: UpsertStateArgs,
        expected: Option<Option<&RevisionId>>,
    ) -> Result<Option<StateEntry>, StoreError> {
        let slug =
            validate_slug(&args.slug).map_err(|err| StoreError::InvalidState(err.to_string()))?;
        let args = UpsertStateArgs { slug, ..args };
        self.with_write(|txn| self.upsert_state_in(txn, &args, expected))
    }

    fn upsert_state_in(
        &self,
        txn: &mut super::Txn,
        args: &UpsertStateArgs,
        expected: Option<Option<&RevisionId>>,
    ) -> Result<Option<StateEntry>, StoreError> {
        let slug = &args.slug;
        let concern = args.payload.concern();
        let scope_wire = args.scope.as_wire();
        let concern_wire = concern.as_wire();
        let key = doc::triple(&scope_wire, concern_wire, slug);
        let existing = match doc::get_json::<String>(txn, STATE_KEYS, &key)? {
            Some(id_str) => doc::get_json::<StateEntry>(txn, STATE_ENTRIES, &id_str)?,
            None => None,
        };
        if let Some(expected) = expected
            && existing.as_ref().map(|entry| &entry.head_revision) != expected
        {
            return Ok(None);
        }
        doc::raise_format(txn, FORMAT_WITH_STATE)?;
        if let Some(ref existing) = existing
            && let Some(conflict) =
                doc::get_json::<StateConflict>(txn, STATE_CONFLICTS, existing.id.as_str())?
        {
            return Err(StoreError::StateConflict {
                entry_id: existing.id.clone(),
                local_head: conflict.local_head,
                remote_head: conflict.remote_head,
            });
        }
        let entry_id = match existing {
            Some(ref existing) => existing.id.clone(),
            None => {
                let iri = mint()?;
                doc::index_new(txn, &iri, Kind::State)?;
                StateId(iri)
            }
        };
        args.payload
            .validate(&entry_id)
            .map_err(|err| StoreError::InvalidState(err.to_string()))?;
        if let StatePayload::Memory(ref memory) = args.payload
            && let Some(ref target_id) = memory.superseded_by
        {
            let resolved_target = doc::resolve_iri(txn, &self.label, target_id.iri())?;
            match doc::get_json::<StateEntry>(txn, STATE_ENTRIES, resolved_target.as_str())? {
                Some(target) if target.concern == StateConcern::Memory => {}
                _ => {
                    return Err(StoreError::InvalidState(format!(
                        "superseded_by target `{target_id}` does not exist as a Memory entry"
                    )));
                }
            }
        }
        let (sensitive, ever_sensitive, parent_revisions) = match existing {
            Some(ref existing) => {
                let sensitive = match args.sensitivity {
                    SensitivityPatch::Inherit => existing.sensitive,
                    SensitivityPatch::SetSensitive => true,
                    SensitivityPatch::ClearSensitive => false,
                };
                (
                    sensitive,
                    existing.ever_sensitive || sensitive,
                    vec![existing.head_revision.clone()],
                )
            }
            None => {
                let sensitive = matches!(args.sensitivity, SensitivityPatch::SetSensitive);
                (sensitive, sensitive, Vec::new())
            }
        };
        let rev_id = RevisionId(mint()?);
        let rev = StateRevision {
            revision_id: rev_id.clone(),
            entry_id: entry_id.clone(),
            parent_revisions,
            scope: args.scope.clone(),
            concern,
            slug: slug.clone(),
            sensitive,
            ever_sensitive,
            payload: args.payload.clone(),
            at: args.at.clone(),
            by: args.by.trim().to_string(),
        };
        let entry = StateEntry {
            id: entry_id.clone(),
            scope: args.scope.clone(),
            concern,
            slug: slug.clone(),
            sensitive,
            ever_sensitive,
            payload: args.payload.clone(),
            head_revision: rev_id,
            updated_at: args.at.clone(),
            by: args.by.trim().to_string(),
        };
        append_state_revision(txn, &rev, false)?;
        doc::put_json(txn, STATE_ENTRIES, entry_id.as_str(), &entry)?;
        doc::put_json(txn, STATE_KEYS, &key, &entry_id.as_str())?;
        Ok(Some(entry))
    }
}

impl StateStore for FerroStore {
    fn upsert_state(&self, args: UpsertStateArgs) -> Result<StateEntry, StoreError> {
        self.upsert_state_when(args, None)
            .map(|entry| entry.expect("unconditional state upsert always writes"))
    }

    fn upsert_state_if_current(
        &self,
        args: UpsertStateArgs,
        expected: Option<&RevisionId>,
    ) -> Result<Option<StateEntry>, StoreError> {
        self.upsert_state_when(args, Some(expected))
    }

    fn retire_memory(
        &self,
        scope: &StateScope,
        slug: &str,
        lifecycle: MemoryLifecycle,
        superseded_by: Option<StateId>,
        at: At,
        by: &str,
    ) -> Result<StateEntry, StoreError> {
        retire_memory_if_current(self, scope, slug, lifecycle, superseded_by, at, by)
    }

    fn get_state(&self, id: &StateId) -> Result<Option<StateEntry>, StoreError> {
        let id = id.clone();
        self.with_read(|txn| {
            let (target, kind) = doc::locate(txn, &self.label, id.iri())?;
            if kind != Kind::State {
                return Ok(None);
            }
            doc::get_json(txn, STATE_ENTRIES, target.as_str())
        })
    }

    fn get_state_by_key(
        &self,
        scope: &StateScope,
        concern: StateConcern,
        slug: &str,
    ) -> Result<Option<StateEntry>, StoreError> {
        let key = state_key(scope, concern, slug)?;
        self.with_read(|txn| state_by_key(txn, &self.label, &key))
    }

    fn delete_state_by_key(
        &self,
        scope: &StateScope,
        concern: StateConcern,
        slug: &str,
    ) -> Result<bool, StoreError> {
        self.delete_state_when(scope, concern, slug, None)
    }

    fn delete_state_if_current(
        &self,
        scope: &StateScope,
        concern: StateConcern,
        slug: &str,
        expected: &RevisionId,
    ) -> Result<bool, StoreError> {
        self.delete_state_when(scope, concern, slug, Some(expected))
    }

    fn list_state(
        &self,
        scope: Option<&StateScope>,
        concern: Option<StateConcern>,
    ) -> Result<Vec<StateEntry>, StoreError> {
        let scope = scope.cloned();
        self.with_read(|txn| {
            let mut out = Vec::new();
            for entry in doc::scan_json::<StateEntry>(txn, STATE_ENTRIES)? {
                if scope.as_ref().is_some_and(|want| &entry.scope != want) {
                    continue;
                }
                if concern.is_some_and(|want| entry.concern != want) {
                    continue;
                }
                out.push(entry);
            }
            out.sort_by(|a, b| (&a.scope, a.concern, &a.slug).cmp(&(&b.scope, b.concern, &b.slug)));
            Ok(out)
        })
    }

    fn state_revisions(&self, id: &StateId) -> Result<Vec<StateRevision>, StoreError> {
        let id = id.clone();
        self.with_read(|txn| {
            let (primary, kind) = doc::locate(txn, &self.label, id.iri())?;
            if kind != Kind::State {
                return Err(StoreError::WrongKind {
                    id: id.iri().clone(),
                    expected: Kind::State,
                    found: kind,
                });
            }
            let filter = doc::RevisionFilter::EntryIds {
                ids: [primary.as_str().to_owned()].into(),
            };
            Ok(doc::read_state_revisions(txn, filter)?
                .into_iter()
                .map(|(_, revision)| revision)
                .collect())
        })
    }

    fn list_conflicts(&self) -> Result<Vec<StateConflict>, StoreError> {
        self.with_read(|txn| doc::scan_json(txn, STATE_CONFLICTS))
    }

    fn resolve_conflict(
        &self,
        id: &StateId,
        keep: &RevisionId,
        at: At,
        by: &str,
    ) -> Result<StateEntry, StoreError> {
        let id = id.clone();
        let keep = keep.clone();
        let at = at.clone();
        let by = by.to_string();
        self.with_write(|txn| {
            doc::raise_format(txn, FORMAT_WITH_STATE)?;
            let (resolved_iri, kind) = doc::locate(txn, &self.label, id.iri())?;
            if kind != Kind::State {
                return Err(StoreError::WrongKind {
                    id: id.iri().clone(),
                    expected: Kind::State,
                    found: kind,
                });
            }
            let resolved = StateId(resolved_iri);
            let Some(conflict) =
                doc::get_json::<StateConflict>(txn, STATE_CONFLICTS, resolved.as_str())?
            else {
                return Err(StoreError::InvalidState(format!(
                    "state entry `{resolved}` has no active conflict"
                )));
            };
            if keep != conflict.local_head && keep != conflict.remote_head {
                return Err(StoreError::InvalidState(format!(
                    "`--keep {keep}` must match either local head `{}` or remote head `{}`",
                    conflict.local_head, conflict.remote_head
                )));
            }
            let chosen = revision_at(txn, &keep)?;
            let local_rev = revision_at(txn, &conflict.local_head)?;
            let remote_rev = revision_at(txn, &conflict.remote_head)?;
            let existing = doc::get_json::<StateEntry>(txn, STATE_ENTRIES, resolved.as_str())?
                .ok_or_else(|| StoreError::NoSuchState(resolved.to_string()))?;
            let merge_rev_id = RevisionId(mint()?);
            let sensitive = local_rev.sensitive || remote_rev.sensitive;
            let ever_sensitive = existing.ever_sensitive
                || local_rev.ever_sensitive
                || remote_rev.ever_sensitive
                || sensitive;
            let merge_rev = StateRevision {
                revision_id: merge_rev_id.clone(),
                entry_id: resolved.clone(),
                parent_revisions: sorted_parents(conflict.local_head, conflict.remote_head),
                scope: existing.scope.clone(),
                concern: existing.concern,
                slug: existing.slug.clone(),
                sensitive,
                ever_sensitive,
                payload: chosen.payload.clone(),
                at: at.clone(),
                by: by.trim().to_string(),
            };
            append_state_revision(txn, &merge_rev, false)?;
            let updated = StateEntry {
                id: resolved.clone(),
                scope: existing.scope,
                concern: existing.concern,
                slug: existing.slug,
                sensitive,
                ever_sensitive,
                payload: chosen.payload,
                head_revision: merge_rev_id,
                updated_at: at.clone(),
                by: by.trim().to_string(),
            };
            txn.delete(STATE_CONFLICTS, resolved.as_str());
            doc::put_json(txn, STATE_ENTRIES, resolved.as_str(), &updated)?;
            Ok(updated)
        })
    }

    fn state_revisions_after(&self, seq: u64) -> Result<Vec<(u64, StateRevision)>, StoreError> {
        self.with_read(|txn| doc::read_state_revisions(txn, doc::RevisionFilter::After { seq }))
    }

    fn import_state_revisions(
        &self,
        revs: &[StateRevision],
        merge_at: At,
    ) -> Result<(), StoreError> {
        let revs = revs.to_vec();
        self.with_write(|txn| {
            doc::raise_format(txn, FORMAT_WITH_STATE)?;
            for rev in &revs {
                if let Some(seq) =
                    doc::get_json::<u64>(txn, STATE_REVISION_IDS, rev.revision_id.as_str())?
                {
                    let existing = doc::get_json::<StateRevision>(
                        txn,
                        STATE_REVISIONS,
                        &doc::key_u64(seq),
                    )?
                    .ok_or_else(|| decode("state_revision_ids points to missing sequence"))?;
                    let mut normalized = rev.clone();
                    normalized.entry_id =
                        StateId(doc::resolve_iri(txn, &self.label, rev.entry_id.iri())?);
                    if existing != normalized {
                        return Err(StoreError::Tampered {
                            id: rev.revision_id.0.clone(),
                            detail: "state revision payload differs from stored copy".into(),
                        });
                    }
                    continue;
                }
                apply_imported_state_revision(txn, &self.label, rev.clone(), merge_at.clone())?;
            }
            Ok(())
        })
    }

    fn sync_cursor(&self, remote: &str) -> Result<Option<StateSyncCursor>, StoreError> {
        let remote = remote.to_string();
        self.with_read(|txn| doc::get_json(txn, STATE_SYNC_CURSORS, &remote))
    }

    fn set_sync_cursor(&self, cursor: StateSyncCursor) -> Result<(), StoreError> {
        self.with_write(|txn| {
            doc::raise_format(txn, FORMAT_WITH_STATE)?;
            doc::put_json(txn, STATE_SYNC_CURSORS, &cursor.remote, &cursor)?;
            Ok(())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn state_revision_import_rejects_stale_collision_source() {
        let store = FerroStore::in_memory();
        fl_core::conformance::state_revision_import_rejects_stale_collision_source(
            &store,
            |scope, concern, slug, id| {
                store
                    .put_doc_unchecked(
                        STATE_KEYS,
                        &doc::triple(&scope.as_wire(), concern.as_wire(), slug),
                        &serde_json::json!(id.as_str()),
                        false,
                    )
                    .unwrap();
            },
        );
    }

    #[test]
    fn conditional_miss_leaves_pre_state_schema_unchanged() {
        let store = FerroStore::in_memory();
        let old = crate::FORMAT_VERSION;
        store
            .put_doc_unchecked("__meta", "schema_version", &serde_json::json!(old), false)
            .unwrap();
        let expected = RevisionId(mint().unwrap());
        let result = store
            .upsert_state_if_current(
                UpsertStateArgs {
                    scope: StateScope::Workspace,
                    slug: "absent-runtime".into(),
                    sensitivity: SensitivityPatch::Inherit,
                    payload: StatePayload::Runtime(RuntimeEntry {
                        value: serde_json::Value::Null,
                        merge_mode: MergeMode::LastWriter,
                    }),
                    at: At::from_unix_millis(1),
                    by: "fixture".into(),
                },
                Some(&expected),
            )
            .unwrap();
        assert!(result.is_none());
        assert_eq!(store.format_version().unwrap(), Some(old));
    }
}
