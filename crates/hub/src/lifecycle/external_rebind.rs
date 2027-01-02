//! Owner-authorized repair of a Codex supervisor route.

mod hosted_handback;

pub use hosted_handback::HostedHandback;
use hosted_handback::{HandbackState, hosted_id};
pub(super) use hosted_handback::{handback_for_persona, reject_pending_handback};

use super::*;
use crate::{HubState, api, codex_route, discovery};
use fl_wire::identity::{
    ExternalRebindOutcome, RouteEntry, load_decommissioned_session_ids, load_retired_personas,
};
use serde_json::{Value, json};
use uuid::Uuid;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RebindRequest {
    #[serde(deserialize_with = "canonical_thread_id")]
    expected_incumbent_thread_id: Uuid,
    #[serde(deserialize_with = "canonical_thread_id")]
    successor_thread_id: Uuid,
    successor_cwd: String,
    expected_hosted_hydration_generation: Option<String>,
}

fn canonical_thread_id<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Uuid, D::Error> {
    let raw = String::deserialize(deserializer)?;
    Uuid::parse_str(&raw)
        .ok()
        .filter(|id| id.hyphenated().to_string() == raw)
        .ok_or_else(|| serde::de::Error::custom("expected a canonical Codex thread ID"))
}

impl RebindRequest {
    fn validate(&self) -> Result<(), LifecycleError> {
        if self.expected_incumbent_thread_id == self.successor_thread_id {
            return Err(LifecycleError::Invalid(
                "expected distinct Codex thread IDs".into(),
            ));
        }
        if !Path::new(&self.successor_cwd).is_absolute() {
            return Err(LifecycleError::Invalid(
                "successor cwd must be absolute".into(),
            ));
        }
        if self
            .expected_hosted_hydration_generation
            .as_deref()
            .is_some_and(|generation| !is_valid_hydration_generation(generation))
        {
            return Err(LifecycleError::Invalid(
                "expected a canonical hosted hydration generation".into(),
            ));
        }
        Ok(())
    }

    fn names_thread(&self, id: &str) -> bool {
        Uuid::parse_str(id.trim()).is_ok_and(|id| {
            id == self.expected_incumbent_thread_id || id == self.successor_thread_id
        })
    }

    fn ensure_known_protocol(
        &self,
        store: &impl StateStore,
        persona: &str,
    ) -> Result<(), LifecycleError> {
        ensure_known_hosted_protocol(
            store,
            &[
                &hosted_id(persona),
                &self.expected_incumbent_thread_id.to_string(),
                &self.successor_thread_id.to_string(),
            ],
            persona,
        )
    }

    fn skip_unrelated_unknown_hosted_row(
        &self,
        slug: &str,
        value: &Value,
        persona: &str,
    ) -> Result<bool, LifecycleError> {
        use super::session_protocol_compat::{
            is_unknown_protocol, personas, reject_unknown_protocol,
        };
        if !is_unknown_protocol(value) {
            return Ok(false);
        }
        let claims_thread = ["session_id", "vendor_session_id", "acp_session_id"]
            .into_iter()
            .filter_map(|field| value[field].as_str())
            .chain(
                value["tombstone_ids"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(Value::as_str),
            )
            .any(|id| self.names_thread(id));
        let claims_generation = self
            .expected_hosted_hydration_generation
            .as_deref()
            .is_some_and(|generation| value["hydration_generation"].as_str() == Some(generation));
        if claims_thread
            || claims_generation
            || slug.eq_ignore_ascii_case(&hosted_session_slug(&hosted_id(persona)))
            || personas(slug, value).any(|name| name.eq_ignore_ascii_case(persona))
        {
            reject_unknown_protocol(slug, value)?;
        }
        Ok(true)
    }

    fn is_exact_successor(&self, entry: &RouteEntry, persona: &str) -> bool {
        entry.persona == persona
            && entry.external_rebind_from == Some(self.expected_incumbent_thread_id)
            && entry.external_codex_thread_id().is_some()
            && entry.route == self.successor_route()
    }

    fn successor_route(&self) -> VendorRoute {
        VendorRoute::codex(
            self.successor_thread_id.to_string(),
            Some(PathBuf::from(&self.successor_cwd)),
        )
    }
}

pub(crate) fn rebind(
    state: &HubState,
    persona: &str,
    request: RebindRequest,
) -> Result<Value, LifecycleError> {
    let files = state.route_files();
    let primary = files.primary();
    let legacy = files.durable_fallback(&primary);
    rebind_at_paths(state, persona, request, &primary, legacy.as_deref())
}

fn rebind_at_paths(
    state: &HubState,
    persona: &str,
    request: RebindRequest,
    primary: &Path,
    legacy: Option<&Path>,
) -> Result<Value, LifecycleError> {
    rebind_with_runtime(
        state,
        &api::lifecycle_env(state),
        persona,
        request,
        primary,
        legacy,
    )
}

fn rebind_with_runtime(
    state: &HubState,
    env: &LifecycleEnv<'_>,
    persona: &str,
    request: RebindRequest,
    primary: &Path,
    legacy: Option<&Path>,
) -> Result<Value, LifecycleError> {
    request.validate()?;
    let persona =
        validate_slug(persona).map_err(|error| LifecycleError::Invalid(error.to_string()))?;
    with_lifecycle_fence(env, &persona, "rebind-external-codex", |env| {
        let (assignments, agent, handback, roots) = {
            let store = state.try_open_lifecycle_store()?;
            let assignments = protect_hosted_launch(&store)?;
            let (agent, handback) = supervisor(&store, env, &persona, &request)?;
            let roots = project_cwds(&store, env, &agent)?;
            if !roots.allowed_cwds.contains(&request.successor_cwd) {
                return Err(LifecycleError::Conflict(
                    "successor cwd is outside the assigned project's allowed roots".into(),
                ));
            }
            (assignments.identity().clone(), agent, handback, roots)
        };
        let allowed_cwds = &roots.allowed_cwds;
        #[cfg(unix)]
        let cwd_identities = roots
            .watched_paths()
            .map(|cwd| anchored_cwd_identity(cwd))
            .collect::<Option<Vec<_>>>()
            .ok_or_else(|| {
                LifecycleError::Conflict(
                    "assigned project or workspace root is unavailable or redirects from its registered path"
                        .into(),
                )
            })?;

        let (table, fallback) = load_layout(primary, legacy)?;
        let incumbent = match &handback {
            Some(handback) => handback.predecessor(
                primary,
                legacy,
                table.as_ref(),
                fallback.as_ref(),
                &request,
            )?,
            None => external_route(table.as_ref(), fallback.as_ref(), &persona, &request)?
                .route
                .clone(),
        };
        let binding = incumbent.codex_binding().expect("validated Codex route");
        let incumbent_cwds = if let Some(cwd) = binding.cwd() {
            vec![cwd.to_str().ok_or_else(|| {
                LifecycleError::Conflict("incumbent route cwd is not UTF-8".into())
            })?]
        } else {
            allowed_cwds.iter().map(String::as_str).collect()
        };

        if (handback.is_some() || !roots.workspace_projects.is_empty())
            && incumbent_cwds
                .iter()
                .any(|cwd| !allowed_cwds.iter().any(|root| root == cwd))
        {
            return Err(LifecycleError::Conflict(
                "predecessor cwd is outside the assigned project's allowed roots".into(),
            ));
        }

        // Keep the persona fence during Codex proof. Codex remains independently
        // mutable after proof, even under the publication locks.
        let verify_bindings = || {
            fl_wire::CodexExternalRebindProof::connect(env.home_override)
                .and_then(|proof| {
                    proof.verify(
                        request.expected_incumbent_thread_id,
                        &incumbent_cwds,
                        request.successor_thread_id,
                        &request.successor_cwd,
                    )
                })
                .map_err(LifecycleError::Conflict)
        };
        verify_bindings()?;
        let outcome = {
            // Topology writers take this fence before opening the store. Hold it through
            // the final root and claim checks and publication. Ordinary rebind has
            // already finished native I/O. Handback repeats proof before release
            // and again after cleanup, before either sidecar publishes a successor.
            let _topology = crate::project_config_lock::acquire_topology(&state.config.store_path)
                .map_err(|error| match error {
                    crate::project_init::InitError::Conflict(message) => {
                        LifecycleError::Conflict(message)
                    }
                    error => LifecycleError::Store(error.to_string()),
                })?;
            let store = state.try_open_lifecycle_store()?;
            let publication = protect_hosted_launch(&store)?;
            let (current_agent, current_handback) = supervisor(&store, env, &persona, &request)?;
            if publication.identity() != &assignments
                || current_agent != agent
                || current_handback != handback
                || project_cwds(&store, env, &agent)? != roots
            {
                return Err(LifecycleError::Conflict(
                    "supervisor assignment or project roots changed during verification".into(),
                ));
            }
            // Handback writes the Store and both sidecars in one critical section.
            // Keep its existing Store guard, in the same order as hosted teardown.
            let store = handback.as_ref().map(|_| store);

            // Take the sidecar locks in path order, as Wire deferred admission
            // and hosted supervisor transfer do.
            let _route_locks = std::iter::once(primary)
                .chain(legacy)
                .collect::<BTreeSet<_>>()
                .into_iter()
                .map(|path| RouteTable::lock_registration_file(path).map_err(route_io))
                .collect::<Result<Vec<_>, _>>()?;
            let (mut live_primary, mut live_fallback) = load_layout(primary, legacy)?;
            let persona_row = |table: &Option<RouteTable>| {
                table
                    .as_ref()
                    .and_then(|table| table.get(&persona))
                    .cloned()
            };
            if table.is_some() != live_primary.is_some()
                || persona_row(&table) != persona_row(&live_primary)
                || persona_row(&fallback) != persona_row(&live_fallback)
            {
                return Err(LifecycleError::Conflict(
                    "external Codex route changed during verification".into(),
                ));
            }
            // Markers and directories can change while waiting for sidecar locks,
            // even under the topology fence.
            let recheck_roots = || {
                let changed = || {
                    std::io::Error::other(LifecycleError::Conflict(
                        "assigned project or workspace roots changed during verification".into(),
                    ))
                };
                if fl_core::find_workspace_root(&roots.workspace_anchor) != roots.workspace
                    || (!roots.workspace_projects.is_empty()
                        && marked_workspace(&roots.workspace_projects, env.home_override)
                            != roots.workspace)
                {
                    return Err(changed());
                }
                #[cfg(unix)]
                if roots
                    .watched_paths()
                    .zip(&cwd_identities)
                    .any(|(cwd, &identity)| anchored_cwd_identity(cwd) != Some(identity))
                {
                    return Err(changed());
                }
                Ok(())
            };
            if let Some(mut handback) = handback {
                handback.predecessor(
                    primary,
                    legacy,
                    live_primary.as_ref(),
                    live_fallback.as_ref(),
                    &request,
                )?;
                recheck_roots().map_err(route_io)?;
                let store = store.expect("handback retains the Store guard");
                handback.release(
                    &store,
                    env,
                    &agent,
                    &request,
                    &incumbent,
                    primary,
                    legacy.zip(live_fallback.as_mut()),
                    || {
                        verify_bindings()?;
                        recheck_roots().map_err(route_io)
                    },
                )?;
                if live_primary.is_none() && live_fallback.is_none() {
                    // Release has now fenced the exact predecessor and cleared
                    // the allocation. Recreate its missing sole route table.
                    live_primary = Some(RouteTable::default());
                }
                for table in live_primary.iter_mut().chain(live_fallback.iter_mut()) {
                    // The normal writer refuses replacement of an explicit hosted binding.
                    // Only remove the exact entry verified under the locks above.
                    if table
                        .get(&persona)
                        .is_some_and(|entry| handback.owns_route(entry, &request))
                    {
                        table.entries.remove(&persona);
                    }
                }
                install_successor(&persona, &request, &mut live_primary, &mut live_fallback);
                let outcome = publish(
                    primary,
                    legacy,
                    live_primary,
                    live_fallback,
                    &recheck_roots,
                    Some(&verify_bindings),
                )?;
                if matches!(outcome, ExternalRebindOutcome::Published) {
                    handback.complete(&store)?;
                }
                outcome
            } else {
                external_route(
                    live_primary.as_ref(),
                    live_fallback.as_ref(),
                    &persona,
                    &request,
                )?;
                install_successor(&persona, &request, &mut live_primary, &mut live_fallback);
                publish(
                    primary,
                    legacy,
                    live_primary,
                    live_fallback,
                    &recheck_roots,
                    None,
                )?
            }
        };
        discovery::invalidate_route_discovery_cache();
        let mut result = json!({
            "persona": persona,
            "previous_thread_id": request.expected_incumbent_thread_id,
            "thread_id": request.successor_thread_id,
            "cwd": request.successor_cwd
        });
        if let ExternalRebindOutcome::PublishedDurabilityUncertain(error) = outcome {
            result["warning"] = json!(format!(
                "Route published with uncertain durability: {error}"
            ));
        }
        Ok(result)
    })
}

fn install_successor(
    persona: &str,
    request: &RebindRequest,
    primary: &mut Option<RouteTable>,
    fallback: &mut Option<RouteTable>,
) {
    let at = stamp::now();
    for table in primary.iter_mut().chain(fallback.iter_mut()) {
        if request.expected_hosted_hydration_generation.is_some()
            && table
                .get(persona)
                .is_some_and(|entry| request.is_exact_successor(entry, persona))
        {
            continue;
        }
        table.upsert_external_rebind(
            persona,
            request.expected_incumbent_thread_id,
            request.successor_thread_id,
            PathBuf::from(&request.successor_cwd),
            at.clone(),
        );
    }
}

fn publish(
    primary: &Path,
    legacy: Option<&Path>,
    live_primary: Option<RouteTable>,
    live_fallback: Option<RouteTable>,
    recheck_roots: &impl Fn() -> std::io::Result<()>,
    verify_handback: Option<&dyn Fn() -> Result<(), LifecycleError>>,
) -> Result<ExternalRebindOutcome, LifecycleError> {
    let check_before_publish = || {
        if let Some(verify) = verify_handback {
            verify()?;
        }
        recheck_roots().map_err(route_io)
    };
    if let Some(table) = live_primary {
        let fallback = legacy.zip(live_fallback.as_ref());
        if verify_handback.is_some() && fallback.is_none() {
            // Handback keeps a durable intent until the sole route image is synced.
            let prepared = table
                .prepare_external_rebind_fallback(primary)
                .map_err(route_io)?;
            check_before_publish()?;
            return prepared.publish().map_err(route_io);
        }
        let prepared = table
            .prepare_external_rebind(primary, fallback)
            .map_err(route_io)?;
        if fallback.is_some() {
            check_before_publish()?;
        }
        prepared
            .publish_with_check(recheck_roots)
            .map_err(route_io)?;
        if verify_handback.is_some()
            && let Err(error) =
                std::fs::File::open(primary.parent().unwrap_or_else(|| Path::new(".")))
                    .and_then(|directory| directory.sync_all())
        {
            return Ok(ExternalRebindOutcome::PublishedDurabilityUncertain(error));
        }
        Ok(ExternalRebindOutcome::Published)
    } else {
        let (path, table) = legacy
            .zip(live_fallback)
            .expect("validated effective fallback");
        let prepared = table
            .prepare_external_rebind_fallback(path)
            .map_err(route_io)?;
        check_before_publish()?;
        prepared.publish().map_err(route_io)
    }
}

fn supervisor(
    store: &fl_store::AnyStore,
    env: &LifecycleEnv<'_>,
    persona: &str,
    request: &RebindRequest,
) -> Result<(AgentRecord, Option<HandbackState>), LifecycleError> {
    request.ensure_known_protocol(store, persona)?;
    if request.expected_hosted_hydration_generation.is_some() {
        let agent = active_supervisor(store, persona)?;
        let handback = HandbackState::load(store, env, &agent, request)?;
        Ok((agent, Some(handback)))
    } else {
        reject_pending_handback(store, persona)?;
        Ok((external_supervisor(store, env, persona, request)?, None))
    }
}

fn active_supervisor(
    store: &fl_store::AnyStore,
    persona: &str,
) -> Result<AgentRecord, LifecycleError> {
    let agent = store
        .agent_by_name(persona)?
        .ok_or_else(|| LifecycleError::NotFound(format!("no agent assignment for `{persona}`")))?;
    if agent.status != AgentStatus::Active || !agent.role.has_review_authority() {
        return Err(LifecycleError::Conflict(
            "agent is not an active supervisor".into(),
        ));
    }
    Ok(agent)
}

fn external_supervisor(
    store: &fl_store::AnyStore,
    env: &LifecycleEnv<'_>,
    persona: &str,
    request: &RebindRequest,
) -> Result<AgentRecord, LifecycleError> {
    let agent = active_supervisor(store, persona)?;
    // Refuse unreadable hosted state, including records that ordinary discovery can skip.
    for row in store.list_state(Some(&StateScope::Workspace), Some(StateConcern::Runtime))? {
        let StatePayload::Runtime(runtime) = row.payload else {
            continue;
        };
        if row.slug.starts_with(HOSTED_RESPAWN_STATE_SLUG_PREFIX) {
            let recovery: HostedRespawnState =
                serde_json::from_value(runtime.value).map_err(|_| {
                    LifecycleError::Conflict("cannot verify hosted recovery ownership".into())
                })?;
            if recovery
                .transfer
                .is_some_and(|transfer| request.names_thread(&transfer.thread))
                || recovery
                    .handback
                    .is_some_and(|handback| handback.reserves(request))
            {
                return Err(LifecycleError::Conflict(
                    "operation conflicts with a hosted transfer".into(),
                ));
            }
            continue;
        }
        if !row.slug.starts_with(HOSTED_SLUG_PREFIX)
            || request.skip_unrelated_unknown_hosted_row(&row.slug, &runtime.value, persona)?
        {
            continue;
        }
        let record: HostedSessionRecord = serde_json::from_value(runtime.value).map_err(|_| {
            LifecycleError::Conflict("cannot verify hosted session ownership".into())
        })?;
        let own_persona = record.persona.eq_ignore_ascii_case(persona);
        let active_persona = own_persona
            && is_live_hosted(&record)
            && (record.hosted || record.status == STATUS_DECOMMISSIONING);
        let claimed_thread = (record.hosted || !own_persona)
            && record.vendor.eq_ignore_ascii_case(codex_route::VENDOR_ID)
            && std::iter::once(record.session_id.as_str())
                .chain(record.vendor_session_id.as_deref())
                .chain(record.tombstone_ids.iter().map(String::as_str))
                .any(|id| request.names_thread(id));
        if claimed_thread
            || (active_persona
                && !hosted_handback::allows_stopped_claude_sibling(
                    store, env, &agent, &row.slug, &record,
                )?)
        {
            return Err(LifecycleError::Conflict(
                "operation conflicts with a hosted binding".into(),
            ));
        }
    }
    if load_retired_personas(env.home_override).contains(persona)
        || load_decommissioned_session_ids(env.home_override)
            .iter()
            .any(|id| Uuid::parse_str(id.trim()).ok() == Some(request.successor_thread_id))
    {
        return Err(LifecycleError::Conflict(
            "operation conflicts with a decommissioned binding".into(),
        ));
    }
    Ok(agent)
}

#[derive(PartialEq, Eq)]
struct ProjectCwds {
    allowed_cwds: Vec<String>,
    workspace_anchor: PathBuf,
    workspace: Option<PathBuf>,
    // For a virtual assignment, project directories prove the workspace.
    // They are never eligible as the supervisor's working directory.
    workspace_projects: BTreeMap<String, String>,
}

#[cfg(unix)]
impl ProjectCwds {
    fn watched_paths(&self) -> impl Iterator<Item = &String> {
        self.allowed_cwds
            .iter()
            .chain(self.workspace_projects.values())
    }
}

/// A replicated area path alone cannot establish a local workspace. Every
/// concrete descendant must agree with its local binding and with its peers.
fn marked_workspace(projects: &BTreeMap<String, String>, home: Option<&Path>) -> Option<PathBuf> {
    use crate::hydration::anchored_registered_dir;
    use crate::project_init::{
        binding_config_entries, read_config, resolve_bound_project, user_config_path,
    };
    let config = user_config_path(home)?;
    let entries = binding_config_entries(&read_config(&config).ok()?, &config).ok()?;
    let mut workspace = None;
    for (key, path) in projects {
        let root = anchored_registered_dir(Path::new(path))?;
        let (bound, _) = resolve_bound_project(&entries, key).ok()??;
        if bound != root
            || entries.iter().any(|entry| {
                entry.slug().as_ref() == Some(key)
                    && anchored_registered_dir(Path::new(&entry.root)).as_ref() != Some(&root)
            })
        {
            return None;
        }
        let ancestor = fl_core::find_workspace_root(root.parent()?)?;
        if workspace.as_ref().is_some_and(|known| known != &ancestor) {
            return None;
        }
        workspace = Some(ancestor);
    }
    let workspace = workspace?;
    ["Notes", ".agents/memory"]
        .iter()
        .any(|marker| anchored_registered_dir(&workspace.join(marker)).is_some())
        .then_some(workspace)
}

/// Only a lab manager assigned to the top-level virtual group may use its
/// workspace. A legacy pathless project without children still uses the normal
/// project lookup. Never infer the workspace from the supplied thread cwd.
fn virtual_workspace(
    store: &fl_store::AnyStore,
    env: &LifecycleEnv<'_>,
    agent: &AgentRecord,
    group: &AreaRecord,
    hub_anchor: Option<&Path>,
) -> Result<Option<ProjectCwds>, LifecycleError> {
    let project = agent.project.as_str();
    let areas: BTreeMap<_, _> = store
        .list_areas()?
        .into_iter()
        .map(|area| (area.area_key.clone(), area))
        .collect();
    if agent.role != AgentRole::LabManager
        && !areas
            .values()
            .any(|row| row.parent.as_deref() == Some(project))
    {
        return Ok(None);
    }
    let conflict = || {
        LifecycleError::Conflict(
            "virtual assignment requires a lab manager and one locally verified workspace".into(),
        )
    };
    if agent.role != AgentRole::LabManager
        || group.parent.is_some()
        || areas.get(project) != Some(group)
    {
        return Err(conflict());
    }
    let projects = areas
        .values()
        .filter_map(|row| {
            let path = row.path.as_ref()?;
            let parents = fl_core::authority::complete_parent_chain(&areas, row).ok()?;
            (parents.last() == Some(&project)).then(|| (row.area_key.clone(), path.clone()))
        })
        .collect();
    let root = marked_workspace(&projects, env.home_override).ok_or_else(conflict)?;
    if hub_anchor.is_some_and(|anchor| fl_core::find_workspace_root(anchor).as_ref() != Some(&root))
    {
        return Err(conflict());
    }
    Ok(Some(ProjectCwds {
        allowed_cwds: vec![root.to_str().ok_or_else(conflict)?.into()],
        workspace_anchor: hub_anchor.unwrap_or(&root).to_path_buf(),
        workspace: Some(root),
        workspace_projects: projects,
    }))
}

fn project_cwds(
    store: &fl_store::AnyStore,
    env: &LifecycleEnv<'_>,
    agent: &AgentRecord,
) -> Result<ProjectCwds, LifecycleError> {
    let project = agent.project.as_str();
    let hub_root = env
        .hydration_start
        .or(env.workspace_root)
        .filter(|path| path.is_absolute())
        .and_then(|path| path.canonicalize().ok())
        .filter(|path| path.is_dir())
        .ok_or_else(|| LifecycleError::Conflict("Hub root is unavailable".into()))?;
    if let Some(parent) = env.workspace_root.filter(|_| env.hydration_start.is_some()) {
        let parent = parent.canonicalize().map_err(route_io)?;
        if hub_root == parent || !hub_root.starts_with(&parent) {
            return Err(LifecycleError::Conflict(
                "configured Hub root is outside its workspace anchor".into(),
            ));
        }
    }
    let headless = crate::commands::resolve_home(env.home_override)
        .and_then(|home| home.canonicalize().ok())
        .as_ref()
        == Some(&hub_root);
    let unavailable = || LifecycleError::Conflict("assigned project root is unavailable".into());
    let workspace = (!headless)
        .then(|| fl_core::find_workspace_root(&hub_root))
        .flatten();
    let scope = workspace.as_ref().unwrap_or(&hub_root);
    let area = store.get_area(project)?;
    if agent.role == AgentRole::LabManager && area.is_none() {
        return Err(unavailable());
    }
    if let Some(group) = area.as_ref().filter(|area| area.is_virtual())
        && let Some(roots) =
            virtual_workspace(store, env, agent, group, (!headless).then_some(&hub_root))?
    {
        return Ok(roots);
    }
    let hub_is_project = !headless
        && hub_root
            .file_name()
            .and_then(|name| name.to_str())
            .is_some_and(|name| name.eq_ignore_ascii_case(project));
    let candidate = resolve_project_cwd_for_area(
        store,
        project,
        area.as_ref(),
        (!headless).then_some(scope.as_path()),
        env.home_override,
        true,
    )?
    .or_else(|| hub_is_project.then(|| hub_root.display().to_string()))
    .ok_or_else(unavailable)?;
    let project =
        crate::hydration::anchored_registered_dir(Path::new(&candidate)).ok_or_else(|| {
            LifecycleError::Conflict(
                "assigned project root is unavailable or redirects from its registered path".into(),
            )
        })?;
    let (workspace_anchor, workspace) = if headless {
        // The installed service starts at HOME. Only the anchored assignment can
        // establish its workbench, which may also be a native supervisor's cwd.
        let unmarked =
            || LifecycleError::Conflict("assigned project has no marked workspace ancestor".into());
        let anchor = project.parent().ok_or_else(unmarked)?;
        let workspace = fl_core::find_workspace_root(anchor).ok_or_else(unmarked)?;
        (anchor.to_path_buf(), Some(workspace))
    } else {
        if !project.starts_with(scope)
            || (project == *scope && (workspace.is_some() || !hub_is_project))
        {
            return Err(LifecycleError::Conflict(
                "assigned project root is outside the trusted Hub workspace".into(),
            ));
        }
        (hub_root, workspace)
    };
    let allowed_cwds = std::iter::once(project.as_path())
        .chain(workspace.as_deref())
        .map(|path| {
            path.to_str().map(str::to_owned).ok_or_else(|| {
                LifecycleError::Conflict("assigned project or workspace root is not UTF-8".into())
            })
        })
        .collect::<Result<_, _>>()?;
    Ok(ProjectCwds {
        allowed_cwds,
        workspace_anchor,
        workspace,
        workspace_projects: BTreeMap::new(),
    })
}

#[cfg(unix)]
fn anchored_cwd_identity(cwd: &str) -> Option<(u64, u64)> {
    use std::os::unix::fs::MetadataExt;

    let path = crate::hydration::anchored_registered_dir(Path::new(cwd))?;
    let metadata = path.symlink_metadata().ok()?;
    metadata.is_dir().then(|| (metadata.dev(), metadata.ino()))
}

fn load_layout(
    primary: &Path,
    legacy: Option<&Path>,
) -> Result<(Option<RouteTable>, Option<RouteTable>), LifecycleError> {
    let check_file = |path: &Path| match path.symlink_metadata() {
        Ok(metadata) if metadata.is_file() => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(route_io(error)),
        Ok(_) => Err(LifecycleError::Conflict(
            "rebind requires regular route files".into(),
        )),
    };
    check_file(primary)?;
    let table = RouteTable::read_writer_file(primary).map_err(route_io)?;
    let fallback = legacy
        .map(|path| {
            check_file(path)?;
            if let (Ok(fallback), Ok(primary)) = (path.canonicalize(), primary.canonicalize())
                && fallback == primary
            {
                return Err(LifecycleError::Conflict(
                    "primary and legacy route files resolve to the same path".into(),
                ));
            }
            Ok(RouteTable::read_writer_file(path)
                .map_err(route_io)?
                .unwrap_or_default())
        })
        .transpose()?;
    Ok((table, fallback))
}

fn external_route<'a>(
    primary: Option<&'a RouteTable>,
    legacy: Option<&'a RouteTable>,
    persona: &str,
    request: &RebindRequest,
) -> Result<&'a RouteEntry, LifecycleError> {
    let incumbent = primary
        .or(legacy)
        .and_then(|table| table.get(persona))
        .filter(|entry| entry.external_codex_thread_id().is_some())
        .ok_or_else(|| {
            LifecycleError::Conflict("no explicit external Codex route for supervisor".into())
        })?;
    for table in primary.into_iter().chain(legacy) {
        if table.entries.iter().any(|(key, entry)| {
            let matches_thread = entry.route.canonical_vendor() == codex_route::VENDOR_ID
                && entry
                    .route
                    .session_identity()
                    .is_some_and(|(_, id)| request.names_thread(id));
            let hosted_claim = entry
                .registered_hosted_native_id
                .as_deref()
                .is_some_and(|id| request.names_thread(id))
                || (matches_thread
                    && (entry.hosted_id.is_some() || entry.hydration_generation.is_some()));
            hosted_claim || (key != persona && matches_thread)
        }) {
            return Err(LifecycleError::Conflict(
                "Codex thread is bound to another persona or hosted route".into(),
            ));
        }
    }
    if incumbent
        .external_codex_thread_id()
        .and_then(|id| Uuid::parse_str(id.trim()).ok())
        != Some(request.expected_incumbent_thread_id)
    {
        return Err(LifecycleError::Conflict(
            "expected incumbent Codex thread no longer matches".into(),
        ));
    }
    if let Some(fallback) = primary.and(legacy).and_then(|table| table.get(persona)) {
        let matches_predecessor = fallback.route.codex_binding().is_some_and(|binding| {
            binding
                .normalized_thread_id()
                .and_then(|id| Uuid::parse_str(id).ok())
                == Some(request.expected_incumbent_thread_id)
                && binding.cwd().is_none_or(|cwd| {
                    incumbent
                        .route
                        .codex_binding()
                        .and_then(|route| route.cwd())
                        == Some(cwd)
                })
        });
        // A process can crash between publishing the fallback and the primary. A
        // new request must prove the same transition again before finishing it.
        let exact_staged_successor = fallback.external_rebind_from
            == Some(request.expected_incumbent_thread_id)
            && fallback.external_codex_thread_id().is_some()
            && fallback.route == request.successor_route();
        if !matches_predecessor && !exact_staged_successor {
            return Err(LifecycleError::Conflict(
                "legacy route conflicts with the external Codex rebind".into(),
            ));
        }
    }
    Ok(incumbent)
}

fn route_io(error: std::io::Error) -> LifecycleError {
    if let Some(conflict @ LifecycleError::Conflict(_)) = error
        .get_ref()
        .and_then(|source| source.downcast_ref::<LifecycleError>())
    {
        return conflict.clone();
    }
    if error.kind() == std::io::ErrorKind::TimedOut {
        LifecycleError::Conflict(error.to_string())
    } else {
        LifecycleError::Store(error.to_string())
    }
}

#[cfg(all(test, unix))]
mod tests {
    mod launch_daemon;

    use super::*;
    use crate::api::{HttpRequest, HttpResponse, handle_http_request};
    use crate::tests::{serve_mock_codex_control, test_hub_state_at};
    use hosted_handback::{HandbackFailure, TEST_HANDBACK_FAILURE};
    use std::fs;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::thread::JoinHandle;
    use tempfile::TempDir;

    const OLD: &str = "10000000-0000-4000-8000-000000000001";
    const NEW: &str = "10000000-0000-4000-8000-000000000002";
    const OTHER: &str = "10000000-0000-4000-8000-000000000003";
    const STALE: &str = "10000000-0000-4000-8000-000000000004";
    const CLAUDE_HISTORY: &str = "10000000-0000-4000-8000-000000000005";
    const ANTIGRAVITY_TOMBSTONE: &str = "10000000-0000-4000-8000-000000000006";
    const ENDPOINT: &str = "/api/v1/agents/fixture-lead/rebind-external-codex";
    const PERSONA: &str = "fixture-lead";
    const OWNER: &str = "Bearer owner-tok-secret";
    const PEER: &str = "Bearer peer-tok-secret";

    struct Fixture {
        _temp: TempDir,
        hub: HubState,
        workspace: PathBuf,
        project: PathBuf,
        routes: PathBuf,
        home: PathBuf,
        assigned: AgentRecord,
    }

    impl Fixture {
        fn new() -> Self {
            Self::at_project("FixtureProject")
        }

        fn with_nested_binding() -> Self {
            let fixture = Self::at_project("group/checkout");
            write_named_binding(&fixture.home, &fixture.project);
            fixture
        }

        fn at_project(path: &str) -> Self {
            let temp = TempDir::new().unwrap();
            let home = temp.path().join("home");
            let workspace = temp.path().join("workspace");
            let project = workspace.join(path);
            fs::create_dir_all(workspace.join("Notes")).unwrap();
            fs::create_dir_all(&project).unwrap();
            let hub = test_hub_state_at(&temp, &project, &home);
            let routes = discovery::route_table_path(Some(&home)).unwrap();
            let assigned = hub
                .open_store()
                .unwrap()
                .register_agent(RegisterAgentArgs {
                    display_name: PERSONA.into(),
                    email: Some("fixture@example.org".into()),
                    project: "fixtureproject".into(),
                    role: AgentRole::Lead,
                    extra_areas: vec!["notes".into()],
                    create_area: true,
                    replace: false,
                    at: stamp::now(),
                    by: "fixture".into(),
                })
                .unwrap();
            add_route(&routes, PERSONA, OLD, &project);
            add_route(&routes, "unrelated", OTHER, &project);
            Self {
                _temp: temp,
                hub,
                workspace,
                project,
                routes,
                home,
                assigned,
            }
        }

        fn payload(&self) -> Value {
            json!({
                "expected_incumbent_thread_id": OLD,
                "successor_thread_id": NEW,
                "successor_cwd": self.workspace,
            })
        }

        fn post(&self, authorization: &str, payload: &Value) -> HttpResponse {
            handle_http_request(
                &self.hub,
                &HttpRequest::new("POST", ENDPOINT)
                    .with_header("authorization", authorization)
                    .with_json_body(payload),
            )
        }

        fn route(&self, persona: &str) -> RouteEntry {
            RouteTable::load_for_write(Some(&self.routes))
                .unwrap()
                .get(persona)
                .unwrap()
                .clone()
        }

        fn serve(
            &self,
            mut respond: impl FnMut(&Value) -> Option<Value> + Send + 'static,
        ) -> JoinHandle<Vec<String>> {
            self.serve_proofs(1, move |_, request| respond(request))
        }

        fn serve_proofs(
            &self,
            count: usize,
            mut respond: impl FnMut(usize, &Value) -> Option<Value> + Send + 'static,
        ) -> JoinHandle<Vec<String>> {
            let socket = self
                .home
                .join(".codex/app-server-control/app-server-control.sock");
            fs::create_dir_all(socket.parent().unwrap()).unwrap();
            let listener = std::os::unix::net::UnixListener::bind(&socket).unwrap();
            let registration = fl_wire::test_isolation::register_unix_socket(&socket).unwrap();
            listener.set_nonblocking(true).unwrap();
            std::thread::spawn(move || {
                let _registration = registration;
                let mut methods = Vec::new();
                for proof in 0..count {
                    let deadline = Instant::now() + Duration::from_secs(5);
                    let stream = loop {
                        match listener.accept() {
                            Ok((stream, _)) => break stream,
                            Err(error)
                                if error.kind() == std::io::ErrorKind::WouldBlock
                                    && Instant::now() < deadline =>
                            {
                                std::thread::sleep(Duration::from_millis(5));
                            }
                            Err(error) => {
                                panic!("Codex fixture did not receive proof {proof}: {error}")
                            }
                        }
                    };
                    stream.set_nonblocking(false).unwrap();
                    methods.extend(serve_mock_codex_control(stream, |request| {
                        respond(proof, request)
                    }));
                }
                methods
            })
        }

        fn native(
            &self,
            archive: bool,
            successor_id: &'static str,
            successor_at_project: bool,
            successor_status: &'static str,
            on_successor_read: impl FnOnce() + Send + 'static,
        ) -> JoinHandle<Vec<String>> {
            self.native_with_init(
                archive,
                successor_id,
                successor_at_project,
                successor_status,
                || {},
                on_successor_read,
            )
        }

        #[allow(clippy::too_many_arguments)]
        fn native_with_init(
            &self,
            archive: bool,
            successor_id: &'static str,
            successor_at_project: bool,
            successor_status: &'static str,
            on_initialize: impl FnOnce() + Send + 'static,
            on_successor_read: impl FnOnce() + Send + 'static,
        ) -> JoinHandle<Vec<String>> {
            let old_cwd = self.project.clone();
            let new_cwd = if successor_at_project {
                self.project.clone()
            } else {
                self.workspace.clone()
            };
            let mut on_initialize = Some(on_initialize);
            let mut on_successor_read = Some(on_successor_read);
            self.serve(move |request| {
                let params = &request["params"];
                Some(match request["method"].as_str().unwrap() {
                    "initialize" => {
                        on_initialize.take().unwrap()();
                        assert_eq!(params["capabilities"]["experimentalApi"], true);
                        json!({})
                    }
                    "thread/read" if params["threadId"] == OLD => {
                        assert_eq!(params["includeTurns"], false);
                        json!({"thread":{"id":OLD, "cwd":old_cwd, "status":{"type":"notLoaded"}}})
                    }
                    "thread/list" => {
                        assert_eq!(params, &json!({"archived":true, "limit":100, "cwd":old_cwd}));
                        let data = if archive { json!([{"id":OLD, "cwd":old_cwd}]) } else { json!([]) };
                        json!({"data":data, "nextCursor":null})
                    }
                    "thread/read" => {
                        assert_eq!(params, &json!({"threadId":NEW, "includeTurns":false}));
                        on_successor_read.take().unwrap()();
                        json!({"thread":{"id":successor_id, "cwd":new_cwd, "status":{"type":successor_status}}})
                    }
                    other => panic!("unexpected native method {other}"),
                })
            })
        }
    }

    fn write_named_binding(home: &Path, root: &Path) {
        let config = crate::project_init::user_config_path(Some(home)).unwrap();
        let root = toml_edit::Value::from(root.to_str().unwrap());
        crate::project_init::write_atomic(
            &config,
            &format!("[[project]]\nname = 'fixtureproject'\nroot = {root}\ncwd = 'workspace'\n"),
        )
        .unwrap();
    }

    fn add_route(routes: &Path, persona: &str, thread: &str, cwd: &Path) {
        let _writer = RouteTable::lock_registration_file(routes).unwrap();
        let mut table = RouteTable::load_for_write(Some(routes)).unwrap();
        table.upsert_explicit(
            persona,
            VendorRoute::codex(thread.into(), Some(cwd.into())),
            stamp::now(),
        );
        table.save(Some(routes)).unwrap();
    }

    const GENERATION: &str = "10000000-0000-7000-8000-000000000001";

    #[derive(Debug)]
    struct HandbackRuntime {
        stream: fl_host_proto::StreamId,
        current_host: fl_host_proto::HostInstance,
        launch_daemon: launch_daemon::FixtureDaemon,
        running: std::cell::Cell<bool>,
        stops: std::cell::Cell<usize>,
        exact_stop_calls: std::cell::Cell<usize>,
        fail_stop_stage_write: std::cell::Cell<bool>,
        sibling_alive: std::cell::Cell<bool>,
        sibling_slot_occupied: std::cell::Cell<bool>,
        vacancy_checked: Arc<AtomicBool>,
    }

    impl SessionRuntime for HandbackRuntime {
        fn spawn(
            &self,
            _: &str,
            _: &str,
            _: Option<&str>,
            _: Option<&LaunchSpec>,
            _: &str,
        ) -> bool {
            panic!("handback must never spawn")
        }

        fn kill(&self, _: &str, _: &str) -> bool {
            panic!("handback must stop only the exact transfer stream")
        }

        fn exists(&self, target: &str) -> bool {
            self.presence(target) == RuntimePresence::Alive
        }

        fn owns(&self, _: &str, _: &str) -> bool {
            panic!("handback must use exact stream ownership")
        }

        fn presence(&self, target: &str) -> RuntimePresence {
            let alive = if target == hosted_tmux_target(codex_route::VENDOR_ID, PERSONA) {
                self.running.get()
            } else {
                assert_eq!(
                    target,
                    hosted_tmux_target(fl_core::permissions::Vendor::Claude.as_str(), PERSONA),
                    "decommissioned sibling must not trigger a runtime probe"
                );
                self.sibling_alive.get()
            };
            if alive {
                RuntimePresence::Alive
            } else {
                RuntimePresence::Gone
            }
        }

        fn preflight_implicit_spawn(
            &self,
            target: &str,
        ) -> Result<NativeSpawnAdmission, LifecycleError> {
            Ok(
                if self.exists(target)
                    || (target != hosted_tmux_target(codex_route::VENDOR_ID, PERSONA)
                        && self.sibling_slot_occupied.get())
                {
                    NativeSpawnAdmission::NativeOccupied
                } else {
                    NativeSpawnAdmission::NativeVacant
                },
            )
        }

        fn native_host_instance(&self) -> Option<fl_host_proto::HostInstance> {
            Some(self.current_host.clone())
        }

        fn owns_host_stream(&self, stream: &fl_host_proto::StreamId, id: &str) -> bool {
            assert_eq!(stream, &self.stream);
            assert_eq!(id, hosted_fixture_id());
            self.running.get()
        }

        fn stop_transfer_stream(
            &self,
            host: Option<&fl_host_proto::HostInstance>,
            stream: Option<&fl_host_proto::StreamId>,
            id: &str,
        ) -> Result<(), LifecycleError> {
            assert_eq!(host, Some(&self.current_host));
            assert_eq!(id, hosted_fixture_id());
            if let Some(stream) = stream {
                assert_eq!(stream, &self.stream);
                self.exact_stop_calls.set(self.exact_stop_calls.get() + 1);
                if self.running.replace(false) {
                    self.stops.set(self.stops.get() + 1);
                    if self.fail_stop_stage_write.replace(false) {
                        TEST_RESPAWN_SAVE_FAILURE.with(|flag| flag.set(true));
                    }
                }
            } else if self.running.get() {
                return Err(LifecycleError::Conflict(
                    "fixture native slot is occupied".into(),
                ));
            } else {
                self.vacancy_checked.store(true, Ordering::SeqCst);
            }
            Ok(())
        }
    }

    fn hosted_fixture_id() -> String {
        format!("{}:{PERSONA}", codex_route::VENDOR_ID)
    }

    fn historical_antigravity_id() -> String {
        format!(
            "{}:{PERSONA}",
            fl_core::permissions::Vendor::Antigravity.as_str()
        )
    }

    impl Fixture {
        fn seed_handback(&self) -> HandbackRuntime {
            let store = self.hub.open_store().unwrap();
            let record = |id: &str| {
                record_for_target(
                    &*store,
                    &SessionTarget {
                        raw_id: id.into(),
                        session_id: id.into(),
                        persona: PERSONA.into(),
                        discovered_id: id.into(),
                        hosted: None,
                        selected_stream: None,
                    },
                )
                .unwrap()
            };
            let mut sibling = record(&format!(
                "{}:{PERSONA}",
                fl_core::permissions::Vendor::Claude.as_str()
            ));
            sibling.hosted = true;
            sibling.runtime_spawned = true;
            sibling.tmux_target = Some(hosted_tmux_target(&sibling.vendor, PERSONA));
            sibling.status = STATUS_STOPPED.into();
            sibling.stop_reason = Some(STOP_REASON_CLEAN_EXIT.into());
            sibling.restart_policy = "on-failure".into();
            sibling.vendor_session_id = Some(CLAUDE_HISTORY.into());
            persist_hosted_session(&*store, &sibling, "fixture").unwrap();

            let mut historical = record(&historical_antigravity_id());
            historical.hosted = true;
            historical.status = STATUS_DECOMMISSIONED.into();
            let old_target = hosted_tmux_target(&historical.vendor, PERSONA);
            historical.host_session_id = host_session_id_for_target(Some(&old_target));
            historical.tmux_target = Some(old_target);
            historical.tombstone_ids.push(ANTIGRAVITY_TOMBSTONE.into());
            persist_hosted_session(&*store, &historical, "fixture").unwrap();
            drop(store);
            fl_wire::identity::save_decommissioned_session_ids(
                Some(&self.home),
                &BTreeSet::from([ANTIGRAVITY_TOMBSTONE.into()]),
            )
            .unwrap();
            self.seed_hosted_launch(OLD, GENERATION)
        }

        fn seed_hosted_launch(&self, thread: &str, generation: &str) -> HandbackRuntime {
            let id = hosted_fixture_id();
            let store = self.hub.open_store().unwrap();
            let mut hosted = record_for_target(
                &*store,
                &SessionTarget {
                    raw_id: id.clone(),
                    session_id: id.clone(),
                    persona: PERSONA.into(),
                    discovered_id: id.clone(),
                    hosted: None,
                    selected_stream: None,
                },
            )
            .unwrap();
            hosted.hosted = true;
            hosted.runtime_spawned = true;
            hosted.supervisor_transfer = true;
            hosted.restart_policy = "on-failure".into();
            hosted.hydration_generation = Some(generation.into());
            hosted.vendor_session_id = Some(thread.into());
            hosted.cwd = Some(self.project.display().to_string());
            let target = hosted_tmux_target(codex_route::VENDOR_ID, PERSONA);
            hosted.tmux_target = Some(target.clone());
            persist_hosted_session(&*store, &hosted, "fixture").unwrap();

            let host = fl_host_proto::HostInstance::new([6; 16]);
            let stream = fl_host_proto::StreamId {
                host: host.clone(),
                session: exact_host_unit(&target, &id).unwrap(),
                epoch: fl_host_proto::SessionEpoch(7),
            };
            let launch_daemon = launch_daemon::FixtureDaemon::start(thread, &self.project);
            let mut transfer = SupervisorTransfer::capture(
                &api::lifecycle_env(&self.hub),
                PERSONA,
                generation,
                AllocatedSupervisorThread {
                    id: thread.into(),
                    host: host.clone(),
                },
                Some(&CheckedVendorConfig {
                    home: self.home.clone(),
                    daemon_expected: true,
                    daemon: Some(launch_versions::DaemonEvidence::capture(
                        launch_daemon.endpoint(),
                    )),
                }),
                Some(&self.assigned),
                self.assigned.id.clone(),
                None,
            )
            .unwrap();
            transfer.stream = Some(stream.clone());
            let mut recovery = load_hosted_respawn_state(&*store, &id).unwrap();
            recovery.transfer = Some(transfer);
            save_hosted_respawn_state(&*store, &id, &recovery, "fixture").unwrap();

            let mut routes = RouteTable::load_for_write(Some(&self.routes)).unwrap();
            routes.entries.remove(PERSONA);
            routes.upsert_explicit_with_meta(
                PERSONA,
                VendorRoute::codex(thread.into(), Some(self.project.clone())),
                stamp::now(),
                Some(id),
                Some(generation.into()),
                false,
            );
            assert!(
                routes
                    .get(PERSONA)
                    .unwrap()
                    .registered_hosted_launch(PERSONA)
                    .is_some()
            );
            routes.save(Some(&self.routes)).unwrap();

            HandbackRuntime {
                stream,
                current_host: host,
                launch_daemon,
                running: std::cell::Cell::new(true),
                stops: std::cell::Cell::new(0),
                exact_stop_calls: std::cell::Cell::new(0),
                fail_stop_stage_write: std::cell::Cell::new(false),
                sibling_alive: std::cell::Cell::new(false),
                sibling_slot_occupied: std::cell::Cell::new(false),
                vacancy_checked: Arc::new(AtomicBool::new(false)),
            }
        }

        fn handback_request(&self) -> RebindRequest {
            let mut payload = self.payload();
            payload["expected_hosted_hydration_generation"] = json!(GENERATION);
            serde_json::from_value(payload).unwrap()
        }

        fn handback(
            &self,
            runtime: &HandbackRuntime,
            request: RebindRequest,
            fallback: Option<&Path>,
        ) -> Result<Value, LifecycleError> {
            let env = LifecycleEnv {
                runtime,
                spawn_runtime: true,
                ..api::lifecycle_env(&self.hub)
            };
            rebind_with_runtime(&self.hub, &env, PERSONA, request, &self.routes, fallback)
        }

        fn prove_handback(&self, archive: bool) -> JoinHandle<Vec<String>> {
            let proofs = if archive {
                vec![(true, "active"); 3]
            } else {
                vec![(false, "active")]
            };
            self.prove_handback_from(OLD, NEW, proofs)
        }

        fn prove_handback_from(
            &self,
            old: &'static str,
            new: &'static str,
            proofs: Vec<(bool, &'static str)>,
        ) -> JoinHandle<Vec<String>> {
            self.serve_handback_proofs(old, new, proofs.len(), move |proof| proofs[proof])
        }

        fn serve_handback_proofs(
            &self,
            old: &'static str,
            new: &'static str,
            count: usize,
            evidence: impl Fn(usize) -> (bool, &'static str) + Send + 'static,
        ) -> JoinHandle<Vec<String>> {
            let _ = fs::remove_file(
                self.home
                    .join(".codex/app-server-control/app-server-control.sock"),
            );
            let old_cwd = self.project.clone();
            let new_cwd = self.workspace.clone();
            let route_file = self.routes.clone();
            self.serve_proofs(count, move |proof, request| {
                let params = &request["params"];
                Some(match request["method"].as_str().unwrap() {
                    "initialize" => {
                        if proof > 0 {
                            let mut lock_path = route_file.as_os_str().to_os_string();
                            lock_path.push(".registration.lock");
                            let file = fs::OpenOptions::new().write(true).open(lock_path).unwrap();
                            assert!(matches!(file.try_lock(), Err(fs::TryLockError::WouldBlock)));
                        }
                        json!({})
                    }
                    "thread/read" if params["threadId"] == old => {
                        json!({"thread":{"id":old, "cwd":old_cwd, "status":{"type":"notLoaded"}}})
                    }
                    "thread/list" => {
                        let (archive, _) = evidence(proof);
                        json!({
                            "data":if archive { json!([{"id":old, "cwd":old_cwd}]) } else { json!([]) },
                            "nextCursor":null,
                        })
                    }
                    "thread/read" => {
                        assert_eq!(params["threadId"], new);
                        let (_, status) = evidence(proof);
                        json!({"thread":{"id":new, "cwd":new_cwd, "status":{"type":status}}})
                    }
                    other => panic!("unexpected native method {other}"),
                })
            })
        }

        fn update_receipt(&self, update: impl FnOnce(&mut Value)) {
            let store = self.hub.open_store().unwrap();
            let id = hosted_fixture_id();
            let mut recovery = load_hosted_respawn_state(&*store, &id).unwrap();
            let mut receipt = serde_json::to_value(recovery.handback.take().unwrap()).unwrap();
            update(&mut receipt);
            recovery.handback = Some(serde_json::from_value(receipt).unwrap());
            save_hosted_respawn_state(&*store, &id, &recovery, "fixture").unwrap();
        }
    }

    #[test]
    #[cfg_attr(not(target_os = "linux"), ignore = "requires Linux daemon credentials")]
    fn hosted_handback_preserves_assignment_and_all_in_memory_prompt_intents() {
        let fixture = Fixture::new();
        let runtime = fixture.seed_handback();
        let unrelated = fixture.route("unrelated");
        let keys = [OLD, NEW, PERSONA, &hosted_fixture_id()];
        {
            let mut queues = fixture.hub.prompt_queues.lock().unwrap();
            for (index, key) in keys.into_iter().enumerate() {
                queues.enqueue_at(
                    key,
                    crate::DirectPromptInput {
                        queue_target: None,
                        claude_terminal: false,
                        claude_binding: None,
                        intended_vendor: Some(codex_route::VENDOR_ID.into()),
                        intended_codex_thread_id: Some(if key == NEW { NEW } else { OLD }.into()),
                        codex_registration: None,
                        persona: Some(PERSONA.into()),
                        prompt: format!("draft {key}"),
                        effective_body: format!("draft {key}"),
                        by: "owner".into(),
                        attachments: vec![],
                    },
                    index as u64,
                    None,
                );
                queues.queues.get_mut(key).unwrap()[0].retained_as_draft = index % 2 == 0;
            }
        }
        let queues =
            || serde_json::to_value(&fixture.hub.prompt_queues.lock().unwrap().queues).unwrap();
        let before = queues();

        let store = fixture.hub.open_store().unwrap();
        let siblings_before = list_hosted_sessions(&*store).unwrap();
        drop(store);
        for _ in 0..2 {
            let server = fixture.prove_handback(true);
            fixture
                .handback(&runtime, fixture.handback_request(), None)
                .unwrap();
            assert_eq!(server.join().unwrap().len(), 15);
        }
        assert_eq!(runtime.stops.get(), 1);
        assert_eq!(fixture.route(PERSONA).external_codex_thread_id(), Some(NEW));
        assert_eq!(
            fixture.route(PERSONA).external_rebind_from,
            Some(OLD.parse().unwrap())
        );
        assert_eq!(fixture.route("unrelated"), unrelated);
        assert_eq!(queues(), before);
        let store = fixture.hub.open_store().unwrap();
        assert_eq!(
            store.agent_by_name(PERSONA).unwrap(),
            Some(fixture.assigned.clone())
        );
        let id = hosted_fixture_id();
        let old = get_hosted_session_by_id(&*store, &id).unwrap().unwrap();
        assert!(is_decommissioned(&old));
        assert_eq!(old.hydration_generation, None);
        assert!(!old.runtime_spawned);
        assert!(!load_retired_personas(Some(&fixture.home)).contains(PERSONA));
        assert_eq!(
            load_decommissioned_session_ids(Some(&fixture.home)),
            BTreeSet::from([OLD.into(), ANTIGRAVITY_TOMBSTONE.into()])
        );
        let recovery = load_hosted_respawn_state(&*store, &id).unwrap();
        assert!(recovery.transfer.is_none());
        assert!(fence_hydration_register(&*store, PERSONA, Some(GENERATION)).is_err());
        let after = list_hosted_sessions(&*store).unwrap();
        let siblings = |rows: Vec<HostedSessionRecord>| {
            rows.into_iter()
                .filter(|row| row.session_id != id)
                .collect::<Vec<_>>()
        };
        assert_eq!(siblings(after), siblings(siblings_before));
    }

    #[test]
    fn hosted_handback_fails_closed_before_stopping_or_publishing() {
        let fixture = Fixture::new();
        let mut runtime = fixture.seed_handback();
        let original = fs::read(&fixture.routes).unwrap();
        let fallback = fixture._temp.path().join("durable/routes.json");

        let mut payload = fixture.payload();
        payload["expected_hosted_hydration_generation"] = json!(GENERATION);
        assert_eq!(fixture.post(PEER, &payload).status, 403);
        assert_eq!(fixture.post(OWNER, &fixture.payload()).status, 409);

        let mut stale = fixture.handback_request();
        stale.expected_hosted_hydration_generation = Some(next_hydration_generation());
        assert!(fixture.handback(&runtime, stale, Some(&fallback)).is_err());

        let server = fixture.prove_handback(false);
        assert!(
            fixture
                .handback(&runtime, fixture.handback_request(), Some(&fallback))
                .is_err()
        );
        assert_eq!(server.join().unwrap().len(), 4);

        runtime.current_host = fl_host_proto::HostInstance::new([9; 16]);
        let server = fixture.prove_handback_from(OLD, NEW, vec![(true, "active")]);
        assert!(
            fixture
                .handback(&runtime, fixture.handback_request(), Some(&fallback))
                .unwrap_err()
                .to_string()
                .contains("Host instance")
        );
        server.join().unwrap();
        runtime.current_host = runtime.stream.host.clone();

        runtime.sibling_alive.set(true);
        let server = fixture.prove_handback_from(OLD, NEW, vec![(true, "active")]);
        assert!(
            fixture
                .handback(&runtime, fixture.handback_request(), Some(&fallback))
                .unwrap_err()
                .to_string()
                .contains("sibling")
        );
        server.join().unwrap();
        runtime.sibling_alive.set(false);

        let claude = fl_core::permissions::Vendor::Claude.as_str();
        let mut routes = RouteTable::default();
        // Hosted metadata is enough to make this a competing claim even without a live sibling.
        routes.upsert_explicit_with_meta(
            PERSONA,
            VendorRoute::Claude {
                session_id: OTHER.into(),
                socket_path: fixture.home.join("unused.sock"),
                pid: 0,
                key_path: None,
            },
            stamp::now(),
            Some(format!("{claude}:{PERSONA}")),
            Some(next_hydration_generation()),
            false,
        );
        routes.save(Some(&fallback)).unwrap();
        assert!(
            fixture
                .handback(&runtime, fixture.handback_request(), Some(&fallback))
                .is_err()
        );
        assert_eq!(fs::read(&fixture.routes).unwrap(), original);
        assert_eq!(runtime.stops.get(), 0);
        assert!(runtime.running.get());
        let store = fixture.hub.open_store().unwrap();
        assert!(handback_for_persona(&*store, PERSONA).unwrap().is_none());
    }

    #[test]
    #[cfg_attr(not(target_os = "linux"), ignore = "requires Linux daemon credentials")]
    fn hosted_handback_resumes_after_stop_and_discovery_prune() {
        retry_interrupted_handback(false);
    }

    #[test]
    #[cfg_attr(not(target_os = "linux"), ignore = "requires Linux daemon credentials")]
    fn hosted_handback_resumes_after_staging_fallback() {
        retry_interrupted_handback(true);
    }

    fn retry_interrupted_handback(staged_fallback: bool) {
        let fixture = Fixture::new();
        let runtime = fixture.seed_handback();
        let fallback = fixture._temp.path().join("durable/routes.json");
        TEST_HANDBACK_FAILURE.with(|fail| fail.set(Some(HandbackFailure::ClearTransfer)));
        let server = fixture.prove_handback_from(OLD, NEW, vec![(true, "active"); 2]);
        let interrupted = fixture.handback(&runtime, fixture.handback_request(), Some(&fallback));
        server.join().unwrap();
        assert!(
            interrupted
                .unwrap_err()
                .to_string()
                .contains("injected handback write failure")
        );
        assert_eq!(runtime.stops.get(), 1);
        assert_eq!(
            fixture.route(PERSONA).route.session_identity().unwrap().1,
            OLD
        );
        let mut staged = RouteTable::read_writer_file(&fallback).unwrap().unwrap();
        assert_eq!(
            staged
                .get(PERSONA)
                .unwrap()
                .route
                .session_identity()
                .unwrap()
                .1,
            OLD
        );
        let id = hosted_fixture_id();
        {
            let store = fixture.hub.open_store().unwrap();
            let record = get_hosted_session_by_id(&*store, &id).unwrap().unwrap();
            assert!(is_decommissioned(&record));
            assert!(load_decommissioned_session_ids(Some(&fixture.home)).contains(OLD));
            assert!(
                load_hosted_respawn_state(&*store, &id)
                    .unwrap()
                    .transfer
                    .is_some()
            );
            let target = SessionTarget::resolve(&*store, &id, None).unwrap();
            assert!(
                authorize_teardown(
                    &*store,
                    &api::lifecycle_env(&fixture.hub),
                    &target,
                    Caller::Owner
                )
                .is_err()
            );
            let spin = SpinUpRequest {
                persona: PERSONA.into(),
                project: fixture.assigned.project.clone(),
                role: "lead".into(),
                vendor: codex_route::VENDOR_ID.into(),
                ..Default::default()
            };
            assert!(
                spin_up(
                    &*store,
                    &api::lifecycle_env(&fixture.hub),
                    &spin,
                    "owner",
                    Caller::Owner
                )
                .unwrap_err()
                .to_string()
                .contains("handback is pending")
            );
            assert!(
                restart_hosted_session(&*store, &api::lifecycle_env(&fixture.hub), &id, "owner")
                    .unwrap_err()
                    .to_string()
                    .contains("handback is pending")
            );

            if staged_fallback {
                // Simulate a crash after the fallback rename, before the primary rename.
                let mut state = load_hosted_respawn_state(&*store, &id).unwrap();
                state.transfer = None;
                save_hosted_respawn_state(&*store, &id, &state, "fixture").unwrap();
            }
        }
        if staged_fallback {
            staged.entries.remove(PERSONA);
            staged.upsert_external_rebind(
                PERSONA,
                OLD.parse().unwrap(),
                NEW.parse().unwrap(),
                fixture.workspace.clone(),
                stamp::now(),
            );
            let _ = staged.publish_external_rebind_fallback(&fallback).unwrap();
        } else {
            discovery::scan_and_save_route_table(fixture.hub.route_files());
            assert!(
                RouteTable::read_writer_file(&fixture.routes)
                    .unwrap()
                    .unwrap()
                    .get(PERSONA)
                    .is_none()
            );
        }

        let mut wrong = fixture.handback_request();
        wrong.successor_thread_id = OTHER.parse().unwrap();
        assert!(fixture.handback(&runtime, wrong, Some(&fallback)).is_err());
        let server = fixture.prove_handback(true);
        fixture
            .handback(&runtime, fixture.handback_request(), Some(&fallback))
            .unwrap();
        server.join().unwrap();
        assert_eq!(runtime.stops.get(), 1);
        assert_eq!(fixture.route(PERSONA).external_codex_thread_id(), Some(NEW));
        assert_eq!(
            RouteTable::read_writer_file(&fallback)
                .unwrap()
                .unwrap()
                .get(PERSONA)
                .unwrap()
                .external_codex_thread_id(),
            Some(NEW),
        );
    }

    #[test]
    fn hosted_handback_rejects_collision_or_live_state_on_decommissioned_sibling() {
        let fixture = Fixture::new();
        let runtime = fixture.seed_handback();
        let original_route = fs::read(&fixture.routes).unwrap();
        let id = historical_antigravity_id();
        let store = fixture.hub.open_store().unwrap();
        let sibling = get_hosted_session_by_id(&*store, &id).unwrap().unwrap();
        drop(store);
        let changes: [fn(&mut HostedSessionRecord); 6] = [
            |row| row.tombstone_ids.push(NEW.into()),
            |row| row.vendor_session_id = Some(OLD.into()),
            |row| row.hydration_generation = Some(GENERATION.into()),
            |row| row.hydration_generation = Some(next_hydration_generation()),
            |row| row.runtime_spawned = true,
            |row| row.persona = PERSONA.to_ascii_uppercase(),
        ];
        for change in changes {
            let mut row = sibling.clone();
            change(&mut row);
            let store = fixture.hub.open_store().unwrap();
            persist_hosted_session(&*store, &row, "fixture").unwrap();
            drop(store);
            assert!(matches!(
                fixture.handback(&runtime, fixture.handback_request(), None),
                Err(LifecycleError::Conflict(message)) if message.contains("hosted binding")
                    || message.contains("may still run or recover")
            ));
        }
        assert_eq!(runtime.exact_stop_calls.get(), 0);
        assert_eq!(fs::read(&fixture.routes).unwrap(), original_route);
    }

    #[test]
    fn hosted_handback_refreshes_native_proofs_before_stopping() {
        let fixture = Fixture::new();
        let runtime = fixture.seed_handback();
        let original_route = fs::read(&fixture.routes).unwrap();
        for (refreshed, expected, method_count) in [
            ((false, "active"), "archived thread list", 9),
            ((true, "notLoaded"), "successor is not loaded", 10),
        ] {
            let server = fixture.prove_handback_from(OLD, NEW, vec![(true, "active"), refreshed]);
            assert!(matches!(
                fixture.handback(&runtime, fixture.handback_request(), None),
                Err(LifecycleError::Conflict(message)) if message.contains(expected)
            ));
            assert_eq!(server.join().unwrap().len(), method_count);
        }
        assert_eq!(runtime.exact_stop_calls.get(), 0);
        assert_eq!(fs::read(&fixture.routes).unwrap(), original_route);
        let store = fixture.hub.open_store().unwrap();
        assert!(handback_for_persona(&*store, PERSONA).unwrap().is_none());
    }

    #[test]
    #[cfg_attr(not(target_os = "linux"), ignore = "requires Linux daemon credentials")]
    fn hosted_handback_rechecks_successor_after_host_cleanup_before_publishing() {
        let fixture = Fixture::new();
        let runtime = fixture.seed_handback();
        let fallback = fixture._temp.path().join("durable-routes.json");
        let original = fs::read(&fixture.routes).unwrap();
        fs::write(&fallback, &original).unwrap();
        let vacancy_checked = Arc::clone(&runtime.vacancy_checked);
        let server = fixture.serve_handback_proofs(OLD, NEW, 3, move |proof| {
            let released = vacancy_checked.load(Ordering::SeqCst);
            assert_eq!(released, proof == 2);
            (true, if released { "notLoaded" } else { "active" })
        });
        assert!(matches!(
            fixture.handback(&runtime, fixture.handback_request(), Some(&fallback)),
            Err(LifecycleError::Conflict(message)) if message.contains("successor is not loaded")
        ));
        assert_eq!(server.join().unwrap().len(), 15);
        for path in [&fixture.routes, &fallback] {
            assert_eq!(fs::read(path).unwrap(), original);
        }

        let store = fixture.hub.open_store().unwrap();
        let id = hosted_fixture_id();
        let record = get_hosted_session_by_id(&*store, &id).unwrap().unwrap();
        assert!(is_decommissioned(&record));
        assert!(load_decommissioned_session_ids(Some(&fixture.home)).contains(OLD));
        let recovery = load_hosted_respawn_state(&*store, &id).unwrap();
        assert!(recovery.transfer.is_none());
        let receipt = serde_json::to_value(recovery.handback.unwrap()).unwrap();
        assert_eq!(receipt["runtime_released"], true);
        assert_eq!(receipt["published"], false);
        drop(store);

        let server = fixture.prove_handback(true);
        fixture
            .handback(&runtime, fixture.handback_request(), Some(&fallback))
            .unwrap();
        server.join().unwrap();
        assert_eq!(runtime.exact_stop_calls.get(), 1);
        for path in [&fixture.routes, &fallback] {
            let table = RouteTable::read_writer_file(path).unwrap().unwrap();
            assert_eq!(
                table.get(PERSONA).unwrap().external_codex_thread_id(),
                Some(NEW)
            );
        }
    }

    #[test]
    #[cfg_attr(not(target_os = "linux"), ignore = "requires Linux daemon credentials")]
    fn hosted_handback_recovers_missing_sole_table_after_released_record_write_fails() {
        let mut fixture = Fixture::new();
        let mut runtime = fixture.seed_handback();
        let custom = fixture._temp.path().join("custom-routes.json");
        fs::rename(&fixture.routes, &custom).unwrap();
        fixture.routes = custom;
        fixture.hub.wire_routes_path = Some(fixture.routes.clone());
        TEST_HANDBACK_FAILURE.with(|fail| fail.set(Some(HandbackFailure::SaveReleasedRecord)));
        let server = fixture.prove_handback_from(OLD, NEW, vec![(true, "active"); 2]);
        assert!(matches!(
            fixture.handback(&runtime, fixture.handback_request(), None),
            Err(LifecycleError::Store(message)) if message.contains("injected handback write failure")
        ));
        server.join().unwrap();
        let store = fixture.hub.open_store().unwrap();
        let id = hosted_fixture_id();
        let record = get_hosted_session_by_id(&*store, &id).unwrap().unwrap();
        assert_eq!(record.status, STATUS_RUNNING);
        let recovery = load_hosted_respawn_state(&*store, &id).unwrap();
        assert!(recovery.transfer.is_some());
        let receipt = serde_json::to_value(recovery.handback.unwrap()).unwrap();
        assert_eq!(receipt["runtime_released"], true);
        assert_eq!(receipt["published"], false);
        assert!(!load_decommissioned_session_ids(Some(&fixture.home)).contains(OLD));
        drop(store);

        fs::remove_file(&fixture.routes).unwrap();
        let mut wrong = fixture.handback_request();
        wrong.successor_thread_id = STALE.parse().unwrap();
        assert!(matches!(
            fixture.handback(&runtime, wrong, None),
            Err(LifecycleError::Conflict(message)) if message.contains("recorded hosted handback")
        ));

        runtime.current_host = fl_host_proto::HostInstance::new([9; 16]);
        runtime.running.set(true);
        let server = fixture.prove_handback_from(OLD, NEW, vec![(true, "active"); 2]);
        assert!(matches!(
            fixture.handback(&runtime, fixture.handback_request(), None),
            Err(LifecycleError::Conflict(message)) if message.contains("slot is occupied")
        ));
        server.join().unwrap();
        assert!(!fixture.routes.exists());
        runtime.running.set(false);

        TEST_HANDBACK_FAILURE.with(|fail| fail.set(Some(HandbackFailure::ClearTransfer)));
        let server = fixture.prove_handback_from(OLD, NEW, vec![(true, "active"); 2]);
        assert!(matches!(
            fixture.handback(&runtime, fixture.handback_request(), None),
            Err(LifecycleError::Store(message)) if message.contains("injected handback write failure")
        ));
        server.join().unwrap();
        assert!(!fixture.routes.exists());
        assert!(load_decommissioned_session_ids(Some(&fixture.home)).contains(OLD));

        let server = fixture.prove_handback(true);
        fixture
            .handback(&runtime, fixture.handback_request(), None)
            .unwrap();
        server.join().unwrap();
        assert_eq!(runtime.exact_stop_calls.get(), 1);
        assert_eq!(fixture.route(PERSONA).external_codex_thread_id(), Some(NEW));
        let store = fixture.hub.open_store().unwrap();
        let record = get_hosted_session_by_id(&*store, &id).unwrap().unwrap();
        assert!(is_decommissioned(&record));
        let recovery = load_hosted_respawn_state(&*store, &id).unwrap();
        assert!(recovery.transfer.is_none());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn hosted_handback_checks_stopped_sibling_pid_identity_and_host_slot() {
        let fixture = Fixture::new();
        let runtime = fixture.seed_handback();
        let id = format!(
            "{}:{PERSONA}",
            fl_core::permissions::Vendor::Claude.as_str()
        );
        let store = fixture.hub.open_store().unwrap();
        let mut sibling = get_hosted_session_by_id(&*store, &id).unwrap().unwrap();
        drop(store);
        let pid = std::process::id();
        let start = fl_wire::identity::proc_start_time_ticks(pid).unwrap();

        for (saved_pid, saved_start, occupied) in [
            (pid, start, false),
            (u32::MAX - 1, start, false),
            (pid, start.wrapping_add(1), true),
        ] {
            sibling.pid = Some(saved_pid);
            sibling.pid_start_time = Some(saved_start);
            sibling.runtime_leader_pid = Some(pid);
            let store = fixture.hub.open_store().unwrap();
            persist_hosted_session(&*store, &sibling, "fixture").unwrap();
            drop(store);
            runtime.sibling_alive.set(occupied);
            let server = fixture.prove_handback_from(OLD, NEW, vec![(true, "active")]);
            assert!(matches!(
                fixture.handback(&runtime, fixture.handback_request(), None),
                Err(LifecycleError::Conflict(message)) if message.contains("sibling")
            ));
            server.join().unwrap();
            assert_eq!(runtime.exact_stop_calls.get(), 0);
            assert!(fixture.route(PERSONA).external_codex_thread_id().is_none());
        }

        runtime.sibling_alive.set(false);
        let server = fixture.prove_handback(true);
        fixture
            .handback(&runtime, fixture.handback_request(), None)
            .unwrap();
        server.join().unwrap();
        assert_eq!(runtime.exact_stop_calls.get(), 1);
        assert_eq!(fixture.route(PERSONA).external_codex_thread_id(), Some(NEW));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn hosted_handback_requires_a_verified_reboot_and_vacancy_before_skipping_exact_stop() {
        let fixture = Fixture::new();
        let mut runtime = fixture.seed_handback();
        runtime.fail_stop_stage_write.set(true);
        let server = fixture.prove_handback_from(OLD, NEW, vec![(true, "active"); 2]);
        let result = fixture.handback(&runtime, fixture.handback_request(), None);
        TEST_RESPAWN_SAVE_FAILURE.with(|flag| flag.set(false));
        assert!(
            result
                .unwrap_err()
                .to_string()
                .contains("injected respawn-state save failure")
        );
        server.join().unwrap();
        assert_eq!(runtime.exact_stop_calls.get(), 1);

        runtime.current_host = fl_host_proto::HostInstance::new([9; 16]);
        runtime.launch_daemon.unlink();
        let server = fixture.prove_handback_from(OLD, NEW, vec![(true, "active")]);
        assert!(matches!(
            fixture.handback(&runtime, fixture.handback_request(), None),
            Err(LifecycleError::Conflict(message)) if message.contains("Host instance")
        ));
        server.join().unwrap();
        fixture.update_receipt(|receipt| {
            assert_eq!(receipt["runtime_released"], false);
            let current = crate::boot_reconcile::Host::current().boot_id.unwrap();
            assert_eq!(receipt["stop_boot_id"], current);
            let previous = OLD;
            assert_ne!(previous, current);
            receipt["stop_boot_id"] = json!(previous);
        });

        runtime.running.set(true);
        let server = fixture.prove_handback_from(OLD, NEW, vec![(true, "active"); 2]);
        assert!(matches!(
            fixture.handback(&runtime, fixture.handback_request(), None),
            Err(LifecycleError::Conflict(message)) if message.contains("slot is occupied")
        ));
        server.join().unwrap();
        assert_eq!(runtime.exact_stop_calls.get(), 1);
        runtime.running.set(false);
        let server = fixture.prove_handback(true);
        fixture
            .handback(&runtime, fixture.handback_request(), None)
            .unwrap();
        server.join().unwrap();
        assert_eq!(runtime.exact_stop_calls.get(), 1);
        assert_eq!(fixture.route(PERSONA).external_codex_thread_id(), Some(NEW));
    }

    #[test]
    #[cfg_attr(not(target_os = "linux"), ignore = "requires Linux daemon credentials")]
    fn hosted_handback_recovers_missing_custom_primary_only_with_pending_release_and_tombstone() {
        let mut fixture = Fixture::new();
        let runtime = fixture.seed_handback();
        let custom = fixture._temp.path().join("custom-routes.json");
        fs::rename(&fixture.routes, &custom).unwrap();
        fixture.routes = custom;
        let server = fixture.prove_handback(true);
        fixture
            .handback(&runtime, fixture.handback_request(), None)
            .unwrap();
        server.join().unwrap();
        fs::remove_file(&fixture.routes).unwrap();
        assert!(
            fixture
                .handback(&runtime, fixture.handback_request(), None)
                .is_err()
        );
        assert!(!fixture.routes.exists());

        fixture.update_receipt(|receipt| receipt["published"] = json!(false));
        fl_wire::identity::save_decommissioned_session_ids(
            Some(&fixture.home),
            &BTreeSet::from([ANTIGRAVITY_TOMBSTONE.into()]),
        )
        .unwrap();
        assert!(
            fixture
                .handback(&runtime, fixture.handback_request(), None)
                .is_err()
        );
        assert!(!fixture.routes.exists());
        fl_wire::identity::ensure_decommissioned_session_id(Some(&fixture.home), OLD).unwrap();
        let mut wrong = fixture.handback_request();
        wrong.successor_thread_id = STALE.parse().unwrap();
        assert!(fixture.handback(&runtime, wrong, None).is_err());
        let server = fixture.prove_handback(true);
        fixture
            .handback(&runtime, fixture.handback_request(), None)
            .unwrap();
        server.join().unwrap();
        assert_eq!(runtime.exact_stop_calls.get(), 1);
        let table = RouteTable::read_writer_file(&fixture.routes)
            .unwrap()
            .unwrap();
        assert_eq!(table.entries.len(), 1);
        assert_eq!(fixture.route(PERSONA).external_codex_thread_id(), Some(NEW));
    }

    #[test]
    #[cfg_attr(not(target_os = "linux"), ignore = "requires Linux daemon credentials")]
    fn hosted_handback_can_advance_to_a_fresh_generation_after_a_completed_receipt() {
        let fixture = Fixture::new();
        let runtime = fixture.seed_handback();
        let server = fixture.prove_handback(true);
        fixture
            .handback(&runtime, fixture.handback_request(), None)
            .unwrap();
        server.join().unwrap();

        // Exercise the real spin-up transition through the tombstone rewrite.
        let store = fixture.hub.open_store().unwrap();
        let env = LifecycleEnv {
            runtime: &runtime,
            spawn_runtime: false,
            ..api::lifecycle_env(&fixture.hub)
        };
        spin_up(
            &*store,
            &env,
            &SpinUpRequest {
                persona: PERSONA.into(),
                project: fixture.assigned.project.clone(),
                role: "lead".into(),
                vendor: codex_route::VENDOR_ID.into(),
                cwd: Some(fixture.project.display().to_string()),
                ..Default::default()
            },
            "owner",
            Caller::Owner,
        )
        .unwrap();
        drop(store);
        assert!(load_decommissioned_session_ids(Some(&fixture.home)).contains(OLD));

        // Bind a fresh exact launch without starting a native Host process.
        let next_generation = "10000000-0000-7000-8000-000000000002";
        let next_runtime = fixture.seed_hosted_launch(STALE, next_generation);
        let mut request = fixture.handback_request();
        request.expected_hosted_hydration_generation = Some(next_generation.into());
        request.expected_incumbent_thread_id = STALE.parse().unwrap();
        request.successor_thread_id = OLD.parse().unwrap();
        assert!(fixture.handback(&next_runtime, request, None).is_err());
        assert!(
            fixture
                .handback(&next_runtime, fixture.handback_request(), None)
                .is_err()
        );
        // A receipt from an older release can repair a fence lost by an older Spin Up.
        fl_wire::identity::save_decommissioned_session_ids(
            Some(&fixture.home),
            &BTreeSet::from([ANTIGRAVITY_TOMBSTONE.into()]),
        )
        .unwrap();
        let mut request = fixture.handback_request();
        request.expected_hosted_hydration_generation = Some(next_generation.into());
        request.expected_incumbent_thread_id = STALE.parse().unwrap();
        let server = fixture.prove_handback_from(STALE, NEW, vec![(true, "active"); 3]);
        fixture.handback(&next_runtime, request, None).unwrap();
        server.join().unwrap();
        assert_eq!(next_runtime.exact_stop_calls.get(), 1);
        let store = fixture.hub.open_store().unwrap();
        let sibling_id = format!("claude:{PERSONA}");
        let mut sibling = get_hosted_session_by_id(&*store, &sibling_id)
            .unwrap()
            .unwrap();
        assert_eq!(sibling.stop_reason.as_deref(), Some(STOP_REASON_CLEAN_EXIT));
        let sibling_generation = "10000000-0000-7000-8000-000000000000";
        sibling.hydration_generation = Some(sibling_generation.into());
        persist_hosted_session(&*store, &sibling, "fixture").unwrap();
        for generation in [GENERATION, next_generation] {
            assert!(
                fence_hydration_register(&*store, PERSONA, Some(generation))
                    .unwrap_err()
                    .contains("was handed back")
            );
        }
        fence_hydration_register(&*store, PERSONA, Some(sibling_generation)).unwrap();
        drop(store);
        assert_eq!(
            fixture.route(PERSONA).external_rebind_from,
            Some(STALE.parse().unwrap())
        );
        assert_eq!(
            load_decommissioned_session_ids(Some(&fixture.home)),
            BTreeSet::from([OLD.into(), STALE.into(), ANTIGRAVITY_TOMBSTONE.into()])
        );
    }

    #[test]
    #[cfg_attr(not(target_os = "linux"), ignore = "requires Linux daemon credentials")]
    fn hosted_handback_reuses_only_the_saved_external_fallback_across_release() {
        let fixture = Fixture::new();
        let fallback = fixture._temp.path().join("durable-routes.json");
        let mut saved = RouteTable::default();
        saved.upsert_external_rebind(
            PERSONA,
            OLD.parse().unwrap(),
            NEW.parse().unwrap(),
            fixture.workspace.clone(),
            stamp::now(),
        );
        saved.save(Some(&fallback)).unwrap();
        let runtime = fixture.seed_hosted_launch(STALE, GENERATION);
        {
            // The isolated route layout uses a custom path, whereas production capture
            // visits the default primary and legacy files.
            let store = fixture.hub.open_store().unwrap();
            let id = hosted_fixture_id();
            let mut recovery = load_hosted_respawn_state(&*store, &id).unwrap();
            let mut transfer = serde_json::to_value(recovery.transfer.take().unwrap()).unwrap();
            transfer["prior_routes"][fallback.to_str().unwrap()] = json!(saved.get(PERSONA));
            recovery.transfer = Some(serde_json::from_value(transfer).unwrap());
            save_hosted_respawn_state(&*store, &id, &recovery, "fixture").unwrap();
        }
        let request = || {
            let mut request = fixture.handback_request();
            request.expected_incumbent_thread_id = STALE.parse().unwrap();
            request
        };
        let wrong_path = fallback.with_extension("other");
        saved.save(Some(&wrong_path)).unwrap();
        assert!(matches!(
            fixture.handback(&runtime, request(), Some(&wrong_path)),
            Err(LifecycleError::Conflict(message)) if message.contains("disagree")
        ));

        let mut changed = saved.clone();
        changed.entries.get_mut(PERSONA).unwrap().updated_at = fl_core::At::from_unix_millis(1);
        let replacement = changed.clone();
        let path = fallback.clone();
        let server = fixture.serve_handback_proofs(STALE, NEW, 1, move |_| {
            let _lock = RouteTable::lock_registration_file(&path).unwrap();
            replacement.save(Some(&path)).unwrap();
            (true, "active")
        });
        assert!(matches!(
            fixture.handback(&runtime, request(), Some(&fallback)),
            Err(LifecycleError::Conflict(message)) if message.contains("changed during verification")
        ));
        server.join().unwrap();
        assert_eq!(runtime.exact_stop_calls.get(), 0);

        // Record an intent while the fallback still carries the hosted predecessor.
        fs::copy(&fixture.routes, &fallback).unwrap();
        TEST_HANDBACK_FAILURE.with(|fail| fail.set(Some(HandbackFailure::ClearTransfer)));
        let server = fixture.prove_handback_from(STALE, NEW, vec![(true, "active"); 2]);
        assert!(matches!(
            fixture.handback(&runtime, request(), Some(&fallback)),
            Err(LifecycleError::Store(message)) if message.contains("injected handback write failure")
        ));
        server.join().unwrap();
        let store = fixture.hub.open_store().unwrap();
        let recovery = load_hosted_respawn_state(&*store, &hosted_fixture_id()).unwrap();
        assert!(recovery.transfer.is_some());
        let intent = serde_json::to_value(recovery.handback.unwrap()).unwrap();
        assert_eq!(intent["published"], false);
        assert!(intent.get("prior_external_fallback").is_none());
        drop(store);

        // An exact fallback from the allocation reappears before the next attempt.
        saved.save(Some(&fallback)).unwrap();

        let server = fixture.prove_handback_from(
            STALE,
            NEW,
            vec![(true, "active"), (true, "active"), (true, "notLoaded")],
        );
        assert!(matches!(
            fixture.handback(&runtime, request(), Some(&fallback)),
            Err(LifecycleError::Conflict(message)) if message.contains("successor is not loaded")
        ));
        server.join().unwrap();
        assert_eq!(runtime.exact_stop_calls.get(), 1);
        let store = fixture.hub.open_store().unwrap();
        let recovery = load_hosted_respawn_state(&*store, &hosted_fixture_id()).unwrap();
        assert!(recovery.transfer.is_none());
        assert_eq!(
            serde_json::to_value(recovery.handback.unwrap()).unwrap()["prior_external_fallback"],
            json!(saved.get(PERSONA))
        );
        drop(store);

        // After release, a lost primary still leaves the original fallback. A new
        // registration of the same destination must not assume its authority.
        fs::remove_file(&fixture.routes).unwrap();
        changed.save(Some(&fallback)).unwrap();
        assert!(matches!(
            fixture.handback(&runtime, request(), Some(&fallback)),
            Err(LifecycleError::Conflict(message)) if message.contains("effective route")
        ));
        assert!(!fixture.routes.exists());
        saved.save(Some(&fallback)).unwrap();
        let server = fixture.prove_handback_from(STALE, NEW, vec![(true, "active"); 3]);
        fixture
            .handback(&runtime, request(), Some(&fallback))
            .unwrap();
        server.join().unwrap();
        assert_eq!(runtime.exact_stop_calls.get(), 1);
        let routes = RouteTable::read_writer_file(&fallback).unwrap().unwrap();
        assert_eq!(
            routes.get(PERSONA).unwrap().external_rebind_from,
            Some(STALE.parse().unwrap())
        );
    }

    #[test]
    #[cfg_attr(not(target_os = "linux"), ignore = "requires Linux daemon credentials")]
    fn hosted_handback_promotes_only_a_passive_exact_route_after_release() {
        let fixture = Fixture::new();
        let runtime = fixture.seed_handback();
        let original = fs::read(&fixture.routes).unwrap();
        let index = fixture.home.join(".codex/session_index.jsonl");
        fs::create_dir_all(index.parent().unwrap()).unwrap();
        fs::write(
            &index,
            json!({"id": NEW, "agentName": PERSONA, "cwd": fixture.workspace}).to_string(),
        )
        .unwrap();
        let rediscover = || {
            fs::remove_file(&fixture.routes).unwrap();
            discovery::scan_and_save_route_table(fixture.hub.route_files());
            let saved = RouteTable::read_writer_file(&fixture.routes)
                .unwrap()
                .unwrap();
            let entry = saved.get(PERSONA).unwrap();
            assert!(!entry.explicit);
            assert_eq!(entry.route, fixture.handback_request().successor_route());
            saved
        };

        rediscover();
        assert!(matches!(
            fixture.handback(&runtime, fixture.handback_request(), None),
            Err(LifecycleError::Conflict(message)) if message.contains("predecessor route")
        ));
        fs::write(&fixture.routes, original).unwrap();
        let server = fixture.prove_handback_from(
            OLD,
            NEW,
            vec![(true, "active"), (true, "active"), (true, "notLoaded")],
        );
        assert!(
            fixture
                .handback(&runtime, fixture.handback_request(), None)
                .is_err()
        );
        server.join().unwrap();

        let passive = rediscover();
        let changes: [fn(&mut RouteEntry); 4] = [
            |row| row.explicit = true,
            |row| row.external_rebind_from = Some(STALE.parse().unwrap()),
            |row| row.hosted_id = Some(hosted_fixture_id()),
            |row| row.route = VendorRoute::codex(NEW.into(), Some(PathBuf::from("/another-cwd"))),
        ];
        for change in changes {
            let mut conflicting = passive.clone();
            change(conflicting.entries.get_mut(PERSONA).unwrap());
            conflicting.save(Some(&fixture.routes)).unwrap();
            let before = fs::read(&fixture.routes).unwrap();
            assert!(matches!(
                fixture.handback(&runtime, fixture.handback_request(), None),
                Err(LifecycleError::Conflict(_))
            ));
            assert_eq!(fs::read(&fixture.routes).unwrap(), before);
        }
        passive.save(Some(&fixture.routes)).unwrap();
        let mut foreign = passive.get(PERSONA).unwrap().clone();
        foreign.persona = "someone-else".into();
        let path = fixture.routes.clone();
        let server = fixture.serve_handback_proofs(OLD, NEW, 1, move |_| {
            let _lock = RouteTable::lock_registration_file(&path).unwrap();
            let mut routes = RouteTable::read_writer_file(&path).unwrap().unwrap();
            routes
                .entries
                .insert(foreign.persona.clone(), foreign.clone());
            routes.save(Some(&path)).unwrap();
            (true, "active")
        });
        assert!(matches!(
            fixture.handback(&runtime, fixture.handback_request(), None),
            Err(LifecycleError::Conflict(message)) if message.contains("another route claim")
        ));
        server.join().unwrap();
        passive.save(Some(&fixture.routes)).unwrap();

        runtime.running.set(true);
        let server = fixture.prove_handback_from(OLD, NEW, vec![(true, "active")]);
        assert!(matches!(
            fixture.handback(&runtime, fixture.handback_request(), None),
            Err(LifecycleError::Conflict(message)) if message.contains("slot is occupied")
        ));
        server.join().unwrap();
        assert_eq!(fixture.route(PERSONA), *passive.get(PERSONA).unwrap());

        runtime.running.set(false);
        let server = fixture.prove_handback(true);
        fixture
            .handback(&runtime, fixture.handback_request(), None)
            .unwrap();
        server.join().unwrap();
        assert_eq!(runtime.exact_stop_calls.get(), 1);
        assert_eq!(
            fixture.route(PERSONA).external_rebind_from,
            Some(OLD.parse().unwrap())
        );
        rediscover();
        assert!(matches!(
            fixture.handback(&runtime, fixture.handback_request(), None),
            Err(LifecycleError::Conflict(message)) if message.contains("effective route")
        ));
    }

    #[test]
    #[cfg_attr(not(target_os = "linux"), ignore = "requires Linux daemon credentials")]
    fn external_rebind_after_handback_allows_only_the_inert_claude_sibling() {
        let fixture = Fixture::new();
        let runtime = fixture.seed_handback();
        let store = fixture.hub.open_store().unwrap();
        let transfer = load_hosted_respawn_state(&*store, &hosted_fixture_id())
            .unwrap()
            .transfer
            .unwrap();
        drop(store);
        let server = fixture.prove_handback(true);
        fixture
            .handback(&runtime, fixture.handback_request(), None)
            .unwrap();
        server.join().unwrap();
        let request = || {
            let mut request = fixture.handback_request();
            request.expected_hosted_hydration_generation = None;
            request.expected_incumbent_thread_id = NEW.parse().unwrap();
            request.successor_thread_id = STALE.parse().unwrap();
            request
        };
        let rebind = || fixture.handback(&runtime, request(), None);
        let blocked = || {
            assert!(matches!(
                rebind(),
                Err(LifecycleError::Conflict(message)) if message.contains("hosted")
            ));
        };
        let id = format!(
            "{}:{PERSONA}",
            fl_core::permissions::Vendor::Claude.as_str()
        );
        let store = fixture.hub.open_store().unwrap();
        let sibling = get_hosted_session_by_id(&*store, &id).unwrap().unwrap();
        drop(store);
        let next = "10000000-0000-4000-8000-000000000007";
        for (incumbent, refusal) in [
            (OTHER, "bound to another persona"),
            (next, "expected incumbent"),
        ] {
            let mut wrong = request();
            wrong.expected_incumbent_thread_id = incumbent.parse().unwrap();
            assert!(matches!(
                fixture.handback(&runtime, wrong, None),
                Err(LifecycleError::Conflict(message)) if message.contains(refusal)
            ));
        }

        runtime.sibling_slot_occupied.set(true);
        blocked();
        runtime.sibling_slot_occupied.set(false);
        let store = fixture.hub.open_store().unwrap();
        let mut live = sibling.clone();
        live.pid = Some(std::process::id());
        live.pid_start_time = live.pid.and_then(fl_wire::identity::proc_start_time_ticks);
        persist_hosted_session(&*store, &live, "fixture").unwrap();
        drop(store);
        blocked();
        let store = fixture.hub.open_store().unwrap();
        persist_hosted_session(&*store, &sibling, "fixture").unwrap();
        let pending = HostedRespawnState {
            transfer: Some(transfer),
            ..Default::default()
        };
        save_hosted_respawn_state(&*store, &id, &pending, "fixture").unwrap();
        drop(store);
        blocked();
        let store = fixture.hub.open_store().unwrap();
        let pending = HostedRespawnState {
            recovery_started_at_ms: Some(1),
            ..Default::default()
        };
        save_hosted_respawn_state(&*store, &id, &pending, "fixture").unwrap();
        drop(store);
        blocked();
        let store = fixture.hub.open_store().unwrap();
        let historical_backoff = HostedRespawnState {
            next_allowed_at_ms: Some(now_ms() + 60_000),
            ..Default::default()
        };
        save_hosted_respawn_state(&*store, &id, &historical_backoff, "fixture").unwrap();
        drop(store);
        assert_eq!(fixture.route(PERSONA).external_codex_thread_id(), Some(NEW));

        for (incumbent, successor) in [(NEW, STALE), (STALE, next)] {
            fs::remove_file(
                fixture
                    .home
                    .join(".codex/app-server-control/app-server-control.sock"),
            )
            .unwrap();
            let cwd = fixture.workspace.clone();
            let server = fixture.serve(move |request| {
                let params = &request["params"];
                Some(match request["method"].as_str().unwrap() {
                    "initialize" => json!({}),
                    "thread/list" => {
                        json!({"data":[{"id":incumbent,"cwd":cwd}], "nextCursor":null})
                    }
                    "thread/read" if params["threadId"] == incumbent => {
                        json!({"thread":{"id":incumbent,"cwd":cwd,"status":{"type":"notLoaded"}}})
                    }
                    "thread/read" if params["threadId"] == successor => {
                        json!({"thread":{"id":successor,"cwd":cwd,"status":{"type":"active"}}})
                    }
                    other => panic!("unexpected native method {other}"),
                })
            });
            let mut rebind = request();
            rebind.expected_incumbent_thread_id = incumbent.parse().unwrap();
            rebind.successor_thread_id = successor.parse().unwrap();
            fixture.handback(&runtime, rebind, None).unwrap();
            server.join().unwrap();
            let route = fixture.route(PERSONA);
            assert_eq!(route.external_rebind_from, Some(incumbent.parse().unwrap()));
            assert_eq!(route.external_codex_thread_id(), Some(successor));
        }
        assert_eq!(runtime.exact_stop_calls.get(), 1);
        let store = fixture.hub.open_store().unwrap();
        assert_eq!(
            get_hosted_session_by_id(&*store, &id).unwrap(),
            Some(sibling)
        );
    }

    #[test]
    fn external_rebind_requires_authenticated_owner_and_rejects_stale_or_unscoped_requests() {
        let fixture = Fixture::new();
        let before = fs::read(&fixture.routes).unwrap();
        assert_eq!(fixture.post(PEER, &fixture.payload()).status, 403);
        assert_eq!(fixture.post("", &fixture.payload()).status, 401);
        let mut stale = fixture.payload();
        stale["expected_incumbent_thread_id"] = json!(STALE);
        let response = fixture.post(OWNER, &stale);
        assert_eq!(response.status, 409);
        assert!(
            response.json_value().unwrap()["error"]
                .as_str()
                .unwrap()
                .contains("incumbent")
        );
        let mut outside = fixture.payload();
        outside["successor_cwd"] = json!(fixture.home);
        assert_eq!(fixture.post(OWNER, &outside).status, 409);
        assert_eq!(fs::read(&fixture.routes).unwrap(), before);
    }

    #[test]
    fn external_rebind_rejects_missing_archive_and_mismatched_or_unloaded_successor() {
        for (archive, successor_id, wrong_cwd, status) in [
            (false, NEW, false, "active"),
            (true, OTHER, false, "active"),
            (true, NEW, true, "active"),
            (true, NEW, false, "notLoaded"),
        ] {
            let fixture = Fixture::new();
            let before = fs::read(&fixture.routes).unwrap();
            let server = fixture.native(archive, successor_id, wrong_cwd, status, || {});
            let response = fixture.post(OWNER, &fixture.payload());
            assert_eq!(response.status, 409, "{:?}", response.json_value());
            let mut methods = vec!["initialize", "initialized", "thread/read", "thread/list"];
            if archive {
                methods.push("thread/read");
            }
            assert_eq!(server.join().unwrap(), methods);
            assert_eq!(fs::read(&fixture.routes).unwrap(), before);
        }
    }

    #[test]
    fn external_rebind_refuses_foreign_and_hosted_claims() {
        let fixture = Fixture::new();
        let successor_alias = NEW.replace('-', "");
        add_route(
            &fixture.routes,
            "other-persona",
            &successor_alias,
            &fixture.workspace,
        );
        let before = fs::read(&fixture.routes).unwrap();
        let response = fixture.post(OWNER, &fixture.payload());
        assert_eq!(response.status, 409);
        assert!(
            response.json_value().unwrap()["error"]
                .as_str()
                .unwrap()
                .contains("another persona")
        );
        assert_eq!(fs::read(&fixture.routes).unwrap(), before);

        // A native Host claim also blocks rebind when it has no entry in routes.json.
        let store = fixture.hub.open_store().unwrap();
        let record: HostedSessionRecord = serde_json::from_value(json!({
            "session_id": "codex:hosted-seat", "persona": "hosted-seat", "project": "fixtureproject",
            "role": "lead", "vendor": "codex", "node_id": "test", "hosted": true,
            "status": "running", "restart_policy": "never", "restart_count": 0,
            "hydration_dispatched": false, "created_at_ms": 1, "updated_at_ms": 1,
            "vendor_session_id": format!("urn:uuid:{NEW}"),
        })).unwrap();
        persist_hosted_session(&*store, &record, "test").unwrap();
        drop(store);
        let mut routes = RouteTable::load_for_write(Some(&fixture.routes)).unwrap();
        routes.entries.remove("other-persona");
        routes.save(Some(&fixture.routes)).unwrap();
        let response = fixture.post(OWNER, &fixture.payload());
        assert_eq!(response.status, 409);
        assert!(
            response.json_value().unwrap()["error"]
                .as_str()
                .unwrap()
                .contains("hosted binding")
        );
        assert_eq!(fixture.route(PERSONA).external_codex_thread_id(), Some(OLD));
    }

    #[test]
    fn round_one_protocol_external_rebind_refuses_target_and_keeps_unrelated_rows() {
        let fixture = Fixture::new();
        let before = fs::read(&fixture.routes).unwrap();
        let slug = "hosted-session-custom-vendor-bea";
        for value in [
            json!({"persona":PERSONA, "status":"running"}),
            json!({"persona":"bea", "tombstone_ids":[NEW], "status":"decommissioned"}),
        ] {
            save_unknown_protocol_test_row(&*fixture.hub.open_store().unwrap(), slug, value);
            let refused = fixture.post(OWNER, &fixture.payload());
            assert_eq!(refused.status, 409, "{:?}", refused.json_value());
            assert_eq!(
                refused.json_value().unwrap()["code"],
                "unknown_session_protocol"
            );
            assert_eq!(fs::read(&fixture.routes).unwrap(), before);
        }
        let saved = save_unknown_protocol_test_row(
            &*fixture.hub.open_store().unwrap(),
            slug,
            json!({"persona":"bea", "status":"stopped"}),
        );
        let server = fixture.native(true, NEW, false, "active", || {});
        let response = fixture.post(OWNER, &fixture.payload());
        assert_eq!(response.status, 200, "{:?}", response.json_value());
        assert_eq!(server.join().unwrap().last().unwrap(), "thread/read");
        let row = fixture
            .hub
            .open_store()
            .unwrap()
            .get_state_by_key(&StateScope::Workspace, StateConcern::Runtime, slug)
            .unwrap()
            .unwrap();
        let StatePayload::Runtime(runtime) = row.payload else {
            panic!("expected runtime row")
        };
        assert_eq!(runtime.value, saved);
    }

    #[test]
    fn round_one_protocol_hosted_handback_fences_generation_claim() {
        let fixture = Fixture::new();
        let runtime = fixture.seed_handback();
        let original = fs::read(&fixture.routes).unwrap();
        let store = fixture.hub.open_store().unwrap();
        save_unknown_protocol_test_row(
            &*store,
            "hosted-session-custom-vendor-bea",
            json!({"persona":"bea", "status":"stopped", "hydration_generation":GENERATION}),
        );
        drop(store);
        assert!(matches!(
            fixture.handback(&runtime, fixture.handback_request(), None),
            Err(LifecycleError::ProtocolConflict {
                code: "unknown_session_protocol",
                ..
            }),
        ));
        assert_eq!(runtime.exact_stop_calls.get(), 0);
        assert_eq!(fs::read(&fixture.routes).unwrap(), original);
    }

    #[test]
    fn external_rebind_updates_only_the_route_and_a_stale_request_does_not_write() {
        let fixture = Fixture::new();
        let unrelated = fixture.route("unrelated");
        let base = RouteTable::load_for_write(Some(&fixture.routes)).unwrap();
        let server = fixture.native(true, NEW, false, "active", || {});
        let response = fixture.post(OWNER, &fixture.payload());
        assert_eq!(response.status, 200, "{:?}", response.json_value());
        assert_eq!(
            server.join().unwrap(),
            [
                "initialize",
                "initialized",
                "thread/read",
                "thread/list",
                "thread/read"
            ]
        );
        let route = fixture.route(PERSONA);
        assert_eq!(route.external_codex_thread_id(), Some(NEW));
        assert_eq!(
            route.route.codex_binding().unwrap().cwd(),
            Some(fixture.workspace.as_path())
        );
        assert_eq!(fixture.route("unrelated"), unrelated);
        let store = fixture.hub.open_store().unwrap();
        assert_eq!(
            store.agent_by_name(PERSONA).unwrap(),
            Some(fixture.assigned.clone())
        );
        assert!(list_hosted_sessions(&*store).unwrap().is_empty());
        drop(store);

        let mut stale_scan = base.clone();
        stale_scan.upsert_explicit(
            PERSONA,
            VendorRoute::codex(OLD.into(), Some(fixture.project.clone())),
            fl_core::At::from_unix_millis(route.updated_at.unix_millis() + 1),
        );
        let mut live = RouteTable::load_for_write(Some(&fixture.routes)).unwrap();
        discovery::merge_route_scan(&mut live, &base, &stale_scan);
        assert_eq!(live.get(PERSONA), Some(&route));

        // A scan starting after HTTP 200 still sees fresh passive evidence for the old thread.
        fs::write(
            fixture.home.join(".codex/session_index.jsonl"),
            json!({"id": OLD, "agentName": PERSONA, "cwd": fixture.project, "updated_at": "2099-01-01T00:00:00Z"}).to_string(),
        ).unwrap();
        let base = RouteTable::load_for_write(Some(&fixture.routes)).unwrap();
        let mut scanned = base.clone();
        discovery::discover_routes_into(&mut scanned, Some(&fixture.home));
        assert_eq!(scanned.get(PERSONA), Some(&route));
        discovery::merge_route_scan(&mut live, &base, &scanned);
        assert_eq!(live.get(PERSONA), Some(&route));
        assert_eq!(route.external_rebind_from, Some(OLD.parse().unwrap()));

        let before_retry = fs::read(&fixture.routes).unwrap();
        let response = fixture.post(OWNER, &fixture.payload());
        assert_eq!(response.status, 409);
        assert!(
            response.json_value().unwrap()["error"]
                .as_str()
                .unwrap()
                .contains("expected incumbent")
        );
        assert_eq!(fs::read(&fixture.routes).unwrap(), before_retry);
    }

    #[test]
    fn external_rebind_uses_the_launchers_custom_wire_table() {
        let mut fixture = Fixture::new();
        let custom = fixture._temp.path().join("custom/routes.json");
        fixture.hub.wire_routes_path = Some(custom.clone());
        add_route(&custom, PERSONA, OLD, &fixture.project);
        let default_before = fs::read(&fixture.routes).unwrap();

        let server = fixture.native(true, NEW, false, "active", || {});
        let response = fixture.post(OWNER, &fixture.payload());
        assert_eq!(response.status, 200, "{:?}", response.json_value());
        server.join().unwrap();
        let table = RouteTable::read_writer_file(&custom).unwrap().unwrap();
        assert_eq!(
            table.get(PERSONA).unwrap().external_codex_thread_id(),
            Some(NEW)
        );
        assert_eq!(fs::read(&fixture.routes).unwrap(), default_before);
    }

    #[test]
    fn external_rebind_checks_the_route_again_after_successor_read() {
        let fixture = Fixture::new();
        let routes = fixture.routes.clone();
        let project = fixture.project.clone();
        let server = fixture.native(true, NEW, false, "idle", move || {
            add_route(&routes, PERSONA, STALE, &project);
        });
        assert_eq!(fixture.post(OWNER, &fixture.payload()).status, 409);
        assert_eq!(server.join().unwrap().last().unwrap(), "thread/read");
        assert_eq!(
            fixture.route(PERSONA).external_codex_thread_id(),
            Some(STALE)
        );
    }

    fn umbrella_fixture(role: AgentRole) -> Fixture {
        let mut fixture = Fixture::new();
        fixture.hub.config.repo_root = fixture.home.clone();
        let store = fixture.hub.open_store().unwrap();
        fixture.assigned = store
            .register_agent(RegisterAgentArgs {
                display_name: PERSONA.into(),
                email: Some("fixture@example.org".into()),
                project: "umbrella".into(),
                role,
                extra_areas: vec![],
                create_area: true,
                replace: true,
                at: stamp::now(),
                by: "fixture".into(),
            })
            .unwrap();
        let mut child = store.get_area("fixtureproject").unwrap().unwrap();
        child.path = Some(fixture.project.display().to_string());
        child.parent = Some("umbrella".into());
        store.upsert_area(child).unwrap();
        drop(store);
        write_named_binding(&fixture.home, &fixture.project);
        add_route(&fixture.routes, PERSONA, OLD, &fixture.workspace);
        // The native fixture reads the incumbent cwd from this field.
        fixture.project = fixture.workspace.clone();
        fixture
    }

    fn bind_second_project(fixture: &Fixture, workspace: &Path) {
        let root = workspace.join("other");
        fs::create_dir(&root).unwrap();
        let store = fixture.hub.open_store().unwrap();
        let mut area = AreaRecord::new(
            "other",
            Some(root.display().to_string()),
            "Other",
            stamp::now(),
            "fixture",
        )
        .unwrap();
        area.parent = Some("umbrella".into());
        store.upsert_area(area).unwrap();
        let config = crate::project_init::user_config_path(Some(&fixture.home)).unwrap();
        let mut entries = fs::read_to_string(&config).unwrap();
        entries.push_str(&format!(
            "[[project]]\nname = 'other'\nroot = '{}'\n",
            root.display()
        ));
        crate::project_init::write_atomic(&config, &entries).unwrap();
    }

    #[test]
    fn external_rebind_virtual_workspace_requires_an_owner_and_exact_workspace_proof() {
        for headless in [true, false] {
            let mut fixture = umbrella_fixture(AgentRole::LabManager);
            bind_second_project(&fixture, &fixture.workspace);
            if !headless {
                fixture.hub.config.repo_root = fixture.workspace.join("FixtureProject");
            }
            let payload = fixture.payload();
            assert_eq!(fixture.post(PEER, &payload).status, 403);
            let mut wrong = payload.clone();
            wrong["successor_cwd"] = json!(fixture.workspace.join("FixtureProject"));
            let outside = fixture.post(OWNER, &wrong);
            assert_eq!(outside.status, 409);
            assert!(
                outside.json_value().unwrap()["error"]
                    .as_str()
                    .unwrap()
                    .contains("successor cwd")
            );
            add_route(
                &fixture.routes,
                PERSONA,
                OLD,
                &fixture.workspace.join("FixtureProject"),
            );
            let stale = fixture.post(OWNER, &payload);
            assert_eq!(stale.status, 409);
            assert!(
                stale.json_value().unwrap()["error"]
                    .as_str()
                    .unwrap()
                    .contains("predecessor cwd")
            );
            add_route(&fixture.routes, PERSONA, OLD, &fixture.workspace);
            let unrelated = fixture.route("unrelated");
            let server = fixture.native(true, NEW, false, "active", || {});
            let response = fixture.post(OWNER, &payload);
            assert_eq!(response.status, 200, "{:?}", response.json_value());
            assert_eq!(server.join().unwrap().last().unwrap(), "thread/read");
            assert_eq!(fixture.route(PERSONA).external_codex_thread_id(), Some(NEW));
            assert_eq!(fixture.route("unrelated"), unrelated);
        }
    }

    #[test]
    fn external_rebind_virtual_workspace_rejects_bad_authority_and_project_anchors() {
        let rejected = |fixture: &Fixture| {
            let response = fixture.post(OWNER, &fixture.payload());
            assert_eq!(response.status, 409);
            assert!(
                response.json_value().unwrap()["error"]
                    .as_str()
                    .unwrap()
                    .contains("virtual assignment")
            );
            assert_eq!(fixture.route(PERSONA).external_codex_thread_id(), Some(OLD));
        };
        for role in [AgentRole::Lead, AgentRole::Director] {
            rejected(&umbrella_fixture(role));
        }
        let mut foreign_hub = umbrella_fixture(AgentRole::LabManager);
        foreign_hub.hub.config.repo_root = foreign_hub._temp.path().join("foreign");
        fs::create_dir_all(foreign_hub.hub.config.repo_root.join("Notes")).unwrap();
        rejected(&foreign_hub);
        let changes: [fn(&Fixture); 7] = [
            |fixture| {
                let store = fixture.hub.open_store().unwrap();
                let mut group = store.get_area("umbrella").unwrap().unwrap();
                group.parent = Some("notes".into());
                store.upsert_area(group).unwrap();
            },
            |fixture| {
                let store = fixture.hub.open_store().unwrap();
                let mut child = store.get_area("fixtureproject").unwrap().unwrap();
                child.parent = None;
                store.upsert_area(child).unwrap();
            },
            |fixture| {
                fs::remove_file(
                    crate::project_init::user_config_path(Some(&fixture.home)).unwrap(),
                )
                .unwrap();
            },
            |fixture| {
                let root = fixture.workspace.join("FixtureProject");
                fs::remove_dir(&root).unwrap();
                std::os::unix::fs::symlink(fixture.workspace.join("Notes"), root).unwrap();
            },
            |fixture| {
                let notes = fixture.workspace.join("Notes");
                fs::remove_dir(&notes).unwrap();
                std::os::unix::fs::symlink(fixture.workspace.join("FixtureProject"), notes)
                    .unwrap();
            },
            |fixture| {
                let foreign = fixture._temp.path().join("foreign");
                fs::create_dir_all(foreign.join("Notes")).unwrap();
                bind_second_project(fixture, &foreign);
            },
            |fixture| write_named_binding(&fixture.home, &fixture.workspace.join("Notes")),
        ];
        for change in changes {
            let fixture = umbrella_fixture(AgentRole::LabManager);
            change(&fixture);
            rejected(&fixture);
        }
    }

    #[test]
    fn external_rebind_virtual_workspace_rechecks_exact_child_after_native_proof() {
        let fixture = umbrella_fixture(AgentRole::LabManager);
        let child = fixture.workspace.join("FixtureProject");
        let server = fixture.native(true, NEW, false, "idle", move || {
            fs::rename(&child, child.with_file_name("original")).unwrap();
            fs::create_dir(&child).unwrap();
        });
        let response = fixture.post(OWNER, &fixture.payload());
        assert_eq!(server.join().unwrap().last().unwrap(), "thread/read");
        assert_eq!(response.status, 409);
        assert_eq!(fixture.route(PERSONA).external_codex_thread_id(), Some(OLD));
    }

    #[test]
    fn external_rebind_headless_hub_uses_the_assigned_projects_marked_workspace() {
        let mut fixture = Fixture::new();
        fixture.hub.config.repo_root = fixture.home.clone();
        let request = fixture.payload();
        // A request naming a marked workspace cannot establish its own trust anchor.
        assert_eq!(fixture.post(OWNER, &request).status, 409);

        let store = fixture.hub.open_store().unwrap();
        store
            .add_project(fixture.project.to_str().unwrap())
            .unwrap();
        drop(store);

        let decoy = fixture._temp.path().join("decoy");
        fs::create_dir_all(decoy.join("Notes")).unwrap();
        let mut untrusted = request.clone();
        untrusted["successor_cwd"] = json!(decoy);
        assert_eq!(fixture.post(OWNER, &untrusted).status, 409);

        let server = fixture.native(true, NEW, false, "active", || {});
        let response = fixture.post(OWNER, &request);
        assert_eq!(response.status, 200, "{:?}", response.json_value());
        assert_eq!(server.join().unwrap().last().unwrap(), "thread/read");
        assert_eq!(fixture.route(PERSONA).external_codex_thread_id(), Some(NEW));
    }

    #[test]
    fn external_rebind_headless_hub_refuses_a_redirected_project() {
        let mut fixture = Fixture::new();
        fixture.hub.config.repo_root = fixture.home.clone();
        let target = fixture._temp.path().join("decoy");
        fs::create_dir_all(target.join("Notes")).unwrap();
        let redirected = target.join("FixtureProject");
        fs::create_dir(&redirected).unwrap();
        let store = fixture.hub.open_store().unwrap();
        store
            .add_project(fixture.project.to_str().unwrap())
            .unwrap();
        drop(store);
        fs::remove_dir(&fixture.project).unwrap();
        std::os::unix::fs::symlink(&redirected, &fixture.project).unwrap();

        let mut payload = fixture.payload();
        payload["successor_cwd"] = json!(target);
        let response = fixture.post(OWNER, &payload);
        assert_eq!(response.status, 409);
        assert!(
            response.json_value().unwrap()["error"]
                .as_str()
                .unwrap()
                .contains("redirects")
        );
        assert_eq!(fixture.route(PERSONA).external_codex_thread_id(), Some(OLD));
    }

    #[test]
    fn external_rebind_rejects_project_symlink_outside_hub_workspace() {
        let fixture = Fixture::new();
        let outside = fixture._temp.path().join("outside");
        fs::create_dir_all(outside.join("Notes")).unwrap();
        let project = outside.join("FixtureProject");
        fs::create_dir(&project).unwrap();
        // Keep Hub's anchor in the trusted workspace; redirect the assigned project lookup.
        let hub_project = fixture.workspace.join("hub");
        fs::create_dir(&hub_project).unwrap();
        let mut fixture = fixture;
        fixture.hub.config.repo_root = hub_project;
        fs::remove_dir(&fixture.project).unwrap();
        std::os::unix::fs::symlink(&project, &fixture.project).unwrap();
        let before = fs::read(&fixture.routes).unwrap();
        for cwd in [&project, &outside] {
            let mut payload = fixture.payload();
            payload["successor_cwd"] = json!(cwd);
            let response = fixture.post(OWNER, &payload);
            assert_eq!(response.status, 409);
            assert!(
                response.json_value().unwrap()["error"]
                    .as_str()
                    .unwrap()
                    .contains("redirects")
            );
        }
        assert_eq!(fs::read(&fixture.routes).unwrap(), before);
    }

    #[test]
    fn external_rebind_rejects_a_project_symlink_to_a_workspace_sibling() {
        let mut fixture = Fixture::new();
        let sibling = fixture.workspace.join("Sibling");
        fs::create_dir(&sibling).unwrap();
        fixture.hub.config.repo_root = fixture.workspace.clone();
        fs::remove_dir(&fixture.project).unwrap();
        std::os::unix::fs::symlink(&sibling, &fixture.project).unwrap();
        let before = fs::read(&fixture.routes).unwrap();

        // Both the redirected sibling and the otherwise valid workbench root require an
        // anchored assignment. Reject before attempting to connect to Codex.
        for cwd in [&sibling, &fixture.workspace] {
            let mut payload = fixture.payload();
            payload["successor_cwd"] = json!(cwd);
            let response = fixture.post(OWNER, &payload);
            assert_eq!(response.status, 409);
            assert!(
                response.json_value().unwrap()["error"]
                    .as_str()
                    .unwrap()
                    .contains("redirects")
            );
        }
        assert_eq!(fs::read(&fixture.routes).unwrap(), before);
    }

    #[test]
    fn external_rebind_allows_the_nested_binding_root_and_refuses_its_group() {
        let fixture = Fixture::with_nested_binding();
        let before = fs::read(&fixture.routes).unwrap();
        let mut payload = fixture.payload();
        payload["successor_cwd"] = json!(fixture.project.parent().unwrap());
        let response = fixture.post(OWNER, &payload);
        assert_eq!(response.status, 409);
        assert!(
            response.json_value().unwrap()["error"]
                .as_str()
                .unwrap()
                .contains("outside the assigned project's allowed roots")
        );
        assert_eq!(fs::read(&fixture.routes).unwrap(), before);

        payload["successor_cwd"] = json!(fixture.project);
        let server = fixture.native(true, NEW, true, "idle", || {});
        let response = fixture.post(OWNER, &payload);
        assert_eq!(response.status, 200, "{:?}", response.json_value());
        assert_eq!(server.join().unwrap().last().unwrap(), "thread/read");
        let route = fixture.route(PERSONA);
        assert_eq!(route.external_codex_thread_id(), Some(NEW));
        assert_eq!(
            route.route.codex_binding().unwrap().cwd(),
            Some(fixture.project.as_path())
        );
    }

    #[test]
    fn external_rebind_refuses_a_nested_binding_move_after_native_proof() {
        let fixture = Fixture::with_nested_binding();
        let before = fs::read(&fixture.routes).unwrap();
        let store_path = fixture.hub.config.store_path.clone();
        let home = fixture.home.clone();
        let relinked = fixture.project.with_file_name("other-checkout");
        fs::create_dir(&relinked).unwrap();
        let server = fixture.native(true, NEW, false, "idle", move || {
            let _topology = crate::project_config_lock::acquire_topology(&store_path).unwrap();
            write_named_binding(&home, &relinked);
        });

        // The workspace remains valid across the move. Publication compares both roots.
        let response = fixture.post(OWNER, &fixture.payload());
        assert_eq!(
            server.join().unwrap(),
            [
                "initialize",
                "initialized",
                "thread/read",
                "thread/list",
                "thread/read"
            ]
        );
        assert_eq!(response.status, 409);
        assert!(
            response.json_value().unwrap()["error"]
                .as_str()
                .unwrap()
                .contains("project roots changed during verification")
        );
        assert_eq!(fs::read(&fixture.routes).unwrap(), before);
    }

    #[test]
    fn external_rebind_refuses_topology_contention_after_native_proof() {
        let fixture = Fixture::new();
        let store_path = fixture.hub.config.store_path.clone();
        let before = fs::read(&fixture.routes).unwrap();
        let (hold, held) = std::sync::mpsc::channel();
        let server = fixture.native(true, NEW, false, "idle", move || {
            // A topology writer can start while native proof is in progress. Keep the
            // actual project-edit fence held until after the publication attempt.
            hold.send(crate::project_config_lock::acquire_topology(&store_path).unwrap())
                .unwrap();
        });

        let response = fixture.post(OWNER, &fixture.payload());
        assert_eq!(server.join().unwrap().last().unwrap(), "thread/read");
        let _topology = held.recv().unwrap();
        assert_eq!(response.status, 409);
        assert!(
            response.json_value().unwrap()["error"]
                .as_str()
                .unwrap()
                .contains("project configuration is busy")
        );
        assert_eq!(fs::read(&fixture.routes).unwrap(), before);
    }

    #[test]
    fn external_rebind_refuses_roots_changed_during_the_sidecar_wait() {
        let changes: [fn(&Fixture); 3] = [
            |fixture| {
                fs::rename(
                    &fixture.project,
                    fixture.project.with_file_name("original-project"),
                )
                .unwrap();
                fs::create_dir(&fixture.project).unwrap();
            },
            |fixture| fs::remove_dir(fixture.workspace.join("Notes")).unwrap(),
            |fixture| fs::create_dir(fixture.project.join("Notes")).unwrap(),
        ];
        for change in changes {
            assert_external_rebind_refuses_sidecar_root_change(change);
        }
    }

    fn assert_external_rebind_refuses_sidecar_root_change(change: impl FnOnce(&Fixture)) {
        let fixture = Fixture::new();
        let legacy = fixture.routes.with_file_name("zz-legacy-routes.json");
        assert!(fixture.routes < legacy);
        add_route(&legacy, "unrelated", OTHER, &fixture.project);
        let before = fs::read(&fixture.routes).unwrap();
        let legacy_before = fs::read(&legacy).unwrap();
        let mut primary_lock = fixture.routes.as_os_str().to_owned();
        primary_lock.push(".registration.lock");
        let primary_lock = fl_store::private::open_private_lock(Path::new(&primary_lock)).unwrap();
        let server = fixture.native(true, NEW, false, "idle", || {});
        let request = serde_json::from_value(fixture.payload()).unwrap();

        let result = std::thread::scope(|scope| {
            let legacy_lock = RouteTable::lock_registration_file(&legacy).unwrap();
            let rebind = scope.spawn(|| {
                rebind_at_paths(
                    &fixture.hub,
                    PERSONA,
                    request,
                    &fixture.routes,
                    Some(&legacy),
                )
            });

            // The primary lock is taken only after the final topology and store checks.
            let deadline = Instant::now() + Duration::from_secs(5);
            loop {
                match primary_lock.try_lock() {
                    Err(fs::TryLockError::WouldBlock) => break,
                    Err(error) => panic!("could not probe primary sidecar: {error}"),
                    Ok(()) => primary_lock.unlock().unwrap(),
                }
                assert!(
                    Instant::now() < deadline && !rebind.is_finished(),
                    "rebind did not lock the primary sidecar"
                );
                std::thread::sleep(Duration::from_millis(5));
            }
            change(&fixture);
            drop(legacy_lock);
            rebind.join().unwrap()
        });

        assert_eq!(server.join().unwrap().last().unwrap(), "thread/read");
        let error = result.unwrap_err();
        assert_eq!(error.status(), 409);
        assert!(matches!(
            error,
            LifecycleError::Conflict(text) if text.contains("roots changed during verification")
        ));
        assert_eq!(fs::read(&fixture.routes).unwrap(), before);
        assert_eq!(fs::read(&legacy).unwrap(), legacy_before);
    }

    #[test]
    fn external_rebind_preserves_sidecar_cleanup_during_final_native_read() {
        let fixture = Fixture::new();
        let legacy = fixture._temp.path().join("legacy/routes.json");
        fs::create_dir_all(legacy.parent().unwrap()).unwrap();
        add_route(&legacy, "unrelated", OTHER, &fixture.project);
        let paths = [fixture.routes.clone(), legacy.clone()];
        let store = fixture.hub.open_store().unwrap();
        let store_path = store.registry_path().unwrap();
        let store_kind = store.kind();
        drop(store);
        let server = fixture.native_with_init(
            true,
            NEW,
            false,
            "idle",
            {
                let store_path = store_path.clone();
                move || {
                    assert!(
                        RegistryAuthorityGuard::acquire_for_bound_file(
                            store_path, store_kind, true
                        )
                        .is_ok()
                    );
                }
            },
            move || {
                let (sent, received) = std::sync::mpsc::channel();
                let writer = std::thread::spawn(move || {
                    discovery::with_route_file_lock(|| sent.send(()).unwrap());
                });
                received.recv_timeout(Duration::from_secs(1)).unwrap();
                writer.join().unwrap();
                let _registry =
                    RegistryAuthorityGuard::acquire_for_bound_file(store_path, store_kind, true)
                        .unwrap();
                for path in paths {
                    let _writer = RouteTable::lock_registration_file_until(
                        &path,
                        Instant::now() + Duration::from_millis(20),
                    )
                    .unwrap();
                    let mut table = RouteTable::load_for_write(Some(&path)).unwrap();
                    assert!(table.entries.remove("unrelated").is_some());
                    table.save(Some(&path)).unwrap();
                }
            },
        );
        let request = serde_json::from_value(fixture.payload()).unwrap();
        rebind_at_paths(
            &fixture.hub,
            PERSONA,
            request,
            &fixture.routes,
            Some(&legacy),
        )
        .unwrap();
        assert_eq!(server.join().unwrap().last().unwrap(), "thread/read");
        let rebound = fixture.route(PERSONA);
        assert_eq!(rebound.external_codex_thread_id(), Some(NEW));
        assert!(
            RouteTable::load(Some(&fixture.routes))
                .get("unrelated")
                .is_none()
        );
        fs::remove_file(&fixture.routes).unwrap();
        let fallback = RouteTable::load(Some(&legacy));
        assert_eq!(fallback.get(PERSONA), Some(&rebound));
        assert_eq!(fallback.entries.len(), 1);
    }

    #[test]
    fn external_rebind_replaces_a_legacy_predecessor_without_touching_unrelated_rows() {
        let fixture = Fixture::new();
        let legacy = fixture._temp.path().join("legacy/routes.json");
        fs::create_dir_all(legacy.parent().unwrap()).unwrap();
        fs::write(
            &legacy,
            json!({
                PERSONA: {"vendor": "codex", "thread_id": OLD.replace('-', "")},
                "legacy-only": {"vendor": "codex", "thread_id": OTHER, "cwd": fixture.project}
            })
            .to_string(),
        )
        .unwrap();
        let original = RouteTable::load(Some(&legacy));
        let server = fixture.native(
            true,
            "10000000000040008000000000000002",
            false,
            "active",
            || {},
        );
        let request = serde_json::from_value(fixture.payload()).unwrap();
        rebind_at_paths(
            &fixture.hub,
            PERSONA,
            request,
            &fixture.routes,
            Some(&legacy),
        )
        .unwrap();
        server.join().unwrap();

        let rebound = fixture.route(PERSONA);
        fs::remove_file(&fixture.routes).unwrap();
        let fallback = RouteTable::load(Some(&legacy));
        assert_eq!(fallback.get(PERSONA), Some(&rebound));
        assert_eq!(fallback.get("legacy-only"), original.get("legacy-only"));
    }

    #[test]
    fn external_rebind_can_advance_the_durable_fallback_after_primary_loss() {
        let fixture = Fixture::new();
        let legacy = fixture._temp.path().join("legacy/routes.json");
        let mut fallback = RouteTable::default();
        fallback.upsert_external_rebind(
            PERSONA,
            OLD.parse().unwrap(),
            NEW.parse().unwrap(),
            fixture.project.clone(),
            stamp::now(),
        );
        fallback
            .entries
            .insert("unrelated".into(), fixture.route("unrelated"));
        fallback.save(Some(&legacy)).unwrap();
        fs::remove_file(&fixture.routes).unwrap();
        let next = "10000000-0000-4000-8000-000000000005";
        for (incumbent, successor, from, to) in [
            (NEW, STALE, &fixture.project, &fixture.workspace),
            (STALE, next, &fixture.workspace, &fixture.project),
        ] {
            let old_cwd = from.clone();
            let new_cwd = to.clone();
            let server = fixture.serve(move |request| {
                let params = &request["params"];
                Some(match request["method"].as_str().unwrap() {
                    "initialize" => json!({}),
                    "thread/read" if params["threadId"] == incumbent => {
                        json!({"thread": {"id": incumbent, "cwd": old_cwd, "status": {"type": "notLoaded"}}})
                    }
                    "thread/list" => {
                        assert_eq!(
                            params,
                            &json!({"archived": true, "limit": 100, "cwd": old_cwd})
                        );
                        json!({"data": [{"id": incumbent, "cwd": old_cwd}], "nextCursor": null})
                    }
                    "thread/read" => {
                        assert_eq!(params, &json!({"threadId": successor, "includeTurns": false}));
                        json!({"thread": {"id": successor, "cwd": new_cwd, "status": {"type": "idle"}}})
                    }
                    other => panic!("unexpected native method {other}"),
                })
            });
            let request = serde_json::from_value(json!({
                "expected_incumbent_thread_id": incumbent,
                "successor_thread_id": successor,
                "successor_cwd": to,
            }))
            .unwrap();
            rebind_at_paths(
                &fixture.hub,
                PERSONA,
                request,
                &fixture.routes,
                Some(&legacy),
            )
            .unwrap();
            assert_eq!(server.join().unwrap().last().unwrap(), "thread/read");

            assert!(!fixture.routes.exists());
            let table = RouteTable::read_writer_file(&legacy).unwrap().unwrap();
            let route = table.get(PERSONA).unwrap();
            assert_eq!(route.external_codex_thread_id(), Some(successor));
            assert_eq!(route.external_rebind_from, Some(incumbent.parse().unwrap()));
            assert_eq!(table.get("unrelated"), fallback.get("unrelated"));
            fs::remove_file(
                fixture
                    .home
                    .join(".codex/app-server-control/app-server-control.sock"),
            )
            .unwrap();
        }
    }

    #[test]
    fn external_rebind_refuses_a_primary_that_supersedes_the_proven_fallback() {
        let fixture = Fixture::new();
        let legacy = fixture._temp.path().join("legacy/routes.json");
        fs::create_dir_all(legacy.parent().unwrap()).unwrap();
        fs::rename(&fixture.routes, &legacy).unwrap();
        let original = fs::read(&legacy).unwrap();
        let primary = fixture.routes.clone();
        let fallback = legacy.clone();
        let server = fixture.native(true, NEW, false, "idle", move || {
            fs::copy(fallback, primary).unwrap();
        });
        let request = serde_json::from_value(fixture.payload()).unwrap();
        assert!(matches!(
            rebind_at_paths(&fixture.hub, PERSONA, request, &fixture.routes, Some(&legacy)),
            Err(LifecycleError::Conflict(text)) if text.contains("route changed")
        ));
        assert_eq!(server.join().unwrap().last().unwrap(), "thread/read");
        assert_eq!(fs::read(&fixture.routes).unwrap(), original);
        assert_eq!(fs::read(&legacy).unwrap(), original);
    }

    #[test]
    fn external_rebind_refuses_a_conflicting_fallback_or_stale_effective_incumbent() {
        let fixture = Fixture::new();
        let legacy = fixture._temp.path().join("legacy/routes.json");
        add_route(&legacy, PERSONA, STALE, &fixture.project);
        let before = fs::read(&legacy).unwrap();
        let post = || {
            let request = serde_json::from_value(fixture.payload()).unwrap();
            rebind_at_paths(
                &fixture.hub,
                PERSONA,
                request,
                &fixture.routes,
                Some(&legacy),
            )
        };
        assert!(
            matches!(post(), Err(LifecycleError::Conflict(text)) if text.contains("legacy route"))
        );
        fs::remove_file(&fixture.routes).unwrap();
        assert!(
            matches!(post(), Err(LifecycleError::Conflict(text)) if text.contains("expected incumbent"))
        );
        assert_eq!(fs::read(&legacy).unwrap(), before);
    }

    #[test]
    fn external_rebind_refuses_a_concurrent_assignment_writer() {
        let fixture = Fixture::new();
        let held = protect_hosted_launch(&fixture.hub.open_store().unwrap()).unwrap();
        let response = fixture.post(OWNER, &fixture.payload());
        assert_eq!(response.status, 409);
        assert!(
            response.json_value().unwrap()["error"]
                .as_str()
                .unwrap()
                .contains("in progress")
        );
        assert_eq!(fixture.route(PERSONA).external_codex_thread_id(), Some(OLD));
        drop(held);
    }
}
