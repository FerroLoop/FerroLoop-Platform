//! Direct, single-step navigation of a live vendor terminal by the Owner.
//! No transcript parsing, inferred request identities or automatic choices.
//! The Host can prove a conditional input write, never the vendor's decision.

use super::{HttpRequest, HttpResponse, HubAuthority, HubState, lifecycle, lifecycle_env};
use fl_core::{AgentStatus, store::AgentRegistry};
use fl_host_proto::{
    AsyncHostClient, HostEndpoint, RenderedInputRevision, RenderedScreen, SendOutcome, StreamId,
};
use serde::Deserialize;
use serde_json::json;
use std::{
    collections::HashMap,
    sync::Mutex,
    time::{Duration, Instant},
};
use uuid::Uuid;

const TTL: Duration = Duration::from_secs(30);
const HOST_BUDGET: Duration = Duration::from_secs(2);
const MAX_VIEWS: usize = 128;

#[derive(Clone, PartialEq, Eq)]
struct Target {
    id: String,
    generation: String,
    stream: StreamId,
    assignment: String,
    project: String,
    role: String,
    native: Option<String>,
}

#[derive(Debug)]
enum Failure {
    ProtocolConflict(lifecycle::LifecycleError),
    Changed,
    Unavailable,
    Unqualified,
}

impl Failure {
    fn response(self) -> HttpResponse {
        let (code, message) = match self {
            Self::ProtocolConflict(error) => return super::lifecycle_error_response(&error),
            Self::Changed => (
                409,
                "The hosted launch or terminal view changed. Refresh the terminal.",
            ),
            Self::Unavailable => (503, "The live terminal is unavailable."),
            Self::Unqualified => (
                409,
                "This launch has no supported CLI version evidence for terminal navigation.",
            ),
        };
        HttpResponse::json(code, json!({"error":message}))
    }
}

struct Input {
    revision: RenderedInputRevision,
    expires: Instant,
}

struct View {
    id: Uuid,
    target: Target,
    actor: String,
    expires: Instant,
    revision: RenderedInputRevision,
}

/// No screen contents are retained. A new view supersedes its predecessor.
/// Restarting the Hub invalidates every outstanding view.
#[derive(Default)]
pub(crate) struct Views(Mutex<HashMap<String, View>>);

impl std::fmt::Debug for Views {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Views { .. }")
    }
}

impl Views {
    fn create(
        &self,
        target: &Target,
        actor: &str,
        revision: RenderedInputRevision,
    ) -> Result<Uuid, Failure> {
        let mut views = self.0.lock().map_err(|_| Failure::Unavailable)?;
        let now = Instant::now();
        views.retain(|_, view| view.expires > now);
        if views.len() >= MAX_VIEWS && !views.contains_key(&target.id) {
            return Err(Failure::Unavailable);
        }
        let id = Uuid::now_v7();
        views.insert(
            target.id.clone(),
            View {
                id,
                actor: actor.into(),
                target: target.clone(),
                expires: now + TTL,
                revision,
            },
        );
        Ok(id)
    }

    fn consume(&self, target: &Target, actor: &str, id: Uuid) -> Result<Input, Failure> {
        let mut views = self.0.lock().map_err(|_| Failure::Unavailable)?;
        let view = views.get(&target.id).ok_or(Failure::Changed)?;
        if view.id != id
            || view.actor != actor
            || &view.target != target
            || view.expires <= Instant::now()
        {
            return Err(Failure::Changed);
        }
        let view = views.remove(&target.id).ok_or(Failure::Changed)?;
        Ok(Input {
            revision: view.revision,
            expires: view.expires,
        })
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum Action {
    Up,
    Down,
    Confirm,
    Cancel,
}

impl Action {
    fn bytes(self) -> &'static [u8] {
        match self {
            Self::Up => b"\x1b[A",
            Self::Down => b"\x1b[B",
            Self::Confirm => b"\r",
            Self::Cancel => b"\x1b",
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Decision {
    generation: String,
    view_id: Uuid,
    action: Action,
}

enum Reply {
    View(RenderedScreen, RenderedInputRevision),
    Outcome(&'static str),
}

async fn exchange(
    endpoint: &HostEndpoint,
    target: &Target,
    decision: Option<(Input, Action)>,
) -> Result<Reply, Failure> {
    // Bound the complete interaction, including connection, ownership and
    // feature negotiation. Once submission starts, a timeout is inconclusive.
    let deadline = tokio::time::Instant::now() + HOST_BUDGET;
    let prepare = async {
        let mut client = AsyncHostClient::connect(endpoint)
            .await
            .map_err(|_| Failure::Unavailable)?;
        let stream = &target.stream;
        if !client
            .check_writable_session_owner(stream.clone(), &target.id)
            .await
            .map_err(|_| Failure::Unavailable)?
        {
            return Err(Failure::Changed);
        }
        let (screen, _, revision) = client
            .capture_rendered_for_input(stream.clone())
            .await
            .map_err(|_| Failure::Unavailable)?;
        Ok((client, screen, revision))
    };
    let (mut client, screen, revision) = tokio::time::timeout_at(deadline, prepare)
        .await
        .map_err(|_| Failure::Unavailable)??;
    let Some((input, action)) = decision else {
        return Ok(Reply::View(screen, revision));
    };
    if input.revision != revision || input.expires <= Instant::now() {
        return Err(Failure::Changed);
    }
    let stream = &target.stream;
    let grant = tokio::time::timeout_at(deadline, async {
        let grant = client
            .claim_controller(stream.clone())
            .await
            .map_err(|_| Failure::Unavailable)?;
        if !client
            .check_writable_session_owner(stream.clone(), &target.id)
            .await
            .map_err(|_| Failure::Unavailable)?
        {
            return Err(Failure::Changed);
        }
        Ok(grant)
    })
    .await
    .map_err(|_| Failure::Unavailable)??;
    if input.expires <= Instant::now() {
        return Err(Failure::Changed);
    }
    let result = tokio::time::timeout_at(
        deadline,
        client.write_if_rendered(
            stream.clone(),
            grant.lease,
            input.revision,
            action.bytes().to_vec(),
        ),
    )
    .await;
    Ok(Reply::Outcome(match result {
        Ok(Ok(SendOutcome::Written)) => "written",
        Ok(Ok(SendOutcome::NotWritten { .. })) => "not_written",
        _ => "uncertain",
    }))
}

fn resolve(
    store: &fl_store::AnyStore,
    id: &str,
    generation: &str,
    vendor: &str,
    persona: &str,
) -> Result<Target, Failure> {
    lifecycle::ensure_known_hosted_protocol(store, &[id], persona).map_err(
        |error| match error {
            error @ lifecycle::LifecycleError::ProtocolConflict { .. } => {
                Failure::ProtocolConflict(error)
            }
            _ => Failure::Unavailable,
        },
    )?;
    lifecycle::reject_pending_handback(store, persona).map_err(|_| Failure::Changed)?;
    let record = lifecycle::get_hosted_session_record(store, id)
        .map_err(|_| Failure::Unavailable)?
        .filter(|r| {
            r.hosted
                && r.runtime_spawned
                && r.status == lifecycle::STATUS_RUNNING
                && r.persona == persona
                && r.vendor == vendor
                && r.hydration_generation.as_deref() == Some(generation)
        })
        .ok_or(Failure::Changed)?;
    let assignment = store
        .agent_by_name(persona)
        .map_err(|_| Failure::Unavailable)?
        .filter(|agent| {
            agent.status == AgentStatus::Active
                && agent.name_key == persona
                && agent.project.eq_ignore_ascii_case(&record.project)
                && agent.role.as_wire() == record.role
        })
        .ok_or(Failure::Changed)?;
    let recovery =
        lifecycle::load_hosted_respawn_state(store, id).map_err(|_| Failure::Unavailable)?;
    let stream = recovery
        .exit_evidence
        .bound_stream(&record)
        .filter(|s| {
            record.host_session_id.as_deref() == Some(s.session.as_str())
                && lifecycle::canonical_host_slot(&record).as_ref() == Some(&s.session)
        })
        .ok_or(Failure::Changed)?;
    let version = lifecycle::lookup_host_vendor_adapter(vendor)
        .and_then(|adapter| adapter.native_menu_cli_version())
        .ok_or(Failure::Unqualified)?;
    if lifecycle::launch_versions::hosted_vendor_versions_for_record(store, &record)
        .and_then(|v| v.cli)
        .as_deref()
        != Some(version)
    {
        return Err(Failure::Unqualified);
    }
    Ok(Target {
        id: id.into(),
        generation: generation.into(),
        stream: stream.clone(),
        assignment: assignment.id.to_string(),
        project: record.project,
        role: record.role,
        native: record.vendor_session_id,
    })
}

pub(super) fn handle(
    state: &HubState,
    authority: &HubAuthority,
    id: &str,
    request: &HttpRequest,
) -> HttpResponse {
    if !authority.is_owner() {
        return HttpResponse::json(
            403,
            json!({"error":"Only the Owner may view or operate a hosted terminal."}),
        );
    }
    let invalid = || {
        HttpResponse::json(
            400,
            json!({"error":"An exact hosted ID, generation and valid terminal action are required."}),
        )
    };
    let Ok((vendor, persona)) = fl_wire::identity::parse_hosted_identity(id) else {
        return invalid();
    };
    if format!("{vendor}:{persona}") != id {
        return invalid();
    }
    let (generation, decision) = if request.method == "POST" {
        let Ok(Decision {
            generation,
            view_id,
            action,
        }) = request.json()
        else {
            return invalid();
        };
        (generation, Some((view_id, action)))
    } else {
        let Some(generation) = request.query.get("generation") else {
            return invalid();
        };
        (generation.clone(), None)
    };
    if !lifecycle::is_valid_hydration_generation(&generation) {
        return invalid();
    }
    if let Err(error) = super::recheck_prompt_protocol(state, id, Some(&persona), None) {
        return super::lifecycle_error_response(&error);
    }
    let env = lifecycle_env(state);
    if !cfg!(target_os = "linux") || !env.spawn_runtime {
        return Failure::Changed.response();
    }
    let actor = authority.actor_name();
    // Fence the persona before opening the Store. Keep the registry guard
    // through the conditional write, but don't hold the Hub Store mutex during I/O.
    let result = lifecycle::with_lifecycle_fence(&env, &persona, "native-menu", |_| {
        let store = state.try_open_lifecycle_store()?;
        let _registry = lifecycle::protect_hosted_launch(&store)?;
        if let Err(error) =
            super::ensure_known_prompt_route_protocol(&state.route_files().load(), &persona)
        {
            return Ok(Err(Failure::ProtocolConflict(error)));
        }
        let target = match resolve(&store, id, &generation, &vendor, &persona) {
            Ok(target) => target,
            Err(error) => return Ok(Err(error)),
        };
        drop(store);
        Ok((|| {
            let endpoint = lifecycle::pinned_host_endpoint().ok_or(Failure::Unavailable)?;
            let input = match decision {
                Some((view_id, action)) => Some((
                    state.native_menu_views.consume(&target, actor, view_id)?,
                    action,
                )),
                None => None,
            };
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .map_err(|_| Failure::Unavailable)?;
            let reply = runtime.block_on(exchange(&endpoint, &target, input))?;
            Ok(match reply {
                Reply::View(screen, revision) => {
                    let view_id = state.native_menu_views.create(&target, actor, revision)?;
                    HttpResponse::json(
                        200,
                        json!({
                            "session_id":id,"generation":generation,"view_id":view_id,
                            "contents":screen.contents,"rows":screen.rows,"cols":screen.cols,
                            "cursor_row":screen.cursor_row,"cursor_col":screen.cursor_col,
                            "expires_in_ms":TTL.as_millis(),"actions":["up","down","confirm","cancel"],
                        }),
                    )
                }
                Reply::Outcome(outcome) => HttpResponse::json(
                    200,
                    json!({"session_id":id,"generation":generation,"outcome":outcome}),
                ),
            })
        })())
    });
    result
        .unwrap_or(Err(Failure::Changed))
        .unwrap_or_else(Failure::response)
}

#[cfg(all(test, target_os = "linux"))]
mod tests;
