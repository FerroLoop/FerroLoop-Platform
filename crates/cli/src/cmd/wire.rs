//! `fl wire` CLI subcommands, `agent-msg` compatibility shim, and `fl wire hook claude` (spec §5.2, §5.3).

use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use clap::{Parser, Subcommand};
use ferrohost_antigravity_route_evidence as antigravity_route;
use ferrohost_claude_route_evidence::{
    MESSAGING_SOCKET_ENV, SESSION_ID_ENV as CLAUDE_SESSION_ID_ENV,
    hook::{self as claude_hook, HookEvent},
    messaging_socket_pid, sessions_root,
};
use ferrohost_codex_route_evidence as codex_route;
use ferrohost_grok_route_evidence as grok_route;
use ferrohost_muse_route_evidence as muse_route;
use fl_core::agent::{
    AgentRecord, AgentRegistrationPolicy, AgentRole, AgentStatus, RegisterAgentArgs, reports_to,
    validate_agent_identity,
};
use fl_core::at::At;
use fl_core::ferrowire::{
    DeliveryReceipt, DeliveryStatus, MessageKind, MessageUrgency, SendWireArgs, WireAddress,
    WireFilter, WireInboxItem, WireMessage, parse_role_selector,
};
use fl_core::ids::MessageId;
use fl_core::iri::Iri;
use fl_core::state::{StateScope, validate_slug};
use fl_core::store::{AgentRegistry, MessageStore, StoreError};
use fl_store::registry_authority::{
    RegistryAuthorityError, RegistryAuthorityGuard, RegistryAuthorityIdentity,
};
use fl_store::{AnyStore, BackendKind};
use fl_wire::daemon::{
    DEFAULT_LOCAL_RPC_TIMEOUT, DaemonConfig, LocalClient, LocalEvent, LocalRequest, LocalResponse,
    WorkspaceRouteRegistration, default_socket_path, spawn_workspace_daemon,
};
use fl_wire::dispatch_diagnostics::{
    RegistrationConflictReason, RegistrationDiagnosticOutcome, RouteAdapter,
    RouteRegistrationDiagnostic, sanitize_generation_token,
};
use fl_wire::dispatcher::dispatch_message_for_workspace_store;
use fl_wire::hosted_socket_hook::{ClaudeResumeWait, HostedClaudeHook};
use fl_wire::identity::{
    PersonaSource, RegisterRouteCheckArgs, RouteEntry, RouteTable, VendorRoute,
    canonical_vendor_id, capture_current_env_route, grok_session_is_headless, host_probes_allowed,
    hosted_codex_assistant_binding, parse_hosted_identity, resolve_claude_key_path,
    resolve_persona_with_source, scan_transcript_for_persona,
};
use fl_wire::recipient_backlog::{
    RecipientBacklog, acknowledge_inbox_receipt, collect_recipient_backlog, list_inbox_for_ack,
    select_exact_receipt,
};
use serde_json::{Value, json};

use crate::cmd::agent::{now_at, preserve_on_replace, resolve_agent};
use crate::cmd::state::StateEnv;

pub const DEFAULT_RETENTION_DAYS: u64 = 30;

/// The prune cutoff: `days` before `now_ms`. `days` comes from the config or
/// the command line, so the multiplication saturates: a wrapped product would
/// put the cutoff near `now` and prune everything acknowledged.
fn retention_cutoff_ms(now_ms: u64, days: u64) -> u64 {
    now_ms.saturating_sub(days.saturating_mul(86_400_000))
}

pub fn now_millis() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

#[derive(Subcommand)]
pub enum WireCmd {
    /// Send a message to a persona, AgentId URN, or group selector (`@all`, `@council`, `@<group>`, `@area:<slug>`, `@role:<role>`, `@area:<slug>/<role>`).
    Send {
        to: String,
        subject: String,
        body: String,
        #[arg(long, default_value = "mail")]
        kind: String,
        #[arg(long)]
        urgent: bool,
        #[arg(long)]
        durable: bool,
        #[arg(long)]
        thread: Option<String>,
        #[arg(long)]
        from: Option<String>,
        #[arg(long)]
        no_daemon: bool,
        #[arg(long)]
        json: bool,
    },
    /// Broadcast a message to all active agents (`@all`), excluding the sender.
    Broadcast {
        subject: String,
        body: String,
        #[arg(long)]
        urgent: bool,
        #[arg(long)]
        durable: bool,
        #[arg(long)]
        from: Option<String>,
        #[arg(long)]
        no_daemon: bool,
        #[arg(long)]
        json: bool,
    },
    /// Send a durable `Ask` message and optionally wait up to `--timeout <secs>` for a correlated `Reply`.
    Ask {
        to: String,
        subject: String,
        body: String,
        #[arg(long)]
        timeout: Option<u64>,
        #[arg(long)]
        urgent: bool,
        #[arg(long)]
        from: Option<String>,
        #[arg(long)]
        no_daemon: bool,
        #[arg(long)]
        json: bool,
    },
    /// Reply to a message by `MessageId` (`urn:uuid:...`), inheriting its thread and correlation ID.
    Reply {
        message_id: String,
        body: String,
        #[arg(long)]
        subject: Option<String>,
        #[arg(long)]
        from: Option<String>,
        #[arg(long)]
        no_daemon: bool,
        #[arg(long)]
        json: bool,
    },
    /// Read inbox messages for the resolved caller (`unread_only = !all`).
    Read {
        #[arg(long)]
        ack: bool,
        #[arg(long)]
        all: bool,
        #[arg(long)]
        thread: Option<String>,
        #[arg(long = "for")]
        for_agent: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// Acknowledge one or more messages by `MessageId`.
    Ack {
        #[arg(required = true)]
        message_ids: Vec<String>,
        #[arg(long = "for")]
        for_agent: Option<String>,
        /// Select this physical inbox receipt for a single message.
        #[arg(long, conflicts_with = "for_agent")]
        recipient_id: Option<Iri>,
        #[arg(long)]
        json: bool,
    },
    /// Register the caller's live vendor route and optionally wait for an unread message.
    Wait {
        #[arg(long)]
        ack: bool,
        #[arg(long)]
        block: bool,
        #[arg(long)]
        timeout: Option<u64>,
        #[arg(long = "for")]
        for_agent: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// Register a member and record the caller's live FerroWire route.
    /// A supervisor may only reattach to an existing assignment.
    ///
    /// Exit 3 means a supplied hydration generation was discarded; registration succeeded,
    /// but this invocation did not write an acknowledgement. In JSON, hydration_ack is
    /// "written", "not_written" (including an existing receipt), or "error".
    Register {
        name: String,
        #[arg(long)]
        project: String,
        #[arg(long, default_value = "assistant")]
        role: String,
        #[arg(long = "extra-areas")]
        extra_areas: Option<String>,
        #[arg(long)]
        replace: bool,
        #[arg(long)]
        json: bool,
    },
    /// Prune acknowledged or expired transient messages older than `--older-than-days`.
    Prune {
        #[arg(long)]
        older_than_days: Option<u64>,
        #[arg(long)]
        json: bool,
    },
    /// Report local daemon, peer, and route status.
    Status {
        #[arg(long)]
        json: bool,
    },
    /// Run the local Unix-socket and WebSocket peer relay daemon.
    Daemon {
        #[arg(long)]
        listen: Option<String>,
        #[arg(long = "peer")]
        peers: Vec<String>,
        #[arg(long)]
        socket: Option<PathBuf>,
        #[arg(long)]
        token_file: Option<PathBuf>,
    },
    /// Vendor lifecycle hooks (`fl wire hook claude|muse|grok`).
    Hook {
        #[command(subcommand)]
        cmd: HookCmd,
    },
    /// Run the stdio MCP server (`fl state mcp` alias).
    Mcp,
}

#[derive(Subcommand)]
pub enum HookCmd {
    /// Handle Claude Code / Codex lifecycle hook (`Stop`, `SessionStart`, `UserPromptSubmit`, `PostToolUse`).
    Claude,
    /// Handle Meta Muse lifecycle hook (`Stop`, `SessionStart`, `UserPromptSubmit`, `PostToolUse`).
    Muse,
    /// Handle xAI Grok lifecycle hook (`Stop`, `SessionStart`, `UserPromptSubmit`, `PostToolUse`).
    Grok,
}

/// CLI parser matching `AI-Lab-AMD/scripts/agent-bus/agent_bus/cli.py` for `agent-msg`.
#[derive(Parser)]
#[command(name = "agent-msg", about = "FerroWire agent-msg compatibility CLI")]
pub struct AgentMsgCli {
    #[arg(long, global = true)]
    pub server: Option<String>,
    #[arg(long, global = true)]
    pub from: Option<String>,
    #[arg(long, global = true)]
    pub db: Option<PathBuf>,
    #[command(subcommand)]
    pub cmd: AgentMsgCmd,
}

#[derive(Subcommand)]
pub enum AgentMsgCmd {
    Send {
        recipient: String,
        subject: String,
        body: String,
    },
    Broadcast {
        subject: String,
        body: String,
    },
    Read {
        /// Accepted for compatibility; unread-only is the default.
        #[arg(long)]
        unread_only: bool,
        /// Include messages already acknowledged.
        #[arg(long)]
        all: bool,
        #[arg(long)]
        json: bool,
        #[arg(long)]
        ack: bool,
    },
    Ack {
        message_id: String,
    },
    Wait {
        #[arg(long)]
        timeout: Option<u64>,
        #[arg(long)]
        ack: bool,
        #[arg(long)]
        block: bool,
    },
    Listen,
    /// Register a member, or reattach an existing supervisor assignment.
    Register {
        name: String,
        #[arg(long)]
        project: String,
        #[arg(long, default_value = "assistant")]
        role: String,
        #[arg(long = "extra-areas")]
        extra_areas: Option<String>,
        #[arg(long)]
        replace: bool,
    },
    Unregister {
        name: String,
    },
    Roster {
        #[arg(long)]
        json: bool,
    },
    /// Run `agent-hydrate` with `args`, so `agent-msg hydrate <Name>` keeps working.
    Hydrate {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
}

/// The `agent-hydrate` program: the one on `PATH`, else `~/.local/bin/agent-hydrate`.
fn hydrate_program() -> PathBuf {
    let on_path = std::env::var_os("PATH").is_some_and(|paths| {
        std::env::split_paths(&paths).any(|dir| dir.join("agent-hydrate").is_file())
    });
    if on_path {
        return PathBuf::from("agent-hydrate");
    }
    std::env::var_os("HOME")
        .map(|h| PathBuf::from(h).join(".local/bin/agent-hydrate"))
        .unwrap_or_else(|| PathBuf::from("agent-hydrate"))
}

pub fn resolve_socket_path(env: &StateEnv<'_>, explicit: Option<&Path>) -> PathBuf {
    fl_wire::daemon::resolve_socket_path(
        explicit,
        env.cfg.wire.as_ref().and_then(|w| w.socket.as_deref()),
        env.explicit_db,
    )
}

pub fn resolve_routes_path() -> Option<PathBuf> {
    std::env::var_os("FL_WIRE_ROUTES")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
}

pub fn resolve_routes_path_for(env: &StateEnv<'_>) -> PathBuf {
    fl_wire::identity::resolve_routes_path(
        None,
        std::env::var_os("FL_WIRE_ROUTES").as_deref(),
        env.explicit_db,
    )
}

pub fn resolve_caller(
    env: &StateEnv<'_>,
    explicit: Option<&str>,
    transcript: Option<&Path>,
) -> String {
    resolve_caller_with_source(env, explicit, transcript).0
}

/// [`resolve_caller`] that also reports where the persona came from, so a caller about to
/// register a route can tell a named persona from one inferred out of the surroundings.
pub fn resolve_caller_with_source(
    env: &StateEnv<'_>,
    explicit: Option<&str>,
    transcript: Option<&Path>,
) -> (String, PersonaSource) {
    let store = env.open_for_scope(Some(&StateScope::Workspace)).ok();
    let reg = store.as_ref().map(|s| s as &dyn AgentRegistry);
    let rpath = resolve_routes_path_for(env);
    let (persona, source) =
        resolve_persona_with_source(explicit, transcript, env.cwd, reg, Some(&rpath));
    let has_env_persona_override = std::env::var_os("AGENT_PERSONA").is_some()
        || std::env::var_os("AGENT_NAME").is_some()
        || std::env::var_os("FL_HOSTED_ID").is_some();
    let allow_route_capture = env.explicit_db.is_none() || resolve_routes_path().is_some();
    if explicit.is_none()
        && !has_env_persona_override
        && allow_route_capture
        && persona != "unknown"
        && let Some(route) = capture_current_env_route()
    {
        record_caller_route_checked(env, &persona, route, source);
    }
    (persona, source)
}

#[derive(Clone, Default)]
struct RouteRegistrationMeta<'a> {
    replace: bool,
    hosted_id: Option<&'a str>,
    hydration_generation: Option<&'a str>,
    hosted_session_verified: bool,
    unverified_process: bool,
    workspace_assignment: Option<WorkspaceRouteAssignment<'a>>,
    hosted_claude_hook: Option<&'a HostedClaudeHook>,
}

#[derive(Clone, Copy)]
struct WorkspaceRouteAssignment<'a> {
    store: &'a AnyStore,
    guard: &'a RegistryAuthorityGuard,
    expected_agent: Option<&'a AgentRecord>,
}

fn cli_host_probes_allowed() -> bool {
    host_probes_allowed(None)
}

fn record_registration_diagnostic(env: &StateEnv<'_>, diagnostic: RouteRegistrationDiagnostic) {
    let diagnostic = diagnostic.sanitized();
    let sock = resolve_socket_path(env, None);
    match LocalClient::connect(&sock, DEFAULT_LOCAL_RPC_TIMEOUT) {
        Ok(mut client) => {
            match client.request(&LocalRequest::RecordRegistrationDiagnostic { diagnostic }) {
                Ok(LocalResponse::RegistrationDiagnosticRecorded) => {}
                Ok(other) => {
                    eprintln!(
                        "fl wire: daemon returned unexpected response for registration diagnostic: {other:?}"
                    );
                }
                Err(error) => {
                    eprintln!("fl wire: daemon did not record registration diagnostic: {error}");
                }
            }
        }
        Err(_) => {
            let rpath = resolve_routes_path_for(env);
            let Ok(_lock) = RouteTable::lock_registration_file(&rpath) else {
                return;
            };
            let mut table = match RouteTable::load_for_write(Some(&rpath)) {
                Ok(table) => table,
                Err(error) => {
                    eprintln!("fl wire: cannot update route diagnostics: {error}");
                    return;
                }
            };
            table.push_registration_diagnostic(diagnostic);
            let _ = table.save(Some(&rpath));
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CallerProcessContext<'a> {
    Hook {
        caller_pid: u32,
        session_id: &'a str,
    },
    Register {
        self_pid: u32,
        captured_route_pid: Option<u32>,
        session_id: Option<&'a str>,
    },
}

#[derive(Debug, Clone, Default)]
struct HostedSessionVerification {
    verified: bool,
    hosted_id: Option<String>,
    hosted_assignment: Option<HostedRegistrationAssignment>,
    live_gen_mismatch: bool,
    process_mismatch: bool,
    process_proven: bool,
    unverified_process: bool,
}

#[derive(Debug, Clone)]
struct HostedRegistrationAssignment {
    project: String,
    role: AgentRole,
    native_session_id: Option<String>,
    cwd: Option<PathBuf>,
}

fn verify_hosted_session_in_store<S: fl_core::StateStore>(
    store: &S,
    canonical_vendor: &str,
    persona: &str,
    caller_hosted_id: Option<&str>,
    caller_generation: Option<&str>,
    proc_ctx: CallerProcessContext<'_>,
) -> HostedSessionVerification {
    let Ok(records) = fl_hub::lifecycle::list_hosted_sessions(store) else {
        return HostedSessionVerification::default();
    };
    let parsed_caller_hid = caller_hosted_id.and_then(|raw| parse_hosted_identity(raw).ok());
    let mut out = HostedSessionVerification::default();
    for rec in records {
        if rec.status == fl_hub::lifecycle::STATUS_DECOMMISSIONED {
            continue;
        }
        if !rec.persona.eq_ignore_ascii_case(persona) {
            continue;
        }
        if canonical_vendor_id(&rec.vendor) != canonical_vendor {
            continue;
        }
        let env_matched = if let (Some(g_rec), Some(g_cal)) =
            (rec.hydration_generation.as_deref(), caller_generation)
        {
            if g_rec != g_cal {
                out.live_gen_mismatch = true;
                continue;
            }
            true
        } else if let Some(ref caller_pair) = parsed_caller_hid
            && parse_hosted_identity(&rec.session_id).ok().as_ref() == Some(caller_pair)
        {
            true
        } else {
            false
        };
        if !env_matched {
            continue;
        }
        // Process ancestry alone cannot confirm an interactive resume. A CLI
        // that opened a different conversation must not receive the old queue.
        if canonical_vendor == antigravity_route::VENDOR_ID
            && let Some(expected) = rec.vendor_session_id.as_deref()
        {
            let observed = match proc_ctx {
                CallerProcessContext::Hook { session_id, .. } => Some(session_id),
                CallerProcessContext::Register { session_id, .. } => session_id,
            };
            if observed != Some(expected) {
                out.process_mismatch = true;
                continue;
            }
        }
        // Some adapters run tools in an independent process tree.
        if !fl_wire::vendor_adapter::tool_processes_descend_from_cli(&rec.vendor)
            || !cfg!(target_os = "linux")
        {
            out.unverified_process = true;
        } else if let Some(rec_pid) = rec.pid.filter(|p| *p > 0) {
            if let Some(expected_st) = rec.pid_start_time
                && fl_wire::identity::proc_start_time_ticks(rec_pid) != Some(expected_st)
            {
                out.process_mismatch = true;
                continue;
            }
            let (effective_rec_pid, effective_rec_st) =
                if fl_wire::identity::proc_is_shell_wrapper(rec_pid)
                    && let Some(resolved_pid) = fl_wire::identity::resolve_vendor_cli_pid(rec_pid)
                        .filter(|&p| p > 0 && p != rec_pid)
                {
                    (
                        resolved_pid,
                        fl_wire::identity::proc_start_time_ticks(resolved_pid),
                    )
                } else {
                    (rec_pid, rec.pid_start_time)
                };
            let same_vendor_session = match proc_ctx {
                CallerProcessContext::Hook { session_id, .. } => {
                    !session_id.is_empty()
                        && fl_wire::identity::is_native_session_id(session_id)
                        && rec.vendor_session_id.as_deref() == Some(session_id)
                }
                CallerProcessContext::Register { session_id, .. } => {
                    session_id.is_some_and(|sid| {
                        !sid.is_empty()
                            && fl_wire::identity::is_native_session_id(sid)
                            && rec.vendor_session_id.as_deref() == Some(sid)
                    })
                }
            };
            let rel_ok = match proc_ctx {
                CallerProcessContext::Hook { caller_pid, .. } => {
                    fl_wire::identity::pid_is_nearest_vendor_ancestor(
                        caller_pid,
                        effective_rec_pid,
                        effective_rec_st,
                    ) || (!fl_wire::identity::pid_is_self_or_ancestor(
                        caller_pid,
                        rec_pid,
                        rec.pid_start_time,
                    ) && same_vendor_session)
                }
                CallerProcessContext::Register {
                    self_pid,
                    captured_route_pid,
                    ..
                } => {
                    let is_descendant_of_rec = fl_wire::identity::pid_is_self_or_ancestor(
                        self_pid,
                        rec_pid,
                        rec.pid_start_time,
                    );
                    let ancestor_ok = fl_wire::identity::pid_is_nearest_vendor_ancestor(
                        self_pid,
                        effective_rec_pid,
                        effective_rec_st,
                    ) || (!is_descendant_of_rec && same_vendor_session);
                    let route_pid_ok = captured_route_pid.filter(|p| *p > 0).is_none_or(|rpid| {
                        fl_wire::identity::pid_is_nearest_vendor_ancestor(
                            rpid,
                            effective_rec_pid,
                            effective_rec_st,
                        ) || (!is_descendant_of_rec && same_vendor_session)
                    });
                    ancestor_ok && route_pid_ok
                }
            };
            if !rel_ok {
                out.process_mismatch = true;
                continue;
            }
            out.process_proven = true;
            out.process_mismatch = false;
        } else if !out.process_proven {
            out.unverified_process = true;
        }
        out.verified = true;
        if rec.hosted
            && rec.status != fl_hub::lifecycle::STATUS_DECOMMISSIONING
            && parse_hosted_identity(&rec.session_id).is_ok_and(|(vendor, owner)| {
                vendor == canonical_vendor && owner.eq_ignore_ascii_case(persona)
            })
        {
            out.hosted_id = Some(rec.session_id);
            if rec.status == fl_hub::lifecycle::STATUS_RUNNING
                && caller_generation.is_some_and(|generation| {
                    rec.hydration_generation.as_deref() == Some(generation)
                        && fl_hub::lifecycle::is_valid_hydration_generation(generation)
                })
                && let Ok(role) = AgentRole::from_wire(&rec.role)
            {
                out.hosted_assignment = Some(HostedRegistrationAssignment {
                    project: rec.project,
                    role,
                    native_session_id: rec.vendor_session_id,
                    cwd: rec.cwd.map(PathBuf::from),
                });
            }
        }
    }
    if out.live_gen_mismatch {
        out.verified = false;
        out.process_proven = false;
        out.hosted_id = None;
        out.hosted_assignment = None;
    }
    out
}

struct RegistrationGuardArgs<'a, S: fl_core::StateStore> {
    env: &'a StateEnv<'a>,
    store: Option<&'a S>,
    persona: &'a str,
    challenger_vendor: Option<&'a str>,
    challenger_adapter: RouteAdapter,
    challenger_session_identity: Option<(&'a str, &'a str)>,
    challenger_pid: Option<u32>,
    raw_hosted_id: Option<&'a str>,
    raw_generation: Option<&'a str>,
    env_persona: Option<&'a str>,
    has_foreign_agy_env: bool,
    ignore_process_hosted_env: bool,
    replace: bool,
    proc_ctx: CallerProcessContext<'a>,
}

#[derive(Debug, Clone)]
struct RegistrationGuardVerdict {
    effective_hosted_id: Option<String>,
    hosted_assignment: Option<HostedRegistrationAssignment>,
    effective_generation: Option<String>,
    hosted_session_verified: bool,
    unverified_process: bool,
}

#[derive(Debug, Clone)]
struct RegistrationGuardRefusal {
    message: String,
    diagnostic: Box<RouteRegistrationDiagnostic>,
}

fn evaluate_registration_guard<S: fl_core::StateStore>(
    args: RegistrationGuardArgs<'_, S>,
) -> Result<RegistrationGuardVerdict, RegistrationGuardRefusal> {
    let existing_entry = existing_route_entry_for(args.env, args.persona);
    let make_refusal = |reason: RegistrationConflictReason,
                        chal_hid: Option<String>,
                        chal_gen: Option<String>,
                        unverified: bool,
                        message: String|
     -> RegistrationGuardRefusal {
        RegistrationGuardRefusal {
            message,
            diagnostic: Box::new(RouteRegistrationDiagnostic {
                at: now_at(),
                last_seen_at: None,
                count: 1,
                persona: args.persona.to_string(),
                outcome: RegistrationDiagnosticOutcome::Refused,
                reason,
                incumbent_adapter: existing_entry
                    .as_ref()
                    .map(|e| RouteAdapter::from_route(&e.route)),
                challenger_adapter: args.challenger_adapter,
                incumbent_hosted_id: existing_entry.as_ref().and_then(|e| e.hosted_id.clone()),
                challenger_hosted_id: chal_hid,
                incumbent_generation: existing_entry
                    .as_ref()
                    .and_then(|e| e.hydration_generation.clone()),
                challenger_generation: chal_gen,
                replace: args.replace,
                unverified_process: unverified,
            }),
        }
    };

    let mut effective_hosted_id: Option<String> = None;
    let mut hosted_assignment = None;
    let mut effective_generation: Option<String> = None;
    let mut hosted_session_verified = false;
    let mut process_proven = false;
    let mut unverified_process = false;

    let env_persona_mismatch = args
        .env_persona
        .is_some_and(|p| !p.eq_ignore_ascii_case(args.persona));

    if !args.ignore_process_hosted_env {
        let candidate_gen = if env_persona_mismatch {
            None
        } else {
            args.raw_generation.map(str::to_string)
        };

        if let Some(hid_raw) = args.raw_hosted_id {
            match parse_hosted_identity(hid_raw) {
                Ok((hid_vendor, hid_persona)) => {
                    if !hid_persona.eq_ignore_ascii_case(args.persona) {
                        // `FL_HOSTED_ID` names a different persona (e.g. inherited from a tmux
                        // session environment when opening a window for another persona):
                        // ignore it as foreign environment for `args.persona`.
                        effective_hosted_id = None;
                        effective_generation = None;
                    } else if let Some(chal_vendor) = args.challenger_vendor
                        && hid_vendor != chal_vendor
                    {
                        return Err(make_refusal(
                            RegistrationConflictReason::ForeignHostedEnv,
                            Some(hid_raw.to_string()),
                            candidate_gen,
                            false,
                            format!(
                                "registration refused for `{}`: foreign hosted session `{hid_raw}` cannot register `{chal_vendor}` route",
                                args.persona
                            ),
                        ));
                    } else {
                        let target_vendor = args.challenger_vendor.unwrap_or(&hid_vendor);
                        if let Some(store) = args.store {
                            let ver = verify_hosted_session_in_store(
                                store,
                                target_vendor,
                                args.persona,
                                Some(hid_raw),
                                candidate_gen.as_deref(),
                                args.proc_ctx,
                            );
                            if ver.live_gen_mismatch {
                                return Err(make_refusal(
                                    RegistrationConflictReason::HydrationGenerationMismatch,
                                    Some(format!("{hid_vendor}:{hid_persona}")),
                                    candidate_gen,
                                    ver.unverified_process,
                                    format!(
                                        "registration refused for `{}`: hydration generation does not match live hosted session",
                                        args.persona
                                    ),
                                ));
                            }
                            if ver.process_mismatch {
                                return Err(make_refusal(
                                    RegistrationConflictReason::HostedIdentityMismatch,
                                    Some(format!("{hid_vendor}:{hid_persona}")),
                                    candidate_gen,
                                    ver.unverified_process,
                                    format!(
                                        "registration refused for `{}`: caller process does not match live hosted `{target_vendor}` session PID",
                                        args.persona
                                    ),
                                ));
                            }
                            hosted_session_verified = ver.verified;
                            process_proven = ver.process_proven;
                            hosted_assignment = ver.hosted_assignment;
                            unverified_process = ver.unverified_process;
                        }
                        effective_hosted_id = Some(format!("{hid_vendor}:{hid_persona}"));
                        effective_generation = candidate_gen;
                    }
                }
                Err(_) => {
                    if let Some(chal_vendor) = args.challenger_vendor {
                        return Err(make_refusal(
                            RegistrationConflictReason::ForeignHostedEnv,
                            Some(hid_raw.to_string()),
                            candidate_gen,
                            false,
                            format!(
                                "registration refused for `{}`: malformed FL_HOSTED_ID cannot register `{chal_vendor}` route",
                                args.persona
                            ),
                        ));
                    }
                }
            }
        } else {
            if let (Some(store), Some(target_vendor), Some(generation)) =
                (args.store, args.challenger_vendor, candidate_gen.as_deref())
            {
                let ver = verify_hosted_session_in_store(
                    store,
                    target_vendor,
                    args.persona,
                    None,
                    Some(generation),
                    args.proc_ctx,
                );
                if ver.process_mismatch {
                    return Err(make_refusal(
                        RegistrationConflictReason::HostedIdentityMismatch,
                        None,
                        candidate_gen,
                        ver.unverified_process,
                        format!(
                            "registration refused for `{}`: caller process does not match live hosted `{target_vendor}` session PID",
                            args.persona
                        ),
                    ));
                }
                hosted_session_verified = ver.verified;
                effective_hosted_id = ver.hosted_id;
                process_proven = ver.process_proven;
                hosted_assignment = ver.hosted_assignment;
                unverified_process = ver.unverified_process;
            }
            effective_generation = candidate_gen;
        }
    }

    if let Some(ref inc) = existing_entry
        && inc.explicit
        && let Some(chal_vendor) = args.challenger_vendor
    {
        if chal_vendor == "claude"
            && let VendorRoute::Claude {
                pid: old_pid,
                session_id: ref old_sid,
                ..
            } = inc.route
            && old_pid > 0
            && args.challenger_pid.is_some_and(|p| p > 0 && p != old_pid)
            && fl_wire::identity::proc_alive_matching_start(old_pid, inc.pid_start_time)
        {
            let is_same_native_session = fl_wire::identity::is_native_session_id(old_sid)
                && args.challenger_session_identity == Some(("claude", old_sid.as_str()));
            let generation_rotated = inc.hydration_generation.is_some()
                && effective_generation.is_some()
                && inc.hydration_generation != effective_generation;
            let allowed_claude_pid_switch = args.replace
                || is_same_native_session
                || (hosted_session_verified && (process_proven || generation_rotated));
            if !allowed_claude_pid_switch {
                return Err(make_refusal(
                    RegistrationConflictReason::HostedIdentityMismatch,
                    effective_hosted_id,
                    effective_generation,
                    unverified_process,
                    format!(
                        "registration refused for `{}`: incumbent Claude process {old_pid} is still alive",
                        args.persona
                    ),
                ));
            }
        }

        if !hosted_session_verified
            && !args.replace
            && let Some(conflict_reason) = fl_wire::identity::incumbent_conflict_reason(
                inc,
                chal_vendor,
                args.challenger_session_identity,
                args.challenger_pid,
                effective_hosted_id.as_deref(),
                effective_generation.as_deref(),
            )
            && !fl_wire::identity::explicit_route_entry_is_dead(
                inc,
                Some(args.persona),
                cli_host_probes_allowed(),
            )
        {
            let reason = if args.has_foreign_agy_env && chal_vendor != "antigravity" {
                RegistrationConflictReason::ForeignHostedEnv
            } else {
                conflict_reason
            };
            let inc_vendor = inc.route.canonical_vendor();
            return Err(make_refusal(
                reason,
                effective_hosted_id,
                effective_generation,
                unverified_process,
                format!(
                    "registration refused for `{}` ({reason:?}): live explicit `{inc_vendor}` route is active",
                    args.persona
                ),
            ));
        }
    }

    Ok(RegistrationGuardVerdict {
        effective_hosted_id,
        hosted_assignment,
        effective_generation,
        hosted_session_verified,
        unverified_process,
    })
}

#[cfg(test)]
fn record_caller_route_with_provenance(
    env: &StateEnv<'_>,
    persona: &str,
    route: VendorRoute,
    explicit: bool,
) -> Result<(), String> {
    record_caller_route_with_provenance_meta(
        env,
        persona,
        route,
        explicit,
        RouteRegistrationMeta::default(),
    )
}

fn record_caller_route_with_provenance_meta(
    env: &StateEnv<'_>,
    persona: &str,
    route: VendorRoute,
    explicit: bool,
    meta: RouteRegistrationMeta<'_>,
) -> Result<(), String> {
    let raw_store;
    let _raw_guard;
    let registry = if let Some(assignment) = meta.workspace_assignment {
        assignment.store
    } else {
        raw_store = env.open_for_scope(Some(&StateScope::Workspace))?;
        _raw_guard = RegistryAuthorityGuard::acquire(&raw_store, false)
            .map_err(|error| error.to_string())?;
        &raw_store
    };
    let prune_roster = explicit
        && !matches!(route, VendorRoute::Muse { .. })
        && (meta.workspace_assignment.is_some()
            || !registry
                .agent_by_name(persona)
                .map_err(|error| error.to_string())?
                .is_some_and(|agent| agent.role.has_review_authority()));
    let sock = resolve_socket_path(env, None);
    let connection = LocalClient::connect(&sock, DEFAULT_LOCAL_RPC_TIMEOUT);
    if let Ok(mut client) = connection {
        let hosted_id = meta.hosted_id.map(str::to_string);
        let hydration_generation = meta.hydration_generation.map(str::to_string);
        let registration = WorkspaceRouteRegistration {
            persona: persona.to_string(),
            route,
            explicit,
            replace: meta.replace,
            hosted_id,
            hydration_generation,
            hosted_session_verified: meta.hosted_session_verified,
            unverified_process: meta.unverified_process,
        };
        let request = if let Some(assignment) = meta.workspace_assignment {
            if let Some(claim) = meta.hosted_claude_hook {
                LocalRequest::RegisterHostedClaudeRoute {
                    registry: assignment.guard.identity().clone(),
                    claim: claim.clone(),
                    route: registration.route,
                }
            } else {
                LocalRequest::RegisterWorkspaceRoute {
                    registry: assignment.guard.identity().clone(),
                    expected_agent: assignment.expected_agent.cloned(),
                    registration,
                }
            }
        } else if prune_roster {
            LocalRequest::RegisterRouteWithReceipt { registration }
        } else {
            LocalRequest::RegisterRoute {
                persona: registration.persona,
                route: registration.route,
                explicit: registration.explicit,
                replace: registration.replace,
                hosted_id: registration.hosted_id,
                hydration_generation: registration.hydration_generation,
                hosted_session_verified: registration.hosted_session_verified,
                unverified_process: registration.unverified_process,
            }
        };
        match client.request(&request)? {
            LocalResponse::RouteRegistered => {}
            LocalResponse::RouteAlreadyRegistered => {
                return Err(
                    "selected Wire daemon observed a supervisor route without publishing it".into(),
                );
            }
            response => return Err(format!("unexpected daemon response: {response:?}")),
        }
    } else {
        if meta.hosted_claude_hook.is_some()
            && let Err(error) = connection
            && error.kind() != std::io::ErrorKind::NotFound
        {
            return Err(format!(
                "cannot connect to the selected Wire daemon: {error}"
            ));
        }
        let rpath = resolve_routes_path_for(env);
        let (_lock, mut table, incumbent_dead_override) =
            lock_standalone_route_registration(&rpath, persona, explicit, &route, &meta)?;
        if let Some(claim) = meta.hosted_claude_hook {
            let home =
                std::env::var_os("HOME").ok_or("could not resolve the hosted Claude home")?;
            claim.verify(registry, std::process::id(), Some(&route), Path::new(&home))?;
        }
        if !matches!(
            fl_wire::hub_managed::native_route_reserved(registry, persona, &route),
            Ok(false)
        ) {
            return Err(format!("route for `{persona}` is reserved by the Hub"));
        }
        if !table.workspace_registration_needs_write(
            registry,
            persona,
            &route,
            meta.workspace_assignment.is_some(),
        )? {
            return Ok(());
        }
        if explicit {
            if let Err(refusal) = table.register_workspace_hosted_route_checked(
                RegisterRouteCheckArgs {
                    persona: persona.to_string(),
                    route,
                    explicit: true,
                    replace: meta.replace,
                    hosted_id: meta.hosted_id.map(str::to_string),
                    hydration_generation: meta.hydration_generation.map(str::to_string),
                    hosted_session_verified: meta.hosted_session_verified,
                    unverified_process: meta.unverified_process,
                    allow_host_probes: cli_host_probes_allowed(),
                    incumbent_dead_override,
                    at: now_at(),
                },
                |name| hosted_codex_assistant_binding(registry, name),
            ) {
                let _ = table.save(Some(&rpath));
                return Err(refusal.message);
            }
        } else {
            table.upsert(persona, route, now_at());
        }
        table
            .save(Some(&rpath))
            .map_err(|error| error.to_string())?;
    }
    if prune_roster {
        prune_muse_roster(persona).map_err(|error| {
            format!("route registered but Muse boot roster could not be updated: {error}")
        })?;
    }
    Ok(())
}

/// Probe outside the writer lock, then recheck that the probe still describes
/// the incumbent we will make a route decision against.
fn lock_standalone_route_registration(
    path: &Path,
    persona: &str,
    explicit: bool,
    route: &VendorRoute,
    meta: &RouteRegistrationMeta<'_>,
) -> Result<(std::fs::File, RouteTable, Option<bool>), String> {
    let deadline = Instant::now() + Duration::from_secs(2);
    for _ in 0..8 {
        let snapshot = explicit
            .then(|| RouteTable::load_for_write(Some(path)))
            .transpose()
            .map_err(|error| error.to_string())?;
        let incumbent = snapshot.as_ref().and_then(|table| table.get(persona));
        let dead = incumbent.filter(|entry| entry.explicit).and_then(|entry| {
            fl_wire::identity::incumbent_conflict_reason(
                entry,
                route.canonical_vendor(),
                route.session_identity(),
                route.route_pid(),
                meta.hosted_id,
                meta.hydration_generation,
            )
            .map(|_| {
                fl_wire::identity::explicit_route_entry_is_dead(
                    entry,
                    Some(persona),
                    cli_host_probes_allowed(),
                )
            })
        });
        let lock = RouteTable::lock_registration_file_until(path, deadline)
            .map_err(|error| error.to_string())?;
        let table = RouteTable::load_for_write(Some(path)).map_err(|error| error.to_string())?;
        if !explicit
            || fl_wire::identity::same_opt_registration_identity(incumbent, table.get(persona))
        {
            return Ok((lock, table, dead));
        }
        if Instant::now() >= deadline {
            break;
        }
    }
    Err(format!(
        "route incumbent for `{persona}` changed during registration; retry"
    ))
}

/// Remove the persona from the external Muse restore list for the current home.
fn prune_muse_roster(persona: &str) -> std::io::Result<()> {
    let Some(home) = std::env::var_os("HOME") else {
        return Ok(());
    };
    fl_vendor_adapters::prune_muse_restore_roster(Path::new(&home), persona)
}

pub(crate) fn remove_caller_route(env: &StateEnv<'_>, persona: &str) -> Result<(), String> {
    let sock = resolve_socket_path(env, None);
    let rpath = resolve_routes_path_for(env);
    let paths: Vec<PathBuf> = if env.explicit_db.is_none() && resolve_routes_path().is_none() {
        std::iter::once(rpath)
            .chain(fl_wire::identity::legacy_routes_path())
            .collect()
    } else {
        vec![rpath]
    };
    remove_route_at(&sock, &paths, persona)
}

pub(crate) fn sync_store_retired_personas<S: AgentRegistry>(store: &S) {
    #[cfg(test)]
    if resolve_routes_path().is_none() {
        return;
    }
    let mut active_names = std::collections::BTreeSet::new();
    let mut retired_candidates = std::collections::BTreeSet::new();
    for agent in store.list_agents(None, true).unwrap_or_default() {
        let key = agent.name_key.to_ascii_lowercase();
        match agent.status {
            fl_core::agent::AgentStatus::Active => {
                active_names.insert(key);
            }
            fl_core::agent::AgentStatus::Retired => {
                retired_candidates.insert(key);
            }
        }
    }
    let retired: std::collections::BTreeSet<String> = retired_candidates
        .difference(&active_names)
        .cloned()
        .collect();
    let _ = fl_wire::identity::sync_retired_personas_in_tombstones(None, &retired);
}

pub(crate) fn evict_persona_route(persona: &str) {
    #[cfg(test)]
    if resolve_routes_path().is_none() {
        return;
    }
    let sock = std::env::var_os("FL_WIRE_SOCKET")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .or_else(|| {
            crate::config::load(crate::config::path().as_deref())
                .ok()
                .and_then(|cfg| cfg.wire)
                .and_then(|w| w.socket)
        })
        .unwrap_or_else(default_socket_path);
    let paths: Vec<PathBuf> = match resolve_routes_path() {
        Some(path) => vec![path],
        None => std::iter::once(fl_wire::identity::default_routes_path())
            .chain(fl_wire::identity::legacy_routes_path())
            .collect(),
    };
    let _ = remove_route_at(&sock, &paths, persona);
}

fn remove_route_at(sock: &Path, paths: &[PathBuf], persona: &str) -> Result<(), String> {
    let mut daemon_err = None;
    if let Ok(mut client) = LocalClient::connect(sock, DEFAULT_LOCAL_RPC_TIMEOUT) {
        match client.request(&LocalRequest::UnregisterRoute {
            persona: persona.into(),
        }) {
            Ok(LocalResponse::RouteUnregistered) => {}
            Ok(other) => daemon_err = Some(format!("unexpected daemon response: {other:?}")),
            Err(e) => daemon_err = Some(e),
        }
    }
    for path in paths {
        if matches!(path.symlink_metadata(), Err(error) if error.kind() == std::io::ErrorKind::NotFound)
        {
            continue;
        }
        let _lock = RouteTable::lock_registration_file(path).map_err(|error| error.to_string())?;
        let mut routes =
            RouteTable::load_for_write(Some(path)).map_err(|error| error.to_string())?;
        if routes
            .get(persona)
            .is_some_and(|entry| entry.route.is_hub_managed())
        {
            return Err(format!("route for `{persona}` is controlled by the Hub"));
        }
        if routes.entries.remove(persona).is_some() {
            routes.save(Some(path)).map_err(|error| error.to_string())?;
        }
    }
    if let Some(err) = daemon_err {
        return Err(err);
    }
    Ok(())
}

/// May `new` replace `existing` as the route of a persona resolved from `source`?
///
/// A persona the caller named (flag, `AGENT_PERSONA`) or that the session's own transcript
/// declares may replace any route: that is a legitimate switch of vendor. A persona inferred
/// from the surroundings (the parent-process tree, an inherited session id, the cwd) may
/// refresh a route of the same vendor but never replace a route of a different vendor: a
/// child process such as `grok -p` run from an Antigravity shell would otherwise take over
/// its parent's route.
pub fn route_replacement_allowed(
    existing: Option<&VendorRoute>,
    new: &VendorRoute,
    source: PersonaSource,
) -> bool {
    source.is_trusted()
        || existing.is_none_or(|old| std::mem::discriminant(old) == std::mem::discriminant(new))
}

/// True when the process behind `route` is demonstrably gone. Only what the route carries
/// counts: a Claude `pid`, an Antigravity `ls_pid`. A route with no liveness signal is never
/// dead, so it stays protected.
pub fn route_is_dead(route: &VendorRoute, proc_exists: &dyn Fn(u32) -> bool) -> bool {
    match route {
        VendorRoute::Claude { pid, .. } => !proc_exists(*pid),
        VendorRoute::Agy {
            ls_pid: Some(pid), ..
        } => !proc_exists(*pid),
        _ => false,
    }
}

fn route_vendor_name(route: &VendorRoute) -> &'static str {
    match route {
        VendorRoute::Claude { .. } => "Claude",
        VendorRoute::Agy { .. } => "Antigravity",
        VendorRoute::Codex { .. } => "Codex",
        VendorRoute::Muse { .. } => "Muse",
        VendorRoute::Grok { .. } => "Grok",
        VendorRoute::HostCli { vendor, .. } => match vendor.as_str() {
            "lemonade" => "Lemonade",
            "ollama" => "Ollama",
            _ => "HostCli",
        },
        VendorRoute::HubManaged { .. } => "Hub-managed",
        VendorRoute::Webhook { .. } => "Webhook",
    }
}

/// [`route_replacement_allowed`] plus the dead-route escape: an inferred persona may replace a
/// route of another vendor when the old route's process is gone. `Err` carries the one-line
/// diagnostic to show when the replacement is refused.
pub fn route_replacement_verdict(
    persona: &str,
    existing: Option<&VendorRoute>,
    new: &VendorRoute,
    source: PersonaSource,
    proc_exists: &dyn Fn(u32) -> bool,
) -> Result<(), String> {
    if route_replacement_allowed(existing, new, source) {
        return Ok(());
    }
    if let Some(old) = existing {
        if route_is_dead(old, proc_exists) {
            return Ok(());
        }
        return Err(format!(
            "fl wire: not replacing {persona}'s {} route from an inferred {} session; \
             set AGENT_PERSONA={persona} or run `agent-msg register` to switch",
            route_vendor_name(old),
            route_vendor_name(new),
        ));
    }
    Ok(())
}

fn process_exists(pid: u32) -> bool {
    Path::new(&format!("/proc/{pid}")).exists()
}

/// The route entry currently on file for `persona`: the daemon's table when it answers, else
/// the routes file.
fn existing_route_entry_for(env: &StateEnv<'_>, persona: &str) -> Option<RouteEntry> {
    let sock = resolve_socket_path(env, None);
    if let Ok(mut client) = LocalClient::connect(&sock, DEFAULT_LOCAL_RPC_TIMEOUT)
        && let Ok(LocalResponse::Status(st)) = client.request(&LocalRequest::Status {
            include_codex_queues: false,
        })
    {
        return st
            .routes
            .into_iter()
            .find(|r| r.persona.eq_ignore_ascii_case(persona));
    }
    let rpath = resolve_routes_path_for(env);
    RouteTable::load(Some(&rpath)).get(persona).cloned()
}

/// The route currently on file for `persona`: the daemon's table when it answers, else the
/// routes file.
fn existing_route_for(env: &StateEnv<'_>, persona: &str) -> Option<VendorRoute> {
    existing_route_entry_for(env, persona).map(|e| e.route)
}

/// [`record_caller_route`] behind the provenance guard of [`route_replacement_allowed`].
/// Returns `false`, leaving the route table alone, when the guard refuses.
pub fn record_caller_route_checked(
    env: &StateEnv<'_>,
    persona: &str,
    route: VendorRoute,
    source: PersonaSource,
) -> bool {
    record_caller_route_checked_with_meta(
        env,
        persona,
        route,
        source,
        RouteRegistrationMeta::default(),
    )
}

fn record_caller_route_checked_with_meta(
    env: &StateEnv<'_>,
    persona: &str,
    route: VendorRoute,
    source: PersonaSource,
    meta: RouteRegistrationMeta<'_>,
) -> bool {
    // A trusted source replaces passive routes, so the inferred-provenance check runs first
    // for inferred personas while explicit incumbents are guarded inside registration.
    if !source.is_trusted() {
        let existing = existing_route_for(env, persona);
        if let Err(note) =
            route_replacement_verdict(persona, existing.as_ref(), &route, source, &process_exists)
        {
            // stderr only: the hook's stdout must stay valid JSON.
            eprintln!("{note}");
            return false;
        }
    }
    if let Err(error) = record_caller_route_with_provenance_meta(
        env,
        persona,
        route,
        // A session's own transcript is as explicit as AGENT_PERSONA. Codex sessions share
        // one app-server, so the process environment names whoever started the daemon.
        // The transcript has to be able to take its own thread id back from that alias.
        matches!(
            source,
            PersonaSource::Explicit | PersonaSource::Env | PersonaSource::Transcript
        ),
        meta,
    ) {
        eprintln!("fl wire: could not register route: {error}");
        return false;
    }
    true
}

pub fn parse_message_id(raw: &str) -> Result<MessageId, String> {
    let trimmed = raw.trim();
    if trimmed.starts_with("urn:uuid:") {
        let iri = Iri::parse(trimmed).map_err(|e| format!("invalid message ID `{raw}`: {e}"))?;
        Ok(MessageId(iri))
    } else {
        let with_prefix = format!("urn:uuid:{trimmed}");
        let iri =
            Iri::parse(&with_prefix).map_err(|e| format!("invalid message ID `{raw}`: {e}"))?;
        Ok(MessageId(iri))
    }
}

fn wire_no_daemon_env() -> bool {
    std::env::var("FL_WIRE_NO_DAEMON").as_deref() == Ok("1")
}

pub fn execute_send(
    env: &StateEnv<'_>,
    args: SendWireArgs,
) -> Result<(WireMessage, Vec<DeliveryReceipt>), String> {
    execute_send_with_options(env, args, wire_no_daemon_env())
}

#[cfg(test)]
type BeforeInlineWireDispatch = Box<dyn FnOnce(&AnyStore, &WireMessage)>;

#[cfg(test)]
thread_local! {
    static BEFORE_INLINE_WIRE_DISPATCH: std::cell::RefCell<Option<BeforeInlineWireDispatch>> =
        const { std::cell::RefCell::new(None) };
}

pub fn execute_send_with_options(
    env: &StateEnv<'_>,
    mut args: SendWireArgs,
    no_daemon: bool,
) -> Result<(WireMessage, Vec<DeliveryReceipt>), String> {
    let message_id = args
        .id
        .get_or_insert_with(|| {
            MessageId(
                Iri::parse(&format!("urn:uuid:{}", uuid::Uuid::now_v7()))
                    .expect("a formatted UUID is a valid IRI"),
            )
        })
        .clone();
    let sock = resolve_socket_path(env, None);
    if !no_daemon {
        if let Ok(mut client) = LocalClient::connect(&sock, DEFAULT_LOCAL_RPC_TIMEOUT) {
            let uncertain = |error: String| {
                format!(
                    "message {message_id} may already be delivered; check its status before retrying: {error}"
                )
            };
            match client
                .request(&LocalRequest::Send { args })
                .map_err(uncertain)?
            {
                LocalResponse::Sent { message, receipts } => return Ok((message, receipts)),
                other => return Err(uncertain(format!("unexpected daemon response: {other:?}"))),
            }
        }
        let store = env.open_for_scope(Some(&StateScope::Workspace))?;
        let (msg, receipts) = store
            .send_wire_awaiting_daemon(args)
            .map_err(|e| e.to_string())?;
        eprintln!("queued, the daemon will deliver (message_id={})", msg.id);
        return Ok((msg, receipts));
    }
    let store = env.open_for_scope(Some(&StateScope::Workspace))?;
    let rpath = resolve_routes_path_for(env);
    let mut routes = RouteTable::load(Some(&rpath));
    let direct_recipient = match &args.to {
        WireAddress::AgentName(name) => fl_wire::identity::normalize_persona(name),
        WireAddress::AgentId(id) => store
            .get_agent(id)
            .map_err(|e| e.to_string())?
            .map(|agent| agent.name_key),
        _ => None,
    };
    if let Some(recipient) = direct_recipient
        && hosted_codex_assistant_binding(&store, &recipient)
            .map_err(|e| e.to_string())?
            .is_some_and(|binding| !binding.allows_route(&recipient, routes.get(&recipient)))
    {
        return store
            .send_wire_awaiting_daemon(args)
            .map_err(|e| e.to_string());
    }
    let stored = if args.to.is_direct() {
        store.send_wire_recover_hosted(args, now_at())
    } else {
        store.send_wire(args)
    };
    let (msg, receipts) = stored.map_err(|e| e.to_string())?;
    #[cfg(test)]
    if let Some(change_ownership) = BEFORE_INLINE_WIRE_DISPATCH.take() {
        change_ownership(&store, &msg);
    }
    dispatch_message_for_workspace_store(&store, &mut routes, None, &msg, now_at()).map_err(
        |error| {
            format!(
                "message {} was stored but could not be dispatched: {error}",
                msg.id
            )
        },
    )?;
    let latest_receipts = store.list_wire_receipts(&msg.id).unwrap_or(receipts);
    Ok((msg, latest_receipts))
}

pub fn execute_read(
    env: &StateEnv<'_>,
    filter: WireFilter,
    ack: bool,
) -> Result<Vec<WireInboxItem>, String> {
    let sock = resolve_socket_path(env, None);
    if let Ok(mut client) = LocalClient::connect(&sock, DEFAULT_LOCAL_RPC_TIMEOUT) {
        match client.request(&LocalRequest::Read { filter, ack })? {
            LocalResponse::Inbox { items } => return Ok(items),
            other => return Err(format!("unexpected daemon response: {other:?}")),
        }
    }
    let store = env.open_for_scope(Some(&StateScope::Workspace))?;
    let _assignments = (ack && filter.recipient.is_some())
        .then(|| RegistryAuthorityGuard::acquire(&store, false))
        .transpose()
        .map_err(|error| error.to_string())?;
    read_from_workspace(&store, filter, ack)
}

fn read_from_workspace(
    store: &AnyStore,
    filter: WireFilter,
    ack: bool,
) -> Result<Vec<WireInboxItem>, String> {
    let mut items = if ack && filter.recipient.is_some() {
        let mut items = list_inbox_for_ack(store, &filter).map_err(|error| error.to_string())?;
        let now = now_at();
        for item in &mut items {
            if matches!(
                item.receipt.status,
                DeliveryStatus::Pending | DeliveryStatus::Delivered
            ) {
                item.receipt = acknowledge_inbox_receipt(store, &item.receipt, now.clone())
                    .map_err(|error| error.to_string())?;
            }
        }
        items
    } else {
        store
            .list_wire_inbox(&filter)
            .map_err(|error| error.to_string())?
    };
    fl_wire::hosted_recovery_notice::attach_to_local_inbox(store, &filter, &mut items);
    Ok(items)
}

pub fn execute_ack(
    env: &StateEnv<'_>,
    message_ids: Vec<MessageId>,
    recipient: String,
) -> Result<Vec<DeliveryReceipt>, String> {
    let sock = resolve_socket_path(env, None);
    if let Ok(mut client) = LocalClient::connect(&sock, DEFAULT_LOCAL_RPC_TIMEOUT) {
        match client.request(&LocalRequest::Ack {
            message_ids,
            recipient,
        })? {
            LocalResponse::Acked { receipts } => return Ok(receipts),
            other => return Err(format!("unexpected daemon response: {other:?}")),
        }
    }
    let store = env.open_for_scope(Some(&StateScope::Workspace))?;
    let now = now_at();
    let mut out = Vec::new();
    for mid in message_ids {
        if let Some(rcpt) = store
            .update_wire_receipt(&mid, &recipient, DeliveryStatus::Acked, false, now.clone())
            .map_err(|e| e.to_string())?
        {
            out.push(rcpt);
        }
    }
    Ok(out)
}

fn execute_ack_exact(
    env: &StateEnv<'_>,
    message_id: MessageId,
    recipient_id: Iri,
) -> Result<Vec<DeliveryReceipt>, String> {
    let sock = resolve_socket_path(env, None);
    match LocalClient::connect(&sock, DEFAULT_LOCAL_RPC_TIMEOUT) {
        Ok(mut client) => {
            return match client.request(&LocalRequest::AckExact {
                message_id,
                recipient_id,
            })? {
                LocalResponse::Acked { receipts } => Ok(receipts),
                other => Err(format!("unexpected daemon response: {other:?}")),
            };
        }
        Err(error)
            if matches!(
                error.kind(),
                std::io::ErrorKind::NotFound | std::io::ErrorKind::ConnectionRefused
            ) => {}
        Err(error) => {
            return Err(format!(
                "cannot connect to the selected Wire daemon: {error}"
            ));
        }
    }
    let store = env.open_for_scope(Some(&StateScope::Workspace))?;
    let receipts = store
        .list_wire_receipts(&message_id)
        .map_err(|error| error.to_string())?;
    let receipt = select_exact_receipt(&receipts, &message_id, &recipient_id)
        .map_err(|error| error.to_string())?;
    acknowledge_inbox_receipt(&store, receipt, now_at())
        .map(|receipt| vec![receipt])
        .map_err(|error| error.to_string())
}

pub fn execute_reply(
    env: &StateEnv<'_>,
    parent_id: &MessageId,
    subject_override: Option<String>,
    body: String,
    sender_name: String,
) -> Result<(WireMessage, Vec<DeliveryReceipt>), String> {
    execute_reply_with_options(
        env,
        parent_id,
        subject_override,
        body,
        sender_name,
        wire_no_daemon_env(),
    )
}

pub fn execute_reply_with_options(
    env: &StateEnv<'_>,
    parent_id: &MessageId,
    subject_override: Option<String>,
    body: String,
    sender_name: String,
    no_daemon: bool,
) -> Result<(WireMessage, Vec<DeliveryReceipt>), String> {
    let parent = {
        let store = env.open_for_scope(Some(&StateScope::Workspace))?;
        store
            .get_wire_message(parent_id)
            .map_err(|e| e.to_string())?
            .ok_or_else(|| format!("no such wire message: {parent_id}"))?
    };
    let subject = match subject_override {
        Some(s) => s,
        None => {
            if parent.subject.starts_with("Re: ") || parent.subject.starts_with("re: ") {
                parent.subject.clone()
            } else {
                format!("Re: {}", parent.subject)
            }
        }
    };
    let to = match parent.sender_id {
        Some(id) => WireAddress::AgentId(id),
        None => WireAddress::AgentName(parent.sender_name.clone()),
    };
    execute_send_with_options(
        env,
        SendWireArgs {
            id: None,
            sender_id: None,
            sender_name,
            sender_host: None,
            to,
            kind: MessageKind::Reply,
            urgency: MessageUrgency::Normal,
            durable: parent.durable,
            subject,
            body,
            reply_to: Some(parent.id),
            thread_id: Some(parent.thread_id),
            deadline_at: None,
            at: now_at(),
        },
        no_daemon,
    )
}

pub fn wait_for_reply(
    env: &StateEnv<'_>,
    ask_id: &MessageId,
    recipient: &str,
    timeout: Duration,
) -> Result<Option<WireMessage>, String> {
    let sock = resolve_socket_path(env, None);
    let deadline = Instant::now() + timeout;

    if let Ok(mut sub_client) = LocalClient::connect(&sock, DEFAULT_LOCAL_RPC_TIMEOUT)
        && sub_client
            .subscribe(Some(recipient.to_string()), Some(ask_id.clone()))
            .is_ok()
    {
        // Check if reply already arrived before subscribe completed
        if let Some(reply) = poll_store_for_reply(env, ask_id)? {
            return Ok(Some(reply));
        }
        while Instant::now() < deadline {
            let rem = deadline.saturating_duration_since(Instant::now());
            if let Some(LocalEvent::Message { message }) = sub_client.wait_for_event(rem)?
                && message.correlation_id.as_ref() == Some(ask_id)
            {
                return Ok(Some(message));
            }
        }
        return Ok(None);
    }

    // Store polling fallback when daemon is not running
    loop {
        if let Some(reply) = poll_store_for_reply(env, ask_id)? {
            return Ok(Some(reply));
        }
        if Instant::now() >= deadline {
            return Ok(None);
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn poll_store_for_reply(
    env: &StateEnv<'_>,
    ask_id: &MessageId,
) -> Result<Option<WireMessage>, String> {
    let store = env.open_for_scope(Some(&StateScope::Workspace))?;
    let mut replies = store.list_wire_replies(ask_id).map_err(|e| e.to_string())?;
    Ok(replies.pop())
}

pub fn run(env: &StateEnv<'_>, cmd: WireCmd) -> Result<i32, (i32, String)> {
    match cmd {
        WireCmd::Send {
            to,
            subject,
            body,
            kind,
            urgent,
            durable,
            thread,
            from,
            no_daemon,
            json,
        } => {
            let parsed_to = WireAddress::parse(&to).map_err(|e| (1, e.to_string()))?;
            let parsed_kind = MessageKind::from_wire(&kind).ok_or_else(|| {
                (
                    1,
                    format!(
                        "unknown message kind `{kind}`; expected one of: {}",
                        MessageKind::wire_values()
                    ),
                )
            })?;
            let thread_id = thread
                .as_deref()
                .map(parse_message_id)
                .transpose()
                .map_err(|e| (1, e))?;
            let sender_name = resolve_caller(env, from.as_deref(), None);
            let urgency = if urgent {
                MessageUrgency::Urgent
            } else {
                MessageUrgency::Normal
            };
            let (msg, receipts) = execute_send_with_options(
                env,
                SendWireArgs {
                    id: None,
                    sender_id: None,
                    sender_name,
                    sender_host: None,
                    to: parsed_to,
                    kind: parsed_kind,
                    urgency,
                    durable,
                    subject,
                    body,
                    reply_to: None,
                    thread_id,
                    deadline_at: None,
                    at: now_at(),
                },
                no_daemon || wire_no_daemon_env(),
            )
            .map_err(|e| (1, e))?;
            print_sent(&msg, &receipts, json);
            Ok(0)
        }
        WireCmd::Broadcast {
            subject,
            body,
            urgent,
            durable,
            from,
            no_daemon,
            json,
        } => {
            let sender_name = resolve_caller(env, from.as_deref(), None);
            let urgency = if urgent {
                MessageUrgency::Urgent
            } else {
                MessageUrgency::Normal
            };
            let (msg, receipts) = execute_send_with_options(
                env,
                SendWireArgs {
                    id: None,
                    sender_id: None,
                    sender_name,
                    sender_host: None,
                    to: WireAddress::All,
                    kind: MessageKind::Mail,
                    urgency,
                    durable,
                    subject,
                    body,
                    reply_to: None,
                    thread_id: None,
                    deadline_at: None,
                    at: now_at(),
                },
                no_daemon || wire_no_daemon_env(),
            )
            .map_err(|e| (1, e))?;
            print_sent(&msg, &receipts, json);
            Ok(0)
        }
        WireCmd::Ask {
            to,
            subject,
            body,
            timeout,
            urgent,
            from,
            no_daemon,
            json,
        } => {
            let parsed_to = WireAddress::parse(&to).map_err(|e| (1, e.to_string()))?;
            let sender_name = resolve_caller(env, from.as_deref(), None);
            let urgency = if urgent {
                MessageUrgency::Urgent
            } else {
                MessageUrgency::Normal
            };
            let now_ms = now_millis();
            let now = At::from_unix_millis(now_ms);
            let deadline_at = timeout.map(|secs| At::from_unix_millis(now_ms + secs * 1000));
            let (ask_msg, receipts) = execute_send_with_options(
                env,
                SendWireArgs {
                    id: None,
                    sender_id: None,
                    sender_name: sender_name.clone(),
                    sender_host: None,
                    to: parsed_to,
                    kind: MessageKind::Ask,
                    urgency,
                    durable: true,
                    subject,
                    body,
                    reply_to: None,
                    thread_id: None,
                    deadline_at,
                    at: now,
                },
                no_daemon || wire_no_daemon_env(),
            )
            .map_err(|e| (1, e))?;

            let Some(secs) = timeout else {
                print_sent(&ask_msg, &receipts, json);
                return Ok(0);
            };

            match wait_for_reply(env, &ask_msg.id, &sender_name, Duration::from_secs(secs))
                .map_err(|e| (1, e))?
            {
                Some(reply) => {
                    if json {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&json!({
                                "ask": ask_msg,
                                "reply": reply,
                            }))
                            .unwrap()
                        );
                    } else {
                        println!(
                            "[{}] from {}: {}\n{}",
                            reply.id, reply.sender_name, reply.subject, reply.body
                        );
                    }
                    Ok(0)
                }
                None => Err((
                    124,
                    format!(
                        "timed out after {secs}s waiting for reply to {}",
                        ask_msg.id
                    ),
                )),
            }
        }
        WireCmd::Reply {
            message_id,
            body,
            subject,
            from,
            no_daemon,
            json,
        } => {
            let parent_id = parse_message_id(&message_id).map_err(|e| (1, e))?;
            let sender_name = resolve_caller(env, from.as_deref(), None);
            let (msg, receipts) = execute_reply_with_options(
                env,
                &parent_id,
                subject,
                body,
                sender_name,
                no_daemon || wire_no_daemon_env(),
            )
            .map_err(|e| (1, e))?;
            print_sent(&msg, &receipts, json);
            Ok(0)
        }
        WireCmd::Read {
            ack,
            all,
            thread,
            for_agent,
            json,
        } => {
            let recipient = resolve_caller(env, for_agent.as_deref(), None);
            let thread_id = thread
                .as_deref()
                .map(parse_message_id)
                .transpose()
                .map_err(|e| (1, e))?;
            let items = execute_read(
                env,
                WireFilter {
                    recipient: Some(recipient),
                    unread_only: !all,
                    thread_id,
                    correlation_id: None,
                    limit: None,
                },
                ack,
            )
            .map_err(|e| (1, e))?;
            print_inbox_items(&items, json);
            Ok(0)
        }
        WireCmd::Ack {
            message_ids,
            for_agent,
            recipient_id,
            json,
        } => {
            let receipts = if let Some(recipient_id) = recipient_id {
                let [message_id] = message_ids.as_slice() else {
                    return Err((1, "--recipient-id requires exactly one message ID".into()));
                };
                let message_id = parse_message_id(message_id).map_err(|e| (1, e))?;
                execute_ack_exact(env, message_id, recipient_id)
            } else {
                let recipient = resolve_caller(env, for_agent.as_deref(), None);
                let ids = message_ids
                    .iter()
                    .map(|raw| parse_message_id(raw))
                    .collect::<Result<Vec<_>, _>>()
                    .map_err(|e| (1, e))?;
                execute_ack(env, ids, recipient)
            }
            .map_err(|e| (1, e))?;
            if json {
                println!("{}", serde_json::to_string_pretty(&receipts).unwrap());
            } else {
                for r in receipts {
                    println!(
                        "acked\t{}\t{}\t{}",
                        r.message_id,
                        r.recipient_name,
                        r.status.as_wire()
                    );
                }
            }
            Ok(0)
        }
        WireCmd::Wait {
            ack,
            block,
            timeout,
            for_agent,
            json,
        } => {
            let persona = resolve_caller(env, for_agent.as_deref(), None);
            let items = execute_read(
                env,
                WireFilter {
                    recipient: Some(persona.clone()),
                    unread_only: true,
                    thread_id: None,
                    correlation_id: None,
                    limit: None,
                },
                ack,
            )
            .map_err(|e| (1, e))?;

            if !items.is_empty() {
                print_inbox_items(&items, json);
                return Ok(0);
            }

            if !block && timeout.is_none() {
                if json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&json!({
                            "status": "dispatcher_active",
                            "persona": persona,
                        }))
                        .unwrap()
                    );
                } else {
                    println!(
                        "Central FerroWire dispatcher is active for '{persona}'. No background wait process is needed."
                    );
                }
                return Ok(0);
            }

            let wait_dur = Duration::from_secs(timeout.unwrap_or(300));
            let deadline = Instant::now() + wait_dur;
            let sock = resolve_socket_path(env, None);

            if let Ok(mut sub) = LocalClient::connect(&sock, DEFAULT_LOCAL_RPC_TIMEOUT)
                && sub.subscribe(Some(persona.clone()), None).is_ok()
            {
                while Instant::now() < deadline {
                    let rem = deadline.saturating_duration_since(Instant::now());
                    if let Some(LocalEvent::Message { .. }) =
                        sub.wait_for_event(rem).map_err(|e| (1, e))?
                    {
                        let arrived = execute_read(
                            env,
                            WireFilter {
                                recipient: Some(persona),
                                unread_only: true,
                                thread_id: None,
                                correlation_id: None,
                                limit: None,
                            },
                            ack,
                        )
                        .map_err(|e| (1, e))?;
                        print_inbox_items(&arrived, json);
                        return Ok(0);
                    }
                }
                return Ok(2);
            }

            while Instant::now() < deadline {
                let arrived = execute_read(
                    env,
                    WireFilter {
                        recipient: Some(persona.clone()),
                        unread_only: true,
                        thread_id: None,
                        correlation_id: None,
                        limit: None,
                    },
                    ack,
                )
                .map_err(|e| (1, e))?;
                if !arrived.is_empty() {
                    print_inbox_items(&arrived, json);
                    return Ok(0);
                }
                std::thread::sleep(Duration::from_millis(50));
            }
            Ok(2)
        }
        WireCmd::Register {
            name,
            project,
            role,
            extra_areas,
            replace,
            json,
        } => execute_register(env, name, project, role, extra_areas, replace, json),
        WireCmd::Prune {
            older_than_days,
            json,
        } => {
            let days = older_than_days
                .or_else(|| env.cfg.wire.as_ref().and_then(|w| w.retention_days))
                .unwrap_or(DEFAULT_RETENTION_DAYS);
            let cutoff_ms = retention_cutoff_ms(now_millis(), days);
            let before = At::from_unix_millis(cutoff_ms);
            let store = env
                .open_for_scope(Some(&StateScope::Workspace))
                .map_err(|e| (1, e))?;
            let pruned = store.prune_wire(before).map_err(|e| (1, e.to_string()))?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "pruned": pruned,
                        "older_than_days": days,
                    }))
                    .unwrap()
                );
            } else {
                println!("pruned {pruned} transient wire messages older than {days}d");
            }
            Ok(0)
        }
        WireCmd::Status { json } => {
            let sock = resolve_socket_path(env, None);
            if let Ok((st, backlog)) =
                LocalClient::status_with_recipient_backlog(&sock, DEFAULT_LOCAL_RPC_TIMEOUT)
            {
                if json {
                    let mut payload = serde_json::to_value(&st).unwrap();
                    insert_recipient_backlog(&mut payload, backlog.as_deref());
                    println!("{}", serde_json::to_string_pretty(&payload).unwrap());
                } else {
                    println!(
                        "daemon=active\tnode={}\thost={}\tsocket={}\tpeers={}\troutes={}\t{}{}{}{}{}",
                        st.node_id,
                        st.host,
                        st.socket_path.display(),
                        st.connected_peers.len(),
                        st.routes.len(),
                        dispatch_diagnostics_summary(st.dispatch_diagnostics.as_ref()),
                        registration_diagnostics_summary(&st.registration_diagnostics),
                        pending_recipients_summary(&st.pending_recipients),
                        codex_queues_summary(&st.codex_queues),
                        recipient_backlog_summary(backlog.as_deref()),
                    );
                }
                return Ok(0);
            }
            let rpath = resolve_routes_path_for(env);
            let routes = RouteTable::load(Some(&rpath));
            let route_entries: Vec<_> = routes.entries.values().cloned().collect();
            let now = now_at();
            let store = env.open_for_scope(Some(&StateScope::Workspace)).ok();
            let backlog = store
                .as_ref()
                .and_then(|store| collect_recipient_backlog(store).ok());
            let mut pending_recipients = store
                .as_ref()
                .map(|s| fl_wire::daemon::collect_pending_recipient_summaries(s, &now))
                .unwrap_or_default();
            fl_wire::daemon::annotate_dead_explicit_pending_holds(
                &mut pending_recipients,
                &routes,
                cli_host_probes_allowed(),
            );
            let codex_queues = fl_wire::daemon::collect_codex_route_queues(
                &route_entries,
                store.as_ref().map(|s| s as &dyn AgentRegistry),
                None,
                now.unix_millis(),
            );
            if json {
                let mut payload = json!({
                    "daemon": "inactive",
                    "dispatch_diagnostics": null,
                    "socket_path": sock,
                    "routes": route_entries,
                });
                if !routes.registration_diagnostics.is_empty() {
                    payload["registration_diagnostics"] =
                        serde_json::to_value(&routes.registration_diagnostics).unwrap();
                }
                if !pending_recipients.is_empty() {
                    payload["pending_recipients"] =
                        serde_json::to_value(&pending_recipients).unwrap();
                }
                if !codex_queues.is_empty() {
                    payload["codex_queues"] = serde_json::to_value(&codex_queues).unwrap();
                }
                insert_recipient_backlog(&mut payload, backlog.as_deref());
                println!("{}", serde_json::to_string_pretty(&payload).unwrap());
            } else {
                println!(
                    "daemon=inactive\tsocket={}\troutes={}\tdispatch_diagnostics=unavailable{}{}{}{}",
                    sock.display(),
                    route_entries.len(),
                    registration_diagnostics_summary(&routes.registration_diagnostics),
                    pending_recipients_summary(&pending_recipients),
                    codex_queues_summary(&codex_queues),
                    recipient_backlog_summary(backlog.as_deref()),
                );
            }
            Ok(0)
        }
        WireCmd::Daemon {
            listen,
            peers,
            socket,
            token_file,
        } => {
            let sock = resolve_socket_path(env, socket.as_deref());
            let listen_addr =
                listen.or_else(|| env.cfg.wire.as_ref().and_then(|w| w.listen.clone()));
            let mut peer_list = peers;
            if peer_list.is_empty()
                && let Some(cfg_peers) = env.cfg.wire.as_ref().map(|w| &w.peers)
            {
                peer_list = cfg_peers.clone();
            }
            let tfile =
                token_file.or_else(|| env.cfg.wire.as_ref().and_then(|w| w.token_file.clone()));
            let psk = if let Some(tf) = tfile {
                std::fs::read_to_string(&tf)
                    .map_err(|e| (1, format!("could not read {}: {e}", tf.display())))?
                    .trim()
                    .as_bytes()
                    .to_vec()
            } else if let Ok(tok) = std::env::var("FL_WIRE_TOKEN") {
                tok.trim().as_bytes().to_vec()
            } else {
                Vec::new()
            };

            let store = env
                .open_for_scope(Some(&StateScope::Workspace))
                .map_err(|e| (1, e))?;
            let host = std::env::var("HOSTNAME")
                .or_else(|_| std::fs::read_to_string("/etc/hostname").map(|s| s.trim().to_string()))
                .unwrap_or_else(|_| "localhost".into());
            let handle = spawn_workspace_daemon(
                Arc::new(store),
                DaemonConfig {
                    node_id: host.clone(),
                    host,
                    socket_path: sock,
                    routes_path: Some(resolve_routes_path_for(env)),
                    home_override: None,
                    listen_addr,
                    peers: peer_list,
                    psk,
                },
            )
            .map_err(|e| (1, e.to_string()))?;

            // Keep foreground daemon alive until Shutdown request
            while handle.socket_path().exists() {
                std::thread::sleep(Duration::from_millis(100));
            }
            Ok(0)
        }
        WireCmd::Hook { cmd } => match cmd {
            HookCmd::Claude => run_vendor_hook(env, Some("claude")),
            HookCmd::Muse => run_vendor_hook(env, Some("muse")),
            HookCmd::Grok => run_vendor_hook(env, Some("grok")),
        },
        WireCmd::Mcp => crate::cmd::state_mcp::run(env)
            .map(|()| 0)
            .map_err(|e| (1, e)),
    }
}

pub fn run_claude_hook(env: &StateEnv<'_>) -> Result<i32, (i32, String)> {
    run_vendor_hook(env, None)
}

pub fn run_vendor_hook(
    env: &StateEnv<'_>,
    explicit_vendor: Option<&str>,
) -> Result<i32, (i32, String)> {
    let mut raw = String::new();
    std::io::stdin()
        .read_to_string(&mut raw)
        .map_err(|e| (1, e.to_string()))?;
    let out = vendor_hook_response(env, explicit_vendor, &raw)?;
    println!("{}", serde_json::to_string(&out).unwrap());
    Ok(0)
}

/// The hook's JSON answer for the payload `raw`, registering the session's route on the way.
fn vendor_hook_response(
    env: &StateEnv<'_>,
    explicit_vendor: Option<&str>,
    raw: &str,
) -> Result<Value, (i32, String)> {
    if raw.trim().is_empty() {
        return Ok(json!({}));
    }
    let payload: Value = serde_json::from_str(raw).unwrap_or_else(|_| json!({}));
    if claude_hook::stop_hook_active(&payload) {
        return Ok(json!({}));
    }
    let env_grok_event = std::env::var(grok_route::HOOK_EVENT_ENV).ok();
    let grok_event = grok_route::hook_event_field(&payload);
    let muse_event = muse_route::hook_event_field(&payload);
    let event = HookEvent::from_name(
        claude_hook::event_field(&payload)
            .or(grok_event)
            .or(muse_event)
            .and_then(Value::as_str)
            .or(env_grok_event.as_deref()),
    );
    let mut transcript_path = claude_hook::transcript_path(&payload).map(PathBuf::from);
    let hook_cwd = claude_hook::working_directory(&payload)
        .map(PathBuf::from)
        .unwrap_or_else(|| env.cwd.to_path_buf());
    let session_id = claude_hook::session_field(&payload)
        .or_else(|| grok_route::hook_session_field(&payload))
        .or_else(|| codex_route::hook_session_field(&payload))
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();

    let hook_env = StateEnv {
        explicit_db: env.explicit_db,
        default_store: env.default_store,
        cfg: env.cfg,
        cwd: &hook_cwd,
    };

    // Classify the vendor first: a headless Grok session must be turned away before the
    // persona lookup, which can record a route of its own.
    let vendor_str = explicit_vendor.or_else(|| payload.get("vendor").and_then(Value::as_str));
    let tp_str = transcript_path
        .as_ref()
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_default();
    let is_grok = vendor_str == Some(grok_route::VENDOR_ID)
        || grok_route::hook_transcript_path_matches(&tp_str)
        || std::env::var_os(grok_route::HOOK_EVENT_ENV).is_some()
        || grok_event.is_some();
    let is_codex = vendor_str == Some(codex_route::VENDOR_ID)
        || codex_route::hook_transcript_path_matches(&tp_str);
    // Muse's `.claude-plugin` (`agent-bus-claude-hook`) invokes `fl wire hook claude` with a
    // Claude-shaped payload (`hook_event_name`, `session_id`, `cwd`) and no `vendor`, `event`, or
    // `transcript_path`. That subcommand sets `explicit_vendor=Some("claude")`, so the FS match
    // must run for `None` and for `"claude"` alike (never for grok/codex). Classify by matching
    // `session_id` against `~/.local/share/muse/sessions` (never `FL_HOSTED_ID`) so a Muse
    // session gets its `session.jsonl` and `muse` vendor while a child Claude session inside a
    // Muse terminal stays `claude`.
    let muse_fs_match = if (vendor_str.is_none() || vendor_str == Some("claude"))
        && !is_grok
        && !is_codex
        && !session_id.is_empty()
    {
        std::env::var_os("HOME")
            .map(PathBuf::from)
            .and_then(|home| fl_wire::identity::resolve_muse_session_from_fs(&home, &session_id))
    } else {
        None
    };
    if transcript_path.is_none()
        && let Some(ref path) = muse_fs_match
        && path.is_file()
    {
        transcript_path = Some(path.clone());
    }
    let is_muse = vendor_str == Some(muse_route::VENDOR_ID)
        || muse_route::hook_transcript_path_matches(&tp_str)
        || muse_event.is_some()
        || muse_fs_match.is_some();

    // `grok -p` is a one-shot command, not an agent. It fires the same hooks as an interactive
    // session but must never touch the route table or read the inbox. Its summary may not
    // exist yet at `session_start`; the provenance guard below covers that case.
    if is_grok
        && let Some(home) = std::env::var_os("HOME").map(PathBuf::from)
        && grok_session_is_headless(&home, &session_id, transcript_path.as_deref())
    {
        return Ok(json!({}));
    }

    let hook_vendor = if is_muse {
        muse_route::VENDOR_ID
    } else if is_grok {
        grok_route::VENDOR_ID
    } else if is_codex {
        codex_route::VENDOR_ID
    } else {
        vendor_str.unwrap_or("claude")
    };
    let canonical_hook_vendor = canonical_vendor_id(hook_vendor);
    let mut store_opt = hook_env.open_for_scope(Some(&StateScope::Workspace)).ok();

    // Codex 0.166 shares one app-server daemon. That process keeps AGENT_PERSONA from
    // whichever session started it, so the hook environment is not the session that fired.
    // Never fall back to the process environment for Codex: resolve from the transcript or
    // an existing Codex route for `session_id`.
    let (persona, persona_source) = if is_codex {
        if let Some(found) = transcript_path
            .as_deref()
            .and_then(|tp| scan_transcript_for_persona(tp, 50))
        {
            (found, PersonaSource::Transcript)
        } else if !session_id.is_empty()
            && let Some(entry) = RouteTable::load(Some(&resolve_routes_path_for(&hook_env)))
                .entries
                .values()
                .find(|entry| {
                    entry
                        .route
                        .codex_binding()
                        .is_some_and(|binding| binding.raw_thread_id() == session_id.as_str())
                })
        {
            (entry.persona.clone(), PersonaSource::Transcript)
        } else {
            return Ok(json!({}));
        }
    } else {
        let reg = store_opt.as_ref().map(|s| s as &dyn AgentRegistry);
        let rpath = resolve_routes_path_for(&hook_env);
        resolve_persona_with_source(
            None,
            transcript_path.as_deref(),
            hook_env.cwd,
            reg,
            Some(&rpath),
        )
    };
    if persona == "unknown" {
        return Ok(json!({}));
    }

    let challenger_adapter = RouteAdapter::from_vendor_str(hook_vendor);
    let raw_hosted_id = std::env::var("FL_HOSTED_ID")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let caller_generation = std::env::var("AGENT_HYDRATION_GENERATION")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let env_persona = std::env::var("AGENT_PERSONA")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let has_foreign_agy_env = persona_source == PersonaSource::Env
        && (std::env::var_os(antigravity_route::CONVERSATION_ID_ENV)
            .is_some_and(|v| !v.is_empty())
            || std::env::var_os(antigravity_route::AGENT_ENV).is_some_and(|v| !v.is_empty()));
    let claude_sock_pid = std::env::var_os(MESSAGING_SOCKET_ENV)
        .and_then(|sock| messaging_socket_pid(Path::new(&sock)));
    let hook_caller_pid = if canonical_hook_vendor == "claude" {
        claude_sock_pid.unwrap_or_else(std::process::id)
    } else {
        std::process::id()
    };

    // Register route for Muse, Grok, Codex, or Claude
    let route = if is_muse && !session_id.is_empty() {
        Some(VendorRoute::Muse {
            session_id: session_id.clone(),
            cwd: Some(hook_cwd.clone()),
            // The tmux window is not guessed here: route discovery ties the route to the live
            // `muse:<persona>` or `<Session>:muse` window (see
            // `RouteTable::attach_muse_tmux_windows`).
            tmux_target: None,
            tmux_pane: std::env::var("TMUX_PANE")
                .ok()
                .filter(|s| !s.trim().is_empty()),
        })
    } else if is_grok && !session_id.is_empty() {
        Some(VendorRoute::Grok {
            session_id: session_id.clone(),
            cwd: Some(hook_cwd.clone()),
            tmux_target: Some(grok_route::default_tmux_target(&persona)),
            tmux_pane: std::env::var("TMUX_PANE")
                .ok()
                .filter(|s| !s.trim().is_empty()),
        })
    } else if is_codex && !session_id.is_empty() {
        Some(VendorRoute::codex(
            session_id.clone(),
            Some(hook_cwd.clone()),
        ))
    } else if !is_muse
        && !is_grok
        && !is_codex
        && let Some(sock) = std::env::var_os(MESSAGING_SOCKET_ENV)
    {
        let socket_path = PathBuf::from(sock);
        let pid = messaging_socket_pid(&socket_path).unwrap_or_else(std::process::id);
        let key_path = std::env::var_os("HOME")
            .map(PathBuf::from)
            .and_then(|h| resolve_claude_key_path(&sessions_root(&h), pid, &socket_path));
        Some(VendorRoute::Claude {
            pid,
            session_id: session_id.clone(),
            socket_path,
            key_path,
        })
    } else {
        None
    };

    let hosted_claude_claim = canonical_hook_vendor == "claude"
        && (raw_hosted_id
            .as_deref()
            .and_then(|id| parse_hosted_identity(id).ok())
            .is_some_and(|(vendor, name)| {
                vendor == "claude" && name.eq_ignore_ascii_case(&persona)
            })
            || (raw_hosted_id.is_none()
                && caller_generation.is_some()
                && env_persona
                    .as_deref()
                    .is_none_or(|name| name.eq_ignore_ascii_case(&persona))));
    if hosted_claude_claim {
        let Some(generation) = caller_generation
            .filter(|token| fl_hub::lifecycle::is_valid_hydration_generation(token))
        else {
            return Ok(json!({}));
        };
        // In particular, a redb handle used for persona resolution must not stay
        // open while the Owner is finishing the launch.
        drop(store_opt.take());
        let claim = HostedClaudeHook {
            persona: persona.clone(),
            generation,
            native_session_id: session_id.clone(),
        };
        return Ok(
            match execute_hosted_claude_hook(
                &hook_env,
                claim,
                route,
                event == HookEvent::SessionStart,
                payload["source"] == "resume",
            ) {
                Ok(items) => vendor_hook_output(event, &persona, &items),
                Err(error) => {
                    eprintln!("fl wire: {error}");
                    json!({})
                }
            },
        );
    }
    let challenger_session_identity = route
        .as_ref()
        .and_then(VendorRoute::session_identity)
        .or_else(|| {
            (!session_id.is_empty()).then_some((canonical_hook_vendor, session_id.as_str()))
        });
    let challenger_pid = route.as_ref().and_then(VendorRoute::route_pid).or_else(|| {
        (canonical_hook_vendor == "claude")
            .then(|| claude_sock_pid.unwrap_or_else(std::process::id))
    });

    // A persona inferred from the process tree or conflicting with a live explicit incumbent
    // must not take a route over, send `RegisterRoute` to a pre-#460 daemon, or acknowledge
    // unread mail.
    let verdict = match evaluate_registration_guard(RegistrationGuardArgs {
        env: &hook_env,
        store: store_opt.as_ref(),
        persona: &persona,
        challenger_vendor: Some(canonical_hook_vendor),
        challenger_adapter,
        challenger_session_identity,
        challenger_pid,
        raw_hosted_id: raw_hosted_id.as_deref(),
        raw_generation: caller_generation.as_deref(),
        env_persona: env_persona.as_deref(),
        has_foreign_agy_env,
        ignore_process_hosted_env: is_codex,
        replace: false,
        proc_ctx: CallerProcessContext::Hook {
            caller_pid: hook_caller_pid,
            session_id: &session_id,
        },
    }) {
        Ok(verdict) => verdict,
        Err(refusal) => {
            eprintln!("fl wire: {}", refusal.message);
            record_registration_diagnostic(&hook_env, *refusal.diagnostic);
            return Ok(json!({}));
        }
    };

    if let Some(route) = route
        && !record_caller_route_checked_with_meta(
            &hook_env,
            &persona,
            route,
            persona_source,
            RouteRegistrationMeta {
                replace: false,
                hosted_id: verdict.effective_hosted_id.as_deref(),
                hydration_generation: verdict.effective_generation.as_deref(),
                hosted_session_verified: verdict.hosted_session_verified,
                unverified_process: verdict.unverified_process,
                workspace_assignment: None,
                hosted_claude_hook: None,
            },
        )
    {
        return Ok(json!({}));
    }

    if is_codex {
        let Some(store) = store_opt.as_ref() else {
            return Ok(json!({}));
        };
        match hosted_codex_assistant_binding(store, &persona) {
            Ok(None) => {}
            Ok(Some(binding)) => {
                let routes = RouteTable::load(Some(&resolve_routes_path_for(&hook_env)));
                let entry = routes.get(&persona);
                let thread = entry
                    .and_then(|entry| entry.route.codex_binding())
                    .and_then(|route| route.normalized_thread_id());
                if !binding.allows_route(&persona, entry) || thread != Some(session_id.as_str()) {
                    return Ok(json!({}));
                }
            }
            Err(_) => return Ok(json!({})),
        }
    }

    let items = execute_read(
        &hook_env,
        WireFilter {
            recipient: Some(persona.clone()),
            unread_only: true,
            thread_id: None,
            correlation_id: None,
            limit: None,
        },
        true,
    )
    .unwrap_or_default();
    Ok(vendor_hook_output(event, &persona, &items))
}

fn vendor_hook_output(event: HookEvent, persona: &str, items: &[WireInboxItem]) -> Value {
    if items.is_empty() {
        return json!({});
    }

    let mut formatted = Vec::with_capacity(items.len());
    for item in items {
        formatted.push(format!(
            "[fl-wire {}/{}] from {} (id: {}): {}\n{}",
            item.message.kind.as_wire(),
            item.message.urgency.as_wire(),
            item.message.sender_name,
            item.message.id,
            item.message.subject,
            item.message.body
        ));
    }
    let combined = formatted.join("\n\n---\n\n");

    event.render_response(&format!(
        "Incoming FerroWire message(s) for '{persona}':\n\n{combined}"
    ))
}

fn execute_hosted_claude_hook(
    env: &StateEnv<'_>,
    claim: HostedClaudeHook,
    route: Option<VendorRoute>,
    wait_for_startup: bool,
    resumed: bool,
) -> Result<Vec<WireInboxItem>, String> {
    let home = std::env::var_os("HOME").ok_or("could not resolve the hosted Claude home")?;
    let mut resume = (wait_for_startup && resumed).then(|| {
        ClaudeResumeWait::new(now_millis().saturating_sub(STARTUP_WAIT.as_millis() as u64))
    });
    let (store, assignments) = open_registration_registry(
        env,
        wait_for_startup.then_some(claim.generation.as_str()),
        |store| {
            claim
                .verify_or_wait(
                    store,
                    std::process::id(),
                    None,
                    Path::new(&home),
                    resume.as_mut(),
                )
                .map(|verified| verified.is_ready())
        },
    )
    .map_err(|(_, error)| error)?;
    if let Some(route) = route {
        let hosted_id = format!("claude:{}", claim.persona);
        record_caller_route_with_provenance_meta(
            env,
            &claim.persona,
            route,
            true,
            RouteRegistrationMeta {
                replace: false,
                hosted_id: Some(&hosted_id),
                hydration_generation: Some(&claim.generation),
                hosted_session_verified: true,
                unverified_process: false,
                workspace_assignment: Some(WorkspaceRouteAssignment {
                    store: &store,
                    guard: &assignments,
                    expected_agent: None,
                }),
                hosted_claude_hook: Some(&claim),
            },
        )?;
    }

    let filter = WireFilter {
        recipient: Some(claim.persona.clone()),
        unread_only: true,
        thread_id: None,
        correlation_id: None,
        limit: None,
    };
    let sock = resolve_socket_path(env, None);
    match LocalClient::connect(&sock, DEFAULT_LOCAL_RPC_TIMEOUT) {
        Ok(mut client) => match client.request(&LocalRequest::ReadHostedClaudeInbox {
            registry: assignments.identity().clone(),
            claim,
        })? {
            LocalResponse::Inbox { items } => Ok(items),
            response => Err(format!("unexpected daemon response: {response:?}")),
        },
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            let _lock = RouteTable::lock_registration_file(&resolve_routes_path_for(env))
                .map_err(|error| error.to_string())?;
            claim.verify(&store, std::process::id(), None, Path::new(&home))?;
            read_from_workspace(&store, filter, true)
        }
        Err(error) => Err(format!(
            "cannot connect to the selected Wire daemon: {error}"
        )),
    }
}

pub fn run_agent_msg(env: &StateEnv<'_>, cli: AgentMsgCli) -> Result<i32, (i32, String)> {
    let from = cli.from;
    match cli.cmd {
        AgentMsgCmd::Send {
            recipient,
            subject,
            body,
        } => run(
            env,
            WireCmd::Send {
                to: recipient,
                subject,
                body,
                kind: "mail".into(),
                urgent: false,
                durable: false,
                thread: None,
                from,
                no_daemon: false,
                json: false,
            },
        ),
        AgentMsgCmd::Broadcast { subject, body } => run(
            env,
            WireCmd::Broadcast {
                subject,
                body,
                urgent: false,
                durable: false,
                from,
                no_daemon: false,
                json: false,
            },
        ),
        AgentMsgCmd::Read {
            unread_only,
            all,
            json,
            ack,
        } => run(
            env,
            WireCmd::Read {
                ack,
                all: all && !unread_only,
                thread: None,
                for_agent: from,
                json,
            },
        ),
        AgentMsgCmd::Ack { message_id } => run(
            env,
            WireCmd::Ack {
                message_ids: vec![message_id],
                for_agent: from,
                recipient_id: None,
                json: false,
            },
        ),
        AgentMsgCmd::Wait {
            timeout,
            ack,
            block,
        } => run(
            env,
            WireCmd::Wait {
                ack,
                block,
                timeout,
                for_agent: from,
                json: false,
            },
        ),
        AgentMsgCmd::Listen => run_listen_loop(env, from.as_deref()),
        AgentMsgCmd::Register {
            name,
            project,
            role,
            extra_areas,
            replace,
        } => run(
            env,
            WireCmd::Register {
                name,
                project,
                role,
                extra_areas,
                replace,
                json: false,
            },
        ),
        AgentMsgCmd::Unregister { name } => {
            let store = env
                .open_for_scope(Some(&StateScope::Workspace))
                .map_err(|e| (1, e))?;
            let _assignments = RegistryAuthorityGuard::acquire(&store, true)
                .map_err(|error| (1, error.to_string()))?;
            let target = resolve_agent(&store, &name).map_err(|e| (1, e))?;
            let by = target.name_key.clone();
            let retired = store
                .retire_agent_with_policy(
                    &target.id,
                    now_at(),
                    &by,
                    AgentRegistrationPolicy::MemberOnly,
                )
                .map_err(|e| (1, e.to_string()))?;
            sync_store_retired_personas(&store);
            remove_caller_route(env, &by)
                .map_err(|e| (1, format!("agent retired but route removal failed: {e}")))?;
            prune_muse_roster(&by).map_err(|e| {
                (
                    1,
                    format!("agent retired but Muse roster removal failed: {e}"),
                )
            })?;
            println!("Retired {} ({})", retired.display_name, retired.id);
            Ok(0)
        }
        AgentMsgCmd::Hydrate { args } => {
            let status = std::process::Command::new(hydrate_program())
                .args(&args)
                .status()
                .map_err(|e| (1, format!("failed to run agent-hydrate: {e}")))?;
            Ok(status.code().unwrap_or(1))
        }
        AgentMsgCmd::Roster { json } => {
            let store = env
                .open_for_scope(Some(&StateScope::Workspace))
                .map_err(|e| (1, e))?;
            crate::cmd::agent::run(
                &store,
                crate::cmd::agent::AgentCmd::Roster {
                    project: None,
                    include_retired: false,
                    render: None,
                    json,
                },
            )
            .map(|()| 0)
        }
    }
}

fn execute_register(
    env: &StateEnv<'_>,
    name: String,
    project: String,
    role: String,
    extra_areas: Option<String>,
    replace: bool,
    json: bool,
) -> Result<i32, (i32, String)> {
    let caller_generation = std::env::var("AGENT_HYDRATION_GENERATION")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let hosted_id = std::env::var("FL_HOSTED_ID")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    execute_register_with_hydration_env_output(
        env,
        name,
        project,
        role,
        extra_areas,
        replace,
        caller_generation.as_deref(),
        hosted_id.as_deref(),
        json,
    )
}

#[cfg(test)]
#[allow(clippy::too_many_arguments)]
fn execute_register_with_hydration_env(
    env: &StateEnv<'_>,
    name: String,
    project: String,
    role: String,
    extra_areas: Option<String>,
    replace: bool,
    caller_generation: Option<&str>,
    hosted_id: Option<&str>,
) -> Result<i32, (i32, String)> {
    execute_register_with_hydration_env_output(
        env,
        name,
        project,
        role,
        extra_areas,
        replace,
        caller_generation,
        hosted_id,
        false,
    )
}

/// Supervisor hydration reuses the Owner's assignment without rewriting it. A non-replace
/// request is still a collision, and an ordinary registration never takes this path.
fn supervisor_reattachment<'a>(
    args: &RegisterAgentArgs,
    existing: Option<&'a AgentRecord>,
) -> Result<Option<&'a AgentRecord>, StoreError> {
    if let Some(supervisor) = existing.filter(|record| record.role.has_review_authority()) {
        if !args.replace {
            return Err(StoreError::AgentCollision {
                name_key: supervisor.name_key.clone(),
                existing_id: supervisor.id.clone(),
                status: supervisor.status,
            });
        }
        let project = validate_slug(&args.project)
            .map_err(|error| StoreError::InvalidState(error.to_string()))?;
        let mut extra_areas = args
            .extra_areas
            .iter()
            .map(|area| {
                validate_slug(area).map_err(|error| StoreError::InvalidState(error.to_string()))
            })
            .collect::<Result<Vec<_>, _>>()?;
        extra_areas.sort();
        extra_areas.dedup();
        if supervisor.status == AgentStatus::Active
            && supervisor.project == project
            && supervisor.role == args.role
            && supervisor.extra_areas == extra_areas
        {
            return Ok(Some(supervisor));
        }
    }
    AgentRegistrationPolicy::MemberOnly.check(args, existing)?;
    Ok(None)
}

/// A launch generation is a sequencing fence. A supervisor can only publish a route to
/// a native destination already recorded by Hub, or restamp that same installed route.
fn hosted_supervisor_route(
    assignment: &HostedRegistrationAssignment,
    supervisor: &AgentRecord,
    captured: &VendorRoute,
    incumbent: Option<&VendorRoute>,
) -> Option<VendorRoute> {
    if !assignment.project.eq_ignore_ascii_case(&supervisor.project)
        || assignment.role != supervisor.role
    {
        return None;
    }
    let (_, native_id) = captured.session_identity()?;
    if !fl_wire::identity::is_native_session_id(native_id)
        || assignment.native_session_id.as_deref() != Some(native_id)
    {
        return None;
    }
    match captured {
        VendorRoute::Codex { .. } => Some(VendorRoute::codex(
            native_id.to_string(),
            assignment.cwd.clone(),
        )),
        _ => incumbent.filter(|route| *route == captured).cloned(),
    }
}

fn registration_error(error: StoreError) -> (i32, String) {
    let code = match error {
        StoreError::AgentCollision { .. } | StoreError::LeadTaken { .. } => 2,
        _ => 1,
    };
    (code, error.to_string())
}

const STARTUP_WAIT: Duration = Duration::from_secs(5);

#[derive(Clone)]
struct BoundLocalRegistry {
    identity: RegistryAuthorityIdentity,
    path: PathBuf,
    kind: BackendKind,
}

impl BoundLocalRegistry {
    fn from_open(store: &AnyStore, guard: &RegistryAuthorityGuard) -> Result<Self, (i32, String)> {
        let path = store.registry_path().map_err(registration_error)?;
        let kind = store.kind();
        Ok(Self {
            identity: guard.identity().clone(),
            path,
            kind,
        })
    }
}

fn daemon_socket_absent(sock: &Path) -> bool {
    !sock.exists()
        && matches!(
            sock.symlink_metadata(),
            Err(meta_err) if meta_err.kind() == std::io::ErrorKind::NotFound
        )
}

enum StandaloneExclusiveOutcome {
    Completed(i32),
    DaemonAppeared,
}

fn open_registration_registry(
    env: &StateEnv<'_>,
    generation: Option<&str>,
    ready: impl FnMut(&AnyStore) -> Result<bool, String>,
) -> Result<(AnyStore, RegistryAuthorityGuard), (i32, String)> {
    open_registration_registry_with_mode(env, None, generation, false, ready)
}

fn open_registration_registry_with_mode(
    env: &StateEnv<'_>,
    bound: Option<&BoundLocalRegistry>,
    generation: Option<&str>,
    exclusive: bool,
    mut ready: impl FnMut(&AnyStore) -> Result<bool, String>,
) -> Result<(AnyStore, RegistryAuthorityGuard), (i32, String)> {
    const RETRY_INTERVAL: Duration = Duration::from_millis(50);

    let deadline = Instant::now() + STARTUP_WAIT;
    let allow_retry = sanitize_generation_token(generation).is_some();
    let mut pending = false;

    let (path, kind, expected_identity) = if let Some(bound) = bound {
        match RegistryAuthorityGuard::acquire_for_bound_file(
            bound.path.clone(),
            bound.kind,
            exclusive,
        ) {
            Ok(guard) => {
                if guard.identity() != &bound.identity {
                    return Err((1, "workspace registry identity changed; retry".to_owned()));
                }
                let reopened = if allow_retry {
                    guard.try_reopen_store()
                } else {
                    guard.reopen_store()
                };
                match reopened {
                    Ok(store) => {
                        if ready(&store).map_err(|error| (1, error))? {
                            return Ok((store, guard));
                        }
                        pending = true;
                    }
                    Err(RegistryAuthorityError::Store(error))
                        if allow_retry && fl_store::is_redb_busy(&error) => {}
                    Err(error) => return Err((1, error.to_string())),
                }
            }
            Err(RegistryAuthorityError::Busy) if allow_retry => {}
            Err(error) => return Err((1, error.to_string())),
        }
        (bound.path.clone(), bound.kind, bound.identity.clone())
    } else {
        let store = env
            .open_for_scope(Some(&StateScope::Workspace))
            .map_err(|error| (1, error))?;
        match RegistryAuthorityGuard::acquire(&store, exclusive) {
            Ok(guard) => {
                if ready(&store).map_err(|error| (1, error))? {
                    return Ok((store, guard));
                }
                pending = true;
            }
            Err(RegistryAuthorityError::Busy) if allow_retry => {}
            Err(error) => return Err((1, error.to_string())),
        }
        // The Owner may hold the assignment guard, or Hub may still be publishing
        // a resumed process. Share one deadline and keep neither handle while asleep.
        let expected_identity = RegistryAuthorityIdentity::from_store(&store)
            .map_err(|error| (1, error.to_string()))?;
        let path = store.registry_path().map_err(registration_error)?;
        let kind = store.kind();
        drop(store);
        (path, kind, expected_identity)
    };

    loop {
        std::thread::sleep(RETRY_INTERVAL.min(deadline.saturating_duration_since(Instant::now())));
        if Instant::now() >= deadline {
            let error = if pending {
                "timed out waiting for the hosted Claude resume process".to_owned()
            } else {
                RegistryAuthorityError::Busy.to_string()
            };
            return Err((1, error));
        }
        match RegistryAuthorityGuard::acquire_for_bound_file(path.clone(), kind, exclusive) {
            Ok(guard) => {
                if guard.identity() != &expected_identity {
                    return Err((1, "workspace registry identity changed; retry".to_owned()));
                }
                match guard.try_reopen_store() {
                    Ok(store) => {
                        if ready(&store).map_err(|error| (1, error))? {
                            if Instant::now() < deadline {
                                return Ok((store, guard));
                            }
                        } else {
                            pending = true;
                        }
                    }
                    Err(RegistryAuthorityError::Store(error)) if fl_store::is_redb_busy(&error) => {
                    }
                    Err(error) => return Err((1, error.to_string())),
                }
            }
            Err(RegistryAuthorityError::Busy) => {}
            Err(error) => return Err((1, error.to_string())),
        }
    }
}

fn registration_changes_assignment<S: AgentRegistry>(
    store: &S,
    existing: Option<&AgentRecord>,
    args: &RegisterAgentArgs,
) -> Result<bool, StoreError> {
    let (name_key, _, _) = validate_agent_identity(&args.display_name, args.email.as_deref())
        .map_err(StoreError::InvalidState)?;
    let project =
        validate_slug(&args.project).map_err(|err| StoreError::InvalidState(err.to_string()))?;
    let mut extra_areas = Vec::with_capacity(args.extra_areas.len());
    for area in &args.extra_areas {
        extra_areas
            .push(validate_slug(area).map_err(|err| StoreError::InvalidState(err.to_string()))?);
    }
    extra_areas.sort();
    extra_areas.dedup();
    if args.role == AgentRole::Lead
        && store
            .list_agents(Some(&project), false)?
            .iter()
            .any(|agent| {
                agent.status == AgentStatus::Active
                    && agent.project == project
                    && agent.role == AgentRole::Lead
                    && agent.name_key != name_key
            })
    {
        return Ok(true);
    }
    let Some(existing) = existing else {
        return Ok(false);
    };
    Ok(existing.status != AgentStatus::Active
        || existing.project != project
        || existing.role != args.role
        || existing.extra_areas != extra_areas)
}

#[allow(clippy::too_many_arguments)]
fn resolve_register_route(
    env: &StateEnv<'_>,
    store: &AnyStore,
    by: &str,
    replace: bool,
    existing: Option<&AgentRecord>,
    reattachment: Option<&AgentRecord>,
    verdict: &RegistrationGuardVerdict,
    captured_route: Option<VendorRoute>,
) -> Result<(Option<VendorRoute>, bool), (i32, String)> {
    let mut hosted_reattachment = false;
    let route = match (reattachment, captured_route) {
        (Some(supervisor), Some(captured)) => {
            let incumbent = existing_route_for(env, by);
            let hosted_route = verdict.hosted_assignment.as_ref().and_then(|assignment| {
                let route =
                    hosted_supervisor_route(assignment, supervisor, &captured, incumbent.as_ref())?;
                if let Some(binding) = route.codex_binding()
                    && !fl_wire::supervisor_startup::writable_thread(
                        store,
                        supervisor,
                        verdict.effective_hosted_id.as_deref()?,
                        verdict.effective_generation.as_deref()?,
                        route.session_identity()?.1,
                        binding.cwd(),
                    )
                {
                    return None;
                }
                Some(route)
            });
            hosted_reattachment = hosted_route.is_some();
            let same_route = incumbent.as_ref().is_some_and(|route| {
                route == &captured
                    || (route.canonical_vendor() == captured.canonical_vendor()
                        && route.session_identity().is_some()
                        && route.session_identity() == captured.session_identity())
            });
            if !hosted_reattachment && !same_route {
                return Err(registration_error(
                    StoreError::SupervisorRegistrationRequiresOwner,
                ));
            }
            hosted_route
        }
        (Some(_), None) => None,
        (None, route) if replace || existing.is_none() => route,
        (None, _) => None,
    };
    Ok((route, hosted_reattachment))
}

#[allow(clippy::too_many_arguments)]
fn finish_register_output(
    store: Option<&AnyStore>,
    rec: &AgentRecord,
    write_hydration_ack: bool,
    verdict: &RegistrationGuardVerdict,
    captured_route_pid: Option<u32>,
    hosted_identity_dropped: bool,
    hydration_generation_dropped: bool,
    json: bool,
) -> i32 {
    let ack_pid = captured_route_pid
        .or_else(|| fl_wire::identity::find_nearest_vendor_cli_ancestor_pid(std::process::id()));
    let hydration_ack = if let Some(store) = store {
        sync_store_retired_personas(store);
        match fl_hub::lifecycle::record_hydration_ack_with_shared_authority(
            store,
            &rec.name_key,
            write_hydration_ack,
            verdict.effective_generation.as_deref(),
            verdict.effective_hosted_id.as_deref(),
            ack_pid,
            Some(&fl_hub::lifecycle::HostRuntime),
        ) {
            Ok(true) => "written",
            Ok(false) => "not_written",
            Err(e) => {
                eprintln!("fl wire register: warning: failed to record hydration receipt: {e}");
                "error"
            }
        }
    } else if write_hydration_ack && verdict.effective_generation.is_some() {
        eprintln!("fl wire register: warning: failed to reopen store to record hydration receipt");
        "error"
    } else {
        "not_written"
    };
    if hosted_identity_dropped || hydration_generation_dropped {
        eprintln!(
            "fl wire register: warning: discarded {}{}{}; this invocation did not write a hydration acknowledgement (a prior receipt may exist)",
            if hosted_identity_dropped {
                "hosted identity"
            } else {
                ""
            },
            if hosted_identity_dropped && hydration_generation_dropped {
                " and "
            } else {
                ""
            },
            if hydration_generation_dropped {
                "hydration generation"
            } else {
                ""
            },
        );
    }
    let all_active = store
        .and_then(|s| s.list_agents(None, false).ok())
        .unwrap_or_else(|| vec![rec.clone()]);
    let mgr = reports_to(rec, &all_active);
    if json {
        println!(
            "{}",
            serde_json::json!({
                "name": rec.display_name,
                "id": rec.id,
                "role": rec.role.as_wire(),
                "project": rec.project,
                "reports_to": mgr,
                "hosted_identity_dropped": hosted_identity_dropped,
                "hydration_generation_dropped": hydration_generation_dropped,
                "hydration_ack": hydration_ack,
            })
        );
    } else {
        println!(
            "Registered {} ({}) as {} in {} (reports to {})",
            rec.display_name,
            rec.id,
            rec.role.as_wire(),
            rec.project,
            mgr
        );
    }
    if hydration_generation_dropped && hydration_ack != "written" {
        3
    } else {
        0
    }
}

#[allow(clippy::too_many_arguments)]
fn register_assignment_via_daemon(
    env: &StateEnv<'_>,
    mut client: LocalClient,
    bound_registry: &BoundLocalRegistry,
    request: &LocalRequest,
    by: &str,
    prune_roster: bool,
    replace: bool,
    verdict: &RegistrationGuardVerdict,
    captured_route_pid: Option<u32>,
    hosted_identity_dropped: bool,
    hydration_generation_dropped: bool,
    json: bool,
) -> Result<i32, (i32, String)> {
    let rec = match client.request(request) {
        Ok(LocalResponse::WorkspaceAssignmentRegistered { agent }) => agent,
        Ok(other) => {
            return Err((
                1,
                format!("route registration failed: unexpected daemon response: {other:?}"),
            ));
        }
        Err(error) => {
            return Err((1, format!("route registration failed: {error}")));
        }
    };
    if prune_roster {
        prune_muse_roster(by).map_err(|error| {
            (
                1,
                format!(
                    "route registration failed: route registered but Muse boot roster could not be updated: {error}"
                ),
            )
        })?;
    }
    // Reacquire shared authority on the exact originally bound registry and verify
    // registry identity, committed assignment, and hydration generation fence before
    // writing a hydration receipt.
    let (post, allow_hydration_ack) = match open_registration_registry_with_mode(
        env,
        Some(bound_registry),
        verdict.effective_generation.as_deref(),
        false,
        |_| Ok(true),
    ) {
        Ok((store, guard)) => {
            let verified = guard.identity() == &bound_registry.identity
                && matches!(
                    store.agent_by_name(&rec.name_key),
                    Ok(Some(ref current)) if current == &rec
                )
                && fl_hub::lifecycle::fence_hydration_register(
                    &store,
                    &rec.name_key,
                    verdict.effective_generation.as_deref(),
                )
                .is_ok();
            (Some((store, guard)), replace && verified)
        }
        Err((_code, reason)) => {
            let want_hydration_ack = replace && verdict.effective_generation.is_some();
            if want_hydration_ack {
                eprintln!(
                    "fl wire register: warning: failed to reopen registry for hydration receipt: {reason}"
                );
            }
            (None, want_hydration_ack)
        }
    };
    Ok(finish_register_output(
        post.as_ref().map(|(s, _)| s),
        &rec,
        allow_hydration_ack,
        verdict,
        captured_route_pid,
        hosted_identity_dropped,
        hydration_generation_dropped,
        json,
    ))
}

#[allow(clippy::too_many_arguments)]
fn execute_standalone_exclusive_register(
    env: &StateEnv<'_>,
    bound_registry: &BoundLocalRegistry,
    require_daemon_absence: bool,
    name: String,
    project: String,
    parsed_role: AgentRole,
    extras: Vec<String>,
    extra_areas_given: bool,
    by: &str,
    replace: bool,
    caller_generation: Option<&str>,
    fence_generation: Option<&str>,
    trimmed_hid: Option<&str>,
    challenger_vendor_from_env: Option<&str>,
    chal_adapter: RouteAdapter,
    env_persona: Option<&str>,
    has_foreign_agy_env: bool,
    captured_route: Option<VendorRoute>,
    captured_session_id: Option<&str>,
    captured_route_pid: Option<u32>,
    json: bool,
) -> Result<StandaloneExclusiveOutcome, (i32, String)> {
    let (store, _assignments) = open_registration_registry_with_mode(
        env,
        Some(bound_registry),
        fence_generation,
        true,
        |_| Ok(true),
    )?;
    let sock = resolve_socket_path(env, None);
    if require_daemon_absence && !daemon_socket_absent(&sock) {
        drop(store);
        drop(_assignments);
        return Ok(StandaloneExclusiveOutcome::DaemonAppeared);
    }
    let verdict = match evaluate_registration_guard(RegistrationGuardArgs {
        env,
        store: Some(&store),
        persona: by,
        challenger_vendor: challenger_vendor_from_env,
        challenger_adapter: chal_adapter,
        challenger_session_identity: captured_route
            .as_ref()
            .and_then(VendorRoute::session_identity),
        challenger_pid: captured_route_pid,
        raw_hosted_id: trimmed_hid,
        raw_generation: caller_generation,
        env_persona,
        has_foreign_agy_env,
        ignore_process_hosted_env: false,
        replace,
        proc_ctx: CallerProcessContext::Register {
            self_pid: std::process::id(),
            captured_route_pid,
            session_id: captured_session_id,
        },
    }) {
        Ok(verdict) => verdict,
        Err(refusal) => {
            drop(store);
            drop(_assignments);
            record_registration_diagnostic(env, *refusal.diagnostic);
            return Err((1, refusal.message));
        }
    };
    let hosted_identity_dropped = trimmed_hid.is_some() && verdict.effective_hosted_id.is_none();
    let hydration_generation_dropped = caller_generation
        .map(str::trim)
        .is_some_and(|g| !g.is_empty())
        && verdict.effective_generation.is_none();

    let existing = store.agent_by_name(by).map_err(registration_error)?;
    let (role, extra_areas) = preserve_on_replace(
        existing.as_ref(),
        replace,
        parsed_role,
        extras,
        extra_areas_given,
    );
    let args = RegisterAgentArgs {
        display_name: name,
        email: None,
        project,
        role,
        extra_areas,
        create_area: true,
        replace,
        at: now_at(),
        by: by.to_owned(),
    };
    if replace || existing.is_none() {
        fl_hub::lifecycle::fence_hydration_register(&store, by, fence_generation)
            .map_err(|msg| (1, msg))?;
    }
    let reattachment =
        supervisor_reattachment(&args, existing.as_ref()).map_err(registration_error)?;
    let (route, hosted_reattachment) = resolve_register_route(
        env,
        &store,
        by,
        replace,
        existing.as_ref(),
        reattachment,
        &verdict,
        captured_route,
    )?;

    let rec = if let Some(route) = route {
        let rpath = resolve_routes_path_for(env);
        let meta = RouteRegistrationMeta {
            replace,
            hosted_id: verdict.effective_hosted_id.as_deref(),
            hydration_generation: verdict.effective_generation.as_deref(),
            hosted_session_verified: verdict.hosted_session_verified,
            unverified_process: verdict.unverified_process,
            workspace_assignment: None,
            hosted_claude_hook: None,
        };
        let (_lock, mut candidate, incumbent_dead_override) =
            lock_standalone_route_registration(&rpath, by, true, &route, &meta)
                .map_err(|error| (1, format!("route registration failed: {error}")))?;
        if !daemon_socket_absent(&sock) {
            drop(_lock);
            drop(store);
            drop(_assignments);
            return Ok(StandaloneExclusiveOutcome::DaemonAppeared);
        }
        if !matches!(
            fl_wire::hub_managed::native_route_reserved(&store, by, &route),
            Ok(false)
        ) {
            return Err((
                1,
                format!("route registration failed: route for `{by}` is reserved by the Hub"),
            ));
        }
        let write_route = candidate
            .workspace_registration_needs_write(&store, by, &route, true)
            .map_err(|error| (1, format!("route registration failed: {error}")))?;
        let prune_roster = !matches!(route, VendorRoute::Muse { .. });
        if write_route
            && let Err(refusal) = candidate.register_workspace_hosted_route_checked(
                RegisterRouteCheckArgs {
                    persona: by.to_owned(),
                    route,
                    explicit: true,
                    replace,
                    hosted_id: verdict.effective_hosted_id.clone(),
                    hydration_generation: verdict.effective_generation.clone(),
                    hosted_session_verified: verdict.hosted_session_verified,
                    unverified_process: verdict.unverified_process,
                    allow_host_probes: cli_host_probes_allowed(),
                    incumbent_dead_override,
                    at: now_at(),
                },
                |name| hosted_codex_assistant_binding(&store, name),
            )
        {
            return Err((1, format!("route registration failed: {}", refusal.message)));
        }
        // Phase 1: stage the route snapshot on the target filesystem BEFORE mutating
        // the registry store so unwritable route directories or non-file targets abort
        // with zero store mutation.
        let staged = if write_route {
            Some(
                candidate
                    .stage_save(Some(&rpath))
                    .map_err(|error| (1, format!("route registration failed: {error}")))?,
            )
        } else {
            None
        };
        // Phase 2: commit the registry assignment under exclusive authority.
        let rec = if let Some(supervisor) = reattachment {
            supervisor.clone()
        } else {
            match store.register_agent_with_policy(args, AgentRegistrationPolicy::MemberOnly) {
                Ok(rec) => rec,
                Err(error) => {
                    drop(staged);
                    return Err(registration_error(error));
                }
            }
        };
        // Phase 3: atomically rename the staged route snapshot; roll back the store
        // assignment under the still-held exclusive authority guard if rename fails.
        if let Some(staged) = staged
            && let Err(error) = staged.commit()
        {
            if reattachment.is_none()
                && let Err(rollback_error) = fl_wire::identity::rollback_member_assignment(
                    &store,
                    existing.as_ref(),
                    &rec,
                    &now_at(),
                )
            {
                return Err((
                    1,
                    format!(
                        "route registration failed: {error}; registry rollback also failed: {rollback_error}"
                    ),
                ));
            }
            return Err((1, format!("route registration failed: {error}")));
        }
        if prune_roster {
            prune_muse_roster(by).map_err(|error| {
                (
                    1,
                    format!(
                        "route registration failed: route registered but Muse boot roster could not be updated: {error}"
                    ),
                )
            })?;
        }
        rec
    } else if let Some(supervisor) = reattachment {
        supervisor.clone()
    } else {
        store
            .register_agent_with_policy(args, AgentRegistrationPolicy::MemberOnly)
            .map_err(registration_error)?
    };

    Ok(StandaloneExclusiveOutcome::Completed(
        finish_register_output(
            Some(&store),
            &rec,
            replace && (reattachment.is_none() || hosted_reattachment),
            &verdict,
            captured_route_pid,
            hosted_identity_dropped,
            hydration_generation_dropped,
            json,
        ),
    ))
}

#[allow(clippy::too_many_arguments)]
fn execute_register_with_hydration_env_output(
    env: &StateEnv<'_>,
    name: String,
    project: String,
    role: String,
    extra_areas: Option<String>,
    replace: bool,
    caller_generation: Option<&str>,
    hosted_id: Option<&str>,
    json: bool,
) -> Result<i32, (i32, String)> {
    let parsed_role = parse_role_selector(&role).map_err(|e| (1, e.to_string()))?;
    let extra_areas_given = extra_areas.is_some();
    let extras: Vec<String> = extra_areas
        .as_deref()
        .map(|csv| {
            csv.split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToOwned::to_owned)
                .collect()
        })
        .unwrap_or_default();
    let (by, _, _) = validate_agent_identity(&name, None).map_err(|error| (1, error))?;
    let captured_route = capture_current_env_route();
    let trimmed_hid = hosted_id.map(str::trim).filter(|s| !s.is_empty());
    let challenger_vendor_from_env = captured_route
        .as_ref()
        .map(|route| route.canonical_vendor().to_owned())
        .or_else(|| {
            std::env::var_os(CLAUDE_SESSION_ID_ENV)
                .is_some_and(|v| !v.is_empty())
                .then(|| "claude".to_owned())
        });
    let chal_adapter = captured_route
        .as_ref()
        .map(RouteAdapter::from_route)
        .or_else(|| {
            challenger_vendor_from_env
                .as_deref()
                .map(RouteAdapter::from_vendor_str)
        })
        .unwrap_or(RouteAdapter::HostCli);
    let env_persona = std::env::var("AGENT_PERSONA")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let has_foreign_agy_env = std::env::var_os(antigravity_route::CONVERSATION_ID_ENV)
        .is_some_and(|v| !v.is_empty())
        || std::env::var_os(antigravity_route::AGENT_ENV).is_some_and(|v| !v.is_empty());

    let hid_persona_mismatch = trimmed_hid.is_some_and(|hid| {
        parse_hosted_identity(hid)
            .map(|(_vendor, hid_persona)| !hid_persona.eq_ignore_ascii_case(&by))
            .unwrap_or(true)
    });
    let persona_mismatch = env_persona
        .as_deref()
        .is_some_and(|p| !p.eq_ignore_ascii_case(&by))
        || hid_persona_mismatch;
    let fence_generation = if persona_mismatch {
        None
    } else {
        caller_generation
    };

    // Route publication is an external effect of the checked assignment. Hold the
    // workspace guard until publication, registration and hydration acknowledgement finish.
    let (store, assignments) = open_registration_registry(env, fence_generation, |_| Ok(true))?;

    let captured_session_id = captured_route
        .as_ref()
        .and_then(VendorRoute::session_identity)
        .map(|(_kind, sid)| sid.to_owned());
    let captured_route_pid = captured_route.as_ref().and_then(VendorRoute::route_pid);
    let verdict = match evaluate_registration_guard(RegistrationGuardArgs {
        env,
        store: Some(&store),
        persona: &by,
        challenger_vendor: challenger_vendor_from_env.as_deref(),
        challenger_adapter: chal_adapter,
        challenger_session_identity: captured_route
            .as_ref()
            .and_then(VendorRoute::session_identity),
        challenger_pid: captured_route_pid,
        raw_hosted_id: trimmed_hid,
        raw_generation: caller_generation,
        env_persona: env_persona.as_deref(),
        has_foreign_agy_env,
        ignore_process_hosted_env: false,
        replace,
        proc_ctx: CallerProcessContext::Register {
            self_pid: std::process::id(),
            captured_route_pid,
            session_id: captured_session_id.as_deref(),
        },
    }) {
        Ok(verdict) => verdict,
        Err(refusal) => {
            record_registration_diagnostic(env, *refusal.diagnostic);
            return Err((1, refusal.message));
        }
    };

    let hosted_identity_dropped = trimmed_hid.is_some() && verdict.effective_hosted_id.is_none();
    let hydration_generation_dropped = caller_generation
        .map(str::trim)
        .is_some_and(|g| !g.is_empty())
        && verdict.effective_generation.is_none();

    let existing = store.agent_by_name(&by).map_err(registration_error)?;
    let (role, extra_areas) = preserve_on_replace(
        existing.as_ref(),
        replace,
        parsed_role.clone(),
        extras.clone(),
        extra_areas_given,
    );
    let args = RegisterAgentArgs {
        display_name: name.clone(),
        email: None,
        project: project.clone(),
        role,
        extra_areas,
        create_area: true,
        replace,
        at: now_at(),
        by: by.clone(),
    };
    if replace || existing.is_none() {
        fl_hub::lifecycle::fence_hydration_register(&store, &by, fence_generation)
            .map_err(|msg| (1, msg))?;
    }
    let reattachment =
        supervisor_reattachment(&args, existing.as_ref()).map_err(registration_error)?;
    let (route, hosted_reattachment) = resolve_register_route(
        env,
        &store,
        &by,
        replace,
        existing.as_ref(),
        reattachment,
        &verdict,
        captured_route.clone(),
    )?;
    let assignment_changes = registration_changes_assignment(&store, existing.as_ref(), &args)
        .map_err(registration_error)?;

    if assignment_changes && reattachment.is_none() {
        let bound_registry = BoundLocalRegistry::from_open(&store, &assignments)?;
        let expected_agent = existing.clone();
        let prune_roster = route
            .as_ref()
            .is_some_and(|r| !matches!(r, VendorRoute::Muse { .. }));
        // Release the CLI's shared authority before asking the daemon (or standalone
        // fallback) to acquire exclusive authority.
        drop(store);
        drop(assignments);
        let daemon_request = route.map(|route| LocalRequest::RegisterWorkspaceAssignment {
            registry: bound_registry.identity.clone(),
            expected_agent,
            args,
            registration: WorkspaceRouteRegistration {
                persona: by.clone(),
                route,
                explicit: true,
                replace,
                hosted_id: verdict.effective_hosted_id.clone(),
                hydration_generation: verdict.effective_generation.clone(),
                hosted_session_verified: verdict.hosted_session_verified,
                unverified_process: verdict.unverified_process,
            },
        });
        if let Some(ref request) = daemon_request {
            let sock = resolve_socket_path(env, None);
            match LocalClient::connect(&sock, DEFAULT_LOCAL_RPC_TIMEOUT) {
                Ok(client) => {
                    return register_assignment_via_daemon(
                        env,
                        client,
                        &bound_registry,
                        request,
                        &by,
                        prune_roster,
                        replace,
                        &verdict,
                        captured_route_pid,
                        hosted_identity_dropped,
                        hydration_generation_dropped,
                        json,
                    );
                }
                Err(err) => {
                    if !(err.kind() == std::io::ErrorKind::NotFound && daemon_socket_absent(&sock))
                    {
                        return Err((
                            1,
                            format!(
                                "route registration failed: cannot connect to the selected Wire daemon: {err}"
                            ),
                        ));
                    }
                }
            }
        }
        return match execute_standalone_exclusive_register(
            env,
            &bound_registry,
            daemon_request.is_some(),
            name,
            project,
            parsed_role,
            extras,
            extra_areas_given,
            &by,
            replace,
            caller_generation,
            fence_generation,
            trimmed_hid,
            challenger_vendor_from_env.as_deref(),
            chal_adapter,
            env_persona.as_deref(),
            has_foreign_agy_env,
            captured_route,
            captured_session_id.as_deref(),
            captured_route_pid,
            json,
        )? {
            StandaloneExclusiveOutcome::Completed(code) => Ok(code),
            StandaloneExclusiveOutcome::DaemonAppeared => {
                let Some(ref request) = daemon_request else {
                    return Err((
                        1,
                        "route registration failed: Wire daemon appeared while waiting for workspace authority; retry"
                            .to_owned(),
                    ));
                };
                let sock = resolve_socket_path(env, None);
                let client =
                    LocalClient::connect(&sock, DEFAULT_LOCAL_RPC_TIMEOUT).map_err(|err| {
                        (
                            1,
                            format!(
                                "route registration failed: Wire daemon appeared while waiting for workspace authority, and cannot connect: {err}"
                            ),
                        )
                    })?;
                register_assignment_via_daemon(
                    env,
                    client,
                    &bound_registry,
                    request,
                    &by,
                    prune_roster,
                    replace,
                    &verdict,
                    captured_route_pid,
                    hosted_identity_dropped,
                    hydration_generation_dropped,
                    json,
                )
            }
        };
    }

    if let Some(route) = route {
        record_caller_route_with_provenance_meta(
            env,
            &by,
            route,
            true,
            RouteRegistrationMeta {
                replace,
                hosted_id: verdict.effective_hosted_id.as_deref(),
                hydration_generation: verdict.effective_generation.as_deref(),
                hosted_session_verified: verdict.hosted_session_verified,
                unverified_process: verdict.unverified_process,
                workspace_assignment: Some(WorkspaceRouteAssignment {
                    store: &store,
                    guard: &assignments,
                    expected_agent: existing.as_ref(),
                }),
                hosted_claude_hook: None,
            },
        )
        .map_err(|error| (1, format!("route registration failed: {error}")))?;
    }

    let result = if let Some(supervisor) = reattachment {
        Ok(supervisor.clone())
    } else {
        store.register_agent_with_policy(args, AgentRegistrationPolicy::MemberOnly)
    };
    match result {
        Ok(rec) => Ok(finish_register_output(
            Some(&store),
            &rec,
            replace && (reattachment.is_none() || hosted_reattachment),
            &verdict,
            captured_route_pid,
            hosted_identity_dropped,
            hydration_generation_dropped,
            json,
        )),
        Err(error) => Err(registration_error(error)),
    }
}

fn run_listen_loop(env: &StateEnv<'_>, explicit_from: Option<&str>) -> Result<i32, (i32, String)> {
    let persona = resolve_caller(env, explicit_from, None);
    let sock = resolve_socket_path(env, None);
    if let Ok(mut sub) = LocalClient::connect(&sock, DEFAULT_LOCAL_RPC_TIMEOUT)
        && sub.subscribe(Some(persona.clone()), None).is_ok()
    {
        loop {
            if let Some(LocalEvent::Message { message }) = sub
                .wait_for_event(Duration::from_secs(60))
                .map_err(|e| (1, e))?
            {
                println!(
                    "[{}] {} -> {}: {}\n{}",
                    message.id, message.sender_name, persona, message.subject, message.body
                );
            }
        }
    }
    let mut seen = std::collections::BTreeSet::new();
    loop {
        let items = execute_read(
            env,
            WireFilter {
                recipient: Some(persona.clone()),
                unread_only: true,
                thread_id: None,
                correlation_id: None,
                limit: None,
            },
            false,
        )
        .map_err(|e| (1, e))?;
        for item in items {
            if seen.insert(item.message.id.clone()) {
                print_inbox_items(&[item], false);
            }
        }
        std::thread::sleep(Duration::from_millis(200));
    }
}

fn print_sent(msg: &WireMessage, receipts: &[DeliveryReceipt], json: bool) {
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "message": msg,
                "receipts": receipts,
            }))
            .unwrap()
        );
    } else {
        let rcpt_list = receipts
            .iter()
            .map(|r| format!("{}:{}", r.recipient_name, r.status.as_wire()))
            .collect::<Vec<_>>()
            .join(",");
        println!(
            "sent\t{}\tthread={}\tto={}\treceipts=[{}]",
            msg.id, msg.thread_id, msg.to, rcpt_list
        );
    }
}

fn print_inbox_items(items: &[WireInboxItem], json: bool) {
    if json {
        let legacy_items: Vec<Value> = items.iter().map(inbox_item_to_json).collect();
        println!("{}", serde_json::to_string_pretty(&legacy_items).unwrap());
    } else {
        for item in items {
            println!(
                "[{}] {} -> {} ({}/{} status={}): {}\n{}",
                item.message.id,
                item.message.sender_name,
                item.receipt.recipient_name,
                item.message.kind.as_wire(),
                item.message.urgency.as_wire(),
                item.receipt.status.as_wire(),
                item.message.subject,
                item.message.body
            );
        }
    }
}

pub fn inbox_item_to_json(item: &WireInboxItem) -> Value {
    json!({
        "id": item.message.id,
        "thread_id": item.message.thread_id,
        "reply_to": item.message.reply_to,
        "correlation_id": item.message.correlation_id,
        "sender": item.message.sender_name,
        "to": item.message.to,
        "recipient": item.receipt.recipient_name,
        "recipient_id": item.receipt.recipient_id,
        "kind": item.message.kind,
        "urgency": item.message.urgency,
        "durable": item.message.durable,
        "timestamp": item.message.created_at,
        "subject": item.message.subject,
        "body": item.message.body,
        "status": item.receipt.status,
    })
}

fn dispatch_diagnostics_summary(
    diagnostics: Option<&fl_wire::dispatch_diagnostics::DispatchDiagnostics>,
) -> String {
    let Some(diagnostics) = diagnostics else {
        return "dispatch_diagnostics=unavailable".into();
    };
    let mut reasons = std::collections::BTreeMap::<String, usize>::new();
    for row in &diagnostics.records {
        // Derive labels from the wire enum rather than duplicate its vocabulary.
        let label = serde_json::to_value(row.decisive_reason).unwrap();
        *reasons
            .entry(label.as_str().unwrap().to_owned())
            .or_default() += 1;
    }
    use fl_wire::dispatch_diagnostics::FenceRecoveryOutcome::{
        SeatBusy, WaitingForDelay, WaitingForWorker,
    };
    let mut waiting = Vec::new();
    let mut needs_attention = Vec::new();
    let mut busy_since = Vec::new();
    for row in &diagnostics.fence_recovery_attention {
        let Some(recipient) = fl_wire::identity::normalize_persona(&row.recipient) else {
            continue;
        };
        let reason = row.reason_label();
        if let Some(at) = row.busy_since.as_ref() {
            busy_since.push(format!("{recipient}={at}"));
        }
        let exhausted = if row.exhausted { ":exhausted" } else { "" };
        let group = match row.outcome {
            WaitingForDelay | WaitingForWorker | SeatBusy => &mut waiting,
            _ => &mut needs_attention,
        };
        group.push(format!("{recipient}:{reason}{exhausted}"));
    }
    // Ring insertion order defines the latest observed streak for each recipient.
    let mut last_busy_probe_counts = std::collections::BTreeMap::new();
    for row in &diagnostics.fence_recovery_attempts {
        if row.outcome == SeatBusy
            && let Some(recipient) = fl_wire::identity::normalize_persona(&row.recipient)
        {
            last_busy_probe_counts.insert(recipient, row.busy_probe_count);
        }
    }
    let last_busy_probe_counts = last_busy_probe_counts
        .into_iter()
        .filter_map(|(recipient, count)| count.map(|count| format!("{recipient}:{count}")))
        .collect();
    let recovery_status = [
        ("fence_recovery_needs_attention", needs_attention),
        ("fence_recovery_waiting", waiting),
        ("fence_recovery_busy_since", busy_since),
        (
            "fence_recovery_last_busy_probe_counts",
            last_busy_probe_counts,
        ),
    ]
    .into_iter()
    .filter(|(_, rows)| !rows.is_empty())
    .map(|(label, rows)| format!("\t{label}={}", rows.join(",")))
    .collect::<String>();
    let reasons = reasons
        .into_iter()
        .map(|(reason, count)| format!("{reason}={count}"))
        .collect::<Vec<_>>()
        .join(",");
    format!(
        "dispatch_diagnostics=available\tholds={}\tglobal_capacity_exhausted={}\tomitted_evidence={}\tdiagnostics_partial={}\tomitted_evidence_saturated={}\tdecisive_reasons={}{recovery_status}",
        diagnostics.records.len(),
        diagnostics.global_capacity_exhausted,
        diagnostics.omitted_evidence_total,
        diagnostics.diagnostics_partial,
        diagnostics.omitted_evidence_total_saturated,
        reasons,
    )
}

fn registration_diagnostics_summary(diagnostics: &[RouteRegistrationDiagnostic]) -> String {
    if diagnostics.is_empty() {
        return String::new();
    }
    let refused: u64 = diagnostics
        .iter()
        .filter(|d| d.outcome == RegistrationDiagnosticOutcome::Refused)
        .map(|d| d.count.max(1))
        .sum();
    let replaced: u64 = diagnostics
        .iter()
        .filter(|d| d.outcome == RegistrationDiagnosticOutcome::Replaced)
        .map(|d| d.count.max(1))
        .sum();
    let total = refused.saturating_add(replaced);
    if let Some(latest) = diagnostics.last() {
        let outcome = serde_json::to_value(latest.outcome)
            .ok()
            .and_then(|v| v.as_str().map(str::to_owned))
            .unwrap_or_else(|| "unknown".into());
        let reason = serde_json::to_value(latest.reason)
            .ok()
            .and_then(|v| v.as_str().map(str::to_owned))
            .unwrap_or_else(|| "unknown".into());
        format!(
            "\tregistration_diagnostics={total}(refused={refused},replaced={replaced},latest={}:{outcome}:{reason})",
            latest.persona
        )
    } else {
        String::new()
    }
}

fn insert_recipient_backlog(payload: &mut Value, backlog: Option<&[RecipientBacklog]>) {
    match backlog {
        Some([]) => {}
        Some(rows) => payload["recipient_backlog"] = json!(rows),
        None => payload["recipient_backlog"] = Value::Null,
    }
}

fn recipient_backlog_summary(backlog: Option<&[RecipientBacklog]>) -> String {
    let Some(rows) = backlog else {
        return "\trecipient_backlog=unavailable".into();
    };
    if rows.is_empty() {
        return String::new();
    }
    let formatted = rows
        .iter()
        .map(|row| {
            format!(
                "{}({}:durable={},transient={})",
                sanitize_status_inline(&row.recipient),
                row.assignment.as_str(),
                row.durable_count,
                row.transient_count,
            )
        })
        .collect::<Vec<_>>()
        .join(",");
    format!("\trecipient_backlog={formatted}")
}

fn pending_recipients_summary(pending: &[fl_wire::daemon::RecipientPendingSummary]) -> String {
    if pending.is_empty() {
        return String::new();
    }
    let formatted = pending
        .iter()
        .map(|row| {
            let age = row
                .oldest_pending_age_ms
                .map(|ms| format!("{ms}ms"))
                .unwrap_or_else(|| "unknown".into());
            let mut details = format!("oldest_age={age}");
            if row.awaiting_daemon_count > 0 {
                let awaiting_age = row
                    .oldest_awaiting_daemon_age_ms
                    .map(|ms| format!("{ms}ms"))
                    .unwrap_or_else(|| "unknown".into());
                details.push_str(&format!(
                    ",awaiting_daemon={}(oldest_age={awaiting_age})",
                    row.awaiting_daemon_count
                ));
            }
            if let Some(reason) = row.hold_reason {
                let reason_str = serde_json::to_value(reason)
                    .ok()
                    .and_then(|v| v.as_str().map(str::to_owned))
                    .unwrap_or_else(|| "unknown".into());
                details.push_str(&format!(",hold={reason_str}"));
            }
            format!("{}:{}({details})", row.recipient, row.pending_count)
        })
        .collect::<Vec<_>>()
        .join(",");
    format!("\tpending_recipients={formatted}")
}

fn sanitize_status_inline(text: &str) -> String {
    text.chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect::<String>()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

fn format_codex_route_queue(row: &fl_wire::daemon::CodexRouteQueueStatus) -> String {
    let label = match row.project.as_deref().filter(|p| !p.trim().is_empty()) {
        Some(project) => format!(
            "{}[{}]",
            sanitize_status_inline(&row.persona),
            sanitize_status_inline(project)
        ),
        None => sanitize_status_inline(&row.persona),
    };
    let detail = match &row.queue {
        fl_wire::daemon::CodexQueueInspection::Known {
            depth,
            has_more,
            estimated_oldest_age_secs,
            ..
        } => {
            let depth_str = if *has_more {
                format!("at least {depth} queued")
            } else {
                format!("{depth} queued")
            };
            match estimated_oldest_age_secs {
                Some(secs) => format!("{depth_str}, oldest ~{secs}s (estimated from queue id)"),
                None => depth_str,
            }
        }
        fl_wire::daemon::CodexQueueInspection::Unknown { reason, .. } => {
            let clean = sanitize_status_inline(reason);
            if clean.is_empty() {
                "unknown".to_string()
            } else {
                format!("unknown ({clean})")
            }
        }
        fl_wire::daemon::CodexQueueInspection::Unsupported => {
            "unknown (unsupported queue state)".to_string()
        }
    };
    format!("{label}: {detail}")
}

fn codex_queues_summary(queues: &[fl_wire::daemon::CodexRouteQueueStatus]) -> String {
    if queues.is_empty() {
        return String::new();
    }
    let formatted = queues
        .iter()
        .map(format_codex_route_queue)
        .collect::<Vec<_>>()
        .join("; ");
    format!("\tcodex_queues={formatted}")
}

#[cfg(test)]
pub(crate) mod tests {
    #[test]
    fn wire_status_text_shows_retained_fence_recovery_attention() {
        let diagnostics = serde_json::from_value(json!({
            "schema_version": 1,
            "instance_nonce": null,
            "instance_started_at": At::from_unix_millis(0),
            "scope": "daemon_lifetime",
            "records": [],
            "global_capacity_exhausted": false,
            "diagnostics_partial": false,
            "omitted_evidence_total": 0,
            "omitted_evidence_total_saturated": false,
            "fence_recovery_attempts": [
                {"recipient": "Den", "attempt": 1, "limit": 3, "at": "2026-11-26T00:13:00.000Z", "outcome": "seat_busy", "busy_probe_count": 8},
                {"recipient": "den", "attempt": 1, "limit": 3, "at": "2026-11-26T00:13:00.000Z", "outcome": "released"},
                {"recipient": "den", "attempt": 1, "limit": 3, "at": "2026-11-26T00:12:34.567Z", "outcome": "seat_busy", "busy_probe_count": 2},
                {"recipient": "sera", "attempt": 1, "limit": 3, "at": "2026-11-26T01:00:00.000Z", "outcome": "seat_busy", "busy_probe_count": 5},
                {"recipient": "sera", "attempt": 1, "limit": 3, "at": "2026-11-26T01:00:00.000Z", "outcome": "released"},
                {"recipient": "eve", "attempt": 1, "limit": 3, "at": "2026-11-26T01:05:41.000Z", "outcome": "seat_busy", "busy_probe_count": 12},
                {"recipient": "max", "attempt": 1, "limit": 3, "at": "2026-11-26T01:05:41.000Z", "outcome": "seat_busy"},
                {"recipient": "/private/path", "attempt": 1, "limit": 3, "at": "2026-11-26T01:05:41.000Z", "outcome": "seat_busy", "busy_probe_count": 4},
            ],
            "fence_recovery_attention": [
                {"recipient": "feira", "outcome": "vendor_sign_in", "exhausted": true},
                {"recipient": "ada", "outcome": "dead_route", "exhausted": false},
                {"recipient": "ferris", "outcome": "hosted_binding_unavailable", "exhausted": false},
                {"recipient": "jarvis", "outcome": "hosted_capture_unavailable", "exhausted": false},
                {"recipient": "ari", "outcome": "waiting_for_delay", "exhausted": false},
                {"recipient": "bea", "outcome": "waiting_for_worker", "exhausted": false},
                {"recipient": "cal", "outcome": "recovery_disabled", "exhausted": false},
                {"recipient": "den", "outcome": "seat_busy", "exhausted": true, "busy_since": "2026-11-26T00:12:34.567Z"},
                {"recipient": "eve", "outcome": "seat_busy_prolonged", "exhausted": false, "busy_since": "2026-11-26T01:00:00.000Z", "busy_elapsed_ms": 341_000},
                {"recipient": "max", "outcome": "seat_busy_prolonged", "exhausted": false},
                {"recipient": "eli", "outcome": "dialog_waiting", "exhausted": false},
                {"recipient": "gia", "outcome": "composer_draft", "exhausted": false},
                {"recipient": "hal", "outcome": "blank_screen", "exhausted": false},
                {"recipient": "ira", "outcome": "host_probes_disabled", "exhausted": false},
                {"recipient": "jan", "outcome": "hosted_leader_pid_unavailable", "exhausted": false},
                {"recipient": "kim", "outcome": "receipt_bookkeeping_failed", "exhausted": false},
                {"recipient": "lee", "outcome": "replay_worker_failed", "exhausted": false},
                {"recipient": "/private/path", "outcome": "inconclusive", "exhausted": false},
            ],
        }))
        .unwrap();
        let summary = dispatch_diagnostics_summary(Some(&diagnostics));
        assert!(summary.contains(
            "\tfence_recovery_needs_attention=feira:vendor sign-in screen:exhausted,ada:dead route,ferris:no hosted stream binding,jarvis:hosted screen capture unavailable"
        ));
        let (attention, waiting_and_history) =
            summary.split_once("\tfence_recovery_waiting=").unwrap();
        let (waiting, busy_since_and_history) = waiting_and_history
            .split_once("\tfence_recovery_busy_since=")
            .unwrap();
        let (busy_since, last_busy_probe_counts) = busy_since_and_history
            .split_once("\tfence_recovery_last_busy_probe_counts=")
            .unwrap();
        assert_eq!(
            waiting,
            "ari:waiting for the recovery delay,bea:waiting for a delivery worker slot,den:seat is in a turn:exhausted"
        );
        assert_eq!(
            busy_since,
            "den=2026-11-26T00:12:34.567Z,eve=2026-11-26T01:00:00.000Z"
        );
        assert_eq!(last_busy_probe_counts, "den:2,eve:12,sera:5");
        assert!(attention.contains("eve:seat has been in a turn for 5m 41s"));
        assert!(attention.contains("max:seat is still in a turn"));
        for entry in [
            "cal:timed recovery is disabled",
            "eli:a dialog waits for input",
            "gia:the composer holds a draft",
            "hal:hosted screen is blank",
            "ira:host probes are disabled",
            "jan:no recorded hosted leader PID",
            concat!(
                "kim:receipt bookkeeping failed. Timed replay stopped. ",
                "ACK leaves the fence in place. Change the route identity or restart the Wire daemon."
            ),
            concat!(
                "lee:replay worker failed. Timed replay stopped. ",
                "ACK leaves the fence in place. Change the route identity or restart the Wire daemon."
            ),
        ] {
            assert!(summary.contains(entry), "{summary}");
        }
        assert!(!summary.contains("/private/path"));
    }

    fn test_send_args() -> SendWireArgs {
        SendWireArgs {
            id: None,
            sender_id: None,
            sender_name: "ada".into(),
            sender_host: None,
            to: WireAddress::AgentName("bob".into()),
            kind: MessageKind::Mail,
            urgency: MessageUrgency::Normal,
            durable: true,
            subject: "hello".into(),
            body: "test".into(),
            reply_to: None,
            thread_id: None,
            deadline_at: None,
            at: now_at(),
        }
    }

    #[test]
    fn connected_send_without_a_response_reports_the_transmitted_id_and_does_not_open_the_store() {
        use std::io::{BufRead, BufReader};
        use std::os::unix::net::UnixListener;

        let rig = HookRig::new(Some("ada"));
        let listener = UnixListener::bind(rig.dir.path().join("none.sock")).unwrap();
        let server = std::thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let mut line = String::new();
            BufReader::new(stream).read_line(&mut line).unwrap();
            let request: LocalRequest = serde_json::from_str(&line).unwrap();
            let LocalRequest::Send { args } = request else {
                panic!("expected send")
            };
            args.id.expect("client generated message id")
        });
        let env = StateEnv {
            explicit_db: Some(&rig.db),
            default_store: &rig.db,
            cfg: &rig.cfg,
            cwd: rig.dir.path(),
        };
        let err = execute_send(&env, test_send_args()).unwrap_err();
        let sent_id = server.join().unwrap();
        assert!(err.contains(sent_id.as_str()), "{err}");
        assert!(err.contains("may already be delivered"), "{err}");
        assert!(!rig.db.exists());
        assert!(!rig.db.with_extension("fls").exists());
    }

    #[test]
    fn connected_send_timeout_preserves_caller_id_without_opening_store() {
        use std::io::{BufRead, BufReader};
        use std::os::unix::net::UnixListener;
        use std::sync::mpsc;

        let rig = HookRig::new(Some("ada"));
        let listener = UnixListener::bind(rig.dir.path().join("none.sock")).unwrap();
        let (release_tx, release_rx) = mpsc::channel();
        let server = std::thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let mut reader = BufReader::new(stream);
            let mut line = String::new();
            reader.read_line(&mut line).unwrap();
            let LocalRequest::Send { args } = serde_json::from_str(&line).unwrap() else {
                panic!("expected send");
            };
            let id = args.id.unwrap();
            release_rx.recv().unwrap();
            id
        });
        let env = StateEnv {
            explicit_db: Some(&rig.db),
            default_store: &rig.db,
            cfg: &rig.cfg,
            cwd: rig.dir.path(),
        };
        let mut args = test_send_args();
        let id = parse_message_id("01900000-0000-7000-8000-000000000001").unwrap();
        args.id = Some(id.clone());
        let error = execute_send(&env, args).unwrap_err();
        release_tx.send(()).unwrap();
        assert_eq!(server.join().unwrap(), id);
        assert!(error.contains(id.as_str()), "{error}");
        assert!(error.contains("may already be delivered"), "{error}");
        assert!(!rig.db.exists());
        assert!(!rig.db.with_extension("fls").exists());
    }

    #[test]
    fn connected_send_with_unexpected_response_is_ambiguous_without_opening_store() {
        use std::io::{BufRead, BufReader, Write};
        use std::os::unix::net::UnixListener;

        let rig = HookRig::new(Some("ada"));
        let listener = UnixListener::bind(rig.dir.path().join("none.sock")).unwrap();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut line = String::new();
            BufReader::new(stream.try_clone().unwrap())
                .read_line(&mut line)
                .unwrap();
            let LocalRequest::Send { args } = serde_json::from_str(&line).unwrap() else {
                panic!("expected send");
            };
            stream
                .write_all(b"{\"status\":\"route_registered\"}\n")
                .unwrap();
            args.id.unwrap()
        });
        let env = StateEnv {
            explicit_db: Some(&rig.db),
            default_store: &rig.db,
            cfg: &rig.cfg,
            cwd: rig.dir.path(),
        };
        let error = execute_send(&env, test_send_args()).unwrap_err();
        let id = server.join().unwrap();
        assert!(error.contains(id.as_str()), "{error}");
        assert!(error.contains("may already be delivered"), "{error}");
        assert!(error.contains("unexpected daemon response"), "{error}");
        assert!(!rig.db.exists());
        assert!(!rig.db.with_extension("fls").exists());
    }

    #[test]
    fn missing_daemon_uses_direct_store_with_caller_generated_id() {
        let rig = HookRig::new(Some("ada"));
        let env = StateEnv {
            explicit_db: Some(&rig.db),
            default_store: &rig.db,
            cfg: &rig.cfg,
            cwd: rig.dir.path(),
        };
        let (sent, _) = execute_send(&env, test_send_args()).unwrap();
        assert!(sent.id.as_str().starts_with("urn:uuid:"));
        assert_eq!(
            env.open_for_scope(Some(&StateScope::Workspace))
                .unwrap()
                .get_wire_message(&sent.id)
                .unwrap()
                .unwrap()
                .id,
            sent.id
        );
    }

    #[test]
    fn offline_read_ack_preserves_a_prior_durable_reply() {
        let rig = HookRig::new(Some("ada"));
        let env = StateEnv {
            explicit_db: Some(&rig.db),
            default_store: &rig.db,
            cfg: &rig.cfg,
            cwd: rig.dir.path(),
        };
        let store = env.open_for_scope(Some(&StateScope::Workspace)).unwrap();
        let at = At::from_unix_millis;
        let register = |replace, timestamp| {
            store
                .register_agent(RegisterAgentArgs {
                    display_name: "bob".into(),
                    email: None,
                    project: "fixture".into(),
                    role: AgentRole::Assistant,
                    extra_areas: vec![],
                    create_area: true,
                    replace,
                    at: at(timestamp),
                    by: "test".into(),
                })
                .unwrap()
        };
        let bob = register(false, 1);
        let (ask, _) = store
            .send_wire(SendWireArgs {
                sender_name: "bob".into(),
                to: WireAddress::AgentName("ada".into()),
                kind: MessageKind::Ask,
                at: at(2),
                ..test_send_args()
            })
            .unwrap();
        let (reply, original) = store
            .send_wire_awaiting_daemon(SendWireArgs {
                kind: MessageKind::Reply,
                reply_to: Some(ask.id),
                at: at(3),
                ..test_send_args()
            })
            .unwrap();
        store.retire_agent(&bob.id, at(4), "test").unwrap();
        let filter = WireFilter {
            recipient: Some("bob".into()),
            unread_only: true,
            ..Default::default()
        };
        assert!(
            read_from_workspace(&store, filter.clone(), true)
                .unwrap()
                .is_empty()
        );
        assert_eq!(register(true, 5).id, bob.id);
        let (fresh, _) = store
            .send_wire_awaiting_daemon(SendWireArgs {
                at: at(6),
                ..test_send_args()
            })
            .unwrap();

        let acked = read_from_workspace(&store, filter.clone(), true).unwrap();
        assert_eq!(acked.len(), 1);
        assert_eq!(acked[0].message.id, fresh.id);
        assert_eq!(acked[0].receipt.status, DeliveryStatus::Acked);
        let remaining = read_from_workspace(&store, filter, false).unwrap();
        assert_eq!(remaining.len(), 1);
        assert_eq!(remaining[0].message, reply);
        assert!(remaining[0].message.durable);
        assert_eq!(remaining[0].receipt, original[0]);

        let recipient_id = bob.id.0;
        assert_eq!(
            inbox_item_to_json(&remaining[0])["recipient_id"],
            recipient_id.as_str()
        );
        let alias = fl_core::ferrowire::fallback_agent_iri("bob");
        let error = execute_ack_exact(&env, reply.id.clone(), alias.clone()).unwrap_err();
        assert!(error.contains(alias.as_str()), "{error}");
        assert_eq!(store.list_wire_receipts(&reply.id).unwrap(), original);
        let acked = execute_ack_exact(&env, reply.id.clone(), recipient_id.clone()).unwrap();
        assert_eq!(acked.len(), 1);
        assert_eq!(acked[0].status, DeliveryStatus::Acked);
        assert_eq!(acked[0].attempts, 0);
        assert_eq!(acked[0].recipient_id, recipient_id);
        assert_eq!(
            execute_ack_exact(&env, reply.id, recipient_id).unwrap(),
            acked
        );
    }

    #[test]
    fn wire_ack_exact_rejects_for_and_multiple_message_ids() {
        #[derive(Parser)]
        struct WireTestCli {
            #[command(subcommand)]
            cmd: WireCmd,
        }

        let id = "00000000-0000-7000-8000-000000000001";
        let recipient = "urn:fl:agent:bob";
        let parsed = WireTestCli::try_parse_from([
            "fl-wire",
            "ack",
            id,
            "--recipient-id",
            recipient,
            "--for",
            "bob",
        ]);
        assert_eq!(
            parsed.err().unwrap().kind(),
            clap::error::ErrorKind::ArgumentConflict
        );

        let rig = HookRig::new(Some("ada"));
        let env = StateEnv {
            explicit_db: Some(&rig.db),
            default_store: &rig.db,
            cfg: &rig.cfg,
            cwd: rig.dir.path(),
        };
        let cli =
            WireTestCli::try_parse_from(["fl-wire", "ack", id, id, "--recipient-id", recipient])
                .unwrap();
        let error = run(&env, cli.cmd).unwrap_err();
        assert!(error.1.contains("exactly one"), "{error:?}");
    }

    #[test]
    fn wire_and_agent_msg_send_do_not_expose_retry_id() {
        #[derive(Parser)]
        struct WireTestCli {
            #[command(subcommand)]
            cmd: WireCmd,
        }
        let retry_id = "01900000-0000-7000-8000-000000000001";
        let wire = WireTestCli::try_parse_from([
            "fl-wire", "send", "bob", "hello", "body", "--id", retry_id,
        ]);
        assert_eq!(
            wire.err().unwrap().kind(),
            clap::error::ErrorKind::UnknownArgument
        );
        let agent = AgentMsgCli::try_parse_from([
            "agent-msg",
            "send",
            "bob",
            "hello",
            "body",
            "--id",
            retry_id,
        ]);
        assert_eq!(
            agent.err().unwrap().kind(),
            clap::error::ErrorKind::UnknownArgument
        );
        let wire =
            WireTestCli::try_parse_from(["fl-wire", "send", "bob", "hello", "body"]).unwrap();
        assert!(matches!(wire.cmd, WireCmd::Send { .. }));
        let agent =
            AgentMsgCli::try_parse_from(["agent-msg", "send", "bob", "hello", "body"]).unwrap();
        assert!(matches!(agent.cmd, AgentMsgCmd::Send { .. }));
    }
    #[test]
    fn a_rejected_daemon_registration_keeps_the_muse_roster_entry() {
        use std::io::{BufRead, BufReader, Write};
        use std::os::unix::net::UnixListener;
        let rig = HookRig::new(Some("ada"));
        let path = rig.home().join(".config/muse/active-sessions.json");
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, r#"{"ada":{"session_id":"keep"}}"#).unwrap();
        let listener = UnixListener::bind(rig.dir.path().join("none.sock")).unwrap();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut line = String::new();
            BufReader::new(stream.try_clone().unwrap())
                .read_line(&mut line)
                .unwrap();
            stream
                .write_all(b"{\"status\":\"error\",\"message\":\"registration refused\"}\n")
                .unwrap();
        });
        let env = StateEnv {
            explicit_db: Some(&rig.db),
            default_store: &rig.db,
            cfg: &rig.cfg,
            cwd: rig.dir.path(),
        };
        let result = record_caller_route_with_provenance(
            &env,
            "ada",
            VendorRoute::Codex {
                thread_id: "new".into(),
                cwd: None,
            },
            true,
        );
        server.join().unwrap();
        assert!(result.is_err());
        let roster: Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
        assert_eq!(roster["ada"]["session_id"], "keep");
    }

    #[test]
    fn standalone_raw_route_requires_the_workspace_fence_and_preserves_supervisor_routes() {
        let rig = HookRig::new(Some("ada"));
        let env = StateEnv {
            explicit_db: Some(&rig.db),
            default_store: &rig.db,
            cfg: &rig.cfg,
            cwd: rig.dir.path(),
        };
        let registry = env.open_for_scope(Some(&StateScope::Workspace)).unwrap();
        registry
            .register_agent(RegisterAgentArgs {
                display_name: "Ada".into(),
                email: None,
                project: "sample".into(),
                role: AgentRole::Lead,
                extra_areas: vec![],
                create_area: true,
                replace: false,
                at: now_at(),
                by: "owner".into(),
            })
            .unwrap();
        let route = VendorRoute::Codex {
            thread_id: "installed-thread".into(),
            cwd: None,
        };
        let register = |name| record_caller_route_with_provenance(&env, name, route.clone(), true);
        assert!(
            register("ada")
                .unwrap_err()
                .contains("verified hosted assignment")
        );
        let path = rig.routes_path();
        assert!(!path.exists());

        let mut routes = RouteTable::default();
        routes.upsert_explicit("ada", route.clone(), now_at());
        routes.save(Some(&path)).unwrap();
        let before = std::fs::read(&path).unwrap();
        let owner = RegistryAuthorityGuard::acquire(&registry, true).unwrap();
        assert!(
            register("ada")
                .unwrap_err()
                .contains("operation is in progress")
        );
        drop(owner);
        register("ada").unwrap();
        assert!(
            register("alias")
                .unwrap_err()
                .contains("workspace supervisor")
        );
        assert_eq!(std::fs::read(path).unwrap(), before);
    }

    #[test]
    fn registering_a_non_muse_route_prunes_only_that_personas_muse_roster_entry() {
        let rig = HookRig::new(Some("ada"));
        let path = rig.home().join(".config/muse/active-sessions.json");
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(
            &path,
            r#"{"ada":{"session_id":"old"},"bob":{"session_id":"keep"}}"#,
        )
        .unwrap();
        let env = StateEnv {
            explicit_db: Some(&rig.db),
            default_store: &rig.db,
            cfg: &rig.cfg,
            cwd: rig.dir.path(),
        };
        record_caller_route_with_provenance(
            &env,
            "ada",
            VendorRoute::Codex {
                thread_id: "new".into(),
                cwd: None,
            },
            true,
        )
        .unwrap();
        let roster: Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
        assert!(roster.get("ada").is_none());
        assert_eq!(roster["bob"]["session_id"], "keep");
        assert!(
            RouteTable::load(Some(&rig.routes_path()))
                .get("ada")
                .unwrap()
                .explicit
        );
    }

    #[test]
    fn unregister_removes_the_route_and_muse_roster_entry() {
        let rig = HookRig::new(Some("ada"));
        let env = StateEnv {
            explicit_db: Some(&rig.db),
            default_store: &rig.db,
            cfg: &rig.cfg,
            cwd: rig.dir.path(),
        };
        let store = env.open_for_scope(Some(&StateScope::Workspace)).unwrap();
        store
            .register_agent(RegisterAgentArgs {
                display_name: "Ada".into(),
                email: None,
                project: "ferroloop".into(),
                role: AgentRole::Assistant,
                extra_areas: vec![],
                create_area: true,
                replace: false,
                at: now_at(),
                by: "ada".into(),
            })
            .unwrap();
        let owner = RegistryAuthorityGuard::acquire(&store, true).unwrap();
        drop(store);
        let path = rig.home().join(".config/muse/active-sessions.json");
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(
            &path,
            r#"{"ada":{"session_id":"old"},"bob":{"session_id":"keep"}}"#,
        )
        .unwrap();
        rig.seed("ada", grok_route("old"));
        let unregister = || AgentMsgCli::parse_from(["agent-msg", "unregister", "Ada"]);
        let (_, error) = run_agent_msg(&env, unregister()).unwrap_err();
        assert!(error.contains("operation is in progress"));
        assert!(rig.route_of("ada").is_some());
        let store = env.open_for_scope(Some(&StateScope::Workspace)).unwrap();
        assert_eq!(
            store.agent_by_name("ada").unwrap().unwrap().status,
            AgentStatus::Active
        );
        drop(store);
        drop(owner);
        let cli = unregister();
        assert_eq!(run_agent_msg(&env, cli).unwrap(), 0);
        assert!(
            RouteTable::load(Some(&rig.routes_path()))
                .get("ada")
                .is_none()
        );
        let roster: Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
        assert!(roster.get("ada").is_none());
        assert_eq!(roster["bob"]["session_id"], "keep");
    }

    #[test]
    fn agent_retire_evicts_the_retired_personas_route() {
        let rig = HookRig::new(Some("ada"));
        let env = StateEnv {
            explicit_db: Some(&rig.db),
            default_store: &rig.db,
            cfg: &rig.cfg,
            cwd: rig.dir.path(),
        };
        let store = env.open_for_scope(Some(&StateScope::Workspace)).unwrap();
        store
            .register_agent(RegisterAgentArgs {
                display_name: "Ada".into(),
                email: None,
                project: "ferroloop".into(),
                role: AgentRole::Assistant,
                extra_areas: vec![],
                create_area: true,
                replace: false,
                at: now_at(),
                by: "ada".into(),
            })
            .unwrap();
        rig.seed("ada", grok_route("old"));
        crate::cmd::agent::run(
            &store,
            crate::cmd::agent::AgentCmd::Retire {
                agent: "Ada".into(),
                by: "owner".into(),
                json: false,
            },
        )
        .unwrap();
        assert!(
            RouteTable::load(Some(&rig.routes_path()))
                .get("ada")
                .is_none()
        );
        assert!(
            fl_wire::identity::load_retired_personas(None).contains("ada"),
            "fl agent retire must sync retired_personas in decommission sidecar"
        );

        crate::cmd::agent::run(
            &store,
            crate::cmd::agent::AgentCmd::Register {
                name: "Ada".into(),
                project: "ferroloop".into(),
                role: "assistant".into(),
                create_area: false,
                extra_areas: vec![],
                email: None,
                replace: true,
                by: "ada".into(),
                json: false,
            },
        )
        .unwrap();
        assert!(
            !fl_wire::identity::load_retired_personas(None).contains("ada"),
            "fl agent register --replace must clear retired_personas in decommission sidecar"
        );
    }
    #[test]
    fn antigravity_registration_must_confirm_the_expected_conversation() {
        let store = fl_core::MemStore::default();
        let generation = fl_hub::lifecycle::next_hydration_generation();
        let native = "9f17944d-774a-401a-8621-fdc640c17f93";
        let record = serde_json::from_value(json!({
            "session_id":"antigravity:ada", "persona":"ada", "project":"ferroloop",
            "role":"assistant", "vendor":antigravity_route::VENDOR_ID, "node_id":"local",
            "hosted":true, "status":"running", "restart_policy":"on-failure", "restart_count":1,
            "hydration_dispatched":true, "hydration_generation":generation,
            "vendor_session_id":native, "created_at_ms":1, "updated_at_ms":2
        }))
        .unwrap();
        fl_hub::lifecycle::persist_hosted_session(&store, &record, "test").unwrap();
        for session_id in [
            None,
            Some("bba9c457-414d-44e8-a730-796f1155b30e"),
            Some(native),
        ] {
            let result = verify_hosted_session_in_store(
                &store,
                antigravity_route::VENDOR_ID,
                "ada",
                Some("antigravity:ada"),
                Some(&generation),
                CallerProcessContext::Register {
                    self_pid: std::process::id(),
                    captured_route_pid: None,
                    session_id,
                },
            );
            assert_eq!(result.verified, session_id == Some(native));
            assert_eq!(result.process_mismatch, session_id != Some(native));
        }
    }

    #[cfg(not(target_os = "linux"))]
    #[test]
    fn hosted_process_without_proc_is_unverified_not_mismatched() {
        let rig = HookRig::new(Some("feira"));
        let env = StateEnv {
            explicit_db: Some(&rig.db),
            default_store: &rig.db,
            cfg: &rig.cfg,
            cwd: rig.dir.path(),
        };
        let store = env.open_for_scope(Some(&StateScope::Workspace)).unwrap();
        let gen2 = "01b20000-0000-7000-8000-000000000002";
        let rec = fl_hub::lifecycle::HostedSessionRecord {
            session_protocol: fl_core::SessionProtocolKind::Native,
            acp_session_id: None,
            acp_generation: None,
            acp_profile_fingerprint: None,
            acp_assignment: None,
            acp_uncertain_permission_fences: Vec::new(),
            session_id: "claude:feira".into(),
            persona: "feira".into(),
            project: "ferroloop".into(),
            role: "assistant".into(),
            vendor: "claude".into(),
            model: None,
            thinking_level: None,
            node_id: "local".into(),
            hosted: true,
            status: fl_hub::lifecycle::STATUS_RUNNING.into(),
            block: None,
            stop_reason: None,
            launch_prerequisite_detail: None,
            restart_policy: "on-failure".into(),
            restart_count: 0,
            tmux_target: Some("Feira:claude".into()),
            host_session_id: Some("Feira.claude".into()),
            cwd: None,
            context_window: None,
            posture: fl_core::permissions::Posture::Auto,
            launch_permission: None,
            permission_preset: None,
            permission_preset_confirmed: false,
            confirmed_permission: None,
            hydration_dispatched: true,
            hydration_status: fl_hub::lifecycle::HydrationStatus::Confirmed,
            hydration_generation: Some(gen2.into()),
            runtime_spawned: true,
            tombstone_ids: Vec::new(),
            vendor_session_id: Some("claude-predeploy-sid".into()),
            pid: Some(12345),
            runtime_leader_pid: None,
            pid_start_time: Some(98765),
            created_at_ms: 2,
            updated_at_ms: 2,
            supervisor_transfer: false,
            decommission_prepared_at_ms: None,
        };
        fl_hub::lifecycle::persist_hosted_session(&store, &rec, "owner").unwrap();
        let ver = verify_hosted_session_in_store(
            &store,
            "claude",
            "feira",
            Some("claude:feira"),
            Some(gen2),
            CallerProcessContext::Hook {
                caller_pid: 54321,
                session_id: "other",
            },
        );
        assert!(ver.verified && ver.unverified_process);
        assert!(!ver.process_proven && !ver.process_mismatch);
    }

    #[test]
    fn retention_cutoff_saturates_instead_of_wrapping() {
        assert_eq!(super::retention_cutoff_ms(1_000, u64::MAX), 0);
        // 213503982335 days * 86_400_000 wraps u64 to a tiny value.
        assert_eq!(
            super::retention_cutoff_ms(5_000_000_000, 213_503_982_335),
            0
        );
        assert_eq!(
            super::retention_cutoff_ms(200_000_000, 1),
            200_000_000 - 86_400_000
        );
    }

    use super::*;
    use crate::config::{Config, WireConfig};
    use fl_core::agent::{AgentRole, RegisterAgentArgs};

    static HOOK_ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    /// Serialises the tests that read or write process-global environment variables.
    pub(crate) fn hook_env_lock() -> std::sync::MutexGuard<'static, ()> {
        HOOK_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner())
    }

    const HOOK_ENV_VARS: [&str; 19] = [
        "HOME",
        "XDG_RUNTIME_DIR",
        "AGENT_PERSONA",
        "AGENT_NAME",
        "AGENT_HYDRATION_GENERATION",
        "FL_HOSTED_ID",
        "FL_WIRE_ROUTES",
        "FL_WIRE_SOCKET",
        "FL_WIRE_DISABLE_HOST_DISCOVERY",
        "CLAUDE_CODE_MESSAGING_SOCKET",
        "CLAUDE_SESSION_ID",
        "ANTIGRAVITY_CONVERSATION_ID",
        "ANTIGRAVITY_AGENT",
        "CODEX_THREAD_ID",
        "MUSE_SESSION_ID",
        "GROK_SESSION_ID",
        "GROK_HOOK_EVENT",
        "TMUX_PANE",
        "FL_STORE_BACKEND",
    ];

    /// Sandbox for one hook run: a temp HOME, route table and store, and a cleared vendor
    /// environment. Holds the env lock and restores the old environment on drop.
    struct HookRig {
        _lock: std::sync::MutexGuard<'static, ()>,
        saved: Vec<(&'static str, Option<std::ffi::OsString>)>,
        dir: tempfile::TempDir,
        db: PathBuf,
        cfg: Config,
    }

    impl HookRig {
        fn new(agent_persona: Option<&str>) -> Self {
            let lock = hook_env_lock();
            let dir = tempfile::tempdir().unwrap();
            let saved = HOOK_ENV_VARS
                .iter()
                .map(|k| (*k, std::env::var_os(k)))
                .collect();
            // SAFETY: the env lock serialises every test that touches these variables.
            unsafe {
                // HOME is read by unrelated tests that do not take the lock: it is switched
                // straight to the new value and never unset, even for an instant.
                for k in HOOK_ENV_VARS {
                    if k != "HOME" {
                        std::env::remove_var(k);
                    }
                }
                std::env::set_var("HOME", dir.path().join("home"));
                std::env::set_var("FL_WIRE_ROUTES", dir.path().join("routes.json"));
                std::env::set_var("FL_WIRE_SOCKET", dir.path().join("none.sock"));
                std::env::set_var("FL_WIRE_DISABLE_HOST_DISCOVERY", "1");
                if let Some(p) = agent_persona {
                    std::env::set_var("AGENT_PERSONA", p);
                }
            }
            std::fs::create_dir_all(dir.path().join("home")).unwrap();
            let db = dir.path().join("fl.redb");
            Self {
                _lock: lock,
                saved,
                dir,
                db,
                cfg: Config::default(),
            }
        }

        fn home(&self) -> PathBuf {
            self.dir.path().join("home")
        }

        fn routes_path(&self) -> PathBuf {
            self.dir.path().join("routes.json")
        }

        fn seed(&self, persona: &str, route: VendorRoute) {
            let path = self.routes_path();
            let mut table = RouteTable::load(Some(&path));
            table.upsert(persona, route, now_at());
            table.save(Some(&path)).unwrap();
        }

        fn route_of(&self, persona: &str) -> Option<VendorRoute> {
            RouteTable::load(Some(&self.routes_path()))
                .get(persona)
                .map(|e| e.route.clone())
        }

        fn run(&self, vendor: &str, payload: Value) -> Value {
            let env = StateEnv {
                explicit_db: Some(&self.db),
                default_store: &self.db,
                cfg: &self.cfg,
                cwd: self.dir.path(),
            };
            vendor_hook_response(&env, Some(vendor), &payload.to_string()).unwrap()
        }

        /// A Grok `summary.json` for `sid` under the rig's HOME.
        fn grok_summary(&self, sid: &str, extra: Value) {
            let dir = self.home().join(".grok/sessions/proj").join(sid);
            std::fs::create_dir_all(&dir).unwrap();
            let mut val = json!({
                "info": {"id": sid, "cwd": "/tmp"},
                "session_summary": "Jarvis registers as lead",
            });
            if let (Some(base), Some(add)) = (val.as_object_mut(), extra.as_object()) {
                base.extend(add.clone());
            }
            std::fs::write(dir.join("summary.json"), val.to_string()).unwrap();
        }

        /// Make this process look like the live Grok session `sid` to the process-tree walk.
        fn grok_active(&self, sid: &str) {
            std::fs::create_dir_all(self.home().join(".grok")).unwrap();
            std::fs::write(
                self.home().join(".grok/active_sessions.json"),
                json!([{"session_id": sid, "pid": std::process::id(), "cwd": "/tmp"}]).to_string(),
            )
            .unwrap();
        }
    }

    impl Drop for HookRig {
        fn drop(&mut self) {
            // SAFETY: still holding the env lock.
            unsafe {
                for (k, v) in &self.saved {
                    match v {
                        Some(v) => std::env::set_var(k, v),
                        None => std::env::remove_var(k),
                    }
                }
            }
        }
    }

    #[test]
    fn hook_rig_never_leaves_home_unset() {
        if std::env::var_os("HOME").is_none() {
            return;
        }
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let seen_unset = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let poller = {
            let (stop, seen_unset) = (stop.clone(), seen_unset.clone());
            std::thread::spawn(move || {
                use std::sync::atomic::Ordering::Relaxed;
                while !stop.load(Relaxed) {
                    if std::env::var_os("HOME").is_none() {
                        seen_unset.store(true, Relaxed);
                    }
                }
            })
        };
        for _ in 0..300 {
            drop(HookRig::new(Some("jarvis")));
        }
        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        poller.join().unwrap();
        assert!(
            !seen_unset.load(std::sync::atomic::Ordering::Relaxed),
            "HOME was observed unset while a HookRig was created or dropped"
        );
    }

    fn agy_route(conversation_id: &str) -> VendorRoute {
        VendorRoute::Agy {
            conversation_id: conversation_id.into(),
            ls_pid: None,
            ls_address: Some("127.0.0.1:1".into()),
            csrf_token: None,
            agentapi_exe: None,
        }
    }

    fn grok_route(session_id: &str) -> VendorRoute {
        VendorRoute::Grok {
            session_id: session_id.into(),
            cwd: Some(PathBuf::from("/old")),
            tmux_target: None,
            tmux_pane: None,
        }
    }

    fn grok_hook_payload(sid: &str) -> Value {
        json!({"hookEventName": "SessionStart", "session_id": sid, "cwd": "/tmp"})
    }

    #[test]
    fn headless_grok_hook_leaves_the_route_table_alone() {
        // Even with a named persona, a `grok -p` one-shot registers nothing.
        let rig = HookRig::new(Some("jarvis"));
        rig.seed("jarvis", agy_route("conv-1"));
        rig.grok_summary("sid-h", json!({"session_kind": "headless"}));
        let out = rig.run("grok", grok_hook_payload("sid-h"));
        assert_eq!(out, json!({}));
        assert_eq!(rig.route_of("jarvis"), Some(agy_route("conv-1")));
    }

    #[test]
    fn mixed_hook_payload_keeps_grok_and_codex_guards_when_muse_wins() {
        let rig = HookRig::new(Some("jarvis"));
        rig.grok_summary("headless", json!({"session_kind": "headless"}));
        let headless = rig.run(
            "claude",
            json!({"hookEventName": null, "event": false, "sessionId": "headless", "thread_id": "other"}),
        );
        assert_eq!(headless, json!({}));
        assert!(rig.route_of("jarvis").is_none());

        let transcript = rig.dir.path().join("rollout.codex-copy.jsonl");
        let mixed = json!({
            "hookEventName": null,
            "event": false,
            "sessionId": "interactive",
            "thread_id": "other",
            "transcript_path": transcript,
        });
        assert_eq!(rig.run("claude", mixed.clone()), json!({}));
        assert!(rig.route_of("jarvis").is_none());

        std::fs::write(
            &transcript,
            r#"{"type":"user","content":"agent-msg register Freya"}"#,
        )
        .unwrap();
        rig.run("claude", mixed);
        assert!(rig.route_of("jarvis").is_none());
        assert!(matches!(
            rig.route_of("freya"),
            Some(VendorRoute::Muse { session_id, .. }) if session_id == "interactive"
        ));
    }

    #[cfg(unix)]
    #[test]
    fn non_utf8_grok_event_signal_does_not_supply_an_event_name() {
        use std::os::unix::ffi::OsStringExt;

        let rig = HookRig::new(Some("jarvis"));
        // SAFETY: the rig holds the env lock and restores the variable on drop.
        unsafe {
            std::env::set_var("GROK_HOOK_EVENT", std::ffi::OsString::from_vec(vec![0xff]));
        }
        let env = StateEnv {
            explicit_db: Some(&rig.db),
            default_store: &rig.db,
            cfg: &rig.cfg,
            cwd: rig.dir.path(),
        };
        env.open_for_scope(Some(&StateScope::Workspace))
            .unwrap()
            .send_wire(SendWireArgs {
                id: None,
                sender_id: None,
                sender_name: "ferris".into(),
                sender_host: None,
                to: WireAddress::AgentName("jarvis".into()),
                kind: MessageKind::Mail,
                urgency: MessageUrgency::Normal,
                durable: true,
                subject: "Hook fallback".into(),
                body: "Check the default reply.".into(),
                reply_to: None,
                thread_id: None,
                deadline_at: None,
                at: now_at(),
            })
            .unwrap();

        let out = rig.run("claude", json!({"session_id": "grok-from-env"}));
        assert_eq!(out["decision"], "block");
        assert!(out["reason"].as_str().unwrap().contains("Hook fallback"));
        assert!(matches!(
            rig.route_of("jarvis"),
            Some(VendorRoute::Grok { session_id, .. }) if session_id == "grok-from-env"
        ));
    }

    #[test]
    fn grok_event_env_presence_selects_vendor_and_payload_event_takes_precedence() {
        for (env_event, payload_event, expected_event) in [
            (None, None, Some("Stop")),
            (Some(""), None, None),
            (Some("SessionStart"), None, Some("SessionStart")),
            (
                Some("SessionStart"),
                Some("PostToolUse"),
                Some("PostToolUse"),
            ),
        ] {
            let rig = HookRig::new(Some("jarvis"));
            if let Some(event) = env_event {
                // SAFETY: the rig holds the env lock and restores the variable on drop.
                unsafe { std::env::set_var("GROK_HOOK_EVENT", event) };
            }
            let env = StateEnv {
                explicit_db: Some(&rig.db),
                default_store: &rig.db,
                cfg: &rig.cfg,
                cwd: rig.dir.path(),
            };
            env.open_for_scope(Some(&StateScope::Workspace))
                .unwrap()
                .send_wire(SendWireArgs {
                    id: None,
                    sender_id: None,
                    sender_name: "ferris".into(),
                    sender_host: None,
                    to: WireAddress::AgentName("jarvis".into()),
                    kind: MessageKind::Mail,
                    urgency: MessageUrgency::Normal,
                    durable: true,
                    subject: "Hook event selection".into(),
                    body: "Check the selected event.".into(),
                    reply_to: None,
                    thread_id: None,
                    deadline_at: None,
                    at: now_at(),
                })
                .unwrap();

            let mut payload = json!({"session_id": "grok-from-env"});
            if let Some(event) = payload_event {
                payload["hook_event_name"] = json!(event);
            }
            let out = rig.run("claude", payload);
            match expected_event {
                Some("Stop") => assert_eq!(out["decision"], "block"),
                Some(event) => assert_eq!(out["hookSpecificOutput"]["hookEventName"], event),
                None => assert_eq!(out, json!({})),
            }
            let route = rig.route_of("jarvis");
            if env_event.is_some() {
                assert!(matches!(
                    route,
                    Some(VendorRoute::Grok { session_id, .. }) if session_id == "grok-from-env"
                ));
            } else {
                assert!(route.is_none());
            }
        }
    }

    #[test]
    fn headless_check_follows_the_transcript_directory() {
        let rig = HookRig::new(Some("jarvis"));
        rig.seed("jarvis", agy_route("conv-1"));
        rig.grok_summary("sid-t", json!({"session_kind": "headless"}));
        let transcript = rig
            .home()
            .join(".grok/sessions/proj/sid-t/chat_history.jsonl");
        let mut payload = grok_hook_payload("some-other-id");
        payload["transcript_path"] = json!(transcript);
        rig.run("grok", payload);
        assert_eq!(rig.route_of("jarvis"), Some(agy_route("conv-1")));
    }

    #[test]
    fn inferred_persona_does_not_replace_a_route_of_another_vendor() {
        // No AGENT_PERSONA and no summary yet (the headless case at `session_start`): the
        // persona comes from the process-tree walk into the parent's Grok session.
        let rig = HookRig::new(None);
        rig.seed("jarvis", agy_route("conv-1"));
        rig.grok_summary("sid-p", json!({}));
        rig.grok_active("sid-p");
        let out = rig.run("grok", grok_hook_payload("sid-child"));
        assert_eq!(out, json!({}));
        assert_eq!(rig.route_of("jarvis"), Some(agy_route("conv-1")));
    }

    #[test]
    fn inherited_session_id_persona_does_not_replace_another_vendor_route() {
        let rig = HookRig::new(None);
        rig.seed("jarvis", agy_route("conv-1"));
        // SAFETY: the rig holds the env lock; the rig restores the variable on drop.
        unsafe { std::env::set_var("ANTIGRAVITY_CONVERSATION_ID", "conv-1") };
        rig.run("grok", grok_hook_payload("sid-child"));
        // The env capture may refresh the Agy route's fields; it stays an Agy route.
        assert!(matches!(
            rig.route_of("jarvis"),
            Some(VendorRoute::Agy { conversation_id, .. }) if conversation_id == "conv-1"
        ));
    }

    #[test]
    fn muse_hook_registers_no_guessed_tmux_target() {
        let rig = HookRig::new(Some("kacey"));
        rig.run(
            "muse",
            json!({"hook_event_name": "SessionStart", "session_id": "muse-sid", "cwd": "/tmp"}),
        );
        match rig.route_of("kacey") {
            Some(VendorRoute::Muse {
                session_id,
                tmux_target,
                ..
            }) => {
                assert_eq!(session_id, "muse-sid");
                assert_eq!(tmux_target, None, "the hook must not guess a tmux target");
            }
            other => panic!("expected a Muse route, got {other:?}"),
        }
    }

    #[test]
    fn explicit_persona_may_switch_vendor() {
        let rig = HookRig::new(Some("jarvis"));
        rig.seed("jarvis", agy_route("conv-1"));
        rig.run("grok", grok_hook_payload("sid-new"));
        assert!(matches!(
            rig.route_of("jarvis"),
            Some(VendorRoute::Grok { session_id, tmux_target, .. })
                if session_id == "sid-new" && tmux_target.as_deref() == Some("Jarvis:grok")
        ));
    }

    #[test]
    fn transcript_persona_may_switch_vendor() {
        let rig = HookRig::new(None);
        rig.seed("jarvis", agy_route("conv-1"));
        let transcript = rig.dir.path().join("t.jsonl");
        std::fs::write(
            &transcript,
            "{\"type\":\"user\",\"content\":\"agent-msg register Jarvis\"}\n",
        )
        .unwrap();
        let mut payload = grok_hook_payload("sid-new");
        payload["transcript_path"] = json!(transcript);
        rig.run("grok", payload);
        assert!(matches!(
            rig.route_of("jarvis"),
            Some(VendorRoute::Grok { session_id, .. }) if session_id == "sid-new"
        ));
    }

    #[test]
    fn codex_hook_prefers_the_transcript_persona_over_the_daemon_environment() {
        let rig = HookRig::new(Some("fiona"));
        let transcript = rig.dir.path().join("rollout.jsonl");
        std::fs::write(
            &transcript,
            "{\"type\":\"user\",\"content\":\"agent-msg register Freya\"}\n",
        )
        .unwrap();
        rig.run(
            "codex",
            json!({
                "hook_event_name": "Stop",
                "session_id": "thread-freya",
                "cwd": "/tmp/freya",
                "transcript_path": transcript,
            }),
        );
        assert!(
            matches!(
                rig.route_of("freya"),
                Some(VendorRoute::Codex { thread_id, .. }) if thread_id == "thread-freya"
            ),
            "{:?}",
            rig.route_of("freya")
        );
        assert!(rig.route_of("fiona").is_none());
    }

    #[test]
    fn codex_hook_without_transcript_never_falls_back_to_daemon_agent_persona_env() {
        let rig = HookRig::new(Some("fiona"));
        let out = rig.run(
            "codex",
            json!({
                "hook_event_name": "SessionStart",
                "session_id": "thread-unclaimed",
                "cwd": "/tmp/ferris",
            }),
        );
        assert_eq!(out, json!({}));
        assert!(
            rig.route_of("fiona").is_none(),
            "codex hook must not register fiona from shared daemon AGENT_PERSONA"
        );

        // Once a Codex route is registered for the thread_id, a hook without transcript resolves it.
        rig.seed(
            "ferris",
            VendorRoute::Codex {
                thread_id: "thread-ferris".into(),
                cwd: None,
            },
        );
        rig.run(
            "codex",
            json!({
                "hook_event_name": "Stop",
                "session_id": "thread-ferris",
                "cwd": "/tmp/ferris",
            }),
        );
        assert!(rig.route_of("fiona").is_none());
        assert!(matches!(
            rig.route_of("ferris"),
            Some(VendorRoute::Codex { thread_id, cwd })
                if thread_id == "thread-ferris" && cwd == Some(PathBuf::from("/tmp/ferris"))
        ));
    }

    #[test]
    fn codex_transcript_claims_a_thread_held_by_an_explicit_alias() {
        let rig = HookRig::new(Some("fiona"));
        let path = rig.routes_path();
        let mut table = RouteTable::load(Some(&path));
        table.upsert_explicit(
            "fiona",
            VendorRoute::Codex {
                thread_id: "thread-freya".into(),
                cwd: None,
            },
            now_at(),
        );
        table.save(Some(&path)).unwrap();
        let transcript = rig.dir.path().join(".codex-rollout.jsonl");
        std::fs::write(
            &transcript,
            "{\"type\":\"user\",\"content\":\"agent-msg register Freya\"}\n",
        )
        .unwrap();
        rig.run(
            "codex",
            json!({
                "hook_event_name": "Stop",
                "session_id": "thread-freya",
                "transcript_path": transcript,
            }),
        );
        assert!(
            rig.route_of("fiona").is_none(),
            "{:?}",
            rig.route_of("fiona")
        );
        assert!(matches!(
            rig.route_of("freya"),
            Some(VendorRoute::Codex { thread_id, .. }) if thread_id == "thread-freya"
        ));
        assert!(RouteTable::load(Some(&path)).get("freya").unwrap().explicit);
    }

    #[test]
    fn inferred_persona_still_refreshes_a_route_of_the_same_vendor() {
        let rig = HookRig::new(None);
        rig.seed("jarvis", grok_route("sid-old"));
        rig.grok_summary("sid-p", json!({}));
        rig.grok_active("sid-p");
        rig.run("grok", grok_hook_payload("sid-new"));
        assert!(matches!(
            rig.route_of("jarvis"),
            Some(VendorRoute::Grok { session_id, .. }) if session_id == "sid-new"
        ));
    }

    #[test]
    fn inferred_persona_with_no_route_yet_registers() {
        let rig = HookRig::new(None);
        rig.grok_summary("sid-p", json!({}));
        rig.grok_active("sid-p");
        rig.run("grok", grok_hook_payload("sid-new"));
        assert!(matches!(
            rig.route_of("jarvis"),
            Some(VendorRoute::Grok { session_id, .. }) if session_id == "sid-new"
        ));
    }

    #[test]
    fn dead_route_is_replaced_by_an_inferred_persona() {
        let claude = |pid: u32| VendorRoute::Claude {
            pid,
            session_id: "s".into(),
            socket_path: PathBuf::from("/tmp/x.sock"),
            key_path: None,
        };
        let new = grok_route("sid-new");
        let src = PersonaSource::Inferred;
        // Dead Claude pid: replaced.
        let dead = |_: u32| false;
        assert_eq!(
            route_replacement_verdict("jarvis", Some(&claude(4242)), &new, src, &dead),
            Ok(())
        );
        // Live pid (this test process): blocked, with the diagnostic.
        let me = std::process::id();
        let err =
            route_replacement_verdict("jarvis", Some(&claude(me)), &new, src, &process_exists)
                .unwrap_err();
        assert_eq!(
            err,
            "fl wire: not replacing jarvis's Claude route from an inferred Grok session; \
             set AGENT_PERSONA=jarvis or run `agent-msg register` to switch"
        );
        // Agy: a dead ls_pid is replaced, a live one is not.
        let agy_with = |ls_pid| VendorRoute::Agy {
            conversation_id: "c".into(),
            ls_pid,
            ls_address: None,
            csrf_token: None,
            agentapi_exe: None,
        };
        assert!(
            route_replacement_verdict("j", Some(&agy_with(Some(4242))), &new, src, &dead).is_ok()
        );
        assert!(
            route_replacement_verdict("j", Some(&agy_with(Some(me))), &new, src, &process_exists)
                .is_err()
        );
        // No liveness signal: never dead, so blocked even when no pid exists.
        assert!(route_replacement_verdict("j", Some(&agy_with(None)), &new, src, &dead).is_err());
        let codex = VendorRoute::Codex {
            thread_id: "t".into(),
            cwd: None,
        };
        assert!(route_replacement_verdict("j", Some(&codex), &new, src, &dead).is_err());
        assert!(!route_is_dead(&codex, &dead));
        // A trusted source and the same vendor never produce a diagnostic.
        assert!(
            route_replacement_verdict("j", Some(&claude(me)), &new, PersonaSource::Env, &|_| true)
                .is_ok()
        );
        assert!(
            route_replacement_verdict("j", Some(&grok_route("a")), &new, src, &|_| true).is_ok()
        );
    }

    #[test]
    fn hook_replaces_a_dead_claude_route_from_an_inferred_grok_persona() {
        let rig = HookRig::new(None);
        rig.seed(
            "jarvis",
            VendorRoute::Claude {
                // Far above any pid_max, so /proc/<pid> never exists.
                pid: u32::MAX - 1,
                session_id: "s".into(),
                socket_path: PathBuf::from("/tmp/x.sock"),
                key_path: None,
            },
        );
        rig.grok_summary("sid-p", json!({}));
        rig.grok_active("sid-p");
        rig.run("grok", grok_hook_payload("sid-new"));
        assert!(matches!(
            rig.route_of("jarvis"),
            Some(VendorRoute::Grok { session_id, .. }) if session_id == "sid-new"
        ));
    }

    #[test]
    fn hook_keeps_a_live_claude_route_from_an_inferred_grok_persona() {
        let rig = HookRig::new(None);
        let live = VendorRoute::Claude {
            pid: std::process::id(),
            session_id: "s".into(),
            socket_path: PathBuf::from("/tmp/x.sock"),
            key_path: None,
        };
        rig.seed("jarvis", live.clone());
        rig.grok_summary("sid-p", json!({}));
        rig.grok_active("sid-p");
        let out = rig.run("grok", grok_hook_payload("sid-new"));
        assert_eq!(out, json!({}));
        assert_eq!(rig.route_of("jarvis"), Some(live));
    }

    #[test]
    fn route_replacement_decision_table() {
        let agy = agy_route("c");
        let grok = grok_route("s");
        let codex = VendorRoute::Codex {
            thread_id: "t".into(),
            cwd: None,
        };
        let muse = VendorRoute::Muse {
            session_id: "m".into(),
            cwd: None,
            tmux_target: None,
            tmux_pane: None,
        };
        for source in [
            PersonaSource::Explicit,
            PersonaSource::Env,
            PersonaSource::Transcript,
        ] {
            for new in [&grok, &codex, &muse] {
                assert!(route_replacement_allowed(Some(&agy), new, source));
            }
        }
        for new in [&grok, &codex, &muse] {
            assert!(!route_replacement_allowed(
                Some(&agy),
                new,
                PersonaSource::Inferred
            ));
        }
        assert!(route_replacement_allowed(
            Some(&grok),
            &grok_route("other"),
            PersonaSource::Inferred
        ));
        assert!(route_replacement_allowed(
            None,
            &grok,
            PersonaSource::Inferred
        ));
    }

    #[test]
    fn test_wire_cli_send_read_ack_reply_and_agent_msg_compat() {
        let rig = HookRig::new(None);
        let dir = &rig.dir;
        let db = dir.path().join("fl.redb");
        let sock = dir.path().join("wire.sock");
        let cfg = Config {
            wire: Some(WireConfig {
                socket: Some(sock),
                ..Default::default()
            }),
            ..Default::default()
        };
        let env = StateEnv {
            explicit_db: Some(&db),
            default_store: &db,
            cfg: &cfg,
            cwd: dir.path(),
        };

        // Pre-populate two agents directly in the store so we don't capture live env routes
        {
            let store = fl_store::open_redb(&db).unwrap();
            store
                .register_agent(RegisterAgentArgs {
                    display_name: "Kacey".into(),
                    email: None,
                    project: "ferroloop".into(),
                    role: AgentRole::Lead,
                    extra_areas: vec![],
                    create_area: true,
                    replace: false,
                    at: now_at(),
                    by: "kacey".into(),
                })
                .unwrap();
            store
                .register_agent(RegisterAgentArgs {
                    display_name: "Ferris".into(),
                    email: None,
                    project: "ferroloop".into(),
                    role: AgentRole::Assistant,
                    extra_areas: vec![],
                    create_area: false,
                    replace: false,
                    at: now_at(),
                    by: "ferris".into(),
                })
                .unwrap();
        }

        // Collision via AgentMsgCmd::Register exits 2
        let reg_dup = AgentMsgCli::parse_from([
            "agent-msg",
            "register",
            "Kacey",
            "--project",
            "ferroloop",
            "--role",
            "lead",
        ]);
        assert_eq!(run_agent_msg(&env, reg_dup).unwrap_err().0, 2);

        // Verify parse_message_id with and without prefix
        let raw_uuid = "01900000-0000-7000-8000-000000000001";
        let id1 = parse_message_id(raw_uuid).unwrap();
        let id2 = parse_message_id(&format!("urn:uuid:{raw_uuid}")).unwrap();
        assert_eq!(id1, id2);

        // Verify store send_wire, read, reply, ack
        let msg_id = {
            let store = env.open_for_scope(Some(&StateScope::Workspace)).unwrap();
            let (sent_msg, receipts) = store
                .send_wire(SendWireArgs {
                    id: None,
                    sender_id: None,
                    sender_name: "ferris".into(),
                    sender_host: None,
                    to: WireAddress::AgentName("kacey".into()),
                    kind: MessageKind::Mail,
                    urgency: MessageUrgency::Normal,
                    durable: true,
                    subject: "Ping".into(),
                    body: "Test message".into(),
                    reply_to: None,
                    thread_id: None,
                    deadline_at: None,
                    at: now_at(),
                })
                .unwrap();
            assert_eq!(receipts.len(), 1);
            sent_msg.id.to_string()
        };

        // Read inbox for kacey
        let items = execute_read(
            &env,
            WireFilter {
                recipient: Some("kacey".into()),
                unread_only: true,
                thread_id: None,
                correlation_id: None,
                limit: None,
            },
            false,
        )
        .unwrap();
        assert_eq!(items.len(), 1);
        let json_val = inbox_item_to_json(&items[0]);
        assert_eq!(json_val["subject"], "Ping");

        // Ack original message via execute_ack
        let parent_id = parse_message_id(&msg_id).unwrap();
        let acked = execute_ack(&env, vec![parent_id], "kacey".into()).unwrap();
        assert_eq!(acked.len(), 1);

        // Verify unread for kacey is now empty
        let unread_kacey = execute_read(
            &env,
            WireFilter {
                recipient: Some("kacey".into()),
                unread_only: true,
                thread_id: None,
                correlation_id: None,
                limit: None,
            },
            false,
        )
        .unwrap();
        assert!(unread_kacey.is_empty());
    }

    #[test]
    fn fl_wire_register_registers_agent_and_records_live_route_while_env_override_read_preserves_route()
     {
        #[derive(Parser)]
        struct WireTestCli {
            #[command(subcommand)]
            cmd: WireCmd,
        }

        let rig = HookRig::new(None);
        let dir = &rig.dir;
        let db = dir.path().join("fl.redb");
        let sock = dir.path().join("wire.sock");
        let cfg = Config {
            wire: Some(WireConfig {
                socket: Some(sock),
                ..Default::default()
            }),
            ..Default::default()
        };
        let env = StateEnv {
            explicit_db: Some(&db),
            default_store: &db,
            cfg: &cfg,
            cwd: dir.path(),
        };

        // SAFETY: `HookRig` holds `HOOK_ENV_LOCK` and restores these variables on drop.
        unsafe {
            std::env::set_var("CODEX_THREAD_ID", "thread-feira-1");
        }

        let parsed = WireTestCli::parse_from([
            "fl-wire",
            "register",
            "Feira",
            "--project",
            "ferroloop",
            "--role",
            "assistant",
            "--extra-areas",
            "agents,notes",
        ]);
        assert_eq!(run(&env, parsed.cmd).unwrap(), 0);

        // Collision without `--replace` exits 2 via `WireCmd::Register` as well as `agent-msg`.
        let dup = WireTestCli::parse_from([
            "fl-wire",
            "register",
            "Feira",
            "--project",
            "ferroloop",
            "--role",
            "assistant",
        ]);
        assert_eq!(run(&env, dup.cmd).unwrap_err().0, 2);

        let store = env.open_for_scope(Some(&StateScope::Workspace)).unwrap();
        let rec = store.agent_by_name("feira").unwrap().expect("registered");
        assert_eq!(rec.display_name, "Feira");
        assert_eq!(rec.project, "ferroloop");
        assert_eq!(rec.role, AgentRole::Assistant);
        assert_eq!(rec.extra_areas, vec!["agents", "notes"]);
        drop(store);

        let table = RouteTable::load(Some(&rig.routes_path()));
        let entry = table.get("feira").expect("route recorded");
        assert!(entry.explicit);
        assert!(matches!(
            &entry.route,
            VendorRoute::Codex { thread_id, .. } if thread_id == "thread-feira-1"
        ));

        // Verify that `AGENT_PERSONA=feira fl wire read --ack` from another agent's shell does NOT
        // overwrite `feira`'s route with the caller's thread_id (`has_env_persona_override` guard).
        // SAFETY: `HookRig` holds `HOOK_ENV_LOCK` and restores these variables on drop.
        unsafe {
            std::env::set_var("AGENT_PERSONA", "feira");
            std::env::set_var("CODEX_THREAD_ID", "thread-other-agent");
        }
        let read_cmd = WireTestCli::parse_from(["fl-wire", "read", "--ack"]);
        assert_eq!(run(&env, read_cmd.cmd).unwrap(), 0);

        let after_read = RouteTable::load(Some(&rig.routes_path()));
        let after_read_entry = after_read.get("feira").expect("route preserved");
        assert!(matches!(
            &after_read_entry.route,
            VendorRoute::Codex { thread_id, .. } if thread_id == "thread-feira-1"
        ));

        // Verify that `fl wire register Feira ... --replace` updates the route to the new session.
        // SAFETY: `HookRig` holds `HOOK_ENV_LOCK` and restores these variables on drop.
        unsafe {
            std::env::set_var("CODEX_THREAD_ID", "thread-feira-2");
        }
        let replace_cmd = WireTestCli::parse_from([
            "fl-wire",
            "register",
            "Feira",
            "--project",
            "ferroloop",
            "--role",
            "assistant",
            "--replace",
        ]);
        assert_eq!(run(&env, replace_cmd.cmd).unwrap(), 0);

        let replaced = RouteTable::load(Some(&rig.routes_path()));
        let replaced_entry = replaced.get("feira").expect("route updated");
        assert!(replaced_entry.explicit);
        assert!(matches!(
            &replaced_entry.route,
            VendorRoute::Codex { thread_id, .. } if thread_id == "thread-feira-2"
        ));
    }

    #[test]
    fn hooks_discovery_and_resolve_caller_never_write_hydration_ack_receipts_and_stale_register_is_refused()
     {
        let rig = HookRig::new(Some("feira"));
        let dir = &rig.dir;
        let db = dir.path().join("hydration-fence.redb");
        let sock = dir.path().join("wire.sock");
        let cfg = Config {
            wire: Some(WireConfig {
                socket: Some(sock),
                ..Default::default()
            }),
            ..Default::default()
        };
        let env = StateEnv {
            explicit_db: Some(&db),
            default_store: &db,
            cfg: &cfg,
            cwd: dir.path(),
        };

        let g1 = fl_hub::lifecycle::next_hydration_generation();
        // Seed a running hosted session with generation g1 and register Feira.
        {
            let store = env.open_for_scope(Some(&StateScope::Workspace)).unwrap();
            store
                .register_agent(RegisterAgentArgs {
                    display_name: "Feira".into(),
                    email: None,
                    project: "ferroloop".into(),
                    role: AgentRole::Assistant,
                    extra_areas: vec![],
                    create_area: true,
                    replace: true,
                    at: now_at(),
                    by: "feira".into(),
                })
                .unwrap();
            let rec = fl_hub::lifecycle::HostedSessionRecord {
                session_protocol: fl_core::SessionProtocolKind::Native,
                acp_session_id: None,
                acp_generation: None,
                acp_profile_fingerprint: None,
                acp_assignment: None,
                acp_uncertain_permission_fences: Vec::new(),
                session_id: "codex:feira".into(),
                persona: "feira".into(),
                project: "ferroloop".into(),
                role: "assistant".into(),
                vendor: "codex".into(),
                model: None,
                thinking_level: None,
                node_id: "local".into(),
                hosted: true,
                status: fl_hub::lifecycle::STATUS_RUNNING.into(),
                block: None,
                stop_reason: None,
                launch_prerequisite_detail: None,
                restart_policy: "on-failure".into(),
                restart_count: 0,
                tmux_target: Some("Feira:codex".into()),
                host_session_id: Some("Feira.codex".into()),
                cwd: None,
                context_window: None,
                posture: fl_core::permissions::Posture::Auto,
                launch_permission: None,
                permission_preset: None,
                permission_preset_confirmed: false,
                confirmed_permission: None,
                hydration_dispatched: true,
                hydration_status: fl_hub::lifecycle::HydrationStatus::Unconfirmed,
                hydration_generation: Some(g1.clone()),
                runtime_spawned: true,
                tombstone_ids: Vec::new(),
                vendor_session_id: None,
                pid: None,
                runtime_leader_pid: None,
                pid_start_time: None,
                created_at_ms: 1,
                updated_at_ms: 1,
                supervisor_transfer: false,
                decommission_prepared_at_ms: None,
            };
            fl_hub::lifecycle::persist_hosted_session(&store, &rec, "owner").unwrap();
        }

        // SAFETY: `HookRig` holds `HOOK_ENV_LOCK` and restores env vars on drop.
        unsafe {
            std::env::set_var("AGENT_PERSONA", "feira");
            std::env::set_var("AGENT_HYDRATION_GENERATION", &g1);
            std::env::set_var("CODEX_THREAD_ID", "thread-feira-live");
        }

        // Item 3: vendor hooks, resolve_caller_with_source, and read --ack never write hydration-ack-*.
        let _ = vendor_hook_response(&env, Some("claude"), r#"{"session_id":"s-1"}"#);
        let _ = resolve_caller_with_source(&env, None, None);
        let _ = execute_read(
            &env,
            WireFilter {
                recipient: Some("feira".into()),
                unread_only: true,
                thread_id: None,
                correlation_id: None,
                limit: None,
            },
            true,
        );
        {
            use fl_core::StateStore;
            let store = env.open_for_scope(Some(&StateScope::Workspace)).unwrap();
            let acks: Vec<_> = store
                .list_state(
                    Some(&StateScope::Workspace),
                    Some(fl_core::state::StateConcern::Runtime),
                )
                .unwrap()
                .into_iter()
                .filter(|e| {
                    e.slug
                        .starts_with(fl_hub::lifecycle::HYDRATION_ACK_SLUG_PREFIX)
                })
                .collect();
            assert!(
                acks.is_empty(),
                "hooks, resolve_caller_with_source, and read --ack must never write hydration-ack-*: {acks:?}"
            );
            let session = fl_hub::lifecycle::find_hosted_session(&store, &["codex:feira"])
                .unwrap()
                .unwrap();
            assert_eq!(
                session.hydration_status,
                fl_hub::lifecycle::HydrationStatus::Unconfirmed
            );
        }

        // A foreign inherited hosted identity cannot publish a route or acknowledge this launch.
        let binding_refusal = (
            1,
            "route registration failed: refused route registration for `feira`: hosted Codex launch does not match the current native binding".to_owned(),
        );
        let route_before_foreign = rig.route_of("feira");
        let err = execute_register_with_hydration_env(
            &env,
            "Feira".into(),
            "ferroloop".into(),
            "assistant".into(),
            None,
            true,
            Some(&g1),
            Some("claude:someone-else"),
        )
        .unwrap_err();
        assert_eq!(err, binding_refusal);
        assert_eq!(rig.route_of("feira"), route_before_foreign);
        {
            use fl_core::StateStore;
            let store = env.open_for_scope(Some(&StateScope::Workspace)).unwrap();
            let session = fl_hub::lifecycle::find_hosted_session(&store, &["codex:feira"])
                .unwrap()
                .unwrap();
            assert_eq!(
                session.hydration_status,
                fl_hub::lifecycle::HydrationStatus::Unconfirmed
            );
            assert!(
                store
                    .get_state_by_key(
                        &StateScope::Workspace,
                        fl_core::state::StateConcern::Runtime,
                        &fl_hub::lifecycle::hydration_ack_slug(&g1),
                    )
                    .unwrap()
                    .is_none()
            );
        }

        // Explicit `fl wire register ... --replace` with g1 writes hydration-ack-<g1> and confirms.
        assert_eq!(
            execute_register_with_hydration_env(
                &env,
                "Feira".into(),
                "ferroloop".into(),
                "assistant".into(),
                None,
                true,
                Some(&g1),
                None,
            )
            .unwrap(),
            0
        );
        {
            let store = env.open_for_scope(Some(&StateScope::Workspace)).unwrap();
            let session = fl_hub::lifecycle::find_hosted_session(&store, &["codex:feira"])
                .unwrap()
                .unwrap();
            assert_eq!(
                session.hydration_status,
                fl_hub::lifecycle::HydrationStatus::Confirmed
            );
        }

        // Advance the session record to g2 (g1 < g2).
        let g2 = fl_hub::lifecycle::next_hydration_generation();
        assert!(g1 < g2);
        {
            let store = env.open_for_scope(Some(&StateScope::Workspace)).unwrap();
            let mut rec = fl_hub::lifecycle::find_hosted_session(&store, &["codex:feira"])
                .unwrap()
                .unwrap();
            rec.hydration_status = fl_hub::lifecycle::HydrationStatus::Unconfirmed;
            rec.hydration_generation = Some(g2.clone());
            fl_hub::lifecycle::persist_hosted_session(&store, &rec, "owner").unwrap();
        }

        // Stale generation g1 must be refused before touching agent registry, route table, or receipts.
        // SAFETY: `HookRig` holds `HOOK_ENV_LOCK`.
        unsafe {
            std::env::set_var("CODEX_THREAD_ID", "thread-feira-stale-zombie");
        }
        let err = execute_register_with_hydration_env(
            &env,
            "Feira".into(),
            "ferroloop".into(),
            "lead".into(),
            None,
            true,
            Some(&g1),
            None,
        )
        .unwrap_err();
        assert_eq!(err.0, 1);
        assert_eq!(
            err.1,
            format!(
                "registration refused for `feira`: session launch generation `{g1}` was superseded by a newer launch; this process should exit"
            )
        );
        let routes_after_stale = RouteTable::load(Some(&rig.routes_path()));
        let route_entry = routes_after_stale.get("feira").expect("route preserved");
        assert!(matches!(
            &route_entry.route,
            VendorRoute::Codex { thread_id, .. } if thread_id == "thread-feira-live"
        ));
        {
            let store = env.open_for_scope(Some(&StateScope::Workspace)).unwrap();
            let agent = store.agent_by_name("feira").unwrap().unwrap();
            assert_eq!(
                agent.role,
                AgentRole::Assistant,
                "stale register must not mutate agent role"
            );
        }

        // Removing the stale generation still cannot rebind an active hosted persona.
        let err = execute_register_with_hydration_env(
            &env,
            "Feira".into(),
            "ferroloop".into(),
            "assistant".into(),
            None,
            true,
            None,
            None,
        )
        .unwrap_err();
        assert_eq!(err, binding_refusal);
        assert_eq!(rig.route_of("feira"), Some(route_entry.route.clone()));

        // I1: Inherited token for `feira` (via AGENT_PERSONA=feira or FL_HOSTED_ID=claude:feira)
        // must not fence or write a receipt when registering a different persona `Kacey`, even
        // when `Kacey` has a decommissioned record or a newer generation.
        {
            use fl_core::StateStore;
            let store = env.open_for_scope(Some(&StateScope::Workspace)).unwrap();
            let kacey_decom = fl_hub::lifecycle::HostedSessionRecord {
                session_protocol: fl_core::SessionProtocolKind::Native,
                acp_session_id: None,
                acp_generation: None,
                acp_profile_fingerprint: None,
                acp_assignment: None,
                acp_uncertain_permission_fences: Vec::new(),
                session_id: "claude:kacey".into(),
                persona: "kacey".into(),
                project: "ferroloop".into(),
                role: "assistant".into(),
                vendor: "claude".into(),
                model: None,
                thinking_level: None,
                node_id: "local".into(),
                hosted: true,
                status: fl_hub::lifecycle::STATUS_DECOMMISSIONED.into(),
                block: None,
                stop_reason: None,
                launch_prerequisite_detail: None,
                restart_policy: "on-failure".into(),
                restart_count: 0,
                tmux_target: Some("Kacey:claude".into()),
                host_session_id: Some("Kacey.claude".into()),
                cwd: None,
                context_window: None,
                posture: fl_core::permissions::Posture::Auto,
                launch_permission: None,
                permission_preset: None,
                permission_preset_confirmed: false,
                confirmed_permission: None,
                hydration_dispatched: true,
                hydration_status: fl_hub::lifecycle::HydrationStatus::Unconfirmed,
                hydration_generation: None,
                runtime_spawned: false,
                tombstone_ids: Vec::new(),
                vendor_session_id: None,
                pid: None,
                runtime_leader_pid: None,
                pid_start_time: None,
                created_at_ms: 1,
                updated_at_ms: 1,
                supervisor_transfer: false,
                decommission_prepared_at_ms: None,
            };
            fl_hub::lifecycle::persist_hosted_session(&store, &kacey_decom, "owner").unwrap();
            assert_eq!(
                execute_register_with_hydration_env(
                    &env,
                    "Kacey".into(),
                    "ferroloop".into(),
                    "assistant".into(),
                    None,
                    true,
                    Some(&g1),
                    None,
                )
                .unwrap(),
                3
            );
            let mut kacey_newer = kacey_decom;
            kacey_newer.status = fl_hub::lifecycle::STATUS_RUNNING.into();
            kacey_newer.hydration_generation = Some(g2.clone());
            fl_hub::lifecycle::persist_hosted_session(&store, &kacey_newer, "owner").unwrap();
            // Even if AGENT_PERSONA is unset, FL_HOSTED_ID=claude:feira prevents fencing Kacey.
            unsafe {
                std::env::remove_var("AGENT_PERSONA");
            }
            assert_eq!(
                execute_register_with_hydration_env(
                    &env,
                    "Kacey".into(),
                    "ferroloop".into(),
                    "assistant".into(),
                    None,
                    true,
                    Some(&g1),
                    Some("claude:feira"),
                )
                .unwrap(),
                3
            );
            unsafe {
                std::env::set_var("AGENT_PERSONA", "feira");
            }
            let kacey_acks = store
                .list_state(
                    Some(&StateScope::Workspace),
                    Some(fl_core::state::StateConcern::Runtime),
                )
                .unwrap()
                .into_iter()
                .filter(|e| {
                    e.slug
                        .starts_with(fl_hub::lifecycle::HYDRATION_ACK_SLUG_PREFIX)
                })
                .filter(|e| {
                    let fl_core::state::StatePayload::Runtime(rt) = &e.payload else {
                        return false;
                    };
                    serde_json::from_value::<fl_hub::lifecycle::HydrationReceipt>(rt.value.clone())
                        .is_ok_and(|r| r.persona.eq_ignore_ascii_case("kacey"))
                })
                .count();
            assert_eq!(
                kacey_acks, 0,
                "no hydration receipt may be written for kacey"
            );
        }

        // 70 consecutive restart cycles on the real store prune stale hydration-ack-* entries
        // so at most 1 receipt exists at any time, and 0 remain after decommission.
        {
            use fl_core::StateStore;
            let store = env.open_for_scope(Some(&StateScope::Workspace)).unwrap();
            let mut rec = fl_hub::lifecycle::find_hosted_session(&store, &["codex:feira"])
                .unwrap()
                .unwrap();
            for i in 0..70 {
                let g = fl_hub::lifecycle::next_hydration_generation();
                rec.restart_count = i + 1;
                rec.hydration_status = fl_hub::lifecycle::HydrationStatus::Unconfirmed;
                rec.hydration_generation = Some(g.clone());
                fl_hub::lifecycle::persist_hosted_session(&store, &rec, "owner").unwrap();
                assert!(
                    fl_hub::lifecycle::record_hydration_ack(&store, "feira", true, Some(&g), None)
                        .unwrap()
                );
            }
            let ack_count = store
                .list_state(
                    Some(&StateScope::Workspace),
                    Some(fl_core::state::StateConcern::Runtime),
                )
                .unwrap()
                .iter()
                .filter(|e| {
                    e.slug
                        .starts_with(fl_hub::lifecycle::HYDRATION_ACK_SLUG_PREFIX)
                })
                .count();
            assert_eq!(ack_count, 1);

            rec.status = fl_hub::lifecycle::STATUS_DECOMMISSIONED.into();
            rec.hydration_generation = None;
            fl_hub::lifecycle::persist_hosted_session(&store, &rec, "owner").unwrap();
            let ack_count_after = store
                .list_state(
                    Some(&StateScope::Workspace),
                    Some(fl_core::state::StateConcern::Runtime),
                )
                .unwrap()
                .iter()
                .filter(|e| {
                    e.slug
                        .starts_with(fl_hub::lifecycle::HYDRATION_ACK_SLUG_PREFIX)
                })
                .count();
            assert_eq!(ack_count_after, 0);
        }
    }

    #[test]
    fn codex_queues_summary_formats_known_bounded_estimated_age_and_unknown_never_zero() {
        use fl_wire::daemon::{
            CodexQueueInspection, CodexRouteQueueStatus, VERIFIED_CODEX_QUEUE_RPC_VERSION,
        };

        assert_eq!(codex_queues_summary(&[]), "");

        let rows = vec![
            CodexRouteQueueStatus {
                persona: "felix".into(),
                project: Some("ferroloop".into()),
                thread_id: Some("t-1".into()),
                queue: CodexQueueInspection::Known {
                    depth: 100,
                    has_more: true,
                    estimated_oldest_age_secs: Some(12),
                    verified_codex_version: VERIFIED_CODEX_QUEUE_RPC_VERSION.into(),
                },
            },
            CodexRouteQueueStatus {
                persona: "kacey".into(),
                project: Some("ferroloop".into()),
                thread_id: Some("t-2".into()),
                queue: CodexQueueInspection::Known {
                    depth: 3,
                    has_more: false,
                    estimated_oldest_age_secs: None,
                    verified_codex_version: VERIFIED_CODEX_QUEUE_RPC_VERSION.into(),
                },
            },
            CodexRouteQueueStatus {
                persona: "offline".into(),
                project: None,
                thread_id: Some("t-3".into()),
                queue: CodexQueueInspection::Unknown {
                    reason: "Codex app-server control socket is offline".into(),
                    verified_codex_version: VERIFIED_CODEX_QUEUE_RPC_VERSION.into(),
                    detected_codex_version: None,
                },
            },
            CodexRouteQueueStatus {
                persona: "future".into(),
                project: None,
                thread_id: None,
                queue: CodexQueueInspection::Unsupported,
            },
        ];

        let summary = codex_queues_summary(&rows);
        assert_eq!(
            summary,
            "\tcodex_queues=felix[ferroloop]: at least 100 queued, oldest ~12s (estimated from queue id); kacey[ferroloop]: 3 queued; offline: unknown (Codex app-server control socket is offline); future: unknown (unsupported queue state)"
        );
        assert!(!summary.contains("offline: 0"));
        assert!(!summary.contains("future: 0"));
    }

    #[test]
    fn existing_route_for_requests_status_without_codex_queue_inspection_opt_in() {
        use fl_wire::daemon::{DaemonStatus, LocalResponse};
        use fl_wire::identity::RouteEntry;
        use std::io::{BufRead, BufReader, Write};
        use std::os::unix::net::UnixListener;

        let rig = HookRig::new(Some("ada"));
        let sock_path = rig.dir.path().join("none.sock");
        let listener = UnixListener::bind(&sock_path).unwrap();
        let sock_for_srv = sock_path;

        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut line = String::new();
            BufReader::new(stream.try_clone().unwrap())
                .read_line(&mut line)
                .unwrap();
            let raw: serde_json::Value = serde_json::from_str(&line).unwrap();
            // Must serialize `{"op":"status"}` with no `include_codex_queues` field.
            assert_eq!(raw, serde_json::json!({"op": "status"}));
            let resp = LocalResponse::Status(DaemonStatus {
                node_id: "n".into(),
                host: "h".into(),
                socket_path: sock_for_srv,
                listen_addr: None,
                connected_peers: vec![],
                routes: vec![RouteEntry {
                    persona: "ada".into(),
                    route: VendorRoute::Codex {
                        thread_id: "t-ada".into(),
                        cwd: None,
                    },
                    updated_at: now_at(),
                    identity_at: None,
                    explicit: true,
                    hosted_id: None,
                    hydration_generation: None,
                    registered_hosted_native_id: None,
                    external_rebind_from: None,
                    pid_start_time: None,
                }],
                dispatch_diagnostics: None,
                registration_diagnostics: vec![],
                pending_recipients: vec![],
                delivery_observations: vec![],
                delivery_observations_complete: None,
                codex_queues: vec![],
            });
            writeln!(stream, "{}", serde_json::to_string(&resp).unwrap()).unwrap();
        });

        let env = StateEnv {
            explicit_db: Some(&rig.db),
            default_store: &rig.db,
            cfg: &rig.cfg,
            cwd: rig.dir.path(),
        };
        let route = existing_route_for(&env, "ada");
        server.join().unwrap();
        assert!(matches!(
            route,
            Some(VendorRoute::Codex { ref thread_id, .. }) if thread_id == "t-ada"
        ));
    }

    #[test]
    fn hook_hijack_blocked_records_diagnostic_and_preserves_unread_mail_and_muse_roster() {
        let rig = HookRig::new(Some("feira"));
        let env = StateEnv {
            explicit_db: Some(&rig.db),
            default_store: &rig.db,
            cfg: &rig.cfg,
            cwd: rig.dir.path(),
        };

        let muse_cfg = rig.home().join(".config/muse");
        std::fs::create_dir_all(&muse_cfg).unwrap();
        let roster_path = muse_cfg.join("active-sessions.json");
        std::fs::write(&roster_path, r#"{"feira":{"session_id":"m-1"}}"#).unwrap();

        let live_agy = VendorRoute::Agy {
            conversation_id: "conv-hosted-feira".into(),
            ls_pid: Some(std::process::id()),
            ls_address: Some("127.0.0.1:42111".into()),
            csrf_token: Some("SECRET_CSRF".into()),
            agentapi_exe: None,
        };
        let mut table = RouteTable::default();
        table.upsert_explicit_with_meta(
            "feira",
            live_agy.clone(),
            now_at(),
            Some("antigravity:feira".into()),
            Some("gen-1".into()),
            false,
        );
        table.save(Some(&rig.routes_path())).unwrap();

        let msg_id = {
            let store = env.open_for_scope(Some(&StateScope::Workspace)).unwrap();
            let (msg, _) = store
                .send_wire(SendWireArgs {
                    id: None,
                    sender_id: None,
                    sender_name: "felix".into(),
                    sender_host: None,
                    to: WireAddress::AgentName("feira".into()),
                    kind: MessageKind::Mail,
                    urgency: MessageUrgency::Normal,
                    durable: true,
                    subject: "Hosted mail".into(),
                    body: "Do not let spike child ack this".into(),
                    reply_to: None,
                    thread_id: None,
                    deadline_at: None,
                    at: now_at(),
                })
                .unwrap();
            msg.id
        };

        let spike_sock = rig.dir.path().join("999999.sock");
        let payload = json!({
            "hook_event_name": "SessionStart",
            "session_id": "spike-claude-1",
            "cwd": rig.dir.path(),
        });

        for (idx, (hid, with_sock, with_agy_agent, expected_reason)) in [
            (
                Some("antigravity:feira"),
                true,
                false,
                RegistrationConflictReason::ForeignHostedEnv,
            ),
            (
                Some("Feira.antigravity"),
                true,
                false,
                RegistrationConflictReason::ForeignHostedEnv,
            ),
            (
                None,
                true,
                false,
                RegistrationConflictReason::VendorMismatch,
            ),
            (
                None,
                true,
                true,
                RegistrationConflictReason::ForeignHostedEnv,
            ),
            (
                None,
                false,
                false,
                RegistrationConflictReason::VendorMismatch,
            ),
        ]
        .into_iter()
        .enumerate()
        {
            unsafe {
                match hid {
                    Some(v) => std::env::set_var("FL_HOSTED_ID", v),
                    None => std::env::remove_var("FL_HOSTED_ID"),
                }
                if with_sock {
                    std::env::set_var("CLAUDE_CODE_MESSAGING_SOCKET", &spike_sock);
                } else {
                    std::env::remove_var("CLAUDE_CODE_MESSAGING_SOCKET");
                }
                if with_agy_agent {
                    std::env::set_var("ANTIGRAVITY_AGENT", "1");
                } else {
                    std::env::remove_var("ANTIGRAVITY_AGENT");
                }
            }
            let mut case_payload = payload.clone();
            case_payload["session_id"] = json!(format!("spike-claude-{idx}"));
            let out = rig.run("claude", case_payload);
            assert_eq!(out, json!({}), "case {idx} must return empty hook output");
            assert_eq!(
                rig.route_of("feira"),
                Some(live_agy.clone()),
                "case {idx} must keep hosted Agy route"
            );

            let store = env.open_for_scope(Some(&StateScope::Workspace)).unwrap();
            let rcpts = store.list_wire_receipts(&msg_id).unwrap();
            assert_eq!(
                rcpts[0].status,
                DeliveryStatus::Pending,
                "case {idx} must not ack hosted agent's unread mail"
            );

            let roster_after: Value =
                serde_json::from_str(&std::fs::read_to_string(&roster_path).unwrap()).unwrap();
            assert!(
                roster_after.get("feira").is_some(),
                "case {idx} refusal must not prune Muse active-sessions.json"
            );

            let saved = RouteTable::load(Some(&rig.routes_path()));
            let latest = saved
                .registration_diagnostics
                .last()
                .expect("diagnostic recorded");
            assert_eq!(latest.outcome, RegistrationDiagnosticOutcome::Refused);
            assert_eq!(latest.reason, expected_reason, "case {idx}");
        }

        // Also verify hosted Claude-inside-Claude behavior when a live HostedSessionRecord exists:
        // (a) same-generation child PID while old_pid is alive -> refused, unread mail unacked;
        // (b) in-process `/clear` (same PID, new session_id, gen-1) -> allowed;
        // (c) a newer generation with a fabricated endpoint is still refused.
        if !cfg!(target_os = "linux") {
            return;
        }
        let claude_gen1 = "01a10000-0000-7000-8000-000000000001";
        let claude_gen2 = "01a10000-0000-7000-8000-000000000002";
        {
            let store = env.open_for_scope(Some(&StateScope::Workspace)).unwrap();
            store
                .register_agent(RegisterAgentArgs {
                    display_name: "Feira".into(),
                    email: None,
                    project: "ferroloop".into(),
                    role: AgentRole::Assistant,
                    extra_areas: vec![],
                    create_area: true,
                    replace: false,
                    at: now_at(),
                    by: "owner".into(),
                })
                .unwrap();
            let hosted_claude = fl_hub::lifecycle::HostedSessionRecord {
                session_protocol: fl_core::SessionProtocolKind::Native,
                acp_session_id: None,
                acp_generation: None,
                acp_profile_fingerprint: None,
                acp_assignment: None,
                acp_uncertain_permission_fences: Vec::new(),
                session_id: "claude:feira".into(),
                persona: "feira".into(),
                project: "ferroloop".into(),
                role: "assistant".into(),
                vendor: "claude".into(),
                model: None,
                thinking_level: None,
                node_id: "local".into(),
                hosted: true,
                status: fl_hub::lifecycle::STATUS_RUNNING.into(),
                block: None,
                stop_reason: None,
                launch_prerequisite_detail: None,
                restart_policy: "on-failure".into(),
                restart_count: 0,
                tmux_target: Some("Feira:claude".into()),
                host_session_id: Some("Feira.claude".into()),
                cwd: None,
                context_window: None,
                posture: fl_core::permissions::Posture::Auto,
                launch_permission: None,
                permission_preset: None,
                permission_preset_confirmed: false,
                confirmed_permission: None,
                hydration_dispatched: true,
                hydration_status: fl_hub::lifecycle::HydrationStatus::Confirmed,
                hydration_generation: Some(claude_gen1.into()),
                runtime_spawned: true,
                tombstone_ids: Vec::new(),
                vendor_session_id: Some("claude-parent-sid".into()),
                pid: Some(std::process::id()),
                runtime_leader_pid: None,
                pid_start_time: fl_wire::identity::proc_start_time_ticks(std::process::id()),
                created_at_ms: 10,
                updated_at_ms: 10,
                supervisor_transfer: false,
                decommission_prepared_at_ms: None,
            };
            fl_hub::lifecycle::persist_hosted_session(&store, &hosted_claude, "owner").unwrap();
        }

        let parent_sock = rig.dir.path().join(format!("{}.sock", std::process::id()));
        let _listener = std::os::unix::net::UnixListener::bind(&parent_sock).unwrap();
        let mut live_claude_table = RouteTable::default();
        live_claude_table.upsert_explicit_with_meta(
            "feira",
            VendorRoute::Claude {
                pid: std::process::id(),
                session_id: "claude-parent-sid".into(),
                socket_path: parent_sock.clone(),
                key_path: None,
            },
            now_at(),
            Some("claude:feira".into()),
            Some(claude_gen1.into()),
            false,
        );
        live_claude_table.save(Some(&rig.routes_path())).unwrap();

        // (a) Same-generation child PID (`888888 != std::process::id()`) while `old_pid` is alive -> refused!
        unsafe {
            std::env::set_var("FL_HOSTED_ID", "claude:feira");
            std::env::set_var("AGENT_HYDRATION_GENERATION", claude_gen1);
            std::env::set_var(
                "CLAUDE_CODE_MESSAGING_SOCKET",
                rig.dir.path().join("888888.sock"),
            );
            std::env::remove_var("ANTIGRAVITY_AGENT");
        }
        let child_out = rig.run(
            "claude",
            json!({
                "hook_event_name": "SessionStart",
                "session_id": "claude-spike-child-sid",
                "cwd": rig.dir.path(),
            }),
        );
        assert_eq!(child_out, json!({}));
        let store = env.open_for_scope(Some(&StateScope::Workspace)).unwrap();
        assert_eq!(
            store.list_wire_receipts(&msg_id).unwrap()[0].status,
            DeliveryStatus::Pending
        );
        let after_claude = RouteTable::load(Some(&rig.routes_path()));
        assert!(matches!(
            &after_claude.get("feira").unwrap().route,
            VendorRoute::Claude { session_id, .. } if session_id == "claude-parent-sid"
        ));
        assert!(after_claude.registration_diagnostics.is_empty());

        // (b) In-process `/clear` (`claude_hook_pid == old_pid`, new `session_id`, `gen-1`) -> allowed!
        unsafe {
            std::env::set_var("CLAUDE_CODE_MESSAGING_SOCKET", &parent_sock);
        }
        let clear_out = rig.run(
            "claude",
            json!({
                "hook_event_name": "SessionStart",
                "session_id": "claude-cleared-sid",
                "cwd": rig.dir.path(),
            }),
        );
        assert!(
            clear_out["hookSpecificOutput"]["additionalContext"]
                .as_str()
                .is_some_and(|s| s.contains("Do not let spike child ack this")),
            "in-process /clear must receive unread mail: {clear_out}"
        );
        assert_eq!(
            store.list_wire_receipts(&msg_id).unwrap()[0].status,
            DeliveryStatus::Acked
        );
        let after_clear = RouteTable::load(Some(&rig.routes_path()));
        assert!(matches!(
            &after_clear.get("feira").unwrap().route,
            VendorRoute::Claude { pid, session_id, .. }
                if *pid == std::process::id() && session_id == "claude-cleared-sid"
        ));

        // (c) A new generation and session ID do not authorize a bogus endpoint.
        {
            let mut restarted = fl_hub::lifecycle::find_hosted_session(&store, &["claude:feira"])
                .unwrap()
                .unwrap();
            restarted.restart_count = 1;
            restarted.hydration_generation = Some(claude_gen2.into());
            restarted.vendor_session_id = Some("claude-restarted-gen2-sid".into());
            restarted.updated_at_ms = 20;
            fl_hub::lifecycle::persist_hosted_session(&store, &restarted, "owner").unwrap();
        }
        unsafe {
            std::env::set_var("AGENT_HYDRATION_GENERATION", claude_gen2);
            std::env::set_var(
                "CLAUDE_CODE_MESSAGING_SOCKET",
                rig.dir.path().join("777777.sock"),
            );
        }
        let restart_out = rig.run(
            "claude",
            json!({
                "hook_event_name": "SessionStart",
                "session_id": "claude-restarted-gen2-sid",
                "cwd": rig.dir.path(),
            }),
        );
        assert_eq!(restart_out, json!({}));
        assert_eq!(
            RouteTable::load(Some(&rig.routes_path())).get("feira"),
            after_clear.get("feira")
        );
    }

    #[test]
    fn codex_empty_session_pre_daemon_refusal_and_claude_socket_vendor_guard() {
        use fl_wire::daemon::{DaemonStatus, LocalResponse};
        use fl_wire::identity::RouteEntry;
        use std::io::{BufRead, BufReader, Write};
        use std::os::unix::net::UnixListener;
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};

        // (c) Muse, Grok, and Codex hooks with empty `session_id` and `CLAUDE_CODE_MESSAGING_SOCKET`
        // set must never construct a `VendorRoute::Claude`.
        let rig = HookRig::new(Some("kacey"));
        unsafe {
            std::env::set_var(
                "CLAUDE_CODE_MESSAGING_SOCKET",
                rig.dir.path().join("555555.sock"),
            );
        }
        let codex_transcript = rig.dir.path().join(".codex-kacey.jsonl");
        std::fs::write(
            &codex_transcript,
            "{\"type\":\"user\",\"content\":\"agent-msg register Kacey\"}\n",
        )
        .unwrap();
        for (vendor, payload) in [
            (
                "muse",
                json!({
                    "hook_event_name": "SessionStart",
                    "session_id": "",
                    "cwd": rig.dir.path(),
                }),
            ),
            (
                "grok",
                json!({
                    "hookEventName": "SessionStart",
                    "session_id": "",
                    "cwd": rig.dir.path(),
                }),
            ),
            (
                "codex",
                json!({
                    "hook_event_name": "SessionStart",
                    "session_id": "",
                    "cwd": rig.dir.path(),
                    "transcript_path": codex_transcript,
                }),
            ),
        ] {
            let out = rig.run(vendor, payload);
            assert_eq!(out, json!({}));
            assert!(
                rig.route_of("kacey").is_none(),
                "{vendor} hook with empty session_id must not construct a Claude route from CLAUDE_CODE_MESSAGING_SOCKET"
            );
        }
        drop(rig);

        // (a) Codex hook with empty `session_id` against a live explicit `Agy` incumbent
        // neither registers nor acknowledges unread mail.
        let rig = HookRig::new(None);
        let env = StateEnv {
            explicit_db: Some(&rig.db),
            default_store: &rig.db,
            cfg: &rig.cfg,
            cwd: rig.dir.path(),
        };
        let live_agy = VendorRoute::Agy {
            conversation_id: "conv-hosted-feira".into(),
            ls_pid: Some(std::process::id()),
            ls_address: Some("127.0.0.1:42111".into()),
            csrf_token: None,
            agentapi_exe: None,
        };
        let mut table = RouteTable::default();
        table.upsert_explicit_with_meta(
            "feira",
            live_agy.clone(),
            now_at(),
            Some("antigravity:feira".into()),
            Some("gen-1".into()),
            false,
        );
        table.save(Some(&rig.routes_path())).unwrap();

        let msg_id = {
            let store = env.open_for_scope(Some(&StateScope::Workspace)).unwrap();
            let (msg, _) = store
                .send_wire(SendWireArgs {
                    id: None,
                    sender_id: None,
                    sender_name: "felix".into(),
                    sender_host: None,
                    to: WireAddress::AgentName("feira".into()),
                    kind: MessageKind::Mail,
                    urgency: MessageUrgency::Normal,
                    durable: true,
                    subject: "Hosted Feira mail".into(),
                    body: "Codex empty-sid hook must not ack this".into(),
                    reply_to: None,
                    thread_id: None,
                    deadline_at: None,
                    at: now_at(),
                })
                .unwrap();
            msg.id
        };

        let feira_codex_transcript = rig.dir.path().join(".codex-feira.jsonl");
        std::fs::write(
            &feira_codex_transcript,
            "{\"type\":\"user\",\"content\":\"agent-msg register Feira\"}\n",
        )
        .unwrap();
        let codex_empty_out = rig.run(
            "codex",
            json!({
                "hook_event_name": "SessionStart",
                "session_id": "",
                "cwd": rig.dir.path(),
                "transcript_path": feira_codex_transcript,
            }),
        );
        assert_eq!(codex_empty_out, json!({}));
        assert_eq!(rig.route_of("feira"), Some(live_agy.clone()));
        let store = env.open_for_scope(Some(&StateScope::Workspace)).unwrap();
        assert_eq!(
            store.list_wire_receipts(&msg_id).unwrap()[0].status,
            DeliveryStatus::Pending,
            "Codex hook with empty session_id must not ack live Agy incumbent's unread mail"
        );
        let saved_after_codex = RouteTable::load(Some(&rig.routes_path()));
        let latest = saved_after_codex
            .registration_diagnostics
            .last()
            .expect("refusal diagnostic recorded");
        assert_eq!(latest.outcome, RegistrationDiagnosticOutcome::Refused);
        assert_eq!(latest.reason, RegistrationConflictReason::VendorMismatch);
        assert_eq!(latest.challenger_adapter, RouteAdapter::Codex);

        // (b) Pre-daemon refusal in `vendor_hook_response` blocks cross-vendor hijack BEFORE
        // `LocalRequest::RegisterRoute` is sent (protecting rolling upgrades with an older pre-#460 daemon).
        let sock_path = rig.dir.path().join("none.sock");
        let listener = UnixListener::bind(&sock_path).unwrap();
        listener.set_nonblocking(false).unwrap();
        let register_route_calls = Arc::new(AtomicUsize::new(0));
        let register_route_calls_srv = Arc::clone(&register_route_calls);
        let sock_for_srv = sock_path.clone();
        let live_agy_srv = live_agy.clone();

        // Expect exactly 2 RPCs from `vendor_hook_response` on refusal:
        // 1. `status` (from `existing_route_entry_for`)
        // 2. `record_registration_diagnostic` (legacy daemon rejects unknown op -> CLI falls back to file)
        // And ZERO `register_route` or `read` RPCs!
        let server = std::thread::spawn(move || {
            for _ in 0..2 {
                let (mut stream, _) = listener.accept().unwrap();
                let mut line = String::new();
                BufReader::new(stream.try_clone().unwrap())
                    .read_line(&mut line)
                    .unwrap();
                let raw: Value = serde_json::from_str(&line).unwrap();
                match raw.get("op").and_then(Value::as_str) {
                    Some("status") => {
                        let resp = LocalResponse::Status(DaemonStatus {
                            node_id: "legacy-node".into(),
                            host: "legacy-host".into(),
                            socket_path: sock_for_srv.clone(),
                            listen_addr: None,
                            connected_peers: vec![],
                            routes: vec![RouteEntry {
                                persona: "feira".into(),
                                route: live_agy_srv.clone(),
                                updated_at: now_at(),
                                identity_at: None,
                                explicit: true,
                                hosted_id: Some("antigravity:feira".into()),
                                hydration_generation: Some("gen-1".into()),
                                registered_hosted_native_id: None,
                                external_rebind_from: None,
                                pid_start_time: None,
                            }],
                            dispatch_diagnostics: None,
                            registration_diagnostics: vec![],
                            pending_recipients: vec![],
                            delivery_observations: vec![],
                            delivery_observations_complete: None,
                            codex_queues: vec![],
                        });
                        writeln!(stream, "{}", serde_json::to_string(&resp).unwrap()).unwrap();
                    }
                    Some("register_route") => {
                        register_route_calls_srv.fetch_add(1, Ordering::SeqCst);
                        writeln!(
                            stream,
                            "{}",
                            serde_json::to_string(&LocalResponse::RouteRegistered).unwrap()
                        )
                        .unwrap();
                    }
                    _ => {
                        // Simulate pre-#460 daemon rejecting unknown `record_registration_diagnostic` op.
                        writeln!(
                            stream,
                            "{}",
                            serde_json::to_string(&LocalResponse::Error {
                                message: "unknown variant".into(),
                            })
                            .unwrap()
                        )
                        .unwrap();
                    }
                }
            }
        });

        let codex_nonempty_out = rig.run(
            "codex",
            json!({
                "hook_event_name": "SessionStart",
                "session_id": "thread-hijack-attempt",
                "cwd": rig.dir.path(),
                "transcript_path": feira_codex_transcript,
            }),
        );
        server.join().unwrap();
        assert_eq!(codex_nonempty_out, json!({}));
        assert_eq!(
            register_route_calls.load(Ordering::SeqCst),
            0,
            "pre-daemon conflict check must refuse before sending RegisterRoute to daemon"
        );
        assert_eq!(rig.route_of("feira"), Some(live_agy));
        assert_eq!(
            store.list_wire_receipts(&msg_id).unwrap()[0].status,
            DeliveryStatus::Pending
        );
    }

    #[test]
    fn hosted_own_replace_remodel_operator_replace_and_foreign_child_replace() {
        let rig = HookRig::new(Some("feira"));
        let env = StateEnv {
            explicit_db: Some(&rig.db),
            default_store: &rig.db,
            cfg: &rig.cfg,
            cwd: rig.dir.path(),
        };
        let g1 = fl_hub::lifecycle::next_hydration_generation();
        let g2 = fl_hub::lifecycle::next_hydration_generation();

        {
            let store = env.open_for_scope(Some(&StateScope::Workspace)).unwrap();
            let hosted_agy = fl_hub::lifecycle::HostedSessionRecord {
                session_protocol: fl_core::SessionProtocolKind::Native,
                acp_session_id: None,
                acp_generation: None,
                acp_profile_fingerprint: None,
                acp_assignment: None,
                acp_uncertain_permission_fences: Vec::new(),
                session_id: "antigravity:feira".into(),
                persona: "feira".into(),
                project: "ferroloop".into(),
                role: "assistant".into(),
                vendor: "antigravity".into(),
                model: None,
                thinking_level: None,
                node_id: "local".into(),
                hosted: true,
                status: fl_hub::lifecycle::STATUS_RUNNING.into(),
                block: None,
                stop_reason: None,
                launch_prerequisite_detail: None,
                restart_policy: "on-failure".into(),
                restart_count: 0,
                tmux_target: None,
                host_session_id: Some("Feira.antigravity".into()),
                cwd: None,
                context_window: None,
                posture: fl_core::permissions::Posture::Auto,
                launch_permission: None,
                permission_preset: None,
                permission_preset_confirmed: false,
                confirmed_permission: None,
                hydration_dispatched: true,
                hydration_status: fl_hub::lifecycle::HydrationStatus::Unconfirmed,
                hydration_generation: Some(g1.clone()),
                runtime_spawned: true,
                tombstone_ids: Vec::new(),
                vendor_session_id: None,
                pid: None,
                runtime_leader_pid: None,
                pid_start_time: None,
                created_at_ms: 1,
                updated_at_ms: 1,
                supervisor_transfer: false,
                decommission_prepared_at_ms: None,
            };
            fl_hub::lifecycle::persist_hosted_session(&store, &hosted_agy, "owner").unwrap();
        }

        // 1. Hosted session's own `--replace` (`Feira.antigravity` + `g1`) registers Agy route + hydration-ack.
        unsafe {
            std::env::set_var("ANTIGRAVITY_CONVERSATION_ID", "conv-feira-g1");
        }
        assert_eq!(
            execute_register_with_hydration_env(
                &env,
                "Feira".into(),
                "ferroloop".into(),
                "assistant".into(),
                None,
                true,
                Some(&g1),
                Some("Feira.antigravity"),
            )
            .unwrap(),
            0
        );
        // Stamp ls_pid = current PID so the Agy route has a live PID for conflict tests.
        {
            let mut t = RouteTable::load(Some(&rig.routes_path()));
            if let Some(entry) = t.entries.get_mut("feira")
                && let VendorRoute::Agy { ref mut ls_pid, .. } = entry.route
            {
                *ls_pid = Some(std::process::id());
            }
            t.save(Some(&rig.routes_path())).unwrap();
        }

        // 2. Foreign-vendor child with `FL_HOSTED_ID=Feira.antigravity` attempting `claude --replace` is refused!
        let child_sock = rig.dir.path().join(format!("{}.sock", std::process::id()));
        unsafe {
            std::env::set_var("CLAUDE_CODE_MESSAGING_SOCKET", &child_sock);
            std::env::set_var("CLAUDE_SESSION_ID", "spike-replace-attempt");
        }
        let foreign_err = execute_register_with_hydration_env(
            &env,
            "Feira".into(),
            "ferroloop".into(),
            "assistant".into(),
            None,
            true,
            Some(&g1),
            Some("Feira.antigravity"),
        )
        .unwrap_err();
        assert_eq!(foreign_err.0, 1);
        assert!(matches!(
            rig.route_of("feira"),
            Some(VendorRoute::Agy { ref conversation_id, .. }) if conversation_id == "conv-feira-g1"
        ));
        let t_after_foreign = RouteTable::load(Some(&rig.routes_path()));
        assert_eq!(
            t_after_foreign
                .registration_diagnostics
                .last()
                .map(|d| (d.outcome, d.reason)),
            Some((
                RegistrationDiagnosticOutcome::Refused,
                RegistrationConflictReason::ForeignHostedEnv
            ))
        );

        // 3. Remodel to `claude` with newer generation `g2` succeeds, updates route, writes hydration-ack, and records `Replaced`.
        {
            let store = env.open_for_scope(Some(&StateScope::Workspace)).unwrap();
            let remodeled = fl_hub::lifecycle::HostedSessionRecord {
                session_protocol: fl_core::SessionProtocolKind::Native,
                acp_session_id: None,
                acp_generation: None,
                acp_profile_fingerprint: None,
                acp_assignment: None,
                acp_uncertain_permission_fences: Vec::new(),
                session_id: "claude:feira".into(),
                persona: "feira".into(),
                project: "ferroloop".into(),
                role: "assistant".into(),
                vendor: "claude".into(),
                model: None,
                thinking_level: None,
                node_id: "local".into(),
                hosted: true,
                status: fl_hub::lifecycle::STATUS_RUNNING.into(),
                block: None,
                stop_reason: None,
                launch_prerequisite_detail: None,
                restart_policy: "on-failure".into(),
                restart_count: 1,
                tmux_target: Some("Feira:claude".into()),
                host_session_id: Some("Feira.claude".into()),
                cwd: None,
                context_window: None,
                posture: fl_core::permissions::Posture::Auto,
                launch_permission: None,
                permission_preset: None,
                permission_preset_confirmed: false,
                confirmed_permission: None,
                hydration_dispatched: true,
                hydration_status: fl_hub::lifecycle::HydrationStatus::Unconfirmed,
                hydration_generation: Some(g2.clone()),
                runtime_spawned: true,
                tombstone_ids: Vec::new(),
                vendor_session_id: None,
                pid: None,
                runtime_leader_pid: None,
                pid_start_time: None,
                created_at_ms: 2,
                updated_at_ms: 2,
                supervisor_transfer: false,
                decommission_prepared_at_ms: None,
            };
            fl_hub::lifecycle::persist_hosted_session(&store, &remodeled, "owner").unwrap();
        }
        unsafe {
            std::env::remove_var("ANTIGRAVITY_CONVERSATION_ID");
            std::env::set_var("CLAUDE_SESSION_ID", "claude-remodeled-g2");
        }
        assert_eq!(
            execute_register_with_hydration_env(
                &env,
                "Feira".into(),
                "ferroloop".into(),
                "assistant".into(),
                None,
                true,
                Some(&g2),
                Some("claude:feira"),
            )
            .unwrap(),
            0
        );
        assert!(matches!(
            rig.route_of("feira"),
            Some(VendorRoute::Claude { ref session_id, .. }) if session_id == "claude-remodeled-g2"
        ));
        let t_after_remodel = RouteTable::load(Some(&rig.routes_path()));
        assert_eq!(
            t_after_remodel
                .registration_diagnostics
                .last()
                .map(|d| (d.outcome, d.reason)),
            Some((
                RegistrationDiagnosticOutcome::Replaced,
                RegistrationConflictReason::VendorMismatch
            ))
        );
        {
            let store = env.open_for_scope(Some(&StateScope::Workspace)).unwrap();
            let rec = fl_hub::lifecycle::find_hosted_session(&store, &["claude:feira"])
                .unwrap()
                .unwrap();
            assert_eq!(
                rec.hydration_status,
                fl_hub::lifecycle::HydrationStatus::Confirmed
            );
        }

        // 4. Operator `--replace` (no foreign `FL_HOSTED_ID`) switches to Codex and records `Replaced`.
        unsafe {
            std::env::remove_var("CLAUDE_CODE_MESSAGING_SOCKET");
            std::env::remove_var("CLAUDE_SESSION_ID");
            std::env::set_var("CODEX_THREAD_ID", "codex-operator-replace");
        }
        assert_eq!(
            execute_register_with_hydration_env(
                &env,
                "Feira".into(),
                "ferroloop".into(),
                "assistant".into(),
                None,
                true,
                None,
                None,
            )
            .unwrap(),
            0
        );
        assert!(matches!(
            rig.route_of("feira"),
            Some(VendorRoute::Codex { ref thread_id, .. }) if thread_id == "codex-operator-replace"
        ));
        let t_after_op = RouteTable::load(Some(&rig.routes_path()));
        assert_eq!(
            t_after_op
                .registration_diagnostics
                .last()
                .map(|d| (d.outcome, d.reason, d.replace)),
            Some((
                RegistrationDiagnosticOutcome::Replaced,
                RegistrationConflictReason::VendorMismatch,
                true
            ))
        );
    }

    #[test]
    fn shared_guard_registers_unhosted_different_persona_tmux_and_inherited_agy_without_incumbent()
    {
        let rig = HookRig::new(Some("kacey"));
        let sock = rig.dir.path().join(format!("{}.sock", std::process::id()));
        unsafe {
            std::env::set_var("CLAUDE_CODE_MESSAGING_SOCKET", &sock);
        }

        // (a) Unhosted session with no incumbent -> registers cleanly.
        let out_a = rig.run(
            "claude",
            json!({
                "hook_event_name": "SessionStart",
                "session_id": "kacey-unhosted-sid",
                "cwd": rig.dir.path(),
            }),
        );
        assert_eq!(out_a, json!({}));
        assert!(matches!(
            rig.route_of("kacey"),
            Some(VendorRoute::Claude { ref session_id, .. }) if session_id == "kacey-unhosted-sid"
        ));

        // Reset route table so no incumbent exists for `kacey`.
        RouteTable::default()
            .save(Some(&rig.routes_path()))
            .unwrap();

        // (b) Different-persona window in a hosted tmux session (`FL_HOSTED_ID=antigravity:feira`
        // + `AGENT_PERSONA=kacey` running `claude` hook with no incumbent for `kacey`) -> registers cleanly.
        unsafe {
            std::env::set_var("FL_HOSTED_ID", "antigravity:feira");
            std::env::set_var("AGENT_HYDRATION_GENERATION", "gen-feira-1");
        }
        let out_b = rig.run(
            "claude",
            json!({
                "hook_event_name": "SessionStart",
                "session_id": "kacey-foreign-tmux-sid",
                "cwd": rig.dir.path(),
            }),
        );
        assert_eq!(out_b, json!({}));
        let entry_b = RouteTable::load(Some(&rig.routes_path()))
            .get("kacey")
            .cloned()
            .expect("kacey registered in different-persona tmux window");
        assert!(matches!(
            entry_b.route,
            VendorRoute::Claude { ref session_id, .. } if session_id == "kacey-foreign-tmux-sid"
        ));
        assert_eq!(
            entry_b.hosted_id, None,
            "foreign persona FL_HOSTED_ID must not be attached to kacey's route"
        );
        assert_eq!(entry_b.hydration_generation, None);

        // Reset route table so no incumbent exists for `kacey`.
        RouteTable::default()
            .save(Some(&rig.routes_path()))
            .unwrap();

        // (c) Inherited `ANTIGRAVITY_*` (`ANTIGRAVITY_CONVERSATION_ID` / `ANTIGRAVITY_AGENT`
        // + `AGENT_PERSONA=kacey`) with no incumbent for `kacey` -> registers cleanly.
        unsafe {
            std::env::remove_var("FL_HOSTED_ID");
            std::env::remove_var("AGENT_HYDRATION_GENERATION");
            std::env::set_var("ANTIGRAVITY_CONVERSATION_ID", "conv-inherited-1");
            std::env::set_var("ANTIGRAVITY_AGENT", "1");
        }
        let out_c = rig.run(
            "claude",
            json!({
                "hook_event_name": "SessionStart",
                "session_id": "kacey-inherited-agy-sid",
                "cwd": rig.dir.path(),
            }),
        );
        assert_eq!(out_c, json!({}));
        assert!(matches!(
            rig.route_of("kacey"),
            Some(VendorRoute::Claude { ref session_id, .. }) if session_id == "kacey-inherited-agy-sid"
        ));
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn process_relationship_blocks_same_vendor_grok_muse_and_predeploy_claude_children_and_marks_unverified_process()
     {
        use std::io::{BufRead, BufReader};
        use std::os::unix::process::CommandExt;

        let rig = HookRig::new(Some("feira"));
        let env = StateEnv {
            explicit_db: Some(&rig.db),
            default_store: &rig.db,
            cfg: &rig.cfg,
            cwd: rig.dir.path(),
        };
        let gen0 = "01b20000-0000-7000-8000-000000000000";
        let gen1 = "01b20000-0000-7000-8000-000000000001";
        let gen2 = "01b20000-0000-7000-8000-000000000002";

        // 1. Real multi-level process-tree verification for Claude, Grok, and Muse:
        // Positive tree: `Hosted CLI (hosted_pid) -> sh -c (hook_sh_pid) -> hook / register`
        // Negative tree: `Hosted CLI (hosted_pid) -> sh -c -> Child CLI (child_cli_pid) -> sh -c (child_sh_pid) -> hook / register`
        for (vendor, inc_route) in [
            (
                "claude",
                VendorRoute::Claude {
                    pid: std::process::id(),
                    session_id: "claude-old-sid".into(),
                    socket_path: rig.dir.path().join(format!("{}.sock", std::process::id())),
                    key_path: None,
                },
            ),
            (
                "grok",
                VendorRoute::Grok {
                    session_id: "grok-old-sid".into(),
                    cwd: Some(rig.dir.path().to_path_buf()),
                    tmux_target: Some("Feira:grok".into()),
                    tmux_pane: Some("%1".into()),
                },
            ),
            (
                "muse",
                VendorRoute::Muse {
                    session_id: "muse-old-sid".into(),
                    cwd: Some(rig.dir.path().to_path_buf()),
                    tmux_target: Some("Feira:muse".into()),
                    tmux_pane: Some("%2".into()),
                },
            ),
        ] {
            let vendor_bin = rig.dir.path().join(vendor);
            let _ = std::fs::remove_file(&vendor_bin);
            std::os::unix::fs::symlink("/bin/sh", &vendor_bin).unwrap();

            let script = r#"
                sh -c 'echo "HOOK_SH:$$"; sleep 30; :' &
                sh -c '"$1" -c '\''echo "CHILD_CLI:$$"; sh -c "echo CHILD_SH:\$\$; sleep 30; :" & wait'\''; :' _ "$1" &
                wait
            "#;
            let mut hosted_cli = std::process::Command::new(&vendor_bin)
                .args(["-c", script, "_", vendor_bin.to_str().unwrap()])
                .stdout(std::process::Stdio::piped())
                .process_group(0)
                .spawn()
                .unwrap();
            let hosted_pid = hosted_cli.id();
            let hosted_st = fl_wire::identity::proc_start_time_ticks(hosted_pid);

            let mut hook_sh_pid = None;
            let mut child_cli_pid = None;
            let mut child_sh_pid = None;
            let stdout = hosted_cli.stdout.take().unwrap();
            for line in BufReader::new(stdout).lines() {
                let line = line.unwrap();
                if let Some(rest) = line.strip_prefix("HOOK_SH:") {
                    hook_sh_pid = rest.trim().parse::<u32>().ok();
                } else if let Some(rest) = line.strip_prefix("CHILD_CLI:") {
                    child_cli_pid = rest.trim().parse::<u32>().ok();
                } else if let Some(rest) = line.strip_prefix("CHILD_SH:") {
                    child_sh_pid = rest.trim().parse::<u32>().ok();
                }
                if hook_sh_pid.is_some() && child_cli_pid.is_some() && child_sh_pid.is_some() {
                    break;
                }
            }
            let hook_sh_pid = hook_sh_pid.expect("spawned hook_sh_pid");
            let child_cli_pid = child_cli_pid.expect("spawned child_cli_pid");
            let child_sh_pid = child_sh_pid.expect("spawned child_sh_pid");

            assert!(
                fl_wire::identity::proc_is_vendor_cli(hosted_pid),
                "hosted {vendor} root process must be recognized as vendor CLI"
            );
            assert!(
                !fl_wire::identity::proc_is_vendor_cli(hook_sh_pid),
                "intermediate sh -c under {vendor} must not be classified as vendor CLI"
            );
            assert!(
                fl_wire::identity::proc_is_vendor_cli(child_cli_pid),
                "child {vendor} CLI process must be recognized as vendor CLI"
            );
            assert!(
                !fl_wire::identity::proc_is_vendor_cli(child_sh_pid),
                "intermediate sh -c under child {vendor} CLI must not be classified as vendor CLI"
            );
            assert!(
                fl_wire::identity::pid_is_nearest_vendor_ancestor(
                    hook_sh_pid,
                    hosted_pid,
                    hosted_st
                ),
                "genuine {vendor} hook shell must resolve {vendor} root as nearest vendor ancestor"
            );
            assert!(
                fl_wire::identity::pid_is_self_or_ancestor(child_sh_pid, hosted_pid, hosted_st),
                "child {vendor} hook shell is still a descendant of hosted_pid"
            );
            assert!(
                !fl_wire::identity::pid_is_nearest_vendor_ancestor(
                    child_sh_pid,
                    hosted_pid,
                    hosted_st
                ),
                "child {vendor} hook shell must be stopped at child_cli_pid != hosted_pid"
            );
            assert!(
                !fl_wire::identity::pid_is_nearest_vendor_ancestor(
                    child_cli_pid,
                    hosted_pid,
                    hosted_st
                ),
                "child {vendor} CLI itself must not pass as nearest vendor ancestor for hosted_pid"
            );

            let store = env.open_for_scope(Some(&StateScope::Workspace)).unwrap();
            let mut rec = fl_hub::lifecycle::HostedSessionRecord {
                session_protocol: fl_core::SessionProtocolKind::Native,
                acp_session_id: None,
                acp_generation: None,
                acp_profile_fingerprint: None,
                acp_assignment: None,
                acp_uncertain_permission_fences: Vec::new(),
                session_id: format!("{vendor}:feira"),
                persona: "feira".into(),
                project: "ferroloop".into(),
                role: "assistant".into(),
                vendor: vendor.into(),
                model: None,
                thinking_level: None,
                node_id: "local".into(),
                hosted: true,
                status: fl_hub::lifecycle::STATUS_RUNNING.into(),
                block: None,
                stop_reason: None,
                launch_prerequisite_detail: None,
                restart_policy: "on-failure".into(),
                restart_count: 0,
                tmux_target: Some(format!("Feira:{vendor}")),
                host_session_id: Some(format!("Feira.{vendor}")),
                cwd: None,
                context_window: None,
                posture: fl_core::permissions::Posture::Auto,
                launch_permission: None,
                permission_preset: None,
                permission_preset_confirmed: false,
                confirmed_permission: None,
                hydration_dispatched: true,
                hydration_status: fl_hub::lifecycle::HydrationStatus::Confirmed,
                hydration_generation: Some(gen1.into()),
                runtime_spawned: true,
                tombstone_ids: Vec::new(),
                vendor_session_id: Some(format!("{vendor}-root-sid")),
                pid: Some(hosted_pid),
                runtime_leader_pid: None,
                pid_start_time: hosted_st,
                created_at_ms: 1,
                updated_at_ms: 1,
                supervisor_transfer: false,
                decommission_prepared_at_ms: None,
            };
            fl_hub::lifecycle::persist_hosted_session(&store, &rec, "owner").unwrap();

            let mut table = RouteTable::default();
            table.upsert_explicit_with_meta(
                "feira",
                inc_route.clone(),
                now_at(),
                Some(format!("{vendor}:feira")),
                Some(gen0.into()),
                false,
            );
            table.save(Some(&rig.routes_path())).unwrap();

            // Positive Hook & Register (`Hosted CLI -> sh -c -> hook / register`):
            let new_sid = format!("{vendor}-new-sid");
            let ver_pos_hook = verify_hosted_session_in_store(
                &store,
                vendor,
                "feira",
                Some(&format!("{vendor}:feira")),
                Some(gen1),
                CallerProcessContext::Hook {
                    caller_pid: hook_sh_pid,
                    session_id: &new_sid,
                },
            );
            assert!(
                ver_pos_hook.verified && ver_pos_hook.process_proven,
                "{vendor} hook via intermediate sh -c must verify and prove process"
            );
            assert!(!ver_pos_hook.process_mismatch);
            assert!(!ver_pos_hook.unverified_process);

            let ver_pos_reg = verify_hosted_session_in_store(
                &store,
                vendor,
                "feira",
                Some(&format!("{vendor}:feira")),
                Some(gen1),
                CallerProcessContext::Register {
                    self_pid: hook_sh_pid,
                    captured_route_pid: (vendor == "claude").then_some(hosted_pid),
                    session_id: Some(&new_sid),
                },
            );
            assert!(
                ver_pos_reg.verified && ver_pos_reg.process_proven,
                "{vendor} register via intermediate sh -c must verify and prove process"
            );
            assert!(!ver_pos_reg.process_mismatch);
            assert!(!ver_pos_reg.unverified_process);
            let positive = evaluate_registration_guard(RegistrationGuardArgs {
                env: &env,
                store: Some(&store),
                persona: "feira",
                challenger_vendor: Some(vendor),
                challenger_adapter: RouteAdapter::from_vendor_str(vendor),
                challenger_session_identity: Some((vendor, new_sid.as_str())),
                challenger_pid: (vendor == "claude").then_some(hosted_pid),
                raw_hosted_id: Some(&format!("{vendor}:feira")),
                raw_generation: Some(gen1),
                env_persona: Some("feira"),
                has_foreign_agy_env: false,
                ignore_process_hosted_env: false,
                replace: true,
                proc_ctx: CallerProcessContext::Register {
                    self_pid: hook_sh_pid,
                    captured_route_pid: (vendor == "claude").then_some(hosted_pid),
                    session_id: Some(&new_sid),
                },
            });
            assert!(
                positive.is_ok(),
                "genuine {vendor} hosted CLI must register with --replace"
            );

            // Negative Hook & Register (`Hosted CLI -> sh -c -> Child CLI -> sh -c -> hook / register`):
            let child_sid = format!("{vendor}-child-sid");
            let ver_neg_hook = verify_hosted_session_in_store(
                &store,
                vendor,
                "feira",
                Some(&format!("{vendor}:feira")),
                Some(gen1),
                CallerProcessContext::Hook {
                    caller_pid: child_sh_pid,
                    session_id: &child_sid,
                },
            );
            assert!(
                !ver_neg_hook.verified && ver_neg_hook.process_mismatch,
                "child {vendor} hook via intermediate sh -c must be rejected with process_mismatch"
            );
            assert!(!ver_neg_hook.unverified_process);

            let guard_neg_hook = evaluate_registration_guard(RegistrationGuardArgs {
                env: &env,
                store: Some(&store),
                persona: "feira",
                challenger_vendor: Some(vendor),
                challenger_adapter: RouteAdapter::from_vendor_str(vendor),
                challenger_session_identity: Some((vendor, child_sid.as_str())),
                challenger_pid: (vendor == "claude").then_some(child_cli_pid),
                raw_hosted_id: Some(&format!("{vendor}:feira")),
                raw_generation: Some(gen1),
                env_persona: Some("feira"),
                has_foreign_agy_env: false,
                ignore_process_hosted_env: false,
                replace: false,
                proc_ctx: CallerProcessContext::Hook {
                    caller_pid: child_sh_pid,
                    session_id: &child_sid,
                },
            })
            .unwrap_err();
            assert_eq!(
                guard_neg_hook.diagnostic.outcome,
                RegistrationDiagnosticOutcome::Refused
            );
            assert_eq!(
                guard_neg_hook.diagnostic.reason,
                RegistrationConflictReason::HostedIdentityMismatch
            );
            assert!(!guard_neg_hook.diagnostic.unverified_process);

            for neg_captured_pid in [
                (vendor == "claude").then_some(child_cli_pid),
                Some(hosted_pid),
            ] {
                let ver_neg_reg = verify_hosted_session_in_store(
                    &store,
                    vendor,
                    "feira",
                    Some(&format!("{vendor}:feira")),
                    Some(gen1),
                    CallerProcessContext::Register {
                        self_pid: child_sh_pid,
                        captured_route_pid: neg_captured_pid,
                        session_id: Some(&child_sid),
                    },
                );
                assert!(
                    !ver_neg_reg.verified && ver_neg_reg.process_mismatch,
                    "child {vendor} register via intermediate sh -c must be rejected (captured_pid={neg_captured_pid:?})"
                );
                let guard_neg_reg = evaluate_registration_guard(RegistrationGuardArgs {
                    env: &env,
                    store: Some(&store),
                    persona: "feira",
                    challenger_vendor: Some(vendor),
                    challenger_adapter: RouteAdapter::from_vendor_str(vendor),
                    challenger_session_identity: Some((vendor, child_sid.as_str())),
                    challenger_pid: neg_captured_pid,
                    raw_hosted_id: Some(&format!("{vendor}:feira")),
                    raw_generation: Some(gen1),
                    env_persona: Some("feira"),
                    has_foreign_agy_env: false,
                    ignore_process_hosted_env: false,
                    replace: true,
                    proc_ctx: CallerProcessContext::Register {
                        self_pid: child_sh_pid,
                        captured_route_pid: neg_captured_pid,
                        session_id: Some(&child_sid),
                    },
                })
                .unwrap_err();
                assert_eq!(
                    guard_neg_reg.diagnostic.outcome,
                    RegistrationDiagnosticOutcome::Refused
                );
                assert_eq!(
                    guard_neg_reg.diagnostic.reason,
                    RegistrationConflictReason::HostedIdentityMismatch
                );
                assert!(!guard_neg_reg.diagnostic.unverified_process);
                let generation_only = evaluate_registration_guard(RegistrationGuardArgs {
                    env: &env,
                    store: Some(&store),
                    persona: "feira",
                    challenger_vendor: Some(vendor),
                    challenger_adapter: RouteAdapter::from_vendor_str(vendor),
                    challenger_session_identity: Some((vendor, child_sid.as_str())),
                    challenger_pid: neg_captured_pid,
                    raw_hosted_id: None,
                    raw_generation: Some(gen1),
                    env_persona: Some("feira"),
                    has_foreign_agy_env: false,
                    ignore_process_hosted_env: false,
                    replace: true,
                    proc_ctx: CallerProcessContext::Register {
                        self_pid: child_sh_pid,
                        captured_route_pid: neg_captured_pid,
                        session_id: Some(&child_sid),
                    },
                });
                assert!(
                    generation_only.is_err(),
                    "a child cannot bypass hosted verification by omitting FL_HOSTED_ID"
                );
            }

            // End-to-end protected hook execution with a real listener.
            let _listener = (vendor == "claude").then(|| {
                store
                    .register_agent(RegisterAgentArgs {
                        display_name: "Feira".into(),
                        email: None,
                        project: "ferroloop".into(),
                        role: AgentRole::Assistant,
                        extra_areas: vec![],
                        create_area: true,
                        replace: false,
                        at: now_at(),
                        by: "owner".into(),
                    })
                    .unwrap();
                std::os::unix::net::UnixListener::bind(
                    rig.dir.path().join(format!("{}.sock", std::process::id())),
                )
                .unwrap()
            });
            rec.pid = Some(std::process::id());
            rec.pid_start_time = fl_wire::identity::proc_start_time_ticks(std::process::id());
            fl_hub::lifecycle::persist_hosted_session(&store, &rec, "owner").unwrap();

            unsafe {
                std::env::set_var("FL_HOSTED_ID", format!("{vendor}:feira"));
                std::env::set_var("AGENT_HYDRATION_GENERATION", gen1);
                if vendor == "claude" {
                    std::env::set_var(
                        "CLAUDE_CODE_MESSAGING_SOCKET",
                        rig.dir.path().join(format!("{}.sock", std::process::id())),
                    );
                } else {
                    std::env::remove_var("CLAUDE_CODE_MESSAGING_SOCKET");
                }
            }
            let out = rig.run(
                vendor,
                json!({
                    "hook_event_name": "SessionStart",
                    "session_id": new_sid,
                    "cwd": rig.dir.path(),
                }),
            );
            assert_eq!(out, json!({}));
            let registered_route = rig.route_of("feira").expect("route registered");
            assert_eq!(
                registered_route.session_identity(),
                Some((vendor, new_sid.as_str())),
                "genuine {vendor} hook must register cleanly"
            );
            let after = RouteTable::load(Some(&rig.routes_path()));
            let diag = after
                .registration_diagnostics
                .last()
                .expect("replaced diagnostic recorded");
            assert_eq!(diag.outcome, RegistrationDiagnosticOutcome::Replaced);
            assert!(
                !diag.unverified_process,
                "process-proven {vendor} hosted verification must record unverified_process: false"
            );

            // Clean up the spawned process group for this vendor iteration.
            unsafe {
                libc::kill(-(hosted_pid as i32), libc::SIGKILL);
            }
            let _ = hosted_cli.wait();
        }

        // 1b. Hosted Claude session with `pid: Some(std::process::id())`:
        // a same-vendor Claude child socket (`888999 != std::process::id()`) inheriting
        // `FL_HOSTED_ID` and `AGENT_HYDRATION_GENERATION` is refused before publication.
        let root_claude_route = VendorRoute::Claude {
            pid: std::process::id(),
            session_id: "claude-root-sid".into(),
            socket_path: rig.dir.path().join(format!("{}.sock", std::process::id())),
            key_path: None,
        };
        let mut table = RouteTable::default();
        table.upsert_explicit_with_meta(
            "feira",
            root_claude_route.clone(),
            now_at(),
            Some("claude:feira".into()),
            Some(gen1.into()),
            false,
        );
        table.save(Some(&rig.routes_path())).unwrap();
        unsafe {
            std::env::set_var("FL_HOSTED_ID", "claude:feira");
            std::env::set_var("AGENT_HYDRATION_GENERATION", gen1);
            std::env::set_var(
                "CLAUDE_CODE_MESSAGING_SOCKET",
                rig.dir.path().join("888999.sock"),
            );
        }
        let claude_child_out = rig.run(
            "claude",
            json!({
                "hook_event_name": "SessionStart",
                "session_id": "claude-child-spike-sid",
                "cwd": rig.dir.path(),
            }),
        );
        assert_eq!(claude_child_out, json!({}));
        assert_eq!(rig.route_of("feira"), Some(root_claude_route));
        let after_claude_child = RouteTable::load(Some(&rig.routes_path()));
        assert!(after_claude_child.registration_diagnostics.is_empty());

        // 2. Pre-deploy Claude incumbent with `hydration_generation: None` and live `old_pid`
        // vs child Claude with inherited `AGENT_HYDRATION_GENERATION` and different PID (`999111 != std::process::id()`) -> refused!
        // Missing saved process evidence cannot authorize a hosted hook.
        {
            let store = env.open_for_scope(Some(&StateScope::Workspace)).unwrap();
            let rec_no_pid = fl_hub::lifecycle::HostedSessionRecord {
                session_protocol: fl_core::SessionProtocolKind::Native,
                acp_session_id: None,
                acp_generation: None,
                acp_profile_fingerprint: None,
                acp_assignment: None,
                acp_uncertain_permission_fences: Vec::new(),
                session_id: "claude:feira".into(),
                persona: "feira".into(),
                project: "ferroloop".into(),
                role: "assistant".into(),
                vendor: "claude".into(),
                model: None,
                thinking_level: None,
                node_id: "local".into(),
                hosted: true,
                status: fl_hub::lifecycle::STATUS_RUNNING.into(),
                block: None,
                stop_reason: None,
                launch_prerequisite_detail: None,
                restart_policy: "on-failure".into(),
                restart_count: 0,
                tmux_target: Some("Feira:claude".into()),
                host_session_id: Some("Feira.claude".into()),
                cwd: None,
                context_window: None,
                posture: fl_core::permissions::Posture::Auto,
                launch_permission: None,
                permission_preset: None,
                permission_preset_confirmed: false,
                confirmed_permission: None,
                hydration_dispatched: true,
                hydration_status: fl_hub::lifecycle::HydrationStatus::Confirmed,
                hydration_generation: Some(gen2.into()),
                runtime_spawned: true,
                tombstone_ids: Vec::new(),
                vendor_session_id: Some("claude-predeploy-sid".into()),
                pid: None,
                runtime_leader_pid: None,
                pid_start_time: None,
                created_at_ms: 2,
                updated_at_ms: 2,
                supervisor_transfer: false,
                decommission_prepared_at_ms: None,
            };
            fl_hub::lifecycle::persist_hosted_session(&store, &rec_no_pid, "owner").unwrap();
        }
        let parent_sock = rig.dir.path().join(format!("{}.sock", std::process::id()));
        let predeploy_claude = VendorRoute::Claude {
            pid: std::process::id(),
            session_id: "claude-predeploy-sid".into(),
            socket_path: parent_sock,
            key_path: None,
        };
        let mut table = RouteTable::default();
        table.upsert_explicit_with_meta(
            "feira",
            predeploy_claude.clone(),
            now_at(),
            Some("claude:feira".into()),
            None, // pre-deploy route entry has `hydration_generation: None`
            false,
        );
        table.save(Some(&rig.routes_path())).unwrap();

        unsafe {
            std::env::set_var("FL_HOSTED_ID", "claude:feira");
            std::env::set_var("AGENT_HYDRATION_GENERATION", gen2);
            std::env::set_var(
                "CLAUDE_CODE_MESSAGING_SOCKET",
                rig.dir.path().join("999111.sock"),
            );
        }
        let child_out = rig.run(
            "claude",
            json!({
                "hook_event_name": "SessionStart",
                "session_id": "claude-child-over-predeploy",
                "cwd": rig.dir.path(),
            }),
        );
        assert_eq!(child_out, json!({}));
        assert_eq!(
            rig.route_of("feira"),
            Some(predeploy_claude),
            "pre-deploy Claude incumbent with hydration_generation: None and live PID must refuse child Claude PID"
        );
        let after_predeploy = RouteTable::load(Some(&rig.routes_path()));
        assert!(after_predeploy.registration_diagnostics.is_empty());
    }

    #[test]
    fn refused_register_does_not_write_agent_or_hydration_ack_and_reachable_daemon_error_does_not_clobber_routes_file()
     {
        use fl_core::StateStore;
        use fl_wire::daemon::{DaemonStatus, LocalResponse};
        use fl_wire::identity::RouteEntry;
        use std::io::{BufRead, BufReader, Write};
        use std::os::unix::net::UnixListener;

        let rig = HookRig::new(Some("feira"));
        let env = StateEnv {
            explicit_db: Some(&rig.db),
            default_store: &rig.db,
            cfg: &rig.cfg,
            cwd: rig.dir.path(),
        };

        // Seed a live explicit Agy route for `feira` on disk, with NO `feira` agent in StateStore yet.
        let live_agy = VendorRoute::Agy {
            conversation_id: "conv-live-feira".into(),
            ls_pid: Some(std::process::id()),
            ls_address: Some("127.0.0.1:42111".into()),
            csrf_token: None,
            agentapi_exe: None,
        };
        let mut table = RouteTable::default();
        table.upsert_explicit_with_meta(
            "feira",
            live_agy.clone(),
            now_at(),
            Some("antigravity:feira".into()),
            Some("gen-1".into()),
            false,
        );
        table.save(Some(&rig.routes_path())).unwrap();

        // Minor #8: A refused `fl wire register` (without `--replace` or with foreign hosted env)
        // must fail in `evaluate_registration_guard` BEFORE `fence_hydration_register`,
        // `store.register_agent`, or `record_hydration_ack`!
        let stale_gen = "01c00000-0000-7000-8000-000000000001";
        let newer_gen = "01c00000-0000-7000-8000-000000000002";
        {
            let store = env.open_for_scope(Some(&StateScope::Workspace)).unwrap();
            let rec = fl_hub::lifecycle::HostedSessionRecord {
                session_protocol: fl_core::SessionProtocolKind::Native,
                acp_session_id: None,
                acp_generation: None,
                acp_profile_fingerprint: None,
                acp_assignment: None,
                acp_uncertain_permission_fences: Vec::new(),
                session_id: "antigravity:feira".into(),
                persona: "feira".into(),
                project: "ferroloop".into(),
                role: "assistant".into(),
                vendor: "antigravity".into(),
                model: None,
                thinking_level: None,
                node_id: "local".into(),
                hosted: true,
                status: fl_hub::lifecycle::STATUS_RUNNING.into(),
                block: None,
                stop_reason: None,
                launch_prerequisite_detail: None,
                restart_policy: "on-failure".into(),
                restart_count: 0,
                tmux_target: None,
                host_session_id: Some("Feira.antigravity".into()),
                cwd: None,
                context_window: None,
                posture: fl_core::permissions::Posture::Auto,
                launch_permission: None,
                permission_preset: None,
                permission_preset_confirmed: false,
                confirmed_permission: None,
                hydration_dispatched: true,
                hydration_status: fl_hub::lifecycle::HydrationStatus::Unconfirmed,
                hydration_generation: Some(newer_gen.into()),
                runtime_spawned: true,
                tombstone_ids: Vec::new(),
                vendor_session_id: None,
                pid: None,
                runtime_leader_pid: None,
                pid_start_time: None,
                created_at_ms: 1,
                updated_at_ms: 1,
                supervisor_transfer: false,
                decommission_prepared_at_ms: None,
            };
            fl_hub::lifecycle::persist_hosted_session(&store, &rec, "owner").unwrap();
        }
        let child_sock = rig.dir.path().join(format!("{}.sock", std::process::id()));
        unsafe {
            std::env::set_var("CLAUDE_CODE_MESSAGING_SOCKET", &child_sock);
            std::env::set_var("CLAUDE_SESSION_ID", "claude-blocked-reg");
        }
        let reg_err = execute_register_with_hydration_env(
            &env,
            "Feira".into(),
            "ferroloop".into(),
            "assistant".into(),
            None,
            false,
            Some(stale_gen),
            None,
        )
        .unwrap_err();
        assert_eq!(reg_err.0, 1);
        assert!(
            !reg_err.1.contains("superseded by a newer launch"),
            "evaluate_registration_guard must refuse before fence_hydration_register runs: {}",
            reg_err.1
        );
        let store = env.open_for_scope(Some(&StateScope::Workspace)).unwrap();
        assert!(
            store.agent_by_name("feira").unwrap().is_none(),
            "refused fl wire register must not write agent to StateStore"
        );
        let acks = store
            .list_state(
                Some(&StateScope::Workspace),
                Some(fl_core::state::StateConcern::Runtime),
            )
            .unwrap();
        assert!(
            acks.iter().all(|e| !e
                .slug
                .starts_with(fl_hub::lifecycle::HYDRATION_ACK_SLUG_PREFIX)),
            "refused fl wire register must not write hydration-ack-* to StateStore"
        );

        // Minor #5: When the daemon is reachable (`LocalClient::connect` succeeds) and returns
        // `LocalResponse::Error` to `RecordRegistrationDiagnostic`, the CLI must NOT overwrite
        // the routes file on disk.
        RouteTable::default()
            .save(Some(&rig.routes_path()))
            .unwrap();
        let sock_path = rig.dir.path().join("none.sock");
        let listener = UnixListener::bind(&sock_path).unwrap();
        let sock_for_srv = sock_path;
        let live_agy_srv = live_agy;
        let server = std::thread::spawn(move || {
            for _ in 0..2 {
                let (mut stream, _) = listener.accept().unwrap();
                let mut line = String::new();
                BufReader::new(stream.try_clone().unwrap())
                    .read_line(&mut line)
                    .unwrap();
                let raw: Value = serde_json::from_str(&line).unwrap();
                match raw.get("op").and_then(Value::as_str) {
                    Some("status") => {
                        let resp = LocalResponse::Status(DaemonStatus {
                            node_id: "n".into(),
                            host: "h".into(),
                            socket_path: sock_for_srv.clone(),
                            listen_addr: None,
                            connected_peers: vec![],
                            routes: vec![RouteEntry {
                                persona: "feira".into(),
                                route: live_agy_srv.clone(),
                                updated_at: now_at(),
                                identity_at: None,
                                explicit: true,
                                hosted_id: Some("antigravity:feira".into()),
                                hydration_generation: Some("gen-1".into()),
                                registered_hosted_native_id: None,
                                external_rebind_from: None,
                                pid_start_time: None,
                            }],
                            dispatch_diagnostics: None,
                            registration_diagnostics: vec![],
                            pending_recipients: vec![],
                            delivery_observations: vec![],
                            delivery_observations_complete: None,
                            codex_queues: vec![],
                        });
                        writeln!(stream, "{}", serde_json::to_string(&resp).unwrap()).unwrap();
                    }
                    _ => {
                        writeln!(
                            stream,
                            "{}",
                            serde_json::to_string(&LocalResponse::Error {
                                message: "unknown variant".into(),
                            })
                            .unwrap()
                        )
                        .unwrap();
                    }
                }
            }
        });

        let _ = rig.run(
            "claude",
            json!({
                "hook_event_name": "SessionStart",
                "session_id": "claude-vs-reachable-daemon",
                "cwd": rig.dir.path(),
            }),
        );
        server.join().unwrap();
        let on_disk = RouteTable::load(Some(&rig.routes_path()));
        assert!(
            on_disk.registration_diagnostics.is_empty(),
            "CLI must not write directly to routes file when daemon socket is reachable"
        );
    }

    #[test]
    fn claude_resume_same_session_id_and_external_codex_refresh_succeed_over_live_explicit_incumbent()
     {
        let rig = HookRig::new(Some("feira"));
        let env = StateEnv {
            explicit_db: Some(&rig.db),
            default_store: &rig.db,
            cfg: &rig.cfg,
            cwd: rig.dir.path(),
        };

        // 1. `claude --resume <same_session_id>` (new PID, same native `session_id` as live explicit
        // `VendorRoute::Claude` incumbent) updates the route's PID cleanly!
        let old_sock = rig.dir.path().join(format!("{}.sock", std::process::id()));
        let mut table = RouteTable::default();
        table.upsert_explicit_with_meta(
            "feira",
            VendorRoute::Claude {
                pid: std::process::id(),
                session_id: "019d0000-0000-7000-8000-000000000123".into(),
                socket_path: old_sock,
                key_path: None,
            },
            now_at(),
            Some("claude:feira".into()),
            Some("gen-1".into()),
            false,
        );
        table.save(Some(&rig.routes_path())).unwrap();

        let new_pid = 654321u32;
        let new_sock = rig.dir.path().join(format!("{new_pid}.sock"));
        unsafe {
            std::env::remove_var("FL_HOSTED_ID");
            std::env::remove_var("AGENT_HYDRATION_GENERATION");
            std::env::set_var("CLAUDE_CODE_MESSAGING_SOCKET", &new_sock);
        }
        let resume_out = rig.run(
            "claude",
            json!({
                "hook_event_name": "SessionStart",
                "session_id": "019d0000-0000-7000-8000-000000000123",
                "cwd": rig.dir.path(),
            }),
        );
        assert_eq!(resume_out, json!({}));
        assert!(matches!(
            rig.route_of("feira"),
            Some(VendorRoute::Claude { pid, ref session_id, .. })
                if pid == new_pid && session_id == "019d0000-0000-7000-8000-000000000123"
        ));

        // 2. An external Codex session can refresh an explicit route through the hook
        // and `fl wire register`.
        let mut codex_table = RouteTable::default();
        codex_table.upsert_explicit(
            "feira",
            VendorRoute::Codex {
                thread_id: "thread-codex-1".into(),
                cwd: Some(rig.dir.path().to_path_buf()),
            },
            now_at(),
        );
        codex_table.save(Some(&rig.routes_path())).unwrap();

        let codex_transcript = rig.dir.path().join(".codex-feira-refresh.jsonl");
        std::fs::write(
            &codex_transcript,
            "{\"type\":\"user\",\"content\":\"agent-msg register Feira\"}\n",
        )
        .unwrap();
        let codex_hook_out = rig.run(
            "codex",
            json!({
                "hook_event_name": "SessionStart",
                "session_id": "thread-codex-2",
                "cwd": rig.dir.path(),
                "transcript_path": codex_transcript,
            }),
        );
        assert_eq!(codex_hook_out, json!({}));
        assert!(matches!(
            rig.route_of("feira"),
            Some(VendorRoute::Codex { ref thread_id, .. }) if thread_id == "thread-codex-2"
        ));

        unsafe {
            std::env::remove_var("CLAUDE_CODE_MESSAGING_SOCKET");
            std::env::set_var("CODEX_THREAD_ID", "thread-codex-3");
        }
        assert_eq!(
            execute_register_with_hydration_env(
                &env,
                "Feira".into(),
                "ferroloop".into(),
                "assistant".into(),
                None,
                false,
                None,
                None,
            )
            .unwrap(),
            0
        );
        assert!(matches!(
            rig.route_of("feira"),
            Some(VendorRoute::Codex { ref thread_id, .. }) if thread_id == "thread-codex-3"
        ));
    }

    #[test]
    fn resolve_routes_path_for_never_returns_empty_and_respects_precedence() {
        let _guard = hook_env_lock();
        let tmp = tempfile::tempdir().unwrap();
        let cfg = Config::default();
        let db = tmp.path().join("explicit").join("store.fls");
        unsafe {
            std::env::remove_var("FL_WIRE_ROUTES");
        }
        let env_with_db = StateEnv {
            explicit_db: Some(&db),
            default_store: tmp.path(),
            cfg: &cfg,
            cwd: tmp.path(),
        };
        assert_eq!(
            resolve_routes_path_for(&env_with_db),
            tmp.path().join("explicit").join("fl-wire-routes.json")
        );

        let env_without_db = StateEnv {
            explicit_db: None,
            default_store: tmp.path(),
            cfg: &cfg,
            cwd: tmp.path(),
        };
        let default_resolved = resolve_routes_path_for(&env_without_db);
        assert!(!default_resolved.as_os_str().is_empty());
        assert_eq!(default_resolved, fl_wire::identity::default_routes_path());
    }

    #[cfg(unix)]
    #[test]
    fn execute_send_without_daemon_queues_without_in_process_dispatch_unless_no_daemon_is_set() {
        use std::os::unix::net::UnixListener;
        let _guard = hook_env_lock();
        let tmp = tempfile::tempdir().unwrap();
        let db = tmp.path().join("store.fls");
        let sock = tmp.path().join("unreachable.sock");
        let routes_path = tmp.path().join("fl-wire-routes.json");
        let hook_sock = tmp.path().join("felicia-hook.sock");
        let listener = UnixListener::bind(&hook_sock).unwrap();
        listener.set_nonblocking(true).unwrap();

        let mut routes = RouteTable::default();
        routes.upsert(
            "felicia",
            VendorRoute::Webhook {
                socket_path: hook_sock,
            },
            now_at(),
        );
        routes.save(Some(&routes_path)).unwrap();

        unsafe {
            std::env::set_var("FL_WIRE_SOCKET", &sock);
            std::env::set_var("FL_WIRE_ROUTES", &routes_path);
            std::env::remove_var("FL_WIRE_NO_DAEMON");
        }
        let cfg = Config::default();
        let env = StateEnv {
            explicit_db: Some(&db),
            default_store: tmp.path(),
            cfg: &cfg,
            cwd: tmp.path(),
        };

        // 1. Default (`no_daemon = false`) when daemon socket is unreachable:
        //    stores message (`Pending`, `attempts == 0`), enqueues for daemon, and NEVER dispatches in-process!
        let (queued_msg, queued_rcpts) = execute_send_with_options(
            &env,
            SendWireArgs {
                id: None,
                sender_id: None,
                sender_name: "felix".into(),
                sender_host: None,
                to: WireAddress::AgentName("felicia".into()),
                kind: MessageKind::Mail,
                urgency: MessageUrgency::Normal,
                durable: true,
                subject: "no-client-dispatch".into(),
                body: "daemon will deliver".into(),
                reply_to: None,
                thread_id: None,
                deadline_at: None,
                at: now_at(),
            },
            false,
        )
        .unwrap();
        assert_eq!(queued_rcpts.len(), 1);
        assert_eq!(queued_rcpts[0].status, DeliveryStatus::Pending);
        assert_eq!(queued_rcpts[0].attempts, 0);
        assert!(
            listener.accept().is_err(),
            "client must never dispatch in-process when no_daemon is false"
        );
        let awaiting = env
            .open_for_scope(Some(&StateScope::Workspace))
            .unwrap()
            .list_wire_awaiting_daemon()
            .unwrap();
        assert_eq!(awaiting.len(), 1);
        assert_eq!(awaiting[0].0, queued_msg.id);

        // If the store write fails, `execute_send_with_options` returns `Err` and records no marker.
        let err = execute_send_with_options(
            &env,
            SendWireArgs {
                id: None,
                sender_id: None,
                sender_name: "felix".into(),
                sender_host: None,
                to: WireAddress::AgentName("felicia".into()),
                kind: MessageKind::Mail,
                urgency: MessageUrgency::Normal,
                durable: true,
                subject: "   ".into(),
                body: "invalid empty subject".into(),
                reply_to: None,
                thread_id: None,
                deadline_at: None,
                at: now_at(),
            },
            false,
        );
        assert!(err.is_err());
        let awaiting_after_err = env
            .open_for_scope(Some(&StateScope::Workspace))
            .unwrap()
            .list_wire_awaiting_daemon()
            .unwrap();
        assert_eq!(awaiting_after_err.len(), 1);

        // 2. Explicit `no_daemon = true` (`--no-daemon` / `FL_WIRE_NO_DAEMON=1`) dispatches in-process.
        let (_, direct_rcpts) = execute_send_with_options(
            &env,
            SendWireArgs {
                id: None,
                sender_id: None,
                sender_name: "felix".into(),
                sender_host: None,
                to: WireAddress::AgentName("felicia".into()),
                kind: MessageKind::Mail,
                urgency: MessageUrgency::Normal,
                durable: true,
                subject: "explicit-no-daemon".into(),
                body: "offline mode".into(),
                reply_to: None,
                thread_id: None,
                deadline_at: None,
                at: now_at(),
            },
            true,
        )
        .unwrap();
        assert_eq!(direct_rcpts.len(), 1);
        assert_eq!(direct_rcpts[0].status, DeliveryStatus::Acked);
        assert_eq!(direct_rcpts[0].attempts, 1);
        assert!(
            listener.accept().is_ok(),
            "explicit --no-daemon must dispatch in-process"
        );
        assert_eq!(
            listener.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
        let admissions = env
            .open_for_scope(Some(&StateScope::Workspace))
            .unwrap()
            .list_wire_delivery_admissions()
            .unwrap();
        assert_eq!(admissions.len(), 1);
        assert_eq!(admissions[0].message_id, queued_msg.id);

        unsafe {
            std::env::remove_var("FL_WIRE_SOCKET");
            std::env::remove_var("FL_WIRE_ROUTES");
        }
    }

    #[cfg(unix)]
    #[test]
    fn execute_send_keeps_inline_admission_when_hosted_ownership_starts_before_push() {
        use std::os::unix::net::UnixListener;

        fn assert_unattempted_admission(store: &AnyStore, id: &MessageId) {
            let receipts = store.list_wire_receipts(id).unwrap();
            let [receipt] = receipts.as_slice() else {
                panic!("expected one direct receipt, got {receipts:?}");
            };
            assert_eq!(receipt.status, DeliveryStatus::Pending);
            assert_eq!(receipt.attempts, 0);
            let admissions = store.list_wire_delivery_admissions().unwrap();
            let [admission] = admissions.as_slice() else {
                panic!("expected one delivery admission, got {admissions:?}");
            };
            assert_eq!(&admission.message_id, id);
            assert!(admission.hosted.is_some());
        }

        let rig = HookRig::new(None);
        let socket = rig.dir.path().join("felicia.sock");
        let listener = UnixListener::bind(&socket).unwrap();
        listener.set_nonblocking(true).unwrap();
        rig.seed(
            "felicia",
            VendorRoute::Webhook {
                socket_path: socket,
            },
        );
        let env = StateEnv {
            explicit_db: Some(&rig.db),
            default_store: &rig.db,
            cfg: &rig.cfg,
            cwd: rig.dir.path(),
        };
        BEFORE_INLINE_WIRE_DISPATCH.set(Some(Box::new(|store, message| {
            assert!(
                hosted_codex_assistant_binding(store, "felicia")
                    .unwrap()
                    .is_none()
            );
            assert_unattempted_admission(store, &message.id);
            let record = serde_json::from_value(json!({
                "session_id":"codex:felicia", "persona":"felicia", "project":"ferroloop",
                "role":"assistant", "vendor":"codex", "node_id":"local", "hosted":true,
                "status":"running", "restart_policy":"on-failure", "restart_count":1,
                "hydration_dispatched":false,
                "hydration_generation":"01900000-0000-7000-8000-000000000002",
                "vendor_session_id":"replacement-thread", "created_at_ms":1, "updated_at_ms":2
            }))
            .unwrap();
            fl_hub::lifecycle::persist_hosted_session(store, &record, "test").unwrap();
        })));
        let (message, receipts) = execute_send_with_options(
            &env,
            SendWireArgs {
                id: None,
                sender_id: None,
                sender_name: "felix".into(),
                sender_host: None,
                to: WireAddress::AgentName("felicia".into()),
                kind: MessageKind::Mail,
                urgency: MessageUrgency::Normal,
                durable: true,
                subject: "during hosted recovery".into(),
                body: "wait for the replacement".into(),
                reply_to: None,
                thread_id: None,
                deadline_at: None,
                at: now_at(),
            },
            true,
        )
        .unwrap();
        assert_eq!(receipts.len(), 1);
        assert_eq!(receipts[0].status, DeliveryStatus::Pending);
        assert_eq!(receipts[0].attempts, 0);
        assert_eq!(
            listener.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );

        let reopened = env.open_for_scope(Some(&StateScope::Workspace)).unwrap();
        assert!(
            hosted_codex_assistant_binding(&reopened, "felicia")
                .unwrap()
                .is_some()
        );
        assert_unattempted_admission(&reopened, &message.id);
    }

    #[test]
    fn muse_hook_resolves_persona_past_50_lines_and_via_fl_hosted_id() {
        let rig = HookRig::new(None);
        let session_dir = rig
            .home()
            .join(".local/share/muse/sessions/2026/11/10/muse-long-sid");
        std::fs::create_dir_all(&session_dir).unwrap();
        let transcript = session_dir.join("session.jsonl");

        let mut lines: Vec<String> = (0..65)
            .map(|i| {
                json!({
                    "schema_version": 1,
                    "recorded_at": 1_793_104_000_000_000_i64 + i,
                    "payload_type": "runtime.session",
                    "payload": {
                        "kind": "run",
                        "event": { "kind": "step_completed", "step": i }
                    }
                })
                .to_string()
            })
            .collect();
        lines.push(
            json!({
                "schema_version": 1,
                "recorded_at": 1_793_104_670_899_152_i64,
                "payload_type": "runtime.user_intent.accepted",
                "payload": {
                    "model_messages": [{
                        "role": "user",
                        "content": "Take the name of Melisandre and take up residence in FerroLoop/ as the assistant."
                    }]
                }
            })
            .to_string(),
        );
        for i in 0..10 {
            lines.push(
                json!({
                    "schema_version": 1,
                    "recorded_at": 1_793_105_000_000_000_i64 + i,
                    "payload_type": "runtime.session",
                    "payload": {
                        "kind": "run",
                        "event": { "kind": "tool_completed", "seq": i }
                    }
                })
                .to_string(),
            );
        }
        std::fs::write(&transcript, lines.join("\n")).unwrap();

        // 1. Without FL_HOSTED_ID, the hook scans the bounded tail of the >50-line Muse transcript.
        let out = rig.run(
            "muse",
            json!({
                "event": "turn_end",
                "session_id": "muse-long-sid",
                "transcript_path": transcript,
                "cwd": rig.dir.path(),
            }),
        );
        assert_eq!(out, json!({}));
        assert!(matches!(
            rig.route_of("melisandre"),
            Some(VendorRoute::Muse { ref session_id, .. }) if session_id == "muse-long-sid"
        ));

        // 2. With FL_HOSTED_ID=muse:melisandre, the hook resolves the persona even before/without
        // transcript evidence.
        let bare_transcript = session_dir.join("bare.jsonl");
        std::fs::write(&bare_transcript, "{}\n").unwrap();
        // SAFETY: `HookRig` holds `HOOK_ENV_LOCK` and restores `FL_HOSTED_ID` on drop.
        unsafe {
            std::env::set_var("FL_HOSTED_ID", "muse:melisandre");
        }
        let out = rig.run(
            "muse",
            json!({
                "event": "turn_end",
                "session_id": "muse-hosted-sid",
                "transcript_path": bare_transcript,
                "cwd": rig.dir.path(),
            }),
        );
        assert_eq!(out, json!({}));
        assert!(matches!(
            rig.route_of("melisandre"),
            Some(VendorRoute::Muse { ref session_id, .. }) if session_id == "muse-hosted-sid"
        ));
    }

    #[test]
    fn claude_shaped_muse_plugin_hook_resolves_session_dir_and_preserves_foreign_claude_guard() {
        use std::io::Write;

        let _guard = hook_env_lock();
        let tmp = tempfile::tempdir().unwrap();
        let db = tmp.path().join("store.redb");
        let routes = tmp.path().join("routes.json");
        let fake_home = tmp.path().join("home");
        let muse_sid = "20261110_141200_00000000-0000-0000-0000-000000000471";
        let muse_session_dir = fake_home
            .join(".local/share/muse/sessions/2026/11/10")
            .join(muse_sid);
        std::fs::create_dir_all(&muse_session_dir).unwrap();
        let muse_tp = muse_session_dir.join("session.jsonl");
        {
            let mut f = std::fs::File::create(&muse_tp).unwrap();
            for idx in 0..80 {
                writeln!(
                    f,
                    r#"{{"payload_type":"session.event","payload":{{"seq":{idx}}}}}"#
                )
                .unwrap();
            }
            writeln!(
                f,
                r#"{{"payload_type":"runtime.user_intent.accepted","payload":{{"model_messages":[{{"role":"user","content":"You are Kacey, the Muse agent."}}]}}}}"#
            )
            .unwrap();
        }

        let prev_home = std::env::var_os("HOME");
        unsafe {
            std::env::set_var("HOME", &fake_home);
            std::env::set_var("FL_WIRE_ROUTES", &routes);
            std::env::set_var("FL_WIRE_DISABLE_HOST_DISCOVERY", "1");
            std::env::set_var("FL_HOSTED_ID", "muse:kacey");
            std::env::remove_var("AGENT_PERSONA");
            std::env::remove_var("AGENT_NAME");
        }

        let cfg = Config::default();
        let env = StateEnv {
            explicit_db: Some(&db),
            default_store: tmp.path(),
            cfg: &cfg,
            cwd: tmp.path(),
        };

        // 1. Muse's `.claude-plugin` (`agent-bus-claude-hook`) invokes `run_claude_hook` ->
        // `vendor_hook_response(&env, None, ...)` with a Claude-shaped payload lacking `vendor`,
        // `event`, and `transcript_path`. Because `session_id` matches `~/.local/share/muse/sessions`,
        // it classifies as `muse`, locates `session.jsonl`, and registers `VendorRoute::Muse`.
        let muse_payload = serde_json::json!({
            "hook_event_name": "UserPromptSubmit",
            "session_id": muse_sid,
            "cwd": tmp.path().to_string_lossy(),
        });
        vendor_hook_response(&env, None, &muse_payload.to_string()).unwrap();

        let table = RouteTable::load(Some(&routes));
        let entry = table
            .get("kacey")
            .expect("Muse .claude-plugin hook must register kacey");
        assert!(
            matches!(
                &entry.route,
                VendorRoute::Muse { session_id, .. } if session_id == muse_sid
            ),
            "expected Muse route for {muse_sid}, got {:?}",
            entry.route
        );

        // 2. When `FL_HOSTED_ID` is unset, the same Claude-shaped payload still locates
        // `session.jsonl` on disk and resolves `kacey` from line 81 via the bounded tail scan.
        unsafe {
            std::env::remove_var("FL_HOSTED_ID");
        }
        let routes_tail = tmp.path().join("routes-tail.json");
        unsafe {
            std::env::set_var("FL_WIRE_ROUTES", &routes_tail);
        }
        vendor_hook_response(&env, None, &muse_payload.to_string()).unwrap();
        let tail_table = RouteTable::load(Some(&routes_tail));
        assert!(
            matches!(
                tail_table.get("kacey").map(|e| &e.route),
                Some(VendorRoute::Muse { session_id, .. }) if session_id == muse_sid
            ),
            "Claude-shaped Muse hook must locate session.jsonl and scan tail past line 50"
        );

        // 3. A child Claude session launched inside the Muse terminal (`FL_HOSTED_ID=muse:kacey`)
        // whose `session_id` has no matching Muse session directory stays `claude` and is refused
        // by the foreign-hosted-env guard without clobbering the Muse route.
        unsafe {
            std::env::set_var("FL_WIRE_ROUTES", &routes);
            std::env::set_var("FL_HOSTED_ID", "muse:kacey");
        }
        let child_claude_payload = serde_json::json!({
            "hook_event_name": "UserPromptSubmit",
            "session_id": "99999999-8888-7777-6666-555555555555",
            "cwd": tmp.path().to_string_lossy(),
        });
        vendor_hook_response(&env, None, &child_claude_payload.to_string()).unwrap();
        let after_child = RouteTable::load(Some(&routes));
        assert!(
            matches!(
                after_child.get("kacey").map(|e| &e.route),
                Some(VendorRoute::Muse { session_id, .. }) if session_id == muse_sid
            ),
            "child Claude session with no Muse session dir must stay claude and be blocked by ForeignHostedEnv"
        );

        // 4. The real `.claude-plugin` entry point is `fl wire hook claude`, i.e.
        // `vendor_hook_response(&env, Some("claude"), ...)`. The Muse session-dir FS match
        // must still run for that explicit vendor and register the Muse route.
        let routes_explicit = tmp.path().join("routes-explicit.json");
        unsafe {
            std::env::set_var("FL_WIRE_ROUTES", &routes_explicit);
            std::env::set_var("FL_HOSTED_ID", "muse:kacey");
        }
        vendor_hook_response(&env, Some("claude"), &muse_payload.to_string()).unwrap();
        let explicit_table = RouteTable::load(Some(&routes_explicit));
        assert!(
            matches!(
                explicit_table.get("kacey").map(|e| &e.route),
                Some(VendorRoute::Muse { session_id, .. }) if session_id == muse_sid
            ),
            "explicit `fl wire hook claude` invocation must still match the Muse session dir, got {:?}",
            explicit_table.get("kacey").map(|e| &e.route)
        );

        // 5. A child Claude session invoked the same way (`Some("claude")`) whose
        // `session_id` has no Muse session directory must stay `claude` and not clobber
        // the Muse route registered in step 4.
        vendor_hook_response(&env, Some("claude"), &child_claude_payload.to_string()).unwrap();
        let after_explicit_child = RouteTable::load(Some(&routes_explicit));
        assert!(
            matches!(
                after_explicit_child.get("kacey").map(|e| &e.route),
                Some(VendorRoute::Muse { session_id, .. }) if session_id == muse_sid
            ),
            "child Claude session via Some(\"claude\") with no Muse dir must stay claude"
        );

        unsafe {
            if let Some(h) = prev_home {
                std::env::set_var("HOME", h);
            } else {
                std::env::remove_var("HOME");
            }
            std::env::remove_var("FL_WIRE_ROUTES");
            std::env::remove_var("FL_WIRE_DISABLE_HOST_DISCOVERY");
            std::env::remove_var("FL_HOSTED_ID");
        }
    }

    #[test]
    fn claude_plugin_hook_with_nonempty_hosted_store_registers_muse_route() {
        use std::io::Write;

        let _guard = hook_env_lock();
        let tmp = tempfile::tempdir().unwrap();
        let db = tmp.path().join("store.redb");
        let routes = tmp.path().join("routes.json");
        let fake_home = tmp.path().join("home");
        let muse_sid = "20261110_150000_00000000-0000-0000-0000-000000000471";
        let muse_session_dir = fake_home
            .join(".local/share/muse/sessions/2026/11/10")
            .join(muse_sid);
        std::fs::create_dir_all(&muse_session_dir).unwrap();
        let muse_tp = muse_session_dir.join("session.jsonl");
        {
            let mut f = std::fs::File::create(&muse_tp).unwrap();
            f.write_all(
                b"{\"payload_type\":\"runtime.user_intent.accepted\",\"payload\":{\"model_messages\":[{\"role\":\"user\",\"content\":\"You are Kacey, the Muse agent.\"}]}}\n",
            )
            .unwrap();
        }
        let cfg = Config::default();
        let env = StateEnv {
            explicit_db: Some(&db),
            default_store: tmp.path(),
            cfg: &cfg,
            cwd: tmp.path(),
        };
        // Non-empty store: a live hosted Muse session for kacey.
        let store = env.open_for_scope(Some(&StateScope::Workspace)).unwrap();
        let rec = fl_hub::lifecycle::HostedSessionRecord {
            session_protocol: fl_core::SessionProtocolKind::Native,
            acp_session_id: None,
            acp_generation: None,
            acp_profile_fingerprint: None,
            acp_assignment: None,
            acp_uncertain_permission_fences: Vec::new(),
            session_id: "muse:kacey".into(),
            persona: "kacey".into(),
            project: "ferroloop".into(),
            role: "assistant".into(),
            vendor: "muse".into(),
            model: None,
            thinking_level: None,
            node_id: "local".into(),
            hosted: true,
            status: fl_hub::lifecycle::STATUS_RUNNING.into(),
            block: None,
            stop_reason: None,
            launch_prerequisite_detail: None,
            restart_policy: "on-failure".into(),
            restart_count: 0,
            tmux_target: Some("Kacey:muse".into()),
            host_session_id: Some("Kacey.muse".into()),
            cwd: None,
            context_window: None,
            posture: fl_core::permissions::Posture::Auto,
            launch_permission: None,
            permission_preset: None,
            permission_preset_confirmed: false,
            confirmed_permission: None,
            hydration_dispatched: true,
            hydration_status: fl_hub::lifecycle::HydrationStatus::Confirmed,
            hydration_generation: None,
            runtime_spawned: true,
            tombstone_ids: Vec::new(),
            vendor_session_id: Some(muse_sid.into()),
            pid: None,
            runtime_leader_pid: None,
            pid_start_time: None,
            created_at_ms: 2,
            updated_at_ms: 2,
            supervisor_transfer: false,
            decommission_prepared_at_ms: None,
        };
        fl_hub::lifecycle::persist_hosted_session(&store, &rec, "owner").unwrap();
        drop(store);
        assert!(
            !fl_hub::lifecycle::list_hosted_sessions(
                &env.open_for_scope(Some(&StateScope::Workspace)).unwrap()
            )
            .unwrap()
            .is_empty(),
            "hosted store must be non-empty for this fixture"
        );

        let prev_home = std::env::var_os("HOME");
        unsafe {
            std::env::set_var("HOME", &fake_home);
            std::env::set_var("FL_WIRE_ROUTES", &routes);
            std::env::set_var("FL_WIRE_DISABLE_HOST_DISCOVERY", "1");
            std::env::set_var("FL_HOSTED_ID", "muse:kacey");
            std::env::remove_var("AGENT_PERSONA");
            std::env::remove_var("AGENT_NAME");
        }
        let payload = serde_json::json!({
            "hook_event_name": "UserPromptSubmit",
            "session_id": muse_sid,
            "cwd": tmp.path().to_string_lossy(),
        });
        vendor_hook_response(&env, Some("claude"), &payload.to_string()).unwrap();
        let table = RouteTable::load(Some(&routes));
        let entry = table
            .get("kacey")
            .expect(".claude-plugin hook must go through the Muse hosted check and register");
        assert!(matches!(
            &entry.route,
            VendorRoute::Muse { session_id, .. } if session_id == muse_sid
        ));
        assert_eq!(entry.hosted_id.as_deref(), Some("muse:kacey"));
        unsafe {
            if let Some(h) = prev_home {
                std::env::set_var("HOME", h);
            } else {
                std::env::remove_var("HOME");
            }
            std::env::remove_var("FL_WIRE_ROUTES");
            std::env::remove_var("FL_WIRE_DISABLE_HOST_DISCOVERY");
            std::env::remove_var("FL_HOSTED_ID");
        }
    }

    #[test]
    fn registration_changes_assignment_classifies_same_and_mutating_registrations() {
        let dir = tempfile::tempdir().unwrap();
        let store = fl_store::open_store(&dir.path().join("workspace.fls")).unwrap();
        let ada = store
            .register_agent(RegisterAgentArgs {
                display_name: "Ada".into(),
                email: None,
                project: "alpha".into(),
                role: AgentRole::Assistant,
                extra_areas: vec!["beta".into(), "gamma".into()],
                create_area: true,
                replace: false,
                at: now_at(),
                by: "owner".into(),
            })
            .unwrap();
        let _lead = store
            .register_agent(RegisterAgentArgs {
                display_name: "Linus".into(),
                email: None,
                project: "alpha".into(),
                role: AgentRole::Lead,
                extra_areas: vec![],
                create_area: true,
                replace: false,
                at: now_at(),
                by: "owner".into(),
            })
            .unwrap();
        let retired = store
            .register_agent(RegisterAgentArgs {
                display_name: "Grace".into(),
                email: None,
                project: "alpha".into(),
                role: AgentRole::Assistant,
                extra_areas: vec![],
                create_area: true,
                replace: false,
                at: now_at(),
                by: "owner".into(),
            })
            .unwrap();
        let retired = store.retire_agent(&retired.id, now_at(), "owner").unwrap();

        let make_args =
            |name: &str, project: &str, role: AgentRole, extras: Vec<&str>| RegisterAgentArgs {
                display_name: name.into(),
                email: None,
                project: project.into(),
                role,
                extra_areas: extras.into_iter().map(str::to_owned).collect(),
                create_area: true,
                replace: true,
                at: now_at(),
                by: name.to_ascii_lowercase(),
            };

        // Same active assignment (including case/duplicate/order normalization) -> false.
        assert!(
            !registration_changes_assignment(
                &store,
                Some(&ada),
                &make_args(
                    "Ada",
                    "ALPHA",
                    AgentRole::Assistant,
                    vec!["gamma", "beta", "beta"]
                ),
            )
            .unwrap()
        );
        // Project change -> true.
        assert!(
            registration_changes_assignment(
                &store,
                Some(&ada),
                &make_args("Ada", "delta", AgentRole::Assistant, vec!["beta", "gamma"]),
            )
            .unwrap()
        );
        // Role change -> true.
        assert!(
            registration_changes_assignment(
                &store,
                Some(&ada),
                &make_args("Ada", "alpha", AgentRole::Tester, vec!["beta", "gamma"]),
            )
            .unwrap()
        );
        // Extra areas change -> true.
        assert!(
            registration_changes_assignment(
                &store,
                Some(&ada),
                &make_args("Ada", "alpha", AgentRole::Assistant, vec!["beta"]),
            )
            .unwrap()
        );
        // Reactivating a retired agent -> true.
        assert!(
            registration_changes_assignment(
                &store,
                Some(&retired),
                &make_args("Grace", "alpha", AgentRole::Assistant, vec![]),
            )
            .unwrap()
        );
        // Replacing a sitting Lead in the same project (existing or brand-new) -> true.
        assert!(
            registration_changes_assignment(
                &store,
                Some(&ada),
                &make_args("Ada", "alpha", AgentRole::Lead, vec!["beta", "gamma"]),
            )
            .unwrap()
        );
        assert!(
            registration_changes_assignment(
                &store,
                None,
                &make_args("FreshLead", "alpha", AgentRole::Lead, vec![]),
            )
            .unwrap()
        );
        // Brand-new non-Lead or Lead in a project without a sitting Lead -> false.
        assert!(
            !registration_changes_assignment(
                &store,
                None,
                &make_args("Fresh", "alpha", AgentRole::Assistant, vec![]),
            )
            .unwrap()
        );
        assert!(
            !registration_changes_assignment(
                &store,
                None,
                &make_args("FreshLead", "delta", AgentRole::Lead, vec![]),
            )
            .unwrap()
        );
    }

    #[test]
    fn shared_authority_guard_blocks_assignment_change_but_allows_same_assignment() {
        for with_daemon in [false, true] {
            let rig = HookRig::new(None);
            let db_path = rig.dir.path().join("workspace.fls");
            let env = StateEnv {
                explicit_db: Some(&db_path),
                default_store: &db_path,
                cfg: &rig.cfg,
                cwd: rig.dir.path(),
            };
            let store = fl_store::open_store(&db_path).unwrap();
            store
                .register_agent(RegisterAgentArgs {
                    display_name: "Fixture".into(),
                    email: None,
                    project: "old".into(),
                    role: AgentRole::Assistant,
                    extra_areas: vec![],
                    create_area: true,
                    replace: false,
                    at: now_at(),
                    by: "fixture".into(),
                })
                .unwrap();

            let daemon = if with_daemon {
                let sock = rig.dir.path().join("none.sock");
                let daemon_store = std::sync::Arc::new(fl_store::open_store(&db_path).unwrap());
                Some(
                    fl_wire::daemon::spawn_workspace_daemon(
                        daemon_store,
                        fl_wire::daemon::DaemonConfig {
                            node_id: "test-node".into(),
                            host: "test-host".into(),
                            socket_path: sock,
                            routes_path: Some(rig.routes_path()),
                            home_override: Some(rig.home()),
                            listen_addr: None,
                            peers: vec![],
                            psk: Vec::new(),
                        },
                    )
                    .unwrap(),
                )
            } else {
                None
            };

            let shared = RegistryAuthorityGuard::acquire(&store, false).unwrap();

            // Project-changing registration with a route is blocked while shared guard is held.
            unsafe {
                std::env::set_var("CODEX_THREAD_ID", "t-blocked");
            }
            let err = execute_register_with_hydration_env(
                &env,
                "Fixture".into(),
                "new".into(),
                "assistant".into(),
                None,
                true,
                None,
                None,
            )
            .unwrap_err();
            assert_eq!(err.0, 1);
            assert!(
                err.1.contains("operation is in progress"),
                "with_daemon={with_daemon}: {err:?}"
            );
            assert_eq!(
                store.agent_by_name("fixture").unwrap().unwrap().project,
                "old"
            );
            assert!(rig.route_of("fixture").is_none());

            // Project-changing registration without a route is also blocked.
            unsafe {
                std::env::remove_var("CODEX_THREAD_ID");
            }
            let err_no_route = execute_register_with_hydration_env(
                &env,
                "Fixture".into(),
                "new".into(),
                "assistant".into(),
                None,
                true,
                None,
                None,
            )
            .unwrap_err();
            assert_eq!(err_no_route.0, 1);
            assert!(err_no_route.1.contains("operation is in progress"));
            assert_eq!(
                store.agent_by_name("fixture").unwrap().unwrap().project,
                "old"
            );

            // Ordinary same-assignment registration succeeds while shared guard is held.
            unsafe {
                std::env::set_var("CODEX_THREAD_ID", "t-same");
            }
            assert_eq!(
                execute_register_with_hydration_env(
                    &env,
                    "Fixture".into(),
                    "old".into(),
                    "assistant".into(),
                    None,
                    true,
                    None,
                    None,
                )
                .unwrap(),
                0
            );
            assert!(matches!(
                rig.route_of("fixture"),
                Some(VendorRoute::Codex { ref thread_id, .. }) if thread_id == "t-same"
            ));

            // Releasing the shared guard allows the project-changing registration to succeed.
            drop(shared);
            unsafe {
                std::env::set_var("CODEX_THREAD_ID", "t-new");
            }
            assert_eq!(
                execute_register_with_hydration_env(
                    &env,
                    "Fixture".into(),
                    "new".into(),
                    "assistant".into(),
                    None,
                    true,
                    None,
                    None,
                )
                .unwrap(),
                0
            );
            assert_eq!(
                store.agent_by_name("fixture").unwrap().unwrap().project,
                "new"
            );
            assert!(matches!(
                rig.route_of("fixture"),
                Some(VendorRoute::Codex { ref thread_id, .. }) if thread_id == "t-new"
            ));

            if let Some(mut d) = daemon {
                d.stop();
            }
        }
    }

    #[cfg(unix)]
    #[test]
    fn review_777_handback_parity() {
        use fl_core::StateStore;
        use fl_core::state::{
            MergeMode, RuntimeEntry, SensitivityPatch, StatePayload, UpsertStateArgs,
            hosted_respawn_state_slug,
        };
        const G_PRIOR: &str = "01950000-0000-7000-8000-000000000001";
        const G_STALE: &str = "01950000-0000-7000-8000-000000000002";
        const G_LIVE: &str = "01950000-0000-7000-8000-000000000003";

        let dir = tempfile::tempdir().unwrap();
        let store = fl_store::open_store(&dir.path().join("workspace.fls")).unwrap();
        assert!(fl_hub::lifecycle::fence_hydration_register(&store, "held", Some(G_LIVE)).is_ok());
        assert!(
            fl_wire::hub_managed::fence_hydration_register(&store, "held", Some(G_LIVE)).is_ok()
        );

        // Partial handback missing required Hub fields must fail closed identically in Hub & Wire.
        store
            .upsert_state(UpsertStateArgs {
                scope: StateScope::Workspace,
                slug: hosted_respawn_state_slug("codex:held"),
                sensitivity: SensitivityPatch::Inherit,
                payload: StatePayload::Runtime(RuntimeEntry {
                    value: serde_json::json!({
                        "handback": {
                            "generation": G_STALE,
                            "prior_generations": [G_PRIOR],
                            "published": true,
                        }
                    }),
                    merge_mode: MergeMode::LastWriter,
                }),
                at: now_at(),
                by: "test".into(),
            })
            .unwrap();
        let hub = fl_hub::lifecycle::fence_hydration_register(&store, "held", Some(G_LIVE));
        let wire = fl_wire::hub_managed::fence_hydration_register(&store, "held", Some(G_LIVE));
        assert!(
            hub.as_ref()
                .is_err_and(|m| m.contains("cannot verify hosted handback intent")),
            "hub={hub:?}"
        );
        assert!(
            wire.as_ref()
                .is_err_and(|m| m.contains("cannot verify hosted handback intent")),
            "hub={hub:?}, wire={wire:?}"
        );

        // Complete valid handback must agree on both fenced and non-fenced generations.
        let assignment = fl_core::AgentId(fl_core::ids::seq_iri(1));
        let predecessor = uuid::Uuid::parse_str("01950000-0000-7000-8000-000000000010").unwrap();
        let successor = uuid::Uuid::parse_str("01950000-0000-7000-8000-000000000020").unwrap();
        store
            .upsert_state(UpsertStateArgs {
                scope: StateScope::Workspace,
                slug: hosted_respawn_state_slug("codex:held"),
                sensitivity: SensitivityPatch::Inherit,
                payload: StatePayload::Runtime(RuntimeEntry {
                    value: serde_json::json!({
                        "handback": {
                            "generation": G_STALE,
                            "prior_generations": [G_PRIOR],
                            "predecessor": predecessor,
                            "successor": successor,
                            "successor_route": VendorRoute::codex(successor.to_string(), None),
                            "assignment": assignment,
                            "predecessor_route": VendorRoute::codex(predecessor.to_string(), None),
                            "primary": dir.path().join("routes.json"),
                            "fallback": null,
                            "published": true,
                        }
                    }),
                    merge_mode: MergeMode::LastWriter,
                }),
                at: now_at(),
                by: "test".into(),
            })
            .unwrap();
        for fenced in [G_STALE, G_PRIOR] {
            let hub = fl_hub::lifecycle::fence_hydration_register(&store, "held", Some(fenced));
            let wire = fl_wire::hub_managed::fence_hydration_register(&store, "held", Some(fenced));
            assert!(
                hub.as_ref().is_err_and(|m| m.contains("was handed back")),
                "{fenced}: hub={hub:?}"
            );
            assert!(
                wire.as_ref().is_err_and(|m| m.contains("was handed back")),
                "{fenced}: wire={wire:?}"
            );
        }
        assert!(fl_hub::lifecycle::fence_hydration_register(&store, "held", Some(G_LIVE)).is_ok());
        assert!(
            fl_wire::hub_managed::fence_hydration_register(&store, "held", Some(G_LIVE)).is_ok()
        );
    }

    #[cfg(unix)]
    #[test]
    fn review_777_late_ack_after_decommission() {
        use fl_core::StateStore;
        use std::io::{BufRead, BufReader, Write};
        use std::os::unix::net::UnixListener;
        let rig = HookRig::new(None);
        let db_path = rig.dir.path().join("workspace.fls");
        let env = StateEnv {
            explicit_db: Some(&db_path),
            default_store: &db_path,
            cfg: &rig.cfg,
            cwd: rig.dir.path(),
        };
        let store = fl_store::open_store(&db_path).unwrap();
        store
            .register_agent(RegisterAgentArgs {
                display_name: "Fixture".into(),
                email: None,
                project: "old".into(),
                role: AgentRole::Assistant,
                extra_areas: vec![],
                create_area: true,
                replace: false,
                at: now_at(),
                by: "fixture".into(),
            })
            .unwrap();
        let sock_path = rig.dir.path().join("none.sock");
        let listener = UnixListener::bind(&sock_path).unwrap();
        let generation = fl_hub::lifecycle::next_hydration_generation();
        let g1 = generation.clone();
        let db = db_path.clone();
        let server = std::thread::spawn(move || {
            loop {
                let (mut stream, _) = listener.accept().unwrap();
                let mut line = String::new();
                BufReader::new(stream.try_clone().unwrap())
                    .read_line(&mut line)
                    .unwrap();
                let req: LocalRequest = serde_json::from_str(&line).unwrap();
                if matches!(req, LocalRequest::Status { .. }) {
                    // evaluate_registration_guard probes Status before registration;
                    // reject Status so it reads routes.json and proceeds to the RPC.
                    stream
                        .write_all(b"{\"status\":\"error\",\"message\":\"status unavailable\"}\n")
                        .unwrap();
                    continue;
                }
                let LocalRequest::RegisterWorkspaceAssignment { args, .. } = req else {
                    panic!("unexpected request");
                };
                let registry = fl_store::open_store(&db).unwrap();
                let agent = {
                    let _guard = RegistryAuthorityGuard::acquire(&registry, true).unwrap();
                    registry
                        .register_agent_with_policy(args, AgentRegistrationPolicy::MemberOnly)
                        .unwrap()
                };
                // Decommission after the daemon commit and before the CLI receives its reply.
                {
                    let _guard = RegistryAuthorityGuard::acquire(&registry, true).unwrap();
                    let rec = fl_hub::lifecycle::HostedSessionRecord {
                        session_protocol: fl_core::SessionProtocolKind::Native,
                        acp_session_id: None,
                        acp_generation: None,
                        acp_profile_fingerprint: None,
                        acp_assignment: None,
                        acp_uncertain_permission_fences: Vec::new(),
                        session_id: "codex:fixture".into(),
                        persona: "fixture".into(),
                        project: "new".into(),
                        role: "assistant".into(),
                        vendor: "codex".into(),
                        model: None,
                        thinking_level: None,
                        node_id: "local".into(),
                        hosted: true,
                        status: fl_hub::lifecycle::STATUS_DECOMMISSIONED.into(),
                        block: None,
                        stop_reason: None,
                        launch_prerequisite_detail: None,
                        restart_policy: "on-failure".into(),
                        restart_count: 0,
                        tmux_target: Some("Fixture:codex".into()),
                        host_session_id: Some("Fixture.codex".into()),
                        cwd: None,
                        context_window: None,
                        posture: fl_core::permissions::Posture::Auto,
                        launch_permission: None,
                        permission_preset: None,
                        permission_preset_confirmed: false,
                        confirmed_permission: None,
                        hydration_dispatched: true,
                        hydration_status: fl_hub::lifecycle::HydrationStatus::Unconfirmed,
                        hydration_generation: Some(g1.clone()),
                        runtime_spawned: true,
                        tombstone_ids: Vec::new(),
                        vendor_session_id: None,
                        pid: None,
                        runtime_leader_pid: None,
                        pid_start_time: None,
                        created_at_ms: 1,
                        updated_at_ms: 1,
                        supervisor_transfer: false,
                        decommission_prepared_at_ms: None,
                    };
                    fl_hub::lifecycle::persist_hosted_session(&registry, &rec, "owner").unwrap();
                    assert!(
                        fl_hub::lifecycle::fence_hydration_register(
                            &registry,
                            "fixture",
                            Some(&g1)
                        )
                        .is_err()
                    );
                }
                let response = LocalResponse::WorkspaceAssignmentRegistered { agent };
                writeln!(stream, "{}", serde_json::to_string(&response).unwrap()).unwrap();
                break;
            }
        });
        // SAFETY: HookRig holds the environment lock.
        unsafe {
            std::env::set_var("CODEX_THREAD_ID", "t-new");
        }
        let result = execute_register_with_hydration_env(
            &env,
            "Fixture".into(),
            "new".into(),
            "assistant".into(),
            None,
            true,
            Some(&generation),
            None,
        );
        server.join().unwrap();
        assert_eq!(result.unwrap(), 0);
        assert!(
            fl_hub::lifecycle::fence_hydration_register(&store, "fixture", Some(&generation))
                .is_err()
        );
        assert!(
            store
                .get_state_by_key(
                    &StateScope::Workspace,
                    fl_core::state::StateConcern::Runtime,
                    &fl_hub::lifecycle::hydration_ack_slug(&generation)
                )
                .unwrap()
                .is_none(),
            "stale receipt exists after decommission"
        );
    }

    #[cfg(unix)]
    #[test]
    fn register_assignment_via_daemon_retries_shared_reacquisition_for_hydration_receipt() {
        use fl_core::StateStore;
        use std::io::{BufRead, BufReader, Write};
        use std::os::unix::net::UnixListener;
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::mpsc;

        let rig = HookRig::new(None);
        let db_path = rig.dir.path().join("workspace.fls");
        let env = StateEnv {
            explicit_db: Some(&db_path),
            default_store: &db_path,
            cfg: &rig.cfg,
            cwd: rig.dir.path(),
        };
        let store = fl_store::open_store(&db_path).unwrap();
        store
            .register_agent(RegisterAgentArgs {
                display_name: "Fixture".into(),
                email: None,
                project: "old".into(),
                role: AgentRole::Assistant,
                extra_areas: vec![],
                create_area: true,
                replace: false,
                at: now_at(),
                by: "fixture".into(),
            })
            .unwrap();
        let generation = fl_hub::lifecycle::next_hydration_generation();
        let live_hosted = fl_hub::lifecycle::HostedSessionRecord {
            session_protocol: fl_core::SessionProtocolKind::Native,
            acp_session_id: None,
            acp_generation: None,
            acp_profile_fingerprint: None,
            acp_assignment: None,
            acp_uncertain_permission_fences: Vec::new(),
            session_id: "codex:fixture".into(),
            persona: "fixture".into(),
            project: "new".into(),
            role: "assistant".into(),
            vendor: "codex".into(),
            model: None,
            thinking_level: None,
            node_id: "local".into(),
            hosted: true,
            status: fl_hub::lifecycle::STATUS_RUNNING.into(),
            block: None,
            stop_reason: None,
            launch_prerequisite_detail: None,
            restart_policy: "on-failure".into(),
            restart_count: 0,
            tmux_target: Some("Fixture:codex".into()),
            host_session_id: Some("Fixture.codex".into()),
            cwd: None,
            context_window: None,
            posture: fl_core::permissions::Posture::Auto,
            launch_permission: None,
            permission_preset: None,
            permission_preset_confirmed: false,
            confirmed_permission: None,
            hydration_dispatched: true,
            hydration_status: fl_hub::lifecycle::HydrationStatus::Unconfirmed,
            hydration_generation: Some(generation.clone()),
            runtime_spawned: true,
            tombstone_ids: Vec::new(),
            vendor_session_id: None,
            pid: None,
            runtime_leader_pid: None,
            pid_start_time: None,
            created_at_ms: 1,
            updated_at_ms: 1,
            supervisor_transfer: false,
            decommission_prepared_at_ms: None,
        };
        fl_hub::lifecycle::persist_hosted_session(&store, &live_hosted, "owner").unwrap();

        let sock_path = rig.dir.path().join("none.sock");
        let listener = UnixListener::bind(&sock_path).unwrap();
        let db = db_path.clone();
        let holder_released = Arc::new(AtomicBool::new(false));
        let holder_released_bg = Arc::clone(&holder_released);
        let server = std::thread::spawn(move || {
            loop {
                let (mut stream, _) = listener.accept().unwrap();
                let mut line = String::new();
                BufReader::new(stream.try_clone().unwrap())
                    .read_line(&mut line)
                    .unwrap();
                let req: LocalRequest = serde_json::from_str(&line).unwrap();
                if matches!(req, LocalRequest::Status { .. }) {
                    // evaluate_registration_guard probes Status before registration;
                    // reject Status so it reads routes.json and proceeds to the RPC.
                    stream
                        .write_all(b"{\"status\":\"error\",\"message\":\"status unavailable\"}\n")
                        .unwrap();
                    continue;
                }
                let LocalRequest::RegisterWorkspaceAssignment { args, .. } = req else {
                    panic!("unexpected request");
                };
                let registry = fl_store::open_store(&db).unwrap();
                let agent = {
                    let _guard = RegistryAuthorityGuard::acquire(&registry, true).unwrap();
                    registry
                        .register_agent_with_policy(args, AgentRegistrationPolicy::MemberOnly)
                        .unwrap()
                };
                // Simulate another concurrent Hub launch briefly holding exclusive
                // workspace authority right as the daemon replies to the CLI.
                let (held_tx, held_rx) = mpsc::channel();
                let db_holder = db.clone();
                let released_flag = Arc::clone(&holder_released_bg);
                let holder = std::thread::spawn(move || {
                    let holder_registry = fl_store::open_store(&db_holder).unwrap();
                    let exclusive =
                        RegistryAuthorityGuard::acquire(&holder_registry, true).unwrap();
                    held_tx.send(()).unwrap();
                    std::thread::sleep(Duration::from_millis(120));
                    released_flag.store(true, Ordering::Release);
                    drop(exclusive);
                });
                held_rx.recv().unwrap();
                let response = LocalResponse::WorkspaceAssignmentRegistered { agent };
                writeln!(stream, "{}", serde_json::to_string(&response).unwrap()).unwrap();
                stream.flush().unwrap();
                drop(stream);
                holder.join().unwrap();
                break;
            }
        });
        // SAFETY: HookRig holds the environment lock.
        unsafe {
            std::env::set_var("CODEX_THREAD_ID", "t-new");
        }
        let result = execute_register_with_hydration_env(
            &env,
            "Fixture".into(),
            "new".into(),
            "assistant".into(),
            None,
            true,
            Some(&generation),
            None,
        );
        let released_before_return = holder_released.load(Ordering::Acquire);
        server.join().unwrap();
        assert_eq!(result.unwrap(), 0);
        assert!(
            released_before_return,
            "register_assignment_via_daemon must retry until the concurrent exclusive guard releases"
        );
        assert_eq!(
            store.agent_by_name("fixture").unwrap().unwrap().project,
            "new"
        );
        let ack_entry = store
            .get_state_by_key(
                &StateScope::Workspace,
                fl_core::state::StateConcern::Runtime,
                &fl_hub::lifecycle::hydration_ack_slug(&generation),
            )
            .unwrap()
            .expect("hydration receipt must be written after retrying shared reacquisition");
        let fl_core::state::StatePayload::Runtime(rt) = ack_entry.payload else {
            panic!("expected runtime state payload for hydration receipt");
        };
        let receipt: fl_hub::lifecycle::HydrationReceipt =
            serde_json::from_value(rt.value).unwrap();
        assert_eq!(receipt.persona, "fixture");
        assert_eq!(receipt.generation, generation);
        assert_eq!(receipt.session_id, "codex:fixture");
    }

    #[cfg(unix)]
    #[test]
    fn assignment_change_never_falls_back_on_daemon_rejection_busy_unexpected_or_lost_reply() {
        use std::io::{BufRead, BufReader, Write};
        use std::os::unix::net::UnixListener;

        enum MockReply {
            Busy,
            Rejected,
            Unexpected,
            DropWithoutReply,
            StaleSocket,
        }

        for case in [
            MockReply::Busy,
            MockReply::Rejected,
            MockReply::Unexpected,
            MockReply::DropWithoutReply,
            MockReply::StaleSocket,
        ] {
            let rig = HookRig::new(None);
            let db_path = rig.dir.path().join("workspace.fls");
            let env = StateEnv {
                explicit_db: Some(&db_path),
                default_store: &db_path,
                cfg: &rig.cfg,
                cwd: rig.dir.path(),
            };
            let store = fl_store::open_store(&db_path).unwrap();
            store
                .register_agent(RegisterAgentArgs {
                    display_name: "Fixture".into(),
                    email: None,
                    project: "old".into(),
                    role: AgentRole::Assistant,
                    extra_areas: vec![],
                    create_area: true,
                    replace: false,
                    at: now_at(),
                    by: "fixture".into(),
                })
                .unwrap();
            rig.seed(
                "fixture",
                VendorRoute::Codex {
                    thread_id: "t-old".into(),
                    cwd: None,
                },
            );
            let before_routes = std::fs::read(rig.routes_path()).unwrap();
            let sock_path = rig.dir.path().join("none.sock");
            let listener = UnixListener::bind(&sock_path).unwrap();
            let server = match case {
                MockReply::StaleSocket => {
                    // Drop the listener so the socket file stays on disk (ConnectionRefused).
                    drop(listener);
                    None
                }
                _ => Some(std::thread::spawn(move || {
                    loop {
                        let (mut stream, _) = listener.accept().unwrap();
                        let mut line = String::new();
                        BufReader::new(stream.try_clone().unwrap())
                            .read_line(&mut line)
                            .unwrap();
                        let req: LocalRequest = serde_json::from_str(&line).unwrap();
                        if matches!(req, LocalRequest::Status { .. }) {
                            // evaluate_registration_guard probes Status before registration;
                            // reject Status so it reads routes.json and proceeds to the RPC.
                            stream
                                .write_all(
                                    b"{\"status\":\"error\",\"message\":\"status unavailable\"}\n",
                                )
                                .unwrap();
                            continue;
                        }
                        assert!(
                            matches!(req, LocalRequest::RegisterWorkspaceAssignment { .. }),
                            "expected RegisterWorkspaceAssignment, got {req:?}"
                        );
                        match case {
                            MockReply::Busy => {
                                stream
                                    .write_all(
                                        b"{\"status\":\"error\",\"message\":\"workspace registry assignment or lifecycle operation is in progress; retry\"}\n",
                                    )
                                    .unwrap();
                            }
                            MockReply::Rejected => {
                                stream
                                    .write_all(
                                        b"{\"status\":\"error\",\"message\":\"registration refused\"}\n",
                                    )
                                    .unwrap();
                            }
                            MockReply::Unexpected => {
                                stream
                                    .write_all(b"{\"status\":\"route_registered\"}\n")
                                    .unwrap();
                            }
                            MockReply::DropWithoutReply => {
                                // Close immediately without replying.
                            }
                            MockReply::StaleSocket => unreachable!(),
                        }
                        break;
                    }
                })),
            };

            unsafe {
                std::env::set_var("CODEX_THREAD_ID", "t-new");
            }
            let err = execute_register_with_hydration_env(
                &env,
                "Fixture".into(),
                "new".into(),
                "assistant".into(),
                None,
                true,
                None,
                None,
            )
            .unwrap_err();
            if let Some(handle) = server {
                handle.join().unwrap();
            }
            assert_eq!(err.0, 1);
            // ZERO second standalone write: both store and routes.json must be untouched!
            assert_eq!(
                store.agent_by_name("fixture").unwrap().unwrap().project,
                "old"
            );
            assert_eq!(std::fs::read(rig.routes_path()).unwrap(), before_routes);
        }
    }
}
