//! Newline-delimited JSON-RPC 2.0 MCP server over `stdin`/`stdout` (spec §5.3).
//!
//! Opens and drops `AnyStore` inside each individual `tools/call` invocation so the
//! exclusive `redb` file lock is never held while waiting on `stdin`.

use std::io::{BufRead, Write};
use std::path::PathBuf;

use fl_core::agent::{AgentRegistrationPolicy, AgentRole, RegisterAgentArgs, reports_to};
use fl_core::at::At;
use fl_core::code_index::{CodeSearchKind, load_token_gain, scan_code_index};
use fl_core::ferrostate::create_state_checkpoint;
use fl_core::ferrowire::{MessageKind, MessageUrgency, SendWireArgs, WireAddress, WireFilter};
use fl_core::ids::{Kind, ProjectId, WorkflowRunId};
use fl_core::state::{
    HandoffEntry, MemoryBasis, MemoryCategory, MemoryEntry, MemoryLifecycle, MergeMode,
    RuntimeEntry, SensitivityPatch, StateConcern, StateEntry, StatePayload, StateScope,
    UpsertStateArgs,
};
use fl_core::store::{AgentRegistry, Catalog, Handles, StateStore, WorkflowStore};
use fl_core::workflow::{
    StepAttemptReport, StepOutcome, WorkflowError, WorkflowRun, advance_workflow,
};
use fl_exec::workflow::{
    list_workflow_facts, list_workflow_handoffs, record_step_handoff, write_workflow_fact,
};
use fl_store::{AnyStore, CodeSession, DEFAULT_CODE_SYNC_BUDGET, IndexPolicy, RankMode};
use serde_json::{Value, json};
use std::time::Duration;

use crate::cmd::agent::now_at;
use crate::cmd::state::{
    DEFAULT_RENDER_MAX_BYTES, StateEnv, code_search_response_json, effective_code_limit,
    effective_search_limit, index_unavailable_line, list_visible_state, parse_concern,
    parse_memory_basis, parse_memory_category, parse_merge_mode, partial_index_line, rank_for_mode,
    ranked_result_json_for, render_state_markdown, resolve_state_in_store, search_and_record,
    search_and_record_in, validate_runtime_key,
};
use crate::cmd::wire::{
    execute_ack, execute_read, execute_reply, execute_send, inbox_item_to_json, now_millis,
    parse_message_id, resolve_caller, wait_for_reply,
};
use crate::refs::{self, Ref};

fn parse_memory_lifecycle(s: &str) -> Result<MemoryLifecycle, String> {
    MemoryLifecycle::from_wire(s).ok_or_else(|| {
        format!(
            "unknown memory lifecycle `{s}`; expected one of: {}",
            MemoryLifecycle::wire_values()
        )
    })
}

pub fn run(env: &StateEnv<'_>) -> Result<(), String> {
    let stdin = std::io::stdin();
    let stdout = std::io::stdout();
    let mut reader = stdin.lock();
    let mut line = String::new();

    loop {
        line.clear();
        let n = reader.read_line(&mut line).map_err(|e| e.to_string())?;
        if n == 0 {
            break;
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let req: Value = match serde_json::from_str(trimmed) {
            Ok(v) => v,
            Err(e) => {
                let err_resp = json!({
                    "jsonrpc": "2.0",
                    "id": Value::Null,
                    "error": {
                        "code": -32700,
                        "message": format!("parse error: {e}"),
                    }
                });
                write_line(&stdout, &err_resp)?;
                continue;
            }
        };

        let id = req.get("id").cloned();
        let method = req.get("method").and_then(Value::as_str).unwrap_or("");
        let params = req.get("params").cloned().unwrap_or_else(|| json!({}));

        // Notifications have no `id` and expect no response.
        let Some(req_id) = id else {
            continue;
        };

        let response = match method {
            "initialize" => json!({
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "protocolVersion": "2024-11-05",
                    "capabilities": {
                        "tools": {}
                    },
                    "serverInfo": {
                        "name": "fl-state-mcp",
                        "version": env!("CARGO_PKG_VERSION"),
                    }
                }
            }),
            "ping" => json!({
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {}
            }),
            "tools/list" => json!({
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "tools": tool_definitions(),
                }
            }),
            "tools/call" => {
                let tool_name = params.get("name").and_then(Value::as_str).unwrap_or("");
                let args = params
                    .get("arguments")
                    .cloned()
                    .unwrap_or_else(|| json!({}));
                match dispatch_tool(env, tool_name, &args) {
                    Ok(payload) => json!({
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "result": {
                            "content": [{
                                "type": "text",
                                "text": payload,
                            }],
                            "isError": false,
                        }
                    }),
                    Err(err_msg) => json!({
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "result": {
                            "content": [{
                                "type": "text",
                                "text": err_msg,
                            }],
                            "isError": true,
                        }
                    }),
                }
            }
            other => json!({
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {
                    "code": -32601,
                    "message": format!("method not found: {other}"),
                }
            }),
        };

        write_line(&stdout, &response)?;
    }
    Ok(())
}

fn write_line(stdout: &std::io::Stdout, val: &Value) -> Result<(), String> {
    let mut out = stdout.lock();
    let s = serde_json::to_string(val).map_err(|e| e.to_string())?;
    out.write_all(s.as_bytes()).map_err(|e| e.to_string())?;
    out.write_all(b"\n").map_err(|e| e.to_string())?;
    out.flush().map_err(|e| e.to_string())
}

fn parse_sensitivity(args: &Value) -> SensitivityPatch {
    if args
        .get("sensitive")
        .and_then(Value::as_bool)
        .unwrap_or(false)
    {
        SensitivityPatch::SetSensitive
    } else if args
        .get("clear_sensitive")
        .and_then(Value::as_bool)
        .unwrap_or(false)
    {
        SensitivityPatch::ClearSensitive
    } else {
        SensitivityPatch::Inherit
    }
}

fn req_str<'a>(args: &'a Value, key: &str) -> Result<&'a str, String> {
    args.get(key)
        .and_then(Value::as_str)
        .ok_or_else(|| format!("missing required string argument `{key}`"))
}

fn opt_str(args: &Value, key: &str) -> Result<Option<String>, String> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => Ok(Some(s.clone())),
        Some(_) => Err(format!("argument `{key}` must be a string")),
    }
}

fn parse_search_limit(args: &Value) -> Result<usize, String> {
    match args.get("limit") {
        None | Some(Value::Null) => Ok(effective_search_limit(None)),
        Some(v) => {
            if let Some(u) = v.as_u64() {
                let n = usize::try_from(u)
                    .map_err(|_| "argument `limit` must be a non-negative integer".to_string())?;
                Ok(effective_search_limit(Some(n)))
            } else if let Some(f) = v.as_f64() {
                if f.is_finite() && f >= 0.0 && f.fract() == 0.0 && f <= usize::MAX as f64 {
                    Ok(effective_search_limit(Some(f as usize)))
                } else {
                    Err("argument `limit` must be a non-negative integer".to_string())
                }
            } else {
                Err("argument `limit` must be a number".to_string())
            }
        }
    }
}

/// The optional `mode` argument of `fl_memory_search`; absent means `auto`.
fn parse_search_mode(args: &Value) -> Result<RankMode, String> {
    match opt_str(args, "mode")? {
        Some(raw) => RankMode::parse(&raw),
        None => Ok(RankMode::Auto),
    }
}

/// Parsed `fl_memory_search` arguments: `(query, scope, concern, limit)`.
fn parse_search_args(
    args: &Value,
) -> Result<(String, Option<StateScope>, Option<StateConcern>, usize), String> {
    let query = req_str(args, "query")?.to_string();
    let scope = match opt_str(args, "scope")? {
        Some(s) => Some(StateScope::from_wire(&s).map_err(|e| e.to_string())?),
        None => None,
    };
    let concern = match opt_str(args, "concern")? {
        Some(s) => Some(parse_concern(&s)?),
        None => None,
    };
    let limit = parse_search_limit(args)?;
    Ok((query, scope, concern, limit))
}

/// Parsed `fl_state_checkpoint` arguments, with `scope` left unresolved
/// (`None` means the caller's default checkpoint scope) and `by`
/// defaulting to `"fl"`.
struct CheckpointArgs {
    scope: Option<StateScope>,
    slug: Option<String>,
    summary: Option<String>,
    by: String,
}

fn parse_checkpoint_args(args: &Value) -> Result<CheckpointArgs, String> {
    if !args.is_object() {
        return Err("arguments must be a JSON object".to_string());
    }
    let scope = match opt_str(args, "scope")? {
        Some(s) => Some(StateScope::from_wire(&s).map_err(|e| e.to_string())?),
        None => None,
    };
    let slug = opt_str(args, "slug")?;
    if let Some(raw) = slug.as_deref() {
        fl_core::state::validate_slug(raw).map_err(|e| e.to_string())?;
    }
    let summary = opt_str(args, "summary")?;
    let by = match opt_str(args, "by")? {
        Some(s) if !s.trim().is_empty() => s,
        _ => "fl".to_string(),
    };
    Ok(CheckpointArgs {
        scope,
        slug,
        summary,
        by,
    })
}

/// Maximum number of subqueries in one `fl_batch_search` call.
const MAX_BATCH_QUERIES: usize = 20;

fn parse_code_kind(raw: &str) -> Result<CodeSearchKind, String> {
    CodeSearchKind::from_wire(raw).ok_or_else(|| {
        format!(
            "unknown code search kind `{raw}`; expected one of: {}",
            CodeSearchKind::wire_values()
        )
    })
}

/// Parse an optional code-search `limit` value: per-kind default when
/// absent/`null`, capped at 1000, explicit `0` preserved. Wrong-typed,
/// negative, or fractional values are errors (never silently defaulted).
fn parse_code_limit_value(value: Option<&Value>, kind: CodeSearchKind) -> Result<usize, String> {
    match value {
        None | Some(Value::Null) => Ok(effective_code_limit(None, kind)),
        Some(v) => {
            if let Some(u) = v.as_u64() {
                let n = usize::try_from(u)
                    .map_err(|_| "argument `limit` must be a non-negative integer".to_string())?;
                Ok(effective_code_limit(Some(n), kind))
            } else if let Some(f) = v.as_f64() {
                if f.is_finite() && f >= 0.0 && f.fract() == 0.0 && f <= usize::MAX as f64 {
                    Ok(effective_code_limit(Some(f as usize), kind))
                } else {
                    Err("argument `limit` must be a non-negative integer".to_string())
                }
            } else {
                Err("argument `limit` must be a number".to_string())
            }
        }
    }
}

fn code_root(env: &StateEnv<'_>, args: &Value) -> Result<PathBuf, String> {
    match opt_str(args, "root")? {
        Some(raw) => Ok(PathBuf::from(raw)),
        None => Ok(env.cwd.to_path_buf()),
    }
}

/// One validated code subquery: `(kind, query, limit)`.
struct CodeQuery {
    kind: CodeSearchKind,
    query: String,
    limit: usize,
}

fn parse_code_query(args: &Value, kind: CodeSearchKind) -> Result<CodeQuery, String> {
    if !args.is_object() {
        return Err("arguments must be a JSON object".to_string());
    }
    let query = req_str(args, "q")?.to_string();
    if query.trim().is_empty() {
        return Err("argument `q` must not be blank".to_string());
    }
    let limit = parse_code_limit_value(args.get("limit"), kind)?;
    Ok(CodeQuery { kind, query, limit })
}

fn parse_batch_queries(args: &Value) -> Result<Vec<CodeQuery>, String> {
    if !args.is_object() {
        return Err("arguments must be a JSON object".to_string());
    }
    let Some(items) = args.get("queries").and_then(Value::as_array) else {
        return Err("missing required array argument `queries`".to_string());
    };
    if items.len() > MAX_BATCH_QUERIES {
        return Err(format!(
            "`queries` holds {} entries; at most {MAX_BATCH_QUERIES} are allowed",
            items.len()
        ));
    }
    let mut parsed = Vec::with_capacity(items.len());
    for item in items {
        if !item.is_object() {
            return Err("each `queries` entry must be a JSON object".to_string());
        }
        let kind = parse_code_kind(req_str(item, "kind")?)?;
        parsed.push(parse_code_query(item, kind)?);
    }
    Ok(parsed)
}

fn run_code_tool(env: &StateEnv<'_>, kind: CodeSearchKind, args: &Value) -> Result<String, String> {
    let parsed = parse_code_query(args, kind)?;
    let root = code_root(env, args)?;
    let index = scan_code_index(&root);
    let store = env.open_for_scope(Some(&StateScope::Workspace))?;
    let (ranked, token_gain) =
        search_and_record(&store, &index, parsed.kind, &parsed.query, parsed.limit)?;
    let out = code_search_response_json(&parsed.query, parsed.kind, &ranked, token_gain);
    Ok(serde_json::to_string_pretty(&out).unwrap())
}

fn run_batch_search_tool(env: &StateEnv<'_>, args: &Value) -> Result<String, String> {
    // Validate every subquery (and the shared root) before scanning or
    // recording anything, so a bad entry cannot half-record a batch.
    let queries = parse_batch_queries(args)?;
    let root = code_root(env, args)?;
    let index = scan_code_index(&root);
    let store = env.open_for_scope(Some(&StateScope::Workspace))?;
    Ok(run_batch_queries(&store, &index, &queries)?.0)
}

/// Run `queries` over one scanned `index`. One [`CodeSession`] serves the whole
/// batch: the code sidecar is opened once, synced once and searched by each
/// subquery. The sync budget and its 5 s deadline apply once to the batch, not
/// to each subquery, and the sync is not repeated if the file is swapped
/// mid-batch. If the sidecar fails, the rest of the batch is answered exactly,
/// with the same note, and the file is not opened again. The second value is
/// how many times the sidecar was opened (a test hook).
fn run_batch_queries(
    store: &AnyStore,
    index: &fl_core::CodeIndex,
    queries: &[CodeQuery],
) -> Result<(String, usize), String> {
    let session = CodeSession::with_default_embedder(
        store,
        index,
        IndexPolicy::Sync {
            budget: DEFAULT_CODE_SYNC_BUDGET,
        },
    );
    let mut token_gain = load_token_gain(store);
    let mut results = Vec::with_capacity(queries.len());
    for sub in queries {
        let (ranked, updated) =
            search_and_record_in(&session, store, sub.kind, &sub.query, sub.limit)?;
        token_gain = updated;
        let mut result = json!({
            "query": sub.query,
            "kind": sub.kind.as_wire(),
            "symbols": ranked.outcome.symbols,
            "tokens_saved_this_query": ranked.outcome.tokens_saved_this_query,
            "tokens_saved_this_query_counted": ranked.outcome.tokens_saved_this_query_counted,
            "count_unit": ranked.outcome.count_unit(),
        });
        ranked.annotate_json(&mut result);
        results.push(result);
    }
    let out = serde_json::to_string_pretty(&json!({
        "results": results,
        "token_gain": token_gain,
    }))
    .unwrap();
    Ok((out, session.sidecar_opens()))
}

/// BM25-only search shape, for tests that have no store.
#[cfg(test)]
fn memory_search_json(
    entries: &[StateEntry],
    query: &str,
    scope: Option<&StateScope>,
    concern: Option<StateConcern>,
    limit: usize,
) -> String {
    let ranked = fl_store::rank_bm25(entries, query, scope, concern, limit);
    serde_json::to_string_pretty(&crate::cmd::state::ranked_result_json(query, &ranked)).unwrap()
}

fn open_workflow_store(
    env: &StateEnv<'_>,
    project_filter: Option<&str>,
    run_id_hint: Option<&str>,
) -> Result<AnyStore, String> {
    if let Some(db) = env.explicit_db {
        if let Some(dir) = db.parent()
            && !dir.as_os_str().is_empty()
        {
            fl_store::private::create_private_dir_all(dir)
                .map_err(|e| format!("{}: {e}", dir.display()))?;
        }
        return fl_store::open_store(db).map_err(|e| format!("{}: {e}", db.display()));
    }

    let primary_path = if let Some(proj_slug) = project_filter
        && let Some(entry) = env.cfg.find_project_entry(proj_slug)
    {
        entry.store.clone()
    } else if let Ok(Some(entry)) = crate::config::bound_entry(&env.cfg.projects, env.cwd) {
        entry.store
    } else {
        env.cfg.workspace_state_store(env.default_store)
    };

    if let Some(dir) = primary_path.parent()
        && !dir.as_os_str().is_empty()
    {
        fl_store::private::create_private_dir_all(dir)
            .map_err(|e| format!("{}: {e}", dir.display()))?;
    }
    let primary = fl_store::open_store(&primary_path)
        .map_err(|e| format!("{}: {e}", primary_path.display()))?;

    if let Some(raw_run) = run_id_hint
        && let Ok(Ref::Iri(iri)) = raw_run.parse::<Ref>()
    {
        if primary.owns(&iri).map_err(|e| e.to_string())? {
            return Ok(primary);
        }
        let ws_path = env.cfg.workspace_state_store(env.default_store);
        if !crate::same_store(&ws_path, &primary_path)
            && fl_store::store_exists(&ws_path)
            && super::state::scan_owns(&ws_path, &iri)?
        {
            return fl_store::open_store(&ws_path).map_err(|e| e.to_string());
        }
        for entry in &env.cfg.projects {
            if crate::same_store(&entry.store, &primary_path)
                || !fl_store::store_exists(&entry.store)
            {
                continue;
            }
            if super::state::scan_owns(&entry.store, &iri)? {
                return fl_store::open_store(&entry.store).map_err(|e| e.to_string());
            }
        }
    }

    Ok(primary)
}

fn resolve_workflow_run_in_store(store: &AnyStore, raw: &str) -> Result<WorkflowRun, String> {
    let r = raw.parse::<Ref>()?;
    let iri =
        refs::resolve(store, store.label(), Kind::WorkflowRun, &r).map_err(|e| e.to_string())?;
    store
        .get_workflow_run(&WorkflowRunId(iri))
        .map_err(|e| e.to_string())?
        .ok_or_else(|| format!("no workflow run matching `{raw}` in {}", store.label()))
}

fn resolve_optional_project_filter(
    store: &AnyStore,
    raw_project: Option<&str>,
) -> Result<Option<ProjectId>, String> {
    let Some(raw) = raw_project.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    if let Ok(r) = raw.parse::<Ref>() {
        let iri =
            refs::resolve(store, store.label(), Kind::Project, &r).map_err(|e| e.to_string())?;
        return Ok(Some(ProjectId(iri)));
    }
    let projects = store.list_projects().map_err(|e| e.to_string())?;
    for p in projects {
        let base_match = std::path::Path::new(&p.root)
            .file_name()
            .and_then(|s| s.to_str())
            .is_some_and(|b| b.eq_ignore_ascii_case(raw));
        if base_match || p.root == raw {
            return Ok(Some(p.id));
        }
    }
    Ok(None)
}

fn dispatch_tool(env: &StateEnv<'_>, name: &str, args: &Value) -> Result<String, String> {
    match name {
        "agent_roster" => {
            let project = args.get("project").and_then(Value::as_str);
            let include_retired = args
                .get("include_retired")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let store = env.open_for_scope(Some(&StateScope::Workspace))?;
            let agents = store
                .list_agents(project, include_retired)
                .map_err(|e| e.to_string())?;
            let all_agents = store.list_agents(None, true).map_err(|e| e.to_string())?;
            let enriched: Vec<Value> = agents
                .iter()
                .map(|a| {
                    let mut v = serde_json::to_value(a).unwrap();
                    if let Some(obj) = v.as_object_mut() {
                        obj.insert(
                            "reports_to".into(),
                            Value::String(reports_to(a, &all_agents)),
                        );
                    }
                    v
                })
                .collect();
            Ok(serde_json::to_string_pretty(&enriched).unwrap())
        }
        "agent_register" => {
            let display_name = req_str(args, "name")?.to_string();
            let project = req_str(args, "project")?.to_string();
            let role_raw = req_str(args, "role")?;
            let role = AgentRole::from_wire(role_raw).map_err(|e| e.to_string())?;
            let by = req_str(args, "by")?.to_string();
            let email = args
                .get("email")
                .and_then(Value::as_str)
                .map(ToOwned::to_owned);
            let create_area = args
                .get("create_area")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let replace = args
                .get("replace")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let extra_areas: Vec<String> = args
                .get("extra_areas")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(Value::as_str)
                        .map(ToOwned::to_owned)
                        .collect()
                })
                .unwrap_or_default();

            let store = env.open_for_scope(Some(&StateScope::Workspace))?;
            let _assignments =
                fl_hub::lifecycle::protect_hosted_launch(&store).map_err(|e| e.to_string())?;
            let rec = store
                .register_agent_with_policy(
                    RegisterAgentArgs {
                        display_name,
                        email,
                        project,
                        role,
                        extra_areas,
                        create_area,
                        replace,
                        at: now_at(),
                        by,
                    },
                    AgentRegistrationPolicy::MemberOnly,
                )
                .map_err(|e| e.to_string())?;
            crate::cmd::wire::sync_store_retired_personas(&store);
            let all_active = store.list_agents(None, false).unwrap_or_default();
            let mgr = reports_to(&rec, &all_active);
            let mut val = serde_json::to_value(&rec).unwrap();
            if let Some(obj) = val.as_object_mut() {
                obj.insert("reports_to".into(), Value::String(mgr));
                obj.insert(
                    "co_author_trailer".into(),
                    Value::String(rec.co_author_trailer()),
                );
            }
            Ok(serde_json::to_string_pretty(&val).unwrap())
        }
        "state_render" => {
            let max_bytes = args
                .get("max_bytes")
                .and_then(Value::as_u64)
                .map(|n| n as usize)
                .unwrap_or(DEFAULT_RENDER_MAX_BYTES);
            let include_sensitive = args
                .get("include_sensitive")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let mut parsed_scopes = Vec::new();
            if let Some(arr) = args.get("scopes").and_then(Value::as_array) {
                for v in arr {
                    if let Some(s) = v.as_str() {
                        parsed_scopes.push(StateScope::from_wire(s).map_err(|e| e.to_string())?);
                    }
                }
            } else if let Some(s) = args.get("scope").and_then(Value::as_str) {
                parsed_scopes.push(StateScope::from_wire(s).map_err(|e| e.to_string())?);
            }
            if parsed_scopes.is_empty() {
                parsed_scopes = env.default_render_scopes();
            }

            let (areas, agents) = {
                let ws_store = env.open_for_scope(Some(&StateScope::Workspace))?;
                let areas = ws_store.list_areas().map_err(|e| e.to_string())?;
                let agents = ws_store
                    .list_agents(None, false)
                    .map_err(|e| e.to_string())?;
                (areas, agents)
            };
            let mut entries = Vec::new();
            for sc in &parsed_scopes {
                let st = env.open_for_scope(Some(sc))?;
                entries.extend(st.list_state(Some(sc), None).map_err(|e| e.to_string())?);
            }
            Ok(render_state_markdown(
                &areas,
                &agents,
                &entries,
                max_bytes,
                include_sensitive,
            ))
        }
        "state_get" => {
            let id_or_key = req_str(args, "id_or_key")?;
            let parsed_scope = args
                .get("scope")
                .and_then(Value::as_str)
                .map(StateScope::from_wire)
                .transpose()
                .map_err(|e| e.to_string())?;
            let parsed_concern: Option<StateConcern> = args
                .get("concern")
                .and_then(Value::as_str)
                .map(parse_concern)
                .transpose()?;
            let history = args
                .get("history")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let store = env.open_for_id_or_key(id_or_key, parsed_scope.as_ref())?;
            let entry =
                resolve_state_in_store(&store, id_or_key, parsed_scope.as_ref(), parsed_concern)?;
            if history {
                let revs = store
                    .state_revisions(&entry.id)
                    .map_err(|e| e.to_string())?;
                Ok(serde_json::to_string_pretty(&json!({
                    "entry": entry,
                    "revisions": revs,
                }))
                .unwrap())
            } else {
                Ok(serde_json::to_string_pretty(&entry).unwrap())
            }
        }
        "state_list" => {
            let parsed_scope = args
                .get("scope")
                .and_then(Value::as_str)
                .map(StateScope::from_wire)
                .transpose()
                .map_err(|e| e.to_string())?;
            let parsed_concern: Option<StateConcern> = args
                .get("concern")
                .and_then(Value::as_str)
                .map(parse_concern)
                .transpose()?;
            let parsed_cat: Option<MemoryCategory> = args
                .get("category")
                .and_then(Value::as_str)
                .map(parse_memory_category)
                .transpose()?;
            let include_retired = args
                .get("include_retired")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let store = env.open_for_scope(parsed_scope.as_ref())?;
            let entries: Vec<StateEntry> =
                list_visible_state(&store, parsed_scope.as_ref(), parsed_concern)?
                    .into_iter()
                    .filter(|e| match &e.payload {
                        StatePayload::Memory(m) => {
                            (include_retired || m.lifecycle == MemoryLifecycle::Active)
                                && parsed_cat.is_none_or(|c| m.category == c)
                        }
                        _ => parsed_cat.is_none(),
                    })
                    .collect();
            Ok(serde_json::to_string_pretty(&entries).unwrap())
        }
        "fl_state_checkpoint" => {
            let parsed = parse_checkpoint_args(args)?;
            let scope = parsed
                .scope
                .unwrap_or_else(|| env.default_checkpoint_scope());
            let store = env.open_for_scope(Some(&scope))?;
            let report = create_state_checkpoint(
                &store,
                env.cwd,
                scope,
                parsed.slug.as_deref(),
                parsed.summary.as_deref(),
                &parsed.by,
                now_at(),
            )?;
            Ok(serde_json::to_string_pretty(&report).unwrap())
        }
        "fl_memory_search" => {
            let (query, parsed_scope, parsed_concern, limit) = parse_search_args(args)?;
            let mode = parse_search_mode(args)?;
            let store = env.open_for_scope(parsed_scope.as_ref())?;
            let entries = list_visible_state(&store, parsed_scope.as_ref(), parsed_concern)?;
            let ranked = rank_for_mode(
                &store,
                mode,
                &entries,
                &query,
                parsed_scope.as_ref(),
                parsed_concern,
                limit,
            )?;
            if let Some(line) = index_unavailable_line(&ranked) {
                eprintln!("{line}");
            }
            if let Some(line) = partial_index_line(&ranked) {
                eprintln!("{line}");
            }
            Ok(
                serde_json::to_string_pretty(&ranked_result_json_for(&query, &ranked, mode))
                    .unwrap(),
            )
        }
        "state_set_memory" => {
            let scope =
                StateScope::from_wire(req_str(args, "scope")?).map_err(|e| e.to_string())?;
            let key = req_str(args, "key")?.to_string();
            let by = req_str(args, "by")?.to_string();
            let lifecycle: MemoryLifecycle = match args.get("lifecycle").and_then(Value::as_str) {
                Some(s) => parse_memory_lifecycle(s)?,
                None => MemoryLifecycle::Active,
            };
            let store = env.open_for_scope(Some(&scope))?;
            if matches!(
                lifecycle,
                MemoryLifecycle::Retired | MemoryLifecycle::Superseded
            ) && args.get("summary").is_none()
            {
                let sup_id = match args.get("superseded_by").and_then(Value::as_str) {
                    Some(raw_sup) => {
                        let sup_entry = resolve_state_in_store(
                            &store,
                            raw_sup,
                            Some(&scope),
                            Some(StateConcern::Memory),
                        )?;
                        Some(sup_entry.id)
                    }
                    None => None,
                };
                let updated = store
                    .retire_memory(&scope, &key, lifecycle, sup_id, now_at(), &by)
                    .map_err(|e| e.to_string())?;
                return Ok(serde_json::to_string_pretty(&updated).unwrap());
            }

            let category: MemoryCategory = parse_memory_category(req_str(args, "category")?)?;
            let basis: MemoryBasis = parse_memory_basis(req_str(args, "basis")?)?;
            let summary = req_str(args, "summary")?.to_string();
            let body = req_str(args, "body")?.to_string();
            let pinned = args.get("pinned").and_then(Value::as_bool).unwrap_or(false);
            let superseded_by = match args.get("superseded_by").and_then(Value::as_str) {
                Some(raw_sup) => {
                    let sup_entry = resolve_state_in_store(
                        &store,
                        raw_sup,
                        Some(&scope),
                        Some(StateConcern::Memory),
                    )?;
                    Some(sup_entry.id)
                }
                None => None,
            };
            let entry = store
                .upsert_state(UpsertStateArgs {
                    scope,
                    slug: key,
                    sensitivity: parse_sensitivity(args),
                    payload: StatePayload::Memory(MemoryEntry {
                        category,
                        basis,
                        lifecycle,
                        superseded_by,
                        pinned,
                        summary,
                        body,
                    }),
                    at: now_at(),
                    by,
                })
                .map_err(|e| e.to_string())?;
            Ok(serde_json::to_string_pretty(&entry).unwrap())
        }
        "state_set_handoff" => {
            let scope =
                StateScope::from_wire(req_str(args, "scope")?).map_err(|e| e.to_string())?;
            let key = args
                .get("key")
                .and_then(Value::as_str)
                .unwrap_or("current")
                .to_string();
            let summary = req_str(args, "summary")?.to_string();
            let by = req_str(args, "by")?.to_string();
            let str_vec = |field: &str| -> Vec<String> {
                args.get(field)
                    .and_then(Value::as_array)
                    .map(|arr| {
                        arr.iter()
                            .filter_map(Value::as_str)
                            .map(ToOwned::to_owned)
                            .collect()
                    })
                    .unwrap_or_default()
            };
            let shipped = str_vec("shipped");
            let in_flight = str_vec("in_flight");
            let blockers = str_vec("blockers");
            let next_steps = str_vec("next_steps");
            let notes = args
                .get("notes")
                .and_then(Value::as_str)
                .map(ToOwned::to_owned);
            let store = env.open_for_scope(Some(&scope))?;
            let entry = store
                .upsert_state(UpsertStateArgs {
                    scope,
                    slug: key,
                    sensitivity: parse_sensitivity(args),
                    payload: StatePayload::Handoff(HandoffEntry {
                        summary,
                        shipped,
                        in_flight,
                        blockers,
                        next_steps,
                        notes,
                    }),
                    at: now_at(),
                    by,
                })
                .map_err(|e| e.to_string())?;
            Ok(serde_json::to_string_pretty(&entry).unwrap())
        }
        "state_set_runtime" => {
            let scope =
                StateScope::from_wire(req_str(args, "scope")?).map_err(|e| e.to_string())?;
            let key = req_str(args, "key")?;
            let by = req_str(args, "by")?.to_string();
            let value = args
                .get("value")
                .cloned()
                .ok_or_else(|| "missing required argument `value`".to_string())?;
            let merge_mode: MergeMode = match args.get("merge_mode").and_then(Value::as_str) {
                Some(m) => parse_merge_mode(m)?,
                None => MergeMode::Conflict,
            };
            let slug = validate_runtime_key(&scope, key)?;
            let store = env.open_for_scope(Some(&scope))?;
            let entry = store
                .upsert_state(UpsertStateArgs {
                    scope,
                    slug,
                    sensitivity: parse_sensitivity(args),
                    payload: StatePayload::Runtime(RuntimeEntry { value, merge_mode }),
                    at: now_at(),
                    by,
                })
                .map_err(|e| e.to_string())?;
            Ok(serde_json::to_string_pretty(&entry).unwrap())
        }
        "send_message" => {
            let to_raw = args
                .get("to")
                .or_else(|| args.get("recipient"))
                .and_then(Value::as_str)
                .ok_or_else(|| "missing required string argument `to`".to_string())?;
            let to = WireAddress::parse(to_raw).map_err(|e| e.to_string())?;
            let subject = req_str(args, "subject")?.to_string();
            let body = req_str(args, "body")?.to_string();
            let kind = match args.get("kind").and_then(Value::as_str) {
                Some(k) => MessageKind::from_wire(k).ok_or_else(|| {
                    format!(
                        "unknown message kind `{k}`; expected one of: {}",
                        MessageKind::wire_values()
                    )
                })?,
                None => MessageKind::Mail,
            };
            let urgent = args.get("urgent").and_then(Value::as_bool).unwrap_or(false);
            let durable = args
                .get("durable")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let thread_id = args
                .get("thread_id")
                .and_then(Value::as_str)
                .map(parse_message_id)
                .transpose()?;
            let from_agent = args.get("from_agent").and_then(Value::as_str);
            let sender_name = resolve_caller(env, from_agent, None);
            let urgency = if urgent {
                MessageUrgency::Urgent
            } else {
                MessageUrgency::Normal
            };
            let (msg, receipts) = execute_send(
                env,
                SendWireArgs {
                    id: None,
                    sender_id: None,
                    sender_name,
                    sender_host: None,
                    to,
                    kind,
                    urgency,
                    durable,
                    subject,
                    body,
                    reply_to: None,
                    thread_id,
                    deadline_at: None,
                    at: now_at(),
                },
            )?;
            Ok(serde_json::to_string_pretty(&json!({
                "status": "sent",
                "message": msg,
                "receipts": receipts,
            }))
            .unwrap())
        }
        "broadcast_message" => {
            let subject = req_str(args, "subject")?.to_string();
            let body = req_str(args, "body")?.to_string();
            let urgent = args.get("urgent").and_then(Value::as_bool).unwrap_or(false);
            let durable = args
                .get("durable")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let from_agent = args.get("from_agent").and_then(Value::as_str);
            let sender_name = resolve_caller(env, from_agent, None);
            let urgency = if urgent {
                MessageUrgency::Urgent
            } else {
                MessageUrgency::Normal
            };
            let (msg, receipts) = execute_send(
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
            )?;
            Ok(serde_json::to_string_pretty(&json!({
                "status": "broadcast",
                "message": msg,
                "receipts": receipts,
            }))
            .unwrap())
        }
        "ask_message" => {
            let to = WireAddress::parse(req_str(args, "to")?).map_err(|e| e.to_string())?;
            let subject = req_str(args, "subject")?.to_string();
            let body = req_str(args, "body")?.to_string();
            let timeout_secs = args.get("timeout_secs").and_then(Value::as_u64);
            let from_agent = args.get("from_agent").and_then(Value::as_str);
            let sender_name = resolve_caller(env, from_agent, None);
            let now_ms = now_millis();
            let now = At::from_unix_millis(now_ms);
            let deadline_at = timeout_secs.map(|s| At::from_unix_millis(now_ms + s * 1000));
            let (ask_msg, receipts) = execute_send(
                env,
                SendWireArgs {
                    id: None,
                    sender_id: None,
                    sender_name: sender_name.clone(),
                    sender_host: None,
                    to,
                    kind: MessageKind::Ask,
                    urgency: MessageUrgency::Normal,
                    durable: true,
                    subject,
                    body,
                    reply_to: None,
                    thread_id: None,
                    deadline_at,
                    at: now,
                },
            )?;
            if let Some(secs) = timeout_secs {
                let reply =
                    wait_for_reply(env, &ask_msg.id, &sender_name, Duration::from_secs(secs))?;
                Ok(serde_json::to_string_pretty(&json!({
                    "ask": ask_msg,
                    "receipts": receipts,
                    "reply": reply,
                }))
                .unwrap())
            } else {
                Ok(serde_json::to_string_pretty(&json!({
                    "ask": ask_msg,
                    "receipts": receipts,
                }))
                .unwrap())
            }
        }
        "reply_message" => {
            let parent_id = parse_message_id(req_str(args, "message_id")?)?;
            let body = req_str(args, "body")?.to_string();
            let subject = args
                .get("subject")
                .and_then(Value::as_str)
                .map(ToOwned::to_owned);
            let from_agent = args.get("from_agent").and_then(Value::as_str);
            let sender_name = resolve_caller(env, from_agent, None);
            let (msg, receipts) = execute_reply(env, &parent_id, subject, body, sender_name)?;
            Ok(serde_json::to_string_pretty(&json!({
                "status": "replied",
                "message": msg,
                "receipts": receipts,
            }))
            .unwrap())
        }
        "get_messages" => {
            let unread_only = args
                .get("unread_only")
                .and_then(Value::as_bool)
                .unwrap_or(true);
            let ack = args.get("ack").and_then(Value::as_bool).unwrap_or(false);
            let agent = args.get("agent").and_then(Value::as_str);
            let recipient = resolve_caller(env, agent, None);
            let thread_id = args
                .get("thread_id")
                .and_then(Value::as_str)
                .map(parse_message_id)
                .transpose()?;
            let items = execute_read(
                env,
                WireFilter {
                    recipient: Some(recipient),
                    unread_only,
                    thread_id,
                    correlation_id: None,
                    limit: None,
                },
                ack,
            )?;
            let out: Vec<Value> = items.iter().map(inbox_item_to_json).collect();
            Ok(serde_json::to_string_pretty(&out).unwrap())
        }
        "ack_message" => {
            let mid = parse_message_id(req_str(args, "message_id")?)?;
            let agent = args.get("agent").and_then(Value::as_str);
            let recipient = resolve_caller(env, agent, None);
            let receipts = execute_ack(env, vec![mid], recipient)?;
            Ok(serde_json::to_string_pretty(&json!({
                "status": "acknowledged",
                "receipts": receipts,
            }))
            .unwrap())
        }
        "workflow_list" => {
            let project_raw = args.get("project").and_then(Value::as_str);
            let store = open_workflow_store(env, project_raw, None)?;
            let proj_filter = resolve_optional_project_filter(&store, project_raw)?;
            let defs = store
                .list_workflow_defs(proj_filter.as_ref())
                .map_err(|e| e.to_string())?;
            let runs = store
                .list_workflow_runs(proj_filter.as_ref(), None)
                .map_err(|e| e.to_string())?;
            let workflows_json: Vec<Value> = defs
                .iter()
                .map(|d| {
                    let mut v = serde_json::to_value(d).unwrap();
                    if let Ok(Some(h)) = store.handle_of(Kind::Workflow, d.id.iri())
                        && let Some(obj) = v.as_object_mut()
                    {
                        obj.insert("handle".into(), Value::String(h.to_string()));
                    }
                    v
                })
                .collect();
            let runs_json: Vec<Value> = runs
                .iter()
                .map(|r| {
                    let mut v = serde_json::to_value(r).unwrap();
                    if let Ok(Some(h)) = store.handle_of(Kind::WorkflowRun, r.id.iri())
                        && let Some(obj) = v.as_object_mut()
                    {
                        obj.insert("handle".into(), Value::String(h.to_string()));
                    }
                    v
                })
                .collect();
            Ok(serde_json::to_string_pretty(&json!({
                "workflows": workflows_json,
                "runs": runs_json,
            }))
            .unwrap())
        }
        "workflow_status" => {
            let raw_run = req_str(args, "run_id")?;
            let store = open_workflow_store(env, None, Some(raw_run))?;
            let run = resolve_workflow_run_in_store(&store, raw_run)?;
            let def = store
                .get_workflow_def(&run.workflow_id)
                .map_err(|e| e.to_string())?
                .ok_or_else(|| format!("workflow `{}` not found", run.workflow_id))?;
            let handoffs = list_workflow_handoffs(&store, &run.id).map_err(|e| e.to_string())?;
            let facts = list_workflow_facts(&store, &run.id).map_err(|e| e.to_string())?;
            Ok(serde_json::to_string_pretty(&json!({
                "run": run,
                "workflow": def,
                "handoffs": handoffs,
                "facts": facts,
            }))
            .unwrap())
        }
        "workflow_handoff" => {
            let raw_run = req_str(args, "run_id")?;
            let step_id = req_str(args, "step_id")?;
            let summary = req_str(args, "summary")?.to_string();
            let by = req_str(args, "by")?.to_string();
            let store = open_workflow_store(env, None, Some(raw_run))?;
            let run = resolve_workflow_run_in_store(&store, raw_run)?;
            let def = store
                .get_workflow_def(&run.workflow_id)
                .map_err(|e| e.to_string())?
                .ok_or_else(|| format!("workflow `{}` not found", run.workflow_id))?;
            if !def.steps.iter().any(|s| s.step_id == step_id) {
                return Err(WorkflowError::UnknownStep(step_id.to_string()).to_string());
            }

            let str_vec = |field: &str| -> Vec<String> {
                args.get(field)
                    .and_then(Value::as_array)
                    .map(|arr| {
                        arr.iter()
                            .filter_map(Value::as_str)
                            .map(ToOwned::to_owned)
                            .collect()
                    })
                    .unwrap_or_default()
            };
            let shipped = str_vec("shipped");
            let in_flight = str_vec("in_flight");
            let blockers = str_vec("blockers");
            let next_steps = str_vec("next_steps");
            let notes = args
                .get("notes")
                .and_then(Value::as_str)
                .map(ToOwned::to_owned);

            let now = now_at();
            let mut written_facts = Vec::new();
            if let Some(facts_val) = args.get("facts")
                && !facts_val.is_null()
            {
                let Some(facts_obj) = facts_val.as_object() else {
                    return Err(
                        "`facts` must be a JSON object mapping declared keys to values".into(),
                    );
                };
                for key in facts_obj.keys() {
                    if !def.declared_keys.contains_key(key) {
                        return Err(WorkflowError::UndeclaredWorkflowKey {
                            workflow: def.slug.clone(),
                            key: key.clone(),
                        }
                        .to_string());
                    }
                }
                for (key, val) in facts_obj {
                    let fact_entry =
                        write_workflow_fact(&store, &def, &run, key, val.clone(), now.clone(), &by)
                            .map_err(|e| e.to_string())?;
                    written_facts.push(fact_entry);
                }
            }

            let visit_count = run
                .steps
                .get(step_id)
                .map(|s| s.visit_count.max(1))
                .unwrap_or(1);
            let handoff_entry = record_step_handoff(
                &store,
                &run.id,
                step_id,
                visit_count,
                HandoffEntry {
                    summary,
                    shipped,
                    in_flight,
                    blockers,
                    next_steps,
                    notes,
                },
                now,
                &by,
            )
            .map_err(|e| e.to_string())?;

            Ok(serde_json::to_string_pretty(&json!({
                "handoff": handoff_entry,
                "facts": written_facts,
            }))
            .unwrap())
        }
        "workflow_step" => {
            let raw_run = req_str(args, "run_id")?;
            let step_id = req_str(args, "step_id")?.to_string();
            let outcome_raw = req_str(args, "outcome")?;
            let outcome = StepOutcome::from_wire(outcome_raw).ok_or_else(|| {
                format!(
                    "unknown step outcome `{outcome_raw}`; expected one of: {}",
                    StepOutcome::wire_values()
                )
            })?;
            let by = req_str(args, "by")?.to_string();
            let summary = args
                .get("summary")
                .and_then(Value::as_str)
                .map(ToOwned::to_owned);
            let reason = args
                .get("reason")
                .and_then(Value::as_str)
                .map(ToOwned::to_owned);
            let tokens_used = args.get("tokens_used").and_then(Value::as_u64).unwrap_or(0);
            let cost_usd_micros = args
                .get("cost_usd_micros")
                .and_then(Value::as_u64)
                .unwrap_or(0);

            let store = open_workflow_store(env, None, Some(raw_run))?;
            let mut run = resolve_workflow_run_in_store(&store, raw_run)?;
            let def = store
                .get_workflow_def(&run.workflow_id)
                .map_err(|e| e.to_string())?
                .ok_or_else(|| format!("workflow `{}` not found", run.workflow_id))?;

            let now = now_at();
            let visit_count = run
                .steps
                .get(&step_id)
                .map(|s| s.visit_count.max(1))
                .unwrap_or(1);

            if summary.is_some() || reason.is_some() {
                let handoff_summary = summary
                    .clone()
                    .or_else(|| reason.clone())
                    .unwrap_or_else(|| format!("Step `{step_id}` {}", outcome.as_wire()));
                let blockers = match (&reason, outcome) {
                    (Some(r), StepOutcome::Fail | StepOutcome::NeedsHuman) => vec![r.clone()],
                    _ => Vec::new(),
                };
                record_step_handoff(
                    &store,
                    &run.id,
                    &step_id,
                    visit_count,
                    HandoffEntry {
                        summary: handoff_summary,
                        shipped: Vec::new(),
                        in_flight: Vec::new(),
                        blockers,
                        next_steps: Vec::new(),
                        notes: None,
                    },
                    now.clone(),
                    &by,
                )
                .map_err(|e| e.to_string())?;
            }

            advance_workflow(
                &def,
                &mut run,
                StepAttemptReport {
                    step_id,
                    outcome,
                    attempt_iri: None,
                    tokens_used,
                    cost_usd_micros,
                    reason: reason.or(summary),
                },
                now,
            )
            .map_err(|e| e.to_string())?;
            run.by = by;

            let updated = store.update_workflow_run(run).map_err(|e| e.to_string())?;
            Ok(serde_json::to_string_pretty(&json!({
                "run": updated,
            }))
            .unwrap())
        }
        "fl_code_def" => run_code_tool(env, CodeSearchKind::Def, args),
        "fl_code_search" => run_code_tool(env, CodeSearchKind::Search, args),
        "fl_code_outline" => run_code_tool(env, CodeSearchKind::Outline, args),
        "fl_batch_search" => run_batch_search_tool(env, args),
        other => Err(format!("unknown tool `{other}`")),
    }
}

fn tool_definitions() -> Value {
    json!([
        {
            "name": "agent_roster",
            "description": "List registered agents (and derived reports_to) from the workspace state store.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "project": { "type": "string" },
                    "include_retired": { "type": "boolean" }
                }
            }
        },
        {
            "name": "agent_register",
            "description": "Register or resume a member identity in the workspace state store. Supervisor registration requires the authenticated Owner.",
            "inputSchema": {
                "type": "object",
                "required": ["name", "project", "role", "by"],
                "properties": {
                    "name": { "type": "string" },
                    "project": { "type": "string" },
                    "role": { "type": "string" },
                    "email": { "type": "string" },
                    "extra_areas": { "type": "array", "items": { "type": "string" } },
                    "create_area": { "type": "boolean" },
                    "replace": { "type": "boolean" },
                    "by": { "type": "string" }
                }
            }
        },
        {
            "name": "state_render",
            "description": "Render the deterministic read-only startup Markdown summary.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "scopes": { "type": "array", "items": { "type": "string" } },
                    "max_bytes": { "type": "integer" },
                    "include_sensitive": { "type": "boolean" }
                }
            }
        },
        {
            "name": "state_get",
            "description": "Fetch a single state entry (and optional revision history) by IRI, handle, or slug.",
            "inputSchema": {
                "type": "object",
                "required": ["id_or_key"],
                "properties": {
                    "id_or_key": { "type": "string" },
                    "scope": { "type": "string" },
                    "concern": { "type": "string" },
                    "history": { "type": "boolean" }
                }
            }
        },
        {
            "name": "state_list",
            "description": "List state entries filtered by scope, concern, or memory category.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "scope": { "type": "string" },
                    "concern": { "type": "string" },
                    "category": { "type": "string" },
                    "include_retired": { "type": "boolean" }
                }
            }
        },
        {
            "name": "fl_state_checkpoint",
            "description": "Record an automatic git session checkpoint (branch, HEAD, dirty files) as a Handoff state entry. Returns {entry, branch, head_sha, dirty_files}.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "scope": { "type": "string" },
                    "slug": { "type": "string" },
                    "summary": { "type": "string" },
                    "by": { "type": "string" }
                }
            }
        },
        {
            "name": "fl_memory_search",
            "description": "Search state entries. `mode` picks the ranking legs: auto (default; BM25 fused with the local vector index when the store has one), lexical (BM25 only), vector (local hashing-embedding index only), hybrid (BM25 + vector, reciprocal-rank fusion k=60). vector and hybrid need the FerroStore engine. Returns {query, hits, total_hits} where total_hits is the full ranked count before limit truncation; a non-auto mode adds `mode` (the requested mode); a vector/hybrid result whose index was still being built adds `partial: true` and `pending_index`.",
            "inputSchema": {
                "type": "object",
                "required": ["query"],
                "properties": {
                    "query": { "type": "string" },
                    "scope": { "type": "string" },
                    "concern": { "type": "string" },
                    "limit": { "type": "number" },
                    "mode": { "type": "string", "enum": ["auto", "lexical", "vector", "hybrid"] }
                }
            }
        },
        {
            "name": "state_set_memory",
            "description": "Create, update, retire, or supersede a durable Memory entry.",
            "inputSchema": {
                "type": "object",
                "required": ["scope", "key", "by"],
                "properties": {
                    "scope": { "type": "string" },
                    "key": { "type": "string" },
                    "category": { "type": "string" },
                    "basis": { "type": "string" },
                    "lifecycle": { "type": "string" },
                    "superseded_by": { "type": "string" },
                    "pinned": { "type": "boolean" },
                    "summary": { "type": "string" },
                    "body": { "type": "string" },
                    "sensitive": { "type": "boolean" },
                    "clear_sensitive": { "type": "boolean" },
                    "by": { "type": "string" }
                }
            }
        },
        {
            "name": "state_set_handoff",
            "description": "Create or update a Handoff status snapshot.",
            "inputSchema": {
                "type": "object",
                "required": ["scope", "summary", "by"],
                "properties": {
                    "scope": { "type": "string" },
                    "key": { "type": "string" },
                    "summary": { "type": "string" },
                    "shipped": { "type": "array", "items": { "type": "string" } },
                    "in_flight": { "type": "array", "items": { "type": "string" } },
                    "blockers": { "type": "array", "items": { "type": "string" } },
                    "next_steps": { "type": "array", "items": { "type": "string" } },
                    "notes": { "type": "string" },
                    "sensitive": { "type": "boolean" },
                    "clear_sensitive": { "type": "boolean" },
                    "by": { "type": "string" }
                }
            }
        },
        {
            "name": "state_set_runtime",
            "description": "Create or update a structured JSON Runtime entry.",
            "inputSchema": {
                "type": "object",
                "required": ["scope", "key", "value", "by"],
                "properties": {
                    "scope": { "type": "string" },
                    "key": { "type": "string" },
                    "value": {},
                    "merge_mode": { "type": "string" },
                    "sensitive": { "type": "boolean" },
                    "clear_sensitive": { "type": "boolean" },
                    "by": { "type": "string" }
                }
            }
        },
        {
            "name": "send_message",
            "description": "Send a FerroWire message to an agent persona, AgentId URN, or group selector (@all, @council, @<group>, @area:<slug>, @role:<role>, @area:<slug>/<role>).",
            "inputSchema": {
                "type": "object",
                "required": ["to", "subject", "body"],
                "properties": {
                    "to": { "type": "string" },
                    "recipient": { "type": "string" },
                    "subject": { "type": "string" },
                    "body": { "type": "string" },
                    "kind": { "type": "string" },
                    "urgent": { "type": "boolean" },
                    "durable": { "type": "boolean" },
                    "thread_id": { "type": "string" },
                    "from_agent": { "type": "string" }
                }
            }
        },
        {
            "name": "broadcast_message",
            "description": "Broadcast a FerroWire message to all active agents (@all), excluding the sender.",
            "inputSchema": {
                "type": "object",
                "required": ["subject", "body"],
                "properties": {
                    "subject": { "type": "string" },
                    "body": { "type": "string" },
                    "urgent": { "type": "boolean" },
                    "durable": { "type": "boolean" },
                    "from_agent": { "type": "string" }
                }
            }
        },
        {
            "name": "ask_message",
            "description": "Send a durable Ask message and optionally wait for a correlated Reply.",
            "inputSchema": {
                "type": "object",
                "required": ["to", "subject", "body"],
                "properties": {
                    "to": { "type": "string" },
                    "subject": { "type": "string" },
                    "body": { "type": "string" },
                    "timeout_secs": { "type": "integer" },
                    "from_agent": { "type": "string" }
                }
            }
        },
        {
            "name": "reply_message",
            "description": "Reply to a FerroWire message by MessageId, inheriting its thread and correlation ID.",
            "inputSchema": {
                "type": "object",
                "required": ["message_id", "body"],
                "properties": {
                    "message_id": { "type": "string" },
                    "body": { "type": "string" },
                    "subject": { "type": "string" },
                    "from_agent": { "type": "string" }
                }
            }
        },
        {
            "name": "get_messages",
            "description": "Read FerroWire inbox messages for the caller or specified agent.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "unread_only": { "type": "boolean", "default": true },
                    "ack": { "type": "boolean", "default": false },
                    "agent": { "type": "string" },
                    "thread_id": { "type": "string" }
                }
            }
        },
        {
            "name": "ack_message",
            "description": "Acknowledge a FerroWire message by MessageId.",
            "inputSchema": {
                "type": "object",
                "required": ["message_id"],
                "properties": {
                    "message_id": { "type": "string" },
                    "agent": { "type": "string" }
                }
            }
        },
        {
            "name": "workflow_list",
            "description": "List workflow definitions and workflow runs.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "project": { "type": "string" }
                }
            }
        },
        {
            "name": "workflow_status",
            "description": "Return a WorkflowRun's full JSON state plus curated HandoffEntry and RuntimeEntry records.",
            "inputSchema": {
                "type": "object",
                "required": ["run_id"],
                "properties": {
                    "run_id": { "type": "string" }
                }
            }
        },
        {
            "name": "workflow_handoff",
            "description": "Record a curated HandoffEntry and optional declared workflow runtime facts for a step.",
            "inputSchema": {
                "type": "object",
                "required": ["run_id", "step_id", "summary", "by"],
                "properties": {
                    "run_id": { "type": "string" },
                    "step_id": { "type": "string" },
                    "summary": { "type": "string" },
                    "shipped": { "type": "array", "items": { "type": "string" } },
                    "in_flight": { "type": "array", "items": { "type": "string" } },
                    "blockers": { "type": "array", "items": { "type": "string" } },
                    "next_steps": { "type": "array", "items": { "type": "string" } },
                    "notes": { "type": "string" },
                    "facts": { "type": "object" },
                    "by": { "type": "string" }
                }
            }
        },
        {
            "name": "workflow_step",
            "description": "Record a step completion outcome and advance a ready step in a WorkflowRun.",
            "inputSchema": {
                "type": "object",
                "required": ["run_id", "step_id", "outcome", "by"],
                "properties": {
                    "run_id": { "type": "string" },
                    "step_id": { "type": "string" },
                    "outcome": { "type": "string" },
                    "summary": { "type": "string" },
                    "reason": { "type": "string" },
                    "tokens_used": { "type": "integer" },
                    "cost_usd_micros": { "type": "integer" },
                    "by": { "type": "string" }
                }
            }
        },
        {
            "name": "fl_code_def",
            "description": "Find symbol definitions by exact/prefix name in the structural code index. Returns {query, kind, symbols, tokens_saved_this_query, tokens_saved_this_query_counted, count_unit, token_gain}. tokens_saved_this_query is a chars/4 estimate; tokens_saved_this_query_counted is an exact count in count_unit (o200k_base, OpenAI's public BPE, not your model's tokenizer).",
            "inputSchema": {
                "type": "object",
                "required": ["q"],
                "properties": {
                    "q": { "type": "string" },
                    "limit": { "type": "number" },
                    "root": { "type": "string" }
                }
            }
        },
        {
            "name": "fl_code_search",
            "description": "Ranked text search over declarations and lines in the structural code index. Returns {query, kind, symbols, tokens_saved_this_query, tokens_saved_this_query_counted, count_unit, token_gain}. tokens_saved_this_query is a chars/4 estimate; tokens_saved_this_query_counted is an exact count in count_unit (o200k_base, OpenAI's public BPE, not your model's tokenizer).",
            "inputSchema": {
                "type": "object",
                "required": ["q"],
                "properties": {
                    "q": { "type": "string" },
                    "limit": { "type": "number" },
                    "root": { "type": "string" }
                }
            }
        },
        {
            "name": "fl_code_outline",
            "description": "List the symbols declared in a file (q is a file path or suffix) in source order. Returns {query, kind, symbols, tokens_saved_this_query, tokens_saved_this_query_counted, count_unit, token_gain}. tokens_saved_this_query is a chars/4 estimate; tokens_saved_this_query_counted is an exact count in count_unit (o200k_base, OpenAI's public BPE, not your model's tokenizer).",
            "inputSchema": {
                "type": "object",
                "required": ["q"],
                "properties": {
                    "q": { "type": "string" },
                    "limit": { "type": "number" },
                    "root": { "type": "string" }
                }
            }
        },
        {
            "name": "fl_batch_search",
            "description": "Run up to 20 code subqueries ({kind: def|search|outline, q, limit?}) over one scan. Returns {results: [{query, kind, symbols, tokens_saved_this_query, tokens_saved_this_query_counted, count_unit}], token_gain}. tokens_saved_this_query is a chars/4 estimate; tokens_saved_this_query_counted is an exact count in count_unit (o200k_base, OpenAI's public BPE, not your model's tokenizer).",
            "inputSchema": {
                "type": "object",
                "required": ["queries"],
                "properties": {
                    "queries": {
                        "type": "array",
                        "items": {
                            "type": "object",
                            "required": ["kind", "q"],
                            "properties": {
                                "kind": { "type": "string" },
                                "q": { "type": "string" },
                                "limit": { "type": "number" }
                            }
                        }
                    },
                    "root": { "type": "string" }
                }
            }
        }
    ])
}

#[cfg(test)]
mod tests {
    use super::*;
    use fl_core::MemStore;

    #[test]
    fn agent_register_tool_respects_the_lifecycle_assignment_fence() {
        let _env_guard = crate::cmd::wire::tests::hook_env_lock();
        assert!(crate::cmd::wire::resolve_routes_path().is_none());
        let home = tempfile::tempdir().unwrap();
        let path = home.path().join("registry.fls");
        let cfg = crate::config::Config::default();
        let env = StateEnv {
            explicit_db: Some(&path),
            default_store: &path,
            cfg: &cfg,
            cwd: home.path(),
        };
        let store = env.open_for_scope(Some(&StateScope::Workspace)).unwrap();
        let guard = fl_hub::lifecycle::protect_hosted_launch(&store).unwrap();
        drop(store);

        let args = json!({
            "name": "Ada",
            "project": "ferroloop",
            "role": "assistant",
            "create_area": true,
            "by": "owner"
        });
        let result = dispatch_tool(&env, "agent_register", &args);
        assert!(
            matches!(&result, Err(message) if message.contains("lifecycle operation is in progress")),
            "{result:?}"
        );
        let store = env.open_for_scope(Some(&StateScope::Workspace)).unwrap();
        assert!(store.agent_by_name("ada").unwrap().is_none());
        drop(store);
        drop(guard);

        dispatch_tool(&env, "agent_register", &args).unwrap();
    }

    fn alias_entry(
        dir: &std::path::Path,
        name: &str,
        store: &std::path::Path,
    ) -> crate::config::Entry {
        crate::config::Entry {
            name: Some(name.into()),
            root: dir.join(name),
            store: store.to_path_buf(),
            tracker: None,
            state: None,
            cwd: None,
        }
    }

    /// A store reached through two configured paths (here a symlink to the `.fls` file) is the
    /// same store: `open_workflow_store` takes the same-store branch and does not scan the alias
    /// as a second store. The primary is made with the ferro engine explicitly (a `.fls` path),
    /// so the alias resolves to the primary's physical file on any engine selection.
    #[test]
    fn open_workflow_store_does_not_reopen_the_primary_through_an_alias() {
        let dir = tempfile::tempdir().unwrap();
        let primary = dir.path().join("proj.fls");
        let alias = dir.path().join("alias.fls");
        fl_store::open_store_with(
            &primary,
            &fl_store::StoreOptions {
                backend: Some(fl_store::BackendKind::Ferro),
                ..fl_store::StoreOptions::default()
            },
        )
        .unwrap();
        std::os::unix::fs::symlink(&primary, &alias).unwrap();
        assert!(
            crate::same_store(&primary, &alias),
            "the alias names the primary's file"
        );

        let cfg = crate::config::Config {
            projects: vec![
                alias_entry(dir.path(), "proj", &primary),
                alias_entry(dir.path(), "other", &alias),
            ],
            ..crate::config::Config::default()
        };
        // The workspace store is an alias of the project store too.
        let env = StateEnv {
            explicit_db: None,
            default_store: &alias,
            cfg: &cfg,
            cwd: dir.path(),
        };
        let store = open_workflow_store(
            &env,
            Some("proj"),
            Some("https://github.com/acme/widgets/issues/1"),
        )
        .expect("an alias of the primary is not opened again");
        assert_eq!(store.label(), primary.display().to_string());
    }

    /// The same-store branch, proved: a primary that stays on redb holds its file, so scanning
    /// the same file again through another path would fail (a redb file opens once at a time).
    /// A directory that cannot be written leaves the lone `.redb` unmigrated (no migration lock
    /// can be made), and a symlinked directory is the alias. Without the dedupe in
    /// `open_workflow_store` the scan of the alias is refused and the call errors.
    #[test]
    fn open_workflow_store_skips_a_scan_of_the_primary_held_on_redb() {
        use std::os::unix::fs::PermissionsExt;
        /// Gives the directory back its write bit so the temp dir can be removed.
        struct Writable(PathBuf);
        impl Drop for Writable {
            fn drop(&mut self) {
                let _ = std::fs::set_permissions(&self.0, std::fs::Permissions::from_mode(0o700));
            }
        }
        let dir = tempfile::tempdir().unwrap();
        let real = dir.path().join("real");
        std::fs::create_dir(&real).unwrap();
        let primary = real.join("proj.redb");
        drop(fl_store::open_redb(&primary).unwrap());
        let alias_dir = dir.path().join("alias");
        std::os::unix::fs::symlink(&real, &alias_dir).unwrap();
        let alias = alias_dir.join("proj.redb");
        let _writable = Writable(real.clone());
        std::fs::set_permissions(&real, std::fs::Permissions::from_mode(0o500)).unwrap();
        if std::fs::File::create(real.join("probe")).is_ok() {
            return; // a user who can write anywhere (root) cannot make the directory read-only
        }
        assert!(crate::same_store(&primary, &alias));

        let cfg = crate::config::Config {
            projects: vec![
                alias_entry(dir.path(), "proj", &primary),
                alias_entry(dir.path(), "other", &alias),
            ],
            ..crate::config::Config::default()
        };
        // The workspace store is the alias too.
        let env = StateEnv {
            explicit_db: None,
            default_store: &alias,
            cfg: &cfg,
            cwd: dir.path(),
        };
        let store = open_workflow_store(
            &env,
            Some("proj"),
            Some("https://github.com/acme/widgets/issues/1"),
        )
        .expect("the alias of the primary is not scanned");
        // Still on redb: no .fls was made.
        assert_eq!(store.label(), primary.display().to_string());
        assert!(!real.join("proj.fls").exists());
    }

    /// `fl_code_search` and `fl_batch_search` on a FerroStore (an explicit `.fls`
    /// path selects it without touching the environment) add `mode`, and only
    /// to a search; `def` and `outline` answers keep today's JSON.
    #[test]
    fn code_tools_on_ferro_add_mode_to_a_search_only() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("lib.rs"),
            "pub fn checkpoint_store() {}\npub fn tokenize_input() {}\n",
        )
        .unwrap();
        let db = dir.path().join("mcp.fls");
        let cfg = crate::config::Config::default();
        let env = StateEnv {
            explicit_db: Some(&db),
            default_store: &db,
            cfg: &cfg,
            cwd: dir.path(),
        };
        let single =
            run_code_tool(&env, CodeSearchKind::Search, &json!({ "q": "tokenise" })).unwrap();
        let single: Value = serde_json::from_str(&single).unwrap();
        assert_eq!(single["mode"], "knowledge", "{single}");
        assert_eq!(single["symbols"][0]["name"], "tokenize_input", "{single}");
        assert!(db.with_extension("code.fls").is_file());

        let batch = run_batch_search_tool(
            &env,
            &json!({ "queries": [
                { "kind": "search", "q": "chekpoint" },
                { "kind": "def", "q": "checkpoint_store" },
                { "kind": "outline", "q": "lib.rs" },
            ] }),
        )
        .unwrap();
        let batch: Value = serde_json::from_str(&batch).unwrap();
        let results = batch["results"].as_array().unwrap();
        assert_eq!(results[0]["mode"], "knowledge", "{batch}");
        assert_eq!(
            results[0]["symbols"][0]["name"], "checkpoint_store",
            "{batch}"
        );
        for exact in &results[1..] {
            assert!(
                exact.get("mode").is_none() && exact.get("note").is_none(),
                "{exact}"
            );
        }
        assert_eq!(batch["token_gain"]["queries_count"], 4, "{batch}");
        // Every subquery, the hybrid one included, carries its exact count.
        for result in results {
            assert_eq!(result["count_unit"], "o200k_base", "{result}");
            assert!(
                result["tokens_saved_this_query_counted"].is_u64(),
                "{result}"
            );
        }
        assert_eq!(batch["token_gain"]["queries_counted"], 4, "{batch}");
    }

    /// A batch opens (and syncs) the code sidecar once, whatever the number of
    /// subqueries, and its wire JSON is what separate calls would give.
    #[test]
    fn a_batch_search_opens_the_sidecar_once() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("lib.rs"),
            "pub fn checkpoint_store() {}\npub fn tokenize_input() {}\n",
        )
        .unwrap();
        let db = dir.path().join("batch.fls");
        let store = fl_store::open_store(&db).unwrap();
        let index = scan_code_index(dir.path());
        let queries = parse_batch_queries(&json!({ "queries": [
            { "kind": "search", "q": "chekpoint" },
            { "kind": "search", "q": "tokenise" },
            { "kind": "def", "q": "checkpoint_store" },
            { "kind": "search", "q": "tokenize_input", "limit": 1 },
            { "kind": "search", "q": "chekpoint_stor" },
        ] }))
        .unwrap();
        let (batch, opens) = run_batch_queries(&store, &index, &queries).unwrap();
        assert_eq!(opens, 1, "one open for the whole batch");
        let batch: Value = serde_json::from_str(&batch).unwrap();
        let results = batch["results"].as_array().unwrap();
        assert_eq!(results.len(), 5);
        assert_eq!(results[0]["mode"], "knowledge", "{batch}");
        assert_eq!(
            results[1]["symbols"][0]["name"], "tokenize_input",
            "{batch}"
        );
        assert!(results[2].get("mode").is_none(), "{batch}");
        assert_eq!(results[3]["symbols"].as_array().unwrap().len(), 1);
        assert_eq!(batch["token_gain"]["queries_count"], 5, "{batch}");
        assert!(db.with_extension("code.fls").is_file());
        // Def-only batches open nothing.
        let defs = parse_batch_queries(&json!({ "queries": [
            { "kind": "def", "q": "checkpoint_store" },
            { "kind": "outline", "q": "lib.rs" },
        ] }))
        .unwrap();
        assert_eq!(run_batch_queries(&store, &index, &defs).unwrap().1, 0);
    }

    fn seeded_entries() -> Vec<StateEntry> {
        let store = MemStore::default();
        let weak = store
            .upsert_state(UpsertStateArgs {
                scope: StateScope::Workspace,
                slug: "weak-note".into(),
                sensitivity: SensitivityPatch::Inherit,
                payload: StatePayload::Memory(MemoryEntry {
                    category: MemoryCategory::Note,
                    basis: MemoryBasis::Inference,
                    lifecycle: MemoryLifecycle::Active,
                    superseded_by: None,
                    pinned: false,
                    summary: "ranking mention".into(),
                    body: "ranking appears once here".into(),
                }),
                at: now_at(),
                by: "ferris".into(),
            })
            .unwrap();
        let strong = store
            .upsert_state(UpsertStateArgs {
                scope: StateScope::Workspace,
                slug: "strong-note".into(),
                sensitivity: SensitivityPatch::Inherit,
                payload: StatePayload::Memory(MemoryEntry {
                    category: MemoryCategory::Note,
                    basis: MemoryBasis::Inference,
                    lifecycle: MemoryLifecycle::Active,
                    superseded_by: None,
                    pinned: false,
                    summary: "search design".into(),
                    body: "bm25 ranking search ranking bm25 ranking".into(),
                }),
                at: now_at(),
                by: "ferris".into(),
            })
            .unwrap();
        vec![weak, strong]
    }

    #[test]
    fn fl_memory_search_returns_ranked_json_shape() {
        let entries = seeded_entries();
        let args = json!({ "query": "bm25 ranking", "limit": 1 });
        let (query, scope, concern, limit) = parse_search_args(&args).unwrap();
        let text = memory_search_json(&entries, &query, scope.as_ref(), concern, limit);
        let value: Value = serde_json::from_str(&text).unwrap();
        assert_eq!(value["query"], "bm25 ranking");
        assert_eq!(value["total_hits"], 2);
        assert_eq!(value["hits"].as_array().unwrap().len(), 1);
        assert_eq!(value["hits"][0]["entry"]["slug"], "strong-note");
        assert!(value["hits"][0]["score_millis"].as_u64().unwrap() > 0);

        // Tool is advertised.
        let defs = tool_definitions();
        assert!(
            defs.as_array()
                .unwrap()
                .iter()
                .any(|d| d["name"] == "fl_memory_search"),
            "fl_memory_search missing from tool_definitions"
        );
    }

    #[test]
    fn fl_memory_search_rejects_invalid_types_and_values() {
        assert!(parse_search_args(&json!({})).is_err(), "missing query");
        assert!(
            parse_search_args(&json!({ "query": "x", "scope": 3 })).is_err(),
            "non-string scope"
        );
        assert!(
            parse_search_args(&json!({ "query": "x", "scope": "bogus:1" })).is_err(),
            "invalid scope value"
        );
        assert!(
            parse_search_args(&json!({ "query": "x", "concern": true })).is_err(),
            "non-string concern"
        );
        assert!(
            parse_search_args(&json!({ "query": "x", "concern": "bogus" })).is_err(),
            "invalid concern value"
        );
        assert!(
            parse_search_args(&json!({ "query": "x", "limit": "5" })).is_err(),
            "string limit"
        );
        assert!(
            parse_search_args(&json!({ "query": "x", "limit": -1 })).is_err(),
            "negative limit"
        );
        assert!(
            parse_search_args(&json!({ "query": "x", "limit": 1.5 })).is_err(),
            "fractional limit"
        );
        let (_, _, _, default_limit) = parse_search_args(&json!({ "query": "x" })).unwrap();
        assert_eq!(default_limit, 10);
        let (_, _, _, capped) = parse_search_args(&json!({ "query": "x", "limit": 500 })).unwrap();
        assert_eq!(capped, 100);
        let (_, _, _, zero) = parse_search_args(&json!({ "query": "x", "limit": 0 })).unwrap();
        assert_eq!(zero, 0);
    }

    #[test]
    fn fl_state_checkpoint_args_default_and_reject_bad_types() {
        let parsed = parse_checkpoint_args(&json!({})).unwrap();
        assert!(parsed.scope.is_none());
        assert!(parsed.slug.is_none());
        assert!(parsed.summary.is_none());
        assert_eq!(parsed.by, "fl");

        let parsed = parse_checkpoint_args(
            &json!({ "scope": "workspace", "slug": "snap-1", "summary": "hi", "by": "tester" }),
        )
        .unwrap();
        assert_eq!(parsed.scope, Some(StateScope::Workspace));
        assert_eq!(parsed.slug.as_deref(), Some("snap-1"));
        assert_eq!(parsed.summary.as_deref(), Some("hi"));
        assert_eq!(parsed.by, "tester");

        for bad in [
            json!({ "scope": 3 }),
            json!({ "scope": "bogus:1" }),
            json!({ "slug": 4 }),
            json!({ "slug": "1bad slug!" }),
            json!({ "summary": true }),
            json!({ "by": 5 }),
            json!(["nope"]),
        ] {
            assert!(parse_checkpoint_args(&bad).is_err(), "{bad}");
        }

        assert!(
            tool_definitions()
                .as_array()
                .unwrap()
                .iter()
                .any(|d| d["name"] == "fl_state_checkpoint"),
            "fl_state_checkpoint missing from tool_definitions"
        );
    }

    #[test]
    fn code_tools_are_advertised_and_args_validate() {
        let defs = tool_definitions();
        let names: Vec<&str> = defs
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|d| d["name"].as_str())
            .collect();
        assert_eq!(names.len(), 24, "{names:?}");
        for tool in [
            "fl_code_def",
            "fl_code_search",
            "fl_code_outline",
            "fl_batch_search",
        ] {
            assert!(names.contains(&tool), "{tool} missing: {names:?}");
        }

        let parsed = parse_code_query(&json!({ "q": "widget" }), CodeSearchKind::Def).unwrap();
        assert_eq!(parsed.limit, 50);
        let parsed =
            parse_code_query(&json!({ "q": "src/lib.rs" }), CodeSearchKind::Outline).unwrap();
        assert_eq!(parsed.limit, 500);
        let parsed =
            parse_code_query(&json!({ "q": "x", "limit": 5000 }), CodeSearchKind::Search).unwrap();
        assert_eq!(parsed.limit, 1000);
        let parsed =
            parse_code_query(&json!({ "q": "x", "limit": 0 }), CodeSearchKind::Search).unwrap();
        assert_eq!(parsed.limit, 0);

        for bad in [
            json!({}),
            json!({ "q": 3 }),
            json!({ "q": "  " }),
            json!({ "q": "x", "limit": "5" }),
            json!({ "q": "x", "limit": -1 }),
            json!({ "q": "x", "limit": 1.5 }),
            json!(["nope"]),
        ] {
            assert!(
                parse_code_query(&bad, CodeSearchKind::Def).is_err(),
                "{bad}"
            );
        }

        let batch = parse_batch_queries(
            &json!({ "queries": [{ "kind": "def", "q": "a" }, { "kind": "outline", "q": "b.rs", "limit": 5 }] }),
        )
        .unwrap();
        assert_eq!(batch.len(), 2);
        assert_eq!(batch[0].kind, CodeSearchKind::Def);
        assert_eq!(batch[1].limit, 5);
        for bad in [
            json!({}),
            json!({ "queries": "x" }),
            json!({ "queries": [{ "kind": "bogus", "q": "a" }] }),
            json!({ "queries": [{ "kind": 1, "q": "a" }] }),
            json!({ "queries": [{ "kind": "def", "q": "" }] }),
            json!({ "queries": [{ "kind": "def" }] }),
            json!({ "queries": ["nope"] }),
        ] {
            assert!(parse_batch_queries(&bad).is_err(), "{bad}");
        }
        let too_many = json!({
            "queries": (0..21).map(|_| json!({ "kind": "def", "q": "a" })).collect::<Vec<_>>()
        });
        assert!(parse_batch_queries(&too_many).is_err());
        assert!(parse_code_kind("bogus").is_err());
    }

    #[test]
    fn resolve_optional_project_filter_resolves_known_slug_and_rejects_unknown_slug() {
        let store = AnyStore::in_memory();
        let p = store.add_project("/workspace/FerroLoop").unwrap();
        assert_eq!(resolve_optional_project_filter(&store, None).unwrap(), None);
        assert_eq!(
            resolve_optional_project_filter(&store, Some("   ")).unwrap(),
            None
        );
        assert_eq!(
            resolve_optional_project_filter(&store, Some("ferroloop")).unwrap(),
            Some(p)
        );
        let err = resolve_optional_project_filter(&store, Some("unknown-slug"))
            .expect_err("unknown project slug must return Err");
        assert!(
            err.contains("there is no project `unknown-slug`"),
            "unexpected error: {err}"
        );
    }
}
