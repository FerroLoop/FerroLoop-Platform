#![cfg(unix)]
//! Phase 2D Task 2: End-to-End Black-Box Disposable-Session Qualification Suite for opt-in
//! Antigravity ACP (`SessionProtocolKind::AcpV1Stdio`).
//!
//! Exercises the real production stack end-to-end without mocks inside `fl-hub` or `fl-wire`:
//! - Real `fl_vendor_adapters::default_interactive_session_registry()`
//!   (`AntigravityInteractiveSessionFactory` -> `AntigravityAcpSessionDriver` -> `AcpSession`
//!   -> `SupervisedStdioChild` -> real Unix stdio pipes, NDJSON framing, and turn-state tracker),
//!   wrapped ONLY in a thin `BinaryOverrideFactory` that injects `binary_override` per test `cwd`
//!   pointing to an isolated executable Python 3 mock `agy acp` stdio server.
//! - Real `fl_hub::HubState`, real HTTP router (`fl_hub::handle_http_request`), real WS broadcast
//!   stream (`HubState::subscribe`), real durable `QueueJournal`, real `AcpWireIngress` UDS, and
//!   real `fl_wire::dispatcher::dispatch_to_route_with_status` (`VendorRoute::HubManaged`).

use std::collections::HashMap;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Barrier, LazyLock, Mutex, Once};
use std::time::{Duration, Instant};

use fl_core::agent::{AgentRole, RegisterAgentArgs};
use fl_core::ferrowire::{DeliveryStatus, MessageKind, MessageUrgency, SendWireArgs, WireAddress};
use fl_core::store::{AgentRegistry, MessageStore};
use fl_core::vendor_adapter::{
    Adapter, InteractiveLaunchRequest, InteractiveOperationSupport, InteractiveResumeRequest,
    InteractiveSessionDriver, InteractiveSessionFactory, InteractiveSessionRegistry,
    VendorAdapterError,
};
use fl_core::{At, SessionProtocolKind};
use fl_hub::lifecycle::{self, Caller, LifecycleEnv, SpinUpRequest};
use fl_hub::ws::{
    ACP_EVENT_CONFIG_UPDATED, ACP_EVENT_PERMISSION_REQUESTED, ACP_EVENT_PERMISSION_RESOLVED,
    ACP_EVENT_USAGE_UPDATED, ACP_WS_CHANNEL,
};
use fl_hub::{
    AcpWireIngress, HttpRequest, HttpResponse, HubServerConfig, HubState, HubWsFrame,
    drain_ready_session_queues, handle_http_request,
};
use fl_wire::dispatcher::dispatch_to_route_with_status;
use fl_wire::identity::{RouteTable, VendorRoute};
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::sync::broadcast;

const OWNER_TOKEN: &str = "qual-owner-token";
const PEER_TOKEN: &str = "qual-peer-token";
const ANTIGRAVITY_VENDOR: &str = "antigravity";

const SETTINGS: &str = "/api/v1/settings";
const SESSIONS: &str = "/api/v1/sessions";
const SPIN_UP: &str = "/api/v1/sessions/spin-up";
const VENDORS: &str = "/api/v1/vendors";
const RUNTIMES_MATRIX: &str = "/api/v1/runtimes/matrix";

static GLOBAL_ADAPTERS_INIT: Once = Once::new();
static BINARY_OVERRIDES: LazyLock<Mutex<HashMap<PathBuf, PathBuf>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

/// Thin 20-line wrapper around the real `AntigravityInteractiveSessionFactory` that injects a
/// per-test executable mock `agy acp` script path keyed by canonical `request.cwd`.
#[derive(Debug)]
struct BinaryOverrideFactory {
    inner: Arc<dyn InteractiveSessionFactory>,
}

impl BinaryOverrideFactory {
    fn lookup(cwd: &Path) -> Option<PathBuf> {
        let key = cwd.canonicalize().unwrap_or_else(|_| cwd.to_path_buf());
        BINARY_OVERRIDES.lock().unwrap().get(&key).cloned()
    }
}

impl Adapter for BinaryOverrideFactory {
    fn vendor_id(&self) -> &'static str {
        self.inner.vendor_id()
    }
}

impl InteractiveSessionFactory for BinaryOverrideFactory {
    fn launch(
        &self,
        request: &InteractiveLaunchRequest,
        timeout: Duration,
    ) -> Result<Arc<dyn InteractiveSessionDriver>, VendorAdapterError> {
        let mut patched = request.clone();
        if let Some(bin) = Self::lookup(&request.cwd) {
            patched.binary_override = Some(bin);
        }
        self.inner.launch(&patched, timeout)
    }

    fn resume(
        &self,
        request: &InteractiveResumeRequest,
        timeout: Duration,
    ) -> Result<Arc<dyn InteractiveSessionDriver>, VendorAdapterError> {
        let mut patched = request.clone();
        if let Some(bin) = Self::lookup(&request.cwd) {
            patched.binary_override = Some(bin);
        }
        self.inner.resume(&patched, timeout)
    }

    fn operation_support(&self) -> InteractiveOperationSupport {
        self.inner.operation_support()
    }
}

fn ensure_global_adapters_installed() {
    GLOBAL_ADAPTERS_INIT.call_once(|| {
        fl_hub::lifecycle::set_global_vendor_version_adapters(
            fl_vendor_adapters::default_vendor_version_registry(),
        );
        fl_hub::set_global_catalog_adapters(fl_vendor_adapters::default_catalog_registry());
        fl_hub::lifecycle::set_global_vendor_host_adapters(
            fl_vendor_adapters::default_vendor_host_adapter_registry(),
        );
        let base = fl_vendor_adapters::default_interactive_session_registry();
        let wrapped = InteractiveSessionRegistry::new();
        for vendor in base.vendors() {
            let inner = base
                .lookup(&vendor)
                .expect("registered interactive factory");
            wrapped.register(Arc::new(BinaryOverrideFactory { inner }));
        }
        fl_hub::set_global_interactive_session_adapters(wrapped);
    });
}

const MOCK_AGY_ACP_TEMPLATE: &str = r#"#!/usr/bin/env python3
import fcntl
import json
import os
import sys
import threading
import time

STATE_PATH = __STATE_PATH__
CONTROL_PATH = __CONTROL_PATH__
LOCK_PATH = __LOCK_PATH__

stdout_lock = threading.Lock()
local_lock = threading.Lock()


def send_json(obj):
    line = json.dumps(obj, separators=(",", ":")) + "\n"
    with stdout_lock:
        sys.stdout.write(line)
        sys.stdout.flush()


def read_control():
    try:
        with open(CONTROL_PATH, "r", encoding="utf-8") as fh:
            return json.load(fh)
    except Exception:
        return {}


def default_state():
    return {
        "session_new_count": 0,
        "session_load_count": 0,
        "session_load_completed_count": 0,
        "session_load_ids": [],
        "session_resume_count": 0,
        "session_resume_ids": [],
        "session_close_count": 0,
        "prompt_count": 0,
        "active_prompt_count": 0,
        "max_concurrent_prompts": 0,
        "prompts": [],
        "cancel_count": 0,
        "cancel_before_prompt_2": None,
        "permission_responses": [],
        "replay_updates": [],
        "turn1_received": False,
        "model": "gemini-4-carbon",
        "thought_level": "medium",
        "mode": "default",
        "cli_args_seen": [],
        "disable_auto_update_seen": [],
    }


def mutate_state(fn):
    with open(LOCK_PATH, "a+", encoding="utf-8") as lock_fh:
        fcntl.flock(lock_fh.fileno(), fcntl.LOCK_EX)
        try:
            if os.path.exists(STATE_PATH):
                with open(STATE_PATH, "r", encoding="utf-8") as fh:
                    st = json.load(fh)
            else:
                st = default_state()
            result = fn(st)
            tmp_path = f"{STATE_PATH}.tmp.{os.getpid()}.{threading.get_ident()}"
            with open(tmp_path, "w", encoding="utf-8") as fh:
                json.dump(st, fh)
            os.replace(tmp_path, STATE_PATH)
            return result
        finally:
            fcntl.flock(lock_fh.fileno(), fcntl.LOCK_UN)


def build_config_options(st):
    model = st.get("model", "gemini-4-carbon")
    thought_level = st.get("thought_level", "medium")
    mode = st.get("mode", "default")
    opts = [
        {
            "id": "model",
            "name": "Model",
            "category": "model",
            "type": "select",
            "currentValue": model,
            "options": [
                {"value": "gemini-4-carbon", "name": "Gemini 4 Carbon"},
                {"value": "gemini-4-neon", "name": "Gemini 4 Neon"},
                {"value": "gemini-pro-orchestrator-neon", "name": "Orchestrator (Neon)"},
            ],
        },
    ]
    if model != "gemini-pro-orchestrator-neon":
        opts.append(
            {
                "id": "thought_level",
                "name": "Thought Level",
                "category": "thought_level",
                "type": "select",
                "currentValue": thought_level,
                "options": [
                    {"value": "low", "name": "Low"},
                    {"value": "medium", "name": "Medium"},
                    {"value": "high", "name": "High"},
                ],
            }
        )
    opts.append(
        {
            "id": "mode",
            "name": "Mode",
            "category": "mode",
            "type": "select",
            "currentValue": mode,
            "options": [
                {"value": "plan", "name": "Plan"},
                {"value": "default", "name": "Default"},
                {"value": "accept-edits", "name": "Accept Edits"},
                {"value": "auto", "name": "Auto"},
            ],
        }
    )
    return opts


def standard_initialize_result():
    return {
        "protocolVersion": 1,
        "agentInfo": {
            "name": "Antigravity ACP Server",
            "version": "1.6.5",
        },
        "agentCapabilities": {
            "loadSession": True,
            "load_session": True,
            "promptCapabilities": {
                "image": True,
                "audio": True,
                "embeddedContext": True,
            },
            "sessionCapabilities": {
                "list": {},
                "load": {},
                "resume": {},
                "close": {},
                "fork": {},
                "additionalDirectories": {},
            },
            "mcpCapabilities": {"http": True},
            "_meta": {
                "antigravity": {
                    "tier": True,
                    "systemPrompt": {"append": True},
                    "autoReview": True,
                    "turnUsage": True,
                }
            },
        },
        "authMethods": [
            {"id": "oauth-personal", "name": "Continue with Google"}
        ],
    }


def send_result(rpc_id, result):
    send_json({"jsonrpc": "2.0", "id": rpc_id, "result": result})


def send_error(rpc_id, code, message):
    send_json({"jsonrpc": "2.0", "id": rpc_id, "error": {"code": code, "message": message}})


def send_update(session_id, update, meta=None):
    params = {"sessionId": session_id, "update": update}
    if meta is not None:
        params["_meta"] = meta
    send_json({"jsonrpc": "2.0", "method": "session/update", "params": params})


def finish_active_prompt_counter():
    def _dec(st):
        st["active_prompt_count"] = max(0, st.get("active_prompt_count", 1) - 1)

    mutate_state(_dec)


def main():
    def _record_launch(st):
        st["cli_args_seen"].append(sys.argv[1:])
        st["disable_auto_update_seen"].append(os.environ.get("AGY_CLI_DISABLE_AUTO_UPDATE"))

    mutate_state(_record_launch)

    pending_perm = None
    held_cancel_prompt = None

    for raw_line in sys.stdin:
        line = raw_line.strip()
        if not line:
            continue
        msg = json.loads(line)

        # Client JSON-RPC response (e.g. reply to session/request_permission)
        if "method" not in msg and "id" in msg:
            resp_id = msg["id"]
            if pending_perm is not None and resp_id == pending_perm["perm_id"]:
                outcome = msg.get("result", {}).get("outcome", {})
                option_id = outcome.get("optionId")

                def _rec_perm(st):
                    st["permission_responses"].append(
                        {"id": resp_id, "optionId": option_id, "outcome": outcome}
                    )

                mutate_state(_rec_perm)
                if read_control().get("exit_on_permission_reply"):
                    with stdout_lock:
                        sys.stdout.flush()
                    os._exit(0)
                sid = pending_perm["session_id"]
                tc_id = pending_perm["tool_call_id"]
                prompt_rpc_id = pending_perm["prompt_rpc_id"]
                turn_num = pending_perm["turn_num"]
                pending_perm = None

                if option_id == "opt-allow-once":
                    send_update(
                        sid,
                        {
                            "sessionUpdate": "tool_call_update",
                            "toolCallId": tc_id,
                            "status": "in_progress",
                        },
                    )
                    send_update(
                        sid,
                        {
                            "sessionUpdate": "tool_call_update",
                            "toolCallId": tc_id,
                            "status": "completed",
                        },
                    )
                    send_update(
                        sid,
                        {
                            "sessionUpdate": "usage_update",
                            "used": 12500 * turn_num,
                            "size": 200000,
                            "inputTokens": 8000,
                            "outputTokens": 4500,
                            "cachedReadTokens": 1200,
                            "cachedWriteTokens": 350,
                            "thoughtTokens": 400,
                            "totalTokens": 12500,
                        },
                    )
                    send_update(
                        sid,
                        {
                            "sessionUpdate": "agent_message_chunk",
                            "messageId": f"msg-perm-reply-{turn_num}",
                            "content": {"type": "text", "text": "Tool executed after allow_once."},
                        },
                    )
                    finish_active_prompt_counter()
                    send_result(
                        prompt_rpc_id,
                        {
                            "stopReason": "end_turn",
                            "usage": {
                                "inputTokens": 8000,
                                "outputTokens": 4500,
                                "cachedReadTokens": 1200,
                                "cachedWriteTokens": 350,
                                "thoughtTokens": 400,
                                "totalTokens": 12500,
                            },
                        },
                    )
                else:
                    send_update(
                        sid,
                        {
                            "sessionUpdate": "tool_call_update",
                            "toolCallId": tc_id,
                            "status": "failed",
                        },
                    )
                    send_update(
                        sid,
                        {
                            "sessionUpdate": "agent_message_chunk",
                            "messageId": f"msg-perm-deny-{turn_num}",
                            "content": {"type": "text", "text": "Tool denied by operator."},
                        },
                    )
                    finish_active_prompt_counter()
                    send_result(prompt_rpc_id, {"stopReason": "end_turn"})
            continue

        method = msg.get("method")
        rpc_id = msg.get("id")
        params = msg.get("params") or {}

        if method == "initialize":
            send_result(rpc_id, standard_initialize_result())
            continue

        if method == "session/new":
            ctrl = read_control()
            sid = ctrl.get("session_id", "11111111-1111-4111-8111-111111111111")

            def _on_new(st):
                st["session_new_count"] += 1
                return build_config_options(st)

            cfg_opts = mutate_state(_on_new)
            send_result(
                rpc_id,
                {
                    "sessionId": sid,
                    "configOptions": cfg_opts,
                    "_meta": {
                        "antigravity": {
                            "tier": {"id": "g1-ultra-tier", "name": "Google AI Ultra"}
                        }
                    },
                },
            )
            continue

        if method == "session/load":
            ctrl = read_control()
            req_sid = params.get("sessionId")

            def _on_load(st):
                st["session_load_count"] += 1
                st["session_load_ids"].append(req_sid)
                return list(st.get("replay_updates", [])), build_config_options(st)

            replay_updates, cfg_opts = mutate_state(_on_load)
            if ctrl.get("fail_load_not_found"):
                send_error(rpc_id, -32002, "Session not found")
                continue
            for item in replay_updates:
                send_update(req_sid, item["update"], item.get("_meta"))
            send_result(
                rpc_id,
                {
                    "sessionId": req_sid,
                    "configOptions": cfg_opts,
                    "_meta": {
                        "antigravity": {
                            "tier": {"id": "g1-ultra-tier", "name": "Google AI Ultra"}
                        }
                    },
                },
            )
            mutate_state(lambda st: st.__setitem__("session_load_completed_count", st.get("session_load_completed_count", 0) + 1))
            continue

        if method == "session/resume":
            ctrl = read_control()
            req_sid = params.get("sessionId")

            def _on_resume(st):
                st["session_resume_count"] += 1
                st["session_resume_ids"].append(req_sid)
                return build_config_options(st)

            cfg_opts = mutate_state(_on_resume)
            if ctrl.get("fail_load_not_found"):
                send_error(rpc_id, -32002, "Session not found")
                continue
            send_result(rpc_id, {"sessionId": req_sid, "configOptions": cfg_opts})
            continue

        if method == "session/close":
            def _on_close(st):
                st["session_close_count"] += 1

            mutate_state(_on_close)
            send_result(rpc_id, {})
            continue

        if method == "session/set_config_option":
            cfg_id = params.get("configId")
            value = params.get("value")

            def _on_cfg(st):
                if cfg_id == "model":
                    st["model"] = value
                    if value == "gemini-pro-orchestrator-neon":
                        st["thought_level"] = None
                    elif not st.get("thought_level"):
                        st["thought_level"] = "medium"
                elif cfg_id == "thought_level":
                    st["thought_level"] = value
                elif cfg_id == "mode":
                    st["mode"] = value
                return build_config_options(st)

            cfg_opts = mutate_state(_on_cfg)
            send_result(rpc_id, {"configOptions": cfg_opts})
            continue

        if method == "session/set_mode":
            mode_id = params.get("modeId")

            def _on_mode(st):
                st["mode"] = mode_id
                return build_config_options(st)

            cfg_opts = mutate_state(_on_mode)
            send_result(rpc_id, {"configOptions": cfg_opts})
            continue

        if method == "session/cancel":
            def _on_cancel(st):
                st["cancel_count"] += 1
                if st["cancel_before_prompt_2"] is None:
                    st["cancel_before_prompt_2"] = st["prompt_count"] == 1

            mutate_state(_on_cancel)
            if held_cancel_prompt is not None:
                held_rpc = held_cancel_prompt["rpc_id"]
                held_cancel_prompt = None
                finish_active_prompt_counter()
                send_result(held_rpc, {"stopReason": "cancelled"})
            continue

        if method == "session/prompt":
            ctrl = read_control()
            sid = params.get("sessionId")
            prompt_blocks = params.get("prompt") or []
            prompt_text = prompt_blocks[0].get("text", "") if prompt_blocks else ""
            client_req_id = (params.get("_meta") or {}).get("clientRequestId")

            def _on_prompt(st):
                st["prompt_count"] += 1
                st["active_prompt_count"] += 1
                st["max_concurrent_prompts"] = max(
                    st["max_concurrent_prompts"], st["active_prompt_count"]
                )
                st["prompts"].append(
                    {
                        "text": prompt_text,
                        "clientRequestId": client_req_id,
                    }
                )
                return st["prompt_count"]

            turn_num = mutate_state(_on_prompt)
            mode = ctrl.get("prompt_mode", "normal")

            if mode == "permission":
                perm_id = f"perm-{turn_num}"
                tc_id = f"tc-perm-{turn_num}"
                send_update(
                    sid,
                    {
                        "sessionUpdate": "user_message_chunk",
                        "messageId": f"msg-perm-{turn_num}",
                        "content": {"type": "text", "text": prompt_text},
                    },
                    {"clientRequestId": client_req_id} if client_req_id else None,
                )
                send_update(
                    sid,
                    {
                        "sessionUpdate": "tool_call",
                        "toolCallId": tc_id,
                        "title": "Run qualification check",
                        "kind": "execute",
                        "status": "pending",
                    },
                )
                pending_perm = {
                    "perm_id": perm_id,
                    "prompt_rpc_id": rpc_id,
                    "tool_call_id": tc_id,
                    "session_id": sid,
                    "turn_num": turn_num,
                }
                send_json(
                    {
                        "jsonrpc": "2.0",
                        "id": perm_id,
                        "method": "session/request_permission",
                        "params": {
                            "sessionId": sid,
                            "toolCall": {
                                "toolCallId": tc_id,
                                "title": "Run qualification check",
                                "kind": "execute",
                                "status": "pending",
                            },
                            "options": [
                                {
                                    "optionId": "opt-allow-once",
                                    "name": "Allow once",
                                    "kind": "allow_once",
                                },
                                {
                                    "optionId": "opt-allow-always",
                                    "name": "Allow always",
                                    "kind": "allow_always",
                                },
                                {
                                    "optionId": "opt-reject-once",
                                    "name": "Reject once",
                                    "kind": "reject_once",
                                },
                            ],
                        },
                    }
                )
                continue

            if mode == "premature_end_turn_then_normal" and turn_num == 1:
                send_update(
                    sid,
                    {
                        "sessionUpdate": "user_message_chunk",
                        "messageId": "msg-premature-1",
                        "content": {"type": "text", "text": prompt_text},
                    },
                    {"clientRequestId": client_req_id} if client_req_id else None,
                )
                send_update(
                    sid,
                    {
                        "sessionUpdate": "tool_call",
                        "toolCallId": "tool-1",
                        "title": "Long running tool",
                        "kind": "execute",
                        "status": "in_progress",
                    },
                )
                finish_active_prompt_counter()
                send_result(rpc_id, {"stopReason": "end_turn"})

                def _watch_release(session_id_val):
                    while True:
                        if read_control().get("release_tool_1"):
                            send_update(
                                session_id_val,
                                {
                                    "sessionUpdate": "tool_call_update",
                                    "toolCallId": "tool-1",
                                    "status": "completed",
                                },
                            )
                            return
                        time.sleep(0.015)

                threading.Thread(target=_watch_release, args=(sid,), daemon=True).start()
                continue

            if mode == "hold_until_cancel" and turn_num == 1:
                send_update(
                    sid,
                    {
                        "sessionUpdate": "user_message_chunk",
                        "messageId": "msg-cancel-1",
                        "content": {"type": "text", "text": prompt_text},
                    },
                    {"clientRequestId": client_req_id} if client_req_id else None,
                )
                send_update(
                    sid,
                    {
                        "sessionUpdate": "agent_message_chunk",
                        "messageId": "msg-cancel-1",
                        "content": {"type": "text", "text": "Working on turn 1..."},
                    },
                )
                # Emit a deterministic marker after user/agent chunks so the test knows
                # AcpSession's reader_loop has latched observed_turn_id == "msg-cancel-1".
                send_update(
                    sid,
                    {
                        "sessionUpdate": "usage_update",
                        "used": 100,
                        "size": 200000,
                    },
                )
                held_cancel_prompt = {"rpc_id": rpc_id, "session_id": sid}
                continue

            if mode == "eof_lost_reply_with_correlation" and turn_num == 1:
                replay_item = {
                    "update": {
                        "sessionUpdate": "user_message_chunk",
                        "messageId": "msg-lost-corr-1",
                        "content": {"type": "text", "text": prompt_text},
                    },
                    "_meta": {"clientRequestId": client_req_id},
                }

                def _rec_replay_corr(st):
                    st["replay_updates"].append(replay_item)
                    st["turn1_received"] = True

                mutate_state(_rec_replay_corr)
                send_update(sid, replay_item["update"], replay_item["_meta"])

                def _watch_drop():
                    while True:
                        if read_control().get("drop_now"):
                            with stdout_lock:
                                sys.stdout.flush()
                            os._exit(0)
                        time.sleep(0.015)

                threading.Thread(target=_watch_drop, daemon=True).start()
                continue

            if mode == "eof_lost_reply_inconclusive" and turn_num == 1:
                replay_item = {
                    "update": {
                        "sessionUpdate": "user_message_chunk",
                        "content": {"type": "text", "text": prompt_text},
                    },
                }

                def _rec_replay_inconc(st):
                    st["replay_updates"].append(replay_item)
                    st["turn1_received"] = True

                mutate_state(_rec_replay_inconc)

                def _watch_drop_inconc():
                    while True:
                        if read_control().get("drop_now"):
                            with stdout_lock:
                                sys.stdout.flush()
                            os._exit(0)
                        time.sleep(0.015)

                threading.Thread(target=_watch_drop_inconc, daemon=True).start()
                continue

            if mode == "usage_telemetry":
                send_update(
                    sid,
                    {
                        "sessionUpdate": "user_message_chunk",
                        "messageId": f"msg-usage-{turn_num}",
                        "content": {"type": "text", "text": prompt_text},
                    },
                    {"clientRequestId": client_req_id} if client_req_id else None,
                )
                if turn_num == 1:
                    # Turn 1: NO context occupancy (used/size remain None), explicit cachedWriteTokens.
                    send_update(
                        sid,
                        {
                            "sessionUpdate": "usage_update",
                            "used": None,
                            "size": None,
                            "inputTokens": 120,
                            "outputTokens": 45,
                            "cachedReadTokens": 10,
                            "cachedWriteTokens": 30,
                            "totalTokens": 165,
                        },
                    )
                    finish_active_prompt_counter()
                    send_result(
                        rpc_id,
                        {
                            "stopReason": "end_turn",
                            "usage": {
                                "inputTokens": 120,
                                "outputTokens": 45,
                                "cachedReadTokens": 10,
                                "cachedWriteTokens": 30,
                                "totalTokens": 165,
                            },
                        },
                    )
                else:
                    # Turn 2: explicit Some(0) used context (distinct from None) + cachedWriteTokens.
                    send_update(
                        sid,
                        {
                            "sessionUpdate": "usage_update",
                            "used": 0,
                            "size": 200000,
                            "inputTokens": 200,
                            "outputTokens": 80,
                            "cachedReadTokens": 25,
                            "cachedWriteTokens": 55,
                            "thoughtTokens": 15,
                            "totalTokens": 280,
                        },
                    )
                    finish_active_prompt_counter()
                    send_result(
                        rpc_id,
                        {
                            "stopReason": "end_turn",
                            "usage": {
                                "inputTokens": 200,
                                "outputTokens": 80,
                                "cachedReadTokens": 25,
                                "cachedWriteTokens": 55,
                                "thoughtTokens": 15,
                                "totalTokens": 280,
                            },
                        },
                    )
                continue

            # Default "normal" mode
            send_update(
                sid,
                {
                    "sessionUpdate": "user_message_chunk",
                    "messageId": f"msg-norm-{turn_num}",
                    "content": {"type": "text", "text": prompt_text},
                },
                {"clientRequestId": client_req_id} if client_req_id else None,
            )
            send_update(
                sid,
                {
                    "sessionUpdate": "agent_message_chunk",
                    "messageId": f"msg-norm-reply-{turn_num}",
                    "content": {"type": "text", "text": f"Ack: {prompt_text}"},
                },
            )
            finish_active_prompt_counter()
            send_result(rpc_id, {"stopReason": "end_turn"})
            continue

        send_error(rpc_id, -32601, f"Method not found: {method}")


if __name__ == "__main__":
    main()
"#;

struct QualificationFixture {
    ingress: Option<AcpWireIngress>,
    state: Option<HubState>,
    rt: tokio::runtime::Runtime,
    cwd: PathBuf,
    state_file: PathBuf,
    control_file: PathBuf,
    config: HubServerConfig,
    _home: TempDir,
}

impl QualificationFixture {
    fn new(initial_control: Value) -> Self {
        ensure_global_adapters_installed();

        let home = tempfile::tempdir().unwrap();
        fs::set_permissions(home.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let cwd = home.path().canonicalize().unwrap();
        let store_path = cwd.join("store.redb");
        let state_file = cwd.join("mock_state.json");
        let control_file = cwd.join("mock_control.json");
        let lock_file = cwd.join("mock_state.lock");
        let script_path = cwd.join("mock_agy_acp.py");

        let rendered_script = MOCK_AGY_ACP_TEMPLATE
            .replace(
                "__STATE_PATH__",
                &serde_json::to_string(&state_file.to_string_lossy().into_owned()).unwrap(),
            )
            .replace(
                "__CONTROL_PATH__",
                &serde_json::to_string(&control_file.to_string_lossy().into_owned()).unwrap(),
            )
            .replace(
                "__LOCK_PATH__",
                &serde_json::to_string(&lock_file.to_string_lossy().into_owned()).unwrap(),
            );
        fs::write(&script_path, rendered_script).unwrap();
        fs::set_permissions(&script_path, fs::Permissions::from_mode(0o755)).unwrap();

        write_json_atomic(&control_file, &initial_control);
        BINARY_OVERRIDES
            .lock()
            .unwrap()
            .insert(cwd.clone(), script_path);

        let config = HubServerConfig {
            repo_root: cwd.clone(),
            store_path,
            home_override: Some(cwd.clone()),
            owner_token: Some(OWNER_TOKEN.into()),
            peer_token: Some(PEER_TOKEN.into()),
            ..Default::default()
        };
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        let state = HubState::new(config.clone());
        let ingress = {
            let _enter = rt.enter();
            state.start_acp_wire_ingress().unwrap()
        };

        Self {
            ingress: Some(ingress),
            state: Some(state),
            rt,
            cwd,
            state_file,
            control_file,
            config,
            _home: home,
        }
    }

    fn state(&self) -> &HubState {
        self.state.as_ref().expect("HubState is active")
    }

    fn routes_path(&self) -> PathBuf {
        self.cwd.join(".cache/agent-bus/routes.json")
    }

    fn update_control(&self, control: Value) {
        write_json_atomic(&self.control_file, &control);
    }

    fn mock_state(&self) -> Value {
        if !self.state_file.exists() {
            return json!({
                "session_new_count": 0,
                "session_load_count": 0,
                "session_load_ids": [],
                "prompt_count": 0,
                "prompts": [],
                "cancel_count": 0,
                "permission_responses": [],
            });
        }
        let raw = fs::read_to_string(&self.state_file).unwrap();
        serde_json::from_str(&raw).unwrap()
    }

    fn owner_request(&self, method: &str, path: &str, body: Option<Value>) -> HttpResponse {
        let mut req = HttpRequest::new(method, path)
            .with_header("Authorization", format!("Bearer {OWNER_TOKEN}"));
        if let Some(body) = body {
            req = req.with_json_body(&body);
        }
        handle_http_request(self.state(), &req)
    }

    fn peer_request(&self, method: &str, path: &str, body: Option<Value>) -> HttpResponse {
        let mut req = HttpRequest::new(method, path)
            .with_header("Authorization", format!("Bearer {PEER_TOKEN}"));
        if let Some(body) = body {
            req = req.with_json_body(&body);
        }
        handle_http_request(self.state(), &req)
    }

    fn set_acp_opt_in(&self, enabled: bool) -> Value {
        check(
            self.owner_request("PUT", SETTINGS, Some(json!({"acp_opt_in": enabled}))),
            200,
        )
    }

    fn spin_up_acp(&self, persona: &str) -> HttpResponse {
        self.owner_request(
            "POST",
            SPIN_UP,
            Some(json!({
                "session_protocol": "acp_v1_stdio",
                "persona": persona,
                "project": "qual-project",
                "role": "assistant",
                "vendor": ANTIGRAVITY_VENDOR,
                "cwd": self.cwd,
                "posture": "auto",
            })),
        )
    }

    fn spin_up_acp_ok(&self, persona: &str) -> String {
        let resp = self.spin_up_acp(persona);
        let body = resp.json_value().unwrap();
        assert!(matches!(resp.status, 200 | 201), "spin-up failed: {body:?}");
        format!("{ANTIGRAVITY_VENDOR}:{persona}")
    }

    /// Simulate a full Hub daemon restart: tear down the live HubState & WireIngress (reaping
    /// the supervised ACP child), construct a brand-new HubState on the SAME persisted store &
    /// home, start fresh WireIngress, and invoke real boot reconciliation (`session/load`).
    fn simulate_hub_restart_and_reconcile(&mut self) {
        self.ingress.take();
        self.state.take();
        let fresh_state = HubState::new(self.config.clone());
        let fresh_ingress = {
            let _enter = self.rt.enter();
            fresh_state.start_acp_wire_ingress().unwrap()
        };
        lifecycle::reconcile_acp_sessions_at_boot_in_hub(&fresh_state);
        self.state = Some(fresh_state);
        self.ingress = Some(fresh_ingress);
    }
}

impl Drop for QualificationFixture {
    fn drop(&mut self) {
        self.ingress.take();
        self.state.take();
        BINARY_OVERRIDES.lock().unwrap().remove(&self.cwd);
    }
}

fn write_json_atomic(path: &Path, value: &Value) {
    let tmp = path.with_extension("json.tmp");
    fs::write(&tmp, serde_json::to_vec(value).unwrap()).unwrap();
    fs::rename(&tmp, path).unwrap();
}

fn check(resp: HttpResponse, expected_status: u16) -> Value {
    let body = resp.json_value().unwrap();
    assert_eq!(resp.status, expected_status, "{body:?}");
    body
}

fn wait_until(timeout: Duration, label: &str, mut cond: impl FnMut() -> bool) {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if cond() {
            return;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(cond(), "timed out after {timeout:?} waiting for: {label}");
}

fn drain_ws_events(rx: &mut broadcast::Receiver<HubWsFrame>, sink: &mut Vec<HubWsFrame>) {
    loop {
        match rx.try_recv() {
            Ok(frame) => sink.push(frame),
            Err(broadcast::error::TryRecvError::Lagged(_)) => continue,
            Err(broadcast::error::TryRecvError::Empty | broadcast::error::TryRecvError::Closed) => {
                break;
            }
        }
    }
}

// ===========================================================================
// Scenario 1: Opt-In Gate, Native PTY Default & Rollback
// ===========================================================================

#[test]
fn acp_qualification_opt_in_native_default_and_rollback() {
    let session_uuid = "11111111-1111-4111-8111-111111111111";
    let fx = QualificationFixture::new(json!({
        "session_id": session_uuid,
        "prompt_mode": "normal",
    }));

    // 1. Default settings keep acp_opt_in == false; explicit ACP spin-up fails 409 and spawns 0.
    let settings = check(fx.owner_request("GET", SETTINGS, None), 200);
    assert_eq!(settings["acp_opt_in"], false);

    let refused = check(fx.spin_up_acp("qual-optin"), 409);
    assert_eq!(refused["code"], "acp_opt_in_disabled");
    assert_eq!(fx.mock_state()["session_new_count"], 0);

    // Default SpinUpRequest without `session_protocol` remains Native PTY.
    let native_req: SpinUpRequest = serde_json::from_value(json!({
        "persona": "qual-optin",
        "project": "qual-project",
        "role": "assistant",
        "vendor": ANTIGRAVITY_VENDOR,
        "cwd": fx.cwd,
    }))
    .unwrap();
    assert_eq!(native_req.session_protocol, SessionProtocolKind::Native);

    // 2. /api/v1/vendors and /api/v1/runtimes/matrix report acp_supported: true,
    //    acp_production_admitted: false for Antigravity (Reset & Compact are Unsupported).
    let vendors = check(fx.owner_request("GET", VENDORS, None), 200);
    let agy_vendor = vendors["vendors"]
        .as_array()
        .unwrap()
        .iter()
        .find(|v| v["id"] == ANTIGRAVITY_VENDOR)
        .expect("antigravity in /api/v1/vendors");
    assert_eq!(agy_vendor["acp_supported"], true);
    assert_eq!(agy_vendor["acp_production_admitted"], false);
    assert_eq!(agy_vendor["acp_operation_support"]["reset"], "unsupported");
    assert_eq!(
        agy_vendor["acp_operation_support"]["compact"],
        "unsupported"
    );

    let matrix = check(fx.owner_request("GET", RUNTIMES_MATRIX, None), 200);
    let agy_matrix = matrix["vendors"]
        .as_array()
        .unwrap()
        .iter()
        .find(|v| v["id"] == ANTIGRAVITY_VENDOR)
        .expect("antigravity in /api/v1/runtimes/matrix");
    assert_eq!(agy_matrix["acp_supported"], true);
    assert_eq!(agy_matrix["acp_production_admitted"], false);
    assert_eq!(agy_matrix["acp_admission"]["production_admitted"], false);
    assert_eq!(agy_matrix["acp_operation_support"]["reset"], "unsupported");
    assert_eq!(
        agy_matrix["acp_operation_support"]["compact"],
        "unsupported"
    );

    // 3. Enable acp_opt_in, spin up explicit ACP session, verify persisted state & projections.
    assert_eq!(fx.set_acp_opt_in(true)["acp_opt_in"], true);
    let hosted_id = fx.spin_up_acp_ok("qual-optin");
    assert_eq!(fx.mock_state()["session_new_count"], 1);
    let cli_args = fx.mock_state()["cli_args_seen"][0]
        .as_array()
        .unwrap()
        .clone();
    assert_eq!(
        cli_args,
        vec![
            json!("acp"),
            json!("--stdio"),
            json!("--sandbox"),
            json!("--disable-telemetry"),
            json!("--include-default-customizations=false"),
        ]
    );
    assert!(
        !cli_args
            .iter()
            .any(|arg| arg == "--dangerously-skip-permissions" || arg == "--yolo"),
        "posture: auto must never pass escalating CLI flags: {cli_args:?}"
    );
    assert_eq!(fx.mock_state()["disable_auto_update_seen"][0], "true");

    let sessions = check(fx.owner_request("GET", SESSIONS, None), 200);
    let row = sessions["sessions"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["id"] == hosted_id)
        .expect("active ACP row in /api/v1/sessions");
    assert_eq!(row["status"], "active");
    assert_eq!(row["session_protocol"], "acp_v1_stdio");
    assert_eq!(row["acp_session_id"], session_uuid);
    assert_eq!(row["acp_production_admitted"], false);
    assert_eq!(row["operation_support"]["reset"], "unsupported");
    assert_eq!(row["operation_support"]["compact"], "unsupported");
    assert_eq!(row["acp_operation_support"], row["operation_support"]);
    assert!(row["acp_config"].is_object());
    assert_eq!(
        row["acp_config"]["model"]["current_value"],
        "gemini-4-carbon"
    );
    assert_eq!(row["pending_permissions_count"], 0);
    assert_eq!(row["acp_pending_permissions"], json!([]));

    // 4. Disable acp_opt_in -> new ACP spin-ups refused 409 again; decommission experimental ACP
    //    session cleanly -> retired row disappears, and Native PTY route/session for same persona
    //    works cleanly (verified rollback to Direct PTY).
    assert_eq!(fx.set_acp_opt_in(false)["acp_opt_in"], false);
    let blocked_again = check(fx.spin_up_acp("qual-optin-second"), 409);
    assert_eq!(blocked_again["code"], "acp_opt_in_disabled");
    assert_eq!(fx.mock_state()["session_new_count"], 1);

    let teardown = check(
        fx.owner_request(
            "POST",
            &format!("{SESSIONS}/{hosted_id}/decommission"),
            Some(json!({"mode": "teardown"})),
        ),
        200,
    );
    assert_eq!(teardown["status"], "decommissioned");
    assert_eq!(teardown["runtime_stopped"], true);
    assert_eq!(teardown["unregistered"], true);

    let after_teardown = check(fx.owner_request("GET", SESSIONS, None), 200);
    assert!(
        after_teardown["sessions"]
            .as_array()
            .unwrap()
            .iter()
            .all(|s| s["id"] != hosted_id),
        "retired ACP session must not remain in active /api/v1/sessions: {after_teardown}"
    );

    // Rollback to Direct PTY for the exact same persona works with acp_opt_in == false.
    let mut env = LifecycleEnv::new(Some(&fx.cwd));
    env.spawn_runtime = false;
    {
        let store = fx.state().open_store().unwrap();
        let spun = lifecycle::spin_up(&*store, &env, &native_req, "owner", Caller::Owner).unwrap();
        assert_eq!(spun.persona, "qual-optin");
        store
            .register_agent(RegisterAgentArgs {
                display_name: "qual-optin".into(),
                email: None,
                project: "qual-project".into(),
                role: AgentRole::Assistant,
                extra_areas: Vec::new(),
                create_area: false,
                replace: true,
                at: At::from_unix_millis(1_700_000_000_000),
                by: "owner".into(),
            })
            .unwrap();
    }
    let native_conv = "native-pty-rollback-conv";
    let mut routes = RouteTable::default();
    routes.upsert_explicit(
        "qual-optin",
        VendorRoute::Agy {
            conversation_id: native_conv.into(),
            ls_pid: None,
            ls_address: None,
            csrf_token: None,
            agentapi_exe: None,
        },
        At::from_unix_millis(1_700_000_000_000),
    );
    routes.save(Some(&fx.routes_path())).unwrap();

    let after_rollback = check(fx.owner_request("GET", SESSIONS, None), 200);
    let native_row = after_rollback["sessions"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["id"] == native_conv)
        .expect("native PTY route visible after rollback");
    assert_eq!(native_row["session_protocol"], "native");
    assert_eq!(native_row["source"], "route");
    assert_eq!(native_row["persona"], "qual-optin");

    // Prompting the rolled-back Native PTY route works cleanly with zero ACP interference.
    fx.state().mark_session_in_flight_released(native_conv);
    let native_prompt = check(
        fx.owner_request(
            "POST",
            &format!("{SESSIONS}/{native_conv}/prompt"),
            Some(json!({"prompt": "Native PTY rollback verification"})),
        ),
        200,
    );
    assert_eq!(native_prompt["session_id"], native_conv);
    assert_eq!(native_prompt["queued"], true);
}

// ===========================================================================
// Scenario 2: Restart & Exact-Session Resume without Silent New Session
// ===========================================================================

#[test]
fn acp_qualification_restart_exact_resume_and_fail_closed() {
    let session_uuid = "22222222-2222-4222-8222-222222222222";
    let mut fx = QualificationFixture::new(json!({
        "session_id": session_uuid,
        "prompt_mode": "normal",
    }));

    fx.set_acp_opt_in(true);
    let hosted_id = fx.spin_up_acp_ok("qual-resume");
    assert_eq!(fx.mock_state()["session_new_count"], 1);
    assert_eq!(fx.mock_state()["session_load_count"], 0);

    // First Hub restart: reattaches via exact session/load(session_uuid), NEVER session/new.
    fx.simulate_hub_restart_and_reconcile();

    let mock_after_load = fx.mock_state();
    assert_eq!(mock_after_load["session_new_count"], 1);
    assert_eq!(mock_after_load["session_load_count"], 1);
    assert_eq!(mock_after_load["session_load_ids"], json!([session_uuid]));

    let sessions = check(fx.owner_request("GET", SESSIONS, None), 200);
    let row = sessions["sessions"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["id"] == hosted_id)
        .expect("reattached ACP session row");
    assert_eq!(row["status"], "active");
    assert_eq!(row["acp_session_id"], session_uuid);

    // Verify a turn succeeds on the reattached session without calling session/new.
    check(
        fx.owner_request(
            "POST",
            &format!("{SESSIONS}/{hosted_id}/prompt"),
            Some(json!({"prompt": "Post-restart ping"})),
        ),
        200,
    );
    wait_until(Duration::from_secs(5), "post-restart turn settles", || {
        drain_ready_session_queues(fx.state());
        fx.mock_state()["prompt_count"] == 1
            && check(
                fx.owner_request("GET", &format!("{SESSIONS}/{hosted_id}/queue"), None),
                200,
            )["queue"]
                .as_array()
                .unwrap()
                .is_empty()
    });
    assert_eq!(fx.mock_state()["session_new_count"], 1);

    // Second Hub restart with -32002 ("Session not found") on session/load:
    // MUST refuse to fall back to session/new and transition record cleanly to stopped.
    fx.update_control(json!({
        "session_id": session_uuid,
        "prompt_mode": "normal",
        "fail_load_not_found": true,
    }));
    fx.simulate_hub_restart_and_reconcile();

    let mock_after_miss = fx.mock_state();
    assert_eq!(mock_after_miss["session_new_count"], 1);
    assert_eq!(mock_after_miss["session_load_count"], 2);
    assert_eq!(
        mock_after_miss["session_load_ids"],
        json!([session_uuid, session_uuid])
    );

    let saved = {
        let store = fx.state().open_store().unwrap();
        lifecycle::get_hosted_session_by_id(&*store, &hosted_id)
            .unwrap()
            .expect("persisted hosted record")
    };
    assert_eq!(saved.status, "stopped");
    assert_eq!(saved.stop_reason.as_deref(), Some("acp_resume_failed"));
    assert_eq!(saved.acp_session_id.as_deref(), Some(session_uuid));

    let sessions_after_miss = check(fx.owner_request("GET", SESSIONS, None), 200);
    let stopped_row = sessions_after_miss["sessions"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["id"] == hosted_id)
        .expect("stopped ACP session row visible in /api/v1/sessions");
    assert_eq!(stopped_row["status"], "stopped");
    assert_eq!(stopped_row["stop_reason"], "acp_resume_failed");
}

// ===========================================================================
// Scenario 3: Pending Permissions (AllowOnce / Deny Only, No Escalation, WS Push)
// ===========================================================================

#[test]
fn acp_qualification_pending_permissions_allow_once_deny_no_escalation() {
    let session_uuid = "33333333-3333-4333-8333-333333333333";
    let fx = QualificationFixture::new(json!({
        "session_id": session_uuid,
        "prompt_mode": "permission",
    }));

    fx.set_acp_opt_in(true);
    let hosted_id = fx.spin_up_acp_ok("qual-perm");
    let mut ws_rx = fx.state().subscribe();
    let mut ws_events = Vec::new();

    // Start turn 1 (blocked inside deliver() awaiting permission response).
    check(
        fx.owner_request(
            "POST",
            &format!("{SESSIONS}/{hosted_id}/prompt"),
            Some(json!({"prompt": "Run approved tool"})),
        ),
        200,
    );

    // Wait for real-time WS acp.permission_requested while turn 1 is still blocked!
    wait_until(
        Duration::from_secs(5),
        "real-time acp.permission_requested WS broadcast",
        || {
            drain_ws_events(&mut ws_rx, &mut ws_events);
            ws_events.iter().any(|f| {
                f.channel == ACP_WS_CHANNEL
                    && f.event == ACP_EVENT_PERMISSION_REQUESTED
                    && f.data["session_id"] == hosted_id
                    && f.data["permission"]["request"]["request_id"] == "perm-1"
            })
        },
    );

    // Verify GET /api/v1/sessions exposes pending permission in real time.
    let sessions = check(fx.owner_request("GET", SESSIONS, None), 200);
    let row = sessions["sessions"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["id"] == hosted_id)
        .unwrap();
    assert_eq!(row["pending_permissions_count"], 1);
    assert_eq!(row["acp_pending_permissions"].as_array().unwrap().len(), 1);
    assert_eq!(
        row["acp_pending_permissions"][0]["request"]["request_id"],
        "perm-1"
    );

    // Verify GET /api/v1/sessions/:id/permissions reports allow_once + deny availability.
    let perms = check(
        fx.owner_request("GET", &format!("{SESSIONS}/{hosted_id}/permissions"), None),
        200,
    );
    assert_eq!(perms["permissions"].as_array().unwrap().len(), 1);
    assert_eq!(perms["permissions"][0]["request"]["request_id"], "perm-1");
    assert_eq!(perms["permissions"][0]["allow_once_available"], true);
    assert_eq!(perms["permissions"][0]["deny_available"], true);

    // Verify allow_always is strictly refused 400 (permission_decision_refused) with ZERO wire traffic.
    let respond_path = format!("{SESSIONS}/{hosted_id}/permissions/perm-1/respond");
    let refused = check(
        fx.owner_request(
            "POST",
            &respond_path,
            Some(json!({"decision": "allow_always"})),
        ),
        400,
    );
    assert_eq!(refused["code"], "permission_decision_refused");
    assert!(
        fx.mock_state()["permission_responses"]
            .as_array()
            .unwrap()
            .is_empty(),
        "allow_always must transmit NOTHING to mock agy acp"
    );

    // Verify Peer authority is refused 403 with ZERO wire traffic.
    let peer_refused = check(
        fx.peer_request(
            "POST",
            &respond_path,
            Some(json!({"decision": "allow_once"})),
        ),
        403,
    );
    assert_eq!(peer_refused["code"], "owner_required");
    assert!(
        fx.mock_state()["permission_responses"]
            .as_array()
            .unwrap()
            .is_empty()
    );

    // Owner approves with allow_once -> mock receives ONLY opt-allow-once, completes tool & turn,
    // HTTP returns 200 confirmed, WS broadcasts acp.permission_resolved(confirmed) & acp.usage_updated.
    let approved = check(
        fx.owner_request(
            "POST",
            &respond_path,
            Some(json!({"decision": "allow_once"})),
        ),
        200,
    );
    assert_eq!(approved["outcome"], "confirmed");

    wait_until(
        Duration::from_secs(5),
        "turn 1 completion and WS resolved/usage broadcasts",
        || {
            drain_ws_events(&mut ws_rx, &mut ws_events);
            let q = check(
                fx.owner_request("GET", &format!("{SESSIONS}/{hosted_id}/queue"), None),
                200,
            );
            let resolved_seen = ws_events.iter().any(|f| {
                f.channel == ACP_WS_CHANNEL
                    && f.event == ACP_EVENT_PERMISSION_RESOLVED
                    && f.data["permission_id"] == "perm-1"
                    && f.data["outcome"] == "confirmed"
            });
            let usage_seen = ws_events.iter().any(|f| {
                f.channel == ACP_WS_CHANNEL
                    && f.event == ACP_EVENT_USAGE_UPDATED
                    && f.data["session_id"] == hosted_id
                    && f.data["usage"]["cached_write_tokens"] == 350
            });
            q["queue"].as_array().unwrap().is_empty()
                && q["is_busy"] == false
                && resolved_seen
                && usage_seen
        },
    );

    let perm_responses = fx.mock_state()["permission_responses"]
        .as_array()
        .unwrap()
        .clone();
    assert_eq!(perm_responses.len(), 1);
    assert_eq!(perm_responses[0]["optionId"], "opt-allow-once");

    // Turn 2: Owner responds with {"decision": "deny"} -> mock receives opt-reject-once & finishes cleanly.
    check(
        fx.owner_request(
            "POST",
            &format!("{SESSIONS}/{hosted_id}/prompt"),
            Some(json!({"prompt": "Run denied tool"})),
        ),
        200,
    );
    wait_until(Duration::from_secs(5), "perm-2 arrives", || {
        let p = check(
            fx.owner_request("GET", &format!("{SESSIONS}/{hosted_id}/permissions"), None),
            200,
        );
        p["permissions"]
            .as_array()
            .unwrap()
            .iter()
            .any(|item| item["request"]["request_id"] == "perm-2")
    });

    let denied = check(
        fx.owner_request(
            "POST",
            &format!("{SESSIONS}/{hosted_id}/permissions/perm-2/respond"),
            Some(json!({"decision": "deny"})),
        ),
        200,
    );
    assert_eq!(denied["outcome"], "confirmed");

    wait_until(
        Duration::from_secs(5),
        "turn 2 completes after deny",
        || {
            drain_ws_events(&mut ws_rx, &mut ws_events);
            let q = check(
                fx.owner_request("GET", &format!("{SESSIONS}/{hosted_id}/queue"), None),
                200,
            );
            q["queue"].as_array().unwrap().is_empty()
                && q["is_busy"] == false
                && ws_events.iter().any(|f| {
                    f.channel == ACP_WS_CHANNEL
                        && f.event == ACP_EVENT_PERMISSION_RESOLVED
                        && f.data["permission_id"] == "perm-2"
                        && f.data["outcome"] == "confirmed"
                })
        },
    );

    let perm_responses = fx.mock_state()["permission_responses"]
        .as_array()
        .unwrap()
        .clone();
    assert_eq!(perm_responses.len(), 2);
    assert_eq!(perm_responses[1]["optionId"], "opt-reject-once");

    // Turn 3: mock records the permission reply and exits immediately before emitting any tool
    // progress or PromptResult -> HTTP returns 200 with outcome == "outcome_unknown" and a
    // non-empty detail string (never falsely claiming "confirmed"), and WS broadcasts
    // acp.permission_resolved with outcome == "outcome_unknown".
    fx.update_control(json!({
        "session_id": session_uuid,
        "prompt_mode": "permission",
        "exit_on_permission_reply": true,
    }));
    check(
        fx.owner_request(
            "POST",
            &format!("{SESSIONS}/{hosted_id}/prompt"),
            Some(json!({"prompt": "Run tool with dropped permission confirmation"})),
        ),
        200,
    );
    wait_until(Duration::from_secs(5), "perm-3 arrives", || {
        let p = check(
            fx.owner_request("GET", &format!("{SESSIONS}/{hosted_id}/permissions"), None),
            200,
        );
        p["permissions"]
            .as_array()
            .unwrap()
            .iter()
            .any(|item| item["request"]["request_id"] == "perm-3")
    });

    let unknown = check(
        fx.owner_request(
            "POST",
            &format!("{SESSIONS}/{hosted_id}/permissions/perm-3/respond"),
            Some(json!({"decision": "allow_once"})),
        ),
        200,
    );
    assert_eq!(unknown["session_id"], hosted_id);
    assert_eq!(unknown["permission_id"], "perm-3");
    assert_eq!(unknown["outcome"], "outcome_unknown");
    assert!(
        unknown["detail"]
            .as_str()
            .is_some_and(|detail| !detail.trim().is_empty()),
        "outcome_unknown response must include non-empty detail: {unknown}"
    );

    drain_ws_events(&mut ws_rx, &mut ws_events);
    assert!(
        ws_events.iter().any(|f| {
            f.channel == ACP_WS_CHANNEL
                && f.event == ACP_EVENT_PERMISSION_RESOLVED
                && f.data["session_id"] == hosted_id
                && f.data["permission_id"] == "perm-3"
                && f.data["outcome"] == "outcome_unknown"
        }),
        "expected acp.permission_resolved(outcome_unknown) WS frame for perm-3: {ws_events:?}"
    );

    let perm_responses = fx.mock_state()["permission_responses"]
        .as_array()
        .unwrap()
        .clone();
    assert_eq!(perm_responses.len(), 3);
    assert_eq!(perm_responses[2]["id"], "perm-3");
    assert_eq!(perm_responses[2]["optionId"], "opt-allow-once");

    // Wait for the background turn-3 delivery thread to finish settling on EOF before dropping
    // the fixture.
    wait_until(
        Duration::from_secs(5),
        "turn 3 settles as unconfirmed after EOF",
        || {
            let q = check(
                fx.owner_request("GET", &format!("{SESSIONS}/{hosted_id}/queue"), None),
                200,
            );
            q["in_flight_unconfirmed"] == true
        },
    );
}

// ===========================================================================
// Scenario 4: Concurrent Operator + Wire Inputs in Single Durable FIFO +
//             Premature end_turn Active-Tool Guard
// ===========================================================================

#[test]
fn acp_qualification_single_fifo_operator_wire_and_active_tool_guard() {
    let session_uuid = "44444444-4444-4444-8444-444444444444";
    let fx = QualificationFixture::new(json!({
        "session_id": session_uuid,
        "prompt_mode": "premature_end_turn_then_normal",
        "release_tool_1": false,
    }));

    fx.set_acp_opt_in(true);
    let hosted_id = fx.spin_up_acp_ok("qual-fifo");

    // Verify published route is strictly VendorRoute::HubManaged (NEVER VendorRoute::Agy/agentapi).
    let routes = RouteTable::read_writer_file(&fx.routes_path())
        .unwrap()
        .expect("saved route table");
    let route = routes
        .get("qual-fifo")
        .expect("qual-fifo route")
        .route
        .clone();
    assert!(
        matches!(
            route,
            VendorRoute::HubManaged {
                session_protocol: SessionProtocolKind::AcpV1Stdio,
                ref native_session_id,
                ..
            } if native_session_id == session_uuid
        ),
        "expected HubManaged ACP route (zero agentapi), got {route:?}"
    );

    // Start turn 1: mock starts tool-1 (in_progress) and sends premature end_turn while tool-1
    // remains in_progress. Wait until turn 1 settles from queue while session remains Busy!
    check(
        fx.owner_request(
            "POST",
            &format!("{SESSIONS}/{hosted_id}/prompt"),
            Some(json!({"prompt": "Turn 1 premature end_turn"})),
        ),
        200,
    );
    wait_until(
        Duration::from_secs(5),
        "turn 1 premature end_turn settles while tool-1 keeps session busy",
        || {
            let q = check(
                fx.owner_request("GET", &format!("{SESSIONS}/{hosted_id}/queue"), None),
                200,
            );
            fx.mock_state()["prompt_count"] == 1
                && q["queue"].as_array().unwrap().is_empty()
                && q["is_busy"] == true
        },
    );

    // While tool-1 is STILL in_progress, concurrently submit BOTH an Operator prompt AND a Wire
    // push through real fl_wire::dispatcher -> Hub WireIngress UDS (zero agentapi calls!).
    let wire_msg = fl_core::mem::MemStore::default()
        .send_wire(SendWireArgs {
            id: None,
            sender_id: None,
            sender_name: "qual-peer".into(),
            sender_host: None,
            to: WireAddress::AgentName("qual-fifo".into()),
            kind: MessageKind::Mail,
            urgency: MessageUrgency::Normal,
            durable: false,
            subject: "FIFO qualification".into(),
            body: "Wire follow-up payload".into(),
            reply_to: None,
            thread_id: None,
            deadline_at: None,
            at: At::from_unix_millis(1_700_000_000_000),
        })
        .unwrap()
        .0;
    let wire_msg_id = wire_msg.id.to_string();

    let barrier = Arc::new(Barrier::new(2));
    let op_barrier = Arc::clone(&barrier);
    let op_state = fx.state().clone();
    let op_path = format!("{SESSIONS}/{hosted_id}/prompt");
    let op_task = std::thread::spawn(move || {
        op_barrier.wait();
        let req = HttpRequest::new("POST", &op_path)
            .with_header("Authorization", format!("Bearer {OWNER_TOKEN}"))
            .with_json_body(&json!({"prompt": "Operator follow-up payload"}));
        check(handle_http_request(&op_state, &req), 200)
    });
    let wire_task = std::thread::spawn(move || {
        barrier.wait();
        let status = dispatch_to_route_with_status(&route, &wire_msg).unwrap();
        assert_eq!(status, DeliveryStatus::Delivered);
    });
    let op_resp = op_task.join().unwrap();
    wire_task.join().unwrap();
    assert_eq!(op_resp["status"], "queued");

    // Verify BOTH landed in ONE single durable FIFO and NEITHER dispatches while tool-1 is active!
    let queue_path = format!("{SESSIONS}/{hosted_id}/queue");
    let queued = check(fx.owner_request("GET", &queue_path, None), 200);
    let items = queued["queue"].as_array().unwrap();
    assert_eq!(items.len(), 2, "expected 2 items in shared FIFO: {items:?}");
    assert_eq!(queued["is_busy"], true);
    assert_eq!(
        items.iter().filter(|i| i["source"] == "operator").count(),
        1
    );
    let wire_item = items
        .iter()
        .find(|i| i["source"] == "wire")
        .expect("wire item in shared FIFO");
    assert_eq!(wire_item["wire_message_id"], wire_msg_id);
    let expected_order: Vec<String> = items
        .iter()
        .map(|i| i["effective_body"].as_str().unwrap().to_owned())
        .collect();

    // Explicitly pump drains while tool-1 is still in_progress: neither item 2 nor 3 may run!
    for _ in 0..3 {
        drain_ready_session_queues(fx.state());
        std::thread::sleep(Duration::from_millis(50));
    }
    assert_eq!(
        fx.mock_state()["prompt_count"],
        1,
        "premature end_turn active-tool guard must block turn 2 while tool-1 is in_progress"
    );
    let still_queued = check(fx.owner_request("GET", &queue_path, None), 200);
    assert_eq!(still_queued["queue"].as_array().unwrap().len(), 2);

    // Release tool-1 (completed) -> FIFO drains strictly in exact arrival order, one at a time.
    fx.update_control(json!({
        "session_id": session_uuid,
        "prompt_mode": "premature_end_turn_then_normal",
        "release_tool_1": true,
    }));

    wait_until(
        Duration::from_secs(5),
        "FIFO drains items 2 and 3 strictly in arrival order after tool-1 completes",
        || {
            drain_ready_session_queues(fx.state());
            let q = check(fx.owner_request("GET", &queue_path, None), 200);
            fx.mock_state()["prompt_count"] == 3 && q["queue"].as_array().unwrap().is_empty()
        },
    );

    let final_mock = fx.mock_state();
    assert_eq!(final_mock["max_concurrent_prompts"], 1);
    let dispatched: Vec<String> = final_mock["prompts"]
        .as_array()
        .unwrap()
        .iter()
        .skip(1)
        .map(|p| p["text"].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(dispatched, expected_order);
}

// ===========================================================================
// Scenario 5: Explicit Interruption Separate from FIFO
// ===========================================================================

#[test]
fn acp_qualification_explicit_interrupt_separate_from_fifo() {
    let session_uuid = "55555555-5555-4555-8555-555555555555";
    let fx = QualificationFixture::new(json!({
        "session_id": session_uuid,
        "prompt_mode": "hold_until_cancel",
    }));

    fx.set_acp_opt_in(true);
    let hosted_id = fx.spin_up_acp_ok("qual-interrupt");
    let prompt_path = format!("{SESSIONS}/{hosted_id}/prompt");
    let queue_path = format!("{SESSIONS}/{hosted_id}/queue");
    let config_path = format!("{SESSIONS}/{hosted_id}/acp/config");

    // Start turn 1 and wait until AcpSession has causally observed messageId == "msg-cancel-1"
    // (proven by the follow-up usage_update marker arriving in order on stdout).
    check(
        fx.owner_request(
            "POST",
            &prompt_path,
            Some(json!({"prompt": "Turn 1 held for cancel"})),
        ),
        200,
    );
    wait_until(
        Duration::from_secs(5),
        "turn 1 active with observed_turn_id latched",
        || {
            let cfg = check(fx.owner_request("GET", &config_path, None), 200);
            cfg["usage"]["used_tokens"] == 100
        },
    );

    // Enqueue turn 2 behind active turn 1 in the durable FIFO.
    check(
        fx.owner_request(
            "POST",
            &prompt_path,
            Some(json!({"prompt": "Turn 2 queued behind cancel"})),
        ),
        200,
    );
    let before_cancel = check(fx.owner_request("GET", &queue_path, None), 200);
    assert_eq!(before_cancel["queue"].as_array().unwrap().len(), 2);
    assert_eq!(before_cancel["queue"][0]["delivery_state"], "sending");
    assert_eq!(before_cancel["queue"][1]["delivery_state"], "pending");

    // Issue Owner interrupt -> immediately sends session/cancel for turn 1 WITHOUT dispatching turn 2.
    let interrupted = check(
        fx.owner_request("POST", &format!("{SESSIONS}/{hosted_id}/interrupt"), None),
        200,
    );
    assert_eq!(interrupted["interrupted"], true);
    assert_eq!(interrupted["method"], "acp");
    assert_eq!(interrupted["turn_id"], "msg-cancel-1");

    let mock_mid = fx.mock_state();
    assert_eq!(mock_mid["cancel_count"], 1);
    assert_eq!(mock_mid["cancel_before_prompt_2"], true);

    // Drain queued turn 2 after turn 1 cancels cleanly.
    wait_until(
        Duration::from_secs(5),
        "turn 2 drains after turn 1 cancellation",
        || {
            drain_ready_session_queues(fx.state());
            let q = check(fx.owner_request("GET", &queue_path, None), 200);
            fx.mock_state()["prompt_count"] == 2 && q["queue"].as_array().unwrap().is_empty()
        },
    );

    let final_mock = fx.mock_state();
    assert_eq!(final_mock["prompts"][0]["text"], "Turn 1 held for cancel");
    assert_eq!(
        final_mock["prompts"][1]["text"],
        "Turn 2 queued behind cancel"
    );
}

// ===========================================================================
// Scenario 6: Lost Replies & Exact-Session Reconciliation without Blind Retry
// ===========================================================================

#[test]
fn acp_qualification_lost_reply_reconcile_no_blind_retry() {
    let corr_uuid = "66666666-6666-4666-8666-666666666661";
    let inconc_uuid = "66666666-6666-4666-8666-666666666662";

    let fx_corr = QualificationFixture::new(json!({
        "session_id": corr_uuid,
        "prompt_mode": "eof_lost_reply_with_correlation",
        "drop_now": false,
    }));
    let fx_inconc = QualificationFixture::new(json!({
        "session_id": inconc_uuid,
        "prompt_mode": "eof_lost_reply_inconclusive",
        "drop_now": false,
    }));

    fx_corr.set_acp_opt_in(true);
    fx_inconc.set_acp_opt_in(true);
    let corr_id = fx_corr.spin_up_acp_ok("qual-lost-corr");
    let inconc_id = fx_inconc.spin_up_acp_ok("qual-lost-inconc");

    // Start turn 1 on BOTH sessions and wait until mock records turn 1 arrival.
    for (fx, id) in [(&fx_corr, &corr_id), (&fx_inconc, &inconc_id)] {
        check(
            fx.owner_request(
                "POST",
                &format!("{SESSIONS}/{id}/prompt"),
                Some(json!({"prompt": "Turn 1 lost reply"})),
            ),
            200,
        );
    }
    wait_until(Duration::from_secs(5), "both mocks received turn 1", || {
        fx_corr.mock_state()["turn1_received"] == true
            && fx_inconc.mock_state()["turn1_received"] == true
    });

    // Enqueue turn 2 behind turn 1 on BOTH sessions while turn 1 is still in flight.
    for (fx, id) in [(&fx_corr, &corr_id), (&fx_inconc, &inconc_id)] {
        check(
            fx.owner_request(
                "POST",
                &format!("{SESSIONS}/{id}/prompt"),
                Some(json!({"prompt": "Turn 2 fenced behind unconfirmed"})),
            ),
            200,
        );
    }

    // Trigger abrupt stdout EOF (lost reply without PromptResult) on BOTH sessions.
    fx_corr.update_control(json!({
        "session_id": corr_uuid,
        "prompt_mode": "eof_lost_reply_with_correlation",
        "drop_now": true,
    }));
    fx_inconc.update_control(json!({
        "session_id": inconc_uuid,
        "prompt_mode": "eof_lost_reply_inconclusive",
        "drop_now": true,
    }));

    // Verify BOTH sessions transition turn 1 to Unconfirmed and fence turn 2!
    for (fx, id, label) in [
        (&fx_corr, &corr_id, "correlated session unconfirmed"),
        (&fx_inconc, &inconc_id, "inconclusive session unconfirmed"),
    ] {
        wait_until(Duration::from_secs(5), label, || {
            let q = check(
                fx.owner_request("GET", &format!("{SESSIONS}/{id}/queue"), None),
                200,
            );
            q["in_flight_unconfirmed"] == true
                && q["queue"].as_array().unwrap().len() == 2
                && q["queue"][0]["delivery_state"] == "unconfirmed"
                && q["queue"][1]["delivery_state"] == "pending"
        });

        // Pumping drains immediately MUST NOT dispatch turn 2 and MUST NOT blindly retry turn 1!
        drain_ready_session_queues(fx.state());
        assert_eq!(fx.mock_state()["prompt_count"], 1);
    }

    // Wait past the real 5s RECONCILE_INTERVAL so Hub invokes real StdioReconcileReplayLoader
    // (`initialize` + read-only `session/load`, NEVER `session/prompt` or `session/new`).
    std::thread::sleep(Duration::from_millis(5_250));

    // 1) Correlated replay proves turn 1 accepted via _meta.clientRequestId -> clears turn 1
    //    without EVER re-sending turn 1 (prompt_count stays 1, session_new_count stays 1).
    wait_until(
        Duration::from_secs(5),
        "correlated exact-session replay clears unconfirmed turn 1 without blind retry",
        || {
            drain_ready_session_queues(fx_corr.state());
            let q = check(
                fx_corr.owner_request("GET", &format!("{SESSIONS}/{corr_id}/queue"), None),
                200,
            );
            fx_corr.mock_state()["session_load_count"]
                .as_u64()
                .unwrap_or(0)
                >= 1
                && q["in_flight_unconfirmed"] == false
                && q["queue"].as_array().unwrap().len() == 1
                && q["queue"][0]["prompt"] == "Turn 2 fenced behind unconfirmed"
        },
    );
    let corr_mock = fx_corr.mock_state();
    assert_eq!(corr_mock["session_new_count"], 1);
    assert_eq!(corr_mock["prompt_count"], 1);
    assert_eq!(corr_mock["session_load_ids"][0], corr_uuid);

    // 2) Inconclusive replay (lacks clientRequestId & observed_turn_id; prompt text only) ->
    //    turn 1 REMAINS Unconfirmed and fenced, turn 2 is NEVER dispatched, ZERO blind retry!
    wait_until(
        Duration::from_secs(5),
        "inconclusive replay runs session/load",
        || {
            drain_ready_session_queues(fx_inconc.state());
            fx_inconc.mock_state()["session_load_completed_count"]
                .as_u64()
                .unwrap_or(0)
                >= 1
        },
    );
    // Allow the reconcile settle to complete and verify the inconclusive turn stays fenced.
    std::thread::sleep(Duration::from_millis(200));
    let inconc_q = check(
        fx_inconc.owner_request("GET", &format!("{SESSIONS}/{inconc_id}/queue"), None),
        200,
    );
    assert_eq!(inconc_q["in_flight_unconfirmed"], true);
    assert_eq!(inconc_q["queue"].as_array().unwrap().len(), 2);
    assert_eq!(inconc_q["queue"][0]["delivery_state"], "unconfirmed");
    assert_eq!(inconc_q["queue"][1]["delivery_state"], "pending");
    let inconc_mock = fx_inconc.mock_state();
    assert_eq!(inconc_mock["session_new_count"], 1);
    assert_eq!(inconc_mock["prompt_count"], 1);
    assert_eq!(inconc_mock["session_load_ids"][0], inconc_uuid);
}

// ===========================================================================
// Scenario 7: Unsupported Operations & Live Config/Usage Telemetry
// ===========================================================================

#[test]
fn acp_qualification_unsupported_ops_and_live_config_usage() {
    let session_uuid = "77777777-7777-4777-8777-777777777777";
    let fx = QualificationFixture::new(json!({
        "session_id": session_uuid,
        "prompt_mode": "usage_telemetry",
    }));

    fx.set_acp_opt_in(true);
    let hosted_id = fx.spin_up_acp_ok("qual-ctrl");
    let mut ws_rx = fx.state().subscribe();
    let mut ws_events = Vec::new();

    // 1. Unsupported operations: clear, reforge, bulk-action (clear/reforge/compact) all return
    //    409 unsupported_operation and NEVER restart or spawn a new session.
    for mode in ["clear", "reforge"] {
        let resp = check(
            fx.owner_request(
                "POST",
                &format!("{SESSIONS}/{hosted_id}/clear"),
                Some(json!({"mode": mode})),
            ),
            409,
        );
        assert_eq!(resp["code"], "unsupported_operation");
        assert_eq!(resp["operation"], "reset");
    }
    for (action, expected_op) in [
        ("clear", "reset"),
        ("reforge", "reset"),
        ("compact", "compact"),
    ] {
        let resp = check(
            fx.owner_request(
                "POST",
                &format!("{SESSIONS}/bulk-action"),
                Some(json!({"action": action})),
            ),
            409,
        );
        assert_eq!(resp["code"], "unsupported_operation");
        assert_eq!(resp["operation"], expected_op);
    }
    assert_eq!(fx.mock_state()["session_new_count"], 1);
    assert_eq!(fx.mock_state()["session_load_count"], 0);
    assert_eq!(fx.mock_state()["session_resume_count"], 0);

    // 2. GET /api/v1/sessions/:id/acp/config returns advertised model/thought_level/mode,
    //    operation_support, and nullable usage (None before any turn reports usage).
    let cfg_path = format!("{SESSIONS}/{hosted_id}/acp/config");
    let cfg = check(fx.owner_request("GET", &cfg_path, None), 200);
    assert_eq!(cfg["config"]["model"]["current_value"], "gemini-4-carbon");
    assert_eq!(cfg["config"]["thought_level"]["current_value"], "medium");
    assert_eq!(cfg["config"]["mode"]["current_value"], "default");
    assert_eq!(cfg["operation_support"]["reset"], "unsupported");
    assert_eq!(cfg["operation_support"]["compact"], "unsupported");
    assert!(cfg["usage"].is_null(), "initial usage must be null: {cfg}");

    // 3. POST /api/v1/sessions/:id/model AND POST /api/v1/sessions/:id/acp/model switch advertised
    //    model/thought_level, persist on HostedSessionRecord, and broadcast acp.config_updated;
    //    unadvertised values return 400.
    let updated_via_model = check(
        fx.owner_request(
            "POST",
            &format!("{SESSIONS}/{hosted_id}/model"),
            Some(json!({"model": "gemini-4-neon"})),
        ),
        200,
    );
    assert_eq!(
        updated_via_model["config"]["model"]["current_value"],
        "gemini-4-neon"
    );
    {
        let store = fx.state().open_store().unwrap();
        let rec = lifecycle::get_hosted_session_by_id(&*store, &hosted_id)
            .unwrap()
            .unwrap();
        assert_eq!(rec.model.as_deref(), Some("gemini-4-neon"));
    }

    let updated_via_acp_model = check(
        fx.owner_request(
            "POST",
            &format!("{SESSIONS}/{hosted_id}/acp/model"),
            Some(json!({"thinking_level": "high"})),
        ),
        200,
    );
    assert_eq!(
        updated_via_acp_model["config"]["thought_level"]["current_value"],
        "high"
    );
    {
        let store = fx.state().open_store().unwrap();
        let rec = lifecycle::get_hosted_session_by_id(&*store, &hosted_id)
            .unwrap()
            .unwrap();
        assert_eq!(rec.model.as_deref(), Some("gemini-4-neon"));
        assert_eq!(rec.thinking_level.as_deref(), Some("high"));
    }

    drain_ws_events(&mut ws_rx, &mut ws_events);
    let config_updates: Vec<_> = ws_events
        .iter()
        .filter(|f| f.channel == ACP_WS_CHANNEL && f.event == ACP_EVENT_CONFIG_UPDATED)
        .collect();
    assert!(
        config_updates.len() >= 2,
        "expected >=2 acp.config_updated broadcasts, got {config_updates:?}"
    );

    // Unadvertised model and thought_level return 400.
    let bad_model = check(
        fx.owner_request(
            "POST",
            &format!("{SESSIONS}/{hosted_id}/acp/model"),
            Some(json!({"model": "gemini-4-unadvertised"})),
        ),
        400,
    );
    assert_eq!(bad_model["code"], "unadvertised_model");
    let bad_level = check(
        fx.owner_request(
            "POST",
            &format!("{SESSIONS}/{hosted_id}/acp/model"),
            Some(json!({"thinking_level": "xhigh"})),
        ),
        400,
    );
    assert_eq!(bad_level["code"], "unadvertised_thinking_level");

    // 4. POST /api/v1/sessions/:id/acp/mode rejects escalation when confirm_escalation is
    //    omitted or false (409 escalation_confirmation_required), succeeds when Owner confirms.
    let mode_path = format!("{SESSIONS}/{hosted_id}/acp/mode");
    let omit_esc = check(
        fx.owner_request("POST", &mode_path, Some(json!({"mode": "accept-edits"}))),
        409,
    );
    assert_eq!(omit_esc["code"], "escalation_confirmation_required");
    assert_eq!(omit_esc["requires_escalation_confirmation"], true);

    let false_esc = check(
        fx.owner_request(
            "POST",
            &mode_path,
            Some(json!({"mode": "accept-edits", "confirm_escalation": false})),
        ),
        409,
    );
    assert_eq!(false_esc["code"], "escalation_confirmation_required");

    // Peer cannot escalate mode even with confirm_escalation: true.
    let peer_esc = check(
        fx.peer_request(
            "POST",
            &mode_path,
            Some(json!({"mode": "accept-edits", "confirm_escalation": true})),
        ),
        403,
    );
    assert_eq!(peer_esc["code"], "owner_required");

    // Owner escalation succeeds and broadcasts acp.config_updated.
    let owner_esc = check(
        fx.owner_request(
            "POST",
            &mode_path,
            Some(json!({"mode": "accept-edits", "confirm_escalation": true})),
        ),
        200,
    );
    assert_eq!(owner_esc["config"]["mode"]["current_value"], "accept-edits");
    drain_ws_events(&mut ws_rx, &mut ws_events);
    assert!(
        ws_events.iter().any(|f| {
            f.channel == ACP_WS_CHANNEL
                && f.event == ACP_EVENT_CONFIG_UPDATED
                && f.data["config"]["mode"]["current_value"] == "accept-edits"
        }),
        "expected acp.config_updated WS broadcast for mode escalation"
    );

    // 5. Usage telemetry preserves nullable context (None vs Some(0)) + cached_write_tokens
    //    across both live WS acp.usage_updated broadcasts and HTTP GET /acp/config.
    let prompt_path = format!("{SESSIONS}/{hosted_id}/prompt");
    let queue_path = format!("{SESSIONS}/{hosted_id}/queue");

    // Turn 1: used_tokens == None, context_window_tokens == None, cached_write_tokens == 30.
    drain_ws_events(&mut ws_rx, &mut ws_events);
    let t1_ws_start = ws_events.len();
    check(
        fx.owner_request(
            "POST",
            &prompt_path,
            Some(json!({"prompt": "Usage turn 1"})),
        ),
        200,
    );
    wait_until(Duration::from_secs(5), "usage turn 1 settles", || {
        drain_ready_session_queues(fx.state());
        fx.mock_state()["prompt_count"] == 1
            && check(fx.owner_request("GET", &queue_path, None), 200)["queue"]
                .as_array()
                .unwrap()
                .is_empty()
    });
    drain_ws_events(&mut ws_rx, &mut ws_events);
    let t1_usage_frame = ws_events[t1_ws_start..]
        .iter()
        .rev()
        .find(|f| {
            f.channel == ACP_WS_CHANNEL
                && f.event == ACP_EVENT_USAGE_UPDATED
                && f.data["session_id"] == hosted_id
        })
        .unwrap_or_else(|| {
            panic!(
                "expected acp.usage_updated WS frame after turn 1, got {:?}",
                &ws_events[t1_ws_start..]
            )
        });
    assert!(
        t1_usage_frame.data["usage"].get("used_tokens").is_none()
            || t1_usage_frame.data["usage"]["used_tokens"].is_null(),
        "turn 1 WS usage must keep unmeasured used_tokens absent/null: {}",
        t1_usage_frame.data["usage"]
    );
    assert!(
        t1_usage_frame.data["usage"]
            .get("context_window_tokens")
            .is_none()
            || t1_usage_frame.data["usage"]["context_window_tokens"].is_null(),
        "turn 1 WS usage must keep unmeasured context_window_tokens absent/null: {}",
        t1_usage_frame.data["usage"]
    );
    assert_eq!(t1_usage_frame.data["usage"]["cached_write_tokens"], 30);
    assert_eq!(t1_usage_frame.data["usage"]["total_tokens"], 165);

    let cfg_t1 = check(fx.owner_request("GET", &cfg_path, None), 200);
    assert!(
        cfg_t1["usage"].get("used_tokens").is_none() || cfg_t1["usage"]["used_tokens"].is_null(),
        "unmeasured context must remain None (not fabricated as 0): {}",
        cfg_t1["usage"]
    );
    assert!(
        cfg_t1["usage"].get("context_window_tokens").is_none()
            || cfg_t1["usage"]["context_window_tokens"].is_null(),
        "unmeasured context window must remain None: {}",
        cfg_t1["usage"]
    );
    assert_eq!(cfg_t1["usage"]["cached_write_tokens"], 30);
    assert_eq!(cfg_t1["usage"]["total_tokens"], 165);

    // Turn 2: used_tokens == Some(0) (distinct from None), context_window_tokens == 200000,
    // cached_write_tokens == 55.
    drain_ws_events(&mut ws_rx, &mut ws_events);
    let t2_ws_start = ws_events.len();
    check(
        fx.owner_request(
            "POST",
            &prompt_path,
            Some(json!({"prompt": "Usage turn 2"})),
        ),
        200,
    );
    wait_until(Duration::from_secs(5), "usage turn 2 settles", || {
        drain_ready_session_queues(fx.state());
        fx.mock_state()["prompt_count"] == 2
            && check(fx.owner_request("GET", &queue_path, None), 200)["queue"]
                .as_array()
                .unwrap()
                .is_empty()
    });
    drain_ws_events(&mut ws_rx, &mut ws_events);
    let t2_usage_frame = ws_events[t2_ws_start..]
        .iter()
        .rev()
        .find(|f| {
            f.channel == ACP_WS_CHANNEL
                && f.event == ACP_EVENT_USAGE_UPDATED
                && f.data["session_id"] == hosted_id
        })
        .unwrap_or_else(|| {
            panic!(
                "expected acp.usage_updated WS frame after turn 2, got {:?}",
                &ws_events[t2_ws_start..]
            )
        });
    assert_eq!(t2_usage_frame.data["usage"]["used_tokens"], 0);
    assert_eq!(
        t2_usage_frame.data["usage"]["context_window_tokens"],
        200_000
    );
    assert_eq!(t2_usage_frame.data["usage"]["cached_write_tokens"], 55);
    assert_eq!(t2_usage_frame.data["usage"]["thought_tokens"], 15);
    assert_eq!(t2_usage_frame.data["usage"]["total_tokens"], 280);

    let cfg_t2 = check(fx.owner_request("GET", &cfg_path, None), 200);
    assert_eq!(cfg_t2["usage"]["used_tokens"], 0);
    assert_eq!(cfg_t2["usage"]["context_window_tokens"], 200_000);
    assert_eq!(cfg_t2["usage"]["cached_write_tokens"], 55);
    assert_eq!(cfg_t2["usage"]["thought_tokens"], 15);
    assert_eq!(cfg_t2["usage"]["total_tokens"], 280);
}
