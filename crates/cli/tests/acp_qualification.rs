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
#[cfg(target_os = "linux")]
use std::io::{BufRead, BufReader};
use std::net::TcpListener;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::process::Command;
#[cfg(target_os = "linux")]
use std::process::{Child, ChildStdout, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Barrier, LazyLock, Mutex, Once, Weak};
use std::time::{Duration, Instant};

use fl_core::agent::{AgentRole, RegisterAgentArgs};
use fl_core::ferrowire::{DeliveryStatus, MessageKind, MessageUrgency, SendWireArgs, WireAddress};
use fl_core::store::{AgentRegistry, MessageStore};
use fl_core::vendor_adapter::{
    ActiveInterruptTarget, Adapter, InteractiveLaunchRequest, InteractiveOperationSupport,
    InteractiveResumeRequest, InteractiveSessionDriver, InteractiveSessionFactory,
    InteractiveSessionProtocol, InteractiveSessionRegistry, VendorAdapterError,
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
use fl_wire::runtime_context::{VendorHomeScope, pin_vendor_home};
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::sync::broadcast;

// Libtest runs dependency code without propagating cfg(test). Turn on fl-host-proto's host
// isolation guard before any test runs so HostEndpoint::discover() always fails closed for any
// unregistered ambient or external FL_HOST_SOCK.
#[cfg(any(target_os = "linux", target_os = "android", target_vendor = "apple"))]
mod isolate_host_before_tests {
    extern "C" fn enable() {
        fl_host_proto::enable_hub_test_isolation();
    }

    #[used]
    #[cfg_attr(
        target_vendor = "apple",
        unsafe(link_section = "__DATA,__mod_init_func")
    )]
    #[cfg_attr(
        all(unix, not(target_vendor = "apple")),
        unsafe(link_section = ".init_array")
    )]
    static INITIALIZE: extern "C" fn() = enable;
}

const OWNER_TOKEN: &str = "qual-owner-token";
const PEER_TOKEN: &str = "qual-peer-token";
const ANTIGRAVITY_VENDOR: &str = "antigravity";

const SETTINGS: &str = "/api/v1/settings";
const SESSIONS: &str = "/api/v1/sessions";
const SPIN_UP: &str = "/api/v1/sessions/spin-up";
const VENDORS: &str = "/api/v1/vendors";
const RUNTIMES_PROBE: &str = "/api/v1/runtimes/probe";

static GLOBAL_ADAPTERS_INIT: Once = Once::new();
static BINARY_OVERRIDES: LazyLock<Mutex<HashMap<PathBuf, PathBuf>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));
static LAUNCHED_DRIVERS: LazyLock<Mutex<HashMap<PathBuf, Weak<dyn InteractiveSessionDriver>>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

/// Thin 20-line wrapper around the real `AntigravityInteractiveSessionFactory` that injects a
/// per-test executable mock `agy acp` script path keyed by canonical `request.cwd`.
#[derive(Debug)]
struct BinaryOverrideFactory {
    inner: Arc<dyn InteractiveSessionFactory>,
}

impl BinaryOverrideFactory {
    fn canonical_key(cwd: &Path) -> PathBuf {
        cwd.canonicalize().unwrap_or_else(|_| cwd.to_path_buf())
    }

    fn lookup(cwd: &Path) -> Option<PathBuf> {
        let key = Self::canonical_key(cwd);
        BINARY_OVERRIDES.lock().unwrap().get(&key).cloned()
    }

    fn record_driver(cwd: &Path, driver: &Arc<dyn InteractiveSessionDriver>) {
        let key = Self::canonical_key(cwd);
        LAUNCHED_DRIVERS
            .lock()
            .unwrap()
            .insert(key, Arc::downgrade(driver));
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
        let driver = self.inner.launch(&patched, timeout)?;
        Self::record_driver(&request.cwd, &driver);
        Ok(driver)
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
        let driver = self.inner.resume(&patched, timeout)?;
        Self::record_driver(&request.cwd, &driver);
        Ok(driver)
    }

    fn operation_support(&self) -> InteractiveOperationSupport {
        self.inner.operation_support()
    }
}

fn ensure_global_adapters_installed() {
    GLOBAL_ADAPTERS_INIT.call_once(|| {
        fl_host_proto::enable_hub_test_isolation();
        fl_hub::lifecycle::set_global_vendor_version_adapters(
            fl_vendor_adapters::default_vendor_version_registry(),
        );
        fl_hub::set_global_catalog_adapters(fl_vendor_adapters::default_catalog_registry());
        fl_hub::lifecycle::set_global_vendor_host_adapters(
            fl_vendor_adapters::default_vendor_host_adapter_registry(),
        );
        let base = fl_vendor_adapters::default_interactive_session_registry();
        let wrapped = InteractiveSessionRegistry::new();
        for vendor in base.vendors_for(InteractiveSessionProtocol::AcpV1Stdio) {
            let inner = base
                .lookup(&vendor, InteractiveSessionProtocol::AcpV1Stdio)
                .expect("enumerated ACP factory");
            wrapped.register(
                InteractiveSessionProtocol::AcpV1Stdio,
                Arc::new(BinaryOverrideFactory { inner }),
            );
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
        "permission_reply_received": False,
        "turn_stop_reasons": [],
        "replay_updates": [],
        "turn1_received": False,
        "split_prefix_sent": False,
        "eof_turn_received": False,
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
    split_prefix_closing = None
    issued_tool_first_perm_ids = set()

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
                    st["permission_reply_received"] = True

                mutate_state(_rec_perm)
                if pending_perm.get("tool_first"):
                    prompt_rpc_id = pending_perm["prompt_rpc_id"]
                    turn_num = pending_perm["turn_num"]
                    marker_path = pending_perm.get("marker_path")
                    cancel_received = pending_perm.get("cancel_received", False)
                    if outcome.get("outcome") == "cancelled":
                        if not cancel_received:
                            mutate_state(
                                lambda st: st.setdefault("protocol_violations", []).append(
                                    f"permission_cancelled_without_session_cancel:{resp_id}"
                                )
                            )
                            continue
                        pending_perm = None
                        finish_active_prompt_counter()
                        mutate_state(
                            lambda st: st.setdefault("turn_stop_reasons", []).append(
                                {"turn_num": turn_num, "stopReason": "cancelled"}
                            )
                        )
                        send_result(prompt_rpc_id, {"stopReason": "cancelled"})
                    else:
                        pending_perm = None
                        if option_id in ("opt-allow-once", "opt-allow-always") and marker_path:
                            with open(marker_path, "w", encoding="utf-8") as mfh:
                                mfh.write(f"approved:{resp_id}\n")
                        finish_active_prompt_counter()
                        mutate_state(
                            lambda st: st.setdefault("turn_stop_reasons", []).append(
                                {"turn_num": turn_num, "stopReason": "end_turn"}
                            )
                        )
                        send_result(prompt_rpc_id, {"stopReason": "end_turn"})
                    continue
                if read_control().get("exit_on_permission_reply"):
                    with stdout_lock:
                        sys.stdout.flush()
                    os._exit(0)
                if read_control().get("hold_permission_reply"):
                    hold_deadline = time.monotonic() + 30.0
                    while (
                        time.monotonic() < hold_deadline
                        and os.path.exists(CONTROL_PATH)
                        and not read_control().get("release_permission_reply")
                    ):
                        time.sleep(0.015)
                sid = pending_perm["session_id"]
                tc_id = pending_perm["tool_call_id"]
                prompt_rpc_id = pending_perm["prompt_rpc_id"]
                turn_num = pending_perm["turn_num"]
                pending_perm = None

                reply_stop_reason = read_control().get("permission_reply_stop_reason")
                if reply_stop_reason:
                    finish_active_prompt_counter()
                    send_result(prompt_rpc_id, {"stopReason": reply_stop_reason})
                    continue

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
            elif resp_id in issued_tool_first_perm_ids:
                outcome = msg.get("result", {}).get("outcome", {})
                option_id = outcome.get("optionId")

                def _rec_dup_perm(st):
                    st["permission_responses"].append(
                        {"id": resp_id, "optionId": option_id, "outcome": outcome}
                    )

                mutate_state(_rec_dup_perm)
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
            if ctrl.get("fail_load_not_found") or ctrl.get("fail_resume_not_found"):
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
            if pending_perm is not None and pending_perm.get("tool_first"):
                # Wait for the paired permission cancellation JSON-RPC response written in the
                # same client write batch before completing the cancelled prompt RPC.
                pending_perm["cancel_received"] = True
            elif pending_perm is not None and read_control().get("cancel_permission"):
                held_rpc = pending_perm["prompt_rpc_id"]
                pending_perm = None
                finish_active_prompt_counter()
                send_result(held_rpc, {"stopReason": "cancelled"})
            if held_cancel_prompt is not None:
                held_rpc = held_cancel_prompt["rpc_id"]
                held_turn_num = held_cancel_prompt.get("turn_num")
                held_cancel_prompt = None
                finish_active_prompt_counter()
                if held_turn_num is not None:
                    mutate_state(
                        lambda st: st.setdefault("turn_stop_reasons", []).append(
                            {"turn_num": held_turn_num, "stopReason": "cancelled"}
                        )
                    )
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

            if mode == "hold_before_first_chunk" and turn_num == 1:
                # Hold BEFORE emitting any user/agent/thought chunk or messageId.
                held_cancel_prompt = {
                    "rpc_id": rpc_id,
                    "session_id": sid,
                    "turn_num": turn_num,
                }
                continue

            if mode == "tool_first_permission":
                # Emit session/request_permission directly with ZERO text/thought/user chunks
                # and NO messageId (except optional untagged private thought when requested by
                # transcript qualification tests). Write marker_path ONLY if explicitly approved.
                perm_id = f"perm-tf-{turn_num}"
                tc_id = f"tc-tf-{turn_num}"
                marker_path = ctrl.get("tool_marker_path")
                issued_tool_first_perm_ids.add(perm_id)
                pending_perm = {
                    "perm_id": perm_id,
                    "prompt_rpc_id": rpc_id,
                    "tool_call_id": tc_id,
                    "session_id": sid,
                    "turn_num": turn_num,
                    "tool_first": True,
                    "marker_path": marker_path,
                    "cancel_received": False,
                }
                if ctrl.get("emit_thought_before_tool_first"):
                    send_update(
                        sid,
                        {
                            "sessionUpdate": "agent_thought_chunk",
                            "content": {"type": "text", "text": "SECRET_TOOL_THOUGHT"},
                        },
                    )
                send_json(
                    {
                        "jsonrpc": "2.0",
                        "id": perm_id,
                        "method": "session/request_permission",
                        "params": {
                            "sessionId": sid,
                            "toolCall": {
                                "toolCallId": tc_id,
                                "title": "Run tool-first qualification action",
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

            if mode == "stream_held_with_thought" and turn_num == 1:
                user_replay = {
                    "update": {
                        "sessionUpdate": "user_message_chunk",
                        "messageId": "msg-stream-1",
                        "content": {"type": "text", "text": prompt_text},
                    },
                    "_meta": {"clientRequestId": client_req_id} if client_req_id else None,
                }
                thought_1 = {
                    "update": {
                        "sessionUpdate": "agent_thought_chunk",
                        "content": {"type": "text", "text": "PRIVATE_REASONING_T1"},
                    },
                }
                part_1 = {
                    "update": {
                        "sessionUpdate": "agent_message_chunk",
                        "messageId": "msg-stream-reply-1",
                        "content": {"type": "text", "text": "part-1 "},
                    },
                }
                thought_2 = {
                    "update": {
                        "sessionUpdate": "agent_thought_chunk",
                        "content": {"type": "text", "text": "PRIVATE_REASONING_T1_FINAL"},
                    },
                }
                part_2 = {
                    "update": {
                        "sessionUpdate": "agent_message_chunk",
                        "messageId": "msg-stream-reply-1",
                        "content": {"type": "text", "text": "part-2"},
                    },
                }

                def _rec_stream_replay(st):
                    st["replay_updates"] = [
                        user_replay,
                        thought_1,
                        part_1,
                        thought_2,
                        part_2,
                    ]

                mutate_state(_rec_stream_replay)
                send_update(sid, user_replay["update"], user_replay["_meta"])
                send_update(sid, thought_1["update"])
                send_update(sid, part_1["update"])
                send_update(
                    sid,
                    {
                        "sessionUpdate": "usage_update",
                        "used": 1234,
                        "size": 200000,
                    },
                )

                def _finish_stream(session_id_val, prompt_rpc_id_val):
                    deadline = time.monotonic() + 30.0
                    while time.monotonic() < deadline and os.path.exists(CONTROL_PATH):
                        if read_control().get("release_stream_turn_1"):
                            send_update(session_id_val, thought_2["update"])
                            send_update(session_id_val, part_2["update"])
                            finish_active_prompt_counter()
                            send_result(prompt_rpc_id_val, {"stopReason": "end_turn"})
                            return
                        time.sleep(0.015)

                threading.Thread(
                    target=_finish_stream, args=(sid, rpc_id), daemon=True
                ).start()
                continue

            if mode == "split_old_coalesced_fresh":
                if turn_num == 1:
                    m1_part1_update = {
                        "sessionUpdate": "agent_message_chunk",
                        "messageId": "M1",
                        "content": {"type": "text", "text": "old-a "},
                    }
                    m1_part2_update = {
                        "sessionUpdate": "agent_message_chunk",
                        "messageId": "M1",
                        "content": {"type": "text", "text": "old-b"},
                    }
                    send_update(sid, m1_part1_update)
                    finish_active_prompt_counter()
                    send_result(rpc_id, {"stopReason": "end_turn"})

                    m1_part2_line = json.dumps(
                        {
                            "jsonrpc": "2.0",
                            "method": "session/update",
                            "params": {"sessionId": sid, "update": m1_part2_update},
                        },
                        separators=(",", ":"),
                    )
                    prefix_bytes = m1_part2_line[:-1].encode("utf-8")
                    split_prefix_closing = m1_part2_line[-1:] + "\n"
                    with stdout_lock:
                        sys.stdout.flush()
                        os.write(sys.stdout.fileno(), prefix_bytes)

                    def _rec_split_t1(st):
                        st["replay_updates"] = [
                            {
                                "update": {
                                    "sessionUpdate": "user_message_chunk",
                                    "content": {"type": "text", "text": prompt_text},
                                }
                            },
                            {"update": m1_part1_update},
                            {
                                "update": {
                                    "sessionUpdate": "agent_thought_chunk",
                                    "content": {"type": "text", "text": "REPLAY_SECRET_SPLIT"},
                                }
                            },
                            {"update": m1_part2_update},
                        ]
                        st["split_prefix_sent"] = True

                    mutate_state(_rec_split_t1)
                    continue

                if turn_num == 2:
                    m2_update = {
                        "sessionUpdate": "agent_message_chunk",
                        "messageId": "M2",
                        "content": {"type": "text", "text": "fresh-reply"},
                    }
                    m2_line = json.dumps(
                        {
                            "jsonrpc": "2.0",
                            "method": "session/update",
                            "params": {"sessionId": sid, "update": m2_update},
                        },
                        separators=(",", ":"),
                    )
                    coalesced = ((split_prefix_closing or "") + m2_line + "\n").encode("utf-8")
                    split_prefix_closing = None
                    with stdout_lock:
                        sys.stdout.flush()
                        os.write(sys.stdout.fileno(), coalesced)

                    def _rec_split_t2(st):
                        st["replay_updates"].extend(
                            [
                                {
                                    "update": {
                                        "sessionUpdate": "user_message_chunk",
                                        "content": {"type": "text", "text": prompt_text},
                                    }
                                },
                                {"update": m2_update},
                            ]
                        )

                    mutate_state(_rec_split_t2)
                    finish_active_prompt_counter()
                    send_result(rpc_id, {"stopReason": "end_turn"})
                    continue

            if mode == "eof_inconclusive_any":
                def _rec_eof_any(st):
                    st["replay_updates"] = [
                        {
                            "update": {
                                "sessionUpdate": "user_message_chunk",
                                "content": {"type": "text", "text": prompt_text},
                            }
                        },
                        {
                            "update": {
                                "sessionUpdate": "agent_message_chunk",
                                "messageId": f"msg-eof-replay-{turn_num}",
                                "content": {
                                    "type": "text",
                                    "text": "Visible replay text after EOF",
                                },
                            }
                        },
                    ]
                    st["eof_turn_received"] = True

                mutate_state(_rec_eof_any)

                def _watch_drop_any():
                    deadline = time.monotonic() + 30.0
                    while time.monotonic() < deadline and os.path.exists(CONTROL_PATH):
                        if read_control().get("drop_now"):
                            with stdout_lock:
                                sys.stdout.flush()
                            os._exit(0)
                        time.sleep(0.015)

                threading.Thread(target=_watch_drop_any, daemon=True).start()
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
            mutate_state(
                lambda st: st.setdefault("turn_stop_reasons", []).append(
                    {"turn_num": turn_num, "stopReason": "end_turn"}
                )
            )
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
    _vendor_home: VendorHomeScope,
    _home: TempDir,
}

impl QualificationFixture {
    fn new(initial_control: Value) -> Self {
        ensure_global_adapters_installed();

        let home = tempfile::tempdir().unwrap();
        fs::set_permissions(home.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let cwd = home.path().canonicalize().unwrap();
        let vendor_home = pin_vendor_home(&cwd);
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
            isolate_lifecycle_runtime: true,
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
            _vendor_home: vendor_home,
            _home: home,
        }
    }

    fn state(&self) -> &HubState {
        self.state.as_ref().expect("HubState is active")
    }

    fn driver(&self) -> Arc<dyn InteractiveSessionDriver> {
        LAUNCHED_DRIVERS
            .lock()
            .unwrap()
            .get(&self.cwd)
            .and_then(Weak::upgrade)
            .expect("live ACP driver recorded for fixture")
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
                "permission_reply_received": false,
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

    fn permission_is_pending(&self, hosted_id: &str, perm_id: &str) -> bool {
        let perms = check(
            self.owner_request("GET", &format!("{SESSIONS}/{hosted_id}/permissions"), None),
            200,
        );
        perms["permissions"]
            .as_array()
            .unwrap()
            .iter()
            .any(|item| item["request"]["request_id"] == perm_id)
    }

    /// Execute a permission response deterministically in S6 (`WPER`):
    /// hold the mock after it receives `W` until `GET /permissions` proves `acp-client` completed
    /// `publish_after_full_line()` (`P`) and `after_write()` promoted `perm_id` out of
    /// `tracked_permissions`, then release the mock and join the worker thread.
    fn respond_permission_held_until_published(
        &self,
        session_uuid: &str,
        hosted_id: &str,
        perm_id: &str,
        decision: &str,
        expected_responses: usize,
    ) -> Value {
        self.update_control(json!({
            "session_id": session_uuid,
            "prompt_mode": "permission",
            "hold_permission_reply": true,
            "release_permission_reply": false,
        }));

        let release_control = json!({
            "session_id": session_uuid,
            "prompt_mode": "permission",
            "hold_permission_reply": true,
            "release_permission_reply": true,
        });

        let respond_state = self.state().clone();
        let respond_path = format!("{SESSIONS}/{hosted_id}/permissions/{perm_id}/respond");
        let decision_owned = decision.to_owned();
        let mut release_guard = ReleasePermissionOnDrop::new(
            self,
            release_control.clone(),
            std::thread::spawn(move || {
                let req = HttpRequest::new("POST", &respond_path)
                    .with_header("Authorization", format!("Bearer {OWNER_TOKEN}"))
                    .with_json_body(&json!({"decision": decision_owned}));
                handle_http_request(&respond_state, &req)
            }),
        );

        wait_until(
            Duration::from_secs(5),
            &format!(
                "mock receives {perm_id} reply and acp-client completes post-publish promotion"
            ),
            || {
                let mock_received = self.mock_state()["permission_responses"]
                    .as_array()
                    .is_some_and(|arr| arr.len() >= expected_responses);
                mock_received && !self.permission_is_pending(hosted_id, perm_id)
            },
        );

        self.update_control(release_control);
        check(release_guard.join(), 200)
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
        LAUNCHED_DRIVERS.lock().unwrap().remove(&self.cwd);
    }
}

/// Drop guard that always releases a held mock permission reply and joins the background
/// permission-respond thread before [`QualificationFixture`] drops its `TempDir`, even on panic.
struct ReleasePermissionOnDrop {
    control_file: PathBuf,
    release_control: Value,
    respond_thread: Option<std::thread::JoinHandle<HttpResponse>>,
}

impl ReleasePermissionOnDrop {
    fn new(
        fx: &QualificationFixture,
        release_control: Value,
        respond_thread: std::thread::JoinHandle<HttpResponse>,
    ) -> Self {
        Self {
            control_file: fx.control_file.clone(),
            release_control,
            respond_thread: Some(respond_thread),
        }
    }

    fn join(&mut self) -> HttpResponse {
        self.respond_thread
            .take()
            .expect("permission respond thread already joined")
            .join()
            .expect("permission respond thread panicked")
    }
}

impl Drop for ReleasePermissionOnDrop {
    fn drop(&mut self) {
        if let Some(handle) = self.respond_thread.take() {
            if let Ok(bytes) = serde_json::to_vec(&self.release_control) {
                let tmp = self.control_file.with_extension("json.tmp");
                if fs::write(&tmp, bytes).is_ok() {
                    let _ = fs::rename(&tmp, &self.control_file);
                }
            }
            let _ = handle.join();
        }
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

/// Private local Native Antigravity mock runtime isolated strictly inside `home`:
/// - Holds an exclusive presence lock and loopback listener (`127.0.0.1:0`) in a dedicated child
///   process so `NativeEndpointOwner::capture` verifies the exact local listener without touching
///   any ambient host service.
/// - Provides a private `agentapi_exe` script that logs every `agentapi send-message` delivery
///   (both Hub Operator prompts and Wire dispatches) to `native_agy_deliveries.jsonl`.
#[cfg(target_os = "linux")]
struct NativeAgyMockRuntime {
    child: Child,
    _stdout: BufReader<ChildStdout>,
    address: String,
    agentapi_exe: PathBuf,
    deliveries_file: PathBuf,
    conversation_id: String,
}

#[cfg(target_os = "linux")]
impl NativeAgyMockRuntime {
    fn start(home: &Path, conversation_id: &str) -> Self {
        let bin_dir = home.join(".local/bin");
        fs::create_dir_all(&bin_dir).unwrap();
        let agentapi_exe = bin_dir.join("mock-agy-agentapi");
        let deliveries_file = home.join("native_agy_deliveries.jsonl");
        let deliveries_lock = home.join("native_agy_deliveries.lock");
        let script = format!(
            r#"#!/usr/bin/env python3
import fcntl
import json
import os
import sys

DELIVERIES = {deliveries}
LOCK = {lock}

record = {{
    "args": sys.argv[1:],
    "conversation_id": os.environ.get("ANTIGRAVITY_CONVERSATION_ID"),
    "ls_address": os.environ.get("ANTIGRAVITY_LS_ADDRESS"),
    "csrf_token": os.environ.get("ANTIGRAVITY_CSRF_TOKEN"),
}}
with open(LOCK, "a+", encoding="utf-8") as lfh:
    fcntl.flock(lfh.fileno(), fcntl.LOCK_EX)
    try:
        with open(DELIVERIES, "a", encoding="utf-8") as dfh:
            dfh.write(json.dumps(record, separators=(",", ":")) + "\n")
            dfh.flush()
    finally:
        fcntl.flock(lfh.fileno(), fcntl.LOCK_UN)
"#,
            deliveries =
                serde_json::to_string(&deliveries_file.to_string_lossy().into_owned()).unwrap(),
            lock = serde_json::to_string(&deliveries_lock.to_string_lossy().into_owned()).unwrap(),
        );
        fs::write(&agentapi_exe, script).unwrap();
        fs::set_permissions(&agentapi_exe, fs::Permissions::from_mode(0o755)).unwrap();

        let lock_path = ferrohost_antigravity_route_evidence::control::presence_lock_path(
            home,
            conversation_id,
        )
        .expect("valid native Antigravity conversation id");
        fs::create_dir_all(lock_path.parent().unwrap()).unwrap();

        let mut child = Command::new("/usr/bin/python3")
            .args([
                "-u",
                "-c",
                r#"
import contextlib
import fcntl
import socket
import sys

lock_path = sys.argv[1]
with open(lock_path, "w", encoding="utf-8") as lock:
    fcntl.flock(lock.fileno(), fcntl.LOCK_EX)
    with contextlib.closing(socket.socket(socket.AF_INET, socket.SOCK_STREAM)) as listener:
        listener.bind(("127.0.0.1", 0))
        port = listener.getsockname()[1]
        listener.listen()
        print(f"127.0.0.1:{port}", flush=True)
        sys.stdin.readline()
"#,
            ])
            .arg(&lock_path)
            .env_clear()
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .expect("spawn private native Antigravity mock runtime");

        let mut stdout = BufReader::new(child.stdout.take().unwrap());
        let mut address = String::new();
        stdout.read_line(&mut address).unwrap();
        address.truncate(address.trim_end().len());
        assert!(
            address.starts_with("127.0.0.1:"),
            "unexpected mock native listener address: {address:?}"
        );

        Self {
            child,
            _stdout: stdout,
            address,
            agentapi_exe,
            deliveries_file,
            conversation_id: conversation_id.to_owned(),
        }
    }

    fn pid(&self) -> u32 {
        self.child.id()
    }

    fn write_transcript(&self, home: &Path, persona: &str, include_reply: bool) {
        let logs = home
            .join(".gemini/antigravity-cli/brain")
            .join(&self.conversation_id)
            .join(".system_generated/logs");
        fs::create_dir_all(&logs).unwrap();
        let mut body = format!(
            "{}\n",
            json!({
                "step_index": 0,
                "type": "USER_INPUT",
                "content": format!("You will take the name of {persona}. Ready for rollback."),
                "created_at": "2026-12-31T10:00:00Z",
            })
        );
        if include_reply {
            body.push_str(&format!(
                "{}\n",
                json!({
                    "step_index": 1,
                    "type": "PLANNER_RESPONSE",
                    "content": "Ready on Direct PTY.",
                    "created_at": "2026-12-31T10:00:01Z",
                })
            ));
        }
        fs::write(logs.join("transcript.jsonl"), body).unwrap();
    }

    fn deliveries(&self) -> Vec<Value> {
        if !self.deliveries_file.exists() {
            return Vec::new();
        }
        fs::read_to_string(&self.deliveries_file)
            .unwrap()
            .lines()
            .filter(|line| !line.trim().is_empty())
            .map(|line| serde_json::from_str(line).unwrap())
            .collect()
    }
}

#[cfg(target_os = "linux")]
impl Drop for NativeAgyMockRuntime {
    fn drop(&mut self) {
        drop(self.child.stdin.take());
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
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

    // 2. /api/v1/vendors and POST /api/v1/runtimes/probe {"target": "vendors"} report
    //    acp_supported: true, acp_production_admitted: false for Antigravity (Reset & Compact are
    //    Unsupported) without probing any external local inference engine ports.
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

    let probe = check(
        fx.owner_request("POST", RUNTIMES_PROBE, Some(json!({"target": "vendors"}))),
        200,
    );
    assert_eq!(probe["local_engines"], json!([]));
    let agy_probe = probe["vendors"]
        .as_array()
        .unwrap()
        .iter()
        .find(|v| v["id"] == ANTIGRAVITY_VENDOR)
        .expect("antigravity in POST /api/v1/runtimes/probe");
    assert_eq!(agy_probe["acp_supported"], true);
    assert_eq!(agy_probe["acp_production_admitted"], false);
    assert_eq!(agy_probe["acp_admission"]["production_admitted"], false);
    assert_eq!(agy_probe["acp_operation_support"]["reset"], "unsupported");
    assert_eq!(agy_probe["acp_operation_support"]["compact"], "unsupported");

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
    // `spawn_runtime = false` exercises the offline `SessionProtocolKind::Native` record
    // projection and (on Linux, where `fl_wire::identity::native_endpoint_owner` is supported,
    // matching `crates/hub/src/latency_tests.rs:86` and `crates/cli/tests/wire_e2e.rs:3662`) real
    // Native `VendorRoute::Agy` Operator prompt dispatch (`drain_ready_session_queues`) and Wire
    // dispatch (`dispatch_to_route_with_status`) against the private local `NativeAgyMockRuntime`
    // without invoking an external `fl-host`. Live `fl-host` spin-up preflight is exercised in
    // the disposable runbook (`docs/ferrohost-acp-rollout-runbook.md` §2.2/§5).
    let native_conv = "native-pty-rollback-conv";
    #[cfg(target_os = "linux")]
    let native_csrf = "qual-native-rollback-csrf";
    #[cfg(target_os = "linux")]
    let native_mock = {
        let mock = NativeAgyMockRuntime::start(&fx.cwd, native_conv);
        mock.write_transcript(&fx.cwd, "qual-optin", false);
        mock
    };

    let mut env = LifecycleEnv::new(Some(&fx.cwd));
    env.isolate_lifecycle_runtime = true;
    env.spawn_runtime = false;
    let (native_hosted_id, native_generation) = {
        let store = fx.state().open_store().unwrap();
        let spun = lifecycle::spin_up(&*store, &env, &native_req, "owner", Caller::Owner).unwrap();
        assert_eq!(spun.persona, "qual-optin");
        let rec = lifecycle::get_hosted_session_by_id(&*store, &spun.session_id)
            .unwrap()
            .expect("persisted native hosted session record");
        assert_eq!(rec.session_protocol, SessionProtocolKind::Native);
        assert_eq!(rec.status, "running");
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
        (spun.session_id, rec.hydration_generation)
    };

    #[cfg(target_os = "linux")]
    let native_route = VendorRoute::Agy {
        conversation_id: native_conv.into(),
        ls_pid: Some(native_mock.pid()),
        ls_address: Some(native_mock.address.clone()),
        csrf_token: Some(native_csrf.into()),
        agentapi_exe: Some(native_mock.agentapi_exe.clone()),
    };
    #[cfg(target_os = "linux")]
    let route_entry = native_route.clone();
    #[cfg(not(target_os = "linux"))]
    let route_entry = VendorRoute::Agy {
        conversation_id: native_conv.into(),
        ls_pid: None,
        ls_address: None,
        csrf_token: None,
        agentapi_exe: None,
    };
    let mut routes = RouteTable::default();
    routes.upsert_explicit_with_meta(
        "qual-optin",
        route_entry,
        At::from_unix_millis(1_700_000_000_000),
        Some(native_hosted_id),
        native_generation,
        false,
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

    // Full live `VendorRoute::Agy` endpoint-owner delivery runs on Linux where
    // `fl_wire::identity::native_endpoint_owner` is supported (matching
    // `crates/hub/src/latency_tests.rs:86` and `crates/cli/tests/wire_e2e.rs:3662`). On non-Linux
    // Unix targets (e.g. macOS), mark the rolled-back route in-flight so Operator prompt queueing
    // is verified without invoking Linux-only endpoint-owner admission.
    #[cfg(not(target_os = "linux"))]
    fx.state().mark_session_in_flight_released(native_conv);

    // 1. Operator prompt queues cleanly on the rolled-back Native route; on Linux, it holds while
    //    the Native transcript ends in USER_INPUT and drains via `drain_ready_session_queues` all
    //    the way to the private Native mock runtime once idle.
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

    #[cfg(target_os = "linux")]
    {
        assert!(
            native_mock.deliveries().is_empty(),
            "busy native transcript must hold queued prompt until idle"
        );

        native_mock.write_transcript(&fx.cwd, "qual-optin", true);
        wait_until(
            Duration::from_secs(5),
            "native rollback operator prompt drains to private mock runtime",
            || {
                drain_ready_session_queues(fx.state());
                let q = check(
                    fx.owner_request("GET", &format!("{SESSIONS}/{native_conv}/queue"), None),
                    200,
                );
                q["queue"].as_array().unwrap().is_empty() && native_mock.deliveries().len() == 1
            },
        );
        let op_deliveries = native_mock.deliveries();
        assert_eq!(op_deliveries.len(), 1);
        assert_eq!(op_deliveries[0]["args"][0], "agentapi");
        assert_eq!(op_deliveries[0]["args"][1], "send-message");
        assert_eq!(op_deliveries[0]["args"][3], native_conv);
        assert!(
            op_deliveries[0]["args"][4]
                .as_str()
                .is_some_and(|body| body.contains("Native PTY rollback verification")),
            "expected operator prompt body in native mock delivery: {}",
            op_deliveries[0]
        );
        assert_eq!(op_deliveries[0]["conversation_id"], native_conv);
        assert_eq!(op_deliveries[0]["ls_address"], native_mock.address);
        assert_eq!(op_deliveries[0]["csrf_token"], native_csrf);

        // 2. Wire push routes directly through `dispatch_to_route_with_status` to the private
        //    Native mock runtime and reports `DeliveryStatus::Delivered`.
        let rollback_wire_msg = fl_core::mem::MemStore::default()
            .send_wire(SendWireArgs {
                id: None,
                sender_id: None,
                sender_name: "qual-peer".into(),
                sender_host: None,
                to: WireAddress::AgentName("qual-optin".into()),
                kind: MessageKind::Mail,
                urgency: MessageUrgency::Normal,
                durable: false,
                subject: "Native rollback Wire check".into(),
                body: "Native PTY Wire rollback payload".into(),
                reply_to: None,
                thread_id: None,
                deadline_at: None,
                at: At::from_unix_millis(1_700_000_000_000),
            })
            .unwrap()
            .0;
        let wire_status = dispatch_to_route_with_status(&native_route, &rollback_wire_msg).unwrap();
        assert_eq!(wire_status, DeliveryStatus::Delivered);

        let all_deliveries = native_mock.deliveries();
        assert_eq!(all_deliveries.len(), 2);
        assert_eq!(all_deliveries[1]["args"][0], "agentapi");
        assert_eq!(all_deliveries[1]["args"][1], "send-message");
        assert_eq!(all_deliveries[1]["args"][3], native_conv);
        assert!(
            all_deliveries[1]["args"][4]
                .as_str()
                .is_some_and(|body| body.contains("Native PTY Wire rollback payload")),
            "expected Wire payload in native mock delivery: {}",
            all_deliveries[1]
        );
        assert_eq!(all_deliveries[1]["conversation_id"], native_conv);
        assert_eq!(all_deliveries[1]["ls_address"], native_mock.address);
        assert_eq!(all_deliveries[1]["csrf_token"], native_csrf);
    }

    // 3. Zero additional ACP subprocesses were spawned throughout Native rollback and routing.
    assert_eq!(fx.mock_state()["session_new_count"], 1);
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

    // Verify a stopped ACP seat (after acp_resume_failed) tears down cleanly with
    // runtime_stopped == false (no live ACP driver remained) and disappears from /sessions.
    fx.set_acp_opt_in(false);
    let retired = check(
        fx.owner_request(
            "POST",
            &format!("{SESSIONS}/{hosted_id}/decommission"),
            Some(json!({"mode": "teardown"})),
        ),
        200,
    );
    assert_eq!(retired["status"], "decommissioned");
    assert_eq!(retired["runtime_stopped"], false);
    assert_eq!(retired["unregistered"], true);

    let sessions_after_teardown = check(fx.owner_request("GET", SESSIONS, None), 200);
    assert!(
        sessions_after_teardown["sessions"]
            .as_array()
            .unwrap()
            .iter()
            .all(|s| s["id"] != hosted_id),
        "teardown of stopped ACP seat must remove row from /api/v1/sessions: {sessions_after_teardown}"
    );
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
    // Drive only the normal Hub queue ticker (never GET /permissions) so real-time WS push is proven.
    wait_until(
        Duration::from_secs(5),
        "real-time acp.permission_requested WS broadcast",
        || {
            drain_ready_session_queues(fx.state());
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
    // Synchronize the mock's reply past `publish_after_full_line()` (`P`) so 2-vCPU scheduling
    // jitter cannot race the reply into #779's fail-closed S5 (`WERP`) path.
    let approved = fx.respond_permission_held_until_published(
        session_uuid,
        &hosted_id,
        "perm-1",
        "allow_once",
        1,
    );
    assert_eq!(approved["outcome"], "confirmed");

    wait_until(
        Duration::from_secs(5),
        "turn 1 completion and WS resolved/usage broadcasts",
        || {
            drain_ready_session_queues(fx.state());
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

    // Clean S6 allow_once clears its exact attempt fence cleanly in both /queue and /sessions.
    let t1_queue = check(
        fx.owner_request("GET", &format!("{SESSIONS}/{hosted_id}/queue"), None),
        200,
    );
    assert_eq!(t1_queue["uncertain_permission_fences_count"], 0);
    assert_eq!(t1_queue["uncertain_permission_fences"], json!([]));
    let t1_sessions = check(fx.owner_request("GET", SESSIONS, None), 200);
    let t1_row = t1_sessions["sessions"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["id"] == hosted_id)
        .unwrap();
    assert_eq!(t1_row["uncertain_permission_fences_count"], 0);
    assert_eq!(t1_row["acp_permission_fenced"], false);
    assert_eq!(t1_row["is_busy"], false);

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
        drain_ready_session_queues(fx.state());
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

    let denied =
        fx.respond_permission_held_until_published(session_uuid, &hosted_id, "perm-2", "deny", 2);
    assert_eq!(denied["outcome"], "confirmed");

    wait_until(
        Duration::from_secs(5),
        "turn 2 completes after deny",
        || {
            drain_ready_session_queues(fx.state());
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

    // Clean S6 deny also leaves zero durable permission fences across /queue and /sessions.
    let t2_queue = check(
        fx.owner_request("GET", &format!("{SESSIONS}/{hosted_id}/queue"), None),
        200,
    );
    assert_eq!(t2_queue["uncertain_permission_fences_count"], 0);
    assert_eq!(t2_queue["uncertain_permission_fences"], json!([]));
    let t2_sessions = check(fx.owner_request("GET", SESSIONS, None), 200);
    let t2_row = t2_sessions["sessions"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["id"] == hosted_id)
        .unwrap();
    assert_eq!(t2_row["uncertain_permission_fences_count"], 0);
    assert_eq!(t2_row["acp_permission_fenced"], false);
    assert_eq!(t2_row["is_busy"], false);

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
        drain_ready_session_queues(fx.state());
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

    // Wait for the background turn-3 delivery thread to finish settling on EOF before testing
    // explicit safe recovery.
    wait_until(
        Duration::from_secs(5),
        "turn 3 settles as unconfirmed after EOF",
        || {
            drain_ready_session_queues(fx.state());
            let q = check(
                fx.owner_request("GET", &format!("{SESSIONS}/{hosted_id}/queue"), None),
                200,
            );
            q["in_flight_unconfirmed"] == true
        },
    );

    // Post-EOF outcome_unknown retains the durable permission fence alongside the unconfirmed head.
    let t3_queue = check(
        fx.owner_request("GET", &format!("{SESSIONS}/{hosted_id}/queue"), None),
        200,
    );
    assert_eq!(t3_queue["in_flight_unconfirmed"], true);
    assert_eq!(t3_queue["is_busy"], true);
    assert_eq!(t3_queue["uncertain_permission_fences_count"], 1);
    assert_eq!(
        t3_queue["uncertain_permission_fences"][0]["key"]["permission_id"],
        "perm-3"
    );
    assert_eq!(
        t3_queue["uncertain_permission_fences"][0]["decision"],
        "allow_once"
    );
    let t3_sessions = check(fx.owner_request("GET", SESSIONS, None), 200);
    let t3_row = t3_sessions["sessions"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["id"] == hosted_id)
        .unwrap();
    assert_eq!(t3_row["uncertain_permission_fences_count"], 1);
    assert_eq!(t3_row["acp_permission_fenced"], true);
    assert_eq!(t3_row["is_busy"], true);

    // Explicit safe recovery after post-write EOF `outcome_unknown`:
    // - GET /permissions is empty (no blind retry)
    // - POST /interrupt returns 409 no_active_turn (Turn 3 is no longer active)
    // - Queued follow-up Turn 4 stays pending (prompt_count stays 3) and cancels cleanly via DELETE
    // - POST /restart reattaches cleanly to the exact persisted session via session/resume (never
    //   session/new), while keeping the unconfirmed EOF head fenced as `[unconfirmed, pending]`
    //   with zero blind retries or unsafe unblocking
    // - Explicit safe recovery for an inconclusive unconfirmed EOF head is POST /decommission
    //   (`{"mode": "teardown"}`), retrying strictly on transient `409 acp_queue_busy`.
    fx.update_control(json!({
        "session_id": session_uuid,
        "prompt_mode": "normal",
        "exit_on_permission_reply": false,
    }));
    let post_unknown_perms = check(
        fx.owner_request("GET", &format!("{SESSIONS}/{hosted_id}/permissions"), None),
        200,
    );
    assert!(
        post_unknown_perms["permissions"]
            .as_array()
            .unwrap()
            .is_empty()
    );

    let post_unknown_interrupt = check(
        fx.owner_request("POST", &format!("{SESSIONS}/{hosted_id}/interrupt"), None),
        409,
    );
    assert_eq!(post_unknown_interrupt["code"], "no_active_turn");

    let queued_followup = check(
        fx.owner_request(
            "POST",
            &format!("{SESSIONS}/{hosted_id}/prompt"),
            Some(json!({"prompt": "Queued after outcome_unknown"})),
        ),
        200,
    );
    let followup_id = queued_followup["prompt_id"].as_str().unwrap().to_owned();
    drain_ready_session_queues(fx.state());
    assert_eq!(fx.mock_state()["prompt_count"], 3);

    let cancelled = check(
        fx.owner_request(
            "DELETE",
            &format!("{SESSIONS}/{hosted_id}/queue/{followup_id}"),
            None,
        ),
        200,
    );
    assert_eq!(cancelled["status"], "cancelled");
    assert_eq!(cancelled["prompt_id"], followup_id);

    let mut restarted = None;
    wait_until(
        Duration::from_secs(5),
        "POST /restart succeeds once background queue drain claim releases",
        || {
            let resp = fx.owner_request(
                "POST",
                &format!("/api/v1/hosted-sessions/{hosted_id}/restart"),
                None,
            );
            let body = resp.json_value().unwrap();
            if resp.status == 409 && body["code"] == "acp_queue_busy" {
                return false;
            }
            assert_eq!(resp.status, 200, "{body:?}");
            restarted = Some(body);
            true
        },
    );
    let restarted = restarted.expect("restart succeeded with 200 response");
    assert_eq!(restarted["runtime_live"], true);
    let post_restart_mock = fx.mock_state();
    assert_eq!(post_restart_mock["session_new_count"], 1);
    assert_eq!(post_restart_mock["session_resume_count"], 1);
    assert_eq!(
        post_restart_mock["session_resume_ids"],
        json!([session_uuid])
    );
    assert_eq!(post_restart_mock["prompt_count"], 3);

    // Enqueue a new follow-up behind the unconfirmed EOF head and drive the queue: the fresh
    // resumed driver does NOT hold the prior delivery fence, so the queue MUST remain safely
    // fenced as `["unconfirmed", "pending"]` with zero blind retries and zero `session/load`.
    let post_restart_prompt = check(
        fx.owner_request(
            "POST",
            &format!("{SESSIONS}/{hosted_id}/prompt"),
            Some(json!({"prompt": "Post-restart turn behind unconfirmed EOF head"})),
        ),
        200,
    );
    assert!(post_restart_prompt["prompt_id"].as_str().is_some());
    drain_ready_session_queues(fx.state());
    let post_restart_queue = check(
        fx.owner_request("GET", &format!("{SESSIONS}/{hosted_id}/queue"), None),
        200,
    );
    assert_eq!(post_restart_queue["is_busy"], true);
    assert_eq!(post_restart_queue["in_flight_unconfirmed"], true);
    assert_eq!(post_restart_queue["uncertain_permission_fences_count"], 0);
    assert_eq!(post_restart_queue["uncertain_permission_fences"], json!([]));
    let post_restart_sessions = check(fx.owner_request("GET", SESSIONS, None), 200);
    let post_restart_row = post_restart_sessions["sessions"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["id"] == hosted_id)
        .unwrap();
    assert_eq!(post_restart_row["uncertain_permission_fences_count"], 0);
    assert_eq!(post_restart_row["acp_permission_fenced"], false);
    assert_eq!(post_restart_row["is_busy"], true);
    let delivery_states: Vec<&str> = post_restart_queue["queue"]
        .as_array()
        .unwrap()
        .iter()
        .map(|item| item["delivery_state"].as_str().unwrap())
        .collect();
    assert_eq!(delivery_states, vec!["unconfirmed", "pending"]);
    let post_drain_mock = fx.mock_state();
    assert_eq!(post_drain_mock["prompt_count"], 3);
    assert_eq!(post_drain_mock["session_new_count"], 1);
    assert_eq!(post_drain_mock["session_resume_count"], 1);
    assert_eq!(post_drain_mock["session_load_count"], 0);
    assert_eq!(
        post_drain_mock["permission_responses"]
            .as_array()
            .unwrap()
            .len(),
        3
    );

    // Wait past the real 5s RECONCILE_INTERVAL so the throttle clears and an eligible
    // reconciliation attempt actually runs against the fresh resumed driver (which does not hold
    // the prior delivery fence), then verify the unconfirmed head stays protected with zero blind
    // retries and zero `session/load`.
    std::thread::sleep(Duration::from_millis(5_250));
    drain_ready_session_queues(fx.state());
    std::thread::sleep(Duration::from_millis(200));
    let post_reconcile_queue = check(
        fx.owner_request("GET", &format!("{SESSIONS}/{hosted_id}/queue"), None),
        200,
    );
    assert_eq!(post_reconcile_queue["is_busy"], true);
    assert_eq!(post_reconcile_queue["in_flight_unconfirmed"], true);
    assert_eq!(post_reconcile_queue["uncertain_permission_fences_count"], 0);
    assert_eq!(
        post_reconcile_queue["uncertain_permission_fences"],
        json!([])
    );
    let post_reconcile_states: Vec<&str> = post_reconcile_queue["queue"]
        .as_array()
        .unwrap()
        .iter()
        .map(|item| item["delivery_state"].as_str().unwrap())
        .collect();
    assert_eq!(post_reconcile_states, vec!["unconfirmed", "pending"]);
    let post_reconcile_mock = fx.mock_state();
    assert_eq!(post_reconcile_mock["prompt_count"], 3);
    assert_eq!(post_reconcile_mock["session_new_count"], 1);
    assert_eq!(post_reconcile_mock["session_resume_count"], 1);
    assert_eq!(post_reconcile_mock["session_load_count"], 0);
    assert_eq!(
        post_reconcile_mock["permission_responses"]
            .as_array()
            .unwrap()
            .len(),
        3
    );

    // Explicit safe recovery for an inconclusive unconfirmed EOF head: teardown cleanly via
    // `POST /decommission`, retrying strictly on transient `409 acp_queue_busy`.
    let mut teardown = None;
    wait_until(
        Duration::from_secs(5),
        "POST /decommission teardown succeeds once background queue drain claim releases",
        || {
            let resp = fx.owner_request(
                "POST",
                &format!("{SESSIONS}/{hosted_id}/decommission"),
                Some(json!({"mode": "teardown"})),
            );
            let body = resp.json_value().unwrap();
            if resp.status == 409 && body["code"] == "acp_queue_busy" {
                return false;
            }
            assert_eq!(resp.status, 200, "{body:?}");
            teardown = Some(body);
            true
        },
    );
    let teardown = teardown.expect("teardown succeeded with 200 response");
    assert_eq!(teardown["status"], "decommissioned");
    assert_eq!(teardown["runtime_stopped"], true);
    assert_eq!(teardown["unregistered"], true);
    let final_mock = fx.mock_state();
    assert_eq!(final_mock["prompt_count"], 3);
    assert_eq!(final_mock["session_new_count"], 1);
    assert_eq!(final_mock["session_resume_count"], 1);
    assert_eq!(final_mock["session_load_count"], 0);
    assert_eq!(
        final_mock["permission_responses"].as_array().unwrap().len(),
        3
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
            drain_ready_session_queues(fx.state());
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
            drain_ready_session_queues(fx.state());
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
        drain_ready_session_queues(fx_corr.state());
        drain_ready_session_queues(fx_inconc.state());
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
            drain_ready_session_queues(fx.state());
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

// ===========================================================================
// Scenario 8: Interrupted Pending Permission & Busy Teardown Recovery
// ===========================================================================

#[test]
fn acp_qualification_interrupt_permission_and_busy_teardown_recovery() {
    let session_uuid = "88888888-8888-4888-8888-888888888888";
    let fx = QualificationFixture::new(json!({
        "session_id": session_uuid,
        "prompt_mode": "permission",
        "cancel_permission": true,
    }));

    fx.set_acp_opt_in(true);
    let hosted_id = fx.spin_up_acp_ok("qual-withdraw");
    let mut ws_rx = fx.state().subscribe();
    let mut ws_events = Vec::new();

    // 1. Trigger perm-1 and wait for real-time WS acp.permission_requested (no GET /permissions!).
    check(
        fx.owner_request(
            "POST",
            &format!("{SESSIONS}/{hosted_id}/prompt"),
            Some(json!({"prompt": "Run tool pending approval before teardown"})),
        ),
        200,
    );
    wait_until(
        Duration::from_secs(5),
        "real-time acp.permission_requested WS broadcast for perm-1",
        || {
            drain_ready_session_queues(fx.state());
            drain_ws_events(&mut ws_rx, &mut ws_events);
            ws_events.iter().any(|f| {
                f.channel == ACP_WS_CHANNEL
                    && f.event == ACP_EVENT_PERMISSION_REQUESTED
                    && f.data["session_id"] == hosted_id
                    && f.data["permission"]["request"]["request_id"] == "perm-1"
            })
        },
    );

    // 2. Teardown while perm-1 is active MUST fail closed with 409 acp_queue_busy.
    let busy_teardown = check(
        fx.owner_request(
            "POST",
            &format!("{SESSIONS}/{hosted_id}/decommission"),
            Some(json!({"mode": "teardown"})),
        ),
        409,
    );
    assert_eq!(busy_teardown["code"], "acp_queue_busy");

    // 3. Interrupt the active turn to cancel perm-1 and unblock teardown.
    let interrupted = check(
        fx.owner_request("POST", &format!("{SESSIONS}/{hosted_id}/interrupt"), None),
        200,
    );
    assert_eq!(interrupted["interrupted"], true);
    assert_eq!(interrupted["method"], "acp");

    // 4. Wait for WS acp.permission_resolved(cancelled_or_expired) for perm-1, verify GET
    //    /permissions is empty, and verify a second GET /permissions emits ZERO duplicate frames.
    wait_until(
        Duration::from_secs(5),
        "acp.permission_resolved(cancelled_or_expired) WS broadcast after interrupt",
        || {
            drain_ready_session_queues(fx.state());
            drain_ws_events(&mut ws_rx, &mut ws_events);
            ws_events.iter().any(|f| {
                f.channel == ACP_WS_CHANNEL
                    && f.event == ACP_EVENT_PERMISSION_RESOLVED
                    && f.data["session_id"] == hosted_id
                    && f.data["permission_id"] == "perm-1"
                    && f.data["outcome"] == "cancelled_or_expired"
            })
        },
    );

    let perms_path = format!("{SESSIONS}/{hosted_id}/permissions");
    let perms_first = check(fx.owner_request("GET", &perms_path, None), 200);
    assert_eq!(perms_first["permissions"], json!([]));
    let perms_second = check(fx.owner_request("GET", &perms_path, None), 200);
    assert_eq!(perms_second["permissions"], json!([]));
    drain_ws_events(&mut ws_rx, &mut ws_events);

    let resolved_perm1: Vec<_> = ws_events
        .iter()
        .filter(|f| {
            f.channel == ACP_WS_CHANNEL
                && f.event == ACP_EVENT_PERMISSION_RESOLVED
                && f.data["session_id"] == hosted_id
                && f.data["permission_id"] == "perm-1"
        })
        .collect();
    assert_eq!(
        resolved_perm1.len(),
        1,
        "expected exactly one acp.permission_resolved frame for perm-1: {resolved_perm1:?}"
    );
    assert_eq!(resolved_perm1[0].data["outcome"], "cancelled_or_expired");

    // 5. Wait for queue to settle completely idle before retrying teardown.
    let queue_path = format!("{SESSIONS}/{hosted_id}/queue");
    wait_until(
        Duration::from_secs(5),
        "queue settles idle after interrupted permission",
        || {
            drain_ready_session_queues(fx.state());
            let q = check(fx.owner_request("GET", &queue_path, None), 200);
            q["queue"].as_array().unwrap().is_empty() && q["is_busy"] == false
        },
    );

    // 6. Retry teardown -> succeeds cleanly and removes the retired ACP row from /sessions.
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

    let sessions = check(fx.owner_request("GET", SESSIONS, None), 200);
    assert!(
        sessions["sessions"]
            .as_array()
            .unwrap()
            .iter()
            .all(|s| s["id"] != hosted_id),
        "retired ACP row must disappear after teardown: {sessions}"
    );
}

// ===========================================================================
// Scenario 9: Subprocess Regression — Complete External Host/Wire/Lifecycle Isolation
// ===========================================================================

#[test]
fn acp_qualification_fixture_never_touches_external_host_endpoint() {
    const CHILD_ENV: &str = "FL_TEST_ACP_QUAL_ISOLATION_CHILD";

    if std::env::var_os(CHILD_ENV).is_some() {
        // Pre-main host test isolation must fail closed on the external FL_HOST_SOCK immediately.
        assert!(
            fl_host_proto::HostEndpoint::discover().is_err(),
            "HostEndpoint::discover() must fail closed on unregistered external FL_HOST_SOCK"
        );

        let fx = QualificationFixture::new(json!({
            "session_id": "99999999-9999-4999-8999-999999999999",
            "prompt_mode": "normal",
        }));
        fx.set_acp_opt_in(true);
        let hosted_id = fx.spin_up_acp_ok("qual-iso");

        check(fx.owner_request("GET", SESSIONS, None), 200);
        check(fx.owner_request("GET", VENDORS, None), 200);
        let probe = check(
            fx.owner_request("POST", RUNTIMES_PROBE, Some(json!({"target": "vendors"}))),
            200,
        );
        assert_eq!(probe["local_engines"], json!([]));
        assert!(
            probe["vault_error"].is_null(),
            "isolated probe must never open external FL_VAULT_PATH: {probe}"
        );
        let agy_probe = probe["vendors"]
            .as_array()
            .unwrap()
            .iter()
            .find(|v| v["id"] == ANTIGRAVITY_VENDOR)
            .expect("antigravity in POST /api/v1/runtimes/probe");
        assert_eq!(agy_probe["acp_supported"], true);
        assert_eq!(agy_probe["acp_production_admitted"], false);
        assert_eq!(agy_probe["acp_admission"]["production_admitted"], false);
        assert_eq!(agy_probe["acp_operation_support"]["reset"], "unsupported");
        assert_eq!(agy_probe["acp_operation_support"]["compact"], "unsupported");
        check(
            fx.owner_request(
                "POST",
                &format!("{SESSIONS}/{hosted_id}/prompt"),
                Some(json!({"prompt": "Isolation verification prompt"})),
            ),
            200,
        );
        let queue_path = format!("{SESSIONS}/{hosted_id}/queue");
        wait_until(Duration::from_secs(5), "isolation turn settles", || {
            drain_ready_session_queues(fx.state());
            let q = check(fx.owner_request("GET", &queue_path, None), 200);
            fx.mock_state()["prompt_count"] == 1
                && q["queue"].as_array().unwrap().is_empty()
                && q["is_busy"] == false
        });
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
        // Confirm lifecycle fence locks were created strictly inside the fixture's private cwd.
        let local_entries: Vec<String> = fs::read_dir(&fx.cwd)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert!(
            local_entries
                .iter()
                .any(|name| name.starts_with(".fl-lifecycle-")),
            "expected private .fl-lifecycle-* lock directory inside fixture cwd, found: {local_entries:?}"
        );
        return;
    }

    let external_dir = tempfile::tempdir().unwrap();
    fs::set_permissions(external_dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let external_root = external_dir.path().canonicalize().unwrap();
    let external_sock = external_root.join("host.sock");
    let listener = UnixListener::bind(&external_sock).unwrap();
    listener.set_nonblocking(true).unwrap();

    // Private loopback TCP listener catching any unexpected Ollama/Lemonade discovery probes.
    let local_engine_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    local_engine_listener.set_nonblocking(true).unwrap();
    let local_engine_port = local_engine_listener.local_addr().unwrap().port();

    // Plant a corrupt ambient vault sentinel in a separate directory so any accidental read of
    // FL_VAULT_PATH fails `Vault::open` (surfacing a non-null `vault_error`), while keeping
    // `external_root` pristine so we can also assert zero file creation inside `external_root`.
    let ambient_vault_dir = tempfile::tempdir().unwrap();
    fs::set_permissions(ambient_vault_dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let sentinel_vault = ambient_vault_dir
        .path()
        .canonicalize()
        .unwrap()
        .join("vault.enc");
    let sentinel_vault_bytes = b"corrupt-ambient-vault-sentinel";
    fs::write(&sentinel_vault, sentinel_vault_bytes).unwrap();
    let external_vault_key = external_root.join("vault.key");

    let connections = Arc::new(AtomicUsize::new(0));
    let local_engine_connections = Arc::new(AtomicUsize::new(0));
    let stop = Arc::new(AtomicBool::new(false));
    let accept_connections = Arc::clone(&connections);
    let accept_stop = Arc::clone(&stop);
    let accept_thread = std::thread::spawn(move || {
        while !accept_stop.load(Ordering::SeqCst) {
            match listener.accept() {
                Ok((_stream, _addr)) => {
                    accept_connections.fetch_add(1, Ordering::SeqCst);
                }
                Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
    });
    let tcp_connections = Arc::clone(&local_engine_connections);
    let tcp_stop = Arc::clone(&stop);
    let tcp_accept_thread = std::thread::spawn(move || {
        while !tcp_stop.load(Ordering::SeqCst) {
            match local_engine_listener.accept() {
                Ok((_stream, _addr)) => {
                    tcp_connections.fetch_add(1, Ordering::SeqCst);
                }
                Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
    });

    let output = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "acp_qualification_fixture_never_touches_external_host_endpoint",
        ])
        .env(CHILD_ENV, "1")
        .env("HOME", &external_root)
        .env("XDG_RUNTIME_DIR", &external_root)
        .env("XDG_DATA_HOME", &external_root)
        .env("XDG_CONFIG_HOME", &external_root)
        .env("FL_HOST_SOCK", &external_sock)
        .env("FL_WIRE_ROUTES", external_root.join("routes.json"))
        .env("FL_WIRE_TMUX_BIN", "/nonexistent/tmux")
        .env("TMUX", format!("{}/tmux,1,0", external_root.display()))
        .env(
            "OLLAMA_HOST",
            format!("http://127.0.0.1:{local_engine_port}"),
        )
        .env("FL_LEMONADE_HOST", "127.0.0.1")
        .env("FL_LEMONADE_PORT", local_engine_port.to_string())
        .env("LEMONADE_HOST", "127.0.0.1")
        .env("LEMONADE_PORT", local_engine_port.to_string())
        .env("FL_VAULT_PATH", &sentinel_vault)
        .env("FL_VAULT_KEY_PATH", &external_vault_key)
        .output()
        .unwrap();

    stop.store(true, Ordering::SeqCst);
    accept_thread.join().unwrap();
    tcp_accept_thread.join().unwrap();

    assert!(
        output.status.success(),
        "isolation child failed (status={:?})\nstdout:\n{}\nstderr:\n{}",
        output.status.code(),
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    assert_eq!(
        connections.load(Ordering::SeqCst),
        0,
        "external host.sock received unexpected connections"
    );
    assert_eq!(
        local_engine_connections.load(Ordering::SeqCst),
        0,
        "mock local-engine TCP listener received unexpected connections"
    );
    assert_eq!(
        fs::read(&sentinel_vault).unwrap(),
        sentinel_vault_bytes,
        "ambient FL_VAULT_PATH sentinel must remain untouched"
    );

    let entries: Vec<String> = fs::read_dir(&external_root)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert!(
        !entries
            .iter()
            .any(|name| name.starts_with(".fl-lifecycle-")),
        "external dir must contain zero .fl-lifecycle-* entries, found: {entries:?}"
    );
    assert!(
        !external_root.join("routes.json").exists(),
        "external dir must not receive routes.json, found: {entries:?}"
    );
    assert!(
        !external_root.join("decommissioned-sessions.json").exists(),
        "external dir must not receive decommissioned-sessions.json, found: {entries:?}"
    );
    assert!(
        !external_root.join("vault.enc").exists(),
        "external dir must not receive vault.enc, found: {entries:?}"
    );
    assert!(
        !external_vault_key.exists(),
        "external dir must not receive vault.key, found: {entries:?}"
    );
    assert_eq!(
        entries,
        vec!["host.sock".to_string()],
        "external dir must remain completely untouched aside from host.sock, found: {entries:?}"
    );
}

// ===========================================================================
// Scenario 10: Real CLI Writer Assignment-Change Exclusion During Live Control
// ===========================================================================

#[test]
fn acp_qualification_assignment_change_blocked_during_live_control() {
    let session_uuid = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
    let fx = QualificationFixture::new(json!({
        "session_id": session_uuid,
        "prompt_mode": "permission",
        "hold_permission_reply": true,
        "release_permission_reply": false,
    }));

    fx.set_acp_opt_in(true);
    let hosted_id = fx.spin_up_acp_ok("qual-assign");
    let mut ws_rx = fx.state().subscribe();
    let mut ws_events = Vec::new();

    // 1. Trigger perm-1 on Turn 1 and wait for real-time WS acp.permission_requested.
    check(
        fx.owner_request(
            "POST",
            &format!("{SESSIONS}/{hosted_id}/prompt"),
            Some(json!({"prompt": "Hold permission reply during CLI writer test"})),
        ),
        200,
    );
    wait_until(
        Duration::from_secs(5),
        "real-time acp.permission_requested WS broadcast for perm-1",
        || {
            drain_ready_session_queues(fx.state());
            drain_ws_events(&mut ws_rx, &mut ws_events);
            ws_events.iter().any(|f| {
                f.channel == ACP_WS_CHANNEL
                    && f.event == ACP_EVENT_PERMISSION_REQUESTED
                    && f.data["session_id"] == hosted_id
                    && f.data["permission"]["request"]["request_id"] == "perm-1"
            })
        },
    );

    // 2. Spawn a thread responding to perm-1 (allow_once), acquiring with_owned_live_driver's
    //    shared RegistryAuthorityGuard and blocking inside AcpSession::respond awaiting mock
    //    confirmation. Declared AFTER `fx` so `release_guard` drops BEFORE `fx` deletes TempDir.
    let respond_state = fx.state().clone();
    let respond_path = format!("{SESSIONS}/{hosted_id}/permissions/perm-1/respond");
    let mut release_guard = ReleasePermissionOnDrop::new(
        &fx,
        json!({
            "session_id": session_uuid,
            "prompt_mode": "normal",
            "hold_permission_reply": true,
            "release_permission_reply": true,
        }),
        std::thread::spawn(move || {
            let req = HttpRequest::new("POST", &respond_path)
                .with_header("Authorization", format!("Bearer {OWNER_TOKEN}"))
                .with_json_body(&json!({"decision": "allow_once"}));
            handle_http_request(&respond_state, &req)
        }),
    );

    // 3. Wait until the mock records receipt of the permission reply (`W`) AND `GET /permissions`
    //    no longer lists `perm-1` (`acp-client` completed `publish_after_full_line()` `P` and
    //    `after_write()` promotion), proving both that live control holds shared authority and
    //    that releasing the mock later executes strictly in S6 (`WPER`).
    wait_until(
        Duration::from_secs(5),
        "mock receives held permission reply and acp-client completes post-publish promotion",
        || {
            fx.mock_state()["permission_reply_received"] == true
                && !fx.permission_is_pending(&hosted_id, "perm-1")
        },
    );

    // 4. Invoke the real `fl` CLI binary (`CARGO_BIN_EXE_fl`) against the exact same store.
    let run_fl_register = |project: &str| {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_fl"));
        cmd.env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", &fx.cwd)
            .env("XDG_RUNTIME_DIR", &fx.cwd)
            .env("FL_WIRE_ROUTES", fx.routes_path())
            .env("FL_HOST_SOCK", fx.cwd.join("no-host.sock"))
            .env("FL_WIRE_DISABLE_HOST_DISCOVERY", "1")
            .env("FL_DB", &fx.config.store_path)
            .current_dir(&fx.cwd)
            .args([
                "wire",
                "register",
                "qual-assign",
                "--project",
                project,
                "--role",
                "assistant",
                "--replace",
            ]);
        if let Ok(backend) = std::env::var("FL_STORE_BACKEND") {
            cmd.env("FL_STORE_BACKEND", backend);
        }
        cmd.output().expect("run real fl wire register")
    };

    // Case A (assignment change): MUST fail fast because exclusive authority is blocked by the
    // live control's shared RegistryAuthorityGuard, leaving store assignment and Hub ACP
    // assignment validation (`ensure_acp_assignment`) intact.
    let change_out = run_fl_register("new-area");
    assert!(
        !change_out.status.success(),
        "assignment-changing `fl wire register` must fail while live ACP control holds shared authority\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&change_out.stdout),
        String::from_utf8_lossy(&change_out.stderr),
    );
    let change_stderr = String::from_utf8_lossy(&change_out.stderr);
    let change_stderr_lc = change_stderr.to_ascii_lowercase();
    assert!(
        change_stderr_lc.contains("in progress") || change_stderr_lc.contains("busy"),
        "expected busy / in-progress refusal in stderr, got: {change_stderr}"
    );
    {
        let store = fx.state().open_store().unwrap();
        let agent = store
            .agent_by_name("qual-assign")
            .unwrap()
            .expect("qual-assign agent in store");
        assert_eq!(agent.project, "qual-project");
        assert_eq!(agent.role, AgentRole::Assistant);
    }
    // Verify live Hub assignment verification (`verify_owned_live_session` ->
    // `ensure_acp_assignment`) still succeeds under shared authority while the permission reply
    // is held. This queues Turn 2 behind Turn 1; once we switch control to `prompt_mode: "normal"`
    // and release Turn 1's permission reply, both turns settle cleanly.
    let assignment_probe = check(
        fx.owner_request(
            "POST",
            &format!("{SESSIONS}/{hosted_id}/prompt"),
            Some(json!({"prompt": "Verify ensure_acp_assignment still succeeds"})),
        ),
        200,
    );
    assert_eq!(assignment_probe["queued"], true);

    // Case B (same assignment): stays on shared authority and MUST still succeed with exit 0.
    let same_out = run_fl_register("qual-project");
    assert!(
        same_out.status.success(),
        "same-assignment `fl wire register` must succeed under shared authority\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&same_out.stdout),
        String::from_utf8_lossy(&same_out.stderr),
    );
    {
        let store = fx.state().open_store().unwrap();
        let agent = store
            .agent_by_name("qual-assign")
            .unwrap()
            .expect("qual-assign agent in store");
        assert_eq!(agent.project, "qual-project");
        assert_eq!(agent.role, AgentRole::Assistant);
    }

    // 5. Release the held permission reply -> respond thread returns 200 confirmed, and Turn 1
    //    (plus the queued assignment-verification follow-up) completes cleanly.
    fx.update_control(json!({
        "session_id": session_uuid,
        "prompt_mode": "normal",
        "hold_permission_reply": true,
        "release_permission_reply": true,
    }));
    let respond_body = check(release_guard.join(), 200);
    assert_eq!(respond_body["session_id"], hosted_id);
    assert_eq!(respond_body["permission_id"], "perm-1");
    assert_eq!(respond_body["outcome"], "confirmed");

    let queue_path = format!("{SESSIONS}/{hosted_id}/queue");
    wait_until(
        Duration::from_secs(5),
        "turn 1 and queued assignment-probe turn complete cleanly after permission release",
        || {
            drain_ready_session_queues(fx.state());
            let q = check(fx.owner_request("GET", &queue_path, None), 200);
            fx.mock_state()["prompt_count"] == 2
                && q["queue"].as_array().unwrap().is_empty()
                && q["is_busy"] == false
        },
    );

    // Confirm post-turn live config mutation (which also re-runs `ensure_acp_assignment` under
    // shared authority) still succeeds cleanly.
    let model_resp = check(
        fx.owner_request(
            "POST",
            &format!("{SESSIONS}/{hosted_id}/acp/model"),
            Some(json!({"model": "gemini-4-neon"})),
        ),
        200,
    );
    assert_eq!(
        model_resp["config"]["model"]["current_value"],
        "gemini-4-neon"
    );
}

// ===========================================================================
// Scenario 11: Durable S5 Permission Fence Across Real Hub Reboot & Explicit Recovery
// ===========================================================================

#[test]
fn acp_qualification_s5_permission_fence_survives_hub_reboot_and_recovers_explicitly() {
    // -----------------------------------------------------------------------
    // Subcase A: `allow_once` + unrequested `cancelled`, Operator + Wire queued
    // prompts, real Hub reboot (`session/load`), `DELETE /queue/:id`, explicit
    // Owner `/restart` (`session/resume`) clearing the fence and draining the
    // retained Operator follow-up exactly once.
    // -----------------------------------------------------------------------
    {
        let session_uuid = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbb1";
        let mut fx = QualificationFixture::new(json!({
            "session_id": session_uuid,
            "prompt_mode": "permission",
            "permission_reply_stop_reason": "cancelled",
        }));

        fx.set_acp_opt_in(true);
        let hosted_id = fx.spin_up_acp_ok("qual-s5-reboot-a");
        let prompt_path = format!("{SESSIONS}/{hosted_id}/prompt");
        let queue_path = format!("{SESSIONS}/{hosted_id}/queue");
        let perms_path = format!("{SESSIONS}/{hosted_id}/permissions");

        // 1. Start Turn 1, wait for perm-1, respond allow_once -> deterministic 200 outcome_unknown
        //    with WrittenOrUnknown (permission reply written, turn immediately cancelled without
        //    tool_call_update).
        check(
            fx.owner_request(
                "POST",
                &prompt_path,
                Some(json!({"prompt": "Turn 1 S5 allow_once cancelled"})),
            ),
            200,
        );
        wait_until(Duration::from_secs(5), "perm-1 arrives (Subcase A)", || {
            drain_ready_session_queues(fx.state());
            let p = check(fx.owner_request("GET", &perms_path, None), 200);
            p["permissions"]
                .as_array()
                .unwrap()
                .iter()
                .any(|item| item["request"]["request_id"] == "perm-1")
        });

        let respond = check(
            fx.owner_request(
                "POST",
                &format!("{perms_path}/perm-1/respond"),
                Some(json!({"decision": "allow_once"})),
            ),
            200,
        );
        assert_eq!(respond["session_id"], hosted_id);
        assert_eq!(respond["permission_id"], "perm-1");
        assert_eq!(respond["outcome"], "outcome_unknown");
        assert!(
            respond["detail"]
                .as_str()
                .is_some_and(|detail| !detail.trim().is_empty()),
            "outcome_unknown response must include non-empty detail: {respond}"
        );
        let perm_responses = fx.mock_state()["permission_responses"]
            .as_array()
            .unwrap()
            .clone();
        assert_eq!(perm_responses.len(), 1);
        assert_eq!(perm_responses[0]["id"], "perm-1");
        assert_eq!(perm_responses[0]["optionId"], "opt-allow-once");

        // 2. Wait for Turn 1 to finish cleanly (in_flight_unconfirmed == false), verify durable
        //    permission fence is projected in GET /queue and GET /sessions.
        wait_until(
            Duration::from_secs(5),
            "Turn 1 settles with S5 fence latched (Subcase A)",
            || {
                drain_ready_session_queues(fx.state());
                let q = check(fx.owner_request("GET", &queue_path, None), 200);
                q["queue"].as_array().unwrap().is_empty() && q["in_flight_unconfirmed"] == false
            },
        );
        let q_fenced = check(fx.owner_request("GET", &queue_path, None), 200);
        assert_eq!(q_fenced["is_busy"], true);
        assert_eq!(q_fenced["in_flight_unconfirmed"], false);
        assert_eq!(q_fenced["uncertain_permission_fences_count"], 1);
        let q_fences = q_fenced["uncertain_permission_fences"].as_array().unwrap();
        assert_eq!(q_fences.len(), 1);
        assert_eq!(q_fences[0]["key"]["hosted_session_id"], hosted_id);
        assert_eq!(q_fences[0]["key"]["vendor_session_id"], session_uuid);
        assert_eq!(q_fences[0]["key"]["permission_id"], "perm-1");
        assert_eq!(q_fences[0]["decision"], "allow_once");

        let sessions_fenced = check(fx.owner_request("GET", SESSIONS, None), 200);
        let row_fenced = sessions_fenced["sessions"]
            .as_array()
            .unwrap()
            .iter()
            .find(|s| s["id"] == hosted_id)
            .expect("fenced ACP session row in /api/v1/sessions");
        assert_eq!(row_fenced["status"], "active");
        assert_eq!(row_fenced["acp_permission_fenced"], true);
        assert_eq!(row_fenced["is_busy"], true);
        assert_eq!(row_fenced["uncertain_permission_fences_count"], 1);
        assert_eq!(
            row_fenced["acp_uncertain_permission_fences"][0]["key"]["permission_id"],
            "perm-1"
        );
        assert_eq!(
            row_fenced["acp_uncertain_permission_fences"][0]["decision"],
            "allow_once"
        );

        // 3. Switch mock to normal mode and enqueue BOTH an Operator follow-up and a Wire
        //    follow-up through the Hub's real WireIngress socket.
        fx.update_control(json!({
            "session_id": session_uuid,
            "prompt_mode": "normal",
        }));

        let op_enqueued = check(
            fx.owner_request(
                "POST",
                &prompt_path,
                Some(json!({"prompt": "Operator follow-up retained across reboot"})),
            ),
            200,
        );
        let op_prompt_id = op_enqueued["prompt_id"].as_str().unwrap().to_owned();

        let routes = RouteTable::read_writer_file(&fx.routes_path())
            .unwrap()
            .expect("saved route table");
        let route = routes
            .get("qual-s5-reboot-a")
            .expect("qual-s5-reboot-a route")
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
            "expected HubManaged ACP route, got {route:?}"
        );
        let wire_msg = fl_core::mem::MemStore::default()
            .send_wire(SendWireArgs {
                id: None,
                sender_id: None,
                sender_name: "qual-peer".into(),
                sender_host: None,
                to: WireAddress::AgentName("qual-s5-reboot-a".into()),
                kind: MessageKind::Mail,
                urgency: MessageUrgency::Normal,
                durable: false,
                subject: "S5 fence Wire follow-up".into(),
                body: "Wire follow-up cancelled before restart".into(),
                reply_to: None,
                thread_id: None,
                deadline_at: None,
                at: At::from_unix_millis(1_700_000_000_000),
            })
            .unwrap()
            .0;
        let wire_msg_id = wire_msg.id.to_string();
        assert_eq!(
            dispatch_to_route_with_status(&route, &wire_msg).unwrap(),
            DeliveryStatus::Delivered
        );

        // 4. Drive queue drains -> prompt_count stays 1 and BOTH follow-ups remain pending.
        for _ in 0..3 {
            drain_ready_session_queues(fx.state());
            std::thread::sleep(Duration::from_millis(50));
        }
        assert_eq!(fx.mock_state()["prompt_count"], 1);
        let pre_reboot_q = check(fx.owner_request("GET", &queue_path, None), 200);
        let pre_reboot_items = pre_reboot_q["queue"].as_array().unwrap();
        assert_eq!(pre_reboot_items.len(), 2);
        assert!(
            pre_reboot_items
                .iter()
                .all(|item| item["delivery_state"] == "pending"),
            "both follow-ups must stay pending while fenced: {pre_reboot_items:?}"
        );
        let wire_prompt_id = pre_reboot_items
            .iter()
            .find(|item| item["source"] == "wire" && item["wire_message_id"] == wire_msg_id)
            .expect("wire item queued in shared FIFO")["id"]
            .as_str()
            .unwrap()
            .to_owned();

        // 5. Simulate real Hub reboot -> automatic boot reconciliation calls session/load (NOT
        //    session/resume), preserves durable fence, and performs ZERO auto-drains.
        fx.simulate_hub_restart_and_reconcile();

        let post_reboot_mock = fx.mock_state();
        assert_eq!(post_reboot_mock["session_new_count"], 1);
        assert_eq!(post_reboot_mock["session_load_count"], 1);
        assert_eq!(post_reboot_mock["session_load_ids"], json!([session_uuid]));
        assert_eq!(post_reboot_mock["session_resume_count"], 0);

        for _ in 0..4 {
            drain_ready_session_queues(fx.state());
            std::thread::sleep(Duration::from_millis(50));
        }

        let post_reboot_q = check(fx.owner_request("GET", &queue_path, None), 200);
        assert_eq!(post_reboot_q["uncertain_permission_fences_count"], 1);
        assert_eq!(
            post_reboot_q["uncertain_permission_fences"][0]["key"]["permission_id"],
            "perm-1"
        );
        assert_eq!(
            post_reboot_q["uncertain_permission_fences"][0]["decision"],
            "allow_once"
        );
        assert_eq!(post_reboot_q["is_busy"], true);
        assert_eq!(post_reboot_q["in_flight_unconfirmed"], false);
        let post_reboot_items = post_reboot_q["queue"].as_array().unwrap();
        assert_eq!(post_reboot_items.len(), 2);
        assert!(
            post_reboot_items
                .iter()
                .all(|item| item["delivery_state"] == "pending"),
            "both Operator and Wire prompts must remain pending after Hub reboot: {post_reboot_items:?}"
        );
        assert!(
            post_reboot_items
                .iter()
                .any(|item| item["source"] == "operator" && item["id"] == op_prompt_id)
        );
        assert!(
            post_reboot_items
                .iter()
                .any(|item| item["source"] == "wire" && item["id"] == wire_prompt_id)
        );

        let post_reboot_sessions = check(fx.owner_request("GET", SESSIONS, None), 200);
        let post_reboot_row = post_reboot_sessions["sessions"]
            .as_array()
            .unwrap()
            .iter()
            .find(|s| s["id"] == hosted_id)
            .expect("reattached ACP row after Hub reboot");
        assert_eq!(post_reboot_row["status"], "active");
        assert_eq!(post_reboot_row["acp_permission_fenced"], true);
        assert_eq!(post_reboot_row["is_busy"], true);
        assert_eq!(post_reboot_row["uncertain_permission_fences_count"], 1);

        assert_eq!(
            fx.mock_state()["prompt_count"],
            1,
            "automatic boot session/load must perform ZERO auto-drains while S5 fence is latched"
        );

        // 6. Cancel the queued Wire prompt via DELETE /queue/:id while session stays fenced.
        let cancelled = check(
            fx.owner_request("DELETE", &format!("{queue_path}/{wire_prompt_id}"), None),
            200,
        );
        assert_eq!(cancelled["status"], "cancelled");
        assert_eq!(cancelled["prompt_id"], wire_prompt_id);
        assert_eq!(cancelled["is_busy"], true);
        assert_eq!(cancelled["in_flight_unconfirmed"], false);
        let remaining_after_cancel = cancelled["queue"].as_array().unwrap();
        assert_eq!(remaining_after_cancel.len(), 1);
        assert_eq!(remaining_after_cancel[0]["id"], op_prompt_id);
        assert_eq!(remaining_after_cancel[0]["delivery_state"], "pending");

        drain_ready_session_queues(fx.state());
        std::thread::sleep(Duration::from_millis(50));
        assert_eq!(fx.mock_state()["prompt_count"], 1);

        // 7. Explicit Owner recovery via POST /api/v1/hosted-sessions/:id/restart (retrying
        //    boundedly on transient 409 acp_queue_busy) -> session/resume clears durable fence
        //    and drains the retained Operator prompt exactly once.
        let mut restarted = None;
        wait_until(
            Duration::from_secs(5),
            "POST /restart succeeds once transient queue claim releases (Subcase A)",
            || {
                let resp = fx.owner_request(
                    "POST",
                    &format!("/api/v1/hosted-sessions/{hosted_id}/restart"),
                    None,
                );
                let body = resp.json_value().unwrap();
                if resp.status == 409 && body["code"] == "acp_queue_busy" {
                    return false;
                }
                assert_eq!(resp.status, 200, "{body:?}");
                restarted = Some(body);
                true
            },
        );
        let restarted = restarted.expect("explicit Owner restart succeeded");
        assert_eq!(restarted["runtime_live"], true);

        let after_restart_mock = fx.mock_state();
        assert_eq!(after_restart_mock["session_new_count"], 1);
        assert_eq!(after_restart_mock["session_load_count"], 1);
        assert_eq!(after_restart_mock["session_resume_count"], 1);
        assert_eq!(
            after_restart_mock["session_resume_ids"],
            json!([session_uuid])
        );

        {
            let store = fx.state().open_store().unwrap();
            let rec = lifecycle::get_hosted_session_by_id(&*store, &hosted_id)
                .unwrap()
                .expect("persisted hosted record after explicit restart");
            assert!(
                rec.acp_uncertain_permission_fences.is_empty(),
                "explicit Owner restart must clear durable permission fences: {:?}",
                rec.acp_uncertain_permission_fences
            );
        }

        let after_restart_sessions = check(fx.owner_request("GET", SESSIONS, None), 200);
        let after_restart_row = after_restart_sessions["sessions"]
            .as_array()
            .unwrap()
            .iter()
            .find(|s| s["id"] == hosted_id)
            .expect("resumed ACP row in /api/v1/sessions");
        assert_eq!(after_restart_row["uncertain_permission_fences_count"], 0);
        assert_eq!(after_restart_row["acp_permission_fenced"], false);

        wait_until(
            Duration::from_secs(5),
            "retained Operator follow-up drains cleanly after explicit restart",
            || {
                drain_ready_session_queues(fx.state());
                let q = check(fx.owner_request("GET", &queue_path, None), 200);
                fx.mock_state()["prompt_count"] == 2
                    && q["queue"].as_array().unwrap().is_empty()
                    && q["is_busy"] == false
                    && q["uncertain_permission_fences_count"] == 0
            },
        );

        let final_mock = fx.mock_state();
        assert_eq!(final_mock["prompt_count"], 2);
        let prompts = final_mock["prompts"].as_array().unwrap();
        assert_eq!(prompts.len(), 2);
        assert_eq!(
            prompts[1]["text"],
            "Operator follow-up retained across reboot"
        );
        assert_eq!(final_mock["session_new_count"], 1);
        assert_eq!(final_mock["session_load_count"], 1);
        assert_eq!(final_mock["session_resume_count"], 1);
        assert_eq!(
            final_mock["permission_responses"].as_array().unwrap().len(),
            1
        );

        let settled_sessions = check(fx.owner_request("GET", SESSIONS, None), 200);
        let settled_row = settled_sessions["sessions"]
            .as_array()
            .unwrap()
            .iter()
            .find(|s| s["id"] == hosted_id)
            .unwrap();
        assert_eq!(settled_row["is_busy"], false);
        assert_eq!(settled_row["acp_permission_fenced"], false);
        assert_eq!(settled_row["uncertain_permission_fences_count"], 0);
    }

    // -----------------------------------------------------------------------
    // Subcase B: `deny` + unrequested `cancelled`, real Hub reboot (`session/load`),
    // failed explicit restart (`session/resume` fails -> durable fence preserved),
    // and explicit Owner `decommission(teardown)` clearing the fence and retiring
    // the queued follow-up as `retired_acp: true` audit history.
    // -----------------------------------------------------------------------
    {
        let session_uuid = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbb2";
        let mut fx = QualificationFixture::new(json!({
            "session_id": session_uuid,
            "prompt_mode": "permission",
            "permission_reply_stop_reason": "cancelled",
        }));

        fx.set_acp_opt_in(true);
        let hosted_id = fx.spin_up_acp_ok("qual-s5-reboot-b");
        let prompt_path = format!("{SESSIONS}/{hosted_id}/prompt");
        let queue_path = format!("{SESSIONS}/{hosted_id}/queue");
        let perms_path = format!("{SESSIONS}/{hosted_id}/permissions");

        // 1. Trigger perm-1 with permission_reply_stop_reason == "cancelled", respond deny ->
        //    200 outcome_unknown, enqueue Operator follow-up, reboot Hub (session/load == 1,
        //    session/resume == 0) -> durable fence persists with decision == "deny" and 0 drains.
        check(
            fx.owner_request(
                "POST",
                &prompt_path,
                Some(json!({"prompt": "Turn 1 S5 deny cancelled"})),
            ),
            200,
        );
        wait_until(Duration::from_secs(5), "perm-1 arrives (Subcase B)", || {
            drain_ready_session_queues(fx.state());
            let p = check(fx.owner_request("GET", &perms_path, None), 200);
            p["permissions"]
                .as_array()
                .unwrap()
                .iter()
                .any(|item| item["request"]["request_id"] == "perm-1")
        });

        let respond = check(
            fx.owner_request(
                "POST",
                &format!("{perms_path}/perm-1/respond"),
                Some(json!({"decision": "deny"})),
            ),
            200,
        );
        assert_eq!(respond["session_id"], hosted_id);
        assert_eq!(respond["permission_id"], "perm-1");
        assert_eq!(respond["outcome"], "outcome_unknown");
        assert!(
            respond["detail"]
                .as_str()
                .is_some_and(|detail| !detail.trim().is_empty()),
            "outcome_unknown response must include non-empty detail: {respond}"
        );
        let perm_responses = fx.mock_state()["permission_responses"]
            .as_array()
            .unwrap()
            .clone();
        assert_eq!(perm_responses.len(), 1);
        assert_eq!(perm_responses[0]["id"], "perm-1");
        assert_eq!(perm_responses[0]["optionId"], "opt-reject-once");

        wait_until(
            Duration::from_secs(5),
            "Turn 1 settles with S5 deny fence latched (Subcase B)",
            || {
                drain_ready_session_queues(fx.state());
                let q = check(fx.owner_request("GET", &queue_path, None), 200);
                q["queue"].as_array().unwrap().is_empty() && q["in_flight_unconfirmed"] == false
            },
        );

        fx.update_control(json!({
            "session_id": session_uuid,
            "prompt_mode": "normal",
        }));
        let followup = check(
            fx.owner_request(
                "POST",
                &prompt_path,
                Some(json!({"prompt": "Operator follow-up retired on teardown"})),
            ),
            200,
        );
        let followup_id = followup["prompt_id"].as_str().unwrap().to_owned();

        fx.simulate_hub_restart_and_reconcile();

        let post_reboot_mock = fx.mock_state();
        assert_eq!(post_reboot_mock["session_new_count"], 1);
        assert_eq!(post_reboot_mock["session_load_count"], 1);
        assert_eq!(post_reboot_mock["session_load_ids"], json!([session_uuid]));
        assert_eq!(post_reboot_mock["session_resume_count"], 0);

        for _ in 0..4 {
            drain_ready_session_queues(fx.state());
            std::thread::sleep(Duration::from_millis(50));
        }

        assert_eq!(fx.mock_state()["prompt_count"], 1);
        let post_reboot_q = check(fx.owner_request("GET", &queue_path, None), 200);
        assert_eq!(post_reboot_q["is_busy"], true);
        assert_eq!(post_reboot_q["in_flight_unconfirmed"], false);
        assert_eq!(post_reboot_q["uncertain_permission_fences_count"], 1);
        assert_eq!(
            post_reboot_q["uncertain_permission_fences"][0]["key"]["permission_id"],
            "perm-1"
        );
        assert_eq!(
            post_reboot_q["uncertain_permission_fences"][0]["decision"],
            "deny"
        );
        assert_eq!(post_reboot_q["queue"].as_array().unwrap().len(), 1);
        assert_eq!(post_reboot_q["queue"][0]["id"], followup_id);
        assert_eq!(post_reboot_q["queue"][0]["delivery_state"], "pending");

        let post_reboot_sessions = check(fx.owner_request("GET", SESSIONS, None), 200);
        let post_reboot_row = post_reboot_sessions["sessions"]
            .as_array()
            .unwrap()
            .iter()
            .find(|s| s["id"] == hosted_id)
            .unwrap();
        assert_eq!(post_reboot_row["status"], "active");
        assert_eq!(post_reboot_row["acp_permission_fenced"], true);
        assert_eq!(post_reboot_row["is_busy"], true);
        assert_eq!(post_reboot_row["uncertain_permission_fences_count"], 1);
        assert_eq!(
            post_reboot_row["acp_uncertain_permission_fences"][0]["decision"],
            "deny"
        );

        // 2. Trigger a failed explicit restart (`fail_resume_not_found: true`) -> /restart fails,
        //    durable fence STILL persists on HostedSessionRecord and in GET /queue & GET /sessions,
        //    and prompt_count remains 1.
        fx.update_control(json!({
            "session_id": session_uuid,
            "prompt_mode": "normal",
            "fail_resume_not_found": true,
        }));
        let mut failed_restart = None;
        wait_until(
            Duration::from_secs(5),
            "POST /restart fails with acp_resume_failed once transient queue claim releases",
            || {
                let resp = fx.owner_request(
                    "POST",
                    &format!("/api/v1/hosted-sessions/{hosted_id}/restart"),
                    None,
                );
                let body = resp.json_value().unwrap();
                if resp.status == 409 && body["code"] == "acp_queue_busy" {
                    return false;
                }
                assert_eq!(resp.status, 409, "{body:?}");
                assert_eq!(body["code"], "acp_resume_failed", "{body:?}");
                failed_restart = Some(body);
                true
            },
        );
        assert!(failed_restart.is_some());

        let after_fail_mock = fx.mock_state();
        assert_eq!(after_fail_mock["session_new_count"], 1);
        assert_eq!(after_fail_mock["session_load_count"], 1);
        assert_eq!(after_fail_mock["session_resume_count"], 1);
        assert_eq!(after_fail_mock["prompt_count"], 1);

        {
            let store = fx.state().open_store().unwrap();
            let rec = lifecycle::get_hosted_session_by_id(&*store, &hosted_id)
                .unwrap()
                .expect("persisted hosted record after failed restart");
            assert_eq!(rec.status, "stopped");
            assert_eq!(rec.stop_reason.as_deref(), Some("acp_resume_failed"));
            assert_eq!(rec.acp_uncertain_permission_fences.len(), 1);
            assert_eq!(
                rec.acp_uncertain_permission_fences[0].key.permission_id,
                "perm-1"
            );
            assert_eq!(rec.acp_uncertain_permission_fences[0].decision, "deny");
        }

        drain_ready_session_queues(fx.state());
        let after_fail_q = check(fx.owner_request("GET", &queue_path, None), 200);
        assert_eq!(after_fail_q["is_busy"], true);
        assert_eq!(after_fail_q["in_flight_unconfirmed"], false);
        assert_eq!(after_fail_q["uncertain_permission_fences_count"], 1);
        assert_eq!(
            after_fail_q["uncertain_permission_fences"][0]["decision"],
            "deny"
        );
        assert_eq!(after_fail_q["queue"].as_array().unwrap().len(), 1);
        assert_eq!(after_fail_q["queue"][0]["id"], followup_id);
        assert_eq!(after_fail_q["queue"][0]["delivery_state"], "pending");

        let after_fail_sessions = check(fx.owner_request("GET", SESSIONS, None), 200);
        let after_fail_row = after_fail_sessions["sessions"]
            .as_array()
            .unwrap()
            .iter()
            .find(|s| s["id"] == hosted_id)
            .expect("stopped ACP row after failed restart");
        assert_eq!(after_fail_row["status"], "stopped");
        assert_eq!(after_fail_row["stop_reason"], "acp_resume_failed");
        assert_eq!(after_fail_row["is_busy"], true);
        assert_eq!(after_fail_row["acp_permission_fenced"], true);
        assert_eq!(after_fail_row["uncertain_permission_fences_count"], 1);
        assert_eq!(fx.mock_state()["prompt_count"], 1);

        // 3. Explicit Owner decommission(teardown) -> succeeds 200, status == "decommissioned",
        //    durable fence cleared on decommissioned record, queued follow-up retired as
        //    `retired_acp: true` audit history.
        let mut teardown = None;
        wait_until(
            Duration::from_secs(5),
            "POST /decommission teardown succeeds cleanly (Subcase B)",
            || {
                let resp = fx.owner_request(
                    "POST",
                    &format!("{SESSIONS}/{hosted_id}/decommission"),
                    Some(json!({"mode": "teardown"})),
                );
                let body = resp.json_value().unwrap();
                if resp.status == 409 && body["code"] == "acp_queue_busy" {
                    return false;
                }
                assert_eq!(resp.status, 200, "{body:?}");
                teardown = Some(body);
                true
            },
        );
        let teardown = teardown.expect("explicit Owner teardown succeeded");
        assert_eq!(teardown["status"], "decommissioned");
        assert_eq!(teardown["unregistered"], true);
        assert_eq!(teardown["runtime_stopped"], false);

        {
            let store = fx.state().open_store().unwrap();
            let rec = lifecycle::get_hosted_session_by_id(&*store, &hosted_id)
                .unwrap()
                .expect("decommissioned hosted record persisted");
            assert_eq!(rec.status, "decommissioned");
            assert!(
                rec.acp_uncertain_permission_fences.is_empty(),
                "decommission(teardown) must clear durable permission fences: {:?}",
                rec.acp_uncertain_permission_fences
            );
        }

        let after_teardown_sessions = check(fx.owner_request("GET", SESSIONS, None), 200);
        assert!(
            after_teardown_sessions["sessions"]
                .as_array()
                .unwrap()
                .iter()
                .all(|s| s["id"] != hosted_id),
            "decommissioned ACP session must disappear from /api/v1/sessions: {after_teardown_sessions}"
        );

        let retired_q = check(fx.owner_request("GET", &queue_path, None), 200);
        let retired_items = retired_q["queue"].as_array().unwrap();
        assert_eq!(retired_items.len(), 1);
        assert_eq!(retired_items[0]["id"], followup_id);
        assert_eq!(retired_items[0]["retired_acp"], true);
        assert_eq!(
            retired_items[0]["prompt"],
            "Operator follow-up retired on teardown"
        );

        let final_mock = fx.mock_state();
        assert_eq!(final_mock["prompt_count"], 1);
        assert_eq!(final_mock["session_new_count"], 1);
        assert_eq!(final_mock["session_load_count"], 1);
        assert_eq!(final_mock["session_resume_count"], 1);
        assert_eq!(
            final_mock["permission_responses"].as_array().unwrap().len(),
            1
        );
    }
}

// ===========================================================================
// Scenario 12: Pre-TTFT Interrupt Cancels Before First Chunk & Drains Successor Once
// ===========================================================================

#[test]
fn acp_pre_ttft_interrupt_cancels_before_first_chunk_and_drains_successor_once() {
    let session_uuid = "cccccccc-cccc-4ccc-8ccc-ccccccccccc1";
    let fx = QualificationFixture::new(json!({
        "session_id": session_uuid,
        "prompt_mode": "hold_before_first_chunk",
    }));

    fx.set_acp_opt_in(true);
    let hosted_id = fx.spin_up_acp_ok("qual-pre-ttft");
    let prompt_path = format!("{SESSIONS}/{hosted_id}/prompt");
    let queue_path = format!("{SESSIONS}/{hosted_id}/queue");
    let interrupt_path = format!("{SESSIONS}/{hosted_id}/interrupt");

    let mut ws_rx = fx.state().subscribe();
    let mut ws_events = Vec::new();

    // 1. Enqueue Prompt 1 (held before ANY chunk or messageId) and Prompt 2 behind it.
    let p1 = check(
        fx.owner_request(
            "POST",
            &prompt_path,
            Some(json!({"prompt": "Prompt 1 held before first chunk"})),
        ),
        200,
    );
    let p1_id = p1["prompt_id"].as_str().unwrap().to_owned();
    check(
        fx.owner_request(
            "POST",
            &prompt_path,
            Some(json!({"prompt": "Prompt 2 queued behind pre-TTFT cancel"})),
        ),
        200,
    );

    // 2. Wait until Prompt 1 is Sending on wire, active_turn_id() is None, and
    //    active_interrupt_target() is Some(InFlightRequestId(req_1)).
    let driver = fx.driver();
    let mut req_1 = String::new();
    wait_until(
        Duration::from_secs(5),
        "Prompt 1 is Sending on wire with InFlightRequestId target and no native turn_id",
        || {
            drain_ready_session_queues(fx.state());
            let q = check(fx.owner_request("GET", &queue_path, None), 200);
            let items = q["queue"].as_array().unwrap();
            if items.len() != 2
                || items[0]["delivery_state"] != "sending"
                || items[1]["delivery_state"] != "pending"
            {
                return false;
            }
            let Some(head_req_id) = items[0]["acp_request_id"].as_str() else {
                return false;
            };
            if fx.mock_state()["prompt_count"] != 1 {
                return false;
            }
            if driver.active_turn_id().is_some() {
                return false;
            }
            if driver.active_interrupt_target()
                != Some(ActiveInterruptTarget::InFlightRequestId(
                    head_req_id.to_owned(),
                ))
            {
                return false;
            }
            req_1 = head_req_id.to_owned();
            true
        },
    );
    assert!(!req_1.is_empty());
    assert_ne!(req_1, p1_id);
    assert_eq!(driver.active_turn_id(), None);
    assert_eq!(
        driver.active_interrupt_target(),
        Some(ActiveInterruptTarget::InFlightRequestId(req_1.clone()))
    );

    // 3. Interrupt Prompt 1 before TTFT -> 200 with turn_id: null in HTTP and WS.
    let interrupted = check(fx.owner_request("POST", &interrupt_path, None), 200);
    assert_eq!(interrupted["session_id"], hosted_id);
    assert_eq!(interrupted["interrupted"], true);
    assert_eq!(interrupted["method"], "acp");
    assert_eq!(
        interrupted.get("turn_id"),
        Some(&Value::Null),
        "pre-TTFT interrupt must explicitly carry turn_id: null: {interrupted:?}"
    );

    drain_ws_events(&mut ws_rx, &mut ws_events);
    let interrupted_ws: Vec<_> = ws_events
        .iter()
        .filter(|f| {
            f.channel == "sessions"
                && f.event == "session.interrupted"
                && f.data["session_id"] == hosted_id
        })
        .collect();
    assert_eq!(
        interrupted_ws.len(),
        1,
        "expected exactly one sessions:session.interrupted WS event: {interrupted_ws:?}"
    );
    assert_eq!(interrupted_ws[0].data["interrupted"], true);
    assert_eq!(interrupted_ws[0].data["method"], "acp");
    assert_eq!(
        interrupted_ws[0].data.get("turn_id"),
        Some(&Value::Null),
        "WS session.interrupted must explicitly carry turn_id: null (never invent turn_id): {:?}",
        interrupted_ws[0].data
    );

    let mock_mid = fx.mock_state();
    assert_eq!(mock_mid["cancel_count"], 1);
    assert_eq!(mock_mid["cancel_before_prompt_2"], true);

    // 4. Wait for queued Prompt 2 to drain and execute EXACTLY ONCE.
    wait_until(
        Duration::from_secs(5),
        "queued Prompt 2 drains and settles cleanly after pre-TTFT cancel",
        || {
            drain_ready_session_queues(fx.state());
            let q = check(fx.owner_request("GET", &queue_path, None), 200);
            fx.mock_state()["prompt_count"] == 2
                && q["queue"].as_array().unwrap().is_empty()
                && q["is_busy"] == false
        },
    );

    // Extra drain pass to confirm Prompt 2 is never re-dispatched.
    drain_ready_session_queues(fx.state());
    std::thread::sleep(Duration::from_millis(50));

    let final_mock = fx.mock_state();
    assert_eq!(final_mock["cancel_count"], 1);
    assert_eq!(final_mock["cancel_before_prompt_2"], true);
    assert_eq!(final_mock["prompt_count"], 2);
    assert_eq!(final_mock["max_concurrent_prompts"], 1);
    let prompts = final_mock["prompts"].as_array().unwrap();
    assert_eq!(prompts.len(), 2);
    assert_eq!(prompts[0]["text"], "Prompt 1 held before first chunk");
    assert_eq!(prompts[0]["clientRequestId"], req_1);
    assert_eq!(prompts[1]["text"], "Prompt 2 queued behind pre-TTFT cancel");
    let stop_reasons = final_mock["turn_stop_reasons"].as_array().unwrap();
    assert_eq!(
        stop_reasons,
        &vec![
            json!({"turn_num": 1, "stopReason": "cancelled"}),
            json!({"turn_num": 2, "stopReason": "end_turn"}),
        ]
    );
}

// ===========================================================================
// Scenario 13: Tool-First Pending Permission Interrupt & Busy Teardown Recovery
// ===========================================================================

#[test]
fn acp_tool_first_pending_permission_interrupt_and_busy_teardown_recovery() {
    let session_uuid = "dddddddd-dddd-4ddd-8ddd-ddddddddddd1";
    let mut fx_control_seed = json!({
        "session_id": session_uuid,
        "prompt_mode": "tool_first_permission",
    });
    let fx = QualificationFixture::new(fx_control_seed.clone());
    let marker_1 = fx.cwd.join("tool_first_marker_1.txt");
    let marker_2 = fx.cwd.join("tool_first_marker_2.txt");
    fx_control_seed["tool_marker_path"] = json!(marker_1.to_string_lossy().into_owned());
    fx.update_control(fx_control_seed);

    fx.set_acp_opt_in(true);
    let hosted_id = fx.spin_up_acp_ok("qual-tool-first");
    let prompt_path = format!("{SESSIONS}/{hosted_id}/prompt");
    let queue_path = format!("{SESSIONS}/{hosted_id}/queue");
    let perms_path = format!("{SESSIONS}/{hosted_id}/permissions");
    let interrupt_path = format!("{SESSIONS}/{hosted_id}/interrupt");
    let decommission_path = format!("{SESSIONS}/{hosted_id}/decommission");

    let driver = fx.driver();
    let mut ws_rx = fx.state().subscribe();
    let mut ws_events = Vec::new();

    // -----------------------------------------------------------------------
    // Part A: Tool-first pending permission interrupt + queued Prompt 2
    // -----------------------------------------------------------------------
    check(
        fx.owner_request(
            "POST",
            &prompt_path,
            Some(json!({"prompt": "Prompt 1 tool-first permission before TTFT"})),
        ),
        200,
    );

    wait_until(
        Duration::from_secs(5),
        "Part A WS acp.permission_requested and GET /permissions non-empty for perm-tf-1",
        || {
            drain_ready_session_queues(fx.state());
            drain_ws_events(&mut ws_rx, &mut ws_events);
            let ws_seen = ws_events.iter().any(|f| {
                f.channel == ACP_WS_CHANNEL
                    && f.event == ACP_EVENT_PERMISSION_REQUESTED
                    && f.data["session_id"] == hosted_id
                    && f.data["permission"]["request"]["request_id"] == "perm-tf-1"
            });
            if !ws_seen {
                return false;
            }
            let p = check(fx.owner_request("GET", &perms_path, None), 200);
            p["permissions"]
                .as_array()
                .unwrap()
                .iter()
                .any(|item| item["request"]["request_id"] == "perm-tf-1")
        },
    );
    assert_eq!(
        driver.active_turn_id(),
        None,
        "tool-first permission prompt must have no server-assigned native turn_id"
    );
    assert!(
        matches!(
            driver.active_interrupt_target(),
            Some(ActiveInterruptTarget::InFlightRequestId(_))
        ),
        "tool-first permission prompt must expose InFlightRequestId target: {:?}",
        driver.active_interrupt_target()
    );

    // Enqueue Prompt 2 behind Prompt 1 and switch mock to normal mode for Prompt 2.
    check(
        fx.owner_request(
            "POST",
            &prompt_path,
            Some(json!({"prompt": "Prompt 2 after tool-first interrupt"})),
        ),
        200,
    );
    fx.update_control(json!({
        "session_id": session_uuid,
        "prompt_mode": "normal",
    }));

    // Interrupt Prompt 1 -> 200 with turn_id: null in HTTP and WS.
    let int_a = check(fx.owner_request("POST", &interrupt_path, None), 200);
    assert_eq!(int_a["session_id"], hosted_id);
    assert_eq!(int_a["interrupted"], true);
    assert_eq!(int_a["method"], "acp");
    assert_eq!(
        int_a.get("turn_id"),
        Some(&Value::Null),
        "Part A tool-first interrupt must explicitly carry turn_id: null: {int_a:?}"
    );

    wait_until(
        Duration::from_secs(5),
        "Part A acp.permission_resolved(cancelled_or_expired) for perm-tf-1",
        || {
            drain_ready_session_queues(fx.state());
            drain_ws_events(&mut ws_rx, &mut ws_events);
            ws_events.iter().any(|f| {
                f.channel == ACP_WS_CHANNEL
                    && f.event == ACP_EVENT_PERMISSION_RESOLVED
                    && f.data["session_id"] == hosted_id
                    && f.data["permission_id"] == "perm-tf-1"
                    && f.data["outcome"] == "cancelled_or_expired"
            })
        },
    );

    // GET /permissions empty (and second poll emits zero duplicates).
    assert_eq!(
        check(fx.owner_request("GET", &perms_path, None), 200)["permissions"],
        json!([])
    );
    assert_eq!(
        check(fx.owner_request("GET", &perms_path, None), 200)["permissions"],
        json!([])
    );

    // Wait for queued Prompt 2 to execute EXACTLY ONCE and settle idle.
    wait_until(
        Duration::from_secs(5),
        "Part A queued Prompt 2 executes once and settles idle",
        || {
            drain_ready_session_queues(fx.state());
            let q = check(fx.owner_request("GET", &queue_path, None), 200);
            fx.mock_state()["prompt_count"] == 2
                && q["queue"].as_array().unwrap().is_empty()
                && q["is_busy"] == false
        },
    );
    drain_ws_events(&mut ws_rx, &mut ws_events);

    let int_a_ws: Vec<_> = ws_events
        .iter()
        .filter(|f| {
            f.channel == "sessions"
                && f.event == "session.interrupted"
                && f.data["session_id"] == hosted_id
        })
        .collect();
    assert_eq!(int_a_ws.len(), 1, "{int_a_ws:?}");
    assert_eq!(int_a_ws[0].data.get("turn_id"), Some(&Value::Null));

    let resolved_tf_1: Vec<_> = ws_events
        .iter()
        .filter(|f| {
            f.channel == ACP_WS_CHANNEL
                && f.event == ACP_EVENT_PERMISSION_RESOLVED
                && f.data["session_id"] == hosted_id
                && f.data["permission_id"] == "perm-tf-1"
        })
        .collect();
    assert_eq!(
        resolved_tf_1.len(),
        1,
        "perm-tf-1 must emit acp.permission_resolved(cancelled_or_expired) exactly once: {resolved_tf_1:?}"
    );
    assert_eq!(resolved_tf_1[0].data["outcome"], "cancelled_or_expired");
    assert!(
        !marker_1.exists(),
        "tool-first permission cancelled by interrupt must leave ZERO tool side-effect"
    );

    let mock_after_a = fx.mock_state();
    assert_eq!(mock_after_a["cancel_count"], 1);
    assert_eq!(mock_after_a["cancel_before_prompt_2"], true);
    assert_eq!(mock_after_a["prompt_count"], 2);
    assert_eq!(mock_after_a["max_concurrent_prompts"], 1);
    let perm_resps_a = mock_after_a["permission_responses"].as_array().unwrap();
    assert_eq!(
        perm_resps_a.len(),
        1,
        "mock must receive exactly 1 permission cancellation response (zero duplicates): {perm_resps_a:?}"
    );
    assert_eq!(perm_resps_a[0]["id"], "perm-tf-1");
    assert_eq!(perm_resps_a[0]["outcome"], json!({"outcome": "cancelled"}));
    assert!(perm_resps_a[0]["optionId"].is_null());
    assert_eq!(
        mock_after_a["prompts"][1]["text"],
        "Prompt 2 after tool-first interrupt"
    );

    // -----------------------------------------------------------------------
    // Part B: Tool-first busy teardown recovery (409 -> 200 -> 200)
    // -----------------------------------------------------------------------
    fx.update_control(json!({
        "session_id": session_uuid,
        "prompt_mode": "tool_first_permission",
        "tool_marker_path": marker_2.to_string_lossy().into_owned(),
    }));
    check(
        fx.owner_request(
            "POST",
            &prompt_path,
            Some(json!({"prompt": "Prompt 3 tool-first permission before teardown"})),
        ),
        200,
    );

    wait_until(
        Duration::from_secs(5),
        "Part B pending permission perm-tf-3 arrives",
        || {
            drain_ready_session_queues(fx.state());
            drain_ws_events(&mut ws_rx, &mut ws_events);
            let p = check(fx.owner_request("GET", &perms_path, None), 200);
            p["permissions"]
                .as_array()
                .unwrap()
                .iter()
                .any(|item| item["request"]["request_id"] == "perm-tf-3")
        },
    );
    assert_eq!(
        driver.active_turn_id(),
        None,
        "Part B tool-first permission prompt must also have no native turn_id"
    );

    // Busy teardown MUST fail closed with 409 acp_queue_busy.
    let busy_teardown = check(
        fx.owner_request(
            "POST",
            &decommission_path,
            Some(json!({"mode": "teardown"})),
        ),
        409,
    );
    assert_eq!(busy_teardown["code"], "acp_queue_busy");

    // Interrupt Prompt 3 -> 200 with turn_id: null.
    let int_b = check(fx.owner_request("POST", &interrupt_path, None), 200);
    assert_eq!(int_b["session_id"], hosted_id);
    assert_eq!(int_b["interrupted"], true);
    assert_eq!(int_b["method"], "acp");
    assert_eq!(
        int_b.get("turn_id"),
        Some(&Value::Null),
        "Part B tool-first interrupt must explicitly carry turn_id: null: {int_b:?}"
    );

    wait_until(
        Duration::from_secs(5),
        "Part B acp.permission_resolved(cancelled_or_expired) for perm-tf-3",
        || {
            drain_ready_session_queues(fx.state());
            drain_ws_events(&mut ws_rx, &mut ws_events);
            ws_events.iter().any(|f| {
                f.channel == ACP_WS_CHANNEL
                    && f.event == ACP_EVENT_PERMISSION_RESOLVED
                    && f.data["session_id"] == hosted_id
                    && f.data["permission_id"] == "perm-tf-3"
                    && f.data["outcome"] == "cancelled_or_expired"
            })
        },
    );

    // Queue settles completely idle and permissions are empty.
    wait_until(
        Duration::from_secs(5),
        "Part B queue settles idle with empty permissions",
        || {
            drain_ready_session_queues(fx.state());
            let q = check(fx.owner_request("GET", &queue_path, None), 200);
            let p = check(fx.owner_request("GET", &perms_path, None), 200);
            q["queue"].as_array().unwrap().is_empty()
                && q["is_busy"] == false
                && p["permissions"].as_array().unwrap().is_empty()
        },
    );
    assert_eq!(
        check(fx.owner_request("GET", &perms_path, None), 200)["permissions"],
        json!([])
    );
    drain_ws_events(&mut ws_rx, &mut ws_events);

    let int_all_ws: Vec<_> = ws_events
        .iter()
        .filter(|f| {
            f.channel == "sessions"
                && f.event == "session.interrupted"
                && f.data["session_id"] == hosted_id
        })
        .collect();
    assert_eq!(int_all_ws.len(), 2, "{int_all_ws:?}");
    assert!(
        int_all_ws
            .iter()
            .all(|f| f.data.get("turn_id") == Some(&Value::Null))
    );

    let resolved_tf_3: Vec<_> = ws_events
        .iter()
        .filter(|f| {
            f.channel == ACP_WS_CHANNEL
                && f.event == ACP_EVENT_PERMISSION_RESOLVED
                && f.data["session_id"] == hosted_id
                && f.data["permission_id"] == "perm-tf-3"
        })
        .collect();
    assert_eq!(
        resolved_tf_3.len(),
        1,
        "perm-tf-3 must emit acp.permission_resolved(cancelled_or_expired) exactly once: {resolved_tf_3:?}"
    );
    assert_eq!(resolved_tf_3[0].data["outcome"], "cancelled_or_expired");
    assert!(
        !marker_2.exists(),
        "Part B cancelled tool-first permission must leave ZERO tool side-effect"
    );

    let mock_before_teardown = fx.mock_state();
    assert_eq!(mock_before_teardown["cancel_count"], 2);
    assert_eq!(mock_before_teardown["prompt_count"], 3);
    assert!(
        mock_before_teardown
            .get("protocol_violations")
            .and_then(Value::as_array)
            .is_none_or(Vec::is_empty),
        "unexpected mock protocol violations: {mock_before_teardown:?}"
    );
    let perm_resps_b = mock_before_teardown["permission_responses"]
        .as_array()
        .unwrap();
    assert_eq!(
        perm_resps_b.len(),
        2,
        "expected exactly 1 cancellation response per tool-first permission: {perm_resps_b:?}"
    );
    assert_eq!(perm_resps_b[1]["id"], "perm-tf-3");
    assert_eq!(perm_resps_b[1]["outcome"], json!({"outcome": "cancelled"}));
    assert!(perm_resps_b[1]["optionId"].is_null());

    // Retry teardown -> 200 decommissioned, unregistered: true, runtime_stopped: true.
    let mut teardown = None;
    wait_until(
        Duration::from_secs(5),
        "Part B retry POST /decommission teardown succeeds cleanly",
        || {
            let resp = fx.owner_request(
                "POST",
                &decommission_path,
                Some(json!({"mode": "teardown"})),
            );
            let body = resp.json_value().unwrap();
            if resp.status == 409 && body["code"] == "acp_queue_busy" {
                return false;
            }
            assert_eq!(resp.status, 200, "{body:?}");
            teardown = Some(body);
            true
        },
    );
    let teardown = teardown.expect("teardown succeeded");
    assert_eq!(teardown["status"], "decommissioned");
    assert_eq!(teardown["unregistered"], true);
    assert_eq!(teardown["runtime_stopped"], true);

    let sessions = check(fx.owner_request("GET", SESSIONS, None), 200);
    assert!(
        sessions["sessions"]
            .as_array()
            .unwrap()
            .iter()
            .all(|s| s["id"] != hosted_id),
        "decommissioned ACP session must disappear from /api/v1/sessions: {sessions}"
    );
}

// ===========================================================================
// Scenario 14: ACP Transcript Streaming, Private Reasoning Exclusion,
//              session/load Replay Zero Duplication, session/resume Partial & ?limit=
// ===========================================================================

fn assert_valid_opaque_acp_entry_key<'a>(value: &'a Value, label: &str) -> &'a str {
    let key = value
        .as_str()
        .unwrap_or_else(|| panic!("{label}: expected string entry_key, got {value}"));
    assert_eq!(
        key.len(),
        41,
        "{label}: expected 41-char opaque ACP entry_key, got {key:?}"
    );
    let hex = key
        .strip_prefix("acp-turn-")
        .unwrap_or_else(|| panic!("{label}: missing acp-turn- prefix on {key:?}"));
    assert!(
        hex.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
        "{label}: expected 32 lowercase hex chars in {key:?}"
    );
    key
}

fn find_session_row<'a>(sessions: &'a Value, id: &str) -> &'a Value {
    sessions["sessions"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["id"] == id)
        .unwrap_or_else(|| panic!("session row `{id}` missing in {sessions}"))
}

#[test]
fn acp_transcript_streaming_private_thought_exclusion_load_replay_resume_partial_and_limit() {
    let session_uuid = "eeeeeeee-eeee-4eee-8eee-eeeeeeeeeee1";
    let mut fx = QualificationFixture::new(json!({
        "session_id": session_uuid,
        "prompt_mode": "stream_held_with_thought",
        "release_stream_turn_1": false,
    }));

    fx.set_acp_opt_in(true);
    let hosted_id = fx.spin_up_acp_ok("qual-tx-stream");
    let prompt_path = format!("{SESSIONS}/{hosted_id}/prompt");
    let queue_path = format!("{SESSIONS}/{hosted_id}/queue");
    let tx_path = format!("{SESSIONS}/{hosted_id}/transcript");

    // 1. Freshly spun-up ACP seat returns verified empty 200 transcript.
    let initial = check(fx.owner_request("GET", &tx_path, None), 200);
    let epoch_1 = initial["transcript_epoch"]
        .as_str()
        .expect("initial transcript_epoch")
        .to_string();
    assert!(!epoch_1.is_empty());
    assert_eq!(initial["session_id"], hosted_id);
    assert_eq!(initial["resolved_session_id"], hosted_id);
    assert_eq!(initial["acp_session_id"], session_uuid);
    assert_eq!(initial["turns"], json!([]));
    assert_eq!(initial["total_turns"], 0);
    assert!(initial["context_usage"].is_null());
    assert!(initial["quota_usage"].is_null());
    assert_eq!(initial["transcript_availability"], "available");
    assert_eq!(initial["transcript_truncated"], false);
    assert_eq!(initial["is_busy"], false);
    assert_eq!(initial["is_working"], false);
    assert_eq!(initial["in_flight_unconfirmed"], false);
    assert_eq!(initial["queue"], json!([]));
    assert_eq!(initial["uncertain_permission_fences"], json!([]));
    assert_eq!(initial["uncertain_permission_fences_count"], 0);
    let sessions_initial = check(fx.owner_request("GET", SESSIONS, None), 200);
    let row_initial = find_session_row(&sessions_initial, &hosted_id);
    assert_eq!(row_initial["acp_transcript_epoch"], epoch_1);
    assert_eq!(row_initial["is_busy"], false);
    assert_eq!(row_initial["is_working"], false);
    assert_eq!(row_initial["in_flight_unconfirmed"], false);

    // 2. Turn 1 held mid-stream after agent_thought_chunk + partial agent_message_chunk("part-1 ").
    check(
        fx.owner_request(
            "POST",
            &prompt_path,
            Some(json!({"prompt": "Operator turn 1 prompt"})),
        ),
        200,
    );

    let mut mid_tx = Value::Null;
    wait_until(
        Duration::from_secs(5),
        "mid-stream GET /transcript shows Operator prompt + partial 'part-1 ' while busy",
        || {
            drain_ready_session_queues(fx.state());
            let body = check(fx.owner_request("GET", &tx_path, None), 200);
            let turns = body["turns"].as_array().unwrap();
            if turns.len() == 2
                && turns[1]["content"] == "part-1 "
                && body["context_usage"]["used_tokens"] == 1234
            {
                mid_tx = body;
                true
            } else {
                false
            }
        },
    );
    assert_eq!(mid_tx["resolved_session_id"], hosted_id);
    assert_eq!(mid_tx["acp_session_id"], session_uuid);
    assert_eq!(mid_tx["transcript_epoch"], epoch_1);
    assert_eq!(mid_tx["transcript_availability"], "available");
    assert_eq!(mid_tx["is_busy"], true);
    assert_eq!(mid_tx["is_working"], true);
    assert_eq!(mid_tx["total_turns"], 2);
    assert_eq!(mid_tx["turns"][0]["index"], 0);
    assert_eq!(mid_tx["turns"][0]["role"], "user");
    assert_eq!(mid_tx["turns"][0]["content"], "Operator turn 1 prompt");
    assert_eq!(mid_tx["turns"][0]["streaming"], false);
    assert!(mid_tx["turns"][0].get("thinking").is_none());
    let mid_key_0 =
        assert_valid_opaque_acp_entry_key(&mid_tx["turns"][0]["entry_key"], "mid turn 0")
            .to_string();
    assert_eq!(mid_tx["turns"][1]["index"], 1);
    assert_eq!(mid_tx["turns"][1]["role"], "assistant");
    assert_eq!(mid_tx["turns"][1]["content"], "part-1 ");
    assert_eq!(mid_tx["turns"][1]["streaming"], true);
    assert!(mid_tx["turns"][1].get("thinking").is_none());
    let mid_key_1 =
        assert_valid_opaque_acp_entry_key(&mid_tx["turns"][1]["entry_key"], "mid turn 1")
            .to_string();
    assert_ne!(mid_key_0, mid_key_1);
    let sessions_mid = check(fx.owner_request("GET", SESSIONS, None), 200);
    let row_mid = find_session_row(&sessions_mid, &hosted_id);
    assert_eq!(row_mid["acp_transcript_epoch"], epoch_1);
    assert_eq!(row_mid["is_busy"], true);
    assert_eq!(row_mid["is_working"], true);
    assert_eq!(
        mid_tx["context_usage"],
        json!({"used_tokens": 1234, "max_tokens": 200000, "source": "reported"})
    );
    assert!(
        !mid_tx.to_string().contains("PRIVATE_REASONING"),
        "private reasoning leaked into mid-stream transcript: {mid_tx}"
    );

    // 3. Release final chunk ("part-2") + PromptResult -> repeated polls return exact 2 turns once.
    fx.update_control(json!({
        "session_id": session_uuid,
        "prompt_mode": "stream_held_with_thought",
        "release_stream_turn_1": true,
    }));
    wait_until(
        Duration::from_secs(5),
        "Turn 1 settles idle with full streamed assistant reply",
        || {
            drain_ready_session_queues(fx.state());
            let q = check(fx.owner_request("GET", &queue_path, None), 200);
            q["queue"].as_array().unwrap().is_empty() && q["is_busy"] == false
        },
    );
    for _ in 0..2 {
        let settled = check(fx.owner_request("GET", &tx_path, None), 200);
        assert_eq!(settled["transcript_epoch"], epoch_1);
        assert_eq!(settled["transcript_availability"], "available");
        assert_eq!(settled["is_busy"], false);
        assert_eq!(settled["is_working"], false);
        assert_eq!(settled["total_turns"], 2);
        let turns = settled["turns"].as_array().unwrap();
        assert_eq!(turns.len(), 2, "{settled}");
        assert_eq!(turns[0]["role"], "user");
        assert_eq!(turns[0]["content"], "Operator turn 1 prompt");
        assert_eq!(turns[0]["entry_key"], mid_key_0);
        assert_eq!(turns[0]["streaming"], false);
        assert_eq!(turns[1]["role"], "assistant");
        assert_eq!(turns[1]["content"], "part-1 part-2");
        assert_eq!(turns[1]["entry_key"], mid_key_1);
        assert_eq!(turns[1]["streaming"], false);
        assert!(turns[0].get("thinking").is_none());
        assert!(turns[1].get("thinking").is_none());
        assert!(
            !settled.to_string().contains("PRIVATE_REASONING"),
            "private reasoning leaked into settled transcript: {settled}"
        );
    }

    // 4. Simulate Hub restart -> boot reconciliation via exact-session `session/load` replays
    //    history (including agent_thought_chunk) with ZERO duplicates and ZERO private reasoning.
    fx.update_control(json!({
        "session_id": session_uuid,
        "prompt_mode": "normal",
    }));
    fx.simulate_hub_restart_and_reconcile();
    assert_eq!(fx.mock_state()["session_load_count"], 1);
    assert_eq!(fx.mock_state()["session_load_ids"], json!([session_uuid]));

    let replayed = check(fx.owner_request("GET", &tx_path, None), 200);
    let epoch_load = replayed["transcript_epoch"]
        .as_str()
        .expect("replayed transcript_epoch")
        .to_string();
    assert_ne!(
        epoch_load, epoch_1,
        "cold-boot session/load must mint a fresh transcript_epoch"
    );
    assert_eq!(replayed["resolved_session_id"], hosted_id);
    assert_eq!(replayed["acp_session_id"], session_uuid);
    assert_eq!(replayed["transcript_availability"], "available");
    assert_eq!(replayed["is_busy"], false);
    assert_eq!(replayed["is_working"], false);
    assert_eq!(replayed["total_turns"], 2);
    let replayed_turns = replayed["turns"].as_array().unwrap();
    assert_eq!(replayed_turns.len(), 2, "{replayed}");
    assert_eq!(replayed_turns[0]["role"], "user");
    assert_eq!(replayed_turns[0]["content"], "Operator turn 1 prompt");
    let load_key_0 =
        assert_valid_opaque_acp_entry_key(&replayed_turns[0]["entry_key"], "load turn 0");
    assert_ne!(load_key_0, mid_key_0);
    assert_eq!(replayed_turns[0]["streaming"], false);
    assert_eq!(replayed_turns[1]["role"], "assistant");
    assert_eq!(replayed_turns[1]["content"], "part-1 part-2");
    let load_key_1 =
        assert_valid_opaque_acp_entry_key(&replayed_turns[1]["entry_key"], "load turn 1");
    assert_ne!(load_key_1, mid_key_1);
    assert_eq!(replayed_turns[1]["streaming"], false);
    assert!(
        !replayed.to_string().contains("PRIVATE_REASONING"),
        "private reasoning leaked after session/load replay: {replayed}"
    );
    let sessions_load = check(fx.owner_request("GET", SESSIONS, None), 200);
    assert_eq!(
        find_session_row(&sessions_load, &hosted_id)["acp_transcript_epoch"],
        epoch_load
    );

    // 5. Send Turn 2 and verify bounded `?limit=` tail slicing preserves `total_turns` & indices.
    check(
        fx.owner_request(
            "POST",
            &prompt_path,
            Some(json!({"prompt": "Operator turn 2 prompt"})),
        ),
        200,
    );
    wait_until(
        Duration::from_secs(5),
        "Turn 2 settles idle after session/load",
        || {
            drain_ready_session_queues(fx.state());
            let q = check(fx.owner_request("GET", &queue_path, None), 200);
            fx.mock_state()["prompt_count"] == 2
                && q["queue"].as_array().unwrap().is_empty()
                && q["is_busy"] == false
        },
    );
    let limited = check(
        fx.owner_request("GET", &format!("{tx_path}?limit=2"), None),
        200,
    );
    assert_eq!(limited["transcript_epoch"], epoch_load);
    assert_eq!(limited["total_turns"], 4);
    let limited_turns = limited["turns"].as_array().unwrap();
    assert_eq!(limited_turns.len(), 2);
    assert_eq!(limited_turns[0]["index"], 2);
    assert_eq!(limited_turns[0]["role"], "user");
    assert_eq!(limited_turns[0]["content"], "Operator turn 2 prompt");
    assert_eq!(limited_turns[1]["index"], 3);
    assert_eq!(limited_turns[1]["role"], "assistant");
    assert_eq!(limited_turns[1]["content"], "Ack: Operator turn 2 prompt");

    let all_tx = check(
        fx.owner_request("GET", &format!("{tx_path}?limit=all"), None),
        200,
    );
    assert_eq!(all_tx["total_turns"], 4);
    assert_eq!(all_tx["turns"].as_array().unwrap().len(), 4);
    assert_eq!(
        limited_turns[0]["entry_key"], all_tx["turns"][2]["entry_key"],
        "?limit=2 must preserve opaque entry_key for turn 2"
    );
    assert_eq!(
        limited_turns[1]["entry_key"], all_tx["turns"][3]["entry_key"],
        "?limit=2 must preserve opaque entry_key for turn 3"
    );

    // 6. Explicit POST /hosted-sessions/:id/restart (`session/resume`) honestly reports
    //    `transcript_availability == "partial"`, then cleanly displays a new turn.
    check(
        fx.owner_request(
            "POST",
            &format!("/api/v1/hosted-sessions/{hosted_id}/restart"),
            None,
        ),
        200,
    );
    assert_eq!(fx.mock_state()["session_resume_count"], 1);
    let post_resume = check(fx.owner_request("GET", &tx_path, None), 200);
    let epoch_resume = post_resume["transcript_epoch"]
        .as_str()
        .expect("post-resume transcript_epoch")
        .to_string();
    assert_ne!(epoch_resume, epoch_load);
    assert_ne!(epoch_resume, epoch_1);
    assert_eq!(post_resume["transcript_availability"], "partial");
    assert_eq!(post_resume["turns"], json!([]));
    assert_eq!(post_resume["total_turns"], 0);
    assert_eq!(post_resume["resolved_session_id"], hosted_id);
    assert_eq!(post_resume["acp_session_id"], session_uuid);
    let sessions_resume = check(fx.owner_request("GET", SESSIONS, None), 200);
    assert_eq!(
        find_session_row(&sessions_resume, &hosted_id)["acp_transcript_epoch"],
        epoch_resume
    );

    check(
        fx.owner_request(
            "POST",
            &prompt_path,
            Some(json!({"prompt": "Post-resume turn 3"})),
        ),
        200,
    );
    wait_until(
        Duration::from_secs(5),
        "Turn 3 after session/resume settles idle",
        || {
            drain_ready_session_queues(fx.state());
            let q = check(fx.owner_request("GET", &queue_path, None), 200);
            fx.mock_state()["prompt_count"] == 3
                && q["queue"].as_array().unwrap().is_empty()
                && q["is_busy"] == false
        },
    );
    let after_resume_turn = check(fx.owner_request("GET", &tx_path, None), 200);
    assert_eq!(after_resume_turn["transcript_epoch"], epoch_resume);
    assert_eq!(after_resume_turn["transcript_availability"], "partial");
    assert_eq!(after_resume_turn["is_working"], false);
    assert_eq!(after_resume_turn["total_turns"], 2);
    assert_eq!(after_resume_turn["turns"][0]["role"], "user");
    assert_eq!(
        after_resume_turn["turns"][0]["content"],
        "Post-resume turn 3"
    );
    let resume_key_0 =
        assert_valid_opaque_acp_entry_key(&after_resume_turn["turns"][0]["entry_key"], "resume 0");
    assert_ne!(resume_key_0, load_key_0);
    assert_ne!(resume_key_0, mid_key_0);
    assert_eq!(after_resume_turn["turns"][0]["streaming"], false);
    assert_eq!(after_resume_turn["turns"][1]["role"], "assistant");
    assert_eq!(
        after_resume_turn["turns"][1]["content"],
        "Ack: Post-resume turn 3"
    );
    let resume_key_1 =
        assert_valid_opaque_acp_entry_key(&after_resume_turn["turns"][1]["entry_key"], "resume 1");
    assert_ne!(resume_key_1, load_key_1);
    assert_ne!(resume_key_1, mid_key_1);
    assert_eq!(after_resume_turn["turns"][1]["streaming"], false);
}

// ===========================================================================
// Scenario 15: End-to-End Split Old Reply + Coalesced Fresh Reply +
//              session/load Replay Zero Duplication
// ===========================================================================

#[test]
fn acp_transcript_split_old_reply_coalesced_fresh_reply_and_load_replay_zero_duplication() {
    let session_uuid = "eeeeeeee-eeee-4eee-8eee-eeeeeeeeeee2";
    let mut fx = QualificationFixture::new(json!({
        "session_id": session_uuid,
        "prompt_mode": "split_old_coalesced_fresh",
    }));

    fx.set_acp_opt_in(true);
    let hosted_id = fx.spin_up_acp_ok("qual-tx-split");
    let prompt_path = format!("{SESSIONS}/{hosted_id}/prompt");
    let queue_path = format!("{SESSIONS}/{hosted_id}/queue");
    let tx_path = format!("{SESSIONS}/{hosted_id}/transcript");

    // 1. Send Turn 1 -> emits M1 part 1 ("old-a "), finishes Turn 1, and prefix-buffers M1
    //    part 2 ("old-b") minus closing bytes into stdout BEFORE Turn 2 arrives.
    check(
        fx.owner_request("POST", &prompt_path, Some(json!({"prompt": "P1"}))),
        200,
    );
    wait_until(
        Duration::from_secs(5),
        "Turn 1 settles and mock writes pre-cut M1 part 2 prefix bytes",
        || {
            drain_ready_session_queues(fx.state());
            let q = check(fx.owner_request("GET", &queue_path, None), 200);
            fx.mock_state()["split_prefix_sent"] == true
                && q["queue"].as_array().unwrap().is_empty()
                && q["is_busy"] == false
        },
    );
    let after_t1 = check(fx.owner_request("GET", &tx_path, None), 200);
    assert_eq!(after_t1["total_turns"], 2);
    assert_eq!(after_t1["turns"][0]["content"], "P1");
    assert_eq!(after_t1["turns"][1]["content"], "old-a ");

    // 2. Send Turn 2 -> acp-client pre-LF cut drains M1 part 2 prefix into Turn 1's epoch,
    //    then mock writes M1 part 2 closing bytes AND M2 ("fresh-reply") in ONE coalesced write!
    check(
        fx.owner_request("POST", &prompt_path, Some(json!({"prompt": "P2"}))),
        200,
    );
    wait_until(
        Duration::from_secs(5),
        "Turn 2 settles after coalesced split-old + fresh-reply write",
        || {
            drain_ready_session_queues(fx.state());
            let q = check(fx.owner_request("GET", &queue_path, None), 200);
            fx.mock_state()["prompt_count"] == 2
                && q["queue"].as_array().unwrap().is_empty()
                && q["is_busy"] == false
        },
    );

    let assert_exact_four_turns = |label: &str, body: &Value| {
        assert_eq!(
            body["transcript_availability"], "available",
            "{label}: {body}"
        );
        assert_eq!(body["total_turns"], 4, "{label}: {body}");
        let turns = body["turns"].as_array().unwrap();
        assert_eq!(turns.len(), 4, "{label}: {body}");
        let pairs: Vec<(u64, &str, &str)> = turns
            .iter()
            .map(|t| {
                assert!(t.get("thinking").is_none(), "{label}: {t}");
                (
                    t["index"].as_u64().unwrap(),
                    t["role"].as_str().unwrap(),
                    t["content"].as_str().unwrap(),
                )
            })
            .collect();
        assert_eq!(
            pairs,
            vec![
                (0, "user", "P1"),
                (1, "assistant", "old-a old-b"),
                (2, "user", "P2"),
                (3, "assistant", "fresh-reply"),
            ],
            "{label}: split old reply must stay in Turn 1 and coalesced fresh reply in Turn 2"
        );
        assert!(
            !body.to_string().contains("REPLAY_SECRET_SPLIT"),
            "{label}: private thought leaked: {body}"
        );
    };

    let live_tx = check(fx.owner_request("GET", &tx_path, None), 200);
    assert_eq!(live_tx["resolved_session_id"], hosted_id);
    assert_eq!(live_tx["acp_session_id"], session_uuid);
    assert_exact_four_turns("live split+coalesced", &live_tx);

    // 3. Simulate Hub restart (`session/load` replay of both turns) -> exact same 4 turns,
    //    ZERO duplication!
    fx.update_control(json!({
        "session_id": session_uuid,
        "prompt_mode": "normal",
    }));
    fx.simulate_hub_restart_and_reconcile();
    assert_eq!(fx.mock_state()["session_load_count"], 1);
    assert_eq!(fx.mock_state()["session_load_ids"], json!([session_uuid]));

    let replayed_tx = check(fx.owner_request("GET", &tx_path, None), 200);
    assert_eq!(replayed_tx["resolved_session_id"], hosted_id);
    assert_eq!(replayed_tx["acp_session_id"], session_uuid);
    assert_exact_four_turns("post-restart session/load replay", &replayed_tx);
}

// ===========================================================================
// Scenario 16: Tool-First Pending Permission Stop + Queued Successor Reply,
//              Access/Wrong-Vendor/Replacement Isolation, S5 & Unconfirmed Parity,
//              and Honest 503 Unavailable
// ===========================================================================

#[test]
fn acp_transcript_tool_first_stop_isolation_uncertainty_parity_and_replacement_isolation() {
    let session_uuid_1 = "eeeeeeee-eeee-4eee-8eee-eeeeeeeeeee3";
    let session_uuid_2 = "eeeeeeee-eeee-4eee-8eee-eeeeeeeeeee4";
    let mut fx = QualificationFixture::new(json!({
        "session_id": session_uuid_1,
        "prompt_mode": "tool_first_permission",
        "emit_thought_before_tool_first": true,
    }));
    let marker = fx.cwd.join("tx_tool_first_marker.txt");
    fx.update_control(json!({
        "session_id": session_uuid_1,
        "prompt_mode": "tool_first_permission",
        "emit_thought_before_tool_first": true,
        "tool_marker_path": marker.to_string_lossy().into_owned(),
    }));

    fx.set_acp_opt_in(true);
    let persona = "qual-tx-iso";
    let hosted_id = fx.spin_up_acp_ok(persona);
    let prompt_path = format!("{SESSIONS}/{hosted_id}/prompt");
    let queue_path = format!("{SESSIONS}/{hosted_id}/queue");
    let perms_path = format!("{SESSIONS}/{hosted_id}/permissions");
    let interrupt_path = format!("{SESSIONS}/{hosted_id}/interrupt");
    let tx_path = format!("{SESSIONS}/{hosted_id}/transcript");

    // -----------------------------------------------------------------------
    // Part A: Tool-first pending permission (with private thought) cancelled by Stop
    //         + queued successor Turn 2 visible reply once, zero tool side-effect
    // -----------------------------------------------------------------------
    check(
        fx.owner_request(
            "POST",
            &prompt_path,
            Some(json!({"prompt": "Turn 1 tool-first cancelled"})),
        ),
        200,
    );
    wait_until(
        Duration::from_secs(5),
        "tool-first permission perm-tf-1 arrives",
        || {
            drain_ready_session_queues(fx.state());
            fx.permission_is_pending(&hosted_id, "perm-tf-1")
        },
    );

    check(
        fx.owner_request(
            "POST",
            &prompt_path,
            Some(json!({"prompt": "Turn 2 queued successor"})),
        ),
        200,
    );
    fx.update_control(json!({
        "session_id": session_uuid_1,
        "prompt_mode": "normal",
    }));

    let stopped = check(fx.owner_request("POST", &interrupt_path, None), 200);
    assert_eq!(stopped["interrupted"], true);
    assert_eq!(stopped.get("turn_id"), Some(&Value::Null));

    wait_until(
        Duration::from_secs(5),
        "queued successor Turn 2 completes and settles idle",
        || {
            drain_ready_session_queues(fx.state());
            let q = check(fx.owner_request("GET", &queue_path, None), 200);
            fx.mock_state()["prompt_count"] == 2
                && q["queue"].as_array().unwrap().is_empty()
                && q["is_busy"] == false
        },
    );
    assert!(
        !marker.exists(),
        "cancelled tool-first permission must leave zero tool side-effect"
    );

    let after_a = check(fx.owner_request("GET", &tx_path, None), 200);
    assert_eq!(after_a["transcript_availability"], "available");
    assert!(
        !after_a.to_string().contains("SECRET_TOOL_THOUGHT"),
        "private thought before tool-first permission must never leak: {after_a}"
    );
    let turns_a = after_a["turns"].as_array().unwrap();
    for turn in turns_a {
        assert!(turn.get("thinking").is_none(), "{turn}");
    }
    let successor_users: Vec<_> = turns_a
        .iter()
        .filter(|t| t["role"] == "user" && t["content"] == "Turn 2 queued successor")
        .collect();
    let successor_replies: Vec<_> = turns_a
        .iter()
        .filter(|t| t["role"] == "assistant" && t["content"] == "Ack: Turn 2 queued successor")
        .collect();
    assert_eq!(successor_users.len(), 1, "{after_a}");
    assert_eq!(successor_replies.len(), 1, "{after_a}");
    assert_eq!(
        turns_a.iter().filter(|t| t["role"] == "assistant").count(),
        1,
        "cancelled Turn 1 must have zero assistant reply: {after_a}"
    );

    // -----------------------------------------------------------------------
    // Part B: Access isolation (401 unauth, Peer 200) & wrong-vendor isolation
    // -----------------------------------------------------------------------
    let unauth = handle_http_request(fx.state(), &HttpRequest::new("GET", &tx_path));
    assert_eq!(unauth.status, 401);

    let peer_tx = check(fx.peer_request("GET", &tx_path, None), 200);
    assert_eq!(peer_tx["turns"], after_a["turns"]);
    assert_eq!(peer_tx["resolved_session_id"], hosted_id);
    assert_eq!(peer_tx["acp_session_id"], session_uuid_1);

    for alias in [persona, session_uuid_1] {
        let alias_tx = check(
            fx.owner_request("GET", &format!("{SESSIONS}/{alias}/transcript"), None),
            200,
        );
        assert_eq!(alias_tx["session_id"], alias);
        assert_eq!(alias_tx["resolved_session_id"], hosted_id);
        assert_eq!(alias_tx["acp_session_id"], session_uuid_1);
        assert_eq!(alias_tx["turns"], after_a["turns"]);
    }

    let wrong_vendor = check(
        fx.owner_request(
            "GET",
            &format!("{SESSIONS}/codex:{persona}/transcript"),
            None,
        ),
        503,
    );
    assert_eq!(wrong_vendor["code"], "transcript_unavailable");

    // -----------------------------------------------------------------------
    // Part C: S5 permission fence parity on 200 (with visible reply text!)
    //         AND on 503 when explicit restart fails (`acp_resume_failed`)
    // -----------------------------------------------------------------------
    fx.update_control(json!({
        "session_id": session_uuid_1,
        "prompt_mode": "permission",
        "permission_reply_stop_reason": "cancelled",
    }));
    check(
        fx.owner_request(
            "POST",
            &prompt_path,
            Some(json!({"prompt": "Turn 3 S5 uncertain permission"})),
        ),
        200,
    );
    wait_until(Duration::from_secs(5), "perm-3 arrives", || {
        drain_ready_session_queues(fx.state());
        fx.permission_is_pending(&hosted_id, "perm-3")
    });
    let perm_resp = check(
        fx.owner_request(
            "POST",
            &format!("{perms_path}/perm-3/respond"),
            Some(json!({"decision": "allow_once"})),
        ),
        200,
    );
    assert_eq!(perm_resp["outcome"], "outcome_unknown");

    wait_until(
        Duration::from_secs(5),
        "Turn 3 settles with S5 permission fence latched",
        || {
            drain_ready_session_queues(fx.state());
            let q = check(fx.owner_request("GET", &queue_path, None), 200);
            q["queue"].as_array().unwrap().is_empty() && q["uncertain_permission_fences_count"] == 1
        },
    );

    // 200 transcript with visible reply text STILL preserves S5 fence & is_busy: true!
    let tx_s5_200 = check(fx.owner_request("GET", &tx_path, None), 200);
    let q_s5_200 = check(fx.owner_request("GET", &queue_path, None), 200);
    let seat_1_epoch = tx_s5_200["transcript_epoch"]
        .as_str()
        .expect("seat 1 transcript_epoch")
        .to_string();
    assert!(
        tx_s5_200["turns"]
            .as_array()
            .unwrap()
            .iter()
            .any(|t| t["role"] == "assistant" && t["content"] == "Ack: Turn 2 queued successor"),
        "{tx_s5_200}"
    );
    assert_eq!(tx_s5_200["is_busy"], true);
    assert_eq!(tx_s5_200["is_working"], false);
    assert_eq!(tx_s5_200["in_flight_unconfirmed"], false);
    assert_eq!(q_s5_200["is_working"], false);
    assert_eq!(tx_s5_200["uncertain_permission_fences_count"], 1);
    assert_eq!(
        tx_s5_200["uncertain_permission_fences"],
        q_s5_200["uncertain_permission_fences"]
    );
    assert_eq!(tx_s5_200["queue"], q_s5_200["queue"]);
    let sessions_s5 = check(fx.owner_request("GET", SESSIONS, None), 200);
    let row_s5 = find_session_row(&sessions_s5, &hosted_id);
    assert_eq!(row_s5["acp_transcript_epoch"], seat_1_epoch);
    assert_eq!(row_s5["is_busy"], true);
    assert_eq!(row_s5["is_working"], false);
    assert_eq!(row_s5["in_flight_unconfirmed"], false);

    // Queue a follow-up prompt and trigger failed explicit restart -> stopped / 503 with fence parity.
    check(
        fx.owner_request(
            "POST",
            &prompt_path,
            Some(json!({"prompt": "Fenced follow-up while stopped"})),
        ),
        200,
    );
    fx.update_control(json!({
        "session_id": session_uuid_1,
        "prompt_mode": "normal",
        "fail_resume_not_found": true,
    }));
    wait_until(
        Duration::from_secs(5),
        "failed explicit restart transitions seat to stopped (acp_resume_failed)",
        || {
            let resp = fx.owner_request(
                "POST",
                &format!("/api/v1/hosted-sessions/{hosted_id}/restart"),
                None,
            );
            let body = resp.json_value().unwrap();
            if resp.status == 409 && body["code"] == "acp_queue_busy" {
                return false;
            }
            assert_eq!(resp.status, 409, "{body:?}");
            assert_eq!(body["code"], "acp_resume_failed", "{body:?}");
            true
        },
    );

    let tx_s5_503 = check(fx.owner_request("GET", &tx_path, None), 503);
    let q_s5_503 = check(fx.owner_request("GET", &queue_path, None), 200);
    assert_eq!(tx_s5_503["code"], "transcript_unavailable");
    assert_eq!(tx_s5_503["reason"], "source_not_available");
    assert_eq!(tx_s5_503["is_busy"], true);
    assert_eq!(tx_s5_503["is_working"], false);
    assert_eq!(q_s5_503["is_working"], false);
    assert!(tx_s5_503.get("transcript_epoch").is_none(), "{tx_s5_503}");
    assert_eq!(tx_s5_503["in_flight_unconfirmed"], false);
    assert_eq!(tx_s5_503["uncertain_permission_fences_count"], 1);
    assert_eq!(
        tx_s5_503["uncertain_permission_fences"],
        q_s5_503["uncertain_permission_fences"]
    );
    assert_eq!(tx_s5_503["queue"], q_s5_503["queue"]);
    assert_eq!(tx_s5_503["queue"].as_array().unwrap().len(), 1);

    // -----------------------------------------------------------------------
    // Part D: Decommission -> old acp_session_id returns 503; replacement ACP
    //         seat on same persona starts verified empty with zero history bleed
    // -----------------------------------------------------------------------
    wait_until(
        Duration::from_secs(5),
        "decommission teardown succeeds",
        || {
            let resp = fx.owner_request(
                "POST",
                &format!("{SESSIONS}/{hosted_id}/decommission"),
                Some(json!({"mode": "teardown"})),
            );
            let body = resp.json_value().unwrap();
            if resp.status == 409 && body["code"] == "acp_queue_busy" {
                return false;
            }
            assert_eq!(resp.status, 200, "{body:?}");
            true
        },
    );
    let old_id_503 = check(
        fx.owner_request(
            "GET",
            &format!("{SESSIONS}/{session_uuid_1}/transcript"),
            None,
        ),
        503,
    );
    assert_eq!(old_id_503["code"], "transcript_unavailable");
    assert!(old_id_503.get("transcript_epoch").is_none(), "{old_id_503}");

    fx.update_control(json!({
        "session_id": session_uuid_2,
        "prompt_mode": "normal",
    }));
    let replacement_id = fx.spin_up_acp_ok(persona);
    assert_eq!(replacement_id, hosted_id);

    // Old acp_session_id STILL returns 503!
    let old_id_still_503 = check(
        fx.owner_request(
            "GET",
            &format!("{SESSIONS}/{session_uuid_1}/transcript"),
            None,
        ),
        503,
    );
    assert_eq!(old_id_still_503["code"], "transcript_unavailable");
    assert!(
        old_id_still_503.get("transcript_epoch").is_none(),
        "{old_id_still_503}"
    );

    // Replacement seat shows verified empty turns with zero retired history!
    let repl_empty = check(fx.owner_request("GET", &tx_path, None), 200);
    let repl_epoch = repl_empty["transcript_epoch"]
        .as_str()
        .expect("replacement transcript_epoch")
        .to_string();
    assert_ne!(repl_epoch, seat_1_epoch);
    assert_eq!(repl_empty["resolved_session_id"], hosted_id);
    assert_eq!(repl_empty["acp_session_id"], session_uuid_2);
    assert_eq!(repl_empty["turns"], json!([]));
    assert_eq!(repl_empty["total_turns"], 0);
    assert_eq!(repl_empty["transcript_availability"], "available");
    assert_eq!(repl_empty["uncertain_permission_fences_count"], 0);
    assert_eq!(repl_empty["is_busy"], false);
    assert_eq!(repl_empty["is_working"], false);

    // -----------------------------------------------------------------------
    // Part E: Unconfirmed EOF head parity on BOTH 503 (crashed child) AND
    //         200 (after boot reconciliation replays visible assistant text
    //         without clearing inconclusive unconfirmed head)
    // -----------------------------------------------------------------------
    fx.update_control(json!({
        "session_id": session_uuid_2,
        "prompt_mode": "eof_inconclusive_any",
        "drop_now": false,
    }));
    check(
        fx.owner_request(
            "POST",
            &prompt_path,
            Some(json!({"prompt": "Unconfirmed EOF prompt"})),
        ),
        200,
    );
    wait_until(
        Duration::from_secs(5),
        "mock receives inconclusive EOF turn",
        || {
            drain_ready_session_queues(fx.state());
            fx.mock_state()["eof_turn_received"] == true
        },
    );
    fx.update_control(json!({
        "session_id": session_uuid_2,
        "prompt_mode": "eof_inconclusive_any",
        "drop_now": true,
    }));
    wait_until(
        Duration::from_secs(5),
        "EOF transitions queue head to unconfirmed",
        || {
            drain_ready_session_queues(fx.state());
            let q = check(fx.owner_request("GET", &queue_path, None), 200);
            q["in_flight_unconfirmed"] == true
                && q["queue"].as_array().unwrap().iter().any(|item| {
                    !item["retired_acp"].as_bool().unwrap_or(false)
                        && item["delivery_state"] == "unconfirmed"
                })
        },
    );

    // Crashed child (pinned driver still installed returning live Unavailable) -> 503
    // transcript_unavailable WITH exact unconfirmed parity and live identity/epoch scope!
    let tx_eof_503 = check(fx.owner_request("GET", &tx_path, None), 503);
    let q_eof_503 = check(fx.owner_request("GET", &queue_path, None), 200);
    assert_eq!(tx_eof_503["code"], "transcript_unavailable");
    assert_eq!(tx_eof_503["reason"], "source_not_available");
    assert_eq!(tx_eof_503["resolved_session_id"], hosted_id);
    assert_eq!(tx_eof_503["acp_session_id"], session_uuid_2);
    assert_eq!(tx_eof_503["transcript_epoch"], repl_epoch);
    assert_eq!(tx_eof_503["is_busy"], true);
    assert_eq!(tx_eof_503["is_working"], false);
    assert_eq!(q_eof_503["is_working"], false);
    assert_eq!(tx_eof_503["in_flight_unconfirmed"], true);
    assert_eq!(tx_eof_503["queue"], q_eof_503["queue"]);
    assert_eq!(tx_eof_503["queue_epoch"], q_eof_503["queue_epoch"]);

    // Reboot & session/load replay visible assistant text (no clientRequestId correlation):
    // 200 transcript shows visible assistant reply text while STILL keeping
    // `is_busy: true` and `in_flight_unconfirmed: true`!
    fx.update_control(json!({
        "session_id": session_uuid_2,
        "prompt_mode": "normal",
    }));
    fx.simulate_hub_restart_and_reconcile();

    let tx_eof_200 = check(fx.owner_request("GET", &tx_path, None), 200);
    let q_eof_200 = check(fx.owner_request("GET", &queue_path, None), 200);
    let eof_replay_epoch = tx_eof_200["transcript_epoch"]
        .as_str()
        .expect("eof replay transcript_epoch")
        .to_string();
    assert_ne!(eof_replay_epoch, repl_epoch);
    assert_eq!(tx_eof_200["resolved_session_id"], hosted_id);
    assert_eq!(tx_eof_200["acp_session_id"], session_uuid_2);
    assert_eq!(tx_eof_200["transcript_availability"], "available");
    assert!(
        tx_eof_200["turns"]
            .as_array()
            .unwrap()
            .iter()
            .any(|t| t["role"] == "assistant" && t["content"] == "Visible replay text after EOF"),
        "expected replayed visible assistant text: {tx_eof_200}"
    );
    assert_eq!(tx_eof_200["is_busy"], true);
    assert_eq!(tx_eof_200["is_working"], false);
    assert_eq!(q_eof_200["is_working"], false);
    assert_eq!(tx_eof_200["in_flight_unconfirmed"], true);
    assert_eq!(tx_eof_200["queue"], q_eof_200["queue"]);
    assert_eq!(tx_eof_200["queue_epoch"], q_eof_200["queue_epoch"]);
    let sessions_eof = check(fx.owner_request("GET", SESSIONS, None), 200);
    let row_eof = find_session_row(&sessions_eof, &hosted_id);
    assert_eq!(row_eof["acp_transcript_epoch"], eof_replay_epoch);
    assert_eq!(row_eof["is_busy"], true);
    assert_eq!(row_eof["is_working"], false);
    assert_eq!(row_eof["in_flight_unconfirmed"], true);
}
