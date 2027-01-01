use std::collections::{BTreeMap, BTreeSet};

use ferrohost_codex_app_server_client::interactive::{
    ServerEvent, ServerRequestId, ServerRequestToken,
};
use ferrohost_contracts::interactive::{PermissionDecision, PermissionRequest};

use super::*;

const MAX_NATIVE_ID_BYTES: usize = 256;
const MAX_PENDING_CONTROLS: usize = 64;
const MAX_EVIDENCE_TURNS: usize = 256;

pub(super) struct SessionState {
    pub conn: InteractiveConnection,
    pub transcript: CodexTranscriptProjection,
    pub revision: u64,
    pub turns: BTreeMap<String, TurnRecord>,
    pub active_turn: Option<String>,
    pub finished: BTreeSet<String>,
    pub interrupted: BTreeSet<String>,
    pub fenced: bool,
    pub usage: Option<InteractiveUsageSnapshot>,
    permission_nonce: [u8; 16],
    usage_turn: Option<String>,
    tools: BTreeSet<(String, String)>,
    permissions: BTreeMap<String, PendingPermission>,
}

pub(super) struct TurnRecord {
    pub digest: [u8; 32],
    pub attempt: TurnAttempt,
}

pub(super) enum TurnAttempt {
    Preparing(Instant),
    Waiting(RpcRequestId),
    Accepted(String),
    Rejected(&'static str),
    Unknown,
}

impl TurnAttempt {
    pub(super) fn accepted_turn(&self) -> Option<&str> {
        match self {
            Self::Accepted(id) => Some(id),
            _ => None,
        }
    }

    pub(super) fn outcome(&self) -> Option<TurnDeliveryOutcome> {
        match self {
            Self::Accepted(id) => Some(accepted(id.clone())),
            Self::Rejected(reason) => Some(rejected(reason)),
            Self::Unknown => Some(unknown(
                "turn/start",
                "the possible write has no exact proof of acceptance",
            )),
            Self::Preparing(deadline) if Instant::now() >= *deadline => {
                Some(rejected("turn preflight expired before writing"))
            }
            Self::Preparing(_) | Self::Waiting(_) => None,
        }
    }

    fn blocks_new_turn(&self) -> bool {
        match self {
            Self::Preparing(deadline) => Instant::now() < *deadline,
            Self::Waiting(_) | Self::Unknown => true,
            _ => false,
        }
    }
}

struct PendingPermission {
    token: ServerRequestToken,
    request: PermissionRequest,
    item_id: String,
    allow: bool,
    deny: bool,
    written: bool,
}

impl SessionState {
    pub(super) fn new(
        conn: InteractiveConnection,
        transcript: CodexTranscriptProjection,
        permission_nonce: [u8; 16],
    ) -> Self {
        Self {
            conn,
            transcript,
            revision: 0,
            turns: BTreeMap::new(),
            active_turn: None,
            finished: BTreeSet::new(),
            interrupted: BTreeSet::new(),
            fenced: false,
            usage: None,
            permission_nonce,
            usage_turn: None,
            tools: BTreeSet::new(),
            permissions: BTreeMap::new(),
        }
    }

    pub(super) fn change(&mut self) {
        if let Some(next) = self.revision.checked_add(1) {
            self.revision = next;
        } else {
            self.fenced = true;
        }
    }

    pub(super) fn set_active_turn(&mut self, turn: String) {
        if self
            .usage_turn
            .as_deref()
            .is_some_and(|previous| previous != turn)
        {
            self.usage = None;
            self.usage_turn = None;
        }
        self.active_turn = Some(turn);
    }

    pub(super) fn has_unresolved_turn(&self, except: Option<&str>) -> bool {
        self.turns
            .iter()
            .any(|(key, record)| Some(key.as_str()) != except && record.attempt.blocks_new_turn())
    }

    pub(super) fn apply_observation(
        &mut self,
        observation: Observation,
        preparing: Option<&str>,
    ) -> AdapterReadiness {
        use AdapterReadiness::{Busy, ReadyIdle, Unknown};
        if self.fenced || !self.conn.is_open() || self.revision != observation.revision {
            return Unknown;
        }
        let observed_turn = observation.turn;
        match observation.readiness {
            Busy => {
                let Some(turn) = observed_turn else {
                    return Unknown;
                };
                if self.finished.contains(&turn.id) {
                    return Unknown;
                }
                if self.active_turn.as_deref() != Some(&turn.id) {
                    self.set_active_turn(turn.id);
                    self.change();
                }
                Busy
            }
            ReadyIdle => {
                if self.active_turn.as_ref().is_some_and(|active| {
                    observed_turn
                        .as_ref()
                        .is_none_or(|turn| turn.active || active != &turn.id)
                }) {
                    return Busy;
                }
                if self.active_turn.take().is_some() {
                    self.change();
                }
                if self.has_unresolved_turn(preparing)
                    || !self.tools.is_empty()
                    || !self.permissions.is_empty()
                {
                    Busy
                } else {
                    ReadyIdle
                }
            }
            status => status,
        }
    }

    pub(super) fn drain_events(&mut self, binding: &AdapterIdentityBinding) {
        if !self.conn.is_open() {
            self.transcript.mark_gap(binding, PROJECTION_EPOCH);
            return;
        }
        while let Some(event) = self.conn.pop_event() {
            match event {
                ServerEvent::Notification { method, params } => {
                    self.transcript
                        .apply_event(PROJECTION_EPOCH, &method, &params, |_, _| false);
                    self.notification(binding, &method, &params);
                }
                ServerEvent::Request {
                    token,
                    method,
                    params,
                } => self.server_request(binding, token, &method, &params),
            }
        }
    }

    fn notification(&mut self, binding: &AdapterIdentityBinding, method: &str, params: &Value) {
        let Some(thread) = binding.vendor_session_id.as_deref() else {
            return;
        };
        if params["threadId"].as_str() != Some(thread) {
            return;
        }
        match method {
            "turn/started" | "turn/completed" => {
                let Some(turn) = TurnState::parse(&params["turn"], thread) else {
                    self.fenced = true;
                    self.change();
                    return;
                };
                if method == "turn/started" && turn.active {
                    if !self.finished.contains(&turn.id) {
                        if self.active_turn.as_ref().is_some_and(|old| old != &turn.id) {
                            self.fenced = true;
                        } else {
                            self.set_active_turn(turn.id);
                        }
                    }
                } else if method == "turn/completed" && !turn.active {
                    if self.finished.len() >= MAX_EVIDENCE_TURNS
                        && !self.finished.contains(&turn.id)
                    {
                        self.fenced = true;
                    } else {
                        if self.active_turn.as_deref() == Some(&turn.id) {
                            self.active_turn = None;
                        }
                        self.finished.insert(turn.id);
                    }
                } else {
                    self.fenced = true;
                }
                self.change();
            }
            "item/started" | "item/completed" => self.tool_event(
                method == "item/started",
                thread,
                params["turnId"].as_str(),
                &params["item"],
            ),
            "serverRequest/resolved" => {
                let Some(id) = parse_server_id(&params["requestId"]) else {
                    return;
                };
                let key = permission_key(&id, &self.permission_nonce);
                if self.permissions.get(&key).is_some_and(|permission| {
                    permission.token.id() == &id
                        && params
                            .get("turnId")
                            .is_none_or(|turn| turn.as_str() == Some(&permission.request.turn_id))
                }) {
                    self.permissions.remove(&key);
                    self.change();
                }
            }
            "thread/tokenUsage/updated"
                if self
                    .active_turn
                    .as_deref()
                    .is_some_and(|turn| params["turnId"].as_str() == Some(turn)) =>
            {
                self.usage = usage(&params["tokenUsage"]);
                self.usage_turn = self.active_turn.clone();
            }
            _ => {}
        }
    }

    pub(super) fn seed_active_tools(&mut self, turns: &[Value], expected_thread: &str) {
        for turn in turns {
            let Some(turn_id) = turn["id"].as_str().filter(|id| valid_event_id(id)) else {
                continue;
            };
            if turn
                .get("threadId")
                .is_some_and(|id| id.as_str() != Some(expected_thread))
            {
                continue;
            }
            if let Some(items) = turn["items"].as_array() {
                for item in items.iter().filter(|item| item["status"] == "inProgress") {
                    self.tool_event(true, expected_thread, Some(turn_id), item);
                }
            }
        }
    }

    fn tool_event(&mut self, started: bool, thread: &str, turn: Option<&str>, item: &Value) {
        if matches!(
            item["type"].as_str(),
            Some("userMessage" | "agentMessage" | "reasoning" | "plan")
        ) {
            return;
        }
        let Some(turn) = turn.filter(|id| valid_event_id(id)) else {
            self.fenced = true;
            self.change();
            return;
        };
        if item
            .get("threadId")
            .is_some_and(|id| id.as_str() != Some(thread))
            || item
                .get("turnId")
                .is_some_and(|id| id.as_str() != Some(turn))
        {
            self.fenced = true;
            self.change();
            return;
        }
        let Some(item_id) = item["id"].as_str().filter(|id| valid_event_id(id)) else {
            self.fenced = true;
            self.change();
            return;
        };
        let key = (turn.into(), item_id.into());
        if started {
            if self.tools.len() >= MAX_PENDING_CONTROLS && !self.tools.contains(&key) {
                self.fenced = true;
            } else {
                self.tools.insert(key);
            }
        } else {
            self.tools.remove(&key);
        }
        self.change();
    }

    fn server_request(
        &mut self,
        binding: &AdapterIdentityBinding,
        token: ServerRequestToken,
        method: &str,
        params: &Value,
    ) {
        let Some(thread) = binding.vendor_session_id.as_deref() else {
            return;
        };
        if params["threadId"].as_str() != Some(thread) {
            return;
        }
        let Some(turn_id) = params["turnId"].as_str().filter(|id| valid_event_id(id)) else {
            self.fenced = true;
            self.change();
            return;
        };
        if self.permissions.len() >= MAX_PENDING_CONTROLS {
            self.fenced = true;
            self.change();
            return;
        }
        let item = params["itemId"].as_str().filter(|id| valid_event_id(id));
        let eligible = item.is_some()
            && matches!(
                method,
                "item/commandExecution/requestApproval" | "item/fileChange/requestApproval"
            )
            && params
                .get("additionalPermissions")
                .is_none_or(Value::is_null)
            && params.get("grantRoot").is_none_or(Value::is_null);
        let offered = |decision| {
            params["availableDecisions"]
                .as_array()
                .is_some_and(|options| {
                    options
                        .iter()
                        .any(|option| option.as_str() == Some(decision))
                })
        };
        let key = permission_key(token.id(), &self.permission_nonce);
        if self.permissions.contains_key(&key) {
            self.fenced = true;
            self.change();
            return;
        }
        self.permissions.insert(
            key.clone(),
            PendingPermission {
                token,
                request: PermissionRequest {
                    binding: binding.clone(),
                    turn_id: turn_id.into(),
                    request_id: key,
                },
                item_id: item.unwrap_or_default().into(),
                allow: eligible && offered("accept"),
                deny: eligible && offered("decline"),
                written: false,
            },
        );
        self.change();
    }

    pub(super) fn pending_permissions(&self) -> Vec<InteractivePendingPermission> {
        if self.fenced || !self.conn.is_open() {
            return Vec::new();
        }
        self.permissions
            .values()
            .filter(|pending| {
                !pending.written
                    && (pending.allow || pending.deny)
                    && self.active_turn.as_deref() == Some(&pending.request.turn_id)
            })
            .map(|pending| InteractivePendingPermission {
                request: pending.request.clone(),
                tool_call_id: pending.item_id.clone(),
                tool_name: None,
                title: None,
                allow_once_available: pending.allow,
                deny_available: pending.deny,
            })
            .collect()
    }

    pub(super) fn permission_may_have_written(&self, request: &PermissionRequest) -> bool {
        self.permissions
            .get(&request.request_id)
            .is_some_and(|pending| &pending.request == request && pending.written)
    }

    pub(super) fn write_permission(
        &mut self,
        response: PermissionResponse,
        deadline: Instant,
    ) -> PermissionRespondResult {
        let proven_zero = |reason| PermissionRespondResult {
            outcome: rejected(reason),
            write_disposition: PermissionWriteDisposition::ProvedZeroBytesWritten,
        };
        let pending = self.permissions.get_mut(&response.request().request_id);
        let Some(pending) = pending.filter(|pending| &pending.request == response.request()) else {
            return proven_zero("permission request is not bound to this connection and turn");
        };
        if pending.written {
            return PermissionRespondResult {
                outcome: unknown(
                    "permission/response",
                    "a possible response was already written",
                ),
                write_disposition: PermissionWriteDisposition::WrittenOrUnknown,
            };
        }
        let decision = match response.decision() {
            PermissionDecision::AllowOnce if pending.allow => "accept",
            PermissionDecision::Deny if pending.deny => "decline",
            _ => {
                return proven_zero(
                    "the decision was not offered within the offline permission posture",
                );
            }
        };
        match self
            .conn
            .respond(&pending.token, json!({"decision":decision}), deadline)
        {
            Err(error) if error.disposition == WriteDisposition::ProvedZeroBytesWritten => {
                proven_zero(error.reason)
            }
            _ => {
                pending.written = true;
                self.change();
                PermissionRespondResult {
                    outcome: unknown(
                        "permission/response",
                        "the selected decision was not independently confirmed",
                    ),
                    write_disposition: PermissionWriteDisposition::WrittenOrUnknown,
                }
            }
        }
    }
}

pub(super) fn valid_event_id(value: &str) -> bool {
    !value.trim().is_empty()
        && value.len() <= MAX_NATIVE_ID_BYTES
        && !value.chars().any(char::is_control)
}

fn parse_server_id(value: &Value) -> Option<ServerRequestId> {
    match value {
        Value::Number(id) => id.as_i64().map(ServerRequestId::Integer),
        Value::String(id) if valid_event_id(id) => Some(ServerRequestId::String(id.clone())),
        _ => None,
    }
}

fn permission_key(id: &ServerRequestId, nonce: &[u8; 16]) -> String {
    let mut hash = Sha256::new();
    hash.update(nonce);
    match id {
        ServerRequestId::Integer(id) => {
            hash.update(b"integer:");
            hash.update(id.to_be_bytes());
        }
        ServerRequestId::String(id) => {
            hash.update(b"string:");
            hash.update(id.as_bytes());
        }
    }
    format!("codex:{:x}", hash.finalize())
}

fn usage(value: &Value) -> Option<InteractiveUsageSnapshot> {
    let total = value.get("total")?.as_object()?;
    let count = |key| total.get(key).and_then(Value::as_u64);
    let snapshot = InteractiveUsageSnapshot {
        used_tokens: None,
        context_window_tokens: value["modelContextWindow"].as_u64(),
        input_tokens: count("inputTokens"),
        output_tokens: count("outputTokens"),
        cached_read_tokens: count("cachedInputTokens"),
        cached_write_tokens: None,
        thought_tokens: None,
        total_tokens: count("totalTokens"),
    };
    (snapshot.context_window_tokens.is_some()
        || snapshot.input_tokens.is_some()
        || snapshot.output_tokens.is_some()
        || snapshot.cached_read_tokens.is_some()
        || snapshot.total_tokens.is_some())
    .then_some(snapshot)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn permission_keys_do_not_reuse_a_server_id_after_reattachment() {
        let id = ServerRequestId::Integer(42);
        assert_ne!(permission_key(&id, &[1; 16]), permission_key(&id, &[2; 16]));
        assert_ne!(
            permission_key(&id, &[1; 16]),
            permission_key(&ServerRequestId::String("42".into()), &[1; 16])
        );
    }
}
