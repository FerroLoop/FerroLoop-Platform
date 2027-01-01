use std::collections::{BTreeMap, BTreeSet};

use ferrohost_codex_app_server_client::interactive::{
    InteractiveWriteError, ServerEvent, ServerRequestId, ServerRequestToken,
};
use ferrohost_contracts::interactive::{PermissionDecision, PermissionRequest};

use super::*;

const MAX_NATIVE_ID_BYTES: usize = 256;
const MAX_PENDING_CONTROLS: usize = 64;
const MAX_EVIDENCE_TURNS: usize = MAX_HISTORY_PAGES * HISTORY_PAGE_SIZE + MAX_TURN_REQUESTS;
const MAX_EXPIRED_REPLIES: usize = 8;

pub(super) struct SessionState {
    pub conn: InteractiveConnection,
    pub transcript: CodexTranscriptProjection,
    pub revision: u64,
    pub turns: BTreeMap<String, TurnRecord>,
    pub active_turn: Option<String>,
    pub finished: BTreeSet<String>,
    pub interrupted: BTreeSet<String>,
    pub fenced: bool,
    pub explicitly_closed: bool,
    pub usage: Option<InteractiveUsageSnapshot>,
    display_read_sequence: Option<u64>,
    display_settled_sequence: u64,
    display_readiness: Option<DisplayReadiness>,
    permission_nonce: [u8; 16],
    usage_turn: Option<String>,
    tools: BTreeMap<(String, String), ToolKind>,
    permissions: BTreeMap<String, PendingPermission>,
    known_native_turns: BTreeMap<String, u64>,
    transient_replies: Vec<(RpcRequestId, Instant)>,
}

pub(super) struct TurnRecord {
    pub digest: [u8; 32],
    pub attempt: TurnAttempt,
}

pub(super) enum TurnAttempt {
    Preparing(Instant),
    Waiting {
        id: RpcRequestId,
        submitted_revision: u64,
    },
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
            Self::Preparing(_) | Self::Waiting { .. } => None,
        }
    }

    fn blocks_new_turn(&self) -> bool {
        match self {
            Self::Preparing(deadline) => Instant::now() < *deadline,
            Self::Waiting { .. } | Self::Unknown => true,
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

struct DisplayReadiness {
    execution_revision: u64,
    readiness: AdapterReadiness,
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
            explicitly_closed: false,
            usage: None,
            display_read_sequence: Some(0),
            display_settled_sequence: 0,
            display_readiness: None,
            permission_nonce,
            usage_turn: None,
            tools: BTreeMap::new(),
            permissions: BTreeMap::new(),
            known_native_turns: BTreeMap::new(),
            transient_replies: Vec::new(),
        }
    }

    pub(super) fn prepare_operator(&mut self, key: &str, text: &str, digest: [u8; 32]) -> String {
        self.transcript
            .prepare_operator(key, text, digest, &self.permission_nonce)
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

    fn remember_turn(&mut self, turn: &str) -> bool {
        if self.known_native_turns.contains_key(turn) {
            return true;
        }
        if self.known_native_turns.len() >= MAX_EVIDENCE_TURNS {
            self.fenced = true;
            self.change();
            return false;
        }
        self.known_native_turns.insert(turn.into(), self.revision);
        true
    }

    pub(super) fn is_new_turn_receipt(&mut self, turn: &str, submitted_revision: u64) -> bool {
        self.known_native_turns
            .get(turn)
            .is_none_or(|first_seen| *first_seen > submitted_revision)
            && !self
                .turns
                .values()
                .any(|record| record.attempt.accepted_turn() == Some(turn))
            && self.remember_turn(turn)
    }

    pub(super) fn has_unresolved_turn(&self, except: Option<&str>) -> bool {
        self.turns
            .iter()
            .any(|(key, record)| Some(key.as_str()) != except && record.attempt.blocks_new_turn())
    }

    pub(super) fn begin_display_read(&mut self) -> Option<u64> {
        self.display_read_sequence = self
            .display_read_sequence
            .and_then(|sequence| sequence.checked_add(1));
        self.display_read_sequence
    }

    pub(super) fn invalidate_display_readiness(&mut self) {
        self.display_readiness = None;
        // In-flight reads must not republish a superseded display snapshot.
        self.display_settled_sequence = self.display_read_sequence.unwrap_or(u64::MAX);
    }

    pub(super) fn apply_session_observation(
        &mut self,
        observation: Observation,
    ) -> AdapterReadiness {
        let execution_revision = self.revision;
        let observation_sequence = observation.display_sequence;
        // A completed read can publish ahead of pending reads. Each publication
        // or invalidation fences earlier sequences.
        let publish = observation_sequence.filter(|sequence| {
            observation.revision == execution_revision && *sequence > self.display_settled_sequence
        });
        let observed_readiness = observation.readiness;
        let readiness = self.apply_observation(observation, None);
        if let Some(sequence) = publish {
            self.display_settled_sequence = sequence;
            // Preserve the exact idle observation under any local hold. Activity
            // reads the hold again because a preparing attempt can expire.
            let display_readiness = match (readiness, observed_readiness) {
                (AdapterReadiness::Busy, AdapterReadiness::ReadyIdle) => {
                    AdapterReadiness::ReadyIdle
                }
                _ => readiness,
            };
            self.display_readiness = Some(DisplayReadiness {
                execution_revision: self.revision,
                readiness: display_readiness,
            });
        } else if observation_sequence
            .is_none_or(|sequence| sequence > self.display_settled_sequence)
        {
            // A newer read from a superseded execution revision invalidates the cache,
            // while a later pending read can still publish.
            self.display_settled_sequence = observation_sequence.unwrap_or(u64::MAX);
            self.display_readiness = None;
        } else if let Some(cached) = &mut self.display_readiness
            && cached.execution_revision == execution_revision
            && observation_sequence.is_some_and(|older| older < self.display_settled_sequence)
            && matches!(
                cached.readiness,
                AdapterReadiness::Starting | AdapterReadiness::Exited
            )
        {
            // An older read can still update turn authority. Preserve a newer exact
            // starting or exited status across that read's own change to the execution revision.
            cached.execution_revision = self.revision;
        }
        readiness
    }

    pub(super) fn display_activity(&self) -> InteractiveActivitySnapshot {
        use AdapterReadiness::{Busy, Exited, ReadyIdle, Starting, Unknown};

        let (readiness, active_work) = if self.explicitly_closed {
            (Exited, Some(false))
        } else if self.fenced {
            (Unknown, None)
        } else if !self.conn.is_open() {
            (Exited, Some(false))
        } else if self.conn.has_unclassified_input() {
            // The bounded passive poll can stop before a queued status or turn change.
            (Unknown, None)
        } else {
            let observed = self
                .display_readiness
                .as_ref()
                .filter(|cached| cached.execution_revision == self.revision)
                .map(|cached| cached.readiness);
            match observed {
                Some(readiness @ (Starting | Exited)) => (readiness, Some(false)),
                _ if self.active_turn.is_some() || !self.tools.is_empty() => (Busy, Some(true)),
                Some(ReadyIdle)
                    if self.has_unresolved_turn(None) || !self.permissions.is_empty() =>
                {
                    (Busy, Some(false))
                }
                Some(ReadyIdle) => (ReadyIdle, Some(false)),
                _ => (Unknown, None),
            }
        };
        InteractiveActivitySnapshot {
            readiness,
            active_work,
        }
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
        if observed_turn
            .as_ref()
            .is_some_and(|turn| !self.remember_turn(&turn.id))
        {
            return Unknown;
        }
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

    pub(super) fn begin_transient_request(
        &mut self,
        method: &str,
        params: Value,
        deadline: Instant,
    ) -> Result<RpcRequestId, InteractiveWriteError> {
        let id = self
            .conn
            .begin_request(method, params, write_deadline(deadline))?;
        self.transient_replies.push((id, deadline));
        Ok(id)
    }

    pub(super) fn finish_transient_request(&mut self, id: RpcRequestId) {
        self.transient_replies.retain(|(tracked, _)| *tracked != id);
    }

    fn reap_expired_transient_replies(&mut self) {
        let now = Instant::now();
        let mut unconfirmed = 0;
        self.transient_replies.retain(|(id, deadline)| {
            if *deadline > now {
                return true;
            }
            let missing = self.conn.take_reply(*id).is_none();
            unconfirmed += usize::from(missing);
            missing
        });
        if unconfirmed >= MAX_EXPIRED_REPLIES {
            // No new requests may overwrite IDs that still have no exact replies.
            // Close the connection before abandoned requests exhaust its reserved slots.
            self.conn.close(now);
            self.fenced = true;
            self.change();
        }
    }

    pub(super) fn fence_on_protocol_error<T>(&mut self, result: &Result<T, InteractiveReadError>) {
        if !self.fenced && matches!(result, Err(InteractiveReadError::Protocol(_))) {
            self.fenced = true;
            self.change();
        }
    }

    pub(super) fn flush_buffered_events(
        &mut self,
        binding: &AdapterIdentityBinding,
        deadline: Instant,
    ) -> bool {
        let result = self.conn.flush_buffered(write_deadline(deadline));
        self.fence_on_protocol_error(&result);
        self.drain_events(binding);
        result == Ok(true) && self.conn.is_open()
    }

    pub(super) fn drain_events(&mut self, binding: &AdapterIdentityBinding) {
        if self.conn.is_open() {
            self.reap_expired_transient_replies();
        }
        if !self.conn.is_open() {
            self.transient_replies.clear();
            self.transcript.discard_operator(true);
            self.transcript.mark_gap(binding, PROJECTION_EPOCH);
            return;
        }
        while let Some(event) = self.conn.pop_event() {
            self.apply_event(binding, event);
        }
    }

    fn apply_event(&mut self, binding: &AdapterIdentityBinding, event: ServerEvent) {
        match event {
            ServerEvent::Notification { method, params } => {
                self.transcript
                    .apply_event(PROJECTION_EPOCH, &method, &params);
                self.notification(binding, &method, &params);
            }
            ServerEvent::Request {
                token,
                method,
                params,
            } => self.server_request(binding, token, &method, &params),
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
            "thread/status/changed" => {
                // A status update supersedes cached display readiness and any in-flight
                // display observation. Execution still needs its own turn and tool evidence.
                self.invalidate_display_readiness();
            }
            "turn/started" | "turn/completed" => {
                let Some(turn) = TurnState::parse(&params["turn"], thread) else {
                    self.fenced = true;
                    self.change();
                    return;
                };
                if !self.remember_turn(&turn.id) {
                    return;
                }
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

    pub(super) fn seed_history(&mut self, turns: &[Value], thread: &str) {
        for row in turns {
            let Some(turn) = TurnState::parse(row, thread) else {
                self.fenced = true;
                return;
            };
            if self.known_native_turns.contains_key(&turn.id) || !self.remember_turn(&turn.id) {
                self.fenced = true;
                return;
            }
            let Some(items) = row["items"]
                .as_array()
                .filter(|_| row["itemsView"] == "full")
            else {
                self.fenced = true;
                return;
            };
            let mut item_ids = BTreeSet::new();
            for item in items {
                let Some((id, evidence)) = scoped_item(thread, &turn.id, item) else {
                    self.fenced = true;
                    return;
                };
                if !item_ids.insert(id) {
                    self.fenced = true;
                    return;
                }
                if let ItemEvidence::Tool(kind, ToolStatus::Running) = evidence {
                    if self.tools.len() >= MAX_PENDING_CONTROLS {
                        self.fenced = true;
                        return;
                    }
                    self.tools.insert((turn.id.clone(), id.into()), kind);
                }
            }
            if turn.active {
                if self.active_turn.is_some() {
                    self.fenced = true;
                    return;
                }
                self.set_active_turn(turn.id);
            } else {
                self.finished.insert(turn.id);
            }
        }
    }

    fn tool_event(&mut self, started: bool, thread: &str, turn: Option<&str>, item: &Value) {
        let Some(turn) = turn.filter(|id| valid_event_id(id)) else {
            self.fenced = true;
            self.change();
            return;
        };
        if !self.remember_turn(turn) {
            return;
        }
        let Some(item_id) = scoped_item_id(thread, turn, item) else {
            self.fenced = true;
            self.change();
            return;
        };
        let key = (turn.into(), item_id.into());
        let previous = self.tools.get(&key);
        match (started, item_evidence(item)) {
            (true, Some(ItemEvidence::Tool(kind, ToolStatus::Running)))
                if previous.is_none() && self.tools.len() < MAX_PENDING_CONTROLS =>
            {
                self.tools.insert(key, kind);
            }
            (false, Some(ItemEvidence::Tool(kind, ToolStatus::Terminal)))
                if previous == Some(&kind) =>
            {
                self.tools.remove(&key);
            }
            (_, _) if previous.is_some() => {
                // Contradictory evidence leaves the existing hold in place.
            }
            (_, Some(ItemEvidence::Passive))
            | (false, Some(ItemEvidence::Tool(_, ToolStatus::Terminal))) => return,
            _ => self.fenced = true,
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
        if !self.remember_turn(turn_id) {
            return;
        }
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

#[derive(Clone, Copy, PartialEq, Eq)]
enum ToolKind {
    Command,
    FileChange,
    Mcp,
    Dynamic,
    Collaboration,
}

enum ToolStatus {
    Running,
    Terminal,
}

enum ItemEvidence {
    Passive,
    Tool(ToolKind, ToolStatus),
}

fn scoped_item_id<'a>(thread: &str, turn: &str, item: &'a Value) -> Option<&'a str> {
    if item
        .get("threadId")
        .is_some_and(|id| id.as_str() != Some(thread))
        || item
            .get("turnId")
            .is_some_and(|id| id.as_str() != Some(turn))
    {
        return None;
    }
    item["id"].as_str().filter(|id| valid_event_id(id))
}

fn scoped_item<'a>(thread: &str, turn: &str, item: &'a Value) -> Option<(&'a str, ItemEvidence)> {
    Some((scoped_item_id(thread, turn, item)?, item_evidence(item)?))
}

fn item_evidence(item: &Value) -> Option<ItemEvidence> {
    use ToolKind::{Collaboration, Command, Dynamic, FileChange, Mcp};
    let kind = match item["type"].as_str()? {
        "commandExecution" => Command,
        "fileChange" => FileChange,
        "mcpToolCall" => Mcp,
        "dynamicToolCall" => Dynamic,
        "collabAgentToolCall" => Collaboration,
        "userMessage" | "hookPrompt" | "agentMessage" | "functionCallOutput" | "plan"
        | "reasoning" | "subAgentActivity" | "imageView" | "enteredReviewMode"
        | "exitedReviewMode" | "contextCompaction" | "webSearch" | "imageGeneration" => {
            return Some(ItemEvidence::Passive);
        }
        _ => return None,
    };
    let status = match (kind, item["status"].as_str()?) {
        (_, "inProgress") => ToolStatus::Running,
        (_, "completed" | "failed")
        | (Command | FileChange, "declined")
        | (Collaboration, "interrupted") => ToolStatus::Terminal,
        _ => return None,
    };
    Some(ItemEvidence::Tool(kind, status))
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
