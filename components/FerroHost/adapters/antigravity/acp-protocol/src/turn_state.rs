//! Deterministic turn-state reducer and causal replay reconciliation for a single bound
//! Antigravity ACP session.
//!
//! Enforces:
//! - Single in-flight prompt across ALL callers (operator + Wire).
//! - Premature-`end_turn` guard while any tool call remains `Pending` or `InProgress`.
//! - Explicit unconfirmed delivery fence on transport uncertainty (blocking blind retries).
//! - Strict causal replay reconciliation that NEVER resolves `OutcomeUnknown` by prompt text
//!   equality.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use ferrohost_contracts::{AdapterReadiness, TurnDeliveryOutcome};

use crate::error::AcpProtocolError;
use crate::identity::AcpSessionId;
use crate::messages::{
    AcpPermissionRequest, AcpSessionUpdate, AcpSessionUpdateKind, AcpStopReason, AcpToolCallStatus,
    AcpTurnUsage, PromptResult, RpcId,
};
use crate::unique_json::is_valid_correlation_id;

/// Upper bound on historical `message_id` entries retained per tracker so long-lived sessions
/// stay bounded in memory.
const MAX_PRIOR_MESSAGE_IDS: usize = 4096;
/// Upper bound on historical terminal `tool_call_id` entries retained per tracker so long-lived
/// sessions stay bounded in memory.
const MAX_TRACKED_HISTORICAL_IDS: usize = 4096;
/// Upper bound on simultaneously unresolved permission-known `tool_call_id` entries retained per
/// tracker without silently evicting unresolved tools.
const MAX_KNOWN_PERMISSION_TOOLS: usize = 4096;

#[derive(Debug, Clone, PartialEq, Eq)]
struct BoundedIdSet {
    set: BTreeSet<String>,
    order: VecDeque<String>,
    capacity: usize,
}

impl BoundedIdSet {
    fn new(capacity: usize) -> Self {
        Self {
            set: BTreeSet::new(),
            order: VecDeque::new(),
            capacity,
        }
    }

    fn len(&self) -> usize {
        self.set.len()
    }

    fn is_empty(&self) -> bool {
        self.set.is_empty()
    }

    fn contains(&self, id: &str) -> bool {
        self.set.contains(id)
    }

    /// Insert `id` into the bounded set, returning `true` when an older entry was evicted.
    fn insert(&mut self, id: String) -> bool {
        if self.capacity == 0 || self.set.contains(&id) {
            return false;
        }
        let mut evicted_any = false;
        while self.order.len() >= self.capacity {
            if let Some(evicted) = self.order.pop_front() {
                self.set.remove(&evicted);
                evicted_any = true;
            }
        }
        self.set.insert(id.clone());
        self.order.push_back(id);
        evicted_any
    }

    fn remove(&mut self, id: &str) -> bool {
        if self.set.remove(id) {
            if let Some(pos) = self.order.iter().position(|entry| entry == id) {
                self.order.remove(pos);
            }
            true
        } else {
            false
        }
    }

    fn drain_in_order(&mut self) -> VecDeque<String> {
        self.set.clear();
        std::mem::take(&mut self.order)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum MessageClaimRecord {
    Single(String),
    Conflicted,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct BoundedMessageClaims {
    map: BTreeMap<String, MessageClaimRecord>,
    order: VecDeque<String>,
    capacity: usize,
}

impl BoundedMessageClaims {
    fn new(capacity: usize) -> Self {
        Self {
            map: BTreeMap::new(),
            order: VecDeque::new(),
            capacity,
        }
    }

    /// Record that `request_id` explicitly claimed `message_id`.
    /// Returns `true` when `message_id` is conflicted (claimed by >= 2 distinct request IDs).
    fn record_claim(&mut self, message_id: String, request_id: &str) -> bool {
        if self.capacity == 0 {
            return false;
        }
        if let Some(existing) = self.map.get_mut(&message_id) {
            match existing {
                MessageClaimRecord::Single(owner) if owner == request_id => return false,
                MessageClaimRecord::Single(_) => {
                    *existing = MessageClaimRecord::Conflicted;
                    return true;
                }
                MessageClaimRecord::Conflicted => return true,
            }
        }
        while self.order.len() >= self.capacity {
            if let Some(evicted) = self.order.pop_front() {
                self.map.remove(&evicted);
            }
        }
        self.map.insert(
            message_id.clone(),
            MessageClaimRecord::Single(request_id.to_owned()),
        );
        self.order.push_back(message_id);
        false
    }

    /// Returns `true` when `message_id` is recorded as conflicted or owned by a request other
    /// than `request_id`.
    fn conflicts_with_request(&self, message_id: &str, request_id: &str) -> bool {
        match self.map.get(message_id) {
            Some(MessageClaimRecord::Single(owner)) => owner != request_id,
            Some(MessageClaimRecord::Conflicted) => true,
            None => false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct TurnAttributionState {
    claimed_message_ids: BoundedIdSet,
    explicit_claimed_message_ids: BoundedIdSet,
    foreign_claimed_message_ids: BoundedIdSet,
    conflicted_message_ids: BoundedIdSet,
    claimed_overflowed: bool,
    foreign_overflowed: bool,
    conflicted: bool,
}

impl TurnAttributionState {
    fn new() -> Self {
        Self {
            claimed_message_ids: BoundedIdSet::new(MAX_PRIOR_MESSAGE_IDS),
            explicit_claimed_message_ids: BoundedIdSet::new(MAX_PRIOR_MESSAGE_IDS),
            foreign_claimed_message_ids: BoundedIdSet::new(MAX_PRIOR_MESSAGE_IDS),
            conflicted_message_ids: BoundedIdSet::new(MAX_PRIOR_MESSAGE_IDS),
            claimed_overflowed: false,
            foreign_overflowed: false,
            conflicted: false,
        }
    }

    fn record_latched_claim(&mut self, msg_id: String) {
        if self.claimed_message_ids.insert(msg_id) {
            self.claimed_overflowed = true;
            if !self.conflicted_message_ids.is_empty() || self.foreign_overflowed {
                self.conflicted = true;
            }
        }
    }

    fn record_explicit_claim(&mut self, msg_id: &str, externally_conflicted: bool) -> bool {
        if externally_conflicted
            || self.foreign_claimed_message_ids.contains(msg_id)
            || self.conflicted_message_ids.contains(msg_id)
            || (self.foreign_overflowed && !self.explicit_claimed_message_ids.contains(msg_id))
        {
            self.conflicted = true;
            let _ = self.conflicted_message_ids.insert(msg_id.to_owned());
        }
        let evicted_claimed = self.claimed_message_ids.insert(msg_id.to_owned());
        let evicted_explicit = self.explicit_claimed_message_ids.insert(msg_id.to_owned());
        if evicted_claimed || evicted_explicit {
            self.claimed_overflowed = true;
            if !self.conflicted_message_ids.is_empty() {
                self.conflicted = true;
            }
        }
        self.conflicted
    }

    fn record_foreign_claim(&mut self, msg_id: &str, observed_turn_id: &mut Option<String>) {
        if self.foreign_claimed_message_ids.insert(msg_id.to_owned()) {
            self.foreign_overflowed = true;
        }
        let was_observed = observed_turn_id.as_deref() == Some(msg_id);
        let was_claimed = self.claimed_message_ids.contains(msg_id);
        let was_explicit = self.explicit_claimed_message_ids.contains(msg_id);
        if self.claimed_overflowed {
            *observed_turn_id = None;
            self.conflicted = true;
            let _ = self.conflicted_message_ids.insert(msg_id.to_owned());
        } else if was_observed || was_claimed || was_explicit {
            *observed_turn_id = None;
            if self.conflicted_message_ids.insert(msg_id.to_owned()) || was_explicit {
                self.conflicted = true;
            }
        }
    }

    fn merge_from(&mut self, other: Self) {
        self.conflicted |= other.conflicted;
        self.claimed_overflowed |= other.claimed_overflowed;
        self.foreign_overflowed |= other.foreign_overflowed;
        for id in other.conflicted_message_ids.order {
            if self.conflicted_message_ids.insert(id) {
                self.conflicted = true;
            }
        }
        for id in other.claimed_message_ids.order {
            if self.claimed_message_ids.insert(id) {
                self.claimed_overflowed = true;
            }
        }
        for id in other.explicit_claimed_message_ids.order {
            if self.explicit_claimed_message_ids.insert(id) {
                self.claimed_overflowed = true;
            }
        }
        for id in other.foreign_claimed_message_ids.order {
            if self.foreign_claimed_message_ids.insert(id) {
                self.foreign_overflowed = true;
            }
        }
        if self.claimed_overflowed && !self.conflicted_message_ids.is_empty() {
            self.conflicted = true;
        }
    }

    fn allows_reconciled_turn_id(&self, turn_id: Option<&str>) -> bool {
        if self.conflicted {
            return false;
        }
        match turn_id {
            Some(id) => {
                !self.conflicted_message_ids.contains(id)
                    && !self.foreign_claimed_message_ids.contains(id)
                    && (!self.foreign_overflowed || self.explicit_claimed_message_ids.contains(id))
            }
            None => self.conflicted_message_ids.is_empty() && !self.foreign_overflowed,
        }
    }
}

/// In-flight `session/prompt` request tracked for the bound session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActivePrompt {
    pub rpc_id: RpcId,
    pub request_id: String,
    pub observed_turn_id: Option<String>,
    attribution: TurnAttributionState,
}

/// Outstanding server-initiated `session/request_permission` awaiting a single-use decision.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingAcpPermission {
    pub rpc_id: RpcId,
    pub tool_call_id: String,
    pub request: AcpPermissionRequest,
}

/// Explicit fence set after post-write transport uncertainty.
///
/// While active, readiness stays `Busy` and new prompts / retries are blocked until causal
/// reconciliation resolves the fenced request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnconfirmedDeliveryFence {
    pub request_id: String,
    pub stage: String,
    pub observed_turn_id: Option<String>,
    attribution: TurnAttributionState,
}

/// Pure deterministic state reducer for one bound Antigravity ACP session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AcpTurnTracker {
    session_id: AcpSessionId,
    active_prompt: Option<ActivePrompt>,
    active_tools: BTreeMap<String, AcpToolCallStatus>,
    terminal_tools: BoundedIdSet,
    known_permission_tools: BoundedIdSet,
    prior_message_ids: BoundedIdSet,
    prior_message_history_truncated: bool,
    recorded_message_claims: BoundedMessageClaims,
    current_turn_message_ids: BoundedIdSet,
    pending_permissions: BTreeMap<RpcId, PendingAcpPermission>,
    unconfirmed_fence: Option<UnconfirmedDeliveryFence>,
    awaiting_post_end_turn_tools: bool,
    last_stop_reason: Option<AcpStopReason>,
    last_usage: Option<AcpTurnUsage>,
}

impl AcpTurnTracker {
    /// Construct an idle tracker bound to `session_id`.
    pub fn new(session_id: AcpSessionId) -> Self {
        Self {
            session_id,
            active_prompt: None,
            active_tools: BTreeMap::new(),
            terminal_tools: BoundedIdSet::new(MAX_TRACKED_HISTORICAL_IDS),
            known_permission_tools: BoundedIdSet::new(MAX_KNOWN_PERMISSION_TOOLS),
            prior_message_ids: BoundedIdSet::new(MAX_PRIOR_MESSAGE_IDS),
            prior_message_history_truncated: false,
            recorded_message_claims: BoundedMessageClaims::new(MAX_PRIOR_MESSAGE_IDS),
            current_turn_message_ids: BoundedIdSet::new(MAX_PRIOR_MESSAGE_IDS),
            pending_permissions: BTreeMap::new(),
            unconfirmed_fence: None,
            awaiting_post_end_turn_tools: false,
            last_stop_reason: None,
            last_usage: None,
        }
    }

    pub fn session_id(&self) -> &AcpSessionId {
        &self.session_id
    }

    pub fn active_prompt(&self) -> Option<&ActivePrompt> {
        self.active_prompt.as_ref()
    }

    pub fn active_tools(&self) -> &BTreeMap<String, AcpToolCallStatus> {
        &self.active_tools
    }

    pub fn pending_permissions(&self) -> &BTreeMap<RpcId, PendingAcpPermission> {
        &self.pending_permissions
    }

    pub fn unconfirmed_fence(&self) -> Option<&UnconfirmedDeliveryFence> {
        self.unconfirmed_fence.as_ref()
    }

    /// Returns `true` when `end_turn` already arrived while background/active tools were still
    /// running and have not yet reached terminal status.
    pub fn is_awaiting_post_end_turn_tools(&self) -> bool {
        self.awaiting_post_end_turn_tools
    }

    pub fn last_stop_reason(&self) -> Option<&AcpStopReason> {
        self.last_stop_reason.as_ref()
    }

    pub fn last_usage(&self) -> Option<&AcpTurnUsage> {
        self.last_usage.as_ref()
    }

    /// Returns `true` if `message_id` has been recorded as belonging to a prior or replayed turn.
    pub fn has_prior_message_id(&self, message_id: &str) -> bool {
        self.prior_message_ids.contains(message_id)
    }

    /// Record previously known `message_id`s from prior turns or replayed history so late or
    /// retransmitted chunks carrying those IDs can never hijack a future prompt's
    /// `observed_turn_id`.
    pub fn record_known_message_ids<I, S>(&mut self, message_ids: I)
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        for id in message_ids {
            let id_str = id.as_ref();
            if is_valid_correlation_id(id_str) {
                self.record_prior_message_id(id_str.to_owned());
            }
        }
    }

    /// Seed prior `message_id`s and replay tool lifecycle state (`active_tools` and
    /// `terminal_tools`) in replay order from a replay stream belonging to this bound session
    /// (ignoring updates for other sessions).
    pub fn seed_from_replay(&mut self, replayed_updates: &[AcpSessionUpdate]) {
        // Pre-scan all terminal tool calls in this replay slice so same-replay terminal status
        // always takes precedence even if `self.terminal_tools` rolls over its 4,096 bound during
        // the replay pass.
        let mut replay_terminal_ids: BTreeSet<&str> = BTreeSet::new();
        for update in replayed_updates {
            if update.session_id != self.session_id {
                continue;
            }
            match &update.kind {
                AcpSessionUpdateKind::ToolCall(tc) if !tc.status.is_active() => {
                    replay_terminal_ids.insert(tc.tool_call_id.as_str());
                }
                AcpSessionUpdateKind::ToolCallUpdate(tcu)
                    if tcu.status.is_some_and(|status| !status.is_active()) =>
                {
                    replay_terminal_ids.insert(tcu.tool_call_id.as_str());
                }
                _ => {}
            }
        }

        for update in replayed_updates {
            if update.session_id != self.session_id {
                continue;
            }
            if let Some(msg_id) = update
                .message_id
                .as_deref()
                .filter(|id| is_valid_correlation_id(id))
            {
                self.record_prior_message_id(msg_id.to_owned());
                if let Some(req_id) = update
                    .client_request_id
                    .as_deref()
                    .filter(|id| is_valid_correlation_id(id))
                {
                    self.record_message_claim_for_fence(msg_id, req_id);
                }
            }
            match &update.kind {
                AcpSessionUpdateKind::ToolCall(tc) => {
                    if !tc.status.is_active() {
                        self.mark_tool_terminal(tc.tool_call_id.clone());
                    } else if !replay_terminal_ids.contains(tc.tool_call_id.as_str())
                        && !self.terminal_tools.contains(&tc.tool_call_id)
                    {
                        self.active_tools.insert(tc.tool_call_id.clone(), tc.status);
                    }
                }
                AcpSessionUpdateKind::ToolCallUpdate(tcu) => {
                    if let Some(status) = tcu.status {
                        if !status.is_active() {
                            self.mark_tool_terminal(tcu.tool_call_id.clone());
                        } else if !replay_terminal_ids.contains(tcu.tool_call_id.as_str()) {
                            let is_known_active = self.active_tools.contains_key(&tcu.tool_call_id)
                                || self
                                    .pending_permissions
                                    .values()
                                    .any(|p| p.tool_call_id == tcu.tool_call_id)
                                || self.known_permission_tools.contains(&tcu.tool_call_id);
                            if is_known_active && !self.terminal_tools.contains(&tcu.tool_call_id) {
                                self.active_tools.insert(tcu.tool_call_id.clone(), status);
                            }
                        }
                    }
                }
                _ => {}
            }
        }
    }

    /// Compute the session's [`AdapterReadiness`] deterministically from process liveness and
    /// active protocol state.
    pub fn readiness(&self, process_alive: bool) -> AdapterReadiness {
        if !process_alive {
            return AdapterReadiness::Exited;
        }
        if self.active_prompt.is_some()
            || !self.active_tools.is_empty()
            || !self.pending_permissions.is_empty()
            || self.unconfirmed_fence.is_some()
        {
            return AdapterReadiness::Busy;
        }
        AdapterReadiness::ReadyIdle
    }

    /// Single-flight prompt admission guard across ALL callers (operator + Wire).
    ///
    /// Returns `false` if the process is not alive, a prompt is in flight, ANY tool call is
    /// still `Pending` or `InProgress`, ANY permission request is pending, OR an unconfirmed
    /// delivery fence is active.
    pub fn can_accept_prompt(&self, process_alive: bool) -> bool {
        process_alive
            && self.active_prompt.is_none()
            && self.active_tools.is_empty()
            && self.pending_permissions.is_empty()
            && self.unconfirmed_fence.is_none()
    }

    /// Admit and begin tracking a new in-flight `session/prompt` request.
    pub fn begin_prompt(
        &mut self,
        rpc_id: RpcId,
        request_id: String,
        process_alive: bool,
    ) -> Result<(), AcpProtocolError> {
        validate_rpc_id(&rpc_id)?;
        if !is_valid_correlation_id(&request_id) {
            return Err(AcpProtocolError::InvalidParams(
                "prompt `request_id` must be non-empty without surrounding whitespace or control characters"
                    .to_owned(),
            ));
        }
        if !self.can_accept_prompt(process_alive) {
            return Err(AcpProtocolError::InvalidParams(
                "ACP session cannot accept a prompt while busy, fenced, or exited".to_owned(),
            ));
        }
        self.retire_current_turn_message_ids();
        self.active_prompt = Some(ActivePrompt {
            rpc_id,
            request_id,
            observed_turn_id: None,
            attribution: TurnAttributionState::new(),
        });
        self.awaiting_post_end_turn_tools = false;
        Ok(())
    }

    /// Reduce one live `session/update` notification for the bound session.
    pub fn on_session_update(&mut self, update: &AcpSessionUpdate) -> Result<(), AcpProtocolError> {
        self.on_session_update_with_attribution(update, true)
    }

    /// Reduce one live `session/update` notification for the bound session, optionally quarantining
    /// untagged updates (`client_request_id == None`) when the active prompt has not yet written
    /// its first byte to the transport.
    pub fn on_session_update_with_attribution(
        &mut self,
        update: &AcpSessionUpdate,
        allow_untagged_active_attribution: bool,
    ) -> Result<(), AcpProtocolError> {
        if update.session_id != self.session_id {
            return Err(AcpProtocolError::InvalidSessionId(
                "session/update does not match bound ACP session".to_owned(),
            ));
        }

        // Capture server-assigned `messageId` for the active live prompt when causally
        // consistent: never overwrite an already captured ID, preserve contradictory attribution
        // against both active prompts and latched fences, never latch a `messageId` already seen
        // in a prior turn, and never latch an untagged `messageId` once prior history was evicted.
        if let Some(msg_id) = update
            .message_id
            .as_deref()
            .filter(|id| is_valid_correlation_id(id))
        {
            let externally_conflicted = match update
                .client_request_id
                .as_deref()
                .filter(|id| is_valid_correlation_id(id))
            {
                Some(req_id) => self
                    .recorded_message_claims
                    .record_claim(msg_id.to_owned(), req_id),
                None => false,
            };

            if let Some(raw_req) = update.client_request_id.as_deref()
                && let Some(fence) = self.unconfirmed_fence.as_mut()
            {
                if fence.request_id != raw_req {
                    fence
                        .attribution
                        .record_foreign_claim(msg_id, &mut fence.observed_turn_id);
                } else {
                    let conflicted = fence
                        .attribution
                        .record_explicit_claim(msg_id, externally_conflicted);
                    if conflicted {
                        fence.observed_turn_id = None;
                    }
                }
            }

            let is_message_chunk = matches!(
                update.kind,
                AcpSessionUpdateKind::UserMessageChunk { .. }
                    | AcpSessionUpdateKind::AgentMessageChunk { .. }
                    | AcpSessionUpdateKind::AgentThoughtChunk { .. }
            );
            let mut record_as_prior = false;
            match self.active_prompt.as_mut() {
                None => {
                    record_as_prior = true;
                }
                Some(active) => match update.client_request_id.as_deref() {
                    Some(other_req) if other_req != active.request_id => {
                        active
                            .attribution
                            .record_foreign_claim(msg_id, &mut active.observed_turn_id);
                        record_as_prior = true;
                    }
                    Some(_) => {
                        // Server explicitly attributed `msg_id` to `active.request_id`.
                        let conflicted = active
                            .attribution
                            .record_explicit_claim(msg_id, externally_conflicted);
                        if conflicted {
                            active.observed_turn_id = None;
                        }
                        if !self.prior_message_ids.contains(msg_id) {
                            if self.current_turn_message_ids.insert(msg_id.to_owned()) {
                                self.prior_message_history_truncated = true;
                            }
                            if !conflicted && active.observed_turn_id.is_none() && is_message_chunk
                            {
                                active.observed_turn_id = Some(msg_id.to_owned());
                            }
                        }
                    }
                    None if !allow_untagged_active_attribution => {
                        // Untagged update arrived demonstrably before the first byte of the active
                        // prompt was written to the transport: quarantine its `messageId` as prior
                        // history so it can never hijack `observed_turn_id`.
                        record_as_prior = true;
                    }
                    None => {
                        // Untagged chunk: freshness cannot be proved against evicted prior
                        // history once `prior_message_history_truncated` is set.
                        if !self.prior_message_ids.contains(msg_id) {
                            if self.current_turn_message_ids.insert(msg_id.to_owned()) {
                                self.prior_message_history_truncated = true;
                            }
                            if !self.prior_message_history_truncated
                                && !active.attribution.conflicted
                                && !active.attribution.foreign_overflowed
                                && !active.attribution.conflicted_message_ids.contains(msg_id)
                                && !active
                                    .attribution
                                    .foreign_claimed_message_ids
                                    .contains(msg_id)
                                && !self
                                    .recorded_message_claims
                                    .conflicts_with_request(msg_id, &active.request_id)
                                && active.observed_turn_id.is_none()
                                && is_message_chunk
                            {
                                active.observed_turn_id = Some(msg_id.to_owned());
                                active.attribution.record_latched_claim(msg_id.to_owned());
                            }
                        }
                    }
                },
            }
            if record_as_prior {
                self.record_prior_message_id(msg_id.to_owned());
            }
        }

        match &update.kind {
            AcpSessionUpdateKind::ToolCall(tc) => {
                if tc.status.is_active() {
                    if !self.terminal_tools.contains(&tc.tool_call_id) {
                        self.active_tools.insert(tc.tool_call_id.clone(), tc.status);
                    }
                } else {
                    self.mark_tool_terminal(tc.tool_call_id.clone());
                }
            }
            AcpSessionUpdateKind::ToolCallUpdate(tcu) => {
                if let Some(status) = tcu.status {
                    if status.is_active() {
                        let is_known_active = self.active_tools.contains_key(&tcu.tool_call_id)
                            || self
                                .pending_permissions
                                .values()
                                .any(|p| p.tool_call_id == tcu.tool_call_id)
                            || self.known_permission_tools.contains(&tcu.tool_call_id);
                        if is_known_active && !self.terminal_tools.contains(&tcu.tool_call_id) {
                            self.active_tools.insert(tcu.tool_call_id.clone(), status);
                        }
                    } else {
                        self.mark_tool_terminal(tcu.tool_call_id.clone());
                    }
                }
            }
            _ => {}
        }
        Ok(())
    }

    /// Record an incoming server-initiated `session/request_permission` request.
    pub fn on_permission_request(
        &mut self,
        rpc_id: RpcId,
        request: AcpPermissionRequest,
    ) -> Result<(), AcpProtocolError> {
        validate_rpc_id(&rpc_id)?;
        if request.session_id != self.session_id {
            return Err(AcpProtocolError::InvalidSessionId(
                "session/request_permission does not match bound ACP session".to_owned(),
            ));
        }
        if self.pending_permissions.contains_key(&rpc_id) {
            return Err(AcpProtocolError::InvalidJsonRpc(format!(
                "duplicate pending permission request rpc_id `{rpc_id}`"
            )));
        }
        let tool_call_id = request.tool_call.tool_call_id.clone();
        if !self.terminal_tools.contains(&tool_call_id)
            && !self.known_permission_tools.contains(&tool_call_id)
        {
            if self.known_permission_tools.len() >= MAX_KNOWN_PERMISSION_TOOLS {
                return Err(AcpProtocolError::InvalidParams(format!(
                    "unresolved permission tool tracking capacity ({MAX_KNOWN_PERMISSION_TOOLS}) exceeded"
                )));
            }
            self.known_permission_tools.insert(tool_call_id.clone());
        }
        self.pending_permissions.insert(
            rpc_id.clone(),
            PendingAcpPermission {
                rpc_id,
                tool_call_id,
                request,
            },
        );
        Ok(())
    }

    /// Remove and return a pending permission request once its response has been resolved.
    pub fn on_permission_resolved(&mut self, rpc_id: &RpcId) -> Option<PendingAcpPermission> {
        self.pending_permissions.remove(rpc_id)
    }

    /// Reduce the JSON-RPC `result` of the in-flight `session/prompt` request.
    ///
    /// - **Premature-`end_turn` guard:** If `stop_reason` is `EndTurn` (or any non-`Cancelled`
    ///   stop reason) while `active_tools` is non-empty, active tools remain tracked so
    ///   `readiness(true)` stays `Busy` and `can_accept_prompt(true)` stays `false` until all
    ///   active tools reach terminal `ToolCallUpdate` (`Completed`, `Failed`, or `Cancelled`).
    /// - **Cancellation:** When `stop_reason == AcpStopReason::Cancelled`, active tools and
    ///   pending permissions for the cancelled turn clear cleanly and are recorded as terminal so
    ///   late `InProgress`/`Pending` updates cannot reactivate them.
    pub fn on_prompt_result(
        &mut self,
        rpc_id: &RpcId,
        result: PromptResult,
    ) -> Result<(), AcpProtocolError> {
        if !self
            .active_prompt
            .as_ref()
            .is_some_and(|active| &active.rpc_id == rpc_id)
        {
            return Err(AcpProtocolError::InvalidJsonRpc(format!(
                "unexpected session/prompt result for rpc_id `{rpc_id}`"
            )));
        }
        self.active_prompt = None;
        self.retire_current_turn_message_ids();
        self.last_stop_reason = Some(result.stop_reason.clone());
        self.last_usage = result.usage;

        if result.stop_reason == AcpStopReason::Cancelled {
            for tool_call_id in std::mem::take(&mut self.active_tools).into_keys() {
                self.known_permission_tools.remove(&tool_call_id);
                self.terminal_tools.insert(tool_call_id);
            }
            for perm in std::mem::take(&mut self.pending_permissions).into_values() {
                self.known_permission_tools.remove(&perm.tool_call_id);
                self.terminal_tools.insert(perm.tool_call_id);
            }
            for tool_call_id in self.known_permission_tools.drain_in_order() {
                self.terminal_tools.insert(tool_call_id);
            }
            self.awaiting_post_end_turn_tools = false;
        } else if !self.active_tools.is_empty() {
            self.awaiting_post_end_turn_tools = true;
        }
        Ok(())
    }

    /// Clear the in-flight prompt after a definite JSON-RPC error response for `rpc_id`.
    pub fn on_prompt_error(&mut self, rpc_id: &RpcId) -> Result<(), AcpProtocolError> {
        if !self
            .active_prompt
            .as_ref()
            .is_some_and(|active| &active.rpc_id == rpc_id)
        {
            return Err(AcpProtocolError::InvalidJsonRpc(format!(
                "unexpected session/prompt error for rpc_id `{rpc_id}`"
            )));
        }
        self.active_prompt = None;
        self.retire_current_turn_message_ids();
        Ok(())
    }

    /// Latch an explicit unconfirmed delivery fence after a post-write transport failure or
    /// ack timeout. Keeps `readiness(true) == Busy` and blocks blind retries.
    ///
    /// - Validates `request_id` (and `stage`).
    /// - Preserves any previously recorded `observed_turn_id` when updated repeatedly for the
    ///   same `request_id`.
    /// - Refuses to silently overwrite an unresolved fence belonging to a different `request_id`.
    pub fn on_transport_uncertainty(
        &mut self,
        request_id: String,
        stage: String,
    ) -> Result<(), AcpProtocolError> {
        if !is_valid_correlation_id(&request_id) {
            return Err(AcpProtocolError::InvalidParams(
                "transport uncertainty `request_id` must be non-empty without surrounding whitespace or control characters"
                    .to_owned(),
            ));
        }
        if stage.trim().is_empty() || stage.chars().any(char::is_control) {
            return Err(AcpProtocolError::InvalidParams(
                "transport uncertainty `stage` must be non-empty without control characters"
                    .to_owned(),
            ));
        }
        if let Some(existing) = &self.unconfirmed_fence
            && existing.request_id != request_id
        {
            return Err(AcpProtocolError::InvalidParams(format!(
                "cannot overwrite unresolved delivery fence for `{}` with `{request_id}`",
                existing.request_id
            )));
        }
        if let Some(active) = &self.active_prompt
            && active.request_id != request_id
        {
            return Err(AcpProtocolError::InvalidParams(format!(
                "cannot record transport uncertainty for `{request_id}` while prompt `{}` is active",
                active.request_id
            )));
        }

        let active = self
            .active_prompt
            .take_if(|active| active.request_id == request_id);
        let existing = self
            .unconfirmed_fence
            .take_if(|fence| fence.request_id == request_id);

        if active.is_some() {
            self.retire_current_turn_message_ids();
        }

        let mut attribution = TurnAttributionState::new();
        let mut observed_turn_id = None;
        if let Some(existing_fence) = existing {
            observed_turn_id = existing_fence.observed_turn_id;
            attribution.merge_from(existing_fence.attribution);
        }
        if let Some(active_prompt) = active {
            if active_prompt.observed_turn_id.is_some() {
                observed_turn_id = active_prompt.observed_turn_id;
            }
            attribution.merge_from(active_prompt.attribution);
        }
        if attribution.conflicted {
            observed_turn_id = None;
        }

        self.unconfirmed_fence = Some(UnconfirmedDeliveryFence {
            request_id,
            stage,
            observed_turn_id,
            attribution,
        });
        Ok(())
    }

    /// Clear the unconfirmed delivery fence ONLY when causal reconciliation proved
    /// [`TurnDeliveryOutcome::Accepted`] for the exact fenced `request_id` without contradicting
    /// live message attribution recorded before or after transport uncertainty.
    pub fn clear_unconfirmed_fence_on_reconciled(
        &mut self,
        request_id: &str,
        outcome: &TurnDeliveryOutcome,
    ) -> bool {
        let TurnDeliveryOutcome::Accepted { turn_id } = outcome else {
            return false;
        };
        let Some(fence) = self.unconfirmed_fence.as_ref() else {
            return false;
        };
        if fence.request_id != request_id
            || !fence
                .attribution
                .allows_reconciled_turn_id(turn_id.as_deref())
            || turn_id.as_deref().is_some_and(|id| {
                self.recorded_message_claims
                    .conflicts_with_request(id, request_id)
            })
        {
            return false;
        }
        if let Some(id) = turn_id.as_deref().filter(|id| is_valid_correlation_id(id)) {
            self.record_prior_message_id(id.to_owned());
        }
        if let Some(fence) = self.unconfirmed_fence.take()
            && let Some(id) = fence
                .observed_turn_id
                .as_deref()
                .filter(|id| is_valid_correlation_id(id))
        {
            self.record_prior_message_id(id.to_owned());
        }
        true
    }

    /// Reconcile an active unconfirmed delivery fence against `replayed_updates`, checking both
    /// pure replay causal correlation and live attribution/contradiction state recorded before and
    /// after transport uncertainty.
    ///
    /// Returns [`TurnDeliveryOutcome::Accepted`] and clears the fence ONLY when the fence matches
    /// `request_id`, carries no contradictory live attribution, the replay proves causal delivery
    /// without disputing live evidence, and `clear_unconfirmed_fence_on_reconciled` succeeds.
    pub fn reconcile_fenced_replay(
        &mut self,
        request_id: &str,
        replayed_updates: &[AcpSessionUpdate],
    ) -> TurnDeliveryOutcome {
        let Some(fence) = self.unconfirmed_fence.as_ref() else {
            return TurnDeliveryOutcome::OutcomeUnknown {
                stage: "reconcile_fenced_replay".to_owned(),
                message: "no active unconfirmed delivery fence to reconcile".to_owned(),
            };
        };
        if fence.request_id != request_id {
            return TurnDeliveryOutcome::OutcomeUnknown {
                stage: "reconcile_fenced_replay".to_owned(),
                message: "active unconfirmed delivery fence does not match request_id".to_owned(),
            };
        }
        if fence.attribution.conflicted {
            self.record_replay_attribution_for_fence(replayed_updates);
            return TurnDeliveryOutcome::OutcomeUnknown {
                stage: "reconcile_fenced_replay".to_owned(),
                message: "fenced request has contradictory live message attribution".to_owned(),
            };
        }

        // Cross-check replayed updates for `self.session_id` against live attribution recorded on
        // the fence and tracker so partial replays cannot bypass live contradictions.
        for update in replayed_updates {
            if update.session_id != self.session_id {
                continue;
            }
            if let (Some(msg_id), Some(echoed_req)) = (
                update.message_id.as_deref(),
                update.client_request_id.as_deref(),
            ) {
                if echoed_req == request_id {
                    if fence.attribution.conflicted_message_ids.contains(msg_id)
                        || fence
                            .attribution
                            .foreign_claimed_message_ids
                            .contains(msg_id)
                        || (fence.attribution.foreign_overflowed
                            && !fence
                                .attribution
                                .explicit_claimed_message_ids
                                .contains(msg_id))
                        || self
                            .recorded_message_claims
                            .conflicts_with_request(msg_id, request_id)
                    {
                        self.record_replay_attribution_for_fence(replayed_updates);
                        return TurnDeliveryOutcome::OutcomeUnknown {
                            stage: "reconcile_fenced_replay".to_owned(),
                            message:
                                "replayed request claim conflicts with live message attribution"
                                    .to_owned(),
                        };
                    }
                } else if fence.attribution.claimed_overflowed
                    || fence.observed_turn_id.as_deref() == Some(msg_id)
                    || fence
                        .attribution
                        .explicit_claimed_message_ids
                        .contains(msg_id)
                {
                    self.record_replay_attribution_for_fence(replayed_updates);
                    return TurnDeliveryOutcome::OutcomeUnknown {
                        stage: "reconcile_fenced_replay".to_owned(),
                        message: "replayed foreign claim conflicts with live message attribution"
                            .to_owned(),
                    };
                }
            }
        }

        let outcome = reconcile_replay(
            &self.session_id,
            request_id,
            fence.observed_turn_id.as_deref(),
            replayed_updates,
        );
        let TurnDeliveryOutcome::Accepted { ref turn_id } = outcome else {
            self.record_replay_attribution_for_fence(replayed_updates);
            return outcome;
        };
        if !fence
            .attribution
            .allows_reconciled_turn_id(turn_id.as_deref())
            || turn_id.as_deref().is_some_and(|id| {
                self.recorded_message_claims
                    .conflicts_with_request(id, request_id)
            })
        {
            self.record_replay_attribution_for_fence(replayed_updates);
            return TurnDeliveryOutcome::OutcomeUnknown {
                stage: "reconcile_fenced_replay".to_owned(),
                message: "replayed acceptance conflicts with live message attribution".to_owned(),
            };
        }
        if self.clear_unconfirmed_fence_on_reconciled(request_id, &outcome) {
            outcome
        } else {
            self.record_replay_attribution_for_fence(replayed_updates);
            TurnDeliveryOutcome::OutcomeUnknown {
                stage: "reconcile_fenced_replay".to_owned(),
                message: "failed to clear unconfirmed delivery fence for reconciled outcome"
                    .to_owned(),
            }
        }
    }

    fn record_message_claim_for_fence(&mut self, msg_id: &str, req_id: &str) {
        let externally_conflicted = self
            .recorded_message_claims
            .record_claim(msg_id.to_owned(), req_id);
        if let Some(fence) = self.unconfirmed_fence.as_mut() {
            if fence.request_id != req_id {
                fence
                    .attribution
                    .record_foreign_claim(msg_id, &mut fence.observed_turn_id);
            } else {
                let conflicted = fence
                    .attribution
                    .record_explicit_claim(msg_id, externally_conflicted);
                if conflicted {
                    fence.observed_turn_id = None;
                }
            }
        }
    }

    fn record_replay_attribution_for_fence(&mut self, replayed_updates: &[AcpSessionUpdate]) {
        for update in replayed_updates {
            if update.session_id != self.session_id {
                continue;
            }
            if let (Some(msg_id), Some(req_id)) = (
                update
                    .message_id
                    .as_deref()
                    .filter(|id| is_valid_correlation_id(id)),
                update
                    .client_request_id
                    .as_deref()
                    .filter(|id| is_valid_correlation_id(id)),
            ) {
                self.record_message_claim_for_fence(msg_id, req_id);
            }
        }
    }

    fn record_prior_message_id(&mut self, message_id: String) {
        if self.prior_message_ids.insert(message_id) {
            self.prior_message_history_truncated = true;
        }
    }

    fn mark_tool_terminal(&mut self, tool_call_id: String) {
        self.active_tools.remove(&tool_call_id);
        self.known_permission_tools.remove(&tool_call_id);
        self.terminal_tools.insert(tool_call_id);
        if self.active_tools.is_empty() {
            self.awaiting_post_end_turn_tools = false;
        }
    }

    fn retire_current_turn_message_ids(&mut self) {
        for id in self.current_turn_message_ids.drain_in_order() {
            self.record_prior_message_id(id);
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ReplayMessageClaim<'a> {
    Single(&'a str),
    Conflicted,
}

/// Pure causal replay reconciliation for an unconfirmed `session/prompt` delivery.
///
/// **STRICT INVARIANT:** NEVER resolves `OutcomeUnknown` or authorizes retry by plain prompt
/// text equality! Returns [`TurnDeliveryOutcome::Accepted`] ONLY when `replayed_updates`
/// contains an update for `expected_session` proving explicit causal correlation via either:
/// 1. Server-echoed `_meta.clientRequestId == request_id`, OR
/// 2. Live-stream-captured `observed_turn_id` (`messageId` recorded for THAT exact request
///    before ack loss).
///
/// Missing, empty, invalid-ID, wrong-session, stale, contradictory (on ANY update for
/// `expected_session`), or text-only replays (including identical prompts sent twice) ALWAYS
/// return [`TurnDeliveryOutcome::OutcomeUnknown`] — never `Accepted` and never `Rejected`.
pub fn reconcile_replay(
    expected_session: &AcpSessionId,
    request_id: &str,
    observed_turn_id: Option<&str>,
    replayed_updates: &[AcpSessionUpdate],
) -> TurnDeliveryOutcome {
    if !is_valid_correlation_id(request_id) {
        return TurnDeliveryOutcome::OutcomeUnknown {
            stage: "reconcile_replay".to_owned(),
            message: "cannot reconcile delivery without a valid request_id".to_owned(),
        };
    }
    if let Some(obs_id) = observed_turn_id
        && !is_valid_correlation_id(obs_id)
    {
        return TurnDeliveryOutcome::OutcomeUnknown {
            stage: "reconcile_replay".to_owned(),
            message: "cannot reconcile delivery with an invalid observed_turn_id".to_owned(),
        };
    }

    // Pre-scan ALL updates for `expected_session`:
    // - Reject malformed correlation IDs defensively (even if constructed outside the decoder).
    // - Track which `clientRequestId`s claim each `message_id`; any `message_id` claimed by >=2
    //   distinct `clientRequestId`s is poisoned as `Conflicted`.
    // - Hard contradiction: any update carrying `observed_turn_id` with a different
    //   `clientRequestId` immediately fails closed to `OutcomeUnknown`.
    // - Request-side contradiction: on a multi-message turn the server may echo `request_id`
    //   across distinct user/thought/agent `message_id`s, so a different `message_id` on an
    //   update for `request_id` is only a contradiction when `request_id` carried at least one
    //   `message_id` on `expected_session` and never matched `observed_turn_id`.
    let mut claims_by_msg: BTreeMap<&str, ReplayMessageClaim<'_>> = BTreeMap::new();
    let mut req_msg_ids: BTreeSet<&str> = BTreeSet::new();
    for update in replayed_updates {
        if update.session_id != *expected_session {
            continue;
        }
        if update
            .message_id
            .as_deref()
            .is_some_and(|id| !is_valid_correlation_id(id))
        {
            return TurnDeliveryOutcome::OutcomeUnknown {
                stage: "reconcile_replay".to_owned(),
                message: "replayed session updates contain an invalid message_id".to_owned(),
            };
        }
        if update
            .client_request_id
            .as_deref()
            .is_some_and(|id| !is_valid_correlation_id(id))
        {
            return TurnDeliveryOutcome::OutcomeUnknown {
                stage: "reconcile_replay".to_owned(),
                message: "replayed session updates contain an invalid client_request_id".to_owned(),
            };
        }
        if let (Some(msg_id), Some(echoed_req)) = (
            update.message_id.as_deref(),
            update.client_request_id.as_deref(),
        ) {
            claims_by_msg
                .entry(msg_id)
                .and_modify(|claim| match *claim {
                    ReplayMessageClaim::Single(existing) if existing != echoed_req => {
                        *claim = ReplayMessageClaim::Conflicted;
                    }
                    _ => {}
                })
                .or_insert(ReplayMessageClaim::Single(echoed_req));
        }
        if let Some(obs_id) = observed_turn_id
            && update.message_id.as_deref() == Some(obs_id)
            && let Some(echoed_req) = update.client_request_id.as_deref()
            && echoed_req != request_id
        {
            return TurnDeliveryOutcome::OutcomeUnknown {
                stage: "reconcile_replay".to_owned(),
                message: "replayed session updates contain contradictory clientRequestId for observed_turn_id"
                    .to_owned(),
            };
        }
        if update.client_request_id.as_deref() == Some(request_id)
            && let Some(msg_id) = update.message_id.as_deref()
        {
            req_msg_ids.insert(msg_id);
        }
    }

    if req_msg_ids
        .iter()
        .any(|msg_id| claims_by_msg.get(msg_id) == Some(&ReplayMessageClaim::Conflicted))
    {
        return TurnDeliveryOutcome::OutcomeUnknown {
            stage: "reconcile_replay".to_owned(),
            message:
                "replayed session updates contain conflicting clientRequestId claims for message_id"
                    .to_owned(),
        };
    }
    if let Some(obs_id) = observed_turn_id
        && claims_by_msg.get(obs_id) == Some(&ReplayMessageClaim::Conflicted)
    {
        return TurnDeliveryOutcome::OutcomeUnknown {
            stage: "reconcile_replay".to_owned(),
            message: "replayed session updates contain conflicting clientRequestId claims for observed_turn_id"
                .to_owned(),
        };
    }

    let saw_req_with_any_msg_id = !req_msg_ids.is_empty();
    let saw_req_matching_obs_id = observed_turn_id.is_some_and(|obs| req_msg_ids.contains(obs));
    if observed_turn_id.is_some() && saw_req_with_any_msg_id && !saw_req_matching_obs_id {
        return TurnDeliveryOutcome::OutcomeUnknown {
            stage: "reconcile_replay".to_owned(),
            message: "replayed session updates contain contradictory message_id for request_id"
                .to_owned(),
        };
    }

    // Correlation leg 1: explicit server-echoed `_meta.clientRequestId == request_id` on
    // `expected_session`.
    let mut leg1_matched = false;
    let mut leg1_turn_id = None;
    for update in replayed_updates {
        if update.session_id != *expected_session {
            continue;
        }
        if update.client_request_id.as_deref() == Some(request_id) {
            leg1_matched = true;
            if leg1_turn_id.is_none() {
                leg1_turn_id = update.message_id.clone();
            }
        }
    }
    if leg1_matched {
        return TurnDeliveryOutcome::Accepted {
            turn_id: if saw_req_matching_obs_id {
                observed_turn_id.map(ToOwned::to_owned)
            } else {
                leg1_turn_id.or_else(|| observed_turn_id.map(ToOwned::to_owned))
            },
        };
    }

    // Correlation leg 2: explicit live-stream-captured `observed_turn_id` (`messageId`) on
    // `expected_session`.
    if let Some(obs_id) = observed_turn_id {
        for update in replayed_updates {
            if update.session_id != *expected_session {
                continue;
            }
            if update.message_id.as_deref() == Some(obs_id) {
                return TurnDeliveryOutcome::Accepted {
                    turn_id: Some(obs_id.to_owned()),
                };
            }
        }
    }

    TurnDeliveryOutcome::OutcomeUnknown {
        stage: "reconcile_replay".to_owned(),
        message: "replayed session updates did not prove causal delivery correlation".to_owned(),
    }
}

fn validate_rpc_id(rpc_id: &RpcId) -> Result<(), AcpProtocolError> {
    if let RpcId::String(id) = rpc_id
        && !is_valid_correlation_id(id)
    {
        return Err(AcpProtocolError::InvalidJsonRpc(
            "JSON-RPC string `id` must be non-empty without surrounding whitespace or control characters"
                .to_owned(),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use crate::messages::{
        AcpPermissionOption, AcpPermissionOptionKind, AcpPermissionToolCall, AcpToolCall,
        AcpToolCallUpdate,
    };

    use super::*;

    const SID_A: &str = "550e8400-e29b-41d4-a716-446655440000";
    const SID_B: &str = "660e8400-e29b-41d4-a716-446655440000";

    fn sid_a() -> AcpSessionId {
        AcpSessionId::parse(SID_A).unwrap()
    }

    fn sid_b() -> AcpSessionId {
        AcpSessionId::parse(SID_B).unwrap()
    }

    fn tool_call_update(
        session_id: AcpSessionId,
        tool_call_id: &str,
        status: AcpToolCallStatus,
    ) -> AcpSessionUpdate {
        AcpSessionUpdate {
            session_id,
            kind: AcpSessionUpdateKind::ToolCallUpdate(AcpToolCallUpdate {
                tool_call_id: tool_call_id.to_owned(),
                title: None,
                kind: None,
                status: Some(status),
                raw_output: None,
            }),
            message_id: None,
            client_request_id: None,
        }
    }

    fn tool_call_start(
        session_id: AcpSessionId,
        tool_call_id: &str,
        status: AcpToolCallStatus,
    ) -> AcpSessionUpdate {
        AcpSessionUpdate {
            session_id,
            kind: AcpSessionUpdateKind::ToolCall(AcpToolCall {
                tool_call_id: tool_call_id.to_owned(),
                title: Some("run".to_owned()),
                kind: Some("execute".to_owned()),
                status,
                raw_input: None,
                raw_output: None,
            }),
            message_id: None,
            client_request_id: None,
        }
    }

    fn user_chunk(
        session_id: AcpSessionId,
        text: &str,
        message_id: Option<&str>,
        client_request_id: Option<&str>,
    ) -> AcpSessionUpdate {
        AcpSessionUpdate {
            session_id,
            kind: AcpSessionUpdateKind::UserMessageChunk {
                text: Some(text.to_owned()),
                content_type: Some("text".to_owned()),
            },
            message_id: message_id.map(ToOwned::to_owned),
            client_request_id: client_request_id.map(ToOwned::to_owned),
        }
    }

    fn agent_chunk(
        session_id: AcpSessionId,
        text: &str,
        message_id: Option<&str>,
        client_request_id: Option<&str>,
    ) -> AcpSessionUpdate {
        AcpSessionUpdate {
            session_id,
            kind: AcpSessionUpdateKind::AgentMessageChunk {
                text: Some(text.to_owned()),
                content_type: Some("text".to_owned()),
            },
            message_id: message_id.map(ToOwned::to_owned),
            client_request_id: client_request_id.map(ToOwned::to_owned),
        }
    }

    fn sample_permission_request(session_id: AcpSessionId) -> AcpPermissionRequest {
        AcpPermissionRequest {
            session_id,
            tool_call: AcpPermissionToolCall {
                tool_call_id: "tc-perm".to_owned(),
                title: Some("Run command".to_owned()),
                kind: Some("execute".to_owned()),
                status: Some(AcpToolCallStatus::Pending),
                raw_input: None,
            },
            options: vec![
                AcpPermissionOption {
                    option_id: "allow-once".to_owned(),
                    name: "Allow once".to_owned(),
                    kind: AcpPermissionOptionKind::AllowOnce,
                },
                AcpPermissionOption {
                    option_id: "reject-once".to_owned(),
                    name: "Reject once".to_owned(),
                    kind: AcpPermissionOptionKind::RejectOnce,
                },
            ],
        }
    }

    #[test]
    fn enforces_single_in_flight_prompt_and_process_liveness() {
        let mut tracker = AcpTurnTracker::new(sid_a());
        assert_eq!(tracker.readiness(false), AdapterReadiness::Exited);
        assert!(!tracker.can_accept_prompt(false));
        assert!(
            tracker
                .begin_prompt(RpcId::Number(1), "req-1".into(), false)
                .is_err()
        );

        assert_eq!(tracker.readiness(true), AdapterReadiness::ReadyIdle);
        assert!(tracker.can_accept_prompt(true));

        tracker
            .begin_prompt(RpcId::Number(1), "req-1".into(), true)
            .unwrap();
        assert_eq!(tracker.readiness(true), AdapterReadiness::Busy);
        assert!(!tracker.can_accept_prompt(true));

        // Second prompt from another caller (e.g. Wire) MUST be rejected while active.
        assert!(
            tracker
                .begin_prompt(RpcId::Number(2), "req-2".into(), true)
                .is_err()
        );

        // Foreign session update MUST be rejected.
        assert!(matches!(
            tracker.on_session_update(&user_chunk(sid_b(), "hi", Some("m1"), None)),
            Err(AcpProtocolError::InvalidSessionId(_))
        ));

        tracker
            .on_prompt_result(
                &RpcId::Number(1),
                PromptResult {
                    stop_reason: AcpStopReason::EndTurn,
                    usage: None,
                },
            )
            .unwrap();
        assert_eq!(tracker.readiness(true), AdapterReadiness::ReadyIdle);
        assert!(tracker.can_accept_prompt(true));
    }

    #[test]
    fn premature_end_turn_with_active_tools_blocks_next_prompt_until_all_tools_terminate() {
        let mut tracker = AcpTurnTracker::new(sid_a());
        tracker
            .begin_prompt(RpcId::Number(1), "req-1".into(), true)
            .unwrap();

        tracker
            .on_session_update(&tool_call_start(
                sid_a(),
                "tc-1",
                AcpToolCallStatus::Pending,
            ))
            .unwrap();
        tracker
            .on_session_update(&tool_call_start(
                sid_a(),
                "tc-2",
                AcpToolCallStatus::InProgress,
            ))
            .unwrap();
        tracker
            .on_session_update(&tool_call_update(
                sid_a(),
                "tc-1",
                AcpToolCallStatus::InProgress,
            ))
            .unwrap();

        // Premature `end_turn` arrives while tc-1 and tc-2 are still InProgress!
        tracker
            .on_prompt_result(
                &RpcId::Number(1),
                PromptResult {
                    stop_reason: AcpStopReason::EndTurn,
                    usage: None,
                },
            )
            .unwrap();

        assert!(tracker.active_prompt().is_none());
        assert!(tracker.is_awaiting_post_end_turn_tools());
        assert_eq!(tracker.readiness(true), AdapterReadiness::Busy);
        assert!(!tracker.can_accept_prompt(true));
        assert!(
            tracker
                .begin_prompt(RpcId::Number(2), "req-2".into(), true)
                .is_err()
        );

        // Terminating tc-1 alone still keeps the tracker Busy because tc-2 is running.
        tracker
            .on_session_update(&tool_call_update(
                sid_a(),
                "tc-1",
                AcpToolCallStatus::Completed,
            ))
            .unwrap();
        assert_eq!(tracker.readiness(true), AdapterReadiness::Busy);
        assert!(!tracker.can_accept_prompt(true));

        // Partial tool_call_update without a status change keeps tc-2 active and Busy.
        tracker
            .on_session_update(&AcpSessionUpdate {
                session_id: sid_a(),
                kind: AcpSessionUpdateKind::ToolCallUpdate(AcpToolCallUpdate {
                    tool_call_id: "tc-2".to_owned(),
                    title: Some("still running".to_owned()),
                    kind: None,
                    status: None,
                    raw_output: None,
                }),
                message_id: None,
                client_request_id: None,
            })
            .unwrap();
        assert_eq!(tracker.readiness(true), AdapterReadiness::Busy);

        // Terminating tc-2 with Failed (or Cancelled) finally unlocks ReadyIdle.
        tracker
            .on_session_update(&tool_call_update(
                sid_a(),
                "tc-2",
                AcpToolCallStatus::Failed,
            ))
            .unwrap();
        assert!(!tracker.is_awaiting_post_end_turn_tools());
        assert_eq!(tracker.readiness(true), AdapterReadiness::ReadyIdle);
        assert!(tracker.can_accept_prompt(true));

        // Also verify `Cancelled` terminal tool status unblocks post-end_turn wait.
        tracker
            .begin_prompt(RpcId::Number(3), "req-3".into(), true)
            .unwrap();
        tracker
            .on_session_update(&tool_call_start(
                sid_a(),
                "tc-3",
                AcpToolCallStatus::Pending,
            ))
            .unwrap();
        tracker
            .on_prompt_result(
                &RpcId::Number(3),
                PromptResult {
                    stop_reason: AcpStopReason::EndTurn,
                    usage: None,
                },
            )
            .unwrap();
        assert!(!tracker.can_accept_prompt(true));
        tracker
            .on_session_update(&tool_call_update(
                sid_a(),
                "tc-3",
                AcpToolCallStatus::Cancelled,
            ))
            .unwrap();
        assert!(tracker.can_accept_prompt(true));
    }

    #[test]
    fn cancelled_stop_reason_clears_active_tools_and_pending_permissions() {
        let mut tracker = AcpTurnTracker::new(sid_a());
        tracker
            .begin_prompt(RpcId::Number(1), "req-1".into(), true)
            .unwrap();
        tracker
            .on_session_update(&tool_call_start(
                sid_a(),
                "tc-1",
                AcpToolCallStatus::InProgress,
            ))
            .unwrap();
        tracker
            .on_permission_request(
                RpcId::String("1".into()),
                sample_permission_request(sid_a()),
            )
            .unwrap();
        assert_eq!(tracker.pending_permissions().len(), 1);
        assert_eq!(tracker.active_tools().len(), 1);

        tracker
            .on_prompt_result(
                &RpcId::Number(1),
                PromptResult {
                    stop_reason: AcpStopReason::Cancelled,
                    usage: None,
                },
            )
            .unwrap();

        assert!(tracker.active_tools().is_empty());
        assert!(tracker.pending_permissions().is_empty());
        assert!(!tracker.is_awaiting_post_end_turn_tools());
        assert_eq!(tracker.readiness(true), AdapterReadiness::ReadyIdle);
        assert!(tracker.can_accept_prompt(true));
    }

    #[test]
    fn pending_permission_blocks_prompt_until_resolved() {
        let mut tracker = AcpTurnTracker::new(sid_a());
        tracker
            .on_permission_request(
                RpcId::String("1".into()),
                sample_permission_request(sid_a()),
            )
            .unwrap();
        assert_eq!(tracker.readiness(true), AdapterReadiness::Busy);
        assert!(!tracker.can_accept_prompt(true));
        assert!(
            tracker
                .begin_prompt(RpcId::Number(2), "req-2".into(), true)
                .is_err()
        );

        let resolved = tracker.on_permission_resolved(&RpcId::String("1".into()));
        assert!(resolved.is_some());
        assert_eq!(tracker.readiness(true), AdapterReadiness::ReadyIdle);
        assert!(tracker.can_accept_prompt(true));
    }

    #[test]
    fn transport_uncertainty_latches_fence_blocking_blind_retries_until_accepted_reconcile() {
        let mut tracker = AcpTurnTracker::new(sid_a());
        tracker
            .begin_prompt(RpcId::Number(10), "req-10".into(), true)
            .unwrap();
        tracker
            .on_session_update(&user_chunk(sid_a(), "run tests", Some("msg-10"), None))
            .unwrap();
        assert_eq!(
            tracker.active_prompt().unwrap().observed_turn_id.as_deref(),
            Some("msg-10")
        );

        tracker
            .on_transport_uncertainty("req-10".into(), "prompt_ack_timeout".into())
            .unwrap();
        assert!(tracker.active_prompt().is_none());
        assert_eq!(
            tracker
                .unconfirmed_fence()
                .unwrap()
                .observed_turn_id
                .as_deref(),
            Some("msg-10")
        );
        assert_eq!(tracker.readiness(true), AdapterReadiness::Busy);
        assert!(!tracker.can_accept_prompt(true));
        assert!(
            tracker
                .begin_prompt(RpcId::Number(11), "req-10".into(), true)
                .is_err()
        );

        // OutcomeUnknown NEVER clears the fence.
        let unknown = reconcile_replay(&sid_a(), "req-10", Some("msg-10"), &[]);
        assert!(unknown.is_outcome_unknown());
        assert!(!tracker.clear_unconfirmed_fence_on_reconciled("req-10", &unknown));
        assert!(!tracker.can_accept_prompt(true));

        // Proven causal acceptance clears the fence ONLY for the matching request_id.
        let accepted = reconcile_replay(
            &sid_a(),
            "req-10",
            Some("msg-10"),
            &[user_chunk(sid_a(), "run tests", Some("msg-10"), None)],
        );
        assert_eq!(
            accepted,
            TurnDeliveryOutcome::Accepted {
                turn_id: Some("msg-10".to_owned()),
            }
        );
        assert!(!tracker.clear_unconfirmed_fence_on_reconciled("req-other", &accepted));
        assert!(tracker.clear_unconfirmed_fence_on_reconciled("req-10", &accepted));
        assert_eq!(tracker.readiness(true), AdapterReadiness::ReadyIdle);
        assert!(tracker.can_accept_prompt(true));
    }

    #[test]
    fn reconcile_replay_never_matches_by_prompt_text_and_stays_unknown_on_identical_or_stale_replays()
     {
        // Identical prompt text sent twice (no clientRequestId, no observed_turn_id): MUST stay OutcomeUnknown!
        let identical_twice = vec![
            user_chunk(sid_a(), "run cargo test", Some("msg-1"), Some("req-1")),
            user_chunk(sid_a(), "run cargo test", Some("msg-2"), None),
        ];
        let outcome = reconcile_replay(&sid_a(), "req-2", None, &identical_twice);
        assert!(
            outcome.is_outcome_unknown(),
            "identical prompt text must never prove delivery: {outcome:?}"
        );

        // Empty replay -> OutcomeUnknown (NEVER Rejected).
        assert!(reconcile_replay(&sid_a(), "req-2", Some("msg-2"), &[]).is_outcome_unknown());

        // Missing/stale correlation -> OutcomeUnknown.
        let stale = vec![user_chunk(
            sid_a(),
            "run cargo test",
            Some("msg-1"),
            Some("req-1"),
        )];
        assert!(reconcile_replay(&sid_a(), "req-2", Some("msg-2"), &stale).is_outcome_unknown());

        // Wrong session with matching clientRequestId AND messageId -> OutcomeUnknown!
        let wrong_session = vec![user_chunk(
            sid_b(),
            "run cargo test",
            Some("msg-2"),
            Some("req-2"),
        )];
        assert!(
            reconcile_replay(&sid_a(), "req-2", Some("msg-2"), &wrong_session).is_outcome_unknown()
        );

        // Contradictory clientRequestId on matching messageId -> OutcomeUnknown!
        let contradictory = vec![user_chunk(
            sid_a(),
            "run cargo test",
            Some("msg-2"),
            Some("req-other"),
        )];
        assert!(
            reconcile_replay(&sid_a(), "req-2", Some("msg-2"), &contradictory).is_outcome_unknown()
        );
    }

    #[test]
    fn reconcile_replay_accepts_only_on_explicit_causal_correlation() {
        // Leg 1: echoed `_meta.clientRequestId == request_id` on expected_session.
        let echoed = vec![user_chunk(
            sid_a(),
            "status?",
            Some("msg-99"),
            Some("req-99"),
        )];
        assert_eq!(
            reconcile_replay(&sid_a(), "req-99", None, &echoed),
            TurnDeliveryOutcome::Accepted {
                turn_id: Some("msg-99".to_owned()),
            }
        );

        // Leg 1 without message_id still proves causal acceptance with turn_id: None.
        let echoed_no_msg = vec![user_chunk(sid_a(), "status?", None, Some("req-100"))];
        assert_eq!(
            reconcile_replay(&sid_a(), "req-100", None, &echoed_no_msg),
            TurnDeliveryOutcome::Accepted { turn_id: None }
        );

        // Leg 2: live-stream-captured `observed_turn_id` on expected_session.
        let captured = vec![user_chunk(sid_a(), "status?", Some("msg-101"), None)];
        assert_eq!(
            reconcile_replay(&sid_a(), "req-101", Some("msg-101"), &captured),
            TurnDeliveryOutcome::Accepted {
                turn_id: Some("msg-101".to_owned()),
            }
        );
    }

    #[test]
    fn reconcile_replay_rejects_invalid_ids_and_multi_chunk_contradictions() {
        // Invalid request_id must immediately fail closed even when observed_turn_id matches.
        let valid_chunk = vec![user_chunk(sid_a(), "hi", Some("msg-2"), None)];
        for bad_req in ["", "   ", " req-2", "req-2 ", "req\n2", "req\x1b2"] {
            assert!(
                reconcile_replay(&sid_a(), bad_req, Some("msg-2"), &valid_chunk)
                    .is_outcome_unknown(),
                "expected OutcomeUnknown for invalid request_id {bad_req:?}"
            );
        }

        // Invalid observed_turn_id must immediately fail closed even when request_id matches
        // (both with and without a `message_id` on the echoed update).
        let echoed_chunk = vec![user_chunk(sid_a(), "hi", Some("msg-2"), Some("req-2"))];
        let echoed_chunk_no_msg = vec![user_chunk(sid_a(), "hi", None, Some("req-2"))];
        for bad_obs in ["", "   ", " msg-2", "msg-2 ", "msg\n2", "msg\x1b2"] {
            assert!(
                reconcile_replay(&sid_a(), "req-2", Some(bad_obs), &echoed_chunk)
                    .is_outcome_unknown(),
                "expected OutcomeUnknown for invalid observed_turn_id {bad_obs:?}"
            );
            assert!(
                reconcile_replay(&sid_a(), "req-2", Some(bad_obs), &echoed_chunk_no_msg)
                    .is_outcome_unknown(),
                "expected OutcomeUnknown for invalid observed_turn_id {bad_obs:?} without message_id"
            );
        }

        // Defensively reject malformed correlation IDs inside replayed updates on expected_session.
        for bad_id in ["", " ", " M ", "M\n", "M\x7f"] {
            let bad_msg_replay = vec![user_chunk(sid_a(), "hi", Some(bad_id), Some("req-2"))];
            assert!(
                reconcile_replay(&sid_a(), "req-2", None, &bad_msg_replay).is_outcome_unknown(),
                "expected OutcomeUnknown for malformed replay message_id {bad_id:?}"
            );
            let bad_req_replay = vec![user_chunk(sid_a(), "hi", Some("msg-2"), Some(bad_id))];
            assert!(
                reconcile_replay(&sid_a(), "req-2", Some("msg-2"), &bad_req_replay)
                    .is_outcome_unknown(),
                "expected OutcomeUnknown for malformed replay client_request_id {bad_id:?}"
            );
        }

        // Multi-chunk Leg 2 contradiction: chunk 1 contradicts client_request_id for msg-2,
        // chunk 2 omits client_request_id for msg-2 -> MUST stay OutcomeUnknown in BOTH orders.
        let leg2_contradiction_first = vec![
            user_chunk(sid_a(), "part 1", Some("msg-2"), Some("req-1")),
            user_chunk(sid_a(), "part 2", Some("msg-2"), None),
        ];
        assert!(
            reconcile_replay(&sid_a(), "req-2", Some("msg-2"), &leg2_contradiction_first)
                .is_outcome_unknown()
        );
        let leg2_contradiction_second = vec![
            user_chunk(sid_a(), "part 2", Some("msg-2"), None),
            user_chunk(sid_a(), "part 1", Some("msg-2"), Some("req-1")),
        ];
        assert!(
            reconcile_replay(&sid_a(), "req-2", Some("msg-2"), &leg2_contradiction_second)
                .is_outcome_unknown()
        );

        // Multi-chunk Leg 1 contradiction: chunk 1 contradicts observed_turn_id for req-2,
        // chunk 2 omits message_id for req-2 -> MUST stay OutcomeUnknown in BOTH orders.
        let leg1_contradiction_first = vec![
            user_chunk(sid_a(), "part 1", Some("msg-other"), Some("req-2")),
            user_chunk(sid_a(), "part 2", None, Some("req-2")),
        ];
        assert!(
            reconcile_replay(&sid_a(), "req-2", Some("msg-2"), &leg1_contradiction_first)
                .is_outcome_unknown()
        );
        let leg1_contradiction_second = vec![
            user_chunk(sid_a(), "part 2", None, Some("req-2")),
            user_chunk(sid_a(), "part 1", Some("msg-other"), Some("req-2")),
        ];
        assert!(
            reconcile_replay(&sid_a(), "req-2", Some("msg-2"), &leg1_contradiction_second)
                .is_outcome_unknown()
        );

        // Contradiction on a DIFFERENT session does not poison expected_session reconciliation.
        let foreign_contradiction = vec![
            user_chunk(sid_b(), "foreign", Some("msg-2"), Some("req-other")),
            user_chunk(sid_a(), "expected", Some("msg-2"), None),
        ];
        assert_eq!(
            reconcile_replay(&sid_a(), "req-2", Some("msg-2"), &foreign_contradiction),
            TurnDeliveryOutcome::Accepted {
                turn_id: Some("msg-2".to_owned()),
            }
        );
    }

    #[test]
    fn prior_turn_and_replayed_message_ids_cannot_hijack_new_prompt_observed_turn_id() {
        let mut tracker = AcpTurnTracker::new(sid_a());

        // Seed from replay (including a foreign-session message that should be ignored) and
        // explicit known IDs.
        tracker.seed_from_replay(&[
            user_chunk(sid_a(), "hist", Some("msg-replay"), None),
            user_chunk(sid_b(), "foreign", Some("msg-foreign"), None),
        ]);
        tracker.record_known_message_ids(["msg-seeded"]);
        assert!(tracker.has_prior_message_id("msg-replay"));
        assert!(tracker.has_prior_message_id("msg-seeded"));
        assert!(!tracker.has_prior_message_id("msg-foreign"));

        // Turn 1 sees multiple chunks of msg-1 and an agent response msg-1-agent.
        tracker
            .begin_prompt(RpcId::Number(1), "req-1".into(), true)
            .unwrap();
        // Seeded/replayed IDs cannot latch onto Turn 1.
        tracker
            .on_session_update(&user_chunk(sid_a(), "old", Some("msg-replay"), None))
            .unwrap();
        tracker
            .on_session_update(&user_chunk(sid_a(), "old", Some("msg-seeded"), None))
            .unwrap();
        assert_eq!(tracker.active_prompt().unwrap().observed_turn_id, None);

        // First fresh chunk of Turn 1 latches msg-1; second chunk keeps msg-1; agent chunk
        // msg-1-agent is also recorded for retirement when Turn 1 ends.
        tracker
            .on_session_update(&user_chunk(sid_a(), "turn 1 a", Some("msg-1"), None))
            .unwrap();
        tracker
            .on_session_update(&user_chunk(sid_a(), "turn 1 b", Some("msg-1"), None))
            .unwrap();
        tracker
            .on_session_update(&AcpSessionUpdate {
                session_id: sid_a(),
                kind: AcpSessionUpdateKind::AgentMessageChunk {
                    text: Some("reply 1".to_owned()),
                    content_type: Some("text".to_owned()),
                },
                message_id: Some("msg-1-agent".to_owned()),
                client_request_id: None,
            })
            .unwrap();
        assert_eq!(
            tracker.active_prompt().unwrap().observed_turn_id.as_deref(),
            Some("msg-1")
        );
        tracker
            .on_prompt_result(
                &RpcId::Number(1),
                PromptResult {
                    stop_reason: AcpStopReason::EndTurn,
                    usage: None,
                },
            )
            .unwrap();
        assert!(tracker.has_prior_message_id("msg-1"));
        assert!(tracker.has_prior_message_id("msg-1-agent"));

        // Idle stray chunk between turns is also recorded as prior.
        tracker
            .on_session_update(&user_chunk(sid_a(), "stray", Some("msg-idle"), None))
            .unwrap();
        assert!(tracker.has_prior_message_id("msg-idle"));

        // Turn 2 starts; late/retransmitted chunks from Turn 1 or idle MUST NOT hijack Turn 2!
        tracker
            .begin_prompt(RpcId::Number(2), "req-2".into(), true)
            .unwrap();
        for stale in [
            "msg-1",
            "msg-1-agent",
            "msg-idle",
            "msg-replay",
            "msg-seeded",
        ] {
            tracker
                .on_session_update(&user_chunk(sid_a(), "late", Some(stale), None))
                .unwrap();
            assert_eq!(
                tracker.active_prompt().unwrap().observed_turn_id,
                None,
                "stale message_id `{stale}` must not hijack Turn 2"
            );
        }

        // If Turn 2 hits transport uncertainty before any fresh message_id arrives, its fence
        // MUST have observed_turn_id == None so replaying Turn 1 cannot falsely accept Turn 2.
        tracker
            .on_transport_uncertainty("req-2".into(), "ack_timeout".into())
            .unwrap();
        assert_eq!(tracker.unconfirmed_fence().unwrap().observed_turn_id, None);
        let outcome = reconcile_replay(
            &sid_a(),
            "req-2",
            tracker
                .unconfirmed_fence()
                .unwrap()
                .observed_turn_id
                .as_deref(),
            &[user_chunk(sid_a(), "turn 1 a", Some("msg-1"), None)],
        );
        assert!(outcome.is_outcome_unknown());

        // BoundedIdSet evicts oldest entries once capacity is reached.
        let mut bounded = BoundedIdSet::new(2);
        bounded.insert("a".into());
        bounded.insert("b".into());
        bounded.insert("c".into());
        assert!(!bounded.contains("a"));
        assert!(bounded.contains("b"));
        assert!(bounded.contains("c"));
    }

    #[test]
    fn tool_call_updates_never_invent_phantom_tools_and_terminal_tools_are_absorbing() {
        let mut tracker = AcpTurnTracker::new(sid_a());

        // Unknown ToolCallUpdate while idle MUST NOT wedge readiness.
        tracker
            .on_session_update(&tool_call_update(
                sid_a(),
                "phantom-idle",
                AcpToolCallStatus::InProgress,
            ))
            .unwrap();
        tracker
            .on_session_update(&tool_call_update(
                sid_a(),
                "phantom-pending",
                AcpToolCallStatus::Pending,
            ))
            .unwrap();
        assert!(tracker.active_tools().is_empty());
        assert_eq!(tracker.readiness(true), AdapterReadiness::ReadyIdle);
        assert!(tracker.can_accept_prompt(true));

        // ToolCallUpdate for a tool tracked via pending_permissions IS permitted to update active_tools.
        tracker
            .on_permission_request(
                RpcId::String("perm-1".into()),
                sample_permission_request(sid_a()),
            )
            .unwrap();
        tracker
            .on_session_update(&tool_call_update(
                sid_a(),
                "tc-perm",
                AcpToolCallStatus::InProgress,
            ))
            .unwrap();
        assert_eq!(
            tracker.active_tools().get("tc-perm"),
            Some(&AcpToolCallStatus::InProgress)
        );
        tracker.on_permission_resolved(&RpcId::String("perm-1".into()));
        tracker
            .on_session_update(&tool_call_update(
                sid_a(),
                "tc-perm",
                AcpToolCallStatus::Completed,
            ))
            .unwrap();
        assert!(tracker.active_tools().is_empty());
        assert_eq!(tracker.readiness(true), AdapterReadiness::ReadyIdle);

        // Late InProgress or ToolCall(Pending) after Completed MUST NOT reactivate the tool.
        tracker
            .on_session_update(&tool_call_update(
                sid_a(),
                "tc-perm",
                AcpToolCallStatus::InProgress,
            ))
            .unwrap();
        tracker
            .on_session_update(&tool_call_start(
                sid_a(),
                "tc-perm",
                AcpToolCallStatus::Pending,
            ))
            .unwrap();
        assert!(tracker.active_tools().is_empty());
        assert_eq!(tracker.readiness(true), AdapterReadiness::ReadyIdle);
        assert!(tracker.can_accept_prompt(true));

        // Active tools cleared by `Cancelled` stop_reason become terminal and cannot reactivate.
        tracker
            .begin_prompt(RpcId::Number(1), "req-1".into(), true)
            .unwrap();
        tracker
            .on_session_update(&tool_call_start(
                sid_a(),
                "tc-cancel",
                AcpToolCallStatus::InProgress,
            ))
            .unwrap();
        tracker
            .on_prompt_result(
                &RpcId::Number(1),
                PromptResult {
                    stop_reason: AcpStopReason::Cancelled,
                    usage: None,
                },
            )
            .unwrap();
        assert!(tracker.active_tools().is_empty());
        assert_eq!(tracker.readiness(true), AdapterReadiness::ReadyIdle);

        tracker
            .on_session_update(&tool_call_update(
                sid_a(),
                "tc-cancel",
                AcpToolCallStatus::InProgress,
            ))
            .unwrap();
        tracker
            .on_session_update(&tool_call_start(
                sid_a(),
                "tc-cancel",
                AcpToolCallStatus::InProgress,
            ))
            .unwrap();
        assert!(tracker.active_tools().is_empty());
        assert_eq!(tracker.readiness(true), AdapterReadiness::ReadyIdle);
        assert!(tracker.can_accept_prompt(true));
    }

    #[test]
    fn transport_uncertainty_validates_request_id_preserves_turn_id_and_refuses_clobbering_fence() {
        let mut tracker = AcpTurnTracker::new(sid_a());

        // Invalid request_id or stage rejected without setting a fence.
        for bad_req in ["", "   ", " req-1", "req-1 ", "req\n1"] {
            assert!(matches!(
                tracker.on_transport_uncertainty(bad_req.into(), "timeout".into()),
                Err(AcpProtocolError::InvalidParams(_))
            ));
        }
        for bad_stage in ["", "   ", "bad\nstage"] {
            assert!(matches!(
                tracker.on_transport_uncertainty("req-1".into(), bad_stage.into()),
                Err(AcpProtocolError::InvalidParams(_))
            ));
        }
        assert!(tracker.unconfirmed_fence().is_none());

        // Start prompt, capture observed_turn_id, then trigger transport uncertainty twice for
        // the SAME request_id: observed_turn_id MUST be preserved while stage updates.
        tracker
            .begin_prompt(RpcId::Number(1), "req-1".into(), true)
            .unwrap();
        tracker
            .on_session_update(&user_chunk(sid_a(), "work", Some("msg-1"), None))
            .unwrap();
        tracker
            .on_transport_uncertainty("req-1".into(), "ack_timeout".into())
            .unwrap();
        assert_eq!(
            tracker
                .unconfirmed_fence()
                .unwrap()
                .observed_turn_id
                .as_deref(),
            Some("msg-1")
        );

        tracker
            .on_transport_uncertainty("req-1".into(), "process_eof".into())
            .unwrap();
        let fence = tracker.unconfirmed_fence().unwrap();
        assert_eq!(fence.request_id, "req-1");
        assert_eq!(fence.stage, "process_eof");
        assert_eq!(fence.observed_turn_id.as_deref(), Some("msg-1"));

        // Attempting to overwrite an unresolved fence with a DIFFERENT request_id MUST fail
        // and leave the existing fence untouched.
        assert!(matches!(
            tracker.on_transport_uncertainty("req-2".into(), "write_error".into()),
            Err(AcpProtocolError::InvalidParams(_))
        ));
        let fence_after = tracker.unconfirmed_fence().unwrap();
        assert_eq!(fence_after.request_id, "req-1");
        assert_eq!(fence_after.stage, "process_eof");
        assert_eq!(fence_after.observed_turn_id.as_deref(), Some("msg-1"));
    }

    #[test]
    fn validates_rpc_ids_prompt_result_error_matching_and_permission_guards() {
        let mut tracker = AcpTurnTracker::new(sid_a());

        // Invalid RpcId::String rejected on both begin_prompt and on_permission_request.
        for bad_id in ["", "   ", " 1", "1 ", "1\n", "1\x1b", "1\0"] {
            assert!(
                matches!(
                    tracker.begin_prompt(RpcId::String(bad_id.into()), "req-1".into(), true),
                    Err(AcpProtocolError::InvalidJsonRpc(_))
                ),
                "expected InvalidJsonRpc for begin_prompt rpc_id {bad_id:?}"
            );
            assert!(
                matches!(
                    tracker.on_permission_request(
                        RpcId::String(bad_id.into()),
                        sample_permission_request(sid_a()),
                    ),
                    Err(AcpProtocolError::InvalidJsonRpc(_))
                ),
                "expected InvalidJsonRpc for on_permission_request rpc_id {bad_id:?}"
            );
        }
        assert_eq!(tracker.readiness(true), AdapterReadiness::ReadyIdle);

        // Wrong-session and duplicate-rpc_id permission requests rejected.
        assert!(matches!(
            tracker.on_permission_request(
                RpcId::String("perm-foreign".into()),
                sample_permission_request(sid_b()),
            ),
            Err(AcpProtocolError::InvalidSessionId(_))
        ));
        assert!(tracker.pending_permissions().is_empty());

        tracker
            .on_permission_request(
                RpcId::String("perm-1".into()),
                sample_permission_request(sid_a()),
            )
            .unwrap();
        assert!(matches!(
            tracker.on_permission_request(
                RpcId::String("perm-1".into()),
                sample_permission_request(sid_a()),
            ),
            Err(AcpProtocolError::InvalidJsonRpc(_))
        ));
        assert_eq!(tracker.pending_permissions().len(), 1);
        tracker.on_permission_resolved(&RpcId::String("perm-1".into()));

        // Stale on_prompt_result and on_prompt_error while idle are rejected.
        assert!(matches!(
            tracker.on_prompt_result(
                &RpcId::Number(99),
                PromptResult {
                    stop_reason: AcpStopReason::EndTurn,
                    usage: None,
                },
            ),
            Err(AcpProtocolError::InvalidJsonRpc(_))
        ));
        assert!(matches!(
            tracker.on_prompt_error(&RpcId::Number(99)),
            Err(AcpProtocolError::InvalidJsonRpc(_))
        ));

        // Mismatched rpc_id while a prompt is active is rejected without clearing the active prompt.
        tracker
            .begin_prompt(RpcId::String("p-1".into()), "req-1".into(), true)
            .unwrap();
        assert!(matches!(
            tracker.on_prompt_result(
                &RpcId::String("p-other".into()),
                PromptResult {
                    stop_reason: AcpStopReason::EndTurn,
                    usage: None,
                },
            ),
            Err(AcpProtocolError::InvalidJsonRpc(_))
        ));
        assert!(matches!(
            tracker.on_prompt_error(&RpcId::String("p-other".into())),
            Err(AcpProtocolError::InvalidJsonRpc(_))
        ));
        assert_eq!(
            tracker.active_prompt().unwrap().rpc_id,
            RpcId::String("p-1".into())
        );

        // Matching rpc_id on on_prompt_error clears active prompt cleanly.
        tracker
            .on_prompt_error(&RpcId::String("p-1".into()))
            .unwrap();
        assert!(tracker.active_prompt().is_none());
        assert_eq!(tracker.readiness(true), AdapterReadiness::ReadyIdle);
    }

    #[test]
    fn reconcile_replay_accepts_multi_message_turn_when_request_id_matches_observed_turn_id() {
        // Normal multi-message turn: server echoes clientRequestId across distinct user, thought,
        // and agent message_ids. Agreement on `observed_turn_id` ("msg-1") MUST accept and prefer
        // `observed_turn_id` regardless of chunk order.
        let multi_msg = vec![
            user_chunk(sid_a(), "run checks", Some("msg-1"), Some("req-1")),
            agent_chunk(sid_a(), "running checks", Some("msg-2"), Some("req-1")),
        ];
        assert_eq!(
            reconcile_replay(&sid_a(), "req-1", Some("msg-1"), &multi_msg),
            TurnDeliveryOutcome::Accepted {
                turn_id: Some("msg-1".to_owned()),
            }
        );

        let reversed_multi_msg = vec![
            agent_chunk(sid_a(), "running checks", Some("msg-2"), Some("req-1")),
            AcpSessionUpdate {
                session_id: sid_a(),
                kind: AcpSessionUpdateKind::AgentThoughtChunk {
                    text: Some("thinking".to_owned()),
                    content_type: Some("text".to_owned()),
                },
                message_id: Some("msg-3".to_owned()),
                client_request_id: Some("req-1".to_owned()),
            },
            user_chunk(sid_a(), "run checks", Some("msg-1"), Some("req-1")),
        ];
        assert_eq!(
            reconcile_replay(&sid_a(), "req-1", Some("msg-1"), &reversed_multi_msg),
            TurnDeliveryOutcome::Accepted {
                turn_id: Some("msg-1".to_owned()),
            }
        );

        // True contradiction: `req-1` paired ONLY with different message_id(s) (never "msg-1")
        // MUST STILL fail closed to OutcomeUnknown.
        let agent_contradiction = vec![
            agent_chunk(sid_a(), "other", Some("msg-other"), Some("req-1")),
            agent_chunk(sid_a(), "tail", None, Some("req-1")),
        ];
        assert!(
            reconcile_replay(&sid_a(), "req-1", Some("msg-1"), &agent_contradiction)
                .is_outcome_unknown()
        );

        // Hard contradiction: any update for `observed_turn_id` carrying a different
        // clientRequestId MUST STILL fail closed even when another update matched both.
        let hard_contradiction = vec![
            user_chunk(sid_a(), "run checks", Some("msg-1"), Some("req-1")),
            agent_chunk(sid_a(), "running checks", Some("msg-2"), Some("req-1")),
            user_chunk(sid_a(), "conflict", Some("msg-1"), Some("req-other")),
        ];
        assert!(
            reconcile_replay(&sid_a(), "req-1", Some("msg-1"), &hard_contradiction)
                .is_outcome_unknown()
        );
    }

    #[test]
    fn seed_from_replay_clears_active_tools_and_restores_ready_idle_maintaining_disjoint_sets() {
        let mut tracker = AcpTurnTracker::new(sid_a());
        tracker
            .begin_prompt(RpcId::Number(1), "req-1".into(), true)
            .unwrap();
        tracker
            .on_session_update(&tool_call_start(
                sid_a(),
                "tc-1",
                AcpToolCallStatus::Pending,
            ))
            .unwrap();
        tracker
            .on_session_update(&tool_call_start(
                sid_a(),
                "tc-2",
                AcpToolCallStatus::InProgress,
            ))
            .unwrap();
        tracker
            .on_prompt_result(
                &RpcId::Number(1),
                PromptResult {
                    stop_reason: AcpStopReason::EndTurn,
                    usage: None,
                },
            )
            .unwrap();

        assert!(tracker.is_awaiting_post_end_turn_tools());
        assert_eq!(tracker.readiness(true), AdapterReadiness::Busy);
        assert!(!tracker.can_accept_prompt(true));

        // Seed terminal ToolCall for tc-1 on bound session and a foreign-session terminal
        // ToolCallUpdate for tc-2 (which must be ignored).
        tracker.seed_from_replay(&[
            tool_call_start(sid_a(), "tc-1", AcpToolCallStatus::Completed),
            tool_call_update(sid_b(), "tc-2", AcpToolCallStatus::Completed),
        ]);
        assert!(!tracker.active_tools().contains_key("tc-1"));
        assert!(tracker.terminal_tools.contains("tc-1"));
        assert!(tracker.active_tools().contains_key("tc-2"));
        assert!(!tracker.terminal_tools.contains("tc-2"));
        assert!(
            tracker
                .active_tools()
                .keys()
                .all(|id| !tracker.terminal_tools.contains(id))
        );
        assert!(tracker.is_awaiting_post_end_turn_tools());
        assert_eq!(tracker.readiness(true), AdapterReadiness::Busy);

        // Seed terminal ToolCallUpdate for remaining active tool tc-2 -> clears active_tools,
        // clears awaiting_post_end_turn_tools, and restores ReadyIdle.
        tracker.seed_from_replay(&[tool_call_update(sid_a(), "tc-2", AcpToolCallStatus::Failed)]);
        assert!(tracker.active_tools().is_empty());
        assert!(tracker.terminal_tools.contains("tc-1"));
        assert!(tracker.terminal_tools.contains("tc-2"));
        assert!(
            tracker
                .active_tools()
                .keys()
                .all(|id| !tracker.terminal_tools.contains(id))
        );
        assert!(!tracker.is_awaiting_post_end_turn_tools());
        assert_eq!(tracker.readiness(true), AdapterReadiness::ReadyIdle);
        assert!(tracker.can_accept_prompt(true));

        // Late active updates for replay-terminated tools MUST NOT reactivate them.
        tracker
            .on_session_update(&tool_call_start(
                sid_a(),
                "tc-1",
                AcpToolCallStatus::InProgress,
            ))
            .unwrap();
        tracker
            .on_session_update(&tool_call_update(
                sid_a(),
                "tc-2",
                AcpToolCallStatus::InProgress,
            ))
            .unwrap();
        assert!(tracker.active_tools().is_empty());
        assert_eq!(tracker.readiness(true), AdapterReadiness::ReadyIdle);
    }

    #[test]
    fn live_late_disproof_clears_fence_observed_turn_id_and_truncated_history_allows_tagged_latch()
    {
        // Foreign clientRequestId disproves an already-fenced observed_turn_id too.
        let mut tracker = AcpTurnTracker::new(sid_a());
        tracker
            .begin_prompt(RpcId::Number(1), "req-a".into(), true)
            .unwrap();
        tracker
            .on_session_update(&agent_chunk(sid_a(), "part", Some("msg-x"), None))
            .unwrap();
        tracker
            .on_transport_uncertainty("req-a".into(), "disconnect".into())
            .unwrap();
        assert_eq!(
            tracker
                .unconfirmed_fence()
                .unwrap()
                .observed_turn_id
                .as_deref(),
            Some("msg-x")
        );
        tracker
            .on_session_update(&agent_chunk(sid_a(), "part", Some("msg-x"), Some("req-b")))
            .unwrap();
        assert_eq!(tracker.unconfirmed_fence().unwrap().observed_turn_id, None);
        assert!(tracker.has_prior_message_id("msg-x"));

        // After prior history truncation, untagged chunks cannot latch, but explicit
        // server-tagged chunks matching active.request_id still can.
        let mut truncated = AcpTurnTracker::new(sid_a());
        truncated.record_known_message_ids((0..=MAX_PRIOR_MESSAGE_IDS).map(|n| format!("m{n}")));
        assert!(truncated.prior_message_history_truncated);
        truncated
            .begin_prompt(RpcId::Number(2), "req-a".into(), true)
            .unwrap();
        truncated
            .on_session_update(&agent_chunk(sid_a(), "old", Some("m0"), None))
            .unwrap();
        assert_eq!(truncated.active_prompt().unwrap().observed_turn_id, None);
        truncated
            .on_session_update(&agent_chunk(
                sid_a(),
                "tagged",
                Some("m-fresh"),
                Some("req-a"),
            ))
            .unwrap();
        assert_eq!(
            truncated
                .active_prompt()
                .unwrap()
                .observed_turn_id
                .as_deref(),
            Some("m-fresh")
        );
    }

    #[test]
    fn contradictory_live_attribution_blocks_reconciliation_across_edge_orders() {
        // 1. Secondary message conflict: M1 and M2 both explicitly claimed by req-a, then M2 is
        // contradicted by req-b. Partial replay carrying only (M1, req-a) MUST fail closed.
        let mut secondary = AcpTurnTracker::new(sid_a());
        secondary
            .begin_prompt(RpcId::Number(1), "req-a".into(), true)
            .unwrap();
        let m1_a = agent_chunk(sid_a(), "p1", Some("m1"), Some("req-a"));
        let m2_a = agent_chunk(sid_a(), "p2", Some("m2"), Some("req-a"));
        let m2_b = agent_chunk(sid_a(), "p2", Some("m2"), Some("req-b"));
        secondary.on_session_update(&m1_a).unwrap();
        secondary.on_session_update(&m2_a).unwrap();
        secondary
            .on_transport_uncertainty("req-a".into(), "disconnect".into())
            .unwrap();
        secondary.on_session_update(&m2_b).unwrap();
        assert!(
            secondary
                .unconfirmed_fence()
                .unwrap()
                .attribution
                .conflicted
        );
        assert_eq!(
            secondary.unconfirmed_fence().unwrap().observed_turn_id,
            None
        );
        assert!(
            secondary
                .reconcile_fenced_replay("req-a", std::slice::from_ref(&m1_a))
                .is_outcome_unknown()
        );
        assert!(!secondary.can_accept_prompt(true));

        // 2. Reverse order: foreign claim (m, req-b) arrives before (m, req-a) while active.
        let mut reverse = AcpTurnTracker::new(sid_a());
        reverse
            .begin_prompt(RpcId::Number(2), "req-a".into(), true)
            .unwrap();
        let m_b = agent_chunk(sid_a(), "p", Some("m-rev"), Some("req-b"));
        let m_a = agent_chunk(sid_a(), "p", Some("m-rev"), Some("req-a"));
        reverse.on_session_update(&m_b).unwrap();
        reverse.on_session_update(&m_a).unwrap();
        reverse
            .on_transport_uncertainty("req-a".into(), "disconnect".into())
            .unwrap();
        assert!(reverse.unconfirmed_fence().unwrap().attribution.conflicted);
        assert!(
            reverse
                .reconcile_fenced_replay("req-a", std::slice::from_ref(&m_a))
                .is_outcome_unknown()
        );
        assert!(!reverse.can_accept_prompt(true));

        // 3. Disproved untagged latch: (m1, None) then (m1, req-b) marks m1 conflicted without
        // permanently poisoning req-a, so turn_id=Some("m1") and turn_id=None are refused, while
        // a clean (m2, req-a) message still clears the fence.
        let mut untagged = AcpTurnTracker::new(sid_a());
        untagged
            .begin_prompt(RpcId::Number(3), "req-a".into(), true)
            .unwrap();
        untagged
            .on_session_update(&agent_chunk(sid_a(), "late", Some("m1"), None))
            .unwrap();
        untagged
            .on_session_update(&agent_chunk(sid_a(), "late", Some("m1"), Some("req-b")))
            .unwrap();
        untagged
            .on_transport_uncertainty("req-a".into(), "disconnect".into())
            .unwrap();
        let no_msg_a = agent_chunk(sid_a(), "ok", None, Some("req-a"));
        assert!(
            untagged
                .reconcile_fenced_replay("req-a", std::slice::from_ref(&no_msg_a))
                .is_outcome_unknown()
        );
        assert!(!untagged.clear_unconfirmed_fence_on_reconciled(
            "req-a",
            &TurnDeliveryOutcome::Accepted { turn_id: None },
        ));
        assert!(!untagged.clear_unconfirmed_fence_on_reconciled(
            "req-a",
            &TurnDeliveryOutcome::Accepted {
                turn_id: Some("m1".to_owned()),
            },
        ));
        let clean_m2 = agent_chunk(sid_a(), "real", Some("m2"), Some("req-a"));
        assert_eq!(
            untagged.reconcile_fenced_replay("req-a", &[clean_m2]),
            TurnDeliveryOutcome::Accepted {
                turn_id: Some("m2".to_owned()),
            }
        );
        assert!(untagged.can_accept_prompt(true));

        // 4. Cross-boundary live-vs-replay conflict + mismatched/missing fence guards.
        let mut cross = AcpTurnTracker::new(sid_a());
        assert!(
            cross
                .reconcile_fenced_replay("req-a", std::slice::from_ref(&m1_a))
                .is_outcome_unknown()
        );
        cross
            .begin_prompt(RpcId::Number(4), "req-a".into(), true)
            .unwrap();
        cross.on_session_update(&m1_a).unwrap();
        cross.on_session_update(&m2_a).unwrap();
        cross
            .on_transport_uncertainty("req-a".into(), "disconnect".into())
            .unwrap();
        assert!(
            cross
                .reconcile_fenced_replay("req-other", std::slice::from_ref(&m1_a))
                .is_outcome_unknown()
        );
        assert!(
            cross
                .reconcile_fenced_replay("req-a", &[m1_a, m2_b])
                .is_outcome_unknown()
        );
        assert!(cross.unconfirmed_fence().is_some());
    }

    #[test]
    fn permission_capacity_refuses_overflow_without_eviction_and_replay_preserves_terminal_bound() {
        let mut tracker = AcpTurnTracker::new(sid_a());
        let make_perm = |tool_id: &str| {
            let mut perm = sample_permission_request(sid_a());
            perm.tool_call.tool_call_id = tool_id.to_owned();
            perm
        };

        for i in 0..MAX_KNOWN_PERMISSION_TOOLS {
            let rpc_id = RpcId::String(format!("perm-{i}"));
            tracker
                .on_permission_request(rpc_id.clone(), make_perm(&format!("tool-{i}")))
                .unwrap();
            tracker.on_permission_resolved(&rpc_id).unwrap();
        }
        assert_eq!(
            tracker.known_permission_tools.len(),
            MAX_KNOWN_PERMISSION_TOOLS
        );

        // 4,097th distinct unresolved permission tool MUST be refused without mutating
        // pending_permissions or evicting tool-0.
        let overflow_err = tracker.on_permission_request(
            RpcId::String("perm-overflow".into()),
            make_perm("tool-overflow"),
        );
        assert!(matches!(
            overflow_err,
            Err(AcpProtocolError::InvalidParams(_))
        ));
        assert!(tracker.pending_permissions().is_empty());
        assert!(tracker.known_permission_tools.contains("tool-0"));
        assert!(!tracker.known_permission_tools.contains("tool-overflow"));

        // Re-requesting permission for an already-tracked unresolved tool still succeeds at capacity.
        tracker
            .on_permission_request(
                RpcId::String("perm-tool0-again".into()),
                make_perm("tool-0"),
            )
            .unwrap();
        tracker
            .on_permission_resolved(&RpcId::String("perm-tool0-again".into()))
            .unwrap();

        // Terminating tool-0 frees a slot so a new unresolved permission tool succeeds.
        tracker
            .on_session_update(&tool_call_update(
                sid_a(),
                "tool-0",
                AcpToolCallStatus::Completed,
            ))
            .unwrap();
        assert_eq!(
            tracker.known_permission_tools.len(),
            MAX_KNOWN_PERMISSION_TOOLS - 1
        );
        tracker
            .on_permission_request(
                RpcId::String("perm-new".into()),
                make_perm("tool-new-after-complete"),
            )
            .unwrap();
        tracker
            .on_permission_resolved(&RpcId::String("perm-new".into()))
            .unwrap();

        // Same-replay terminal precedence keeps terminal_tools strictly bounded at 4,096 while
        // preventing resurrection of a terminal tool via both ToolCall and ToolCallUpdate.
        let mut replay_tracker = AcpTurnTracker::new(sid_a());
        let mut history = vec![tool_call_update(
            sid_a(),
            "tc-done",
            AcpToolCallStatus::Failed,
        )];
        for i in 0..MAX_TRACKED_HISTORICAL_IDS {
            history.push(tool_call_start(
                sid_a(),
                &format!("other-{i}"),
                AcpToolCallStatus::Completed,
            ));
        }
        history.push(tool_call_start(
            sid_a(),
            "tc-done",
            AcpToolCallStatus::InProgress,
        ));
        history.push(tool_call_update(
            sid_a(),
            "tc-done",
            AcpToolCallStatus::InProgress,
        ));
        replay_tracker.seed_from_replay(&history);
        assert!(replay_tracker.active_tools().is_empty());
        assert_eq!(
            replay_tracker.terminal_tools.len(),
            MAX_TRACKED_HISTORICAL_IDS
        );
        assert!(replay_tracker.can_accept_prompt(true));
    }

    #[test]
    fn claimed_overflow_fails_closed_on_live_and_replayed_foreign_claims_while_clean_turn_passes() {
        // 1. Live contradiction of evicted M1 (both before and after transport uncertainty).
        for after_loss in [false, true] {
            let mut tracker = AcpTurnTracker::new(sid_a());
            tracker
                .begin_prompt(RpcId::Number(1), "req-a".into(), true)
                .unwrap();
            for i in 0..=(MAX_PRIOR_MESSAGE_IDS + 1) {
                tracker
                    .on_session_update(&agent_chunk(
                        sid_a(),
                        "chunk",
                        Some(&format!("m{i}")),
                        Some("req-a"),
                    ))
                    .unwrap();
            }
            assert!(
                tracker
                    .active_prompt()
                    .unwrap()
                    .attribution
                    .claimed_overflowed
            );
            let m1_b = agent_chunk(sid_a(), "conflict", Some("m1"), Some("req-b"));
            if !after_loss {
                tracker.on_session_update(&m1_b).unwrap();
                assert!(tracker.active_prompt().unwrap().attribution.conflicted);
                assert_eq!(tracker.active_prompt().unwrap().observed_turn_id, None);
            }
            tracker
                .on_transport_uncertainty("req-a".into(), "disconnect".into())
                .unwrap();
            if after_loss {
                tracker.on_session_update(&m1_b).unwrap();
            }
            let fence = tracker.unconfirmed_fence().unwrap();
            assert!(fence.attribution.claimed_overflowed);
            assert!(fence.attribution.conflicted);
            assert_eq!(fence.observed_turn_id, None);

            let m0_a = agent_chunk(sid_a(), "chunk", Some("m0"), Some("req-a"));
            assert!(
                tracker
                    .reconcile_fenced_replay("req-a", std::slice::from_ref(&m0_a))
                    .is_outcome_unknown()
            );
            let raw = reconcile_replay(&sid_a(), "req-a", None, std::slice::from_ref(&m0_a));
            assert!(!tracker.clear_unconfirmed_fence_on_reconciled("req-a", &raw));
            assert!(!tracker.can_accept_prompt(true));
        }

        // 2. Replay-only foreign claim after claimed overflow must fail closed in reconcile_fenced_replay.
        let mut replay_conflict = AcpTurnTracker::new(sid_a());
        replay_conflict
            .begin_prompt(RpcId::Number(2), "req-a".into(), true)
            .unwrap();
        for i in 0..=(MAX_PRIOR_MESSAGE_IDS + 1) {
            replay_conflict
                .on_session_update(&agent_chunk(
                    sid_a(),
                    "chunk",
                    Some(&format!("m{i}")),
                    Some("req-a"),
                ))
                .unwrap();
        }
        replay_conflict
            .on_transport_uncertainty("req-a".into(), "disconnect".into())
            .unwrap();
        let m0_a = agent_chunk(sid_a(), "chunk", Some("m0"), Some("req-a"));
        let m1_b = agent_chunk(sid_a(), "conflict", Some("m1"), Some("req-b"));
        assert!(
            replay_conflict
                .reconcile_fenced_replay("req-a", &[m0_a.clone(), m1_b])
                .is_outcome_unknown()
        );
        assert!(replay_conflict.unconfirmed_fence().is_some());
        assert!(
            replay_conflict
                .reconcile_fenced_replay("req-a", std::slice::from_ref(&m0_a))
                .is_outcome_unknown()
        );
        assert!(!replay_conflict.can_accept_prompt(true));

        // 3. Clean control: claimed overflow with NO foreign claims still accepts and clears.
        let mut clean_overflow = AcpTurnTracker::new(sid_a());
        clean_overflow
            .begin_prompt(RpcId::Number(3), "req-a".into(), true)
            .unwrap();
        for i in 0..=(MAX_PRIOR_MESSAGE_IDS + 1) {
            clean_overflow
                .on_session_update(&agent_chunk(
                    sid_a(),
                    "chunk",
                    Some(&format!("m{i}")),
                    Some("req-a"),
                ))
                .unwrap();
        }
        clean_overflow
            .on_transport_uncertainty("req-a".into(), "disconnect".into())
            .unwrap();
        assert_eq!(
            clean_overflow.reconcile_fenced_replay("req-a", &[m0_a]),
            TurnDeliveryOutcome::Accepted {
                turn_id: Some("m0".to_owned()),
            }
        );
        assert!(clean_overflow.can_accept_prompt(true));
    }

    #[test]
    fn foreign_overflow_fails_closed_for_unclaimed_ids_while_preserving_clean_turns() {
        // 1. Live (M, B) evicted by 4,096 foreign (F0..F4095, B) followed by live (M, A).
        for after_loss in [false, true] {
            let mut tracker = AcpTurnTracker::new(sid_a());
            tracker
                .begin_prompt(RpcId::Number(1), "req-a".into(), true)
                .unwrap();
            tracker
                .on_session_update(&agent_chunk(sid_a(), "foreign", Some("M"), Some("req-b")))
                .unwrap();
            for i in 0..MAX_PRIOR_MESSAGE_IDS {
                tracker
                    .on_session_update(&agent_chunk(
                        sid_a(),
                        "foreign",
                        Some(&format!("F{i}")),
                        Some("req-b"),
                    ))
                    .unwrap();
            }
            assert!(
                tracker
                    .active_prompt()
                    .unwrap()
                    .attribution
                    .foreign_overflowed
            );
            let m_a = agent_chunk(sid_a(), "claim", Some("M"), Some("req-a"));
            if !after_loss {
                tracker.on_session_update(&m_a).unwrap();
                assert!(tracker.active_prompt().unwrap().attribution.conflicted);
                assert_eq!(tracker.active_prompt().unwrap().observed_turn_id, None);
            }
            tracker
                .on_transport_uncertainty("req-a".into(), "disconnect".into())
                .unwrap();
            if after_loss {
                tracker.on_session_update(&m_a).unwrap();
            }
            assert!(tracker.unconfirmed_fence().unwrap().attribution.conflicted);
            assert!(
                tracker
                    .reconcile_fenced_replay("req-a", std::slice::from_ref(&m_a))
                    .is_outcome_unknown()
            );
            let raw = reconcile_replay(&sid_a(), "req-a", None, std::slice::from_ref(&m_a));
            assert!(!tracker.clear_unconfirmed_fence_on_reconciled("req-a", &raw));
            assert!(!tracker.can_accept_prompt(true));
        }

        // 2. Replay-only (M, A) and message-less (None, A) after foreign overflow both fail closed.
        let mut replay_only = AcpTurnTracker::new(sid_a());
        replay_only
            .begin_prompt(RpcId::Number(2), "req-a".into(), true)
            .unwrap();
        replay_only
            .on_session_update(&agent_chunk(sid_a(), "foreign", Some("M"), Some("req-b")))
            .unwrap();
        for i in 0..MAX_PRIOR_MESSAGE_IDS {
            replay_only
                .on_session_update(&agent_chunk(
                    sid_a(),
                    "foreign",
                    Some(&format!("F{i}")),
                    Some("req-b"),
                ))
                .unwrap();
        }
        replay_only
            .on_transport_uncertainty("req-a".into(), "disconnect".into())
            .unwrap();
        assert!(
            replay_only
                .unconfirmed_fence()
                .unwrap()
                .attribution
                .foreign_overflowed
        );
        let m_a = agent_chunk(sid_a(), "claim", Some("M"), Some("req-a"));
        assert!(
            replay_only
                .reconcile_fenced_replay("req-a", std::slice::from_ref(&m_a))
                .is_outcome_unknown()
        );
        let raw_m = reconcile_replay(&sid_a(), "req-a", None, std::slice::from_ref(&m_a));
        assert!(!replay_only.clear_unconfirmed_fence_on_reconciled("req-a", &raw_m));
        let no_msg_a = agent_chunk(sid_a(), "claim", None, Some("req-a"));
        assert!(
            replay_only
                .reconcile_fenced_replay("req-a", std::slice::from_ref(&no_msg_a))
                .is_outcome_unknown()
        );
        assert!(!replay_only.clear_unconfirmed_fence_on_reconciled(
            "req-a",
            &TurnDeliveryOutcome::Accepted { turn_id: None },
        ));
        assert!(!replay_only.can_accept_prompt(true));

        // 3. Clean control: message explicitly claimed BEFORE foreign overflow still reconciles.
        let mut pre_claimed = AcpTurnTracker::new(sid_a());
        pre_claimed
            .begin_prompt(RpcId::Number(3), "req-a".into(), true)
            .unwrap();
        let m_clean = agent_chunk(sid_a(), "mine", Some("M-clean"), Some("req-a"));
        pre_claimed.on_session_update(&m_clean).unwrap();
        for i in 0..=MAX_PRIOR_MESSAGE_IDS {
            pre_claimed
                .on_session_update(&agent_chunk(
                    sid_a(),
                    "foreign",
                    Some(&format!("F{i}")),
                    Some("req-b"),
                ))
                .unwrap();
        }
        pre_claimed
            .on_transport_uncertainty("req-a".into(), "disconnect".into())
            .unwrap();
        assert!(
            pre_claimed
                .unconfirmed_fence()
                .unwrap()
                .attribution
                .foreign_overflowed
        );
        assert!(
            !pre_claimed
                .unconfirmed_fence()
                .unwrap()
                .attribution
                .conflicted
        );
        assert_eq!(
            pre_claimed.reconcile_fenced_replay("req-a", &[m_clean]),
            TurnDeliveryOutcome::Accepted {
                turn_id: Some("M-clean".to_owned()),
            }
        );
        assert!(pre_claimed.can_accept_prompt(true));
    }

    #[test]
    fn seed_from_replay_records_same_request_claims_so_subsequent_conflict_blocks_partial_replay() {
        for saw_m1_live in [false, true] {
            let mut tracker = AcpTurnTracker::new(sid_a());
            tracker
                .begin_prompt(RpcId::Number(1), "req-a".into(), true)
                .unwrap();
            let m1_a = agent_chunk(sid_a(), "p1", Some("m1"), Some("req-a"));
            let m2_a = agent_chunk(sid_a(), "p2", Some("m2"), Some("req-a"));
            let m2_b = agent_chunk(sid_a(), "p2", Some("m2"), Some("req-b"));
            if saw_m1_live {
                tracker.on_session_update(&m1_a).unwrap();
            }
            tracker
                .on_transport_uncertainty("req-a".into(), "disconnect".into())
                .unwrap();

            tracker.seed_from_replay(&[m2_a, m2_b]);
            let fence = tracker.unconfirmed_fence().unwrap();
            assert!(fence.attribution.conflicted);
            assert_eq!(fence.observed_turn_id, None);

            let outcome = reconcile_replay(&sid_a(), "req-a", None, std::slice::from_ref(&m1_a));
            assert!(!tracker.clear_unconfirmed_fence_on_reconciled("req-a", &outcome));
            assert!(
                tracker
                    .reconcile_fenced_replay("req-a", std::slice::from_ref(&m1_a))
                    .is_outcome_unknown()
            );
            assert!(!tracker.can_accept_prompt(true));
        }
    }
}
