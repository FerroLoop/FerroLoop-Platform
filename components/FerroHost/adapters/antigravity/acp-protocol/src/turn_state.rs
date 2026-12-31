//! Deterministic turn-state reducer and causal replay reconciliation for a single bound
//! Antigravity ACP session.
//!
//! Enforces:
//! - Single in-flight prompt across ALL callers (operator + Wire).
//! - Premature-`end_turn` guard while any tool call remains `Pending` or `InProgress`.
//! - Explicit unconfirmed delivery fence on transport uncertainty (blocking blind retries).
//! - Strict causal replay reconciliation that NEVER resolves `OutcomeUnknown` by prompt text
//!   equality.

use std::collections::BTreeMap;

use ferrohost_contracts::{AdapterReadiness, TurnDeliveryOutcome};

use crate::error::AcpProtocolError;
use crate::identity::AcpSessionId;
use crate::messages::{
    AcpPermissionRequest, AcpSessionUpdate, AcpSessionUpdateKind, AcpStopReason, AcpToolCallStatus,
    AcpTurnUsage, PromptResult, RpcId,
};

/// In-flight `session/prompt` request tracked for the bound session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActivePrompt {
    pub rpc_id: RpcId,
    pub request_id: String,
    pub observed_turn_id: Option<String>,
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
}

/// Pure deterministic state reducer for one bound Antigravity ACP session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AcpTurnTracker {
    session_id: AcpSessionId,
    active_prompt: Option<ActivePrompt>,
    active_tools: BTreeMap<String, AcpToolCallStatus>,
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
        self.active_prompt = Some(ActivePrompt {
            rpc_id,
            request_id,
            observed_turn_id: None,
        });
        self.awaiting_post_end_turn_tools = false;
        Ok(())
    }

    /// Reduce one live `session/update` notification for the bound session.
    pub fn on_session_update(&mut self, update: &AcpSessionUpdate) -> Result<(), AcpProtocolError> {
        if update.session_id != self.session_id {
            return Err(AcpProtocolError::InvalidSessionId(
                "session/update does not match bound ACP session".to_owned(),
            ));
        }

        // Capture server-assigned `messageId` for the active live prompt when causally
        // consistent (never overwriting an already captured ID or associating a mismatched
        // `clientRequestId`).
        if let Some(active) = self.active_prompt.as_mut()
            && active.observed_turn_id.is_none()
            && let Some(msg_id) = update
                .message_id
                .as_deref()
                .filter(|id| is_valid_correlation_id(id))
            && update
                .client_request_id
                .as_deref()
                .is_none_or(|req| req == active.request_id)
            && matches!(
                update.kind,
                AcpSessionUpdateKind::UserMessageChunk { .. }
                    | AcpSessionUpdateKind::AgentMessageChunk { .. }
                    | AcpSessionUpdateKind::AgentThoughtChunk { .. }
            )
        {
            active.observed_turn_id = Some(msg_id.to_owned());
        }

        match &update.kind {
            AcpSessionUpdateKind::ToolCall(tc) => {
                if tc.status.is_active() {
                    self.active_tools.insert(tc.tool_call_id.clone(), tc.status);
                } else {
                    self.active_tools.remove(&tc.tool_call_id);
                    if self.active_tools.is_empty() {
                        self.awaiting_post_end_turn_tools = false;
                    }
                }
            }
            AcpSessionUpdateKind::ToolCallUpdate(tcu) => {
                if let Some(status) = tcu.status {
                    if status.is_active() {
                        self.active_tools.insert(tcu.tool_call_id.clone(), status);
                    } else {
                        self.active_tools.remove(&tcu.tool_call_id);
                        if self.active_tools.is_empty() {
                            self.awaiting_post_end_turn_tools = false;
                        }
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
    ///   pending permissions for the cancelled turn clear cleanly.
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
        self.last_stop_reason = Some(result.stop_reason.clone());
        self.last_usage = result.usage;

        if result.stop_reason == AcpStopReason::Cancelled {
            self.active_tools.clear();
            self.pending_permissions.clear();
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
        Ok(())
    }

    /// Latch an explicit unconfirmed delivery fence after a post-write transport failure or
    /// ack timeout. Keeps `readiness(true) == Busy` and blocks blind retries.
    pub fn on_transport_uncertainty(&mut self, request_id: String, stage: String) {
        let observed_turn_id = self
            .active_prompt
            .as_ref()
            .filter(|active| active.request_id == request_id)
            .and_then(|active| active.observed_turn_id.clone());
        if self
            .active_prompt
            .as_ref()
            .is_some_and(|active| active.request_id == request_id)
        {
            self.active_prompt = None;
        }
        self.unconfirmed_fence = Some(UnconfirmedDeliveryFence {
            request_id,
            stage,
            observed_turn_id,
        });
    }

    /// Clear the unconfirmed delivery fence ONLY when causal reconciliation proved
    /// [`TurnDeliveryOutcome::Accepted`] for the exact fenced `request_id`.
    pub fn clear_unconfirmed_fence_on_reconciled(
        &mut self,
        request_id: &str,
        outcome: &TurnDeliveryOutcome,
    ) -> bool {
        if !outcome.is_accepted() {
            return false;
        }
        if self
            .unconfirmed_fence
            .as_ref()
            .is_some_and(|fence| fence.request_id == request_id)
        {
            self.unconfirmed_fence = None;
            return true;
        }
        false
    }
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
/// Missing, empty, wrong-session, stale, contradictory, or text-only replays (including
/// identical prompts sent twice) ALWAYS return [`TurnDeliveryOutcome::OutcomeUnknown`] — never
/// `Accepted` and never `Rejected`.
pub fn reconcile_replay(
    expected_session: &AcpSessionId,
    request_id: &str,
    observed_turn_id: Option<&str>,
    replayed_updates: &[AcpSessionUpdate],
) -> TurnDeliveryOutcome {
    let valid_request_id = is_valid_correlation_id(request_id).then_some(request_id);
    let valid_observed_turn_id = observed_turn_id.filter(|id| is_valid_correlation_id(id));

    if valid_request_id.is_none() && valid_observed_turn_id.is_none() {
        return TurnDeliveryOutcome::OutcomeUnknown {
            stage: "reconcile_replay".to_owned(),
            message: "cannot reconcile delivery without a valid request_id or observed_turn_id"
                .to_owned(),
        };
    }

    // Correlation leg 1: explicit server-echoed `_meta.clientRequestId == request_id` on
    // `expected_session`.
    if let Some(req_id) = valid_request_id {
        for update in replayed_updates {
            if update.session_id != *expected_session {
                continue;
            }
            if update.client_request_id.as_deref() == Some(req_id) {
                if let (Some(obs), Some(msg_id)) =
                    (valid_observed_turn_id, update.message_id.as_deref())
                    && obs != msg_id
                {
                    // Contradictory turn ID on this update: do not accept it.
                    continue;
                }
                return TurnDeliveryOutcome::Accepted {
                    turn_id: update
                        .message_id
                        .clone()
                        .filter(|id| is_valid_correlation_id(id))
                        .or_else(|| valid_observed_turn_id.map(ToOwned::to_owned)),
                };
            }
        }
    }

    // Correlation leg 2: explicit live-stream-captured `observed_turn_id` (`messageId`) on
    // `expected_session`.
    if let Some(obs_id) = valid_observed_turn_id {
        for update in replayed_updates {
            if update.session_id != *expected_session {
                continue;
            }
            if let (Some(req_id), Some(echoed_req)) =
                (valid_request_id, update.client_request_id.as_deref())
                && echoed_req != req_id
            {
                // Explicitly tagged with a different request_id: cannot prove our request.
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

fn is_valid_correlation_id(id: &str) -> bool {
    !id.is_empty() && id.trim() == id && !id.chars().any(char::is_control)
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

        tracker.on_transport_uncertainty("req-10".into(), "prompt_ack_timeout".into());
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
}
