//! Implementations of all five `ferrohost_contracts::interactive` session traits on
//! [`AcpSession`]: `SessionObserver`, `TurnDelivery`, `TurnReconciliation`, `TurnInterrupt`,
//! and `PermissionResponder`.

use std::time::{Duration, Instant};

use ferrohost_antigravity_acp_protocol::{
    AcpStopReason, encode_permission_cancelled, encode_permission_selected, encode_session_cancel,
    reconcile_replay,
};
use ferrohost_contracts::interactive::{
    PermissionDecision, PermissionResponder, PermissionResponse, SessionObserver, TurnDelivery,
    TurnInterrupt, TurnReconciliation, TurnRequest,
};
use ferrohost_contracts::{
    Adapter, AdapterIdentityBinding, AdapterReadiness, TurnDeliveryOutcome, VendorAdapterError,
};

use crate::session::{AcpSession, PromptCompletion, VENDOR_ID};

impl Adapter for AcpSession {
    fn vendor_id(&self) -> &'static str {
        VENDOR_ID
    }
}

impl SessionObserver for AcpSession {
    fn observe(
        &self,
        binding: &AdapterIdentityBinding,
        _timeout: Duration,
    ) -> Result<AdapterReadiness, VendorAdapterError> {
        if binding != &self.binding {
            return Ok(AdapterReadiness::Unknown);
        }
        let (lock, _) = &*self.conn.state;
        let guard = lock.lock().unwrap_or_else(|e| e.into_inner());
        let alive = self.conn.is_alive(&guard);
        let Some(tracker) = guard.tracker.as_ref() else {
            return Ok(if alive {
                AdapterReadiness::Starting
            } else {
                AdapterReadiness::Exited
            });
        };
        Ok(tracker.readiness(alive))
    }
}

impl TurnDelivery for AcpSession {
    fn deliver(
        &self,
        request: TurnRequest<'_>,
        text: &str,
        timeout: Duration,
    ) -> TurnDeliveryOutcome {
        if timeout.is_zero() {
            return TurnDeliveryOutcome::Rejected {
                reason: "prompt delivery timeout must be non-zero".to_owned(),
            };
        }
        let handle = match self.start_turn(request, text) {
            Ok(handle) => handle,
            Err(outcome) => return outcome,
        };
        self.wait_for_turn(&handle, timeout)
    }
}

impl TurnReconciliation for AcpSession {
    fn reconcile(&self, request: TurnRequest<'_>, timeout: Duration) -> TurnDeliveryOutcome {
        if request.binding() != &self.binding {
            return TurnDeliveryOutcome::OutcomeUnknown {
                stage: "reconcile".to_owned(),
                message: "session binding mismatch".to_owned(),
            };
        }
        if timeout.is_zero() {
            return TurnDeliveryOutcome::OutcomeUnknown {
                stage: "reconcile".to_owned(),
                message: "reconciliation timeout must be non-zero".to_owned(),
            };
        }

        let observed_turn_id = {
            let (lock, _) = &*self.conn.state;
            let guard = lock.lock().unwrap_or_else(|e| e.into_inner());
            let fenced = guard
                .tracker
                .as_ref()
                .and_then(|t| t.unconfirmed_fence())
                .filter(|f| f.request_id == request.request_id())
                .map(|f| f.observed_turn_id.clone());

            if let Some(obs) = fenced {
                obs
            } else if let Some(obs) = guard.known_requests.get(request.request_id()) {
                obs.clone()
            } else {
                return TurnDeliveryOutcome::OutcomeUnknown {
                    stage: "reconcile".to_owned(),
                    message: format!(
                        "request `{}` is not known on this bound ACP session",
                        request.request_id()
                    ),
                };
            }
        };

        let replayed =
            match self
                .reconcile_loader
                .load_replay(&self.launch_config, &self.session_id, timeout)
            {
                Ok(updates) => updates,
                Err(err) => {
                    return TurnDeliveryOutcome::OutcomeUnknown {
                        stage: "session/load".to_owned(),
                        message: err.to_string(),
                    };
                }
            };

        let outcome = reconcile_replay(
            &self.session_id,
            request.request_id(),
            observed_turn_id.as_deref(),
            &replayed,
        );

        if outcome.is_accepted() {
            let (lock, cvar) = &*self.conn.state;
            let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(tracker) = guard.tracker.as_mut() {
                tracker.clear_unconfirmed_fence_on_reconciled(request.request_id(), &outcome);
                tracker.seed_from_replay(&replayed);
            }
            cvar.notify_all();
        }

        outcome
    }
}

impl TurnInterrupt for AcpSession {
    fn interrupt(
        &self,
        binding: &AdapterIdentityBinding,
        turn_id: &str,
        timeout: Duration,
    ) -> TurnDeliveryOutcome {
        if binding != &self.binding {
            return TurnDeliveryOutcome::Rejected {
                reason: "interrupt binding mismatch".to_owned(),
            };
        }
        if turn_id.is_empty() || turn_id.trim() != turn_id || turn_id.chars().any(char::is_control)
        {
            return TurnDeliveryOutcome::Rejected {
                reason: "interrupt requires a valid non-empty active turn_id".to_owned(),
            };
        }
        if timeout.is_zero() {
            return TurnDeliveryOutcome::Rejected {
                reason: "interrupt timeout must be non-zero".to_owned(),
            };
        }
        let Some(deadline) = Instant::now().checked_add(timeout) else {
            return TurnDeliveryOutcome::Rejected {
                reason: "invalid interrupt timeout".to_owned(),
            };
        };

        let (target_rpc_id, frames_to_send) = {
            let (lock, _) = &*self.conn.state;
            let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
            if !self.conn.is_alive(&guard) {
                return TurnDeliveryOutcome::Rejected {
                    reason: "ACP session process has exited".to_owned(),
                };
            }
            let Some(active) = guard.tracker.as_ref().and_then(|t| t.active_prompt()) else {
                return TurnDeliveryOutcome::Rejected {
                    reason: "no active turn in flight".to_owned(),
                };
            };
            if active.observed_turn_id.as_deref() != Some(turn_id) {
                return TurnDeliveryOutcome::Rejected {
                    reason: "requested turn_id does not match the active native turn".to_owned(),
                };
            }

            let target_rpc_id = active.rpc_id.clone();
            let cancel_frame = match encode_session_cancel(&self.session_id) {
                Ok(frame) => frame,
                Err(err) => {
                    return TurnDeliveryOutcome::Rejected {
                        reason: err.to_string(),
                    };
                }
            };

            // Encode cancellation responses for any pending `session/request_permission`
            // requests associated with this session before mutating `tracked_permissions`.
            let mut frames = vec![cancel_frame];
            let mut cancel_indices = Vec::new();
            for (idx, perm) in guard.tracked_permissions.iter().enumerate() {
                if perm.contract_request.binding == self.binding {
                    match encode_permission_cancelled(perm.rpc_id.clone()) {
                        Ok(frame) => {
                            frames.push(frame);
                            cancel_indices.push(idx);
                        }
                        Err(err) => {
                            return TurnDeliveryOutcome::Rejected {
                                reason: err.to_string(),
                            };
                        }
                    }
                }
            }
            // Remove cancelled permissions from `tracked_permissions` so `PermissionResponder`
            // can never send a duplicate reply for the same `rpc_id`. `tracker.pending_permissions`
            // remains populated until the server confirms `AcpStopReason::Cancelled`.
            for idx in cancel_indices.into_iter().rev() {
                guard.tracked_permissions.remove(idx);
            }
            (target_rpc_id, frames)
        };

        if let Err(err) = self.conn.write_frames(&frames_to_send) {
            return TurnDeliveryOutcome::OutcomeUnknown {
                stage: "session/cancel".to_owned(),
                message: err.to_string(),
            };
        }

        let (lock, cvar) = &*self.conn.state;
        let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
        loop {
            if let Some(completion) = guard.completed_prompts.get(&target_rpc_id) {
                return match completion {
                    PromptCompletion::Accepted { result, .. }
                        if result.stop_reason == AcpStopReason::Cancelled =>
                    {
                        TurnDeliveryOutcome::Accepted {
                            turn_id: Some(turn_id.to_owned()),
                        }
                    }
                    PromptCompletion::Accepted { result, .. } => {
                        TurnDeliveryOutcome::OutcomeUnknown {
                            stage: "session/cancel".to_owned(),
                            message: format!(
                                "active turn ended with `{:?}` instead of `cancelled`",
                                result.stop_reason
                            ),
                        }
                    }
                    PromptCompletion::Rejected { reason } => TurnDeliveryOutcome::OutcomeUnknown {
                        stage: "session/cancel".to_owned(),
                        message: format!("active turn returned error during cancel: {reason}"),
                    },
                    PromptCompletion::OutcomeUnknown { stage, message } => {
                        TurnDeliveryOutcome::OutcomeUnknown {
                            stage: stage.clone(),
                            message: message.clone(),
                        }
                    }
                };
            }

            if guard.reader_closed {
                return TurnDeliveryOutcome::OutcomeUnknown {
                    stage: "session/cancel".to_owned(),
                    message: "ACP server closed stdout before confirming cancellation".to_owned(),
                };
            }

            let now = Instant::now();
            if now >= deadline {
                return TurnDeliveryOutcome::OutcomeUnknown {
                    stage: "session/cancel".to_owned(),
                    message: format!(
                        "timed out after {}ms awaiting cancellation confirmation",
                        timeout.as_millis()
                    ),
                };
            }

            let (new_guard, _) = cvar
                .wait_timeout(guard, deadline - now)
                .unwrap_or_else(|e| e.into_inner());
            guard = new_guard;
        }
    }
}

impl PermissionResponder for AcpSession {
    fn respond(&self, response: PermissionResponse, timeout: Duration) -> TurnDeliveryOutcome {
        let req = response.request();
        if req.binding != self.binding {
            return TurnDeliveryOutcome::Rejected {
                reason: "permission response binding mismatch".to_owned(),
            };
        }
        if timeout.is_zero() {
            return TurnDeliveryOutcome::Rejected {
                reason: "permission response timeout must be non-zero".to_owned(),
            };
        }
        let Some(deadline) = Instant::now().checked_add(timeout) else {
            return TurnDeliveryOutcome::Rejected {
                reason: "invalid permission response timeout".to_owned(),
            };
        };

        let (frame, seq_before, turn_id) = {
            let (lock, _) = &*self.conn.state;
            let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
            if !self.conn.is_alive(&guard) {
                return TurnDeliveryOutcome::Rejected {
                    reason: "ACP session process has exited".to_owned(),
                };
            }
            let Some(pos) = guard
                .tracked_permissions
                .iter()
                .position(|entry| entry.contract_request == *req)
            else {
                return TurnDeliveryOutcome::Rejected {
                    reason: "permission request is stale or not pending on this session".to_owned(),
                };
            };

            let option_id = match response.decision() {
                PermissionDecision::AllowOnce => {
                    match guard.tracked_permissions[pos]
                        .acp_request
                        .select_allow_once_option_id()
                    {
                        Some(id) => id.to_owned(),
                        None => {
                            return TurnDeliveryOutcome::Rejected {
                                reason: "ACP server did not offer a unique `allow_once` option; refusing to escalate"
                                    .to_owned(),
                            };
                        }
                    }
                }
                PermissionDecision::Deny => {
                    match guard.tracked_permissions[pos]
                        .acp_request
                        .select_deny_option_id()
                    {
                        Some(id) => id.to_owned(),
                        None => {
                            return TurnDeliveryOutcome::Rejected {
                                reason: "ACP server did not offer a unique `reject_once` option"
                                    .to_owned(),
                            };
                        }
                    }
                }
            };

            let rpc_id = guard.tracked_permissions[pos].rpc_id.clone();
            let frame = match encode_permission_selected(rpc_id.clone(), &option_id) {
                Ok(frame) => frame,
                Err(err) => {
                    return TurnDeliveryOutcome::Rejected {
                        reason: err.to_string(),
                    };
                }
            };

            // Remove from the pending set BEFORE writing so no second reply can ever be sent.
            let removed = guard.tracked_permissions.remove(pos);
            let _ = removed.tool_call_id;
            if let Some(tracker) = guard.tracker.as_mut() {
                let _ = tracker.on_permission_resolved(&removed.rpc_id);
            }
            let seq_before = guard.permission_progress_seq;
            (frame, seq_before, removed.contract_request.turn_id)
        };

        if let Err(err) = self.conn.write_frame(&frame) {
            return TurnDeliveryOutcome::OutcomeUnknown {
                stage: "session/request_permission".to_owned(),
                message: err.to_string(),
            };
        }

        let (lock, cvar) = &*self.conn.state;
        let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
        loop {
            if guard.permission_progress_seq != seq_before {
                return TurnDeliveryOutcome::Accepted {
                    turn_id: Some(turn_id),
                };
            }
            if guard.reader_closed {
                return TurnDeliveryOutcome::OutcomeUnknown {
                    stage: "session/request_permission".to_owned(),
                    message: "ACP server closed stdout before acknowledging permission decision"
                        .to_owned(),
                };
            }
            let now = Instant::now();
            if now >= deadline {
                return TurnDeliveryOutcome::OutcomeUnknown {
                    stage: "session/request_permission".to_owned(),
                    message: format!(
                        "timed out after {}ms awaiting permission progress confirmation",
                        timeout.as_millis()
                    ),
                };
            }
            let (new_guard, _) = cvar
                .wait_timeout(guard, deadline - now)
                .unwrap_or_else(|e| e.into_inner());
            guard = new_guard;
        }
    }
}
