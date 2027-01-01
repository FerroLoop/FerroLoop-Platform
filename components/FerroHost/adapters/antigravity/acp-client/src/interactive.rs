//! Implementations of all five `ferrohost_contracts::interactive` session traits on
//! [`AcpSession`]: `SessionObserver`, `TurnDelivery`, `TurnReconciliation`, `TurnInterrupt`,
//! and `PermissionResponder`.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use ferrohost_antigravity_acp_protocol::{
    AcpStopReason, encode_permission_cancelled, encode_permission_selected, encode_session_cancel,
};
use ferrohost_contracts::interactive::{
    ActiveInterruptTarget, InteractiveActivitySnapshot, PermissionDecision,
    PermissionRespondResult, PermissionResponder, PermissionResponse, PermissionWriteDisposition,
    SessionObserver, TurnDelivery, TurnInterrupt, TurnReconciliation, TurnRequest,
};
use ferrohost_contracts::{
    Adapter, AdapterIdentityBinding, AdapterReadiness, TurnDeliveryOutcome, VendorAdapterError,
};

use crate::session::{
    AcpSession, ActivePermissionResponder, PermissionPublishTarget, PromptCompletion, SessionState,
    TransmittingPermission, UnconfirmedPermissionExit, VENDOR_ID,
};

struct CancelInProgressGuard {
    state: Arc<(Mutex<SessionState>, Condvar)>,
    active: bool,
}

impl CancelInProgressGuard {
    fn new(state: Arc<(Mutex<SessionState>, Condvar)>) -> Self {
        Self {
            state,
            active: true,
        }
    }

    fn finish_locked(&mut self, guard: &mut SessionState) {
        if self.active {
            self.active = false;
            guard.cancel_in_progress = guard.cancel_in_progress.saturating_sub(1);
        }
    }
}

impl Drop for CancelInProgressGuard {
    fn drop(&mut self) {
        if !self.active {
            return;
        }
        let (lock, cvar) = &*self.state;
        let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
        guard.cancel_in_progress = guard.cancel_in_progress.saturating_sub(1);
        cvar.notify_all();
    }
}

struct TransmittingPermissionGuard {
    state: Arc<(Mutex<SessionState>, Condvar)>,
    published_seq: Arc<AtomicU64>,
    active: bool,
}

impl TransmittingPermissionGuard {
    fn disarm(&mut self) {
        self.active = false;
    }
}

impl Drop for TransmittingPermissionGuard {
    fn drop(&mut self) {
        if !self.active {
            return;
        }
        let (lock, cvar) = &*self.state;
        let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
        if guard
            .transmitting_permission
            .as_ref()
            .is_some_and(|tx| Arc::ptr_eq(&tx.published_seq, &self.published_seq))
        {
            guard.transmitting_permission = None;
            cvar.notify_all();
        }
    }
}

struct ActivePermissionResponderGuard {
    state: Arc<(Mutex<SessionState>, Condvar)>,
    token: Arc<AtomicU64>,
}

impl Drop for ActivePermissionResponderGuard {
    fn drop(&mut self) {
        let (lock, cvar) = &*self.state;
        let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
        guard
            .active_permission_responders
            .retain(|entry| !Arc::ptr_eq(&entry.token, &self.token));
        cvar.notify_all();
    }
}

impl Adapter for AcpSession {
    fn vendor_id(&self) -> &'static str {
        VENDOR_ID
    }
}

impl AcpSession {
    /// Atomically observe both [`AdapterReadiness`] and whether this session currently has
    /// confirmed active work (`active_prompt.is_some() || !active_tools.is_empty()`) under the
    /// single `self.conn.state` lock.
    ///
    /// Strictly display-only and non-blocking: prompt admission, interrupt eligibility, and all
    /// safety fences continue to be governed exclusively by [`SessionObserver::observe`] and
    /// protocol state transitions.
    pub fn observe_activity(
        &self,
        binding: &AdapterIdentityBinding,
        _timeout: Duration,
    ) -> Result<InteractiveActivitySnapshot, VendorAdapterError> {
        if binding != &self.binding {
            return Ok(InteractiveActivitySnapshot {
                readiness: AdapterReadiness::Unknown,
                active_work: Some(false),
            });
        }
        // Non-blocking atomic fast path during teardown so `observe()` / `observe_activity()`
        // NEVER blocks on shutdown.
        if self.conn.shutdown_complete.load(Ordering::Acquire) {
            return Ok(InteractiveActivitySnapshot {
                readiness: AdapterReadiness::Exited,
                active_work: Some(false),
            });
        }
        if self.conn.shutting_down.load(Ordering::Acquire) {
            return Ok(InteractiveActivitySnapshot {
                readiness: if self.conn.control.is_exited_nonblocking() {
                    AdapterReadiness::Exited
                } else {
                    AdapterReadiness::Exiting
                },
                active_work: Some(false),
            });
        }
        let (lock, _) = &*self.conn.state;
        let guard = lock.lock().unwrap_or_else(|e| e.into_inner());
        let alive = self.conn.is_alive(&guard);
        if !alive {
            return Ok(InteractiveActivitySnapshot {
                readiness: AdapterReadiness::Exited,
                active_work: Some(false),
            });
        }
        if guard.protocol_integrity_fence {
            return Ok(InteractiveActivitySnapshot {
                readiness: AdapterReadiness::Unknown,
                active_work: Some(false),
            });
        }
        let Some(tracker) = guard.tracker.as_ref() else {
            return Ok(InteractiveActivitySnapshot {
                readiness: AdapterReadiness::Starting,
                active_work: Some(false),
            });
        };
        let active_work = tracker.active_prompt().is_some() || !tracker.active_tools().is_empty();
        let readiness = if !guard.timed_out_prompt_rpcs.is_empty()
            || guard.cancel_in_progress > 0
            || guard.transmitting_permission.is_some()
            || !guard.in_flight_permissions.is_empty()
            || !guard.uncertain_permission_fence_ids.is_empty()
        {
            AdapterReadiness::Busy
        } else {
            tracker.readiness(alive)
        };
        debug_assert!(!active_work || readiness == AdapterReadiness::Busy);
        Ok(InteractiveActivitySnapshot {
            readiness,
            active_work: Some(active_work),
        })
    }
}

impl SessionObserver for AcpSession {
    fn observe(
        &self,
        binding: &AdapterIdentityBinding,
        timeout: Duration,
    ) -> Result<AdapterReadiness, VendorAdapterError> {
        self.observe_activity(binding, timeout)
            .map(|snap| snap.readiness)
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
        let Some(deadline) = Instant::now().checked_add(timeout) else {
            return TurnDeliveryOutcome::Rejected {
                reason: "invalid prompt delivery timeout".to_owned(),
            };
        };
        let handle = match self.start_turn_with_deadline(request, text, Some(deadline)) {
            Ok(handle) => handle,
            Err(outcome) => return outcome,
        };
        self.wait_for_turn_until(&handle, deadline, timeout)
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

        {
            let (lock, _) = &*self.conn.state;
            let guard = lock.lock().unwrap_or_else(|e| e.into_inner());
            let matches_fence = guard
                .tracker
                .as_ref()
                .and_then(|t| t.unconfirmed_fence())
                .is_some_and(|f| f.request_id == request.request_id());

            if !matches_fence {
                return TurnDeliveryOutcome::OutcomeUnknown {
                    stage: "reconcile".to_owned(),
                    message: format!(
                        "request `{}` does not match an active unconfirmed delivery fence on this bound ACP session",
                        request.request_id()
                    ),
                };
            }
        }

        let sanitized_config = self.launch_config.sanitized_for_read_only_replay();
        let replayed =
            match self
                .reconcile_loader
                .load_replay(&sanitized_config, &self.session_id, timeout)
            {
                Ok(updates) => updates,
                Err(err) => {
                    return TurnDeliveryOutcome::OutcomeUnknown {
                        stage: "session/load".to_owned(),
                        message: err.to_string(),
                    };
                }
            };

        let (lock, cvar) = &*self.conn.state;
        let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
        let Some(tracker) = guard.tracker.as_mut() else {
            return TurnDeliveryOutcome::OutcomeUnknown {
                stage: "reconcile".to_owned(),
                message: "ACP session tracker is not initialized".to_owned(),
            };
        };

        let fence_matches = tracker
            .unconfirmed_fence()
            .is_some_and(|f| f.request_id == request.request_id());
        let outcome = tracker.reconcile_fenced_replay(request.request_id(), &replayed);
        if fence_matches {
            // Always seed tool/message evidence from every matching replay (even when the fence
            // remains unresolved), so partial replay tool calls survive into subsequent reconciles.
            tracker.seed_from_replay(&replayed);
            cvar.notify_all();
        }

        outcome
    }
}

impl AcpSession {
    fn interrupt_with_target(
        &self,
        binding: &AdapterIdentityBinding,
        target: &ActiveInterruptTarget,
        timeout: Duration,
    ) -> TurnDeliveryOutcome {
        if binding != &self.binding {
            return TurnDeliveryOutcome::Rejected {
                reason: "interrupt binding mismatch".to_owned(),
            };
        }
        if !target.is_valid() {
            return TurnDeliveryOutcome::Rejected {
                reason: "interrupt requires a valid non-empty target identity".to_owned(),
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

        // Acquire the writer serialization lease FIRST (respecting the single operation
        // deadline), THEN re-lock SessionState to revalidate that the confirmed active prompt
        // STILL matches `(binding, target)` right before writing.
        let mut lease = match self.conn.writer.acquire("session/cancel", Some(deadline)) {
            Ok(lease) => lease,
            Err(err) => {
                return TurnDeliveryOutcome::Rejected {
                    reason: err.to_string(),
                };
            }
        };

        let (target_rpc_id, frames_to_send, cancelled_rpc_ids, mut cancel_guard) = {
            let (lock, _) = &*self.conn.state;
            let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
            if !self.conn.is_alive(&guard) {
                return TurnDeliveryOutcome::Rejected {
                    reason: "ACP session process has exited".to_owned(),
                };
            }
            if guard.protocol_integrity_fence {
                let detail = guard
                    .protocol_integrity_reason
                    .as_deref()
                    .unwrap_or("corrupt protocol frame observed");
                return TurnDeliveryOutcome::Rejected {
                    reason: format!("ACP session protocol integrity compromised: {detail}"),
                };
            }
            if guard.cancel_in_progress > 0 {
                return TurnDeliveryOutcome::Rejected {
                    reason: "ACP session cancellation is already in progress".to_owned(),
                };
            }
            if !guard.uncertain_permission_fence_ids.is_empty() {
                return TurnDeliveryOutcome::Rejected {
                    reason: "ACP session is fenced after an unconfirmed permission decision; recover explicitly via session restart or teardown".to_owned(),
                };
            }
            if !guard.timed_out_prompt_rpcs.is_empty() {
                return TurnDeliveryOutcome::Rejected {
                    reason: "ACP session still has a timed-out prompt awaiting server reply"
                        .to_owned(),
                };
            }
            let Some(tracker) = guard.tracker.as_ref() else {
                return TurnDeliveryOutcome::Rejected {
                    reason: "ACP session is not initialized".to_owned(),
                };
            };
            if tracker.unconfirmed_fence().is_some() {
                return TurnDeliveryOutcome::Rejected {
                    reason: "ACP session has an unresolved unconfirmed delivery fence".to_owned(),
                };
            }
            let Some(active) = tracker.active_prompt() else {
                return TurnDeliveryOutcome::Rejected {
                    reason: "no active turn in flight".to_owned(),
                };
            };
            if guard.confirmed_prompt_rpc.as_ref() != Some(&active.rpc_id) {
                return TurnDeliveryOutcome::Rejected {
                    reason: "active prompt write and flush have not been confirmed yet".to_owned(),
                };
            }
            if guard.completed_prompts.contains_key(&active.rpc_id)
                || guard.server_settled_prompt_rpcs.contains(&active.rpc_id)
            {
                return TurnDeliveryOutcome::Rejected {
                    reason: "active turn has already settled".to_owned(),
                };
            }
            match target {
                ActiveInterruptTarget::VendorTurnId {
                    turn_id,
                    request_id,
                } => {
                    if active.observed_turn_id.as_deref() != Some(turn_id.as_str()) {
                        return TurnDeliveryOutcome::Rejected {
                            reason: "requested turn_id does not match the active native turn"
                                .to_owned(),
                        };
                    }
                    if request_id
                        .as_deref()
                        .is_some_and(|req| active.request_id != req)
                    {
                        return TurnDeliveryOutcome::Rejected {
                            reason: "requested prompt request_id does not match the active turn"
                                .to_owned(),
                        };
                    }
                }
                ActiveInterruptTarget::InFlightRequestId(req_id) => {
                    if active.request_id != *req_id {
                        return TurnDeliveryOutcome::Rejected {
                            reason:
                                "requested in-flight request_id does not match the active prompt"
                                    .to_owned(),
                        };
                    }
                }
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

            // Encode cancellation responses for pending `session/request_permission` requests
            // associated with this session and active prompt WITHOUT removing them from
            // `tracked_permissions` or `tracker.pending_permissions` before writing, so a proved
            // zero-byte write failure preserves still-pending permissions intact.
            let mut frames = vec![cancel_frame];
            let mut cancelled_rpc_ids = Vec::new();
            for perm in &guard.tracked_permissions {
                if perm.contract_request.binding == self.binding
                    && perm
                        .prompt_rpc_id
                        .as_ref()
                        .is_none_or(|pid| pid == &target_rpc_id)
                {
                    match encode_permission_cancelled(perm.rpc_id.clone()) {
                        Ok(frame) => {
                            frames.push(frame);
                            cancelled_rpc_ids.push(perm.rpc_id.clone());
                        }
                        Err(err) => {
                            return TurnDeliveryOutcome::Rejected {
                                reason: err.to_string(),
                            };
                        }
                    }
                }
            }

            // Latch `cancel_in_progress` while the accepted cancel write + confirmation wait is
            // active so duplicate Stops and successor prompts are excluded.
            guard.cancel_in_progress = guard.cancel_in_progress.saturating_add(1);
            let cancel_guard = CancelInProgressGuard::new(Arc::clone(&self.conn.state));
            (target_rpc_id, frames, cancelled_rpc_ids, cancel_guard)
        };

        let write_result = lease.write_frames_until(
            &frames_to_send,
            &*self.conn.control,
            "session/cancel",
            Some(deadline),
        );

        match write_result {
            Ok(()) => {
                {
                    let (lock, cvar) = &*self.conn.state;
                    let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
                    guard
                        .tracked_permissions
                        .retain(|entry| !cancelled_rpc_ids.contains(&entry.rpc_id));
                    if let Some(tracker) = guard.tracker.as_mut() {
                        for rpc_id in &cancelled_rpc_ids {
                            let _ = tracker.on_permission_resolved(rpc_id);
                        }
                    }
                    guard.prune_unresolved_permission_scopes();
                    cvar.notify_all();
                }
                drop(lease);
            }
            Err(err) if !err.partial_bytes_written => {
                {
                    let (lock, cvar) = &*self.conn.state;
                    let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
                    cancel_guard.finish_locked(&mut guard);
                    cvar.notify_all();
                }
                drop(lease);
                return TurnDeliveryOutcome::Rejected {
                    reason: err.error.to_string(),
                };
            }
            Err(err) => {
                {
                    let (lock, cvar) = &*self.conn.state;
                    let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
                    guard
                        .tracked_permissions
                        .retain(|entry| !cancelled_rpc_ids.contains(&entry.rpc_id));
                    if let Some(tracker) = guard.tracker.as_mut() {
                        for rpc_id in &cancelled_rpc_ids {
                            let _ = tracker.on_permission_resolved(rpc_id);
                        }
                    }
                    guard.prune_unresolved_permission_scopes();
                    cvar.notify_all();
                }
                drop(lease);
                self.conn.shutdown_with_grace(Duration::ZERO);
                return TurnDeliveryOutcome::OutcomeUnknown {
                    stage: "session/cancel".to_owned(),
                    message: err.error.to_string(),
                };
            }
        }

        let _cancel_guard = cancel_guard;
        let (lock, cvar) = &*self.conn.state;
        let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
        loop {
            if let Some(completion) = guard.completed_prompts.get(&target_rpc_id) {
                return match completion {
                    PromptCompletion::Accepted { result, turn_id }
                        if result.stop_reason == AcpStopReason::Cancelled =>
                    {
                        TurnDeliveryOutcome::Accepted {
                            turn_id: turn_id.clone(),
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
        let target = ActiveInterruptTarget::VendorTurnId {
            turn_id: turn_id.to_owned(),
            request_id: None,
        };
        if !target.is_valid() {
            return TurnDeliveryOutcome::Rejected {
                reason: "interrupt requires a valid non-empty active turn_id".to_owned(),
            };
        }
        self.interrupt_with_target(binding, &target, timeout)
    }

    fn interrupt_target(
        &self,
        binding: &AdapterIdentityBinding,
        target: &ActiveInterruptTarget,
        timeout: Duration,
    ) -> TurnDeliveryOutcome {
        self.interrupt_with_target(binding, target, timeout)
    }
}

fn rejected_zero_bytes(reason: impl Into<String>) -> PermissionRespondResult {
    PermissionRespondResult {
        outcome: TurnDeliveryOutcome::Rejected {
            reason: reason.into(),
        },
        write_disposition: PermissionWriteDisposition::ProvedZeroBytesWritten,
    }
}

fn written_or_unknown(outcome: TurnDeliveryOutcome) -> PermissionRespondResult {
    PermissionRespondResult {
        outcome,
        write_disposition: PermissionWriteDisposition::WrittenOrUnknown,
    }
}

impl PermissionResponder for AcpSession {
    fn respond(&self, response: PermissionResponse, timeout: Duration) -> TurnDeliveryOutcome {
        self.respond_with_disposition(response, timeout).outcome
    }

    fn respond_with_disposition(
        &self,
        response: PermissionResponse,
        timeout: Duration,
    ) -> PermissionRespondResult {
        let req = response.request();
        if req.binding != self.binding {
            return rejected_zero_bytes("permission response binding mismatch");
        }
        if timeout.is_zero() {
            return rejected_zero_bytes("permission response timeout must be non-zero");
        }
        let Some(deadline) = Instant::now().checked_add(timeout) else {
            return rejected_zero_bytes("invalid permission response timeout");
        };

        // Acquire the writer serialization lease FIRST (respecting the single operation
        // deadline), THEN re-lock SessionState to revalidate that the permission is still pending
        // AND its originating turn has not already finished/cancelled right before writing!
        let mut lease = match self
            .conn
            .writer
            .acquire("session/request_permission", Some(deadline))
        {
            Ok(lease) => lease,
            Err(err) => {
                return rejected_zero_bytes(err.to_string());
            }
        };

        let decision = response.decision();
        let (
            frame,
            rpc_id,
            turn_id,
            cancelled_seq_before,
            published_seq,
            unprovable_receive_order,
            mut tx_guard,
            _active_responder_guard,
        ) = {
            let (lock, _) = &*self.conn.state;
            let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
            if !self.conn.is_alive(&guard) {
                return rejected_zero_bytes("ACP session process has exited");
            }
            let Some(pos) = guard
                .tracked_permissions
                .iter()
                .position(|entry| entry.contract_request == *req)
            else {
                return rejected_zero_bytes(
                    "permission request is stale or not pending on this session",
                );
            };

            let entry = &guard.tracked_permissions[pos];
            if entry.ambiguous_collision
                || guard.all_permission_tools_ambiguous
                || guard
                    .ambiguous_permission_tools
                    .contains(&entry.tool_call_id)
            {
                return rejected_zero_bytes(
                    "permission request is ambiguous after colliding or corrupt server permission request",
                );
            }

            if !self
                .conn
                .is_permission_entry_actionable(&guard, &guard.tracked_permissions[pos])
            {
                return rejected_zero_bytes(
                    "active turn finished or was cancelled before permission decision could be sent",
                );
            }

            let option_id = match decision {
                PermissionDecision::AllowOnce => {
                    match guard.tracked_permissions[pos]
                        .acp_request
                        .select_allow_once_option_id()
                    {
                        Some(id) => id.to_owned(),
                        None => {
                            return rejected_zero_bytes(
                                "ACP server did not offer a unique `allow_once` option; refusing to escalate",
                            );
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
                            return rejected_zero_bytes(
                                "ACP server did not offer a unique `reject_once` option",
                            );
                        }
                    }
                }
            };

            let entry = &guard.tracked_permissions[pos];
            let rpc_id = entry.rpc_id.clone();
            let request_id = entry.contract_request.request_id.clone();
            let tool_call_id = entry.tool_call_id.clone();
            let prompt_rpc_id = entry.prompt_rpc_id.clone();
            let turn_scope = entry.turn_scope.clone();
            let turn_id = entry.contract_request.turn_id.clone();
            let ambiguous_collision = entry.ambiguous_collision;
            let frame = match encode_permission_selected(rpc_id.clone(), &option_id) {
                Ok(frame) => frame,
                Err(err) => {
                    return rejected_zero_bytes(err.to_string());
                }
            };
            let cancelled_seq_before = guard.turn_cancelled_seq;
            let published_seq = Arc::new(AtomicU64::new(0));
            let unprovable_receive_order = Arc::new(AtomicBool::new(false));
            // Reserve `(rpc_id, request_id)` for the entire lifetime of `respond()` so a late
            // `PromptResult(cancelled)` + reused server ID cannot admit a replacement permission
            // while this responder is still active.
            guard
                .active_permission_responders
                .push(ActivePermissionResponder {
                    token: Arc::clone(&published_seq),
                    rpc_id: rpc_id.clone(),
                    request_id,
                });
            let active_responder_guard = ActivePermissionResponderGuard {
                state: Arc::clone(&self.conn.state),
                token: Arc::clone(&published_seq),
            };
            // Keep `tracked_permissions` untouched until the complete NDJSON line including `'\n'`
            // has been written so zero-byte write failures leave the live permission unconsumed,
            // while installing `transmitting_permission` so `reader_loop` can promote it
            // immediately upon observing `published_seq > 0` for frames received at or after that
            // publication sequence even before `after_write()` runs.
            guard.transmitting_permission = Some(TransmittingPermission {
                rpc_id: rpc_id.clone(),
                tool_call_id,
                prompt_rpc_id,
                turn_scope,
                decision,
                cancelled_seq_before,
                published_seq: Arc::clone(&published_seq),
                unprovable_receive_order: Arc::clone(&unprovable_receive_order),
                settled_before_write: false,
                ambiguous_collision,
            });
            let tx_guard = TransmittingPermissionGuard {
                state: Arc::clone(&self.conn.state),
                published_seq: Arc::clone(&published_seq),
                active: true,
            };
            (
                frame,
                rpc_id,
                turn_id,
                cancelled_seq_before,
                published_seq,
                unprovable_receive_order,
                tx_guard,
                active_responder_guard,
            )
        };

        let write_result = lease.write_frame_until_with_after_write(
            &frame,
            &*self.conn.control,
            "session/request_permission",
            Some(deadline),
            Some(PermissionPublishTarget {
                epoch_engine: self.conn.epoch_engine.as_deref(),
                global_seq: &self.conn.permission_publish_seq,
                entry_seq: &published_seq,
                unprovable_receive_order: &unprovable_receive_order,
            }),
            || {
                #[cfg(test)]
                crate::session::test_hooks::maybe_pause_after_full_line_before_arm(
                    self.conn.conn_id,
                    &rpc_id,
                );
                {
                    let (lock, cvar) = &*self.conn.state;
                    let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
                    guard.promote_transmitting_permission_if_written(None);
                    tx_guard.disarm();
                    cvar.notify_all();
                }
                #[cfg(test)]
                crate::session::test_hooks::maybe_pause_after_promote_before_wait(
                    self.conn.conn_id,
                    &rpc_id,
                );
            },
        );
        if let Err(err) = write_result {
            let proved_zero_bytes_written =
                !err.partial_bytes_written && published_seq.load(Ordering::Acquire) == 0;
            {
                let (lock, cvar) = &*self.conn.state;
                let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
                if guard
                    .transmitting_permission
                    .as_ref()
                    .is_some_and(|tx| Arc::ptr_eq(&tx.published_seq, &published_seq))
                {
                    guard.transmitting_permission = None;
                    if proved_zero_bytes_written {
                        let removed_uncertain =
                            guard.uncertain_permission_fence_ids.remove(&rpc_id);
                        let still_tracked = guard
                            .tracked_permissions
                            .iter()
                            .any(|entry| entry.rpc_id == rpc_id);
                        if !still_tracked && let Some(tracker) = guard.tracker.as_mut() {
                            let _ = tracker.on_permission_resolved(&rpc_id);
                        }
                        if removed_uncertain || !still_tracked {
                            guard.prune_unresolved_permission_scopes();
                        }
                    }
                    cvar.notify_all();
                }
                if err.partial_bytes_written {
                    guard.in_flight_permissions.remove(&rpc_id);
                }
            }
            tx_guard.disarm();
            drop(lease);
            if err.partial_bytes_written {
                self.conn.shutdown_with_grace(Duration::ZERO);
            }
            let write_disposition = if proved_zero_bytes_written {
                PermissionWriteDisposition::ProvedZeroBytesWritten
            } else {
                PermissionWriteDisposition::WrittenOrUnknown
            };
            return PermissionRespondResult {
                outcome: TurnDeliveryOutcome::OutcomeUnknown {
                    stage: "session/request_permission".to_owned(),
                    message: err.error.to_string(),
                },
                write_disposition,
            };
        }
        drop(lease);

        let (lock, cvar) = &*self.conn.state;
        let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
        loop {
            if guard.turn_cancelled_seq != cancelled_seq_before {
                guard.in_flight_permissions.remove(&rpc_id);
                let message = if guard.uncertain_permission_fence_ids.contains(&rpc_id) {
                    "permission decision was written, but an unrequested turn cancellation arrived before local post-write publication could prove causality; inspect tool side effects and recover explicitly via session restart or teardown (do not blindly retry)"
                } else {
                    "active turn was cancelled before permission decision progress was confirmed"
                };
                return written_or_unknown(TurnDeliveryOutcome::OutcomeUnknown {
                    stage: "session/request_permission".to_owned(),
                    message: message.to_owned(),
                });
            }
            match guard.in_flight_permissions.get(&rpc_id) {
                Some(in_flight) if in_flight.settled_before_write => {
                    guard.in_flight_permissions.remove(&rpc_id);
                    return written_or_unknown(TurnDeliveryOutcome::OutcomeUnknown {
                        stage: "session/request_permission".to_owned(),
                        message: "permission decision was written, but turn completion arrived before local post-write publication could prove causality; inspect tool side effects and recover explicitly via session restart or teardown (do not blindly retry)"
                            .to_owned(),
                    });
                }
                Some(in_flight) if in_flight.ambiguous_collision => {
                    guard.in_flight_permissions.remove(&rpc_id);
                    return written_or_unknown(TurnDeliveryOutcome::OutcomeUnknown {
                        stage: "session/request_permission".to_owned(),
                        message: "colliding permission request made decision progress ambiguous"
                            .to_owned(),
                    });
                }
                Some(in_flight) if in_flight.unprovable_receive_order => {
                    if let Some(removed) = guard.in_flight_permissions.remove(&rpc_id) {
                        guard.unconfirmed_permission_exits.insert(
                            rpc_id.clone(),
                            UnconfirmedPermissionExit {
                                prompt_rpc_id: removed.prompt_rpc_id,
                                published_seq: removed.published_seq,
                                unprovable_receive_order: removed.unprovable_receive_order,
                            },
                        );
                    }
                    return written_or_unknown(TurnDeliveryOutcome::OutcomeUnknown {
                        stage: "session/request_permission".to_owned(),
                        message: "receive ordering was unprovable due to unread stdout backlog or read error during publication"
                            .to_owned(),
                    });
                }
                Some(in_flight) if in_flight.confirmed => {
                    guard.in_flight_permissions.remove(&rpc_id);
                    if let Some(tracker) = guard.tracker.as_mut() {
                        let _ = tracker.on_permission_resolved(&rpc_id);
                    }
                    guard.prune_unresolved_permission_scopes();
                    cvar.notify_all();
                    return written_or_unknown(TurnDeliveryOutcome::Accepted {
                        turn_id: Some(turn_id),
                    });
                }
                None => {
                    return written_or_unknown(TurnDeliveryOutcome::OutcomeUnknown {
                        stage: "session/request_permission".to_owned(),
                        message:
                            "active turn ended before permission decision progress was confirmed"
                                .to_owned(),
                    });
                }
                Some(_) => {}
            }
            if guard.reader_closed {
                guard.in_flight_permissions.remove(&rpc_id);
                return written_or_unknown(TurnDeliveryOutcome::OutcomeUnknown {
                    stage: "session/request_permission".to_owned(),
                    message: "ACP server closed stdout before acknowledging permission decision"
                        .to_owned(),
                });
            }
            let now = Instant::now();
            if now >= deadline {
                if let Some(removed) = guard.in_flight_permissions.remove(&rpc_id) {
                    guard.unconfirmed_permission_exits.insert(
                        rpc_id.clone(),
                        UnconfirmedPermissionExit {
                            prompt_rpc_id: removed.prompt_rpc_id,
                            published_seq: removed.published_seq,
                            unprovable_receive_order: removed.unprovable_receive_order,
                        },
                    );
                }
                return written_or_unknown(TurnDeliveryOutcome::OutcomeUnknown {
                    stage: "session/request_permission".to_owned(),
                    message: format!(
                        "timed out after {}ms awaiting permission progress confirmation",
                        timeout.as_millis()
                    ),
                });
            }
            let (new_guard, _) = cvar
                .wait_timeout(guard, deadline - now)
                .unwrap_or_else(|e| e.into_inner());
            guard = new_guard;
        }
    }
}
