//! Bounded, structured, user-visible transcript projection for a bound Antigravity ACP session.
//!
//! # Security & Authority Invariants
//!
//! - **Strictly one-way projection:** `TranscriptBuffer` only observes confirmed Operator prompts
//!   and user-visible `user_message_chunk` / `agent_message_chunk` updates. It MUST NEVER affect
//!   `AcpTurnTracker`, `SessionObserver::observe`, `confirmed_prompt_rpc`,
//!   `active_prompt_saw_evidence`, `unconfirmed_fence`, `interrupt_target`, `respond`, or S5
//!   permission fences.
//! - **Zero reasoning / tool leakage:** `AgentThoughtChunk`, `ToolCall`, `ToolCallUpdate`,
//!   config/usage/other updates, and empty (`""`) or `None` text deltas are strictly ignored.
//! - **Zero vendor DB scraping:** projects strictly from in-memory ACP protocol events and
//!   official `session/load` replay.
//! - **Bounded retention:** enforces per-entry byte clipping on valid UTF-8 char boundaries plus
//!   FIFO entry-count and total-byte eviction, latching `truncated = true` whenever data is
//!   clipped or evicted.

use ferrohost_antigravity_acp_protocol::{AcpSessionUpdate, AcpSessionUpdateKind, RpcId};
use ferrohost_contracts::AdapterIdentityBinding;
use ferrohost_contracts::interactive::{
    InteractiveTranscriptEntry, InteractiveTranscriptRole, InteractiveTranscriptSnapshot,
};

/// Default maximum number of committed transcript entries retained in memory.
pub const MAX_TRANSCRIPT_ENTRIES: usize = 512;

/// Default maximum UTF-8 byte length retained for any single transcript entry.
pub const MAX_TRANSCRIPT_ENTRY_BYTES: usize = 64 * 1024;

/// Default maximum total UTF-8 content bytes retained across all committed transcript entries.
pub const MAX_TRANSCRIPT_TOTAL_BYTES: usize = 2 * 1024 * 1024;

/// Retention limits governing a [`TranscriptBuffer`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct TranscriptLimits {
    pub(crate) max_entries: usize,
    pub(crate) max_entry_bytes: usize,
    pub(crate) max_total_bytes: usize,
}

impl Default for TranscriptLimits {
    fn default() -> Self {
        Self {
            max_entries: MAX_TRANSCRIPT_ENTRIES,
            max_entry_bytes: MAX_TRANSCRIPT_ENTRY_BYTES,
            max_total_bytes: MAX_TRANSCRIPT_TOTAL_BYTES,
        }
    }
}

/// How the ACP session was opened during `bind_session`, determining initial transcript
/// availability and history completeness.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SessionOpenKind {
    /// Fresh session opened via `session/new` (verified empty history).
    New,
    /// Existing session reattached via `session/load` with replayed history.
    Load,
    /// Existing session reattached via non-replaying `session/resume` (partial history).
    Resume,
}

/// Read-only snapshot of the currently active prompt passed into live transcript projection.
#[derive(Debug, Clone, Copy)]
pub(crate) struct ActivePromptContext<'a> {
    pub(crate) rpc_id: &'a RpcId,
    pub(crate) request_id: &'a str,
    pub(crate) observed_turn_id: Option<&'a str>,
}

#[derive(Debug, Clone)]
struct TranscriptEntryState {
    role: InteractiveTranscriptRole,
    content: String,
    streaming: bool,
    entry_key: String,
    turn_id: Option<String>,
    message_id: Option<String>,
    client_request_id: Option<String>,
    created_at: Option<String>,
    /// Uncommitted local prompt slots remain invisible in snapshots and exempt from retention
    /// eviction until flushed (`Ok(())`) or confirmed by a post-cut server message.
    committed: bool,
    /// `true` while this `User` entry still holds only the locally buffered Operator prompt text
    /// (not yet echoed/replaced by a live server `UserMessageChunk`).
    local_prompt_echo: bool,
    /// Originating `session/prompt` RPC id for prompt slots and active-turn replies.
    prompt_rpc_id: Option<RpcId>,
    /// `true` once this entry's text has been clipped at `max_entry_bytes` or `max_total_bytes`.
    clipped: bool,
}

impl TranscriptEntryState {
    fn to_contract(&self) -> InteractiveTranscriptEntry {
        InteractiveTranscriptEntry {
            role: self.role,
            content: self.content.clone(),
            streaming: self.streaming,
            entry_key: Some(self.entry_key.clone()),
            turn_id: self.turn_id.clone(),
            message_id: self.message_id.clone(),
            client_request_id: self.client_request_id.clone(),
            created_at: self.created_at.clone(),
        }
    }
}

/// Bounded, monotonic-revision projection of user-visible ACP conversation messages.
#[derive(Debug, Clone)]
pub(crate) struct TranscriptBuffer {
    limits: TranscriptLimits,
    entries: Vec<TranscriptEntryState>,
    committed_count: usize,
    committed_total_bytes: usize,
    truncated: bool,
    history_partial: bool,
    revision: u64,
    next_entry_seq: u64,
}

impl Default for TranscriptBuffer {
    fn default() -> Self {
        Self::new(TranscriptLimits::default())
    }
}

impl TranscriptBuffer {
    pub(crate) fn new(limits: TranscriptLimits) -> Self {
        Self {
            limits,
            entries: Vec::new(),
            committed_count: 0,
            committed_total_bytes: 0,
            truncated: false,
            history_partial: false,
            revision: 0,
            next_entry_seq: 1,
        }
    }

    #[cfg(test)]
    pub(crate) fn set_limits(&mut self, limits: TranscriptLimits) {
        self.limits = limits;
    }

    /// Reset all projected entries for a newly bound session while preserving configured limits.
    pub(crate) fn reset_for_open(&mut self, open_kind: SessionOpenKind) {
        self.entries.clear();
        self.committed_count = 0;
        self.committed_total_bytes = 0;
        self.truncated = false;
        self.history_partial = matches!(open_kind, SessionOpenKind::Resume);
        self.revision = 0;
        self.next_entry_seq = 1;
    }

    /// Build a non-blocking vendor-neutral [`InteractiveTranscriptSnapshot`] pinned to `binding`.
    pub(crate) fn snapshot(
        &self,
        binding: AdapterIdentityBinding,
    ) -> InteractiveTranscriptSnapshot {
        let entries: Vec<InteractiveTranscriptEntry> = self
            .entries
            .iter()
            .filter(|entry| entry.committed)
            .map(TranscriptEntryState::to_contract)
            .collect();
        let snapshot = if self.history_partial {
            InteractiveTranscriptSnapshot::partial(entries, self.truncated, self.revision)
        } else {
            InteractiveTranscriptSnapshot::available(entries, self.truncated, self.revision)
        };
        snapshot.with_binding(binding)
    }

    /// Reserve an uncommitted local `User` slot at `begin_prompt` (before writing to stdin).
    ///
    /// Remains hidden from [`Self::snapshot`] and does not touch retention/truncation state until
    /// committed by [`Self::commit_local_prompt`] or a post-cut server message.
    pub(crate) fn reserve_local_prompt(&mut self, rpc_id: RpcId, request_id: String, text: &str) {
        if text.is_empty() {
            return;
        }
        let entry_key = format!("prompt:{request_id}");
        self.entries.push(TranscriptEntryState {
            role: InteractiveTranscriptRole::User,
            content: text.to_owned(),
            streaming: false,
            entry_key,
            turn_id: None,
            message_id: None,
            client_request_id: Some(request_id),
            created_at: None,
            committed: false,
            local_prompt_echo: true,
            prompt_rpc_id: Some(rpc_id),
            clipped: false,
        });
    }

    /// Commit an uncommitted local `User` slot after prompt write+flush succeeds (or when a
    /// post-cut server message proves the prompt reached the server).
    pub(crate) fn commit_local_prompt(&mut self, rpc_id: &RpcId) -> bool {
        let Some(idx) = self.entries.iter().position(|entry| {
            !entry.committed
                && entry.role == InteractiveTranscriptRole::User
                && entry.prompt_rpc_id.as_ref() == Some(rpc_id)
        }) else {
            return false;
        };
        let entry = &mut self.entries[idx];
        if clip_utf8_in_place(&mut entry.content, self.limits.max_entry_bytes) {
            entry.clipped = true;
            self.truncated = true;
        }
        entry.committed = true;
        let len = entry.content.len();
        self.committed_count = self.committed_count.saturating_add(1);
        self.committed_total_bytes = self.committed_total_bytes.saturating_add(len);
        self.enforce_bounds();
        self.bump_revision();
        true
    }

    /// Drop an uncommitted local `User` slot on proved zero-byte write failure without perturbing
    /// revision, retention bounds, or existing committed entries.
    pub(crate) fn drop_uncommitted_prompt(&mut self, rpc_id: &RpcId) {
        if let Some(idx) = self.entries.iter().position(|entry| {
            !entry.committed
                && entry.role == InteractiveTranscriptRole::User
                && entry.prompt_rpc_id.as_ref() == Some(rpc_id)
        }) {
            self.entries.remove(idx);
        }
    }

    /// Drop a prompt's local `User` slot on pre-execution JSON-RPC `Rejected` completion when the
    /// slot is still an un-echoed local prompt and no server assistant text was attached for that
    /// prompt.
    pub(crate) fn drop_rejected_local_prompt(&mut self, rpc_id: &RpcId) {
        let has_server_assistant = self.entries.iter().any(|entry| {
            entry.committed
                && entry.role == InteractiveTranscriptRole::Assistant
                && entry.prompt_rpc_id.as_ref() == Some(rpc_id)
        });
        if has_server_assistant {
            return;
        }
        let Some(idx) = self.entries.iter().position(|entry| {
            entry.role == InteractiveTranscriptRole::User
                && entry.local_prompt_echo
                && entry.prompt_rpc_id.as_ref() == Some(rpc_id)
        }) else {
            return;
        };
        let removed = self.entries.remove(idx);
        if removed.committed {
            self.committed_count = self.committed_count.saturating_sub(1);
            self.committed_total_bytes = self
                .committed_total_bytes
                .saturating_sub(removed.content.len());
            self.bump_revision();
        }
    }

    /// Mark streaming entries associated with `rpc_id` (or any currently streaming entries if
    /// `rpc_id` matches) as `streaming = false`, bumping `revision` only if at least one visible
    /// entry changed.
    pub(crate) fn finish_streaming_for_prompt(&mut self, rpc_id: &RpcId) {
        let mut changed = false;
        for entry in &mut self.entries {
            if entry.committed && entry.streaming && entry.prompt_rpc_id.as_ref() == Some(rpc_id) {
                entry.streaming = false;
                changed = true;
            }
        }
        if changed {
            self.bump_revision();
        }
    }

    /// Mark all currently streaming committed entries as `streaming = false` (used on EOF /
    /// reader close), bumping `revision` only if at least one visible entry changed.
    pub(crate) fn finish_all_streaming(&mut self) {
        let mut changed = false;
        for entry in &mut self.entries {
            if entry.committed && entry.streaming {
                entry.streaming = false;
                changed = true;
            }
        }
        if changed {
            self.bump_revision();
        }
    }

    /// Project one historical `session/update` received during `session/load` replay.
    ///
    /// Replayed entries are always marked `streaming = false` and coalesce identically by
    /// `message_id` (or contiguous `message_id == None` entries of the same role and
    /// `client_request_id`).
    pub(crate) fn project_replayed_update(&mut self, update: &AcpSessionUpdate) {
        let Some((role, text)) = extract_visible_text(&update.kind) else {
            return;
        };

        // 1. Existing committed entry with same `(role, Some(message_id))` -> append in place.
        if let Some(mid) = update.message_id.as_deref()
            && let Some(idx) = self.find_committed_by_role_and_message_id(role, mid)
        {
            self.append_to_committed_entry(idx, text, update.client_request_id.as_deref(), None);
            return;
        }

        // 2. Contiguous committed tail entry with same role and both `message_id == None`
        //    (and compatible `client_request_id`) -> coalesce in place.
        if update.message_id.is_none()
            && let Some(last_idx) = self.entries.len().checked_sub(1)
            && self.entries[last_idx].committed
            && self.entries[last_idx].role == role
            && self.entries[last_idx].message_id.is_none()
            && self.entries[last_idx].client_request_id == update.client_request_id
        {
            self.append_to_committed_entry(
                last_idx,
                text,
                update.client_request_id.as_deref(),
                None,
            );
            return;
        }

        // 3. Append new non-streaming replayed entry.
        let turn_id = (role == InteractiveTranscriptRole::Assistant)
            .then(|| update.message_id.clone())
            .flatten();
        let entry_key = update
            .message_id
            .as_deref()
            .map(|mid| message_entry_key(role, mid))
            .unwrap_or_else(|| self.alloc_entry_key());
        self.insert_committed_entry(
            self.entries.len(),
            role,
            text,
            false,
            entry_key,
            turn_id,
            update.message_id.clone(),
            update.client_request_id.clone(),
            None,
        );
    }

    /// Project one live `session/update` notification into the bounded transcript buffer using
    /// strict 4-tier causal ordering:
    ///
    /// 1. Existing entry match by `(role, Some(message_id))` -> append IN PLACE.
    /// 2. Earlier prompt match by `Some(client_request_id)` (not the active prompt) ->
    ///    insert/coalesce strictly inside that earlier prompt's turn (before the next `User`
    ///    slot).
    /// 3. `demonstrably_pre_prompt` (received before the active prompt's pre-LF cut) ->
    ///    insert/coalesce STRICTLY BEFORE the active prompt's `User` slot with `streaming = false`.
    /// 4. Post-cut / live active-turn attribution -> mark `history_partial = true` if
    ///    `unprovable_prompt_order`, deduplicate live `UserMessageChunk` echo onto the active
    ///    prompt's `User` slot, or commit the active `User` slot and attach/coalesce live
    ///    streaming `AgentMessageChunk` entries after it.
    pub(crate) fn project_live_update(
        &mut self,
        update: &AcpSessionUpdate,
        active: Option<ActivePromptContext<'_>>,
        demonstrably_pre_prompt: bool,
        unprovable_prompt_order: bool,
    ) {
        let Some((role, text)) = extract_visible_text(&update.kind) else {
            return;
        };

        // Tier 1: Exact `Some(message_id)` match on an existing committed entry of the same role
        // appends IN PLACE regardless of whether a newer prompt is active (preserving Turn 1's
        // split `M1` strictly before Turn 2's `User` slot).
        if let Some(mid) = update.message_id.as_deref()
            && let Some(idx) = self.find_committed_by_role_and_message_id(role, mid)
        {
            let turn_id_hint = (role == InteractiveTranscriptRole::Assistant)
                .then(|| {
                    active
                        .filter(|a| self.entries[idx].prompt_rpc_id.as_ref() == Some(a.rpc_id))
                        .and_then(|a| a.observed_turn_id)
                })
                .flatten();
            self.append_to_committed_entry(
                idx,
                text,
                update.client_request_id.as_deref(),
                turn_id_hint,
            );
            return;
        }

        // Tier 2: Explicit `Some(client_request_id)` matching an EARLIER prompt's `User` entry
        // (not the current active prompt) inserts/coalesces right after that earlier prompt's
        // turn, strictly before the next turn's `User` slot.
        if let Some(req_id) = update.client_request_id.as_deref()
            && active.is_none_or(|a| a.request_id != req_id)
            && let Some(user_idx) = self.find_earlier_prompt_user_entry(req_id, active)
        {
            self.project_into_earlier_prompt_turn(user_idx, req_id, role, text, update);
            return;
        }

        // Tier 3: `demonstrably_pre_prompt` (or an explicit foreign `client_request_id` whose
        // earlier `User` slot is no longer in the bounded buffer) inserts/coalesces STRICTLY
        // BEFORE the active prompt's `User` slot without committing an uncommitted active slot.
        let explicit_foreign_request = update
            .client_request_id
            .as_deref()
            .is_some_and(|req| active.is_some_and(|a| a.request_id != req));
        if (demonstrably_pre_prompt || explicit_foreign_request)
            && let Some(active_ctx) = active
        {
            let active_start = self.find_active_turn_start(active_ctx.rpc_id);
            self.project_strictly_before_index(active_start, role, text, update);
            return;
        }

        // Tier 4: Post-cut / live attribution.
        let Some(active_ctx) = active else {
            self.project_idle_update(role, text, update);
            return;
        };

        let mut latched_partial = false;
        if unprovable_prompt_order && !self.history_partial {
            self.history_partial = true;
            latched_partial = true;
        }

        match role {
            InteractiveTranscriptRole::User => {
                self.project_active_user_echo(active_ctx, text, update, latched_partial);
            }
            InteractiveTranscriptRole::Assistant => {
                let committed_prompt = self.commit_local_prompt(active_ctx.rpc_id);
                let _ = committed_prompt;

                let turn_id = active_ctx
                    .observed_turn_id
                    .map(str::to_owned)
                    .or_else(|| update.message_id.clone());
                let client_request_id = update
                    .client_request_id
                    .clone()
                    .or_else(|| Some(active_ctx.request_id.to_owned()));

                // Coalesce into the contiguous streaming `message_id == None` Assistant entry for
                // this active turn when `update.message_id` is also `None`. Different
                // `Some(message_id)` values NEVER merge.
                if update.message_id.is_none()
                    && let Some(last_idx) = self.entries.len().checked_sub(1)
                    && self.entries[last_idx].committed
                    && self.entries[last_idx].streaming
                    && self.entries[last_idx].role == InteractiveTranscriptRole::Assistant
                    && self.entries[last_idx].prompt_rpc_id.as_ref() == Some(active_ctx.rpc_id)
                    && self.entries[last_idx].message_id.is_none()
                {
                    let mutated = self.append_to_committed_entry(
                        last_idx,
                        text,
                        client_request_id.as_deref(),
                        turn_id.as_deref(),
                    );
                    if !mutated && latched_partial {
                        self.bump_revision();
                    }
                    return;
                }

                let entry_key = update
                    .message_id
                    .as_deref()
                    .map(|mid| message_entry_key(InteractiveTranscriptRole::Assistant, mid))
                    .unwrap_or_else(|| self.alloc_entry_key());
                self.insert_committed_entry(
                    self.entries.len(),
                    InteractiveTranscriptRole::Assistant,
                    text,
                    true,
                    entry_key,
                    turn_id,
                    update.message_id.clone(),
                    client_request_id,
                    Some(active_ctx.rpc_id.clone()),
                );
            }
        }
    }

    fn project_active_user_echo(
        &mut self,
        active_ctx: ActivePromptContext<'_>,
        text: &str,
        update: &AcpSessionUpdate,
        latched_partial: bool,
    ) {
        if let Some(user_idx) = self.find_active_prompt_user_slot(active_ctx.rpc_id) {
            if self.entries[user_idx].local_prompt_echo {
                // First live server echo for the active prompt: replace local echo text in place,
                // commit if not yet committed, and attach `message_id` if present. Keep
                // `entry_key` immutable once an entry has been committed.
                let was_committed = self.entries[user_idx].committed;
                let old_content = self.entries[user_idx].content.clone();
                let old_len = old_content.len();
                let old_mid = self.entries[user_idx].message_id.clone();
                let old_truncated = self.truncated;

                let (clipped_slice, clipped_now) = clip_str_utf8(text, self.limits.max_entry_bytes);
                let new_content = clipped_slice.to_owned();
                let new_len = new_content.len();

                let entry = &mut self.entries[user_idx];
                entry.content = new_content;
                entry.local_prompt_echo = false;
                entry.committed = true;
                entry.clipped = clipped_now;
                if let Some(mid) = update.message_id.as_ref() {
                    entry.message_id = Some(mid.clone());
                    if !was_committed {
                        entry.entry_key = message_entry_key(InteractiveTranscriptRole::User, mid);
                    }
                }

                if was_committed {
                    self.committed_total_bytes = self
                        .committed_total_bytes
                        .saturating_sub(old_len)
                        .saturating_add(new_len);
                } else {
                    self.committed_count = self.committed_count.saturating_add(1);
                    self.committed_total_bytes = self.committed_total_bytes.saturating_add(new_len);
                }
                if clipped_now {
                    self.truncated = true;
                }
                let bounds_changed = self.enforce_bounds();

                let visible_changed = !was_committed
                    || bounds_changed
                    || latched_partial
                    || self.truncated != old_truncated
                    || self
                        .entries
                        .get(user_idx)
                        .is_some_and(|e| e.content != old_content || e.message_id != old_mid);
                if visible_changed {
                    self.bump_revision();
                }
                return;
            }

            // Subsequent echoed `UserMessageChunk` delta for the active prompt.
            let existing_mid = self.entries[user_idx].message_id.as_deref();
            let incoming_mid = update.message_id.as_deref();
            let can_append = match (existing_mid, incoming_mid) {
                (None, None) | (None, Some(_)) | (Some(_), None) => true,
                (Some(a), Some(b)) => a == b,
            };
            if can_append {
                let mut metadata_changed = false;
                if self.entries[user_idx].message_id.is_none()
                    && let Some(mid) = update.message_id.as_ref()
                {
                    self.entries[user_idx].message_id = Some(mid.clone());
                    metadata_changed = true;
                }
                let mutated = self.append_to_committed_entry(
                    user_idx,
                    text,
                    update.client_request_id.as_deref(),
                    None,
                );
                if !mutated && (metadata_changed || latched_partial) {
                    self.bump_revision();
                }
                return;
            }

            // Distinct `Some(message_id)` on a second User message within the active turn: never
            // merge distinct `Some(message_id)` entries.
            let insert_idx = user_idx + 1;
            let entry_key = update
                .message_id
                .as_deref()
                .map(|mid| message_entry_key(InteractiveTranscriptRole::User, mid))
                .unwrap_or_else(|| self.alloc_entry_key());
            self.insert_committed_entry(
                insert_idx,
                InteractiveTranscriptRole::User,
                text,
                false,
                entry_key,
                None,
                update.message_id.clone(),
                update
                    .client_request_id
                    .clone()
                    .or_else(|| Some(active_ctx.request_id.to_owned())),
                Some(active_ctx.rpc_id.clone()),
            );
            return;
        }

        // No existing local `User` slot for the active prompt (e.g., empty prompt text or prior
        // eviction): insert a committed `User` entry.
        let insert_idx = self.find_active_turn_start(active_ctx.rpc_id);
        let entry_key = update
            .message_id
            .as_deref()
            .map(|mid| message_entry_key(InteractiveTranscriptRole::User, mid))
            .unwrap_or_else(|| format!("prompt:{}", active_ctx.request_id));
        self.insert_committed_entry(
            insert_idx,
            InteractiveTranscriptRole::User,
            text,
            false,
            entry_key,
            None,
            update.message_id.clone(),
            update
                .client_request_id
                .clone()
                .or_else(|| Some(active_ctx.request_id.to_owned())),
            Some(active_ctx.rpc_id.clone()),
        );
    }

    fn project_into_earlier_prompt_turn(
        &mut self,
        user_idx: usize,
        req_id: &str,
        role: InteractiveTranscriptRole,
        text: &str,
        update: &AcpSessionUpdate,
    ) {
        let earlier_rpc = self.entries[user_idx].prompt_rpc_id.clone();

        if role == InteractiveTranscriptRole::User {
            if self.entries[user_idx].local_prompt_echo {
                let old_content = self.entries[user_idx].content.clone();
                let old_len = old_content.len();
                let old_mid = self.entries[user_idx].message_id.clone();
                let old_truncated = self.truncated;

                let (clipped_slice, clipped_now) = clip_str_utf8(text, self.limits.max_entry_bytes);
                let new_content = clipped_slice.to_owned();
                let new_len = new_content.len();

                let entry = &mut self.entries[user_idx];
                entry.content = new_content;
                entry.local_prompt_echo = false;
                entry.clipped = clipped_now;
                if let Some(mid) = update.message_id.as_ref() {
                    entry.message_id = Some(mid.clone());
                }

                self.committed_total_bytes = self
                    .committed_total_bytes
                    .saturating_sub(old_len)
                    .saturating_add(new_len);
                if clipped_now {
                    self.truncated = true;
                }
                let bounds_changed = self.enforce_bounds();
                let visible_changed = bounds_changed
                    || self.truncated != old_truncated
                    || self
                        .entries
                        .get(user_idx)
                        .is_some_and(|e| e.content != old_content || e.message_id != old_mid);
                if visible_changed {
                    self.bump_revision();
                }
                return;
            }
            if self.entries[user_idx].message_id.is_none() && update.message_id.is_none() {
                self.append_to_committed_entry(user_idx, text, Some(req_id), None);
                return;
            }
            let mut insert_idx = user_idx + 1;
            while insert_idx < self.entries.len()
                && self.entries[insert_idx].role == InteractiveTranscriptRole::User
                && self.entries[insert_idx].client_request_id.as_deref() == Some(req_id)
            {
                insert_idx += 1;
            }
            let entry_key = update
                .message_id
                .as_deref()
                .map(|mid| message_entry_key(InteractiveTranscriptRole::User, mid))
                .unwrap_or_else(|| self.alloc_entry_key());
            self.insert_committed_entry(
                insert_idx,
                InteractiveTranscriptRole::User,
                text,
                false,
                entry_key,
                None,
                update.message_id.clone(),
                Some(req_id.to_owned()),
                earlier_rpc,
            );
            return;
        }

        // Find end of this earlier prompt's turn (strictly before the next turn's `User` slot or
        // any entry explicitly belonging to a different request/prompt).
        let mut insert_idx = user_idx + 1;
        while insert_idx < self.entries.len() {
            let entry = &self.entries[insert_idx];
            if entry.role == InteractiveTranscriptRole::User {
                break;
            }
            if entry
                .client_request_id
                .as_deref()
                .is_some_and(|other| other != req_id)
            {
                break;
            }
            if let (Some(e_rpc), Some(a_rpc)) = (earlier_rpc.as_ref(), entry.prompt_rpc_id.as_ref())
                && e_rpc != a_rpc
            {
                break;
            }
            insert_idx += 1;
        }

        // Coalesce into the immediately preceding Assistant entry of this earlier turn when both
        // carry `message_id == None`.
        if update.message_id.is_none()
            && insert_idx > user_idx + 1
            && self.entries[insert_idx - 1].committed
            && self.entries[insert_idx - 1].role == InteractiveTranscriptRole::Assistant
            && self.entries[insert_idx - 1].message_id.is_none()
        {
            self.append_to_committed_entry(insert_idx - 1, text, Some(req_id), None);
            return;
        }

        let entry_key = update
            .message_id
            .as_deref()
            .map(|mid| message_entry_key(InteractiveTranscriptRole::Assistant, mid))
            .unwrap_or_else(|| self.alloc_entry_key());
        self.insert_committed_entry(
            insert_idx,
            InteractiveTranscriptRole::Assistant,
            text,
            false,
            entry_key,
            update.message_id.clone(),
            update.message_id.clone(),
            Some(req_id.to_owned()),
            earlier_rpc,
        );
    }

    fn project_strictly_before_index(
        &mut self,
        insert_idx: usize,
        role: InteractiveTranscriptRole,
        text: &str,
        update: &AcpSessionUpdate,
    ) {
        if insert_idx > 0 {
            let prev_idx = insert_idx - 1;
            let prev = &self.entries[prev_idx];
            if prev.committed && prev.role == role {
                let compatible_request = update.client_request_id.is_none()
                    || update.client_request_id == prev.client_request_id;
                if role == InteractiveTranscriptRole::User
                    && prev.local_prompt_echo
                    && compatible_request
                {
                    let old_content = prev.content.clone();
                    let old_len = old_content.len();
                    let old_mid = prev.message_id.clone();
                    let old_truncated = self.truncated;

                    let (clipped_slice, clipped_now) =
                        clip_str_utf8(text, self.limits.max_entry_bytes);
                    let new_content = clipped_slice.to_owned();
                    let new_len = new_content.len();

                    let entry = &mut self.entries[prev_idx];
                    entry.content = new_content;
                    entry.local_prompt_echo = false;
                    entry.clipped = clipped_now;
                    if let Some(mid) = update.message_id.as_ref() {
                        entry.message_id = Some(mid.clone());
                    }

                    self.committed_total_bytes = self
                        .committed_total_bytes
                        .saturating_sub(old_len)
                        .saturating_add(new_len);
                    if clipped_now {
                        self.truncated = true;
                    }
                    let bounds_changed = self.enforce_bounds();
                    let visible_changed = bounds_changed
                        || self.truncated != old_truncated
                        || self
                            .entries
                            .get(prev_idx)
                            .is_some_and(|e| e.content != old_content || e.message_id != old_mid);
                    if visible_changed {
                        self.bump_revision();
                    }
                    return;
                }
                if !prev.local_prompt_echo
                    && prev.message_id.is_none()
                    && update.message_id.is_none()
                    && compatible_request
                {
                    self.append_to_committed_entry(
                        prev_idx,
                        text,
                        update.client_request_id.as_deref(),
                        None,
                    );
                    return;
                }
            }
        }

        let turn_id = (role == InteractiveTranscriptRole::Assistant)
            .then(|| update.message_id.clone())
            .flatten();
        let entry_key = update
            .message_id
            .as_deref()
            .map(|mid| message_entry_key(role, mid))
            .unwrap_or_else(|| self.alloc_entry_key());
        self.insert_committed_entry(
            insert_idx,
            role,
            text,
            false,
            entry_key,
            turn_id,
            update.message_id.clone(),
            update.client_request_id.clone(),
            None,
        );
    }

    fn project_idle_update(
        &mut self,
        role: InteractiveTranscriptRole,
        text: &str,
        update: &AcpSessionUpdate,
    ) {
        // Coalesce contiguous pre-bind or idle `message_id == None` chunks ONLY when the tail
        // entry does NOT belong to a previously settled prompt turn (so a later update never
        // merges into a prior completed turn's message unless matched by `message_id` in Tier 1
        // or `client_request_id` in Tier 2).
        if update.message_id.is_none()
            && let Some(last_idx) = self.entries.len().checked_sub(1)
            && self.entries[last_idx].committed
            && self.entries[last_idx].role == role
            && self.entries[last_idx].message_id.is_none()
            && self.entries[last_idx].prompt_rpc_id.is_none()
            && self.entries[last_idx].client_request_id == update.client_request_id
        {
            self.append_to_committed_entry(
                last_idx,
                text,
                update.client_request_id.as_deref(),
                None,
            );
            return;
        }

        let turn_id = (role == InteractiveTranscriptRole::Assistant)
            .then(|| update.message_id.clone())
            .flatten();
        let entry_key = update
            .message_id
            .as_deref()
            .map(|mid| message_entry_key(role, mid))
            .unwrap_or_else(|| self.alloc_entry_key());
        self.insert_committed_entry(
            self.entries.len(),
            role,
            text,
            false,
            entry_key,
            turn_id,
            update.message_id.clone(),
            update.client_request_id.clone(),
            None,
        );
    }

    fn find_committed_by_role_and_message_id(
        &self,
        role: InteractiveTranscriptRole,
        message_id: &str,
    ) -> Option<usize> {
        self.entries.iter().rposition(|entry| {
            entry.committed && entry.role == role && entry.message_id.as_deref() == Some(message_id)
        })
    }

    fn find_earlier_prompt_user_entry(
        &self,
        request_id: &str,
        active: Option<ActivePromptContext<'_>>,
    ) -> Option<usize> {
        self.entries.iter().rposition(|entry| {
            entry.committed
                && entry.role == InteractiveTranscriptRole::User
                && entry.client_request_id.as_deref() == Some(request_id)
                && active.is_none_or(|a| entry.prompt_rpc_id.as_ref() != Some(a.rpc_id))
        })
    }

    fn find_active_prompt_user_slot(&self, rpc_id: &RpcId) -> Option<usize> {
        self.entries.iter().rposition(|entry| {
            entry.role == InteractiveTranscriptRole::User
                && entry.prompt_rpc_id.as_ref() == Some(rpc_id)
        })
    }

    fn find_active_turn_start(&self, rpc_id: &RpcId) -> usize {
        self.entries
            .iter()
            .position(|entry| entry.prompt_rpc_id.as_ref() == Some(rpc_id))
            .unwrap_or(self.entries.len())
    }

    fn alloc_entry_key(&mut self) -> String {
        let seq = self.next_entry_seq;
        self.next_entry_seq = self.next_entry_seq.saturating_add(1);
        format!("entry:{seq}")
    }

    #[allow(clippy::too_many_arguments)]
    fn insert_committed_entry(
        &mut self,
        insert_idx: usize,
        role: InteractiveTranscriptRole,
        text: &str,
        streaming: bool,
        entry_key: String,
        turn_id: Option<String>,
        message_id: Option<String>,
        client_request_id: Option<String>,
        prompt_rpc_id: Option<RpcId>,
    ) {
        let (clipped_slice, clipped_now) = clip_str_utf8(text, self.limits.max_entry_bytes);
        let content = clipped_slice.to_owned();
        let len = content.len();
        self.entries.insert(
            insert_idx,
            TranscriptEntryState {
                role,
                content,
                streaming,
                entry_key,
                turn_id,
                message_id,
                client_request_id,
                created_at: None,
                committed: true,
                local_prompt_echo: false,
                prompt_rpc_id,
                clipped: clipped_now,
            },
        );
        self.committed_count = self.committed_count.saturating_add(1);
        self.committed_total_bytes = self.committed_total_bytes.saturating_add(len);
        if clipped_now {
            self.truncated = true;
        }
        self.enforce_bounds();
        self.bump_revision();
    }

    /// Append `delta` to an existing committed entry at `idx` with UTF-8 safe clipping and
    /// bounded retention enforcement. Returns `true` if any visible field changed (and revision
    /// was bumped).
    fn append_to_committed_entry(
        &mut self,
        idx: usize,
        delta: &str,
        client_request_id: Option<&str>,
        turn_id: Option<&str>,
    ) -> bool {
        let old_truncated = self.truncated;
        let entry = &mut self.entries[idx];
        debug_assert!(entry.committed);

        let mut changed = false;
        if entry.client_request_id.is_none()
            && let Some(req) = client_request_id
        {
            entry.client_request_id = Some(req.to_owned());
            changed = true;
        }
        if entry.turn_id.is_none()
            && let Some(tid) = turn_id
        {
            entry.turn_id = Some(tid.to_owned());
            changed = true;
        }

        let old_len = entry.content.len();
        let remaining = self.limits.max_entry_bytes.saturating_sub(old_len);
        let overflowed = if entry.clipped {
            true
        } else if remaining == 0 {
            entry.clipped = true;
            true
        } else if delta.len() <= remaining {
            entry.content.push_str(delta);
            false
        } else {
            let (slice, _) = clip_str_utf8(delta, remaining);
            entry.content.push_str(slice);
            entry.clipped = true;
            true
        };
        let new_len = entry.content.len();
        if new_len != old_len {
            self.committed_total_bytes =
                self.committed_total_bytes.saturating_add(new_len - old_len);
            changed = true;
        }
        if overflowed {
            self.truncated = true;
        }
        let bounds_changed = self.enforce_bounds();
        if changed || bounds_changed || self.truncated != old_truncated {
            self.bump_revision();
            true
        } else {
            false
        }
    }

    fn evict_oldest_committed(&mut self) -> bool {
        let Some(pos) = self.entries.iter().position(|entry| entry.committed) else {
            return false;
        };
        let removed = self.entries.remove(pos);
        self.committed_count = self.committed_count.saturating_sub(1);
        self.committed_total_bytes = self
            .committed_total_bytes
            .saturating_sub(removed.content.len());
        true
    }

    /// Enforce `max_entries` and `max_total_bytes` strictly across committed entries without
    /// evicting any uncommitted prompt slot.
    fn enforce_bounds(&mut self) -> bool {
        let mut changed = false;
        while self.committed_count > self.limits.max_entries {
            if !self.evict_oldest_committed() {
                break;
            }
            self.truncated = true;
            changed = true;
        }
        while self.committed_total_bytes > self.limits.max_total_bytes {
            if self.committed_count > 1 || self.limits.max_total_bytes == 0 {
                if !self.evict_oldest_committed() {
                    break;
                }
                self.truncated = true;
                changed = true;
            } else if let Some(sole) = self.entries.iter_mut().find(|entry| entry.committed) {
                let old_len = sole.content.len();
                if clip_utf8_in_place(&mut sole.content, self.limits.max_total_bytes) {
                    let new_len = sole.content.len();
                    self.committed_total_bytes =
                        self.committed_total_bytes.saturating_sub(old_len - new_len);
                    sole.clipped = true;
                    self.truncated = true;
                    changed = true;
                } else {
                    break;
                }
            } else {
                break;
            }
        }
        debug_assert_eq!(
            self.committed_count,
            self.entries.iter().filter(|e| e.committed).count()
        );
        debug_assert_eq!(
            self.committed_total_bytes,
            self.entries
                .iter()
                .filter(|e| e.committed)
                .map(|e| e.content.len())
                .sum::<usize>()
        );
        changed
    }

    fn bump_revision(&mut self) {
        self.revision = self.revision.saturating_add(1);
    }
}

fn message_entry_key(role: InteractiveTranscriptRole, message_id: &str) -> String {
    match role {
        InteractiveTranscriptRole::User => format!("msg:user:{message_id}"),
        InteractiveTranscriptRole::Assistant => format!("msg:assistant:{message_id}"),
    }
}

fn extract_visible_text(kind: &AcpSessionUpdateKind) -> Option<(InteractiveTranscriptRole, &str)> {
    match kind {
        AcpSessionUpdateKind::UserMessageChunk {
            text: Some(text), ..
        } if !text.is_empty() => Some((InteractiveTranscriptRole::User, text.as_str())),
        AcpSessionUpdateKind::AgentMessageChunk {
            text: Some(text), ..
        } if !text.is_empty() => Some((InteractiveTranscriptRole::Assistant, text.as_str())),
        // Strictly ignore `AgentThoughtChunk`, `ToolCall`, `ToolCallUpdate`, config/usage/other
        // updates, and empty `""` / `None` text deltas.
        _ => None,
    }
}

fn clip_str_utf8(text: &str, max_bytes: usize) -> (&str, bool) {
    if text.len() <= max_bytes {
        return (text, false);
    }
    let mut cut = max_bytes;
    while cut > 0 && !text.is_char_boundary(cut) {
        cut -= 1;
    }
    (&text[..cut], true)
}

fn clip_utf8_in_place(text: &mut String, max_bytes: usize) -> bool {
    if text.len() <= max_bytes {
        return false;
    }
    let mut cut = max_bytes;
    while cut > 0 && !text.is_char_boundary(cut) {
        cut -= 1;
    }
    text.truncate(cut);
    true
}

#[cfg(test)]
mod tests {
    use ferrohost_antigravity_acp_protocol::{
        AcpSessionId, AcpToolCall, AcpToolCallStatus, AcpToolCallUpdate,
    };
    use ferrohost_contracts::interactive::InteractiveTranscriptAvailability;

    use super::*;

    fn test_sid() -> AcpSessionId {
        AcpSessionId::parse("550e8400-e29b-41d4-a716-446655440000").unwrap()
    }

    fn test_binding() -> AdapterIdentityBinding {
        AdapterIdentityBinding::new("test:ferris", 1, "Ferris.test", None)
            .with_vendor_session_id("550e8400-e29b-41d4-a716-446655440000")
    }

    fn agent_chunk(
        text: Option<&str>,
        message_id: Option<&str>,
        client_request_id: Option<&str>,
    ) -> AcpSessionUpdate {
        AcpSessionUpdate {
            session_id: test_sid(),
            kind: AcpSessionUpdateKind::AgentMessageChunk {
                text: text.map(str::to_owned),
                content_type: Some("text".to_owned()),
            },
            message_id: message_id.map(str::to_owned),
            client_request_id: client_request_id.map(str::to_owned),
        }
    }

    fn user_chunk(
        text: Option<&str>,
        message_id: Option<&str>,
        client_request_id: Option<&str>,
    ) -> AcpSessionUpdate {
        AcpSessionUpdate {
            session_id: test_sid(),
            kind: AcpSessionUpdateKind::UserMessageChunk {
                text: text.map(str::to_owned),
                content_type: Some("text".to_owned()),
            },
            message_id: message_id.map(str::to_owned),
            client_request_id: client_request_id.map(str::to_owned),
        }
    }

    #[test]
    fn clip_utf8_never_panics_on_multibyte_boundaries() {
        // "hi " (3 bytes) + "🦀" (4 bytes) + "!" (1 byte) = 8 bytes
        let sample = "hi 🦀!";
        assert_eq!(clip_str_utf8(sample, 8), ("hi 🦀!", false));
        assert_eq!(clip_str_utf8(sample, 7), ("hi 🦀", true));
        assert_eq!(clip_str_utf8(sample, 6), ("hi ", true));
        assert_eq!(clip_str_utf8(sample, 5), ("hi ", true));
        assert_eq!(clip_str_utf8(sample, 4), ("hi ", true));
        assert_eq!(clip_str_utf8(sample, 3), ("hi ", true));
        assert_eq!(clip_str_utf8(sample, 2), ("hi", true));
        assert_eq!(clip_str_utf8(sample, 0), ("", true));

        let mut owned = "🦀é".to_owned();
        assert!(clip_utf8_in_place(&mut owned, 5));
        assert_eq!(owned, "🦀");
        assert!(clip_utf8_in_place(&mut owned, 3));
        assert_eq!(owned, "");
    }

    #[test]
    fn ignores_thought_tool_and_empty_updates() {
        let mut buf = TranscriptBuffer::default();
        buf.reset_for_open(SessionOpenKind::New);

        let thought = AcpSessionUpdate {
            session_id: test_sid(),
            kind: AcpSessionUpdateKind::AgentThoughtChunk {
                text: Some("private chain of thought".to_owned()),
                content_type: Some("text".to_owned()),
            },
            message_id: Some("thought-1".to_owned()),
            client_request_id: None,
        };
        let tool = AcpSessionUpdate {
            session_id: test_sid(),
            kind: AcpSessionUpdateKind::ToolCall(AcpToolCall {
                tool_call_id: "tc-1".to_owned(),
                title: Some("Bash".to_owned()),
                kind: Some("execute".to_owned()),
                status: AcpToolCallStatus::Pending,
                raw_input: None,
                raw_output: None,
            }),
            message_id: None,
            client_request_id: None,
        };
        let tool_update = AcpSessionUpdate {
            session_id: test_sid(),
            kind: AcpSessionUpdateKind::ToolCallUpdate(AcpToolCallUpdate {
                tool_call_id: "tc-1".to_owned(),
                title: None,
                kind: None,
                status: Some(AcpToolCallStatus::Completed),
                raw_output: None,
            }),
            message_id: None,
            client_request_id: None,
        };

        buf.project_live_update(&thought, None, false, false);
        buf.project_live_update(&tool, None, false, false);
        buf.project_live_update(&tool_update, None, false, false);
        buf.project_live_update(
            &agent_chunk(Some(""), Some("m-empty"), None),
            None,
            false,
            false,
        );
        buf.project_live_update(&agent_chunk(None, Some("m-none"), None), None, false, false);
        buf.project_live_update(&user_chunk(Some(""), None, None), None, false, false);

        let snap = buf.snapshot(test_binding());
        assert_eq!(
            snap.availability,
            InteractiveTranscriptAvailability::Available
        );
        assert!(snap.entries.is_empty());
        assert!(!snap.truncated);
        assert_eq!(snap.revision, 0);
    }

    #[test]
    fn uncommitted_prompt_is_hidden_and_rollback_leaves_zero_trace() {
        let mut buf = TranscriptBuffer::new(TranscriptLimits {
            max_entries: 1,
            max_entry_bytes: 64,
            max_total_bytes: 128,
        });
        buf.reset_for_open(SessionOpenKind::New);
        buf.project_replayed_update(&agent_chunk(Some("existing"), Some("m0"), None));
        let before = buf.snapshot(test_binding());
        assert_eq!(before.entries.len(), 1);
        assert!(!before.truncated);

        let rpc = RpcId::Number(10);
        buf.reserve_local_prompt(rpc.clone(), "req-10".to_owned(), "phantom prompt");
        // Hidden while uncommitted; existing entry NOT evicted and truncated NOT latched.
        assert_eq!(buf.snapshot(test_binding()), before);

        buf.drop_uncommitted_prompt(&rpc);
        assert_eq!(buf.snapshot(test_binding()), before);
    }

    #[test]
    fn distinct_message_ids_never_merge_in_same_turn() {
        let mut buf = TranscriptBuffer::default();
        buf.reset_for_open(SessionOpenKind::New);
        let rpc = RpcId::Number(1);
        buf.reserve_local_prompt(rpc.clone(), "req-1".to_owned(), "hi");
        buf.commit_local_prompt(&rpc);
        let ctx = ActivePromptContext {
            rpc_id: &rpc,
            request_id: "req-1",
            observed_turn_id: Some("m1"),
        };

        buf.project_live_update(
            &agent_chunk(Some("part1"), Some("m1"), None),
            Some(ctx),
            false,
            false,
        );
        buf.project_live_update(
            &agent_chunk(Some("part2"), Some("m2"), None),
            Some(ctx),
            false,
            false,
        );
        buf.project_live_update(
            &agent_chunk(Some("-more"), Some("m1"), None),
            Some(ctx),
            false,
            false,
        );
        buf.finish_streaming_for_prompt(&rpc);

        let snap = buf.snapshot(test_binding());
        assert_eq!(snap.entries.len(), 3);
        assert_eq!(snap.entries[1].content, "part1-more");
        assert_eq!(snap.entries[1].message_id.as_deref(), Some("m1"));
        assert!(!snap.entries[1].streaming);
        assert_eq!(snap.entries[2].content, "part2");
        assert_eq!(snap.entries[2].message_id.as_deref(), Some("m2"));
        assert!(!snap.entries[2].streaming);
    }

    #[test]
    fn clipped_entry_ignores_trailing_ascii_after_multibyte_utf8_clip() {
        let mut buf = TranscriptBuffer::new(TranscriptLimits {
            max_entries: 16,
            max_entry_bytes: 5,
            max_total_bytes: 64,
        });
        buf.reset_for_open(SessionOpenKind::New);

        // Case 1: Initial insert clips a 4-byte UTF-8 char straddling `max_entry_bytes = 5`,
        // leaving 3 unused bytes (`"ab".len() == 2 < 5`).
        buf.project_replayed_update(&agent_chunk(Some("ab🦀"), Some("m1"), None));
        let snap1 = buf.snapshot(test_binding());
        assert_eq!(snap1.entries.len(), 1);
        assert_eq!(snap1.entries[0].content, "ab");
        assert!(snap1.truncated);

        // A subsequent short ASCII delta MUST NOT splice onto the truncated prefix or bump rev.
        buf.project_replayed_update(&agent_chunk(Some("!"), Some("m1"), None));
        let snap2 = buf.snapshot(test_binding());
        assert_eq!(snap2.entries[0].content, "ab");
        assert!(snap2.truncated);
        assert_eq!(snap2.revision, snap1.revision);

        // Case 2: Multi-byte UTF-8 clip occurring on append rather than initial insert.
        buf.project_replayed_update(&agent_chunk(Some("xy"), Some("m2"), None));
        buf.project_replayed_update(&agent_chunk(Some("🦀"), Some("m2"), None));
        let snap3 = buf.snapshot(test_binding());
        assert_eq!(snap3.entries[1].content, "xy");
        assert!(snap3.truncated);

        buf.project_replayed_update(&agent_chunk(Some("z"), Some("m2"), None));
        let snap4 = buf.snapshot(test_binding());
        assert_eq!(snap4.entries[1].content, "xy");
        assert_eq!(snap4.revision, snap3.revision);
    }

    #[test]
    fn clipped_entry_ignores_trailing_ascii_after_max_total_bytes_clip() {
        // Case 1: ASCII sole entry clipped by `enforce_bounds()` to `max_total_bytes < max_entry_bytes`.
        let mut buf = TranscriptBuffer::new(TranscriptLimits {
            max_entries: 16,
            max_entry_bytes: 64,
            max_total_bytes: 5,
        });
        buf.reset_for_open(SessionOpenKind::New);

        buf.project_replayed_update(&agent_chunk(Some("abcdefg"), Some("m-tot"), None));
        let snap1 = buf.snapshot(test_binding());
        assert_eq!(snap1.entries.len(), 1);
        assert_eq!(snap1.entries[0].content, "abcde");
        assert!(snap1.truncated);

        buf.project_replayed_update(&agent_chunk(Some("!"), Some("m-tot"), None));
        let snap2 = buf.snapshot(test_binding());
        assert_eq!(snap2.entries[0].content, "abcde");
        assert!(snap2.truncated);
        assert_eq!(snap2.revision, snap1.revision);

        // Case 2: Multi-byte UTF-8 sole entry clipped to `max_total_bytes < max_entry_bytes`
        // leaving spare bytes even under `max_total_bytes`.
        let mut buf_utf8 = TranscriptBuffer::new(TranscriptLimits {
            max_entries: 16,
            max_entry_bytes: 64,
            max_total_bytes: 5,
        });
        buf_utf8.reset_for_open(SessionOpenKind::New);

        buf_utf8.project_replayed_update(&agent_chunk(Some("ab🦀"), Some("m-utf8"), None));
        let snap_u1 = buf_utf8.snapshot(test_binding());
        assert_eq!(snap_u1.entries.len(), 1);
        assert_eq!(snap_u1.entries[0].content, "ab");
        assert!(snap_u1.truncated);

        buf_utf8.project_replayed_update(&agent_chunk(Some("!"), Some("m-utf8"), None));
        let snap_u2 = buf_utf8.snapshot(test_binding());
        assert_eq!(snap_u2.entries[0].content, "ab");
        assert!(snap_u2.truncated);
        assert_eq!(snap_u2.revision, snap_u1.revision);
    }

    #[test]
    fn foreign_client_request_id_does_not_merge_into_untagged_replayed_or_idle_entry() {
        // Subcase A: Untagged replayed `Assistant` entry must not absorb an explicit foreign
        // `client_request_id` whose `User` slot is absent/evicted.
        let mut buf = TranscriptBuffer::default();
        buf.reset_for_open(SessionOpenKind::Load);
        buf.project_replayed_update(&agent_chunk(Some("replayed reply"), None, None));

        let rpc2 = RpcId::Number(2);
        buf.reserve_local_prompt(rpc2.clone(), "req-2".to_owned(), "turn two");
        buf.commit_local_prompt(&rpc2);
        let ctx2 = ActivePromptContext {
            rpc_id: &rpc2,
            request_id: "req-2",
            observed_turn_id: None,
        };

        buf.project_live_update(
            &agent_chunk(Some("late foreign"), None, Some("req-old")),
            Some(ctx2),
            false,
            false,
        );
        // A second chunk for the same foreign request coalesces into the newly inserted entry.
        buf.project_live_update(
            &agent_chunk(Some(" reply"), None, Some("req-old")),
            Some(ctx2),
            false,
            false,
        );

        let snap = buf.snapshot(test_binding());
        assert_eq!(snap.entries.len(), 3);
        assert_eq!(snap.entries[0].role, InteractiveTranscriptRole::Assistant);
        assert_eq!(snap.entries[0].content, "replayed reply");
        assert_eq!(snap.entries[0].client_request_id, None);
        assert_eq!(snap.entries[1].role, InteractiveTranscriptRole::Assistant);
        assert_eq!(snap.entries[1].content, "late foreign reply");
        assert_eq!(
            snap.entries[1].client_request_id.as_deref(),
            Some("req-old")
        );
        assert!(!snap.entries[1].streaming);
        assert_eq!(snap.entries[2].role, InteractiveTranscriptRole::User);
        assert_eq!(snap.entries[2].content, "turn two");

        // Subcase B: Untagged idle `User` entry must not absorb an explicit foreign
        // `client_request_id` `User` update either.
        let mut buf_user = TranscriptBuffer::default();
        buf_user.reset_for_open(SessionOpenKind::New);
        buf_user.project_live_update(
            &user_chunk(Some("idle user"), None, None),
            None,
            false,
            false,
        );

        buf_user.reserve_local_prompt(rpc2.clone(), "req-2".to_owned(), "active turn");
        buf_user.commit_local_prompt(&rpc2);
        buf_user.project_live_update(
            &user_chunk(Some("foreign user"), None, Some("req-old")),
            Some(ctx2),
            false,
            false,
        );

        let snap_u = buf_user.snapshot(test_binding());
        assert_eq!(snap_u.entries.len(), 3);
        assert_eq!(snap_u.entries[0].content, "idle user");
        assert_eq!(snap_u.entries[0].client_request_id, None);
        assert_eq!(snap_u.entries[1].content, "foreign user");
        assert_eq!(
            snap_u.entries[1].client_request_id.as_deref(),
            Some("req-old")
        );
        assert_eq!(snap_u.entries[2].content, "active turn");
    }

    #[test]
    fn committed_entry_key_is_immutable_and_message_keys_are_role_scoped() {
        // 1. Committed local prompt keeps its `entry_key` when a live `UserMessageChunk` echo
        //    later supplies `message_id` (both first echo and follow-up chunk).
        let mut buf = TranscriptBuffer::default();
        buf.reset_for_open(SessionOpenKind::New);

        let rpc1 = RpcId::Number(1);
        buf.reserve_local_prompt(rpc1.clone(), "req-1".to_owned(), "hello");
        assert!(buf.commit_local_prompt(&rpc1));
        let before_echo = buf.snapshot(test_binding());
        assert_eq!(
            before_echo.entries[0].entry_key.as_deref(),
            Some("prompt:req-1")
        );
        assert_eq!(before_echo.entries[0].message_id, None);

        let ctx1 = ActivePromptContext {
            rpc_id: &rpc1,
            request_id: "req-1",
            observed_turn_id: None,
        };
        buf.project_live_update(
            &user_chunk(Some("hello"), Some("usr-1"), None),
            Some(ctx1),
            false,
            false,
        );
        let after_echo = buf.snapshot(test_binding());
        assert_eq!(after_echo.entries.len(), 1);
        assert_eq!(
            after_echo.entries[0].entry_key,
            before_echo.entries[0].entry_key
        );
        assert_eq!(after_echo.entries[0].message_id.as_deref(), Some("usr-1"));
        assert!(after_echo.revision > before_echo.revision);

        // Two-step echo where `message_id` arrives only on the second chunk also keeps `entry_key`.
        let rpc2 = RpcId::Number(2);
        buf.reserve_local_prompt(rpc2.clone(), "req-2".to_owned(), "part1 part2");
        assert!(buf.commit_local_prompt(&rpc2));
        let ctx2 = ActivePromptContext {
            rpc_id: &rpc2,
            request_id: "req-2",
            observed_turn_id: None,
        };
        buf.project_live_update(
            &user_chunk(Some("part1 "), None, None),
            Some(ctx2),
            false,
            false,
        );
        buf.project_live_update(
            &user_chunk(Some("part2"), Some("usr-2"), None),
            Some(ctx2),
            false,
            false,
        );
        let after_two_step = buf.snapshot(test_binding());
        assert_eq!(after_two_step.entries[1].content, "part1 part2");
        assert_eq!(
            after_two_step.entries[1].entry_key.as_deref(),
            Some("prompt:req-2")
        );
        assert_eq!(
            after_two_step.entries[1].message_id.as_deref(),
            Some("usr-2")
        );

        // 2. Uncommitted local prompt echoed before `commit_local_prompt` gets role-scoped key
        //    on commit, and stays distinct from an Assistant entry sharing the same `message_id`.
        let rpc3 = RpcId::Number(3);
        buf.reserve_local_prompt(rpc3.clone(), "req-3".to_owned(), "shared prompt");
        let ctx3 = ActivePromptContext {
            rpc_id: &rpc3,
            request_id: "req-3",
            observed_turn_id: Some("shared-id"),
        };
        buf.project_live_update(
            &user_chunk(Some("shared prompt"), Some("shared-id"), None),
            Some(ctx3),
            false,
            false,
        );
        assert!(!buf.commit_local_prompt(&rpc3));
        buf.project_live_update(
            &agent_chunk(Some("shared reply"), Some("shared-id"), None),
            Some(ctx3),
            false,
            false,
        );
        let after_shared = buf.snapshot(test_binding());
        assert_eq!(
            after_shared.entries[2].entry_key.as_deref(),
            Some("msg:user:shared-id")
        );
        assert_eq!(
            after_shared.entries[3].entry_key.as_deref(),
            Some("msg:assistant:shared-id")
        );
        assert_ne!(
            after_shared.entries[2].entry_key,
            after_shared.entries[3].entry_key
        );

        // 3. Replayed `User` and `Assistant` sharing the same `message_id` also get distinct
        //    role-scoped `entry_key`s and append independently.
        let mut replay_buf = TranscriptBuffer::default();
        replay_buf.reset_for_open(SessionOpenKind::Load);
        replay_buf.project_replayed_update(&user_chunk(Some("u1"), Some("dup"), None));
        replay_buf.project_replayed_update(&agent_chunk(Some("a1"), Some("dup"), None));
        replay_buf.project_replayed_update(&user_chunk(Some("+u2"), Some("dup"), None));
        replay_buf.project_replayed_update(&agent_chunk(Some("+a2"), Some("dup"), None));

        let replay_snap = replay_buf.snapshot(test_binding());
        assert_eq!(replay_snap.entries.len(), 2);
        assert_eq!(replay_snap.entries[0].content, "u1+u2");
        assert_eq!(
            replay_snap.entries[0].entry_key.as_deref(),
            Some("msg:user:dup")
        );
        assert_eq!(replay_snap.entries[1].content, "a1+a2");
        assert_eq!(
            replay_snap.entries[1].entry_key.as_deref(),
            Some("msg:assistant:dup")
        );

        // 4. Late Tier 2 (earlier-turn) and Tier 3 (pre-prompt) `UserMessageChunk` echoes on
        //    already-committed local prompts populate `message_id` without mutating `entry_key`.
        let mut t2_buf = TranscriptBuffer::default();
        t2_buf.reset_for_open(SessionOpenKind::New);
        let p1 = RpcId::Number(10);
        let p2 = RpcId::Number(11);
        t2_buf.reserve_local_prompt(p1.clone(), "req-p1".to_owned(), "p1 text");
        t2_buf.commit_local_prompt(&p1);
        t2_buf.reserve_local_prompt(p2.clone(), "req-p2".to_owned(), "p2 text");
        t2_buf.commit_local_prompt(&p2);
        let ctx_p2 = ActivePromptContext {
            rpc_id: &p2,
            request_id: "req-p2",
            observed_turn_id: None,
        };
        t2_buf.project_live_update(
            &user_chunk(Some("p1 text"), Some("late-t2"), Some("req-p1")),
            Some(ctx_p2),
            false,
            false,
        );
        let t2_snap = t2_buf.snapshot(test_binding());
        assert_eq!(
            t2_snap.entries[0].entry_key.as_deref(),
            Some("prompt:req-p1")
        );
        assert_eq!(t2_snap.entries[0].message_id.as_deref(), Some("late-t2"));

        let mut t3_buf = TranscriptBuffer::default();
        t3_buf.reset_for_open(SessionOpenKind::New);
        t3_buf.reserve_local_prompt(p1.clone(), "req-p1".to_owned(), "p1 text");
        t3_buf.commit_local_prompt(&p1);
        t3_buf.reserve_local_prompt(p2.clone(), "req-p2".to_owned(), "p2 text");
        t3_buf.commit_local_prompt(&p2);
        t3_buf.project_live_update(
            &user_chunk(Some("p1 text"), Some("late-t3"), None),
            Some(ctx_p2),
            true,
            false,
        );
        let t3_snap = t3_buf.snapshot(test_binding());
        assert_eq!(
            t3_snap.entries[0].entry_key.as_deref(),
            Some("prompt:req-p1")
        );
        assert_eq!(t3_snap.entries[0].message_id.as_deref(), Some("late-t3"));
    }
}
