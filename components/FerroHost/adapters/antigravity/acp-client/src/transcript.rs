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

use std::borrow::Cow;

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

/// Default maximum total UTF-8 metadata bytes retained across all committed transcript entries
/// (`entry_key`, `message_id`, `turn_id`, `client_request_id`, `created_at`).
pub const MAX_TRANSCRIPT_TOTAL_METADATA_BYTES: usize = MAX_TRANSCRIPT_TOTAL_BYTES / 2;

/// Maximum raw UTF-8 byte length retained verbatim for transcript metadata identifiers
/// (`message_id`, `turn_id`, `client_request_id`). Longer identifiers are deterministically
/// normalized to `sha256:<64-lowercase-hex>` (71 bytes) to avoid prefix collisions while
/// keeping per-entry metadata strictly bounded.
pub const MAX_TRANSCRIPT_METADATA_ID_BYTES: usize = 256;

/// Retention limits governing a [`TranscriptBuffer`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct TranscriptLimits {
    pub(crate) max_entries: usize,
    pub(crate) max_entry_bytes: usize,
    pub(crate) max_total_bytes: usize,
    pub(crate) max_total_metadata_bytes: usize,
}

impl TranscriptLimits {
    #[cfg(test)]
    pub(crate) const fn with_content_limits(
        max_entries: usize,
        max_entry_bytes: usize,
        max_total_bytes: usize,
    ) -> Self {
        Self {
            max_entries,
            max_entry_bytes,
            max_total_bytes,
            max_total_metadata_bytes: MAX_TRANSCRIPT_TOTAL_METADATA_BYTES,
        }
    }
}

impl Default for TranscriptLimits {
    fn default() -> Self {
        Self {
            max_entries: MAX_TRANSCRIPT_ENTRIES,
            max_entry_bytes: MAX_TRANSCRIPT_ENTRY_BYTES,
            max_total_bytes: MAX_TRANSCRIPT_TOTAL_BYTES,
            max_total_metadata_bytes: MAX_TRANSCRIPT_TOTAL_METADATA_BYTES,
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

/// Display-only echo reconciliation state for a `User` entry originated by
/// [`TranscriptBuffer::reserve_local_prompt`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LocalPromptEchoState {
    /// Accumulated server echo so far matches `&entry.content[..matched_bytes]`, keeping the
    /// full clipped submitted Operator prompt intact without extra heap allocation.
    MatchingPrefix { matched_bytes: usize },
    /// Accumulated server echo diverged from or extended past the clipped submitted prompt;
    /// `entry.content` now holds the server-echoed text directly.
    Diverged,
}

#[derive(Debug, Clone, Copy)]
struct NormalizedActivePrompt<'a> {
    rpc_id: &'a RpcId,
    request_id: &'a str,
    observed_turn_id: Option<&'a str>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MessageIdLookup {
    Matched(usize),
    NotFound,
    Ambiguous,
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
    /// (no server `UserMessageChunk` has echoed onto this slot yet).
    local_prompt_echo: bool,
    /// Display-only server-echo tracking for locally submitted Operator prompts.
    echo_state: Option<LocalPromptEchoState>,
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

    fn metadata_bytes(&self) -> usize {
        self.entry_key.len()
            + self.message_id.as_ref().map_or(0, String::len)
            + self.turn_id.as_ref().map_or(0, String::len)
            + self.client_request_id.as_ref().map_or(0, String::len)
            + self.created_at.as_ref().map_or(0, String::len)
    }
}

/// Bounded, monotonic-revision projection of user-visible ACP conversation messages.
#[derive(Debug, Clone)]
pub(crate) struct TranscriptBuffer {
    limits: TranscriptLimits,
    entries: Vec<TranscriptEntryState>,
    committed_count: usize,
    committed_total_bytes: usize,
    committed_metadata_bytes: usize,
    /// Display-only set of locally timed-out prompt RPCs still awaiting server settlement, used
    /// strictly to fold/deduplicate late untagged server `user_message_chunk` echoes onto their
    /// already-committed local `User` slot.
    timed_out_unsettled_prompts: Vec<RpcId>,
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
            committed_metadata_bytes: 0,
            timed_out_unsettled_prompts: Vec::new(),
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
        self.committed_metadata_bytes = 0;
        self.timed_out_unsettled_prompts.clear();
        self.truncated = false;
        self.history_partial = matches!(open_kind, SessionOpenKind::Resume);
        self.revision = 0;
        self.next_entry_seq = 1;
    }

    /// Record (display-only) that `rpc_id` timed out locally while awaiting server settlement.
    pub(crate) fn mark_prompt_locally_timed_out(&mut self, rpc_id: &RpcId) {
        if !self.timed_out_unsettled_prompts.contains(rpc_id) {
            self.timed_out_unsettled_prompts.push(rpc_id.clone());
        }
    }

    /// Record (display-only) that `rpc_id` has settled on the server side (`Response` or
    /// `ErrorResponse`).
    pub(crate) fn mark_prompt_server_settled(&mut self, rpc_id: &RpcId) {
        self.timed_out_unsettled_prompts.retain(|id| id != rpc_id);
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
        let norm_req = normalize_metadata_id(&request_id).into_owned();
        let entry_key = self.alloc_prompt_entry_key(&norm_req);
        let (clipped_slice, clipped_now) = clip_str_utf8(text, self.limits.max_entry_bytes);
        self.entries.push(TranscriptEntryState {
            role: InteractiveTranscriptRole::User,
            content: clipped_slice.to_owned(),
            streaming: false,
            entry_key,
            turn_id: None,
            message_id: None,
            client_request_id: Some(norm_req),
            created_at: None,
            committed: false,
            local_prompt_echo: true,
            echo_state: Some(LocalPromptEchoState::MatchingPrefix { matched_bytes: 0 }),
            prompt_rpc_id: Some(rpc_id),
            clipped: clipped_now,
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
        let clipped_here = clip_utf8_in_place(&mut entry.content, self.limits.max_entry_bytes);
        if clipped_here || entry.clipped {
            entry.clipped = true;
            self.truncated = true;
        }
        entry.committed = true;
        let len = entry.content.len();
        let meta_bytes = entry.metadata_bytes();
        self.committed_count = self.committed_count.saturating_add(1);
        self.committed_total_bytes = self.committed_total_bytes.saturating_add(len);
        self.committed_metadata_bytes = self.committed_metadata_bytes.saturating_add(meta_bytes);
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
        self.mark_prompt_server_settled(rpc_id);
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
            self.committed_metadata_bytes = self
                .committed_metadata_bytes
                .saturating_sub(removed.metadata_bytes());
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
        self.timed_out_unsettled_prompts.clear();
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
    /// Replayed entries are always marked `streaming = false`, coalesce request-aware by
    /// `(role, message_id)` (never splicing across conflicting `client_request_id`s), place
    /// explicitly tagged updates inside their matching request turn, and coalesce contiguous
    /// `message_id == None` entries of the same role and `client_request_id`.
    pub(crate) fn project_replayed_update(&mut self, update: &AcpSessionUpdate) {
        let Some((role, text)) = extract_visible_text(&update.kind) else {
            return;
        };

        let update_mid = update.message_id.as_deref().map(normalize_metadata_id);
        let update_req = update
            .client_request_id
            .as_deref()
            .map(normalize_metadata_id);

        // 1. Existing committed entry with request-aware `(role, Some(message_id))` match.
        if let Some(mid) = update_mid.as_deref() {
            match self.lookup_committed_by_role_and_message_id(
                role,
                mid,
                update_req.as_deref(),
                None,
                false,
                false,
            ) {
                MessageIdLookup::Matched(idx) => {
                    self.append_to_committed_entry(idx, text, update_req.as_deref(), None);
                    return;
                }
                MessageIdLookup::Ambiguous => {
                    self.history_partial = true;
                    let turn_id =
                        (role == InteractiveTranscriptRole::Assistant).then(|| mid.to_owned());
                    let entry_key = self.alloc_message_entry_key(role, mid);
                    self.insert_committed_entry(
                        self.entries.len(),
                        role,
                        text,
                        false,
                        entry_key,
                        turn_id,
                        Some(mid.to_owned()),
                        None,
                        None,
                    );
                    return;
                }
                MessageIdLookup::NotFound => {}
            }
        }

        // 2. Request-aware turn placement: if `client_request_id` matches an existing `User`
        //    entry from an earlier turn, place/coalesce inside that request's turn strictly
        //    before subsequent turns.
        if let Some(req_id) = update_req.as_deref()
            && let Some(user_idx) = self.find_earlier_prompt_user_entry(req_id, None)
        {
            self.project_into_earlier_prompt_turn(
                user_idx,
                req_id,
                role,
                text,
                update_mid.as_deref(),
                false,
            );
            return;
        }

        // 3. Contiguous committed tail entry with same role and both `message_id == None`
        //    (and compatible `client_request_id`) -> coalesce in place.
        if update_mid.is_none()
            && let Some(last_idx) = self.entries.len().checked_sub(1)
            && self.entries[last_idx].committed
            && self.entries[last_idx].role == role
            && self.entries[last_idx].message_id.is_none()
            && self.entries[last_idx].client_request_id.as_deref() == update_req.as_deref()
        {
            self.append_to_committed_entry(last_idx, text, update_req.as_deref(), None);
            return;
        }

        // 4. Append new non-streaming replayed entry.
        let turn_id = (role == InteractiveTranscriptRole::Assistant)
            .then(|| update_mid.as_deref().map(str::to_owned))
            .flatten();
        let entry_key = update_mid
            .as_deref()
            .map(|mid| self.alloc_message_entry_key(role, mid))
            .unwrap_or_else(|| self.alloc_entry_key());
        self.insert_committed_entry(
            self.entries.len(),
            role,
            text,
            false,
            entry_key,
            turn_id,
            update_mid.as_deref().map(str::to_owned),
            update_req.as_deref().map(str::to_owned),
            None,
        );
    }

    /// Project one live `session/update` notification into the bounded transcript buffer using
    /// strict 4-tier causal ordering:
    ///
    /// 1. Request-aware existing entry match by `(role, Some(message_id))` -> append/fold IN PLACE
    ///    (never splicing across conflicting `client_request_id`s).
    /// 2. Earlier prompt match by `Some(client_request_id)` (not the active prompt) ->
    ///    insert/coalesce strictly inside that earlier prompt's turn (before the next `User`
    ///    slot).
    /// 3. `demonstrably_pre_prompt` (received before the active prompt's pre-LF cut) ->
    ///    insert/coalesce STRICTLY BEFORE the active prompt's `User` slot with `streaming = false`.
    /// 4. Post-cut / live active-turn attribution -> mark `history_partial = true` if
    ///    `unprovable_prompt_order` (keeping untagged overflowed updates strictly unattributed),
    ///    deduplicate live `UserMessageChunk` echo onto the active prompt's `User` slot while
    ///    preserving the clipped submitted prompt text across partial echoes, or commit the active
    ///    `User` slot and attach/coalesce live streaming `AgentMessageChunk` entries after it.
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

        let update_mid = update.message_id.as_deref().map(normalize_metadata_id);
        let update_req = update
            .client_request_id
            .as_deref()
            .map(normalize_metadata_id);
        let active_req = active.map(|a| normalize_metadata_id(a.request_id));
        let active_turn_id = active
            .and_then(|a| a.observed_turn_id)
            .map(normalize_metadata_id);
        let norm_active = active.map(|a| NormalizedActivePrompt {
            rpc_id: a.rpc_id,
            request_id: active_req.as_deref().expect("active_req present"),
            observed_turn_id: active_turn_id.as_deref(),
        });

        let mut latched_partial = false;
        if unprovable_prompt_order && !self.history_partial {
            self.history_partial = true;
            latched_partial = true;
        }

        // Tier 1: Request-aware `Some(message_id)` match on an existing committed entry of the
        // same role appends/folds IN PLACE regardless of whether a newer prompt is active
        // (preserving Turn 1's split `M1` strictly before Turn 2's `User` slot while never
        // splicing across conflicting `client_request_id`s).
        if let Some(mid) = update_mid.as_deref() {
            match self.lookup_committed_by_role_and_message_id(
                role,
                mid,
                update_req.as_deref(),
                norm_active,
                demonstrably_pre_prompt,
                unprovable_prompt_order,
            ) {
                MessageIdLookup::Matched(idx) => {
                    if role == InteractiveTranscriptRole::User
                        && self.entries[idx].echo_state.is_some()
                    {
                        self.fold_local_prompt_echo(
                            idx,
                            text,
                            Some(mid),
                            update_req.as_deref(),
                            latched_partial,
                        );
                        return;
                    }
                    let turn_id_hint = (role == InteractiveTranscriptRole::Assistant)
                        .then(|| {
                            norm_active
                                .filter(|a| {
                                    self.entries[idx].prompt_rpc_id.as_ref() == Some(a.rpc_id)
                                })
                                .and_then(|a| a.observed_turn_id)
                        })
                        .flatten();
                    let mutated = self.append_to_committed_entry(
                        idx,
                        text,
                        update_req.as_deref(),
                        turn_id_hint,
                    );
                    if !mutated && latched_partial {
                        self.bump_revision();
                    }
                    return;
                }
                MessageIdLookup::Ambiguous => {
                    self.history_partial = true;
                    let insert_idx =
                        if demonstrably_pre_prompt && let Some(active_ctx) = norm_active {
                            self.find_active_turn_start(active_ctx.rpc_id)
                        } else {
                            self.entries.len()
                        };
                    let turn_id =
                        (role == InteractiveTranscriptRole::Assistant).then(|| mid.to_owned());
                    let entry_key = self.alloc_message_entry_key(role, mid);
                    self.insert_committed_entry(
                        insert_idx,
                        role,
                        text,
                        false,
                        entry_key,
                        turn_id,
                        Some(mid.to_owned()),
                        None,
                        None,
                    );
                    return;
                }
                MessageIdLookup::NotFound => {}
            }
        }

        // Tier 2: Explicit `Some(client_request_id)` matching an EARLIER prompt's `User` entry
        // (not the current active prompt) inserts/coalesces right after that earlier prompt's
        // turn, strictly before the next turn's `User` slot.
        if let Some(req_id) = update_req.as_deref()
            && norm_active.is_none_or(|a| a.request_id != req_id)
            && let Some(user_idx) = self.find_earlier_prompt_user_entry(req_id, norm_active)
        {
            self.project_into_earlier_prompt_turn(
                user_idx,
                req_id,
                role,
                text,
                update_mid.as_deref(),
                latched_partial,
            );
            return;
        }

        // Tier 3: `demonstrably_pre_prompt` (or an explicit foreign `client_request_id` whose
        // earlier `User` slot is no longer in the bounded buffer) inserts/coalesces STRICTLY
        // BEFORE the active prompt's `User` slot without committing an uncommitted active slot.
        let explicit_foreign_request = update_req
            .as_deref()
            .is_some_and(|req| norm_active.is_some_and(|a| a.request_id != req));
        if (demonstrably_pre_prompt || explicit_foreign_request)
            && let Some(active_ctx) = norm_active
        {
            let active_start = self.find_active_turn_start(active_ctx.rpc_id);
            self.project_strictly_before_index(
                active_start,
                role,
                text,
                update_mid.as_deref(),
                update_req.as_deref(),
                latched_partial,
            );
            return;
        }

        // Tier 4: Post-cut / live attribution.
        let Some(active_ctx) = norm_active else {
            self.project_idle_update(
                role,
                text,
                update_mid.as_deref(),
                update_req.as_deref(),
                unprovable_prompt_order,
                latched_partial,
            );
            return;
        };

        // Pre-LF drain cap overflow (`unprovable_prompt_order == true`) with an untagged update:
        // NEVER bind to or overwrite the active prompt's `User` slot or falsely claim
        // `active_ctx.request_id` / `active_ctx.rpc_id`.
        if unprovable_prompt_order && update_req.is_none() {
            self.project_unattributed_update(
                role,
                text,
                update_mid.as_deref(),
                None,
                latched_partial,
            );
            return;
        }

        match role {
            InteractiveTranscriptRole::User => {
                self.project_active_user_echo(
                    active_ctx,
                    text,
                    update_mid.as_deref(),
                    update_req.as_deref(),
                    latched_partial,
                );
            }
            InteractiveTranscriptRole::Assistant => {
                let committed_prompt = self.commit_local_prompt(active_ctx.rpc_id);
                let _ = committed_prompt;

                let turn_id = active_ctx
                    .observed_turn_id
                    .map(str::to_owned)
                    .or_else(|| update_mid.as_deref().map(str::to_owned));
                let client_request_id = update_req
                    .as_deref()
                    .map(str::to_owned)
                    .or_else(|| Some(active_ctx.request_id.to_owned()));

                // Coalesce into the contiguous streaming `message_id == None` Assistant entry for
                // this active turn when `update_mid` is also `None`. Different `Some(message_id)`
                // values NEVER merge.
                if update_mid.is_none()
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

                let entry_key = update_mid
                    .as_deref()
                    .map(|mid| {
                        self.alloc_message_entry_key(InteractiveTranscriptRole::Assistant, mid)
                    })
                    .unwrap_or_else(|| self.alloc_entry_key());
                self.insert_committed_entry(
                    self.entries.len(),
                    InteractiveTranscriptRole::Assistant,
                    text,
                    true,
                    entry_key,
                    turn_id,
                    update_mid.as_deref().map(str::to_owned),
                    client_request_id,
                    Some(active_ctx.rpc_id.clone()),
                );
            }
        }
    }

    /// Fold a server `UserMessageChunk` echo onto an existing `User` entry originated by
    /// `reserve_local_prompt`.
    ///
    /// Preserves the clipped submitted Operator prompt text while the accumulated server echo
    /// remains a prefix of (or equal to) it, commits the slot if still uncommitted, attaches
    /// `message_id` (mutating `entry_key` ONLY while uncommitted), and transitions to
    /// server-echoed text if the accumulated echo diverges from or extends past the submitted
    /// prompt.
    fn fold_local_prompt_echo(
        &mut self,
        idx: usize,
        text: &str,
        update_message_id: Option<&str>,
        update_client_request_id: Option<&str>,
        latched_partial: bool,
    ) {
        let was_committed = self.entries[idx].committed;
        let old_content = self.entries[idx].content.clone();
        let old_mid = self.entries[idx].message_id.clone();
        let old_req = self.entries[idx].client_request_id.clone();
        let old_truncated = self.truncated;

        if !was_committed {
            let entry = &mut self.entries[idx];
            let clipped_here = clip_utf8_in_place(&mut entry.content, self.limits.max_entry_bytes);
            if clipped_here || entry.clipped {
                entry.clipped = true;
                self.truncated = true;
            }
            entry.committed = true;
            self.committed_count = self.committed_count.saturating_add(1);
            self.committed_total_bytes = self
                .committed_total_bytes
                .saturating_add(entry.content.len());
            self.committed_metadata_bytes = self
                .committed_metadata_bytes
                .saturating_add(entry.metadata_bytes());
        }

        let mut metadata_updated = false;
        if let Some(mid) = update_message_id
            && self.entries[idx].message_id.is_none()
        {
            let prev_meta = self.entries[idx].metadata_bytes();
            let new_key = (!was_committed)
                .then(|| self.alloc_message_entry_key(InteractiveTranscriptRole::User, mid));
            let entry = &mut self.entries[idx];
            entry.message_id = Some(mid.to_owned());
            if let Some(key) = new_key {
                entry.entry_key = key;
            }
            let next_meta = entry.metadata_bytes();
            self.committed_metadata_bytes = self
                .committed_metadata_bytes
                .saturating_sub(prev_meta)
                .saturating_add(next_meta);
            metadata_updated = true;
        }
        if self.entries[idx].client_request_id.is_none()
            && let Some(req) = update_client_request_id
        {
            let prev_meta = self.entries[idx].metadata_bytes();
            self.entries[idx].client_request_id = Some(req.to_owned());
            let next_meta = self.entries[idx].metadata_bytes();
            self.committed_metadata_bytes = self
                .committed_metadata_bytes
                .saturating_sub(prev_meta)
                .saturating_add(next_meta);
            metadata_updated = true;
        }

        let echo_state = self.entries[idx].echo_state;
        self.entries[idx].local_prompt_echo = false;

        match echo_state {
            Some(LocalPromptEchoState::MatchingPrefix { matched_bytes }) => {
                let remaining = &self.entries[idx].content[matched_bytes..];
                if remaining.starts_with(text) {
                    self.entries[idx].echo_state = Some(LocalPromptEchoState::MatchingPrefix {
                        matched_bytes: matched_bytes + text.len(),
                    });
                } else {
                    let prev_content_len = self.entries[idx].content.len();
                    let cap = matched_bytes
                        .saturating_add(text.len())
                        .min(self.limits.max_entry_bytes);
                    let mut new_content = String::with_capacity(cap);
                    new_content.push_str(&self.entries[idx].content[..matched_bytes]);
                    let remaining_cap = self
                        .limits
                        .max_entry_bytes
                        .saturating_sub(new_content.len());
                    let clipped_now = if text.len() <= remaining_cap {
                        new_content.push_str(text);
                        false
                    } else {
                        let (slice, _) = clip_str_utf8(text, remaining_cap);
                        new_content.push_str(slice);
                        true
                    };
                    let new_len = new_content.len();
                    let entry = &mut self.entries[idx];
                    entry.content = new_content;
                    entry.clipped = clipped_now;
                    entry.echo_state = Some(LocalPromptEchoState::Diverged);
                    self.committed_total_bytes = self
                        .committed_total_bytes
                        .saturating_sub(prev_content_len)
                        .saturating_add(new_len);
                    if clipped_now {
                        self.truncated = true;
                    }
                }
            }
            Some(LocalPromptEchoState::Diverged) | None => {
                let mutated =
                    self.append_to_committed_entry(idx, text, update_client_request_id, None);
                if !mutated && (!was_committed || metadata_updated || latched_partial) {
                    self.bump_revision();
                }
                return;
            }
        }

        let bounds_changed = self.enforce_bounds();
        let visible_changed = !was_committed
            || bounds_changed
            || latched_partial
            || metadata_updated
            || self.truncated != old_truncated
            || self.entries.get(idx).is_some_and(|e| {
                e.content != old_content
                    || e.message_id != old_mid
                    || e.client_request_id != old_req
            });
        if visible_changed {
            self.bump_revision();
        }
    }

    fn project_active_user_echo(
        &mut self,
        active_ctx: NormalizedActivePrompt<'_>,
        text: &str,
        update_mid: Option<&str>,
        update_req: Option<&str>,
        latched_partial: bool,
    ) {
        if let Some(user_idx) = self.find_active_prompt_user_slot(active_ctx.rpc_id) {
            let existing_mid = self.entries[user_idx].message_id.as_deref();
            let can_fold = match (existing_mid, update_mid) {
                (None, None) | (None, Some(_)) | (Some(_), None) => true,
                (Some(a), Some(b)) => a == b,
            };
            if can_fold {
                if self.entries[user_idx].echo_state.is_some() {
                    self.fold_local_prompt_echo(
                        user_idx,
                        text,
                        update_mid,
                        update_req,
                        latched_partial,
                    );
                    return;
                }
                let mut metadata_changed = false;
                if self.entries[user_idx].message_id.is_none()
                    && let Some(mid) = update_mid
                {
                    let prev_meta = self.entries[user_idx].metadata_bytes();
                    self.entries[user_idx].message_id = Some(mid.to_owned());
                    let next_meta = self.entries[user_idx].metadata_bytes();
                    self.committed_metadata_bytes = self
                        .committed_metadata_bytes
                        .saturating_sub(prev_meta)
                        .saturating_add(next_meta);
                    metadata_changed = true;
                }
                let mutated = self.append_to_committed_entry(user_idx, text, update_req, None);
                if !mutated && (metadata_changed || latched_partial) {
                    self.bump_revision();
                }
                return;
            }

            // Distinct `Some(message_id)` on a second User message within the active turn: never
            // merge distinct `Some(message_id)` entries.
            let insert_idx = user_idx + 1;
            let entry_key = update_mid
                .map(|mid| self.alloc_message_entry_key(InteractiveTranscriptRole::User, mid))
                .unwrap_or_else(|| self.alloc_entry_key());
            self.insert_committed_entry(
                insert_idx,
                InteractiveTranscriptRole::User,
                text,
                false,
                entry_key,
                None,
                update_mid.map(str::to_owned),
                update_req
                    .map(str::to_owned)
                    .or_else(|| Some(active_ctx.request_id.to_owned())),
                Some(active_ctx.rpc_id.clone()),
            );
            return;
        }

        // No existing local `User` slot for the active prompt (e.g., empty prompt text or prior
        // eviction): insert a committed `User` entry.
        let insert_idx = self.find_active_turn_start(active_ctx.rpc_id);
        let entry_key = update_mid
            .map(|mid| self.alloc_message_entry_key(InteractiveTranscriptRole::User, mid))
            .unwrap_or_else(|| self.alloc_prompt_entry_key(active_ctx.request_id));
        self.insert_committed_entry(
            insert_idx,
            InteractiveTranscriptRole::User,
            text,
            false,
            entry_key,
            None,
            update_mid.map(str::to_owned),
            update_req
                .map(str::to_owned)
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
        update_mid: Option<&str>,
        latched_partial: bool,
    ) {
        let earlier_rpc = self.entries[user_idx].prompt_rpc_id.clone();

        if role == InteractiveTranscriptRole::User {
            let mid_compatible = self.entries[user_idx].message_id.is_none()
                || self.entries[user_idx].message_id.as_deref() == update_mid
                || (update_mid.is_none()
                    && matches!(
                        self.entries[user_idx].echo_state,
                        Some(LocalPromptEchoState::MatchingPrefix { .. })
                    ));
            if mid_compatible {
                if self.entries[user_idx].echo_state.is_some() {
                    self.fold_local_prompt_echo(
                        user_idx,
                        text,
                        update_mid,
                        Some(req_id),
                        latched_partial,
                    );
                    return;
                }
                let mut metadata_changed = false;
                if self.entries[user_idx].message_id.is_none()
                    && let Some(mid) = update_mid
                {
                    let prev_meta = self.entries[user_idx].metadata_bytes();
                    self.entries[user_idx].message_id = Some(mid.to_owned());
                    let next_meta = self.entries[user_idx].metadata_bytes();
                    self.committed_metadata_bytes = self
                        .committed_metadata_bytes
                        .saturating_sub(prev_meta)
                        .saturating_add(next_meta);
                    metadata_changed = true;
                }
                let mutated = self.append_to_committed_entry(user_idx, text, Some(req_id), None);
                if !mutated && (metadata_changed || latched_partial) {
                    self.bump_revision();
                }
                return;
            }
            let mut insert_idx = user_idx + 1;
            while insert_idx < self.entries.len()
                && self.entries[insert_idx].role == InteractiveTranscriptRole::User
                && self.entries[insert_idx].client_request_id.as_deref() == Some(req_id)
            {
                insert_idx += 1;
            }
            let entry_key = update_mid
                .map(|mid| self.alloc_message_entry_key(InteractiveTranscriptRole::User, mid))
                .unwrap_or_else(|| self.alloc_entry_key());
            self.insert_committed_entry(
                insert_idx,
                InteractiveTranscriptRole::User,
                text,
                false,
                entry_key,
                None,
                update_mid.map(str::to_owned),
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
        if update_mid.is_none()
            && insert_idx > user_idx + 1
            && self.entries[insert_idx - 1].committed
            && self.entries[insert_idx - 1].role == InteractiveTranscriptRole::Assistant
            && self.entries[insert_idx - 1].message_id.is_none()
        {
            let mutated = self.append_to_committed_entry(insert_idx - 1, text, Some(req_id), None);
            if !mutated && latched_partial {
                self.bump_revision();
            }
            return;
        }

        let entry_key = update_mid
            .map(|mid| self.alloc_message_entry_key(InteractiveTranscriptRole::Assistant, mid))
            .unwrap_or_else(|| self.alloc_entry_key());
        self.insert_committed_entry(
            insert_idx,
            InteractiveTranscriptRole::Assistant,
            text,
            false,
            entry_key,
            update_mid.map(str::to_owned),
            update_mid.map(str::to_owned),
            Some(req_id.to_owned()),
            earlier_rpc,
        );
    }

    fn project_strictly_before_index(
        &mut self,
        insert_idx: usize,
        role: InteractiveTranscriptRole,
        text: &str,
        update_mid: Option<&str>,
        update_req: Option<&str>,
        latched_partial: bool,
    ) {
        if insert_idx > 0 {
            let prev_idx = insert_idx - 1;
            let prev = &self.entries[prev_idx];
            if prev.committed && prev.role == role {
                let compatible_request =
                    update_req.is_none() || update_req == prev.client_request_id.as_deref();
                if role == InteractiveTranscriptRole::User
                    && prev.echo_state.is_some()
                    && compatible_request
                    && (prev.message_id.is_none()
                        || prev.message_id.as_deref() == update_mid
                        || (update_mid.is_none()
                            && matches!(
                                prev.echo_state,
                                Some(LocalPromptEchoState::MatchingPrefix { .. })
                            )))
                {
                    self.fold_local_prompt_echo(
                        prev_idx,
                        text,
                        update_mid,
                        update_req,
                        latched_partial,
                    );
                    return;
                }
                if prev.echo_state.is_none()
                    && prev.message_id.is_none()
                    && update_mid.is_none()
                    && compatible_request
                {
                    let mutated = self.append_to_committed_entry(prev_idx, text, update_req, None);
                    if !mutated && latched_partial {
                        self.bump_revision();
                    }
                    return;
                }
            }
        }

        let turn_id = (role == InteractiveTranscriptRole::Assistant)
            .then(|| update_mid.map(str::to_owned))
            .flatten();
        let entry_key = update_mid
            .map(|mid| self.alloc_message_entry_key(role, mid))
            .unwrap_or_else(|| self.alloc_entry_key());
        self.insert_committed_entry(
            insert_idx,
            role,
            text,
            false,
            entry_key,
            turn_id,
            update_mid.map(str::to_owned),
            update_req.map(str::to_owned),
            None,
        );
    }

    fn project_idle_update(
        &mut self,
        role: InteractiveTranscriptRole,
        text: &str,
        update_mid: Option<&str>,
        update_req: Option<&str>,
        unprovable_prompt_order: bool,
        latched_partial: bool,
    ) {
        // When a locally timed-out prompt is still awaiting server settlement and an untagged
        // `UserMessageChunk` arrives before any newer prompt, fold/deduplicate into that timed-out
        // prompt's `User` slot if `message_id` and echo prefix/content match.
        if !unprovable_prompt_order
            && role == InteractiveTranscriptRole::User
            && update_req.is_none()
            && !self.timed_out_unsettled_prompts.is_empty()
            && let Some(user_idx) = self
                .entries
                .iter()
                .rposition(|e| e.committed && e.role == InteractiveTranscriptRole::User)
            && self.entries[user_idx]
                .prompt_rpc_id
                .as_ref()
                .is_some_and(|rpc| self.timed_out_unsettled_prompts.contains(rpc))
            && (self.entries[user_idx].message_id.is_none()
                || update_mid.is_none()
                || self.entries[user_idx].message_id.as_deref() == update_mid)
        {
            let matches_echo = match self.entries[user_idx].echo_state {
                Some(LocalPromptEchoState::MatchingPrefix { matched_bytes }) => {
                    let remaining = &self.entries[user_idx].content[matched_bytes..];
                    remaining.starts_with(text)
                        || (self.entries[user_idx].clipped
                            && (remaining.is_empty() || text.starts_with(remaining)))
                }
                _ => false,
            };
            if matches_echo {
                self.fold_local_prompt_echo(user_idx, text, update_mid, None, latched_partial);
                return;
            }
        }

        self.project_unattributed_update(role, text, update_mid, update_req, latched_partial);
    }

    fn project_unattributed_update(
        &mut self,
        role: InteractiveTranscriptRole,
        text: &str,
        update_mid: Option<&str>,
        update_req: Option<&str>,
        latched_partial: bool,
    ) {
        // Coalesce contiguous pre-bind, idle, or unprovable `message_id == None` chunks ONLY when
        // the tail entry does NOT belong to a previously settled or active prompt turn (so a later
        // update never merges into a prompt turn's message unless matched by `message_id` in
        // Tier 1 or `client_request_id` in Tier 2).
        if update_mid.is_none()
            && let Some(last_idx) = self.entries.len().checked_sub(1)
            && self.entries[last_idx].committed
            && self.entries[last_idx].role == role
            && self.entries[last_idx].message_id.is_none()
            && self.entries[last_idx].prompt_rpc_id.is_none()
            && self.entries[last_idx].client_request_id.as_deref() == update_req
        {
            let mutated = self.append_to_committed_entry(last_idx, text, update_req, None);
            if !mutated && latched_partial {
                self.bump_revision();
            }
            return;
        }

        let turn_id = (role == InteractiveTranscriptRole::Assistant)
            .then(|| update_mid.map(str::to_owned))
            .flatten();
        let entry_key = update_mid
            .map(|mid| self.alloc_message_entry_key(role, mid))
            .unwrap_or_else(|| self.alloc_entry_key());
        self.insert_committed_entry(
            self.entries.len(),
            role,
            text,
            false,
            entry_key,
            turn_id,
            update_mid.map(str::to_owned),
            update_req.map(str::to_owned),
            None,
        );
    }

    fn lookup_committed_by_role_and_message_id(
        &self,
        role: InteractiveTranscriptRole,
        message_id: &str,
        update_req: Option<&str>,
        active: Option<NormalizedActivePrompt<'_>>,
        demonstrably_pre_prompt: bool,
        unprovable_prompt_order: bool,
    ) -> MessageIdLookup {
        let excluded_active_rpc = demonstrably_pre_prompt
            .then(|| active.map(|a| a.rpc_id))
            .flatten();

        if let Some(req) = update_req {
            // 1. Exact `(role, message_id, Some(req))` match.
            if let Some(idx) = self.entries.iter().rposition(|entry| {
                entry.committed
                    && entry.role == role
                    && entry.message_id.as_deref() == Some(message_id)
                    && entry.client_request_id.as_deref() == Some(req)
                    && excluded_active_rpc
                        .is_none_or(|rpc| entry.prompt_rpc_id.as_ref() != Some(rpc))
            }) {
                return MessageIdLookup::Matched(idx);
            }

            // 2. Compatible untagged (`client_request_id == None`) entry for the same `(role,
            //    message_id)` that is not strictly before `req`'s `User` slot and not owned by a
            //    different prompt RPC.
            let req_user_pos = self.entries.iter().rposition(|entry| {
                entry.committed
                    && entry.role == InteractiveTranscriptRole::User
                    && entry.client_request_id.as_deref() == Some(req)
            });
            let active_rpc_for_req = active.filter(|a| a.request_id == req).map(|a| a.rpc_id);
            let mut untagged_matches = self.entries.iter().enumerate().filter(|(idx, entry)| {
                if !entry.committed
                    || entry.role != role
                    || entry.message_id.as_deref() != Some(message_id)
                    || entry.client_request_id.is_some()
                {
                    return false;
                }
                if excluded_active_rpc.is_some_and(|rpc| entry.prompt_rpc_id.as_ref() == Some(rpc))
                {
                    return false;
                }
                if let Some(a_rpc) = active_rpc_for_req
                    && entry.prompt_rpc_id.as_ref().is_some_and(|rpc| rpc != a_rpc)
                {
                    return false;
                }
                if let Some(u_pos) = req_user_pos {
                    if *idx < u_pos {
                        return false;
                    }
                    if *idx > u_pos
                        && self.entries[u_pos + 1..=*idx].iter().any(|between| {
                            between.role == InteractiveTranscriptRole::User
                                && between.client_request_id.as_deref() != Some(req)
                        })
                    {
                        return false;
                    }
                }
                true
            });
            if let Some((first_idx, _)) = untagged_matches.next()
                && untagged_matches.next().is_none()
            {
                return MessageIdLookup::Matched(first_idx);
            }

            return MessageIdLookup::NotFound;
        }

        // Untagged incoming delta (`update_req == None`).
        let candidates: Vec<usize> = self
            .entries
            .iter()
            .enumerate()
            .filter_map(|(idx, entry)| {
                (entry.committed
                    && entry.role == role
                    && entry.message_id.as_deref() == Some(message_id)
                    && excluded_active_rpc
                        .is_none_or(|rpc| entry.prompt_rpc_id.as_ref() != Some(rpc)))
                .then_some(idx)
            })
            .collect();

        match candidates.as_slice() {
            [] => MessageIdLookup::NotFound,
            [only] => MessageIdLookup::Matched(*only),
            _ => {
                if let Some(active_ctx) = active
                    && !demonstrably_pre_prompt
                    && !unprovable_prompt_order
                {
                    let mut active_matches = candidates.iter().copied().filter(|&idx| {
                        let entry = &self.entries[idx];
                        entry.client_request_id.as_deref() == Some(active_ctx.request_id)
                            || entry.prompt_rpc_id.as_ref() == Some(active_ctx.rpc_id)
                    });
                    if let Some(only_active) = active_matches.next()
                        && active_matches.next().is_none()
                    {
                        return MessageIdLookup::Matched(only_active);
                    }
                }
                MessageIdLookup::Ambiguous
            }
        }
    }

    fn find_earlier_prompt_user_entry(
        &self,
        request_id: &str,
        active: Option<NormalizedActivePrompt<'_>>,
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

    fn disambiguate_entry_key(&mut self, base: String) -> String {
        if !self.entries.iter().any(|entry| entry.entry_key == base) {
            return base;
        }
        loop {
            let seq = self.next_entry_seq;
            self.next_entry_seq = self.next_entry_seq.saturating_add(1);
            let candidate = format!("{base}#{seq}");
            if !self
                .entries
                .iter()
                .any(|entry| entry.entry_key == candidate)
            {
                return candidate;
            }
        }
    }

    fn alloc_message_entry_key(
        &mut self,
        role: InteractiveTranscriptRole,
        message_id: &str,
    ) -> String {
        let base = message_entry_key(role, message_id);
        self.disambiguate_entry_key(base)
    }

    fn alloc_prompt_entry_key(&mut self, request_id: &str) -> String {
        let base = format!("prompt:{request_id}");
        self.disambiguate_entry_key(base)
    }

    fn alloc_entry_key(&mut self) -> String {
        loop {
            let seq = self.next_entry_seq;
            self.next_entry_seq = self.next_entry_seq.saturating_add(1);
            let candidate = format!("entry:{seq}");
            if !self
                .entries
                .iter()
                .any(|entry| entry.entry_key == candidate)
            {
                return candidate;
            }
        }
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
        let entry = TranscriptEntryState {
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
            echo_state: None,
            prompt_rpc_id,
            clipped: clipped_now,
        };
        let meta_bytes = entry.metadata_bytes();
        self.entries.insert(insert_idx, entry);
        self.committed_count = self.committed_count.saturating_add(1);
        self.committed_total_bytes = self.committed_total_bytes.saturating_add(len);
        self.committed_metadata_bytes = self.committed_metadata_bytes.saturating_add(meta_bytes);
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
        let prev_meta = entry.metadata_bytes();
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
        let next_meta = entry.metadata_bytes();
        if next_meta != prev_meta {
            self.committed_metadata_bytes = self
                .committed_metadata_bytes
                .saturating_sub(prev_meta)
                .saturating_add(next_meta);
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
        self.committed_metadata_bytes = self
            .committed_metadata_bytes
            .saturating_sub(removed.metadata_bytes());
        true
    }

    /// Enforce `max_entries`, `max_total_bytes`, and `max_total_metadata_bytes` strictly across
    /// committed entries without evicting any uncommitted prompt slot.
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
                    if let Some(LocalPromptEchoState::MatchingPrefix { matched_bytes }) =
                        sole.echo_state
                        && matched_bytes > new_len
                    {
                        sole.echo_state = Some(LocalPromptEchoState::Diverged);
                    }
                    self.truncated = true;
                    changed = true;
                } else {
                    break;
                }
            } else {
                break;
            }
        }
        while self.committed_metadata_bytes > self.limits.max_total_metadata_bytes {
            if self.committed_count > 1 || self.limits.max_total_metadata_bytes == 0 {
                if !self.evict_oldest_committed() {
                    break;
                }
                self.truncated = true;
                changed = true;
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
        debug_assert_eq!(
            self.committed_metadata_bytes,
            self.entries
                .iter()
                .filter(|e| e.committed)
                .map(TranscriptEntryState::metadata_bytes)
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

fn normalize_metadata_id(raw: &str) -> Cow<'_, str> {
    if raw.len() <= MAX_TRANSCRIPT_METADATA_ID_BYTES {
        return Cow::Borrowed(raw);
    }
    let digest = sha256(raw.as_bytes());
    let mut out = String::with_capacity(7 + 64);
    out.push_str("sha256:");
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for byte in digest {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    Cow::Owned(out)
}

/// Zero-dependency FIPS 180-4 SHA-256 digest used strictly to bound oversized transcript metadata
/// identifiers (`message_id`, `turn_id`, `client_request_id`) without prefix collisions.
fn sha256(data: &[u8]) -> [u8; 32] {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];

    fn compress(state: &mut [u32; 8], block: &[u8; 64]) {
        let mut w = [0u32; 64];
        for (i, chunk) in block.as_chunks::<4>().0.iter().enumerate() {
            w[i] = u32::from_be_bytes(*chunk);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        state[0] = state[0].wrapping_add(a);
        state[1] = state[1].wrapping_add(b);
        state[2] = state[2].wrapping_add(c);
        state[3] = state[3].wrapping_add(d);
        state[4] = state[4].wrapping_add(e);
        state[5] = state[5].wrapping_add(f);
        state[6] = state[6].wrapping_add(g);
        state[7] = state[7].wrapping_add(h);
    }

    let mut state: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];

    let (blocks, rem) = data.as_chunks::<64>();
    for block in blocks {
        compress(&mut state, block);
    }

    let mut tail = [0u8; 128];
    tail[..rem.len()].copy_from_slice(rem);
    tail[rem.len()] = 0x80;
    let total_tail_len = if rem.len() < 56 { 64 } else { 128 };
    let bit_len = (data.len() as u64).wrapping_mul(8);
    tail[total_tail_len - 8..total_tail_len].copy_from_slice(&bit_len.to_be_bytes());

    let first_tail: &[u8; 64] = tail[..64].try_into().expect("64-byte block");
    compress(&mut state, first_tail);
    if total_tail_len == 128 {
        let second_tail: &[u8; 64] = tail[64..128].try_into().expect("64-byte block");
        compress(&mut state, second_tail);
    }

    let mut out = [0u8; 32];
    for (i, word) in state.iter().enumerate() {
        out[i * 4..(i + 1) * 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

fn is_visible_text_content_type(content_type: Option<&str>) -> bool {
    match content_type {
        None => true,
        Some(ct) => ct.eq_ignore_ascii_case("text"),
    }
}

fn extract_visible_text(kind: &AcpSessionUpdateKind) -> Option<(InteractiveTranscriptRole, &str)> {
    match kind {
        AcpSessionUpdateKind::UserMessageChunk {
            text: Some(text),
            content_type,
        } if !text.is_empty() && is_visible_text_content_type(content_type.as_deref()) => {
            Some((InteractiveTranscriptRole::User, text.as_str()))
        }
        AcpSessionUpdateKind::AgentMessageChunk {
            text: Some(text),
            content_type,
        } if !text.is_empty() && is_visible_text_content_type(content_type.as_deref()) => {
            Some((InteractiveTranscriptRole::Assistant, text.as_str()))
        }
        // Strictly ignore `AgentThoughtChunk`, `ToolCall`, `ToolCallUpdate`, config/usage/other
        // updates, non-text `content_type` payloads (`"thought"`, `"thinking"`, `"image"`, etc.),
        // and empty `""` / `None` text deltas.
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
    text.shrink_to_fit();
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
        let mut buf = TranscriptBuffer::new(TranscriptLimits::with_content_limits(1, 64, 128));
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
        let mut buf = TranscriptBuffer::new(TranscriptLimits::with_content_limits(16, 5, 64));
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
        let mut buf = TranscriptBuffer::new(TranscriptLimits::with_content_limits(16, 64, 5));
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
        let mut buf_utf8 = TranscriptBuffer::new(TranscriptLimits::with_content_limits(16, 64, 5));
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

    fn jarvis_783_ctx<'a>(rpc_id: &'a RpcId, request_id: &'a str) -> ActivePromptContext<'a> {
        ActivePromptContext {
            rpc_id,
            request_id,
            observed_turn_id: None,
        }
    }

    #[test]
    fn jarvis_783_partial_user_echo_then_cancel() {
        let mut b = TranscriptBuffer::default();
        let rpc = RpcId::Number(1);
        b.reserve_local_prompt(rpc.clone(), "A".into(), "hello world");
        assert!(b.commit_local_prompt(&rpc));
        b.project_live_update(
            &user_chunk(Some("hello"), None, None),
            Some(jarvis_783_ctx(&rpc, "A")),
            false,
            false,
        );
        b.finish_streaming_for_prompt(&rpc);
        let s = b.snapshot(test_binding());
        assert_eq!(s.entries.len(), 1);
        assert_eq!(s.entries[0].content, "hello world");
    }

    #[test]
    fn jarvis_783_split_echo_late_id_after_settlement() {
        let mut b = TranscriptBuffer::default();
        let rpc = RpcId::Number(1);
        b.reserve_local_prompt(rpc.clone(), "A".into(), "hello");
        assert!(b.commit_local_prompt(&rpc));
        b.project_live_update(
            &user_chunk(Some("hel"), None, Some("A")),
            Some(jarvis_783_ctx(&rpc, "A")),
            false,
            false,
        );
        b.finish_streaming_for_prompt(&rpc);
        b.project_live_update(
            &user_chunk(Some("lo"), Some("U"), Some("A")),
            None,
            false,
            false,
        );
        let s = b.snapshot(test_binding());
        assert_eq!(
            s.entries
                .iter()
                .map(|e| e.content.as_str())
                .collect::<Vec<_>>(),
            ["hello"]
        );
    }

    #[test]
    fn jarvis_783_no_cross_request_splice_live() {
        let mut b = TranscriptBuffer::default();
        for (n, request, response) in [(1, "A", "first"), (2, "B", "second")] {
            let rpc = RpcId::Number(n);
            b.reserve_local_prompt(rpc.clone(), request.into(), request);
            assert!(b.commit_local_prompt(&rpc));
            b.project_live_update(
                &agent_chunk(Some(response), Some("M"), Some(request)),
                Some(jarvis_783_ctx(&rpc, request)),
                false,
                false,
            );
            b.finish_streaming_for_prompt(&rpc);
        }
        let s = b.snapshot(test_binding());
        assert_eq!(
            s.entries
                .iter()
                .map(|e| (e.content.as_str(), e.client_request_id.as_deref()))
                .collect::<Vec<_>>(),
            [
                ("A", Some("A")),
                ("first", Some("A")),
                ("B", Some("B")),
                ("second", Some("B"))
            ]
        );
        assert_ne!(s.entries[1].entry_key, s.entries[3].entry_key);
    }

    #[test]
    fn jarvis_783_no_cross_request_splice_load() {
        let mut b = TranscriptBuffer::default();
        b.reset_for_open(SessionOpenKind::Load);
        for (request, response) in [("A", "first"), ("B", "second")] {
            b.project_replayed_update(&user_chunk(Some(request), None, Some(request)));
            b.project_replayed_update(&agent_chunk(Some(response), Some("M"), Some(request)));
        }
        let s = b.snapshot(test_binding());
        assert_eq!(
            s.entries
                .iter()
                .map(|e| (e.content.as_str(), e.client_request_id.as_deref()))
                .collect::<Vec<_>>(),
            [
                ("A", Some("A")),
                ("first", Some("A")),
                ("B", Some("B")),
                ("second", Some("B"))
            ]
        );
        assert_ne!(s.entries[1].entry_key, s.entries[3].entry_key);
    }

    #[test]
    fn jarvis_783_replay_late_tagged_first_reply() {
        let mut b = TranscriptBuffer::default();
        b.reset_for_open(SessionOpenKind::Load);
        b.project_replayed_update(&user_chunk(Some("first?"), None, Some("A")));
        b.project_replayed_update(&user_chunk(Some("second?"), None, Some("B")));
        b.project_replayed_update(&agent_chunk(Some("answer A"), Some("M1"), Some("A")));
        b.project_replayed_update(&agent_chunk(Some("answer B"), Some("M2"), Some("B")));
        let s = b.snapshot(test_binding());
        assert_eq!(
            s.entries
                .iter()
                .map(|e| e.content.as_str())
                .collect::<Vec<_>>(),
            ["first?", "answer A", "second?", "answer B"]
        );
    }

    #[test]
    fn jarvis_783_nontext_content_is_not_visible_prose() {
        let mut b = TranscriptBuffer::default();
        let mut chunk = agent_chunk(Some("non-visible metadata"), None, None);
        if let AcpSessionUpdateKind::AgentMessageChunk {
            ref mut content_type,
            ..
        } = chunk.kind
        {
            *content_type = Some("thought".to_string());
        }
        b.project_replayed_update(&chunk);
        b.project_live_update(&chunk, None, false, false);
        assert!(b.snapshot(test_binding()).entries.is_empty());
    }

    #[test]
    fn jarvis_783_metadata_bytes_are_bounded() {
        let mut b = TranscriptBuffer::default();
        for i in 0..32 {
            let mid = format!("{}-{}", "m".repeat(65536), i);
            b.project_replayed_update(&agent_chunk(Some("x"), Some(&mid), None));
        }
        let s = b.snapshot(test_binding());
        let metadata: usize = s
            .entries
            .iter()
            .map(|e| {
                [
                    &e.entry_key,
                    &e.message_id,
                    &e.turn_id,
                    &e.client_request_id,
                ]
                .iter()
                .map(|x| x.as_ref().map_or(0, String::len))
                .sum::<usize>()
            })
            .sum();
        assert!(
            metadata <= MAX_TRANSCRIPT_TOTAL_BYTES,
            "{} metadata bytes for 32 visible bytes",
            metadata
        );
    }

    #[test]
    fn sha256_vectors_and_oversized_metadata_id_normalization_avoid_prefix_collisions() {
        let hex =
            |bytes: [u8; 32]| -> String { bytes.iter().map(|b| format!("{b:02x}")).collect() };
        assert_eq!(
            hex(sha256(b"")),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            hex(sha256(b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            hex(sha256(
                b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
            )),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );

        let short = "m".repeat(MAX_TRANSCRIPT_METADATA_ID_BYTES);
        assert_eq!(normalize_metadata_id(&short).as_ref(), short);

        let mut b = TranscriptBuffer::default();
        let mut distinct_ids = std::collections::HashSet::new();
        for i in 0..32 {
            let mid = format!("{}-{}", "m".repeat(65536), i);
            let norm = normalize_metadata_id(&mid);
            assert_eq!(norm.len(), 71);
            assert!(norm.starts_with("sha256:"));
            assert!(distinct_ids.insert(norm.into_owned()));
            b.project_replayed_update(&agent_chunk(Some("a"), Some(&mid), None));
            // Second chunk with the same oversized ID must coalesce into the same entry.
            b.project_replayed_update(&agent_chunk(Some("b"), Some(&mid), None));
        }
        let s = b.snapshot(test_binding());
        assert_eq!(s.entries.len(), 32);
        assert!(s.entries.iter().all(|e| e.content == "ab"));
        assert!(!s.truncated);
    }

    #[test]
    fn metadata_budget_fifo_eviction_and_clip_shrinks_heap_capacity() {
        let mut large = "a".repeat(100_000);
        assert!(clip_utf8_in_place(&mut large, 16));
        assert_eq!(large.len(), 16);
        assert!(
            large.capacity() < 1024,
            "expected clipped String capacity to shrink, got {}",
            large.capacity()
        );

        let mut b = TranscriptBuffer::new(TranscriptLimits {
            max_entries: 512,
            max_entry_bytes: 64 * 1024,
            max_total_bytes: 2 * 1024 * 1024,
            max_total_metadata_bytes: 200,
        });
        for i in 0..10 {
            let mid = format!("msg-id-{i:04}");
            b.project_replayed_update(&agent_chunk(Some("x"), Some(&mid), None));
        }
        let s = b.snapshot(test_binding());
        assert!(s.truncated);
        assert!(s.entries.len() < 10);
        let meta: usize = s
            .entries
            .iter()
            .map(|e| {
                [
                    &e.entry_key,
                    &e.message_id,
                    &e.turn_id,
                    &e.client_request_id,
                    &e.created_at,
                ]
                .iter()
                .map(|x| x.as_ref().map_or(0, String::len))
                .sum::<usize>()
            })
            .sum();
        assert!(meta <= 200, "metadata {meta} exceeded budget 200");
        assert_eq!(
            s.entries.last().unwrap().message_id.as_deref(),
            Some("msg-id-0009")
        );
    }

    #[test]
    fn content_type_filter_accepts_only_none_or_text_and_ignores_others_without_revision_bump() {
        let mut b = TranscriptBuffer::default();
        b.reset_for_open(SessionOpenKind::New);

        for bad_type in ["thought", "thinking", "image", "audio", "resource"] {
            let user_bad = AcpSessionUpdate {
                session_id: test_sid(),
                kind: AcpSessionUpdateKind::UserMessageChunk {
                    text: Some("hidden user payload".to_owned()),
                    content_type: Some(bad_type.to_owned()),
                },
                message_id: None,
                client_request_id: None,
            };
            let agent_bad = AcpSessionUpdate {
                session_id: test_sid(),
                kind: AcpSessionUpdateKind::AgentMessageChunk {
                    text: Some("hidden agent payload".to_owned()),
                    content_type: Some(bad_type.to_owned()),
                },
                message_id: None,
                client_request_id: None,
            };
            b.project_replayed_update(&user_bad);
            b.project_replayed_update(&agent_bad);
            b.project_live_update(&user_bad, None, false, false);
            b.project_live_update(&agent_bad, None, false, false);
        }
        let empty = b.snapshot(test_binding());
        assert!(empty.entries.is_empty());
        assert_eq!(empty.revision, 0);

        let user_none_ct = AcpSessionUpdate {
            session_id: test_sid(),
            kind: AcpSessionUpdateKind::UserMessageChunk {
                text: Some("plain user".to_owned()),
                content_type: None,
            },
            message_id: None,
            client_request_id: None,
        };
        let agent_upper_ct = AcpSessionUpdate {
            session_id: test_sid(),
            kind: AcpSessionUpdateKind::AgentMessageChunk {
                text: Some("plain agent".to_owned()),
                content_type: Some("TEXT".to_owned()),
            },
            message_id: None,
            client_request_id: None,
        };
        b.project_live_update(&user_none_ct, None, false, false);
        b.project_replayed_update(&agent_upper_ct);
        let snap = b.snapshot(test_binding());
        assert_eq!(
            snap.entries
                .iter()
                .map(|e| (e.role, e.content.as_str()))
                .collect::<Vec<_>>(),
            [
                (InteractiveTranscriptRole::User, "plain user"),
                (InteractiveTranscriptRole::Assistant, "plain agent"),
            ]
        );
    }

    #[test]
    fn ambiguous_untagged_reused_message_id_latches_partial_and_preserves_request_entries() {
        let mut b = TranscriptBuffer::default();
        b.reset_for_open(SessionOpenKind::New);
        let rpc1 = RpcId::Number(1);
        b.reserve_local_prompt(rpc1.clone(), "A".into(), "A");
        assert!(b.commit_local_prompt(&rpc1));
        b.project_live_update(
            &agent_chunk(Some("first"), Some("M"), Some("A")),
            Some(jarvis_783_ctx(&rpc1, "A")),
            false,
            false,
        );
        b.finish_streaming_for_prompt(&rpc1);

        let rpc2 = RpcId::Number(2);
        b.reserve_local_prompt(rpc2.clone(), "B".into(), "B");
        assert!(b.commit_local_prompt(&rpc2));
        b.project_live_update(
            &agent_chunk(Some("second"), Some("M"), Some("B")),
            Some(jarvis_783_ctx(&rpc2, "B")),
            false,
            false,
        );

        // Unambiguous untagged continuation during active `B` (`!unprovable_prompt_order`)
        // appends cleanly to `B`'s `"M"` entry without touching `A`.
        b.project_live_update(
            &agent_chunk(Some("-more"), Some("M"), None),
            Some(jarvis_783_ctx(&rpc2, "B")),
            false,
            false,
        );
        b.finish_streaming_for_prompt(&rpc2);

        // Ambiguous untagged delta while idle MUST latch `Partial` and MUST NOT splice into `A`
        // or `B`.
        b.project_live_update(
            &agent_chunk(Some("ambig"), Some("M"), None),
            None,
            false,
            false,
        );

        let s = b.snapshot(test_binding());
        assert_eq!(s.availability, InteractiveTranscriptAvailability::Partial);
        assert_eq!(
            s.entries
                .iter()
                .map(|e| (e.content.as_str(), e.client_request_id.as_deref()))
                .collect::<Vec<_>>(),
            [
                ("A", Some("A")),
                ("first", Some("A")),
                ("B", Some("B")),
                ("second-more", Some("B")),
                ("ambig", None),
            ]
        );
        let keys: std::collections::HashSet<&str> = s
            .entries
            .iter()
            .filter_map(|e| e.entry_key.as_deref())
            .collect();
        assert_eq!(keys.len(), 5);
    }

    #[test]
    fn user_echo_split_with_early_id_diverged_echo_unprovable_agent_and_settled_timeout() {
        // 1. Split echo where chunk 1 already carries `Some("U")` and chunk 2 hits Tier 1 with
        //    `Some("U")` preserves `"hello"` without duplicating to `"hellolo"`.
        let mut b = TranscriptBuffer::default();
        let rpc1 = RpcId::Number(1);
        b.reserve_local_prompt(rpc1.clone(), "A".into(), "hello");
        assert!(b.commit_local_prompt(&rpc1));
        b.project_live_update(
            &user_chunk(Some("hel"), Some("U"), Some("A")),
            Some(jarvis_783_ctx(&rpc1, "A")),
            false,
            false,
        );
        b.project_live_update(
            &user_chunk(Some("lo"), Some("U"), Some("A")),
            Some(jarvis_783_ctx(&rpc1, "A")),
            false,
            false,
        );
        b.finish_streaming_for_prompt(&rpc1);
        let s1 = b.snapshot(test_binding());
        assert_eq!(s1.entries.len(), 1);
        assert_eq!(s1.entries[0].content, "hello");
        assert_eq!(s1.entries[0].message_id.as_deref(), Some("U"));
        assert_eq!(s1.entries[0].entry_key.as_deref(), Some("prompt:A"));

        // 2. Diverged echo (`"hello "` then `"universe"` vs submitted `"hello world"`) replaces
        //    with exact accumulated echo `"hello universe"`.
        let rpc2 = RpcId::Number(2);
        b.reserve_local_prompt(rpc2.clone(), "B".into(), "hello world");
        assert!(b.commit_local_prompt(&rpc2));
        b.project_live_update(
            &user_chunk(Some("hello "), None, Some("B")),
            Some(jarvis_783_ctx(&rpc2, "B")),
            false,
            false,
        );
        assert_eq!(b.snapshot(test_binding()).entries[1].content, "hello world");
        b.project_live_update(
            &user_chunk(Some("universe"), None, Some("B")),
            Some(jarvis_783_ctx(&rpc2, "B")),
            false,
            false,
        );
        assert_eq!(
            b.snapshot(test_binding()).entries[1].content,
            "hello universe"
        );
        b.finish_streaming_for_prompt(&rpc2);

        // 3. Unprovable untagged `AgentMessageChunk` must latch `Partial` and stay unattributed
        //    (`client_request_id: None`, `streaming: false`), leaving active prompt uncommitted.
        let rpc3 = RpcId::Number(3);
        b.reserve_local_prompt(rpc3.clone(), "C".into(), "active C");
        b.project_live_update(
            &agent_chunk(Some("unprovable agent"), Some("OV-A"), None),
            Some(jarvis_783_ctx(&rpc3, "C")),
            false,
            true,
        );
        let s3 = b.snapshot(test_binding());
        assert_eq!(s3.availability, InteractiveTranscriptAvailability::Partial);
        let ov = s3.entries.last().unwrap();
        assert_eq!(ov.content, "unprovable agent");
        assert_eq!(ov.client_request_id, None);
        assert!(!ov.streaming);
        assert!(!s3.entries.iter().any(|e| e.content == "active C"));
        b.drop_uncommitted_prompt(&rpc3);

        // 4. Locally timed-out prompt folds split untagged echoes while unsettled, then stops
        //    folding once `mark_prompt_server_settled` runs.
        let mut tbuf = TranscriptBuffer::default();
        let rpc4 = RpcId::Number(4);
        tbuf.reserve_local_prompt(rpc4.clone(), "T".into(), "split question");
        assert!(tbuf.commit_local_prompt(&rpc4));
        tbuf.mark_prompt_locally_timed_out(&rpc4);
        tbuf.project_live_update(&user_chunk(Some("split "), None, None), None, false, false);
        tbuf.project_live_update(
            &user_chunk(Some("question"), Some("U-T"), None),
            None,
            false,
            false,
        );
        tbuf.mark_prompt_server_settled(&rpc4);
        // After server settlement, another untagged user chunk is projected separately.
        tbuf.project_live_update(
            &user_chunk(Some("split question"), None, None),
            None,
            false,
            false,
        );
        let st = tbuf.snapshot(test_binding());
        assert_eq!(st.entries.len(), 2);
        assert_eq!(st.entries[0].content, "split question");
        assert_eq!(st.entries[0].message_id.as_deref(), Some("U-T"));
        assert_eq!(st.entries[1].content, "split question");
        assert_eq!(st.entries[1].client_request_id, None);
    }
}
