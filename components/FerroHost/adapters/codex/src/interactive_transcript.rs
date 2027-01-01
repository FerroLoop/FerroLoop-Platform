//! Bounded, user-visible projection of exact-thread app-server history and events.

use std::collections::{HashMap, HashSet, VecDeque};

use chrono::{DateTime, SecondsFormat};
use ferrohost_contracts::AdapterIdentityBinding;
use ferrohost_contracts::interactive::{
    InteractiveTranscriptAvailability, InteractiveTranscriptEntry, InteractiveTranscriptRole,
    InteractiveTranscriptSnapshot,
};
use serde_json::Value;
use sha2::{Digest, Sha256};

const MAX_ENTRIES: usize = 256;
const MAX_SUPPRESSED_ITEMS: usize = 256;
const MAX_ITEM_EVIDENCE: usize = 4096;
const MAX_ENTRY_BYTES: usize = 16 * 1024;
const MAX_TEXT_BYTES: usize = 512 * 1024;
const MAX_HISTORY_TURNS: usize = 8 * 32;
const MAX_ID_BYTES: usize = 256;

/// Coverage of a correlated, oldest-first batch of paginated thread history.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum HistoryCoverage {
    Complete,
    Limited,
    Incomplete,
    #[default]
    Unavailable,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TranscriptAvailability {
    Available,
    Partial,
    Unavailable,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TranscriptCoverageReason {
    HistoryUnavailable,
    HistoryLimited,
    HistoryIncomplete,
    StreamGap,
    MalformedItem,
    UnverifiedOperator,
    UnverifiedVisibility,
    RetentionLimit,
}

impl TranscriptCoverageReason {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::HistoryUnavailable => "history_unavailable",
            Self::HistoryLimited => "history_limited",
            Self::HistoryIncomplete => "history_incomplete",
            Self::StreamGap => "stream_gap",
            Self::MalformedItem => "malformed_item",
            Self::UnverifiedOperator => "unverified_operator",
            Self::UnverifiedVisibility => "unverified_visibility",
            Self::RetentionLimit => "retention_limit",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TranscriptRole {
    User,
    Assistant,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CodexTranscriptEntry {
    pub role: TranscriptRole,
    pub content: String,
    pub streaming: bool,
    /// Opaque within the exact session binding.
    pub entry_key: String,
    pub turn_id: String,
    pub message_id: Option<String>,
    pub client_request_id: Option<String>,
    pub created_at: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CodexTranscriptSnapshot {
    pub binding: AdapterIdentityBinding,
    pub availability: TranscriptAvailability,
    pub coverage_reason: Option<TranscriptCoverageReason>,
    pub entries: Vec<CodexTranscriptEntry>,
    pub truncated: bool,
    pub revision: u64,
}

impl From<CodexTranscriptSnapshot> for InteractiveTranscriptSnapshot {
    fn from(snapshot: CodexTranscriptSnapshot) -> Self {
        let availability = match snapshot.availability {
            TranscriptAvailability::Available => InteractiveTranscriptAvailability::Available,
            TranscriptAvailability::Partial => InteractiveTranscriptAvailability::Partial,
            TranscriptAvailability::Unavailable => InteractiveTranscriptAvailability::Unavailable,
        };
        let unavailable_reason = (availability == InteractiveTranscriptAvailability::Unavailable)
            .then(|| {
                snapshot
                    .coverage_reason
                    .map_or("source_not_available", TranscriptCoverageReason::as_str)
                    .to_owned()
            });
        let entries = snapshot
            .entries
            .into_iter()
            .map(|entry| InteractiveTranscriptEntry {
                role: match entry.role {
                    TranscriptRole::User => InteractiveTranscriptRole::User,
                    TranscriptRole::Assistant => InteractiveTranscriptRole::Assistant,
                },
                content: entry.content,
                streaming: entry.streaming,
                entry_key: Some(entry.entry_key),
                turn_id: Some(entry.turn_id),
                message_id: entry.message_id,
                client_request_id: entry.client_request_id,
                created_at: entry.created_at,
            })
            .collect();

        Self {
            availability,
            binding: Some(snapshot.binding),
            unavailable_reason,
            entries,
            truncated: snapshot.truncated,
            revision: snapshot.revision,
        }
    }
}

pub struct CodexTranscriptProjection {
    binding: AdapterIdentityBinding,
    epoch: u64,
    revision: u64,
    projection: Projection,
    suppression: Suppression,
    operator_delivery_uncertain: bool,
}

impl CodexTranscriptProjection {
    pub fn new(binding: AdapterIdentityBinding, epoch: u64) -> Option<Self> {
        bounded_id(binding.vendor_session_id.as_deref()?)?;
        Some(Self {
            binding,
            epoch,
            revision: 0,
            projection: Projection::default(),
            suppression: Suppression::default(),
            operator_delivery_uncertain: false,
        })
    }

    /// A new subscription may replay item starts. Discard the old provisional prefix first.
    #[cfg(test)]
    fn begin_epoch(&mut self, epoch: u64) {
        if epoch > self.epoch {
            self.mark_stream_gap();
            self.epoch = epoch;
        }
    }

    pub fn mark_gap(&mut self, binding: &AdapterIdentityBinding, epoch: u64) {
        if self.epoch == epoch && &self.binding == binding {
            self.mark_stream_gap();
        }
    }

    fn mark_stream_gap(&mut self) {
        if self.suppression.exhausted {
            return;
        }
        let issue_changed = self.projection.issue != Some(TranscriptCoverageReason::StreamGap);
        self.projection.issue = Some(TranscriptCoverageReason::StreamGap);
        let removed = self.projection.window.discard_provisional();
        self.bump_revision(issue_changed || removed);
    }

    /// Keep a bounded local display copy while the exact RPC receipt is outstanding.
    pub fn prepare_operator(
        &mut self,
        request_id: &str,
        text: &str,
        digest: [u8; 32],
        session_nonce: &[u8; 16],
    ) -> String {
        let mut correlation = Sha256::new();
        correlation.update(b"codex-transcript-operator:");
        correlation.update(session_nonce);
        correlation.update(request_id.as_bytes());
        let client_id = format!("{:x}", correlation.finalize());
        let prefix = bounded_prefix(text, MAX_ENTRY_BYTES);
        self.projection.pending_operator = Some(PendingOperator {
            request_id: request_id.to_owned(),
            content: prefix.to_owned(),
            capped: prefix.len() < text.len(),
            echo: OperatorEcho {
                client_id: client_id.clone(),
                digest,
                item: None,
            },
        });
        self.bump_revision(true);
        client_id
    }

    /// Only the driver may authenticate a local submit via the exact turn/start receipt.
    pub fn confirm_operator(&mut self, turn_id: &str) {
        let Some(mut pending) = self.projection.pending_operator.take() else {
            return;
        };
        if let Some(item) = pending.echo.item.as_ref()
            && item.turn_id != turn_id
        {
            self.suppression.withhold(item.as_ref());
            pending.echo.item = None;
            self.projection
                .note(TranscriptCoverageReason::UnverifiedOperator);
        }
        self.projection
            .window
            .insert_operator(pending.into_entry(turn_id));
        self.bump_revision(true);
    }

    pub fn discard_operator(&mut self, delivery_uncertain: bool) {
        let Some(pending) = self.projection.pending_operator.take() else {
            return;
        };
        // Same-thread history cannot resolve uncertain delivery of a local request.
        self.operator_delivery_uncertain |= delivery_uncertain;
        if let Some(item) = pending.echo.item {
            self.suppression.withhold(item.as_ref());
            self.projection
                .note(TranscriptCoverageReason::UnverifiedOperator);
        }
        self.bump_revision(true);
    }

    /// Apply history after the driver correlates each response to an exact-thread request.
    /// Feed live notifications buffered during the read after applying this batch.
    pub fn apply_history(
        &mut self,
        binding: &AdapterIdentityBinding,
        epoch: u64,
        turns: &[Value],
        coverage: HistoryCoverage,
    ) {
        if self.suppression.exhausted || self.epoch != epoch || &self.binding != binding {
            return;
        }
        let turns_truncated = turns.len() > MAX_HISTORY_TURNS;
        let turns = &turns[turns.len().saturating_sub(MAX_HISTORY_TURNS)..];
        if turns.iter().any(|turn| {
            turn.get("threadId")
                .is_some_and(|id| id.as_str() != self.binding.vendor_session_id.as_deref())
        }) {
            self.mark_stream_gap();
            return;
        }
        if coverage == HistoryCoverage::Unavailable {
            let issue_changed = self.projection.history != coverage;
            self.projection.history = coverage;
            let removed = self.projection.window.discard_provisional();
            self.bump_revision(issue_changed || removed);
            return;
        }

        let mut rebuilt = Projection {
            history: coverage,
            window: Window {
                truncated: turns_truncated,
                ..Window::default()
            },
            ..Projection::default()
        };
        let duplicate_turns = duplicate_ids(turns);
        for turn in turns {
            if let Some(turn_id) = turn["id"].as_str().and_then(bounded_id) {
                if let Some(local) = self.projection.window.operator(turn_id)
                    && rebuilt.window.operator(turn_id).is_none()
                {
                    rebuilt.window.insert_operator(local.clone());
                }
                if duplicate_turns.contains(turn_id) {
                    if let Some(items) = turn["items"].as_array() {
                        for item in items {
                            if let Some(item_id) = item["id"].as_str().and_then(bounded_id) {
                                self.suppression.withhold(ItemRef { turn_id, item_id });
                            }
                        }
                    }
                    rebuilt.note(TranscriptCoverageReason::MalformedItem);
                    continue;
                }
            }
            rebuilt.apply_turn(
                self.binding.vendor_session_id.as_deref(),
                turn,
                &mut self.suppression,
            );
        }
        if rebuilt
            .window
            .keep_authoritative_entries(&self.projection.window)
        {
            rebuilt.note(TranscriptCoverageReason::MalformedItem);
        }
        let pending_operator = self.projection.pending_operator.take();
        let changed = self.suppression.exhausted || self.projection != rebuilt;
        rebuilt.pending_operator = pending_operator;
        self.projection = rebuilt;
        self.bump_revision(changed);
    }

    /// Only the item lifecycle and public assistant delta feed this projection.
    pub fn apply_event(&mut self, epoch: u64, method: &str, params: &Value) {
        if self.suppression.exhausted
            || self.epoch != epoch
            || !matches!(
                method,
                "item/started" | "item/completed" | "item/agentMessage/delta"
            )
        {
            return;
        }
        match params["threadId"].as_str().and_then(bounded_id) {
            Some(thread) if Some(thread) == self.binding.vendor_session_id.as_deref() => {}
            Some(_) => return,
            None => {
                self.mark_stream_gap();
                return;
            }
        }
        let Some(turn_id) = params["turnId"].as_str().and_then(bounded_id) else {
            self.mark_stream_gap();
            return;
        };
        let thread_id = params["threadId"].as_str();
        let changed = match method {
            "item/agentMessage/delta" => {
                self.projection
                    .apply_delta(turn_id, params, &mut self.suppression)
            }
            "item/started" => self.projection.apply_item(
                thread_id,
                turn_id,
                &params["item"],
                ItemStage::Started,
                &mut self.suppression,
            ),
            _ => self.projection.apply_item(
                thread_id,
                turn_id,
                &params["item"],
                ItemStage::Completed,
                &mut self.suppression,
            ),
        };
        self.bump_revision(changed);
    }

    pub fn snapshot(&self) -> CodexTranscriptSnapshot {
        if self.suppression.exhausted {
            return CodexTranscriptSnapshot {
                binding: self.binding.clone(),
                availability: TranscriptAvailability::Unavailable,
                coverage_reason: Some(TranscriptCoverageReason::UnverifiedVisibility),
                entries: Vec::new(),
                truncated: true,
                revision: self.revision,
            };
        }
        let entries: Vec<_> = self
            .projection
            .window
            .entries
            .iter()
            .filter(|entry| !entry.row.content.is_empty())
            .map(|entry| entry.row.clone())
            .collect();
        let truncated =
            self.projection.window.truncated || self.projection.history == HistoryCoverage::Limited;
        let withheld_reason = (!self.suppression.keys.is_empty())
            .then_some(TranscriptCoverageReason::UnverifiedVisibility);
        let coverage_reason = self
            .projection
            .issue
            .or_else(|| {
                (self.projection.pending_operator.is_some() || self.operator_delivery_uncertain)
                    .then_some(TranscriptCoverageReason::UnverifiedOperator)
            })
            .or(withheld_reason)
            .or_else(|| match self.projection.history {
                HistoryCoverage::Complete => {
                    truncated.then_some(TranscriptCoverageReason::RetentionLimit)
                }
                HistoryCoverage::Limited => Some(TranscriptCoverageReason::HistoryLimited),
                HistoryCoverage::Incomplete => Some(TranscriptCoverageReason::HistoryIncomplete),
                HistoryCoverage::Unavailable => Some(TranscriptCoverageReason::HistoryUnavailable),
            });
        let availability = match (coverage_reason, self.projection.history, entries.is_empty()) {
            (None, _, _) => TranscriptAvailability::Available,
            (_, HistoryCoverage::Unavailable, true) => TranscriptAvailability::Unavailable,
            _ => TranscriptAvailability::Partial,
        };
        CodexTranscriptSnapshot {
            binding: self.binding.clone(),
            availability,
            coverage_reason,
            entries,
            truncated,
            revision: self.revision,
        }
    }

    fn bump_revision(&mut self, changed: bool) {
        if changed {
            self.revision = self.revision.saturating_add(1);
        }
    }
}

#[derive(Default, PartialEq, Eq)]
struct Projection {
    history: HistoryCoverage,
    issue: Option<TranscriptCoverageReason>,
    window: Window,
    pending_operator: Option<PendingOperator>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ItemStage {
    Started,
    InProgressReplay,
    Completed,
}

impl Projection {
    fn apply_turn(&mut self, thread_id: Option<&str>, turn: &Value, suppression: &mut Suppression) {
        let (Some(turn_id), Some(items), Some(status)) = (
            turn["id"].as_str().and_then(bounded_id),
            turn["items"].as_array(),
            turn["status"].as_str(),
        ) else {
            self.note(TranscriptCoverageReason::MalformedItem);
            return;
        };
        if turn["itemsView"].as_str() != Some("full")
            || !matches!(
                status,
                "inProgress" | "completed" | "interrupted" | "failed"
            )
        {
            self.note(TranscriptCoverageReason::HistoryIncomplete);
            return;
        }
        let duplicate_items = duplicate_ids(items);
        for item in items {
            if let Some(item_id) = item["id"].as_str().and_then(bounded_id)
                && duplicate_items.contains(item_id)
            {
                suppression.withhold(ItemRef { turn_id, item_id });
                self.note(TranscriptCoverageReason::MalformedItem);
                continue;
            }
            let stage = if status == "inProgress"
                && !item["completedAtMs"].as_i64().is_some_and(|ms| ms > 0)
            {
                ItemStage::InProgressReplay
            } else {
                ItemStage::Completed
            };
            self.apply_item(thread_id, turn_id, item, stage, suppression);
        }
    }

    fn apply_item(
        &mut self,
        thread_id: Option<&str>,
        turn_id: &str,
        item: &Value,
        stage: ItemStage,
        suppression: &mut Suppression,
    ) -> bool {
        if suppression.exhausted {
            return false;
        }
        if item
            .get("threadId")
            .is_some_and(|id| id.as_str() != thread_id)
            || item
                .get("turnId")
                .is_some_and(|id| id.as_str() != Some(turn_id))
        {
            return self.note(TranscriptCoverageReason::MalformedItem);
        }
        let Some(item_id) = item["id"].as_str().and_then(bounded_id) else {
            return self.note(TranscriptCoverageReason::MalformedItem);
        };
        let reference = ItemRef { turn_id, item_id };
        let kind = item["type"].as_str();
        let evidence = match kind {
            Some("agentMessage") => ItemKind::Assistant,
            Some("userMessage") => ItemKind::User,
            _ => ItemKind::NonTranscript,
        };
        if let Some(changed) = self.withhold_conflict(reference, evidence, suppression) {
            return changed;
        }
        match evidence {
            ItemKind::Assistant => self.apply_agent(reference, item, stage, suppression),
            ItemKind::User => self.apply_user(reference, item, suppression),
            ItemKind::NonTranscript if is_non_transcript_item(kind) => false,
            ItemKind::NonTranscript => self.note(TranscriptCoverageReason::UnverifiedVisibility),
        }
    }

    fn apply_agent(
        &mut self,
        reference: ItemRef<'_>,
        item: &Value,
        stage: ItemStage,
        suppression: &mut Suppression,
    ) -> bool {
        let public_phase = item["phase"].is_null()
            || matches!(
                item["phase"].as_str(),
                Some("commentary" | "partial_answer" | "final_answer")
            );
        // A moderation object can override or withhold the stored raw text. This projection
        // does not interpret display overrides or expose their metadata.
        if !public_phase || !item["moderation"].is_null() {
            suppression.withhold(reference);
            if suppression.exhausted {
                self.window = Window::default();
            } else {
                self.window.remove_item(reference);
            }
            self.note(TranscriptCoverageReason::UnverifiedVisibility);
            return true;
        }
        let Some(text) = item["text"].as_str() else {
            return self.note(TranscriptCoverageReason::MalformedItem);
        };
        let entry = reference.entry(text, stage, timestamp(item));
        match self.window.upsert(entry) {
            Ok(changed) => changed,
            Err(()) => self.note(TranscriptCoverageReason::MalformedItem),
        }
    }

    fn withhold_conflict(
        &mut self,
        reference: ItemRef<'_>,
        kind: ItemKind,
        suppression: &mut Suppression,
    ) -> Option<bool> {
        let reason = suppression.observe(reference, kind)?;
        // Native item identities never name the locally attested Operator row.
        let removed = self.window.remove_item(reference);
        Some(self.note(reason) || removed || suppression.exhausted)
    }

    fn apply_user(
        &mut self,
        reference: ItemRef<'_>,
        item: &Value,
        suppression: &mut Suppression,
    ) -> bool {
        let accepted = self
            .window
            .operator_mut(reference.turn_id)
            .and_then(|entry| entry.operator_echo.as_mut());
        let pending = self.pending_operator.as_mut().map(|p| &mut p.echo);
        for echo in accepted.into_iter().chain(pending) {
            if echo.matches(reference, item) {
                if echo.item.is_some() {
                    return false;
                }
                echo.item = Some(reference.to_owned());
                return true;
            }
        }

        let changed = suppression.withhold(reference);
        self.note(TranscriptCoverageReason::UnverifiedOperator) || changed
    }

    fn apply_delta(
        &mut self,
        turn_id: &str,
        params: &Value,
        suppression: &mut Suppression,
    ) -> bool {
        let (Some(item_id), Some(delta)) = (
            params["itemId"].as_str().and_then(bounded_id),
            params["delta"].as_str(),
        ) else {
            return self.note(TranscriptCoverageReason::MalformedItem);
        };
        let reference = ItemRef { turn_id, item_id };
        if let Some(changed) = self.withhold_conflict(reference, ItemKind::Assistant, suppression) {
            return changed;
        }
        match self.window.append_delta(reference, delta) {
            Some(changed) => changed,
            None => {
                let removed = self.window.discard_provisional();
                self.note(TranscriptCoverageReason::StreamGap) || removed
            }
        }
    }

    fn note(&mut self, reason: TranscriptCoverageReason) -> bool {
        if self.issue.is_some() {
            return false;
        }
        self.issue = Some(reason);
        true
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ItemKind {
    Assistant,
    User,
    NonTranscript,
}

/// Item kinds and withholding decisions survive replay and display eviction.
#[derive(Default)]
struct Suppression {
    kinds: HashMap<[u8; 32], ItemKind>,
    keys: HashSet<[u8; 32]>,
    exhausted: bool,
}

impl Suppression {
    fn observe(&mut self, item: ItemRef<'_>, kind: ItemKind) -> Option<TranscriptCoverageReason> {
        let key = item.digest();
        if self.keys.contains(&key) {
            return Some(TranscriptCoverageReason::UnverifiedVisibility);
        }
        match self.kinds.get(&key) {
            Some(&previous) if previous == kind => {}
            Some(_) => {
                self.withhold_key(key);
                return Some(TranscriptCoverageReason::MalformedItem);
            }
            None if self.kinds.len() == MAX_ITEM_EVIDENCE => {
                self.exhaust();
                return Some(TranscriptCoverageReason::UnverifiedVisibility);
            }
            None => {
                self.kinds.insert(key, kind);
            }
        }
        None
    }

    fn withhold(&mut self, item: ItemRef<'_>) -> bool {
        self.withhold_key(item.digest())
    }

    fn withhold_key(&mut self, key: [u8; 32]) -> bool {
        if self.exhausted || self.keys.contains(&key) {
            return false;
        }
        if self.keys.len() == MAX_SUPPRESSED_ITEMS {
            self.exhaust();
        } else {
            self.keys.insert(key);
        }
        true
    }

    fn exhaust(&mut self) {
        // Once an identity cannot be remembered, no later replay is safe to publish.
        self.keys.clear();
        self.kinds.clear();
        self.exhausted = true;
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct ItemRef<'a> {
    turn_id: &'a str,
    item_id: &'a str,
}

impl ItemRef<'_> {
    fn identity(self) -> String {
        format!("{}:{}{}", self.turn_id.len(), self.turn_id, self.item_id)
    }

    fn digest(self) -> [u8; 32] {
        let mut digest = Sha256::new();
        digest.update(self.turn_id.len().to_be_bytes());
        digest.update(self.turn_id.as_bytes());
        digest.update(self.item_id.as_bytes());
        digest.finalize().into()
    }

    fn key(self) -> String {
        // Server-backed rows only project assistant text. Local user rows use a distinct key.
        format!("assistant:{}", self.identity())
    }

    fn to_owned(self) -> NativeItemId {
        NativeItemId {
            turn_id: self.turn_id.to_owned(),
            item_id: self.item_id.to_owned(),
        }
    }

    fn matches(self, entry: &CodexTranscriptEntry) -> bool {
        entry.turn_id == self.turn_id && entry.message_id.as_deref() == Some(self.item_id)
    }

    fn entry(self, text: &str, stage: ItemStage, created_at: Option<String>) -> RetainedEntry {
        let content = bounded_prefix(text, MAX_ENTRY_BYTES);
        RetainedEntry {
            capped: content.len() < text.len(),
            accepts_deltas: stage == ItemStage::Started,
            final_digest: (stage == ItemStage::Completed).then(|| Sha256::digest(text).into()),
            operator_echo: None,
            row: CodexTranscriptEntry {
                role: TranscriptRole::Assistant,
                content: content.to_owned(),
                streaming: stage != ItemStage::Completed,
                entry_key: self.key(),
                turn_id: self.turn_id.to_owned(),
                message_id: Some(self.item_id.to_owned()),
                client_request_id: None,
                created_at,
            },
        }
    }
}

#[derive(Clone, PartialEq, Eq)]
struct NativeItemId {
    turn_id: String,
    item_id: String,
}

impl NativeItemId {
    fn as_ref(&self) -> ItemRef<'_> {
        ItemRef {
            turn_id: &self.turn_id,
            item_id: &self.item_id,
        }
    }
}

#[derive(Clone, PartialEq, Eq)]
struct OperatorEcho {
    client_id: String,
    digest: [u8; 32],
    item: Option<NativeItemId>,
}

impl OperatorEcho {
    fn matches(&self, reference: ItemRef<'_>, item: &Value) -> bool {
        if item["clientId"].as_str() != Some(self.client_id.as_str())
            || self
                .item
                .as_ref()
                .is_some_and(|seen| seen.as_ref() != reference)
        {
            return false;
        }
        let Some([part]) = item["content"].as_array().map(Vec::as_slice) else {
            return false;
        };
        part["type"].as_str() == Some("text")
            && part["text"].as_str().is_some_and(|text| {
                let digest: [u8; 32] = Sha256::digest(text).into();
                digest == self.digest
            })
    }
}

#[derive(PartialEq, Eq)]
struct PendingOperator {
    request_id: String,
    content: String,
    capped: bool,
    echo: OperatorEcho,
}

impl PendingOperator {
    fn into_entry(self, turn_id: &str) -> RetainedEntry {
        RetainedEntry {
            row: CodexTranscriptEntry {
                role: TranscriptRole::User,
                content: self.content,
                streaming: false,
                entry_key: format!("operator:{}", self.echo.client_id),
                turn_id: turn_id.to_owned(),
                message_id: None,
                client_request_id: Some(self.request_id),
                created_at: None,
            },
            accepts_deltas: false,
            capped: self.capped,
            final_digest: Some(self.echo.digest),
            operator_echo: Some(self.echo),
        }
    }
}

#[derive(Clone, PartialEq, Eq)]
struct RetainedEntry {
    row: CodexTranscriptEntry,
    accepts_deltas: bool,
    capped: bool,
    final_digest: Option<[u8; 32]>,
    operator_echo: Option<OperatorEcho>,
}

#[derive(Default, PartialEq, Eq)]
struct Window {
    entries: VecDeque<RetainedEntry>,
    bytes: usize,
    truncated: bool,
}

impl Window {
    fn operator(&self, turn_id: &str) -> Option<&RetainedEntry> {
        self.entries
            .iter()
            .find(|entry| entry.row.turn_id == turn_id && entry.operator_echo.is_some())
    }

    fn operator_mut(&mut self, turn_id: &str) -> Option<&mut RetainedEntry> {
        self.entries
            .iter_mut()
            .find(|entry| entry.row.turn_id == turn_id && entry.operator_echo.is_some())
    }

    fn insert_operator(&mut self, entry: RetainedEntry) {
        let index = self
            .entries
            .iter()
            .position(|row| row.row.turn_id == entry.row.turn_id)
            .unwrap_or(self.entries.len());
        self.bytes += entry.row.content.len();
        self.truncated |= entry.capped;
        self.entries.insert(index, entry);
        self.enforce_limits();
    }

    fn upsert(&mut self, entry: RetainedEntry) -> Result<bool, ()> {
        if let Some(existing) = self
            .entries
            .iter_mut()
            .find(|row| row.row.entry_key == entry.row.entry_key)
        {
            if !existing.row.streaming {
                return if entry.row.streaming || existing.final_digest == entry.final_digest {
                    Ok(false)
                } else {
                    Err(())
                };
            }
            if *existing == entry || (entry.row.streaming && existing.accepts_deltas) {
                return Ok(false);
            }
            self.bytes -= existing.row.content.len();
            self.bytes += entry.row.content.len();
            self.truncated |= entry.capped;
            *existing = entry;
        } else {
            self.bytes += entry.row.content.len();
            self.truncated |= entry.capped;
            self.entries.push_back(entry);
        }
        self.enforce_limits();
        Ok(true)
    }

    fn append_delta(&mut self, reference: ItemRef<'_>, delta: &str) -> Option<bool> {
        let key = reference.key();
        let entry = self
            .entries
            .iter_mut()
            .find(|entry| entry.row.entry_key == key)?;
        if !entry.row.streaming {
            return Some(false);
        }
        if !entry.accepts_deltas {
            return None;
        }
        if entry.capped || delta.is_empty() {
            return Some(false);
        }
        let added = bounded_prefix(delta, MAX_ENTRY_BYTES - entry.row.content.len());
        entry.capped = added.len() < delta.len();
        entry.row.content.push_str(added);
        self.bytes += added.len();
        self.truncated |= entry.capped;
        let changed = !added.is_empty() || entry.capped;
        self.enforce_limits();
        Some(changed)
    }

    fn keep_authoritative_entries(&mut self, previous: &Self) -> bool {
        let mut conflict = false;
        for entry in &mut self.entries {
            if entry.operator_echo.is_none()
                && let Some(previous) = previous
                    .entries
                    .iter()
                    .find(|old| old.row.entry_key == entry.row.entry_key && !old.row.streaming)
            {
                conflict |= !entry.row.streaming && entry.final_digest != previous.final_digest;
                self.bytes -= entry.row.content.len();
                self.bytes += previous.row.content.len();
                self.truncated |= previous.capped;
                *entry = previous.clone();
            }
        }
        self.enforce_limits();
        conflict
    }

    fn discard_provisional(&mut self) -> bool {
        self.retain(|entry| !entry.row.streaming)
    }

    fn remove_item(&mut self, reference: ItemRef<'_>) -> bool {
        self.retain(|entry| !reference.matches(&entry.row))
    }

    fn retain(&mut self, predicate: impl Fn(&RetainedEntry) -> bool) -> bool {
        let before = self.entries.len();
        self.entries.retain(|entry| {
            if predicate(entry) {
                true
            } else {
                self.bytes -= entry.row.content.len();
                false
            }
        });
        self.entries.len() != before
    }

    fn enforce_limits(&mut self) {
        while self.entries.len() > MAX_ENTRIES || self.bytes > MAX_TEXT_BYTES {
            let oldest = self
                .entries
                .pop_front()
                .expect("a nonempty window exceeds limits");
            self.bytes -= oldest.row.content.len();
            self.truncated = true;
        }
    }
}

fn duplicate_ids(rows: &[Value]) -> HashSet<&str> {
    let mut seen = HashSet::new();
    rows.iter()
        .filter_map(|row| row["id"].as_str().and_then(bounded_id))
        .filter(|id| !seen.insert(*id))
        .collect()
}

fn bounded_prefix(text: &str, max: usize) -> &str {
    &text[..text.floor_char_boundary(max)]
}

fn bounded_id(id: &str) -> Option<&str> {
    (!id.trim().is_empty() && id.len() <= MAX_ID_BYTES && !id.chars().any(char::is_control))
        .then_some(id)
}

fn timestamp(item: &Value) -> Option<String> {
    DateTime::from_timestamp_millis(item["startedAtMs"].as_i64()?)
        .map(|time| time.to_rfc3339_opts(SecondsFormat::Millis, true))
}

fn is_non_transcript_item(kind: Option<&str>) -> bool {
    matches!(
        kind,
        Some(
            "reasoning"
                | "plan"
                | "hookPrompt"
                | "functionCallOutput"
                | "commandExecution"
                | "fileChange"
                | "mcpToolCall"
                | "dynamicToolCall"
                | "collabAgentToolCall"
                | "subAgentActivity"
                | "webSearch"
                | "imageView"
                | "imageGeneration"
                | "enteredReviewMode"
                | "exitedReviewMode"
                | "contextCompaction"
        )
    )
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn binding(thread: &str) -> AdapterIdentityBinding {
        AdapterIdentityBinding::new("operator", 1, "seat", None).with_vendor_session_id(thread)
    }

    fn new() -> CodexTranscriptProjection {
        CodexTranscriptProjection::new(binding("thread-1"), 1).unwrap()
    }

    fn turn(id: &str, items: Vec<Value>) -> Value {
        json!({"id": id, "status":"completed", "itemsView":"full", "items":items})
    }

    fn agent(id: &str, text: &str) -> Value {
        json!({"id":id, "type":"agentMessage", "text":text})
    }

    fn user(id: &str, content: Value) -> Value {
        json!({"id":id, "type":"userMessage", "clientId":"unverified-client", "content":content})
    }

    fn event(projection: &mut CodexTranscriptProjection, epoch: u64, method: &str, item: Value) {
        projection.apply_event(
            epoch,
            method,
            &json!({"threadId":"thread-1","turnId":"turn-1","item":item}),
        );
    }

    fn delta(projection: &mut CodexTranscriptProjection, epoch: u64, id: &str, text: &str) {
        projection.apply_event(
            epoch,
            "item/agentMessage/delta",
            &json!({"threadId":"thread-1", "turnId":"turn-1", "itemId":id, "delta":text}),
        );
    }

    fn replay(
        projection: &mut CodexTranscriptProjection,
        epoch: u64,
        turns: &[Value],
        coverage: HistoryCoverage,
    ) {
        projection.apply_history(&binding("thread-1"), epoch, turns, coverage);
    }

    #[test]
    fn verified_empty_is_distinct_from_missing_and_partial_history() {
        let mut projection = new();
        let missing = projection.snapshot();
        assert_eq!(missing.availability, TranscriptAvailability::Unavailable);
        assert_eq!(
            missing.coverage_reason,
            Some(TranscriptCoverageReason::HistoryUnavailable)
        );

        replay(&mut projection, 1, &[], HistoryCoverage::Limited);
        let limited = projection.snapshot();
        assert_eq!(limited.availability, TranscriptAvailability::Partial);
        assert!(limited.truncated);

        replay(&mut projection, 1, &[], HistoryCoverage::Incomplete);
        let incomplete = projection.snapshot();
        assert_eq!(incomplete.availability, TranscriptAvailability::Partial);
        assert_eq!(
            incomplete.coverage_reason,
            Some(TranscriptCoverageReason::HistoryIncomplete)
        );

        let shared = InteractiveTranscriptSnapshot::from(incomplete);
        assert_eq!(shared.binding, Some(binding("thread-1")));
        assert_eq!(
            shared.availability,
            InteractiveTranscriptAvailability::Partial
        );
        assert!(shared.entries.is_empty());
        assert!(!shared.truncated);

        replay(&mut projection, 1, &[], HistoryCoverage::Complete);
        let empty = projection.snapshot();
        assert_eq!(empty.availability, TranscriptAvailability::Available);
        assert_eq!(empty.coverage_reason, None);
        assert!(empty.entries.is_empty());
        assert!(!empty.truncated);
        assert!(empty.revision > missing.revision);
    }

    #[test]
    fn wrong_binding_and_stale_epoch_cannot_publish_or_mark_a_gap() {
        let mut projection = new();
        replay(
            &mut projection,
            1,
            &[turn("turn-1", vec![agent("a", "original")])],
            HistoryCoverage::Complete,
        );
        let original = projection.snapshot();
        projection.apply_history(
            &binding("wrong"),
            1,
            &[turn("turn-1", vec![agent("a", "foreign")])],
            HistoryCoverage::Complete,
        );
        projection.apply_event(
            1,
            "item/completed",
            &json!({"threadId":"wrong", "turnId":"turn-1", "item":agent("a","foreign")}),
        );
        projection.mark_gap(&binding("wrong"), 1);
        assert_eq!(projection.snapshot(), original);

        projection.begin_epoch(2);
        let reconnected = projection.snapshot();
        assert_eq!(reconnected.entries, original.entries);
        event(&mut projection, 1, "item/completed", agent("a", "stale"));
        replay(&mut projection, 1, &[], HistoryCoverage::Complete);
        projection.mark_gap(&binding("thread-1"), 1);
        projection.begin_epoch(1);
        assert_eq!(projection.snapshot(), reconnected);
    }

    #[test]
    fn redacts_private_and_unverified_input_before_projection() {
        let mut projection = new();
        let items = vec![
            user(
                "u",
                json!([{"type":"text","text":"visible user"},{"type":"image","url":"PRIVATE_IMAGE"},{"type":"text","text":"second part"}]),
            ),
            json!({"id":"r", "type":"reasoning", "summary":["PRIVATE_REASONING"], "content":["PRIVATE_CHAIN"]}),
            json!({"id":"p", "type":"plan", "text":"PRIVATE_PLAN"}),
            json!({"id":"t", "type":"commandExecution", "aggregatedOutput":"PRIVATE_TOOL"}),
            json!({"id":"d", "type":"functionCallOutput", "kind":"delegation","output":"PRIVATE_DELEGATE"}),
            json!({"id":"f", "type":"fileChange", "diff":"PRIVATE_FILE"}),
            user(
                "x",
                json!([{"type":"text", "text":"PRIVATE_UNATTESTED_USER"}]),
            ),
            json!({"id":"z", "type":"agentMessage", "text":"PRIVATE_UNKNOWN_PHASE", "phase":"internal"}),
            json!({"id":"m", "type":"agentMessage", "text":"PRIVATE_MODERATED", "moderation":{"type":"redacted"}}),
            json!({"id":"a", "type":"agentMessage", "text":"visible assistant", "phase":"final_answer","memoryCitation":{"text":"PRIVATE_CITATION"}}),
        ];
        projection.apply_history(
            &binding("thread-1"),
            1,
            &[turn("turn-1", items)],
            HistoryCoverage::Complete,
        );
        let snapshot = projection.snapshot();
        assert_eq!(snapshot.availability, TranscriptAvailability::Partial);
        assert_eq!(
            snapshot
                .entries
                .iter()
                .map(|row| (row.role, row.content.as_str()))
                .collect::<Vec<_>>(),
            [(TranscriptRole::Assistant, "visible assistant")]
        );
        assert!(!format!("{snapshot:?}").contains("PRIVATE"));
    }

    #[test]
    fn deltas_require_a_live_public_item_and_authoritative_completion_replaces_them() {
        let mut projection = new();
        replay(&mut projection, 1, &[], HistoryCoverage::Complete);
        delta(&mut projection, 1, "a", "PRIVATE_WITHOUT_START");
        assert!(projection.snapshot().entries.is_empty());
        event(&mut projection, 1, "item/started", agent("a", ""));
        delta(&mut projection, 1, "a", "pre");
        delta(&mut projection, 1, "a", "view");
        let preview = projection.snapshot().entries.remove(0);
        assert!(preview.streaming);
        assert_eq!(preview.content, "preview");
        event(&mut projection, 1, "item/completed", agent("a", "final"));
        let final_snapshot = projection.snapshot();
        assert_eq!(final_snapshot.entries[0].entry_key, preview.entry_key);
        assert_eq!(final_snapshot.entries[0].content, "final");
        assert!(!final_snapshot.entries[0].streaming);

        delta(&mut projection, 1, "a", "late");
        event(&mut projection, 1, "item/started", agent("a", "older"));
        assert_eq!(projection.snapshot(), final_snapshot);
    }

    #[test]
    fn reconnect_discards_provisional_text_and_deduplicates_final_replay() {
        let mut projection = new();
        replay(
            &mut projection,
            1,
            &[turn("turn-1", vec![agent("old", "kept")])],
            HistoryCoverage::Complete,
        );
        let key = projection.snapshot().entries.remove(0).entry_key;
        event(
            &mut projection,
            1,
            "item/started",
            agent("unfinished", "old partial"),
        );
        projection.begin_epoch(2);
        assert_eq!(projection.snapshot().entries.len(), 1);
        assert_eq!(
            projection.snapshot().availability,
            TranscriptAvailability::Partial
        );
        delta(&mut projection, 1, "unfinished", "stale delta");

        let payload = [turn(
            "turn-1",
            vec![agent("old", "kept"), agent("other", "kept")],
        )];
        replay(&mut projection, 2, &payload, HistoryCoverage::Complete);
        let replayed = projection.snapshot();
        assert_eq!(replayed.availability, TranscriptAvailability::Available);
        assert_eq!(replayed.entries.len(), 2);
        assert_eq!(replayed.entries[0].entry_key, key);
        assert_ne!(replayed.entries[1].entry_key, key);
        replay(&mut projection, 2, &payload, HistoryCoverage::Complete);
        assert_eq!(projection.snapshot(), replayed);
    }

    #[test]
    fn finalized_transcript_conflicts_preserve_authoritative_text() {
        let mut projection = new();
        replay(
            &mut projection,
            1,
            &[turn("turn-1", vec![agent("a", "original")])],
            HistoryCoverage::Complete,
        );
        let original = projection.snapshot();
        event(&mut projection, 1, "item/completed", agent("a", "original"));
        assert_eq!(projection.snapshot(), original);
        event(&mut projection, 1, "item/completed", agent("a", "changed"));
        let conflict = projection.snapshot();
        assert_eq!(
            conflict.coverage_reason,
            Some(TranscriptCoverageReason::MalformedItem)
        );
        assert_eq!(conflict.entries, original.entries);

        event(
            &mut projection,
            1,
            "item/completed",
            user("a", json!([{"type":"text","text":"PRIVATE_ROLE_FLIP"}])),
        );
        assert!(
            projection
                .snapshot()
                .entries
                .iter()
                .all(|row| row.content == "original")
        );

        let mut reversed = new();
        replay(&mut reversed, 1, &[], HistoryCoverage::Complete);
        event(
            &mut reversed,
            1,
            "item/completed",
            user("b", json!([{"type":"text","text":"PRIVATE_UNVERIFIED"}])),
        );
        event(
            &mut reversed,
            1,
            "item/completed",
            agent("b", "PRIVATE_ROLE_FLIP"),
        );
        assert!(reversed.snapshot().entries.is_empty());
    }

    #[test]
    fn unaccepted_operator_echo_is_withheld_even_when_its_client_and_text_match() {
        for accepted_turn in [None, Some("different-turn")] {
            let mut projection = new();
            replay(&mut projection, 1, &[], HistoryCoverage::Complete);
            let input = "local";
            let client = projection.prepare_operator(
                "request",
                input,
                Sha256::digest(input).into(),
                &[0; 16],
            );
            event(
                &mut projection,
                1,
                "item/completed",
                json!({
                    "id":"echo","type":"userMessage","clientId":client,
                    "content":[{"type":"text","text":input}]
                }),
            );
            assert!(projection.snapshot().entries.is_empty());
            match accepted_turn {
                Some(turn) => projection.confirm_operator(turn),
                None => projection.discard_operator(false),
            }
            let snapshot = projection.snapshot();
            assert_eq!(
                snapshot.coverage_reason,
                Some(TranscriptCoverageReason::UnverifiedOperator)
            );
            assert_eq!(snapshot.entries.len(), usize::from(accepted_turn.is_some()));
            if let Some(local) = snapshot.entries.first() {
                assert_eq!(Some(local.turn_id.as_str()), accepted_turn);
                assert!(local.message_id.is_none());
            }
        }
    }

    #[test]
    fn replay_cannot_replace_finalized_text_and_local_operator_rows() {
        let mut projection = new();
        replay(&mut projection, 1, &[], HistoryCoverage::Complete);
        let prompt = format!("{}é", "a".repeat(MAX_ENTRY_BYTES - 1));
        let client_id =
            projection.prepare_operator("local", &prompt, Sha256::digest(&prompt).into(), &[0; 16]);
        let echo = json!({"id":"input","type":"userMessage","clientId":client_id,
            "content":[{"type":"text","text":prompt}]});
        event(&mut projection, 1, "item/completed", echo.clone());
        event(&mut projection, 1, "item/completed", agent("a", "final"));
        projection.confirm_operator("turn-1");
        let original = projection.snapshot();
        assert!(original.truncated);
        assert_eq!(original.entries[0].content.len(), MAX_ENTRY_BYTES - 1);
        assert_eq!(
            original.entries[0].client_request_id.as_deref(),
            Some("local")
        );

        replay(
            &mut projection,
            1,
            &[turn("turn-1", vec![echo, agent("a", "changed")])],
            HistoryCoverage::Complete,
        );
        let conflict = projection.snapshot();
        assert!(conflict.truncated);
        assert_eq!(
            conflict.coverage_reason,
            Some(TranscriptCoverageReason::MalformedItem)
        );
        assert_eq!(conflict.entries, original.entries);

        event(
            &mut projection,
            1,
            "item/completed",
            agent("input", "PRIVATE_ROLE_FLIP"),
        );
        assert_eq!(projection.snapshot().entries, original.entries);
    }

    #[test]
    fn duplicate_transcript_history_turns_and_items_are_partial() {
        let mut projection = new();
        replay(
            &mut projection,
            1,
            &[
                turn("turn-1", vec![agent("a", "first"), agent("a", "changed")]),
                turn("turn-1", vec![agent("duplicate-turn", "discarded")]),
                turn("turn-2", vec![agent("b", "unambiguous")]),
            ],
            HistoryCoverage::Complete,
        );
        let view = projection.snapshot();
        assert_eq!(
            view.coverage_reason,
            Some(TranscriptCoverageReason::MalformedItem)
        );
        assert!(
            view.entries
                .iter()
                .all(|row| row.content != "changed" && row.content != "discarded")
        );
        assert!(view.entries.iter().any(|row| row.content == "unambiguous"));
    }

    #[test]
    fn hidden_native_items_cannot_be_reclassified_or_receive_public_deltas() {
        let reasoning = || json!({"id":"x","type":"reasoning","summary":["PRIVATE_REASONING"]});
        for hidden_first in [true, false] {
            let mut projection = new();
            replay(&mut projection, 1, &[], HistoryCoverage::Complete);
            event(
                &mut projection,
                1,
                "item/completed",
                agent("unrelated", "safe"),
            );
            if hidden_first {
                event(&mut projection, 1, "item/completed", reasoning());
                assert_eq!(
                    projection.snapshot().availability,
                    TranscriptAvailability::Available
                );
                event(
                    &mut projection,
                    1,
                    "item/completed",
                    agent("x", "PRIVATE_RECLASSIFIED"),
                );
            } else {
                event(&mut projection, 1, "item/started", agent("x", "tentative"));
                event(&mut projection, 1, "item/completed", reasoning());
            }
            delta(&mut projection, 1, "x", "PRIVATE_DELTA");
            event(
                &mut projection,
                1,
                "item/completed",
                agent("x", "PRIVATE_REAPPEARED"),
            );
            let view = projection.snapshot();
            assert_eq!(
                view.coverage_reason,
                Some(TranscriptCoverageReason::MalformedItem)
            );
            assert_eq!(view.entries.len(), 1, "{view:?}");
            assert_eq!(view.entries[0].content, "safe");
        }

        let mut replayed = new();
        replay(
            &mut replayed,
            1,
            &[turn("turn-1", vec![reasoning()])],
            HistoryCoverage::Complete,
        );
        assert_eq!(
            replayed.snapshot().availability,
            TranscriptAvailability::Available
        );
        replay(&mut replayed, 1, &[], HistoryCoverage::Complete);
        event(
            &mut replayed,
            1,
            "item/completed",
            agent("x", "PRIVATE_REPLAY"),
        );
        let view = replayed.snapshot();
        assert!(view.entries.is_empty());
        assert_eq!(
            view.coverage_reason,
            Some(TranscriptCoverageReason::MalformedItem)
        );
    }

    #[test]
    fn an_echoed_operator_id_cannot_be_reclassified_after_display_eviction() {
        let mut projection = new();
        replay(&mut projection, 1, &[], HistoryCoverage::Complete);
        let input = "local input";
        let client_id =
            projection.prepare_operator("local", input, Sha256::digest(input).into(), &[0; 16]);
        event(
            &mut projection,
            1,
            "item/completed",
            json!({"id":"echo","type":"userMessage","clientId":client_id,
                "content":[{"type":"text","text":input}]}),
        );
        projection.confirm_operator("turn-1");
        assert_eq!(projection.snapshot().entries[0].role, TranscriptRole::User);
        for index in 0..MAX_ENTRIES {
            event(
                &mut projection,
                1,
                "item/completed",
                agent(&format!("row-{index}"), "visible"),
            );
        }
        let evicted = projection.snapshot();
        assert!(evicted.truncated);
        assert!(
            evicted
                .entries
                .iter()
                .all(|row| row.role == TranscriptRole::Assistant)
        );
        event(
            &mut projection,
            1,
            "item/completed",
            agent("echo", "PRIVATE_RECLASSIFIED"),
        );
        let view = projection.snapshot();
        assert_eq!(
            view.coverage_reason,
            Some(TranscriptCoverageReason::MalformedItem)
        );
        assert_eq!(view.entries, evicted.entries);
    }

    #[test]
    fn duplicate_item_ids_in_a_unique_history_turn_are_withheld() {
        let mut projection = new();
        replay(
            &mut projection,
            1,
            &[turn(
                "turn-1",
                vec![
                    agent("x", "first"),
                    agent("x", "conflict"),
                    agent("y", "safe"),
                ],
            )],
            HistoryCoverage::Complete,
        );
        event(
            &mut projection,
            1,
            "item/completed",
            agent("x", "ambiguous replay"),
        );
        let view = projection.snapshot();
        assert_eq!(
            view.coverage_reason,
            Some(TranscriptCoverageReason::MalformedItem)
        );
        assert_eq!(view.entries.len(), 1);
        assert_eq!(view.entries[0].content, "safe");
    }

    #[test]
    fn exhausting_kind_evidence_never_forgets_an_identity_and_resumes_publication() {
        let mut projection = new();
        replay(&mut projection, 1, &[], HistoryCoverage::Complete);
        for index in 0..MAX_ITEM_EVIDENCE {
            event(
                &mut projection,
                1,
                "item/completed",
                json!({"id":format!("hidden-{index}"),"type":"reasoning"}),
            );
        }
        assert_eq!(
            projection.snapshot().availability,
            TranscriptAvailability::Available
        );

        event(
            &mut projection,
            1,
            "item/completed",
            agent("overflow", "not proven"),
        );
        let exhausted = projection.snapshot();
        assert_eq!(exhausted.availability, TranscriptAvailability::Unavailable);
        assert_eq!(
            exhausted.coverage_reason,
            Some(TranscriptCoverageReason::UnverifiedVisibility)
        );
        assert!(exhausted.entries.is_empty());
        assert!(exhausted.truncated);

        replay(&mut projection, 1, &[], HistoryCoverage::Complete);
        event(
            &mut projection,
            1,
            "item/completed",
            agent("hidden-0", "PRIVATE_REPLAY"),
        );
        assert_eq!(projection.snapshot(), exhausted);
    }

    #[test]
    fn history_replay_does_not_resolve_a_terminal_uncertain_operator_write() {
        let mut projection = new();
        replay(&mut projection, 1, &[], HistoryCoverage::Complete);
        let input = "local input";
        projection.prepare_operator("local", input, Sha256::digest(input).into(), &[0; 16]);
        projection.discard_operator(true);
        replay(
            &mut projection,
            1,
            &[turn("turn-1", vec![agent("response", "public reply")])],
            HistoryCoverage::Complete,
        );
        let view = projection.snapshot();
        assert_eq!(
            view.coverage_reason,
            Some(TranscriptCoverageReason::UnverifiedOperator)
        );
        assert_eq!(view.availability, TranscriptAvailability::Partial);
        assert_eq!(view.entries.len(), 1);
        assert_eq!(view.entries[0].content, "public reply");
    }

    #[test]
    fn transcript_delta_utf8_clipping_and_replay_without_cursor() {
        let mut projection = new();
        replay(&mut projection, 1, &[], HistoryCoverage::Complete);
        let prefix = "x".repeat(MAX_ENTRY_BYTES - 4);
        event(&mut projection, 1, "item/started", agent("a", &prefix));
        delta(&mut projection, 1, "a", "💬é");
        let clipped = projection.snapshot();
        assert!(clipped.truncated);
        assert_eq!(clipped.entries[0].content, format!("{prefix}💬"));
        assert_eq!(clipped.entries[0].content.len(), MAX_ENTRY_BYTES);

        replay(
            &mut projection,
            1,
            &[
                json!({"id":"turn-1","status":"inProgress","itemsView":"full",
            "items":[agent("b", "replayed prefix")]}),
            ],
            HistoryCoverage::Complete,
        );
        let replayed = projection.snapshot();
        assert!(replayed.entries[0].streaming);
        assert_eq!(replayed.entries[0].content, "replayed prefix");
        delta(&mut projection, 1, "b", "duplicated prefix");
        let gap = projection.snapshot();
        assert!(gap.entries.is_empty());
        assert_eq!(
            gap.coverage_reason,
            Some(TranscriptCoverageReason::StreamGap)
        );
        event(
            &mut projection,
            1,
            "item/completed",
            agent("b", "authoritative"),
        );
        assert_eq!(projection.snapshot().entries[0].content, "authoritative");
    }

    #[test]
    fn unconfirmed_history_or_unknown_item_shape_reports_partial() {
        let mut projection = new();
        replay(
            &mut projection,
            1,
            &[
                json!({"id":"missing", "status":"completed", "itemsView":"notLoaded","items":[]}),
                turn(
                    "present",
                    vec![
                        agent("a", "known"),
                        json!({"type":"unrecognized","id":"z","text":"PRIVATE_UNKNOWN"}),
                    ],
                ),
            ],
            HistoryCoverage::Complete,
        );
        let snapshot = projection.snapshot();
        assert_eq!(snapshot.availability, TranscriptAvailability::Partial);
        assert_eq!(snapshot.entries.len(), 1);
        assert_eq!(snapshot.entries[0].content, "known");
        replay(&mut projection, 1, &[], HistoryCoverage::Unavailable);
        assert_eq!(projection.snapshot().entries, snapshot.entries);
        assert_eq!(
            projection.snapshot().availability,
            TranscriptAvailability::Partial
        );
    }

    #[test]
    fn moderation_removes_previous_provisional_text() {
        let mut projection = new();
        event(&mut projection, 1, "item/started", agent("a", ""));
        delta(&mut projection, 1, "a", "provisional");
        assert_eq!(projection.snapshot().entries.len(), 1);
        event(
            &mut projection,
            1,
            "item/completed",
            json!({"id":"a","type":"agentMessage","text":"PRIVATE_MODERATED","moderation":{"type":"redacted"}}),
        );
        assert!(projection.snapshot().entries.is_empty());
    }

    #[test]
    fn retains_a_utf8_safe_suffix_with_bounded_text_and_count() {
        let mut projection = new();
        let oversized = format!("{}💬suffix", "a".repeat(MAX_ENTRY_BYTES - 1));
        replay(
            &mut projection,
            1,
            &[turn("turn-1", vec![agent("big", &oversized)])],
            HistoryCoverage::Complete,
        );
        let snapshot = projection.snapshot();
        assert!(snapshot.truncated);
        assert_eq!(snapshot.entries[0].content.len(), MAX_ENTRY_BYTES - 1);

        let text = "t".repeat(MAX_ENTRY_BYTES);
        let turns = (0..64)
            .map(|id| turn(&format!("turn-{id}"), vec![agent("message", &text)]))
            .collect::<Vec<_>>();
        replay(&mut projection, 1, &turns, HistoryCoverage::Complete);
        let snapshot = projection.snapshot();
        assert!(snapshot.truncated);
        assert_eq!(snapshot.entries.len() * MAX_ENTRY_BYTES, MAX_TEXT_BYTES);
        assert_eq!(snapshot.entries[0].turn_id, "turn-32");

        let turns = (0..MAX_HISTORY_TURNS)
            .map(|id| {
                turn(
                    &format!("turn-{id}"),
                    vec![agent("a", "first"), agent("b", "second")],
                )
            })
            .collect::<Vec<_>>();
        replay(&mut projection, 1, &turns, HistoryCoverage::Complete);
        let snapshot = projection.snapshot();
        assert!(snapshot.truncated);
        assert_eq!(snapshot.entries.len(), MAX_ENTRIES);
        assert_eq!(snapshot.entries[0].turn_id, "turn-128");
    }
    #[test]
    fn foreign_history_items_do_not_replace_the_exact_thread_projection() {
        let mut projection = new();
        let foreign_item = json!({
            "id":"foreign",
            "type":"agentMessage",
            "threadId":"wrong",
            "turnId":"turn-1",
            "text":"PRIVATE_FOREIGN_THREAD",
        });
        replay(
            &mut projection,
            1,
            &[turn("turn-1", vec![agent("a", "verified"), foreign_item])],
            HistoryCoverage::Complete,
        );
        let snapshot = projection.snapshot();
        assert_eq!(snapshot.availability, TranscriptAvailability::Partial);
        assert_eq!(snapshot.entries.len(), 1);
        assert_eq!(snapshot.entries[0].content, "verified");
    }

    #[test]
    fn unsequenced_delta_discards_provisional_prefixes() {
        let mut projection = new();
        event(&mut projection, 1, "item/started", agent("a", "draft"));
        delta(&mut projection, 1, "unknown", "PRIVATE_UNSCOPED_DELTA");
        let snapshot = projection.snapshot();
        assert!(snapshot.entries.is_empty());
        assert_eq!(
            snapshot.coverage_reason,
            Some(TranscriptCoverageReason::StreamGap)
        );
    }

    #[test]
    fn withheld_items_survive_omitted_history_and_stale_reappearance() {
        let mut projection = new();
        event(&mut projection, 1, "item/completed", moderated_agent("a"));
        projection.begin_epoch(2);
        replay(
            &mut projection,
            2,
            &[turn("turn-2", vec![agent("a", "different turn")])],
            HistoryCoverage::Limited,
        );
        assert_eq!(projection.snapshot().entries[0].content, "different turn");

        event(
            &mut projection,
            2,
            "item/started",
            agent("a", "stale draft"),
        );
        delta(&mut projection, 2, "a", "stale delta");
        event(
            &mut projection,
            2,
            "item/completed",
            agent("a", "stale final"),
        );
        assert_eq!(projection.snapshot().entries.len(), 1);

        replay(
            &mut projection,
            2,
            &[turn("turn-1", vec![agent("a", "stale history")])],
            HistoryCoverage::Complete,
        );
        let snapshot = projection.snapshot();
        assert!(snapshot.entries.is_empty());
        assert_eq!(snapshot.availability, TranscriptAvailability::Partial);
    }

    #[test]
    fn moderated_start_after_reconnect_suppresses_retained_final() {
        let mut projection = new();
        replay(
            &mut projection,
            1,
            &[turn("turn-1", vec![agent("a", "public until reviewed")])],
            HistoryCoverage::Complete,
        );
        assert_eq!(projection.snapshot().entries.len(), 1);

        projection.begin_epoch(2);
        event(&mut projection, 2, "item/started", moderated_agent("a"));
        assert!(projection.snapshot().entries.is_empty());

        event(
            &mut projection,
            2,
            "item/completed",
            agent("a", "stale final"),
        );
        assert!(projection.snapshot().entries.is_empty());
    }

    #[test]
    fn suppression_cap_keeps_snapshot_unavailable() {
        let mut projection = new();
        for index in 0..MAX_SUPPRESSED_ITEMS {
            event(
                &mut projection,
                1,
                "item/completed",
                moderated_agent(&format!("withheld-{index}")),
            );
        }
        event(
            &mut projection,
            1,
            "item/completed",
            agent("visible", "allowed"),
        );
        assert_eq!(projection.snapshot().entries.len(), 1);

        event(
            &mut projection,
            1,
            "item/completed",
            moderated_agent("overflow"),
        );
        let exhausted = projection.snapshot();
        assert!(exhausted.entries.is_empty());
        assert_eq!(exhausted.availability, TranscriptAvailability::Unavailable);
        assert_eq!(
            exhausted.coverage_reason,
            Some(TranscriptCoverageReason::UnverifiedVisibility)
        );

        projection.begin_epoch(2);
        replay(
            &mut projection,
            2,
            &[turn("turn-1", vec![agent("overflow", "stale history")])],
            HistoryCoverage::Complete,
        );
        event(
            &mut projection,
            2,
            "item/completed",
            agent("overflow", "stale final"),
        );
        assert_eq!(projection.snapshot(), exhausted);
    }

    fn moderated_agent(id: &str) -> Value {
        json!({
            "id": id,
            "type": "agentMessage",
            "text": "PRIVATE_WITHHELD",
            "moderation": {"type": "redacted"},
        })
    }

    #[test]
    fn stale_events_and_replay_do_not_restore_withheld_text() {
        let mut projection = new();
        event(&mut projection, 1, "item/started", agent("a", "draft"));
        event(
            &mut projection,
            1,
            "item/completed",
            json!({
                "id":"a","type":"agentMessage","text":"PRIVATE_WITHHELD",
                "moderation":{"moderated":true}
            }),
        );
        event(
            &mut projection,
            1,
            "item/started",
            agent("a", "stale draft"),
        );
        event(
            &mut projection,
            1,
            "item/completed",
            agent("a", "stale final"),
        );
        assert!(projection.snapshot().entries.is_empty());

        projection.begin_epoch(2);
        replay(
            &mut projection,
            2,
            &[turn("turn-1", vec![agent("a", "stale history")])],
            HistoryCoverage::Complete,
        );
        let snapshot = projection.snapshot();
        assert!(snapshot.entries.is_empty());
        assert_eq!(snapshot.availability, TranscriptAvailability::Partial);
    }
}
