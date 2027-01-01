//! Bounded, user-visible projection of exact-thread app-server history and events.

use std::collections::{HashSet, VecDeque};

use chrono::{DateTime, SecondsFormat};
use ferrohost_contracts::AdapterIdentityBinding;
use ferrohost_contracts::interactive::{
    InteractiveTranscriptAvailability, InteractiveTranscriptEntry, InteractiveTranscriptRole,
    InteractiveTranscriptSnapshot,
};
use serde_json::Value;

const MAX_ENTRIES: usize = 256;
const MAX_SUPPRESSED_ITEMS: usize = 256;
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
    pub message_id: String,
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
                message_id: Some(entry.message_id),
                client_request_id: None,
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

    /// Apply history after the driver correlates each response to an exact-thread request.
    /// Feed live notifications buffered during the read after applying this batch.
    /// Operator provenance comes from the caller, keyed by native turn and item identity.
    pub fn apply_history(
        &mut self,
        binding: &AdapterIdentityBinding,
        epoch: u64,
        turns: &[Value],
        coverage: HistoryCoverage,
        operator_attested: impl Fn(&str, &str) -> bool,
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
        for turn in turns {
            rebuilt.apply_turn(
                self.binding.vendor_session_id.as_deref(),
                turn,
                &operator_attested,
                &mut self.suppression,
            );
        }
        // A history read may have captured an unfinished item before we saw its final event.
        // Retain the exact final entry over replayed provisional content at the same key.
        rebuilt
            .window
            .keep_authoritative_entries(&self.projection.window);
        let changed = self.suppression.exhausted || self.projection != rebuilt;
        self.projection = rebuilt;
        self.bump_revision(changed);
    }

    /// Only the item lifecycle and public assistant delta feed this projection.
    pub fn apply_event(
        &mut self,
        epoch: u64,
        method: &str,
        params: &Value,
        operator_attested: impl Fn(&str, &str) -> bool,
    ) {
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
                    .apply_delta(turn_id, params, &self.suppression)
            }
            "item/started" => self.projection.apply_item(
                thread_id,
                turn_id,
                &params["item"],
                ItemStage::Started,
                &operator_attested,
                &mut self.suppression,
            ),
            _ => self.projection.apply_item(
                thread_id,
                turn_id,
                &params["item"],
                ItemStage::Completed,
                &operator_attested,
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
        let coverage_reason =
            self.projection
                .issue
                .or(withheld_reason)
                .or_else(|| match self.projection.history {
                    HistoryCoverage::Complete => {
                        truncated.then_some(TranscriptCoverageReason::RetentionLimit)
                    }
                    HistoryCoverage::Limited => Some(TranscriptCoverageReason::HistoryLimited),
                    HistoryCoverage::Incomplete => {
                        Some(TranscriptCoverageReason::HistoryIncomplete)
                    }
                    HistoryCoverage::Unavailable => {
                        Some(TranscriptCoverageReason::HistoryUnavailable)
                    }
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
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ItemStage {
    Started,
    InProgressReplay,
    Completed,
}

impl Projection {
    fn apply_turn(
        &mut self,
        thread_id: Option<&str>,
        turn: &Value,
        operator_attested: &impl Fn(&str, &str) -> bool,
        suppression: &mut Suppression,
    ) {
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
        for item in items {
            let stage = if status == "inProgress"
                && !item["completedAtMs"].as_i64().is_some_and(|ms| ms > 0)
            {
                ItemStage::InProgressReplay
            } else {
                ItemStage::Completed
            };
            self.apply_item(
                thread_id,
                turn_id,
                item,
                stage,
                operator_attested,
                suppression,
            );
        }
    }

    fn apply_item(
        &mut self,
        thread_id: Option<&str>,
        turn_id: &str,
        item: &Value,
        stage: ItemStage,
        operator_attested: &impl Fn(&str, &str) -> bool,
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
        let kind = item["type"].as_str();
        if is_non_transcript_item(kind) {
            return false;
        }
        let Some(item_id) = item["id"].as_str().and_then(bounded_id) else {
            return self.note(TranscriptCoverageReason::MalformedItem);
        };
        let reference = ItemRef { turn_id, item_id };
        if suppression.contains(reference) {
            return self.note(TranscriptCoverageReason::UnverifiedVisibility);
        }
        match kind {
            Some("agentMessage") => self.apply_agent(reference, item, stage, suppression),
            Some("userMessage") => self.apply_user(reference, item, operator_attested),
            _ => self.note(TranscriptCoverageReason::UnverifiedVisibility),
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
        let entry = reference.entry(0, TranscriptRole::Assistant, text, stage, timestamp(item));
        self.window.upsert(entry)
    }

    fn apply_user(
        &mut self,
        reference: ItemRef<'_>,
        item: &Value,
        operator_attested: &impl Fn(&str, &str) -> bool,
    ) -> bool {
        if !operator_attested(reference.turn_id, reference.item_id) {
            let removed = self.window.remove_item(reference);
            return self.note(TranscriptCoverageReason::UnverifiedOperator) || removed;
        }
        let Some(parts) = item["content"].as_array() else {
            return self.note(TranscriptCoverageReason::MalformedItem);
        };
        let mut changed = false;
        let created_at = timestamp(item);
        for (index, part) in parts.iter().enumerate() {
            match part["type"].as_str() {
                Some("text") => {
                    let Some(text) = part["text"].as_str() else {
                        changed |= self.note(TranscriptCoverageReason::MalformedItem);
                        continue;
                    };
                    changed |= self.window.upsert(reference.entry(
                        index,
                        TranscriptRole::User,
                        text,
                        ItemStage::Completed,
                        created_at.clone(),
                    ));
                }
                Some("image" | "localImage" | "audio" | "localAudio" | "skill" | "mention") => {}
                _ => changed |= self.note(TranscriptCoverageReason::UnverifiedVisibility),
            }
        }
        changed
    }

    fn apply_delta(&mut self, turn_id: &str, params: &Value, suppression: &Suppression) -> bool {
        let (Some(item_id), Some(delta)) = (
            params["itemId"].as_str().and_then(bounded_id),
            params["delta"].as_str(),
        ) else {
            return self.note(TranscriptCoverageReason::MalformedItem);
        };
        let reference = ItemRef { turn_id, item_id };
        if suppression.contains(reference) {
            return self.note(TranscriptCoverageReason::UnverifiedVisibility);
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

/// Withholding decisions follow the binding across reconnects and display eviction.
#[derive(Default)]
struct Suppression {
    keys: HashSet<String>,
    exhausted: bool,
}

impl Suppression {
    fn contains(&self, item: ItemRef<'_>) -> bool {
        !self.keys.is_empty() && self.keys.contains(&item.key(0))
    }

    fn withhold(&mut self, item: ItemRef<'_>) {
        if self.keys.len() == MAX_SUPPRESSED_ITEMS {
            // Once an exact key cannot be remembered, no later replay can be published safely.
            self.keys.clear();
            self.exhausted = true;
        } else {
            self.keys.insert(item.key(0));
        }
    }
}

#[derive(Clone, Copy)]
struct ItemRef<'a> {
    turn_id: &'a str,
    item_id: &'a str,
}

impl ItemRef<'_> {
    fn key(self, part: usize) -> String {
        format!(
            "{}:{}{}:{}:{part}",
            self.turn_id.len(),
            self.turn_id,
            self.item_id.len(),
            self.item_id,
        )
    }

    fn matches(self, entry: &CodexTranscriptEntry) -> bool {
        entry.turn_id == self.turn_id && entry.message_id == self.item_id
    }

    fn entry(
        self,
        part: usize,
        role: TranscriptRole,
        text: &str,
        stage: ItemStage,
        created_at: Option<String>,
    ) -> RetainedEntry {
        let content = bounded_prefix(text, MAX_ENTRY_BYTES);
        RetainedEntry {
            capped: content.len() < text.len(),
            accepts_deltas: stage == ItemStage::Started,
            row: CodexTranscriptEntry {
                role,
                content: content.to_owned(),
                streaming: stage != ItemStage::Completed,
                entry_key: self.key(part),
                turn_id: self.turn_id.to_owned(),
                message_id: self.item_id.to_owned(),
                created_at,
            },
        }
    }
}

#[derive(Clone, PartialEq, Eq)]
struct RetainedEntry {
    row: CodexTranscriptEntry,
    accepts_deltas: bool,
    capped: bool,
}

#[derive(Default, PartialEq, Eq)]
struct Window {
    entries: VecDeque<RetainedEntry>,
    bytes: usize,
    truncated: bool,
}

impl Window {
    fn upsert(&mut self, entry: RetainedEntry) -> bool {
        if let Some(existing) = self
            .entries
            .iter_mut()
            .find(|row| row.row.entry_key == entry.row.entry_key)
        {
            if *existing == entry
                || (entry.row.streaming && (!existing.row.streaming || existing.accepts_deltas))
            {
                return false;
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
        true
    }

    fn append_delta(&mut self, reference: ItemRef<'_>, delta: &str) -> Option<bool> {
        let key = reference.key(0);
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

    fn keep_authoritative_entries(&mut self, previous: &Self) {
        for entry in &mut self.entries {
            if entry.row.streaming
                && let Some(previous) = previous
                    .entries
                    .iter()
                    .find(|old| old.row.entry_key == entry.row.entry_key && !old.row.streaming)
            {
                self.bytes -= entry.row.content.len();
                self.bytes += previous.row.content.len();
                self.truncated |= previous.capped;
                *entry = previous.clone();
            }
        }
        self.enforce_limits();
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

    fn never_operator(_: &str, _: &str) -> bool {
        false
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
            never_operator,
        );
    }

    fn delta(projection: &mut CodexTranscriptProjection, epoch: u64, id: &str, text: &str) {
        projection.apply_event(
            epoch,
            "item/agentMessage/delta",
            &json!({"threadId":"thread-1", "turnId":"turn-1", "itemId":id, "delta":text}),
            never_operator,
        );
    }

    fn replay(
        projection: &mut CodexTranscriptProjection,
        epoch: u64,
        turns: &[Value],
        coverage: HistoryCoverage,
    ) {
        projection.apply_history(&binding("thread-1"), epoch, turns, coverage, never_operator);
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
            never_operator,
        );
        projection.apply_event(
            1,
            "item/completed",
            &json!({"threadId":"wrong", "turnId":"turn-1", "item":agent("a","foreign")}),
            never_operator,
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
            |turn, item| turn == "turn-1" && item == "u",
        );
        let snapshot = projection.snapshot();
        assert_eq!(snapshot.availability, TranscriptAvailability::Partial);
        assert_eq!(
            snapshot
                .entries
                .iter()
                .map(|row| (row.role, row.content.as_str()))
                .collect::<Vec<_>>(),
            [
                (TranscriptRole::User, "visible user"),
                (TranscriptRole::User, "second part"),
                (TranscriptRole::Assistant, "visible assistant"),
            ]
        );
        assert_ne!(snapshot.entries[0].entry_key, snapshot.entries[1].entry_key);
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
