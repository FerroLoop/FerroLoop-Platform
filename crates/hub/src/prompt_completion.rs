//! Reconcile an accepted operator send against new records in its exact Codex rollout.

use std::collections::HashSet;
use std::fs::{self, File, Metadata};
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom};
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use ferrohost_codex_transcript_evidence::{
    AnswerPhase, ReportedAnswer, TaskMessage, TaskOutcome, TaskRecord, TaskTrigger,
    rollout_session_id, task_record,
};
use fl_wire::dispatcher::{CodexExactQueueIdle, CodexNativeQueueReceipt};
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::discovery::{TRANSCRIPT_READ_MAX_BYTES, parse_iso8601_unix_millis};

const HEADER_LIMIT: u64 = 64 * 1024;
const ANCHOR_BYTES: u64 = 4096;
const ACTIVITY_BYTES: u64 = 256 * 1024;
const RECOVERY_BYTES: u64 = 2 * 1024 * 1024;
const ACTIVITY_AGE: Duration = Duration::from_secs(300);

#[derive(Debug)]
pub(crate) struct Submission {
    baseline: Baseline,
    submitted_at: u64,
}

#[derive(Debug)]
enum Baseline {
    Existing(Cursor),
    Missing,
    Unavailable(Option<FileIdentity>),
    WrongThread,
}

impl Submission {
    pub(crate) fn capture(path: Option<&str>, thread: &str) -> Self {
        let baseline = match path {
            Some(path) => match Cursor::capture(Path::new(path), thread) {
                Ok(cursor) => Baseline::Existing(cursor),
                Err(CaptureError::Unavailable(identity)) => Baseline::Unavailable(identity),
                Err(CaptureError::WrongThread) => Baseline::WrongThread,
            },
            None => Baseline::Missing,
        };
        Self {
            baseline,
            submitted_at: fl_exec::stamp::now().unix_millis(),
        }
    }
}

#[derive(Debug)]
pub(crate) struct Completion {
    submission: Option<Submission>,
    expected: Expected,
    earlier_queue: EarlierQueue,
}

#[derive(Debug)]
enum Expected {
    Queued {
        prompt: [u8; 32],
        receipt: Option<Arc<CodexNativeQueueReceipt>>,
    },
    Steered(String),
}

#[derive(Debug, Default, Clone)]
enum EarlierQueue {
    #[default]
    None,
    Bound(Arc<CodexNativeQueueReceipt>),
    Conflicting,
}

impl Completion {
    pub(crate) fn queued(
        submission: Option<Submission>,
        body: &str,
        receipt: Option<CodexNativeQueueReceipt>,
    ) -> Self {
        Self {
            submission,
            expected: Expected::Queued {
                prompt: hash(body),
                receipt: receipt.map(Arc::new),
            },
            earlier_queue: EarlierQueue::None,
        }
    }

    pub(crate) fn steered(submission: Option<Submission>, turn_id: String) -> Self {
        Self {
            submission,
            expected: Expected::Steered(turn_id),
            earlier_queue: EarlierQueue::None,
        }
    }

    pub(crate) fn is_queued(&self) -> bool {
        matches!(self.expected, Expected::Queued { .. })
    }

    #[cfg(test)]
    pub(crate) fn has_pre_submit_cursor(&self) -> bool {
        self.submission
            .as_ref()
            .is_some_and(|submission| matches!(&submission.baseline, Baseline::Existing(_)))
    }

    #[cfg(test)]
    pub(crate) fn has_native_queue_receipt(&self) -> bool {
        self.native_queue().is_some()
    }

    fn native_queue(&self) -> Option<&Arc<CodexNativeQueueReceipt>> {
        match &self.expected {
            Expected::Queued { receipt, .. } => receipt.as_ref(),
            Expected::Steered(_) => None,
        }
    }

    pub(crate) fn retain_earlier_queue(&mut self, earlier: &Self) {
        let covered = |receipt| {
            self.native_queue()
                .is_some_and(|current| current.same_endpoint(receipt))
        };
        let retained = match &earlier.earlier_queue {
            EarlierQueue::Bound(receipt) if covered(receipt) => EarlierQueue::None,
            other => other.clone(),
        };
        self.earlier_queue = match (retained, earlier.native_queue()) {
            (retained, None) => retained,
            (retained, Some(receipt)) if covered(receipt) => retained,
            (EarlierQueue::None, Some(receipt)) => EarlierQueue::Bound(Arc::clone(receipt)),
            (EarlierQueue::Bound(retained), Some(receipt)) if retained.same_endpoint(receipt) => {
                EarlierQueue::Bound(retained)
            }
            // Bounded state cannot safely summarize several outstanding native endpoints.
            _ => EarlierQueue::Conflicting,
        };
    }

    pub(crate) fn observed(&self, path: &str, thread: &str, allow_legacy: bool) -> bool {
        let Some(submission) = &self.submission else {
            return false;
        };
        let path = Path::new(path);
        let Some(suffix) = read_new_records(path, thread, submission) else {
            return false;
        };
        let Some(minimum_time) = suffix.span.minimum_time(submission.submitted_at) else {
            return false;
        };
        match &self.expected {
            Expected::Queued { prompt, receipt } => {
                let legacy_idle = allow_legacy
                    && !matches!(suffix.span, Span::Gapped(_))
                    && ((matches!(suffix.span, Span::Contiguous)
                        && completed_turn(&suffix.text, minimum_time, prompt)
                            == Some(CompletedTurn::SingleInput))
                        || legacy_queued_idle(
                            &suffix.text,
                            minimum_time,
                            prompt,
                            receipt.is_none(),
                        )
                        .is_some());
                let leading_turn = match (&submission.baseline, suffix.span) {
                    (Baseline::Existing(cursor), Span::Contiguous) => cursor.active_turn.as_ref(),
                    _ => None,
                };
                let native_complete = receipt.is_some()
                    && completed_queued_input(&suffix.text, leading_turn, minimum_time, prompt);
                if !native_complete && !legacy_idle {
                    return false;
                }
                let idle = match receipt
                    .as_ref()
                    .map(|receipt| receipt.inspect_idle(thread, path))
                {
                    Some(CodexExactQueueIdle::IdleEmpty) => native_complete,
                    Some(CodexExactQueueIdle::Unsupported) | None => legacy_idle,
                    Some(CodexExactQueueIdle::Occupied | CodexExactQueueIdle::Unavailable) => false,
                };
                idle && match &self.earlier_queue {
                    EarlierQueue::None => true,
                    EarlierQueue::Bound(receipt) => {
                        receipt.inspect_idle(thread, path) == CodexExactQueueIdle::IdleEmpty
                    }
                    EarlierQueue::Conflicting => false,
                } && suffix.stamp.still_at_path(path)
            }
            Expected::Steered(turn) => {
                let text = match suffix.span {
                    Span::Gapped(start) => &suffix.text[start..],
                    _ => &suffix.text,
                };
                steer_completed(text, minimum_time, turn).is_some()
                    && suffix.stamp.still_at_path(path)
            }
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
struct FileIdentity {
    #[cfg(unix)]
    device: u64,
    #[cfg(unix)]
    inode: u64,
    #[cfg(not(unix))]
    created: SystemTime,
}

#[derive(Debug, PartialEq, Eq)]
struct FileStamp {
    identity: FileIdentity,
    len: u64,
    modified: SystemTime,
    #[cfg(unix)]
    changed: (i64, i64),
}

impl FileStamp {
    fn of(metadata: Metadata) -> Option<Self> {
        #[cfg(unix)]
        use std::os::unix::fs::MetadataExt;
        if !metadata.is_file() {
            return None;
        }
        Some(Self {
            identity: FileIdentity {
                #[cfg(unix)]
                device: metadata.dev(),
                #[cfg(unix)]
                inode: metadata.ino(),
                #[cfg(not(unix))]
                created: metadata.created().ok()?,
            },
            len: metadata.len(),
            modified: metadata.modified().ok()?,
            #[cfg(unix)]
            changed: (metadata.ctime(), metadata.ctime_nsec()),
        })
    }

    fn still_current(&self, file: &File, path: &Path) -> bool {
        file.metadata().ok().and_then(Self::of).as_ref() == Some(self) && self.still_at_path(path)
    }

    fn still_at_path(&self, path: &Path) -> bool {
        fs::metadata(path).ok().and_then(Self::of).as_ref() == Some(self)
    }
}

#[derive(Debug)]
struct Cursor {
    identity: FileIdentity,
    offset: u64,
    anchor: [u8; 32],
    active_turn: Option<ActiveTask>,
}

#[derive(Debug)]
enum CaptureError {
    Unavailable(Option<FileIdentity>),
    WrongThread,
}

impl Cursor {
    fn capture(path: &Path, thread: &str) -> Result<Self, CaptureError> {
        let mut file = open_rollout(path).ok_or(CaptureError::Unavailable(None))?;
        let before = file
            .metadata()
            .ok()
            .and_then(FileStamp::of)
            .ok_or(CaptureError::Unavailable(None))?;
        let header = rollout_header(&mut file);
        match header.as_ref().and_then(rollout_session_id) {
            Some(id) if id == thread => {}
            Some(_) => return Err(CaptureError::WrongThread),
            None => return Err(CaptureError::Unavailable(Some(before.identity))),
        }
        let active_turn = rollout_tail(&mut file, before.len)
            .and_then(|tail| cursor_active_turn(&tail, before.len > ACTIVITY_BYTES));
        let Some(anchor) =
            boundary_anchor(&mut file, before.len).filter(|_| before.still_current(&file, path))
        else {
            return Err(CaptureError::Unavailable(Some(before.identity)));
        };
        Ok(Self {
            identity: before.identity,
            offset: before.len,
            anchor,
            active_turn,
        })
    }
}

fn rollout_tail(file: &mut File, len: u64) -> Option<String> {
    read_tail(file, len, ACTIVITY_BYTES)
}

fn read_tail(file: &mut File, len: u64, limit: u64) -> Option<String> {
    let start = len.saturating_sub(limit);
    file.seek(SeekFrom::Start(start)).ok()?;
    let mut buffer = Vec::new();
    file.take(len - start).read_to_end(&mut buffer).ok()?;
    if !buffer.ends_with(b"\n") {
        return None;
    }
    let text = std::str::from_utf8(if start > 0 {
        let first_newline = buffer.iter().position(|byte| *byte == b'\n')?;
        &buffer[first_newline + 1..]
    } else {
        &buffer
    })
    .ok()?;
    Some(text.to_owned())
}

/// Read a separate, stable native activity sample. The display tail may end in an
/// assistant commentary or user item even after the vendor has ended the turn.
pub(crate) fn is_working(path: &str, thread: &str) -> bool {
    matches!(
        observe_task_state(Path::new(path), thread),
        Some(TaskState::Active(task)) if recent(task.at)
    )
}

pub(crate) fn queue_busy(path: &str, thread: &str) -> Option<bool> {
    match observe_task_state(Path::new(path), thread)? {
        TaskState::Active(task) => recent(task.at).then_some(true),
        TaskState::Idle => Some(false),
    }
}

fn observe_task_state(path: &Path, thread: &str) -> Option<TaskState> {
    let mut file = open_rollout(path)?;
    let before = FileStamp::of(file.metadata().ok()?)?;
    if rollout_session_id(&rollout_header(&mut file)?)? != thread {
        return None;
    }
    let tail = rollout_tail(&mut file, before.len)?;
    before.still_current(&file, path).then_some(())?;
    match scan_latest_task(tail.lines().rev())? {
        TaskScan::WithStart(state) => Some(state),
        TaskScan::ProgressOnly(_) => None,
    }
}

fn recent(timestamp: u64) -> bool {
    fl_exec::stamp::now()
        .unix_millis()
        .checked_sub(timestamp)
        .is_some_and(|age| u128::from(age) <= ACTIVITY_AGE.as_millis())
}

#[derive(Debug, PartialEq, Eq)]
enum TaskState {
    Active(ActiveTask),
    Idle,
}

enum TaskScan {
    WithStart(TaskState),
    ProgressOnly(ActiveTask),
}

#[derive(Debug, PartialEq, Eq)]
struct ActiveTask {
    id: String,
    at: u64,
}

fn cursor_active_turn(text: &str, truncated: bool) -> Option<ActiveTask> {
    let mut newest_first = text.lines().rev();
    let task = match scan_latest_task(&mut newest_first)? {
        TaskScan::WithStart(TaskState::Active(task)) => task,
        // The bounded sample can begin within an already active turn. Its
        // exact progress ID can bind a later terminal at this cursor only.
        TaskScan::ProgressOnly(task) if truncated => return Some(task),
        _ => return None,
    };
    // The latest task scan stopped at this start. Reject conflicting evidence
    // for the same native ID anywhere earlier in the sampled tail.
    for line in newest_first.filter(|line| !line.trim().is_empty()) {
        let row: Value = serde_json::from_str(line).ok()?;
        if matches!(
            task_record(&row),
            TaskRecord::Start { id: Some(id), .. }
                | TaskRecord::Terminal { id: Some(id), .. }
                | TaskRecord::Progress { id: Some(id), .. } if id == task.id.as_str()
        ) {
            return None;
        }
    }
    Some(task)
}

fn scan_latest_task<'a>(newest_first: impl Iterator<Item = &'a str>) -> Option<TaskScan> {
    let mut task: Option<(String, u64, bool)> = None;
    let mut newest_at = None;
    let mut previous_at = u64::MAX;
    let mut saw_progress = false;
    let mut malformed_progress_id = false;
    for line in newest_first {
        if line.trim().is_empty() {
            continue;
        }
        let row: Value = serde_json::from_str(line).ok()?;
        let record = task_record(&row);
        let id = match record {
            TaskRecord::Start { id, .. } | TaskRecord::Terminal { id, .. } => Some(id?),
            TaskRecord::Progress {
                id, malformed_id, ..
            } => {
                saw_progress = true;
                malformed_progress_id |= malformed_id;
                id
            }
            TaskRecord::Other => continue,
        };
        let time = row_time(&row)?;
        if time > previous_at {
            return None;
        }
        previous_at = time;
        newest_at.get_or_insert(time);
        let Some(id) = id else {
            continue;
        };
        if let Some((task_id, last_at, terminal)) = &task {
            if task_id != id || matches!(record, TaskRecord::Terminal { .. }) {
                return None;
            }
            if matches!(record, TaskRecord::Start { .. }) {
                return Some(TaskScan::WithStart(if *terminal {
                    TaskState::Idle
                } else {
                    TaskState::Active(ActiveTask {
                        id: id.to_owned(),
                        at: *last_at,
                    })
                }));
            }
        } else if matches!(record, TaskRecord::Start { .. }) {
            return Some(TaskScan::WithStart(TaskState::Active(ActiveTask {
                id: id.to_owned(),
                at: time,
            })));
        } else {
            let terminal = matches!(record, TaskRecord::Terminal { .. });
            if terminal && saw_progress {
                return None;
            }
            task = Some((id.to_owned(), time, terminal));
        }
    }
    // An ID-less row can set the chronology floor for a truncated fragment.
    let (id, _, terminal) = task?;
    let at = newest_at?;
    (!terminal && !malformed_progress_id).then_some(TaskScan::ProgressOnly(ActiveTask { id, at }))
}

fn open_rollout(path: &Path) -> Option<File> {
    fs::metadata(path)
        .ok()?
        .is_file()
        .then(|| File::open(path).ok())?
}

fn rollout_header(file: &mut File) -> Option<Value> {
    let mut line = Vec::new();
    BufReader::new(file.take(HEADER_LIMIT))
        .read_until(b'\n', &mut line)
        .ok()?;
    if !line.ends_with(b"\n") {
        return None;
    }
    serde_json::from_slice(&line).ok()
}

fn boundary_anchor(file: &mut File, offset: u64) -> Option<[u8; 32]> {
    let len = offset.min(ANCHOR_BYTES);
    file.seek(SeekFrom::Start(offset - len)).ok()?;
    let mut bytes = vec![0; len as usize];
    file.read_exact(&mut bytes).ok()?;
    bytes.ends_with(b"\n").then(|| Sha256::digest(bytes).into())
}

struct Suffix {
    text: String,
    span: Span,
    stamp: FileStamp,
}

#[derive(Clone, Copy)]
enum Span {
    Contiguous,
    TimeBounded,
    Gapped(usize),
}

impl Span {
    fn minimum_time(self, submitted_at: u64) -> Option<u64> {
        match self {
            Self::Contiguous => Some(submitted_at),
            Self::TimeBounded | Self::Gapped(_) => submitted_at.checked_add(1),
        }
    }
}

fn read_new_records(path: &Path, thread: &str, submission: &Submission) -> Option<Suffix> {
    let mut file = open_rollout(path)?;
    let before = FileStamp::of(file.metadata().ok()?)?;
    let header = rollout_header(&mut file)?;
    if rollout_session_id(&header)? != thread {
        return None;
    }
    let (offset, span) = match &submission.baseline {
        Baseline::Existing(cursor) => {
            if before.identity != cursor.identity || before.len <= cursor.offset {
                return None;
            }
            if boundary_anchor(&mut file, cursor.offset)? != cursor.anchor {
                return None;
            }
            (cursor.offset, Span::Contiguous)
        }
        Baseline::Missing
            if row_time(&header).is_some_and(|time| time > submission.submitted_at) =>
        {
            (0, Span::TimeBounded)
        }
        Baseline::Unavailable(Some(identity)) if *identity != before.identity => return None,
        Baseline::Missing | Baseline::Unavailable(_) => {
            let tail = read_tail(&mut file, before.len, RECOVERY_BYTES)?;
            let span = Span::TimeBounded;
            let start = timestamped_suffix(&tail, span.minimum_time(submission.submitted_at)?)?;
            before.still_current(&file, path).then_some(())?;
            return Some(Suffix {
                text: tail[start..].to_owned(),
                span,
                stamp: before,
            });
        }
        Baseline::WrongThread => return None,
    };
    let new_len = before.len - offset;
    if new_len > TRANSCRIPT_READ_MAX_BYTES {
        file.seek(SeekFrom::Start(offset)).ok()?;
        let mut prefix = Vec::new();
        (&mut file)
            .take(RECOVERY_BYTES)
            .read_to_end(&mut prefix)
            .ok()?;
        let end = prefix
            .iter()
            .rposition(|byte| *byte == b'\n')
            .map_or(0, |at| at + 1);
        prefix.truncate(end);
        let mut text = String::from_utf8(prefix).ok()?;
        let tail = read_tail(&mut file, before.len, RECOVERY_BYTES)?;
        let start = text.len();
        text.push_str(&tail);
        before.still_current(&file, path).then_some(())?;
        return Some(Suffix {
            text,
            span: Span::Gapped(start),
            stamp: before,
        });
    }
    file.seek(SeekFrom::Start(offset)).ok()?;
    let mut bytes = Vec::new();
    (&mut file).take(new_len).read_to_end(&mut bytes).ok()?;
    (bytes.len() as u64 == new_len && bytes.ends_with(b"\n") && before.still_current(&file, path))
        .then_some(())?;
    Some(Suffix {
        text: String::from_utf8(bytes).ok()?,
        span,
        stamp: before,
    })
}

fn timestamped_suffix(text: &str, minimum_time: u64) -> Option<usize> {
    let mut offset = 0;
    for line in text.split_inclusive('\n') {
        if let Ok(row) = serde_json::from_str::<Value>(line)
            && row_time(&row).is_some_and(|time| time >= minimum_time)
        {
            return Some(offset);
        }
        offset += line.len();
    }
    None
}

fn row_time(row: &Value) -> Option<u64> {
    parse_iso8601_unix_millis(row.get("timestamp")?.as_str()?)
}

fn steer_completed(text: &str, submitted_at: u64, expected_turn: &str) -> Option<()> {
    let mut previous_at = submitted_at;
    let mut started = false;
    let mut progressed = false;
    let mut offset = 0;
    for line in text.split_inclusive('\n') {
        offset += line.len();
        if line.trim().is_empty() {
            continue;
        }
        let row: Value = serde_json::from_str(line).ok()?;
        let record = task_record(&row);
        let id = match record {
            TaskRecord::Start { id, .. } | TaskRecord::Terminal { id, .. } => Some(id?),
            TaskRecord::Progress { id, .. } => id,
            TaskRecord::Other => continue,
        };
        let time = row_time(&row)?;
        if time < previous_at || id.is_some_and(|id| id != expected_turn) {
            return None;
        }
        match record {
            TaskRecord::Start { .. } if started || progressed => return None,
            TaskRecord::Start { .. } => started = true,
            TaskRecord::Progress { .. } => progressed = true,
            TaskRecord::Terminal { .. } => {
                return later_turns_are_complete(&text[offset..], expected_turn, time);
            }
            TaskRecord::Other => unreachable!(),
        }
        previous_at = time;
    }
    None
}

/// The finite guard applies to unsupported native inspection after one newly observed,
/// otherwise consistent request and reply. Native evidence of competing work,
/// or an unmatched input keeps the guard active.
fn legacy_queued_idle(
    text: &str,
    minimum_time: u64,
    prompt: &[u8; 32],
    allow_direct_input: bool,
) -> Option<()> {
    let mut previous_at = minimum_time;
    let mut turn = None;
    let mut terminal = false;
    let mut user = false;
    let mut answer = false;
    for line in text.lines().filter(|line| !line.trim().is_empty()) {
        let row: Value = serde_json::from_str(line).ok()?;
        let record = task_record(&row);
        if matches!(record, TaskRecord::Other) {
            continue;
        }
        let time = row_time(&row)?;
        if terminal || time < previous_at {
            return None;
        }
        previous_at = time;
        match record {
            TaskRecord::Start {
                id,
                trigger,
                attribution_id,
                has_parent,
            } => {
                let id = id?;
                if turn.is_some()
                    || user
                    || trigger.is_some_and(|trigger| match trigger {
                        TaskTrigger::Queue => false,
                        TaskTrigger::User => !allow_direct_input,
                        TaskTrigger::Other => true,
                    })
                    || attribution_id.is_some_and(|attribution_id| attribution_id != id)
                    || has_parent
                {
                    return None;
                }
                turn = Some(id.to_owned());
            }
            TaskRecord::Terminal { id, outcome } => {
                if turn.as_deref() != Some(id?)
                    || !matches!(outcome, TaskOutcome::Completed(_))
                    || !user
                    || !answer
                {
                    return None;
                }
                terminal = true;
            }
            TaskRecord::Progress { id, message, .. } => {
                if id.is_some() && id != turn.as_deref() {
                    return None;
                }
                match message {
                    // Only the exact turn matcher can distinguish context from input.
                    Some(TaskMessage::EnvironmentContext { .. }) => return None,
                    Some(TaskMessage::User { text, .. }) => {
                        if user || !matches_prompt(text, prompt) {
                            return None;
                        }
                        user = true;
                    }
                    Some(TaskMessage::Assistant { text, .. }) => {
                        if !user || answer {
                            return None;
                        }
                        answer = text.is_some();
                    }
                    None => {}
                }
            }
            TaskRecord::Other => unreachable!(),
        }
    }
    (user && answer && (terminal || turn.is_none())).then_some(())
}

fn matches_prompt(text: Option<&str>, prompt: &[u8; 32]) -> bool {
    text.is_some_and(|text| hash(text) == *prompt)
}

fn later_turns_are_complete(text: &str, first_turn: &str, previous_at: u64) -> Option<()> {
    closed_native_turns(text, Some(first_turn), None, previous_at, |_| ())
}

fn closed_native_turns(
    text: &str,
    closed_turn: Option<&str>,
    leading_turn: Option<&ActiveTask>,
    minimum_time: u64,
    mut on_closed: impl FnMut(&str),
) -> Option<()> {
    let mut seen = closed_turn
        .into_iter()
        .chain(leading_turn.map(|turn| turn.id.as_str()))
        .map(str::to_owned)
        .collect::<HashSet<_>>();
    let mut active = leading_turn.map(|turn| (turn.id.clone(), None));
    let mut previous_at = leading_turn.map_or(minimum_time, |turn| turn.at);
    let mut offset = 0;
    for line in text.split_inclusive('\n') {
        let start = offset;
        offset += line.len();
        if line.trim().is_empty() {
            continue;
        }
        let row: Value = serde_json::from_str(line).ok()?;
        let record = task_record(&row);
        if matches!(record, TaskRecord::Other) {
            continue;
        }
        let time = row_time(&row)?;
        if time < previous_at {
            return None;
        }
        previous_at = time;
        match record {
            TaskRecord::Start { id, .. } => {
                let id = id?;
                if active.is_some() || !seen.insert(id.to_owned()) {
                    return None;
                }
                active = Some((id.to_owned(), Some(start)));
            }
            TaskRecord::Progress { id, .. } => {
                let (active_id, start) = active.as_ref()?;
                // Progress before a sampled start must identify the pre-cursor turn.
                if (id.is_none() && start.is_none())
                    || id.is_some_and(|id| id != active_id.as_str())
                {
                    return None;
                }
            }
            TaskRecord::Terminal { id, .. } => {
                let (active_id, start) = active.take()?;
                if id? != active_id.as_str() {
                    return None;
                }
                if let Some(start) = start {
                    on_closed(&text[start..offset]);
                } else {
                    // Earlier progress may have been recorded before the submission sample.
                    previous_at = previous_at.max(minimum_time);
                }
            }
            TaskRecord::Other => unreachable!(),
        }
    }
    active.is_none().then_some(())
}

/// A modern occupancy check can cover earlier accepted work, including a turn
/// already active at the stable submission cursor. Require its exact terminal
/// and validate the whole sequence before relying on a matched queued input.
fn completed_queued_input(
    text: &str,
    leading_turn: Option<&ActiveTask>,
    minimum_time: u64,
    prompt: &[u8; 32],
) -> bool {
    let mut matched = false;
    closed_native_turns(text, None, leading_turn, minimum_time, |turn| {
        matched |= !matched && completed_turn(turn, minimum_time, prompt).is_some();
    })
    .is_some()
        && matched
}

/// A coherent new native turn started from the queue with this body. An exact
/// native idle/empty probe is also required to establish safe queue admission.
#[derive(Clone, Copy, PartialEq, Eq)]
enum CompletedTurn {
    SingleInput,
    AdditionalInput,
    Silent,
    Aborted,
}

fn completed_turn(text: &str, submitted_at: u64, prompt: &[u8; 32]) -> Option<CompletedTurn> {
    let mut queued_turn = None;
    let mut input = None;
    let mut final_seen = false;
    let mut unphased_answer = None;
    let mut previous_at = submitted_at;
    let mut offset = 0;
    for line in text.split_inclusive('\n') {
        offset += line.len();
        if line.trim().is_empty() {
            continue;
        }
        let row: Value = serde_json::from_str(line).ok()?;
        let record = task_record(&row);
        if matches!(record, TaskRecord::Other) {
            continue;
        }
        let time = row_time(&row)?;
        if time < previous_at {
            return None;
        }
        previous_at = time;
        match record {
            TaskRecord::Start {
                id,
                trigger,
                attribution_id,
                has_parent,
            } => {
                let turn = id?;
                if queued_turn.is_some()
                    || !matches!(trigger, Some(TaskTrigger::Queue))
                    || attribution_id != Some(turn)
                    || has_parent
                {
                    return None;
                }
                queued_turn = Some(turn.to_owned());
            }
            TaskRecord::Terminal { id, outcome } => {
                let turn = id?;
                if queued_turn.as_deref() != Some(turn) {
                    return None;
                }
                let input = input?;
                let completed = match (outcome, unphased_answer) {
                    (TaskOutcome::Aborted, _) => CompletedTurn::Aborted,
                    (TaskOutcome::Completed(_), _) if final_seen => input,
                    (TaskOutcome::Completed(ReportedAnswer::Text(text)), Some(digest))
                        if hash(text) == digest =>
                    {
                        input
                    }
                    (TaskOutcome::Completed(ReportedAnswer::Null), None) => CompletedTurn::Silent,
                    (TaskOutcome::Completed(_), _) => return None,
                };
                later_turns_are_complete(&text[offset..], turn, previous_at)?;
                return Some(completed);
            }
            TaskRecord::Progress {
                id,
                message: Some(message),
                ..
            } => {
                let turn = id?;
                if queued_turn.as_deref() != Some(turn) {
                    return None;
                }
                match message {
                    TaskMessage::EnvironmentContext { id } => {
                        id?;
                        if input.is_some() {
                            return None;
                        }
                    }
                    TaskMessage::Assistant { phase, text } => {
                        if input.is_none() || final_seen {
                            return None;
                        }
                        match phase {
                            AnswerPhase::Final => final_seen = true,
                            AnswerPhase::Unphased => unphased_answer = text.map(hash),
                        }
                    }
                    TaskMessage::User { id, text } => {
                        id?;
                        input = Some(if input.is_none() {
                            if !matches_prompt(text, prompt) {
                                return None;
                            }
                            CompletedTurn::SingleInput
                        } else {
                            final_seen = false;
                            unphased_answer = None;
                            CompletedTurn::AdditionalInput
                        });
                    }
                }
            }
            TaskRecord::Progress { message: None, .. } => {}
            TaskRecord::Other => unreachable!(),
        }
    }
    None
}

fn hash(text: &str) -> [u8; 32] {
    Sha256::digest(text).into()
}

#[cfg(test)]
pub(crate) fn test_turn(timestamp: &str, id: &str, prompt: &str) -> [Value; 4] {
    use serde_json::json;
    [
        json!({"timestamp": timestamp, "type": "event_msg", "payload": {
            "type": "task_started", "turn_id": id,
            "turn_attribution": {"turn_id": id, "turn_trigger": "queue", "parent_turn_id": null}
        }}),
        json!({"timestamp": timestamp, "type": "response_item", "payload": {
            "type": "message", "role": "user", "id": format!("message-{id}"),
            "content": [{"type": "input_text", "text": prompt}],
            "internal_chat_message_metadata_passthrough": {"turn_id": id}
        }}),
        json!({"timestamp": timestamp, "type": "response_item", "payload": {
            "type": "message", "role": "assistant", "phase": "final_answer",
            "content": [{"type": "output_text", "text": "done"}],
            "internal_chat_message_metadata_passthrough": {"turn_id": id}
        }}),
        json!({"timestamp": timestamp, "type": "event_msg", "payload": {
            "type": "task_complete", "turn_id": id, "last_agent_message": "done"
        }}),
    ]
}

#[cfg(test)]
mod tests {
    use std::io::Write;

    use serde_json::json;

    use super::*;

    const TIME: &str = "2026-12-07T01:00:42.871Z";

    fn jsonl(rows: &[Value]) -> String {
        rows.iter().map(|row| format!("{row}\n")).collect()
    }

    #[test]
    fn codex_prompt_completion_requires_one_new_exact_native_turn() {
        let submitted_at = parse_iso8601_unix_millis(TIME).unwrap();
        let expected = hash("prompt");
        let exact = test_turn(TIME, "turn", "prompt");
        assert!(completed_turn(&jsonl(&exact), submitted_at, &expected).is_some());

        let mut steered = exact.to_vec();
        let mut input = test_turn(TIME, "turn", "steered prompt")[1].clone();
        input["payload"]["id"] = json!("explicit-steer-item");
        steered.insert(2, input);
        assert!(
            completed_turn(&jsonl(&steered), submitted_at, &expected)
                == Some(CompletedTurn::AdditionalInput)
        );
        assert!(legacy_queued_idle(&jsonl(&steered), submitted_at, &expected, true).is_none());

        let mut phase_less = exact.clone();
        phase_less[2]["payload"]
            .as_object_mut()
            .unwrap()
            .remove("phase");
        assert!(completed_turn(&jsonl(&phase_less), submitted_at, &expected).is_some());
        phase_less[3]["payload"]["last_agent_message"] = json!("different");

        let mut wrong_item_turn = exact.clone();
        wrong_item_turn[1]["payload"]["internal_chat_message_metadata_passthrough"]["turn_id"] =
            json!("another-turn");
        let mut wrong_terminal_turn = exact.clone();
        wrong_terminal_turn[3]["payload"]["turn_id"] = json!("another-turn");
        let mut typed_locally = exact.clone();
        typed_locally[0]["payload"]["turn_attribution"]["turn_trigger"] = json!("user");
        let mut competing_turns = test_turn(TIME, "unrelated", "distinct").to_vec();
        competing_turns.extend(exact.iter().cloned());
        let mut later_complete = exact.to_vec();
        later_complete.extend(test_turn(TIME, "second", "prompt"));
        assert!(completed_turn(&jsonl(&later_complete), submitted_at, &expected).is_some());
        let mut reused_turn_id = exact.to_vec();
        reused_turn_id.extend(test_turn(TIME, "turn", "prompt"));
        let mut busy_afterward = exact.to_vec();
        busy_afterward.push(test_turn(TIME, "second", "another")[0].clone());
        let mut no_answer = exact.to_vec();
        no_answer.remove(2);
        let mut silent = no_answer.clone();
        silent[2]["payload"]["last_agent_message"] = Value::Null;
        assert!(
            completed_turn(&jsonl(&silent), submitted_at, &expected) == Some(CompletedTurn::Silent)
        );
        silent[2]["payload"]
            .as_object_mut()
            .unwrap()
            .remove("last_agent_message");

        for (name, rows) in [
            ("terminal disagrees", phase_less.as_slice()),
            (
                "old identical prompt",
                &test_turn("2026-12-07T01:00:41Z", "old", "prompt"),
            ),
            ("user points to another turn", &wrong_item_turn),
            ("terminal points to another turn", &wrong_terminal_turn),
            ("identical local input", &typed_locally),
            ("unknown first turn", &competing_turns),
            ("reused turn id", &reused_turn_id),
            ("active newer work", &busy_afterward),
            ("no final response", &no_answer),
            ("missing terminal answer field", &silent),
            ("unfinished", &exact[..3]),
        ] {
            assert!(
                completed_turn(&jsonl(rows), submitted_at, &expected).is_none(),
                "{name}"
            );
        }
    }

    #[test]
    fn codex_prompt_completion_matches_the_input_after_native_environment_context() {
        let submitted_at = parse_iso8601_unix_millis(TIME).unwrap();
        let [start, user, mut answer, terminal] = test_turn(TIME, "turn", "prompt");
        answer["payload"].as_object_mut().unwrap().remove("phase");
        let environment = "<environment_context>\n  <cwd>/repo</cwd>\n</environment_context>";
        let context = json!({"timestamp": TIME, "type": "response_item", "payload": {
            "type": "message", "role": "user", "id": "context",
            "content": [{"type": "input_text", "text": environment}],
            "internal_chat_message_metadata_passthrough": {
                "turn_id": "turn", "content_item_kinds": ["environments.environment_context"],
                "content_item_metadata": [{"provenance": {"type": "harness", "hook": false}}]
            }
        }});
        let rows = [start, context, user, answer, terminal];
        let matches = |rows: &[Value], prompt: &str| {
            completed_queued_input(&jsonl(rows), None, submitted_at, &hash(prompt))
        };
        assert!(matches(&rows, "prompt"));
        assert!(!matches(&rows, environment));
        assert!(!matches(&rows, "different"));
        assert!(!matches(&rows[..4], "prompt"));
        assert!(legacy_queued_idle(&jsonl(&rows), submitted_at, &hash("prompt"), true).is_none());
        let mut no_prompt = rows.to_vec();
        no_prompt.remove(2);
        assert!(!matches(&no_prompt, "prompt"));
        let mut wrong_reply = rows.clone();
        wrong_reply[4]["payload"]["last_agent_message"] = json!("different");
        assert!(!matches(&wrong_reply, "prompt"));

        // A real user can type the exact same text. It must still count as the first input.
        assert!(matches(&test_turn(TIME, "turn", environment), environment));
        for (path, value) in [
            ("/turn_id", json!("other")),
            ("/content_item_kinds/0", json!("user.text")),
            ("/content_item_metadata/0/provenance/type", json!("user")),
            ("/content_item_metadata/0/provenance/hook", json!(true)),
        ] {
            let mut changed = rows.clone();
            let metadata = &mut changed[1]["payload"]["internal_chat_message_metadata_passthrough"];
            *metadata.pointer_mut(path).unwrap() = value;
            assert!(!matches(&changed, "prompt"), "{path}");
        }
    }

    #[test]
    fn codex_prompt_completion_modern_probe_covers_overlapping_admissions() {
        let submitted_at = parse_iso8601_unix_millis(TIME).unwrap();
        let expected = hash("second submission");
        let preceding = test_turn(TIME, "first", "first submission");
        let matching = test_turn(TIME, "second", "second submission");
        let mut rows = preceding.to_vec();
        rows.extend(matching.clone());
        let text = jsonl(&rows);
        assert!(completed_queued_input(&text, None, submitted_at, &expected));
        assert!(completed_turn(&text, submitted_at, &expected).is_none());
        assert!(legacy_queued_idle(&text, submitted_at, &expected, true).is_none());

        rows.remove(3);
        assert!(!completed_queued_input(
            &jsonl(&rows),
            None,
            submitted_at,
            &expected
        ));
        rows.insert(3, preceding[3].clone());
        rows.push(test_turn(TIME, "later", "different")[0].clone());
        assert!(!completed_queued_input(
            &jsonl(&rows),
            None,
            submitted_at,
            &expected
        ));
    }

    #[test]
    fn codex_prompt_completion_validates_the_pre_cursor_active_turn() {
        let tmp = tempfile::TempDir::new().unwrap();
        let path = tmp.path().join("rollout.jsonl");
        let expected = hash("second submission");
        let earlier_time = "2026-12-07T01:00:42.870Z";
        let finished = test_turn(earlier_time, "finished", "finished submission");
        let earlier = test_turn(earlier_time, "earlier", "second submission");
        let matching = test_turn(TIME, "matching", "second submission");
        fs::write(
            &path,
            format!(
                "{}{}{}",
                jsonl(&[json!({"type":"session_meta","payload":{"id":"exact"}})]),
                jsonl(&finished),
                jsonl(&earlier[..2])
            ),
        )
        .unwrap();
        let legacy = Completion::queued(
            Some(Submission {
                baseline: Baseline::Existing(Cursor::capture(&path, "exact").unwrap()),
                submitted_at: parse_iso8601_unix_millis(TIME).unwrap(),
            }),
            "second submission",
            None,
        );
        let submission = legacy.submission.as_ref().unwrap();
        let Baseline::Existing(cursor) = &submission.baseline else {
            panic!("expected an append cursor");
        };
        let active = cursor.active_turn.as_ref().unwrap();
        assert_eq!(active.id, "earlier");
        assert_eq!(active.at, parse_iso8601_unix_millis(earlier_time).unwrap());
        let mut file = File::options().append(true).open(&path).unwrap();
        file.write_all(jsonl(&earlier[2..]).as_bytes()).unwrap();
        file.write_all(jsonl(&matching).as_bytes()).unwrap();
        let suffix = read_new_records(&path, "exact", submission).unwrap();
        assert!(matches!(suffix.span, Span::Contiguous));
        let submitted_at = suffix.span.minimum_time(submission.submitted_at).unwrap();
        let can_complete =
            |text: &str| completed_queued_input(text, Some(active), submitted_at, &expected);
        assert!(can_complete(&suffix.text));
        assert!(can_complete(&format!(
            "{}{}",
            jsonl(&earlier[3..]),
            jsonl(&matching)
        )));
        assert!(!legacy.observed(path.to_str().unwrap(), "exact", true));
        assert!(!completed_queued_input(
            &suffix.text,
            None,
            submitted_at,
            &expected
        ));

        let mut wrong_progress = earlier[2].clone();
        wrong_progress["payload"]["internal_chat_message_metadata_passthrough"]["turn_id"] =
            json!("other");
        let mut missing_progress = earlier[2].clone();
        missing_progress["payload"]["internal_chat_message_metadata_passthrough"] = Value::Null;
        let mut wrong_terminal = earlier[3].clone();
        wrong_terminal["payload"]["turn_id"] = json!("other");
        let mut missing_terminal = earlier[3].clone();
        missing_terminal["payload"]["turn_id"] = Value::Null;
        let mut regressed_terminal = earlier[3].clone();
        regressed_terminal["timestamp"] = json!("2026-12-07T01:00:42.869Z");
        for fragment in [
            vec![earlier[2].clone()],
            vec![wrong_progress, earlier[3].clone()],
            vec![missing_progress, earlier[3].clone()],
            vec![wrong_terminal],
            vec![missing_terminal],
            vec![regressed_terminal],
        ] {
            assert!(!can_complete(&format!(
                "{}{}",
                jsonl(&fragment),
                jsonl(&matching)
            )));
        }
        assert!(!can_complete(&jsonl(&earlier[2..])));
        assert!(!can_complete(&format!(
            "{}{}",
            jsonl(&earlier[2..]),
            jsonl(&test_turn(TIME, "earlier", "second submission"))
        )));
        assert!(!can_complete(&format!(
            "{}{}",
            jsonl(&earlier[2..]),
            jsonl(&test_turn(earlier_time, "matching", "second submission"))
        )));
    }

    #[test]
    fn codex_prompt_completion_requires_consistent_progress_in_a_truncated_cursor() {
        let tmp = tempfile::TempDir::new().unwrap();
        let path = tmp.path().join("rollout.jsonl");
        let header = json!({"type":"session_meta","payload":{"id":"exact"}});
        let padding = json!({
            "type":"event_msg",
            "payload":{"type":"token_count","padding":"x".repeat(ACTIVITY_BYTES as usize)}
        });
        let preceding = test_turn(TIME, "preceding", "earlier prompt");
        let other = test_turn(TIME, "other", "other prompt");
        let mut unbound = preceding[2].clone();
        unbound["payload"]["internal_chat_message_metadata_passthrough"] = Value::Null;
        let mut malformed = preceding[2].clone();
        malformed["payload"]["internal_chat_message_metadata_passthrough"]["turn_id"] = json!(7);
        let mut later = preceding[2].clone();
        later["timestamp"] = json!("2026-12-07T01:00:42.872Z");

        for (name, truncated, rows, binds) in [
            ("full file without start", false, vec![&preceding[2]], false),
            (
                "truncated progress",
                true,
                vec![&preceding[1], &preceding[2]],
                true,
            ),
            ("absent ID", true, vec![&unbound], false),
            ("malformed ID", true, vec![&preceding[2], &malformed], false),
            (
                "conflicting ID",
                true,
                vec![&other[2], &preceding[2]],
                false,
            ),
            (
                "terminal then progress",
                true,
                vec![&preceding[3], &preceding[2]],
                false,
            ),
            (
                "progress then terminal",
                true,
                vec![&preceding[2], &preceding[3]],
                false,
            ),
            (
                "regressing timestamp",
                true,
                vec![&later, &preceding[2]],
                false,
            ),
        ] {
            let mut file = File::create(&path).unwrap();
            writeln!(file, "{header}").unwrap();
            if truncated {
                writeln!(file, "{}\n{padding}", preceding[0]).unwrap();
            }
            for row in rows {
                writeln!(file, "{row}").unwrap();
            }
            drop(file);
            let cursor = Cursor::capture(&path, "exact").unwrap();
            assert_eq!(
                cursor.active_turn,
                binds.then(|| ActiveTask {
                    id: "preceding".into(),
                    at: parse_iso8601_unix_millis(TIME).unwrap(),
                }),
                "{name}",
            );
            assert_eq!(observe_task_state(&path, "exact"), None, "{name}");
        }
    }

    #[test]
    fn codex_prompt_completion_preserves_latest_progress_time_in_a_truncated_cursor() {
        let newest_time = "2026-12-07T01:00:42.875Z";
        let preceding = test_turn(TIME, "preceding", "earlier prompt");
        let mut unbound = preceding[2].clone();
        unbound["timestamp"] = json!(newest_time);
        unbound["payload"]["internal_chat_message_metadata_passthrough"] = Value::Null;
        let leading = cursor_active_turn(&jsonl(&[preceding[2].clone(), unbound]), true).unwrap();
        let minimum_time = parse_iso8601_unix_millis(newest_time).unwrap();
        let queued = test_turn("2026-12-07T01:00:42.877Z", "queued", "queued prompt");
        let prompt = hash("queued prompt");
        for (terminal_time, completes) in [
            ("2026-12-07T01:00:42.874Z", false),
            ("2026-12-07T01:00:42.876Z", true),
        ] {
            let mut terminal = preceding[3].clone();
            terminal["timestamp"] = json!(terminal_time);
            let mut suffix = vec![terminal];
            suffix.extend(queued.iter().cloned());
            assert_eq!(
                completed_queued_input(&jsonl(&suffix), Some(&leading), minimum_time, &prompt),
                completes,
                "terminal at {terminal_time}",
            );
        }
    }

    #[test]
    fn codex_prompt_completion_rejects_pre_cursor_native_turn_id_reuse() {
        let tmp = tempfile::TempDir::new().unwrap();
        let path = tmp.path().join("rollout.jsonl");
        let earlier_time = "2026-12-07T01:00:42.870Z";
        let finished = test_turn(earlier_time, "reused", "finished submission");
        let leading = test_turn(earlier_time, "reused", "leading submission");
        let queued = test_turn(TIME, "queued", "queued submission");
        let submitted_at = parse_iso8601_unix_millis(TIME).unwrap();
        let expected = hash("queued submission");
        for conflict in [
            &finished[..],
            &finished[..1],
            &finished[1..2],
            &finished[3..],
        ] {
            fs::write(
                &path,
                format!(
                    "{}{}{}",
                    jsonl(&[json!({"type":"session_meta","payload":{"id":"exact"}})]),
                    jsonl(conflict),
                    jsonl(&leading[..2])
                ),
            )
            .unwrap();
            assert!(matches!(
                observe_task_state(&path, "exact"),
                Some(TaskState::Active(ActiveTask { id, .. })) if id == "reused"
            ));
            let cursor = Cursor::capture(&path, "exact").unwrap();
            assert!(cursor.active_turn.is_none(), "conflict: {conflict:?}");
            let submission = Submission {
                baseline: Baseline::Existing(cursor),
                submitted_at,
            };
            let mut file = File::options().append(true).open(&path).unwrap();
            file.write_all(jsonl(&leading[2..]).as_bytes()).unwrap();
            file.write_all(jsonl(&queued).as_bytes()).unwrap();
            let suffix = read_new_records(&path, "exact", &submission).unwrap();
            let Baseline::Existing(cursor) = &submission.baseline else {
                panic!("expected an append cursor");
            };
            assert!(!completed_queued_input(
                &suffix.text,
                cursor.active_turn.as_ref(),
                submitted_at,
                &expected
            ));
        }
    }

    #[test]
    fn codex_prompt_completion_matches_only_exact_native_aborts() {
        let submitted_at = parse_iso8601_unix_millis(TIME).unwrap();
        let expected = hash("prompt");
        let turn = test_turn(TIME, "turn", "prompt");
        let terminal = json!({"timestamp":TIME,"type":"event_msg","payload":{
            "type":"turn_aborted","turn_id":"turn","reason":"interrupted"
        }});
        let completed = jsonl(&[turn[0].clone(), turn[1].clone(), terminal.clone()]);
        assert!(
            completed_turn(&completed, submitted_at, &expected) == Some(CompletedTurn::Aborted)
        );
        assert!(completed_queued_input(
            &completed,
            None,
            submitted_at,
            &expected
        ));
        assert!(legacy_queued_idle(&completed, submitted_at, &expected, true).is_none());
        let terminal_only = jsonl(std::slice::from_ref(&terminal));
        assert!(steer_completed(&terminal_only, submitted_at, "turn").is_some());
        assert!(steer_completed(&terminal_only, submitted_at, "other").is_none());

        let mut wrong_terminal = terminal.clone();
        wrong_terminal["payload"]["turn_id"] = json!("other");
        for rows in [
            vec![turn[0].clone(), terminal.clone()],
            vec![turn[0].clone(), turn[1].clone(), wrong_terminal],
            vec![
                turn[0].clone(),
                test_turn(TIME, "turn", "different")[1].clone(),
                terminal.clone(),
            ],
        ] {
            assert!(!completed_queued_input(
                &jsonl(&rows),
                None,
                submitted_at,
                &expected
            ));
        }
        for later in ["later", "turn"] {
            let start = test_turn(TIME, later, "different")[0].clone();
            let text = format!("{completed}{}", jsonl(std::slice::from_ref(&start)));
            assert!(!completed_queued_input(
                &text,
                None,
                submitted_at,
                &expected
            ));
            assert!(
                steer_completed(&jsonl(&[terminal.clone(), start]), submitted_at, "turn").is_none()
            );
        }
    }

    #[test]
    fn codex_prompt_completion_direct_input_is_legacy_only_without_a_receipt() {
        let submitted_at = parse_iso8601_unix_millis(TIME).unwrap();
        let expected = hash("hosted fallback");
        let mut rows = test_turn(TIME, "turn", "hosted fallback");
        rows[0]["payload"]["turn_attribution"]["turn_trigger"] = json!("user");
        let text = jsonl(&rows);
        assert!(!completed_queued_input(
            &text,
            None,
            submitted_at,
            &expected
        ));
        assert!(legacy_queued_idle(&text, submitted_at, &expected, false).is_none());
        assert!(legacy_queued_idle(&text, submitted_at, &expected, true).is_some());
    }

    #[test]
    fn codex_prompt_completion_checks_the_exact_rollout_append_boundary() {
        let tmp = tempfile::TempDir::new().unwrap();
        let path = tmp.path().join("rollout.jsonl");
        let header = json!({"timestamp":TIME,"type":"session_meta","payload":{"id":"thread"}});
        let old_turn = test_turn(TIME, "old", "prompt");
        let before = jsonl(&[header]);
        fs::write(&path, &before).unwrap();
        let file = File::options().append(true).open(&path).unwrap();
        // The display window would drop this history, but the append cursor still names
        // the byte immediately preceding the sent turn.
        file.set_len(TRANSCRIPT_READ_MAX_BYTES + 20).unwrap();
        writeln!(&file, "\n{}", jsonl(&old_turn)).unwrap();
        let cursor = Cursor::capture(&path, "thread").unwrap();
        assert!(matches!(
            Cursor::capture(&path, "other-thread"),
            Err(CaptureError::WrongThread)
        ));
        let completion = Completion::queued(
            Some(Submission {
                baseline: Baseline::Existing(cursor),
                submitted_at: parse_iso8601_unix_millis(TIME).unwrap(),
            }),
            "prompt",
            None,
        );
        let path_str = path.to_str().unwrap();
        assert!(!completion.observed(path_str, "thread", false));
        let new_turn = test_turn(TIME, "new", "prompt");
        write!(&file, "{}", jsonl(&new_turn)).unwrap();
        assert!(!completion.observed(path_str, "thread", false));
        assert!(completion.observed(path_str, "thread", true));

        let mut same_file = File::options().write(true).open(&path).unwrap();
        let wrong_header = before.replace("thread", "wrong!");
        same_file.write_all(wrong_header.as_bytes()).unwrap();
        assert!(!completion.observed(path_str, "thread", true));
        same_file.seek(SeekFrom::Start(0)).unwrap();
        same_file.write_all(before.as_bytes()).unwrap();
        assert!(completion.observed(path_str, "thread", true));

        let other = tmp.path().join("replacement.jsonl");
        fs::write(&other, before + &jsonl(&new_turn)).unwrap();
        fs::rename(other, &path).unwrap();
        assert!(!completion.observed(path_str, "thread", true));
    }

    #[test]
    fn codex_prompt_completion_recovers_a_bounded_split_append() {
        let tmp = tempfile::TempDir::new().unwrap();
        let path = tmp.path().join("rollout.jsonl");
        fs::write(
            &path,
            jsonl(&[json!({"type":"session_meta","payload":{"id":"exact"}})]),
        )
        .unwrap();
        let submission = Submission {
            baseline: Baseline::Existing(Cursor::capture(&path, "exact").unwrap()),
            submitted_at: parse_iso8601_unix_millis(TIME).unwrap() - 1,
        };
        let mut file = File::options().append(true).open(&path).unwrap();
        let turn = test_turn(TIME, "turn", "prompt");
        file.write_all(jsonl(&turn[..2]).as_bytes()).unwrap();
        // A record spans the discarded middle of the bounded read. Its incomplete
        // fragments are skipped without reading or allocating the sparse region.
        write!(file, "{{\"type\":\"tool_record\",\"payload\":\"").unwrap();
        file.set_len(file.metadata().unwrap().len() + TRANSCRIPT_READ_MAX_BYTES)
            .unwrap();
        writeln!(file, "\"}}").unwrap();
        file.write_all(jsonl(&turn[2..]).as_bytes()).unwrap();
        let suffix = read_new_records(&path, "exact", &submission).unwrap();
        assert!(matches!(suffix.span, Span::Gapped(_)));
        assert!(suffix.text.len() < (RECOVERY_BYTES * 2) as usize);
        assert!(
            completed_turn(&suffix.text, submission.submitted_at + 1, &hash("prompt"))
                == Some(CompletedTurn::SingleInput)
        );
        writeln!(file, "{}", test_turn(TIME, "later", "different")[0]).unwrap();
        let active = read_new_records(&path, "exact", &submission).unwrap();
        assert!(
            completed_turn(&active.text, submission.submitted_at + 1, &hash("prompt")).is_none()
        );
        write!(file, "{{").unwrap();
        assert!(read_new_records(&path, "exact", &submission).is_none());
    }

    #[test]
    fn codex_prompt_completion_time_bounds_a_recovered_source() {
        let tmp = tempfile::TempDir::new().unwrap();
        let path = tmp.path().join("rollout.jsonl");
        let path_str = path.to_str().unwrap();
        let header = json!({"timestamp":"2000-01-01T00:00:00Z","type":"session_meta","payload":{"id":"exact"}});
        fs::write(&path, format!("{header}\n{{")).unwrap();
        let mut submission = Submission::capture(Some(path_str), "exact");
        assert!(matches!(
            submission.baseline,
            Baseline::Unavailable(Some(_))
        ));
        submission.submitted_at = parse_iso8601_unix_millis(TIME).unwrap();
        let mut file = File::options().append(true).open(&path).unwrap();
        writeln!(file, "}}").unwrap();
        file.write_all(jsonl(&test_turn(TIME, "too-old", "prompt")).as_bytes())
            .unwrap();
        assert!(read_new_records(&path, "exact", &submission).is_none());
        let undiscovered = Submission {
            baseline: Baseline::Missing,
            submitted_at: submission.submitted_at,
        };
        let header = json!({"timestamp":TIME,"type":"session_meta","payload":{"id":"exact"}});
        let old = test_turn(TIME, "too-old", "prompt");
        fs::write(&path, format!("{header}\n{}", jsonl(&old))).unwrap();
        assert!(read_new_records(&path, "exact", &undiscovered).is_none());
        let recent = test_turn("2026-12-07T01:00:43Z", "recent", "prompt");
        fs::write(
            &path,
            format!("{header}\n{}{}", jsonl(&old), jsonl(&recent)),
        )
        .unwrap();
        let suffix = read_new_records(&path, "exact", &submission).unwrap();
        assert!(!suffix.text.contains("too-old"));
        assert!(matches!(suffix.span, Span::TimeBounded));
        assert!(
            completed_turn(&suffix.text, submission.submitted_at + 1, &hash("prompt")).is_some()
        );
        let newly_seen = read_new_records(&path, "exact", &undiscovered).unwrap();
        assert!(
            completed_turn(
                &newly_seen.text,
                undiscovered.submitted_at + 1,
                &hash("prompt")
            )
            .is_some()
        );

        let replacement = tmp.path().join("replacement.jsonl");
        fs::write(&replacement, format!("{header}\n{}", jsonl(&recent))).unwrap();
        fs::rename(replacement, &path).unwrap();
        assert!(read_new_records(&path, "exact", &submission).is_none());
    }

    #[test]
    fn codex_prompt_completion_new_header_does_not_anchor_equal_time_records() {
        let tmp = tempfile::TempDir::new().unwrap();
        let path = tmp.path().join("rollout.jsonl");
        let path_str = path.to_str().unwrap();
        let strictly_later = "2026-12-07T01:00:42.872Z";
        let header =
            json!({"timestamp":strictly_later,"type":"session_meta","payload":{"id":"exact"}});
        let expected = hash("prompt");
        let legacy = Completion::queued(
            Some(Submission {
                baseline: Baseline::Missing,
                submitted_at: parse_iso8601_unix_millis(TIME).unwrap(),
            }),
            "prompt",
            None,
        );
        let submission = legacy.submission.as_ref().unwrap();
        for (timestamp, completed) in [(TIME, false), (strictly_later, true)] {
            let turn = test_turn(timestamp, "turn", "prompt");
            fs::write(&path, format!("{header}\n{}", jsonl(&turn))).unwrap();
            let suffix = read_new_records(&path, "exact", submission).unwrap();
            assert!(matches!(suffix.span, Span::TimeBounded));
            let minimum_time = suffix.span.minimum_time(submission.submitted_at).unwrap();
            assert_eq!(
                completed_queued_input(&suffix.text, None, minimum_time, &expected),
                completed
            );
            assert_eq!(legacy.observed(path_str, "exact", true), completed);
            assert!(!legacy.observed(path_str, "exact", false));
        }
    }

    #[test]
    fn codex_prompt_completion_activity_and_confirmed_steer() {
        let tmp = tempfile::TempDir::new().unwrap();
        let path = tmp.path().join("rollout.jsonl");
        let (thread, turn) = ("thread", "turn");
        let path_str = path.to_str().unwrap();
        let now = fl_exec::stamp::now().to_string();
        let rows = test_turn(&now, turn, "prompt");
        fs::write(
            &path,
            jsonl(&[
                json!({"type":"session_meta","payload":{"id":thread}}),
                rows[0].clone(),
            ]),
        )
        .unwrap();
        assert!(is_working(path_str, thread));
        assert!(!is_working(path_str, "different-thread"));
        let submission = Submission::capture(Some(path_str), thread);
        let mut terminal = rows[3].clone();
        terminal["timestamp"] = json!(fl_exec::stamp::now().to_string());
        writeln!(
            File::options().append(true).open(&path).unwrap(),
            "{terminal}"
        )
        .unwrap();
        assert!(!is_working(path_str, thread));
        assert!(
            Completion::steered(Some(submission), turn.into()).observed(path_str, thread, false)
        );
    }

    #[test]
    fn codex_prompt_activity_requires_recent_evidence_for_the_same_task() {
        let tmp = tempfile::TempDir::new().unwrap();
        let path = tmp.path().join("rollout.jsonl");
        let path_str = path.to_str().unwrap();
        let now = fl_exec::stamp::now().to_string();
        let old = test_turn("2000-01-01T00:00:00Z", "old", "prompt");
        let mut progress = old[1].clone();
        progress["timestamp"] = json!(now);
        let header = json!({"type":"session_meta","payload":{"id":"exact"}});
        let housekeeping = json!({
            "timestamp":now, "type":"event_msg", "payload":{"type":"token_count"}
        });
        fs::write(
            &path,
            jsonl(&[header.clone(), old[0].clone(), housekeeping]),
        )
        .unwrap();
        assert!(!is_working(path_str, "exact"));

        fs::write(
            &path,
            jsonl(&[header.clone(), old[0].clone(), progress.clone()]),
        )
        .unwrap();
        assert!(is_working(path_str, "exact"));

        let wrong_terminal = test_turn(&now, "other", "unrelated")[3].clone();
        fs::write(
            &path,
            jsonl(&[
                header.clone(),
                old[0].clone(),
                progress.clone(),
                wrong_terminal,
            ]),
        )
        .unwrap();
        assert!(!is_working(path_str, "exact"));
        assert_eq!(queue_busy(path_str, "exact"), None);

        let mut terminal = old[3].clone();
        terminal["timestamp"] = json!(now);
        fs::write(&path, jsonl(&[header, old[0].clone(), progress, terminal])).unwrap();
        assert!(!is_working(path_str, "exact"));
        assert_eq!(queue_busy(path_str, "exact"), Some(false));
    }

    #[test]
    fn codex_prompt_completion_legacy_requires_a_new_consistent_idle_suffix() {
        let tmp = tempfile::TempDir::new().unwrap();
        let path = tmp.path().join("rollout.jsonl");
        let path_str = path.to_str().unwrap();
        let header = json!({"timestamp":"2000-01-01T00:00:00Z","type":"session_meta","payload":{"id":"exact"}});
        let completion = |path| {
            let mut submission = Submission::capture(path, "exact");
            submission.submitted_at = parse_iso8601_unix_millis(TIME).unwrap() - 1;
            Completion::queued(Some(submission), "prompt", None)
        };
        let unavailable = completion(Some(path_str));
        let missing = completion(None);
        fs::write(&path, jsonl(std::slice::from_ref(&header))).unwrap();
        let existing = completion(Some(path_str));
        let mut legacy = test_turn(TIME, "turn", "prompt");
        legacy[0]["payload"]["turn_attribution"] = Value::Null;
        legacy[1]["payload"]["internal_chat_message_metadata_passthrough"] = Value::Null;

        for completion in [&existing, &missing, &unavailable] {
            assert!(!completion.observed(path_str, "exact", true));
        }
        let mut file = File::options().append(true).open(&path).unwrap();
        file.write_all(jsonl(&legacy).as_bytes()).unwrap();
        for completion in [&existing, &missing, &unavailable] {
            assert!(!completion.observed(path_str, "exact", false));
            assert!(completion.observed(path_str, "exact", true));
            assert!(!completion.observed(path_str, "other", true));
        }
        writeln!(file, "{}", test_turn(TIME, "later-turn", "other prompt")[0]).unwrap();
        assert!(!existing.observed(path_str, "exact", true));
        assert!(!unavailable.observed(path_str, "exact", true));
    }
}
