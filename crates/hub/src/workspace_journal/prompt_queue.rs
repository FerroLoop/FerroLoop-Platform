//! The Hub owns one durable prompt queue journal per workspace, independent
//! of the Codex direct-attempt ledger. A snapshot is a record of intent, never authority
//! to write to a vendor. The queue mutex serializes writes within this Hub.
//! A private directory lock excludes a second Hub for the lifetime of the writer.

use super::{
    LockMode, PrivateDirectory, Workspace, append_suffix, check_restore_guard,
    verify_private_ancestors,
};
use crate::acp_queue::{
    AcpQueueBinding, AcpWireAdmission, MAX_RETIRED_ACP_PROMPTS, MAX_WIRE_ADMISSIONS,
};
use crate::{
    MAX_HUB_QUEUED_PROMPTS, MAX_QUEUED_PROMPT_BYTES, MAX_SESSION_QUEUED_PROMPTS, PromptQueueState,
    PromptSource, QueuedDeliveryState, QueuedOperatorPrompt, REFUSED_PROMPT_RETENTION, stamp,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::ffi::CStr;
use std::io::{self, Read};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

const BEFORE_CLEAR: &CStr = c"before-clear.json";
const RETIRING_CLEAR: &CStr = c"retiring-clear.json";
const FILE: &CStr = c"queue.json";
const VERSION: u8 = 1;
// Two copies of each prompt (display and effective text), plus JSON and metadata.
// Refuse unusually large encodings before acknowledging an admission.
const MAX_BYTES: usize =
    3 * (MAX_HUB_QUEUED_PROMPTS + MAX_RETIRED_ACP_PROMPTS) * MAX_QUEUED_PROMPT_BYTES;

#[derive(Default)]
pub(crate) struct QueueJournal {
    slot: PathBuf,
    writer: Option<PrivateDirectory>,
    failed: bool,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Image<T> {
    version: u8,
    slot: Vec<u8>,
    next_seq: u64,
    rows: Vec<Row<T>>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    acp_wire_admissions: Vec<AcpWireAdmission>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Row<T> {
    seq: u64,
    item: T,
    archived_until_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    acp_binding: Option<AcpQueueBinding>,
    // These may fence alias reuse. Never turn these names back into a registration.
    aliases: BTreeSet<String>,
}

fn invalid() -> io::Error {
    io::Error::other("invalid operator queue snapshot")
}

fn now_ms() -> u64 {
    stamp::now().unix_millis() as u64
}

impl std::fmt::Debug for QueueJournal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("QueueJournal")
            .field("writer", &self.writer.is_some())
            .field("failed", &self.failed)
            .finish_non_exhaustive()
    }
}

impl QueueJournal {
    fn path(&self) -> PathBuf {
        append_suffix(&self.slot, ".operator-queue")
    }

    fn open(
        &mut self,
        store_path: &Path,
    ) -> io::Result<Option<(Image<QueuedOperatorPrompt>, bool)>> {
        // Both recognized Store names denote the same workspace. Resolve the
        // parent only so a later Store checkpoint or replacement keeps the FIFO.
        let store = fl_store::physical_path(store_path, fl_store::BackendKind::Ferro);
        self.slot = match Workspace::logical_path(&store) {
            Ok(slot) => slot,
            Err(err) if err.kind() == io::ErrorKind::NotFound => std::path::absolute(store)?,
            Err(err) => return Err(err),
        };
        let Some((writer, _)) = PrivateDirectory::open(self.path(), false)? else {
            return Ok(None);
        };
        verify_private_ancestors(self.slot.parent().ok_or_else(invalid)?)?;
        writer.lock(LockMode::Exclusive)?;
        // A failed rollback and an interrupted cleanup after commit leave
        // identical evidence. Neither image is safe to select automatically.
        match writer.open_private(RETIRING_CLEAR) {
            Ok(_) => {
                return Err(io::Error::other(
                    "operator queue clear indeterminate; reconcile retiring-clear.json and queue.json",
                ));
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
        let (file, interrupted) = match writer.open_private(BEFORE_CLEAR) {
            Ok(file) => (file, true),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                (writer.open_private(FILE)?, false)
            }
            Err(error) => return Err(error),
        };
        let mut bytes = Vec::new();
        file.take((MAX_BYTES + 1) as u64).read_to_end(&mut bytes)?;
        if bytes.len() > MAX_BYTES {
            return Err(invalid());
        }
        let image: Image<QueuedOperatorPrompt> = serde_json::from_slice(&bytes)?;
        if image.version != VERSION || image.slot != self.slot.as_os_str().as_bytes() {
            return Err(invalid());
        }
        self.writer = Some(writer);
        Ok(Some((image, interrupted)))
    }

    /// A Hub started before another writer's first admission must not send
    /// straight past its unseen queue, even on an otherwise idle session.
    pub(crate) fn current_writer(&self) -> bool {
        match &self.writer {
            Some(writer) => writer.verify_link().is_ok(),
            None => {
                matches!(self.path().symlink_metadata(), Err(error) if error.kind() == io::ErrorKind::NotFound)
            }
        }
    }

    /// Do not take over an image another Hub published after our startup.
    fn writer(&mut self) -> io::Result<&PrivateDirectory> {
        if self.failed {
            return Err(invalid());
        }
        if self.writer.is_none() {
            let parent = self.slot.parent().ok_or_else(invalid)?;
            if !parent.exists() {
                fl_store::private::create_private_dir_all(parent)?;
            }
            if Workspace::logical_path(&self.slot)? != self.slot {
                return Err(invalid());
            }
            let (writer, created) =
                PrivateDirectory::open(self.path(), true)?.ok_or_else(invalid)?;
            if !created {
                return Err(invalid());
            }
            writer.lock(LockMode::Exclusive)?;
            self.writer = Some(writer);
        }
        let writer = self.writer.as_ref().ok_or_else(invalid)?;
        writer.verify_link()?;
        check_restore_guard(&self.slot)?;
        Ok(writer)
    }
}

impl PromptQueueState {
    pub(crate) fn recover(store: &Path) -> Self {
        let mut queue = Self::default();
        let recovered = queue.journal.open(store).and_then(|image| {
            if let Some((image, interrupted)) = image {
                queue.restore_rows(image)?;
                if interrupted {
                    // Validate every row before replacing the primary image. A crash
                    // during this rename leaves the old queue under either name.
                    let writer = queue.journal.writer()?;
                    writer.rename(BEFORE_CLEAR, FILE)?;
                    writer.sync_after_rename(FILE)?;
                }
            }
            Ok(())
        });
        if let Err(error) = recovered {
            // A corrupt tail must not expose a valid-looking prefix.
            queue = Self::default();
            queue.fail_closed(error);
        }
        queue
    }

    fn restore_rows(&mut self, mut image: Image<QueuedOperatorPrompt>) -> io::Result<()> {
        let retired = image.rows.iter().filter(|row| row.item.retired_acp).count();
        let acp = image
            .rows
            .iter()
            .filter(|row| row.acp_binding.is_some())
            .count();
        if acp > MAX_RETIRED_ACP_PROMPTS
            || image.rows.len() - retired > MAX_HUB_QUEUED_PROMPTS
            || image.next_seq > u64::MAX / 2
            || image.acp_wire_admissions.len() > MAX_WIRE_ADMISSIONS
        {
            return Err(invalid());
        }
        for receipt in image.acp_wire_admissions {
            if !receipt.is_valid() || !self.acp_wire_admissions.insert(receipt) {
                return Err(invalid());
            }
        }
        self.next_seq = image.next_seq;
        image.rows.sort_by_key(|row| row.seq);
        let mut ids = BTreeSet::new();
        let mut acp_request_ids = BTreeSet::new();
        let mut live_wire_admissions = BTreeSet::new();
        let mut previous = 0;
        let now = now_ms();
        for row in image.rows {
            let mut item = row.item;
            if row.seq <= previous
                || row.seq > self.next_seq
                || !ids.insert(item.id.clone())
                || item.id.is_empty()
                || item.session_id.is_empty()
                || item.effective_body.len() > MAX_QUEUED_PROMPT_BYTES
            {
                return Err(invalid());
            }
            previous = row.seq;
            item.admission_seq = row.seq;
            item.recovery_aliases = row.aliases;
            item.acp_binding = row.acp_binding;
            if let Some(pin) = item.acp_binding.as_ref() {
                let request_id = item
                    .acp_request_id
                    .as_deref()
                    .and_then(|id| uuid::Uuid::parse_str(id).ok())
                    .ok_or_else(invalid)?;
                if !pin.is_valid()
                    || row.archived_until_ms.is_some()
                    || item.retained_as_draft
                    || item.claude_terminal
                    || item.intended_codex_thread_id.is_some()
                    || !acp_request_ids.insert(request_id)
                {
                    return Err(invalid());
                }
            } else if item.acp_request_id.is_some() {
                return Err(invalid());
            }
            match (item.source, item.wire_message_id.as_deref()) {
                (PromptSource::Operator, None) => {}
                (PromptSource::Wire, Some(id)) if item.acp_binding.is_some() => {
                    let receipt = AcpWireAdmission::new(&item.session_id, id);
                    if !self.acp_wire_admissions.contains(&receipt)
                        || !live_wire_admissions.insert(receipt)
                    {
                        return Err(invalid());
                    }
                }
                _ => return Err(invalid()),
            }
            if item.retired_acp {
                if item.acp_binding.is_none() || item.delivery_state == QueuedDeliveryState::Sending
                {
                    return Err(invalid());
                }
                self.retired_acp_prompts
                    .entry(item.session_id.clone())
                    .or_default()
                    .push(item);
                continue;
            }
            if let Some(expiry) = row.archived_until_ms {
                if !item.retained_as_draft || item.delivery_state != QueuedDeliveryState::Refused {
                    return Err(invalid());
                }
                if expiry > now {
                    let elapsed = REFUSED_PROMPT_RETENTION
                        .saturating_sub(Duration::from_millis(expiry - now));
                    let at = Instant::now().checked_sub(elapsed).ok_or_else(invalid)?;
                    self.refused_claude_drafts
                        .insert(item.id.clone(), (item, at));
                }
                continue;
            }
            match item.delivery_state {
                QueuedDeliveryState::Sending | QueuedDeliveryState::Unconfirmed => {
                    item.mark_unconfirmed();
                    item.retained_as_draft = false;
                    item.delivery_error = Some(if item.acp_binding.is_some() {
                        "ACP delivery is unconfirmed after a Hub restart. The Hub can reconcile it after loading the original session.".into()
                    } else {
                        "Delivery is unconfirmed after a Hub restart. Inspect the original conversation before dismissing this prompt.".into()
                    });
                }
                QueuedDeliveryState::Pending if item.acp_binding.is_some() => {}
                QueuedDeliveryState::Pending => {
                    item.refuse("Hub restarted. Review this draft and its destination before submitting again.".into(), Some("hub_restarted"));
                    item.retained_as_draft = true;
                }
                QueuedDeliveryState::Refused => {}
            }
            let queue = self.queues.entry(item.session_id.clone()).or_default();
            if queue
                .iter()
                .filter(|older| older.same_queue_conversation(&item))
                .count()
                >= MAX_SESSION_QUEUED_PROMPTS
            {
                return Err(invalid());
            }
            queue.push(item);
        }
        Ok(())
    }

    fn fail_closed(&mut self, error: io::Error) {
        if !self.journal.failed {
            eprintln!("fl-hub: operator queue unavailable, dispatch paused: {error}");
        }
        self.journal.failed = true;
    }

    pub(crate) fn queue_available(&self) -> bool {
        !self.journal.failed && self.journal.current_writer()
    }

    /// The caller holds the queue mutex through publication. Once a write fails,
    /// including a parent sync after rename, no further dispatch is safe until
    /// restart. The last durable Sending image protects an interrupted settlement.
    pub(crate) fn checkpoint(&mut self) -> bool {
        if !self.queue_available() {
            return false;
        }
        if let Err(error) = self.write_snapshot(FILE) {
            self.fail_closed(error);
            return false;
        }
        true
    }

    /// The queue lock spans both calls. Keep the old image recoverable until
    /// the cleared image and its directory entry are durable.
    pub(crate) fn begin_clear(&mut self) -> bool {
        if let Err(error) = self.write_snapshot(BEFORE_CLEAR) {
            self.fail_closed(error);
            return false;
        }
        true
    }

    pub(crate) fn finish_clear(&mut self) -> bool {
        let result = self.write_snapshot(FILE).and_then(|()| {
            let writer = self.journal.writer()?;
            // Never put recovery evidence in the reusable write staging file.
            // Only a durable retirement commits the clear.
            writer.rename(BEFORE_CLEAR, RETIRING_CLEAR)?;
            if let Err(error) = writer.sync_after_rename(RETIRING_CLEAR) {
                writer.rename(RETIRING_CLEAR, BEFORE_CLEAR)?;
                writer.sync_after_rename(BEFORE_CLEAR)?;
                return Err(error);
            }
            Ok(())
        });
        if let Err(error) = result {
            self.fail_closed(error);
            return false;
        }
        // The clear has committed. A cleanup failure pauses further writes
        // without undoing the clear in memory or resurrecting discarded work.
        if let Err(error) = self.journal.writer().and_then(|writer| {
            writer.remove_file(RETIRING_CLEAR)?;
            writer.directory.sync_all()
        }) {
            self.fail_closed(error);
        }
        true
    }

    fn write_snapshot(&mut self, name: &CStr) -> io::Result<()> {
        let now = now_ms();
        let rows = self
            .queues
            .values()
            .flatten()
            .chain(self.retired_acp_prompts.values().flatten())
            .map(|item| (item, None))
            .chain(self.refused_claude_drafts.values().map(|(item, at)| {
                let remaining = REFUSED_PROMPT_RETENTION.saturating_sub(at.elapsed());
                (item, Some(now.saturating_add(remaining.as_millis() as u64)))
            }))
            .map(|(item, archived_until_ms)| Row {
                seq: item.admission_seq,
                aliases: item.recovery_aliases.clone(),
                item,
                archived_until_ms,
                acp_binding: item.acp_binding.clone(),
            })
            .collect();
        let bytes = serde_json::to_vec(&Image {
            version: VERSION,
            slot: self.journal.slot.as_os_str().as_bytes().to_vec(),
            next_seq: self.next_seq,
            rows,
            acp_wire_admissions: self.acp_wire_admissions.iter().cloned().collect(),
        })?;
        if bytes.len() > MAX_BYTES {
            return Err(invalid());
        }
        self.journal.writer()?.write_json_bytes(name, &bytes)
    }
}

#[cfg(test)]
mod tests;
