//! ACP and native sessions share the Hub queue journal. ACP rows pin a logical driver
//! identity so an exact-session load can recover them without authorizing native delivery.

use crate::acp_sessions::record_matches_driver;
use crate::lifecycle::{self, STATUS_RUNNING};
use crate::{
    DirectPromptInput, DirectQueueRefusal, HubState, MAX_SESSION_QUEUED_PROMPTS, PromptQueueState,
    PromptSource, QueuedDeliveryState, QueuedOperatorPrompt, stamp,
};
use fl_core::vendor_adapter::{
    AdapterIdentityBinding, AdapterReadiness, InteractiveSessionDriver, TurnDeliveryOutcome,
    TurnRequest,
};
use fl_store::registry_authority::RegistryAuthorityGuard;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::time::Duration;

const OBSERVE_TIMEOUT: Duration = Duration::from_secs(1);
// The synchronous driver delivery can wait for a full turn including tools.
const PROMPT_TIMEOUT: Duration = Duration::from_secs(5 * 60);
const RECONCILE_TIMEOUT: Duration = Duration::from_secs(5);
const RECONCILE_INTERVAL: Duration = Duration::from_secs(5);
const EVENT_SYNC_POLL_INTERVAL: Duration = Duration::from_millis(50);

/// Wire can retry after losing a durable enqueue response, including after a Hub restart.
/// Keep the receipts in the same image as the queue and refuse new Wire IDs at the bound.
/// Expiring a receipt by age would allow a late retry to re-enqueue a delivered turn.
pub(crate) const MAX_WIRE_ADMISSIONS: usize = 65_536;
pub(crate) const MAX_RETIRED_ACP_PROMPTS: usize = crate::MAX_HUB_QUEUED_PROMPTS;
const MAX_QUEUE_ID_BYTES: usize = 128;
const UNCONFIRMED: &str = "ACP delivery is unconfirmed. The Hub is checking the original request.";

type AcpQueueAdmission = Option<(QueuedOperatorPrompt, Vec<QueuedOperatorPrompt>)>;

fn valid_queue_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= MAX_QUEUE_ID_BYTES
        && id.trim() == id
        && !id.chars().any(char::is_control)
}

#[derive(Clone, Debug, Eq, Ord, PartialOrd, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct AcpWireAdmission {
    session_id: String,
    wire_message_id: String,
}

impl AcpWireAdmission {
    pub(crate) fn new(session_id: &str, wire_message_id: &str) -> Self {
        Self {
            session_id: session_id.into(),
            wire_message_id: wire_message_id.into(),
        }
    }

    pub(crate) fn is_valid(&self) -> bool {
        valid_queue_id(&self.session_id) && valid_queue_id(&self.wire_message_id)
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct AcpQueueBinding {
    agent_id: String,
    generation: u64,
    host_session: String,
    vendor_session_id: String,
}

impl AcpQueueBinding {
    fn capture(binding: &AdapterIdentityBinding) -> Option<Self> {
        let pin = Self {
            agent_id: binding.agent_id.clone(),
            generation: binding.generation,
            host_session: binding.host_session.clone(),
            vendor_session_id: binding.vendor_session_id.clone()?,
        };
        pin.is_valid().then_some(pin)
    }

    #[cfg(test)]
    pub(crate) fn capture_for_test(binding: &AdapterIdentityBinding) -> Option<Self> {
        Self::capture(binding)
    }

    pub(crate) fn is_valid(&self) -> bool {
        [&self.agent_id, &self.host_session, &self.vendor_session_id]
            .into_iter()
            .all(|id| {
                !id.is_empty()
                    && id.len() <= 1_024
                    && id.trim() == id
                    && !id.chars().any(char::is_control)
            })
    }

    fn retired_by(&self, binding: &Self) -> bool {
        self.host_session == binding.host_session
            && self.vendor_session_id == binding.vendor_session_id
            && self.agent_id == binding.agent_id
            && self.generation <= binding.generation
    }

    fn matches(&self, binding: &AdapterIdentityBinding) -> bool {
        self.agent_id == binding.agent_id
            && self.generation == binding.generation
            && self.host_session == binding.host_session
            && Some(self.vendor_session_id.as_str()) == binding.vendor_session_id.as_deref()
    }
}

impl QueuedOperatorPrompt {
    pub(crate) fn acp_same_conversation(&self, session_id: &str, native_id: &str) -> bool {
        self.acp_binding
            .as_ref()
            .is_some_and(|pin| pin.host_session == session_id && pin.vendor_session_id == native_id)
    }

    pub(crate) fn same_queue_conversation(&self, other: &Self) -> bool {
        match &other.acp_binding {
            Some(pin) => self.acp_same_conversation(&pin.host_session, &pin.vendor_session_id),
            None => self.acp_binding.is_none(),
        }
    }
}

fn acp_retirement_unavailable() -> lifecycle::LifecycleError {
    crate::acp_sessions::conflict("acp_queue_unavailable", "The ACP queue is unavailable")
}

impl PromptQueueState {
    fn retired_acp_count(&self) -> usize {
        self.retired_acp_prompts.values().map(Vec::len).sum()
    }

    fn acp_history_full(&self) -> bool {
        let active_acp = self
            .queues
            .values()
            .flatten()
            .filter(|item| item.acp_binding.is_some())
            .count();
        self.retired_acp_count() + active_acp >= MAX_RETIRED_ACP_PROMPTS
    }

    fn acp_retirement_binding(
        &self,
        record: &lifecycle::HostedSessionRecord,
    ) -> Result<Option<AcpQueueBinding>, lifecycle::LifecycleError> {
        let Some(native_id) = record.acp_session_id.as_deref() else {
            return Ok(None);
        };
        if !self.queue_available() {
            return Err(acp_retirement_unavailable());
        }
        let Some(queue) = self.queues.get(&record.session_id) else {
            return Ok(None);
        };
        let (agent_id, generation) = record
            .acp_assignment
            .as_ref()
            .and_then(|assignment| assignment.agent_id())
            .zip(record.acp_generation)
            .ok_or_else(acp_retirement_unavailable)?;
        let binding = AcpQueueBinding {
            agent_id: agent_id.to_string(),
            generation,
            host_session: record.session_id.clone(),
            vendor_session_id: native_id.to_owned(),
        };
        let mut count = 0;
        for item in queue.iter().filter(|item| {
            item.acp_binding
                .as_ref()
                .is_some_and(|pin| pin.retired_by(&binding))
        }) {
            if item.delivery_state == QueuedDeliveryState::Sending {
                return Err(acp_retirement_unavailable());
            }
            count += 1;
        }
        if self.retired_acp_count() + count > MAX_RETIRED_ACP_PROMPTS {
            return Err(crate::acp_sessions::conflict(
                "acp_queue_history_full",
                "ACP queue history is full. Cancel unsent ACP prompts to free space before retrying teardown.",
            ));
        }
        Ok((count > 0).then_some(binding))
    }

    fn acp_queue_with_history(&self, session_id: &str) -> Vec<QueuedOperatorPrompt> {
        let mut items: Vec<_> = self
            .queues
            .get(session_id)
            .into_iter()
            .flatten()
            .chain(
                self.retired_acp_prompts
                    .get(session_id)
                    .into_iter()
                    .flatten(),
            )
            .cloned()
            .collect();
        items.sort_by_key(|item| item.admission_seq);
        items
    }
}

impl HubState {
    /// Hold exclusive registry authority while checking the claim and replacing or
    /// closing the driver. A worker starting later cannot prepare under that authority.
    pub(crate) fn preflight_acp_queue_idle(
        &self,
        session_id: &str,
    ) -> Result<(), lifecycle::LifecycleError> {
        let queues = self
            .prompt_queues
            .lock()
            .map_err(|_| acp_retirement_unavailable())?;
        if queues.active_queue_sends.contains(session_id) {
            return Err(crate::acp_sessions::conflict(
                "acp_queue_busy",
                "The ACP queue is delivering or reconciling a prompt. Retry when the driver call finishes.",
            ));
        }
        Ok(())
    }

    /// The caller holds the workspace's exclusive registry authority through teardown,
    /// so Operator and Wire admission cannot add more ACP work after this check.
    pub(crate) fn preflight_acp_queue_retirement(
        &self,
        record: &lifecycle::HostedSessionRecord,
    ) -> Result<(), lifecycle::LifecycleError> {
        self.prompt_queues
            .lock()
            .map_err(|_| acp_retirement_unavailable())?
            .acp_retirement_binding(record)?;
        Ok(())
    }

    /// Keep the old binding and receipts as evidence after lifecycle has excluded the
    /// runtime, removed its route, and retired the assignment under the authority guard.
    pub(crate) fn retire_acp_queue(
        &self,
        record: &lifecycle::HostedSessionRecord,
    ) -> Result<(), lifecycle::LifecycleError> {
        let mut queues = self
            .prompt_queues
            .lock()
            .map_err(|_| acp_retirement_unavailable())?;
        let Some(binding) = queues.acp_retirement_binding(record)? else {
            return Ok(());
        };
        let (mut retired, active): (Vec<_>, _) = queues.queues[&record.session_id]
            .iter()
            .cloned()
            .partition(|item| {
                item.acp_binding
                    .as_ref()
                    .is_some_and(|pin| pin.retired_by(&binding))
            });
        for item in &mut retired {
            item.retired_acp = true;
        }
        let key = &record.session_id;
        let previous = queues
            .queues
            .insert(key.clone(), active)
            .expect("active queue");
        let history = queues.retired_acp_prompts.entry(key.clone()).or_default();
        let previous_history_len = history.len();
        history.extend(retired);
        if !queues.checkpoint() {
            queues.queues.insert(key.clone(), previous);
            queues
                .retired_acp_prompts
                .get_mut(key)
                .expect("retired queue")
                .truncate(previous_history_len);
            return Err(acp_retirement_unavailable());
        }
        if queues.queues.get(key).is_some_and(Vec::is_empty) {
            queues.queues.remove(key);
        }
        Ok(())
    }

    pub(crate) fn retired_acp_queue(&self, session_id: &str) -> Vec<QueuedOperatorPrompt> {
        let Ok(queues) = self.prompt_queues.lock() else {
            return Vec::new();
        };
        queues
            .retired_acp_prompts
            .get(session_id)
            .cloned()
            .unwrap_or_default()
    }

    pub(crate) fn acp_queue_with_history(&self, session_id: &str) -> Vec<QueuedOperatorPrompt> {
        let Ok(queues) = self.prompt_queues.lock() else {
            return Vec::new();
        };
        queues.acp_queue_with_history(session_id)
    }

    pub(crate) fn remove_retired_acp_pending_prompt(
        &self,
        session_id: &str,
        prompt_id: &str,
    ) -> Option<(QueuedOperatorPrompt, Vec<QueuedOperatorPrompt>)> {
        let mut queues = self.prompt_queues.lock().ok()?;
        if !queues.queue_available() {
            return None;
        }
        let history = queues.retired_acp_prompts.get_mut(session_id)?;
        let position = history.iter().position(|item| {
            item.id == prompt_id && item.delivery_state == QueuedDeliveryState::Pending
        })?;
        let item = history.remove(position);
        if !queues.checkpoint() {
            queues
                .retired_acp_prompts
                .get_mut(session_id)?
                .insert(position, item);
            return None;
        }
        if queues
            .retired_acp_prompts
            .get(session_id)
            .is_some_and(Vec::is_empty)
        {
            queues.retired_acp_prompts.remove(session_id);
        }
        Some((item, queues.acp_queue_with_history(session_id)))
    }

    /// Operator and Wire admissions use the same mutex, sequence and checkpoint. A duplicate
    /// Wire ID is acknowledged only when the journal still owns its durable image.
    pub(crate) fn enqueue_acp_prompt(
        &self,
        session_id: &str,
        binding: &AdapterIdentityBinding,
        input: DirectPromptInput,
        wire_message_id: Option<&str>,
    ) -> Result<AcpQueueAdmission, DirectQueueRefusal> {
        if !self
            .acp_driver(session_id)
            .is_some_and(|driver| driver.binding() == *binding)
        {
            return Err(DirectQueueRefusal::Unavailable);
        }
        // An admission remains pinned if the lifecycle closes or swaps the driver during
        // the checkpoint. Wire's next attempt cannot duplicate the admitted item.
        self.enqueue_bound_acp_prompt(session_id, binding, input, wire_message_id)
    }

    fn enqueue_bound_acp_prompt(
        &self,
        session_id: &str,
        binding: &AdapterIdentityBinding,
        input: DirectPromptInput,
        wire_message_id: Option<&str>,
    ) -> Result<AcpQueueAdmission, DirectQueueRefusal> {
        let pin = AcpQueueBinding::capture(binding).ok_or(DirectQueueRefusal::Unavailable)?;
        let receipt = wire_message_id.map(|id| AcpWireAdmission::new(session_id, id));
        let mut queues = self
            .prompt_queues
            .lock()
            .map_err(|_| DirectQueueRefusal::Unavailable)?;
        if !queues.queue_available() {
            return Err(DirectQueueRefusal::Unavailable);
        }
        if let Some(receipt) = &receipt {
            if !receipt.is_valid() {
                return Err(DirectQueueRefusal::Unavailable);
            }
            if queues.acp_wire_admissions.contains(receipt) {
                return Ok(None);
            }
            if queues.acp_wire_admissions.len() >= MAX_WIRE_ADMISSIONS {
                return Err(DirectQueueRefusal::Unavailable);
            }
        }
        queues.expire_refused_claude_drafts(std::time::Instant::now());
        let conversation_full = queues.queues.get(session_id).is_some_and(|queue| {
            queue
                .iter()
                .filter(|item| {
                    item.acp_same_conversation(&pin.host_session, &pin.vendor_session_id)
                })
                .count()
                >= MAX_SESSION_QUEUED_PROMPTS
        });
        // Reserve room to preserve any outcome this admission may leave unresolved.
        // Native prompts use the existing workspace limit only.
        let acp_full = conversation_full || queues.acp_history_full();
        if acp_full || !queues.workspace_has_room() {
            return Err(DirectQueueRefusal::Full {
                refused_drafts_hold_room: !acp_full && !queues.refused_claude_drafts.is_empty(),
            });
        }
        if !input.fits_queue() {
            return Err(DirectQueueRefusal::PromptTooLarge);
        }
        let seq = queues.next_admission_seq();
        let mut item = queues.make_item(session_id, input, seq);
        item.acp_binding = Some(pin);
        item.acp_request_id = Some(uuid::Uuid::now_v7().to_string());
        if let Some(receipt) = &receipt {
            item.source = PromptSource::Wire;
            item.wire_message_id = Some(receipt.wire_message_id.clone());
            queues.acp_wire_admissions.insert(receipt.clone());
        }
        let queue = queues.queues.entry(session_id.to_owned()).or_default();
        queue.push(item.clone());
        let admission = (item, queue.clone());
        match queues.commit_admission(admission) {
            Ok(admission) => Ok(Some(admission)),
            Err(error) => {
                if let Some(receipt) = &receipt {
                    queues.acp_wire_admissions.remove(receipt);
                }
                Err(error)
            }
        }
    }

    /// Short-locked snapshot of the current conversation's actual first queue item
    /// `(generation, acp_request_id)` ONLY when the queue is available and that head is
    /// non-retired, has a valid `acp_binding`, and is currently `Sending`.
    /// Never holds `prompt_queues` across blocking driver I/O.
    pub(crate) fn acp_current_sending_head_request_id(
        &self,
        session_id: &str,
        native_session_id: &str,
    ) -> Option<(u64, String)> {
        let queues = self.prompt_queues.lock().ok()?;
        if !queues.queue_available() {
            return None;
        }
        let head = queues
            .queues
            .get(session_id)?
            .iter()
            .find(|item| item.acp_same_conversation(session_id, native_session_id))?;
        if head.retired_acp || head.delivery_state != QueuedDeliveryState::Sending {
            return None;
        }
        let pin = head.acp_binding.as_ref().filter(|pin| pin.is_valid())?;
        let req_id = head.acp_request_id.as_ref()?;
        Some((pin.generation, req_id.clone()))
    }

    /// Short-locked check that the current conversation's active queue head is currently
    /// `Sending` for the exact `binding` and `expected_request_id`.
    /// Never hold `prompt_queues` across blocking driver I/O.
    pub(crate) fn acp_sending_head_matches(
        &self,
        session_id: &str,
        binding: &AdapterIdentityBinding,
        expected_request_id: &str,
    ) -> bool {
        let Some(native_id) = binding.vendor_session_id.as_deref() else {
            return false;
        };
        let Ok(queues) = self.prompt_queues.lock() else {
            return false;
        };
        if !queues.queue_available() {
            return false;
        }
        let Some(head) = queues.queues.get(session_id).and_then(|queue| {
            queue
                .iter()
                .find(|item| item.acp_same_conversation(session_id, native_id))
        }) else {
            return false;
        };
        !head.retired_acp
            && head
                .acp_binding
                .as_ref()
                .is_some_and(|pin| pin.matches(binding))
            && head.delivery_state == QueuedDeliveryState::Sending
            && head.acp_request_id.as_deref() == Some(expected_request_id)
    }

    /// Export whether the native worker must leave the queue alone. The ACP worker owns
    /// one per-session claim during driver calls so separate sessions can progress.
    pub(crate) fn schedule_acp_queue_drain(&self, session_id: &str) -> bool {
        let Ok(queues) = self.prompt_queues.lock() else {
            return true;
        };
        let has_acp_item = queues
            .queues
            .get(session_id)
            .is_some_and(|queue| queue.iter().any(|item| item.acp_binding.is_some()));
        drop(queues);
        let Some(driver) = self.acp_driver(session_id) else {
            return has_acp_item;
        };
        if let Some(claim) = self.claim_acp_queue_head(session_id, &driver.binding(), true) {
            let _ = std::thread::Builder::new()
                .name("hub-acp-queue".into())
                .spawn(move || claim.run_protected(driver));
        }
        true
    }

    fn claim_acp_queue_head(
        &self,
        session_id: &str,
        binding: &AdapterIdentityBinding,
        throttle_reconcile: bool,
    ) -> Option<AcpDrainClaim> {
        let mut queues = self.prompt_queues.lock().ok()?;
        if !queues.queue_available() || queues.active_queue_sends.contains(session_id) {
            return None;
        }
        let native_id = binding.vendor_session_id.as_deref()?;
        // Rows visible under the same hosted ID can belong to previous conversations.
        // An older row for this native ID still fences a different binding generation.
        let item = queues
            .queues
            .get(session_id)?
            .iter()
            .find(|item| item.acp_same_conversation(session_id, native_id))?
            .clone();
        if !item.acp_binding.as_ref()?.matches(binding)
            || !matches!(
                item.delivery_state,
                QueuedDeliveryState::Pending | QueuedDeliveryState::Unconfirmed
            )
            || (throttle_reconcile
                && item
                    .unconfirmed_since
                    .is_some_and(|time| time.elapsed() < RECONCILE_INTERVAL))
        {
            return None;
        }
        if item.delivery_state == QueuedDeliveryState::Pending
            && self.has_acp_uncertain_permission_fence(session_id, binding)
        {
            return None;
        }
        queues.active_queue_sends.insert(session_id.into());
        Some(AcpDrainClaim {
            state: self.clone(),
            item,
            reschedule_after_drop: AtomicBool::new(false),
        })
    }
}

struct AcpEventWatcherGuard {
    stopped: Arc<AtomicBool>,
    signal: Arc<(Mutex<bool>, Condvar)>,
    handle: Option<std::thread::JoinHandle<()>>,
}

impl AcpEventWatcherGuard {
    fn start(
        state: HubState,
        session_id: String,
        driver: Arc<dyn InteractiveSessionDriver>,
    ) -> Self {
        let stopped = Arc::new(AtomicBool::new(false));
        let signal = Arc::new((Mutex::new(false), Condvar::new()));
        let thread_stopped = Arc::clone(&stopped);
        let thread_signal = Arc::clone(&signal);
        let handle = std::thread::Builder::new()
            .name("hub-acp-events".into())
            .spawn(move || {
                let (lock, cvar) = &*thread_signal;
                while !thread_stopped.load(Ordering::Acquire) {
                    let _ = state.sync_acp_driver_events(&session_id, &driver);
                    let guard = lock.lock().unwrap_or_else(PoisonError::into_inner);
                    if *guard || thread_stopped.load(Ordering::Acquire) {
                        break;
                    }
                    let _ = cvar.wait_timeout(guard, EVENT_SYNC_POLL_INTERVAL);
                }
            })
            .ok();
        Self {
            stopped,
            signal,
            handle,
        }
    }
}

impl Drop for AcpEventWatcherGuard {
    fn drop(&mut self) {
        self.stopped.store(true, Ordering::Release);
        let (lock, cvar) = &*self.signal;
        {
            let mut done = lock.lock().unwrap_or_else(PoisonError::into_inner);
            *done = true;
            cvar.notify_all();
        }
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

struct AcpDrainClaim {
    state: HubState,
    item: QueuedOperatorPrompt,
    reschedule_after_drop: AtomicBool,
}

impl AcpDrainClaim {
    fn run_protected(&self, driver: Arc<dyn InteractiveSessionDriver>) {
        let is_current = || {
            self.state
                .acp_driver(&self.item.session_id)
                .is_some_and(|current| Arc::ptr_eq(&current, &driver))
        };
        let Some(authority) = self.dispatch_authority(driver.as_ref()) else {
            return;
        };
        let binding = driver.binding();
        let Some(request) = self.prepare(driver.as_ref(), &binding, &is_current) else {
            return;
        };
        // The per-session claim still fences driver replacement and the next prompt.
        drop(authority);
        self.execute_driver(driver.as_ref(), Some(&driver), request, is_current);
    }

    fn dispatch_authority(
        &self,
        driver: &dyn InteractiveSessionDriver,
    ) -> Option<RegistryAuthorityGuard> {
        let store = self.state.open_store().ok()?;
        let authority = RegistryAuthorityGuard::acquire(&store, false).ok()?;
        lifecycle::ensure_known_hosted_selector(&*store, &self.item.session_id).ok()?;
        let record = lifecycle::get_hosted_session_by_id(&*store, &self.item.session_id).ok()??;
        if !record.hosted
            || record.status != STATUS_RUNNING
            || self
                .state
                .route_files()
                .load()
                .is_protocol_blocked(&record.persona)
            || !record_matches_driver(&record, driver)
        {
            return None;
        }
        if self.item.delivery_state == QueuedDeliveryState::Pending
            && record
                .acp_uncertain_permission_fences
                .iter()
                .any(|fence| fence.key.matches_binding(&driver.binding()))
        {
            return None;
        }
        lifecycle::ensure_acp_assignment(&*store, &record).ok()?;
        Some(authority)
    }

    fn prepare<'a>(
        &'a self,
        driver: &dyn InteractiveSessionDriver,
        binding: &'a AdapterIdentityBinding,
        is_current: &impl Fn() -> bool,
    ) -> Option<TurnRequest<'a>> {
        if !self.item.acp_binding.as_ref()?.matches(binding) || !is_current() {
            return None;
        }
        let request = TurnRequest::new(binding, self.item.acp_request_id.as_deref()?).ok()?;
        if self.item.delivery_state == QueuedDeliveryState::Pending
            && (self
                .state
                .has_acp_uncertain_permission_fence(&self.item.session_id, binding)
                || !matches!(
                    driver.observe(binding, OBSERVE_TIMEOUT),
                    Ok(AdapterReadiness::ReadyIdle)
                )
                || !is_current()
                || self
                    .state
                    .has_acp_uncertain_permission_fence(&self.item.session_id, binding)
                || !self.persist_sending())
        {
            return None;
        }
        Some(request)
    }

    #[cfg(test)]
    fn execute(
        &self,
        driver: &dyn InteractiveSessionDriver,
        request: TurnRequest<'_>,
        is_current: impl Fn() -> bool,
    ) {
        self.execute_driver(driver, None, request, is_current);
    }

    fn execute_driver(
        &self,
        driver: &dyn InteractiveSessionDriver,
        live_driver: Option<&Arc<dyn InteractiveSessionDriver>>,
        request: TurnRequest<'_>,
        is_current: impl Fn() -> bool,
    ) {
        if !is_current() {
            if self.item.delivery_state == QueuedDeliveryState::Pending {
                self.restore_unsent_head();
            }
            return;
        }
        let outcome = match self.item.delivery_state {
            QueuedDeliveryState::Pending => {
                #[cfg(test)]
                test_hooks::maybe_pause_before_deliver();
                if !is_current()
                    || self.state.has_acp_uncertain_permission_fence(
                        &self.item.session_id,
                        request.binding(),
                    )
                {
                    self.restore_unsent_head();
                    return;
                }
                let _watcher = live_driver.map(|live| {
                    AcpEventWatcherGuard::start(
                        self.state.clone(),
                        self.item.session_id.clone(),
                        Arc::clone(live),
                    )
                });
                driver.deliver(request, &self.item.effective_body, PROMPT_TIMEOUT)
            }
            QueuedDeliveryState::Unconfirmed => driver.reconcile(request, RECONCILE_TIMEOUT),
            _ => return,
        };
        if let Some(live) = live_driver {
            let _ = self
                .state
                .sync_acp_driver_events(&self.item.session_id, live);
        }
        self.settle(outcome);
    }

    fn persist_sending(&self) -> bool {
        let Ok(mut queues) = self.state.prompt_queues.lock() else {
            return false;
        };
        if !queues.queue_available() {
            return false;
        }
        let Some(head) = self.head_mut(&mut queues) else {
            return false;
        };
        if head.delivery_state != QueuedDeliveryState::Pending {
            return false;
        }
        head.delivery_state = QueuedDeliveryState::Sending;
        if !queues.checkpoint() {
            if let Some(head) = self.head_mut(&mut queues) {
                *head = self.item.clone();
            }
            return false;
        }
        true
    }

    fn restore_unsent_head(&self) {
        let Ok(mut queues) = self.state.prompt_queues.lock() else {
            return;
        };
        if let Some(head) = self.head_mut(&mut queues) {
            *head = self.item.clone();
            if !queues.checkpoint()
                && let Some(head) = self.head_mut(&mut queues)
            {
                mark_unknown(head);
            }
        }
    }

    fn head_mut<'a>(
        &self,
        queues: &'a mut PromptQueueState,
    ) -> Option<&'a mut QueuedOperatorPrompt> {
        queues
            .queues
            .get_mut(&self.item.session_id)?
            .iter_mut()
            .find(|head| head.id == self.item.id)
    }

    fn settle(&self, outcome: TurnDeliveryOutcome) {
        let item = &self.item;
        let Ok(mut queues) = self.state.prompt_queues.lock() else {
            return;
        };
        let Some(queue) = queues.queues.get_mut(&item.session_id) else {
            return;
        };
        let Some(position) = queue.iter().position(|head| head.id == item.id) else {
            return;
        };
        let original = queue[position].clone();
        let unknown = outcome.is_outcome_unknown();
        if unknown {
            mark_unknown(&mut queue[position]);
            if original.delivery_state == QueuedDeliveryState::Unconfirmed {
                return;
            }
        } else {
            queue.remove(position);
        }
        let remaining = queue.clone();
        if !queues.checkpoint() {
            let mut original = original;
            mark_unknown(&mut original);
            let queue = queues.queues.entry(item.session_id.clone()).or_default();
            if unknown {
                queue[position] = original;
            } else {
                queue.insert(position, original);
            }
            return;
        }
        if remaining.is_empty() {
            queues.queues.remove(&item.session_id);
        }
        if !unknown {
            self.reschedule_after_drop.store(true, Ordering::Release);
        }
        drop(queues);

        let permission_fenced = self
            .state
            .acp_driver(&item.session_id)
            .is_none_or(|driver| {
                self.state
                    .acp_uncertain_permission_fences_for_binding(
                        &item.session_id,
                        &driver.binding(),
                    )
                    .is_none_or(|fences| !fences.is_empty())
            });
        self.state.broadcast(
            "session",
            "queue_updated",
            json!({
                "session_id": item.session_id,
                "persona": item.persona,
                "is_busy": !outcome.is_rejected() || permission_fenced,
                "in_flight_unconfirmed": unknown,
                "queue": remaining,
            }),
        );
        match outcome {
            TurnDeliveryOutcome::Accepted { turn_id } => self.state.broadcast(
                "session",
                "prompt_sent",
                json!({
                    "session_id": item.session_id,
                    "persona": item.persona,
                    "prompt_id": item.id,
                    "accepted_at": stamp::now().to_string(),
                    "queued_at": item.created_at,
                    "prompt": item.prompt,
                    "effective_body": item.effective_body,
                    "by": item.by,
                    "source": item.source,
                    "turn_id": turn_id,
                    "is_busy": true,
                    "attachments": item.attachments,
                    "queue": remaining,
                }),
            ),
            TurnDeliveryOutcome::Rejected { reason } => self.state.broadcast(
                "session",
                "prompt_refused",
                json!({
                    "session_id": item.session_id,
                    "prompt_id": item.id,
                    "source": item.source,
                    "reason": reason,
                }),
            ),
            TurnDeliveryOutcome::OutcomeUnknown { .. } => {}
        }
    }
}

impl Drop for AcpDrainClaim {
    fn drop(&mut self) {
        let should_reschedule = {
            let Ok(mut queues) = self.state.prompt_queues.lock() else {
                return;
            };
            if let Some(head) = self.head_mut(&mut queues)
                && head.delivery_state == QueuedDeliveryState::Sending
            {
                mark_unknown(head);
                queues.checkpoint();
            }
            queues.active_queue_sends.remove(&self.item.session_id);
            self.reschedule_after_drop.load(Ordering::Acquire)
                && !std::thread::panicking()
                && queues
                    .queues
                    .get(&self.item.session_id)
                    .is_some_and(|queue| !queue.is_empty())
        };
        if should_reschedule {
            self.state.schedule_acp_queue_drain(&self.item.session_id);
        }
    }
}

fn mark_unknown(head: &mut QueuedOperatorPrompt) {
    head.mark_unconfirmed();
    head.delivery_error = Some(UNCONFIRMED.into());
}

#[cfg(test)]
pub(crate) mod test_hooks {
    use std::cell::RefCell;
    use std::sync::mpsc::{Receiver, Sender};
    use std::time::Duration;

    type PauseGate = (Sender<()>, Receiver<()>);

    thread_local! {
        static PRE_DELIVER_GATE: RefCell<Option<PauseGate>> = const { RefCell::new(None) };
    }

    pub(crate) struct PreDeliverGateGuard(Option<PauseGate>);

    impl Drop for PreDeliverGateGuard {
        fn drop(&mut self) {
            PRE_DELIVER_GATE.set(self.0.take());
        }
    }

    pub(crate) fn arm_pre_deliver_gate(
        entered_tx: Sender<()>,
        release_rx: Receiver<()>,
    ) -> PreDeliverGateGuard {
        PreDeliverGateGuard(PRE_DELIVER_GATE.replace(Some((entered_tx, release_rx))))
    }

    pub(crate) fn maybe_pause_before_deliver() {
        let gate = PRE_DELIVER_GATE.with(|slot| slot.borrow_mut().take());
        if let Some((entered_tx, release_rx)) = gate {
            let _ = entered_tx.send(());
            let _ = release_rx.recv_timeout(Duration::from_secs(10));
        }
    }
}

#[cfg(test)]
mod tests;
