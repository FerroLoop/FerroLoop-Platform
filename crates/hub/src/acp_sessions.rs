//! Hub-owned live handles for explicitly selected ACP sessions.
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use fl_core::permissions::{LaunchPermission, SandboxChoice};
#[cfg(test)]
use fl_core::vendor_adapter::InteractiveSessionProtocol;
use fl_core::vendor_adapter::{
    AdapterIdentityBinding, AdapterReadiness, AttachOrResumeRequest, InteractiveLaunchRequest,
    InteractivePendingPermission, InteractiveResumeMode, InteractiveResumeRequest,
    InteractiveSessionDriver, InteractiveSessionFactory, InteractiveUsageSnapshot,
};
use fl_core::{AcpOptInDecision, AcpProfileProofRecord, SessionProtocolKind, evaluate_acp_opt_in};

use crate::HubState;
use crate::lifecycle::{
    AcpPermissionFenceKey, AcpUncertainPermissionFence, HostedSessionRecord, LifecycleError,
    MAX_ACP_UNCERTAIN_PERMISSION_FENCES, sanitize_acp_permission_fence_detail,
};

pub(crate) const DRIVER_TIMEOUT: Duration = Duration::from_secs(20);
const CLOSE_TIMEOUT: Duration = Duration::from_secs(5);
pub(crate) const EXIT_OBSERVATION_TIMEOUT: Duration = Duration::from_millis(250);

/// Hub-owned live ACP driver map and per-session record-mutation locks.
///
/// # Strict Lock Ordering
/// 1. Per-session `record_mutation_lock` (outermost — NEVER held across blocking `driver.*` I/O)
/// 2. `fl-store` open / read / `persist_hosted_session` (strictly inside `record_mutation_lock`,
///    dropped BEFORE acquiring `acp_sessions.drivers`, NEVER held across `driver.*` I/O)
/// 3. `acp_sessions.drivers` (short critical section only — NEVER held across `driver.*` I/O
///    or `fl-store` I/O)
#[derive(Debug, Default)]
pub(crate) struct AcpSessions {
    drivers: Mutex<BTreeMap<String, LiveDriver>>,
    record_mutation_locks: Mutex<BTreeMap<String, Arc<Mutex<()>>>>,
    wire_socket: Mutex<Option<PathBuf>>,
    #[cfg(test)]
    pub(crate) registry: fl_core::vendor_adapter::InteractiveSessionRegistry,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum AcpFenceMutationError {
    DriverUnavailable,
    BindingMismatch,
    CapacityExceeded,
    DuplicateAttempt,
    StoreUnavailable(String),
    PersistFailed(String),
}

impl std::fmt::Display for AcpFenceMutationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::DriverUnavailable => f.write_str("ACP driver is unavailable"),
            Self::BindingMismatch => f.write_str("ACP session binding mismatch"),
            Self::CapacityExceeded => {
                f.write_str("ACP uncertain permission fence capacity exceeded")
            }
            Self::DuplicateAttempt => f.write_str("ACP permission fence attempt already latched"),
            Self::StoreUnavailable(detail) => {
                write!(f, "ACP record store unavailable: {detail}")
            }
            Self::PersistFailed(detail) => write!(f, "ACP record persistence failed: {detail}"),
        }
    }
}

impl std::error::Error for AcpFenceMutationError {}

const MAX_RESOLVED_PERMISSIONS_HISTORY: usize = 256;

#[derive(Debug, Clone)]
struct AnnouncedPermission {
    permission: InteractivePendingPermission,
    explicitly_resolved_unknown: bool,
    epoch: u64,
}

#[derive(Debug)]
struct LiveDriver {
    driver: Arc<dyn InteractiveSessionDriver>,
    transcript_epoch: String,
    closing: bool,
    uncertain_permission_fences: Vec<AcpUncertainPermissionFence>,
    announced_permissions: BTreeMap<String, AnnouncedPermission>,
    /// Exclusive per-`request_id` ownership for an active `driver.respond(...)` call.
    in_flight_permissions: BTreeMap<String, InteractivePendingPermission>,
    resolved_permissions: VecDeque<(u64, InteractivePendingPermission)>,
    evicted_resolved_through_epoch: u64,
    permission_state_epoch: u64,
    interrupt_in_progress: usize,
    interrupt_admission_epoch: u64,
    interrupt_invalidated_through_epoch: u64,
    needs_permission_resync: bool,
    last_broadcast_usage: Option<InteractiveUsageSnapshot>,
    event_sync_lock: Arc<Mutex<()>>,
    control_mutation_lock: Arc<Mutex<()>>,
}

impl LiveDriver {
    fn new(
        driver: Arc<dyn InteractiveSessionDriver>,
        closing: bool,
        uncertain_permission_fences: Vec<AcpUncertainPermissionFence>,
    ) -> Self {
        Self {
            driver,
            transcript_epoch: uuid::Uuid::now_v7().to_string(),
            closing,
            uncertain_permission_fences,
            announced_permissions: BTreeMap::new(),
            in_flight_permissions: BTreeMap::new(),
            resolved_permissions: VecDeque::new(),
            evicted_resolved_through_epoch: 0,
            permission_state_epoch: 0,
            interrupt_in_progress: 0,
            interrupt_admission_epoch: 0,
            interrupt_invalidated_through_epoch: 0,
            needs_permission_resync: false,
            last_broadcast_usage: None,
            event_sync_lock: Arc::new(Mutex::new(())),
            control_mutation_lock: Arc::new(Mutex::new(())),
        }
    }

    fn announced_visible_snapshot(
        &self,
    ) -> (
        Vec<InteractivePendingPermission>,
        Option<InteractiveUsageSnapshot>,
    ) {
        let permissions = self
            .announced_permissions
            .values()
            .filter(|announced| !announced.explicitly_resolved_unknown)
            .map(|announced| announced.permission.clone())
            .collect();
        (permissions, self.last_broadcast_usage.clone())
    }

    fn bump_permission_epoch(&mut self) -> u64 {
        self.permission_state_epoch = self.permission_state_epoch.saturating_add(1);
        self.permission_state_epoch
    }

    fn record_resolved_permission(&mut self, permission: InteractivePendingPermission) -> u64 {
        let epoch = self.bump_permission_epoch();
        if self.resolved_permissions.len() >= MAX_RESOLVED_PERMISSIONS_HISTORY
            && let Some((evicted_epoch, _)) = self.resolved_permissions.pop_front()
        {
            self.evicted_resolved_through_epoch =
                self.evicted_resolved_through_epoch.max(evicted_epoch);
        }
        self.resolved_permissions.push_back((epoch, permission));
        epoch
    }

    fn was_resolved_since(
        &self,
        permission: &InteractivePendingPermission,
        start_epoch: u64,
    ) -> bool {
        self.resolved_permissions
            .iter()
            .any(|(epoch, resolved)| *epoch > start_epoch && resolved == permission)
    }

    fn was_any_id_resolved_since(&self, request_id: &str, start_epoch: u64) -> bool {
        if self.evicted_resolved_through_epoch > start_epoch {
            return true;
        }
        self.resolved_permissions.iter().any(|(epoch, resolved)| {
            *epoch > start_epoch && resolved.request.request_id == request_id
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AcpPermissionResponseOutcome {
    Confirmed,
    OutcomeUnknown,
    CancelledOrExpired,
    StillPending,
    StaleNotDispatched,
}

pub(crate) enum BeginPermissionResponse {
    Claimed(Box<AcpInFlightPermissionGuard>),
    DriverUnavailable,
    AlreadyResolvedOrSuperseded,
    StalePreviouslyAnnounced,
    InterruptInProgress,
    InFlightConflict,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum EnsureAnnounced {
    Ready,
    InterruptedOrSuperseded,
    InterruptInProgress,
    DriverUnavailable,
}

pub(crate) enum AcpInterruptEntrySnapshot {
    Ready {
        driver: Arc<dyn InteractiveSessionDriver>,
        interrupt_admission_epoch: u64,
    },
    AlreadyInProgress,
    Unavailable,
}

pub(crate) enum BeginAcpInterrupt {
    Acquired(Box<AcpInterruptGuard>),
    AlreadyInProgress,
    Superseded,
    Unavailable,
}

/// RAII guard bracketing an active `driver.interrupt(...)` call on a live ACP driver.
///
/// While active (`interrupt_in_progress > 0`), concurrent permission claims, announcements, and
/// event-sync polls defer publishing or acting on pre/during-interrupt observations without
/// holding `acp_sessions.drivers` across blocking driver I/O. Dropping without explicitly
/// finishing fails closed by invalidating all pre-interrupt observations.
pub(crate) struct AcpInterruptGuard {
    state: HubState,
    session_id: String,
    driver: Arc<dyn InteractiveSessionDriver>,
    finished: bool,
}

impl AcpInterruptGuard {
    fn complete_invalidating(&mut self) {
        self.finished = true;
        let mut drivers = self
            .state
            .acp_sessions
            .drivers
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(entry) = drivers.get_mut(&self.session_id)
            && Arc::ptr_eq(&entry.driver, &self.driver)
        {
            entry.interrupt_in_progress = entry.interrupt_in_progress.saturating_sub(1);
            let epoch = entry.bump_permission_epoch();
            entry.interrupt_invalidated_through_epoch =
                entry.interrupt_invalidated_through_epoch.max(epoch);
            entry.needs_permission_resync = true;
        }
    }

    /// Complete an `Accepted` or `OutcomeUnknown` interrupt, atomically ending
    /// `interrupt_in_progress` and advancing `interrupt_invalidated_through_epoch` in the same
    /// `acp_sessions.drivers` lock acquisition.
    pub(crate) fn finish_invalidating(mut self) {
        self.complete_invalidating();
    }

    /// Complete a definite `Rejected` interrupt, ending `interrupt_in_progress` without
    /// invalidating pre-interrupt observations or still-pending permissions, and draining any
    /// deferred permission resync once no other interrupt remains in progress.
    pub(crate) fn finish_rejected(mut self) {
        self.finished = true;
        let reconcile_lock = {
            let mut drivers = self
                .state
                .acp_sessions
                .drivers
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if let Some(entry) = drivers.get_mut(&self.session_id)
                && Arc::ptr_eq(&entry.driver, &self.driver)
            {
                entry.interrupt_in_progress = entry.interrupt_in_progress.saturating_sub(1);
                if entry.interrupt_in_progress == 0
                    && !entry.closing
                    && entry.needs_permission_resync
                {
                    Some(Arc::clone(&entry.event_sync_lock))
                } else {
                    None
                }
            } else {
                None
            }
        };
        if let Some(reconcile_lock) = reconcile_lock {
            self.state.try_reconcile_acp_driver_events(
                &self.session_id,
                &self.driver,
                &reconcile_lock,
            );
        }
    }
}

impl Drop for AcpInterruptGuard {
    fn drop(&mut self) {
        if !self.finished {
            self.complete_invalidating();
        }
    }
}

/// RAII guard tracking an exclusively claimed in-flight `driver.respond(...)` call for a
/// specific permission incarnation so concurrent `sync_acp_driver_events` polls do not
/// prematurely emit `cancelled_or_expired` or expose a reused `request_id` successor before
/// resolution is published, and cleanup still runs if the driver call panics.
pub(crate) struct AcpInFlightPermissionGuard {
    state: HubState,
    session_id: String,
    driver: Arc<dyn InteractiveSessionDriver>,
    permission: InteractivePendingPermission,
    start_epoch: u64,
    finished: bool,
}

impl AcpInFlightPermissionGuard {
    /// Ensure this claimed permission incarnation has been announced to WS subscribers before
    /// dispatching `driver.respond(...)`, atomically verifying under `acp_sessions.drivers` that
    /// the driver is still live, non-closing, and not invalidated or blocked by an interrupt.
    pub(crate) fn ensure_announced(&self) -> EnsureAnnounced {
        let perm_id = self.permission.request.request_id.clone();
        let mut drivers = self
            .state
            .acp_sessions
            .drivers
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let Some(entry) = drivers.get_mut(&self.session_id) else {
            return EnsureAnnounced::DriverUnavailable;
        };
        if entry.closing || !Arc::ptr_eq(&entry.driver, &self.driver) {
            return EnsureAnnounced::DriverUnavailable;
        }
        if entry.interrupt_invalidated_through_epoch > self.start_epoch {
            return EnsureAnnounced::InterruptedOrSuperseded;
        }
        if entry.interrupt_in_progress > 0 {
            return EnsureAnnounced::InterruptInProgress;
        }
        if !entry.announced_permissions.contains_key(&perm_id) {
            let epoch = entry.bump_permission_epoch();
            entry.announced_permissions.insert(
                perm_id,
                AnnouncedPermission {
                    permission: self.permission.clone(),
                    explicitly_resolved_unknown: false,
                    epoch,
                },
            );
            crate::ws::broadcast_acp_permission_requested(
                &self.state,
                &self.session_id,
                self.permission.clone(),
            );
        }
        EnsureAnnounced::Ready
    }

    /// Revalidate under `acp_sessions.drivers` (no blocking I/O) that this claimed permission
    /// incarnation is still live, non-closing, and neither invalidated nor blocked by an
    /// interrupt immediately before dispatching `driver.respond_with_disposition(...)`.
    pub(crate) fn revalidate_before_dispatch(&self) -> EnsureAnnounced {
        let drivers = self
            .state
            .acp_sessions
            .drivers
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let Some(entry) = drivers.get(&self.session_id) else {
            return EnsureAnnounced::DriverUnavailable;
        };
        if entry.closing || !Arc::ptr_eq(&entry.driver, &self.driver) {
            return EnsureAnnounced::DriverUnavailable;
        }
        if entry.interrupt_invalidated_through_epoch > self.start_epoch {
            return EnsureAnnounced::InterruptedOrSuperseded;
        }
        if entry.interrupt_in_progress > 0 {
            return EnsureAnnounced::InterruptInProgress;
        }
        EnsureAnnounced::Ready
    }

    pub(crate) fn finish(mut self, outcome: AcpPermissionResponseOutcome) {
        self.finished = true;
        #[cfg(test)]
        test_hooks::maybe_pause_before_publish_lock();

        let perm_id = self.permission.request.request_id.clone();
        let reconcile_lock = {
            let mut drivers = self
                .state
                .acp_sessions
                .drivers
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let Some(entry) = drivers.get_mut(&self.session_id) else {
                return;
            };
            if !Arc::ptr_eq(&entry.driver, &self.driver) {
                return;
            }
            if entry
                .in_flight_permissions
                .get(&perm_id)
                .is_some_and(|p| p == &self.permission)
            {
                entry.in_flight_permissions.remove(&perm_id);
            }
            if entry.closing {
                return;
            }

            match outcome {
                AcpPermissionResponseOutcome::Confirmed => {
                    if entry
                        .announced_permissions
                        .get(&perm_id)
                        .is_some_and(|announced| announced.permission == self.permission)
                    {
                        entry.announced_permissions.remove(&perm_id);
                    }
                    entry.record_resolved_permission(self.permission.clone());
                    crate::ws::broadcast_acp_permission_resolved(
                        &self.state,
                        &self.session_id,
                        &perm_id,
                        crate::ws::AcpPermissionOutcome::Confirmed,
                    );
                }
                AcpPermissionResponseOutcome::OutcomeUnknown => {
                    let epoch = entry.record_resolved_permission(self.permission.clone());
                    match entry.announced_permissions.get_mut(&perm_id) {
                        Some(announced) if announced.permission == self.permission => {
                            announced.explicitly_resolved_unknown = true;
                            announced.epoch = epoch;
                        }
                        None => {
                            entry.announced_permissions.insert(
                                perm_id.clone(),
                                AnnouncedPermission {
                                    permission: self.permission.clone(),
                                    explicitly_resolved_unknown: true,
                                    epoch,
                                },
                            );
                        }
                        Some(_) => {}
                    }
                    crate::ws::broadcast_acp_permission_resolved(
                        &self.state,
                        &self.session_id,
                        &perm_id,
                        crate::ws::AcpPermissionOutcome::OutcomeUnknown,
                    );
                }
                AcpPermissionResponseOutcome::CancelledOrExpired
                | AcpPermissionResponseOutcome::StaleNotDispatched => {
                    let matches_announced = entry
                        .announced_permissions
                        .get(&perm_id)
                        .is_some_and(|announced| announced.permission == self.permission);
                    let should_broadcast =
                        entry
                            .announced_permissions
                            .get(&perm_id)
                            .is_some_and(|announced| {
                                announced.permission == self.permission
                                    && !announced.explicitly_resolved_unknown
                            });
                    if matches_announced {
                        entry.announced_permissions.remove(&perm_id);
                    }
                    let should_record_resolved = outcome
                        == AcpPermissionResponseOutcome::CancelledOrExpired
                        || matches_announced
                        || (entry.interrupt_invalidated_through_epoch <= self.start_epoch
                            && !entry.was_any_id_resolved_since(&perm_id, self.start_epoch));
                    if should_record_resolved {
                        entry.record_resolved_permission(self.permission.clone());
                    }
                    if should_broadcast {
                        crate::ws::broadcast_acp_permission_resolved(
                            &self.state,
                            &self.session_id,
                            &perm_id,
                            crate::ws::AcpPermissionOutcome::CancelledOrExpired,
                        );
                    }
                }
                AcpPermissionResponseOutcome::StillPending => {}
            }
            entry.needs_permission_resync = true;
            Arc::clone(&entry.event_sync_lock)
        };

        #[cfg(test)]
        test_hooks::maybe_pause_before_post_finish_reconcile();

        self.state
            .try_reconcile_acp_driver_events(&self.session_id, &self.driver, &reconcile_lock);
    }
}

impl Drop for AcpInFlightPermissionGuard {
    fn drop(&mut self) {
        if self.finished {
            return;
        }
        let perm_id = &self.permission.request.request_id;
        let reconcile_lock = {
            let mut drivers = self
                .state
                .acp_sessions
                .drivers
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if let Some(entry) = drivers.get_mut(&self.session_id)
                && Arc::ptr_eq(&entry.driver, &self.driver)
            {
                if entry
                    .in_flight_permissions
                    .get(perm_id)
                    .is_some_and(|p| p == &self.permission)
                {
                    entry.in_flight_permissions.remove(perm_id);
                }
                if !entry.closing {
                    entry.needs_permission_resync = true;
                    Some(Arc::clone(&entry.event_sync_lock))
                } else {
                    None
                }
            } else {
                None
            }
        };
        if let Some(lock) = reconcile_lock {
            self.state
                .try_reconcile_acp_driver_events(&self.session_id, &self.driver, &lock);
        }
    }
}

#[cfg(test)]
pub(crate) mod test_hooks {
    use std::cell::RefCell;
    use std::sync::mpsc::{Receiver, Sender};
    use std::time::Duration;

    type PauseGate = (Sender<()>, Receiver<()>);

    thread_local! {
        static PRE_PUBLISH_LOCK_GATE: RefCell<Option<PauseGate>> = const { RefCell::new(None) };
        static PRE_POST_FINISH_RECONCILE_GATE: RefCell<Option<PauseGate>> =
            const { RefCell::new(None) };
        static PRE_PERMISSION_LOOKUP_GATE: RefCell<Option<PauseGate>> =
            const { RefCell::new(None) };
        static INSIDE_RECORD_MUTATION_GATE: RefCell<Option<PauseGate>> =
            const { RefCell::new(None) };
    }

    pub(crate) struct PrePublishLockGateGuard(Option<PauseGate>);

    impl Drop for PrePublishLockGateGuard {
        fn drop(&mut self) {
            PRE_PUBLISH_LOCK_GATE.set(self.0.take());
        }
    }

    pub(crate) fn arm_pre_publish_lock_gate(
        entered_tx: Sender<()>,
        release_rx: Receiver<()>,
    ) -> PrePublishLockGateGuard {
        PrePublishLockGateGuard(PRE_PUBLISH_LOCK_GATE.replace(Some((entered_tx, release_rx))))
    }

    pub(crate) fn maybe_pause_before_publish_lock() {
        let gate = PRE_PUBLISH_LOCK_GATE.with(|slot| slot.borrow_mut().take());
        if let Some((entered_tx, release_rx)) = gate {
            let _ = entered_tx.send(());
            let _ = release_rx.recv_timeout(Duration::from_secs(10));
        }
    }

    pub(crate) struct PrePostFinishReconcileGateGuard(Option<PauseGate>);

    impl Drop for PrePostFinishReconcileGateGuard {
        fn drop(&mut self) {
            PRE_POST_FINISH_RECONCILE_GATE.set(self.0.take());
        }
    }

    pub(crate) fn arm_pre_post_finish_reconcile_gate(
        entered_tx: Sender<()>,
        release_rx: Receiver<()>,
    ) -> PrePostFinishReconcileGateGuard {
        PrePostFinishReconcileGateGuard(
            PRE_POST_FINISH_RECONCILE_GATE.replace(Some((entered_tx, release_rx))),
        )
    }

    pub(crate) fn maybe_pause_before_post_finish_reconcile() {
        let gate = PRE_POST_FINISH_RECONCILE_GATE.with(|slot| slot.borrow_mut().take());
        if let Some((entered_tx, release_rx)) = gate {
            let _ = entered_tx.send(());
            let _ = release_rx.recv_timeout(Duration::from_secs(10));
        }
    }

    pub(crate) struct PrePermissionLookupGateGuard(Option<PauseGate>);

    impl Drop for PrePermissionLookupGateGuard {
        fn drop(&mut self) {
            PRE_PERMISSION_LOOKUP_GATE.set(self.0.take());
        }
    }

    pub(crate) fn arm_pre_permission_lookup_gate(
        entered_tx: Sender<()>,
        release_rx: Receiver<()>,
    ) -> PrePermissionLookupGateGuard {
        PrePermissionLookupGateGuard(
            PRE_PERMISSION_LOOKUP_GATE.replace(Some((entered_tx, release_rx))),
        )
    }

    pub(crate) fn maybe_pause_before_permission_lookup() {
        let gate = PRE_PERMISSION_LOOKUP_GATE.with(|slot| slot.borrow_mut().take());
        if let Some((entered_tx, release_rx)) = gate {
            let _ = entered_tx.send(());
            let _ = release_rx.recv_timeout(Duration::from_secs(10));
        }
    }

    pub(crate) struct InsideRecordMutationGateGuard(Option<PauseGate>);

    impl Drop for InsideRecordMutationGateGuard {
        fn drop(&mut self) {
            INSIDE_RECORD_MUTATION_GATE.set(self.0.take());
        }
    }

    pub(crate) fn arm_inside_record_mutation_gate(
        entered_tx: Sender<()>,
        release_rx: Receiver<()>,
    ) -> InsideRecordMutationGateGuard {
        InsideRecordMutationGateGuard(
            INSIDE_RECORD_MUTATION_GATE.replace(Some((entered_tx, release_rx))),
        )
    }

    pub(crate) fn maybe_pause_inside_record_mutation() {
        let gate = INSIDE_RECORD_MUTATION_GATE.with(|slot| slot.borrow_mut().take());
        if let Some((entered_tx, release_rx)) = gate {
            let _ = entered_tx.send(());
            let _ = release_rx.recv_timeout(Duration::from_secs(10));
        }
    }
}

impl HubState {
    pub(crate) fn acp_driver(&self, session_id: &str) -> Option<Arc<dyn InteractiveSessionDriver>> {
        self.acp_sessions
            .drivers
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(session_id)
            .filter(|entry| !entry.closing)
            .map(|entry| Arc::clone(&entry.driver))
    }

    pub(crate) fn acp_driver_with_epoch(
        &self,
        session_id: &str,
    ) -> Option<(Arc<dyn InteractiveSessionDriver>, String)> {
        self.acp_sessions
            .drivers
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(session_id)
            .filter(|entry| !entry.closing)
            .map(|entry| (Arc::clone(&entry.driver), entry.transcript_epoch.clone()))
    }

    pub(crate) fn active_acp_drivers(&self) -> Vec<(String, Arc<dyn InteractiveSessionDriver>)> {
        self.acp_sessions
            .drivers
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .filter(|(_, entry)| !entry.closing)
            .map(|(id, entry)| (id.clone(), Arc::clone(&entry.driver)))
            .collect()
    }

    /// Definitive exit was verified under the exact hosted binding. Remove only
    /// that handle, even when a dead transport cannot acknowledge a close request.
    pub(crate) fn remove_exited_acp_driver(
        &self,
        id: &str,
        expected: &Arc<dyn InteractiveSessionDriver>,
    ) -> Option<Arc<dyn InteractiveSessionDriver>> {
        let mut drivers = self
            .acp_sessions
            .drivers
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if drivers
            .get(id)
            .is_some_and(|entry| !entry.closing && Arc::ptr_eq(&entry.driver, expected))
        {
            return drivers.remove(id).map(|entry| entry.driver);
        }
        None
    }

    pub(crate) fn acp_wire_socket(&self) -> Option<PathBuf> {
        self.acp_sessions
            .wire_socket
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    pub(crate) fn set_acp_wire_socket(&self, socket: Option<PathBuf>) {
        *self
            .acp_sessions
            .wire_socket
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = socket;
    }

    pub(crate) fn acp_factory(&self, vendor: &str) -> Option<Arc<dyn InteractiveSessionFactory>> {
        #[cfg(test)]
        if !self.acp_sessions.registry.vendors().is_empty() {
            return self
                .acp_sessions
                .registry
                .lookup(vendor, InteractiveSessionProtocol::AcpV1Stdio);
        }
        crate::acp_controls_api::lookup_acp_session_factory(vendor)
    }

    /// Return the per-session lock that serializes latest-record read/modify/write mutations to
    /// `HostedSessionRecord` (config updates, permission fence latch/clear/detail refinement, and
    /// lifecycle record transitions).
    ///
    /// # Strict Lock Ordering
    /// 1. Per-session `record_mutation_lock` (outermost — NEVER held across blocking `driver.*` I/O)
    /// 2. `fl-store` open / read / `persist_hosted_session` (dropped BEFORE acquiring `drivers`)
    /// 3. `acp_sessions.drivers` (short critical section only — NEVER held across `driver.*` or `fl-store` I/O)
    pub(crate) fn acp_record_mutation_lock(&self, session_id: &str) -> Arc<Mutex<()>> {
        let mut locks = self
            .acp_sessions
            .record_mutation_locks
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        Arc::clone(
            locks
                .entry(session_id.to_string())
                .or_insert_with(|| Arc::new(Mutex::new(()))),
        )
    }

    /// Fast mirror check for whether the exact live `binding` has any uncertain ACP permission
    /// fences latched.
    pub(crate) fn has_acp_uncertain_permission_fence(
        &self,
        session_id: &str,
        binding: &AdapterIdentityBinding,
    ) -> bool {
        self.acp_sessions
            .drivers
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(session_id)
            .is_some_and(|entry| {
                entry.driver.binding() == *binding
                    && entry
                        .uncertain_permission_fences
                        .iter()
                        .any(|fence| fence.key.matches_binding(binding))
            })
    }

    /// Snapshot all uncertain ACP permission fences mirrored for the exact live `binding`.
    /// Returns `Some(matching)` when a live non-closing driver entry matches `binding`, or `None`
    /// when the driver entry is absent, closing, or bound to a different session identity.
    pub(crate) fn acp_uncertain_permission_fences_for_binding(
        &self,
        session_id: &str,
        binding: &AdapterIdentityBinding,
    ) -> Option<Vec<AcpUncertainPermissionFence>> {
        self.acp_sessions
            .drivers
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(session_id)
            .filter(|entry| !entry.closing && entry.driver.binding() == *binding)
            .map(|entry| {
                entry
                    .uncertain_permission_fences
                    .iter()
                    .filter(|fence| fence.key.matches_binding(binding))
                    .cloned()
                    .collect()
            })
    }

    /// Snapshot all uncertain ACP permission fences mirrored for the exact live driver
    /// incarnation `(driver, expected_epoch)`. Returns `Some(matching)` only when the installed
    /// non-closing entry matches both `Arc::ptr_eq(&entry.driver, driver)` and
    /// `entry.transcript_epoch == expected_epoch` (never re-acquiring by binding alone).
    pub(crate) fn acp_uncertain_permission_fences_for_driver(
        &self,
        session_id: &str,
        driver: &Arc<dyn InteractiveSessionDriver>,
        expected_epoch: &str,
        driver_binding: &AdapterIdentityBinding,
    ) -> Option<Vec<AcpUncertainPermissionFence>> {
        self.acp_sessions
            .drivers
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(session_id)
            .filter(|entry| {
                !entry.closing
                    && Arc::ptr_eq(&entry.driver, driver)
                    && entry.transcript_epoch == expected_epoch
            })
            .map(|entry| {
                entry
                    .uncertain_permission_fences
                    .iter()
                    .filter(|fence| fence.key.matches_binding(driver_binding))
                    .cloned()
                    .collect()
            })
    }

    /// Serialized latest-record read/modify/write helper for a live ACP `HostedSessionRecord`.
    ///
    /// Enforces lock ordering:
    /// 1. `acp_record_mutation_lock(session_id)`
    /// 2. `fl-store` open / reload / verify / `persist_hosted_session` (dropped before `drivers`)
    /// 3. `acp_sessions.drivers` mirror sync (ONLY after durable persist succeeds)
    pub(crate) fn mutate_live_acp_hosted_session_record<F, R>(
        &self,
        authority: &fl_store::registry_authority::RegistryAuthorityGuard,
        session_id: &str,
        driver: &Arc<dyn InteractiveSessionDriver>,
        by: &str,
        mutate: F,
    ) -> Result<R, AcpFenceMutationError>
    where
        F: FnOnce(&mut HostedSessionRecord) -> Result<(bool, R), AcpFenceMutationError>,
    {
        let record_lock = self.acp_record_mutation_lock(session_id);
        let _record_guard = record_lock.lock().unwrap_or_else(PoisonError::into_inner);

        if !self
            .acp_driver(session_id)
            .is_some_and(|live| Arc::ptr_eq(&live, driver))
        {
            return Err(AcpFenceMutationError::DriverUnavailable);
        }

        #[cfg(test)]
        test_hooks::maybe_pause_inside_record_mutation();

        if !self
            .acp_driver(session_id)
            .is_some_and(|live| Arc::ptr_eq(&live, driver))
        {
            return Err(AcpFenceMutationError::DriverUnavailable);
        }

        let (result, mutated, latest_fences) = {
            let store = self
                .reopen_registry_store(authority)
                .map_err(|err| AcpFenceMutationError::StoreUnavailable(err.to_string()))?;
            let mut record = crate::lifecycle::get_hosted_session_by_id(&*store, session_id)
                .map_err(|err| AcpFenceMutationError::StoreUnavailable(err.to_string()))?
                .ok_or(AcpFenceMutationError::DriverUnavailable)?;
            if record.status != crate::lifecycle::STATUS_RUNNING
                || !crate::lifecycle::is_live_hosted(&record)
            {
                return Err(AcpFenceMutationError::DriverUnavailable);
            }
            if !record_matches_driver(&record, driver.as_ref())
                || crate::lifecycle::ensure_acp_assignment(&*store, &record).is_err()
            {
                return Err(AcpFenceMutationError::BindingMismatch);
            }

            let (mutated, output) = mutate(&mut record)?;
            if mutated {
                record.updated_at_ms = crate::stamp::now().unix_millis();
                crate::lifecycle::persist_hosted_session(&*store, &record, by)
                    .map_err(|err| AcpFenceMutationError::PersistFailed(err.to_string()))?;
            }
            (output, mutated, record.acp_uncertain_permission_fences)
        };

        if mutated {
            self.discovery_snapshots.invalidate();
        }

        let mut drivers = self
            .acp_sessions
            .drivers
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(entry) = drivers.get_mut(session_id)
            && Arc::ptr_eq(&entry.driver, driver)
        {
            entry.uncertain_permission_fences = latest_fences;
        }
        Ok(result)
    }

    /// Durably latch a write-ahead uncertain ACP permission fence for an exact `(session, turn,
    /// permission, attempt)` key before writing to the vendor transport, synchronizing the live
    /// driver mirror only after durable persistence succeeds.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn latch_acp_uncertain_permission_fence(
        &self,
        authority: &fl_store::registry_authority::RegistryAuthorityGuard,
        session_id: &str,
        driver: &Arc<dyn InteractiveSessionDriver>,
        key: AcpPermissionFenceKey,
        decision: &str,
        detail: &str,
        by: &str,
    ) -> Result<AcpUncertainPermissionFence, AcpFenceMutationError> {
        let binding = driver.binding();
        if !key.matches_binding(&binding)
            || key.turn_id.trim().is_empty()
            || key.permission_id.trim().is_empty()
            || key.attempt_id.trim().is_empty()
        {
            return Err(AcpFenceMutationError::BindingMismatch);
        }
        let decision = decision.trim().to_string();
        let detail = sanitize_acp_permission_fence_detail(detail);
        self.mutate_live_acp_hosted_session_record(authority, session_id, driver, by, |record| {
            if !key.matches_record_session(record) {
                return Err(AcpFenceMutationError::BindingMismatch);
            }
            if record
                .acp_uncertain_permission_fences
                .iter()
                .any(|existing| existing.key == key)
            {
                return Err(AcpFenceMutationError::DuplicateAttempt);
            }
            if record.acp_uncertain_permission_fences.len() >= MAX_ACP_UNCERTAIN_PERMISSION_FENCES {
                return Err(AcpFenceMutationError::CapacityExceeded);
            }
            let fence = AcpUncertainPermissionFence {
                key,
                decision,
                detail,
                latched_at_ms: crate::stamp::now().unix_millis(),
            };
            record.acp_uncertain_permission_fences.push(fence.clone());
            Ok((true, fence))
        })
    }

    /// Clear ONLY the exact matching `fence_key` entry from the durable record and mirror.
    /// Fails closed if persistence fails (neither store nor mirror clears the fence).
    pub(crate) fn clear_acp_uncertain_permission_fence(
        &self,
        authority: &fl_store::registry_authority::RegistryAuthorityGuard,
        session_id: &str,
        driver: &Arc<dyn InteractiveSessionDriver>,
        fence_key: &AcpPermissionFenceKey,
        by: &str,
    ) -> Result<bool, AcpFenceMutationError> {
        let binding = driver.binding();
        if !fence_key.matches_binding(&binding) {
            return Err(AcpFenceMutationError::BindingMismatch);
        }
        self.mutate_live_acp_hosted_session_record(authority, session_id, driver, by, |record| {
            if !fence_key.matches_record_session(record) {
                return Err(AcpFenceMutationError::BindingMismatch);
            }
            let before = record.acp_uncertain_permission_fences.len();
            record
                .acp_uncertain_permission_fences
                .retain(|existing| existing.key != *fence_key);
            let removed = record.acp_uncertain_permission_fences.len() != before;
            Ok((removed, removed))
        })
    }

    /// Best-effort refinement of the sanitized `detail` text on an already-latched fence key
    /// while preserving the fence itself.
    pub(crate) fn update_acp_uncertain_permission_fence_detail(
        &self,
        authority: &fl_store::registry_authority::RegistryAuthorityGuard,
        session_id: &str,
        driver: &Arc<dyn InteractiveSessionDriver>,
        fence_key: &AcpPermissionFenceKey,
        detail: &str,
        by: &str,
    ) -> Result<bool, AcpFenceMutationError> {
        let binding = driver.binding();
        if !fence_key.matches_binding(&binding) {
            return Err(AcpFenceMutationError::BindingMismatch);
        }
        let detail = sanitize_acp_permission_fence_detail(detail);
        self.mutate_live_acp_hosted_session_record(authority, session_id, driver, by, |record| {
            if !fence_key.matches_record_session(record) {
                return Err(AcpFenceMutationError::BindingMismatch);
            }
            let Some(existing) = record
                .acp_uncertain_permission_fences
                .iter_mut()
                .find(|existing| existing.key == *fence_key)
            else {
                return Ok((false, false));
            };
            if existing.detail == detail {
                return Ok((false, true));
            }
            existing.detail = detail;
            Ok((true, true))
        })
    }

    /// Install only after the corresponding record and route have been durably published.
    /// Seeds `LiveDriver.uncertain_permission_fences` from `record.acp_uncertain_permission_fences`
    /// BEFORE inserting into `acp_sessions.drivers` so no concurrent claim or read can observe an
    /// unseeded driver.
    pub(crate) fn publish_acp_driver(
        &self,
        record: &HostedSessionRecord,
        driver: Arc<dyn InteractiveSessionDriver>,
    ) -> Result<(), LifecycleError> {
        let live = LiveDriver::new(
            driver,
            false,
            record.acp_uncertain_permission_fences.clone(),
        );
        let mut drivers = self
            .acp_sessions
            .drivers
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if drivers.contains_key(&record.session_id) {
            return Err(conflict(
                "acp_runtime_occupied",
                "ACP driver is already installed",
            ));
        }
        drivers.insert(record.session_id.clone(), live);
        Ok(())
    }

    /// Return the per-driver control mutation lock that serializes `/model`, `/acp/model`, and
    /// `/acp/mode` updates on the exact installed driver instance.
    pub(crate) fn acp_control_mutation_lock(
        &self,
        session_id: &str,
        driver: &Arc<dyn InteractiveSessionDriver>,
    ) -> Option<Arc<Mutex<()>>> {
        self.acp_sessions
            .drivers
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(session_id)
            .filter(|entry| !entry.closing && Arc::ptr_eq(&entry.driver, driver))
            .map(|entry| Arc::clone(&entry.control_mutation_lock))
    }

    /// Execute a non-blocking WS publication closure while holding `acp_sessions.drivers`,
    /// atomically verifying that `driver` is still the live, non-closing handle for `session_id`.
    /// This strictly orders WS broadcasts before driver close or replacement.
    pub(crate) fn publish_acp_events_for_driver(
        &self,
        session_id: &str,
        driver: &Arc<dyn InteractiveSessionDriver>,
        publish: impl FnOnce(),
    ) -> bool {
        #[cfg(test)]
        test_hooks::maybe_pause_before_publish_lock();

        let drivers = self
            .acp_sessions
            .drivers
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(entry) = drivers.get(session_id) {
            if !entry.closing && Arc::ptr_eq(&entry.driver, driver) {
                publish();
                return true;
            }
            return false;
        }
        #[cfg(test)]
        if crate::acp_controls_api::is_test_acp_driver(session_id, driver) {
            drop(drivers);
            publish();
            return true;
        }
        false
    }

    /// Short-locked snapshot of the live ACP driver entry and its monotonic
    /// `interrupt_admission_epoch` taken BEFORE any driver trait calls.
    ///
    /// Performs ZERO driver calls while holding `acp_sessions.drivers`.
    pub(crate) fn acp_interrupt_entry_snapshot(
        &self,
        session_id: &str,
    ) -> AcpInterruptEntrySnapshot {
        let drivers = self
            .acp_sessions
            .drivers
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let Some(entry) = drivers.get(session_id) else {
            return AcpInterruptEntrySnapshot::Unavailable;
        };
        if entry.closing {
            return AcpInterruptEntrySnapshot::Unavailable;
        }
        if entry.interrupt_in_progress > 0 {
            return AcpInterruptEntrySnapshot::AlreadyInProgress;
        }
        AcpInterruptEntrySnapshot::Ready {
            driver: Arc::clone(&entry.driver),
            interrupt_admission_epoch: entry.interrupt_admission_epoch,
        }
    }

    /// Return whether an interrupt is currently in progress for the exact live, non-closing
    /// driver. Acquires `acp_sessions.drivers` only for the lookup (never across driver I/O).
    pub(crate) fn acp_interrupt_in_progress(
        &self,
        session_id: &str,
        driver: &Arc<dyn InteractiveSessionDriver>,
    ) -> bool {
        self.acp_sessions
            .drivers
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(session_id)
            .is_some_and(|entry| {
                !entry.closing
                    && Arc::ptr_eq(&entry.driver, driver)
                    && entry.interrupt_in_progress > 0
            })
    }

    /// Return whether the driver's monotonic `interrupt_admission_epoch` has advanced past
    /// `expected_admission_epoch` (indicating an overlapping interrupt already entered the
    /// critical section). Never performs driver I/O under the lock.
    pub(crate) fn acp_interrupt_epoch_changed(
        &self,
        session_id: &str,
        driver: &Arc<dyn InteractiveSessionDriver>,
        expected_admission_epoch: u64,
    ) -> bool {
        self.acp_sessions
            .drivers
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(session_id)
            .is_some_and(|entry| {
                !entry.closing
                    && Arc::ptr_eq(&entry.driver, driver)
                    && entry.interrupt_admission_epoch != expected_admission_epoch
            })
    }

    /// Begin a single-flight interrupt boundary for the exact live, non-closing driver
    /// without holding `acp_sessions.drivers` across the blocking `driver.interrupt_target(...)`
    /// call. Fails closed with [`BeginAcpInterrupt::Superseded`] if another interrupt already
    /// advanced `interrupt_admission_epoch` after this caller's initial entry snapshot.
    pub(crate) fn begin_acp_interrupt(
        &self,
        session_id: &str,
        driver: &Arc<dyn InteractiveSessionDriver>,
        expected_admission_epoch: u64,
    ) -> BeginAcpInterrupt {
        let mut drivers = self
            .acp_sessions
            .drivers
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let Some(entry) = drivers.get_mut(session_id) else {
            return BeginAcpInterrupt::Unavailable;
        };
        if entry.closing || !Arc::ptr_eq(&entry.driver, driver) {
            return BeginAcpInterrupt::Unavailable;
        }
        if entry.interrupt_in_progress > 0 {
            return BeginAcpInterrupt::AlreadyInProgress;
        }
        if entry.interrupt_admission_epoch != expected_admission_epoch {
            return BeginAcpInterrupt::Superseded;
        }
        entry.interrupt_admission_epoch = entry.interrupt_admission_epoch.wrapping_add(1);
        entry.interrupt_in_progress += 1;
        BeginAcpInterrupt::Acquired(Box::new(AcpInterruptGuard {
            state: self.clone(),
            session_id: session_id.to_string(),
            driver: Arc::clone(driver),
            finished: false,
        }))
    }

    /// Snapshot the current monotonic permission state epoch for the exact live, non-closing
    /// driver before reading `driver.pending_permissions()`.
    pub(crate) fn acp_permission_state_epoch(
        &self,
        session_id: &str,
        driver: &Arc<dyn InteractiveSessionDriver>,
    ) -> Option<u64> {
        self.acp_sessions
            .drivers
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(session_id)
            .filter(|entry| !entry.closing && Arc::ptr_eq(&entry.driver, driver))
            .map(|entry| entry.permission_state_epoch)
    }

    /// Exclusively claim a specific permission incarnation before calling `driver.respond(...)`.
    pub(crate) fn begin_acp_permission_response(
        &self,
        session_id: &str,
        driver: &Arc<dyn InteractiveSessionDriver>,
        permission: InteractivePendingPermission,
        start_epoch: u64,
    ) -> BeginPermissionResponse {
        let mut drivers = self
            .acp_sessions
            .drivers
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let Some(entry) = drivers.get_mut(session_id) else {
            return BeginPermissionResponse::DriverUnavailable;
        };
        if entry.closing || !Arc::ptr_eq(&entry.driver, driver) {
            return BeginPermissionResponse::DriverUnavailable;
        }
        let perm_id = permission.request.request_id.clone();
        if entry.was_any_id_resolved_since(&perm_id, start_epoch) {
            return BeginPermissionResponse::AlreadyResolvedOrSuperseded;
        }
        if let Some(announced) = entry.announced_permissions.get(&perm_id)
            && announced.permission != permission
        {
            return BeginPermissionResponse::AlreadyResolvedOrSuperseded;
        }
        if entry.interrupt_invalidated_through_epoch > start_epoch {
            let is_unchanged_previously_announced = entry
                .announced_permissions
                .get(&perm_id)
                .is_some_and(|announced| {
                    announced.permission == permission
                        && announced.epoch <= start_epoch
                        && !announced.explicitly_resolved_unknown
                });
            if is_unchanged_previously_announced {
                return BeginPermissionResponse::StalePreviouslyAnnounced;
            }
            return BeginPermissionResponse::AlreadyResolvedOrSuperseded;
        }
        if entry.in_flight_permissions.contains_key(&perm_id) {
            return BeginPermissionResponse::InFlightConflict;
        }
        if entry.interrupt_in_progress > 0 {
            return BeginPermissionResponse::InterruptInProgress;
        }
        entry
            .in_flight_permissions
            .insert(perm_id, permission.clone());
        BeginPermissionResponse::Claimed(Box::new(AcpInFlightPermissionGuard {
            state: self.clone(),
            session_id: session_id.to_string(),
            driver: Arc::clone(driver),
            permission,
            start_epoch,
            finished: false,
        }))
    }

    /// Reconcile a permission observed absent while an interrupt is in progress without claiming
    /// `in_flight_permissions`: if not in-flight, not already resolved since `start_epoch`, and
    /// not superseded by a newer announced incarnation, remove+broadcast `cancelled_or_expired`
    /// only if this exact incarnation was already announced and not explicitly marked
    /// `OutcomeUnknown`, and record resolution history only if it was announced or not already
    /// invalidated by an interrupt advancing past `start_epoch`.
    pub(crate) fn reconcile_interrupted_absent_permission(
        &self,
        session_id: &str,
        driver: &Arc<dyn InteractiveSessionDriver>,
        permission: InteractivePendingPermission,
        start_epoch: u64,
    ) {
        #[cfg(test)]
        test_hooks::maybe_pause_before_publish_lock();

        let perm_id = permission.request.request_id.clone();
        let mut drivers = self
            .acp_sessions
            .drivers
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let Some(entry) = drivers.get_mut(session_id) else {
            return;
        };
        if entry.closing || !Arc::ptr_eq(&entry.driver, driver) {
            return;
        }
        if entry.in_flight_permissions.contains_key(&perm_id) {
            return;
        }
        if entry.was_any_id_resolved_since(&perm_id, start_epoch) {
            return;
        }
        if entry
            .announced_permissions
            .get(&perm_id)
            .is_some_and(|announced| announced.permission != permission)
        {
            return;
        }
        let matches_announced = entry
            .announced_permissions
            .get(&perm_id)
            .is_some_and(|announced| announced.permission == permission);
        let should_broadcast = entry
            .announced_permissions
            .get(&perm_id)
            .is_some_and(|announced| {
                announced.permission == permission && !announced.explicitly_resolved_unknown
            });
        if matches_announced {
            entry.announced_permissions.remove(&perm_id);
        }
        if matches_announced || entry.interrupt_invalidated_through_epoch <= start_epoch {
            entry.record_resolved_permission(permission);
        }
        if should_broadcast {
            crate::ws::broadcast_acp_permission_resolved(
                self,
                session_id,
                &perm_id,
                crate::ws::AcpPermissionOutcome::CancelledOrExpired,
            );
        }
    }

    /// Reconcile a permission ID that is already absent from `driver.pending_permissions()` during
    /// an explicit respond call: if it was announced at or before `start_epoch`, is not in-flight,
    /// and was not already explicitly marked `OutcomeUnknown`, remove it and emit
    /// `cancelled_or_expired` once under `acp_sessions.drivers`.
    pub(crate) fn mark_absent_acp_permission_cancelled(
        &self,
        session_id: &str,
        driver: &Arc<dyn InteractiveSessionDriver>,
        permission_id: &str,
        start_epoch: u64,
    ) {
        let mut drivers = self
            .acp_sessions
            .drivers
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let Some(entry) = drivers.get_mut(session_id) else {
            return;
        };
        if entry.closing || !Arc::ptr_eq(&entry.driver, driver) {
            return;
        }
        if entry.in_flight_permissions.contains_key(permission_id) {
            return;
        }
        let Some(announced) = entry.announced_permissions.get(permission_id) else {
            return;
        };
        if announced.epoch > start_epoch {
            return;
        }
        let announced = entry
            .announced_permissions
            .remove(permission_id)
            .expect("checked above");
        entry.record_resolved_permission(announced.permission);
        if !announced.explicitly_resolved_unknown {
            crate::ws::broadcast_acp_permission_resolved(
                self,
                session_id,
                permission_id,
                crate::ws::AcpPermissionOutcome::CancelledOrExpired,
            );
        }
    }

    #[cfg(test)]
    pub(crate) fn set_acp_driver_closing_for_test(&self, session_id: &str, closing: bool) {
        if let Some(entry) = self
            .acp_sessions
            .drivers
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get_mut(session_id)
        {
            entry.closing = closing;
        }
    }

    /// Synchronize live ACP driver state (pending permission lifecycle transitions and changed
    /// usage snapshots) into `/ws/v1` broadcasts and return that exact synchronized snapshot.
    /// Blocking driver snapshots run outside `acp_sessions.drivers` (serialized by a per-driver
    /// `event_sync_lock`); tracking updates and non-blocking WS broadcasts execute atomically
    /// under `acp_sessions.drivers` after verifying the exact driver is still live and non-closing.
    pub(crate) fn sync_acp_driver_events(
        &self,
        session_id: &str,
        driver: &Arc<dyn InteractiveSessionDriver>,
    ) -> (
        Vec<InteractivePendingPermission>,
        Option<InteractiveUsageSnapshot>,
    ) {
        enum SyncLookup {
            Registered(Arc<Mutex<()>>),
            StaleOrClosing,
            Unregistered,
        }

        let lookup = {
            let drivers = self
                .acp_sessions
                .drivers
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            match drivers.get(session_id) {
                Some(entry) if !entry.closing && Arc::ptr_eq(&entry.driver, driver) => {
                    SyncLookup::Registered(Arc::clone(&entry.event_sync_lock))
                }
                Some(_) => SyncLookup::StaleOrClosing,
                None => SyncLookup::Unregistered,
            }
        };

        let event_sync_lock = match lookup {
            SyncLookup::Registered(lock) => lock,
            SyncLookup::StaleOrClosing => return (Vec::new(), None),
            SyncLookup::Unregistered => {
                return (driver.pending_permissions(), driver.usage_snapshot());
            }
        };

        let sync_guard = event_sync_lock
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        self.run_acp_event_sync_loop(session_id, driver, sync_guard, true)
    }

    fn try_reconcile_acp_driver_events(
        &self,
        session_id: &str,
        driver: &Arc<dyn InteractiveSessionDriver>,
        event_sync_lock: &Arc<Mutex<()>>,
    ) {
        if std::thread::panicking() {
            return;
        }
        let Ok(sync_guard) = event_sync_lock.try_lock() else {
            // Another `sync_acp_driver_events` call currently holds `event_sync_lock`; it will
            // observe `needs_permission_resync == true` under `drivers` before dropping its guard.
            return;
        };
        let _ = self.run_acp_event_sync_loop(session_id, driver, sync_guard, false);
    }

    fn run_acp_event_sync_loop(
        &self,
        session_id: &str,
        driver: &Arc<dyn InteractiveSessionDriver>,
        sync_guard: std::sync::MutexGuard<'_, ()>,
        allow_pause_hook: bool,
    ) -> (
        Vec<InteractivePendingPermission>,
        Option<InteractiveUsageSnapshot>,
    ) {
        let mut sync_guard = Some(sync_guard);
        let mut first_result: Option<(
            Vec<InteractivePendingPermission>,
            Option<InteractiveUsageSnapshot>,
        )> = None;
        #[cfg(test)]
        let mut pause_hook = allow_pause_hook;
        #[cfg(not(test))]
        let _ = allow_pause_hook;

        loop {
            let start_epoch = {
                let mut drivers = self
                    .acp_sessions
                    .drivers
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                match drivers.get_mut(session_id) {
                    Some(entry) if !entry.closing && Arc::ptr_eq(&entry.driver, driver) => {
                        if entry.interrupt_in_progress > 0 {
                            entry.needs_permission_resync = true;
                            let snapshot =
                                first_result.unwrap_or_else(|| entry.announced_visible_snapshot());
                            drop(sync_guard.take());
                            return snapshot;
                        }
                        entry.needs_permission_resync = false;
                        entry.permission_state_epoch
                    }
                    _ => {
                        drop(sync_guard.take());
                        return first_result.unwrap_or_else(|| (Vec::new(), None));
                    }
                }
            };

            let pending = driver.pending_permissions();
            let usage = driver.usage_snapshot();

            #[cfg(test)]
            if pause_hook {
                pause_hook = false;
                test_hooks::maybe_pause_before_publish_lock();
            }

            let mut drivers = self
                .acp_sessions
                .drivers
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let Some(entry) = drivers.get_mut(session_id) else {
                drop(sync_guard.take());
                return first_result.unwrap_or_else(|| (Vec::new(), None));
            };
            if entry.closing || !Arc::ptr_eq(&entry.driver, driver) {
                drop(sync_guard.take());
                return first_result.unwrap_or_else(|| (Vec::new(), None));
            }
            if entry.interrupt_in_progress > 0 {
                entry.needs_permission_resync = true;
                let snapshot = first_result.unwrap_or_else(|| entry.announced_visible_snapshot());
                drop(sync_guard.take());
                return snapshot;
            }
            if entry.interrupt_invalidated_through_epoch > start_epoch {
                continue;
            }

            let current_ids: BTreeSet<&str> = pending
                .iter()
                .map(|perm| perm.request.request_id.as_str())
                .collect();
            let disappeared_ids: Vec<String> = entry
                .announced_permissions
                .iter()
                .filter(|(id, announced)| {
                    !current_ids.contains(id.as_str())
                        && announced.epoch <= start_epoch
                        && !entry.in_flight_permissions.contains_key(id.as_str())
                })
                .map(|(id, _)| id.clone())
                .collect();
            for id in disappeared_ids {
                if let Some(announced) = entry.announced_permissions.remove(&id) {
                    entry.record_resolved_permission(announced.permission);
                    if !announced.explicitly_resolved_unknown {
                        crate::ws::broadcast_acp_permission_resolved(
                            self,
                            session_id,
                            &id,
                            crate::ws::AcpPermissionOutcome::CancelledOrExpired,
                        );
                    }
                }
            }

            let mut visible_pending = Vec::with_capacity(pending.len());
            for perm in pending {
                let id = &perm.request.request_id;
                if entry
                    .in_flight_permissions
                    .get(id)
                    .is_some_and(|in_flight| in_flight != &perm)
                {
                    // Hold a reused `request_id` successor back until the prior incarnation
                    // finishes publishing its resolution so `REQ(B)` strictly follows `RES(A)`.
                    continue;
                }
                if entry.was_resolved_since(&perm, start_epoch) {
                    visible_pending.push(perm);
                    continue;
                }
                match entry.announced_permissions.get(id) {
                    None => {
                        let epoch = entry.bump_permission_epoch();
                        entry.announced_permissions.insert(
                            id.clone(),
                            AnnouncedPermission {
                                permission: perm.clone(),
                                explicitly_resolved_unknown: false,
                                epoch,
                            },
                        );
                        crate::ws::broadcast_acp_permission_requested(
                            self,
                            session_id,
                            perm.clone(),
                        );
                    }
                    Some(prev) if prev.permission != perm => {
                        if prev.epoch > start_epoch || entry.in_flight_permissions.contains_key(id)
                        {
                            continue;
                        }
                        let prev = entry
                            .announced_permissions
                            .remove(id)
                            .expect("checked above");
                        entry.record_resolved_permission(prev.permission);
                        if !prev.explicitly_resolved_unknown {
                            crate::ws::broadcast_acp_permission_resolved(
                                self,
                                session_id,
                                id,
                                crate::ws::AcpPermissionOutcome::CancelledOrExpired,
                            );
                        }
                        let epoch = entry.bump_permission_epoch();
                        entry.announced_permissions.insert(
                            id.clone(),
                            AnnouncedPermission {
                                permission: perm.clone(),
                                explicitly_resolved_unknown: false,
                                epoch,
                            },
                        );
                        crate::ws::broadcast_acp_permission_requested(
                            self,
                            session_id,
                            perm.clone(),
                        );
                    }
                    Some(_) => {}
                }
                visible_pending.push(perm);
            }

            if let Some(snapshot) = usage.as_ref()
                && entry.last_broadcast_usage.as_ref() != Some(snapshot)
            {
                entry.last_broadcast_usage = Some(snapshot.clone());
                crate::ws::broadcast_acp_usage_updated(self, session_id, snapshot.clone());
            }

            if first_result.is_none() {
                first_result = Some((visible_pending, usage));
            }
            if !entry.needs_permission_resync {
                // Drop `event_sync_lock` while still holding `drivers` so no concurrent `finish()`
                // can observe `try_lock() == WouldBlock` after we already checked `needs_permission_resync`.
                drop(sync_guard.take());
                return first_result.unwrap_or_else(|| (Vec::new(), None));
            }
        }
    }

    /// Keep a failed activation's exact handle quarantined if shutdown could not be proved.
    pub(crate) fn abort_acp_activation(
        &self,
        record: &HostedSessionRecord,
        driver: Arc<dyn InteractiveSessionDriver>,
    ) -> Result<(), LifecycleError> {
        if let Err(error) = close(driver.as_ref()) {
            if record_matches_driver(record, driver.as_ref()) {
                self.acp_sessions
                    .drivers
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .entry(record.session_id.clone())
                    .or_insert_with(|| {
                        LiveDriver::new(
                            driver,
                            true,
                            record.acp_uncertain_permission_fences.clone(),
                        )
                    });
            }
            return Err(error);
        }
        Ok(())
    }

    /// Disable new lookups before closing. Keep the handle inaccessible on a close error
    /// so a later lifecycle operation can retry close without starting a second driver.
    pub(crate) fn close_acp_driver(
        &self,
        record: &HostedSessionRecord,
    ) -> Result<bool, LifecycleError> {
        let mut drivers = self
            .acp_sessions
            .drivers
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let Some(entry) = drivers.get_mut(&record.session_id) else {
            return Ok(false);
        };
        if !record_matches_driver(record, entry.driver.as_ref()) {
            return Err(conflict(
                "acp_binding_changed",
                "ACP driver assignment changed",
            ));
        }
        entry.closing = true;
        let driver = Arc::clone(&entry.driver);
        drop(drivers);
        close(&*driver)?;
        let mut drivers = self
            .acp_sessions
            .drivers
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if drivers
            .get(&record.session_id)
            .is_some_and(|current| Arc::ptr_eq(&driver, &current.driver))
        {
            drivers.remove(&record.session_id);
        }
        Ok(true)
    }
}

pub(crate) fn conflict(code: &'static str, detail: impl Into<String>) -> LifecycleError {
    LifecycleError::ProtocolConflict {
        code,
        detail: detail.into(),
    }
}

#[derive(Debug, Clone, Copy)]
pub(crate) enum AcpActivation {
    Launch,
    Resume(InteractiveResumeMode),
}

pub(crate) fn check_opt_in(
    request: SessionProtocolKind,
    enabled: bool,
    proof: Option<&AcpProfileProofRecord>,
) -> Result<(), LifecycleError> {
    match evaluate_acp_opt_in(enabled, false, request, proof) {
        AcpOptInDecision::AllowedExperimentalOptIn { .. } => Ok(()),
        AcpOptInDecision::RefusedOptInDisabled => Err(conflict(
            "acp_opt_in_disabled",
            "ACP is disabled in Hub settings",
        )),
        _ => Err(conflict(
            "acp_protocol_unavailable",
            "ACP activation was refused",
        )),
    }
}

/// Only a trusted live profile matching the proof may claim admission. Phase 2B has no
/// trusted profile provider. Even a fingerprint in a durable row cannot prove a new driver.
pub(crate) fn production_admitted(
    active: Option<&fl_core::AcpProfileFingerprint>,
    proof: Option<&AcpProfileProofRecord>,
) -> bool {
    active.zip(proof).is_some_and(|(fingerprint, proof)| {
        *fingerprint == proof.fingerprint && proof.production_admitted()
    })
}

/// The driver request represents posture and a sandbox flag. Reject policies and reviewer
/// overrides that cannot be translated into those axes. Turn on isolation unless the
/// already-authorized launch permission explicitly turns the sandbox off.
pub(crate) fn sandbox_for(permission: &LaunchPermission) -> Result<bool, LifecycleError> {
    match permission {
        LaunchPermission::Axes {
            sandbox,
            auto_approval: None,
            ..
        } => Ok(*sandbox != SandboxChoice::Off),
        _ => Err(conflict(
            "acp_permission_unsupported",
            "ACP cannot apply the supplied permission policy or approval reviewer override",
        )),
    }
}

pub(crate) fn record_matches_driver(
    record: &HostedSessionRecord,
    driver: &dyn InteractiveSessionDriver,
) -> bool {
    let binding = driver.binding();
    record.session_protocol == SessionProtocolKind::AcpV1Stdio
        && driver.vendor_id() == record.vendor
        && binding.host_session == record.session_id
        && record
            .acp_assignment
            .as_ref()
            .and_then(|anchor| anchor.agent_id())
            .is_some_and(|agent_id| agent_id.as_str() == binding.agent_id)
        && Some(binding.generation) == record.acp_generation
        && binding.vendor_session_id == record.acp_session_id
        && record.acp_session_id.as_deref() == Some(driver.vendor_session_id().as_str())
}

pub(crate) fn close(driver: &dyn InteractiveSessionDriver) -> Result<(), LifecycleError> {
    if driver.close_session(CLOSE_TIMEOUT).is_ok()
        || matches!(
            driver.observe(&driver.binding(), EXIT_OBSERVATION_TIMEOUT),
            Ok(AdapterReadiness::Exited)
        )
    {
        Ok(())
    } else {
        Err(conflict(
            "acp_close_failed",
            "ACP driver did not confirm session close",
        ))
    }
}

pub(crate) fn activate(
    factory: &dyn InteractiveSessionFactory,
    record: &HostedSessionRecord,
    agent_id: &str,
    activation: AcpActivation,
) -> Result<Arc<dyn InteractiveSessionDriver>, LifecycleError> {
    let permission = record.launch_permission();
    let sandbox = sandbox_for(&permission)?;
    let cwd = record
        .cwd
        .as_deref()
        .map(Path::new)
        .filter(|cwd| cwd.is_absolute() && cwd.is_dir())
        .ok_or_else(|| {
            conflict(
                "acp_cwd_unavailable",
                "ACP workspace directory is unavailable",
            )
        })?;
    let generation = record
        .acp_generation
        .filter(|generation| *generation > 0)
        .ok_or_else(|| conflict("acp_binding_missing", "No persisted ACP generation"))?;
    let seed = AdapterIdentityBinding::new(agent_id, generation, &record.session_id, None);
    let extra_env = vec![
        ("AGENT_PERSONA".into(), record.persona.clone()),
        ("FL_HOSTED_ID".into(), record.session_id.clone()),
    ];

    let (driver, expected) = match activation {
        AcpActivation::Launch => {
            let request = InteractiveLaunchRequest {
                binding: seed.clone(),
                cwd: cwd.to_path_buf(),
                posture: permission.posture(),
                sandbox,
                binary_override: None,
                system_prompt_append: None,
                extra_env,
            };
            let driver = factory.launch(&request, DRIVER_TIMEOUT).map_err(|_| {
                conflict("acp_launch_failed", "ACP driver could not launch a session")
            })?;
            let expected = seed.with_vendor_session_id(driver.vendor_session_id());
            (driver, expected)
        }
        AcpActivation::Resume(mode) => {
            let native_id = record
                .acp_session_id
                .as_deref()
                .filter(|id| valid_session_id(id))
                .ok_or_else(|| {
                    conflict("acp_binding_missing", "No valid persisted ACP session id")
                })?;
            let expected = seed.with_vendor_session_id(native_id);
            let mut request = AttachOrResumeRequest::new(expected.clone(), native_id);
            request.cwd = Some(cwd.to_path_buf());
            request.persona = Some(record.persona.clone());
            request.model = record.model.clone();
            request.thinking_effort = record.thinking_level.clone();
            request.posture = permission.posture();
            request.remote_control = false;
            let request = InteractiveResumeRequest {
                request,
                cwd: cwd.to_path_buf(),
                posture: permission.posture(),
                sandbox,
                binary_override: None,
                extra_env,
                mode,
            };
            let driver = factory.resume(&request, DRIVER_TIMEOUT).map_err(|_| {
                conflict(
                    "acp_resume_failed",
                    "ACP driver could not reattach to the saved session",
                )
            })?;
            (driver, expected)
        }
    };

    let id = driver.vendor_session_id();
    if !valid_session_id(&id)
        || expected.vendor_session_id.as_deref() != Some(id.as_str())
        || driver.binding() != expected
        || driver.vendor_id() != record.vendor
    {
        let _ = close(&*driver);
        return Err(conflict(
            "acp_binding_changed",
            "ACP driver returned an unexpected session identity",
        ));
    }
    Ok(driver)
}

fn valid_session_id(id: &str) -> bool {
    !id.is_empty() && id.trim() == id && id.len() <= 256 && !id.chars().any(char::is_control)
}

#[cfg(test)]
pub(crate) mod tests {
    mod protocol_compat;

    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::mpsc::{Receiver, Sender};

    use fl_core::store::AgentRegistry;
    use fl_core::vendor_adapter::{
        Adapter, AdapterReadiness, InteractiveConfigAxis, InteractiveConfigOption,
        InteractiveOperationCapability, InteractiveOperationSupport, InteractivePendingPermission,
        InteractiveSessionConfig, InteractiveSessionRegistry, InteractiveUsageSnapshot,
        PermissionResponder, PermissionResponse, SessionObserver, TurnDelivery,
        TurnDeliveryOutcome, TurnInterrupt, TurnReconciliation, TurnRequest, VendorAdapterError,
    };
    use fl_core::{AcpOperation, AcpProfileFingerprint, ConformanceState, OperationEvidence};
    use fl_wire::identity::VendorRoute;
    use serde_json::{Value, json};
    use tempfile::TempDir;

    use super::*;
    use crate::acp_controls_api::TestInteractiveSessionRegistry;
    use crate::api::{HttpRequest, HttpResponse, handle_http_request};
    use crate::lifecycle::{
        self, AcpPermissionFenceKey, AcpUncertainPermissionFence, Caller,
        MAX_ACP_PERMISSION_FENCE_DETAIL_BYTES, MAX_ACP_UNCERTAIN_PERMISSION_FENCES, STATUS_RUNNING,
        STATUS_STOPPED, SpinUpRequest, TestHostedPersistFailure,
        sanitize_acp_permission_fence_detail,
    };

    const VENDOR: &str = "claude";
    const HOSTED_ID: &str = "claude:acp-test";
    const NATIVE_ID: &str = "disposable-fake-id";
    const OWNER_TOKEN: &str = "test-acp-owner";
    const CODEX_HOSTED_ID: &str = "codex:acp-test";
    const PROTOCOL_ORDERS: [[InteractiveSessionProtocol; 2]; 2] = [
        [
            InteractiveSessionProtocol::AcpV1Stdio,
            InteractiveSessionProtocol::CodexAppServer,
        ],
        [
            InteractiveSessionProtocol::CodexAppServer,
            InteractiveSessionProtocol::AcpV1Stdio,
        ],
    ];

    #[test]
    fn production_admission_requires_proven_exact_active_profile() {
        let fingerprint = AcpProfileFingerprint {
            vendor_id: VENDOR.into(),
            bridge_artifact_digest: "bridge-digest".into(),
            bridge_version: "1.0".into(),
            native_artifact_digest: "native-digest".into(),
            native_version: "2.0".into(),
            protocol_major: 1,
            schema_digest: "schema-digest".into(),
            extension_manifest_digest: "extensions-digest".into(),
            platform: "fixture-platform".into(),
            auth_billing_binding: "fixture-billing".into(),
            auth_provisioning_state: "provisioned".into(),
            auth_authority_receipt: "fixture-receipt".into(),
            auth_config_home_binding: "isolated-home".into(),
            config_digest: "config-digest".into(),
            permission_policy_digest: "policy-digest".into(),
        };
        let mut proof = AcpProfileProofRecord {
            fingerprint: fingerprint.clone(),
            test_suite_revision: "fixture-revision".into(),
            source_references: vec!["fixture-source".into()],
            redacted_transcripts: vec!["fixture-transcript".into()],
            operations: AcpOperation::ALL
                .into_iter()
                .map(|operation| OperationEvidence {
                    state: ConformanceState::RuntimePassed,
                    ..OperationEvidence::unproven(operation)
                })
                .collect(),
        };

        assert!(production_admitted(Some(&fingerprint), Some(&proof)));
        let updated = AcpProfileFingerprint {
            native_version: "2.1".into(),
            ..fingerprint.clone()
        };
        assert!(!production_admitted(Some(&updated), Some(&proof)));
        assert!(!production_admitted(None, Some(&proof)));
        assert!(!production_admitted(Some(&fingerprint), None));
        proof.operations[0].state = ConformanceState::Unproven;
        assert!(!production_admitted(Some(&fingerprint), Some(&proof)));
    }

    type PauseGateSlot = Arc<Mutex<Option<(Sender<()>, Receiver<()>)>>>;

    #[derive(Debug, Default)]
    pub(crate) struct FakeFactory {
        vendor: Option<&'static str>,
        // Registry advertisements can vary in case and whitespace. Driver identity is canonical.
        registry_vendor_alias: Option<&'static str>,
        advertised_support: Option<InteractiveOperationSupport>,
        pub(crate) launches: Mutex<Vec<InteractiveLaunchRequest>>,
        pub(crate) resumes: Mutex<Vec<InteractiveResumeRequest>>,
        pub(crate) allow_resume: Arc<AtomicBool>,
        pub(crate) fail_close: Arc<AtomicBool>,
        pub(crate) closes: Arc<AtomicUsize>,
        pub(crate) active_turn: Arc<Mutex<Option<String>>>,
        readiness: Arc<Mutex<Option<AdapterReadiness>>>,
        observations: Arc<AtomicUsize>,
        config_store: Option<PathBuf>,
        config_state: Arc<Mutex<Option<InteractiveSessionConfig>>>,
        set_model_gate: PauseGateSlot,
        pub(crate) interrupts: Arc<Mutex<Vec<String>>>,
        pub(crate) interrupt_registry_probe: Arc<Mutex<Option<(PathBuf, fl_store::BackendKind)>>>,
    }

    impl FakeFactory {
        pub(crate) fn with_vendor(vendor: &'static str) -> Self {
            Self {
                vendor: Some(vendor),
                ..Self::default()
            }
        }

        fn make_driver(
            &self,
            binding: AdapterIdentityBinding,
        ) -> Arc<dyn InteractiveSessionDriver> {
            Arc::new(FakeDriver {
                vendor: self.vendor.unwrap_or(VENDOR),
                binding,
                fail_close: self.fail_close.clone(),
                closes: self.closes.clone(),
                active_turn: self.active_turn.clone(),
                readiness: self.readiness.clone(),
                observations: self.observations.clone(),
                config_store: self.config_store.clone(),
                config_state: self.config_state.clone(),
                set_model_gate: self.set_model_gate.clone(),
                interrupts: self.interrupts.clone(),
                interrupt_registry_probe: self.interrupt_registry_probe.clone(),
            })
        }
    }

    impl Adapter for FakeFactory {
        fn vendor_id(&self) -> &'static str {
            self.registry_vendor_alias.or(self.vendor).unwrap_or(VENDOR)
        }
    }

    impl InteractiveSessionFactory for FakeFactory {
        fn launch(
            &self,
            request: &InteractiveLaunchRequest,
            _: Duration,
        ) -> Result<Arc<dyn InteractiveSessionDriver>, VendorAdapterError> {
            self.launches.lock().unwrap().push(request.clone());
            Ok(self.make_driver(request.binding.clone().with_vendor_session_id(NATIVE_ID)))
        }

        fn resume(
            &self,
            request: &InteractiveResumeRequest,
            _: Duration,
        ) -> Result<Arc<dyn InteractiveSessionDriver>, VendorAdapterError> {
            self.resumes.lock().unwrap().push(request.clone());
            if self.allow_resume.load(Ordering::SeqCst) {
                return Ok(self.make_driver(request.request.binding.clone()));
            }
            Err(VendorAdapterError::Transport {
                vendor: self.vendor_id().into(),
                reason: "synthetic resume refusal".into(),
            })
        }

        fn operation_support(&self) -> InteractiveOperationSupport {
            self.advertised_support.unwrap_or_else(support)
        }
    }

    #[derive(Debug)]
    struct FakeDriver {
        vendor: &'static str,
        binding: AdapterIdentityBinding,
        fail_close: Arc<AtomicBool>,
        closes: Arc<AtomicUsize>,
        active_turn: Arc<Mutex<Option<String>>>,
        readiness: Arc<Mutex<Option<AdapterReadiness>>>,
        observations: Arc<AtomicUsize>,
        config_store: Option<PathBuf>,
        config_state: Arc<Mutex<Option<InteractiveSessionConfig>>>,
        set_model_gate: PauseGateSlot,
        interrupts: Arc<Mutex<Vec<String>>>,
        interrupt_registry_probe: Arc<Mutex<Option<(PathBuf, fl_store::BackendKind)>>>,
    }

    impl Adapter for FakeDriver {
        fn vendor_id(&self) -> &'static str {
            self.vendor
        }
    }

    impl SessionObserver for FakeDriver {
        fn observe(
            &self,
            binding: &AdapterIdentityBinding,
            _: Duration,
        ) -> Result<AdapterReadiness, VendorAdapterError> {
            assert_eq!(binding, &self.binding);
            self.observations.fetch_add(1, Ordering::SeqCst);
            if let Some(readiness) = *self.readiness.lock().unwrap() {
                return Ok(readiness);
            }
            Ok(if self.active_turn_id().is_some() {
                AdapterReadiness::Busy
            } else {
                AdapterReadiness::ReadyIdle
            })
        }
    }

    impl TurnDelivery for FakeDriver {
        fn deliver(&self, _: TurnRequest<'_>, _: &str, _: Duration) -> TurnDeliveryOutcome {
            unused_turn()
        }
    }

    impl TurnReconciliation for FakeDriver {
        fn reconcile(&self, _: TurnRequest<'_>, _: Duration) -> TurnDeliveryOutcome {
            unused_turn()
        }
    }

    impl TurnInterrupt for FakeDriver {
        fn interrupt(
            &self,
            binding: &AdapterIdentityBinding,
            turn_id: &str,
            _: Duration,
        ) -> TurnDeliveryOutcome {
            if binding != &self.binding || self.active_turn_id().as_deref() != Some(turn_id) {
                return TurnDeliveryOutcome::Rejected {
                    reason: "stale test turn".into(),
                };
            }
            if let Some((path, backend)) = self.interrupt_registry_probe.lock().unwrap().take() {
                use fl_store::registry_authority::{
                    RegistryAuthorityError, RegistryAuthorityGuard,
                };

                assert!(matches!(
                    RegistryAuthorityGuard::acquire_for_bound_file(path, backend, true),
                    Err(RegistryAuthorityError::Busy)
                ));
            }
            self.interrupts.lock().unwrap().push(turn_id.into());
            TurnDeliveryOutcome::Accepted {
                turn_id: Some(turn_id.into()),
            }
        }
    }

    impl PermissionResponder for FakeDriver {
        fn respond(&self, _: PermissionResponse, _: Duration) -> TurnDeliveryOutcome {
            unused_turn()
        }
    }

    impl InteractiveSessionDriver for FakeDriver {
        fn binding(&self) -> AdapterIdentityBinding {
            self.binding.clone()
        }

        fn vendor_session_id(&self) -> String {
            NATIVE_ID.into()
        }

        fn active_turn_id(&self) -> Option<String> {
            self.active_turn.lock().unwrap().clone()
        }

        fn config(&self) -> InteractiveSessionConfig {
            self.config_state
                .lock()
                .unwrap()
                .clone()
                .unwrap_or_default()
        }

        fn set_model(
            &self,
            model: &str,
            _: Duration,
        ) -> Result<InteractiveSessionConfig, VendorAdapterError> {
            let gate = self.set_model_gate.lock().unwrap().take();
            if let Some((entered_tx, release_rx)) = gate {
                let _ = entered_tx.send(());
                let _ = release_rx.recv_timeout(Duration::from_secs(10));
            }
            if let Some(cfg) = self.config_state.lock().unwrap().as_mut() {
                if let Some(axis) = cfg.model.as_mut() {
                    axis.current_value = model.into();
                }
                return Ok(cfg.clone());
            }
            if let Some(path) = &self.config_store {
                let store = fl_store::open_store(path).unwrap();
                let saved = lifecycle::get_hosted_session_by_id(&store, &self.binding.host_session)
                    .unwrap()
                    .unwrap();
                assert_eq!(saved.acp_session_id, self.binding.vendor_session_id);
                assert_eq!(saved.acp_generation, Some(self.binding.generation));
                assert_eq!(saved.status, STATUS_STOPPED);
                assert_eq!(saved.stop_reason.as_deref(), Some("acp_launch_pending"));
            }
            Ok(InteractiveSessionConfig {
                model: Some(InteractiveConfigAxis {
                    id: "model".into(),
                    name: "Model".into(),
                    current_value: model.into(),
                    options: Vec::new(),
                }),
                ..InteractiveSessionConfig::default()
            })
        }

        fn set_thought_level(
            &self,
            level: &str,
            _: Duration,
        ) -> Result<InteractiveSessionConfig, VendorAdapterError> {
            if let Some(cfg) = self.config_state.lock().unwrap().as_mut() {
                if let Some(axis) = cfg.thought_level.as_mut() {
                    axis.current_value = level.into();
                }
                return Ok(cfg.clone());
            }
            Ok(self.config())
        }

        fn set_mode(
            &self,
            _: &str,
            _: bool,
            _: Duration,
        ) -> Result<InteractiveSessionConfig, VendorAdapterError> {
            Ok(self.config())
        }

        fn pending_permissions(&self) -> Vec<InteractivePendingPermission> {
            Vec::new()
        }

        fn usage_snapshot(&self) -> Option<InteractiveUsageSnapshot> {
            None
        }

        fn operation_support(&self) -> InteractiveOperationSupport {
            support()
        }

        fn close_session(&self, timeout: Duration) -> Result<(), VendorAdapterError> {
            assert_eq!(timeout, CLOSE_TIMEOUT);
            self.closes.fetch_add(1, Ordering::Relaxed);
            if self.fail_close.load(Ordering::SeqCst) {
                return Err(VendorAdapterError::Transport {
                    vendor: self.vendor.into(),
                    reason: "synthetic close failure".into(),
                });
            }
            Ok(())
        }
    }

    fn unused_turn() -> TurnDeliveryOutcome {
        TurnDeliveryOutcome::Rejected {
            reason: "unused in lifecycle test".into(),
        }
    }

    fn support() -> InteractiveOperationSupport {
        use InteractiveOperationCapability::{Supported, Unsupported};
        InteractiveOperationSupport {
            approvals: Supported,
            interrupt: Supported,
            reset: Unsupported,
            compact: Unsupported,
            thread_identity: Supported,
            usage: Unsupported,
        }
    }

    struct Fixture {
        home: TempDir,
        state: HubState,
        factory: Arc<FakeFactory>,
    }

    impl Fixture {
        fn new() -> Self {
            let home = tempfile::tempdir().unwrap();
            let state = HubState::new(crate::HubServerConfig {
                repo_root: home.path().into(),
                store_path: home.path().join("store.redb"),
                home_override: Some(home.path().into()),
                owner_token: Some(OWNER_TOKEN.into()),
                ..crate::HubServerConfig::default()
            });
            state.set_acp_wire_socket(Some(home.path().join("hub-acp.sock")));
            let factory = Arc::new(FakeFactory {
                config_store: Some(state.config.store_path.clone()),
                ..FakeFactory::default()
            });
            state
                .acp_sessions
                .registry
                .register(InteractiveSessionProtocol::AcpV1Stdio, factory.clone());
            Self {
                home,
                state,
                factory,
            }
        }

        fn into_cold_hub(self) -> (TempDir, HubState) {
            let config = self.state.config.clone();
            let socket = self.state.acp_wire_socket();
            drop(self.state);

            let cold = HubState::new(config);
            cold.set_acp_wire_socket(socket);
            (self.home, cold)
        }

        fn opt_in(&self) {
            crate::settings::update(
                self.home.path(),
                serde_json::from_value(serde_json::json!({"acp_opt_in": true})).unwrap(),
            )
            .unwrap();
        }

        fn request(&self, vendor: &str) -> SpinUpRequest {
            SpinUpRequest {
                session_protocol: SessionProtocolKind::AcpV1Stdio,
                persona: "acp-test".into(),
                project: "test-project".into(),
                role: "assistant".into(),
                vendor: vendor.into(),
                cwd: Some(
                    self.home
                        .path()
                        .canonicalize()
                        .unwrap()
                        .to_str()
                        .unwrap()
                        .into(),
                ),
                posture: fl_core::permissions::Posture::Auto,
                ..SpinUpRequest::default()
            }
        }

        fn spin_up(&self, vendor: &str) -> Result<lifecycle::SpinUpResponse, LifecycleError> {
            lifecycle::spin_up_acp_http(
                &self.state,
                &crate::api::lifecycle_env(&self.state),
                &self.request(vendor),
                "owner",
                Caller::Owner,
            )
        }
    }

    fn record(state: &HubState) -> HostedSessionRecord {
        let store = state.open_store().unwrap();
        lifecycle::get_hosted_session_by_id(&*store, HOSTED_ID)
            .unwrap()
            .unwrap()
    }

    fn owner_request(method: &str, path: &str) -> HttpRequest {
        HttpRequest::new(method, path).with_header("Authorization", format!("Bearer {OWNER_TOKEN}"))
    }

    fn response_json(response: HttpResponse, status: u16) -> Value {
        let body = response.json_value().unwrap();
        assert_eq!(response.status, status, "{body}");
        body
    }

    fn spin_up_http(state: &HubState, body: &Value) -> HttpResponse {
        handle_http_request(
            state,
            &owner_request("POST", "/api/v1/sessions/spin-up").with_json_body(body),
        )
    }

    fn assert_no_factory_attempts(factory: &FakeFactory) {
        assert!(factory.launches.lock().unwrap().is_empty());
        assert!(factory.resumes.lock().unwrap().is_empty());
    }

    fn assert_no_persisted_session(state: &HubState) {
        let store = state.open_store().unwrap();
        assert!(lifecycle::list_hosted_sessions(&*store).unwrap().is_empty());
        assert!(store.list_agents(None, true).unwrap().is_empty());
        assert!(state.route_files().load().entries.is_empty());
    }

    #[test]
    fn acp_spin_up_http_requires_the_selected_pair_and_explicit_opt_in() {
        let fx = Fixture::new();
        let antigravity = Arc::new(FakeFactory::with_vendor("antigravity"));
        let codex_app_server = Arc::new(FakeFactory::with_vendor("codex"));
        let registry = &fx.state.acp_sessions.registry;
        registry.register(InteractiveSessionProtocol::AcpV1Stdio, antigravity.clone());
        registry.register(
            InteractiveSessionProtocol::CodexAppServer,
            codex_app_server.clone(),
        );

        let request = serde_json::to_value(fx.request("antigravity")).unwrap();
        let body = response_json(spin_up_http(&fx.state, &request), 409);
        assert_eq!(body["code"], "acp_opt_in_disabled");
        assert_no_persisted_session(&fx.state);

        fx.opt_in();
        for vendor in ["codex", "unregistered-vendor"] {
            let request = serde_json::to_value(fx.request(vendor)).unwrap();
            let body = response_json(spin_up_http(&fx.state, &request), 409);
            assert_eq!(body["code"], "acp_vendor_unsupported", "{vendor}");
            assert_no_persisted_session(&fx.state);
        }

        let mut request = serde_json::to_value(fx.request("codex")).unwrap();
        for protocol in ["codex_app_server", "unknown_protocol"] {
            request["session_protocol"] = json!(protocol);
            let body = response_json(spin_up_http(&fx.state, &request), 400);
            let error = body["error"].as_str().unwrap();
            assert!(error.contains("unknown variant"), "{error}");
            assert!(error.contains(protocol), "{error}");
            assert!(body.get("code").is_none());
            assert_no_persisted_session(&fx.state);
        }
        for factory in [&fx.factory, &antigravity, &codex_app_server] {
            assert_no_factory_attempts(factory);
        }

        let request = serde_json::to_value(fx.request("antigravity")).unwrap();
        let body = response_json(spin_up_http(&fx.state, &request), 200);
        assert_eq!(body["session_id"], "antigravity:acp-test");
        assert_eq!(body["status"], STATUS_RUNNING);
        let store = fx.state.open_store().unwrap();
        let records = lifecycle::list_hosted_sessions(&*store).unwrap();
        let [saved] = records.as_slice() else {
            panic!("expected one persisted session, got {records:?}");
        };
        assert_eq!(saved.session_id, "antigravity:acp-test");
        assert_eq!(saved.session_protocol, SessionProtocolKind::AcpV1Stdio);
        assert_eq!(saved.acp_session_id.as_deref(), Some(NATIVE_ID));
        assert_eq!(saved.status, STATUS_RUNNING);
        assert!(saved.tmux_target.is_none());
        let agents = store.list_agents(None, true).unwrap();
        assert_eq!(agents.len(), 1);
        let routes = fx.state.route_files().load();
        assert_eq!(routes.entries.len(), 1);
        let route = routes.get("acp-test").unwrap();
        assert!(route.explicit);
        assert_eq!(
            route.route,
            VendorRoute::HubManaged {
                vendor: "antigravity".into(),
                hosted_id: saved.session_id.clone(),
                session_protocol: SessionProtocolKind::AcpV1Stdio,
                hub_socket_path: fx.state.acp_wire_socket().unwrap(),
                native_session_id: NATIVE_ID.into(),
                generation: saved.acp_generation.unwrap(),
            }
        );
        let launches = antigravity.launches.lock().unwrap();
        let [launch] = launches.as_slice() else {
            panic!("expected one ACP launch, got {launches:?}");
        };
        assert_eq!(launch.binding.host_session, saved.session_id);
        assert_eq!(Some(launch.binding.generation), saved.acp_generation);
        assert_eq!(launch.binding.agent_id, agents[0].id.as_str());
        assert!(antigravity.resumes.lock().unwrap().is_empty());
        assert_no_factory_attempts(&fx.factory);
        assert_no_factory_attempts(&codex_app_server);
    }

    #[test]
    fn native_spin_up_http_stays_native_with_acp_opt_in_enabled() {
        let fx = Fixture::new();
        let non_acp_factory = Arc::new(FakeFactory::with_vendor(VENDOR));
        fx.state.acp_sessions.registry.register(
            InteractiveSessionProtocol::CodexAppServer,
            non_acp_factory.clone(),
        );
        fx.opt_in();
        assert!(fx.state.acp_factory(VENDOR).is_some());
        for (persona, protocol) in [
            ("native-default", None),
            ("native-explicit", Some("native")),
        ] {
            let mut request = serde_json::to_value(fx.request(VENDOR)).unwrap();
            request["persona"] = json!(persona);
            if let Some(protocol) = protocol {
                request["session_protocol"] = json!(protocol);
            } else {
                request.as_object_mut().unwrap().remove("session_protocol");
            }
            let response = response_json(spin_up_http(&fx.state, &request), 200);
            assert_eq!(response["session_id"], format!("{VENDOR}:{persona}"));
            assert!(response["tmux_target"].as_str().is_some());
        }

        let store = fx.state.open_store().unwrap();
        let records = lifecycle::list_hosted_sessions(&*store).unwrap();
        assert_eq!(records.len(), 2);
        for (record, persona) in records.iter().zip(["native-default", "native-explicit"]) {
            assert_eq!(record.session_id, format!("{VENDOR}:{persona}"));
            assert_eq!(record.session_protocol, SessionProtocolKind::Native);
            assert!(record.tmux_target.is_some());
            assert!(record.acp_session_id.is_none());
            assert!(record.acp_generation.is_none());
            assert!(record.acp_profile_fingerprint.is_none());
            assert!(record.acp_assignment.is_none());
        }
        assert_eq!(store.list_agents(None, true).unwrap().len(), 2);
        assert!(fx.state.route_files().load().entries.is_empty());
        assert_no_factory_attempts(&fx.factory);
        assert_no_factory_attempts(&non_acp_factory);
    }

    #[test]
    fn acp_factory_respects_scoped_registries_even_when_the_pair_is_missing() {
        let fx = Fixture::new();
        let empty = HubState::new(fx.state.config.clone());
        let local_only = HubState::new(fx.state.config.clone());
        let acp: Arc<dyn InteractiveSessionFactory> = Arc::new(FakeFactory::with_vendor("codex"));
        let app_server = Arc::new(FakeFactory::with_vendor("codex"));
        local_only.acp_sessions.registry.register(
            InteractiveSessionProtocol::CodexAppServer,
            app_server.clone(),
        );

        let thread_registry = InteractiveSessionRegistry::new();
        thread_registry.register(InteractiveSessionProtocol::AcpV1Stdio, acp.clone());
        let _thread_acp = TestInteractiveSessionRegistry::install(thread_registry);
        let available = empty
            .acp_factory(" CoDeX ")
            .expect("thread-local ACP factory");
        assert!(Arc::ptr_eq(&available, &acp));
        assert!(local_only.acp_factory("codex").is_none());

        let app_server_only = InteractiveSessionRegistry::new();
        app_server_only.register(InteractiveSessionProtocol::CodexAppServer, app_server);
        {
            let _thread_app_server = TestInteractiveSessionRegistry::install(app_server_only);
            assert!(empty.acp_factory("codex").is_none());
        }
        assert!(Arc::ptr_eq(&empty.acp_factory("codex").unwrap(), &acp));
    }

    fn only_hosted_record(state: &HubState) -> HostedSessionRecord {
        let store = state.open_store().unwrap();
        let mut records = lifecycle::list_hosted_sessions(&*store).unwrap();
        assert_eq!(records.len(), 1);
        assert_eq!(store.list_agents(None, true).unwrap().len(), 1);
        records.pop().unwrap()
    }

    fn assert_exact_codex_acp_route(state: &HubState, saved: &HostedSessionRecord) {
        let routes = state.route_files().load();
        assert_eq!(routes.entries.len(), 1);
        let route = routes.get("acp-test").unwrap();
        assert!(route.explicit);
        assert_eq!(
            route.route,
            VendorRoute::HubManaged {
                vendor: "codex".into(),
                hosted_id: CODEX_HOSTED_ID.into(),
                session_protocol: SessionProtocolKind::AcpV1Stdio,
                hub_socket_path: state.acp_wire_socket().unwrap(),
                native_session_id: NATIVE_ID.into(),
                generation: saved.acp_generation.unwrap(),
            }
        );
    }

    #[test]
    fn acp_http_launch_and_boot_resume_select_only_acp_in_both_registration_orders() {
        for order in PROTOCOL_ORDERS {
            let fx = Fixture::new();
            let acp = Arc::new(FakeFactory {
                registry_vendor_alias: Some(" CoDeX "),
                ..FakeFactory::with_vendor("codex")
            });
            let app_server = Arc::new(FakeFactory::with_vendor("cOdEx"));
            acp.allow_resume.store(true, Ordering::SeqCst);
            app_server.allow_resume.store(true, Ordering::SeqCst);
            let register = |state: &HubState| {
                for protocol in order {
                    let factory = match protocol {
                        InteractiveSessionProtocol::AcpV1Stdio => &acp,
                        InteractiveSessionProtocol::CodexAppServer => &app_server,
                    };
                    state
                        .acp_sessions
                        .registry
                        .register(protocol, factory.clone());
                }
            };
            register(&fx.state);
            fx.opt_in();

            let request = serde_json::to_value(fx.request(" CODEX ")).unwrap();
            let body = response_json(spin_up_http(&fx.state, &request), 200);
            assert_eq!(body["session_id"], CODEX_HOSTED_ID);
            assert_eq!(body["status"], STATUS_RUNNING);
            let saved = only_hosted_record(&fx.state);
            assert_eq!(saved.session_id, CODEX_HOSTED_ID);
            assert_eq!(saved.vendor, "codex");
            assert_eq!(saved.session_protocol, SessionProtocolKind::AcpV1Stdio);
            assert_eq!(saved.acp_session_id.as_deref(), Some(NATIVE_ID));
            assert_eq!(saved.vendor_session_id.as_deref(), Some(NATIVE_ID));
            assert_eq!(saved.status, STATUS_RUNNING);
            assert!(saved.tmux_target.is_none());
            assert_exact_codex_acp_route(&fx.state, &saved);
            let initial_routes = fx.state.route_files().load().entries;
            let binding = fx.state.acp_driver(CODEX_HOSTED_ID).unwrap().binding();
            assert_eq!(binding.host_session, saved.session_id);
            assert_eq!(Some(binding.generation), saved.acp_generation);
            let agent = fx
                .state
                .open_store()
                .unwrap()
                .agent_by_name("acp-test")
                .unwrap()
                .unwrap();
            assert_eq!(binding.agent_id, agent.id.as_str());
            {
                let launches = acp.launches.lock().unwrap();
                let [launch] = launches.as_slice() else {
                    panic!("expected one ACP launch, got {launches:?}");
                };
                assert_eq!(
                    launch.binding.clone().with_vendor_session_id(NATIVE_ID),
                    binding
                );
            }
            assert!(acp.resumes.lock().unwrap().is_empty());
            assert_no_factory_attempts(&app_server);

            let (_home, cold) = fx.into_cold_hub();
            register(&cold);
            assert!(cold.acp_driver(CODEX_HOSTED_ID).is_none());
            lifecycle::reconcile_acp_sessions_at_boot(&cold, std::slice::from_ref(&saved));

            assert_eq!(cold.acp_driver(CODEX_HOSTED_ID).unwrap().binding(), binding);
            {
                let resumes = acp.resumes.lock().unwrap();
                let [resume] = resumes.as_slice() else {
                    panic!("expected one ACP resume, got {resumes:?}");
                };
                assert_eq!(resume.mode, InteractiveResumeMode::Load);
                assert_eq!(resume.request.binding, binding);
                assert_eq!(resume.request.vendor_session_id, NATIVE_ID);
            }
            assert_eq!(acp.launches.lock().unwrap().len(), 1);
            assert_no_factory_attempts(&app_server);
            let resumed = only_hosted_record(&cold);
            assert_eq!(cold.route_files().load().entries, initial_routes);
            assert_eq!(
                resumed,
                HostedSessionRecord {
                    updated_at_ms: resumed.updated_at_ms,
                    ..saved
                }
            );
        }
    }

    #[test]
    fn acp_http_restart_and_boot_refuse_codex_app_server_for_the_exact_saved_session() {
        for mode in [InteractiveResumeMode::Resume, InteractiveResumeMode::Load] {
            let fx = Fixture::new();
            let seed_factory = Arc::new(FakeFactory::with_vendor("codex"));
            fx.state
                .acp_sessions
                .registry
                .register(InteractiveSessionProtocol::AcpV1Stdio, seed_factory.clone());
            fx.opt_in();
            let launched = fx.spin_up("codex").unwrap();
            assert_eq!(launched.session_id, CODEX_HOSTED_ID);
            let saved = only_hosted_record(&fx.state);
            assert_eq!(saved.status, STATUS_RUNNING);
            assert_eq!(saved.session_protocol, SessionProtocolKind::AcpV1Stdio);
            assert_eq!(saved.acp_session_id.as_deref(), Some(NATIVE_ID));
            assert_exact_codex_acp_route(&fx.state, &saved);
            let routes = fx.state.route_files().load().entries;

            let (_home, cold) = fx.into_cold_hub();
            let wrong_factory = Arc::new(FakeFactory::with_vendor("codex"));
            wrong_factory.allow_resume.store(true, Ordering::SeqCst);
            cold.acp_sessions.registry.register(
                InteractiveSessionProtocol::CodexAppServer,
                wrong_factory.clone(),
            );

            let expected_error = conflict(
                "acp_vendor_unsupported",
                "The Hub has no ACP driver factory for this vendor",
            )
            .to_string();
            match mode {
                InteractiveResumeMode::Resume => {
                    let response = handle_http_request(
                        &cold,
                        &owner_request("POST", "/api/v1/hosted-sessions/codex:acp-test/restart"),
                    );
                    let body = response_json(response, 409);
                    assert_eq!(body["code"], "acp_vendor_unsupported");
                    assert_eq!(body["error"], expected_error);
                }
                InteractiveResumeMode::Load => {
                    lifecycle::reconcile_acp_sessions_at_boot(&cold, std::slice::from_ref(&saved));
                }
            }

            assert_no_factory_attempts(&wrong_factory);
            assert_eq!(seed_factory.launches.lock().unwrap().len(), 1);
            assert!(seed_factory.resumes.lock().unwrap().is_empty());
            assert!(cold.acp_driver(CODEX_HOSTED_ID).is_none());
            assert_eq!(cold.route_files().load().entries, routes);
            let stopped = only_hosted_record(&cold);
            assert_eq!(
                stopped,
                HostedSessionRecord {
                    status: STATUS_STOPPED.into(),
                    stop_reason: Some("acp_vendor_unsupported".into()),
                    launch_prerequisite_detail: Some(expected_error),
                    updated_at_ms: stopped.updated_at_ms,
                    ..saved
                },
                "{mode:?}"
            );
        }
    }

    fn assert_codex_acp_capabilities(fx: &Fixture, support: Option<InteractiveOperationSupport>) {
        use crate::runtime_matrix::{ProbeInputs, QuotaSource, build_matrix};

        let matrix = build_matrix(
            &ProbeInputs {
                path_env: String::new(),
                home: Some(fx.home.path().into()),
                sessions: Vec::new(),
                vault: Ok(Vec::new()),
                local_engines: Vec::new(),
                now_ms: 0,
                home_override: Some(fx.home.path().into()),
                quota_source: QuotaSource::NONE,
                quota_budget: Duration::ZERO,
                quota_cache: Arc::default(),
            },
            Some("vendors"),
        )
        .unwrap();
        let codex = matrix
            .vendors
            .iter()
            .find(|vendor| vendor.id == "codex")
            .unwrap();
        assert_eq!(codex.acp_supported, support.is_some());
        assert_eq!(codex.acp_operation_support, support);
        assert!(!codex.acp_production_admitted);
        assert!(!codex.acp_admission.production_admitted);
        if support.is_none() {
            assert_eq!(codex.acp_admission.state, ConformanceState::Unproven);
            assert_eq!(
                codex.acp_admission.operations.len(),
                AcpOperation::ALL.len()
            );
            assert!(
                codex
                    .acp_admission
                    .operations
                    .iter()
                    .all(|operation| operation.state == ConformanceState::Unproven)
            );
        }

        let response = handle_http_request(&fx.state, &owner_request("GET", "/api/v1/vendors"));
        let body = response_json(response, 200);
        let codex = body["vendors"]
            .as_array()
            .unwrap()
            .iter()
            .find(|vendor| vendor["id"] == "codex")
            .unwrap();
        assert_eq!(codex["acp_supported"], support.is_some());
        assert_eq!(codex["acp_operation_support"], json!(support));
        assert_eq!(codex["acp_production_admitted"], false);
    }

    #[test]
    fn acp_capabilities_ignore_codex_app_server_in_both_registration_orders() {
        let _catalogs = crate::vendors_api::TestCatalogRegistry::install_defaults();
        let acp = Arc::new(FakeFactory::with_vendor(" CoDeX "));
        let codex_app_server = Arc::new(FakeFactory {
            advertised_support: Some(InteractiveOperationSupport {
                reset: InteractiveOperationCapability::Supported,
                compact: InteractiveOperationCapability::Supported,
                ..support()
            }),
            ..FakeFactory::with_vendor("cOdEx")
        });
        let acp_factory: Arc<dyn InteractiveSessionFactory> = acp.clone();
        let app_server_factory: Arc<dyn InteractiveSessionFactory> = codex_app_server.clone();
        assert_ne!(
            acp.operation_support(),
            codex_app_server.operation_support()
        );
        for order in PROTOCOL_ORDERS {
            let fx = Fixture::new();
            let scoped_registry = InteractiveSessionRegistry::new();
            let hub_registry = &fx.state.acp_sessions.registry;
            for protocol in order {
                let factory = match protocol {
                    InteractiveSessionProtocol::AcpV1Stdio => &acp_factory,
                    InteractiveSessionProtocol::CodexAppServer => &app_server_factory,
                };
                scoped_registry.register(protocol, factory.clone());
                hub_registry.register(protocol, factory.clone());
            }
            assert_eq!(scoped_registry.vendors(), ["codex"]);
            let _interactive = TestInteractiveSessionRegistry::install(scoped_registry);
            assert_codex_acp_capabilities(&fx, Some(acp.operation_support()));
            assert_eq!(hub_registry.vendors(), ["claude", "codex"]);
            assert!(Arc::ptr_eq(
                &hub_registry
                    .lookup(" cOdEX ", InteractiveSessionProtocol::CodexAppServer)
                    .unwrap(),
                &app_server_factory
            ));
            let found = fx.state.acp_factory(" CoDex ").unwrap();
            assert!(Arc::ptr_eq(&found, &acp_factory));
            assert_eq!(found.operation_support(), acp.operation_support());
        }

        let fx = Fixture::new();
        let scoped_registry = InteractiveSessionRegistry::new();
        for registry in [&scoped_registry, &fx.state.acp_sessions.registry] {
            registry.register(
                InteractiveSessionProtocol::CodexAppServer,
                app_server_factory.clone(),
            );
        }
        let _interactive = TestInteractiveSessionRegistry::install(scoped_registry);
        assert_codex_acp_capabilities(&fx, None);
        assert!(fx.state.acp_factory("codex").is_none());
        assert_no_factory_attempts(&acp);
        assert_no_factory_attempts(&codex_app_server);
        assert_no_persisted_session(&fx.state);
    }

    #[test]
    fn cold_boot_uses_exact_session_and_load_without_falling_back_to_launch() {
        let fx = Fixture::new();
        fx.opt_in();
        let out = fx.spin_up(VENDOR).unwrap();
        assert_eq!(out.status, STATUS_RUNNING);
        let launched = record(&fx.state);
        assert_eq!(launched.acp_session_id.as_deref(), Some(NATIVE_ID));
        assert_eq!(launched.session_protocol, SessionProtocolKind::AcpV1Stdio);
        assert_eq!(launched.tmux_target, None);
        assert!(fx.state.acp_driver(HOSTED_ID).is_some());
        {
            let launches = fx.factory.launches.lock().unwrap();
            assert_eq!(launches.len(), 1);
            assert_eq!(launches[0].cwd, fx.home.path().canonicalize().unwrap());
            assert_eq!(launches[0].posture, fl_core::permissions::Posture::Auto);
            assert!(launches[0].sandbox);
        }

        let cold = HubState::new(fx.state.config.clone());
        cold.set_acp_wire_socket(Some(fx.home.path().join("new-hub-acp.sock")));
        cold.acp_sessions
            .registry
            .register(InteractiveSessionProtocol::AcpV1Stdio, fx.factory.clone());
        lifecycle::reconcile_acp_sessions_at_boot(&cold, std::slice::from_ref(&launched));
        let stopped = record(&cold);
        assert_eq!(stopped.status, STATUS_STOPPED);
        assert_eq!(stopped.stop_reason.as_deref(), Some("acp_resume_failed"));
        assert_eq!(stopped.acp_session_id, launched.acp_session_id);
        assert_eq!(stopped.acp_generation, launched.acp_generation);
        assert!(cold.acp_driver(HOSTED_ID).is_none());
        let resumes = fx.factory.resumes.lock().unwrap();
        assert_eq!(resumes.len(), 1);
        assert_eq!(resumes[0].mode, InteractiveResumeMode::Load);
        assert_eq!(resumes[0].request.vendor_session_id, NATIVE_ID);
        assert_eq!(
            resumes[0].request.binding.vendor_session_id.as_deref(),
            Some(NATIVE_ID)
        );
        assert_eq!(
            Some(resumes[0].request.binding.generation),
            launched.acp_generation
        );
        assert_eq!(fx.factory.launches.lock().unwrap().len(), 1);
    }

    #[test]
    fn retire_and_reactivate_does_not_reattach_the_previous_assignments_session() {
        use fl_core::agent::RegisterAgentArgs;
        use fl_core::store::AgentRegistry;
        let fx = Fixture::new();
        fx.opt_in();
        fx.spin_up(VENDOR).unwrap();
        let selected = record(&fx.state);
        {
            let store = fx.state.open_store().unwrap();
            let agent = store.agent_by_name("acp-test").unwrap().unwrap();
            // Registry reuse with identical ID, role, project and timestamp is still a
            // different assignment after an explicit retirement.
            store
                .retire_agent(&agent.id, agent.updated_at.clone(), "owner")
                .unwrap();
            let renewed = store
                .register_agent(RegisterAgentArgs {
                    display_name: agent.display_name,
                    email: Some(agent.email),
                    project: agent.project,
                    role: agent.role,
                    extra_areas: agent.extra_areas,
                    create_area: false,
                    replace: true,
                    at: agent.updated_at,
                    by: "owner".into(),
                })
                .unwrap();
            assert_eq!(renewed.id, agent.id);
        }
        let env = crate::api::lifecycle_env(&fx.state);
        assert!(matches!(
            lifecycle::restart_acp_http(&fx.state, &env, &selected, "owner"),
            Err(LifecycleError::ProtocolConflict {
                code: "acp_assignment_changed",
                ..
            })
        ));
        assert!(matches!(
            lifecycle::decommission_acp_http(
                &fx.state,
                &env,
                &selected,
                lifecycle::DecommissionMode::Teardown,
                "owner",
                Caller::Owner,
            ),
            Err(LifecycleError::ProtocolConflict {
                code: "acp_assignment_changed",
                ..
            })
        ));
        assert!(fx.factory.resumes.lock().unwrap().is_empty());
        assert_eq!(fx.factory.closes.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn launch_persists_exact_acp_binding_before_configuration() {
        let fx = Fixture::new();
        fx.opt_in();
        let request = SpinUpRequest {
            model: Some("fixture-model".into()),
            ..fx.request(VENDOR)
        };
        lifecycle::spin_up_acp_http(
            &fx.state,
            &crate::api::lifecycle_env(&fx.state),
            &request,
            "owner",
            Caller::Owner,
        )
        .unwrap();
        let saved = record(&fx.state);
        assert_eq!(saved.status, STATUS_RUNNING);
        assert_eq!(saved.acp_session_id.as_deref(), Some(NATIVE_ID));
    }

    #[test]
    fn cold_boot_loads_pending_launch_with_exact_persisted_identity() {
        let fx = Fixture::new();
        fx.opt_in();
        fx.spin_up(VENDOR).unwrap();
        let mut pending = record(&fx.state);
        pending.status = STATUS_STOPPED.into();
        pending.stop_reason = Some("acp_launch_pending".into());
        {
            let store = fx.state.open_store().unwrap();
            lifecycle::persist_hosted_session(&*store, &pending, "owner").unwrap();
        }

        let cold = HubState::new(fx.state.config.clone());
        cold.set_acp_wire_socket(Some(fx.home.path().join("new-hub-acp.sock")));
        cold.acp_sessions
            .registry
            .register(InteractiveSessionProtocol::AcpV1Stdio, fx.factory.clone());
        lifecycle::reconcile_acp_sessions_at_boot(&cold, std::slice::from_ref(&pending));

        let attempts = fx.factory.resumes.lock().unwrap();
        assert_eq!(attempts.len(), 1);
        assert_eq!(attempts[0].mode, InteractiveResumeMode::Load);
        assert_eq!(attempts[0].request.vendor_session_id, NATIVE_ID);
        assert_eq!(fx.factory.launches.lock().unwrap().len(), 1);
        let saved = record(&cold);
        assert_eq!(saved.status, STATUS_STOPPED);
        assert_eq!(saved.stop_reason.as_deref(), Some("acp_resume_failed"));
        assert_eq!(saved.acp_session_id, pending.acp_session_id);
    }

    #[test]
    fn definitive_acp_exit_stops_exact_driver_and_preserves_route() {
        let fx = Fixture::new();
        fx.opt_in();
        fx.spin_up(VENDOR).unwrap();
        let launched = record(&fx.state);
        let route = fx
            .state
            .route_files()
            .load()
            .get("acp-test")
            .unwrap()
            .clone();
        for transient in [AdapterReadiness::Unknown, AdapterReadiness::Busy] {
            *fx.factory.readiness.lock().unwrap() = Some(transient);
            lifecycle::reconcile_and_respawn_hosted_sessions_in_hub(&fx.state).unwrap();
            assert_eq!(record(&fx.state).status, STATUS_RUNNING);
            assert!(fx.state.acp_driver(HOSTED_ID).is_some());
        }

        *fx.factory.readiness.lock().unwrap() = Some(AdapterReadiness::Exited);
        lifecycle::reconcile_and_respawn_hosted_sessions_in_hub(&fx.state).unwrap();
        let stopped = record(&fx.state);
        assert_eq!(stopped.status, STATUS_STOPPED);
        assert_eq!(stopped.stop_reason.as_deref(), Some("acp_driver_exited"));
        assert_eq!(stopped.acp_session_id, launched.acp_session_id);
        assert_eq!(stopped.acp_generation, launched.acp_generation);
        assert!(fx.state.acp_driver(HOSTED_ID).is_none());
        assert_eq!(fx.state.route_files().load().get("acp-test"), Some(&route));
        assert_eq!(fx.factory.closes.load(Ordering::Relaxed), 1);
        assert_eq!(fx.factory.launches.lock().unwrap().len(), 1);
        assert!(fx.factory.resumes.lock().unwrap().is_empty());
    }

    #[test]
    fn decommission_closes_exact_managed_driver() {
        let fx = Fixture::new();
        fx.opt_in();
        fx.spin_up(VENDOR).unwrap();
        let selected = record(&fx.state);
        let env = crate::api::lifecycle_env(&fx.state);
        let out = lifecycle::decommission_acp_http(
            &fx.state,
            &env,
            &selected,
            lifecycle::DecommissionMode::Teardown,
            "owner",
            Caller::Owner,
        )
        .unwrap();
        assert!(out.runtime_stopped);
        assert!(out.unregistered);
        assert!(fx.state.acp_driver(HOSTED_ID).is_none());
        assert_eq!(fx.factory.closes.load(Ordering::Relaxed), 1);
        assert!(fx.state.route_files().load().get("acp-test").is_none());
    }

    fn fence_key(
        binding: &AdapterIdentityBinding,
        turn_id: &str,
        permission_id: &str,
        attempt_id: &str,
    ) -> AcpPermissionFenceKey {
        AcpPermissionFenceKey {
            hosted_session_id: binding.host_session.clone(),
            vendor_session_id: binding.vendor_session_id.clone().unwrap(),
            agent_id: binding.agent_id.clone(),
            generation: binding.generation,
            turn_id: turn_id.into(),
            permission_id: permission_id.into(),
            attempt_id: attempt_id.into(),
        }
    }

    fn shared_authority(state: &HubState) -> fl_store::registry_authority::RegistryAuthorityGuard {
        let store = state.open_store().unwrap();
        fl_store::registry_authority::RegistryAuthorityGuard::acquire(&store, false).unwrap()
    }

    fn advertised_model_config() -> InteractiveSessionConfig {
        InteractiveSessionConfig {
            model: Some(InteractiveConfigAxis {
                id: "model".into(),
                name: "Model".into(),
                current_value: "model-alpha".into(),
                options: vec![
                    InteractiveConfigOption {
                        value: "model-alpha".into(),
                        name: "Model Alpha".into(),
                        description: None,
                    },
                    InteractiveConfigOption {
                        value: "model-beta".into(),
                        name: "Model Beta".into(),
                        description: None,
                    },
                    InteractiveConfigOption {
                        value: "model-gamma".into(),
                        name: "Model Gamma".into(),
                        description: None,
                    },
                ],
            }),
            thought_level: Some(InteractiveConfigAxis {
                id: "thought_level".into(),
                name: "Thought Level".into(),
                current_value: "medium".into(),
                options: vec![
                    InteractiveConfigOption {
                        value: "low".into(),
                        name: "Low".into(),
                        description: None,
                    },
                    InteractiveConfigOption {
                        value: "medium".into(),
                        name: "Medium".into(),
                        description: None,
                    },
                    InteractiveConfigOption {
                        value: "high".into(),
                        name: "High".into(),
                        description: None,
                    },
                ],
            }),
            mode: None,
            tier_name: None,
        }
    }

    #[test]
    fn legacy_hosted_record_serde_and_fence_detail_sanitization() {
        let legacy_json = serde_json::json!({
            "session_id": "claude:legacy",
            "persona": "legacy",
            "project": "ferroloop",
            "role": "assistant",
            "vendor": "claude",
            "model": null,
            "node_id": "ai-lab-0",
            "hosted": true,
            "status": STATUS_RUNNING,
            "restart_policy": "never",
            "restart_count": 0,
            "tmux_target": null,
            "cwd": null,
            "hydration_dispatched": false,
            "created_at_ms": 1,
            "updated_at_ms": 1,
            "decommission_prepared_at_ms": null
        });
        let parsed: HostedSessionRecord = serde_json::from_value(legacy_json).unwrap();
        assert!(parsed.acp_uncertain_permission_fences.is_empty());
        let serialized = serde_json::to_value(&parsed).unwrap();
        assert!(
            serialized.get("acp_uncertain_permission_fences").is_none(),
            "empty fence list must be omitted for backwards compatibility"
        );

        let sanitized = sanitize_acp_permission_fence_detail(
            "  \t\nhello\r\nworld\t\x00\x07\x1b[31m\x7f\u{0085}done  \r\n",
        );
        assert_eq!(sanitized, "hello  world [31mdone");
        assert!(!sanitized.chars().any(char::is_control));

        // UTF-8 multi-byte boundary truncation: 1 ASCII byte + 200 4-byte emoji = 801 bytes ->
        // must truncate cleanly to 1 + 127*4 = 509 bytes without splitting a scalar value.
        let mut multibyte = String::from("a");
        multibyte.push_str(&"🦀".repeat(200));
        let truncated = sanitize_acp_permission_fence_detail(&multibyte);
        assert!(truncated.len() <= MAX_ACP_PERMISSION_FENCE_DETAIL_BYTES);
        assert_eq!(truncated.len(), 509);
        assert!(truncated.starts_with('a'));
        assert_eq!(truncated.chars().count(), 128);

        // Exact 512-byte multi-byte boundary (128 * 4 = 512 bytes).
        let exact = sanitize_acp_permission_fence_detail(&"🦀".repeat(200));
        assert_eq!(exact.len(), MAX_ACP_PERMISSION_FENCE_DETAIL_BYTES);
        assert_eq!(exact.chars().count(), 128);

        // Exact matching helpers reject any single-field mismatch or zero generation.
        let binding = AdapterIdentityBinding::new("agent-1", 7, "claude:ada", None)
            .with_vendor_session_id("vendor-1");
        let valid_key = fence_key(&binding, "turn-1", "perm-1", "att-1");
        assert!(valid_key.matches_binding(&binding));
        assert!(
            !AcpPermissionFenceKey {
                hosted_session_id: "claude:other".into(),
                ..valid_key.clone()
            }
            .matches_binding(&binding)
        );
        assert!(
            !AcpPermissionFenceKey {
                vendor_session_id: "vendor-2".into(),
                ..valid_key.clone()
            }
            .matches_binding(&binding)
        );
        assert!(
            !AcpPermissionFenceKey {
                agent_id: "agent-2".into(),
                ..valid_key.clone()
            }
            .matches_binding(&binding)
        );
        assert!(
            !AcpPermissionFenceKey {
                generation: 8,
                ..valid_key.clone()
            }
            .matches_binding(&binding)
        );
        assert!(
            !AcpPermissionFenceKey {
                generation: 0,
                ..valid_key.clone()
            }
            .matches_binding(
                &AdapterIdentityBinding::new("agent-1", 0, "claude:ada", None)
                    .with_vendor_session_id("vendor-1")
            )
        );
        assert!(!valid_key.matches_record_session(&parsed));
    }

    #[test]
    fn permission_fence_multi_attempt_isolation_and_capacity_cap() {
        let fx = Fixture::new();
        fx.opt_in();
        fx.spin_up(VENDOR).unwrap();
        let driver = fx.state.acp_driver(HOSTED_ID).unwrap();
        let binding = driver.binding();
        let auth = shared_authority(&fx.state);

        assert!(
            !fx.state
                .has_acp_uncertain_permission_fence(HOSTED_ID, &binding)
        );

        // Two distinct attempts on the SAME permission_id + a reused permission_id on turn-2.
        let key_a = fence_key(&binding, "turn-1", "perm-1", "att-1");
        let key_b = fence_key(&binding, "turn-1", "perm-1", "att-2");
        let key_turn2 = fence_key(&binding, "turn-2", "perm-1", "att-3");

        let fence_a = fx
            .state
            .latch_acp_uncertain_permission_fence(
                &auth,
                HOSTED_ID,
                &driver,
                key_a.clone(),
                "allow_once",
                "write-ahead\n\x00detail-a",
                "owner",
            )
            .unwrap();
        assert_eq!(fence_a.detail, "write-ahead detail-a");

        // Exact duplicate key is refused and never overwrites.
        assert_eq!(
            fx.state.latch_acp_uncertain_permission_fence(
                &auth,
                HOSTED_ID,
                &driver,
                key_a.clone(),
                "deny",
                "overwrite-attempt",
                "owner",
            ),
            Err(AcpFenceMutationError::DuplicateAttempt)
        );

        // Distinct attempt_id and distinct turn_id for same permission_id both persist alongside key_a.
        fx.state
            .latch_acp_uncertain_permission_fence(
                &auth,
                HOSTED_ID,
                &driver,
                key_b.clone(),
                "deny",
                "detail-b",
                "owner",
            )
            .unwrap();
        fx.state
            .latch_acp_uncertain_permission_fence(
                &auth,
                HOSTED_ID,
                &driver,
                key_turn2.clone(),
                "allow_once",
                "detail-turn2",
                "owner",
            )
            .unwrap();

        assert!(
            fx.state
                .has_acp_uncertain_permission_fence(HOSTED_ID, &binding)
        );
        assert_eq!(record(&fx.state).acp_uncertain_permission_fences.len(), 3);
        assert_eq!(
            fx.state
                .acp_uncertain_permission_fences_for_binding(HOSTED_ID, &binding)
                .unwrap()
                .len(),
            3
        );

        // Detail refinement updates ONLY key_a.
        assert_eq!(
            fx.state.update_acp_uncertain_permission_fence_detail(
                &auth,
                HOSTED_ID,
                &driver,
                &key_a,
                "post-write\t\x1boutcome_unknown",
                "owner",
            ),
            Ok(true)
        );
        let stored_a = record(&fx.state)
            .acp_uncertain_permission_fences
            .into_iter()
            .find(|f| f.key == key_a)
            .unwrap();
        assert_eq!(stored_a.detail, "post-write outcome_unknown");
        assert_eq!(stored_a.decision, "allow_once");

        // Clearing attempt B removes ONLY attempt B, leaving attempt A and turn-2 intact in store & mirror.
        assert_eq!(
            fx.state
                .clear_acp_uncertain_permission_fence(&auth, HOSTED_ID, &driver, &key_b, "owner"),
            Ok(true)
        );
        let remaining_keys: Vec<_> = record(&fx.state)
            .acp_uncertain_permission_fences
            .into_iter()
            .map(|f| f.key)
            .collect();
        assert_eq!(remaining_keys, vec![key_a.clone(), key_turn2.clone()]);
        let mirror_keys: Vec<_> = fx
            .state
            .acp_uncertain_permission_fences_for_binding(HOSTED_ID, &binding)
            .unwrap()
            .into_iter()
            .map(|f| f.key)
            .collect();
        assert_eq!(mirror_keys, vec![key_a, key_turn2]);

        // Binding mismatch is rejected without mutating store or mirror.
        let wrong_gen_key = AcpPermissionFenceKey {
            generation: binding.generation + 1,
            ..key_b
        };
        assert_eq!(
            fx.state.latch_acp_uncertain_permission_fence(
                &auth,
                HOSTED_ID,
                &driver,
                wrong_gen_key,
                "deny",
                "wrong-gen",
                "owner",
            ),
            Err(AcpFenceMutationError::BindingMismatch)
        );

        // Fill to exact MAX_ACP_UNCERTAIN_PERMISSION_FENCES (already have 2).
        for idx in 2..MAX_ACP_UNCERTAIN_PERMISSION_FENCES {
            let k = fence_key(&binding, "turn-cap", "perm-cap", &format!("att-{idx}"));
            fx.state
                .latch_acp_uncertain_permission_fence(
                    &auth, HOSTED_ID, &driver, k, "deny", "cap-fill", "owner",
                )
                .unwrap();
        }
        assert_eq!(
            record(&fx.state).acp_uncertain_permission_fences.len(),
            MAX_ACP_UNCERTAIN_PERMISSION_FENCES
        );

        // 65th distinct attempt fails closed with CapacityExceeded.
        let overflow_key = fence_key(&binding, "turn-cap", "perm-cap", "att-overflow");
        assert_eq!(
            fx.state.latch_acp_uncertain_permission_fence(
                &auth,
                HOSTED_ID,
                &driver,
                overflow_key,
                "allow_once",
                "overflow",
                "owner",
            ),
            Err(AcpFenceMutationError::CapacityExceeded)
        );
        assert_eq!(
            record(&fx.state).acp_uncertain_permission_fences.len(),
            MAX_ACP_UNCERTAIN_PERMISSION_FENCES
        );
        assert_eq!(
            fx.state
                .acp_uncertain_permission_fences_for_binding(HOSTED_ID, &binding)
                .unwrap()
                .len(),
            MAX_ACP_UNCERTAIN_PERMISSION_FENCES
        );
    }

    #[test]
    fn permission_fence_persist_failures_fail_closed_in_store_and_mirror() {
        let fx = Fixture::new();
        fx.opt_in();
        fx.spin_up(VENDOR).unwrap();
        let driver = fx.state.acp_driver(HOSTED_ID).unwrap();
        let binding = driver.binding();
        let auth = shared_authority(&fx.state);
        let key = fence_key(&binding, "turn-1", "perm-1", "att-1");

        // Pre-send latch persist failure leaves both store and mirror clean.
        {
            let _fail = TestHostedPersistFailure::fail_after(0);
            let err = fx
                .state
                .latch_acp_uncertain_permission_fence(
                    &auth,
                    HOSTED_ID,
                    &driver,
                    key.clone(),
                    "allow_once",
                    "pre-send",
                    "owner",
                )
                .unwrap_err();
            assert!(matches!(err, AcpFenceMutationError::PersistFailed(_)));
        }
        assert!(record(&fx.state).acp_uncertain_permission_fences.is_empty());
        assert!(
            !fx.state
                .has_acp_uncertain_permission_fence(HOSTED_ID, &binding)
        );

        // Latch cleanly now.
        fx.state
            .latch_acp_uncertain_permission_fence(
                &auth,
                HOSTED_ID,
                &driver,
                key.clone(),
                "allow_once",
                "latched",
                "owner",
            )
            .unwrap();
        assert!(
            fx.state
                .has_acp_uncertain_permission_fence(HOSTED_ID, &binding)
        );

        // Post-send clear persist failure returns PersistFailed and leaves BOTH store & mirror latched.
        {
            let _fail = TestHostedPersistFailure::fail_after(0);
            let err = fx
                .state
                .clear_acp_uncertain_permission_fence(&auth, HOSTED_ID, &driver, &key, "owner")
                .unwrap_err();
            assert!(matches!(err, AcpFenceMutationError::PersistFailed(_)));
        }
        assert_eq!(record(&fx.state).acp_uncertain_permission_fences.len(), 1);
        assert!(
            fx.state
                .has_acp_uncertain_permission_fence(HOSTED_ID, &binding)
        );
        assert_eq!(
            fx.state
                .acp_uncertain_permission_fences_for_binding(HOSTED_ID, &binding)
                .unwrap()[0]
                .key,
            key
        );
    }

    #[test]
    fn concurrent_model_update_and_permission_fence_rmw_serialize_without_losing_fields_or_holding_locks_across_driver_io()
     {
        let fx = Fixture::new();
        fx.opt_in();
        *fx.factory.config_state.lock().unwrap() = Some(advertised_model_config());
        fx.spin_up(VENDOR).unwrap();
        let driver = fx.state.acp_driver(HOSTED_ID).unwrap();
        let binding = driver.binding();

        // Phase 1: Pause POST /acp/model inside driver.set_model() and prove neither
        // record_mutation_lock, fl-store, nor acp_sessions.drivers is held across driver I/O,
        // while concurrent permission fence latch/clear completes cleanly.
        let (entered_tx, entered_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        *fx.factory.set_model_gate.lock().unwrap() = Some((entered_tx, release_rx));

        let model_state = fx.state.clone();
        let model_driver = driver.clone();
        let model_thread = std::thread::spawn(move || {
            let req =
                crate::api::HttpRequest::new("POST", "/api/v1/sessions/claude:acp-test/acp/model")
                    .with_json_body(&serde_json::json!({
                        "model": "model-beta",
                        "thinking_level": "high"
                    }));
            crate::acp_controls_api::handle_post_acp_model_for_driver(
                &model_state,
                &crate::auth::HubAuthority::Owner {
                    login: "owner".into(),
                },
                HOSTED_ID,
                &model_driver,
                &req,
            )
        });

        entered_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("model update should enter driver.set_model");

        // Verify zero record/store/driver locks are held while driver.set_model is blocked.
        let record_lock = fx.state.acp_record_mutation_lock(HOSTED_ID);
        drop(
            record_lock
                .try_lock()
                .expect("record_mutation_lock must NOT be held across driver.set_model"),
        );
        assert!(
            fx.state.acp_driver(HOSTED_ID).is_some(),
            "acp_sessions.drivers must NOT be held across driver.set_model"
        );
        let auth = shared_authority(&fx.state);

        let key_keep = fence_key(&binding, "turn-1", "perm-1", "att-keep");
        let key_clear = fence_key(&binding, "turn-1", "perm-2", "att-clear");
        fx.state
            .latch_acp_uncertain_permission_fence(
                &auth,
                HOSTED_ID,
                &driver,
                key_keep.clone(),
                "allow_once",
                "kept-fence",
                "owner",
            )
            .unwrap();
        fx.state
            .latch_acp_uncertain_permission_fence(
                &auth,
                HOSTED_ID,
                &driver,
                key_clear.clone(),
                "deny",
                "cleared-fence",
                "owner",
            )
            .unwrap();
        assert_eq!(
            fx.state.clear_acp_uncertain_permission_fence(
                &auth, HOSTED_ID, &driver, &key_clear, "owner"
            ),
            Ok(true)
        );

        release_tx.send(()).unwrap();
        let resp = model_thread.join().unwrap();
        assert_eq!(resp.status, 200);

        let saved = record(&fx.state);
        assert_eq!(saved.model.as_deref(), Some("model-beta"));
        assert_eq!(saved.thinking_level.as_deref(), Some("high"));
        assert_eq!(saved.acp_uncertain_permission_fences.len(), 1);
        assert_eq!(saved.acp_uncertain_permission_fences[0].key, key_keep);
        assert_eq!(
            fx.state
                .acp_uncertain_permission_fences_for_binding(HOSTED_ID, &binding)
                .unwrap()
                .len(),
            1
        );

        // Phase 2: Deterministic direct contention on record_mutation_lock between a model
        // record RMW and a concurrent fence latch RMW — neither loses the other's write.
        let (rmw_entered_tx, rmw_entered_rx) = std::sync::mpsc::channel();
        let (rmw_release_tx, rmw_release_rx) = std::sync::mpsc::channel();

        let state_a = fx.state.clone();
        let driver_a = driver.clone();
        let thread_a = std::thread::spawn(move || {
            let _gate = test_hooks::arm_inside_record_mutation_gate(rmw_entered_tx, rmw_release_rx);
            let req =
                crate::api::HttpRequest::new("POST", "/api/v1/sessions/claude:acp-test/acp/model")
                    .with_json_body(&serde_json::json!({
                        "model": "model-gamma",
                        "thinking_level": "low"
                    }));
            crate::acp_controls_api::handle_post_acp_model_for_driver(
                &state_a,
                &crate::auth::HubAuthority::Owner {
                    login: "owner".into(),
                },
                HOSTED_ID,
                &driver_a,
                &req,
            )
        });

        rmw_entered_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("model persist should pause inside record_mutation_lock");
        assert!(
            record_lock.try_lock().is_err(),
            "record_mutation_lock must be held during latest-record RMW"
        );

        let key_second = fence_key(&binding, "turn-2", "perm-3", "att-second");
        let state_b = fx.state.clone();
        let driver_b = driver.clone();
        let key_second_clone = key_second.clone();
        let (b_started_tx, b_started_rx) = std::sync::mpsc::channel();
        let thread_b = std::thread::spawn(move || {
            let auth_b = shared_authority(&state_b);
            b_started_tx.send(()).unwrap();
            state_b
                .latch_acp_uncertain_permission_fence(
                    &auth_b,
                    HOSTED_ID,
                    &driver_b,
                    key_second_clone,
                    "deny",
                    "second-concurrent-fence",
                    "owner",
                )
                .unwrap();
        });
        b_started_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("fence latch thread started");

        rmw_release_tx.send(()).unwrap();
        assert_eq!(thread_a.join().unwrap().status, 200);
        thread_b.join().unwrap();

        let final_saved = record(&fx.state);
        assert_eq!(final_saved.model.as_deref(), Some("model-gamma"));
        assert_eq!(final_saved.thinking_level.as_deref(), Some("low"));
        let final_keys: Vec<_> = final_saved
            .acp_uncertain_permission_fences
            .iter()
            .map(|f| f.key.clone())
            .collect();
        assert_eq!(final_keys, vec![key_keep.clone(), key_second.clone()]);
        let mirror_keys: Vec<_> = fx
            .state
            .acp_uncertain_permission_fences_for_binding(HOSTED_ID, &binding)
            .unwrap()
            .into_iter()
            .map(|f| f.key)
            .collect();
        assert_eq!(mirror_keys, vec![key_keep, key_second]);
    }

    #[test]
    fn boot_load_preserves_fences_and_seeds_mirror_before_visibility() {
        let fx = Fixture::new();
        fx.opt_in();
        fx.spin_up(VENDOR).unwrap();
        let driver = fx.state.acp_driver(HOSTED_ID).unwrap();
        let binding = driver.binding();
        let auth = shared_authority(&fx.state);
        let key = fence_key(&binding, "turn-1", "perm-boot", "att-boot");
        fx.state
            .latch_acp_uncertain_permission_fence(
                &auth,
                HOSTED_ID,
                &driver,
                key.clone(),
                "allow_once",
                "s5-boot-fence",
                "owner",
            )
            .unwrap();
        drop(auth);

        let before_reboot = record(&fx.state);
        assert_eq!(before_reboot.acp_uncertain_permission_fences.len(), 1);

        // Simulate Hub reboot with working session/load (InteractiveResumeMode::Load).
        fx.factory.allow_resume.store(true, Ordering::SeqCst);
        let cold = HubState::new(fx.state.config.clone());
        cold.set_acp_wire_socket(Some(fx.home.path().join("reboot-hub-acp.sock")));
        cold.acp_sessions
            .registry
            .register(InteractiveSessionProtocol::AcpV1Stdio, fx.factory.clone());

        lifecycle::reconcile_acp_sessions_at_boot(&cold, std::slice::from_ref(&before_reboot));

        let resumes = fx.factory.resumes.lock().unwrap();
        assert_eq!(resumes.len(), 1);
        assert_eq!(resumes[0].mode, InteractiveResumeMode::Load);
        drop(resumes);

        // Durable fences MUST survive automatic boot Load and mirror MUST be seeded immediately.
        let after_boot = record(&cold);
        assert_eq!(after_boot.status, STATUS_RUNNING);
        assert_eq!(after_boot.acp_uncertain_permission_fences.len(), 1);
        assert_eq!(after_boot.acp_uncertain_permission_fences[0].key, key);
        let live_driver = cold.acp_driver(HOSTED_ID).expect("boot loaded live driver");
        let live_binding = live_driver.binding();
        assert!(cold.has_acp_uncertain_permission_fence(HOSTED_ID, &live_binding));
        let mirrored = cold
            .acp_uncertain_permission_fences_for_binding(HOSTED_ID, &live_binding)
            .unwrap();
        assert_eq!(mirrored.len(), 1);
        assert_eq!(mirrored[0].key, key);
    }

    #[test]
    fn failed_restart_preserves_fences_and_successful_restart_clears_only_matching_fences() {
        let fx = Fixture::new();
        fx.opt_in();
        fx.spin_up(VENDOR).unwrap();
        let driver = fx.state.acp_driver(HOSTED_ID).unwrap();
        let binding = driver.binding();
        let matching_key = fence_key(&binding, "turn-1", "perm-match", "att-1");
        let foreign_key = AcpPermissionFenceKey {
            generation: binding.generation + 99,
            ..fence_key(&binding, "turn-0", "perm-foreign", "att-foreign")
        };
        let foreign_fence = AcpUncertainPermissionFence {
            key: foreign_key.clone(),
            decision: "deny".into(),
            detail: "foreign-generation-entry".into(),
            latched_at_ms: 1,
        };
        {
            let auth = shared_authority(&fx.state);
            fx.state
                .latch_acp_uncertain_permission_fence(
                    &auth,
                    HOSTED_ID,
                    &driver,
                    matching_key.clone(),
                    "allow_once",
                    "matching-fence",
                    "owner",
                )
                .unwrap();
            fx.state
                .mutate_live_acp_hosted_session_record(&auth, HOSTED_ID, &driver, "owner", |rec| {
                    rec.acp_uncertain_permission_fences
                        .push(foreign_fence.clone());
                    Ok((true, ()))
                })
                .unwrap();
        }
        let env = crate::api::lifecycle_env(&fx.state);

        // 1. Failed restart at factory.resume leaves BOTH fences intact on disk.
        fx.factory.allow_resume.store(false, Ordering::SeqCst);
        let selected = record(&fx.state);
        assert!(matches!(
            lifecycle::restart_acp_http(&fx.state, &env, &selected, "owner"),
            Err(LifecycleError::ProtocolConflict {
                code: "acp_resume_failed",
                ..
            })
        ));
        let after_resume_fail = record(&fx.state);
        assert_eq!(after_resume_fail.status, STATUS_STOPPED);
        assert_eq!(after_resume_fail.acp_uncertain_permission_fences.len(), 2);

        // 2. Failed restart at STATUS_RUNNING persist (call 0 fails) leaves BOTH fences intact.
        fx.factory.allow_resume.store(true, Ordering::SeqCst);
        {
            let _fail = TestHostedPersistFailure::fail_after(0);
            let err = lifecycle::restart_acp_http(&fx.state, &env, &after_resume_fail, "owner")
                .unwrap_err();
            assert!(matches!(err, LifecycleError::Store(_)));
        }
        let after_running_persist_fail = record(&fx.state);
        assert_eq!(after_running_persist_fail.status, STATUS_STOPPED);
        assert_eq!(
            after_running_persist_fail
                .acp_uncertain_permission_fences
                .len(),
            2
        );
        assert!(fx.state.acp_driver(HOSTED_ID).is_none());

        // 3. Failed restart at fence-clearing persist (call 0 = STATUS_RUNNING succeeds,
        //    call 1 = fence-clear persist fails, call 2 = record_acp_stop restores saved fences).
        {
            let _fail = TestHostedPersistFailure::fail_after(1);
            let err =
                lifecycle::restart_acp_http(&fx.state, &env, &after_running_persist_fail, "owner")
                    .unwrap_err();
            assert!(matches!(err, LifecycleError::Store(_)));
        }
        let after_clear_persist_fail = record(&fx.state);
        assert_eq!(after_clear_persist_fail.status, STATUS_STOPPED);
        assert_eq!(
            after_clear_persist_fail
                .acp_uncertain_permission_fences
                .len(),
            2
        );
        assert!(
            after_clear_persist_fail
                .acp_uncertain_permission_fences
                .iter()
                .any(|f| f.key == matching_key)
        );
        assert!(fx.state.acp_driver(HOSTED_ID).is_none());

        // 4. Successful explicit restart (InteractiveResumeMode::Resume) clears ONLY matching
        //    fences from disk & mirror, leaving foreign-generation entries intact.
        let restarted =
            lifecycle::restart_acp_http(&fx.state, &env, &after_clear_persist_fail, "owner")
                .unwrap();
        assert!(restarted.runtime_live);
        assert_eq!(
            fx.factory.resumes.lock().unwrap().last().unwrap().mode,
            InteractiveResumeMode::Resume
        );
        let after_ok = record(&fx.state);
        assert_eq!(after_ok.status, STATUS_RUNNING);
        assert_eq!(
            after_ok.acp_uncertain_permission_fences,
            vec![foreign_fence]
        );
        let live_driver = fx.state.acp_driver(HOSTED_ID).unwrap();
        let live_binding = live_driver.binding();
        assert!(
            !fx.state
                .has_acp_uncertain_permission_fence(HOSTED_ID, &live_binding)
        );
        assert!(
            fx.state
                .acp_uncertain_permission_fences_for_binding(HOSTED_ID, &live_binding)
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn exited_driver_and_decommission_prepare_preserve_fences_while_teardown_clears_on_final_persist()
     {
        let fx = Fixture::new();
        fx.opt_in();
        fx.spin_up(VENDOR).unwrap();
        let driver = fx.state.acp_driver(HOSTED_ID).unwrap();
        let binding = driver.binding();
        let key = fence_key(&binding, "turn-1", "perm-decom", "att-1");
        {
            let auth = shared_authority(&fx.state);
            fx.state
                .latch_acp_uncertain_permission_fence(
                    &auth,
                    HOSTED_ID,
                    &driver,
                    key.clone(),
                    "deny",
                    "decom-fence",
                    "owner",
                )
                .unwrap();
        }
        let env = crate::api::lifecycle_env(&fx.state);

        // Prepare preserves durable fences intact.
        let selected = record(&fx.state);
        let prepared = lifecycle::decommission_acp_http(
            &fx.state,
            &env,
            &selected,
            lifecycle::DecommissionMode::Prepare,
            "owner",
            Caller::Owner,
        )
        .unwrap();
        assert_eq!(prepared.status, lifecycle::STATUS_DECOMMISSIONING);
        let after_prepare = record(&fx.state);
        assert_eq!(after_prepare.acp_uncertain_permission_fences.len(), 1);
        assert_eq!(after_prepare.acp_uncertain_permission_fences[0].key, key);

        // Failed Teardown during close_acp_driver preserves fences intact on disk.
        fx.factory.fail_close.store(true, Ordering::SeqCst);
        assert!(matches!(
            lifecycle::decommission_acp_http(
                &fx.state,
                &env,
                &after_prepare,
                lifecycle::DecommissionMode::Teardown,
                "owner",
                Caller::Owner,
            ),
            Err(LifecycleError::ProtocolConflict {
                code: "acp_close_failed",
                ..
            })
        ));
        let after_failed_close = record(&fx.state);
        assert_eq!(after_failed_close.status, STATUS_STOPPED);
        assert_eq!(after_failed_close.acp_uncertain_permission_fences.len(), 1);
        assert_eq!(
            after_failed_close.acp_uncertain_permission_fences[0].key,
            key
        );

        // Successful Teardown clears fences at final STATUS_DECOMMISSIONED persist.
        fx.factory.fail_close.store(false, Ordering::SeqCst);
        let torn_down = lifecycle::decommission_acp_http(
            &fx.state,
            &env,
            &after_failed_close,
            lifecycle::DecommissionMode::Teardown,
            "owner",
            Caller::Owner,
        )
        .unwrap();
        assert_eq!(torn_down.status, lifecycle::STATUS_DECOMMISSIONED);
        assert!(record(&fx.state).acp_uncertain_permission_fences.is_empty());

        // Also verify reconcile_exited_acp_drivers preserves fences intact on a fresh session.
        let fx2 = Fixture::new();
        fx2.opt_in();
        fx2.spin_up(VENDOR).unwrap();
        let driver2 = fx2.state.acp_driver(HOSTED_ID).unwrap();
        let binding2 = driver2.binding();
        let key2 = fence_key(&binding2, "turn-1", "perm-exit", "att-1");
        {
            let auth2 = shared_authority(&fx2.state);
            fx2.state
                .latch_acp_uncertain_permission_fence(
                    &auth2,
                    HOSTED_ID,
                    &driver2,
                    key2.clone(),
                    "allow_once",
                    "exit-fence",
                    "owner",
                )
                .unwrap();
        }
        *fx2.factory.readiness.lock().unwrap() = Some(AdapterReadiness::Exited);
        lifecycle::reconcile_and_respawn_hosted_sessions_in_hub(&fx2.state).unwrap();
        let exited = record(&fx2.state);
        assert_eq!(exited.status, STATUS_STOPPED);
        assert_eq!(exited.stop_reason.as_deref(), Some("acp_driver_exited"));
        assert_eq!(exited.acp_uncertain_permission_fences.len(), 1);
        assert_eq!(exited.acp_uncertain_permission_fences[0].key, key2);
    }

    #[test]
    fn acp_uncertain_permission_fences_for_binding_returns_none_when_missing_closing_or_mismatched()
    {
        let fx = Fixture::new();
        fx.opt_in();
        fx.spin_up(VENDOR).unwrap();
        let driver = fx.state.acp_driver(HOSTED_ID).unwrap();
        let binding = driver.binding();
        let key = fence_key(&binding, "turn-1", "perm-opt", "att-opt");
        {
            let auth = shared_authority(&fx.state);
            fx.state
                .latch_acp_uncertain_permission_fence(
                    &auth,
                    HOSTED_ID,
                    &driver,
                    key.clone(),
                    "allow_once",
                    "mirror-present",
                    "owner",
                )
                .unwrap();
        }

        // Live non-closing driver matching binding returns Some(matching).
        let live_fences = fx
            .state
            .acp_uncertain_permission_fences_for_binding(HOSTED_ID, &binding)
            .expect("live non-closing driver should return Some");
        assert_eq!(live_fences.len(), 1);
        assert_eq!(live_fences[0].key, key);

        // Mismatched binding returns None.
        let mut other_binding = binding.clone();
        other_binding.generation += 1;
        assert_eq!(
            fx.state
                .acp_uncertain_permission_fences_for_binding(HOSTED_ID, &other_binding),
            None
        );

        // Closing driver returns None.
        fx.state.set_acp_driver_closing_for_test(HOSTED_ID, true);
        assert_eq!(
            fx.state
                .acp_uncertain_permission_fences_for_binding(HOSTED_ID, &binding),
            None
        );

        // Unmarking closing restores Some, and removing driver returns None.
        fx.state.set_acp_driver_closing_for_test(HOSTED_ID, false);
        assert_eq!(
            fx.state
                .acp_uncertain_permission_fences_for_binding(HOSTED_ID, &binding)
                .unwrap()
                .len(),
            1
        );
        assert!(
            fx.state
                .remove_exited_acp_driver(HOSTED_ID, &driver)
                .is_some()
        );
        assert_eq!(
            fx.state
                .acp_uncertain_permission_fences_for_binding(HOSTED_ID, &binding),
            None
        );
    }
}
