//! Hub-owned live handles for explicitly selected ACP sessions.
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use fl_core::permissions::{LaunchPermission, SandboxChoice};
use fl_core::vendor_adapter::{
    AdapterIdentityBinding, AdapterReadiness, AttachOrResumeRequest, InteractiveLaunchRequest,
    InteractivePendingPermission, InteractiveResumeMode, InteractiveResumeRequest,
    InteractiveSessionDriver, InteractiveSessionFactory, InteractiveUsageSnapshot,
};
use fl_core::{AcpOptInDecision, AcpProfileProofRecord, SessionProtocolKind, evaluate_acp_opt_in};

use crate::HubState;
use crate::lifecycle::{HostedSessionRecord, LifecycleError};

pub(crate) const DRIVER_TIMEOUT: Duration = Duration::from_secs(20);
const CLOSE_TIMEOUT: Duration = Duration::from_secs(5);
pub(crate) const EXIT_OBSERVATION_TIMEOUT: Duration = Duration::from_millis(250);

#[derive(Debug, Default)]
pub(crate) struct AcpSessions {
    drivers: Mutex<BTreeMap<String, LiveDriver>>,
    wire_socket: Mutex<Option<PathBuf>>,
    #[cfg(test)]
    pub(crate) registry: fl_core::vendor_adapter::InteractiveSessionRegistry,
}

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
    closing: bool,
    announced_permissions: BTreeMap<String, AnnouncedPermission>,
    /// Exclusive per-`request_id` ownership for an active `driver.respond(...)` call.
    in_flight_permissions: BTreeMap<String, InteractivePendingPermission>,
    resolved_permissions: VecDeque<(u64, InteractivePendingPermission)>,
    evicted_resolved_through_epoch: u64,
    permission_state_epoch: u64,
    interrupt_in_progress: usize,
    interrupt_invalidated_through_epoch: u64,
    needs_permission_resync: bool,
    last_broadcast_usage: Option<InteractiveUsageSnapshot>,
    event_sync_lock: Arc<Mutex<()>>,
    control_mutation_lock: Arc<Mutex<()>>,
}

impl LiveDriver {
    fn new(driver: Arc<dyn InteractiveSessionDriver>, closing: bool) -> Self {
        Self {
            driver,
            closing,
            announced_permissions: BTreeMap::new(),
            in_flight_permissions: BTreeMap::new(),
            resolved_permissions: VecDeque::new(),
            evicted_resolved_through_epoch: 0,
            permission_state_epoch: 0,
            interrupt_in_progress: 0,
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
        if let Some(factory) = self.acp_sessions.registry.lookup(vendor) {
            return Some(factory);
        }
        crate::global_interactive_session_adapters()?.lookup(vendor)
    }

    /// Install only after the corresponding record and route have been durably published.
    pub(crate) fn publish_acp_driver(
        &self,
        record: &HostedSessionRecord,
        driver: Arc<dyn InteractiveSessionDriver>,
    ) -> Result<(), LifecycleError> {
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
        drivers.insert(record.session_id.clone(), LiveDriver::new(driver, false));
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

    /// Begin an interrupt boundary for the exact live, non-closing driver without holding
    /// `acp_sessions.drivers` across the blocking `driver.interrupt(...)` call.
    pub(crate) fn begin_acp_interrupt(
        &self,
        session_id: &str,
        driver: &Arc<dyn InteractiveSessionDriver>,
    ) -> Option<AcpInterruptGuard> {
        let mut drivers = self
            .acp_sessions
            .drivers
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let entry = drivers.get_mut(session_id)?;
        if entry.closing || !Arc::ptr_eq(&entry.driver, driver) {
            return None;
        }
        entry.interrupt_in_progress += 1;
        Some(AcpInterruptGuard {
            state: self.clone(),
            session_id: session_id.to_string(),
            driver: Arc::clone(driver),
            finished: false,
        })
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
                    .or_insert_with(|| LiveDriver::new(driver, true));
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
    use std::sync::atomic::{AtomicUsize, Ordering};

    use fl_core::vendor_adapter::{
        Adapter, AdapterReadiness, InteractiveOperationCapability, InteractiveOperationSupport,
        InteractivePendingPermission, InteractiveSessionConfig, InteractiveUsageSnapshot,
        PermissionResponder, PermissionResponse, SessionObserver, TurnDelivery,
        TurnDeliveryOutcome, TurnInterrupt, TurnReconciliation, TurnRequest, VendorAdapterError,
    };
    use fl_core::{AcpOperation, AcpProfileFingerprint, ConformanceState, OperationEvidence};
    use tempfile::TempDir;

    use super::*;
    use crate::lifecycle::{self, Caller, STATUS_RUNNING, STATUS_STOPPED, SpinUpRequest};

    const VENDOR: &str = "claude";
    const HOSTED_ID: &str = "claude:acp-test";
    const NATIVE_ID: &str = "disposable-fake-id";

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

    #[derive(Debug, Default)]
    pub(crate) struct FakeFactory {
        vendor: Option<&'static str>,
        pub(crate) launches: Mutex<Vec<InteractiveLaunchRequest>>,
        pub(crate) resumes: Mutex<Vec<InteractiveResumeRequest>>,
        pub(crate) closes: Arc<AtomicUsize>,
        pub(crate) active_turn: Arc<Mutex<Option<String>>>,
        readiness: Arc<Mutex<Option<AdapterReadiness>>>,
        config_store: Option<PathBuf>,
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
    }

    impl Adapter for FakeFactory {
        fn vendor_id(&self) -> &'static str {
            self.vendor.unwrap_or(VENDOR)
        }
    }

    impl InteractiveSessionFactory for FakeFactory {
        fn launch(
            &self,
            request: &InteractiveLaunchRequest,
            _: Duration,
        ) -> Result<Arc<dyn InteractiveSessionDriver>, VendorAdapterError> {
            self.launches.lock().unwrap().push(request.clone());
            Ok(Arc::new(FakeDriver {
                vendor: self.vendor_id(),
                binding: request.binding.clone().with_vendor_session_id(NATIVE_ID),
                closes: self.closes.clone(),
                active_turn: self.active_turn.clone(),
                readiness: self.readiness.clone(),
                config_store: self.config_store.clone(),
                interrupts: self.interrupts.clone(),
                interrupt_registry_probe: self.interrupt_registry_probe.clone(),
            }))
        }

        fn resume(
            &self,
            request: &InteractiveResumeRequest,
            _: Duration,
        ) -> Result<Arc<dyn InteractiveSessionDriver>, VendorAdapterError> {
            self.resumes.lock().unwrap().push(request.clone());
            Err(VendorAdapterError::Transport {
                vendor: self.vendor_id().into(),
                reason: "synthetic resume refusal".into(),
            })
        }

        fn operation_support(&self) -> InteractiveOperationSupport {
            support()
        }
    }

    #[derive(Debug)]
    struct FakeDriver {
        vendor: &'static str,
        binding: AdapterIdentityBinding,
        closes: Arc<AtomicUsize>,
        active_turn: Arc<Mutex<Option<String>>>,
        readiness: Arc<Mutex<Option<AdapterReadiness>>>,
        config_store: Option<PathBuf>,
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
            InteractiveSessionConfig::default()
        }

        fn set_model(
            &self,
            model: &str,
            _: Duration,
        ) -> Result<InteractiveSessionConfig, VendorAdapterError> {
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
                model: Some(fl_core::vendor_adapter::InteractiveConfigAxis {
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
            _: &str,
            _: Duration,
        ) -> Result<InteractiveSessionConfig, VendorAdapterError> {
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
                ..crate::HubServerConfig::default()
            });
            state.set_acp_wire_socket(Some(home.path().join("hub-acp.sock")));
            let factory = Arc::new(FakeFactory {
                config_store: Some(state.config.store_path.clone()),
                ..FakeFactory::default()
            });
            state.acp_sessions.registry.register(factory.clone());
            Self {
                home,
                state,
                factory,
            }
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

    #[test]
    fn opt_in_and_factory_checks_precede_launch() {
        let fx = Fixture::new();
        assert_eq!(
            SpinUpRequest::default().session_protocol,
            SessionProtocolKind::Native
        );
        assert!(matches!(
            fx.spin_up(VENDOR),
            Err(LifecycleError::ProtocolConflict {
                code: "acp_opt_in_disabled",
                ..
            })
        ));
        fx.opt_in();
        assert!(matches!(
            fx.spin_up("codex"),
            Err(LifecycleError::ProtocolConflict {
                code: "acp_vendor_unsupported",
                ..
            })
        ));
        assert!(fx.factory.launches.lock().unwrap().is_empty());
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
        cold.acp_sessions.registry.register(fx.factory.clone());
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
        cold.acp_sessions.registry.register(fx.factory.clone());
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
}
