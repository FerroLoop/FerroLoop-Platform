//! Hub-owned live handles for explicitly selected ACP sessions.
use std::collections::{BTreeMap, BTreeSet};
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

#[derive(Debug)]
struct LiveDriver {
    driver: Arc<dyn InteractiveSessionDriver>,
    closing: bool,
    announced_permission_ids: BTreeSet<String>,
    last_broadcast_usage: Option<InteractiveUsageSnapshot>,
    event_sync_lock: Arc<Mutex<()>>,
}

impl LiveDriver {
    fn new(driver: Arc<dyn InteractiveSessionDriver>, closing: bool) -> Self {
        Self {
            driver,
            closing,
            announced_permission_ids: BTreeSet::new(),
            last_broadcast_usage: None,
            event_sync_lock: Arc::new(Mutex::new(())),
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

    /// Synchronize live ACP driver state (newly appeared pending permissions and changed usage
    /// snapshots) into `/ws/v1` broadcasts and return that exact synchronized snapshot. Driver
    /// snapshots and WS broadcasts run outside the `acp_sessions.drivers` mutex; a per-driver
    /// sync lock serializes concurrent observers so stale snapshots cannot re-announce resolved
    /// permissions or emit out-of-order usage.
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

        let _sync_guard = event_sync_lock
            .lock()
            .unwrap_or_else(PoisonError::into_inner);

        let pending = driver.pending_permissions();
        let usage = driver.usage_snapshot();

        let (new_permissions, updated_usage) = {
            let mut drivers = self
                .acp_sessions
                .drivers
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let Some(entry) = drivers.get_mut(session_id) else {
                return (Vec::new(), None);
            };
            if entry.closing || !Arc::ptr_eq(&entry.driver, driver) {
                return (Vec::new(), None);
            }

            let current_ids: BTreeSet<&str> = pending
                .iter()
                .map(|perm| perm.request.request_id.as_str())
                .collect();
            entry
                .announced_permission_ids
                .retain(|id| current_ids.contains(id.as_str()));

            let mut new_permissions = Vec::new();
            for perm in &pending {
                if entry
                    .announced_permission_ids
                    .insert(perm.request.request_id.clone())
                {
                    new_permissions.push(perm.clone());
                }
            }

            let updated_usage = match usage.as_ref() {
                Some(snapshot) if entry.last_broadcast_usage.as_ref() != Some(snapshot) => {
                    entry.last_broadcast_usage = Some(snapshot.clone());
                    Some(snapshot.clone())
                }
                _ => None,
            };

            (new_permissions, updated_usage)
        };

        for perm in new_permissions {
            crate::ws::broadcast_acp_permission_requested(self, session_id, perm);
        }
        if let Some(usage) = updated_usage {
            crate::ws::broadcast_acp_usage_updated(self, session_id, usage);
        }
        (pending, usage)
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
