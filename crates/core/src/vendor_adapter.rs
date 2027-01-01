//! Pure dependency-inversion (DI/IoC) contract for vendor host adapters and runtime ports.
//!
//! `fl-core` owns [`VendorHostAdapterRegistry`] and [`RuntimePort`]. The [`VendorHostAdapter`],
//! [`Launch`] and [`Session`] contracts and their data types live in `ferrohost-contracts` and are
//! re-exported here:
//!
//! 1. **Identity & Lifecycle** — [`AdapterIdentityBinding`], [`AdapterReadiness`],
//!    [`VendorLaunchRequest`], [`VendorLaunchPlan`], [`AttachOrResumeRequest`].
//! 2. **Configuration** — [`ConfigEffectiveScope`], [`VendorConfigSpec`], and model/effort
//!    validation.
//! 3. **Transcripts** — session transcript lookup, tail repair, and [`PostCompactionContext`].
//! 4. **Teardown** — [`TeardownTarget`] and [`TeardownOutcome`] for an idempotent `archive`
//!    operation scoped strictly to owned session identities (never cwd-wide).
//!
//! [`TurnDeliveryOutcome`] (`Accepted`, `Rejected`, `OutcomeUnknown`) distinguishes pre-write
//! rejection from post-write transport ambiguity so callers never blindly retry and cause
//! duplicate turns.
//!
//! Concrete hosted vendor implementations live in FerroHost and are composed at `fl-cli`
//! (`crates/cli`). Hub, Wire, and Host consume the contracts without linking those implementations.

use std::collections::BTreeMap;
use std::sync::{Arc, RwLock};

use crate::session_protocol::SessionProtocolKind;

#[cfg(feature = "host-integrations")]
pub use ferrohost_claude_session_maintenance::{
    ClaudeQueuedPromptEvidence, MAX_CLAUDE_TAIL_REPAIR_SCAN_BYTES,
    MAX_CLAUDE_TRANSCRIPT_READ_BYTES, classify_claude_turn_role, claude_queued_prompt,
    claude_queued_prompt_evidence, estimate_claude_post_compaction_context,
    extract_claude_message_content, find_claude_active_session_transcript_path,
    find_claude_session_transcript_path, is_claude_skipped_record_type,
    repair_claude_session_transcript_tail,
};
#[cfg(feature = "host-integrations")]
pub use ferrohost_claude_terminal::{
    ClaudeWorkflowPath, claude_workflow_path, is_valid_session_id as is_valid_claude_session_id,
    validate_session_id as validate_claude_session_id,
    validate_transcript_path as validate_claude_transcript_path,
};

// The Doctor contract and its data types live in `ferrohost-contracts`. These re-exports keep
// the old paths, so call sites and adapter impls do not change.
pub use ferrohost_contracts::{
    Doctor as VendorVersionAdapter, VendorCliVersionProbe, VendorDoctorContext, VendorDoctorFacts,
    VendorInstalledVersion, VendorRuntimeFacts, VendorUpdateStatus, VendorVersionRegistry,
    valid_release_version,
};

// The hosted, launch and session contracts keep their existing public paths.
pub use ferrohost_contracts::{
    Adapter, AdapterIdentityBinding, AdapterReadiness, AttachOrResumeRequest, ConfigEffectiveScope,
    HostedStartupClaim, Launch, LaunchPrerequisiteRefusal, LaunchSignInIssue,
    PostCompactionContext, Session, TeardownOutcome, TeardownTarget, TerminalLaunch,
    TurnDeliveryOutcome, VendorAdapterError, VendorConfigSpec, VendorDaemonLaunchEvidence,
    VendorHostAdapter, VendorLaunchPlan, VendorLaunchRequest,
};

// The Catalog contract is new in phase 2 and keeps its `ferrohost-contracts` names. They are
// not re-exported at the crate root because two of them clash with root names there:
// `fl_core::Catalog` is the store trait and `fl_core::Provenance` is the escalation type.
pub use ferrohost_contracts::{
    AdapterDescriptor, Catalog, CatalogContext, CatalogError, CatalogRegistry, CatalogSource,
    ColourToken, EffortOption, MAX_DESCRIPTION_BYTES, MAX_EFFORTS_PER_MODEL, MAX_ID_BYTES,
    MAX_JSON_SAFE_INTEGER, MAX_LABEL_BYTES, MAX_MODELS, MAX_PERMISSION_PRESETS,
    MAX_SELECTABLE_WINDOWS, ModelContextLookup, ModelOption, PermissionModeOption,
    PermissionPreset, Provenance, VendorCatalog,
};

// Vendor-neutral interactive session driver and factory contracts (Phase 2A).
//
// Permission identity invariant for [`PermissionRequest`], [`PermissionResponder::respond`], and
// [`InteractiveSessionDriver`]: `(binding, turn_id, request_id)` uniquely identifies one
// permission instance within a session. A driver MUST NOT reuse `(binding, turn_id, request_id)`
// for a different tool call within the same turn (and must fence/refuse any same-turn key reuse),
// while reusing `request_id` on a later turn with a distinct `turn_id` is valid.
pub use ferrohost_contracts::interactive::driver::{
    InteractiveActivitySnapshot, InteractiveConfigAxis, InteractiveConfigOption,
    InteractiveLaunchRequest, InteractiveOperationCapability, InteractiveOperationSupport,
    InteractivePendingPermission, InteractiveResumeMode, InteractiveResumeRequest,
    InteractiveSessionConfig, InteractiveSessionDriver, InteractiveSessionFactory,
    InteractiveTranscriptAvailability, InteractiveTranscriptEntry, InteractiveTranscriptRole,
    InteractiveTranscriptSnapshot, InteractiveUsageSnapshot,
};
pub use ferrohost_contracts::interactive::{
    ActiveInterruptTarget, PendingPermission, PermissionDecision, PermissionRequest,
    PermissionRespondResult, PermissionResponder, PermissionResponse, PermissionWriteDisposition,
    SessionObserver, TurnDelivery, TurnInterrupt, TurnReconciliation, TurnRequest,
};

/// Dependency-inverted port over `fl-host` session lifecycle and terminal I/O.
///
/// Allows `fl-hub`, `fl-wire`, and vendor adapters to query session liveness, capture output,
/// send keys, or stop a host session without coupling domain logic to concrete transport sockets.
pub trait RuntimePort: fmt::Debug + Send + Sync {
    /// Check the current readiness of a bound host session.
    fn session_readiness(
        &self,
        binding: &AdapterIdentityBinding,
    ) -> Result<AdapterReadiness, VendorAdapterError>;

    /// Send raw bytes to a bound host session.
    fn write_bytes(
        &self,
        binding: &AdapterIdentityBinding,
        bytes: &[u8],
    ) -> Result<(), VendorAdapterError>;

    /// Capture recent UTF-8 terminal output from a bound host session.
    fn capture_output(
        &self,
        binding: &AdapterIdentityBinding,
        max_bytes: usize,
    ) -> Result<String, VendorAdapterError>;

    /// Stop the bound host session idempotently.
    fn stop_session(
        &self,
        binding: &AdapterIdentityBinding,
    ) -> Result<TeardownOutcome, VendorAdapterError>;
}

use std::fmt;

/// Thread-safe dependency-injection registry mapping canonical vendor IDs to
/// [`VendorHostAdapter`] implementations composed at the application boundary (`fl-cli`).
#[derive(Debug, Default)]
pub struct VendorHostAdapterRegistry {
    adapters: RwLock<BTreeMap<String, Arc<dyn VendorHostAdapter>>>,
}

impl VendorHostAdapterRegistry {
    pub fn new() -> Self {
        Self {
            adapters: RwLock::new(BTreeMap::new()),
        }
    }

    pub fn register(&self, adapter: Arc<dyn VendorHostAdapter>) {
        let key = adapter.vendor_id().trim().to_ascii_lowercase();
        self.adapters
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .insert(key, adapter);
    }

    /// Every registered adapter, ordered by canonical vendor ID.
    pub fn adapters(&self) -> Vec<Arc<dyn VendorHostAdapter>> {
        self.adapters
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .cloned()
            .collect()
    }

    pub fn lookup(&self, vendor_id: &str) -> Option<Arc<dyn VendorHostAdapter>> {
        let key = vendor_id.trim().to_ascii_lowercase();
        self.adapters
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(&key)
            .cloned()
    }
}

/// In-process protocol key for selecting an interactive session factory.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum InteractiveSessionProtocol {
    AcpV1Stdio,
    CodexAppServer,
}

impl InteractiveSessionProtocol {
    /// Translate a public session protocol into its interactive factory key, if any.
    pub const fn from_session_protocol(protocol: SessionProtocolKind) -> Option<Self> {
        match protocol {
            SessionProtocolKind::Native => None,
            SessionProtocolKind::AcpV1Stdio => Some(Self::AcpV1Stdio),
        }
    }
}

/// Thread-safe dependency-injection registry mapping canonical vendor IDs and protocols to
/// [`InteractiveSessionFactory`] implementations composed at the application boundary (`fl-cli`).
#[derive(Debug, Default)]
pub struct InteractiveSessionRegistry {
    factories:
        RwLock<BTreeMap<(String, InteractiveSessionProtocol), Arc<dyn InteractiveSessionFactory>>>,
}

impl InteractiveSessionRegistry {
    pub fn new() -> Self {
        Self {
            factories: RwLock::new(BTreeMap::new()),
        }
    }

    pub fn register(
        &self,
        protocol: InteractiveSessionProtocol,
        factory: Arc<dyn InteractiveSessionFactory>,
    ) {
        let vendor = factory.vendor_id().trim();
        if vendor.is_empty() {
            return;
        }
        let key = (vendor.to_ascii_lowercase(), protocol);
        self.factories
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .insert(key, factory);
    }

    pub fn lookup(
        &self,
        vendor_id: &str,
        protocol: InteractiveSessionProtocol,
    ) -> Option<Arc<dyn InteractiveSessionFactory>> {
        let vendor = vendor_id.trim();
        if vendor.is_empty() {
            return None;
        }
        let key = (vendor.to_ascii_lowercase(), protocol);
        self.factories
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(&key)
            .cloned()
    }

    /// Distinct canonical vendor IDs across all registered protocols, ordered lexicographically.
    ///
    /// A listed vendor may have registrations exclusively for protocols other than ACP.
    /// Use [`Self::vendors_for`] to enumerate registrations for a specific protocol.
    pub fn vendors(&self) -> Vec<String> {
        let mut vendors: Vec<_> = self
            .factories
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .keys()
            .map(|(vendor, _)| vendor.clone())
            .collect();
        vendors.dedup();
        vendors
    }

    /// Canonical vendor IDs registered for this protocol, ordered lexicographically.
    pub fn vendors_for(&self, protocol: InteractiveSessionProtocol) -> Vec<String> {
        self.factories
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .keys()
            .filter(|(_, registered)| *registered == protocol)
            .map(|(vendor, _)| vendor.clone())
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::*;

    #[derive(Debug)]
    struct DummyAdapter;

    impl Adapter for DummyAdapter {
        fn vendor_id(&self) -> &'static str {
            "dummy"
        }
    }

    impl Launch for DummyAdapter {
        fn default_binary(&self) -> &str {
            "dummy-cli"
        }

        fn prepare_launch(
            &self,
            request: &VendorLaunchRequest,
        ) -> Result<VendorLaunchPlan, VendorAdapterError> {
            Ok(VendorLaunchPlan {
                vendor_id: "dummy".into(),
                binary: "dummy-cli".into(),
                argv: vec!["dummy-cli".into(), request.initial_prompt.clone()],
                env: Vec::new(),
                cwd: request.cwd.clone(),
                remote_control: request.remote_control,
                permission_args: Vec::new(),
            })
        }
    }

    impl Session for DummyAdapter {
        fn archive(&self, _target: &TeardownTarget) -> Result<TeardownOutcome, VendorAdapterError> {
            Ok(TeardownOutcome::Unsupported {
                reason: "archive not supported".into(),
            })
        }
    }

    impl VendorHostAdapter for DummyAdapter {
        fn validate_config(
            &self,
            model: Option<&str>,
            thinking_effort: Option<&str>,
        ) -> Result<VendorConfigSpec, VendorAdapterError> {
            Ok(VendorConfigSpec {
                normalized_model: model.map(str::to_string),
                normalized_thinking_effort: thinking_effort.map(str::to_string),
                model_scope: ConfigEffectiveScope::RestartRequired,
                thinking_effort_scope: ConfigEffectiveScope::Unsupported,
            })
        }
    }

    #[test]
    fn registry_registers_and_resolves_adapter_case_insensitively() {
        let registry = VendorHostAdapterRegistry::new();
        registry.register(Arc::new(DummyAdapter));
        let adapter = registry.lookup("DUMMY").expect("lookup dummy adapter");
        assert_eq!(adapter.vendor_id(), "dummy");
        assert_eq!(adapter.default_binary(), "dummy-cli");
    }

    #[test]
    fn turn_delivery_outcome_classifiers_distinguish_three_states() {
        let accepted = TurnDeliveryOutcome::Accepted {
            turn_id: Some("t-1".into()),
        };
        assert!(accepted.is_accepted());
        assert!(!accepted.is_rejected());
        assert!(!accepted.is_outcome_unknown());

        let rejected = TurnDeliveryOutcome::Rejected {
            reason: "idle".into(),
        };
        assert!(rejected.is_rejected());

        let unknown = TurnDeliveryOutcome::OutcomeUnknown {
            stage: "turn/start".into(),
            message: "socket EOF after write".into(),
        };
        assert!(unknown.is_outcome_unknown());
    }

    #[test]
    fn default_transcript_preflight_methods_return_unsupported() {
        let adapter: Arc<dyn VendorHostAdapter> = Arc::new(DummyAdapter);
        let p = Path::new("/tmp/nonexistent");
        assert!(matches!(
            adapter.find_active_session_transcript_path(p, "sid"),
            Err(VendorAdapterError::Unsupported { .. })
        ));
        assert!(matches!(
            adapter.repair_session_transcript_tail(p),
            Err(VendorAdapterError::Unsupported { .. })
        ));
        assert!(matches!(
            adapter.estimate_post_compaction_context(p),
            Err(VendorAdapterError::Unsupported { .. })
        ));
    }

    #[test]
    fn interactive_session_registry_keys_factories_by_canonical_vendor_and_protocol() {
        use std::time::Duration;

        use InteractiveOperationCapability::{Supported, Unproven, Unsupported};
        use InteractiveSessionProtocol::{AcpV1Stdio, CodexAppServer};

        #[derive(Debug)]
        struct DummyFactory(&'static str, InteractiveOperationCapability);

        impl Adapter for DummyFactory {
            fn vendor_id(&self) -> &'static str {
                self.0
            }
        }

        impl InteractiveSessionFactory for DummyFactory {
            fn launch(
                &self,
                _request: &InteractiveLaunchRequest,
                _timeout: Duration,
            ) -> Result<Arc<dyn InteractiveSessionDriver>, VendorAdapterError> {
                Err(VendorAdapterError::Unsupported {
                    vendor: self.0.into(),
                    operation: "launch".into(),
                    reason: "dummy".into(),
                })
            }

            fn resume(
                &self,
                _request: &InteractiveResumeRequest,
                _timeout: Duration,
            ) -> Result<Arc<dyn InteractiveSessionDriver>, VendorAdapterError> {
                Err(VendorAdapterError::Unsupported {
                    vendor: self.0.into(),
                    operation: "resume".into(),
                    reason: "dummy".into(),
                })
            }

            fn operation_support(&self) -> InteractiveOperationSupport {
                InteractiveOperationSupport {
                    approvals: InteractiveOperationCapability::Supported,
                    interrupt: InteractiveOperationCapability::Supported,
                    reset: self.1,
                    compact: InteractiveOperationCapability::Unsupported,
                    thread_identity: InteractiveOperationCapability::Supported,
                    usage: InteractiveOperationCapability::Unproven,
                }
            }
        }

        let acp: Arc<dyn InteractiveSessionFactory> =
            Arc::new(DummyFactory("  Quill  ", Unsupported));
        let app_server: Arc<dyn InteractiveSessionFactory> =
            Arc::new(DummyFactory("qUiLl", Supported));

        for order in [
            [(AcpV1Stdio, &acp), (CodexAppServer, &app_server)],
            [(CodexAppServer, &app_server), (AcpV1Stdio, &acp)],
        ] {
            let registry = InteractiveSessionRegistry::new();
            assert!(registry.vendors().is_empty());
            assert!(registry.lookup("quill", AcpV1Stdio).is_none());

            registry.register(AcpV1Stdio, Arc::new(DummyFactory("zebra", Unsupported)));
            for (protocol, factory) in order {
                registry.register(protocol, Arc::clone(factory));
            }
            registry.register(CodexAppServer, Arc::new(DummyFactory("alpha", Unproven)));

            for blank in ["", "   "] {
                for protocol in [AcpV1Stdio, CodexAppServer] {
                    registry.register(protocol, Arc::new(DummyFactory(blank, Unsupported)));
                    assert!(registry.lookup(blank, protocol).is_none());
                }
            }
            assert_eq!(registry.vendors(), vec!["alpha", "quill", "zebra"]);
            assert_eq!(registry.vendors_for(AcpV1Stdio), vec!["quill", "zebra"]);
            assert_eq!(registry.vendors_for(CodexAppServer), vec!["alpha", "quill"]);
            let found_acp = registry.lookup("QUILL", AcpV1Stdio).unwrap();
            let found_app_server = registry.lookup("  QUILL ", CodexAppServer).unwrap();
            assert!(Arc::ptr_eq(&found_acp, &acp));
            assert!(Arc::ptr_eq(&found_app_server, &app_server));
            assert_eq!(found_acp.operation_support().reset, Unsupported);
            assert_eq!(found_app_server.operation_support().reset, Supported);
            assert!(registry.lookup("alpha", AcpV1Stdio).is_none());
            assert!(registry.lookup("zebra", CodexAppServer).is_none());
            assert!(registry.lookup("missing", AcpV1Stdio).is_none());

            let replacement: Arc<dyn InteractiveSessionFactory> =
                Arc::new(DummyFactory(" quill ", Unproven));
            registry.register(AcpV1Stdio, Arc::clone(&replacement));
            assert!(Arc::ptr_eq(
                &registry.lookup("quill", AcpV1Stdio).unwrap(),
                &replacement
            ));
            assert!(Arc::ptr_eq(
                &registry.lookup("quill", CodexAppServer).unwrap(),
                &app_server
            ));
            assert_eq!(registry.vendors(), vec!["alpha", "quill", "zebra"]);
        }
    }

    #[test]
    fn only_acp_session_protocol_selects_an_interactive_registry_key() {
        assert_eq!(
            InteractiveSessionProtocol::from_session_protocol(SessionProtocolKind::Native),
            None
        );
        assert_eq!(
            InteractiveSessionProtocol::from_session_protocol(SessionProtocolKind::AcpV1Stdio),
            Some(InteractiveSessionProtocol::AcpV1Stdio)
        );
    }

    #[test]
    fn active_interrupt_target_reexport_matches_contracts() {
        let target = ActiveInterruptTarget::InFlightRequestId("req-1".into());
        assert!(target.is_valid());
        assert_eq!(target.vendor_turn_id(), None);
        assert_eq!(target.request_id(), Some("req-1"));
    }

    #[test]
    fn interactive_transcript_reexports_match_contracts() {
        let bound = AdapterIdentityBinding::new("agent", 1, "fl-agent", None)
            .with_vendor_session_id("sid-1");
        let entry = InteractiveTranscriptEntry {
            role: InteractiveTranscriptRole::Assistant,
            content: "ready".into(),
            streaming: false,
            entry_key: Some("ek-1".into()),
            turn_id: Some("turn-1".into()),
            message_id: Some("msg-1".into()),
            client_request_id: None,
            created_at: None,
        };
        let available = InteractiveTranscriptSnapshot::available(vec![entry], false, 2)
            .with_binding(bound.clone());
        assert_eq!(
            available.availability,
            InteractiveTranscriptAvailability::Available
        );
        assert_eq!(available.binding, Some(bound));
        assert_eq!(available.revision, 2);

        let unavailable = InteractiveTranscriptSnapshot::unavailable("source_not_available");
        assert_eq!(
            unavailable.availability,
            InteractiveTranscriptAvailability::Unavailable
        );
        assert_eq!(unavailable.binding, None);
        assert_eq!(
            unavailable.unavailable_reason.as_deref(),
            Some("source_not_available")
        );
        assert!(unavailable.entries.is_empty());
    }
}
