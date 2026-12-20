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
}
