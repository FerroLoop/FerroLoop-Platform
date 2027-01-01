//! FerroHost vendor adapter contracts.
//!
//! This crate holds the contracts that a vendor adapter implements, one for each FerroLoop
//! system it touches (catalog, launch, session, Wire delivery, screen, usage, state, Doctor and
//! MCP), and the data types those contracts use. Adapters depend on this crate, and FerroLoop
//! depends on this crate; only the composition root (`fl-cli`) links the concrete adapters.
//!
//! This crate depends on no FerroLoop crate (`fl-*`) and on no other FerroHost crate
//! (`ferrohost-*`). `fl_core::install::check_contracts_isolation` and the architecture model
//! (`ferrohost_contracts` has no outgoing edges) enforce that.
//!
//! The contracts move here one at a time in FerroHost migration phase 1 (#635). `fl-core`
//! re-exports each one under its old name, so FerroLoop call sites do not change. The `Catalog`
//! contract is new in phase 2; adapters read home and environment for it only through
//! [`CatalogContext`].

mod adapter;
pub mod argv;
mod attempt;
pub mod attempt_output;
mod catalog;
mod doctor;
mod error;
pub mod http_completion;
mod identity;
pub mod interactive;
mod launch;
mod mcp;
mod mcp_target;
mod permissions;
mod route;
mod screen;
mod session;
mod terminal_prompt;
mod transcript_path;

pub use adapter::Adapter;
pub use attempt::{AttemptDialect, AttemptDialectRegistry, AttemptInvocation, AttemptOutput};
pub use catalog::{
    AdapterDescriptor, Catalog, CatalogContext, CatalogError, CatalogRegistry, CatalogSource,
    ColourToken, EffortOption, MAX_DESCRIPTION_BYTES, MAX_EFFORTS_PER_MODEL, MAX_ID_BYTES,
    MAX_JSON_SAFE_INTEGER, MAX_LABEL_BYTES, MAX_MODELS, MAX_PERMISSION_PRESETS,
    MAX_SELECTABLE_WINDOWS, ModelContextLookup, ModelOption, PermissionModeOption,
    PermissionPreset, Provenance, VendorCatalog,
};
pub use doctor::{
    Doctor, VendorCliVersionProbe, VendorDoctorContext, VendorDoctorFacts, VendorInstalledVersion,
    VendorRuntimeFacts, VendorUpdateStatus, VendorVersionRegistry, valid_release_version,
};
pub use error::VendorAdapterError;
pub use identity::AdapterIdentityBinding;
pub use interactive::{
    InteractiveActivitySnapshot, InteractiveTranscriptAvailability, InteractiveTranscriptEntry,
    InteractiveTranscriptRole, InteractiveTranscriptSnapshot,
};
pub use launch::{
    AttachOrResumeRequest, ConfigEffectiveScope, HostedPermissionFallback, HostedStartupClaim,
    Launch, LaunchPrerequisiteRefusal, LaunchSignInIssue, LaunchSpec, TerminalLaunch,
    VendorConfigSpec, VendorDaemonLaunchEvidence, VendorHostAdapter, VendorLaunchOptions,
    VendorLaunchPlan, VendorLaunchRequest, resolve_hosted_permission_args,
};
pub use mcp::{Mcp, McpConfig, McpConfigValue, McpEnvValue, McpHeaderValue, McpServer};
pub use mcp_target::{McpProjectLayout, McpProjectTarget};
pub use permissions::{
    AutoApproval, CatalogPermissionMetadata, NativePermissionSupport, PermissionAxis, Posture,
    RulePreset, SandboxChoice, TailoredPermissionPreset, TailoredPresetNote, Transport,
    UnenforcedDefaults,
};
pub use route::RouteEnvelope;
pub use screen::{
    ComposerGeometry, ReadinessEvidence, Screen, ScreenActivityEvidence, ScreenBlockerEvidence,
    StartupPromptRule, ansi_stream_styles_ghost_text, cursor_at_ruled_prompt_start,
    is_horizontal_rule_line, normalize_terminal_screen, strip_dialog_box_prefix,
};
pub use session::{
    AdapterReadiness, PostCompactionContext, Session, TeardownOutcome, TeardownTarget,
    TurnDeliveryOutcome,
};
pub use terminal_prompt::{
    HeadlessWireDialect, TerminalPromptFallback, TerminalPromptHeadlessOutput, TerminalPromptMode,
    TerminalPromptPlan, TerminalPromptRoute, TerminalPromptSubmission,
};
pub use transcript_path::validate_project_jsonl_transcript;
